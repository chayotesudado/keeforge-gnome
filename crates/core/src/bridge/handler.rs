//! Answers one connection's requests from the open databases.
use super::{
    passkeys::{self, Request},
    sanitized, MAX_TO_EXTENSION,
};
use crate::{
    refs,
    sites::{match_urls, valid_origin, Match, SiteHost},
    vault::{Entry, EntryDraft, Uuid, Vault},
};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use unicode_segmentation::UnicodeSegmentation;

/// The largest plaintext whose sealed and encoded frame still fits.
const MAX_REPLY: usize = (MAX_TO_EXTENSION - 64) / 4 * 3 - 16;
const MAX_ID: u64 = (1 << 53) - 1;

/// A database as the bridge sees it. `vault` is `None` while it is locked.
#[derive(Clone)]
pub struct OpenDatabase {
    pub id: Uuid,
    pub name: String,
    pub vault: Option<Arc<Vault>>,
    /// Whether browsers may use it.
    pub fill: bool,
    /// An open editor or a running save: a new login cannot be added now.
    pub busy: bool,
}
pub type Registry = Arc<Mutex<Vec<OpenDatabase>>>;

/// What the app's save question shows. Every text is already sanitized.
#[derive(Clone, Debug)]
pub struct Proposal {
    pub databases: Vec<(Uuid, String)>,
    pub host: String,
    pub username: String,
}

/// At most `burst` requests at once, then one per `interval`.
struct Allowance {
    burst: u32,
    interval: Duration,
    due: Option<Instant>,
}
impl Allowance {
    fn new(burst: u32, millis: u64) -> Self {
        Allowance { burst, interval: Duration::from_millis(millis), due: None }
    }
    fn admit(&mut self, now: Instant) -> bool {
        let next = self.due.map_or(now, |d| d.max(now));
        if next - now > self.interval * (self.burst - 1) {
            return false;
        }
        self.due = Some(next + self.interval);
        true
    }
}

pub struct Save {
    pub id: u64,
    origin: String,
    username: String,
    password: zeroize::Zeroizing<String>,
    pub proposal: Proposal,
}

pub enum Outcome {
    Reply(Value),
    /// Bring the entry or the unlock page forward, then send the reply.
    Reveal { db: Uuid, entry: Uuid, reply: Value },
    Unlock { db: Option<Uuid>, reply: Value },
    /// Ask the user; the answer goes to `finish_save`.
    AskSave(Save),
    /// Ask the user; the answer goes to `finish_passkey`.
    AskPasskey(Request),
}

pub struct Handler {
    registry: Registry,
    version: String,
    /// The rows shown for each origin, newest last. Only these may be asked for.
    offers: Vec<(String, HashSet<(Uuid, Uuid)>)>,
    matches: Allowance,
    fronts: Allowance,
    generates: Allowance,
    saves: Allowance,
    credentials: Vec<Instant>,
    saving: Option<u64>,
    passkeys: Allowance,
    /// The passkey request in hand, and the flag that withdraws it.
    passkey: Option<(u64, Arc<AtomicBool>)>,
}

pub(super) type Refusal = &'static str;

pub fn failure(id: u64, code: Refusal) -> Value {
    json!({"id": id, "ok": false, "error": code})
}
pub(super) fn success(id: u64, fields: Value) -> Value {
    let mut v = json!({"id": id, "ok": true});
    if let (Some(v), Value::Object(f)) = (v.as_object_mut(), fields) {
        v.extend(f);
    }
    v
}

fn cut(s: &str) -> String {
    s.graphemes(true).take(256).collect()
}

fn eligible<'a>(db: &'a OpenDatabase) -> Vec<Entry<'a>> {
    let Some(vault) = db.vault.as_ref().filter(|_| db.fill) else { return vec![] };
    vault
        .root()
        .searchable(vault.recycle_bin())
        .into_iter()
        .filter(|e| !e.is_expired() && (!e.password().is_empty() || e.otp().is_some()))
        .collect()
}

/// The user name as it may be shown without revealing anything protected.
pub(super) fn shown_username(vault: &Vault, e: &Entry) -> Option<String> {
    if e.is_protected("UserName") {
        return None;
    }
    refs::resolve(vault, e.username(), false)
}

pub(super) fn can_take_login(db: &OpenDatabase) -> bool {
    db.fill && !db.busy && db.vault.as_ref().is_some_and(|v| !v.is_read_only())
}

fn destination_refusal(dbs: &[OpenDatabase]) -> Option<Refusal> {
    if !dbs.iter().any(|d| d.vault.is_some()) {
        Some("locked")
    } else if !dbs.iter().any(can_take_login) {
        Some("unavailable")
    } else {
        None
    }
}

fn has_login(dbs: &[OpenDatabase], host: &SiteHost, username: &str) -> bool {
    let wanted = username.trim().to_lowercase();
    dbs.iter().filter(|d| d.fill).filter_map(|d| d.vault.as_ref()).any(|vault| {
        vault.root().searchable(vault.recycle_bin()).iter().any(|e| {
            !e.is_expired()
                && match_urls(&e.urls(), host).is_some()
                && (wanted.is_empty() || shown_username(vault, e).is_some_and(|u| u.trim().to_lowercase() == wanted))
        })
    })
}

impl Handler {
    pub fn new(registry: Registry, version: &str) -> Self {
        Handler {
            registry,
            version: version.into(),
            offers: vec![],
            matches: Allowance::new(10, 200),
            fronts: Allowance::new(3, 1000),
            generates: Allowance::new(3, 1000),
            saves: Allowance::new(3, 12_000),
            credentials: vec![],
            saving: None,
            passkeys: Allowance::new(5, 3000),
            passkey: None,
        }
    }

    pub(super) fn databases(&self) -> Vec<OpenDatabase> {
        self.registry.lock().unwrap().clone()
    }

    /// `Err` is a protocol error, which ends the connection.
    pub fn handle(&mut self, body: &[u8], generator: &dyn Fn() -> String) -> Result<Outcome, ()> {
        let v: Value = serde_json::from_slice(body).map_err(|_| ())?;
        let id = v.get("id").and_then(Value::as_u64).filter(|i| *i <= MAX_ID).ok_or(())?;
        if self.saving == Some(id) || self.passkey.as_ref().is_some_and(|p| p.0 == id) {
            return Err(());
        }
        let string = |name: &str| v.get(name).and_then(Value::as_str).ok_or(());
        let uuid = |name: &str| string(name).and_then(|s| Uuid::parse(s).ok_or(()));
        let now = Instant::now();
        let limited = Ok(Outcome::Reply(failure(id, "rate-limited")));
        let done = |r: Result<Value, Refusal>| Ok(Outcome::Reply(r.map_or_else(|c| failure(id, c), |f| success(id, f))));
        match string("type")? {
            "status" => {
                let dbs = self.databases();
                let unlocked = dbs.iter().filter(|d| d.vault.is_some()).count();
                done(Ok(json!({"app": self.version, "unlocked": unlocked, "locked": dbs.len() - unlocked})))
            }
            "matches" => {
                let origin = string("origin")?;
                if !self.matches.admit(now) {
                    return limited;
                }
                done(self.find_matches(origin))
            }
            "credential" => {
                let (entry, db, origin) = (uuid("entry")?, uuid("db")?, string("origin")?);
                let code_only = match v.get("totp") {
                    None => false,
                    Some(t) => t.as_bool().ok_or(())?,
                };
                self.credentials.retain(|t| now - *t < Duration::from_secs(60));
                if self.credentials.len() >= 30 {
                    return limited;
                }
                self.credentials.push(now);
                done(self.credential(entry, db, origin, code_only))
            }
            "reveal" => {
                let (entry, db) = (uuid("entry")?, uuid("db")?);
                if !self.fronts.admit(now) {
                    return limited;
                }
                if !self.databases().iter().any(|d| d.id == db) {
                    return done(Err("unavailable"));
                }
                if !self.offers.iter().any(|o| o.1.contains(&(entry, db))) {
                    return done(Err("not-offered"));
                }
                Ok(Outcome::Reveal { db, entry, reply: success(id, json!({})) })
            }
            "unlock" => {
                let db = v.get("db").map(|_| uuid("db")).transpose()?;
                if !self.fronts.admit(now) {
                    return limited;
                }
                if db.is_some_and(|db| !self.databases().iter().any(|d| d.id == db)) {
                    return done(Err("unavailable"));
                }
                Ok(Outcome::Unlock { db, reply: success(id, json!({})) })
            }
            "generate" => {
                let origin = string("origin")?;
                if !self.generates.admit(now) {
                    return limited;
                }
                if !valid_origin(origin) {
                    return done(Err("bad-origin"));
                }
                done(match destination_refusal(&self.databases()) {
                    Some(r) => Err(r),
                    None => Ok(json!({"password": generator()})),
                })
            }
            "save" => {
                let (origin, username, password) = (string("origin")?, string("username")?, string("password")?);
                let length = |s: &str| s.graphemes(true).count();
                if length(username) > 1024 || password.is_empty() || length(password) > 1024 {
                    return Err(());
                }
                // The page chose these, and a later fill would resolve them against the whole database.
                if refs::contains_reference(username) || refs::contains_reference(password) {
                    return done(Err("bad-request"));
                }
                if self.saving.is_some() || !self.saves.admit(now) {
                    return limited;
                }
                let dbs = self.databases();
                let Some(host) = SiteHost::parse(origin).filter(|_| valid_origin(origin)) else { return done(Err("bad-origin")) };
                if let Some(r) = destination_refusal(&dbs) {
                    return done(Err(r));
                }
                if has_login(&dbs, &host, username) {
                    return done(Err("exists"));
                }
                self.saving = Some(id);
                Ok(Outcome::AskSave(Save {
                    id,
                    origin: origin.into(),
                    username: username.into(),
                    password: password.to_owned().into(),
                    proposal: Proposal {
                        databases: dbs.iter().filter(|d| can_take_login(d)).map(|d| (d.id, sanitized(&d.name))).collect(),
                        host: prompt_host(&host.0),
                        username: sanitized(username),
                    },
                }))
            }
            kind @ ("passkey-get" | "passkey-create") => {
                if self.passkey.is_some() || !self.passkeys.admit(now) {
                    return limited;
                }
                match passkeys::parse(&v, id, kind == "passkey-create") {
                    Ok(r) => {
                        self.passkey = Some((id, r.cancelled.clone()));
                        Ok(Outcome::AskPasskey(r))
                    }
                    Err(Some(refusal)) => done(Err(refusal)),
                    Err(None) => Err(()),
                }
            }
            // The page gave up. The next request may follow at once, before the question is gone.
            "passkey-cancel" => {
                if let Some((_, cancelled)) = self.passkey.take() {
                    cancelled.store(true, Ordering::SeqCst);
                }
                done(Ok(json!({})))
            }
            _ => Err(()),
        }
    }

    pub fn finish_passkey(&mut self, id: u64, result: Result<Value, Refusal>) -> Value {
        self.passkey.take_if(|p| p.0 == id);
        result.map_or_else(|c| failure(id, c), |f| success(id, f))
    }

    /// Checks again after the user chose `db`, and gives the login to write there.
    pub fn confirm_save(&self, save: &Save, db: Uuid) -> Result<EntryDraft, Refusal> {
        let dbs = self.databases();
        if !dbs.iter().any(|d| d.id == db && can_take_login(d)) {
            return Err("locked");
        }
        let host = SiteHost::parse(&save.origin).ok_or("bad-origin")?;
        if has_login(&dbs, &host, &save.username) {
            return Err("exists");
        }
        Ok(EntryDraft {
            title: host.0,
            username: save.username.clone(),
            password: save.password.to_string(),
            url: save.origin.clone(),
            ..Default::default()
        })
    }

    pub fn finish_save(&mut self, save: &Save, result: Result<(), Refusal>) -> Value {
        self.saving = None;
        result.map_or_else(|c| failure(save.id, c), |_| success(save.id, json!({})))
    }

    fn find_matches(&mut self, origin: &str) -> Result<Value, Refusal> {
        let host = SiteHost::parse(origin).filter(|_| valid_origin(origin)).ok_or("bad-origin")?;
        let dbs = self.databases();
        let unlocked = dbs.iter().filter(|d| d.vault.is_some()).count();
        if unlocked == 0 {
            self.offer(origin, HashSet::new());
            return Err("locked");
        }
        let (mut exact, mut possible) = (Vec::new(), Vec::new());
        for db in &dbs {
            for e in eligible(db) {
                let Some(kind) = match_urls(&e.urls(), &host) else { continue };
                let rows = if kind == Match::Exact { &mut exact } else { &mut possible };
                if rows.len() < 50 {
                    let username = db.vault.as_ref().and_then(|v| shown_username(v, &e)).unwrap_or_default();
                    rows.push((
                        (e.uuid(), db.id),
                        json!({"entry": e.uuid().to_string(), "db": db.id.to_string(), "dbName": cut(&db.name), "title": cut(e.title()),
                            "username": cut(&username), "hasTotp": e.otp().is_some(), "exact": kind == Match::Exact}),
                    ));
                }
            }
        }
        exact.append(&mut possible);
        exact.truncate(50);
        let mut size = 128;
        let fitting = exact.iter().take_while(|r| {
            size += r.1.to_string().len() + 1;
            size <= MAX_REPLY
        });
        let fitting = fitting.count();
        exact.truncate(fitting);
        self.offer(origin, exact.iter().map(|r| r.0).collect());
        Ok(json!({"entries": exact.into_iter().map(|r| r.1).collect::<Vec<_>>(), "locked": dbs.len() - unlocked}))
    }

    fn offer(&mut self, origin: &str, rows: HashSet<(Uuid, Uuid)>) {
        self.offers.retain(|o| o.0 != origin);
        self.offers.push((origin.into(), rows));
        if self.offers.len() > 8 {
            self.offers.remove(0);
        }
    }

    fn credential(&self, entry: Uuid, db: Uuid, origin: &str, code_only: bool) -> Result<Value, Refusal> {
        let host = SiteHost::parse(origin).filter(|_| valid_origin(origin)).ok_or("bad-origin")?;
        if !self.offers.iter().any(|o| o.0 == origin && o.1.contains(&(entry, db))) {
            return Err("not-offered");
        }
        let dbs = self.databases();
        let source = dbs.iter().find(|d| d.id == db).ok_or("unavailable")?;
        let vault = source.vault.as_ref().ok_or("locked")?;
        vault.entry(entry).ok_or("unavailable")?;
        let e = eligible(source).into_iter().find(|e| e.uuid() == entry).ok_or("no-match")?;
        match_urls(&e.urls(), &host).ok_or("no-match")?;
        if code_only {
            return Ok(json!({"totp": e.otp().ok_or("unavailable")?.code()}));
        }
        let full = |s: &str| refs::resolve(vault, s, true).unwrap_or_default();
        Ok(json!({"username": full(e.username()), "password": full(e.password())}))
    }
}

/// A long host keeps its end, where the registrable domain is.
pub(super) fn prompt_host(host: &str) -> String {
    let n = host.chars().count();
    if n <= 64 { host.into() } else { format!("…{}", host.chars().skip(n - 63).collect::<String>()) }
}
