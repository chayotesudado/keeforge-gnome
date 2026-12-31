//! Passkey requests: `passkey-get`, `passkey-create` and `passkey-cancel`. They are this app's own
//! addition to the protocol, listed as the feature `passkeys`, for its passkey add-on.
//!
//! Every sign-in and every new passkey is confirmed in the app. What a request asks for is looked
//! up again after the answer, since the database can lock or change while a question is open.
use super::{
    handler::{can_take_login, prompt_host, shown_username, OpenDatabase, Refusal},
    sanitized,
};
use crate::{
    passkey::{decode, encode, register, relying_party_for, Passkey, PasskeyFields, Registration, ES256},
    refs,
    sites::{match_urls, SiteHost},
    vault::{Entry, EntryDraft, Uuid},
    xml::is_xml_char,
};
use serde_json::{json, Value};
use std::sync::{atomic::AtomicBool, Arc};

/// Some sites put their whole session into it. The add-on sends less than this.
const MAX_CHALLENGE: usize = 32_768;
const MAX_IDS: usize = 512;
const MAX_ROWS: usize = 50;

/// What the app asks the user. Texts are sanitized; the answer names a row by its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    /// Everything is locked. `Choose(0)` means the user wants to unlock.
    Unlock { host: String },
    SignIn { host: String, passkeys: Vec<Row> },
    Create { host: String, username: String, places: Vec<Row>, suggested: usize },
    /// The site says this account has a passkey, and it is here. `Choose(0)` acknowledges that.
    Exists { host: String },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Cancel,
    /// Let the browser handle it, for a security key or a phone.
    Elsewhere,
    Choose(usize),
}

pub(super) enum Kind {
    Get { allow: Vec<Vec<u8>> },
    Create { username: String, user: Vec<u8>, exclude: Vec<Vec<u8>> },
}

pub struct Request {
    pub id: u64,
    pub(super) kind: Kind,
    origin: String,
    host: SiteHost,
    relying_party: String,
    challenge: Vec<u8>,
    /// The user has just clicked or typed in the page.
    active: bool,
    pub(super) cancelled: Arc<AtomicBool>,
}

/// A question together with what each row stands for.
pub(super) enum Plan {
    Unlock,
    SignIn(Vec<(Uuid, Uuid)>),
    Create(Vec<(Uuid, Option<Uuid>)>),
    Exists,
}

/// `Err(None)` is a protocol error.
pub(super) fn parse(v: &Value, id: u64, create: bool) -> Result<Request, Option<Refusal>> {
    let string = |name: &str| v.get(name).and_then(Value::as_str).ok_or(None);
    let bytes = |name: &str| string(name).and_then(|s| decode(s).ok_or(None));
    let ids = |name: &str| -> Result<Vec<Vec<u8>>, Option<Refusal>> {
        let list = v.get(name).and_then(Value::as_array).ok_or(None)?;
        if list.len() > MAX_IDS {
            return Err(Some("bad-request"));
        }
        list.iter().map(|i| i.as_str().and_then(decode).ok_or(None)).collect()
    };
    let origin = string("origin")?;
    let wanted = v.get("rpId").filter(|r| !r.is_null()).map(|_| string("rpId")).transpose()?;
    let (challenge, active) = (bytes("challenge")?, v.get("active").and_then(Value::as_bool).ok_or(None)?);
    let kind = if create {
        let algorithms = v.get("algorithms").and_then(Value::as_array).ok_or(None)?;
        let (username, user) = (string("username")?, bytes("user")?);
        if user.is_empty() || user.len() > 64 || username.chars().count() > 1024 || !username.chars().all(is_xml_char) {
            return Err(Some("bad-request"));
        }
        // The page chose it, and a later fill would resolve it against the whole database.
        if refs::contains_reference(username) {
            return Err(Some("bad-request"));
        }
        if !algorithms.iter().any(|a| a.as_i64() == Some(ES256)) {
            return Err(Some("unavailable"));
        }
        Kind::Create { username: username.into(), user, exclude: ids("exclude")? }
    } else {
        Kind::Get { allow: ids("allow")? }
    };
    if challenge.is_empty() || challenge.len() > MAX_CHALLENGE {
        return Err(Some("bad-request"));
    }
    let relying_party = relying_party_for(origin, wanted).ok_or(Some("bad-origin"))?;
    let host = SiteHost::parse(origin).ok_or(Some("bad-origin"))?;
    Ok(Request { id, kind, origin: origin.into(), host, relying_party, challenge, active, cancelled: Default::default() })
}

fn searchable(db: &OpenDatabase) -> Vec<Entry<'_>> {
    let Some(vault) = db.vault.as_ref().filter(|_| db.fill) else { return vec![] };
    vault.root().searchable(vault.recycle_bin()).into_iter().filter(|e| !e.is_expired()).collect()
}

impl Request {
    /// The app's databases that hold a passkey for this site which `accept` takes.
    fn find<'a>(&self, dbs: &'a [OpenDatabase], accept: impl Fn(&Passkey) -> bool) -> Vec<(&'a OpenDatabase, Entry<'a>, Passkey<'a>)> {
        let all = dbs.iter().flat_map(|db| searchable(db).into_iter().map(move |e| (db, e)));
        all.filter_map(|(db, e)| Some((db, e, Passkey::from_entry(&e)?))).filter(|(_, _, p)| p.is_for(&self.relying_party) && accept(p)).collect()
    }

    pub(super) fn plan(&self, dbs: &[OpenDatabase]) -> Result<(Plan, Question), Refusal> {
        let host = prompt_host(&self.host.0);
        if !dbs.iter().any(|d| d.vault.is_some()) {
            // Sign-in pages often ask on their own, right after the step before, and are asked about
            // when unlocked as well. The add-on only passes on requests of the page in front.
            let wanted = self.active || matches!(self.kind, Kind::Get { .. });
            let usable = dbs.is_empty() || dbs.iter().any(|d| d.fill);
            return if wanted && usable { Ok((Plan::Unlock, Question::Unlock { host })) } else { Err("locked") };
        }
        let several = dbs.iter().filter(|d| d.vault.is_some()).count() > 1;
        let place = |db: &OpenDatabase, text: &str| match (several, text.is_empty()) {
            (false, _) => text.to_owned(),
            (true, true) => sanitized(&db.name),
            (true, false) => format!("{text} — {}", sanitized(&db.name)),
        };
        match &self.kind {
            Kind::Get { allow } => {
                let mut found = self.find(dbs, |p| (allow.is_empty() || allow.contains(&p.id)) && p.can_sign());
                found.truncate(MAX_ROWS);
                if found.is_empty() {
                    return Err("no-match");
                }
                let rows = found.iter().map(|(db, e, p)| {
                    let title = Some(sanitized(p.username)).filter(|t| !t.is_empty()).unwrap_or_else(|| "Passkey".into());
                    Row { title, detail: place(db, &sanitized(e.title())) }
                });
                let question = Question::SignIn { host, passkeys: rows.collect() };
                Ok((Plan::SignIn(found.iter().map(|(db, e, _)| (db.id, e.uuid())).collect()), question))
            }
            Kind::Create { username, exclude, .. } => {
                if !self.active {
                    return Err("denied");
                }
                if !self.find(dbs, |p| exclude.contains(&p.id)).is_empty() {
                    return Ok((Plan::Exists, Question::Exists { host }));
                }
                let (mut plan, mut places, mut suggested) = (vec![], vec![], None);
                for db in dbs.iter().filter(|d| can_take_login(d)) {
                    plan.push((db.id, None));
                    places.push(Row { title: "New Item".into(), detail: sanitized(&db.name) });
                }
                if plan.is_empty() {
                    return Err("unavailable");
                }
                let wanted = username.trim().to_lowercase();
                for db in dbs.iter().filter(|d| can_take_login(d)) {
                    for e in searchable(db) {
                        if plan.len() >= MAX_ROWS || e.has_passkey() || match_urls(&e.urls(), &self.host).is_none() {
                            continue;
                        }
                        let name = db.vault.as_ref().and_then(|v| shown_username(v, &e)).unwrap_or_default();
                        if suggested.is_none() && !wanted.is_empty() && name.trim().to_lowercase() == wanted {
                            suggested = Some(plan.len());
                        }
                        plan.push((db.id, Some(e.uuid())));
                        places.push(Row { title: sanitized(e.title()), detail: place(db, &sanitized(&name)) });
                    }
                }
                let question = Question::Create { host, username: sanitized(username), places, suggested: suggested.unwrap_or(0) };
                Ok((Plan::Create(plan), question))
            }
        }
    }

    /// Signs with the chosen passkey, if it is still there, unlocked and for this site.
    pub(super) fn sign(&self, dbs: &[OpenDatabase], (db, entry): (Uuid, Uuid)) -> Result<Value, Refusal> {
        let source = dbs.iter().find(|d| d.id == db).ok_or("unavailable")?;
        source.vault.as_ref().ok_or("locked")?;
        let Kind::Get { allow } = &self.kind else { return Err("bad-request") };
        let found = self.find(std::slice::from_ref(source), |p| allow.is_empty() || allow.contains(&p.id));
        let (_, _, p) = found.iter().find(|(_, e, _)| e.uuid() == entry).ok_or("no-match")?;
        let a = p.sign(&self.challenge, &self.origin).ok_or("unavailable")?;
        Ok(json!({"credential": encode(&p.id), "clientData": encode(&a.client_data), "authenticatorData": encode(&a.auth_data),
            "signature": encode(&a.signature), "user": p.user_handle.as_ref().map(|h| encode(h))}))
    }

    /// Makes a passkey, and the item for it when it does not go into an existing one.
    pub(super) fn make(&self, dbs: &[OpenDatabase], (db, entry): (Uuid, Option<Uuid>)) -> Result<(Registration, Destination), Refusal> {
        let target = dbs.iter().find(|d| d.id == db).ok_or("unavailable")?;
        let vault = target.vault.as_ref().ok_or("locked")?;
        if !can_take_login(target) || entry.is_some_and(|e| vault.entry(e).map_or(true, |e| e.has_passkey())) {
            return Err("unavailable");
        }
        let Kind::Create { username, user, .. } = &self.kind else { return Err("bad-request") };
        let made = register(&self.relying_party, username, user, &self.challenge, &self.origin).ok_or("unavailable")?;
        let destination = match entry {
            Some(e) => Destination::Existing(e),
            None => Destination::New(EntryDraft {
                title: self.host.0.clone(),
                username: username.clone(),
                url: self.origin.clone(),
                ..Default::default()
            }),
        };
        Ok((made, destination))
    }
}

pub enum Destination {
    New(EntryDraft),
    Existing(Uuid),
}

impl Destination {
    pub fn save(&self, vault: &mut crate::Vault, passkey: &PasskeyFields) -> Result<Uuid, crate::Error> {
        match self {
            Destination::New(draft) => vault.add_entry_with_passkey(vault.root().uuid(), draft, passkey),
            Destination::Existing(id) => vault.add_passkey(*id, passkey).map(|_| *id),
        }
    }
}

pub(super) fn registration(r: &Registration) -> Value {
    json!({"credential": encode(&r.id), "clientData": encode(&r.client_data), "authenticatorData": encode(&r.auth_data),
        "attestation": encode(&r.attestation), "publicKey": encode(&r.public_key), "algorithm": ES256})
}
