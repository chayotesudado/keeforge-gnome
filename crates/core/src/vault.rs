//! Reading and editing the KeePass tree. Every edit changes the preserved XML
//! in place and touches nothing else.
use crate::{
    kdbx::{CompositeKey, Database, Error},
    otp::Otp,
    passkey::{is_passkey_field, PasskeyFields},
    xml::{is_xml_char, Elem},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use std::time::{SystemTime, UNIX_EPOCH};

const STANDARD: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];
/// Seconds between 0001-01-01, KDBX 4's epoch, and 1970-01-01.
const EPOCH: i64 = 62_135_596_800;
const RECYCLE_BIN_ICON: &str = "43";

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct Uuid(pub [u8; 16]);

impl Uuid {
    pub fn random() -> Self {
        let mut b = [0; 16];
        OsRng.fill_bytes(&mut b);
        b[6] = b[6] & 0x0f | 0x40;
        b[8] = b[8] & 0x3f | 0x80;
        Uuid(b)
    }
    pub fn from_base64(s: &str) -> Option<Self> {
        Some(Uuid(B64.decode(s.trim()).ok()?.try_into().ok()?))
    }
    pub fn to_base64(self) -> String {
        B64.encode(self.0)
    }
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 16]
    }
    /// Reads the hyphenated form or 32 hex digits.
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let hyphens = [8, 13, 18, 23];
        let digits: String = match b.len() {
            32 => s.into(),
            36 if hyphens.iter().all(|&i| b[i] == b'-') => s.chars().filter(|c| *c != '-').collect(),
            _ => return None,
        };
        if digits.len() != 32 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(Uuid(u128::from_str_radix(&digits, 16).ok()?.to_be_bytes()))
    }
}
impl std::fmt::Display for Uuid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if [4, 6, 8, 10].contains(&i) {
                f.write_str("-")?;
            }
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}
fn encode_time(unix: i64) -> String {
    B64.encode(unix.saturating_add(EPOCH).to_le_bytes())
}
fn decode_time(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Some(b) = B64.decode(s).ok().and_then(|b| <[u8; 8]>::try_from(b).ok()) {
        return i64::from_le_bytes(b).checked_sub(EPOCH);
    }
    // KDBX 3: 2024-01-31T12:34:56Z
    let n: Vec<i64> = s.trim_end_matches('Z').split(['-', 'T', ':']).map_while(|p| p.parse().ok()).collect();
    let [y, m, d, h, min, sec] = n[..] else { return None };
    if !(0..=9999).contains(&y) || n[1..].iter().any(|v| !(0..=99).contains(v)) {
        return None;
    }
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * m + 2) / 5 + d - 1 - 719_468;
    Some(days * 86_400 + h * 3600 + min * 60 + sec)
}

/// Read access to one `<Entry>` or one of its history versions.
#[derive(Clone, Copy)]
pub struct Entry<'a>(pub &'a Elem);

pub struct Field<'a> {
    pub name: &'a str,
    pub value: &'a str,
    pub protected: bool,
}

impl<'a> Entry<'a> {
    pub fn uuid(&self) -> Uuid {
        Uuid::from_base64(self.0.child_text("UUID")).unwrap_or_default()
    }
    pub fn fields(&self) -> impl Iterator<Item = Field<'a>> + 'a {
        self.0.kids.iter().filter(|k| k.name == "String").map(|s| {
            let value = s.child("Value");
            Field {
                name: s.child_text("Key"),
                value: value.map_or("", |v| v.text.as_str()),
                protected: value.is_some_and(|v| v.is_protected()),
            }
        })
    }
    pub fn field(&self, name: &str) -> Option<Field<'a>> {
        self.fields().find(|f| f.name == name)
    }
    pub fn get(&self, name: &str) -> &'a str {
        self.field(name).map_or("", |f| f.value)
    }
    pub fn title(&self) -> &'a str {
        self.get("Title")
    }
    pub fn username(&self) -> &'a str {
        self.get("UserName")
    }
    pub fn password(&self) -> &'a str {
        self.get("Password")
    }
    pub fn url(&self) -> &'a str {
        self.get("URL")
    }
    pub fn notes(&self) -> &'a str {
        self.get("Notes")
    }
    pub fn is_protected(&self, name: &str) -> bool {
        self.field(name).is_some_and(|f| f.protected)
    }
    /// Fields to show and edit as custom fields: neither standard nor kept by the app for codes and passkeys.
    pub fn custom_fields(&self) -> impl Iterator<Item = Field<'a>> + 'a {
        self.fields().filter(|f| is_custom(f.name))
    }
    /// Every website of the entry: the URL, then the additional ones by field name.
    pub fn urls(&self) -> Vec<&'a str> {
        let mut more: Vec<_> = self
            .fields()
            .filter(|f| (f.name == "KP2A_URL" || f.name.starts_with("KP2A_URL_")) && !f.protected && !f.value.is_empty())
            .map(|f| (f.name, f.value))
            .collect();
        more.sort();
        std::iter::once(self.url()).chain(more.into_iter().map(|m| m.1)).collect()
    }
    pub fn otp(&self) -> Option<Otp> {
        Otp::from_entry(self)
    }
    pub fn has_passkey(&self) -> bool {
        self.fields().any(|f| is_passkey_field(f.name))
    }
    fn time(&self, name: &str) -> Option<i64> {
        decode_time(self.0.child("Times")?.child_text(name))
    }
    pub fn modified(&self) -> Option<i64> {
        self.time("LastModificationTime")
    }
    pub fn created(&self) -> Option<i64> {
        self.time("CreationTime")
    }
    pub fn expires(&self) -> Option<i64> {
        let on = self.0.child("Times")?.child_text("Expires").eq_ignore_ascii_case("true");
        on.then(|| self.time("ExpiryTime")).flatten()
    }
    pub fn is_expired(&self) -> bool {
        self.expires().is_some_and(|t| t <= now())
    }
    pub fn tags(&self) -> Vec<&'a str> {
        self.0.child("Tags").map_or(vec![], |t| t.text.split([';', ',']).map(str::trim).filter(|t| !t.is_empty()).collect())
    }
    pub fn history(&self) -> Vec<Entry<'a>> {
        self.0.child("History").map_or(vec![], |h| h.children("Entry").map(Entry).collect())
    }
    /// Attachment names with their place in the binary pool.
    pub fn attachments(&self) -> Vec<(&'a str, usize)> {
        self.0
            .kids
            .iter()
            .filter(|k| k.name == "Binary")
            .filter_map(|b| Some((b.child_text("Key"), b.child("Value")?.attr("Ref")?.parse().ok()?)))
            .collect()
    }
}

fn is_custom(name: &str) -> bool {
    !STANDARD.contains(&name) && !is_otp_field(name) && !is_passkey_field(name)
}
pub(crate) fn is_otp_field(name: &str) -> bool {
    matches!(name, "otp" | "TOTP Seed" | "TOTP Settings") || name.starts_with("TimeOtp-")
}

#[derive(Clone, Copy)]
pub struct Group<'a>(pub &'a Elem);

impl<'a> Group<'a> {
    pub fn uuid(&self) -> Uuid {
        Uuid::from_base64(self.0.child_text("UUID")).unwrap_or_default()
    }
    pub fn name(&self) -> &'a str {
        self.0.child_text("Name")
    }
    pub fn groups(&self) -> impl Iterator<Item = Group<'a>> + 'a {
        self.0.kids.iter().filter(|k| k.name == "Group").map(Group)
    }
    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> + 'a {
        self.0.kids.iter().filter(|k| k.name == "Entry").map(Entry)
    }
    /// All entries below this group, depth first.
    pub fn all_entries(&self) -> Vec<Entry<'a>> {
        let mut out: Vec<_> = self.entries().collect();
        self.groups().for_each(|g| out.extend(g.all_entries()));
        out
    }
    /// The entries that searching and filling may use: `EnableSearching` is
    /// inherited, and the recycle bin is left out.
    pub fn searchable(&self, skip: Option<Uuid>) -> Vec<Entry<'a>> {
        let mut out = Vec::new();
        self.collect_searchable(true, skip, &mut out);
        out
    }
    fn collect_searchable(&self, inherited: bool, skip: Option<Uuid>, out: &mut Vec<Entry<'a>>) {
        if skip == Some(self.uuid()) {
            return;
        }
        let on = match self.0.child_text("EnableSearching").to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            _ => inherited,
        };
        if on {
            out.extend(self.entries());
        }
        self.groups().for_each(|g| g.collect_searchable(on, skip, out));
    }
}

/// What the entry editor hands over.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EntryDraft {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub tags: String,
    /// `None` leaves the stored code alone; an empty text removes it.
    pub otp: Option<String>,
    pub expires: Option<i64>,
    pub custom: Vec<(String, String, bool)>,
}

impl EntryDraft {
    pub fn from_entry(e: &Entry) -> Self {
        EntryDraft {
            title: e.title().into(),
            username: e.username().into(),
            password: e.password().into(),
            url: e.url().into(),
            notes: e.notes().into(),
            tags: e.tags().join("; "),
            otp: None,
            expires: e.expires(),
            custom: e.custom_fields().map(|f| (f.name.into(), f.value.into(), f.protected)).collect(),
        }
    }
    fn validate(&self) -> Result<(), Error> {
        let ok = |s: &str| s.chars().all(is_xml_char);
        let fixed = [&self.title, &self.username, &self.password, &self.url, &self.notes, &self.tags];
        let custom = self.custom.iter().all(|(k, v, _)| !k.is_empty() && is_custom(k) && ok(k) && ok(v));
        if fixed.iter().all(|s| ok(s)) && custom && self.otp.as_deref().map_or(true, ok) {
            Ok(())
        } else {
            Err(Error::InvalidText)
        }
    }
}

fn string_elem(name: &str, value: &str, protected: bool) -> Elem {
    let mut v = Elem::with_text("Value", value);
    v.set_protected(protected);
    Elem::with_kids("String", vec![Elem::with_text("Key", name), v])
}

fn times(now: i64) -> Elem {
    let t = encode_time(now);
    let mut kids: Vec<_> = ["LastModificationTime", "CreationTime", "LastAccessTime", "ExpiryTime"]
        .iter()
        .map(|n| Elem::with_text(n, t.clone()))
        .collect();
    kids.push(Elem::with_text("Expires", "False"));
    kids.push(Elem::with_text("UsageCount", "0"));
    kids.push(Elem::with_text("LocationChanged", t));
    Elem::with_kids("Times", kids)
}

fn group_elem(name: &str, icon: &str) -> Elem {
    Elem::with_kids(
        "Group",
        vec![
            Elem::with_text("UUID", Uuid::random().to_base64()),
            Elem::with_text("Name", name),
            Elem::new("Notes"),
            Elem::with_text("IconID", icon),
            times(now()),
            Elem::with_text("IsExpanded", "True"),
            Elem::new("DefaultAutoTypeSequence"),
            Elem::with_text("EnableAutoType", "null"),
            Elem::with_text("EnableSearching", "null"),
            Elem::with_text("LastTopVisibleEntry", Uuid::default().to_base64()),
        ],
    )
}

fn touch(e: &mut Elem, names: &[&str]) {
    let t = encode_time(now());
    if e.child("Times").is_none() {
        e.kids.push(times(now()));
    }
    let times = e.child_mut("Times").unwrap();
    names.iter().for_each(|n| times.set_child_text(n, t.clone()));
}

fn set_string(e: &mut Elem, name: &str, value: &str, protected: Option<bool>) {
    let existing = e.kids.iter_mut().find(|k| k.name == "String" && k.child_text("Key") == name);
    if let Some(s) = existing {
        s.set_child_text("Value", value);
        if let Some(p) = protected {
            s.child_mut("Value").unwrap().set_protected(p);
        }
        return;
    }
    if value.is_empty() && STANDARD.contains(&name) && protected.is_none() {
        return; // do not invent fields the entry never had
    }
    let at = e.kids.iter().rposition(|k| k.name == "String").map_or_else(
        || e.kids.iter().position(|k| k.name == "AutoType" || k.name == "History").unwrap_or(e.kids.len()),
        |i| i + 1,
    );
    e.kids.insert(at, string_elem(name, value, protected.unwrap_or(name == "Password")));
}

impl PasskeyFields {
    fn write(&self, e: &mut Elem) {
        self.0.iter().for_each(|(name, value, protected)| set_string(e, name, value, Some(*protected)));
    }
}

#[derive(Clone)]
pub struct Vault {
    pub db: Database,
}

impl Vault {
    pub fn read(data: &[u8], key: &CompositeKey) -> Result<Self, Error> {
        let db = Database::read(data, key)?;
        if db.doc.name != "KeePassFile" || db.doc.child("Root").and_then(|r| r.child("Group")).is_none() {
            return Err(Error::Corrupt("it has no root group"));
        }
        Ok(Vault { db })
    }

    pub fn create(name: &str) -> Self {
        let t = encode_time(now());
        let on = |n: &str, v: &str| Elem::with_text(n, v);
        let protection = [("ProtectTitle", "False"), ("ProtectUserName", "False"), ("ProtectPassword", "True"), ("ProtectURL", "False"), ("ProtectNotes", "False")];
        let meta = Elem::with_kids(
            "Meta",
            vec![
                on("Generator", "KeeForge"),
                on("DatabaseName", name),
                Elem::with_text("DatabaseNameChanged", t.clone()),
                Elem::new("DatabaseDescription"),
                Elem::with_text("DatabaseDescriptionChanged", t.clone()),
                Elem::new("DefaultUserName"),
                Elem::with_text("DefaultUserNameChanged", t.clone()),
                on("MaintenanceHistoryDays", "365"),
                Elem::with_text("MasterKeyChanged", t.clone()),
                on("MasterKeyChangeRec", "-1"),
                on("MasterKeyChangeForce", "-1"),
                Elem::with_kids("MemoryProtection", protection.iter().map(|(k, v)| on(k, v)).collect()),
                on("RecycleBinEnabled", "True"),
                Elem::with_text("RecycleBinUUID", Uuid::default().to_base64()),
                Elem::with_text("RecycleBinChanged", t),
                on("HistoryMaxItems", "10"),
                on("HistoryMaxSize", "6291456"),
            ],
        );
        let root = Elem::with_kids("Root", vec![group_elem(name, "48"), Elem::new("DeletedObjects")]);
        Vault { db: Database::create(Elem::with_kids("KeePassFile", vec![meta, root])) }
    }

    pub fn is_read_only(&self) -> bool {
        self.db.major != 4
    }
    fn meta(&self, name: &str) -> &str {
        self.db.doc.child("Meta").map_or("", |m| m.child_text(name))
    }
    pub fn name(&self) -> &str {
        let n = self.meta("DatabaseName");
        if n.is_empty() { self.root().name() } else { n }
    }
    pub fn root(&self) -> Group<'_> {
        Group(self.db.doc.child("Root").and_then(|r| r.child("Group")).expect("checked when read"))
    }
    fn root_mut(&mut self) -> &mut Elem {
        self.db.doc.child_mut("Root").and_then(|r| r.child_mut("Group")).expect("checked when read")
    }
    /// The recycle bin's ID, when the bin exists.
    pub fn recycle_bin(&self) -> Option<Uuid> {
        let id = Uuid::from_base64(self.meta("RecycleBinUUID")).filter(|u| !u.is_zero())?;
        self.group(id).map(|_| id)
    }
    pub fn entry(&self, id: Uuid) -> Option<Entry<'_>> {
        find(self.root().0, "Entry", id).map(Entry)
    }
    pub fn group(&self, id: Uuid) -> Option<Group<'_>> {
        if self.root().uuid() == id {
            return Some(self.root());
        }
        find(self.root().0, "Group", id).map(Group)
    }
    fn elem_mut(&mut self, kind: &str, id: Uuid) -> Result<&mut Elem, Error> {
        if kind == "Group" && self.root().uuid() == id {
            return Ok(self.root_mut());
        }
        find_mut(self.root_mut(), kind, &id.to_base64()).ok_or(Error::NotFound)
    }
    /// The group that directly holds an entry or group.
    pub fn parent_of(&self, id: Uuid) -> Option<Group<'_>> {
        fn go<'a>(g: Group<'a>, id: Uuid) -> Option<Group<'a>> {
            if g.entries().any(|e| e.uuid() == id) || g.groups().any(|c| c.uuid() == id) {
                return Some(g);
            }
            g.groups().find_map(|c| go(c, id))
        }
        go(self.root(), id)
    }
    /// Whether `id` is `ancestor` or lies below it.
    pub fn is_within(&self, id: Uuid, ancestor: Uuid) -> bool {
        // Looks downwards: with repeated IDs, a walk up may never end.
        id == ancestor || self.group(ancestor).is_some_and(|g| find(g.0, "Entry", id).or_else(|| find(g.0, "Group", id)).is_some())
    }
    pub fn is_recycled(&self, id: Uuid) -> bool {
        self.recycle_bin().is_some_and(|bin| self.is_within(id, bin))
    }
    pub fn attachment(&self, index: usize) -> Option<&[u8]> {
        self.db.binaries.get(index).map(|b| b.1.as_slice())
    }

    /// Entries whose visible text holds every word of the query. Protected values are not searched.
    pub fn search(&self, query: &str) -> Vec<Entry<'_>> {
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        self.root()
            .searchable(self.recycle_bin())
            .into_iter()
            .filter(|e| {
                let mut text: String = e.fields().filter(|f| !f.protected && f.name != "Password" && !is_otp_field(f.name)).map(|f| f.value.to_lowercase() + "\n").collect();
                text += &e.tags().join("\n").to_lowercase();
                words.iter().all(|w| text.contains(w))
            })
            .collect()
    }

    // Edits

    fn apply_draft(e: &mut Elem, d: &EntryDraft) {
        for (name, value) in STANDARD.iter().zip([&d.title, &d.username, &d.password, &d.url, &d.notes]) {
            set_string(e, name, value, None);
        }
        e.kids.retain(|k| {
            let key = k.child_text("Key");
            k.name != "String" || !is_custom(key) || d.custom.iter().any(|c| c.0 == key)
        });
        for (name, value, protected) in &d.custom {
            set_string(e, name, value, Some(*protected));
        }
        if let Some(otp) = &d.otp {
            e.kids.retain(|k| k.name != "String" || !is_otp_field(k.child_text("Key")));
            if !otp.is_empty() {
                set_string(e, "otp", otp, Some(true));
            }
        }
        if d.tags != Entry(e).tags().join("; ") {
            e.set_child_text("Tags", d.tags.split([';', ',']).map(str::trim).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(";"));
        }
        if d.expires != Entry(e).expires() {
            touch(e, &[]);
            let times = e.child_mut("Times").unwrap();
            times.set_child_text("Expires", if d.expires.is_some() { "True" } else { "False" });
            if let Some(t) = d.expires {
                times.set_child_text("ExpiryTime", encode_time(t));
            }
        }
    }

    pub fn add_entry(&mut self, group: Uuid, draft: &EntryDraft) -> Result<Uuid, Error> {
        draft.validate()?;
        let id = Uuid::random();
        let mut e = Elem::with_kids(
            "Entry",
            vec![Elem::with_text("UUID", id.to_base64()), Elem::with_text("IconID", "0"), times(now())],
        );
        STANDARD.iter().for_each(|n| e.kids.push(string_elem(n, "", *n == "Password")));
        e.kids.push(Elem::new("History"));
        Self::apply_draft(&mut e, draft);
        let g = self.elem_mut("Group", group)?;
        // Entries come before subgroups in KeePass's order.
        let at = g.kids.iter().position(|k| k.name == "Group").unwrap_or(g.kids.len());
        g.kids.insert(at, e);
        Ok(id)
    }

    /// Changes an entry, keeping the previous version in its history. An unchanged draft changes nothing.
    pub fn update_entry(&mut self, id: Uuid, draft: &EntryDraft) -> Result<(), Error> {
        draft.validate()?;
        self.edit_entry(id, |e| Self::apply_draft(e, draft))
    }

    /// Stores a passkey in an entry that has none. One that is there may be the only way into an
    /// account, so it is never replaced.
    pub fn add_passkey(&mut self, id: Uuid, passkey: &PasskeyFields) -> Result<(), Error> {
        if !passkey.0.iter().all(|f| f.1.chars().all(is_xml_char)) {
            return Err(Error::InvalidText);
        }
        if self.entry(id).ok_or(Error::NotFound)?.has_passkey() {
            return Err(Error::HasPasskey);
        }
        self.edit_entry(id, |e| passkey.write(e))
    }
    /// A new entry with a passkey.
    pub fn add_entry_with_passkey(&mut self, group: Uuid, draft: &EntryDraft, passkey: &PasskeyFields) -> Result<Uuid, Error> {
        let id = self.add_entry(group, draft)?;
        self.add_passkey(id, passkey)?;
        // It was never without, so there is no earlier version to keep.
        self.elem_mut("Entry", id)?.child_mut("History").into_iter().for_each(|h| h.kids.clear());
        Ok(id)
    }
    /// Takes the passkey out of an entry. The version before stays in its history.
    pub fn remove_passkey(&mut self, id: Uuid) -> Result<(), Error> {
        self.edit_entry(id, |e| e.kids.retain(|k| k.name != "String" || !is_passkey_field(k.child_text("Key"))))
    }

    fn edit_entry(&mut self, id: Uuid, change: impl FnOnce(&mut Elem)) -> Result<(), Error> {
        let max_items = self.meta("HistoryMaxItems").parse().unwrap_or(10i64);
        let max_size = self.meta("HistoryMaxSize").parse().unwrap_or(6 << 20);
        let e = self.elem_mut("Entry", id)?;
        let before = e.clone();
        change(e);
        if *e == before {
            return Ok(());
        }
        let mut old = before;
        old.kids.retain(|k| k.name != "History");
        touch(e, &["LastModificationTime", "LastAccessTime"]);
        if e.child("History").is_none() {
            e.kids.push(Elem::new("History"));
        }
        let history = e.child_mut("History").unwrap();
        history.kids.push(old);
        trim_history(history, max_items, max_size);
        self.drop_unused_binaries();
        Ok(())
    }

    pub fn add_attachment(&mut self, id: Uuid, name: &str, data: Vec<u8>) -> Result<(), Error> {
        if name.is_empty() || !name.chars().all(is_xml_char) {
            return Err(Error::InvalidText);
        }
        self.entry(id).ok_or(Error::NotFound)?;
        let index = self.db.binaries.iter().position(|b| b.1 == data).unwrap_or_else(|| {
            self.db.binaries.push((1, data));
            self.db.binaries.len() - 1
        });
        self.edit_entry(id, |e| {
            e.kids.retain(|k| k.name != "Binary" || k.child_text("Key") != name);
            let mut value = Elem::new("Value");
            value.attrs.push(("Ref".into(), index.to_string()));
            let at = e.kids.iter().rposition(|k| k.name == "String" || k.name == "Binary").map_or(e.kids.len(), |i| i + 1);
            e.kids.insert(at, Elem::with_kids("Binary", vec![Elem::with_text("Key", name), value]));
        })
    }
    pub fn remove_attachment(&mut self, id: Uuid, name: &str) -> Result<(), Error> {
        self.edit_entry(id, |e| e.kids.retain(|k| k.name != "Binary" || k.child_text("Key") != name))
    }

    pub fn add_group(&mut self, parent: Uuid, name: &str) -> Result<Uuid, Error> {
        if !name.chars().all(is_xml_char) {
            return Err(Error::InvalidText);
        }
        let g = group_elem(name, "48");
        let id = Group(&g).uuid();
        self.elem_mut("Group", parent)?.kids.push(g);
        Ok(id)
    }
    pub fn rename_group(&mut self, id: Uuid, name: &str) -> Result<(), Error> {
        if !name.chars().all(is_xml_char) {
            return Err(Error::InvalidText);
        }
        let g = self.elem_mut("Group", id)?;
        g.set_child_text("Name", name);
        touch(g, &["LastModificationTime"]);
        Ok(())
    }

    /// Moves an entry or group. A group never moves into itself.
    pub fn move_item(&mut self, kind: &str, id: Uuid, to: Uuid) -> Result<(), Error> {
        let from = self.parent_of(id).ok_or(Error::NotFound)?.uuid();
        self.group(to).ok_or(Error::NotFound)?;
        if from == to {
            return Ok(());
        }
        if kind == "Group" && self.is_within(to, id) {
            return Err(Error::NotFound);
        }
        let mut item = self.take(kind, id)?;
        touch(&mut item, &["LocationChanged"]);
        if self.db.minor >= 1 {
            item.set_child_text("PreviousParentGroup", from.to_base64());
        }
        let g = self.elem_mut("Group", to)?;
        let at = if kind == "Entry" { g.kids.iter().position(|k| k.name == "Group") } else { None }.unwrap_or(g.kids.len());
        g.kids.insert(at, item);
        Ok(())
    }

    /// Moves to the recycle bin, or deletes for good when it is already there or the bin is off.
    pub fn delete(&mut self, kind: &str, id: Uuid) -> Result<(), Error> {
        if id == self.root().uuid() {
            return Err(Error::NotFound);
        }
        let enabled = !self.meta("RecycleBinEnabled").eq_ignore_ascii_case("false");
        if enabled && !self.is_recycled(id) {
            let bin = match self.recycle_bin() {
                Some(b) => b,
                None => {
                    let mut g = group_elem("Recycle Bin", RECYCLE_BIN_ICON);
                    g.set_child_text("EnableAutoType", "False");
                    g.set_child_text("EnableSearching", "False");
                    let bin = Group(&g).uuid();
                    self.root_mut().kids.push(g);
                    if let Some(meta) = self.db.doc.child_mut("Meta") {
                        meta.set_child_text("RecycleBinUUID", bin.to_base64());
                        meta.set_child_text("RecycleBinChanged", encode_time(now()));
                    }
                    bin
                }
            };
            return self.move_item(kind, id, bin);
        }
        let gone = self.take(kind, id)?;
        let mut ids = Vec::new();
        collect_ids(&gone, &mut ids);
        let root = self.db.doc.child_mut("Root").unwrap();
        if root.child("DeletedObjects").is_none() {
            root.kids.push(Elem::new("DeletedObjects"));
        }
        let deleted = root.child_mut("DeletedObjects").unwrap();
        for id in ids {
            deleted.kids.push(Elem::with_kids(
                "DeletedObject",
                vec![Elem::with_text("UUID", id), Elem::with_text("DeletionTime", encode_time(now()))],
            ));
        }
        self.drop_unused_binaries();
        Ok(())
    }

    /// Removes attachments that no entry or earlier version has any more, so that what is
    /// deleted for good also leaves the file. The rest is renumbered.
    fn drop_unused_binaries(&mut self) {
        fn each(e: &mut Elem, f: &mut dyn FnMut(&mut String)) {
            if e.name == "Binary" {
                let value = e.child_mut("Value").and_then(|v| v.attrs.iter_mut().find(|a| a.0 == "Ref"));
                value.map(|a| f(&mut a.1));
            }
            e.kids.iter_mut().for_each(|k| each(k, f));
        }
        let mut used = vec![false; self.db.binaries.len()];
        let mut clear = true;
        each(&mut self.db.doc, &mut |r| match r.parse::<usize>().ok().and_then(|i| used.get_mut(i)) {
            Some(u) => *u = true,
            None => clear = false,
        });
        // A reference that makes no sense means the numbers are not to be touched.
        if !clear || used.iter().all(|u| *u) {
            return;
        }
        let mut next = 0;
        let place: Vec<usize> = used.iter().map(|u| (next, next += *u as usize).0).collect();
        each(&mut self.db.doc, &mut |r| *r = place[r.parse::<usize>().unwrap()].to_string());
        let mut keep = used.iter();
        self.db.binaries.retain(|_| *keep.next().unwrap());
    }

    fn take(&mut self, kind: &str, id: Uuid) -> Result<Elem, Error> {
        fn go(g: &mut Elem, kind: &str, id: &str) -> Option<Elem> {
            if let Some(i) = g.kids.iter().position(|k| k.name == kind && k.child_text("UUID") == id) {
                return Some(g.kids.remove(i));
            }
            g.kids.iter_mut().filter(|k| k.name == "Group").find_map(|c| go(c, kind, id))
        }
        go(self.root_mut(), kind, &id.to_base64()).ok_or(Error::NotFound)
    }
}

fn collect_ids(e: &Elem, out: &mut Vec<String>) {
    out.push(e.child_text("UUID").into());
    e.kids.iter().filter(|k| k.name == "Entry" || k.name == "Group").for_each(|k| collect_ids(k, out));
}

fn find<'a>(g: &'a Elem, kind: &str, id: Uuid) -> Option<&'a Elem> {
    let id = id.to_base64();
    fn go<'a>(g: &'a Elem, kind: &str, id: &str) -> Option<&'a Elem> {
        g.kids.iter().find(|k| k.name == kind && k.child_text("UUID") == id).or_else(|| g.kids.iter().filter(|k| k.name == "Group").find_map(|c| go(c, kind, id)))
    }
    go(g, kind, &id)
}

fn find_mut<'a>(g: &'a mut Elem, kind: &str, id: &str) -> Option<&'a mut Elem> {
    if let Some(i) = g.kids.iter().position(|k| k.name == kind && k.child_text("UUID") == id) {
        return g.kids.get_mut(i);
    }
    g.kids.iter_mut().filter(|k| k.name == "Group").find_map(|c| find_mut(c, kind, id))
}

/// Drops the oldest versions beyond the database's limits. Negative limits mean none.
/// Versions are chosen by date, because apps store them in different orders.
fn trim_history(history: &mut Elem, max_items: i64, max_size: i64) {
    fn size(e: &Elem) -> i64 {
        e.text.len() as i64 + e.kids.iter().map(size).sum::<i64>()
    }
    loop {
        let n = history.kids.len() as i64;
        let over = (max_items >= 0 && n > max_items) || (max_size >= 0 && size(history) > max_size);
        if !over || n == 0 {
            return;
        }
        let oldest = (0..history.kids.len()).min_by_key(|&i| (Entry(&history.kids[i]).modified().unwrap_or(i64::MIN), i)).unwrap();
        history.kids.remove(oldest);
    }
}
