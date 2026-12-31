use keeforge_core::{kdbx::Database, store::Store, vault::*, xml::Elem, CompositeKey, Error};
use std::{fs, path::PathBuf};

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn key(password: &str) -> CompositeKey {
    CompositeKey::new(password, None).unwrap()
}
fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("keeforge-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}
fn entry<'a>(v: &'a Vault, title: &str) -> Entry<'a> {
    v.root().all_entries().into_iter().find(|e| e.title() == title).unwrap()
}

#[test]
fn opens_every_fixture_and_round_trips() {
    let files = [
        ("test.kdbx", "testpassword123"),
        ("kitchen-sink.kdbx", "testpassword123"),
        ("foreign-chacha20.kdbx", "foreign-chacha20"),
        ("foreign-twofish.kdbx", "foreign-twofish"),
        ("unknown-inner-header.kdbx", "unknown-inner-header"),
        ("argon2-high-iterations.kdbx", "argon2-high-iterations"),
        ("keepassxc-recycled.kdbx", "keepassxc-recycled"),
    ];
    // Side by side, since their key derivation is slow on purpose.
    std::thread::scope(|s| {
        for (file, password) in files {
            s.spawn(move || {
                let data = fixture(file);
                let v = Vault::read(&data, &key(password)).unwrap_or_else(|e| panic!("{file}: {e}"));
                assert!(!v.root().all_entries().is_empty(), "{file}");
                let again = v.db.write(&key(password)).unwrap();
                assert_ne!(again, data);
                // Unknown header fields are compared inside write(); the salt is meant to differ.
                let back = Database::read(&again, &key(password)).unwrap();
                assert!(back.doc == v.db.doc && back.binaries == v.db.binaries && back.minor == v.db.minor, "{file}");
                assert!(matches!(Vault::read(&data, &key("wrong")), Err(Error::WrongKey)), "{file}");
            });
        }
    });
}

#[test]
fn key_file() {
    let data = fixture("demo-keyfile.kdbx");
    let k = CompositeKey::new("demo", Some(&fixture("demo-keyfile.key"))).unwrap();
    assert_eq!(entry(&Vault::read(&data, &k).unwrap(), "KeyFile Test Entry").password(), "keyfilepass123");
    assert!(matches!(Vault::read(&data, &key("demo")), Err(Error::WrongKey)));
}

#[test]
fn kdbx3_is_read_only() {
    let v = Vault::read(&fixture("legacy-kdbx31.kdbx"), &key("testpassword123")).unwrap();
    assert!(v.is_read_only());
    assert!(v.root().all_entries().iter().any(|e| !e.password().is_empty()));
    assert!(matches!(v.db.write(&key("testpassword123")), Err(Error::ReadOnly)));
}

#[test]
fn damage_is_refused() {
    let good = fixture("test.kdbx");
    let k = key("testpassword123");
    for at in [20, good.len() / 2, good.len() - 60] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert!(Vault::read(&bad, &k).is_err(), "byte {at}");
    }
    for n in [0, 11, 100, good.len() - 1] {
        assert!(Vault::read(&good[..n], &k).is_err(), "cut at {n}");
    }
}

#[test]
fn an_edit_changes_only_its_entry() {
    let v = Vault::read(&fixture("kitchen-sink.kdbx"), &key("testpassword123")).unwrap();
    let e = entry(&v, "Controlled Unknowns");
    let id = e.uuid();
    let mut same = v.clone();
    same.update_entry(id, &EntryDraft::from_entry(&e)).unwrap();
    assert!(same.db == v.db, "an unchanged draft must change nothing");

    let mut d = EntryDraft::from_entry(&e);
    d.password = "new <&> \"pass\"\r\nword é".into();
    d.custom.push(("PIN".into(), "1234".into(), true));
    let mut edited = v.clone();
    edited.update_entry(id, &d).unwrap();
    let back = Vault::read(&edited.db.write(&key("testpassword123")).unwrap(), &key("testpassword123")).unwrap();
    let new = back.entry(id).unwrap();
    assert_eq!(new.password(), d.password);
    assert!(new.is_protected("PIN"));
    assert_eq!(new.history().len(), e.history().len() + 1);
    assert_eq!(new.history().last().unwrap().password(), "roundtrip-pass");
    for part in ["CustomData", "AutoType", "Binary"] {
        assert!(new.0.child(part) == e.0.child(part) && new.0.child(part).is_some(), "{part}");
    }
    // Undo by hand: apart from this entry the trees are identical.
    fn blank(e: &mut Elem, id: &str) {
        if e.name == "Entry" && e.child_text("UUID") == id {
            e.kids.clear();
        }
        e.kids.iter_mut().for_each(|k| blank(k, id));
    }
    let (mut a, mut b) = (v.db.doc.clone(), back.db.doc.clone());
    blank(&mut a, &id.to_base64());
    blank(&mut b, &id.to_base64());
    assert!(a == b);
}

#[test]
fn deleting_recycles_then_removes() {
    let mut v = Vault::read(&fixture("test.kdbx"), &key("testpassword123")).unwrap();
    let id = entry(&v, "Twitter").uuid();
    v.delete("Entry", id).unwrap();
    assert!(v.is_recycled(id));
    assert!(v.search("twitter").is_empty());
    v.delete("Entry", id).unwrap();
    assert!(v.entry(id).is_none());
    let gone = v.db.doc.child("Root").unwrap().child("DeletedObjects").unwrap();
    assert!(gone.kids.iter().any(|d| d.child_text("UUID") == id.to_base64()));
    // A group cannot go into its own subgroup.
    let work = v.root().groups().find(|g| g.name() == "Work").unwrap();
    let (work, internal) = (work.uuid(), work.groups().next().unwrap().uuid());
    assert!(v.move_item("Group", work, internal).is_err());
    v.move_item("Group", internal, v.root().uuid()).unwrap();
}

#[test]
fn history_is_limited() {
    let mut v = Vault::create("x");
    let mut d = EntryDraft { title: "a".into(), ..Default::default() };
    let id = v.add_entry(v.root().uuid(), &d).unwrap();
    for i in 0..15 {
        d.password = i.to_string();
        v.update_entry(id, &d).unwrap();
    }
    let e = v.entry(id).unwrap();
    assert_eq!(e.history().len(), 10);
    assert_eq!(e.history().last().unwrap().password(), "13");
}

#[test]
fn saving_keeps_changes_made_elsewhere() {
    let dir = temp("merge");
    let path = dir.join("vault.kdbx");
    let a = Store::create(&path, "Vault", key("pw")).unwrap();
    let b = Store::open(&path, key("pw")).unwrap();
    let add = |title: &str| {
        let d = EntryDraft { title: title.into(), password: "p".into(), ..Default::default() };
        move |v: &mut Vault| v.add_entry(v.root().uuid(), &d)
    };
    let backups = dir.join("backups");
    let (a, _) = a.commit(Some(&backups), add("from a")).unwrap();
    assert!(b.changed_on_disk());
    let (b, _) = b.commit(Some(&backups), add("from b")).unwrap();
    assert!(a.changed_on_disk());
    let titles: Vec<_> = b.vault.root().entries().map(|e| e.title().to_owned()).collect();
    assert_eq!(titles, ["from a", "from b"]);
    assert_eq!(fs::read_dir(&backups).unwrap().count(), 2);
    // Nothing is left beside the file, and a failed edit does not touch it.
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    let before = fs::read(&path).unwrap();
    assert!(b.commit(None, |v| v.update_entry(Uuid::random(), &EntryDraft::default())).is_err());
    let bad = EntryDraft { title: "\u{1}".into(), ..Default::default() };
    assert!(matches!(b.commit(None, |v| v.add_entry(v.root().uuid(), &bad)), Err(Error::InvalidText)));
    assert_eq!(fs::read(&path).unwrap(), before);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn codes() {
    use keeforge_core::otp::Otp;
    // RFC 6238, appendix B
    let uri = |secret: &str, a: &str| Otp::parse(&format!("otpauth://totp/x?secret={secret}&algorithm={a}&digits=8")).unwrap();
    let s20 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(uri(s20, "SHA1").code_at(59), "94287082");
    assert_eq!(uri(s20, "SHA1").code_at(20_000_000_000), "65353130");
    let s32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    assert_eq!(uri(s32, "SHA256").code_at(59), "46119246");
    assert!(Otp::parse("otpauth://hotp/x?secret=GEZDGNBV").is_none());
    assert!(Otp::parse("not base32!").is_none());
    let v = Vault::read(&fixture("kitchen-sink.kdbx"), &key("testpassword123")).unwrap();
    assert_eq!(entry(&v, "TOTP Login").otp().unwrap().period, 30);
}

#[test]
fn references() {
    use keeforge_core::refs::resolve;
    let mut v = Vault::create("x");
    let root = v.root().uuid();
    let d = EntryDraft { title: "Main".into(), username: "alice".into(), password: "s3cret".into(), ..Default::default() };
    let id = v.add_entry(root, &d).unwrap().to_string().replace('-', "");
    assert_eq!(resolve(&v, &format!("<{{REF:U@I:{id}}}>"), false).unwrap(), "<alice>");
    assert_eq!(resolve(&v, &format!("{{ref:p@i:{id}}}"), false), None);
    assert_eq!(resolve(&v, &format!("{{ref:p@i:{id}}}"), true).unwrap(), "s3cret");
    assert_eq!(resolve(&v, "{REF:U@T:nothing}", true).unwrap(), "{REF:U@T:nothing}");
    let looped = EntryDraft { title: "Loop".into(), username: "{REF:U@T:Loop}{REF:U@T:Loop}".into(), ..Default::default() };
    v.add_entry(root, &looped).unwrap();
    resolve(&v, "{REF:U@T:Loop}", true).unwrap(); // ends
}

#[test]
fn templates() {
    use keeforge_core::template::{label, TEMPLATES};
    // The names KeeForge for Apple devices writes, with * for the protected ones.
    let names = |i: usize| TEMPLATES[i].fields.iter().map(|f| f.name.to_owned() + if f.protected { "*" } else { "" }).collect::<Vec<_>>().join(" ");
    assert_eq!(TEMPLATES.map(|t| t.login), [true, false, false, false, false]);
    assert_eq!(names(0) + &names(4), "");
    assert_eq!(names(1), "CardNumber* CardHolderName Expiry CVV* PIN*");
    assert_eq!(names(2), "AccountHolderName BankName AccountNumber* IBAN* BIC PIN*");
    assert_eq!(names(3), "Name DocumentNumber* IssuingAuthority IssueDate Expiry");
    assert_eq!([label("CardNumber"), label("My Field")], ["Card Number", "My Field"]);

    // A saved card reads back with its order and protection, and its number is not searched.
    let mut v = Vault::create("x");
    let custom: Vec<_> = TEMPLATES[1].fields.iter().map(|f| (f.name.to_owned(), format!("value of {}", f.name), f.protected)).collect();
    let id = v.add_entry(v.root().uuid(), &EntryDraft { title: "Card".into(), custom: custom.clone(), ..Default::default() }).unwrap();
    let v = Vault::read(&v.db.write(&key("pw")).unwrap(), &key("pw")).unwrap();
    assert!(EntryDraft::from_entry(&v.entry(id).unwrap()).custom == custom);
    assert_eq!(v.search("CardHolderName").len(), 1);
    assert!(v.search("CardNumber").is_empty());
}

#[test]
fn recognising_templates() {
    use keeforge_core::template::{recognise, TEMPLATES};
    let mut v = Vault::create("x");
    let mut kind = |d: EntryDraft| {
        let id = v.add_entry(v.root().uuid(), &d).unwrap();
        recognise(&v.entry(id).unwrap())
    };
    let with = |names: &[&str]| EntryDraft { custom: names.iter().map(|n| (n.to_string(), "1".into(), false)).collect(), ..Default::default() };
    for (i, t) in TEMPLATES.iter().enumerate().filter(|t| !t.1.fields.is_empty()) {
        assert_eq!(kind(with(&t.fields.iter().map(|f| f.name).collect::<Vec<_>>())), i);
    }
    assert_eq!([kind(with(&["CVV"])), kind(with(&["PIN", "IBAN"])), kind(with(&["Expiry", "IssueDate"])), kind(with(&["PIN"]))], [1, 2, 3, 1]);
    assert_eq!(kind(EntryDraft { notes: "n".into(), ..Default::default() }), 4);
    assert_eq!([kind(with(&[])), kind(with(&["Something"]))], [0, 0]);
    // Whatever has a part of a login stays one, so that none of it is out of sight.
    assert_eq!(kind(EntryDraft { username: "u".into(), ..with(&["CardNumber"]) }), 0);
    assert_eq!(kind(EntryDraft { password: "p".into(), notes: "n".into(), ..with(&["PIN"]) }), 0);
    assert_eq!(kind(EntryDraft { url: "example.com".into(), ..with(&["PIN"]) }), 0);
    assert_eq!(kind(EntryDraft { otp: Some("GEZDGNBV".into()), ..with(&["PIN"]) }), 0);
    assert_eq!(kind(with(&["PIN", "KP2A_URL"])), 0);
}
