//! Damaged and hostile input: nothing here may panic, hang or lose data.
use keeforge_core::{bridge::{handler::*, sanitized}, otp::Otp, refs, sites::*, store::Store, vault::*, xml::Elem, CompositeKey};
use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
use std::{fs, path::PathBuf, sync::{mpsc, Arc, Mutex}, time::{Duration, Instant}};

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn key(password: &str) -> CompositeKey {
    CompositeKey::new(password, None).unwrap()
}
fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("keeforge-hostile-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}
fn draft(title: &str) -> EntryDraft {
    EntryDraft { title: title.into(), password: "p".into(), ..Default::default() }
}
/// Fails instead of hanging the whole run.
fn within<T: Send + 'static>(seconds: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || send.send(f()));
    receive.recv_timeout(Duration::from_secs(seconds)).expect("it hung or panicked")
}
/// How long each fuzz test runs: `KEEFORGE_FUZZ=60 cargo test` for a long one.
fn fuzz(seed: u64, mut round: impl FnMut(&mut StdRng)) {
    let seconds = std::env::var("KEEFORGE_FUZZ").ok().and_then(|s| s.parse().ok()).unwrap_or(2);
    let (end, mut n) = (Instant::now() + Duration::from_secs(seconds), 0u64);
    while Instant::now() < end {
        round(&mut StdRng::seed_from_u64(seed << 40 | n));
        n += 1;
    }
    println!("{n} rounds");
}
fn mutate(r: &mut StdRng, data: &[u8], tokens: &[&str]) -> Vec<u8> {
    let mut d = data.to_vec();
    for _ in 0..r.gen_range(1..6) {
        let at = r.gen_range(0..=d.len());
        match r.gen_range(0..6) {
            0 if at < d.len() => d[at] = r.gen(),
            1 if at < d.len() => d[at] ^= 1 << r.gen_range(0..8),
            2 => d.truncate(at),
            3 => {
                let end = (at + r.gen_range(0..40)).min(d.len());
                let piece = d[at..end].to_vec();
                let to = r.gen_range(0..=d.len());
                d.splice(to..to, piece);
            }
            4 => drop(d.drain(at..(at + r.gen_range(0..40)).min(d.len()))),
            _ => {
                let t = tokens.choose(r).unwrap_or(&"");
                d.splice(at..at, t.bytes());
            }
        }
    }
    d
}

// Saving

#[test]
fn a_crash_does_not_block_later_saves() {
    let dir = temp("stale");
    let path = dir.join("v.kdbx");
    let s = Store::create(&path, "V", key("pw")).unwrap();
    // What a run that died while saving leaves. In a Flatpak every run has the same process ID.
    fs::write(dir.join(format!(".v.kdbx.{}.tmp", std::process::id())), "half").unwrap();
    s.commit(None, |v| v.add_entry(v.root().uuid(), &draft("a"))).unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_read_only_file_stays_as_it_is() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp("readonly");
    let path = dir.join("v.kdbx");
    let s = Store::create(&path, "V", key("pw")).unwrap();
    let before = fs::read(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(s.commit(None, |v| v.add_entry(v.root().uuid(), &draft("a"))).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn long_file_names_can_be_saved() {
    let dir = temp("long");
    let path = dir.join(format!("{}é.kdbx", "x".repeat(248)));
    let s = Store::create(&path, "V", key("pw")).unwrap();
    s.commit(Some(&dir.join("b")), |v| v.add_entry(v.root().uuid(), &draft("a"))).unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn two_saves_at_once_lose_nothing() {
    let dir = temp("race");
    let path = dir.join("v.kdbx");
    Store::create(&path, "V", key("pw")).unwrap();
    let saved: usize = std::thread::scope(|s| {
        let all: Vec<_> = (0..4).map(|t| {
            let path = &path;
            s.spawn(move || {
                let mut store = Store::open(path, key("pw")).unwrap();
                let mut n = 0;
                for i in 0..4 {
                    // A refusal is fine: the user is told. Silence is not.
                    if let Ok((new, _)) = store.commit(None, |v| v.add_entry(v.root().uuid(), &draft(&format!("{t}-{i}")))) {
                        store = new;
                        n += 1;
                    }
                }
                n
            })
        }).collect();
        all.into_iter().map(|t| t.join().unwrap()).sum()
    });
    let found = Store::open(&path, key("pw")).unwrap().vault.root().entries().count();
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(found, saved);
}

#[test]
fn deleted_attachments_leave_the_file() {
    let mut v = Vault::create("V");
    let root = v.root().uuid();
    let (a, b) = (v.add_entry(root, &draft("a")).unwrap(), v.add_entry(root, &draft("b")).unwrap());
    v.add_attachment(a, "a.txt", b"first secret".to_vec()).unwrap();
    v.add_attachment(b, "b.txt", b"second".to_vec()).unwrap();
    v.delete("Entry", a).unwrap();
    assert_eq!(v.db.binaries.len(), 2, "still in the recycle bin");
    v.delete("Entry", a).unwrap();
    assert_eq!(v.db.binaries.len(), 1);
    let (_, index) = v.entry(b).unwrap().attachments()[0];
    assert_eq!(v.attachment(index), Some(b"second".as_slice()));
}

// Trees no KeePass program writes

fn read_back(v: &Vault) -> Vault {
    Vault::read(&v.db.write(&key("pw")).unwrap(), &key("pw")).unwrap()
}

#[test]
fn repeated_ids_do_not_hang() {
    let mut v = Vault::create("V");
    let root = v.root().uuid();
    let group = v.add_group(root, "g").unwrap();
    let inner = v.add_group(group, "inner").unwrap();
    let e = v.add_entry(inner, &draft("e")).unwrap();
    v.db.doc.visit_mut(&mut |x| {
        if x.name == "Group" {
            x.set_child_text("UUID", root.to_base64());
        }
        Ok(())
    }).unwrap();
    v.db.doc.child_mut("Meta").unwrap().set_child_text("RecycleBinUUID", Uuid::random().to_base64());
    within(10, move || {
        let mut v = read_back(&v);
        v.is_recycled(e);
        v.is_within(root, Uuid::random());
        let _ = v.move_item("Group", root, root);
        let _ = v.delete("Group", root);
        let _ = v.delete("Entry", e);
    });
}

const TREE: &[&str] = &["<Group>", "</Group>", "<Entry>", "<UUID>", "<UUID/>", "<Times>", "<ExpiryTime>9999999999999999-99-99T99:99:99Z</ExpiryTime>", "<Expires>True</Expires>",
    "<LastModificationTime>////////fw==</LastModificationTime>", "<String><Key>URL</Key><Value>", "Protected=\"True\"", " a=\"1&#10;2\t3&#13;\"", "&#0;", "&#x110000;", "&lol;", "<![CDATA[", "]]>", "<!--", "<?x", "<!DOCTYPE a>",
    "{REF:P@I:", "{REF:U@T:a}", "<HistoryMaxItems>-9223372036854775808</HistoryMaxItems>", "<HistoryMaxSize>0</HistoryMaxSize>", "\u{202e}", "\u{0}"];

/// Everything the app does with an open vault.
fn exercise(v: &Vault, r: &mut StdRng) {
    let mut v = v.clone();
    v.search("a e");
    v.recycle_bin();
    let ids: Vec<_> = v.root().all_entries().iter().map(|e| e.uuid()).collect();
    for e in v.root().all_entries() {
        (e.modified(), e.created(), e.is_expired(), e.tags(), e.urls(), e.attachments(), e.has_passkey());
        keeforge_core::passkey::Passkey::from_entry(&e).map(|p| p.sign(b"c", "https://example.com").is_some());
        e.otp().map(|o| (o.code(), o.seconds_left()));
        refs::resolve(&v, e.username(), false);
        refs::resolve(&v, e.password(), true);
        e.history().iter().for_each(|h| { h.modified(); });
    }
    let registry: Registry = Arc::new(Mutex::new(vec![OpenDatabase { id: Uuid::random(), name: v.name().into(), vault: Some(Arc::new(v.clone())), fill: true, busy: false }]));
    let _ = Handler::new(registry, "1").handle(br#"{"id":1,"type":"matches","origin":"https://example.com"}"#, &String::new);
    let root = v.root().uuid();
    for id in ids.into_iter().take(4) {
        let mut d = EntryDraft::from_entry(&v.entry(id).unwrap_or(Entry(&Elem::new("Entry"))));
        d.notes += "x";
        let _ = v.update_entry(id, &d);
        let _ = v.add_attachment(id, "a", vec![1]);
        let _ = v.move_item("Entry", id, root);
        let _ = v.delete("Entry", id);
        if r.gen() {
            let _ = v.delete("Entry", id);
        }
    }
    let g = v.root().groups().next().map(|g| g.uuid());
    let _ = g.map(|g| (v.rename_group(g, "n"), v.delete("Group", g), v.delete("Group", g)));
}

#[test]
fn fuzz_trees() {
    let mut seeds: Vec<Vec<u8>> = vec![];
    for (f, p) in [("kitchen-sink.kdbx", "testpassword123"), ("test.kdbx", "testpassword123"), ("legacy-kdbx31.kdbx", "testpassword123")] {
        let mut xml = String::new();
        Vault::read(&fixture(f), &key(p)).unwrap().db.doc.write(&mut xml, &mut |s| s.into()).unwrap();
        seeds.push(xml.into_bytes());
    }
    let empty = Vault::create("x");
    fuzz(1, |r| {
        let seed = seeds.choose(r).unwrap();
        let data = mutate(r, seed, TREE);
        let Ok(doc) = Elem::parse(&data) else { return };
        // What was read is written back the same, whatever it was.
        let mut out = String::new();
        if doc.write(&mut out, &mut |s| { let mut o = String::new(); Elem::with_text("a", s).write(&mut o, &mut |s| s.into()).map(|_| o.strip_prefix("<a>").and_then(|o| o.strip_suffix("</a>")).unwrap_or("").to_owned()).unwrap_or_default() }).is_ok() {
            if let Ok(again) = Elem::parse(out.as_bytes()) {
                assert!(again == doc, "{}", String::from_utf8_lossy(&data));
            }
        }
        if doc.name == "KeePassFile" && doc.child("Root").and_then(|x| x.child("Group")).is_some() {
            let mut v = empty.clone();
            v.db.doc = doc;
            exercise(&v, r);
        }
    });
}

#[test]
fn deep_and_wide_trees() {
    assert!(Elem::parse("<a>".repeat(1_000_000).as_bytes()).is_err());
    assert!(Elem::parse(format!("{}{}", "<a>".repeat(200), "</a>".repeat(200)).as_bytes()).is_ok());
    let bomb = format!("<!DOCTYPE a [<!ENTITY b \"{}\">]><a>&b;</a>", "x".repeat(100));
    assert!(Elem::parse(bomb.as_bytes()).is_err());
}

#[test]
fn absurd_dates() {
    for text in ["9999999999999999-99-99T99:99:99Z", "-1-01-01T00:00:00Z", "2024-9223372036854775807-01T00:00:00Z", "//////////8=", "AAAAAAAAAIA=", "", "x"] {
        let times = Elem::with_kids("Times", vec![Elem::with_text("Expires", "True"), Elem::with_text("ExpiryTime", text)]);
        Entry(&Elem::with_kids("Entry", vec![times])).is_expired();
    }
}

// Files

#[test]
fn fuzz_files() {
    let good: Vec<_> = [("test.kdbx", "testpassword123"), ("legacy-kdbx31.kdbx", "testpassword123"), ("foreign-chacha20.kdbx", "foreign-chacha20")].iter().map(|(f, p)| (fixture(f), key(p))).collect();
    fuzz(2, |r| {
        let (data, key) = good.choose(r).unwrap();
        // KDBX 3 has no header checksum before the slow part, so damage to its rounds is left out.
        let bad = mutate(r, data, &["\u{0}\u{0}\u{0}\u{0}"]);
        if data[10] == 3 && bad.get(..250) != data.get(..250) {
            return;
        }
        if bad != *data {
            assert!(Vault::read(&bad, key).is_err() || data[10] == 3);
        }
    });
}

#[test]
fn fuzz_key_files_and_codes() {
    let xml = br#"<?xml version="1.0"?><KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="A7E6CB8E">0011 2233 4455 6677 8899 AABB CCDD EEFF 0011 2233 4455 6677 8899 AABB CCDD EEFF</Data></Key></KeyFile>"#;
    let uri = b"otpauth://totp/a:b?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&algorithm=SHA256&encoder=steam";
    let tokens = &["%", "%f", "%é", "=", "&", "period=0", "digits=99999999999", "key=", "é", "<Data>"];
    fuzz(3, |r| {
        let _ = CompositeKey::new("", Some(&mutate(r, xml, tokens)));
        let text = String::from_utf8_lossy(&mutate(r, uri, tokens)).into_owned();
        if let Some(o) = Otp::parse(&text) {
            for t in [0, 59, u64::MAX] {
                o.code_at(t);
            }
        }
        for field in ["TOTP Seed", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base32", "TimeOtp-Secret-Base64"] {
            let e = Elem::with_kids("Entry", vec![Elem::with_kids("String", vec![Elem::with_text("Key", field), Elem::with_text("Value", text.as_str())])]);
            Entry(&e).otp().map(|o| o.code());
        }
    });
}

// What browsers and pages send

#[test]
fn fuzz_addresses_and_requests() {
    let mut v = Vault::create("V");
    let mut d = draft("Bank");
    (d.username, d.url) = ("alice".into(), "https://bank.example".into());
    let id = v.add_entry(v.root().uuid(), &d).unwrap();
    let db = Uuid::random();
    let registry: Registry = Arc::new(Mutex::new(vec![OpenDatabase { id: db, name: "V".into(), vault: Some(Arc::new(v)), fill: true, busy: false }]));
    let requests = [
        r#"{"id":1,"type":"matches","origin":"https://bank.example"}"#.to_owned(),
        format!(r#"{{"id":2,"type":"credential","entry":"{id}","db":"{db}","origin":"https://bank.example","totp":false}}"#),
        format!(r#"{{"id":3,"type":"reveal","entry":"{id}","db":"{db}"}}"#),
        r#"{"id":4,"type":"save","origin":"https://new.example","username":"u","password":"p"}"#.into(),
        r#"{"id":5,"type":"generate","origin":"https://new.example"}"#.into(),
        format!(r#"{{"id":6,"type":"unlock","db":"{db}"}}"#),
    ];
    let tokens = &["https://", "http://", "@", "bank.example", "\\\\", "%2e", ":", "[::1]", ".", "\u{3002}", "xn--", "\\u0000", "\\ud800", "null", "-1", "1e99", "{", "[[[[", "www.", "co.uk", "/", "?", "#", " "];
    fuzz(4, |r| {
        let mut h = Handler::new(registry.clone(), "1");
        if r.gen() {
            let _ = h.handle(requests[0].as_bytes(), &String::new);
        }
        for _ in 0..3 {
            let request = requests.choose(r).unwrap();
            let body = mutate(r, request.as_bytes(), tokens);
            if let Ok(Outcome::Reply(reply)) = h.handle(&body, &String::new) {
                // The password only ever goes to the bank's own site.
                if reply.to_string().contains("alice") {
                    let origin = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["origin"].as_str().unwrap().to_ascii_lowercase();
                    let host = origin.strip_prefix("https://").unwrap().split(':').next().unwrap().trim_end_matches('.').to_owned();
                    assert!(host == "bank.example" || host.ends_with(".bank.example"), "{origin}");
                }
            }
        }
        let address = String::from_utf8_lossy(&mutate(r, b"https://user@www.bank.example:443/a?b#c", tokens)).into_owned();
        // (One `www.` is left out, so a host that keeps another is not.)
        if let Some(h) = SiteHost::parse(&address).filter(|h| !h.0.starts_with("www.")) {
            // Comparing is stable: a host is its own host.
            assert_eq!(SiteHost::parse(&if h.0.contains(':') { format!("[{}]", h.0) } else { h.0.clone() }), Some(h), "{address:?}");
        }
        assert!(sanitized(&address).chars().all(|c| !c.is_control()));
    });
}
