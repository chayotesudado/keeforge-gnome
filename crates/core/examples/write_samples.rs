//! Writes edited copies of the fixtures for `scripts/check-keepassxc.sh`.
use keeforge_core::{store::Store, vault::*, CompositeKey};
use std::path::Path;

fn main() {
    let out = std::env::args().nth(1).expect("a folder to write to");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let draft = EntryDraft {
        title: "Written by KeeForge".into(),
        username: "ünï <user>".into(),
        password: "p&ss \"wörd\" <1>".into(),
        url: "https://example.com/?a=1&b=2".into(),
        notes: "two\nlines".into(),
        ..Default::default()
    };
    let add = |v: &mut Vault| {
        let id = v.add_entry(v.root().uuid(), &draft)?;
        v.add_attachment(id, "file.bin", (0..=255).collect())?;
        let mut newer = draft.clone();
        newer.notes = "changed".into();
        v.update_entry(id, &newer)
    };
    for (name, password) in [("kitchen-sink", "testpassword123"), ("foreign-chacha20", "foreign-chacha20"), ("foreign-twofish", "foreign-twofish"), ("keepassxc-recycled", "keepassxc-recycled")] {
        let path = Path::new(&out).join(format!("{name}.kdbx"));
        std::fs::copy(fixtures.join(format!("{name}.kdbx")), &path).unwrap();
        Store::open(&path, CompositeKey::new(password, None).unwrap()).unwrap().commit(None, add).unwrap();
    }
    let path = Path::new(&out).join("new.kdbx");
    Store::create(&path, "New", CompositeKey::new("new", None).unwrap()).unwrap().commit(None, add).unwrap();
}
