//! Passkeys: the stored form, the signatures, and which site may use which.
use keeforge_core::{passkey::*, vault::*};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};

// Test keys made with OpenSSL. They open nothing.
const ED25519: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEILrcvjJiIi57bg0rLndx56k6QsYZYYQ2PitKtVLtRlTw
-----END PRIVATE KEY-----";
const SEC1: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIGjRQN56GtFH3lz3L8LualxUjWNDR3WM44wNhAAbRxmtoAoGCCqGSM49
AwEHoUQDQgAEiW4sBKGoTGC4ETcF+bmR6Kes5nB5+ohm1tXp7q9eSlM3OHNV9yAI
SDHIcuyb4IyIxcPkyx7r38kzyhBzcqbF5Q==
-----END EC PRIVATE KEY-----";
const ORIGIN: &str = "https://login.example.com";

fn vault_with(fields: &[(&'static str, &str)]) -> (Vault, Uuid) {
    let mut v = Vault::create("x");
    let id = v.add_entry(v.root().uuid(), &EntryDraft { title: "t".into(), ..Default::default() }).unwrap();
    let fields = fields.iter().map(|(k, t)| (*k, t.to_string().into(), false)).collect();
    v.add_passkey(id, &PasskeyFields(fields)).unwrap();
    (v, id)
}

fn signed(a: &Assertion) -> Vec<u8> {
    [&a.auth_data[..], &Sha256::digest(&a.client_data)].concat()
}

#[test]
fn a_new_passkey_signs_in() {
    let made = register("example.com", "ada@example.com", b"user-1", b"challenge one", ORIGIN).unwrap();
    assert_eq!(made.client_data, format!(r#"{{"type":"webauthn.create","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#, encode(b"challenge one")).as_bytes());
    // What the site reads out of the attestation: hash, flags, counter, model, ID, key.
    let d = &made.auth_data;
    assert!(made.attestation.ends_with(d) && made.attestation.len() == d.len() + 30);
    assert_eq!(&d[..32], Sha256::digest("example.com").as_slice());
    assert_eq!((d[32], &d[33..37], &d[37..53], &d[53..55], &d[55..87]), (0x5d, &[0; 4][..], &[0; 16][..], &[0, 32][..], &made.id[..]));
    let key = VerifyingKey::from_public_key_der(&made.public_key).unwrap();
    let point = key.to_sec1_point(false);
    assert_eq!((&d[97..129], &d[132..164]), (&point.x().unwrap()[..], &point.y().unwrap()[..]));

    let mut v = Vault::create("x");
    let id = v.add_entry(v.root().uuid(), &EntryDraft::default()).unwrap();
    v.add_passkey(id, &made.fields).unwrap();
    // One that is there is never replaced.
    assert!(v.add_passkey(id, &made.fields).is_err());
    let e = v.entry(id).unwrap();
    for (name, protected) in [(CREDENTIAL_ID, true), (PRIVATE_KEY, true), (USER_HANDLE, true), (RELYING_PARTY, false), (USERNAME, false)] {
        assert_eq!(e.is_protected(name), protected, "{name}");
    }
    assert_eq!(e.custom_fields().count(), 0);
    let p = Passkey::from_entry(&e).unwrap();
    assert_eq!((p.username, p.user_handle.as_deref(), &p.id), ("ada@example.com", Some(&b"user-1"[..]), &made.id));
    let a = p.sign(b"challenge two", ORIGIN).unwrap();
    assert_eq!((a.auth_data.len(), a.auth_data[32]), (37, 0x1d));
    key.verify(&signed(&a), &Signature::from_der(&a.signature).unwrap()).unwrap();

    // An edit of the entry leaves the passkey alone; removing it leaves the rest.
    let mut draft = EntryDraft::from_entry(&e);
    draft.title = "new".into();
    v.update_entry(id, &draft).unwrap();
    assert!(Passkey::from_entry(&v.entry(id).unwrap()).unwrap().can_sign());
    v.remove_passkey(id).unwrap();
    let e = v.entry(id).unwrap();
    assert!(!e.has_passkey() && e.title() == "new" && e.history().last().unwrap().has_passkey());
}

#[test]
fn passkeys_of_other_apps() {
    let id = encode(&[7; 16]);
    let base = |key: &'static str| vec![(CREDENTIAL_ID, id.as_str()), (PRIVATE_KEY, key), (RELYING_PARTY, "Example.com"), (USERNAME, "u"), (USER_HANDLE, "dXNlcg==")];
    // KeePassXC takes Ed25519 when the site lists it first.
    let (v, e) = vault_with(&base(ED25519));
    let e = v.entry(e).unwrap();
    let p = Passkey::from_entry(&e).unwrap();
    assert!(p.is_for("example.com") && !p.is_for("ample.com"));
    let a = p.sign(b"c", ORIGIN).unwrap();
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let key = ed25519_dalek::SigningKey::from_pkcs8_pem(ED25519).unwrap().verifying_key();
    key.verify_strict(&signed(&a), &ed25519_dalek::Signature::from_slice(&a.signature).unwrap()).unwrap();
    assert_eq!(&a.auth_data[..32], Sha256::digest("example.com").as_slice());

    let (v, e) = vault_with(&base(SEC1));
    assert!(Passkey::from_entry(&v.entry(e).unwrap()).unwrap().can_sign());

    // The backup flags are those the site saw, and a passkey cannot be backed up without being eligible.
    for (be, bs, flags) in [("0", "0", 0x05), ("1", "0", 0x0d), ("true", "True", 0x1d), ("0", "1", 0x05)] {
        let mut f = base(SEC1);
        f.extend([("KPEX_PASSKEY_FLAG_BE", be), ("KPEX_PASSKEY_FLAG_BS", bs)]);
        let (v, e) = vault_with(&f);
        assert_eq!(Passkey::from_entry(&v.entry(e).unwrap()).unwrap().sign(b"c", ORIGIN).unwrap().auth_data[32], flags);
    }
    // Names of Strongbox and older KeePassXC versions.
    let (v, e) = vault_with(&[("KPEX_PASSKEY_GENERATED_USER_ID", &id), (PRIVATE_KEY, SEC1), (RELYING_PARTY, "example.com"), ("KPXC_PASSKEY_USERNAME", "old")]);
    let e = v.entry(e).unwrap();
    assert_eq!(Passkey::from_entry(&e).map(|p| (p.username, p.id)), Some(("old", vec![7; 16])));
    assert_eq!(e.custom_fields().count(), 0);

    // Damage is no crash, and what cannot sign says so.
    let (v, e) = vault_with(&base("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"));
    let e = v.entry(e).unwrap();
    let p = Passkey::from_entry(&e).unwrap();
    assert!(!p.can_sign() && p.sign(b"c", ORIGIN).is_none());
    let (v, e) = vault_with(&[(CREDENTIAL_ID, "!!"), (PRIVATE_KEY, SEC1), (RELYING_PARTY, "example.com")]);
    assert!(Passkey::from_entry(&v.entry(e).unwrap()).is_none());
}

/// The same key however it is laid out, and always as the kind it is.
#[test]
fn layouts_of_a_key() {
    let made = register("example.com", "u", b"u", b"c", ORIGIN).unwrap();
    let public = VerifyingKey::from_public_key_der(&made.public_key).unwrap();
    let pem = made.fields.0.iter().find(|f| f.0 == PRIVATE_KEY).unwrap().1.to_string();
    let sign = |key: &str| {
        let (v, e) = vault_with(&[(CREDENTIAL_ID, "AAAA"), (PRIVATE_KEY, key), (RELYING_PARTY, "example.com")]);
        let e = v.entry(e).unwrap();
        let p = Passkey::from_entry(&e).unwrap();
        (p.sign(b"c", ORIGIN), p.is_rsa())
    };
    let layouts = |pem: &str| {
        let body: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
        let (first, last) = (pem.lines().next().unwrap(), pem.lines().last().unwrap());
        [pem.to_owned(), pem.replace('\n', "\r\n"), pem.replace('\n', " "), pem.replace('\n', "\n  "), pem.replace('\n', "\\n"), format!("\u{feff}{pem}\n\n"),
            format!("{first}\n{body}\n{last}"), format!("{first}{body}{last}"), body.replace('+', "-").replace('/', "_").replace('=', ""), body]
    };
    for key in layouts(&pem) {
        let a = sign(&key).0.unwrap_or_else(|| panic!("not read: {key:?}"));
        public.verify(&signed(&a), &Signature::from_der(&a.signature).unwrap()).unwrap();
    }
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let ed = ed25519_dalek::SigningKey::from_pkcs8_pem(ED25519).unwrap().verifying_key();
    for key in layouts(ED25519) {
        let a = sign(&key).0.unwrap();
        ed.verify_strict(&signed(&a), &ed25519_dalek::Signature::from_slice(&a.signature).unwrap()).unwrap();
    }
    // The bare number, and a wrapping that is not quite right but names the curve.
    let der = decode(&pem.lines().filter(|l| !l.starts_with('-')).collect::<String>().replace('+', "-").replace('/', "_")).unwrap();
    let at = der.windows(2).position(|w| w == [0x04, 0x20]).unwrap();
    for key in [encode(&der[at + 2..at + 34]), encode(&[&der[..], &[0, 0]].concat())] {
        let a = sign(&key).0.unwrap();
        public.verify(&signed(&a), &Signature::from_der(&a.signature).unwrap()).unwrap();
    }
    // An Ed25519 key in a wrong wrapping is not taken for the other kind, and RSA is named.
    let ed_der = decode(&ED25519.lines().nth(1).unwrap().replace('+', "-").replace('/', "_")).unwrap();
    assert!(sign(&encode(&[&ed_der[..], &[0, 0]].concat())).0.is_none());
    let rsa = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
    assert!(matches!(sign(&encode(&rsa)), (None, true)) && !sign(&pem).1);
}

#[test]
fn relying_parties() {
    for (origin, wanted, expected) in [
        ("https://example.com", None, Some("example.com")),
        ("https://login.example.com:8443", None, Some("login.example.com")),
        ("https://www.example.com", None, Some("www.example.com")),
        ("https://www.example.com", Some("example.com"), Some("example.com")),
        ("https://a.b.example.com", Some("b.example.com"), Some("b.example.com")),
        ("https://a.example.com", Some("EXAMPLE.com"), Some("example.com")),
        ("https://example.co.uk", Some("example.co.uk"), Some("example.co.uk")),
        ("http://localhost:8080", None, Some("localhost")),
        ("http://localhost:8080", Some("localhost"), Some("localhost")),
        // Another site, a child, a look-alike, a public suffix, nothing.
        ("https://example.com", Some("other.com"), None),
        ("https://example.com", Some("login.example.com"), None),
        ("https://notexample.com", Some("example.com"), None),
        ("https://example.com", Some("com"), None),
        ("https://example.co.uk", Some("co.uk"), None),
        ("https://me.github.io", Some("github.io"), None),
        ("https://github.io", None, None),
        ("https://example.com", Some(""), None),
        ("https://example.com", Some(".example.com"), None),
        ("https://example.com", Some("example.com."), None),
        ("https://example.com", Some("https://example.com"), None),
        ("https://192.168.1.1", None, None),
        ("https://1.168.1.1", Some("168.1.1"), None),
        ("https://[::1]", None, None),
        ("http://127.0.0.1", None, None),
        ("http://example.com", None, None),
        ("https://user@example.com", None, None),
        ("null", None, None),
        ("https://example.com/", None, None),
        ("https://example.com\"", None, None),
    ] {
        assert_eq!(relying_party_for(origin, wanted).as_deref(), expected, "{origin} {wanted:?}");
    }
}
