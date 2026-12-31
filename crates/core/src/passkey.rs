//! Passkeys (WebAuthn credentials) stored in an entry, in the fields KeePassXC and KeeForge for
//! Apple devices use. New ones are ES256; Ed25519 keys made by other apps can sign in too.
use crate::{
    sites::{registrable_domain, valid_origin, SiteHost},
    vault::Entry,
};
use base64::{
    alphabet,
    engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig},
    Engine,
};
use p256::{
    ecdsa::signature::Signer,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding},
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
pub const PRIVATE_KEY: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
pub const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
pub const USERNAME: &str = "KPEX_PASSKEY_USERNAME";
pub const USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
const BACKUP_ELIGIBLE: &str = "KPEX_PASSKEY_FLAG_BE";
const BACKED_UP: &str = "KPEX_PASSKEY_FLAG_BS";
/// Names that Strongbox and older versions of KeePassXC wrote.
const OLD_CREDENTIAL_ID: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
const OLD_USERNAME: &str = "KPXC_PASSKEY_USERNAME";

pub const ES256: i64 = -7;

// Authenticator data flags.
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const ELIGIBLE: u8 = 0x08;
const BACKED: u8 = 0x10;
const ATTESTED: u8 = 0x40;

/// Base64url without padding; reading also takes padded text, which some apps store.
const B64URL: GeneralPurpose =
    GeneralPurpose::new(&alphabet::URL_SAFE, GeneralPurposeConfig::new().with_encode_padding(false).with_decode_padding_mode(DecodePaddingMode::Indifferent));

pub fn encode(data: &[u8]) -> String {
    B64URL.encode(data)
}
pub fn decode(text: &str) -> Option<Vec<u8>> {
    B64URL.decode(text).ok()
}

pub fn is_passkey_field(name: &str) -> bool {
    name.starts_with("KPEX_PASSKEY_") || name == OLD_USERNAME
}

/// The readable part of an entry's passkey. The private key is only looked at to sign.
pub struct Passkey<'a> {
    pub id: Vec<u8>,
    pub relying_party: &'a str,
    pub username: &'a str,
    pub user_handle: Option<Vec<u8>>,
    key: &'a str,
    flags: u8,
}

enum Key {
    Es256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

/// The bytes of a key. Apps differ in line breaks, headers and alphabet, and a text field may have
/// lost its breaks, so only the Base64 itself counts.
fn key_bytes(pem: &str) -> Option<Zeroizing<Vec<u8>>> {
    let pem = Zeroizing::new(pem.replace("\\r", "").replace("\\n", ""));
    let mut body = Zeroizing::new(String::with_capacity(pem.len()));
    for part in pem.split("-----").filter(|p| !p.starts_with("BEGIN ") && !p.starts_with("END ")) {
        body.extend(part.chars().filter(char::is_ascii_graphic).map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        }));
    }
    decode(&body).map(Zeroizing::new)
}

fn read_key(pem: &str) -> Option<Key> {
    let der = key_bytes(pem)?;
    if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(&der) {
        return Some(Key::Es256(k));
    }
    if let Ok(k) = p256::SecretKey::from_sec1_der(&der) {
        return Some(Key::Es256(k.into()));
    }
    if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_der(&der) {
        return Some(Key::Ed25519(k));
    }
    // KeeForge for Apple devices takes the bare number too, and one in an unusual wrapping. The
    // latter only with the name of the curve, or a key of another kind could be taken for this.
    if der.len() == 32 {
        return p256::ecdsa::SigningKey::from_slice(&der).ok().map(Key::Es256);
    }
    if !contains(&der, &P256_NAME) {
        return None;
    }
    der.windows(34).rev().filter(|w| w.starts_with(&[0x04, 0x20])).find_map(|w| p256::ecdsa::SigningKey::from_slice(&w[2..]).ok()).map(Key::Es256)
}

// Object identifiers, as they are written in a key.
const P256_NAME: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const RSA_NAME: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

fn contains(data: &[u8], part: &[u8]) -> bool {
    data.windows(part.len()).any(|w| w == part)
}

impl<'a> Passkey<'a> {
    /// `None` when the entry has no passkey or an incomplete one.
    pub fn from_entry(e: &Entry<'a>) -> Option<Self> {
        let first = |names: [&str; 2]| names.iter().map(|n| e.get(n)).find(|v| !v.is_empty());
        let (key, relying_party) = (e.get(PRIVATE_KEY), e.get(RELYING_PARTY));
        let id = decode(first([CREDENTIAL_ID, OLD_CREDENTIAL_ID])?).filter(|id| !id.is_empty())?;
        if key.is_empty() || relying_party.is_empty() {
            return None;
        }
        // A site may refuse a sign-in whose flags differ from those it saw at registration.
        let on = |name: &str| e.field(name).map_or(true, |f| f.value == "1" || f.value.eq_ignore_ascii_case("true"));
        let eligible = on(BACKUP_ELIGIBLE);
        Some(Passkey {
            id,
            relying_party,
            username: first([USERNAME, OLD_USERNAME]).unwrap_or(""),
            user_handle: decode(e.get(USER_HANDLE)).filter(|h| !h.is_empty()),
            key,
            // Backed up without being eligible is not allowed.
            flags: if eligible { ELIGIBLE } else { 0 } | if eligible && on(BACKED_UP) { BACKED } else { 0 },
        })
    }

    pub fn is_for(&self, relying_party: &str) -> bool {
        self.relying_party.eq_ignore_ascii_case(relying_party)
    }
    /// Whether the key is of a kind this app can sign with.
    pub fn can_sign(&self) -> bool {
        read_key(self.key).is_some()
    }
    pub fn is_rsa(&self) -> bool {
        key_bytes(self.key).is_some_and(|der| contains(&der, &RSA_NAME))
    }

    pub fn sign(&self, challenge: &[u8], origin: &str) -> Option<Assertion> {
        let client_data = client_data("webauthn.get", challenge, origin);
        let auth_data = authenticator_data(&self.relying_party.to_ascii_lowercase(), USER_PRESENT | USER_VERIFIED | self.flags);
        let signed = [&auth_data[..], &Sha256::digest(&client_data)].concat();
        let signature = match read_key(self.key)? {
            Key::Es256(k) => {
                let s: p256::ecdsa::Signature = k.try_sign(&signed).ok()?;
                s.to_der().as_bytes().to_vec()
            }
            Key::Ed25519(k) => k.sign(&signed).to_bytes().to_vec(),
        };
        Some(Assertion { client_data, auth_data, signature })
    }
}

pub struct Assertion {
    pub client_data: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A new passkey: what the website gets, and what is stored.
pub struct Registration {
    pub id: Vec<u8>,
    pub client_data: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub attestation: Vec<u8>,
    /// SubjectPublicKeyInfo, DER.
    pub public_key: Vec<u8>,
    pub fields: PasskeyFields,
}

/// The fields to store: name, value, protected.
pub struct PasskeyFields(pub Vec<(&'static str, Zeroizing<String>, bool)>);

pub fn register(relying_party: &str, username: &str, user_handle: &[u8], challenge: &[u8], origin: &str) -> Option<Registration> {
    // Random bytes are a valid key unless they are zero or too large, which is all but impossible.
    let key = loop {
        let mut bytes = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(bytes.as_mut_slice());
        if let Ok(k) = p256::SecretKey::from_slice(bytes.as_slice()) {
            break k;
        }
    };
    let mut id = vec![0; 32];
    OsRng.fill_bytes(&mut id);
    let pem = key.to_pkcs8_pem(LineEnding::LF).ok()?;
    let public = key.public_key();

    let mut auth_data = authenticator_data(relying_party, USER_PRESENT | USER_VERIFIED | ELIGIBLE | BACKED | ATTESTED);
    // No model number: this app has none of its own, and "none" attestation proves nothing anyway.
    auth_data.extend([0; 16]);
    auth_data.extend((id.len() as u16).to_be_bytes());
    auth_data.extend(&id);
    // COSE key, in canonical order: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    let point = p256::ecdsa::VerifyingKey::from(&public).to_sec1_point(false);
    auth_data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    auth_data.extend(point.x()?);
    auth_data.extend([0x22, 0x58, 0x20]);
    auth_data.extend(point.y()?);

    // {"fmt": "none", "attStmt": {}, "authData": bytes}. The bytes are always 164 long.
    let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
    attestation.push(u8::try_from(auth_data.len()).ok()?);
    attestation.extend(&auth_data);

    let text = |s: &str| Zeroizing::new(s.to_owned());
    let fields = PasskeyFields(vec![
        (USERNAME, text(username), false),
        (CREDENTIAL_ID, encode(&id).into(), true),
        (PRIVATE_KEY, text(&pem), true),
        (RELYING_PARTY, text(relying_party), false),
        (USER_HANDLE, encode(user_handle).into(), true),
        (BACKUP_ELIGIBLE, text("1"), false),
        (BACKED_UP, text("1"), false),
    ]);
    Some(Registration {
        id,
        client_data: client_data("webauthn.create", challenge, origin),
        auth_data,
        attestation,
        public_key: public.to_public_key_der().ok()?.as_bytes().to_vec(),
        fields,
    })
}

fn authenticator_data(relying_party: &str, flags: u8) -> Vec<u8> {
    let mut data = Sha256::digest(relying_party).to_vec();
    data.push(flags);
    data.extend([0; 4]); // synced passkeys have no counter
    data
}

/// Built here, not taken from the browser, so that a signature is only ever over the origin that
/// was checked. The members are in the order the standard fixes; an origin that passed
/// `valid_origin` holds nothing that JSON would escape.
fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
    format!(r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#, encode(challenge)).into_bytes()
}

/// The relying party a page may use: its own host, or a parent domain that is not a public suffix.
pub fn relying_party_for(origin: &str, wanted: Option<&str>) -> Option<String> {
    if !valid_origin(origin) {
        return None;
    }
    let authority = origin.split_once("://")?.1;
    // An address, unlike a name, can never be one.
    let host = authority.split(':').next().filter(|_| !authority.starts_with('['))?.to_ascii_lowercase();
    // The same strict reading of names as elsewhere, which `www.` does not matter to.
    SiteHost::parse(origin)?;
    let domain = registrable_domain(&host);
    if domain.is_none() && host != "localhost" {
        return None;
    }
    let wanted = wanted.map_or(host.clone(), str::to_ascii_lowercase);
    let parent = || {
        let below = host.strip_suffix(&wanted).is_some_and(|rest| rest.ends_with('.'));
        below && domain.is_some_and(|d| wanted == d || wanted.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
    };
    (wanted == host || parent()).then_some(wanted)
}
