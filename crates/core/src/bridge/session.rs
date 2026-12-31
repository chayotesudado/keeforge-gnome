//! One connection's cryptography and message order: pairing, handshake, sealed messages.
use super::sanitized;
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub type Key = [u8; 32];

pub fn client_id(public: &Key) -> String {
    Sha256::digest(public)[..16].iter().map(|b| format!("{b:02x}")).collect()
}
fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}
pub fn commitment(client: &Key, ephemeral: &Key, nonce: &Key) -> Key {
    hash(&[client, ephemeral, nonce])
}
pub fn pairing_code(client: &Key, app: &Key, client_eph: &Key, app_eph: &Key) -> String {
    let d = hash(&[b"KeeForge browser pairing v1", client, app, client_eph, app_eph]);
    format!("{:06}", u32::from_be_bytes(d[..4].try_into().unwrap()) % 1_000_000)
}
/// The keys for client-to-server and server-to-client. `None` when a peer key is a low-order point.
pub fn server_keys(app: &StaticSecret, eph: &StaticSecret, client: &Key, client_eph: &Key) -> Option<(Zeroizing<Key>, Zeroizing<Key>)> {
    let (c, ec) = (PublicKey::from(*client), PublicKey::from(*client_eph));
    let shared = [eph.diffie_hellman(&ec), eph.diffie_hellman(&c), app.diffie_hellman(&ec)];
    if shared.iter().any(|s| !s.was_contributory()) {
        return None;
    }
    let mut ikm = Zeroizing::new([0u8; 96]);
    shared.iter().zip(ikm.chunks_mut(32)).for_each(|(s, out)| out.copy_from_slice(s.as_bytes()));
    let salt = hash(&[b"KeeForge browser bridge v1", client_eph, PublicKey::from(eph).as_bytes(), client, PublicKey::from(app).as_bytes()]);
    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm.as_slice());
    let key = |info: &[u8]| {
        let mut k = Zeroizing::new([0; 32]);
        hk.expand(info, k.as_mut_slice()).unwrap();
        k
    };
    Some((key(b"c2s"), key(b"s2c")))
}

struct Cipher {
    receive: Aes256Gcm,
    send: Aes256Gcm,
    next_receive: u64,
    next_send: u64,
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    UnsupportedVersion,
    BadRequest,
    Unpaired,
    BadHandshake,
    PairingDeclined,
    PairingBusy,
    Disabled,
}
impl Fault {
    pub fn frame(self) -> Value {
        let code = match self {
            Fault::UnsupportedVersion => "unsupported-version",
            Fault::BadRequest => "bad-request",
            Fault::Unpaired => "unpaired",
            Fault::BadHandshake => "bad-handshake",
            Fault::PairingDeclined => "pairing-declined",
            Fault::PairingBusy => "pairing-busy",
            Fault::Disabled => "disabled",
        };
        json!({"v": 1, "t": "error", "code": code})
    }
}

enum State {
    Fresh,
    Committed { commit: Key, name: String, eph: StaticSecret },
    Awaiting { client: Key, name: String },
    Paired { client: Key },
    Established(Cipher),
}

pub enum Step {
    Send(Value),
    /// Ask the user to compare the code.
    AskPairing { name: String, code: String },
    /// Send the frame; the browser is now in session.
    Established { client: String, reply: Value },
    /// The plaintext of one request.
    Request(Zeroizing<Vec<u8>>),
}

/// What a session needs from the outside.
pub trait Host {
    fn lookup(&self, client: &str) -> Option<Key>;
    /// Takes the app's only pairing slot, or refuses.
    fn admit_pairing(&self) -> bool;
}

pub struct Session {
    app: StaticSecret,
    version: String,
    state: State,
    ephemeral: fn() -> StaticSecret,
}

fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str, Fault> {
    v.get(name).and_then(Value::as_str).ok_or(Fault::BadRequest)
}
fn binary(v: &Value, name: &str) -> Result<Vec<u8>, Fault> {
    let s = text(v, name)?;
    B64.decode(s).ok().filter(|b| B64.encode(b) == s).ok_or(Fault::BadRequest)
}
fn key(v: &Value, name: &str) -> Result<Key, Fault> {
    binary(v, name)?.try_into().map_err(|_| Fault::BadRequest)
}
fn random_secret() -> StaticSecret {
    StaticSecret::random_from_rng(rand::rngs::OsRng)
}

impl Session {
    pub fn new(app: StaticSecret, version: &str) -> Self {
        Session { app, version: version.into(), state: State::Fresh, ephemeral: random_secret }
    }
    /// For the shared test vectors, which fix the ephemeral key.
    pub fn with_ephemeral(app: StaticSecret, version: &str, ephemeral: fn() -> StaticSecret) -> Self {
        Session { ephemeral, ..Session::new(app, version) }
    }
    pub fn is_established(&self) -> bool {
        matches!(self.state, State::Established(_))
    }
    /// The point from which a deadline runs: before the first message and after a commitment.
    pub fn is_waiting_for_peer(&self) -> bool {
        matches!(self.state, State::Fresh | State::Committed { .. })
    }

    pub fn receive(&mut self, payload: &[u8], host: &dyn Host) -> Result<Step, Fault> {
        let v: Value = serde_json::from_slice(payload).map_err(|_| Fault::BadRequest)?;
        match v.get("v") {
            Some(n) if n.as_i64() == Some(1) => {}
            Some(n) if n.is_number() => return Err(Fault::UnsupportedVersion),
            _ => return Err(Fault::BadRequest),
        }
        let kind = text(&v, "t")?;
        // Checked by reference first, so an out-of-order message leaves no half-changed state.
        match (kind, &mut self.state) {
            ("pair-commit", State::Fresh) => {
                let (commit, name) = (key(&v, "commit")?, text(&v, "name")?);
                if name.chars().count() > 64 {
                    return Err(Fault::BadRequest);
                }
                if !host.admit_pairing() {
                    return Err(Fault::PairingBusy);
                }
                let eph = (self.ephemeral)();
                let reply = json!({"v": 1, "t": "pair-key",
                    "pub": B64.encode(PublicKey::from(&self.app)), "eph": B64.encode(PublicKey::from(&eph))});
                self.state = State::Committed { commit, name: sanitized(name), eph };
                Ok(Step::Send(reply))
            }
            ("pair-reveal", State::Committed { commit, name, eph }) => {
                let (client, client_eph, nonce) = (key(&v, "pub")?, key(&v, "eph")?, key(&v, "nonce")?);
                if commitment(&client, &client_eph, &nonce) != *commit {
                    return Err(Fault::BadHandshake);
                }
                // A low-order point would make the session's keys predictable.
                server_keys(&self.app, eph, &client, &client_eph).ok_or(Fault::BadHandshake)?;
                let code = pairing_code(&client, PublicKey::from(&self.app).as_bytes(), &client_eph, PublicKey::from(&*eph).as_bytes());
                let name = std::mem::take(name);
                self.state = State::Awaiting { client, name: name.clone() };
                Ok(Step::AskPairing { name, code })
            }
            ("hello", State::Fresh | State::Paired { .. }) => {
                let client = text(&v, "client")?;
                if client.len() != 32 || !client.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Err(Fault::BadRequest);
                }
                let client_eph = key(&v, "eph")?;
                let just_paired = match &self.state {
                    State::Paired { client: k } if client_id(k) == client => Some(*k),
                    _ => None,
                };
                let public = just_paired.or_else(|| host.lookup(client)).filter(|k| client_id(k) == client).ok_or(Fault::Unpaired)?;
                let eph = (self.ephemeral)();
                let (c2s, s2c) = server_keys(&self.app, &eph, &public, &client_eph).ok_or(Fault::BadHandshake)?;
                self.state = State::Established(Cipher {
                    receive: Aes256Gcm::new_from_slice(c2s.as_slice()).unwrap(),
                    send: Aes256Gcm::new_from_slice(s2c.as_slice()).unwrap(),
                    next_receive: 0,
                    next_send: 0,
                });
                Ok(Step::Established {
                    client: client.into(),
                    reply: json!({"v": 1, "t": "hello", "eph": B64.encode(PublicKey::from(&eph)),
                        "app": self.version, "features": ["generate", "save", "passkeys"]}),
                })
            }
            ("msg", State::Established(cipher)) => {
                let n = v.get("n").and_then(Value::as_u64).ok_or(Fault::BadRequest)?;
                let data = binary(&v, "c")?;
                if n != cipher.next_receive {
                    return Err(Fault::BadHandshake);
                }
                let plain = cipher.receive.decrypt(&nonce(n).into(), Payload { msg: &data, aad: b"msg" }).map_err(|_| Fault::BadHandshake)?;
                cipher.next_receive = n.checked_add(1).ok_or(Fault::BadHandshake)?;
                Ok(Step::Request(Zeroizing::new(plain)))
            }
            _ => Err(Fault::BadRequest),
        }
    }

    /// Records the user's yes. Gives the browser's key, its name and the frame to send.
    pub fn accept_pairing(&mut self) -> Option<(Key, String, Value)> {
        let State::Awaiting { client, name } = &mut self.state else { return None };
        let (client, name) = (*client, std::mem::take(name));
        self.state = State::Paired { client };
        Some((client, name, json!({"v": 1, "t": "pair-result", "ok": true})))
    }

    pub fn seal(&mut self, reply: &Value) -> Option<Value> {
        let State::Established(cipher) = &mut self.state else { return None };
        let n = cipher.next_send;
        let plain = Zeroizing::new(reply.to_string().into_bytes());
        let data = cipher.send.encrypt(&nonce(n).into(), Payload { msg: &plain, aad: b"msg" }).ok()?;
        cipher.next_send = n.checked_add(1)?;
        Some(json!({"v": 1, "t": "msg", "n": n, "c": B64.encode(data)}))
    }
}
