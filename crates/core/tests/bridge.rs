//! Upstream's conformance fixtures and vectors, and a client speaking the protocol over a real socket.
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use keeforge_core::{
    bridge::{handler::{Handler, OpenDatabase, Outcome, Registry}, server::*, session::*, SOCKET_NAME},
    sites::*,
    vault::*,
    xml::Elem,
};
use serde_json::{json, Value};
use std::{collections::HashMap, fs, io::{Read, Write}, os::unix::net::UnixStream, sync::{Arc, Mutex}, time::Duration};
use x25519_dalek::{PublicKey, StaticSecret};

fn cases(name: &str) -> Vec<Value> {
    let v: Value = serde_json::from_slice(&fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap();
    if name != "vectors.json" {
        assert_eq!(v["version"], 1);
        return v["cases"].as_array().unwrap().clone();
    }
    vec![v]
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

#[test]
fn origins() {
    let wrong: Vec<_> = cases("origins.json").into_iter().filter(|c| valid_origin(s(c, "origin")) != c["valid"].as_bool().unwrap()).collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn site_matching() {
    let mut wrong = vec![];
    for c in cases("site-matching.json") {
        let origin = SiteHost::parse(s(&c, "origin")).unwrap();
        let mut got = [vec![], vec![]];
        for e in c["entries"].as_array().unwrap() {
            let urls: Vec<_> = e["urls"].as_array().unwrap().iter().map(|u| u.as_str().unwrap()).collect();
            if let Some(m) = match_urls(&urls, &origin) {
                got[(m == Match::Possible) as usize].push(json!({"entry": e["id"], "exact": m == Match::Exact}));
            }
        }
        if json!(got.concat()) != c["expected"] {
            wrong.push(format!("{}: {:?}", c["name"], got.concat()));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn build(vault: &mut Vault, node: &Value, group: Uuid, names: &mut HashMap<String, Uuid>) {
    fn at<'a>(g: &'a mut Elem, kind: &str, id: &str) -> Option<&'a mut Elem> {
        if g.name == kind && g.child_text("UUID") == id {
            return Some(g);
        }
        g.kids.iter_mut().find_map(|k| at(k, kind, id))
    }
    let searching = match s(node, "searching") { "enabled" => "True", "disabled" => "False", _ => "null" };
    at(&mut vault.db.doc, "Group", &group.to_base64()).unwrap().set_child_text("EnableSearching", searching);
    for e in node["entries"].as_array().into_iter().flatten() {
        let protected: Vec<_> = e["protected"].as_array().into_iter().flatten().map(|p| p.as_str().unwrap()).collect();
        let custom = e["fields"].as_object().into_iter().flatten().filter(|(k, _)| *k != "URL").map(|(k, v)| (k.clone(), v.as_str().unwrap().into(), protected.contains(&k.as_str()))).collect();
        let draft = EntryDraft {
            title: s(e, "title").into(),
            username: s(e, "username").into(),
            password: if e["password"] == false { "" } else { "pw" }.into(),
            url: s(e, "url").into(),
            notes: s(e, "notes").into(),
            otp: (e["totp"] == true).then(|| "JBSWY3DPEHPK3PXP".into()),
            expires: match s(e, "expiry") { "past" => Some(now() - 9999), "future" => Some(now() + 9999), _ => None },
            custom,
            ..Default::default()
        };
        let id = vault.add_entry(group, &draft).unwrap_or_else(|x| panic!("{x} in {e}"));
        if let Some(url) = e["fields"].get("URL") {
            // A second field of a standard name, which the editor would refuse.
            let extra = Elem::with_kids("String", vec![Elem::with_text("Key", "URL"), Elem::with_text("Value", url.as_str().unwrap())]);
            at(&mut vault.db.doc, "Entry", &id.to_base64()).unwrap().kids.push(extra);
        }
        for p in ["UserName", "URL"].iter().filter(|p| protected.contains(p)) {
            let elem = at(&mut vault.db.doc, "Entry", &id.to_base64()).unwrap();
            elem.kids.iter_mut().find(|k| k.child_text("Key") == *p).unwrap().child_mut("Value").unwrap().set_protected(true);
        }
        names.insert(s(e, "id").into(), id);
    }
    for g in node["groups"].as_array().into_iter().flatten() {
        let id = vault.add_group(group, "g").unwrap();
        if g["recycleBin"] == true {
            vault.db.doc.child_mut("Meta").unwrap().set_child_text("RecycleBinUUID", id.to_base64());
        }
        build(vault, g, id, names);
    }
}

#[test]
fn matches_replies() {
    let mut wrong = vec![];
    for c in cases("bridge-matches.json") {
        let (mut dbs, mut names, mut db_names) = (vec![], HashMap::new(), HashMap::new());
        for d in c["databases"].as_array().unwrap() {
            let mut vault = Vault::create("db");
            let (root, id, mut own) = (vault.root().uuid(), Uuid::random(), HashMap::new());
            build(&mut vault, d, root, &mut own);
            own.into_iter().for_each(|(k, v)| drop(names.insert(v.to_string(), k)));
            db_names.insert(id.to_string(), s(d, "id").to_owned());
            let vault = (d["locked"] != true).then(|| Arc::new(vault));
            dbs.push(OpenDatabase { id, name: "db".into(), vault, fill: d["autofill"] != false, busy: false });
        }
        let mut h = Handler::new(Arc::new(Mutex::new(dbs)), "1");
        let body = json!({"id": 1, "type": "matches", "origin": c["origin"]}).to_string();
        let Ok(Outcome::Reply(r)) = h.handle(body.as_bytes(), &String::new) else { panic!() };
        let want = &c["expected"];
        let ok = match want.get("error") {
            Some(e) => r["error"] == *e,
            None => {
                let (rows, expected) = (r["entries"].as_array().cloned().unwrap_or_default(), want["rows"].as_array().unwrap());
                r["locked"] == want["locked"] && rows.len() == expected.len() && rows.iter().zip(expected).all(|(row, w)| {
                    names[s(row, "entry")] == s(w, "entry") && db_names[s(row, "db")] == s(w, "db")
                        && ["exact", "title", "username", "hasTotp"].iter().all(|k| w.get(k).map_or(true, |x| row[k] == *x))
                })
            }
        };
        if !ok {
            wrong.push(format!("{}: got {}", c["name"], r.to_string().chars().take(600).collect::<String>()));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn key(v: &Value, name: &str) -> Key {
    B64.decode(s(v, name)).unwrap().try_into().unwrap()
}

struct Everyone(Key);
impl Host for Everyone {
    fn lookup(&self, _: &str) -> Option<Key> { Some(self.0) }
    fn admit_pairing(&self) -> bool { true }
}

#[test]
fn vectors() {
    let v = &cases("vectors.json")[0];
    let i = &v["inputs"];
    let (c, ec) = (key(i, "C_pub"), key(i, "ec_pub"));
    assert_eq!(client_id(&c), v["clientID"]);
    assert_eq!(commitment(&c, &ec, &key(i, "nonce")), key(v, "commitment"));
    assert_eq!(pairing_code(&c, &key(i, "S_pub"), &ec, &key(i, "es_pub")), v["pairingCode"]);
    let (app, eph) = (StaticSecret::from(key(i, "S_private")), StaticSecret::from([4; 32]));
    let (a, b) = server_keys(&app, &eph, &c, &ec).unwrap();
    assert_eq!((*a, *b), (key(v, "k_c2s"), key(v, "k_s2c")));
    assert!(server_keys(&app, &eph, &[0; 32], &ec).is_none());

    let mut session = Session::with_ephemeral(app, "1.0", || StaticSecret::from([4; 32]));
    let hello = json!({"v": 1, "t": "hello", "client": v["clientID"], "eph": i["ec_pub"]});
    assert!(matches!(session.receive(hello.to_string().as_bytes(), &Everyone(c)), Ok(Step::Established { .. })));
    for m in v["c2s"].as_array().unwrap() {
        let Ok(Step::Request(p)) = session.receive(m["envelope"].to_string().as_bytes(), &Everyone(c)) else { panic!() };
        assert_eq!(p.as_slice(), s(m, "plaintext").as_bytes());
    }
    // serde_json sorts keys as upstream's encoder does, so even the ciphertext is equal.
    for m in v["s2c"].as_array().unwrap() {
        assert_eq!(session.seal(&serde_json::from_str(s(m, "plaintext")).unwrap()).unwrap(), m["envelope"]);
    }
    // A repeated message is refused.
    assert!(matches!(session.receive(v["c2s"][0]["envelope"].to_string().as_bytes(), &Everyone(c)), Err(Fault::BadHandshake)));
}

/// The extension's side.
struct Client {
    stream: UnixStream,
    secret: StaticSecret,
    app: Key,
    keys: Option<(Aes256Gcm, Aes256Gcm)>,
    n: u64,
}
impl Client {
    fn connect(path: &std::path::Path) -> Self {
        let stream = UnixStream::connect(path).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        Client { stream, secret: StaticSecret::random_from_rng(rand::rngs::OsRng), app: [0; 32], keys: None, n: 0 }
    }
    fn send(&mut self, v: Value) {
        let d = v.to_string();
        self.stream.write_all(&(d.len() as u32).to_le_bytes()).unwrap();
        self.stream.write_all(d.as_bytes()).unwrap();
    }
    fn receive(&mut self) -> Value {
        let mut n = [0; 4];
        self.stream.read_exact(&mut n).unwrap();
        let mut d = vec![0; u32::from_le_bytes(n) as usize];
        self.stream.read_exact(&mut d).unwrap();
        serde_json::from_slice(&d).unwrap()
    }
    fn public(&self) -> Key { PublicKey::from(&self.secret).to_bytes() }
    /// Returns the code the extension would show.
    fn pair(&mut self) -> String {
        let (eph, nonce) = (StaticSecret::random_from_rng(rand::rngs::OsRng), [7; 32]);
        let eph = PublicKey::from(&eph).to_bytes();
        self.send(json!({"v": 1, "t": "pair-commit", "commit": B64.encode(commitment(&self.public(), &eph, &nonce)), "name": "Fire\u{202e}fox"}));
        let r = self.receive();
        assert_eq!(r["t"], "pair-key", "{r}");
        self.app = key(&r, "pub");
        self.send(json!({"v": 1, "t": "pair-reveal", "pub": B64.encode(self.public()), "eph": B64.encode(eph), "nonce": B64.encode(nonce)}));
        pairing_code(&self.public(), &self.app, &eph, &key(&r, "eph"))
    }
    fn hello(&mut self) -> Value {
        use sha2::{Digest, Sha256};
        let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let ec = PublicKey::from(&eph).to_bytes();
        self.send(json!({"v": 1, "t": "hello", "client": client_id(&self.public()), "eph": B64.encode(ec)}));
        let r = self.receive();
        if r["t"] == "hello" {
            let (es, app) = (key(&r, "eph"), self.app);
            let ikm = [eph.diffie_hellman(&es.into()).to_bytes(), self.secret.diffie_hellman(&es.into()).to_bytes(), eph.diffie_hellman(&app.into()).to_bytes()].concat();
            let salt = Sha256::digest([b"KeeForge browser bridge v1".as_slice(), &ec, &es, &self.public(), &app].concat());
            let hk = hkdf::Hkdf::<Sha256>::new(Some(&salt), &ikm);
            let k = |i: &[u8]| { let mut k = [0; 32]; hk.expand(i, &mut k).unwrap(); Aes256Gcm::new_from_slice(&k).unwrap() };
            self.keys = Some((k(b"c2s"), k(b"s2c")));
            self.n = 0;
        }
        r
    }
    fn ask(&mut self, v: Value) -> Value {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.n.to_be_bytes());
        let c = self.keys.as_ref().unwrap().0.encrypt(&nonce.into(), Payload { msg: v.to_string().as_bytes(), aad: b"msg" }).unwrap();
        self.send(json!({"v": 1, "t": "msg", "n": self.n, "c": B64.encode(c)}));
        let r = self.receive();
        assert_eq!(r["n"], self.n, "{r}");
        self.n += 1;
        let p = self.keys.as_ref().unwrap().1.decrypt(&nonce.into(), Payload { msg: &B64.decode(s(&r, "c")).unwrap(), aad: b"msg" }).unwrap();
        serde_json::from_slice(&p).unwrap()
    }
}

#[test]
fn pair_fill_and_save_over_a_socket() {
    // Longer than a socket's own path may be, so the client goes through a short link.
    let base = std::env::temp_dir().join(format!("keeforge-bridge-{}", std::process::id()));
    let dir = base.join("long".repeat(30));
    fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(&dir, base.join("s")).unwrap();
    let mut vault = Vault::create("Mine");
    let d = EntryDraft { title: "Ex".into(), username: "alice".into(), password: "pw1".into(), url: "https://example.com".into(), otp: Some("JBSWY3DPEHPK3PXP".into()), ..Default::default() };
    let entry = vault.add_entry(vault.root().uuid(), &d).unwrap();
    let db = Uuid::random();
    let registry: Registry = Arc::new(Mutex::new(vec![OpenDatabase { id: db, name: "Mine".into(), vault: Some(Arc::new(vault)), fill: true, busy: false }]));
    let shown = Arc::new(Mutex::new(String::new()));
    let (reg, codes) = (registry.clone(), shown.clone());
    let accept = Arc::new(Mutex::new(true));
    let accepting = accept.clone();
    let server = Server::new(StaticSecret::from([9; 32]), "9.9", registry.clone(), vec![], || "generated".into(), move |e| match e {
        Event::AskPairing { name, code, answer, .. } => {
            assert_eq!(name, "Firefox");
            *codes.lock().unwrap() = code;
            answer.send(*accepting.lock().unwrap()).unwrap();
        }
        Event::AskSave { proposal, answer, .. } => {
            assert_eq!((proposal.host.as_str(), proposal.username.as_str()), ("new.example", "bob"));
            answer.send(accepting.lock().unwrap().then_some(proposal.databases[0].0)).unwrap();
        }
        Event::Save { draft, done, .. } => {
            let mut all = reg.lock().unwrap();
            let mut v = (**all[0].vault.as_ref().unwrap()).clone();
            v.add_entry(v.root().uuid(), &draft).unwrap();
            all[0].vault = Some(Arc::new(v));
            done.send(true).unwrap();
        }
        _ => {}
    });
    server.listen(&dir).unwrap();
    let path = base.join("s").join(SOCKET_NAME);

    let mut stranger = Client::connect(&path);
    assert_eq!(stranger.hello()["code"], "unpaired");

    let mut c = Client::connect(&path);
    let code = c.pair();
    assert_eq!(c.receive()["ok"], true);
    assert_eq!(code, *shown.lock().unwrap());
    let hello = c.hello();
    assert_eq!((s(&hello, "app"), &hello["features"]), ("9.9", &json!(["generate", "save", "passkeys"])));
    assert_eq!(c.ask(json!({"id": 1, "type": "status"}))["unlocked"], 1);

    let want = json!({"id": 2, "type": "credential", "entry": entry.to_string(), "db": db.to_string(), "origin": "https://example.com"});
    assert_eq!(c.ask(want.clone())["error"], "not-offered");
    let m = c.ask(json!({"id": 3, "type": "matches", "origin": "https://example.com"}));
    assert_eq!((s(&m["entries"][0], "username"), &m["entries"][0]["exact"]), ("alice", &json!(true)));
    let r = c.ask(want.clone());
    assert_eq!((s(&r, "username"), s(&r, "password"), r.get("totp")), ("alice", "pw1", None));
    let mut code_only = want.clone();
    code_only["totp"] = json!(true);
    let r = c.ask(code_only);
    assert!(s(&r, "totp").len() == 6 && r.get("password").is_none());
    let mut other_site = want.clone();
    other_site["origin"] = json!("https://evil.example");
    assert_eq!(c.ask(other_site)["error"], "not-offered");

    let save = |id: u64, origin: &str, user: &str| json!({"id": id, "type": "save", "origin": origin, "username": user, "password": "pw2"});
    assert_eq!(c.ask(save(4, "https://example.com", " ALICE "))["error"], "exists");
    assert_eq!(c.ask(save(5, "https://new.example", "{ref:P@T:Ex}"))["error"], "bad-request");
    *accept.lock().unwrap() = false;
    assert_eq!(c.ask(save(6, "https://new.example", "bob"))["error"], "declined");
    *accept.lock().unwrap() = true;
    assert_eq!(c.ask(save(7, "https://new.example", "bob"))["ok"], true);
    assert_eq!(c.ask(save(8, "https://new.example", "carol"))["error"], "rate-limited");
    assert_eq!(c.ask(json!({"id": 9, "type": "generate", "origin": "https://new.example"}))["password"], "generated");

    // Locked: nothing comes out, not even for a row offered before.
    let vault = registry.lock().unwrap()[0].vault.take();
    assert_eq!(c.ask(want)["error"], "locked");
    registry.lock().unwrap()[0].vault = vault;

    // Removing the browser ends its session, and it cannot come back.
    server.remove_browser(&c.public());
    assert_eq!(c.receive()["code"], "unpaired");
    let mut again = Client::connect(&path);
    again.secret = c.secret.clone();
    assert_eq!(again.hello()["code"], "unpaired");

    // A declined pairing starts the pause.
    *accept.lock().unwrap() = false;
    let mut c = Client::connect(&path);
    c.pair();
    assert_eq!(c.receive()["code"], "pairing-declined");
    let mut c = Client::connect(&path);
    c.send(json!({"v": 1, "t": "pair-commit", "commit": B64.encode([0; 32]), "name": "x"}));
    assert_eq!(c.receive()["code"], "pairing-busy");
    drop(server);
    assert!(!path.exists());
    fs::remove_dir_all(base).unwrap();
}

/// Another program of this user on the socket: it gets nothing, and cannot keep browsers out for long.
#[test]
fn a_hostile_program_gets_nowhere() {
    let dir = std::env::temp_dir().join(format!("keeforge-hostile-bridge-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let friend = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let known = PublicKey::from(&friend).to_bytes();
    let asked = Arc::new(Mutex::new(vec![]));
    let questions = asked.clone();
    let server = Server::new(StaticSecret::from([9; 32]), "9.9", Default::default(), vec![PairedBrowser { name: "F".into(), key: known, paired: 0 }], String::new, move |e| match e {
        // Never answered; kept, since dropping it is an answer.
        Event::AskPairing { answer, .. } => questions.lock().unwrap().push(answer),
        Event::Withdraw { .. } => {}
        _ => panic!("only pairing questions may reach the user"),
    });
    server.listen(&dir).unwrap();
    let path = dir.join(SOCKET_NAME);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let connect = || Client::connect(&path);
    let closed = |c: &mut Client| matches!(c.stream.read(&mut [0; 64]), Ok(0) | Err(_));

    // Anything but the first steps ends the connection.
    let id = client_id(&known);
    let zero = B64.encode([0; 32]);
    for (frame, code) in [
        (json!({"v": 1, "t": "msg", "n": 0, "c": B64.encode([0; 40])}), "bad-request"),
        (json!({"v": 1, "t": "pair-reveal", "pub": zero, "eph": zero, "nonce": zero}), "bad-request"),
        (json!({"v": 1, "t": "pair-result", "ok": true}), "bad-request"),
        (json!({"v": 2, "t": "hello"}), "unsupported-version"),
        (json!({"v": 1, "t": "hello", "client": id, "eph": zero}), "bad-handshake"),
        (json!({"v": 1, "t": "hello", "client": "../../etc", "eph": zero}), "bad-request"),
        (json!([1]), "bad-request"),
    ] {
        let mut c = connect();
        c.send(frame.clone());
        assert_eq!(c.receive()["code"], code, "{frame}");
        assert!(closed(&mut c));
    }
    for raw in [vec![0xff; 4], [&5u32.to_le_bytes()[..], b"{{{{{"].concat(), 0u32.to_le_bytes().to_vec(), [&60_000u32.to_le_bytes()[..], &[b'['; 60_000]].concat()] {
        let mut c = connect();
        c.stream.write_all(&raw).unwrap();
        assert_eq!(c.receive()["code"], "bad-request");
        assert!(closed(&mut c));
    }

    // Knowing a paired browser's public key opens a session, but not one it can use.
    let mut thief = connect();
    let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
    thief.send(json!({"v": 1, "t": "hello", "client": id, "eph": B64.encode(PublicKey::from(&eph).to_bytes())}));
    assert_eq!(thief.receive()["t"], "hello");
    thief.send(json!({"v": 1, "t": "msg", "n": 0, "c": B64.encode([0; 40])}));
    assert_eq!(thief.receive()["code"], "bad-handshake");

    // A recorded message is refused the second time, and on another connection.
    let app = PublicKey::from(&StaticSecret::from([9; 32])).to_bytes();
    let mut real = connect();
    (real.secret, real.app) = (friend, app);
    assert_eq!(real.hello()["t"], "hello");
    let sealed = real.keys.as_ref().unwrap().0.encrypt(&[0; 12].into(), Payload { msg: br#"{"id":1,"type":"status"}"#, aad: b"msg" }).unwrap();
    let frame = json!({"v": 1, "t": "msg", "n": 0, "c": B64.encode(sealed)});
    real.send(frame.clone());
    assert_eq!(real.receive()["t"], "msg");
    real.send(frame);
    assert_eq!(real.receive()["code"], "bad-handshake");

    // Pairing: a changed reveal fails, and one unanswered question keeps every other attempt out.
    let mut c = connect();
    c.pair();
    while asked.lock().unwrap().is_empty() {
        std::thread::sleep(Duration::from_millis(5));
    }
    for _ in 0..20 {
        let mut other = connect();
        other.send(json!({"v": 1, "t": "pair-commit", "commit": zero, "name": "x"}));
        assert_eq!(other.receive()["code"], "pairing-busy");
    }
    assert_eq!(asked.lock().unwrap().len(), 1);
    // It cannot answer its own question.
    c.send(json!({"v": 1, "t": "pair-result", "ok": true}));
    assert_eq!(c.receive()["code"], "bad-request");
    assert_eq!(server.browsers().len(), 1);

    // Idle connections fill the places, and give them back after the time limit.
    let idle: Vec<_> = (0..200).map(|_| connect()).collect();
    std::thread::sleep(Duration::from_millis(300));
    let mut late = connect();
    late.stream.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    assert!(closed(&mut late));
    std::thread::sleep(Duration::from_secs(10));
    let end = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut late = connect();
        let hello = json!({"v": 1, "t": "hello", "client": "0".repeat(32), "eph": zero}).to_string();
        let sent = late.stream.write_all(&[&(hello.len() as u32).to_le_bytes()[..], hello.as_bytes()].concat());
        if sent.is_ok() && late.stream.read_exact(&mut [0; 4]).is_ok() {
            break;
        }
        assert!(std::time::Instant::now() < end, "the places were not given back");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop((idle, server));
    fs::remove_dir_all(dir).unwrap();
}

/// Creating a passkey and signing in with it, and every way in which that must not work.
#[test]
fn passkeys_over_a_socket() {
    use keeforge_core::{bridge::passkeys::*, passkey::{decode, encode, Passkey}};
    use std::sync::mpsc;
    let dir = std::env::temp_dir().join(format!("keeforge-passkeys-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let mut vault = Vault::create("Mine");
    let login = |title: &str, user: &str, url: &str| EntryDraft { title: title.into(), username: user.into(), password: "pw".into(), url: url.into(), ..Default::default() };
    vault.add_entry(vault.root().uuid(), &login("Other", "ada", "https://other.example")).unwrap();
    let existing = vault.add_entry(vault.root().uuid(), &login("Ex", "Ada", "https://example.com")).unwrap();
    let db = Uuid::random();
    let registry: Registry = Arc::new(Mutex::new(vec![OpenDatabase { id: db, name: "Mine".into(), vault: Some(Arc::new(vault)), fill: true, busy: false }]));
    let (reg, friend) = (registry.clone(), StaticSecret::random_from_rng(rand::rngs::OsRng));
    let known = PublicKey::from(&friend).to_bytes();
    // Questions go to the test, which answers them.
    let (ask, asked) = mpsc::channel::<(u64, Option<(Question, mpsc::Sender<Answer>)>)>();
    let ask = Mutex::new(ask);
    let server = Server::new(StaticSecret::from([9; 32]), "9.9", registry.clone(), vec![PairedBrowser { name: "F".into(), key: known, paired: 0 }], String::new, move |e| match e {
        Event::AskPasskey { ticket, question, answer } => ask.lock().unwrap().send((ticket, Some((question, answer)))).unwrap(),
        Event::Withdraw { ticket } => ask.lock().unwrap().send((ticket, None)).unwrap(),
        Event::SavePasskey { destination, passkey, done, .. } => {
            let mut all = reg.lock().unwrap();
            let mut v = (**all[0].vault.as_ref().unwrap()).clone();
            let saved = destination.save(&mut v, &passkey).is_ok();
            all[0].vault = Some(Arc::new(v));
            done.send(saved).unwrap();
        }
        Event::Unlock { .. } => {}
        _ => panic!("nothing else may be asked"),
    });
    server.listen(&dir).unwrap();
    let connect = || {
        let mut c = Client::connect(&dir.join(SOCKET_NAME));
        (c.secret, c.app) = (friend.clone(), PublicKey::from(&StaticSecret::from([9; 32])).to_bytes());
        assert_eq!(c.hello()["t"], "hello");
        c
    };
    let next = || asked.recv_timeout(Duration::from_secs(5)).expect("a question");
    // Asks on its own connection, so that rate limits stay out of the way.
    let start = |v: Value| {
        let mut c = connect();
        std::thread::spawn(move || c.ask(v))
    };
    let answered = |v: Value, a: Answer| {
        let reply = start(v);
        let (_, question) = next();
        let (question, answer) = question.unwrap();
        answer.send(a).unwrap();
        (question, reply.join().unwrap())
    };
    let get = |origin: &str, rp: Value, allow: Value| json!({"id": 1, "type": "passkey-get", "origin": origin, "rpId": rp, "challenge": encode(b"c2"), "allow": allow, "active": true});
    let create = |origin: &str, user: &str, exclude: Value| json!({"id": 1, "type": "passkey-create", "origin": origin, "rpId": null, "username": user, "user": encode(b"u1"),
        "challenge": encode(b"c1"), "algorithms": [-8, -7], "exclude": exclude, "active": true});
    let site = "https://example.com";

    // Nothing here yet: no question.
    assert_eq!(connect().ask(get(site, json!(null), json!([])))["error"], "no-match");

    // The login with the same user name is suggested; the other site's is not offered.
    let (q, r) = answered(create(site, "ada", json!([])), Answer::Cancel);
    let Question::Create { places, suggested, username, .. } = q else { panic!() };
    assert_eq!((places.len(), suggested, places[1].title.as_str(), username.as_str()), (2, 1, "Ex", "ada"));
    assert_eq!(r["error"], "declined");
    let (_, r) = answered(create(site, "ada", json!([])), Answer::Elsewhere);
    assert_eq!(r["error"], "elsewhere");
    assert_eq!(connect().ask(get(site, json!(null), json!([])))["error"], "no-match");
    let (_, made) = answered(create(site, "ada", json!([])), Answer::Choose(1));
    assert_eq!(made["ok"], true, "{made}");
    let id = s(&made, "credential").to_owned();
    let vault = registry.lock().unwrap()[0].vault.clone().unwrap();
    let e = vault.entry(existing).unwrap();
    assert_eq!((encode(&Passkey::from_entry(&e).unwrap().id), e.password()), (id.clone(), "pw"));

    // The site names it as one it knows.
    let (q, r) = answered(create(site, "ada", json!([id])), Answer::Choose(0));
    assert_eq!((q, &r["error"]), (Question::Exists { host: "example.com".into() }, &json!("exists")));
    // A second one gets an item of its own.
    let (q, r) = answered(create("https://login.example.com", "bob", json!([])), Answer::Choose(0));
    assert!(matches!(q, Question::Create { ref places, .. } if places.len() == 1) && r["ok"] == true);
    let vault = registry.lock().unwrap()[0].vault.clone().unwrap();
    let new = vault.root().entries().find(|e| e.username() == "bob").unwrap();
    assert!(new.history().is_empty() && new.url() == "https://login.example.com" && Passkey::from_entry(&new).is_some());

    // A long challenge is fine. An empty ID matches nothing, and does not turn a list into "any".
    let mut long = get(site, json!(null), json!(["", id]));
    long["challenge"] = json!(encode(&[7; 20_000]));
    let (q, r) = answered(long, Answer::Choose(0));
    assert!(matches!(q, Question::SignIn { ref passkeys, .. } if passkeys.len() == 1) && r["ok"] == true, "{r}");
    assert_eq!(connect().ask(get(site, json!(null), json!([""])))["error"], "no-match");
    let mut huge = get(site, json!(null), json!([]));
    huge["challenge"] = json!(encode(&[7; 32_769]));
    assert_eq!(connect().ask(huge)["error"], "bad-request");

    // Signing in, checked as the site would.
    let (q, r) = answered(get("https://www.example.com", json!("example.com"), json!([])), Answer::Choose(0));
    assert!(matches!(q, Question::SignIn { ref passkeys, .. } if passkeys.len() == 1 && passkeys[0].title == "ada"));
    assert_eq!((s(&r, "credential"), decode(s(&r, "user")).unwrap()), (id.as_str(), b"u1".to_vec()));
    let b = |k: &str| decode(s(&r, k)).unwrap();
    let client: Value = serde_json::from_slice(&b("clientData")).unwrap();
    assert_eq!((s(&client, "type"), s(&client, "challenge"), s(&client, "origin")), ("webauthn.get", encode(b"c2").as_str(), "https://www.example.com"));
    {
        use p256::{ecdsa::{signature::Verifier, Signature, VerifyingKey}, pkcs8::DecodePublicKey};
        use sha2::{Digest, Sha256};
        let key = VerifyingKey::from_public_key_der(&decode(s(&made, "publicKey")).unwrap()).unwrap();
        key.verify(&[b("authenticatorData"), Sha256::digest(b("clientData")).to_vec()].concat(), &Signature::from_der(&b("signature")).unwrap()).unwrap();
    }

    // Other sites, and IDs that are not here, get nothing and ask nothing.
    for (origin, rp, allow, error) in [
        ("https://evil.example", json!("example.com"), json!([]), "bad-origin"),
        ("https://evil.example", json!(null), json!([id]), "no-match"),
        ("https://example.com.evil.example", json!("example.com"), json!([]), "bad-origin"),
        (site, json!("com"), json!([]), "bad-origin"),
        ("http://example.com", json!(null), json!([]), "bad-origin"),
        (site, json!(null), json!([encode(b"unknown")]), "no-match"),
    ] {
        assert_eq!(connect().ask(get(origin, rp, allow))["error"], error, "{origin}");
    }
    assert_eq!(connect().ask(create(site, "{REF:P@T:Ex}", json!([])))["error"], "bad-request");
    // A page that acts without the user makes no passkey.
    let mut idle = create(site, "x", json!([]));
    idle["active"] = json!(false);
    assert_eq!(connect().ask(idle)["error"], "denied");
    let mut other = create(site, "x", json!([]));
    other["algorithms"] = json!([-257]);
    assert_eq!(connect().ask(other)["error"], "unavailable");

    // A row that does not exist.
    let (_, r) = answered(get(site, json!(null), json!([id])), Answer::Choose(9));
    assert_eq!(r["error"], "declined");

    // Locked while the question is open: the answer no longer helps.
    let reply = start(get(site, json!(null), json!([])));
    let (_, answer) = next().1.unwrap();
    let vault = registry.lock().unwrap()[0].vault.take();
    answer.send(Answer::Choose(0)).unwrap();
    assert_eq!(reply.join().unwrap()["error"], "locked");
    // Unlocking a database that browsers may not use would not help.
    registry.lock().unwrap()[0].fill = false;
    assert_eq!(connect().ask(get(site, json!(null), json!([])))["error"], "locked");
    registry.lock().unwrap()[0].fill = true;
    // While locked, a page may ask to sign in without a click, but not to create.
    let mut idle = get(site, json!(null), json!([]));
    idle["active"] = json!(false);
    let mut idle_create = idle.clone();
    for (k, v) in [("type", json!("passkey-create")), ("username", json!("u")), ("user", json!("dQ")), ("algorithms", json!([-7])), ("exclude", json!([]))] {
        idle_create[k] = v;
    }
    assert_eq!(connect().ask(idle_create)["error"], "locked");
    let reply = start(idle);
    let (question, answer) = next().1.unwrap();
    assert_eq!(question, Question::Unlock { host: "example.com".into() });
    answer.send(Answer::Choose(0)).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    registry.lock().unwrap()[0].vault = vault;
    let (question, answer) = next().1.unwrap();
    assert!(matches!(question, Question::SignIn { .. }));
    answer.send(Answer::Choose(0)).unwrap();
    assert_eq!(reply.join().unwrap()["ok"], true);

    // Turned off for browsers.
    registry.lock().unwrap()[0].fill = false;
    assert_eq!(connect().ask(get(site, json!(null), json!([])))["error"], "no-match");
    assert_eq!(connect().ask(create(site, "x", json!([])))["error"], "unavailable");
    registry.lock().unwrap()[0].fill = true;

    // Given up by the page: the question goes, an answer after that does nothing, and the next one works.
    let mut c = connect();
    let send = |c: &mut Client, v: Value| {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&c.n.to_be_bytes());
        let sealed = c.keys.as_ref().unwrap().0.encrypt(&nonce.into(), Payload { msg: v.to_string().as_bytes(), aad: b"msg" }).unwrap();
        c.send(json!({"v": 1, "t": "msg", "n": c.n, "c": B64.encode(sealed)}));
        c.n += 1;
    };
    let mut first = get(site, json!(null), json!([]));
    first["id"] = json!(5);
    send(&mut c, first.clone());
    let (ticket, question) = next();
    first["id"] = json!(6);
    send(&mut c, first.clone());
    first["id"] = json!(8);
    send(&mut c, json!({"id": 7, "type": "passkey-cancel"}));
    send(&mut c, first);
    let late = question.unwrap().1;
    let (withdrawn, nothing) = next();
    assert!(withdrawn == ticket && nothing.is_none());
    let _ = late.send(Answer::Choose(0));
    next().1.unwrap().1.send(Answer::Choose(0)).unwrap();
    let mut replies = HashMap::new();
    for n in 0..4u64 {
        let r = c.receive();
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&n.to_be_bytes());
        let p = c.keys.as_ref().unwrap().1.decrypt(&nonce.into(), Payload { msg: &B64.decode(s(&r, "c")).unwrap(), aad: b"msg" }).unwrap();
        let v: Value = serde_json::from_slice(&p).unwrap();
        replies.insert(v["id"].as_u64().unwrap(), v);
    }
    assert_eq!((&replies[&5]["error"], &replies[&6]["error"], &replies[&7]["ok"], &replies[&8]["ok"]), (&json!("declined"), &json!("rate-limited"), &json!(true), &json!(true)));

    // The browser goes away: so does the question.
    send(&mut c, json!({"id": 9, "type": "passkey-get", "origin": site, "rpId": null, "challenge": "AAAA", "allow": [], "active": true}));
    let (ticket, _question) = next();
    drop(c);
    assert_eq!(next().0, ticket);
    drop(server);
    fs::remove_dir_all(dir).unwrap();
}
