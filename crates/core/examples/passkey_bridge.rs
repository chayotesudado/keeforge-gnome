//! The app's side of the bridge without its windows, for `scripts/test-addon.py`: questions are
//! printed as lines, and answered by lines on standard input. Allows every pairing.
use keeforge_core::{bridge::{passkeys::Answer, Event, OpenDatabase, Server}, store::Store, vault::Uuid, CompositeKey};
use std::{path::PathBuf, sync::{mpsc, Arc, Mutex}};
use x25519_dalek::StaticSecret;

fn main() {
    let folder = PathBuf::from(std::env::args().nth(1).expect("a folder for the socket and the database"));
    let store = Store::create(&folder.join("test.kdbx"), "Test", CompositeKey::new("test", None).unwrap()).unwrap();
    let db = OpenDatabase { id: Uuid::random(), name: "Test".into(), vault: Some(store.vault.clone()), fill: true, busy: false };
    let registry = Arc::new(Mutex::new(vec![db]));
    let (store, waiting) = (Mutex::new(store), Arc::new(Mutex::new(None::<mpsc::Sender<Answer>>)));
    let (shared, question) = (registry.clone(), waiting.clone());
    let server = Server::new(StaticSecret::random_from_rng(rand::rngs::OsRng), "test", registry, vec![], String::new, move |e| match e {
        Event::AskPairing { code, answer, .. } => {
            println!("pairing {code}");
            answer.send(true).unwrap();
        }
        Event::AskPasskey { question: q, answer, .. } => {
            *question.lock().unwrap() = Some(answer);
            println!("question {q:?}");
        }
        Event::Withdraw { .. } => println!("withdrawn"),
        Event::SavePasskey { destination, passkey, done, .. } => {
            let mut store = store.lock().unwrap();
            let saved = store.commit(None, |v| destination.save(v, &passkey));
            let ok = saved.is_ok();
            if let Ok((s, _)) = saved {
                shared.lock().unwrap()[0].vault = Some(s.vault.clone());
                *store = s;
            }
            done.send(ok).unwrap();
        }
        _ => {}
    });
    server.listen(&folder).unwrap();
    println!("listening");
    for line in std::io::stdin().lines() {
        let answer = match line.unwrap().as_str() {
            "cancel" => Answer::Cancel,
            "elsewhere" => Answer::Elsewhere,
            n => Answer::Choose(n.parse().unwrap()),
        };
        if let Some(a) = waiting.lock().unwrap().take() {
            let _ = a.send(answer);
        }
    }
}
