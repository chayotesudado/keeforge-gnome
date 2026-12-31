//! The local sockets browsers' hosts connect to, and the pairing limits. Runs on its
//! own threads; whatever needs the user goes to the app as an [`Event`].
use super::{
    handler::{failure, Handler, Outcome, Proposal, Refusal, Registry, Save},
    passkeys::{registration, Answer, Destination, Plan, Question, Request},
    session::{client_id, Fault, Host, Key, Session, Step},
    MAX_TO_APP, SOCKET_NAME,
};
use crate::{
    passkey::PasskeyFields,
    vault::{EntryDraft, Uuid},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashMap,
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use x25519_dalek::StaticSecret;

const MAX_CONNECTIONS: usize = 64;
const HANDSHAKE: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(120);
const SEND: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairedBrowser {
    pub name: String,
    pub key: Key,
    /// Seconds since 1970.
    pub paired: i64,
}

/// Questions and news for the app. `ticket` names a question in a later `Withdraw`.
pub enum Event {
    AskPairing { ticket: u64, name: String, code: String, answer: mpsc::Sender<bool> },
    AskSave { ticket: u64, proposal: Proposal, answer: mpsc::Sender<Option<Uuid>> },
    /// The browser went away or the question timed out.
    Withdraw { ticket: u64 },
    /// Write a confirmed login, then answer whether that worked.
    Save { db: Uuid, draft: EntryDraft, done: mpsc::Sender<bool> },
    AskPasskey { ticket: u64, question: Question, answer: mpsc::Sender<Answer> },
    /// Store a new passkey, then answer whether that worked.
    SavePasskey { db: Uuid, destination: Destination, passkey: PasskeyFields, done: mpsc::Sender<bool> },
    Reveal { db: Uuid, entry: Uuid },
    Unlock { db: Option<Uuid> },
    /// The list of paired browsers changed.
    Browsers(Vec<PairedBrowser>),
}

/// One pairing at a time, five attempts a minute, and a pause after each one that fails.
/// This is what limits a program on this computer that tries to guess codes.
#[derive(Default)]
struct PairingGate {
    holder: Option<u64>,
    attempts: Vec<Instant>,
    cooldown: Option<Instant>,
}

struct Shared {
    app_key: StaticSecret,
    version: String,
    registry: Registry,
    events: Box<dyn Fn(Event) + Send + Sync>,
    generator: Box<dyn Fn() -> String + Send + Sync>,
    browsers: Mutex<Vec<PairedBrowser>>,
    gate: Mutex<PairingGate>,
    /// Only one save question is shown, whichever browser asks.
    asking_save: AtomicBool,
    /// The same for passkeys.
    asking_passkey: AtomicBool,
    connections: Mutex<HashMap<u64, Arc<Connection>>>,
    count: AtomicUsize,
    next: AtomicU64,
    stopped: AtomicBool,
}

struct Connection {
    id: u64,
    session: Mutex<Session>,
    writer: Mutex<UnixStream>,
    handler: Mutex<Handler>,
    client: Mutex<Option<String>>,
    closed: AtomicBool,
}

pub struct Server {
    shared: Arc<Shared>,
    sockets: Mutex<Vec<PathBuf>>,
}

impl Server {
    pub fn new(
        app_key: StaticSecret,
        version: &str,
        registry: Registry,
        browsers: Vec<PairedBrowser>,
        generator: impl Fn() -> String + Send + Sync + 'static,
        events: impl Fn(Event) + Send + Sync + 'static,
    ) -> Self {
        let shared = Shared {
            app_key,
            version: version.into(),
            registry,
            events: Box::new(events),
            generator: Box::new(generator),
            browsers: Mutex::new(browsers),
            gate: Default::default(),
            asking_save: AtomicBool::new(false),
            asking_passkey: AtomicBool::new(false),
            connections: Default::default(),
            count: AtomicUsize::new(0),
            next: AtomicU64::new(1),
            stopped: AtomicBool::new(false),
        };
        Server { shared: Arc::new(shared), sockets: Default::default() }
    }

    /// Listens in a folder one browser can reach. Only the socket's owner can connect.
    pub fn listen(&self, folder: &Path) -> std::io::Result<()> {
        let path = folder.join(SOCKET_NAME);
        if self.sockets.lock().unwrap().contains(&path) {
            return Ok(());
        }
        if std::fs::symlink_metadata(&path).is_ok() {
            // Left over from a run that crashed: this app runs once per user.
            std::fs::remove_file(&path)?;
        }
        let listener = through(&path, |p| UnixListener::bind(p))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let inode = std::fs::metadata(&path)?.ino();
        self.sockets.lock().unwrap().push(path.clone());
        let shared = self.shared.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                // Ends when the server stops or the socket file is replaced.
                if shared.stopped.load(Ordering::SeqCst) || std::fs::metadata(&path).map(|m| m.ino()).ok() != Some(inode) {
                    return;
                }
                let Ok(stream) = stream else { continue };
                if !same_user(&stream) || shared.count.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    continue;
                }
                shared.count.fetch_add(1, Ordering::SeqCst);
                let shared = shared.clone();
                thread::spawn(move || {
                    serve(&shared, stream);
                    shared.count.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Ok(())
    }

    pub fn stop_listening(&self, folder: &Path) {
        let path = folder.join(SOCKET_NAME);
        let mut sockets = self.sockets.lock().unwrap();
        if let Some(i) = sockets.iter().position(|p| *p == path) {
            sockets.remove(i);
            close_socket(&path);
        }
    }

    pub fn browsers(&self) -> Vec<PairedBrowser> {
        self.shared.browsers.lock().unwrap().clone()
    }

    pub fn remove_browser(&self, key: &Key) {
        let list = {
            let mut b = self.shared.browsers.lock().unwrap();
            b.retain(|b| b.key != *key);
            b.clone()
        };
        let id = client_id(key);
        let gone: Vec<_> = self.shared.connections.lock().unwrap().values().filter(|c| c.client.lock().unwrap().as_deref() == Some(&id)).cloned().collect();
        gone.iter().for_each(|c| c.fail(Fault::Unpaired));
        (self.shared.events)(Event::Browsers(list));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shared.stopped.store(true, Ordering::SeqCst);
        self.sockets.lock().unwrap().iter().for_each(|p| close_socket(p));
        let all: Vec<_> = self.shared.connections.lock().unwrap().values().cloned().collect();
        all.iter().for_each(|c| c.fail(Fault::Disabled));
    }
}

/// Reaches a socket through a handle on its folder: a socket's own path may have at most 107 bytes.
fn through<T>(path: &Path, act: impl FnOnce(&Path) -> std::io::Result<T>) -> std::io::Result<T> {
    let folder = std::fs::File::open(path.parent().unwrap_or(Path::new("/")))?;
    act(&Path::new("/proc/self/fd").join(folder.as_raw_fd().to_string()).join(path.file_name().unwrap_or_default()))
}

/// Removes the file, then connects through the old listener once so that its thread sees that and ends.
fn close_socket(path: &Path) {
    let wake = path.with_extension("old");
    if std::fs::rename(path, &wake).is_ok() {
        let _ = through(&wake, |p| UnixStream::connect(p));
        let _ = std::fs::remove_file(&wake);
    }
}

fn same_user(stream: &UnixStream) -> bool {
    let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: 0 };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the pointers name a live ucred and its size for the length of the call.
    let ok = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut size) };
    // SAFETY: geteuid has no preconditions.
    ok == 0 && cred.uid == unsafe { libc::geteuid() }
}

impl Shared {
    fn release_pairing(&self, id: u64, paired: bool) {
        let mut g = self.gate.lock().unwrap();
        if g.holder == Some(id) {
            g.holder = None;
            g.cooldown = (!paired).then(|| Instant::now() + Duration::from_secs(10));
        }
    }
}

struct SessionHost<'a>(&'a Shared, u64);
impl Host for SessionHost<'_> {
    fn lookup(&self, client: &str) -> Option<Key> {
        self.0.browsers.lock().unwrap().iter().map(|b| b.key).find(|k| client_id(k) == client)
    }
    fn admit_pairing(&self) -> bool {
        let (mut g, now) = (self.0.gate.lock().unwrap(), Instant::now());
        g.attempts.retain(|t| now - *t < Duration::from_secs(60));
        if g.holder.is_some() || g.attempts.len() >= 5 || g.cooldown.is_some_and(|c| now < c) {
            return false;
        }
        g.attempts.push(now);
        g.holder = Some(self.1);
        true
    }
}

impl Connection {
    fn send(&self, frame: &Value) -> bool {
        let data = frame.to_string();
        let mut out = (data.len() as u32).to_le_bytes().to_vec();
        out.extend(data.as_bytes());
        self.writer.lock().unwrap().write_all(&out).is_ok()
    }
    /// Seals and sends under one lock, so counters go out in order.
    fn reply(&self, reply: &Value) -> bool {
        let mut session = self.session.lock().unwrap();
        session.seal(reply).is_some_and(|f| self.send(&f))
    }
    fn fail(&self, fault: Fault) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.send(&fault.frame());
        }
        let _ = self.writer.lock().unwrap().shutdown(std::net::Shutdown::Both);
    }
    /// Waits for the user, giving up when the browser leaves or time runs out.
    fn wait<T>(&self, answer: &mpsc::Receiver<T>) -> Option<T> {
        self.wait_unless(answer, &AtomicBool::new(false))
    }
    /// The same, giving up also when `cancelled` is set.
    fn wait_unless<T>(&self, answer: &mpsc::Receiver<T>, cancelled: &AtomicBool) -> Option<T> {
        let end = Instant::now() + ANSWER;
        while Instant::now() < end && !self.closed.load(Ordering::SeqCst) && !cancelled.load(Ordering::SeqCst) {
            match answer.recv_timeout(Duration::from_millis(100)) {
                Ok(v) => return Some(v),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => return None,
            }
        }
        None
    }
}

/// Reads one frame. `None` ends the connection.
fn read_frame(stream: &mut UnixStream, deadline: Option<Instant>) -> Option<Result<Vec<u8>, Fault>> {
    let mut fill = |buf: &mut [u8]| -> bool {
        let mut at = 0;
        while at < buf.len() {
            let left = match deadline {
                Some(d) => match d.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
                    Some(d) => Some(d),
                    None => return false,
                },
                None => None,
            };
            if stream.set_read_timeout(left).is_err() {
                return false;
            }
            match stream.read(&mut buf[at..]) {
                Ok(0) => return false,
                Ok(n) => at += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        true
    };
    let mut n = [0; 4];
    if !fill(&mut n) {
        return None;
    }
    let n = u32::from_le_bytes(n) as usize;
    if n > MAX_TO_APP {
        return Some(Err(Fault::BadRequest));
    }
    let mut data = vec![0; n];
    fill(&mut data).then_some(Ok(data))
}

fn serve(shared: &Arc<Shared>, mut stream: UnixStream) {
    let _ = stream.set_write_timeout(Some(SEND));
    let Ok(writer) = stream.try_clone() else { return };
    let id = shared.next.fetch_add(1, Ordering::SeqCst);
    let connection = Arc::new(Connection {
        id,
        session: Mutex::new(Session::new(shared.app_key.clone(), &shared.version)),
        writer: Mutex::new(writer),
        handler: Mutex::new(Handler::new(shared.registry.clone(), &shared.version)),
        client: Mutex::new(None),
        closed: AtomicBool::new(false),
    });
    shared.connections.lock().unwrap().insert(id, connection.clone());
    // Checked after registering, so a stop at this moment closes the connection either way.
    if shared.stopped.load(Ordering::SeqCst) {
        connection.fail(Fault::Disabled);
    }
    let mut deadline = Some(Instant::now() + HANDSHAKE);
    while let Some(frame) = read_frame(&mut stream, deadline) {
        let result = frame.and_then(|f| {
            let mut session = connection.session.lock().unwrap();
            let step = session.receive(&f, &SessionHost(shared, id))?;
            deadline = session.is_waiting_for_peer().then(|| Instant::now() + HANDSHAKE);
            Ok(step)
        });
        let alive = match result {
            Ok(step) => perform(shared, &connection, step),
            Err(fault) => {
                connection.fail(fault);
                false
            }
        };
        if !alive {
            break;
        }
    }
    connection.closed.store(true, Ordering::SeqCst);
    let _ = stream.shutdown(std::net::Shutdown::Both);
    shared.connections.lock().unwrap().remove(&id);
    shared.release_pairing(id, false);
}

fn perform(shared: &Arc<Shared>, connection: &Arc<Connection>, step: Step) -> bool {
    match step {
        Step::Send(frame) => connection.send(&frame),
        Step::Established { client, reply } => {
            *connection.client.lock().unwrap() = Some(client.clone());
            // The browser may have been removed while the handshake ran.
            if SessionHost(shared, connection.id).lookup(&client).is_none() {
                connection.fail(Fault::Unpaired);
                return false;
            }
            connection.send(&reply)
        }
        Step::AskPairing { name, code } => {
            let (shared, connection) = (shared.clone(), connection.clone());
            thread::spawn(move || ask_pairing(&shared, &connection, name, code));
            true
        }
        Step::Request(body) => {
            let outcome = connection.handler.lock().unwrap().handle(&body, &*shared.generator);
            match outcome {
                Err(()) => {
                    connection.fail(Fault::BadRequest);
                    false
                }
                Ok(Outcome::Reply(r)) => connection.reply(&r),
                Ok(Outcome::Reveal { db, entry, reply }) => {
                    (shared.events)(Event::Reveal { db, entry });
                    connection.reply(&reply)
                }
                Ok(Outcome::Unlock { db, reply }) => {
                    (shared.events)(Event::Unlock { db });
                    connection.reply(&reply)
                }
                Ok(Outcome::AskPasskey(request)) => {
                    let (shared, connection) = (shared.clone(), connection.clone());
                    thread::spawn(move || {
                        let result = ask_passkey(&shared, &connection, &request);
                        let reply = connection.handler.lock().unwrap().finish_passkey(request.id, result);
                        connection.reply(&reply);
                    });
                    true
                }
                Ok(Outcome::AskSave(save)) => {
                    let (shared, connection) = (shared.clone(), connection.clone());
                    thread::spawn(move || ask_save(&shared, &connection, save));
                    true
                }
            }
        }
    }
}

fn ask_pairing(shared: &Arc<Shared>, connection: &Arc<Connection>, name: String, code: String) {
    let (answer, answered) = mpsc::channel();
    (shared.events)(Event::AskPairing { ticket: connection.id, name, code, answer });
    let yes = connection.wait(&answered);
    if yes.is_none() {
        (shared.events)(Event::Withdraw { ticket: connection.id });
    }
    if yes != Some(true) || connection.closed.load(Ordering::SeqCst) {
        shared.release_pairing(connection.id, false);
        return connection.fail(Fault::PairingDeclined);
    }
    let mut session = connection.session.lock().unwrap();
    let Some((key, name, frame)) = session.accept_pairing() else { return };
    let list = {
        let mut b = shared.browsers.lock().unwrap();
        b.retain(|b| b.key != key);
        b.push(PairedBrowser { name, key, paired: crate::vault::now() });
        b.clone()
    };
    shared.release_pairing(connection.id, true);
    (shared.events)(Event::Browsers(list));
    connection.send(&frame);
}

fn ask_save(shared: &Arc<Shared>, connection: &Arc<Connection>, save: Save) {
    if shared.asking_save.swap(true, Ordering::SeqCst) {
        connection.handler.lock().unwrap().finish_save(&save, Ok(()));
        connection.reply(&failure(save.id, "rate-limited"));
        return;
    }
    let ticket = shared.next.fetch_add(1, Ordering::SeqCst);
    let (answer, answered) = mpsc::channel();
    (shared.events)(Event::AskSave { ticket, proposal: save.proposal.clone(), answer });
    let choice = connection.wait(&answered);
    if choice.is_none() {
        (shared.events)(Event::Withdraw { ticket });
    }
    shared.asking_save.store(false, Ordering::SeqCst);
    let draft = match choice.flatten() {
        Some(db) if !connection.closed.load(Ordering::SeqCst) => connection.handler.lock().unwrap().confirm_save(&save, db).map(|d| (db, d)),
        _ => Err("declined"),
    };
    // Once confirmed, the write goes through even if the browser leaves.
    let result = draft.and_then(|(db, draft)| {
        let (done, finished) = mpsc::channel();
        (shared.events)(Event::Save { db, draft, done });
        if finished.recv() == Ok(true) { Ok(()) } else { Err("save-failed") }
    });
    let reply = connection.handler.lock().unwrap().finish_save(&save, result);
    connection.reply(&reply);
}

/// Gives the only place for a passkey question back.
struct PasskeyTurn<'a>(&'a AtomicBool);
impl<'a> PasskeyTurn<'a> {
    fn take(slot: &'a AtomicBool) -> Option<Self> {
        // A question that was just withdrawn takes a moment to go.
        let end = Instant::now() + Duration::from_secs(1);
        while slot.swap(true, Ordering::SeqCst) {
            if Instant::now() >= end {
                return None;
            }
            thread::sleep(Duration::from_millis(20));
        }
        Some(PasskeyTurn(slot))
    }
}
impl Drop for PasskeyTurn<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn ask_passkey(shared: &Arc<Shared>, connection: &Arc<Connection>, request: &Request) -> Result<Value, Refusal> {
    let _turn = PasskeyTurn::take(&shared.asking_passkey).ok_or("rate-limited")?;
    let gone = || connection.closed.load(Ordering::SeqCst) || request.cancelled.load(Ordering::SeqCst);
    let databases = || shared.registry.lock().unwrap().clone();
    let ask = |question: Question| {
        let ticket = shared.next.fetch_add(1, Ordering::SeqCst);
        let (answer, answered) = mpsc::channel();
        (shared.events)(Event::AskPasskey { ticket, question, answer });
        let choice = connection.wait_unless(&answered, &request.cancelled);
        if choice.is_none() {
            (shared.events)(Event::Withdraw { ticket });
        }
        match choice {
            Some(Answer::Choose(i)) if !gone() => Ok(i),
            Some(Answer::Elsewhere) => Err("elsewhere"),
            _ => Err("declined"),
        }
    };
    let (mut plan, mut question) = request.plan(&databases())?;
    if matches!(plan, Plan::Unlock) {
        ask(question)?;
        (shared.events)(Event::Unlock { db: None });
        let end = Instant::now() + ANSWER;
        while !databases().iter().any(|d| d.vault.is_some()) {
            if gone() || Instant::now() >= end {
                return Err("declined");
            }
            thread::sleep(Duration::from_millis(100));
        }
        (plan, question) = request.plan(&databases())?;
    }
    let chosen = ask(question)?;
    match plan {
        Plan::Unlock => Err("locked"), // locked again at once
        Plan::Exists => Err("exists"),
        Plan::SignIn(rows) => request.sign(&databases(), *rows.get(chosen).ok_or("declined")?),
        Plan::Create(places) => {
            let place = *places.get(chosen).ok_or("declined")?;
            let (mut made, destination) = request.make(&databases(), place)?;
            let (done, finished) = mpsc::channel();
            let passkey = PasskeyFields(std::mem::take(&mut made.fields.0));
            (shared.events)(Event::SavePasskey { db: place.0, destination, passkey, done });
            // The site hears of the passkey only once it is in the file.
            if finished.recv() == Ok(true) { Ok(registration(&made)) } else { Err("save-failed") }
        }
    }
}
