//! The native-messaging host a browser starts. It relays whole frames between the browser
//! (stdin and stdout) and the app's socket, and answers only the `host` control frames of the
//! bridge protocol, sections 1 and 2. It never looks into other frames and logs nothing.
//!
//! The socket is beside this program: a sandboxed browser can see that folder and little else.
use std::{
    io::ErrorKind,
    os::{fd::{AsRawFd, RawFd}, unix::net::UnixStream},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const TO_APP: usize = 65_536;
const TO_BROWSER: usize = 1_048_576;
const RETRY: Duration = Duration::from_secs(10);

/// Cuts a byte stream into whole frames, prefix included.
#[derive(Default)]
struct Frames {
    data: Vec<u8>,
    skip: usize,
}
impl Frames {
    /// `Err` reports one frame over the limit, whose bytes are skipped.
    fn next(&mut self, limit: usize) -> Option<Result<Vec<u8>, ()>> {
        let n = self.skip.min(self.data.len());
        self.data.drain(..n);
        self.skip -= n;
        if self.skip > 0 || self.data.len() < 4 {
            return None;
        }
        let n = u32::from_le_bytes(self.data[..4].try_into().unwrap()) as usize;
        if n > limit {
            self.skip = n + 4;
            return Some(Err(()));
        }
        (self.data.len() >= n + 4).then(|| Ok(self.data.drain(..n + 4).collect()))
    }
}

struct Relay {
    socket: PathBuf,
    app: Option<UnixStream>,
    to_browser: Vec<u8>,
    to_app: Vec<u8>,
    from_app: Frames,
    retry_until: Option<Instant>,
}

impl Relay {
    fn event(&mut self, body: &str) {
        self.to_browser.extend((body.len() as u32).to_le_bytes());
        self.to_browser.extend(body.as_bytes());
    }
    fn unavailable(&mut self, reason: &str) {
        self.event(&format!(r#"{{"v":1,"t":"host","event":"unavailable","reason":"{reason}"}}"#));
    }
    fn disconnect(&mut self) {
        self.app = None;
        self.to_app.clear();
        self.from_app = Frames::default();
    }
    fn lost(&mut self) {
        self.disconnect();
        self.unavailable("closed");
    }
    fn connect(&mut self) -> bool {
        // Through a handle on the folder, since a socket's own path may have at most 107 bytes.
        let folder = self.socket.parent().and_then(|p| std::fs::File::open(p).ok());
        let path = folder.as_ref().map(|f| PathBuf::from(format!("/proc/self/fd/{}/keeforge.sock", f.as_raw_fd())));
        self.app = path.and_then(|p| UnixStream::connect(p).ok()).filter(|s| s.set_nonblocking(true).is_ok());
        if self.app.is_some() {
            self.event(r#"{"v":1,"t":"host","event":"connected"}"#);
        }
        self.app.is_some()
    }
    fn from_browser(&mut self, frame: Vec<u8>) {
        let host = serde_json::from_slice::<serde_json::Value>(&frame[4..]).ok().filter(|v| v["t"] == "host");
        let Some(v) = host else {
            if self.app.is_some() {
                self.to_app.extend(frame);
            }
            return;
        };
        match v["cmd"].as_str() {
            Some("connect") => {
                self.retry_until = None;
                self.disconnect();
                if !self.connect() {
                    self.unavailable("not-running");
                }
            }
            Some("launch") => {
                self.disconnect();
                launch();
                self.retry_until = Some(Instant::now() + RETRY);
            }
            _ => {}
        }
    }
}

/// Asks the desktop to open the app. Inside a sandbox xdg-open goes through the portal.
fn launch() {
    let child = Command::new("xdg-open").arg("keeforge-gnome:open").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    if let Ok(mut child) = child {
        std::thread::spawn(move || child.wait());
    }
}

fn nonblocking(fd: RawFd) {
    // SAFETY: plain flag changes on a descriptor this process owns.
    unsafe { libc::fcntl(fd, libc::F_SETFL, libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK) };
}

fn result(n: isize) -> std::io::Result<usize> {
    if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
}
fn transient(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}
/// `false` at the end of the stream or on an error.
fn read(fd: RawFd, out: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 16_384];
    // SAFETY: the buffer is valid for its whole length.
    match result(unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) }) {
        Ok(0) => false,
        Ok(n) => {
            out.extend(&buf[..n]);
            true
        }
        Err(e) => transient(&e),
    }
}
fn write(fd: RawFd, data: &mut Vec<u8>) -> bool {
    // SAFETY: the buffer is valid for its whole length. Rust ignores SIGPIPE, so a closed peer is an error.
    match result(unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) }) {
        Ok(n) => {
            data.drain(..n);
            true
        }
        Err(e) => transient(&e),
    }
}

fn main() {
    let folder = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default();
    let mut r = Relay { socket: folder.join("keeforge.sock"), app: None, to_browser: vec![], to_app: vec![], from_app: Frames::default(), retry_until: None };
    let (input, output) = (0, 1);
    nonblocking(input);
    nonblocking(output);
    if !r.connect() {
        r.unavailable("not-running");
    }
    let mut from_browser = Frames::default();
    loop {
        if let Some(end) = r.retry_until {
            if r.connect() {
                r.retry_until = None;
            } else if Instant::now() >= end {
                r.retry_until = None;
                r.unavailable("not-running");
            }
        }
        // Full queues stop reading, which holds back whoever is writing.
        let room = r.to_browser.len() < 2 * TO_BROWSER;
        let when = |on: bool, e: i16| if on { e } else { 0 };
        let app = r.app.as_ref().map_or(-1, |s| s.as_raw_fd());
        let mut fds = [
            libc::pollfd { fd: input, events: when(room && r.to_app.len() < 2 * TO_APP, libc::POLLIN), revents: 0 },
            libc::pollfd { fd: if r.to_browser.is_empty() { -1 } else { output }, events: libc::POLLOUT, revents: 0 },
            libc::pollfd { fd: app, events: when(room, libc::POLLIN) | when(!r.to_app.is_empty(), libc::POLLOUT), revents: 0 },
        ];
        // SAFETY: `fds` is a valid array of the given length.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 3, if r.retry_until.is_some() { 100 } else { -1 }) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        // The app's descriptor is handled first: a `launch` or `connect` below may replace it.
        let end = libc::POLLHUP | libc::POLLERR;
        if fds[2].revents & (libc::POLLIN | end) != 0 {
            if read(app, &mut r.from_app.data) {
                while let Some(frame) = r.from_app.next(TO_BROWSER) {
                    match frame {
                        Ok(f) => r.to_browser.extend(f),
                        Err(()) => {
                            r.lost();
                            break;
                        }
                    }
                }
            } else {
                r.lost();
            }
        }
        if r.app.is_some() && fds[2].revents & libc::POLLOUT != 0 && !write(app, &mut r.to_app) {
            r.lost();
        }
        if fds[0].revents & (libc::POLLIN | end) != 0 {
            if !read(input, &mut from_browser.data) {
                return;
            }
            while let Some(frame) = from_browser.next(TO_APP) {
                match frame {
                    Ok(f) => r.from_browser(f),
                    Err(()) => r.lost(),
                }
            }
        }
        if fds[1].revents & end != 0 || (fds[1].revents & libc::POLLOUT != 0 && !write(output, &mut r.to_browser)) {
            return;
        }
    }
}
