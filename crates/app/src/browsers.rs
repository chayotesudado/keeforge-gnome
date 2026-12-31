//! Setting browsers up and running the bridge they connect to.
use crate::ignore;
use crate::{app::App, settings};
use adw::prelude::*;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use gtk::{gio, glib};
use keeforge_core::bridge::{passkeys::{Answer, Question, Row}, sanitized, Event, Server, FIREFOX_EXTENSION, HOST_BINARY, HOST_NAME, PASSKEY_EXTENSION};
use std::{collections::HashMap, fs, io::{self, Read, Write}, os::unix::fs::{OpenOptionsExt, PermissionsExt}, path::PathBuf, rc::Rc, sync::mpsc::Sender};
use x25519_dalek::StaticSecret;

pub const ADDON: &str = "https://addons.mozilla.org/firefox/addon/keeforge/";

pub const RELEASES: &str = "https://github.com/chayotesudado/keeforge-gnome/releases";

pub struct Target {
    pub id: &'static str,
    pub name: &'static str,
    pub detail: &'static str,
    /// Below the home folder.
    folder: &'static str,
}

pub const TARGETS: [Target; 2] = [
    Target {
        id: "firefox-flatpak",
        name: "Firefox (Flatpak)",
        detail: "Installed from Flathub or GNOME Software",
        folder: ".var/app/org.mozilla.firefox/.mozilla/native-messaging-hosts",
    },
    Target { id: "firefox", name: "Firefox (System Package)", detail: "Installed with your distribution", folder: ".mozilla/native-messaging-hosts" },
];

impl Target {
    pub fn folder(&self) -> PathBuf {
        glib::home_dir().join(self.folder)
    }
    /// The sandbox shows only folders it was given, so one that is missing cannot be set up.
    pub fn is_available(&self) -> bool {
        self.folder().is_dir()
    }

    /// Where the browser itself sees the folder: a Flatpak browser finds its own files at the usual place.
    fn seen_folder(&self) -> PathBuf {
        glib::home_dir().join(".mozilla/native-messaging-hosts")
    }

    pub fn install(&self) -> io::Result<()> {
        let folder = self.folder();
        let source = std::env::var_os("KEEFORGE_BROWSER_HOST").map_or_else(|| PathBuf::from("/app/libexec").join(HOST_BINARY), PathBuf::from);
        // Replaced by renaming, since a running browser may be using the old one.
        let place = |name: &str, data: &[u8], mode: u32| -> io::Result<()> {
            // The browser can write here too, so nothing found here is trusted: a link would lead
            // the write elsewhere, and a pipe would never end.
            let (path, temp) = (folder.join(name), folder.join(format!(".keeforge-{:016x}.tmp", rand::random::<u64>())));
            let same = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path).is_ok_and(|f| {
                let mut old = vec![];
                f.take(data.len() as u64 + 1).read_to_end(&mut old).is_ok() && old == data
            });
            if same {
                return Ok(());
            }
            let write = || {
                let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
                f.write_all(data)?;
                f.set_permissions(fs::Permissions::from_mode(mode))?;
                drop(f);
                fs::rename(&temp, path)
            };
            write().inspect_err(|_| ignore(fs::remove_file(&temp)))
        };
        place(HOST_BINARY, &fs::read(source)?, 0o755)?;
        let manifest = serde_json::json!({
            "name": HOST_NAME,
            "description": "KeeForge",
            "path": self.seen_folder().join(HOST_BINARY),
            "type": "stdio",
            "allowed_extensions": [FIREFOX_EXTENSION, PASSKEY_EXTENSION],
        });
        place(&format!("{HOST_NAME}.json"), serde_json::to_string_pretty(&manifest)?.as_bytes(), 0o644)
    }

    pub fn uninstall(&self) {
        for name in [format!("{HOST_NAME}.json"), HOST_BINARY.into()] {
            let _ = fs::remove_file(self.folder().join(name));
        }
    }
}

/// The bridge's own key, kept in the keyring and made on first use.
fn app_key() -> Result<(StaticSecret, bool), String> {
    let schema = libsecret::Schema::new("io.github.chayotesudado.KeeForge.BrowserBridge", libsecret::SchemaFlags::NONE, HashMap::from([("kind", libsecret::SchemaAttributeType::String)]));
    let attributes = HashMap::from([("kind", "static-key")]);
    let stored = libsecret::password_lookup_sync(Some(&schema), attributes.clone(), gio::Cancellable::NONE).map_err(|e| e.to_string())?;
    if let Some(text) = stored {
        let key: [u8; 32] = B64.decode(text.as_str()).ok().and_then(|k| k.try_into().ok()).ok_or("The browser key in the keyring is damaged")?;
        return Ok((StaticSecret::from(key), false));
    }
    let key = StaticSecret::random_from_rng(rand::rngs::OsRng);
    libsecret::password_store_sync(Some(&schema), attributes, None, "KeeForge browser connection", &B64.encode(key.to_bytes()), gio::Cancellable::NONE)
        .map_err(|e| e.to_string())?;
    Ok((key, true))
}

impl App {
    /// Brings the bridge in line with the settings. Gives the first problem met.
    pub async fn sync_bridge(self: &Rc<Self>) -> Result<(), String> {
        // One at a time: two at once on first use could each make a key.
        let _ = self.bridge_turn.1.recv().await;
        let result = self.sync_bridge_now().await;
        let _ = self.bridge_turn.0.try_send(());
        result
    }

    async fn sync_bridge_now(self: &Rc<Self>) -> Result<(), String> {
        let wanted = self.settings.borrow().browsers.clone();
        if wanted.is_empty() {
            self.bridge.take();
            self.update_hold();
            return Ok(());
        }
        if self.bridge.borrow().is_none() {
            let (key, new) = gio::spawn_blocking(app_key).await.map_err(|_| "The keyring did not answer".to_owned())??;
            if new {
                // Browsers know the app by its key. Forgetting them lets them offer to pair again.
                self.settings.borrow_mut().paired.clear();
                self.settings.borrow().save();
            }
            let (send, receive) = async_channel::unbounded();
            // Read on a server thread, so the settings are copied into a shared cell.
            let options = self.generator.clone();
            let server = Server::new(
                key,
                env!("CARGO_PKG_VERSION"),
                self.registry.clone(),
                self.settings.borrow().paired.clone(),
                move || keeforge_core::generator::generate(&options.lock().unwrap()).to_string(),
                move |e| ignore(send.send_blocking(e)),
            );
            self.bridge.replace(Some(server));
            let app = Rc::downgrade(self);
            glib::spawn_future_local(async move {
                while let Ok(event) = receive.recv().await {
                    let Some(app) = app.upgrade() else { return };
                    app.bridge_event(event);
                }
            });
        }
        let mut result = Ok(());
        for t in &TARGETS {
            let bridge = self.bridge.borrow();
            let server = bridge.as_ref().unwrap();
            if wanted.iter().any(|w| w == t.id) {
                if let Err(e) = t.install().and_then(|_| server.listen(&t.folder())) {
                    result = result.and(Err(format!("{}: {e}", t.name)));
                }
            } else {
                server.stop_listening(&t.folder());
            }
        }
        self.update_hold();
        result
    }

    fn bridge_event(self: &Rc<Self>, event: Event) {
        match event {
            Event::AskPairing { ticket, name, code, answer } => {
                let name = if name.is_empty() { "A browser".into() } else { name };
                let dialog = adw::AlertDialog::new(
                    Some("Pair Browser?"),
                    Some(&format!("“{name}” asks to use KeeForge to sign you in. Allow this only if you started it and the add-on shows the same code.")),
                );
                let label = gtk::Label::builder().label(format!("{} {}", &code[..3], &code[3..])).css_classes(["title-1", "numeric"]).build();
                dialog.set_extra_child(Some(&label));
                dialog.add_responses(&[("no", "_Cancel"), ("yes", "_Allow")]);
                dialog.set_response_appearance("yes", adw::ResponseAppearance::Suggested);
                // It can appear while someone types.
                dialog.set_default_response(Some("no"));
                dialog.set_close_response("no");
                dialog.connect_response(None, move |_, r| ignore(answer.send(r == "yes")));
                self.ask(ticket, dialog);
            }
            Event::AskSave { ticket, proposal, answer } => {
                let user = if proposal.username.is_empty() { String::new() } else { format!(" for “{}”", proposal.username) };
                let dialog = adw::AlertDialog::new(Some("Save Login?"), Some(&format!("Your browser offers a login{user} on {}.", proposal.host)));
                let names: Vec<_> = proposal.databases.iter().map(|d| d.1.as_str()).collect();
                let row = adw::ComboRow::builder().title("Database").model(&gtk::StringList::new(&names)).build();
                let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build();
                list.append(&row);
                dialog.set_extra_child(Some(&list));
                dialog.add_responses(&[("no", "_Don’t Save"), ("yes", "_Save")]);
                dialog.set_response_appearance("yes", adw::ResponseAppearance::Suggested);
                dialog.set_default_response(Some("no"));
                dialog.set_close_response("no");
                let row = row.downgrade();
                dialog.connect_response(None, move |_, r| {
                    let chosen = row.upgrade().and_then(|r| proposal.databases.get(r.selected() as usize)).map(|d| d.0);
                    ignore(answer.send(chosen.filter(|_| r == "yes")));
                });
                self.ask(ticket, dialog);
            }
            Event::AskPasskey { ticket, question, answer } => self.ask_passkey(ticket, question, answer),
            Event::SavePasskey { db, destination, passkey, done } => {
                let Some(window) = self.window_of(db) else { return ignore(done.send(false)) };
                glib::spawn_future_local(async move {
                    let saved = window.edit(move |v| destination.save(v, &passkey)).await;
                    if saved.is_some() {
                        window.toast("Passkey saved");
                    }
                    ignore(done.send(saved.is_some()));
                });
            }
            Event::Withdraw { ticket } => {
                if let Some(d) = self.questions.borrow_mut().remove(&ticket).and_then(|d| d.upgrade()) {
                    d.force_close();
                }
            }
            Event::Save { db, draft, done } => {
                let Some(window) = self.window_of(db) else { return ignore(done.send(false)) };
                glib::spawn_future_local(async move {
                    let saved = window.edit(move |v| v.add_entry(v.root().uuid(), &draft)).await;
                    if saved.is_some() {
                        window.toast("Login saved from your browser");
                    }
                    ignore(done.send(saved.is_some()));
                });
            }
            Event::Reveal { db, entry } => {
                if let Some(w) = self.window_of(db) {
                    w.reveal(entry);
                    w.window.present();
                }
            }
            Event::Unlock { db } => {
                let locked = || self.windows.borrow().iter().find(|w| w.is_locked()).cloned();
                match db.and_then(|db| self.window_of(db)).or_else(locked) {
                    Some(w) => w.window.present(),
                    None => self.present(),
                }
            }
            Event::Browsers(list) => {
                self.settings.borrow_mut().paired = list;
                self.settings.borrow().save();
                if let Some(refresh) = &*self.browsers_changed.borrow() {
                    refresh();
                }
            }
        }
    }

    fn ask_passkey(self: &Rc<Self>, ticket: u64, question: Question, answer: Sender<Answer>) {
        let (heading, body, yes, rows, suggested) = match question {
            Question::Unlock { host } => ("Unlock to Use Passkeys?", format!("{host} asks for a passkey, and KeeForge is locked."), "_Unlock", vec![], 0),
            Question::SignIn { host, passkeys } => ("Sign In With Passkey?", format!("{host} asks you to sign in."), "_Sign In", passkeys, 0),
            Question::Create { host, username, places, suggested } => {
                let user = if username.is_empty() { String::new() } else { format!(" for “{username}”") };
                ("Save Passkey?", format!("{host} wants to create a passkey{user}."), "_Save", places, suggested)
            }
            Question::Exists { host } => ("Passkey Already Saved", format!("KeeForge already has a passkey for this account on {host}."), "_OK", vec![], 0),
        };
        let dialog = adw::AlertDialog::new(Some(heading), Some(&body));
        let saving = yes == "_Save";
        let text = |r: &Row| if r.detail.is_empty() { r.title.clone() } else { format!("{} — {}", r.title, r.detail) };
        let combo = (rows.len() > 1).then(|| {
            let names: Vec<_> = rows.iter().map(text).collect();
            let names: Vec<_> = names.iter().map(String::as_str).collect();
            let title = if saving { "Save In" } else { "Passkey" };
            let combo = adw::ComboRow::builder().title(title).model(&gtk::StringList::new(&names)).build();
            combo.set_selected(suggested as u32);
            combo
        });
        let shown = combo.clone().map(|c| c.upcast::<gtk::Widget>()).or_else(|| rows.first().map(|r| crate::window::row(&r.title, &r.detail).upcast()));
        if let Some(shown) = shown {
            let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build();
            list.append(&shown);
            dialog.set_extra_child(Some(&list));
        }
        dialog.add_responses(&[("no", "_Cancel"), ("elsewhere", "Use _Another Device"), ("yes", yes)]);
        dialog.set_response_appearance("yes", adw::ResponseAppearance::Suggested);
        // It can appear while someone types.
        dialog.set_default_response(Some("no"));
        dialog.set_close_response("no");
        let window = self.front_window();
        let hidden = !window.window.is_visible();
        let (combo, weak) = (combo.map(|c| c.downgrade()), window.window.downgrade());
        let unlocking = yes == "_Unlock";
        dialog.connect_response(None, move |_, r| {
            let chosen = combo.as_ref().and_then(|c| c.upgrade()).map_or(0, |c| c.selected() as usize);
            let reply = match r {
                "yes" => Answer::Choose(chosen),
                "elsewhere" => Answer::Elsewhere,
                _ => Answer::Cancel,
            };
            // Back into the background, unless there is more to see: the unlock page, or how saving went.
            if hidden && !(r == "yes" && (saving || unlocking)) {
                ignore(weak.upgrade().map(|w| w.set_visible(false)));
            }
            ignore(answer.send(reply));
        });
        self.ask(ticket, dialog);
    }

    fn ask(self: &Rc<Self>, ticket: u64, dialog: adw::AlertDialog) {
        let mut questions = self.questions.borrow_mut();
        questions.retain(|_, d| d.upgrade().is_some());
        questions.insert(ticket, dialog.downgrade());
        let window = self.front_window();
        window.window.present();
        dialog.present(Some(&window.window));
    }

    pub fn paired_name(name: &str) -> String {
        let n = sanitized(name);
        if n.is_empty() { "Unnamed browser".into() } else { n }
    }
}

/// Also used for the generator, whose settings the bridge reads from another thread.
pub fn save_generator(app: &App, change: impl FnOnce(&mut settings::Settings)) {
    change(&mut app.settings.borrow_mut());
    app.settings.borrow().save();
    *app.generator.lock().unwrap() = app.settings.borrow().generator();
}
