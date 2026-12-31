//! What all windows share.
use crate::{prefs, settings::Settings, window::Window};
use adw::prelude::*;
use gtk::{gio, glib};
use keeforge_core::{bridge::{Registry, Server}, generator::Options, vault::Uuid};
use std::{
    cell::RefCell,
    collections::HashMap,
    path::Path,
    rc::Rc,
    sync::{Arc, Mutex},
};

pub const ID: &str = "io.github.chayotesudado.KeeForge";

pub struct App {
    pub gtk: adw::Application,
    pub settings: RefCell<Settings>,
    pub generator: Arc<Mutex<Options>>,
    pub registry: Registry,
    pub windows: RefCell<Vec<Rc<Window>>>,
    pub bridge: RefCell<Option<Server>>,
    /// Holds one token: changes to the bridge run one after the other.
    pub bridge_turn: (async_channel::Sender<()>, async_channel::Receiver<()>),
    pub questions: RefCell<HashMap<u64, glib::WeakRef<adw::AlertDialog>>>,
    /// Refreshes the preferences while they are open.
    pub browsers_changed: RefCell<Option<Box<dyn Fn()>>>,
    hold: RefCell<Option<gio::ApplicationHoldGuard>>,
}

impl App {
    pub fn new(gtk: &adw::Application) -> Rc<Self> {
        let settings = Settings::load();
        let bridge_turn = async_channel::bounded(1);
        bridge_turn.0.try_send(()).unwrap();
        let app = Rc::new(App {
            gtk: gtk.clone(),
            generator: Arc::new(Mutex::new(settings.generator())),
            settings: RefCell::new(settings),
            registry: Default::default(),
            windows: Default::default(),
            bridge: Default::default(),
            bridge_turn,
            questions: Default::default(),
            browsers_changed: Default::default(),
            hold: Default::default(),
        });
        app.add_actions();
        let weak = Rc::downgrade(&app);
        gtk.connect_screensaver_active_notify(move |g| {
            let Some(app) = weak.upgrade() else { return };
            if g.is_screensaver_active() && app.settings.borrow().lock_with_screen {
                app.lock_all();
            }
        });
        let weak = Rc::downgrade(&app);
        glib::timeout_add_seconds_local(5, move || {
            let Some(app) = weak.upgrade() else { return glib::ControlFlow::Break };
            let minutes = app.settings.borrow().lock_after as u64;
            if minutes > 0 {
                app.each_window(|w| w.lock_if_idle(minutes * 60));
            }
            app.each_window(|w| w.watch_file());
            glib::ControlFlow::Continue
        });
        let starting = app.clone();
        glib::spawn_future_local(async move {
            if let Err(e) = starting.sync_bridge().await {
                starting.front_window().toast(&format!("Browser filling is off: {e}"));
            }
        });
        app
    }

    /// Windows can close themselves meanwhile, so this works on a copy.
    fn each_window(&self, f: impl Fn(&Rc<Window>)) {
        let all = self.windows.borrow().clone();
        all.iter().for_each(f);
    }
    pub fn lock_all(&self) {
        self.each_window(|w| w.lock());
    }
    pub fn window_of(&self, db: Uuid) -> Option<Rc<Window>> {
        self.windows.borrow().iter().find(|w| w.database() == Some(db)).cloned()
    }
    /// The window in use, or a new one.
    pub fn front_window(self: &Rc<Self>) -> Rc<Window> {
        let active = self.gtk.active_window();
        let windows = self.windows.borrow().clone();
        let found = windows.iter().find(|w| active.as_ref() == Some(w.window.upcast_ref())).or(windows.first()).cloned();
        found.unwrap_or_else(|| Window::new(self))
    }
    pub fn present(self: &Rc<Self>) {
        // A fresh start goes to the database used last.
        let last = self.settings.borrow().recent.first().map(|r| r.path.clone()).filter(|p| p.exists());
        let fresh = self.windows.borrow().is_empty();
        match last {
            Some(path) if fresh => self.open(&path),
            _ => self.front_window().window.present(),
        }
    }
    pub fn open(self: &Rc<Self>, path: &Path) {
        let known = self.windows.borrow().iter().find(|w| w.path().as_deref() == Some(path)).cloned();
        let window = known.unwrap_or_else(|| {
            let free = self.windows.borrow().iter().find(|w| w.path().is_none()).cloned();
            let w = free.unwrap_or_else(|| Window::new(self));
            w.show_unlock(path);
            w
        });
        window.window.present();
    }

    /// Browsers can only reach a running app, so it stays when its windows close.
    pub fn update_hold(&self) {
        let on = self.stays_running();
        let mut hold = self.hold.borrow_mut();
        if on != hold.is_some() {
            *hold = on.then(|| self.gtk.hold());
            if on {
                ask_for_background();
            }
        }
    }
    pub fn stays_running(&self) -> bool {
        self.settings.borrow().background && self.bridge.borrow().is_some()
    }

    fn add_actions(self: &Rc<Self>) {
        let add = |name: &str, keys: &[&str], f: Box<dyn Fn(&Rc<App>)>| {
            let action = gio::SimpleAction::new(name, None);
            let weak = Rc::downgrade(self);
            action.connect_activate(move |_, _| {
                if let Some(app) = weak.upgrade() {
                    f(&app);
                }
            });
            self.gtk.add_action(&action);
            self.gtk.set_accels_for_action(&format!("app.{name}"), keys);
        };
        self.gtk.set_accels_for_action("window.close", &["<Control>w"]);
        add("quit", &["<Control>q"], Box::new(|app| {
            crate::clipboard::clear();
            app.bridge.take();
            let app = app.clone();
            glib::spawn_future_local(async move {
                // A change that is being saved is not thrown away.
                let windows = app.windows.borrow().clone();
                for w in windows {
                    w.saved().await;
                }
                app.gtk.quit();
            });
        }));
        add("new-window", &["<Control><Shift>n"], Box::new(|app| Window::new(app).window.present()));
        add("preferences", &["<Control>comma"], Box::new(|app| prefs::show(app, &app.front_window().window)));
        add("about", &[], Box::new(|app| {
            let about = adw::AboutDialog::builder()
                .application_name("KeeForge")
                .application_icon(ID)
                .version(env!("CARGO_PKG_VERSION"))
                .developer_name("chayotesudado")
                .license_type(gtk::License::Gpl30Only)
                .comments("An unofficial GNOME version of KeeForge, the KeePass password manager.")
                .website("https://github.com/KeeForge/KeeForge")
                .build();
            about.add_acknowledgement_section(Some("Based on"), &["KeeForge https://github.com/KeeForge/KeeForge"]);
            about.present(Some(&app.front_window().window));
        }));
    }
}

/// GNOME may stop a sandboxed app without windows that has not asked for this.
fn ask_for_background() {
    glib::spawn_future_local(async {
        let options = glib::VariantDict::new(None);
        options.insert("reason", "Fill logins in your browser after the window is closed");
        let result = async {
            let bus = gio::bus_get_future(gio::BusType::Session).await?;
            let arguments = glib::Variant::tuple_from_iter(["".to_variant(), options.end()]);
            let (name, path) = ("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop");
            bus.call_future(Some(name), path, "org.freedesktop.portal.Background", "RequestBackground", Some(&arguments), None, gio::DBusCallFlags::NONE, -1).await
        };
        // Outside a sandbox there may be no portal, and no need for one.
        if let Err(e) = result.await {
            glib::g_warning!("KeeForge", "No permission to run in the background: {e}");
        }
    });
}
