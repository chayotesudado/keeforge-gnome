mod app;
mod browsers;
mod clipboard;
mod details;
mod editor;
mod prefs;
mod settings;
mod window;

use adw::prelude::*;
use app::App;
use gtk::{gio, glib};
use std::{cell::RefCell, rc::Rc};

fn main() -> glib::ExitCode {
    // Secrets must not end up in a core dump.
    // SAFETY: a plain system call with constant arguments.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    let gtk = adw::Application::builder().application_id(app::ID).flags(gio::ApplicationFlags::HANDLES_OPEN).register_session(true).build();
    let app: Rc<RefCell<Option<Rc<App>>>> = Default::default();
    let state = app.clone();
    gtk.connect_startup(move |g| {
        gtk::Window::set_default_icon_name(app::ID);
        *state.borrow_mut() = Some(App::new(g));
    });
    let get = move || app.borrow().clone().expect("set at startup");
    let state = get.clone();
    gtk.connect_activate(move |_| state().present());
    gtk.connect_open(move |_, files, _| {
        let app = get();
        for f in files {
            // Other addresses, such as the browser's `keeforge-gnome:open`, only bring the app up.
            match f.path().filter(|_| f.is_native()) {
                Some(p) => app.open(&p),
                None => app.present(),
            }
        }
    });
    gtk.run()
}

/// For results that nobody waits for, such as a closed dialog's.
fn ignore<T>(_: T) {}
