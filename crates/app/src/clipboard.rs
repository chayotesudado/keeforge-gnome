//! Copied secrets. Clipboard managers are asked not to keep them, and what is
//! offered turns empty after the timeout. That works even when the window has
//! no focus, where Wayland does not let an app replace the clipboard.
//!
//! GNOME Shell keeps a copy of any text and offers it again once the app that
//! owned the clipboard lets go of it. So this never lets go: it puts empty text
//! in place of the secret, as soon as a window has the focus, which also
//! replaces the shell's copy.
use gtk::{gdk, gio, glib, prelude::*, subclass::prelude::*};
use std::{cell::RefCell, future::Future, pin::Pin};
use zeroize::Zeroizing;

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct Secret(pub RefCell<Zeroizing<String>>);

    #[glib::object_subclass]
    impl ObjectSubclass for Secret {
        const NAME: &'static str = "KeeForgeSecretContent";
        type Type = super::Secret;
        type ParentType = gdk::ContentProvider;
    }
    impl ObjectImpl for Secret {}

    pub const HINT: &str = "x-kde-passwordManagerHint";

    impl ContentProviderImpl for Secret {
        fn formats(&self) -> gdk::ContentFormats {
            gdk::ContentFormatsBuilder::new().add_mime_type("text/plain;charset=utf-8").add_mime_type("text/plain").add_mime_type(HINT).build()
        }
        fn write_mime_type_future(
            &self,
            mime_type: &str,
            stream: &gio::OutputStream,
            priority: glib::Priority,
        ) -> Pin<Box<dyn Future<Output = Result<(), glib::Error>> + 'static>> {
            let data = if mime_type == HINT { b"secret".to_vec() } else { self.0.borrow().as_bytes().to_vec() };
            let stream = stream.clone();
            Box::pin(async move { stream.write_all_future(Zeroizing::new(data), priority).await.map(|_| ()).map_err(|(_, e)| e) })
        }
    }
}

glib::wrapper! {
    pub struct Secret(ObjectSubclass<imp::Secret>) @extends gdk::ContentProvider;
}

thread_local! {
    static CURRENT: RefCell<Option<Secret>> = const { RefCell::new(None) };
    /// Emptied, but the shell still has a copy.
    static EMPTIED: RefCell<Option<Secret>> = const { RefCell::new(None) };
}

pub fn copy(text: &str, clear_after: u32) {
    empty();
    let secret: Secret = glib::Object::new();
    *secret.imp().0.borrow_mut() = Zeroizing::new(text.into());
    let Some(display) = gdk::Display::default() else { return };
    if display.clipboard().set_content(Some(&secret)).is_err() {
        return;
    }
    EMPTIED.take();
    let weak = secret.downgrade();
    CURRENT.set(Some(secret));
    if clear_after > 0 {
        glib::timeout_add_seconds_local_once(clear_after, move || {
            if weak.upgrade().is_some_and(|s| CURRENT.with_borrow(|c| c.as_ref() == Some(&s))) {
                clear();
            }
        });
    }
}

fn empty() {
    if let Some(secret) = CURRENT.take() {
        *secret.imp().0.borrow_mut() = Default::default();
        EMPTIED.set(Some(secret));
    }
}

/// Clears what this app copied, and leaves anyone else's copy alone.
pub fn clear() {
    empty();
    replace_shell_copy();
}

/// Call this when a window gets the focus, too.
pub fn replace_shell_copy() {
    if !gtk::Window::list_toplevels().iter().any(|w| w.downcast_ref::<gtk::Window>().is_some_and(|w| w.is_active())) {
        return;
    }
    let (Some(secret), Some(display)) = (EMPTIED.take(), gdk::Display::default()) else { return };
    let clipboard = display.clipboard();
    if clipboard.content().as_ref() == Some(secret.upcast_ref()) {
        let _ = clipboard.set_content(Some(&glib::Object::new::<Secret>()));
        // The app may be about to quit.
        display.sync();
    }
}
