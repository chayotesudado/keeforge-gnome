use crate::ignore;
use crate::{app::App, browsers::{ADDON, RELEASES, TARGETS}, window::{flat, row}};
use adw::prelude::*;
use gtk::{gio, glib};
use std::{cell::RefCell, rc::Rc};

fn choice(title: &str, subtitle: &str, choices: &'static [(u32, &'static str)], current: u32, set: impl Fn(u32) + 'static) -> adw::ComboRow {
    let names: Vec<_> = choices.iter().map(|c| c.1).collect();
    let r = adw::ComboRow::builder().title(title).subtitle(subtitle).model(&gtk::StringList::new(&names)).build();
    r.set_selected(choices.iter().position(|c| c.0 == current).unwrap_or(0) as u32);
    r.connect_selected_notify(move |r| set(choices[r.selected() as usize].0));
    r
}

pub fn show(app: &Rc<App>, parent: &adw::ApplicationWindow) {
    let dialog = adw::PreferencesDialog::new();
    let s = app.settings.borrow().clone();
    let setter = |change: fn(&mut crate::settings::Settings, u32)| {
        let app = app.clone();
        move |v: u32| {
            change(&mut app.settings.borrow_mut(), v);
            app.settings.borrow().save();
        }
    };
    let switch = |title: &str, subtitle: &str, on: bool, change: fn(&mut crate::settings::Settings, u32)| {
        let r = adw::SwitchRow::builder().title(title).subtitle(subtitle).active(on).build();
        let set = setter(change);
        r.connect_active_notify(move |r| set(r.is_active() as u32));
        r
    };

    let security = adw::PreferencesPage::builder().title("Security").icon_name("channel-secure-symbolic").name("security").build();
    let lock = adw::PreferencesGroup::builder().title("Locking").build();
    const LOCK: &[(u32, &str)] = &[(1, "1 minute"), (5, "5 minutes"), (10, "10 minutes"), (30, "30 minutes"), (60, "1 hour"), (0, "Never")];
    lock.add(&choice("Lock Automatically", "After no activity in KeeForge", LOCK, s.lock_after, setter(|s, v| s.lock_after = v)));
    lock.add(&switch("Lock With the Screen", "", s.lock_with_screen, |s, v| s.lock_with_screen = v != 0));
    security.add(&lock);
    let copying = adw::PreferencesGroup::builder().title("Clipboard").build();
    const CLEAR: &[(u32, &str)] = &[(10, "10 seconds"), (30, "30 seconds"), (60, "1 minute"), (120, "2 minutes"), (0, "Never")];
    copying.add(&choice("Clear Copied Text", "Locking always clears it", CLEAR, s.clear_clipboard, setter(|s, v| s.clear_clipboard = v)));
    security.add(&copying);
    dialog.add(&security);

    let page = adw::PreferencesPage::builder().title("Browsers").icon_name("web-browser-symbolic").name("browsers").build();
    let setup = adw::PreferencesGroup::builder().title("Fill Logins In").description("Turn on your browser, restart it, then pair it from each KeeForge add-on you use.").build();
    for t in &TARGETS {
        let available = t.is_available();
        let r = adw::SwitchRow::builder().title(t.name).subtitle(if available { t.detail } else { "Not found" }).sensitive(available).active(s.browsers.iter().any(|b| b == t.id)).build();
        let (app, weak) = (app.clone(), dialog.downgrade());
        r.connect_active_notify(move |r| {
            let on = r.is_active();
            {
                let mut s = app.settings.borrow_mut();
                s.browsers.retain(|b| b != t.id);
                if on {
                    s.browsers.push(t.id.into());
                }
                s.save();
            }
            let (app, weak) = (app.clone(), weak.clone());
            glib::spawn_future_local(async move {
                let result = app.sync_bridge().await;
                if !on {
                    t.uninstall();
                }
                if let (Err(e), Some(d)) = (result, weak.upgrade()) {
                    d.add_toast(adw::Toast::builder().title(e).use_markup(false).build());
                }
            });
        });
        setup.add(&r);
    }
    for (title, subtitle, address) in [
        ("Get the Firefox Add-on", "For passwords and codes, from addons.mozilla.org", ADDON),
        ("Get the Passkey Add-on", "To sign in with passkeys, from this app’s releases on GitHub", RELEASES),
    ] {
        let addon = row(title, subtitle);
        addon.set_activatable(true);
        addon.add_suffix(&gtk::Image::from_icon_name("adw-external-link-symbolic"));
        let weak = parent.downgrade();
        addon.connect_activated(move |_| gtk::UriLauncher::new(address).launch(weak.upgrade().as_ref(), gio::Cancellable::NONE, |_| {}));
        setup.add(&addon);
    }
    page.add(&setup);

    let paired = adw::PreferencesGroup::builder().title("Paired Browsers").build();
    page.add(&paired);
    let rows: RefCell<Vec<gtk::Widget>> = Default::default();
    let (weak_app, weak_group) = (Rc::downgrade(app), paired.downgrade());
    let refresh = move || {
        let (Some(app), Some(group)) = (weak_app.upgrade(), weak_group.upgrade()) else { return };
        rows.take().iter().for_each(|r| group.remove(r));
        let list = app.settings.borrow().paired.clone();
        group.set_description(list.is_empty().then_some("None yet"));
        for b in list {
            let date = glib::DateTime::from_unix_local(b.paired).and_then(|d| d.format("%x")).unwrap_or_default();
            let r = row(&App::paired_name(&b.name), &format!("Paired on {date}"));
            let remove = flat("user-trash-symbolic", "Remove");
            let app = Rc::downgrade(&app);
            remove.connect_clicked(move |_| {
                let Some(app) = app.upgrade() else { return };
                if let Some(server) = &*app.bridge.borrow() {
                    return server.remove_browser(&b.key); // comes back as an event
                }
                app.settings.borrow_mut().paired.retain(|p| p.key != b.key);
                app.settings.borrow().save();
                // Deferred: refreshing drops this button.
                glib::idle_add_local_once(move || ignore(app.browsers_changed.borrow().as_ref().map(|f| f())));
            });
            r.add_suffix(&remove);
            group.add(&r);
            rows.borrow_mut().push(r.upcast());
        }
    };
    refresh();
    app.browsers_changed.replace(Some(Box::new(refresh)));

    let running = adw::PreferencesGroup::new();
    let background = switch("Keep Running in the Background", "Browsers can fill after the window is closed, until KeeForge locks", s.background, |s, v| s.background = v != 0);
    let weak = Rc::downgrade(app);
    background.connect_active_notify(move |_| ignore(weak.upgrade().map(|a| a.update_hold())));
    running.add(&background);
    page.add(&running);
    dialog.add(&page);
    let weak = Rc::downgrade(app);
    dialog.connect_closed(move |_| ignore(weak.upgrade().map(|a| a.browsers_changed.take())));
    dialog.present(Some(parent));
}
