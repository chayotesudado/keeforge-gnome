//! The page that shows one entry.
use crate::ignore;
use crate::window::{flat, row, shortened, Window};
use adw::prelude::*;
use gtk::{gio, glib};
use keeforge_core::{passkey::Passkey, refs, sites::SiteHost, template, vault::*};
use std::rc::Rc;

const HIDDEN: &str = "••••••••••";

fn date(t: Option<i64>) -> Option<glib::GString> {
    glib::DateTime::from_unix_local(t?).ok()?.format("%x %R").ok()
}

/// A field with a copy button, and a reveal button when it is secret.
fn field(w: &Rc<Window>, title: &str, value: &str, secret: bool) -> adw::ActionRow {
    let r = row(title, if secret { HIDDEN } else { value });
    r.add_css_class("property");
    r.set_subtitle_selectable(!secret);
    if secret {
        let show = gtk::ToggleButton::builder().icon_name("view-reveal-symbolic").tooltip_text(format!("Show {title}")).css_classes(["flat"]).valign(gtk::Align::Center).build();
        let (weak, value) = (r.downgrade(), zeroize::Zeroizing::new(value.to_owned()));
        show.connect_toggled(move |b| {
            let Some(r) = weak.upgrade() else { return };
            r.set_subtitle(&shortened(if b.is_active() { &value } else { HIDDEN }));
            r.set_subtitle_selectable(b.is_active());
            b.set_icon_name(if b.is_active() { "view-conceal-symbolic" } else { "view-reveal-symbolic" });
        });
        r.add_suffix(&show);
    }
    let copy = flat("edit-copy-symbolic", &format!("Copy {title}"));
    let (weak, value, message) = (Rc::downgrade(w), zeroize::Zeroizing::new(value.to_owned()), format!("{title} copied"));
    copy.connect_clicked(move |_| ignore(weak.upgrade().map(|w| w.copy_secret(&value, &message))));
    r.add_suffix(&copy);
    r
}

fn code_row(w: &Rc<Window>, otp: keeforge_core::otp::Otp) -> adw::ActionRow {
    let r = row("Verification Code", "");
    r.add_css_class("property");
    r.add_css_class("numeric");
    let left = gtk::Label::builder().css_classes(["dimmed", "numeric"]).tooltip_text("Seconds left").build();
    r.add_suffix(&left);
    let copy = flat("edit-copy-symbolic", "Copy Verification Code");
    let (weak, source) = (Rc::downgrade(w), otp.clone());
    copy.connect_clicked(move |_| ignore(weak.upgrade().map(|w| w.copy_secret(&source.code(), "Verification code copied"))));
    r.add_suffix(&copy);
    let (weak_row, weak_left) = (r.downgrade(), left.downgrade());
    let update = move || {
        let (Some(r), Some(l)) = (weak_row.upgrade(), weak_left.upgrade()) else { return glib::ControlFlow::Break };
        let code = otp.code();
        let middle = code.len().div_ceil(2);
        r.set_subtitle(&if otp.steam { code } else { format!("{} {}", &code[..middle], &code[middle..]) });
        l.set_label(&otp.seconds_left().to_string());
        glib::ControlFlow::Continue
    };
    update();
    glib::timeout_add_seconds_local(1, update);
    r
}

fn passkey_row(w: &Rc<Window>, e: &Entry, writable: bool) -> adw::ActionRow {
    let passkey = Passkey::from_entry(e);
    let (site, text) = match &passkey {
        None => (String::new(), "Incomplete, so it cannot be used".into()),
        Some(p) => {
            let mut text = p.relying_party.to_owned();
            if !p.username.is_empty() {
                text = format!("{} on {text}", p.username);
            }
            if !p.can_sign() {
                text += if p.is_rsa() { "\nRSA keys are kept, but cannot be used here" } else { "\nIts key could not be read. It is kept as it is." };
            }
            (p.relying_party.to_owned(), text)
        }
    };
    let r = row("Passkey", &text);
    r.add_css_class("property");
    if writable {
        let remove = flat("user-trash-symbolic", "Remove Passkey");
        let (weak, id) = (Rc::downgrade(w), e.uuid());
        remove.connect_clicked(move |_| {
            let Some(w) = weak.upgrade() else { return };
            let site = if site.is_empty() { "its website".into() } else { shortened(&site).into_owned() };
            let body = format!("You will no longer be able to sign in to {site} with it. Remove it from your account there too, and check that you have another way in. An earlier version of this item still holds it.");
            let weak = weak.clone();
            w.confirm("Remove Passkey?", &body, "_Remove", move || {
                let Some(w) = weak.upgrade() else { return };
                glib::spawn_future_local(async move {
                    if w.edit(move |v| v.remove_passkey(id)).await.is_some() {
                        w.toast("Passkey removed");
                    }
                });
            });
        });
        r.add_suffix(&remove);
    }
    r
}

pub fn build(w: &Rc<Window>, vault: &Vault, e: Entry) -> adw::ToolbarView {
    let page = adw::PreferencesPage::new();
    // The value, and whether it is hidden: it is when a reference leads to something protected.
    let plain = |s: &str, protected: bool| match refs::resolve(vault, s, false) {
        Some(text) => (text, protected),
        None => (refs::resolve(vault, s, true).unwrap_or_default(), true),
    };

    let head = gtk::Box::builder().spacing(18).margin_bottom(6).build();
    head.append(&adw::Avatar::new(56, Some(e.title()), true));
    let title = if e.title().is_empty() { "Untitled" } else { e.title() };
    head.append(&gtk::Label::builder().label(shortened(title).chars().take(200).collect::<String>()).css_classes(["title-1"]).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).xalign(0.0).build());
    let group = adw::PreferencesGroup::new();
    group.add(&head);
    page.add(&group);

    let login = adw::PreferencesGroup::new();
    let mut any = false;
    if !e.username().is_empty() {
        let (name, hidden) = plain(e.username(), e.is_protected("UserName"));
        login.add(&field(w, "User Name", &name, hidden));
        any = true;
    }
    if !e.password().is_empty() {
        let password = refs::resolve(vault, e.password(), true).unwrap_or_default();
        login.add(&field(w, "Password", &password, true));
        any = true;
    }
    if let Some(otp) = e.otp() {
        login.add(&code_row(w, otp));
        any = true;
    }
    if e.has_passkey() {
        login.add(&passkey_row(w, &e, !vault.is_read_only()));
        any = true;
    }
    if any {
        page.add(&login);
    }

    let sites: Vec<_> = e.urls().into_iter().filter(|u| !u.is_empty()).collect();
    let has_site = !sites.is_empty();
    if has_site {
        let group = adw::PreferencesGroup::new();
        for url in sites {
            let (shown, hidden) = plain(url, e.is_protected("URL") && url == e.url());
            let r = field(w, "Website", &shown, hidden);
            if let Some(host) = SiteHost::parse(&shown).filter(|_| !hidden) {
                let open = flat("adw-external-link-symbolic", &format!("Open {}", host.0));
                let target = if ["http://", "https://"].iter().any(|s| shown.to_ascii_lowercase().starts_with(s)) { shown.clone() } else { format!("https://{shown}") };
                let weak = Rc::downgrade(w);
                open.connect_clicked(move |_| {
                    if let Some(w) = weak.upgrade() {
                        gtk::UriLauncher::new(&target).launch(Some(&w.window), gio::Cancellable::NONE, |_| {});
                    }
                });
                r.add_suffix(&open);
            }
            group.add(&r);
        }
        page.add(&group);
    }

    let custom: Vec<_> = e.custom_fields().filter(|f| f.protected || !f.name.starts_with("KP2A_URL")).collect();
    if !custom.is_empty() {
        // Without a login, as on a credit card, these are not the other fields but the main ones.
        let group = adw::PreferencesGroup::builder().title(if any || has_site { "Other Fields" } else { "" }).build();
        for f in custom {
            let (value, hidden) = plain(f.value, f.protected);
            group.add(&field(w, template::label(f.name), &value, hidden));
        }
        page.add(&group);
    }
    if !e.notes().is_empty() {
        let group = adw::PreferencesGroup::builder().title("Notes").build();
        let (notes, hidden) = plain(e.notes(), e.is_protected("Notes"));
        if hidden {
            group.add(&field(w, "Notes", &notes, true));
        } else {
            let label = gtk::Label::builder().label(notes).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).selectable(true).xalign(0.0)
                .margin_top(12).margin_bottom(12).margin_start(12).margin_end(12).build();
            let inner = gtk::Box::builder().css_classes(["card"]).build();
            inner.append(&label);
            group.add(&inner);
        }
        page.add(&group);
    }

    let id = e.uuid();
    let attachments = adw::PreferencesGroup::builder().title("Attachments").build();
    let files = e.attachments();
    for (name, index) in &files {
        let size = vault.attachment(*index).map_or("Missing from the database".into(), |d| glib::format_size(d.len() as u64).to_string());
        let r = row(name, &size);
        let save = flat("document-save-symbolic", "Save As…");
        let (weak, name) = (Rc::downgrade(w), name.to_string());
        let file_name = name.clone();
        save.connect_clicked(move |_| {
            let (Some(w), name) = (weak.upgrade(), file_name.clone()) else { return };
            glib::spawn_future_local(async move {
                let dialog = gtk::FileDialog::builder().title("Save Attachment").initial_name(name.replace('/', "-")).build();
                let Some(file) = w.chosen(dialog.save_future(Some(&w.window)).await) else { return };
                // Looked up now, since the numbers may have changed while the dialog was open.
                let data = w.store.borrow().as_ref().and_then(|s| {
                    let index = s.vault.entry(id)?.attachments().iter().find(|a| a.0 == name)?.1;
                    s.vault.attachment(index).map(|d| d.to_vec())
                });
                let Some(data) = data else { return w.toast("The attachment is no longer available") };
                match file.replace_contents_future(data, None, false, gio::FileCreateFlags::PRIVATE).await {
                    Ok(_) => w.toast("Attachment saved"),
                    Err((_, e)) => w.toast(&e.to_string()),
                }
            });
        });
        r.add_suffix(&save);
        if !vault.is_read_only() {
            let remove = flat("user-trash-symbolic", "Remove");
            let weak = Rc::downgrade(w);
            remove.connect_clicked(move |_| {
                let (Some(w), name) = (weak.upgrade(), name.clone()) else { return };
                glib::spawn_future_local(async move {
                    if w.edit(move |v| v.remove_attachment(id, &name)).await.is_some() {
                        w.toast("Attachment removed");
                    }
                });
            });
            r.add_suffix(&remove);
        }
        attachments.add(&r);
    }
    if !vault.is_read_only() {
        let add = gtk::Button::builder().icon_name("list-add-symbolic").tooltip_text("Add Attachment").css_classes(["flat"]).valign(gtk::Align::Center).build();
        let weak = Rc::downgrade(w);
        add.connect_clicked(move |_| {
            let Some(w) = weak.upgrade() else { return };
            glib::spawn_future_local(async move {
                let Some(file) = w.chosen(gtk::FileDialog::builder().title("Add Attachment").build().open_future(Some(&w.window)).await) else { return };
                let name = file.basename().unwrap_or_default().to_string_lossy().into_owned();
                match file.load_contents_future().await {
                    Ok((data, _)) => ignore(w.edit(move |v| v.add_attachment(id, &name, data.to_vec())).await),
                    Err(e) => w.toast(&e.to_string()),
                }
            });
        });
        attachments.set_header_suffix(Some(&add));
    }
    if !files.is_empty() || !vault.is_read_only() {
        if files.is_empty() {
            attachments.set_description(Some("None"));
        }
        page.add(&attachments);
    }

    let about = adw::PreferencesGroup::builder().title("Details").build();
    let place = vault.parent_of(id).map(|g| g.name().to_owned());
    let tags = e.tags().join(", ");
    let history = e.history().len();
    let expiry = date(e.expires()).map(|d| if e.is_expired() { format!("{d} (expired)") } else { d.to_string() });
    for (name, value) in [
        ("Group", place),
        ("Tags", Some(tags).filter(|t| !t.is_empty())),
        ("Expires", expiry),
        ("Changed", date(e.modified()).map(|d| d.to_string())),
        ("Created", date(e.created()).map(|d| d.to_string())),
        ("Earlier Versions", (history > 0).then(|| history.to_string())),
    ] {
        if let Some(v) = value {
            let r = row(name, &v);
            r.add_css_class("property");
            about.add(&r);
        }
    }
    page.add(&about);

    let header = adw::HeaderBar::builder().show_title(false).build();
    let menu = gio::Menu::new();
    menu.append(Some("_Move…"), Some("win.move-entry"));
    menu.append(Some("_Delete"), Some("win.delete-entry"));
    header.pack_end(&gtk::MenuButton::builder().icon_name("view-more-symbolic").tooltip_text("Item Menu").menu_model(&menu).build());
    header.pack_end(&gtk::Button::builder().icon_name("document-edit-symbolic").tooltip_text("Edit").action_name("win.edit-entry").build());
    let view = adw::ToolbarView::builder().content(&page).build();
    view.add_top_bar(&header);
    view
}
