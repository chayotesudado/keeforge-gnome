//! Creating and changing entries, and the password generator.
use crate::ignore;
use crate::{browsers::save_generator, window::{flat, Window}};
use adw::prelude::*;
use gtk::glib;
use keeforge_core::{generator::generate, otp::Otp, template::{recognise, TemplateField, TEMPLATES}, vault::*};
use std::{cell::{Cell, RefCell}, rc::Rc};

/// A row and the text it was given. GTK cuts off very long texts, so one that was not changed
/// is saved from here, not from the row.
#[derive(Clone)]
struct Input {
    row: adw::EntryRow,
    given: Rc<zeroize::Zeroizing<String>>,
    shown: Rc<zeroize::Zeroizing<String>>,
}
impl Input {
    fn new(row: &impl IsA<adw::EntryRow>, text: &str) -> Self {
        let row = row.clone().upcast();
        row.set_text(text);
        let shown = row.text();
        if shown != text {
            row.set_editable(false);
            row.set_tooltip_text(Some("Too long to edit here. It is kept as it is."));
        }
        Input { given: Rc::new(text.to_owned().into()), shown: Rc::new(shown.to_string().into()), row }
    }
    fn text(&self) -> String {
        let now = self.row.text();
        if now == self.shown.as_str() { self.given.to_string() } else { now.into() }
    }
    /// Without spaces around it, if it was changed.
    fn trimmed(&self) -> String {
        let text = self.text();
        if text == **self.given { text } else { text.trim().to_owned() }
    }
}

struct Custom {
    row: adw::ExpanderRow,
    name: Input,
    value: Input,
    protected: adw::SwitchRow,
}

/// A field of a template. One left empty is not saved.
struct Filled {
    name: &'static str,
    input: Input,
    protected: Rc<Cell<bool>>,
    /// The entry already had it without a value, and keeps it.
    kept: bool,
}
impl Filled {
    fn is_written(&self) -> bool {
        self.kept || !self.input.row.text().is_empty()
    }
}

fn dialog_page(title: &str, confirm: &str) -> (adw::Dialog, adw::PreferencesPage, gtk::Button) {
    let dialog = adw::Dialog::builder().title(title).content_width(500).content_height(640).build();
    let header = adw::HeaderBar::builder().show_start_title_buttons(false).show_end_title_buttons(false).build();
    let cancel = gtk::Button::builder().label("_Cancel").use_underline(true).build();
    let weak = dialog.downgrade();
    cancel.connect_clicked(move |_| ignore(weak.upgrade().map(|d| d.close())));
    let ok = gtk::Button::builder().label(confirm).use_underline(true).css_classes(["suggested-action"]).build();
    header.pack_start(&cancel);
    header.pack_end(&ok);
    let page = adw::PreferencesPage::new();
    let view = adw::ToolbarView::builder().content(&page).build();
    view.add_top_bar(&header);
    dialog.set_child(Some(&view));
    (dialog, page, ok)
}

fn hide(value: &adw::EntryRow, on: bool) {
    if let Some(t) = value.delegate().and_downcast::<gtk::Text>() {
        t.set_visibility(!on);
    }
    // Being hidden is not enough for input methods, which may learn what is typed.
    value.set_input_purpose(if on { gtk::InputPurpose::Password } else { gtk::InputPurpose::FreeForm });
}

fn add_custom(group: &adw::PreferencesGroup, all: &Rc<RefCell<Vec<Custom>>>, field: (&str, &str, bool), open: bool) {
    let title = |s: &str| if s.trim().is_empty() { "New Field".to_owned() } else { s.to_owned() };
    let row = adw::ExpanderRow::builder().use_markup(false).expanded(open).build();
    row.set_title(&title(field.0));
    let name = adw::EntryRow::builder().title("Name").build();
    let name_input = Input::new(&name, field.0);
    let value = adw::EntryRow::builder().title("Value").build();
    let value_input = Input::new(&value, field.1);
    let protected = adw::SwitchRow::builder().title("Protected").subtitle("Hidden, and left out of searches").active(field.2).build();
    hide(&value, field.2);
    let weak = value.downgrade();
    protected.connect_active_notify(move |p| ignore(weak.upgrade().map(|v| hide(&v, p.is_active()))));
    let weak = row.downgrade();
    name.connect_changed(move |n| ignore(weak.upgrade().map(|r| r.set_title(&title(&n.text())))));
    let remove = flat("user-trash-symbolic", "Remove Field");
    let (weak_group, weak_all, weak_row) = (group.downgrade(), Rc::downgrade(all), row.downgrade());
    remove.connect_clicked(move |_| {
        if let (Some(g), Some(a), Some(r)) = (weak_group.upgrade(), weak_all.upgrade(), weak_row.upgrade()) {
            a.borrow_mut().retain(|c| c.row != r);
            g.remove(&r);
        }
    });
    row.add_suffix(&remove);
    row.add_row(&name);
    row.add_row(&value);
    row.add_row(&protected);
    group.add(&row);
    all.borrow_mut().push(Custom { row, name: name_input, value: value_input, protected });
}

/// Swaps the fields of the last template for new ones. What was filled in stays, and a name
/// already in use is not added twice. `present` are the fields the entry came with: their
/// protection stays, and `values` says whether to put their values in.
fn use_fields(group: &adw::PreferencesGroup, filled: &RefCell<Vec<Filled>>, custom: &RefCell<Vec<Custom>>, fields: &'static [TemplateField], present: &[(String, String, bool)], values: bool) {
    let mut filled = filled.borrow_mut();
    filled.retain(|f| {
        if !f.is_written() {
            group.remove(&f.input.row);
        }
        f.is_written()
    });
    for f in fields {
        if filled.iter().any(|old| old.name == f.name) || custom.borrow().iter().any(|c| c.name.row.text().trim() == f.name) {
            continue;
        }
        let own = present.iter().find(|p| p.0 == f.name);
        let protected = own.map_or(f.protected, |p| p.2);
        let row = if protected { adw::PasswordEntryRow::new().upcast() } else { adw::EntryRow::new() };
        row.set_title(f.label);
        let input = Input::new(&row, own.filter(|_| values).map_or("", |p| &p.1));
        let protected = Rc::new(Cell::new(protected));
        if f.protected && !protected.get() {
            // Another app may have left it open.
            let lock = gtk::ToggleButton::builder().icon_name("channel-secure-symbolic").tooltip_text("Protected").css_classes(["flat"]).valign(gtk::Align::Center).build();
            let (weak, on) = (row.downgrade(), protected.clone());
            lock.connect_toggled(move |b| {
                on.set(b.is_active());
                ignore(weak.upgrade().map(|r| hide(&r, b.is_active())));
            });
            row.add_suffix(&lock);
        }
        group.add(&row);
        filled.push(Filled { name: f.name, input, protected, kept: own.is_some_and(|p| p.1.is_empty()) });
    }
    group.set_visible(!filled.is_empty());
}

/// Edits the entry, or makes a new one in the selected group.
pub fn entry(w: &Rc<Window>, id: Option<Uuid>) {
    let old = match id {
        Some(_) => match w.with_entry(|_, e| (EntryDraft::from_entry(&e), e.otp().is_some(), recognise(&e))) {
            Some(d) => d,
            None => return,
        },
        None => (EntryDraft { password: generate(&w.app.upgrade().unwrap().settings.borrow().generator()).to_string(), ..Default::default() }, false, 0),
    };
    let (old, had_otp, start) = old;
    let (dialog, page, save) = dialog_page(if id.is_some() { "Edit Item" } else { "New Item" }, "_Save");

    let main = adw::PreferencesGroup::new();
    let kind = adw::ComboRow::builder().title("Type").model(&gtk::StringList::new(&TEMPLATES.each_ref().map(|t| t.label))).selected(start as u32).build();
    main.add(&kind);
    let title = adw::EntryRow::builder().title("Title").build();
    let username = adw::EntryRow::builder().title("User Name").build();
    let password = adw::PasswordEntryRow::builder().title("Password").build();
    let make = flat("view-refresh-symbolic", "Generate Password…");
    password.add_suffix(&make);
    let url = adw::EntryRow::builder().title("Website").input_purpose(gtk::InputPurpose::Url).build();
    let inputs = [Input::new(&title, &old.title), Input::new(&username, &old.username), Input::new(&password, &old.password), Input::new(&url, &old.url)];
    main.add(&title);
    main.add(&username);
    main.add(&password);
    main.add(&url);
    page.add(&main);
    let (weak, target) = (Rc::downgrade(w), password.downgrade());
    make.connect_clicked(move |_| {
        if let (Some(w), Some(p)) = (weak.upgrade(), target.upgrade()) {
            generator(&w, Some(Box::new(move |text| p.set_text(text))));
        }
    });

    // A template's own fields are what the item is for, so they come first.
    let template_group = adw::PreferencesGroup::builder().visible(false).build();
    let filled: Rc<RefCell<Vec<Filled>>> = Default::default();
    page.add(&template_group);

    let more = adw::PreferencesGroup::new();
    let otp = adw::PasswordEntryRow::builder().title(if had_otp { "New Verification Code Secret" } else { "Verification Code Secret" }).build();
    let remove_otp = adw::SwitchRow::builder().title("Remove Verification Code").visible(had_otp).build();
    let tags = adw::EntryRow::builder().title("Tags, Separated by Semicolons").text(&old.tags).build();
    let otp_help = "The secret is the setup key a website shows when you turn on two-step verification. An otpauth:// address works too.";
    more.set_description(Some(otp_help));
    more.add(&otp);
    more.add(&remove_otp);
    more.add(&tags);
    page.add(&more);

    let notes_group = adw::PreferencesGroup::builder().title("Notes").build();
    let notes = gtk::TextView::builder().wrap_mode(gtk::WrapMode::WordChar).top_margin(12).bottom_margin(12).left_margin(12).right_margin(12).height_request(110).css_classes(["card"]).accepts_tab(false).build();
    notes.buffer().set_text(&old.notes);
    notes.update_property(&[gtk::accessible::Property::Label("Notes")]);
    notes_group.add(&notes);
    page.add(&notes_group);

    let fields = adw::PreferencesGroup::builder().title("Other Fields").build();
    let custom: Rc<RefCell<Vec<Custom>>> = Default::default();
    let add = flat("list-add-symbolic", "Add Field");
    let (weak, all) = (fields.downgrade(), custom.clone());
    add.connect_clicked(move |_| ignore(weak.upgrade().map(|g| add_custom(&g, &all, ("", "", false), true))));
    fields.set_header_suffix(Some(&add));
    page.add(&fields);

    let (weak_group, all, others) = (template_group.downgrade(), filled.clone(), custom.clone());
    let (user, pass, site, code, extra) = (username.downgrade(), password.downgrade(), url.downgrade(), otp.downgrade(), more.downgrade());
    // Only a new item has one. The password of an existing item is the user's.
    let generated = id.is_none().then(|| zeroize::Zeroizing::new(old.password.clone()));
    // Whether the form, not the user, emptied the password.
    let taken = Rc::new(Cell::new(false));
    let taken_away = taken.clone();
    let present = old.custom.clone();
    let apply = move |selected: u32, values: bool| {
        let (Some(group), Some(user), Some(pass), Some(site), Some(code), Some(extra)) =
            (weak_group.upgrade(), user.upgrade(), pass.upgrade(), site.upgrade(), code.upgrade(), extra.upgrade()) else { return };
        let Some(template) = TEMPLATES.get(selected as usize) else { return };
        use_fields(&group, &all, &others, template.fields, &present, values);
        // The password made for a login does not belong in anything else, unless it was changed.
        if let Some(generated) = &generated {
            if template.login {
                if taken.take() && pass.text().is_empty() {
                    pass.set_text(generated);
                }
            } else if pass.text() == generated.as_str() {
                pass.set_text("");
                taken.set(true);
            }
        }
        // Hidden only while empty, so that nothing is saved unseen.
        let show = template.login || had_otp || [user.text(), pass.text(), site.text(), code.text()].iter().any(|t| !t.is_empty());
        user.set_visible(show);
        pass.set_visible(show);
        site.set_visible(show);
        code.set_visible(show);
        extra.set_description(show.then_some(otp_help));
    };
    apply(start as u32, true);
    // Whatever the type did not take. A name found twice keeps its second place here.
    let mut taken_names: Vec<_> = filled.borrow().iter().map(|f| f.name).collect();
    for (n, v, p) in &old.custom {
        match taken_names.iter().position(|t| t == n) {
            Some(i) => ignore(taken_names.remove(i)),
            None => add_custom(&fields, &custom, (n, v, *p), false),
        }
    }
    kind.connect_selected_notify(move |kind| apply(kind.selected(), false));

    let draft = {
        let old = old.clone();
        let [title, username, password, url] = inputs;
        let (otp, remove_otp, tags, notes) = (otp.clone(), remove_otp.clone(), tags.clone(), notes.clone());
        move || {
            let buffer = notes.buffer();
            let secret = otp.text().trim().to_owned();
            EntryDraft {
                title: title.text(),
                username: username.text(),
                password: password.text(),
                url: url.trimmed(),
                notes: buffer.text(&buffer.start_iter(), &buffer.end_iter(), true).into(),
                tags: tags.text().into(),
                otp: if !secret.is_empty() {
                    // Stored as an address, which every KeePass app reads.
                    Some(if secret.contains("://") || secret.contains("key=") {
                        secret
                    } else {
                        let clean: String = secret.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
                        format!("otpauth://totp/KeeForge?secret={}&period=30&digits=6", clean.to_uppercase())
                    })
                } else {
                    remove_otp.is_active().then(String::new)
                },
                expires: old.expires,
                custom: filled.borrow().iter().filter(|f| f.is_written()).map(|f| (f.name.to_owned(), f.input.text(), f.protected.get()))
                    .chain(custom.borrow().iter().map(|c| (c.name.trimmed(), c.value.text(), c.protected.is_active())))
                    .collect(),
            }
        }
    };

    // As the form gives it: the order of the fields can differ from the entry's.
    let old = draft();
    let done = Rc::new(Cell::new(false));
    let (weak_w, weak_d, read, original, finished) = (Rc::downgrade(w), dialog.downgrade(), draft.clone(), old.clone(), done.clone());
    // The parent is fixed when the dialog opens; the selection can change behind it.
    let group = w.group_or_root();
    let otp_row = otp.clone();
    save.connect_clicked(move |button| {
        let (Some(w), Some(dialog)) = (weak_w.upgrade(), weak_d.upgrade()) else { return };
        let d = read();
        let mut names: Vec<_> = d.custom.iter().map(|c| c.0.as_str()).collect();
        names.sort();
        let reserved = |n: &str| ["Title", "UserName", "Password", "URL", "Notes", "otp", "TOTP Seed", "TOTP Settings"].contains(&n) || n.starts_with("TimeOtp-") || keeforge_core::passkey::is_passkey_field(n);
        if names.iter().any(|n| n.is_empty() || reserved(n)) || names.windows(2).any(|n| n[0] == n[1]) {
            return w.toast("Each field needs its own name, different from the standard fields");
        }
        if d.otp.as_deref().is_some_and(|o| !o.is_empty() && Otp::parse(o).is_none()) {
            otp_row.add_css_class("error");
            otp_row.grab_focus();
            return w.toast("That verification code secret is not valid");
        }
        if id.is_some() && d == original {
            finished.set(true);
            dialog.force_close();
            return;
        }
        let (button, finished) = (button.clone(), finished.clone());
        button.set_sensitive(false);
        glib::spawn_future_local(async move {
            let saved = w.edit(move |v| match id {
                Some(id) => v.update_entry(id, &d).map(|_| id),
                None => v.add_entry(group, &d),
            });
            // On failure the dialog stays open with everything typed.
            match saved.await {
                Some(id) => {
                    finished.set(true);
                    dialog.force_close();
                    w.reveal(id);
                }
                None => button.set_sensitive(true),
            }
        });
    });

    // Closing asks first when something was typed. Locking closes without asking.
    dialog.set_can_close(false);
    let (weak, read, original) = (Rc::downgrade(w), draft, old);
    dialog.connect_close_attempt(move |dialog| {
        let mut now = read();
        if taken_away.get() && now.password.is_empty() {
            now.password.clone_from(&original.password);
        }
        if now == original {
            dialog.force_close();
            return;
        }
        let ask = adw::AlertDialog::new(Some("Discard Changes?"), Some("What you changed here has not been saved."));
        ask.add_responses(&[("no", "_Keep Editing"), ("yes", "_Discard")]);
        ask.set_response_appearance("yes", adw::ResponseAppearance::Destructive);
        ask.set_close_response("no");
        let d = dialog.downgrade();
        ask.connect_response(Some("yes"), move |_, _| ignore(d.upgrade().map(|d| d.force_close())));
        if let Some(w) = weak.upgrade() {
            w.show_dialog(&ask);
        }
    });
    let weak = Rc::downgrade(w);
    let written = notes.buffer().downgrade();
    dialog.connect_closed(move |_| {
        // The text view can outlive the dialog. This empties its undo history as well.
        ignore(written.upgrade().map(|b| b.set_text("")));
        ignore(weak.upgrade().map(|w| w.set_editing(false)));
    });
    w.set_editing(true);
    w.show_dialog(&dialog);
    title.grab_focus();
}

/// The generator on its own, or filling in a password when `use_it` is given.
pub fn generator(w: &Rc<Window>, use_it: Option<Box<dyn Fn(&str)>>) {
    let Some(app) = w.app.upgrade() else { return };
    let filling = use_it.is_some();
    let (dialog, page, ok) = dialog_page("Password Generator", if filling { "_Use" } else { "C_opy" });
    dialog.set_content_height(590);
    let output = gtk::Label::builder().css_classes(["title-3", "monospace"]).wrap(true).wrap_mode(gtk::pango::WrapMode::Char).selectable(true).justify(gtk::Justification::Center).width_chars(24).max_width_chars(24).height_request(84).build();
    let again = gtk::Button::builder().label("_Generate Another").use_underline(true).halign(gtk::Align::Center).css_classes(["pill"]).margin_top(6).build();
    let group = adw::PreferencesGroup::new();
    group.add(&output);
    group.add(&again);
    page.add(&group);

    let s = app.settings.borrow().clone();
    let options = adw::PreferencesGroup::new();
    let length = adw::SpinRow::with_range(4.0, 128.0, 1.0);
    length.set_title("Length");
    length.set_value(s.length as f64);
    options.add(&length);
    let switches: Vec<_> = [("Capital Letters", s.upper), ("Small Letters", s.lower), ("Numbers", s.digits), ("Symbols", s.symbols), ("Avoid Similar Characters", s.avoid_ambiguous)]
        .into_iter()
        .map(|(t, on)| {
            let r = adw::SwitchRow::builder().title(t).active(on).build();
            options.add(&r);
            r
        })
        .collect();
    page.add(&options);

    let refresh = {
        let (app, output) = (app.clone(), output.downgrade());
        Rc::new(move || ignore(output.upgrade().map(|o| o.set_label(&generate(&app.settings.borrow().generator())))))
    };
    refresh();
    let run = refresh.clone();
    again.connect_clicked(move |_| run());
    let changed = {
        let (length, switches) = (length.downgrade(), switches.iter().map(|s| s.downgrade()).collect::<Vec<_>>());
        Rc::new(move || {
            let (Some(l), Some(on)) = (length.upgrade(), switches.iter().map(|s| s.upgrade().map(|s| s.is_active())).collect::<Option<Vec<_>>>()) else { return };
            save_generator(&app, |s| {
                s.length = l.value() as usize;
                (s.upper, s.lower, s.digits, s.symbols, s.avoid_ambiguous) = (on[0], on[1], on[2], on[3], on[4]);
            });
            refresh();
        })
    };
    let run = changed.clone();
    length.connect_value_notify(move |_| run());
    for s in &switches {
        let run = changed.clone();
        s.connect_active_notify(move |_| run());
    }
    let (weak_w, weak_d) = (Rc::downgrade(w), dialog.downgrade());
    ok.connect_clicked(move |_| {
        let text = zeroize::Zeroizing::new(output.label().to_string());
        match &use_it {
            Some(f) => f(&text),
            None => ignore(weak_w.upgrade().map(|w| w.copy_secret(&text, "Password copied"))),
        }
        ignore(weak_d.upgrade().map(|d| d.force_close()));
    });
    w.show_dialog(&dialog);
}
