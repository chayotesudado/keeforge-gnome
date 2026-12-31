//! One window: choosing a database, unlocking it, and browsing it.
use crate::ignore;
use crate::{app::App, clipboard, details, editor, settings};
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use keeforge_core::{bridge::OpenDatabase, store::Store, vault::*, CompositeKey, Error};
use std::{
    cell::{Cell, RefCell},
    path::{Path, PathBuf},
    rc::{Rc, Weak},
    time::SystemTime,
};
use zeroize::Zeroizing;

/// What the entry list holds.
pub struct Item {
    pub id: Uuid,
    title: String,
    subtitle: String,
}

pub struct Window {
    pub app: Weak<App>,
    pub window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    pages: gtk::Stack,
    start: adw::Bin,
    unlock: adw::Bin,
    outer: adw::NavigationSplitView,
    inner: adw::NavigationSplitView,
    groups: gtk::ListBox,
    group_ids: RefCell<Vec<Option<Uuid>>>,
    entries_page: adw::NavigationPage,
    entries_title: adw::WindowTitle,
    entries_stack: gtk::Stack,
    empty: adw::StatusPage,
    list: gio::ListStore,
    selection: gtk::SingleSelection,
    search: gtk::SearchBar,
    search_entry: gtk::SearchEntry,
    details_page: adw::NavigationPage,
    details: adw::Bin,

    db: RefCell<Option<settings::Recent>>,
    pub store: RefCell<Option<Store>>,
    group: Cell<Option<Uuid>>,
    pub entry: Cell<Option<Uuid>>,
    /// Set while the lists are rebuilt, when selection changes are not the user's.
    filling: Cell<bool>,
    /// Holds one token: edits run one after the other.
    turn: (async_channel::Sender<()>, async_channel::Receiver<()>),
    active: Cell<SystemTime>,
    /// When the file had last changed, as of the last look at it.
    file_time: Cell<Option<SystemTime>>,
    pub dialogs: RefCell<Vec<glib::WeakRef<adw::Dialog>>>,
    editing: Cell<bool>,
}

pub fn button(icon: &str, tip: &str) -> gtk::Button {
    gtk::Button::builder().icon_name(icon).tooltip_text(tip).build()
}
pub fn flat(icon: &str, tip: &str) -> gtk::Button {
    let b = button(icon, tip);
    b.add_css_class("flat");
    b.set_valign(gtk::Align::Center);
    b
}
/// A row whose texts are shown as they are, never read as markup.
pub fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    // Step by step: given all at once, GTK first tries the texts as markup, and logs those it cannot read.
    let r = adw::ActionRow::builder().use_markup(false).build();
    r.set_title(&shortened(title));
    r.set_subtitle(&shortened(subtitle));
    r
}
/// Laying out a text of many thousand characters can take seconds. Copying still gives all of it.
pub fn shortened(text: &str) -> std::borrow::Cow<'_, str> {
    match text.char_indices().nth(2000) {
        Some((end, _)) => format!("{}…", &text[..end]).into(),
        None => text.into(),
    }
}
pub fn boxed_list() -> gtk::ListBox {
    gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build()
}

/// The place of a file as people know it, also for one the portal handed over.
fn shown_path(path: &Path) -> String {
    let real = gio::File::for_path(path)
        .query_info("xattr::document-portal.host-path", gio::FileQueryInfoFlags::NONE, gio::Cancellable::NONE)
        .ok()
        .and_then(|i| i.attribute_as_string("xattr::document-portal.host-path"))
        .map(|p| p.trim_end_matches("\\x00").to_owned());
    let path = real.unwrap_or_else(|| path.display().to_string());
    match path.strip_prefix(&*glib::home_dir().to_string_lossy()) {
        Some(rest) => format!("~{rest}"),
        None => path,
    }
}

fn main_menu() -> gtk::MenuButton {
    let menu = gio::Menu::new();
    let open = gio::Menu::new();
    open.append(Some("New _Window"), Some("app.new-window"));
    open.append(Some("New _Database…"), Some("win.new-database"));
    open.append(Some("_Open Database…"), Some("win.open"));
    menu.append_section(None, &open);
    let tools = gio::Menu::new();
    tools.append(Some("_Password Generator"), Some("win.generator"));
    menu.append_section(None, &tools);
    let app = gio::Menu::new();
    app.append(Some("_Preferences"), Some("app.preferences"));
    app.append(Some("_About KeeForge"), Some("app.about"));
    app.append(Some("_Quit"), Some("app.quit"));
    menu.append_section(None, &app);
    gtk::MenuButton::builder().icon_name("open-menu-symbolic").tooltip_text("Main Menu").primary(true).menu_model(&menu).build()
}

fn page_with_header(content: &impl IsA<gtk::Widget>) -> adw::ToolbarView {
    let header = adw::HeaderBar::builder().show_title(false).build();
    header.pack_end(&main_menu());
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(content));
    view
}

fn kdbx_filters() -> gio::ListStore {
    let kdbx = gtk::FileFilter::new();
    kdbx.set_name(Some("KeePass Databases"));
    kdbx.add_suffix("kdbx");
    let all = gtk::FileFilter::new();
    all.set_name(Some("All Files"));
    all.add_pattern("*");
    gio::ListStore::from_iter([kdbx, all])
}

impl Window {
    pub fn new(app: &Rc<App>) -> Rc<Self> {
        let (width, height) = (app.settings.borrow().width, app.settings.borrow().height);
        let window = adw::ApplicationWindow::builder()
            .application(&app.gtk)
            .title("KeeForge")
            .default_width(width)
            .default_height(height)
            .width_request(360)
            .height_request(294)
            .build();
        let list = gio::ListStore::new::<glib::BoxedAnyObject>();
        let entries_title = adw::WindowTitle::new("All Items", "");
        let turn = async_channel::bounded(1);
        turn.0.try_send(()).unwrap();
        let groups = gtk::ListBox::builder().css_classes(["navigation-sidebar"]).build();
        let blank = |title: &str, tag: &str| adw::NavigationPage::builder().title(title).tag(tag).build();
        let this = Rc::new(Window {
            app: Rc::downgrade(app),
            window: window.clone(),
            toasts: adw::ToastOverlay::new(),
            pages: gtk::Stack::builder().transition_type(gtk::StackTransitionType::Crossfade).build(),
            start: adw::Bin::new(),
            unlock: adw::Bin::new(),
            outer: adw::NavigationSplitView::builder().min_sidebar_width(180.0).max_sidebar_width(240.0).sidebar_width_fraction(0.22).build(),
            inner: adw::NavigationSplitView::builder().min_sidebar_width(240.0).max_sidebar_width(360.0).sidebar_width_fraction(0.38).build(),
            groups,
            group_ids: Default::default(),
            entries_page: blank("Items", "entries"),
            entries_title,
            entries_stack: gtk::Stack::new(),
            empty: adw::StatusPage::builder().css_classes(["compact"]).build(),
            selection: gtk::SingleSelection::builder().model(&list).autoselect(false).can_unselect(true).build(),
            list,
            search: gtk::SearchBar::new(),
            search_entry: gtk::SearchEntry::builder().placeholder_text("Search all items").hexpand(true).build(),
            details_page: blank("Details", "details"),
            details: adw::Bin::new(),
            db: Default::default(),
            store: Default::default(),
            group: Default::default(),
            entry: Default::default(),
            filling: Default::default(),
            turn,
            active: Cell::new(SystemTime::now()),
            file_time: Default::default(),
            dialogs: Default::default(),
            editing: Default::default(),
        });
        this.pages.add_named(&this.start, Some("start"));
        this.pages.add_named(&this.unlock, Some("unlock"));
        this.pages.add_named(&this.build_browser(), Some("browser"));
        this.toasts.set_child(Some(&this.pages));
        window.set_content(Some(&this.toasts));
        this.add_breakpoints();
        this.add_actions();
        this.watch();
        this.show_start();
        app.windows.borrow_mut().push(this.clone());
        this
    }

    fn app(&self) -> Rc<App> {
        self.app.upgrade().expect("the app outlives its windows")
    }
    pub fn toast(&self, text: &str) {
        self.toasts.add_toast(adw::Toast::builder().title(text).use_markup(false).timeout(3).build());
    }
    pub fn database(&self) -> Option<Uuid> {
        self.db.borrow().as_ref().and_then(|d| Uuid::parse(&d.id))
    }
    pub fn path(&self) -> Option<PathBuf> {
        self.db.borrow().as_ref().map(|d| d.path.clone())
    }
    pub fn is_locked(&self) -> bool {
        self.db.borrow().is_some() && self.store.borrow().is_none()
    }
    /// Presents a dialog that locking the database closes.
    pub fn show_dialog(&self, dialog: &impl IsA<adw::Dialog>) {
        let dialog = dialog.upcast_ref::<adw::Dialog>();
        self.dialogs.borrow_mut().push(dialog.downgrade());
        dialog.present(Some(&self.window));
    }

    // Window behaviour

    fn add_breakpoints(&self) {
        let narrow = |width: f64| adw::Breakpoint::new(adw::BreakpointCondition::new_length(adw::BreakpointConditionLengthType::MaxWidth, width, adw::LengthUnit::Sp));
        let medium = narrow(860.0);
        medium.add_setter(&self.outer, "collapsed", Some(&true.to_value()));
        self.window.add_breakpoint(medium);
        let small = narrow(560.0);
        small.add_setter(&self.outer, "collapsed", Some(&true.to_value()));
        small.add_setter(&self.inner, "collapsed", Some(&true.to_value()));
        self.window.add_breakpoint(small);
    }

    fn watch(self: &Rc<Self>) {
        let events = gtk::EventControllerLegacy::builder().propagation_phase(gtk::PropagationPhase::Capture).build();
        let weak = Rc::downgrade(self);
        events.connect_event(move |_, _| {
            if let Some(w) = weak.upgrade() {
                w.active.set(SystemTime::now());
            }
            glib::Propagation::Proceed
        });
        self.window.add_controller(events);

        let weak = Rc::downgrade(self);
        self.window.connect_is_active_notify(move |window| {
            clipboard::replace_shell_copy();
            if let Some(w) = weak.upgrade().filter(|_| window.is_active()) {
                glib::spawn_future_local(async move { w.refresh_from_disk().await });
            }
        });
        let weak = Rc::downgrade(self);
        self.window.connect_close_request(move |window| {
            let Some(w) = weak.upgrade() else { return glib::Propagation::Proceed };
            let app = w.app();
            if !window.is_maximized() {
                let mut s = app.settings.borrow_mut();
                (s.width, s.height) = window.default_size();
            }
            app.settings.borrow().save();
            if w.store.borrow().is_some() && app.stays_running() {
                // Still unlocked for browsers, until the automatic lock.
                window.set_visible(false);
                return glib::Propagation::Stop;
            }
            w.close_database();
            app.windows.borrow_mut().retain(|o| !Rc::ptr_eq(o, &w));
            glib::Propagation::Proceed
        });
        let drop = gtk::DropTarget::new(gio::File::static_type(), gdk::DragAction::COPY);
        let weak = Rc::downgrade(self);
        drop.connect_drop(move |_, value, _, _| {
            let path = value.get::<gio::File>().ok().and_then(|f| f.path());
            match (weak.upgrade(), path) {
                (Some(w), Some(p)) if p.extension().is_some_and(|e| e == "kdbx") => {
                    w.app().open(&p);
                    true
                }
                _ => false,
            }
        });
        self.window.add_controller(drop);
    }

    pub fn lock_if_idle(self: &Rc<Self>, seconds: u64) {
        // The wall clock also counts time asleep. A clock set back counts as idle.
        if self.store.borrow().is_some() && self.active.get().elapsed().map_or(true, |t| t.as_secs() >= seconds) {
            self.lock();
        }
    }

    fn add_actions(self: &Rc<Self>) {
        let app = self.app();
        let add = |name: &str, keys: &[&str], f: Box<dyn Fn(&Rc<Window>)>| {
            let action = gio::SimpleAction::new(name, None);
            let weak = Rc::downgrade(self);
            action.connect_activate(move |_, _| {
                if let Some(w) = weak.upgrade() {
                    f(&w);
                }
            });
            self.window.add_action(&action);
            app.gtk.set_accels_for_action(&format!("win.{name}"), keys);
        };
        add("open", &["<Control>o"], Box::new(|w| w.choose_file()));
        add("new-database", &[], Box::new(|w| w.create_database()));
        add("generator", &["<Control>g"], Box::new(|w| editor::generator(w, None)));
        add("lock", &["<Control>l"], Box::new(|w| w.lock()));
        add("close-database", &[], Box::new(|w| {
            w.close_database();
            w.show_start();
        }));
        add("search", &["<Control>f"], Box::new(|w| {
            w.outer.set_show_content(true);
            w.search.set_search_mode(true);
            w.search_entry.grab_focus();
        }));
        add("new-entry", &["<Control>n"], Box::new(|w| {
            if w.store.borrow().is_some() {
                editor::entry(w, None);
            }
        }));
        add("edit-entry", &["<Control>e"], Box::new(|w| {
            if let Some(id) = w.entry.get() {
                editor::entry(w, Some(id));
            }
        }));
        add("delete-entry", &[], Box::new(|w| w.delete_entry()));
        add("copy-username", &["<Control>b"], Box::new(|w| w.copy_field("UserName", "User name copied")));
        add("copy-password", &["<Control><Shift>c"], Box::new(|w| w.copy_field("Password", "Password copied")));
        add("copy-code", &["<Control>t"], Box::new(|w| {
            let code = w.with_entry(|_, e| e.otp().map(|o| o.code())).flatten();
            if let Some(code) = code {
                w.copy_secret(&code, "Code copied");
            }
        }));
        add("move-entry", &[], Box::new(|w| w.move_entry()));
        add("new-group", &[], Box::new(|w| w.ask_group_name("New Group", "", |w, name| {
            let parent = w.group_or_root();
            async move { w.edit(move |v| v.add_group(parent, &name)).await.map(|id| w.select_group(Some(id))); }
        })));
        add("rename-group", &[], Box::new(|w| {
            let Some(id) = w.group.get() else { return };
            let name = w.store.borrow().as_ref().and_then(|s| s.vault.group(id).map(|g| g.name().to_owned())).unwrap_or_default();
            w.ask_group_name("Rename Group", &name, move |w, name| async move { ignore(w.edit(move |v| v.rename_group(id, &name)).await) });
        }));
        add("delete-group", &[], Box::new(|w| w.delete_group()));
    }

    fn enable(&self, action: &str, on: bool) {
        if let Some(a) = self.window.lookup_action(action).and_downcast::<gio::SimpleAction>() {
            a.set_enabled(on);
        }
    }
    fn update_actions(&self) {
        let store = self.store.borrow();
        let open = store.is_some();
        let writable = store.as_ref().is_some_and(|s| !s.vault.is_read_only());
        let entry = self.entry.get().is_some();
        let own_group = writable && self.group.get().is_some_and(|g| store.as_ref().is_some_and(|s| s.vault.root().uuid() != g && s.vault.recycle_bin() != Some(g)));
        for (name, on) in [
            ("lock", open), ("close-database", self.db.borrow().is_some()), ("search", open), ("new-entry", writable), ("new-group", writable),
            ("edit-entry", writable && entry), ("delete-entry", writable && entry), ("move-entry", writable && entry),
            ("copy-username", entry), ("copy-password", entry), ("copy-code", entry), ("rename-group", own_group), ("delete-group", own_group),
        ] {
            self.enable(name, on);
        }
    }

    // Choosing a database

    pub fn show_start(self: &Rc<Self>) {
        let recent = self.app().settings.borrow().recent.clone();
        let buttons = gtk::Box::builder().spacing(12).halign(gtk::Align::Center).homogeneous(true).build();
        for (label, action, style) in [("_Open…", "win.open", "suggested-action"), ("_New…", "win.new-database", "pill")] {
            buttons.append(&gtk::Button::builder().label(label).use_underline(true).action_name(action).css_classes(["pill", style]).build());
        }
        let content = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(24).build();
        if !recent.is_empty() {
            let list = boxed_list();
            for r in recent {
                let gone = !r.path.exists();
                let row = row(&r.name, &if gone { "File not found".into() } else { shown_path(&r.path) });
                row.set_subtitle_lines(1);
                row.set_activatable(!gone);
                let forget = flat("window-close-symbolic", "Remove From List");
                let (weak, path) = (Rc::downgrade(self), r.path.clone());
                forget.connect_clicked(move |_| {
                    let Some(w) = weak.upgrade() else { return };
                    w.app().settings.borrow_mut().recent.retain(|o| o.path != path);
                    w.app().settings.borrow().save();
                    w.show_start();
                });
                row.add_suffix(&forget);
                let (weak, path) = (Rc::downgrade(self), r.path);
                row.connect_activated(move |_| {
                    if let Some(w) = weak.upgrade() {
                        w.app().open(&path);
                    }
                });
                list.append(&row);
            }
            content.append(&list);
        }
        content.append(&buttons);
        let clamp = adw::Clamp::builder().maximum_size(440).child(&content).build();
        let status = adw::StatusPage::builder().icon_name(crate::app::ID).title("KeeForge").description("Open a KeePass database, or create a new one").child(&clamp).build();
        self.start.set_child(Some(&page_with_header(&status)));
        self.window.set_title(Some("KeeForge"));
        self.pages.set_visible_child_name("start");
        self.update_actions();
    }

    /// What a file dialog gave, saying so if it failed rather than being closed.
    pub fn chosen(&self, result: Result<gio::File, glib::Error>) -> Option<gio::File> {
        result.map_err(|e| if !e.matches(gtk::DialogError::Dismissed) { self.toast(&e.to_string()) }).ok()
    }

    fn choose_file(self: &Rc<Self>) {
        let dialog = gtk::FileDialog::builder().title("Open Database").filters(&kdbx_filters()).build();
        let w = self.clone();
        glib::spawn_future_local(async move {
            if let Some(path) = w.chosen(dialog.open_future(Some(&w.window)).await).and_then(|f| f.path()) {
                w.app().open(&path);
            }
        });
    }

    fn create_database(self: &Rc<Self>) {
        let dialog = adw::Dialog::builder().title("New Database").content_width(420).build();
        let list = boxed_list();
        let name = adw::EntryRow::builder().title("Name").text("Passwords").build();
        let password = adw::PasswordEntryRow::builder().title("Password").build();
        let again = adw::PasswordEntryRow::builder().title("Repeat Password").activates_default(true).build();
        list.append(&name);
        list.append(&password);
        list.append(&again);
        let note = gtk::Label::builder().label("This password opens all your others. It cannot be recovered, so choose one you will remember.").wrap(true).xalign(0.0).css_classes(["dimmed"]).build();
        let create = gtk::Button::builder().label("_Create…").use_underline(true).css_classes(["suggested-action"]).sensitive(false).build();
        let content = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(18).margin_top(12).margin_bottom(24).margin_start(12).margin_end(12).build();
        content.append(&list);
        content.append(&note);
        let header = adw::HeaderBar::builder().show_start_title_buttons(false).show_end_title_buttons(false).build();
        let cancel = gtk::Button::builder().label("Cancel").build();
        let weak = dialog.downgrade();
        cancel.connect_clicked(move |_| ignore(weak.upgrade().map(|d| d.close())));
        header.pack_start(&cancel);
        header.pack_end(&create);
        let view = adw::ToolbarView::builder().content(&content).build();
        view.add_top_bar(&header);
        dialog.set_child(Some(&view));
        dialog.set_default_widget(Some(&create));
        let check = {
            let (name, password, again, create) = (name.clone(), password.clone(), again.clone(), create.downgrade());
            move || {
                let same = password.text() == again.text();
                if same || again.text().is_empty() { again.remove_css_class("error") } else { again.add_css_class("error") }
                if let Some(c) = create.upgrade() {
                    c.set_sensitive(same && !password.text().is_empty() && !name.text().trim().is_empty());
                }
            }
        };
        for e in [name.upcast_ref::<gtk::Editable>(), password.upcast_ref(), again.upcast_ref()] {
            let check = check.clone();
            e.connect_changed(move |_| check());
        }
        let (weak, form, first) = (Rc::downgrade(self), dialog.downgrade(), password.clone());
        create.connect_clicked(move |button| {
            let (Some(w), Some(form)) = (weak.upgrade(), form.upgrade()) else { return };
            let (name, password) = (name.text().trim().to_owned(), Zeroizing::new(password.text().to_string()));
            let button = button.clone();
            glib::spawn_future_local(async move {
                let file = gtk::FileDialog::builder().title("Save New Database").initial_name(format!("{}.kdbx", name.replace('/', "-"))).filters(&kdbx_filters()).build();
                let Some(path) = w.chosen(file.save_future(Some(&w.window)).await).and_then(|f| f.path()) else { return };
                button.set_sensitive(false);
                let (to, title) = (path.clone(), name.clone());
                let made = gio::spawn_blocking(move || Store::create(&to, &title, CompositeKey::new(&password, None)?)).await;
                button.set_sensitive(true);
                match made {
                    Ok(Ok(store)) => {
                        form.force_close();
                        // A window with another database open keeps it.
                        let target = if w.db.borrow().is_some() { Window::new(&w.app()) } else { w };
                        target.opened(store, None);
                        target.window.present();
                    }
                    Ok(Err(e)) => w.toast(&e.to_string()),
                    Err(_) => w.toast("The database could not be created"),
                }
            });
        });
        dialog.present(Some(&self.window));
        first.grab_focus();
    }

    // Unlocking

    pub fn show_unlock(self: &Rc<Self>, path: &Path) {
        let recent = self.app().settings.borrow_mut().remember(&path.to_owned(), None, None);
        let list = boxed_list();
        let password = adw::PasswordEntryRow::builder().title("Password").build();
        let key_file: Rc<RefCell<Option<PathBuf>>> = Rc::new(RefCell::new(recent.key_file.clone().filter(|p| p.exists())));
        let key_row = row("Key File", "");
        key_row.set_activatable(true);
        let clear = flat("edit-clear-symbolic", "Use No Key File");
        key_row.add_suffix(&clear);
        key_row.add_suffix(&gtk::Image::from_icon_name("document-open-symbolic"));
        let show_key = {
            let (key_file, key_row, clear) = (key_file.clone(), key_row.downgrade(), clear.downgrade());
            move || {
                let (Some(r), Some(c)) = (key_row.upgrade(), clear.upgrade()) else { return };
                let name = key_file.borrow().as_ref().map(|p| p.file_name().unwrap_or_default().to_string_lossy().into_owned());
                c.set_visible(name.is_some());
                r.set_subtitle(name.as_deref().unwrap_or("None"));
            }
        };
        show_key();
        let (key, show) = (key_file.clone(), show_key.clone());
        clear.connect_clicked(move |_| {
            key.replace(None);
            show();
        });
        let (weak, key, show) = (Rc::downgrade(self), key_file.clone(), show_key);
        key_row.connect_activated(move |_| {
            let (Some(w), key, show) = (weak.upgrade(), key.clone(), show.clone()) else { return };
            glib::spawn_future_local(async move {
                let dialog = gtk::FileDialog::builder().title("Choose Key File").build();
                if let Some(p) = w.chosen(dialog.open_future(Some(&w.window)).await).and_then(|f| f.path()) {
                    key.replace(Some(p));
                    show();
                }
            });
        });
        list.append(&password);
        list.append(&key_row);

        let error = gtk::Label::builder().wrap(true).css_classes(["error"]).visible(false).accessible_role(gtk::AccessibleRole::Alert).build();
        let unlock = gtk::Button::builder().label("_Unlock").use_underline(true).css_classes(["pill", "suggested-action"]).halign(gtk::Align::Center).build();
        let other = gtk::Button::builder().label("_Other Databases").use_underline(true).css_classes(["flat"]).halign(gtk::Align::Center).action_name("win.close-database").build();
        let content = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(18).build();
        content.append(&list);
        content.append(&error);
        content.append(&unlock);
        content.append(&other);
        let clamp = adw::Clamp::builder().maximum_size(400).child(&content).build();
        let status = adw::StatusPage::builder().icon_name("channel-secure-symbolic").title(glib::markup_escape_text(&recent.name)).description(glib::markup_escape_text(&shown_path(path))).child(&clamp).build();
        self.unlock.set_child(Some(&page_with_header(&status)));
        self.window.set_title(Some(&recent.name));

        let weak = Rc::downgrade(self);
        let (path, field, button) = (path.to_owned(), password.clone(), unlock.clone());
        let run = Rc::new(move || {
            let Some(w) = weak.upgrade().filter(|_| button.is_sensitive()) else { return };
            let (path, field, button, error, key_file) = (path.clone(), field.clone(), button.clone(), error.clone(), key_file.borrow().clone());
            let text = Zeroizing::new(field.text().to_string());
            button.set_sensitive(false);
            button.set_child(Some(&adw::Spinner::new()));
            error.set_visible(false);
            glib::spawn_future_local(async move {
                let (from, key_path) = (path.clone(), key_file.clone());
                let result = gio::spawn_blocking(move || {
                    let key = key_path.map(std::fs::read).transpose()?.map(Zeroizing::new);
                    Store::open(&from, CompositeKey::new(&text, key.as_deref().map(|k| k.as_slice()))?)
                })
                .await
                .unwrap_or(Err(Error::Corrupt("it could not be read")));
                button.set_label("_Unlock");
                button.set_use_underline(true);
                button.set_sensitive(true);
                // The window may have moved on to another database.
                if w.path().as_ref() != Some(&path) || w.store.borrow().is_some() {
                    return;
                }
                match result {
                    Ok(store) => {
                        field.set_text("");
                        w.opened(store, Some(key_file));
                    }
                    Err(e) => {
                        error.set_label(&e.to_string());
                        error.set_visible(true);
                        field.grab_focus();
                        field.select_region(0, -1);
                    }
                }
            });
        });
        let go = run.clone();
        unlock.connect_clicked(move |_| go());
        password.connect_entry_activated(move |_| run());

        self.db.replace(Some(recent));
        self.publish();
        self.pages.set_visible_child_name("unlock");
        self.update_actions();
        password.grab_focus();
    }

    fn opened(self: &Rc<Self>, store: Store, key_file: Option<Option<PathBuf>>) {
        let recent = self.app().settings.borrow_mut().remember(&store.path, Some(store.vault.name()), key_file);
        self.window.set_title(Some(&recent.name));
        self.db.replace(Some(recent));
        if store.vault.is_read_only() {
            self.toast("This older KDBX 3 database is read-only");
        }
        self.store.replace(Some(store));
        self.unlock.set_child(gtk::Widget::NONE); // the password was typed there
        self.active.set(SystemTime::now());
        self.group.set(None);
        self.entry.set(None);
        self.outer.set_show_content(true);
        self.inner.set_show_content(false);
        self.publish();
        self.refresh();
        self.pages.set_visible_child_name("browser");
    }

    /// Tells the browser bridge what this window holds.
    fn publish(&self) {
        let app = self.app();
        let db = self.db.borrow();
        let Some((r, id)) = db.as_ref().and_then(|r| Some((r, Uuid::parse(&r.id)?))) else { return };
        let entry = OpenDatabase {
            id,
            name: r.name.clone(),
            vault: self.store.borrow().as_ref().map(|s| s.vault.clone()),
            fill: r.fill,
            busy: self.editing.get(),
        };
        let mut all = app.registry.lock().unwrap();
        match all.iter_mut().find(|d| d.id == id) {
            Some(d) => *d = entry,
            None => all.push(entry),
        }
    }
    pub fn set_editing(&self, on: bool) {
        self.editing.set(on);
        self.publish();
    }

    fn forget_secrets(&self) {
        // Browsers first: nothing may be released from here on.
        self.editing.set(false);
        self.store.replace(None);
        self.publish();
        clipboard::clear();
        for d in self.dialogs.take().iter().filter_map(|d| d.upgrade()) {
            d.force_close();
        }
        self.entry.set(None);
        self.filling.set(true);
        self.list.remove_all();
        self.groups.remove_all();
        self.group_ids.borrow_mut().clear();
        self.search_entry.set_text("");
        self.search.set_search_mode(false);
        self.details.set_child(gtk::Widget::NONE);
        self.filling.set(false);
    }

    pub fn lock(self: &Rc<Self>) {
        if self.store.borrow().is_none() {
            return;
        }
        self.forget_secrets();
        if let Some(path) = self.path() {
            self.show_unlock(&path);
        }
        // Hidden and locked, the window serves no purpose; unlocking from a browser shows it again.
    }

    fn close_database(self: &Rc<Self>) {
        self.forget_secrets();
        if let Some(id) = self.database() {
            self.app().registry.lock().unwrap().retain(|d| d.id != id);
        }
        self.db.replace(None);
        self.unlock.set_child(gtk::Widget::NONE);
    }

    // Changing the database

    /// Applies one change and saves the file. `None` when it failed, which the user has been told.
    pub async fn edit<T: Send + 'static>(self: &Rc<Self>, change: impl FnOnce(&mut Vault) -> Result<T, Error> + Send + 'static) -> Option<T> {
        // Closing the last window must not end the app halfway.
        let _running = self.app().gtk.hold();
        let _ = self.turn.1.recv().await;
        let store = self.store.borrow().clone();
        let result = match store {
            Some(store) => gio::spawn_blocking(move || store.commit(Some(&settings::backups()), change)).await.unwrap_or(Err(Error::VerifyFailed)),
            None => Err(Error::NotFound),
        };
        let _ = self.turn.0.try_send(());
        match result {
            Ok((store, value)) => {
                self.adopt(store);
                Some(value)
            }
            Err(e) => {
                let dialog = adw::AlertDialog::new(Some("Changes Not Saved"), Some(&e.to_string()));
                dialog.add_response("ok", "_OK");
                dialog.present(Some(&self.window));
                None
            }
        }
    }

    /// Takes over a newer version, unless the database was locked or closed meanwhile.
    fn adopt(self: &Rc<Self>, store: Store) {
        if self.store.borrow().as_ref().is_some_and(|s| s.path == store.path) {
            self.store.replace(Some(store));
            self.publish();
            self.refresh();
        }
    }

    /// Browsers can use a window that nobody looks at, so changes made elsewhere are noticed there too.
    pub fn watch_file(self: &Rc<Self>) {
        let path = self.store.borrow().as_ref().map(|s| s.path.clone());
        let time = path.and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
        if time.is_some() && self.file_time.replace(time) != time {
            let w = self.clone();
            glib::spawn_future_local(async move { w.refresh_from_disk().await });
        }
    }

    /// Waits until nothing is being saved.
    pub async fn saved(&self) {
        let _ = self.turn.1.recv().await;
        let _ = self.turn.0.try_send(());
    }

    async fn refresh_from_disk(self: &Rc<Self>) {
        if self.store.borrow().is_none() || self.turn.1.is_empty() {
            return;
        }
        let _ = self.turn.1.recv().await;
        let store = self.store.borrow().clone();
        let result = match store {
            Some(s) => gio::spawn_blocking(move || s.reload()).await.unwrap_or(Ok(None)),
            None => Ok(None),
        };
        let _ = self.turn.0.try_send(());
        match result {
            Ok(Some(store)) => {
                self.adopt(store);
                self.toast("Reloaded changes made elsewhere");
            }
            Ok(None) => {}
            Err(e) => self.toast(&format!("The changed file could not be read: {e}")),
        }
    }

    pub fn with_entry<T>(&self, f: impl FnOnce(&Vault, Entry) -> T) -> Option<T> {
        let store = self.store.borrow();
        let vault = &store.as_ref()?.vault;
        vault.entry(self.entry.get()?).map(|e| f(vault, e))
    }
    pub fn copy_secret(&self, text: &str, message: &str) {
        clipboard::copy(text, self.app().settings.borrow().clear_clipboard);
        self.toast(message);
    }
    pub fn copy_field(&self, name: &str, message: &str) {
        let text = self.with_entry(|v, e| Zeroizing::new(keeforge_core::refs::resolve(v, e.get(name), true).unwrap_or_default()));
        if let Some(t) = text.filter(|t| !t.is_empty()) {
            self.copy_secret(&t, message);
        }
    }

    fn delete_entry(self: &Rc<Self>) {
        let Some(id) = self.entry.get() else { return };
        let Some((title, recycled)) = self.with_entry(|v, e| (e.title().to_owned(), v.is_recycled(id))) else { return };
        let w = self.clone();
        let delete = move || {
            glib::spawn_future_local(async move {
                if w.edit(move |v| v.delete("Entry", id)).await.is_some() {
                    w.toast(if recycled { "Deleted" } else { "Moved to the recycle bin" });
                }
            });
        };
        if recycled {
            self.confirm("Delete Permanently?", &format!("“{title}” and its history will be gone for good."), "_Delete", delete);
        } else {
            delete();
        }
    }
    fn delete_group(self: &Rc<Self>) {
        let Some(id) = self.group.get() else { return };
        let info = self.store.borrow().as_ref().and_then(|s| s.vault.group(id).map(|g| (g.name().to_owned(), g.all_entries().len(), s.vault.is_recycled(id))));
        let Some((name, count, recycled)) = info else { return };
        let what = format!("“{name}” holds {count} {}. {}", if count == 1 { "item" } else { "items" }, match (recycled, count) { (true, _) => "This cannot be undone.", (_, 0) => "It moves to the recycle bin.", _ => "Everything in it moves to the recycle bin." });
        let w = self.clone();
        self.confirm("Delete Group?", &what, "_Delete", move || {
            glib::spawn_future_local(async move {
                w.group.set(None);
                ignore(w.edit(move |v| v.delete("Group", id)).await);
            });
        });
    }
    fn confirm(&self, heading: &str, body: &str, verb: &str, yes: impl FnOnce() + 'static) {
        let dialog = adw::AlertDialog::new(Some(heading), Some(body));
        dialog.add_responses(&[("no", "_Cancel"), ("yes", verb)]);
        dialog.set_response_appearance("yes", adw::ResponseAppearance::Destructive);
        dialog.set_close_response("no");
        let yes = Cell::new(Some(yes));
        dialog.connect_response(Some("yes"), move |_, _| ignore(yes.take().map(|f| f())));
        self.show_dialog(&dialog);
    }

    fn ask_group_name<F: std::future::Future<Output = ()> + 'static>(self: &Rc<Self>, heading: &str, text: &str, done: impl FnOnce(Rc<Self>, String) -> F + 'static) {
        let dialog = adw::AlertDialog::new(Some(heading), None);
        let list = boxed_list();
        let name = adw::EntryRow::builder().title("Name").text(text).activates_default(true).build();
        list.append(&name);
        dialog.set_extra_child(Some(&list));
        dialog.add_responses(&[("no", "_Cancel"), ("yes", "_Save")]);
        dialog.set_response_appearance("yes", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("yes"));
        dialog.set_close_response("no");
        dialog.set_response_enabled("yes", !text.is_empty());
        let weak = dialog.downgrade();
        name.connect_changed(move |n| ignore(weak.upgrade().map(|d| d.set_response_enabled("yes", !n.text().trim().is_empty()))));
        let (w, done, field) = (self.clone(), Cell::new(Some(done)), name.clone());
        dialog.connect_response(Some("yes"), move |_, _| {
            if let Some(done) = done.take() {
                glib::spawn_future_local(done(w.clone(), field.text().trim().to_owned()));
            }
        });
        self.show_dialog(&dialog);
        name.grab_focus();
    }

    fn move_entry(self: &Rc<Self>) {
        let Some(id) = self.entry.get() else { return };
        let Some((rows, at)) = self.store.borrow().as_ref().map(|s| (group_rows(&s.vault), s.vault.parent_of(id).map(|g| g.uuid()))) else { return };
        let names: Vec<_> = rows.iter().map(|r| format!("{}{}", "    ".repeat(r.2), r.1)).collect();
        let names: Vec<_> = names.iter().map(|n| n.as_str()).collect();
        let combo = adw::ComboRow::builder().title("Group").model(&gtk::StringList::new(&names)).build();
        combo.set_selected(rows.iter().position(|r| Some(r.0) == at).unwrap_or(0) as u32);
        let list = boxed_list();
        list.append(&combo);
        let dialog = adw::AlertDialog::new(Some("Move Item"), None);
        dialog.set_extra_child(Some(&list));
        dialog.add_responses(&[("no", "_Cancel"), ("yes", "_Move")]);
        dialog.set_response_appearance("yes", adw::ResponseAppearance::Suggested);
        dialog.set_close_response("no");
        let w = self.clone();
        dialog.connect_response(Some("yes"), move |_, _| {
            let Some(to) = rows.get(combo.selected() as usize).map(|r| r.0) else { return };
            let w = w.clone();
            glib::spawn_future_local(async move { ignore(w.edit(move |v| v.move_item("Entry", id, to)).await) });
        });
        self.show_dialog(&dialog);
    }

    // Browsing

    fn build_browser(self: &Rc<Self>) -> adw::NavigationSplitView {
        // Groups
        let header = adw::HeaderBar::new();
        header.pack_start(&gtk::Button::builder().icon_name("system-lock-screen-symbolic").tooltip_text("Lock").action_name("win.lock").build());
        header.pack_end(&main_menu());
        let scroll = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&self.groups).build();
        let view = adw::ToolbarView::builder().content(&scroll).build();
        view.add_top_bar(&header);
        let sidebar = adw::NavigationPage::builder().title("KeeForge").tag("groups").child(&view).build();
        self.outer.set_sidebar(Some(&sidebar));
        let weak = Rc::downgrade(self);
        self.groups.connect_row_selected(move |_, row| {
            let (Some(w), Some(row)) = (weak.upgrade(), row) else { return };
            if w.filling.get() {
                return;
            }
            let id = w.group_ids.borrow().get(row.index() as usize).copied().flatten();
            w.group.set(id);
            w.search.set_search_mode(false);
            w.fill_entries();
            w.update_actions();
        });
        let weak = Rc::downgrade(self);
        self.groups.connect_row_activated(move |_, _| ignore(weak.upgrade().map(|w| w.outer.set_show_content(true))));

        // Entries
        let header = adw::HeaderBar::builder().title_widget(&self.entries_title).build();
        header.pack_start(&gtk::Button::builder().icon_name("list-add-symbolic").tooltip_text("New Item").action_name("win.new-entry").build());
        let menu = gio::Menu::new();
        menu.append(Some("_New Group…"), Some("win.new-group"));
        menu.append(Some("_Rename Group…"), Some("win.rename-group"));
        menu.append(Some("_Delete Group…"), Some("win.delete-group"));
        header.pack_end(&gtk::MenuButton::builder().icon_name("view-more-symbolic").tooltip_text("Group Menu").menu_model(&menu).build());
        let toggle = gtk::ToggleButton::builder().icon_name("system-search-symbolic").tooltip_text("Search").build();
        toggle.bind_property("active", &self.search, "search-mode-enabled").bidirectional().sync_create().build();
        header.pack_end(&toggle);
        self.search.set_child(Some(&self.search_entry));
        self.search.connect_entry(&self.search_entry);
        self.search.set_key_capture_widget(Some(&self.groups));
        let weak = Rc::downgrade(self);
        self.search_entry.connect_search_changed(move |_| {
            if let Some(w) = weak.upgrade().filter(|w| !w.filling.get()) {
                w.fill_entries();
            }
        });
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(|_, item| {
            let text = gtk::Box::builder().orientation(gtk::Orientation::Vertical).valign(gtk::Align::Center).spacing(2).build();
            for class in ["heading", "caption"] {
                text.append(&gtk::Label::builder().xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).css_classes([class]).build());
            }
            text.last_child().unwrap().add_css_class("dimmed");
            let content = gtk::Box::builder().spacing(12).margin_top(8).margin_bottom(8).build();
            content.append(&adw::Avatar::new(32, None, true));
            content.append(&text);
            item.downcast_ref::<gtk::ListItem>().unwrap().set_child(Some(&content));
        });
        factory.connect_bind(|_, item| {
            let item = item.downcast_ref::<gtk::ListItem>().unwrap();
            let (Some(data), Some(content)) = (item.item().and_downcast::<glib::BoxedAnyObject>(), item.child()) else { return };
            let data = data.borrow::<Item>();
            let avatar = content.first_child().and_downcast::<adw::Avatar>().unwrap();
            avatar.set_text(Some(&data.title));
            let text = content.last_child().unwrap();
            text.first_child().and_downcast::<gtk::Label>().unwrap().set_label(if data.title.is_empty() { "Untitled" } else { &data.title });
            let sub = text.last_child().and_downcast::<gtk::Label>().unwrap();
            sub.set_label(&data.subtitle);
            sub.set_visible(!data.subtitle.is_empty());
        });
        let list = gtk::ListView::builder().model(&self.selection).factory(&factory).css_classes(["navigation-sidebar"]).build();
        let weak = Rc::downgrade(self);
        self.selection.connect_selected_item_notify(move |s| {
            let Some(w) = weak.upgrade().filter(|w| !w.filling.get()) else { return };
            w.entry.set(s.selected_item().and_downcast::<glib::BoxedAnyObject>().map(|i| i.borrow::<Item>().id));
            w.show_details();
        });
        list.set_single_click_activate(false);
        let click = gtk::GestureClick::new();
        let weak = Rc::downgrade(self);
        click.connect_released(move |_, _, _, _| {
            if let Some(w) = weak.upgrade().filter(|w| w.entry.get().is_some()) {
                w.inner.set_show_content(true);
            }
        });
        list.add_controller(click);
        // On the list alone: in a text field, the key deletes text.
        let keys = gtk::ShortcutController::new();
        keys.add_shortcut(gtk::Shortcut::new(gtk::ShortcutTrigger::parse_string("Delete"), Some(gtk::NamedAction::new("win.delete-entry"))));
        list.add_controller(keys);
        let weak = Rc::downgrade(self);
        list.connect_activate(move |_, _| ignore(weak.upgrade().map(|w| w.inner.set_show_content(true))));
        self.entries_stack.add_named(&gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&list).build(), Some("list"));
        self.entries_stack.add_named(&self.empty, Some("empty"));
        let view = adw::ToolbarView::builder().content(&self.entries_stack).build();
        view.add_top_bar(&header);
        view.add_top_bar(&self.search);
        self.entries_page.set_child(Some(&view));
        self.inner.set_sidebar(Some(&self.entries_page));

        // Details
        self.details_page.set_child(Some(&self.details));
        self.inner.set_content(Some(&self.details_page));
        let content = adw::NavigationPage::builder().title("Items").tag("content").child(&self.inner).build();
        self.outer.set_content(Some(&content));
        self.outer.clone()
    }

    fn refresh(self: &Rc<Self>) {
        self.fill_groups();
        self.fill_entries();
        self.show_details();
    }

    fn fill_groups(&self) {
        let store = self.store.borrow();
        let Some(store) = store.as_ref() else { return };
        let vault = &store.vault;
        if self.group.get().is_some_and(|g| vault.group(g).is_none()) {
            self.group.set(None);
        }
        self.filling.set(true);
        self.groups.remove_all();
        let mut ids = vec![None];
        let add = |name: &str, icon: &str, depth: usize| {
            let content = gtk::Box::builder().spacing(12).margin_start(depth as i32 * 16).build();
            content.append(&gtk::Image::from_icon_name(icon));
            content.append(&gtk::Label::builder().label(name).ellipsize(gtk::pango::EllipsizeMode::End).xalign(0.0).build());
            self.groups.append(&content);
        };
        add("All Items", "view-list-symbolic", 0);
        let bin = vault.recycle_bin();
        for (id, name, depth) in group_rows(vault) {
            add(&name, if bin == Some(id) { "user-trash-symbolic" } else { "folder-symbolic" }, depth);
            ids.push(Some(id));
        }
        let at = ids.iter().position(|i| *i == self.group.get()).unwrap_or(0);
        self.group_ids.replace(ids);
        self.groups.select_row(self.groups.row_at_index(at as i32).as_ref());
        self.filling.set(false);
    }

    fn fill_entries(self: &Rc<Self>) {
        let store = self.store.borrow();
        let Some(store) = store.as_ref() else { return };
        let vault = &store.vault;
        let query = if self.search.is_search_mode() { self.search_entry.text().trim().to_owned() } else { String::new() };
        let group = self.group.get().and_then(|g| vault.group(g));
        let entries = if !query.is_empty() {
            vault.search(&query)
        } else if let Some(g) = group {
            g.entries().collect()
        } else {
            let bin = vault.recycle_bin();
            fn go<'a>(g: Group<'a>, bin: Option<Uuid>, out: &mut Vec<Entry<'a>>) {
                if bin != Some(g.uuid()) {
                    out.extend(g.entries());
                    g.groups().for_each(|c| go(c, bin, out));
                }
            }
            let mut out = vec![];
            go(vault.root(), bin, &mut out);
            out
        };
        let mut items: Vec<Item> = entries
            .iter()
            .map(|e| {
                let user = if e.is_protected("UserName") { String::new() } else { keeforge_core::refs::resolve(vault, e.username(), false).unwrap_or_default() };
                let site = keeforge_core::sites::SiteHost::parse(e.url()).filter(|_| !e.is_protected("URL")).map(|h| h.0);
                Item { id: e.uuid(), title: e.title().into(), subtitle: if user.is_empty() { site.unwrap_or_default() } else { user } }
            })
            .collect();
        items.sort_by_cached_key(|i| i.title.to_lowercase());
        let selected = items.iter().position(|i| Some(i.id) == self.entry.get());
        self.entries_title.set_title(if !query.is_empty() { "Search" } else { group.map_or("All Items", |g| g.name()) });
        self.entries_title.set_subtitle(&match items.len() {
            1 => "1 item".into(),
            n => format!("{n} items"),
        });
        if items.is_empty() {
            let searching = !query.is_empty();
            self.empty.set_icon_name(Some(if searching { "system-search-symbolic" } else { "dialog-password-symbolic" }));
            self.empty.set_title(if searching { "No Results" } else { "No Items" });
        }
        self.entries_stack.set_visible_child_name(if items.is_empty() { "empty" } else { "list" });
        self.filling.set(true);
        let objects: Vec<_> = items.into_iter().map(glib::BoxedAnyObject::new).collect();
        self.list.splice(0, self.list.n_items(), &objects);
        self.selection.set_selected(selected.map_or(gtk::INVALID_LIST_POSITION, |i| i as u32));
        self.filling.set(false);
        if selected.is_none() && self.entry.take().is_some() {
            let w = self.clone();
            // The store is borrowed here.
            glib::idle_add_local_once(move || w.show_details());
        }
    }

    pub fn show_details(self: &Rc<Self>) {
        let page = self.with_entry(|v, e| (details::build(self, v, e), e.title().to_owned()));
        if page.is_none() {
            self.entry.set(None);
            self.inner.set_show_content(false);
        }
        let (child, title) = page.unwrap_or_else(|| {
            let empty = adw::StatusPage::builder().icon_name("dialog-password-symbolic").title("No Item Selected").build();
            let view = adw::ToolbarView::builder().content(&empty).build();
            view.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
            (view, "Details".into())
        });
        self.details_page.set_title(if title.is_empty() { "Untitled" } else { &title });
        self.details.set_child(Some(&child));
        self.update_actions();
    }

    fn select_group(self: &Rc<Self>, id: Option<Uuid>) {
        self.group.set(id);
        self.refresh();
    }
    /// Where new things go: the selected group, or the root under All Items.
    pub fn group_or_root(&self) -> Uuid {
        let store = self.store.borrow();
        self.group.get().or_else(|| store.as_ref().map(|s| s.vault.root().uuid())).unwrap_or_default()
    }
    /// Selects an entry, leaving a group or search that does not show it.
    pub fn reveal(self: &Rc<Self>, id: Uuid) {
        self.search.set_search_mode(false);
        let parent = self.store.borrow().as_ref().and_then(|s| s.vault.parent_of(id)).map(|g| g.uuid());
        if self.group.get().is_some() && self.group.get() != parent {
            self.group.set(None);
        }
        self.entry.set(Some(id));
        self.refresh();
        self.outer.set_show_content(true);
        self.inner.set_show_content(true);
    }
}

/// The groups below the root with their depth, the recycle bin last.
fn group_rows(vault: &Vault) -> Vec<(Uuid, String, usize)> {
    fn go(g: Group, depth: usize, out: &mut Vec<(Uuid, String, usize)>) {
        out.push((g.uuid(), g.name().into(), depth));
        let mut kids: Vec<_> = g.groups().collect();
        kids.sort_by_cached_key(|k| k.name().to_lowercase());
        kids.into_iter().for_each(|k| go(k, depth + 1, out));
    }
    let bin = vault.recycle_bin();
    let mut out = vec![(vault.root().uuid(), vault.root().name().to_owned(), 0)];
    let mut top: Vec<_> = vault.root().groups().collect();
    top.sort_by_cached_key(|g| (Some(g.uuid()) == bin, g.name().to_lowercase()));
    top.into_iter().for_each(|g| go(g, 1, &mut out));
    out
}
