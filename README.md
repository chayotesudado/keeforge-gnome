# KeeForge for GNOME

An unofficial GNOME version of [KeeForge](https://github.com/KeeForge/KeeForge), the KeePass password manager for Apple devices. It is a separate program, written in Rust with GTK 4 and libadwaita, and works with KeeForge's own Firefox add-on without changes to it.

![KeeForge with a demo database: groups on the left, items in the middle, and the selected login with its verification code on the right](data/screenshots/main-window.png)

- Opens and saves KeePass databases (KDBX 4) with a password, a key file, or both. KDBX 3.1 databases open read-only.
- Keeps everything in the file that it does not know about, so other KeePass apps lose nothing.
- Types for new items: login, credit card, bank account, identity document and secure note, with the same fields as KeeForge for Mac. They are ordinary custom fields, so other KeePass apps show them too.
- Items, groups, tags, custom fields, attachments, verification codes, search and a password generator.
- Fills and saves logins in Firefox, even when KeeForge's window is closed: once Firefox is turned on, KeeForge keeps running in the background. Ctrl+Q quits it, and Preferences → Browsers can turn this off.
- Locks after 10 minutes without activity in KeeForge and with the screen, and clears copied passwords after 30 seconds. Both times can be changed.

Each change is saved at once. The file is read again first, so changes that another program or a sync service made are kept. The last ten versions are kept in the app's data folder.

## Install

Download `KeeForge-1.1.0-x86_64.flatpak` from [Releases](https://github.com/chayotesudado/keeforge-gnome/releases) and open it with GNOME Software, or run:

    flatpak install --user KeeForge-1.1.0-x86_64.flatpak

It needs Flatpak with the Flathub remote, which provides the GNOME 51 runtime. A downloaded file does not update itself: get new versions from Releases.

## Build it yourself

    git clone --single-branch https://github.com/chayotesudado/keeforge-gnome.git
    cd keeforge-gnome
    flatpak install --user flathub org.gnome.Sdk//51 org.freedesktop.Sdk.Extension.rust-stable//26.08
    ./install.sh

`./install.sh --add-source` only adds the build as a source, so that you can install KeeForge from GNOME Software. Run it again after changing the code, and the new version shows up as an update. Keep this folder: the source points to it.

The SDK takes about 4.5 GB and is only needed for building. To remove the app: `flatpak uninstall --user io.github.chayotesudado.KeeForge`, then `flatpak remote-delete --user keeforge-local` for the source. Turn Firefox off in Preferences first so that its helper is removed too.

## Firefox

![The add-on offers the matching login next to a sign-in form](data/screenshots/firefox.png)

1. In KeeForge, open Preferences → Browsers and turn on Firefox.
2. Restart Firefox and install [the KeeForge add-on](https://addons.mozilla.org/firefox/addon/keeforge/).
3. Open a page with a login form, click the key in a field, and choose Pair with KeeForge.
4. Check that KeeForge shows the same code, and click Allow.

This has been tested with the Firefox Flatpak. Firefox from a distribution's packages has a switch too, but is untested.

If Firefox is in front, GNOME shows a notification instead of raising KeeForge. Click it to get to the question.

While a database is unlocked, a paired browser gets the logins that match the page's address, and only those. Saving a login always asks in KeeForge. Pairing can be undone in Preferences → Browsers.

## Not there yet

Using passkeys (those already in a database are kept), cloud and WebDAV sync, hardware keys, saving KDBX 3.1, website icons, changing the master password, making a database with a key file, showing an item's history, importing, translations, and browsers other than Firefox.

## Security

There has been no independent audit. Keep a backup of your database. While KeeForge is unlocked, a paired browser can ask for logins without a question each time. A malicious program that runs outside a sandbox under your account can get around the protections.

## How it fits together

| Part | What it does |
| --- | --- |
| `crates/core` | Database format, editing, one-time codes, and the browser protocol. No GTK. |
| `crates/app` | The app |
| `crates/browser-host` | The small program Firefox starts. It passes encrypted messages to the app and cannot read them. |

Firefox may run in its own Flatpak sandbox, where it cannot start programs of the system. The app therefore puts the helper, its manifest and a socket in Firefox's own `native-messaging-hosts` folder. The app has no network access. Besides its own data and the files you choose, it can only reach that folder and its counterpart for a Firefox from the distribution, `~/.mozilla/native-messaging-hosts`.

    cargo test                                     # the core; KEEFORGE_FUZZ=60 fuzzes for longer
    cargo build -p keeforge-browser-host && python3 crates/browser-host/tests.py target/debug/keeforge-browser-host
    scripts/check-keepassxc.sh                     # KeePassXC reads what we write
    scripts/sdk.sh cargo check -p keeforge-gnome   # the app, inside the GNOME SDK

## License

This repository is a fork of KeeForge on GitHub. The GNOME app is on the `gnome` branch and shares no history with the Apple app on `main`.

GPL-3.0-only, like KeeForge. The name, icon and test databases come from that project.
