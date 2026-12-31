# KeeForge for GNOME

An unofficial GNOME version of [KeeForge](https://github.com/KeeForge/KeeForge), the KeePass password manager for Apple devices. It is a separate program, written in Rust with GTK 4 and libadwaita, and works with KeeForge's own Firefox add-on without changes to it. Passkeys have a small add-on of their own.

![KeeForge with a demo database: groups on the left, items in the middle, and the selected login with its verification code on the right](data/screenshots/main-window.png)

- Opens and saves KeePass databases (KDBX 4) with a password, a key file, or both. KDBX 3.1 databases open read-only.
- Keeps everything in the file that it does not know about, so other KeePass apps lose nothing.
- Types for new items: login, credit card, bank account, identity document and secure note, with the same fields as KeeForge for Mac. They are ordinary custom fields, so other KeePass apps show them too.
- Items, groups, tags, custom fields, attachments, verification codes, search and a password generator.
- Fills and saves logins in Firefox, even when KeeForge's window is closed: once Firefox is turned on, KeeForge keeps running in the background. Ctrl+Q quits it, and Preferences → Browsers can turn this off.
- Signs in to websites with passkeys and saves new ones, in the format of KeePassXC and KeeForge for Apple devices.
- Locks after 10 minutes without activity in KeeForge and with the screen, and clears copied passwords after 30 seconds. Both times can be changed.

Each change is saved at once. The file is read again first, so changes that another program or a sync service made are kept. The last ten versions are kept in the app's data folder.

## Install

Download `KeeForge-1.2.0-x86_64.flatpak` from [Releases](https://github.com/chayotesudado/keeforge-gnome/releases) and open it with GNOME Software, or run:

    flatpak install --user KeeForge-1.2.0-x86_64.flatpak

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

## Passkeys

KeeForge's add-on does not handle passkeys, so this app has a second one, KeeForge Passkeys. Both can be installed together.

1. Turn on Firefox in Preferences → Browsers, as above.
2. Install `keeforge-passkeys-1.0.2.xpi` from [Releases](https://github.com/chayotesudado/keeforge-gnome/releases): in Firefox, open Add-ons and Themes, click the gear, and choose Install Add-on From File.
3. The add-on opens a page. Click Pair With KeeForge, check the code in KeeForge, and click Allow.

When a website asks for a passkey or offers to create one, KeeForge asks you first, every time. A new passkey goes into a new item or into a login you already have for that website. Use Another Device leaves the request to Firefox, for a security key or a phone. If KeeForge has no passkey for the website or is not running, Firefox handles the request as if the add-on were not there. The page's console (F12) then says why.

It does not work in frames inside another page, in the user name field's suggestions, or for websites that share one passkey between unrelated domains. RSA keys that other apps made are kept, but cannot sign in here.

### Signing the add-on

Firefox only keeps add-ons that Mozilla has signed. `scripts/addon.sh` packs `addon/` into `target/`. Upload that file at [addons.mozilla.org](https://addons.mozilla.org/developers/addon/submit/distribution) and choose On your own: it is then signed without being listed. Each new version needs a higher number in `addon/manifest.json`. To try it unsigned until Firefox restarts, load the packed file at `about:debugging#/runtime/this-firefox`. Not `addon/manifest.json`: the Firefox Flatpak would see that file alone, without the scripts.

## Not there yet

Cloud and WebDAV sync, hardware keys, saving KDBX 3.1, website icons, changing the master password, making a database with a key file, showing an item's history, importing, translations, and browsers other than Firefox.

## Security

There has been no independent audit. Keep a backup of your database. While KeeForge is unlocked, a paired browser can ask for logins without a question each time; passkeys always need your confirmation. A website can tell that the passkey add-on is installed. A malicious program that runs outside a sandbox under your account can get around the protections.

## How it fits together

| Part | What it does |
| --- | --- |
| `crates/core` | Database format, editing, one-time codes, and the browser protocol. No GTK. |
| `crates/app` | The app |
| `addon` | The Firefox add-on for passkeys. The connection code is from KeeForge's add-on. |
| `crates/browser-host` | The small program Firefox starts. It passes encrypted messages to the app and cannot read them. |

Firefox may run in its own Flatpak sandbox, where it cannot start programs of the system. The app therefore puts the helper, its manifest and a socket in Firefox's own `native-messaging-hosts` folder. The app has no network access. Besides its own data and the files you choose, it can only reach that folder and its counterpart for a Firefox from the distribution, `~/.mozilla/native-messaging-hosts`.

    cargo test                                     # the core; KEEFORGE_FUZZ=60 fuzzes for longer
    cargo build -p keeforge-browser-host && python3 crates/browser-host/tests.py target/debug/keeforge-browser-host
    cargo build -p keeforge-core --example passkey_bridge -p keeforge-browser-host && scripts/test-addon.py   # passkeys in a real Firefox (Flatpak)
    scripts/check-keepassxc.sh                     # KeePassXC reads what we write
    scripts/sdk.sh cargo check -p keeforge-gnome   # the app, inside the GNOME SDK

## License

This repository is a fork of KeeForge on GitHub. The GNOME app is on the `gnome` branch and shares no history with the Apple app on `main`.

GPL-3.0-only, like KeeForge. The name, icon and test databases come from that project.
