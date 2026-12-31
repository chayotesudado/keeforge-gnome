#!/bin/bash
# Builds KeeForge as a Flatpak and installs it for the current user.
# Needs flatpak, org.gnome.Sdk//51 and org.freedesktop.Sdk.Extension.rust-stable//26.08.
#   ./install.sh --build-only   stop before installing
#   ./install.sh --add-source   only offer it in GNOME Software, to install from there
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
ID=io.github.chayotesudado.KeeForge REMOTE=keeforge-local BUILD=.flatpak TARGET=x86_64-unknown-linux-gnu
[[ $(uname -m) == aarch64 ]] && TARGET=aarch64-unknown-linux-gnu
host() { if [[ -e /run/.containerenv ]]; then host-spawn "$@"; else command "$@"; fi; }
flatpak() { host flatpak "$@"; }

# Keeps the name of this folder, and so of the user, out of the programs.
REMAP="--remap-path-prefix=$PWD=."
scripts/sdk.sh env RUSTFLAGS="$REMAP" cargo build --release --locked -p keeforge-gnome
# Static, because it runs inside the browser's sandbox, whose libraries are not ours.
# The SDK has no static libm. The host uses none of it, so an empty one satisfies the linker.
mkdir -p target/sdk/stub
scripts/sdk.sh ar rcs target/sdk/stub/libm.a
scripts/sdk.sh env RUSTFLAGS="$REMAP -C target-feature=+crt-static -L native=$PWD/target/sdk/stub" cargo build --release --locked -p keeforge-browser-host --target "$TARGET"

rm -rf "$BUILD/app"
mkdir -p "$BUILD"
flatpak build-init "$PWD/$BUILD/app" "$ID" org.gnome.Sdk org.gnome.Platform 51
files=$BUILD/app/files
install -Dm755 target/sdk/release/keeforge-gnome "$files/bin/keeforge-gnome"
install -Dm755 "target/sdk/$TARGET/release/keeforge-browser-host" "$files/libexec/keeforge-browser-host"
install -Dm644 "data/$ID.desktop" "$files/share/applications/$ID.desktop"
install -Dm644 "data/icons/$ID.svg" "$files/share/icons/hicolor/scalable/apps/$ID.svg"
install -Dm644 "data/icons/$ID-symbolic.svg" "$files/share/icons/hicolor/symbolic/apps/$ID-symbolic.svg"
install -Dm644 "data/$ID.metainfo.xml" "$files/share/metainfo/$ID.metainfo.xml"
install -Dm644 LICENSE "$files/share/licenses/$ID/LICENSE"
# What flatpak-builder would compose, so that software centres show the app.
mkdir -p "$files/share/app-info/xmls"
icons=
for size in 64 128; do
  folder=$files/share/app-info/icons/flatpak/${size}x$size
  mkdir -p "$folder"
  scripts/sdk.sh rsvg-convert -w $size -h $size "data/icons/$ID.svg" -o "$folder/$ID.png"
  icons+="<icon type=\"cached\" width=\"$size\" height=\"$size\">$ID.png</icon>"
done
{
  echo '<?xml version="1.0" encoding="UTF-8"?>'
  echo "<components version=\"0.16\" origin=\"$REMOTE\">"
  sed -e '/^<?xml/d' -e "s|</component>|$icons<bundle type=\"flatpak\">app/$ID/$(uname -m)/master</bundle></component>|" "data/$ID.metainfo.xml"
  echo '</components>'
} | gzip -n > "$files/share/app-info/xmls/$ID.xml.gz"

# No network and no home folder: databases come through the file chooser. The two folders are
# where Firefox looks for native hosts, and hold nothing else of the browser's.
flatpak build-finish "$PWD/$BUILD/app" --command=keeforge-gnome \
  --share=ipc --socket=wayland --socket=fallback-x11 --device=dri \
  --filesystem='~/.var/app/org.mozilla.firefox/.mozilla/native-messaging-hosts:create' \
  --filesystem='~/.mozilla/native-messaging-hosts'
flatpak build-export --update-appstream "$PWD/$BUILD/repo" "$PWD/$BUILD/app" master
[[ ${1:-} == --build-only ]] && exit

# A real remote rather than a bundle, which would leave GNOME Software a remote without an address.
flatpak remote-add --user --if-not-exists --no-gpg-verify --title="KeeForge (local build)" "$REMOTE" "file://$PWD/$BUILD/repo"
flatpak update --user -y --appstream "$REMOTE"
if [[ ${1:-} == --add-source ]]; then
  echo "Added. Look for KeeForge in GNOME Software."
  exit
fi
flatpak install --user -y --reinstall "$REMOTE" "app/$ID//master"
echo "Installed. Open KeeForge from Activities, or run: flatpak run $ID"
