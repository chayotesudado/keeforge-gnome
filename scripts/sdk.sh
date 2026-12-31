#!/bin/bash
# Runs a command inside the GNOME SDK, where the app builds. Works on the host and in a distrobox.
#   scripts/sdk.sh cargo check -p keeforge-gnome
set -euo pipefail
root=$(dirname "$(dirname "$(realpath "$0")")")
host=(); [[ -e /run/.containerenv ]] && host=(host-spawn)
# Its own target and cargo folders: the SDK's compiler and libraries differ from the system's.
exec "${host[@]}" flatpak run --user --devel --share=network --filesystem="$root" --cwd="$root" \
  --env=CARGO_HOME="$root/.cargo-home" --env=CARGO_TARGET_DIR="$root/target/sdk" \
  --env=PATH=/usr/lib/sdk/rust-stable/bin:/usr/bin --command="$1" org.gnome.Sdk//51 "${@:2}"
