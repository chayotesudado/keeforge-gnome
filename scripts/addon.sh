#!/bin/bash
# Packs the passkey add-on, to be signed by Mozilla or loaded for testing.
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/.."
version=$(python3 -c 'import json; print(json.load(open("addon/manifest.json"))["version"])')
mkdir -p target
out=$PWD/target/keeforge-passkeys-$version-unsigned.zip
rm -f "$out"
(cd addon && zip -qrX "$out" manifest.json pair.html pair.css src images)
echo "$out"
