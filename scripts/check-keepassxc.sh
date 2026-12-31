#!/bin/bash
# Has KeePassXC, which shares no code with this app, read databases this app wrote.
# Uses the Flatpak; set KEEPASSXC_CLI to use another keepassxc-cli.
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/.."
host=(); command -v host-spawn >/dev/null && [[ -e /run/.containerenv ]] && host=(host-spawn)
# In the project, because the Flatpak has its own /tmp.
dir=$(mktemp -d "$PWD/target/keepassxc.XXXX"); trap 'rm -rf "$dir"' EXIT
cli=(${KEEPASSXC_CLI:-${host[@]} flatpak run "--filesystem=$dir" --command=keepassxc-cli org.keepassxc.KeePassXC})
cargo run -q -p keeforge-core --example write_samples -- "$dir"
check() {
  local db=$dir/$1.kdbx password=$2 entry="Written by KeeForge" got
  got=$(printf '%s\n' "$password" | "${cli[@]}" show -q -s -a UserName -a Password -a URL -a Notes "$db" "$entry")
  [[ $got == $'ünï <user>\np&ss "wörd" <1>\nhttps://example.com/?a=1&b=2\nchanged' ]] || { echo "$1: wrong fields: $got"; return 1; }
  printf '%s\n' "$password" | "${cli[@]}" attachment-export -q "$db" "$entry" file.bin "$dir/$1.bin"
  python3 -Ic 'import sys; sys.exit(open(sys.argv[1], "rb").read() != bytes(range(256)))' "$dir/$1.bin"
  echo "$1 ok"
}
pids=()
for p in "kitchen-sink testpassword123" "foreign-chacha20 foreign-chacha20" "foreign-twofish foreign-twofish" "keepassxc-recycled keepassxc-recycled" "new new"; do
  check $p & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
