#!/bin/sh
# Rebuild the WASI guest without changing the module shipped with the app.
set -eu
cd "$(dirname "$0")"
root=$PWD
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ostadix-guest.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
tar -xJf runtime-src.tar.xz -C "$tmp" src
cp main.rs "$tmp/src/main.rs"
cp Cargo.toml.in "$tmp/Cargo.toml"
cp Cargo.lock "$tmp/Cargo.lock"
target="${CARGO_TARGET_DIR:-$root/../Engine/target/guest}"
mkdir -p "$target"
target=$(cd "$target" && pwd)
cd "$tmp"
rustup run 1.97.1 cargo build --release --locked --target wasm32-wasip1 --target-dir "$target"
guest="$target/wasm32-wasip1/release/wasm_hello.wasm"
cd "$root"
python3 verify.py --module "$guest"
if cmp -s "$guest" ostadix.wasm; then
    echo "The rebuilt module and bundled module are byte-identical."
else
    echo "The rebuilt module passed the behavior tests but has different bytes."
fi
printf 'Tested output at %s\n' "$guest"
