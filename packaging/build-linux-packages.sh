#!/usr/bin/env bash
# Build static Ostadix executables, then package them for apt, dnf, apk and
# pacman. Run this on Linux, on the architecture being packaged. It needs
# rustup, a musl C compiler (musl-tools on Debian and Ubuntu) and nfpm
# (https://nfpm.goreleaser.com/install/).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
output=${1:-dist/linux-packages}

case "$(uname -m)" in
  x86_64) target=x86_64-unknown-linux-musl OSTADIX_PACKAGE_ARCH=amd64 ;;
  aarch64) target=aarch64-unknown-linux-musl OSTADIX_PACKAGE_ARCH=arm64 ;;
  *) echo "error: no package architecture is defined for $(uname -m)" >&2; exit 1 ;;
esac
OSTADIX_VERSION=$(sed -n 's/^version *= *"\(.*\)"$/\1/p' Cargo.toml | head -n 1)
export OSTADIX_PACKAGE_ARCH OSTADIX_VERSION

# `cargo install` places exactly the declared commands in the staging directory.
rm -rf target/linux-packages
rustup target add "$target"
cargo install --locked --no-track --path . --target "$target" --root target/linux-packages

mkdir -p "$output"
for packager in deb rpm apk archlinux; do
  nfpm package --config packaging/nfpm.yaml --packager "$packager" --target "$output/"
done
