# Packaging

How each package manager gets Ostadix. Nothing in this directory publishes
anything by itself.

| The user runs | What provides it |
|---|---|
| `cargo install ostadix` | The root crate and `ostadix-api`, published to crates.io |
| `nix run github:lostadi/OSTADIX` | `flake.nix` at the repository root |
| `apt`, `dnf`, `apk` or `pacman` | `build-linux-packages.sh` and `nfpm.yaml` here |

Homebrew, Gentoo and the AUR have no files here yet.

## crates.io

Publish the engine first, because the command crate depends on that exact
version:

```sh
cargo publish --locked --package ostadix-api
cargo publish --locked --package ostadix
```

A published version can be yanked but never replaced. The
[release checklist](../docs/RELEASE_CHECKLIST.md#registry-publication-order)
has the rest of the order.

crates.io refuses a package over 10 MB, so `include` in the root `Cargo.toml`
lists the files the crate carries. When a binary starts embedding another file,
add that file there. CI compiles both crates from their packaged files and
fails when one is missing.

To check this locally, give Cargo a fresh home. It assumes that a version never
changes, so it would otherwise reuse the engine it unpacked last time:

```sh
CARGO_HOME=$(mktemp -d) cargo package --locked \
  --target-dir target/package-check --package ostadix-api --package ostadix
```

## Linux packages

```sh
packaging/build-linux-packages.sh
```

This writes a `.deb`, an `.rpm`, an `.apk` and an Arch package to
`dist/linux-packages/`. The executables are static, so the same build runs on
distributions with different C libraries. Serving them to `apt`, `dnf`, `apk`
and `pacman` still takes a signed repository for each format.

## What an installed copy cannot do

- `olangc` compiles with the exact Rust release in `rust-toolchain.toml`. It
  refuses any other version, so it needs `rustup` with that release.
- `ostadix capacity`, `ostadix kernel` and `ostadix build` work on the source
  tree and need a checkout.
- The packages do not install the short `o` command, because the `orbiton`
  package already owns `/usr/bin/o`. `ostadix` takes the same arguments.
