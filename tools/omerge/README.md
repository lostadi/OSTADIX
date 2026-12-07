# omerge

Ostadix's userspace package manager builds Gentoo source packages and stages
signed Debian binary packages. For source builds, `omerge` runs Gentoo's real,
unmodified Portage (`emerge`) inside a verified Gentoo root through an
unprivileged bubblewrap user namespace: no root access, nothing installed on
the host, and no Gentoo code stored in this repository.

```sh
tools/omerge/omerge.py setup                 # fetch + verify + unpack, then profile
tools/omerge/omerge.py --oneshot app-misc/hello
tools/omerge/omerge.py shell                 # shell inside the root
```

`OMERGE_HOME` selects where the root lives (default `~/.local/share/omerge`).

## Trust

- Signing keys come from Gentoo's published service keyring; omerge accepts
  only signatures by two pinned primary keys: release engineering
  `13EBBDBEDE7A12775DFDB1BABB572E0E2D182910` for the stage3 listing and
  tarball, and the ebuild repository key
  `DCD05B71EAB94199527F44ACDB6B8C1F96D8BF6D` for the Portage tree snapshot.
- After that, Portage's own Manifest checks cover every source download.
- `etc/portage/omerge-root.json` in the root records the stage3, both
  SHA-256 digests and the signers.

## Machine profile

`omerge setup` selects a signed OpenRC stage3 for the native machine. On
amd64, `omerge profile` writes the following settings to
`/etc/portage/omerge-machine.conf`.

- `-march=native` is expanded **with the root's own GCC** into the explicit
  `-march`, `-mtune`, every `-m<feature>`/`-mno-<feature>` and the cache-size
  `--param`s for this CPU. The word `native` never appears.
- `CPU_FLAGS_X86` comes from `app-portage/cpuid2cpuflags`, built first.
- `RUSTFLAGS="-C target-cpu=<march>"`, and `CARGO_TERM_VERBOSE=true` so the
  build log records every `rustc` command.
- `PKGDIR` is keyed by the profile hash, so binary packages built for one
  machine are never offered to another.

### Orange Pi RV2 source builds

On the RV2, use the same `setup` and `--oneshot` commands shown above.
`setup` checks the board's device-tree identifier, verifies Gentoo's
`rv64_lp64d-openrc` stage and repository snapshot, and checks the stage
shell's ELF machine and double-float ABI. It compiles a probe with the
root's GCC before installing the board's C and Rust settings. An existing
RV2 Portage root can also use the [profile fragment](orangepi-rv2.make.conf).

On 2026-12-06, stage `20261130T170103Z` ran Portage 3.0.83 on the Ky X1.
It built and installed `app-misc/hello-2.12.3` unprivileged. All 83 logged
C compilations used the board's explicit `-march` and `-mabi=lp64d`. The
installed RV64 executable printed `Hello, world!` inside the Gentoo root.
The machine profile hash was `c1b13dbcf217ef16`. The Rust and Ostadix
overlay package gates in this stage are still open.

To repeat the source build and check the compiler flags and installed binary,
run `tools/omerge/run-gate.sh --through-o2 "${OMERGE_HOME:-$HOME/.local/share/omerge}"`
on the board with Python 3, bubblewrap, GNU tar, GnuPG and curl available.

## Import a signed Debian package

On a Debian-family host with Python 3, APT, GnuPG, curl and `dpkg-deb`, run
these commands from the checkout. The importer requires exactly Debian 13's
archive, security and stable release keys. It checks their primary
fingerprints against the pins shared with the Debian carrier.

```sh
work=$(mktemp -d)
for key in archive-key-13 archive-key-13-security release-13; do
    curl -fsSLo "$work/$key.asc" "https://ftp-master.debian.org/keys/$key.asc" || exit 1
done
cat "$work"/*.asc | gpg --batch --dearmor > "$work/debian-trixie.gpg"

tools/omerge/omerge.py import-deb --architecture riscv64 \
    --package busybox-static --keyring "$work/debian-trixie.gpg" \
    --output "$work/import"
```

`o tool omerge import-deb` accepts the same arguments. Repeat `--package`
to resolve several packages together. Each invocation needs a new output
directory. APT resolves the requested packages and their dependencies against
a private, empty package database. The importer stages their payloads in
`import/root` with merged `/usr` and skips maintainer scripts. The receipt in
`import/receipt.json` records the staged file inventory and binds each
archive's name, version, architecture and SHA-256 to its package index and
signed `InRelease`.

On RV64 Linux, `"$work/import/root/usr/bin/busybox" uname -m` runs the
staged static executable. Debian's `busybox-static` version
`1:1.37.0-6+b9` returned `riscv64` on the Orange Pi RV2. The same static
ELF also ran as a user process under OKernel on a one-hart QEMU RV64 virt
machine. Its `uname -sr` printed `Linux 6.18.0+` through the Linux slot
and exited with status 0. The [Linux slot guide](../../ocore/slots/lkl/README.md)
gives the build and replay commands for this signed-package gate.

## Unprivileged operation

**Trust boundary:** every ebuild omerge builds is trusted code. The namespace
keeps builds away from the host's root account, but it is not a security
sandbox against a hostile ebuild. Portage's own sandboxes are off, the Gentoo
root is writable, and network access is on. The namespace runs in its own
terminal session (`--new-session`, so a build cannot inject keystrokes into
the user's terminal) and its own IPC namespace.

This includes the sources a package builds. `lkl-compartment` builds Linux
(kbuild and its host tools) before the compartment verifier runs, in the
same writable root that holds the verifier and the loader source, so a
hostile Linux tree could alter them. The Manifest pins the LKL tarball's
hashes; the compartment protects against the code at run time, not against
a hostile build.

The bubblewrap namespace maps a single uid, so Portage runs as the only user
it has (`PORTAGE_USERNAME=root`) with its own privilege-dropping sandboxes
off, the same arrangement Gentoo Prefix uses. Packages that insist on
changing ownership to other users will not install this way.

## Gates

`tools/omerge/run-gate.sh OMERGE_HOME` — passed on the development PC
(i7-6800K, broadwell) on 2026-12-04 with stage3 20261129T170102Z and
Portage 3.0.83:

- **O0** verified Gentoo root runs real `emerge` unprivileged;
- **O1** profile `-march=broadwell` with 113 explicit flags and 18
  CPU_FLAGS_X86, no `native`;
- **O2** GNU hello builds; 83 of 83 compile commands in the build log carry
  `-march=broadwell`; the binary runs;
- **O3** ripgrep builds with `dev-lang/rust-bin`; with Cargo's verbose log on,
  43 of 43 crate compiles carry `-C target-cpu=broadwell` (the 11 build
  scripts, which run on the build machine, correctly do not); `rg` runs.

- **O4** `dev-ostadix/ocorec` builds `ocorec` inside the root from the
  public Ostadix repository (master at `043c64e1`); `dev-ostadix/hello-ocore`
  compiles an `.oc` source through `ocore.eclass`, links it with a three-
  instruction start-up stub into a static Linux executable, and its
  `src_test` and the gate both see exit status 42.

- **OC1** (2026-12-04) `dev-ostadix/compartment-tools` installs the
  compiler-enforced compartment toolchain (`ocore/compartment`, with
  `sfi-cc`). `dev-ostadix/lkl-compartment` then builds the OKernel Linux slot
  into a verified compartment. The pinned LKL tarball's BLAKE2B/SHA512 are
  in its Manifest. Linux 6.18 is built with the root's GCC 16.2 through
  `sfi-cc`, with `KCFLAGS` carrying the machine profile's
  `-march=broadwell`. The image is linked with `compartment.eclass` and
  passes `sfi_verify.py` (592,652 instructions). `src_test` boots it
  confined and checks the S2-hosted markers, and the installed
  `/usr/bin/lkl-compartment` passes them again. Building with GCC 16 found
  one rewriter bug, quoted symbol names, which is now fixed in the
  toolchain.

  `compartment-tools` builds from the repository's master branch, the same
  reviewed tree the gates run from. To test unmerged toolchain changes, point
  `git-r3` at a local mirror inside the root with
  `EGIT_OVERRIDE_REPO_LOSTADI_OSTADIX=file:///var/lib/ostadix-src.git` and
  `EGIT_OVERRIDE_BRANCH_LOSTADI_OSTADIX=<branch>`.

## Ostadix overlay

`tools/omerge/overlay` is bind-mounted read-only as the `ostadix` repository
(`masters = gentoo`). It contains only Ostadix's own files: `ocore.eclass`,
`compartment.eclass` and `dev-ostadix/*` ebuilds. Gentoo eclasses (`cargo`, `git-r3`, `edo`,
`toolchain-funcs`, ...) are inherited from the fetched Gentoo tree, never
copied. `ocore.eclass` takes `ocorec --emit asm` and assembles it with GNU
`as`, because `ocorec`'s own object path needs clang, which would otherwise
have to be built from source; the two assemblers may pick different,
equivalent encodings. `ocorec` has no per-CPU tuning option yet, so the
machine profile reaches only the C and assembly parts of O-core packages.

Unprivileged unpacking needs `TAR_OPTIONS=--no-same-owner`, which omerge
sets, because GNU tar running as uid 0 otherwise tries to restore archive
owners that do not exist in a one-uid namespace.

**O5** signed Debian package staging has been exercised with `busybox-static`
on RV64 Linux. The source-capture hook, per-CPU tuning in `ocorec`, and the
bridge from Portage's package database to `ocore.package/v1` objects remain
planned.
