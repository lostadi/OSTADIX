# omerge

Ostadix's package manager, in userspace. `omerge` runs Gentoo's real,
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

`omerge profile` (run by `setup`) writes `/etc/portage/omerge-machine.conf`:

- `-march=native` is expanded **with the root's own GCC** into the explicit
  `-march`, `-mtune`, every `-m<feature>`/`-mno-<feature>` and the cache-size
  `--param`s for this CPU. The word `native` never appears.
- `CPU_FLAGS_X86` comes from `app-portage/cpuid2cpuflags`, built first.
- `RUSTFLAGS="-C target-cpu=<march>"`, and `CARGO_TERM_VERBOSE=true` so the
  build log records every `rustc` command.
- `PKGDIR` is keyed by the profile hash, so binary packages built for one
  machine are never offered to another.

## Unprivileged operation

**Trust boundary:** every ebuild omerge builds is trusted code. The namespace
keeps builds away from the host's root account, but it is not a security
sandbox against a hostile ebuild. Portage's own sandboxes are off, the Gentoo
root is writable, and network access is on. The namespace runs in its own
terminal session (`--new-session`, so a build cannot inject keystrokes into
the user's terminal) and its own IPC namespace.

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

Planned: per-CPU tuning in `ocorec`; **O5** Debian `.deb` import using the
signed-index verification from `scripts/okernel_fetch_sources.py`, no
maintainer scripts; later, the source-capture hook and the bridge from
Portage's package database to `ocore.package/v1` objects.
