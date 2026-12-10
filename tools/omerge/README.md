# omerge

Ostadix's userspace package manager builds Gentoo source packages and stages
signed Debian binary packages. For source builds, `omerge` runs Gentoo's real,
unmodified Portage (`emerge`) inside a verified Gentoo root through an
unprivileged bubblewrap user namespace, or native PRoot on Termux: no root
access, no host package database changes, and no Gentoo code stored in this
repository. Source builds and guest commands refuse real UID 0.

```sh
tools/omerge/omerge.py setup                 # fetch + verify + unpack, then profile
tools/omerge/omerge.py --oneshot app-misc/hello
tools/omerge/omerge.py shell                 # shell inside the root
```

`OMERGE_HOME` selects where the root lives (default `~/.local/share/omerge`).

## Standalone installation and Android ARM64

From a fresh checkout, run `python3 tools/omerge/install.py` as your ordinary
user. It installs the complete source dependency closure, overlay and license
under `~/.local/share/ostadix/omerge/<source-hash>` and links
`~/.local/bin/omerge` to it. Add `~/.local/bin` to `PATH` if necessary.
It preserves an existing unmanaged command and previous installed versions.
The generated launcher uses the installing Python's absolute path, including
Termux's prefix. `omerge doctor` reports prerequisites without downloading or
executing a guest. Older installed `o` frontends may lack `o tool omerge`;
the standalone command does not replace or rebuild those frontends.

On ARM64 Termux, install Python, GnuPG, GNU tar, PRoot, APT, dpkg and curl
through the ordinary Termux package tools. `OMERGE_BACKEND=auto` selects
PRoot under the Termux Python interpreter and bubblewrap elsewhere; the
explicit values `proot` and `bubblewrap` are also accepted. PRoot executes
native ARM64 instructions while translating paths and selected syscalls.
It needs no user namespaces, root privileges, CPU emulator, or SELinux
change. Its apparent guest UID 0 is still the ordinary host app UID.

`setup` selects the pinned-signature `arm64-openrc` stage and verifies the
shell's AArch64 ELF identity. `profile` expands the root GCC's `-march=native`
into explicit flags and compiles a probe before recording them. Rust keeps
the explicit portable `target-cpu=generic`; tuned Rust and Ostadix overlay
build gates are not thereby qualified. ARM64 defaults to two make jobs;
`OMERGE_JOBS` selects one through the host CPU count. Use
`tools/omerge/run-gate.sh --through-o2 "$OMERGE_HOME"` to qualify the actual
Portage version, machine profile and source-built GNU hello on a device.

Downloads enforce a reserve of at least 1 GiB free. After verifying both
archives, setup scans their contents and writes `setup-preflight.json` with
hashes, member counts, estimated allocation and available storage. It stops
before extraction when that estimate plus the reserve will not fit, keeping
the verified archives for later use. `OMERGE_MIN_FREE_BYTES` may raise the
reserve. This estimate is not a quota: concurrent writes can consume its
headroom. Package compilation can require further space; a successful setup
preflight does not guarantee every subsequent package build will fit.

The [2026-12-09 Android validation](validation/android-arm64-20261209.json)
records the installed standalone command, signed ARM64 BusyBox import and
native execution as Termux UID 10402, native PRoot path translation, and APT
signature rejection controls on a Pixel 10 Pro. Signed backports libelf 0.196
also staged successfully. The verified Gentoo archives required an estimated
2,871,365,632 bytes to extract plus the 1 GiB reserve, exceeding the available
2,583,863,296 bytes at that preflight. No Gentoo root was extracted and its
Portage/source-build gates remain unqualified on this phone.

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

On a Debian-family host or Termux with Python 3, APT (including its matching
`apt-helper`), GnuPG, curl and `dpkg-deb`, run
these commands from the checkout. The importer requires exactly Debian 13's
archive, security and stable release keys. It checks their primary
fingerprints against the pins shared with the Debian carrier.

```sh
work=$(mktemp -d)
for key in archive-key-13 archive-key-13-security release-13; do
    curl -fsSLo "$work/$key.asc" "https://ftp-master.debian.org/keys/$key.asc" || exit 1
done
cat "$work"/*.asc | gpg --batch --dearmor > "$work/debian-trixie.gpg"

omerge import-deb --architecture arm64 \
    --package busybox-static --keyring "$work/debian-trixie.gpg" \
    --output "$work/import"
```

Current `o tool omerge import-deb` accepts the same arguments. Repeat `--package`
to resolve several packages together. Each invocation needs a new output
directory. APT resolves the requested packages and their dependencies against
a private, empty package database. The importer stages their payloads in
`import/root` with merged `/usr` and skips maintainer scripts. The receipt in
`import/receipt.json` records the staged file inventory and binds each
archive's name, version, architecture and SHA-256 to its package index and
signed `InRelease`.

On Termux, a private verifier adapter asks the original GnuPG to process all
signatures (`--proc-all-sigs`). This handles multi-signed Debian releases when
GnuPG 2.5's `gpgv` stops at an unavailable older signature before reaching the
pinned Debian 13 signer. APT still evaluates GnuPG's original signature status,
using only the private keyring; unknown-only and tampered metadata are rejected.

Backports are disabled by default. To stage a specific newer package from the
authenticated `trixie-backports` suite, repeat `--backports-package NAME` for
each allowed package, also listing each as `--package NAME`. Only those exact
names receive priority 1001; every other backports package is denied. The
receipt records the allowlist and fourth signed release, and origin validation
independently rejects backports-only provenance for any unlisted dependency.
For the Android kernel guard's static libelf prerequisite, use:

```sh
omerge import-deb --architecture arm64 \
  --package libelf-dev --package libelf1t64 \
  --backports-package libelf-dev --backports-package libelf1t64 \
  --keyring "$work/debian-trixie.gpg" --output "$work/libelf"
```

This avoids Debian trixie's broken `libelf` 0.192 static archive. The same
three Debian 13 signing-key pins apply; no host APT configuration changes.
This optional lane checks an estimated download/extraction budget plus a
1 GiB reserve before downloading packages.

On RV64 Linux, `"$work/import/root/usr/bin/busybox" uname -m` runs the
staged static executable. Debian's `busybox-static` version
`1:1.37.0-6+b9` returned `riscv64` on the Orange Pi RV2. The same static
ELF also ran as a user process under OKernel on a one-hart QEMU RV64 virt
machine. Its `uname -sr` printed `Linux 6.18.0+` through the Linux slot
and exited with status 0. The [Linux slot guide](../../ocore/slots/lkl/README.md)
gives the build and replay commands for this signed-package gate.

## Compile upstream C and test a private `.deb`

The native source gate uses Debian's GCC and the unchanged `example.c` and
`zpipe.c` supplied by signed `zlib1g-dev`. It compiles static native executables,
checks upstream results and independent compression round trips, and rejects
invalid C and damaged compressed data. It then builds a small local `.deb`,
installs it with a private Debian dpkg database, runs its installed executable,
and purges the fixture package. The static binaries need no runtime dependencies
registered in that otherwise empty package database.

Run from a checkout as an ordinary user with Python and native PRoot available.
Use the verified Debian 13 keyring described above and a dedicated new import:

```sh
omerge import-deb --architecture arm64 \
  --package gcc --package libc6-dev --package zlib1g-dev \
  --package dpkg --package busybox-static --package libc-bin \
  --keyring /verified/debian-trixie.gpg --output /private/native-import
python3 tools/omerge/run-deb-source-gate.py \
  --import-dir /private/native-import --output /private/native-results
```

Use writable paths belonging to your ordinary account. The results directory
must be new and separate from the import. The gate rechecks the import receipt's
file hashes and rejects a foreign compiler ISA before execution. It adds a few
runtime directories and BusyBox helper links to the dedicated guest root; use a
disposable copy if preserving the original staged tree exactly is required.
When PRoot advertises `--link2symlink`, the gate enables its hard-link emulation
for dpkg's private status backups, preserving Android's hard-link restriction.
It invokes Debian tools by absolute guest paths so BusyBox cannot substitute
its own applets.
It keeps per-command logs, native executables, the local package and
`result.json`. A failure retains the private fixture for diagnosis.

PRoot does not grant Android root privileges or emulate CPU instructions. This
test does not initialize a complete Debian OS or run distribution maintainer
scripts. The generated test package has no scripts, triggers or dependencies.
Ordinary project compilation can use the imported GCC and libraries; additional
projects may require their own signed build dependencies and build instructions.

The [2026-12-09 source-build validation](validation/android-source-build-20261209.json)
passed on the Pixel 10 Pro as ordinary Termux UID 10402 with SELinux enforcing.
Debian GCC 14.2 built both unchanged examples as static AArch64 PIE executables.
The gate checked 1,048,603 bytes across independent codecs, rejected invalid C
and corrupt/truncated streams, and built, installed, executed and purged its
private `.deb`. The same `zpipe` binary also passed direct native execution
outside PRoot. The record retains source/tool/artifact hashes and the earlier
failed test-runner attempts with their resolutions.

## Compile those sources through O-core for the phone

`build-ocore-source-gate.py` sends both unchanged C translation units through
Clang's frontend into LLVM IR, imports O-core native IR and runs its structural
verification, then uses O-core's AArch64 backend to select instructions and
emit assembly.
Clang's assembler encodes that assembly. A final static link uses the resulting
O-core application object with the signed import's prebuilt libc, zlib, startup
objects and compiler support. Those libraries are recorded external providers;
they are not claimed to have been compiled through O-core.

The build retains the original IR, verified native IR, O-core assembly and
objects, artifact-bound instruction maps, linker maps and provider hashes. A
separate Clang reference build uses identical source, flags and libraries.
The O-core executable never links the reference application object. This uses
the existing `ocorec` C-language route; it does not qualify the separate
`olangc --native-runtime` complete-runtime dependency closure.

Use the signed native import from the preceding recipe and explicitly selected
trusted compiler tools. The build gate currently requires an AArch64 Linux
build host and a new output directory. Its LLVM parser must match O-core's
exact version and explicit SHA-256 pin. The build does not run the outputs.

```sh
python3 tools/omerge/build-ocore-source-gate.py \
  --import-dir /private/native-import \
  --gcc-install-dir /private/native-import/root/usr/lib/gcc/aarch64-linux-gnu/14 \
  --clang /absolute/bin/clang --ocorec /absolute/bin/ocorec \
  --llvm-library /absolute/lib/libLLVM.so --llvm-sha256 EXACT_SHA256 \
  --linker /absolute/bin/ld --readelf /absolute/bin/readelf \
  --output /private/ocore-build

python3 tools/omerge/compare-ocore-source-gate.py \
  --ocore-example /private/ocore-build/example \
  --ocore-zpipe /private/ocore-build/zpipe \
  --reference-example /private/ocore-build/example.reference \
  --reference-zpipe /private/ocore-build/zpipe.reference \
  --output /private/ocore-results
```

Run the comparison as an ordinary AArch64 user with access to those exact
artifacts. It executes them directly, without PRoot or CPU emulation. It compares
upstream example output and gzip bytes, empty/small/mixed binary round trips,
independent codecs, and corrupt/truncated stream exit statuses, partial output
and diagnostics. Program bytes are rechecked after execution. A matching native
ELF header alone is not compiler-provenance or semantic-equivalence evidence.

The [2026-12-09 O-core validation](validation/android-ocore-source-20261209.json)
records both unchanged programs built as static AArch64 PIE executables and run
directly on the Pixel 10 Pro as ordinary Termux UID 10402. All 24 native
invocations (12 reference pairs) matched output, diagnostics and status,
including a 1,048,603-byte binary payload and damaged streams. Clang 19.1.7
supplied the frontend and assembler; O-core used the pinned LLVM 22.1.6 parser
and generated the application instructions. Independent review checked source,
IR, assembly, object, final-link and runtime evidence. Modified-object,
parser-digest, target and provider-boundary rejection controls passed. The
linked libraries remain signed prebuilt providers; this result does not
qualify kernel execution, arbitrary source programs or other ISAs.

## Build the original zlib library through O-core

`build-ocore-zlib-gate.py` replaces the preceding application's prebuilt `libz.a`
with every library unit selected by the original zlib configure and Makefile.
It accepts the exact Debian source archives recorded in
[`zlib-source-pin.json`](zlib-source-pin.json), applies their original Debian
patches with `dpkg-source`, and keeps the extracted implementation unchanged.
Archive SHA-256 checks enforce those selected bytes; they are not a fresh
repository signature check. The pinned source version must match the signed
application import's `zlib1g-dev` version.

Supply `--archives-dir`, `--application-build`, `--import-dir`,
`--gcc-install-dir`, a new `--output`, and explicit absolute paths for
`--clang`, `--ocorec`, `--llvm-library`, `--linker`, `--readelf`, `--ar`, `--nm`,
`--dpkg-source` and `--make`, plus `--llvm-sha256`. The application build is the
output of `build-ocore-source-gate.py` with the same compiler tools. Keep all
three input directories separate from the new output. Sources can be obtained
from the pin's Debian pool URL with their exact filenames. The gate fetches no
packages and installs nothing.

The gate derives the complete unit inventory from `make -n libz.a`, rejects
missing or additional archive members and unexplained commands, and attempts
every required unit even after a lowering failure. Each successful unit keeps
its original LLVM IR, verified O-core IR, assembly, object, instruction map and
Clang reference object. Complete owned and reference archives must have the
same exported ELF names, types, bindings, visibility and object sizes. Final
links require the chosen source-built archive, reject prebuilt zlib, retain
the remaining exact signed providers, and check constant pointer tables against
`PT_GNU_RELRO` without text relocations. Use the ordinary-user
`compare-ocore-source-gate.py` command above with the four new executables.

`build-relro-probe.py` checks the same compiler's ELF object emission on
x86-64, AArch64 and RV64GC, then builds a separate AArch64 runtime probe.
It reads the compiler's canonical target catalog and rejects a newly added
backend until that backend has its own qualification profile in this gate.
Supply the same explicit compiler, parser, linker, readelf and GCC paths,
`--llvm-sha256`, `--sysroot` pointing to the signed import's `root`, and a new
`--output`. The probe reads the relocated constant pointer through a volatile
load and inspects its actual `/proc/self/maps` permissions. After copying its
two binaries and `result.json` to an ordinary user's native AArch64 environment,
run:

```sh
python3 tools/omerge/compare-relro-probe.py \
  --owned /absolute/probe/relro.owned \
  --reference /absolute/probe/relro.reference \
  --build-evidence /absolute/probe/result.json \
  --output /absolute/new-relro-comparison
```

This runner requires exact build-bound binary hashes, the expected pointer
value, and readable, nonwritable, nonexecutable page permissions for both
programs. Object emission on the other two ISAs remains distinct from their
runtime qualification. Run `python3 tools/omerge/test_ocore_zlib_gate.py` for
independent positive and rejection controls on unit inventories and ELF RELRO
containment.

The report separates `library_complete` from `complete_runtime_closure`.
Original glibc, GCC support and startup bodies still require their own source
build and O-core qualification. Source library compilation, declared ELF RELRO,
actual runtime protection, and Android kernel integration are separate gates.

## AArch64 branch-protection diagnostic

`build-aarch64-branch-gate.py` sends the complete authored
`aarch64-branch-body.c` unit through the production `olangc` source recipe,
capture, O-core import, object reproduction and admission path. Its caller-pinned
archive records the unchanged diagnostic source and its build recipe. The gate
requires both protected functions, the exact GNU feature note, map-bound BTI
entries and encoded PAC/AUT instructions with matching CFA and return-address
state throughout the owned frame. Run the script with `--help` for the explicit
compiler, parser digest, frontend, sysroot and output arguments; `olangc` and
`ocorec` must be siblings from the same source build.

Both final executables use the same Clang-built observer and the same eight
prebuilt glibc/GCC/startup providers. The recorded compiler-driver invocation,
linker trace and map must match those exact pinned inputs under the same minimal
build environment. The original-reference object comes from
the captured C build. Run the comparison directly on AArch64 as an ordinary
user, with the build receipt and its hash-matched binaries:

```sh
python3 tools/omerge/compare-aarch64-branch-gate.py \
  --build-receipt "$BUILD/result.json" \
  --owned "$BUILD/branch.owned" --reference "$BUILD/branch.reference" \
  --output "$RUN"
```

The result records exact observable equality and separate hardware capability
and `PR_PAC_GET_ENABLED_KEYS` observations. It does not establish BTI page
enforcement, GCS or unwind-provider qualification, fault-injection behavior, or
complete runtime source closure. The shared observer is a diagnostic input,
not an O-core-compiled runtime provider.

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

PRoot likewise is **not a security sandbox**. Its binds, including the Ostadix
overlay, remain writable to the ordinary host user; it does not implement
bubblewrap's read-only mount or IPC namespace guarantees. Both backends run
in a new terminal session. Only build ebuilds and upstream sources you trust.
Omerge is a userspace package manager; installing it does not put Portage or
package build scripts into the Android kernel, and running a Linux ELF under
Android does not qualify an O-core Linux personality.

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

`tools/omerge/overlay` is bound as the `ostadix` repository (read-only with bubblewrap)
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
