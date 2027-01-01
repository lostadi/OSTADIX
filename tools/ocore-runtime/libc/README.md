# Original musl source capture

These independently declared Linux-compatible static profiles capture the unchanged complete configured musl 1.2.5 implementation at commit `0784374d561435f7c787a555aeab8ede699ed298`. They retain libc, libm, pthread, TLS, allocation, stdio, startup objects, architecture assembly, compatibility archives and every configured upstream compiler-driver tool. They do not replace existing GNU or Generic/Newlib profiles. Source-build success does not establish O-core implementation lowering, full Rust compiler execution, or native OSTADIX platform support.

The three primary targets use Clang/LLVM 22.1.6 with `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, or `riscv64-unknown-linux-musl`. RV64GC uses `-march=rv64gc -mabi=lp64d`; original floating-point math, register context and helpers remain requirements. The recipes select the original `--enable-static --disable-shared` profile and build upstream `make all`. No libc, pthread, TLS or math source is rewritten or disabled. The separately declared static profile alone cannot qualify the dynamic loader, JIT publication or complete Rust native dependency profile.

The original configure script chooses optimization, math, assembler, allocator and helper-library settings. The controlled driver selects scoped lld explicitly. `-Qunused-arguments` is supplied before configure's compile-only probes so the linker-selection flag does not corrupt flag detection; upstream also selects that diagnostic flag later for Clang. No `LIBCC` empty override, fast-math flag, source-body filter, host-header typedef substitution, or LLVM triple/DataLayout rewrite is used. Original `LIBCC` decisions and actual archive symbol providers remain dependency evidence, not admission of supplied compiler-helper objects.

`build_inventory.py` queries the complete evaluated original GNU Make graph and records the expanded source, replacement, startup, output, header and archive lists. It binds every planned compiler output to an original source and exact argv, including cold members and architecture overrides. Before building, `make --dry-run all` establishes the entire command plan. After building, each production frontend occurrence must match that plan exactly, and the full ordered `libc.a` member names and bytes must match the evaluated `AOBJS` graph. Generated `bits/alltypes.h`, `bits/syscall.h` and the source version header retain their original producer graph. No supplied native object is treated as an O-core implementation.

The 2026-10-10 original source builds completed every configured upstream `make all` output and `make install-headers` on all three targets. The complete evaluated graph produced these results:

| Target | Original source units | Ordered `libc.a` members | Whole C LLVM inputs | Required original assembly |
| --- | ---: | ---: | ---: | ---: |
| x86-64 | 1,350 | 1,345 | 1,318 | 32 |
| AArch64 | 1,350 | 1,345 | 1,334 | 16 |
| RV64GC LP64D | 1,351 | 1,346 | 1,339 | 12 |

Each graph also retains five startup objects and installs 218 original/generated target headers. Every source object passed ELF64 target-machine checks; RV objects retained LP64D flags. Archive member order and bytes, original source hashes, complete C LLVM input hashes, exact production invocation plans and generated-header provenance were verified. The immutable local receipt is `~/.cache/ostadix-runtime-captures/original-musl-0784374d-20261010/whole-source-build-observation-v1.json`, SHA-256 `f6df8192764741427588393d7386c6160ec92ee87b37c62edf633c0d667d3210`.

All three capture reports remain incomplete: original assembly is a required unsupported import, and configure probes still require independently verified role exclusions. Original `LIBCC` selection was `-lgcc -lgcc_eh` on x86-64 and empty on the two cross targets where the matching helper libraries were unavailable; no override supplied those decisions. Full-archive symbol receipts retain required complex arithmetic helpers on x86-64, additional quad-precision arithmetic/conversion/comparison helpers on AArch64/RV64GC, and linker-owned `_DYNAMIC` and init/fini boundary symbols. Their source ownership and final-link applicability remain unresolved closure obligations. These source builds do not qualify libc/TLS/thread execution or any O-core provider, runtime/compiler or OSTADIX execution profile.

On X12, the historical receipt path above is absent. A fresh x86-64 reproduction
is retained at `/home/ustad/.cache/okernel-musl-source-current-soc9clfn/`.
All seven configured recipe steps succeeded, including upstream `make all`,
ordered archive validation and header installation. The source remained clean;
the evaluated graph has 1,350 units (1,318 C and 32 assembly) and 1,345 ordered
`libc.a` members. The generic capture command still exits 1 with
`capture_complete: false`: required assembly and 56 unclassified frontend/probe
events prevent admission. This does not qualify original libc execution or
full O-core lowering. The failed preceding attempt is retained at
`/home/ustad/.cache/okernel-musl-source-before-9gbsub8u/`; it stopped at a stale
inventory-worker digest. That reproduction accepted exactly two pinned worker
versions: `a18a349afb994a8a3035209bc43f480cfeb399be4198022b29ef4d776cfc7779`
and `0f3cee8f19faa091281bc11033d20b18a6aad10915b07713cedc8a93a89de059`.
All three recipes bound the corresponding helper digest. Both workers were checked
against all 1,345 original archive member names and hashes; this preserves
compatibility with the existing compiler's embedded worker. Earlier receipts
and their qualification limits remain historical evidence.

The new source worker preserves upstream GNU linker-map arguments and captures
an immutable copy of the selected map; LLD uses independent dependency traces.
Fifteen real-linker tests compare executable bytes, map output, streams and exit
status with the original invocation. Unsupported map destinations still stop
complete capture without changing upstream behavior. The installed compiler
binary was not rebuilt: its embedded worker remains the older pinned version.
Using the updated standalone source worker and rebuilding a compiler that
embeds it are separate operations. This change does not admit original assembly
or resolve the unclassified producer events.

The earlier combined source also accepted the independently reviewed C-family stdin
capture worker, SHA-256
`758bec4a31a3384113d31f4517d2a9ef16ddbf6a1824dc071aace756433c7c36`.
That helper admitted only those three exact executable revisions, and every
recipe binds the exact updated helper bytes. A self-consistent session record
for any other worker is rejected before execution. Fourteen original-frontend
stdin cases cover byte fidelity and unsupported/ambiguous capture boundaries;
they do not qualify complete libc import. The older source-build counts and
failures above remain historical receipts, not a rerun with the merged compiler.

An earlier inventory helper also admitted the exact reviewed capture worker
`303aac632cac6caff5179372811d98081e57eb98bfae34b43db9e1ecf90033b0`,
which preserves original compiler results while rejecting malformed or unbound
capture claims. That revision pinned four digests. A session cannot
select an arbitrary self-consistent worker. Every invocation in the three
static recipes binds the updated helper bytes. Loader and recipe regressions
cover current-worker loading, mutated/unknown worker refusal and stale helper
rejection before source configuration. This compatibility repair does not
rerun the full source builds, resolve assembly/probe/provider obligations or
qualify libc execution, complete O-core lowering or the native OS.

Prerequisites are GNU Make, a clean complete original source checkout at the pinned commit, the matching scoped LLVM 22.1.6 SDK and any installation-specific compatibility libraries. Headers come from the original source and its per-architecture Make generation; they require no manually supplied pthread definitions or POSIX ABI macros. A recipe and helper snapshot should be placed in a new empty directory before starting:

```bash
export MUSL_SOURCE=/path/to/pinned/musl
export MUSL_SDK=/path/to/LLVM-22.1.6-Linux-X64
export PATH="$MUSL_SDK/bin:$PATH"
export MUSL_RUN=/path/to/new/riscv64-musl-static-capture
mkdir -p "$MUSL_RUN/recipe"
cp tools/ocore-runtime/libc/build_inventory.py "$MUSL_RUN/recipe/"
cp tools/ocore-runtime/libc/riscv64.static.recipe.json "$MUSL_RUN/recipe/"
chmod a-w "$MUSL_RUN/recipe/"*
python3 scripts/ocore_runtime_capture.py capture \
  "$MUSL_RUN/recipe/riscv64.static.recipe.json" \
  --source "$MUSL_SOURCE" --build "$MUSL_RUN/build" \
  --output "$MUSL_RUN/capture" --cc "$MUSL_SDK/bin/clang" \
  --cxx "$MUSL_SDK/bin/clang++" --llvm-nm "$MUSL_SDK/bin/llvm-nm" \
  --unit-inventory "$MUSL_RUN/build/unit-inventory.json" --jobs 2
```

Use the correspondingly named x86-64/AArch64 recipes with fresh frontends. SDK compatibility libraries may require the installation's recorded `LD_LIBRARY_PATH`. Each helper invocation checks the digest bound by its recipe, and the generic capture worker retains its own immutable snapshot and event binding. The build uses Make `-k` so independent required sources are attempted after another source fails. The original upstream status, raw failures, journals and reports remain evidence; an independent later diagnostic never rewrites them.

Source assembly, other inline assembly and full floating-point and long-double
operations still need O-core support. The [complete replays](reimport/README.md)
measure the default import, raw Linux syscalls
(`--linux-syscall-profile linux-user-raw-v1`), static TLS
(`--tls-profile linux-elf-static-nonpreemptive-v1`) and coherent RAM atomics
(`--atomic-profile coherent-ram-v1`) separately. Each run keeps
its own refusals and unresolved provider requirements. The
[x86-64 inline atomic checks](reimport/README.md#check-x86-64-inline-atomics-against-musl)
compare three original lock functions on a single thread.

Linux-compatible syscall semantics—including futex, clone, memory mapping/protection, signals, clocks, thread pointer/TLS, cancellation, files, processes and networking—need compiled dependencies or explicit verified OSTADIX interfaces. Authentic headers alone do not implement those services. Configure probes remain unclassified provenance unless their roles and absence from every runtime output are independently verified. All engine, provider, dependency-closure and native OSTADIX qualification flags remain false.

## Inspect original assembly outputs

Run a trusted source recipe with a freshly built `olangc` and the pinned
Clang SDK. The example uses the x86-64 profile. Set `MUSL_SOURCE` and
`MUSL_SDK` as above. Choose a new directory under an existing parent.

```bash
export PATH="$MUSL_SDK/bin:$PATH"
o tool olangc tools/ocore-runtime/libc/x86_64.static.recipe.json \
  --native-runtime --native-runtime-output frontend-diagnostic \
  --native-isa x86_64-unknown-linux-musl \
  --native-runtime-source "$MUSL_SOURCE" --native-runtime-jobs 2 \
  --native-runtime-cc "$MUSL_SDK/bin/clang" \
  --native-runtime-cxx "$MUSL_SDK/bin/clang++" \
  --native-runtime-llvm-nm "$MUSL_SDK/bin/llvm-nm" -o "$RUN/x86_64"
```

Expect exit 1 while assembly import remains open. Check `source-recipe.json`,
`capture.log` and `capture/report.json` inside the output directory to
distinguish the expected refusal from a failed build. Each assembly
invocation in `capture/events/` has an `assembly_capture_only` record.
Inspect `original_object_outputs` for the copied file and hash.
`retention_passed` also requires the configured assembly stage for a
preprocessed source. A fresh object alone cannot satisfy that requirement.

The [independent wrapper review](../validation/musl-assembly-retention-review-20270101.json)
repeated all 151 original assembly commands on five target profiles.
Every object matched its original bytes. The 139 plain assembly inputs
passed retention. The other 12 commands produced an object without
saving their preprocessed assembly and reported
`CONFIGURED_ASSEMBLY_OUTPUT_MISSING`. A second run with
`-save-temps=obj` saved all 12 stages. Independent preprocessing
and reassembly reproduced their bytes and original objects.
The additional run leaves the original records unchanged.

The capture worker now recognizes 30 additional exact option spellings
when identifying object outputs. The identity importer keeps its
existing option rules. If the saved stage and explicit output name the
same file, `STAGE_ALIASES_OBJECT` prevents the worker from counting
the object as assembly. These checks establish byte retention only.
Assembly lowering and target execution remain unqualified.

### Compare preprocessed assembly separately

The [paired assembly report](../validation/musl-paired-assembly-20270101.json)
records fresh production builds for all five target profiles. All 6,887
source and object identities and all 6,736 C IR files matched the earlier
capture. The 12 preprocessed assembly inputs still lack a saved stage in
the ordinary build. The original build records remain incomplete.

A separate diagnostic compared a Clang `-save-temps=obj` output and a fresh
preprocessing pass for each original command with `--no-default-config`.
The comparison preserves target options and the order of defines, includes
and assembler arguments. Two AArch64, six ARMv7, one i686 and three RV64
inputs matched. Reassembling both files reproduced the original objects
in all 24 comparisons. The worker rejects changed target flags, ambiguous
output paths and untracked assembler inputs. An ARM immediate operand
does not end the line, so later statements are checked too.

At this checkpoint the worker reconstructed four scoped version 2 reports.
The ordinary version 1 frontend declined all four. These observations
establish neither which bytes the original assembler read nor who produced
them. Assembly lowering and runtime acceptance remain open.

## Reconstruct an archive report

The capture worker checks the tool recorded for each archive member.
Within one reconstruction it can reuse a file digest for the same unchanged
tool path. It checks the tool again at the end. A different owner, path,
file identity or digest still has to pass the original provenance checks.
A later reconstruction starts with an empty cache.

The [five-target comparison](../validation/musl-archive-reconstruction-20270101.json)
records two fresh builds using the command above for each target.
They used two Make jobs. The older i686 and ARMv7 baselines used three.
All 6,887 production Clang commands, source hashes, object hashes and
6,736 C IR hashes matched the earlier inputs. An independent comparison
checked 6,862 archive members and 25 startup objects. Generated x86-64
wrapper scripts embed their respective build directories.

With the prior worker digest explicitly pinned, all five old reports
reconstructed byte for byte. In the instrumented x86-64 run, the worker
avoided hashing 282,278,957,952 bytes of repeated archive-tool data.
That count measures input to the digest calculation. It gives no estimate
of disk traffic or elapsed time. For a single member the final check can
add a read.

All ten fresh frontend diagnostics exited 1. Both sets retained the
151 assembly object candidates, and the same 139 plain assembly records
passed retention. Each [separate replay](reimport/README.md#check-original-assembly-and-save-a-separate-replay)
recreated the twelve missing preprocessing stages. The original stages
remain unavailable. Assembly import and whole-runtime acceptance remain open.

## Check the original x86-64 memcpy assembly

The whole-unit reader can replay the alignment loop, the split `rep`
and `movsq` records, and the final byte loop from musl's `memcpy.s`.
It keeps the hidden global `__memcpy_fwd` at the same entry as `memcpy`.
Both `dec` forms preserve carry. The 32-bit write clears the high half of
the counter. Three string moves remain unresolved. Each needs a clear
direction flag on entry, ordered memory access, fault delivery and restart.
The native planner still refuses this body.

With the [x86-64 capture](#inspect-original-assembly-outputs) in place,
use `o guide musl-memcpy` or call `o_guide` with
`{"topic":"musl-memcpy"}`. The first command below reads the capture
and prints paths and an event digest. Set `EVENT_SHA256` to the digest
you recorded for that run before choosing either check. A local digest
can detect later changes. It cannot authenticate the original capture.

```bash
o musl-memcpy --lane "$RUN/x86_64"
o musl-memcpy --lane "$RUN/x86_64" --event-sha256 "${EVENT_SHA256:?}" --model
o musl-memcpy --lane "$RUN/x86_64" --event-sha256 "${EVENT_SHA256:?}" --reference
```

Agents can perform the same lookup through `o_cli`. Replace `LANE` with
the x86-64 directory and `DIGEST` with the recorded value. Retain the
returned job IDs and read each job's final exit code and output.

```json
{"command":"musl-memcpy","args":["--lane","LANE"]}
```
```json
{"command":"musl-memcpy","args":["--lane","LANE","--event-sha256","DIGEST","--model"],"background":true}
```
```json
{"command":"musl-memcpy","args":["--lane","LANE","--event-sha256","DIGEST","--reference"],"background":true}
```

### Run the checks directly

Use the fresh x86-64 capture above and a pinned event from that run.
Select the one event for this object and check its digest against the
one you recorded when collecting the capture. The Rust test also checks
the original source and object against fixed hashes. It requires Cargo
and the repository's Rust toolchain. The separate native check needs
64-bit x86 Linux, Bash, GNU coreutils and Clang and LLD 22.1.6 on `PATH`.

```bash
export OCORE_MUSL_MEMCPY_SOURCE="$MUSL_SOURCE/src/string/x86_64/memcpy.s"
export OCORE_MUSL_MEMCPY_OBJECT="$RUN/x86_64/build/obj/src/string/x86_64/memcpy.lo"
export OCORE_MUSL_MEMCPY_EVENT="$RUN/x86_64/capture/events/${EVENT_ID:?}.json"
export OCORE_MUSL_MEMCPY_EVENT_SHA256="${EVENT_SHA256:?}"
cargo test --locked -p ostadix-api --lib string_moves:: -- --include-ignored --nocapture
bash tools/ocore-runtime/libc/check_memcpy_reference.sh
```

The [recorded run](../validation/musl-x86-memcpy-20270101.json) checks
29 source records, 24 selected body items, six blocks and two symbols.
The test model compares 2,600 copies, including forward copies with
overlapping regions. The native reference runs only the original musl
object on disjoint buffers. It checks both entry points, 136 lengths
from 0 through 4,096 bytes and all 256 pairs of offsets from 16 through
31. Exit 0 covers 69,632 cases. Four injected errors change the return
pointer, copied bytes, destination guard or source. Expect exits 11,
12, 13 and 14 respectively. The model and native reference have separate
workloads. Execution of a lowered implementation remains untested.

## Original i686 and ARMv7 diagnostics

The additional 32-bit builds use Clang 22.1.6 directly on the same upstream
commit. The i686 profile selects `i686-unknown-linux-musl -march=i686` and
musl's `i386` sources. ARMv7 selects `armv7-unknown-linux-musleabihf` with
`-march=armv7-a -marm -mfpu=vfpv3-d16 -mfloat-abi=hard` and the `arm` sources
with subarchitecture `hf`. Neither target has a registered O-core backend.

Use Python 3.11 or later, Git and a clean checkout of the pinned musl
revision. The audit reads LLVM through its C API. Start in a fresh directory
on x86-64 Linux. Set `MUSL_SOURCE`, `MUSL_SDK` and
`PATH` as above. Set `OCOREC` to the built compiler and `LLVM_LIBRARY` and
`LLVM_SHA256` to the importer’s pinned LLVM 22.1.6 library and trusted digest.
The capture worker exits 1 when required units are incomplete. The audit
also exits 1 for blocked imports. The commands below retain both statuses
and the full diagnostics for each target.

```bash
export RUN=/path/to/new/musl-ilp32
libc=tools/ocore-runtime/libc
mkdir "$RUN"
for isa in i686 armv7; do
  lane="$RUN/$isa"
  mkdir -p "$lane/recipe"
  cp "$libc/build_inventory.py" "$libc/$isa.static.recipe.json" "$lane/recipe/"
  chmod a-w "$lane/recipe/"*
  capture_status=0
  LC_ALL=C python3 -IB scripts/ocore_runtime_capture.py capture \
    "$lane/recipe/$isa.static.recipe.json" --source "$MUSL_SOURCE" \
    --build "$lane/build" --output "$lane/capture" --cc "$MUSL_SDK/bin/clang" \
    --cxx "$MUSL_SDK/bin/clang++" --llvm-nm "$MUSL_SDK/bin/llvm-nm" \
    --unit-inventory "$lane/build/unit-inventory.json" --jobs 3 \
    > "$lane/capture.log" 2>&1 || capture_status=$?
  echo "$capture_status" > "$lane/capture.exit"
  audit_status=0
  LC_ALL=C python3 -IB "$libc/audit_ilp32.py" --isa "$isa" \
    --build "$lane/build" --capture "$lane/capture" --source "$MUSL_SOURCE" \
    --ocorec "$OCOREC" --llvm-library "$LLVM_LIBRARY" --llvm-sha256 "$LLVM_SHA256" \
    --llvm-readelf "$MUSL_SDK/bin/llvm-readelf" --jobs 2 --output "$lane/audit" \
    > "$lane/audit.log" 2>&1 || audit_status=$?
  echo "$audit_status" > "$lane/audit.exit"
  cat "$lane/audit.log"
done
```

Inspect `capture.log` and `audit/audit.json` before interpreting a status.
Use these scripts on fresh local builds. The audit reads the session and
individual event files to avoid loading the multi-gigabyte i686 report into
memory. It checks the entire original plan, object identities, ELF32
headers, ARM C object attributes, and the actual LLVM triples and layouts.
It records separate target-selection and direct LLVM importer attempts for
every production C unit. The direct diagnostic preserves the original module
flags and runs without a target override. Required source assembly and
unclassified configure probes remain visible.

All 1,402 ARM C objects advertise ARMv7-A, VFPv3-D16 and AAPCS VFP.
The 19 assembly objects omit the VFP argument attribute. The original
`atomics.s` object advertises ARMv4T, `fenv-hf.S` advertises VFPv2 and the
two setjmp/longjmp objects report floating point as “Not Permitted”.
These are recorded ELF attributes. They do not qualify assembly semantics.

| 2027-01-01 source build | All units | Ordered archive members | C units | Assembly | Additional configure IR units | First direct import rejection |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| i686 | 1,415 | 1,410 | 1,343 | 72 | 54 | `NumRegisterParameters` |
| ARMv7 | 1,421 | 1,416 | 1,402 | 19 | 55 | `min_enum_size` |

All seven upstream recipe steps succeeded for both profiles. Each retained
five startup objects and installed 218 headers. Capture remained incomplete
for both targets. On i686 the required `src/math/*` group also remained
incomplete. Every production C unit stopped at the indicated module flag
during direct import. Removing these flags would discard ABI information.

### Check typed LLVM layouts and module flags

The audit above checks the parsed LLVM types and flags of every production
C module. To repeat it on the same trusted local captures, keep the source,
toolchain, build and capture directories intact. Use a fresh output path.
This command uses the same three jobs per profile as the
[2027-01-01 typed audit](../validation/musl-ilp32-typed-20270101.json).

```bash
libc=tools/ocore-runtime/libc
python3 -IB "$libc/test_ilp32_layout.py"
for isa in i686 armv7; do
  lane="$RUN/$isa"
  status=0
  LC_ALL=C python3 -BI "$libc/audit_ilp32.py" --isa "$isa" \
    --source "$MUSL_SOURCE" --capture "$lane/capture" --build "$lane/build" \
    --llvm-library "$LLVM_LIBRARY" --llvm-sha256 "$LLVM_SHA256" \
    --ocorec "$OCOREC" --llvm-readelf "$MUSL_SDK/bin/llvm-readelf" \
    --jobs 3 --output "$lane/typed" > "$lane/typed.log" 2>&1 || status=$?
  echo "$status" > "$lane/typed.exit"
  cat "$lane/typed.log"
  echo "$isa audit exit $status"
done
```

Read `typed/audit.json` alongside the log. Exit 1 retains the blocked
O-core import. Exit 2 signals a failed diagnostic or a changed result.
`summary.typed_frontend.complete` covers only the LLVM round trip.
For each C unit LLVM verifies the input, writes bitcode, parses it in a
fresh context and verifies it again. A separate bitcode reader checks
the serialized triple and data layout. Each unit records the input IR
hash, bitcode hash and ordered module flags, or a typed diagnostic.
The linked record includes the original capture identities and ordered
hashes for each target. Local receipt hashes include run-specific paths.

Both profiles use little-endian 32-bit pointers and 32-bit indices in
address space zero. The checked ABI alignment of `i64` and `double` is
4 bytes on i686 and 8 bytes on ARMv7. On i686, `x86_fp80` stores 10 bytes
and occupies 12 bytes with 4-byte alignment.

| Profile | Verified C round trips | ABI flag | Behavior | Value |
| --- | ---: | --- | --- | ---: |
| i686 | 1,343 | `NumRegisterParameters` | Error (1) | 0 |
| ARMv7 | 1,402 | `min_enum_size` | Error (1) | 4 |

All modules also had `wchar_size` (Error, 4) and `PIC Level` (Min, 2).
Only `crt/crt1.c` added `PIE Level` (Max, 2) on each target. Behavior and
value operands must both have type `i32`. LLVM can upgrade older PIC flag
behaviors during parsing. The audit compares the parsed form and retains
the original input digest.

These fields cannot establish the complete ABI. On the original
`src/string/strlen.c`, i686 `-msse2` and `-fshort-enums` and ARMv7
`-mfpu=neon` left the checked fields unchanged. Function attributes,
calling conventions, target instructions and execution need separate
checks. All 2,745 target selections and 2,745 direct imports remained
blocked. Both original assembly inventories remain unsupported.

### Compare original musl under QEMU

Set `QEMU_BIN` to the directory containing the exact `qemu-i386` and
`qemu-arm` binaries from Ubuntu qemu-user `1:10.2.1+ds-1ubuntu3.2` for x86-64.
No binfmt registration is needed. The script pins tool, archive, startup and
generated header hashes. It links only the diagnostic callers against
the original static musl outputs and refuses a wrong target or runner.

```bash
python3 -IB "$libc/compare_ilp32.py" --source "$MUSL_SOURCE" \
  --i686 "$RUN/i686" --armv7 "$RUN/armv7" --llvm-bin "$MUSL_SDK/bin" \
  --qemu-bin "$QEMU_BIN" --out "$RUN/reference"
```

The original callers at `-O0` and `-O2` matched the independent byte oracle
under QEMU Linux user emulation on both targets. The 37 records and truncated
input exercise variadic aggregates, floating-point arguments and returns,
signed zero, NaN payloads, nested nonlocal jumps and I/O. The report retains
tool and image identities, linker traces, outputs, exit codes and omitted
provider controls. See the [measured results](../validation/musl-ilp32-frontend-20270101.json).
O-core lowering, whole-provider linkage and cross-ISA execution remain open.

## Recheck original configure probes

Across the [five original builds](../validation/musl-configure-probes-20270101.json),
the replay separated 272 configure probes from 6,736 production C units.
The 151 required assembly units and two overlapping math groups still block
complete capture. The original reports retain the initial classification.

To inspect a trusted local capture from one of the five static recipes,
keep the original source, toolchain, recipe snapshot, build and capture
directories in place. Use a new output directory outside those inputs.
For the RV64 example above, use `isa=riscv64` and `lane="$MUSL_RUN"`.
This example reads the ARMv7 build.

```bash
isa=armv7
lane="$RUN/$isa"
python3 -IB tools/ocore-runtime/libc/check_configure_probes.py \
  --isa "$isa" --source "$MUSL_SOURCE" --build "$lane/build" \
  --capture "$lane/capture" --output "$lane/probe-check"
```

This diagnostic covers the original captures that still report unclassified
configure units and unsupported assembly. It reconstructs the original report
with the pinned worker and checks the serialized bytes. The recheck can take
several minutes on a full archive. The original configure script rewrites
one temporary C file many times. The checker matches each invocation to its
own source hash, command, build interval, IR replay and exact unit ID.
It accepts only successful configure tests that discard output to
`/dev/null` and contribute to no declared runtime output. Failed configure
attempts remain recorded in the original journal.

Exit 0 and `ROLES_CHECKED` mean the separate `proposed-inventory.json` assigns
roles to every captured LLVM unit while keeping every production C unit in
the lowering set. Read `diagnostic.json` for the original failures and the
proposed partition. The original inventory and report stay unchanged.
The diagnostic cannot admit source assembly, lower the provider or qualify
a runtime. A missing, changed or ambiguous input fails the check.

## Recheck original function signatures

The [function ABI measurement](../validation/musl-function-abi-20270101.json)
records 92,981 definitions, declarations and call sites across all 6,736 C
modules in the five static builds. This includes intrinsics, indirect calls
and inline assembly. The 151 source assembly failures remain in the output.

Use the trusted original capture and prerequisites from the preceding section
and the pinned LLVM 22.1.6 shared library from the typed audit. Each run
reconstructs the original report and checks the configure partition again.
Run once per target with the corresponding `isa` and `lane`. The first
command writes a fresh record. The second reconstructs it independently
from the original inputs and compares both results.

```bash
libc=tools/ocore-runtime/libc
inputs=(--isa "$isa" --source "$MUSL_SOURCE" --build "$lane/build"
        --capture "$lane/capture" --llvm-library "$LLVM_LIBRARY" --llvm-sha256 "$LLVM_SHA256")
python3 -IB "$libc/check_function_abi.py" "${inputs[@]}" --output "$lane/abi"
python3 -IB "$libc/check_function_abi.py" "${inputs[@]}" \
  --compare "$lane/abi" --output "$lane/abi-replay"
```

Read `report.json` for counts and original failures, `roles.json` for the
exact partition and `sites.jsonl` for one row per required production unit.
Each C row binds the event, source and IR hashes to its LLVM verification
and bitcode round trip. Function indices and instruction positions are
zero-based. The first `fixed_count` arguments are the declared prefix.
At a variadic call the remaining entries are its actual unnamed arguments.
An absent explicit alignment is recorded as `null`. Typed `byval` and `sret`
payloads retain their separate natural alignment and allocation size.
Memory effects and optimization promises remain in the original IR.

The 42 ordinary direct calls with `different_from_target` retain both signatures.
Five per target in `lookup_name.c` differ only in pointer alignment promises.
Fourteen calls have a different variadic marker, and three complex arithmetic
helper calls carry typed return storage absent from their declarations.
Another 704 intrinsic calls differ from their declarations and remain separate.
These differences occur in the original inputs. Resolving the calls requires
a separate ABI check. A C convention number alone cannot decide how to pass
an aggregate. For example, i686 `conj` takes a return buffer and a by-value
argument while ARMv7 passes and returns a pair of doubles.

Exit 0 and `ABI_RECORDED` cover only this inventory and any requested
comparison. The comparison checks the original partition, report and every
site, allowing only the fresh proposed inventory's output path to differ.
No backend, import, provider closure or execution profile is admitted.

To try every production input with a pinned compiler, follow the
[full musl reimport instructions](reimport/README.md). They cover the
five target profiles, verification of the original input partition, a
25-entry pilot and an independent audit of the complete result. Preserve
all refusals and diagnostics when comparing compiler revisions.

## Run an original musl callback implementation on x86-64 Linux

The [native comparison](../validation/musl-fopencookie-20270101.json)
exercises the original `src/stdio/fopencookie.c`. Its third argument is
a struct containing four function pointers. O-core compiles the whole
translation unit, including the internal callbacks, from the original LLVM
input. The remaining code in each executable comes from the test caller,
the original startup objects and the original musl archive.

Start with the source and build directories from the pinned
`x86_64.static.recipe.json` run. Keep the installed headers, generated
headers and `lib/libc.a`. Use Python 3.10 or newer, the Linux x64 LLVM
22.1.6 SDK, x86-64 Linux GCC, GNU ld.bfd, the shared LLVM library from
Rust 1.97.1 stable and a current `ocorec`. Run on native x86-64 Linux.

```bash
cargo +1.97.1 build --locked --bin ocorec
python3 -IB tools/ocore-runtime/libc/compare_cookie.py \
  --source "$MUSL_SOURCE" --build "$lane/build" --llvm-bin "$LLVM_BIN" \
  --ocorec target/debug/ocorec --output "$lane/cookie-comparison"
```

Choose a new output directory. Supply `--llvm-library FILE` when the
pinned library is outside the default rustup installation. To compare an
original capture as well, add `--llvm-ir FILE --llvm-ir-sha256 DIGEST`.
This mode checks the complete IR bytes, including original filenames.
After moving the source tree, leave both options out to regenerate the
IR. Both modes reproduce the original archive member before testing it.

`summary.json` records the callback trace, image identities and refusal
checks. `report.json` retains local commands and paths. The comparison
uses Clang and GCC callers with LLD and GNU ld.bfd. It checks three
implementations per pairing, using the archive, its extracted member and
the O-core object. All 12 traces matched. Changing each callback produced
48 expected failures. Four links with no provider and four LLVM inputs
with unsupported arguments in unused functions were also rejected.

The [first inventory of 23 x86-64 musl units using byval](../validation/sysv-byval-inventory-20270101.json)
recorded one native object, `fopencookie.c`. The extended-precision checks
below add two more. Eighteen units still have unsupported aggregate results.
The strict floating-point operations in `cabsl.c` and `cargl.c` also remain
unsupported.

## Compare the real and imaginary parts of a long double complex value

Use the same native x86-64 Linux build and tools as the callback check.
Choose a fresh output directory. The script recompiles the pinned musl
sources, checks the original archive members, and imports each complete
translation unit from LLVM text and bitcode.

```bash
python3 -IB tools/ocore-runtime/libc/compare_x87.py \
  --source "$MUSL_SOURCE" --build "$lane/build" --llvm-bin "$LLVM_BIN" \
  --ocorec target/debug/ocorec --output "$lane/x87-comparison"
```

The [native comparison](../validation/musl-x87-projections-20270101.json)
covers `creall.c` and `cimagl.c`. Each function returns one component from
the caller's 32-byte argument copy. Only these two original implementations
are replaced with O-core objects in the test images. The caller, startup
objects and remaining library code come from the test harness and the
original build.

For each of the Clang/LLD and GCC/GNU ld.bfd builds, compare three static
executables using the original archive and the objects from the two LLVM
formats. Each executable makes 169,344 ordinary calls across all pairs of 28 values,
both getters, four rounding modes, three precision settings and nine
initial flag and mask settings. The caller checks the 80-bit return value
in ST(0) and after storing it, the original argument copy, the x87 control,
status and tag fields, and MXCSR. Replacing the real getter with the
imaginary one in a second pass must fail on every unequal pair. That gives
81,648 expected mismatches per image. The driver also checks four
links with a missing implementation.

Read `summary.json` for the result and `report.json` for local commands and
artifact paths. The module name records the input path, so a new output
directory changes the module and verification receipt digests. Compare the
native objects and observed values separately. The experiment starts with an empty x87 stack and uses
canonical encodings with no pending unmasked exception. It excludes trap
timing, instruction and data pointers, and the last x87 opcode. These two
getters do not qualify general arithmetic, a complete libc or cross-ISA
execution.

## Inventory tests

Run the inventory regression gate with:

```bash
python3 -m unittest discover -s tools/ocore-runtime/libc -p 'test_*.py' -v
```

## Exercise O-core callers across original musl jumps

Use the [Linux tooling instructions](../lua/README.md#check-the-original-source-on-three-targets)
to prepare a trusted `TOOLS` JSON with the Noble SDK, adjacent `ocorec` and
`olangc`, Clang and LLD 22.1.6, and QEMU user mode. On a Linux x86-64 host
choose a new directory `RUN` outside the source tree.

```sh
mkdir "$RUN"
git clone https://git.musl-libc.org/git/musl "$RUN/musl"
git -C "$RUN/musl" checkout --detach 0784374d561435f7c787a555aeab8ede699ed298
python3 -IB tools/ocore-runtime/libc/compare_jumps.py --tools "$TOOLS" \
  --source-checkout "$RUN/musl" --output "$RUN/jumps"
```

Read `$RUN/jumps/comparison.json` for the complete command list, inputs,
binaries, maps and individual statuses. Each target uses its own ABI. Clang
and O-core compile the same frontend IR for a freestanding C caller. Both
link the same original musl assembly, assembled by Clang. RV64 uses
`-march=rv64gc -mabi=lp64d` and QEMU `-cpu rv64`. AArch64 also runs under
QEMU user mode. Only x86-64 runs natively.

The caller uses oversized aligned storage, nested live frames, repeated
jumps and volatile values. A separate assembly check compares the saved
stack pointer and preserved register bits before entering C. Both callers
must return 0 on the original path. Three separate controls must return
78 for the wrong register restore, 79 for a missing stack restore and 24
for the altered jump argument. All outputs must be empty.

`CALLER_MATCH` covers these cases only. This does not qualify full musl
headers or assembly lowering, signal masks, thread cancellation, unwind,
Rust or OValue crossings. Lua's hosted glibc providers remain a separate
profile. See the [compiler and execution results](../validation/nonlocal-callers-20261231.json).

## Check each configured setjmp and longjmp instruction

Use the trusted comparison produced above. Keep its directory and pinned inputs
in place. Run from the repository root and choose fresh output directories.

```sh
cargo build --locked -p ostadix-api --example ocore_jump_transfers
EXAMPLE="${CARGO_TARGET_DIR:-target}/debug/examples/ocore_jump_transfers"
REPORT="$RUN/jumps/comparison.json"
"$EXAMPLE" --comparison "$REPORT" > "$RUN/transfers.json"
python3 -IB -O tools/ocore-runtime/libc/check_transfers.py \
  --comparison "$REPORT" --transfers "$RUN/transfers.json" --output "$RUN/abi"
python3 -IB -O tools/ocore-runtime/libc/test_jump_transfers.py \
  --comparison "$REPORT" --example "$EXAMPLE" --output "$RUN/input"
```

The example retains each configured source record and lowers instructions to
ordered operations. It uses MachineIR lifters plus two diagnostic events for
stack replacement and control transfer. The independent checker compares
register, memory, stack and PC effects against each ABI and rejects mutations.
Read `abi/validation.json` and `input/controls.json` for individual failures.

The [six-stream run](../validation/musl-transfers-20261231.json) covered
109 instructions and 378 effects. The ABI checker rejected 112 mutations,
and the example accepted the baseline and rejected 16 changed inputs.
These are bounded dataflow checks. RV64 source and configured bytes were
pinned separately in this run. The diagnostic emits no executable and grants
no provider admission. Live-frame lifetime, unwind, signals, managed
boundaries and protected return mechanisms remain open.

## Trace the jump operations to original assembly

Use a fresh `compare_jumps.py` run. For x86-64 and AArch64 the configured
input is the selected upstream file. For RV64, Clang expands the hard-float
guard and changes whitespace. The comparison retains the original `.S`,
configured `.s`, macro definitions, token spelling locations and a byte map
for each function. These two pinned files use direct tokens with one guard.
Includes, token substitutions and other preprocessing forms need separate
support.

Use the same `EXAMPLE`, `REPORT` and `RUN` variables as above. Both the reader
and the independent replay are required. The reader checks inventory
structure and the guard and token ranges. The replay reconstructs each map
from the retained actions and compares the original spans and ABI effects.
Recomputing a digest after changing a token log cannot replace this check.

```sh
D=tools/ocore-runtime/libc
"$EXAMPLE" --comparison "$REPORT" --with-origins > "$RUN/mapped.json"
python3 -IB -O "$D/check_transfers.py" --with-origins \
  --comparison "$REPORT" --transfers "$RUN/mapped.json" --output "$RUN/mapped-abi"
python3 -IB -O "$D/test_jump_origins.py" --validator "$D/jump_origins.py" \
  --comparison "$REPORT" --output "$RUN/origin-controls"
python3 -IB -O "$D/test_mapped_transfers.py" --example "$EXAMPLE" \
  --comparison "$REPORT" --output "$RUN/mapped-controls"
```

The [mapped run](../validation/musl-origins-20261231.json) reconciled 446
tokens in 75 RV64 records. All six streams retained the same 888 operations
as the configured-input run. The checker rejected 119 mutations, and the
two input suites rejected 73 and 33 changes. Each suite also requires a
passing baseline. Version 1 retains configured locations only. Version 2
requires both maps. The checker rejects a mismatch in either direction.
The executable caller tests still link Clang-assembled musl.

## Assemble and run the selected jump instructions

For a bounded native comparison, use the mapped run's inputs on x86-64
Linux with the same trusted Clang, LLD and QEMU binaries. Keep all files
from the original run, including its rejected-control objects and logs.

```sh
cargo test --locked -p ostadix-api --lib native_machine_transfer
cargo test --locked -p ostadix-api --example ocore_jump_transfers
python3 -IB -O tools/ocore-runtime/libc/compare_jump_selection.py \
  --comparison "$REPORT" --example "$EXAMPLE" --output "$RUN/selection"
```

The runner requests `--with-origins --select-assembly`. The experimental
selector uses typed declarations for aliases and ordered operations for
instructions. It reads the candidate back through the assembly reader and
lifters and requires identical operations and state dependencies. The
runner separately checks the ABI dataflow, assembles each candidate with
Clang and compares the entire object to its upstream counterpart. A single
object mismatch blocks all linking. All twelve static binaries must also
match their retained counterparts byte for byte before any run.

In the [measured selection](../validation/musl-selection-20261231.json),
the original case returned 0 and the altered value returned 24 for both
callers on each target. Every run produced empty stdout and stderr. Read
`selection/selection.json` for the commands, per-target results, three
pairwise comparisons and rejected controls. Only x86-64 ran natively.
This checks six leaf routines for one toolchain and register profile.
Protected returns, signal state, safe frame lifetimes, general instruction
selection and production jump-provider admission remain open.

## Build the original transfer objects with olangc

Use the same trusted x86-64 Linux checkout, toolchain and caller run as
above. Set `OLANGC` and `CLANG` to the absolute paths pinned in `TOOLS`.
The first command builds one pair. The comparison builds all three pairs
in fresh directories and checks them before linking.

```sh
D=tools/ocore-runtime/libc
"$OLANGC" "$D/musl-transfers.recipe.json" --native-runtime \
  --native-runtime-output transfer-objects --native-isa x86_64 \
  --native-runtime-source "$RUN/musl" --native-runtime-cc "$CLANG" \
  -o "$RUN/leaves"
python3 -IBO "$D/compare_jump_selection.py" --comparison "$REPORT" \
  --example "$EXAMPLE" --olangc "$OLANGC" --output "$RUN/compiled"
python3 -IBO "$D/test_transfer_objects.py" --tools "$TOOLS" \
  --source-checkout "$RUN/musl" --output "$RUN/controls"
```

The other ISA arguments are `aarch64` and `riscv64`. The recipe binds
the Git revision, target triples, both assembly inputs, configured hashes
and ordered exports. The compiler reads each original Git blob and checks
the checkout bytes. For preprocessed assembly it runs the target frontend
and requires a single declared input. Source spans refer to the configured
buffer. The independent comparison also checks the original RV64 token maps.

O-core lifts every instruction, tracks the origins of saved registers,
the stack and continuation address, and checks the ABI result for zero
and symbolic nonzero arguments. It selects instructions from typed effects
and requires an exact second lift. Clang assembles the original and selected
instructions separately. The compiler checks the complete objects, ELF
target, flags, sections and exports. Both attempted units, commands,
diagnostics and file identities are recorded in `transfers.json`.
`objects_matched` covers this construction only. A failure in either leaf
makes the command fail. No code runs as part of the compiler command.

The comparison separately replays the source, commands, operation streams
and the ABI oracle. The linked objects come from the compiler's selections.
Read `compiled/selection.json` for all guarded runs and
`controls/validation.json` for the negative cases. These tests require
trusted compilers and a private workspace. They cannot establish that an
arbitrary tool honestly assembled its input. This register-only profile
excludes signals, unwind, protected returns and managed frames. It neither
admits a live jump buffer nor closes Lua's separate glibc dependencies.

The [compiler-owned run](../validation/musl-objects-20261231.json) selected
109 instructions from 888 ordered operations. Six objects and twelve
linked binaries matched their original counterparts byte for byte.
The independent checker covered 378 ABI effects. The source and object
runner matched four positive cases, rejected 58 negative cases and
separately rejected an omitted backend.

## Observed-copy foundation

`scripts/ocore_native_copy.py` is an experimental host observer for the original
regular-file `cp` operation. It records the exact argv, original exit or signal,
stable file identities, execution interval and captured bytes. Observation
failure does not skip, rewrite or retry the original operation. Its library
caller owns signal handling; a standalone wrapper explicitly opts into parent
signal relay and forwards the recorded native outcome after collecting evidence.
This is not a registered capture producer or an original runtime implementation.

An in-memory controller binding establishes that an observation was actually
made. A separate trusted `VerifiedProducerInventory` can identify an earlier
source producer; there is no JSON loader that promotes receipt fields to this
authority. These are trusted host interfaces, not authentication against arbitrary
host Python code. Selected executable hashes do not establish complete dynamic
loader or library provenance.

The distinction between an observed copy and output-source ownership matters.
Another writer can replace the destination after the original command exits but
before the observer reads it. Equal bytes, a successful real compiler and copy,
or a cooperative lock cannot prove which operation produced that inode.
`verify_observation` therefore always returns `source_owned: false`,
`destination_causality_qualified: false` and false output lowering/replay flags.
Any checked predecessor facts are reported separately. `verify_transfer` always
refuses until a registered owning controller enforces and verifies every writer
and output lifetime. No caller flag or self-consistent receipt enables it.

Run the self-contained component tests with:

```bash
python3 -m unittest -v tests.test_ocore_native_copy
```

The 46 cases use authored C/assembly fixtures compiled by the selected original
Clang, real `cp`, real signals and a destination-replacement race. They compare
bytes, statuses and streams, reject forged or mutated observations and retain
the missing ownership authority. Prerequisites are Linux, Python 3.10 or later,
Clang, GNU `cp`, `/proc`, `pidfd_open` and POSIX signals. Select tools through
`NATIVE_COPY_TEST_CLANG` and `NATIVE_COPY_TEST_CP`; set `NATIVE_COPY_TEST_OUTPUT`
to an existing private directory to retain fixture evidence. The selected tools
and inputs are recorded. This is host component execution, not O-core lowering,
an all-ISA test or a hermetic toolchain bootstrap. Current capture keeps file
bytes in memory; large-file streaming and broader host profiles remain unqualified.

The observer is not wired into the original musl recipes or independent runtime
admission. The five startup-copy ownership gaps therefore remain unresolved,
alongside required assembly, configure-role and LLVM replay obligations. A fresh
whole-source capture and independent verification are required after actual
producer integration; historical failed reports cannot be repaired with new text.

Primary source contracts are the pinned original [Makefile](https://git.musl-libc.org/cgit/musl/tree/Makefile?id=0784374d561435f7c787a555aeab8ede699ed298), [configure script](https://git.musl-libc.org/cgit/musl/tree/configure?id=0784374d561435f7c787a555aeab8ede699ed298), [pthread declarations](https://git.musl-libc.org/cgit/musl/tree/include/pthread.h?id=0784374d561435f7c787a555aeab8ede699ed298), [generated type inputs](https://git.musl-libc.org/cgit/musl/tree/include/alltypes.h.in?id=0784374d561435f7c787a555aeab8ede699ed298), and [thread creation implementation](https://git.musl-libc.org/cgit/musl/tree/src/thread/pthread_create.c?id=0784374d561435f7c787a555aeab8ede699ed298).

## Import the current thread read on Linux

With `--tls-profile linux-elf-static-nonpreemptive-v1`, the LLVM importer
recognizes three exact Clang 22 musl inline assembly contracts in the
integer-only strict FP profile. The x86-64 operation loads a 64-bit
word from `FS:0`. AArch64 reads `TPIDR_EL0`. RV64 reads `tp` and keeps
the original side-effect flag. The emitter uses its own instructions.
Each object requires a stable thread pointer. The x86-64 self word must
also be readable and stable. The platform note and verification receipt
retain these requirements even for an object with no undefined symbols.

The [initial review](../validation/musl-thread-read-review-20270101.json)
examined 198 original modules containing these reads. The compiler verified
and emitted 107 objects with 114 reads. Twelve modules required unsupported
strict floating-point behavior, three used an unsupported calling convention
and 76 combined a thread read with other inline assembly. The default import
profile still refuses these thread reads. The source reader checks the original
LLVM instruction number, including when computing an earlier address required
extra MIR instructions.

The three calling-convention refusals came from the original `fnmatch.c`.
Clang placed the read inside an internal `fastcc` helper. The importer now
accepts a fixed signature with matching direct calls only. The read itself
retains the C calling convention. The source and MIR checks reject aliases,
indirect targets, function pointers and addresses of the helper's blocks.
The [two-locale test](#compare-fnmatch-under-two-thread-locales) exercises
all three original modules.

A [separate inventory](../validation/thread-read-inventory-20270101.json)
checked all 156 Lua and chibicc diagnostic units across x86-64, AArch64
and RV64. Three Lua `ldo.c` admissions remain blocked. The default chibicc
cross-target check retains 24 differences in 450 cases. The signed-char run
has its own profile and results.

## Compare the original musl errno accessor on two Linux threads

`compare_errno.py` checks one unchanged musl source file,
`src/errno/__errno_location.c`. It invokes the accessor and its hidden
weak alias in a freestanding Linux process. A second kernel thread gets
its own thread control block via `CLONE_SETTLS`. The probe checks each
returned pointer before dereferencing it, writes through the alias and
reads through the main function. The first thread rereads its original
pointer and value after the second thread publishes its results.

The harness links the original musl `__set_thread_area.lo` and `clone.lo`
objects into both programs to set up the test. The harness supplies thread
storage and makes Linux calls. This comparison covers the accessor only.
It does not establish lowering of those assembly objects, a full TLS
provider, libc startup or thread lifecycle support.

| Target | Execution | Byte offset from thread pointer | Byte offset in musl thread structure |
| --- | --- | ---: | ---: |
| x86-64 | Native Linux subprocess | 52 | 52 |
| AArch64 | QEMU user | -164 | 36 |
| RV64GC | QEMU user | -164 | 36 |

The Linux x86-64 runner needs Python 3.10+, the pinned Clang 22.1.6 SDK,
QEMU user 10.2.1 with `-cpu max` for AArch64 and RV64, and the exact musl
source and build trees from the [fresh replay](reimport/README.md#fresh-capture-and-replay).
Keep `errno_pins.json` and `errno_probe.c` beside the runner. The pins
include the original build objects, generated headers, IR body and
tool hashes. Retain the original Clang IR including its source path.
The path may change between checkouts. The replay requires Clang to
reproduce the exact bytes of the original build object.

Use the same `RUN`, `MUSL_SOURCE`, `MUSL_SDK`, `OCOREC`, `LLVM_LIBRARY`
and `LLVM_SHA256` as the fresh replay. Set `QEMU_BIN` to the directory
containing the two emulators and `OCOREC_SHA256` to the frozen compiler
digest. Use the pinned Rust 1.97.1 Linux x86-64 LLVM library. All input
and output directories should be absolute.

```bash
set -eu
export PATH="$MUSL_SDK/bin:$PATH"
test "$(sha256sum "$OCOREC" | cut -d' ' -f1)" = "$OCOREC_SHA256"
out="$RUN/errno-inputs"
mkdir "$out"
python3 -IB - "$RUN/ledgers" "$out" <<'PY'
import hashlib, json, sys
from pathlib import Path
root, dest = map(Path, sys.argv[1:])
for isa in ("x86_64", "aarch64", "riscv64"):
    with (root / isa / "sites.jsonl").open() as stream:
        row, = [r for r in map(json.loads, stream)
                if r["source"] == "src/errno/__errno_location.c"]
    ir = row["ir"]
    data = Path(ir["path"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != ir["sha256"]:
        raise ValueError("changed original IR")
    (dest / (isa + ".ll")).write_bytes(data)
PY
for isa in x86_64 aarch64 riscv64; do
  prefix="$out/$isa"
  "$OCOREC" "$prefix.ll" --input-kind llvm-ir --target "$isa-unknown-none" \
    --tls-profile linux-elf-static-nonpreemptive-v1 --llvm-library "$LLVM_LIBRARY" \
    --llvm-sha256 "$LLVM_SHA256" --emit mir -o "$prefix.mir"
  "$OCOREC" "$prefix.mir" --input-kind native-ir \
    --verify-native --receipt "$prefix.verification.json"
  "$OCOREC" "$prefix.mir" --input-kind native-ir --target "$isa-unknown-none" \
    --emit obj -o "$prefix.o"
done
python3 -IB tools/ocore-runtime/libc/compare_errno.py \
  --source "$MUSL_SOURCE" --build-root "$RUN" --samples "$out" \
  --llvm-bin "$MUSL_SDK/bin" --llvm-library "$LLVM_LIBRARY" --qemu-bin "$QEMU_BIN" \
  --ocorec "$OCOREC" --ocorec-sha256 "$OCOREC_SHA256" --output "$RUN/errno-check"
```

The [measured run](../validation/musl-errno-20270101.json) compares the original
object with the compiler output on each ISA. The runner repeats import, verification and object
emission. It compares the complete canonical MIR except the invocation
path in the module name. Both ELF objects must export the global
function and co-located weak hidden alias.

`report.json` records each program's status and output. Each normal
run emits two rows of six signed 32-bit values in little-endian order.
Each row gives the two layout offsets, initial value, write result, value
in the other thread and final value. For the main thread these values
after the offsets are `-1703, 80807, 4491, 80807`. The second thread gives
`4491, -55191, 80807, -55191`. Only the two architecture-specific offsets
differ between targets. Each has a separate exact check.

Controls share the first thread's pointer, alter the second thread's
initial value, and corrupt the x86-64 self word or shift the thread
pointer on the other targets. Both pointer controls must exit 42 with
empty output. The changed value must appear at both expected positions.
`MODULE_MATCH` requires all 24 executions and comparisons. A separate
`--reference-only` run omits the compiler and LLVM library arguments.
It can report only `REFERENCE_ONLY`.

## Compare fnmatch under two thread locales

Run this from the repository or source release with the same trusted Linux
x86-64 inputs as the errno comparison. Use Python 3.10+, the Clang 22.1.6
SDK, QEMU user 10.2.1, the LLVM library from Rust 1.97.1 and all three
static musl builds under `$RUN/ISA/build` from the
[fresh capture](reimport/README.md#fresh-capture-and-replay).
Set `OCOREC_SHA256` from the frozen compiler manifest. Use a fresh output
directory. The runner imports the independent reader from this checkout.

```bash
set -eu
python3 -IB tools/ocore-runtime/libc/test_compare_fnmatch.py -v
python3 -IB tools/ocore-runtime/libc/compare_fnmatch.py \
  --source "$MUSL_SOURCE" --build-root "$RUN" \
  --llvm-bin "$MUSL_SDK/bin" --llvm-library "$LLVM_LIBRARY" --qemu-bin "$QEMU_BIN" \
  --ocorec "$OCOREC" --ocorec-sha256 "$OCOREC_SHA256" --output "$RUN/fnmatch-check"
```

The runner recompiles the unchanged `src/regex/fnmatch.c` for x86-64,
AArch64 and RV64GC with the original flags. The reference object must
match the captured build. The LLVM IR body must match its pin, and its
first two lines must name the current source. O-core imports the whole
unit under `linux-elf-static-nonpreemptive-v1`. The independent reader
compares the source inventory with MIR. The verifier must report exactly
the thread read in the internal `fastcc` function `fnmatch_internal`.

Both static programs link the same harness, startup objects and copy of
the original musl archive with `fnmatch.lo` removed. The linker map must
show the selected object providing `fnmatch`, the expected musl providers
for all seven imports and identical sets of extracted archive members.
The x86-64 program runs in a native subprocess. The AArch64 and RV64GC
programs run under QEMU user with `-cpu max`.

Each program runs 26,686 cases in two threads with separate `C` and
`C.UTF-8` locales. The inputs include 28 cases with explicit expected
answers, all 32 flag combinations, all 256 byte values, path components,
character classes, escaped and malformed patterns, embedded NULs and valid
and invalid UTF-8. Each 16-byte output record holds four signed 32-bit
little-endian integers. The first pair gives the C result and `errno`,
the second the UTF-8 result and `errno`. The harness checks that each
call preserves its inputs and thread locale. The runner checks each
reference against the frozen result and each O-core result against its
reference and every other O-core target.

`MODULE_MATCH` also requires two controls per program. Forcing both threads
to use the C locale must still exit successfully, duplicate the C rows
and fail the ordinary comparisons. Dropping the final input byte must
exit 13 with empty output. See `report.json`, `cases.bin` and each target's
command logs, IR, MIR, verification and preservation records, linker maps
and raw streams. This is a hosted comparison of one unit. Startup, thread
management, locale data and other providers still come from original musl.

In the [recorded run](../validation/musl-fnmatch-20270101.json), 1,988 cases
gave different match results across the two locales. In C.UTF-8, 1,032 calls
set `errno` to `EILSEQ`. Of these, 108 had well-formed UTF-8 in both C strings.
For example, the pattern `?[é-ö]` and the string `.a` with flags zero returned
`FNM_NOMATCH` in both locales. The C result kept the initial `errno` value
4711, while the C.UTF-8 result set it to 84. The comparison requires those
exact observations on each target. The [independent review](../validation/musl-fnmatch-review-20270101.json)
also exercised 8,452 additional cases.

The [compiler inventory](../validation/fnmatch-inventory-20270101.json)
reports the separate Lua and chibicc replays. Hosted matches do not qualify
the complete runtime or the compiler's generated programs.

### Include the original C providers

Add `--with-providers` to the comparison and use a fresh output directory.
This keeps the two baseline programs and builds a third on each target.
The extra pins in `fnmatch_provider_pins.json` identify the original
archive members, source records, LLVM bodies and O-core objects from the
[static TLS inventory](../validation/musl-reimport-tls-20270101.json).

```bash
python3 -IB tools/ocore-runtime/libc/compare_fnmatch.py --with-providers \
  --source "$MUSL_SOURCE" --build-root "$RUN" \
  --llvm-bin "$MUSL_SDK/bin" --llvm-library "$LLVM_LIBRARY" --qemu-bin "$QEMU_BIN" \
  --ocorec "$OCOREC" --ocorec-sha256 "$OCOREC_SHA256" \
  --output "$RUN/fnmatch-providers"
```

Starting at `fnmatch`, the seven direct imports lead to 23 other members
through 30 symbol references. The runner recompiles each C source and
requires an exact match with its original archive member. Every C module
goes through O-core import, structural verification, independent source
inventory checks and object emission. Object bytes must match the earlier
verified providers. Each imported symbol must have exactly one owner
within the selected members. Each selected member must be reachable.

The third program links O-core objects for all these C units and removes
their original members from the archive. The runner checks the defining
input sections in all three linker maps, including hidden symbols such as
`__fsmu8`. The remaining archive must supply exactly the expected members.
The same locale, byte, error and pairwise checks apply to the third program.

| Target | O-core modules including fnmatch | Original assembly for fnmatch | Remaining archive members for the hosted program |
| --- | ---: | --- | ---: |
| x86-64 | 23 | `src/string/x86_64/memcpy.s` | 66 |
| AArch64 | 23 | `src/string/aarch64/memcpy.S` | 66 |
| RV64GC | 24 | None | 64 |

The [recorded comparison](../validation/musl-fnmatch-providers-20270101.json)
reached `MODULE_AND_C_PROVIDERS_MATCH`. All nine programs agreed. As a
separate check, omitting each C provider in turn made 67 links fail.
Restoring the untrimmed provider archive let those links succeed and
the ownership check rejected every fallback. Inspect `report.json` for
each lane's `with_providers.graph`, source identities, import edges,
thread requirements, provider roles and remaining members. This hosted
diagnostic uses the original startup and thread and locale services.
The two assembly implementations of `memcpy` still need O-core lowering.
