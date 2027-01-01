# Original C compiler capture and C program execution

`chibicc.recipe.json` captures the unchanged original compiler from
<https://github.com/rui314/chibicc> at revision
`90d1f7f199cc55b13c7fdb5839d1409806633fdb`. The default stage-one Make graph
contains nine whole C translation units and 75 tracked source/data files.
Upstream tests and self-hosted stage-two builds are separate configurations.

Importing the compiler implementation and compiling a C program through
Clang LLVM IR are separate gates. The original chibicc backend emits x86-64
assembly; its output does not automatically pass through O-core.

## Capture the original compiler

Use a clean checkout at the exact revision above, matching Clang/LLVM 22.1.6
tools, and a new output directory. Capture does not fetch or rewrite source.
The original VPATH Make route requires separate source/build/capture paths
without whitespace or Make metacharacters.

```bash
olangc tools/ocore-runtime/c-compiler/chibicc.recipe.json --native-runtime \
  --native-runtime-source /absolute/clean/chibicc \
  --native-runtime-cc /absolute/llvm22/bin/clang \
  --native-runtime-cxx /absolute/llvm22/bin/clang++ \
  --native-runtime-llvm-nm /absolute/llvm22/bin/llvm-nm \
  --native-runtime-llvm-dis /absolute/llvm22/bin/llvm-dis \
  --native-runtime-jobs 2 --native-isa riscv64-unknown-none \
  --native-runtime-output obj \
  --llvm-library /absolute/llvm22/libLLVM.so.22.1 \
  --llvm-sha256 ACTUAL_VALIDATED_LIBRARY_SHA256 \
  -o /absolute/new/chibicc-product
```

The helper evaluates original Make variables in the source directory and
preserves the complete source/object lists in the separate empty build. It
records every Make producer and checks actual frontend arguments, source and
object hashes, the final driver link, and its connected actual linker child
records. The capture worker independently rechecks native linker/provider
evidence. Cached objects, missing units, changed source or arguments,
disconnected children, and replaced output bytes fail the inventory.

The nine units are `codegen.c`, `hashmap.c`, `main.c`, `parse.c`, `preprocess.c`,
`strings.c`, `tokenize.c`, `type.c`, and `unicode.c`. Retained outputs include
`build/native-build-plan.json`, `build/unit-inventory.json`, the original
reference `build/chibicc`, `capture/report.json`, `lowered/coverage.json`, and
`source-recipe.json`. Capture can succeed before the command fails a later
dependency or lowering gate; inspect the receipt flags and diagnostics.

## Audit every original unit

Create a source matrix with this profile:

```json
{
  "schema": "ocore-source-audit-matrix-v1",
  "profiles": [{
    "name": "c-chibicc", "language": "c",
    "capture": "/absolute/chibicc-product/capture/report.json",
    "step": "build-original-chibicc"
  }]
}
```

```bash
python3 scripts/check_ocore_source_matrix.py /absolute/matrix.json \
  --ocorec /absolute/bin/ocorec --target riscv64-unknown-none \
  --llvm-library /absolute/llvm22/libLLVM.so.22.1 \
  --llvm-sha256 ACTUAL_VALIDATED_LIBRARY_SHA256 --jobs 2 \
  --output /absolute/new/chibicc-audit
```

Matrix exit zero means the diagnostic audit completed. Read
`all_units_lowered` and verified-object counts to determine compiler coverage.
No declaration, function, or source body is removed to make a unit pass.

The completed 2026-10-18 RISC-V matrix audited all nine whole units from the
clean current capture. Every unit first failed import with
`variadic calling convention is unsupported`: zero imported modules,
independently verified modules, or O-core objects. The source route retained
`capture_complete=true` and stopped at unresolved provider closure. The
original reference compiler passed its `-S` smoke test; its generated x86-64
assembly remains reference output.

The 2026-10-20 follow-up with imported C variadic support attempted the same
nine units. Six independently verified and produced owned objects; the other
three first rejected double-precision or binary128 values
([evidence](../../../evidence/chibicc_variadic_followup_20261020.json)). The
2026-10-18 result above is kept as the historical baseline.

The [frozen evidence](../../../evidence/original_python_c_rust_expansion_20261018.json)
records the current capture report SHA-256
`d7883256853bb11b7de7b9023242df5047be4d9dfa171b7c78fa2b732a9c6bf0`,
installed `olangc`
`18b458ff49b2e12b005c90ebefad66340d411d0165ddd03c6a7455213b597a29`,
and embedded capture worker
`5a2d41eac94d024e7d9c3b7fbfe81c42a35d82c11e0c4a818d189a176c36136e`.
It also binds the source receipt and successful separate C-program execution
gate on the actual RV64 Linux host. These results leave original compiler
lowering and runtime/provider qualification incomplete.

## Compare the hosted x86-64 compilers

Run the [original-runtime checker](../acceptance/README.md) with the x86-64
Linux frontend and a clean pinned checkout. Keep the entire results directory.
A RED overall result can still include independent verification of all nine
implementation units. On native Linux x86-64 with GNU Make, Git, tar,
binutils and a hosted C toolchain, run the following command on a trusted
local report only. It executes the compilers and their generated programs.

```bash
python3 -B -I tools/ocore-runtime/c-compiler/compare_hosted.py \
  --report /absolute/results/report.json --output /absolute/new/comparison
```

The hosted link uses `cc -pie -Wl,-z,text` and the nine `module.o` files
emitted by `olangc` in independently reconstructed reference order. The
fresh diagnostic objects serve as byte comparisons only. Both compilers run the unchanged upstream
`test-all` target from fresh source archives at the same path. The comparison
uses one Make job and supplies a fixed `time(3)` via `LD_PRELOAD` for both runs
so that `__TIME__` is reproducible. It retains raw logs and compares exit
status, stdout, stderr, the stage-two compiler and 41 test executables in each
stage. Read `comparison.json` for hashes and failures. A hosted match leaves
host provider dependencies, complete artifact construction, compiler-output
routing through O-core and cross-ISA qualification open.

### Inspect the native TLS test separately

The [later exact comparison](../validation/nonlocal-exposure-20261231.json)
failed. The two `make test-all` commands exited 0, stderr matched, and all
83 ELF files matched. In the first `test/tls.exe` run the diagnostic output
printed six worker assertions before the parent's `pthread_create` assertion.
The reference printed the parent's assertion first. Keep both raw streams
and the failure.

For a separate diagnostic, use a trusted `compare_hosted.py` run on Linux
x86-64. The following command executes the retained TLS binaries.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/tls_traces.py \
  --comparison "$RUN/native/comparison.json" --output "$RUN/tls"
```

The sampler requires identical executable bytes across the reference,
diagnostic and both stage-two tests. It checks the source fixture and samples
each file 128 times. The worker prints six lines in order. The parent can
print its creation result between worker lines or on either side of them.
Its join result follows the worker. The sampler records exact output bytes
and exit status for each run in `samples.json`. The first batch observed 510
parent-first and two worker-first outputs. The second observed 512
parent-first outputs. These observations describe this hosted binary only. The upstream worker returns `int`, while the pthread
entry interface expects a pointer return. This sample model neither proves
portable source behavior nor establishes all-trace equivalence.

## Compare three Linux compiler builds

Use a trusted Linux x86-64 builder with the source checkout and compiler
tools from the [acceptance instructions](../acceptance/README.md), GNU tar,
Git, Make, binutils, glibc headers and libraries, Clang/LLVM and LLD 22.1.6,
and QEMU Linux user-mode binaries for AArch64 and RISC-V. The cross build
uses the original Makefile and appends target options for each cross frontend.
The hosted comparison executes the binaries produced by those builds.

Use the [Noble cross package manifest](linux-cross-noble.json) for the
`-cpu rv64` RISC-V execution profile. The [previous Resolute package
manifest](linux-cross-packages.json) includes hosted libraries requiring V
and Zcb. Those binaries trapped on the narrower CPU even though Clang
compiled the application units with `-march=rv64gc -mabi=lp64d`. Older
default-CPU results cover only that hosted environment. To request a
separate wider emulation profile explicitly, pass `--riscv-cpu max` to
`compare_linux.py`. The harness never retries a failure on a wider CPU.

Verify each package's byte count and SHA-256
before extracting in manifest order with `dpkg-deb -x PACKAGE "$SYSROOT"`
into one new directory. Preserve permissions and symbolic links. Compare
the generated `.sysroot.json` SHA-256 with the manifest's `tree.sha256` for
this particular SDK. A toolchain generated from other packages describes
a separate environment. The comparison rechecks the selected sysroot before
and after execution. Host headers, linker inputs and libraries remain external.

Set the variables below to absolute paths. Use a new `RUN` directory per
experiment. The LLVM root contains `bin/clang`, `bin/ld.lld`, `bin/llvm-nm`
and `bin/llvm-dis`. Add `--library-path DIR` to the first command if your
linker needs a compatibility library directory.

```sh
D=tools/ocore-runtime
python3 -B -I "$D/c-compiler/prepare_linux_tools.py" \
  --sysroot "$SYSROOT" --llvm-root "$LLVM_ROOT" --llvm-library "$LLVM_LIBRARY" \
  --bin-dir "$BIN" --qemu-bin "$QEMU_BIN" --output "$RUN/tools.json"
python3 -B -I "$D/acceptance/check_runtime.py" "$D/acceptance/chibicc.profile.json" \
  --tools "$RUN/tools.json" --source-checkout "$CHIBICC" --output "$RUN/acceptance"
```

The acceptance command currently exits nonzero. Keep that result. Inspect
`report.json` for all three targets and nine independent original-unit checks
per target. Both `ordered_olangc_object_inputs` and
`emitted_object_symbol_inventory` must succeed. The following hosted diagnostics
use only the bound `olangc` objects and cannot turn a RED acceptance result green.

```sh
REPORT="$RUN/acceptance/report.json"
for target in x86_64-sysv aarch64-aapcs64 riscv64-lp64d; do
  python3 -B -I "$D/c-compiler/test_hosted_inputs.py" --report "$REPORT" --target-id "$target" || exit 1
done
python3 -B -I "$D/c-compiler/compare_linux.py" --report "$REPORT" --output "$RUN/cc1"
```

Each reference and diagnostic compiler processes all 50 upstream C files
in `-cc1` mode. A clock probe checks the fixed UTC date and time for every
compiler. The comparison retains exit status, stdout, stderr and x86-64
assembly bytes without normalization. Each architecture is compared with its
own upstream build. Both the upstream and diagnostic sets are also compared
pairwise. Only x86-64 executes natively. QEMU runs the other two compiler
bodies in user space. No generated assembly is run by this diagnostic.

Keep the default experiment and its failures. To measure the effect of
plain `char` signedness, start a separate run with `--signed-char` on the
toolchain generator. It adds `-fsigned-char` on both cross targets and
checks that the unchanged native frontend uses signed plain `char` too.
The [recorded comparison](../validation/chibicc-linux-20261231.json) keeps
both profiles separate. The [subsequent object routing run](../validation/chibicc-objects-20261231.json)
repeats both profiles with the compiler's own object files and hosted PIE
links. The earlier comparisons used independent diagnostic objects and
non-PIE links. The first hosted PIEs introduced copy relocations
for the three glibc standard streams.

The [external data comparison](../validation/chibicc-external-data-20261231.json)
repeats the full inventories after changing how the compiler addresses
imported data. All six hosted compiler builds now access the provider's
standard streams without copy relocations. The default profile still
differs across targets on six files. The separate signed profile matches.
The [Noble rerun](../validation/lua-linux-20261231.json) repeats both
compiler profiles with the same toolchain as the Lua measurements.
Wait for each acceptance process to finish before passing its report to
the hosted tools. In-progress reports lack final tool and input checks.

`compare_linux.py` reads the pinned ELF64 PIE dynamic relocation tables
on each target. Check `lanes[ID].copy_relocations`. The current profiles
require `NO_COPY`. A one-sided copy fails as `MISMATCH`. Copies on
both sides require independent review and also fail. Symbol records
are retained in order. The object audit checks ELF structure and symbol
types. It cannot establish that each instruction addresses the intended
import. External providers remain required.

These checks do not qualify whole-program artifacts, generated-code routing,
native kernel execution, i686 or ARMv7.

## Rebuild the selected glibc atexit member

`o runtime-report RUN --details` shows why the original linker extracted
`atexit.oS` from `libc_nonshared.a`. To compare that exact member with
a fresh upstream build, keep the original chibicc run, tools, source
checkout and sysroot in place. Use the same checkout of OSTADIX that
produced the report. Use trusted local inputs only. The check runs Git,
glibc configure and GNU Make, with the host filesystem visible read-only
to the isolated build.

Use the [glibc source preparation instructions](../lua/README.md)
for `jump_host.py` and `jump_sources.py`. Set `HOST_GLIBC` to the host
`source` directory and `CROSS_GLIBC` to `trees/glibc-2.39` in the cross
output. This profile uses the captured x86-64 Ubuntu glibc 2.43 source
and Noble 2.39 cross sources. Install GCC, binutils, bison, GNU Make,
Linux and multiarch headers, Python with python3-debian, dpkg tools,
curl, gpgv, ubuntu-keyring and bubblewrap with user namespaces enabled.
Use absolute paths without spaces.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/rebuild_atexit.py \
  --report "$REPORT" --host-source "$HOST_GLIBC" \
  --cross-source "$CROSS_GLIBC" --output "$RUN/atexit"
```

The first run obtains signed Noble indexes and selected tool packages.
For an offline repeat, supply the saved inputs with `--cache DIRECTORY`
and choose a new output directory. Read `objects.json` for every target's
compile action, header inventory, commands, logs, unstripped object,
target strip invocation and final comparison with the selected bytes.

`SELECTED_OBJECTS_MATCHED` means that the rebuilt members matched after
the recorded stripping step. The [six comparisons](../validation/atexit-objects-20261231.json)
cover both chibicc profiles. They leave `__cxa_atexit` and `__dso_handle`
unresolved. O-core import, source provider admission, full linkage and
execution remain separate checks.

## Import the same glibc source through O-core

Keep the rebuild directory, report, sources and SDKs in place. Use the
matching `tools.json` from the three-target run and a new output directory.
The import uses the pinned Clang 22.1.6 frontend and the matching LLVM
library. It also needs the current `ocorec`, `llvm-nm` and source inventory
reader. The signed-char option for chibicc does not change glibc's flags.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/import_atexit.py \
  --objects "$RUN/atexit/objects.json" --toolchain "$RUN/tools.json" \
  --output "$RUN/atexit-import"
```

Read `imports.json` for each command, log, original LLVM input, O-core
module, verification and diagnostic object. The replay checks the GCC
build and archive selection again, then checks Clang's own ordered inputs
and LLVM bytes. It repeats the import, compares the original inventory
and checks that the body passes the callback, null argument and loaded
DSO handle to `__cxa_atexit` and returns its result.

The importer records the parsed `sspstrong` policy and buffer size.
Following [LLVM 22.1.6's strong stack protector analysis](https://github.com/llvm/llvm-project/blob/llvmorg-22.1.6/llvm/lib/CodeGen/StackProtector.cpp#L366-L489),
the supported case has no source stack allocation in any block. The
verifier also excludes aggregate result storage, typed storage arguments
and calls outside the supported fixed C ABI. Functions needing a guard
and mandatory stack protection remain unsupported.

A protected function without stack objects can use the scalar LLVM
integer minimum and maximum intrinsics for widths 1 through 64. The
importer retains the declaration and lowers each site to one typed
`integer_min_max` operation. The independent source checker verifies the
operation, signedness, result and operand widths, and rejects extra sites.
It also follows an unprotected caller's `invoke` result on its normal edge.
The protected profile still excludes exceptional transfers.

The [protected min/max checks](../validation/protected-minmax-20261231.json)
cover original LLVM text and bitcode and compare arithmetic results on
native x86-64 Linux and QEMU user mode for AArch64 and RV64GC. Runtime
provider closure is checked separately.

On x86-64 Linux the direct control-flow profile requires both CET flags
together. It covers fixed C calls, branches, joins, returns and scalar
integer minima and maxima. An alias must name the same protected entry
and cover the same bytes as its owner. A weak alias needs a strong
definition with the same signature. A separate strong definition of the
alias can replace it at link time. Calls through the alias or through a
retained min/max declaration are rejected.

The [CET checks](../validation/cet-aliases-20261231.json) cover weak names
in the original glibc `longjmp.c` object. That object still needs external
providers for signal handling, unwinding and machine-specific transfers.
Indirect transfers and nonlocal returns remain unsupported in this profile.
O-core emits `endbr64` at every function entry and records IBT and
shadow-stack compatibility in the GNU property note. Runtime
enforcement depends on the linked program, loader, operating system and CPU.

The x86-64 profile can also take the address of a thread-local variable
declared with the initial-exec model. Select the
`linux-elf-static-nonpreemptive-v1` TLS profile explicitly. A protected
body uses `llvm.threadlocal.address.p0` for this operation. The source
inventory checks the declaration, operand and result against the imported
operation. The definition of the variable still belongs to a provider.

In the [signal mask check](../validation/cet-errno-20261231.json),
the original glibc wrapper calls `__GI___pthread_sigmask` and writes
`__libc_errno` in the calling thread when the provider reports an error.
The three entry names share a single body. Each alias keeps its own
visibility and binding. A recording provider supplied the return codes
in this test. Actual signal delivery and the full libc link remain open.

Reading the stack pointer makes the frame layout observable. In the
[sibling transfer check](../validation/stack-forward-20261231.json),
the original glibc `_longjmp_unwind` passes its first pointer and the
current stack pointer to `__GI___pthread_cleanup_upto`. On x86-64 the
saved pointer is eight bytes below the entry stack pointer. The direct
jump restores the caller's frame first, so the cleanup routine sees the
original return address. An ordinary call changes that address and fails
the comparison even when both arguments are correct.

O-core supports this operation only for the verified two-argument
forwarder with a fixed frame, paired CET flags and a hidden destination.
The compiler checks the parsed assembly, its location and the exact
operands. It emits the fixed instruction sequence without assembling
user-supplied text. The comparison used a recording cleanup function.
Actual cleanup and transfer to a saved continuation remain unverified.

`SELECTED_UNITS_VERIFIED` covers this source on the three Linux targets.
The [retained results](../validation/protected-atexit-20261231.json)
separate compiler inputs, GCC member comparisons and O-core objects.
Both `__cxa_atexit` and `__dso_handle` remain external. Final provider
admission, linking and execution require separate checks.

## Compare callback registration

Use the completed `imports.json` with its original input files, build
directories, tool manifest and object files still in place. On an x86-64
Linux host, the comparison needs the same pinned toolchain, LLD, static
QEMU user emulators for AArch64 and RV64GC, and permission to run
bubblewrap with private namespaces.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/compare_atexit.py \
  --imports "$RUN/atexit-import/imports.json" \
  --output "$RUN/atexit-registration"
```

The comparison repeats verification and links three separate static test
programs for each target. One uses the selected GCC archive member, one
uses Clang's compilation of the unchanged LLVM input and one uses the
O-core object. Each calls the same [test provider](atexit_probe.c), which
records the callback identity, null argument and DSO handle. It returns
eight signed values, including both 32-bit limits. A second run changes
the provider's replies so a hard-coded response fails the comparison.

Inspect `registration.json` and the raw output files. A
`REGISTRATION_TRACES_MATCHED` result requires all traces to match the
independent expected bytes, with zero exit status and empty diagnostics.
The [recorded comparisons](../validation/atexit-registration-20261231.json)
used native x86-64 and QEMU user mode for the two cross targets.
The mock records calls without storing callbacks for later invocation.
Actual process exit, the original registration provider, startup code,
loader behavior and hardware enforcement of CET remain unverified.

## Trace the original startup handle and registration provider

Keep the trusted local inputs and configured glibc builds from the
previous steps. Use a fresh output directory for each command, outside
the build and import directories. The provider probe also uses GNU
`/usr/bin/readelf`, the original Make and GCC tools and bubblewrap.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/check_atexit_handle.py \
  --imports "$RUN/atexit-import/imports.json" \
  --output "$RUN/atexit-handle"
python3 -IBO tools/ocore-runtime/c-compiler/probe_cxa_atexit.py \
  --imports "$RUN/atexit-import/imports.json" \
  --output "$RUN/atexit-provider"
```

Read `handle.json` for the selected `crtbeginS.o`, the hidden
`__dso_handle` word and its self-relocation. The check follows the
linked program's dynamic relocation tables and reconstructs the load
into the third argument register. `STATIC_HANDLE_LOADS_MATCHED` covers
the bytes up to the tail transfer. Startup code, loading and the
actual transfer to `__cxa_atexit` still need separate verification.

Read `provider.json` for the program's versioned jump slot, the matching
libc export and the shared `stdlib/cxa_atexit.os` build. The probe copies
the configured build before invoking Make. It retains each target's
compiler commands, dependencies and diagnostics. Exit 1 (`BLOCKED`)
means a source, import or recognized native verification rejection.
Exit 2 means the probe could not
validate its inputs or results. Exit 0 requires independent readmission
of all three selected units.

The provider needs a 64-bit read at byte offset 48 from the current
x86-64 Linux thread's FS base. LLVM spells this as address space 257.
O-core keeps the read ordered and records the required thread context
in the object. The graph and kernel paths refuse an unresolved context.
The separate register rotation uses the original pointer bits. The
compiler tests for the FS read inspect objects without accessing a
running thread's guard.

The [later compiler check](../validation/x86-fs-read-20261231.json)
replays the two retained x86-64 inputs. LLVM import now succeeds, then
the native verifier rejects the protected control flow. The probe checks
the original parser, input, diagnostic and absence of a published module
before classifying that result as blocked.

### Check the provider with coherent RAM

The next [direct control-flow check](../validation/x86-cet-direct-20261231.json)
uses the same original source with both CET flags. The default check
reaches object emission on x86-64 and stops there because the lock
needs an explicit memory profile. For a diagnostic object under the
ordinary coherent RAM assumption, use a separate output directory.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/probe_cxa_atexit.py \
  --imports "$RUN/atexit-import/imports.json" \
  --atomic-profile coherent-ram-v1 --output "$RUN/atexit-coherent"
```

The option applies only to the x86-64 provider. It is unsuitable for
device memory. The checker verifies the supplied module and a fresh
import against the original LLVM, checks the exact requested profile
and retains the diagnostic object. Inspect
`lanes["x86_64-sysv"].readmission` in `provider.json`. The original
AArch64 and RV64GC builds remain blocked in Clang, so the command
still exits 1. The x86-64 object requires a Linux thread context,
private lock operations, an assertion handler, allocation and exit
state. No callback was registered or invoked by this check.

### Find the remaining glibc providers

Use `o cxa-providers --help` or
`ostadix-mcp-client --find "glibc provider"` to find the inputs. The help
includes a recipe to prepare the trusted request from the original LLVM
and its matching native module. For the x86-64 probe above, use the
`clang.original_llvm.path` and `claimed_module.path` in the same lane.
Keep every recorded file at its original path.

Set `UNIT` to the directory created by
[`o runtime-check readmit-unit`](../acceptance/README.md#compare-one-llvm-unit).
Set `GLIBC` to its matching pinned source tree. Choose a fresh output
directory outside both inputs. The following commands show the human
and agent forms with separate destinations.

```sh
o cxa-providers --readmission "$UNIT" --source "$GLIBC" --output "$RUN/needs"
ostadix-mcp-client --compact --background --cli cxa-providers \
  --readmission "$UNIT" --source "$GLIBC" --output "$RUN/agent-needs" --json
# Copy structuredContent.job_id and keep the same local bridge.
ostadix-mcp-client --job-status JOB_ID --wait-ms 5000
# After the job finishes, export its logs to a new directory.
ostadix-mcp-client --job-export JOB_ID "$RUN/agent-logs"
```

The checker reads the saved evidence without replaying its commands.
The terminal lists the undefined symbols with relocations. With `--json`,
read `undefined_with_relocations` and the `report` identity from the job's
stdout. Open `requirements.json` to see all undefined symbols, individual
references, candidate source locations and platform requirements. A
successful inventory leaves provider resolution open. In the
[recorded x86-64 results](../validation/cxa-requirements-20261231.json)
five of the 23 undefined symbols have relocations. A source location
alone cannot establish which definition the linker selects.

### Check the lock functions

The x86-64 object has two relocations to private lock operations from
`nptl/lowlevellock.c`. The [lock checks](../validation/x86-futex-20261231.json)
use that original glibc translation unit, including its public variants.
The protected switch lowering compares each case and uses direct
branches. The syscall operation retains the original 64-bit address,
32-bit operation and value, and the width of the final zero argument.
The number is the constant 202 on x86-64 Linux. Only the reviewed
fixed-register form with its exact constraints is supported.

Use the original Clang LLVM file and a fresh output path. Set
`LLVM_LIBRARY` to the absolute library path and `LLVM_SHA256` to its
pinned digest. The following command imports the file without running it.

```sh
ocorec "$LLVM" --input-kind llvm-ir --emit mir --target x86_64-unknown-none \
  --llvm-library "$LLVM_LIBRARY" --llvm-sha256 "$LLVM_SHA256" \
  --atomic-profile coherent-ram-v1 --linux-syscall-profile linux-user-raw-v1 \
  -o "$RUN/lock.native.json"
```

For an independent unit comparison, use the
[readmission workflow](../acceptance/README.md#compare-one-llvm-unit) with
both profiles in `target.import_profiles`. The emitted object needs the
Linux userspace interface and a definition of `__GI___libc_fatal`.
A separate native fixture compares waiting on an unequal word and waking
an empty queue. The operation argument can vary. These checks cannot
establish the behavior of other operations, blocking waits or concurrent
schedules.

To repeat the lock build, start from the coherent RAM probe above.
Use the same original build directories and the same tools manifest
from `prepare_linux_tools.py`. The compiler and its independent inventory
helper may be updated together. Keep the source, compiler drivers,
target arguments and LLVM library unchanged. This command needs
bubblewrap on x86-64 Linux and a new output directory.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/probe_lowlevellock.py \
  --provider "$RUN/atexit-coherent/provider.json" \
  --tools "$TOOLS" --output "$RUN/locks"
```

Read `lowlevellock.json` in the new directory. The
[recorded runs](../validation/glibc-lock-20261231.json) returned exit 1
with an overall status of `BLOCKED`. The x86-64 lane reached
`UNIT_READMITTED`. AArch64 and RV64GC report `UNPROBED` with the earlier
Clang diagnostics. Exit 2 indicates invalid inputs or a failed check.

The probe repeats Make in a private copy, checks both compiler actions
and their headers, and compares the original LLVM with a fresh O-core
import. It checks the two hidden entry points, aliases, lock argument,
selected call bytes and relocations. The original GCC consumer has six
calls across two functions. The O-core consumer has two calls. Both
lock objects still need `__GI___libc_fatal` and the Linux user interface.
The probe does not link or execute the objects.

### Compile glibc's C routines for saving and restoring a jump buffer

Use the same trusted provider report and tools as the lock build. Keep the
checkout and configured build directories that produced the report. The
host and cross package directories must each contain the pinned `.dsc`
and all three files it lists. Use the directory containing the host
`.dsc` recorded by `jump_host.py` and the `inputs/sources` directory
created by `jump_sources.py`. The [package and action pins](glibc-jump.lock.json)
include the extractor, patched tree, commands, dependencies and LLVM bytes.
The probe checks caller-selected hashes. It does not authenticate package
signatures.

```sh
o glibc-jumps \
  --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --output "$RUN/glibc-jumps"
```

Use `o glibc-jumps --help` or `ostadix-mcp-client --find "glibc longjmp"`
to check the required inputs. Keep the original provider checkout and its
build directories available. Agents can run the same command as a job
and use the returned ID to read its output.

```sh
ostadix-mcp-client --compact --background --cli glibc-jumps \
  --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --output "$RUN/glibc-jumps-mcp"
```

The source digest covers file modes. Each target has a private build
directory. Only the isolated compiler child uses the package extraction
mask `0002`, so a shell and a private MCP session reproduce the same tree.
To invoke the probe directly, use
`python3 -IBO tools/ocore-runtime/c-compiler/probe_glibc_jumps.py`
with the same arguments and a fresh output directory.

The probe requests both shared objects in one Make invocation so both
dependency files survive. On x86-64 it first generates `sem_t-align.h`
through the original `csu` rule. Make selects the Linux x86 wrapper of
`longjmp.c`, which includes the common implementation and a separate
cancellation path. The two cross builds select `setjmp/longjmp.c` directly.

For each target, `olangc` extracts the original package and replays the
selected actions with Clang. Open `jumps.json` to see the input pins,
per-unit results and outstanding dependencies. Each target directory
retains `recipe.json`, `product/capture/report.json` and
`product/lowered/coverage.json`. A separate import checks the LLVM against
the verified O-core module and compares the emitted object bytes. The
symbol checks cover entry binding, alias extents and selected unresolved
references. GCC leaves the reference to `__GI___sigprocmask` with default
visibility. Clang and O-core mark it hidden.

`SELECTED_UNITS_READMITTED` covers the two C actions on that target.
`sigjmp.c` defines `__sigjmp_save`. The assembly entry for `_setjmp`, the
machine-state restore, stack cleanup and signal providers still need
separate work. The [recorded run](../validation/glibc-jump-actions-20261231.json)
leaves closure `BLOCKED` and exits 1. Exit 2 reports invalid evidence or
a failed check. This probe never links or executes the target code.

### Capture the configured glibc jump assembly

Use the same `RUN`, `TOOLS`, `HOST_PACKAGE_DIR` and `CROSS_PACKAGE_DIR` as
the C jump probe above. Keep the trusted provider receipt, its configured
builds, the original chibicc checkout and the pinned tools in place.
Run from the repository root on x86-64 Linux with Git, Make, GNU readelf
and bubblewrap. Search for `glibc jump assembly` in `o capabilities` or
`o_capabilities`. Both `o guide compiler` and `o_guide` with topic
`compiler` show the capture and inspection steps.

Choose one command per step and a fresh output directory each time.
Run the capture directly with the CLI.

```sh
o glibc-jump-asm \
  --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --output "$RUN/glibc-jump-asm"
```

For an MCP background job, keep the job ID and check the exit code
and saved report even if the job state is `failed`.

```sh
ostadix-mcp-client --background --cli glibc-jump-asm \
  --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --output "$RUN/glibc-jump-asm"
```

The direct Python entry point is
`python3 -IB tools/ocore-runtime/c-compiler/probe_glibc_jump_asm.py`
with the same arguments.

Exit 1 with `BLOCKED`, no failures and three `ASSEMBLY_CAPTURED` lanes in
`jump-asm.json` means all nine GNU objects reproduced byte for byte.
Exit 2 means the inputs or evidence need attention. Keep the whole
directory. Each lane's `assembly/` holds complete `.s` files with GCC line
markers, final preprocessor macros in `.macros` and GNU readelf reports
in `.elf`. Each unit records its original Make action, both GNU stages,
input digests, definitions, relocations and unwind ranges.

The [recorded capture](../validation/glibc-jump-assembly-20270101.json)
covers `setjmp.S` and `__longjmp.S` on x86-64, AArch64 and RV64GC, the
two x86-64 BSD entry wrappers and the AArch64 ZA helper. The probe
generates the upstream thread and loader offset headers first. Skipping
that step on x86-64 left six erroneous `POINTER_GUARD` relocations
even though Make succeeded. The capture leaves O-core import, provider
resolution, linking and execution open.

Run the offline controls without the upstream build directories.

```sh
python3 -IB -m unittest discover -s tools/ocore-runtime/c-compiler \
  -p test_probe_glibc_jump_asm.py
```

### Inspect all configured jump assembly in O-core

From the repository root, set `OCOREC` to a trusted host build of
`ocorec` and `OCOREC_SHA256` to its independently verified SHA-256.
Keep the entire capture and its original input paths.
The checker rereads the capture, checks that the target catalog agrees
and passes each configured file to the compiler twice. Choose the CLI
or MCP command below.

```sh
o glibc-jump-syntax \
  --jump-asm "$RUN/glibc-jump-asm/jump-asm.json" \
  --ocorec "$OCOREC" --ocorec-sha256 "$OCOREC_SHA256" \
  --output "$RUN/glibc-jump-syntax"
```

For MCP, wait for the background job to finish before reading the reports.

```sh
ostadix-mcp-client --background --cli glibc-jump-syntax \
  --jump-asm "$RUN/glibc-jump-asm/jump-asm.json" \
  --ocorec "$OCOREC" --ocorec-sha256 "$OCOREC_SHA256" \
  --output "$RUN/glibc-jump-syntax"
```

The direct Python entry point is
`python3 -IB tools/ocore-runtime/c-compiler/check_glibc_jump_syntax.py`
with the same arguments.

Inspect `syntax.json` in the new directory, then the report for each unit
under `TARGET/UNIT/`. The unit's `selection.json` pins the assembly,
preprocessor macros, driver invocation and syntax profile. The compiler's
`--input-kind configured-assembly --emit assembly-syntax` requires that
selection and its independently supplied digest. Byte offsets refer to
the configured file. A problem's `record` indexes `inventory.records`.
The compiler returns 0 for recognized syntax and 1 for retained problems.
The checker compares both reports byte for byte. It returns 2 on failed
evidence and 1 with `BLOCKED` even if every record is recognized.
No target code runs.

The [initial inspection](../validation/glibc-jump-syntax-20270101.json)
covered 64,257 bytes in 1,680 records and retained 208 problems.
Remaining work includes arithmetic in addresses, unwind rules, symbol
aliases and target instructions. Recognizing syntax leaves instruction
semantics, provider closure and execution unverified.

The [scaled operand check](../validation/glibc-jump-scales-20270101.json)
repeats this inspection with checked multiplication and left shifts of two
integer literals. It removes 96 operand problems and four alignment problems,
leaving 108. GNU assembly of the independently computed decimal values
reproduced every original object byte. The RV64GC `__longjmp` file has no
syntax problems in this run. Its machine body still needs verification.

The [unwind and alias check](../validation/glibc-jump-cfi-20270101.json)
recognizes 48 more call frame directives and one GNU symbol assignment.
It leaves 59 syntax problems across the nine files. Both RV64GC files
now parse. A parsed register rule records where a value was saved.
It does not implement unwinding. Machine-unit construction still refuses
stateful rules it cannot verify. Restoring a saved stack, return address
and continuation requires its own supported path.

### Replay the conditional register choices in glibc

The [instruction checks](../validation/glibc-jump-select-20270101.json)
cover the x86-64 `cmovb` register form and AArch64 `csel`. They also
check quoted section names and constant expressions against GNU tools.
The same 1,680 records now have 47 syntax problems. The x86-64 register
test ran on hardware. The AArch64 guest exercised 45 forms with 256
inputs each under QEMU user mode. Neither test executed a whole jump.

To compare lifted AArch64 register operations with those observations,
keep the trusted assembly capture, source tree and tools from the previous
steps. Use x86-64 Linux, AArch64 GNU `ld.bfd` beside the captured assembler
and the matching `qemu-aarch64` with Cortex-A53 support. Use a fresh
directory. The producer prints the report digest as its last field.

```sh
set -euo pipefail
run="$RUN/glibc-csel"
python3 -IB tools/ocore-runtime/c-compiler/aarch64_csel_oracle.py \
  --jump-asm "$RUN/glibc-jump-asm/jump-asm.json" --output "$run" \
  | tee "$RUN/glibc-csel.log"
export OCORE_AARCH64_CSEL_REPORT="$run/report.json"
OCORE_AARCH64_CSEL_REPORT_SHA256=$(awk '$1 == "OBSERVED" {print $NF}' "$RUN/glibc-csel.log")
export OCORE_AARCH64_CSEL_REPORT_SHA256
case_name=ocore::native_machine_lift_aarch64::tests::csel_oracle::replay_pinned_aarch64_csel_observations
cargo test --locked -p ostadix-api --lib -- --ignored --exact "$case_name" \
  --format pretty | tee "$RUN/glibc-csel-replay.log"
grep -Fx "test $case_name ... ok" "$RUN/glibc-csel-replay.log"
```

The Rust test compares the saved guest state with the lifted operations.
It rechecks the selected bytes and report pins. Stack restoration, pointer
guards, the final branch and O-core code generation remain separate gates.

### Inspect the saved RV64 context

The [GNU ELF declaration and instruction checks](../validation/glibc-jump-rv64-20270101.json)
cover both direct AArch64 `bl` references and the RV64 register loads.
The two AArch64 calls still need relocation and provider resolution.
There are 45 remaining syntax problems across the nine captured files.

Select the GNU ELF inventory explicitly to start in the executable
`.text` section. An explicit section directive still occupies its original
record. The GNU observer preserves the requested alignment and leaves
padding and section size unresolved. In the RV64 object, `.align 2`
requests four-byte alignment and GNU tools reserve two bytes before
the function for linker relaxation.

To observe the original RV64 `__longjmp`, use the trusted in-place assembly
capture above, its cross SDK, GNU ld, LLD and matching QEMU user emulator.
The probe links and executes new guests with synthetic saved contexts.
Keep the output files together for the Rust replay.

```sh
set -euo pipefail
run="$RUN/glibc-rv64"
python3 -IB tools/ocore-runtime/c-compiler/rv64_longjmp_oracle.py \
  --jump-asm "$RUN/glibc-jump-asm/jump-asm.json" --output "$run" \
  | tee "$RUN/glibc-rv64.log"
export OCORE_RV64_LONGJMP_REPORT="$run/reference.json"
OCORE_RV64_LONGJMP_SHA256=$(awk '$1 == "OBSERVED" {print $NF}' "$RUN/glibc-rv64.log")
export OCORE_RV64_LONGJMP_SHA256
case_name=ocore::native_machine_asm_unit::rv64_longjmp::inspect_rv64_glibc_longjmp
cargo test --locked -p ostadix-api --lib -- --ignored --exact "$case_name" \
  --format pretty | tee "$RUN/glibc-rv64-replay.log"
grep -Fx "test $case_name ... ok" "$RUN/glibc-rv64-replay.log"
```

The first replay accounted for all 145 declaration records. It compared
the lifted register effects with 14 guest snapshots and checked the saved
stack value. That lift still refused the write to the stack pointer and
the restored continuation. Live buffer validity, unwinding and provider
behavior remain open.

The [reconstructed continuation check](../validation/glibc-jump-restore-20270101.json)
uses the same observation and replay commands above. For the original
RV64GC input it reconstructs all 29 instructions and their CFI boundaries.
The stack pointer changes at the successful load, before the floating-point
loads. The final JALR clears the low bit of the reloaded return address.
The test checks all 14 register snapshots, including the floating-point
bit patterns, and rejects 406 individual changes to those snapshots.

A V10 body requires a complete GNU ELF unit with a selected restored
continuation interface. Verification rereads the configured source and
checks the whole state chain. The structural check permits other disjoint
slot layouts. The separately pinned original replay fixes the actual
208-byte layout, instruction order and return-value calculation.
The report lists the stack load and transfer in
`unresolved_rv64_continuations`. The initial unwind rule, buffer lifetime,
stack and branch validity, faults and native execution still need evidence.
Standalone body verification and native emission refuse this control path.

On AArch64, the reader recognizes six address pairs and one relative
unwind offset for register 46. The symbols and addends still need
relocation checks, and the vector granule rule still needs the active
frame state. That earlier inspection retained 32 syntax problems.

### Check the jump instructions and observe the AArch64 ZA helper

Use a fresh syntax selection for the original configured sources. An earlier
selection classified AArch64 `.inst` lines as unknown directives. The reader
now selects each as an instruction, including unknown words, which still
produce errors. The x86-64 profile declares `cet_indirect_branch_tracking`
for `endbr64`, separately from `cet_shadow_stack` for reading, incrementing,
restoring and saving the shadow-stack pointer. Neither feature substitutes for
the other. The earlier selections and their results remain historical.

The [syntax check](../validation/glibc-jump-cet-sme-20270101.json)
recognized all 1,680 records in the nine configured inputs. It still returns `BLOCKED` with exit code 1. Those checks do not lift
CET or SME state, resolve providers, or establish runtime support.

The [x86-64 check](../validation/x86-cet-20270101.json) compares
9,358 GNU and LLVM encodings. Changing each of the ten original CET
sites individually affected only the selected instruction in the code
section. No CET instructions executed in this check.

To compare GNU encodings and run the original AArch64 helper in isolation,
keep the complete trusted assembly capture, its prerequisites and the same
checkout. Set `JUMP_ASM` to its retained `jump-asm.json` and `SME_OUT` to
a new directory. This opt-in check requires x86-64 Linux, the original
AArch64 GNU assembler with GNU ld.bfd alongside it, GNU readelf and the
pinned QEMU 10.2.1 AArch64 user emulator with `-cpu max`.

```bash
python3 -IB tools/ocore-runtime/c-compiler/aarch64_sme_oracle.py \
  --jump-asm "$JUMP_ASM" --output "$SME_OUT"
cargo test --locked -p ostadix-api --lib aarch64_inst_
python3 -IB tools/ocore-runtime/c-compiler/test_aarch64_sme_oracle.py
```

The script writes `report.json` and retains the commands, inputs, objects,
guest images and raw observations. Missing prerequisites or a mismatch fail
the check. A grid of 76,355 named GNU forms covers TPIDR2 transfers, ZA slice
stores, ADDSVL, CNTD and SMSTOP. The Rust tests compare every decoded field
against the same ordered encoding grid. Independent LLVM assembly produced
identical instruction bytes. Unnamed CNTD patterns remain unsupported.

The [guest](../validation/aarch64-sme-20270101.json) runs the original helper with its 22 encoded sites and
the deliberate controls. Named instructions reproduce the GNU object
and image exactly. Each image runs with a synthetic loader flag, a fixed guest
stack, a controlled ZA buffer and an inert failure handler. The 92 paired
cases exercise different SVE and SME lengths, streaming modes, save counts
and failure paths. Another 92 runs change one instruction at a time. All 23
changes produced observable differences. A separate guest checks the
emulator's FPSR value of `0x0800009f` on streaming transitions. This value
differs from the initial expectation of unchanged FPSR. The first mismatch
is retained. These are GNU binaries under QEMU user emulation. No O-core
machine body or native hardware behavior is qualified.

### Reconstruct a configured machine unit with olangc

Use `--native-runtime-output machine-unit` to lift every selected function
from a configured assembly file. Start with the directory from
`glibc-jump-syntax` above. Keep its reports in place and set
`SYNTAX_SHA256` to the digest retained when you checked the aggregate
`syntax.json`. The RV64 recipe helper requires the reviewed glibc
`__longjmp` layout. Other inputs need their own record lists and interfaces.

```sh
inspection="$RUN/glibc-jump-syntax"
owner="$inspection/riscv64-lp64d/__longjmp"
recipe="$RUN/rv64-restore.json"
unit="$RUN/rv64-unit"
o tool glibc-jump-rv64-recipe --syntax "$inspection/syntax.json" \
  --syntax-sha256 "$SYNTAX_SHA256" --output "$recipe"
```

Review the recipe and save its digest. It selects the descriptor by
length and SHA-256, the configured file by name, the syntax inventory
by length and SHA-256, and the initial section policy. Each body selects
a symbol, ordered record IDs and a register and memory interface. Use
`explicit` for explicit section declarations or `gnu-elf-text` for the
GNU ELF initial text section. Supply a fresh output path outside the
input directory. Use matching host builds of both compilers.

```sh
o tool olangc "$recipe" --native-runtime --native-isa riscv64 \
  --native-runtime-output machine-unit --native-runtime-source "$owner" -o "$unit"
```

Require success, `RECONSTRUCTED` and an empty `failures` array in
`report.json`. Retain the whole directory. Save
`replay_selection.identity.sha256` from that report as `REPLAY_SHA256`.
The input and replay descriptors each bind their absolute directory.
Recreate the corresponding selection after a move. Reconstruct the unit from its separate inputs and compare it
with the saved artifact.

```sh
o tool ocorec "$unit/configured.s" --input-kind configured-assembly \
  --assembly-selection "$unit/selection.json" \
  --assembly-selection-sha256 "$REPLAY_SHA256" --target riscv64-unknown-none \
  --emit machine-unit -o "$RUN/rv64-replay.json"
python3 - "$unit" "$RUN/rv64-replay.json" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
artifact = json.loads((root / "machine-unit.json").read_bytes())
report = json.loads((root / "report.json").read_bytes())
replay = json.loads(Path(sys.argv[2]).read_bytes())
if (json.loads(bytes(artifact["typed_unit"]["bytes"])) != replay["unit"]
        or report["verification"] != replay["verification"]):
    raise SystemExit("unit or verification differs")
print(replay["verification"])
PY
```

For MCP use `o_guide` with topic `compiler` for selection and reconstruction
and `core` for replay. Each `o_cli` example has an exact argument array.
Wait for a successful job exit before starting its dependent step.

The [paired CLI and MCP check](../validation/glibc-jump-machine-unit-20270101.json)
compares the two artifacts and replays. The compiler checks structural
coverage relative to the supplied inputs. The person or build system
selecting the recipe still has to establish its origin and completeness.
This step runs no frontend or target code. The restored stack, branch,
section layout, unwind state and complete provider remain open.

### Reconstruct the configured AArch64 save entries

Start with the [configured assembly inspection](#inspect-all-configured-jump-assembly-in-o-core).
Use its trusted aggregate `syntax.json` and the SHA-256 value recorded with
that inspection. Preserve the original directories. The selector checks the
reviewed AAPCS64 profile, all 186 records, both local branch destinations
and the instruction sequence. The supplied digest is the trust boundary.
The selector cannot authenticate a replacement capture with a new digest.

Use matched builds of `olangc` and `ocorec`. Set `INSPECTION` to the inspection
directory and `RUN` to a new working directory outside it. Set
`REPORT_SHA256` to the trusted digest. Each output must be new.

```sh
mkdir -p "$RUN"
o tool glibc-jump-aarch64-save-recipe --syntax "$INSPECTION/syntax.json" \
  --syntax-sha256 "$REPORT_SHA256" --output "$RUN/arm-save.json"
unit="$RUN/arm-unit"
o tool olangc "$RUN/arm-save.json" --native-runtime \
  --native-runtime-output machine-unit --native-isa aarch64 \
  --native-runtime-source "$INSPECTION/aarch64-aapcs64/setjmp" -o "$unit"
```

Check for `RECONSTRUCTED` with no failures in `$unit/report.json`. Save
`replay_selection.identity.sha256` from that report as `REPLAY_SHA256`.

```sh
o tool ocorec "$unit/configured.s" --input-kind configured-assembly \
  --assembly-selection "$unit/selection.json" \
  --assembly-selection-sha256 "$REPLAY_SHA256" --target aarch64-unknown-none \
  --emit machine-unit -o "$RUN/arm-replay.json"
```

MCP clients can use `o_guide` with topic `compiler` to get all three
`o_cli` argument arrays. Wait for each job to finish with exit 0 before
using its files. Compare the replay's `verification` with the compiler
report. Decode the `typed_unit.bytes` in `machine-unit.json` as JSON and
compare it with the replay's `unit`. Keep the artifacts and input hashes.

| Report field | Expected on the reviewed glibc 2.39 input |
| --- | --- |
| `unresolved_aarch64_branches` | Two branches to label 159 and an external branch to `__sigjmp_save` |
| `unresolved_aarch64_got` | Two pairs of page and low-offset references to `__pointer_chk_guard` |
| `unresolved_aarch64_features` | The selected `scalable_matrix_za` requirement |

The AArch64 `gnu-elf-transfers` selection uses V12 bodies. Both wrappers
enter the shared code immediately after the entry NOP. The skipped
prefix must preserve state. Each wrapper must supply the destination's
declared non-PC register bits and preserve SP. The destination PC
depends on layout. The two guard loads remain separate ordered reads.
The [independent source and GNU object review](../validation/aarch64-save-independent-review-20270101.json)
covers 28 instructions and 136 reconstructed operations. The assembler's
26 alignment NOPs are separate from the three explicit source NOPs.
Symbol binding, GOT realization, initial unwind rules, ZA state and
native execution remain open.

### Reconstruct the configured AArch64 restore path

Use the same trusted `INSPECTION`, `REPORT_SHA256` and matched compilers
as for the save entries. Choose a fresh output directory. This step
checks the original `__longjmp.s` selection in the AAPCS64 profile.

```sh
mkdir -p "$RUN"
o tool glibc-jump-aarch64-restore-recipe --syntax "$INSPECTION/syntax.json" \
  --syntax-sha256 "$REPORT_SHA256" --output "$RUN/arm-restore.json"
unit="$RUN/arm-resume"
o tool olangc "$RUN/arm-restore.json" --native-runtime \
  --native-runtime-output machine-unit --native-isa aarch64 \
  --native-runtime-source "$INSPECTION/aarch64-aapcs64/__longjmp" -o "$unit"
```

Look for `RECONSTRUCTED` in `$unit/report.json` before replaying the unit.
Keep all source files and reports together.

```sh
digest=$(sha256sum "$unit/selection.json" | cut -d' ' -f1)
o tool ocorec "$unit/configured.s" --input-kind configured-assembly \
  --assembly-selection "$unit/selection.json" --assembly-selection-sha256 "$digest" \
  --target aarch64-unknown-none --emit machine-unit -o "$RUN/arm-resume-replay.json"
```

For MCP, use `o_guide` with topic `compiler` and follow the three
`o_cli` calls under the AArch64 restore instructions. Wait for each job
to exit successfully before starting the next. The
[CLI and MCP results](../validation/aarch64-restore-interfaces-20270101.json)
include the verification and typed unit identities from both routes.

Compare the two `verification` objects. In this capture, the V13 body
covers 29 instructions and 49 unwind directives in a 215-record unit.
The helper call at record 163 must return with x0, x1, SP and the saved
frame intact. The final branch at 212 uses the restored SP and x30.
Both appear in `unresolved_aarch64_continuations`. The two guard reads
must refer to the same external data symbol, distinct from the helper.
Inspect `unresolved_aarch64_got` and `unresolved_aarch64_features` too.

The [independent review](../validation/aarch64-restore-independent-review-20270101.json)
checks the stack frame, register slots, full-width selection of the return
value and the conditional behavior of the restored branch. The recorded
CFA remains based on x0 while the temporary frame uses SP. Recording
unwind directives does not establish a usable unwinder. The runtime must
still supply the helper, guard and ZA behavior, a live destination and a
valid buffer. The [source inventory](../validation/jump-restore-aarch64-inventory-20270101.json)
retains outstanding compiler and runtime failures. No target code runs
during reconstruction.

### Compare the AArch64 save helper under QEMU user

This experiment executes the original GNU assembly object linked with
three builds of glibc's `sigjmp.c`. GCC and Clang supply the references.
O-core emits the diagnostic C object. A synthetic pointer guard and an
inert recording function provide controlled inputs. Use x86-64 Linux,
the original GNU cross SDK, LLVM tools, GNU ld, LLD and QEMU user.
Keep the trusted `glibc-jump-asm` and `glibc-jumps --with-cross-unwind`
captures and their helper files in place. Choose one route.

```sh
o tool glibc-jump-aarch64-sigjmp --jump-asm "$CAPTURE/jump-asm.json" \
  --jumps "$CROSS_UNWIND/jumps.json" --output "$RUN/arm-guest"
```

```sh
ostadix-mcp-client --background --cli glibc-jump-aarch64-sigjmp \
  --jump-asm "$CAPTURE/jump-asm.json" --jumps "$CROSS_UNWIND/jumps.json" \
  --output "$RUN/arm-guest"
```

Require exit 0 and `OBSERVED` in `arm-guest/report.json`. The
[recorded run](../validation/aarch64-sigjmp-20270101.json) compared 35
records in each of 84 images. It retains 13 expected linker refusals.
LLD also produced three images with an omitted hidden symbol. Those
images were inspected and never executed. The
[independent review](../validation/aarch64-sigjmp-independent-review-20270101.json)
checks the linked instructions and guest output. The comparison ends at
the initial return. Signal changes, stack restoration and runtime
admission remain unverified.

### Check both RV64 jump units and their replays

Use a trusted `jump-asm.json` and the corresponding aggregate `syntax.json`.
Set both SHA-256 variables from the independent records you kept when
creating them. The capture binds helper paths and hashes. Keep the original
files and tools in place. If they moved, capture and inspect again from
the active checkout. Choose one interface and a fresh output directory
outside both input directories.

```sh
o tool glibc-jump-rv64-pair \
  --syntax INSPECTION/syntax.json --syntax-sha256 "$SYNTAX_SHA256" \
  --jump-asm CAPTURE/jump-asm.json --jump-asm-sha256 "$CAPTURE_SHA256" \
  --gnu-objects --output PAIR
```

For MCP, use `o_cli` with the same arguments. Replace both digest placeholders,
keep the job ID and check the completed job's exit code and output.

```json
{"command":"glibc-jump-rv64-pair","args":["--syntax","INSPECTION/syntax.json","--syntax-sha256","SYNTAX_SHA256","--jump-asm","CAPTURE/jump-asm.json","--jump-asm-sha256","CAPTURE_SHA256","--gnu-objects","--output","PAIR"],"background":true}
```

Omit `--gnu-objects` to check configured source and replay only. Both report
pins are required either way. The command discovers `olangc` and `ocorec`
through the same catalog as `o tool`. If either tool is missing or lacks
`rv64_entry_checks`, run `cargo build --locked --bin olangc --bin ocorec`
from the current checkout and add
`--olangc target/debug/olangc --ocorec target/debug/ocorec`.

Require exit 0, `REPLAYED` and no failures in `PAIR/pair.json`
(`ostadix.rv64-jump-pair/v1`). Keep the whole directory. Each unit under
`setjmp/` and `__longjmp/` retains the recipe, command logs,
`unit/report.json`, `unit/machine-unit.json` and `replay.json`. Read
`verification` in the pair report for the three save transfers, their
candidate entry checks and the restored continuation. The GNU option
adds the compiler's object comparison. The independent replay checks
the selected structure. This workflow executes no target code and leaves
linkage, unwind, provider and native admission open.

### Compare the typed RV64 restore with the original GNU object

Use the original `jump-asm.json` and the corresponding syntax inspection.
Retain the configured and reassembled object files. Set `CAPTURE_SHA256`
and `SYNTAX_SHA256` from the independent records you kept at capture and
inspection time. Both object options are required together. The original
recipe without these options remains available.

```sh
capture="$RUN/glibc-jump-asm/jump-asm.json"
inspection="$RUN/glibc-jump-syntax"
owner="$inspection/riscv64-lp64d/__longjmp"
recipe="$RUN/rv64-compare.json"
unit="$RUN/rv64-compare"
o tool glibc-jump-rv64-recipe --syntax "$inspection/syntax.json" \
  --syntax-sha256 "$SYNTAX_SHA256" --jump-asm "$capture" \
  --jump-asm-sha256 "$CAPTURE_SHA256" --output "$recipe"
o tool olangc "$recipe" --native-runtime --native-isa riscv64 \
  --native-runtime-output machine-unit --native-runtime-source "$owner" -o "$unit"
```

Check `gnu_rv64_object` in `$unit/report.json` and use the replay command
above with the new selection digest. The comparison binds the held object,
symbol table and function index. The [driver run](../validation/rv64-restore-object-driver-20270101.json)
matched 29 instructions, including six compressed instructions, against
144 lifted operations. The 104 function bytes start two bytes into
`.text`. The leading alignment relocation remains a layout obligation.
The machine-unit artifact was byte-identical with and without comparison.
No supplied object is linked, executed or embedded in that artifact.

The [independent object checks](../validation/rv64-restore-object-binding-20270101.json)
also cover altered instructions and source records. With the original
guest report and digest exported as in the RV64 observation instructions,
run both opt-in tests and require two passes.

```sh
cargo test --locked --bin olangc gnu_rv64_original -- --ignored --nocapture
```

The GNU unwind bytes change the canonical frame address register to the
stack pointer without first defining an offset. The diagnostic leaves
`established_cfa_offset` null. The strict decoder still rejects this
initial rule. Final linked addresses, live stack transfer, unwinding and
provider behavior remain unqualified.

The [paired CLI and MCP runs](../validation/glibc-jump-object-interfaces-20270101.json)
cover both the RV64 comparison and the AArch64 ZA guest. For the latter,
use `o tool glibc-jump-sme --jump-asm "$capture" --output "$SME_OUT"` with a
fresh destination and the emulator prerequisites above. The compiler guide
lists the matching `o_cli` argument arrays.

### Inspect the three RV64 save entries

Use the same capture, inspection directory and trusted syntax digest as above.
The save recipe selects a separate GNU assembly profile so it can retain a
named jump and a fallthrough across alignment. Choose fresh output paths.

```sh
owner="$inspection/riscv64-lp64d/setjmp"
recipe="$RUN/rv64-save.json"
unit="$RUN/rv64-save"
o tool glibc-jump-rv64-save-recipe --syntax "$inspection/syntax.json" \
  --syntax-sha256 "$SYNTAX_SHA256" --output "$recipe"
o tool olangc "$recipe" --native-runtime --native-isa riscv64 \
  --native-runtime-output machine-unit --native-runtime-source "$owner" -o "$unit"
jq '.verification.unresolved_rv64_transfers' "$unit/report.json"
```

The [paired CLI and MCP runs](../validation/glibc-jump-save-interfaces-20270101.json)
reconstructed all 165 records, six symbols and three bodies. The bodies contain
134 lifted operations and three pending transfers. The preprocessor marker at
record 157 stays in the unit. Replay the selection with `ocorec` as above.

| Source record | Entry | Effect and remaining destination |
|---|---|---|
| 115 | `_setjmp` | Set `a1` to zero and jump to `__GI___sigsetjmp` |
| 123 | `setjmp` | Set `a1` to one and fall through across `.align 2` to `__sigsetjmp` |
| 158 | `__sigsetjmp` | Store the saved registers and jump to external `__sigjmp_save` |

Use the symbol name when comparing the entries. A C header macro can select
a different entry. The structural report leaves the alias, padding, ABI and
external provider unresolved. It grants no execution authority.

To check the registers and saved bytes independently, install the GNU RV64
cross tools, LLD and QEMU user listed above. The probe links a recording
function for `__sigjmp_save`. Keep the resulting `reference.json`, its
companions and its SHA-256. Supply that digest as `SAVE_SHA256` for replay.

```sh
o tool glibc-jump-rv64-save --jump-asm "$capture" --output "$RUN/save-guest"
OCORE_RV64_SAVE_REPORT="$RUN/save-guest/reference.json" \
OCORE_RV64_SAVE_SHA256="$SAVE_SHA256" \
  cargo test --locked -p ostadix-api --lib -- --ignored --exact \
  ocore::native_machine_asm_unit::rv64_save::inspect_rv64_glibc_setjmp --nocapture
```

Require one passing replay. The [GNU guest results](../validation/rv64-setjmp-20270101.json)
include 70 original observations and 420 observations from six source changes
under BFD and LLD. Callers that skip a changed instruction can preserve the
same output. The checks retain both those rows and the rows that changed.
They cover the register save and transfer to the recorder. Signal-mask
effects, real nonlocal control flow and whole-runtime equivalence remain open.
See `o guide compiler` or `o_guide` with topic `compiler` for the matching
agent calls.

### Compare the three save entries with the GNU object

Use both report digests to add the held `setjmp.os` to the comparison.
The recipe selects `_setjmp` in the symbol table. The compiler checks the
other definitions, aliases and external reference against the full unit.

```sh
recipe="$RUN/rv64-save-compare.json"
unit="$RUN/rv64-save-compare"
o tool glibc-jump-rv64-save-recipe --syntax "$inspection/syntax.json" \
  --syntax-sha256 "$SYNTAX_SHA256" --jump-asm "$capture" \
  --jump-asm-sha256 "$CAPTURE_SHA256" --output "$recipe"
o tool olangc "$recipe" --native-runtime --native-isa riscv64 \
  --native-runtime-output machine-unit \
  --native-runtime-source "$inspection/riscv64-lp64d/setjmp" -o "$unit"
jq '.gnu_rv64_object | {symbols, relocations, instructions: (.instructions | length)}' \
  "$unit/report.json"
```

The [compiler run](../validation/rv64-save-object-driver-20270101.json)
matched all 30 instructions and the three two-byte alignment slots in
112 bytes of `.text`. The five code relocations select three alignments,
a compressed jump to an alias and a tail jump to an external symbol.
The [object checks](../validation/rv64-save-object-binding-20270101.json)
also covered three frame descriptions and their nine relocations. The
initial frame offset remains unknown. The three transfers remain pending.
The [CLI and MCP results](../validation/glibc-jump-save-object-interfaces-20270101.json)
retain the same machine-unit bytes as the source-only recipe.

To rerun the save object test, keep the guest files and digest from the
previous step. Require one passing test.

```sh
OCORE_RV64_SAVE_REPORT="$RUN/save-guest/reference.json" \
OCORE_RV64_SAVE_SHA256="$SAVE_SHA256" \
  cargo test --locked --bin olangc gnu_rv64_original_save_object -- --ignored --nocapture
```

### Read the RV64 entry checks

```sh
jq '.verification | {rv64_entry_checks, unresolved_rv64_transfers}' "$unit/report.json"
```

For each jump or fallthrough, `symbol_path` lists the selected symbol IDs
in order. A candidate names a body in the configured source. Compare its
`missing` register views with the caller's declared outputs and preserved
registers. The caller's input list alone cannot establish that a value
reaches the next entry. The destination still needs a program counter
after linking. Check stack preservation and ordered memory separately.

In the [driver run](../validation/rv64-save-entry-driver-20270101.json),
records 115 and 123 both led to candidate body 2. All 28 non-PC inputs
were present on each path. Removing one guarantee at a time exposed that
specific missing input in 56 cases. Record 158 still names an undefined
symbol. Every transfer stays in `unresolved_rv64_transfers`.

A later GNU `.set` can assign a different destination after a jump has
already used the first value. The [independent review](../validation/rv64-save-entry-review-20270101.json)
caught both direct and transitive examples. A path through a reassigned
name now stops at `reassigned_alias`. No final binding is inferred from
the last assignment.

### Compare the selected RV64 save against the original

Use the GNU save unit and guest reference from the preceding steps.
Keep both directories intact on the same x86-64 Linux host. Supply the
digests recorded when those inputs were created and choose a fresh output
directory. The comparison uses the recorded assembler, BFD, LLD and QEMU
user tools. Run `o guide compiler` or request `o_guide` with
`{"topic":"compiler"}` for the corresponding MCP calls.

```sh
o tool glibc-jump-rv64-save-check \
  --selection SAVE_UNIT/selection.json --selection-sha256 SELECTION_SHA256 \
  --reference SAVE_GUEST/reference.json --reference-sha256 REFERENCE_SHA256 \
  --ocorec BIN/ocorec --output SAVE_CHECK
```

For MCP, call `o_cli` with `command` set to `glibc-jump-rv64-save-check`
and pass each option and value as separate entries in `args`. With
`background` enabled, retain the job ID and check the final exit code.
Require exit 0 and keep the digest printed for `SAVE_CHECK/report.json`.
Check for schema `ostadix.rv64-context-save-comparison/v1`, status `MATCH`
and an empty `failures` list.

The driver checks the earlier machine unit against a fresh replay before
comparing the diagnostic `ocorec --emit rv64-save` output. In the
[recorded comparison](../validation/rv64-save-selection-20270101.json),
the selected save matched the original 112 code bytes, 80 frame bytes,
81 architecture attribute bytes and 14 relocations after symbol resolution.
The first assembly attempt used a different default ISA revision. Passing
`-misa-spec=20191213` reproduced the captured attributes.

BFD and LLD each linked the original and selected objects separately.
Under QEMU user, all four images produced the same 35 records of 640 bytes
for three functions and two aliases. The recorder stands in for
`__sigjmp_save`. The live C handler remains unverified by this comparison.
The three transfers remain open in the machine unit. This result leaves
signal handling, unwind, native execution and runtime qualification open.

### Check where the RV64 save entries pass control to C

Use this check to trace a pending jump from the original assembly to the
definition of `__sigjmp_save` in glibc's `sigjmp.c`. It needs the
[`--gnu-objects` pair](#check-both-rv64-jump-units-and-their-replays)
and a matching `glibc-jumps --with-cross-unwind` capture. Keep both input
directories intact. Supply the SHA-256 values saved with the two reports.
Use x86-64 Linux, bubblewrap, the original LLVM parser and the matching
`olangc` and `ocorec` builds. Choose one command and a fresh directory.

```bash
o tool glibc-jump-rv64-edge \
  --pair PAIR/pair.json --pair-sha256 PAIR_SHA256 \
  --jumps CROSS_UNWIND/jumps.json --jumps-sha256 JUMPS_SHA256 --output EDGE
```

```bash
ostadix-mcp-client --background --cli glibc-jump-rv64-edge \
  --pair PAIR/pair.json --pair-sha256 PAIR_SHA256 \
  --jumps CROSS_UNWIND/jumps.json --jumps-sha256 JUMPS_SHA256 --output EDGE
```

The MCP call uses `o_cli` with the same argument array. Wait for the job
to finish. Both routes accept `--olangc PATH` and `--ocorec PATH`.
Look for exit 0 and `CHECKED` in `EDGE/edge.json`. A failure report keeps
the completed steps and their logs. The check reconstructs the save unit,
reimports the C body and compares the typed module and emitted bytes.

| Original entry | Value passed to C in x11 |
| --- | --- |
| `_setjmp` or `__GI__setjmp` | Zero |
| `setjmp` | One |
| `__sigsetjmp` or `__GI___sigsetjmp` | The caller's sign-extended 32-bit integer |

Read `edge.obligations` before using the result. For this profile x10 must
point to at least 344 writable bytes aligned to eight bytes. The caller
must supply the return address, stack and required platform state. Actual
symbol binding, layout, unwind and signal handling remain open. The
[static checks](../validation/rv64-save-edge-review-20270101.json) and
[CLI and MCP runs](../validation/rv64-save-edge-interfaces-20270101.json)
do not execute target code.

### Check the RV64 restore call and compare guest results

To check both directions without executing target code, add
`--with-restore` to either command above and choose a fresh output directory.

```bash
o tool glibc-jump-rv64-edge --pair PAIR/pair.json --pair-sha256 PAIR_SHA256 \
  --jumps CROSS_UNWIND/jumps.json --jumps-sha256 JUMPS_SHA256 \
  --with-restore --output BOTH_EDGES
```

In `BOTH_EDGES/edge.json`, require exit 0, `CHECKED` and both
`static_interface_checked` and `restore_interface_checked` set to true.
The check reimports the original `longjmp.c` and compares the 26 save
slots with the 26 restore loads. It checks how zero becomes one and how
negative integers keep their sign on the way into `__longjmp`.
See the [static review](../validation/rv64-restore-edge-review-20270101.json)
and [paired interface results](../validation/rv64-both-edges-interfaces-20270101.json).

To exercise the transfer under QEMU user, use the original trusted assembly
and cross-unwind captures in place on x86-64 Linux. Keep the same SDK,
GNU ld, LLD, QEMU user and helper paths. Pick one route and a new directory.

```bash
o tool glibc-jump-rv64-restore --jump-asm CAPTURE/jump-asm.json \
  --jumps CROSS_UNWIND/jumps.json --output RESTORE_GUEST
```

```bash
ostadix-mcp-client --background --cli glibc-jump-rv64-restore \
  --jump-asm CAPTURE/jump-asm.json --jumps CROSS_UNWIND/jumps.json \
  --output RESTORE_GUEST
```

Wait for exit 0 and `OBSERVED` in `RESTORE_GUEST/report.json`. Keep the
directory with all raw files. GCC, Clang and O-core each supply a C caller.
GNU assembly restores synthetic buffers to fixed guest labels. Inert
functions record unwind and signal calls. The
[guest run](../validation/rv64-longjmp-rv3-20270101.json) checked 6,720
rows across 84 images, including altered controls with expected differences.
The [CLI and MCP reports](../validation/rv64-restore-interfaces-20270101.json)
matched byte for byte. The
[independent replay](../validation/rv64-reciprocal-review-20270101.json)
also checked failure cases. Real stack unwinding, signal changes, a matched
live save, native execution and provider closure remain open in this test.

### Exercise a live RV64 save and restore pair

Use the same trusted, in-place assembly and cross-unwind reports as for
the restore guest. Keep the original toolchain and helper paths. Select
one route on x86-64 Linux and use a fresh directory for every invocation.

```sh
o tool glibc-jump-rv64-roundtrip --jump-asm CAPTURE/jump-asm.json \
  --jumps CROSS_UNWIND/jumps.json --output ROUNDTRIP_GUEST
```

```sh
ostadix-mcp-client --background --cli glibc-jump-rv64-roundtrip \
  --jump-asm CAPTURE/jump-asm.json --jumps CROSS_UNWIND/jumps.json \
  --output ROUNDTRIP_GUEST
```

Wait for exit 0 and `OBSERVED` in `ROUNDTRIP_GUEST/report.json`. Retain
the raw images, outputs and command logs. The assembly caller keeps its
frame live and records both returns. Each run uses the original GNU
save and restore assembly in a QEMU user guest. The experiment pairs
GCC, Clang and O-core builds of the two C helpers in all nine combinations.

The [recorded experiment](../validation/rv64-jmp-roundtrip-20270101.json)
checked 108,000 returns across 270 images. The 21,600 unmodified cases
are separate from the altered controls. The
[independent review](../validation/rv64-roundtrip-review-20270101.json)
and [CLI and MCP comparison](../validation/rv64-roundtrip-interfaces-20270101.json)
include the raw output checks. Signal and unwind helpers record calls
without performing the operations. The caller is assembly. Language-level
`returns_twice` handling, signal changes, native execution and provider
closure remain open.

### Compare the RV64 signal-mask save helper

Use the same checkout and retained tools for all three inputs. The assembly
report pins helper paths as well as their bytes. If you moved the checkout,
return to the original capture location or generate the reports again.
Use the five-unit capture from `o glibc-jumps --with-cross-unwind`,
described below under “Inspect the frame address on AArch64 and RV64GC”,
and the assembly and save guest directories above.

```sh
o tool glibc-jump-rv64-sigjmp --jumps "$RUN/cross-unwind/jumps.json" \
  --jump-asm "$capture" --reference "$RUN/save-guest/reference.json" \
  --output "$RUN/rv64-sigjmp"
```

Require exit 0, `OBSERVED` and no failures in `report.json`. The command
links the original GNU assembly to GCC, Clang and O-core diagnostic
builds of `sigjmp.c`. A recorder returns success or failure at
`__GI___sigprocmask`. The [CLI and MCP comparison](../validation/rv64-sigjmp-interfaces-20270101.json)
covered 84 images and 2,940 observations under RV64 QEMU user. The
[experiment record](../validation/rv64-sigjmp-20270101.json) includes
both C captures. Keep the raw results and 14 separate link controls. BFD rejected
the omission of `__stack_chk_fail_local` and LLD accepted it. No image
from that omission control ran. The experiment leaves real signal-mask
effects, provider closure and native execution unqualified.

### Compare glibc jump calls with recording functions

Use the two-action run without `--with-sigprocmask`, whether you ran it with
Python, `o glibc-jumps` or MCP. An exit of 1 from that probe is expected
only when `jumps.json` reports `BLOCKED`, `selected_units_readmitted` is
true and `failures` is empty. Keep the entire run in place. The comparison
reads its original files and executes new static images built from the
recorded objects. Use only a trusted local run and its exact tools manifest.

For the same diagnostic through MCP, use
`ostadix-mcp-client --background --cli glibc-jump-trace` with the same
arguments. Keep the job ID to read the result. For the Python entry
point, use `python3 -IBO tools/ocore-runtime/c-compiler/check_glibc_jumps.py`.

Run on x86-64 Linux with Python 3, bubblewrap, GNU readelf and GNU ld.bfd.
The tools manifest from `prepare_linux_tools.py` must still resolve its
Clang, LLD, compiler and QEMU user-mode binaries. Choose a new output
directory under an existing parent on a filesystem that allows execution.

```sh
o glibc-jump-trace \
  --jumps "$RUN/glibc-jumps/jumps.json" --tools "$TOOLS" \
  --output "$RUN/glibc-jump-traces"
```

Each image pairs the original `sigjmp.c` and `longjmp.c` objects from one
producer (GCC, Clang or O-core) with [recorders](glibc_jump_trace.c).
LLD links all three targets. GNU ld.bfd also links x86-64. The test runs
x86-64 natively and uses QEMU user mode for AArch64 and RV64GC. It checks
the original entry bindings, then replaces each weak alias separately
and all three together, in both link orders. Each image runs 105 calls
covering five entries, seven signed inputs and three mask-save outcomes.

Open `traces.json` to inspect the inputs, unresolved providers, link logs,
entry addresses and output hashes. Exit 0 requires `MATCHED`. On a
mismatch the failing image records the three-digit case, expected and
observed bytes, stderr and exit status. The digits index `entries`,
`values` and `modes` in that order. Each `.bin` stream contains ten
little-endian 32-bit words per completed case in `fields` order.
The sole expected target difference is the cancellation destination for
`__libc_longjmp` on x86-64. The other two targets alias that entry to
`__libc_siglongjmp`.

The [comparison record](../validation/glibc-jump-traces-20261231.json)
covers 11,340 observations across 108 manually linked images. The
recorders inspect arguments and call order, then exit. They never change
signal masks, unwind a stack or restore machine state. Provider closure,
CET enforcement and runtime qualification remain open. The portable CI
tests exercise the comparison logic without running these images.

### Add the Linux signal-mask provider

Use the same package directories and configured builds. Choose a fresh
output directory. This variant requests the original shared
`signal/sigprocmask.os` rule alongside both jump actions.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/probe_glibc_jumps.py \
  --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --with-sigprocmask --output "$RUN/glibc-jumps-signal"
```

The [additional source pins](glibc-sigprocmask.lock.json) identify the GCC
actions and inputs. All three x86-64 units passed independent readmission.
The three direct calls to `__GI___sigprocmask` resolve to the hidden
definition in this group. The probe checks the
`__sigprocmask` and `sigprocmask` entries and the thread-local address of
`__libc_errno`. O-core uses the explicit `linux-elf-static-nonpreemptive-v1`
TLS profile for these diagnostic objects. This profile requires a static
image and cannot establish dynamic loading behavior. Both
`__GI___pthread_sigmask` and `__libc_errno` still need providers, as do
`__longjmp`, `__longjmp_cancel` and `_longjmp_unwind`.

On AArch64 and RV64GC, GCC builds all three actions. Clang rejects the
`strtod` assembly label after its first use in the pinned glibc 2.39
headers. For each affected target `jumps.json` retains the first two
captures as `CAPTURED_ONLY`, identifies the failed third action and points
to the original log. The [three-action run](../validation/glibc-signal-actions-20261231.json)
remains `BLOCKED`. No target image was linked or run.

### Add glibc's thread-local errno storage

Pass `--with-errno` in place of `--with-sigprocmask` and supply a fresh
output directory. This selects both jump actions, the
[pinned original `csu/errno.os` rule](glibc-errno.lock.json) and the
signal-mask wrapper. All four actions are required in this mode.

In the [four-action run](../validation/glibc-errno-actions-20261231.json),
all four x86-64 units passed independent readmission. The wrapper and its
two aliases resolve `__libc_errno` to the same four-byte TLS storage as
`errno`. This adaptation from initial-exec to local-exec requires a static,
nonpreemptive image. The probe verifies the binding and object symbols.
It leaves TLS initialization and execution unqualified. Four declarations
still need providers, including `__GI___pthread_sigmask`.

GCC built all four original actions on AArch64 and RV64GC. On both,
Clang stopped at `errno.c` with the same `strtod` header error. The report
retains both prior captures and marks the later signal-mask action
`NOT_ATTEMPTED`. This run remains `BLOCKED` on all targets.

### Check TLS storage names on all three Linux targets

Use a trusted tools manifest from `prepare_linux_tools.py` with its matching
compiler and source inventory helper. The check needs Linux, bubblewrap,
GNU Make and GNU tar. It creates its own small C source archive in each
target directory. Choose a new output directory.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/check_tls_storage.py \
  --tools "$TOOLS" --output "$RUN/tls-storage"
```

Read `storage.json` for each target's Make capture, verified object and
independent readmission. The fixture gives a hidden alias to each of four
thread-local integers of 1, 2, 4 and 8 bytes. On AArch64 the assembler also
emits a local `$d` marker at the start of `.tbss`. It occupies zero bytes.
The compiler records it separately and still requires all eight source names.

The [LP64 fixture results](../validation/tls-mapping-20261231.json) cover
x86-64, AArch64 and RV64GC. The check does not link or execute a target
program. The original glibc header failures above remain open.

### Compare thread-local error handling

Use a trusted local four-action report from `o glibc-jumps --with-errno`.
Keep the whole run in place. On x86-64 Linux, run the following with the
same tools manifest and a new directory where you can execute binaries.
This check needs a static host C library and pthread support.

```sh
o glibc-jump-trace --with-errno \
  --jumps "$RUN/glibc-jumps-errno/jumps.json" --tools "$TOOLS" \
  --output "$RUN/glibc-errno-traces"
```

For either extended trace, use the same flag on the source and trace
commands. The three-action signal report has no trace mode. With MCP, pass
the trace arguments unchanged and choose a fresh output directory.

```sh
ostadix-mcp-client --background --cli glibc-jump-trace --with-errno \
  --jumps "$RUN/glibc-jumps-errno/jumps.json" --tools "$TOOLS" \
  --output "$RUN/glibc-errno-mcp"
```

Keep the job ID. Check its exit code and the new directory's
`traces.json` before using the results.

The check pairs each GCC, Clang and O-core storage object with each
signal-mask wrapper. Three threads call all three entry names. A test
provider supplies the return codes. The check reads both the original
error slot and a second slot before and after a thread barrier.
In the negative control, the linker redirects the wrapper to that
second slot. The [recorded comparison](../validation/glibc-errno-traces-20261231.json)
covers 252 observations for each of nine pairs and each redirected pair.
The host provides thread startup. This diagnostic does not establish
signal delivery, a complete libc link or cross-target behavior.

### Compare errno storage on three Linux targets

Use `--with-cross-errno` for both commands below. The source build needs
the same provider, archive directories and tools as the two-action build.
The trace also needs native x86-64 Linux, GNU ld, LLD, the cross sysroots
and QEMU user mode for AArch64 and RV64GC. To find the commands and
their agent equivalents, run `o guide compiler` or
`ostadix-mcp-client --find "glibc cross errno"`.

```sh
o glibc-jumps --with-cross-errno \
  --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --output "$RUN/cross-errno"
```

The source build exits 1 with `BLOCKED` while the original routines still
need external providers. Before tracing, check that `jumps.json` reports
`selected_units_readmitted: true`, an empty `failures` array and
`SELECTED_UNITS_READMITTED` for each target. Keep the trusted local
build tree and the exact tools manifest. Choose a new directory for
each trace.

```sh
o glibc-jump-trace --with-cross-errno \
  --jumps "$RUN/cross-errno/jumps.json" --tools "$TOOLS" \
  --output "$RUN/cross-errno-traces"
```

For a background job, keep the job ID and check its exit code before
reading `traces.json`.

```sh
ostadix-mcp-client --background --cli glibc-jump-trace --with-cross-errno \
  --jumps "$RUN/cross-errno/jumps.json" --tools "$TOOLS" \
  --output "$RUN/cross-errno-agent"
```

All four source files and GCC actions remain unchanged. For the two
cross-target Clang actions that compile `sigprocmask.c` and `errno.c`,
a [pinned include](glibc-early-strtod.lock.json) brings glibc's own
`strtod` declarations ahead of the inline `atof` definition. The checks
bind the extra file to those actions and verify the original dependencies
separately. The older `--with-errno` profile preserves both cross-target
frontend failures.

The [recorded comparison](../validation/glibc-cross-errno-traces-20261231.json)
matched all 13,608 records from 54 static test images. Redirecting
`__libc_errno` changed exactly 4,860 records. Only x86-64 ran on hardware.
The test supplies an inert signal-mask provider. Real signal delivery,
TLS lifecycle and a complete runtime link remain open.

### Add the original jump cleanup wrapper

Use the same tools, packages and provider inputs with `--with-unwind`
and a new output directory. This option includes the signal-mask and
errno actions and adds the original
[`setjmp/jmp-unwind.os` rule](glibc-jmp-unwind.lock.json).

```sh
o glibc-jumps --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --with-unwind --output "$RUN/glibc-jumps-unwind"
```

The [five-action run](../validation/glibc-jump-unwind-actions-20261231.json)
checks the original Make commands and objects. For the Clang replay of
`jmp-unwind.c`, the probe spells the forced include of `libc-modules.h`
relative to the compile directory and verifies that it resolves to the
same generated file. This keeps Clang's inline assembly source location
stable across different build directory lengths.

On x86-64 all five source units passed independent readmission. The two
restore routines and their three aliases resolve `_longjmp_unwind`. This
wrapper passes the original environment and the sampled stack pointer
to `__GI___pthread_cleanup_upto`, which still needs a provider. The other
unresolved declarations are `__GI___pthread_sigmask`, `__longjmp` and
`__longjmp_cancel`. No stack transfer or cleanup callback ran in this probe.

On both AArch64 and RV64GC, GCC built the five original actions. Clang
captured the first two and stopped at `jmp-unwind.c` on the glibc 2.39
`strtod` declaration. The report keeps the two later actions, `errno.c`
and `sigprocmask.c`, marked `NOT_ATTEMPTED`. All targets remain `BLOCKED`.

### Compare the x86-64 stack pointer at cleanup

Keep the trusted local five-action build and its exact tools manifest.
On native x86-64 Linux, use GNU `as`, `ld.bfd`, `readelf`, bubblewrap and
the pinned LLD. The command builds and runs 22 freestanding static images.

```sh
o glibc-jump-trace --with-unwind \
  --jumps "$RUN/glibc-jumps-unwind/jumps.json" --tools "$TOOLS" \
  --output "$RUN/glibc-unwind-traces"
```

Each linker pairs the GCC, Clang and O-core versions of `_longjmp_unwind`
with an inert recorder for `__GI___pthread_cleanup_upto`. For incoming
stack pointer `S`, the recorder expects a stack argument of `S - 8`,
entry stack pointer `S`, the original return address, restored frame
pointer and unchanged environment. A regular call can pass the right
argument while changing the stack and return address. One control tests
exactly that case. Seven others change the environment pointer, stack
argument, saved mask, saved flag, frame, cleanup count or use the ignored
integer argument.

Inspect `traces.json` and the per-image binary outputs. The
[recorded comparison](../validation/glibc-unwind-traces-20261231.json)
covers 63 inputs per image, 378 matching observations and 1,008 detected
differences. No thread cleanup, signal operation or nonlocal transfer runs.
This test leaves provider closure and cross-target execution open.

### Inspect the frame address on AArch64 and RV64GC

O-core now recognizes a depth-zero `llvm.frameaddress.p0` when the
function forwards it to a hidden sibling in one fixed frame. The sibling
receives the original first argument. For incoming stack pointer `S`,
it receives `S - 16` as the second argument on AArch64 and `S` on RV64GC.
The transfer restores the caller's stack pointer, frame pointer and
return address. Other frame depths and ordinary calls remain unsupported
in this path.

Run the synthetic ELF and unwind checks with the LLVM 22 test environment
and a freshly built `ocorec`.

```sh
python3 -B -m unittest -v tests.test_ocore_llvm_protection_inventory \
  tests.test_ocore_native_frame_address
```

The [original-source comparison](../validation/frame-address-20261231.json)
used glibc's unchanged `sysdeps/nptl/jmp-unwind.c`. For this separate
diagnostic build Clang read the original `strtod` declarations before
the inline `atof` definition. The five-action probe above still records
its unmodified frontend failure. GNU ld and LLD linked the GCC, Clang
and O-core objects to an inert recorder. In QEMU user mode all 1,512
observations across 18 images matched the target's frame contract.
Thirty altered images produced 2,520 expected differences. The recorder
does not dereference the frame address or perform live cleanup. Provider
closure and hardware execution remain open. The [full Lua and chibicc
inventory](../validation/frame-address-inventory-20261231.json) records
the other compiler checks and remaining admission failures.

### Compare the unwind wrapper on three Linux targets

Use `--with-cross-unwind` to check the frame address that glibc passes
to its cleanup function. This adds `jmp-unwind.c` to the four sources
in the cross-errno build. Use the same prerequisites and new output
directories. Keep the original archives, tools and build tree available.

```sh
o glibc-jumps --with-cross-unwind \
  --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --output "$RUN/cross-unwind"
```

The [source run](../validation/glibc-cross-unwind-actions-20261231.json)
reproduced all 15 selected objects. GCC used the upstream build actions.
On both cross targets, Clang read glibc's own `strtod` declarations
before compiling `jmp-unwind.c`, `errno.c` and `sigprocmask.c`. The hidden
cleanup function still needs a provider. Expect exit 1 and `BLOCKED`.
Continue only if `jumps.json` shows `selected_units_readmitted: true`,
no failures and `SELECTED_UNITS_READMITTED` on every target.

```sh
o glibc-jump-trace --with-cross-unwind \
  --jumps "$RUN/cross-unwind/jumps.json" --tools "$TOOLS" \
  --output "$RUN/cross-unwind-traces"
```

Agents can discover both commands with
`ostadix-mcp-client --find "glibc cross unwind"`. To run either as a
background job, replace the leading `o` with
`ostadix-mcp-client --background --cli`. Keep each job ID and check its
exit code. A successful trace exits 0 and writes `MATCHED` in `traces.json`.

The [trace comparison](../validation/glibc-cross-unwind-traces-20261231.json)
used native x86-64 Linux and QEMU user mode for AArch64 and RV64GC.
The guest recorder starts on a dedicated 4 KiB stack at a checked
address in the linked image. This makes each saved stack pointer
predictable before execution. Across the three targets, 1,890 records
matched the expected frame and argument values and 3,528 records from
altered images showed the expected differences. The recorder returns
without running a cleanup callback or transferring to a live handler.

### Check the x86-64 rotate used by thread cleanup

The original glibc cleanup routine rotates a saved 64-bit word right by
17 before combining it with a thread value. The LLVM importer recognizes
the exact register instruction and its constraints. It freezes the input
once, shifts that same word right by 17 and left by 47, then combines the
two results with a bitwise OR. The separate pointer operation rotates left.
The source inventory and native verifier check the operand types, shift
counts, direction and data flow.

To reproduce the compiler test on x86-64 Linux, build `ocorec` and use
Clang and LLD 22.1.6. Set `OCORE_TEST_LLVM_LIBRARY` to the LLVM parser
library, `OCORE_TEST_LLVM_SHA256` to its trusted digest and
`OCORE_TEST_LLVM22_BIN` to the directory containing `clang` and `ld.lld`.
Run from the repository root.

```sh
cargo build --locked --bin ocorec
OCOREC="$PWD/target/debug/ocorec" OCORE_TEST_REQUIRE_ALL_ISAS=1 \
  OCORE_TEST_CLANG22="$OCORE_TEST_LLVM22_BIN/clang" \
  python3 -B -m unittest -v tests.test_ocore_llvm_pointer_rotate
```

The [native comparison](../validation/scalar-rotate-20261231.json)
matched Clang on 1,159 words for each rotation. It checked the output,
the direction flag, MXCSR and x87 state. Changing the rotate count to 18
produced the expected different trace.

A separate six-file diagnostic added glibc 2.43
`nptl/pthread_cleanup_upto.c` to the five original x86-64 sources above.
At that checkpoint five units lowered. The cleanup unit passed the rotate check, then its
indirect call stopped import under `sspstrong`. The diagnostic produced
no cleanup object. The callback results below use the same six inputs.
The native comparison covers only x86-64.

### Check pointer loads and stores through x86-64 FS

The cleanup routine reads and updates a pointer in the thread's record.
With `--tls-profile linux-elf-static-nonpreemptive-v1`, O-core accepts
ordinary pointers as data at fixed, aligned LLVM address space 257
locations on x86-64 Linux. The verifier checks each read and write
against the ordered instructions. The object records its unresolved
thread context in `ocore.x86-fs-thread-context/v2`. This path excludes
TLS globals and the Linux syscall profile. The existing integer-only
reads still use v1 without the TLS profile.

Use the LLVM setup above on native x86-64 Linux with `arch_prctl` available.

```bash
OCOREC="$PWD/target/debug/ocorec" OCORE_TEST_REQUIRE_ALL_ISAS=1 \
  OCORE_TEST_CLANG22="$OCORE_TEST_LLVM22_BIN/clang" \
  python3 -B -m unittest -v tests.test_ocore_llvm_fs_access_execution
```

Each freestanding child checks that FS starts empty and sets it to a
private array. The [recorded comparison](../validation/x86-fs-pointer-20261231.json)
covers six inputs per image. Clang and O-core agree both at the original
write offset of 760 and when the write moves to 752. The change alters
the observed bytes as expected. Live thread state, glibc cleanup and
cross-ISA behavior remain unverified by this test.

### Check the Linux thread pointer on AArch64 and RV64GC

A cleanup routine can read the current thread register without naming
a TLS symbol. Under `--tls-profile linux-elf-static-nonpreemptive-v1`,
O-core accepts one such read as the first instruction of the entry
block. On AArch64, `llvm.thread.pointer.p0()` produces a pointer in
address space zero from `TPIDR_EL0`. On RV64GC the LLVM intrinsic
`llvm.read_register.i64` must name `tp` through the module's register
metadata. The read produces an integer and preserves the original
conversion to a pointer. Both checks use the original Linux target,
data layout, CPU and features.

The verification receipt and the ELF note in `.note.ocore.platform`
record the register, intrinsic, result and location under
`ocore.linux-thread-pointer/v1`. A matching user process must initialize
the register and the storage it addresses. A file with no undefined
symbols can still need that provider.

At the [thread-pointer checkpoint](../validation/glibc-thread-pointer-review-20261231.json),
ten of twelve original glibc units reproduced their objects. Both
`pthread_cleanup_upto.c` imports reached the protected indirect call
and stopped there.

To repeat the [guest tests](../validation/thread-pointer-guests-20261231.json),
build `ocorec`, use the LLVM 22 test environment and make Clang, LLD,
`qemu-aarch64` and `qemu-riscv64` available. Set
`OCORE_TEST_THREAD_POINTER_DIR` to keep the inputs, images and output.

```sh
python3 -B -m unittest -v tests.test_ocore_llvm_thread_pointer \
  tests.test_ocore_thread_pointer_contract tests.test_ocore_native_thread_pointer
```

Each guest switches among four copies of a static TLS image. The checks
predict all 128 bytes per call, including the 16-byte AArch64 bias for
the local-exec addresses. Clang, assembly and O-core agreed on 120
observations in QEMU user mode. Five altered implementations produced
200 expected differences. The test does not start a libc thread, run
cleanup handlers or qualify a runtime. The [original Lua and chibicc
inventory](../validation/thread-pointer-inventory-20261231.json) tracks
the separate source checks.

### Inspect a cleanup callback on AArch64 and RV64GC

The glibc cleanup loop loads a function pointer and its argument from
the current record, calls the function and then reads the next link.
O-core checks that order and records the callback site, calling convention
and Linux thread register in the diagnostic object. A caller must supply
the thread context. A record load alone cannot establish which functions
the program might call.

The [glibc 2.39 review](../validation/glibc-linux-record-callback-review-20261231.json)
reproduced all twelve individual objects across the two targets. Two were
cleanup diagnostics. The other ten matched the previous compiler byte for
byte. The final verifier rejected 56 altered inputs, including removal of
both the stack protector and callback evidence, and an empty call-target
constraint. The [Lua and chibicc inventory](../validation/linux-callback-inventory-20261231.json)
tracks the separate whole-source checks. Dynamic callback targets, TLS
and platform providers remain open.

With the LLVM 22 test environment and a matching `ocorec`, run

```sh
python3 -B -m unittest -v tests.test_ocore_llvm_linux_record_callback \
  tests.test_ocore_native_linux_record_callback tests.test_ocore_native_record_callback
```

### Inspect a protected x86-64 cleanup callback

The [six-action glibc 2.43 replay](../validation/record-callback-20261231.json)
produced six verified modules and reproduced all six object files.
Five units passed symbol closure. The sixth, `pthread_cleanup_upto.c`,
calls a function pointer loaded from a linked record. No undefined ELF
symbol identifies that target. The source build exits with status 1 and
reports the unresolved callback.

O-core checks the protected loop, the callback's single pointer argument,
and the load of the next record **after** the call. A callback can change
the chain. The x86-64 Linux profile requires a tracked call and a target
with an `ENDBR64` entry. The verification receipt and ELF note both retain
`ocore.x86-record-callback/v1`, including any thread-context requirement.
A loop without FS accesses still needs its callback provider.

With the LLVM setup above, run the source checks and verify that requests
for complete artifacts fail while those targets remain unresolved.

```bash
cargo build --locked --bin ocorec --bin olangc
OCOREC="$PWD/target/debug/ocorec" OLANGC="$PWD/target/debug/olangc" \
  python3 -B -m unittest -v tests.test_ocore_llvm_protection_inventory \
  tests.test_ocore_native_record_callback
```

These checks inspect the compiled objects. Live thread cleanup, CET
enforcement, stack unwinding and cross-ISA execution remain open.

### Replay all six glibc build actions

Use the same provider inputs and tools as the five-action run. The
`--with-cleanup` option adds the original
[`nptl/pthread_cleanup_upto.os` rule](glibc-pthread-cleanup.lock.json).
Choose a new output directory for each run.

```sh
o glibc-jumps --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --with-cleanup --output "$RUN/glibc-jumps-cleanup"
```

The [recorded replay](../validation/glibc-jump-cleanup-actions-20261231.json)
exits with status 1. Inspect `jumps.json` for the result on each target.

* On x86-64, the probe reimports all six original LLVM inputs and checks
  each emitted object byte for byte. Five units pass group admission.
  The sixth is a `VERIFIED_EMITTED_DIAGNOSTIC`. Its three verification
  receipts agree on the unresolved callback and FS requirements.
  `DYNAMIC_CALLBACK_BLOCKED` keeps this object out of symbol resolution.
* On AArch64 and RV64GC, GCC builds all six actions. The Clang replay
  captures two and stops in `jmp-unwind.c` at the glibc 2.39 `strtod`
  declaration. Both `FRONTEND_BLOCKED` reports mark `errno.c`,
  `sigprocmask.c` and `pthread_cleanup_upto.c` as `NOT_ATTEMPTED`.

The probe performs no link or execution. Keep the run directory and
matching tool manifest together for independent checks.

### Trace the x86-64 callback loop

Use the six-action `jumps.json` and its original tools. The trace checks
the five admitted units and reproduces the sixth diagnostic object before
linking it with test callbacks. It runs static images on native x86-64
Linux with a private FS area. It requires `arch_prctl`, GNU as, ld.bfd,
objdump, readelf, the pinned LLD and bubblewrap.

Choose one of these commands and a fresh output directory.

```sh
o glibc-jump-trace --with-cleanup --jumps "$RUN/glibc-jumps-cleanup/jumps.json" \
  --tools "$TOOLS" --output "$RUN/cleanup-trace"
```

```sh
ostadix-mcp-client --background --cli glibc-jump-trace --with-cleanup \
  --jumps "$RUN/glibc-jumps-cleanup/jumps.json" --tools "$TOOLS" \
  --output "$RUN/cleanup-trace"
```

Keep the MCP job ID. After completion inspect `traces.json` in the output
directory. The [native run](../validation/x86-glibc-cleanup-20261231.json)
matched 912 records across GCC, Clang and O-core. The active callbacks
changed 168 visit sequences. They exercised changes to the next record,
target, guard and published head. A stale read would change the result.
`MATCHED` covers these controlled calls only. The source report retains
its unresolved providers and both cross-target failures.

### Trace cleanup callbacks on three Linux targets

Add `pthread_cleanup_upto.c` to the five sources in the cross-unwind
build. Keep the same prerequisites and use a fresh output directory for
each step. Choose the CLI or MCP for each command. For the MCP client,
replace the initial `o` with `ostadix-mcp-client --background --cli`.
Save the job ID and wait for the source job before running the trace.
The compiler guide includes the equivalent `o_cli` argument arrays.

```sh
o glibc-jumps --with-cross-cleanup \
  --provider "$RUN/atexit-coherent/provider.json" --tools "$TOOLS" \
  --host-archives "$HOST_PACKAGE_DIR" --cross-archives "$CROSS_PACKAGE_DIR" \
  --output "$RUN/cross-cleanup"
```

The [source check](../validation/glibc-cross-cleanup-actions-20261231.json)
exits 1 with `BLOCKED` because the callback targets remain unresolved.
Inspect `jumps.json`. Continue only when there are no failures,
`selected_units_readmitted` is false and each target reports
`DYNAMIC_CALLBACK_BLOCKED`. Each target must have five `UNIT_READMITTED`
entries and one `VERIFIED_EMITTED_DIAGNOSTIC` for `pthread_cleanup_upto`.

```sh
o glibc-jump-trace --with-cross-cleanup \
  --jumps "$RUN/cross-cleanup/jumps.json" --tools "$TOOLS" \
  --output "$RUN/cross-cleanup-traces"
```

The [trace](../validation/glibc-cross-cleanup-traces-20261231.json)
compares the original GCC, Clang and O-core objects with controlled
callbacks. On native x86-64 Linux and in QEMU user mode for AArch64 and
RV64GC, 48 diagnostic links produced 3,648 matching records and 5,760
visits. The controls changed 636 visit sequences. CLI and MCP runs
produced identical bytes in all 51 output streams. A `MATCHED` trace
leaves thread setup, real callback targets and provider closure open.

### Inspect a versioned glibc function

The shared glibc build exports two versions of `pthread_sigmask`. The
default name ends in `@@GLIBC_2.32`. The compatibility name uses a
single `@` and a target-specific version. Both names must have the
same address, size and type as the original hidden function.

The [original-source checks](../validation/glibc-symbol-versions-20261231.json)
cover both GNU and Clang objects on x86-64, AArch64 and RV64GC.
O-core imports the ordered pair of `.symver` directives and checks the
alias chain against the original LLVM module. The earlier build stopped
at protected stack storage. The [new compiler review](../validation/glibc-pthread-sigmask-review-20261231.json)
checks the full original function and both versions in each diagnostic
object. Linking still requires verified providers.

The function makes a private copy of the signal set when it needs to
clear glibc's two internal signals. The compiler checks the copy, pointer
choice, register assignments and error return. It keeps the original
32-bit operands on x86-64. The RV64 source lists the first Linux argument
last, so the importer uses the register constraints to put the arguments
in Linux order. The independent reader checks the original order too.
The object records the stack guard and the Linux system call together.

With the LLVM 22 test environment, run

```sh
python3 -B -m unittest -v tests.test_ocore_llvm_symbol_versions
python3 -B -m unittest -v tests.test_ocore_llvm_sigmask_inventory tests.test_ocore_native_sigmask
cargo test --locked --bin olangc -- module_symbol_inventory
```

GCC, Clang and O-core agreed on each target. The native x86-64 host
retained signals 61 through 64 in the signal mask. QEMU user mode on
AArch64 and RV64GC cleared those bits, including in direct kernel probes.
Cross-target equivalence remains unconfirmed. See the separate Lua and
chibicc inventories for the [symbol version](../validation/symbol-versions-inventory-20261231.json)
and [signal mask](../validation/signal-mask-inventory-20261231.json) changes.

### Check protected stack storage

The shared glibc build of `signal/sighold.c` allocates a 128-byte signal
set. O-core can now emit a diagnostic object for a protected function
with one fixed entry allocation and matching lifetime markers. It saves
the Linux guard on entry and checks it before returning. On x86-64 it
reads the guard at `FS:40`. AArch64 and RV64GC load `__stack_chk_guard`
through the global offset table.

With the LLVM 22 test environment, run

```sh
python3 -B -m unittest -v tests.test_ocore_llvm_fixed_stack_guard tests.test_ocore_native_fixed_stack_guard
```

The [independent review](../validation/glibc-stack-guard-review-20261231.json)
records all three original inputs, object digests and 171 altered inputs
rejected by each verifier. Both IR and object completion still require
verified guard and failure providers. The
[Lua and chibicc inventory](../validation/stack-guard-inventory-20261231.json)
tracks the separate whole-source checks.

### Trace glibc sighold on three Linux targets

Start on x86-64 Linux with the glibc provider, SDKs and source packages
from the cross-cleanup build above. Capture uses bubblewrap, Make and GNU
readelf. Tracing also needs both linkers and QEMU user mode for AArch64
and RV64GC. Use a fresh directory for each output.

```sh
o glibc-sighold --provider "$RUN/atexit-coherent/provider.json" \
  --tools "$TOOLS" --host-archives "$HOST_PACKAGE_DIR" \
  --cross-archives "$CROSS_PACKAGE_DIR" --output "$RUN/hold"
```

The [source check](../validation/glibc-sighold-capture-20261231.json)
runs the original GCC actions and a separate Clang and O-core build of
`signal/sighold.c`. Exit 1 means the build is blocked. Inspect the new
`hold/sighold.json`. Continue only if `failures` is empty and all three
lanes report `STACK_GUARD_BLOCKED` with a `VERIFIED_EMITTED_DIAGNOSTIC`
object. A lane marked `IMPORT_BLOCKED` lacks that object. Exit 2 reports
an output, build or evidence error. Keep the capture directory intact.

```sh
o glibc-sighold-trace --sighold "$RUN/hold/sighold.json" \
  --tools "$TOOLS" --output "$RUN/hold-traces"
```

For MCP, replace the initial `o` in either command with
`ostadix-mcp-client --background --cli`. Keep the job ID and wait for
the capture to finish before tracing. Use `o guide compiler` or
`o_guide` with topic `compiler` for the paired calls.

Read `hold-traces/traces.json` for the [comparison](../validation/glibc-sighold-traces-20261231.json)
of GCC, Clang and O-core objects. The children use synthetic guards and
inert signal helpers. These checks cover the call sequence, the signal
set, return values and guard failure paths. They leave real signal
delivery and complete Linux provider support open.

### Compare the original glibc pthread_sigmask with direct Linux calls

Use the same trusted provider, tools and packages as for `sighold`. Run
`o capabilities "signal mask"` to find both commands. The first runs the
original GCC action for each target and builds the corresponding Clang
and O-core objects.

```sh
o glibc-pthread-sigmask --provider "$RUN/atexit-coherent/provider.json" \
  --tools "$TOOLS" --host-archives "$HOST_PACKAGE_DIR" \
  --cross-archives "$CROSS_PACKAGE_DIR" --output "$RUN/mask"
```

The [source check](../validation/glibc-pthread-sigmask-capture-20261231.json)
exits 1 while providers remain unresolved. Check
`mask/pthread-sigmask.json` before tracing. Require an empty `failures`
list and `SIGNAL_PROVIDERS_BLOCKED` with a `VERIFIED_EMITTED_DIAGNOSTIC`
object for every target. Keep that directory intact. Use a fresh output
directory and the same tools file for the comparison.

```sh
o glibc-pthread-sigmask-trace --pthread-sigmask "$RUN/mask/pthread-sigmask.json" \
  --tools "$TOOLS" --output "$RUN/mask-traces"
```

For MCP, start each command with `ostadix-mcp-client --background --cli`
in place of `o`. Wait for each job and inspect its exit code. The
[trace](../validation/glibc-pthread-sigmask-traces-20261231.json) changes
the mask in disposable single-threaded children. It does not deliver
signals. Exit 1 can mean either `FAILED` or `BLOCKED`. Read
`mask-traces/traces.json` for the differences and raw results. Here the
objects agree within each target, but direct Linux calls also show
different masks for signals 61 through 64 on native x86-64 and in QEMU
user mode. That leaves the cross-target comparison blocked.

### Compare the same signal-mask binaries in Linux guests

Keep the complete trusted source and user-mode trace directories above.
This separate check boots ordinary Linux under QEMU system emulation and
uses the **same static executables**. The guest has one CPU, 384 MiB of
RAM, no network interface and a new private result disk. Each diagnostic
has its own process. The diagnostics do not send test signals.

Use x86-64 Linux with Python 3.11 or later, GNU tar and Make, flex, bison,
bc, libc development headers and LLVM including Clang and LLD on PATH.
Keep the same PATH for both steps. The recorded build used LLVM
21.1.8 and both QEMU system emulators at 10.2.1. Set `LINUX_ARCHIVE` to the original
`linux_7.0.0.orig.tar.gz` from Ubuntu's `linux` 7.0.0-56.56 source
package. The builder checks the SHA-256 and uses unmodified Linux 7.0
with separate tiny configurations and two build jobs. Use an unused
build directory without whitespace. Set `OPENSBI` to the generic RV64
`fw_dynamic.bin` from OpenSBI 1.8.1 with SHA-256
`b296d711ecb879489689109c0fd7e0698b5b9550725b4e50fac456bbd3ecbcdf`.
The scripts install nothing.

```sh
o glibc-sigmask-kernels \
  --linux-archive "$LINUX_ARCHIVE" --output "$RUN/mask-kernels"
o glibc-sigmask-guests \
  --linux-archive "$LINUX_ARCHIVE" --kernels "$RUN/mask-kernels/kernels.json" \
  --traces "$RUN/mask-traces/traces.json" --opensbi "$OPENSBI" \
  --qemu-aarch64 "$(command -v qemu-system-aarch64)" \
  --qemu-riscv64 "$(command -v qemu-system-riscv64)" \
  --output "$RUN/mask-guests"
```

For MCP, replace the first `o` with `ostadix-mcp-client --background --cli`
in each command. Save the job IDs. Wait for a successful kernel build
before starting the guest comparison.

Inspect `mask-guests/system.json`, the serial logs and each child's raw
output. The [guest comparison](../validation/glibc-pthread-sigmask-system-20270101.json)
uses the retained native x86-64 reference and the same absolute Linux
oracle for all three targets. A match covers only these diagnostic images
and inputs. The QEMU user-mode differences, production providers and
whole-runtime qualification remain separate.

### Reproduce the original GCC assembly

Use the retained three-target `provider.json` from the coherent RAM
probe. The original sources, configured builds, compilers, tool manifests
and helper files must still match their recorded identities. This Linux
diagnostic uses bubblewrap and trusted local input. Choose a new directory
outside the provider results.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/probe_gcc_pipe.py \
  --provider "$RUN/atexit-coherent/provider.json" --output "$RUN/gcc-pipes"
```

The checker reconstructs the original GCC invocation from the build
records and repeats it. It asks GCC for the selected `cc1` and GNU
assembler arguments using `-###`, checks the exact plan and tools,
then captures the assembly twice in fresh copies. Each assembly stream
goes to the assembler on stdin. The resulting object and dependency file
must match the original GCC files byte for byte.

Inspect `pipes.json` for each target's commands, files and status.
`GCC_PIPES_REPRODUCED` covers only this capture. The
[recorded replays](../validation/gcc-pipes-20261231.json) retain the
AArch64 and RV64GC Clang failures. The GCC assembly still needs a
registered producer, complete import and verification before it can
contribute to a runtime artifact.

### Check AArch64 and RV64GC instruction spellings

Use `check_gcc_spelling.py` in the same checkout as the pipe probe.
Keep both profiles' original reports, source trees, build directories
and tools available. With the same Linux and bubblewrap prerequisites,
the following check reassembles complete streams. It never runs target
machine code.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/check_gcc_spelling.py \
  "$DEFAULT/gcc-pipes/pipes.json" "$SIGNED/gcc-pipes/pipes.json"
```

For each report the checker verifies the three producer records and
compares two targets. On AArch64 it adds the optional `#` to integer
address offsets and a shift amount. On RV64GC it substitutes
`addiw rd, rs, 0` for `sext.w rd, rs`. Each individual substitution
and the combined substitutions must leave the entire GNU object
unchanged. Changing an offset, shift count or word extension must
change the object.

The [original assembly comparisons](../validation/gnu-operands-20261231.json)
separate those object checks from O-core's instruction results. O-core
reads the unmodified assembly with its original spans. A bare offset
must be a GNU integer, so `010` is eight. Register offsets and bare
relocations remain unsupported. The RV64GC operation takes the low
32 bits and sign-extends bit 31 into the destination. A write to the
stack pointer still requires a separate stack operation. None of
the six original assembly streams passed full unit admission.

### Check shifted AArch64 arithmetic

The original GCC output for both profiles contains `add x0,x5,x1,lsl 5`.
O-core now applies the shift at the W or X register width before ADD,
ADDS, SUB or SUBS. LSL and LSR zero-fill. ASR copies the sign bit.
The flag-setting forms compute NZCV from the shifted operand. The
reader and lifter still reject unsupported rotate, carry, stack
pointer, mixed-width and out-of-range forms.

```sh
cargo test --locked -p ostadix-api --lib shifted_
```

The [comparison record](../validation/aarch64-shift-20261231.json)
separates the original assembly inventory from two QEMU-user checks
of individual instructions. Each AArch64 stream went from 83 to 84
isolated instructions out of 143. All six units still fail admission.
The emulation checks compare registers and flags with the lifted
operations. They do not exercise a compiled glibc program.

To repeat the 34,560 Cortex-A53 comparisons on Linux, use Python 3.10
or newer, readable `/proc/cpuinfo`, the workspace Rust toolchain, GNU
`aarch64-linux-gnu-as` and `aarch64-linux-gnu-ld.bfd`, and
`qemu-aarch64` with the `cortex-a53` CPU. Run from the repository root.
Use a new directory for each capture. Keep it private because the report
includes host details and tool paths.

```sh
run=$(mktemp -d)
python3 -IBO tools/ocore-runtime/c-compiler/aarch64_shift_oracle.py \
  --output "$run/shift" > "$run/result.json"
cat "$run/result.json"
export OCORE_AARCH64_SHIFT_REPORT="$run/shift/report.json"
OCORE_AARCH64_SHIFT_REPORT_SHA256=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["sha256"])' < "$run/result.json")
export OCORE_AARCH64_SHIFT_REPORT_SHA256
cargo test --locked -p ostadix-api --lib -- --ignored --exact \
  ocore::native_machine_lift_aarch64::tests::shift_oracle::replay_pinned_aarch64_shift_observations
```

Expect `OBSERVED` and one passing test. The Python command assembles
1,728 instructions and compares 20 input states each against its own
arithmetic model. The Rust test checks the saved report and compares
the lifted operations with the same register and flag observations.
It reads the files beside the report and never runs the saved executable.

### Check conditional branches in the GCC captures

AArch64 accepts the same flag conditions with and without the dot in
`b.eq` and `beq`. RV64GC compares all 64 bits for signed and unsigned
branches. For example, `bgt a5,a4,.L33` selects `blt a4,a5,.L33`.
The reader preserves case in the destination and checks the lower-case
register spelling separately.

```sh
cargo test --locked -p ostadix-api --lib rv_ordered_branch
```

The [branch comparisons](../validation/ordered-branches-20261231.json)
record which source instructions changed and which remained unsupported.
The selected RV64GC branch bodies use an explicit leaf calling convention.
The execution results cover authored cases under user-mode emulation.
The complete original assembly streams still fail unit admission.

### Earlier results

The [six recorded probes](../validation/atexit-providers-20261231.json)
remain blocked. The x86-64 importer rejects a call in the protected
`__internal_atexit` body. On AArch64 and RV64GC, Clang rejects an
assembly label for `strtod` after its first use. The RV64GC GCC object
reports a 26-byte function where the linked library reports 20 bytes.
These checks establish neither linked code identity nor provider closure.

## Find the instructions blocking compiler output

Start with a finished `compare_linux.py` directory from the previous section.
Keep the trusted local source checkout, compiler report, tools and outputs at
the recorded paths. Choose a new directory for each inventory. With Cargo's
default target directory, run the following from the repository root.

```sh
cargo +1.97.1 build --locked -p ostadix-api --example ocore_cc1_inventory
python3 -IBO tools/ocore-runtime/c-compiler/inventory_generated.py \
  --comparison "$RUN/cc1/comparison.json" \
  --example target/debug/examples/ocore_cc1_inventory \
  --output "$RUN/assembly"
o runtime-report "$RUN/assembly" --assembly
o runtime-report "$RUN/assembly" --assembly --source parse.c --details
```

For an agent, use `o_cli` with the actual inventory directory in place of
`INVENTORY`. The local bridge resolves a relative path from the caller's
working directory.

```json
{"command":"runtime-report","args":["INVENTORY","--assembly","--source","parse.c","--json"]}
```

```sh
ostadix-mcp-client --compact --cli runtime-report "$RUN/assembly" --assembly --source parse.c --json
```

The inventory checks the retained compilation commands, source archive,
toolchain and both compiler builds for every host. Each of the three
compiler hosts emits **x86-64** assembly for all 50 C inputs, once with
the upstream compiler and once with its diagnostic counterpart. A complete
inventory covers 300 files. The reader retains each refusal in
`HOST/records.jsonl` with its original record ID, byte range and issue ID.
The viewer can read a copied inventory directory with its colocated ledgers.
It checks the recorded digests and never starts the commands they describe.

`--details` lists available names and the first byte range for every group.
`--source` matches a single original path such as `test/unicode.c`. The
comparison status and difference count always refer to **all** inputs.
A completed inventory can retain a failed comparison. A successful isolated
lift has no predecessor state, whole-function ABI, relocation or call-target
proof. The [recorded results](../validation/chibicc-assembly-20261231.json)
keep syntax, instruction probes and original runtime acceptance separate.

The [follow-up inventory](../validation/lua-reproduction-20261231.json)
tracks x86-64 register `NEG` in both character profiles. The operation
subtracts the original operand from zero at its declared width and updates
the arithmetic flags. Memory forms and stack-pointer writes remain unsupported.

### Inspect unresolved assembly symbols

Use `o runtime-report "$RUN/assembly" --assembly --source codegen.c --details`
to see the first occurrence of each address form. In JSON, read
`symbolic_references` and the per-host `symbolic_lift_unresolved` counts.
The same arguments work with `ostadix-mcp-client --compact --cli runtime-report`.
Version 1 inventories have no symbol records. The viewer reports that
information as unavailable.

Version 2 tracks the register destination, symbol spelling, original
instruction span and operand for each supported RIP-relative form.
`lea name(%rip), %rax` computes an address. In
`mov name@GOTPCREL(%rip), %rax` the address points to the global offset
table slot and the instruction reads eight bytes from it. The inventory
independently checks both forms against the saved assembly. The viewer
checks the saved records without reading external assembly paths.

These counts are **included in rejected instructions**. The
[measured references](../validation/symbols-and-jumps-20261231.json)
still need a verified layout, relocation and symbol binding before use.

### Compare symbolic operands with GNU assembler output

Use the trusted full comparison above, the reader from this checkout and
GNU `as` for x86-64. Use a new output directory. This diagnostic assembles
every unchanged stream, including files without selected symbolic operands.
Only run it on trusted inputs. An assembler can read other files.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/inventory_generated.py \
  --comparison "$RUN/cc1/comparison.json" \
  --example target/debug/examples/ocore_cc1_inventory \
  --reference-as "$(command -v as)" --output "$RUN/objects"
o runtime-report "$RUN/objects" --assembly --details
```

The comparison keeps local labels, disables relaxation and maps the
assembly directory to `.` for debug information. Each compiler host has
one directory per file. Inspect `listing`, `original.o`, `stderr` and
`references.json`. The last file identifies the selected source record,
symbol table index, instruction offset and relocation or resolved local
displacement. It also retains text relocations outside the selected forms.
The current profile covers simple ASCII symbol names. TLS offsets and the
Unicode symbol in `test/unicode.c` remain outside that selection.

Separately, the V6 x86-64 machine-body check reconstructs a lift from
configured assembly inside a complete structural unit. It joins each
reference to the selected body, symbol, operand and source span. The unit
report exposes `unresolved_x86_rip_references`. Standalone checks and
emission still reject unresolved references. The
[reference object comparison](../validation/assembly-objects-20261231.json)
uses GNU output and cannot qualify O-core emission or the full compiler
output path.

### Check the x86-64 stack operations

The V5 machine contract represents a constant change to the stack pointer
separately from an ordinary register write. It requires matching depths at
joins and loop backedges, restored depth before a near return, and an
ordered eight-byte load and pop at the return. This subset excludes CET,
CFI, dynamic stack adjustments, pops into memory or the stack pointer, and
callee cleanup. The structural verifier cannot establish memory validity
or authenticate a return address. Reading a saved typed unit also requires
reconstructing the operations from the selected source.

On native x86-64 Linux with Python 3.10 or newer and GNU `as`, `ld` and
`objdump`, first run the fixed hardware probe. It executes a locally built
static ELF and saves stack observations in a private directory. Keep the
raw files local. Replay the exact saved observations through the test model
of the lifted operations. The ordinary portable tests leave this separate
hardware check unrun.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/stack_oracle.py --output "$RUN/stack"
export OCORE_X86_STACK_REPORT="$(realpath "$RUN/stack/report.json")"
export OCORE_X86_STACK_REPORT_SHA256="$(sha256sum "$OCORE_X86_STACK_REPORT" | cut -d' ' -f1)"
cargo +1.97.1 test --locked -p ostadix-api --lib -- --ignored --exact \
  ocore::native_machine_lift_x86_64::tests::replay_pinned_x86_stack_observations
```

Check for `STACK_ORACLE_MATCH` and one passing Rust replay. A missing tool,
unsupported host, changed input, omitted observation or mismatch leaves this
check unmet. This run gives no hardware evidence for another ISA.

### Find functions that use a fixed stack frame

Run both profile checks against the same saved CC1 assembly inventory.
Keep the inventory, its comparison, all original assembly and the matching
source checkout together. Use a fresh output directory for each run.

```sh
cargo +1.97.1 build --locked -p ostadix-api --example ocore_cc1_frames
python3 -IBO tools/ocore-runtime/c-compiler/probe_frames.py \
  --inventory "$RUN/objects" --example target/debug/examples/ocore_cc1_frames \
  --output "$RUN/function-frames"
o runtime-report "$RUN/function-frames" --frames --details
o runtime-report "$RUN/function-frames" --frames --source codegen.c --function getTypeId
```

The filters use exact names. They keep the original comparison result.
For agents, call `o_cli` with `command` set to `runtime-report` and
`args` set to `["FRAME_DIR","--frames","--function","getTypeId","--json"]`.
Replace `FRAME_DIR` with the saved directory. The reader checks all
colocated request and result logs, including unselected functions.
It never opens the assembly or runs a recorded command.

Read `frames.json` for the original comparison verdict and both counts.
Each compiler host has a `records.jsonl` with source offsets, byte digests
and both results for every function. A range starts at the binding before
the CC1 section, type and label. It ends just before the next function or
at the end of the file. The probe retains every `.loc` within that range.
Earlier file declarations and data stay in the original inventory.

The V7 structural check follows the saved RBP, aligned static allocation,
temporary stack depth and bounded stores across control flow. It requires
an RSP restore from that frame, an RBP pop and a near return. It rejects
clobbered frame pointers, conflicting join depths, unknown write addresses
and stores over the saved frame pointer or return address. A symbolic
address still needs a separate relocation check and realization.

Both probes use a diagnostic SysV entry with RSP, RBP, the six integer
argument registers and PC initialized. They request RSP, RBP and RAX at
an ordinary return. The broad profile also requires thread-pointer and
floating-point environment support. The integer profile only probes
user-register state. Its successes cannot satisfy the broad profile.
No original function ABI, whole-file import, native execution or compiler
output routing follows from these [measurements](../validation/fixed-frames-20261231.json).

### Check local labels that share an instruction address

Use the GNU-enabled inventory from `inventory_generated.py`. Keep the
original assembly, listing, object and comparison files in place.

```sh
python3 -IB tools/ocore-runtime/c-compiler/check_local_labels.py \
  --inventory "$RUN/objects" --output "$RUN/labels"
```

Read `labels.json` for each group of local labels at the same offset,
intervening source locations and direct branches to those labels. The
checker compares symbol table entries and listing positions with the
original object bytes. `LABELS_RECORDED` covers the original objects only.

For supported x86-64 fixed frames the first label identifies the block.
Each additional private `.L` label keeps its source record and refers to
that block. A branch can use either spelling. Entry aliases, changes in
layout and unsupported control transfers still prevent reconstruction.
The leaf selector refuses frames with label aliases.

Some generated functions contain a second unconditional jump immediately
after the first. In a V7 frame, the reader can retain that second jump when
it has no label, no incoming edge and no other instructions in its block.
The preceding jump, following labeled block and target must be reachable.
The target must have a group of private labels. The check requires a
single function symbol without address references. An extra entry or an
unreachable register write still prevents reconstruction.

```sh
o runtime-report "$RUN/function-frames" --frames --function from_hex --details
ostadix-mcp-client --compact --cli runtime-report "$RUN/function-frames" --frames --function from_hex --json
```

Compare `isolated_x86_jumps` in this view with `units[].isolated_jumps` in
`labels.json` from the same inventory. Match the unit, function, `record`
and `target_record`. Record numbers start at zero in each function and
include source locations. To require a nonempty match across all saved
units, add `--frames "$RUN/function-frames"` to `check_local_labels.py`
and use a fresh output directory. The frame probe checks the target spelling in
the original assembly. The object checker independently follows local
direct branches and checks instruction lengths, offsets and ELF symbols
for a restricted set of integer operations. The viewer reads saved records
only. Neither check establishes whole-program control flow or execution.

### Compare selected integer leaves with the original x86-64 objects

Use the same v2 inventory and frame example. Supply the exact GNU assembler
used for the inventory. Each command writes a new directory.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/select_integer_leaves.py \
  --inventory "$RUN/objects" --example target/debug/examples/ocore_cc1_frames \
  --output "$RUN/selection"
python3 -IBO tools/ocore-runtime/c-compiler/check_integer_leaves.py \
  --inventory "$RUN/objects" --assembler /usr/bin/x86_64-linux-gnu-as \
  --required "$RUN/selection/required.jsonl" \
  --proposals "$RUN/selection/proposals.jsonl" --output "$RUN/leaf-check"
o runtime-report "$RUN/leaf-check" --leaves --details
```

For MCP, use `o_cli` with `command` set to `runtime-report` and `args` set to
`["CHECK","--leaves","--details","--json"]`. Replace `CHECK` with the
directory containing the checker's `report.json`. Reading a saved result
neither reassembles code nor verifies the files named inside it.

The selector requests `--stdin-jsonl --select-x86-leaves` from the trusted
local example. Read `selection.json` for the counts and each compiler
host's `records.jsonl` for every function. A rejected integer frame is
unavailable. A constructed frame can still be refused, with a reason.
For selected V7 leaves, the selector preserves local or global symbol
binding and rejects weak definitions. It emits instructions from typed
operation groups and checks the resulting instructions, declarations,
control flow and state by lifting them again. It only handles a fixed
SysV frame, initialized integer slots and a direct local return path.
The source map retains every location, including repeated locations with
empty output spans. A function slice has no independent file table.

The checker reassembles each selected original file in full and compares
its object and listing with the saved originals. Then it assembles each
proposal separately and compares the function's text bytes, instruction
boundaries, symbol binding and label offsets. The check directory retains
the assembler inputs, listings, diagnostics, objects and command records.
`MANIFEST_TEXT_MATCH` applies only to the supplied manifest. The selector
creates both ledgers, so the checker cannot establish that the selector
found every eligible function. Keep the full probe and its failures.

To see how many ranges the selector refused or selected, include the selection
directory in the same command.

```sh
o runtime-report "$RUN/leaf-check" --leaves --selection "$RUN/selection"
```

The matching MCP call is `o_cli` with `command` set to `runtime-report` and
`args` set to `["CHECK","--leaves","--selection","SELECTION","--json"]`.
Use directories from the same run. Keep the request and response logs
alongside the selector's required and proposed assembly ledgers. Summaries
preserve the original comparison result even when filtered by function.

For a function that never reached the assembler, use the same pair of
directories. Omit the filters to see all reasons.

```sh
o runtime-report "$RUN/leaf-check" --leaves --selection "$RUN/selection" \
  --details --source codegen.c --function align_to
```

Agents can find the arguments with `o_capabilities` and query
`selection reasons`. Read `selection.diagnostics.groups` for the first
recorded reason per occurrence, the count and an example source range.
`multiple_issues` counts occurrences with more than one frame issue.
The filtered counts appear under `selection.diagnostics.counts`.
`selection.counts` and the original comparison cover the full run.

The [initial selector](../validation/integer-leaves-20261231.json) selected
36 occurrences across six source ranges per character profile. The
[wider integer check](../validation/integer-widths-20261231.json) also
handles exact 8-bit, 16-bit and 64-bit register spills, width-matched local reads,
signed extensions, 64-bit addition and subtraction, and a zero comparison
followed immediately by SETNE and zero extension. A 64-bit value can carry
pointer bits. The selector establishes no pointer validity and does not
follow the pointer or call through it.

Each source range appears in two producer streams on three compiler hosts.
All produce x86-64 assembly. The default character profile still has 24
comparison differences. These checks never link or run a generated program
and leave compiler output routing and cross-ISA qualification open.

### Locate unresolved integer divide faults

Use the same frame report to find the exact instruction that can fault.

```sh
o runtime-report "$RUN/function-frames" --frames --function align_to --details
```

In MCP, call `o_cli` with `command` set to `runtime-report` and `args` set to
`["FRAME_DIR","--frames","--function","align_to","--json"]`.
The v2 report counts `unresolved_x86_divide_faults` and gives the first
matching byte range in the original assembly. Each function's V8 record
lists every site with offsets relative to that function. V1 reports predate
this check and keep their original fields.

V8 adds 32-bit and 64-bit register DIV and IDIV to the fixed-frame check.
It reads both halves of the dividend and the divisor before writing either
result. A zero divisor or an unrepresentable quotient faults before any
register or flag change. CDQ and CQO prepare signed dividends and preserve
flags. Each possible divide error remains an open obligation. A constructed
frame with these sites cannot enter ordinary native execution. The
[source replay](../validation/divide-sites-20261231.json) records each
profile separately.

### Check x86-64 register division and divide errors

Use a trusted native Linux x86-64 LP64 host with Python 3.10 or newer,
GCC, GNU binutils, static glibc development files, readable `/proc/cpuinfo`,
and permission to set the process CPU affinity. Use an existing private
directory on an executable filesystem for `RUN`. Keep the raw observations
local because they include host details and absolute paths.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/divide_oracle.py --output "$RUN/divide"
export OCORE_X86_DIVIDE_REPORT="$(realpath "$RUN/divide/observations.json")"
export OCORE_X86_DIVIDE_REPORT_SHA256="$(sha256sum "$OCORE_X86_DIVIDE_REPORT" | cut -d' ' -f1)"
cargo +1.97.1 test --locked -p ostadix-api --lib -- --ignored --exact \
  ocore::native_machine_lift_x86_64::tests::replay_pinned_x86_divide_observations
```

Expect `OBSERVED`, 204 cases and one passing Rust replay. The script checks
the static executable and all twelve instruction encodings before running
one process per case. It compares 32-bit and 64-bit DIV and IDIV with a
separate divisor or an alias of either dividend register. For the 82 normal
returns it checks the quotient, remainder and register widths. For 48 zero
divisors and 74 quotient overflows it checks Linux SIGFPE, the fault site,
the arithmetic flags and the unchanged input registers. The signal handler
writes the observation and exits immediately. The script also rejects two
altered binary records and 2,652 mutations of copied observations.

The replay compares a test model of lifted operations to these fixed inputs.
Native fault delivery by compiled O-core, memory divisors, 8-bit and 16-bit
forms, other ISAs and whole-program execution remain unqualified.

### Diagnose repeated byte stores in fixed frames

Use a v3 function report to see whether a compiler-generated zero fill
still needs a fault and restart implementation.

```sh
o runtime-report "$RUN/function-frames" --frames --function struct_test34 --details
```

Agents can call `o_cli` with the same arguments and `--json`. Inspect
`counts.unresolved_x86_repeat_stores` and the first reported byte range.
V1 and v2 reports do not contain this count. Check the full ledger for
all sites, including possible divide faults in the same function.

The V9 diagnostic assumes a clear direction flag and private stack storage
at entry. The checker follows a constant RCX, a fixed RBP-relative RDI and
an immediate byte in AL into `rep stosb`. The whole write must fit in the
allocated local stack area. A full-width register or a single temporary
push and pop can preserve a local address within a basic block. Incoming
registers, joins and arbitrary memory reads cannot supply that evidence.
Each constructed body retains its entry assumption and unresolved sites.

For the native observation use the same prerequisites as the divide
probe, a 4096-byte page size and permission to change the protection of a
private data mapping. Run from the repository root.

```sh
python3 -IBO tools/ocore-runtime/c-compiler/stosb_oracle.py --output "$RUN/stores"
export OCORE_X86_STOSB_REPORT="$(realpath "$RUN/stores/observations.json")"
export OCORE_X86_STOSB_REPORT_SHA256="$(sha256sum "$OCORE_X86_STOSB_REPORT" | cut -d' ' -f1)"
cargo +1.97.1 test --locked -p ostadix-api --lib -- --ignored --exact \
  ocore::native_machine_lift_x86_64::tests::replay_pinned_stosb_observations
```

Expect 20 uninterrupted stores, 86 interrupted stores and one passing
Rust replay. The probe uses a private two-page mapping with a read-only
second page. On the expected write fault the handler records the registers
and memory, marks the written prefix and enables writes to the second page.
Returning from the handler retries the same instruction. The marker must
survive and the remaining bytes must match AL. These observations test
the hardware operation and a lifted model. They leave compiled O-core
fault delivery and whole-program execution unqualified.
The [retained results](../validation/repeat-stores-20261231.json) include
the remaining blockers and both character profiles.

## Execute a C program through O-core

The opt-in language gate uses the same unchanged C fixture for a Clang
reference object and LLVM IR. Its pointer, stack storage, loop, and non-inlined
call pass through whole-module import and O-core assembly/object emission.
An artifact-bound descriptive map is independently verified. The reference
and owned objects are linked to the same static Linux syscall harness and
must actually execute with positive and negative inputs on the current host.

```bash
OCORE_TEST_C_NATIVE=1 \
OCORE_TEST_LLVM22_BIN=/absolute/llvm22/bin \
OCORE_TEST_LLVM_LIBRARY=/absolute/llvm22/libLLVM.so.22.1 \
OCORE_TEST_LLVM_SHA256=ACTUAL_VALIDATED_LIBRARY_SHA256 \
OCOREC=/absolute/bin/ocorec \
python3 -m unittest discover -s tools/ocore-runtime/c-compiler \
  -p test_c_native_program.py -v
```

Provide an ELF `ld.lld` on PATH or with `OCORE_TEST_LLD`. Set
`OCORE_C_NATIVE_OUTPUT` to an existing directory to retain exact source, IR,
owned assembly/object/map, executables, commands, and hashes. The gate supports
the current x86-64, AArch64, or RISC-V Linux host. These fixtures demonstrate
the C language route and are separate from original compiler evidence.

Run the lightweight synthetic inventory guards with:

```bash
python3 -m unittest discover -s tools/ocore-runtime/c-compiler \
  -p test_build_inventory.py -v
```

Dependency closure, original compiler lowering, its generated-code route,
self-hosting, other-ISA execution, and native OSTADIX kernel execution remain
separate qualifications. `runtime_complete` stays false.
