# Recheck every production input in a static musl build

## Compare descriptor paths and list links

Clang stores short constant texts and pairs of null pointers as constant
vectors. `o musl-literal` compares three musl functions that contain such
stores, `__procfdname`, `insque` and `remque`, with their O-core versions.
Use `o guide musl` or MCP `o_guide` with `{"topic":"musl"}` for both forms
of the command. Start with `o musl-literal --help`. The comparison
requires the clean original musl checkout, its static build trees, the
completed coherent RAM replay, the independent audit and trusted digests
of the audit and compiler. Run from the checkout recorded by the replay.
Use the matching LLVM 22 tools, x86-64 Linux and QEMU user for AArch64
and RV64. Set `OCORE_TEST_QEMU_AARCH64` and `OCORE_TEST_QEMU_RISCV64`
to select the runners. Give each run a fresh output directory.

```bash
o musl-literal --source "$MUSL" --build-root "$BUILD_ROOT" \
  --run "$RUN/atomic" --audit "$RUN/atomic.checked.json" \
  --audit-sha256 "$AUDIT_SHA256" --ocorec-sha256 "$OCOREC_SHA256" \
  --llvm-bin "$MUSL_SDK/bin" --output "$RUN/literals"
```

For MCP, pass `command: "musl-literal"` to `o_cli` with the same arguments
as an array, `cwd` set to the recorded checkout and `background: true`.
Keep the job ID and use `o_job_status` and `o_job_read` to check completion.
Require exit 0, `MATCH` and empty `failures` in `literals/report.json`.
Keep the linked images, maps, raw streams and receipts with that report.

Each of six freestanding images writes 6,240 path records. They cover 195
descriptor numbers at 32 start offsets and include the bytes around each
path. Another 172 records hold all links after inserting and removing list
nodes at addresses aligned to 16 or 8 bytes. All 463,040 bytes must agree
with an independent oracle and across the three targets. The link checks
leave out each object in turn and require the link to fail.

`__procfdname` has two constant vector stores on x86-64 and AArch64, and
`insque` has one on AArch64. Clang emits scalar stores everywhere else, so
the RV64 images compare scalar code.

The [full replay](../../validation/musl-literal-stores-20270101.json)
covers 6,887 inputs. It retained all 2,070 previously verified objects
and their MIR byte for byte. Another 27 AArch64 and six x86-64 objects
verified. They contain 90 constant vector stores. LLVM bitcode of each
unit produces the same object as its text. The independent reader refused
all 661 altered versions of these stores. The comparison executes three
functions. The remaining new objects have been verified but not run.

`inet_pton` and `regcomp` on x86-64 and AArch64 and `getmntent_r` on
AArch64 also contain constant vector stores. They still fail import
because of their vector loads. The replay leaves 4,633 import refusals,
151 assembly inputs, complete provider closure, i686 and ARMv7
unresolved.

## Check trailing zeros in the allocator, sort and bit scans

Use `o guide musl` or MCP `o_guide` with `{"topic":"musl"}` for both
forms of the command. Start with `o musl-cttz --help`. The comparison
requires the clean original musl checkout, its static build trees, the
completed coherent RAM replay, the independent audit and trusted digests
of the audit and compiler. Run from the checkout recorded by the replay.
Use the matching LLVM 22 tools, x86-64 Linux and QEMU user for AArch64
and RV64. Set `OCORE_TEST_QEMU_AARCH64` and `OCORE_TEST_QEMU_RISCV64`
to select the runners. Give each run a fresh output directory.

```bash
o musl-cttz --source "$MUSL" --build-root "$BUILD_ROOT" \
  --run "$RUN/atomic" --audit "$RUN/atomic.checked.json" \
  --audit-sha256 "$AUDIT_SHA256" --ocorec-sha256 "$OCOREC_SHA256" \
  --llvm-bin "$MUSL_SDK/bin" --output "$RUN/counts"
```

For MCP, pass `command: "musl-cttz"` to `o_cli` with the same arguments
as an array, `cwd` set to the recorded checkout and `background: true`.
Keep the job ID and use `o_job_status` and `o_job_read` to check completion.
Require exit 0, `MATCH` and empty `failures` in `counts/report.json`.
Keep the linked images, maps, raw streams and receipts with that report.
Local wrapper paths appear in the MIR, inventory and proof. Moving the
output changes those digests and the verification receipt.

The [full replay](../../validation/musl-trailing-zeros-20270101.json)
covers 6,887 inputs. It retained all 2,064 previously verified objects
and their MIR byte for byte. New verified objects replace `__libc_realloc`
on AArch64 and RV64 and `__qsort_r`, `ffs`, `ffsl` and `ffsll` on RV64.
The other nine selected units still fail import. All six images use
original musl startup code and providers. The x86-64 pair exercises the
two LLVM widths and both flags with no musl object replacement.

For each image the independent oracle checks 69,958 words, 98 sorts and
66 reallocations, including 1,158,736 bytes that must survive resizing.
The harness compares all 5,776,944 output bytes. It masks true-flag zero
inputs on both sides of the comparison. Only the O-core wrapper checks
that this case returns the width. The link checks remove required inputs
one at a time and require rejection. These hosted comparisons leave
4,666 import refusals, 151 assembly inputs, complete provider closure,
i686 and ARMv7 unresolved.

## Compare wide-character copies and moves

Use the original musl static captures and the checked output from a full
replay. Run from the checkout recorded in the replay's `inputs.json`.
The driver needs Git, Python 3.11+, the same Clang, LLD and LLVM tools,
x86-64 Linux with 4 KiB pages and QEMU user. Put the pinned
`qemu-aarch64` and `qemu-riscv64` on PATH or set
`OCORE_TEST_QEMU_AARCH64` and `OCORE_TEST_QEMU_RISCV64`. Keep the clean
musl source checkout, captured objects, original IR, headers, toolchain
and receipt files in place. Set `AUDIT_SHA256` and `OCOREC_SHA256` to
the trusted digests of the audit and the compiler that generated the
objects. Choose a fresh output directory with about 250 MB available.

```bash
o musl-wmem \
  --run "$RUN/atomic" --audit "$RUN/atomic.checked.json" \
  --audit-sha256 "$AUDIT_SHA256" --ocorec-sha256 "$OCOREC_SHA256" \
  --llvm-bin "$MUSL_SDK/bin" --output "$RUN/wmem"
```

Use `o guide musl` or `o_guide` with `{"topic":"musl"}` for the equivalent
`o_cli` background job. Set its `cwd` to the checkout in the replay. Direct
`python3 -IB tools/ocore-runtime/libc/reimport/wmem.py` also accepts these
arguments. Run `o musl-wmem --help` to list them.

Require exit 0, `MATCH` and empty `failures` in `wmem/report.json`. The
original and O-core `wmemcpy` and `wmemmove` objects have no unresolved
symbols. The observer links a pair of original objects or a pair of
verified O-core objects into each static image. It checks the two symbol
owners and confirms that removing either object fails to link. The hosted
observer uses Linux system calls to guard both ends of the 2,048-word
buffer and to write the complete result after every call. Preserve the
commands, maps, images, streams and `local-pins.json` alongside the run.

Each of six images makes 4,188 calls. They cover all 16 combinations of
source and destination alignment modulo 16 bytes allowed for four-byte
`wchar_t`, zero length, the original vector-loop thresholds, both buffer
edges and the full buffer. The 1,344 `wmemcpy` cases use separate ranges.
The 2,844 moves include 1,344 separate ranges, 198 equal pointers and
651 overlaps in each direction. Every return must be the destination.
Each record stores the operation, case number, offsets, count, return
offset and every word, including the memory outside the destination.
All bytes must agree with the independent snapshot oracle on each target
and across native x86-64 and QEMU user for AArch64 and RV64.

The original compiler uses integer vector loads and stores on x86-64
and AArch64 and scalar operations on RV64. The observer exercises
transport of identical bits, including zero and high bits, across the
different signed and unsigned `wchar_t` profiles. The check leaves
unrelated vector operations, i686, ARMv7 and full runtime acceptance open.

The [inventory and execution records](../../validation/musl-integer-copies-20270101.json)
cover 6,887 inputs in the coherent RAM replay. Of these, 2,064 verified,
4,672 failed import and 151 assembly inputs still require lowering.
The 2,047 previously verified objects retained their bytes. Nine more
x86-64 objects and eight AArch64 objects verified. The new imports
include `wmemcpy`, `wmemmove` and `dn_expand`. RV64 already verified these
as scalar code. Eleven new objects still have undefined symbols.

The independent reader checks the original addresses as well as the
order of loads, stores and calls. Earlier checks missed a scalar store
moved across a vector store and an offset changed from one to five.
Both changes can affect the bytes copied. A subsequent reader lost
source details for 35 unsupported inputs. The final reader records
those original sites and separately refuses to verify their copies.
These runs leave the complete runtime and provider requirements open.

## Compare the original and O-core wide-string comparison

The [three-way comparison replay](../../validation/musl-i32-comparisons-20270101.json)
verified 2,047 of 6,887 musl inputs under `coherent-ram-v1`. The 2,041
previous objects retained their exact bytes. The six new objects come from
`wcscmp.c` and `catgets.c` on x86-64, AArch64 and RV64. Import refused
4,689 inputs and 151 assembly inputs still require lowering.
The full runtime remains unqualified.

Clang emitted signed and unsigned i32 three-way comparisons. The importer
checks the LLVM intrinsic identity and signature after parsing, freezes
each operand once, then selects minus one, zero or one without subtraction.
The independent reader checks the predicates, both selections and the
actual uses of each result. Review found that changing a downstream operand
or swapping two stored values could evade a use-count check. The reader now
binds the supported users and rejects an unsupported use. A verified
`catgets` object still needs its search and thread-local errno providers.

### Run the comparison

Use the [full atomic replay](#inspect-the-coherent-ram-atomic-profile)
and its checked JSON file. Keep the original Clang SDK and all captured
inputs, objects and audit records in place. Record the digest of the
fresh audit in `AUDIT_SHA256`. Use the checkout recorded in the run.
On x86-64 Linux, put `qemu-aarch64` and `qemu-riscv64` on PATH or set
`OCORE_TEST_QEMU_AARCH64` and `OCORE_TEST_QEMU_RISCV64`. Choose a new
output directory for each run.

```bash
o musl-wcscmp --run "$RUN/atomic" --audit "$RUN/atomic.checked.json" \
  --audit-sha256 "$AUDIT_SHA256" --llvm-bin "$MUSL_SDK/bin" \
  --output "$RUN/wcscmp"
```

For MCP, use `o_guide` with `{"topic":"musl"}` to get the equivalent
`o_cli` arguments. Keep the job ID, require exit 0 and check for `MATCH`
and empty `failures` in `wcscmp/report.json`. Each run links the original
and selected objects separately and records the input identities, ELF
images, commands, expected bytes, output and exit status.

### Read the results

Each of the six images matched 8,192 calls against the expected ordering.
The x86-64 run used native Linux. The AArch64 and RV64 runs used QEMU user.
All three targets agreed on 4,608 shared calls with nonnegative input
words. The corpus includes equal prefixes, self-comparisons, early NULs
and high-bit values. The latter exercise the implementation's word order.

The original objects use signed `wchar_t` on x86-64 and RV64 and unsigned
`wchar_t` on AArch64. The two orders give different answers on 1,536
calls. The first test oracle got 64 rows wrong by ordering the empty
suffix before every word. The corrected oracle compares the terminating
NUL as zero, so a negative word sorts before it. The raw observations
retain the difference between profiles.

## Compare catalog lookups and their search callback

This hosted check pairs the verified `catgets.c` and `bsearch.c` objects
from the [full replay](#inspect-the-coherent-ram-atomic-profile) with
their original Clang objects. The first name in each pair selects
`catgets`, the second selects `bsearch`. The four combinations check the
callback in both directions and make it possible to isolate a difference.

Run from the checkout recorded in `$RUN/atomic/inputs.json`. Use the
original [static captures](#fresh-capture-and-replay), a clean musl
1.2.5 Git checkout at `0784374d561435f7c787a555aeab8ede699ed298` and
the trusted SHA-256 digests of the full checked audit and its `ocorec`.
Keep the same frontends, libraries, headers, events and objects in place.
`$RUN` contains `x86_64/build`, `aarch64/build` and `riscv64/build` with
the original `lib` and `install/include` directories. Use x86-64 Linux
with Git, Python 3.11+, Clang, LLD and LLVM tools 22.1.6. Put the pinned
QEMU user binaries on PATH or set `OCORE_TEST_QEMU_AARCH64` and
`OCORE_TEST_QEMU_RISCV64`. The [comparison pins](catgets_pins.json)
bind the probe, inputs, headers, expected results and archive members.
They reuse the SDK, QEMU, startup and provider digests in the two
`fnmatch` pin files. Use a fresh output directory for each call.

```bash
o musl-catgets \
  --source "$MUSL_SOURCE" --build-root "$RUN" --run "$RUN/atomic" \
  --audit "$RUN/atomic.checked.json" --audit-sha256 "$AUDIT_SHA256" \
  --ocorec-sha256 "$OCOREC_SHA256" --llvm-bin "$MUSL_SDK/bin" \
  --output "$RUN/catgets"
```

Run `o guide musl` or call `o_guide` with `{"topic":"musl"}` for the
paired `o_cli` request. Use `o musl-catgets --help` to see the inputs.
From a source checkout, `python3 -IB tools/ocore-runtime/libc/reimport/catgets.py`
accepts the same arguments.

Require exit 0, `MATCH` and empty `failures` in `catgets/report.json`.
Each of the 12 executables makes 41,310 calls using three files opened
and closed by musl. The oracle checks the returned bytes, fallback
pointer or exact offset in the catalog, and `errno` starting at 0 or 7.
There are 1,326 hits, 888 missing messages and 39,096 missing sets.
The cases include a message identical to the fallback, empty text,
UTF-8, a 2,047-byte message and the largest set and message identifiers.
The original and O-core results must match the same expected bytes on
native x86-64 and under AArch64 and RV64 QEMU user. Each ISA directory
retains the commands, statuses, map, archive extraction log, executable
and raw streams for each pair. Keep `local-pins.json` with that run.

The [recorded run](../../validation/musl-catgets-20270101.json) matched
all 495,720 calls. Both interfaces produced byte-identical executables
and reports. Independent review decoded the returned records against the
on-disk catalogs and checked the link maps, errno alias and 34 archive
members. Review also found that the replay checkout could supply a
different errno helper from the one recorded. The driver now loads its
local helper first and hashes the file it actually used. A relocated
copy repeated the comparisons and verified all 618 recorded file hashes.

The linker receives a copy of the captured static archive with
`catgets.lo` and `bsearch.lo` removed. Per target, omitting either
object or the original errno accessor must fail to link. The harness
also checks a missing catalog, wrong symbol owners and a mismatched
ELF machine. Original musl still supplies 34 archive members, including
the startup code that sets the thread pointer and the accessor shared
by the public and internal errno names. These single-threaded tests
leave runtime acceptance, i686, ARMv7 and full ISA identity open.

## Check x86-64 inline atomics against musl

The [coherent RAM replay](../../validation/musl-x86-inline-atomics-20270101.json)
verified 2,041 of 6,887 original units. Eight x86-64 units gained a
verified module and object through the locked 32-bit compare-exchange
in musl's `a_cas`. Five of the eight still call external providers.
Import refused 4,695 units and 151 assembly inputs remain unsupported.
The complete inventory remains RED.

Select `--atomic-profile coherent-ram-v1`. The new path requires the
strict x86-64 Linux musl ABI and ordinary writable coherent memory
aligned to four bytes. The caller must satisfy dynamic address requirements.
The compiler checks known storage and offsets. It accepts the exact
32-bit memory forms of `xchg`, `lock xadd` and `lock cmpxchg` with their
recorded operands and constraints. The last form becomes one strong
sequentially consistent compare-exchange. The result is the old word
on success and failure. The reader checks the first field of that event,
rejects an extra load and checks memory effects, stack slots, scalar
decisions and retry edges against the source. Pointer forms, unrelated
assembly, MMIO and general instruction equivalence remain outside this check.

Follow the [atomic replay commands](#inspect-the-coherent-ram-atomic-profile).
The pilot covers 30 inputs and reports six verified objects for the
historical inputs. Look for `inline_atomic_operations` on the verified
`pthread_spin_trylock.c` row in `pilot-display/units.jsonl`.
`NO_LLVM_ATOMIC_INSTRUCTIONS` describes the original LLVM instructions.
The scan counts calls to inline assembly separately.
Use `o guide musl` or `o_guide` with `{"topic":"musl"}` for both workflows.

### Compare the native results

Use x86-64 Linux, a clean musl checkout at
`0784374d561435f7c787a555aeab8ede699ed298`, Git, GNU Make, Python 3.11+
and the [fresh capture](#fresh-capture-and-replay) below.
Use the pinned Clang and LLD 22.1.6 tools, the LLVM library identified
in the report, and a directory containing the matching `olangc` and
`ocorec`. Keep the original source and capture directories in place.

```bash
common=(--source "$MUSL_SOURCE" --llvm-bin "$MUSL_SDK/bin" --llvm-library "$LLVM_LIBRARY")
python3 -IB tests/check_ocore_x86_inline_atomics_execution.py "${common[@]}" \
  --compilers "$(dirname "$OCOREC")" --output "$RUN/atomic-header"
python3 -IB tests/check_ocore_musl_trylock_execution.py "${common[@]}" \
  --ocorec "$OCOREC" --capture "$RUN/x86_64" --output "$RUN/trylock"
```

The first test instantiates the original header's `a_swap` and
`a_fetch_add` and compares 2,048 operations per trace to the original
compiler output and a Python model. The second compares original and
O-core objects for `pthread_spin_trylock`, `pthread_rwlock_tryrdlock` and
`pthread_rwlock_trywrlock`. Each gets 32 calls on raw implementation states.
Every call checks the return value, state and adjacent words. These
single-thread tests include edge cases outside the public pthread
initialization protocol. They leave concurrent behavior, the full runtime
and cross-ISA equivalence unqualified.

## Recheck unused profiles on by-value arguments

The [paired by-value runs](../../validation/musl-byval-profiles-20270101.json)
used the original inputs on all five targets. Each selected one profile
for the entire inventory. An x86-64 by-value argument can now retain the
selection when the module has no operations that use it. The independent
reader checks the original instructions and the lowered module, including
cold functions. It rejects a second profile, inline assembly, actual
atomic operations or TLS access in this case. External callees still need
their own providers.

On x86-64, `creall.c` and `cimagl.c` pass the strict x87 return check
in either run. The reader also accepts the by-value callback argument
in `fopencookie.c`. These were the only three status changes in each run.

| Profile | Verified | Import refused | Assembly unsupported | Total |
| --- | ---: | ---: | ---: | ---: |
| Coherent RAM atomics | 2,033 | 4,703 | 151 | 6,887 |
| Static Linux TLS | 2,143 | 4,593 | 151 | 6,887 |

Both runs remain RED. All 2,033 default objects and their source proofs
matched in both runs. The additional 110 TLS modules still need providers
at 117 sites. The original x87 and callback comparisons ran with default
objects on native x86-64 Linux. Matching bytes give no evidence of thread
execution or cross-target equivalence.

Use the [atomic](#inspect-the-coherent-ram-atomic-profile) and
[TLS](#compare-the-static-tls-profile) commands below to repeat the checks.
Earlier measurements retain their original failures and tool identities.
The paired runs used the compiler tree at `7dc4a15f` with the by-value
changes and control updates identified in the report.

## Recheck internal thread readers

The [paired replay](../../validation/musl-reimport-fnmatch-20270101.json)
compares the default and static TLS profiles with their earlier runs.
Each covers 6,887 production inputs. Commit `7137d8a4` contains the
measured compiler sources and audit scripts. To repeat the checks, run the
[fresh default replay](#fresh-capture-and-replay) followed by the
[static TLS comparison](#compare-the-static-tls-profile) in the same
checkout. Use `--jobs 1` in `options` to match this measurement.

The default results stayed unchanged. With TLS enabled, the compiler
verified one more original source file on each of x86-64, AArch64 and
RV64. In `src/regex/fnmatch.c`, three direct calls use the fixed signature
of an internal `fastcc` helper. Its inline thread read keeps the C calling
convention. The audit checks those distinct conventions and rejects
calls through an exposed helper address.

The TLS run verified 2,140 inputs. It retained 4,595 import refusals,
the x86-64 `fopencookie` source comparison refusal and 151 unsupported
assembly entries. The 110 verified modules with thread reads still require
a provider for 117 sites. All previous objects, verification receipts and
source comparison outcomes were unchanged. Both full runs remain `RED`.

The three new objects matched those in the
[hosted fnmatch comparison](../../validation/musl-fnmatch-20270101.json)
and its [independent review](../../validation/musl-fnmatch-review-20270101.json).
That test used original musl dependencies. Neither full inventory linked
or ran a target program.

The report groups refusals by target and diagnostic. Read the `both`
ranges together with `default` or `tls` for each target. These are inclusive
ranges of the numeric suffixes in the original `native-source-NNNN` ledger.
Independent Reader and 32-bit diagnostic rows can refer to the same entry
as an import refusal. The 151 assembly actions refer to the retained
captures. A fresh capture can record different assembly diagnostics.

## Default replay after thread read support

The [default replay](../../validation/musl-reimport-thread-read-20270101.json)
rechecked the same 6,887 production entries as the x87 measurement.
All 2,033 verified modules, source comparison proofs, receipts and objects
matched byte for byte. The independent Reader recorded 6,044 complete
source inventories and refused 692. It now records 149 inline thread reads
in 136 of the 198 affected modules. The default importer still refused all
198. The [static TLS comparison](#compare-the-static-tls-profile) measures
the explicit opt-in separately.

## Rerun after x87 return support

The [second measurement](../../validation/musl-reimport-x87-20270101.json)
reused every production input, its original IR and its ABI record. It used
the default import profile. The compiler verified and emitted two more
x86-64 objects, [`creall` and `cimagl`](../../validation/musl-x87-projections-20270101.json).
All 2,031 previously verified modules, receipts and objects matched byte for byte.

| Frontend | C inputs | Import refused | Matched and emitted | Unsupported assembly | Reader errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86-64 | 1,318 | 648 | 670 | 32 | 0 |
| AArch64 | 1,334 | 680 | 654 | 16 | 0 |
| RV64 | 1,339 | 630 | 709 | 12 | 0 |
| i686 | 1,343 | 1,343 | 0 | 72 | 0 |
| ARMv7 | 1,402 | 1,402 | 0 | 19 | 0 |
| All | 6,736 | 4,703 | 2,033 | 151 | 0 |

The independent Reader recorded 5,954 inventories and explicitly refused
782 inputs, including the 97 that previously raised exceptions. Two other
refusals changed diagnostic wording. The complete run exited 1 with `RED`.
It checked object emission only. No program was linked or run in this
inventory. All 2,745 i686 and ARMv7 C inputs still lack a registered target.

The record identifies the compiler build tree separately from the Python
tools used for replay. The checked Reader copies and replay scripts match
[the published sources at 44894c67](https://github.com/lostadi/OSTADIX/tree/44894c6796869b7259b7621cf24093b6e698a8f2).
To reproduce the comparison, [recheck the historical pins](#recheck-the-historical-pins)
and compare the per-input results before counting any new objects.

## First measurement

The [January 2027 measurement](../../validation/musl-reimport-20270101.json)
started with the five [original Clang captures](../README.md#recheck-original-function-signatures).
It kept all 6,887 production entries and all failures. The separate role
check identified 272 configure probes. None replaces a production input.

| Frontend | C inputs | Import refused | Matched and emitted | Unsupported assembly | Reader errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86-64 | 1,318 | 650 | 668 | 32 | 16 |
| AArch64 | 1,334 | 680 | 654 | 16 | 11 |
| RV64 | 1,339 | 630 | 709 | 12 | 13 |
| i686 | 1,343 | 1,343 | 0 | 72 | 14 |
| ARMv7 | 1,402 | 1,402 | 0 | 19 | 43 |
| All | 6,736 | 4,705 | 2,031 | 151 | 97 |

Each emitted module passed native structure verification and independent
source comparison. The audit checked the ELF envelope and machine ID.
No target program was linked or executed. The run cannot qualify a runtime,
provider or ISA. The source assembly entries retained their original failures.

The 64-bit compiler rejected 1,960 imports. Its first reported cause was
unsupported metadata kind 47 on 1,008 inputs. For all 2,745 32-bit C inputs,
`ocorec` refused the unregistered target. A separate call to the Python
importer refused `NumRegisterParameters` on i686 and `min_enum_size` on
ARMv7. The measurement records both diagnostics for each 32-bit input.

The independent Reader also ran on inputs the compiler refused. It recorded
5,952 inventories, refused 687 and raised 97 `KeyError` exceptions for inline
assembly without an SSA result. Every exception involved a refused import.
The full run exited 2 with `DIAGNOSTIC_ERRORS`. A separate Reader experiment
replaced those exceptions with explicit refusals and preserved all other
Reader outcomes. The table retains the original errors.

## What was rechecked

The first measurement used the original driver whose SHA-256 starts with
`dd1722a5`. Its compiler sources and imported helpers match commit
`d73f473dbadeb139d8a1230df26695cb34cb8bdb`. The validation record identifies
the original compiler input tree, tools and files by digest. The command
and artifact checks in this directory ran against all retained historical
outputs. They reconstructed all reported Reader outcomes, successful
source comparisons and verification receipts. A numeric key from the
legacy Reader exception can differ on another process. The checker
retains the raw diagnostic and checks its exception type and numeric form.

The current driver adds startup checks for the selected tools, binds
the independently reconstructed role evidence and reports an object
emission failure separately. Its initial pilot covered four C inputs and
one assembly input per target. The nine control tests include changed
source, stale proof, wrong CPU, altered object status and missing input.
The pilot did not replace the earlier full run.

## Fresh capture and replay

Use the exact musl commit in `tools/ocore-runtime/libc/build_inventory.py`,
the Clang 22.1.6 SDK, GNU Make, Python 3, a trusted LLVM 22.1.6 library and a
freshly built `ocorec` from the compiler source revision under evaluation.
Keep the matching Python importer, bitcode module, both Reader copies and
capture worker in that checkout. The original run used the default native
import profile. It did not enable extra TLS, syscall or atomic profiles.

Keep the trusted partition record and compiler tools under your control.
The checker reloads the LLVM library identified by the verified ABI scan.
Run these commands from a trusted OSTADIX checkout on x86-64 Linux. Set
`MUSL_SOURCE`, `MUSL_SDK`, `OCOREC`, `LLVM_LIBRARY`, `LLVM_SHA256` and `RUN`
to the clean upstream Git checkout, extracted SDK root, compiler path,
shared library, trusted library digest and fresh output directory.
Use absolute paths. Follow the [prerequisites](../README.md) for Clang,
Make and LLVM. Each capture is expected to exit 1 because the existing
worker reports unsupported assembly inputs and unresolved configure
roles. Each later diagnostic reads that original report unchanged.
The two scans and role reconstruction must agree exactly.

```bash
set -eu
export PATH="$MUSL_SDK/bin:$PATH"
libc=tools/ocore-runtime/libc
KIT="$libc/reimport"
mkdir "$RUN"
mkdir "$RUN/ledgers"
roles=()
for isa in x86_64 aarch64 riscv64 i686 armv7; do
  lane="$RUN/$isa"
  mkdir -p "$lane/recipe"
  cp "$libc/build_inventory.py" "$libc/$isa.static.recipe.json" "$lane/recipe/"
  chmod a-w "$lane/recipe/"*
  status=0
  LC_ALL=C python3 -IB scripts/ocore_runtime_capture.py capture \
    "$lane/recipe/$isa.static.recipe.json" --source "$MUSL_SOURCE" \
    --build "$lane/build" --output "$lane/capture" --cc "$MUSL_SDK/bin/clang" \
    --cxx "$MUSL_SDK/bin/clang++" --llvm-nm "$MUSL_SDK/bin/llvm-nm" \
    --unit-inventory "$lane/build/unit-inventory.json" --jobs 2 \
    > "$lane/capture.log" 2>&1 || status=$?
  echo "$status" > "$lane/capture.exit"
  test "$status" = 1
  common=(--isa "$isa" --source "$MUSL_SOURCE" --build "$lane/build"
          --capture "$lane/capture")
  python3 -IB "$libc/check_configure_probes.py" "${common[@]}" \
    --output "$lane/probe-check"
  roles+=(--role "$lane/probe-check/diagnostic.json")
  common+=(--llvm-library "$LLVM_LIBRARY" --llvm-sha256 "$LLVM_SHA256")
  python3 -IB "$libc/check_function_abi.py" "${common[@]}" --output "$lane/abi"
  python3 -IB "$libc/check_function_abi.py" "${common[@]}" \
    --compare "$lane/abi" --output "$RUN/ledgers/$isa"
done
python3 -IB "$KIT/trust.py" "$RUN/ledgers" "$RUN/trusted.json" "${roles[@]}"
options=(--source "$MUSL_SOURCE" --abi-dir "$RUN/ledgers"
         --ocorec "$OCOREC" --llvm-library "$LLVM_LIBRARY"
         --llvm-sha256 "$LLVM_SHA256" --jobs 2 --trust "$RUN/trusted.json")
python3 -IB "$KIT/reimport.py" "${options[@]}" --output "$RUN/pilot" --probe
python3 -IB "$KIT/check.py" "$RUN/pilot" "$RUN/pilot.checked.json" \
  --trust "$RUN/trusted.json" --probe
python3 -IB "$KIT/controls.py" "$RUN/pilot" "$RUN/trusted.json" \
  "$RUN/x86_64/probe-check/diagnostic.json" -v
status=0
python3 -IB "$KIT/reimport.py" "${options[@]}" --output "$RUN/full" \
  > "$RUN/full.log" 2>&1 || status=$?
echo "$status" > "$RUN/full.exit"
python3 -IB "$KIT/check.py" "$RUN/full" "$RUN/full.checked.json" \
  --trust "$RUN/trusted.json"
python3 -IB "$KIT/portable.py" "$RUN/full" "$RUN/full.checked.json" \
  "$RUN/trusted.json" "$RUN/display"
```

The pilot exits 0 on completion. Full runs exit 1 for RED or 2 for a
diagnostic error. A missing report or failed postcheck means the inventory
failed. Keep the original stdout, stderr, artifacts, reports and exit codes.

`display/units.jsonl` contains one entry per production input.
`display/display.json` holds target summaries, phase command templates
and a dictionary of diagnostics. The display substitutes build paths with
variables. Numeric keys from Reader exceptions stay in the raw records.
Review display files for local details before sharing them.

## Check original assembly and save a separate replay

After the [fresh capture](#fresh-capture-and-replay) has produced the
five ABI ledgers and `trusted.json`, check all 151 original assembly
commands with the same Clang 22.1.6 SDK. Use a new output directory.

```bash
export PATH="$MUSL_SDK/bin:$PATH"
assembly=(--source "$MUSL_SOURCE" --abi-dir "$RUN/ledgers"
          --trust "$RUN/trusted.json" --output "$RUN/assembly")
python3 -IB "$KIT/assembly.py" "${assembly[@]}" --replay
```

Save the printed `report_sha256` separately. Supply that value as
`REPORT_SHA256` when checking the retained files. This audit needs the
original inputs, tools and replay directory. It checks the compiler's
identity without invoking Clang.

```bash
python3 -IB "$KIT/assembly.py" "${assembly[@]}" --audit "$REPORT_SHA256"
```

For the [historical capture](#recheck-the-historical-pins), use
`--abi-dir "$LEDGERS"` and add
`--reference tools/ocore-runtime/validation/musl-function-abi-20270101.json`
to both calls. Historical and current captures have different evidence
for the original object selection.

Require exit 0 and `REPLAY_BYTES_MATCH` on both calls. The original
commands must reproduce all object bytes, including ELF class and
machine. For each of the 12 `.S` inputs a separate run with
`-save-temps=obj` also retains the preprocessed stage. The diagnostic
compares that file with a separate `-E` result and reassembles it.
All three objects must match the original. The report retains the raw
hashes and command statuses. The earlier capture still lacks those 12
intermediates. No target code runs during this check. All 151 assembly
inputs still require lowering.

## Verify saved assembly stages through olangc

Use the five ledgers and trust record from the
[fresh capture](#fresh-capture-and-replay). Select an absolute path to
a freshly built `OLANGC` and supply its trusted digest as `OLANGC_SHA256`.
Keep the corresponding source checkout and Clang 22.1.6 SDK available.
The driver checks all five original inventories, including the 151 assembly
actions, before running new commands.

```bash
export PATH="$MUSL_SDK/bin:$PATH"
paired=(--source "$MUSL_SOURCE" --abi-dir "$RUN/ledgers"
        --trust "$RUN/trusted.json" --olangc "$OLANGC"
        --olangc-sha256 "$OLANGC_SHA256")
o musl-paired "${paired[@]}" --output "$RUN/paired-cli"
```

Run from the checkout root. For a remote MCP session, use the paths
visible to that server. Call `o_cli` with `command` set to `musl-paired`
and pass the same options and values in `args`. Set `cwd` to the checkout
root. For a background job, retain its ID and check the final exit code.
Both `o guide musl` and `o_guide` with `{"topic":"musl"}` show this call.

To route each compiler invocation through the local OSTADIX MCP bridge, set
`O_LANG_ROOT` to the matching checkout and `OSTADIX_MCP` to the installed
server. The driver checks that `o_capabilities` resolves `olangc` to the
same executable before dispatching `o_cli`. Use a fresh output directory.

```bash
o musl-paired "${paired[@]}" --mcp --output "$RUN/paired-mcp"
```

Require exit 0 and `SAVED_STAGES_MATCH` with 12 comparisons. The x86-64
inventory contains no `.S` actions. AArch64 has two, RV64 has three,
i686 has one and ARMv7 has six. Each of these four recipes selects
`paired-capture-diagnostic-worker-only` and the registered Clang
preprocessing policy. The driver adds `--no-default-config` and
`-save-temps=obj` to each original command. It checks the saved bytes
against an independent preprocessing action and the existing stage pins.
The resulting ELF object must match the original object byte for byte.

Inspect `report.json` and each target's `diagnostic/source-recipe.json`.
The `frontend-diagnostic` route records `saved_stages_verified` and
`scoped_capture_complete` only for the declared commands and the exact
generated inventory. Generic capture, lowering and runtime completion
remain false. These comparisons cannot recover the original missing
stages or establish what the earlier assembler consumed. The driver
executes no target programs.

The [three runs](../../validation/musl-paired-frontends-20270101.json)
matched 17,541 bytes of saved assembly on each route. Independent review
found that the driver could accept an edited journal or inventory, or a
build file linked to the retained copy. It now rechecks every event,
the inventory, the scope and each distinct file before accepting a match.
All 25 altered cases failed. The original capture remains incomplete.

## Recheck the historical pins

This mode requires the original retained captures, source paths, configure
diagnostics and ABI ledgers. Their hashes include capture IDs and absolute
paths. A fresh capture has its own identities. Keep it separate.

For a new compiler run on the historical inputs, set `LEDGERS` to the
directory with five ISA subdirectories holding the retained ABI scans.
Set `ROLE_ROOT` to a directory with the corresponding per-ISA original
`diagnostic.json` and `proposed-inventory.json` pairs. The paths embedded
in those records must still resolve. Use the same environment as above
and a new `RUN` directory. Regenerate the trust file in each compiler
checkout to bind its local copy of the published validation files.

```bash
set -eu
export PATH="$MUSL_SDK/bin:$PATH"
KIT=tools/ocore-runtime/libc/reimport
mkdir "$RUN"
roles=()
for isa in x86_64 aarch64 riscv64 i686 armv7; do
  roles+=(--role "$ROLE_ROOT/$isa/diagnostic.json")
done
python3 -IB "$KIT/trust.py" "$LEDGERS" "$RUN/trusted.json" \
  --historical "${roles[@]}"
status=0
python3 -IB "$KIT/reimport.py" --source "$MUSL_SOURCE" \
  --abi-dir "$LEDGERS" --ocorec "$OCOREC" --llvm-library "$LLVM_LIBRARY" \
  --llvm-sha256 "$LLVM_SHA256" --trust "$RUN/trusted.json" --jobs 2 \
  --reference tools/ocore-runtime/validation/musl-function-abi-20270101.json \
  --output "$RUN/full" > "$RUN/full.log" 2>&1 || status=$?
echo "$status" > "$RUN/full.exit"
python3 -IB "$KIT/check.py" "$RUN/full" "$RUN/full.checked.json" \
  --trust "$RUN/trusted.json"
```

To recheck existing results without running the compiler again, invoke
`check.py` in the original unchanged compiler checkout. Point `KIT` at
the current helper directory and pass the retained run and matching trust
record. Choose a fresh audit output path.

## Inspect the coherent RAM atomic profile

Use the default capture, `options`, `KIT`, `OCOREC`, `LLVM_LIBRARY` and
`RUN` from [fresh capture](#fresh-capture-and-replay). Choose this profile
alone. Only x86-64, AArch64 and RV64GC receive the realization option.
The two 32-bit probes retain their original unsupported-target diagnostics.
The scan reads every C input before import, including refused units.

```bash
atomic=(--atomic-profile coherent-ram-v1)
python3 -IB "$KIT/reimport.py" "${options[@]}" "${atomic[@]}" \
  --probe --output "$RUN/atomic-pilot"
python3 -IB "$KIT/check.py" "$RUN/atomic-pilot" "$RUN/atomic-pilot.checked.json" \
  --trust "$RUN/trusted.json" --probe
python3 -IB "$KIT/portable.py" "$RUN/atomic-pilot" "$RUN/atomic-pilot.checked.json" \
  "$RUN/trusted.json" "$RUN/pilot-display" --probe
python3 -IB "$KIT/controls.py" "$RUN/atomic-pilot" "$RUN/trusted.json" \
  "$RUN/x86_64/probe-check/diagnostic.json" -v
python3 -IB "$KIT/atomic_controls.py" --pilot "$RUN/atomic-pilot" \
  --ocorec "$OCOREC" --llvm-library "$LLVM_LIBRARY" --output "$RUN/atomic-controls"
status=0
python3 -IB "$KIT/reimport.py" "${options[@]}" "${atomic[@]}" \
  --output "$RUN/atomic" > "$RUN/atomic.log" 2>&1 || status=$?
echo "$status" > "$RUN/atomic.exit"
python3 -IB "$KIT/check.py" "$RUN/atomic" "$RUN/atomic.checked.json" \
  --trust "$RUN/trusted.json" --compare-default "$RUN/full"
python3 -IB "$KIT/portable.py" "$RUN/atomic" "$RUN/atomic.checked.json" \
  "$RUN/trusted.json" "$RUN/atomic-display"
```

The synthetic controls exercise atomic load, store, compare-exchange,
read-modify-write and fence instructions. They require the three supported
targets to emit objects under the profile and refuse them without it.
Keep this evidence separate from the original-source replay.

### Measured atomic results

The [January 2027 replay](../../validation/musl-reimport-atomic-20270101.json)
finished RED. The independent checker counted zero LLVM atomic instructions
in 6,736 C inputs. It recorded 5,010 inline assembly calls and 21,263 calls
to declarations. That compiler predates x86-64 inline atomic lowering.
The scan cannot establish what a called function does, how a source builtin
expanded or whether executions have equivalent concurrency behavior.

| Input set | Verified | Import refused | Inventory refused | Unsupported assembly |
|---|---:|---:|---:|---:|
| x86-64 | 667 | 650 | 1 | 32 |
| AArch64 | 654 | 680 | 0 | 16 |
| RV64GC | 709 | 630 | 0 | 12 |
| i686 | 0 | 1,343 | 0 | 72 |
| ARMv7 | 0 | 1,402 | 0 | 19 |

The saved default run used a different checkout and job count. A separate
comparison matched every source, event, ABI row and IR input across both
runs. All 2,030 objects verified in both runs were byte-identical.
Three additional x86-64 units verified only with the default profile.
The atomic run refused the x87 component loads in `cimagl.c` and `creall.c`
and the independent inventory rejected the by-value profile of
`fopencookie.c` after object emission. The comparison keeps those failures.
Neither run linked or executed the whole runtime.

## Compare the static TLS profile

After a [fresh default replay](#fresh-capture-and-replay), reuse the same
`KIT`, `options` and `RUN`. This separate run requests
`linux-elf-static-nonpreemptive-v1` on the x86-64, AArch64 and RV64 C inputs.
The driver rejects duplicate options and combinations with
`--linux-syscall-profile`. The i686 and ARMv7 probes keep both original
unsupported-target and module-flag diagnostics. Assembly stays unsupported.

```bash
tls=(--tls-profile linux-elf-static-nonpreemptive-v1)
python3 -IB "$KIT/reimport.py" "${options[@]}" "${tls[@]}" \
  --probe --output "$RUN/tls-pilot"
python3 -IB "$KIT/check.py" "$RUN/tls-pilot" "$RUN/tls-pilot.checked.json" \
  --trust "$RUN/trusted.json" --probe
python3 -IB "$KIT/controls.py" "$RUN/tls-pilot" "$RUN/trusted.json" \
  "$RUN/x86_64/probe-check/diagnostic.json" -v
status=0
python3 -IB "$KIT/reimport.py" "${options[@]}" "${tls[@]}" \
  --output "$RUN/tls" > "$RUN/tls.log" 2>&1 || status=$?
echo "$status" > "$RUN/tls.exit"
python3 -IB "$KIT/check.py" "$RUN/tls" "$RUN/tls.checked.json" \
  --trust "$RUN/trusted.json" --compare-default "$RUN/full"
python3 -IB "$KIT/portable.py" "$RUN/tls" "$RUN/tls.checked.json" \
  "$RUN/trusted.json" "$RUN/tls-display"
```

For [retained inputs](#recheck-the-historical-pins), add
`"${tls[@]}"` to the historical replay command and choose a fresh output.
Keep the same compiler checkout, trust file, `--reference` and source paths
as the matching default run. The checker audits both full ledgers. Each
target's `compared_with_default.status_changes` lists the changed decisions.

The pilot adds musl's `src/errno/__errno_location.c` to every target.
The audit reconstructs each thread read from the MIR and checks its
verification receipt against the original call site, result and required
thread context. The portable copy retains the unresolved interfaces by
unit. A provider must keep the thread pointer stable. On x86-64 it must
also make the eight-byte self pointer readable at `fs:0`. AArch64 reads
`tpidr_el0` and RV64 reads `tp`.

### Measured TLS results

The [January 2027 comparison](../../validation/musl-reimport-tls-20270101.json)
uses matching compiler, Reader and source inputs for the two profiles.
Every newly verified unit has an unresolved thread read.

| Frontend | Verified in both | Default only | TLS only | Import refused in both | Unsupported assembly | Thread reads |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| x86-64 | 667 | 3 | 34 | 614 | 32 | 36 |
| AArch64 | 654 | 0 | 34 | 646 | 16 | 36 |
| RV64 | 709 | 0 | 39 | 591 | 12 | 42 |
| i686 | 0 | 0 | 0 | 1,343 | 72 | 0 |
| ARMv7 | 0 | 0 | 0 | 1,402 | 19 | 0 |
| All | 2,030 | 3 | 107 | 4,596 | 151 | 114 |

All 2,030 shared objects and their source proofs matched byte for byte.
The TLS run refused x86-64 `creall` and `cimagl` at import. It emitted
`fopencookie`, but the independent Reader refused its by-value target
profile. The audit reproduced that refusal and excluded this object from
the 2,137 verified units. The complete runtime gate remains `RED`.
No target program was linked or executed.

The [separate accessor check](../../validation/musl-errno-thread-20270101.json)
used the same LLVM inputs and emitted objects for `__errno_location`.
It compared both symbol names on two Linux threads, natively on x86-64
and under QEMU user on AArch64 and RV64. The reference and compiled
accessors agreed across 24 runs, including changed values and invalid
thread pointers. The [accessor harness](../README.md#compare-the-original-musl-errno-accessor-on-two-linux-threads)
provides thread storage and uses musl's original assembly for setup and
clone. These results cover the accessor alone.

## Compare the Linux syscall profile

The default import command leaves the Linux syscall profile unset.
Use the opt-in below to recheck every original C input for x86-64,
AArch64 and RV64 under `linux-user-raw-v1`. Keep a separate output
directory for each run. The opt-in can reject inputs that the default
accepted, including certain strict floating-point operations and by-value
arguments. Never combine passing subsets into a single profile.

After the fresh default replay, reuse `options`, `RUN` and `KIT` in the same
shell. The optional pilot adds `src/stat/umask.c` to each target. Its
control tests check the three 64-bit syscall receipts. All assembly
entries stay unsupported. The i686 and ARMv7 C entries keep the original
unsupported-target and direct importer probes without a syscall profile.

```bash
raw=(--linux-syscall-profile linux-user-raw-v1)
python3 -IB "$KIT/reimport.py" "${options[@]}" "${raw[@]}" \
  --probe --output "$RUN/linux-pilot"
python3 -IB "$KIT/check.py" "$RUN/linux-pilot" "$RUN/linux-pilot.checked.json" \
  --trust "$RUN/trusted.json" --probe
python3 -IB "$KIT/controls.py" "$RUN/linux-pilot" "$RUN/trusted.json" \
  "$RUN/x86_64/probe-check/diagnostic.json" -v
status=0
python3 -IB "$KIT/reimport.py" "${options[@]}" "${raw[@]}" \
  --output "$RUN/linux" > "$RUN/linux.log" 2>&1 || status=$?
echo "$status" > "$RUN/linux.exit"
python3 -IB "$KIT/check.py" "$RUN/linux" "$RUN/linux.checked.json" \
  --trust "$RUN/trusted.json" --compare-default "$RUN/full"
python3 -IB "$KIT/portable.py" "$RUN/linux" "$RUN/linux.checked.json" \
  "$RUN/trusted.json" "$RUN/linux-display"
```

For retained captures, repeat the historical command above with
`"${raw[@]}"` and a new output path. Keep the same `--reference`, trusted
file, compiler checkout and source paths for both runs. The comparison
audits both complete ledgers. Only the standalone replay script can have
a different tool digest. For each ISA,
`compared_with_default.status_changes` in the audit lists every changed
status with its source and entry ID.

The audit checks the import command and MIR target for each input.
For each module with typed syscall operations, it reconstructs every
required interface site from the MIR and checks its verification
receipt, including the distinction between constant and dynamic syscall
numbers. These interfaces remain unresolved. The replay stops at object
emission and never executes a target syscall.

### Measured results

The [January 2027 comparison](../../validation/musl-reimport-linux-syscall-20270101.json)
pairs all 6,887 production inputs with the [default rerun](../../validation/musl-reimport-x87-20270101.json).
The driver applied the option to the 3,991 C inputs for the registered targets.

| Frontend | Verified in both | Default only | Syscall profile only | Refused in both | Unsupported assembly |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86-64 | 663 | 7 | 209 | 439 | 32 |
| AArch64 | 650 | 4 | 204 | 476 | 16 |
| RV64 | 705 | 4 | 213 | 417 | 12 |
| i686 | 0 | 0 | 0 | 1,343 | 72 |
| ARMv7 | 0 | 0 | 0 | 1,402 | 19 |
| All | 2,018 | 15 | 626 | 4,077 | 151 |

The 2,018 shared objects and their source comparison proofs matched byte
for byte. The 15 default-only successes cover scalar floating-point
multiplication on three ISAs and x86-64 by-value argument or x87 returns.
The opt-in run emitted 2,644 objects and refused 4,092 C inputs. It retained
all 151 unsupported assembly inputs. The 626 additional objects require
995 Linux service sites, including nine with dynamic syscall numbers.
No provider was resolved. No target program was linked or executed.
The complete runtime gate remains `RED`.
