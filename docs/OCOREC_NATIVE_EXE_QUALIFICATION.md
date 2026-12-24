# `ocorec --emit exe`: independent qualification (x86-64), 2026-12-24

This records the independent review and acceptance testing of commit
`41a0ff7f` ("ocorec: add --emit exe direct native ELF executable emission
(x86-64)"), the defects found, the fixes in this change, an independent review
of the change itself, and what remains open. Evidence files with SHA-256 sums
are in `evidence/ocorec-native-exe-20261224/`.

## Scope and status

| Item | Status |
|---|---|
| x86-64: O-core source to static ELF without an external assembler, linker, libc or runtime | **Qualified for the exercised subset** (below), physical and emulated |
| AArch64 `--emit exe` | **UNMET**: explicitly refused at this revision |
| RV64GC `--emit exe` | **UNMET**: explicitly refused at this revision |
| i686 / ARMv7 | No target foundation (unchanged) |

The exercised subset is direct Linux `write`/`exit` system calls; integer
arithmetic at 8/16/32/64-bit widths, signed and unsigned; signed and unsigned
branches; `while`/`loop`/`break`/`continue`; direct, recursive, mutually
recursive and indirect calls, including 12-argument stack passing; function
pointers in a static table (absolute 64-bit data fixups); read-only and
writable statics (a second, RW segment); over-aligned frames; checked array
indexing trapping with `ud2`; and the process exit status. Atomics,
floating point, privileged instructions, inline `asm!`, register-named symbols
and returning entry points are refused explicitly; that is fail-closed
behaviour, not support.

Identities:

| What | sha256 |
|---|---|
| `ocorec` from clean `41a0ff7f` (baseline) | `a3bcf22c69948622b2cac10839fbd5375f398afa9b319947855ccd7f6ecb0844` |
| `ocorec` at `0e8ac2c3` (first commit of this change) | `216734cf4c7b12cc87a5235b850922a190dbc466b4f682cda80013e87e1a41fc` |
| `ocorec` under test (this change, final) | `00fc89f2bf75efb52ab3068b6835d0c7ee114662fbd20b019ea4fdbcd6285b08` |
| `ocorec` built on the Mac mini from pushed commit `a53047bf` | `4d4f5508b5802f5ff3bb858ef08801d00decbe5a0cbe80f8f660fea569e9b66e` |

- **Builds.** The first three are Cargo dev-profile (`debug=0`) builds from
  rustc 1.100.1 on Android aarch64 (Pixel 10 Pro, Termux). That is **not** the
  pinned 1.97.1 toolchain. The Mac mini had too little free disk to host
  another development build tree.
- **Mini release build.** The last row is the Mac mini's MCP release build of
  the pushed commit: x86-64, the **pinned rustc 1.97.1**, release "fast"
  profile (no LTO). That build is what the mini runs and installs.
- **Physical x86-64 execution.** Intel Core 2 Duo P8800, Debian, Linux
  7.2.12+deb14-amd64 (`debianmacmini`).
- **Emulated x86-64 execution.** qemu-x86_64 11.1.4 on the phone.
- **References.** clang/ld.lld for the reference executables;
  llvm-mc/llvm-objdump 21.1.8 for the encoder.

## Review findings on 41a0ff7f

`tests/ocorec_native_exe_encoder_diff.py` (the encoder against
llvm-mc/llvm-objdump) and the acceptance suite found these. Golden vectors
from llvm-mc in `native_exe_x86_64.rs` pin them; the six first-round tests all
fail on the `41a0ff7f` encoder.

| ID | Defect at 41a0ff7f | Reachable from codegen? | Resolution |
|---|---|---|---|
| B | `[r12+d]` lost its SIB byte, and `[r13]` encoded `[rip+disp32]`. | **Yes.** Every frame with alignment above 16 addresses its slots through r12: 1,014 of 25,616 distinct repository codegen lines. `aligned_frame` died with SIGSEGV on physical hardware; the clang+lld build of the same assembly printed the correct result. | Fixed |
| D | u64 constants ≥ 2⁶³ (unsigned decimal in codegen) and i64::MIN were refused. | **Yes.** 31 repository lines; `arith` and `control` could not be emitted. | Fixed, with a range check at every use |
| E | A `_start` that returns compiled, then returned into argc. | **Yes.** SIGSEGV on physical hardware. | Fixed: refused (see also R2) |
| C | Absolute `[disp32]` encoded `[rip+disp32]`. | Latent | Fixed: SIB form |
| G | Shift by immediate emitted the count before ModRM. | Latent | Fixed |
| H | 16-bit `movzx`/`movsx` destinations lacked the `66` prefix. | Latent | Fixed |
| I | `ah`/`ch`/`dh`/`bh` with any REX prefix were re-encoded as `spl`/`bpl`/`sil`/`dil`. | Latent | Refused instruction-wide |
| F | Out-of-range immediates and displacements were truncated. | Latent (above 2 GiB) | Refused |
| A | RIP-relative operands with a symbol offset, without a symbol, or followed by an immediate resolved to the wrong address. | Latent | Refused; needs fixup addends in `native_exe.rs` (open) |

## Independent review of this change

AGENTS.md requires an independent review before anything is marked qualified.
A separate reviewer agent examined `0e8ac2c3` against `41a0ff7f` with the code
and tools, not with my conclusions.

**Confirmed by the reviewer:**

- The claimed fixes. On its corpus, the parent encoder had 6,004 failing lines
  in exactly the claimed classes; this change had 0.
- No partial bytes or fixups are left after any of 664 refusals.
- The `parse_i64` change produces bytes identical to LLVM's, including in data
  directives.
- All 8 oracles, re-derived by hand.
- The retained assembly equals the separate `--emit asm` output.
- All 266 EQUIV rows are benign.
- The `{disp32}` injection is sound.

**It also found problems. Each one, and its resolution:**

| # | Finding | Introduced by this change? | Resolution |
|---|---|---|---|
| R1 | A `@no_mangle` or extern function named like a register (`rcx`, `eax`, `r9`…) is emitted as `call rcx`, which the encoder read as an **indirect call**: a silent miscompile that clang refuses. | No (pre-existing) | `driver.rs` refuses, for x86-64 exe, any function or static symbol that parses as a register. New negative fixture `reject_register_symbol.oc`. |
| R2 | The `_start` check could be bypassed through `--input-kind ocore-mir`: a document may declare `_start -> never` and still `Return` (the MIR verifier admits `Return(None)` in a Never function). | Yes (incomplete check) | `_start` must also contain no `Return` terminator. New check `termination.*.mir_never_with_return` crafts such a document, proves it is otherwise valid (`--emit asm` accepts it), and requires `--emit exe` to refuse it. |
| R3 | More accepted-but-mis-encoded forms: 8-bit `imul` in 2/3-operand form; push/pop/call/jmp ignoring operand width (`push ax`, `push eax`, `call eax`, `call dword ptr [m]`); 32/16/8-bit address registers (no `67` prefix is emitted); negated register terms (`[rbx-rcx]` encoded `[rbx+rcx]`); rip mixed with a base or index; `rep` before any mnemonic (`rep nop` became `pause`). Not reachable from current codegen. | No (pre-existing; 383 corpus lines still failing at `0e8ac2c3`) | All refused. The classes were added to the differential corpus, and unit tests pin them. |
| R4 | `[rbx-9223372036854775808]` panicked on multiply overflow in debug builds (via the new i64::MIN parse). | Yes | Checked arithmetic; refused with an error. |
| R5 | The strace fault-injection check (`inject=execve:…:when=2+`) was **vacuous**: strace counts per traced process, so a child's first `execve` is never failed. The reviewer showed `--emit obj` still started clang under it. | Yes (a test defect, and a wrong claim in the first commit message) | Removed. Replaced by a seccomp launcher (`noexec_launcher.c`, below) whose positive control must fail for the stated reason. |
| R6 | Any line containing `xmm`/`ymm` was refused, so a valid program with a function named `symmetric` failed. | No (pre-existing; fail-closed) | The check now matches register tokens (`xmm0`…), not substrings. |
| R7 | Differential oracle holes: the addend matched symbols by prefix and ignored hex; only the first fixup was compared, and the fixup kind was not; `label: insn` lines were dropped from the harvest. | Yes (test) | Exact symbol and hex parsing; every fixup is compared by count, offset, kind and symbol; labelled lines are harvested. |
| R8 | Weak acceptance checks: several refusals were accepted with no message check; the `reject_no_start` needle matched the filename; `rc == 128+N` counted as a trap; a missing `.s` was skipped silently; a missing runner raised `TypeError`. | Yes (test) | Each check now requires its specific diagnostic; only death by signal counts as a trap; a missing `.s` or runner is UNMET. |
| R9 | A mismatched `extern "C" fn finish(..) -> never` declaration paired with a returning definition compiles and dies with a defined `ud2` SIGILL. | No | Recorded. This is a general O-core declaration-consistency issue, not specific to the exe path. |

Reviewed and left unchanged, recorded as open items:

1. **Architecture.** The encoder consumes re-parsed codegen assembly text
   rather than typed machine operations. The parser is strict and refuses
   anything it does not encode faithfully, and R1 shows why the text boundary
   needs the driver-side symbol check.
2. **Target label.** The executable is a Linux process image emitted for
   target `x86_64-unknown-none`; there is no Linux execution profile in the
   target catalog.
3. **ELF hardening.**
   - There is no `PT_GNU_STACK`. On the physical kernel, 7.2.12, the stack
     mapped `rw-p`; x86-64 kernels before 5.8 apply `READ_IMPLIES_EXEC` to
     such binaries.
   - The ELF headers and `.rodata` are mapped R+X.
4. **Page size.** `p_align` is fixed at 4096, so RX and RW segments can share
   a 16 KiB or 64 KiB page. That matters for AArch64 kernels with larger
   pages.
5. **Section alignment.** Alignment above 4096 is silently capped.
6. **Output writes.** The output is written in place, not written to a
   temporary file and renamed. A compilation that fails before writing leaves
   an existing output untouched (tested).
7. **Entry ABI.** `_start` is compiled as an ordinary function but entered
   with `rsp ≡ 0 (mod 16)` and no return address, so its callees see a stack
   8 bytes off the SysV boundary. No alignment-sensitive code is emitted
   today.
8. **Unsupported, refused explicitly.** Lock-prefixed atomics, FP/vector,
   privileged instructions, inline `asm!`, `imul r, m`, and the mnemonics
   `cmov*`, `bsf`, `cdqe`, `movabs` and `pause`.

## Acceptance results

`tests/ocorec_native_exe_acceptance.py` counts every check as PASS, FAIL or
UNMET, and labels execution physical, emulated or static.

| Run | Revision | Host / environment | PASS | FAIL | UNMET |
|---|---|---|---:|---:|---:|
| build + run | 41a0ff7f | phone build; x86-64 emulated | 48 | 6 | 2 |
| run | 41a0ff7f | Mac mini, **physical** | 14 | 4 | 0 |
| build + run | 0e8ac2c3 | phone build; x86-64 emulated | 57 | 0 | 2 |
| run | 0e8ac2c3 | Mac mini, **physical** | 17 | 0 | 0 |
| build + run | this change (final) | phone build; x86-64 emulated | **60** | **0** | 2 |
| run | this change (final) | Mac mini, **physical** | **17** | **0** | 0 |
| build + run | `a53047bf`, mini release `ocorec` (rustc 1.97.1) | Mac mini: built and executed on the same **physical** x86-64 host | **57** | **0** | 2 |

- **UNMET.** In every run, these are AArch64 and RV64GC exe emission.
- **Physical failures at `41a0ff7f`.** D (`arith`, `control`), B
  (`aligned_frame`) and E (`start_returns`).
- **Final round.** The phone suite adds `reject_register_symbol`,
  `mir_never_with_return` and the restricted environment. The 16 executables
  are byte-identical to the `0e8ac2c3` build, because the second round
  changed only refusals.
- **The x86-64-hosted run.** It has 57 checks rather than 60 because strace is
  not installed on the mini, so the three trace checks did not run.
- **Determinism across hosts and toolchains.** Two builds of `ocorec` produce
  **byte-identical** output: 8 of 8 executables and 8 of 8 retained assembly
  files.
  - aarch64, dev profile, rustc 1.100.1
  - x86-64, release profile, rustc 1.97.1

The suite covers the following:

- **Behaviour.** Every fixture's stdout and exit status (or terminating
  signal) is compared with a Python oracle written from the declared profile:
  wrapping at the declared width, signed division truncating toward zero,
  remainder taking the dividend's sign, shift counts below the width, `as`
  truncating or sign-extending.
- **Reference.** An executable is built from the same retained assembly with
  clang's integrated assembler and ld.lld. Oracle, owned executable and
  reference agree on every fixture, physically.
- **Third agreement on `control`.** A C version built with gcc `-O0` and
  `-O2` prints identical bytes.
- **Negative controls.** Each must fail with exit status 1, its specific
  diagnostic, and no output file:
  - an atomic (lock-prefixed) instruction
  - an unresolved provider symbol
  - inline `asm!`
  - `hlt`
  - a missing `_start`
  - a register-named symbol
  - a returning `_start` (from `.oc`, and from a crafted MIR document)
- **Target inventory.** It fails closed: a catalog target missing from the
  suite is FAIL; an unimplemented target must refuse explicitly (UNMET); an
  unimplemented target that starts emitting is FAIL until coverage is added.
- **Determinism.** Output bytes are identical across working directory,
  environment (`TZ`, `LANG`, `SOURCE_DATE_EPOCH`) and output name.
- **CLI safety**, with each specific diagnostic checked:
  - `-o` naming the input, or a symlink to it, is refused and the input is
    left unchanged.
  - `-o -` is refused.
  - A failed compilation leaves an existing output intact.
- **ELF structure.** An independent reader checks:
  - `ET_EXEC` and the expected machine;
  - only `PT_LOAD` segments, with no interpreter or dynamic section;
  - no W+X segment;
  - `p_vaddr ≡ p_offset (mod p_align)`;
  - the entry point lies inside an executable segment;
  - no 4 KiB page is shared between segments with different permissions.

Encoder differential against LLVM. The synthetic corpus, extended after the
review, covers:

- every general register;
- base/index/scale shapes, including rsp/rbp/r12/r13 bases;
- 8/16/32/64-bit operands for each form;
- immediate edges, fixup forms and out-of-range values;
- wrong-width and malformed operands;
- must-refuse controls.

The repository codegen corpus is every distinct instruction line from the 170
repository `.oc` programs that compile standalone, plus the fixtures.

| Corpus | Encoder | Lines | Silent-miscompile lines (MISMATCH + FIXUP + ACCEPTS_BAD) |
|---|---|---:|---:|
| synthetic + fixtures | 41a0ff7f | 45,694 | **6,532** |
| synthetic + fixtures | 0e8ac2c3 (before review) | 45,694 | **383** |
| synthetic + fixtures | this change (final) | 45,694 | **0** |
| repository codegen | 41a0ff7f | 25,616 | **1,014** |
| repository codegen | this change (final) | 25,616 | **0** |

The final encoder refuses 16 repository codegen lines, all declared
unsupported: 8 lock-prefixed atomics, 7 privileged port-I/O, `cli` and `hlt`
instructions from kernel code, and one `pause` from an inline `asm!`
template. The exe path refuses inline `asm!` before encoding.

Other checks:

- `python3 scripts/check_language_sources.py validate`: passes, with 500
  sources classified.
- `check` (`ocorec` at `0e8ac2c3`, phone `O`): 499 of 499 sources parse as
  expected. The final change adds one fixture, which parses under the final
  `ocorec` in the acceptance suite.
- Existing unit tests (`cargo test -p ostadix-api --lib -- ocore::native_exe
  ocore::driver::`, phone):
  - `41a0ff7f`: 41 passed, 16 failed.
  - `0e8ac2c3`: 47 passed, 16 failed.
  - Final change: 49 passed (the 41 plus 12 encoder tests), 16 failed.
  - The failure sets are identical. Every failure is `Permission denied (os
    error 13)` in `driver::configured_assembly` (14) or
    `driver::native_mir_route` (2), from Android's ban on app-created hard
    links. They are environmental and predate this change.
  - These tests were not re-run on x86-64 Linux. The `41a0ff7f` commit
    reports 48/48 driver and 10/10 native_exe there.
  - The 12 encoder unit tests (6 golden-vector, 6 refusal) also pass when the
    encoder is compiled standalone with `rustc --test`.

## No external assembler or linker

These checks ran on the phone (aarch64 build host):

1. **Process trace.** Under `strace -f`, `--emit exe` performs exactly one
   `execve` (the compiler itself) and no process spawns. Positive control:
   `--emit obj` starts `clang`, and the tracer records it.
2. **Restricted environment.** `tests/fixtures/ocorec_native_exe/noexec_launcher.c`
   installs a seccomp filter (unprivileged, `PR_SET_NO_NEW_PRIVS`) that fails
   every `execve`/`execveat` with EACCES except the launcher's own raw-syscall
   exec of the compiler. The filter is inherited by every child.
   - Under it, `--emit exe` produces a byte-identical executable.
   - The positive control, `--emit obj`, must fail because its clang cannot
     start. It does: `failed to run …/clang: Permission denied (os error
     13)`.
   - Before each run, the launcher must first show that it can start the
     compiler (`--version`).
3. **Empty PATH.** Output is identical with `PATH=/nonexistent`.

The restricted-environment proof also passes on the x86-64 host, with the
mini's release `ocorec` of `a53047bf`:

- `--emit exe` produces a byte-identical executable.
- The positive control fails with `failed to run /usr/bin/clang: Permission
  denied (os error 13)`.

strace is not installed on the mini, so the process trace ran only on the
phone.

## Measurements

These are measured separately, as the brief requires. Nothing here equates
size with speed. Every measured executable is byte-identical in the final
change.

**Size and loader metadata.** Every executable is static with no section
headers. The 120-byte container (64-byte ELF header plus one 56-byte program
header) is identical to the hand-built 164-byte experiment. The compiled hello
world is larger because of unoptimized codegen (frame setup, stack slots) and
alignment.

| Program | File (B) | ELF + program headers (B) | RX payload (B) | RW (B) | Page padding (B) |
|---|---:|---:|---:|---:|---:|
| hello | 287 | 120 | 167 | 0 | 0 |
| exit_code | 251 | 120 | 131 | 0 | 0 |
| bounds_trap | 2,027 | 120 | 1,907 | 0 | 0 |
| aligned_frame | 4,219 | 120 | 4,099 | 0 | 0 |
| calls | 4,459 | 120 | 4,339 | 0 | 0 |
| static_data | 4,232 | 176 | 3,530 | 136 | 390 |
| arith | 5,804 | 120 | 5,684 | 0 | 0 |
| control | 7,052 | 120 | 6,932 | 0 | 0 |

**Compile latency.** Phone, dev-profile `ocorec`, `control.oc`, median of 3,
including process start:

| Emit | Median |
|---|---:|
| `asm` | 62 ms |
| `exe` (in-process encode, link, write) | 105 ms |
| `obj` (external clang, no link) | 223 ms |

On x86-64, with the mini's release `ocorec` (pinned toolchain, no LTO):

| Emit | Median |
|---|---:|
| `asm` | 4.2 ms |
| `exe` | 6.9 ms |
| `obj` (external clang, no link) | 47.7 ms |

These numbers compare paths, not absolute speed.

**Startup, runtime and peak memory.** Mac mini, physical. The tool is
`evidence/.../mini/exeprobe.c`:

- latency: 500 `fork`+`execve`+`wait` cycles, timed with `CLOCK_MONOTONIC`;
- peak memory: the program's own `VmHWM`, read at its `PTRACE_EVENT_EXIT`
  stop.

| Program | Owned exe (B / median µs / KiB) | clang+ld.lld reference (same assembly) | C glibc |
|---|---|---|---|
| hello | 287 / 368 / 8 | 1,288 / 386 / 12 | static -O2: 785,408 / 572 / 636; dynamic -O2: 15,952 / 966 / 1,588 |
| control | 7,052 / 689 / 12 | 8,040 / 682 / 16 | static -O2: 785,512 / 723 / 708; -O0: 740 / 704 |
| calls (`fib(25)` recursion) | 4,459 / 3,604 / 24 | 5,872 / 3,628 / 28 | — |

Interpretation:

- The same instruction stream runs at the same speed whether `ocorec` or
  LLVM encoded it.
- The freestanding executables start 200–600 µs sooner than glibc programs
  because they skip libc initialization and the dynamic loader, not because
  of file size.
- Peak RSS is 8–24 KiB, against 636–1,588 KiB for the C baselines.
- Compute is slower than gcc `-O2`, because codegen is unoptimized; for
  `control`, roughly 2× slower once about 360 µs of measured process cost is
  subtracted. That figure is an estimate, not a separate measurement.
- At exit, `/proc/PID/maps` shows no writable and executable mapping, and the
  stack is `rw-p`.

**Dependency closure.**

- Owned executables: only `PT_LOAD` segments, with no interpreter, dynamic
  section, libc or runtime.
- C dynamic: `libc.so.6` and `ld-linux-x86-64.so.2`.
- C static: no dependencies, but 785 KB, with TLS, RELRO, GNU_STACK and NOTE
  segments.

## Process record

These are corrections made during the work, recorded so the evidence can be
trusted:

1. **The first physical run is void.** It executed bytes I had typed by hand
   instead of copying `ocorec`'s output (SIGSEGV, sha256 `cb72fa4e…`, which
   did not match `f7c66c2b…`). Every later transfer was gated on SHA-256.
2. **The first startup measurement used Python and was discarded.** Children
   of a large parent inherit its pre-exec `ru_maxrss`, so every program
   reported about 26 MB. The ptrace `VmHWM` probe replaced it.
3. **Early differential runs over-reported fixup mismatches.** LLVM prints
   PC-relative fixup values without the field's implicit −4.
4. **The first commit's "execve fault injection" evidence was vacuous** (R5).
   The seccomp launcher replaced it. Its first version also failed for an
   environmental reason: Termux's `LD_PRELOAD` `execve` wrappers pass their
   own path buffer, so the launcher now uses the raw syscall. Its positive
   control now also requires the stated failure reason.

## Reproduce

```bash
cargo build --bin ocorec                      # any profile
python3 tests/ocorec_native_exe_acceptance.py all --ocorec target/debug/ocorec \
    --bundle /tmp/exe-bundle --trace --report /tmp/exe-report.json
# split hosts: `build` on the compiler host, copy the bundle, then on the
# execution host:
python3 tests/ocorec_native_exe_acceptance.py run --bundle /tmp/exe-bundle --measure 200
python3 tests/ocorec_native_exe_encoder_diff.py [--harvest file.s ...] [--encoder path.rs]
```

## Remaining work

- **AArch64 and RV64GC encoders** (in progress elsewhere; not part of this
  change). When they land, set their `TARGETS` entries to `implemented`. The
  fixtures already import per-target syscall numbers. Runners: AArch64
  physical on the Pixel (4 KiB pages) and RV64 under qemu-riscv64. Their
  encoders need the equivalent of R1 (register-named symbols) for their own
  register names.
- **RIP-relative addends** in `native_exe.rs` fixups.
- **ELF and process contract:** `PT_GNU_STACK`, an R-only rodata segment, a
  temporary-file-and-rename output, the `_start` alignment contract,
  `p_align` for 16/64 KiB page kernels, and a Linux execution profile in the
  target catalog.
- **A typed machine-operation interface** between codegen and the encoder.
- **A general O-core declaration-consistency check** (R9).
