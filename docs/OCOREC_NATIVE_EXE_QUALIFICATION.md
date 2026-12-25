# `ocorec --emit exe`: qualification

`ocorec --emit exe` writes standalone Linux executables for x86-64, AArch64
and RV64GC without an assembler, a linker, libc or a runtime. This record says
how that was checked, what the checks found and what is missing.
[The reference](OCORE.md#standalone-linux-executables) describes how to use it.

There were three rounds, all on 2026-12-24:

| Round | Compiler | Added | Evidence, below `evidence/` |
|---|---|---|---|
| [First](#first-round-x86-64) | `b6a4d9d8` | x86-64 | `ocorec-native-exe-20261224` |
| [Second](#second-round-aarch64-and-rv64gc) | `294118cd` | AArch64 and RV64GC, the emission of reachable sections only, an entry contract, atomics, inline assembly | `ocorec-native-exe-three-isas-20261224` |
| Third | `16b976ac` | Executables made from typed machine operations instead of assembly text, larger programs, older kernels | `ocorec-native-exe-typed-operations-20261224`, `ocorec-native-exe-kernels-20261224` |

What follows is the state after the third round. That round did not change a
single file that the second one had measured, so the
[measurements](#measurements) of size, speed and memory are still those of the
second.

## Status

| | x86-64 | AArch64 | RV64GC |
|---|---|---|---|
| Acceptance suites on such a CPU | Core i7-6800K, Linux 7.0 | Neoverse N2 (virtual machine), Linux 7.0 | Ky X1 in an Orange Pi RV2, Linux 6.6 |
| Acceptance suites emulated | not needed | qemu-user 8.2.2 | qemu-user 8.2.2 |
| [Other kernels](#other-kernels) | 3.13, 4.4, 4.15, 5.4 | 4.4, 4.15, 5.4, 6.8, 6.12, with pages of 4, 16 and 64 KiB | 5.4 |
| Whole programs with the bytes of GNU as and ld | 383 (124.8 MB) | 312 (46.5 MB) | 311 (53.5 MB), 4 of them with other padding |
| Instruction lines that LLVM accepts | 44,381 encoded alike, 1,145 refused | 20,994 encoded alike, 11,265 refused | 9,598 encoded alike, 2,979 refused |

**Qualified on all three:** programs whose reachable code consists of integer
arithmetic, comparisons, branches, direct and indirect calls, bounds checks,
atomics, static data and raw system calls, and inline assembly made of the same
instructions.

**Refused by name, not qualified:** floating-point, vector and privileged
instructions, debug information, imported native modules, thread-local storage,
dynamic linking, and everything else that the encoders do not know.

A line counts as encoded alike if it has LLVM's bytes, or bytes that LLVM
decodes to the same operation. The refused lines are errors, not guesses: forms
that the code generators do not write, such as `csel` or `lock and`.

This is not a claim about general-purpose programs. There is no allocator,
thread or file abstraction behind these executables unless the program brings
its own.

## What the third round changed

Before it, the encoders read the text of the assembly. That worked, but every
form of a line had to be understood again, and a function called `rcx` looked
like a register. Now the code generators produce typed machine operations: an
operation, and registers, constants, addresses and symbols as values.
`--emit asm` and `--emit obj` use the text that these print as. `--emit exe`
encodes and links the values themselves.

Inline assembly is text in the source, so it still has to be read. Each of its
lines can only become labels, data or an instruction of the function it is in.
Before, it was a part of the text around it, and most of the
[second round's findings](#findings-of-the-second-review) were ways in which
one line could move or hide others.

Nothing else was meant to change. That was checked against the compiler
published before this round, `a9402c27`:

| Compared | Result |
|---|---|
| The assembly of 411 programs for each target, in one section, with a section per function, and with one per function and static | 3,237 texts are the same, and 456 programs are refused with the same message. Six texts differ, all of `names.oc`: the quotes around [names like `rcx`](#defects-found-in-the-third-round). |
| The executables of the same programs | 50 are the same, and 1,177 are refused with the same message. Four refusals have a longer message. `names.oc` was refused on two targets and is not any more. |
| 1,200,000 random `asm!` blocks of one to five lines, a third of them damaged | 234,825 gave the same bytes, and 959,176 were refused by both. 5,999 are accepted only now, on RV64: they name registers by number, such as `x15`. |

Compiling got faster for executables and slower for assembly. CPU time in ms
and peak memory in MB, before and after, medians of release builds on the Core
i7:

| Program | Output | x86-64 | AArch64 | RV64GC |
|---|---|---|---|---|
| `control` | `exe` | 4.8 → 3.6 ms, 16 MB | 4.6 → 4.0 ms, 16 MB | 5.2 → 4.2 ms, 16 MB |
| `control` | `asm` | 3.1 → 3.3 ms, 16 MB | 2.7 → 3.0 ms, 16 MB | 3.1 → 3.2 ms, 16 MB |
| World's receipt check | `exe` | 123 → 69 ms, 34 → 40 MB | 116 → 78 ms, 38 → 51 MB | 132 → 80 ms, 40 → 55 MB |
| World's receipt check | `asm` | 43 → 49 ms, 22 MB | 44 → 57 ms, 23 MB | 43 → 54 ms, 22 → 23 MB |
| 64 MiB of zeros | `exe` | 11,498 → 1,531 ms, 542 → 16 MB | 11,568 → 1,549 ms, 542 → 16 MB | 11,674 → 1,626 ms, 542 → 16 MB |
| 64 MiB of zeros | `asm` | 2,949 → 4,053 ms, 542 MB | 3,071 → 4,064 ms, 542 MB | 3,133 → 4,237 ms, 542 MB |
| The kernel | `asm` | 511 → 593 ms, 196 MB | not measured | not measured |

The 16 MB are a floor: the measured process begins as a copy of the script that
measures it.

## How it was checked

No check uses the writer itself as the reference.

| Check | Reference | Result |
|---|---|---|
| `tests/ocore_native_exe.rs`: sources to running programs | values the tests compute themselves | 27 of 27 pass on every CPU |
| `tests/ocorec_native_exe_acceptance.py`: behaviour, ELF structure, refusals, output files | a model in Python, clang with ld.lld, an ELF reader of its own | no FAIL on any host; counts [below](#acceptance-runs) |
| Four self-checks of World in that suite, executables of up to 548 KB | the corpus that the Rust implementation wrote, and the lines that the kernel's own tests require | the same output on every CPU |
| `tests/ocorec_native_exe_encoder_diff.py`: 158,144 instruction lines | llvm-mc and llvm-objdump 18.1.3 and 21.1.8 | no line accepted with another meaning |
| `compare_with_gnu.py`: every O-core program in the repository, all sections, 224.7 MB | GNU as and ld 2.42, and 2.46 for x86-64 and RV64 | no difference except padding |
| `names.py`: functions and statics with 12,045 names that an assembler could take for something else | clang with ld.lld, GNU as and ld | the same result in all four ways of building them |
| `boot.py`: the suite's 15 programs on eleven kernels | the suite's expectations | [all pass](#other-kernels) |
| Process trace and a seccomp filter | strace; every `execve` after the compiler's own fails | the compiler starts nothing, and `--emit obj` fails under the filter |
| The same sources on five hosts | compilers running on x86-64, AArch64 and RV64, one of them on macOS | 93 files, all identical |
| 150 deliberate defects | the test suites | 149 noticed; the other one only costs more passes |
| Independent review | a separate agent with its own generators and models | [below](#independent-review) |
| The complete CI of the repository, on `16b976ac` | GitHub Actions run 51713843888 | every lane passed |

### Acceptance runs

The suites ran on a machine of each ISA, with the compiler built there. A
program for another ISA runs under qemu-user where that is installed. Without
it the check is UNMET, which is not a pass.

| Host | `ocore_native_exe.rs` | Acceptance suite: PASS | FAIL | UNMET |
|---|---|---:|---:|---:|
| Core i7-6800K, x86-64; no emulators installed | 27 of 27 | 251 | 0 | 32 |
| Neoverse N2, AArch64; qemu-user for the others | 27 of 27 | 313 | 0 | 0 |
| Ky X1, RV64GC; qemu-user for the others | 27 of 27 | 313 | 0 | 0 |
| An x86-64 virtual machine; qemu-user for the others | 27 of 27 | 313 | 0 | 0 |
| Apple M1 Max, macOS; compiles only | not run | 204 | 0 | 1 |

`sha256sum */* | sort -k2 | sha256sum` over the bundle gives
`7cf6ae64b0251ba70d756dc80564727cbbaf513d2a988409608a791f677f9646`
on all of them.

### Other kernels

An executable without libc and loader depends on the kernel alone, and the
hosts have only a few. `boot.py` starts others in QEMU with the 15 programs of
the acceptance suite. All 15 pass on every one:

| Kernel | Pages | On the processor | Emulated |
|---|---|---|---|
| x86-64 3.13, 4.4, 4.15, 5.4 | 4 KiB | Core i7-6800K, KVM | yes |
| AArch64 4.4, 4.15, 5.4, 6.12 | 4 KiB | Apple M1 Max, macOS's hypervisor | yes |
| AArch64 6.12 | 16 KiB | Apple M1 Max, macOS's hypervisor | yes |
| AArch64 6.8 | 64 KiB | no | yes |
| RV64 5.4 | 4 KiB | no | yes |

The kernels before 5.8 for x86-64 and AArch64 made the data and the stack of
these programs executable, because the files have no `PT_GNU_STACK` header.

## Defects found in the third round

| Defect | Since | Effect | Now |
|---|---|---|---|
| Numeric labels were counted over the whole program. In a function that nothing reaches, one could stand in a line that was refused, and did not count. | second round | `jmp 2b` in inline assembly silently went to a label of another function | A numeric label belongs to its function. |
| `@align` could lower the alignment of a static below that of its type. | before `--emit exe` | the static could lie at an address that its type does not allow | It can only raise it. |
| In `--emit asm` and `--emit obj`, a function or static with a name like `RCX`, `st` or, on AArch64, `x0` was written as such. | before `--emit exe` | an assembler took it for the register: a call through it, or an error | Such names are in quotes, and `--emit exe` no longer refuses them. |
| Inline assembly could use the names that the linker layer gives its own labels. | second round | an undefined symbol went unnoticed | No symbol can have such a name. |
| `ldr x0, [x1, #0], #8` on AArch64 was accepted. | second round | it is no instruction, and became `ldr x0, [x1], #8` | refused |
| Every element of an array took memory of its own while an executable was made. | first round | 542 MB for 64 MiB of zeros | 16 MB |

## Independent review

AGENTS.md asks for an independent review before a milestone is called
qualified. The agent that had reviewed the second round also reviewed this one:
`c982dfdc`, the first complete state, then the fixes up to `d885fa70`, and
finally the three commits up to `16b976ac`. Its reports are
[retained in full](../evidence/ocorec-native-exe-typed-operations-20261224/review.md).

**It found one silent miscompile**, the jump to a numeric label that heads the
list above. The published compiler had it too, for inline assembly only.

| # | Finding | Resolution |
|---|---|---|
| 1 | `jmp 2b` could reach another function when a function that nothing reaches hid the label. | Fixed. A jump out of the function is refused. |
| 2 | `RCX` was not seen as a register, `xword` was missing from the list of names, and AArch64 names were not quoted at all. | Fixed. Tests use every name that was measured. |
| 3 | Inline assembly could name the labels of the linker layer. | Fixed. |
| 4 | The first state of the change took 5 to 7 times the memory of the published compiler for large arrays. | Fixed. It takes a fraction now. |
| 5 | `@align` could lower the alignment of a static. | Fixed. |
| 6 | No test noticed 12 of 49 deliberate defects. Five of them put wrong static data into executables. | A test for each. |
| 7 | `boot.py` did not notice a wrong page size, output on stderr, a wrong memory map or another kernel than the one asked for. | It checks them. |
| 8 | `compare_with_gnu.py` ended with success for a compiler that always fails. `random_blocks.py` could not have shown an instruction that the new reader no longer knows. | Corrected. The results in the evidence are from the corrected scripts. |
| 9 | Three fixtures were not registered, a page of the reference was out of date, and four sentences were inaccurate. | Corrected. |
| 10 | Three places are more complicated than they need to be. | Left. They change no output. |

**It confirmed**, with its own tools:

- the same assembly as from the published compiler, for the repository's
  programs, 109 random ones and 590 with random static data;
- the same bytes as from the published encoders for 2,769,407 single lines of
  assembly;
- that inline assembly means what GNU as and clang make of it, or is refused:
  1,020 programs with operands, data and shared sections, and 6,000 full of
  numeric labels, which is how finding 1 came up;
- the same meaning for 162,564 printed instructions in GNU as and LLVM;
- 88,518 names on x86-64 and 60,180 on AArch64 and RV64: each one that an
  assembler misreads is quoted, and none is misread in quotes;
- the address and the bytes of every static in 306 executables;
- that the suite's judgement of World's self-checks notices 698 of 1,200
  executables with one flipped bit. The other bits are in code that a passing
  run does not enter.

It ran AArch64 and RV64 under emulation only and booted no kernel. What was
committed after its last report is documentation, evidence and the corrections
of finding 8.

## Measurements

These are from the second round. The files that they describe have not changed
since. Making an executable takes less time now than the last table says; the
[comparison above](#what-the-third-round-changed) has the difference.

Each property is measured on its own. A small file is not evidence of a fast
program. Every program stands next to one that clang and ld.lld built from the
same assembly, so that the two differ only in who encoded and linked them. The
programs are the fixtures of the acceptance suite, and the raw values are in
`measurements.jsonl` for each CPU in the evidence.

**File size in bytes.**

| Program | x86-64 | clang + ld.lld | AArch64 | clang + ld.lld | RV64 | clang + ld.lld |
|---|---:|---:|---:|---:|---:|---:|
| exit_code | 242 | 1,184 | 324 | 1,312 | 464 | 1,680 |
| hello | 273 | 1,288 | 355 | 1,416 | 395 | 1,704 |
| atomic_add | 365 | 1,248 | 500 | 1,392 | 536 | 1,680 |
| static_data | 3,617 | 5,192 | 4,585 | 6,416 | 4,969 | 7,096 |
| aligned_frame | 4,133 | 5,208 | 4,736 | 5,944 | 5,056 | 6,544 |
| calls | 4,280 | 5,872 | 5,568 | 7,560 | 6,896 | 9,184 |
| arith | 5,721 | 7,120 | 7,220 | 8,920 | 8,484 | 10,448 |
| control | 6,681 | 8,040 | 8,068 | 9,696 | 8,628 | 10,664 |

For scale, the C version of `hello` has 816,752, 639,736 and 561,336 bytes when
linked statically on x86-64, AArch64 and RV64, and 15,952, 70,312 and 8,488
when linked dynamically.

`ocorec` stores 120 bytes of headers, or 176 with writable data. Everything
else is code, constants, data or alignment. The reference has 344 to 456 bytes
of headers and 448 to 640 bytes of section headers.

The smallest case is `tests/fixtures/ocore_native_exe/hello_minimal.oc`, a
`@naked` function for x86-64. Its executable is exactly the 164 bytes that were
first assembled by hand: 120 of headers, 33 of instructions, 11 of text. The
ordinary `hello` takes 273, because the code generator gives it a stack frame.

**Code and data in bytes.** Code includes the entry code and alignment.

| Program | Code: x86-64 | AArch64 | RV64 | RV64 compressed | Constants | Writable, stored / in memory |
|---|---:|---:|---:|---:|---:|---:|
| exit_code | 122 | 204 | 344 | 228 | 0 | none |
| hello | 142 | 224 | 264 | 218 | 11 | none |
| atomic_add | 245 | 380 | 416 | 356 | 0 | none |
| static_data | 3,384 | 4,352 | 4,736 | 4,294 | 56 | 1 / 136 |
| aligned_frame | 4,013 | 4,616 | 4,936 | 4,364 | 0 | none |
| calls | 4,128 | 5,416 | 6,744 | 5,674 | 32 | none |
| arith | 5,601 | 7,100 | 8,364 | 7,278 | 0 | none |
| control | 6,561 | 7,948 | 8,508 | 7,806 | 0 | none |

The RV64 reference for these tables is built without compressed instructions,
because `ocorec` never writes any. The column "RV64 compressed" shows what
clang makes of the same assembly with them: 10% to 30% less code than
it makes without them, and no faster program.

**From start to exit in µs, and mapped memory at exit in KiB.**

| Program | Built by | x86-64 | KiB | AArch64 | KiB | RV64 | KiB |
|---|---|---:|---:|---:|---:|---:|---:|
| hello | `ocorec` | 236 | 16 | 324 | 12 | 971 | 8 |
| hello | clang + ld.lld | 245 | 12 | 317 | 12 | 958 | 8 |
| hello | C, static `-O2` | 384 | 648 | 464 | 484 | 1,717 | 428 |
| hello | C, dynamic `-O2` | 557 | 1,624 | 554 | 1,012 | 2,363 | 980 |
| control | `ocorec` | 564 | 16 | 460 | 16 | 1,988 | 16 |
| control | clang + ld.lld | 578 | 16 | 458 | 20 | 2,229 | 16 |
| control | C, static `-O2` | 561 | 716 | 501 | 552 | 1,918 | 500 |
| control | C, dynamic `-O2` | 827 | 1,884 | 625 | 1,472 | 2,709 | 1,244 |
| calls | `ocorec` | 2,123 | 28 | 1,778 | 24 | 13,526 | 32 |
| calls | clang + ld.lld | 2,186 | 32 | 1,776 | 28 | 14,727 | 36 |

Every value is the median of five rounds, each of 200 runs on x86-64 and 100 on
the others. The x86-64 machine is a desktop with other work; its rounds differ
by up to 60%, those of the other two by up to 18%. Memory
is what is mapped when the program ends. The usual `VmHWM` shows 0 for programs
this small on the board's Linux 6.6.

What follows from the table:

- On x86-64 and AArch64 the same instructions take the same time, whoever
  encoded them. Over all eight programs the medians differ by −5% to +5%, less
  than the rounds of a single program do.
- On RV64 six of the eight programs differ by at most 1.3%. The other two
  are faster than the reference, `calls` by 8% and `control` by
  11%. The code generator writes far jumps, which take two
  instructions. `ocorec` uses one where the target is near. The reference keeps
  two, because the assembly tells the linker not to change it.
- An O-core executable starts faster than a C program because it has no libc
  to initialize and no loader. Its small file is not the reason: the reference
  starts in the same time with a file four to five times the size.
- It needs 8 to 32 KiB of memory, and the C programs 428 to 1,884.

**Compiling `control.oc`, in ms.** Medians of 21 runs of a release build on the
Core i7, with the start of the process.

| Output | x86-64 | AArch64 | RV64 |
|---|---:|---:|---:|
| `--emit asm` | 2.4 | 2.6 | 2.7 |
| `--emit exe` | 3.8 | 4.3 | 4.5 |
| `--emit obj`, by clang, not yet linked | 27.9 | 44.4 | 28.2 |

**Dependencies.** The executables contain `PT_LOAD` segments and nothing else:
no interpreter, no dynamic section, no symbols. Compiling them starts no
process and reads the source files only.

**Same behaviour.** On their own CPU, all nine programs of the acceptance suite
print what the model in Python and the reference executable print, and end with
the same status or signal.

## Open items

| Item | Now |
|---|---|
| AArch64 and RV64GC | Done in the second round. |
| Atomics, inline `asm!`, `pause`, a `_start` that returns | Supported since the second round. |
| Typed operations between code generation and the encoder | Done in the third round. |
| RIP-relative operands with an offset or in front of an immediate | Still refused. The compiler writes neither. |
| Alignment above 4096, `p_align` for larger pages, the stack that `_start` finds, writing the output in place | Done in the second round. AArch64 segments are 64 KiB apart. The programs run with [pages of 4, 16 and 64 KiB](#other-kernels). |
| `PT_GNU_STACK` | Still absent. The stack is `rw-p` on current kernels. Kernels before 5.8 for x86-64 and AArch64 make it and the data executable, [as was seen](#other-kernels). The header would take 56 bytes in every file. |
| A read-only segment for the headers and constants | Still open. They share the readable and executable segment with the code. |
| A Linux profile in the target catalog | Still open. The targets are called `*-unknown-none`. |
| Consistency of `extern` declarations (R9) | Still open. It concerns every output of the compiler. |

## What is missing

- Floating-point, vector and privileged instructions. A program that reaches
  one is refused.
- `--emit exe` for native modules and LLVM IR. It takes O-core sources and MIR.
- Debug information and symbols. A debugger or profiler shows addresses only.
- Compressed instructions on RV64. They would make the code 10 to 30% smaller,
  and in these measurements no faster.
- AArch64 branches beyond 128 MiB. They are refused; there are no veneers.
- Fast code. The writer encodes what the code generators write, and they do not
  optimize much: `control` starts sooner than its static C version, but ends at
  about the same time.
- Time and memory for the assembly of large arrays: `--emit asm`, `--emit obj`
  and `--keep-asm` write one line for each element, so 64 MiB of zeros take
  542 MB. A chain of 20,000 jumps that each push the previous one out of
  range takes seconds, whatever the output.
- AArch64 with 64 KiB pages has only been emulated. With 16 KiB pages the
  programs ran on an Apple M1 Max, in a virtual machine.
- i686 and ARMv7. O-core has no code generator for them.

## Reproduce

```sh
cargo build --bin ocorec
# Sources to running programs; the variables name emulators for foreign ISAs.
OCORE_TEST_QEMU_AARCH64=$(command -v qemu-aarch64) \
OCORE_TEST_QEMU_RISCV64=$(command -v qemu-riscv64) \
    cargo test --test ocore_native_exe
# Model, references, refusals, process trace. Needs clang, lld, llvm, strace.
python3 tests/ocorec_native_exe_acceptance.py all --ocorec target/debug/ocorec \
    --bundle /tmp/exe-bundle --trace --report /tmp/exe-report.json
# Instruction lines against LLVM.
python3 tests/ocorec_native_exe_encoder_diff.py
# Whole programs against GNU as and ld. Needs their cross versions.
E=evidence/ocorec-native-exe-typed-operations-20261224
python3 $E/compare_with_gnu.py target/debug/ocorec
# Names that an assembler could take for something else. Needs the same, and lld.
python3 $E/names.py target/debug/ocorec
# Against an ocorec built from a9402c27, and against that commit's linker layer.
python3 $E/same_output.py OLD target/debug/ocorec
python3 $E/random_blocks.py a9402c27 400000 1
# Other kernels; KERNELS in the script has their names. Needs QEMU, downloads them.
python3 evidence/ocorec-native-exe-kernels-20261224/boot.py --ocorec target/debug/ocorec \
    --bundle /tmp/exe-bundle --work /tmp/kernels --accel tcg --report /tmp/kernels.json \
    riscv64-5.4 aarch64-6.8-64k
# Sizes, times and memory on the CPU the bundle's programs are for.
python3 evidence/ocorec-native-exe-three-isas-20261224/measure.py \
    /tmp/exe-bundle x86_64 /tmp/measurements.jsonl
```

`build` and `run` instead of `all` compile on one host and execute on another.

## Second round: AArch64 and RV64GC

This round covers `294118cd`, which added AArch64 and RV64GC, the emission of
reachable sections only, an entry contract, atomics and inline assembly. Its
acceptance runs, comparisons and deliberate defects are in
`evidence/ocorec-native-exe-three-isas-20261224/`, and the
[measurements](#measurements) above are from it.

### Defects found in the second round

The AArch64 and RV64 encoders started from an earlier attempt that had never
been committed. Checking them against GNU as found the first three.

| Defect | Effect | Now |
|---|---|---|
| AArch64 `sub sp, sp, x16` was encoded as a write to the zero register. | silent miscompile of every large frame | fixed |
| RV64 `li` of 0xfffff800 to 0xffffffff added to a register that it had not set. | silent miscompile | fixed |
| `.word` was stored as two bytes on AArch64 and RV64. | silent miscompile of static data | fixed |
| A mutable static in a read-only section compiled. | crash on the first write | refused |
| 64 MiB of zeros took 6.1 GB of memory to compile. | failure on a small machine | 0.6 GB |

The independent review found the others.

### Findings of the second review

AGENTS.md asks for an independent review before a milestone is called
qualified. A separate agent reviewed `829179ef`, the first complete state of
this round, and then the fixes up to `4ad10d5d`. It wrote its own line
grammars, program generators, models and linker comparison. Its report is
[retained in full](../evidence/ocorec-native-exe-three-isas-20261224/review.md).

**It found silent miscompiles, all brought in by accepting inline assembly.**
The first round's version refused every `asm!` block. None of them could be
reached from code that the compiler generates.

| # | Finding | Resolution |
|---|---|---|
| 1 | `.globl name; add rax, 37` lost the instruction behind the separator, on all three ISAs. | Every directive is read to its end, or the program is refused. |
| 2 | `.previous`, a note behind `.section name`, `.text 1`, and `.section .rodata` followed by `.text` moved the rest of a function into another section, from which it vanished. | Inline assembly holds instructions, labels and data, one on each line. Everything else is refused, also in functions that nothing reaches. |
| 3 | `[rax - -8]` lost a sign, `jmp 011f` was read as a decimal label, and AArch64 accepted `x01` and `x+1`. | One spelling for each operand. The rest is refused. |
| 4 | With `--keep-asm`, a failed compilation could overwrite the existing executable with assembly text, if `program.s` was a link to it. | Nothing is written before the executable is complete, and two names of one file are refused. |
| 5 | Functions called `save_xmm0` on x86-64 and `x01` on AArch64 were refused. | Fixed. |
| 6 | Items that share a `@link_section` are kept or dropped together, so that unreachable code in it can still stop a compilation. | Documented. |
| 7 | Four inaccurate statements in the reference, and one in a message. | Corrected. |
| 8 | A leftover temporary file or a 250-byte output name stopped a compilation. | Short temporary names, and a retry. |
| 9 | Several deliberate changes to the code passed every test. | A test for each, and CI runs the LLVM comparison and the process trace. |
| 10 | The fix for links let `program`, a link to a `program.s` that did not exist yet, take the place of the assembly. A link that led nowhere was replaced instead of followed. | Both names go through the check that object output uses, and only a file under its own name is replaced. |
| 11 | In code that nothing reaches, a directive could stand behind `;`, a comment or a quoted label. | Refused there too. |

**It confirmed**, with its own tools:

- 868,793 valid and boundary instruction lines, and every line that the
  encoders still accept out of 2,700,000 damaged ones, finding 3 aside;
- 16,914 random multi-section images, equal to GNU as and ld;
- 7,632 runs of 2,544 random O-core programs, equal to its own model;
- the limits of branch and data references, the process contract with dirtied
  registers, and pages of 4, 16 and 64 KiB under qemu-aarch64;
- that `--emit asm` and `--emit obj` give the same output as on master, for 212
  programs on three targets.

It ran AArch64 and RV64 under emulation only. The commit it did not see,
`294118cd`, resolves findings 10 and 11 and was checked with its reproductions.

## First round: x86-64

This is the record as published in `b6a4d9d8`, for the compiler of that commit.
Its last two sections, on reproducing it and on the work that remained, are
replaced by the ones above.

This records the independent review and acceptance testing of commit
`41a0ff7f` ("ocorec: add --emit exe direct native ELF executable emission
(x86-64)"), the defects found, the fixes in this change, an independent review
of the change itself, and what remains open. Evidence files with SHA-256 sums
are in `evidence/ocorec-native-exe-20261224/`.

### Scope and status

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

### Review findings on 41a0ff7f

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

### Independent review of this change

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

### Acceptance results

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

### No external assembler or linker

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

### Measurements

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

### Process record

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
