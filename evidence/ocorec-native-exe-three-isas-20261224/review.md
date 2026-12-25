# Independent review: `ocorec --emit exe` for x86-64, AArch64 and RV64

Part 1 reviews commit `829179ef` (branch `ocorec-exe-three-isas`) against published master `b6a4d9d8`.
Part 2, at the end, reviews the fixes made in answer to part 1, up to commit `4ad10d5d`.

Everything under "Confirmed defects" was run. What I only read is marked as read.

One script reproduces every defect of part 1: `work/repro/all.sh` (its last output is
`all.log` beside it). Input files named below without a directory are in `work/repro/`.
`cmp3.py FILE.oc --isa ISA`, in `work/bin/`, runs one program four ways: `--emit exe`;
GNU as + ld on `--emit asm`, without and with `--function-sections --data-sections`; and clang + lld on
`--emit obj`.

References used: GNU as and ld 2.42, clang, lld and llvm-mc 18, qemu-user. x86-64 programs ran natively.

## Verdict on 829179ef

Not ready to publish. Defects 1, 2 and 3 break the rule that a program must never be silently miscompiled, on
all three ISAs. All three need inline assembly that holds more than plain instructions (a directive, a `;`,
a comment, an unusual number). I found no wrong byte in any image that comes only from code the compiler
generates, and none of the `.oc` files in the repository triggers these defects today.

The encoders, the layout, the ELF image, the entry code and the process contract held up under everything I
tried. The weak point is one function, `parse_assembly`, plus the operand text handling behind it.

## Confirmed defects

### 1. The statement after `;` on a directive line is dropped

- Severity: silent miscompile, all three ISAs.
- Master: not reachable. It refuses every `asm!` block ("native executable emission does not support inline
  asm! blocks or @naked functions").
- Cause: `native_exe.rs:407-408` ignores `.file .globl .local .type .size` together with the rest of the line.
  `.section NAME,"flags" ...` and `.text .data .bss` drop the rest of their line as well.

`semicolon_x86_64.oc`:

```
module m;
@no_mangle
pub unsafe fn _start() -> u64 {
    let mut total: u64 = 5;
    asm!(".globl marker; add rax, 37", inout("rax") total -> total, options(nostack));
    return total;
}
```

```
ocorec semicolon_x86_64.oc --target x86_64-unknown-none --emit exe -o /tmp/p; /tmp/p; echo $?
```

Observed: 5. Expected: 42. GNU as + ld (both section modes) and clang + lld all give 42, because `;` ends a
statement in all three dialects. `semicolon_aarch64.oc` and `semicolon_riscv64.oc` give the same 5 and 42.

`python3 work/t1/alldirs.py` shows that eight directive forms lose the statement:
`.file`, `.globl`, `.local`, `.type`, `.size`, `.section NAME,"ax"`, `.section NAME` and `.text`. A `;` after
`.option`, `.intel_syntax`, `.balign`, `.zero` or `.byte` is refused, which is right.

Fix: read every directive to its end and refuse whatever is left over.

### 2. The rest of a function disappears after a section switch in `asm!`

- Severity: silent miscompile, all three ISAs.
- Master: not reachable (same refusal as above).
- Cause: section state is tracked only for `.section NAME`, `.text`, `.data` and `.bss`. Any other directive is
  stored as an "instruction" of the section it stands in (`native_exe.rs:423-426`) and is refused only if that
  section is reachable. A switch nearly always leaves the parser in a section that nothing reaches, so the
  rest of the function goes there and vanishes.

`previous_x86_64.oc`:

```
module m;
@naked @no_mangle
unsafe fn answer() -> u64 {
    asm!(".section .text.helper,\"ax\"\nhelper: ret\n.previous\nmov eax, 42\nret");
    loop {}
}
fn other() -> u64 { return 7; }
@no_mangle
pub unsafe fn _start() -> u64 { let a: u64 = answer(); return a + other() * 0; }
```

Same command as in 1. Observed: 7, because `answer` is empty and runs into the function behind it. Expected: 42.

| Trigger in the template | Files | `--emit exe` | GNU as + ld | clang + lld |
| --- | --- | --- | --- | --- |
| `.previous` or `.popsection` | `previous_{x86_64,aarch64,riscv64}.oc` | 7 | 42 | 42 |
| comment (or `;`, `/* */`) after a `.section NAME` without flags: it becomes part of the name | `comment_*.oc` | 7 | 42 | 42 |
| subsections, `.text 1` and `.text 0`: the number is ignored | `subsection_*.oc` | 7 | 42 | 42 |
| the common `.section .rodata` ... `.text` pattern | `textidiom_*.oc` | 7 | 42 | 42 |
| `.macro nop` in a function that nothing reaches | `small/macro_unreachable.oc` (x86-64) | 21 | 28 | 28 |
| `.section .data.x,"a"`: both assemblers add the write flag that the name implies | `dataflags_x86_64.oc` | SIGSEGV | 42 | not comparable |

Notes:

- Outside `@naked` functions the same patterns end in SIGSEGV or SIGILL (`work/t1/prev.oc`).
- The `.text` pattern is the likely one in practice. It is right with `--emit obj` and `--emit asm`, and wrong
  with `--emit exe` only because that mode gives each function its own section. GNU as refuses the
  `--function-sections` text, because `.size f, .-f` is then not constant. `ocorec` ignores `.size` and so
  misses the one check that would have caught this. In my syntax fuzz about three quarters of the programs that
  GNU as refuses and `ocorec` accepts are this case (276 of 372, 280 of 382 and 274 of 377).
- The unit test `only_what_the_entry_reaches_is_kept` (`native_exe.rs:1032`) asserts that an unknown `.macro` in
  unreachable code is ignored, so it pins the mechanism down.
- It contradicts `docs/OCORE.md:209-211` ("So is every line of inline assembly that the encoder does not know")
  and the module comment of `native_exe.rs`.

Fix: refuse unknown directives even in unreachable code, refuse arguments of `.text .data .bss`, accept only
`NAME` or `NAME,"flags"[,@type]` after `.section`, and check that each `.size f, .-f` stands in the section
where `f` is defined. Refusing all section directives in inline assembly would be simpler and just as good.

### 3. Operand text is read differently from an assembler

- Severity: silent miscompile for (a) and (b), wrong acceptance for (c).
- Master: not reachable from a program, since it refuses `asm!`. The compiler itself emits none of these forms.

(a) Nested signs, x86-64. `signed_terms` (`native_exe_x86_64.rs:88`) skips the empty term between two signs, so
the last sign wins. `negneg_x86_64.oc` has `total = 34` and the template `lea rax, [rax - -8]`.
Observed: 26. Expected: 42, which GNU as + ld gives; clang refuses the line. `[rbp--8]`, `[rax-+8]` and
`[rax+-+8]` are wrong in the same way. `[]`, `[rax+]`, `[rax-]` and `[8+]` are accepted although both
assemblers refuse them; `[]` becomes absolute address 0.

(b) A numeric label reference with a leading zero, all ISAs. `label_x86_64.oc` has the template
`jmp 011f\n9: mov eax, 9\njmp 5f\n11: mov eax, 11\n5: nop`. Observed: 11. Expected: 9, from GNU as + ld and from
clang + lld, on all three ISAs (`label_aarch64.oc`, `label_riscv64.oc`): both assemblers read `011f` in octal.
`parse_int` knows this rule and refuses such numbers, but `NumericLabels::refer` (`native_exe.rs:355`) uses plain
`parse::<u32>()`. Nobody writes this on purpose; it is a hole in a rule the code otherwise keeps.

(c) Accepted although both assemblers refuse it, or read it as something else:

- AArch64 `x01`, `w007` and `x+1` are taken as registers (`native_exe_aarch64.rs:54`, also a plain `parse()`).
  `padreg_aarch64.oc` (`add x0, x0, x09`) runs and gives 42; GNU as and clang refuse it. With a label `x` in the
  file, `mov x0, x+1` is an immediate for GNU as and `mov x0, x1` for `ocorec`.
- AArch64 `[x1]!` without an offset, a trailing comma (`cbz x0, foo,`) and `#-0` on exclusive loads. Harmless.
- Unicode white space, vertical tab and form feed count as white space (`str::trim`, `char::is_whitespace`).
  Harmless as far as I can see: the assemblers refuse such a line or name a symbol that does not exist.

Fix: allow one sign between two terms and no empty term; accept a label or register number only in its canonical
spelling (`code.to_string() == number`).

### 4. `--keep-asm` can overwrite the previous executable

- Severity: robustness, and a regression from master.
- Cause: `emit_executable` (`native_exe.rs:86-103`) creates parent directories and writes the `.s` file before it
  encodes and links, and compares the two outputs only as path text. Master linked first and compared inodes.

With an existing `prog` and `prog.s` a hard link or a symbolic link to it:

```
ocorec small/ok.oc --target x86_64-unknown-none --emit exe -o prog; ln prog prog.s
ocorec small/fails_late.oc --target x86_64-unknown-none --emit exe --keep-asm -o prog
```

| Case | Master | 829179ef |
| --- | --- | --- |
| failing compile, hard or symbolic link | `prog` is kept | `prog` now holds assembly text |
| successful compile, symbolic link | refused: "executable output and retained assembly must be distinct files" | "kept prog.s", but `prog.s` is the ELF file |
| failing compile, unrelated existing `prog.s` | kept | overwritten |
| failing compile, `-o new/dir/prog` | no directories created | `new/dir` is created |

The first row contradicts `docs/OCORE.md:214-215`: "If compilation fails, a file that already had the name is
left as it was." One corner is not a regression: if `prog.s` is a symbolic link to a `prog` that does not exist
yet, master also reports the ELF file as the kept assembly.

Fix: link first, compare the files and not only the paths, and write the `.s` file through a staged file too.

### 5. Valid names are refused

- Severity: wrong refusal, explicit.
- x86-64, names with `xmmN`, `ymmN` or `zmmN` between underscores. `small/xmm_name.oc` calls `fn save_xmm0`.
  Observed: "floating-point/vector instruction is not supported by native exe emission: call _O_m__save_xmm0".
  Expected: exit status 42, as GNU as, clang and the other two ISAs give. **Master has this defect too.** Cause:
  `encode_line` searches every token of the line, symbol names included (`native_exe_x86_64.rs:788`).
- AArch64, names such as `x01`, `w007` and `x030`. `small/padded_name.oc` calls `@no_mangle fn x01()`. Observed:
  "unsupported AArch64 instruction for native exe emission: bl x01". Expected: 42, as GNU as + ld and
  clang + lld give. Statics with such names fail in the same way. New, since master had no AArch64 executables.

Fix: apply the vector check to operands that are not symbols; the register fix in 3(c) covers the second case.

### 6. Reachability is decided per section, not per function or static

- Severity: wrong refusal, and documentation. Master refused these programs too, as it linked everything.
- `docs/OCORE.md:193-195`: "Only the functions and statics that `_start` reaches are emitted ... Code that is not
  reachable can therefore use operations or undefined symbols that an executable could not have."
- `small/shared_text.oc`: an unreachable `@link_section(".text.hot") fn idle()` that calls `halt()` shares its
  section with a reachable function. Refused on all ISAs ("privileged instruction 'hlt' ...", "wfi").
- `small/shared_rodata.oc`: an unreachable static in `.rodata` that names a missing extern function. Refused on
  all ISAs ("unresolved symbol 'missing'").
- `small/unreachable_name.oc`: an unreachable `@no_mangle fn cl()` is refused on x86-64 only, because
  `reject_exe_register_named_symbols` looks at every symbol.

Fix: say in the documentation that items with the same `@link_section` are kept or dropped together, or split
such sections per item; let the name check look at reachable symbols only, or document that it does not.

### 7. Documentation and diagnostics

- `docs/OCORE.md:195-199` says that `@link_section` names other than `.text .rodata .data .bss` are refused. For
  functions that is not so: `small/other_section.oc` (`@link_section("hotcode") fn`) compiles and exits with 5.
  A string that carries flags, `"mydata,\"aw\""`, is accepted for a static too.
- `docs/OCORE.md:202-203`: "Storage that starts as zero is mapped but not stored." True for mutable statics only.
  A 1 MiB zero `static` gives files of 1,048,889, 1,048,968 and 1,049,064 bytes (`small/zero_const.oc`); the same
  as `static mut` gives 361, 440 and 536 bytes (`small/zero_mut.oc`).
- The message for a missing entry asks for "a function `_start` declared with @no_mangle or @export". A program
  with `@export pub fn _start()` is refused with that same message (`small/export_start.oc`), since `@export` does
  not change the symbol. Only `@no_mangle` works.
- "returns an integer | Returning exits with that status": only the low 8 bits reach the parent. Small, but the
  table is the place where a reader would look.

### 8. Output names

- Severity: robustness, minor.
- A leftover `.prog.PID.tmp` from a killed run with the same process ID makes the compile fail with "failed to
  write prog: File exists (os error 17)", which names the wrong file. In a container the process ID is often the
  same on every run. Reproduction: `sh -c 'echo stale > .prog.$$.tmp; exec ocorec small/ok.oc --target
  x86_64-unknown-none --emit exe -o prog'`. Master has no staged file, so it does not have this.
- A 250-byte output name fails with "File name too long"; master writes it.
- A label in front of a section directive is lost, which ends in a misleading "unresolved symbol". I saw this with
  raw assembly text only; GNU as accepts such a line.

Fix: use a name that is unique per attempt and does not contain the whole output name, retry when it exists, and
name the staged file in the error.

### 9. Test weaknesses

I changed the implementation on purpose and ran the 33 unit tests, the 16 integration tests with both emulators,
and `tests/ocorec_native_exe_acceptance.py all` as CI calls it. These changes survive all of them (rerun one build
at a time; `work/mut/itmut.log` and `itmut_final.log`):

| Change to the implementation | Why nothing notices |
| --- | --- |
| The status of a `void` `_start` is not cleared, on any ISA | The test uses an empty body, and the kernel starts a process with zeroed registers |
| `exit_group` replaced by `exit` | No test starts a second thread or inspects the system call |
| The exe path starts `/usr/bin/as` by absolute path and ignores the result | `Tripwire` only watches `PATH`; the seccomp check passes because the failure is ignored. `--trace` does catch it (3 FAIL), but CI does not pass `--trace` |
| `--keep-asm`: the check for equal paths is removed, or the `.s` file is not written, or a `.s` file that is an input is accepted | No test covers `--keep-asm` with `--emit exe` |
| The staged file is left behind after a failure | No test makes the rename or the write fail |
| `@interrupt` on `_start` is accepted | No test for it |
| Alignment inside code is filled with zeros, or code sections lose their minimum alignment | No test looks at the padding or falls through it |

Also:

- `tests/ocorec_native_exe_encoder_diff.py`, the strongest encoder check, is not run by CI
  (`.github/workflows/ci.yml` runs only `:1053`, `:1054` and the unit tests at `:1224`).
- No test has a `;`, a comment, `.previous`, `.text`, a data directive or a nested sign inside `asm!`. All five
  `asm!` patterns in the tests are single lines. Defects 1 to 3 live exactly there.

About 30 other mutants were caught, among them: branch reach off by one or two, page size, order of zero sections,
section flags, duplicate symbols, offsets in `.quad`, width of `.word`, numeric labels, `lo12`, `auipc` and `adrp`
arithmetic, `@used`, writing in place, writable and executable sections, high-byte registers with REX, `lock`
prefixes, `ror`, `cset`, `tbz` bit 5, `ldaxr`, `.aq`, `remuw`, `movsx`, the stack argument, and the alignment of the
stack at `_start`.

## Suspicions and notes

Not defects, or not reproduced.

- AArch64 `b` and `bl` have no veneers. Beyond 128 MiB the program is refused explicitly (run: "distance 140000008
  does not fit its instruction"). GNU ld links the same text, because it places the constants elsewhere.
- Without `PT_GNU_STACK` the stack is executable on x86-64 kernels before 5.8. The documentation says so; I only
  read this. On Linux 6.18 the maps are r-x, rw- and a stack that is rw-.
- AArch64 and RV64 programs ran under qemu-user only.
- `-o` on a symbolic link replaces the link. Master writes through it. As root, `-o /dev/stdout > file` would replace
  the link in `/dev`; I tested this with a private link only. Correction: an earlier version of this note said that
  GNU ld writes through a link as well. That is true for a link to `/proc/self/fd/1` and for a link to a file that
  does not exist yet. A link to an ordinary existing file is replaced by GNU ld, gold and lld.
- `pause`, the most common `asm!` line in the repository, is refused on all ISAs. The refusal is explicit.
- Branch relaxation is quadratic in a chain where each long branch lengthens the one before it: 20,000 jumps take
  4.3 s in an optimized build. I did not find a real program that gets near this.
- Padding after data of odd size inside a code section differs from GNU as (6 bytes of data and a 256-byte
  alignment, one program on two ISAs). It can never run.

## Checked and found correct

Encoders, against GNU as and llvm-mc, with my own grammars and not the author's:

- Valid and boundary forms: 243,645 x86-64, 307,166 AArch64 and 183,833 RV64 lines. No mismatch, apart from the
  nested signs in 3(a) and `xchg rax, rax`, which GNU as writes as `nop`.
- Damaged lines (one to three characters or tokens changed): 800,000 per ISA. The encoder accepts 54,642, 61,829 and
  48,852 of them; I compared each one. Everything outside the classes in 3 is encoded like one of the assemblers or
  names an undefined symbol. No panic. Octal, binary and character constants are refused, not misread.

Text and layout, against GNU as + ld with an independent section closure and layout:

- Random multi-section programs, 760 per ISA. x86-64: 760 identical images. RV64: 719 identical, and 41 differ only
  in keeping a short branch at +4092, which is right. AArch64: 482 identical, 237 explicit range refusals, and the
  rest are branches that GNU refuses in sections that `ocorec` drops (105 checked).
- Damaged multi-section programs, 30,000 per ISA: 5,539, 5,420 and 4,238 accepted with identical images. All 63
  differences belong to defects 1 to 3.
- About 25,800 RV64 conditional branches and 2,400 jumps decoded from images: none has a wrong target.
- Chains of 3,000 and 20,000 jumps that lengthen each other: same bytes as GNU as.
- Limits of data references: the same verdict as GNU ld at x86-64 +-2 GiB and at RV64 2^31 - 2049; AArch64 at
  2^20 - 1 pages.

Whole programs:

- 2,390 random O-core programs, each on three ISAs, against an independent model in Python: 7,170 runs and 175,407
  output lines, all correct. Their images: 7,168 identical to GNU as + ld, and 2 differ in padding (see notes).
- 150 random programs per ISA with plain instructions in `asm!`: 450 of 450 images identical.
- The repository's own code: 212 roots on three targets, 377 different images, 97,776 sections, 100 MB. All
  identical, except for one that the reference assembler cannot read (a symbol named `rcx`).
- The repository's SHA-256 in O-core as a standalone program: 76 inputs on three ISAs equal to `hashlib`.
- 26 names that look like registers or operators, on three ISAs: no wrong reference.

Process contract, on three ISAs: 11 integer results, `void`, `never`, five pointer types, `argv`, `envp` and the
auxiliary vector, extern ABIs, `@naked`, `@align(4096)`, recursion. With dirtied registers a `void` `_start` still
exits with 0, so the code is right where the test is weak. The refused signatures are refused.

ELF and output:

- qemu-aarch64 with 4, 16 and 64 KiB pages gives the same output. Programs with only zero storage, with zero-size
  statics and with the largest alignment run.
- Output on an input file is refused in ten spellings (same path, `./`, `sub/..`, links, `.s` onto an input). A
  directory is refused without leftovers. Pipes and `/dev/null` are written through, and the mode of `/dev/null` is
  left alone, which master gets wrong. The umask is honoured, a running executable can be replaced, 40 compilers at
  once never leave a torn file, and a full disk leaves the old file.

Regression against master, 212 roots on three targets:

- `--emit asm`, plain and with split sections: 488 identical outputs and 148 identical refusals each.
- `--emit obj`: 438 identical objects, 148 identical refusals, and 50 refusals that differ only in clang's temporary
  path.

Determinism: a MIR document gives the same executable as its source, 180 of 180. Repeated compiles give identical
files, 540 of 540.

The author's own suites pass here: encoder comparison with 46,349, 80,469 and 29,133 lines; acceptance with
`--trace`, 179 PASS and 0 FAIL; 16 integration tests; 33 unit tests; clippy with `-D warnings`; rustfmt;
`check_language_sources.py validate`; `render_docs.py validate`.

Not covered: real AArch64 or RV64 hardware, kernels before 5.8, images above 2 GiB made by `ocorec` itself (a 1 GiB
static already needs more than 4 GB of memory, because the code generator writes it out as text; that is not new).

## Side effects of this review

- Running **master** as root with `-o /dev/null` changed `/dev/null` to mode 755, because master sets the mode of
  whatever it writes. I restored `crw-rw-rw-`. The reviewed change does not do this.
- I left these behind, all under its directory: `work/`, `ocorec-master`, `target-mut/`, and the git
  worktrees `master/` and `mutsrc/`, whose metadata is in the clone `ostadix`.

# Part 2: review of the fixes, 26af8db7 and 4ad10d5d

Reviewed: `9b1a3167`, `d07b0b59`, `339d25f1` and `26af8db7` with the build `ocorec-26af8db7`, then `4ad10d5d` with
the build `ocorec-new`. Every finding below was reproduced on `4ad10d5d`.
`work/repro/part2.sh` reproduces findings 1 to 4; its output is `part2.log` beside it.

## Verdict on 4ad10d5d

All silent miscompiles of part 1 are gone: each reproduction is now right or refused by name, on all three ISAs.
I found no new wrong program, and no way to make reachable code mean something else than an assembler reads.

Two things to fix before publishing: finding 1, where following links brings back a false "kept prog.s", and
finding 5, where CI should fail because the committed HTML is out of date. The rest is small.

## Correction to part 1

My note on links was wrong in one point, and you acted on it. I wrote that GNU ld writes through a link. For a link to
an ordinary existing file that is not so: GNU ld, gold and lld replace the link (I ran all three, and clang). GNU ld
and gold do write through a link to a file that does not exist yet and through one to `/proc/self/fd/1`; lld replaces
those too. Master follows every link. So following links is what master did, not what linkers do. Both are
defensible. I have corrected the note in part 1.

## Findings

### 1. `--keep-asm`: the kept file can be the executable again

- Severity: robustness. New in `4ad10d5d`; `26af8db7` handles the same case correctly.
- Reproduction, in an empty directory:

```
ln -s prog.s prog
ocorec-fix2 work/repro/small/ok.oc \
    --target x86_64-unknown-none --emit exe --keep-asm -o prog
```

Observed: "wrote prog", "kept prog.s", exit status 0, and `prog.s` is the ELF file. Expected: a refusal, as for the
same link when `prog.s` exists already. Cause: `is_one_file` uses `canonicalize`, which fails for a link whose target
does not exist, so the check passes. Then the assembly is written, the link becomes valid, and `publish` follows it.

Fix: resolve both names once, before anything is written, also when the last target does not exist (`read_link` until
the name is no link, with a limit). Compare the two results, and publish to those same two paths.

### 2. A link that leads nowhere is replaced, not followed

- Severity: documentation, or robustness. `docs/OCORE.md` says "If the name is a link, the file it leads to is
  replaced."
- A link loop (`a -> b -> a`) or a link to itself: "wrote a", and `a` is now a regular file. Master refuses with "Too
  many levels of symbolic links".
- A dangling link `a -> target`: `a` becomes the executable and `target` is not created. Master, GNU ld and gold
  create `target`.
- The same happens where the target cannot be seen, as in a directory without search permission: the link is
  replaced, where master says "Permission denied".

The fix for finding 1 covers all three. A loop should be an error.

### 3. `/proc/self/fd/N` of a deleted file can overwrite an unrelated file

- Severity: robustness, very unlikely.
- Linux shows a deleted file as `/path/gone (deleted)`. If a file with exactly that name exists, `canonicalize`
  returns it. Reproduction: `exec 5> gone; rm gone; echo precious > 'gone (deleted)'; ocorec ... -o /proc/self/fd/5`.
  Observed: "wrote /proc/self/fd/5", `gone (deleted)` is the ELF file, the open file is empty.

Fix: use the resolved path only if it is the same file (device and inode) as `fs::metadata(path)`, and write through
otherwise.

### 4. In unreachable code, a directive behind another token is not refused

- Severity: documentation. Reachable code is safe.
- `docs/OCORE.md` says that a directive "is refused even in a function that `_start` does not reach".
  `acting_directive` looks only at the first token after the labels, and lines that nothing reaches are never encoded.
- Accepted in an unreachable function: `nop; .att_syntax`, `nop; .if 0`, `/**/ .macro nop`, `x : .macro nop`,
  `"x": .macro nop`, and an open comment `nop /*`.
- With `/**/ .macro nop\nadd rax, 7\n/**/ .endm` in an unreachable function and `nop` in `_start`, `ocorec` gives 35 and
  GNU as + ld gives 42. I do not call this a miscompile, because `ocorec` runs what `_start` says.
- In reachable code each of these lines is refused, because no encoder accepts it.

Fix: refuse a template line that contains `;`, `#` on x86-64 and RV64, `//`, `/*` or a quote anywhere, or say in the
documentation that lines in unreachable code are only checked for a leading directive.

### 5. `docs/OCORE.html` was not rendered again

- Severity: documentation, and CI. The last commit that changed it is `18a8a079`.
- It still says "So is every line of inline assembly that the encoder does not know" and "a file that already had the
  name is left as it was". The new sentences on inline assembly, links, shared sections and the low 8 bits are
  missing. I compared six sentences between the two files.
- `render_docs.py validate` passes, since it only classifies the pairs. CI also runs `render_docs.py check` with the
  pinned renderer (`ci.yml:690`, read). I could not run that here, because my renderer has another version.

### 6. Refused although harmless, all explicit

- A `static mut` in `.rodata` that is only read, or that nothing reaches. It worked before; `--emit obj` accepts it.
- `@link_section` names with other characters than letters, digits, `_`, `.`, `$` and `-`, such as `.text.a+b` or
  `.text.f<u8>`. They worked before, and GNU as accepts them.
- Two labels on one line (`3: 4: nop`). The documentation says one on each line, so this is right, but the message is
  odd: "unsupported instruction for native exe emission: 4:: 4: nop".

### 7. Tests

The mutants that survived in part 1 are now caught: the `void` status on each of the three ISAs alone, `exit_group` on
x86-64 and AArch64 together, the interrupt entry, padding in code, the `--keep-asm` cases, the `.s` alias of an input,
and the hidden start of `/usr/bin/as`, which `--trace` in CI now catches. New mutants of the new checks are caught too:
no rule for inline assembly, a rule for the first line only, no check of mutable statics, writing before linking, no
check for one file behind both outputs, no rule for characters, addresses not moved when data items join, links not
followed.

Two changes still survive all suites:

- The staged file is left behind when the write or the rename fails. No test makes either fail.
- The entry is not placed first. Only `hello_minimal.oc` checks the layout, and it has one function.

## Checked and found correct

On `4ad10d5d`:

- The author's suites: 35 unit tests, 21 integration tests with both emulators, acceptance with `--trace` 206 PASS and
  0 FAIL, encoder comparison 0 failing on 46,349, 80,469 and 29,133 lines, rustfmt, `check_language_sources.py
  validate`.
- The new character, label and flag rules do not hit the compiler's own output: 469 different assembly texts from the
  212 roots of the repository, every line read.
- `pause` on x86-64: `f3 90`, the program runs and equals GNU as and clang. `rep pause`, `lock pause` and `pause 1`
  are refused.
- Links that work: a chain of three links to an existing file, a link to a directory (refused), both outputs linked
  to one existing file (refused), a chain from `prog.s` to `prog` (refused), hard links between the two (separate
  files afterwards), a failing compile through a link (target untouched), links to an input (refused, input intact).
- `/proc/self/fd/1` through a private link, redirected to a file, a pipe, `/dev/null` and an appended file, and
  `/dev/stdout` itself as an unprivileged user, redirected to a file, a pipe, an appended file and a deleted file that
  is still open. All 180 bytes arrive each time, and the link stays a link. An appended file is replaced as a whole,
  as with master.
- As an unprivileged user: a link to a writable file in a directory that is not writable is refused, and the file is
  left alone; master overwrote it and then failed. `/dev/stdout` into a directory without search permission works.
- 180 programs with random templates of instructions, labels and data, some with one forbidden line: 126 equal to
  GNU as + ld in both section modes and to clang + lld, 54 refused, all of them programs with a forbidden line.
- 24 random O-core programs on three ISAs: 72 of 72 runs right and 72 images identical. 3,000 damaged x86-64 assembly
  programs: 455 images identical, no difference, and 318 that GNU as refuses for a damaged line that nothing reaches.
  40,000 damaged instruction lines per ISA: no new class.

On `26af8db7`, whose parser, linker and encoders differ from `4ad10d5d` only in the rules named above:

- Section order, against my own layout model with the entry first, then code, then constants: 7,200 of 7,200 random
  x86-64 images identical. AArch64: 941 identical, 448 explicit range refusals, 111 with a branch that GNU as refuses
  in a section that `ocorec` drops. RV64: 6,812 identical and 388 that keep a short branch at the limit; I decoded
  the branches of 600 images (6,394 branches and jumps) and none has a wrong target.
- 130 random O-core programs on three ISAs: 390 of 390 runs right (9,216 lines), 390 images identical.
- Encoders: 64,652 x86-64, 38,028 AArch64 and 31,469 RV64 lines from my grammars without a mismatch, and 60,000 damaged
  lines per ISA without a new class. 4,000 damaged programs per ISA: the only difference was a label in front of a
  section directive, which `4ad10d5d` refuses.
- Long arrays: 60 random arrays of eight element types on three ISAs, zero runs around the limit of 16 included,
  mutable and constant, aligned up to 4,096: 180 of 180 right. The compiler needs 124 MiB instead of 780 MiB for
  8 MiB of zeros, and 26 MiB instead of 156 MiB for 1 MiB of sevens. File sizes are the same as before.
- Statics in 13 section names, mutable and not, shared between the two, zero and not; `_start` in a section of its
  own, behind other functions, and behind data in the same section: right, or refused by name.
- 37 hand-written templates in reachable code (labels in front of directives, tabs, `\r\n`, empty lines, data that
  ends a template and goes on in the next one, a label that repeats a symbol, numeric labels across functions,
  instructions written as data on all ISAs, code behind data of odd size) and 3 section names with a line break in
  them: the same result as the assemblers, or refused.
- Output: stale staged files of the same process number, umask 022, 077 and 000, a directory in place of either
  output, a name of 253 bytes and one of 254 (refused, because the `.s` name is too long), names with a space, a line
  break or a trailing dot, `x.s` and `x.S`, a pipe, `/dev/null`, `/dev/full`, 40 compilers at once (60 runs in
  between, none wrong), a running program replaced, a full disk. No file was torn and nothing was left behind.
  `4ad10d5d` gives the same results, except that a link from `prog` to an existing `prog.s` is now refused instead of
  replaced.

Not covered in part 2: real AArch64 or RV64 hardware, macOS and case-insensitive file systems (the check for `x.S` was
run on Linux only), and any file system other than the local one and tmpfs.

## Side effects of part 2

- The clone `ostadix` and the worktree `mutsrc` are now at `4ad10d5d`, both clean.
- New files: `ocorec-fix` and `ocorec-fix2` in its directory, more scripts and logs in
  `work`, and small directories in `/tmp`. The mode of `/dev/null` and the link `/dev/stdout` are
  unchanged.
