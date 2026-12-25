# Review round 3: typed machine operations for `ocorec --emit exe`

Reviewed on a9402c27: 4638e845, d45de51d, c982dfdc, 971a9655, d885fa70, and the
two lines of boot.py in 8ba2244d (no compiler change; I did not review the
three new evidence scripts of that commit, nor anything after it).

Compilers, all in $R = /home/claude/review, debug builds: `base` is a copy of
the published compiler, `new` = c982dfdc, `new2` = 971a9655, `new3` = d885fa70.
The last three I built myself from clean checkouts. Everything below was
executed unless it says "read".

## Result

The serious finding of this round, a jump to a numeric label that silently
went to another function, is fixed, and I found no other wrong program at
d885fa70. What is open (part 2) is small: one name that is not quoted, gaps in
the tests that let real data errors through, and some wording.

Your two questions:

- **Can a line in an unreached function still change the meaning of reached
  code?** I found no way. What is left is a refusal: a label with the same name
  in two functions (2.4).
- **Is any text different from a9402c27 that assembled correctly before?** Yes,
  on x86-64, for names that only one of the two assemblers misread. 90 of the
  88,518 names I tried were read correctly by LLVM without quotes and are
  quoted now. Their objects are byte-identical to those of a9402c27 (90 of 90).
  In the repository only reject_register_symbol.oc has a different text, and no
  assembler read that one correctly.

## 1. Findings that are fixed

| | Finding | Commit | Checked by |
|---|---|---|---|
| 1.1 | High: `jmp 2b` silently reached another function when an unreached function hid the label. Wrong code on all targets, two forms already in a9402c27, four new in c982dfdc | d885fa70 | 11 forms x 3 targets (work/r3/h/gen3.py): all refused with "numeric label 2 ... is not in the same function" |
| 1.2 | High for publication: three `.oc` files not in ci/language-sources.json, OCORE.html stale | d885fa70 | `check_language_sources.py validate` passes; of 117 HTML pages only the two differ that also differ on a9402c27 with my marked 18.0.10 |
| 1.3 | Medium: `RCX`, `Rax`: executable exits 42, `--emit obj` + lld crashes | d885fa70 | rep/upper_rcx.oc, rep/upper_static.oc, rep/xmmname.oc: executable, GNU as + ld and clang + lld all give 42 |
| 1.4 | Medium: 5 to 7 times the memory for large arrays | 971a9655 | table in 2.5 |
| 1.5 | Low: `asm!` could use the linker's own label names | d885fa70 | rep/numname_x86_64.oc, rep/stubname_x86_64.oc: "unresolved symbol" |
| 1.6 | Low: boot.py did not notice a wrong page size, stderr output, a wrong memory map or another kernel, and stopped on a kernel message inside a line | d885fa70, 8ba2244d | work/r3/boot/judge3.py: the good transcript passes, 13 of 14 damaged ones fail with the right reason, as does a good one for the wrong kernel; the 14th (a kernel message before the marker) is harmless and passes |

At d885fa70 itself boot.py called the good transcript failed, because the
guest's shell (busybox 1.36.1 here) writes "Illegal instruction" to the file
that has to be empty. 8ba2244d fixes that.

## 2. Open findings

### 2.1 Low: `xword` is not in the list of reserved names (x86-64)

rep/xword.oc:

    module m;
    @no_mangle fn xword() -> u64 { return 42; }
    @no_mangle pub unsafe fn _start() -> u64 { return xword(); }

    $R/new3 $R/work/r3/rep/xword.oc --target x86_64-unknown-none --emit obj -o /tmp/o

"Expected 'PTR' or 'ptr' token! call xword" from clang. Expected an object.
GNU as and the executable are right. It fails loudly, as in a9402c27. `xword`
and `XWORD` are the only names of my scan that an assembler misreads and that
are not quoted (work/r3/scan.py). `Long`, `Float` and `Double`
are quoted without need, which does no harm.

### 2.2 Medium: wrong static data goes unnoticed

I built one compiler with 49 switchable defects (work/r3/mut/schemata.py, on
c982dfdc) and ran for each the integration test, the unit tests of the
affected modules, the encoder comparison and the acceptance suite. 37 are
noticed. These 12 are not:

| Defect | Effect |
|---|---|
| padding at the end of a struct is dropped | **wrong data in executable and text** |
| `true` in a static is stored as 0 | **wrong data in executable and text** |
| the tag of an enum in a static is always 0 | **wrong data in executable and text** |
| padding behind the tag of an enum, or at its end, is dropped (2) | **wrong data in executable and text** |
| padding between the payload fields of an enum is dropped | only a MIR document can have such a static |
| `.zero N` is printed as N-1 | wrong data in the text only |
| RV64 `.2byte` is printed as `.byte` | wrong data in the text only |
| `.size` is 0; functions get the type `@object` (2) | metadata in the text only |
| `.L` labels in `asm!` are refused | refusal |
| unique labels are numbered in steps of 40 bytes of text | none that I found |

work/r3/rep/data_gaps.oc exits 42. With the defects in bold the same program
exits 12, 37, 41, 41 and 41, without a message. The kernel tests under QEMU may
notice some of them; I did not run those. (When I began, the ready binary in
your target directory dropped struct padding, probably one of your own
experiments. Only the comparison of random programs showed it.)

Suggestion: add to data.oc an array of a struct that ends in padding, a `bool`
that is true, an enum that is not its first variant, and an array of `u16`, and
let one test read them from an executable made through `--emit obj` too.

The tests reach 514 of the 531 places where the generators emit a line. Of the
other 17, eight need a kernel, two cannot be reached (2.6) and two need a MIR
document. The rest are constant indices out of bounds (codegen.rs:358,
codegen_aarch64.rs:380, codegen_riscv64.rs:361) and large frames
(codegen_aarch64.rs:1818, codegen_riscv64.rs:1704; line numbers of c982dfdc).
My own programs reach 529 of 531, with the same output as a9402c27.

### 2.3 Low: AArch64 names are not quoted

A function or static called `x0`, `sp`, `lr`, `lsl` or one of 26 similar names
(work/r3/names2.log) links as an executable and assembles with GNU as, but `--emit obj`
fails in clang, loudly. Quotes help there: LLVM accepts `bl "x0"`. RV64 must
stay as it is: LLVM accepts `call a0` and refuses `call "a0"`.

### 2.4 Low: wording

- docs/OCORE.md: "In a function that `_start` does not reach, none of it
  matters". Two such functions that both contain `x: nop` are refused with
  "duplicate symbol x" (rep/dupunreach.oc). Say "nothing but the names of its
  labels".
- tests/ocorec_native_exe_acceptance.py:492 and 498: "the retained assembly is
  the text the executable was linked from". Since c982dfdc nothing is linked
  from text. The check compares two texts and says nothing about the
  executable; only the run of the reference does.
- Messages repeat the line: "inline assembly `frobnicate`: unsupported
  instruction for native exe emission: frobnicate".
- assembly.rs:5: inline assembly is not quite "the one exception" that is read:
  `parse_section` reads flags out of `@link_section` strings.

### 2.5 Low: cost of 971a9655 where there is much code

Peak memory and CPU time, `base` against `new2` (work/r3/cost.py):

| Input | `--emit exe` MiB | s | `--emit asm` MiB | s |
|---|---|---|---|---|
| 16 MiB of zeros | 186 -> 26 | 23.9 -> 0.9 | 186 -> 185 | 2.7 -> 3.5 |
| 4 MiB of sevens | 61 -> 30 | 6.5 -> 0.7 | 44 -> 45 | 0.5 -> 1.0 |
| 1 Mi structs with padding | 149 -> 110 | 5.5 -> 0.6 | 51 -> 53 | 0.8 -> 1.0 |
| 1 Mi function pointers | 203 -> 286 | 2.9 -> 1.5 | 26 -> 27 | 0.1 -> 0.2 |
| 3,000 functions, x86-64 | 172 -> 207 | 5.2 -> 1.0 | 99 -> 101 | 0.6 -> 0.7 |
| 3,000 functions, AArch64 | 187 -> 255 | 3.7 -> 1.1 | 101 -> 116 | 0.6 -> 0.8 |
| 3,000 functions, RV64 | 185 -> 258 | 3.5 -> 1.0 | 111 -> 102 | 0.5 -> 0.7 |
| `asm!` of 200,000 lines | 41 -> 92 | 1.3 -> 1.2 | 26 -> 26 | 0.1 -> 0.1 |

Executables are made 2 to 25 times faster except from long `asm!` blocks, and
take up to 1.5 times the memory for generated code. `--emit asm` takes 1.2 to
2.1 times the CPU time. These are debug builds; I did not measure release
builds. Nothing here needs action.

### 2.6 Low: more complicated than needed

- codegen.rs:176: the branch for a frame alignment above `i32::MAX` cannot be
  reached, because `@align` stops at 4096 (read: typeck.rs, mir_file.rs).
- `unquoted` in the production parser only serves the assertion in
  `Assembly::push`, which only exists in unit tests: a line of inline assembly
  with a quote is refused before it gets there.
- `operand_from!` exists three times, word for word, and `operations!` nearly so.
- `.type .L_ocore_array_bounds,@function` is a raw directive in all three
  generators although `Note::Type` exists.
- The name of a generated label depends on whether the text is built. That is
  visible in one odd case: an `asm!` line that uses such a name from the text
  (work/r3/rep/genlabel_text.oc) links with `--keep-asm` and is refused without. Harmless.

### 2.7 For the record: differences from a9402c27 that your list does not name

- Zeros behind a function pointer in a mutable static are no longer stored
  (971a9655). Such executables are smaller and give the same memory. Example:
  `struct S { f: fn() -> u64, z: [u8; 300] }` in work/r3/d/ptrzero.oc, 792 ->
  488 bytes on x86-64.
- RV64 inline `lla a0, x7` with a symbol called `x7` is refused, because `x7`
  is read as the register now.
- A jump to a numeric label of another function is refused, as documented.

Not part of this change: `@align(32)` on a static whose type has `@align(64)`
lowers its alignment to 32, in a9402c27 too.

## 3. What I confirmed, and how

### Claim 1, the same text

| Test | c982dfdc | 971a9655 | d885fa70 |
|---|---|---|---|
| repository roots, 3 targets | 215 roots, 4 section modes + exe: 3,225 outputs | the same + exe with `--keep-asm`: 3,870 | 213 roots, 1 mode + exe: 1,278 |
| ... that differ | 4, wording of messages | 8, the same messages | 6: the same 4 and reject_register_symbol.oc |
| random programs | 72 programs, 1,080 outputs, 0 differ | 25, 450, 0 | 12, 216, 0 |
| random static data (work/r3/abdata.py: padding, nested structs, enums, function pointers, zero runs, alignment, shared sections) | - | 560 programs, 6,720 texts, 0 differ | 30, 360, 0 |

Damaged MIR documents on c982dfdc (work/r3/mirfuzz.py): 8,800, accepted or
refused as before; the text of the 2,256 accepted ones is the same.

### Claim 2, the same executables

- 2,769,407 single lines of assembly, both branch forms, against the encoders
  of a9402c27 (work/enc/oldnew.py): no different bytes. New: RV64 registers by
  number. `ldr x0, [x1, #0], #8` is refused now; GNU as and LLVM refuse it.
- 971a9655, 1,680 executables with random data: 1,641 the same file, 39
  smaller with the same memory image (work/r3/memsame.py), all the same with
  `--keep-asm`, whose text equals `--emit asm` with both section options. All
  print what a layout model in Python says.

### Claim 3, inline assembly

- work/r3/labels.py: 6,000 programs full of numeric labels on c982dfdc: 3,604
  refused, 2,331 equal to GNU as (two modes) and clang, 3 equal to clang where
  GNU as relaxes differently, 43 that no assembler builds, and 19 that differed,
  all through finding 1.1. On d885fa70: 120
  programs, 110 refused (most jump to another function), 9 equal to three
  references, one accepted that no assembler takes.
- work/r3/asm3.py: 1,020 programs with operands, data, odd spacing, `\r\n` and
  shared sections on c982dfdc: 1,014 agree with GNU as + ld (two modes) and
  clang + lld, 6 are refused. In 656, unreached functions held lines that no
  executable can hold; the image equals that of a copy without them. d885fa70:
  60 programs, 59 agree, 1 refused.
- 43 of the 6,000 are accepted although no assembler takes them. The three I
  looked at have `.align 3` in an unreached function, which x86-64 assemblers
  refuse. That is as documented.

### Claim 4, an instruction and its text

- 162,564 printed instructions of c982dfdc assembled with GNU as and LLVM: the
  same meaning, except `call qword` and `jmp qword`, which GNU as misread and
  d885fa70 quotes, and `[x1]!` on AArch64, which ocorec accepts in `asm!` and
  both assemblers refuse (known from round 1).
- Your assertion, switched on in the compiler itself (c982dfdc), over all
  repository programs, 12 random ones and 144 outputs with `asm!` templates:
  fires once, on `call rcx`.
- 88,518 names (all of one to three characters, prefixes with numbers,
  keywords, capitals): GNU as misreads 735, LLVM 708, together 795. In quotes
  neither misreads any. ocorec quotes 796 and leaves out only 2.1. All 798
  (the 795 and `Long`, `Float`, `Double`) in one program as functions, as
  statics and as function pointers (work/r3/allnames.py): the executable, the
  object with ld.lld and the text with GNU as + ld in two section modes print
  the same, except for the object with `xword` and `XWORD` as functions.

### Claim 5, panics and cost

No panic in any run above. Cost: 2.5.

### Claim 6, World checks and boot.py

- 1,200 executables of the four World programs with one flipped bit: 698 are
  noticed by the suite's own judgement, 502 are not (code that a passing run
  does not enter). A failed self-check still exits with 0; the suite sees it
  because it compares the output exactly.
- The expected bytes come from tests/fixtures/world_*_v1.hex. tests/world_*.rs
  compare those with the hosted Rust implementation (read), the rest are
  hashlib and lines of the kernel's scripts. Nothing comes from ocorec.
- boot.py: I ran its guest script in a chroot on this host's kernel, 14 of 14
  programs. **I did not boot any kernel**: none is available here and I do not
  download any. What docs/OCORE.md says about Linux before 5.8 is what I know of
  those kernels, not something I ran.

### Your own checks

- d885fa70: acceptance 295 PASS, 0 FAIL, 0 UNMET; tests/ocore_native_exe.rs 26
  of 26 with both emulators; encoder comparison 158,144 lines, 0 failing;
  `cargo fmt --check` clean.
- c982dfdc: acceptance 278 PASS; 879 unit tests of `ocore::` and 24
  integration tests pass with my switchable build and no defect switched on.
- Not run: the unit tests at d885fa70, clippy, the MSRV check, the kernel tests.

## 4. Side effects

I changed nothing outside /home/claude/review and /tmp, did not push and used
no remote machine. Scripts: $R/work/r3, inputs: $R/work/r3/rep.

---

# Review round 4: the three commits after round 3

Reviewed: 87728284, cec1c473, 16b976ac (HEAD of `ocorec-exe-typed-operations`),
and the four scripts in evidence/ocorec-native-exe-typed-operations-20261224.
`new4` is my own debug build of 16b976ac, `base` the published compiler
(a9402c27), both in $R = /home/claude/review. Everything was executed unless it
says "read". Emulated targets ran under qemu-user.

## Result

I found no wrong program, and no program that differs between `--emit exe`,
`--emit asm|obj`, GNU as + ld 2.42 and clang + lld 18, beyond what a9402c27
already did (clang refuses data in `.bss`, an executable takes it). The open
points of round 3 are fixed except for three cosmetic ones (part 3). The new
tests notice every defect I tried that has an effect.

There are five findings. Four are about the evidence scripts, which can miss
things they are meant to show; one is a line that can go.

## 1. Findings

### 1.1 Medium: random_blocks.py cannot see an instruction that the new reader refuses

random_blocks.py:173 keeps only those lines of the corpus that the *new* reader
accepts:

    let base = lines.lines().filter(|line| new::image(target, &[line.to_string()]).is_ok());

Shown by execution ($R/work/r4/blind.py): the script as it is, with one line
added to its copy of the new x86-64 reader that refuses everything beginning
with `imul`.

    python3 $R/work/r4/blind.py imul 200000
    x86_64 seed 1: 200000 blocks, 42230 linked to the same bytes, 157770 refused by both

Nothing else is printed for x86-64. The control ($R/work/r4/blind_control.py)
only changes the filter to "either reader accepts it" and prints

    x86_64 seed 1: 200000 blocks, 40748 linked to the same bytes, 157769 refused by both
      1483  only the published one accepts

The encoder comparison would not fail either: it counts such a line as REJECTED
(read).
For the real readers I have the check that is missing here from round 3:
2,769,407 single lines against a9402c27's reader, at c982dfdc.

So "only the published one accepts", the line that would show a lost
instruction, stays empty. Suggestion: keep a line if either reader accepts it.

### 1.2 Medium: compare_with_gnu.py ends with success when it has compared nothing

Only verdicts that begin with "DIFFERENT" or "the linker" make it fail (line
391), and names are only printed for fewer than six programs (line 393).
$R/work/r4/judge_evidence.py runs its `main` on 12 programs, with the harness
build left out:

| Situation | Output | Exit |
|---|---|---|
| the compiler always fails (`/bin/false`) | "12  no code generation for this target" | 0 |
| GNU as refuses every text | "12  GNU as refuses the assembly" | 0 |

A panic or a new refusal of the compiler, and a text that GNU as no longer
takes (which is how an unquoted `rcx` would show), only change a count. Suggestion:
fail for "GNU as refuses", accept "no code generation" only with the
diagnostics that say so, and always print the names.

### 1.3 Low: compare_with_gnu.py stops comparing at a padded RV64 section

`return "PADDED"` (line 318) leaves the loop over the sections, so what follows
in that program is not compared, and its bytes are not in the total (read).
`continue` with a note would do.

### 1.4 Low: same_output.py and compile_cost.py always exit with 0

same_output.py prints every difference, but ends with 0 also when all 144
outputs differ (the published compiler against `/bin/false`).
compile_cost.py:58 skips a program that a compiler refuses without a word; with
two compilers that always fail it prints nothing and ends with 0. The
directory holds the scripts and none of their output, so a reader cannot see
what they said.

### 1.5 Low, simpler: an exception that no program reaches

assembly_aarch64.rs, `Isa::write`: "A barrier's domain or a system register" is
printed without quotes for `dmb`, `isb` and `msr`. The generator only writes
`daifclr`, `daifset` and `ish` there (codegen_aarch64.rs:1034-1038, 1187, 1248),
and none of these is reserved. Inline lines are printed as they were written.
The only effect is on a message: without the exception, a refused inline
`msr nzcv, x1` is quoted back as `msr "nzcv", x1`. It can go with its two lines
of test, or, cleaner, these words get an operand of their own, so that `Name`
always is a symbol.

Otherwise the three diffs are as simple as they should be.

## 2. Your question 1: wrong or differing programs

**Names on AArch64.** work/r4/scan4.py puts 60,180 names (all of one to three
characters, register-like prefixes with numbers, `_hi`, keywords, capitals)
into every place where the generator prints one: `bl`, `b`, `adrp`, `:lo12:`,
`.xword`.

| | misread without quotes | misread in quotes | misread, but not quoted by ocorec |
|---|---|---|---|
| GNU as 2.42 | 0 | 0 | 0 |
| clang 18 with the flags of `--emit obj` | 582 | 0 | 0 |

ocorec quotes 1,106. The 524 others (`b0_hi` and so on) do no harm. All 1,106 in
one program (work/r4/allnames4.py) as functions, as statics and in a table of
function pointers: the executable, `--emit obj` + lld with and without a section
per symbol, and the text with GNU as + ld with and without them print the same.
This covers `.globl`, `.local`, `.type`, `.size`, labels and section names.

**Names on RV64.** The same 60,180 names in `call`, `lla` and `.quad`: neither
assembler misreads one, and clang refuses all of them in quotes. Not quoting
them is right. The 1,106 names above work through all routes there too.

**Quoted in one place and not in another.** Found none. All places go through
`Symbol`; the only one that does not is 1.5.

**Alignment.** work/r4/align4.oc: over-aligned types alone, in arrays, in a
structure, in a repeated array, empty arrays (`[T; 0]`), enums with a payload,
function pointers, all with `@align` below the type, also in shared sections
through `@link_section`, each behind a one-byte static. All 10 address checks
are 0, and executable and object print the same on all three targets. The
published compiler misplaces some in the same program. In addition 102 random
programs x 3 targets (work/r4/abdata4.py, with `@align(1)` to `@align(4096)`
and empty arrays): address and bytes of every static are what my model says,
306 of 306. 300 of these also ran through `--emit obj` + lld with the same
output; clang refuses the other 6 because my generator put data into `.bss`,
as before.

**Carriage returns.** work/r4/cr.py: 7 separators x 10 endings x 2 shapes on
x86-64 (140 programs), 40 each on AArch64 and RV64. Nothing is misread: the
executable gives what both assemblers give or is refused. On x86-64 every result
equals that of a9402c27. Still refused, as there, although both assemblers take
it: two returns at the end of a line, a return with a space behind it, and one
at the beginning of a line.

**Labels.** The 33 cases of hidden labels are still refused. labels.py (36
programs) and asm3.py (36 programs): no difference.

**The repository.** 213 programs of a9402c27, 3 targets, text and executable:
1,278 outputs, 6 differ, the same as in round 3: four reworded messages, and
reject_register_symbol.oc, whose name is quoted now. So no static of the
repository has an `@align` below its type, and no kernel changes.

## 3. Your question 2: are the old findings fixed?

| Round 3 | Now |
|---|---|
| 2.1 `xword` | object, text and executable give 42 |
| 2.2 unnoticed defects | all 11 that have an effect are noticed (part 4) |
| 2.3 AArch64 names | 10 names as function, static and pointer: 42 on all routes |
| 2.4 wording | the label rule, both comments and the test message are right now. The doubled text in "inline assembly `frobnicate`: ... : frobnicate" is still there; harmless |
| 2.5 cost | no action was needed |
| 2.6 simpler | `operand_from!` exists once. The unreachable branch at codegen.rs:176 and the raw `.type .L_ocore_array_bounds` are still there; harmless |
| 2.7 `@align` below the type | fixed on all targets and routes |

## 4. Your question 3: do the new tests fail?

24 switchable defects in one build of 16b976ac (work/r4/schemata4.py), run
against tests/ocore_native_exe.rs, the unit tests of the changed modules and
the acceptance suite, stopping at the first that notices.

| Defect | Noticed by |
|---|---|
| `@align` may lower the alignment again | unit: an_attribute_can_only_increase_the_alignment_of_a_static |
| a carriage return at the end is not removed | unit: a_line_can_end_with_a_carriage_return |
| AArch64: no quotes at all; not after `:lo12:`; not for `bl` and `adrp`; not for `x31`; not for `_hi`; not for capitals; quotes for `msr nzcv` (7) | unit: a_name_that_means_something_to_an_assembler_is_quoted |
| x86-64: `xword` is not quoted | the same test for x86-64 |
| `.size` without quotes | acceptance: run.x86_64.names.reference |
| struct end padding, `true`, enum tag, padding behind an enum's tag and at its end (5) | integration: static_data_has_the_bytes_of_its_layout |
| padding inside an enum payload, `.zero N-1`, RV64 `.2byte`, `.size 0`, `@object` for functions (5) | unit: a_definition_says_what_it_is_and_keeps_its_padding |
| `.L` labels refused in `asm!` | integration: a_numeric_label_belongs_to_its_function |
| all returns at the end of a line are removed, not one | nobody; harmless, both assemblers take them |
| AArch64: `.xword` without quotes | nobody; no effect, both assemblers read all 1,106 names right there |

## 5. Your own checks at 16b976ac

Acceptance 304 PASS, 0 FAIL, 0 UNMET (without `--trace`);
tests/ocore_native_exe.rs 27 of 27 with both emulators; language sources and
`cargo fmt --check` pass; the HTML pages differ only where a9402c27 differs with
my older marked. Not run: the full unit tests, clippy, the kernel tests, the
harness of compare_with_gnu.py.

## 6. Side effects

None outside /home/claude/review and /tmp. Nothing pushed, no remote machine.
