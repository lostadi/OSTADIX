# O-core Language and Freestanding Runtime Specification

Status: draft v0.1, normative for the `ocorec` implementation.

The separate [native Ethernet and real Linux integration profiles](NATIVE_DISTRIBUTED_LINUX_STATUS.md)
describe the new executable QEMU paths and their remaining distributed-authority
and physical-device requirements.

O-core is the native systems-programming member of O-lang. It is deliberately
separate from the polyglot orchestration language and its OIR. O-core programs
are statically typed and compile ahead of time to target object files or, for
Linux, to standalone static executables. Foreign
language blocks (`python^`, `rust^`, and similar) are hosted facilities and are
never available in freestanding O-core code.

## 1. Compilation model

The native pipeline is:

```text
O-core source -> AST -> resolved, typed HIR -> SSA MIR -> owned target assembly
             -> assembler -> target object
```

The existing orchestration pipeline remains:

```text
.O source -> ONode -> validated OIR -> ExecutionPlan -> admitted HGraph
          -> hosted coordinator -> backend operations or owned native leaves
```

OIR and O-core MIR are different representations with different invariants.
OIR models dependency and backend execution. MIR models typed machine-level
computation. Neither is implicitly converted to the other. The scalar leaf
interface below embeds a verified native module in ordinary OIR and connects
its realization to HGraph admission and execution. General graph-to-native
lowering and complete runtime-bearing OIR artifacts remain separate work.

Supported native targets are `x86_64-unknown-none`, `aarch64-unknown-none`, and
`riscv64-unknown-none` (RV64GC). All emit target assembly and little-endian ELF64
objects with an LP64 data model. `extern "C"` selects the target's integer C
calling convention: System V AMD64, AAPCS64, or RISC-V LP64. The default
compiler-versioned `extern "ocore"` convention uses the corresponding scalar
register and stack placement. Explicit `extern "sysv64"` remains AMD64-only.

The `.oc` backends share typed HIR/MIR. A separate verified native-module IR now
accepts a bounded LLVM import profile, including actual C and Rust frontend
output, and has O-core-owned assembly emitters for all three ISAs. It preserves
the existing `.oc` semantics rather than assuming that foreign code shares them.
This bridge does not yet compile a complete external runtime or compiler.

The two native routes are distinct. `.oc` compilation calls `typeck::check`
before `mir::lower`; MIR is typed SSA produced after initial source checking.
Imported LLVM modules instead pass through LLVM parsing/verification and the
independent O-core `NativeModule` verifier before O-core assembly emission.
Clang subsequently assembles the owned assembly with `-c -x assembler`. LLVM's
implemented import role is broader than a historical feature census. See the
[source reevaluation evidence](../Ocore_Source_Reevaluation_Evidence.md).

### Serialized O-core MIR

`.oc` MIR has a serialized form, `ocore-mir-v1`. `ocorec --emit mir-file`
writes it and `ocorec --input-kind ocore-mir` reads it:

```sh
target/debug/ocorec runtime.oc kernel.oc --emit mir-file -o unit.mir.json
target/debug/ocorec unit.mir.json --input-kind ocore-mir --check
target/debug/ocorec unit.mir.json --input-kind ocore-mir --target riscv64-unknown-none -o unit.o
```

In-memory MIR is not self-contained. Each backend also reads the type table,
struct and enum layouts, function declarations and static initializers from
the checked HIR. The document carries that closure next to the function
bodies. It carries no source spans, no HIR bodies and no named constants; a
constant is already a value inside the bodies and initializers that use it.
The encoding is compact JSON in declaration order followed by one newline. A
`TypeId` is a position in the document's own type table, which begins with
the fixed primitive prefix.

A document states its data model, `lp64-little-endian`: pointers, `usize` and
function values are 8 bytes. The three implemented targets share that model,
so one document serves all of them and its bytes do not depend on the selected
target. A target with another data model cannot consume these documents; the
required i686 and ARMv7 work needs its own.

The reader accepts exactly one document. It requires the canonical encoding:
decoding and re-encoding must reproduce the input bytes. It then runs the
verifier before any output. The writer runs the same verifier and reads its
own bytes back, so a document it publishes is one the reader accepts. The
verifier checks:

- the type table: the primitive prefix, no duplicate entries, every reference
  in range, and struct and enum layouts equal to the layouts recomputed from
  their fields. Carried field offsets, sizes and alignments are never trusted;
- declarations: every item is named `module::item`, its link symbol is the
  one the compiler derives from that name and its attributes, its attributes
  obey the rules source items obey, and a link symbol has one definition;
- static initializers: each has the shape of the type it initializes, and a
  function constant has exactly the function type it is stored as;
- bodies: every id in range, one definition per value, definitions dominating
  their uses, complete and equally typed phi inputs, no phi in the entry
  block, resolved terminators, direct-call arity and types, and the place,
  checked-array, callback-cast and transparent-wrapper rules the backends
  apply.

The verifier does not repeat source type checking. Each backend checks, when
it emits the instruction, the operand and result types of arithmetic, loads,
stores, casts, address-of, function addresses, intrinsics and indirect calls,
and the size of aggregate copies, exactly as for MIR lowered from source.
`--check` therefore establishes a well-formed document, not that every backend
accepts it.

The format has limits that the writer and the reader both enforce:

- one type nests arrays, structs and enums at most 64 levels by value, and
  expanding it by value visits at most 65,536 types;
- a static initializer nests at most 32 aggregate levels;
- a link section is a plain section name made of letters, digits, `.`, `_`,
  `$` and `-`. Source accepts any nonempty string there.

A unit beyond a limit still compiles from source. `--emit mir-file` refuses it
with a diagnostic instead of writing a document that could not be read back.

Verification bounds its own work, not emission. Like source, a verified
document can declare data whose emission is very large, such as a repeated
initializer of billions of elements, and the backends expand it in full.

A verified document takes the same backend path as lowered source.
`scripts/check_ocore_mir_file.py` checks this over the tracked `.oc` units
outside the `evidence/` snapshots, each compiled as a root with the modules it
imports. Repeated runs must emit identical MIR text and documents. The
document must be a fixed point of the reader and must not depend on the
selected target. On every target in the compiler's catalog, the document and
the source must either produce byte-identical assembly or be refused with the
same diagnostic. A crash or an empty output fails the check even when both
routes behave alike. A unit whose import is generated by a build needs that
module supplied with `--extra-source`. Assembly identity is a statement about
the emitters, not execution evidence.

One document serves every target, but an ISA does not realize everything a
document can contain. Inline assembly is ISA text. The `sysv64` and interrupt
conventions belong to x86-64, and the port-I/O intrinsics exist only on x86.
The other backends refuse a function that uses them, from a document exactly
as from source. Inline assembly is the only free-form assembler text a
document can carry, so the functions whose bodies contain it are listed in
`inline_assembly_functions`.

Struct and enum definitions are resolved in declaration order, so compiling
the same inputs again interns the same types at the same `TypeId`s.

`ocorec` reads this form for `.oc` MIR. Imported native modules keep
`ocore-native-module-v1` and their own emitters by default. The one exception
is the opt-in route described in the next section, which `ocorec
--native-route mir` selects: it turns a verified pure-integer imported module
into a document of this form and compiles that document with the MIR
backends. A document has no provenance, signature or admission record. Verification is structural: it does not establish which
compiler or which source produced a body.

### Standalone Linux executables

`ocorec --emit exe` turns `.oc` sources, or a serialized MIR document, into a
static Linux executable without starting another program:

```sh
target/debug/ocorec app.oc --target riscv64-unknown-none --emit exe -o app
```

It works for all three targets on any host. The compiler encodes the
instructions, resolves the addresses and writes the ELF file itself, so it
needs no assembler, linker, libc or language runtime. What it cannot encode is
an error. It never falls back to an external tool.

```text
O-core source -> AST -> typed HIR -> SSA MIR -> typed machine operations
             -> sections reachable from _start -> encoded instructions
             -> addresses -> ELF64 executable
```

The machine operations are the ones that `--emit asm` prints and `--emit obj`
hands to an assembler as text. An executable is made from the operations
themselves. Only inline assembly has to be read.

The program needs a function with the symbol `_start`. Its signature decides
how the process starts and ends:

| `_start` | Meaning |
| --- | --- |
| returns `never` | The program ends itself with a system call. |
| returns `void` | Returning exits with status 0. |
| returns an integer | Returning exits with that status. The parent process sees its low 8 bits. |
| takes one pointer | It receives the address of the initial process stack, which holds `argc`, `argv`, `envp` and the auxiliary vector. |
| is `@naked`, without parameters or result | The kernel enters the body directly. |

Any other signature is refused. Returning uses `exit_group`. A program makes
its own system calls with `syscall0` through `syscall6` and the numbers of the
target's Linux port.

Only the functions and statics that `_start` reaches are emitted, together
with `@used` statics. Code that is not reachable can therefore use operations
or undefined symbols that an executable could not have. Items with the same
`@link_section` are kept or dropped together. The section of a static has to
be `.text`, `.rodata`, `.data`, `.bss` or a name below one of them, such as
`.data.hot`, because that tells whether it can be written to. A mutable static
needs one of the last two. Sections that do nothing without startup code or a
loader, such as `.init_array` and `.tdata`, are refused.

The image is loaded at 0x400000. One segment holds the ELF headers, the code
and the constants and is readable and executable. A second one, present only
if the program has mutable statics, is readable and writable. Mutable storage
that starts as zero is mapped but not stored. There are no section headers,
symbols, interpreter or dynamic section. There is no `PT_GNU_STACK` either.
Linux before 5.8 therefore makes everything that an x86-64 or AArch64 process
can read executable as well, its data and stack included. Later versions do
not, and Linux on RV64 did not in 5.4. The same input and target always give
the same bytes.

Every branch takes its shortest form that reaches. Privileged, floating-point
and vector instructions are refused by name. Debug information and imported
native modules are not supported.

Inline assembly may contain labels, data, and the instructions that the
compiler itself could write, and on x86-64 also `pause`, one on each line.
Anything else is refused by name, comments, `;` and directives such as
`.section` or `.globl` included, unless it is in a function that `_start` does
not reach. No line of inline assembly acts on the code around it. A label with
a name has to be the only one of that name in the program. A numeric label such
as `1:` belongs to the function it is in, so `1b` and `1f` do not find one in
another function, as they would in a file of assembly.

Nothing is written before the executable is complete, and then it replaces a
file of that name as a whole. If the name is a link, the file it leads to is
replaced. The same holds for the assembly that `--keep-asm` writes beside it.

`cargo test --test ocore_native_exe` runs such executables on the host's own
ISA. `OCORE_TEST_QEMU_AARCH64` and `OCORE_TEST_QEMU_RISCV64` name user-mode
emulators that make it run the other targets' executables too.
`tests/ocorec_native_exe_acceptance.py` compares executables with a model in
Python and with clang and ld.lld, and `tests/ocorec_native_exe_encoder_diff.py`
compares the three instruction encoders with LLVM. The
[qualification record](OCOREC_NATIVE_EXE_QUALIFICATION.md) has the results.

### NativeIR to MIR route (M1, opt-in)

`crates/ostadix-api/src/ocore/native_mir_lower/` lowers a verified
`ocore-native-module-v1` module whose executable content is pure integer
computation into an `ocore-mir-v1` document. Its lowering identity is
`ocore-native-mir-lowering-v1` and its profile is `pure-integer-v1`. The
library entry point is `native_mir_lower::lower(module, target)`; the only
caller is `ocorec --native-route mir` (below). `olangc`, the default native
emitter, the native leaf adapter, the MCP server and generated runtimes never
call it, and neither the lowering nor its driver glue is in the
generated-runtime source set. It lowers pure-integer modules only. It is not
runtime lowering, compiler lowering or qualification evidence. Unit tests
compare the lowered MIR with the reference interpreter through a test-only
MIR evaluator. The route check described at the end of this section replays
the route's receipts independently and executes its objects on three ISAs
against a Python reference; what a retained run of it establishes, and what
it does not, is stated there and in the run's own README.

The steps are: verify the module again; run an admission audit over the whole
inventory (every function, declaration, block, instruction, operand,
attribute and terminator, reachable or not) and return every refusal; build
the documents; publish them through the existing writer, which verifies and
reads its own bytes back; read the published bytes again and return those
programs; and check every division statically for its zero guard. A failure
after a passing audit is an internal defect (`internal-lowering-error`), not
an expected refusal.

**Value model.** Every NativeIR integer of width 1..64 is one MIR `u64`
holding the exact w-bit pattern, zero-extended. Compare results are MIR
`bool` only until they are cast to `u64`. Signed division, remainder and
arithmetic shift right use `i64` temporaries. No narrower MIR type is used,
so per-backend narrow normalisation is never reached. Constants are pooled
once per function in the entry block. `zext`, a same-width integer `bitcast`
and `freeze` emit no instruction.

**Symbols.** An external definition keeps its source name as an exported
global symbol (`native_ir::<name>`). Internal and private definitions are
placed in their own module and renamed by NativeIR function index:
`native_ir_local::f<i>`, link symbol `_O_native_ir_local__f<i>`, bound
`.local`. Their source spelling never reaches the assembler. Helper functions
for population count and leading-zero count are `native_ir_rt::ctpop`,
`ctlz32` and `ctlz64` (`_O_native_ir_rt__*`, local). External names that are
not identifiers, are O-core keywords or start with `_O_` are refused
(`symbol-name`). So is `_GLOBAL_OFFSET_TABLE_`: the x86-64 assembler gives a
call to that name a relocation that is not a call, and the pinned linker
defines the name itself and refuses a second definition on every ISA. Names
the selected ISA's assembler reads as a register or an operand keyword are
refused with `symbol-register-name`. These lists were measured, not derived.
487,051 candidate names were assembled with Clang 21.1.8 as the backends emit
an external function and two calls to it, and a candidate passed only if it
came out as a defined global symbol with a call relocation, and no other,
from each call. 1,014 spellings fail on x86-64 and 944 on AArch64, which are
352 and 464 names when case is ignored; none fails on RV64. All of them are
refused, and so are a few names that do assemble as symbols. 93 names that
linkers and ABIs reserve were then defined, linked with LLD 21.1.8 and
called: the linker refused `_GLOBAL_OFFSET_TABLE_`, and the other 92 ran.
The failing names, and how they were found, are in
`crates/ostadix-api/src/ocore/native_mir_lower/measured_names.rs`; a test
requires the audit to refuse each. Another assembler or linker version may
read other names.

**Ledger rules.** Each rule has an observability class: `exact` (the value
at width is the reference value), `trap_class` (only the trap class is
compared) or `not_observable` (no code).

| Rule | Class | Meaning |
|------|-------|---------|
| `width.mask` | exact | After add, sub, mul, shl, sign extension and narrow results: AND with 2^w-1 (omitted at w=64). |
| `sign.view` | exact | Two's-complement reading at width w: `(v ^ 2^(w-1)) - 2^(w-1)` (identity at w=64). |
| `signed.order` | exact | Signed compares and min/max compare `v ^ 2^(w-1)` unsigned. |
| `entry.mask` | exact | Every parameter is masked to its width on entry, whatever the caller left above it. |
| `shift.count_mask` | exact | A count below w is kept; a count of w or more is ANDed with w-1. |
| `div.zero_trap` | trap_class | Every udiv, sdiv, urem and srem is preceded by a branch to an empty trap block when the divisor is 0. |
| `div.signed_min_neg1` | exact | At w=64, MIN / -1 divides by +1 instead: quotient MIN, remainder 0. Narrower signed division widens to i64 and cannot overflow. |
| `i1.mask` | exact | Truncation to i1 is AND with 1, never a cast to bool. |
| `control.select_diamond` | exact | `select`, min/max, abs and non-power-of-two shift counts use a branch and a two-input phi. |
| `control.phi_edges` | exact | One phi input per MIR block that realises a NativeIR edge, taken from the first incoming entry naming that predecessor. |
| `control.switch_chain` | exact | A switch is a chain of equality tests in case order, then a jump to the default. |
| `control.unreachable` | trap_class | The `unreachable` terminator becomes MIR `Unreachable`. |
| `trap.explicit_unreachable` | trap_class | `trap` ends the MIR block with `Unreachable`; the rest of the NativeIR block lowers into a block with no predecessor. |
| `abi.return_extension` | exact | A returned value is extended to 64 bits: sign-extended when the result carries `signext`, zero-extended otherwise. |
| `erase.no_code` | not_observable | `assume` and the noalias scope declaration emit nothing. |
| `poison.undef.zero` | exact | Undef and poison operands are the constant 0, as in the reference interpreter. |
| `intrinsic.ctpop` | exact | Population count calls a local helper. |
| `intrinsic.ctlz` | exact | Leading-zero count calls a local helper; zero gives w whatever the poison flag says. |
| `intrinsic.abs` | exact | Wrapping magnitude; abs(MIN) is MIN whatever the poison flag says. |
| `intrinsic.minmax` | exact | Signed and unsigned min/max select one operand by the compare. |

Four points the table leaves implicit. An undef or poison operand reads as 0
wherever it is used; that refinement belongs to this route's contract and
does not depend on the interpreter. The poison flags `nsw`, `nuw`, `exact`
and `disjoint` change no result: every operation yields its wrapped or
ordinary value. A parameter narrower than 64 bits arrives in a 64-bit
register whose upper bits the caller may have left as anything, and
`entry.mask` discards them; the reference interpreter is stricter and
refuses an argument that exceeds its parameter's width, so it is given
arguments already reduced to that width. A step limit counts the
interpreter's own steps (one for each block entry, instruction and
terminator) and is a budget, not a semantic: a `step_limit` outcome is not
compared between legs.

**Declared differences** from the default native emitter, fixed before any
result:

- **D1 trap-instruction**: only the trap class is compared. AArch64 uses
  `brk #1` for explicit traps and division on the default emitter and
  `brk #0` on this route.
- **D2 register bits above the value width at external returns**: this route
  extends to 64 bits per `abi.return_extension`; the default emitter extends
  to the psABI location width. Routes are compared at value width.
- **D3 frames and stack**: frames are larger, with no stack probes and no
  CFI. Deep recursion, stack exhaustion and unwinding are excluded.
- **D4 symbols and layout**: internal and private symbols are renamed, the
  code alignment floor is 16, and code bytes differ.
- **D5 admission domain**: this route refuses modules the default emitter
  accepts; every refusal is reported, never dropped.
- **D6 no step budget natively**: vectors that do not terminate are excluded.

No value difference is declared.

**Code size.** One limit differs by ISA, and it is stated here before any
result. On x86-64 the assembler widens the backend's jumps and calls to
reach 2 GiB. On RV64 every transfer between blocks is `jump LABEL, t0`
(AUIPC+JALR, 2 GiB), and a jump to the block that follows is left out; the
conditional branch only ever skips one such jump. On AArch64 a jump between
blocks is `b` (128 MiB) and the branch that selects an edge is `cbnz`
(1 MiB), and the assembler widens neither: a function over 128 MiB, or a
branch whose else edge carries more than 1 MiB of phi moves, does not
assemble there, and the compile fails with no object. No module of the
corpus comes near the AArch64 limits.

**Refusal codes.** `module-verification`, `target-mismatch`,
`unsupported-frontend-abi`, `non-elf-profile`, `data-model`,
`realization-profile`, `atomic-sync-scopes`, `global`, `alias`, `comdat`,
`returns-twice`, `external-declaration`, `intrinsic-declaration`, `linkage`,
`visibility`, `function-alignment`, `symbol-name`, `symbol-register-name`,
`calling-convention`, `variadic`, `return-storage`, `signature-attribute`,
`managed-method`, `exception-handling`, `integer-width`,
`odd-width-external-boundary`, `pointer-value`, `float-value`,
`vector-value`, `aggregate-value`, `metadata-value`, `opaque-value`,
`memory`, `thread-local`, `atomic`, `float`, `pointer-cast`, `vector`,
`aggregate`, `integer-overflow`, `linux-syscall`, `exception`,
`indirect-call`, `call-to-declaration`, `pointer-constant`,
`float-constant`, `aggregate-constant`, `indirect-branch` and
`internal-lowering-error`. Realisation profiles, globals, aliases, pointer
and null values, integers wider than 64 bits (including i128), and external
boundaries whose width is not 1, 8, 16, 32 or 64 are refused in this
milestone; internal functions may use any width from 1 to 64. An AArch64
branch-protection contract is refused as a realisation profile, and each
statement of a module ELF symbol program as the alias or the hidden
visibility it would create.

**Selecting the route.** `ocorec MODULE --input-kind native-ir` (or
`llvm-ir`, whose import runs first and unchanged) takes `--native-route
emitter|mir`. `emitter` is the default and is the existing native emitter,
byte for byte. `mir` lowers the module with this route, then emits the MIR
backend's assembly of the read-back document (`--emit asm`) or assembles it
with the module's own ABI (`--emit obj`, the default; an RV64 `lp64d` module
gives an `lp64d` object). `--target` must be the module's ISA. There is no
environment variable, hidden flag or fallback: a refused module is never
passed to the default emitter. Exit status is 0 when the artifact (and any
receipt) is written; 1 for a refusal or a failure, with `ocorec: native MIR
route refused: <code>: <detail> (function F, block B, instruction I) and N
more` naming the first refusal; and 2 for a usage error, reported before any
file is touched. The usage errors are: `mir` with any input kind other than
`native-ir` or `llvm-ir`, or with more than one input; `mir` with
`--native-map` or `--verify-native-map` (native maps describe the native
emitter's assembly); `mir` with `--emit mir` (on native input that writes the
verified NativeModule on every route); `mir` with `--emit mir-file` (lowered
NativeIR MIR is bound to its source ISA and `ocore-mir-v1` carries no ISA
stamp, so the verified document is carried in the receipt instead); `mir`
with any other emit kind than `asm` or `obj`; `mir` or a receipt with
`--check`, `--verify-native`, `--receipt` or `--list-targets`; and `--emit obj
-o -`. Imported function and data sections stay refused as before.
`--keep-asm` and `--emit asm -o -` are allowed.

**Route receipt.** `--native-route-receipt PATH` works on both routes for
native input with `--emit asm` or `obj`; with `--verify-native-map`, any other
input kind or emit kind, or `-` as its path, it is a usage error. Before
compiling with `mir`, or whenever a receipt is requested, `ocorec` refuses
paths that would let the output, kept assembly or receipt replace an input,
the running compiler, a native map or a selected tool, or let the receipt
replace an output (exit 1). These checks run before the old native map is
removed. It then deletes the old output, kept assembly and receipt, so a
refusal cannot leave an earlier artifact behind; a removal that fails for any
reason other than a missing file stops the compile (exit 1). The
receipt is `ocore-native-route-receipt-v1`: one line of compact JSON with a
fixed field order and no paths or timestamps, so the same input and compiler
give the same bytes. It is written after the artifact exists, or with
`admitted: false` when the route refuses the module; a failure that is not a
refusal (an assembler error, say) writes none. Its fields, in order:

| Field | Meaning |
|-------|---------|
| `format`, `scope` | `ocore-native-route-receipt-v1`; always `route attribution only; not semantic evidence`. |
| `route` | `mir` or `native-emitter`. |
| `admitted`, `refusals` | Whether an artifact was produced; every refusal as `{code, detail, function, block, instruction}`, sorted as the audit sorts them. |
| `compiler_sha256` | SHA-256 of the running `ocorec` executable. |
| `lowering`, `profile`, `ledger_sha256` | `ocore-native-mir-lowering-v1`, `pure-integer-v1` and the SHA-256 of the canonical ledger JSON on the `mir` route; null on the emitter route. |
| `input_kind`, `input_sha256` | `native-ir` or `llvm-ir`, and the SHA-256 of the exact bytes given on the command line (for `llvm-ir`, the LLVM input, not the imported module). |
| `native_module_sha256`, `source_target` | SHA-256 of the module's canonical JSON, and its frontend `{triple, abi}`; null when the input is not a verified module. |
| `target` | The selected target. |
| `assembler_argv` | For `--emit obj`, the assembler arguments, `clang -target <triple> ... <in> -o <out>`, read from the command the driver runs; null for `--emit asm`. |
| `mir_document`, `mir_document_sha256` | The exact canonical `ocore-mir-v1` text the backend consumed, and its SHA-256. |
| `assembly_sha256`, `artifact_kind`, `artifact_sha256`, `artifact_bytes` | The assembly and the written `assembly` or `object` artifact. |
| `rules_used`, `rule_counts` | Ledger rules applied, in ledger order, and how often each was applied. |
| `declared_differences` | `D1` to `D6`. |
| `sites` | One record per lowered parameter, instruction and terminator: `function` (MIR body), `native_function`, `native_block`, `anchor` (`{"parameter": n}`, `{"instruction": n}` or `"terminator"`), `construct` (such as `binary.u_div`), `rules`, `width`, `mir_block`, `mir_instruction`, and `guards`, each `{kind, mir_block, mir_instruction, guarded_value}` with `kind` one of `zero_divisor`, `signed_overflow`, `count_mask`, `width_mask`, `i1_mask`, `sign_view`, `entry_mask` or `return_extension`. |
| `symbols` | One record per MIR function: `native_name`, `linkage`, `mir_function`, `qualified_name`, `link_symbol`, `binding` (`global` or `local`) and `source_abi` (the definition's source ABI witness, unread by the lowering; null for helpers). |
| `retained_without_code`, `dropped_call_target_constraints`, `guarded_divisions` | Retained intrinsic declarations that produce no code; call-target constraints dropped on admitted direct calls; divisions whose zero guard the static check matched. |

On the emitter route `lowering`, `profile`, `ledger_sha256`, `mir_document`,
`mir_document_sha256` and every field from `rules_used` on are null. Its
compilation is unchanged; the assembly digest is recomputed by the same
deterministic emitter, since that path does not return its text.

**What this does and does not establish.** A `mir` receipt attributes one
artifact to this route: anyone can extract `mir_document`, check it with
`ocorec --input-kind ocore-mir --check`, compile it through the plain MIR
door, compare the assembly digest, and reassemble with `assembler_argv` to
compare the object. That is route attribution, not semantic evidence. It does
not show that the artifact computes what the NativeIR module computes, on any
input or any machine; that needs execution against an independent oracle,
which the route check below does for a declared corpus and for nothing
else. The extracted document can also be compiled for
another ISA through the plain door, and such an artifact has no receipt and is
not MIR-routed NativeIR. The route does not qualify any runtime, compiler,
ISA or `tools/ocore-runtime` requirement, and it is not a replacement for the
default emitter.

`crates/ostadix-api/examples/ocore_native_interpret_vectors.rs` (not
installed) runs a vector file through the retained reference interpreter
(`native_interpret::evaluate_with_step_limit`, unchanged). Its input is
`ocore-native-interpret-vectors-v1` (`max_steps` and `{function, args}` with
decimal arguments) and its output `ocore-native-interpret-results-v1`, with
the module file's SHA-256 and one outcome per vector: `value` with its exact
bits in decimal, `void`, `trap` with cause `division_by_zero`,
`explicit_trap` or `unreachable`, or `step_limit`. These are recognised only
by the interpreter's own messages; any other interpreter error refuses the
whole module (exit 1, no results). A results path naming the module or the
vector file is refused (exit 1) before anything is removed. These are
interpreter results, not native execution.

**Route check.** `scripts/check_ocore_native_mir_route.py` is the execution
harness and the attestation checker of this route. Everything it expects is
committed before a run: the corpus (`scripts/ocore_native_mir_corpus.py`) and
the digest of its reference results, the trap markers, the mutant matrix and
the tool pins, all under `tests/fixtures/ocore_native_mir_route/`. For each
corpus module and ISA it does this:

- It compiles the module by both routes.
- It replays the `mir` receipt without the route's help: the document through
  the plain MIR door, its own assembler command, a byte comparison of the
  object.
- It links each object into a freestanding carrier and checks that the
  executable holds exactly that object's code.
- It executes the carrier and compares every result with a Python reference
  (`scripts/ocore_native_mir_reference.py`), which shares no code with the
  compiler. The interpreter is compared with the same reference and never
  supplies an expected value.

x86-64 executables run natively. AArch64 and RV64 executables run under
user-mode emulation, which is not hardware. The check also runs declared
mutants of the lowered documents, refusal and wrong-target controls, and one
module that is not part of the corpus: a function of over 1 MiB of code
whose branches carry phi moves on both sides across that distance. It fails
the check unless its RV64 object holds far jumps in both directions.

Its exit status is 0 only when every gate holds with the pinned tools; 1 for
a failure; 31 when attestation fails closed, which is also the exit
`--corrupt-reference` must end with; 2 for wrong usage. `--unpinned-tools`
declares a regression check with other tools, as CI does with the compiler it
builds: such a run is never evidence and ends with 30 where a pinned run
would pass, never with 0. `--self-test` runs the bypass controls, each with
its declared outcome: a wrong artifact is refused for its own reason, and a
file swapped in after a check is never read.

A green run trusts what the script's header lists under "Execution boundary".
Inside the boundary, each tool and each executable under test is used only
through the descriptor it was checked through, so a tool whose path is
repointed, replaced or renamed after it was hashed is never executed or makes
the run red. A tool that the user of the run could write is also held under a
kernel read lease, from before it is hashed until the process ends. The
kernel marks that lease broken before it lets anyone open the file for
writing, a broken lease makes the run red, and a tool that cannot be leased
is refused. That is what the check detects, and it holds against mistakes.
It does not hold against a process of the run's own user that sets out to
deceive the check. The third review made a full run green with every lease
whole: it served a tool from a filesystem of its own, which gave the kernel
other bytes to execute than it gave the check to hash. Such a process is
outside the boundary. So are the check's own scripts and the Python that
runs them, the shared libraries the tools load, the kernel, a process with
privileges that the user of the run lacks, and the load of the LLVM library
inside the import.

Retained runs are directories named `evidence/ocore-native-mir-route-DATE/`.
Each has a README that says what the run establishes and what it does not.
A run covers this corpus on x86-64, AArch64 and RV64 only. i686 and ARMv7
are unmet. It compares each ISA with the reference and does not compare the
ISAs with each other pairwise. The corpus and the reference are this
project's own, so agreement shows the route computes what they say, not that
they say what LLVM IR means.

### Imported native instruction correspondence

`ocorec --native-map PATH` writes a strict `ocore-native-artifact-map-v1`
sidecar for imported native IR or LLVM IR with assembly/object emission:

```sh
ocorec implementation.json --input-kind native-ir --target riscv64-unknown-none \
  --keep-asm --native-map implementation.map.json -o implementation.o
ocorec implementation.json --input-kind native-ir --target riscv64-unknown-none \
  --verify-native-map implementation.map.json \
  --map-assembly implementation.s --map-artifact implementation.o
ocorec --target riscv64-unknown-none --verify-native-map implementation.map.json \
  --map-assembly implementation.s --map-artifact implementation.o
```

The inner `ocore-native-assembly-map-v1` binds the normalized verified module,
original frontend-input digest, target and exact generated assembly. Every
native instruction has a site, including zero-width PHIs and compiler markers;
terminator sites include normal-edge PHI copies, and per-invoke landing sites
include unwind-edge copies. The outer map binds the exact module-file bytes
and output artifact. Verification re-verifies and re-emits the whole module,
compares every site and byte range, and checks artifact identity. Maps do not
change the existing assembly or object bytes. Input/output/map aliases reject,
and failed compilation removes the requested stale map before import/emission.
The outer `native_module_json` field preserves the exact imported module
snapshot as well as its hash, so temporary LLVM-worker output can be recovered
and independently re-verified without rerunning the frontend/importer.

Ranges are half-open UTF-8 byte offsets in assembly text, including directives
and labels. They are not machine PCs, object offsets, source lines, HGraph
identities, debug information, runtime observations or execution authority.
The outer object digest checks declared byte identity in an unsigned sidecar;
it does not independently prove assembly-to-object correspondence or assembler
correctness. Replacing an object and changing its declared digest is outside
this descriptive check. The connected scalar HGraph leaf below uses separate
admission and execution evidence; `.oc` source mapping and general native graph
lowering remain separate work. Verification without a positional module uses the exact embedded
snapshot. Supplying an external module additionally checks its exact bytes and
requires `--input-kind native-ir`. Original LLVM-input provenance remains in
the inner map; map verification does not require another LLVM import.

### Admitted scalar native leaves in ordinary O

The eager builtin `ocore_i64(DESCRIPTOR, ARGUMENTS...)` connects a bounded native
computation to the existing ordinary `.O` graph executor. Its first argument
must be an attribute-free, literal `text` block containing this JSON shape:

```json
{"schema":"ocore-native-i64-leaf-v1","entry":"native_add","module":{}}
```

The empty object above is a placeholder for a **complete**, independently
verified `ocore-native-module-v1` object. It is not a filename or an executable
reference. Unknown descriptor fields reject. A variable, interpolated text or
computed descriptor rejects; ordinary argument values may depend on earlier
graph operations. The entry must return `i64` and take fixed `i64` C-ABI
parameters. Zero parameters and register or stack arguments are supported;
there is no fixed parameter-count gate.

For an existing qualifying `implementation.json`, this writes an ordinary
program with a real Store, native computation and successor Store. The entry
in this example must add one to its single argument:

```sh
python3 - <<'PY'
import json
from pathlib import Path
descriptor = json.dumps({
    "schema": "ocore-native-i64-leaf-v1",
    "entry": "native_add",
    "module": json.loads(Path("implementation.json").read_text()),
}, separators=(",", ":"), ensure_ascii=True)
# Keep the JSON inside a literal O text block, even if provenance contains
# characters that have meaning to the O parser. JSON restores these characters.
for character in "$()^":
    descriptor = descriptor.replace(character, "\\u%04x" % ord(character))
Path("native-chain.O").write_text(
    "let x = text^(41)_text;\n"
    "let x = ocore_i64(text^(" + descriptor + ")_text, $x);\n"
    "text^($x)_text\n"
)
PY
target/debug/olangc native-chain.O --target ir
target/debug/O --json --executor graph --workers 2 native-chain.O \
  /home/orangepi/ostadix-BM/backends
```

Parsing and static IR/plan inspection do not assemble, link or execute the
module. Graph execution first validates the descriptor against the source
plan and audits the complete module, including unused functions and unreachable
blocks. Structural native-IR validity alone does not establish purity. This
additional profile admits acyclic scalar `i64`/`i1` SSA arithmetic, comparisons,
integer casts, select, phi, freeze, branches, switches, returns and explicit
traps. Every ordinary function has a defined body and fixed `i64` C boundary.
Globals, aliases, COMDAT selection, memory accesses, pointers, calls, inline
assembly, atomics, TLS, exception handling and unresolved external functions
reject. The exact `llvm.trap` declaration may remain as original intrinsic
inventory; it supplies no callable external provider. The audit retains and
checks all blocks rather than selecting a pure-looking entry from an impure
module. There is no graph, module or instruction-count scope gate.

The execution profile is `linux-elf-i64-acyclic-v1`, on a matching Linux host
ISA: x86-64, AArch64 or RV64. The owned emitter generates the module assembly,
and the trusted adapter adds a libc-free C-ABI wrapper using an exact binary
stdin/stdout protocol. RV64 assembly explicitly uses the module's LP64 or
LP64D ABI. Arguments must be signed integers within `i64`, or text in canonical
signed decimal form; `+41`, `041`, out-of-range values and other value types
reject. The native result crosses back as an O integer. Traps and malformed
protocol responses fail the operation. There is no hosted evaluation fallback.
The wrapper disables core dumping before entering module code.

On x86-64 Linux, a module that requests both CET protections uses
`linux-elf-i64-acyclic-x86_64-cet-v1`. The adapter adds `endbr64` to
`_start` and checks the final static ELF before admission. The linked
image must retain the IBT and shadow-stack GNU properties and executable
entry bytes for every source definition and the wrapper. The manifest's
`x86_cet` record lists those entries in emission order, including unused
definitions. The manifest digest binds this list during each sealed image check.
The executable digest covers the entire linked file. Entry checks alone
cannot establish complete function-body equivalence or hardware enforcement.
`hardware_execution_qualified` remains false.

To exercise the protected and unprotected leaf profiles locally, use
`cargo test --locked --package ostadix-api --lib native_leaf`. On
x86-64 Linux the `linked_cet_leaf_` cases also check a signed seventh
argument and reject altered headers, properties, symbols and entry bytes.

Before fresh graph admission, the adapter resolves `clang` and `ld`. A tool
is taken from `O_NATIVE_CLANG` or `O_NATIVE_LD` when that is set, and the value
must be an absolute path to an executable file. Otherwise the tool is looked up
in the absolute entries of a single captured search path. Empty, `.` and
relative entries are skipped, so the caller's working directory never supplies
a tool. `O_NATIVE_CLANG_SHA256` and `O_NATIVE_LD_SHA256`, when set, pin each
tool's bytes: a tool with a different SHA-256 is refused, and a pin that is
not 64 lowercase hex digits is an error. The adapter reads the tools' exact
ELF bytes and runs sealed
copies to assemble and statically link the owned assembly. It preserves their
original invocation paths as `argv[0]`. Both tools use one captured working
directory and an otherwise cleared environment containing `LC_ALL=C`. The
caller's `LD_LIBRARY_PATH` never reaches them. When a pinned toolchain needs a
library path, `O_NATIVE_TOOL_LIBRARY_PATH` supplies it, and every entry must be
absolute. The manifest binds the working
directory and an unambiguous environment digest without exposing its raw
values. These selected tools, their loaded libraries, the owned emitter and
adapter, and the Linux kernel are explicit trusted components; pinning tool
bytes does not prove the assembler or linker correct.

The resulting executable is sealed before admission. Its manifest binds the
literal descriptor, canonical verified module, entry, arity, target/profile,
current adapter executable, generated assembly, selected tool bytes and flags,
tool environment/working directory, and exact linked executable bytes. This
inventory contributes to the executable-manifest digest in source-plan
admission. Dispatch reuses the admitted process-local sealed lease and verifies
its manifest binding; execution uses the retained file descriptor rather than
rehashing a mutable pathname. A supplied ELF or unsigned instruction map cannot
stand in for this construction or for the module purity audit.

The operation is admitted as `MayFailNoExternalEffects`. Its value and
completion follow real HGraph dependencies. In the example, the first Store
publishes `scope:x@1`, the native leaf consumes that value, and the second Store
may publish `scope:x@2` only after successful native settlement. A native trap
or invalid argument prevents the successor Store and its resource version from
being published. Explicit serial, browser and remote execution routes reject
this local Linux adapter.

`O --json` exposes `execution_evidence` on execution success and failure:

- `admission` binds the OIR, plan, analyzed/admitted graphs, evidence and
  executable-manifest digests. It is absent when admission did not complete.
- `native_leaves` lists admitted manifest identities with their `plan_node`.
  This is admitted inventory; a listed leaf may never have started.
- `trace.events` records actual `ready`, `started`, `finished`, `failed` and
  `discarded` observations for plan nodes. `trace.publications` records outputs
  only at actual successful semantic settlement, including resource names,
  versions and producing plan nodes. Static inspection does not create these
  observations. A failure before execution may have no trace.

`olangc native-chain.O --target binary -o native-chain` also includes this
adapter in the generated evaluator. The engine and generated runtime share
the exact native computation source through `ocore/native_core.rs`; generated
runtime construction copies the facade, common types, verifier, ABI planner,
emitter and their required modules verbatim. A prepared leaf in the resulting
application binds that application's own executable digest. The coordinator
remains hosted. The generated product's existing `O_LIFECYCLE_TRACE` records
prepared manifests and successful native executions; its main does not expose
the `O --json` observation interface.

The implementation and its focused tests are in `native_leaf.rs`,
`native_leaf_tests.rs`, `executor/native_leaf_graph_tests.rs` and
`tests/test_ocore_native_hgraph_cli.py` and
`tests/test_ocore_native_hgraph_aot.py`. Test presence alone is not a passed
execution gate. This interface keeps the coordinator hosted and qualifies a
scalar native leaf boundary; it does not implement a native HGraph scheduler,
general graph-to-native lowering, arbitrary external runtimes, signed portable
admission, instruction-level causal debugging or all-three-ISA execution
equivalence.

### External runtime lowering and script bundles

The primary compiler objective is for `olangc` to fully and automatically
compile existing external runtime and compiler implementations in terms of
O-core, preserving their original language engines. Support for arbitrary
implementations is the architectural objective, including interpreters,
ahead-of-time compilers, and JIT runtimes. This is a required development
direction, not an implemented external-runtime compilation feature.
`olangc` must own source/build recipes, frontend invocation, import,
verification, ABI adaptation, dependency resolution, linking, and artifact
construction. The intended pipeline is:

```text
runtime/compiler implementation source -> frontend/importer -> verified O-core IR/MIR
.O source -> OIR/ExecutionPlan + foreign scripts
O-core modules + orchestration + scripts + adapters + dependency closure
        -> complete OIR program artifact (or native O-core IR artifact)
        -> O-core target codegen + native linking -> executable binary
```

In this objective, "bundling runtimes with scripts" means a complete compiled
program in binary or IR form, including OIR. The binary form contains O-core-generated
native runtime/compiler code and the required scripts, libraries, modules,
adapters, and data. A complete OIR program artifact contains the orchestration
plan and verified native O-core code modules, with their realization bindings,
linkage, script data, ABI, resources, execution profile, and provenance. Native
module references must resolve to included verified content; references to an
unavailable engine or missing dependencies do not constitute a complete
bundle. A native O-core IR artifact is also a valid output when it includes
the program and complete dependency and execution information needed for
later native lowering. Neither IR form may require an
ambient original runtime/compiler executable to supply missing engine code.
The native orchestrator must have an explicit OIR/ExecutionPlan-to-O-core
lowering path; carrying the logical plan does not implement that path.
These complete runtime-bearing IR artifacts are not implemented yet. The
bounded implementation bridge below is the first part of automated lowering.
The existing `olangc --target ir` prints orchestration
inspection output; it does not produce a complete runtime-bearing OIR or
native O-core IR artifact.

The import path should reuse existing implementation-language frontends and
build metadata, for example through LLVM IR or WebAssembly, rather than require
each runtime to be manually rewritten in `.oc`. Generating O-core source in a
polyglot staging block does not meet this automated lowering objective.
Imported arithmetic, memory, ABI, and exception semantics must be preserved
explicitly rather than assumed to match `.oc`.
The importer must reject unsupported features with diagnostics. Native code
produced by another compiler without O-core lowering does not qualify, nor
does an unchanged imported module executed by an embedded IR interpreter.

Acceptance requires an actual complete external runtime or compiler
implementation to enter O-core IR, pass verification, and produce native code
through each of the three O-core emitters. Required functions, globals,
initializers, relocations, ABI features, libraries, compiler helpers, and
modules must be accounted for. A partial import or a feature-census percentage
does not establish this acceptance criterion. The build must identify its
source, configuration, frontend, IR, native artifacts, and complete declared
import/data/library closure.
Runtime reference tests and `.O` execution must verify results and required
effects on each ISA after the original runtime inputs are removed and ambient
runtime executable lookup is unavailable. Full runtime acceptance runs on
native OSTADIX services, potentially through its native ABI personality.
Linux-hosted compilation, user-mode emulation, and source capture provide
development evidence; a Linux guest or host OS does not supply the services
for that acceptance gate. Compiling a runtime does not itself implement them.

The foreign scripts may remain interpreted by the compiled runtime: compiling
CPython's implementation and carrying Python scripts is a valid runtime
compilation model. OIR still owns orchestration and OValue crossings; O-core
MIR owns native computation. A complete OIR artifact can combine these layers
while their internal representations retain their own invariants.
Dynamic `O.eval` requires a resident O evaluator or an explicitly qualified
compiled subset. Rewriting that evaluator in `.oc` and self-hosting the
compiler are separate milestones and do not gate the first runtime importer.
Compiling a compiler implementation does not redirect its output by itself;
the programs it generates also need an explicit frontend/backend interface
into O-core. Both capabilities belong to the overall compiler objective.
For Rust, the acceptance target includes the original `rustc` implementation,
LLVM backend, standard library, Cargo and their complete required dependency
closure. It requires actual native compiler invocations and an O-core path for
the programs they generate on all three ISAs. The scalar Rust fixtures are
backend QA; they do not replace this unfinished compiler acceptance target.

The current [runtime bundle feature](EMBEDDED_RUNTIME_BUNDLES.md) embeds supplied
runtime files. It does not implement this source-to-O-core compilation path.

### One WebAssembly file for a program and its runtimes

This is an objective. None of it is implemented.

Once a runtime compiles in full, `olangc` must also be able to put that
runtime, its libraries and the `.O` program into one WebAssembly file. The same
file must run on x86-64, AArch64 and RV64GC machines that have a suitable
WebAssembly engine, without the original runtime installed.

The file keeps only what the program can reach. `olangc` records every
function, module and data file that it leaves out, as a language crossing
records what a value loses. A failure can then be traced to a missing piece.

The whole runtime comes first, in one configuration, with all its dependencies
and modules lowered and verified. Leaving parts out is a later step on that
complete build. It does not make a partial import acceptable.

Acceptance uses one file, built once, from a `.O` program with a Python block.
It must give the original runtime's result on an x86-64, an AArch64 and an
RV64GC machine from which Python has been removed.

O-core has no WebAssembly output yet, and no complete external runtime has been
lowered. The [two existing Wasm routes](OLANGC_WASM.md) do something else. The
direct route accepts only inline programs and refuses a Python block. The image
route packages supplied runtimes with an emulated Linux.

### Implemented native import boundary

`ocore-native-module-v1` is a serializable, self-contained typed module with
frontend target layout, functions, globals, direct aliases, initializers, symbol relocations,
control-flow graphs, SSA values, and source/tool provenance. The LLVM importer
uses the digest-pinned LLVM C API and a bitcode-record audit, then the independent
Rust verifier checks the entire normalized inventory, including unused bodies.
It checks types, dominance, exact phi predecessors, signatures, layouts and
relocations before an ISA emitter receives the module. A structural verification
receipt binds the exact module SHA-256; it does not establish emitter coverage,
dependency closure, or native execution.

```sh
cargo build --locked --bin ocorec --bin olangc
target/debug/ocorec implementation.ll --input-kind llvm-ir --emit mir -o implementation.json
target/debug/ocorec implementation.json --input-kind native-ir --verify-native --receipt verification.json
target/debug/ocorec implementation.json --input-kind native-ir --target riscv64-unknown-none -o implementation.o
```

Generate frontend IR separately for each ISA. Preserve the original frontend
triple, DataLayout and ABI: x86-64 IR cannot be made RISC-V input by changing the
output flag. The default parser is the pinned Rust 1.97.1 LLVM 22.1.6 library;
an explicitly selected library requires `--llvm-library PATH --llvm-sha256 HASH`.
Clang assembles O-core's emitted assembly; it does not generate imported
implementation machine code. The importer worker is embedded in `ocorec` and
requires Python 3 on the build machine, independently of any compiled engine.

The importer accepts parser-normalized assignment-tracking debug metadata as
nonexecuting provenance. It retains typed `DIAssignID` attachment identities,
ordered debug-record kinds and source instruction anchors, with complete maps
to native IR instruction ranges. Assignment records do not execute stores.
The independent verifier checks their ownership, ordering and ranges. A separate
bitcode audit rejects `dbg_declare_value` before the pinned LLVM 22 C API can
misidentify it as an assignment record. Parser warnings and errors reject.
The parser can silently omit raw wrong-kind `DIAssignID` forward references;
the raw input hash and explicit normalization note retain that limitation.
Source debugger fidelity, variable expressions and record-to-assignment-ID
edges remain unqualified. This change preserves executable IR and does not
complete any runtime/provider inventory.

The current ISA profile implements every scalar integer width 1 through 64,
ordinary pointers, fixed integer/pointer C and LLVM `fastcc` calls with scalar
or aggregate values, including indirect and stack-passed calls,
typed struct/array SSA values and storage, globals, byte-offset GEP, loads/stores, static entry-block
allocations, branches, typed integer switches, parallel phi transfers, select,
freeze, lifetime markers, and dynamic byte memory fill/copy/move operations.
It also implements `i128` as a two-word value for LLVM C signatures, the scalar
floating-point operations and call classification described below, and fixed
integer vectors, which are scalarized at compile time. Vector call ABI, vector
division and remainder, and `i128` inside aggregate or `fastcc` signatures are
refused. These additions have unit tests; they are not qualified.
Zero-length memory operations perform no accesses; overlapping moves preserve
the source byte snapshot. Switches retain every case and default edge, including shared
destinations; verification compares exact numeric bit patterns for duplicate
cases. Its
`llvm_defined_behavior_v1` contract preserves defined frontend behavior and
records deterministic refinements of poison/undef and erased optimizer
restrictions. LLVM assumptions remain explicit IR operations and are verified;
the unoptimized emitter does not use them to change computation. Intrinsic
declarations remain in the source inventory and cannot escape as native addresses.
This contract is distinct from `.oc` integer division and shift semantics.

NativeIR integer division (`udiv`, `sdiv`, `urem`, `srem`) has one rule at
every width from 1 through 64, in the native code generator and the reference
interpreter alike. Only a zero divisor traps, with the target's explicit trap
instruction (`ud2`, `brk #1`, `unimp`). Signed minimum divided by `-1` does
not trap: `sdiv` yields the minimum, the wrapped quotient, and `srem` yields
`0`. At `i1` the minimum and `-1` are the same value, so `-1 sdiv -1` is `-1`
and `-1 srem -1` is `0`. The generator emits the zero check and the
minimum-by-`-1` compare as explicit branches before the divide instruction,
so the hardware never divides by zero or overflows (x86 `idiv` faults on
both). A check is left out only when a literal operand proves it can never
fire: a non-zero divisor needs no zero check, and a divisor other than `-1`
or a dividend other than the minimum needs no overflow compare. Compared with
WebAssembly, division by zero traps in both and `rem_s` of minimum by `-1`
is `0` in both. The only difference is `div_s` of minimum by `-1`, which
traps in WebAssembly and yields the minimum here.

The imported scalar `llvm.smin.iN`, `llvm.smax.iN`, `llvm.umin.iN` and
`llvm.umax.iN` families use one typed `integer_min_max` NativeIR operation.
For the current realization, `N` is the original integer width from 1 through
64, and both arguments and the result must have that exact type. Signed
selection compares values at their declared width before narrowing the
result; signed i1 therefore treats the bit `1` as minus one. Each operand is
materialized once. This preserves defined source results and uses the same
recorded poison/undef refinement policy as the other imported scalar
operations. It does not change `.oc` arithmetic rules.

Every intrinsic declaration, including an unused one, must have its canonical
name and exact nonvariadic `T(T, T)` signature. Intrinsic bodies, address
escapes, vector forms and widths outside the current scalar realization
reject the whole module. These restrictions describe current coverage; the
upstream LLVM operations also support wider integers and vector types.

The native min/max conformance gate executes six O-core objects and six
original Clang objects across unchanged LLVM text/bitcode and all three ISAs.
Each positive checks 1,486,530 mathematical results and byte observations,
with digest `fb9259d1bbcbfb30`; together they check 17,838,360 observations.
The six complete own objects retain 1,974 function definitions and 1,974 actual
CFI frame records. Tests include original-width signed/unsigned comparisons,
16 consumed arguments, large volatile stack frames, odd-offset typed storage,
unused functions and defined poison/undef refinements.
All 24 deliberate runtime corruptions, 36 semantic guards, 24 independent
source-oracle controls and 18 ELF/frame-record controls reject.
This qualifies the tested scalar operations on Linux user-mode carriers.
It does not qualify the complete Rust compiler, its dependency closure,
native OSTADIX services or silicon execution.

Imported LLVM atomic loads, stores, fences, read-modify-write operations and
compare-exchanges have separate typed NativeIR operations. Import preserves
the original ordering, alignment, volatility, weak-CAS flag and context-local
synchronization-scope ID. The module includes the original scope table with
raw name bytes. LLVM's built-in system scope has an empty name; a custom scope
named `system` remains a custom contract. Structural verification checks every
atomic instruction, including unused functions and cold blocks, independently
of whether the ISA emitter supports its realization.

Native atomic emission requires an explicit ordinary coherent-RAM profile:

```sh
target/debug/ocorec implementation.ll --input-kind llvm-ir \
  --atomic-profile coherent-ram-v1 --emit mir -o implementation.json
target/debug/ocorec implementation.json --input-kind native-ir \
  --target riscv64-unknown-none -o implementation.o
```

`olangc --native-runtime CAPTURE --atomic-profile coherent-ram-v1` forwards
the same contract to every required imported unit and verifies the returned
profile. This profile excludes device memory. RV64 subword RMW/CAS also
requires the entire aligned containing word to be accessible coherent RAM
and the execution environment to provide the LR/SC eventuality property for
that region. The profile declaration does not establish starvation freedom
or physical memory-order qualification.

The current emitter supports naturally aligned i8/i16/i32/i64 and integral
AS0 pointer atomics in the built-in system and single-thread scopes on all
three ISAs. All fifteen integer RMW kinds are implemented. Compare-exchange
retains its original `{T, i1}` old-value/success result; weak CAS is realized
with a permitted strong retry. LLVM 22 accepts all fifteen combinations of
the five success orders and three failure orders, including a failure order
stronger than success. The hardware realization combines those requirements;
it does not apply the separate `.oc` CAS ordering restriction.

On x86-64 the emitter uses memory `xchg` for integer and pointer exchange
and `lock xadd` for integer fetch-add. Each instruction returns the old
value in its register operand. The other read-modify-write operations keep
the locked compare-exchange retry loop. The [execution record](../tools/ocore-runtime/validation/direct-x86-atomics-20270101.json)
separates native x86-64 results from AArch64 and RV64GC user-mode emulation.

Value width is checked independently of padded allocation size. Underaligned,
wider, floating-point or custom-scope atomics that lack a supported realization
reject the whole module before assembly output. They are not replaced by byte
stores, erased fences or invented provider symbols. The scalar reference
interpreter rejects atomic execution explicitly. Compiler conformance tests
and platform qualification remain separate from complete upstream runtime or
compiler lowering and dependency admission.

`tests/test_ocore_native_atomics.py` executes whole LLVM text/bitcode modules
and unchanged Clang frontend output on x86-64, AArch64 and RV64GC. Its mixed
Clang/O-core pthread test checks neighboring byte/halfword updates, scalar
and pointer CAS, and release/acquire handshakes in both call directions.
The qualified twelve positive executions each produced
`OCORE-ATOMIC digest=5051ce3723e65451 checks=185624 threads=8 steps=2051`.
Separate corrupted-result, concurrency-only, wrong-object, source-contract
and ELF controls must fail. This emulator evidence does not qualify silicon
weak-memory behavior, exclusive-loop progress or the complete upstream
compiler and platform-provider closure.

`llvm.experimental.noalias.scope.decl` retains its exact external
`void(metadata)` declaration and a compiler-only scope marker. Metadata is
unsized and cannot enter ordinary storage, SSA values, native parameter/result
ABIs or address uses. The graph preserves module-local domain, scope and list
identities, distinct/uniqued storage, self references or arbitrary string bytes,
optional descriptions and original instruction sites with exact native ranges.
Verification requires a declaration list containing one actual scope and checks
full dominance between declarations of that scope, including different list
wrappers and cold blocks, without a declaration-count cutoff.
The nonoptimizing emitter emits no marker instruction and uses neither
`alias.scope` nor `noalias` promises to change computation. The declaration
remains in the whole-unit inventory but requires no runtime ABI or provider
symbol; ELF address and relocation uses reject. This conservative annotation
handling does not establish purity, a memory fence, ordinary metadata execution
or complete compiler/runtime support. Source import, native execution and
dependency closure remain separate qualification gates.

The eighteen source/API tests in `tests/test_ocore_llvm_noalias_scope_decl.py`
pass on the pinned LLVM boundary, preserving original graphs, instruction
ranges and whole authored LLVM/C/Rust fixture inventories. The malformed
metadata-global fixture produces `SIGILL` for all three target inputs in both
the pinned reference parser and the importer path; its evidence remains retained.
Those cases do not
establish structured import rejection or general parser safety.

`tests/test_ocore_native_noalias_scope.py` executes six unchanged authored whole
LLVM text/bitcode units on all three ISAs against original Clang 22.1.6 objects.
Twelve own/reference positives each pass 24,833 independent checks with digest
`a942d3ab3fb94d35`; twelve corrupted-oracle controls exit 31. Each unit retains
its complete 88-node graph, 42 scope markers, 13 attachments and eight original
function-owned call-frame entries. The gate also rejects 156 specific NativeIR
controls, twelve independent graph/site-range controls and twelve corrupted
ELF/call-frame objects. The immutable report SHA-256 is
`9da63a4b2ea670bdf46b56de66f4f3eb6d452a30c474e55d5ffa4b0f99a7a34a`.
This compiler regression uses freestanding Linux/QEMU carriers; it does not
qualify an upstream compiler implementation, provider lowering, dependency
closure, native OSTADIX execution or physical silicon.

Integer operations normalize to their declared width. Every legal LLVM shift
count is preserved, including non-power-of-two widths; poison-producing
overshifts remain a separately recorded refinement. Ordinary memory accesses
touch `ceil(width/8)` bytes even when LLVM allocation stride is larger, such as
an `i21` value with three stored bytes and four-byte allocation stride. Loading
an unusual integer width requires the frontend's defined prior-store contract;
unused high padding bits are unspecified. Odd three/five/six/seven-byte
volatile loads and stores reject the complete unit because byte splitting does
not establish equivalent volatile access semantics.
The six LLVM signed/unsigned add, subtract and multiply overflow intrinsics
retain both their width-normalized result and independent representability
flag for every width 1 through 64. Signed one-bit multiplication keeps its
mathematical overflow behavior: multiplying two negative one values overflows.
Their original typed intrinsic declarations remain in the complete inventory.
Aggregate constants retain their recursive types, including zero, empty,
undef/poison and nested pointer or symbol-offset leaves. Typed `extractvalue`
and `insertvalue` preserve their complete index paths. Aggregate phi, select
and freeze operate on the scalar leaves; parallel phi transfers snapshot every
incoming leaf before replacing any destination, including cyclic swaps.
Ordinary aggregate loads and stores use the original DataLayout field offsets,
array allocation strides and access alignment, including packed pointer fields.
Padding is not an SSA value and is not promised to retain a particular byte
pattern after an aggregate store. Empty structs and zero-length arrays have no
value leaves or ordinary memory accesses; their type alignment remains part of
surrounding layouts. Volatile aggregate accesses remain explicit in imported
IR but reject native emission. Fixed C and LLVM `fastcc` call plans retain the
original frontend's recursive integer/pointer parameter and result types,
extension attributes, register-block placement, stack arguments and implicit
result storage. Source-language aggregate coercions remain those of the
original frontend; they are not reconstructed from a struct's byte size.
Floating-point aggregate classification, including HFA, remains unsupported.
First-class scalar floating-point
parameters and results are classified for LLVM C signatures on all three ISAs,
and f32/f64 for `fastcc` with a source ABI witness; this classification has
unit tests and is not qualified. Imported C variadics have the separate
realization described below.

On x86-64 Linux SysV, a fixed C signature can pass an aggregate using LLVM
`byval`. The source pointer stays in address space zero. Each entry in
`argument_storage` identifies its parameter, storage type and explicit
alignment of 8 or 16 bytes. The struct or array must have positive size and
fit that alignment. Direct calls must agree with the declaration. Across
translation units, `olangc` compares the storage layout and alignment.

The caller copies the allocation into the outgoing stack area. A copy
consumes no argument register. Its stack slot rounds up to eight bytes, but
the caller reads only the original allocation. The callee can modify the
copy without changing the caller's value. The result must be scalar or void.
The integer-only strict FP profile accepts only integer and pointer payloads.
Indirect calls to these functions, address-taking, aliases, exception handling,
stack protection, `returns_twice`, `sret` combinations and other target ABIs
remain unsupported for this contract.

Typed LLVM `sret` keeps a void result and its original pointer parameter in the
first or second position. The signature records the sized in-memory result type
as `return_storage`; declarations, definitions, calls and alias bindings must
agree. x86-64 and RV64 keep the pointer in its ordinary argument position;
AArch64 passes it in `x8` while ordinary arguments use their own register/stack
sequence. x86-64 restores the original result pointer in `rax` on every return,
including after nested calls. Result-pointer metadata performs no initialization
or memory access by itself, and sized empty result types remain valid.
The scalar RV64 profile also preserves explicit `lp64d` frontend ABI metadata
and the actual ELF double-float ABI flags; this admission does not qualify
floating-point computation or aggregate register classification.

Imported NativeModule C variadic declarations, definitions, direct calls and
indirect calls retain the original fixed parameter prefix and actual trailing
operand types. Every actual argument's ABI attributes are checked, including
attributes outside the fixed prefix; declaration attributes are not inferred
onto call sites. The supported profile is little-endian ELF LP64. Trailing
arguments may be integers up to 64 bits, `i128`, AS0 pointers or scalar
floating-point values. Clang's default promotions remain in its original
LLVM input. Variadic `fastcc` and unsupported aggregate
or typed `byval` contracts reject the whole unit. `musttail` remains rejected;
ordinary tail hints can use conventional calls.

Canonical `llvm.va_start`, `llvm.va_copy` and `llvm.va_end` retain their actual
operands and context requirements. Native prologues save the incoming argument
register banks and preserve the target's register-save areas, stack overflow
cursor and fixed-prefix offsets; copies retain independent cursor state.
Raw vector-register preservation also permits an owned variadic wrapper to
forward a `va_list` to an included fixed-signature foreign consumer without
introducing FP SSA into the wrapper. Raw vector-register preservation alone
does not admit an owned FP caller; owned FP callers use the scalar
floating-point lowering, whose variadic cases have no retained passing run.

The [variadic integration gate](../evidence/native_variadic_integration_20261020.json)
passes seven methods without skips on x86-64, AArch64, RV64 `lp64` and RV64
`lp64d`. All four reference/owned caller/callee combinations compare 696
integer/pointer results per profile: 16 pairings and 11,136 comparisons. Eight
additional opaque-FP wrapper pairings compare 1,344 results, including double
register overflow and AArch64/RV64 binary128 forwarding. Reference callers and
FP consumers remain Clang objects; each owned wrapper is checked to contain no
FP type. The original C units are retained whole. These are Linux development
carrier gates, with QEMU for nonhost ISAs. General `byval`, owned FP SSA/callers,
variadic exception-unwind execution and complete runtime closure remain
separate qualifications. The scalar native reference interpreter retains its
existing rejection of variadic signatures; this gate executes emitted objects.

The [whole-source chibicc follow-up](../evidence/chibicc_variadic_followup_20261020.json)
attempts all nine original captured units with the same final compiler: six
independently verify and emit owned objects, while three first reject
double-precision or binary128 values. The earlier nine-unit, zero-object
2026-10-18 audit remains a separate historical result. Complete compiler and
provider closure is not established by these six objects.

PIC/PIE flags are admitted only under a recorded static, nonpreemptive image
contract. Symbol visibility remains explicit: default, hidden and protected
definitions and declarations retain their ELF visibility, and closure combines
the strongest reference constraint. This does not qualify dynamic interposition
or shared-library loading. Defined-function LLVM `UWTable` requirements are
preserved by the instruction-precise call-frame metadata described below.
Ordinary declaration Sync/Async requests retain their parsed level and source
site in provenance, together with the original declarations, calls and
dependencies. Consumer objects emit call-frame entries for their own defined
functions; external provider unwind tables and exception services require
separate qualification. The static Itanium/DWARF exception profile below
preserves recognized personalities and EH operations. Other EH models and
unsupported surviving callsite or intrinsic unwind requests reject the whole
unit. The importer records the original input digest and the pinned parser's
normalized attribute values.

On x86-64, AArch64 and RV64 Linux, the importer preserves an external
global declaration's `.data.rel.ro` requirement in `declaration_section`.
The importer checks the name and its per-global section ID against the
verified bitcode. The independent inventory checks which declaration
carries it. A definition, a thread-local global or an unsupported section
still rejects the unit. An undefined reference alone cannot show where a
provider places its storage. Until provider placement is verified, `olangc`
refuses symbol closure and complete artifacts even for an unused declaration.

An AArch64 glibc `cxa_atexit.c` diagnostic built with `-fno-inline` now keeps
this requirement on `__pointer_chk_guard`. The changed flag limits the
diagnostic to import and verification. The original build still fails in
the frontend. The [validation record](../tools/ocore-runtime/validation/declaration-sections-20261231.json)
keeps these results separate from the whole-program checks.

Local constant tables may retain 32-bit relative initializers with explicit
target symbols and signed addends. Their base is the containing private or
internal non-TLS global; targets may be ordinary globals, functions or direct
aliases. Same-section differences retain exact resolved bytes, while other
entries use x86-64 PC32, AArch64 PREL32 or paired RV64 ADD32/SUB32 relocations.
The source `llvm.load.relative.i32` and `.i64` declarations remain in the whole
inventory. Their calls lower to signed byte-offset addressing, a four-byte
load, sign extension and addition to the original base. This is the static,
nonpreemptive image profile; it does not qualify dynamic interposition or
every image-range/code-model combination.

`tests/test_ocore_native_relative.py` executes six unchanged authored LLVM
text/bitcode units on all three ISAs against original Clang 22.1.6 objects.
Twelve owned/reference positives each pass 2,811 checks with digest
`f584e5ddafffa6ab`, including shifted bases, negative in-bounds load offsets,
packed table storage, signed target addends, external/alias targets, valid data
reads and indirect callbacks. An independent ELF decoder checks 108 table
entries across the six owned objects and rejects 30 corrupted byte/relocation
objects; 24 of those also fail actual execution, as do 12 corrupted-oracle
controls. The immutable owned report SHA-256 is
`09845d585cbf595bd8c8be17eb97b193a7944dce6415c6a7ed3ac22756152499`.
This compiler fixture evidence uses Linux/QEMU carriers and explicit test
providers; it does not establish lowering or closure of an upstream engine.

LLVM `strictfp` scopes require an explicit serialized NativeIR
`strict_fp_profile`. The existing `integer_only_v1` profile admits audited
integer/pointer operations and ABI values. It can also copy 64 or 128 bits
in a fixed vector of 8-, 16-, 32- or 64-bit integer lanes. Each ordinary
load must feed exactly one later store in its block. Both accesses retain
their alignment. Volatile or atomic vector accesses, vector arithmetic and
vector ABI values remain unsupported in this profile.

The independent reader records the copy endpoints and their address
calculations. It checks the order of loads, stores and calls in each copy
block. If an operation prevents this audit, the inventory retains its
source sites and diagnostic and verification fails. The
[wide-character comparison](../tools/ocore-runtime/libc/reimport/README.md#compare-wide-character-copies-and-moves)
exercises original musl code on three Linux targets.

The same profile stores constant vectors of 32, 64 or 128 bits. Every
lane must be a defined 8-, 16-, 32- or 64-bit integer. A pair of null
pointers in the default address space is also accepted. An undefined or
poison lane, another size or a volatile store still rejects the unit.
These stores add no vector arithmetic and no vector ABI value.

The reader records the bits, address and alignment of each constant
store. In the block that holds it, the reader also checks the order of
loads, stores, calls, stack slots, lifetime markers, `memcpy` and
`memset`. It follows their operands back to the definitions, through
calls and across blocks. A changed offset fails verification even if
every value keeps its identifier. Memory operations added to another
block and changed branch targets stay outside this check, as they do for
every imported function. The
[path and list comparison](../tools/ocore-runtime/libc/reimport/README.md#compare-descriptor-paths-and-list-links)
runs the original and O-core versions of three musl functions that
contain such stores. Use `o musl-literal --help` or MCP `o_guide` with
topic `musl`.

Scalar `llvm.cttz.i32` and `llvm.cttz.i64` calls require a constant
`i1` poison flag. The importer freezes the operand once, subtracts one
with wrapping arithmetic and counts the set bits of `(x - 1) & ~x`.
Each low zero in `x` becomes a one in the mask. Zero returns the width.
LLVM defines this result when the flag is false. With a true flag the
source result at zero is poison, so the selected width is a refinement
and cannot serve as an original reference value.

The reader checks the original call location, flag, types, operand,
intermediate operations and result uses. The
[allocator, sort and bit-scan comparison](../tools/ocore-runtime/libc/reimport/README.md#check-trailing-zeros-in-the-allocator-sort-and-bit-scans)
exercises the six new musl objects and separate calls for both widths
and flags. Use `o musl-cttz --help` or MCP `o_guide` with topic `musl`.

The separate `scalar_dynamic_mul_v1`
profile also admits scalar f32/f64 `llvm.experimental.constrained.fmul` with
`round.dynamic` and `fpexcept.ignore`. Import requires the actual LLVM intrinsic,
its exact declaration and typed metadata, and the original strict-FP scope.
Native verification and emission independently enforce the closed operation and
profile in every block. Compiler-only metadata parameters remain in the source
and symbol inventories; they are not ordinary runtime arguments or providers.
Unknown profiles, other constrained operations or rounding/exception modes, and
floating atomic operations are rejected. Modules without a strict-FP profile
retain their ordinary realization.

The `x87_byval_projection_v1` profile accepts one strict C function on
x86-64 Linux SysV. Its only argument is an address-space-zero pointer
to a literal unpacked pair of `x86_fp80` fields passed by value with
16-byte alignment. The function loads either the first field directly
or the second at byte offset 16 through an inbounds byte GEP with a
constant i64 index. It returns that aligned, nonvolatile, nonatomic load
directly. There are no other functions, calls, globals or arithmetic.
Import requires the exact Clang 22 Linux data layout, CPU `x86-64` and
features `+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87`. These checks rule out
soft-float return conventions and incompatible pointer or component layouts.

The emitter transports the ten value bytes without converting to a host
float and returns in ST(0) with `fld` followed by `fwait`. The
[original musl comparison](../tools/ocore-runtime/libc/README.md#compare-the-real-and-imaginary-parts-of-a-long-double-complex-value)
requires canonical encodings, an initially empty x87 stack and no pending
unmasked exception. It checks the returned bits and floating-point state
on native x86-64 Linux. It leaves trap timing, the saved instruction and
data pointers, the last opcode and other architectures unqualified.

Constrained multiplication uses the target's current rounding mode: scalar SSE
on x86-64, FPCR-governed scalar arithmetic on AArch64, and dynamic rounding on
RV64 LP64D. Raw result bits, accrued flags and control state matched the
separately declared pinned reference profiles. The `fpexcept.ignore` contract
is not a universal exception-flag or trapping guarantee and does not establish a
complete fenv provider. The interpreter explicitly refuses this operation, and the pure
`ocore_i64` graph leaf does not admit it.

`tests/test_ocore_native_constrained_fmul.py` checks four unchanged original
musl 1.2.5 units (`scalbn`, `scalbnf`, `__math_xflow`, `__math_xflowf`) from commit
`0784374d561435f7c787a555aeab8ede699ed298` using Clang 22.1.6 and its configured
headers/build commands. Its x86-64 comparison covers 10,368 raw result and
floating-environment pairs, and its target checks preserve explicit refusals.
The separate `scalar_dynamic_mul_register_barrier_v1` profile also admits
the original AArch64 empty, side-effecting scalar `=w,0` inline assembly as an
ordered bit-preserving operation. It requires the exact f32/f64 operand and
result contract, strict-FP scope and source metadata; unsupported assembly
shapes, fast-math flags and foreign-target realizations are rejected.
It preserves the evaluation of its input even when the result is unused;
arithmetic copying is not a substitute for bit identity. The existing
`scalar_dynamic_mul_v1` profile is unchanged.

`tests/test_ocore_native_fp_register_barrier.py` independently inventories the
original LLVM assembly, checks malformed contracts and source substitution,
and tests wrappers around the original force/barrier helpers with signed zero, NaNs,
rounding modes and accrued flags. Its native-host run uses that host's actual
upstream headers. On x86-64 and RV64, those headers use volatile memory;
their passing wrapper tests do not qualify a realization of the new
AArch64-only operation. AArch64 object emission likewise does not establish
execution on that ISA. The interpreter and pure `ocore_i64` graph leaf
explicitly refuse the ordered floating-point operation.
Long-double and complete musl dependency closure remain unqualified.
Target-local equality does not establish identical NaN payloads across ISAs:
RV arithmetic canonicalizes NaNs in cases where the x86-64 and AArch64 reference
profiles retain payloads. The exact cross-ISA raw-bit comparison therefore
remains a failed gate; it is not waived by target-local success. These component
checks do not qualify musl `vfprintf`, complete runtime lowering, kernel FP
lifecycle, physical drivers, a native OS or whole-system efficiency.

LLVM `weak` function and global definitions retain their bodies, initializers,
relocations and actual ELF weak bindings. Symbol closure selects a compatible
strong definition over weak definitions, or the first weak definition in the
supplied module order. Every candidate must have the exact ABI/storage contract
and sufficient selected-provider alignment, including overridden definitions.
The original build's ordered link membership is separate evidence; a supplied
module order alone does not qualify complete runtime linking. `linkonce`,
`linkonce_odr` and `weak_odr` definitions and direct aliases retain their exact
linkage names and ELF weak bindings. Non-TLS `extern_weak` function/global
declarations retain their undefined ELF weak binding. Address materialization
and guarded direct calls use linker-resolved GOT entries on all three ISAs,
so an absent provider has address zero; a supplied definition retains ordinary
ELF provider selection, and an optional reference alone does not pull an archive
member into the image. Definitions labeled `extern_weak` and external-weak TLS
are rejected. This object-emission support does not waive the separate
compiler-owned runtime dependency-closure gate. Common and
`available_externally` definitions remain unsupported whole-unit contracts.
Source-relative32 initializers targeting `extern_weak` reject during AArch64
native emission: the [AArch64 ELF weak-reference rules](https://github.com/ARM-software/abi-aa/blob/main/aaelf64/aaelf64.rst#561-weak-references)
substitute the relocation place for an absent weak PC-relative target, rather
than preserving its zero address. Absolute64 initializer relocations and GOT-based
addresses retain that zero behavior on all three ISAs.

Undefined weak symbol types, visibility, zero value/storage extent and named
GOT references are checked during native object admission. Optional absence is
recorded separately from a compatible included provider; it never waives a
required strong dependency or permits an incompatible supplied definition.

ELF `any` and `nodeduplicate` COMDAT groups keep code, globals and their
relocation sections together. Direct aliases inherit their included root's
group. Selection occurs before ordinary symbol resolution: the first `any`
group wins in supplied module order; every `nodeduplicate` group remains,
including when an `any` group uses the same signature. Nongroup definitions
from losing modules remain. Object admission checks actual group signatures,
flags, member sections and relocation targets against the verified module.
Unsupported ELF selection policies such as `exactmatch`, `largest` and
`samesize` reject the whole unit rather than changing the selection rule.

Direct aliases retain distinct names for existing code or storage in the same
module. The alias value type must exactly match its defined function or global;
alias calls inherit the function's complete ABI contract. Aliases keep their
own linkage and visibility, address operands and relocations, without copying
bodies or data. A strong replacement for a weak root name does not retarget an
alias that still names the original object position; replacing a weak alias
does not replace its strong root. Alias chains, surviving constant expressions,
nonzero offsets, type casts, TLS, IFUNC and unresolved targets remain unsupported
whole-unit contracts.

Alignment import retains the full LLVM maximum of 2^32 bytes even when the
uint32 C API accessor returns zero. Audited bitcode preserves symbol alignments;
mandatory alloca/load/store alignments retain that maximum without substituting
a default. Native emission rejects an alignment it cannot realize before
writing an artifact. Ordinary AS0 pointer results and fixed parameters may
carry validated `align`, `dereferenceable` and `dereferenceable_or_null`
promises. Their full-width payloads remain in provenance; native code does
not optimize, allocate memory, speculate or add guards using these promises.
The pinned LLVM reader/writer may normalize attributes, including dropping
the maximum parameter alignment from serialized bitcode. Imports bind the
exact original bytes and parsed contract; they do not invent a promise absent
from the input module.
Function alignment is explicit independently of signatures. Native definitions
realize at least the requested alignment and the target's instruction alignment;
unmaterializable definitions reject before emission. RISC-V modules disable
assembler relaxation throughout the module so later aligned functions remain
aligned without pending `R_RISCV_ALIGN` or `R_RISCV_RELAX` fixups. The source
frontend and the assembler used for O-core's own code are recorded separately
in the conformance receipts.
Validated pointer-parameter `readnone` and `dead_on_unwind` promises and
function/callsite `allockind` descriptions are recorded and erased without
removing bodies, calls, memory operations or dependency symbols. Their presence
does not establish purity, substitute an allocator or implement unwinding.
Unsupported placements, payloads and actual ABI or exception-handling features
still reject the whole unit.
Validated function and callsite `allocsize` promises retain their exact raw
LLVM payload and zero-based element/count parameter indices. The reserved
count sentinel means no count parameter. Each referenced parameter must have
a supported integer type, and the result must retain the supported pointer
contract. Normalization erases this optimization promise while retaining every
original call, body, memory access and dependency. It does not imply a fresh
allocation, non-null result, pointer uniqueness, purity or an allocator
replacement. Unsupported companion contracts reject the complete unit,
including unused definitions.

Literal integer-to-pointer constants preserve exact 64-bit integral AS0
address representations under [LLVM's zero-extension rule](https://llvm.org/docs/LangRef.html#inttoptr-to-instruction).
Source integers of widths 1 through 64 are compile-time constants: `i8 -1`
becomes 255 and `i64 -1` becomes all ones, without adding unsupported executable
integer widths. Initializers contain these literal bytes without relocations;
verified instruction operands use the typed `pointer_bits` representation.
Symbol and GEP initializer addresses retain real relocations. Constant GEP
operands in executable SSA preserve the tracked symbol or direct alias and
their signed 64-bit byte offset. Layout uses the source's struct, packed and
array types; integral AS0 pointer arithmetic wraps at 64 bits. The emitter
resolves the base address before adding the offset, including negative and
extreme offsets. These address bits do not grant access outside valid storage.
Surviving unsupported wide
integer-to-pointer operands, nonintegral or nonzero address spaces and unresolved
symbolic pointer arithmetic reject the whole unit. The pinned LLVM reader may
already normalize a wider expression into null, poison or undef; supported
parsed pointer contracts remain bound to the exact original input SHA-256.
Literal address bits do not establish mapping or dereference validity.

Unsupported operations, ABI features or hidden bitcode fields reject the whole
unit before code artifacts are written. Scalar floating-point computation and
call classification are implemented but not qualified: f32 and f64 arithmetic,
comparison and conversion are emitted inline, binary128 arithmetic and
conversion call named compiler-rt helpers that remain external provider
obligations, and x87 values are supported on x86-64 for transport and direct
`fptrunc` to f32 or f64. The x87 store rounds once at the destination width
with the caller's control word. Other x87 numeric conversions, floating remainder,
x87 arithmetic, floating-point aggregates and HFA classification, general `byval`,
vector call ABI, variadic aggregate ABI forms outside the profile above,
dynamic TLS/DSO loading, additional unwind models,
general dynamic stack allocation,
managed execution and runtime-generated code publication remain required work.
Weak/common/ODR linkage is not silently converted into strong linkage, and
unaligned wide volatile accesses are rejected where the emitter cannot preserve
their required access width. Frames and outgoing arguments probe intervening
stack pages; RISC-V long jumps do not assume a small control-flow graph.
Imported functions emit DWARF call-frame information for their saved frame
pointer and return address, including prologue, epilogue, and multiple-return
states. Their fixed frame pointer anchors unwinding through stack probes and
outgoing argument allocations. Call-frame information alone does not supply
an exception personality or the native platform's unwinder.
`scripts/check_ocore_native_cfi.py` independently decodes the actual object
unwind rows at instruction boundaries for nine functions across the three
ISAs, including stack probes, outgoing arguments and multiple returns. Nine
deliberately corrupted metadata controls must be rejected. This gate checks
call-frame metadata separately from exception handling and runtime execution.

The imported native IR admits the explicit `itanium_dwarf_v1` exception model
for static, nonpreemptive ELF images on all three ISAs. It retains direct and
indirect `invoke` calls, their distinct normal/unwind edges, canonical
`landingpad {ptr, i32}` values, ordered catches and exclusion filters,
`llvm.eh.typeid.for` selector queries and `resume`. A null catch-all, cleanup
selector zero and an empty exclusion filter remain distinct. Invoke results
exist only on the normal edge; shared landing-pad PHIs retain their original
predecessors. Each emitted invoke landing entry saves the exception pointer
and selector before PHI scratch moves, then discards outgoing arguments using
the fixed frame pointer. Fixed entry allocations support alignment through
16 bytes; this profile does not admit dynamic allocas.

Personality references and LSDA/typeinfo table pointers use full 64-bit
absolute relocations. CIE/FDE ranges, call-site intervals, ordered action
chains, reversed type tables and filter byte offsets remain source-bound.
EH-derived sections and relocations stay attached to their source `any` or
`nodeduplicate` COMDAT groups. Metadata-only source `i32 (...)` personality
declarations retain their original signature and require the separate
five-argument C unwinder callback ABI at closure. Ordinary address uses,
including cold code, aggregate constants, aliases and initializer relocations,
remove that exemption. Actual `resume` operations require the typed external
`_Unwind_Resume` interface; no provider implementation is invented. Production
object admission checks these tables, symbol identities and relocation
contracts against the verified IR. Its CFI instructions remain structural
evidence; production admission does not execute CFA rows or establish machine
code equivalence. Other EH models, arbitrary personality signatures, dynamic
interposition and JIT table publication remain required work.

The independent `tests/test_ocore_native_eh_objects.py` gate decodes raw ELF,
CIE/FDE, DWARF CFA instructions and LSDA bytes without the production decoder.
Six unchanged authored whole LLVM text/bitcode inputs pass actual CLI import
and owned object emission on all three ISAs, retaining 12 source functions,
132 globals, two aliases and two COMDAT groups per unit. Their 48 function
FDEs, 168 call-site entries and 672 selected CFA-row checks pass; 84 distinct
corrupted metadata objects reject. Cases include large fixed locals,
16-argument direct/indirect calls, shared landing pads, 130 named typeinfos,
catch-all/cleanup/duplicate and empty filters, cold inventories and grouped
tables. The immutable report SHA-256 is
`e3c5238e36adabd24523a7eb4461d4e070f22d411718405c8d6bfa6bae319dd3`.
This is source import and object metadata evidence; it does not execute an
exception unwinder or qualify a runtime/compiler implementation.

A separate genuine Clang C++ consumer runs with owned code on x86-64 and
under AArch64/RV64 QEMU, linked to complete unchanged source-built Linux/musl
reference providers: musl, libc++abi, libunwind, compiler-rt and startup objects.
Its typed `long long` catch, selector lookup, catch finalization and unmatched
`int` exception resume to the reference caller pass on all three ISAs. These
reference providers have not been lowered through O-core. The execution report
SHA-256 is
`95458ea8007e6a1c9638fd8aa8ea2f0b19f811fddc44d63e63f96c8b2ce023b9`.
This Linux execution witness does not qualify complete upstream rustc/Cargo,
O-core provider closure, OSTADIX kernel services, hardware-silicon behavior,
dynamic loading or JIT publication.

The permanent `tests/test_ocore_native_eh_execution.py` gate extends genuine
Clang C++ execution to RAII cleanup order, typed and shared landing-pad
catches, rethrows, unmatched resume, exclusion filters, 16-argument calls and
32,768-byte fixed frames. Six unchanged LLVM text/bitcode units run owned and
original Clang objects on all three ISAs: 12 positives each pass 160 cases and
1,048 checks with digest `a0b83e958b4b04dd`; all 12 corrupted-oracle controls
fail. Original musl/libc++abi/libunwind/compiler-rt/startup providers remain
hash-bound reference code, with complete ordered link traces. The report
SHA-256 is
`cd46dbd771b6a27e80a7d2083a911317a2b001e01bc6a23d2a6ce4b4eaf2b038`.
This uses the earlier streamed EH compiler freeze, separately from the later
relative-table proof. Provider lowering, entire rustc/Cargo execution, complete
dependencies, OSTADIX services, silicon and JIT publication remain unqualified.
CI reports an explicit skip when the immutable original provider set is absent.

TLS lowering requires explicit `--tls-profile` admission with
`linux-elf-static-nonpreemptive-v1`. The imported globals retain
their original general-dynamic, local-dynamic, initial-exec or local-exec model;
this static, nonpreemptive Linux ELF profile realizes current-thread addresses
using native local-exec access. The verified `thread_local_address` operation
is distinct from an ordinary symbol address. Initialized templates, zero-fill,
source alignment and ordinary pointer relocations retain their source contracts,
and owned ELF storage retains `STT_TLS` symbols and `SHF_TLS` sections. Missing
or incompatible profiles, model/storage mismatches and static initializer
references to a thread-specific address reject the whole unit. Dynamic
interposition, DSO/dlopen TLS and native OSTADIX thread/loader services require
their own supported profiles.

The permanent `tests/test_ocore_native_tls_execution.py` gate preserves six
unchanged genuine Clang C11 LLVM text/bitcode units across all three ISAs. Each
retains four function definitions, 12 globals including ten TLS globals, all
four source model kinds and 51 current-thread address operations, including
cold definitions. Real musl pthreads exercise the main thread and two workers,
32 mutations per worker, 16-argument calls, initialized/zero/packed-pointer
templates and 64-byte alignment. All 12 owned/original positive executions
produce 1,163 checks with digest `177b568fc709ffda`; all 12 corrupted-oracle
controls fail, and all 78 malformed admission contracts reject with their
intended diagnostics. The corrected test supplies the original pointer type to
the raw TLS symbol cases, so those cases reach the semantic address guard.
Final report SHA-256:
`12760ce36bb0f00e47b894720cb9d0a7812bd1fe1682bc38344c6ae29eef3d44`.
The earlier `d313c104` execution evidence remains archived separately; its six
raw-symbol negatives reached a missing-field guard before the intended rule.
The V2 compiler freeze preserves the earlier AArch64 assembly failure and its
unchanged inputs, then qualifies the corrected instruction encoding. The
original musl thread and loader providers remain hash-bound reference code;
provider lowering, complete rustc/Cargo, dependencies, dynamic loading, OSTADIX
services and silicon execution remain unqualified. CI records an explicit skip
when the immutable original provider set is unavailable.

The opt-in `olangc --native-runtime` driver accepts a complete source capture
report, a self-contained verified native module-set, or a pinned source recipe
with `--native-runtime-source CHECKOUT`. Recipe input makes the compiler own the
declared original build, frontend capture, independent re-admission and attempted
O-core lowering. It passes recipe argument vectors without an added shell and
retains the trusted worker/helper resources and all stage evidence in a new output
directory outside the pinned clean checkout. Source-build options reject on saved
capture or package input.

The recipe output separates `build/`, `capture/report.json`,
`lowered/coverage.json`, `lowered/runtime.native-ir.json` and `source-recipe.json`.
The stage summary distinguishes the worker's capture report, independently
admitted capture and complete native module closure. An original frontend
executable under `build/` is reference/build evidence; owned O-core modules or
objects belong under `lowered/`. The driver imports/verifies every required unit,
emits optional O-core objects, and checks cross-module symbol and ABI closure.
Its coverage receipt retains failures and distinguishes unit lowering from
closure and native qualification. Unsupported whole units and incomplete
dependencies still fail. See [source recipe and driver usage](../tools/ocore-runtime/README.md)
and the [one-command original Lua example](../tools/ocore-runtime/lua/README.md).
Admission independently reconstructs the unit partition and observed final
output/link/archive graph from the original build journal and hashed source,
inventory, logs and tools. Editing a report's completeness flags or mutually
consistent selection lists cannot replace those checks. Object admission
checks actual definition inventories, executable/storage permissions, symbol
bindings, visibility, alignment and the selected ISA's ABI flags.
Source-defined globals additionally require exact ordinary initializer bytes
and each supported ABS64 relocation's offset, target and addend, with qualified
local-section folding and distinct exported/weak alias identities. A separate
original-Clang data-reader comparison passes on all three ISAs for 15 globals
and 33 absolute relocations. Code and CFI relocation admission remains
structural; these data checks do not establish machine-code or runtime closure.
Compiler wrappers execute a frozen, read-only capture-worker snapshot and bind
each invocation to its digest, wrapper inventory and Python interpreter hash.
Re-admission requires the worker digest trusted by the embedded verifier;
rewriting a journal cannot choose another implementation or mix worker versions.
Legacy unbound captures require a fresh capture for admission. They may still
serve explicitly incomplete diagnostics.

An explicit recipe setting, `toolchain.rust_capture_policy:
"rust-embedded-bc-v1"`, captures the original Rust producer's embedded LLVM
bitcode instead of invoking a second Rust frontend. It records incoming argv,
response-file bytes, executed argv and the capture transformations separately.
Every retained CGU binds the exact object or indexed archive member, its
`.llvmbc` section range and the extracted bitcode bytes. Metadata-only members
remain resources. Missing or unsupported original edges remain gaps; saved
temporary filenames do not establish ownership. The policy is opt-in and does
not change the default capture recipe.

Readmission rederives all original output/member edges and rejects omitted,
duplicated or changed CGUs. Rust response files retain their actual single-level
LF/CRLF line semantics. Unsupported argument forms forward the original
invocation and status while recording a capture gap. A queried sysroot compiler
or Cargo binary remains a candidate unless its resolved path, digest and size
match the executable actually selected for that invocation.

The combined capture gate passes 165 tests with no skips on one frozen worker,
including an original offline three-crate Cargo workspace, its build script,
parallel compilation and a direct response-file invocation. This establishes
the tested capture behavior. Embedded bitcode membership does not establish
source-production ownership, ordered executable CGU membership, post-LTO
equivalence, provider closure or complete Rust compiler lowering. These remain
separate admission requirements.

It does not yet link a complete runtime, attach `.O` scripts, or lower OIR.
The C and Rust differential gates in `scripts/check_ocore_import_equivalence.py`
and `scripts/check_ocore_foreign_frontends.py` exercise actual foreign frontend
output on all three ISAs. Their Linux test carrier is compiler evidence,
not the full native runtime acceptance gate. The Java fixture is a separately
identified reference and method-inventory check, not managed-code lowering.
The 17 tests in `tests/test_ocore_native_runtime.py` exercise a real pinned
Clang 22.1.6 source capture, unused-body retention, own-object execution, and
rejection of altered inventory, role, source, hash and output-graph evidence.
They also recompile and execute a detached native module-set after removing its
original capture, source build and imported module files.
The weak-definition gate in `tests/test_ocore_native_weak.py` compares 24 own
object executions with 24 original Clang 22.1.6 executions across all three
ISAs and both unchanged LLVM text and bitcode inputs. Each execution checks
324 independent results; six corrupted oracle controls reject. It verifies
strong-over-weak and first-weak selection in both object orders, actual ELF
bindings and visibility, unused definitions, globals and pointer relocations.
These compiler checks do not establish that the original Rust compiler or any
complete runtime has been lowered.
The direct-alias gate in `tests/test_ocore_native_alias.py` compares 40 own
executions with 40 original Clang 22.1.6 executions across all three ISAs and
unchanged LLVM text/bitcode; eight corrupted oracle controls reject. Each run
checks 391 values, including indirect calls, writes through alias pointers,
address identity and separate strong overrides of root and alias names. Actual
ELF symbols retain alias position, type, extent, binding and visibility.
The RISC-V gate checks both default and disabled linker relaxation, with 64-byte
alignment on the first function and a later function after a call-containing
body. Original Clang objects may defer alignment to linker fixups; both linked
implementations must realize the source alignment. This remains compiler
conformance on Linux carriers, with complete original compiler/runtime and
native-platform acceptance unfinished.
The COMDAT gate in `tests/test_ocore_native_comdat.py` compares 72 own object
executions with 72 original Clang 22.1.6 executions across all three ISAs and
unchanged text IR/bitcode. Whole-group tests check 395 or 786 results per run;
mixed `any`/`nodeduplicate` tests check 788. Six corrupted oracle controls fail.
Actual ELF checks retain internal helpers, aliases, grouped pointer relocations
and exact ODR bindings. A real partial link retains both non-deduplicating
groups with the same signature; 12 original/own link controls reject duplicate
strong definitions. A separate fresh pinned C++ capture lowers all three
required units in both build orders and checks group winners, alias attachment
and source ownership in the driver's supplied module order. Its linked own
objects execute on the Linux carrier; dependency closure, complete engine
lowering and native-platform qualification remain false.
The symbolic-offset gate in `tests/test_ocore_native_symbol_offsets.py` compares
six own executions with six original Clang 22.1.6 executions across unchanged
text IR/bitcode and all three ISAs. Each run checks 643 byte/address results
with digest `8e7cb2e870717170`; six corrupted oracle controls fail. It covers
packed and negative offsets, nested GEPs, narrow signed indices, alias identity,
comparisons, select/phi/return, pointer stores and valid memory loads. Direct
and indirect calls each pass 16 mixed pointer/integer arguments, including
stack arguments and extreme opaque address bits. The reference records a
static large code model; invalid opaque addresses are never dereferenced.
This remains compiler conformance on Linux carriers.
The trap gate in `tests/test_ocore_native_trap.py` compares six own safe
executions with six original Clang 22.1.6 executions across all three ISAs and
unchanged text IR/bitcode. Each checks 162 results with digest
`c99b255a111e087d`; six corrupted oracle controls fail. Thirty own and thirty
original executions test unconditional, conditional, nested and unused cold
traps. Each own fatal status matches its original reference on the same target:
x86-64 and RV64 report illegal instruction, while AArch64 reports a breakpoint
trap. The complete imported module retains post-trap source continuations and
dead blocks, and emits real unused definitions; those continuations never run.
Numeric fault signals across ISAs, debugger behavior and native OSTADIX fault
delivery require separate execution-profile qualification.
The three tests in `tests/test_ocore_native_integer_widths.py` cover all integer
widths 1 through 64 using 24 executions across all three ISAs and unchanged
text IR/bitcode. All four own/original Clang caller-callee combinations match
an independent Python oracle: 104,352 checks per run produce digest
`9f27d5340f9ad630`, with six corrupted oracle controls. Every legal shift count,
signed comparisons, safe divisions and width conversions are covered. Exact
LLVM signatures exercise direct/indirect unusual-width returns and 16 mixed
integer arguments without mismatched C declarations. Same-type memory round
trips check masked value bits, sentinels and both protected-page edges.
Ninety-six cold odd-byte volatile units reject without object artifacts.
Separately, own and original RV64 LP64 executions check 960 physical ABI values
for explicit `zeroext`/`signext` i32 direct/indirect returns, register arguments
and ninth stack arguments; two corrupted oracle controls fail. These remain
Linux carrier compiler checks, not complete Rust compiler lowering or native
OSTADIX runtime acceptance.
The eighteen source/API methods in
`tests/test_ocore_llvm_integer_overflow.py` extend the rerun 298-method cohort
to 316 distinct passing methods with zero skips on the same frozen importer.
Authored whole C/C++ producer fixtures emit all six intrinsic families; Rust
1.97.1 fixtures emit four, with unsigned add/sub represented by ordinary
arithmetic and comparisons. Original inputs, types, unused inventories and
genuine RV64 LP64D producer contracts remain intact. These contracts refer to
the pinned LLVM 22 parsed module: its AutoUpgrade canonicalizes some named or
packed intrinsic results and declaration attributes, while explicit
extract/insert operations reconstruct the original caller result. Original
input hashes remain bound, and surviving unsupported callsite ABI extensions
reject. No original source or IR is manually rewritten. This source-only
cohort has report SHA-256
`d0f79e15ab9a508a08d8a863cd35ab8810237de82f8e2f5ac559a5ff89a629c9`;
it does not qualify subsequent importer versions or complete implementations.
The two native methods in `tests/test_ocore_native_integer_overflow.py`
qualify all six signed/unsigned overflow families for every width 1 through 64
on unchanged text IR and bitcode across all three ISAs. Six whole units retain
384 intrinsic declarations and matching wrappers per unit, plus unused
definitions, globals and aliases. Twelve own/original positive executions each
match 67,566 cases and 2,229,684 independent checks with digest
`c97fef32dd39d34b`, totaling 26,756,208 successful checks; 24 corrupted oracle
or cold-global controls reject. The unbounded Python oracle exhausts input
pairs for widths 1 through 5 and uses boundary and deterministic full-width
inputs for the remaining widths. Typed scalar stores precede same-type loads;
unused high bits are masked while allocation padding and outside canaries
remain checked. Independent source tracing retains all 384 exact intrinsic
kind, signedness, operand, result and declaration mappings per unit. This
matrix uses RV64 LP64 and Linux test carriers; compile-only whole-source
audits and full compiler/runtime, dependency and native OSTADIX acceptance
remain separate.
The three tests in `tests/test_ocore_native_sret.py` compare 24 own/original
Clang caller-callee executions for unchanged LLVM units across all three ISAs
and text IR/bitcode. Every run checks 24,329 result words, initialized bytes and
canaries with digest `8c7fd0ed8d006ac4`; six corrupted data oracles fail. Exact
signatures exercise first/second-position result pointers, nine ordinary
arguments, aliases, indirect calls, nested clobbers, multiple returns and empty
or no-access bodies. Eight x86 assembly observations per execution check the
original hidden-pointer return; two corrupted pointer oracles fail.
Another 24 mixed executions of genuine unchanged Clang 22.1.6 C++ units check
6,241 values per run, with digest `5b1b22bd3579116b` and six corrupted controls.
They preserve the frontend's actual result-pointer ordering and emit unused
original definitions. Both suites retain genuine RV64 LP64D object and linked
image flags. Ten malformed result-storage contracts reject stale receipts and
object output, with assertions for each intended diagnostic. The non-void
result case uses an unused declaration to isolate that signature guard.
These are typed ABI compiler checks on Linux carriers; complete
original compiler/runtime lowering and native OSTADIX acceptance remain open.
The two tests in `tests/test_ocore_native_allocsize.py` qualify unchanged LLVM
and genuine Clang 22.1.6 C units across text IR/bitcode and all three ISAs.
Twenty-four whole modules retain unused bodies, globals, aliases, raw promises,
direct/indirect calls and ordinary/volatile memory operations. All 48
own/original caller-callee combinations match 130,372 independent checks per
run with digest `4156eb592a5f5175`; 24 corrupted oracle or object controls fail.
Requests include zero, bounded successful sizes, nullable failures and
multiplication overflow. Successful calls retain repeated static pointer
identity and observable effect logs. These qualify metadata normalization on
Linux carriers, with complete runtime/compiler and native-platform gates false.
The aggregate source suite in `tests/test_ocore_llvm_aggregates.py` adds 17
passing methods to the prior 271-method source cohort. It preserves whole
authored LLVM, C/C++ and Rust fixture inventories across all three ISAs and
text IR/bitcode. The generic LLVM cases exercise aggregate SSA; genuine Rust
positives qualify copy/storage and layout fixtures. The original typed-read
fixture with `!noundef` metadata was retained as an explicit whole-unit rejection
for unsupported metadata kind 29 at that historical aggregate-SSA freeze.
No LLVM input filtering or complete Rust compiler
lowering is claimed by these fixture checks.
The two tests in `tests/test_ocore_native_aggregates.py` qualify aggregate SSA
and ordinary memory operations with scalar C call signatures. Twelve unchanged
whole units cover original LLVM and genuine Clang 22.1.6 C output, text
IR/bitcode and all three ISAs. Twenty-four own/original positive executions
each match 169,739 independent checks with digest `82029e218c82bf13`; 48
corrupted oracle or cold-global object controls exit 31. Nested insert/extract,
cyclic aggregate phi swaps, defined freeze results, packed and ordinary
layouts, empty values, pointer aliases and indirect scalar calls are covered.
The oracle checks defined fields, original input padding and external canaries;
padding after aggregate stores is unobserved. Explicit byte-loop `memcpy` and
`memset` helpers are Linux test-platform providers, not imported runtime closure
evidence. Aggregate call ABI, exception handling, complete compiler/runtime
lowering, dependency closure and native-platform qualification remain false
for this scalar-signature gate.
The separate `tests/test_ocore_native_aggregate_edges.py` supplement qualifies
runtime aggregate select, simultaneous phi swaps and packed/natural nested
`i1`/`i21`/`i33`/`i40`/`i63` fields. Six unchanged LLVM text/bitcode units execute
through own and original Clang objects on all three ISAs: 12 positive runs each
match 1,860,803 checks with digest `e22ba1d7f7322bb8`, and 24 corrupted oracle
or cold-global controls exit 31. Original typed scalar stores initialize every
field before aggregate loads, preserving the same-type store contract for
non-byte integer widths. The oracle checks defined integer bits, pointer
identity, original 45/48-byte array strides, input allocation padding and
external canaries. Unused high integer bits and output aggregate padding remain
unobserved. This corrected typed-input receipt is separate from the earlier
byte-initialized attempt; it does not qualify aggregate call ABI or complete
engine/native-platform execution.
The separate `tests/test_ocore_llvm_aggregate_abi.py` adds ten source/API methods
for fixed C and LLVM `fastcc` contracts. Its immutable source cohort contains
298 distinct passing methods with zero skips: the rerun 271-method baseline,
17 aggregate SSA methods and these ten ABI methods. Whole authored LLVM and
genuine C/C++/Rust producer fixtures retain their original types, conventions,
attributes and unused inventories; this source evidence does not qualify a
complete runtime or compiler implementation.
The three methods in `tests/test_ocore_native_aggregate_abi.py` qualify fixed
C/LLVM `fastcc` integer/pointer aggregate boundaries against original Clang
22.1.6 objects. Thirty-six unchanged whole LLVM, C and C++ text/bitcode units
run all four own/original caller-callee combinations on all three ISAs:
72 positive executions and 144 corrupted oracle or cold-global controls.
Raw LLVM runs each match 780,485 checks with digest `0fdd52060e49c397`;
C/C++ runs each match 120,243 checks with digest `2abfb0a55e38535c`.
Direct, indirect and alias calls cover aggregate results, register overflow,
stack arguments, nested clobbers, explicit result storage and large `fastcc`
frames. Independent source inventories retain all calls and 310 exact owned
memory-intrinsic mappings. The fixed `byval` test additionally exercises
x86-64 Linux Clang and O-core in all four caller and callee combinations
with LLVM text and bitcode. Each run mutates both private copies and checks
the original values. A 19-byte struct precedes a 16-byte-aligned struct,
with six register integers and an additional stack integer. Eight positive
runs and eight altered expectations check this profile. Explicit `byval`
on AArch64 and RV64 still rejects object output. This matrix uses RV64
LP64. The genuine LP64D
scalar/result-storage evidence above remains separate. The matrix does not
observe x86's implicit hidden-pointer return in `rax`, and aggregate padding
remains unobserved. Floating-point, exception handling, full compiler/runtime
lowering, dependency closure and native OSTADIX qualification remain false.
The eight source/API methods in
`tests/test_ocore_llvm_uwtable_declarations.py` qualify ordinary declaration
Sync/Async/bare requests on the later declaration-UW compiler freeze. Their
231 records preserve complete source inventories, exact parsed levels/sites,
calls, narrow ABI attributes and globals; pinned LLVM intrinsic normalization
and injected surviving-boundary rejections remain separately identified.
The earlier 316-method cohort above is bound to its own importer freeze.
A separate object bridge imports and verifies eighteen authored whole text
IR/bitcode units across all three ISAs. Each own object contains three FDEs
for its three source-defined functions, with no declaration body or unwind
entry. All 54 decoded intervals match the corresponding ELF function value
and size. This qualifies counts and ranges, without CFA-row or runtime
unwinding claims. Its report SHA-256 is
`ac11db1d75921cb123d288b45e25c42880d3cd3157043e8f9058ba149df2a088`.
The same freeze imports, verifies and emits an own x86-64 object for one
unchanged original `unicode-ident` unit, retaining 15 functions, ten function
definitions and 17 globals. Four original panic providers remain undefined.
This unit has an installed/other producer; its final Cargo payload role and
source-built compiler membership are unproven. This compile-only evidence
does not establish execution, provider/dependency closure, exception services
or complete compiler/runtime support. Its report SHA-256 is
`3ab01489cfb707fe00897224e78812e300bd9afb8ef84901927383e4a7ac5ebd`.
The immutable `import-audit-fixed-whole-llvm-aggregate-abi-20261010` diagnostic
attempts all 2,434 whole units in its fixed snapshot of finished original
LLVM source-build units. All 236 imported units pass independent verification
and produce own x86-64 objects, retaining 1,499 original function definitions,
3,314 global definitions, 101 aliases and 533 referenced COMDAT groups. The
normalized inventory also retains declarations: 3,332 functions and 3,542
globals in total. Remaining units retain their explicit whole-unit import or
input failures. All prior 182 admitted units remain, and 54 additional whole
units now produce objects after aggregate ABI support; those additional units
retain 715 function and 2,395 global definitions. In total, 416 units change
their first diagnostic, which does not establish complete unit support.
Updated artifacts differ for 149 prior object/module records, so earlier
byte-identity evidence does not qualify those updated artifacts. Recorded
failures include TLS, special initialization globals, metadata kind 29,
vector/floating-point types, atomic memory operations, additional intrinsics
and unsupported ABI attributes. The completed audit is source-unit object evidence; complete
original Rust/LLVM compiler lowering, dependency closure, generated-program
routing and native execution remain unqualified. Its report SHA-256 is
`60db6badab3b59acf31e24a9bfc08423b2f8022ab5d949ef099a8585e774e7df`.
A separate immutable `import-audit-fixed-whole-rust-aggregate-abi-20261010`
diagnostic attempts all 1,614 captured original Rust LLVM units and produces
208 independently verified own x86-64 objects. Of these, 179 contain no
function or global definitions; only 29 contain definitions, totaling 39
function and 69 global definitions. Producer identities remain distinct: 131 objects
come from source-built producers (117 empty, 14 nonempty, retaining
14 function and 40 global definitions), while 77 come from installed or other
producers (62 empty, 15 nonempty, retaining 25 function and 29 global
definitions). A producer identity does not establish final compiler payload
membership, and these objects do not preserve an original `rustc` or Cargo
compiler implementation. The four additional admitted units contain installed
`core` helper instantiations for a build script; the source-built object count
is unchanged. This audit uses the aggregate-ABI compiler/importer freeze,
before the later overflow-intrinsic support. The diagnostic retains two malformed legacy journals, 1,316
unbound attempts, three original failed build attempts and two missing extra
LLVM outputs. Its completed audit and receipt reconciliation leave complete
Rust compiler lowering, source-production inventory, dependency closure,
generated-program routing and native execution unqualified. Report SHA-256:
`69cdf93d0589e57205e9bae281116c2e2c0c1d0dd455a70bebc19551986fc320`.
The later pre-EH overflow/declaration-UW audit attempts the same 1,614 original
Rust units and produces 265 own objects: 179 empty and 86 with definitions,
retaining 267 function and 267 global definitions. Source-built producers
account for 154 objects (117 empty, 37 nonempty, 108 function and 139 global
definitions); installed/other producers account for 111 (62 empty, 49
nonempty, 159 function and 128 global definitions). The additional source
bodies are genuine dependency/helper implementations, not an admitted rustc
or Cargo compiler implementation. Installed origins and unproven final payload
roles remain separate. No complete compiler, dependency closure, generated
output routing or native-platform qualification follows from these objects.
Report SHA-256:
`cd28d9185a0201134a85cef716720564995242c5a4613e40ab1cae824c2c5c9f`.
The later immutable noalias-scope audit attempts all 1,614 unchanged Rust
units and emits 408 independently verified own x86-64 objects: 229 with
definitions and 179 empty. Source-built producers account for 233 objects
(116 nonempty, 117 empty); installed/other producers account for 175
(113 nonempty, 62 empty). All 375 previously emitted objects remain
byte-identical, and 33 additional whole units retain 280 original function
definitions and 296 global definitions. Across all admitted units the
inventory retains 1,823 function definitions, 3,048 global definitions and
23 aliases. The remaining 1,206 units have explicit import failures.
This source-unit audit precedes atomic support. It does not establish final
compiler payload membership, complete source-production/dependency closure,
generated-program routing, a linked compiler or native compiler execution.
Report SHA-256:
`094027d68fccc1ecfe8cb5730760601d4f777ce8112efe53339e86b4f38d622c`.

The following immutable coherent-RAM atomic audit again attempts all 1,614
unchanged Rust units. It emits 429 independently verified own x86-64 objects:
250 with definitions and 179 empty. Source-built producers account for 247
objects (130 nonempty, 117 empty); installed/other producers account for 182
(120 nonempty, 62 empty). All 408 previous ELF objects remain byte-identical.
The 21 additional whole units retain 112 original function definitions, 190
global definitions and five aliases. The full admitted inventory contains
1,935 function definitions, 3,238 global definitions and 28 aliases. Module
JSON changes retain the newly explicit profile, scope and provenance fields;
the unchanged ELF comparison is a separate check. This remains a partial
source-unit audit, with 1,185 units still unsupported. It does not qualify
final compiler payload membership, complete source production or dependency
closure, generated-program routing, a linked compiler, cross-ISA compiler
execution or an OSTADIX platform port. Report SHA-256:
`91e3e286f255251ef72b144d257afe9e9017d97ede80d272667b432c9fd8a8b1`.

The next immutable integer-min/max audit attempts the same 1,614 unchanged
original Rust build units. It emits 458 independently verified own x86-64
objects: 279 with definitions and 179 empty. All 429 earlier ELF objects
remain byte-identical; 29 additional whole units retain 388 original function
definitions, 758 global definitions and two aliases. The complete admitted
inventory now contains 2,323 function definitions, 3,996 global definitions
and 30 aliases. Source-built producers account for 266 objects (149 nonempty,
117 empty); installed/other producers account for 192 (130 nonempty, 62
empty). Only 18 nonempty units are compiler-source payloads, drawn from nine
source files. These counts include dependencies and repeated symbols and
must not be presented as 458 distinct Rust compiler components or a completed
compiler.

The original sources of the 29 additional units retain 68 integer-min/max
calls, 80 atomic operations and 758 initializers. Independent source and ELF
readback checks the initializer bytes, relocations, original metadata graph
and structural unwind envelopes. It does not establish native body execution,
calling-convention correctness, physical memory ordering or runtime TLS
services. The remaining 1,156 units failed explicitly at that freeze, on
vectors, floating-point operations and formats, wide integers, metadata and
other constructs. Fixed integer vectors, scalar floating point and `i128` have
since gained realizations; the audit has not been repeated with them. The
diagnostic retains each original target
and does not establish retargeting or three-ISA compiler equivalence.
Audit SHA-256:
`1db0e5c99f4ba2d46255a57d95cc554bc23712fd568e4df5ca53b1a14a71ac33`.
Completed independent readback SHA-256:
`515f424741200fa2d016414fbd88ce4ece6ea2f572353bc9281a65b98a93c9d4`.

The Rust completion criterion remains the original, complete compiler
implementation lowered through O-core, linked with its complete declared
dependency and platform closure, and executed as a working compiler. Its
generated programs require their own supported O-core lowering path.
Compiler conformance fixtures and rewritten sample functions establish
neither requirement. This benchmark remains unmet.

Original provider preparation remains separate from implementation lowering.
The pinned [musl source recipes](../tools/ocore-runtime/libc/README.md) build
the complete declared static Linux-compatible profile from unchanged musl
1.2.5 sources on all three ISAs. In x86-64/AArch64/RV64GC order, the builds
retain 1,350/1,350/1,351 source units, 1,345/1,345/1,346 ordered `libc.a`
members plus five startup objects per ISA, and 1,318/1,334/1,339 whole C LLVM
units. The required original assembly units number 32/16/12; each target
also installs 218 original and generated headers. The immutable source-build
observation has SHA-256
`f6df8192764741427588393d7386c6160ec92ee87b37c62edf633c0d667d3210`.
Original assembly, inline assembly, floating-point and long-double math,
atomics, TLS and compiler-helper providers still require complete O-core
lowering and dependency admission. Linux syscall, thread, futex, signal,
memory, file and loader services need explicit verified OSTADIX interfaces.
The static source builds do not qualify a dynamic loader or JIT publication;
capture, provider, dependency-closure and native OSTADIX completion remain
false. The separate [original libunwind recipes](../tools/ocore-runtime/unwind/README.md)
retain both source assembly files and the genuine threaded requirement. The
earlier Newlib threaded profile fails on its authentic missing pthread type;
the separate single-thread test archives do not replace that requirement.
The later Linux/musl threaded source builds finish all nine objects and nine
ordered archive members per ISA, retaining seven whole C/C++ LLVM units with
86/89/90 definitions and both original assembly files. These original provider
builds support the reference execution witness above; their implementation
lowering, dependency admission and OSTADIX services remain unqualified.
The three tests in `tests/test_ocore_native_switch.py` execute own objects on
all three ISAs against independent C and Python results: 16,326 checks per ISA
produce digest `1570cd559d8202fd`. They cover integer widths 1/8/16/32/64,
default edges, shared destinations, parallel phi swaps, and every case in a
1,922-case switch. Both suites use explicitly identified Linux development
carriers and retain the distinction between compiler conformance and complete
native runtime qualification.
An immutable hosted CPython diagnostic, `import-audit-optimizer-promises-first`, attempted
all 346 whole LLVM units from the recorded runtime build while retaining all
834 captured units as provenance. It imported, independently verified and
emitted own x86-64 objects for 39 units; 307 rejected during import. The original
source checkout and a persistent clean clone have since been restored at the
recorded revision. `source-restoration-20261010.json` confirms that all 881
recorded source/dependency artifacts match their original SHA-256 values, with
no capture-report changes. This restores the source evidence; the legacy
capture remains incomplete and requires a fresh bound capture for admission.
The diagnostic does not establish full-driver object admission, dependency
closure or complete runtime support. Separately,
`scripts/check_ocore_cpython_token.py` executes the entire original
`Parser/token.c` unit against its captured Clang object on hosted x86-64:
16,843,008 exhaustive one/two/three-byte inputs, 12,719 int32 boundary cases,
all 67 token names, and an independently corrupted oracle. This source-unit
execution proof does not establish all-three-ISA or native OSTADIX execution.
The two tests in `tests/test_ocore_native_memory.py` execute own memory objects
on all three ISAs against independent C and Python byte snapshots. Each run
checks 2,688 cases with digest `9192493a61abaccd`, including i32/i64 lengths,
narrow fills, volatile-marked and ordinary operations, equal pointers, overlap in both
directions, zero-length invalid pointers, sentinels and protected-page boundaries.
The unchanged Clang 22.1.6 source fixture also runs through text IR and bitcode
on each ISA, with identical own-object bytes and 512 additional local-array
lifetime assertions per run. Corrupted oracle controls fail independently.
These Linux development carriers check byte results and access boundaries;
they do not qualify a full runtime or exact volatile access counts, widths or ordering.
The three tests in `tests/test_ocore_llvm_pointer_constants.py` compare exact
literal and nested packed initializer bytes, including real symbol/GEP
relocations, then execute O-core objects against independently compiled original
Clang 22.1.6 LLVM references on all three ISAs. Both unchanged text IR and
bitcode produce digest `773001a633ffff41` across 119 counted cases, with
corrupted-expected controls. All source integer widths 1 through 64 are covered;
unsupported address profiles and symbolic arithmetic reject entire units.
Reports retain compiler/tool hashes and exclude pointer mapping validity and
full runtime qualification.
The ten optimizer-promise tests cover eight source/API checks and two native
checks. Unchanged LLVM text and bitcode execute own objects against original
Clang references on all three ISAs, producing digest `cde31be09eaca0d6` across
1,792 counted cases per run. Six corrupted oracle controls fail; 54 cold-body
ABI and then-unsupported exception-handling emission attempts reject without
partial artifacts on that historical compiler freeze.
This is scalar compiler conformance on Linux development carriers.
The [native RV64 Rust bridge](../ocore/runtime/riscv64/RUST_BRIDGE.md) separately
executes imported Rust scalar functions on the OSTADIX supervisor bootstrap
under OpenSBI, without Linux services. It is a native compiler proof with an
independent oracle and corruption controls; it does not qualify Rust std,
rustc, CPython, or OpenJDK as complete native runtimes.

### Offline funnel-shift checks

Use a freshly built `ocorec`, the pinned LLVM 22 parser, the LLVM 22 SDK
(including `clang` and `llvm-as`), `ld.lld` and the matching Linux runners.
From the repository root, set `OCOREC` to the compiler path and
`OCORE_TEST_LLVM22_BIN` to the SDK bin directory. With the tools on PATH,
run both suites together.

```sh
OCORE_TEST_REQUIRE_ALL_ISAS=1 python3 -m unittest \
  tests.test_ocore_llvm_funnel_shift tests.test_ocore_llvm_funnel_shifts
```

The first suite reads four complete Clang captures of compiler-rt
`multf3.c` from [the fixture manifest](../tests/fixtures/llvm-funnel/provenance.json).
It checks the notice and input digests, imports the units, verifies them
and checks each ELF for a definition of `__multf3`. The manifest records
the upstream revision, headers and commands for regenerating the captures.
Compiler invocation alone cannot establish the build's freshness.

The second suite compares separate scalar shift examples with an integer
oracle on x86-64, AArch64 and RV64GC. Required mode fails when an execution
tool or target is missing. The [recorded results](../tools/ocore-runtime/validation/funnel-source-controls-20270101.json)
separate these runs from the four object checks. Executing the compiler-rt
routine and closing its dependencies remain open.

### Rejected-source metadata diagnostics

The Python importer worker has a separate opt-in
`--failure-srcloc-diagnostics PATH` diagnostic channel. It does not add an
`ocorec` or `olangc` flag. Python callers may instead pass an empty dictionary
as `import_module(..., failure_srcloc_diagnostics=diagnostics)`.

On a rejected import, this versioned record distinguishes input/parser
availability, LLVM parsing and verification, and the original-site diagnostic
survey. Valid rejected input is reparsed from its exact original bytes in a
disposable context so importer normalization cannot hide original symbols.
The survey resolves `srcloc` by context name, preserves typed integer tuple
order, sharing and storage, and records unsupported owners or payloads as
rejections. The independent source reader checks this diagnostic contract.

Successful imports report `not_applicable_success` without a diagnostic
survey; their NativeModule and existing raw metadata sidecar remain unchanged.
A secondary diagnostic error preserves the primary import error. This channel
publishes no partial native module, grants no assembly/provider authority and
does not implement another source unit, ABI or runtime. Existing whole-unit
refusals remain refusals. Only the direct Python worker exposes this option.

### Imported execution profiles and cross-ISA equivalence

The following requirements describe the intended import design; they are not
implemented runtime admission, snapshot, or JIT features.

Lowering, dependency closure, enforcement, and replayability are separate
properties. Compiling a runtime through O-core does not establish that its
clock, entropy, filesystem, scheduling, or CPU-dependent behavior is
deterministic. Purity belongs to an operation and its admitted effects, not to
a runtime name. Recording capability results would require a separately
specified replay protocol; granting a capability alone does not record its
results or make effects safely repeatable.

The required cross-ISA contract compares observable values, faults, and
required effects under the same inputs and declared execution profile.
For a profile admitting pure deterministic execution, this includes
bit-identical canonical results across x86-64, AArch64, and RV64GC. Such a
profile must specify floating-point rounding, contraction, subnormals, NaN
behavior, and the libm implementation and CPU dispatch policy. Carrying one
library source is insufficient if its compiled variants produce different
results. Resource limits and host import behavior are also part of the
profile. Neither a pinned Wasm module nor a C frontend plus libc proves this
contract by itself.

Imported semantics remain explicit. Adopting Wasm rules for a Wasm importer
does not change the existing `.oc` integer rules or establish C semantics.
Record relevant source-build choices such as plain `char` signedness and
signed-overflow flags. LLVM input carries target data layouts, calling
conventions, variadic representations, and possibly target-specific
intrinsics or assembly; x86 LLVM IR is not automatically portable input for
the other two ISAs. A frontend/importer must obtain or normalize the required
target contracts. The existence of O-core `asm!` does not establish support
for foreign assembly constraints.

Dependency derivation may compute a sound over-approximation, including
declared modules and extensions, because runtime-computed import names need
not be exactly predictable from a script. The artifact must distinguish this
declared closure from measured execution coverage. A census of a runtime's
core functions does not qualify its external libraries, extension modules,
or complete execution profile.

JIT runtime implementations remain within the compiler objective. A static
executable-closure profile may forbid new executable code. A dynamic profile
would instead require generated programs to pass through verified O-core
lowering and controlled code publication, with provenance, relocations,
imports, and code lifetime recorded. Compiling an existing native-code emitter
does not automatically redirect the code it generates through O-core.

Per-image function tables are a possible imported representation, not a
replacement for the current native C ABI. Table indices alone are forgeable
integers; bounds and signature checks do not confer entry-specific authority.
They also do not make a runtime heap portable by themselves. Cross-ISA
snapshots require a defined data-pointer representation, object and allocator
layouts, initialization state, and handling of host resources in addition to
code references. Snapshots are an optional startup optimization, not evidence
of runtime-source lowering.

## 2. Source units and modules

Every source file begins with a module declaration:

```ocore
module kernel::serial;
use kernel::arch::outb;
```

An invocation of `ocorec` is one compilation unit and may contain multiple
files. Module names must be unique. Unqualified names resolve in this order:
local bindings, items in the current module, explicitly imported items, and
predeclared intrinsics. Cross-module symbols are mangled unless marked
`@export` or `@no_mangle`.

## 3. Items and control flow

The item forms are functions, extern functions, structures, enumerations,
constants, and statics:

```ocore
struct Slice { data: *const u8, len: usize }
enum Poll { pending, ready(u64), failed(i32) }

const PAGE_SIZE: usize = 4096;
static mut NEXT_PAGE: usize = 0x0020_0000;

extern "sysv64" fn boot_info() -> *const u8;

@export
@link_section(".text.kernel")
unsafe fn kernel_main() -> never {
    loop { asm!("hlt", options(nomem, nostack)); }
}
```

Statements include `let`, assignment, expression statements, `if`/`else`,
`while`, `loop`, `break`, `continue`, `return`, and `unsafe` blocks. Functions
have lexical scope and no implicit fallthrough return unless their return type
is `void`.

Expression operands are evaluated from left to right: a call evaluates its
target before its arguments, and indexing evaluates its base before its index.
Aggregate initializer expressions follow their written order, including named
structure fields written in a different order from their storage layout.
A `never` expression ends its execution path immediately; enclosing calls,
initializers, and returns do not evaluate later operands. Logical `&&` and `||`
evaluate their right operand only when required by their left operand.

## 4. Types

Primitive types are:

```text
bool
u8 u16 u32 u64 usize
i8 i16 i32 i64 isize
f32 f64
void never
```

Compound types are arrays `[T; N]`, immutable and mutable raw pointers
`*const T` and `*mut T`, structures, enumerations, and function pointers
`fn(T, U) -> R` or ABI-qualified `extern "C" fn(T, U) -> R`.

An array repeat `[expr; N]` evaluates `expr` exactly once, including when `N`
is zero. Each element receives that value. Aggregate repeats first capture a
private snapshot and copy it to the elements, so writes during copying cannot
change the repeated value.

Indexing `[T; N]` checks its index before producing an element address. A
negative signed index or an index greater than or equal to `N` traps
synchronously. Empty arrays have no valid index. Zero-size elements still
require an in-range index. Reads, writes, compound assignments, and address-of
all use this rule: forming `&array[N]` traps too.

The base and index each evaluate once, from left to right. An assignment checks
its target before evaluating the right-hand side, including when the element
is an aggregate or has size zero. If the base or index does not return, later
expressions do not execute. Array literals and repeats used as bases are
captured once before the index runs.

MIR records a checked-array-element-address operation while lowering the
place. It retains the actual array type, derives its length and element size,
and checks multiplication and base-plus-offset overflow before returning a
typed element pointer. The three native emitters validate those types before
emission. Array layouts, including nested arrays and arrays behind pointers,
must fit `u64`; invalid layouts diagnose before storage or emission.

A unique primitive constant defined earlier in the same MIR block can settle
the index check during emission. Its declared width and signedness still apply.
A known invalid index emits the trap at the same point, after base and index
effects and before RHS effects. A valid constant offset still checks addition
to an arbitrary base; offset zero cannot wrap. No assumption that an unsafe
pointer names a real object is needed for this reduction.

Dynamic checks in functions without an explicit `@link_section` use a
compiler-private leaf helper in owned `.oc` output. The helper retains the
signed, range, multiplication, and address-overflow checks; sharing it limits
code growth in fixed kernel profiles. These internal calls add execution cost
and introduce no public ABI. Entries are deduplicated in a fixed order by
signedness, full-width array length, and element size. Each entry loads those
checked constants; a call passes the captured base and index.

A function with an explicit `@link_section` emits those dynamic checks inline
in its own section. Section placement can separate privilege or memory-mapping
domains, so an inserted bounds check must remain executable by its caller.
The inline path keeps the same signed, range, multiplication and address-carry
guards and the same evaluation point. The default helper path is unchanged.

A uniquely used captured address can feed the check directly when its pointer
and raw index operands are already SSA values. The compiler does not reload a
source pointer local after index effects. An immediately following ordinary
load can also share the checked address when its pointer is uniquely used and
its type matches. The skipped steps still undergo MIR validation. Volatile
loads retain their separate alignment, access-width, and normalization rules.

Raw-pointer indexing keeps its explicit unsafe, unchecked contract. Use
explicit unsafe pointer arithmetic when a one-past pointer is required.
Checked arrays do not validate forged pointers, foreign calls, mutable statics,
or the lifetime and authority of storage reached through unsafe operations.

There are no implicit numeric conversions except that an unsuffixed integer
literal may be inferred from its expected integer type. All other conversions
use `as`. Data-pointer-to-integer, integer-to-pointer, pointer arithmetic, pointer
dereference, mutable static access, inline assembly, and privileged intrinsics
require an unsafe context.

Extracting a function's integer address is safe. Converting an integer or data
pointer into a function pointer requires an unsafe context, as does changing
a function pointer's signature or ABI. A cast between different function
signatures that contain a transparent integer structure is rejected, including
inside `unsafe`; its nominal parameter and result identities must be preserved.

Function pointers retain the target ABI and parameter/result types. They may
be stored, assigned, and called indirectly; each indirect call requires an
explicit unsafe context because its type does not carry the target's unsafe
or effect contract:

```ocore
unsafe fn invoke(callback: extern "C" fn(u64) -> u64, value: u64) -> u64 {
    return callback(value);
}
```

Function references are relocatable constants, including in static dispatch
tables and aggregate initializers:

```ocore
extern "C" fn foreign_step(value: u64) -> u64;
static DISPATCH: [extern "C" fn(u64) -> u64; 1] = [foreign_step];
```

Floating-point types reserve storage layout; x86_64's internal O-core ABI also
permits bit-preserving transport. AArch64/RISC-V float parameters and returns
remain unsupported even with the O-core ABI. Float literals, arithmetic,
comparisons, casts, indirect float calls, and `C`/`sysv64` float parameters and
returns are compile-time errors.
Target floating-point instructions and calling conventions remain future
work. This boundary is enforced in type checking and defended again in machine
code generation.

Integer results are narrowed to their declared width after each operation.
Shifts operate on the sign- or zero-extended 64-bit operand with the count
modulo 64, then narrow the result; signed right shifts are arithmetic. Division
and remainder trap on a zero divisor and on signed 64-bit minimum divided by
`-1`. Narrow signed minimum divided by `-1` is computed in 64 bits and wraps
when narrowed. These rules are shared by all three backends.

Boolean values are normalized to `0` or `1`. Casting an integer to `bool`
produces `false` for zero and `true` for every nonzero source value, including
values whose low byte is zero. Boolean memory loads and assembly outputs also
normalize nonzero values to `true`. A Boolean call result uses its declared
low byte before normalization; undefined upper ABI register bits do not change
the result.

O-core v0.1 has no garbage collector and no implicit heap allocation. Values
have deterministic destruction-free storage. A later ownership layer may add
checked owning pointers, but it must lower to this explicit storage model.

### Opaque, transparent integer structures

Use a structure when two values have the same bits but different meanings:

```ocore
module identity;

@opaque
@transparent
pub struct TransportEpoch { raw: u64 }

@opaque
@transparent
pub struct SessionEpoch { raw: u64 }

pub const FIRST: TransportEpoch = TransportEpoch { raw: 1 };

pub fn transport_bits(value: TransportEpoch) -> u64 {
    return value.raw;
}
```

`TransportEpoch`, `SessionEpoch`, and `u64` remain different types. Assignment,
arguments, results, and indirect calls require the exact declared type. There
is no implicit conversion or direct `as` conversion between a wrapper and its
integer, or between wrappers, even inside `unsafe`. The structure receives no
arithmetic, comparison, equality, shift, bitwise, or atomic operations. Its
owner supplies the typed operations it needs.

The two attributes do separate jobs:

| Attribute | Rule |
|---|---|
| `@transparent` | Exactly one direct primitive integer field, at offset zero; size and alignment equal that integer. The value can cross an internal O-core call boundary. |
| `@opaque` | Only the canonical defining module can construct a literal or read, write, or take the address of a field. Imported aliases retain that owner. |

The admitted representations are `u8/u16/u32/u64`, `i8/i16/i32/i64`, and
`usize/isize`. Nested wrappers, arrays, pointers, Boolean and floating-point
fields, zero or multiple fields, and combinations with `@packed` or `@align`
are rejected. The attributes take no arguments, cannot repeat, and cannot be
placed on other item kinds.

`@transparent` alone permits ordinary outside-module construction and field
access. `@opaque` alone retains ordinary aggregate-call limits. Either form
can be copied when its nominal type matches. An opaque owner constant can be
used in another module's constant, static, local, or array initializer without
exposing its fields. Constant dependencies resolve before static initializers;
forward references and reversed module input order work, while dependency
cycles diagnose rather than producing placeholder zero. There is no implicit
zero value for a wrapper.

Transparent values retain their nominal type through MIR, internal function
pointers, register and stack arguments, and returns. Their machine transport
uses the declared integer's width and signedness. `C`, `sysv64`, syscall,
assembly, and wire boundaries keep primitive values: validate and construct in
an explicit owner adapter, and extract raw bits at the return boundary. This
feature does not change the imported NativeModule ABI.

Opacity controls ordinary source access. Existing `pub` behavior is unchanged;
a helper is not protected merely because it omits `pub` or has an unchecked
name. Privileged unsafe pointer reinterpretation can still forge storage.
Construction can establish a numeric range, but a correctly typed value may
still be stale, belong to a different caller, or lack the requested rights.
Keep those runtime checks in the lifecycle owner.

## 5. Layout and ABI

Primitive sizes and alignments are identical on the three supported targets:

| Type | Size | Alignment |
|---|---:|---:|
| `bool`, `u8`, `i8` | 1 | 1 |
| `u16`, `i16` | 2 | 2 |
| `u32`, `i32`, `f32` | 4 | 4 |
| `u64`, `i64`, `usize`, `isize`, `f64`, pointer | 8 | 8 |
| `void`, `never` | 0 | 1 |

Structures use declaration order. Each field begins at the next address
aligned for that field; structure size is rounded up to maximum field
alignment. `@packed` removes inter-field padding and gives alignment 1.
`@align(N)` may increase alignment to a power of two up to 4096. Local frames
honor that alignment while preserving incoming stack arguments and the
target's callee-preserved registers. Packed scalar fields support unaligned
ordinary loads/stores. Large local frames and arguments beyond the register
set are supported; execution still requires enough actual stack storage.

Enums are a tagged union. The tag is the smallest of `u8`, `u16`, or `u32`
that can represent every variant. The payload begins at its required alignment
after the tag; total size is rounded to maximum tag/payload alignment.

`extern "C"` supports non-variadic integer, Boolean, pointer, and
function-pointer arguments and scalar results, for declarations and function
definitions with bodies. Register overflow arguments
travel on the stack in both direct and indirect calls, with 16-byte call
alignment and correct incoming/outgoing narrow scalar extension:

| Target | Integer argument registers | Scalar result | C ABI |
|---|---|---|---|
| x86_64 | RDI, RSI, RDX, RCX, R8, R9 | RAX | [System V AMD64](https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/master/x86-64-ABI/low-level-sys-info.tex) |
| AArch64 | x0--x7 | x0 | [AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst) |
| RISC-V RV64GC | a0--a7 | a0 | [RISC-V LP64 psABI](https://riscv-non-isa.github.io/riscv-elf-psabi-doc/#_integer_calling_convention) |

RISC-V C call/return boundaries apply the psABI's 32-bit sign extension even
for `u32`; unsigned SSA values remain zero-extended internally.
`extern "sysv64"` explicitly selects the AMD64 convention and is rejected on
other targets. Ordinary aggregate parameters and returns are forbidden across
direct and indirect calls, including extern calls; pass pointers instead.
Transparent integer structures are the narrow internal O-core ABI exception
described above. Variadic
calls and floating-point C ABI classification are not implemented by the `.oc`
frontend. Imported NativeModule C variadics use the separate route above.

`extern "ocore"` is versioned with the compiler and is not a stable foreign
ABI. Interrupt entries use the x86_64-only `@interrupt`; they have no ordinary
arguments or return value and end with `iretq`. AArch64/RISC-V trap-frame glue
must be explicit operand-free `@naked` assembly.

Aggregate assignment has `memmove` semantics, including overlap and identical
source/destination addresses. MIR phi values are assigned simultaneously on
each incoming control-flow edge, including loop-carried cycles.

## 6. Unsafe and hardware operations

Unsafe operations are syntactically visible:

```ocore
unsafe {
    volatile_store(mmio, value);
    let status: u32 = volatile_load(status_reg);
    outb(0x3f8, byte);
}
```

Freestanding intrinsics are:

- `volatile_load(ptr)` and `volatile_store(ptr, value)`;
- `atomic_load(ptr, order)`, `atomic_store(ptr, value, order)`,
  `atomic_exchange`, `atomic_compare_exchange`, and `atomic_fetch_add`;
- `inb`, `inw`, `inl`, `outb`, `outw`, `outl`;
- `enable_interrupts`, `disable_interrupts`, `halt`, and `invalidate_page`;
- `syscall0` through `syscall6` for user-mode stubs;
- `asm!(template, operands..., options(...))`.

Memory order values are `relaxed`, `acquire`, `release`, `acq_rel`, and
`seq_cst`. Invalid load/release and store/acquire combinations are compile-time
errors. Compare-exchange failure order cannot be `release` or `acq_rel` and
cannot be stronger than its success order. Volatile operations prevent compiler
elision and reordering relative
to other volatile operations; they do not provide inter-core synchronization.
The current volatile lowering accepts scalar pointees. Atomic pointees must be
1, 2, 4, or 8-byte integers on all three targets. Volatile scalar access and
atomics require natural width alignment and explicitly trap on a misaligned
address on every target. Ordinary packed loads/stores remain valid, and
aggregate copies transfer bytes. Each backend rechecks pointer, value, result,
and ordering types. RISC-V subword read-modify-write uses masked word LR/SC loops and may
provide stronger ordering than requested.

Inline assembly templates use the selected target's assembler syntax (Intel
syntax on x86_64). Input/output registers are explicit. Non-naked templates
must restore the stack pointer and preserve the target's reserved frame and
platform registers; this is the unsafe assembly author's contract.
`options(nostack)` asserts that the target stack pointer is unchanged.
Assembly operands must be non-floating scalar values because
the current interface exposes general-purpose registers. Assembly is unsafe
even when it contains no privileged instruction. Inputs are prepared together,
and output registers are preserved before output-place address calculation,
so scratch-register operands and indexed destinations retain their values.

## 7. Linkage attributes

Supported attributes are:

- `@export`: externally visible symbol;
- `@no_mangle`: use the source identifier as the linker symbol;
- `@link_section("name")`: place a function or static in a named section;
- `@align(N)`: increase item/type alignment;
- `@used`: retain an otherwise unreferenced static;
- `@packed`: packed structure layout;
- `@opaque`: defining-module construction and field access for a structure;
- `@transparent`: one-integer structure layout and internal scalar transport;
- `@interrupt`: x86_64 interrupt entry ABI;
- `@naked`: no compiler prologue/epilogue; body is restricted to assembly.

Section names are emitted verbatim. Applying executable section attributes to
writable statics is rejected unless `@unsafe_linkage` is also present.

## 8. Freestanding runtime boundary

The freestanding runtime may depend only on the target ABI and symbols
provided by the kernel image. It may not depend on subprocesses, JSON,
filesystem access, Python, Nix, libc, Rust `std`, environment variables, or a
host allocator.

The runtime supplies boot entry glue, zeroing `.bss`, serial I/O, IDT
installation, a timer interrupt, fixed-window reclaiming frame allocation,
syscall entry, and panic-to-serial. Allocation in interrupt context is forbidden
until a separate interrupt-safe allocator exists. The current allocator is
single-CPU and relies on boot and syscall entry running with interrupts masked.

[The pox link](OCORE_POX_LINK.md) carries messages over a serial line that may
damage them. It is a library: no kernel uses it yet.

## 9. Capabilities and syscalls

A generic or deserialized `OCapability` is not kernel authority. An
`OCapability` emitted by a live hosted broker is a bearer for a private session
binding. Kernel authority itself is represented by an unforgeable
`(slot, generation)` handle tied to a per-process capability table:

```text
CapabilityEntry = { object_id, object_type, rights, generation, state }
CapabilityHandle = (generation << 32) | slot
```

Every capability syscall validates slot bounds, live state, generation, object
type, and requested rights. Handles never contain kernel pointers. Kernel-only
transfer transactions can reserve a destination slot without exposing it as a
live capability, then publish or abort that exact reservation. Close similarly
uses a begin/commit/abort state. Committing a close or aborting an unpublished
reservation advances its generation before reuse; aborting an in-progress
close restores the same exact live capability. Exhausted 32-bit generations
retire instead of wrapping to a value that could revive an old handle.

Initial syscall numbers are:

| Number | Operation |
|---:|---|
| 0 | `debug_write(cap, ptr, len)` |
| 1 | `cap_close(cap)` |
| 2 | `cap_copy(source_cap, destination_endpoint_cap, rights)`; creates an attenuation-only transfer ticket in the M3 scheduler gate |
| 3 | `page_alloc(page_pool_cap, kind)`; returns a generated memory capability |
| 4 | `yield()` |
| 5 | `ticks()` |
| 6 | `exit(status)`; enabled only by a trusted lifecycle harness |
| 7 | `sleep(delta_ticks)`; enabled only while the scheduler is active |
| 8 | `endpoint_create()`; returns a generated endpoint capability |
| 9 | `endpoint_send(endpoint_cap, word0, correlation, transfer_ticket)` |
| 10 | `endpoint_receive(endpoint_cap, message_ptr, 32)` |
| 11 | `endpoint_cancel(endpoint_cap, correlation)` |
| 12 | `serial_read(control_cap, byte_ptr, 1)`; nonblocking and mode-gated |
| 13 | `control_submit(control_cap, command_ptr, len)`; bounded to 192 bytes |
| 14 | `personality_call(call_cap, operation, scalar, timeout_ticks)`; M6A scalar route |
| 15 | `personality_reply(reply_cap, request, status, scalar)`; M6A daemon completion |
| 16 | `personality_supervise(supervise_cap, action, generation, subject)`; M6A policy action |
| 17 | `personality_bounded_call(call_cap, operation, ptr, len, direction, timeout_ticks)`; mode-24 request-scoped bounded-copy route |
| 18 | `personality_view_lookup(reply_cap, request)`; mode-24 daemon view discovery |
| 19 | `personality_view_read(view_cap, offset)`; mode-24 byte read |
| 20 | `personality_view_write(view_cap, offset, byte)`; mode-24 byte write |
| 21 | `personality_bounded_reply(reply_cap, request, view_cap, committed_len, result)`; mode-24 completion |

`page_alloc` accepts anonymous or shared memory from a typed page-pool
capability. It enforces the current CSpace's hard frame quota and distinguishes
quota exhaustion, physical-frame exhaustion, resource-table exhaustion, and an
invalid memory kind. Executable memory remains kernel/loader-only; device memory
is never allocated from the RAM pool. The returned value is a CSpace capability,
not an internal object handle, frame index, or physical address.

`yield` records a request in every mode. It requests an actual scheduler
transition when the Milestone 2 scheduler is active and returns directly in the
bootstrap gate. `exit` abandons a user frame only after the kernel has installed
a trusted lifecycle continuation. `sleep` rejects zero or out-of-range delays
and returns `ERR_NOT_IMPLEMENTED` when the scheduler is inactive. In the M3
gate, `cap_copy` validates an endpoint to derive its receiver CSpace, then
creates an attenuation ticket bound to the exact creating process generation
and that destination CSpace. It does not bind the endpoint object, and the
receiver's CSpace slot remains kernel-selected. The public gate exhausts all 16
ticket records, denies abort by a non-owner process, lets the owner abort each
once, rejects a stale repeat, and proves a fresh prepare succeeds afterward.
Endpoint send/receive/cancel are public CPL3 operations with bounded copy and
real scheduler block/wake behavior. The M5 serial operations require the exact
typed control object installed only in the loaded REPL CSpace.

Mode 18 adds three M6A-only calls: scalar personality call, personality reply,
and supervision. A generation-bound call capability routes the test
personality's scalar operation and input through a kernel request record to an
endpoint owned by the current unprivileged daemon. A typed reply capability is
installed only in that daemon; a rotating typed supervision capability is
installed only in the unprivileged supervisor. The request record arbitrates
reply, supervisor cancellation, deadline expiry, and service death into one
terminal state and one dependent wake. The test personality admits only its
small scalar syscall whitelist; pointer-bearing endpoint operations return
`ERR_NOT_IMPLEMENTED` rather than bypassing a future memory-view protocol.

The hosted `OCapability` wire value may refer to a live kernel capability only
through an authenticated transport endpoint. Its string `identity` is never
accepted directly as a kernel handle.

The hosted `CapabilityBroker` implements this boundary. It generates 256-bit
bearer identities from operating-system entropy and keeps a private per-session
token-to-handle table. Callers use operation-specific `debug_write` and
`cap_close` methods; they cannot select a syscall number, expected kind, or
required-rights mask. A successful kernel close removes the bearer, while a
transport failure or kernel rejection preserves it. Deserialized identities
not already bound in that live broker session are rejected as forged or stale.
Metadata cannot select a slot or add rights.

This prevents guessing, serialized forgery, metadata-based escalation, stale
or revoked token use, and cross-session replay. It does not prevent theft of a
still-live bearer inside the same broker session, broker-process compromise,
or authenticated-transport compromise. Possession of a live bearer is an
explicit delegation of its bounded authority.

## 10. Hosted foreign-language boundary

Foreign blocks remain part of `.O` orchestration. They may construct O-core
source, invoke `ocorec`, link images, launch QEMU, and inspect results. They are
not legal inside `.oc` source and are not linked into freestanding artifacts.
This preserves O-lang's polyglot model without making Python, Rust, Nix, JSON,
or subprocess execution part of the kernel trusted computing base.

### 10.1 Operator CLI and boot boundary

The repository's ordinary system entry is `./boot/boot.sh`, also reached through
`./boot-and-test.sh kernel` and the multikernel driver's `kernel` phase. It
selects the prepared persistent AArch64 monitor with Linux/Alpine userspace,
mediated networking, the shared native namespace, and the original u9fs/musl
codec component compiled through O-core. Preparation is explicit; normal startup
checks the captured component closure, monitor/payload identities and saved
state before opening the interactive terminal. It never implicitly builds or
falls back to another kernel. See the [boot guide](../boot/README.md) for state,
QEMU, source-preparation and saved-state-fork commands.

`./boot/boot.sh native` and `./boot-and-test.sh console` retain mode 16;
`baseline` retains mode 0. An explicit `OCORE_PROBE_MODE=0` or `16` preserves
native-runner selection for the ordinary boot entry. Existing native smoke
gates remain separate. Linux in the ordinary system profile is still original
guest code; the codec is the lowered original-source component. This profile
does not establish complete Linux/Plan 9 source lowering or supersede the
separate original-9front dual-kernel experiment.

The repository-owned lowercase CLI exposes the authoritative build and QEMU
paths without reimplementing them:

```text
o kernel doctor
o kernel build
o kernel image
o kernel smoke
o kernel boot
o kernel console
o kernel smoke-live
o kernel gates
o kernel doctor-media
o kernel media
o kernel inspect-media
o kernel boot-media
o kernel smoke-media
o kernel iso
o kernel inspect-iso
o kernel boot-iso
o kernel smoke-iso
```

`boot` selects the baseline probe mode. `console` selects mode 16, builds the
content-addressed M5 service image, prints its exact SHA-256, and boots the real
capability-gated CPL3 `o> ` control process. Its implemented interactive
surface is `status`, exact-digest `install`, and exact-digest `activate`.
The launcher does not promote the parser's reserved or incomplete command
spellings into supported behavior.

Interactive images are loaded by QEMU and use a multiplexed serial terminal;
`Ctrl-A X` exits. `smoke` and `smoke-live` are finite asserted alternatives.
`gates` executes the manifest-defined portable evidence set. These commands
prove only their documented QEMU/TCG boundaries, not a physical-machine boot,
general or physical SMP (Mode 34 is one bounded four-vCPU bring-up under
QEMU/TCG), Linux or Plan 9 boot, or hardware-device isolation.

The deterministic x86_64 GPT/UEFI disk path, separate ISO9660/El Torito UEFI
path, and guarded external-media workflow are documented in
[OSTADIX_BOOT.md](OSTADIX_BOOT.md). The disk and ISO smoke gates rebuild their
respective containers twice and boot the exact admitted read-only artifact
through OVMF/QEMU TCG. They are not physical-machine, KVM, SMP, Secure Boot,
measured-boot, hardware-driver, or hardware-isolation evidence. Only the raw
GPT/ESP disk image is accepted by the external-media writer; the ISO is not.

## 11. Implemented bounded O-core milestone boundary

The compiler supports x86_64, AArch64, and RV64GC native assembly/object
generation, and `--emit exe` writes standalone Linux executables for the same
three ISAs. All three use stack-spill storage with local constant-index and
captured-address reductions. They have no general optimizer or register
allocator. They implement scalar locals and pointers,
integer operations and casts, direct and unsafe indirect calls with stack
arguments, branches and parallel phi moves, volatile memory, all supported
atomic integer widths, aligned local frames, and overlap-safe aggregate
copies. Aggregates support layout, construction, fields, indexing, locals,
and statics; ordinary aggregates cross call boundaries through pointers.
Transparent integer structures retain nominal identity while crossing internal
O-core calls with their integer representation. Enum
construction is supported; pattern matching is not. MIR structure and codegen
type contracts are checked before unsupported shapes can select machine
instructions. Floating-point computation and full C ABI classification remain
unsupported.

Privileged operations remain architecture-specific. AArch64 implements DAIF
masks, `wfi`, page invalidation, inline assembly, operand-free naked functions,
and `syscall0` through `syscall6` using x8 and x0--x5. RISC-V implements
supervisor interrupt masks, `wfi`, `sfence.vma`, inline assembly, operand-free
naked functions, and `ecall` using a7 and a0--a5. Both reject AMD64 `sysv64`,
x86 port I/O, and the x86 interrupt-entry ABI. The RISC-V compiler backend does
not establish a RISC-V port of the x86_64 milestone kernel described here. A
separate RV64 supervisor bootstrap compiled by this backend boots under OpenSBI
on QEMU `virt` (see [`ocore/boot/riscv64/ABI.md`](../ocore/boot/riscv64/ABI.md));
it is one emulated hart with `satp=Bare`, not a physical RV64 boot.

The same-source execution gate builds `.oc` with the real `ocorec` CLI for all
three targets, links an independent freestanding C reference harness, and
executes the host's ISA natively plus the other two under QEMU user emulation:

```bash
cargo build --locked --bin ocorec
python3 scripts/check_ocore_native_equivalence.py \
  --ocorec target/debug/ocorec --output-dir target/ocore-native-equivalence
```

Run it on a Linux host of one of the three ISAs with `clang`, `ld.lld`, and the
`qemu-user` emulators for the other two (`qemu-x86_64`, `qemu-aarch64`,
`qemu-riscv64`); missing tools fail the gate. The corpus checks
4096 vectors across three
arithmetic functions (12,288 reference comparisons per ISA), C crossings in
both directions, twelve-argument direct/indirect calls, packed and aligned
memory, an 8193-byte local array, overlap-safe copies, volatile memory, and
8/16/32/64-bit atomics. A second source module exercises imported opaque
constants before their owner's input, local/static/array copies, all ten
transparent integer representations, narrow signed normalization, and direct
and indirect internal calls beyond the argument registers. The primitive C
carrier makes 93 additional independent wrapper checks per ISA. Successful
output bytes must agree across targets.
Six separate fault programs per ISA must trap: four division/remainder cases
and two misaligned volatile/atomic accesses. Object bytes must reproduce across
output directories. Two additional executions verify that a `never` call
inside an array repeat or an outer call argument exits immediately with the
expected status. Retained artifacts include
assembly, ELF objects/executables, and `equivalence.json`. This is compiler
conformance evidence for the checked corpus, separate from kernel boot and
subsystem proof.

Ordinary array indexing has a separate execution gate:

```bash
python3 scripts/check_ocore_array_bounds.py \
  --ocorec target/debug/ocorec --output-dir target/ocore-array-bounds
```

The output directory must be new. The runner requires every implemented
canonical target and fails when a compiler, assembler/linker, or Linux runner
is missing. Each case runs in a separate process. Deliberate traps must use
the target's trap convention; an unrelated memory fault does not pass. The C
carrier records base, index, and RHS events so a trap after an RHS effect, a
repeated operand, or a wrong order fails. The corpus also covers signed and
unsigned widths, empty and zero-size arrays, nested arrays and array fields,
aggregate assignments, address overflow, divergence, and the unchanged raw
pointer path. Compiler rejection cases cover overflowing layouts and pointer
indexing outside `unsafe`. Retained assembly, objects, executables, commands,
observations, and source/tool identities are bound in `bounds.json`.

The corpus includes explicitly placed functions whose shared helper is mapped
read-only without execute permission. Valid indexing must return, and invalid
indexing must take the target's local bounds trap. A helper-fetch memory fault
fails the case. The runner checks the actual ELF section and every load segment
sharing its 4 KiB pages before execution, including mappings whose byte ranges
do not overlap. The complete corpus has 72 execution cases and seven source
rejections on each implemented target.

`ocore/kernel/smoke-aarch64-g2-qemu.sh` builds one deterministic `EM_AARCH64`
image twice, proves semantic markers originate in compiled `.oc`, and boots it
with one vCPU on QEMU/TCG `virt,virtualization=on,gic-version=3`. The image
installs a resident EL2 vector and stack, enters O-core at host EL1, and proves
one domain-separated HVC/ERET round trip with sentinel-register and stack
integrity. That HVC is a host-EL1 bring-up probe, not a guest hypercall or
paravirtual authority interface. It then executes two EL0 principals through real SVC/ERET, endpoint
request/reply, attenuated capability use, contained fault and exit, generation
reuse/stale denial, reclamation, and bounded post-lifecycle architectural
counter progress. It has no stage-2 mappings and remains MMU-off virtual
evidence, not physical AArch64, SMP/G3, KVM/SVM, Linux or Plan 9 boot, a general
foreign ABI, or PCI/DMA/IOMMU/device-assignment evidence.

The future host-EL1-to-EL2 resource boundary, including per-resource
asynchronous completion, memory teardown ordering, G7's no-guest-HVC decision,
and the deferred G8 handle-authentication decision, is specified in
[`O_MACHINE_CONTRACT.md`](O_MACHINE_CONTRACT.md). It is a design contract, not
an implemented G2 claim.

Milestones 0.1 through 0.3 are complete for the bounded single-CPU bootstrap
gate. The kernel enters a linked `native[0]` payload at CPL3, crosses an
architectural `SYSCALL` boundary through CPU-local entry state, validates the
IRET target and RFLAGS, and survives IRQ0 return. Page-granular supervisor
mappings enforce RX, R/NX, and RW/NX roles; guarded user and kernel stacks, a
double-fault IST, normalized exception frames, and exact user-copy fixups bound
the fault surface. The fixed 4..16 MiB QEMU window contains 3,072 reclaiming,
typed, reference-counted frames with generation-safe reuse and zeroing.
Transactional memory objects and per-CSpace quotas back anonymous/shared
`page_alloc` capabilities without exposing object handles or physical
addresses.

`smoke-qemu.sh` is the positive bootstrap and memory-lifecycle gate.
`smoke-faults-qemu.sh` separately boots each fatal Milestone 0.2 probe, requires
the expected trap and later timer, and checks a recoverable missing-PTE user
copy. Its one-process disposition wording applies to that historical bootstrap
scenario only.

Milestone 1 is complete for two bounded native processes on one CPU. Dynamic
processes have generation-tagged domain, process, address-space, mapping, and
CSpace owner identities. Their roots share RX user text and supervisor-only
kernel mappings while using private RW/NX data and guarded stacks. Context
installation changes CR3, TSS.RSP0, GS entry state, PCB, domain, address space,
and CSpace as one transaction. Reap is split across ownership release,
address-space destruction, type-aware CSpace drain, and final generation
advance. `smoke-processes-qemu.sh` boots independent normal-exit and
contained-fault scenarios and requires same-VA physical isolation, stale identity denial,
sibling survival, complete dynamic-frame reclamation, and a post-lifecycle
timer.

Milestone 2 is complete for four TCBs across two processes and one CPU. The
scheduler uses canonical 22-word saved frames, FIFO runnable and blocked queues,
timer preemption, cooperative yield, sleep deadlines, wake reasons, bounded
priority quanta, accounting, and a ring-0 idle path. Its prepare/install/commit
switch transaction keeps registers and guarded stacks aligned with CR3,
TSS.RSP0, GS state, PCB, domain, address space, and CSpace.
`smoke-scheduler-qemu.sh` requires one million forced identity transactions,
progress from two CPU-bound and two sleeping CPL3 threads, wake-once behavior,
cross-thread hostile-RFLAGS sanitization on a syscall-selected TCB, exit during
preemption, hostile saved-RSP TCB containment, sibling progress, stale TCB
denial, frame reclamation, and a post-lifecycle timer. The million-iteration
stress verifies identity installation and a saved-frame canary without entering
CPL3; real frame save/restore and IRETQ switching run in the bounded IRQ/SYSCALL
phase. Failed context installation rolls architectural and PCB identity back to
the verified management state before the prepared TCB is returned to the
runnable queue.

Milestone 3 has a bounded public IPC gate. The original kernel-mechanism
regression remains in `smoke-ipc-foundation-qemu.sh`; `smoke-ipc-qemu.sh` adds
CPL3 endpoint create/send/receive/cancel, real full-queue TCB blocking and
wake-once retry, preemptive cross-domain request/reply, exact attenuated
capability transfer, automatic dead-sender cleanup, and containment of a
deliberately crashing personality while unrelated worlds progress. The gate
then tears down every process and capability generation, reclaims all frames,
and reaches a later timer. It is fixed-capacity and single-CPU and does not
claim every death/cancellation interleaving or the request-scoped foreign-memory
protocol.

Milestone 4 adds a deterministic read-only OVFS importer, freestanding SHA-256
verification, strict static x86_64 ELF validation, BSS and minimal SysV stack
materialization, loaded W^X address spaces, and capability-returning service
lookup. `smoke-loader-qemu.sh` executes two independently linked personalities
at the same virtual addresses in different CR3 roots, rejects malformed,
overlapping, and W+X images, then proves transactional namespace teardown and
reclamation.

Milestone 5 is a bounded native live-system slice. Four separately linked
`init`, supervisor, package-daemon, and REPL ELFs load from one immutable OVFS
image into distinct CSpaces. The REPL owns the sole typed serial/control
capability and performs real line collection; privileged fixed-capacity package
and supervisor state machines enforce exact manifests, grants, health-gated
publication, stale generations, rollback semantics, and targeted restart. In
mode 16, `smoke-live-qemu.sh` drives the real serial install/activate lifecycle,
contains one package-daemon CPL3 fault, withdraws the old service in
`CONTROL_RECOVERING`, health-gates a fresh loaded generation before republication,
and proves final deactivation. Mode 17's `smoke-live-semantics-qemu.sh`
independently executes the broader finite state corpus. These gates do not claim
general retry/backoff, recovery from a replacement fault, unprivileged
endpoint-backed service policy, durable reboot reconstruction, a native
compiler, a dynamic linker, a foreign ABI personality, or a foreign root
filesystem.

M6A is a separate bounded personality-supervision slice in mode 18.
`build-m6-artifacts.sh` deterministically packages a test client, native
personality daemon, native supervisor daemon, and unrelated observer at exact
`/sbin/m6-*.elf` paths in a 58,320-byte immutable OVFS image. Its SHA-256 is
`bad3c78964ac66084b578510f0dc1fec59e53ca3cdf9199320b32612a4947f5d`.
`smoke-personality-qemu.sh` checks the artifact identity and absence of the four
user modules from kernel symbols before boot. In QEMU, the CPL3 supervisor
performs health-before-publication, cancels one held request, observes the
daemon-owned endpoint close after a deliberate daemon fault, requests one
fresh generation, health-gates republication, and requests cooperative stop.
The client proves the pinned ping/add-one/unsupported scalar corpus, timeout and
crash results, a rotated call capability, denial of the stale generation-1
capability, and the generation-2 corpus. Late cancelled, late timed-out,
prior-generation, and duplicate replies are rejected. The router retains a
16-record bounded terminal history and the gate requires history count 9 with
zero eviction; an ancient record outside that horizon would still be denied but
classified conservatively as stale. The supervisor queues the fault watch before
cancellation wakes the client, so endpoint FIFO orders the watch ahead of the
timeout/crash sequence. An unrelated observer continues; all resources are
reclaimed; and a later timer remains live.

This evidence is deliberately named M6A, not full Milestone 6. It has no shared
or request-scoped foreign-process memory view, no pointer-bearing personality
call, no general package dependency resolver or durable reconstruction, no
unbounded retry policy, and no Linux or other foreign operating-system ABI.

M6B's first native mechanism slice is separate mode 19.
`personality_memory_view.oc` uses four fixed-capacity generation-tagged request
views, kernel-owned bounded-copy staging, direction-attenuated nontransferable
capabilities, snapshot input, and written-prefix-only output commit after exact
process/address-space revalidation. View size is capped at 128 bytes and total
charged staging at 256 bytes. Reply, cancellation, timeout, service-death,
process-exit, unmap, and delegated-resource hooks close the service capability
before recording one terminal result and publishing one wake. Process-exit and
unmap hooks also release an undeliverable replied view without publishing a
second result or wake. `delegated_resource.oc` supplies independently revocable
typed leases for memory, filesystem, timer, network, and device classes.
Lease/view binding is exact-request-only, and request-wide revocation leaves
unrelated requests live without ambient fallback. Create-plus-bind is an
authority-publication transaction: an injected bind failure must revoke the
new capability and destroy the exact unbound lease generation.

`smoke-m6b-qemu.sh` exercises that mechanism against a real kernel process and
address space, including bounds/generation/mapping-rights/quota denial, staged
commit, stale/duplicate authority, every implemented terminal hook,
same-request bulk revocation, unrelated-request survival, post-reply cleanup,
CSpace-drain close, and a later timer. Lifecycle and wake hooks are invoked
directly; this is not real process/unmap/scheduler integration. It is not routed
through the M6A CPL3 daemon and does not add a public pointer-bearing
personality call.
Pinned windows, streaming output, actual signal and concurrent mapping-change
integration, Linux-oracle behavior, fuzzing, allocation-failure injection, and
concrete filesystem/network/timer/device services remain future M6B work.

Mode 24 is a bounded M6B vertical slice. It composes the mode-19 view
mechanism with the existing M6A request router and four independently packaged
CPL3 principals. `build-m6b-live-artifacts.sh` deterministically rebuilds a
client, personality daemon, supervisor, and unrelated observer into a
61,576-byte OVFS image whose SHA-256 is
`9f8325ed73a13c67c301f5187c3ff3f6a4e70fb069fcf5d85fce84c9ea4187b0`.
The client issues each call once through syscall 17; the live corpus uses one
exact four-byte `INOUT` view. The daemon discovers only the view correlated to
the received request, accesses it through syscalls 18-20, and completes it
through syscall 21. A generation-1 cancellation and deliberate daemon fault
are followed by a health-gated generation-2 rebind. Generation 2 then covers
supervisor-triggered pre-terminal unmap, request-revoke, delegated-device-
resource-revoke, and caller-exit dispositions while each request is still
waiting. The caller-exit case also leaves the test client's process reapable
and its thread exited; the unrelated observer and a later timer survive.

Those lifecycle operations are bounded dispositions, not a claim that the
gate mutates a mapping or observes an external resource event. The delegated
device resource is one internal typed lease, not a physical device. Mode 24
does not cover a post-reply/pre-consume process-exit or unmap race, pinned
windows, streaming, signals, a general foreign ABI, Linux or Plan 9 boot, a
general guest agent, KVM, PCI, DMA, IOMMU, or physical-device isolation.

Run the live bounded personality evidence gate with:

```bash
./ocore/kernel/smoke-live-bounded-personality-qemu.sh
```

Mode 25 is a bounded execution-and-personality vertical slice. It reuses the
Mode 24 bounded request/view terminal path but admits one exact Linux x86-64
personality instead of broadening the native test ABI. A deterministic builder
packages exactly `/bin/linux-minimal.elf`, `/sbin/linux-personalityd.elf`,
`/sbin/linux-supervisord.elf`, and `/sbin/linux-observer.elf` into one immutable
OVFS image. The foreign payload is independently pinned at 8,520 bytes with
SHA-256
`06240b6a840ed4262835aceff64a94f6ebd77838666f05eb7415d9a0d1b5868d`;
the complete image is 60,648 bytes with SHA-256
`71cf5cd3f68d8d424c4965f7efa25aaf0f3d1c77f8ab6dbec8827862c0946626`.
The live gate pins both identities and rejects any of those packaged principals
linked into the kernel as source modules.

The loaded foreign ELF executes at CPL3. Its required path invokes two bounded
`write` calls, one deliberately unknown syscall, and `exit_group(42)`; a fifth
static syscall site is only the failure path's `exit_group(111)`. The write
bridge snapshots at most 128 bytes through one request-scoped `IN` view,
authorizes fd 1 or fd 2 against the exact caller and personality-service
generation, and installs the terminal result directly into saved `RAX` without
reissuing the syscall. The QEMU transcript must contain each exact stdout and
stderr line once, observe `-ENOSYS`, and preserve exit status 42. Generation 1
completes stdout and then faults deliberately. Its view capability is already
closed by the successful reply; crash handling withdraws generation-1 service
and fd authority while preserving the committed terminal record and its charge
until the client can consume it after generation-2 publication. Generation 2
first rejects generation-1 lookup authority as stale during private startup,
then answers health and is published. The client subsequently consumes the
preserved stdout terminal and completes stderr. The gate also keeps the
unrelated observer schedulable, reclaims every request, view, fd object,
capability, process, address space, and frame, and reaches a later timer while
QEMU remains alive.

Run the live Linux-personality evidence gate with:

```bash
./ocore/kernel/smoke-live-linux-personality-qemu.sh
```

Mode 25 executes a Linux-ABI ELF; it does not boot Linux, Plan 9, firmware, or
a distribution and does not provide a dynamic loader, root filesystem, general
Linux ABI, guest agent, KVM or physical-hardware evidence, PCI/device
assignment, DMA isolation, IOMMU isolation, interrupt remapping, or hardware
reset. The exact ELF still awaits an authoritative replay on native x86-64
Linux. This bounded-copy gate also does not close the broader pinned-window,
streaming, signal, SMP, or general concurrent mapping-race M7 acceptance
matrix.

Mode 26 is a bounded execution-and-service vertical slice. It retains Mode 25's
exact 8,520-byte Linux x86-64 ELF and adds an unprivileged native 9P2000 server,
native supervisor, and independently linked native Plan-9-style client. The
deterministic builder packages exactly `/bin/linux-minimal.elf`,
`/sbin/linux-9pd.elf`, `/sbin/linux-supervisord.elf`, and
`/bin/plan9-namespace-client.elf` into a 97,512-byte OVFS image with SHA-256
`c1501f633640d92a8b7d84baaa8afbeeca9a40d4f79138cc08f73c0e678f0ac3`.
The builder double-compiles each native principal, rejects dynamic or W+X ELF
profiles, double-packs the image, and runs an independent exact-wire oracle
before the image is admitted.

The Linux ELF again completes the exact stdout and stderr writes through
generation-scoped bounded views. The 9P server snapshots only the corresponding
20-byte result and exposes it at `/srv/linux/status`; the Plan-9-style client
receives only a generation-bound bounded-call capability. With `msize = 128`,
it executes exact 9P2000 version, attach, walk, open, read, and clunk messages.
Generation 1 also proves sequence, unsupported-version, missing-path,
write-open, and excessive-count errors. After the first read and clunk, the
server faults deliberately. O-core withdraws the generation-1 namespace and
call authority, preserves both clients, installs and health-publishes a fresh
server, and denies the stale generation-1 client capability. Generation 2 then
serves the exact stderr snapshot before the Linux `-ENOSYS`, `exit_group(42)`,
supervisor stop, complete reclamation, and later-timer checks finish.

Run the live Linux-to-9P evidence gate with:

```bash
./ocore/kernel/smoke-live-linux-plan9-qemu.sh
```

This is real 9P2000 wire behavior between bounded native CPL3 service
principals; it is not a Plan 9 kernel or binary. Mode 26 does not boot Linux or
Plan 9, provide a distribution, root filesystem, dynamic linker, general Linux
ABI, general 9P server, Plan 9 namespace or mount environment, network
transport, persistent filesystem, or guest-agent framework. QEMU TCG is not
KVM/SVM or physical-hardware evidence. PCI or physical-device assignment, DMA,
IOMMU, interrupt remapping, and hardware reset remain outside this gate.

Mode 26 is not two-provider routing evidence. Generation 2 is a replacement
instance of the same server implementation and serves a later, different
20-byte snapshot after generation 1's read and clunk have completed. There is
no route set for one immutable object, requester-local provider choice, recovery
of one logical read on a second provider, fresh provider-B session/fid
reconstruction, causal multi-attempt trace, or live `OWRECEIPT` emission.

Mode 31 is the bounded M7B-1 mechanism gate. Run it with:

```bash
./ocore/kernel/smoke-m7b-logical-read-qemu.sh
```

The deterministic 82,400-byte OVFS contains one requester-local client/router
ELF, one provider ELF instantiated as two distinct generation-bound CPL3
provider principals, and one exact 20-byte immutable object. Before the request,
O-core admits distinct A/B provider identities, service bindings, endpoints,
and client call capabilities. Provider B's service loop remains staged while A
receives fresh `version`, `attach`, `walk`, `open`, and `read` exchanges. A
returns a valid 9P `Rerror`, faults deliberately, and has its local route and
call authority withdrawn; the client then proves its old A capability stale.
Only afterward does B run a fresh provider-local `version`, `attach`, `walk`,
`open`, `read`, and `clunk` sequence with different fids. The client verifies
the exact bytes and SHA-256, and the kernel checks a volatile causal state before
separately proving A physical/process cleanup, B session/queue cleanup, complete
bounded resource reclamation, unrelated-witness survival, and a later timer.

This passes M7B-1, not the complete M7B milestone described in
[`ODOMAIN_PLAN.md`](ODOMAIN_PLAN.md#m7b-two-provider-immutable-9p-read-fallback).
The requester and route coordinator are one principal, both providers use the
same deterministic implementation artifact, and the route set is fixed local
configuration. The causal state is non-persisted, unsigned diagnostic evidence,
not a live `OWRECEIPT`. Mode 31 does not establish implementation-diverse
providers, general 9P or WorldFS, writes, fid migration, exactly-once effects,
network transport, Governor consensus, G7/G8, a foreign kernel, Linux or Plan 9
boot, hardware virtualization, physical-device assignment, DMA/IOMMU isolation,
or physical-hardware evidence.

Mode 27 is the bounded shared-World-identity PR2 slice. The 20 constitutional
identity atoms--`WorldId`, `WorldEpoch`, `GovernorTerm`, `GovernorLogIndex`,
`NodeId`, `NodeGeneration`, `DomainId`, `DomainGeneration`, `ProcessId`,
`ProcessGeneration`, `ResourceId`, `ResourceGeneration`, `ObjectId`,
`ObjectVersion`, `CapabilityId`, `LeaseId`, `TaskId`, `AttemptGeneration`,
`CheckpointId`, and `ReceiptId`--have matching typed Rust and `.oc`
definitions. The gate admits only strict `OWIDENT` v1 identity records and
requires byte-exact Rust/native O-core convergence under QEMU TCG. Strict
decoding rejects malformed records and zero generation/version/term/index
fields; separate hierarchical current/reference checks reject stale
generations and same-generation logical mismatches.
Current `.oc` aggregate fields are constructible, so native validity is
enforced by the nominal initializers and strict record boundaries rather than
claimed as an unrepresentable raw bit pattern. A raw zero or mistagged
aggregate is not an accepted identity record.

Run the native World-identity evidence gate with:

```bash
./ocore/kernel/smoke-world-identity-qemu.sh
```

Serialized capability IDs remain descriptive non-authority: they are not
bearers, CSpace handles, or delegation. `OWIDENT` v1 remains the identity-only
nested format rather than a transport, OValue envelope, or receipt codec. The
gate supplies no Governor, consensus, native membership, or OSTADIX Alpha
qualification; it passes no G0--G13 gate, and QEMU TCG is not physical or
hardware-isolation evidence.

Mode 28 is the bounded canonical World wire-codec PR3 slice. `OWPROTO` v1 uses
a fixed 16-byte big-endian header, four record kinds, a 16 KiB hard maximum,
and caller/negotiated record limits. Strict decoding requires exact total and
payload lengths, known kinds and schemas, zero reserved fields, valid bounded
schema ranges, and canonical nested `OWIDENT` records. The fixed corpus is
exactly 20 records and 1254 bytes: two offers, one canonical v1 selection, one
disjoint rejection, and all 16 identity-v1 conformance records. Rust and native
`.oc` must produce those bytes exactly under QEMU TCG.

Run the native World-protocol evidence gate with:

```bash
./ocore/kernel/smoke-world-protocol-qemu.sh
```

Schema negotiation is an offline deterministic function over two bounded
offers. It chooses the highest common version and smaller maximum-record limit,
or one exact contextual no-overlap rejection; validation rejects downgrades,
inflated limits, and false rejection. It does not open a stream or network
transport, perform a live handshake, authenticate a peer, establish a session,
provide encryption or replay protection, or carry membership. Decoded identity
and capability descriptions remain non-authority and cannot create bearers,
CSpace handles, or delegation. Mode 28 implements neither PR4 OValues nor PR5
receipts, and supplies no Governor, consensus, WorldFS, Workstream A acceptance,
or G0--G13 qualification. QEMU TCG is not physical or hardware-isolation
evidence.

Mode 29 is the bounded canonical World-value PR4 slice. Its separate
self-framed `OWVALUE` v1 format is not a new `OWPROTO` v1 kind. It admits only
the frozen portable core, uses a 4096-byte record maximum with depth limited to
16 and total nodes limited to 128, orders record fields and scalar-key maps
canonically, and permits a root-only inert versioned extension whose payload
must itself be a portable value. SHA-256 covers the complete canonical record.
The fixed corpus is exactly 19 records and 928 bytes (1856 lowercase hex
digits), with concatenated SHA-256
`264e00550bbbe7561412d9a43f89036667ffbcf27add522131f8e650abef19bc`. It must
encode identically and hash identically in Rust and native `.oc`; strict decoding and reencoding reject malformed, duplicate,
out-of-order, over-limit, or otherwise noncanonical records.

Run the native World-value evidence gate with:

```bash
./ocore/kernel/smoke-world-value-qemu.sh
```

Hosted conversion is an explicit allowlist. Capabilities, capsules, live
references, requests, and other authority-bearing or effectful hosted values
are rejected rather than serialized. Descriptive code and object references do
not become authority, and extensions never auto-dispatch or rehydrate a
capsule. Mode 29 remains an offline codec/hash oracle rather than transport, a
live M9 crossing, authenticated authority, PR5 receipts, execution/grounding
convergence, a Governor, consensus, WorldFS, Workstream A acceptance, or
G0--G13 qualification. It does not make the full hosted `OValue` enum portable
or replace the hosted canonical-CBOR shim format. QEMU TCG is not physical or
hardware-isolation evidence.

Mode 30 is the bounded canonical World-receipt PR5 slice. Its separate
self-framed `OWRECEIPT` v1 format binds bounded descriptive World identities
and generations, SHA-256 content references, capability-right descriptions,
terminal and commit fields, evidence-gate identity, and an algorithm-tagged
signature envelope. Rust and native `.oc` produce the same fixed two-record,
3,239-byte corpus (6,478 lowercase hex digits; SHA-256
`1edd90bf881cd42d08e2031482baae4e7c9a95bd78cfa65f0cbe14147c0a2604`) and
the same 1,575-byte current and 1,546-byte stale signing preimages. Both strictly
reject malformed or noncanonical record structure.

Run the native World-receipt evidence gate with:

```bash
./ocore/kernel/smoke-world-receipt-qemu.sh
```

Hosted Rust performs real Ed25519 sign/verify, tamper rejection, and wrong-key
rejection using a pinned, explicitly non-secret conformance key. Native Mode 30
validates the receipt and signature-envelope structure but is not a general
freestanding Ed25519 verifier. Capability identities and rights in a receipt
remain descriptive rather than bearer authority. The offline corpus is not a
live execution receipt emitted by HGraph, project, live-system, KernelWorld,
O-Git, or evidence components. It supplies no production key lifecycle,
trusted-signer policy, authoritative replay/commit fencing, transport,
Governor, consensus, WorldFS, typed OSTADIX Alpha attestation, Workstream A
acceptance, or G0--G13 qualification. QEMU TCG is not physical or
hardware-isolation evidence.

Mode 32 is the bounded native semantic-structure comparison for a live
hosted-reference project receipt. Its serial oracle accepts one lowercase-hex
OWRECEIPT of at most 4,096 bytes, performs the complete native canonical
decode, exact envelope reencode, and validated signing-preimage construction,
then requires the receipt's commit tag to be `Uncommitted`. Native and hosted
Rust compare
`SHA256("OSTADIX/PROJECT-RECEIPT-SEMANTICS/V1\0" || u32_be(body_length) || canonical_unsigned_body)`;
the signer key ID and signature remain outside that semantic fingerprint.
After the successful comparison, the probe reuses the same receipt-validation
scratch with a malformed envelope and requires
`validated_terminal_and_commit` to fail, proving that early rejection cleared
the prior success-only terminal and commit tags.

The required release gate is the no-argument wrapper. It runs the focused
hosted World-project test to generate a fresh receipt and semantic digest, then
invokes the direct two-argument vector interface shown below it:

```bash
./ocore/kernel/smoke-world-project-runtime-qemu.sh
./ocore/kernel/smoke-world-project-receipt-qemu.sh \
  RECEIPT_HEX_FILE EXPECTED_SEMANTIC_SHA256
```

Mode 32 proves native canonical receipt interpretation and unsigned-body
semantic equality for that bounded record plus fail-closed scratch-tag reset.
The hosted receipt's placement is a caller-supplied coordinator observer, not
the deployment's proposed provider; its attempt is a dedicated coordinator
attempt rather than a route attempt, and its subject leaves package absent
instead of storing the provider implementation. Mode 32 does not independently
validate those hosted architectural choices. It does not execute the project in
O-core, verify Ed25519 natively, establish signer trust, authorize residual
`HostWorld` effects, change the `Uncommitted` fence, or supply Governor
admission/commit, authenticated membership, provider ownership or placement,
capability/lease authority, reservation, remote dispatch, consensus, recovery,
exactly-once execution, OSTADIX Alpha acceptance, a G0--G13 gate,
physical-hardware evidence, or hardware-isolation evidence.

Mode 35 is a supplemental native execution/receipt prerequisite. Trusted boot
code provisions a fixed World, Governor, node, domain, receipt, and task-attempt
identity hierarchy using the shared native identity codec. These are test
fixtures; the named Governor is not running. The native session snapshots the
validated hierarchy and derives a domain-separated context digest. A 64-byte
`ONSCAL1` instruction contains that digest, opcode 1, and two big-endian u64
operands restricted to the u32 range. It cannot supply receipt terminal data,
placement, rights, effects, or a commit claim.

The O-core handler validates the context, opcode, operand bounds, and receipt
capacity before incrementing its execution counter and adding the operands.
The result is a u64 sum, including values larger than u32. Native identity and
OWVALUE codecs then produce a fresh canonical **unsigned OWRECEIPT body** with
the exact context and instruction digest. Its terminal value comes from the
native operation, its commit fence is `Uncommitted`, and its capability,
effect, checkpoint, and evidence observations are empty. The receipt names the
kernel fixture domain without inventing a CPL3 process. Serial transport is
qualification instrumentation outside the scalar operation's receipt scope.

```bash
./ocore/kernel/smoke-world-native-scalar-qemu.sh
```

The gate retains four native result bodies and ten QEMU transcripts beneath
`target/ocore-native-scalar/`. Rust independently constructs the expected
identity bindings and arithmetic results, then decodes every returned native
body through `inspect_unsigned_receipt_v1` and requires exact canonical bytes,
the current fixture hierarchy, and the unconditional uncommitted fence. Native
controls require zero executions for stale context, unknown opcode, and
insufficient receipt capacity, and exactly one after replay rejection. Six
external malformed/stale/range requests must produce no execution or receipt.
A post-test timer establishes kernel liveness after each accepted instruction.

This gate is additional to the 26 required portable release gates. It does not
promote G1 or relabel Mode 32's historical receipt-comparison evidence. The
session's one-attempt counter is an in-memory gate invariant, not persistent
global replay protection. Each QEMU case starts a new session with intentionally
fixed fixture identities; these are not globally unique production receipt IDs.
The unsafe provision API assumes a trusted caller
and does not turn an identity or snapshot into authority. No signature is
emitted or verified natively. G1 still requires native project-route lowering
and provider dispatch tied to the logical HGraph, a live native identity and
admission source, and explicit reconciliation of residual hosted effects with
native execution. Native signing/trust and governed commitment also remain
separate implementation work; the unsigned inspector grants neither.

Mode 20 is a separate bounded KernelWorld supervisor-admission and object-model
gate. A host-side `VerifiedKernelWorld` produces a deterministic `OKWORLD1` V2
normal form that keeps verified package and canonical manifest digests
distinct. The current fixture is exactly 459 bytes with SHA-256
`0ece5f7f37ebe203d03cc7e5213dc8f9257a9a225a73e52d37d1f718424b9232`
and exactly the canonical backend requirements `["npt", "svm"]`. The kernel
verifies that exact record hash before strict parsing. It requires unique
request kinds and binds every device export's explicit `authority_request` to
one exact existing `device.*` request; non-device exports omit the field.
Several exports may share a request, while `max_devices` charges distinct bound
device authorities. Reserved rights are typed: `vm.machine` admits only
`run|stop`, and `device.*` admits only `reset|dma`.

Mode 20 admits at most two worlds through independently registered default-deny
policy keyed by package digest and copied exact request-kind/purpose bytes;
hashes are only a fast reject and never authority. Its nonexecuting VM model
supports at most two VM identities, four vCPU identities, and eight aligned
guest-page attachments backed by anonymous 4 KiB memory objects. The gate proves
exact export-authority and typed-right denial, quota and overlap denial,
generation checks, exact-world revoke/reclaim, an unrelated surviving VM, and a
later timer. The local VM graph may be sealed, but package admission
deliberately remains `ADMITTED`; no provider configured or start lifecycle is
claimed.

These are configuration objects, not a hypervisor. Mode 20 does not start or
health-check a provider, publish exports, boot a guest, enter VMX/SVM, construct
EPT/NPT, execute firmware, inject interrupts, assign devices, map DMA, or
configure an IOMMU.

Mode 21 is the separate AMD hardware-execution gate. The host requires KVM plus
the exact `svm` and `npt` CPU features, and the kernel byte-compares the V2
record's complete requirement vector to exactly `["npt", "svm"]` before SVM
initialization. It enters only a two-page real-mode synthetic guest through a
private NPT, proving one bounded interrupt, a controlled `VMMCALL`, denial of
an unmapped GPA, exact NPT teardown, stop/restart, and unrelated-VM survival.

Mode 22 is a separate TCG-compatible native boot-service lifecycle mechanism
gate. `kernel_world_boot.oc` has fixed capacity for two administrative boot
instances and four published exports. It stages an admitted world with one
configured VM identity and one exact consumer CSpace. `start` requires the
independently materialized `vm.machine:run` grant, but is only an
administrative state transition: it does not enter the vCPU or start a process,
guest, or foreign-kernel provider.

Publication requires a trusted observation of the exact health protocol ID
retained from the admitted record. A published export installs a
nontransferable `OBJECT_KERNEL_WORLD_EXPORT` capability directly into that
consumer CSpace. Every export carries a status right. A device-plane export
also carries only a reset-*request* right, and only when its byte-exact sealed
authority request received the independently granted `device.*:reset` right.
Lookup returns that already-installed exact capability and grants no authority.
Name/protocol resolution compares retained IDs together with the exact consumer
CSpace and required-right set; the native record does not retain the original
name/protocol bytes for byte-exact lookup. Authority comes only from the
already-installed capability. Publication denies a second live binding with the
same consumer-CSpace/name/protocol ID tuple.
The status operation reports the native boot generation; reset success means
only that O-core accepted broker intent for the exact live binding. It does not
dispatch to a provider or reset hardware.

Generic `SYS_CAP_CLOSE` recognizes a KernelWorld export and routes it through
the same registry-aware close transition. The binding becomes unavailable,
the capability is closed, and its service generation advances together.
Closing the final export returns that boot from `ACTIVE` to `HEALTHY`, so it can
publish again or proceed through orderly teardown without orphaned live
metadata.

Failure makes the boot generation unavailable, closes and generation-retires
all issued client capabilities, and only then revokes the exact VM graph.
Admission is retained so the declared `on_failure` policy can authorize one
fresh VM/boot/service generation and rebind; stale capabilities remain denied,
and an unrelated live service survives. Explicit stop leaves a terminal
tombstone: only `always` policy can consume it as a restart; otherwise the
owning uninstall transition first revokes admission and then consumes the
tombstone, but only after proving that no active boot or exact local VM graph
remains. A configured, un-staged replacement makes uninstall fail without
changing its graph, ticket, or admission. There is no separate public
tombstone-abandon operation, so a failed admission revoke cannot reopen the old
generation through ordinary staging.
`smoke-kernel-world-live-qemu.sh` exercises these transitions directly under
QEMU TCG and observes a later timer.

Every externally callable lifecycle or broker transition is serialized by one
single-CPU operation owner and completes at a monotonically advancing
linearization epoch. This rejects re-entry in the current gate; it is not an
SMP lock. A future SMP port must replace the ownership byte with an atomic
kernel lock while preserving the same transition boundaries.

Mode 22 does not enforce the declared health timeout, and its failure hook is
called directly by the bounded semantics gate rather than by a process fault,
trap, scheduler, or vCPU-exit path.

Mode 23 is a separate bounded execution-and-device composition gate. It runs
the AMD SVM/NPT architectural path under QEMU TCG: the outer emulator, rather
than KVM or physical AMD hardware, executes the nested guest entry and VMEXIT
instructions. One generation-tagged execution session is bound to the exact
live boot, admitted-world generation, configured VM, current vCPU, code page,
mailbox page, device-plane export ordinal, and independently granted request.
A cross-world vCPU is rejected before either SVM state or a virtual endpoint is
made live. The VM carries one execution pin while SVM owns its page mappings,
so ordinary boot failure, stop, or graph revocation cannot race that ownership.

The fixed real-mode synthetic guest first exits through the exact `VMMCALL`
expected by the coordinator. The guest supplies no health protocol identifier:
the coordinator derives the retained protocol from the bound admitted world
and only then records health and permits publication. The next guest phase
executes a non-string, non-`REP`, 32-bit `OUT` to port `0xE0`. O-core validates
the complete IOIO exit and dispatches its scalar value only to the
generation-bound kernel-internal endpoint for that session. The sole operation
returns `input XOR 0xA5A55A5A`; the broker disposition is placed in guest RAX
before execution advances beyond the intercepted instruction.

Mode 23 also connects the published reset-request capability to the exact live
virtual endpoint. Reset clears only that endpoint's scalar transaction state
and leaves the assignment owned by its execution session; it is not physical
device reset. An exact nested-page fault is the bounded failure notification.
The coordinator records the NPF, disables SVM and clears NPT while releasing
the execution pin and retained mappings, revokes the virtual endpoint, and
then invokes the boot terminal transition. That transition withdraws the
client capability before revoking the exact VM graph. An unrelated published
service remains usable. The declared `on_failure` policy then creates fresh
generation-2 VM, boot, execution-session, endpoint, and client identities;
the generation-1 session and capability remain stale while the replacement
repeats health and device execution. Orderly stop and uninstall reclaim both
worlds and a later timer remains live.

Run the portable evidence gate with:

```bash
./ocore/kernel/smoke-kernel-world-execution-device-qemu.sh
```

Mode 23 does not boot Linux, Plan 9, firmware, or a supplied user image; its
guest program is the fixed synthetic two-page probe. It provides no general
guest agent, shared queue or ring, asynchronous request processing, or SMP
coordination. Its virtual PIO endpoint is not PCI or physical-device
assignment, DMA, an IOMMU boundary, interrupt remapping, or hardware reset.
The TCG gate is not KVM evidence and establishes no physical-hardware
isolation. Modes 21 and 23 enter the synthetic guest for their separately
scoped gates; Mode 22 deliberately does not enter any guest.
