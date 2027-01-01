# Original Lua implementation capture

`full.recipe.json` captures the unchanged original Lua implementation at Git
commit `0b29f408433e92953cc72b1d3e06c7ac8139e439`. The upstream Linux Make
defaults retain the interpreter, compiler, allocator, garbage collector,
coroutines, every configured standard library, floating point, varargs,
setjmp/longjmp and dynamic module loading. No original C body is filtered,
rewritten or replaced by a native executable supplied from another compiler.

The build runs the original `makefile` with GNU Make `VPATH` in a separate empty
directory. The compiler and archive tool paths select capture wrappers. Cross profiles
also specify the Clang target, SDK, GCC installation, ISA and ABI where
applicable. Only the final cross link requests LLD.
The helper records all 111 tracked original source/data files, expands
`CORE_O`, `AUX_O`, `LIB_O`, `LUA_O` and `ALL_O`, and captures every dry-run C
producer. This pinned source has 34 whole C translation units, 33 archive
members and the `lua` executable. `ltests.c` remains in the original configured
graph even when its default preprocessor context makes its object empty.
The final inventory verifies actual frontend arguments, source/object hashes,
every required source occurrence, and the archive's complete ordered members
against the original plan. A native build cache cannot replace this evidence.

Use the matching Clang/LLVM 22.1.6 frontend and symbol tools required by the
existing capture/import boundary. The source checkout must be clean at the
pinned revision; the capture tool does not fetch or alter it. The runtime,
build and capture directories must be separate, and this upstream VPATH route
requires their paths to contain no whitespace or Make metacharacters.

## Check the original source on three targets

From a trusted Linux x86-64 checkout, start with `o capabilities "lua runtime"`
or call `o_capabilities` with `{"query":"lua runtime"}`. Use
`o runtime-check --help` or the equivalent MCP call
`o_cli` with `{"command":"runtime-check","args":["--help"]}`.
The commands below also work directly with Python.

Prepare the [Linux SDK and tool variables](../c-compiler/README.md#compare-three-linux-compiler-builds).
Use the [Noble sysroot](../c-compiler/linux-cross-noble.json), adjacent
`olangc` and `ocorec` binaries built from this checkout, and LLVM 22.1.6
including both `bin/llvm-ar` and `bin/llvm-ranlib`. The two names can
resolve to the same executable. Their invocation names select different
operations. Add `--library-path DIR` to the tools command if required by the SDK.
Set `RUN` to a new absolute directory outside the Lua checkout.

```sh
D=tools/ocore-runtime
mkdir "$RUN"
git clone https://github.com/lua/lua.git "$RUN/lua"
git -C "$RUN/lua" checkout --detach 0b29f408433e92953cc72b1d3e06c7ac8139e439
python3 -B -I "$D/c-compiler/prepare_linux_tools.py" --archive-tools \
  --sysroot "$SYSROOT" --llvm-root "$LLVM_ROOT" --llvm-library "$LLVM_LIBRARY" \
  --bin-dir "$BIN" --qemu-bin "$QEMU_BIN" --output "$RUN/tools.json"
python3 -B -I "$D/acceptance/check_runtime.py" "$D/acceptance/lua.profile.json" \
  --source-checkout "$RUN/lua" --tools "$RUN/tools.json" --output "$RUN/acceptance"
```

The final command exits nonzero while required stages remain open. Read
`$RUN/acceptance/report.json` after it exits. `original_archive_membership`
checks all 33 original members including the empty configured `ltests.o`.
Its evidence covers construction and indexing. The separate
`observed_reference_link_inputs` stage checks extraction against the
original object symbols and linker evidence. In the
[three-target Linux run](../validation/lua-archive-selection-20261231.json),
the executable used `lua.o` and 32 archive members. The library also
retained `ltests.o`. Inspect the reported selection with
`o runtime-report "$RUN/acceptance" --details` or use `o_cli` with
`runtime-report`, the run directory, `--details` and `--json`. The JSON
field `targets[].reference_archives` lists counts and unselected names for
each reported selection. The viewer reads saved evidence only.

`independently_verified_original_bodies` checks all 34
translation units again from the original inputs. It retains late failures,
including the cross-module control effects and jump-provider obligations
of `ldo.c`. That unit remains RED even when object emission succeeds.

### Check every Lua unit before provider resolution

Use the trusted Lua report from `o runtime-check` with its original input
files, SDKs, tools and source checkout still in place. Build `olangc` and
`ocorec` together and keep them in the same directory. The check needs
Python 3, Cargo and rustc on PATH. Choose a new output directory outside
the upstream checkout.

```sh
o lua-provider-stage \
  --report "$RUN/lua/report.json" --olangc "$BIN/olangc" \
  --output "$RUN/lua-provider"
```

For a background MCP job, replace `o` with
`ostadix-mcp-client --background --cli`. Keep the job ID. Use
`o guide compiler` or `o_guide` with topic `compiler` for the paired calls.

Read `lua-provider/validation.json`. The expected result is
`RETURNS_TWICE_BLOCKED`. A successful check means the three fresh builds
each inventoried all 34 source units, kept `ldo.c` out of symbol resolution
and withheld the artifact. The three runs with missing source inventories
must stop before lowering.

In each component's `source_inventories`, use `id` to find the source unit
and `ordinal` to locate the corresponding `inventory-000000` directory.
This directory order has no link semantics. The independent reader can
inspect a verified module marked `pending_control` while the compiler
checks the remaining units. Read `source_inventory_failures` for individual
errors. Completing those inspections leaves the jump providers, saved
frame lifetime and runtime execution unqualified.

### Inspect the provider plan

Start with each target's `nonlocal_control_candidates` in `validation.json`.
The summary counts all call sites. The detailed list covers calls from
or into an affected unit. To see individual entries for one target, run

```sh
jq '.nonlocal_control_candidates | {
  module_count, call_site_count, failures,
  jumps: [.calls[]? | select(.symbol == "_setjmp" or .symbol == "_longjmp")]
}' "$RUN/lua-provider/riscv64-lp64d/product/provider-group.json"
```

A module ID pairs the component in the plan with the source unit in the
capture. The compiler reads the held modules in plan and capture order.
It keeps pending units out of artifact construction. The report shows
possible links, paths to calls with nonlocal effects, and callback
arguments. A candidate means an ordinary symbol and ABI match. The
order in this report does not establish linker order or membership.
Jump providers and saved frame lifetimes remain unverified.

A missing inventory can leave no candidate section. When any checked
component has pending control effects, a missing peer or changed input
leaves the retained module records and a failure reason. The compiler
withholds the call and callback lists. If the plan changes or disappears
during staging, the compiler removes any provisional group artifact.

In the [three-target check](../validation/lua-provider-candidates-20270101.json),
each target had 188 affected calls and 432 unbound sites across all 34
units. Both jump routines lacked a candidate. The independent check
reconstructed the call graph and callback arguments from the original
module files. The results cover staging only.

### Inspect calls that cross the affected module

`olangc` records a `nonlocal_control_inventory` in `lowered/coverage.json`
when a verified original module has nonlocal effects. The diagnostic reads
the saved MIR again, checks the module and verification digests, and uses
the ordinary symbol resolver on a separate collection of contracts. This
retains candidates from modules rejected later by the admission checks.
A function that calls a save routine need not itself return twice.

The symbol resolver compares control attributes separately from the ABI.
Declarations and displaced weak or COMDAT bodies must agree with the
selected definition on `returns_twice`. If they promise `noreturn`, the
provider must preserve that promise. A plain declaration can bind a
`noreturn` definition. Aliases inherit their own target's attributes.
A call site's attributes describe that call only.

The diagnostic keeps the ABI candidates visible even on a control
conflict. Inspect `nonlocal_control_inventory.exposure.control_bindings`
for comparisons involving any nonempty control attributes. Each row
identifies the requiring unit, the candidate unit and both sets of
attributes. Its `compatible` field concerns those attributes alone.
The diagnostic does not admit a provider or a continuation.

When reading a v1 module set without these rows, the compiler computes
them from the verified original modules after rechecking the current
closure. A changed or truncated list fails verification.

### Distinguish a saved continuation from a call that cannot return normally

The [original-source comparisons](../validation/noreturn-effects-20261231.json)
track two independent LLVM attributes. In the pinned Lua build,
`_setjmp` carries `returns_twice`. Both `_longjmp` and `abort` carry
`noreturn`. The latter promises that control cannot return normally.
It says nothing about which stack frame is live or which handler will
receive control. An `invoke` can still unwind.

The native import keeps the source flags on functions, ordinary calls and
invokes. Read `raw_declaration_effects` for the function and
`raw_site_effects` for an individual call. For a direct call the
inventory also records `raw_direct_declaration_effects`. A site can
have a different set of flags from its callee. A missing flag in a
historical report does not establish its absence in the original source.
Intrinsics converted into specialized operations fall outside the ordinary
call inventory.

To see where the compiler recorded this promise for `_longjmp`, open a
finished Lua report from the same checkout as its saved products.

```sh
REPORT="$RUN/acceptance/report.json"
o runtime-report "$REPORT" --trace _longjmp --details
ostadix-mcp-client --compact --cli runtime-report "$REPORT" --trace _longjmp --details --json
```

Each target's `raw_noreturn` summary keeps the totals for the whole run.
The examples select matching declarations, definitions and sites. Follow
each example's `pointer` in the saved coverage file for the original flags.
A missing summary in an older report leaves those flags unknown.

The verifier still rejects `returns_twice` on invokes. Code generation
keeps both invoke successors, even with a `noreturn` promise. The Lua
frame check recognizes older imports by the recorded attribute erasure
and checks current declarations and sites separately. Jump-provider
compatibility and the lifetime of the saved frame remain open.

### Check the retained call inventory

Use a trusted, finished acceptance run. The independent checker reads the
pinned files without running their commands. It expects the pinned Lua
source profile, its 34 required translation units and the current three
implemented targets. Unsupported profiles and missing targets fail.

```sh
REPORT="$RUN/acceptance/report.json"
o runtime-report "$REPORT" --details
ostadix-mcp-client --compact --cli runtime-report "$REPORT" --details --json
python3 -IB -O "$D/lua/test_nonlocal_inventory.py" \
  --require-bindings --require-transfers --report "$REPORT" --output "$RUN/nonlocal-check"
```

The first two commands inspect the same saved report. The JSON result has
one `nonlocal_control.callbacks.sites` list per target with a recorded
binding inventory. Read the argument positions in call order, starting
at zero. Older reports may lack positions. Use the third command for an
independent check against the original inputs and verified MIR.

For a current build, inspect `nonlocal_callback_bindings` in each lowering
receipt. The compiler follows an unchanged function pointer parameter back
through direct calls to hidden functions. It checks local function literals
and forwarded parameters against the source signature and the target ABI.
An ambiguous definition, exposed receiver address, forwarding cycle,
unavailable argument or rejected supplied dependency prevents a binding.
This diagnostic covers only the verified modules in the receipt.

The Lua checker reconstructs the incoming calls to `luaD_rawrunprotected`
and `luaD_pcall`, including the forwarded argument. It independently computes
the three fixed ABI layouts and compares every caller, target and site.
The callback receives two pointers. The checker follows the actual SSA
operands back to formal positions 0 and 2 of `luaD_rawrunprotected` in that
order, for the Lua state and userdata. Exchanging them preserves the ABI
but fails this check.

`argument_origins` lists one entry per actual argument in call order.
`forwarded_parameter` identifies an unchanged pointer formal by position.
`local_function_index` identifies a function literal in the calling module.
A null entry means the analysis could not identify either origin.
For historical results, `--require-arguments` allows origins without a transfer
inventory. `--require-callbacks` also allows bindings without origins. Omit
all requirements to read reports that predate callback bindings.
Use `--require-bindings` to reject older reports without control comparisons.
The checker validates the origins whenever the field is present. A binding records
possible values. It cannot show which code ran, prove that the saved frame
is still live, or resolve the external jump providers.

### Follow the Lua state through direct calls

When at least one protected callback binds, `olangc` records
`nonlocal_callback_bindings.pointer_transfers` across the supplied modules.
Each entry identifies an unmodified pointer parameter of the caller, the
instruction that passes it and the receiving parameter. Positions start at
zero. A direct edge requires a matching fixed C call, declaration and
definition, including the target ABI transport. The caller, declaration
and receiver must agree on the recorded CPU and ordered feature string.
This comparison cannot establish which features the running CPU supports.

Read `targets[].callbacks.pointer_transfers` in
`$RUN/nonlocal-check/validation.json`. The checker reconstructs every
eligible transfer in module, call and argument order from the pinned Lua
inputs. A missing edge fails even if no shortest path uses it.
`paths` contains one shortest sequence of direct calls from each possible
callback to the first entry into `luaD_throw` with the same state pointer.
`excluded` records calls encountered during that search where the state
was absent, transformed or passed through an unsupported interface.

These are possible connections in the code. The search stops before
the thrower's fallback for a missing handler. It cannot establish that
the paths execute, identify a live handler or authorize a nonlocal return.
Loaded pointers, aliases and indirect calls need separate evidence.

The [measured inventory](../validation/nonlocal-inventory-20261231.json)
contains 116 calls from `ldo.c` and 72 calls from other modules to candidate
definitions in `ldo.c` on each ISA. Among these 188 calls, 8 are indirect
and 6 lack a direct candidate. The missing names are `_setjmp`, `_longjmp`,
`abort` and `strchr`. The 87 unresolved sites counted before linking cover
all 34 modules. They use a different denominator.

The checker independently reconstructs candidates from LLVM source
inventories, verified MIR and ordinary ABI contracts. A candidate cannot
establish control compatibility. In particular, an external `_longjmp`
name alone says nothing about restore semantics. The hosted Lua comparison
uses external glibc. The separate [musl test](../libc/README.md#assemble-and-run-the-selected-jump-instructions)
does not supply these providers. Runtime acceptance remains RED.

### Trace a path to protected execution

```sh
o runtime-report "$REPORT" --trace lua_pcallk
ostadix-mcp-client --compact --cli runtime-report "$REPORT" --trace lua_pcallk --json
```

All three [saved inventories](../validation/nonlocal-exposure-20261231.json)
show `lua_pcallk` calling `luaD_pcall`, then `luaD_rawrunprotected`.
The shortest paths reach 522 definitions on x86-64 and 523 on each cross
target. They span 30 modules and reach eight calls in the longest chain.
Each target has 432 sites without a usable edge across the whole graph.
These include 87 indirect and 345 unresolved calls. The counts include
intrinsics and do not count distinct missing libraries. The independent
replay rejected 158 mutations and retained all 102 original unit checks.
`ldo.c` still fails symbol admission on all three targets. Read the
[report guide](../acceptance/README.md#find-a-caller-in-a-saved-report)
for path selection and limits.

### Hosted diagnostics

Run these only with trusted reports and binaries. They execute local code
with the privileges of the caller. The Lua comparison links all 34 original
`olangc` objects directly in a separate harness. It compares each with a fresh
independent object first. The harness deliberately includes every archive
member. It does not infer which members a linker would extract. The dynamic
loader, C and math libraries, jump providers and host kernel remain external.
A missing `_setjmp` provider must fail the link. A substituted `_longjmp`
provider must change the defined outcomes of the protected calls, coroutine
and close-handler cases. Compare exact exit status, stdout and stderr,
including raw packed floating-point bytes.

```sh
REPORT="$RUN/acceptance/report.json"
for target in x86_64-sysv aarch64-aapcs64 riscv64-lp64d; do
  python3 -B -I "$D/lua/test_hosted_inputs.py" --report "$REPORT" --target-id "$target" || exit 1
done
python3 -B -I "$D/lua/compare_linux.py" --report "$REPORT" --output "$RUN/hosted"
python3 -B -I "$D/lua/vector/compare.py" --report "$REPORT" --output "$RUN/vectors"
```

The separate vector fixture exercises both shuffle inputs, repeated indices,
packed masks, pointers, signed zeros and NaN payloads. Its negative controls
exercise verifier rejection and executable result comparison. Both harnesses
run natively on x86-64 and under QEMU user mode on AArch64 and RISC-V
(`-cpu rv64`). See the [validation record](../validation/lua-linux-20261231.json).
Hosted results leave provider closure, compiler-output routing, the complete
artifact and cross-ISA qualification open.

### Inspect the failing unit and trace its jump providers

Use `o runtime-report "$RUN/acceptance"` for a quick summary or add
`--details` for individual stage failures. With MCP, call `o_cli` with
`{"command":"runtime-report","args":["RUN/acceptance","--json"]}`,
replacing `RUN` with the actual output directory. This reads saved data.

Run `o lua-frames` from the same checkout that produced a trusted Lua
inventory. Give it the acceptance directory or its `report.json`. The
command invokes the original tools to reproduce the objects and requires
typed buffer layouts on every target. Use a fresh output directory.

```sh
o lua-frames "$RUN/acceptance" --output "$RUN/frames"
ostadix-mcp-client --background --cli lua-frames "$REPORT" --output "$RUN/agent-frames"
```

With MCP, use `o_cli` with
`{"command":"lua-frames","args":["RUN","--output","NEW_DIR"],"background":true}`.
Keep the job ID, check the exit code and inspect `frames.json`. On success
the summary reports each target's buffer layout. Provider and runtime
acceptance remain open. To select a historical evidence level, use
`o lua-frames --help`.

For a trusted run from the commands above, keep the same tools, sources,
host libraries, sysroot and output directories available. The following
diagnostics launch the host tools and target programs. They require GNU
readelf, the matching glibc development headers and QEMU user mode for the
two cross targets. The first command below is the equivalent direct
invocation. Use new output directories for each attempt.

```sh
python3 -IB "$D/lua/jump_frames.py" --require-buffer-layout \
  --report "$REPORT" --output "$RUN/frames"
python3 -IB "$D/lua/test_jump_frames.py" --frames "$RUN/frames/frames.json"
python3 -IB "$D/lua/jump_providers.py" --comparison "$RUN/hosted/comparison.json" \
  --output "$RUN/providers"
```

`FRAMES_MATCH` checks that remapping the original `ldo.c` through `ocorec`
reproduces both prior object emissions. It checks the two call sites, ABI
locations, fixed stack layout, continuation, volatile status and the handler
chain through `lua_State.errorJmp`. The checks use the specific source,
frontend and ABI profiles above. They do not prove that a later jump always
targets a live frame.

For a fresh build, add `--require-resume-flow` to `o lua-frames`. This
also requires the typed buffer layout. The checker independently follows
the save result in the verified MIR. A zero return enters the callback.
The resumed path skips it. Both paths must reach the same cleanup with
the five expected values, restore the prior handler and call counter,
and return the volatile status. Each lane must agree with the
`nonlocal_resume_candidates` entry in its unit record. A missing entry
on any lane fails the requested check. The candidate records structure.
It gives no permission to call a jump provider.

For a capture predating those entries, `--require-buffer-layout` requires a frame
receipt, fixed argument origins, a matching pair of call sites and the
original LLVM allocation types on every target. For older reports,
`--require-buffer-candidates` checks the pair and its origins.
`--require-frame-origins` checks the earlier byte-level evidence.
A mix of old and new evidence fails.

When a call can return twice, the importer retains each fixed allocation's
element type and count in `source_layout`. The verifier checks its byte
extent. An independent LLVM reader checks the type, result, block, count,
size and alignment. In the linked record, the saved environment must begin
at the second field and the status byte at the third. Moving either pointer
within the same allocation can otherwise leave the overall byte count
unchanged.

The [independent review](../validation/typed-buffer-review-20261231.json)
measured the following offsets and sizes in bytes on the pinned sources.

| Linux ABI | Record size | Buffer offset | Buffer size | Status offset |
| --- | ---: | ---: | ---: | ---: |
| x86-64 SysV | 216 | 8 | 200 | 208 |
| AArch64 AAPCS64 | 328 | 8 | 312 | 320 |
| RV64 LP64D | 360 | 8 | 344 | 352 |

Each record ends with seven bytes of padding after the status byte.
`frame_evidence.buffer_layout` describes the buffer size and alignment,
saved register area, mask flag and signal mask. The provider check below
compares those fields with the C probe for the same ABI. The [compiler
inventory](../validation/typed-buffer-inventory-20261231.json) retains
the admission failures for `ldo.c` on all three targets.

For each module with nonlocal control, `olangc` checks the saved control
inventory against the verified body before recording
`units[].nonlocal_buffer_candidates` in `lowered/coverage.json`.
The compiler looks for two instruction sequences within the module.

* A function links a fixed allocation to the previous record, stores the
  allocation in a state field and passes an interior pointer to a function
  that can return twice.
* A second function loads the same field offset from its state parameter.
  On the non-null branch it stores a status byte and passes a pointer at
  the same interior offset to a function that cannot return normally.

The [pinned Lua run](../validation/nonlocal-buffers-20261231.json) has one
such pair in `ldo.c` on each target. Both paths use state offset 88 and
buffer offset 8. The frame checker reconstructs the pair and records its
digest in `frame_evidence.buffer_candidate_sha256`. A candidate does not
show that the two state parameters refer to the same object, that the
allocation is still live, or that the library provides compatible routines.
An empty list leaves other instruction sequences unresolved.

To inspect saved candidates without running the compiler, use the same
report path as the frame check.

```sh
o runtime-report "$REPORT" --trace _longjmp
ostadix-mcp-client --compact --cli runtime-report "$REPORT" --trace _longjmp --json
```

The human view names both callers, their callees and the three offsets in
bytes. In JSON, look under
`targets[].nonlocal_control.frame_evidence.units[].buffer_candidates`.
An empty array means the compiler recorded no matching pairs in that unit.
Older reports can lack this field. The viewer checks the saved calls,
signatures and allocation against the receipt. It cannot reconstruct the
source instructions or establish the handler lifetime. Use the frame check
above for the independent comparison.

For this pinned build the checker compares the typed blocks in
`luaD_rawrunprotected` and `luaD_throw`. It follows publication of the
handler before `_setjmp`, the callback and both paths to the restore.
It also checks what happens without a local handler, including the main
thread, panic callback and abort paths.

For the current compiler, add `--require-rewind` to the frame or handler
command. This includes the resume checks. It also compares the compiler's
`nonlocal_rewind_candidates` with the original LLVM inventory and the
verified MIR on every target. The two null checks can bypass the loop.
On the loop path, the PHI must take the previous handler on entry and
the next handler on the back edge. When there is no next handler, the
current handler becomes the active one. Both paths must forward the same
state and status to the same local throw function.

```sh
o lua-frames "$REPORT" --require-rewind --output "$RUN/rewind"
o tool lua-handlers --require-rewind --report "$REPORT" --output "$RUN/rewind-guest"
```

For MCP, choose a new directory and keep the returned job ID.

```json
{"command":"lua-handlers","args":["--require-rewind","--report","RUN/acceptance/report.json","--output","REWIND_GUEST"],"background":true}
```

Require exit 0, `HOSTED_MATCH` and `rewind_checked` in `handlers.json`.
Each frame receipt records `rewind_sha256`. A partial set of target
receipts fails. A capture with no rewind records can still be read at
its original evidence level. The walk assumes a finite chain of live
records. See the [fresh compiler inventory](../validation/handler-walk-inventory-20270101.json)
and [hosted comparison](../validation/lua-handler-walk-20270101.json).

Inspect `frame.handler_rewind` for a reason the receiving handler remains
unresolved. In `luaD_throwbaselevel`, a thread with nested handlers walks
the previous links and publishes the oldest handler before calling
`luaD_throw`. The check matches each loop input to its predecessor, the
store back to the state and the arguments to the throw. A matching state
pointer alone cannot tell which protected call will resume. These
[observations](../validation/handler-rewind-20261231.json) cover the
retained LLVM inventory and verified MIR. The object check below covers
the jump sites.

The trusted frame check also uses the declared LLVM shared library in
a separate process. It requires disassembler support for the configured
target. It locates each caller in the original relocatable object, checks
the relocation to the expected undefined symbol and decodes from the
function entry. The argument setup, call, continuation spill or terminal
trap must align with the decoded instructions. Inspect `frame.object_calls`
for offsets relative to unlinked `.text` and the `decode.stdout` and
`decode.stderr` files for the saved LLVM result. See the
[three-target measurements](../validation/integer-widths-20261231.json).

Regenerate the frame report before running the edge check on an older
capture without this evidence. The edge checker reads the saved decoder
output. The object check precedes linker relaxation and cannot establish
a final provider address, a live continuation or safe unwinding.

For a current object build, also require `REPRODUCED_FRAME_MATCH`. For each
affected unit, `olangc` checks the selected MIR file, reproduces the object
and binds the frame report to the verified assembly map. Version 2 records
one origin per supplied argument at each call that can return twice. A fixed
origin identifies an original stack allocation, the byte offset within
it and the resulting offset from the frame pointer. Other arguments have
an explicit `unknown` origin. The Lua check requires a fixed origin for the
address passed to `_setjmp` and checks it against the emitted instructions.
This locates the address without establishing the buffer's lifetime or the
provider's compatibility.

Use `--require-frame-origins` for the version 2 check. It includes
`--require-frame-receipt`. With the matching historical tools, the latter
option alone also permits version 1 receipts without origins. Older results
without any receipt can still be inspected by omitting both flags. Their
status is `LEGACY_DIAGNOSTIC_ONLY`. To obtain current evidence, reproduce
the original build with the updated compiler.

Use `o runtime-report "$REPORT" --trace lua_pcallk` for a saved summary,
including pending providers. In MCP use `o_cli` with
`{"command":"runtime-report","args":["REPORT","--trace","lua_pcallk","--json"]}`
and replace `REPORT` with the actual path. Look for
`targets[].nonlocal_control.frame_evidence.units[].argument_sites`.
A version 2 site lists the caller, block, instruction, callee and
`argument_origins`. A value such as `FP-320` is an address relative to
the frame pointer. The version 1 view returns `null` for `argument_sites`
because these origins were never recorded. This view reads saved results
without replaying the compiler. The [measured frames](../validation/lua-reproduction-20261231.json)
leave control closure, library exposure and Rust/OValue entry open.

`HOSTED_OBSERVED` records the versioned libc bindings for the protected Lua
call in each original and relinked diagnostic, plus a separate C probe. The
probe checks the actual buffer layout, zero and signed return values and
signal-mask behavior. A loader observation leaves provider source lowering,
recursive dependencies, unwind safety and Rust or OValue crossings open.
See the [caller and provider results](../validation/lua-jump-linux-20261231.json).

### Exercise nested Lua error handlers

Use the trusted report from the same checkout, with the recorded Clang,
LLVM tools, sysroots, hosted libc, GNU readelf and QEMU user available.
This runs a C observer on x86-64 Linux and in AArch64 and RV64GC Linux
user emulation. Choose one route and give it a fresh output directory.

```sh
o tool lua-handlers --report "$REPORT" --require-resume-flow --output "$RUN/handlers"
ostadix-mcp-client --background --cli lua-handlers --report "$REPORT" --require-resume-flow --output "$RUN/agent-handlers"
```

For MCP, supply the actual paths to `o_cli`.

```json
{"command":"lua-handlers","args":["--report","RUN/acceptance/report.json","--require-resume-flow","--output","RUN/handlers"],"background":true}
```

Keep the job ID and wait for exit 0. Look for `HOSTED_MATCH` in
`handlers.json`. Keep that report together with the raw records and
command logs. If the report refers to a different checkout, run from
the recorded checkout or produce a new inventory there.

The observer uses all 33 original Lua library members. It compares a
Clang build, one with only `ldo.o` replaced and one with every member
emitted by O-core. It checks 160 cases per image at depths one through
eight, including normal returns, nearest and oldest handlers, and
rethrows. A separate control must stop at the first jump after four
normal records. These runs use hosted jump functions. They leave general
handler lifetime, unwinding, provider closure and runtime acceptance open.

See the [compiler inventory](../validation/continuation-flow-inventory-20270101.json),
[hosted results](../validation/lua-nested-handlers-20270101.json) and
[independent review](../validation/lua-handler-review-20270101.json).

### Check which RV64 jump functions Lua calls

A missing jump object can still give the expected Lua result. The loader
can supply a function from libc. To check the actual calls, use the
nested observer with the original GNU assembly capture and the five-unit
`glibc-jumps --with-cross-unwind` report. Keep the trusted checkout and
captured inputs in place. The captures must agree on the recorded RV64
target, sysroot, compiler, LLD and QEMU. Use `--require-resume-flow`
and leave `--main-thread` for a separate run.

```sh
o tool lua-handlers --rv64-jumps CROSS_UNWIND/jumps.json \
  --jump-asm CAPTURE/jump-asm.json --report "$REPORT" \
  --require-resume-flow --output "$RUN/rv64"
```

For MCP, give `o_cli` the actual paths and a new output directory.

```json
{"command":"lua-handlers","args":["--rv64-jumps","CROSS_UNWIND/jumps.json","--jump-asm","CAPTURE/jump-asm.json","--report","RUN/acceptance/report.json","--require-resume-flow","--output","RV64"],"background":true}
```

After the usual hosted checks, inspect `rv64_jumps` in `handlers.json`.
Require exit 0 and `HOSTED_MATCH` at both levels. Each of three Lua builds
runs with three sets of `sigjmp.c`, `longjmp.c` and `jmp-unwind.c`
objects from GCC, Clang and diagnostic O-core lowering. All nine links
use the original GNU `setjmp.S` and `__longjmp.S` objects. The check
follows nine linked calls or jumps per image, including the call from
the cleanup observer into the test caller. It compares 160 observations
and 268 cleanup notifications and inspects the guest loader trace.
The six omissions must include four specific link failures and two
hosted fallbacks. Keep all the command logs and raw results.

In new runs, `rv64_jumps.expected_cleanup` pins the expected sequence of
destination levels. The test caller records each active handler on entry
and clears the skipped entries after a rewind. Before each restore, the
cleanup observer checks the destination against `lua_State.errorJmp`,
the buffer address and the volatile status byte. It writes the level as
an ASCII digit from 0 to 7. The checker derives the expected sequence
independently from the catch results, starting with the innermost catch.

For each complete image, inspect `wrong_destination`. On this second
run the observer deliberately expects the nearest buffer. It must exit
107 on the first rewind past a live inner handler, after exactly 28
completed cases and 20 successful destination checks.

The [destination check](../validation/lua-rv64-live-targets-20270101.json)
covers 36 images built from four combinations of GNU and O-core save
and restore selections. All 9,648 notifications matched the expected destination.
The CLI and MCP runs produced identical image hashes. These links reused
the saved glibc objects. Their compiler identity comes from the earlier
record. The experiment substitutes a test observer for pthread cleanup.

The [earlier replay](../validation/lua-rv64-jumps-20270101.json)
used uniform cleanup markers. Both experiments use RV64GC Linux user
emulation, hosted libc and libm. The signal and stack failure observers
must stay unused. Observing these specific destinations leaves general
frame lifetime, real cleanup, provider closure and runtime admission open.

### Test O-core selection of the RV64 restore routine

Use this diagnostic to check the restore half of a Lua error transfer. It
requires the original RV64GC LP64D GNU save and restore objects, the
five-unit C capture above and the Lua report with the compiler that will
select the restore. On a fresh checkout or extracted source release, build
the sibling `olangc` and `ocorec` binaries and repeat the captures from
that same directory. Keep the helper paths and file hashes unchanged.
Use the [GNU jump assembly capture](../c-compiler/README.md) and
`o guide compiler` to run `glibc-jump-rv64-pair --gnu-objects`.
Require `REPLAYED` in `PAIR/pair.json` and retain the selection SHA-256
separately when creating that pair.

To inspect just the selected text, use the trusted pair directory and
the retained lowercase digest. Choose a new destination.

```sh
UNIT=PAIR/__longjmp/unit
ocorec "$UNIT/configured.s" --input-kind configured-assembly \
  --assembly-selection "$UNIT/selection.json" --assembly-selection-sha256 "$RESTORE_SHA256" \
  --target riscv64-unknown-none --emit rv64-restore -o "$RUN/restore.json"
```

The JSON retains the complete configured unit and unresolved continuation.
`restore.assembly` is generated from 29 instruction groups. Selection
requires all 26 ordered eight-byte slots, the saved stack pointer at byte
104, the zero-to-one return adjustment and the restored return address
with bit zero cleared. Ordinary `--emit asm` still refuses this unit.

For the hosted comparison, use an x86-64 Linux host, the pinned LLVM 22
tools, matching cross sysroot and QEMU user runner described above.

```sh
o tool lua-handlers --report "$REPORT" --require-rewind \
  --rv64-jumps CROSS_UNWIND/jumps.json --jump-asm CAPTURE/jump-asm.json \
  --rv64-restore-selection "$UNIT/selection.json" --rv64-restore-sha256 "$RESTORE_SHA256" \
  --output "$RUN/selected"
```

For MCP, substitute the actual paths and digest, then check the completed
job and its exit code.

```json
{"command":"lua-handlers","args":["--report","RUN/acceptance/report.json","--require-rewind","--rv64-jumps","CROSS_UNWIND/jumps.json","--jump-asm","CAPTURE/jump-asm.json","--rv64-restore-selection","PAIR/__longjmp/unit/selection.json","--rv64-restore-sha256","RESTORE_SHA256","--output","SELECTED"],"background":true}
```

Require exit 0 and `HOSTED_MATCH` in `handlers.json`, `rv64_jumps` and
`rv64_jumps.restore`. The check repeats the ordinary reconstruction, binds
the selected instructions to the original GNU comparison, assembles them
and checks the ELF function, frame extent and relocation before executing
any selected image. The [recorded comparison](../validation/lua-rv64-restore-20270101.json)
replaced only `__longjmp` in nine links. Every program still relies on
GNU `setjmp.S`, hosted libraries and the test cleanup observer. The result
leaves live frame lifetime, real cleanup, signal handling, unwind behavior,
cross-module control and complete provider admission open.

### Compare the RV64 save routine alone or together with restore

Use the same three captures, rewind check, host and target as above. Retain
the SHA-256 of `PAIR/setjmp/unit/selection.json` separately when capturing
the pair. Keep the original GNU assembler and its SDK libraries in place.

To replace only `setjmp.S`, pass the save selection and digest. To check
both routines, include the two restore options as shown here. Use a new
output directory for every invocation.

```sh
o tool lua-handlers --report "$REPORT" --require-rewind \
  --rv64-jumps CROSS_UNWIND/jumps.json --jump-asm CAPTURE/jump-asm.json \
  --rv64-save-selection PAIR/setjmp/unit/selection.json --rv64-save-sha256 "$SAVE_SHA256" \
  --rv64-restore-selection PAIR/__longjmp/unit/selection.json --rv64-restore-sha256 "$RESTORE_SHA256" \
  --output "$RUN/paired"
```

With MCP, pass these arguments to `o_cli` after replacing the paths and
both digests. Keep the job ID, wait for completion and require exit 0.

```json
{"command":"lua-handlers","args":["--report","RUN/acceptance/report.json","--require-rewind","--rv64-jumps","CROSS_UNWIND/jumps.json","--jump-asm","CAPTURE/jump-asm.json","--rv64-save-selection","PAIR/setjmp/unit/selection.json","--rv64-save-sha256","SAVE_SHA256","--rv64-restore-selection","PAIR/__longjmp/unit/selection.json","--rv64-restore-sha256","RESTORE_SHA256","--output","RUN/agent-paired"],"background":true}
```

Check `handlers.json` for `HOSTED_MATCH` at the top level and in
`rv64_jumps`. Each requested comparison must also report `HOSTED_MATCH`.

| Field under `rv64_jumps` | Save | Restore | When included |
|---|---|---|---|
| `runs` | GNU | GNU | Always with the jump comparison |
| `save.runs` | Selected | GNU | Save requested |
| `restore.runs` | GNU | Selected | Restore requested |
| `paired.runs` | Selected | Selected | Both requested |

Each row covers three Lua builds crossed with three C object sets. Each
selected image must reproduce its GNU baseline's 160 observations and 268
cleanup markers. Both selections must reproduce the original machine-unit
replays byte for byte. The save comparison also checks the emitted GNU
object's code, ISA attributes, frame data, symbol definitions and all 14
relocations before linking. The [hosted results](../validation/lua-rv64-pair-20270101.json)
cover QEMU user execution, hosted libc and test cleanup. They leave
signal masks, real cleanup, live-frame safety, unwind, provider closure
and production admission open.

### Follow a child error to the main thread

Use `--main-thread` with the same report to compare child errors with and
without a local handler. Choose a new output directory for each run.

```bash
o tool lua-handlers --main-thread --report "$REPORT" --require-resume-flow --output "$RUN/child"
```

For MCP, pass the same arguments to `o_cli` and keep the returned job ID.

```json
{"command":"lua-handlers","args":["--main-thread","--report","RUN/acceptance/report.json","--require-resume-flow","--output","RUN/agent-child"],"background":true}
```

The caller creates a Lua child thread under one to four protected main
calls. It checks normal returns, a child catch, and cleanup with a
`__close` method. A failing `__close` must replace the original error.
Both direct and base-level throws from an unprotected child reach the
nearest main handler. The observer compares object identity across
the two Lua stacks while keeping addresses out of the result.

Each positive image must produce 96 exact records. The
[hosted comparison](../validation/lua-main-thread-handlers-20270101.json)
includes altered-source controls. It uses the same hosted providers as
the nested check and leaves panic, abort and runtime admission open.

### Locate the observed glibc implementations

Use the preceding trusted hosted inventory. Both commands require Python
3.11 or later, dpkg-dev and GNU readelf. Each writes a new directory with
tool and input hashes, commands, diagnostics and individual source locations.

On the x86-64 Ubuntu host, install matching `libc6-dbg`, `llvm-dwarfdump`
and `llvm-symbolizer`. Place the four files for Ubuntu glibc
`2.43-2ubuntu2.9` in `ARCHIVES` (the .dsc, Debian tarball, upstream tarball
and its .asc file). Obtain these with `apt-get source --download-only
glibc=2.43-2ubuntu2.9` from an authenticated source index containing that
revision. The script checks all four pinned hashes before extraction. This
particular profile also pins the observed host libc and debug file. A newer
host needs separate evidence.

```sh
INVENTORY="$RUN/providers/inventory.json"
python3 -IB "$D/lua/jump_host.py" --inventory "$INVENTORY" \
  --archives "$ARCHIVES" --output "$RUN/host-sources"
```

For the two cross targets install `python3-debian`, `ubuntu-keyring`, curl,
gpg, gpgv, GNU patch and tar. Keep the original LLVM SDK including
`llvm-nm`, `llvm-readelf` and `llvm-symbolizer`. The first run downloads
signed Ubuntu Noble release metadata and selected source, binary and debug
packages. The second checks the same inputs offline.

```sh
python3 -IB "$D/lua/jump_sources.py" --inventory "$INVENTORY" \
  --output "$RUN/cross-sources"
python3 -IB "$D/lua/jump_sources.py" --inventory "$INVENTORY" \
  --input-cache "$RUN/cross-sources/inputs" --output "$RUN/cross-offline"
```

Read `host.json` and `sources.json`. The host distinguishes the top-level
compilation unit from the included source line, aliases and the cancellation
restore path. The cross check ties the observed binaries and headers to
`cross-toolchain-base 68ubuntu5` and glibc `2.39-0ubuntu8`. The archive
signer and upstream tarball signature are distinct from the .dsc uploader
signatures, which were not verified. Entry addresses and source lines
identify candidate implementations. Reconstructing the configured build,
importing every required action and closing the dependency graph remain open.
See the [source correspondence record](../validation/lua-provider-sources-20261231.json).

### Check the observed jump instructions

Use the same completed run, strict frame check and source maps. Keep the
matching libc binaries, debug packages, sources and LLVM SDK in place.
The following command runs GNU readelf and the SDK's llvm-objdump on those
files. It does not execute the provider code.

```sh
python3 -IBO "$D/lua/jump_edges.py" \
  --inventory "$INVENTORY" --frames "$RUN/frames/frames.json" \
  --host "$RUN/host-sources/host.json" --cross "$RUN/cross-sources/sources.json" \
  --objdump "$LLVM_ROOT/bin/llvm-objdump" --output "$RUN/jump-edges"
```

Read `jump-edges/edges.json`. Each target has a list of selected bodies,
direct transfers, paired save and restore operations, and unresolved
transfers. The checker compares the instruction bytes with the selected
ELF address ranges and checks the frame receipt again. A result of
`STATIC_OBSERVATIONS` leaves the resume address, indirect callbacks,
signal-mask operations and calls outside the mapped source units open.
The [recorded observations](../validation/symbols-and-jumps-20261231.json)
do not establish that glibc has been built from source through O-core.

### Follow direct dependencies beyond the jump routines

Keep the preceding output directory and the SDK's `llvm-symbolizer` and
`llvm-dwarfdump`. Use the same source and debug archives. The checker
repeats the initial disassembly, then follows direct transfers through
all instructions in the matched function ranges, including failure paths.

```sh
python3 -IBO "$D/lua/jump_dependencies.py" \
  --edges "$RUN/jump-edges/edges.json" --objdump "$LLVM_ROOT/bin/llvm-objdump" \
  --output "$RUN/jump-dependencies"
```

Read `dependencies.json` for the original sites in `extended_sites`, the
new direct targets in `direct` and the remaining `open_transfers`.
`STATIC_GRAPH_OBSERVED` records a static walk. An observed branch can be
unreachable in a particular execution. The
[follow-up results](../validation/assembly-objects-20261231.json) retain
missing source data, PLT destinations, indirect transfers, resume addresses
and system interfaces. Provider closure remains open.

### Rebuild the observed AArch64 helpers and jump routines

Use a trusted x86-64 Linux build host and the retained Noble source,
debug, sysroot and dependency records above. These checks run upstream
configure and make rules. Install Python 3.11 or newer, GCC, binutils,
GNU make, bison, dpkg tools, the Ubuntu archive keyring and bubblewrap
with user namespaces. Use simple absolute paths without spaces and new
output directories. The first run downloads the pinned packages. For
offline use, supply `--cache DIR` to each command with that step's pinned
archives already present.

```sh
python3 -IBO "$D/lua/jump_lse.py" \
  --dependencies "$RUN/jump-dependencies/dependencies.json" \
  --objdump "$LLVM_ROOT/bin/llvm-objdump" --output "$RUN/lse"
python3 -IBO "$D/lua/jump_glibc.py" \
  --dependencies "$RUN/jump-dependencies/dependencies.json" \
  --objdump "$LLVM_ROOT/bin/llvm-objdump" --sdk "$RUN/lse/sdk" \
  --output "$RUN/setjmp"
```

Inspect `lse.json` in the first directory. The checker replays the
AArch64 graph, configures the original GCC 13 libgcc fragment and
rebuilds all 125 atomic members and the initializer. It records the raw
comparison before removing debug information and `.comment` for a second
comparison. It checks four helper bodies and the initializer against the
linked library. This fragment uses upstream source without the full
distribution patch series.

Inspect `setjmp.json` in the second directory. The checker builds glibc's
`setjmp/subdir_lib` with the retained source, SDK and sysroot mounted
read-only and networking disabled during configure and make. It records
both static and shared compile actions for all seven units, retains the
shared assembly and checks the relocated shared text against libc.
Two compatibility units have empty text. The
[observations](../validation/fixed-frames-20261231.json) cover these
specific bytes. The full package build, loader and pointer-guard behavior,
O-core ownership and cross-ISA execution remain open.

## One compiler invocation

The compiler can own the original source build, capture, independent re-admission
and attempted O-core lowering from the recipe directly:

```bash
target/debug/olangc tools/ocore-runtime/lua/full.recipe.json --native-runtime \
  --native-runtime-source /absolute/clean/lua \
  --native-runtime-cc /absolute/llvm22/bin/clang \
  --native-runtime-cxx /absolute/llvm22/bin/clang++ \
  --native-runtime-llvm-nm /absolute/llvm22/bin/llvm-nm \
  --native-runtime-llvm-dis /absolute/llvm22/bin/llvm-dis \
  --native-runtime-jobs 2 \
  --native-isa riscv64-unknown-none --native-runtime-output obj \
  --llvm-library /absolute/matching/libLLVM.so.22.1 \
  --llvm-sha256 EXACT_LLVM_LIBRARY_SHA256 \
  -o /absolute/new/lua-source-build
```

Replace the tool/library paths and digest with the verified matching LLVM 22.1.6
SDK. Scope its archive/link tools on `PATH` and any required shared-library search
paths for that invocation. The new output directory must have an existing parent
and be outside the clean pinned checkout. The recipe generates
`build/unit-inventory.json`, which is the
driver's default inventory path.

The result retains `driver/`, the original `build/`, `capture/report.json`,
`capture.log` and `source-recipe.json`. A lowering attempt records
`lowered/coverage.json`; successful closure also writes
`lowered/runtime.native-ir.json`, with owned objects under `lowered/` when
requested. The summary distinguishes the capture worker's
report from independently admitted capture and completed native module closure.
The original `build/lua` executable is frontend-produced build/reference evidence;
O-core products belong under `lowered/`.

With the current unresolved dependency declarations, the command is expected to
retain the capture evidence and fail lowering until matching verified packages
are supplied through repeated `--native-runtime-dependency PATH` options. Supplying
those packages still requires every original Lua unit to pass the supported
whole-unit import and native backend gates. The historical results below describe
earlier compiler builds. This command does not establish a
complete Lua runtime, OIR bundle, `.O` execution or native engine adapter.

## Separate capture and lowering

The existing explicit capture, re-admission and lowering workflow remains available:

```bash
python3 scripts/ocore_runtime_capture.py capture \
  tools/ocore-runtime/lua/full.recipe.json \
  --source /absolute/clean/lua \
  --build /absolute/new/lua-build \
  --output /absolute/new/lua-capture \
  --cc /absolute/llvm22/bin/clang \
  --cxx /absolute/llvm22/bin/clang++ \
  --llvm-nm /absolute/llvm22/bin/llvm-nm \
  --unit-inventory /absolute/new/lua-build/unit-inventory.json --jobs 2

python3 scripts/ocore_runtime_capture.py verify-report \
  /absolute/new/lua-capture/report.json \
  --receipt /absolute/new/lua-capture-verification.json

target/debug/olangc /absolute/new/lua-capture/report.json --native-runtime \
  --native-isa riscv64-unknown-none --native-runtime-output obj \
  -o /absolute/new/lua-ocore-objects
```

These commands feed the captured original `.ll` units into the existing
whole-module LLVM importer, independent O-core verifier and owned ISA emitter.
Use a frontend targeting the requested ISA and preserve its original ABI and
DataLayout; this recipe does not retarget existing IR. Scope the matching SDK
archive/link tools on `PATH` as required by the generic capture workflow.
Unsupported constructs must reject an entire source unit. Partial successful
imports remain diagnostics rather than complete engine support.

The inventory's `complete` flag establishes coverage of this original Make
configuration. `dependency_closure_complete`, `ocore_lowering_complete`,
`native_execution_qualified` and `runtime_complete` remain false. The original
libc/libm/libdl, dynamic loader, compiler helpers and Linux platform interfaces
are declared unresolved dependencies, not admitted host-library substitutes.
The source data manifest includes the original Lua tests and manual; it does
not claim a runtime-bearing OIR bundle or an OValue engine adapter. Full
acceptance still requires verified dependency lowering, linking, scripts,
engine/OS interfaces, and native OSTADIX execution on all three ISAs.

## Historical checkpoints

The earlier LLVM 22.1.6 development run on RISC-V retained all 34 units,
33 archive members and 111 source/data files. Independent capture verification
and the original-engine smoke passed. The initial whole-unit diagnostic produced five
verified owned objects and 29 explicit rejections for floating-point types,
variadic interfaces or the original computed-goto blockaddress table. The full
runtime route separately rejected missing included dependency module-sets before
import. See the [exact SDK evidence](../../../evidence/llvm22_riscv64_20261017.json)
and [original-source results](../../../evidence/original_lua_20261017.json).
The five unit successes include an empty configured translation unit and do not
establish runnable engine support.

The subsequent [whole-unit audit](../../../evidence/original_lua_whole_unit_frontier_20261017.json)
attempted all 34 original units again after binary128 storage and narrow direct
`i32` return-ABI compatibility were implemented. Seven produced independently
verified owned RISC-V objects: `lopcodes.c`, `lgc.c`, `lstring.c`, `linit.c`,
`lzio.c`, `ltests.c` and `lctype.c`. `ltests.c` remains an empty configured unit.
The other 27 first rejections comprise 16 LLVM double-precision types,
10 variadic interfaces and the `luaV_execute.disptab` symbolic initializer in
`lvm.c`. This records complete unit attempts without selecting function bodies;
it does not establish that resolving each first diagnostic would complete that
unit or the engine.

The [captured dependency frontier](../../../evidence/original_lua_dependency_frontier_20261017.json)
retains the actual glibc, dynamic-loader, GCC startup and helper providers.
Host binaries and linker scripts do not satisfy original-source lowering.
Version-one module sets reject source pins that they cannot authenticate;
declaring a repository URL and revision alone does not make provider identity
verified. Dependency closure, full lowering, linking and native engine execution
remain false in both records.

## Inventory regression gate

Run the inventory regression gate with:

```bash
python3 -m unittest discover -s tools/ocore-runtime/lua -p 'test_*.py' -v
```
