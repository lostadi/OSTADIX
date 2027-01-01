# Original runtime and compiler acceptance

Use `o help runtime-check` for discovery and build options. Listing profiles
needs no tool manifest or output directory. Use `o help runtime-report` to
choose a view for a saved result.

To run the checker directly from the repository root, supply pinned tools.

    python3 tools/ocore-runtime/acceptance/check_runtime.py PROFILE.json \
      --tools TOOLCHAIN.json --output NEW_DIRECTORY

The [profile contract](contract.schema.json) covers pinned source and recipe
identities, required targets, exact target layouts and ABIs, original programs
and libraries, and upstream behavior tests. A missing prerequisite leaves the
result RED or UNVERIFIED and the command exits nonzero. The runner continues
independent checks for available targets and units. Read `report.json` in
the new directory for each stage, retained command, output pin and failure.

## Discover and run source profiles

Run `o runtime-check --list-profiles` from any directory with the checkout
configured. For the same inventory and argument arrays through MCP, use
`o_cli` with `{"command":"runtime-check","args":["--list-profiles","--json"]}`.
The `ostadix.runtime-profiles/v1` response lists each supplied profile's
absolute path, upstream revision, required targets and outputs. Listing
reads only the declarations. It leaves builds and qualification untouched.

Choose a profile and replace `CHECKOUT`, `TOOLS.json` and `NEW_DIR` in its
`cli` or `mcp.arguments.args` template with absolute paths. Use the listed
revision, a pinned tool manifest and a fresh output directory. The Linux
tool helper accepts `--archive-tools` for profiles with archive outputs.
Additional trusted profiles can be passed by path without installing them.

`o capabilities "runtime lowering"` and `o_capabilities` with
`{"query":"runtime lowering"}` list the shared command. Read `o guide compiler`
or use `o_guide` with `{"topic":"compiler"}`. From a checkout, the CLI form is
`o runtime-check PROFILE.json --tools TOOLCHAIN.json --output NEW_DIRECTORY`.
With MCP use `o_cli` with `command` set to `runtime-check`, the arguments after
the command as an array, an explicit checkout `cwd` and `background` set to true.
Retain the job ID and read the terminal status, logs and finished report.
Use trusted inputs only. Source profiles can run build commands.

To run a pinned profile through the local bridge, replace the example paths
and use a new output directory. Keep the same bridge throughout.

```sh
ostadix-mcp-client --compact --background --cli runtime-check \
  tools/ocore-runtime/acceptance/chibicc.profile.json \
  --source-checkout /absolute/clean/chibicc \
  --tools /absolute/toolchain.json --output /absolute/new-results
# Copy structuredContent.job_id from the submission.
ostadix-mcp-client --job-status JOB_ID
# After completion, choose a new private directory for the logs.
ostadix-mcp-client --job-export JOB_ID ./run-logs
o runtime-report /absolute/new-results --details
```

Check `state` and `exit_code` in `run-logs/status.json`. A successful export
can preserve a failed acceptance run. It retrieves the original job receipt,
`stdout` and `stderr`. The compiler products and `report.json` stay in the
directory passed to `--output`. Keep local paths and private logs out of
published summaries.

## Compare one LLVM unit

Use this when you have the original LLVM file and a claimed O-core native
module. Run `o capabilities "LLVM unit"` or
`ostadix-mcp-client --find "LLVM unit"` to find the command. Start with
`o runtime-check readmit-unit --help`. This comparison imports the original
LLVM again and checks the complete typed module against the claim.

Supply trusted JSON files. The request uses
`ocore-original-unit-readmission-request-v1` with a `unit_id`, an
`original_unit` containing the LLVM file identity, a `claimed_module` file
identity and a `target` containing `target`, `native_target` and
`import_profiles`. Use absolute paths and SHA-256 pins. The tool manifest
must include `ocorec`, `llvm_library` and `inventory_helper`. The checker
loads the helper and runs the compiler. Give each run a new directory.

```sh
o runtime-check readmit-unit REQUEST.json --tools TOOLS.json --output LOCAL_RUN
ostadix-mcp-client --compact --background --cli runtime-check readmit-unit \
  REQUEST.json --tools TOOLS.json --output AGENT_RUN --json
```

Read the job status and export its logs as above. With `--json` the summary
on stdout gives `diagnostic_status`, `unit_id` and the saved `report` path,
byte count and SHA-256. A failed comparison exits 1. If a pinned tool or
request disappears during the check, the saved report still records the
failure. An input error before reporting starts goes to stderr and has
no report. Use `diagnostic_status` for this comparison. Even a `PASS` leaves
the runtime status at `UNQUALIFIED_RUNTIME`. A matching unit alone cannot
establish the origin of its sources, provider closure or runtime behavior.

## Inspect saved results

Use `o guide reports` or `o_guide` with `{"topic":"reports"}` to choose a
viewer. Replace each path below with the output directory or its named file.
Keep the adjacent ledgers with the report.

| File and producer | Shell command | MCP search via `o_capabilities` |
| --- | --- | --- |
| `source-recipe.json` from `frontend-diagnostic` | `o runtime-report RUN --frontend` | `{"query":"frontend diagnostic"}` |
| `report.json` from `runtime-check` | `o runtime-report RUN` | `{"query":"runtime progress"}` |
| `inventory.json` from `inventory_generated.py` | `o runtime-report INVENTORY --assembly` | `{"query":"chibicc assembly"}` |
| `frames.json` from `probe_frames.py` | `o runtime-report FRAMES --frames --details` | `{"query":"divide faults"}` |
| `report.json` from `check_integer_leaves.py` | `o runtime-report CHECK --leaves --details` | `{"query":"integer leaves"}` |

To include counts of unavailable and refused functions, use
`o runtime-report CHECK --leaves --selection SELECTION`. Supply the original
selection directory alongside its matching check. In MCP, search for
`selector refusals` with `o_capabilities` for the paired arguments.
Add `--details` to group the first reported reason for each unsuccessful
occurrence. The MCP query `selection reasons` gives the complete call.
The filters also find functions with no proposal. For instance, append
`--source codegen.c --function align_to` to inspect just that function.

For a [chibicc function probe](../c-compiler/README.md), add
`--source test/function.c --function div_long`. Check broad and integer
counts separately, including unresolved divide faults when recorded.
Filters preserve the original comparison verdict. Lua's `jump_frames.py`
creates a different `frames.json`. Inspect the Lua runtime-check
`report.json` with `--trace lua_pcallk` to see candidate call paths.

For one action, run `o runtime-report RUN --first`. With MCP, use `o_cli` with
`{"command":"runtime-report","args":["RUN","--first","--json"]}`.
The `ostadix.runtime-first/v1` result gives the first `action` in the
same order as `--next` and counts `remaining_actions`. For a finished
report with an open action, `inspect` offers one read-only CLI and MCP
example. Replace `RUN` with the same directory or report file. For an
open Lua `ldo.c`, this view suggests `--trace lua_pcallk` only if the
matching local lowering report contains that path. Otherwise it suggests
`--details`.

An incomplete report puts the original job first and leaves `inspect` null.
Check that job before any retry. If no open action was recorded, both
`action` and `inspect` are null. This view cannot verify acceptance.

For all next actions, run `o runtime-report RUN --next`.
With MCP, use `o_cli` with
`{"command":"runtime-report","args":["RUN","--next","--json"]}`.
Replace `RUN` with the original output directory or report file. The
`ostadix.runtime-actions/v1` response groups stages by scope and saved status.
Each action gives fixed guidance and the recorded evidence behind it.
Use `--details` separately for full diagnostics. An incomplete checkpoint
does not show whether a job is running. Check the original job before any retry.

When there are open actions, the text view includes commands for
inspecting saved results. In JSON, `examples.inspect` pairs each `cli`
argument list with its `mcp` tool and arguments. The templates use the
literal placeholder `RUN`. Supply the same path you passed to the viewer.
The templates never copy commands or filenames from the saved report.

For Lua runs with an open `ldo.c`, try the suggested
`o runtime-report RUN --trace lua_pcallk`. The viewer can also show a
separate `examples.replay` suggestion when the run finished with stable
inputs and saved profile, compiler and lowering digests. The target list
must match the recorded profiles. Every body must have been checked,
with only `ldo.c` still open on each target. **Replay runs the compiler.** Only use a trusted report in
its original checkout. Replace `NEW_DIR` with a fresh output directory.
A suggestion cannot tell whether the tools and typed frame receipts
are still available. See [Lua frame checks](../lua/README.md) for details.

To find the compiler error log for a target, look under
`olangc_owned_source_pipeline`. The viewer shows the index in the saved
`commands` array, the exit code and the stderr path relative to the run
directory. It reads these fields from the report without opening the log
or running the command. For the same view from the local MCP client, run
`ostadix-mcp-client --compact --cli runtime-report RUN --next --json`.

When lowering fails, `olangc` identifies the first required unit that
failed and reports provider admission errors separately. Even if every
unit lowered, a missing dependency can prevent a complete artifact.
The error includes a short preview. Read `lowered/coverage.json` in
the source product directory for the complete `units`, `issues` and
`provider_admission_issue` records.

For an agent that needs the JSON document directly, use
`ostadix-mcp-client --stdout-json --cli runtime-report RUN --next --json`.
Read `reported_status` even when the viewer exits successfully.

In the JSON summary, read `targets[].source_command`. With `--next`, use
`evidence.source_commands` keyed by target ID on the source pipeline
action. Each available record includes the stderr byte count and SHA-256.
`clang_plain_char_override` is `signed` for a recorded `-fsigned-char`,
`none` for a recognized flag list without that override and `null` when
no list was recorded. This field does not determine the compiler default.
Missing or ambiguous command evidence leaves the command unavailable.

Inspect the run without starting any tools named in the report.

```sh
o runtime-report NEW_DIRECTORY
o runtime-report NEW_DIRECTORY/report.json --details
o runtime-report NEW_DIRECTORY --json
```

For MCP use `o_cli` with
`{"command":"runtime-report","args":["NEW_DIRECTORY","--json"]}`. Replace
`NEW_DIRECTORY` with the same output path. Parse `structuredContent.stdout.text`
directly only if `stdout.complete` and `stdout.eof` are both true.
For longer reports, read `stdout` from offset zero with `o_job_read` and
`encoding: "base64"`. Decode each page, append the bytes and continue at
`next_offset` until both flags are true. Parse the assembled JSON once.
The viewer exits successfully when it reads a valid report,
even for a RED run. Check `checkpoint`, `reported_status`, the listed ISAs,
stage results and `open_units`. Incomplete snapshots may include a unit in
progress. A standalone report retains unit IDs. Original filenames appear
when the colocated capture still matches its recorded digest. The viewer
does not revalidate the build or grant acceptance. Use the acceptance
command's exit status for automated gates.

For [saved compiler-generated assembly](../c-compiler/README.md#find-the-instructions-blocking-compiler-output),
run `o runtime-report INVENTORY --assembly`. Add `--source parse.c` to
isolate one input, or `--details` to list all source names and first failure
sites. Agents can use `o_cli` with
`{"command":"runtime-report","args":["INVENTORY","--assembly","--json"]}`.
Replace `INVENTORY` with the output directory from `inventory_generated.py`.
The original comparison status covers the full run even with a source filter.
The probes neither execute the generated assembly nor admit any program.

Add `--details` to either human or JSON output to inspect nonlocal control
when the compiler recorded it. The viewer reads the adjacent lowering report
only when its saved size and digest match. It checks the requested target,
capture digest, module totals and call counts. A changed or absent report
leaves these details unavailable. No paths from the report are executed.

`unresolved_before_linking` counts calls without a direct function identity
in the original modules. `relevant_calls` covers calls from affected modules
and calls from other modules to a candidate inside one. A candidate matches
the ordinary symbol and ABI rules. It does not establish compatibility with
a saved continuation. `calls_without_candidate` and
`symbols_without_candidate` identify remaining gaps in that smaller set.
The inventory includes verified bodies that failed later admission. Every
affected result retains `admitted: false` and remains outside the module set
used for linking.

For an original language runtime follow the [Lua recipe](../lua/README.md#check-the-original-source-on-three-targets).
Its [profile](lua.profile.json) records both the library and interpreter.
The archive checker currently handles fresh GNU short-name archives and
a byte-preserving index pass. A later rejection of symbol closure retains
verified body evidence. Only an independently rechecked, complete ordered
inventory can pass the body stage. Runtime acceptance still requires the
separate link, provider, artifact, execution and semantic gates.

### Inspect a frontend capture

Use the directory from `olangc --native-runtime-output frontend-diagnostic`
or its `source-recipe.json`. Keep the original directory structure, including
`capture/report.json` and `capture-reverification.json` when recorded.

```sh
o runtime-report RUN --frontend --details
ostadix-mcp-client --cli runtime-report RUN --frontend --json
```

Agents can call `o_cli` with
`{"command":"runtime-report","args":["RUN","--frontend","--json"]}`.
A zero exit status means the saved result was readable. Check
`reported_capture_complete` first. If it is false, read `stage` and `error`.
The `frontend` field can be null. A matching target and layout tell you
about observed LLVM units, which can include configure probes. Missing
required units can still block capture.

The viewer checks the saved digests against adjacent files. For a failed
capture it streams the report and displays the compiler's recorded counts.
For a verified capture it also recounts the saved units and compares their
IDs and profiles with the receipts. It never reruns the build or grants
runtime admission.

### Find a caller in a saved report

Use an exact function name. This example looks up Lua's protected call.

```sh
o runtime-report NEW_DIRECTORY --trace lua_pcallk
ostadix-mcp-client --compact --cli runtime-report NEW_DIRECTORY --trace lua_pcallk --json
```

An agent can send `o_cli` the arguments
`{"command":"runtime-report","args":["NEW_DIRECTORY","--trace","lua_pcallk","--json"]}`.
Each matching definition has a separate path under
`targets[].nonlocal_control.exposure.trace.paths`. Each step retains the
module, function index, symbol, source name when known and site coordinates.
An empty list means the inventory has no saved path from that name.
`trace_unavailable` reports missing path evidence, including older runs.
Neither result rules out a control transfer.

The compiler follows compatible direct calls backwards from definitions
and sites with local `returns_twice` effects. It retains the shortest chain
to an observation and breaks equal-length ties in caller site order. A
chain does not propagate that attribute to wrappers. Ambiguous bindings,
unresolved providers, aliases and indirect calls remain explicit. The
inspector checks decreasing distances, endpoints and bindings available
in the affected-module call table. The independent Lua checker rebuilds
the full graph from the original inventories and verified bodies.

With `--details` or `--trace SYMBOL`, the viewer also reports raw LLVM
`noreturn` promises when the saved units record them. Read
`targets[].raw_noreturn.counts` for separate declaration, definition, call
and invoke totals across the required saved lowering units. A declaration
can appear in more than one unit. A call counts only its own attribute.
A declaration on its callee does not add a second site.

`--trace` selects examples by exact function or callee name without changing
the totals. `matched` counts selected rows. Up to six examples include JSON
pointers into `record`, the saved coverage file pinned by `record_sha256`.
`omitted` counts the other matching rows. An incomplete lowering can yield
`available: false` with a reason. Runs without a saved signal, including
older runs, omit `raw_noreturn`. Neither case establishes a count of zero.

## Running the original chibicc profile

Use a clean checkout of revision `90d1f7f199cc55b13c7fdb5839d1409806633fdb`
from the [original compiler](https://github.com/rui314/chibicc.git).
Prepare the [pinned LLVM 22.1.6 tools](../c-compiler/README.md), GNU Make,
and the sibling `olangc` and `ocorec` executables. Start Python with the SDK's
library search path configured when required by the selected LLVM library.

    python3 -B -I tools/ocore-runtime/acceptance/check_runtime.py \
      tools/ocore-runtime/acceptance/chibicc.profile.json \
      --source-checkout /absolute/clean/chibicc \
      --tools /absolute/toolchain.json --output /absolute/new-results

Relative source and recipe locations resolve from the profile file. The
`--source-checkout` option overrides the checkout location, keeping the URL,
revision and recipe pins. The default chibicc checkout is `target/chibicc-source`
in this repository. Use the original Make graph without editing the source.

### Comparing two checkouts

For a byte comparison, keep the absolute upstream checkout fixed and use a
new output directory on each run. A second, deliberately relocated checkout
tests sensitivity to source paths. Record both runs. C programs can observe
the filename in an assertion message. Stripping debug sections alone cannot
remove a filename compiled into a string literal.

Pair targets by their exact profile IDs. Use each capture's unit ID to join
its source record to the independent checks in that run. Across runs, match
the relative upstream source path, source digest and build configuration.
Retain missing or ambiguous units as failures. Check the recorded sizes
and SHA-256 digests against the files before comparing original inputs,
serialized modules, independent verification reports and diagnostic objects
separately. Preserve the raw differences, including provenance and paths.

The [Linux checkout comparison](../validation/checkout-replay-20261231.json)
records the two character profiles, three targets and hosted controls.
Matching diagnostic objects leave the complete artifact, provider and
execution gates open.

### Toolchain pins

The toolchain JSON uses schema `ocore-original-runtime-toolchain-v1`, a `tools`
mapping from role to `{path,sha256}` with an optional `bytes` field, and an
`environment` mapping of strings. Use absolute file paths and lowercase SHA-256
digests. Pin these tools for the example.

* `olangc`, its sibling `ocorec`, and `llvm_library` select the actual compiler
  and LLVM parser.
* `inventory_helper` selects `tests/ocore_llvm_source_inventory.py`.
* `capture_verifier` selects `scripts/ocore_runtime_capture.py` matching the
  worker embedded in `olangc`. Without it capture admission stays UNVERIFIED.
* The RV64 frontend roles are `cc`, `cxx`, `nm` and `dis`. For x86-64 Linux SysV,
  use `cc_x86_64` and `cxx_x86_64` with `nm` and `dis` from the matching
  LLVM 22.1.6 distribution. Use resolved absolute tool paths. The AArch64
  build needs `cc_aarch64`, `cxx_aarch64` and a matching environment.
  The profile pins Linux AArch64 layout and the AAPCS64 target. Missing roles
  appear in the target results.
* For cross builds use the [Linux toolchain generator](../c-compiler/README.md#compare-three-linux-compiler-builds).
  Optional `clang_targets` entries are keyed by profile target ID. Each supplies
  canonical `sysroot` and `gcc_install_dir` paths, plus `march` and `mabi` together
  where required. The signed plain char experiment adds `plain_char: "signed"`.
  Pin `lld` as well. The runner derives the Clang triple from the profile and
  checks compile, replay and link arguments, including the actual LLD child.
  Ambient `OCORE_CLANG_TARGET_FLAGS` cannot override the selected profile.

## Reading the evidence

The checker compares the checkout's canonical O-core target registry with the
selected compiler's `--list-targets`. It retains obligations from either catalog
and the minimum matrix. Disagreements, missing runners and missing comparison
oracles prevent qualification. Matching declarations alone establish neither
the build identity nor functional equivalence.

Independent capture admission replays the original recipe, journal, checkout
and finalized inventory with `verify-report`. Recipe rules form a mandatory
minimum. Build-generated rules may add requirements. The checker retains
excluded host tools and probes as provenance and rejects evidence that assigns
them to the runtime.

After independent capture admission, `original_source_and_build` checks the
worker and arguments, the ordered recipe commands, directories, time intervals,
exit codes and retained logs. It joins selected units to their recorded
producers, pinned tools, frontend triples, data layouts and reference outputs.
A later lowering failure leaves this evidence available. The check does not
certify the entire build environment or establish provider closure.

For each required unit the checker inventories the original LLVM input.
It verifies that the exact file consumed by `olangc` has the captured bytes,
the correct position in the full unit inventory, and matching compiler,
parser, target and verification records. It uses that same path for the fresh
import because LLVM can use the input path as the module identifier. The
comparison includes every typed field, including the module name. Independent
verification and diagnostic object emission follow a successful comparison.

`observed_reference_link_inputs` checks direct source objects separately for
each reference output. It reads the linker's retained dependency rule, compares
its output and ordered inputs including duplicates, and joins source producers
to their captured LLVM units. External provider indices refer to the recorded
linker input list. Nested links and ambiguous archive membership remain
unverified.

`observed_reference_output_roles` checks how the original build used those
inputs. In the supported Linux profile a library must match its complete
static archive. A program must match the output of its declared linker and
driver. The checker reads the pinned ELF64 file and verifies the target ABI,
interpreter, executable entry mapping, dynamic table and PIE flag. It records
the ordered `DT_NEEDED` names, direct and extracted units, and unused archive
members separately. This stage does not execute the file.

For each program, `observed_reference_dynamic_inputs` matches the
interpreter and follows `DT_NEEDED` in order through the ELF shared
objects captured by that same link. It matches names against `DT_SONAME`
and checks the snapshots, target ABI and load mappings. A missing name
or competing identities for one name fail the check. Each object is
expanded once, even for cycles. Repeated edges and all zero-based
positions in the original linker input list remain visible.

In the stage evidence, `programs[].reached` lists these matches and
`other_shared_inputs` lists the remaining shared objects from that
link. A shared library such as libc can carry its own `PT_INTERP`.
The walk records that field separately and starts with the program's
interpreter. It does not run the loader or predict its search paths.
See the [three-target comparison](../validation/dynamic-inputs-20261231.json)
with GNU readelf.

Use `o runtime-report RUN --details` to see each program's interpreter,
ordered dependencies and shared input positions. The equivalent MCP
call is `o_cli` with
`{"command":"runtime-report","args":["RUN","--details","--json"]}`.
Read `targets[].reference_dynamic_inputs` when the stage succeeded.
These names and positions come from the saved report. This view does
not open provider files or verify how a loader would resolve the names.

The broader `original_program_graph` gate still requires transitive provider
evidence. For example, a program can take a helper from an external static
archive without naming that archive in `DT_NEEDED`. The original output
roles alone cannot establish a complete artifact produced by `olangc`.

`observed_reference_archive_inputs` follows the original executable's
linker map. In each program, `archives` lists external archive identities,
all linker input positions and member counts. The checker compares the
ordered member names, sizes and hashes against the capture, including
repeated inputs and unused members. It accepts regular GNU archives with
short names or a filename table. Thin archives remain unsupported.

The same `--details` command shows external archives. Repeated inputs
count once per linker position. The text view shows the first eight
reasons per program. For the full list, use `--details --json` and
read `targets[].reference_archive_inputs[].selections`. Each reason
identifies the requesting object, symbol, archive and selected member.
A link with only source archive extractions can have external archives
and zero external selections. See
[the measured profiles](../validation/runtime-feedback-20261231.json)
for examples.

Read `selections` for external objects the linker reported extracting.
Positions are zero-based. Each record names the requesting object and
symbol and preserves the trace position, provider position, member
ordinal, payload offset, size and SHA-256. A nested request can precede
its parent in LLD output. The checker follows the reasons back to the
original inputs and uses the pinned `llvm-nm` to check each requesting
object and selected definition. The saved `inspected` records retain
the symbol lists and command output identities.

In the [three-target comparison](../validation/external-members-20261231.json),
the original chibicc links take `atexit` from `libc_nonshared.a`.
AArch64 and RV64GC also use conversion helpers from `libgcc.a`. These
are compiled archive members. Their original source builds, ABI checks
and O-core imports remain separate work. The check covers the map's
reported reasons. It cannot establish that the map lists every required
provider. Ambiguous archive or member choices, and mixed source and
external extraction without a joint selection proof, remain unverified.

For a source archive, `original_archive_membership` first checks all member
bytes and their original producer actions, including unused members. The
reference link check can then reconstruct selection for one ordinary archive
following direct objects in a supported Clang ELF PIE link. It reads the
invocation-bound GNU ld map or LLD `--why-extract` table, checks the output
and input files, and runs the pinned LLVM symbol reader on each original
object. Starting at the direct inputs, it follows undefined references to
unique strong definitions. The resulting member set must agree exactly
with the recorded extraction reasons. Each reason must be reachable from a
direct input and name a symbol the requester needs and the member defines.

In the observed link evidence, `inputs` contains the direct objects.
`source_archives` separates selected and unselected units in archive order.
The `reasons` array preserves the original trace order. With LLD a reason
can precede its requester. Neither ordering describes the final layout.
Every unit remains required for the complete library and source checks.
Unsupported bindings, repeated source archives and conflicting traces
leave verification open. System archives stay external, including empty
archives whose entire contents are the eight-byte archive signature.

For native delivery the runner requests `--native-runtime-output obj` from
`olangc`. Verified IR and OIR profiles still request IR from this source
pipeline. The original invocation, capture request and lowering receipt must
agree with the selected profile.

On supported direct links, `coverage.json` contains an `object_routing` record.
Each original linker occurrence has its own ordinal, original input and
retained snapshot. An owned occurrence also names its producer, LLVM unit
and emitted `module.o`. Repeated external provider occurrences remain distinct.
An `object_routing_issue` reports a failed reconstruction. Nested links and
implementation objects extracted from archives still need separate support.

The `ordered_olangc_object_inputs` stage independently joins those inputs to the
admitted reference build and compares every emitted object with the fresh
readmission object byte for byte. The `emitted_object_symbol_inventory` stage
uses the selected LLVM symbol reader on those objects. It retains definitions,
undefined names and generated floating-point helpers per object. The set of
names absent from a program's exports describes work for provider resolution.
Symbol names alone cannot determine binding, visibility, symbol versions or
which archive members the final link uses.

Full acceptance requires verified provider and symbol closure, a complete
`olangc` artifact, declared resources, and reference versus owned behavior
on every applicable ISA. A successful capture, verified module set, diagnostic
object or manually linked fixture cannot satisfy these gates. Compiler-body
lowering and generated-program routing have separate requirements. JIT
generation, publication and invalidation each need explicit evidence.

## Finding the original sources for unresolved providers

On a Debian or Ubuntu capture host with `/usr/bin/dpkg-query`, set `CAPTURE`
to the selected target's `source-product/capture/report.json`. Use fresh output
paths and the same installed provider files that the linker used.

    python3 -I -B tools/ocore-runtime/dpkg_provider_catalog.py \
      --report "$CAPTURE" --output packages.json
    python3 -I -B tools/ocore-runtime/provider_sources.py \
      --report "$CAPTURE" --package-catalog packages.json \
      --source-metadata Sources --source-archives archives \
      --source-index-provenance index-receipt.json --output candidates.json

For each reported archive member, `archive_member_matches_recorded` compares
the index, name, size and digest with an independent reading of the retained
archive. A match records `archive_member_data_offset`. With complete local source
files the candidate's `debian_source_inputs` binds the descriptor and ordered
archives to the selected package and version. The capture worker retains
matching detached `.asc` inputs as pinned bytes without extracting them. The
signature remains unverified.

The catalog checks the current file before and after the package lookup.
It records exact binary and source versions and leaves ambiguous ownership,
changed files and unowned build roots in `gaps`. The second command checks
each distinct retained copy against its original provider and preserves
repeated archive members and the input report pointer for every occurrence.
Both commands can take repeated `--report` arguments. They exit successfully
when they write a diagnostic report, even when gaps remain.

Use an authenticated Deb822 source index for the exact installed versions.
Place the files named in its `Checksums-Sha256` records in `archives`.
The [source candidate contract](../dependencies/README.md) describes the
index provenance and optional inputs. Matching files identify sources to
build. They do not establish which source produced a linked object or satisfy
the O-core provider gate.
