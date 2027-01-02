# ostadix-mcp (Rust-only)

Stdio and Streamable HTTP MCP server for **Ostadix-lang / O-lang**. Supply a complete `.O`
computation to `o_execute`, or pass an existing program/project path. The
24-tool surface also supports non-code claims, Lean 4 proof verification, toolchain discovery,
task guides, full native command arguments, and concurrent or interactive jobs.
The server supplies an **absolute** `O_BACKENDS_DIR`, so relative `backends`
and bare `$O_BACKENDS_DIR` splice mistakes do not break runs.

For a smaller editor/MCP installation, use `./setup.sh --runtime-only --verify`.
The [onboarding guide](../../docs/MCP_RUNTIME_ONBOARDING.md) covers exact runtime
provenance, platform-specific bundles, and the opt-in watcher resource contract.

## URL connectors

Run `ostadix-mcp --transport http --token-file /path/to/token` to serve the same
24 tools at `http://127.0.0.1:8787/mcp`. Clients send `Authorization: Bearer TOKEN`.
Use `--bind` to select the listener and `--allowed-host` for your public HTTPS
hostname. Explicit `--allow-unauthenticated` supports an authentication gateway
or clients using no authentication. This endpoint grants the same execution
capabilities as stdio to its clients.

The [portable deployment guide](../../deployment/mcp/README.md) includes the
locked build, real protocol smoke test, TLS proxy, Linux/macOS services, Windows
WSL2 path, manual upgrades, rollback, and optional daily updates. Client support
for OAuth and custom headers varies. Enable native OAuth with
`--oauth-public-url https://your-host/mcp` and an absolute persistent
`--oauth-state-dir`, together with the owner token. It supports dynamic client
registration, S256 PKCE, browser consent, and rotating refresh tokens. The
[client guide](../../deployment/mcp/CLIENTS.md) covers hosted chat apps and
CLI/IDE clients; static bearer and explicit no-auth modes remain available.

HTTP negotiates the initialized MCP lifecycle through `2025-11-25`; it does not
advertise sessionless protocol support. Use the negotiated session ID and protocol
version on subsequent requests. Intent handles belong to a single session.
Authenticated jobs belong to the OAuth grant or static bearer owner on this
server. Clients sharing the same owner token can list, read, write and cancel
each other's jobs. Give separate clients separate OAuth grants for isolation.
A new session under the same grant can recover a job by ID after DELETE,
inactivity expiry or token refresh. Cancel work explicitly with `o_job_cancel`.
Revocation or grant expiry triggers cleanup on the next five-second check.
Unauthenticated HTTP jobs end with their session. Inactivity expiry defaults
to disabled and can be enabled with `--session-timeout-secs`.
Server shutdown or upgrade cancels jobs and invalidates sessions. `/healthz`
is a public liveness response without environment details. Browser origins are
denied unless listed by repeatable `--allowed-origin`; non-browser clients
without Origin headers remain supported. `--max-request-bytes` defaults to
16 MiB and can be increased for larger inline programs. No graph-size limit is
introduced by this transport.

## Tools

| Tool | Purpose |
|------|---------|
| `o_execute` | Primary source-or-path computation interface: execute, parse-only check, static plan, or compile; automatic same-intent gating for ordinary O with `mode: admitted`, native project placement, structured runtime output and job evidence |
| `o_operation` | Typed marked-operation lifecycle: describe, realizations, plan, explain, run, observe, replan; native JSON reports and retained job evidence, with execution only for explicit `action: run` |
| `o_capabilities` | Search the command catalog, resolved executable availability, documentation paths, and related guide topics; optional `query` filters the inventory |
| `o_guide` | Read the same task guide as human `o guide`; `topic` defaults to the overview, with start/operations/runtime/returns/compiler/reports/jobs/projects/mesh/core/live/capacity/device/agents guidance |
| `o_lean_check` | Elaborate and type-check one complete Lean 4 module or existing file with a real `lean` executable; return exact source and toolchain identities without claiming proof verification |
| `o_lean_verify` | Require named declarations to elaborate and pass Lean kernel checking, inspect each with `#print axioms`, reject `sorryAx` and disallowed dependencies, and return per-declaration evidence |
| `o_claim` | Judge one non-code conclusion. `statement_verified` is true only when `formal` succeeds and the statement is exactly Lean's proposition. A paraphrase stays unverified. `citation` accepts only an exact excerpt and does not verify the statement. A bare statement stays `unproved` |
| `o_cli` | Invoke a catalog command with its complete literal `args` array, optional cwd/env/stdin, timeout, background execution, and PTY |
| `o_eval` | Evaluate inline `.O` through the installed interpreter, with per-call cwd/env/interpreter arguments and optional background execution or PTY |
| `o_job_list` | List jobs for this HTTP owner or local session without waiting for running work |
| `o_job_status` | Inspect a managed job's state, exit status, log sizes, input state, and process cleanup evidence |
| `o_job_read` | Read stdout or stderr by byte offset with a bounded page and continuation cursor |
| `o_job_write` | Send input to a running job and optionally close its input |
| `o_job_cancel` | Cancel one job and clean up its Unix process session, including nested process groups |
| `o_env` | Report roots, tools, shim/runtime inventory, and structured identity of the actual process, compiled source, resolved checkout, and client configuration metadata |
| `o_runtimes` | Report executable discovery and catalog value capabilities for every canonical backend and supported alternative runtime set |
| `o_doctor` | Inventory and structured runtime provenance; execution requires the explicit bounded check parameter |
| `o_smoke` | Runs a private fixed Python `1 + 1` fixture through `O` with the resolved backends — expects `2`; independent of the public polyglot greeting |
| `o_analyze_intent` | Nonexecutingly compute a stable execution intent and return a bounded, expiring, one-use opaque handle |
| `o_execute_intent` | Consume that handle and require `O` to recompute the same source and execution-intent digests before fresh Graph V2/Evidence and Admission V6 dispatch |
| `o_run` | Structured unified operation: accept exactly one complete `.O` `source` or existing `path`. Default `mode=execute` routes work through the unified project-aware front door and returns decoded value/project results. `mode=check` returns the non-executing unified static plan/graph validation and never contacts a node or mesh. Optional `route` resolves genuinely ambiguous projects. `placement=node` submits the complete document to one selected hosted node. `placement=project_mesh` requires authenticated project-route mesh execution with local fallback disabled; neither placement splits an ordinary OIR graph. |
| `o_olangc` | `olangc` with `--shim-dir`; relative input/output resolves against the repository root. `materialize_only` admits ordinary binary/WASM inputs, requires a new contained destination below the server cwd, rejects traversal/existing targets, and invokes neither Cargo nor output publication. |
| `o_search_run` | Run one strict leaf name from `<work>/search`, or bundled `examples/` when no external work tree exists; reject traversal and symlink escape |
| `o_information_inspect` | Fixed, bounded `o-info head` inspection of one existing local Information V1 root; returns sanitized IDs/count, no state path or authority, and makes no logical/content/inode/mode/mtime change (atime untested) |

## Lean 4 reasoning and proof verification

`o_lean_check` and `o_lean_verify` locate `lean` on the MCP server's PATH.
`OSTADIX_LEAN` can specify an absolute path. `OSTADIX_LEAN_VERSION` selects
an exact release and defaults to the installer pin of `4.24.0`. For example,
set it to `4.37.1` together with the corresponding installed compiler.
On a standard elan installation the server selects the pinned binary directly
and skips automatic downloads and project channel overrides. It checks
`lean --version` before elaboration. Evidence records the executable, pin,
reported version and source digest. Infrastructure failures include an
`error_class` for missing, mismatched, slow or broken toolchains. A timeout
returns up to 4 KiB of stderr. With no positive deadline, the version probe
has 30 seconds and elaboration is unlimited. Source is limited to 1 MiB.

A check accepts exactly one complete `source` or existing `path`, with optional
`cwd` for imports:

```json
{"source":"theorem two_eq_two : 2 = 2 := rfl"}
```

Successful `o_lean_check` means Lean elaborated and type-checked the module. It
does not identify which declarations are proved or audit their assumptions.
For a proof claim, name every declaration explicitly through `o_lean_verify`:

```json
{
  "source": "theorem and_commutes (p q : Prop) : p ∧ q → q ∧ p := by\n  intro h\n  exact ⟨h.right, h.left⟩",
  "declarations": ["and_commutes"],
  "allowed_axioms": []
}
```

Verification runs Lean with `--trust=0 --json`, appends bounded `#print axioms`
commands to a private source snapshot, and requires exactly one structured
report for every requested declaration. Non-JSON compiler output and duplicate
or mismatched reports are rejected rather than interpreted as proof. The
default allowlist contains `propext`, `Classical.choice`, and `Quot.sound`;
`allowed_axioms: []` requires axiom-free proofs. Any `sorryAx` dependency is
always rejected, even if a caller includes it in the allowlist. Unknown or
malformed reports, compiler errors, timeouts, and disallowed dependencies fail
closed. The result separates `checked` from `verified` and reports each
declaration's actual and disallowed axioms.

This is a fail-closed verification primitive for formalizable reasoning, not a
proof that an English statement was formalized correctly or that every agent
inference is logical. MCP clients should require `o_lean_verify` before calling
a formal claim proved and retain `unproved` as the state after rejection or an
unavailable checker. Lean compilation is not a sandbox: imported modules and
compiler plugins retain the MCP process's authority.

## Non-code claims

`o_claim` is the gate for a conclusion that is not an O program. `mode: formal`
runs the same check as `o_lean_verify` and can return `verified` only for the
named declarations. `statement_verified` is true only when that check succeeds
and `statement` is exactly the proposition Lean reports for those declarations,
joined by newlines when there are several. A paraphrase stays unverified.
`mode: citation` returns `cited` only when the server reads a regular file and
finds the exact `excerpt`; that does not verify the statement. A statement
with no mode stays `unproved`. Repeat the returned status and do not upgrade it.

## Agent workflow

Start with `o_guide` and `{"topic":"start"}`, or read `ostadix://guide/start`.
To get a runnable first example, call `o_capabilities` with `{"query":"hello"}`.
Pass the `start` recipe's `mcp.arguments` to `o_execute`. It checks O syntax.
Inspect `result.source_structure.backend_syntax_checks` for backend diagnostics.
A successful O parse can carry a `backend_syntax_warning`. After resolving
any errors, use `"action":"plan"` for static inspection or `"action":"execute"`
to run the example. Search terms can occur in any order, as in
`{"query":"compile wasm"}` or `{"query":"runtime compiler"}`.

For saved runtime and compiler results, read `o_guide` with
`{"topic":"reports"}` or `ostadix://guide/reports`. Try `o_capabilities`
with `{"query":"Lua trace"}` or `{"query":"divide faults"}`. Replace the
recipe's path placeholder with an existing file or directory on the server
and pass its `mcp.arguments` to `o_cli`. Check `exit_code` first. A successful
read can show a RED run or a failed comparison. See the
[report modes](../../tools/ocore-runtime/acceptance/README.md#inspect-saved-results).

When `o_execute` rejects a field combination before dispatch, the response
includes `code: "invalid_request"`, `dispatched: false`, and a read-only guide
in `follow_up`. A missing or duplicate input also returns a parse-only
`example`. Each suggestion has a `tool` and a ready-to-send `arguments` object.
For an unknown action string, inspect `allowed` and the optional `repair`.
For example, `"action":"run"` suggests `"set":{"action":"execute"}`.
Review the effect, remove fields named in `repair.remove`, and apply
`repair.set` only if you intend to submit a new request. The suggested
`follow_up` opens a guide without running code. Invalid JSON types
can still fail at the protocol boundary before action validation.

A missing response or interrupted remote job has an unknown outcome. Preserve
the original receipt and avoid resubmission.

For a running job, use the returned `o_job_status` call. Terminal status suggests
initial reads of nonempty streams. If you already started reading, keep the
cursor for each stream. Follow the `o_job_read` continuation with its exact
`next_offset`, encoding and page size. Use `encoding: "base64"` to reconstruct
exact bytes. An active producer can append more output after `eof: true`.
Finish a stream when both `complete` and `eof` are true. Use `limit` or its
alias `limit_bytes` once per call. Unknown read arguments are rejected.

For paired terminal and MCP examples, call
`o_guide` with `{"topic":"operations"}`. Human `o capabilities` and
`o guide` compile the same catalog, recipes, and guide topics as MCP discovery.
Human `o tool COMMAND [ARGS...]` uses the same catalog resolver as `o_cli`,
so supported scripts and every native command are reachable from either interface.

`o_operation` accepts a marked-project `path` and an `action`: `describe`
(default), `realizations`, `plan`, `explain`, `run`, `observe`, or `replan`.
Only explicit `run` dispatches. All actions invoke the native CLI; its JSON
report remains unchanged under `result`, beside managed job status and logs.
Save `result.run_id` from execution and pass it as `run` when observing or
replanning. `without_targets` is required for replan, which never dispatches.
Plan/explain/run enforce the project marker inside the native invocation.
Invalid field combinations are rejected before starting a job. Background
actions use the existing `o_job_*` lifecycle; reports exceeding the inline
projection remain complete in logs with an explicit retrieval pointer.

Call `o_execute` with one complete program:

```json
{"source":"python^( __oval_result__ = 6 * 7 )_python"}
```

Exactly one `source` or `path` is required. `path` can identify an existing
ordinary program, linked project bundle, or project directory. `cwd` preserves
relative filesystem context. `action` defaults to `execute`; `check` parses
ordinary O without backend execution, `plan` performs static inspection, and
`compile` requests compiler output. Parse success does not prove grounding,
backend health, or execution admission.

For ordinary O, `mode: "admitted"` performs intent analysis internally and
requires the runtime to recompute both source and intent before fresh native
admission. The existing explicit one-use intent tools remain available.
The single-call interface does not reserve a global intent handle or impose a
new worker limit. Default `mode: "direct"` preserves native execution rules.
Projects use their native project admission contract; `mode: "admitted"`
selects strict project HGraph execution locally and retains strict mesh
admission remotely. It does not claim the ordinary source/intent digest gate,
which the compiler does not support for projects.

Placement retains the runtime's current boundary:

| Input | `auto` (default) | `local` | `mesh-required` |
|---|---|---|---|
| Ordinary O | Local HGraph | Local HGraph | Rejected before execution |
| Project directory or linked bundle | Native mesh-prefer | Native local execution | Native required remote placement |

Marked operation directories are recognized through native read-only operation
inspection. Under `auto`, their own planner selects execution and placement;
the MCP does not override that planner with mesh flags. Explicit placement
requests remain subject to native validation. Admitted operation execution
reports its native operation-planner contract separately.

Linked bundle source is recognized and routed through the project runtime;
evaluating its inert container as an ordinary O value would not execute the
project. Native route, operation, authority, and placement checks remain
decisive. Set `route` to select a project route or route-set for execution,
planning, or IR/DOT output. Marked operation projects choose their own route
and reject external route overrides. Compiled project binaries select routes
at runtime, so binary/Wasm compilation rejects `route`. Bundle classification
uses the same dependency-free predicate as the native project frontdoor.
This interface does not add arbitrary remote partitioning of ordinary O.

### Returning values from inside a Python expression

Start with `o_guide(topic="returns")` or the MCP resource
`ostadix://guide/returns`. In `o_capabilities(query="returns")`, find the
`returns-v1` recipe and submit its `mcp.arguments` to `o_execute` on the
intended target. Require `result.ok` and a typed list of integers
`[14, 7, 7]`. A server can have the new guide and still resolve an older
evaluator, compiler or shim. Probe again after changing targets or versions.

```text
# ostadix: returns-v1
O^(
  let total = python^(
    value = $[distance]^(3 + 4)^$[distance]
    $^{2 * $[copy]^{value}_$}_$
  )_python
  python^([$total, $distance, $copy])_python
)_O
```

Prefer `$[distance]^(expr)^$[distance]`. The matching names bracket the
value saved for later O siblings. The compact `$[copy]^{value}_$` follows
the same rule. The anonymous `$^{expr}_$` chooses the block result.
Each reached expression runs once and passes its original object to
the enclosing expression. Capture takes a snapshot and execution continues.
The last completed write wins. A skipped named destination binds O null.
A skipped anonymous expression leaves the ordinary result in place.

Put the header on line one of the full source. Use fresh Python blocks in
a document or O sequence. Keep captures out of assignment targets, formatted
strings, raw code splices and indexed sessions. Compute nested language
blocks separately only if they should run unconditionally. Use plain data
and at most 64 distinct names per block. An explicit `__oval_result__`
conflicts with a reached anonymous capture. Return the fields you need in a
final expression. MCP reports the document result.

If the probe fails, return a pair from an ordinary Python block and unpack
it in the next block. If a job with side effects has already started, check
its retained evidence before any retry. A failed capture cannot undo guest
side effects.

To check a local build, run the following from the repository root. The
test stages the selected binaries in a temporary catalog, checks discovery,
and runs the same example through ordinary and admitted execution.

```sh
python3 scripts/smoke_ostadix_returns.py --mcp /path/to/ostadix-mcp \
  --evaluator /path/to/O --compiler /path/to/olangc
```

### Complete-document execution on a selected node

```json
{"source":"python^( __oval_result__ = 6 * 7 )_python","node":"my-node"}
```

`node` submits the complete ordinary document through native `octl node run`.
It requires an already available, authenticated peer and never starts a node,
falls back locally, or automatically retries an ambiguous result. This mode
uses native hosted V1 admission; it rejects local `mode: "admitted"`, explicit
`placement`, `workers`, application `stdin`, and project `route`. Use project
mesh for lifted projects. Per-call `env` and `cwd` configure the local client
and its peer configuration; they do not configure the remote workspace.

The foreground response preserves the native digest-bound receipt in `result`
and its typed OValue in `value`, including native failure receipts. The receipt
is transported over mutual TLS; it is not a signed V2 session receipt. Process
status and retained logs remain separate evidence. Background calls return a
managed client job; retrieve the final receipt with `o_job_read`.

Cancelling or timing out that job stops the local client. Remote effects may
continue, and completion is unknown until a receipt is obtained. The native
publication deadline suppresses late results rather than cancelling effects.
`timeout_secs` also sets native IO and publication deadlines, capped at 3,600
and 86,400 seconds respectively. Omitted or zero preserves native 60-second IO
and 300-second publication deadlines; zero disables only the local supervisor
deadline. Hosted V1 retains its native 1 MiB source and 768 KiB canonical-CBOR
outcome bounds. These protocol limits do not apply to ordinary local O source.

### Results and artifacts

`o_run` buffers a complete structured native response, capped at 4 MiB stdout
and 256 KiB stderr. Overflow, timeout, and cancellation terminate its local
process session, including nested backend process groups; runner failures report incomplete output without replay. Its
`mode: "check"` validates the static plan/graph, while `o_execute`'s
`action: "check"` performs parse-only validation. Selected-node cancellation
stops the local client and cannot promise cancellation of remote effects.
The managed `o_execute`, `o_cli`, and `o_eval` interfaces below spool output
in full and limit only previews and inline result projection.

Ordinary execute/check results project the existing `O --json` object into
`result`; project results retain their native summary/run references.
Foreground project execution also inspects the exact returned run ID and
provides the verified record and decoded value when available. A failed or
oversized record lookup is reported separately from execution status.
Process status, stdout/stderr logs and cleanup evidence remain available. Plans,
compiler output, native receipts, and successful execution are distinct.
There is no synthetic receipt claiming more than the invoked runtime reports.

Successful native `O --json` execution also returns `execution_evidence` with
identities read from the actual last V6 admission and the typed result's content
identity. The submitted source digest is taken before shebang removal; a separate
parsed-source digest identifies the bytes parsed. A verified source/intent gate
is reported only when the native required-digest checks ran. These descriptive
identities are not signed caller receipts, and absent graph admission stays null.

Primary `o_execute` observes MCP cancellation notifications and awaits its
managed job's native process cleanup before returning. Linux and Android use
`/proc` to enumerate the owned session, including nested backend process groups.
A subprocess that creates a separate session remains outside this boundary.
Run `python3 scripts/check_lifted_mcp_lifecycle.py` for actual transport
cancellation, deadline, single-dispatch failure, and recovery evidence. The test
writes a fresh evidence file and accepts an explicit `--evidence-output` path.
Inline result projection is bounded to 1 MiB. Larger results remain in full
through `o_job_read`; `result_retrieval` identifies the log and cursor. This
limits response size without limiting execution or discarding program output.

For source input, ordinary direct execution/check use `O --eval` when the
source fits the operating system's argument budget. Larger input, the compiler,
and the same-intent gate use a private source snapshot. The MCP retains it
through job completion. The caller supplies source text and
does not manage that file. Relative outputs resolve against `cwd`.
`compile` supports `ir`/`dot` as textual compiler output and `binary`/`wasm`
with an explicit `output` path, for ordinary programs and supported projects.
Wasm output follows the native compiler's `.wasm` extension normalization.
The native compiler ignores output paths for
IR/DOT, so this interface rejects that combination. Native `script` executes
code; use `execute` or the explicit expert compiler interface for it.

Use `o_capabilities` and `o_guide` for expert discovery, and `o_env`,
`o_runtimes`, and `o_doctor` for installation diagnostics. The catalog covers the shipped Cargo
binaries and supported dispatch/script entry points, including interpreter,
compiler, project linking, O-core, mesh/node operations, Live-World, O-Git,
kernel/capacity tooling, notebook, language server, and build/release helpers.
Filter it by task or command name to keep discovery output focused.
MCP resource clients can read the same catalog at `ostadix://capabilities`
and guides at `ostadix://guide/{topic}`; `resources/list` enumerates them.

Catalog `available` means the executable or script interpreter was located.
It does not establish that every dependency, backend, target, node, device, or
requested operation works. `runtime_readiness_verified` and
`installed_help_verified` make that boundary explicit. Use the reported
`help_args` where present to inspect the selected executable's own interface;
some service entry points do not support a conventional help invocation.
The catalog is compiled from the source version shipped with this MCP; it can
differ from separately installed CLI binaries until they are rebuilt together.

The direct command gateway preserves all CLI options. For example:

```json
{"command":"olangc","args":["/project/main.O","--target","dot","--shim-dir","/absolute/backends"],"cwd":"/project"}
```

Pass a catalog command identifier such as `O`, `o`, `olangc`, `o-link`, `octl`,
or `ocorec` as `command`. The gateway resolves its executable and supplies the
argument vector without shell interpolation. `args` contains individual
arguments; shell operators, quoting, glob expansion, and variable substitution
are not a command language. Use `env` for per-process environment values and
`cwd` for the working directory. Environment changes do not modify the MCP
server's environment or other jobs. All CLI flags remain subject to the
selected tool's actual parsing and runtime admission rules.

Inline programs avoid temporary-source bookkeeping:

```json
{"source":"python^(\n__oval_result__ = 1 + 1\n)_python","cwd":"/project"}
```

`o_eval` still executes ordinary O syntax and its selected backend. `$IDENT`
inside an O source is a splice, including when the source is a JSON string;
pass environment values through `env`, and let the hosted language read them.
Use `o_execute` with `mode: "admitted"` for automatic source/intent binding,
or the original `o_analyze_intent` / `o_execute_intent` pair when analysis and
execution must be separate calls.

## Long-running and interactive jobs

Local execution has no default time limit. Omitting `timeout_secs`, setting it
to `null`, or using `0` leaves foreground and background work unbounded across
`o_execute`, `o_cli`, `o_eval`, `o_operation`, `o_run`, `o_olangc`,
`o_analyze_intent`, `o_execute_intent`, `o_search_run`, `o_lean_check`, and
`o_lean_verify`. Formal `o_claim` verification uses the same unlimited
compiler wait. A positive value opts into a deadline. Rust backend steps and the Python reference shim adapter also
run without a deadline unless one is explicitly configured. Heartbeat warnings
report stalled work without imposing a time limit. Cancellation remains
available; it does not depend on a deadline.

Diagnostic probes, bounded read-only inspection, one-use
handle expiry, and remote-node protocol deadlines retain their own contracts.
External MCP clients and providers can also impose limits outside this server.

Timing is informational. Clients that request MCP progress receive a running
elapsed-time counter; an explicit positive `timeout_secs` also displays an
approximate countdown on the request clock. Without a deadline the message
says `no request timeout`. This measures request time, including admission
and analysis, and does not estimate work
completion or declare a process hung. Clients without progress-notification
support can inspect managed jobs with `o_job_status` or `o_job_list`:
`elapsed_ms` increases while running and freezes at completion, and
`remaining_ms` is null when unlimited or counts down to zero for an explicit
process deadline. These fields never introduce a deadline or cancel a run.

Binary and WASM builds through `o_execute` or `o_olangc` return a managed
job by default. Set `background: false` to wait inline. IR, DOT, materialization
and direct CLI calls still wait by default. Use a writable absolute output
path or set a writable `cwd` with `o_execute` on read-only releases.
Other long calls can opt into `background: true`. Admitted execution finishes
its analysis before returning the job. A running job only confirms launch.
Check `o_job_status` for completion, exit code and cleanup, then retrieve
the output with `o_job_read`. Missing spool files leave the status and
cleanup receipt accessible. An unknown ID does not establish completion or
cleanup. Check the original owner and server before repeating the operation.

For example, an O REPL can be started with:

```json
{"command":"O","args":["--repl","/absolute/backends"],"background":true,"pty":true}
```

Use its returned `job_id` with `o_job_write` to send a line, `o_job_read` to
inspect output, and `o_job_status` to inspect progress. `close: true` closes
pipe input. PTY input closure sends terminal EOF characters; programs using
raw terminal input may interpret those characters themselves. PTYs combine
stdout and stderr into the stdout log. Input writes have a 30-second default
timeout covering both input-lock waiting and transmission; `timeout_secs: 0`
explicitly permits an unbounded write. A write timeout reports the accepted
byte count and whether EOF delivery is uncertain.

Managed Unix jobs start in a fresh operating-system process session.
`o_job_cancel` stops that session's processes, including backend-owned nested
process groups; a subprocess that explicitly creates another session is
outside this boundary. Cleanup evidence reports the scan, signaling, child
reaping, and completed log drainage. Normal successful completion preserves
the native command's daemon-start behavior.

Foreground calls return a job result with bounded stdout/stderr previews and
retained log locations. Nonzero exit, timeout, and cancellation are MCP tool
errors with job/exit evidence. New tools provide the same JSON object as both
`structuredContent` and text so clients supporting either representation can
read it. The compatibility text tools retain their text contracts. `o_run` returns
structured native output and a text representation of the same object.

`o_job_read` accepts `stream: "stdout" | "stderr"`, `offset`, and `limit`.
Advance using `next_offset`; offsets and `bytes_read` count bytes, while `text`
uses UTF-8 replacement decoding by default. Select `encoding: "base64"` for
lossless bytes in the `data` field, including split multibyte characters.
The full log artifact is also available. `eof` means the current end of
the log; check job state or `complete` to distinguish a running job from a
finished one. Logs are written to disk to avoid retaining unlimited process
output in the server heap.

## Agents with short-lived function wrappers

Agents that start a new function process for every tool call can use
[`scripts/ostadix_mcp_client.py`](../../scripts/ostadix_mcp_client.py). It keeps
one stdio MCP session behind a private local Unix socket so a background job
created by one invocation remains available to later invocations:

```bash
python3 scripts/ostadix_mcp_client.py --list-tools
python3 scripts/ostadix_mcp_client.py o_eval '{"source":"python^( __oval_result__ = 2 )_python","background":true}'
python3 scripts/ostadix_mcp_client.py o_job_list '{}'
python3 scripts/ostadix_mcp_client.py --status
python3 scripts/ostadix_mcp_client.py --stop
```

### Find a workflow from a shell

To read a guide or find commands, use one shortcut per invocation.
Quote a search phrase so it reaches the server as one query.

| Shell | MCP tool | Arguments |
|---|---|---|
| `ostadix-mcp-client --compact --guide start` | `o_guide` | `{"topic":"start"}` |
| `ostadix-mcp-client --compact --guide reports` | `o_guide` | `{"topic":"reports"}` |
| `ostadix-mcp-client --compact --find "runtime report"` | `o_capabilities` | `{"query":"runtime report"}` |

Read `structuredContent.guide` for the instructions or
`structuredContent.recipes` for paired shell and MCP examples.
Discovery never runs a recipe. The server's catalog reflects its own build.
If you connect to an older server, check `structuredContent.guide_topics`
in the search results for the topics it offers.

### Compare CLI and MCP catalogs

If `o guide musl` works but the MCP server rejects `musl`, compare the
workflow names, command IDs and recipe IDs each side advertises.

```sh
o capabilities --json | ostadix-mcp-client --compare-catalog
```

The client calls `o_capabilities` once on the local bridge. For a remote
agent, call `o_capabilities` with `{}` in its session and save the tool result
or its `structuredContent` object as `server.json`. Compare offline with the
checkout script if the installed client lacks this option.

```sh
o capabilities --json | python3 scripts/ostadix_mcp_client.py --compare-catalog server.json
```

Use unfiltered results on both sides. The client rejects catalogs that
declare a search filter. Older builds do not report whether a query was
used. A false `unfiltered_declared.cli` or `unfiltered_declared.mcp` means
the corresponding input needs a manual check for filtering.

A successful
comparison exits zero even when names differ. Read `structuredContent.same_names`
and check `cli_only` and `mcp_only` in that object. For example, if `musl` is
in `cli_only.guide_topics`, read it with `o guide musl`. For a command in
`mcp_only.commands`, search with `o_capabilities` using its ID as the query.

The comparison ignores resolution paths and availability. Matching names
do not establish versions, guide contents, flags or runtime readiness. No
recipe runs. Keep existing jobs in their original session and check their
status before restarting any service.

### Check, plan and run from a shell

The installed `ostadix-mcp-client` and the checkout script accept the same
options. Each shortcut makes one `o_execute` request. Choose `--check` for
parsing, `--plan` for a static plan or `--execute` to run trusted source.
Use a path to a file or project, or `-` for one complete UTF-8 O document.

```sh
ostadix-mcp-client --compact --check examples/hello.O
printf '%s\n' 'python^(1 + 1)_python' | ostadix-mcp-client --compact --plan -
printf '%s\n' 'python^(1 + 1)_python' | ostadix-mcp-client --compact --execute -
```

Paths are absolute when sent to the server. Relative paths start in the
invoking shell's directory. Piped programs use that directory as their
working directory. The client preserves line endings and whitespace.
Only one input is accepted. To set other options, use the regular tool
form and supply its complete JSON object as the second argument. With
`TOOL -` the client reads that JSON object from standard input instead.

```sh
printf '%s\n' '{"query":"runtime report"}' | ostadix-mcp-client --compact o_capabilities -
```

The bridge's 16 MiB frame limit includes JSON quoting and the request
envelope. Use a program or project path for larger source inputs.

Use `--compact` when processing tool responses as JSON. For example, read the
available actions before asking for a parse-only check.

```bash
python3 scripts/ostadix_mcp_client.py --compact o_capabilities '{"query":"hello"}'
python3 scripts/ostadix_mcp_client.py --compact o_execute '{"source":"python^(1 + 1)_python","action":"check"}'
```

Read `isError` and the process exit code before consuming `structuredContent`.
Compact mode omits `content` only for an explicit success whose sole plain
text block repeats the structured object exactly as compact UTF-8 JSON.
Errors, distinct text, annotations and multimodal blocks stay available.
This option affects the local CLI display only. It preserves the MCP protocol,
job IDs, server limits and existing Python API.

### Pipe a command's JSON into another program

Put `--stdout-json` before `--cli`. Everything after the command name goes
to the command, including its own `--json` option.

```sh
ostadix-mcp-client --stdout-json --cli runtime-check --list-profiles --json
ostadix-mcp-client --stdout-json --cli runtime-report RUN --next --json
```

Replace `RUN` with a saved run directory. The second command returns the
report itself. Read `reported_status` to see whether the runtime passed.
An exit code of zero means the viewer produced a complete JSON document.
The report can still be RED.

This option works with foreground `--cli` requests. Use it separately from
`--compact` and `--background`. The client checks successful completion and
both streams before writing the original UTF-8 JSON bytes to stdout.
It forwards diagnostics to stderr and escapes control characters on a
terminal. The client rejects partial output, multiple documents, duplicate
fields and invalid JSON.

On a failed command or invalid output, stdout stays empty. Read the
diagnostic on stderr for the original receipt and job ID when available.
For a partial page use `ostadix-mcp-client --job-export JOB_ID NEW_DIRECTORY`
in the same session. This reads the saved result without running the
command again. If a connection fails before the receipt arrives, check
`--jobs` before considering a retry.

The bridge uses `OSTADIX_MCP` for the server executable and honors explicit
`O_LANG_ROOT` and `O_BACKENDS_DIR`. Without those overrides it reads adjacent
`ostadix-install.json`, then uses the checkout discovery described below.
Installed backend defaults apply only when the metadata names the selected
root. Set `OSTADIX_MCP_CLIENT_DIR` to a private directory you own with mode
0700. The default is `/tmp/ostadix-mcp-client-<uid>`. The directory itself
must not be a symlink. Lock and log files use mode 0600.

Use the same directory, binary, root and backends to reconnect to a job.
If the app moves or a symlink changes, set both overrides to the original
absolute paths from `--status`. You can still read existing jobs and use
`--status` or `--stop`. Starting a new bridge requires both directories.
On Linux, socket paths of 104 bytes or more work when the process can
access `/proc/self/fd`. The socket stays in your directory and `--status`
shows its full path. On systems without this support, choose a shorter
private directory before starting the session. Changing
`OSTADIX_MCP_CLIENT_DIR` selects a separate session and leaves existing
jobs with the original bridge.

Startup is locked. Concurrent calls share one MCP child and route replies
by JSON-RPC request ID. Child stderr goes directly to a log, and a
nonblocking writer keeps stalled MCP stdin from blocking unrelated bridge
requests or shutdown.

`--list-tools` exports the MCP's actual tool schemas for function-registration
generation. `--status` inspects an existing bridge without starting one.
`--stop` closes the MCP transport and waits for that bridge's processes to
exit, including the MCP's managed-job cleanup. Restart the bridge explicitly
after replacing the MCP binary or changing inherited runtime configuration;
the bridge does not discard active jobs automatically.

A disconnected or timed-out foreground caller sends MCP cancellation for an
already-transmitted request. A request still queued for transmission is
discarded. If transmission started, the error marks execution as uncertain;
the bridge never retries such a request. Explicit background calls survive
their caller's exit and remain discoverable through `o_job_list`.
Structured tool output and `isError` are preserved, while successful legacy
text tools retain their existing text output. Execution and intent-analysis
calls have no default transport deadline when the tool timeout is omitted,
`null`, or zero. Other bridge requests retain a 600-second default; positive
tool deadlines receive at least 30 seconds of transport headroom. An explicit
`OSTADIX_MCP_CLIENT_TIMEOUT` sets the transport deadline, and client `--timeout`
takes precedence over that setting. Use client `--timeout 0` for an unbounded
transport wait. Client disconnection still cancels a pending foreground
request. Background jobs allow operations to continue without keeping a
function invocation attached.
The CLI displays a live timer on interactive stderr for execution requests.
It shows request elapsed time and any explicitly selected operation/client
budget countdown; operation timing is approximate because dispatch and
analysis are included. `--progress` also enables the timer when stderr is
redirected, and `--no-progress` suppresses it. Progress updates are best-effort
and are skipped when stderr is not writable, so they cannot hold up the result.
Stdout remains the original
machine-readable result, and the Python API does not print a timer. For example:

```bash
ostadix-mcp-client --progress o_execute '{"path":"long-program.O"}'
ostadix-mcp-client --progress o_execute '{"path":"long-program.O","timeout_secs":600}'
```

The first command is unlimited; only the second requests termination after a
positive deadline. An unlimited run keeps counting elapsed time until it ends
or is cancelled.

The bridge has a 16 MiB JSON
frame bound; use job-log pagination for large output. Its socket is local to
the user account, with no network listener or cross-machine protocol.

### Run a catalog command from a shell

Use `--cli` to call `o_cli` with the current directory and literal arguments.
Put bridge options before `--cli`. Everything after the command name belongs
to that command, including flags and a literal `--`. The bridge never builds
a shell command. The selected command keeps its usual permissions and effects.

```sh
ostadix-mcp-client --compact --cli o guide compiler
ostadix-mcp-client --compact --cli runtime-check --list-profiles --json
ostadix-mcp-client --compact --cli runtime-report RUN --next --json
ostadix-mcp-client --compact --cli runtime-report RUN --trace lua_pcallk --json
```

Profile discovery returns pinned revisions and argument templates for
[building original implementations](../../tools/ocore-runtime/acceptance/README.md).
Replace `RUN` with a saved acceptance run for `--next`, or a saved Lua run
for the trace example. Check the exit status and the saved `reported_status`.
Reading a RED report successfully leaves its original status intact.
Read the JSON in `structuredContent.stdout.text` directly when both
`stdout.complete` and `stdout.eof` are true. If either is false, read the
job's full output from offset zero as described below. For a PTY, custom
environment or standard input, use the regular `o_cli` JSON form.

### Follow a background job

Put `--background` before `--cli`. Copy `structuredContent.job_id` into
`JOB` and keep using the same local bridge until you finish reading both
streams. The initial response records the submission. Check the final
state and exit code to learn whether the command succeeded.

```sh
ostadix-mcp-client --compact --background --cli o guide compiler
JOB='replace-with-returned-job-id'
ostadix-mcp-client --compact --jobs
ostadix-mcp-client --compact --job-status "$JOB"
ostadix-mcp-client --job-export "$JOB" ./result
```

For a short wait, use `ostadix-mcp-client --job-status "$JOB" --wait-ms 5000`
or call `o_job_status` with `{"job_id":"JOB_ID","wait_ms":5000}`.
Replace `JOB_ID` with the exact ID from the original session. The server
returns when the job finishes or the wait expires. Omit the field or use
zero for an immediate check. The maximum is 10000 milliseconds. Allow
extra time for the transport if you set a separate client deadline.
Older servers can ignore the wait and return immediately. Check the
`o_job_status` input schema in `--list-tools` for `wait_ms`. Keep the
original session open while its jobs are running.

The local client also accepts `--wait-ms` with `--job-export`. It requests
one status and only starts saving files once the job finishes. If the job
is still running, export exits with an error and leaves the destination
untouched. Keep the ID and check again. Waiting never restarts the job.

After the job finishes, `--job-export` saves `stdout`, `stderr` and the
original status in `status.json`. It reads both streams in lossless pages
from the existing local session. It creates a private directory and refuses
existing paths, running jobs and incomplete logs. The JSON response includes
byte counts and SHA-256 digests for both files. Export can succeed even if
the command failed. Check `structuredContent.state` and
`structuredContent.exit_code` before using the result. In a PTY, look for
both streams in `stdout`. Treat the files as private, since the receipt
includes local log paths.

For a running job or a single page, use the read commands directly.

```sh
ostadix-mcp-client --compact --job-read "$JOB"
ostadix-mcp-client --compact --job-read "$JOB" --stream stderr
```

These shortcuts call `o_cli`, `o_job_list`, `o_job_status` and `o_job_read`. Each read
returns one page. Pass its `next_offset` to `--offset` on the next call for
that stream. Stop when both `complete` and `eof` are true. Use `--base64` for
lossless bytes, including UTF-8 split across pages. If you lose the initial
response, use `ostadix-mcp-client --compact --jobs` to check the current
session before considering another submission. Stopping the bridge ends the
local session.

The client rejects repeated JSON keys, nonfinite numbers, integer literals
outside the server's signed 64-bit or unsigned 64-bit range, and requests
that would reach the server decoder's nesting limit. The JSON-RPC envelope
leaves up to 125 nested containers including the tool arguments object.
These checks happen before sending the call. Program source is a string.
Brackets in that string do not contribute to JSON nesting.

## Build / install

Development builds on Lee's machine belong in a native path inside the
`moral-gaur` Multipass VM, not in the mounted macOS checkout. With an exact
source snapshot at `$OSTADIX_GUEST_SOURCE` inside that VM:

```bash
cd "$OSTADIX_GUEST_SOURCE"
cargo build --release --locked --package o-lang --bin O --bin o-cli --bin olangc --bin o-info --bin o-link --bin o-node --bin octl
cd "$OSTADIX_GUEST_SOURCE/mcp/ostadix_lang_mcp_server"
cargo build --release --locked
cp -f target/release/ostadix-mcp ~/.local/bin/ostadix-mcp
```

From the repository root, run the supported release checks with:

```bash
cargo test --locked --manifest-path mcp/ostadix_lang_mcp_server/Cargo.toml
cargo clippy --locked --manifest-path mcp/ostadix_lang_mcp_server/Cargo.toml -- -D warnings
cargo build --release --locked --manifest-path mcp/ostadix_lang_mcp_server/Cargo.toml
python3 scripts/smoke_ostadix_mcp.py
python3 scripts/smoke_ostadix_mcp_node.py
```

The first smoke performs a real MCP initialize/list/call exchange and requires
the root release `O`, `o-cli`, `olangc`, `o-info`, and `o-link` binaries. Under a deliberately system-only
`PATH`, it validates every tool's object schema, calls `o_runtimes`, `o_smoke`,
fresh inline source plus both supported relative-path forms of `o_run`, relative-path `o_olangc`, and
bundled `o_search_run`, rejects search-path escape, and performs fixed local
Information V1 head inspection with a no-mutation tree comparison.
It also checks the new structured and text response contracts, command
discovery and guide resources, literal per-job environment/cwd handling,
inline evaluation, CLI failures, independent background jobs, byte-paged
logs, REPL stdin/EOF, and cancellation of a delayed descendant. All execution
fixtures use disposable local state; this smoke does not exercise every
cataloged command, start a real node, install software, or contact a remote
service. PTY behavior has separate execution-layer tests.
The client drains stdout/stderr concurrently and retains out-of-order JSON-RPC
replies by id.

The source-first cases exercise nested SQL/text/Python OValue crossings, native
evaluation failure, admitted relative artifacts, two-worker graph overlap with
a one-worker negative control, lifted bundles, explicit leading-hyphen routes,
and native rejection of marked-operation route overrides.

The selected-node smoke additionally requires release `o-node` and `octl`.
It starts one disposable manual node on loopback with temporary TLS credentials
and isolated XDG configuration. It verifies source/path receipt identity,
server environment isolation, failure receipts, concurrent remote documents,
unsupported-option rejection, and missing-node failure without local fallback.
It cleans up only its own child processes. This is same-host TLS integration
evidence; it does not qualify a physical remote machine or general graph
partitioning.

## Read-only Information inspection

`o_information_inspect` accepts only an existing, non-symlink Information V1
state root, one bounded head token, and a timeout. It resolves the fixed
repository `target/release/o-info` binary by default. An installed image may set
`OSTADIX_O_INFO_BIN` to an explicit absolute path such as
`/usr/local/bin/o-info`; relative, missing, non-executable, and final-component
symlink paths are rejected. The dedicated runner clears the inherited environment, captures
stdout and stderr concurrently through hard byte limits, kills and reaps the
process group on Unix (the direct child elsewhere) on overflow or timeout,
rejects non-UTF-8/control/unexpected or duplicate output, and never returns raw
stderr or the state path. It invokes
only `o-info head --state ... --head ...`. This fixed inspector has no generic
arguments. The separate `o_cli` tool exposes the full `o-info` CLI and its
possible effects; it does not inherit this inspector's read-only guarantee.

The installed-layout transport smoke is:

```bash
python3 scripts/smoke_ostadix_mcp.py \
  --root /usr/src/ostadix \
  --binary /usr/local/bin/ostadix-mcp \
  --server-cwd /workspace \
  --require-wasm-materialization \
  --wasm-release-manifest /usr/share/ostadix/wasm/hello.release.json \
  --wasm-release-artifact /usr/share/ostadix/wasm/hello.wasm \
  --wasm-source-tree "$STAGED_TREE" \
  --wasm-base-commit "$BASE_COMMIT" \
  --wasm-source-archive-sha256 "$SOURCE_ARCHIVE_SHA256" \
  --o-info /usr/local/bin/o-info \
  --runtime-bin-dir /usr/local/bin
```

The smoke child pins `PYTHONDONTWRITEBYTECODE=1`, preserving the exact staged
source tree while the Python backend is exercised. Materialization uses
`examples/wasm_hello.O` and proves the MCP-exposed compiler can regenerate the
descriptor-bound Cargo project without invoking Cargo or producing the output
artifact. It is not runtime-execution evidence. Stage-two boot separately runs
the admitted module and `examples/webassembly_hello.O` under Wasmtime;
`--require-wasm` remains available as a slower focused cold-compilation test
outside the normal boot path.

The root runtime remains an independent child: the MCP crate does not link
`o-lang`. The fixed inspector does not write Information logical state;
`o-info head` uses
`InformationStoreReaderV1`, which creates no directory/lock, repairs no mode,
and updates no head. The sanitized result is descriptive metadata only.
Information presence, a verified pack, World `signature_validated`, and Hosted
self-signature consistency grant no execution authority, freshness, signer
trust, or journal continuity.

## Same-intent execution gate

For an inspect-then-execute flow, call:

```text
o_analyze_intent {"path":"program.O","cwd":"project"}
o_execute_intent {"handle":"<opaque>","path":"program.O","cwd":"project"}
```

`o_analyze_intent` asks released `olangc` for
`oexec.execution-intent/v1` without executing the program. The MCP process
keeps at most 64 live or in-progress records, reserving a slot before spawning
`olangc` so rejected overflow cannot consume analysis capacity. A handle expires
after 120 seconds by default, may request 1 through 900 seconds, and is consumed before target validation or
execution. Reuse, expiration, a different canonical program/cwd/root/backends,
or a changed source fails closed. `o_execute_intent` supplies the analyzed
source and stable-intent digests to `O`; `O` recomputes them and then constructs
a fresh Graph V2/V6 `AdmittedExecution`, which remains the sole dispatch
authority.

This protocol is a local **same-intent gate**, not authorization, a capability,
a retained admission object, proof of runtime health, or a capacity lease.
`o_run.path` preserves existing path clients; `o_run.source` accepts a complete
document through the unified front door. Local execution uses
`o run --json --include-result` and returns the retained structured result.
`o_execute` is the primary source-first interface, with explicit check, plan,
compile, admission, and managed-job controls. The MCP crate does not link the
root runtime or alter worker and scheduler configuration. Managed background
jobs may keep an `O` process alive across authenticated HTTP sessions.

Local MCP execution uses fresh Graph V2
with `oexec.evidence/v6` and `oexec.admission/v6`; current CLI/API inspection
exposes Schedule Explanation/Why V2. Graph V1, Evidence/Admission V5, Schedule
Explanation/Why V1, and `PreparedPlacementFragmentV1` remain explicit archival
inspection surfaces only. The MCP never uplifts, relabels, authorizes, or
dispatches them as current V2/V6 authority. Execution Intent V1 stays bound to
the frozen Graph V1 identity, but a matching handle carries no authority and
forces fresh Graph V2/V6 admission before dispatch.

Hosted Placement V6 uses `PreparedPlacementFragmentV2`. `o_run` exposes
whole-document node submission as `placement=node`, with optional `node_id`,
and labels its receipt `selected_node_complete_document`. For projects and
lifted bundles, `placement=project_mesh` delegates to required authenticated
mesh placement with local fallback disabled. Ordinary `.O` mesh requests are
rejected by the engine boundary. Neither mode claims general operation-level
OIR distribution.

Hosted Placement V6 uses `PreparedPlacementFragmentV2`; its authenticated
direct-node surface is the `octl node ...` client and `o-node` service documented
in [`docs/HOSTED_PLACEMENT_V6.md`](../../docs/HOSTED_PLACEMENT_V6.md).
`o_cli` exposes their complete arguments along with registry and related
command families. It supplies process execution, input, logs, and lifecycle
control; the native CLI retains responsibility for credentials, admission,
placement leases, durable sessions, receipt verification, and state-version
checks. Neither a catalog entry nor a same-intent handle supplies missing
authority or upgrades an old execution identity. Inspect the mesh guide and
the selected CLI's help for the current operation before invoking it.

An operator may bind mesh discovery to an existing paired-peer registry with
the absolute `OSTADIX_MCP_MESH_PEER_ROOT` environment path. In that configured
mode the adapter disables LAN discovery, keeps the registry path out of model
arguments, requires remote placement, and attaches the engine-produced mesh
trace (including dispatched node identities) to the structured tool response.

The checked-in `.mcp.json` contains no shell expressions. Set `O_LANG_ROOT`
to an existing directory to select an app or checkout. A partial app needs
no example program. Missing scripts are reported under that app. An empty,
missing or non-directory override fails startup. The server resolves the
root and backends once at startup for stdio and all HTTP sessions.

With `O_LANG_ROOT` unset, the server checks `ostadix-install.json` beside its
executable, then the working directory and ancestors, `/usr/src/ostadix`,
`~/OSTADIX`, `~/Ostadix-lang` and `~/O-lang`. Discovery looks for `Cargo.toml`,
`backends/python_shim.py` and `examples/hello.O`, defaulting to `~/OSTADIX`
if no checkout matches. An existing `O_BACKENDS_DIR` takes precedence over
metadata backends, which apply only to the selected root.

Catalog command `o` resolves the compiled native front door, retaining
`scripts/o-cli.sh` as a compatibility fallback. Evaluator discovery recognizes
installed `ostadix-evaluator` when checkout binaries are absent; this stable
name stays distinct from lowercase `o` on case-insensitive filesystems.
`o_cli` accepts native commands, not the optional terminal kit's shell-only
`o-term` conveniences. The crate is distributed under `LGPL-2.1-only`, matching
the root license shipped in the source release.

## Runtime discovery

At startup, the server preserves the client's `PATH` order and appends existing
local runtime locations commonly omitted by GUI/MCP launchers: repository and
user bins, Homebrew, Nix profiles, mise/asdf/pyenv/rbenv, Conda, Volta/fnm,
GHCup/OPAM, .NET, Wasmtime/Wasmer, SDKMAN Java, and the Termux package prefix
(from its environment or the package-independent `.../files/home` layout). Set
`OSTADIX_RUNTIME_PATH` to append additional explicit directories.

`OSTADIX_RUNTIME_PATH_MODE` selects the search policy:

- `discover-local` (default) preserves inherited entries, appends explicit
  entries, and then adds existing repository, user, runtime-manager, and system
  fallbacks;
- `inherited-plus-explicit` uses only inherited entries followed by
  `OSTADIX_RUNTIME_PATH`;
- `inherited-only` ignores explicit and discovered additions.

Unknown mode values fail startup. The ordered path and its provenance are
captured once before the process `PATH` changes; `o_runtimes` reports that same
immutable view using `runtime-search-entry` and `path-sources` records. Thus a
fallback selected by discovery cannot later be mislabeled as client-inherited.

`o_runtimes` projects every canonical backend and its ordered executable
alternatives directly from `crates/ostadix-api/src/backend_catalog.inc.rs`; it has no independent
source inventory to synchronize. The report labels this as a compiled MCP
snapshot: rebuild `ostadix-mcp` whenever the root catalog changes, since the
dependency-isolated installed server and `O` may otherwise be different build
generations. Builtin backends are identified separately;
external backends report the first complete executable alternative found, or
every acceptable alternative when missing. This is a non-executing presence
check, not a permission grant or a runtime health claim. The backend adapter
still validates and launches the selected tools. Each runtime line reports
`precision=exact` or `precision=conservative-all-sources`; the latter marks a
safe catalog-wide over-approximation that operation-specific analysis may
later refine. The output makes the evidence ladder explicit: this tool
establishes only `declared` and `located`; `invocable`, `compatible`,
`authorized`, `healthy`, and per-operation `admitted` remain not-probed or
deferred to their actual operation-scoped mechanisms.

The current compiled catalog schema is `ostadix.backend-catalog/v6`.
`o_runtimes` exposes it as
`runtime-catalog-schema=ostadix.backend-catalog/v6`. The schema participates in
both the complete catalog digest and every backend-specification digest, so a
V5 MCP binary is an older descriptive snapshot rather than a source of V6
placement identity. Rebuild the root runtime and this dependency-isolated MCP
crate together after a catalog change (the root `./setup.sh --minimal --yes`
flow does so), then restart MCP clients. Never relabel a digest reported by an
old binary. Archived V5, V4, and V3 records may still be decoded and their original
signatures inspected, but that is not placement authorization; current
`NodeProfileV1` validation accepts only backend specifications present in the
V6 registry. V4 remains frozen with each backend's state-support tier and
snapshot-compatibility identity. V5 extends that exact projection with an
explicit optional bounded backend-morphism profile. V6 retains those fields and
adds the two `wasm-tools` WebAssembly runtime alternatives after the frozen WABT pair.

The same dependency-isolated catalog macro emits one `runtime-capability`
record per backend with `integer-exactness`, `rich-numbers`, `state-support`,
`morphism-profile`, and the applicable state-codec/compatibility or
external-manifest fields. A profile value names a bounded shadow crossing; it
does not authorize execution or claim a generic backend crossing. These are
typed catalog declarations used by conservative fidelity and placement
analysis, not runtime probes, proof that a checkpoint currently succeeds, or
placement warrants.
Unknown capability remains explicit and cannot be promoted to a lossless
crossing merely because two aliases share a language name.

## Grok config (`~/.grok/config.toml`)

```toml
[mcp_servers.olang]
command = "/Users/ustad/.local/bin/ostadix-mcp"
args = []
env = {
  O_LANG_ROOT = "/Users/ustad/Ostadix-lang",
  O_BACKENDS_DIR = "/Users/ustad/Ostadix-lang/backends"
}
enabled = true
```

Reload MCP / restart the session so tools appear as `olang__o_runtimes`,
`olang__o_run`, etc.

## Agent rules (encoded in tool instructions)

1. Prefer `o_execute` with one complete O `source` or existing program/project
   `path`. Check parses only; plan inspects statically; compile requests output.
2. Discover expert command families with `o_capabilities` and `o_guide`.
   Use `o_cli` for full CLI options, `o_eval` for specialized inline evaluation,
   and job tools for concurrent, long-running, or interactive work.
3. Use `o_execute` with `mode: admitted` for automatic ordinary source/intent
   binding, or the explicit intent pair to separate analysis from execution.
4. Never pass the literal string `O_BACKENDS_DIR` as the backends argv.
5. Never put `$VAR` / `$O_BACKENDS_DIR` **inside** `.O` sources (O splices `$IDENT`).
6. Always use an absolute backends directory.

## Stack

- Rust 2021
- [rmcp](https://crates.io/crates/rmcp) 0.6.x (`server` + `transport-io`)
- Logging: **stderr** only (stdout is JSON-RPC)
