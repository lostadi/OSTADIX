# Ostadix-lang Specification (v0.4.0, Unreleased)

Ostadix-lang is a meta-language whose syntactic unit ( the _typed expression_ ) carries
its own interpreter as part of its syntax. Every expression declares which
language it is written in; the runtime dispatches evaluation to a backend for
that language; the resulting value is a language-neutral `OValue` that can be
consumed as an atom inside expressions written in any other language.

The guiding thesis: **evaluator choice is a structural property of the
expression, not a global setting.** This is Lisp's homoiconicity (code and data
share syntactic form) generalized across multiple languages.

---

## 1. Grammar

```
document     ::= body_part*
body_part    ::= text | expression | value_hole | code_hole
value_hole   ::= "$" IDENT                        -- ordinary value insertion
code_hole    ::= "$!" IDENT                       -- explicit code insertion
expression   ::= OPENER body_part* CLOSER           -- matching CLOSER required
OPENER       ::= IDENT ("[" DIGITS "]")? "^("
CLOSER       ::= ")_" IDENT ("[" DIGITS "]")?       -- must match OPENER's IDENT
                                                    --   and env marker exactly
IDENT        ::= [A-Za-z_][A-Za-z0-9_]*            -- AND registered as a language
text         ::= (any char | backslash-escape)+     -- everything not OPENER/CLOSER
backslash-escape
             ::= "\" OPENER          -- literal opener, no expression
               | "\" CLOSER          -- literal closer, not a termination
               | "\" "$" IDENT       -- literal $IDENT, not a VarRef splice
```

`$IDENT` denotes an O binding reference; it is not a request to paste arbitrary
source. In supported executable profiles an ordinary hole must occupy an
unquoted standalone value position. The parser and lowered-OIR validator reject
ordinary holes inside guest strings/comments, adjacent to identifier tokens, or
in unsupported lexical forms before backend effects. This is a bounded lexical
contract, not a complete guest-language parser or a proof of its grammar.

`$!IDENT` is explicit code syntax. It lowers to a plan-visible builtin
`code($IDENT)` call, with an ordinary dependency on the binding. Only that
immediate code-call hole selects raw source projection. Calling `code($value)`
elsewhere and storing its result returns an ordinary value; it does not attach
a sticky code permission. Explicit code accepts Text, NixExpr or Expr source;
other OValue families are refused. It grants no execution authority and carries
no literal-confinement guarantee, including on an otherwise unknown executable
profile. A later ordinary hole in the same executable body is rejected when
preceding dynamic code makes its lexical context unknown.

To pass native shell syntax rather than an O hole, use the guest binding
`${PATH}` or escape the dollar in `\$PATH`. The backslash escape passes `$PATH`
verbatim. In particular, quoted native `${name}` is distinct from quoted O
`$name`: the latter is an unsupported value-hole context, not an escaping idiom.

An `IDENT` that is **not in the registered-language set** is NOT treated as an
opener, even if followed by `^(`. This keeps inner-language code safe -
`2 ^ (x+1)` in a Python body does not parse as a `2^(…)_2` expression.

Aliases: `py → python`, `md → markdown`, `tex → latex`, `plain → text`, `o → O`.
Aliases are resolved to their canonical tag before backend dispatch.

### 1.1 Environment markers

`python[0]^(...)_python[0]` and `python[1]^(...)_python[1]` are two **separate
persistent environments** for the same language. State (imports, bindings,
function definitions) lives inside the env and survives across every
expression that references that env in the document.

`python^(...)_python` without brackets is ephemeral. It receives a fresh
backend process for that expression and is cleaned up afterward. Persistent
state is always explicit through `[n]`.

`python[*]^(...)_python[*]` is the explicit linker-isolated fresh form. It has
the same single-attempt process lifetime as a bare block, but preserves the
linker's placement intent in source, OIR, fingerprints, and diagnostics. `*`
is not an environment identity and two `[*]` blocks do not denote the same
actor. The two high `u32` wire values used for bare and `[*]` environments are
reserved and MUST be rejected when spelled as numeric persistent IDs.

The Rust runtime, Python reference, and C17 edition support `LANG[*]` parsing
and its fresh-per-occurrence semantics under sequential evaluation. This
portable environment form does not imply portable autonomous-call grammar.

The parser requires the opener and closer to match textually. If you opened
with `python^(` you must close with `)_python`; `python[0]^(` closes with
`)_python[0]`, and `python[*]^(` closes with `)_python[*]`.

---

## 2. Evaluation semantics

The evaluator is **applicative order, leaves-up** (standard Lisp eval order).
`ONode` is syntax only. Before any document executes, the Rust runtime lowers
the parsed forest to executable OIR and builds a validated `ExecutionPlan`.

### 2.1 Default flow (splice + evaluate)

For each OIR `Exec` instruction `E` with language `L`, an environment reference
that is bare, `[*]`, or persistent `[n]`, embedded `BackendInterface`, and body
`B = [c₁, c₂, …]`:

1. Validate the body's ordinary-hole contexts using the receiving profile.
   Source parsing and lowered-OIR validation both enforce this boundary.
2. For each child `cᵢ` in planned order:
    * emit a text child verbatim;
    * obtain an ordinary child's computed OValue `vᵢ` (including a binding
      load) and emit its receiver-specific literal or presentation projection;
    * for an immediate explicit `code(...)` hole, emit its admitted source
      payload and classify the projection as `Reinterpretation`.
3. Concatenate the splice buffer → final source string `B*`.
4. Return `backend(L).evaluate(B*, env(L, n))` under the existing backend
   authority and request controls. Literal rendering does not grant authority.

Persistent environment identities are memoized by `(L, n)` in the process
registry. Their actual guest-state persistence is backend-specific. Reusing a
proxy process does not establish persistent language state: the JavaScript
catalog profile is `Stateless`, and each execution spawns a fresh Node.js
process even when the proxy identity persists. A bare or `[*]` expression
selects fresh physical execution and is cleaned up after dispatch.

The evaluator tag in syntax selects a language implementation; it is not a
static foreign-expression result type. OValue tags describe crossing values,
while O-core has a separate static type system.

### 2.2 Structural backends (`eval_ast` hook)

Some backends need control over how their children are evaluated because the
default splice-then-evaluate flow is wrong for them. Their OIR
`BackendInterface` uses `inline_ast`, and the OIR evaluator hands the entire
region to its structural executor.

Two backends currently use this:

* **`O^(...)_O`** is the host and sequencing backend. It evaluates each OIR
  child exactly once in planned source order and returns the last non-null
  value. Whitespace-only text between children is formatting and does not
  replace the result. `let` bindings inside the region extend its lexical
  child scope.

* **`quote^(...)_quote`** captures its OIR body as parseable O source without
  evaluating any child. The resulting OExpr can be passed to `O.eval(expr)`
  inside Python blocks.

### 2.3 Homoiconicity: `quote^` + `O.eval`

The `quote^` / `O.eval` pair gives O Lisp-style code-as-data,
generalized across target languages:

```
O^(
  python[0]^(
    q = quote^(python^(6 * 7)_python)_quote      # q : OExpr
  )_python[0]
  python[0]^(
    O.eval(q)                                    # -> 42 (Number/ONumber::Int)
  )_python[0]
)_O
```

An `OExpr` value spliced into a Python body is bound as a live object
(not `repr()`'d), so user code can `O.eval(expr)` against the *live*
`EvalContext` - any env bindings the quoted expression references see
current state. `O.quote(src_str)` parses a source fragment and returns
it as an unevaluated `OExpr`, so Python code can build up O source
programmatically and eval it.

`O.eval(...)` receives a lexical snapshot of the O scope visible at the
backend call site. The fragment can read caller `let` bindings, including
bindings established earlier in the current typed expression. The fragment
evaluates through OIR with a cloned root scope, so `let` bindings created by
the callback do not mutate the caller.

The explicit form is:

```
let snapshot = scope()
python^(O.eval(expr, $snapshot))_python
```

`scope()` returns an `OScope` containing a detached copy of the current O-level
bindings. `O.eval(expr, snapshot)` MUST reject values that are not OScope and
MUST use the supplied bindings instead of the callback-site snapshot. Python's
`O.scope()` captures the current O bindings; `O.scope(dict)` constructs a
restricted OScope from the supplied entries. Scope writes during evaluation
never mutate either the snapshot or its source scope.

### 2.4 Environment lifetime and forcing contract

Environment lifetime and request forcing are part of the stable language core:

- A persistent environment identity is keyed by `(language, env_id)` and lives
  until cleanup. Guest-state retention additionally depends on the catalog and
  adapter; JavaScript remains stateless across fresh Node.js executions.
- Bare `lang^(...)_lang` blocks are ephemeral. Explicit `lang[n]` blocks are
  persistent. Explicit `lang[*]` blocks are linker-isolated fresh attempts, not
  persistent identities.
- `now(request)` forces exactly the named deferred computation.
- `now(group)` resolves the group according to its `GroupMode`.
- Under `Policy::Autonomous`, schedulable Nix requests and dry activation are
  buffered first and forced at explicit force points (`now(...)`,
  `autonomous(...)` exit, document end). Eval and real activation stay on the
  evaluator thread because they require live process state or mutate the host
  profile.
- A backend counts as **pure** only when the runtime may safely reuse a cached
  result for identical `(body, deps, env)` input. Unknown backends are
  conservatively impure.

### 2.5 Executable OIR and plan contract

Every authoritative Rust execution entry point follows this path:

```text
.O source -> ONode -> OIrProgram -> validated ExecutionPlan -> solved HGraph
          -> EvidenceBundleV6 -> AdmittedExecutionV6 -> graph coordinator | serial oracle
```

This includes the `O` interpreter, REPL entries, notebook cells,
`olangc --target script`, bare-directory `o-link`, explicit `o-link --run`,
compiled hosted binaries, and source fragments received through `O.eval`.

OIR instructions are `Text`, `Load`, `Store`, `Invoke`, `NativeLeaf`, and `Exec`. Each Exec
owns a `BackendInterface` containing its canonical backend name, purity,
splice renderer, and execution mode. Each Invoke owns an `InvokeMode` that is
eager, lazy, autonomous, or one of the four group modes. Runtime dispatch,
policy regions, and `{lazy}` cache validation use this embedded metadata rather
than reconstructing policy from independent name tables after lowering.

ExecutionPlan contains structural, sequence, and data edges. Before execution
it MUST validate node identities, edge bounds, root coverage, root uniqueness,
and graph acyclicity. The evaluator MUST obtain both top-level and direct-child
execution order from the plan. Policy-changing Invoke instructions such as
`lazy`, `autonomous`, `batch`, `all`, `any`, and `race` retain control over how
their planned child regions are evaluated.

The Rust execution engine MUST project executable OIR into a directed HGraph
and solve its type, representation, and fidelity constraints before admission.
Ordinary OValues, successful-completion tokens, resource-state versions, and
persistent actor-state versions are draft graph nodes; an admitted graph
additionally contains pre-materialized admission facts. Each evaluator
invocation is a directed hyperedge consuming all of its ordinary and
state/control inputs, plus its admission-evidence inputs after admission, and
producing one distinguished ordinary result, one completion token, and each
required successor resource state. An operation is graph-ready exactly when
every input node is materialized. Physical dispatch additionally requires its
admitted adapter, local-pool capacity, and the settlement boundary required by
its admitted dispatch semantics. Failure produces none of its graph output
tokens.

Resource lowering MUST preserve access mode. A read MUST consume the current
writer state, MUST NOT advance the resource version, and MUST place its
completion token in the resource's open-reader frontier. A write MUST consume
the current writer state and every completion in that frontier, MUST produce
exactly the next writer-state version, and MUST clear the frontier. Thus reads
of one version are legally concurrent, while a later writer waits for all of
them. These rules apply after scheduler-visible alias expansion. An explicit or
unknown `HostWorld` access remains exclusive and therefore fail-closed.

Before either the graph coordinator or the serial differential oracle executes
the plan, the runtime MUST produce an `EvidenceBundleV6` and compile it into an
`AdmittedExecutionV6`. The unversioned aliases name those V6 types. The bundle
MUST be bound to the canonical lowered OIR,
validated plan, solved analyzed graph, analyzer identity, backend artifacts,
the plan-projected canonical backend specifications, a direct-executable
manifest, environment, and descriptive ambient-World snapshot. An execution
manifest selects the plan-used shim backends' direct launch entrypoints once,
records absolute invocation paths plus SHA-256 digests and file identity for
their canonical targets, and retains the opened targets as process-local launch
authority. On Unix an implementation MAY take a target's digest from a private
per-user cache that recorded it for the same canonical path and an identical
file identity, after a read that began at least two seconds after the file's
newest timestamp; a byte rewrite that keeps the identity then also goes
undetected across runs. Unix launch rechecks stable path/handle identity; non-Unix launch
uses a portable immediate content rehash instead of disabling execution. On
Linux, an ELF O backend proxy SHOULD execute through its retained open object
when procfs exposes it; failure to obtain that compatible route MUST fall back
to a freshly revalidated invocation path rather than disable execution. The
manifest includes the current O proxy and, when consumed, the macOS sandbox
wrapper. Inspection
manifests remain explicitly non-probing and do not assert runtime readiness.
The catalog projection binds specification identity only; it does not assert
health, authorization, capacity, or readiness. This V6 binding uses the current
Catalog V6 projection and does not claim
the original source-byte digest when the entry point receives an already
lowered `OIrProgram`, nor does it bind caller initial-scope shape/values. Before
issuing evidence, analysis
MUST validate that every lowered backend interface matches the registered
language policy and that special invocation metadata has canonical
name/mode/arity. Each executable operation MUST consume admitted type,
effect-footprint, dispatch, capability-policy, placement, failure-policy, and
resource-budget facts. Stale or mismatched evidence MUST fail before execution
starts. The ordinary graph `Coordinator` MUST accept only an
`AdmittedExecutionV6`, never a raw HGraph or archival V5 admission, and MUST
revalidate the runtime binding
before dispatch. Both the coordinator and serial oracle MUST recheck immediately
before opaque/deferred execution. Direct backend launch MUST consume the
admitted absolute invocation path and MUST NOT reselect an alternative through
`PATH`. Immediately before spawn, the retained-handle and canonical-path
identities MUST still match the admission. Linux MAY instead execute the
admitted ELF O proxy through the retained open object while preserving the
admitted `argv[0]`; this is not applied to scripts or foreign direct launchers.
All path-executed launchers retain a final same-principal
verification-to-exec micro-window. macOS has no general public handle-exec
primitive. V6 MUST NOT stage or copy arbitrary runtimes merely to close that
window because doing so can change script, multicall, self-location,
dynamic-loader, and toolchain behavior. The retained-object proxy route closes
pathname substitution, not in-place mutation, interpreter, dynamic-library,
compiler-subtool, or descendant execution.

Hard pre-execution evidence MAY determine legality and graph blockers. Cost or
historical measurements MAY rank operations only within an already-legal
frontier; they MUST NOT remove a dependency, close an unknown effect footprint,
or grant authority. Post-execution runtime graphs and execution receipts are
observations, not certificates or admission decisions, and MUST NOT authorize a
later execution.

Hosted operations whose complete effect footprint is not verified MUST report
reads and writes of `HostWorld` in their effect evidence. Persistent `LANG[n]`
shim operations MUST additionally read and write
`ActorState(canonical-LANG[n])`. Inline renderers and fresh `LANG[*]` shim
attempts MUST NOT acquire a persistent actor-state identity merely because an
environment marker is present. Those effects MUST produce conservative
resource-state topology except for the explicit non-strict exception below.
Ordinary sequence MUST consume the predecessor's completion token unless the
operations are direct members of an explicit concurrent group; are two
compiler-verified, read-only O-level loads; or are both verified,
deterministic, infallible, resource-free trusted inline renderers whose complete
structural subtrees contain only literal text and recursively trusted renderers.
Both automatic cases are forbidden inside a structural left-to-right `O`
sequencing region. Outside the explicit autonomous contract below, any unknown
fact preserves sequence. Conflicting resource frontiers still constrain
explicit group members unless that group member has the following contract.

The V6 `LocalWorker` lane MAY also accept an unknown hosted operation only when
it is an attribute-free ephemeral shim, is a direct typed-expression member of
a coordination group, and the nearest enclosing `lazy` or `autonomous` policy
schedule is `autonomous`. Its complete body MUST be preparable from literal Text
and already-settled Store children without forcing a Request. Evidence MUST keep
its effect footprint open and unknown, MUST classify failure as
`MayFailUnorderedExternalEffects`, MUST name the
`autonomous-ephemeral-shim/v1` adapter, and MUST record
`explicit-autonomous-unordered` dispatch semantics. For only those operations,
lowering MAY omit implicit `HostWorld` and `EvaluatorState` resource-frontier
ports so direct members of the same group can overlap. This is a source-level
semantic opt-in, not an effect-independence proof: deterministic result and
failure selection MUST be preserved, but external effects from already-started
members MAY race and need not be rolled back.

All other V6 `LocalWorker` operations MUST be compiler-verified O-scope `Load`
operations or attribute-free trusted inline-value renderers named `html`,
`markdown`, `text`, or `latex` whose body is source-proven preparable: literal
text, already-settled Store children, and recursively trusted renderers only.
Every dispatch contract MUST name the stable adapter selected by evidence:
`o-scope-load/v1`, `trusted-inline-renderer/v1`,
`autonomous-ephemeral-shim/v1`, or `coordinator/v1`, and MUST record either
`strict-equivalent` or `explicit-autonomous-unordered` semantics. Runtime
preparation MAY validate that exact adapter against the admitted OIR, but MUST
NOT reclassify the operation or choose a different adapter. Preparation MUST
freeze materialized scope or splice inputs into an owned `Send + 'static`
`PreparedTask` before submission. Before an autonomous shim task is submitted,
the coordinator MUST revalidate the bound runtime artifacts, resolve the same
live backend capability required by coordinator-owned execution, and freeze the
resulting sandbox policy into the task. Persistent language environments and
arbitrary user-declared reads MUST remain coordinator-owned.

One fixed-size local-worker pool MUST be created for each graph-coordinator run
that contains local-worker operations and MUST reuse its workers across changing
ready frontiers. Let `W` be the maximum count of `LocalWorker` operations in
any admitted static Kahn wave. Unless the caller supplies a positive explicit
override, pool capacity MUST be
`min(std::thread::available_parallelism(), W).max(1)`. If
`std::thread::available_parallelism()` cannot report a value, the implementation
MUST substitute one before applying that formula. An explicit override MUST
replace the derived value without an additional host- or wave-width clamp. A
graph with no `LocalWorker` operations MUST NOT create a pool, even though the
shared count resolver returns its minimum value of one. The resulting
task-count cap is execution
policy, not evidence-backed CPU or memory admission; `W` is a conservative
capacity heuristic, not a bound on the completion-driven dynamic frontier.
Each physical completion MUST wake the coordinator independently; the runtime
MUST NOT wait for an entire previously ready set before considering newly
exposed work. A physically successful worker
whose hard contract is both compiler-verified pure and `Infallible` MAY publish
its outputs provisionally to unlock only other safe local-worker tasks before
the deterministic semantic frontier reaches it. Such outputs MUST be revoked,
their frame values cleared, and their tasks traced as discarded if an earlier
semantic or infrastructure failure wins. Every other physical completion MUST
remain unpublished until semantic settlement. Because `NodeFinished` records
durable settlement, a provisionally unlocked dependent `NodeStarted` MAY
precede its producer's `NodeFinished` in the trace.
The admission explanation MUST disclose this ordering rule. Loads are pure but
may fail; their ordinal MUST be the serial topological execution rank, not
preorder plan identity. The coordinator MAY dispatch fallible workers only
when they form the contiguous
unfinished semantic prefix. It MUST buffer out-of-order outcomes, settle them
in semantic-ordinal order, select the lowest-ordinal failure, drain every
started task, and discard every later provisional outcome. Infallible
effect-free workers MAY be dispatched outside that prefix. Coordinator-owned
operations MUST remain single-owner; this bounded V6 implementation does not
run them while local-worker tasks are outstanding. Pool channel loss or
submission failure MUST be treated as an infrastructure abort rather than a
semantic program failure; the coordinator MUST stop new dispatch, drain every
started task to one terminal trace event, and publish no later effect. In an
unwind-capable build, a caught worker panic follows that same infrastructure
path. An `Err` returned by an admitted-`Infallible` adapter is likewise an
infrastructure contract violation, never a semantic `NodeFailed`. The release
profile currently uses `panic = "abort"`; such a panic
terminates the process and is explicitly outside the in-process recovery and
terminal-trace guarantee.

Effect block attributes MAY add conservative constraints:

```text
effects=pure | effects=unknown
reads=RESOURCE[+RESOURCE...]
writes=RESOURCE[+RESOURCE...]
serial=host
```

Modeled resources are `host:*`/`host:PATH`, `project:PATH`, `env:NAME`,
`stdio`, `network:*`/`network:ENDPOINT`, `service:NAME`, `scope:NAME`,
`evaluator`, and `actor:LANG[n]`. A user declaration MUST NOT upgrade an
unverified hosted operation to pure. Resource declarations add dependencies;
they MUST NOT erase the conservative `HostWorld` fallback. Authority attributes
describe permission, not an exact effect footprint.

`olangc FILE --target ir --explain-schedule` MUST perform the type solve,
analysis, and admission steps and print the digest bindings, per-operation
evidence provenance, blockers, retained sequence reasons, and legal static
waves without executing any operation. In V6 this inspection surface applies
only to ordinary `.O` HGraphs and MUST identify its runtime snapshot as
`inspection-only`, not as a dispatch-compatible execution context. A reported
wave is evidence of legal readiness,
not proof that every member used a worker, ran together, or fit the pool. Static
waves MUST NOT be presented as dynamic dispatch batches or observed completion
order. The explanation MUST include an advisory realizability marker with
schema ID `oexec.realizability/v1`, headed by
`; ScheduleRealizability oexec.realizability/v1`. Its single `realizability`
record MUST have the following fields and meanings:

| Field | Required value or meaning |
|---|---|
| `status` | `inspection-only`; this is not a dispatch snapshot. |
| `execution-realizable` | `unknown`; the record MUST NOT assert execution feasibility. |
| `dispatch` | `not-run`; inspection dispatches no operation. |
| `scope` | `local-worker-static-wave`; only the worker subset of static Kahn waves is compared with capacity. |
| `worker-count-covers-static-wave` | `not-applicable` when `W=0`; otherwise `yes` exactly when `selected-workers >= W`, and `no` otherwise. |
| `runtime-readiness` | `unknown`; external runtime availability is not established. |
| `placement-lease` | `none`; no current placement authority is minted. |
| `observed-overlap` | `not-run`; inspection provides no overlap observation. |
| `source` | `machine-default` for the derived count or `cli-override` for the inspection-only `--workers N` value. |
| `available-parallelism` | The inspection host's reported value, or `1` when that platform query fails. |
| `admitted-static-max-wave-width` | Maximum total operation count in an admitted static wave, including coordinator-owned operations; it is not a worker-slot demand. |
| `admitted-max-local-worker-wave-width` | `W`, the maximum `LocalWorker` subset of an admitted static wave; it is a sizing heuristic, not a dynamic-frontier bound. |
| `selected-workers` | The positive derived or explicit pool-capacity value. If `W=0`, it is still reported as at least one although execution creates no pool. |

That marker MUST remain outside the admission digest. Neither
`worker-count-covers-static-wave=yes` nor any width/count field proves
simultaneous dispatch, CPU or memory fit, device or I/O capacity, backend
readiness, placement, overlap, or execution realizability. An explicit
inspection override MUST NOT be presented as a host-capacity fact.

The complete JSON explanation MUST use `oexec.schedule-explanation/v2`; its
focused per-operation Why view MUST use `oexec.admission-why/v2`. Archival V1
views remain inspectable only and MUST NOT carry V6 identities.

The explanation MUST also include the nonexecuting hosted-topology prediction
schema `oexec.schedule-prediction/v1`, headed by
`; SchedulePrediction oexec.schedule-prediction/v1`. This record is derived
after admission and remains outside the admission digest; its
`admission-sha256` field MUST equal the digest on the enclosing V6 admission's
canonical digest-binding line. Its single `schedule-prediction` record has the
following fields:

| Field | Required value or meaning |
|---|---|
| `schema` | `oexec.schedule-prediction/v1`. |
| `status` | `admitted-static`; no execution was performed. |
| `provenance` | `evidence-bound-admission`; the topology comes from the admitted plan and blockers. |
| `model` | `unit-cost-shim-hosted-tasks`. |
| `admission-sha256` | Lowercase SHA-256 reference to the enclosing `oexec.admission/v6` record. |
| `task-count` | Number of admitted shim-backed hosted `Exec` operations, regardless of execution lane. |
| `predicted-width` | Maximum hosted-operation cardinality of any weighted-depth layer, or zero when `task-count=0`. |
| `predicted-span` | Number of nonempty hosted-task layers, or zero when `task-count=0`. |
| `span-unit` | `hosted-task-layers`; this is not time. |

Each admitted shim-backed hosted `Exec` operation MUST have unit weight and
every other admitted operation MUST have zero weight. An operation's depth is
its own weight plus the maximum depth of its admitted blockers; roots begin at
their own weight. Operations with unit weight MUST be grouped by positive depth.
For each nonempty group, the explanation MUST emit exactly one
`schedule-prediction-layer index=N operations=[P...]` record. Layer indices
MUST be contiguous and one-based, every listed Plan ID MUST be unique, and the
union of the layers MUST equal the hosted-task inventory. A zero-task
prediction MUST emit width and span zero and no layer records.

The prediction models static dependency geometry only. It MUST NOT be treated
as a duration estimate, resource-capacity proof, dispatch decision, runtime or
placement readiness fact, observed overlap, or execution-realizability claim.

Admitted O-scope loads, source-proven-preparable trees of the four trusted
inline renderers, and explicitly autonomous ephemeral group members execute
through the per-run persistent pool. Enforced strict hosted footprints,
actor-owned persistent environments, renewable-capacity allocation, and
unification with the Request and project schedulers are not V6 behavior.
Legacy compatibility shims remain separately content-bound. The V6
direct-executable manifest additionally opens each unique selected canonical
launcher target once and hashes it, or reuses the digest a private per-user cache
recorded for the same canonical path with an identical file identity (device,
inode, size, mode, mtime and ctime), retains the handle through execution, and
checks its admitted identity immediately before spawn. Backend-scoped manifests carry
the selected absolute invocation paths into the O proxy, so a later `PATH`
candidate is never substituted and multicall symlink names remain intact. A
persistent actor is keyed by a backend launch-generation digest over its
backend-scoped executable set, matching legacy shim artifacts, and the
plan-independent child launch context; it MUST be retired before work under a
different admitted generation. An unrelated backend alone MUST NOT restart it.

This is a direct-launcher guarantee, not a frozen execution closure. A consumed
legacy Python adapter support file is bound only when the selected shim imports
it; adapter-owned tools such as `multipass` and `nix` consume the admitted
backend-scoped absolute paths without restricting subprocesses created by user
Python code. It excludes interpreters selected by shebangs, compiler-driver
subtools, dynamic libraries, and descendants launched by hosted code. Because
the current plan omits
WebAssembly body shape, V6 conservatively requires and binds a complete
text-converter plus runtime catalog alternative (`wat2wasm` or `wasm-tools
parse`) even for an already-binary body. It
also excludes caller initial-scope shape/values, opaque live-actor
state/generation, frozen child environment, Request/project admission authority,
placement-lease freshness, and the final same-principal metadata-check-to-exec
window for path-executed launchers. When a Nix `Request` is actually performed,
its separate Request authority captures one command lease after a cache miss and
shares it across that operation or autonomous batch. Unforced, cached, and
non-Nix Request members MUST NOT require Nix, and inability to capture Nix MUST
remain the affected member's result rather than suppress independent members.
Actor identity in V6 is a serialization constraint only and MUST NOT close an
unknown hosted footprint.

An admitted `ocore_i64` native leaf (docs/OCORE.md, "Admitted scalar native
leaves in ordinary O") divides as NativeIR does. A zero divisor in `udiv`,
`sdiv`, `urem` or `srem` traps at every integer width, and the leaf's
operation fails. Signed minimum divided by `-1` does not trap: `sdiv` yields
the minimum and `srem` yields `0`. This matches WebAssembly for division by
zero and for `rem_s`. It differs only for `div_s` of minimum by `-1`, which
traps in WebAssembly and yields the minimum here.

Graph V2 and Evidence/Admission V6 bind the complete canonical
`FidelityAssessmentV2`, including absence versus an explicit unsupported
assessment. A present Graph V2 `fidelity_assessment` requires legacy
`fidelity` to equal its conservative possible-loss projection. Graph V1,
Evidence/Admission V5, Schedule Explanation/Why V1, and Placement Fragment V1
are archival inspection coordinates. Package 0.3 and
later MUST NOT convert, relabel, reconstruct, dispatch, or authorize them as
current V2/V6 authority. `ExecutionIntentV1` remains deliberately bound to
Graph V1 and the current Catalog V6 projection; matching intent still requires
fresh V6 analysis and admission before dispatch.

---

## 3. OValue: the canonical intermediate value

OValue is a tagged union. Every typed expression evaluates to one. All
inter-language data passing goes through this type - it is the runtime
embodiment of the canonical intermediate form any lossless polyglot system
must have.

Using the Rust enum's variant names and public payload types, its schematic
shape is:

```
OValue  ::= Null
          | Bool       { v: bool }
          | Number     { v: ONumber }
          | Text       { v: OText }
          | Char       { scalar: char }
          | Html       { v: str }                -- trusted HTML fragment
          | StorePath  { path: str }             -- Nix store path
          | Expr       { src: str }              -- quoted O source
          | List       { v: [OValue] }
          | Map        { v: {str: OValue} }
          | Seq        { kind: List | Tuple | Vector, items: [OValue] }
          | Object     { fields: {str: OValue} }
          | EntriesMap { entries: [(OValue, OValue)] }
          | Set        { kind: Ordered | Unordered, items: [OValue] }
          | Symbol     { v: OSymbol }
          | Keyword    { v: OKeyword }
          | Scope      { bindings: {str: OValue} } -- detached lexical snapshot
          | Blob       { v: base64-str, mime: str }
          | Bytes      { v: OBytes }
          | Graph      { root: node_id, nodes: [GraphNode] }
          | Native     { v: ONative }
          | NixExpr    { body: str, deps: [OValue], fingerprint: str }
          | Derivation { drv_path: str, outputs: [str], deps: [OValue] }
          | Request    { kind: RequestKind, source: OValue, fingerprint: str }
          | System     { profile_path: str }
          | Capability { kind: CapabilityKind, identity: str,
                         metadata: {str: OValue} }
          | Snapshot   { kind: SnapshotKind, identity: str,
                         state: {str: OValue} }
          | Thunk      { body: str, deps: [OValue], fingerprint: str }
          | Group      { mode: GroupMode, members: [OValue], fingerprint: str }
          | Error      { msg: str }

ONumber ::= Int         { v: bigint }
          | Rational    { num: bigint, den: bigint }
          | Decimal     { coeff: bigint, exp10: i64, special: option(DecimalSpecial) }
          | BinaryFloat { format: F32 | F64, bits: bytes }
          | BigFloat    { mantissa: bigint, exp2: i64,
                          precision: option(u64), special: option(FloatSpecial) }
          | Complex     { re: ONumber, im: ONumber }

OText    ::= { utf8: str, encoding: option(str) }
OBytes   ::= { bytes: bytes, media_type: option(str) }
OSymbol  ::= { namespace: option(str), name: str }
OKeyword ::= { namespace: option(str), name: str }
GraphNode ::= Value { value: OValue } | Ref { target: node_id }
```

`GroupMode` is one of `batch`, `all`, `any`, `race` - the execution topology
of an `OGroup` (see §3.1).

- `OCapability` is an authority-bearing handle to a privileged resource (file,
  memory region, device, clock, network endpoint, process, service, or system
  activation). A live capability identity is an opaque bearer resolved through
  a private session table. Metadata is descriptive and grants no authority.
- `OSnapshot` is an inert observation of world state captured at a boundary
  (for example a system generation, service state, or filesystem view), rather
  than a live reference such as `OSystem`. Inertness alone does not establish
  cache, replay, or boot-persistence eligibility: each predicate also requires
  every nested state value to satisfy that predicate.

The Rust runtime uses length-prefixed canonical CBOR on the wire; the logical
message shape uses a `"t"` discriminant (shown below in JSON notation):

| Tag | Representative logical JSON form |
|-----|----------------------------------|
| `null`, `bool` | `{"t":"null"}`, `{"t":"bool","v":true}` |
| `number` | `{"t":"number","v":{"kind":"int","v":"42"}}` |
| `text`, `char` | `{"t":"text","v":{"utf8":"hello","encoding":"utf-8"}}`, `{"t":"char","scalar":"λ"}` |
| `html`, `store_path`, `expr` | Tagged trusted HTML, store path, or quoted O source |
| `list`, `map` | Compatibility sequence and string-keyed map projections |
| `seq`, `object`, `entries_map`, `set` | Shape-preserving structural collections |
| `symbol`, `keyword` | Namespace/name symbolic values |
| `scope` | `{"t":"scope","bindings":{...}}` |
| `blob`, `bytes` | MIME-bearing base64 blob or structural byte record |
| `graph`, `native` | Shared-identity graph frame or native capsule |
| `nix_expr`, `derivation`, `request` | Deferred Nix source, derivation, or computation request |
| `system`, `capability`, `snapshot` | Live reference, authority-bearing handle, or captured state |
| `thunk`, `group`, `error` | Deferred shim body, coordination topology, or captured failure |

Legacy `int`, `float`, and `str` tags remain accepted at the hosted IPC
boundary and normalize to canonical `number` and `text` values. Rust OValue
serialization emits the canonical tags; compatibility adapters may still send
accepted legacy forms.

### 3.0 Runtime-boundary contract

The language/runtime contract distinguishes three classes of values:

- **Pure values** - inert scalar data and composites whose children are all
  pure. Dependency-bearing values such as `ONixExpr`, `ODerivation`, and
  `OThunk`, and state-bearing `OSnapshot`, inherit the strongest boundary of
  their contents. `ONative` uses its declared native boundary.
- **Referential values** - live handles into the world whose identity is stable
  as a reference but whose observed state may change (`OSystem`, referential
  native values, and composites containing either).
- **Effectful values** - authority-bearing, scope, request, orchestration, or
  failure values whose meaning depends on execution context (`OCapability`,
  `OScope`, every `ORequest`, `OGroup`, `OError`, effectful native values, and
  composites containing them).

`RuntimeBoundary` is not the cache/replay/persistence order. Those admissibility
questions are decided separately by `is_cache_safe`, `is_replay_safe`, and
`is_boot_persistable`; an effectful request may satisfy a bounded replay rule,
while a snapshot containing a live reference is not automatically persistable.

The runtime MUST preserve these invariants:

1. Every `OValue` is wire-serializable.
2. Cache, replay, and persistence eligibility MUST be decided by their
   dedicated predicates, never inferred from `RuntimeBoundary` alone.
3. Referential values are hashable by handle identity, not by live state.
4. Values that encode authority or world mutation MUST NOT be treated as
   boot-persistable system facts merely because they serialize.
5. A future OS/runtime layer may add richer kinds, but must classify them into
   this same boundary model.

### 3.0.1 System activation authority

System activation has separate mutating and dry forms:

```
activate(store_path [, profile])
dry_activate(store_path [, profile])
activate(system_activation_capability, store_path [, profile])
```

`activate(path[, profile])` requests a real switch and uses the ambient host
authority of the current process, matching what the same user could do from
Bash. `dry_activate(path[, profile])` runs `switch-to-configuration
dry-activate`. If the first argument is a live `system_activation` capability
issued by the current Evaluator, it is an embedding-specific profile guard. The
evaluator checks that private authority table when constructing the guarded
request and again when forcing it. A serialized, forged, revoked,
cross-evaluator, or wrong-profile explicit capability MUST be rejected before
the perform boundary.

### 3.0.2 Hosted backend authority

Hosted backend effects are ambient host-language effects by default. The source
form is:

```
LANG^(body)_LANG
```

The evaluator MUST make all grantable backend rights available to shim
backends: `fs_read`, `fs_write`, `network`, and `process`. This is the normal
Ostadix-lang execution substrate, not a privilege exception. The older
`LANG{cap=NAME,RIGHT,...}^` spelling remains accepted for compatibility and
embedding experiments, but ordinary source MUST NOT require a host-injected
backend grant to access backend capacities.

Deferred Eval requests MUST carry a backend authority identity and right set
and MUST revalidate them immediately before force. In the default evaluator that
identity is the process-local wildcard authority minted at Evaluator startup.

A persistent backend process MUST be keyed by its complete authority policy in
addition to language and environment number. Process reuse MUST NOT cross
authority policies.

Python has no adapter-required source authority. Bash and shell require
`process`. Adapters that compile or launch a target program require
`fs_write` and `process`. Nix evaluators require `fs_read`, `fs_write`,
`network`, and `process`. These requirements are part of `BackendInterface`
and therefore part of executable OIR rather than an evaluator-side name table.
An unregistered shim MUST default to the full authority set. A public or
deserialized OIR program MUST NOT weaken registered adapter requirements;
execution MUST reject an embedded interface that differs from registry policy.

The Rust runtime applies backend policy through Python audit hooks. On macOS it
also installs an operating-system sandbox profile around shim processes. The
default policy is intentionally permissive; these layers are policy plumbing,
not a claim that ordinary O execution contains host-language effects.

### 3.1 Coordination groups

An `OGroup` makes the **execution topology** of several computations explicit
in the value model. Where an `ORequest` names a single deferred computation, a
group names a collection of them plus a `mode` that says how they relate:

| Builtin            | Mode    | Resolution                                                |
|--------------------|---------|-----------------------------------------------------------|
| `batch(a, b, …)`   | `batch` | Run all members; collect every outcome including failures |
| `all(a, b, …)`     | `all`   | Every member must succeed; any failure aborts the group   |
| `any(a, b, …)`     | `any`   | Redundancy/fallback; yields the first member to succeed   |
| `race(a, b, …)`    | `race`  | Latency competition; yields the first member to settle    |

A group performs no work on its own - it is a control value. It is forced by
`now(group)`, by `autonomous(group)`, or at document end under Autonomous
policy.

### 3.2 Group Semantics

#### Construction

`batch`, `all`, `any`, and `race` are **special forms**, not ordinary
functions. Their arguments are evaluated under a capture policy:

- under `Policy::Eager`, members are evaluated as `Policy::Lazy` so request
  chains are captured instead of forced;
- under `Policy::Lazy`, members remain lazy;
- under `Policy::Autonomous`, members remain autonomous, so request chains are
  captured and buffered for the scheduler.

This means that:

```
batch(realise(instantiate($e1)), realise(instantiate($e2)))
```

always builds:

```
Group(Batch, [Request[Realise(Request[Instantiate(e1)])], ...])
```

even when the surrounding policy is Eager. Inside `autonomous(...)`, the same
captured `ORequest` chains are also recorded in the autonomous buffer before
the scheduler flushes.

#### Member evaluation policy

Group members may be already-resolved values, deferred `ORequest`s captured
under the constructor's active capture policy, or nested groups. The group's
`fingerprint` composes from the mode and the **ordered** member content
identities - member order is semantically significant and is never sorted.

#### Empty group behavior

A group with no members is rejected at construction time; calling
`batch()`/`all()`/`any()`/`race()` with zero arguments is a hard error.

#### Batch result shape

`batch(a, b, …)` returns an `OList` with exactly one element per input member,
in declaration order, for ordinary Fresh-mode resolution. A member execution
error is not fatal to the other members: the failed member settles as an
`OValue::Error` in its own slot, so every input slot has a corresponding output
slot, and the other members still return their values. Only member execution
errors are absorbed this way; infrastructure failures, cancellation, and the
Strict cache miss below stay fatal. If any member failed, the batch and the
run are marked failed. When some members succeeded, the batch still yields its
list (failed slots hold `<error>`). When every direct member failed, the batch
yields no value and raises its summary error. These checks read which members
failed, not the value shape, so a member that returns an `OValue::Error` value
did not fail.

A run with any failed member is still a failed run. Every `eval_document*` and
`eval_ir_program*` entry point returns a `BatchMemberFailures` error that
carries the produced value and one record per failed member (its zero-based
index in its own `batch(...)` and its message). A nested batch whose members
all failed is reported once by its summary, since its members are listed on
their own. `O` prints the value, then `error: batch member N failed` for each
record, and exits with status 1.

Under `CacheMode::Strict`, used after an autonomous scheduler flush, a cache
miss is not an ordinary member failure. It is a scheduler invariant failure and
remains a hard error even for `batch`.

#### All failure behavior

`all(a, b, …)` is a hard all-or-nothing barrier. If **any** member fails, the
entire group fails immediately and propagates the first error. Unlike `batch`,
there is no error wrapping - `all` either returns a full `OList` of successes,
or returns an error.

#### Any failure behavior

`any(a, b, …)` returns the **first member to succeed**. Members are tried in
source order; a failing member is skipped and the next is tried. `any` fails
only when every member has failed, in which case the last error is propagated
with an aggregate message noting how many members failed.

#### Race settlement behavior

`race(a, b, …)` returns the **first result to settle**, whether it is a success
or a failure. In sequential mode, the first member always settles first;
remaining members are not consulted. In concurrent mode (when members are
threadable Nix-family Requests), the first channel message wins and remaining
threads run to completion but their results are discarded.

> **Note:** Race does not yet cancel remaining work. After the winner is
> selected, other threads continue executing and are silently dropped. Full
> cancellation (via cooperative tokens or subprocess kill) is a future feature.

#### Nested group behavior

Group members may themselves be groups. `resolve_member` recurses into nested
groups with the same `CacheMode`, so:

```
all(any(a, b), batch(c))
```

resolves as `[first_success_of(a,b), [c]]` - inner topologies are respected.

#### Cancellation status

Race does not cancel losers. Any and Race over concurrent members may leave
background threads running after the winner is selected. Cooperative
cancellation is planned for a future release.

#### Cache behavior

Two resolution modes are used internally:

- `CacheMode::Fresh` - force each member via the active executor; used by
  `now(group)`. This is the standard "resolve right now" path.
- `CacheMode::Strict` - read each member from the scheduler/eval cache; a
  cache miss is a hard error. Used after `autonomous(...)` flush to verify the
  scheduler materialized every buffered request.

#### Scheduler guarantees

The `autonomous(batch(...))` call-expression grammar and the guarantees in this
subsection apply to the authoritative Rust edition. The C17 edition executes
`LANG[*]` operations serially, and the Python reference does not implement the
call-expression grammar needed to parse this wrapper. Consequently,
`o-link --parallel` output currently requires the Rust edition even though
ordinary sequential `LANG[*]` source is supported by all three hosted editions.

Under `autonomous(batch(…))`:

1. The inner requests are buffered (not executed) while evaluating the body.
2. At block exit, the autonomous scheduler flushes the buffer concurrently,
   up to `scheduler.parallelism` threads at a time.
3. Results are written to the L1 memory cache and the L2 disk cache.
4. The batch group is resolved from the cache using `CacheMode::Strict` - a
   cache miss after flush is a hard error, not a silent fallback.

`now(group)` uses the same `resolve_group` path but with `CacheMode::Fresh`,
dispatching threadable members in batches capped at `scheduler.parallelism`.

Design principles:

* **Structurally rich, semantically minimal.** Values carry data and
  self-description (the tag), but no methods and no behavior.
* **`OBlob` carries its own mime type.** This is how a matplotlib figure
  becomes an `<img>` in HTML without either side understanding the other's
  type system - `image/png` is the contract.
* **`OExpr` gives meta-level homoiconicity.** An O program can produce an
  O AST as a value and have it evaluated. Lisp's `quote`/`eval` generalized
  across multiple target languages.

---

## 4. Backend protocol

Every language backend implements:

```python
class Backend:
    name: str                                            # canonical language tag
    def make_env(self) -> Env: ...                       # fresh persistent env
    def render_child(self, v: OValue) -> str: ...       # embed as my source
    def evaluate(self, body: str, env, ctx=None) -> OValue: ...
    # OPTIONAL structural hook (see 2.2):
    def eval_ast(self, node, ctx) -> OValue: ...         # take over child eval
```

* `make_env()`: called once per unique `(L, n)` pair.
* `render_child(v)`: decide how a foreign value looks _as source code of my
  language_. HTML's `render_child(OBlob(png, "image/png"))` returns
  `<img src="data:image/png;base64,…">`. Python's `render_child(v)` returns
  `repr(to_python(v))` so the spliced value is a valid Python literal.
* `evaluate(body, env, ctx=None)`: run / render / transform the body string
  into an OValue. The optional `ctx` parameter gives access to the live
  `EvalContext` (env registry, backend lookup) for backends that need to
  re-enter the evaluator at runtime - e.g. Python uses it to power
  `O.eval(expr)`.
* `eval_ast(node, ctx)` _(optional)_: take full control of child
  evaluation, skipping the default splice flow. Required for `O` (which
  sequences) and `quote` (which captures without evaluating).

`render_child` is a consumer projection, not the OValue lifting map. Its
fidelity is classified as typed (`T`), structural (`S`), human presentation
(`P`), opaque marker (`O`), or source reinterpretation (`R`). Scalar rows enumerate every possible result; a
slash marks a payload-dependent classification. Container rows give the
starting classification before recursive child folding:

| OValue family | Python | Nix | HTML | LaTeX | Markdown | Default | SQL / Shell / JavaScript |
| --------------- | -------- | ----- | ------ | ------- | ---------- | --------- | --- |
| Null, bool | T | T | P | P | P | S | S |
| Integer | T | T/S | P | P | P | S | S |
| Decimal, binary float F64 | T/S | S | P | P | P | S | S |
| Rational, binary float F32, BigFloat, complex | S | S | P | P | P | S | S |
| Text | S | T/S | P | P | P | S | S |
| Char, symbol, keyword | S | S | P | P | P | S | S |
| Bytes with media type | S | S | P | P | P | S | S |
| Bytes without media type | S | O | P | P | P | O | S |
| HTML | T | S | R | P | P | S | S |
| Store path, expr, derivation, system | T | S | P | P | P | S | S |
| Blob | S | S | P | P | P | S | S |
| NixExpr | T | R | P | P | P | S | S |
| Thunk | T | S | P | P | P | S | S |
| List, map | T | T/S | P | P | P | S | S |
| Tuple sequence | T | S | P | P | P | S | S |
| List/vector sequence, set, object | S | S | P | P | P | S | S |
| EntriesMap | S | S | P | P | P | S | S |
| Scope, graph, native | T | O | O | O | O | O | O |
| Error | T | O | P | P | P | O | O |
| Request, capability, snapshot, group | T | O | O | O | O | O | O |

`T` retains the value and its O-level type. For `S`, portable payload or
structure survives, but O-level tags or auxiliary metadata may be erased. `P`
is an intentional human-facing presentation, and `O` retains only an
identifying marker or summary. `R` means the receiver deliberately interprets
the value as syntax; it asserts neither value preservation nor confinement.
Explicit code holes are `R` regardless of the ordinary scalar row. Python Decimal is `T` only for a
renderer-admitted exact Decimal shape within its portable bounds, and F64 is
`T` only for an eight-byte payload; otherwise those forms are `S`. Nix integer
is `T` only in the signed 64-bit range, and Nix Text is `T` only with explicit
`utf-8` encoding metadata and no NUL; otherwise each is `S`. A Nix map starts
at `S`, rather than `T`, when any key contains NUL; such keyed containers use
an entries list with domain-separated Unicode code-point keys so
otherwise-colliding payloads remain reconstructible.

Every recursive container MUST then fold all child classifications, so its
result is no stronger than its least faithfully rendered child; `EntriesMap`
MUST fold both keys and values. Reachable source reinterpretation propagates
as `R` through that container; a wrapper cannot upgrade raw code to a typed
literal classification. Implementations MUST classify every OValue
variant for every registered renderer. An opaque value MUST render an
identifying marker rather than silently disappearing.

`RenderFidelity` remains a descriptive, recomputable renderer-local API. It is
not a static OIR fact or a new admission/wire schema. Actual receiver-fragment
preparation also records its classification in the additive
`ExecutionTrace.source_renderings` field exposed under
`execution_evidence.trace.source_renderings` by the Rust CLI.

Each `ostadix.source-render-observation/v1` record has phase `prepared` and scope
`rendered_fragment_not_guest_execution`. It names receiver/child plan IDs,
language, renderer, role (`value` or `explicit_code`), value type, fidelity and
`reinterpreted_as_code`; it hashes the canonical observed value and exact
rendered UTF-8 fragment without adding their raw contents. The optional
`final_body_sha256` hashes the completed receiver splice buffer before any
backend-owned wrapper, prelude or control framing. It is absent after partial
preparation failure. It does not identify the entire generated guest program.

Denied or unused quoted regions produce no invented preparation records.
Prepared records survive later guest failure; a prepared record alone proves
neither dispatch nor successful execution. Partial preparation (including a
later NUL refusal) can leave fragment records without a completed-body hash.
Shared serial/graph body preparation and autonomous shim preparation are
instrumented; trusted inline presentation-only worker fast paths are explicitly
outside this observation coverage. Code-bearing Invoke bodies cannot use that
presentation-only fast path. Existing lifecycle publication/discard events
remain the execution-settlement evidence. No prepared body hash becomes a
pre-admitted body identity or grants authority.
Within a single renderer, nested values use the weaker reachable
classification; the specification does not impose a global order between
`Structural` and `Presentation`, which are not jointly reachable for any
current renderer.

This rendering vocabulary is distinct from `Fidelity` and
`FidelityAssessmentV2`, which describe backend value crossings. No conversion,
common `Crossing` carrier, or Galois connection between those domains is
implemented. In particular, `RenderFidelity::Opaque` carries neither an exact
`AnnotationKind` loss set nor an independent presentation intent, so deriving
either would invent information that the renderer did not report.

### 4.1 Literal, presentation and explicit-code profiles

The revised source data/code guard is implemented in Rust, the Python reference
and C17, with separate edition-specific tests and carrier limits. Prepared-fragment
observations and ordinary admission here apply to the Rust runtime; they do not
establish reference-edition evidence, deadline or checkpoint equivalence. The
unchanged legacy C++ prototype is outside this qualification. Fresh runtime
results must identify the exact edition and source tested.

The declared executable literal/lexical profiles are Python, SQLite SQL,
Bash/shell, JavaScript, and the Nix-family tags `nix`, `nix_expr`, `nix_store`,
`nixos_test`. The low-level lexical alias inventory is unit-checked against
the compiled catalog; it does not import the higher-level catalog into the
parser. TypeScript is not
catalog-registered; related syntax does not establish a supported backend.
The lexical validator is conservative. Unsupported contexts around ordinary
holes include Python f/t-strings; JavaScript template and Nix string interpolation;
shell command/arithmetic substitutions, complex parameter expansions and array
subscripts and `[[` conditions; shell heredocs, backslash-newline joins
and unproven word-internal `#` contexts; ambiguous JavaScript slash forms; Nix indented
strings and unquoted path/search-path prefixes; and bare Python/JavaScript
backslashes that create line-join or escaped-token ambiguity. JavaScript comment
recognition also covers Annex B HTML-like and hashbang comments. An unsupported
prefix may leave context unknown for later ordinary holes even after it appears
to close. Simple native shell `${name}` remains supported, and code-free guest
source is unchanged. Passing this bounded validator is not proof that arbitrary
parent code is valid, harmless, or accepted by a complete guest grammar.
The Bash profile consumes an active `$'` quote introducer and native `$$`
parameter separately; an escaped dollar does not introduce ANSI-C quoting.
The `shell` backend may use a POSIX shell without that grammar, so ordinary
holes following `$'` are conservatively unavailable in that profile.

SQL ordinary insertion uses one SQL value expression: NULL, boolean/numeric
projection, or quoted text with apostrophes escaped. Rust and Python carrier
paths support NUL text using an explicit hexadecimal-to-text construction;
C17 rejects embedded-NUL text that its C-string carrier cannot preserve. Shell insertion quotes the complete
rendered payload as one literal word. JavaScript quotes strings and recursively
projects the supported structural forms. These may erase O-level tags or lose
numeric precision; syntactic confinement and `RenderFidelity` are distinct
from an exact semantic-preservation theorem. SQL text containing carriage
returns also uses the hexadecimal construction, preserving bytes across the
CLI file reader's newline normalization.

A lexical guard is not a complete guest parser or an effect-safety proof.
Authored `eval`, Bash `let`/`declare -i`, existing integer-variable attributes
and other code-consuming APIs can deliberately reinterpret data at execution
time, just as Python `eval` can. Their authority and effects remain the guest
program's responsibility. A `source_renderings` value role describes ingress
projection, not every subsequent use of that value inside the guest.

The text, HTML, Markdown and LaTeX profiles are intentional presentations,
not executable-language confinement or HTML sanitization contracts. An OValue
HTML fragment in the HTML renderer is trusted active markup and therefore
`Reinterpretation`; a NixExpr projected as Nix source has the same distinction.
For an unknown executable profile, ordinary holes fail closed. Explicit
`$!name` code holes remain available with no confinement claim and no additional
authority. Code-free guest source follows its existing backend execution path.

Migrate source according to the intended boundary:

| Intent | Supported form | Invalid assumption |
|---|---|---|
| Python value | `python^(__oval_result__ = $name)_python` | Manually putting guest quotes around an O hole is unnecessary and rejected. |
| SQLite text value | `sql^(SELECT $name AS who;)_sql` | `SELECT '$name'` does not turn an O hole into a safe SQL string. |
| Existing shell binding | `bash^(printf '%s\n' "${s}")_bash` | Quoted `"$s"` is an O hole, not native `${s}` syntax. |
| Deliberate receiver code | `$!name` as an immediate foreign-body hole | `code(...)` grants neither authority nor a globally sticky code tag. |

The [seven original witnesses](evidence/public-contract-20261111/README.md)
retain controls, actual source-interpretation failures, syntax failure and
external timeout. The [fixture inventory](tests/fixtures/foreign-splice-witnesses.json)
and [contract tests](tests/foreign_splice_contract.rs) identify the seven inputs
and revised oracles; executed results retain separate source/tool coordinates. The [focused research note](docs/research/fidelity-boundaries.md)
states a conditional grammar-skeleton proposition and the assumptions the
implementation must separately justify. The [portable reproduction runner](scripts/reproduce_splice_contract.py)
keeps baseline observations distinct from revised-contract positive and
negative probes. Source-closed ordinary rendering and explicit code still use
the existing V6 ordinary admission boundary; they do not merge Request or
project scheduling into it.

The Python renderer uses `OOpaqueValue` for O-specific tagged values with no
native Python form. That handle MUST retain the complete wire object and MUST
round-trip it unchanged. Deserializing such a handle MUST NOT create a private
capability broker binding.

---

## 5. Output rendering

An O document evaluates to a single root OValue. The CLI's final rendering
step converts that OValue to the user-requested target format:

* `--as auto` (default): target format is determined by the root expression's
  own language - an `html^(…)_html` root prints HTML, a `markdown^(…)_markdown`
  root prints Markdown. When the root is `O^(...)_O`, the format is
  inherited from the **first substantive inner expression**.
* `--as html | markdown | latex | text`: force that backend's `render_child` as
  the final rendering step, regardless of root language.
* `--as json`: dump the OValue JSON - useful for debugging.

### 5.1 `O^` root: sequence rendering

When the root expression is `O^(...)_O` and it evaluates to an
`OList` (multiple children), each item is rendered independently via
the target backend's `render_child` and then concatenated with `\n`.
This is the difference between a document that happens to be a list
of HTML fragments (which should become a single HTML document) versus
a list literal being rendered (which should become `<ul>...</ul>`).

This decouples source format from output format: the same `.O` file can render
to multiple targets by invocation. The source is the expression tree; the
output is one rendering of that tree.

---

## 6. Currently-registered languages

### Rust runtime (`src/main.rs`)

| Tag          | Aliases | Backend behavior                                              |
|--------------|---------|---------------------------------------------------------------|
| `python`     | `py`    | Real execution via `backends/python_shim.py`. Persistent globals per env. Returns last expr. Supports `O.eval`/`O.quote`. |
| `html`       |         | Inline: body returned as `OHtml`. `render_child` makes blobs into data URLs. |
| `markdown`   | `md`    | Inline: body returned as `OText`. Markup passthrough with value splicing. |
| `latex`      | `tex`   | Inline: body returned as `OText`. Passthrough with value splicing. |
| `text`       | `plain` | Inline: body returned as `OText`. Passthrough. |
| `O`          | `o`     | Inline: sequences children left-to-right; returns last non-null value. |
| `quote`      |         | Inline: captures body as `OExpr` without evaluating. No subprocess. |
| `nix`        |         | `backends/nix_shim.py`. Evaluates Nix expressions. |
| `nix_expr`   |         | Inline: captures body as lazy `ONixExpr` (deferred Nix eval). |
| `nix_store`  |         | `backends/nix_store_shim.py`. Materialises a store path. |
| `nixos_test` |         | `backends/nixos_test_shim.py`. NixOS integration test runner. |
| `bash`       |         | `backends/bash_shim.py`. Executes Bash and returns stdout. |
| `shell`      |         | `backends/shell_shim.py`. Executes POSIX sh and returns stdout. |
| `voice`      |         | Speaks the trimmed literal body with macOS `say`. Lee Ostadi’s Personal Voice is first; Aaron Compact is used only if that voice does not open. The result is the spoken text, not `say` stdout. `backends/voice_shim.py` serves the other editions. A value hole is rejected. |
| `rust`       |         | `backends/rust_shim.py`. Compiles with rustc, runs, and returns stdout. |
| `racket`     |         | `backends/racket_shim.py`. Executes Racket and returns stdout. |
| `cpp`        |         | Compiles C++17 with g++, runs, and returns stdout. |
| `csharp`     |         | Compiles and runs through .NET or Mono. |
| `haskell`    |         | Executes through runghc or ghc. |
| `lisp`       |         | Executes through Guile, Chicken, or Chez Scheme. |
| `common_lisp`|         | Executes through SBCL, ECL, CLISP, or CCL. |
| `sql`        |         | Rust uses a persistent SQLite CLI connection/private DB; Python shim paths have their own state policy. |
| `ruby`       |         | Executes with Ruby. |
| `matlab`     |         | Executes with Octave or MATLAB. |
| `mathematica`|         | Executes with WolframScript. |
| `webassembly`|         | Converts WAT when needed and runs with Wasmtime or Wasmer. |
| `java`       |         | Compiles with javac and runs with java. |
| `javascript` |         | Executes with Node.js. |
| `ocaml`      |         | Interprets or compiles with the OCaml toolchain. |
| `go`         |         | `backends/go_shim.py`. Builds a whole `package main` program with `go build`, runs it, and returns stdout. |
| `erlang`     |         | `backends/erlang_shim.py`. Runs the block as an escript with a `main/1` and returns stdout. |
| `kotlin`     |         | `backends/kotlin_shim.py`. Compiles with kotlinc to a runnable jar, runs it with java, and returns stdout. |
| `typescript` |         | `backends/typescript_shim.py`. Type-checks and compiles with tsc, runs the result with Node.js, and returns stdout. A type error fails the block. |
| `lua`        |         | `backends/lua_shim.py`. Runs the block as a script on Lua 5.3 or newer and returns stdout. O values are Lua globals; lists and maps are tables. Reading a value Lua cannot hold fails the block. A `{defer}` block gets no O values. |

### Python reference implementation (`o_lang/`)

Same core tag set minus Rust-only orchestration extensions.
`quote` and `O` are structural backends implemented via `eval_ast`.
Let-bindings (`let NAME = LANG^(...)`) and `$var` substitution are supported.
Sequential `LANG[*]` blocks use fresh evaluator state per occurrence. General
call-expression grammar, including `autonomous(batch(...))`, is not implemented.

Adding a new language: write a Backend subclass, add it to
`o_lang/backends/__init__.py::default_registry`, and add the tag to
`REGISTERED_LANGUAGES` in `parser.py`.

---

The teardown and session knobs, `O_BACKEND_SHUTDOWN_TIMEOUT_MS`,
`O_BACKEND_MAX_OPEN_SESSIONS` and `O_BACKEND_MAX_OPEN_SESSIONS_PER_BACKEND`,
are validated when a backend starts, so a file that starts no backend ignores
them. Surrounding whitespace is trimmed; any other malformed, zero or (for the
shutdown budget) oversized value fails that start and every later use, never a
silent default.

## 7. Known limitations / current status

* **`$var` splice** is supported for top-level `let` bindings in both
  runtimes. Variable references inside nested typed-expression bodies in the
  Rust runtime work through lexical scope passed into OIR `Exec`. `let`
  bindings are the only global persistent O scope. While lowering OIR to the
  execution plan and HGraph, each shim block is given only the visible `let`
  bindings whose names its body references, either as a `$name` splice or as a
  whole identifier token anywhere in its OIR subtree, including nested typed
  blocks, and this applies to each branch of `autonomous(...)` and
  coordination groups separately. Shell blocks (`bash`, `sh`, `shell`) are the
  exception: they use only the reference rules below, which also cover bare
  names in arithmetic contexts and array subscripts, not whole-token matching.
  Access that does not name a binding gets nothing: Python `globals()`,
  `vars()`, or frame access, JavaScript `globalThis` or a read of the script
  source, a shell `${!name}` indirection, and a child process reading
  environment variables by a computed name see only the referenced bindings.
  `O.scope` inside a block and an O-level `scope()` call are O syntax and
  reference every visible `let` binding, and `O.eval` of a quoted expression
  references the names that expression uses. Variables created inside a block
  belong to that block's environment: a plain block such as `bash^(...)_bash`
  or `python^(...)_python` is ephemeral, and its state disappears when the
  block finishes. A numbered environment such as `bash[0]^(...)_bash[0]` or
  `python[0]^(...)_python[0]` keeps its interpreter state across blocks with
  the same number and never shares it with another number. In a numbered bash
  environment, an injected `let` value with an ordinary name is unset after
  each block that references it, so it does not persist as session state. A
  `let` named like a writable bash special (`PATH`, `HOME`, `IFS`, `LC_*`) is
  the exception: it is neither restored nor unset, and stays as the last block
  left it (see below). Shell blocks (`bash`, `sh`, `shell`) receive no `let`
  bindings as environment variables. A shell block reads a `let` value through
  a `$name` splice, which O substitutes into the block text. A bash block also
  references a `let` through braced parameter expansion: `${name}`,
  `${#name}`, or `${name` followed by an operator such as `:-`, `%`, `/`, or
  `^`. Each such reference is a data edge from the binding to the block. A
  reference is a textual occurrence, not a shell parse: `'${x}'` in single
  quotes, a `# ${x}` comment, and a quoted heredoc body also count, which only
  over-includes. `\${x}`, like `\$x`, is the opt-out escape: no edge and no
  value. The value is assigned with `declare +x` just before that block only,
  so bash evaluates the operator itself, child processes never see it even
  when the name was already exported, and in a numbered environment it takes
  precedence over a session variable of the same name. Text, numbers, and
  booleans arrive as their scalar text; a list, map, null, or other value
  arrives as the text the `$name` splice renders. A value with a NUL byte is
  an error. A `let` named like a readonly bash variable (`UID`, `EUID`,
  `PPID`, `BASHPID`, `SHELLOPTS`, ...) that a bash block references is a
  compile error. A writable bash special such as `PATH`, `HOME`, `IFS`, or
  `LC_*` must hold text. A block that references it, including through a
  `$name` splice, assigns the `let` value with the export flag unchanged, and
  nothing restores or unsets it afterwards: in a `bash[N]` session the `let`
  takes effect from the first block that names it and stays for later blocks
  exactly as left, whereas plain blocks are fresh processes, so a later plain
  block that does not name it sees the host value. A block that names such a
  `let` and then runs `export PATH=...`, or `cd` for `PWD`, keeps its own
  change for later blocks, since nothing restores the special. The readonly
  check covers the document's own `let` bindings; a readonly name that reaches
  a block another way, such as an embedder's base scope, fails at runtime
  instead, because every injected assignment is checked. Bash also reads a
  bare name as a variable in arithmetic context, so a bare `let` name is a
  reference there too, with the same edge and injection: inside `$(( ))`, `((
  ))`, `for (( ; ; ))`, and `$[ ]`; in the arguments of the `let` builtin; on
  the right of a `declare -i`, `local -i`, or `typeset -i` assignment in the
  same statement; in the offset and length of `${s:offset:length}`; as an
  operand of the `[[ ]]` operators `-eq`, `-ne`, `-lt`, `-le`, `-gt`, and
  `-ge`; and in any array subscript, `name[...]=` or `${name[...]}`. A `let`
  name in a subscript counts as a reference whatever the array kind. `[[ ==
  ]]`, `!=`, and `=~` compare strings and are not references, and `[ ]` or
  `test` is not arithmetic. These rules are textual as well: `((`, `name[`,
  `let`, or `[[` inside quotes, comments, or heredocs also count, which only
  over-includes, and `\$((x))` or `\$[x]` opts out like `\${x}`. A bare word
  such as `v=name` is not a reference, and indirection `${!v}` names no
  binding. Names built at runtime get nothing: with `v=name`, both `${!v}` and
  `$((v + 1))` read an unset `name`, and the same holds for a later plain
  assignment to a `-i` variable, a nameref (`declare -n`), and `eval`. Session
  variables of a `bash[N]` environment must be read as `\$z`, because O
  splices every `$IDENT`; `$z` is an O splice and fails as an undefined
  variable. Any session variable with a `let`'s name, other than a writable
  bash special, is unset after every block that references that `let`,
  including the block that assigned it, so a later block that does not
  reference the `let` sees it unset. Sibling `bash[N]` branches of one
  `batch(...)` or other parallel group share the one session of environment N:
  they run in no fixed order and never concurrently, and each sees whatever
  state the other left behind, so a result that depends on which branch ran
  first is order-dependent by design. If a block ends the session, for example through
  `exit` or a failing command under a persisted `set -e`, the block fails with
  a message saying the session ended, and the next block of that environment
  starts a fresh session. Bash error messages name the block as `bash: line
  N:` with the block's own line numbers. In bash blocks a bare `$name` is
  always an O splice, so a bash local or session variable must be written
  `\$name`. Each plain bash block runs in a fresh bash under one long-lived
  helper per pooled slot/session; the helper spawns the first block's bash at
  startup and the next block's bash before it answers, when the plan has
  another plain block ahead. That helper, never the O process, is the
  subreaper of everything the block starts. On a cancel, and when O dies (the
  helper's parent death signal), the helper gets SIGTERM, stops its bash and
  every job the same way, and exits. The block ends at
  the end-of-script sentinel line, not at stdout EOF, so a job holding stdout
  open cannot stall it: when the block ends, every background job it left,
  including ones detached with `setsid`, `nohup`, `disown`, or a double fork,
  is killed and reaped within 2 s, and stderr says `bash block left N
  background process(es); they were stopped`. N is the number of distinct
  live (non-zombie) processes below the helper other than the block's own
  bash, taken once, when the block's bash has exited and before anything is
  signalled, so `sleep 900 | sleep 901 & setsid sleep 902 &` gives 3 on every
  run. On a cancel the snapshot is taken when the helper's SIGTERM arrives,
  so it also counts the block's foreground command, and stderr says `bash
  block cancelled; stopped N process(es)`: the same block cancelled
  while `sleep 60` runs in the foreground gives 4. A process list that cannot
  be read fails the cleanup, but the walk still kills every job it can list.
  The line is written once the cleanup has finished. A process still
  alive after the 2 s, or a process list that cannot be read, fails the block
  with `bash job cleanup failed: ...`, which names the pids, and the helper is
  retired. A `bash[N]` session's jobs live until the session ends, and are
  stopped the same way then: on its shutdown, on a cancel, and when its stdin
  closes (O exiting, or killed), without a notice unless cleanup fails. A descendant that makes
  itself a subreaper, or one started by an external service manager, is not
  caught; only a cgroup could hold it. Effect ordering is unaffected: source
  sequence edges and resource-state chains are independent of these data
  edges. The Python ref impl threads the complete scope through
  `_eval_expression`.
* **Async coordination.** `{lazy}` and `{defer}` attributes create
  deferred Requests (Thunks). Lazy requests can be auto-forced by a splice;
  deferred requests require explicit `now()`. `lazy(…)` and `autonomous(…)`
  switch policy for their planned child region. When `now(group)` is called,
  Nix-family Request members (`Instantiate`, `Realise`) and dry activation are
  dispatched as concurrent threads; real activation remains evaluator-local;
  `any(…)` returns the first success, `race(…)` returns the first result
  (success or failure). Eval Requests and nested plain values resolve serially.
  Full cancellation and async I/O are future work.
* **`O.eval` same-environment recursion.** The callback uses a caller snapshot
  or explicit OScope and keeps callback writes local. A callback
  cannot execute the same persistent backend environment that is currently
  waiting for the callback result; nested backend work must use another
  environment index.
* **Optional runtime dependencies.** Executing shims report an explicit error
  when their target interpreter or compiler is not installed locally.
* **Python ref impl** (`o_lang/`): maintained as a readable reference and test
  harness. The Rust runtime is the authoritative implementation.

---

## 8. Versioning

This spec accompanies the Unreleased package v0.4.0 line. The immutable v0.3
tag added the
publishable explicit-shim `ostadix-api` embedding facade while retaining the
root `o-lang` implementation package. The post-tag Unreleased tree moves that
same runtime implementation into `ostadix-api` and retains `o-lang` as its
compatibility/CLI shell; this ownership change does not alter the language
semantics below and is represented by the synchronized 0.4.0 engine/shell
package coordinate before publication.
Protocol and evidence coordinates remain independently versioned. The earlier
v0.2 bump reflected:
- `OExpr` wire format and `quote^` / `O.eval` semantics are now implemented in both runtimes.
- `OValue` wire format table expanded with all Rust-runtime types.
- `let` binding and `$var` substitution work in both runtimes.
- Registered-language table updated with all registered backends and their
  implementation status.

Breaking changes to OValue or the Backend protocol
will bump the minor version until v1.0.

Author: Lee Daghlar Ostadi
