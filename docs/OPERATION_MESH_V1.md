# Automatic admitted operation placement V1

Status: local prototype. This is a distinct, opt-in policy for ordinary OIR
HGraphs, separate from project-route mesh and explicit single-provider Fabric.
No deployment, automatic enrollment or hardware qualification is implied.

## Execution and authority

`OperationMeshExecutionConfigV1` accepts a local worker count, an explicit local
execution-time estimate, and an enrolled pool of `(RemotePureExecutionConfigV1,
OperationMeshCostV1)` pairs. Install it with
`Evaluator::with_operation_mesh_execution`. Ordinary parsing, fresh V6 admission,
readiness, resource/control dependencies, candidate validation, provisional
publication and deterministic settlement remain coordinator-owned.

Only admitted trusted-inline renderers whose exact source closure and portable
values pass the existing M3 preparation gate can move. Other worker adapters,
including scope loads and native leaves, execute locally. Graphs containing
autonomous hosted workers retain the complete original local execution path
to preserve synchronous nested-evaluator callbacks.
Hosted/persistent state remains at its original owner. No new effect declaration
can upgrade an operation's admission. The existing explicit remote policy keeps
its strict validation and no-fallback behavior.

## Authenticated peer pool

Peers retain their existing pinned TLS identities, node receipt key, node
generation, execution-cell incarnation, Fabric issuer enrollment and placement
policy bindings. Pairing and execution-authority enrollment remain separate.
The embedding selects this pool from its existing trusted peer configuration;
this version does not scan the LAN or automatically enroll new machines.

`o-node serve --operation-mesh-slots N` requires explicit Fabric configuration
and opts into the additional `ostadix-operation-mesh/1` ALPN on the same mutually
authenticated listener. Ordinary server builders do not advertise this route.
Frozen Mesh V1/V2, Hosted V1/V2 and Fabric V1 records are unchanged. The new
read-only control route uses bounded, length-prefixed, byte-canonical JSON, rejects unknown
fields and trailing frames, and requires authenticated TLS end-of-stream.
It returns a nonce-bound profile naming the actual architecture, OS, provider
incarnation, receipt key, supported renderer implementation pipelines and free
shared execution slots. The client checks the pinned server principal and node
coordinates before using it. These are authenticated observations from a trusted
provider, not independent hardware attestations.

Profiles expire at the provider after two seconds. The provider retains a
bounded set of 256 live observations. Overflow rejects a query before execution;
the automatic policy may retain local placement. A signed V3 submission binds
the exact profile observation, target descriptor and one-slot reservation.
The provider rechecks that binding and atomically reserves capacity before
durable attempt acceptance. Duplicate handling remains ledger-owned. In the
shared Mesh/Fabric listener, project actors and operations reserve from the same
slot pool. Legacy Mesh capacity responses still describe the actor ledger; the
operation profile is the shared-pool observation and live admission is final.

A slot bounds logical executions, not CPU isolation or memory enforcement.
Nonzero memory/scratch reservations remain unsupported for operation execution.
No GPU reservation or actor-state migration is introduced. Permits are released
when their physical execution path exits after recording its terminal outcome;
lease expiry alone never releases a still-running operation.

## Placement and dependency transfer

Caller-supplied costs are advisory nanosecond estimates: execution, RPC setup
and round trip, per-input-byte cost, and per-output-byte cost. Unknown costs are
not fabricated. The first policy compares ready operations against a local
baseline; busy local capacity is estimated as one extra local wave. This is a
greedy baseline, not a global makespan optimizer or an exact release forecast.
A remote cost lower bound can select locality without any profile request.

For eligible candidates, the policy queries authenticated capacity, prepares
the exact admitted capsule/source closure and estimates encoded request bytes
plus the bounded output cost. Local and per-target in-flight permits prevent
unbounded submissions. A temporarily unavailable lane can defer an operation;
the coordinator waits for an actual completion rather than reporting false
progress or adding a graph-wide wave barrier. Decisions are available through
`config.decisions()` and remain descriptive, unsigned diagnostics.

Inputs are frozen at the coordinator and carried inline in the existing
canonical capsule. Results return through the existing Fabric candidate path.
Thus dependencies between remote producers and consumers relay through the
coordinator, even when both use the same peer. Existing M2 value allowlists,
64 KiB capsule and 16 KiB candidate limits remain enforced. No owner reference,
ambient scope or HGraph control token is reinterpreted as a portable value.
There is no CAS object plane, worker cache, compression or direct peer transfer.

## Failure boundary

A failed profile query or rejected portable preparation precedes submission;
the peer can be excluded and local placement remains eligible. After a remote
attempt is selected, TLS/transport/binding/deadline/provider failures abort
through the existing infrastructure path. There is no local renderer fallback,
automatic attempt replay, pure retry, cancellation extension or coordinator
crash recovery. In particular, a live-capacity rejection at submission currently
aborts rather than automatically replanning the graph. This conservative MVP
does not implement the later safe-prestart-retry optimization from the design.

Workers return inert candidates and cannot publish graph values, advance
resources, choose winners or commit effects. Native machine-code kernels need
separate per-ISA realization contracts and qualification. This profile can
choose compatible renderers across heterogeneous enrolled peers, but no native
or heterogeneous hardware support is established merely by architecture labels.

## Validation

The same-host integration test in `tests/execution_fabric_two_node.rs` covers
automatic placement to two independent node processes plus local execution in
one program, real portable dependency movement, result/scope equality with local
execution, local choice under high communication estimates, loss before placement and continued Hosted
and Mesh compatibility. The test uses explicit cost fixtures, not measurements.
Provider tests cover exhaustion before realization, duplicate handling and
unsupported/stale reservation bindings. A Mesh test covers one shared final
slot. Existing Fabric tamper/replay/restart/canonicality tests remain relevant.

Run focused checks from a checkout without installation:

```sh
cargo test -p ostadix-api --lib hosted_remote::fabric
cargo test -p ostadix-api --lib project_actor_and_fabric_permits
cargo test --test execution_fabric_two_node
cargo test --test hgraph_observational_confluence --test oir_physical_execution
```

Same-host process/TLS tests do not prove distinct kernels, physical multinode
execution, cross-ISA equivalence, hardware capacity enforcement or speedup.
