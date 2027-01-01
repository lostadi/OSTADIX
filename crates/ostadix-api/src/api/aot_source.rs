//! Versioned compile-time source inventory for generated Ostadix runtimes.
//!
//! This lives with the engine so a packaged compiler consumes engine-owned
//! bytes through its dependency instead of reaching into a workspace sibling.

// ─────────────────────────────────────────────────────────────────────────────
// Runtime source files — embedded at olangc's own compile time.
//
// These are written verbatim into the temp project so the generated binary
// gets an identical copy of the Ostadix-lang runtime.  When the runtime changes,
// olangc must be recompiled for those changes to appear in newly compiled
// .O programs.
// ─────────────────────────────────────────────────────────────────────────────

pub const RUNTIME_VALUE_RS: &str = include_str!("../value.rs");
/// Exact shared-helper names used by adapter admission in generated runtimes.
pub const RUNTIME_SHIM_SUPPORT_NAMES: &[&str] = crate::shims::BUNDLED_SHIM_SUPPORT_NAMES;
/// The private temp-directory helper the project materializer calls through
/// `crate::shims`, shared byte for byte with the engine.
pub const RUNTIME_PRIVATE_DIR_RS: &str = include_str!("../private_dir.inc.rs");
pub const RUNTIME_CANCELLATION_RS: &str = include_str!("../cancellation.rs");
pub const RUNTIME_PROGRESS_RS: &str = include_str!("../progress.rs");
pub const RUNTIME_STEP_KNOBS_RS: &str = include_str!("../step_knobs.rs");
pub const RUNTIME_CAPABILITY_RS: &str = include_str!("../capability.rs");
pub const RUNTIME_ENVIRONMENT_RS: &str = include_str!("../environment.rs");
pub const RUNTIME_PARSER_RS: &str = include_str!("../parser.rs");
/// Authored capture syntax is part of the generated parser source closure.
pub const RUNTIME_PARSER_RETURNS_RS: &str = include_str!("../parser/returns.rs");
pub const RUNTIME_IR_RS: &str = include_str!("../ir.rs");

/// The exact owned native computation core, shared with the ordinary engine.
pub const RUNTIME_NATIVE_LEAF_IDENTITY_RS: &str = include_str!("../native_leaf_identity.rs");
pub const RUNTIME_LIFECYCLE_TRACE_RS: &str = include_str!("../lifecycle_trace.rs");
pub const RUNTIME_NATIVE_LEAF_RS: &str = include_str!("../native_leaf.rs");
pub const RUNTIME_NATIVE_LEAF_CHILD_WATCH_RS: &str = include_str!("../native_leaf/child_watch.rs");
pub const RUNTIME_OCORE_NATIVE_SOURCES: &[(&str, &str)] = &[
    ("mod.rs", include_str!("../ocore/native_core.rs")),
    ("common.rs", include_str!("../ocore/common.rs")),
    ("native_abi.rs", include_str!("../ocore/native_abi.rs")),
    (
        "native_branch_protection.rs",
        include_str!("../ocore/native_branch_protection.rs"),
    ),
    (
        "native_floating_helpers.rs",
        include_str!("../ocore/native_floating_helpers.rs"),
    ),
    (
        "native_codegen.rs",
        include_str!("../ocore/native_codegen.rs"),
    ),
    ("native_eh.rs", include_str!("../ocore/native_eh.rs")),
    (
        "native_exception_codegen.rs",
        include_str!("../ocore/native_exception_codegen.rs"),
    ),
    ("native_ir.rs", include_str!("../ocore/native_ir.rs")),
    (
        "native_thread_read.rs",
        include_str!("../ocore/native_thread_read.rs"),
    ),
    (
        "native_platform.rs",
        include_str!("../ocore/native_platform.rs"),
    ),
    (
        "native_machine_ir.rs",
        include_str!("../ocore/native_machine_ir.rs"),
    ),
    (
        "native_machine_verify.rs",
        include_str!("../ocore/native_machine_verify.rs"),
    ),
    (
        "native_machine_aarch64_restore.rs",
        include_str!("../ocore/native_machine_aarch64_restore.rs"),
    ),
    (
        "native_machine_rv64_restore.rs",
        include_str!("../ocore/native_machine_rv64_restore.rs"),
    ),
    (
        "native_machine_stack.rs",
        include_str!("../ocore/native_machine_stack.rs"),
    ),
    (
        "native_machine_asm_reader.rs",
        include_str!("../ocore/native_machine_asm_reader.rs"),
    ),
    (
        "native_machine_asm_reader_inventory.rs",
        include_str!("../ocore/native_machine_asm_reader_inventory.rs"),
    ),
    (
        "native_machine_asm_reader_inventory_tests.rs",
        include_str!("../ocore/native_machine_asm_reader_inventory_tests.rs"),
    ),
    (
        "native_machine_asm_unit.rs",
        include_str!("../ocore/native_machine_asm_unit.rs"),
    ),
    (
        "native_machine_x86_moves.rs",
        include_str!("../ocore/native_machine_x86_moves.rs"),
    ),
    (
        "native_machine_asm_unit_tests.rs",
        include_str!("../ocore/native_machine_asm_unit_tests.rs"),
    ),
    (
        "native_machine_asm_unit_artifact.rs",
        include_str!("../ocore/native_machine_asm_unit_artifact.rs"),
    ),
    (
        "native_machine_asm_unit_artifact_tests.rs",
        include_str!("../ocore/native_machine_asm_unit_artifact_tests.rs"),
    ),
    (
        "native_machine_source_driver.rs",
        include_str!("../ocore/driver/configured_assembly.rs"),
    ),
    (
        "native_machine_unit.rs",
        include_str!("../ocore/native_machine_unit.rs"),
    ),
    (
        "native_machine_lift.rs",
        include_str!("../ocore/native_machine_lift.rs"),
    ),
    (
        "native_machine_lift_dispatch.rs",
        include_str!("../ocore/native_machine_lift_dispatch.rs"),
    ),
    (
        "native_machine_transfer.rs",
        include_str!("../ocore/native_machine_transfer.rs"),
    ),
    (
        "native_machine_transfer_layout.rs",
        include_str!("../ocore/native_machine_transfer_layout.rs"),
    ),
    (
        "native_machine_transfer_result.rs",
        include_str!("../ocore/native_machine_transfer_result.rs"),
    ),
    (
        "native_machine_transfer_selection.rs",
        include_str!("../ocore/native_machine_transfer_selection.rs"),
    ),
    (
        "native_machine_transfer_tests.rs",
        include_str!("../ocore/native_machine_transfer_tests.rs"),
    ),
    (
        "native_machine_lift_x86_64.rs",
        include_str!("../ocore/native_machine_lift_x86_64.rs"),
    ),
    (
        "native_machine_lift_aarch64.rs",
        include_str!("../ocore/native_machine_lift_aarch64.rs"),
    ),
    (
        "native_machine_lift_rv64.rs",
        include_str!("../ocore/native_machine_lift_rv64.rs"),
    ),
    ("native_map.rs", include_str!("../ocore/native_map.rs")),
    (
        "native_module_symbols.rs",
        include_str!("../ocore/native_module_symbols.rs"),
    ),
    (
        "native_nonlocal.rs",
        include_str!("../ocore/native_nonlocal.rs"),
    ),
    (
        "native_verify.rs",
        include_str!("../ocore/native_verify.rs"),
    ),
    (
        "native_atomic_codegen.rs",
        include_str!("../ocore/native_atomic_codegen.rs"),
    ),
    (
        "native_float_layout.rs",
        include_str!("../ocore/native_float_layout.rs"),
    ),
    (
        "native_variadic_codegen.rs",
        include_str!("../ocore/native_variadic_codegen.rs"),
    ),
    (
        "native_floating_codegen.rs",
        include_str!("../ocore/native_floating_codegen.rs"),
    ),
    (
        "native_floating_transport.rs",
        include_str!("../ocore/native_floating_transport.rs"),
    ),
    (
        "native_wide_integer_codegen.rs",
        include_str!("../ocore/native_wide_integer_codegen.rs"),
    ),
    (
        "native_vector_codegen.rs",
        include_str!("../ocore/native_vector_codegen.rs"),
    ),
    (
        "native_wide_volatile_codegen.rs",
        include_str!("../ocore/native_wide_volatile_codegen.rs"),
    ),
    (
        "native_machine_emit.rs",
        include_str!("../ocore/native_machine_emit.rs"),
    ),
    (
        "native_machine_emit_rv64.rs",
        include_str!("../ocore/native_machine_emit_rv64.rs"),
    ),
    (
        "native_machine_emit_rv64_restore.rs",
        include_str!("../ocore/native_machine_emit_rv64_restore.rs"),
    ),
    (
        "native_machine_emit_rv64_save.rs",
        include_str!("../ocore/native_machine_emit_rv64_save.rs"),
    ),
    (
        "native_machine_emit_x86_64.rs",
        include_str!("../ocore/native_machine_emit_x86_64.rs"),
    ),
    (
        "native_machine_emit_x86_64_tests.rs",
        include_str!("../ocore/native_machine_emit_x86_64_tests.rs"),
    ),
];
pub const RUNTIME_BACKEND_CATALOG_MODULE_RS: &str = include_str!("../backend_catalog.rs");
pub const RUNTIME_BACKEND_CATALOG_DATA_RS: &str = include_str!("../backend_catalog.inc.rs");
pub const RUNTIME_EXECUTION_CONTRACT_RS: &str = include_str!("../execution_contract.rs");
pub const RUNTIME_FOREIGN_SPLICE_RS: &str = include_str!("../foreign_splice.rs");
pub const RUNTIME_EXECUTION_FABRIC_SOURCES: &[(&str, &str)] = &[
    ("mod.rs", include_str!("../execution_fabric/mod.rs")),
    ("codec.rs", include_str!("../execution_fabric/codec.rs")),
    (
        "protocol.rs",
        include_str!("../execution_fabric/protocol.rs"),
    ),
];
pub const RUNTIME_EXECUTION_FABRIC_AUTHORITY_SOURCES: &[(&str, &str)] = &[
    (
        "mod.rs",
        include_str!("../execution_fabric_authority/mod.rs"),
    ),
    (
        "codec.rs",
        include_str!("../execution_fabric_authority/codec.rs"),
    ),
    (
        "crypto.rs",
        include_str!("../execution_fabric_authority/crypto.rs"),
    ),
    (
        "protocol.rs",
        include_str!("../execution_fabric_authority/protocol.rs"),
    ),
    (
        "tests.rs",
        include_str!("../execution_fabric_authority/tests.rs"),
    ),
];
// The generated runtime does not compile the hosted listener/provider, but it
// still carries the exact Fabric provider source inventory. Keeping these
// files at their canonical relative paths makes realizer.rs, whose embedded
// source set contributes to the trusted-inline adapter artifact identity,
// reproducible in an isolated generated source tree.
pub const RUNTIME_HOSTED_REMOTE_FABRIC_SOURCES: &[(&str, &str)] = &[
    ("mod.rs", include_str!("../hosted_remote/fabric/mod.rs")),
    (
        "automatic.rs",
        include_str!("../hosted_remote/fabric/automatic.rs"),
    ),
    (
        "capacity.rs",
        include_str!("../hosted_remote/fabric/capacity.rs"),
    ),
    (
        "operation_control.rs",
        include_str!("../hosted_remote/fabric/operation_control.rs"),
    ),
    (
        "client.rs",
        include_str!("../hosted_remote/fabric/client.rs"),
    ),
    (
        "coordinator.rs",
        include_str!("../hosted_remote/fabric/coordinator.rs"),
    ),
    ("keys.rs", include_str!("../hosted_remote/fabric/keys.rs")),
    (
        "ledger.rs",
        include_str!("../hosted_remote/fabric/ledger.rs"),
    ),
    (
        "profile.rs",
        include_str!("../hosted_remote/fabric/profile.rs"),
    ),
    (
        "provider.rs",
        include_str!("../hosted_remote/fabric/provider.rs"),
    ),
    (
        "realizer.rs",
        include_str!("../hosted_remote/fabric/realizer.rs"),
    ),
    ("wire.rs", include_str!("../hosted_remote/fabric/wire.rs")),
];
pub const RUNTIME_EVAL_CORE_RS: &str = include_str!("../eval_core.rs");
pub const RUNTIME_EVAL_RS: &str = include_str!("../eval.rs");
pub const RUNTIME_MIGRATION_RS: &str = include_str!("../eval/migration.rs");
pub const RUNTIME_PROCESS_RS: &str = include_str!("../process.rs");
pub const RUNTIME_BACKEND_RS: &str = include_str!("../backend.rs");
pub const RUNTIME_BACKEND_MORPHISM_RS: &str = include_str!("../backend_morphism.rs");
pub const RUNTIME_BACKEND_STATE_RS: &str = include_str!("../backend_state.rs");
pub const RUNTIME_NIX_OPS_RS: &str = include_str!("../nix_ops.rs");
pub const RUNTIME_NIXOS_OPS_RS: &str = include_str!("../nixos_ops.rs");
pub const RUNTIME_SCHEDULER_RS: &str = include_str!("../scheduler.rs");
pub const RUNTIME_CANONICAL_CBOR_RS: &str = include_str!("../canonical_cbor.rs");
pub const RUNTIME_COMPUTATION_CORE_RS: &str = include_str!("../computation_core.rs");
pub const RUNTIME_REALIZATION_PLAN_RS: &str = include_str!("../computation/realization_plan.rs");
pub const RUNTIME_GRAPH_REALIZATION_PLAN_RS: &str =
    include_str!("../computation/graph_realization_plan.rs");
pub const RUNTIME_OIR_PHYSICAL_EXECUTION_RS: &str =
    include_str!("../computation/oir_physical_execution.rs");
pub const RUNTIME_DISPATCH_MODEL_RS: &str = include_str!("../dispatch_model.rs");
pub const RUNTIME_SYNTAX_DIALECT_RS: &str = include_str!("../syntax_dialect.rs");
pub const RUNTIME_WIRE_RS: &str = include_str!("../wire.rs");
pub const RUNTIME_EFFECTS_RS: &str = include_str!("../effects.rs");
pub const RUNTIME_RUNTIME_EXEC_RS: &str = include_str!("../runtime_exec.rs");
pub const RUNTIME_EXECUTABLE_DIGEST_CACHE_RS: &str =
    include_str!("../runtime_exec/digest_cache.rs");

// placement protocol + compiled catalog — the canonical identity, state,
// quota, and backend-capability vocabulary. Generated runtimes load the
// physical protocol tree once as `placement_protocol`; `placement` remains the
// public flat/nested compatibility projection over that same module identity.
pub const RUNTIME_PLACEMENT_SOURCES: &[(&str, &str)] = &[
    ("mod.rs", include_str!("../placement/mod.rs")),
    ("projection.rs", include_str!("../placement/projection.rs")),
    (
        "protocol/mod.rs",
        include_str!("../placement/protocol/mod.rs"),
    ),
    (
        "protocol/candidate.rs",
        include_str!("../placement/protocol/candidate.rs"),
    ),
    (
        "protocol/catalog.rs",
        include_str!("../placement/protocol/catalog.rs"),
    ),
    (
        "protocol/digest.rs",
        include_str!("../placement/protocol/digest.rs"),
    ),
    (
        "protocol/error.rs",
        include_str!("../placement/protocol/error.rs"),
    ),
    (
        "protocol/records.rs",
        include_str!("../placement/protocol/records.rs"),
    ),
    (
        "protocol/requirement.rs",
        include_str!("../placement/protocol/requirement.rs"),
    ),
    (
        "protocol/state.rs",
        include_str!("../placement/protocol/state.rs"),
    ),
    (
        "protocol/target.rs",
        include_str!("../placement/protocol/target.rs"),
    ),
    (
        "protocol/warrant.rs",
        include_str!("../placement/protocol/warrant.rs"),
    ),
];
pub const RUNTIME_REGISTRY_BUNDLE_RS: &str = include_str!("../registry/bundle/mod.rs");
pub const RUNTIME_REGISTRY_PLACEMENT_COMPAT_RS: &str =
    include_str!("../registry/placement_compat.rs");

// evidence — pre-execution facts and the admission compiler. These modules
// are part of every generated runtime because eval.rs cannot construct a
// Coordinator without an AdmittedExecution.
pub const RUNTIME_EVIDENCE_MOD_RS: &str = include_str!("../evidence/mod.rs");
pub const RUNTIME_EVIDENCE_FACT_RS: &str = include_str!("../evidence/fact.rs");
pub const RUNTIME_EVIDENCE_ANALYZE_RS: &str = include_str!("../evidence/analyze.rs");
pub const RUNTIME_EVIDENCE_ADMIT_RS: &str = include_str!("../evidence/admit.rs");
pub const RUNTIME_EVIDENCE_INTENT_RS: &str = include_str!("../evidence/intent.rs");
pub const RUNTIME_EVIDENCE_PROFILE_RS: &str = include_str!("../evidence/profile.rs");

// world — shared governed identities and the non-authorizing grounding view.
pub const RUNTIME_WORLD_MOD_RS: &str = include_str!("../world/mod.rs");
pub const RUNTIME_WORLD_CODEC_RS: &str = include_str!("../world/codec.rs");
pub const RUNTIME_WORLD_IDENTITY_RS: &str = include_str!("../world/identity.rs");
pub const RUNTIME_WORLD_IDENTITY_WIRE_RS: &str = include_str!("../world/identity_wire.rs");
pub const RUNTIME_WORLD_GROUNDING_RS: &str = include_str!("../world/grounding.rs");
pub const RUNTIME_WORLD_PROTOCOL_RS: &str = include_str!("../world/protocol.rs");
pub const RUNTIME_WORLD_RECEIPT_RS: &str = include_str!("../world/receipt.rs");
pub const RUNTIME_WORLD_RECEIPT_CODEC_RS: &str = include_str!("../world/receipt_codec.rs");
pub const RUNTIME_WORLD_VALUE_RS: &str = include_str!("../world/value.rs");
pub const RUNTIME_WORLD_VALUE_CODEC_RS: &str = include_str!("../world/value_codec.rs");

// hgraph — hypergraph substrate used by ir.rs and eval.rs at runtime.
pub const RUNTIME_HGRAPH_MOD_RS: &str = include_str!("../hgraph/mod.rs");
pub const RUNTIME_HGRAPH_GRAPH_RS: &str = include_str!("../hgraph/graph.rs");
pub const RUNTIME_HGRAPH_KINDS_RS: &str = include_str!("../hgraph/kinds.rs");
pub const RUNTIME_HGRAPH_FINITE_RS: &str = include_str!("../hgraph/finite.rs");
pub const RUNTIME_HGRAPH_FROM_OIR_RS: &str = include_str!("../hgraph/from_oir.rs");
pub const RUNTIME_HGRAPH_REUSE_RS: &str = include_str!("../hgraph/reuse.rs");
pub const RUNTIME_HGRAPH_SCHEDULE_RS: &str = include_str!("../hgraph/schedule.rs");
pub const RUNTIME_HGRAPH_SEMANTICS_RS: &str = include_str!("../hgraph/semantics.rs");
pub const RUNTIME_HGRAPH_RETENTION_RS: &str = include_str!("../hgraph/semantics/retention.rs");
pub const RUNTIME_HGRAPH_BOUNDARY_RS: &str = include_str!("../hgraph/semantics/boundary.rs");
pub const RUNTIME_HGRAPH_RESIDENCY_RS: &str = include_str!("../hgraph/residency.rs");
pub const RUNTIME_HGRAPH_SOLVE_RS: &str = include_str!("../hgraph/solve.rs");
pub const RUNTIME_HGRAPH_WEIGHT_WINDOWS_RS: &str = include_str!("../hgraph/weight_windows.rs");
pub const RUNTIME_HGRAPH_WEIGHT_RETENTION_RS: &str =
    include_str!("../hgraph/weight_windows/retention.rs");

// executor: the readiness-driven graph coordinator used by eval.rs as the
// default execution engine, with its serial reference path retained in eval.rs.
pub const RUNTIME_EXECUTOR_MOD_RS: &str = include_str!("../executor/mod.rs");
pub const RUNTIME_EXECUTOR_ACTOR_RS: &str = include_str!("../executor/actor.rs");
pub const RUNTIME_EXECUTOR_CANCELLATION_RS: &str = include_str!("../executor/cancellation.rs");
pub const RUNTIME_EXECUTOR_COORDINATOR_RS: &str = include_str!("../executor/coordinator.rs");
pub const RUNTIME_EXECUTOR_DRIVER_RS: &str = include_str!("../executor/driver.rs");
pub const RUNTIME_EXECUTOR_EFFECTS_RS: &str = include_str!("../executor/effects.rs");
pub const RUNTIME_EXECUTOR_PARALLEL_RS: &str = include_str!("../executor/parallel.rs");
pub const RUNTIME_EXECUTOR_PRIORITY_RS: &str = include_str!("../executor/coordinator/priority.rs");
pub const RUNTIME_EXECUTOR_POOL_RS: &str = include_str!("../executor/pool.rs");
pub const RUNTIME_EXECUTOR_TASK_RS: &str = include_str!("../executor/task.rs");
pub const RUNTIME_EXECUTOR_TRACE_RS: &str = include_str!("../executor/trace.rs");

// project — first-class project/route/bundle model, embedded so compiled
// project binaries can materialize and run their embedded routes.
pub const RUNTIME_PROJECT_SOURCES: &[(&str, &str)] = &[
    ("mod.rs", include_str!("../project/mod.rs")),
    ("bundle.rs", include_str!("../project/bundle.rs")),
    ("deployment.rs", include_str!("../project/deployment.rs")),
    ("discover.rs", include_str!("../project/discover.rs")),
    ("executor.rs", include_str!("../project/executor.rs")),
    ("grounding.rs", include_str!("../project/grounding.rs")),
    ("launch.rs", include_str!("../project/launch.rs")),
    ("logical.rs", include_str!("../project/logical.rs")),
    ("lower.rs", include_str!("../project/lower.rs")),
    (
        "input_kind.inc.rs",
        include_str!("../project/input_kind.inc.rs"),
    ),
    ("manifest.rs", include_str!("../project/manifest.rs")),
    ("materialize.rs", include_str!("../project/materialize.rs")),
    ("model.rs", include_str!("../project/model.rs")),
    ("plan.rs", include_str!("../project/plan.rs")),
    ("reuse.rs", include_str!("../project/reuse.rs")),
    ("runtime.rs", include_str!("../project/runtime.rs")),
    (
        "runtime_graph.rs",
        include_str!("../project/runtime_graph.rs"),
    ),
    ("trace.rs", include_str!("../project/trace.rs")),
    (
        "world_execution.rs",
        include_str!("../project/world_execution.rs"),
    ),
    (
        "ecosystems/mod.rs",
        include_str!("../project/ecosystems/mod.rs"),
    ),
    (
        "ecosystems/c_family.rs",
        include_str!("../project/ecosystems/c_family.rs"),
    ),
    (
        "ecosystems/dotnet.rs",
        include_str!("../project/ecosystems/dotnet.rs"),
    ),
    (
        "ecosystems/generic.rs",
        include_str!("../project/ecosystems/generic.rs"),
    ),
    (
        "ecosystems/haskell_ocaml.rs",
        include_str!("../project/ecosystems/haskell_ocaml.rs"),
    ),
    (
        "ecosystems/java.rs",
        include_str!("../project/ecosystems/java.rs"),
    ),
    (
        "ecosystems/javascript.rs",
        include_str!("../project/ecosystems/javascript.rs"),
    ),
    (
        "ecosystems/nix.rs",
        include_str!("../project/ecosystems/nix.rs"),
    ),
    (
        "ecosystems/python.rs",
        include_str!("../project/ecosystems/python.rs"),
    ),
    (
        "ecosystems/rust.rs",
        include_str!("../project/ecosystems/rust.rs"),
    ),
    (
        "ecosystems/shell.rs",
        include_str!("../project/ecosystems/shell.rs"),
    ),
];

#[cfg(test)]
#[path = "aot_source_native_registry_tests.rs"]
mod native_root_registry_tests;
