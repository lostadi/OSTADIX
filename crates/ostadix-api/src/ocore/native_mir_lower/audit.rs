//! Admission: the complete inventory is inspected before anything is built.
//!
//! Every struct the walk reads is destructured without `..` and every
//! operation, operand and terminator variant is matched by name without a
//! wildcard arm, so a new NativeIR field on those structs or a new variant
//! stops compilation until it is classified as admitted, erased or refused.
//! The fields of a refused variant are ignored with `{ .. }`, since the whole
//! variant is refused. Unreachable blocks and unused functions are audited
//! like any other.

use std::collections::BTreeMap;

use super::super::native_ir::{
    Block, CastOp, ControlEffects, ElfModuleSymbolOperation, Function, Instruction, NativeModule,
    Operand, Operation, PhiIncoming, Signature, SwitchCase, TargetLayout, Terminator, Type, TypeId,
    Value, ValueId, Visibility, NOALIAS_SCOPE_DECL,
};
use super::super::native_verify;
use super::super::Target;
use super::symbols::external_name_refusal;
use super::Refusal;

/// Every code `audit` or `lower` can report.
pub const REFUSAL_CODES: &[&str] = &[
    "module-verification",
    "target-mismatch",
    "unsupported-frontend-abi",
    "non-elf-profile",
    "data-model",
    "realization-profile",
    "atomic-sync-scopes",
    "global",
    "alias",
    "comdat",
    "returns-twice",
    "external-declaration",
    "intrinsic-declaration",
    "linkage",
    "visibility",
    "function-alignment",
    "symbol-name",
    "symbol-register-name",
    "calling-convention",
    "variadic",
    "return-storage",
    "signature-attribute",
    "managed-method",
    "exception-handling",
    "integer-width",
    "odd-width-external-boundary",
    "pointer-value",
    "float-value",
    "vector-value",
    "aggregate-value",
    "metadata-value",
    "opaque-value",
    "memory",
    "thread-local",
    "atomic",
    "float",
    "pointer-cast",
    "vector",
    "aggregate",
    "integer-overflow",
    "linux-syscall",
    "exception",
    "indirect-call",
    "call-to-declaration",
    "pointer-constant",
    "float-constant",
    "aggregate-constant",
    "indirect-branch",
    "internal-lowering-error",
];

/// Intrinsic declarations the reference interpreter admits, which produce no
/// MIR item: assume, trap, the noalias scope declaration, integer min/max,
/// ctlz, cttz, abs, ctpop, i32 three-way comparisons and unsigned saturating subtraction up to 64 bits (the
/// importer expands its calls into primitives).
pub(super) fn retained_intrinsic(name: &str) -> bool {
    matches!(name, "llvm.assume" | "llvm.trap" | NOALIAS_SCOPE_DECL)
        || native_verify::integer_minmax_intrinsic(name).is_some()
        || native_verify::is_i32_three_way_intrinsic(name)
        || native_verify::trailing_zeros_intrinsic(name).is_some()
        || native_verify::integer_unary_intrinsic(name).is_some()
        || native_verify::integer_population_count_intrinsic(name).is_some()
        || native_verify::integer_saturating_sub_intrinsic(name).is_some_and(|bits| bits <= 64)
}

/// Sort key: (function index, block position, instruction index).
type Key = (Option<usize>, Option<usize>, Option<usize>);

struct Collector {
    found: Vec<(Key, Refusal)>,
}

impl Collector {
    fn module(&mut self, code: &'static str, detail: impl Into<String>) {
        self.found.push((
            (None, None, None),
            Refusal {
                code,
                detail: detail.into(),
                function: None,
                block: None,
                instruction: None,
            },
        ));
    }
}

#[derive(Clone, Copy)]
struct Place<'a> {
    function_index: usize,
    function: &'a str,
    block: Option<(usize, usize)>,
    instruction: Option<usize>,
}

impl Collector {
    fn at(&mut self, place: Place<'_>, code: &'static str, detail: impl Into<String>) {
        self.found.push((
            (
                Some(place.function_index),
                place.block.map(|(position, _)| position),
                place.instruction,
            ),
            Refusal {
                code,
                detail: detail.into(),
                function: Some(place.function.to_string()),
                block: place.block.map(|(_, id)| id),
                instruction: place.instruction,
            },
        ));
    }

    fn finish(mut self) -> Vec<Refusal> {
        self.found.sort_by(|(left, a), (right, b)| {
            (left, a.code, &a.detail).cmp(&(right, b.code, &b.detail))
        });
        self.found.dedup();
        self.found.into_iter().map(|(_, refusal)| refusal).collect()
    }
}

pub(super) fn audit(module: &NativeModule, target: Target) -> Vec<Refusal> {
    let mut out = Collector { found: Vec::new() };
    if let Err(error) = native_verify::verify(module) {
        out.module("module-verification", error.message);
        return out.finish();
    }
    let NativeModule {
        format: _,
        name: _,
        target: layout,
        semantics: _,
        types,
        globals,
        functions,
        aliases,
        initial_exec_tls_aliases,
        comdats,
        // Scoped-alias metadata is retained source evidence; no route reads it.
        noalias_metadata: _,
        stack_protection,
        atomic_sync_scopes,
        aarch64_branch_protection,
        x86_branch_protection,
        elf_module_symbols,
        provenance: _,
    } = module;
    audit_target(&mut out, layout, target);
    if !stack_protection.is_empty() {
        out.module(
            "realization-profile",
            "MIR does not retain the source stack protection policy",
        );
    }
    if !atomic_sync_scopes.is_empty() {
        out.module(
            "atomic-sync-scopes",
            "the module carries atomic synchronization scopes",
        );
    }
    // The contract needs BTI landing pads, signed returns or a guarded
    // control stack; the MIR backend emits none of them.
    if aarch64_branch_protection.is_some() {
        out.module(
            "realization-profile",
            "realization profile aarch64_branch_protection is set",
        );
    }
    if x86_branch_protection.is_some() {
        out.module(
            "realization-profile",
            "realization profile x86_branch_protection is set",
        );
    }
    // The program gives the object symbols the MIR document cannot name:
    // assignments are aliases, and a hidden name changes a symbol's visibility.
    if let Some(program) = elf_module_symbols {
        for statement in &program.statements {
            match &statement.operation {
                ElfModuleSymbolOperation::Assign {
                    alias,
                    target: aliasee,
                } => out.module(
                    "alias",
                    format!("module symbol `{alias}` assigned to `{aliasee}`"),
                ),
                ElfModuleSymbolOperation::Symver {
                    symbol,
                    alias,
                    version,
                    ..
                } => out.module(
                    "alias",
                    format!("module symbol `{symbol}` exports `{alias}` at version `{version}`"),
                ),
                ElfModuleSymbolOperation::Hidden { symbol } => {
                    out.module("visibility", format!("module symbol `{symbol}` is hidden"))
                }
            }
        }
    }
    for global in globals {
        out.module(
            "global",
            format!("global `{}` (globals are not lowered)", global.name),
        );
    }
    if !initial_exec_tls_aliases.is_empty() {
        out.module(
            "realization-profile",
            "MIR does not retain static TLS storage aliases",
        );
    }
    for alias in aliases {
        out.module(
            "alias",
            format!("alias `{}` of `{}`", alias.name, alias.aliasee),
        );
    }
    if !comdats.is_empty() {
        out.module("comdat", "the module has a COMDAT table");
    }
    let names: BTreeMap<&str, &Function> = functions
        .iter()
        .map(|function| (function.name.as_str(), function))
        .collect();
    let context = Context {
        types,
        names,
        aliases: aliases.iter().map(|alias| alias.name.as_str()).collect(),
        target,
    };
    for (index, function) in functions.iter().enumerate() {
        audit_function(&mut out, &context, index, function);
    }
    out.finish()
}

fn audit_target(out: &mut Collector, layout: &TargetLayout, target: Target) {
    let TargetLayout {
        triple,
        data_layout: _,
        pointer_bits,
        little_endian,
        abi,
        tls_profile,
        atomic_profile,
        wide_volatile_profile,
        strict_fp_profile,
        linux_syscall_profile,
    } = layout;
    if triple.split('-').next() != Some(target.architecture()) {
        out.module(
            "target-mismatch",
            format!(
                "frontend target `{triple}` does not match {}; regenerate frontend IR for this ISA",
                target.name()
            ),
        );
    }
    if super::super::native_abi::MachineAbi::from_frontend(target, abi.as_deref()).is_none() {
        out.module(
            "unsupported-frontend-abi",
            "unsupported explicit frontend ABI",
        );
    }
    let bare_rv = triple == "riscv64" && matches!(abi.as_deref(), Some("lp64" | "lp64d"));
    let parts: Vec<&str> = triple.split('-').collect();
    let elf_profile = matches!(parts.as_slice(), [_, vendor, "linux", "gnu" | "musl"] if !vendor.is_empty())
        || matches!(parts.as_slice(), [_, vendor, "none"] if !vendor.is_empty())
        || matches!(parts.as_slice(), [_, vendor, "none", "elf" | "eabi"] if !vendor.is_empty());
    if !bare_rv && !elf_profile {
        out.module(
            "non-elf-profile",
            "imported scalar C ABI is implemented for Linux/ELF frontend profiles only",
        );
    }
    if *pointer_bits != 64 || !little_endian {
        out.module(
            "data-model",
            "the MIR data model is little-endian with 64-bit pointers",
        );
    }
    for (present, name) in [
        (tls_profile.is_some(), "tls_profile"),
        (atomic_profile.is_some(), "atomic_profile"),
        (wide_volatile_profile.is_some(), "wide_volatile_profile"),
        (strict_fp_profile.is_some(), "strict_fp_profile"),
        (linux_syscall_profile.is_some(), "linux_syscall_profile"),
    ] {
        if present {
            out.module(
                "realization-profile",
                format!("realization profile {name} is set"),
            );
        }
    }
}

struct Context<'a> {
    types: &'a [Type],
    names: BTreeMap<&'a str, &'a Function>,
    aliases: Vec<&'a str>,
    target: Target,
}

/// The kind refusal for an executable value of type `ty`, or `None` for an
/// admitted integer of width 1..64.
fn value_refusal(types: &[Type], ty: TypeId) -> Option<(&'static str, String)> {
    let found = |code: &'static str, what: &str| Some((code, format!("{what} value (type {ty})")));
    match types.get(ty) {
        Some(Type::Int { bits: 1..=64 }) => None,
        Some(Type::Int { bits }) => Some((
            "integer-width",
            format!("i{bits} value (type {ty}); widths 1..64 are admitted"),
        )),
        Some(Type::Pointer { .. }) => found("pointer-value", "pointer"),
        Some(Type::Float { .. }) => found("float-value", "floating-point"),
        Some(Type::Vector { .. }) => found("vector-value", "vector"),
        Some(Type::Array { .. } | Type::Struct { .. }) => found("aggregate-value", "aggregate"),
        Some(Type::Metadata {}) => found("metadata-value", "metadata"),
        Some(Type::OpaqueStruct { .. } | Type::Function { .. } | Type::Void) | None => {
            found("opaque-value", "opaque")
        }
    }
}

fn is_void(types: &[Type], ty: TypeId) -> bool {
    matches!(types.get(ty), Some(Type::Void))
}

fn int_width(types: &[Type], ty: TypeId) -> Option<u16> {
    match types.get(ty) {
        Some(Type::Int { bits }) => Some(*bits),
        _ => None,
    }
}

fn audit_function(out: &mut Collector, cx: &Context<'_>, index: usize, function: &Function) {
    let Function {
        // Retained witness, copied into the symbol records; no route reads it.
        source_abi: _,
        control_effects,
        name,
        linkage,
        visibility,
        comdat,
        alignment,
        signature,
        params,
        entry,
        blocks,
        managed_method,
        intrinsic,
        exception_handling,
        // Promises on admitted direct calls; dropped and counted.
        call_target_constraints: _,
    } = function;
    let place = Place {
        function_index: index,
        function: name,
        block: None,
        instruction: None,
    };
    if returns_twice_present(*control_effects) {
        out.at(
            place,
            "returns-twice",
            "the function has returns_twice control effects",
        );
    }
    if comdat.is_some() {
        out.at(place, "comdat", "the function is a COMDAT member");
    }
    if managed_method.is_some() {
        out.at(
            place,
            "managed-method",
            "managed method bodies are not lowered",
        );
    }
    if exception_handling.is_some() {
        out.at(
            place,
            "exception-handling",
            "the function has an exception ABI",
        );
    }
    if entry.is_none() {
        match intrinsic.as_deref() {
            Some(intrinsic) if retained_intrinsic(intrinsic) => {
                // The noalias scope declaration has a metadata parameter and
                // is never called; its signature is not an executable value.
                if intrinsic != NOALIAS_SCOPE_DECL {
                    audit_signature(out, cx, place, signature, false);
                }
            }
            Some(intrinsic) => out.at(
                place,
                "intrinsic-declaration",
                format!("intrinsic `{intrinsic}` is outside the admitted set"),
            ),
            None => {
                out.at(
                    place,
                    "external-declaration",
                    format!("external declaration `{name}` ({linkage})"),
                );
                audit_signature(out, cx, place, signature, false);
            }
        }
        return;
    }
    let external = linkage == "external";
    if !matches!(linkage.as_str(), "external" | "internal" | "private") {
        out.at(
            place,
            "linkage",
            format!("definition linkage `{linkage}` is not external, internal or private"),
        );
    }
    if !matches!(visibility, Visibility::Default) {
        out.at(place, "visibility", format!("{visibility:?} visibility"));
    }
    if *alignment > 4096 || (*alignment != 0 && !alignment.is_power_of_two()) {
        out.at(
            place,
            "function-alignment",
            format!("alignment {alignment} is not a power of two <= 4096"),
        );
    }
    if external {
        if let Some((code, detail)) = external_name_refusal(name, cx.target) {
            out.at(place, code, detail);
        }
    }
    audit_signature(out, cx, place, signature, external);
    let mut value_types: BTreeMap<ValueId, TypeId> = BTreeMap::new();
    for block in blocks {
        for instruction in &block.instructions {
            if let Some(result) = instruction.result {
                value_types.insert(result.id, result.ty);
            }
        }
    }
    for &Value { id, ty } in params {
        value_types.insert(id, ty);
        if let Some((code, detail)) = value_refusal(cx.types, ty) {
            out.at(place, code, format!("parameter {id}: {detail}"));
        }
    }
    for (position, block) in blocks.iter().enumerate() {
        let Block {
            id,
            instructions,
            terminator,
        } = block;
        let block_place = Place {
            block: Some((position, *id)),
            ..place
        };
        for (number, instruction) in instructions.iter().enumerate() {
            let Instruction { result, operation } = instruction;
            let here = Place {
                instruction: Some(number),
                ..block_place
            };
            if let Some(result) = result {
                if let Some((code, detail)) = value_refusal(cx.types, result.ty) {
                    out.at(here, code, format!("result {}: {detail}", result.id));
                }
            }
            audit_operation(
                out,
                cx,
                here,
                operation,
                result.map(|value| value.ty),
                &value_types,
            );
        }
        let here = Place {
            instruction: Some(instructions.len()),
            ..block_place
        };
        audit_terminator(out, cx, here, terminator);
    }
}

fn returns_twice_present(effects: ControlEffects) -> bool {
    // This reduced MIR does not optimize away paths or calls based on
    // noreturn. The original NativeModule retains the raw source promise.
    let ControlEffects {
        returns_twice,
        noreturn: _,
    } = effects;
    returns_twice
}

fn audit_signature(
    out: &mut Collector,
    cx: &Context<'_>,
    place: Place<'_>,
    signature: &Signature,
    external_boundary: bool,
) {
    let Signature {
        params,
        result,
        abi,
        variadic,
        param_attributes,
        result_attributes,
        return_storage,
        argument_storage,
    } = signature;
    if abi != "c" {
        out.at(
            place,
            "calling-convention",
            format!("calling convention `{abi}` is not c"),
        );
    }
    if *variadic {
        out.at(place, "variadic", "variadic signature");
    }
    if !argument_storage.is_empty() {
        out.at(
            place,
            "signature-attribute",
            "MIR does not carry typed byval arguments",
        );
    }
    if return_storage.is_some() {
        out.at(
            place,
            "return-storage",
            "the signature returns through storage (sret)",
        );
    }
    for attribute in param_attributes.iter().flatten().chain(result_attributes) {
        if !matches!(attribute.as_str(), "signext" | "zeroext") {
            out.at(
                place,
                "signature-attribute",
                format!("signature attribute `{attribute}`"),
            );
        }
    }
    let result = (!is_void(cx.types, *result)).then_some(*result);
    for ty in params.iter().chain(result.iter()) {
        if let Some((code, detail)) = value_refusal(cx.types, *ty) {
            out.at(place, code, format!("signature {detail}"));
        } else if external_boundary
            && !matches!(int_width(cx.types, *ty), Some(1 | 8 | 16 | 32 | 64))
        {
            out.at(
                place,
                "odd-width-external-boundary",
                format!(
                    "external boundary of width {} has no C integer type",
                    int_width(cx.types, *ty).unwrap_or(0)
                ),
            );
        }
    }
}

/// Operands other than SSA values. An SSA value's type is checked where it
/// is defined.
fn audit_operand(out: &mut Collector, cx: &Context<'_>, place: Place<'_>, operand: &Operand) {
    match operand {
        Operand::Value { id: _ } => {}
        Operand::Int { ty, bits: _ } | Operand::Undef { ty } | Operand::Poison { ty } => {
            if let Some((code, detail)) = value_refusal(cx.types, *ty) {
                out.at(place, code, format!("constant {detail}"));
            }
        }
        Operand::Float { ty: _, bits: _ } => {
            out.at(place, "float-constant", "floating-point constant operand");
        }
        Operand::PointerBits { ty: _, bits: _ }
        | Operand::PointerToInteger { ty: _, pointer: _ }
        | Operand::Null { ty: _ }
        | Operand::Symbol { ty: _, name: _ }
        | Operand::SymbolOffset {
            ty: _,
            name: _,
            addend: _,
        }
        | Operand::BlockAddress {
            ty: _,
            function: _,
            block: _,
            addend: _,
        } => out.at(
            place,
            "pointer-constant",
            "pointer or symbol constant operand",
        ),
        Operand::Aggregate { ty: _, elements: _ } | Operand::AggregateZero { ty: _ } => {
            out.at(place, "aggregate-constant", "aggregate constant operand")
        }
    }
}

fn operand_type(operand: &Operand) -> Option<TypeId> {
    match operand {
        Operand::Value { id: _ } => None,
        Operand::Int { ty, .. }
        | Operand::Float { ty, .. }
        | Operand::PointerBits { ty, .. }
        | Operand::PointerToInteger { ty, .. }
        | Operand::Null { ty }
        | Operand::Symbol { ty, .. }
        | Operand::SymbolOffset { ty, .. }
        | Operand::BlockAddress { ty, .. }
        | Operand::Aggregate { ty, .. }
        | Operand::AggregateZero { ty }
        | Operand::Undef { ty }
        | Operand::Poison { ty } => Some(*ty),
    }
}

fn audit_operation(
    out: &mut Collector,
    cx: &Context<'_>,
    place: Place<'_>,
    operation: &Operation,
    result: Option<TypeId>,
    value_types: &BTreeMap<ValueId, TypeId>,
) {
    let mut operands = |operands: &[&Operand]| {
        for operand in operands {
            audit_operand(out, cx, place, operand);
        }
    };
    match operation {
        Operation::Trap {} => {}
        Operation::NoAliasScopeDecl {
            scope_list: _,
            source_instruction: _,
        } => {}
        Operation::Assume { condition } => operands(&[condition]),
        Operation::Binary {
            kind: _,
            lhs,
            rhs,
            flags: _,
        }
        | Operation::IntegerMinMax { kind: _, lhs, rhs }
        | Operation::ICmp {
            predicate: _,
            lhs,
            rhs,
        } => operands(&[lhs, rhs]),
        Operation::IntegerPopulationCount { value }
        | Operation::IntegerCountLeadingZeros {
            value,
            zero_is_poison: _,
        }
        | Operation::IntegerAbs {
            value,
            int_min_is_poison: _,
        }
        | Operation::Freeze { value } => operands(&[value]),
        Operation::Select {
            condition,
            on_true,
            on_false,
        } => operands(&[condition, on_true, on_false]),
        Operation::Phi { incoming } => {
            for PhiIncoming { block: _, value } in incoming {
                operands(&[value]);
            }
        }
        Operation::Cast { kind, value } => match kind {
            CastOp::Trunc | CastOp::ZExt | CastOp::SExt => operands(&[value]),
            CastOp::Bitcast => {
                operands(&[value]);
                // Only an integer reinterpreted as an integer of the same
                // width is admitted.
                let source = match value {
                    Operand::Value { id } => value_types.get(id).copied(),
                    other => operand_type(other),
                };
                let same_width_integer = matches!(
                    (source.and_then(|ty| int_width(cx.types, ty)), result.and_then(|ty| int_width(cx.types, ty))),
                    (Some(from), Some(to)) if from == to
                );
                if !same_width_integer {
                    out.at(
                        place,
                        "pointer-cast",
                        "bitcast that is not integer to integer of the same width",
                    );
                }
            }
            CastOp::PtrToInt | CastOp::IntToPtr => {
                out.at(place, "pointer-cast", format!("{kind:?} cast"));
            }
            CastOp::FpTrunc
            | CastOp::FpExt
            | CastOp::FpToUi
            | CastOp::FpToSi
            | CastOp::UiToFp
            | CastOp::SiToFp => out.at(place, "float", format!("{kind:?} cast")),
        },
        Operation::Call {
            control_effects,
            callee,
            signature,
            args,
        } => {
            if returns_twice_present(*control_effects) {
                out.at(
                    place,
                    "returns-twice",
                    "the call has returns_twice control effects",
                );
            }
            audit_signature(out, cx, place, signature, false);
            for arg in args {
                audit_operand(out, cx, place, arg);
            }
            // The callee's ptr type is exempt: direct callees are typed ptr.
            match callee {
                Operand::Symbol { ty: _, name } => match cx.names.get(name.as_str()) {
                    Some(function) if function.entry.is_some() => {}
                    Some(function) if function.intrinsic.is_some() => out.at(
                        place,
                        "call-to-declaration",
                        format!("call to intrinsic declaration `{name}`"),
                    ),
                    Some(_) => out.at(
                        place,
                        "call-to-declaration",
                        format!("call to external declaration `{name}`"),
                    ),
                    None if cx.aliases.contains(&name.as_str()) => out.at(
                        place,
                        "call-to-declaration",
                        format!("call to alias `{name}`"),
                    ),
                    None => out.at(
                        place,
                        "call-to-declaration",
                        format!("call to unknown symbol `{name}`"),
                    ),
                },
                _ => out.at(place, "indirect-call", "the callee is not a direct symbol"),
            }
        }
        Operation::LinuxThreadRead { .. } => out.at(
            place,
            "linux-thread-read",
            "requires initialized Linux thread state and the original ISA",
        ),
        Operation::ThreadPointer { .. } => out.at(
            place,
            "thread-pointer",
            "requires an initialized Linux userspace thread register",
        ),
        Operation::FrameAddress { .. } => out.at(
            place,
            "frame-address",
            "requires a target-specific fixed frame and sibling transfer",
        ),
        Operation::X86FrameStackPointer { .. } => out.at(
            place,
            "x86-frame-stack-pointer",
            "requires a fixed x86 frame and sibling transfer",
        ),
        Operation::X86FsStorePtr { .. } => {
            out.at(place, "x86-fs-store", "external Linux thread context write")
        }
        Operation::X86FsLoadPtr { .. } | Operation::X86FsLoad64 { .. } => {
            out.at(place, "x86-fs-load", "external Linux thread context read")
        }
        Operation::LinuxSyscall {
            number: _,
            arguments: _,
            source: _,
        } => out.at(place, "linux-syscall", "Linux system call"),
        Operation::Lifetime { .. }
        | Operation::MemorySet { .. }
        | Operation::MemoryCopy { .. }
        | Operation::Alloca { .. }
        | Operation::Gep { .. }
        | Operation::PtrMask { .. }
        | Operation::Load { .. }
        | Operation::Store { .. } => out.at(place, "memory", "memory operation"),
        Operation::ThreadLocalAddress { .. } => {
            out.at(place, "thread-local", "thread-local address")
        }
        Operation::AtomicLoad { .. }
        | Operation::AtomicStore { .. }
        | Operation::AtomicFence { .. }
        | Operation::AtomicRmw { .. }
        | Operation::AtomicCompareExchange { .. } => out.at(place, "atomic", "atomic operation"),
        Operation::FloatBinary { .. }
        | Operation::ConstrainedFloatBinary { .. }
        | Operation::FpRegisterBarrier { .. }
        | Operation::FloatNeg { .. }
        | Operation::FloatAbs { .. }
        | Operation::FCmp { .. } => out.at(place, "float", "floating-point operation"),
        Operation::ExtractElement { .. }
        | Operation::InsertElement { .. }
        | Operation::ShuffleVector { .. }
        | Operation::VectorReduceAdd { .. } => out.at(place, "vector", "fixed-vector operation"),
        Operation::ExtractValue { .. } | Operation::InsertValue { .. } => {
            out.at(place, "aggregate", "aggregate operation")
        }
        Operation::IntegerOverflow { .. } => out.at(
            place,
            "integer-overflow",
            "overflow intrinsic with an aggregate result",
        ),
        Operation::LandingPad { .. } | Operation::EhTypeId { .. } => {
            out.at(place, "exception", "exception operation")
        }
    }
}

fn audit_terminator(
    out: &mut Collector,
    cx: &Context<'_>,
    place: Place<'_>,
    terminator: &Terminator,
) {
    match terminator {
        Terminator::Return { value } => {
            if let Some(value) = value {
                audit_operand(out, cx, place, value);
            }
        }
        Terminator::Jump { target: _ } | Terminator::Unreachable => {}
        Terminator::Branch {
            condition,
            on_true: _,
            on_false: _,
        } => audit_operand(out, cx, place, condition),
        Terminator::Switch {
            condition,
            default: _,
            cases,
        } => {
            audit_operand(out, cx, place, condition);
            for SwitchCase { value, target: _ } in cases {
                audit_operand(out, cx, place, value);
            }
        }
        Terminator::IndirectBranch {
            address: _,
            destinations: _,
        } => out.at(place, "indirect-branch", "indirect branch"),
        Terminator::Invoke { .. } | Terminator::Resume { .. } => {
            out.at(place, "exception", "exception terminator")
        }
    }
}
