//! x86-64 and AArch64 source branch-protection contracts, independent of target tuning.
//! ELF feature-AND bits state compatibility; they do not prove runtime enablement
//! or admit external GCS/nonlocal/unwind providers.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use super::native_ir::*;
use super::{Diagnostic, Target};

pub fn attributes(module: &NativeModule, function: &str) -> Aarch64ProtectionAttributes {
    module
        .aarch64_branch_protection
        .as_ref()
        .and_then(|p| p.functions.iter().find(|p| p.function == function))
        .map(|p| p.attributes)
        .unwrap_or_default()
}

pub fn property_bits(module: &NativeModule) -> u32 {
    module.aarch64_branch_protection.as_ref().map_or(0, |p| {
        u32::from(p.branch_target_enforcement.is_some_and(|value| value != 0))
            | (u32::from(p.sign_return_address.is_some_and(|value| value != 0)) << 1)
            | (u32::from(p.guarded_control_stack.is_some_and(|value| value != 0)) << 2)
    })
}

/// GNU_PROPERTY_X86_FEATURE_1_AND. Compatibility of this object with IBT
/// and SHSTK does not attest to the loader, other objects or CPU state.
pub fn x86_property_bits(module: &NativeModule) -> u32 {
    match module.x86_branch_protection {
        Some(X86BranchProtection {
            cf_protection_return: 1,
            cf_protection_branch: 1,
        }) => 3,
        _ => 0,
    }
}

// In Intel syntax a bare register, even in mixed case, can silently
// turn CALL symbol into CALL reg. Apply the same guard to data references.
fn x86_symbol(name: &str) -> bool {
    if !super::native_module_symbols::ordinary_identifier(name) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    // The generated native runtime omits the standalone assembly parser.
    // Mirror its Intel keywords and reject numbered register spellings, too.
    const RESERVED: [&str; 58] = [
        "axl", "bxl", "cxl", "dxl", "ip", "eip", "rip", "eiz", "riz", "cs", "ds", "es", "fs", "gs",
        "ss", "ssp", "st", "flags", "eflags", "rflags", "dirflag", "mxcsr", "fpcr", "fpsr",
        "tmmcfg", "byte", "word", "dword", "fword", "qword", "tbyte", "xword", "oword", "mmword",
        "xmmword", "ymmword", "zmmword", "long", "float", "double", "offset", "short", "near",
        "far", "flat", "and", "or", "not", "xor", "mod", "shl", "shr", "eq", "ne", "lt", "le",
        "gt", "ge",
    ];
    if RESERVED.contains(&lower.as_str())
        || [
            "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "spl", "bpl", "sil", "dil",
        ]
        .contains(&lower.as_str())
        || [
            "xmm", "ymm", "zmm", "mm", "st", "k", "cr", "dr", "db", "bnd", "tmm", "fp",
        ]
        .iter()
        .any(|prefix| {
            lower
                .strip_prefix(prefix)
                .is_some_and(|value| value.parse::<u32>().is_ok())
        })
    {
        return false;
    }
    let base = lower.strip_prefix(['r', 'e']).unwrap_or(&lower);
    !matches!(
        base,
        "ax" | "bx" | "cx" | "dx" | "bp" | "sp" | "di" | "si" | "ip"
    ) && !lower
        .strip_prefix('r')
        .is_some_and(|s| s.trim_end_matches(['w', 'd', 'b']).parse::<u32>().is_ok())
}

// A leading dot is reserved for Clang string constants. Other private
// objects may have a plain identifier followed by nonempty components.
// This excludes section symbols, the location counter and local code labels.
fn private_data_label(name: &str) -> bool {
    if name.len() > 1024 {
        return false;
    }
    if let Some(suffix) = name.strip_prefix(".str") {
        return suffix.is_empty()
            || suffix.strip_prefix('.').is_some_and(|index| {
                !index.is_empty() && index.bytes().all(|c| c.is_ascii_digit())
            });
    }
    let Some((first, rest)) = name.split_once('.') else {
        return false;
    };
    x86_symbol(first)
        && rest.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}

/// The verifier checks the complete witness before consulting this selector.
/// No other call in the same function inherits this permission.
pub(super) fn record_call_site(
    module: &NativeModule,
    function: &str,
    block: BlockId,
    index: usize,
) -> bool {
    matches!(module.provenance.x86_record_callbacks.as_slice(), [w]
        if w.site.function == function && w.site.block == block && w.instruction == index)
        || matches!(module.provenance.linux_record_callbacks.as_slice(), [w]
            if w.site.function == function && w.site.block == block && w.instruction == index)
}

fn verify_record_callback(module: &NativeModule) -> Result<(), Diagnostic> {
    let p = &module.provenance;
    let fail = || error_diagnostic(if p.x86_record_callbacks.is_empty() {
        "invalid Linux linked record callback"
    } else {
        "x86-64 CET: invalid linked record callback"
    });
    match (p.x86_record_callbacks.as_slice(), p.linux_record_callbacks.as_slice()) {
        ([], []) => Ok(()),
        ([w], []) => verify_record_shape(module, w, None),
        ([], [w]) => {
            let source = match w.profile {
                LinuxRecordCallbackProfile::Aarch64 => ThreadPointerSource::Aarch64LlvmThreadPointer,
                LinuxRecordCallbackProfile::Riscv64 => ThreadPointerSource::Riscv64LlvmReadRegisterTp,
            };
            verify_record_shape(module, w, Some(source))
        }
        _ => Err(fail()),
    }
}

/// A linked record has a callback at zero, its argument at eight and the next
/// pointer at 24. The callback may mutate the chain, so load the next pointer
/// after the call. Each ABI has its own platform and target obligations.
fn verify_record_shape<P>(
    module: &NativeModule,
    w: &RecordCallback<P>,
    thread_source: Option<ThreadPointerSource>,
) -> Result<(), Diagnostic> {
    let fail = || error_diagnostic(if thread_source.is_some() {
        "invalid Linux linked record callback"
    } else {
        "x86-64 CET: invalid linked record callback"
    });
    let site = &w.site;
    let (fi, f) = module
        .functions
        .iter()
        .enumerate()
        .find(|(_, f)| f.name == site.function)
        .ok_or_else(fail)?;
    let (bi, block) = f
        .blocks
        .iter()
        .enumerate()
        .find(|(_, b)| b.id == site.block)
        .ok_or_else(fail)?;
    let ptr = |ty| {
        matches!(
            module.types.get(ty),
            Some(Type::Pointer { address_space: 0 })
        )
    };
    let abi = |sig: &Signature, count| {
        sig.abi == "c"
            && !sig.variadic
            && sig.return_storage.is_none()
            && sig.argument_storage.is_empty()
            && sig.params.len() == count
            && sig.params.iter().copied().all(ptr)
            && matches!(module.types.get(sig.result), Some(Type::Void))
            && sig.param_attributes.iter().all(Vec::is_empty)
            && sig.result_attributes.is_empty()
    };
    if let Some(source) = thread_source {
        // native_platform verifies the unique entry read against the original
        // intrinsic, target, layout, CPU and full feature list.
        if !matches!(f.blocks.first().and_then(|b| b.instructions.first()),
                     Some(Instruction { operation: Operation::ThreadPointer { source: actual }, .. })
                     if *actual == source)
            || module.x86_branch_protection.is_some() || module.aarch64_branch_protection.is_some()
            || f.signature.param_attributes.len() != 2
            || !f.call_target_constraints.is_empty()
        {
            return Err(fail());
        }
    } else if x86_property_bits(module) != 3
        || module.target.data_layout
            != "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
        || f.source_abi.as_ref().is_some_and(|a| {
            a.target_cpu.as_deref() != Some("x86-64")
                || a.target_features.as_deref() != Some("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
        })
    {
        return Err(fail());
    }
    if module.target.tls_profile != Some(TlsProfile::LinuxElfStaticNonpreemptiveV1)
        || module.target.strict_fp_profile != Some(StrictFpProfile::IntegerOnlyV1)
        || module.target.linux_syscall_profile.is_some()
        || !abi(&f.signature, 2)
        || !f.control_effects.is_empty()
        || f.entry.is_none()
        || f.entry == Some(block.id)
        || !module.stack_protection.iter().any(|s| {
            s.function == f.name && s.kind == StackProtectionKind::Strong && s.buffer_size == 8
        })
        || site.source_instruction != 3
        || w.instruction != 3
    {
        return Err(fail());
    }
    let [callee, address, argument, call, next_address, next, check] =
        block.instructions.as_slice()
    else {
        return Err(fail());
    };
    let defines = |op: &Instruction, id| matches!(op.result,Some(v) if v.id==id && ptr(v.ty));
    let load = |op: &Instruction, id, base| {
        defines(op, id)
            && matches!(op.operation, Operation::Load {
            pointer: Operand::Value{id}, alignment: 8, volatile:false } if id==base)
    };
    let field = |op: &Instruction, id, offset: &str| {
        defines(op, id)
            && matches!(&op.operation, Operation::Gep {
            base: Operand::Value{id}, offset:Operand::Int{ty,bits}, inbounds:true }
            if *id==w.record && bits==offset && matches!(module.types.get(*ty),Some(Type::Int{bits:64})))
    };
    let Operation::Call {
        callee: Operand::Value { id: target },
        signature,
        args,
        control_effects,
    } = &call.operation
    else {
        return Err(fail());
    };
    let Terminator::Branch {
        condition: Operand::Value { id: cond },
        on_true: exit,
        on_false: header,
    } = block.terminator
    else {
        return Err(fail());
    };
    if !load(callee, w.callee, w.record)
        || !field(address, w.argument_address, "8")
        || !load(argument, w.argument, w.argument_address)
        || call.result.is_some()
        || *target != w.callee
        || !control_effects.is_empty()
        || !abi(signature, 1)
        || (thread_source.is_some() && signature.param_attributes.len() != 1)
        || !matches!(args.as_slice(),[Operand::Value{id}] if *id==w.argument)
        || !field(next_address, w.next_address, "24")
        || !load(next, w.next, w.next_address)
        || !matches!(check.result,Some(v) if v.id==cond && matches!(module.types.get(v.ty),Some(Type::Int{bits:1})))
        || !matches!(check.operation,Operation::ICmp{predicate:IntPredicate::Eq,lhs:Operand::Value{id},rhs:Operand::Null{ty}}
            if id==w.next && ptr(ty))
        || header == block.id
        || exit == block.id
        || header == exit
    {
        return Err(fail());
    }
    let phi = f
        .blocks
        .iter()
        .find(|b| b.id == header)
        .and_then(|b| b.instructions.first())
        .ok_or_else(fail)?;
    let Operation::Phi { incoming } = &phi.operation else {
        return Err(fail());
    };
    if !defines(phi, w.record)
        || incoming.len() != 2
        || incoming[0].block == incoming[1].block
        || !incoming.iter().all(|edge| {
            matches!(edge.value,Operand::Value{id}
            if (edge.block==block.id)==(id==w.next))
        })
        || !incoming.iter().any(|edge| edge.block == block.id)
    {
        return Err(fail());
    }
    if let Some(debug) = &module.provenance.debug_metadata_source {
        let rows = &debug
            .functions
            .get(fi)
            .and_then(|f| f.blocks.get(bi))
            .ok_or_else(fail)?
            .instructions;
        let opcodes = [27, 29, 27, 45, 29, 27, 42, 2];
        if rows.len() != opcodes.len()
            || rows
                .iter()
                .zip(opcodes)
                .enumerate()
                .any(|(index, (row, opcode))| {
                    row.instruction != index
                        || row.opcode != opcode
                        || row.intrinsic.is_some()
                        || row.instruction_count != usize::from(index < 7)
                })
        {
            return Err(fail());
        }
    }
    Ok(())
}

fn verify_x86(module: &NativeModule) -> Result<(), Diagnostic> {
    let reject = |message: &str| error_diagnostic(format!("x86-64 CET: {message}"));
    if x86_property_bits(module) != 3
        || module.target.triple != "x86_64-unknown-linux-gnu"
        || !super::native_verify::integral_default_64_pointer_profile(module)?
        || module.target.data_layout.split('-').any(|part| {
            (part.starts_with("m:") && part != "m:e") || (part.starts_with('S') && part != "S128")
        })
        || module.target.abi.is_some()
        || module.aarch64_branch_protection.is_some()
    {
        return Err(reject(
            "expected paired IBT and SHSTK on x86-64 Linux GNU LP64",
        ));
    }
    // Calls use hardware CALL and RET. The fixed
    // frame forwarder restores the caller's frame before a direct JMP.
    // Internal branch destinations never escape as values.
    // Aggregate storage is distinct from the fixed scalar call boundary.
    let scalar_type = |ty: TypeId| {
        matches!(
            module.types.get(ty),
            Some(Type::Pointer { address_space: 0 } | Type::Int { bits: 1..=64 })
        )
    };
    let functions: BTreeMap<_, _> = module
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f))
        .collect();
    // Only an explicit static TLS image can realize a current-thread
    // address without an indirect transfer to a TLS resolver.
    let static_tls = module.target.tls_profile == Some(TlsProfile::LinuxElfStaticNonpreemptiveV1);
    let data: BTreeSet<_> = module
        .globals
        .iter()
        .filter(|g| !g.thread_local)
        .map(|g| g.name.as_str())
        .collect();
    // The protected storage object has no executable entry. Its paired
    // property is still emitted and checked in the actual ELF.
    let storage = module.is_initial_exec_tls_storage();
    if module.has_nonlocal_control_effects()
        || !module.comdats.is_empty()
        || (!storage && !module.functions.iter().any(|f| f.entry.is_some()))
        || module.types.iter().any(|ty| {
            !matches!(
                ty,
                Type::Void
                    | Type::Pointer { address_space: 0 }
                    | Type::Int { bits: 1..=64 }
                    | Type::Struct { .. }
                    | Type::Array { .. }
                    | Type::Function { .. }
            )
        })
        || module.globals.iter().any(|g| {
            let private_label =
                g.linkage == "private" && g.initializer.is_some() && private_data_label(&g.name);
            (g.thread_local
                && !storage
                && (!static_tls
                    || g.linkage != "external"
                    || g.initializer.is_some()
                    || g.tls_model != Some(TlsModel::InitialExec)))
                || !matches!(g.linkage.as_str(), "external" | "internal" | "private")
                || (!x86_symbol(&g.name) && !private_label)
                || g.initializer.iter().flat_map(|i| &i.relocations).any(|r| {
                    r.block.is_some()
                        || r.relative_to.is_some()
                        || !data.contains(r.symbol.as_str())
                })
        })
        || module.aliases.iter().any(|alias| {
            if storage {
                return !x86_symbol(&alias.name);
            }
            !x86_symbol(&alias.name)
                // A weak entry can be interposed independently at link time.
                // Only export a second name for an existing protected body.
                // Calls still have to name a function directly below.
                || !matches!(alias.linkage.as_str(), "external" | "weak")
                || !functions.get(alias.aliasee.as_str()).is_some_and(|f| {
                    f.entry.is_some()
                        && (alias.linkage != "weak" || f.linkage == "external")
                        && matches!(module.types.get(alias.ty),
                        Some(Type::Function {signature}) if *signature == f.signature)
                })
        })
    {
        return Err(reject("expected fixed definitions, data storage and direct entry aliases without nonlocal effects"));
    }
    // Module directives cannot introduce a new internal entry point.
    if let Some(program) = &module.elf_module_symbols {
        super::native_module_symbols::verify(module)?;
        for statement in &program.statements {
            let valid = match &statement.operation {
                ElfModuleSymbolOperation::Assign { alias, target } => {
                    x86_symbol(alias) && x86_symbol(target)
                }
                ElfModuleSymbolOperation::Hidden { symbol } => x86_symbol(symbol),
                // No new address is introduced. Both aliases have to bind
                // to the same protected entry in the symbol verifier.
                ElfModuleSymbolOperation::Symver { symbol, alias, .. } => {
                    x86_symbol(symbol) && x86_symbol(alias)
                }
            };
            if !valid {
                return Err(reject("expected ordinary ELF symbol names"));
            }
        }
    }
    let rotations = super::native_verify::verify_x86_pointer_rotates(module)?;
    let scalar = |op: &Operand| {
        matches!(
            op,
            Operand::Value { .. }
                | Operand::Null { .. }
                | Operand::Int { .. }
                | Operand::Symbol { .. }
        )
    };
    for f in &module.functions {
        let sig = &f.signature;
        // A retained intrinsic declaration is metadata for the scalar
        // operation. It must never introduce a callable symbol or an entry.
        let valid_name = match &f.intrinsic {
            None => x86_symbol(&f.name),
            Some(name) => {
                f.entry.is_none()
                    && f.linkage == "external"
                    && name == &f.name
                    && (super::native_verify::integer_minmax_intrinsic(name).is_some()
                        || (static_tls && name == "llvm.threadlocal.address.p0")
                        || (module.has_linux_stack_guard() && matches!(name.as_str(),
                            "llvm.lifetime.start.p0" | "llvm.lifetime.end.p0" | "llvm.memcpy.p0.p0.i64")))
            }
        };
        if !valid_name
            || !matches!(f.linkage.as_str(), "external" | "internal" | "private")
            || f.comdat.is_some()
            || f.exception_handling.is_some()
            || f.managed_method.is_some()
            || !f.call_target_constraints.is_empty()
            || sig.abi != "c"
            || !sig.params.iter().copied().all(scalar_type)
            || !(scalar_type(sig.result)
                || matches!(module.types.get(sig.result), Some(Type::Void)))
            || sig.variadic
            || sig.return_storage.is_some()
            || !sig.argument_storage.is_empty()
        {
            return Err(reject(
                "expected ordinary fixed C functions and strong symbols",
            ));
        }
        if f.entry.is_none() {
            continue;
        }
        for block in &f.blocks {
            if !matches!(
                block.terminator,
                Terminator::Jump { .. }
                    | Terminator::Branch { .. }
                    // Native codegen lowers verified integer cases to a
                    // compare/branch chain with direct PHI-copy edges. Any
                    // future table dispatch needs a separate CET review.
                    | Terminator::Switch { .. }
                    | Terminator::Return { .. }
                    | Terminator::Unreachable
            ) || !super::native_verify::terminator_operands(&block.terminator)
                .into_iter()
                .all(scalar)
            {
                return Err(reject("expected direct branches and ordinary returns"));
            }
            for (index, instruction) in block.instructions.iter().enumerate() {
                if rotations.contains(&(f.name.as_str(), block.id, index)) {
                    continue;
                }
                let op = &instruction.operation;
                // General SSA verification handles arity, types and dominance.
                // PHI inputs live on incoming edges and need a separate walk.
                if !super::native_verify::instruction_operands(op)
                    .into_iter()
                    .all(scalar)
                    || instruction.result.as_ref().is_some_and(|result| {
                        !scalar_type(result.ty)
                            && !matches!(op, Operation::AtomicCompareExchange { .. })
                    })
                {
                    return Err(reject(
                        "expected integer, pointer or compare-exchange values",
                    ));
                }
                let direct = match op {
                    Operation::Alloca { .. } | Operation::Lifetime { .. } => module.has_linux_stack_guard(),
                    Operation::ThreadLocalAddress { .. }
                    | Operation::X86FsLoadPtr { .. }
                    | Operation::X86FsStorePtr { .. } => static_tls,
                    Operation::Phi { incoming } => incoming.iter().all(|edge| scalar(&edge.value)),
                    Operation::LinuxSyscall { .. } => super::native_platform::x86_futex(module, op)
                        || super::native_platform::signal_mask(module, op),
                    Operation::MemoryCopy { .. } | Operation::Select { .. } => module.has_linux_stack_guard(),
                    Operation::Load {
                        volatile: false, ..
                    }
                    | Operation::Store {
                        volatile: false, ..
                    }
                    | Operation::Gep { .. }
                    | Operation::ICmp { .. }
                    | Operation::IntegerMinMax { .. }
                    | Operation::ExtractValue { .. }
                    | Operation::X86FrameStackPointer { .. }
                    | Operation::X86FsLoad64 { .. }
                    | Operation::AtomicLoad {
                        volatile: false, ..
                    }
                    | Operation::AtomicCompareExchange {
                        volatile: false, ..
                    }
                    | Operation::AtomicRmw {
                        volatile: false, ..
                    } => true,
                    Operation::Binary { kind, .. } => matches!(
                        kind,
                        BinaryOp::Add
                            | BinaryOp::Sub
                            | BinaryOp::Mul
                            | BinaryOp::And
                            | BinaryOp::Or
                            | BinaryOp::Xor
                            | BinaryOp::Shl
                            | BinaryOp::LShr
                            | BinaryOp::AShr
                    ),
                    Operation::Cast { kind, .. } => matches!(
                        kind,
                        CastOp::Trunc
                            | CastOp::ZExt
                            | CastOp::SExt
                            | CastOp::IntToPtr
                            | CastOp::PtrToInt
                    ),
                    Operation::Call {
                        callee: Operand::Value { .. },
                        ..
                    } => record_call_site(module, &f.name, block.id, index),
                    Operation::Call {
                        callee: Operand::Symbol { name, .. },
                        signature,
                        ..
                    } => functions.get(name.as_str()).is_some_and(|decl| {
                        decl.intrinsic.is_none() && &decl.signature == signature
                    }),
                    _ => false,
                };
                if !direct {
                    return Err(reject("expected direct integer operations or direct calls with matching signatures"));
                }
            }
        }
    }
    Ok(())
}

pub fn emit_property(module: &NativeModule, out: &mut String) {
    let (kind, bits) = if module.x86_branch_protection.is_some() {
        ("0xc0000002", x86_property_bits(module))
    } else {
        ("0xc0000000", property_bits(module))
    };
    if bits != 0 {
        writeln!(out, ".section .note.gnu.property,\"a\",@note\n.p2align 3\n.long 4\n.long 16\n.long 5\n.asciz \"GNU\"\n.long {kind}\n.long 4\n.long {bits}\n.long 0").unwrap();
    }
}

/// The frame address is observable. Use only the inspected LP64 profiles
/// with a single fixed frame and a direct transfer to a hidden sibling.
fn frame_address_target(module: &NativeModule, abi: &SourceAbiWitness) -> Option<Target> {
    let t = &module.target;
    if t.pointer_bits != 64 || !t.little_endian
        || t.atomic_profile.is_some()
        || t.wide_volatile_profile.is_some()
        || t.linux_syscall_profile.is_some()
        || module.aarch64_branch_protection.is_some()
        || module.x86_branch_protection.is_some()
        || module.functions.len() != 3
        || !module.globals.is_empty()
        || !module.aliases.is_empty()
        || !module.comdats.is_empty()
        || module.functions.iter().any(|f| {
            f.alignment != 0 || f.comdat.is_some() || f.exception_handling.is_some()
                || f.managed_method.is_some() || !f.call_target_constraints.is_empty()
                || !f.control_effects.is_empty()
                || f.signature.param_attributes.len() != f.signature.params.len()
        })
    {
        return None;
    }
    linux_register_target(module, abi)
}

/// The source ABI and feature list bind both fixed frame and thread registers.
pub(super) fn linux_register_target(module: &NativeModule, abi: &SourceAbiWitness) -> Option<Target> {
    let t = &module.target;
    let features = abi.target_features.as_deref()?;
    match (t.triple.as_str(), t.abi.as_deref(), abi.target_cpu.as_deref()) {
        ("aarch64-unknown-linux-gnu", None, Some("generic"))
            if t.data_layout == "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"
                && features == "+fp-armv8,+neon,+outline-atomics,+v8a,-fmv" =>
        {
            Some(Target::Aarch64UnknownNone)
        }
        ("riscv64-unknown-linux-gnu", Some("lp64d"), Some("generic-rv64"))
            if t.data_layout == "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128" =>
        {
            // The ordered Clang 22 RV64GC list includes over two thousand
            // bytes of negative extensions. Bind the complete string.
            use sha2::{Digest, Sha256};
            (hex::encode(Sha256::digest(features.as_bytes()))
                == "3bbb0b065d7c348bc95dcccad2c3f6925cd5396e5c3dd8578bfe1a98a93801dc")
                .then_some(Target::Riscv64UnknownNone)
        }
        _ => None,
    }
}

pub(super) fn frame_tail_target<'a>(
    module: &NativeModule,
    function: &'a Function,
) -> Result<Option<(Target, &'a str)>, Diagnostic> {
    if !function
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .any(|i| matches!(i.operation, Operation::X86FrameStackPointer { .. } | Operation::FrameAddress { .. }))
    {
        return Ok(None);
    }
    let invalid = || {
        error_diagnostic("frame observation requires one fixed frame and hidden sibling transfer")
    };
    let [block] = function.blocks.as_slice() else {
        return Err(invalid());
    };
    let [read, transfer] = block.instructions.as_slice() else {
        return Err(invalid());
    };
    let Some(stack) = read.result else {
        return Err(invalid());
    };
    let Operation::Call {
        callee: Operand::Symbol { name, .. },
        signature,
        args,
        control_effects,
    } = &transfer.operation
    else {
        return Err(invalid());
    };
    let [Operand::Value { id: incoming }, Operand::Value { id: forwarded }] = args.as_slice()
    else {
        return Err(invalid());
    };
    let [first, second] = function.params.as_slice() else {
        return Err(invalid());
    };
    let decl = module
        .functions
        .iter()
        .find(|f| f.name == *name)
        .ok_or_else(invalid)?;
    let Some(abi) = &function.source_abi else {
        return Err(invalid());
    };
    let target = match read.operation {
        Operation::X86FrameStackPointer { .. }
            if module.x86_branch_protection.is_some()
                && module.target.data_layout == "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
                && abi.target_cpu.as_deref() == Some("x86-64")
                && abi.target_features.as_deref() == Some("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87") =>
        {
            Target::X86_64UnknownNone
        }
        Operation::FrameAddress { depth: 0 } => {
            let intrinsic = module.functions.iter().find(|f| {
                f.intrinsic.as_deref() == Some("llvm.frameaddress.p0")
            }).ok_or_else(invalid)?;
            if function.linkage != "external" || function.visibility != Visibility::Default
                || function.intrinsic.is_some()
                || decl.intrinsic.is_some()
                || decl.source_abi.as_ref() != Some(abi)
                || intrinsic.source_abi.is_some()
                || intrinsic.signature.params != [second.ty]
                || intrinsic.signature.result != first.ty
                || stack.ty != first.ty
                || signature.params != [first.ty, first.ty]
                || signature.result != function.signature.result
                || signature.param_attributes.len() != 2
                || decl.signature.param_attributes.iter().any(|a| !a.is_empty())
                || !matches!(module.stack_protection.as_slice(), [p] if p.function == function.name && p.buffer_size == 8)
            {
                return Err(invalid());
            }
            frame_address_target(module, abi).ok_or_else(invalid)?
        }
        _ => return Err(invalid()),
    };
    let ordinary = |sig: &Signature, signed_second: bool| {
        sig.abi == "c"
            && !sig.variadic
            && matches!(module.types.get(sig.result), Some(Type::Void))
            && sig.return_storage.is_none()
            && sig.argument_storage.is_empty()
            && sig.result_attributes.is_empty()
            && if signed_second {
                matches!(sig.param_attributes.as_slice(), [a, b] if a.is_empty() && b == &["signext"])
            } else {
                sig.param_attributes.iter().all(Vec::is_empty)
            }
    };
    if module.target.strict_fp_profile != Some(StrictFpProfile::IntegerOnlyV1)
        || !module.stack_protection.iter().any(|p| p.function == function.name)
        || !ordinary(&function.signature, target == Target::Riscv64UnknownNone)
        || !ordinary(signature, false)
        || !matches!(
            module.types.get(first.ty),
            Some(Type::Pointer { address_space: 0 })
        )
        || !matches!(module.types.get(second.ty), Some(Type::Int { bits: 32 }))
        || signature.params != [first.ty, stack.ty]
        || first.id != *incoming
        || stack.id != *forwarded
        || transfer.result.is_some()
        || !matches!(block.terminator, Terminator::Return { value: None })
        || !function.control_effects.is_empty()
        || !decl.control_effects.is_empty()
        || !control_effects.is_empty()
        || decl.entry.is_some()
        || decl.visibility != Visibility::Hidden
        || decl.linkage != "external"
        || function.exception_handling.is_some()
        || function.managed_method.is_some()
        || !function.call_target_constraints.is_empty()
    {
        return Err(invalid());
    }
    Ok(Some((target, name)))
}

pub fn verify(module: &NativeModule) -> Result<(), Diagnostic> {
    verify_record_callback(module)?;
    let mut frame_uses = 0;
    for function in &module.functions {
        if let Some((target, _)) = frame_tail_target(module, function)? {
            if target != Target::X86_64UnknownNone {
                frame_uses += 1;
            }
        }
    }
    // An orphaned intrinsic must not turn into a callable external symbol.
    let frame_declarations = module.functions.iter()
        .filter(|f| f.name == "llvm.frameaddress.p0").count();
    if frame_declarations != frame_uses || frame_uses > 1 {
        return Err(error_diagnostic("frameaddress requires one verified sibling transfer"));
    }
    if module.x86_branch_protection.is_some() {
        return verify_x86(module);
    }
    let Some(protection) = &module.aarch64_branch_protection else {
        return Ok(());
    };
    let reject = |message: &str| error_diagnostic(format!("AArch64 branch protection: {message}"));
    if module.target.triple.split('-').next() != Some("aarch64")
        || module.target.pointer_bits != 64
        || !module.target.little_endian
    {
        return Err(reject("contract requires the little-endian AArch64 target"));
    }
    if [
        protection.branch_target_enforcement,
        protection.guarded_control_stack,
        protection.sign_return_address,
    ]
    .iter()
    .flatten()
    .any(|value| *value > 2)
    {
        return Err(reject(
            "unsupported parsed module feature value (expected0/1/2)",
        ));
    }
    let functions: BTreeMap<_, _> = module
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f))
        .collect();
    let mut retained = BTreeSet::new();
    for record in &protection.functions {
        let function = functions
            .get(record.function.as_str())
            .ok_or_else(|| reject("orphan function attribute binding"))?;
        if !retained.insert(record.function.as_str()) {
            return Err(reject("duplicate function attribute binding"));
        }
        if function.intrinsic.is_some() && !record.attributes.is_empty() {
            return Err(reject(
                "protected intrinsic declaration requires separate realization",
            ));
        }
        if function.entry.is_some() {
            if protection
                .branch_target_enforcement
                .is_some_and(|value| value != 0)
                && !record.attributes.branch_target_enforcement
            {
                return Err(reject(
                    "BTI feature-AND promise requires protected definitions",
                ));
            }
            if protection
                .sign_return_address
                .is_some_and(|value| value != 0)
                && !record.attributes.signs_return()
            {
                return Err(reject(
                    "PAC feature-AND promise requires signed definitions",
                ));
            }
            if protection
                .guarded_control_stack
                .is_some_and(|value| value != 0)
                && !record.attributes.guarded_control_stack
            {
                return Err(reject(
                    "GCS feature-AND promise requires compatible definitions",
                ));
            }
        }
    }
    if retained.len() != module.functions.len() {
        return Err(reject("incomplete function attribute inventory"));
    }
    // This inventory deliberately includes empty raw call attributes. A future
    // transformation must remap both source bindings and code, or verification
    // rejects the missing/orphan binding. No current native pass rewrites sites.
    let mut expected = BTreeMap::new();
    for function in &module.functions {
        for block in &function.blocks {
            for (index, instruction) in block.instructions.iter().enumerate() {
                if let Operation::Call { callee, .. } = &instruction.operation {
                    expected.insert((function.name.as_str(), block.id, index, 1), callee);
                }
            }
            if let Terminator::Invoke { callee, .. } = &block.terminator {
                expected.insert(
                    (
                        function.name.as_str(),
                        block.id,
                        block.instructions.len(),
                        0,
                    ),
                    callee,
                );
            }
        }
    }
    let mut sources = BTreeSet::new();
    for record in &protection.calls {
        let site = &record.site;
        if !sources.insert((site.function.as_str(), site.block, site.source_instruction)) {
            return Err(reject("duplicate source call attribute binding"));
        }
        let key = (
            site.function.as_str(),
            site.block,
            site.instruction,
            site.instruction_count,
        );
        let callee = expected
            .remove(&key)
            .ok_or_else(|| reject("duplicate, orphan or moved native call attribute binding"))?;
        if serde_json::to_value(callee).ok() != serde_json::to_value(&record.callee).ok() {
            return Err(reject(
                "retained call attribute callee differs from the original operation",
            ));
        }
        if !record.attributes.is_empty()
            && matches!(callee, Operand::Symbol { name, .. } | Operand::SymbolOffset { name, .. }
                if functions.get(name.as_str()).is_some_and(|function| function.intrinsic.is_some()))
        {
            return Err(reject(
                "protected intrinsic callsite requires separate realization",
            ));
        }
    }
    if !expected.is_empty() {
        return Err(reject("incomplete raw call attribute inventory"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocore::{native_codegen, native_verify, Target};
    use serde_json::json;

    fn fixture() -> NativeModule {
        let mut module: NativeModule = serde_json::from_value(json!({
            "format":FORMAT,"name":"aarch64-protected-source",
            "target":{"triple":"aarch64-unknown-linux-gnu","data_layout":"e-p:64:64-i64:64-S128",
                "pointer_bits":64,"little_endian":true},
            "semantics":"llvm_defined_behavior_v1",
            "types":[{"kind":"int","bits":64},{"kind":"pointer","address_space":0}],
            "globals":[],"functions":[
                {"name":"source_leaf","linkage":"external","signature":{"params":[],"result":0,"abi":"c","variadic":false},
                 "params":[],"entry":0,"blocks":[{"id":0,"instructions":[],"terminator":{"op":"return","value":{"kind":"int","ty":0,"bits":"42"}}}]},
                {"name":"provider","linkage":"external","signature":{"params":[],"result":0,"abi":"c","variadic":false},"params":[],"entry":null,"blocks":[]},
                {"name":"caller","linkage":"external","signature":{"params":[],"result":0,"abi":"c","variadic":false},"params":[],"entry":0,
                 "blocks":[{"id":0,"instructions":[{"result":{"id":0,"ty":0},"operation":{"op":"call","callee":{"kind":"symbol","ty":1,"name":"provider"},"signature":{"params":[],"result":0,"abi":"c","variadic":false},"args":[]}}],"terminator":{"op":"return","value":{"kind":"value","id":0}}}]}],
            "provenance":{"input_sha256":"0".repeat(64),"frontend":"unit-test","frontend_version":"1","importer":"unit-test","importer_version":"1","source_function_count":3,"source_global_count":0,"refinements":[]}
        })).unwrap();
        let attributes = Aarch64ProtectionAttributes {
            branch_target_enforcement: true,
            guarded_control_stack: true,
            sign_return_address: Some(Aarch64ReturnSigning::NonLeaf),
            sign_return_address_key: Some(Aarch64ReturnKey::AKey),
        };
        module.aarch64_branch_protection = Some(Aarch64BranchProtection {
            branch_target_enforcement: Some(2),
            guarded_control_stack: Some(2),
            sign_return_address: Some(2),
            functions: module
                .functions
                .iter()
                .map(|f| Aarch64FunctionProtection {
                    function: f.name.clone(),
                    attributes,
                })
                .collect(),
            calls: vec![Aarch64CallProtection {
                site: NoAliasSite {
                    function: "caller".into(),
                    block: 0,
                    instruction: 0,
                    instruction_count: 1,
                    source_instruction: 0,
                },
                callee: Operand::Symbol {
                    ty: 1,
                    name: "provider".into(),
                },
                // Raw site is intentionally empty although its callee is protected.
                attributes: Aarch64ProtectionAttributes::default(),
            }],
        });
        module
    }

    fn x86_fixture() -> NativeModule {
        let mut m = fixture();
        m.target.triple = "x86_64-unknown-linux-gnu".into();
        m.aarch64_branch_protection = None;
        m.x86_branch_protection = Some(X86BranchProtection {
            cf_protection_branch: 1,
            cf_protection_return: 1,
        });
        m.functions[0].linkage = "internal".into();
        m
    }

    #[test]
    fn x86_cet_rejects_ambiguous_symbols_and_reserved_sections() {
        for name in [
            "sSp", "Flags", "cx", "BPL", "DB0", "k4", "tmm0", "Fp3", "offset", "byte", "AND", "Shr",
        ] {
            assert!(!x86_symbol(name), "{name}");
            let mut module = x86_fixture();
            module.functions[0].name = name.into();
            assert!(verify(&module).is_err(), "{name}");
        }
        for label in [
            ".",
            ".text",
            ".str.",
            ".str.1.2",
            ".strtab",
            ".note.gnu.property",
            ".L1",
            ".0",
            "a..b",
            "rcx.slot",
        ] {
            assert!(!private_data_label(label), "{label}");
        }
        for label in [
            ".str",
            ".str.42",
            "__PRETTY_FUNCTION__.source_leaf",
            "message.2",
        ] {
            assert!(private_data_label(label), "{label}");
        }
    }

    #[test]
    fn x86_cet_verifies_all_direct_edges_and_phi_inputs() {
        let mut module = x86_fixture();
        module.types.push(Type::Int { bits: 1 });
        module.functions[0].blocks=serde_json::from_value(json!([
            {"id":0,"instructions":[],"terminator":{"op":"branch","condition":{"kind":"int","ty":2,"bits":"1"},"on_true":1,"on_false":2}},
            {"id":1,"instructions":[],"terminator":{"op":"jump","target":2}},
            {"id":2,"instructions":[{"result":{"id":0,"ty":0},"operation":{"op":"phi","incoming":[
                {"block":0,"value":{"kind":"int","ty":0,"bits":"20"}},
                {"block":1,"value":{"kind":"int","ty":0,"bits":"42"}}]}}],
                "terminator":{"op":"return","value":{"kind":"value","id":0}}}
        ])).unwrap();
        native_verify::verify(&module).unwrap();
        let assembly = native_codegen::emit(&module, Target::X86_64UnknownNone).unwrap();
        assert_eq!(assembly.matches("  endbr64\n").count(), 2);
        let mut bad = module.clone();
        bad.functions[0].blocks[1].terminator = Terminator::IndirectBranch {
            address: Operand::Null { ty: 1 },
            destinations: vec![2],
        };
        assert!(verify(&bad).is_err());
        let Operation::Phi { incoming } =
            &mut module.functions[0].blocks[2].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[0].value = Operand::BlockAddress {
            ty: 1,
            function: "source_leaf".into(),
            block: 1,
            addend: 0,
        };
        assert!(verify(&module).is_err());
    }

    #[test]
    fn x86_cet_covers_every_definition_and_keeps_call_and_return() {
        let target = Target::X86_64UnknownNone;
        let mut m = x86_fixture();
        native_verify::verify(&m).unwrap();
        let (assembly, map) = native_codegen::emit_with_map(&m, target).unwrap();
        map.verify(&m, target, &assembly).unwrap();
        assert_eq!(assembly.matches("  endbr64\n").count(), 2);
        for name in ["source_leaf", "caller"] {
            assert!(assembly.contains(&format!("{name}:\n  .cfi_startproc\n  endbr64\n")));
        }
        assert!(assembly.contains("  call provider\n"));
        assert_eq!(assembly.matches("  ret\n").count(), 2);
        assert!(assembly.contains(".section .note.gnu.property,\"a\",@note\n.p2align 3\n.long 4\n.long 16\n.long 5\n.asciz \"GNU\"\n.long 0xc0000002\n.long 4\n.long 3\n.long 0\n"));
        assert!(map
            .verify(&m, target, &assembly.replacen("endbr64", "nop", 1))
            .is_err());
        assert!(native_codegen::emit(&m, Target::Aarch64UnknownNone).is_err());
        m.x86_branch_protection = None;
        let plain = native_codegen::emit(&m, target).unwrap();
        assert!(!plain.contains("endbr64"));
        assert!(!plain.contains(".note.gnu.property"));
        assert!(serde_json::to_value(&m)
            .unwrap()
            .get("x86_branch_protection")
            .is_none());
    }

    #[test]
    fn x86_cet_allows_ordinary_external_load_only() {
        let mut m = x86_fixture();
        m.globals = serde_json::from_value(json!([{
            "name":"saved", "ty":0, "linkage":"external", "visibility":"hidden",
            "alignment":8, "constant":false, "thread_local":false, "initializer":null
        }]))
        .unwrap();
        m.provenance.source_global_count = 1;
        m.functions[0].blocks = serde_json::from_value(json!([{
            "id":0, "instructions":[{"result":{"id":0,"ty":0},"operation":{
                "op":"load","pointer":{"kind":"symbol","ty":1,"name":"saved"},
                "alignment":8,"volatile":false
            }}], "terminator":{"op":"return","value":{"kind":"value","id":0}}
        }]))
        .unwrap();
        let asm = native_codegen::emit(&m, Target::X86_64UnknownNone).unwrap();
        assert!(asm.contains("[rip + saved"));
        let Operation::Load { volatile, .. } =
            &mut m.functions[0].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *volatile = true;
        assert!(verify(&m).is_err());
    }

    #[test]
    fn x86_cet_requires_both_original_flags_and_rejects_unknown_fields() {
        let mut doc = serde_json::to_value(x86_fixture()).unwrap();
        assert_eq!(
            doc["x86_branch_protection"],
            json!({"cf_protection_return":1, "cf_protection_branch":1})
        );
        for invalid in [
            json!({"cf_protection_branch":1}),
            json!({"cf_protection_return":1}),
            json!({"cf_protection_return":1, "cf_protection_branch":true}),
            json!({"cf_protection_return":1, "cf_protection_branch":1, "extra":1}),
        ] {
            doc["x86_branch_protection"] = invalid;
            assert!(serde_json::from_value::<NativeModule>(doc.clone()).is_err());
        }
    }

    #[test]
    fn x86_cet_rejects_crossed_profiles_and_unsupported_control() {
        let reject = |change: fn(&mut NativeModule)| {
            let mut m = x86_fixture();
            change(&mut m);
            assert!(verify(&m).is_err());
            assert!(native_codegen::emit(&m, Target::X86_64UnknownNone).is_err());
        };
        reject(|m| {
            m.x86_branch_protection
                .as_mut()
                .unwrap()
                .cf_protection_return = 0
        });
        reject(|m| {
            m.x86_branch_protection
                .as_mut()
                .unwrap()
                .cf_protection_branch = 2
        });
        reject(|m| m.aarch64_branch_protection = fixture().aarch64_branch_protection);
        reject(|m| m.target.triple = "x86_64-unknown-none".into());
        reject(|m| m.target.triple = "aarch64-unknown-linux-gnu".into());
        reject(|m| m.target.abi = Some("x32".into()));
        reject(|m| m.target.pointer_bits = 32);
        reject(|m| m.target.little_endian = false);
        reject(|m| m.target.data_layout = "e-m:w-i64:64-S128".into());
        reject(|m| m.target.data_layout = "e-m:e-i64:64-S64".into());
        reject(|m| m.target.data_layout = "e-p:64:64:64:32-i64:64".into());
        reject(|m| m.functions.retain(|f| f.entry.is_none()));
        reject(|m| m.functions[1].control_effects.returns_twice = true);
        reject(|m| m.functions[1].linkage = "extern_weak".into());
        reject(|m| m.functions[1].signature.variadic = true);
        reject(|m| m.functions[1].signature.result = 1);
        reject(|m| {
            m.functions[0].blocks[0].terminator = Terminator::IndirectBranch {
                address: Operand::Null { ty: 1 },
                destinations: vec![0],
            }
        });
        reject(|m| {
            if let Operation::Call {
                control_effects, ..
            } = &mut m.functions[2].blocks[0].instructions[0].operation
            {
                control_effects.returns_twice = true;
            }
        });
        reject(|m| {
            if let Operation::Call { callee, .. } =
                &mut m.functions[2].blocks[0].instructions[0].operation
            {
                *callee = Operand::Null { ty: 1 };
            }
        });
        reject(|m| {
            m.functions[1].name = "RaX".into();
            if let Operation::Call { callee, .. } =
                &mut m.functions[2].blocks[0].instructions[0].operation
            {
                *callee = Operand::Symbol {
                    ty: 1,
                    name: "RaX".into(),
                };
            }
        });
    }

    #[test]
    fn aarch64_protection_signs_spilled_leaf_and_preserves_unwind_order() {
        let m = fixture();
        native_verify::verify(&m).unwrap();
        let (assembly, map) =
            native_codegen::emit_with_map(&m, Target::Aarch64UnknownNone).unwrap();
        assert_eq!(assembly.matches("hint #25 // paciasp").count(), 2);
        assert_eq!(assembly.matches("hint #29 // autiasp").count(), 2);
        assert_eq!(assembly.matches(".cfi_negate_ra_state").count(), 4);
        let leaf = &assembly
            [assembly.find("source_leaf:").unwrap()..assembly.find(".size source_leaf").unwrap()];
        assert!(leaf.find("paciasp").unwrap() < leaf.find("stp x29, x30").unwrap());
        assert!(leaf.find("ldp x29, x30, [sp], #16").unwrap() < leaf.find("autiasp").unwrap());
        assert!(leaf.contains("autiasp\n  .cfi_negate_ra_state\n  ret\n  .cfi_restore_state"));
        assert!(leaf.contains("hint #34 // bti c"));
        assert!(leaf.contains("hint #38 // bti jc"));
        assert!(assembly.contains(".long 0xc0000000\n.long 4\n.long 7\n.long 0"));
        assert!(!map.sites.is_empty());
    }

    #[test]
    fn aarch64_protection_min_flags_do_not_override_function_attributes() {
        let mut m = fixture();
        let p = m.aarch64_branch_protection.as_mut().unwrap();
        p.branch_target_enforcement = Some(0);
        p.sign_return_address = Some(0);
        p.guarded_control_stack = Some(0);
        let assembly = native_codegen::emit(&m, Target::Aarch64UnknownNone).unwrap();
        assert!(assembly.contains("paciasp"));
        assert!(assembly.contains("bti c"));
        assert!(!assembly.contains(".note.gnu.property"));
        assert!(m.aarch64_branch_protection.as_ref().unwrap().calls[0]
            .attributes
            .is_empty());
    }

    #[test]
    fn aarch64_protection_data_only_module_retains_feature_and_note() {
        let mut m = fixture();
        m.functions.clear();
        m.provenance.source_function_count = 0;
        let p = m.aarch64_branch_protection.as_mut().unwrap();
        p.functions.clear();
        p.calls.clear();
        let assembly = native_codegen::emit(&m, Target::Aarch64UnknownNone).unwrap();
        assert!(assembly.contains(".note.gnu.property"));
        assert!(assembly.contains(".long 7\n.long 0"));
        assert!(!assembly.contains("paciasp"));
    }

    #[test]
    fn aarch64_protection_rejects_missing_duplicate_or_moved_bindings() {
        for change in 0..7 {
            let mut m = fixture();
            let p = m.aarch64_branch_protection.as_mut().unwrap();
            match change {
                0 => {
                    p.functions.pop();
                }
                1 => {
                    p.functions.push(p.functions[0].clone());
                }
                2 => {
                    p.calls.clear();
                }
                3 => {
                    p.calls.push(p.calls[0].clone());
                }
                4 => {
                    p.calls[0].site.instruction = 1;
                }
                5 => {
                    p.calls[0].callee = Operand::Symbol {
                        ty: 1,
                        name: "source_leaf".into(),
                    };
                }
                _ => {
                    p.functions[0].attributes.branch_target_enforcement = false;
                }
            }
            assert!(native_verify::verify(&m).is_err(), "control {change}");
        }
    }

    #[test]
    fn aarch64_protection_surviving_intrinsic_contract_is_rejected() {
        let mut m = fixture();
        // Independently supplied NativeIR cannot use parser canonicalization
        // as a reason to drop an explicit retained intrinsic contract.
        m.functions[1].intrinsic = Some("llvm.ctpop.i64".into());
        let error = verify(&m).unwrap_err();
        assert!(error.message.contains("protected intrinsic declaration"));
        m.aarch64_branch_protection.as_mut().unwrap().functions[1].attributes =
            Aarch64ProtectionAttributes::default();
        verify(&m).unwrap();
        // Variadic intrinsic calls can remain typed Calls after lowering, so
        // the independent branch verifier must also reject their site attrs.
        m.functions[1].intrinsic = Some("llvm.va_start.p0".into());
        m.aarch64_branch_protection.as_mut().unwrap().calls[0]
            .attributes
            .branch_target_enforcement = true;
        let error = verify(&m).unwrap_err();
        assert!(error.message.contains("protected intrinsic callsite"));
    }

    #[test]
    fn aarch64_protection_all_other_canonical_targets_reject_contract() {
        for target in Target::ALL {
            if *target == Target::Aarch64UnknownNone {
                continue;
            }
            let mut m = fixture();
            m.target.triple = target.name().into();
            assert!(native_codegen::emit(&m, *target).is_err());
        }
        let mut encoded = serde_json::to_value(fixture()).unwrap();
        encoded["aarch64_branch_protection"]["functions"][0]["attributes"]
            ["sign_return_address_key"] = json!("b_key");
        assert!(serde_json::from_value::<NativeModule>(encoded).is_err());
    }

    #[test]
    fn aarch64_protection_nonlocal_resume_is_landing_but_provider_unqualified() {
        let mut m = fixture();
        m.functions[1].control_effects.returns_twice = true;
        let (assembly, report) =
            native_codegen::emit_with_nonlocal_report(&m, Target::Aarch64UnknownNone).unwrap();
        let frame = report
            .functions
            .iter()
            .find(|f| f.function == "caller")
            .unwrap();
        let site = &frame.call_sites[0];
        assert!(
            assembly[site.resume_assembly_start..site.resume_assembly_end]
                .contains("hint #38 // bti jc")
        );
        assert!(frame.aarch64_branch_protection.signs_return());
        assert!(!report.provider_qualified);
        assert!(report.original_provider_obligations[0]
            .required_context
            .iter()
            .any(|s| s.contains("saved X30 is signed")));
    }
    #[test]
    fn aarch64_protection_indirect_edge_stubs_and_labels_are_guarded() {
        let mut m = fixture();
        m.functions[0].blocks=serde_json::from_value(json!([
            {"id":0,"instructions":[],"terminator":{"op":"indirect_branch",
                "address":{"kind":"block_address","ty":1,"function":"source_leaf","block":1},"destinations":[1,2]}},
            {"id":1,"instructions":[],"terminator":{"op":"return","value":{"kind":"int","ty":0,"bits":"17"}}},
            {"id":2,"instructions":[],"terminator":{"op":"return","value":{"kind":"int","ty":0,"bits":"42"}}}
        ])).unwrap();
        let (assembly, map) =
            native_codegen::emit_with_map(&m, Target::Aarch64UnknownNone).unwrap();
        map.verify(&m, Target::Aarch64UnknownNone, &assembly)
            .unwrap();
        for site in map
            .sites
            .iter()
            .filter(|s| s.kind == crate::ocore::native_map::NativeAssemblySiteKind::BlockLabel)
        {
            let label = &assembly[site.assembly_start..site.assembly_end];
            assert!(label.ends_with(":\n") && label.lines().count() == 1);
            assert!(assembly[site.assembly_end..].starts_with("  hint #38 // bti jc\n"));
        }
        // Each BR X17 literal target (both PHI stub and source block) must be
        // a landing instruction. Constants from block-address comparison are
        // checked by the separate BlockLabel assertions above.
        for (index, line) in assembly.lines().enumerate() {
            if line.trim() == "br x17" {
                let target = assembly
                    .lines()
                    .nth(index + 3)
                    .unwrap()
                    .trim()
                    .strip_prefix(".quad ")
                    .unwrap()
                    .split_once(" - ")
                    .unwrap()
                    .0;
                assert!(assembly.contains(&format!("{target}:\n  hint #38 // bti jc\n")));
            }
        }
        assert_eq!(assembly.matches("autiasp").count(), 3);
    }
    #[test]
    fn aarch64_protection_unsigned_nonlocal_report_does_not_invent_signed_state() {
        let mut m = fixture();
        m.functions[1].control_effects.returns_twice = true;
        let p = m.aarch64_branch_protection.as_mut().unwrap();
        p.branch_target_enforcement = Some(0);
        p.sign_return_address = Some(0);
        p.guarded_control_stack = Some(0);
        for f in &mut p.functions {
            f.attributes = Aarch64ProtectionAttributes::default();
        }
        let (_, report) =
            native_codegen::emit_with_nonlocal_report(&m, Target::Aarch64UnknownNone).unwrap();
        assert!(!report.original_provider_obligations[0]
            .required_context
            .iter()
            .any(|s| s.contains("saved X30 is signed")));
        assert!(!report.provider_qualified);
    }
}
