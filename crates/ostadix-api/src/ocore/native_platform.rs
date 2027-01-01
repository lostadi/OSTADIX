//! Typed Linux userspace ABI boundary. This is an external platform dependency,
//! not an implementation of Linux kernel services or an executable ASM payload.
use std::collections::{BTreeMap, BTreeSet};

use num_bigint::BigUint;
use serde::{Deserialize, Serialize};

use super::native_ir::*;
use super::Diagnostic;

type Result<T> = std::result::Result<T, Diagnostic>;
fn fail(text: impl Into<String>) -> Diagnostic {
    error_diagnostic(format!("linux_syscall_profile: {}", text.into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxArchitecture { X86_64, Aarch64, Riscv64 }
impl LinuxArchitecture {
    pub fn name(self) -> &'static str {
        match self { Self::X86_64 => "x86_64", Self::Aarch64 => "aarch64", Self::Riscv64 => "riscv64" }
    }
    pub fn assembly(self) -> &'static [u8] {
        match self { Self::X86_64 => b"syscall", Self::Aarch64 => b"svc 0", Self::Riscv64 => b"ecall\n\t" }
    }
    pub fn constraints(self, arity: usize) -> String {
        let (mut fields, inputs, clobbers): (Vec<&str>, &[&str], &[&str]) = match self {
            Self::X86_64 => (vec!["={ax}", "{ax}"], &["{di}", "{si}", "{dx}", "{r10}", "{r8}", "{r9}"], &["~{rcx}", "~{r11}", "~{memory}", "~{dirflag}", "~{fpsr}", "~{flags}"]),
            Self::Aarch64 => (vec!["={x0}", "{x8}"], &["{x0}", "{x1}", "{x2}", "{x3}", "{x4}", "{x5}"], &["~{memory}", "~{cc}"]),
            Self::Riscv64 => (vec!["={x10}", "{x17}"], &["{x10}", "{x11}", "{x12}", "{x13}", "{x14}", "{x15}"], &["~{memory}"]),
        };
        fields.extend(inputs.iter().take(arity).copied());
        fields.extend(clobbers.iter().copied());
        fields.join(",")
    }
}

pub fn architecture(module: &NativeModule) -> Result<LinuxArchitecture> {
    let target = &module.target;
    let fields: Vec<_> = target.triple.split('-').collect();
    if target.pointer_bits != 64 || !target.little_endian || !fields.contains(&"linux") {
        return Err(fail("linux_user_raw_v1 requires an original little-endian Linux 64-bit target"));
    }
    match fields.first().copied() {
        Some("x86_64") => Ok(LinuxArchitecture::X86_64),
        Some("aarch64") => Ok(LinuxArchitecture::Aarch64),
        Some("riscv64") if target.abi.as_deref() == Some("lp64d") => Ok(LinuxArchitecture::Riscv64),
        _ => Err(fail("unsupported original Linux raw-syscall architecture/ABI")),
    }
}

/// Derived interface requirements are meaningful even with no ELF UND symbols.
/// A component's external Linux provider must be declared independently; this
/// record never discharges kernel, process, memory or provider closure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LinuxProviderRequirement {
    pub schema: String,
    pub architecture: String,
    pub profile: LinuxSyscallProfile,
    pub execution_environment: LinuxProviderExecution,
    pub privilege: LinuxProviderPrivilege,
    pub sites: Vec<LinuxProviderSite>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinuxProviderExecution {
    /// Linux-compatible userspace ABI and execution context. This requirement
    /// does not identify a provider implementation: a future native O-core
    /// provider must independently qualify the complete compatible contract.
    LinuxCompatibleUserProcessV1,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinuxProviderPrivilege { UserModeOnly }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LinuxProviderSite {
    pub function: String,
    pub block: BlockId,
    pub instruction: usize,
    pub arity: usize,
    /// None is an actual dynamic number, never an absent provider dependency.
    pub constant_number: Option<String>,
}

/// Preserve the exact syscall-only note bytes. An FS read has a separate
/// dependency, even if the object has no undefined symbols.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum PlatformRequirement<'a> {
    Syscall(LinuxProviderRequirement),
    StackGuard {
        schema: &'static str,
        architecture: &'static str,
        execution_environment: LinuxProviderExecution,
        privilege: LinuxProviderPrivilege,
        profile: FixedStackGuardProfile,
        tls_profile: TlsProfile,
        function: &'a str,
        allocation: ValueId,
        bytes: u64,
        alignment: u64,
        guard_source: &'static str,
        failure_symbol: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        syscall: Option<LinuxProviderRequirement>,
        provider_qualified: bool,
    },
    LinuxThreadReads {
        schema: &'static str,
        architecture: &'static str,
        execution_environment: LinuxProviderExecution,
        privilege: LinuxProviderPrivilege,
        tls_profile: TlsProfile,
        location: &'static str,
        stable_thread_pointer_required: bool,
        readable_self_word_bytes: usize,
        sites: Vec<super::native_thread_read::ReadSite<'a>>,
        provider_qualified: bool,
    },
    ThreadPointer {
        schema: &'static str,
        architecture: &'static str,
        execution_environment: LinuxProviderExecution,
        privilege: LinuxProviderPrivilege,
        tls_profile: TlsProfile,
        function: &'a str,
        block: BlockId,
        instruction: usize,
        result: ValueId,
        source: ThreadPointerSource,
        intrinsic: &'static str,
        register: &'static str,
        provider_qualified: bool,
    },
    LinuxRecordCallback {
        schema: &'static str,
        architecture: &'static str,
        execution_environment: LinuxProviderExecution,
        privilege: LinuxProviderPrivilege,
        sites: &'a [LinuxRecordCallback],
        target_abi: &'static str,
        dynamic_targets_resolved: bool,
        provider_qualified: bool,
        thread_context: Box<PlatformRequirement<'a>>,
    },
    X86RecordCallback {
        schema: &'static str,
        architecture: &'static str,
        execution_environment: LinuxProviderExecution,
        privilege: LinuxProviderPrivilege,
        sites: &'a [X86RecordCallback],
        target_abi: &'static str,
        target_endbr64_required: bool,
        dynamic_targets_resolved: bool,
        provider_qualified: bool,
        thread_context: Option<Box<PlatformRequirement<'a>>>,
    },
    X86FsPointers {
        schema: &'static str,
        architecture: &'static str,
        execution_environment: LinuxProviderExecution,
        privilege: LinuxProviderPrivilege,
        address_space: u32,
        fs_base_alignment: u32,
        bytes_per_access: u32,
        tls_profile: TlsProfile,
        reads: &'a [X86FsRead],
        stores: &'a [X86FsStore],
        provider_qualified: bool,
    },
    X86Fs {
        schema: &'static str,
        architecture: &'static str,
        execution_environment: LinuxProviderExecution,
        privilege: LinuxProviderPrivilege,
        address_space: u32,
        fs_base_alignment: u32,
        bytes_per_read: u32,
        sites: &'a [X86FsRead],
        provider_qualified: bool,
    },
}

pub fn platform_requirement(module: &NativeModule) -> Result<Option<PlatformRequirement<'_>>> {
    if let Some(reads) = super::native_thread_read::requirement(module)? {
        return Ok(Some(reads));
    }
    if module.has_linux_stack_guard() {
        super::native_verify::verify_stack_protection(module)?;
        let arch = architecture(module)?;
        let policy = &module.stack_protection[0];
        let guard = policy.guard.ok_or_else(|| error_diagnostic("missing fixed stack guard"))?;
        return Ok(Some(PlatformRequirement::StackGuard {
            schema: "ocore.linux-stack-guard/v1",
            architecture: arch.name(),
            execution_environment: LinuxProviderExecution::LinuxCompatibleUserProcessV1,
            privilege: LinuxProviderPrivilege::UserModeOnly,
            profile: guard.profile,
            tls_profile: TlsProfile::LinuxElfStaticNonpreemptiveV1,
            function: &policy.function,
            allocation: guard.allocation,
            bytes: guard.bytes,
            alignment: guard.alignment,
            guard_source: if arch == LinuxArchitecture::X86_64 { "fs:40" } else { "__stack_chk_guard" },
            failure_symbol: "__stack_chk_fail_local",
            syscall: syscall_requirement(module)?,
            provider_qualified: false,
        }));
    }
    let read = thread_pointer_requirement(module)?;
    let sites = &module.provenance.linux_record_callbacks;
    if !sites.is_empty() {
        super::native_branch_protection::verify(module)?;
        let context = read.ok_or_else(|| error_diagnostic("Linux callback requires an entry thread pointer"))?;
        let (architecture, target_abi) = match sites[0].profile {
            LinuxRecordCallbackProfile::Aarch64 => ("aarch64", "aapcs64_c_void_ptr"),
            LinuxRecordCallbackProfile::Riscv64 => ("riscv64", "lp64d_c_void_ptr"),
        };
        return Ok(Some(PlatformRequirement::LinuxRecordCallback {
            schema: "ocore.linux-record-callback/v1",
            architecture, target_abi, sites,
            execution_environment: LinuxProviderExecution::LinuxCompatibleUserProcessV1,
            privilege: LinuxProviderPrivilege::UserModeOnly,
            dynamic_targets_resolved: false,
            provider_qualified: false,
            thread_context: Box::new(context),
        }));
    }
    if read.is_some() {
        return Ok(read);
    }
    let context = linux_context(module)?;
    if module.provenance.x86_record_callbacks.is_empty() {
        return Ok(context);
    }
    // A register branch has no undefined ELF symbol. Keep its external
    // target obligation even when this particular function never reads FS.
    super::native_branch_protection::verify(module)?;
    Ok(Some(PlatformRequirement::X86RecordCallback {
        schema: "ocore.x86-record-callback/v1",
        architecture: "x86_64",
        execution_environment: LinuxProviderExecution::LinuxCompatibleUserProcessV1,
        privilege: LinuxProviderPrivilege::UserModeOnly,
        sites: &module.provenance.x86_record_callbacks,
        target_abi: "sysv_amd64_c_void_ptr",
        target_endbr64_required: true,
        dynamic_targets_resolved: false,
        provider_qualified: false,
        thread_context: context.map(Box::new),
    }))
}

/// Derive the platform obligation from the instruction and its declaration.
/// An object containing only a register read can have zero relocations.
fn thread_pointer_requirement(module: &NativeModule) -> Result<Option<PlatformRequirement<'_>>> {
    use super::Target;
    let invalid = || error_diagnostic("invalid Linux thread pointer profile, source declaration or entry read");
    let mut declarations = module.functions.iter().filter(|f| matches!(
        f.name.as_str(), "llvm.thread.pointer.p0" | "llvm.read_register.i64"
    ));
    let declaration = declarations.next();
    if declarations.next().is_some() {
        return Err(invalid());
    }
    let mut requirement = None;
    for (f, function) in module.functions.iter().enumerate() {
        for (b, block) in function.blocks.iter().enumerate() {
            for (instruction, item) in block.instructions.iter().enumerate() {
                let Operation::ThreadPointer { source } = item.operation else { continue };
                let (target, architecture, intrinsic, register) = match source {
                    ThreadPointerSource::Aarch64LlvmThreadPointer =>
                        (Target::Aarch64UnknownNone, "aarch64", "llvm.thread.pointer.p0", "tpidr_el0"),
                    ThreadPointerSource::Riscv64LlvmReadRegisterTp =>
                        (Target::Riscv64UnknownNone, "riscv64", "llvm.read_register.i64", "tp"),
                };
                let abi = function.source_abi.as_ref().ok_or_else(invalid)?;
                let result = item.result.ok_or_else(invalid)?;
                let decl = declaration.ok_or_else(invalid)?;
                let t = &module.target;
                let tls_profile = TlsProfile::LinuxElfStaticNonpreemptiveV1;
                if requirement.is_some() || (b, block.id, instruction) != (0, 0, 0) || function.entry != Some(0)
                    || function.signature.abi != "c" || function.signature.variadic
                    || function.exception_handling.is_some() || !function.control_effects.is_empty()
                    || function.managed_method.is_some() || function.comdat.is_some()
                    || result.id != function.params.len() || decl.source_abi.is_some()
                    || decl.managed_method.is_some() || decl.exception_handling.is_some()
                    || !decl.call_target_constraints.is_empty()
                    || decl.params.iter().enumerate().any(|(i, v)| v.id != i)
                    || decl.signature.param_attributes.len() != decl.params.len()
                    || decl.name != intrinsic || decl.intrinsic.as_deref() != Some(intrinsic)
                    || decl.entry.is_some() || decl.alignment != 0 || decl.comdat.is_some()
                    || !decl.control_effects.is_empty() || decl.signature.result != result.ty
                    || t.tls_profile != Some(tls_profile) || t.pointer_bits != 64 || !t.little_endian
                    || !matches!(t.strict_fp_profile, None | Some(StrictFpProfile::IntegerOnlyV1))
                    || t.atomic_profile.is_some() || t.wide_volatile_profile.is_some()
                    || t.linux_syscall_profile.is_some() || module.has_x86_fs_access()
                    || !module.provenance.x86_record_callbacks.is_empty()
                    || module.aarch64_branch_protection.is_some() || module.x86_branch_protection.is_some()
                    || super::native_branch_protection::linux_register_target(module, abi) != Some(target)
                {
                    return Err(invalid());
                }
                if let Some(debug) = &module.provenance.debug_metadata_source {
                    let location = debug.functions.get(f)
                        .and_then(|owner| owner.blocks.first())
                        .and_then(|entry| entry.instructions.first());
                    if !matches!(location, Some(row) if row.instruction == 0 && row.instruction_count == 1
                        && row.opcode == 45 && row.intrinsic.as_deref() == Some(intrinsic))
                    {
                        return Err(error_diagnostic("Linux thread pointer source instruction span changed"));
                    }
                }
                requirement = Some(PlatformRequirement::ThreadPointer {
                    schema: "ocore.linux-thread-pointer/v1",
                    architecture, tls_profile, source, intrinsic, register, instruction,
                    function: &function.name, block: block.id, result: result.id,
                    execution_environment: LinuxProviderExecution::LinuxCompatibleUserProcessV1,
                    privilege: LinuxProviderPrivilege::UserModeOnly,
                    provider_qualified: false,
                });
            }
        }
    }
    if declaration.is_some() != requirement.is_some() {
        return Err(invalid());
    }
    // Dropping both the protected-site witness and the SSP policy must
    // never turn an indirect transfer into a register-only dependency.
    if requirement.is_some() {
        for function in &module.functions {
            for block in &function.blocks {
                if matches!(&block.terminator, Terminator::Invoke { callee, .. }
                            if !matches!(callee, Operand::Symbol { .. })) {
                    return Err(invalid());
                }
                for (index, item) in block.instructions.iter().enumerate() {
                    if matches!(&item.operation, Operation::Call { callee, .. }
                                if !matches!(callee, Operand::Symbol { .. }))
                        && !super::native_branch_protection::record_call_site(module, &function.name, block.id, index)
                    {
                        return Err(error_diagnostic("unbound Linux thread pointer callback"));
                    }
                }
            }
        }
    }
    Ok(requirement)
}

fn linux_context(module: &NativeModule) -> Result<Option<PlatformRequirement<'_>>> {
    if !module.has_x86_fs_access() {
        return Ok(syscall_requirement(module)?.map(PlatformRequirement::Syscall));
    }
    verify_fs_access(module)?;
    if let Some(tls_profile) = module.target.tls_profile {
        return Ok(Some(PlatformRequirement::X86FsPointers {
            schema: "ocore.x86-fs-thread-context/v2",
            architecture: "x86_64",
            execution_environment: LinuxProviderExecution::LinuxCompatibleUserProcessV1,
            privilege: LinuxProviderPrivilege::UserModeOnly,
            address_space: 257,
            fs_base_alignment: 16,
            bytes_per_access: 8,
            tls_profile,
            reads: &module.provenance.x86_fs_reads,
            stores: &module.provenance.x86_fs_stores,
            provider_qualified: false,
        }));
    }
    Ok(Some(PlatformRequirement::X86Fs {
        schema: "ocore.x86-fs-thread-context/v1",
        architecture: "x86_64",
        execution_environment: LinuxProviderExecution::LinuxCompatibleUserProcessV1,
        privilege: LinuxProviderPrivilege::UserModeOnly,
        address_space: 257,
        fs_base_alignment: 16,
        bytes_per_read: 8,
        sites: &module.provenance.x86_fs_reads,
        provider_qualified: false,
    }))
}

// Advance once through each block's source-ordered rotate expansions.
// Only a rotate before the current access can shift its native index.
struct FsOrdinals<'a> {
    rotations: &'a [X86PointerRotate],
    extra: usize,
}

impl<'a> FsOrdinals<'a> {
    fn take_block(rotations: &mut &'a [X86PointerRotate], function: &str, block: BlockId) -> Self {
        let count = rotations
            .iter()
            .take_while(|r| r.site.function == function && r.site.block == block)
            .count();
        let (current, rest) = rotations.split_at(count);
        *rotations = rest;
        Self { rotations: current, extra: 0 }
    }

    fn advance(&mut self, source: usize) -> Option<usize> {
        while let Some((rotate, rest)) = self.rotations.split_first() {
            let start = rotate.site.source_instruction;
            if start >= source {
                // The two source operations cannot occupy the same site.
                if start == source || rotate.instruction <= source.checked_add(self.extra)? {
                    return None;
                }
                break;
            }
            if start.checked_add(self.extra)? != rotate.instruction {
                return None;
            }
            self.extra = self.extra.checked_add(match rotate.profile {
                X86PointerRotateProfile::Rol17 => 5,
                X86PointerRotateProfile::Ror17I64 => 3,
            })?;
            self.rotations = rest;
        }
        source.checked_add(self.extra)
    }
}

fn verify_fs_access(module: &NativeModule) -> Result<()> {
    let target = &module.target;
    let pointers = !module.provenance.x86_fs_stores.is_empty()
        || module
            .provenance
            .x86_fs_reads
            .iter()
            .any(|r| r.profile == X86FsProfile::LinuxFsLoadPtrV1);
    if target.triple != "x86_64-unknown-linux-gnu"
        || target.data_layout
            != "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
        || target.pointer_bits != 64
        || !target.little_endian
        || target.abi.is_some()
        || module
            .types
            .iter()
            .any(|ty| matches!(ty, Type::Pointer { address_space } if *address_space != 0))
        || target.linux_syscall_profile.is_some()
        || target.tls_profile != pointers.then_some(TlsProfile::LinuxElfStaticNonpreemptiveV1)
        || module.globals.iter().any(|g| g.tls_model.is_some())
        || !matches!(
            target.strict_fp_profile,
            None | Some(StrictFpProfile::IntegerOnlyV1)
        )
    {
        return Err(error_diagnostic(
            "unsupported x86 FS target or mixed platform profile",
        ));
    }
    let mut reads = module.provenance.x86_fs_reads.iter();
    let mut stores = module.provenance.x86_fs_stores.iter();
    let mut rotations = module.provenance.x86_pointer_rotates.as_slice();
    for (f, function) in module.functions.iter().enumerate() {
        for (b, block) in function.blocks.iter().enumerate() {
            let mut ordinals = FsOrdinals::take_block(&mut rotations, &function.name, block.id);
            // The public platform query can precede full graph verification.
            // A future witness must never conceal an earlier rotation.
            if ordinals.rotations.windows(2).any(|pair| {
                pair[0].site.source_instruction >= pair[1].site.source_instruction
                    || pair[0].instruction >= pair[1].instruction
            }) {
                return Err(error_diagnostic("unordered x86 FS rotate sites"));
            }
            for (index, item) in block.instructions.iter().enumerate() {
                let (site, ordinal, offset, alignment, opcode) = match &item.operation {
                    Operation::X86FsLoad64 { offset, alignment }
                    | Operation::X86FsLoadPtr { offset, alignment } => {
                        let read = reads
                            .next()
                            .ok_or_else(|| error_diagnostic("missing x86 FS source site"))?;
                        let pointer = matches!(item.operation, Operation::X86FsLoadPtr { .. });
                        let valid_type = |ty| {
                            matches!(
                                (pointer, module.types.get(ty)),
                                (true, Some(Type::Pointer { address_space: 0 }))
                                    | (false, Some(Type::Int { bits: 64 }))
                            )
                        };
                        if pointer != (read.profile == X86FsProfile::LinuxFsLoadPtrV1)
                            || !matches!(item.result, Some(value) if value.id == read.result && valid_type(value.ty))
                            || read.offset != *offset
                            || read.alignment != *alignment
                        {
                            return Err(error_diagnostic(
                                "invalid x86 FS access or source site",
                            ));
                        }
                        (&read.site, read.instruction, *offset, *alignment, 27)
                    }
                    Operation::X86FsStorePtr {
                        offset,
                        alignment,
                        value,
                    } => {
                        let store = stores
                            .next()
                            .ok_or_else(|| error_diagnostic("missing x86 FS store source site"))?;
                        if item.result.is_some()
                            || store.offset != *offset
                            || store.alignment != *alignment
                            || !matches!(value, Operand::Value { id } if *id == store.value)
                        {
                            return Err(error_diagnostic(
                                "invalid x86 FS pointer store or source site",
                            ));
                        }
                        (&store.site, store.instruction, *offset, *alignment, 28)
                    }
                    Operation::LinuxSyscall { .. } => {
                        return Err(error_diagnostic("mixed x86 FS and syscall requirements"))
                    }
                    _ => continue,
                };
                if function.source_abi.as_ref().is_some_and(|abi| {
                    abi.target_cpu.as_deref() != Some("x86-64")
                        || abi.target_features.as_deref()
                            != Some("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
                }) {
                    return Err(error_diagnostic("unsupported x86 FS source ABI"));
                }
                if site.function != function.name
                    || site.block != block.id
                    || ordinals.advance(site.source_instruction) != Some(index)
                    || ordinal != index
                    || offset == 0
                    || offset > i32::MAX as u32
                    || offset % 8 != 0
                    || !matches!(alignment, 1 | 2 | 4 | 8 | 16)
                    || offset % alignment != 0
                {
                    return Err(error_diagnostic("invalid x86 FS access or source site"));
                }
                if let Some(debug) = &module.provenance.debug_metadata_source {
                    let location = debug
                        .functions
                        .get(f)
                        .and_then(|function| function.blocks.get(b))
                        .and_then(|block| block.instructions.get(site.source_instruction));
                    if !matches!(location, Some(row) if row.instruction == index && row.instruction_count == 1
                        && row.opcode == opcode && row.intrinsic.is_none())
                    {
                        return Err(error_diagnostic("x86 FS source instruction span changed"));
                    }
                }
            }
        }
    }
    if !rotations.is_empty() {
        return Err(error_diagnostic("missing or reordered x86 FS rotate block"));
    }
    if reads.next().is_some() || stores.next().is_some() {
        return Err(error_diagnostic("unused x86 FS source site"));
    }
    Ok(())
}

/// Legacy syscall-only query. An FS dependency must never look like no provider.
pub fn requirement(module: &NativeModule) -> Result<Option<LinuxProviderRequirement>> {
    if module.has_linux_stack_guard() {
        return Err(error_diagnostic("stack guards require the full platform requirement query"));
    }
    if !module.provenance.x86_record_callbacks.is_empty() || !module.provenance.linux_record_callbacks.is_empty() {
        return Err(error_diagnostic("record callbacks require the full platform requirement query"));
    }
    if module.has_x86_fs_access() {
        return Err(error_diagnostic("x86 FS accesses require the full platform requirement query"));
    }
    if module.has_thread_pointer_read() {
        return Err(error_diagnostic("thread pointer reads require the full platform requirement query"));
    }
    syscall_requirement(module)
}

fn syscall_requirement(module: &NativeModule) -> Result<Option<LinuxProviderRequirement>> {
    let mut sites = Vec::new();
    for function in &module.functions {
        for block in &function.blocks {
            for (instruction, item) in block.instructions.iter().enumerate() {
                if let Operation::LinuxSyscall { number, arguments, .. } = &item.operation {
                    sites.push(LinuxProviderSite { function: function.name.clone(), block: block.id,
                        instruction, arity: arguments.len(), constant_number: match number {
                            Operand::Int { bits, .. } => Some(bits.clone()), _ => None,
                        }});
                }
            }
        }
    }
    if sites.is_empty() { return Ok(None); }
    Ok(Some(LinuxProviderRequirement { schema: "ocore.linux-provider-requirement/v1".into(),
        architecture: architecture(module)?.name().into(), profile: LinuxSyscallProfile::LinuxUserRawV1,
        execution_environment: LinuxProviderExecution::LinuxCompatibleUserProcessV1, privilege: LinuxProviderPrivilege::UserModeOnly, sites }))
}

/// The Linux LP64 futex wrapper ties the call number to the output and
/// supplies 32-bit op and val registers. Retain the source widths. This
/// recognizes an ABI boundary, without admitting a synchronization provider.
pub(super) fn x86_futex(module: &NativeModule, op: &Operation) -> bool {
    let Operation::LinuxSyscall { number, arguments, source } = op else { return false };
    let sig = &source.signature;
    let int = |ty: TypeId, width| matches!(module.types.get(ty), Some(Type::Int { bits }) if *bits == width);
    let [nr, addr, command, value, timeout] = sig.params.as_slice() else { return false };
    module.target.triple == "x86_64-unknown-linux-gnu"
        && module.target.abi.is_none()
        && module.target.linux_syscall_profile == Some(LinuxSyscallProfile::LinuxUserRawV1)
        && source.assembly == b"syscall\n\t"
        && source.constraints == b"={ax},0,{rdi},{rsi},{rdx},{r10},~{memory},~{cc},~{r11},~{cx},~{dirflag},~{fpsr},~{flags}"
        && source.constant_ranges.is_empty()
        && arguments.len() == 4
        && matches!(number, Operand::Int { bits, .. } if bits == "202")
        && matches!(&arguments[3], Operand::Int { bits, .. } if bits == "0")
        && int(sig.result, 64) && int(*nr, 64) && int(*addr, 64)
        && int(*command, 32) && int(*value, 32)
        && (int(*timeout, 32) || int(*timeout, 64))
}

/// Retain the original glibc register and width contract. The operation
/// operands are in Linux argument order, including on RV64 where the
/// source lists the a0 input last. A separate check binds the SSA producers.
pub(super) fn signal_mask(module: &NativeModule, op: &Operation) -> bool {
    let Operation::LinuxSyscall { number, arguments, source } = op else { return false };
    if !module.has_linux_stack_guard()
        || module.target.linux_syscall_profile != Some(LinuxSyscallProfile::LinuxUserRawV1)
        || source.tail_kind != 0 || !source.constant_ranges.is_empty()
        || source.srcloc.is_none()
        || source.attributes.len() != 2
        || !source.attributes.iter().zip(["nounwind", "strictfp"]).all(|(attr, name)| {
            attr.index == u32::MAX && attr.name == name && attr.value == 0
        })
        || !matches!(arguments.as_slice(), [Operand::Value { .. }, Operand::Value { .. },
            Operand::Value { .. }, Operand::Int { bits, .. }] if bits == "8")
    {
        return false;
    }
    let (assembly, constraints, nr, bits): (&[u8], &[u8], &str, [_; 5]) = match module.target.triple.as_str() {
        "x86_64-unknown-linux-gnu" => (
            b"syscall\n\t", b"={ax},0,{rdi},{rsi},{rdx},{r10},~{memory},~{cc},~{r11},~{cx},~{dirflag},~{fpsr},~{flags}",
            "14", [64, 32, 64, 64, 32]),
        "aarch64-unknown-linux-gnu" => (
            b"svc\t0\t// syscall SYS_ify(rt_sigprocmask)", b"={x0},{x8},{x0},{x1},{x2},{x3},~{memory}",
            "135", [64; 5]),
        "riscv64-unknown-linux-gnu" => (
            b"scall\n\t", b"={x10},{x17},{x11},{x12},{x13},{x10},~{memory}",
            "135", [64; 5]),
        _ => return false,
    };
    let sig = &source.signature;
    source.assembly == assembly && source.constraints == constraints
        && matches!(number, Operand::Int { bits, .. } if bits == nr)
        && matches!(module.types.get(sig.result), Some(Type::Int { bits: 64 }))
        && sig.params.len() == bits.len()
        && sig.params.iter().zip(bits).all(|(ty, width)| {
            matches!(module.types.get(*ty), Some(Type::Int { bits }) if *bits == width)
        })
}

pub fn verify(module: &NativeModule) -> Result<()> {
    super::native_thread_read::requirement(module)?;
    thread_pointer_requirement(module)?;
    if module.has_x86_fs_access() {
        verify_fs_access(module)?;
    }
    let profile = module.target.linux_syscall_profile;
    let arch = if profile.is_some() { Some(architecture(module)?) } else { None };
    if module.target.strict_fp_profile == Some(StrictFpProfile::IntegerLinuxSyscallV1)
        && profile != Some(LinuxSyscallProfile::LinuxUserRawV1) {
        return Err(fail("integer_linux_syscall_v1 requires linux_user_raw_v1"));
    }
    let mut source_sites = BTreeSet::new();
    let mut locations: BTreeMap<usize, &LinuxSyscallSourceLocation> = BTreeMap::new();
    for (f, function) in module.functions.iter().enumerate() {
        for (b, block) in function.blocks.iter().enumerate() {
            for (index, instruction) in block.instructions.iter().enumerate() {
                let Operation::LinuxSyscall { arguments, source, .. } = &instruction.operation else { continue };
                let arch = arch.ok_or_else(|| fail("Linux platform operation requires explicit linux_user_raw_v1"))?;
                let source_schema = if source.constant_ranges.is_empty() {
                    "ocore.llvm-linux-syscall-source/v1"
                } else {
                    "ocore.llvm-linux-syscall-source/v2"
                };
                let futex = x86_futex(module, &instruction.operation);
                let mask = signal_mask(module, &instruction.operation);
                if mask && source.site.source_instruction != index {
                    return Err(fail("changed signal mask call site"));
                }
                if futex {
                    if source.site.source_instruction != index
                        || module.target.data_layout !=
                            "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
                        || function.source_abi.as_ref().is_some_and(|abi| {
                            abi.target_cpu.as_deref() != Some("x86-64")
                                || abi.target_features.as_deref()
                                    != Some("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
                        })
                    {
                        return Err(fail("unsupported x86-64 futex ABI or site"));
                    }
                    if let Some(debug) = &module.provenance.debug_metadata_source {
                        let location = debug.functions.get(f)
                            .and_then(|function| function.blocks.get(b))
                            .and_then(|block| block.instructions.get(index));
                        if !matches!(location, Some(row) if row.instruction == index && row.instruction_count == 1
                            && row.opcode == 45 && row.intrinsic.is_none())
                        {
                            return Err(fail("x86-64 futex source instruction span changed"));
                        }
                    }
                }
                if arguments.len() > 6 || source.schema != source_schema
                    || source.site.function != function.name || source.site.block != block.id
                    || !source_sites.insert((source.site.function.as_str(), source.site.block, source.site.source_instruction))
                    || (!(futex || mask) && (source.assembly != arch.assembly()
                        || source.constraints != arch.constraints(arguments.len()).as_bytes()))
                    || !source.side_effects || source.align_stack || source.dialect != 0 || source.can_unwind
                    || source.calling_convention != 0 || !matches!(source.tail_kind, 0 | 1 | 3) {
                    return Err(fail("unsupported or inconsistent exact InlineAsm source contract"));
                }
                let signature = &source.signature;
                if signature.variadic || signature.abi != "c" || signature.return_storage.is_some()
                    || !signature.argument_storage.is_empty()
                    || signature.params.len() != arguments.len() + 1
                    || (!(futex || mask) && signature.params.iter().chain(std::iter::once(&signature.result))
                        .any(|ty| !matches!(module.types.get(*ty), Some(Type::Int { bits: 64 }))))
                    || !signature.result_attributes.is_empty()
                    || signature.param_attributes.len() != signature.params.len()
                    || signature.param_attributes.iter().any(|attrs| !attrs.is_empty()) {
                    return Err(fail("Linux raw-syscall source requires exact fixed i64 C signature without ABI extension attributes"));
                }
                let mut attributes = BTreeSet::new();
                for attribute in &source.attributes {
                    if !attributes.insert((attribute.index, attribute.name.as_str())) || attribute.value != 0
                        || !matches!((attribute.index, attribute.name.as_str()),
                            (u32::MAX, "strictfp" | "nounwind") | (0..=7, "noundef"))
                        || attribute.index != u32::MAX && attribute.index as usize > signature.params.len() {
                        return Err(fail("unsupported raw-syscall callsite attribute"));
                    }
                }
                if source.attributes.windows(2).any(|pair| (pair[0].index, &pair[0].name) >= (pair[1].index, &pair[1].name)) {
                    return Err(fail("raw-syscall attributes require deterministic source slot/name order"));
                }
                let mut range_slots = BTreeSet::new();
                for range in &source.constant_ranges {
                    // Check slot bounds before indexing the original signature.
                    if range.index == u32::MAX || range.index as usize > signature.params.len()
                        || !range_slots.insert(range.index)
                        || range.name != "range"
                        || range.schema != "ocore.llvm-constant-range-attribute/v1"
                        || range.storage != "context_uniqued_constant_range_attribute" {
                        return Err(fail("unsupported raw-syscall ConstantRange source position/schema/storage"));
                    }
                    let ty = if range.index == 0 { signature.result }
                        else { signature.params[range.index as usize - 1] };
                    if !matches!(module.types.get(ty), Some(Type::Int { bits }) if *bits == range.width)
                        || range.width != 64 {
                        return Err(fail("raw-syscall ConstantRange width must match its original i64 slot"));
                    }
                    for endpoint in [&range.lower, &range.upper] {
                        let bits = BigUint::parse_bytes(endpoint.as_bytes(), 10)
                            .ok_or_else(|| fail("ConstantRange endpoints require canonical unsigned decimal bits"))?;
                        if bits.bits() > u64::from(range.width) || bits.to_str_radix(10) != *endpoint {
                            return Err(fail("ConstantRange endpoint width/bits mismatch"));
                        }
                    }
                    // LLVM range attributes permit empty [0,0), not full or
                    // another equal-bound encoding. Never infer noundef here.
                    if range.lower == range.upper && range.lower != "0" {
                        return Err(fail("ConstantRange equal bounds require the empty [0,0) encoding"));
                    }
                }
                if source.constant_ranges.windows(2).any(|pair| pair[0].index >= pair[1].index) {
                    return Err(fail("raw-syscall ConstantRange witnesses require source slot order"));
                }
                if source.attributes.iter().any(|a| a.name == "strictfp")
                    && module.target.strict_fp_profile != Some(StrictFpProfile::IntegerLinuxSyscallV1) {
                    return Err(fail("strictfp raw syscall requires integer_linux_syscall_v1"));
                }
                if let Some(location) = &source.srcloc {
                    if location.operands.is_empty() { return Err(fail("srcloc requires a nonempty integer MDTuple")); }
                    for integer in &location.operands {
                        let bits = BigUint::parse_bytes(integer.bits.as_bytes(), 10)
                            .ok_or_else(|| fail("srcloc integer bits must be canonical unsigned decimal"))?;
                        if !(1..=64).contains(&integer.width) || bits.bits() > u64::from(integer.width)
                            || bits.to_str_radix(10) != integer.bits {
                            return Err(fail("srcloc integer width/bits mismatch"));
                        }
                    }
                    if let Some(previous) = locations.insert(location.node, location) {
                        if previous != location { return Err(fail("srcloc node identity has inconsistent storage/operands")); }
                    }
                }
            }
        }
    }
    if locations.keys().copied().ne(0..locations.len()) { return Err(fail("srcloc identities require dense source-order numbering")); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::ocore::native_platform::*;
    use serde_json::json;

    fn module() -> NativeModule {
        let source = json!({
            "schema":"ocore.llvm-linux-syscall-source/v1","site":{"function":"raw0","block":0,"source_instruction":0},
            "assembly":LinuxArchitecture::X86_64.assembly(),"constraints":LinuxArchitecture::X86_64.constraints(0).as_bytes(),
            "side_effects":true,"align_stack":false,"dialect":0,"can_unwind":false,"calling_convention":0,"tail_kind":0,
            "signature":{"params":[0],"result":0,"abi":"c","variadic":false,"param_attributes":[[]],"result_attributes":[]},
            "attributes":[],"srcloc":null
        });
        let operation = json!({"op":"linux_syscall","number":{"kind":"int","ty":0,"bits":"102"},"arguments":[],"source":source});
        let function = json!({"name":"raw0","linkage":"external","signature":{"params":[],"result":0,"abi":"c","variadic":false},"params":[],"entry":0,
            "blocks":[{"id":0,"instructions":[{"result":{"id":0,"ty":0},"operation":operation}],"terminator":{"op":"return","value":{"kind":"value","id":0}}}]});
        serde_json::from_value(json!({
            "format":FORMAT,"name":"authored-platform-guard","semantics":"llvm_defined_behavior_v1",
            "target":{"triple":"x86_64-unknown-linux-musl","data_layout":"e-p:64:64-i64:64","pointer_bits":64,"little_endian":true,
                "linux_syscall_profile":"linux_user_raw_v1","strict_fp_profile":"integer_linux_syscall_v1"},
            "types":[{"kind":"int","bits":64}],"globals":[],"functions":[function],
            "provenance":{"input_sha256":"0".repeat(64),"frontend":"authored-guard","frontend_version":"1","importer":"test","importer_version":"1","source_function_count":1,"source_global_count":0,"refinements":[]}
        })).unwrap()
    }

    fn fs_module() -> NativeModule {
        let mut m = module();
        m.target.triple = "x86_64-unknown-linux-gnu".into();
        m.target.data_layout =
            "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128".into();
        m.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        m.target.linux_syscall_profile = None;
        m.functions[0].blocks[0].instructions[0].operation = Operation::X86FsLoad64 {
            offset: 48,
            alignment: 16,
        };
        m.provenance.x86_fs_reads.push(X86FsRead {
            profile: X86FsProfile::LinuxFsLoad64V1,
            site: LlvmMetadataSourceSite {
                function: "raw0".into(),
                block: 0,
                source_instruction: 0,
            },
            instruction: 0,
            result: 0,
            offset: 48,
            alignment: 16,
        });
        m
    }

    #[test]
    fn fs_ordinals_consume_rotate_prefixes_once_and_reset_by_block() {
        use X86PointerRotateProfile::*;
        let witness = |f: &str, block, source_instruction, instruction, profile| X86PointerRotate {
            site: LlvmMetadataSourceSite { function: f.into(), block, source_instruction },
            instruction,
            profile,
            input: 0,
            result: 1,
            srcloc: 1,
        };
        let sites = [
            witness("one", 9, 1, 1, Ror17I64),
            witness("one", 9, 4, 7, Rol17),
            witness("one", 2, 0, 0, Rol17),
            witness("two", 2, 0, 0, Ror17I64),
        ];
        let mut pending = sites.as_slice();
        let mut first = FsOrdinals::take_block(&mut pending, "one", 9);
        assert_eq!(first.advance(0), Some(0));
        assert_eq!(first.advance(2), Some(5));
        assert_eq!(first.rotations.len(), 1);
        assert_eq!(first.advance(3), Some(6));
        assert_eq!(first.advance(5), Some(13));
        assert!(first.rotations.is_empty());
        assert_eq!(first.advance(usize::MAX), None);
        let mut empty = FsOrdinals::take_block(&mut pending, "one", 0);
        assert_eq!(empty.advance(1), Some(1));
        let mut next = FsOrdinals::take_block(&mut pending, "one", 2);
        assert_eq!(next.advance(1), Some(6));
        let mut last = FsOrdinals::take_block(&mut pending, "two", 2);
        assert_eq!(last.advance(1), Some(4));
        assert!(pending.is_empty());

        for (source, native) in [(0, 0), (5, 6), (6, 5), (4, 6), (6, 4)] {
            let mut m = fs_module();
            m.provenance.x86_pointer_rotates = vec![
                witness("raw0", 0, 5, 5, Ror17I64),
                witness("raw0", 0, source, native, Rol17),
            ];
            assert!(platform_requirement(&m).is_err());
        }

        for (source, native, access) in [(0, 1, 2), (2, 0, 1), (1, 1, 1)] {
            let bad = [witness("one", 9, source, native, Ror17I64)];
            let mut ordinals = FsOrdinals::take_block(&mut bad.as_slice(), "one", 9);
            assert_eq!(ordinals.advance(access), None);
        }
    }

    #[test]
    fn fs_pointers_bind_the_store_and_require_a_thread_provider() {
        use crate::ocore::{native_codegen, native_interpret, native_verify, Target};
        let mut m = fs_module();
        m.target.tls_profile = Some(TlsProfile::LinuxElfStaticNonpreemptiveV1);
        m.types.push(Type::Pointer { address_space: 0 });
        let site = |source_instruction| LlvmMetadataSourceSite {
            function: "raw0".into(),
            block: 0,
            source_instruction,
        };
        let rows = &mut m.functions[0].blocks[0].instructions;
        rows.push(Instruction {
            result: Some(Value { id: 1, ty: 1 }),
            operation: Operation::X86FsLoadPtr {
                offset: 16,
                alignment: 16,
            },
        });
        rows.push(Instruction {
            result: None,
            operation: Operation::X86FsStorePtr {
                offset: 760,
                alignment: 8,
                value: Operand::Value { id: 1 },
            },
        });
        m.provenance.x86_fs_reads.push(X86FsRead {
            profile: X86FsProfile::LinuxFsLoadPtrV1,
            site: site(1),
            instruction: 1,
            result: 1,
            offset: 16,
            alignment: 16,
        });
        m.provenance.x86_fs_stores.push(X86FsStore {
            profile: X86FsStoreProfile::LinuxFsStorePtrV1,
            site: site(2),
            instruction: 2,
            value: 1,
            offset: 760,
            alignment: 8,
        });
        native_verify::verify(&m).unwrap();
        assert!(requirement(&m).is_err());
        let note = serde_json::to_value(platform_requirement(&m).unwrap()).unwrap();
        assert_eq!(note["schema"], "ocore.x86-fs-thread-context/v2");
        assert_eq!(note["provider_qualified"], false);
        assert_eq!(note["reads"], json!(m.provenance.x86_fs_reads));
        assert_eq!(note["stores"], json!(m.provenance.x86_fs_stores));
        assert_eq!(note["tls_profile"], "linux_elf_static_nonpreemptive_v1");
        for &target in Target::ALL {
            let code = native_codegen::emit(&m, target);
            if target == Target::X86_64UnknownNone {
                let asm = code.unwrap();
                assert_eq!(asm.matches("mov rax, qword ptr fs:[16]").count(), 1);
                assert_eq!(asm.matches("mov qword ptr fs:[760], rax").count(), 1);
                assert!(asm.find("fs:[16]").unwrap() < asm.find("fs:[760]").unwrap());
            } else {
                assert!(code.is_err());
            }
        }
        assert!(native_interpret::evaluate(&m, "raw0", &[]).is_err());
        for case in 0..14 {
            let mut bad = m.clone();
            let ops = &mut bad.functions[0].blocks[0].instructions;
            let store = &mut bad.provenance.x86_fs_stores[0];
            match case {
                0 => bad.target.tls_profile = None,
                1 => bad.provenance.x86_fs_stores.clear(),
                2 => bad
                    .provenance
                    .x86_fs_stores
                    .push(m.provenance.x86_fs_stores[0].clone()),
                3 => store.site.source_instruction = usize::MAX,
                4 => store.instruction = 1,
                5 => store.value = 0,
                6 => store.offset = 16,
                7 => store.alignment = 16,
                8 => ops[2].result = Some(Value { id: 2, ty: 1 }),
                9 => bad.provenance.x86_fs_reads[1].profile = X86FsProfile::LinuxFsLoad64V1,
                10 => ops[1].result.as_mut().unwrap().ty = 0,
                11 => {
                    ops.pop();
                }
                12 => {
                    // Even a consistent source witness cannot turn an i64 into a pointer.
                    store.value = 0;
                    ops[2].operation = Operation::X86FsStorePtr {
                        offset: 760,
                        alignment: 8,
                        value: Operand::Value { id: 0 },
                    };
                }
                _ => {
                    store.offset = 0;
                    ops[2].operation = Operation::X86FsStorePtr {
                        offset: 0,
                        alignment: 8,
                        value: Operand::Value { id: 1 },
                    };
                }
            }
            assert!(native_verify::verify(&bad).is_err(), "case {case}");
        }
    }

    #[test]
    fn fs_read_requires_a_thread_provider_and_never_executes_in_the_host() {
        use crate::ocore::{native_codegen, native_interpret, native_verify, Target};
        let m = fs_module();
        native_verify::verify(&m).unwrap();
        assert!(requirement(&m).is_err());
        let note = serde_json::to_value(platform_requirement(&m).unwrap().unwrap()).unwrap();
        assert_eq!(note["schema"], "ocore.x86-fs-thread-context/v1");
        assert_eq!(note["address_space"], 257);
        assert_eq!(note["sites"], json!(m.provenance.x86_fs_reads));
        assert_eq!(note["provider_qualified"], false);
        let syscall = module();
        assert_eq!(
            serde_json::to_vec(&platform_requirement(&syscall).unwrap()).unwrap(),
            serde_json::to_vec(&requirement(&syscall).unwrap()).unwrap()
        );
        for &target in Target::ALL {
            let generated = native_codegen::emit(&m, target);
            if target == Target::X86_64UnknownNone {
                let body = generated.unwrap();
                assert_eq!(body.matches("mov rax, qword ptr fs:[48]").count(), 1);
                assert!(body.contains(".note.ocore.platform"));
            } else {
                assert!(generated.is_err());
            }
        }
        assert!(native_interpret::evaluate(&m, "raw0", &[])
            .unwrap_err()
            .message
            .contains("Linux platform effects"));
    }

    #[test]
    fn fs_read_rejects_unsupported_mixed_or_unbound_shapes() {
        let reject = |m: NativeModule| {
            assert!(crate::ocore::native_verify::verify(&m).is_err());
            assert!(platform_requirement(&m).is_err());
        };
        let m = fs_module();
        for (offset, alignment) in [
            (0, 8),
            (7, 1),
            (8, 16),
            (48, 0),
            (48, 3),
            (64, 32),
            (1 << 31, 8),
        ] {
            let mut bad = m.clone();
            let read = &mut bad.provenance.x86_fs_reads[0];
            read.offset = offset;
            read.alignment = alignment;
            bad.functions[0].blocks[0].instructions[0].operation =
                Operation::X86FsLoad64 { offset, alignment };
            reject(bad);
        }
        let mut mixed = m.clone();
        let mut syscall = module().functions[0].blocks[0].instructions[0].clone();
        syscall.result.as_mut().unwrap().id = 1;
        mixed.functions[0].blocks[0].instructions.push(syscall);
        reject(mixed);
        let variants: &[fn(&mut NativeModule)] = &[
            |m| m.provenance.x86_fs_reads.clear(),
            |m| {
                m.provenance
                    .x86_fs_reads
                    .push(m.provenance.x86_fs_reads[0].clone())
            },
            |m| m.provenance.x86_fs_reads[0].offset = 64,
            |m| m.provenance.x86_fs_reads[0].alignment = 8,
            |m| m.provenance.x86_fs_reads[0].site.block = 1,
            |m| m.provenance.x86_fs_reads[0].site.source_instruction = 1,
            |m| m.provenance.x86_fs_reads[0].instruction = 1,
            |m| m.provenance.x86_fs_reads[0].result = 1,
            |m| m.functions[0].blocks[0].instructions.clear(),
            |m| m.functions[0].blocks[0].instructions[0].result = None,
            |m| m.types[0] = Type::Int { bits: 32 },
            |m| m.types.push(Type::Pointer { address_space: 257 }),
            |m| m.target.triple = "aarch64-unknown-linux-gnu".into(),
            |m| m.target.triple = "x86_64-unknown-linux-musl".into(),
            |m| m.target.data_layout.push_str("-ni:257"),
            |m| m.target.linux_syscall_profile = Some(LinuxSyscallProfile::LinuxUserRawV1),
        ];
        for mutation in variants {
            let mut bad = m.clone();
            mutation(&mut bad);
            reject(bad);
        }
    }

    #[test]
    fn required_interface_survives_zero_ordinary_undefined_symbols_and_dynamic_numbers() {
        let mut module = module();
        crate::ocore::native_verify::verify(&module).unwrap();
        let required = requirement(&module).unwrap().unwrap();
        assert_eq!(required.sites[0].constant_number.as_deref(), Some("102"));
        assert_eq!(required.privilege, LinuxProviderPrivilege::UserModeOnly);
        assert_eq!(required.execution_environment, LinuxProviderExecution::LinuxCompatibleUserProcessV1);
        module.functions[0].signature.params.push(0);
        module.functions[0].params.push(Value { id: 1, ty: 0 });
        let Operation::LinuxSyscall { number, .. } = &mut module.functions[0].blocks[0].instructions[0].operation else { unreachable!() };
        *number = Operand::Value { id: 1 };
        crate::ocore::native_verify::verify(&module).unwrap();
        assert_eq!(requirement(&module).unwrap().unwrap().sites[0].constant_number, None);
    }

    #[test]
    fn interpreter_refuses_platform_effect_before_any_execution() {
        let module = module();
        let error = crate::ocore::native_interpret::evaluate(&module,"raw0",&[]).unwrap_err();
        assert!(error.message.contains("Linux platform effects cannot execute"),"{}",error.message);
    }

    #[test]
    fn old_strict_profile_and_non_linux_or_wrong_privilege_target_do_not_admit_syscalls() {
        let mut module = module();
        module.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        assert!(crate::ocore::native_verify::verify(&module).is_err());
        module.target.strict_fp_profile = Some(StrictFpProfile::IntegerLinuxSyscallV1);
        module.target.triple="x86_64-unknown-none".into();
        assert!(crate::ocore::native_verify::verify(&module).is_err());
        module.target.triple="x86_64-unknown-linux-musl".into();
        module.target.linux_syscall_profile=None;
        assert!(crate::ocore::native_verify::verify(&module).is_err());
    }

    #[test]
    fn raw_syscall_source_cannot_carry_an_argument_copy() {
        let mut m = module();
        let Operation::LinuxSyscall { source, .. } =
            &mut m.functions[0].blocks[0].instructions[0].operation
        else { unreachable!() };
        source.signature.argument_storage.push(ArgumentStorage { param: 0, ty: 0, alignment: 8 });
        assert!(crate::ocore::native_verify::verify(&m).is_err());
    }

    #[test]
    fn typed_constant_range_source_v2_retains_opaque_user_provider() {
        let mut module = module();
        let Operation::LinuxSyscall { source, .. } = &mut module.functions[0].blocks[0].instructions[0].operation else { unreachable!() };
        source.schema = "ocore.llvm-linux-syscall-source/v2".into();
        source.constant_ranges.push(LinuxSyscallConstantRangeAttribute {
            index: 1, name: "range".into(), schema: "ocore.llvm-constant-range-attribute/v1".into(),
            storage: "context_uniqued_constant_range_attribute".into(), width: 64,
            lower: "1".into(), upper: "1000".into(),
        });
        crate::ocore::native_verify::verify(&module).unwrap();
        assert_eq!(requirement(&module).unwrap().unwrap().privilege, LinuxProviderPrivilege::UserModeOnly);
        assert!(crate::ocore::native_interpret::evaluate(&module,"raw0",&[]).is_err());
        let Operation::LinuxSyscall { source, .. } = &mut module.functions[0].blocks[0].instructions[0].operation else { unreachable!() };
        source.constant_ranges[0].lower = "0".into();
        source.constant_ranges[0].upper = "0".into();
        // Empty source range is representable, not positive execution proof.
        crate::ocore::native_verify::verify(&module).unwrap();
    }

    #[test]
    fn typed_constant_range_rejects_forged_slot_schema_width_and_endpoint_geometry() {
        let mut value = serde_json::to_value(module()).unwrap();
        let source = &mut value["functions"][0]["blocks"][0]["instructions"][0]["operation"]["source"];
        source["schema"] = json!("ocore.llvm-linux-syscall-source/v2");
        source["constant_ranges"] = json!([{
            "index":1,"name":"range","schema":"ocore.llvm-constant-range-attribute/v1",
            "storage":"context_uniqued_constant_range_attribute","width":64,"lower":"1","upper":"1000"
        }]);
        let original = value.clone();
        let accepted: NativeModule = serde_json::from_value(original.clone()).unwrap();
        crate::ocore::native_verify::verify(&accepted).unwrap();
        for (field, bad) in [
            ("index",json!(u32::MAX)),("index",json!(2)),("width",json!(32)),
            ("name",json!("noundef")),("schema",json!("unknown")),("storage",json!("distinct")),
            ("lower",json!("-1")),("lower",json!("01")),("lower",json!("18446744073709551616")),
        ] {
            let mut changed = original.clone();
            changed["functions"][0]["blocks"][0]["instructions"][0]["operation"]["source"]["constant_ranges"][0][field] = bad;
            let changed: NativeModule = serde_json::from_value(changed).unwrap();
            assert!(crate::ocore::native_verify::verify(&changed).is_err(),"{field}");
        }
        for equal in ["1", "18446744073709551615"] {
            let mut changed = original.clone();
            let range = &mut changed["functions"][0]["blocks"][0]["instructions"][0]["operation"]["source"]["constant_ranges"][0];
            range["lower"] = json!(equal);range["upper"] = json!(equal);
            assert!(crate::ocore::native_verify::verify(&serde_json::from_value(changed).unwrap()).is_err());
        }
        let mut changed = original.clone();
        changed["functions"][0]["blocks"][0]["instructions"][0]["operation"]["source"]["schema"] = json!("ocore.llvm-linux-syscall-source/v1");
        assert!(crate::ocore::native_verify::verify(&serde_json::from_value(changed).unwrap()).is_err());
        let mut changed = original;
        changed["functions"][0]["blocks"][0]["instructions"][0]["operation"]["source"]["constant_ranges"] = json!([]);
        assert!(crate::ocore::native_verify::verify(&serde_json::from_value(changed).unwrap()).is_err());
    }
}
