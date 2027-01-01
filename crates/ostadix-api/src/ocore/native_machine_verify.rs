//! Structural checks relative to an EXTERNALLY SUPPLIED inventory contract.
//!
//! This module neither authenticates that inventory nor proves any original ISA
//! instruction meaning, entry realization, provider compatibility or execution.
//! Definite register-bit initialization is solved across the complete CFG by
//! predecessor intersection. Invalidation survives edges and loop backedges;
//! entry also meets its independently declared external entry facts. These are
//! definedness facts only, never proofs of original ISA or native realization.
use std::collections::{BTreeMap, BTreeSet};
use serde::Serialize;
use super::common::{Diagnostic, Span, Target};
use super::native_machine_ir::*;
use super::native_machine_ir::X86Gpr as Gpr;

mod aarch64_restore {
    include!("native_machine_aarch64_restore.rs");
}

mod rv64_restore {
    include!("native_machine_rv64_restore.rs");
}

type Result<T> = std::result::Result<T, Diagnostic>;
fn fail(message: impl Into<String>) -> Diagnostic {
    Diagnostic { file: "<machine-body-contract>".into(), span: Span::default(), message: message.into() }
}
fn require(ok: bool, message: &str) -> Result<()> { if ok { Ok(()) } else { Err(fail(message)) } }
#[derive(Debug, Clone, Serialize)]
pub struct StructuralReport {
    pub format: &'static str,
    pub target: &'static str,
    pub checked_inventory_items: usize,
    pub checked_instruction_sites: usize,
    pub structural_coverage_relative_to_supplied_inventory: bool,
    pub source_custody_verified: bool,
    pub inventory_authority_verified: bool,
    pub original_unit_completeness_verified: bool,
    pub instruction_semantics_verified: bool,
    pub native_realization_verified: bool,
    pub cfi_semantics_verified: bool,
    pub memory_access_validity_verified: bool,
    pub entry_state_realization_verified: bool,
    pub provider_qualified: bool,
    pub runtime_qualified: bool,
    pub isa_equivalence_qualified: bool,
    pub ordinary_native_admission: bool,
}
fn identity(value: &ArtifactIdentity) -> Result<()> {
    require(value.bytes > 0 && value.sha256.len() == 64 && value.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "artifact identity requires nonempty extent and lowercase SHA256")
}
fn source(value: &SourceWitness) -> Result<()> {
    require(value.format == SOURCE_FORMAT && value.input_form == MachineInputForm::ConfiguredAssemblyText, "original source claim version/form differs")?;
    require(!value.unit_id.is_empty() && !value.files.is_empty(), "source unit/files are required")?;
    let mut ids = BTreeSet::new(); let mut paths = BTreeSet::new();
    for file in &value.files {
        identity(&file.identity)?;
        require(ids.insert(file.id) && paths.insert(file.logical_path.clone()), "duplicate source file identity/path")?;
        require(!file.logical_path.starts_with('/') && !file.logical_path.contains('\0') && file.logical_path.split('/').all(|p| !p.is_empty() && p != "." && p != ".."), "source path must be a normalized logical path")?;
    }
    identity(&value.decoded_assembly)?; identity(&value.build_configuration)?; identity(&value.frontend_event)
}
fn profile(value: &MachineProfile, target: Target, pending_a64: bool) -> Result<()> {
    require(!matches!(value.architecture, Architecture::I686 | Architecture::Armv7), "i686/ARMv7 machine-state foundations are not implemented")?;
    let architecture = Architecture::for_target(target);
    require(value.architecture == architecture, "machine profile differs from selected canonical target")?;
    require(value.matches_layout(architecture), "unsupported machine ABI/address layout")?;
    require(value.matches_entry_stack(), "entry stack ABI alignment/remainder differs")?;
    require(value.structural_features(pending_a64), "required platform/security/floating state feature is not implemented")
}
mod stack {
    include!("native_machine_stack.rs");
}
pub(super) use stack::repeat_setup;

/// Structural branch-class/profile agreement only; not source or native proof.
pub(super) fn return_mechanism(profile: &MachineProfile, mechanism: ReturnMechanism) -> Result<()> {
    require(matches!((profile.architecture, mechanism),
        (Architecture::X86_64, ReturnMechanism::X86NearRet) |
        (Architecture::Rv64, ReturnMechanism::Rv64Jalr) |
        (Architecture::Aarch64, ReturnMechanism::Aarch64Ret)),
        "return mechanism differs from machine architecture")
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role { General, Floating, Flags, Stack, Pc, Zero }
#[derive(Clone, Copy)]
pub(super) struct Layout { pub(super) width: u16, pub(super) role: Role, pub(super) zero_extend_32: bool }
pub(super) fn view(profile: &MachineProfile, value: RegisterView) -> Result<(Layout, u128)> {
    use PhysicalRegister::*;
    let a = profile.architecture;
    let (layout, allowed) = match value.register {
        X86Gpr { name } if a == Architecture::X86_64 => {
            let high = matches!(name, Gpr::Rax | Gpr::Rbx | Gpr::Rcx | Gpr::Rdx);
            (Layout { width: 64, role: if name == Gpr::Rsp { Role::Stack } else { Role::General }, zero_extend_32: true },
             (value.low_bit == 0 && [8,16,32,64].contains(&value.bits)) || (high && value.low_bit == 8 && value.bits == 8))
        }
        X86Xmm { index } if a == Architecture::X86_64 && index < 16 =>
            (Layout { width: 128, role: Role::Floating, zero_extend_32: false }, value.low_bit == 0 && [32,64,128].contains(&value.bits)),
        X86Flags if a == Architecture::X86_64 => (Layout { width: 64, role: Role::Flags, zero_extend_32: false }, value.low_bit == 0 && value.bits == 64),
        X86Pc if a == Architecture::X86_64 => (Layout { width: 64, role: Role::Pc, zero_extend_32: false }, value.low_bit == 0 && value.bits == 64),
        Aarch64Gpr { index } if a == Architecture::Aarch64 && index <= 30 =>
            (Layout { width: 64, role: Role::General, zero_extend_32: true }, value.low_bit == 0 && [32,64].contains(&value.bits)),
        Aarch64Vector { index } if a == Architecture::Aarch64 && index < 32 =>
            (Layout { width: 128, role: Role::Floating, zero_extend_32: false }, value.low_bit == 0 && [8,16,32,64,128].contains(&value.bits)),
        Aarch64Sp if a == Architecture::Aarch64 => (Layout { width: 64, role: Role::Stack, zero_extend_32: true }, value.low_bit == 0 && [32,64].contains(&value.bits)),
        Aarch64Pc if a == Architecture::Aarch64 => (Layout { width: 64, role: Role::Pc, zero_extend_32: false }, value.low_bit == 0 && value.bits == 64),
        Aarch64Nzcv if a == Architecture::Aarch64 => (Layout { width: 4, role: Role::Flags, zero_extend_32: false }, value.low_bit == 0 && value.bits == 4),
        RiscvGpr { index } if a == Architecture::Rv64 && index < 32 =>
            (Layout { width: 64, role: if index == 0 { Role::Zero } else if index == 2 { Role::Stack } else { Role::General }, zero_extend_32: false }, value.low_bit == 0 && value.bits == 64),
        RiscvFpr { index } if a == Architecture::Rv64 && index < 32 =>
            (Layout { width: 64, role: Role::Floating, zero_extend_32: false }, value.low_bit == 0 && value.bits == 64),
        RiscvPc if a == Architecture::Rv64 => (Layout { width: 64, role: Role::Pc, zero_extend_32: false }, value.low_bit == 0 && value.bits == 64),
        _ => return Err(fail("unknown/noncanonical register bank or cross-target register")),
    };
    require(allowed && value.bits > 0 && u32::from(value.low_bit) + u32::from(value.bits) <= u32::from(layout.width), "register alias/width is not canonical")?;
    let mask = if value.bits == 128 { u128::MAX } else { ((1_u128 << value.bits) - 1) << value.low_bit };
    Ok((layout, mask))
}
/// Arithmetic-condition flags only, excluding privileged/reserved state.
pub(super) fn flag_view(profile: &MachineProfile, value: RegisterView) -> Result<(Layout,u128)> {
    let valid=match (profile.architecture,value.register) {
        (Architecture::X86_64,PhysicalRegister::X86Flags)=>value.bits==1 && [0,2,4,6,7,11].contains(&value.low_bit),
        (Architecture::Aarch64,PhysicalRegister::Aarch64Nzcv)=>value.low_bit==0 && value.bits==4,
        _=>false,
    };
    require(valid,"noncanonical arithmetic-flag view or cross-target flag bank")?;
    let width=if profile.architecture==Architecture::X86_64 {64}else{4};
    let mask=((1u128<<value.bits)-1)<<value.low_bit;
    Ok((Layout {width,role:Role::Flags,zero_extend_32:false},mask))
}
fn stack_pc(a: Architecture) -> Result<(PhysicalRegister, PhysicalRegister)> {
    use PhysicalRegister::*;
    match a {
        Architecture::X86_64 => Ok((X86Gpr { name: Gpr::Rsp }, X86Pc)),
        Architecture::Aarch64 => Ok((Aarch64Sp, Aarch64Pc)),
        Architecture::Rv64 => Ok((RiscvGpr { index: 2 }, RiscvPc)),
        _ => Err(fail("unsupported stack/PC register bank")),
    }
}
fn scalar(value: Scalar) -> Result<()> { require((1..=128).contains(&value.bits), "scalar width is outside the supported register-bit contract") }
fn full_mask(width: u16) -> u128 { if width == 128 { u128::MAX } else { (1_u128 << width) - 1 } }
fn masks(profile: &MachineProfile, values: &[RegisterView]) -> Result<BTreeMap<PhysicalRegister,u128>> {
    let mut out = BTreeMap::new();
    for &v in values {
        let (layout, bits) = view(profile, v)?; require(layout.role != Role::Zero, "zero register cannot be an external input")?;
        let previous = out.entry(v.register).or_insert(0); require(*previous & bits == 0, "overlapping/duplicate register input aliases")?; *previous |= bits;
    }
    Ok(out)
}
fn available(values: &BTreeMap<usize,u16>, id: usize) -> Result<u16> { values.get(&id).copied().ok_or_else(|| fail("SSA value is not defined earlier in this block/explicit parameters")) }
fn result(ins: &MachineInstruction, width: u16) -> Result<()> {
    require(ins.result.map(|v| v.bits) == Some(width), "operation result width/presence differs")
}
fn no_result(ins: &MachineInstruction) -> Result<()> { require(ins.result.is_none(), "effect-only operation cannot define a scalar result") }
fn initialized(state: &BTreeMap<PhysicalRegister,u128>, p: &MachineProfile, v: RegisterView) -> Result<()> {
    let (layout, bits) = view(p, v)?;
    require(layout.role == Role::Zero || state.get(&v.register).copied().unwrap_or(0) & bits == bits, "register read/exit uses undeclared uninitialized entry bits")
}
fn aligned(alignment: u64) -> Result<()> { require(alignment.is_power_of_two(), "memory/directive alignment must be a nonzero power of two") }
fn symbol(value: &str) -> Result<()> { require(!value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.$@".contains(&b)), "symbol contains unsupported characters") }
fn span(value: SourceSpan, extent: u64) -> Result<()> { require(value.start < value.end && value.end <= extent, "source item span is empty/out of selected source extent") }
fn directive_kind(d: &MachineDirective) -> SourceItemKind {
    match d {
        MachineDirective::CfiStart | MachineDirective::CfiEnd | MachineDirective::CfiDefCfa {..} | MachineDirective::CfiSaved {..} | MachineDirective::CfiRestore {..}
        | MachineDirective::CfiRelativeOffset {..} | MachineDirective::CfiSameValue {..}
        | MachineDirective::CfiAdjustCfaOffset {..} => SourceItemKind::CfiDirective,
        MachineDirective::Alignment {..} => SourceItemKind::AlignmentDirective,
        MachineDirective::Symbol {..} => SourceItemKind::SymbolDirective,
        MachineDirective::X86LocalLabelAlias {..} => SourceItemKind::Label,
        MachineDirective::UnsupportedData => SourceItemKind::DataDirective,
        MachineDirective::UnsupportedRelocation => SourceItemKind::RelocationDirective,
    }
}
fn coverage(items: &BTreeMap<SourceItemId,&SourceItem>, used: &mut BTreeMap<SourceItemId,usize>, id: SourceItemId, kind: SourceItemKind) -> Result<()> {
    let item = items.get(&id).ok_or_else(|| fail("body site has no independently selected inventory item"))?;
    require(item.kind == kind, "body site/inventory item kinds differ")?;
    let count = used.entry(id).or_insert(0); *count = count.checked_add(1).ok_or_else(|| fail("source site count overflow"))?;
    require(kind == SourceItemKind::Instruction || *count == 1, "duplicate directive/label coverage")
}

/// Source-relative unwind rules only. InitialCie is deliberately unresolved:
/// MachineProfile does not yet identify the original configured assembler CIE.
/// These rules do not prove values in memory or register recovery at native PCs.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum CfiCfaRule {
    InitialCie,
    RegisterOffset { register: RegisterView, offset: i64 },
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum CfiRegisterRule {
    InitialCie,
    CfaOffset { offset: i64 },
    Undefined,
    SameValue,
    CfaValueOffset { offset: i64 },
    Register { register: RegisterView },
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CfiRegisterState {
    pub register: RegisterView,
    pub rule: CfiRegisterRule,
}
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CfiRowPosition { AfterDirective, BeforeItem }
/// Rule changes take effect after their directive. Other rows describe the
/// state before the selected source item. Neither position is a native PC.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CfiSourceRow {
    pub source_item: SourceItemId,
    pub source_kind: SourceItemKind,
    pub decoded_span: SourceSpan,
    pub position: CfiRowPosition,
    pub active: bool,
    pub cfa: CfiCfaRule,
    pub register_rules: Vec<CfiRegisterState>,
}
/// The complete selected source-order projection, after all structural checks.
/// Register entries absent from a row also refer to unresolved initial CIE
/// rules. Explicit restores remain present instead of pretending SameValue.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CfiSourceProgram {
    pub format: &'static str,
    pub selected_inventory: ArtifactIdentity,
    pub source: SourceWitness,
    pub symbol: String,
    pub profile: MachineProfile,
    pub rows: Vec<CfiSourceRow>,
    pub initial_cie_rules_resolved: bool,
    pub emitted_program_counter_map_verified: bool,
}


/// Explicit decoded CIE facts supplied separately from the source contract.
/// These facts do not authenticate the object, its producer, or a function/FDE association.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CfiInitialCfa { pub register: RegisterView, pub offset: i64 }
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CfiSourceScope {
    pub selected_inventory: ArtifactIdentity,
    pub source: SourceWitness,
    pub symbol: String,
    pub profile: MachineProfile,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CfiInitialCie {
    pub source_scope: CfiSourceScope,
    pub object: ArtifactIdentity,
    pub architecture: Architecture,
    pub elf_machine: u16,
    pub elf_flags: u32,
    pub frame_section_index: u64,
    pub cie_section_offset: u64,
    pub fde_section_offset: u64,
    pub cie_record: SourceSpan,
    pub fde_record: SourceSpan,
    pub initial_instructions: SourceSpan,
    pub code_alignment: u64,
    pub data_alignment: i64,
    pub return_column: u64,
    pub cfa: Option<CfiInitialCfa>,
    pub registers: Vec<CfiRegisterState>,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CfiSourceProgramWithInitialCie {
    pub program: CfiSourceProgram,
    pub initial_cie: CfiInitialCie,
    pub source_object_association_verified: bool,
    pub native_unwind_verified: bool,
}
/// The checked ELF machine determines the architecture, never an ordinal cast.
pub fn cfi_elf_architecture(machine: u16) -> Result<Architecture> {
    match machine {
        62 => Ok(Architecture::X86_64),
        183 => Ok(Architecture::Aarch64),
        243 => Ok(Architecture::Rv64),
        _ => Err(fail("unsupported ELF machine for source CFI initial rules")),
    }
}
/// Same explicit DWARF columns as the configured-assembly reader.
/// In particular x86 ordering is not the GPR enum ordering and AArch64 31 is SP.
pub fn cfi_dwarf_register(a: Architecture, column: u64) -> Result<RegisterView> {
    use PhysicalRegister::*;
    let (register,bits) = match a {
        Architecture::X86_64 => {
            let names = [Gpr::Rax,Gpr::Rdx,Gpr::Rcx,Gpr::Rbx,Gpr::Rsi,Gpr::Rdi,Gpr::Rbp,Gpr::Rsp,
                         Gpr::R8,Gpr::R9,Gpr::R10,Gpr::R11,Gpr::R12,Gpr::R13,Gpr::R14,Gpr::R15];
            if column < 16 { (X86Gpr {name:names[column as usize]},64) }
            else if column == 16 { (X86Pc,64) }
            else if (17..=32).contains(&column) { (X86Xmm {index:(column-17) as u8},128) }
            else { return Err(fail("unsupported x86 DWARF register")); }
        }
        Architecture::Aarch64 => {
            if column < 31 { (Aarch64Gpr {index:column as u8},64) }
            else if column == 31 { (Aarch64Sp,64) }
            else if (64..=95).contains(&column) { (Aarch64Vector {index:(column-64) as u8},128) }
            else { return Err(fail("unsupported AArch64 DWARF register")); }
        }
        Architecture::Rv64 => {
            if column < 32 { (RiscvGpr {index:column as u8},64) }
            else if column < 64 { (RiscvFpr {index:(column-32) as u8},64) }
            else { return Err(fail("unsupported RISC-V DWARF register")); }
        }
        Architecture::I686 | Architecture::Armv7 => return Err(fail("unsupported architecture for source CFI initial rules")),
    };
    Ok(RegisterView {register,low_bit:0,bits})
}
fn cfi_full_register(profile: &MachineProfile, register: RegisterView) -> Result<Layout> {
    let (layout,_) = view(profile,register)?;
    let column_bank = matches!((profile.architecture,register.register),
        (Architecture::X86_64,PhysicalRegister::X86Gpr {..}|PhysicalRegister::X86Xmm {..}|PhysicalRegister::X86Pc) |
        (Architecture::Aarch64,PhysicalRegister::Aarch64Gpr {..}|PhysicalRegister::Aarch64Sp|PhysicalRegister::Aarch64Vector {..}) |
        (Architecture::Rv64,PhysicalRegister::RiscvGpr {..}|PhysicalRegister::RiscvFpr {..}));
    require(column_bank && register.low_bit == 0 && register.bits == layout.width,
            "CFI register rule requires a complete supported DWARF storage register")?;
    Ok(layout)
}
fn validate_initial_cie(initial: &CfiInitialCie, body: &MachineBodyContract) -> Result<()> {
    let profile=&body.profile;
    require(initial.source_scope.selected_inventory == body.selected_inventory &&
            initial.source_scope.source == body.source && initial.source_scope.symbol == body.symbol &&
            initial.source_scope.profile == body.profile,
            "initial CIE source-function scope differs from selected source contract")?;
    identity(&initial.object)?;
    require(initial.architecture == cfi_elf_architecture(initial.elf_machine)? &&
            initial.architecture == profile.architecture,
            "initial CIE ELF machine/profile architecture differs")?;
    require(profile.cfi == CfiPolicy::Required, "initial CIE requires a declared source CFI region")?;
    span(initial.cie_record,initial.object.bytes)?;
    span(initial.fde_record,initial.object.bytes)?;
    span(initial.initial_instructions,initial.object.bytes)?;
    require(initial.cie_record.end <= initial.fde_record.start &&
            initial.cie_section_offset < initial.fde_section_offset &&
            initial.cie_record.start.checked_sub(initial.cie_section_offset).is_some() &&
            initial.cie_record.start.checked_sub(initial.cie_section_offset) ==
                initial.fde_record.start.checked_sub(initial.fde_section_offset) &&
            initial.initial_instructions.start >= initial.cie_record.start &&
            initial.initial_instructions.end <= initial.cie_record.end,
            "initial CIE/FDE record geometry or initial-instruction span differs")?;
    require(initial.code_alignment > 0, "initial CIE code alignment is zero")?;
    cfi_dwarf_register(profile.architecture,initial.return_column)?;
    let cfa = initial.cfa.as_ref().ok_or_else(||fail("initial CIE CFA is unspecified"))?;
    let layout = cfi_full_register(profile,cfa.register)?;
    require(cfa.register.bits == 64 && matches!(layout.role,Role::General|Role::Stack),
            "initial CIE CFA requires an explicit canonical address register")?;
    let mut seen = BTreeSet::new();
    for entry in &initial.registers {
        cfi_full_register(profile,entry.register)?;
        require(seen.insert(entry.register.register), "duplicate/conflicting initial CIE register rules")?;
        match &entry.rule {
            CfiRegisterRule::InitialCie => return Err(fail("initial CIE register rule remains unresolved")),
            CfiRegisterRule::Undefined | CfiRegisterRule::SameValue |
            CfiRegisterRule::CfaOffset {..} | CfiRegisterRule::CfaValueOffset {..} => {},
            CfiRegisterRule::Register {register} => {
                cfi_full_register(profile,*register)?;
                require(register.bits == entry.register.bits, "initial CIE register-to-register widths differ")?;
            }
        }
    }
    Ok(())
}

fn cfi(body: &MachineBodyContract, inventory: &SelectedInstructionInventory, initial_cie: Option<&CfiInitialCie>) -> Result<CfiSourceProgram> {
    // Exact coverage, unique directive IDs, spans and source order have already
    // been checked by verify_with_cfi. Directive vector order is not authority.
    let records: BTreeMap<_,_> = body.directives.iter().map(|d| (d.source_item, &d.directive)).collect();
    let mut active = false;
    let mut ended = false;
    let mut cfa = CfiCfaRule::InitialCie;
    let mut registers = BTreeMap::<RegisterView,CfiRegisterRule>::new();
    let mut rows = Vec::new();
    for item in &inventory.items {
        if body.profile.cfi == CfiPolicy::Required && item.kind == SourceItemKind::Instruction {
            require(active, "machine instruction is outside the active required CFI region")?;
        }
        if let Some(d) = records.get(&item.id) {
            match d {
                MachineDirective::CfiStart => {
                    require(body.profile.cfi == CfiPolicy::Required && !active && !ended, "CFI start is repeated or not declared")?;
                    active = true;
                    cfa = CfiCfaRule::InitialCie;
                    registers.clear();
                    if let Some(initial) = initial_cie {
                        let initial_cfa=initial.cfa.as_ref().ok_or_else(||fail("initial CIE CFA is unspecified"))?;
                        cfa=CfiCfaRule::RegisterOffset {register:initial_cfa.register,offset:initial_cfa.offset};
                        registers.extend(initial.registers.iter().map(|entry|(entry.register,entry.rule.clone())));
                    }
                }
                MachineDirective::CfiEnd => {
                    // A reconstructed transfer retains the original empty
                    // CFI region and unresolved initial rule. No CFA is inferred.
                    let unresolved = matches!(body.format.as_str(), RV64_RESTORE_FORMAT | RV64_TRANSFER_FORMAT | AARCH64_TRANSFER_FORMAT)
                        && initial_cie.is_none() && matches!(cfa, CfiCfaRule::InitialCie);
                    require(active && (unresolved || matches!(cfa,CfiCfaRule::RegisterOffset {..})) && !ended,
                        "CFI end lacks active CFA state")?;
                    active = false;
                    ended = true;
                }
                MachineDirective::CfiDefCfa {register,offset} => {
                    let (l,_) = view(&body.profile,*register)?;
                    require(active && register.bits == 64 && register.low_bit == 0 && matches!(l.role,Role::General|Role::Stack), "CFI CFA must use an active canonical address register")?;
                    cfa = CfiCfaRule::RegisterOffset {register:*register,offset:*offset};
                }
                MachineDirective::CfiAdjustCfaOffset {delta} => {
                    require(active && body.format == AARCH64_RESTORE_FORMAT, "CFA adjustment needs a reconstructed AArch64 continuation")?;
                    let CfiCfaRule::RegisterOffset {offset,..} = &mut cfa else {
                        return Err(fail("cannot adjust an unresolved CFA"));
                    };
                    *offset = offset.checked_add(*delta).ok_or_else(||fail("CFA adjustment overflow"))?;
                }
                MachineDirective::CfiRelativeOffset {register,offset} => {
                    view(&body.profile,*register)?;
                    require(active && body.format == AARCH64_RESTORE_FORMAT, "relative offset needs a reconstructed AArch64 continuation")?;
                    let CfiCfaRule::RegisterOffset {offset:base,..} = &cfa else {
                        return Err(fail("relative save has no CFA base"));
                    };
                    let offset = offset.checked_sub(*base).ok_or_else(||fail("relative CFA offset overflow"))?;
                    registers.insert(*register,CfiRegisterRule::CfaOffset {offset});
                }
                MachineDirective::CfiSameValue {register} => {
                    view(&body.profile,*register)?;
                    require(active && body.format == AARCH64_RESTORE_FORMAT && matches!(cfa,CfiCfaRule::RegisterOffset {..}),
                        "same_value requires an active AArch64 CFA")?;
                    registers.insert(*register,CfiRegisterRule::SameValue);
                }
                MachineDirective::CfiSaved {register,offset} => {
                    view(&body.profile,*register)?;
                    if initial_cie.is_some() { cfi_full_register(&body.profile,*register)?; }
                    require(active && matches!(cfa,CfiCfaRule::RegisterOffset {..}), "CFI saved-register rule requires active CFA state")?;
                    // A later uniquely covered .cfi_offset replaces the rule.
                    // Its offset is already relative to CFA, not the CFA base.
                    registers.insert(*register,CfiRegisterRule::CfaOffset {offset:*offset});
                }
                MachineDirective::CfiRestore {register} => {
                    view(&body.profile,*register)?;
                    require(active && matches!(cfa,CfiCfaRule::RegisterOffset {..}), "CFI restore requires active CFA state")?;
                    // GNU/DWARF restore means the rule after initial CIE
                    // instructions, even without a preceding offset directive.
                    // Do not erase it, infer SameValue, or pop another rule.
                    let rule=if let Some(initial)=initial_cie {
                        cfi_full_register(&body.profile,*register)?;
                        initial.registers.iter().find(|entry|entry.register==*register)
                            .map(|entry|entry.rule.clone())
                            .ok_or_else(||fail("initial CIE restore rule is unspecified"))?
                    } else { CfiRegisterRule::InitialCie };
                    registers.insert(*register,rule);
                }
                MachineDirective::Alignment {bytes} => aligned(*bytes)?,
                MachineDirective::Symbol {name} => symbol(name)?,
                MachineDirective::X86LocalLabelAlias { .. } => {}
                MachineDirective::UnsupportedData | MachineDirective::UnsupportedRelocation => return Err(fail("data/relocation directive semantics are not implemented")),
            }
        }
        if active || item.kind == SourceItemKind::CfiDirective {
            rows.push(CfiSourceRow {
                source_item:item.id,
                source_kind:item.kind,
                decoded_span:item.decoded_span,
                position:if item.kind == SourceItemKind::CfiDirective {CfiRowPosition::AfterDirective} else {CfiRowPosition::BeforeItem},
                active,
                cfa:cfa.clone(),
                register_rules:registers.iter().map(|(&register,rule)| CfiRegisterState {register,rule:rule.clone()}).collect(),
            });
        }
    }
    require(!active && (ended || body.profile.cfi == CfiPolicy::NoCfiDeclared), "required CFI region is missing or remains open")?;
    Ok(CfiSourceProgram {
        format:"ocore-machine-cfi-source-program-v1",
        selected_inventory:inventory.identity.clone(),
        source:body.source.clone(),
        symbol:body.symbol.clone(),
        profile:body.profile.clone(),
        rows,
        initial_cie_rules_resolved:initial_cie.is_some(),
        emitted_program_counter_map_verified:false,
    })
}
/// Compute register-bit definedness before validating individual reads. Starting
/// reachable nonentry blocks at the register domain's top and intersecting all
/// predecessors gives the definite-assignment fixed point, including loops.
/// No iteration/node cap substitutes for convergence. Unreachable blocks retain
/// the declared entry floor for local structural checking; they are still fully
/// checked and inventoried, and acquire no additional external entry interface.
fn register_entry_facts(body:&MachineBodyContract,seed:&BTreeMap<PhysicalRegister,u128>)
    ->Result<BTreeMap<usize,BTreeMap<PhysicalRegister,u128>>> {
    type Facts=BTreeMap<PhysicalRegister,u128>;
    fn intersect(left:&mut Facts,right:&Facts) {
        left.retain(|register,mask| { *mask &= right.get(register).copied().unwrap_or(0); *mask!=0 });
    }
    fn transfer(body:&MachineBodyContract,block:&MachineBlock,mut facts:Facts)->Result<Facts> {
        for ins in &block.instructions {
            match &ins.operation {
                MachineOperation::WriteRegister {view:v,mode,..}=> {
                    let (layout,mask)=view(&body.profile,*v)?;
                    let affected=if *mode==WriteMode::ZeroExtendStorage {full_mask(layout.width)}else{mask};
                    *facts.entry(v.register).or_insert(0)|=affected;
                }
                MachineOperation::WriteFlags {view:v,..}=> {
                    let (_,mask)=flag_view(&body.profile,*v)?;
                    *facts.entry(v.register).or_insert(0)|=mask;
                }
                MachineOperation::InvalidateRegister {view:v}=> {
                    let (_,mask)=if matches!(v.register,PhysicalRegister::X86Flags|PhysicalRegister::Aarch64Nzcv) {
                        flag_view(&body.profile,*v)?
                    }else{view(&body.profile,*v)?};
                    if let Some(bits)=facts.get_mut(&v.register) { *bits &= !mask; }
                }
                _=>{},
            }
        }
        if matches!(block.terminator.control, MachineControl::Aarch64PendingCall { .. }) {
            // This is a requirement on the normal return, not evidence
            // that the unbound callee satisfies it. Drop all other facts.
            facts.retain(|reg,_| matches!(reg, PhysicalRegister::Aarch64Sp | PhysicalRegister::Aarch64Gpr {index:0|1}));
        }
        facts.retain(|_,mask|*mask!=0);Ok(facts)
    }
    let blocks:BTreeMap<_,_>=body.blocks.iter().map(|b|(b.id,b)).collect();
    let mut predecessors:BTreeMap<usize,BTreeSet<usize>>=blocks.keys().map(|id|(*id,BTreeSet::new())).collect();
    let mut successors=BTreeMap::<usize,Vec<usize>>::new();
    let mut top=Facts::new();
    {
        let mut add=|v:RegisterView,flags:bool|->Result<()> {
            let (layout,_)=if flags {flag_view(&body.profile,v)?}else{view(&body.profile,v)?};
            top.insert(v.register,full_mask(layout.width));Ok(())
        };
        for &v in &body.interface.entry.initialized {add(v,false)?;}
        for exit in &body.interface.exits {
            for &v in exit.outputs.iter().chain(&exit.preserved) {add(v,false)?;}
        }
        for block in &body.blocks {
            for ins in &block.instructions {
                match &ins.operation {
                    MachineOperation::ReadRegister {view:v}|MachineOperation::WriteRegister {view:v,..}=>add(*v,false)?,
                    MachineOperation::ReadFlags {view:v}|MachineOperation::WriteFlags {view:v,..}=>add(*v,true)?,
                    MachineOperation::InvalidateRegister {view:v}=>add(*v,matches!(v.register,PhysicalRegister::X86Flags|PhysicalRegister::Aarch64Nzcv))?,
                    _=>{},
                }
            }
        }
    }
    for block in &body.blocks {
        let next=match &block.terminator.control {
            MachineControl::Aarch64PendingCall { resume, .. } => vec![resume.target],
            MachineControl::Aarch64Resume { .. } => vec![],
            MachineControl::Jump {edge} | MachineControl::X86IsolatedJump {edge,..}=>vec![edge.target],
            MachineControl::Branch {on_true,on_false,..}=>vec![on_true.target,on_false.target],
            MachineControl::Return {..}|MachineControl::ReturnTo {..}|MachineControl::RestoreContext {..}|MachineControl::Rv64PendingTransfer {..}|MachineControl::Aarch64PendingBranch {..}|MachineControl::DirectTailTransfer {..}=>vec![],
        };
        for id in &next {
            let Some(preds)=predecessors.get_mut(id) else {return Err(fail("control edge target is missing"));};
            preds.insert(block.id);
        }
        successors.insert(block.id,next);
    }
    let mut reachable=BTreeSet::new();let mut pending=vec![body.entry];
    while let Some(id)=pending.pop() {
        if reachable.insert(id) {
            pending.extend(successors.get(&id).ok_or_else(||fail("missing machine entry block"))?.iter().copied());
        }
    }
    let mut incoming=BTreeMap::new();let mut outgoing=BTreeMap::new();
    for (&id,block) in &blocks {
        let facts=if id==body.entry || !reachable.contains(&id) {seed.clone()}else{top.clone()};
        outgoing.insert(id,transfer(body,block,facts.clone())?);incoming.insert(id,facts);
    }
    loop {
        let mut changed=false;
        for (&id,block) in &blocks {
            if !reachable.contains(&id) {continue;}
            // External entry is a real predecessor, also when a loop returns
            // to the entry block. Backedge writes cannot invent entry facts.
            let mut facts=if id==body.entry {seed.clone()}else{top.clone()};
            let mut has_predecessor=id==body.entry;
            for pred in &predecessors[&id] {
                if reachable.contains(pred) {
                    intersect(&mut facts,&outgoing[pred]);has_predecessor=true;
                }
            }
            require(has_predecessor,"reachable nonentry block has no predecessor")?;
            let out=transfer(body,block,facts.clone())?;
            if incoming.get(&id)!=Some(&facts) || outgoing.get(&id)!=Some(&out) {changed=true;}
            incoming.insert(id,facts);outgoing.insert(id,out);
        }
        if !changed {break;}
    }
    Ok(incoming)
}
// Walk the independently selected inventory in source order. Every alias
// must directly follow its primary or another alias at the same block entry.
// Whole-unit replay separately checks spelling, branches and .loc records.
fn check_frame_aliases(body: &MachineBodyContract, inventory: &SelectedInstructionInventory, frame: bool) -> Result<()> {
    use SourceItemKind::{Instruction, Label};
    if !body.directives.iter().any(|d| matches!(d.directive, MachineDirective::X86LocalLabelAlias { .. })) {
        return Ok(());
    }
    require(frame && body.profile.architecture == Architecture::X86_64,
        "label aliases require a reconstructed x86 frame")?;
    let mut items = inventory.items.iter().map(|i| (i.id, i.kind)).peekable();
    let mut aliases = body.directives.iter();
    let mut names = BTreeSet::new();
    for block in &body.blocks {
        if let Some(primary) = block.source_label {
            require(items.next() == Some((primary, Label)), "misplaced primary label")?;
            while let Some(&(id, Label)) = items.peek() {
                let alias = aliases.next().ok_or_else(|| fail("missing local label alias"))?;
                let MachineDirective::X86LocalLabelAlias { block: target, name } = &alias.directive else {
                    return Err(fail("non-label directive in a frame with aliases"));
                };
                require(alias.source_item == id && *target == block.id && block.id != body.entry
                    && name.starts_with(".L") && name.len() > 2 && names.insert(name),
                    "duplicate or crossed local label alias")?;
                symbol(name)?;
                items.next();
            }
        }
        // Several SSA steps and a terminator may share one source instruction.
        let mut previous = None;
        for id in block.instructions.iter().map(|i| i.source_item).chain([block.terminator.source_item]) {
            if previous != Some(id) {
                require(items.next() == Some((id, Instruction)), "misplaced instruction in aliased frame")?;
                previous = Some(id);
            }
        }
    }
    require(items.next().is_none() && aliases.next().is_none(), "unused frame item or alias")
}

/// Structural coverage ONLY. Both inputs remain unauthenticated claims until a
/// separate original-source producer and semantic lift are independently proven.
fn verify_structure(body: &MachineBodyContract, inventory: &SelectedInstructionInventory, target: Target, initial_cie: Option<&CfiInitialCie>, tail_targets: &[DirectTailTarget], reconstructed: bool) -> Result<(StructuralReport,CfiSourceProgram)> {
    let direct_tail_control = body.format == DIRECT_TAIL_CONTROL_FORMAT;
    let restoring = reconstructed && body.format == RV64_RESTORE_FORMAT;
    let transfer = reconstructed && body.format == RV64_TRANSFER_FORMAT;
    let pending_a64 = reconstructed && body.format == AARCH64_TRANSFER_FORMAT;
    let resume_a64 = reconstructed && body.format == AARCH64_RESTORE_FORMAT;
    let unit_a64 = pending_a64 || resume_a64;
    if resume_a64 {
        require(target == Target::Aarch64UnknownNone && body.profile.abi == MachineAbi::Aapcs64
            && body.profile.cfi == CfiPolicy::Required
            && body.interface.entry.memory == MemoryInterface::OrderedProcessData
            && body.interface.exits.len() == 1 && body.blocks.len() == 2
            && matches!(body.blocks[0].terminator.control, MachineControl::Aarch64PendingCall {..})
            && matches!(body.blocks[1].terminator.control, MachineControl::Aarch64Resume {..}),
            "AArch64 continuation needs a call and a restored branch")?;
    }
    if pending_a64 {
        require(target == Target::Aarch64UnknownNone && body.profile.abi == MachineAbi::Aapcs64
            && body.profile.cfi == CfiPolicy::Required
            && body.interface.entry.memory == MemoryInterface::OrderedProcessData
            && body.interface.exits.len() == 1
            && body.blocks.last().is_some_and(|b| matches!(b.terminator.control, MachineControl::Aarch64PendingBranch { .. }))
            && matches!(body.directives.as_slice(), [
                DirectiveRecord { directive: MachineDirective::CfiStart, .. },
                DirectiveRecord { directive: MachineDirective::CfiEnd, .. }]),
            "AArch64 branch requires an AAPCS64 body with an explicit CFI boundary")?;
    }
    if transfer {
        require(target == Target::Riscv64UnknownNone && body.profile.abi == MachineAbi::RiscvLp64d
            && body.profile.cfi == CfiPolicy::Required
            && body.interface.entry.memory == MemoryInterface::OrderedProcessData
            && body.interface.exits.len() == 1 && body.blocks.len() == 1
            && matches!(body.blocks[0].terminator.control, MachineControl::Rv64PendingTransfer { .. })
            && matches!(body.directives.as_slice(), [
                DirectiveRecord { directive: MachineDirective::CfiStart, .. },
                DirectiveRecord { directive: MachineDirective::CfiEnd, .. }]),
            "RV64 transfer requires one LP64D body with an explicit CFI boundary")?;
    }
    let string_moves = reconstructed && body.format == STRING_MOVE_FORMAT;
    let repeat_control = reconstructed && body.format == REPEAT_CONTROL_FORMAT;
    let divide_control = repeat_control || (reconstructed && body.format == DIVIDE_CONTROL_FORMAT);
    let frame_control = divide_control || (reconstructed && body.format == FRAME_CONTROL_FORMAT);
    let unit_rip = frame_control || (reconstructed && body.format == RIP_CONTROL_FORMAT);
    let stack_control = body.format == STACK_CONTROL_FORMAT || unit_rip || string_moves;
    let computed_control = body.format == COMPUTED_CONTROL_FORMAT || direct_tail_control || stack_control;
    require((body.format == FORMAT || computed_control || restoring || transfer || unit_a64) && inventory.format == INVENTORY_FORMAT, "machine/inventory contract version differs")?;
    identity(&inventory.identity)?; source(&body.source)?; profile(&body.profile,target,unit_a64)?; symbol(&body.symbol)?;
    require(body.selected_inventory == inventory.identity && body.source == inventory.source && body.symbol == inventory.symbol && body.profile == inventory.profile && body.interface == inventory.interface, "body differs from separately selected inventory/source/profile/interface contract")?;
    if restoring { rv64_restore::verify(body, inventory)?; }
    if resume_a64 { aarch64_restore::verify(body, inventory)?; }
    if let Some(initial)=initial_cie { validate_initial_cie(initial,body)?; }
    if string_moves {
        require(body.profile.abi == MachineAbi::SysvAmd64
            && body.profile.features == [StateFeature::UserRegisterBits]
            && body.interface.entry.policy == EntryPolicy::SysvDfClearStringMoves
            && body.interface.entry.memory == MemoryInterface::OrderedProcessData,
            "string moves require ordered memory and explicit SysV entry DF=0")?;
    } else if repeat_control {
        require(body.profile.abi == MachineAbi::SysvAmd64
            && body.interface.entry.policy == EntryPolicy::SysvDfClearPrivateFrame,
            "REP STOSB requires explicit SysV entry DF=0")?;
    } else {
        require(body.interface.entry.policy == EntryPolicy::NoImplicitFrameOrScratch, "ordinary prologue/unverified entry snapshot cannot realize machine entry state")?;
    }
    require(direct_tail_control == !tail_targets.is_empty(),
        "V4 tails require nonempty separately held selections; legacy bodies cannot carry them")?;
    let mut selected_tails = BTreeMap::new();
    for selected in tail_targets {
        identity(&selected.target_inventory)?;
        symbol(&selected.target_name)?;
        require(selected.caller_symbol == body.symbol && selected.profile == body.profile,
            "tail selection caller/profile differs")?;
        require(selected.caller_body != selected.target_body && selected.atom == 0,
            "tail selection must name another function and a naked first expression atom")?;
        require(selected.interface == body.interface
            && selected.interface.entry.policy == EntryPolicy::NoImplicitFrameOrScratch
            && selected.interface.exits.len() == 1,
            "tail transfer needs exactly equal explicit caller/callee interfaces")?;
        let exit = selected.interface.exits.first().ok_or_else(|| fail("tail exit absent"))?;
        require(exit.kind == ExitKind::OrdinaryReturn
            && exit.id == selected.caller_exit && exit.id == selected.target_exit,
            "tail return composition differs from the held ordinary exit")?;
        require(!selected_tails.contains_key(&selected.source_item), "duplicate held tail source item")?;
        selected_tails.insert(selected.source_item, selected);
    }
    let mut consumed_tails = BTreeSet::new();
    let seed = masks(&body.profile, &body.interface.entry.initialized)?;
    let (sp, pc) = stack_pc(body.profile.architecture)?;
    for register in [sp,pc] { initialized(&seed,&body.profile,RegisterView {register,low_bit:0,bits:64})?; }
    let mut exits = BTreeMap::new(); let mut protected = BTreeMap::<PhysicalRegister,u128>::new();
    for exit in &body.interface.exits {
        require(exits.insert(exit.id,exit).is_none(), "duplicate exit interface")?;
        require(pending_a64 == (exit.kind == ExitKind::Aarch64PendingBranch),
            "pending AArch64 branch requires source reconstruction")?;
        require(transfer == matches!(exit.kind, ExitKind::Rv64PendingJump | ExitKind::Rv64PendingFallthrough),
            "pending transfer exits require source reconstruction")?;
        require((restoring || resume_a64) == (exit.kind == ExitKind::RestoredContinuation), "restored SP/PC exit requires unimplemented semantic/provider proof")?;
        masks(&body.profile,&exit.preserved)?; masks(&body.profile,&exit.outputs)?;
        for &v in &exit.preserved { initialized(&seed,&body.profile,v)?; let (_,m)=view(&body.profile,v)?; *protected.entry(v.register).or_insert(0) |= m; }
    }
    require(!exits.is_empty(), "explicit exit interface is required")?;
    let files: BTreeMap<_,_> = body.source.files.iter().map(|f|(f.id,f)).collect();
    let mut items = BTreeMap::new(); let mut previous = 0;
    for item in &inventory.items {
        require(items.insert(item.id,item).is_none(), "duplicate independently selected source item")?;
        span(item.decoded_span,body.source.decoded_assembly.bytes)?; require(item.decoded_span.start >= previous, "selected source item spans overlap/out of order")?; previous=item.decoded_span.end;
        require(!item.origins.is_empty(), "selected item lacks original-source origin")?;
        for origin in &item.origins { let file=files.get(&origin.file).ok_or_else(||fail("selected item references unknown original source file"))?; span(origin.span,file.identity.bytes)?; }
    }
    require(!items.is_empty(), "separately selected source inventory is empty")?;
    let mut blocks = BTreeMap::new(); let mut states = BTreeSet::new(); let mut definitions = BTreeSet::new();
    for b in &body.blocks {
        require(blocks.insert(b.id,b).is_none(), "duplicate machine block")?;
        require(states.insert(b.state_parameter), "duplicate state SSA definition")?;
        for v in &b.parameters { scalar(*v)?; require(definitions.insert(v.id), "duplicate scalar SSA definition")?; }
        for i in &b.instructions {
            require(states.insert(i.state_out), "duplicate state SSA definition")?;
            if let Some(v)=i.result { scalar(v)?; require(definitions.insert(v.id), "duplicate scalar SSA definition")?; }
        }
    }
    let entry=blocks.get(&body.entry).ok_or_else(||fail("missing machine entry block"))?;
    require(entry.parameters.is_empty(), "machine entry scalar parameters must arrive through explicit register interface")?;
    check_frame_aliases(body, inventory, frame_control)?;
    let register_inputs=register_entry_facts(body,&seed)?;
    let mut used=BTreeMap::new(); let mut sites=0_usize;
    for d in &body.directives { coverage(&items,&mut used,d.source_item,directive_kind(&d.directive))?; }
    for b in &body.blocks {
        if let Some(label)=b.source_label { coverage(&items,&mut used,label,SourceItemKind::Label)?; }
        let mut values: BTreeMap<_,_>=b.parameters.iter().map(|v|(v.id,v.bits)).collect();
        let mut state=b.state_parameter; let mut registers=register_inputs[&b.id].clone();
        for i in &b.instructions {
            coverage(&items,&mut used,i.source_item,SourceItemKind::Instruction)?; sites=sites.checked_add(1).ok_or_else(||fail("instruction site count overflow"))?;
            require(i.state_in == state && i.state_out != state, "state SSA chain is stale/missing/out of order")?;
            match &i.operation {
                MachineOperation::Constant {little_endian} => { let out=i.result.ok_or_else(||fail("constant requires result"))?; let bytes=usize::from(out.bits.div_ceil(8)); require(little_endian.len()==bytes,"constant byte extent differs from scalar width")?; if out.bits%8!=0 { require(little_endian[bytes-1] >> (out.bits%8) == 0,"constant has nonzero undefined high padding bits")?; } }
                MachineOperation::ReadRegister {view:v} => {
                    require(!matches!(v.register, PhysicalRegister::X86Flags | PhysicalRegister::Aarch64Nzcv),
                        "flags require an arithmetic view through ReadFlags")?;
                    initialized(&registers,&body.profile,*v)?;
                    result(i,v.bits)?;
                }
                MachineOperation::Aarch64WriteStack { value, .. } => {
                    no_result(i)?;
                    require(resume_a64 && available(&values,*value)? == 64 && !protected.contains_key(&sp),
                        "AArch64 continuation requires a full-width stack value")?;
                    registers.insert(sp,full_mask(64));
                }
                MachineOperation::Aarch64Nop => {
                    require(unit_a64, "AArch64 NOP requires a reconstructed unit")?;
                    no_result(i)?;
                }
                MachineOperation::Aarch64GotPage { symbol: name } | MachineOperation::Aarch64GotOffset { symbol: name } => {
                    require(unit_a64, "AArch64 GOT address requires a reconstructed unit")?;
                    symbol(name)?;
                    result(i,64)?;
                }
                MachineOperation::X86RipAddress { .. } => {
                    require(unit_rip, "unresolved x86 RIP-relative symbol, layout and relocation")?;
                    result(i,64)?;
                }
                MachineOperation::X86RepeatMoveQword {count,source,destination,..} => {
                    no_result(i)?;
                    require(string_moves && available(&values,*count)? == 64
                        && available(&values,*source)? == 64 && available(&values,*destination)? == 64,
                        "REP MOVSQ requires a reconstructed V14 unit and 64-bit inputs")?;
                }
                MachineOperation::X86RepeatStoreByte {count,address,byte} => {
                    no_result(i)?;
                    require(repeat_control && body.interface.entry.memory == MemoryInterface::OrderedProcessData
                        && available(&values,*count)? == 64 && available(&values,*address)? == 64
                        && available(&values,*byte)? == 8, "REP STOSB requires reconstructed V9 and ordered memory")?;
                }
                MachineOperation::X86Divide {high,low,divisor,..} => {
                    let n = available(&values,*low)?;
                    require(divide_control && matches!(n, 32 | 64)
                        && available(&values,*high)? == n && available(&values,*divisor)? == n,
                        "x86 division requires reconstructed V8 or V9 and equal 32 or 64-bit words")?;
                    result(i,2*n)?;
                }
                MachineOperation::RestoreRv64Stack {value} => {
                    no_result(i)?;
                    require(restoring && available(&values,*value)? == 64 && !protected.contains_key(&sp),
                        "RV64 SP restoration requires a reconstructed full-width load")?;
                }
                MachineOperation::RestoreX86Frame {value} => {
                    no_result(i)?;
                    require(frame_control && available(&values,*value)?==64,
                        "frame restoration requires a reconstructed frame and a 64-bit value")?;
                    require(!protected.contains_key(&sp), "frame restoration overlaps readonly register bits")?;
                }
                MachineOperation::AdjustStack {bytes} => {
                    no_result(i)?;
                    require(stack_control && bytes.unsigned_abs() <= 1 << 31, "stack adjustment requires V5 and an encodable constant")?;
                    require(!protected.contains_key(&sp), "stack adjustment overlaps readonly exit-preserved register bits")?;
                    initialized(&registers,&body.profile,RegisterView {register:sp,low_bit:0,bits:64})?;
                }
                MachineOperation::WriteRegister {view:v,value,mode} => {
                    no_result(i)?; let (layout,mask)=view(&body.profile,*v)?;
                    require(!matches!(layout.role,Role::Stack|Role::Pc|Role::Zero|Role::Flags), "SP/PC/zero/flags register writes require an unimplemented state realization")?;
                    require(available(&values,*value)?==v.bits,"register write scalar width differs")?;
                    let whole=v.low_bit==0 && v.bits==layout.width;
                    let valid=if layout.zero_extend_32 && v.bits==32 && v.low_bit==0 { *mode==WriteMode::ZeroExtendStorage } else if whole { *mode==WriteMode::WholeStorage } else { *mode==WriteMode::PreserveOtherBits || (layout.role==Role::Floating && *mode==WriteMode::ZeroExtendStorage) };
                    require(valid,"register alias write/zero-extension mode differs")?;
                    let affected=if *mode==WriteMode::ZeroExtendStorage {full_mask(layout.width)} else {mask};
                    require(protected.get(&v.register).copied().unwrap_or(0)&affected==0,"write overlaps readonly exit-preserved register bits")?;
                    *registers.entry(v.register).or_insert(0)|=affected;
                }
                MachineOperation::ReadFlags {view:v} => {
                    let (_,mask)=flag_view(&body.profile,*v)?;
                    require(registers.get(&v.register).copied().unwrap_or(0)&mask==mask,"arithmetic flag read uses undefined/uninitialized bits")?;
                    result(i,v.bits)?;
                }
                MachineOperation::WriteFlags {view:v,value} => {
                    no_result(i)?;let (_,mask)=flag_view(&body.profile,*v)?;
                    require(available(&values,*value)?==v.bits,"flag write scalar width differs")?;
                    require(protected.get(&v.register).copied().unwrap_or(0)&mask==0,"flag write overlaps readonly exit-preserved register bits")?;
                    *registers.entry(v.register).or_insert(0)|=mask;
                }
                MachineOperation::InvalidateRegister {view:v} => {
                    no_result(i)?;
                    let (layout,mask)=if matches!(v.register,PhysicalRegister::X86Flags|PhysicalRegister::Aarch64Nzcv) {flag_view(&body.profile,*v)?} else {view(&body.profile,*v)?};
                    require(!matches!(layout.role,Role::Stack|Role::Pc|Role::Zero),"SP/PC/zero invalidation is forbidden")?;
                    require(protected.get(&v.register).copied().unwrap_or(0)&mask==0,"invalidation overlaps readonly exit-preserved register bits")?;
                    *registers.entry(v.register).or_insert(0)&=!mask;
                }
                MachineOperation::Cast {kind,value} => {
                    let input=available(&values,*value)?;
                    let output=i.result.ok_or_else(||fail("cast requires scalar result"))?.bits;
                    let valid=match kind {ExtensionKind::Truncate=>output<input,ExtensionKind::ZeroExtend|ExtensionKind::SignExtend=>output>input};
                    require(valid,"integer cast direction/width differs from declared extension kind")?;
                }
                MachineOperation::Binary {lhs,rhs,..} => { let bits=available(&values,*lhs)?; require(bits==available(&values,*rhs)?,"binary operands differ in width")?; result(i,bits)?; }
                MachineOperation::Compare {lhs,rhs,..} => { require(available(&values,*lhs)?==available(&values,*rhs)?,"comparison operands differ in width")?; result(i,1)?; }
                MachineOperation::Load {address,alignment} => { require(body.interface.entry.memory==MemoryInterface::OrderedProcessData,"load requires explicit ordered process-memory interface")?; require(available(&values,*address)?==64,"memory address must be 64-bit")?; aligned(*alignment)?; let out=i.result.ok_or_else(||fail("load requires scalar result"))?; require([8,16,32,64,128].contains(&out.bits),"unsupported exact-byte load width")?; }
                MachineOperation::Store {address,value,alignment} => { no_result(i)?; require(body.interface.entry.memory==MemoryInterface::OrderedProcessData,"store requires explicit ordered process-memory interface")?; require(available(&values,*address)?==64,"memory address must be 64-bit")?; require([8,16,32,64,128].contains(&available(&values,*value)?),"unsupported exact-byte store width")?; aligned(*alignment)?; }
            }
            if let Some(v)=i.result { values.insert(v.id,v.bits); } state=i.state_out;
        }
        coverage(&items,&mut used,b.terminator.source_item,SourceItemKind::Instruction)?; sites=sites.checked_add(1).ok_or_else(||fail("instruction site count overflow"))?;
        require(b.terminator.state==state,"control transfer must consume final state SSA token")?;
        let edge=|e:&Edge|->Result<()> { let next=blocks.get(&e.target).ok_or_else(||fail("control edge target is missing"))?; require(e.arguments.len()==next.parameters.len(),"edge/block-parameter membership differs")?; for (argument,param) in e.arguments.iter().zip(&next.parameters) { require(available(&values,*argument)?==param.bits,"edge/block-parameter width differs")?; } Ok(()) };
        match &b.terminator.control {
            MachineControl::Jump {edge:e} => edge(e)?,
            MachineControl::X86IsolatedJump {edge:e,..} => {
                require(frame_control && body.format == FRAME_CONTROL_FORMAT,
                    "isolated jumps require a reconstructed V7 frame")?;
                edge(e)?;
            }
            MachineControl::Branch {condition,on_true,on_false} => { require(available(&values,*condition)?==1,"branch condition must be exactly one bit")?; edge(on_true)?; edge(on_false)?; }
            MachineControl::Return {exit} => {
                require(!computed_control,"legacy return marker is only a v2 structural contract")?;
                let e=exits.get(exit).ok_or_else(||fail("return has no selected exit interface"))?;
                for &v in e.preserved.iter().chain(&e.outputs) { initialized(&registers,&body.profile,v)?; }
            }
            MachineControl::ReturnTo {exit,target,mechanism} => {
                require(computed_control,"computed return requires v3 machine contract")?;
                require(available(&values,*target)? == body.profile.address_bits,"return target must have exact profile address width")?;
                return_mechanism(&body.profile,*mechanism)?;
                require(stack_control == (*mechanism == ReturnMechanism::X86NearRet),
                    "x86 near return requires V5 stack control")?;
                let e=exits.get(exit).ok_or_else(||fail("return has no selected exit interface"))?;
                for &v in e.preserved.iter().chain(&e.outputs) { initialized(&registers,&body.profile,v)?; }
            }
            MachineControl::DirectTailTransfer { target: selected } => {
                require(direct_tail_control, "direct tail transfer requires V4 body vocabulary")?;
                let held = selected_tails.get(&b.terminator.source_item)
                    .ok_or_else(|| fail("tail terminal lacks separately held target selection"))?;
                require(*held == selected && selected.source_item == b.terminator.source_item,
                    "fresh tail terminal differs from held target relation")?;
                require(consumed_tails.insert(selected.source_item), "tail selection consumed more than once")?;
                require(!b.instructions.iter().any(|instruction| instruction.source_item == selected.source_item),
                    "a direct tail source must not also own state instructions")?;
                // The callee produces the caller's outputs. They need not be
                // initialized here. Complete callee verification is mandatory
                // at the externally held whole-unit boundary.
                for &input in &selected.interface.entry.initialized {
                    initialized(&registers, &body.profile, input)?;
                }
            }
            MachineControl::Aarch64PendingCall { name, resume, .. } => {
                require(resume_a64 && resume.target == 1 && !b.instructions.iter()
                    .any(|op|op.source_item == b.terminator.source_item),
                    "AArch64 BL needs an explicit continuation")?;
                symbol(name)?;
                edge(resume)?;
                for register in [sp, PhysicalRegister::Aarch64Gpr {index:0}, PhysicalRegister::Aarch64Gpr {index:1}] {
                    initialized(&registers, &body.profile, RegisterView { register, low_bit:0, bits:64 })?;
                }
            }
            MachineControl::Aarch64Resume { stack_pointer, program_counter } => {
                require(resume_a64 && available(&values,*stack_pointer)? == 64 && available(&values,*program_counter)? == 64,
                    "AArch64 BR needs full-width restored SP and target")?;
                let exit = &body.interface.exits[0];
                require(exit.preserved.is_empty(), "AArch64 continuation cannot promise entry values survive the call")?;
                for &v in &exit.outputs {
                    if v.register != pc { initialized(&registers,&body.profile,v)?; }
                }
            }
            MachineControl::Aarch64PendingBranch { .. } => {
                require(pending_a64 && !b.instructions.iter().any(|i| i.source_item == b.terminator.source_item),
                    "AArch64 pending branch requires an independent final source item")?;
                let exit = &body.interface.exits[0];
                require(exit.preserved.iter().any(|v| v.register == PhysicalRegister::Aarch64Sp
                        && v.low_bit == 0 && v.bits == 64)
                    && !exit.outputs.iter().any(|v| v.register == PhysicalRegister::Aarch64Sp)
                    && !exit.outputs.iter().chain(&exit.preserved).any(|v| v.register == PhysicalRegister::Aarch64Pc),
                    "AArch64 B needs a preserved SP and leaves the destination PC unresolved")?;
                for &v in exit.preserved.iter().chain(&exit.outputs) {
                    initialized(&registers,&body.profile,v)?;
                }
            }
            MachineControl::Rv64PendingTransfer {target} => {
                require(transfer, "pending RV64 transfer requires a complete configured unit")?;
                let exit = &body.interface.exits[0];
                let jump = matches!(target, Rv64Transfer::NamedJump { .. });
                require(jump == (exit.kind == ExitKind::Rv64PendingJump)
                    && jump != b.instructions.iter().any(|i| i.source_item == b.terminator.source_item),
                    "RV64 transfer differs from the selected exit or last instruction")?;
                for &v in exit.preserved.iter().chain(&exit.outputs) {
                    initialized(&registers,&body.profile,v)?;
                }
            }
            MachineControl::RestoreContext {stack_pointer,program_counter} => {
                require(restoring, "restored SP/PC transfer is unsupported without semantic/provider proof")?;
                require(available(&values,*stack_pointer)? == 64 && available(&values,*program_counter)? == 64,
                    "restored stack and program counter must have address width")?;
                let exit = &body.interface.exits[0];
                for &v in exit.preserved.iter().chain(&exit.outputs) { initialized(&registers,&body.profile,v)?; }
            }
        }
    }
    require(consumed_tails.len() == selected_tails.len(), "held tail selection has no actual terminal")?;
    for item in items.values() { require(used.get(&item.id).copied().unwrap_or(0)>0,"missing independently selected original instruction/directive/label coverage")?; }
    if stack_control { stack::verify(body, &blocks, &exits)?; }
    let cfi_program=cfi(body,inventory,initial_cie)?;
    Ok((StructuralReport { format:if string_moves {"ocore-machine-structure-relative-inventory-v14"} else if restoring {"ocore-machine-structure-relative-inventory-v10"} else if repeat_control {"ocore-machine-structure-relative-inventory-v9"} else if divide_control {"ocore-machine-structure-relative-inventory-v8"} else if frame_control {"ocore-machine-structure-relative-inventory-v7"} else if unit_rip {"ocore-machine-structure-relative-inventory-v6"} else if stack_control {"ocore-machine-structure-relative-inventory-v5"} else if direct_tail_control {"ocore-machine-structure-relative-inventory-v4"} else if computed_control {"ocore-machine-structure-relative-inventory-v3"} else {"ocore-machine-structure-relative-inventory-v2"},target:target.id(),checked_inventory_items:items.len(),checked_instruction_sites:sites,structural_coverage_relative_to_supplied_inventory:true,source_custody_verified:false,inventory_authority_verified:false,original_unit_completeness_verified:false,instruction_semantics_verified:false,native_realization_verified:false,cfi_semantics_verified:false,memory_access_validity_verified:false,entry_state_realization_verified:false,provider_qualified:false,runtime_qualified:false,isa_equivalence_qualified:false,ordinary_native_admission:false },cfi_program))
}

fn verify_with_cfi_input(
    body: &MachineBodyContract,
    inventory: &SelectedInstructionInventory,
    target: Target,
    initial_cie: Option<&CfiInitialCie>,
    tail_targets: &[DirectTailTarget],
) -> Result<(StructuralReport,CfiSourceProgram)> {
    verify_structure(body, inventory, target, initial_cie, tail_targets, false)
}

/// Internal structural guard for freshly lifted configured bodies only.
/// Whole-unit verification must still reconstruct the lift and join every
/// symbolic occurrence. This helper exposes no report or admission token.
pub(super) fn check_fresh_lift(
    body: &MachineBodyContract,
    inventory: &SelectedInstructionInventory,
    target: Target,
    tail_targets: &[DirectTailTarget],
) -> Result<()> {
    verify_structure(body, inventory, target, None, tail_targets, true).map(|_| ())
}

fn verify_with_cfi(body: &MachineBodyContract, inventory: &SelectedInstructionInventory, target: Target) -> Result<(StructuralReport,CfiSourceProgram)> {
    verify_with_cfi_input(body, inventory, target, None, &[])
}

/// Existing structural report; no source-state trace promotes admission.
pub fn verify(body: &MachineBodyContract, inventory: &SelectedInstructionInventory, target: Target) -> Result<StructuralReport> {
    verify_with_cfi(body,inventory,target).map(|(report,_)| report)
}
/// Project exact currently represented CFI rules after the same complete
/// structural checks as verify(). Initial CIE rules and native PC mapping remain
/// unresolved. This is not an unwind, entry-state or original-source proof.
pub fn verify_cfi_source_program(body: &MachineBodyContract, inventory: &SelectedInstructionInventory, target: Target) -> Result<CfiSourceProgram> {
    verify_with_cfi(body,inventory,target).map(|(_,program)| program)
}


/// Evaluate the same complete source contract using explicit decoded initial
/// CIE facts. Resolution is relative to supplied facts, not original-object
/// authority, emitted PCs, unwind memory, ABI/provider or native execution.
pub fn verify_cfi_source_program_with_initial_cie(
    body: &MachineBodyContract, inventory: &SelectedInstructionInventory,
    target: Target, initial_cie: &CfiInitialCie,
) -> Result<CfiSourceProgramWithInitialCie> {
    let (_,program) = verify_with_cfi_input(body, inventory, target, Some(initial_cie), &[])?;
    Ok(CfiSourceProgramWithInitialCie {
        program, initial_cie:initial_cie.clone(),
        source_object_association_verified:false, native_unwind_verified:false,
    })
}

#[cfg(test)]
#[path = "native_machine_verify_tests.rs"]
mod tests;

/// Relative structural checking with a separately held target relation.
/// The complete unit verifier must bind every callee body/raw inventory first;
/// this API alone grants no source, producer, ABI or native admission authority.
pub fn verify_with_tail_targets(
    body: &MachineBodyContract,
    inventory: &SelectedInstructionInventory,
    target: Target,
    tail_targets: &[DirectTailTarget],
) -> Result<StructuralReport> {
    verify_with_cfi_input(body, inventory, target, None, tail_targets).map(|pair| pair.0)
}

pub fn verify_cfi_source_program_with_initial_cie_and_tail_targets(
    body: &MachineBodyContract, inventory: &SelectedInstructionInventory,
    target: Target, initial_cie: &CfiInitialCie,
    tail_targets: &[DirectTailTarget],
) -> Result<CfiSourceProgramWithInitialCie> {
    let (_,program) = verify_with_cfi_input(body, inventory, target, Some(initial_cie), tail_targets)?;
    Ok(CfiSourceProgramWithInitialCie {
        program, initial_cie:initial_cie.clone(),
        source_object_association_verified:false, native_unwind_verified:false,
    })
}
