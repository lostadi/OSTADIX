//! Diagnostic instruction selection for a verified, fixed-frame SysV integer leaf.
//!
//! The plan is a proposal for a selected range. Re-lifting it checks representation
//! consistency, not original source custody, ELF layout, ABI or fault semantics,
//! executable behavior, whole-unit completeness or ordinary native admission.
//! A full-width argument or result carries opaque bits. No pointer validity,
//! pointee access, indirect call or pointer ABI is established by transport.
use super::{
    native_machine_asm_reader as reader, native_machine_asm_unit as asm,
    native_machine_ir::*,
    native_machine_unit::{self as unit, RecordEffect, UnitRecord},
    Target,
};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use X86Gpr::*;

/// Exact selected input and its half-open byte range in [LeafPlan::assembly].
/// A debug location is explicit and has an empty output range: a function
/// slice cannot manufacture the translation unit's .file table.
#[derive(Debug, Serialize)]
pub struct LeafRecord {
    pub source: UnitRecord,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug)]
pub struct LeafPlan {
    assembly: String,
    records: Vec<LeafRecord>,
}

impl LeafPlan {
    pub fn assembly(&self) -> &str {
        &self.assembly
    }

    pub fn records(&self) -> &[LeafRecord] {
        &self.records
    }
}

fn gpr(name: X86Gpr, bits: u16) -> RegisterView {
    RegisterView {
        register: PhysicalRegister::X86Gpr { name },
        low_bit: 0,
        bits,
    }
}

fn integer_interface() -> MachineInterface {
    let full = |name| gpr(name, 64);
    MachineInterface {
        entry: EntryInterface {
            policy: EntryPolicy::NoImplicitFrameOrScratch,
            memory: MemoryInterface::OrderedProcessData,
            initialized: [Rsp, Rbp, Rdi, Rsi, Rdx, Rcx, R8, R9]
                .into_iter()
                .map(full)
                .chain([RegisterView {
                    register: PhysicalRegister::X86Pc,
                    low_bit: 0,
                    bits: 64,
                }])
                .collect(),
        },
        exits: vec![ExitInterface {
            id: 0,
            kind: ExitKind::OrdinaryReturn,
            outputs: vec![full(Rsp), full(Rbp), full(Rax)],
            preserved: vec![],
        }],
    }
}

fn immediate(bytes: &[u8]) -> Result<i64> {
    Ok(i64::from_le_bytes(
        bytes.try_into().context("expected 64-bit immediate")?,
    ))
}

fn argument(view: RegisterView) -> Result<&'static str> {
    let index = match (view.low_bit, view.bits) {
        (0, 8) => 0,
        (0, 16) => 1,
        (0, 32) => 2,
        (0, 64) => 3,
        _ => bail!("expected a low integer argument view"),
    };
    for (reg, names) in [
        (Rdi, ["%dil", "%di", "%edi", "%rdi"]),
        (Rsi, ["%sil", "%si", "%esi", "%rsi"]),
        (Rdx, ["%dl", "%dx", "%edx", "%rdx"]),
        (Rcx, ["%cl", "%cx", "%ecx", "%rcx"]),
        (R8, ["%r8b", "%r8w", "%r8d", "%r8"]),
        (R9, ["%r9b", "%r9w", "%r9d", "%r9"]),
    ] {
        if view == gpr(reg, view.bits) {
            return Ok(names[index]);
        }
    }
    bail!("expected SysV integer argument register")
}

enum Pending {
    Load(u16),
    SetNonzero,
    WidenBoolean,
}

const ZF: RegisterView = RegisterView {
    register: PhysicalRegister::X86Flags,
    low_bit: 6,
    bits: 1,
};

// Generate a candidate for each typed operation group. The structural frame
// verifier already guards saved RBP/return slots and depth at joins. Restrict
// indirect reads further to adjacent address/load pairs on initialized local
// integer slots. Only the full re-lift below can validate a proposed line.
#[derive(Default)]
struct Frame {
    extent: i64,
    written: BTreeSet<i64>,
    integers: BTreeMap<i64, u16>,
    pending: Option<Pending>,
    temporaries: usize,
    result: bool,
}

impl Frame {
    // Require an exact local slot, load width and destination extension. A
    // loaded qword, including a possible pointer, cannot license another load.
    fn load(bits: u16, group: &[MachineInstruction]) -> Result<&'static str> {
        use MachineOperation::*;
        let [disp, base, add, load, tail @ ..] = group else {
            bail!("expected adjacent integer load")
        };
        ensure!(
            matches!(&disp.operation, Constant {little_endian} if immediate(little_endian)? == 0)
                && matches!(base.operation, ReadRegister {view} if view==gpr(Rax,64))
                && matches!(
                    add.operation,
                    Binary {
                        kind: BinaryKind::WrappingAdd,
                        ..
                    }
                )
                && matches!(load.operation, Load { alignment: 1, .. })
                && load.result.is_some_and(|s| s.bits == bits),
            "local load does not match spilled slot"
        );
        let (write, extension) = tail
            .split_last()
            .context("missing local load destination")?;
        let WriteRegister { view, .. } = write.operation else {
            bail!("expected local load register")
        };
        if bits == 64 && extension.is_empty() && view == gpr(Rax, 64) {
            return Ok("movq (%rax), %rax");
        }
        ensure!(
            matches!(extension, [cast] if matches!(cast.operation, Cast {kind:ExtensionKind::SignExtend,..})),
            "expected signed load extension"
        );
        match bits {
            8 if view == gpr(Rax, 32) => Ok("movsbl (%rax), %eax"),
            16 if view == gpr(Rax, 32) => Ok("movswl (%rax), %eax"),
            32 if view == gpr(Rax, 64) => Ok("movslq (%rax), %rax"),
            _ => bail!("unsupported local load width or extension"),
        }
    }

    fn instruction(&mut self, group: &[MachineInstruction]) -> Result<String> {
        use MachineOperation::*;
        let ops: Vec<_> = group.iter().map(|i| &i.operation).collect();
        let operations = ops.as_slice();
        if let Some(next) = self.pending.take() {
            return Ok(match next {
                Pending::Load(bits) => {
                    let line = Self::load(bits,group)?;
                    self.result = true;
                    line
                }
                Pending::SetNonzero => {
                    ensure!(matches!(operations, [
                        ReadFlags {view: flag}, Constant {little_endian}, Binary {kind: BinaryKind::Xor,..},
                        Cast {kind: ExtensionKind::ZeroExtend,..},
                        WriteRegister {view, mode:WriteMode::PreserveOtherBits,..}
                    ] if *flag==ZF && little_endian.as_slice()==[1] && *view==gpr(Rax,8)),
                        "expected SETNE into AL from adjacent zero test");
                    self.pending = Some(Pending::WidenBoolean);
                    "setne %al"
                }
                Pending::WidenBoolean => {
                    ensure!(matches!(operations, [
                        ReadRegister {view: src}, Cast {kind: ExtensionKind::ZeroExtend,..},
                        WriteRegister {view, mode:WriteMode::ZeroExtendStorage,..}
                    ] if *src==gpr(Rax,8) && *view==gpr(Rax,32)),
                        "expected adjacent AL to EAX zero-extension");
                    "movzbl %al, %eax"
                }
            }.into());
        }
        Ok(match operations {
            [ReadRegister { view }, .., Store { .. }, AdjustStack { bytes: -8 }]
                if self.extent == 0 && *view == gpr(Rbp, 64) =>
            {
                "pushq %rbp".into()
            }
            [ReadRegister { view: src }, WriteRegister { view, .. }]
                if self.extent == 0 && *src == gpr(Rsp, 64) && *view == gpr(Rbp, 64) =>
            {
                "movq %rsp, %rbp".into()
            }
            [Constant { little_endian }, ReadRegister { view }, Binary {
                kind: BinaryKind::WrappingSub,
                ..
            }, AdjustStack { bytes }, ..]
                if self.extent == 0 && *view == gpr(Rsp, 64) =>
            {
                self.extent = immediate(little_endian)?;
                ensure!(
                    (1..=i32::MAX as i64).contains(&self.extent)
                        && self.extent % 16 == 0
                        && *bytes == -self.extent,
                    "expected fixed frame allocation"
                );
                format!("subq ${}, %rsp", self.extent)
            }
            [Constant { little_endian }, ReadRegister { view: base }, Binary { .. }, ReadRegister { view }, Store { .. }]
                if *base == gpr(Rbp, 64) =>
            {
                let offset = immediate(little_endian)?;
                let (op, src, width) = if *view == gpr(Rsp, 64) {
                    ("movq", "%rsp", 8)
                } else {
                    let op = match view.bits {
                        8 => "movb",
                        16 => "movw",
                        32 => "movl",
                        64 => "movq",
                        _ => bail!("unsupported integer spill width"),
                    };
                    (op, argument(*view)?, i64::from(view.bits / 8))
                };
                ensure!(
                    offset >= -self.extent
                        && offset <= -width
                        && offset % width == 0
                        && (offset..offset + width).all(|byte| self.written.insert(byte)),
                    "unaligned, overlapping or out-of-frame spill"
                );
                if *view != gpr(Rsp, 64) {
                    self.integers.insert(offset, view.bits);
                }
                format!("{op} {src}, {offset}(%rbp)")
            }
            [Constant { little_endian }, ReadRegister { view: base }, Binary { .. }, WriteRegister { view, .. }]
                if *base == gpr(Rbp, 64) && *view == gpr(Rax, 64) =>
            {
                let offset = immediate(little_endian)?;
                let bits = *self
                    .integers
                    .get(&offset)
                    .context("address outside initialized integer slots")?;
                self.pending = Some(Pending::Load(bits));
                format!("leaq {offset}(%rbp), %rax")
            }
            [Constant { little_endian }, WriteRegister { view, .. }] if *view == gpr(Rax, 64) => {
                let value =
                    i32::try_from(immediate(little_endian)?).context("wide result immediate")?;
                self.result = true;
                format!("movq ${value}, %rax")
            }
            [ReadRegister { view }, .., Store { .. }, AdjustStack { bytes: -8 }]
                if self.result && *view == gpr(Rax, 64) =>
            {
                self.temporaries += 1;
                "pushq %rax".into()
            }
            [ReadRegister { .. }, Load { .. }, AdjustStack { bytes: 8 }, WriteRegister { view, .. }]
                if *view == gpr(Rdi, 64) =>
            {
                self.temporaries = self
                    .temporaries
                    .checked_sub(1)
                    .context("unpaired temporary pop")?;
                "popq %rdi".into()
            }
            [ReadRegister { view: src }, Cast {
                kind: ExtensionKind::SignExtend,
                ..
            }, WriteRegister {
                view,
                mode: WriteMode::ZeroExtendStorage,
                ..
            }] if self.result && *src == gpr(Rax, 8) && *view == gpr(Rax, 32) => {
                "movsbl %al, %eax".into()
            }
            [Constant { little_endian }, ReadRegister { view }, Binary {
                kind: BinaryKind::WrappingSub,
                ..
            }, Compare { .. }, ..]
                if self.result
                    && *view == gpr(Rax, 32)
                    && little_endian.as_slice() == [0; 4]
                    && operations
                        .iter()
                        .any(|op| matches!(op,WriteFlags {view,..} if *view==ZF)) =>
            {
                self.pending = Some(Pending::SetNonzero);
                "cmpl $0, %eax".into()
            }
            [ReadRegister { view: src }, ReadRegister { view: dst }, Binary { kind, .. }, WriteRegister { view, .. }, ..]
                if self.result && *dst == gpr(Rax, src.bits) && dst == view =>
            {
                let (op, dest) = match (kind, dst.bits) {
                    (BinaryKind::WrappingAdd, 32) => ("addl", "%eax"),
                    (BinaryKind::WrappingSub, 32) => ("subl", "%eax"),
                    (BinaryKind::WrappingAdd, 64) => ("addq", "%rax"),
                    (BinaryKind::WrappingSub, 64) => ("subq", "%rax"),
                    _ => bail!("unsupported integer arithmetic"),
                };
                format!("{op} {}, {dest}", argument(*src)?)
            }
            _ => bail!("unsupported leaf operation sequence"),
        })
    }
}

fn label_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.'))
}

type Instructions = BTreeMap<SourceItemId, String>;

fn proposals(body: &MachineBodyContract, local: &str) -> Result<Instructions> {
    use MachineOperation::*;
    let [entry, exit] = body.blocks.as_slice() else {
        bail!("expected entry and epilogue")
    };
    ensure!(
        body.entry == entry.id
            && matches!(&entry.terminator.control,
        MachineControl::Jump { edge } if edge.target == exit.id && edge.arguments.is_empty())
            && matches!(
                exit.terminator.control,
                MachineControl::ReturnTo {
                    exit: 0,
                    mechanism: ReturnMechanism::X86NearRet,
                    ..
                }
            ),
        "expected direct jump to near-return epilogue"
    );
    let mut lines = BTreeMap::new();
    let mut insert = |id, line| {
        ensure!(
            lines.insert(id, line).is_none(),
            "duplicate or implicit control site"
        );
        Ok::<(), anyhow::Error>(())
    };
    let mut frame = Frame::default();
    let same_site = |a: &MachineInstruction, b: &MachineInstruction| a.source_item == b.source_item;
    for group in entry.instructions.chunk_by(same_site) {
        insert(group[0].source_item, frame.instruction(group)?)?;
    }
    ensure!(
        frame.extent > 0 && frame.result && frame.pending.is_none() && frame.temporaries == 0,
        "incomplete integer leaf"
    );
    insert(entry.terminator.source_item, format!("jmp {local}"))?;
    let groups: Vec<_> = exit.instructions.chunk_by(same_site).collect();
    let [restore, pop, ret] = groups.as_slice() else {
        bail!("expected exact epilogue")
    };
    ensure!(
        matches!(
            restore.last().map(|i| &i.operation),
            Some(RestoreX86Frame { .. })
        ) && matches!(pop.last().map(|i|&i.operation),Some(WriteRegister {view,..}) if *view == gpr(Rbp,64))
            && matches!(
                ret.last().map(|i| &i.operation),
                Some(AdjustStack { bytes: 8 })
            )
            && ret[0].source_item == exit.terminator.source_item,
        "unexpected frame teardown"
    );
    insert(restore[0].source_item, "movq %rbp, %rsp".into())?;
    insert(pop[0].source_item, "popq %rbp".into())?;
    insert(ret[0].source_item, "ret".into())?;
    Ok(lines)
}

fn digest(raw: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: raw.len() as u64,
        sha256: hex::encode(Sha256::digest(raw)),
    }
}

// This is an internal round-trip inventory for our own proposal. It can never
// replace the caller's independently selected unit, source or body inventory.
fn relift(
    raw: &[u8],
    name: &str,
    profile: &MachineProfile,
) -> Result<(asm::ConstructedUnit, unit::UnitSelection, Vec<u8>)> {
    let target = Target::X86_64UnknownNone;
    let source = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: "leaf-selection".into(),
        files: vec![SourceFile {
            id: 0,
            logical_path: "proposal.s".into(),
            identity: digest(raw),
        }],
        decoded_assembly: digest(raw),
        build_configuration: digest(&serde_json::to_vec(profile)?),
        frontend_event: digest(b"leaf-proposal/v1"),
    };
    let syntax =
        reader::inventory::select_identity_mapped_source(raw, raw, 0, &source, profile, target)?;
    let parsed = syntax.read(target)?;
    ensure!(parsed.syntax_supported, "unsupported proposed syntax");
    let mut observed = asm::observe_source_declarations(
        &parsed,
        &[asm::SourceBodySelection {
            id: 0,
            symbol: name.into(),
            record_ids: parsed
                .records
                .iter()
                .skip(3)
                .filter(|r| r.required.kind != reader::SyntaxKind::Debug)
                .map(|r| r.required.id)
                .collect(),
        }],
    );
    ensure!(
        observed.issues.is_empty() && observed.bodies.len() == 1,
        "proposed declaration mismatch"
    );
    let body = observed.bodies.pop().context("missing proposed body")?;
    let required = observed
        .declarations
        .context("missing proposed declarations")?;
    let inventory = SelectedInstructionInventory {
        format: INVENTORY_FORMAT.into(),
        source: source.clone(),
        profile: profile.clone(),
        symbol: body.source_symbol,
        interface: integer_interface(),
        identity: digest(&serde_json::to_vec(&body.items)?),
        items: body.items,
    };
    let encoded = serde_json::to_vec(&inventory)?;
    let floor = unit::SelectedUnitInventory {
        format: unit::inventory_format_for_declarations(&required).into(),
        source: source.clone(),
        profile: profile.clone(),
        required,
        bodies: vec![unit::RequiredBody {
            id: body.id,
            symbol: body.symbol.context("missing proposed symbol")?,
            inventory: digest(&encoded),
            machine_inventory_claim: inventory.identity,
            record_ids: body.record_ids,
        }],
    };
    let json = serde_json::to_vec(&floor)?;
    let selection = unit::UnitSelection {
        source,
        profile: profile.clone(),
        inventory: digest(&json),
    };
    let built = asm::construct_configured_unit(asm::ConstructInput {
        configured_assembly: raw,
        syntax_selection: syntax.selection(),
        syntax_inventory_json: syntax.inventory_json(),
        unit_selection: &selection,
        unit_inventory_json: &json,
        body_floors: &[asm::BodyFloor {
            body: body.id,
            inventory_json: &encoded,
        }],
        target,
    })
    .map_err(|e| anyhow::anyhow!("proposal reconstruction failed: {:?}", e.issues))?;
    Ok((built, selection, json))
}

fn label_records(parsed: &reader::ParsedAssembly) -> Vec<(SourceItemId, &str)> {
    parsed
        .records
        .iter()
        .filter_map(|r| match &r.syntax {
            reader::Syntax::Label(reader::Label::Named(s)) => Some((r.required.id, s.as_str())),
            _ => None,
        })
        .collect()
}

// An exact machine graph alone cannot detect discarded syntax, e.g. a
// width-qualified direct jump. Check operands and source width constraints
// against the freshly parsed, canonical instruction at every selected site.
fn same_instruction(source: &reader::Syntax, proposed: &reader::Syntax) -> bool {
    use reader::{Opcode::X86, Syntax::Instruction, X86Opcode::Return};
    match (source, proposed) {
        (
            Instruction {
                opcode: X86 { operation, width },
                operands,
            },
            Instruction {
                opcode:
                    X86 {
                        operation: op,
                        width: selected,
                    },
                operands: args,
            },
        ) => {
            operation == op
                && operands == args
                && (width == selected
                    || (width.is_none() && *operation != reader::X86Opcode::Jump)
                    || (*operation == Return && *width == Some(64) && selected.is_none()))
        }
        (Instruction { .. }, _) | (_, Instruction { .. }) => false,
        _ => source == proposed,
    }
}

fn check_proposal(
    original: &unit::MachineUnit,
    syntax: &reader::ParsedAssembly,
    raw: &[u8],
) -> Result<()> {
    let expected = &original.bodies[0].contract;
    let (built, _, _) = relift(raw, &expected.symbol, &original.profile)?;
    ensure!(
        built.parsed.records.len() == syntax.records.len()
            && built
                .parsed
                .records
                .iter()
                .zip(&syntax.records)
                .all(|(new, old)| old.required.id == new.required.id
                    && same_instruction(&old.syntax, &new.syntax)),
        "proposed opcode, width, operands or declaration differs"
    );
    let actual = &built.unit.bodies[0].contract;
    ensure!(
        actual.blocks == expected.blocks
            && actual.entry == expected.entry
            && actual.interface == expected.interface
            && actual.format == expected.format
            && actual.directives == expected.directives
            && actual.symbol == expected.symbol,
        "re-lifted operations, control or state differ"
    );
    // Only the proposal's byte positions change. IDs and effects (including
    // every .loc) must survive in source order, with all declarations intact.
    let a = &built.unit.declarations;
    let b = &original.declarations;
    ensure!(
        a.sections == b.sections
            && a.symbols == b.symbols
            && a.alignments == b.alignments
            && a.initializers == b.initializers
            && a.relocations == b.relocations
            && a.external_obligations == b.external_obligations
            && a.records.len() == b.records.len()
            && a.records
                .iter()
                .zip(&b.records)
                .all(|(row, held)| row.id == held.id
                    && row.kind == held.kind
                    && row.effects == held.effects),
        "re-lifted declarations differ"
    );
    Ok(())
}

/// Select one local or global integer V7 function range. Requires the complete caller-
/// held source and inventory, even for an already constructed unit. This
/// diagnostic never emits an object or participates in native admission.
pub fn plan_leaf(
    unit: &unit::MachineUnit,
    selection: &unit::UnitSelection,
    inventory_json: &[u8],
    configured_assembly: &[u8],
    target: Target,
) -> Result<LeafPlan> {
    let report = unit::verify_unit(unit, selection, inventory_json, configured_assembly, target)?;
    ensure!(
        configured_assembly
            .iter()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n')),
        "expected ASCII assembly statements"
    );
    let [owner] = unit.bodies.as_slice() else {
        bail!("expected one selected body")
    };
    let body = &owner.contract;
    ensure!(
        target == Target::X86_64UnknownNone
            && unit.profile.abi == MachineAbi::SysvAmd64
            && unit.profile.features == [StateFeature::UserRegisterBits]
            && unit.profile.cfi == CfiPolicy::NoCfiDeclared
            && body.format == FRAME_CONTROL_FORMAT
            && body.interface == integer_interface()
            && body.directives.is_empty(),
        "expected V7 integer SysV leaf interface"
    );
    ensure!(
        report.unresolved_x86_rip_references.is_empty()
            && report.unresolved_external_symbols == 0
            && report.unresolved_x86_divide_faults.is_empty()
            && report.unresolved_x86_repeat_stores.is_empty()
            && report.unresolved_x86_string_moves.is_empty()
            && report.checked_initializers == 0
            && report.checked_relocations == 0,
        "unresolved leaf operation or reference"
    );
    let [symbol] = unit.declarations.symbols.as_slice() else {
        bail!("expected one function symbol")
    };
    let name = &body.symbol;
    ensure!(
        symbol.kind == unit::SymbolKind::Function && label_name(name),
        "expected named function"
    );
    let directive = match symbol.binding {
        unit::SymbolBinding::Global => ".globl",
        unit::SymbolBinding::Local => ".local",
        unit::SymbolBinding::Weak => bail!("weak leaf needs link-time resolution"),
    };

    // Take only label names from the checked syntax. Instruction candidates
    // come from typed operation groups, never from original instruction text.
    let syntax = reader::inventory::select_identity_mapped_source(
        configured_assembly,
        configured_assembly,
        0,
        &unit.source,
        &unit.profile,
        target,
    )?
    .read(target)?;
    let records = &unit.declarations.records;
    ensure!(
        syntax.syntax_supported
            && syntax.records.len() == records.len()
            && syntax
                .records
                .iter()
                .zip(records)
                .all(|(p, r)| p.required.id == r.id
                    && p.required.span == r.span
                    && p.required.origins == r.origins),
        "expected complete identity-mapped range"
    );
    let labels = label_records(&syntax);
    let [(entry, function), (exit, local)] = labels.as_slice() else {
        bail!("expected two named labels")
    };
    ensure!(
        *function == name
            && local.starts_with(".L")
            && label_name(&local[1..])
            && body.blocks.len() == 2
            && body.blocks[0].source_label == Some(*entry)
            && body.blocks[1].source_label == Some(*exit),
        "unexpected leaf labels"
    );
    let mut lines = proposals(body, local)?;
    let mut plan = LeafPlan {
        assembly: String::new(),
        records: Vec::with_capacity(records.len()),
    };
    let mut replay = String::new();
    use RecordEffect::*;
    for record in records {
        let start = plan.assembly.len();
        let line = match record.effects.as_slice() {
            [Binding { binding, .. }] if *binding == symbol.binding => format!("{directive} {name}"),
            [SelectSection { .. }] => ".text".into(),
            [SymbolType {
                kind: unit::SymbolKind::Function,
                ..
            }] => format!(".type {name}, @function"),
            [DefineSymbol { .. }, BodyItem { .. }] if record.id == *entry => format!("{name}:"),
            [BodyItem { .. }] if record.id == *exit => format!("{local}:"),
            [BodyItem { .. }] => lines
                .remove(&record.id)
                .context("missing typed instruction")?,
            [Location { file, line, column }] => {
                let column = column.map_or_else(String::new, |n| format!(" {n}"));
                format!(".loc {file} {line}{column}")
            }
            _ => bail!("unsupported leaf record {}", record.id),
        };
        replay.push_str(&line);
        replay.push('\n');
        if record.kind != unit::UnitRecordKind::Debug {
            plan.assembly.push_str(&line);
            plan.assembly.push('\n');
        }
        plan.records.push(LeafRecord {
            source: record.clone(),
            start,
            end: plan.assembly.len(),
        });
    }
    ensure!(lines.is_empty(), "unmapped typed instruction");
    check_proposal(unit, &syntax, replay.as_bytes())?;
    Ok(plan)
}

#[cfg(test)]
#[path = "native_machine_emit_x86_64_tests.rs"]
mod tests;
