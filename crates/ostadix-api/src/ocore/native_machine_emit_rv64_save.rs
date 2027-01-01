//! Diagnostic instruction selection for a verified GNU RV64GC/LP64D
//! three-entry context save. No register allocation, implicit frame or source
//! text passthrough. The two local transfers and external jump stay pending.
use super::{
    native_machine_asm_reader as asm, native_machine_asm_unit::ConstructedUnit,
    native_machine_ir::*, native_machine_unit as unit, Target,
};
use anyhow::{bail, ensure, Context, Result};
use std::fmt::Write;

pub(super) struct Selection {
    pub assembly: String,
    pub records: Vec<SourceItemId>,
}

const SAVED: [u8; 12] = [8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
fn view(register: PhysicalRegister) -> RegisterView {
    RegisterView {
        register,
        low_bit: 0,
        bits: 64,
    }
}
fn x(index: u8) -> RegisterView {
    view(PhysicalRegister::RiscvGpr { index })
}
fn f(index: u8) -> RegisterView {
    view(PhysicalRegister::RiscvFpr { index })
}
fn interface(fallthrough: bool) -> MachineInterface {
    let mut initialized = vec![view(PhysicalRegister::RiscvPc), x(1), x(2), x(10), x(11)];
    let mut preserved = vec![x(1), x(2)];
    for i in SAVED {
        initialized.extend([x(i), f(i)]);
        preserved.extend([x(i), f(i)]);
    }
    MachineInterface {
        entry: EntryInterface {
            policy: EntryPolicy::NoImplicitFrameOrScratch,
            initialized,
            memory: MemoryInterface::OrderedProcessData,
        },
        exits: vec![ExitInterface {
            id: 0,
            kind: if fallthrough {
                ExitKind::Rv64PendingFallthrough
            } else {
                ExitKind::Rv64PendingJump
            },
            outputs: vec![x(10), x(11)],
            preserved,
        }],
    }
}

fn name(symbol: &unit::UnitSymbol) -> Result<&str> {
    let unit::SymbolName::Named { value } = &symbol.name else {
        bail!("expected a named RV64 symbol")
    };
    ensure!(
        !value.is_empty()
            && !value.as_bytes()[0].is_ascii_digit()
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && symbol.visibility == unit::SymbolVisibility::Default,
        "unsupported RV64 save identifier or visibility"
    );
    Ok(value)
}

// The verifier has already replayed each source item. Consume each scalar
// and state edge again in instruction order before folding address arithmetic
// into a displacement. Every source store must yield exactly one sd or fsd.
fn scalar(i: &MachineInstruction) -> Result<usize> {
    let s = i.result.context("RV64 save scalar absent")?;
    ensure!(s.bits == 64, "wrong RV64 save scalar width");
    Ok(s.id)
}
fn constant(i: &MachineInstruction) -> Result<u64> {
    let MachineOperation::Constant { little_endian } = &i.operation else {
        bail!("expected an immediate")
    };
    Ok(u64::from_le_bytes(little_endian.as_slice().try_into()?))
}
fn select_mask(text: &mut String, ops: &[MachineInstruction], mask: u64) -> Result<()> {
    let [imm, write] = ops else {
        bail!("expected one RV64 mask assignment")
    };
    let n = constant(imm)?;
    ensure!(
        n == mask
            && write.result.is_none()
            && write.operation
                == MachineOperation::WriteRegister {
                    view: x(11),
                    value: scalar(imm)?,
                    mode: WriteMode::WholeStorage,
                },
        "changed RV64 save mask"
    );
    writeln!(text, "li x11,{n}")?;
    Ok(())
}
fn select_store(
    text: &mut String,
    ops: &[MachineInstruction],
    slot: usize,
    expected: RegisterView,
) -> Result<()> {
    use MachineOperation::*;
    let [base, imm, add, read, store] = ops else {
        bail!("expected one complete save store")
    };
    let offset = constant(imm)?;
    let ReadRegister { view: source } = read.operation else {
        bail!("missing save register read")
    };
    ensure!(
        source == expected
            && offset == slot as u64 * 8
            && base.operation == ReadRegister { view: x(10) }
            && add.operation
                == Binary {
                    kind: BinaryKind::WrappingAdd,
                    lhs: scalar(base)?,
                    rhs: scalar(imm)?
                }
            && store.operation
                == Store {
                    address: scalar(add)?,
                    value: scalar(read)?,
                    alignment: 1
                }
            && store.result.is_none(),
        "RV64 save slot {slot} differs"
    );
    match source.register {
        PhysicalRegister::RiscvGpr { index } => writeln!(text, "sd x{index},{offset}(x10)")?,
        PhysicalRegister::RiscvFpr { index } => writeln!(text, "fsd f{index},{offset}(x10)")?,
        _ => bail!("unsupported save register"),
    }
    Ok(())
}

fn instructions(
    out: &mut Selection,
    block: &MachineBlock,
    records: &[&asm::ParsedRecord],
    body: usize,
    target: &Rv64Transfer,
) -> Result<()> {
    let ops = &block.instructions;
    let mut next_id = 0;
    ensure!(
        block.state_parameter == 0
            && block.parameters.is_empty()
            && block.terminator.state == ops.len()
            && ops.iter().enumerate().all(|(n, i)| {
                let valid = i.result.is_none_or(|s| s.id == next_id);
                next_id += usize::from(i.result.is_some());
                valid && i.state_in == n && i.state_out == n + 1
            })
            && block.terminator.control
                == MachineControl::Rv64PendingTransfer {
                    target: target.clone()
                }
            && records
                .last()
                .is_some_and(|r| r.required.id == block.terminator.source_item),
        "changed RV64 save state chain or terminator"
    );
    let mut non_jump = records;
    if matches!(target, Rv64Transfer::NamedJump { .. }) {
        non_jump = &records[..records.len() - 1];
    }
    let width = if body == 2 { 5 } else { 2 };
    let count = if body == 2 { 26 } else { 1 };
    ensure!(
        non_jump.len() == count && ops.len() == width * count,
        "incomplete RV64 save body"
    );
    for (slot, (group, r)) in ops.chunks_exact(width).zip(non_jump).enumerate() {
        ensure!(
            group.iter().all(|i| i.source_item == r.required.id),
            "crossed save instruction"
        );
        if body == 2 {
            let expected = match slot {
                0 => x(1),
                1..=12 => x(SAVED[slot - 1]),
                13 => x(2),
                _ => f(SAVED[slot - 14]),
            };
            select_store(&mut out.assembly, group, slot, expected)?;
        } else {
            select_mask(&mut out.assembly, group, body as u64)?;
        }
    }
    if let Rv64Transfer::NamedJump { name, .. } = target {
        writeln!(out.assembly, "j {name}")?;
    }
    out.records.extend(records.iter().map(|r| r.required.id));
    Ok(())
}

fn transfers(
    built: &ConstructedUnit,
    alignment: SourceItemId,
    entry: SourceItemId,
) -> Result<[Rv64Transfer; 3]> {
    let d = &built.unit.declarations;
    let [first, _, last, alias, weak, external] = d.symbols.as_slice() else {
        bail!("expected three save bodies, two aliases and a provider")
    };
    for (sym, binding, definition) in [
        (
            alias,
            unit::SymbolBinding::Global,
            unit::SymbolDefinition::Alias {
                target: last.id,
                addend: 0,
            },
        ),
        (
            weak,
            unit::SymbolBinding::Weak,
            unit::SymbolDefinition::Alias {
                target: first.id,
                addend: 0,
            },
        ),
        (
            external,
            unit::SymbolBinding::Global,
            unit::SymbolDefinition::Undefined,
        ),
    ] {
        ensure!(
            sym.binding == binding
                && sym.definition == definition
                && sym.kind == unit::SymbolKind::NoType
                && sym.size == unit::SymbolSize::Unspecified,
            "changed save alias or external transfer"
        );
    }
    let dest = built.unit.bodies[2].id;
    let expected = [
        Rv64Transfer::NamedJump {
            symbol: alias.id,
            name: name(alias)?.into(),
        },
        Rv64Transfer::Fallthrough {
            symbol: last.id,
            name: name(last)?.into(),
            alignment,
            entry,
        },
        Rv64Transfer::NamedJump {
            symbol: external.id,
            name: name(external)?.into(),
        },
    ];
    let paths = [vec![alias.id, last.id], vec![last.id], vec![external.id]];
    for (i, edge) in expected.iter().enumerate() {
        let pending = &built.report.unresolved_rv64_transfers[i];
        let check = &built.report.rv64_entry_checks[i];
        let body = &built.unit.bodies[i];
        let end = &body.contract.blocks[0].terminator;
        ensure!(
            pending.body == body.id
                && check.caller == body.id
                && pending.target == *edge
                && pending.record == end.source_item
                && check.record == end.source_item
                && check.symbol_path == paths[i],
            "changed save route"
        );
        if i < 2 {
            ensure!(
                matches!(&check.destination, unit::Rv64Destination::Candidate {
                    body, required_non_pc: 28, missing, needs_target_pc: true, stack_pointer_preserved: true,
                    needs_ordered_memory: true, caller_has_ordered_memory: true
                } if *body == dest && missing.is_empty()),
                "incomplete save entry guarantees"
            );
        } else {
            ensure!(
                matches!(check.destination, unit::Rv64Destination::Undefined)
                    && d.external_obligations
                        == [unit::ExternalObligation {
                            symbol: external.id,
                            uses: vec![
                                unit::ExternalUse::Declaration,
                                unit::ExternalUse::Instruction {
                                    record: end.source_item,
                                    operand: 0,
                                    atom: 0,
                                }
                            ],
                        }],
                "unexpected save provider obligations"
            );
        }
    }
    Ok(expected)
}

pub(super) fn select(built: &ConstructedUnit, target: Target) -> Result<Selection> {
    use asm::{Directive as D, Syntax as S};
    let u = &built.unit;
    let d = &u.declarations;
    let report = &built.report;
    let ([section], [file], [first, _, last, alias, weak, _]) = (
        d.sections.as_slice(),
        u.source.files.as_slice(),
        d.symbols.as_slice(),
    ) else {
        bail!("expected a single GNU source section with six symbols")
    };
    ensure!(
        target == Target::Riscv64UnknownNone
            && u.format == unit::GNU_TRANSFER_UNIT
            && u.profile
                == MachineProfile {
                    architecture: Architecture::Rv64,
                    abi: MachineAbi::RiscvLp64d,
                    address_bits: 64,
                    byte_order: ByteOrder::Little,
                    entry_stack_alignment: 16,
                    entry_stack_remainder: 0,
                    features: vec![StateFeature::UserRegisterBits],
                    cfi: CfiPolicy::Required,
                }
            && report.structural_coverage_relative_to_selected_inventory
            && !report.ordinary_native_admission
            && !report.provider_qualified
            && report.unresolved_rv64_transfers.len() == 3
            && report.rv64_entry_checks.len() == 3
            && u.bodies.len() == 3
            && u.bodies.iter().all(|b| b.contract.blocks.len() == 1)
            && d.initializers.is_empty()
            && d.relocations.is_empty()
            && section.name == ".text"
            && section.flags == b"ax"
            && section.kind == unit::SectionKind::ProgramBits
            && section.alignment == 4
            && section.byte_size.is_none()
            && d.alignments.len() == 3
            && d.alignments.iter().all(|a| a.section == section.id
                && a.boundary == 4
                && a.fill.is_none()
                && a.maximum_skip.is_none()
                && a.layout.is_none()),
        "expected the complete unresolved RV64GC LP64D save profile"
    );
    ensure!(
        file.identity == built.inputs.configured
            && built.parsed.records.iter().all(|r| r.required.origins
                == [OriginalSpan {
                    file: file.id,
                    span: r.required.span
                }]),
        "expected configured identities throughout the save"
    );
    let mut records = built
        .parsed
        .records
        .iter()
        .filter(|r| !matches!(r.syntax, S::PreprocessorMarker { .. }))
        .peekable();
    let mut bodies = Vec::new();
    let mut landing = None;
    for (i, body) in u.bodies.iter().enumerate() {
        let c = &body.contract;
        let symbol = &d.symbols[i];
        let id = name(symbol)?;
        let block = &c.blocks[0];
        let prefix = records.by_ref().take(5).collect::<Vec<_>>();
        let [bind, align, ty, label, start] = prefix.as_slice() else {
            bail!("incomplete RV64 save entry")
        };
        let code =
            std::iter::from_fn(|| records.next_if(|r| matches!(r.syntax, S::Instruction { .. })))
                .collect::<Vec<_>>();
        let end = records.next().context("missing save CFI end")?;
        let size = records.next().context("missing save size")?;
        ensure!(
            c.format == RV64_TRANSFER_FORMAT
                && c.symbol == id
                && c.profile == u.profile
                && c.interface == interface(i == 1)
                && c.entry == block.id
                && block.source_label == Some(label.required.id)
                && body.symbol == symbol.id
                && symbol.kind == unit::SymbolKind::Function
                && symbol.binding == unit::SymbolBinding::Global
                && symbol.definition
                    == unit::SymbolDefinition::Body {
                        section: section.id,
                        body: body.id
                    }
                && symbol.size
                    == unit::SymbolSize::Difference {
                        start: unit::SizeAnchor::Symbol { symbol: symbol.id },
                        end: unit::SizeAnchor::CurrentLocation {
                            record: size.required.id,
                            section: section.id
                        },
                        addend: 0,
                    }
                && c.directives
                    == [
                        DirectiveRecord {
                            source_item: start.required.id,
                            directive: MachineDirective::CfiStart
                        },
                        DirectiveRecord {
                            source_item: end.required.id,
                            directive: MachineDirective::CfiEnd
                        },
                    ],
            "changed RV64 save body, symbol, interface or extent"
        );
        ensure!(
            matches!(&bind.syntax, S::Directive(D::Binding { kind: asm::Binding::Global, names }) if matches!(names.as_slice(), [n] if n == id))
                && matches!(&align.syntax, S::Directive(D::Alignment { kind: asm::AlignmentKind::Align, boundary, fill:None, maximum_skip:None }) if boundary.first == asm::ExprAtom::Integer(2) && boundary.rest.is_empty())
                && matches!(&ty.syntax, S::Directive(D::SymbolType { name, kind: asm::SymbolType::Function }) if name == id)
                && matches!(&label.syntax, S::Label(asm::Label::Named(n)) if n == id)
                && matches!(
                    start.syntax,
                    S::Directive(D::Cfi(asm::Cfi::Start { simple: false }))
                )
                && matches!(end.syntax, S::Directive(D::Cfi(asm::Cfi::End)))
                && matches!(&size.syntax, S::Directive(D::Size { name, .. }) if name == id),
            "changed GNU save boundaries"
        );
        landing = Some((align.required.id, label.required.id));
        bodies.push((id, block, code));
    }
    let (alignment, entry) = landing.context("missing save destination")?;
    let routes = transfers(built, alignment, entry)?;
    let mut out = Selection {
        assembly: ".text\n.option push\n.option rvc\n.option relax\n".into(),
        records: Vec::new(),
    };
    for (i, (id, block, code)) in bodies.into_iter().enumerate() {
        writeln!(
            out.assembly,
            ".globl {id}\n.align 2\n.type {id},@function\n{id}:\n.cfi_startproc"
        )?;
        instructions(&mut out, block, &code, i, &routes[i])?;
        writeln!(out.assembly, ".cfi_endproc\n.size {id},.-{id}")?;
    }
    for (binding, sym, dest, directive) in [
        (asm::Binding::Global, alias, last, ".globl"),
        (asm::Binding::Weak, weak, first, ".weak"),
    ] {
        let id = name(sym)?;
        let target = name(dest)?;
        let bind = records.next().context("missing save alias binding")?;
        let assign = records.next().context("missing save alias")?;
        ensure!(
            matches!(&bind.syntax, S::Directive(D::Binding { kind,names }) if *kind == binding && matches!(names.as_slice(), [n] if n == id))
                && matches!(&assign.syntax, S::Directive(D::Assignment { name, value, equ:false }) if name == id && value.first == asm::ExprAtom::Symbol(target.into()) && value.rest.is_empty()),
            "changed RV64 alias"
        );
        writeln!(out.assembly, "{directive} {id}\n.set {id},{target}")?;
    }
    ensure!(records.next().is_none(), "extra GNU save records");
    out.assembly
        .push_str(".option pop\n.section .note.GNU-stack,\"\",@progbits\n");
    Ok(out)
}
