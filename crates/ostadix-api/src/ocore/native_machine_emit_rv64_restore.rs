//! A diagnostic GNU RV64GC/LP64D text selection for one complete saved-context
//! restore. Only called on a freshly reconstructed, verified whole unit. It
//! must never manufacture a MachineAssemblyPlan or discharge a continuation.
use super::{
    native_machine_asm_reader as asm, native_machine_asm_unit::ConstructedUnit,
    native_machine_ir::*, native_machine_unit as unit, Target,
};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Selection {
    pub assembly: String,
    pub records: Vec<SourceItemId>,
}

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

// Consume the actual SSA operands in order, without inventing register
// assignments, silently skipping instructions, or using source text as code.
struct Group<'a> {
    source: SourceItemId,
    ops: std::slice::Iter<'a, MachineInstruction>,
}

impl Group<'_> {
    fn take(&mut self, op: MachineOperation) -> Result<Option<Scalar>> {
        let item = self
            .ops
            .next()
            .context("incomplete RV64 restore operation")?;
        ensure!(
            item.source_item == self.source && item.operation == op,
            "unexpected restore operation at record {}",
            self.source
        );
        Ok(item.result)
    }
    fn value(&mut self, op: MachineOperation, bits: u16) -> Result<usize> {
        let result = self.take(op)?.context("missing restore value")?;
        ensure!(result.bits == bits, "wrong restore value width");
        Ok(result.id)
    }
    fn effect(&mut self, op: MachineOperation) -> Result<()> {
        ensure!(self.take(op)?.is_none(), "unexpected restore result");
        Ok(())
    }
    fn read(&mut self, index: u8) -> Result<usize> {
        self.value(MachineOperation::ReadRegister { view: x(index) }, 64)
    }
    fn write(&mut self, view: RegisterView, value: usize) -> Result<()> {
        self.effect(MachineOperation::WriteRegister {
            view,
            value,
            mode: WriteMode::WholeStorage,
        })
    }
    fn literal(&mut self, n: u64) -> Result<usize> {
        self.value(
            MachineOperation::Constant {
                little_endian: n.to_le_bytes().into(),
            },
            64,
        )
    }
    fn sum(&mut self, lhs: usize, rhs: usize) -> Result<usize> {
        self.value(
            MachineOperation::Binary {
                kind: BinaryKind::WrappingAdd,
                lhs,
                rhs,
            },
            64,
        )
    }
}

fn instructions(
    block: &MachineBlock,
    records: &[asm::ParsedRecord],
    edge: &unit::Rv64Continuation,
) -> Result<String> {
    use MachineOperation::*;
    let mut text = String::new();
    let mut ops = block.instructions.as_slice();
    let mut groups = records.iter();
    // The separately verified state chain is kept in its original order,
    // including restoration of SP before any floating-register load.
    let mut group = |count| -> Result<Group<'_>> {
        let source = groups
            .next()
            .context("missing restore instruction")?
            .required
            .id;
        let (head, rest) = ops
            .split_at_checked(count)
            .context("missing restore operands")?;
        ops = rest;
        Ok(Group {
            source,
            ops: head.iter(),
        })
    };
    let mut stack = None;
    let saved = [8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
    let gpr = [1].into_iter().chain(saved).chain([2]).map(|r| (r, false));
    let fpr = saved.into_iter().map(|r| (r, true));
    for (slot, (index, floating)) in gpr.chain(fpr).enumerate() {
        let mut g = group(5)?;
        let base = g.read(10)?;
        let displacement = slot as u64 * 8;
        let offset = g.literal(displacement)?;
        let address = g.sum(base, offset)?;
        let value = g.value(
            Load {
                address,
                alignment: 1,
            },
            64,
        )?;
        let load = if floating {
            g.write(view(PhysicalRegister::RiscvFpr { index }), value)?;
            "fld f"
        } else {
            if index == 2 {
                g.effect(RestoreRv64Stack { value })?;
                stack = Some((g.source, value));
            } else {
                g.write(x(index), value)?;
            }
            "ld x"
        };
        text.push_str(&format!("{load}{index},{displacement}(x10)\n"));
    }
    let mut g = group(5)?;
    let lhs = g.read(11)?;
    let rhs = g.literal(0)?;
    let predicate = g.value(
        Compare {
            kind: CompareKind::Equal,
            lhs,
            rhs,
        },
        1,
    )?;
    let zero = g.value(
        Cast {
            kind: ExtensionKind::ZeroExtend,
            value: predicate,
        },
        64,
    )?;
    g.write(x(10), zero)?;
    text.push_str("sltiu x10,x11,1\n");

    let mut g = group(4)?;
    let lhs = g.read(10)?;
    let rhs = g.read(11)?;
    let value = g.sum(lhs, rhs)?;
    g.write(x(10), value)?;
    text.push_str("add x10,x10,x11\n");

    let mut g = group(5)?;
    let ra = g.read(1)?;
    let zero = g.literal(0)?;
    let lhs = g.sum(ra, zero)?;
    let rhs = g.literal(!1)?;
    let pc = g.value(
        Binary {
            kind: BinaryKind::And,
            lhs,
            rhs,
        },
        64,
    )?;
    ensure!(
        ops.is_empty()
            && groups.next().is_none()
            && stack == Some((edge.stack_load, edge.stack_pointer))
            && edge.program_counter == pc
            && edge.transfer == g.source
            && block.terminator.source_item == g.source
            && block.terminator.control
                == MachineControl::RestoreContext {
                    stack_pointer: edge.stack_pointer,
                    program_counter: pc
                },
        "restore edge or instruction coverage differs"
    );
    text.push_str("jalr x0,0(x1)\n");
    Ok(text)
}

pub(super) fn select(built: &ConstructedUnit, target: Target) -> Result<Selection> {
    use asm::{Directive as D, Syntax as S};
    let d = &built.unit.declarations;
    let ([body], [symbol], [section], [alignment], [pending], [file]) = (
        built.unit.bodies.as_slice(),
        d.symbols.as_slice(),
        d.sections.as_slice(),
        d.alignments.as_slice(),
        built.report.unresolved_rv64_continuations.as_slice(),
        built.unit.source.files.as_slice(),
    ) else {
        bail!("expected one complete RV64 definition and one unresolved continuation")
    };
    let c = &body.contract;
    let [block] = c.blocks.as_slice() else {
        bail!("expected one restore block")
    };
    let name = &c.symbol;
    ensure!(
        target == Target::Riscv64UnknownNone
            && built.unit.format == unit::GNU_ELF_UNIT_FORMAT
            && c.format == RV64_RESTORE_FORMAT
            && built.unit.profile
                == MachineProfile {
                    architecture: Architecture::Rv64,
                    abi: MachineAbi::RiscvLp64d,
                    address_bits: 64,
                    byte_order: ByteOrder::Little,
                    entry_stack_alignment: 16,
                    entry_stack_remainder: 0,
                    features: vec![StateFeature::UserRegisterBits],
                    cfi: CfiPolicy::Required
                }
            && c.interface.entry
                == EntryInterface {
                    policy: EntryPolicy::NoImplicitFrameOrScratch,
                    initialized: vec![view(PhysicalRegister::RiscvPc), x(1), x(2), x(10), x(11)],
                    memory: MemoryInterface::OrderedProcessData
                }
            && block.parameters.is_empty()
            && pending.body == body.id
            && built
                .report
                .structural_coverage_relative_to_selected_inventory
            && !built.report.ordinary_native_admission
            && !built.report.provider_qualified,
        "expected a structurally verified, unresolved LP64D V10 restore"
    );
    // Only inert ASCII identifiers may reach the output. The ABI pattern, not
    // the upstream symbol spelling, selects the restore sequence.
    ensure!(
        !name.is_empty()
            && !name.as_bytes()[0].is_ascii_digit()
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && symbol.name
                == unit::SymbolName::Named {
                    value: name.clone()
                }
            && body.symbol == symbol.id
            && symbol.binding == unit::SymbolBinding::Global
            && symbol.visibility == unit::SymbolVisibility::Default
            && symbol.kind == unit::SymbolKind::Function
            && symbol.definition
                == unit::SymbolDefinition::Body {
                    section: section.id,
                    body: body.id
                }
            && section.name == ".text"
            && section.flags == b"ax"
            && section.kind == unit::SectionKind::ProgramBits
            && section.alignment == 4
            && section.byte_size.is_none()
            && alignment.section == section.id
            && alignment.boundary == 4
            && alignment.fill.is_none()
            && alignment.maximum_skip.is_none()
            && alignment.layout.is_none()
            && d.initializers.is_empty()
            && d.relocations.is_empty()
            && d.external_obligations.is_empty(),
        "unsupported GNU restore definition or layout"
    );
    let records = &built.parsed.records;
    ensure!(
        file.identity == built.inputs.configured
            && records.iter().all(|r| r.required.origins
                == [OriginalSpan {
                    file: file.id,
                    span: r.required.span
                }]),
        "expected configured identity spans throughout the restore"
    );
    let first = records
        .iter()
        .take_while(|r| matches!(r.syntax, S::PreprocessorMarker { .. }))
        .count();
    let [bind, align, ty, label, start, code @ .., end, size] = &records[first..] else {
        bail!("expected a delimited GNU restore body")
    };
    ensure!(
        matches!(
            bind.syntax,
            S::Directive(D::Binding {
                kind: asm::Binding::Global,
                ..
            })
        ) && matches!(
            align.syntax,
            S::Directive(D::Alignment {
                kind: asm::AlignmentKind::Align,
                ..
            })
        ) && matches!(
            ty.syntax,
            S::Directive(D::SymbolType {
                kind: asm::SymbolType::Function,
                ..
            })
        ) && matches!(&label.syntax, S::Label(asm::Label::Named(n)) if n == name)
            && block.source_label == Some(label.required.id)
            && matches!(
                start.syntax,
                S::Directive(D::Cfi(asm::Cfi::Start { simple: false }))
            )
            && code
                .iter()
                .all(|r| r.required.kind == asm::SyntaxKind::Instruction)
            && matches!(end.syntax, S::Directive(D::Cfi(asm::Cfi::End)))
            && matches!(size.syntax, S::Directive(D::Size { .. }))
            && symbol.size
                == unit::SymbolSize::Difference {
                    start: unit::SizeAnchor::Symbol { symbol: symbol.id },
                    end: unit::SizeAnchor::CurrentLocation {
                        record: size.required.id,
                        section: section.id
                    },
                    addend: 0
                },
        "restore requires exact GNU and CFI boundaries"
    );
    let selected = instructions(block, code, pending)?;
    let assembly = format!(".text\n.option push\n.option rvc\n.option norelax\n.balign 4\n.globl {name}\n.type {name},@function\n{name}:\n.cfi_startproc\n{selected}.cfi_endproc\n.size {name},.-{name}\n.option pop\n.section .note.GNU-stack,\"\",@progbits\n");
    Ok(Selection {
        assembly,
        records: code.iter().map(|r| r.required.id).collect(),
    })
}
