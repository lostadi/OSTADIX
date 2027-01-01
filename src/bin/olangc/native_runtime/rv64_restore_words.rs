//! Exact one-source-instruction to one-object-word comparison. No assembler,
//! linker relaxation, location inference or substitution for unknown forms.
use super::*;
use o_lang::ocore::{native_machine_ir::*, native_machine_lift::integer_expression};

#[derive(Debug, Serialize)]
pub(super) struct Row {
    record: u64,
    source_span: SourceSpan,
    section_offset: u64,
    width: u8,
    word: u32,
    decoded: Instruction,
    primitives: usize,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum Instruction {
    Load {
        dst: RegisterView,
        base: RegisterView,
        displacement: u16,
    },
    Seqz {
        dst: RegisterView,
        src: RegisterView,
    },
    Add {
        dst: RegisterView,
        lhs: RegisterView,
        rhs: RegisterView,
    },
    Ret,
}

fn reg(index: u8, float: bool) -> RegisterView {
    let register = if float {
        PhysicalRegister::RiscvFpr { index }
    } else {
        PhysicalRegister::RiscvGpr { index }
    };
    RegisterView {
        register,
        bits: 64,
        low_bit: 0,
    }
}

fn decode(bytes: &[u8]) -> Result<(Instruction, u32, u8)> {
    let half = u16::from_le_bytes(*bytes.first_chunk().context("missing RV64 halfword")?);
    if half & 3 != 3 {
        let op = match half & 0xe003 {
            // C.LD or C.FLD. CL encodes both compressed registers as x/f8..15
            // and splits the unsigned displacement into [5:3] and [7:6].
            0x6000 | 0x2000 => Instruction::Load {
                dst: reg(8 + ((half >> 2) & 7) as u8, half & 0x4000 == 0),
                base: reg(8 + ((half >> 7) & 7) as u8, false),
                displacement: ((half >> 10) & 7) << 3 | ((half >> 5) & 3) << 6,
            },
            _ if half == 0x8082 => Instruction::Ret, // C.JR x1
            _ if half & 0xf003 == 0x9002 => {
                let rd = ((half >> 7) & 31) as u8;
                let rs2 = ((half >> 2) & 31) as u8;
                ensure!(
                    rd != 0 && rs2 != 0,
                    "expected C.ADD, not hint, C.JALR or C.EBREAK"
                );
                Instruction::Add {
                    dst: reg(rd, false),
                    lhs: reg(rd, false),
                    rhs: reg(rs2, false),
                }
            }
            _ => bail!("unsupported compressed RV64 word {half:#06x}"),
        };
        return Ok((op, half.into(), 2));
    }
    let word = u32::from_le_bytes(*bytes.first_chunk().context("truncated RV64 word")?);
    let rd = ((word >> 7) & 31) as u8;
    let rs1 = ((word >> 15) & 31) as u8;
    let base = reg(rs1, false);
    let op = match word & 0x707f {
        0x3003 | 0x3007 => {
            let displacement = (word >> 20) as u16;
            ensure!(
                displacement <= 2047 && displacement.is_multiple_of(8),
                "expected an aligned nonnegative save slot"
            );
            // The selected GNU profile enables RVC and permits no .option.
            // Do not accept a widened alias of the requested CL form.
            ensure!(
                displacement >= 256 || !(8..16).contains(&rs1) || !(8..16).contains(&rd),
                "expected compressed load for this slot and register pair"
            );
            Instruction::Load {
                dst: reg(rd, word & 4 != 0),
                base,
                displacement,
            }
        }
        0x3013 if word >> 20 == 1 => Instruction::Seqz {
            dst: reg(rd, false),
            src: base,
        }, // SLTIU rd,rs,1
        _ => bail!("unsupported RV64 restore word {word:#010x}"),
    };
    Ok((op, word, 4))
}

fn source(record: &asm::ParsedRecord) -> Result<Instruction> {
    use asm::{Address, Opcode, Operand, RiscvOpcode::*};
    let asm::Syntax::Instruction {
        opcode: Opcode::Riscv(op),
        operands,
    } = &record.syntax
    else {
        bail!("expected RV64 instruction inside the CFI region")
    };
    Ok(match (op, operands.as_slice()) {
        (
            LoadDouble | LoadFloatDouble,
            [Operand::Register(dst), Operand::Address(Address::Riscv { base, displacement })],
        ) => {
            let float = matches!(dst.register, PhysicalRegister::RiscvFpr { .. });
            ensure!(float == (*op == LoadFloatDouble), "load bank mismatch");
            let offset = integer_expression(displacement).map_err(|e| anyhow::anyhow!(e.reason))?;
            Instruction::Load {
                dst: *dst,
                base: *base,
                displacement: u16::try_from(offset)?,
            }
        }
        (SetEqualZero, [Operand::Register(dst), Operand::Register(src)]) => Instruction::Seqz {
            dst: *dst,
            src: *src,
        },
        (Add, [Operand::Register(dst), Operand::Register(lhs), Operand::Register(rhs)]) => {
            Instruction::Add {
                dst: *dst,
                lhs: *lhs,
                rhs: *rhs,
            }
        }
        (Return, []) => Instruction::Ret,
        _ => bail!("unsupported restore source operation {op:?}"),
    })
}

fn value(i: &MachineInstruction) -> Result<usize> {
    Ok(i.result.context("missing primitive result")?.id)
}

fn writes(i: &MachineInstruction, dst: RegisterView, v: usize) -> bool {
    if dst == reg(2, false) {
        return i.operation == MachineOperation::RestoreRv64Stack { value: v };
    }
    i.operation
        == MachineOperation::WriteRegister {
            view: dst,
            value: v,
            mode: WriteMode::WholeStorage,
        }
}

// The V10 verifier checks load and terminal JALR wiring, slot disjointness,
// stack installation and the complete restored register set. Tie its actual
// per-record operands to the object, including the result computation, where
// V10 by itself allows more general integer expressions.
fn primitives(
    op: &Instruction,
    group: &[MachineInstruction],
    terminator: &MachineTerminator,
) -> Result<bool> {
    use MachineOperation::*;
    Ok(match (op, group) {
        (
            Instruction::Load {
                dst,
                base,
                displacement,
            },
            [read, offset, _, load, write],
        ) => {
            read.operation == ReadRegister { view: *base }
                && matches!(&offset.operation, Constant{little_endian} if little_endian.as_slice()==u64::from(*displacement).to_le_bytes())
                && writes(write, *dst, value(load)?)
        }
        (Instruction::Seqz { dst, src }, [read, zero, compare, extend, write]) => {
            read.operation == ReadRegister { view: *src }
                && matches!(&zero.operation,Constant{little_endian} if little_endian.as_slice()==[0;8])
                && compare.operation
                    == Compare {
                        kind: CompareKind::Equal,
                        lhs: value(read)?,
                        rhs: value(zero)?,
                    }
                && extend.operation
                    == Cast {
                        kind: ExtensionKind::ZeroExtend,
                        value: value(compare)?,
                    }
                && writes(write, *dst, value(extend)?)
        }
        (Instruction::Add { dst, lhs, rhs }, [a, b, sum, write]) => {
            a.operation == ReadRegister { view: *lhs }
                && b.operation == ReadRegister { view: *rhs }
                && sum.operation
                    == Binary {
                        kind: BinaryKind::WrappingAdd,
                        lhs: value(a)?,
                        rhs: value(b)?,
                    }
                && writes(write, *dst, value(sum)?)
        }
        (Instruction::Ret, [read, _, _, _, target]) => {
            terminator.source_item == read.source_item
                && read.operation
                    == ReadRegister {
                        view: reg(1, false),
                    }
                && matches!(terminator.control,MachineControl::RestoreContext{program_counter,..} if program_counter==value(target)?)
        }
        _ => false,
    })
}

pub(super) fn compare(
    bytes: &[u8],
    start: u64,
    records: &[asm::ParsedRecord],
    block: &MachineBlock,
) -> Result<Vec<Row>> {
    let mut groups = block
        .instructions
        .chunk_by(|a, b| a.source_item == b.source_item);
    let mut cursor = 0usize;
    let mut rows = Vec::with_capacity(records.len());
    for record in records {
        let id = record.required.id;
        let (decoded, word, width) = decode(&bytes[cursor..])
            .with_context(|| format!("record {id} at function byte {cursor}"))?;
        ensure!(
            source(record)? == decoded,
            "RV64 instruction differs at record {id}, function byte {cursor}"
        );
        let group = groups.next().context("missing V10 instructions")?;
        ensure!(
            group[0].source_item == id && primitives(&decoded, group, &block.terminator)?,
            "V10 primitives differ at record {id}"
        );
        rows.push(Row {
            record: id,
            source_span: record.required.span,
            section_offset: start
                .checked_add(u64::try_from(cursor)?)
                .context("text range overflow")?,
            width,
            word,
            decoded,
            primitives: group.len(),
        });
        cursor += usize::from(width);
    }
    ensure!(
        cursor == bytes.len() && groups.next().is_none(),
        "unmatched bytes or V10 operations"
    );
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    #[test]
    fn compressed_forms_cover_the_selected_fields_exactly() {
        let mut forms = BTreeMap::new();
        for float in [false, true] {
            for d in 8..16u8 {
                for b in 8..16u8 {
                    for off in (0..256u16).step_by(8) {
                        let code = if float { 0x2000 } else { 0x6000 };
                        let bits = code
                            + u16::from(d - 8) * 4
                            + u16::from(b - 8) * 128
                            + ((off / 8) % 8) * 1024
                            + (off / 64) * 32;
                        forms.insert(
                            bits,
                            Instruction::Load {
                                dst: reg(d, float),
                                base: reg(b, false),
                                displacement: off,
                            },
                        );
                    }
                }
            }
        }
        for d in 1..32u8 {
            for r in 1..32u8 {
                let bits = 0x9002 + u16::from(d) * 128 + u16::from(r) * 4;
                forms.insert(
                    bits,
                    Instruction::Add {
                        dst: reg(d, false),
                        lhs: reg(d, false),
                        rhs: reg(r, false),
                    },
                );
            }
        }
        forms.insert(0x8082, Instruction::Ret);
        assert_eq!(forms.len(), 5058);
        for half in 0..=u16::MAX {
            let found = decode(&half.to_le_bytes()).ok();
            let expected = forms.remove(&half).map(|op| (op, u32::from(half), 2));
            assert_eq!(found, expected, "{half:#06x}");
        }
    }

    #[test]
    fn word_fields_require_selected_width_and_complete_bytes() {
        let ra = reg(1, false);
        let a0 = reg(10, false);
        assert_eq!(
            decode(&0x00053083u32.to_le_bytes()).unwrap(),
            (
                Instruction::Load {
                    dst: ra,
                    base: a0,
                    displacement: 0
                },
                0x00053083,
                4
            )
        );
        assert_eq!(
            decode(&0x08053907u32.to_le_bytes()).unwrap(),
            (
                Instruction::Load {
                    dst: reg(18, true),
                    base: a0,
                    displacement: 128
                },
                0x08053907,
                4
            )
        );
        assert_eq!(
            decode(&0x0015b513u32.to_le_bytes()).unwrap(),
            (
                Instruction::Seqz {
                    dst: a0,
                    src: reg(11, false)
                },
                0x0015b513,
                4
            )
        );
        // LW, FLW, negative, misaligned or widened load, SLTI,
        // different SLTIU immediate, C.JALR,
        // EBREAK and the wider ADD/JALR encodings are outside this comparison.
        for bits in [
            0x00052083u32,
            0x08052907,
            0xff853083,
            0x00153083,
            0x00853403,
            0x07053407,
            0x0015a513,
            0x0025b513,
            0x9082,
            0x9002,
            0x00b50533,
            0x00008067,
        ] {
            assert!(decode(&bits.to_le_bytes()).is_err(), "{bits:#010x}");
        }
        for n in 0..4 {
            assert!(decode(&0x00053083u32.to_le_bytes()[..n]).is_err());
        }
    }
}
