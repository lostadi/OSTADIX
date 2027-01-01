//! Compare each GNU RV64GC instruction with its selected source operands
//! and reconstructed primitive group. Jump words contain section-relative
//! placeholders. Their relocation targets must also agree independently.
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

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum Instruction {
    Li {
        dst: RegisterView,
        value: i8,
    },
    Store {
        src: RegisterView,
        base: RegisterView,
        offset: u16,
    },
    Jump {
        placeholder: i32,
    },
}

fn register(index: u8, float: bool) -> RegisterView {
    let register = if float {
        PhysicalRegister::RiscvFpr { index }
    } else {
        PhysicalRegister::RiscvGpr { index }
    };
    RegisterView {
        register,
        low_bit: 0,
        bits: 64,
    }
}

fn decode(bytes: &[u8]) -> Result<(Instruction, u32, u8)> {
    let h = u16::from_le_bytes(*bytes.first_chunk().context("truncated compressed word")?);
    if h & 3 != 3 {
        let op = match h & 0xe003 {
            0x4001 => {
                let rd = ((h >> 7) & 31) as u8;
                ensure!(rd != 0, "C.LI hint");
                let value = ((h >> 2) & 31) as i8 - if h & 0x1000 == 0 { 0 } else { 32 };
                Instruction::Li {
                    dst: register(rd, false),
                    value,
                }
            }
            0xe000 | 0xa000 => Instruction::Store {
                src: register(8 + ((h >> 2) & 7) as u8, h & 0x4000 == 0),
                base: register(8 + ((h >> 7) & 7) as u8, false),
                offset: ((h >> 10) & 7) << 3 | ((h >> 5) & 3) << 6,
            },
            0xa001 => {
                // C.J offset [11|4|9:8|10|6|7|3:1|5].
                let d = (h >> 7 & 0x10)
                    | (h >> 1 & 0x300)
                    | (h << 2 & 0x400)
                    | (h >> 1 & 0x40)
                    | (h << 1 & 0x80)
                    | (h >> 2 & 0x0e)
                    | (h << 3 & 0x20);
                Instruction::Jump {
                    placeholder: i32::from(d) - if h & 0x1000 == 0 { 0 } else { 2048 },
                }
            }
            _ => bail!("unsupported GNU compressed save word {h:#x}"),
        };
        return Ok((op, h.into(), 2));
    }
    let w = u32::from_le_bytes(*bytes.first_chunk().context("truncated RV64 save word")?);
    let op = if w & 0xfff == 0x6f {
        // JAL x0. JAL ra would overwrite the incoming return address.
        let d = (w & 0xff000) | ((w >> 9) & 0x800) | ((w >> 20) & 0x7fe);
        Instruction::Jump {
            placeholder: d as i32 - if w >> 31 == 0 { 0 } else { 1 << 20 },
        }
    } else {
        ensure!(matches!(w & 0x707f, 0x3023 | 0x3027), "expected SD or FSD");
        let base = (w >> 15 & 31) as u8;
        let src = (w >> 20 & 31) as u8;
        let offset = ((w >> 20 & 0xfe0) | (w >> 7 & 31)) as u16;
        ensure!(
            offset < 2048 && offset.is_multiple_of(8) && base != 0,
            "unsupported save address"
        );
        // GNU RVC with no option directives. Reject wider synonyms of CS
        // forms. Stack-relative stores are outside this addressing profile.
        ensure!(
            base != 2 && (offset >= 256 || !(8..16).contains(&base) || !(8..16).contains(&src)),
            "unexpected wide or stack-relative GNU store"
        );
        Instruction::Store {
            src: register(src, w & 4 != 0),
            base: register(base, false),
            offset,
        }
    };
    Ok((op, w, 4))
}

fn scalar(i: &MachineInstruction) -> Result<usize> {
    Ok(i.result.context("missing result")?.id)
}

fn operands(
    record: &asm::ParsedRecord,
    op: &Instruction,
    ops: &[MachineInstruction],
) -> Result<bool> {
    use asm::{Address::Riscv, Operand::*, RiscvOpcode::*};
    use MachineOperation::*;
    let asm::Syntax::Instruction {
        opcode: asm::Opcode::Riscv(kind),
        operands,
    } = &record.syntax
    else {
        bail!("expected RV64 source")
    };
    let integer = |e| integer_expression(e).map_err(|e| anyhow::anyhow!(e.reason));
    Ok(match (kind, operands.as_slice(), op, ops) {
        (
            LoadImmediate,
            [Register(rd), Immediate(e) | Expression(e)],
            Instruction::Li { dst, value },
            [constant, write],
        ) => {
            rd == dst
                && integer(e)? == i128::from(*value)
                && matches!(&constant.operation, Constant{little_endian} if little_endian.as_slice()==i64::from(*value).to_le_bytes())
                && write.operation
                    == WriteRegister {
                        view: *dst,
                        value: scalar(constant)?,
                        mode: WriteMode::WholeStorage,
                    }
        }
        (
            StoreDouble | StoreFloatDouble,
            [Register(rs), Address(Riscv {
                base: addr,
                displacement,
            })],
            Instruction::Store { src, base, offset },
            [read, imm, sum, val, store],
        ) => {
            rs == src
                && addr == base
                && integer(displacement)? == i128::from(*offset)
                && matches!(src.register, PhysicalRegister::RiscvFpr { .. })
                    == (*kind == StoreFloatDouble)
                && read.operation == ReadRegister { view: *base }
                && matches!(&imm.operation, Constant{little_endian} if little_endian.as_slice()==u64::from(*offset).to_le_bytes())
                && sum.operation
                    == Binary {
                        kind: BinaryKind::WrappingAdd,
                        lhs: scalar(read)?,
                        rhs: scalar(imm)?,
                    }
                && val.operation == ReadRegister { view: *src }
                && store.operation
                    == Store {
                        address: scalar(sum)?,
                        value: scalar(val)?,
                        alignment: 1,
                    }
        }
        _ => false,
    })
}

pub(super) fn compare(
    bytes: &[u8],
    start: u64,
    records: &[&asm::ParsedRecord],
    block: &MachineBlock,
    jump: Option<(&str, u64, u8)>,
) -> Result<Vec<Row>> {
    let mut cursor = 0;
    let mut groups = block
        .instructions
        .chunk_by(|a, b| a.source_item == b.source_item);
    let mut rows = Vec::with_capacity(records.len());
    for record in records {
        let id = record.required.id;
        let (op, word, width) =
            decode(&bytes[cursor..]).with_context(|| format!("save record {id}"))?;
        let section_offset = start
            .checked_add(u64::try_from(cursor)?)
            .context("text offset overflow")?;
        let primitives = if let Instruction::Jump { placeholder } = op {
            let (name, addend, size) = jump.context("unexpected jump on fallthrough")?;
            let asm::Syntax::Instruction {
                opcode: asm::Opcode::Riscv(asm::RiscvOpcode::Jump),
                operands,
            } = &record.syntax
            else {
                bail!("expected jump source")
            };
            ensure!(
                id == block.terminator.source_item
                    && width == size
                    && section_offset.checked_add_signed(placeholder.into()) == Some(addend)
                    && matches!(operands.as_slice(),[asm::Operand::Expression(e)|asm::Operand::Immediate(e)]
                    if e.rest.is_empty() && matches!(&e.first,asm::ExprAtom::Symbol(s) if s==name)),
                "wrong jump placeholder or target at {id}"
            );
            0
        } else {
            let group = groups.next().context("missing save operations")?;
            ensure!(
                group[0].source_item == id && operands(record, &op, group)?,
                "save source or primitive mismatch at {id}"
            );
            group.len()
        };
        rows.push(Row {
            record: id,
            source_span: record.required.span,
            section_offset,
            width,
            word,
            decoded: op,
            primitives,
        });
        cursor += usize::from(width);
    }
    ensure!(
        cursor == bytes.len()
            && groups.next().is_none()
            && rows
                .last()
                .is_some_and(|r| matches!(r.decoded, Instruction::Jump { .. }) == jump.is_some()),
        "unmatched RV64 save bytes, operations or transfer"
    );
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn all_compressed_save_words() {
        let mut forms = BTreeMap::new();
        for half in [0xa000u16, 0xe000] {
            for rs in 8..16u8 {
                for base in 8..16u8 {
                    for off in (0..256u16).step_by(8) {
                        let bits = half
                            + u16::from(rs - 8) * 4
                            + u16::from(base - 8) * 128
                            + (off / 8 % 8) * 1024
                            + (off / 64) * 32;
                        forms.insert(
                            bits,
                            Instruction::Store {
                                src: register(rs, half == 0xa000),
                                base: register(base, false),
                                offset: off,
                            },
                        );
                    }
                }
            }
        }
        for dst in 1..32u8 {
            for imm in -32..32i8 {
                let bits = 0x4001
                    + u16::from(dst) * 128
                    + u16::from(imm as u8 & 31) * 4
                    + if imm < 0 { 4096 } else { 0 };
                forms.insert(
                    bits,
                    Instruction::Li {
                        dst: register(dst, false),
                        value: imm,
                    },
                );
            }
        }
        for delta in (-2048i32..2048).step_by(2) {
            let mut bits = 0xa001;
            for (i, src) in [5, 1, 2, 3, 7, 6, 10, 8, 9, 4, 11].into_iter().enumerate() {
                bits |= (((delta as u16) >> src) & 1) << (i + 2);
            }
            forms.insert(bits, Instruction::Jump { placeholder: delta });
        }
        assert_eq!(forms.len(), 8128);
        for h in 0..=u16::MAX {
            assert_eq!(
                decode(&h.to_le_bytes()).ok(),
                forms.remove(&h).map(|op| (op, u32::from(h), 2)),
                "{h:#06x}"
            );
        }
    }

    #[test]
    fn wide_save_fields_and_reserved_controls() {
        for float in [true, false] {
            for offset in (0..2048u16).step_by(8) {
                let scale = u32::from(offset);
                let word = if float { 0x3027 } else { 0x3023 }
                    | (18 << 20)
                    | (10 << 15)
                    | ((scale & 31) << 7)
                    | ((scale & 0xfe0) << 20);
                assert_eq!(
                    decode(&word.to_le_bytes()).unwrap(),
                    (
                        Instruction::Store {
                            src: register(18, float),
                            base: register(10, false),
                            offset
                        },
                        word,
                        4
                    )
                );
            }
        }
        for d in [-1048576, -108, -2, 0, 2, 2046, 2048, 4096, 1048574i32] {
            let n = d as u32;
            let word = 0x6f
                | ((n & 0x100000) << 11)
                | ((n & 0x7fe) << 20)
                | ((n & 0x800) << 9)
                | (n & 0xff000);
            assert_eq!(
                decode(&word.to_le_bytes()).unwrap(),
                (Instruction::Jump { placeholder: d }, word, 4)
            );
        }
        for w in [
            0x00152023u32,
            0x00152027,
            0xfe153c23,
            0x001530a3,
            0x00853023,
            0x00853027,
            0x00113023,
            0x00103023,
            0x000000e7,
            0x000000ef,
            0x00003083,
            0x00004001,
        ] {
            assert!(decode(&w.to_le_bytes()).is_err(), "{w:#x}");
        }
        for size in 0..4 {
            assert!(decode(&0x00153023u32.to_le_bytes()[..size]).is_err());
        }
    }
}
