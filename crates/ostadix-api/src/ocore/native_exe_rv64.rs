//! RV64 instruction encoder for `--emit exe`.
//!
//! Encodes the RV64IMA instructions that codegen_riscv64 emits for user-mode
//! code. Any other instruction or operand form is an explicit error: nothing
//! falls back to an external assembler, and a value that does not fit its
//! field is refused rather than truncated. Every instruction takes its 32-bit
//! form, so the result also runs where the compressed extension is missing.

use super::assembly::Instruction;
use super::assembly_riscv64::Operand::{Imm, Mem, Name, R};
use super::assembly_riscv64::{unsupported, Operand, Operation, Ordering, Reg, Riscv64, Width};
use super::assembly_riscv64::{A0, A7, RA, SP, ZERO};
use super::native_exe_common::{Fixup, FixupKind, Machine, Returned};
use super::native_exe_elf as elf;

const LOAD: u32 = 0x03;
const STORE: u32 = 0x23;
const OP: u32 = 0x33;
const OP_32: u32 = 0x3B;
const OP_IMM: u32 = 0x13;
const OP_IMM_32: u32 = 0x1B;
const AUIPC: u32 = 0x17;
const LUI: u32 = 0x37;
const JALR: u32 = 0x67;
const JAL: u32 = 0x6F;

/// `value` as a signed 12-bit immediate in the top of an instruction word.
fn imm12(value: i128) -> Option<u32> {
    (-2048..2048)
        .contains(&value)
        .then_some((value as u32) << 20)
}

fn r_type(funct7: u32, funct3: u32, opcode: u32, d: Reg, a: Reg, b: Reg) -> u32 {
    let sources = funct7 << 25 | b.code << 20 | a.code << 15;
    sources | funct3 << 12 | d.code << 7 | opcode
}

fn i_type(opcode: u32, funct3: u32, d: Reg, a: Reg, value: i128) -> Option<u32> {
    Some(imm12(value)? | a.code << 15 | funct3 << 12 | d.code << 7 | opcode)
}

/// `lr`, `sc` and `amo` instructions: everything above their registers.
fn atomic(operation: u32, width: Width, ordering: Ordering) -> u32 {
    let width = match width {
        Width::W => 2,
        Width::D => 3,
    };
    let ordering = match ordering {
        Ordering::Relaxed => 0,
        Ordering::Release => 1,
        Ordering::Acquire => 2,
        Ordering::Both => 3,
    };
    operation << 27 | ordering << 25 | width << 12 | 0x2F
}

/// The words of one instruction, and what they refer to.
struct Words<'a> {
    bytes: &'a mut Vec<u8>,
    fixups: &'a mut Vec<Fixup>,
}

impl Words<'_> {
    fn push(&mut self, word: u32) {
        self.bytes.extend_from_slice(&word.to_le_bytes());
    }

    /// Push an instruction whose distance to a symbol is filled in later.
    fn refer(&mut self, word: u32, kind: FixupKind) {
        let at = self.bytes.len();
        self.fixups.push(Fixup { at, kind });
        self.push(word);
    }

    /// Reach `symbol` from anywhere: `auipc scratch` and the instruction that
    /// adds the low half of the distance to it.
    fn pair(&mut self, scratch: Reg, low: u32, symbol: &str) {
        let at = self.bytes.len();
        let high = FixupKind::RvAuipcPcRel(symbol.to_string());
        self.refer(scratch.code << 7 | AUIPC, high);
        let low_half = FixupKind::RvLo12PcRel(symbol.to_string(), at);
        self.refer(low | scratch.code << 15, low_half);
    }

    /// Build a constant from its high part down, twelve bits at a time.
    fn constant(&mut self, d: Reg, value: i64) -> Option<()> {
        let low = value << 52 >> 52;
        if let Ok(value) = i32::try_from(value) {
            let high = value.wrapping_add(0x800) as u32 & 0xFFFF_F000;
            if high == 0 {
                self.push(i_type(OP_IMM, 0, d, ZERO, low.into())?);
                return Some(());
            }
            self.push(high | d.code << 7 | LUI);
            // addiw, because lui sign-extends and the sum must wrap in 32 bits.
            if low != 0 {
                self.push(i_type(OP_IMM_32, 0, d, d, low.into())?);
            }
            return Some(());
        }
        let high = value.wrapping_sub(low);
        let zeros = high.trailing_zeros();
        self.constant(d, high >> zeros)?;
        self.push(i_type(OP_IMM, 1, d, d, zeros.into())?);
        if low != 0 {
            self.push(i_type(OP_IMM, 0, d, d, low.into())?);
        }
        Some(())
    }

    /// Compare `a` with `b` and branch. In the far form the opposite branch
    /// skips a jump that reaches further.
    fn branch(&mut self, funct3: u32, a: Reg, b: Reg, target: &str, long: bool) {
        let compare = |funct3: u32| b.code << 20 | a.code << 15 | funct3 << 12 | 0x63;
        let target = target.to_string();
        if long {
            self.push(compare(funct3 ^ 1) | 8 << 7);
            self.refer(JAL, FixupKind::RvJal(target));
        } else {
            self.refer(compare(funct3), FixupKind::RvBranch(target));
        }
    }

    fn encode(&mut self, operation: Operation, operands: &[Operand], long: bool) -> Option<()> {
        let word = match (format(operation), operands) {
            (Format::Registers(funct7, funct3, opcode), [R(d), R(a), R(b)]) => {
                r_type(funct7, funct3, opcode, *d, *a, *b)
            }
            (Format::FromZero(funct7, funct3), [R(d), R(b)]) => {
                r_type(funct7, funct3, OP, *d, ZERO, *b)
            }
            (Format::Immediate(funct3, opcode), [R(d), R(a), Imm(value)]) => {
                i_type(opcode, funct3, *d, *a, *value)?
            }
            (Format::Shift(funct3, kind), [R(d), R(a), Imm(count @ 0..=63)]) => {
                i_type(OP_IMM, funct3, *d, *a, kind | count)?
            }
            (Format::Copy(funct3, value), [R(d), R(a)]) => i_type(OP_IMM, funct3, *d, *a, value)?,
            (Format::Load(funct3), [R(d), Mem(from)]) => {
                i_type(LOAD, funct3, *d, from.base, from.offset.unwrap_or(0))?
            }
            (Format::Store(funct3), [R(source), Mem(to)]) => {
                let offset = imm12(to.offset.unwrap_or(0))? >> 20;
                let split = (offset >> 5) << 25 | (offset & 31) << 7;
                split | source.code << 20 | to.base.code << 15 | funct3 << 12 | STORE
            }
            (Format::Atomic(fields), [R(d), R(source), Mem(at)]) if at.offset.unwrap_or(0) == 0 => {
                fields | source.code << 20 | at.base.code << 15 | d.code << 7
            }
            (Format::Reserve(fields), [R(d), Mem(at)]) if at.offset.unwrap_or(0) == 0 => {
                fields | at.base.code << 15 | d.code << 7
            }
            (Format::Branch(funct3), [R(a), R(b), Name(target)]) => {
                self.branch(funct3, *a, *b, target, long);
                return Some(());
            }
            (Format::BranchZero(funct3), [R(a), Name(target)]) => {
                self.branch(funct3, *a, ZERO, target, long);
                return Some(());
            }
            (Format::Word(word), []) => word,
            (Format::Other, _) => return self.other(operation, operands, long),
            _ => return None,
        };
        self.push(word);
        Some(())
    }

    fn other(&mut self, operation: Operation, operands: &[Operand], long: bool) -> Option<()> {
        match (operation, operands) {
            (Operation::J, [Name(target)]) => self.refer(JAL, FixupKind::RvJal(target.clone())),
            // This may use `scratch` to reach further than `j`.
            (Operation::Jump, [Name(target), R(scratch)]) if long => {
                self.pair(*scratch, JALR, target);
            }
            (Operation::Jump, [Name(target), R(_)]) => {
                self.refer(JAL, FixupKind::RvJump(target.clone()));
            }
            (Operation::Call, [Name(target)]) => self.pair(RA, RA.code << 7 | JALR, target),
            (Operation::Lla, [R(d), Name(symbol)]) => {
                self.pair(*d, d.code << 7 | OP_IMM, symbol);
            }
            (Operation::Li, [R(d), Imm(value)]) => self.constant(*d, *value as i64)?,
            (Operation::Jalr, [R(d), Mem(to)]) => {
                self.push(i_type(JALR, 0, *d, to.base, to.offset.unwrap_or(0))?);
            }
            (Operation::Fence, [Name(before), Name(after)]) if before == "rw" && after == "rw" => {
                self.push(0x0330_000F);
            }
            _ => return None,
        }
        Some(())
    }
}

/// How an operation is encoded, and which operands it takes.
enum Format {
    /// `d, a, b`: funct7, funct3 and opcode.
    Registers(u32, u32, u32),
    /// `d, b`, where the first source is zero: funct7 and funct3.
    FromZero(u32, u32),
    /// `d, a, value`: funct3 and opcode.
    Immediate(u32, u32),
    /// `d, a, count`: funct3 and what tells an arithmetic shift.
    Shift(u32, i128),
    /// `d, a`: funct3 and the value.
    Copy(u32, i128),
    /// `d, offset(a)`
    Load(u32),
    /// `source, offset(a)`
    Store(u32),
    /// `d, source, (a)`
    Atomic(u32),
    /// `d, (a)`
    Reserve(u32),
    /// `a, b, target`
    Branch(u32),
    /// `a, target`
    BranchZero(u32),
    /// No operands.
    Word(u32),
    Other,
    /// Not in a process.
    Privileged,
}

fn format(operation: Operation) -> Format {
    use Operation::*;
    match operation {
        Add => Format::Registers(0, 0, OP),
        Addw => Format::Registers(0, 0, OP_32),
        Sub => Format::Registers(0x20, 0, OP),
        Subw => Format::Registers(0x20, 0, OP_32),
        Sll => Format::Registers(0, 1, OP),
        Sllw => Format::Registers(0, 1, OP_32),
        Srl => Format::Registers(0, 5, OP),
        Srlw => Format::Registers(0, 5, OP_32),
        Sra => Format::Registers(0x20, 5, OP),
        Sraw => Format::Registers(0x20, 5, OP_32),
        Slt => Format::Registers(0, 2, OP),
        Sltu => Format::Registers(0, 3, OP),
        Xor => Format::Registers(0, 4, OP),
        Or => Format::Registers(0, 6, OP),
        And => Format::Registers(0, 7, OP),
        Mul => Format::Registers(1, 0, OP),
        Mulw => Format::Registers(1, 0, OP_32),
        Mulhu => Format::Registers(1, 3, OP),
        Div => Format::Registers(1, 4, OP),
        Divw => Format::Registers(1, 4, OP_32),
        Divu => Format::Registers(1, 5, OP),
        Divuw => Format::Registers(1, 5, OP_32),
        Rem => Format::Registers(1, 6, OP),
        Remw => Format::Registers(1, 6, OP_32),
        Remu => Format::Registers(1, 7, OP),
        Remuw => Format::Registers(1, 7, OP_32),
        Neg => Format::FromZero(0x20, 0),
        Snez => Format::FromZero(0, 3),
        Addi => Format::Immediate(0, OP_IMM),
        Addiw => Format::Immediate(0, OP_IMM_32),
        Xori => Format::Immediate(4, OP_IMM),
        Ori => Format::Immediate(6, OP_IMM),
        Andi => Format::Immediate(7, OP_IMM),
        Slli => Format::Shift(1, 0),
        Srli => Format::Shift(5, 0),
        Srai => Format::Shift(5, 0x400),
        Mv => Format::Copy(0, 0),
        Not => Format::Copy(4, -1),
        Seqz => Format::Copy(3, 1),
        Lb => Format::Load(0),
        Lh => Format::Load(1),
        Lw => Format::Load(2),
        Ld => Format::Load(3),
        Lbu => Format::Load(4),
        Lhu => Format::Load(5),
        Lwu => Format::Load(6),
        Sb => Format::Store(0),
        Sh => Format::Store(1),
        Sw => Format::Store(2),
        Sd => Format::Store(3),
        Amoadd(width, ordering) => Format::Atomic(atomic(0, width, ordering)),
        Amoswap(width, ordering) => Format::Atomic(atomic(1, width, ordering)),
        Lr(width, ordering) => Format::Reserve(atomic(2, width, ordering)),
        Sc(width, ordering) => Format::Atomic(atomic(3, width, ordering)),
        Beq => Format::Branch(0),
        Bne => Format::Branch(1),
        Blt => Format::Branch(4),
        Bge => Format::Branch(5),
        Bltu => Format::Branch(6),
        Bgeu => Format::Branch(7),
        Beqz => Format::BranchZero(0),
        Bnez => Format::BranchZero(1),
        Bltz => Format::BranchZero(4),
        Bgez => Format::BranchZero(5),
        Nop => Format::Word(OP_IMM),
        Ret => Format::Word(RA.code << 15 | JALR),
        Ecall => Format::Word(0x0000_0073),
        Unimp => Format::Word(0xC000_1073),
        J | Jump | Call | Jalr | Li | Lla | Fence => Format::Other,
        Csrsi | Csrci | SfenceVma | Wfi => Format::Privileged,
    }
}

impl Machine for Riscv64 {
    const ELF_MACHINE: u16 = elf::EM_RISCV;
    const PAGE: u64 = 0x1000;
    const NOP: &'static [u8] = &[0x13, 0, 0, 0];

    fn process_entry(takes_stack: bool, returned: Returned) -> Vec<Instruction<Self>> {
        use Operation::{Call, Ecall, Li, Mv, Unimp};
        let mut code = Vec::new();
        if takes_stack {
            code.push(Instruction::new(Mv, [A0, SP]));
        }
        code.push(Instruction::new(Call, ["_start"]));
        match returned {
            Returned::Never => return code,
            Returned::Nothing => code.push(Instruction::new(Li, (A0, 0))),
            // A result already is where the system call takes its argument.
            Returned::Status => {}
        }
        // exit_group, as libc uses: it ends every thread.
        code.push(Instruction::new(Li, (A7, 94)));
        code.push(Instruction::new(Ecall, ()));
        code.push(Instruction::new(Unimp, ()));
        code
    }

    fn encode(
        instruction: &Instruction<Self>,
        long: bool,
        bytes: &mut Vec<u8>,
        fixups: &mut Vec<Fixup>,
    ) -> Result<(), String> {
        Words { bytes, fixups }
            .encode(instruction.operation, &instruction.operands, long)
            .ok_or_else(|| unsupported(instruction))
    }
}

#[cfg(test)]
mod tests {
    use super::super::assembly::Isa as _;
    use super::*;

    fn encoded(text: &str, long: bool) -> Result<(Vec<u32>, Vec<Fixup>), String> {
        let (mut bytes, mut fixups) = (Vec::new(), Vec::new());
        let instruction = Riscv64::parse(text)?;
        // What it prints as means the same.
        assert_eq!(
            Riscv64::parse(&instruction.to_string()),
            Ok(instruction.clone())
        );
        Riscv64::encode(&instruction, long, &mut bytes, &mut fixups)?;
        let words = bytes.chunks(4);
        let words = words.map(|word| u32::from_le_bytes(word.try_into().unwrap()));
        Ok((words.collect(), fixups))
    }

    /// Expected words come from GNU as 2.42 without compression, not from this
    /// encoder.
    #[test]
    fn matches_gnu_as() {
        for (text, expected) in [
            ("add t0, t0, t1", 0x0062_82B3),
            ("sub t0, t0, t1", 0x4062_82B3),
            ("sll t0, t0, t1", 0x0062_92B3),
            ("slt t0, t0, t1", 0x0062_A2B3),
            ("sltu t0, t0, t1", 0x0062_B2B3),
            ("xor t0, t0, t1", 0x0062_C2B3),
            ("srl t0, t0, t1", 0x0062_D2B3),
            ("sra t0, t0, t1", 0x4062_D2B3),
            ("or t0, t0, t4", 0x01D2_E2B3),
            ("and t0, t0, t4", 0x01D2_F2B3),
            ("mul t0, t0, t1", 0x0262_82B3),
            ("mulhu t0, a1, a3", 0x02D5_B2B3),
            ("div t0, t0, t1", 0x0262_C2B3),
            ("divu t0, t0, t1", 0x0262_D2B3),
            ("rem t0, t0, t1", 0x0262_E2B3),
            ("remu t0, t0, t1", 0x0262_F2B3),
            ("addw t0, t0, t1", 0x0062_82BB),
            // The same registers have numbers as well.
            ("add x10, x11, x31", 0x01F5_8533),
            ("ld x1, -8(x2)", 0xFF81_3083),
            ("sraw t0, t0, t1", 0x4062_D2BB),
            ("remuw t0, t0, t1", 0x0262_F2BB),
            ("addi sp, sp, -112", 0xF901_0113),
            ("addi t6, s11, 2047", 0x7FFD_8F93),
            ("addiw t0, t0, -2048", 0x8002_829B),
            ("xori t0, t0, 1", 0x0012_C293),
            ("ori t0, t0, -1", 0xFFF2_E293),
            ("andi t4, t1, 3", 0x0033_7E93),
            ("slli t4, t4, 56", 0x038E_9E93),
            ("srli t4, t4, 32", 0x020E_DE93),
            ("srai t0, t0, 63", 0x43F2_D293),
            ("lb t0, -1(t1)", 0xFFF3_0283),
            ("lh t0, 2(t1)", 0x0023_1283),
            ("lw t0, 4(t1)", 0x0043_2283),
            ("ld ra, 104(sp)", 0x0681_3083),
            ("lbu t4, 7(a0)", 0x0075_4E83),
            ("lhu t0, 0(t1)", 0x0003_5283),
            ("lwu t0, 0(t1)", 0x0003_6283),
            ("sb t4, 7(a0)", 0x01D5_03A3),
            ("sh t0, -2(t1)", 0xFE53_1F23),
            ("sw t0, 2044(t1)", 0x7E53_2E23),
            ("sd s0, -2048(sp)", 0x8081_3023),
            ("li t0, 0", 0x0000_0293),
            ("li t0, -1", 0xFFF0_0293),
            ("li t0, 4096", 0x0000_12B7),
            ("mv s1, sp", 0x0001_0493),
            ("not t0, t0", 0xFFF2_C293),
            ("neg t0, t0", 0x4050_02B3),
            ("seqz t0, t0", 0x0012_B293),
            ("snez t0, t0", 0x0050_32B3),
            ("nop", 0x0000_0013),
            ("ret", 0x0000_8067),
            ("jalr ra, 0(t0)", 0x0002_80E7),
            ("ecall", 0x0000_0073),
            ("unimp", 0xC000_1073),
            ("fence rw, rw", 0x0330_000F),
            ("lr.w.aq t0, (t1)", 0x1403_22AF),
            ("lr.d.aq t0, (t1)", 0x1403_32AF),
            ("sc.w.rl t4, t3, (t1)", 0x1BC3_2EAF),
            ("sc.d.rl t4, t3, (t1)", 0x1BC3_3EAF),
            ("amoadd.w.aqrl t0, t2, (t1)", 0x0673_22AF),
            ("amoadd.d.aqrl t0, t2, (t1)", 0x0673_32AF),
            ("amoswap.w.aqrl t0, t2, (t1)", 0x0E73_22AF),
            ("amoswap.d t0, t2, (t1)", 0x0873_32AF),
        ] {
            let (words, fixups) = encoded(text, false).unwrap();
            assert_eq!(words, [expected], "{text}: got {words:08x?}");
            assert!(fixups.is_empty(), "{text}");
        }
    }

    /// Run the emitted instructions on registers that start out dirty.
    #[test]
    fn li_builds_every_constant_from_any_register_state() {
        let mut values = vec![0xCBF2_9CE4_8422_2325, 0x1234_5678_9ABC_DEF0];
        for power in 0..64 {
            for near in [-4096, -2049, -2048, -1, 0, 1, 2047, 2048, 4095] {
                values.push((1u64 << power).wrapping_add_signed(near));
            }
        }
        for value in values {
            for text in [
                format!("li t0, {value}"),
                format!("li t0, {}", value as i64),
            ] {
                let mut registers = [0x5A5A_5A5A_5A5A_5A5Au64; 32];
                registers[0] = 0;
                for word in encoded(&text, false).unwrap().0 {
                    let source = registers[(word >> 15 & 31) as usize];
                    let immediate = i64::from(word as i32 >> 20) as u64;
                    registers[(word >> 7 & 31) as usize] = match (word & 127, word >> 12 & 7) {
                        (LUI, _) => i64::from((word & 0xFFFF_F000) as i32) as u64,
                        (OP_IMM, 0) => source.wrapping_add(immediate),
                        (OP_IMM, 1) => source << immediate,
                        (OP_IMM_32, 0) => i64::from(source.wrapping_add(immediate) as i32) as u64,
                        _ => panic!("{text}: unexpected instruction {word:08x}"),
                    };
                }
                assert_eq!(registers[5], value, "{text}");
            }
        }
    }

    #[test]
    fn a_branch_or_jump_has_a_form_that_reaches_further() {
        let name = || "S".to_string();
        for (text, long, words, kinds) in [
            (
                "bltu t1, a0, S",
                false,
                vec![0x00A3_6063],
                vec![(0, FixupKind::RvBranch(name()))],
            ),
            // bgeu t1, a0, .+8 skips the jump.
            (
                "bltu t1, a0, S",
                true,
                vec![0x00A3_7463, 0x6F],
                vec![(4, FixupKind::RvJal(name()))],
            ),
            (
                "beqz t0, S",
                false,
                vec![0x0002_8063],
                vec![(0, FixupKind::RvBranch(name()))],
            ),
            (
                "bltz a1, S",
                false,
                vec![0x0005_C063],
                vec![(0, FixupKind::RvBranch(name()))],
            ),
            (
                "bnez t0, S",
                true,
                vec![0x0002_8463, 0x6F],
                vec![(4, FixupKind::RvJal(name()))],
            ),
            ("j S", true, vec![0x6F], vec![(0, FixupKind::RvJal(name()))]),
            (
                "jump S, t0",
                false,
                vec![0x6F],
                vec![(0, FixupKind::RvJump(name()))],
            ),
            (
                "jump S, t0",
                true,
                vec![0x0000_0297, 0x0002_8067],
                vec![
                    (0, FixupKind::RvAuipcPcRel(name())),
                    (4, FixupKind::RvLo12PcRel(name(), 0)),
                ],
            ),
            (
                "call S",
                false,
                vec![0x0000_0097, 0x0000_80E7],
                vec![
                    (0, FixupKind::RvAuipcPcRel(name())),
                    (4, FixupKind::RvLo12PcRel(name(), 0)),
                ],
            ),
            (
                "lla t1, S",
                false,
                vec![0x0000_0317, 0x0003_0313],
                vec![
                    (0, FixupKind::RvAuipcPcRel(name())),
                    (4, FixupKind::RvLo12PcRel(name(), 0)),
                ],
            ),
        ] {
            let (got, fixups) = encoded(text, long).unwrap();
            assert_eq!(got, words, "{text}: got {got:08x?}");
            let fixups: Vec<_> = fixups.into_iter().map(|f| (f.at, f.kind)).collect();
            assert_eq!(fixups, kinds, "{text}");
        }
    }

    #[test]
    fn refuses_what_it_cannot_encode() {
        for text in [
            "addi t0, t0, 2048",
            "ld t0, 2048(t1)",
            "sd t0, -2049(t1)",
            "slli t0, t0, 64",
            "slli t0, t0, -1",
            "li t0, 18446744073709551616",
            "li t0, -9223372036854775809",
            "li t0, 010",
            "add t0, t0",
            "add t0, t0, 5",
            "add t0, t0, x32",
            "add t0, t0, x05",
            "sltw t0, t0, t1",
            "bltuz t0, S",
            "lr.w t0, 4(t1)",
            "lr.w t0, t2, (t1)",
            "sc.w t0, (t1)",
            "amoadd.b t0, t2, (t1)",
            "amoadd.w.rlaq t0, t2, (t1)",
            "amoadd t0, t2, (t1)",
            "fence",
            "csrci sstatus, 2",
            "sfence.vma t0, zero",
            "wfi",
            "fadd.d fa0, fa1, fa2",
            "fld fa0, 0(t1)",
            "c.nop",
            "call a0",
            "bogus t0",
            ".insn 0x13",
        ] {
            assert!(encoded(text, false).is_err(), "accepted: {text}");
        }
    }
}
