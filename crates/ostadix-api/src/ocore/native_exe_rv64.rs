//! RV64 instruction encoder for `--emit exe`.
//!
//! Encodes the RV64IMA instructions that codegen_riscv64 emits for user-mode
//! code. Any other instruction or operand form is an explicit error: nothing
//! falls back to an external assembler, and a value that does not fit its
//! field is refused rather than truncated. Every instruction takes its 32-bit
//! form, so the result also runs where the compressed extension is missing.

use super::native_exe_common::{is_symbol, parse_int, split_mnemonic, Fixup, FixupKind};

const ZERO: u32 = 0;
const RA: u32 = 1;

const OP_IMM: u32 = 0x13;
const OP_IMM_32: u32 = 0x1B;
const AUIPC: u32 = 0x17;
const LUI: u32 = 0x37;
const JALR: u32 = 0x67;
const JAL: u32 = 0x6F;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operand<'a> {
    R(u32),
    Imm(i128),
    /// `offset(base)`
    Mem(i128, u32),
    Name(&'a str),
}
use Operand::{Imm, Mem, Name, R};

fn parse_register(name: &str) -> Option<u32> {
    const NAMES: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
        "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
        "t5", "t6",
    ];
    let code = NAMES.iter().position(|known| *known == name)?;
    Some(code as u32)
}

fn parse_operand(text: &str) -> Option<Operand<'_>> {
    if let Some((offset, base)) = text.split_once('(') {
        let offset = if offset.is_empty() {
            0
        } else {
            parse_int(offset)?
        };
        return Some(Mem(offset, parse_register(base.strip_suffix(')')?)?));
    }
    parse_register(text)
        .map(R)
        .or_else(|| parse_int(text).map(Imm))
        .or(is_symbol(text).then_some(Name(text)))
}

/// `value` as a signed 12-bit immediate in the top of an instruction word.
fn imm12(value: i128) -> Option<u32> {
    (-2048..2048)
        .contains(&value)
        .then_some((value as u32) << 20)
}

fn i_type(opcode: u32, funct3: u32, d: u32, a: u32, value: i128) -> Option<u32> {
    Some(imm12(value)? | a << 15 | funct3 << 12 | d << 7 | opcode)
}

/// Three-register operations: funct7, funct3 and opcode.
fn register_operation(mnemonic: &str) -> Option<(u32, u32, u32)> {
    let (name, opcode) = match mnemonic.strip_suffix('w') {
        Some(name) => (name, 0x3B),
        None => (mnemonic, 0x33),
    };
    let (funct7, funct3) = match name {
        "add" => (0, 0),
        "sub" => (0x20, 0),
        "sll" => (0, 1),
        "srl" => (0, 5),
        "sra" => (0x20, 5),
        "mul" => (1, 0),
        "div" => (1, 4),
        "divu" => (1, 5),
        "rem" => (1, 6),
        "remu" => (1, 7),
        // The rest have no 32-bit form.
        _ if opcode == 0x3B => return None,
        "slt" => (0, 2),
        "sltu" => (0, 3),
        "xor" => (0, 4),
        "or" => (0, 6),
        "and" => (0, 7),
        "mulhu" => (1, 3),
        _ => return None,
    };
    Some((funct7, funct3, opcode))
}

/// Conditional branches: funct3, both sources and the target.
fn branch<'a>(mnemonic: &str, operands: &[Operand<'a>]) -> Option<(u32, u32, u32, &'a str)> {
    let (compared, [a, b, target]) = match (mnemonic.strip_suffix('z'), operands) {
        (Some(name @ ("beq" | "bne" | "blt" | "bge")), [a, target]) => {
            (name, [*a, R(ZERO), *target])
        }
        (None, [a, b, target]) => (mnemonic, [*a, *b, *target]),
        _ => return None,
    };
    let funct3 = match compared {
        "beq" => 0,
        "bne" => 1,
        "blt" => 4,
        "bge" => 5,
        "bltu" => 6,
        "bgeu" => 7,
        _ => return None,
    };
    match (a, b, target) {
        (R(a), R(b), Name(target)) => Some((funct3, a, b, target)),
        _ => None,
    }
}

/// `lr`, `sc` and `amo` instructions: everything above their registers.
fn atomic(mnemonic: &str) -> Option<u32> {
    let mut parts = mnemonic.split('.');
    let operation = match parts.next()? {
        "amoadd" => 0,
        "amoswap" => 1,
        "lr" => 2,
        "sc" => 3,
        _ => return None,
    };
    let width = match parts.next()? {
        "w" => 2,
        "d" => 3,
        _ => return None,
    };
    let ordering = match parts.next() {
        None => 0,
        Some("rl") => 1,
        Some("aq") => 2,
        Some("aqrl") => 3,
        _ => return None,
    };
    let fields = operation << 27 | ordering << 25 | width << 12;
    parts.next().is_none().then_some(fields | 0x2F)
}

/// The instruction words of one line, and what they refer to.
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
    fn pair(&mut self, scratch: u32, low: u32, symbol: &str) {
        let at = self.bytes.len();
        let high = FixupKind::RvAuipcPcRel(symbol.to_string());
        self.refer(scratch << 7 | AUIPC, high);
        let low_half = FixupKind::RvLo12PcRel(symbol.to_string(), at);
        self.refer(low | scratch << 15, low_half);
    }

    /// Build a constant from its high part down, twelve bits at a time.
    fn constant(&mut self, d: u32, value: i64) -> Option<()> {
        let low = value << 52 >> 52;
        if let Ok(value) = i32::try_from(value) {
            let high = value.wrapping_add(0x800) as u32 & 0xFFFF_F000;
            if high == 0 {
                self.push(i_type(OP_IMM, 0, d, ZERO, low.into())?);
                return Some(());
            }
            self.push(high | d << 7 | LUI);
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

    fn encode(&mut self, mnemonic: &str, operands: &[Operand], long: bool) -> Option<()> {
        if let Some((funct3, a, b, target)) = branch(mnemonic, operands) {
            let compare = |funct3: u32| b << 20 | a << 15 | funct3 << 12 | 0x63;
            let target = target.to_string();
            if long {
                // The opposite branch skips a jump that reaches further.
                self.push(compare(funct3 ^ 1) | 8 << 7);
                self.refer(ZERO << 7 | JAL, FixupKind::RvJal(target));
            } else {
                self.refer(compare(funct3), FixupKind::RvBranch(target));
            }
            return Some(());
        }
        let word = match (mnemonic, operands) {
            ("j", [Name(target)]) => {
                self.refer(ZERO << 7 | JAL, FixupKind::RvJal(target.to_string()));
                return Some(());
            }
            // A jump that may use `scratch` to reach further than `j`.
            ("jump", [Name(target), R(scratch)]) => {
                if long {
                    self.pair(*scratch, ZERO << 7 | JALR, target);
                } else {
                    self.refer(ZERO << 7 | JAL, FixupKind::RvJump(target.to_string()));
                }
                return Some(());
            }
            ("call", [Name(target)]) => {
                self.pair(RA, RA << 7 | JALR, target);
                return Some(());
            }
            ("lla", [R(d), Name(symbol)]) => {
                self.pair(*d, d << 7 | OP_IMM, symbol);
                return Some(());
            }
            ("li", [R(d), Imm(value)]) => return self.constant(*d, *value as i64),
            ("nop", []) => i_type(OP_IMM, 0, ZERO, ZERO, 0)?,
            ("ecall", []) => 0x0000_0073,
            ("unimp", []) => 0xC000_1073,
            ("fence", [Name("rw"), Name("rw")]) => 0x0330_000F,
            ("ret", []) => i_type(JALR, 0, ZERO, RA, 0)?,
            ("jalr", [R(d), Mem(offset, a)]) => i_type(JALR, 0, *d, *a, *offset)?,
            ("mv", [R(d), R(a)]) => i_type(OP_IMM, 0, *d, *a, 0)?,
            ("not", [R(d), R(a)]) => i_type(OP_IMM, 4, *d, *a, -1)?,
            ("seqz", [R(d), R(a)]) => i_type(OP_IMM, 3, *d, *a, 1)?,
            ("neg", [R(d), R(b)]) => return self.encode("sub", &[R(*d), R(ZERO), R(*b)], long),
            ("snez", [R(d), R(b)]) => return self.encode("sltu", &[R(*d), R(ZERO), R(*b)], long),
            ("addi", [R(d), R(a), Imm(value)]) => i_type(OP_IMM, 0, *d, *a, *value)?,
            ("addiw", [R(d), R(a), Imm(value)]) => i_type(OP_IMM_32, 0, *d, *a, *value)?,
            ("xori", [R(d), R(a), Imm(value)]) => i_type(OP_IMM, 4, *d, *a, *value)?,
            ("ori", [R(d), R(a), Imm(value)]) => i_type(OP_IMM, 6, *d, *a, *value)?,
            ("andi", [R(d), R(a), Imm(value)]) => i_type(OP_IMM, 7, *d, *a, *value)?,
            ("slli" | "srli" | "srai", [R(d), R(a), Imm(count @ 0..=63)]) => {
                let (funct3, arithmetic) = match mnemonic {
                    "slli" => (1, 0),
                    "srli" => (5, 0),
                    _ => (5, 0x400),
                };
                i_type(OP_IMM, funct3, *d, *a, count | arithmetic)?
            }
            ("lb", [R(d), Mem(offset, a)]) => i_type(0x03, 0, *d, *a, *offset)?,
            ("lh", [R(d), Mem(offset, a)]) => i_type(0x03, 1, *d, *a, *offset)?,
            ("lw", [R(d), Mem(offset, a)]) => i_type(0x03, 2, *d, *a, *offset)?,
            ("ld", [R(d), Mem(offset, a)]) => i_type(0x03, 3, *d, *a, *offset)?,
            ("lbu", [R(d), Mem(offset, a)]) => i_type(0x03, 4, *d, *a, *offset)?,
            ("lhu", [R(d), Mem(offset, a)]) => i_type(0x03, 5, *d, *a, *offset)?,
            ("lwu", [R(d), Mem(offset, a)]) => i_type(0x03, 6, *d, *a, *offset)?,
            ("sb" | "sh" | "sw" | "sd", [R(source), Mem(offset, a)]) => {
                let funct3 = match mnemonic {
                    "sb" => 0,
                    "sh" => 1,
                    "sw" => 2,
                    _ => 3,
                };
                let offset = imm12(*offset)? >> 20;
                let split = (offset >> 5) << 25 | (offset & 31) << 7;
                split | source << 20 | a << 15 | funct3 << 12 | 0x23
            }
            (_, [R(d), Mem(0, a)]) if mnemonic.starts_with("lr.") => {
                atomic(mnemonic)? | a << 15 | d << 7
            }
            (_, [R(d), R(source), Mem(0, a)]) if !mnemonic.starts_with("lr.") => {
                atomic(mnemonic)? | source << 20 | a << 15 | d << 7
            }
            (_, [R(d), R(a), R(b)]) => {
                let (funct7, funct3, opcode) = register_operation(mnemonic)?;
                funct7 << 25 | b << 20 | a << 15 | funct3 << 12 | d << 7 | opcode
            }
            _ => return None,
        };
        self.push(word);
        Some(())
    }
}

/// Encode one line and record what it refers to. `long` asks a branch or
/// `jump` for the form that reaches further.
pub fn encode_instruction(
    text: &str,
    long: bool,
    bytes: &mut Vec<u8>,
    fixups: &mut Vec<Fixup>,
) -> Result<(), String> {
    let (mnemonic, rest) = split_mnemonic(text);
    let operands: Option<Vec<_>> = match rest {
        "" => Some(Vec::new()),
        _ => rest
            .split(',')
            .map(|text| parse_operand(text.trim()))
            .collect(),
    };
    operands
        .and_then(|operands| Words { bytes, fixups }.encode(mnemonic, &operands, long))
        .ok_or_else(|| format!("unsupported RV64 instruction for native exe emission: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(text: &str, long: bool) -> Result<(Vec<u32>, Vec<Fixup>), String> {
        let (mut bytes, mut fixups) = (Vec::new(), Vec::new());
        encode_instruction(text, long, &mut bytes, &mut fixups)?;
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
            "li t0, 010",
            "add t0, t0",
            "add t0, t0, 5",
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
