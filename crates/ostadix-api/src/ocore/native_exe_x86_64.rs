//! x86-64 native instruction encoder for the 'exe' emit kind.
//!
//! This encodes the instruction subset that the O-core x86-64 code generator
//! emits (see codegen.rs), atomics included. Every other mnemonic, privileged
//! instruction, floating-point/vector operation and inline-asm template line
//! is rejected with an explicit error. There is no fallback to an external
//! assembler, and an operand that does not fit its field is an error rather
//! than a truncation.
//!
//! `Enc::op` is the only place that builds prefixes, REX, ModRM, SIB and
//! displacements. Instructions choose an opcode and operands and append their
//! immediate afterwards.

use super::native_exe_common::{is_symbol, parse_int, split_mnemonic, Fixup, FixupKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reg {
    pub code: u8,
    pub size: u8,
    /// True for the 8-bit registers that only exist with a REX prefix
    /// (spl/bpl/sil/dil). ah/ch/dh/bh are the opposite: they require NO REX.
    pub rex8: bool,
}

pub fn parse_reg(name: &str) -> Option<Reg> {
    const WIDE: [&str; 8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
    const LOW: [&str; 8] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
    const HIGH: [&str; 4] = ["ah", "ch", "dh", "bh"];
    let reg = |code: usize, size: u8, rex8: bool| Reg {
        code: code as u8,
        size,
        rex8,
    };
    let position = |names: &[&str], wanted: &str| names.iter().position(|n| *n == wanted);
    if let Some(code) = position(&WIDE, name) {
        return Some(reg(code, 8, false));
    }
    if let Some(code) = WIDE.iter().position(|wide| wide[1..] == *name) {
        return Some(reg(code, 2, false));
    }
    if let Some(code) = name
        .strip_prefix('e')
        .and_then(|rest| WIDE.iter().position(|wide| wide[1..] == *rest))
    {
        return Some(reg(code, 4, false));
    }
    if let Some(code) = position(&LOW, name) {
        return Some(reg(code, 1, code >= 4));
    }
    if let Some(code) = position(&HIGH, name) {
        return Some(reg(code + 4, 1, false));
    }
    // r8..r15 with an optional b/w/d width suffix.
    let digits = name.strip_prefix('r')?;
    let (digits, size) = match digits.as_bytes().last()? {
        b'b' => (&digits[..digits.len() - 1], 1),
        b'w' => (&digits[..digits.len() - 1], 2),
        b'd' => (&digits[..digits.len() - 1], 4),
        _ => (digits, 8),
    };
    let code = ["8", "9", "10", "11", "12", "13", "14", "15"]
        .iter()
        .position(|n| *n == digits)?;
    Some(reg(code + 8, size, size == 1))
}

#[derive(Debug, Clone)]
pub struct Mem {
    pub size: Option<u8>,
    pub base: Option<Reg>,
    pub index: Option<Reg>,
    pub scale: u8,
    pub disp: i32,
    /// `[rip+symbol]`; excludes a base, an index and a displacement.
    pub sym: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Op {
    Reg(Reg),
    /// Kept at full precision: each use checks it against its own field.
    Imm(i128),
    Sym(String),
    Mem(Mem),
}

/// Split `a+b-c` into signed terms. Only the first one can do without a sign,
/// and no sign can do without a term.
fn signed_terms(inner: &str) -> Option<Vec<(bool, &str)>> {
    let mut terms = Vec::new();
    let (mut start, mut negative) = (0, false);
    for (at, c) in inner.char_indices().chain([(inner.len(), '+')]) {
        if c == '+' || c == '-' {
            let term = inner[start..at].trim();
            if !term.is_empty() {
                terms.push((negative, term));
            } else if start > 0 || at == inner.len() {
                return None;
            }
            (start, negative) = (at + 1, c == '-');
        }
    }
    Some(terms)
}

fn parse_mem(inner: &str, size: Option<u8>) -> Result<Mem, String> {
    let fail = |why: &str| Err(format!("{why} in memory operand [{inner}]"));
    let (mut base, mut index, mut sym) = (None, None, None);
    let (mut scale, mut disp, mut rip) = (1, 0i128, false);
    let Some(terms) = signed_terms(inner) else {
        return fail("a sign without a term");
    };
    for (negative, term) in terms {
        let (name, factor) = match term.split_once('*') {
            Some((name, factor)) => (name.trim(), Some(factor.trim())),
            None => (term, None),
        };
        if let Some(reg) = parse_reg(name) {
            if reg.size != 8 {
                return fail("an address register must be 64-bit");
            }
            if negative {
                return fail("a register cannot be subtracted");
            }
            if factor.is_none() && base.is_none() {
                base = Some(reg);
                continue;
            }
            if index.is_some() {
                return fail("too many registers");
            }
            scale = match factor.unwrap_or("1") {
                "1" => 1,
                "2" => 2,
                "4" => 4,
                "8" => 8,
                _ => return fail("unsupported scale"),
            };
            if reg.code == 4 {
                return fail("rsp cannot be an index");
            }
            index = Some(reg);
        } else if factor.is_some() {
            return fail("bad index register");
        } else if let Some(value) = parse_int(name) {
            disp += if negative { -value } else { value };
        } else if name == "rip" && !negative && !rip {
            rip = true;
        } else if is_symbol(name) && !negative && sym.is_none() {
            sym = Some(name.to_string());
        } else {
            return fail("unsupported term");
        }
    }
    if rip != sym.is_some() {
        return fail("rip without a symbol, or a symbol without rip,");
    }
    if rip && (base.is_some() || index.is_some() || disp != 0) {
        return fail("a register or symbol offset beside [rip+symbol]");
    }
    let Ok(disp) = i32::try_from(disp) else {
        return fail("displacement exceeds 32 bits");
    };
    Ok(Mem {
        size,
        base,
        index,
        scale,
        disp,
        sym,
    })
}

fn parse_operand(text: &str) -> Result<Op, String> {
    let mut s = text.trim();
    let mut size = None;
    for (prefix, sz) in [
        ("qword ptr ", 8u8),
        ("dword ptr ", 4),
        ("word ptr ", 2),
        ("byte ptr ", 1),
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            size = Some(sz);
            s = rest.trim();
            break;
        }
    }
    if let Some(rest) = s.strip_prefix('[') {
        let inner = rest
            .strip_suffix(']')
            .ok_or_else(|| format!("unterminated memory operand: {text}"))?;
        return Ok(Op::Mem(parse_mem(inner, size)?));
    }
    if size.is_some() {
        return Err(format!("size prefix without a memory operand: {text}"));
    }
    if let Some(reg) = parse_reg(s) {
        return Ok(Op::Reg(reg));
    }
    if let Some(value) = parse_int(s) {
        return Ok(Op::Imm(value));
    }
    if is_symbol(s) {
        return Ok(Op::Sym(s.to_string()));
    }
    Err(format!("unsupported operand: {text}"))
}

fn parse_ops(rest: &str) -> Result<Vec<Op>, String> {
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    rest.split(',').map(parse_operand).collect()
}

/// The size of a memory operand, from its own prefix or the register beside it.
fn mem_size(m: &Mem, other: Option<u8>) -> Result<u8, String> {
    match (m.size, other) {
        (Some(a), Some(b)) if a != b => Err(format!("operand size mismatch: {a} vs {b}")),
        (Some(size), _) | (None, Some(size)) => Ok(size),
        (None, None) => Err("memory operand without a size prefix".to_string()),
    }
}

fn same_size(a: Reg, b: Reg) -> Result<u8, String> {
    if a.size == b.size {
        Ok(a.size)
    } else {
        Err(format!("register size mismatch: {} vs {}", a.size, b.size))
    }
}

pub fn cc_code(cc: &str) -> Option<u8> {
    Some(match cc {
        "o" => 0,
        "no" => 1,
        "b" | "c" | "nae" => 2,
        "ae" | "nb" | "nc" => 3,
        "e" | "z" => 4,
        "ne" | "nz" => 5,
        "be" | "na" => 6,
        "a" | "nbe" => 7,
        "s" => 8,
        "ns" => 9,
        "p" | "pe" => 10,
        "np" | "po" => 11,
        "l" | "nge" => 12,
        "ge" | "nl" => 13,
        "le" | "ng" => 14,
        "g" | "nle" => 15,
        _ => return None,
    })
}

/// `value` sign-extended from a `size`-byte operand, or an error when neither
/// its signed nor its unsigned reading fits that operand.
fn immediate(value: i128, size: u8) -> Result<i64, String> {
    let bits = u32::from(size) * 8;
    if !(-(1i128 << (bits - 1))..1i128 << bits).contains(&value) {
        return Err(format!(
            "immediate {value} does not fit a {size}-byte operand"
        ));
    }
    let unused = 64 - bits;
    Ok(((value as i64) << unused) >> unused)
}

/// An immediate for an instruction whose widest immediate field is 32 bits,
/// sign-extended to the operand size.
fn immediate32(value: i128, size: u8) -> Result<i64, String> {
    let value = immediate(value, size)?;
    i32::try_from(value)
        .map(i64::from)
        .map_err(|_| format!("immediate {value} does not fit a sign-extended 32-bit field"))
}

/// The ModRM.reg field: a register operand, or an opcode extension.
#[derive(Clone, Copy)]
enum Field {
    Reg(Reg),
    Digit(u8),
}

/// The operand ModRM.rm names.
#[derive(Clone, Copy)]
enum Rm<'a> {
    Reg(Reg),
    Mem(&'a Mem),
}

struct Enc<'a> {
    buf: &'a mut Vec<u8>,
    fixups: &'a mut Vec<Fixup>,
    /// A `lock` or `rep` prefix waiting for its instruction.
    prefix: Option<u8>,
}

impl Enc<'_> {
    /// `[66] [lock/rep] [REX] opcode ModRM [SIB] [displacement]`.
    ///
    /// `size` selects the operand-size prefix (2) and REX.W (8). Instructions
    /// that are 64-bit by default pass 4. `trailing` is the number of
    /// immediate bytes the caller appends next: a RIP-relative displacement
    /// counts from the end of the whole instruction.
    fn op(
        &mut self,
        size: u8,
        opcode: &[u8],
        field: Field,
        rm: Rm,
        trailing: usize,
    ) -> Result<(), String> {
        let reg_code = match field {
            Field::Reg(reg) => reg.code,
            Field::Digit(digit) => digit,
        };
        let (index_code, base_code) = match rm {
            Rm::Reg(reg) => (0, reg.code),
            Rm::Mem(mem) => (
                mem.index.map_or(0, |index| index.code),
                mem.base.map_or(0, |base| base.code),
            ),
        };
        let bits = u8::from(size == 8) << 3
            | (reg_code >> 3) << 2
            | (index_code >> 3) << 1
            | base_code >> 3;
        let registers = [
            match field {
                Field::Reg(reg) => Some(reg),
                Field::Digit(_) => None,
            },
            match rm {
                Rm::Reg(reg) => Some(reg),
                Rm::Mem(_) => None,
            },
        ];
        self.prefixes(size, bits, &registers)?;
        self.buf.extend_from_slice(opcode);
        let modrm = |mode: u8, rm: u8| mode << 6 | (reg_code & 7) << 3 | (rm & 7);
        let mem = match rm {
            Rm::Reg(reg) => {
                self.buf.push(modrm(3, reg.code));
                return Ok(());
            }
            Rm::Mem(mem) => mem,
        };
        if let Some(symbol) = &mem.sym {
            if trailing != 0 {
                return Err(
                    "[rip+symbol] followed by an immediate is not supported; load its address first"
                        .to_string(),
                );
            }
            self.buf.push(modrm(0, 5));
            self.fixup(FixupKind::RipRel32(symbol.clone()));
            return Ok(());
        }
        // rbp/r13 (low bits 101) have no displacement-free form, and with
        // mode 0 those bits mean "no base, disp32".
        let (mode, width) = match mem.base {
            None => (0, 4),
            Some(base) if mem.disp == 0 && base.code & 7 != 5 => (0, 0),
            Some(_) if i8::try_from(mem.disp).is_ok() => (1, 1),
            Some(_) => (2, 4),
        };
        let base = mem.base.map_or(5, |base| base.code);
        // rsp/r12 (low bits 100) are the SIB escape, so as a base they need
        // one; so do an index and an absent base.
        if mem.index.is_some() || mem.base.is_none() || base & 7 == 4 {
            let index = mem.index.map_or(4, |index| index.code);
            self.buf.push(modrm(mode, 4));
            self.buf
                .push((mem.scale.trailing_zeros() as u8) << 6 | (index & 7) << 3 | (base & 7));
        } else {
            self.buf.push(modrm(mode, base));
        }
        self.buf.extend_from_slice(&mem.disp.to_le_bytes()[..width]);
        Ok(())
    }

    /// Legacy prefixes, then REX when any bit or byte register needs one.
    fn prefixes(&mut self, size: u8, bits: u8, registers: &[Option<Reg>]) -> Result<(), String> {
        let bytes = || registers.iter().flatten().filter(|reg| reg.size == 1);
        let rex = bits != 0 || bytes().any(|reg| reg.rex8);
        if rex && bytes().any(|reg| !reg.rex8 && reg.code >= 4) {
            return Err(
                "legacy high-byte register (ah/ch/dh/bh) cannot be combined with a REX prefix"
                    .to_string(),
            );
        }
        if size == 2 {
            self.buf.push(0x66);
        }
        self.buf.extend(self.prefix.take());
        if rex {
            self.buf.push(0x40 | bits);
        }
        Ok(())
    }

    /// `[66] [REX] opcode+register`.
    fn short(&mut self, size: u8, opcode: u8, reg: Reg) -> Result<(), String> {
        let bits = u8::from(size == 8) << 3 | reg.code >> 3;
        self.prefixes(size, bits, &[Some(reg)])?;
        self.buf.push(opcode + (reg.code & 7));
        Ok(())
    }

    /// The low `width` bytes of an already range-checked immediate.
    fn imm(&mut self, value: i64, width: usize) {
        self.buf.extend_from_slice(&value.to_le_bytes()[..width]);
    }

    /// A field resolved at link time.
    fn fixup(&mut self, kind: FixupKind) {
        let at = self.buf.len();
        let width = if matches!(kind, FixupKind::Rel8(_)) {
            1
        } else {
            4
        };
        self.buf.resize(at + width, 0);
        self.fixups.push(Fixup { at, kind });
    }
}

/// The byte-operand opcode is one below the word/dword/qword opcode.
fn sized(opcode: u8, size: u8) -> [u8; 1] {
    [opcode - u8::from(size == 1)]
}

fn unsupported(mnemonic: &str) -> Result<(), String> {
    Err(format!("unsupported {mnemonic} operand combination"))
}

/// A register or memory destination with its size.
fn destination<'a>(op: &'a Op, mnemonic: &str) -> Result<(Rm<'a>, u8), String> {
    match op {
        Op::Reg(reg) => Ok((Rm::Reg(*reg), reg.size)),
        Op::Mem(mem) => Ok((Rm::Mem(mem), mem_size(mem, None)?)),
        _ => Err(format!("{mnemonic} requires a register or memory operand")),
    }
}

fn enc_mov(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    match ops {
        [Op::Reg(d), Op::Imm(v)] => {
            let value = immediate(*v, d.size)?;
            if d.size == 8 && i32::try_from(value).is_ok() {
                enc.op(8, &[0xC7], Field::Digit(0), Rm::Reg(*d), 4)?;
                enc.imm(value, 4);
            } else {
                enc.short(d.size, if d.size == 1 { 0xB0 } else { 0xB8 }, *d)?;
                enc.imm(value, d.size.into());
            }
            Ok(())
        }
        [Op::Mem(m), Op::Imm(v)] => {
            let size = mem_size(m, None)?;
            let value = immediate32(*v, size)?;
            let width = size.min(4).into();
            enc.op(size, &sized(0xC7, size), Field::Digit(0), Rm::Mem(m), width)?;
            enc.imm(value, width);
            Ok(())
        }
        [Op::Reg(d), Op::Reg(s)] => {
            let size = same_size(*d, *s)?;
            enc.op(size, &sized(0x89, size), Field::Reg(*s), Rm::Reg(*d), 0)
        }
        [Op::Mem(m), Op::Reg(s)] => {
            let size = mem_size(m, Some(s.size))?;
            enc.op(size, &sized(0x89, size), Field::Reg(*s), Rm::Mem(m), 0)
        }
        [Op::Reg(d), Op::Mem(m)] => {
            let size = mem_size(m, Some(d.size))?;
            enc.op(size, &sized(0x8B, size), Field::Reg(*d), Rm::Mem(m), 0)
        }
        [Op::Sym(_), _] | [_, Op::Sym(_)] => {
            Err("a symbol as a mov operand is not supported; use lea reg, [rip+sym]".to_string())
        }
        _ => unsupported("mov"),
    }
}

fn enc_lea(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    match ops {
        [Op::Reg(d), Op::Mem(m)] if d.size >= 4 => {
            enc.op(d.size, &[0x8D], Field::Reg(*d), Rm::Mem(m), 0)
        }
        _ => Err("lea requires a 32- or 64-bit register and a memory source".to_string()),
    }
}

/// The eight classic two-operand operations share one opcode layout.
fn enc_binop(enc: &mut Enc, mnemonic: &str, digit: u8, ops: &[Op]) -> Result<(), String> {
    let store = digit << 3 | 1;
    match ops {
        [Op::Reg(d), Op::Reg(s)] => {
            let size = same_size(*d, *s)?;
            enc.op(size, &sized(store, size), Field::Reg(*s), Rm::Reg(*d), 0)
        }
        [Op::Mem(m), Op::Reg(s)] => {
            let size = mem_size(m, Some(s.size))?;
            enc.op(size, &sized(store, size), Field::Reg(*s), Rm::Mem(m), 0)
        }
        [Op::Reg(d), Op::Mem(m)] => {
            let size = mem_size(m, Some(d.size))?;
            enc.op(size, &sized(store + 2, size), Field::Reg(*d), Rm::Mem(m), 0)
        }
        [target, Op::Imm(v)] => {
            let (rm, size) = destination(target, mnemonic)?;
            let value = immediate32(*v, size)?;
            let (opcode, width) = if size == 1 {
                (0x80, 1)
            } else if i8::try_from(value).is_ok() {
                (0x83, 1)
            } else {
                (0x81, size.min(4))
            };
            match target {
                // al, ax, eax and rax also have a form without ModRM.
                Op::Reg(a) if a.code == 0 && opcode != 0x83 => {
                    enc.short(size, digit << 3 | 4 | (opcode & 1), *a)?;
                }
                _ => enc.op(size, &[opcode], Field::Digit(digit), rm, width.into())?,
            }
            enc.imm(value, width.into());
            Ok(())
        }
        _ => unsupported(mnemonic),
    }
}

/// Instructions encoded as `opcode r/m, reg`, in either written order when the
/// operation is commutative.
fn enc_rm_reg(enc: &mut Enc, mnemonic: &str, opcode: &[u8], ops: &[Op]) -> Result<(), String> {
    let (rm, size, reg) = match ops {
        [Op::Reg(a), Op::Reg(b)] if mnemonic == "xchg" => (Rm::Reg(*b), same_size(*a, *b)?, *a),
        [Op::Reg(a), Op::Reg(b)] => (Rm::Reg(*a), same_size(*a, *b)?, *b),
        [Op::Mem(m), Op::Reg(r)] => (Rm::Mem(m), mem_size(m, Some(r.size))?, *r),
        [Op::Reg(r), Op::Mem(m)] if matches!(mnemonic, "test" | "xchg") => {
            (Rm::Mem(m), mem_size(m, Some(r.size))?, *r)
        }
        _ => return unsupported(mnemonic),
    };
    let mut opcode = opcode.to_vec();
    if size == 1 {
        *opcode.last_mut().expect("opcodes are not empty") -= 1;
    }
    enc.op(size, &opcode, Field::Reg(reg), rm, 0)
}

fn enc_test(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    let [target, Op::Imm(v)] = ops else {
        return enc_rm_reg(enc, "test", &[0x85], ops);
    };
    let (rm, size) = destination(target, "test")?;
    let value = immediate32(*v, size)?;
    let width = size.min(4).into();
    enc.op(size, &sized(0xF7, size), Field::Digit(0), rm, width)?;
    enc.imm(value, width);
    Ok(())
}

fn enc_unary(enc: &mut Enc, mnemonic: &str, digit: u8, ops: &[Op]) -> Result<(), String> {
    let [target] = ops else {
        return unsupported(mnemonic);
    };
    let (rm, size) = destination(target, mnemonic)?;
    enc.op(size, &sized(0xF7, size), Field::Digit(digit), rm, 0)
}

fn enc_imul(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    let (d, source, value) = match ops {
        [_] => return enc_unary(enc, "imul", 5, ops),
        [Op::Reg(d), Op::Imm(v)] => (d, &ops[0], Some(*v)),
        [Op::Reg(d), source] => (d, source, None),
        [Op::Reg(d), source, Op::Imm(v)] => (d, source, Some(*v)),
        _ => return unsupported("imul"),
    };
    let rm = match source {
        Op::Reg(s) => {
            same_size(*d, *s)?;
            Rm::Reg(*s)
        }
        Op::Mem(m) => {
            mem_size(m, Some(d.size))?;
            Rm::Mem(m)
        }
        _ => return unsupported("imul"),
    };
    if d.size == 1 {
        return Err("imul has no 8-bit form with an explicit destination".to_string());
    }
    let Some(value) = value else {
        return enc.op(d.size, &[0x0F, 0xAF], Field::Reg(*d), rm, 0);
    };
    let value = immediate32(value, d.size)?;
    let (opcode, width) = if i8::try_from(value).is_ok() {
        (0x6B, 1)
    } else {
        (0x69, d.size.min(4))
    };
    enc.op(d.size, &[opcode], Field::Reg(*d), rm, width.into())?;
    enc.imm(value, width.into());
    Ok(())
}

fn enc_shift(enc: &mut Enc, mnemonic: &str, digit: u8, ops: &[Op]) -> Result<(), String> {
    let [target, count] = ops else {
        return unsupported(mnemonic);
    };
    let (rm, size) = destination(target, mnemonic)?;
    let field = Field::Digit(digit);
    match count {
        Op::Reg(cl) if cl.size == 1 && cl.code == 1 => {
            enc.op(size, &sized(0xD3, size), field, rm, 0)
        }
        Op::Imm(1) => enc.op(size, &sized(0xD1, size), field, rm, 0),
        Op::Imm(v @ 0..=255) => {
            enc.op(size, &sized(0xC1, size), field, rm, 1)?;
            enc.imm(*v as i64, 1);
            Ok(())
        }
        _ => Err(format!(
            "{mnemonic} count must be cl or an immediate in 0..=255"
        )),
    }
}

/// movzx, movsx and movsxd: a narrower source into a wider register.
fn enc_extend(enc: &mut Enc, mnemonic: &str, ops: &[Op]) -> Result<(), String> {
    let [Op::Reg(d), source] = ops else {
        return unsupported(mnemonic);
    };
    let (rm, from) = destination(source, mnemonic)?;
    let opcode: &[u8] = match (mnemonic, from, d.size) {
        ("movzx", 1, 2..) => &[0x0F, 0xB6],
        ("movzx", 2, 4..) => &[0x0F, 0xB7],
        ("movsx", 1, 2..) => &[0x0F, 0xBE],
        ("movsx", 2, 4..) => &[0x0F, 0xBF],
        ("movsxd", 4, 8) => &[0x63],
        _ => {
            return Err(format!(
                "{mnemonic} from {from} to {} bytes is not supported",
                d.size
            ))
        }
    };
    enc.op(d.size, opcode, Field::Reg(*d), rm, 0)
}

/// The register or memory form of push, pop, call and jmp. All four are
/// 64-bit by default, so they take no REX.W, and no narrower form is emitted.
/// Assemblers disagree about a memory operand without a size, so it needs one.
fn enc_wide(
    enc: &mut Enc,
    mnemonic: &str,
    opcode: u8,
    digit: u8,
    ops: &[Op],
) -> Result<(), String> {
    let rm = match ops {
        [Op::Reg(r)] if r.size == 8 => Rm::Reg(*r),
        [Op::Mem(m)] if m.size == Some(8) => Rm::Mem(m),
        _ => return Err(format!("{mnemonic} requires a 64-bit operand or a symbol")),
    };
    enc.op(4, &[opcode], Field::Digit(digit), rm, 0)
}

fn enc_push_pop(enc: &mut Enc, mnemonic: &str, ops: &[Op]) -> Result<(), String> {
    let push = mnemonic == "push";
    match ops {
        [Op::Reg(r)] if r.size == 8 => enc.short(4, if push { 0x50 } else { 0x58 }, *r),
        [Op::Imm(v)] if push => {
            let value = immediate32(*v, 8)?;
            let (opcode, width) = if i8::try_from(value).is_ok() {
                (0x6A, 1)
            } else {
                (0x68, 4)
            };
            enc.buf.push(opcode);
            enc.imm(value, width);
            Ok(())
        }
        _ if push => enc_wide(enc, mnemonic, 0xFF, 6, ops),
        _ => enc_wide(enc, mnemonic, 0x8F, 0, ops),
    }
}

/// A branch to a symbol: `far` with a 32-bit distance or `near` with an 8-bit
/// one.
fn enc_relative(enc: &mut Enc, long: bool, near: u8, far: &[u8], symbol: &str) {
    if long {
        enc.buf.extend_from_slice(far);
        enc.fixup(FixupKind::Rel32(symbol.to_string()));
    } else {
        enc.buf.push(near);
        enc.fixup(FixupKind::Rel8(symbol.to_string()));
    }
}

fn enc_call(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    let [Op::Sym(symbol)] = ops else {
        return enc_wide(enc, "call", 0xFF, 2, ops);
    };
    enc.buf.push(0xE8);
    enc.fixup(FixupKind::Rel32(symbol.clone()));
    Ok(())
}

fn enc_jmp(enc: &mut Enc, long: bool, ops: &[Op]) -> Result<(), String> {
    let [Op::Sym(symbol)] = ops else {
        return enc_wide(enc, "jmp", 0xFF, 4, ops);
    };
    enc_relative(enc, long, 0xEB, &[0xE9], symbol);
    Ok(())
}

fn enc_jcc(enc: &mut Enc, long: bool, cc: u8, ops: &[Op]) -> Result<(), String> {
    let [Op::Sym(symbol)] = ops else {
        return Err("a conditional jump requires a label operand".to_string());
    };
    enc_relative(enc, long, 0x70 + cc, &[0x0F, 0x80 + cc], symbol);
    Ok(())
}

fn enc_setcc(enc: &mut Enc, cc: u8, ops: &[Op]) -> Result<(), String> {
    let [target] = ops else {
        return unsupported("setcc");
    };
    let (rm, 1) = destination(target, "setcc")? else {
        return Err("setcc requires an 8-bit operand".to_string());
    };
    enc.op(1, &[0x0F, 0x90 + cc], Field::Digit(0), rm, 0)
}

/// Instructions whose encoding has no operands.
fn fixed(mnemonic: &str) -> Option<&'static [u8]> {
    Some(match mnemonic {
        "cqo" => &[0x48, 0x99],
        "cdq" => &[0x99],
        "ret" => &[0xC3],
        "nop" => &[0x90],
        "pause" => &[0xF3, 0x90],
        "syscall" => &[0x0F, 0x05],
        "ud2" => &[0x0F, 0x0B],
        "cld" => &[0xFC],
        "std" => &[0xFD],
        "pushfq" => &[0x9C],
        "popfq" => &[0x9D],
        "movsb" => &[0xA4],
        "stosb" => &[0xAA],
        _ => return None,
    })
}

/// Encode one assembly line (already trimmed, no label) into buf, recording
/// fixups with absolute offsets into buf. `long` asks a jump for its 32-bit
/// form. Any instruction outside the supported subset is an explicit error,
/// and a refused line leaves nothing behind in buf or fixups.
pub fn encode_instruction(
    text: &str,
    long: bool,
    buf: &mut Vec<u8>,
    fixups: &mut Vec<Fixup>,
) -> Result<(), String> {
    let (bytes, references) = (buf.len(), fixups.len());
    let line = text.trim();
    encode_line(line, long, buf, fixups).map_err(|why| {
        buf.truncate(bytes);
        fixups.truncate(references);
        if why.contains(line) {
            why
        } else {
            format!("{why}: {line}")
        }
    })
}

fn is_vector_register(token: &str) -> bool {
    let number = ["xmm", "ymm", "zmm"]
        .iter()
        .find_map(|kind| token.strip_prefix(kind));
    number.is_some_and(|number| number.parse::<u8>().is_ok())
}

fn encode_line(
    trimmed: &str,
    long: bool,
    buf: &mut Vec<u8>,
    fixups: &mut Vec<Fixup>,
) -> Result<(), String> {
    if trimmed.is_empty() {
        return Err("empty instruction".to_string());
    }
    // Whole names only: save_xmm0 is a symbol.
    let mut tokens =
        trimmed.split(|c| !matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '.' | '$'));
    if tokens.any(is_vector_register) {
        return Err(format!(
            "floating-point/vector instruction is not supported by native exe emission: {trimmed}"
        ));
    }
    let (first, after) = split_mnemonic(trimmed);
    let prefix = match first {
        "rep" => Some(0xF3),
        "lock" => Some(0xF0),
        _ => None,
    };
    let (mnemonic, rest) = match prefix {
        Some(_) => split_mnemonic(after),
        None => (first, after),
    };
    let ops = parse_ops(rest)?;
    let prefix_applies = match first {
        "rep" => matches!(mnemonic, "movsb" | "stosb"),
        "lock" => {
            matches!(mnemonic, "xadd" | "cmpxchg" | "xchg")
                && matches!(ops.first(), Some(Op::Mem(_)))
        }
        _ => true,
    };
    if !prefix_applies {
        return Err(format!(
            "unsupported {first}-prefixed instruction for native exe emission: {trimmed}"
        ));
    }
    let enc = &mut Enc {
        buf,
        fixups,
        prefix,
    };
    if let Some(bytes) = fixed(mnemonic) {
        if !ops.is_empty() {
            return Err(format!("{mnemonic} takes no operands"));
        }
        enc.buf.extend(enc.prefix.take());
        enc.buf.extend_from_slice(bytes);
        return Ok(());
    }
    match mnemonic {
        "mov" => enc_mov(enc, &ops),
        "lea" => enc_lea(enc, &ops),
        "add" => enc_binop(enc, mnemonic, 0, &ops),
        "or" => enc_binop(enc, mnemonic, 1, &ops),
        "adc" => enc_binop(enc, mnemonic, 2, &ops),
        "sbb" => enc_binop(enc, mnemonic, 3, &ops),
        "and" => enc_binop(enc, mnemonic, 4, &ops),
        "sub" => enc_binop(enc, mnemonic, 5, &ops),
        "xor" => enc_binop(enc, mnemonic, 6, &ops),
        "cmp" => enc_binop(enc, mnemonic, 7, &ops),
        "test" => enc_test(enc, &ops),
        "not" => enc_unary(enc, mnemonic, 2, &ops),
        "neg" => enc_unary(enc, mnemonic, 3, &ops),
        "mul" => enc_unary(enc, mnemonic, 4, &ops),
        "div" => enc_unary(enc, mnemonic, 6, &ops),
        "idiv" => enc_unary(enc, mnemonic, 7, &ops),
        "imul" => enc_imul(enc, &ops),
        "rol" => enc_shift(enc, mnemonic, 0, &ops),
        "ror" => enc_shift(enc, mnemonic, 1, &ops),
        "shl" => enc_shift(enc, mnemonic, 4, &ops),
        "shr" => enc_shift(enc, mnemonic, 5, &ops),
        "sar" => enc_shift(enc, mnemonic, 7, &ops),
        "movzx" | "movsx" | "movsxd" => enc_extend(enc, mnemonic, &ops),
        "push" | "pop" => enc_push_pop(enc, mnemonic, &ops),
        "call" => enc_call(enc, &ops),
        "jmp" => enc_jmp(enc, long, &ops),
        "xchg" => enc_rm_reg(enc, mnemonic, &[0x87], &ops),
        "xadd" => enc_rm_reg(enc, mnemonic, &[0x0F, 0xC1], &ops),
        "cmpxchg" => enc_rm_reg(enc, mnemonic, &[0x0F, 0xB1], &ops),
        "hlt" | "cli" | "sti" | "in" | "out" | "invlpg" | "iretq" | "int" | "lgdt" | "lidt"
        | "ltr" | "lldt" | "smsw" | "lmsw" | "swapgs" | "sysenter" | "sysexit" | "wbinvd"
        | "invd" | "rdmsr" | "wrmsr" | "monitor" | "mwait" => Err(format!(
            "privileged instruction '{mnemonic}' is not permitted in a Linux userspace executable"
        )),
        _ => {
            if let Some(cc) = mnemonic.strip_prefix("set").and_then(cc_code) {
                enc_setcc(enc, cc, &ops)
            } else if let Some(cc) = mnemonic.strip_prefix('j').and_then(cc_code) {
                enc_jcc(enc, long, cc, &ops)
            } else {
                Err(format!(
                    "unsupported instruction for native exe emission: {mnemonic}"
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(text: &str) -> (Vec<u8>, Vec<Fixup>) {
        let mut buf = Vec::new();
        let mut fixups = Vec::new();
        encode_instruction(text, true, &mut buf, &mut fixups).unwrap();
        (buf, fixups)
    }

    #[test]
    fn encodes_the_verified_hello_payload_forms() {
        // The exact instruction forms of the physically verified 164-byte
        // experiment payload, encoded through the generic paths.
        assert_eq!(
            enc("mov rax, 1").0,
            vec![0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            enc("mov rdi, 1").0,
            vec![0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            enc("mov rdx, 11").0,
            vec![0x48, 0xC7, 0xC2, 0x0B, 0x00, 0x00, 0x00]
        );
        assert_eq!(enc("syscall").0, vec![0x0F, 0x05]);
        assert_eq!(
            enc("mov rax, 60").0,
            vec![0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00]
        );
        assert_eq!(enc("xor edi, edi").0, vec![0x31, 0xFF]);
    }

    #[test]
    fn encodes_register_and_memory_forms() {
        assert_eq!(enc("mov rbp, rsp").0, vec![0x48, 0x89, 0xE5]);
        assert_eq!(
            enc("mov qword ptr [rbp-8], rdi").0,
            vec![0x48, 0x89, 0x7D, 0xF8]
        );
        assert_eq!(
            enc("mov rax, qword ptr [rbp-16]").0,
            vec![0x48, 0x8B, 0x45, 0xF0]
        );
        assert_eq!(enc("mov rax, qword ptr [r11]").0, vec![0x49, 0x8B, 0x03]);
        assert_eq!(enc("mov qword ptr [r11], rax").0, vec![0x49, 0x89, 0x03]);
        assert_eq!(enc("lea r11, [rbp-8]").0, vec![0x4C, 0x8D, 0x5D, 0xF8]);
        assert_eq!(
            enc("lea rdi, [rdi+rcx-1]").0,
            vec![0x48, 0x8D, 0x7C, 0x0F, 0xFF]
        );
        assert_eq!(enc("push rbp").0, vec![0x55]);
        assert_eq!(enc("pop rbp").0, vec![0x5D]);
        assert_eq!(enc("push r12").0, vec![0x41, 0x54]);
        assert_eq!(enc("add rsp, 64").0, vec![0x48, 0x83, 0xC4, 0x40]);
        assert_eq!(
            enc("sub rsp, 144").0,
            vec![0x48, 0x81, 0xEC, 0x90, 0x00, 0x00, 0x00]
        );
        assert_eq!(enc("add rax, rcx").0, vec![0x48, 0x01, 0xC8]);
        assert_eq!(enc("cmp rax, rcx").0, vec![0x48, 0x39, 0xC8]);
        assert_eq!(enc("test rax, rax").0, vec![0x48, 0x85, 0xC0]);
        assert_eq!(enc("setne al").0, vec![0x0F, 0x95, 0xC0]);
        assert_eq!(enc("movzx rax, al").0, vec![0x48, 0x0F, 0xB6, 0xC0]);
        assert_eq!(
            enc("movzx rax, byte ptr [r11]").0,
            vec![0x49, 0x0F, 0xB6, 0x03]
        );
        assert_eq!(enc("movsxd rax, eax").0, vec![0x48, 0x63, 0xC0]);
        assert_eq!(enc("movsxd rax, dword ptr [r11]").0, vec![0x49, 0x63, 0x03]);
        assert_eq!(enc("shl rax, cl").0, vec![0x48, 0xD3, 0xE0]);
        assert_eq!(enc("sar rax, cl").0, vec![0x48, 0xD3, 0xF8]);
        assert_eq!(enc("mul rcx").0, vec![0x48, 0xF7, 0xE1]);
        assert_eq!(enc("div rcx").0, vec![0x48, 0xF7, 0xF1]);
        assert_eq!(enc("idiv rcx").0, vec![0x48, 0xF7, 0xF9]);
        assert_eq!(enc("cqo").0, vec![0x48, 0x99]);
        assert_eq!(enc("imul rax, rcx").0, vec![0x48, 0x0F, 0xAF, 0xC1]);
        assert_eq!(enc("neg rax").0, vec![0x48, 0xF7, 0xD8]);
        assert_eq!(enc("ret").0, vec![0xC3]);
        assert_eq!(enc("ud2").0, vec![0x0F, 0x0B]);
        assert_eq!(enc("pause").0, vec![0xF3, 0x90]);
        assert_eq!(enc("nop").0, vec![0x90]);
        assert_eq!(enc("rep movsb").0, vec![0xF3, 0xA4]);
        assert_eq!(enc("std").0, vec![0xFD]);
        assert_eq!(enc("cld").0, vec![0xFC]);
        assert_eq!(
            enc("mov rax, 4294967296").0,
            vec![0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(enc("mov byte ptr [rax], dil").0, vec![0x40, 0x88, 0x38]);
        assert_eq!(enc("mov word ptr [rsi], ax").0, vec![0x66, 0x89, 0x06]);
        assert_eq!(enc("xchg rax, r11").0, vec![0x49, 0x87, 0xC3]);
    }

    #[test]
    fn encodes_rip_relative_and_rel32_fixups() {
        let (buf, fixups) = enc("lea rax, [rip+MSG]");
        assert_eq!(&buf[..3], &[0x48, 0x8D, 0x05]);
        assert_eq!(fixups.len(), 1);
        assert!(matches!(&fixups[0].kind, FixupKind::RipRel32(s) if s == "MSG"));
        assert_eq!(fixups[0].at, 3);
        let (buf, fixups) = enc("call _O_mod__fn");
        assert_eq!(&buf[..1], &[0xE8]);
        assert!(matches!(&fixups[0].kind, FixupKind::Rel32(s) if s == "_O_mod__fn"));
        let (buf, _) = enc("jne .L_ocore_1_bb2");
        assert_eq!(&buf[..2], &[0x0F, 0x85]);
        let (_, fixups) = enc("jmp .L_done");
        assert!(matches!(&fixups[0].kind, FixupKind::Rel32(_)));
    }

    #[test]
    fn a_nearby_jump_takes_two_bytes() {
        for (text, expected) in [("jmp .L", [0xEB, 0]), ("jne .L", [0x75, 0])] {
            let (mut buf, mut fixups) = (Vec::new(), Vec::new());
            encode_instruction(text, false, &mut buf, &mut fixups).unwrap();
            assert_eq!(buf, expected, "{text}");
            assert_eq!(fixups[0].at, 1);
            assert_eq!(fixups[0].kind, FixupKind::Rel8(".L".to_string()));
        }
    }

    /// Expected bytes come from GNU as 2.42, not from this encoder.
    #[test]
    fn matches_gnu_as_on_forms_that_need_care() {
        for (text, expected) in [
            // r12 shares its low bits with rsp and needs a SIB byte; r13
            // shares them with rbp and needs a displacement. Over-aligned
            // frames address every local through r12.
            ("mov qword ptr [r12-8], rax", "49894424f8"),
            ("mov rax, qword ptr [r12-4096]", "498b842400f0ffff"),
            ("lea r11, [r12-64]", "4d8d5c24c0"),
            ("mov eax, dword ptr [r12]", "418b0424"),
            ("mov byte ptr [r13], al", "41884500"),
            ("add qword ptr [r13], rcx", "49014d00"),
            ("mov rax, qword ptr [rsp]", "488b0424"),
            ("lea rax, [rsp+r12*8+16]", "4a8d44e410"),
            ("mov rax, qword ptr [rbp]", "488b4500"),
            // The immediate follows ModRM and any displacement.
            ("shl rax, 1", "48d1e0"),
            ("shl rax, 4", "48c1e004"),
            ("sar rax, 63", "48c1f83f"),
            ("shr ecx, 31", "c1e91f"),
            ("rol dword ptr [rbp-8], 5", "c145f805"),
            // Constants are printed as unsigned 64-bit decimals.
            ("mov rax, 14695981039346656037", "48b825232284e49cf2cb"),
            ("mov rax, 9223372036854775808", "48b80000000000000080"),
            ("mov rax, -9223372036854775808", "48b80000000000000080"),
            ("mov rax, 18446744073709551615", "48c7c0ffffffff"),
            ("cmp eax, 4294967295", "83f8ff"),
            ("and rsp, -4096", "4881e400f0ffff"),
            ("sub rsp, 2147483647", "4881ecffffff7f"),
            ("add rax, 128", "480580000000"),
            ("and al, 1", "2401"),
            ("add r8, 128", "4981c080000000"),
            // Atomic intrinsics at every width.
            ("lock xadd byte ptr [r11], al", "f0410fc003"),
            ("lock xadd word ptr [r11], ax", "66f0410fc103"),
            ("lock xadd dword ptr [r11], eax", "f0410fc103"),
            ("lock xadd qword ptr [r11], rax", "f0490fc103"),
            ("lock cmpxchg byte ptr [r11], cl", "f0410fb00b"),
            ("lock cmpxchg word ptr [r11], cx", "66f0410fb10b"),
            ("lock cmpxchg dword ptr [r11], ecx", "f0410fb10b"),
            ("lock cmpxchg qword ptr [r11], rcx", "f0490fb10b"),
            ("xchg byte ptr [r11], al", "418603"),
            ("xchg word ptr [r11], ax", "66418703"),
            ("test r11, 7", "49f7c307000000"),
            // A 16-bit destination needs the operand-size prefix.
            ("movzx ax, byte ptr [r11]", "66410fb603"),
            ("movsx cx, dl", "660fbeca"),
            // Without a base, ModRM alone would mean [rip+disp32].
            ("mov eax, dword ptr [4096]", "8b042500100000"),
        ] {
            let bytes: String = enc(text).0.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(bytes, expected, "{text}");
        }
    }

    /// Each of these once encoded as some other instruction.
    #[test]
    fn rejects_operands_it_would_otherwise_misencode() {
        for text in [
            "add rax, 4294967295",
            "sub rsp, 2147483648",
            "mov eax, 4294967296",
            "mov al, 256",
            "push 4294967295",
            "shl rax, 256",
            "push eax",
            "pop r8w",
            "call eax",
            "jmp cx",
            "imul al, cl",
            "movzx rax, ah",
            "mov rax, qword ptr [eax]",
            "mov rax, qword ptr [rbp-5000000000]",
            "mov rax, qword ptr [rbp-rcx]",
            "rep mov rax, 1",
            "lock mov qword ptr [r11], rax",
            "lock xadd rcx, rax",
            // The fixup is measured from the end of its own field, so neither
            // an addend nor a trailing immediate can be represented yet.
            "lea rax, [rip+SYM+8]",
            "mov dword ptr [rip+SYM], 5",
        ] {
            let result = encode_instruction(text, true, &mut Vec::new(), &mut Vec::new());
            assert!(result.is_err(), "accepted: {text}");
        }
    }

    #[test]
    fn rejects_unsupported_and_privileged_instructions() {
        for bad in [
            "hlt",
            "cli",
            "sti",
            "in al, 0x60",
            "out 0x64, al",
            "iretq",
            "invlpg [rax]",
            "addss xmm0, xmm1",
            "frobnicate rax",
        ] {
            let mut buf = Vec::new();
            let mut fixups = Vec::new();
            assert!(
                encode_instruction(bad, true, &mut buf, &mut fixups).is_err(),
                "expected rejection: {}",
                bad
            );
        }
    }

    // Golden encodings below were produced by llvm-mc 21.1.8
    // (-triple=x86_64-unknown-linux-gnu -x86-asm-syntax=intel -show-encoding),
    // an assembler independent of this encoder. Each block pins one defect
    // found by tests/ocorec_native_exe_encoder_diff.py against revision
    // 41a0ff7f.

    #[test]
    fn r12_and_r13_bases_use_sib_and_displacement_rules() {
        // r12 (low bits 100) needs a SIB byte; r13 (low bits 101) cannot use
        // mod=00. The aligned-frame code path addresses every slot via r12.
        assert_eq!(
            enc("mov rax, qword ptr [r12-8]").0,
            vec![0x49, 0x8b, 0x44, 0x24, 0xf8]
        );
        assert_eq!(
            enc("mov qword ptr [r12-10384], rax").0,
            vec![0x49, 0x89, 0x84, 0x24, 0x70, 0xd7, 0xff, 0xff]
        );
        assert_eq!(
            enc("lea r11, [r12-8504]").0,
            vec![0x4d, 0x8d, 0x9c, 0x24, 0xc8, 0xde, 0xff, 0xff]
        );
        assert_eq!(
            enc("mov rcx, qword ptr [r12]").0,
            vec![0x49, 0x8b, 0x0c, 0x24]
        );
        assert_eq!(
            enc("mov rax, qword ptr [r13]").0,
            vec![0x49, 0x8b, 0x45, 0x00]
        );
        assert_eq!(
            enc("mov qword ptr [r13+8], r9").0,
            vec![0x4d, 0x89, 0x4d, 0x08]
        );
        assert_eq!(
            enc("mov rcx, qword ptr [r13+rax*4]").0,
            vec![0x49, 0x8b, 0x4c, 0x85, 0x00]
        );
    }

    #[test]
    fn absolute_addresses_use_sib_not_rip_relative() {
        assert_eq!(
            enc("mov rax, qword ptr [0x1000]").0,
            vec![0x48, 0x8b, 0x04, 0x25, 0x00, 0x10, 0x00, 0x00]
        );
    }

    #[test]
    fn unsigned_64_bit_constants_keep_their_bit_pattern() {
        // The code generator spells u64 constants in unsigned decimal.
        assert_eq!(
            enc("mov rax, 18446744073709551615").0,
            vec![0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff]
        );
        assert_eq!(
            enc("mov rax, 9223372036854775808").0,
            vec![0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]
        );
        assert_eq!(
            enc("mov rax, -9223372036854775808").0,
            vec![0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]
        );
        assert_eq!(
            enc("mov rdx, 18446744073709551614").0,
            vec![0x48, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn shift_counts_follow_modrm() {
        assert_eq!(enc("shl rax, 5").0, vec![0x48, 0xc1, 0xe0, 0x05]);
        assert_eq!(
            enc("sar qword ptr [rbp-8], 3").0,
            vec![0x48, 0xc1, 0x7d, 0xf8, 0x03]
        );
    }

    #[test]
    fn sixteen_bit_extension_destinations_carry_the_operand_size_prefix() {
        assert_eq!(enc("movzx ax, bl").0, vec![0x66, 0x0f, 0xb6, 0xc3]);
        assert_eq!(
            enc("movsx ax, byte ptr [rax]").0,
            vec![0x66, 0x0f, 0xbe, 0x00]
        );
        assert_eq!(enc("movzx eax, ah").0, vec![0x0f, 0xb6, 0xc4]);
    }

    fn refused(text: &str) -> String {
        let mut buf = vec![0xAA];
        let mut fixups = Vec::new();
        let err = encode_instruction(text, true, &mut buf, &mut fixups).expect_err(text);
        assert_eq!(
            buf,
            vec![0xAA],
            "a refused line must leave no partial bytes: {}",
            text
        );
        assert!(
            fixups.is_empty(),
            "a refused line must leave no fixups: {}",
            text
        );
        err
    }

    #[test]
    fn refuses_forms_it_cannot_encode_faithfully() {
        // High-byte registers with any REX bit (LLVM: "can't encode 'ah' in
        // an instruction requiring REX prefix").
        for bad in [
            "movzx rax, ah",
            "movsx r9d, bh",
            "test byte ptr [r9], ah",
            "xchg byte ptr [r9], ch",
            "mov byte ptr [r12-8], dh",
            "add ah, sil",
            "mov ah, r9b",
        ] {
            assert!(refused(bad).contains("high-byte"), "{}", bad);
        }
        // RIP-relative operands the exe linker cannot resolve faithfully.
        assert!(refused("lea rsi, [rip+SYM+8]").contains("symbol offset"));
        assert!(refused("lea rax, [rip+8]").contains("without a symbol"));
        for bad in [
            "mov dword ptr [rip+SYM], 5",
            "cmp qword ptr [rip+SYM], 0",
            "shl qword ptr [rip+SYM], 3",
        ] {
            assert!(refused(bad).contains("followed by an immediate"), "{}", bad);
        }
        // Values that do not fit their field are refused, never truncated.
        for bad in [
            "add rax, 2147483648",
            "and rax, 4294967295",
            "sub rsp, 3000000000",
            "push 2147483648",
            "imul rax, rcx, 2147483648",
            "test rax, 2147483648",
            "mov al, 256",
            "mov eax, 4294967296",
            "add qword ptr [rax], 2147483648",
            "shl rax, 256",
            "mov rax, qword ptr [rax+4294967296]",
            "mov rax, qword ptr [0x100000000]",
            "mov rax, 18446744073709551616",
        ] {
            refused(bad);
        }
    }

    #[test]
    fn refuses_forms_found_by_independent_review() {
        // Each of these was accepted and mis-encoded at 41a0ff7f and at the
        // first revision of this change; LLVM refuses or encodes them
        // differently (prefixes this encoder never emits).
        for bad in [
            // A sign needs a term behind it: two of them were read as one.
            "lea rax, [rax - -8]",
            "lea rax, [rax--8]",
            "lea rax, [rax+-8]",
            "lea rax, [rax+]",
            "lea rax, [-]",
            "lea rax, []",
            "imul al, cl",
            "imul cl, al, 3", // 8-bit imul has one operand
            "push ax",
            "pop ax",
            "push eax",
            "push ah",
            "push word ptr [rax]",
            "pop word ptr [rax]",
            "call eax",
            "call r9d",
            "jmp eax",
            "call ah",
            "call dword ptr [rax]",
            "jmp byte ptr [rax]",
            "mov rax, qword ptr [eax]",
            "lea rax, [r9d]",
            "mov rax, qword ptr [ax]",
            "lea rax, [ah]",
            "lea rax, [sil]",
            "mov rax, qword ptr [rbx+eax*4]", // address registers must be 64-bit
            "lea rax, [rbx-rcx]",
            "lea rax, [-rbx]",
            "lea rax, [rbx-rcx*4]",
            "lea rax, [rip-SYM]",
            "lea rax, [rax+rip+SYM]",
            "lea rax, [rip+SYM+rcx*4]",
            "lea rax, [rcx*4+rip+SYM]",
            "rep nop",
            "rep ret",
            "rep syscall",
            "rep imul rax, rcx",                  // rep only for string ops
            "lea rax, [rbx-9223372036854775808]", // overflow: refused, no panic
        ] {
            refused(bad);
        }
    }

    #[test]
    fn vector_check_matches_register_tokens_not_symbol_substrings() {
        let (_, fixups) = enc("call _O_m__save_xmm0");
        assert!(matches!(&fixups[0].kind, FixupKind::Rel32(s) if s == "_O_m__save_xmm0"));
        let (buf, fixups) = enc("call _O_probe__sym__symmetric");
        assert_eq!(&buf[..1], &[0xE8]);
        assert!(matches!(&fixups[0].kind, FixupKind::Rel32(s) if s == "_O_probe__sym__symmetric"));
        assert!(refused("movaps xmm0, xmm1").contains("floating-point/vector"));
        assert!(refused("vaddps ymm3, ymm1, ymm2").contains("floating-point/vector"));
    }
}
