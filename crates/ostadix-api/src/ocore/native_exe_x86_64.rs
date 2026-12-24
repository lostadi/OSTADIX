//! x86-64 native instruction encoder for the 'exe' emit kind.
//!
//! This encodes exactly the instruction subset that the O-core x86-64 code
//! generator emits (see codegen.rs). Every other mnemonic, privileged
//! instruction, floating-point/vector operation and inline-asm template line
//! is rejected with an explicit error. There is no fallback to an external
//! assembler and no silent truncation.

use super::native_exe::{Fixup, FixupKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reg {
    pub code: u8,
    pub size: u8,
    /// True for the 8-bit registers that only exist with a REX prefix
    /// (spl/bpl/sil/dil). ah/ch/dh/bh are the opposite: they require NO REX.
    pub rex8: bool,
}

pub fn parse_reg(name: &str) -> Option<Reg> {
    let r = |code: u8, size: u8, rex8: bool| Reg { code, size, rex8 };
    Some(match name {
        "rax" => r(0, 8, false), "rcx" => r(1, 8, false), "rdx" => r(2, 8, false),
        "rbx" => r(3, 8, false), "rsp" => r(4, 8, false), "rbp" => r(5, 8, false),
        "rsi" => r(6, 8, false), "rdi" => r(7, 8, false),
        "r8" => r(8, 8, false), "r9" => r(9, 8, false), "r10" => r(10, 8, false),
        "r11" => r(11, 8, false), "r12" => r(12, 8, false), "r13" => r(13, 8, false),
        "r14" => r(14, 8, false), "r15" => r(15, 8, false),
        "eax" => r(0, 4, false), "ecx" => r(1, 4, false), "edx" => r(2, 4, false),
        "ebx" => r(3, 4, false), "esp" => r(4, 4, false), "ebp" => r(5, 4, false),
        "esi" => r(6, 4, false), "edi" => r(7, 4, false),
        "r8d" => r(8, 4, false), "r9d" => r(9, 4, false), "r10d" => r(10, 4, false),
        "r11d" => r(11, 4, false), "r12d" => r(12, 4, false), "r13d" => r(13, 4, false),
        "r14d" => r(14, 4, false), "r15d" => r(15, 4, false),
        "ax" => r(0, 2, false), "cx" => r(1, 2, false), "dx" => r(2, 2, false),
        "bx" => r(3, 2, false), "sp" => r(4, 2, false), "bp" => r(5, 2, false),
        "si" => r(6, 2, false), "di" => r(7, 2, false),
        "r8w" => r(8, 2, false), "r9w" => r(9, 2, false), "r10w" => r(10, 2, false),
        "r11w" => r(11, 2, false), "r12w" => r(12, 2, false), "r13w" => r(13, 2, false),
        "r14w" => r(14, 2, false), "r15w" => r(15, 2, false),
        "al" => r(0, 1, false), "cl" => r(1, 1, false), "dl" => r(2, 1, false),
        "bl" => r(3, 1, false),
        "ah" => r(4, 1, false), "ch" => r(5, 1, false), "dh" => r(6, 1, false),
        "bh" => r(7, 1, false),
        "spl" => r(4, 1, true), "bpl" => r(5, 1, true), "sil" => r(6, 1, true),
        "dil" => r(7, 1, true),
        "r8b" => r(8, 1, true), "r9b" => r(9, 1, true), "r10b" => r(10, 1, true),
        "r11b" => r(11, 1, true), "r12b" => r(12, 1, true), "r13b" => r(13, 1, true),
        "r14b" => r(14, 1, true), "r15b" => r(15, 1, true),
        _ => return None,
    })
}

#[derive(Debug, Clone)]
pub struct Mem {
    pub size: Option<u8>,
    pub base: Option<Reg>,
    pub index: Option<Reg>,
    pub scale: u8,
    pub disp: i64,
    pub rip: bool,
    pub sym: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Op {
    Reg(Reg),
    Imm(i64),
    Sym(String),
    Mem(Mem),
}

/// Parse an integer literal as a 64-bit two's-complement bit pattern.
///
/// The code generator spells unsigned 64-bit constants in decimal, so values
/// up to u64::MAX are accepted and keep their bit pattern (18446744073709551615
/// is the pattern of -1); negative literals reach i64::MIN. Each use site then
/// checks that the value is representable at its operand width.
pub fn parse_i64(text: &str) -> Option<i64> {
    let (neg, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (radix, digits) = match digits.strip_prefix("0x") {
        Some(hex) => (16, hex),
        None => (10, digits),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let magnitude = u64::from_str_radix(digits, radix).ok()?;
    if neg {
        if magnitude > 1u64 << 63 {
            return None;
        }
        Some((magnitude as i64).wrapping_neg())
    } else {
        Some(magnitude as i64)
    }
}

/// An immediate is representable at an operand width when its 64-bit pattern
/// is the sign- or zero-extension of a value of that width. Anything else is
/// refused rather than truncated.
fn check_imm(value: i64, size: u8) -> Result<(), String> {
    let fits = match size {
        1 => (-128..=255).contains(&value),
        2 => (-32768..=65535).contains(&value),
        4 => (i32::MIN as i64..=u32::MAX as i64).contains(&value),
        _ => true,
    };
    if fits {
        Ok(())
    } else {
        Err(format!("immediate {} does not fit a {}-bit operand", value, u32::from(size) * 8))
    }
}

/// 64-bit operations other than mov encode a sign-extended 32-bit immediate.
fn check_simm32(value: i64) -> Result<(), String> {
    if (i32::MIN as i64..=i32::MAX as i64).contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "immediate {} is not a sign-extended 32-bit value; only mov can load a full 64-bit immediate",
            value
        ))
    }
}

/// Immediates for an operand of `size` bytes: narrow widths may hold any
/// value of that width; 64-bit forms hold a sign-extended imm32.
fn check_operand_imm(value: i64, size: u8) -> Result<(), String> {
    if size == 8 {
        check_simm32(value)
    } else {
        check_imm(value, size)
    }
}

fn is_vector_register(token: &str) -> bool {
    ["xmm", "ymm", "zmm"].iter().any(|prefix| {
        token
            .strip_prefix(prefix)
            .map_or(false, |n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    })
}

fn is_legacy_high_byte(op: &Op) -> bool {
    matches!(op, Op::Reg(r) if r.size == 1 && !r.rex8 && r.code >= 4 && r.code <= 7)
}

pub fn is_symbol(text: &str) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '.' || c == '$' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
}

fn parse_mem(inner: &str, size: Option<u8>) -> Result<Mem, String> {
    let mut mem = Mem { size, base: None, index: None, scale: 1, disp: 0, rip: false, sym: None };
    let mut normalized = String::from("+");
    normalized.push_str(inner);
    let mut terms: Vec<(i64, String)> = Vec::new();
    let mut sign = 1i64;
    let mut current = String::new();
    for c in normalized.chars() {
        if c == '+' || c == '-' {
            if !current.is_empty() {
                terms.push((sign, std::mem::take(&mut current)));
            }
            sign = if c == '-' { -1 } else { 1 };
        } else {
            current.push(c);
        }
    }
    if !current.is_empty() {
        terms.push((sign, current));
    }
    for (sign, term) in terms {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        if term == "rip" {
            if mem.rip {
                return Err(format!("duplicate rip in memory operand [{}]", inner));
            }
            if sign < 0 {
                return Err(format!("negated rip in memory operand [{}]", inner));
            }
            mem.rip = true;
            continue;
        }
        if let Some(star) = term.find('*') {
            let reg_name = term[..star].trim();
            let scale_text = term[star + 1..].trim();
            let index = parse_reg(reg_name)
                .ok_or_else(|| format!("bad index register in [{}]", inner))?;
            if sign < 0 {
                return Err(format!("negated index register in memory operand [{}]", inner));
            }
            if index.size != 8 {
                return Err(format!(
                    "address registers must be 64-bit (no address-size prefix is emitted) in [{}]",
                    inner
                ));
            }
            let scale = parse_i64(scale_text)
                .ok_or_else(|| format!("bad scale in [{}]", inner))?;
            mem.scale = match scale {
                1 => 1,
                2 => 2,
                4 => 4,
                8 => 8,
                other => return Err(format!("unsupported scale {} in [{}]", other, inner)),
            };
            if mem.index.is_some() {
                return Err(format!("multiple index registers in [{}]", inner));
            }
            mem.index = Some(index);
            continue;
        }
        if let Some(reg) = parse_reg(term) {
            if mem.rip {
                return Err(format!("register base combined with rip in [{}]", inner));
            }
            if sign < 0 {
                return Err(format!("negated register in memory operand [{}]", inner));
            }
            if reg.size != 8 {
                return Err(format!(
                    "address registers must be 64-bit (no address-size prefix is emitted) in [{}]",
                    inner
                ));
            }
            if mem.base.is_none() {
                mem.base = Some(reg);
            } else if mem.index.is_none() {
                mem.index = Some(reg);
                mem.scale = 1;
            } else {
                return Err(format!("too many registers in [{}]", inner));
            }
            continue;
        }
        if let Some(value) = parse_i64(term) {
            mem.disp = value
                .checked_mul(sign)
                .and_then(|term_value| mem.disp.checked_add(term_value))
                .ok_or_else(|| format!("displacement overflows in [{}]", inner))?;
            continue;
        }
        if is_symbol(term) {
            if sign < 0 {
                return Err(format!("negated symbol in memory operand [{}]", inner));
            }
            if mem.rip {
                if mem.sym.is_some() {
                    return Err(format!("multiple symbols in [{}]", inner));
                }
                mem.sym = Some(term.to_string());
                continue;
            }
            return Err(format!(
                "absolute symbol memory operand [{}] is not supported; use lea with [rip+sym]",
                inner
            ));
        }
        return Err(format!("unsupported memory term '{}' in [{}]", term, inner));
    }
    if mem.rip && (mem.base.is_some() || mem.index.is_some()) {
        return Err(format!("rip cannot be combined with a base or index register in [{}]", inner));
    }
    Ok(mem)
}

fn parse_operand(text: &str) -> Result<Op, String> {
    let mut s = text.trim();
    let mut size = None;
    for (prefix, sz) in [("qword ptr ", 8u8), ("dword ptr ", 4), ("word ptr ", 2), ("byte ptr ", 1)] {
        if let Some(rest) = s.strip_prefix(prefix) {
            size = Some(sz);
            s = rest.trim();
            break;
        }
    }
    if s.starts_with('[') {
        if !s.ends_with(']') {
            return Err(format!("unterminated memory operand: {}", text));
        }
        let inner = &s[1..s.len() - 1];
        return Ok(Op::Mem(parse_mem(inner, size)?));
    }
    if let Some(reg) = parse_reg(s) {
        return Ok(Op::Reg(reg));
    }
    if let Some(value) = parse_i64(s) {
        return Ok(Op::Imm(value));
    }
    if is_symbol(s) {
        return Ok(Op::Sym(s.to_string()));
    }
    Err(format!("unsupported operand: {}", text))
}

fn split_mnemonic(text: &str) -> (&str, &str) {
    match text.find(char::is_whitespace) {
        Some(i) => (&text[..i], text[i..].trim_start()),
        None => (text, ""),
    }
}

fn parse_ops(rest: &str) -> Result<Vec<Op>, String> {
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let mut ops = Vec::new();
    for part in rest.split(',') {
        ops.push(parse_operand(part)?);
    }
    Ok(ops)
}

fn need(ops: &[Op], n: usize) -> Result<(), String> {
    if ops.len() != n {
        Err(format!("instruction expects {} operands, got {}", n, ops.len()))
    } else {
        Ok(())
    }
}

fn mem_size(m: &Mem, other: Option<u8>) -> Result<u8, String> {
    match (m.size, other) {
        (Some(a), Some(b)) => {
            if a == b {
                Ok(a)
            } else {
                Err(format!("operand size mismatch: {} vs {}", a, b))
            }
        }
        (Some(a), None) => Ok(a),
        (None, Some(b)) => Ok(b),
        (None, None) => Err("memory operand without a size prefix".to_string()),
    }
}

/// REX high bits contributed by a memory operand and the modrm reg field.
fn rm_rex(mem: &Mem, reg: u8) -> (u8, u8, u8) {
    let r = reg >> 3;
    let x = mem.index.map(|i| i.code >> 3).unwrap_or(0);
    let b = mem.base.map(|b| b.code >> 3).unwrap_or(0);
    (r, x, b)
}

/// Legacy high-byte registers (ah/ch/dh/bh) cannot coexist with any REX.
fn check_rex8(regs: &[&Reg], rex_bits: u8, force: bool) -> Result<(), String> {
    for r in regs {
        if r.size == 1 && !r.rex8 && r.code >= 4 && (rex_bits != 0 || force) {
            return Err("legacy high-byte register (ah/ch/dh/bh) cannot be combined with a REX prefix".to_string());
        }
    }
    Ok(())
}

pub fn cc_code(cc: &str) -> Option<u8> {
    Some(match cc {
        "o" => 0, "no" => 1,
        "b" | "c" => 2, "ae" | "nb" | "nc" => 3,
        "e" | "z" => 4, "ne" | "nz" => 5,
        "be" | "na" => 6, "a" | "nbe" => 7,
        "s" => 8, "ns" => 9,
        "p" | "pe" => 10, "np" | "po" => 11,
        "l" | "nge" => 12, "ge" | "nl" => 13,
        "le" | "ng" => 14, "g" | "nle" => 15,
        _ => return None,
    })
}

struct Enc<'a> {
    buf: &'a mut Vec<u8>,
    fixups: &'a mut Vec<Fixup>,
    /// Set when a REX prefix was emitted for the current instruction; ah/ch/
    /// dh/bh cannot be encoded alongside one (they become spl/bpl/sil/dil).
    rex_emitted: bool,
}

impl<'a> Enc<'a> {
    fn byte(&mut self, b: u8) {
        self.buf.push(b);
    }
    fn bytes(&mut self, bs: &[u8]) {
        self.buf.extend_from_slice(bs);
    }
    /// Emit a REX prefix if any bit is set (or forced, for rex8-only registers).
    fn rex(&mut self, w: bool, r: u8, x: u8, b: u8, force: bool) {
        let bits = ((w as u8) << 3) | ((r & 1) << 2) | ((x & 1) << 1) | (b & 1);
        if bits != 0 || force {
            self.buf.push(0x40 | bits);
            self.rex_emitted = true;
        }
    }
    fn modrm(&mut self, m: u8, reg: u8, rm: u8) {
        self.buf.push((m << 6) | ((reg & 7) << 3) | (rm & 7));
    }
    fn imm8(&mut self, v: i64) {
        self.buf.push(v as u8);
    }
    fn imm16(&mut self, v: i64) {
        let v = v as u16;
        self.bytes(&[v as u8, (v >> 8) as u8]);
    }
    fn imm32(&mut self, v: i64) {
        let v = v as u32;
        self.bytes(&[v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8]);
    }
    fn imm64(&mut self, v: i64) {
        let v = v as u64;
        for i in 0..8 {
            self.buf.push((v >> (8 * i)) as u8);
        }
    }
    fn fits_i8(v: i64) -> bool {
        (-128..=127).contains(&v)
    }
    fn fits_i32(v: i64) -> bool {
        (i32::MIN as i64..=i32::MAX as i64).contains(&v)
    }

    /// Emit modrm/sib/disp for a memory operand with the given reg field.
    fn rm_mem(&mut self, mem: &Mem, reg: u8) -> Result<(), String> {
        if mem.rip {
            // The exe linker resolves a RIP-relative field to exactly its
            // symbol, relative to the end of the 4-byte field. A symbol offset
            // has no addend to carry it, and a bare [rip+N] has no symbol.
            let sym = match &mem.sym {
                Some(sym) => sym.clone(),
                None => {
                    return Err("a RIP-relative operand without a symbol is not supported by native exe emission"
                        .to_string())
                }
            };
            if mem.disp != 0 {
                return Err(format!(
                    "RIP-relative operand [rip+{}{:+}] carries a symbol offset; native exe emission resolves only the symbol itself",
                    sym, mem.disp
                ));
            }
            self.modrm(0, reg, 5);
            let at = self.buf.len();
            self.bytes(&[0, 0, 0, 0]);
            self.fixups.push(Fixup { at, kind: FixupKind::RipRel32(sym) });
            return Ok(());
        }
        let disp = mem.disp;
        if !Self::fits_i32(disp) {
            return Err(format!("displacement {} does not fit a signed 32-bit field", disp));
        }
        match (mem.base, mem.index) {
            (None, None) => {
                // Absolute [disp32]. In 64-bit mode mod=00 rm=101 means
                // [rip+disp32]; an absolute address needs a SIB byte with no
                // base (101) and no index (100).
                self.modrm(0, reg, 4);
                self.byte(0x25);
                self.imm32(disp);
            }
            (None, Some(i)) => {
                if i.code == 4 {
                    return Err("rsp cannot be used as an index register".to_string());
                }
                let scale_bits = match mem.scale {
                    1 => 0,
                    2 => 1,
                    4 => 2,
                    _ => 3,
                };
                let sib = (scale_bits << 6) | ((i.code & 7) << 3) | 5;
                self.modrm(0, reg, 4);
                self.byte(sib);
                self.imm32(disp);
            }
            (Some(b), idx) => {
                if let Some(i) = &idx {
                    if i.code == 4 {
                        return Err("rsp cannot be used as an index register".to_string());
                    }
                }
                // Only the low three bits of the base reach ModRM/SIB: rsp and
                // r12 (low bits 100) always need a SIB byte, and rbp and r13
                // (low bits 101) cannot use mod=00, which means "no base".
                let base_low = b.code & 7;
                let use_sib = idx.is_some() || base_low == 4;
                let mod_bits = if disp == 0 && base_low != 5 {
                    0
                } else if Self::fits_i8(disp) {
                    1
                } else {
                    2
                };
                if use_sib {
                    let index_code = match &idx {
                        Some(i) => i.code & 7,
                        None => 4,
                    };
                    let scale_bits = match mem.scale {
                        1 => 0,
                        2 => 1,
                        4 => 2,
                        _ => 3,
                    };
                    let sib = (scale_bits << 6) | (index_code << 3) | (b.code & 7);
                    self.modrm(mod_bits, reg, 4);
                    self.byte(sib);
                } else {
                    self.modrm(mod_bits, reg, b.code & 7);
                }
                match mod_bits {
                    1 => self.imm8(disp),
                    2 => self.imm32(disp),
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

fn enc_mov(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    need(ops, 2)?;
    if let (Op::Reg(d), Op::Imm(v)) = (&ops[0], &ops[1]) {
        check_imm(*v, d.size)?;
    }
    if let (Op::Mem(m), Op::Imm(v)) = (&ops[0], &ops[1]) {
        check_operand_imm(*v, mem_size(m, None)?)?;
    }
    match (&ops[0], &ops[1]) {
        (Op::Reg(d), Op::Imm(v)) => match d.size {
            1 => {
                check_rex8(&[d], d.code >> 3, d.rex8)?;
                enc.rex(false, 0, 0, d.code >> 3, d.rex8);
                enc.byte(0xB0 + (d.code & 7));
                enc.imm8(*v);
            }
            2 => {
                enc.byte(0x66);
                enc.rex(false, 0, 0, d.code >> 3, false);
                enc.byte(0xB8 + (d.code & 7));
                enc.imm16(*v);
            }
            4 => {
                enc.rex(false, 0, 0, d.code >> 3, false);
                enc.byte(0xB8 + (d.code & 7));
                enc.imm32(*v);
            }
            8 => {
                if Enc::fits_i32(*v) {
                    enc.rex(true, 0, 0, d.code >> 3, false);
                    enc.byte(0xC7);
                    enc.modrm(3, 0, d.code);
                    enc.imm32(*v);
                } else {
                    enc.rex(true, 0, 0, d.code >> 3, false);
                    enc.byte(0xB8 + (d.code & 7));
                    enc.imm64(*v);
                }
            }
            other => return Err(format!("unsupported mov register size {}", other)),
        },
        (Op::Reg(d), Op::Reg(s)) => {
            if d.size != s.size {
                return Err(format!("mov register size mismatch: {} vs {}", d.size, s.size));
            }
            let w = d.size == 8;
            let r = s.code >> 3;
            let b = d.code >> 3;
            check_rex8(&[d, s], (w as u8) << 3 | r << 2 | b, d.rex8 || s.rex8)?;
            if d.size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, 0, b, d.rex8 || s.rex8);
            enc.byte(if d.size == 1 { 0x88 } else { 0x89 });
            enc.modrm(3, s.code, d.code);
        }
        (Op::Mem(m), Op::Reg(s)) => {
            let size = mem_size(m, Some(s.size))?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, s.code);
            check_rex8(&[s], (w as u8) << 3 | r << 2 | x << 1 | b, s.rex8)?;
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, s.rex8);
            enc.byte(if size == 1 { 0x88 } else { 0x89 });
            enc.rm_mem(m, s.code)?;
        }
        (Op::Reg(d), Op::Mem(m)) => {
            let size = mem_size(m, Some(d.size))?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, d.code);
            check_rex8(&[d], (w as u8) << 3 | r << 2 | x << 1 | b, d.rex8)?;
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, d.rex8);
            enc.byte(if size == 1 { 0x8A } else { 0x8B });
            enc.rm_mem(m, d.code)?;
        }
        (Op::Mem(m), Op::Imm(v)) => {
            let size = mem_size(m, None)?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, 0);
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, false);
            enc.byte(if size == 1 { 0xC6 } else { 0xC7 });
            enc.rm_mem(m, 0)?;
            match size {
                1 => enc.imm8(*v),
                2 => enc.imm16(*v),
                4 => enc.imm32(*v),
                8 => {
                    if !Enc::fits_i32(*v) {
                        return Err("a 64-bit immediate to memory needs a register; not emitted by codegen".to_string());
                    }
                    enc.imm32(*v);
                }
                other => return Err(format!("unsupported mov memory size {}", other)),
            }
        }
        (Op::Sym(_), _) | (_, Op::Sym(_)) => {
            return Err("a symbol as a mov operand is not supported; use lea reg, [rip+sym]".to_string())
        }
        _ => return Err("unsupported mov operand combination".to_string()),
    }
    Ok(())
}

fn enc_lea(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    need(ops, 2)?;
    match (&ops[0], &ops[1]) {
        (Op::Reg(d), Op::Mem(m)) => {
            if d.size != 8 && d.size != 4 {
                return Err("lea requires a 32- or 64-bit destination register".to_string());
            }
            let w = d.size == 8;
            let (r, x, b) = rm_rex(m, d.code);
            enc.rex(w, r, x, b, false);
            enc.byte(0x8D);
            enc.rm_mem(m, d.code)?;
            Ok(())
        }
        _ => Err("lea requires a register destination and a memory source".to_string()),
    }
}

fn enc_binop(enc: &mut Enc, mnemonic: &str, ops: &[Op]) -> Result<(), String> {
    need(ops, 2)?;
    let digit: u8 = match mnemonic {
        "add" => 0, "or" => 1, "adc" => 2, "sbb" => 3,
        "and" => 4, "sub" => 5, "xor" => 6, "cmp" => 7,
        _ => return Err(format!("not a binary op: {}", mnemonic)),
    };
    let rm_op: u8 = match digit {
        0 => 0x01, 1 => 0x09, 2 => 0x11, 3 => 0x19,
        4 => 0x21, 5 => 0x29, 6 => 0x31, _ => 0x39,
    };
    match (&ops[0], &ops[1]) {
        (Op::Reg(d), Op::Imm(v)) => check_operand_imm(*v, d.size)?,
        (Op::Mem(m), Op::Imm(v)) => check_operand_imm(*v, mem_size(m, None)?)?,
        _ => {}
    }
    match (&ops[0], &ops[1]) {
        (Op::Reg(d), Op::Reg(s)) => {
            if d.size != s.size {
                return Err(format!("{} register size mismatch: {} vs {}", mnemonic, d.size, s.size));
            }
            let size = d.size;
            let w = size == 8;
            let r = s.code >> 3;
            let b = d.code >> 3;
            check_rex8(&[d, s], (w as u8) << 3 | r << 2 | b, d.rex8 || s.rex8)?;
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, 0, b, d.rex8 || s.rex8);
            enc.byte(if size == 1 { rm_op - 1 } else { rm_op });
            enc.modrm(3, s.code, d.code);
        }
        (Op::Reg(d), Op::Imm(v)) => {
            let size = d.size;
            let w = size == 8;
            check_rex8(&[d], (w as u8) << 3 | (d.code >> 3), d.rex8)?;
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, 0, 0, d.code >> 3, d.rex8);
            if size == 1 {
                enc.byte(0x80);
                enc.modrm(3, digit, d.code);
                enc.imm8(*v);
            } else if Enc::fits_i8(*v) {
                enc.byte(0x83);
                enc.modrm(3, digit, d.code);
                enc.imm8(*v);
            } else {
                enc.byte(0x81);
                enc.modrm(3, digit, d.code);
                if size == 2 {
                    enc.imm16(*v);
                } else {
                    enc.imm32(*v);
                }
            }
        }
        (Op::Mem(m), Op::Reg(s)) => {
            let size = mem_size(m, Some(s.size))?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, s.code);
            check_rex8(&[s], (w as u8) << 3 | r << 2 | x << 1 | b, s.rex8)?;
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, s.rex8);
            enc.byte(if size == 1 { rm_op - 1 } else { rm_op });
            enc.rm_mem(m, s.code)?;
        }
        (Op::Reg(d), Op::Mem(m)) => {
            let size = mem_size(m, Some(d.size))?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, d.code);
            check_rex8(&[d], (w as u8) << 3 | r << 2 | x << 1 | b, d.rex8)?;
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, d.rex8);
            enc.byte(if size == 1 { rm_op + 1 } else { rm_op + 2 });
            enc.rm_mem(m, d.code)?;
        }
        (Op::Mem(m), Op::Imm(v)) => {
            let size = mem_size(m, None)?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, 0);
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, false);
            if size == 1 {
                enc.byte(0x80);
                enc.rm_mem(m, digit)?;
                enc.imm8(*v);
            } else if Enc::fits_i8(*v) {
                enc.byte(0x83);
                enc.rm_mem(m, digit)?;
                enc.imm8(*v);
            } else {
                enc.byte(0x81);
                enc.rm_mem(m, digit)?;
                if size == 2 {
                    enc.imm16(*v);
                } else {
                    enc.imm32(*v);
                }
            }
        }
        _ => return Err(format!("unsupported {} operand combination", mnemonic)),
    }
    Ok(())
}

fn enc_test(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    need(ops, 2)?;
    match (&ops[0], &ops[1]) {
        (Op::Reg(d), Op::Imm(v)) => check_operand_imm(*v, d.size)?,
        (Op::Mem(m), Op::Imm(v)) => check_operand_imm(*v, mem_size(m, None)?)?,
        _ => {}
    }
    match (&ops[0], &ops[1]) {
        (Op::Reg(d), Op::Reg(s)) => {
            if d.size != s.size {
                return Err(format!("test register size mismatch: {} vs {}", d.size, s.size));
            }
            let w = d.size == 8;
            let r = s.code >> 3;
            let b = d.code >> 3;
            check_rex8(&[d, s], (w as u8) << 3 | r << 2 | b, d.rex8 || s.rex8)?;
            if d.size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, 0, b, d.rex8 || s.rex8);
            enc.byte(if d.size == 1 { 0x84 } else { 0x85 });
            enc.modrm(3, s.code, d.code);
        }
        (Op::Mem(m), Op::Reg(s)) => {
            let size = mem_size(m, Some(s.size))?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, s.code);
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, s.rex8);
            enc.byte(if size == 1 { 0x84 } else { 0x85 });
            enc.rm_mem(m, s.code)?;
        }
        (Op::Reg(d), Op::Imm(v)) => {
            let w = d.size == 8;
            check_rex8(&[d], (w as u8) << 3 | (d.code >> 3), d.rex8)?;
            if d.size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, 0, 0, d.code >> 3, d.rex8);
            enc.byte(if d.size == 1 { 0xF6 } else { 0xF7 });
            enc.modrm(3, 0, d.code);
            if d.size == 2 {
                enc.imm16(*v);
            } else if d.size == 1 {
                enc.imm8(*v);
            } else {
                enc.imm32(*v);
            }
        }
        (Op::Mem(m), Op::Imm(v)) => {
            let size = mem_size(m, None)?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, 0);
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, false);
            enc.byte(if size == 1 { 0xF6 } else { 0xF7 });
            enc.rm_mem(m, 0)?;
            if size == 2 {
                enc.imm16(*v);
            } else if size == 1 {
                enc.imm8(*v);
            } else {
                enc.imm32(*v);
            }
        }
        _ => return Err("unsupported test operand combination".to_string()),
    }
    Ok(())
}

fn enc_group_f7(enc: &mut Enc, mnemonic: &str, ops: &[Op]) -> Result<(), String> {
    need(ops, 1)?;
    let digit: u8 = match mnemonic {
        "not" => 2, "neg" => 3, "mul" => 4, "imul" => 5, "div" => 6, "idiv" => 7,
        _ => return Err(format!("not an F7 group op: {}", mnemonic)),
    };
    match &ops[0] {
        Op::Reg(r) => {
            let w = r.size == 8;
            check_rex8(&[r], (w as u8) << 3 | (r.code >> 3), r.rex8)?;
            if r.size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, 0, 0, r.code >> 3, r.rex8);
            enc.byte(if r.size == 1 { 0xF6 } else { 0xF7 });
            enc.modrm(3, digit, r.code);
        }
        Op::Mem(m) => {
            let size = mem_size(m, None)?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, 0);
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, false);
            enc.byte(if size == 1 { 0xF6 } else { 0xF7 });
            enc.rm_mem(m, digit)?;
        }
        _ => return Err(format!("{} requires a register or memory operand", mnemonic)),
    }
    Ok(())
}

fn enc_imul(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    if ops.len() >= 2 {
        if let Op::Reg(d) = &ops[0] {
            if d.size == 1 {
                return Err("8-bit imul exists only in its one-operand form".to_string());
            }
        }
    }
    if let Some(Op::Imm(v)) = ops.last() {
        if let Op::Reg(d) = &ops[0] {
            if d.size == 1 {
                return Err("imul has no 8-bit immediate form".to_string());
            }
            check_operand_imm(*v, d.size)?;
        }
    }
    match ops.len() {
        1 => enc_group_f7(enc, "imul", ops),
        2 => match (&ops[0], &ops[1]) {
            (Op::Reg(d), Op::Reg(s)) => {
                if d.size != s.size {
                    return Err(format!("imul register size mismatch: {} vs {}", d.size, s.size));
                }
                let w = d.size == 8;
                check_rex8(&[d, s], (w as u8) << 3 | (d.code >> 3) << 2 | (s.code >> 3), d.rex8 || s.rex8)?;
                if d.size == 2 {
                    enc.byte(0x66);
                }
                enc.rex(w, d.code >> 3, 0, s.code >> 3, d.rex8 || s.rex8);
                enc.bytes(&[0x0F, 0xAF]);
                enc.modrm(3, d.code, s.code);
                Ok(())
            }
            (Op::Reg(d), Op::Imm(v)) => {
                let w = d.size == 8;
                if d.size == 2 {
                    enc.byte(0x66);
                }
                enc.rex(w, d.code >> 3, 0, d.code >> 3, d.rex8);
                if Enc::fits_i8(*v) {
                    enc.byte(0x6B);
                    enc.modrm(3, d.code, d.code);
                    enc.imm8(*v);
                } else {
                    enc.byte(0x69);
                    enc.modrm(3, d.code, d.code);
                    if d.size == 2 {
                        enc.imm16(*v);
                    } else {
                        enc.imm32(*v);
                    }
                }
                Ok(())
            }
            _ => Err("imul two-operand form requires register operands".to_string()),
        },
        3 => match (&ops[0], &ops[1], &ops[2]) {
            (Op::Reg(d), Op::Reg(s), Op::Imm(v)) => {
                if d.size != s.size {
                    return Err("imul register size mismatch".to_string());
                }
                let w = d.size == 8;
                if d.size == 2 {
                    enc.byte(0x66);
                }
                enc.rex(w, d.code >> 3, 0, s.code >> 3, d.rex8 || s.rex8);
                if Enc::fits_i8(*v) {
                    enc.byte(0x6B);
                    enc.modrm(3, d.code, s.code);
                    enc.imm8(*v);
                } else {
                    enc.byte(0x69);
                    enc.modrm(3, d.code, s.code);
                    if d.size == 2 {
                        enc.imm16(*v);
                    } else {
                        enc.imm32(*v);
                    }
                }
                Ok(())
            }
            _ => Err("imul three-operand form requires reg, reg, imm".to_string()),
        },
        _ => Err("imul expects 1, 2 or 3 operands".to_string()),
    }
}

fn enc_shift(enc: &mut Enc, mnemonic: &str, ops: &[Op]) -> Result<(), String> {
    need(ops, 2)?;
    let digit: u8 = match mnemonic {
        "rol" => 0, "ror" => 1, "shl" => 4, "shr" => 5, "sar" => 7,
        _ => return Err(format!("not a shift: {}", mnemonic)),
    };
    let size = match &ops[0] {
        Op::Reg(r) => r.size,
        Op::Mem(m) => mem_size(m, None)?,
        _ => return Err(format!("{} destination must be a register or memory", mnemonic)),
    };
    let w = size == 8;
    match &ops[1] {
        Op::Reg(r) if r.size == 1 && r.code == 1 => {
            match &ops[0] {
                Op::Reg(d) => {
                    check_rex8(&[d], (w as u8) << 3 | (d.code >> 3), d.rex8)?;
                    if size == 2 {
                        enc.byte(0x66);
                    }
                    enc.rex(w, 0, 0, d.code >> 3, d.rex8);
                    enc.byte(if size == 1 { 0xD2 } else { 0xD3 });
                    enc.modrm(3, digit, d.code);
                }
                Op::Mem(m) => {
                    let (r, x, b) = rm_rex(m, 0);
                    if size == 2 {
                        enc.byte(0x66);
                    }
                    enc.rex(w, r, x, b, false);
                    enc.byte(if size == 1 { 0xD2 } else { 0xD3 });
                    enc.rm_mem(m, digit)?;
                }
                _ => unreachable!(),
            }
        }
        Op::Imm(v) => {
            let count = *v;
            if !(0..=255).contains(&count) {
                return Err(format!("{} count {} does not fit an unsigned 8-bit immediate", mnemonic, count));
            }
            // The count byte follows ModRM (and any SIB/displacement).
            match &ops[0] {
                Op::Reg(d) => {
                    check_rex8(&[d], (w as u8) << 3 | (d.code >> 3), d.rex8)?;
                    if size == 2 {
                        enc.byte(0x66);
                    }
                    enc.rex(w, 0, 0, d.code >> 3, d.rex8);
                    if count == 1 {
                        enc.byte(if size == 1 { 0xD0 } else { 0xD1 });
                        enc.modrm(3, digit, d.code);
                    } else {
                        enc.byte(if size == 1 { 0xC0 } else { 0xC1 });
                        enc.modrm(3, digit, d.code);
                        enc.imm8(count);
                    }
                }
                Op::Mem(m) => {
                    let (r, x, b) = rm_rex(m, 0);
                    if size == 2 {
                        enc.byte(0x66);
                    }
                    enc.rex(w, r, x, b, false);
                    if count == 1 {
                        enc.byte(if size == 1 { 0xD0 } else { 0xD1 });
                        enc.rm_mem(m, digit)?;
                    } else {
                        enc.byte(if size == 1 { 0xC0 } else { 0xC1 });
                        enc.rm_mem(m, digit)?;
                        enc.imm8(count);
                    }
                }
                _ => unreachable!(),
            }
        }
        _ => return Err(format!("{} count must be cl or an immediate", mnemonic)),
    }
    Ok(())
}

fn enc_movext(enc: &mut Enc, mnemonic: &str, ops: &[Op]) -> Result<(), String> {
    need(ops, 2)?;
    let d = match &ops[0] {
        Op::Reg(r) => *r,
        _ => return Err(format!("{} destination must be a register", mnemonic)),
    };
    let (src_size, _src_is_mem) = match &ops[1] {
        Op::Reg(r) => (r.size, false),
        Op::Mem(m) => (mem_size(m, None)?, true),
        _ => return Err(format!("{} source must be a register or memory", mnemonic)),
    };
    let opcode2: u8 = match mnemonic {
        "movzx" => match src_size {
            1 => 0xB6,
            2 => 0xB7,
            other => return Err(format!("movzx source size {} not supported", other)),
        },
        "movsx" => match src_size {
            1 => 0xBE,
            2 => 0xBF,
            other => return Err(format!("movsx source size {} not supported", other)),
        },
        "movsxd" => {
            if src_size != 4 {
                return Err("movsxd source must be 32-bit".to_string());
            }
            if d.size != 8 {
                return Err("movsxd destination must be 64-bit".to_string());
            }
            0x63
        }
        _ => return Err(format!("not an extension move: {}", mnemonic)),
    };
    if d.size <= src_size && mnemonic != "movsxd" {
        return Err(format!("{} destination must be wider than its source", mnemonic));
    }
    let w = d.size == 8;
    if d.size == 2 {
        // A 16-bit destination needs the operand-size prefix; without it the
        // instruction writes a 32-bit register and zeroes bits 16..64.
        enc.byte(0x66);
    }
    match &ops[1] {
        Op::Reg(s) => {
            check_rex8(&[s], (w as u8) << 3 | (d.code >> 3) << 2 | (s.code >> 3), d.rex8 || s.rex8)?;
            enc.rex(w, d.code >> 3, 0, s.code >> 3, d.rex8 || s.rex8);
            if mnemonic == "movsxd" {
                enc.byte(opcode2);
            } else {
                enc.bytes(&[0x0F, opcode2]);
            }
            enc.modrm(3, d.code, s.code);
        }
        Op::Mem(m) => {
            let (r, x, b) = rm_rex(m, d.code);
            enc.rex(w, r, x, b, d.rex8);
            if mnemonic == "movsxd" {
                enc.byte(opcode2);
            } else {
                enc.bytes(&[0x0F, opcode2]);
            }
            enc.rm_mem(m, d.code)?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// push/pop/call/jmp in 64-bit mode: register operands must be 64-bit, and a
/// memory operand must be qword-sized (or unsized, which means qword here).
/// Other widths need prefixes this encoder does not emit, or do not exist.
fn check_stack_or_branch_operand(mnemonic: &str, op: &Op) -> Result<(), String> {
    match op {
        Op::Reg(r) if r.size != 8 => Err(format!("{} supports 64-bit registers only", mnemonic)),
        Op::Mem(m) if matches!(m.size, Some(size) if size != 8) => {
            Err(format!("{} supports qword memory operands only", mnemonic))
        }
        _ => Ok(()),
    }
}

fn enc_push(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    need(ops, 1)?;
    check_stack_or_branch_operand("push", &ops[0])?;
    match &ops[0] {
        Op::Reg(r) => {
            check_rex8(&[r], r.code >> 3, r.rex8)?;
            enc.rex(false, 0, 0, r.code >> 3, r.rex8);
            enc.byte(0x50 + (r.code & 7));
        }
        Op::Imm(v) => {
            check_simm32(*v)?;
            if Enc::fits_i8(*v) {
                enc.byte(0x6A);
                enc.imm8(*v);
            } else {
                enc.byte(0x68);
                enc.imm32(*v);
            }
        }
        Op::Mem(m) => {
            let (r, x, b) = rm_rex(m, 0);
            enc.rex(false, r, x, b, false);
            enc.byte(0xFF);
            enc.rm_mem(m, 6)?;
        }
        _ => return Err("push requires a register, immediate or memory operand".to_string()),
    }
    Ok(())
}

fn enc_pop(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    need(ops, 1)?;
    check_stack_or_branch_operand("pop", &ops[0])?;
    match &ops[0] {
        Op::Reg(r) => {
            check_rex8(&[r], r.code >> 3, r.rex8)?;
            enc.rex(false, 0, 0, r.code >> 3, r.rex8);
            enc.byte(0x58 + (r.code & 7));
        }
        Op::Mem(m) => {
            let (r, x, b) = rm_rex(m, 0);
            enc.rex(false, r, x, b, false);
            enc.byte(0x8F);
            enc.rm_mem(m, 0)?;
        }
        _ => return Err("pop requires a register or memory operand".to_string()),
    }
    Ok(())
}

fn enc_rel32(enc: &mut Enc, opcode: &[u8], sym: &str) -> Result<(), String> {
    enc.bytes(opcode);
    let at = enc.buf.len();
    enc.bytes(&[0, 0, 0, 0]);
    enc.fixups.push(Fixup { at, kind: FixupKind::Rel32(sym.to_string()) });
    Ok(())
}

fn enc_call(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    need(ops, 1)?;
    check_stack_or_branch_operand("call", &ops[0])?;
    match &ops[0] {
        Op::Sym(s) => enc_rel32(enc, &[0xE8], s),
        Op::Reg(r) => {
            enc.rex(false, 0, 0, r.code >> 3, r.rex8);
            enc.byte(0xFF);
            enc.modrm(3, 2, r.code);
            Ok(())
        }
        Op::Mem(m) => {
            let (r, x, b) = rm_rex(m, 0);
            enc.rex(false, r, x, b, false);
            enc.byte(0xFF);
            enc.rm_mem(m, 2)
        }
        _ => Err("call requires a symbol, register or memory operand".to_string()),
    }
}

fn enc_jmp(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    need(ops, 1)?;
    check_stack_or_branch_operand("jmp", &ops[0])?;
    match &ops[0] {
        Op::Sym(s) => enc_rel32(enc, &[0xE9], s),
        Op::Reg(r) => {
            enc.rex(false, 0, 0, r.code >> 3, r.rex8);
            enc.byte(0xFF);
            enc.modrm(3, 4, r.code);
            Ok(())
        }
        Op::Mem(m) => {
            let (r, x, b) = rm_rex(m, 0);
            enc.rex(false, r, x, b, false);
            enc.byte(0xFF);
            enc.rm_mem(m, 4)
        }
        _ => Err("jmp requires a symbol, register or memory operand".to_string()),
    }
}

fn enc_jcc(enc: &mut Enc, cc_text: &str, ops: &[Op]) -> Result<(), String> {
    let cc = cc_code(cc_text).ok_or_else(|| format!("unknown condition code: {}", cc_text))?;
    need(ops, 1)?;
    match &ops[0] {
        Op::Sym(s) => enc_rel32(enc, &[0x0F, 0x80 + cc], s),
        _ => Err("jcc requires a label operand".to_string()),
    }
}

fn enc_setcc(enc: &mut Enc, cc_text: &str, ops: &[Op]) -> Result<(), String> {
    let cc = cc_code(cc_text).ok_or_else(|| format!("unknown condition code: {}", cc_text))?;
    need(ops, 1)?;
    match &ops[0] {
        Op::Reg(r) if r.size == 1 => {
            check_rex8(&[r], r.code >> 3, r.rex8)?;
            enc.rex(false, 0, 0, r.code >> 3, r.rex8);
            enc.bytes(&[0x0F, 0x90 + cc]);
            enc.modrm(3, 0, r.code);
            Ok(())
        }
        _ => Err("setcc requires an 8-bit register operand".to_string()),
    }
}

fn enc_xchg(enc: &mut Enc, ops: &[Op]) -> Result<(), String> {
    need(ops, 2)?;
    match (&ops[0], &ops[1]) {
        (Op::Reg(a), Op::Reg(b)) => {
            if a.size != b.size {
                return Err("xchg register size mismatch".to_string());
            }
            let w = a.size == 8;
            check_rex8(&[a, b], (w as u8) << 3 | (a.code >> 3) << 2 | (b.code >> 3), a.rex8 || b.rex8)?;
            if a.size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, a.code >> 3, 0, b.code >> 3, a.rex8 || b.rex8);
            enc.byte(if a.size == 1 { 0x86 } else { 0x87 });
            enc.modrm(3, a.code, b.code);
        }
        (Op::Mem(m), Op::Reg(s)) => {
            let size = mem_size(m, Some(s.size))?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, s.code);
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, s.rex8);
            enc.byte(if size == 1 { 0x86 } else { 0x87 });
            enc.rm_mem(m, s.code)?;
        }
        (Op::Reg(d), Op::Mem(m)) => {
            let size = mem_size(m, Some(d.size))?;
            let w = size == 8;
            let (r, x, b) = rm_rex(m, d.code);
            if size == 2 {
                enc.byte(0x66);
            }
            enc.rex(w, r, x, b, d.rex8);
            enc.byte(if size == 1 { 0x86 } else { 0x87 });
            enc.rm_mem(m, d.code)?;
        }
        _ => return Err("xchg requires two registers or memory and register".to_string()),
    }
    Ok(())
}

/// Encode one assembly line (already trimmed, no label) into buf, recording
/// fixups with absolute offsets into buf. Any instruction outside the
/// supported subset is an explicit error.
pub fn encode_instruction(text: &str, buf: &mut Vec<u8>, fixups: &mut Vec<Fixup>) -> Result<(), String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty instruction".to_string());
    }
    if trimmed
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(is_vector_register)
    {
        return Err(format!(
            "floating-point/vector instruction is not supported by native exe emission: {}",
            trimmed
        ));
    }
    let start = buf.len();
    let fixup_start = fixups.len();
    let mut enc = Enc { buf: &mut *buf, fixups: &mut *fixups, rex_emitted: false };
    let mut result = encode_one(&mut enc, trimmed);
    let rex_emitted = enc.rex_emitted;
    // Instruction-level invariants that no single operand form can check.
    if result.is_ok() {
        let (first, rest) = split_mnemonic(trimmed);
        let operand_text = if first == "rep" { split_mnemonic(rest).1 } else { rest };
        let names_high_byte = parse_ops(operand_text)
            .map(|ops| ops.iter().any(is_legacy_high_byte))
            .unwrap_or(false);
        let end = buf.len();
        if names_high_byte && rex_emitted {
            result = Err(format!(
                "legacy high-byte register (ah/ch/dh/bh) cannot be encoded with a REX prefix: {}",
                trimmed
            ));
        } else if fixups[fixup_start..]
            .iter()
            .any(|f| matches!(f.kind, FixupKind::RipRel32(_)) && f.at + 4 != end)
        {
            result = Err(format!(
                "RIP-relative operand followed by an immediate is not supported by native exe emission (the field is resolved relative to its own end): {}",
                trimmed
            ));
        }
    }
    if result.is_err() {
        // A refused line leaves no partial bytes or fixups behind.
        buf.truncate(start);
        fixups.truncate(fixup_start);
    }
    result
}

fn encode_one(enc: &mut Enc, trimmed: &str) -> Result<(), String> {
    let (first, rest) = split_mnemonic(trimmed);
    let mut prefix: Vec<u8> = Vec::new();
    let (mnemonic, rest) = if first == "rep" {
        prefix.push(0xF3);
        let (next, rest2) = split_mnemonic(rest);
        if !matches!(next, "movsb" | "stosb") {
            // F3 changes other instructions' meaning (rep nop is pause).
            return Err(format!("rep is supported only with movsb and stosb, not {}", next));
        }
        (next, rest2)
    } else if first == "lock" {
        return Err("lock-prefixed (atomic) instructions are not supported by native exe emission v1".to_string());
    } else {
        (first, rest)
    };
    let ops = parse_ops(rest)?;
    for b in &prefix {
        enc.byte(*b);
    }
    match mnemonic {
        "mov" => enc_mov(enc, &ops),
        "lea" => enc_lea(enc, &ops),
        "add" | "or" | "and" | "sub" | "xor" | "cmp" | "adc" | "sbb" => enc_binop(enc, mnemonic, &ops),
        "test" => enc_test(enc, &ops),
        "neg" | "not" | "mul" | "div" | "idiv" => enc_group_f7(enc, mnemonic, &ops),
        "imul" => enc_imul(enc, &ops),
        "cqo" => {
            need(&ops, 0)?;
            enc.rex(true, 0, 0, 0, false);
            enc.byte(0x99);
            Ok(())
        }
        "cdq" => {
            need(&ops, 0)?;
            enc.byte(0x99);
            Ok(())
        }
        "shl" | "shr" | "sar" | "rol" | "ror" => enc_shift(enc, mnemonic, &ops),
        "movzx" | "movsx" | "movsxd" => enc_movext(enc, mnemonic, &ops),
        "push" => enc_push(enc, &ops),
        "pop" => enc_pop(enc, &ops),
        "call" => enc_call(enc, &ops),
        "jmp" => enc_jmp(enc, &ops),
        "xchg" => enc_xchg(enc, &ops),
        "ret" => {
            need(&ops, 0)?;
            enc.byte(0xC3);
            Ok(())
        }
        "nop" => {
            need(&ops, 0)?;
            enc.byte(0x90);
            Ok(())
        }
        "syscall" => {
            need(&ops, 0)?;
            enc.bytes(&[0x0F, 0x05]);
            Ok(())
        }
        "ud2" => {
            need(&ops, 0)?;
            enc.bytes(&[0x0F, 0x0B]);
            Ok(())
        }
        "cld" => {
            need(&ops, 0)?;
            enc.byte(0xFC);
            Ok(())
        }
        "std" => {
            need(&ops, 0)?;
            enc.byte(0xFD);
            Ok(())
        }
        "pushfq" => {
            need(&ops, 0)?;
            enc.byte(0x9C);
            Ok(())
        }
        "popfq" => {
            need(&ops, 0)?;
            enc.byte(0x9D);
            Ok(())
        }
        "movsb" => {
            need(&ops, 0)?;
            enc.byte(0xA4);
            Ok(())
        }
        "stosb" => {
            need(&ops, 0)?;
            enc.byte(0xAA);
            Ok(())
        }
        "hlt" | "cli" | "sti" | "in" | "out" | "invlpg" | "iretq" | "int" | "lgdt" | "lidt"
        | "ltr" | "lldt" | "smsw" | "lmsw" | "swapgs" | "sysenter" | "sysexit" | "wbinvd"
        | "invd" | "rdmsr" | "wrmsr" | "monitor" | "mwait" => Err(format!(
            "privileged instruction '{}' is not permitted in a Linux userspace executable",
            mnemonic
        )),
        _ if mnemonic.starts_with("set") && mnemonic.len() > 3 => enc_setcc(enc, &mnemonic[3..], &ops),
        _ if mnemonic.starts_with('j') && mnemonic.len() > 1 => enc_jcc(enc, &mnemonic[1..], &ops),
        other => Err(format!("unsupported instruction for native exe emission: {}", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(text: &str) -> (Vec<u8>, Vec<Fixup>) {
        let mut buf = Vec::new();
        let mut fixups = Vec::new();
        encode_instruction(text, &mut buf, &mut fixups).unwrap();
        (buf, fixups)
    }

    #[test]
    fn encodes_the_verified_hello_payload_forms() {
        // The exact instruction forms of the physically verified 164-byte
        // experiment payload, encoded through the generic paths.
        assert_eq!(enc("mov rax, 1").0, vec![0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00]);
        assert_eq!(enc("mov rdi, 1").0, vec![0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00]);
        assert_eq!(enc("mov rdx, 11").0, vec![0x48, 0xC7, 0xC2, 0x0B, 0x00, 0x00, 0x00]);
        assert_eq!(enc("syscall").0, vec![0x0F, 0x05]);
        assert_eq!(enc("mov rax, 60").0, vec![0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00]);
        assert_eq!(enc("xor edi, edi").0, vec![0x31, 0xFF]);
    }

    #[test]
    fn encodes_register_and_memory_forms() {
        assert_eq!(enc("mov rbp, rsp").0, vec![0x48, 0x89, 0xE5]);
        assert_eq!(enc("mov qword ptr [rbp-8], rdi").0, vec![0x48, 0x89, 0x7D, 0xF8]);
        assert_eq!(enc("mov rax, qword ptr [rbp-16]").0, vec![0x48, 0x8B, 0x45, 0xF0]);
        assert_eq!(enc("mov rax, qword ptr [r11]").0, vec![0x49, 0x8B, 0x03]);
        assert_eq!(enc("mov qword ptr [r11], rax").0, vec![0x49, 0x89, 0x03]);
        assert_eq!(enc("lea r11, [rbp-8]").0, vec![0x4C, 0x8D, 0x5D, 0xF8]);
        assert_eq!(enc("lea rdi, [rdi+rcx-1]").0, vec![0x48, 0x8D, 0x7C, 0x0F, 0xFF]);
        assert_eq!(enc("push rbp").0, vec![0x55]);
        assert_eq!(enc("pop rbp").0, vec![0x5D]);
        assert_eq!(enc("push r12").0, vec![0x41, 0x54]);
        assert_eq!(enc("add rsp, 64").0, vec![0x48, 0x83, 0xC4, 0x40]);
        assert_eq!(enc("sub rsp, 144").0, vec![0x48, 0x81, 0xEC, 0x90, 0x00, 0x00, 0x00]);
        assert_eq!(enc("add rax, rcx").0, vec![0x48, 0x01, 0xC8]);
        assert_eq!(enc("cmp rax, rcx").0, vec![0x48, 0x39, 0xC8]);
        assert_eq!(enc("test rax, rax").0, vec![0x48, 0x85, 0xC0]);
        assert_eq!(enc("setne al").0, vec![0x0F, 0x95, 0xC0]);
        assert_eq!(enc("movzx rax, al").0, vec![0x48, 0x0F, 0xB6, 0xC0]);
        assert_eq!(enc("movzx rax, byte ptr [r11]").0, vec![0x49, 0x0F, 0xB6, 0x03]);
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
        assert_eq!(enc("nop").0, vec![0x90]);
        assert_eq!(enc("rep movsb").0, vec![0xF3, 0xA4]);
        assert_eq!(enc("std").0, vec![0xFD]);
        assert_eq!(enc("cld").0, vec![0xFC]);
        assert_eq!(enc("mov rax, 4294967296").0, vec![0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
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
    fn rejects_unsupported_and_privileged_instructions() {
        for bad in ["hlt", "cli", "sti", "in al, 0x60", "out 0x64, al", "iretq", "invlpg [rax]", "lock xadd qword ptr [r11], rax", "addss xmm0, xmm1", "frobnicate rax"] {
            let mut buf = Vec::new();
            let mut fixups = Vec::new();
            assert!(encode_instruction(bad, &mut buf, &mut fixups).is_err(), "expected rejection: {}", bad);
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
        assert_eq!(enc("mov rax, qword ptr [r12-8]").0, vec![0x49, 0x8b, 0x44, 0x24, 0xf8]);
        assert_eq!(enc("mov qword ptr [r12-10384], rax").0, vec![0x49, 0x89, 0x84, 0x24, 0x70, 0xd7, 0xff, 0xff]);
        assert_eq!(enc("lea r11, [r12-8504]").0, vec![0x4d, 0x8d, 0x9c, 0x24, 0xc8, 0xde, 0xff, 0xff]);
        assert_eq!(enc("mov rcx, qword ptr [r12]").0, vec![0x49, 0x8b, 0x0c, 0x24]);
        assert_eq!(enc("mov rax, qword ptr [r13]").0, vec![0x49, 0x8b, 0x45, 0x00]);
        assert_eq!(enc("mov qword ptr [r13+8], r9").0, vec![0x4d, 0x89, 0x4d, 0x08]);
        assert_eq!(enc("mov rcx, qword ptr [r13+rax*4]").0, vec![0x49, 0x8b, 0x4c, 0x85, 0x00]);
    }

    #[test]
    fn absolute_addresses_use_sib_not_rip_relative() {
        assert_eq!(enc("mov rax, qword ptr [0x1000]").0, vec![0x48, 0x8b, 0x04, 0x25, 0x00, 0x10, 0x00, 0x00]);
    }

    #[test]
    fn unsigned_64_bit_constants_keep_their_bit_pattern() {
        // The code generator spells u64 constants in unsigned decimal.
        assert_eq!(enc("mov rax, 18446744073709551615").0, vec![0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(
            enc("mov rax, 9223372036854775808").0,
            vec![0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]
        );
        assert_eq!(
            enc("mov rax, -9223372036854775808").0,
            vec![0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]
        );
        assert_eq!(enc("mov rdx, 18446744073709551614").0, vec![0x48, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn shift_counts_follow_modrm() {
        assert_eq!(enc("shl rax, 5").0, vec![0x48, 0xc1, 0xe0, 0x05]);
        assert_eq!(enc("sar qword ptr [rbp-8], 3").0, vec![0x48, 0xc1, 0x7d, 0xf8, 0x03]);
    }

    #[test]
    fn sixteen_bit_extension_destinations_carry_the_operand_size_prefix() {
        assert_eq!(enc("movzx ax, bl").0, vec![0x66, 0x0f, 0xb6, 0xc3]);
        assert_eq!(enc("movsx ax, byte ptr [rax]").0, vec![0x66, 0x0f, 0xbe, 0x00]);
        assert_eq!(enc("movzx eax, ah").0, vec![0x0f, 0xb6, 0xc4]);
    }

    fn refused(text: &str) -> String {
        let mut buf = vec![0xAA];
        let mut fixups = Vec::new();
        let err = encode_instruction(text, &mut buf, &mut fixups).expect_err(text);
        assert_eq!(buf, vec![0xAA], "a refused line must leave no partial bytes: {}", text);
        assert!(fixups.is_empty(), "a refused line must leave no fixups: {}", text);
        err
    }

    #[test]
    fn refuses_forms_it_cannot_encode_faithfully() {
        // High-byte registers with any REX bit (LLVM: "can't encode 'ah' in
        // an instruction requiring REX prefix").
        for bad in ["movzx rax, ah", "movsx r9d, bh", "test byte ptr [r9], ah", "xchg byte ptr [r9], ch",
                    "mov byte ptr [r12-8], dh", "add ah, sil", "mov ah, r9b"] {
            assert!(refused(bad).contains("high-byte"), "{}", bad);
        }
        // RIP-relative operands the exe linker cannot resolve faithfully.
        assert!(refused("lea rsi, [rip+SYM+8]").contains("symbol offset"));
        assert!(refused("lea rax, [rip+8]").contains("without a symbol"));
        for bad in ["mov dword ptr [rip+SYM], 5", "cmp qword ptr [rip+SYM], 0", "shl qword ptr [rip+SYM], 3"] {
            assert!(refused(bad).contains("followed by an immediate"), "{}", bad);
        }
        // Values that do not fit their field are refused, never truncated.
        for bad in ["add rax, 2147483648", "and rax, 4294967295", "sub rsp, 3000000000", "push 2147483648",
                    "imul rax, rcx, 2147483648", "test rax, 2147483648", "mov al, 256", "mov eax, 4294967296",
                    "add qword ptr [rax], 2147483648", "shl rax, 256", "mov rax, qword ptr [rax+4294967296]",
                    "mov rax, qword ptr [0x100000000]", "mov rax, 18446744073709551616"] {
            refused(bad);
        }
    }

    #[test]
    fn refuses_forms_found_by_independent_review() {
        // Each of these was accepted and mis-encoded at 41a0ff7f and at the
        // first revision of this change; LLVM refuses or encodes them
        // differently (prefixes this encoder never emits).
        for bad in [
            "imul al, cl", "imul cl, al, 3",                              // 8-bit imul has one operand
            "push ax", "pop ax", "push eax", "push ah", "push word ptr [rax]", "pop word ptr [rax]",
            "call eax", "call r9d", "jmp eax", "call ah", "call dword ptr [rax]", "jmp byte ptr [rax]",
            "mov rax, qword ptr [eax]", "lea rax, [r9d]", "mov rax, qword ptr [ax]", "lea rax, [ah]",
            "lea rax, [sil]", "mov rax, qword ptr [rbx+eax*4]",          // address registers must be 64-bit
            "lea rax, [rbx-rcx]", "lea rax, [-rbx]", "lea rax, [rbx-rcx*4]", "lea rax, [rip-SYM]",
            "lea rax, [rax+rip+SYM]", "lea rax, [rip+SYM+rcx*4]", "lea rax, [rcx*4+rip+SYM]",
            "rep nop", "rep ret", "rep syscall", "rep imul rax, rcx",     // rep only for string ops
            "lea rax, [rbx-9223372036854775808]",                        // overflow: refused, no panic
        ] {
            refused(bad);
        }
    }

    #[test]
    fn vector_check_matches_register_tokens_not_symbol_substrings() {
        let (buf, fixups) = enc("call _O_probe__sym__symmetric");
        assert_eq!(&buf[..1], &[0xE8]);
        assert!(matches!(&fixups[0].kind, FixupKind::Rel32(s) if s == "_O_probe__sym__symmetric"));
        assert!(refused("movaps xmm0, xmm1").contains("floating-point/vector"));
        assert!(refused("vaddps ymm3, ymm1, ymm2").contains("floating-point/vector"));
    }
}
