//! AArch64 instructions as typed values.
//!
//! Register number 31 is the zero register in most instructions and the stack
//! pointer in a few. Operands keep the two apart.

use std::fmt::{self, Display};
use std::marker::PhantomData;

use super::assembly::{
    is_reference, is_symbol, operand_from, parse_decimal, parse_int, split_mnemonic, unquoted,
    write_integer, Instruction, Isa, Symbol,
};
use super::Target;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Aarch64;

/// The register number of both the zero register and the stack pointer.
pub(super) const R31: u32 = 31;

/// A general register: 1 for `x` or 0 for `w`, then its number. The zero
/// register is 31; the stack pointer is not one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reg {
    R(u32, u32),
    Sp,
}

pub(super) const SP: Reg = Reg::Sp;
pub(super) const XZR: Reg = Reg::R(1, R31);

/// `x0` to `x30`
pub(super) const fn x(number: u32) -> Reg {
    Reg::R(1, number)
}

/// `w0` to `w30`
pub(super) const fn w(number: u32) -> Reg {
    Reg::R(0, number)
}

impl Reg {
    fn parse(text: &str) -> Option<Self> {
        if text == "sp" {
            return Some(Self::Sp);
        }
        let (wide, number) = match (text.strip_prefix('x'), text.strip_prefix('w')) {
            (Some(number), _) => (1, number),
            (_, Some(number)) => (0, number),
            _ => return None,
        };
        if number == "zr" {
            return Some(Self::R(wide, R31));
        }
        let code = parse_decimal(number).filter(|code| *code < R31)?;
        Some(Self::R(wide, code))
    }
}

impl Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sp => f.write_str("sp"),
            Self::R(1, R31) => f.write_str("xzr"),
            Self::R(_, R31) => f.write_str("wzr"),
            Self::R(1, number) => write!(f, "x{number}"),
            Self::R(_, number) => write!(f, "w{number}"),
        }
    }
}

macro_rules! names {
    ($(#[$note:meta])* $kind:ident: $($variant:ident $name:literal $code:literal)*) => {
        $(#[$note])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum $kind { $($variant),* }

        impl $kind {
            pub fn code(self) -> u32 {
                match self { $(Self::$variant => $code),* }
            }

            fn parse(name: &str) -> Option<Self> {
                match name { $($name => Some(Self::$variant),)* _ => None }
            }
        }

        impl Display for $kind {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self { $(Self::$variant => $name),* })
            }
        }
    };
}

names! {
    Condition:
    Eq "eq" 0
    Ne "ne" 1
    Hs "hs" 2
    Cs "cs" 2
    Lo "lo" 3
    Cc "cc" 3
    Mi "mi" 4
    Pl "pl" 5
    Vs "vs" 6
    Vc "vc" 7
    Hi "hi" 8
    Ls "ls" 9
    Ge "ge" 10
    Lt "lt" 11
    Gt "gt" 12
    Le "le" 13
}

names! {
    /// How an operand is shifted before use.
    Shift:
    Left "lsl" 0
    Right "lsr" 1
    SignedRight "asr" 2
    Rotate "ror" 3
}

/// How much of a `w` register an ordered access takes, if not all of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    Whole,
    Byte,
    Half,
}

impl Part {
    fn suffix(self) -> &'static str {
        match self {
            Self::Whole => "",
            Self::Byte => "b",
            Self::Half => "h",
        }
    }
}

/// `[base]`, `[base, #offset]`, or with writeback `[base, #offset]!`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Mem {
    /// Number 31 is the stack pointer.
    pub base: u32,
    pub offset: Option<i128>,
    pub writeback: bool,
}

impl Mem {
    /// `[base]`
    pub fn at(base: Reg) -> Self {
        Self {
            base: match base {
                Reg::R(_, number) => number,
                Reg::Sp => R31,
            },
            offset: None,
            writeback: false,
        }
    }

    /// `[base, #offset]`
    pub fn plus(self, offset: impl Into<i128>) -> Self {
        Self {
            offset: Some(offset.into()),
            ..self
        }
    }

    /// `[base, #offset]!`
    pub fn before(self, offset: impl Into<i128>) -> Self {
        Self {
            writeback: true,
            ..self.plus(offset)
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Operand {
    /// Like `Reg`.
    R(u32, u32),
    Sp,
    Imm(i128),
    /// `lsl #3`
    Shifted(Shift, i128),
    Mem(Mem),
    /// `:lo12:symbol`
    Low12(String),
    If(Condition),
    /// A symbol, a barrier's domain or a system register.
    Name(String),
}

impl Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let symbol = |name| Symbol(name, PhantomData::<Aarch64>);
        match self {
            Self::R(wide, number) => Reg::R(*wide, *number).fmt(f),
            Self::Sp => Reg::Sp.fmt(f),
            Self::Imm(value) => {
                f.write_str("#")?;
                write_integer(*value, f)
            }
            Self::Shifted(shift, amount) => write!(f, "{shift} #{amount}"),
            Self::Mem(mem) => {
                f.write_str("[")?;
                (if mem.base == R31 { SP } else { x(mem.base) }).fmt(f)?;
                if let Some(offset) = mem.offset {
                    f.write_str(", #")?;
                    write_integer(offset, f)?;
                }
                f.write_str(if mem.writeback { "]!" } else { "]" })
            }
            Self::Low12(name) => write!(f, ":lo12:{}", symbol(name)),
            Self::If(condition) => condition.fmt(f),
            Self::Name(name) => symbol(name).fmt(f),
        }
    }
}

operand_from! {
    Reg => |reg| match reg {
        Reg::R(wide, number) => Self::R(wide, number),
        Reg::Sp => Self::Sp,
    },
    Mem => |mem| Self::Mem(mem),
    Condition => |condition| Self::If(condition),
    i32 => |value| Self::Imm(value.into()),
    u64 => |value| Self::Imm(value.into()),
    String => |name| Self::Name(name),
    &String => |name| Self::Name(name.clone()),
    &str => |name| Self::Name(name.to_string()),
}

macro_rules! operations {
    ($($variant:ident $name:literal)*; $($ordered:ident $base:literal)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum Operation {
            $($variant,)*
            $($ordered(Part),)*
            /// `b.eq` and the other conditional branches.
            BIf(Condition),
        }

        impl Display for Operation {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$variant => f.write_str($name),)*
                    $(Self::$ordered(part) => write!(f, "{}{}", $base, part.suffix()),)*
                    Self::BIf(condition) => write!(f, "b.{condition}"),
                }
            }
        }

        impl Operation {
            fn parse(name: &str) -> Option<Self> {
                match name {
                    $($name => return Some(Self::$variant),)*
                    _ => {}
                }
                if let Some(condition) = name.strip_prefix("b.") {
                    return Condition::parse(condition).map(Self::BIf);
                }
                [Part::Whole, Part::Byte, Part::Half].into_iter().find_map(|part| {
                    match name.strip_suffix(part.suffix())? {
                        $($base => Some(Self::$ordered(part)),)*
                        _ => None,
                    }
                })
            }
        }
    };
}

operations! {
    B "b"
    Bl "bl"
    Br "br"
    Blr "blr"
    Ret "ret"
    Cbz "cbz"
    Cbnz "cbnz"
    Tbz "tbz"
    Tbnz "tbnz"
    Adrp "adrp"
    Adr "adr"
    Add "add"
    Adds "adds"
    Sub "sub"
    Subs "subs"
    Cmn "cmn"
    Cmp "cmp"
    Neg "neg"
    And "and"
    Bic "bic"
    Orr "orr"
    Eor "eor"
    Ands "ands"
    Tst "tst"
    Mvn "mvn"
    Mov "mov"
    Movn "movn"
    Movz "movz"
    Movk "movk"
    Lsl "lsl"
    Lsr "lsr"
    Asr "asr"
    Sxtb "sxtb"
    Sxth "sxth"
    Sxtw "sxtw"
    Uxtb "uxtb"
    Uxth "uxth"
    Mul "mul"
    Umulh "umulh"
    Udiv "udiv"
    Sdiv "sdiv"
    Madd "madd"
    Msub "msub"
    Cset "cset"
    Ldp "ldp"
    Stp "stp"
    Ldr "ldr"
    Str "str"
    Ldrb "ldrb"
    Strb "strb"
    Ldrsb "ldrsb"
    Ldrh "ldrh"
    Strh "strh"
    Ldrsh "ldrsh"
    Ldrsw "ldrsw"
    Clrex "clrex"
    Dmb "dmb"
    Nop "nop"
    Svc "svc"
    Brk "brk"
    // Only a kernel can use these.
    Msr "msr"
    Isb "isb"
    Wfi "wfi"
    ;
    Ldxr "ldxr"
    Ldaxr "ldaxr"
    Stxr "stxr"
    Stlxr "stlxr"
    Ldar "ldar"
    Stlr "stlr"
}

/// Names that LLVM 18 or 21 takes for something else than a symbol in a branch,
/// beside those of a letter and a number. GNU as 2.42 does not.
const RESERVED: [&str; 30] = [
    "sp", "wsp", "wsp_hi", "xzr", "wzr", "wzr_hi", "fp", "lr", "nzcv", "fpcr", "fpsr", "fpmr",
    "ffr", "vg", "vgx2", "vgx4", "zt0", "lsl", "lsr", "asr", "ror", "msl", "uxtb", "uxth", "uxtw",
    "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
];

fn parse_operand(text: &str) -> Option<Operand> {
    let immediate = |text: &str| parse_int(text.trim().strip_prefix('#')?);
    if let Some(memory) = text.strip_prefix('[') {
        let (inside, writeback) = match memory.strip_suffix('!') {
            Some(inside) => (inside, true),
            None => (memory, false),
        };
        let inside = inside.strip_suffix(']')?;
        let (base, offset) = match inside.split_once(',') {
            Some((base, offset)) => (base, Some(immediate(offset)?)),
            None => (inside, None),
        };
        let base = match Reg::parse(base.trim())? {
            Reg::Sp => R31,
            Reg::R(1, code) if code != R31 => code,
            Reg::R(..) => return None,
        };
        return Some(Operand::Mem(Mem {
            base,
            offset,
            writeback,
        }));
    }
    if text.starts_with('#') {
        return immediate(text).map(Operand::Imm);
    }
    if let Some(symbol) = text.strip_prefix(":lo12:").map(unquoted) {
        return is_symbol(symbol).then(|| Operand::Low12(symbol.to_string()));
    }
    let (word, rest) = split_mnemonic(text);
    if let Some(shift) = Shift::parse(word) {
        return Some(Operand::Shifted(shift, immediate(rest)?));
    }
    if let Some(reg) = Reg::parse(text) {
        return Some(reg.into());
    }
    let name = unquoted(text);
    is_reference(name).then(|| Operand::Name(name.to_string()))
}

/// Split operands on the commas outside brackets.
fn parse_operands(mut text: &str) -> Option<Vec<Operand>> {
    let mut operands = Vec::new();
    if text.is_empty() {
        return Some(operands);
    }
    loop {
        let closed = if text.starts_with('[') {
            text.find(']')?
        } else {
            0
        };
        let Some(comma) = text[closed..].find(',') else {
            operands.push(parse_operand(text)?);
            return Some(operands);
        };
        operands.push(parse_operand(text[..closed + comma].trim())?);
        text = text[closed + comma + 1..].trim_start();
    }
}

fn parse(text: &str) -> Option<Instruction<Aarch64>> {
    let (mnemonic, rest) = split_mnemonic(text);
    let operation = Operation::parse(mnemonic)?;
    let mut operands = parse_operands(rest)?;
    // The last operand of `cset` is a condition, which could also be a name.
    if let (Operation::Cset, Some(Operand::Name(name))) = (operation, operands.last()) {
        let condition = Condition::parse(name)?;
        operands.pop();
        operands.push(condition.into());
    }
    Some(Instruction {
        operation,
        operands,
    })
}

pub(super) fn unsupported(instruction: impl Display) -> String {
    format!("unsupported AArch64 instruction for native exe emission: {instruction}")
}

impl Isa for Aarch64 {
    const TARGET: Target = Target::Aarch64UnknownNone;
    type Operation = Operation;
    type Operand = Operand;

    fn parse(text: &str) -> Result<Instruction<Self>, String> {
        parse(text).ok_or_else(|| unsupported(text))
    }

    fn write(operation: Operation, operand: &Operand, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (operation, operand) {
            // Sixteen bits of a longer constant.
            (Operation::Movz | Operation::Movk, Operand::Imm(part @ 0..)) => {
                write!(f, "#{part:#x}")
            }
            // A barrier's domain or a system register.
            (Operation::Dmb | Operation::Isb | Operation::Msr, Operand::Name(name)) => name.fmt(f),
            _ => operand.fmt(f),
        }
    }

    fn symbol(operand: &mut Operand) -> Option<&mut String> {
        match operand {
            Operand::Name(name) => Some(name),
            _ => None,
        }
    }

    /// Capitals do not matter.
    fn is_reserved(name: &str) -> bool {
        // No longer name is one, and most symbols are longer.
        if name.len() > 6 || name.starts_with('.') {
            return false;
        }
        let name = name.to_ascii_lowercase();
        let number = name
            .strip_prefix(['x', 'w', 'b', 'h', 's', 'd', 'q', 'v'])
            .and_then(|rest| parse_decimal(rest.strip_suffix("_hi").unwrap_or(rest)));
        number.is_some_and(|number| number < 32) || RESERVED.contains(&name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Quotes make `bl "x0"` a call of that function for LLVM too.
    #[test]
    fn a_name_that_means_something_to_an_assembler_is_quoted() {
        let uses = |name: &str| {
            let low = Operand::Low12(name.to_string());
            [
                Instruction::<Aarch64>::new(Operation::Bl, [name]),
                Instruction::new(Operation::Adrp, (x(1), name)),
                Instruction::new(Operation::Add, (x(1), x(1), low)),
            ]
        };
        for name in [
            "x0", "W30", "x31", "sp", "LR", "v7", "b0_hi", "lsl", "uxtw", "zt0", "vgx2",
        ] {
            let [call, page, low] = uses(name).map(|instruction| instruction.to_string());
            assert_eq!(call, format!("bl \"{name}\""));
            assert_eq!(page, format!("adrp x1, \"{name}\""));
            assert_eq!(low, format!("add x1, x1, :lo12:\"{name}\""));
            for (text, instruction) in [call, page, low].iter().zip(uses(name)) {
                assert_eq!(Aarch64::parse(text), Ok(instruction));
            }
        }
        for name in ["x32", "x01", "x", "r0", "p0", "eq", "add", "sp_", "main"] {
            let [call, ..] = uses(name);
            assert_eq!(call.to_string(), format!("bl {name}"));
        }
        let flags = Instruction::<Aarch64>::new(Operation::Msr, (Operand::from("nzcv"), x(1)));
        assert_eq!(flags.to_string(), "msr nzcv, x1");
    }
}
