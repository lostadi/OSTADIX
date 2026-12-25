//! RV64 instructions as typed values.

use std::fmt::{self, Display};

use super::assembly::{
    is_reference, parse_decimal, parse_int, split_mnemonic, write_integer, Instruction, Isa,
};
use super::Target;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Riscv64;

/// An integer register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reg {
    pub code: u32,
    /// Written as `x5` and not `t0`, because an `asm!` operand does so.
    numbered: bool,
}

const NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

pub(super) const ZERO: Reg = Reg::new(0);
pub(super) const RA: Reg = Reg::new(1);
pub(super) const SP: Reg = Reg::new(2);
pub(super) const T0: Reg = Reg::new(5);
pub(super) const T1: Reg = Reg::new(6);
pub(super) const T2: Reg = Reg::new(7);
pub(super) const S0: Reg = Reg::new(8);
pub(super) const S1: Reg = Reg::new(9);
pub(super) const A0: Reg = Reg::new(10);
pub(super) const A1: Reg = Reg::new(11);
pub(super) const A2: Reg = Reg::new(12);
pub(super) const A3: Reg = Reg::new(13);
pub(super) const A7: Reg = Reg::new(17);
pub(super) const T3: Reg = Reg::new(28);
pub(super) const T4: Reg = Reg::new(29);
pub(super) const T5: Reg = Reg::new(30);
pub(super) const T6: Reg = Reg::new(31);

impl Reg {
    const fn new(code: u32) -> Self {
        Self {
            code,
            numbered: false,
        }
    }

    /// `a0` to `a7`
    pub fn argument(index: usize) -> Self {
        Self::new(A0.code + index as u32)
    }

    /// `s0` to `s11`
    pub fn saved(index: usize) -> Self {
        Self::new(if index < 2 { 8 } else { 16 } + index as u32)
    }

    pub fn parse(name: &str) -> Option<Self> {
        if let Some(code) = NAMES.iter().position(|known| *known == name) {
            return Some(Self::new(code as u32));
        }
        let code = parse_decimal(name.strip_prefix('x')?).filter(|code| *code < 32)?;
        Some(Self {
            code,
            numbered: true,
        })
    }
}

impl Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.numbered {
            write!(f, "x{}", self.code)
        } else {
            f.write_str(NAMES[self.code as usize])
        }
    }
}

/// `offset(base)`, or `(base)` for the instructions that take no offset.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Mem {
    pub offset: Option<i128>,
    pub base: Reg,
}

impl Mem {
    /// `(base)`
    pub fn at(base: Reg) -> Self {
        Self { offset: None, base }
    }

    /// `offset(base)`
    pub fn plus(self, offset: impl Into<i128>) -> Self {
        Self {
            offset: Some(offset.into()),
            ..self
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Operand {
    R(Reg),
    Imm(i128),
    Mem(Mem),
    /// A symbol, a set of memory accesses or a control register.
    Name(String),
}

impl Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::R(reg) => reg.fmt(f),
            Self::Imm(value) => write_integer(*value, f),
            Self::Mem(mem) => {
                if let Some(offset) = mem.offset {
                    write_integer(offset, f)?;
                }
                f.write_str("(")?;
                mem.base.fmt(f)?;
                f.write_str(")")
            }
            Self::Name(name) => name.fmt(f),
        }
    }
}

macro_rules! operand_from {
    ($($from:ty => |$value:ident| $into:expr,)*) => {
        $(impl From<$from> for Operand {
            fn from($value: $from) -> Self {
                $into
            }
        })*
    };
}

operand_from! {
    Reg => |reg| Self::R(reg),
    Mem => |mem| Self::Mem(mem),
    i32 => |value| Self::Imm(value.into()),
    i64 => |value| Self::Imm(value.into()),
    u64 => |value| Self::Imm(value.into()),
    String => |name| Self::Name(name),
    &String => |name| Self::Name(name.clone()),
    &str => |name| Self::Name(name.to_string()),
}

/// The width of an atomic access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Width {
    W,
    D,
}

/// The order an atomic access keeps with those before and after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ordering {
    Relaxed,
    Release,
    Acquire,
    Both,
}

const WIDTHS: [(Width, &str); 2] = [(Width::W, ".w"), (Width::D, ".d")];
const ORDERINGS: [(Ordering, &str); 4] = [
    (Ordering::Relaxed, ""),
    (Ordering::Release, ".rl"),
    (Ordering::Acquire, ".aq"),
    (Ordering::Both, ".aqrl"),
];

macro_rules! operations {
    ($($variant:ident $name:literal)*; $($atomic:ident $base:literal)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum Operation {
            $($variant,)*
            $($atomic(Width, Ordering),)*
        }

        impl Display for Operation {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let (base, width, ordering) = match self {
                    $(Self::$variant => return f.write_str($name),)*
                    $(Self::$atomic(width, ordering) => ($base, width, ordering),)*
                };
                let width = WIDTHS[*width as usize].1;
                write!(f, "{base}{width}{}", ORDERINGS[*ordering as usize].1)
            }
        }

        impl Operation {
            fn parse(name: &str) -> Option<Self> {
                match name {
                    $($name => return Some(Self::$variant),)*
                    _ => {}
                }
                let (base, rest) = name.split_at(name.find('.')?);
                WIDTHS.into_iter().find_map(|(width, suffix)| {
                    let rest = rest.strip_prefix(suffix)?;
                    let (ordering, _) = ORDERINGS.into_iter().find(|(_, name)| *name == rest)?;
                    match base {
                        $($base => Some(Self::$atomic(width, ordering)),)*
                        _ => None,
                    }
                })
            }
        }
    };
}

operations! {
    Add "add"
    Addw "addw"
    Sub "sub"
    Subw "subw"
    Sll "sll"
    Sllw "sllw"
    Srl "srl"
    Srlw "srlw"
    Sra "sra"
    Sraw "sraw"
    Mul "mul"
    Mulw "mulw"
    Mulhu "mulhu"
    Div "div"
    Divw "divw"
    Divu "divu"
    Divuw "divuw"
    Rem "rem"
    Remw "remw"
    Remu "remu"
    Remuw "remuw"
    Slt "slt"
    Sltu "sltu"
    And "and"
    Or "or"
    Xor "xor"
    Addi "addi"
    Addiw "addiw"
    Andi "andi"
    Ori "ori"
    Xori "xori"
    Slli "slli"
    Srli "srli"
    Srai "srai"
    Li "li"
    Lla "lla"
    Mv "mv"
    Not "not"
    Neg "neg"
    Seqz "seqz"
    Snez "snez"
    Lb "lb"
    Lh "lh"
    Lw "lw"
    Ld "ld"
    Lbu "lbu"
    Lhu "lhu"
    Lwu "lwu"
    Sb "sb"
    Sh "sh"
    Sw "sw"
    Sd "sd"
    Beq "beq"
    Bne "bne"
    Blt "blt"
    Bge "bge"
    Bltu "bltu"
    Bgeu "bgeu"
    Beqz "beqz"
    Bnez "bnez"
    Bltz "bltz"
    Bgez "bgez"
    J "j"
    // Not an instruction of its own: `j`, or the register and two others.
    Jump "jump"
    Call "call"
    Jalr "jalr"
    Ret "ret"
    Nop "nop"
    Fence "fence"
    Ecall "ecall"
    Unimp "unimp"
    // Only a kernel can use these.
    Csrsi "csrsi"
    Csrci "csrci"
    SfenceVma "sfence.vma"
    Wfi "wfi"
    ;
    Lr "lr"
    Sc "sc"
    Amoadd "amoadd"
    Amoswap "amoswap"
}

fn parse_operand(text: &str) -> Option<Operand> {
    if let Some((offset, base)) = text.split_once('(') {
        let offset = match offset {
            "" => None,
            _ => Some(parse_int(offset)?),
        };
        let base = Reg::parse(base.strip_suffix(')')?)?;
        return Some(Operand::Mem(Mem { offset, base }));
    }
    Reg::parse(text)
        .map(Operand::R)
        .or_else(|| parse_int(text).map(Operand::Imm))
        .or_else(|| is_reference(text).then(|| Operand::Name(text.to_string())))
}

fn parse(text: &str) -> Option<Instruction<Riscv64>> {
    let (mnemonic, rest) = split_mnemonic(text);
    let operation = Operation::parse(mnemonic)?;
    let operands = match rest {
        "" => Vec::new(),
        _ => rest
            .split(',')
            .map(|text| parse_operand(text.trim()))
            .collect::<Option<_>>()?,
    };
    Some(Instruction {
        operation,
        operands,
    })
}

pub(super) fn unsupported(instruction: impl Display) -> String {
    format!("unsupported RV64 instruction for native exe emission: {instruction}")
}

impl Isa for Riscv64 {
    const TARGET: Target = Target::Riscv64UnknownNone;
    type Operation = Operation;
    type Operand = Operand;

    fn parse(text: &str) -> Result<Instruction<Self>, String> {
        parse(text).ok_or_else(|| unsupported(text))
    }

    fn symbol(operand: &mut Operand) -> Option<&mut String> {
        match operand {
            Operand::Name(name) => Some(name),
            _ => None,
        }
    }
}
