//! x86-64 instructions as typed values, in Intel syntax when printed.

use std::fmt::{self, Display};
use std::marker::PhantomData;

use super::assembly::{
    is_reference, is_symbol, parse_decimal, parse_int, split_mnemonic, write_integer, Instruction,
    Isa, Symbol,
};
use super::Target;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct X86_64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reg {
    pub code: u8,
    pub size: u8,
    /// True for the 8-bit registers that only exist with a REX prefix
    /// (spl/bpl/sil/dil). ah/ch/dh/bh are the opposite: they require NO REX.
    pub rex8: bool,
}

const WIDE: [&str; 8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
const LOW: [&str; 8] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
const HIGH: [&str; 4] = ["ah", "ch", "dh", "bh"];

pub(super) const RAX: Reg = Reg::wide(0);
pub(super) const RCX: Reg = Reg::wide(1);
pub(super) const RDX: Reg = Reg::wide(2);
pub(super) const RSP: Reg = Reg::wide(4);
pub(super) const RBP: Reg = Reg::wide(5);
pub(super) const RSI: Reg = Reg::wide(6);
pub(super) const RDI: Reg = Reg::wide(7);
pub(super) const R8: Reg = Reg::wide(8);
pub(super) const R9: Reg = Reg::wide(9);
pub(super) const R10: Reg = Reg::wide(10);
pub(super) const R11: Reg = Reg::wide(11);
pub(super) const R12: Reg = Reg::wide(12);

impl Reg {
    const fn wide(code: u8) -> Self {
        Self {
            code,
            size: 8,
            rex8: false,
        }
    }

    /// The low `size` bytes of this register.
    pub const fn low(self, size: u8) -> Self {
        Self {
            code: self.code,
            size,
            rex8: size == 1 && self.code >= 4,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        let position = |names: &[&str], wanted: &str| names.iter().position(|n| *n == wanted);
        let reg = |code: usize, size: u8| Self::wide(code as u8).low(size);
        if let Some(code) = position(&WIDE, name) {
            return Some(reg(code, 8));
        }
        if let Some(code) = WIDE.iter().position(|wide| wide[1..] == *name) {
            return Some(reg(code, 2));
        }
        if let Some(code) = name
            .strip_prefix('e')
            .and_then(|rest| WIDE.iter().position(|wide| wide[1..] == *rest))
        {
            return Some(reg(code, 4));
        }
        if let Some(code) = position(&LOW, name) {
            return Some(reg(code, 1));
        }
        if let Some(code) = position(&HIGH, name) {
            return Some(Self {
                code: code as u8 + 4,
                size: 1,
                rex8: false,
            });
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
        Some(reg(code + 8, size))
    }
}

impl Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = usize::from(self.code);
        match (self.size, code) {
            (1, 4..=7) if !self.rex8 => f.write_str(HIGH[code - 4]),
            (1, 0..=7) => f.write_str(LOW[code]),
            (2, 0..=7) => f.write_str(&WIDE[code][1..]),
            (4, 0..=7) => write!(f, "e{}", &WIDE[code][1..]),
            (_, 0..=7) => f.write_str(WIDE[code]),
            (1, _) => write!(f, "r{code}b"),
            (2, _) => write!(f, "r{code}w"),
            (4, _) => write!(f, "r{code}d"),
            _ => write!(f, "r{code}"),
        }
    }
}

/// `[base+index*scale+displacement]` or `[rip+symbol]`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Mem {
    /// Written before the brackets, as in `qword ptr`. Another operand can
    /// say it instead.
    pub size: Option<u8>,
    pub base: Option<Reg>,
    pub index: Option<Reg>,
    pub scale: u8,
    /// Kept at full precision until it has to fit an instruction.
    pub disp: i128,
    /// Excludes a base, an index and a displacement.
    pub sym: Option<String>,
}

impl Mem {
    const NOWHERE: Self = Self {
        size: None,
        base: None,
        index: None,
        scale: 1,
        disp: 0,
        sym: None,
    };

    /// `[base+disp]`
    pub fn at(base: Reg, disp: impl Into<i128>) -> Self {
        Self {
            base: Some(base),
            disp: disp.into(),
            ..Self::NOWHERE
        }
    }

    /// `[rip+symbol]`
    pub fn symbol(symbol: &str) -> Self {
        Self {
            sym: Some(symbol.to_string()),
            ..Self::NOWHERE
        }
    }

    pub fn indexed(self, index: Reg) -> Self {
        Self {
            index: Some(index),
            ..self
        }
    }

    pub fn sized(self, size: u8) -> Self {
        Self {
            size: Some(size),
            ..self
        }
    }
}

const SIZES: [(u8, &str); 4] = [
    (8, "qword ptr "),
    (4, "dword ptr "),
    (2, "word ptr "),
    (1, "byte ptr "),
];

impl Display for Mem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((_, name)) = SIZES.iter().find(|(size, _)| Some(*size) == self.size) {
            f.write_str(name)?;
        }
        if let Some(name) = &self.sym {
            return write!(f, "[rip+{}]", Symbol(name, PhantomData::<X86_64>));
        }
        f.write_str("[")?;
        if let Some(base) = self.base {
            base.fmt(f)?;
        }
        if let Some(index) = self.index {
            f.write_str(if self.base.is_some() { "+" } else { "" })?;
            index.fmt(f)?;
            // A register alone, without a factor, is a base.
            if self.scale != 1 || self.base.is_none() {
                write!(f, "*{}", self.scale)?;
            }
        }
        let alone = self.base.is_none() && self.index.is_none();
        if self.disp != 0 || alone {
            f.write_str(if self.disp < 0 || alone { "" } else { "+" })?;
            write_integer(self.disp, f)?;
        }
        f.write_str("]")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Operand {
    Reg(Reg),
    /// Kept at full precision: each use checks it against its own field.
    Imm(i128),
    Mem(Mem),
    Symbol(String),
}

impl Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reg(reg) => reg.fmt(f),
            Self::Imm(value) => write_integer(*value, f),
            Self::Mem(mem) => mem.fmt(f),
            Self::Symbol(name) => Symbol(name, PhantomData::<X86_64>).fmt(f),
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
    Reg => |reg| Self::Reg(reg),
    Mem => |mem| Self::Mem(mem),
    i32 => |value| Self::Imm(value.into()),
    i64 => |value| Self::Imm(value.into()),
    u64 => |value| Self::Imm(value.into()),
    String => |name| Self::Symbol(name),
    &String => |name| Self::Symbol(name.clone()),
    &str => |name| Self::Symbol(name.to_string()),
}

macro_rules! conditions {
    ($($variant:ident $name:literal $code:literal)*) => {
        /// What a jump or `set` tests. Several names share a code; which one a
        /// program uses says what the comparison was about.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum Condition { $($variant),* }

        impl Condition {
            pub fn code(self) -> u8 {
                match self { $(Self::$variant => $code),* }
            }

            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),* }
            }

            fn parse(name: &str) -> Option<Self> {
                match name { $($name => Some(Self::$variant),)* _ => None }
            }
        }
    };
}

conditions! {
    O "o" 0
    No "no" 1
    B "b" 2
    C "c" 2
    Nae "nae" 2
    Ae "ae" 3
    Nb "nb" 3
    Nc "nc" 3
    E "e" 4
    Z "z" 4
    Ne "ne" 5
    Nz "nz" 5
    Be "be" 6
    Na "na" 6
    A "a" 7
    Nbe "nbe" 7
    S "s" 8
    Ns "ns" 9
    P "p" 10
    Pe "pe" 10
    Np "np" 11
    Po "po" 11
    L "l" 12
    Nge "nge" 12
    Ge "ge" 13
    Nl "nl" 13
    Le "le" 14
    Ng "ng" 14
    G "g" 15
    Nle "nle" 15
}

macro_rules! operations {
    ($($variant:ident $name:literal)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum Operation {
            $($variant,)*
            /// `jne` and the other conditional jumps.
            J(Condition),
            /// `setne` and so on.
            Set(Condition),
        }

        impl Display for Operation {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$variant => f.write_str($name),)*
                    Self::J(condition) => write!(f, "j{}", condition.name()),
                    Self::Set(condition) => write!(f, "set{}", condition.name()),
                }
            }
        }

        impl Operation {
            fn parse(name: &str) -> Option<Self> {
                match name {
                    $($name => return Some(Self::$variant),)*
                    _ => {}
                }
                let condition = |prefix| Condition::parse(name.strip_prefix(prefix)?);
                condition("set").map(Self::Set).or(condition("j").map(Self::J))
            }
        }
    };
}

operations! {
    Mov "mov"
    Lea "lea"
    Add "add"
    Or "or"
    Adc "adc"
    Sbb "sbb"
    And "and"
    Sub "sub"
    Xor "xor"
    Cmp "cmp"
    Test "test"
    Not "not"
    Neg "neg"
    Mul "mul"
    Div "div"
    Idiv "idiv"
    Imul "imul"
    Rol "rol"
    Ror "ror"
    Shl "shl"
    Shr "shr"
    Sar "sar"
    Movzx "movzx"
    Movsx "movsx"
    Movsxd "movsxd"
    Push "push"
    Pop "pop"
    Call "call"
    Jmp "jmp"
    Xchg "xchg"
    LockXchg "lock xchg"
    Xadd "xadd"
    LockXadd "lock xadd"
    Cmpxchg "cmpxchg"
    LockCmpxchg "lock cmpxchg"
    Cqo "cqo"
    Cdq "cdq"
    Ret "ret"
    Nop "nop"
    Pause "pause"
    Syscall "syscall"
    Ud2 "ud2"
    Cld "cld"
    Std "std"
    Pushfq "pushfq"
    Popfq "popfq"
    Movsb "movsb"
    RepMovsb "rep movsb"
    Stosb "stosb"
    RepStosb "rep stosb"
    // Only a kernel can use these.
    Hlt "hlt"
    Cli "cli"
    Sti "sti"
    In "in"
    Out "out"
    Invlpg "invlpg"
    Iretq "iretq"
}

/// Names that GNU as 2.42 or LLVM 18 takes for a register or a keyword of Intel
/// syntax, beside those that `Reg` knows.
const RESERVED: [&str; 57] = [
    "axl", "bxl", "cxl", "dxl", "ip", "eip", "rip", "eiz", "riz", "cs", "ds", "es", "fs", "gs",
    "ss", "ssp", "st", "flags", "eflags", "rflags", "dirflag", "mxcsr", "fpcr", "fpsr", "tmmcfg",
    "byte", "word", "dword", "fword", "qword", "tbyte", "oword", "mmword", "xmmword", "ymmword",
    "zmmword", "long", "float", "double", "offset", "short", "near", "far", "flat", "and", "or",
    "not", "xor", "mod", "shl", "shr", "eq", "ne", "lt", "le", "gt", "ge",
];

/// The same with a number behind the name, which has to be below this one.
const NUMBERED: [(&str, u32); 11] = [
    ("mm", 8),
    ("xmm", 32),
    ("ymm", 32),
    ("zmm", 32),
    ("k", 8),
    ("cr", 16),
    ("dr", 16),
    ("db", 16),
    ("bnd", 4),
    ("tmm", 8),
    ("fp", 8),
];

/// What a kernel can use as well, but this compiler does not.
const PRIVILEGED: [&str; 16] = [
    "int", "lgdt", "lidt", "ltr", "lldt", "smsw", "lmsw", "swapgs", "sysenter", "sysexit",
    "wbinvd", "invd", "rdmsr", "wrmsr", "monitor", "mwait",
];

pub(super) fn privileged(mnemonic: impl Display) -> String {
    format!("privileged instruction '{mnemonic}' is not permitted in a Linux userspace executable")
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

/// The name in quotes, or `text` as it is.
fn unquoted(text: &str) -> &str {
    let inside = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    inside.unwrap_or(text)
}

fn parse_mem(inner: &str, size: Option<u8>) -> Result<Mem, String> {
    let fail = |why: &str| Err(format!("{why} in memory operand [{inner}]"));
    let mut mem = Mem {
        size,
        ..Mem::NOWHERE
    };
    let mut rip = false;
    let Some(terms) = signed_terms(inner) else {
        return fail("a sign without a term");
    };
    for (negative, term) in terms {
        let (name, factor) = match term.split_once('*') {
            Some((name, factor)) => (name.trim(), Some(factor.trim())),
            None => (term, None),
        };
        if let Some(reg) = Reg::parse(name) {
            if reg.size != 8 {
                return fail("an address register must be 64-bit");
            }
            if negative {
                return fail("a register cannot be subtracted");
            }
            if factor.is_none() && mem.base.is_none() {
                mem.base = Some(reg);
                continue;
            }
            if mem.index.is_some() {
                return fail("too many registers");
            }
            mem.scale = match factor.unwrap_or("1") {
                "1" => 1,
                "2" => 2,
                "4" => 4,
                "8" => 8,
                _ => return fail("unsupported scale"),
            };
            if reg.code == 4 {
                return fail("rsp cannot be an index");
            }
            mem.index = Some(reg);
        } else if factor.is_some() {
            return fail("bad index register");
        } else if let Some(value) = parse_int(name) {
            mem.disp += if negative { -value } else { value };
        } else if name == "rip" && !negative && !rip {
            rip = true;
        } else if is_symbol(unquoted(name)) && !negative && mem.sym.is_none() {
            mem.sym = Some(unquoted(name).to_string());
        } else {
            return fail("unsupported term");
        }
    }
    if rip != mem.sym.is_some() {
        return fail("rip without a symbol, or a symbol without rip,");
    }
    if rip && (mem.base.is_some() || mem.index.is_some() || mem.disp != 0) {
        return fail("a register or symbol offset beside [rip+symbol]");
    }
    Ok(mem)
}

fn parse_operand(text: &str) -> Result<Operand, String> {
    let mut s = text.trim();
    let mut size = None;
    for (bytes, prefix) in SIZES {
        if let Some(rest) = s.strip_prefix(prefix) {
            size = Some(bytes);
            s = rest.trim();
            break;
        }
    }
    if let Some(rest) = s.strip_prefix('[') {
        let inner = rest
            .strip_suffix(']')
            .ok_or_else(|| format!("unterminated memory operand: {text}"))?;
        return Ok(Operand::Mem(parse_mem(inner, size)?));
    }
    if size.is_some() {
        return Err(format!("size prefix without a memory operand: {text}"));
    }
    if let Some(reg) = Reg::parse(s) {
        return Ok(Operand::Reg(reg));
    }
    if let Some(value) = parse_int(s) {
        return Ok(Operand::Imm(value));
    }
    if is_reference(unquoted(s)) {
        return Ok(Operand::Symbol(unquoted(s).to_string()));
    }
    Err(format!("unsupported operand: {text}"))
}

fn is_vector_register(token: &str) -> bool {
    let number = ["xmm", "ymm", "zmm"]
        .iter()
        .find_map(|kind| token.strip_prefix(kind));
    number.is_some_and(|number| number.parse::<u8>().is_ok())
}

fn parse(text: &str) -> Result<Instruction<X86_64>, String> {
    // Whole names only: save_xmm0 is a symbol, and so is "xmm0" in quotes.
    let mut tokens =
        text.split(|c| !matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '.' | '$' | '"'));
    if tokens.any(is_vector_register) {
        return Err(
            "floating-point/vector instruction is not supported by native exe emission".to_string(),
        );
    }
    let (first, after) = split_mnemonic(text);
    let (mnemonic, rest) = match first {
        "rep" | "lock" => {
            let (second, rest) = split_mnemonic(after);
            (format!("{first} {second}"), rest)
        }
        _ => (first.to_string(), after),
    };
    let operands = match rest {
        "" => Vec::new(),
        _ => rest
            .split(',')
            .map(parse_operand)
            .collect::<Result<_, _>>()?,
    };
    let operation = Operation::parse(&mnemonic).ok_or_else(|| match first {
        _ if PRIVILEGED.contains(&first) => privileged(first),
        "rep" | "lock" => {
            format!("unsupported {first}-prefixed instruction for native exe emission")
        }
        _ => format!("unsupported instruction for native exe emission: {mnemonic}"),
    })?;
    Ok(Instruction {
        operation,
        operands,
    })
}

impl Isa for X86_64 {
    const TARGET: Target = Target::X86_64UnknownNone;
    type Operation = Operation;
    type Operand = Operand;

    fn parse(text: &str) -> Result<Instruction<Self>, String> {
        parse(text.trim()).map_err(|why| {
            if why.contains(text.trim()) {
                why
            } else {
                format!("{why}: {}", text.trim())
            }
        })
    }

    fn symbol(operand: &mut Operand) -> Option<&mut String> {
        match operand {
            Operand::Symbol(name) => Some(name),
            _ => None,
        }
    }

    /// In Intel syntax nothing marks a register, and capitals do not matter.
    fn is_reserved(name: &str) -> bool {
        // No longer name is one, and most symbols are longer.
        if name.len() > 7 || name.starts_with('.') {
            return false;
        }
        let name = name.to_ascii_lowercase();
        let numbered = |(prefix, count): &(&str, u32)| {
            let number = name.strip_prefix(prefix).and_then(parse_decimal);
            number.is_some_and(|number| number < *count)
        };
        let extended = name
            .strip_prefix('r')
            .and_then(|rest| parse_decimal(rest.strip_suffix(['b', 'w', 'd']).unwrap_or(rest)));
        Reg::parse(&name).is_some()
            || RESERVED.contains(&name.as_str())
            || NUMBERED.iter().any(numbered)
            || extended.is_some_and(|number| (16..32).contains(&number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Quotes make `call "rcx"` a call of that function for GNU as and LLVM.
    #[test]
    fn a_name_that_means_something_to_an_assembler_is_quoted() {
        for name in [
            "rax", "RCX", "Eax", "ax", "ah", "sil", "r8", "R15d", "r16", "r31w", "rip", "cs", "st",
            "k7", "cr3", "xmm31", "ZMM0", "fp7", "byte", "Offset", "xmmword", "long", "and", "ge",
        ] {
            let call = Instruction::<X86_64>::new(Operation::Call, [name]);
            assert_eq!(call.to_string(), format!("call \"{name}\""));
            assert_eq!(X86_64::parse(&call.to_string()), Ok(call));
            let load = Instruction::<X86_64>::new(Operation::Lea, (RAX, Mem::symbol(name)));
            assert_eq!(load.to_string(), format!("lea rax, [rip+\"{name}\"]"));
            assert_eq!(X86_64::parse(&load.to_string()), Ok(load));
        }
        for name in [
            "r1", "r7", "r32", "r08", "k8", "k", "st0", "mm8", "tr0", "xmm32", "size", "length",
            "ptr", "type", "mov", "main", "rax_", "_rax", ".rax", "ocore",
        ] {
            let call = Instruction::<X86_64>::new(Operation::Call, [name]);
            assert_eq!(call.to_string(), format!("call {name}"));
        }
    }
}
