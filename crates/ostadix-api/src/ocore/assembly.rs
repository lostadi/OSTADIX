//! What a code generator produces: sections, symbols, data and machine
//! instructions as typed values.
//!
//! `--emit asm` and `--emit obj` use the text that prints from these values,
//! and `--emit exe` links the values themselves, so nothing a generator says
//! has to be read back. The one exception is inline assembly, which is text to
//! begin with: its lines are kept as their author wrote them.

use std::fmt::{self, Debug, Display, Write as _};

use super::Target;

/// One instruction set: its operations, what they operate on, and how an
/// instruction in inline assembly is read.
pub(super) trait Isa: Copy + Debug + PartialEq + 'static {
    const TARGET: Target;
    type Operation: Copy + Debug + Display + PartialEq;
    type Operand: Clone + Debug + Display + PartialEq;

    /// Read an instruction of inline assembly. What a generator can write is
    /// understood as well.
    fn parse(text: &str) -> Result<Instruction<Self>, String>;

    fn write(
        _: Self::Operation,
        operand: &Self::Operand,
        f: &mut fmt::Formatter<'_>,
    ) -> fmt::Result {
        Display::fmt(operand, f)
    }

    /// The name in an operand that is a symbol or a label by itself.
    fn symbol(operand: &mut Self::Operand) -> Option<&mut String>;
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Instruction<I: Isa> {
    pub operation: I::Operation,
    pub operands: Vec<I::Operand>,
}

impl<I: Isa> Instruction<I> {
    pub fn new(operation: I::Operation, operands: impl Operands<I::Operand>) -> Self {
        Self {
            operation,
            operands: operands.list(),
        }
    }
}

impl<I: Isa> Display for Instruction<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.operation)?;
        for (index, operand) in self.operands.iter().enumerate() {
            f.write_str(if index == 0 { " " } else { ", " })?;
            I::write(self.operation, operand, f)?;
        }
        Ok(())
    }
}

/// The operands of one instruction: `[RAX, RCX]`, `(RAX, 8)` or `()`.
pub(super) trait Operands<T> {
    fn list(self) -> Vec<T>;
}

impl<T> Operands<T> for () {
    fn list(self) -> Vec<T> {
        Vec::new()
    }
}

impl<T, A: Into<T>, const N: usize> Operands<T> for [A; N] {
    fn list(self) -> Vec<T> {
        self.into_iter().map(Into::into).collect()
    }
}

impl<T, A: Into<T>, B: Into<T>> Operands<T> for (A, B) {
    fn list(self) -> Vec<T> {
        vec![self.0.into(), self.1.into()]
    }
}

impl<T, A: Into<T>, B: Into<T>, C: Into<T>> Operands<T> for (A, B, C) {
    fn list(self) -> Vec<T> {
        vec![self.0.into(), self.1.into(), self.2.into()]
    }
}

impl<T, A: Into<T>, B: Into<T>, C: Into<T>, D: Into<T>> Operands<T> for (A, B, C, D) {
    fn list(self) -> Vec<T> {
        vec![self.0.into(), self.1.into(), self.2.into(), self.3.into()]
    }
}

/// What only an assembler, or another linker than this compiler's own, has to
/// know. No note changes what the lines around it mean or where they go.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Note {
    Directive(&'static str),
    Global(String),
    Local(String),
    /// A symbol, and `@function` or `@object`.
    Type(String, &'static str),
    /// The symbol whose definition ends here.
    Size(String),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Line<I: Isa> {
    /// What follows belongs to the section `name`. Without flags the name
    /// says what they are.
    Section {
        name: String,
        flags: Option<&'static str>,
        kind: &'static str,
    },
    Label(String),
    Align(u64),
    Zero(u64),
    Bytes(Vec<u8>),
    /// An integer of 1, 2, 4 or 8 bytes.
    Integer {
        size: u8,
        value: u64,
    },
    /// The 64-bit address of a symbol.
    Address(String),
    Instruction(Instruction<I>),
    /// One line of an `asm!` block.
    Inline(String),
    Note(Note),
}

/// The data directive for a value of 1, 2, 4 or 8 bytes.
fn data_directive(target: Target, size: u8) -> &'static str {
    let names = match target {
        Target::X86_64UnknownNone => [".byte", ".word", ".long", ".quad"],
        Target::Aarch64UnknownNone => [".byte", ".hword", ".word", ".xword"],
        Target::Riscv64UnknownNone => [".byte", ".2byte", ".4byte", ".8byte"],
    };
    names[size.trailing_zeros() as usize]
}

impl<I: Isa> Display for Line<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Section { name, flags, kind } => {
                write!(f, ".section {name}")?;
                match flags {
                    Some(flags) => write!(f, ",\"{flags}\"{kind}"),
                    None => Ok(()),
                }
            }
            Self::Label(name) => write!(f, "{name}:"),
            Self::Align(bytes) => write!(f, ".balign {bytes}"),
            Self::Zero(bytes) => write!(f, ".zero {bytes}"),
            Self::Bytes(bytes) => {
                for (index, byte) in bytes.iter().enumerate() {
                    write!(f, "{}{byte}", if index == 0 { ".byte " } else { ", " })?;
                }
                Ok(())
            }
            Self::Integer { size, value } => {
                write!(f, "{} {value}", data_directive(I::TARGET, *size))
            }
            // The RISC-V generator has always used the x86-64 name here.
            Self::Address(symbol) => match I::TARGET {
                Target::Aarch64UnknownNone => write!(f, ".xword {symbol}"),
                _ => write!(f, ".quad {symbol}"),
            },
            Self::Instruction(instruction) => write!(f, "  {instruction}"),
            Self::Inline(line) => write!(f, "  {line}"),
            Self::Note(note) => match note {
                Note::Directive(directive) => f.write_str(directive),
                Note::Global(symbol) => write!(f, ".globl {symbol}"),
                Note::Local(symbol) => write!(f, ".local {symbol}"),
                Note::Type(symbol, kind) => write!(f, ".type {symbol}, {kind}"),
                Note::Size(symbol) => write!(f, ".size {symbol}, .-{symbol}"),
            },
        }
    }
}

/// The lines of one compilation, together with the text they print as.
#[derive(Debug, Clone)]
pub(super) struct Assembly<I: Isa> {
    lines: Vec<Line<I>>,
    text: String,
}

impl<I: Isa> Assembly<I> {
    pub fn new() -> Self {
        Self {
            lines: Vec::new(),
            text: String::new(),
        }
    }

    pub fn lines(&self) -> &[Line<I>] {
        &self.lines
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn into_text(self) -> String {
        self.text
    }

    pub fn push(&mut self, line: Line<I>) {
        // Text and executable must not come to mean different things.
        #[cfg(test)]
        if let Line::Instruction(instruction) = &line {
            let text = instruction.to_string();
            assert_eq!(I::parse(&text).as_ref(), Ok(instruction), "{text}");
        }
        writeln!(self.text, "{line}").expect("a string takes any text");
        self.lines.push(line);
    }

    pub fn op(&mut self, operation: I::Operation, operands: impl Operands<I::Operand>) {
        self.push(Line::Instruction(Instruction::new(operation, operands)));
    }

    pub fn label(&mut self, name: impl Into<String>) {
        self.push(Line::Label(name.into()));
    }

    pub fn note(&mut self, directive: &'static str) {
        self.push(Line::Note(Note::Directive(directive)));
    }

    /// The template of an `asm!` block.
    pub fn inline(&mut self, template: &str) {
        for line in template.lines() {
            self.push(Line::Inline(line.to_string()));
        }
    }

    /// A label that nothing else in this compilation has: how much text comes
    /// before it is part of its name.
    pub fn unique(&self, prefix: impl Display) -> String {
        format!("{prefix}_{}", self.text.len())
    }
}

/// The assembly of whichever target a program is compiled for.
pub(super) enum TargetAssembly {
    X86_64(Assembly<super::assembly_x86_64::X86_64>),
    Aarch64(Assembly<super::assembly_aarch64::Aarch64>),
    Riscv64(Assembly<super::assembly_riscv64::Riscv64>),
}

impl TargetAssembly {
    pub fn text(&self) -> &str {
        match self {
            Self::X86_64(assembly) => assembly.text(),
            Self::Aarch64(assembly) => assembly.text(),
            Self::Riscv64(assembly) => assembly.text(),
        }
    }
}

/// A decimal or 0x-hexadecimal literal in `i64::MIN..=u64::MAX`, kept at full
/// precision so that each use can check it against its own field.
pub(super) fn parse_int(text: &str) -> Option<i128> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if !digits.bytes().all(|digit| digit.is_ascii_alphanumeric()) {
        return None;
    }
    let magnitude = match digits.strip_prefix("0x") {
        // An assembler reads a leading zero as octal.
        None if digits.len() > 1 && digits.starts_with('0') => return None,
        Some(hex) => u64::from_str_radix(hex, 16),
        None => digits.parse::<u64>(),
    };
    let magnitude = i128::from(magnitude.ok()?);
    let value = if negative { -magnitude } else { magnitude };
    (value >= i128::from(i64::MIN)).then_some(value)
}

/// A decimal number written the one usual way: no sign and no leading zero.
pub(super) fn parse_decimal(text: &str) -> Option<u32> {
    let digits = text.bytes().all(|digit| digit.is_ascii_digit());
    let plain = digits && (text == "0" || !text.starts_with('0'));
    text.parse().ok().filter(|_| plain)
}

pub(super) fn is_symbol(text: &str) -> bool {
    let named = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$');
    text.chars().all(named) && text.starts_with(|c: char| !c.is_ascii_digit())
}

/// A numeric label, which can have many definitions, and which of them is
/// meant: `1b` is the last one before the reference and `1f` the next one.
pub(super) fn numeric_reference(text: &str) -> Option<(u32, bool)> {
    let (number, ahead) = match text.strip_suffix('f') {
        Some(number) => (number, true),
        None => (text.strip_suffix('b')?, false),
    };
    Some((parse_decimal(number)?, ahead))
}

/// A name that an operand can refer to: a symbol or a numeric label.
pub(super) fn is_reference(text: &str) -> bool {
    is_symbol(text) || numeric_reference(text).is_some()
}

/// Split an instruction or directive from its operands.
pub(super) fn split_mnemonic(text: &str) -> (&str, &str) {
    match text.split_once(char::is_whitespace) {
        Some((mnemonic, rest)) => (mnemonic, rest.trim_start()),
        None => (text, ""),
    }
}
