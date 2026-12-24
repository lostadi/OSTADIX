//! In-process executable emission for `--emit exe`.
//!
//! Codegen assembly is parsed into sections, the closure that the process
//! entry reaches is encoded by the target's own encoder, and the result is
//! laid out, resolved and serialized as ELF64 (native_exe_elf). No external
//! assembler, linker, libc or runtime is ever invoked.
//!
//! The executable holds that closure and nothing else. A function or static
//! that no reachable code refers to is neither encoded nor stored, so an
//! operation or symbol only it needs does not have to be supported. Every
//! line that is reachable, `asm!` templates included, is either encoded
//! exactly or refused by name.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write as _};
use std::path::Path;
use std::{fs, process};

use super::ast::Abi;
use super::driver::{CompileOptions, CompileOutput};
use super::hir::{HirProgram, Type};
use super::native_exe_common::{
    is_symbol, parse_decimal, parse_int, split_mnemonic, Fixup, FixupKind,
};
use super::native_exe_elf as elf;
use super::{native_exe_aarch64, native_exe_rv64, native_exe_x86_64};
use super::{Diagnostic, Span, Target};

/// More memory than a process of any target can address.
const MAX_MEMORY: usize = 1 << 47;

/// The most an executable can store: a code reference spans 2 GiB at most.
const MAX_STORED: usize = 1 << 31;

/// The label of the generated process entry, when `_start` needs one.
const ENTRY_STUB: &str = ".L_ocore_process_entry";

fn exe_error(message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        file: "<ocorec>".to_string(),
        span: Span::default(),
        message: message.into(),
    }
}

#[derive(Debug, Clone)]
enum Item {
    Label(String),
    Align(usize),
    Zero(usize),
    Data {
        bytes: Vec<u8>,
        /// Offsets in `bytes` that hold the address of a symbol.
        references: Vec<(usize, String)>,
    },
    Instruction(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Code,
    ReadOnly,
    Writable,
    /// A note to other tools, never part of the process image.
    Unloaded,
}

#[derive(Debug)]
struct Section {
    name: String,
    access: Access,
    items: Vec<Item>,
}

impl Section {
    /// Append an item. An array has one directive per element, so data joins
    /// the data before it, and a long run of zeros stays a count.
    fn push(&mut self, item: Item) {
        match (self.items.last_mut(), item) {
            (Some(Item::Zero(count)), Item::Zero(more)) => *count = count.saturating_add(more),
            (Some(Item::Data { bytes, .. }), Item::Zero(few @ 0..=16)) => {
                bytes.resize(bytes.len() + few, 0);
            }
            (
                Some(Item::Data { bytes, references }),
                Item::Data {
                    bytes: more,
                    references: named,
                },
            ) => {
                let base = bytes.len();
                bytes.extend(more);
                references.extend(named.into_iter().map(|(at, name)| (base + at, name)));
            }
            (_, item) => self.items.push(item),
        }
    }
}

/// Emit a standalone static ELF executable for `hir` from its codegen
/// assembly, which has one section per function and static.
pub fn emit_executable(
    options: &CompileOptions,
    hir: &HirProgram,
    assembly: &str,
) -> Result<CompileOutput, Diagnostic> {
    if options.output == Path::new("-") {
        return Err(exe_error(
            "--emit exe requires a file output; '-' is rejected for binary executables",
        ));
    }
    let kept = options
        .keep_assembly
        .then(|| options.output.with_extension("s"));
    // Nothing is written before the whole executable exists.
    let image = executable(options.target, hir, assembly)?;
    if let Some(parent) = options.output.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            exe_error(format!("failed to create {}: {error}", parent.display()))
        })?;
    }
    let write = |path: &Path, content: &[u8], mode: u32| {
        publish(path, content, mode)
            .map_err(|error| exe_error(format!("failed to write {}: {error}", path.display())))
    };
    if let Some(path) = &kept {
        write(path, assembly.as_bytes(), 0o666)?;
    }
    write(&options.output, &image, 0o777)?;
    Ok(CompileOutput {
        output: options.output.clone(),
        assembly: kept,
    })
}

fn executable(target: Target, hir: &HirProgram, assembly: &str) -> Result<Vec<u8>, Diagnostic> {
    let used = hir.statics.iter().filter(|item| item.attrs.used);
    let retained: Vec<&str> = used.map(|item| item.symbol.as_str()).collect();
    let stub = entry_stub(target, hir)?;
    let entry = if stub.is_empty() {
        "_start"
    } else {
        ENTRY_STUB
    };
    let mut sections = parse_assembly(target, assembly)?;
    sections.extend(parse_assembly(target, &stub)?);
    let mutable = hir.statics.iter().filter(|item| item.mutable);
    let mutable: HashSet<&str> = mutable.map(|item| item.symbol.as_str()).collect();
    for section in sections.iter().filter(|s| s.access != Access::Writable) {
        for item in &section.items {
            if let Item::Label(name) = item {
                if mutable.contains(name.as_str()) {
                    return Err(exe_error(format!(
                        "`{name}` is mutable, but its section {} cannot be written to",
                        section.name
                    )));
                }
            }
        }
    }
    link(target, &sections, entry, &retained)
}

/// What tells the file that `path` leads to from any other, if it is a file.
fn identity(path: &Path) -> Option<(u64, u64)> {
    let file = fs::metadata(path).ok().filter(fs::Metadata::is_file)?;
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt as _;
        (file.dev(), file.ino())
    };
    #[cfg(not(unix))]
    let identity = (file.len(), 0);
    Some(identity)
}

/// Write `content` to where `path` leads. A file is replaced by a complete new
/// one or left alone. The caller's umask narrows `mode`.
fn publish(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    // A link is followed, so that a name like /dev/stdout stays one. Linux
    // also shows a name for a deleted file, which may be another file's.
    let same = |real: &Path| identity(real).zip(identity(path));
    let real = fs::canonicalize(path).ok();
    let real = real.filter(|real| same(real).is_some_and(|(named, led)| named == led));
    let path = match &real {
        Some(real) => real,
        None if fs::symlink_metadata(path).is_err() => path,
        // Not a file with a name: a device, a pipe or a link to nothing yet.
        None => {
            let mut file = options.create(true).truncate(true).open(path)?;
            return file.write_all(content);
        }
    };
    options.create_new(true);
    let mut attempt = 0;
    let (staged, mut file) = loop {
        let name = format!(".ocorec-{}-{attempt}.tmp", process::id());
        let staged = path.with_file_name(name);
        match options.open(&staged) {
            Ok(file) => break (staged, file),
            // Left behind by a process that was killed.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => attempt += 1,
            Err(error) => return Err(error),
        }
    };
    let written = file.write_all(content);
    // Closed before the rename: a file open for writing cannot be executed.
    drop(file);
    let published = written.and_then(|()| fs::rename(&staged, path));
    if published.is_err() {
        let _ = fs::remove_file(&staged);
    }
    published
}

/// The code between the kernel and `_start`, derived from its signature, or
/// nothing when the kernel can enter `_start` itself.
///
/// Every ABI here starts a process with the stack pointer on a 16-byte
/// boundary. AArch64 and RISC-V functions expect exactly that. An x86-64
/// function expects a return address below the boundary, so `_start` must be
/// called, not jumped to, or its 16-byte-aligned locals would be misaligned.
fn entry_stub(target: Target, hir: &HirProgram) -> Result<String, Diagnostic> {
    let start = hir.functions.iter().find(|f| f.symbol == "_start");
    let start = start.ok_or_else(|| {
        exe_error("no _start entry symbol: an executable needs a function `_start` declared with @no_mangle")
    })?;
    let ty = |id: usize| &hir.types.types[id];
    let takes_stack =
        match start.params[..] {
            [] => false,
            [local] if matches!(ty(start.locals[local].ty), Type::Pointer { .. }) => true,
            _ => return Err(exe_error(
                "`_start` can take one argument at most, a pointer to the initial process stack",
            )),
        };
    let never = *ty(start.result) == Type::Never;
    let status = matches!(
        ty(start.result),
        Type::Int { .. } | Type::Usize | Type::Isize
    );
    if !never && !status && *ty(start.result) != Type::Void {
        return Err(exe_error(
            "`_start` must return never, void or an integer exit status",
        ));
    }
    if start.abi == Abi::Interrupt {
        return Err(exe_error("`_start` cannot be an interrupt handler"));
    }
    if start.attrs.naked {
        // Its author wrote it for the state the kernel leaves behind, and to
        // end the process itself.
        return if status || takes_stack {
            Err(exe_error(
                "the kernel enters a @naked `_start` directly, so it can have no parameters or result",
            ))
        } else {
            Ok(String::new())
        };
    }
    if never && !takes_stack && target != Target::X86_64UnknownNone {
        return Ok(String::new());
    }
    let (stack, call, success, failure, exit) = match target {
        Target::X86_64UnknownNone => (
            "mov rdi, rsp",
            "call _start",
            "xor edi, edi",
            "mov edi, eax",
            "mov eax, 231\nsyscall\nud2",
        ),
        Target::Aarch64UnknownNone => (
            "mov x0, sp",
            "bl _start",
            "mov x0, #0",
            "",
            "mov x8, #94\nsvc #0\nbrk #0",
        ),
        Target::Riscv64UnknownNone => (
            "mv a0, sp",
            "call _start",
            "li a0, 0",
            "",
            "li a7, 94\necall\nunimp",
        ),
    };
    let stack = if takes_stack { stack } else { "" };
    let status = if status { failure } else { success };
    // exit_group, as libc uses: it ends every thread.
    let end = if never {
        String::new()
    } else {
        format!("{status}\n{exit}\n")
    };
    Ok(format!(
        ".section .text.ocore_entry,\"ax\"\n{ENTRY_STUB}:\n{stack}\n{call}\n{end}"
    ))
}

/// Whether `name` is `base` or a subsection of it.
fn is_section(name: &str, base: &str) -> bool {
    name.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

fn section_access(name: &str, flags: Option<&str>) -> Result<Access, String> {
    // These only take effect through startup code, a dynamic loader or thread
    // setup. Loading them as plain data would silently skip their purpose.
    const NEED_A_RUNTIME: [&str; 11] = [
        ".init_array",
        ".fini_array",
        ".preinit_array",
        ".ctors",
        ".dtors",
        ".init",
        ".fini",
        ".tdata",
        ".tbss",
        ".interp",
        ".dynamic",
    ];
    if NEED_A_RUNTIME.iter().any(|base| is_section(name, base)) {
        return Err(format!(
            "section {name} needs startup or loader support that an emitted executable does not have"
        ));
    }
    let flags = match flags {
        Some(flags) => flags,
        None if is_section(name, ".text") => "ax",
        None if is_section(name, ".rodata") => "a",
        None if is_section(name, ".data") || is_section(name, ".bss") => "aw",
        None => {
            return Err(format!(
                "section {name} does not say whether it is writable; an executable needs a .text, .rodata, .data or .bss name"
            ))
        }
    };
    let has = |flag: char| flags.contains(flag);
    // Among the others are thread-local, retained and merged sections.
    if let Some(flag) = flags.chars().find(|flag| !"awx".contains(*flag)) {
        return Err(format!("section {name} has the unsupported flag {flag}"));
    }
    match (has('a'), has('w'), has('x')) {
        (false, _, _) => Ok(Access::Unloaded),
        (true, true, true) => Err(format!("section {name} is both writable and executable")),
        (true, true, false) => Ok(Access::Writable),
        (true, false, true) => Ok(Access::Code),
        (true, false, false) => Ok(Access::ReadOnly),
    }
}

/// `NAME`, `NAME,"flags"` or `NAME,"flags",@type` behind `.section`.
fn parse_section(text: &str) -> Option<(&str, Option<&str>)> {
    let mut parts = text.split(',').map(str::trim);
    let name = parts.next()?;
    let flags = match parts.next() {
        Some(flags) => Some(flags.strip_prefix('"')?.strip_suffix('"')?),
        None => None,
    };
    let known = matches!(parts.next(), None | Some("@progbits" | "@nobits"));
    let named = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '-');
    let named = !name.is_empty() && name.chars().all(named);
    (known && named && parts.next().is_none()).then_some((name, flags))
}

/// Directives that say nothing an executable needs, in the only forms that
/// code generation gives them. `None` stands for any other directive.
fn is_ignorable(target: Target, directive: &str, rest: &str) -> Option<bool> {
    let pair = rest
        .split_once(',')
        .map(|(name, value)| (name, value.trim()));
    let named = |value: fn(&str, &str) -> bool| {
        pair.is_some_and(|(name, given)| is_symbol(name) && value(name, given))
    };
    Some(match directive {
        "" => true,
        ".globl" | ".local" => is_symbol(rest),
        ".type" => named(|_, kind| {
            let kind = kind.strip_prefix(['@', '%']);
            matches!(kind, Some("function" | "object"))
        }),
        ".size" => named(|name, size| size.strip_prefix(".-") == Some(name)),
        ".file" => rest
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .is_some_and(|name| !name.contains(['"', '\\'])),
        ".intel_syntax" if target == Target::X86_64UnknownNone => rest == "noprefix",
        // Relaxation is a linker rewrite, and this linker does none.
        ".option" if target == Target::Riscv64UnknownNone => {
            matches!(rest, "push" | "pop" | "norelax")
        }
        _ => return None,
    })
}

/// What in a line of inline assembly could act on the lines around it: a
/// directive that is not data, or what one could hide behind. An executable
/// has a section for every function, so not even `.text` leads back to the
/// function it is in.
pub(super) fn acting_syntax(target: Target, line: &str) -> Option<&str> {
    let comment = match target {
        Target::Aarch64UnknownNone => "//",
        Target::X86_64UnknownNone | Target::Riscv64UnknownNone => "#",
    };
    let hiding = [";", "\"", "/*", comment];
    if let Some(mark) = hiding.into_iter().find(|mark| line.contains(mark)) {
        return Some(mark);
    }
    let mut line = line.trim();
    while let Some((label, rest)) = line.split_once(':') {
        if !is_label(label.trim()) {
            break;
        }
        line = rest.trim();
    }
    let (directive, _) = split_mnemonic(line);
    let data = data_width(target, directive).is_some() || is_space(directive);
    (directive.starts_with('.') && !data).then_some(directive)
}

fn is_space(directive: &str) -> bool {
    matches!(directive, ".balign" | ".zero")
}

/// Bytes per value of a data directive. `.word` is two bytes in x86 assembly
/// and four in AArch64 and RISC-V assembly.
fn data_width(target: Target, directive: &str) -> Option<usize> {
    Some(match directive {
        ".byte" => 1,
        ".hword" | ".short" | ".half" | ".2byte" => 2,
        ".word" if target == Target::X86_64UnknownNone => 2,
        ".word" | ".long" | ".int" | ".4byte" => 4,
        ".quad" | ".xword" | ".8byte" => 8,
        _ => return None,
    })
}

fn parse_data(width: usize, values: &str) -> Result<Item, String> {
    let (mut bytes, mut references) = (Vec::new(), Vec::new());
    for text in values.split(',').map(str::trim) {
        if let Some(value) = parse_int(text) {
            let bits = 8 * width as u32;
            if !(-(1i128 << (bits - 1))..1i128 << bits).contains(&value) {
                return Err(format!("value {value} does not fit {width} bytes"));
            }
            bytes.extend_from_slice(&value.to_le_bytes()[..width]);
        } else if width == 8 && is_symbol(text) {
            references.push((bytes.len(), text.to_string()));
            bytes.extend_from_slice(&[0; 8]);
        } else {
            return Err(format!("invalid {width}-byte value: {text}"));
        }
    }
    Ok(if references.is_empty() && bytes.iter().all(|b| *b == 0) {
        Item::Zero(bytes.len())
    } else {
        Item::Data { bytes, references }
    })
}

fn is_label(text: &str) -> bool {
    is_symbol(text) || parse_decimal(text).is_some()
}

/// Split `name:` off the front of a line.
fn split_label(line: &str) -> Option<(&str, &str)> {
    let (label, rest) = line.split_once(':')?;
    is_label(label).then_some((label, rest.trim_start()))
}

/// Turns numeric local labels, which may repeat, into unique ones. `1:` is
/// the next definition of 1, `1b` the last one so far and `1f` the next.
#[derive(Default)]
struct NumericLabels(HashMap<u32, usize>);

impl NumericLabels {
    fn define(&mut self, label: &str) -> String {
        match parse_decimal(label) {
            Some(number) => {
                let seen = self.0.entry(number).or_default();
                *seen += 1;
                format!(".Lnumeric_{number}_{seen}")
            }
            None => label.to_string(),
        }
    }

    /// Rewrite a numeric branch target, always an instruction's last operand.
    fn refer(&self, instruction: &str) -> String {
        let start = instruction
            .rfind(|c: char| c == ',' || c.is_whitespace())
            .map_or(0, |at| at + 1);
        let (before, target) = instruction.split_at(start);
        let numbered = |suffix: char| parse_decimal(target.strip_suffix(suffix)?);
        let (number, ahead) = match (numbered('b'), numbered('f')) {
            (Some(number), _) => (number, 0),
            (_, Some(number)) => (number, 1),
            _ => return instruction.to_string(),
        };
        let seen = self.0.get(&number).copied().unwrap_or(0) + ahead;
        format!("{before}.Lnumeric_{number}_{seen}")
    }
}

fn parse_assembly(target: Target, assembly: &str) -> Result<Vec<Section>, Diagnostic> {
    let mut sections: Vec<Section> = Vec::new();
    let mut known: HashMap<&str, usize> = HashMap::new();
    let mut current: Option<usize> = None;
    let mut numeric = NumericLabels::default();
    for (index, raw) in assembly.lines().enumerate() {
        let fail = |why: String| exe_error(format!("assembly line {}: {why}", index + 1));
        let mut line = raw.trim();
        let mut items = Vec::new();
        if let Some((label, rest)) = split_label(line) {
            items.push(Item::Label(numeric.define(label)));
            line = rest;
        }
        let (directive, rest) = split_mnemonic(line);
        let malformed = || fail(format!("unsupported form of {directive}: {line}"));
        // Only a file's name can hold others. Rust takes some of them for
        // spaces, and an assembler does not.
        let plain = |byte: u8| matches!(byte, b'\t' | b' '..=b'~');
        if directive != ".file" && !raw.bytes().all(plain) {
            return Err(fail(format!("unsupported character in: {raw}")));
        }
        let selected = match directive {
            ".section" => Some(parse_section(rest).ok_or_else(malformed)?),
            ".text" | ".data" | ".bss" if rest.is_empty() => Some((directive, None)),
            ".text" | ".data" | ".bss" => return Err(malformed()),
            _ => None,
        };
        if let Some((name, flags)) = selected {
            if !items.is_empty() {
                return Err(malformed());
            }
            let access = section_access(name, flags).map_err(fail)?;
            let at = *known.entry(name).or_insert(sections.len());
            if at == sections.len() {
                sections.push(Section {
                    name: name.to_string(),
                    access,
                    items: Vec::new(),
                });
            } else if sections[at].access != access {
                return Err(fail(format!("section {name} changes its flags")));
            }
            current = Some(at);
            continue;
        }
        if let Some(width) = data_width(target, directive) {
            items.push(parse_data(width, rest).map_err(fail)?);
        } else if is_space(directive) {
            let amount = parse_int(rest).and_then(|amount| usize::try_from(amount).ok());
            items.push(match amount.filter(|amount| *amount <= MAX_MEMORY) {
                Some(amount) if directive == ".zero" => Item::Zero(amount),
                Some(amount) if amount.is_power_of_two() => Item::Align(amount),
                _ => return Err(fail(format!("unsupported amount in: {line}"))),
            });
        } else if let Some(understood) = is_ignorable(target, directive, rest) {
            if !understood {
                return Err(malformed());
            }
        } else if directive.starts_with('.') {
            // It may change the meaning of other lines, so it is refused even
            // where nothing reaches it.
            return Err(fail(format!("unsupported directive: {line}")));
        } else {
            items.push(Item::Instruction(numeric.refer(line)));
        }
        if items.is_empty() {
            continue;
        }
        let section = current.map(|at| &mut sections[at]).ok_or_else(|| {
            fail("a directive or instruction requires an active section".to_string())
        })?;
        let executable = matches!(items.last(), Some(Item::Instruction(_)));
        if executable && section.access != Access::Code {
            return Err(fail(format!(
                "instruction in non-executable section {}",
                section.name
            )));
        }
        items.into_iter().for_each(|item| section.push(item));
    }
    Ok(sections)
}

/// One section's contents before its address is known.
#[derive(Default)]
struct Encoded {
    align: usize,
    bytes: Vec<u8>,
    /// Zero bytes that follow `bytes`, kept as a count.
    zeros: usize,
    labels: HashMap<String, usize>,
    fixups: Vec<Fixup>,
}

impl Encoded {
    fn size(&self) -> usize {
        self.bytes.len() + self.zeros
    }

    fn is_zero(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The stored bytes, with counted zeros turned into real ones so that
    /// `count` more bytes can follow.
    fn store(&mut self, count: usize) -> Result<&mut Vec<u8>, String> {
        let size = self.size();
        if size + count > MAX_STORED {
            return Err("more than 2 GiB would have to be stored".to_string());
        }
        self.bytes.resize(size, 0);
        self.zeros = 0;
        Ok(&mut self.bytes)
    }
}

/// Encode one instruction. `long` asks a branch for its far form.
fn encode_instruction(
    target: Target,
    text: &str,
    long: bool,
    bytes: &mut Vec<u8>,
    fixups: &mut Vec<Fixup>,
) -> Result<(), String> {
    match target {
        Target::X86_64UnknownNone => {
            native_exe_x86_64::encode_instruction(text, long, bytes, fixups)
        }
        // Every AArch64 instruction has one length.
        Target::Aarch64UnknownNone => native_exe_aarch64::encode_instruction(text, bytes, fixups),
        Target::Riscv64UnknownNone => {
            native_exe_rv64::encode_instruction(text, long, bytes, fixups)
        }
    }
}

/// Encode a section, choosing the shortest form of every branch.
///
/// Branches start compact, and one that cannot reach its label switches to the
/// far form. Instructions only ever grow, so this ends.
fn encode_section(target: Target, section: &Section) -> Result<Encoded, String> {
    let nop: &[u8] = match target {
        Target::X86_64UnknownNone => &[0x90],
        Target::Aarch64UnknownNone => &[0x1F, 0x20, 0x03, 0xD5],
        Target::Riscv64UnknownNone => &[0x13, 0, 0, 0],
    };
    let mut long = vec![false; section.items.len()];
    loop {
        let mut encoded = Encoded {
            align: if section.access == Access::Code {
                nop.len()
            } else {
                1
            },
            ..Encoded::default()
        };
        let mut compact = Vec::new();
        for (index, item) in section.items.iter().enumerate() {
            match item {
                Item::Label(name) => {
                    encoded.labels.insert(name.clone(), encoded.size());
                }
                Item::Align(align) => {
                    encoded.align = encoded.align.max(*align);
                    let padding = encoded.size().next_multiple_of(*align) - encoded.size();
                    if section.access == Access::Code {
                        let fill = nop.iter().cycle().take(padding);
                        encoded.store(padding)?.extend(fill);
                    } else {
                        encoded.zeros += padding;
                    }
                }
                Item::Zero(count) => encoded.zeros += count,
                Item::Data { bytes, references } => {
                    let stored = encoded.store(bytes.len())?;
                    let base = stored.len();
                    stored.extend_from_slice(bytes);
                    let addresses = references.iter().map(|(at, symbol)| Fixup {
                        at: base + at,
                        kind: FixupKind::Abs64(symbol.clone()),
                    });
                    encoded.fixups.extend(addresses);
                }
                Item::Instruction(text) => {
                    if !encoded.store(16)?.len().is_multiple_of(nop.len()) {
                        return Err(format!("misaligned instruction: {text}"));
                    }
                    let first = encoded.fixups.len();
                    encode_instruction(
                        target,
                        text,
                        long[index],
                        &mut encoded.bytes,
                        &mut encoded.fixups,
                    )?;
                    let branch = encoded.fixups[first..].iter().enumerate();
                    compact.extend(branch.filter_map(|(at, fixup)| {
                        Some((index, first + at, fixup.kind.compact_reach()?))
                    }));
                }
            }
            if encoded.size() > MAX_MEMORY {
                return Err("does not fit any address space".to_string());
            }
        }
        let mut grew = false;
        for (index, fixup, reach) in compact {
            let fixup = &encoded.fixups[fixup];
            let label = encoded.labels.get(fixup.kind.symbol());
            let near = label.is_some_and(|to| reach.contains(&(*to as i64 - fixup.at as i64)));
            if !near && !long[index] {
                (long[index], grew) = (true, true);
            }
        }
        if !grew {
            // Zeros that only happen to be written out are still zeros.
            let content = encoded.bytes.iter().rposition(|byte| *byte != 0);
            if section.access == Access::Writable && encoded.fixups.is_empty() {
                let content = content.map_or(0, |last| last + 1);
                encoded.zeros += encoded.bytes.len() - content;
                encoded.bytes.truncate(content);
            }
            return Ok(encoded);
        }
    }
}

/// `value` as a `bits`-wide two's-complement field.
fn field(value: i64, bits: u32, unit: i64) -> Result<u32, String> {
    let limit = 1i64 << (bits - 1);
    if value % unit != 0 || !(-limit..limit).contains(&value) {
        return Err(format!("distance {value} does not fit its instruction"));
    }
    Ok((value as u64 & (u64::MAX >> (64 - bits))) as u32)
}

/// Fill in `fixup`, now that its section is at `base` and its symbol at
/// `symbol`.
fn resolve(fixup: &Fixup, bytes: &mut [u8], base: u64, symbol: u64) -> Result<(), String> {
    let at = fixup.at;
    let from = |offset: usize| symbol.wrapping_sub(base + offset as u64) as i64;
    let bits = match &fixup.kind {
        FixupKind::Abs64(_) => {
            bytes[at..at + 8].copy_from_slice(&symbol.to_le_bytes());
            return Ok(());
        }
        FixupKind::Rel8(_) => {
            bytes[at] = field(from(at + 1), 8, 1)? as u8;
            return Ok(());
        }
        FixupKind::Rel32(_) | FixupKind::RipRel32(_) => field(from(at + 4), 32, 1)?,
        FixupKind::A64B26(_) => field(from(at), 28, 4)? >> 2,
        FixupKind::A64B19(_) => field(from(at), 21, 4)? >> 2 << 5,
        FixupKind::A64TB14(_) => field(from(at), 16, 4)? >> 2 << 5,
        FixupKind::A64Adrp(_) | FixupKind::A64Adr(_) => {
            let distance = if matches!(fixup.kind, FixupKind::A64Adrp(_)) {
                (symbol >> 12) as i64 - ((base + at as u64) >> 12) as i64
            } else {
                from(at)
            };
            let value = field(distance, 21, 1)?;
            (value & 3) << 29 | value >> 2 << 5
        }
        FixupKind::A64Lo12Abs(_) => (symbol as u32 & 0xFFF) << 10,
        FixupKind::RvJal(_) | FixupKind::RvJump(_) => {
            let value = field(from(at), 21, 2)?;
            (value >> 20 & 1) << 31
                | (value >> 1 & 0x3FF) << 21
                | (value >> 11 & 1) << 20
                | (value >> 12 & 0xFF) << 12
        }
        FixupKind::RvBranch(_) => {
            let value = field(from(at), 13, 2)?;
            (value >> 12 & 1) << 31
                | (value >> 5 & 0x3F) << 25
                | (value >> 1 & 0xF) << 8
                | (value >> 11 & 1) << 7
        }
        // The low half is signed, so the high half rounds to nearest.
        FixupKind::RvAuipcPcRel(_) => field((from(at) + 0x800) >> 12, 20, 1)? << 12,
        FixupKind::RvLo12PcRel(_, auipc) => (from(*auipc) as u32 & 0xFFF) << 20,
    };
    let word = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("a four-byte field"));
    bytes[at..at + 4].copy_from_slice(&(word | bits).to_le_bytes());
    Ok(())
}

/// Give the sections `indices` ascending addresses from `start` on, and return
/// where they end.
fn place(
    closure: &BTreeMap<usize, Encoded>,
    indices: &[usize],
    start: u64,
    address: &mut HashMap<usize, u64>,
) -> Result<u64, Diagnostic> {
    let mut end = start;
    for index in indices {
        let encoded = &closure[index];
        let at = end.next_multiple_of(encoded.align as u64);
        address.insert(*index, at);
        end = at + encoded.size() as u64;
        if end > MAX_MEMORY as u64 {
            return Err(exe_error("the program does not fit any address space"));
        }
    }
    Ok(end)
}

/// Encode everything `entry` and `retained` reach, place it, resolve every
/// address and serialize the image. A pure function of its arguments.
fn link(
    target: Target,
    sections: &[Section],
    entry: &str,
    retained: &[&str],
) -> Result<Vec<u8>, Diagnostic> {
    let mut home: HashMap<&str, usize> = HashMap::new();
    for (index, section) in sections.iter().enumerate() {
        for item in &section.items {
            if let Item::Label(name) = item {
                if home.insert(name, index).is_some() {
                    return Err(exe_error(format!("duplicate symbol {name}")));
                }
            }
        }
    }
    let locate = |symbol: &str, user: &str| match home.get(symbol) {
        Some(index) if sections[*index].access == Access::Unloaded => Err(exe_error(format!(
            "symbol '{symbol}' referenced in {user} is in section {}, which is not loaded",
            sections[*index].name
        ))),
        Some(index) => Ok(*index),
        None => Err(exe_error(format!(
            "unresolved symbol '{symbol}' referenced in {user}"
        ))),
    };

    let mut pending = vec![locate(entry, "the process entry")?];
    if sections[pending[0]].access != Access::Code {
        return Err(exe_error("_start is not in an executable section"));
    }
    for symbol in retained {
        pending.push(locate(symbol, "an @used item")?);
    }
    let mut closure: BTreeMap<usize, Encoded> = BTreeMap::new();
    while let Some(index) = pending.pop() {
        if closure.contains_key(&index) {
            continue;
        }
        let name = &sections[index].name;
        let encoded = encode_section(target, &sections[index])
            .map_err(|error| exe_error(format!("section {name}: {error}")))?;
        for fixup in &encoded.fixups {
            let user = format!("section {name} at offset {}", fixup.at);
            pending.push(locate(fixup.kind.symbol(), &user)?);
        }
        closure.insert(index, encoded);
    }

    let (mut data, mut text): (Vec<usize>, Vec<usize>) = closure
        .keys()
        .partition(|index| sections[**index].access == Access::Writable);
    // The entry comes first, then the rest of the code, then the constants.
    let first = home[entry];
    text.sort_by_key(|index| (*index != first, sections[*index].access != Access::Code));
    // Storage that starts as zero goes last, where it needs no file bytes.
    data.sort_by_key(|index| closure[index].is_zero());
    let zeros = data.partition_point(|index| !closure[index].is_zero());
    let stored = &data[..zeros];

    // The first segment covers the headers too: file offset 0 is ELF_BASE.
    let mut address = HashMap::new();
    let headers = elf::header_size(if data.is_empty() { 1 } else { 2 }) as u64;
    let text_start = elf::ELF_BASE + headers;
    let text_end = place(&closure, &text, text_start, &mut address)? - elf::ELF_BASE;
    // Data continues the file without padding. In memory it takes the same
    // position within the next free page, because pages are mapped whole.
    let page = segment_alignment(target);
    let data_offset = stored.first().map_or(0, |index| {
        text_end.next_multiple_of(closure[index].align as u64)
    });
    let data_start = elf::ELF_BASE + text_end.next_multiple_of(page) + data_offset % page;
    let data_end = place(&closure, &data, data_start, &mut address)?;
    let data_stored = stored.last().map_or(0, |index| {
        address[index] + closure[index].bytes.len() as u64 - data_start
    });
    if text_end.max(data_offset + data_stored) > MAX_STORED as u64 {
        return Err(exe_error("more than 2 GiB would have to be stored"));
    }

    let symbols: HashMap<String, u64> = closure
        .iter()
        .flat_map(|(index, encoded)| {
            let base = address[index];
            let labels = encoded.labels.iter();
            labels.map(move |(name, offset)| (name.clone(), base + *offset as u64))
        })
        .collect();
    for (index, encoded) in &mut closure {
        for fixup in &encoded.fixups {
            let symbol = fixup.kind.symbol();
            resolve(fixup, &mut encoded.bytes, address[index], symbols[symbol]).map_err(
                |error| {
                    exe_error(format!(
                        "section {}: {symbol}: {error}",
                        sections[*index].name
                    ))
                },
            )?;
        }
    }

    let mut content = vec![0; text_end.max(data_offset + data_stored) as usize];
    let mut write = |indices: &[usize], start: u64, offset: u64| {
        for index in indices {
            let bytes = &closure[index].bytes;
            if !bytes.is_empty() {
                let at = (offset + address[index] - start) as usize;
                content[at..at + bytes.len()].copy_from_slice(bytes);
            }
        }
    };
    write(&text, elf::ELF_BASE, 0);
    write(&data, data_start, data_offset);
    let mut segments = vec![elf::Segment {
        offset: 0,
        vaddr: elf::ELF_BASE,
        filesz: text_end,
        memsz: text_end,
        flags: elf::PF_R | elf::PF_X,
    }];
    if !data.is_empty() {
        segments.push(elf::Segment {
            offset: data_offset,
            vaddr: data_start,
            filesz: data_stored,
            memsz: data_end - data_start,
            flags: elf::PF_R | elf::PF_W,
        });
    }
    let machine = match target {
        Target::X86_64UnknownNone => elf::EM_X86_64,
        Target::Aarch64UnknownNone => elf::EM_AARCH64,
        Target::Riscv64UnknownNone => elf::EM_RISCV,
    };
    Ok(elf::write_elf64(
        machine,
        page,
        symbols[entry],
        &segments,
        &content,
    ))
}

/// AArch64 kernels are built with 4, 16 or 64 KiB pages, so its segments must
/// not share a 64 KiB page. The other targets always use 4 KiB.
fn segment_alignment(target: Target) -> u64 {
    match target {
        Target::Aarch64UnknownNone => 0x1_0000,
        Target::X86_64UnknownNone | Target::Riscv64UnknownNone => elf::PAGE_SIZE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const X86: Target = Target::X86_64UnknownNone;
    const ARM: Target = Target::Aarch64UnknownNone;
    const RISCV: Target = Target::Riscv64UnknownNone;

    fn image(target: Target, assembly: &str) -> Result<Vec<u8>, String> {
        let sections = parse_assembly(target, assembly);
        let linked = sections.and_then(|sections| link(target, &sections, "_start", &["keep"]));
        linked.map_err(|error| error.message)
    }

    /// One code section that starts at `_start`, and an `@used` static.
    fn code(target: Target, body: &str) -> Vec<u8> {
        let kept = ".section .rodata.keep,\"a\"\nkeep:\n";
        let assembly = format!(".section .text.a,\"ax\"\n_start:\n{body}\n{kept}");
        image(target, &assembly).unwrap()[elf::header_size(1)..].to_vec()
    }

    fn u64_at(image: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(image[at..at + 8].try_into().unwrap())
    }

    /// The expected bytes are GNU as and ld 2.42's for the same sections at the
    /// same addresses.
    #[test]
    fn places_and_resolves_sections_like_gnu_ld() {
        for (target, start, body, address, text, data) in [
            (
                X86,
                "call f\nlea rax, [rip+D]\njmp _start",
                "jne f\njmp _start\nlea rcx, [rip+R]\nret",
                0x40_10E0,
                "e80b000000488d0524100000ebf2000075fee9e9ffffff488d0d02000000c300\
                 e010400000000000c000400000000000",
                "d000400000000000",
            ),
            (
                ARM,
                "bl f\nadrp x0, D\nadd x0, x0, :lo12:D\nadr x1, R\nb _start",
                "cbz x0, f\nb.ne g\ntbnz x1, #63, f\nb _start\ng:\nret",
                0x41_00F8,
                "080000948000009000e0039161010010fcffff17000000000000000000000000\
                 000000b461000054c1ffffb7f5ffff17c0035fd600000000\
                 f800410000000000d000400000000000",
                "e800400000000000",
            ),
            (
                RISCV,
                "call f\nlla t0, D\nlla t1, R\nmv a0, t0\nj _start",
                "beqz a0, f\nbltu a0, a1, g\njump _start, t0\ng:\nmv a0, a1\nneg a0, a0\nnot a0, a0\nret",
                0x40_1100,
                "97000000e780000297120000938282041703000013030303138502006ff05ffe\
                 630005006366b50097020000678082fd138505003305a0401345f5ff67800000\
                 0011400000000000d000400000000000",
                "f000400000000000",
            ),
        ] {
            let assembly = format!(
                ".section .text.a,\"ax\"\n.balign 16\n_start:\n{start}\n\
                 .section .text.f,\"ax\"\n.balign 16\nf:\n{body}\n\
                 .section .rodata.keep,\"a\"\n.balign 8\nkeep:\nR: .quad D, f\n\
                 .section .data.d,\"aw\"\n.balign 8\nD: .quad R\n"
            );
            let image = image(target, &assembly).unwrap();
            // The second program header: offset, address, file and memory size.
            let [offset, vaddr, _, filesz, memsz] =
                [8, 16, 24, 32, 40].map(|at| u64_at(&image, elf::header_size(1) + at));
            assert_eq!((vaddr, filesz, memsz), (address, 8, 8), "{target:?}");
            let headers = elf::header_size(2);
            let got = hex::encode(&image[headers..headers + text.len() / 2]);
            assert_eq!(got, text, "{target:?}");
            assert_eq!(hex::encode(&image[offset as usize..]), data, "{target:?}");
        }
    }

    /// Each pair sits on either side of a limit. The expected bytes are GNU as
    /// and ld 2.42's.
    #[test]
    fn a_branch_takes_its_shortest_form_that_reaches() {
        for (target, body, at, expected) in [
            (X86, "jmp there\n.zero 127\nthere: ret", 0, "eb7f"),
            (X86, "jmp there\n.zero 128\nthere: ret", 0, "e980000000"),
            (X86, "je there\n.zero 127\nthere: ret", 0, "747f"),
            (X86, "je there\n.zero 128\nthere: ret", 0, "0f8480000000"),
            (X86, "here:\n.zero 126\njmp here", 126, "eb80"),
            (X86, "here:\n.zero 127\njmp here", 127, "e97cffffff"),
            (X86, "here:\n.zero 126\njb here", 126, "7280"),
            (X86, "here:\n.zero 127\njb here", 127, "0f827bffffff"),
            // The second jump has to grow, which moves `a` out of reach too.
            (
                X86,
                "jmp a\njmp b\n.zero 125\na:\n.zero 2\nb: ret",
                0,
                "eb7feb7f",
            ),
            (
                X86,
                "jmp a\njmp b\n.zero 125\na:\n.zero 3\nb: ret",
                0,
                "e982000000e980000000",
            ),
            (
                RISCV,
                "beqz t0, there\n.zero 4088\nthere: ret",
                0,
                "e38e027e",
            ),
            (
                RISCV,
                "beqz t0, there\n.zero 4092\nthere: ret",
                0,
                "639402006f100000",
            ),
            (
                RISCV,
                "here:\n.zero 4096\nbgeu a1, a2, here",
                4096,
                "63f0c580",
            ),
            (
                RISCV,
                "here:\n.zero 4100\nbgeu a1, a2, here",
                4100,
                "63e4c5006fe09fff",
            ),
            (
                RISCV,
                "jump there, t0\n.zero 1048568\nthere: ret",
                0,
                "6ff0df7f",
            ),
            (
                RISCV,
                "jump there, t0\n.zero 1048572\nthere: ret",
                0,
                "9702100067804200",
            ),
            (
                RISCV,
                "here:\n.zero 1048576\njump here, t0",
                1048576,
                "6f000080",
            ),
            (
                RISCV,
                "here:\n.zero 1048580\njump here, t0",
                1048580,
                "9702f0ff6780c2ff",
            ),
            (
                ARM,
                "tbz x0, #1, there\n.zero 32760\nthere: ret",
                0,
                "e0ff0b36",
            ),
            (ARM, "here:\n.zero 1048576\nb.lo here", 1048576, "03008054"),
        ] {
            let got = &code(target, body)[at..];
            let got = hex::encode(&got[..expected.len() / 2]);
            assert_eq!(got, expected, "{target:?} {body}");
        }
    }

    #[test]
    fn the_entry_comes_first_and_the_constants_last() {
        let assembly = ".section .rodata.keep,\"a\"\nkeep: .byte 7\n\
             .section .text.f,\"ax\"\nf: ret\n.section .text.a,\"ax\"\n_start: call f\n";
        let image = image(X86, assembly).unwrap();
        let start = elf::header_size(1);
        assert_eq!(u64_at(&image, 24), elf::ELF_BASE + start as u64);
        assert_eq!(image[start..], [0xE8, 0, 0, 0, 0, 0xC3, 7]);
    }

    /// Padding inside code is executed, and data can leave a section at any
    /// size.
    #[test]
    fn alignment_in_code_can_be_run_through() {
        for (target, nop, ret) in [
            (X86, "90", "c3"),
            (ARM, "1f2003d5", "c0035fd6"),
            (RISCV, "13000000", "67800000"),
        ] {
            let padded = hex::encode(code(target, "nop\n.balign 16\nret"));
            // The section itself is aligned with zeros.
            let padded = padded.trim_start_matches('0');
            assert_eq!(padded, nop.repeat(32 / nop.len()) + ret, "{target:?}");
        }
        for (target, body) in [(ARM, "bl f\n.byte 1"), (RISCV, "call f\n.byte 1")] {
            let after = format!("{body}\n.section .text.f,\"ax\"\nf: ret");
            let image = code(target, &after);
            assert_eq!(image.len() % 4, 0, "{target:?} {}", hex::encode(image));
        }
    }

    /// adrp counts pages, not multiples of 4 KiB from the instruction.
    #[test]
    fn a_page_distance_ignores_the_place_within_the_page() {
        assert_eq!(code(ARM, "nop\nadrp x0, _start")[4..8], [0, 0, 0, 0x90]);
    }

    #[test]
    fn a_numeric_label_is_the_nearest_one_in_its_direction() {
        // jmp 1f, 1:, jmp 1b, jmp 1f, 1:, jmp 1b
        let body = "jmp 1f\n1: jmp 1b\njmp 1f\nnop\n1: jmp 1b";
        assert_eq!(hex::encode(code(X86, body)), "eb00ebfeeb0190ebfe");
    }

    #[test]
    fn a_data_directive_has_the_width_its_target_gives_it() {
        for (target, directives, expected) in [
            (
                X86,
                ".word 1, -1\n.long 2\n.quad -3",
                "0100ffff02000000fdffffffffffffff",
            ),
            (
                ARM,
                ".hword 1\n.hword 65535\n.word 2\n.xword 3",
                "0100ffff020000000300000000000000",
            ),
            (
                RISCV,
                ".2byte 1\n.byte 255, 255\n.4byte 2\n.8byte 18446744073709551615",
                "0100ffff02000000ffffffffffffffff",
            ),
            (RISCV, ".word 4294967295", "ffffffff"),
        ] {
            let kept = format!(".section .rodata.keep,\"a\"\nkeep:\n{directives}\n");
            let image = image(target, &format!("{kept}.text\n_start: ret\n")).unwrap();
            // The constants follow the code, wherever the source has them.
            let data = &image[image.len() - expected.len() / 2..];
            assert_eq!(hex::encode(data), expected, "{target:?} {directives}");
        }
    }

    /// Code generation writes an array one element per line.
    #[test]
    fn the_elements_of_an_array_become_one_item() {
        let zeros = ".byte 0\n".repeat(1000);
        let pairs = ".byte 0\n.byte 1\n".repeat(1000);
        let text = format!(".section .data.a,\"aw\"\na:\n{zeros}.byte 7\n{pairs}.quad a\n");
        let sections = parse_assembly(X86, &text).unwrap();
        let [Item::Label(_), Item::Zero(1000), Item::Data { bytes, references }] =
            &sections[0].items[..]
        else {
            panic!("{} items", sections[0].items.len());
        };
        assert_eq!((bytes.len(), bytes[0], bytes[2]), (2009, 7, 1));
        assert_eq!(references[..], [(2001, "a".to_string())]);
    }

    /// What no reachable code refers to is not stored, and does not have to be
    /// supported either.
    #[test]
    fn only_what_the_entry_reaches_is_kept() {
        let program = |call: &str| {
            format!(
                ".section .text.start,\"ax\"\n_start:\n{call}\nret\n\
                 .section .text.used,\"ax\"\nused:\nlea rax, [rip+TABLE]\nret\n\
                 .section .rodata.TABLE,\"a\"\nTABLE: .quad indirect\n\
                 .section .text.indirect,\"ax\"\nindirect:\nmov eax, 287454020\nret\n\
                 .section .text.unused,\"ax\"\nunused:\nhlt\ncall elsewhere\n\
                 .section .rodata.keep,\"a\"\nkeep: .byte 1\n"
            )
        };
        let marker = |image: &[u8]| {
            image
                .windows(4)
                .any(|bytes| bytes == [0x44, 0x33, 0x22, 0x11])
        };
        let reached = image(X86, &program("call used")).unwrap();
        let alone = image(X86, &program("nop")).unwrap();
        assert!(marker(&reached) && !marker(&alone));
        assert_eq!(alone[elf::header_size(1)..], [0x90, 0xC3, 1]);
        let refused = image(X86, &program("call unused")).unwrap_err();
        assert!(
            refused.contains("privileged instruction 'hlt'"),
            "{refused}"
        );
    }

    #[test]
    fn zeros_are_mapped_but_not_stored() {
        let assembly =
            ".text\n_start:\nlea rax, [rip+A]\nlea rax, [rip+B]\nlea rax, [rip+C]\nret\n\
             .section .data.A,\"aw\"\n.balign 8\nA: .zero 1000000\n\
             .section .data.B,\"aw\"\n.balign 8\nB: .byte 7, 0, 0\n.zero 6\n\
             .section .bss.C,\"aw\"\n.balign 65536\nC: .zero 8\n\
             .section .rodata.keep,\"a\"\nkeep: .byte 1\n";
        let image = image(X86, assembly).unwrap();
        let [offset, vaddr, _, filesz, memsz] =
            [8, 16, 24, 32, 40].map(|at| u64_at(&image, elf::header_size(1) + at));
        // Only B's 7 is stored, and A and C follow the rest of B in memory.
        assert_eq!((image[offset as usize], filesz), (7, 1));
        assert_eq!(image.len() as u64, offset + 1);
        let a = i32::from_le_bytes(image[elf::header_size(2) + 3..][..4].try_into().unwrap());
        assert_eq!(elf::ELF_BASE + 0xB7 + a as u64, vaddr + 16);
        assert_eq!(vaddr % 4096, offset % 4096);
        assert_eq!((vaddr + memsz) % 65536, 8, "C is last and aligned");
        assert!(memsz > 1_000_000);
    }

    #[test]
    fn refuses_what_it_cannot_represent() {
        let start = ".text\n_start: ret\n";
        let kept = ".section .rodata.keep,\"a\"\nkeep: .byte 1\n";
        for (target, extra, expected) in [
            (X86, "_start: ret", "duplicate symbol _start"),
            (X86, "call elsewhere", "unresolved symbol 'elsewhere'"),
            (
                X86,
                ".section .init_array,\"aw\"",
                "needs startup or loader support",
            ),
            (
                X86,
                ".section .tdata.x,\"awT\"",
                "needs startup or loader support",
            ),
            (X86, ".section .mine,\"awT\"", "unsupported flag T"),
            (X86, ".section .mine,\"aR\"", "unsupported flag R"),
            (X86, ".section .mine,\"aMS\"", "unsupported flag M"),
            (
                X86,
                ".section .mine,\"awx\"",
                "both writable and executable",
            ),
            (X86, ".section .mine", "does not say whether it is writable"),
            (X86, ".section .text,\"aw\"", "changes its flags"),
            (
                X86,
                ".section .mine,\"a\"\nret",
                "non-executable section .mine",
            ),
            (X86, "+1: ret", "unsupported"),
            (X86, "01: ret", "unsupported"),
            (X86, "1: jmp +1b", "unsupported"),
            (X86, "11: jmp 011b", "unsupported"),
            // An assembler takes none of these for a space.
            (X86, "mov\u{b}eax, 5", "unsupported character"),
            (X86, "mov eax,\u{a0}5", "unsupported character"),
            (X86, ".byte 1,\u{2003}2", "unsupported character"),
            // Every directive is read to its end.
            (X86, ".globl f; ret", "unsupported form of .globl"),
            (X86, ".local f g", "unsupported form of .local"),
            (
                X86,
                ".type f, @gnu_unique_object",
                "unsupported form of .type",
            ),
            (X86, ".size f, 8", "unsupported form of .size"),
            (X86, ".size f, .-g", "unsupported form of .size"),
            (X86, ".file \"a\" ; ret", "unsupported form of .file"),
            (X86, ".intel_syntax", "unsupported form of .intel_syntax"),
            (RISCV, ".option rvc", "unsupported form of .option"),
            (X86, ".option push", "unsupported directive"),
            (X86, ".text 1", "unsupported form of .text"),
            (X86, ".section .text # x", "unsupported form of .section"),
            (
                X86,
                ".section .text,\"ax\",@note",
                "unsupported form of .section",
            ),
            (
                X86,
                ".section .text,\"ax\"; ret",
                "unsupported form of .section",
            ),
            (X86, "f: .section .text", "unsupported form of .section"),
            (X86, "f: .text", "unsupported form of .text"),
            (X86, ".previous", "unsupported directive"),
            (X86, ".balign 3", "unsupported amount"),
            (X86, ".zero -1", "unsupported amount"),
            (X86, ".zero 281474976710656", "unsupported amount"),
            (
                X86,
                ".zero 140737488355328\n.zero 1",
                "does not fit any address space",
            ),
            (
                X86,
                "lea rax, [rip+A]\n.section .data.A,\"aw\"\nA: .zero 140737488355328",
                "does not fit any address space",
            ),
            (
                X86,
                ".zero 2147483648\nret",
                "2 GiB would have to be stored",
            ),
            (
                X86,
                ".balign 4294967296\nret",
                "2 GiB would have to be stored",
            ),
            (X86, ".byte 256", "does not fit 1 bytes"),
            (X86, ".word -32769", "does not fit 2 bytes"),
            (X86, ".long _start", "invalid 4-byte value"),
            (X86, ".quad 010", "invalid 8-byte value"),
            (X86, ".align 4", "unsupported directive"),
            (
                X86,
                "lea rax, [rip+NOTE]\n.section .comment,\"\"\nNOTE: .byte 1",
                "not loaded",
            ),
            (
                ARM,
                "tbz x0, #1, there\n.zero 32768\nthere: ret",
                "does not fit",
            ),
            (ARM, "b there\n.byte 1\nthere:", "does not fit"),
            (
                ARM,
                "b there\n.byte 1\nthere: ret",
                "misaligned instruction: ret",
            ),
            (RISCV, "j there\n.zero 1048576\nthere: ret", "does not fit"),
        ] {
            let error = image(target, &format!("{kept}{start}{extra}\n")).unwrap_err();
            assert!(error.contains(expected), "{extra}: {error}");
        }
        let stray = image(X86, &format!("ret\n{kept}{start}")).unwrap_err();
        assert!(stray.contains("requires an active section"), "{stray}");
    }

    #[test]
    fn publishing_replaces_the_name_and_leaves_nothing_else_behind() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        let names = || {
            let entries = fs::read_dir(directory.path()).unwrap();
            let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
            names.sort();
            names
        };
        fs::write(path("program"), "previous").unwrap();
        fs::hard_link(path("program"), path("other")).unwrap();
        // What a killed process with the same number left behind.
        let stale = format!(".ocorec-{}-0.tmp", process::id());
        fs::write(path(&stale), "stale").unwrap();
        publish(&path("program"), b"image", 0o777).unwrap();
        assert_eq!(fs::read(path("program")).unwrap(), b"image");
        // The earlier file itself is not written to: it may be running.
        assert_eq!(fs::read(path("other")).unwrap(), b"previous");
        // A name with no file behind it any more, as of a deleted output that
        // is still open, is written through.
        #[cfg(target_os = "linux")]
        {
            let open = fs::File::create(path("deleted")).unwrap();
            fs::remove_file(path("deleted")).unwrap();
            // The name that Linux shows for it can be that of another file.
            fs::write(path("deleted (deleted)"), "other").unwrap();
            let number = std::os::fd::AsRawFd::as_raw_fd(&open);
            let link = path("link");
            std::os::unix::fs::symlink(format!("/proc/self/fd/{number}"), &link).unwrap();
            publish(&link, b"image", 0o777).unwrap();
            assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
            assert_eq!(open.metadata().unwrap().len(), 5);
            fs::remove_file(link).unwrap();
            let other = path("deleted (deleted)");
            assert_eq!(fs::read(&other).unwrap(), b"other");
            fs::remove_file(other).unwrap();
        }
        fs::create_dir(path("directory")).unwrap();
        assert!(publish(&path("directory"), b"image", 0o777).is_err());
        let long = "n".repeat(255);
        publish(&path(&long), b"image", 0o666).unwrap();
        assert_eq!(names(), [&stale, "directory", &long, "other", "program"]);
    }
}
