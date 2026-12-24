//! In-process native executable emission for the 'exe' emit kind.
//!
//! Pipeline: codegen assembly text -> parsed sections -> typed per-arch
//! machine encoding (native_exe_x86_64) -> layout + symbol/fixup resolution
//! -> deterministic ELF64 serialization (native_exe_elf) -> file with 0o755.
//! No external assembler, linker, libc or runtime is ever invoked.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use super::driver::{CompileOptions, CompileOutput};
use super::native_exe_elf as elf;
use super::{Diagnostic, Span, Target};

fn exe_error(message: String) -> Diagnostic {
    Diagnostic { file: "<ocorec>".to_string(), span: Span::default(), message }
}

#[derive(Debug, Clone)]
pub enum FixupKind {
    /// rel32 relative to the end of the instruction (call/jmp/jcc).
    Rel32(String),
    /// disp32 relative to RIP at the end of the instruction (rip-relative mem).
    RipRel32(String),
    /// Absolute 64-bit address in data (.quad sym).
    Abs64(String),
}

#[derive(Debug, Clone)]
pub struct Fixup {
    pub at: usize,
    pub kind: FixupKind,
}

#[derive(Debug, Clone)]
pub enum Item {
    Label(String),
    Align(usize),
    Data { bytes: Vec<u8>, fixups: Vec<(usize, String)> },
    Instr(String),
}

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub flags: String,
    pub items: Vec<Item>,
}

pub struct Module {
    pub sections: Vec<Section>,
    pub globals: Vec<String>,
}

/// Emit a standalone static ELF executable from codegen assembly text.
/// Never shells out: the only subprocess this path can start is none at all.
pub fn emit_executable(options: &CompileOptions, assembly: &str) -> Result<CompileOutput, Diagnostic> {
    match options.target {
        Target::X86_64UnknownNone => {}
        other => {
            return Err(exe_error(format!(
                "native executable emission is not yet implemented for target {}; currently supported: x86_64-unknown-none",
                other.triple()
            )));
        }
    }
    if options.output == Path::new("-") {
        return Err(exe_error(
            "--emit exe requires a file output; '-' is rejected for binary executables".to_string(),
        ));
    }
    let module = parse_assembly(assembly)?;
    let image = link(options.target, &module)?;
    let assembly_path = if options.keep_assembly {
        let path = options.output.with_extension("s");
        if paths_alias(&options.output, &path) {
            return Err(exe_error(
                "executable output and retained assembly must be distinct files".to_string(),
            ));
        }
        fs::write(&path, assembly)
            .map_err(|e| exe_error(format!("failed to write {}: {}", path.display(), e)))?;
        Some(path)
    } else {
        None
    };
    if let Some(parent) = options.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| exe_error(format!("failed to create {}: {}", parent.display(), e)))?;
        }
    }
    fs::write(&options.output, &image)
        .map_err(|e| exe_error(format!("failed to write {}: {}", options.output.display(), e)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&options.output, fs::Permissions::from_mode(0o755)).map_err(|e| {
            exe_error(format!("failed to set executable permissions on {}: {}", options.output.display(), e))
        })?;
    }
    Ok(CompileOutput { output: options.output.clone(), assembly: assembly_path })
}

fn paths_alias(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (fs::metadata(left), fs::metadata(right)) {
            return a.dev() == b.dev() && a.ino() == b.ino();
        }
    }
    false
}

fn split_label(line: &str) -> Option<(&str, &str)> {
    let mut end = 0usize;
    for (i, c) in line.char_indices() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$' {
            end = i + c.len_utf8();
        } else if c == ':' && end > 0 {
            return Some((&line[..end], &line[end + 1..]));
        } else {
            return None;
        }
    }
    None
}

fn split_mnemonic(text: &str) -> (&str, &str) {
    match text.find(char::is_whitespace) {
        Some(i) => (&text[..i], text[i..].trim_start()),
        None => (text, ""),
    }
}

fn parse_usize(text: &str, line_no: usize) -> Result<usize, Diagnostic> {
    let t = text.trim();
    let parsed = if let Some(hex) = t.strip_prefix("0x") {
        usize::from_str_radix(hex, 16)
    } else {
        t.parse::<usize>()
    };
    parsed.map_err(|_| exe_error(format!("line {}: invalid integer: {}", line_no, t)))
}

fn parse_i64_local(text: &str) -> Option<i64> {
    super::native_exe_x86_64::parse_i64(text.trim())
}

fn is_symbol_local(text: &str) -> bool {
    super::native_exe_x86_64::is_symbol(text)
}

fn cur_section(module: &Module, current: Option<usize>, line_no: usize) -> Result<usize, Diagnostic> {
    current.ok_or_else(|| exe_error(format!("line {}: directive or instruction requires an active section", line_no)))
}

fn parse_section_args(rest: &str) -> (String, String) {
    match rest.find(',') {
        Some(i) => {
            let name = rest[..i].trim().trim_matches('"').to_string();
            (name, rest[i + 1..].to_string())
        }
        None => (rest.trim().trim_matches('"').to_string(), String::new()),
    }
}

fn parse_directive(
    module: &mut Module,
    current: Option<usize>,
    line: &str,
    line_no: usize,
) -> Result<Option<usize>, Diagnostic> {
    let (name, rest) = split_mnemonic(line);
    match name {
        ".intel_syntax" => {
            if rest.trim() != "noprefix" {
                return Err(exe_error(format!(
                    "line {}: only .intel_syntax noprefix is supported, got: {}",
                    line_no, line
                )));
            }
            Ok(current)
        }
        ".file" => Ok(current),
        ".section" => {
            let (sec_name, flags) = parse_section_args(rest);
            if let Some(pos) = module.sections.iter().position(|s| s.name == sec_name) {
                Ok(Some(pos))
            } else {
                module.sections.push(Section { name: sec_name, flags, items: Vec::new() });
                Ok(Some(module.sections.len() - 1))
            }
        }
        ".balign" => {
            let n = parse_usize(rest, line_no)?;
            if n == 0 {
                return Err(exe_error(format!("line {}: .balign 0 is invalid", line_no)));
            }
            let cur = cur_section(module, current, line_no)?;
            module.sections[cur].items.push(Item::Align(n));
            Ok(current)
        }
        ".p2align" => {
            let n = parse_usize(rest, line_no)?;
            if n >= 32 {
                return Err(exe_error(format!("line {}: .p2align {} is out of range", line_no, n)));
            }
            let cur = cur_section(module, current, line_no)?;
            module.sections[cur].items.push(Item::Align(1usize << n));
            Ok(current)
        }
        ".globl" | ".global" => {
            for sym in rest.split(',') {
                let sym = sym.trim();
                if !sym.is_empty() {
                    module.globals.push(sym.to_string());
                }
            }
            Ok(current)
        }
        ".local" | ".type" | ".size" | ".weak" | ".hidden" | ".protected" => Ok(current),
        ".byte" => {
            let mut bytes = Vec::new();
            for part in rest.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let v = parse_i64_local(part)
                    .ok_or_else(|| exe_error(format!("line {}: invalid .byte value: {}", line_no, part)))?;
                if !(-128..=255).contains(&v) {
                    return Err(exe_error(format!("line {}: .byte value out of range: {}", line_no, v)));
                }
                bytes.push(v as u8);
            }
            let cur = cur_section(module, current, line_no)?;
            module.sections[cur].items.push(Item::Data { bytes, fixups: Vec::new() });
            Ok(current)
        }
        ".word" | ".short" => {
            let mut bytes = Vec::new();
            for part in rest.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let v = parse_i64_local(part)
                    .ok_or_else(|| exe_error(format!("line {}: invalid .word value: {}", line_no, part)))?;
                if !(-32768..=65535).contains(&v) {
                    return Err(exe_error(format!("line {}: .word value out of range: {}", line_no, v)));
                }
                let v = v as u16;
                bytes.push(v as u8);
                bytes.push((v >> 8) as u8);
            }
            let cur = cur_section(module, current, line_no)?;
            module.sections[cur].items.push(Item::Data { bytes, fixups: Vec::new() });
            Ok(current)
        }
        ".long" | ".int" => {
            let mut bytes = Vec::new();
            for part in rest.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let v = parse_i64_local(part)
                    .ok_or_else(|| exe_error(format!("line {}: invalid .long value: {}", line_no, part)))?;
                if !(i32::MIN as i64..=u32::MAX as i64).contains(&v) {
                    return Err(exe_error(format!("line {}: .long value out of range: {}", line_no, v)));
                }
                let v = v as u32;
                for i in 0..4 {
                    bytes.push((v >> (8 * i)) as u8);
                }
            }
            let cur = cur_section(module, current, line_no)?;
            module.sections[cur].items.push(Item::Data { bytes, fixups: Vec::new() });
            Ok(current)
        }
        ".quad" => {
            let mut bytes = Vec::new();
            let mut fixups = Vec::new();
            for part in rest.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                if is_symbol_local(part) {
                    fixups.push((bytes.len(), part.to_string()));
                    bytes.extend_from_slice(&[0u8; 8]);
                } else {
                    let v = parse_i64_local(part)
                        .ok_or_else(|| exe_error(format!("line {}: invalid .quad value: {}", line_no, part)))?;
                    let v = v as u64;
                    for i in 0..8 {
                        bytes.push((v >> (8 * i)) as u8);
                    }
                }
            }
            let cur = cur_section(module, current, line_no)?;
            module.sections[cur].items.push(Item::Data { bytes, fixups });
            Ok(current)
        }
        ".zero" | ".space" => {
            let n = parse_usize(rest, line_no)?;
            let cur = cur_section(module, current, line_no)?;
            module.sections[cur].items.push(Item::Data { bytes: vec![0u8; n], fixups: Vec::new() });
            Ok(current)
        }
        _ => Err(exe_error(format!(
            "line {}: unsupported directive for native exe emission: {}",
            line_no, line
        ))),
    }
}

fn parse_assembly(assembly: &str) -> Result<Module, Diagnostic> {
    let mut module = Module { sections: Vec::new(), globals: Vec::new() };
    let mut current: Option<usize> = None;
    for (index, raw) in assembly.lines().enumerate() {
        let line_no = index + 1;
        let mut line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((label, rest)) = split_label(line) {
            let cur = cur_section(&module, current, line_no)?;
            module.sections[cur].items.push(Item::Label(label.to_string()));
            line = rest.trim();
            if line.is_empty() {
                continue;
            }
        }
        if line.starts_with('.') {
            current = parse_directive(&mut module, current, line, line_no)?;
        } else {
            let cur = cur_section(&module, current, line_no)?;
            if !module.sections[cur].flags.contains('x') {
                return Err(exe_error(format!(
                    "line {}: instruction in non-executable section {}",
                    line_no, module.sections[cur].name
                )));
            }
            module.sections[cur].items.push(Item::Instr(line.to_string()));
        }
    }
    Ok(module)
}

fn align_up(value: usize, align: usize) -> usize {
    if align <= 1 {
        return value;
    }
    (value + align - 1) / align * align
}

fn encode_arch_instruction(
    target: Target,
    text: &str,
    buf: &mut Vec<u8>,
    fixups: &mut Vec<Fixup>,
) -> Result<(), String> {
    match target {
        Target::X86_64UnknownNone => super::native_exe_x86_64::encode_instruction(text, buf, fixups),
        other => Err(format!(
            "no native instruction encoder is implemented for target {} yet",
            other.triple()
        )),
    }
}

struct EncodedSection {
    align: usize,
    buf: Vec<u8>,
    fixups: Vec<Fixup>,
}

/// Lay out the parsed module, encode every section, resolve all symbols and
/// fixups, and serialize the ELF64 image. Deterministic: a pure function of
/// the parsed module.
fn link(target: Target, module: &Module) -> Result<Vec<u8>, Diagnostic> {
    let mut rx: Vec<usize> = Vec::new();
    let mut rw: Vec<usize> = Vec::new();
    for (i, sec) in module.sections.iter().enumerate() {
        if sec.name.starts_with(".note") {
            continue; // e.g. .note.GNU-stack: a marker, not loaded content
        }
        let writable = sec.flags.contains('w')
            || sec.name == ".data"
            || sec.name.starts_with(".data")
            || sec.name == ".bss"
            || sec.name.starts_with(".bss");
        let executable = sec.flags.contains('x');
        if writable && executable {
            return Err(exe_error(format!("section {} is both writable and executable", sec.name)));
        }
        if writable {
            rw.push(i);
        } else {
            rx.push(i);
        }
    }
    if rx.is_empty() {
        return Err(exe_error(
            "no loadable code sections; an executable requires at least one executable .text section".to_string(),
        ));
    }
    let nseg = if rw.is_empty() { 1 } else { 2 };
    let header_size = 64 + 56 * nseg;

    // Encode each kept section into its own buffer, recording section-local labels.
    let mut encoded: Vec<Option<EncodedSection>> = (0..module.sections.len()).map(|_| None).collect();
    let mut symbols: HashMap<String, (usize, usize)> = HashMap::new();
    for &i in rx.iter().chain(rw.iter()) {
        let sec = &module.sections[i];
        let executable = sec.flags.contains('x');
        let mut buf: Vec<u8> = Vec::new();
        let mut fixups: Vec<Fixup> = Vec::new();
        let mut labels: HashMap<String, usize> = HashMap::new();
        let mut align = 1usize;
        for item in &sec.items {
            match item {
                Item::Label(name) => {
                    if labels.insert(name.clone(), buf.len()).is_some() {
                        return Err(exe_error(format!("duplicate label {} in section {}", name, sec.name)));
                    }
                }
                Item::Align(to) => {
                    align = align.max(*to);
                    let pad = (*to - (buf.len() % to)) % to;
                    let fill = if executable { 0x90 } else { 0x00 };
                    for _ in 0..pad {
                        buf.push(fill);
                    }
                }
                Item::Data { bytes, fixups: df } => {
                    let base = buf.len();
                    buf.extend_from_slice(bytes);
                    for (off, sym) in df {
                        fixups.push(Fixup { at: base + off, kind: FixupKind::Abs64(sym.clone()) });
                    }
                }
                Item::Instr(text) => {
                    encode_arch_instruction(target, text, &mut buf, &mut fixups)
                        .map_err(|e| exe_error(format!("section {}: {}", sec.name, e)))?;
                }
            }
        }
        for (name, off) in &labels {
            if symbols.insert(name.clone(), (i, *off)).is_some() {
                return Err(exe_error(format!("duplicate symbol {}", name)));
            }
        }
        encoded[i] = Some(EncodedSection { align, buf, fixups });
    }

    // Place sections: RX segment starts right after the headers at file offset
    // header_size (segment offset 0 covers the headers), RW segment on the next
    // page boundary. vaddr = ELF_BASE + file offset everywhere.
    let mut cursor = header_size;
    let mut placed: Vec<(usize, usize)> = Vec::new(); // (section index, file offset)
    for &i in &rx {
        let enc = encoded[i].as_ref().unwrap();
        cursor = align_up(cursor, enc.align.min(4096).max(1));
        placed.push((i, cursor));
        cursor += enc.buf.len();
    }
    let rx_end = cursor;
    let (rw_off, rw_end) = if rw.is_empty() {
        (0usize, 0usize)
    } else {
        let off = align_up(rx_end, elf::PAGE_SIZE as usize);
        let mut c = off;
        for &i in &rw {
            let enc = encoded[i].as_ref().unwrap();
            c = align_up(c, enc.align.min(4096).max(1));
            placed.push((i, c));
            c += enc.buf.len();
        }
        (off, c)
    };

    // Resolve symbol file offsets.
    let mut sym_off: HashMap<String, usize> = HashMap::new();
    for (name, (sec_idx, off)) in &symbols {
        let file_off = placed
            .iter()
            .find(|(i, _)| *i == *sec_idx)
            .map(|(_, o)| *o)
            .expect("encoded section is placed");
        sym_off.insert(name.clone(), file_off + off);
    }

    // Entry point: a defined _start in an executable section.
    let (entry_sec, entry_local) = *symbols
        .get("_start")
        .ok_or_else(|| exe_error(
            "no _start entry symbol is defined; an executable requires a defined _start function (for example a #[no_mangle] pub unsafe fn _start())".to_string(),
        ))?;
    if !module.sections[entry_sec].flags.contains('x') {
        return Err(exe_error("_start is not in an executable section".to_string()));
    }
    let entry_off = sym_off["_start"];

    // Apply fixups inside each section buffer.
    for (i, base) in &placed {
        let sec_name = module.sections[*i].name.clone();
        let enc = encoded[*i].as_mut().unwrap();
        for fix in &enc.fixups {
            let sym = match &fix.kind {
                FixupKind::Rel32(s) | FixupKind::RipRel32(s) | FixupKind::Abs64(s) => s,
            };
            let target_off = *sym_off.get(sym).ok_or_else(|| {
                exe_error(format!(
                    "unresolved symbol '{}' referenced in section {} at offset {}",
                    sym, sec_name, fix.at
                ))
            })?;
            match &fix.kind {
                FixupKind::Rel32(_) | FixupKind::RipRel32(_) => {
                    let value = target_off as i64 - (*base + fix.at + 4) as i64;
                    if !(i32::MIN as i64..=i32::MAX as i64).contains(&value) {
                        return Err(exe_error(format!(
                            "branch/displacement to '{}' does not fit in rel32",
                            sym
                        )));
                    }
                    enc.buf[fix.at..fix.at + 4].copy_from_slice(&(value as i32).to_le_bytes());
                }
                FixupKind::Abs64(_) => {
                    let addr = elf::ELF_BASE + target_off as u64;
                    enc.buf[fix.at..fix.at + 8].copy_from_slice(&addr.to_le_bytes());
                }
            }
        }
    }

    // Assemble the file image and the program headers.
    let total = if rw.is_empty() { rx_end } else { rw_end };
    let mut content = vec![0u8; total];
    for (i, file_off) in &placed {
        let enc = encoded[*i].as_ref().expect("section must be encoded");
        content[*file_off..*file_off + enc.buf.len()].copy_from_slice(&enc.buf);
    }
    let mut segments = vec![elf::Segment {
        offset: 0,
        vaddr: elf::ELF_BASE,
        filesz: rx_end as u64,
        memsz: rx_end as u64,
        flags: elf::PF_R | elf::PF_X,
    }];
    if !rw.is_empty() {
        segments.push(elf::Segment {
            offset: rw_off as u64,
            vaddr: elf::ELF_BASE + rw_off as u64,
            filesz: (rw_end - rw_off) as u64,
            memsz: (rw_end - rw_off) as u64,
            flags: elf::PF_R | elf::PF_W,
        });
    }
    let e_machine = match target {
        Target::X86_64UnknownNone => elf::EM_X86_64,
        Target::Aarch64UnknownNone => elf::EM_AARCH64,
        Target::Riscv64UnknownNone => elf::EM_RISCV,
    };
    let _ = entry_local;
    Ok(elf::write_elf64(e_machine, elf::ELF_BASE + entry_off as u64, &segments, &content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::driver::EmitKind;
    use std::path::PathBuf;

    const HELLO_ASM: &str = r#".intel_syntax noprefix
.file "ocore"
.section .rodata
.balign 1
.local MSG
.type MSG, @object
MSG:
.byte 72, 101, 108, 108, 111, 44, 32, 76, 101, 101, 10
.size MSG, .-MSG
.section .text,"ax",@progbits
.balign 16
.globl _start
.type _start, @function
_start:
  mov rax, 1
  mov rdi, 1
  lea rsi, [rip+MSG]
  mov rdx, 11
  syscall
  mov rax, 60
  xor edi, edi
  syscall
.section .note.GNU-stack,"",@progbits
"#;

    fn hello_options(output: PathBuf) -> CompileOptions {
        CompileOptions {
            target: Target::X86_64UnknownNone,
            emit: EmitKind::Executable,
            output,
            keep_assembly: false,
        }
    }

    #[test]
    fn links_a_static_hello_executable_deterministically() {
        let a = link(Target::X86_64UnknownNone, &parse_assembly(HELLO_ASM).unwrap()).unwrap();
        let b = link(Target::X86_64UnknownNone, &parse_assembly(HELLO_ASM).unwrap()).unwrap();
        assert_eq!(a, b, "linking must be byte-deterministic");
        // One PT_LOAD segment: 64-byte ehdr + 56-byte phdr, then code.
        assert_eq!(&a[0..4], &[0x7f, b'E', b'L', b'F']);
        assert_eq!(u16::from_le_bytes([a[16], a[17]]), 2); // ET_EXEC
        assert_eq!(u16::from_le_bytes([a[18], a[19]]), 62); // EM_X86_64
        assert_eq!(u16::from_le_bytes([a[56], a[57]]), 1); // one phdr
        let entry = u64::from_le_bytes(a[24..32].try_into().unwrap());
        assert_eq!(entry, 0x400000 + 0x90); // .rodata 11B at 0x78, .text balign 16 -> 0x90
        // The lea rsi, [rip+MSG] fixup must land exactly on the message bytes.
        let text = 0x90;
        let mov_rax = 7; // 48 C7 C0 01 00 00 00
        let mov_rdi = 7;
        let lea_at = text + mov_rax + mov_rdi;
        assert_eq!(&a[lea_at..lea_at + 3], &[0x48, 0x8D, 0x35]);
        let disp = i32::from_le_bytes(a[lea_at + 3..lea_at + 7].try_into().unwrap());
        let msg_off = (lea_at as i64 + 7 + disp as i64) as usize;
        assert_eq!(&a[msg_off..msg_off + 11], b"Hello, Lee
");
        // syscall and exit syscall present.
        assert!(a.windows(2).any(|w| w == [0x0F, 0x05]));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn emitted_hello_executable_runs_on_linux() {
        let dir = std::env::temp_dir().join(format!("ocorec-exe-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("hello_exe");
        let options = hello_options(out.clone());
        let result = emit_executable(&options, HELLO_ASM).unwrap();
        assert_eq!(result.output, out);
        let output = std::process::Command::new(&out)
            .output()
            .expect("run emitted executable");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "Hello, Lee
");
        assert_eq!(output.status.code(), Some(0));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_missing_entry_and_unresolved_symbols() {
        let no_entry = r#".intel_syntax noprefix
.section .text,"ax",@progbits
foo:
  ret
"#;
        let err = link(Target::X86_64UnknownNone, &parse_assembly(no_entry).unwrap()).unwrap_err();
        assert!(err.message.contains("_start"), "{}", err.message);
        let bad_ref = r#".intel_syntax noprefix
.section .text,"ax",@progbits
.globl _start
_start:
  call missing_fn
  ret
"#;
        let err = link(Target::X86_64UnknownNone, &parse_assembly(bad_ref).unwrap()).unwrap_err();
        assert!(err.message.contains("unresolved symbol 'missing_fn'"), "{}", err.message);
    }

    #[test]
    fn rejects_unsupported_targets_and_directives() {
        let options = CompileOptions {
            target: Target::Aarch64UnknownNone,
            emit: EmitKind::Executable,
            output: PathBuf::from("/tmp/should-not-be-written"),
            keep_assembly: false,
        };
        let err = emit_executable(&options, HELLO_ASM).unwrap_err();
        assert!(err.message.contains("not yet implemented"), "{}", err.message);
        let bad = r#".intel_syntax noprefix
.section .text,"ax",@progbits
.globl _start
_start:
  .cfi_startproc
"#;
        let err = parse_assembly(bad).err().expect("parse must reject the directive");
        assert!(err.message.contains("unsupported directive"), "{}", err.message);
    }
}
