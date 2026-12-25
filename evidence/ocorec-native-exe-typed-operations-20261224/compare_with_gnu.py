#!/usr/bin/env python3
"""Link every O-core program in this repository twice and compare all bytes.

    compare_with_gnu.py OCOREC [x86_64|aarch64|riscv64 ...]

One link is the compiler's own, of the typed operations its code generators
produce (`--emit exe`). The other is by GNU as and GNU ld, of the text those
operations print as (`--emit asm`), at the addresses the compiler chose. Equal
bytes mean that the operations, their text and their encoding agree.

Most programs are kernels, runtimes and tests without a Linux `_start`, so a
small harness keeps every section and starts anywhere. It is built from this
checkout's `ocore` module with another `emit_executable` (HARNESS below), and
two lines that print the addresses and the branch forms the linker layer chose.
The text it works from is checked against `--emit asm` of OCOREC line by line.

What GNU as may write differently, and how it is treated:
- An instruction the encoders refuse (privileged, floating point) and a line of
  inline assembly that no executable can hold become `nop` in both. The number
  of such lines is reported.
- x86-64: GNU pads between instructions with long nops, here they are short.
- RV64: `li` has several expansions of the same length. Its words are taken
  from the encoder; ocorec_native_exe_encoder_diff.py checks what they compute.
- RV64: `jump sym, reg` is this compiler's pseudo-instruction. Where the
  compiler chose the short form, GNU as gets `j sym`.
- RV64: GNU pads the end of a code section to 4 bytes (`PADDED`).

Everything else that differs, and a program that one of the two does not take,
is a failure. NO_CODE has the reasons for which a program has no code at all.
"""

import collections
import concurrent.futures
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OCORE = ROOT / "crates/ostadix-api/src/ocore"
GNU = {"x86_64": ("", ["--64"], "elf_x86_64"),
       "aarch64": ("aarch64-linux-gnu-", [], "aarch64linux"),
       "riscv64": ("riscv64-linux-gnu-", ["-march=rv64g", "-mno-relax"], "elf64lriscv")}
LONG_NOPS = {bytes.fromhex(h) for h in (
    "6690 0f1f00 0f1f4000 0f1f440000 660f1f440000 0f1f8000000000 0f1f840000000000 660f1f840000000000 "
    "662e0f1f840000000000 66662e0f1f840000000000 6666662e0f1f840000000000 666666662e0f1f840000000000 "
    "66666666662e0f1f840000000000 6666666666662e0f1f840000000000").split()}
MAIN = r'''
#![allow(dead_code)]
pub use ostadix_api::{native_leaf, value};
#[path = "ocore/mod.rs"]
pub mod ocore;
use ocore::{compile, CompileOptions, EmitKind, Target};

/// ISA OUTPUT SOURCE...
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let options = CompileOptions {
        target: Target::from_architecture(&a[1]).unwrap(),
        emit: EmitKind::Executable,
        output: a[2].clone().into(),
        // So that generated labels have the names that `--emit asm` gives them.
        keep_assembly: true,
    };
    let sources: Vec<_> = a[3..].iter().map(Into::into).collect();
    if let Err(error) = compile(&sources, &options) {
        eprintln!("{}", error.message);
        std::process::exit(1);
    }
}
'''
HARNESS = r'''
static REPORT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(super) fn emit_executable(
    options: &CompileOptions,
    _: &HirProgram,
    assembly: TargetAssembly,
) -> Result<CompileOutput, Diagnostic> {
    match assembly {
        TargetAssembly::X86_64(assembly) => everything(options, assembly),
        TargetAssembly::Aarch64(assembly) => everything(options, assembly),
        TargetAssembly::Riscv64(assembly) => everything(options, assembly),
    }
}

/// The text of an element of static data. The linker layer gets them joined.
fn is_data(text: &str) -> bool {
    let value = text.strip_prefix('.').and_then(|rest| rest.split_once(' '));
    value.is_some_and(|(name, value)| name != "balign" && value.starts_with(|c: char| c.is_ascii_digit()))
}

/// Link every loaded section, whatever refers to it, and write the text of the
/// assembly beside the image.
fn everything<I: Machine>(
    options: &CompileOptions,
    assembly: Assembly<I>,
) -> Result<CompileOutput, Diagnostic> {
    let encode = |instruction: &Instruction<I>| {
        let mut bytes = Vec::new();
        I::encode(instruction, false, &mut bytes, &mut Vec::new()).map(|()| bytes)
    };
    let (published, text) = assembly.into_parts();
    let (mut text, mut lines, mut out) = (text.lines(), Vec::new(), Vec::new());
    for line in published {
        if matches!(line, Line::Zero(_) | Line::Bytes(_)) {
            lines.push(line);
            continue;
        }
        let printed = text.by_ref().inspect(|text| out.push(text.to_string())).find(|text| !is_data(text));
        assert_eq!(printed, Some(&*line.to_string()));
        let number = out.len() - 1;
        let mut items = Vec::new();
        match &line {
            Line::Instruction(instruction) => items.push(Item::Instruction(instruction.clone())),
            Line::Inline(text) => inline::<I>(text, &mut NumericLabels::default(), &mut items),
            _ => {}
        }
        let refused = |item: &Item<I>| match item {
            Item::Refused(_) => true,
            Item::Instruction(instruction) => encode(instruction).is_err(),
            _ => false,
        };
        if items.iter().any(refused) {
            println!("REFUSED {number}");
            let label = match &line {
                Line::Inline(text) => split_label(text.trim()).map(|(label, _)| label),
                _ => None,
            };
            let label = label.map_or(String::new(), |label| format!("{label}: "));
            lines.push(Line::Inline(format!("{label}nop")));
            out[number] = lines[lines.len() - 1].to_string();
            continue;
        }
        for item in &items {
            if let Item::Instruction(instruction) = item {
                if instruction.operation.to_string() == "li" {
                    let words = encode(instruction).unwrap();
                    let words = words.chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap()));
                    println!("LI {number} {}", words.map(|word| word.to_string()).collect::<Vec<_>>().join(","));
                }
            }
        }
        lines.push(line);
    }
    out.extend(text.map(str::to_string));
    // What another object would have to define.
    let mut wanted = std::collections::BTreeSet::new();
    let mut found = HashSet::new();
    let first = sections(lines.clone())?;
    for section in first.iter().filter(|s| s.access != Access::Unloaded) {
        let encoded = encode_section(section).map_err(exe_error)?;
        found.extend(encoded.labels.into_keys());
        wanted.extend(encoded.fixups.iter().map(|fixup| fixup.kind.symbol().to_string()));
    }
    for symbol in wanted.iter().filter(|symbol| !found.contains(*symbol)) {
        let name = format!(".text.zz.{symbol}");
        let section = Line::Section { name, flags: Some("ax"), kind: "" };
        let more = [section, Line::Label(symbol.clone()), Line::Instruction(I::parse("ret").unwrap())];
        out.extend(more.iter().map(Line::to_string));
        lines.extend(more);
    }
    let sections = sections(lines)?;
    let (mut keep, mut entry) = (Vec::new(), None);
    for section in sections.iter().filter(|s| s.access != Access::Unloaded) {
        let label = section.items.iter().find_map(|item| match item {
            Item::Label(label) => Some(label.as_str()),
            _ => None,
        });
        let Some(label) = label else { continue };
        if section.access == Access::Code {
            entry.get_or_insert(label);
        }
        keep.push(label);
    }
    let output = CompileOutput { output: options.output.clone(), assembly: None };
    let Some(entry) = entry else {
        println!("NOCODE");
        return Ok(output);
    };
    REPORT.store(true, std::sync::atomic::Ordering::Relaxed);
    let image = link(&sections, entry, &keep)?;
    fs::write(&options.output, image).unwrap();
    fs::write(options.output.with_extension("s"), out.join("\n") + "\n").unwrap();
    Ok(output)
}

fn report_jumps<I: Machine>(section: &Section<I>, long: &[bool]) {
    for (item, long) in section.items.iter().zip(long) {
        if let Item::Instruction(instruction) = item {
            let jump = instruction.operation.to_string() == "jump";
            if jump && REPORT.load(std::sync::atomic::Ordering::Relaxed) {
                println!("JUMP {} {long}", section.name);
            }
        }
    }
}
'''


def run(command, **options):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True, **options)


def replace(text, old, new):
    assert text.count(old) == 1, f"the linker layer has changed: {old!r}"
    return text.replace(old, new)


def build_harness(work):
    crate = work / "crates/harness"
    module = crate / "src/ocore"
    module.mkdir(parents=True)
    # Some modules include files by a path relative to their own.
    (work / "ocore").symlink_to(ROOT / "ocore")
    for file in OCORE.iterdir():
        if file.name not in ("native_exe.rs", "mod.rs"):
            (module / file.name).symlink_to(file)
    source = (OCORE / "native_exe.rs").read_text()
    source = source[:source.index("#[cfg(test)]\nmod tests")]
    source = replace(source, "pub(super) fn emit_executable(", "fn as_published(")
    marker = "    let symbols: HashMap<String, u64> = closure"
    source = replace(source, marker, '    for (index, encoded) in &closure { println!("MAP {} {:#x} {}", '
                     f"sections[*index].name, address[index], encoded.size()); }}\n{marker}")
    done = "            return Ok(encoded);\n"
    source = replace(source, done, f"            report_jumps(section, &long);\n{done}")
    (module / "native_exe.rs").write_text(source + HARNESS)
    # The one module that needs private parts of the engine, and nothing here.
    (module / "mod.rs").write_text(replace((OCORE / "mod.rs").read_text(), "pub mod capability_bridge;\n", ""))
    (crate / "src/main.rs").write_text(MAIN)
    engine = (ROOT / "crates/ostadix-api/Cargo.toml").read_text()
    (crate / "Cargo.toml").write_text(
        '[package]\nname = "ocorec-exe-harness"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n'
        f'[dependencies.ostadix-api]\npath = "{ROOT / "crates/ostadix-api"}"\n'
        + engine[engine.index("[dependencies]"):engine.index("[dev-dependencies]")])
    # The checkout's versions, toolchain and target directory, so that what it
    # has already built is used again.
    shutil.copy(ROOT / "Cargo.lock", crate)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    subprocess.run(["cargo", "build", "--quiet", "--manifest-path", crate / "Cargo.toml"], cwd=ROOT, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(target)})
    return target / "debug/ocorec-exe-harness"


def programs():
    """Every tracked .oc file with the modules it uses, nearest one first."""
    files = run(["git", "-C", ROOT, "ls-files", "*.oc"]).stdout.split()
    homes, uses = collections.defaultdict(list), {}
    for name in files:
        text = (ROOT / name).read_text(errors="replace")
        module = re.search(r"^\s*module\s+([\w:]+)\s*;", text, re.M)
        if module:
            homes[module[1]].append(name)
            uses[name] = set(re.findall(r"\b((?:\w+::)+)\w+", text))
    for name in uses:
        found, todo = [name], [name]
        while todo:
            for path in sorted(uses.get(todo.pop(), ())):
                near = sorted(homes.get(path[:-2], ()), key=lambda p: (
                    os.path.dirname(p) != os.path.dirname(name), not p.startswith("ocore/"), p))
                if near and near[0] not in found:
                    found.append(near[0])
                    todo.append(near[0])
        yield name, [ROOT / f for f in found]


# Why a program can have no code for a target: it uses something that only
# another one has, or this repository does not hold all of its modules.
NO_CODE = ("AMD64 System V ABI", "sysv64 function address", "port-I/O intrinsics", "requires an explicit xN/wN register",
           "unsupported RISC-V integer register", "foreign architecture register", "unknown value")


def compare(ocorec, harness, isa, name, sources, d):
    prefix, flags, emulation = GNU[isa]
    made = run([ocorec, *sources, "--target", f"{isa}-unknown-none", "--emit", "asm", "--function-sections",
                "--data-sections", "-o", d / "p.s"])
    if made.returncode:
        cause = re.search(r"^cause: (.*)", made.stderr, re.M)
        if made.returncode != 1 or not cause or not any(reason in cause[1] for reason in NO_CODE):
            return f"FAILED to compile: {cause[1] if cause else made.stderr[-200:]}", 0, 0
        return "no code for this target: " + re.sub("`[^`]*`", "`...`", cause[1]), 0, 0
    linked = run([harness, isa, d / "ours", *sources])
    report = [line.split() for line in linked.stdout.splitlines()]
    refused = {int(n[0]) for kind, *n in report if kind == "REFUSED"}
    constants = {int(n): words for kind, n, words in (r for r in report if r[0] == "LI")}
    if linked.returncode:
        return f"FAILED to link: {linked.stderr.strip()}", len(refused), 0
    if ["NOCODE"] in report:
        return "data only", len(refused), 0
    published = (d / "p.s").read_text().split("\n")[:-1]
    lines = (d / "ours.s").read_text().split("\n")[:-1]
    for number, line in enumerate(published):
        if number in refused:
            assert lines[number].endswith("nop"), (name, number, line)
        else:
            assert lines[number] == line, (name, number, line, lines[number])
    where, jumps = [], collections.defaultdict(list)
    for kind, section, *rest in report:
        if kind == "MAP":
            where.append((section, int(rest[0], 16), int(rest[1])))
        elif kind == "JUMP":
            jumps[section].append(rest[0] == "true")
    if isa == "riscv64":
        lines = for_gnu_riscv(lines, constants, jumps)
    (d / "g.s").write_text("\n".join(lines) + "\n")
    if run([f"{prefix}as", *flags, "-o", d / "g.o", d / "g.s"]).returncode:
        return "FAILED: GNU as refuses the assembly", len(refused), 0
    where.sort(key=lambda m: m[1])
    (d / "g.ld").write_text("SECTIONS {\n" + "".join(
        f"  .s{k} {at:#x} : {{ *({section}) }} =0\n" for k, (section, at, size) in enumerate(where) if size)
        + "  /DISCARD/ : { *(.note*) *(.comment) *(.riscv.attributes) }\n}\n")
    subprocess.run([f"{prefix}ld", "-m", emulation, "-T", d / "g.ld", "-e", "0", "-z", "max-page-size=4096", "-o",
                    d / "gnu", d / "g.o"], check=True, capture_output=True)
    ours, gnu, total = (d / "ours").read_bytes(), (d / "gnu").read_bytes(), 0
    theirs = {}
    for line in run([f"{prefix}readelf", "-SW", d / "gnu"]).stdout.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+\.s(\d+)\s+(\w+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            at, offset, size = (int(x, 16) for x in m.groups()[2:])
            theirs[int(m[1])] = (at, bytes(size) if m[2] == "NOBITS" else gnu[offset:offset + size])
    verdict = "identical"
    for k, (section, at, size) in enumerate(where):
        if not size:
            continue
        have, (gnu_at, want) = at_address(ours, at, size), theirs[k]
        if isa == "riscv64" and len(want) - size in (1, 2, 3) and want.startswith(have):
            verdict, want = "PADDED", want[:size]
        if isa == "x86_64" and have != want:
            want = short_nops(want, have)
        if (gnu_at, want) != (at, have):
            return f"FAILED: different in {section}", len(refused), 0
        total += size
    return verdict, len(refused), total


def for_gnu_riscv(lines, constants, jumps):
    out, section, seen, fresh = [], None, collections.Counter(), False
    for number, line in enumerate(lines):
        begins = re.match(r"\s*\.section\s+([^,\s]+)", line)
        if begins:
            section = begins[1]
            fresh = not seen["section " + section]
            seen["section " + section] += 1
        elif fresh and re.match(r"\s*\.balign \d+$", line):
            fresh = False  # the linker script gives the address
            continue
        jump = re.match(r"(.*)\bjump (\S+), (\w+)$", line)
        if jump and jumps[section]:
            if not jumps[section][seen[section]]:
                line = f"{jump[1]}j {jump[2]}"
            seen[section] += 1
        elif number in constants:
            line = re.sub(r"\bli\b.*", f".4byte {constants[number]}", line)
        out.append(line)
    return out


def at_address(image, at, size):
    for k in range(struct.unpack_from("<H", image, 56)[0]):
        _, _, offset, start, _, stored, memory, _ = struct.unpack_from("<IIQQQQQQ", image, 64 + 56 * k)
        if start <= at and at + size <= start + memory:
            data = image[offset + at - start:offset + min(at - start + size, stored)] if at - start < stored else b""
            return data + bytes(size - len(data))
    raise ValueError(f"{at:#x} is in no segment")


def short_nops(want, have):
    want, i = bytearray(want), 0
    while i < len(want):
        if want[i] != have[i]:
            n = next((n for n in range(15, 1, -1) if bytes(want[i:i + n]) in LONG_NOPS
                      and have[i:i + n] == b"\x90" * n), 0)
            if not n:
                break
            want[i:i + n] = b"\x90" * n
        i += 1
    return bytes(want)


def main():
    ocorec, failed = Path(sys.argv[1]).resolve(), False
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        harness = build_harness(work / "harness")
        every = list(programs())

        def one(isa, name, sources):
            with tempfile.TemporaryDirectory(dir=work) as own:
                return name, compare(ocorec, harness, isa, name, sources, Path(own))

        for isa in sys.argv[2:] or GNU:
            results, refused, total = collections.defaultdict(list), 0, 0
            with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
                for name, (verdict, nops, size) in pool.map(lambda p: one(isa, *p), every):
                    results[verdict].append(name)
                    refused += nops
                    total += size
            print(f"{isa}: {len(every)} programs, {total} bytes identical, {refused} refused lines set aside")
            for verdict, names in sorted(results.items(), key=lambda r: -len(r[1])):
                bad = verdict.startswith("FAILED")
                failed |= bad
                shown = f": {', '.join(names)}" if bad or len(names) < 6 else ""
                print(f"  {len(names):4d}  {verdict}{shown}")
    return failed


if __name__ == "__main__":
    sys.exit(main())
