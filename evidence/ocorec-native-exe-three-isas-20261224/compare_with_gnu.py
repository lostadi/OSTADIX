#!/usr/bin/env python3
"""Link every O-core program in this repository twice and compare all bytes.

    compare_with_gnu.py OCOREC [x86_64|aarch64|riscv64 ...]

One link is the compiler's own (`--emit exe`), the other GNU as and GNU ld at
the addresses the compiler chose. Most programs are kernels, runtimes and
tests without a Linux `_start`, so a small harness calls the linker layer on
the assembly of `--emit asm --function-sections --data-sections` and keeps
every section. It is built from the sources of this checkout; only private
functions are made public, and the chosen addresses are printed.

What GNU as may write differently, and how it is treated:
- An instruction the encoders refuse (privileged, floating point) becomes a
  `nop` in both inputs. The number of such lines is reported.
- x86-64: GNU pads between instructions with long nops, here they are short.
- RV64: `li` has several expansions of the same length. Its words are taken
  from the encoder; ocorec_native_exe_encoder_diff.py checks what they compute.
- RV64: `jump sym, reg` is this compiler's pseudo-instruction. Where the
  compiler chose the short form, GNU as gets `j sym`.
- RV64: GNU pads the end of a code section to 4 bytes (`PADDED`).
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
LABEL = re.compile(r"^([\w.$]+):\s*")
LONG_NOPS = {bytes.fromhex(h) for h in (
    "6690 0f1f00 0f1f4000 0f1f440000 660f1f440000 0f1f8000000000 0f1f840000000000 660f1f840000000000 "
    "662e0f1f840000000000 66662e0f1f840000000000 6666662e0f1f840000000000 666666662e0f1f840000000000 "
    "66666666662e0f1f840000000000 6666666666662e0f1f840000000000").split()}
MAIN = r'''
#![allow(dead_code)]
pub use ostadix_api::ocore::{ast, driver, hir, Diagnostic, Span, Target};
#[path = "@OUT@/native_exe.rs"] pub mod native_exe;
#[path = "@OCORE@/native_exe_common.rs"] pub mod native_exe_common;
#[path = "@OCORE@/native_exe_elf.rs"] pub mod native_exe_elf;
#[path = "@OCORE@/native_exe_x86_64.rs"] pub mod native_exe_x86_64;
#[path = "@OCORE@/native_exe_aarch64.rs"] pub mod native_exe_aarch64;
#[path = "@OCORE@/native_exe_rv64.rs"] pub mod native_exe_rv64;
use native_exe::{Access, Item};
use std::io::BufRead;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() == 2 {
        // Each input line's bytes, or "refused".
        for line in std::io::stdin().lock().lines() {
            let (line, mut bytes, mut fixups) = (line.unwrap(), Vec::new(), Vec::new());
            let result = match a[1].as_str() {
                "x86_64" => native_exe_x86_64::encode_instruction(&line, true, &mut bytes, &mut fixups),
                "aarch64" => native_exe_aarch64::encode_instruction(&line, &mut bytes, &mut fixups),
                _ => native_exe_rv64::encode_instruction(&line, false, &mut bytes, &mut fixups),
            };
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            println!("{}", if result.is_ok() { hex } else { "refused".into() });
        }
        return;
    }
    // ISA ASSEMBLY IMAGE: link every loaded section and print where it went.
    let target = Target::from_architecture(&a[1]).unwrap();
    let text = std::fs::read_to_string(&a[2]).unwrap();
    let sections = native_exe::parse_assembly(target, &text).unwrap_or_else(|e| panic!("{}", e.message));
    let (mut keep, mut entry) = (Vec::new(), None);
    for section in sections.iter().filter(|s| s.access != Access::Unloaded) {
        let label = section.items.iter().find_map(|i| if let Item::Label(l) = i { Some(l.as_str()) } else { None });
        let Some(label) = label else { continue };
        if section.access == Access::Code { entry.get_or_insert(label); }
        keep.push(label);
    }
    let Some(entry) = entry else { println!("NOCODE"); return };
    let image = native_exe::link(target, &sections, entry, &keep).unwrap_or_else(|e| panic!("{}", e.message));
    std::fs::write(&a[3], image).unwrap();
}
'''


def run(command, **options):
    return subprocess.run([str(c) for c in command], capture_output=True, text=True, **options)


def replace(text, old, new):
    assert text.count(old) == 1, f"the linker layer has changed: {old!r}"
    return text.replace(old, new)


def build_harness(work):
    source = (OCORE / "native_exe.rs").read_text()
    source = source[:source.index("#[cfg(test)]\nmod tests")]
    for item in ("fn parse_assembly(", "fn link(", "struct Section {", "enum Access {", "enum Item {"):
        source = replace(source, f"\n{item}", f"\npub {item}")
    source = replace(source, "    name: String,\n    access: Access,\n    items: Vec<Item>,",
                     "    pub name: String,\n    pub access: Access,\n    pub items: Vec<Item>,")
    marker = "    let symbols: HashMap<String, u64> = closure"
    source = replace(source, marker, '    for (index, encoded) in &closure { println!("MAP {} {:#x} {}", '
                     f"sections[*index].name, address[index], encoded.size()); }}\n{marker}")
    done = "            return Ok(encoded);\n"
    source = replace(source, done, '''            for (index, item) in section.items.iter().enumerate() {
                if matches!(item, Item::Instruction(text) if text.starts_with("jump ")) {
                    println!("JUMP {} {}", section.name, long[index]);
                }
            }
''' + done)
    (work / "src").mkdir(parents=True)
    (work / "native_exe.rs").write_text(source)
    (work / "src/main.rs").write_text(MAIN.replace("@OUT@", str(work)).replace("@OCORE@", str(OCORE)))
    (work / "Cargo.toml").write_text(
        '[package]\nname = "ocorec-exe-harness"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n[dependencies]\n'
        f'ostadix-api = {{ path = "{ROOT / "crates/ostadix-api"}" }}\n')
    # The checkout's versions, toolchain and target directory, so that what it
    # has already built is used again.
    shutil.copy(ROOT / "Cargo.lock", work)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    subprocess.run(["cargo", "build", "--quiet", "--manifest-path", work / "Cargo.toml"], cwd=ROOT, check=True,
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


def instruction(line):
    text = LABEL.sub("", line.strip())
    return text if text and not text.startswith((".", "#")) else None


def standalone(text):
    """The line with a numeric label reference turned into a symbol."""
    return re.sub(r"\b\d+[bf]$", ".Lx", text)


def compare(ocorec, harness, isa, name, sources, d):
    prefix, flags, emulation = GNU[isa]
    made = run([ocorec, *sources, "--target", f"{isa}-unknown-none", "--emit", "asm", "--function-sections",
                "--data-sections", "-o", d / "p.s"])
    if made.returncode:
        return "no code generation for this target", 0, 0
    lines = (d / "p.s").read_text().split("\n")
    distinct = sorted({standalone(t) for t in map(instruction, lines) if t})
    encoded = dict(zip(distinct, run([harness, isa], input="\n".join(distinct) + "\n", check=True).stdout.split("\n")))
    refused = 0
    for k, line in enumerate(lines):
        text = instruction(line)
        if text and encoded[standalone(text)] == "refused":
            label = LABEL.match(line.strip())
            lines[k] = (label[0] if label else "") + "nop"
            refused += 1
    (d / "u.s").write_text("\n".join(lines))
    if run([f"{prefix}as", *flags, "-o", d / "u.o", d / "u.s"]).returncode:
        return "GNU as refuses the assembly", refused, 0
    undefined = [line.split()[-1] for line in run([f"{prefix}nm", "-u", d / "u.o"]).stdout.splitlines()]
    lines += [f'.section .text.zz.{u},"ax"\n.globl {u}\n{u}:\n  ret' for u in undefined]
    lines = "\n".join(lines).split("\n")
    (d / "m.s").write_text("\n".join(lines) + "\n")
    linked = run([harness, isa, d / "m.s", d / "ours"])
    if linked.returncode:
        return f"the linker layer refuses: {linked.stderr.splitlines()[1:2]}", refused, 0
    if linked.stdout.startswith("NOCODE"):
        return "data only", refused, 0
    where, jumps = [], collections.defaultdict(list)
    for kind, section, *rest in map(str.split, linked.stdout.splitlines()):
        if kind == "MAP":
            where.append((section, int(rest[0], 16), int(rest[1])))
        else:
            jumps[section].append(rest[0] == "true")
    if isa == "riscv64":
        lines = for_gnu_riscv(lines, encoded, jumps)
    (d / "g.s").write_text("\n".join(lines) + "\n")
    subprocess.run([f"{prefix}as", *flags, "-o", d / "g.o", d / "g.s"], check=True, capture_output=True)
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
    for k, (section, at, size) in enumerate(where):
        if not size:
            continue
        have, (gnu_at, want) = at_address(ours, at, size), theirs[k]
        if isa == "riscv64" and len(want) - size in (1, 2, 3) and want.startswith(have):
            return "PADDED", refused, 0
        if isa == "x86_64" and have != want:
            want = short_nops(want, have)
        if (gnu_at, want) != (at, have):
            return f"DIFFERENT in {section}", refused, 0
        total += size
    return "identical", refused, total


def for_gnu_riscv(lines, encoded, jumps):
    out, section, seen, fresh = [], None, collections.Counter(), False
    for line in lines:
        begins = re.match(r"\s*\.section\s+([^,\s]+)", line) or re.match(r"\s*(\.text|\.data|\.bss)\s*$", line)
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
        elif line.strip().startswith("li "):
            code = bytes.fromhex(encoded[line.strip()])
            line = ".4byte " + ", ".join(str(int.from_bytes(code[i:i + 4], "little")) for i in range(0, len(code), 4))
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
                bad = verdict.startswith(("DIFFERENT", "the linker"))
                failed |= bad
                shown = f": {', '.join(names)}" if bad or len(names) < 6 else ""
                print(f"  {len(names):4d}  {verdict}{shown}")
    return failed


if __name__ == "__main__":
    sys.exit(main())
