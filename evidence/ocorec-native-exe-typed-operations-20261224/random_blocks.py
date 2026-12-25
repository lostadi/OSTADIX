#!/usr/bin/env python3
"""Link random blocks of inline assembly with the linker layer of another commit and with this one, and compare.

    random_blocks.py COMMIT BLOCKS SEED [SHOWN]

COMMIT has to be one whose linker layer reads assembly text, such as a9402c27.
There a block is part of the text of a program; here its lines are part of the
typed lines. A block has one to five lines: instructions from the corpus of
ocorec_native_exe_encoder_diff.py, jumps to symbols and to numeric labels, data,
alignment, labels and directives, a third of them damaged. Prints how many
blocks gave the same bytes or were refused by both, and SHOWN of every kind that
did not. Fails if a block gives other bytes, a panic, or an error where it gave
none.
"""

import collections
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OCORE = "crates/ostadix-api/src/ocore"
sys.path.insert(0, str(ROOT / "tests"))
import ocorec_native_exe_encoder_diff as corpus  # noqa: E402

# a9402c27 took this one, which is no instruction.
REFUSED_NOW = "ldr x0, [x1, #0], #8"
LAYER = ("native_exe", "native_exe_common", "native_exe_elf", "native_exe_x86_64", "native_exe_aarch64", "native_exe_rv64")
MAIN = r'''
#![allow(dead_code)]
use std::collections::BTreeMap;

use ostadix_api::ocore::Target;

mod old {
    pub use ostadix_api::ocore::{ast, driver, hir, Diagnostic, Span, Target};
    #[path = "@WORK@/old/native_exe.rs"] pub mod native_exe;
    #[path = "@WORK@/old/native_exe_aarch64.rs"] pub mod native_exe_aarch64;
    #[path = "@WORK@/old/native_exe_common.rs"] pub mod native_exe_common;
    #[path = "@WORK@/old/native_exe_elf.rs"] pub mod native_exe_elf;
    #[path = "@WORK@/old/native_exe_rv64.rs"] pub mod native_exe_rv64;
    #[path = "@WORK@/old/native_exe_x86_64.rs"] pub mod native_exe_x86_64;

    pub fn image(target: Target, block: &[String]) -> Result<Vec<u8>, String> {
        if let Some(found) = block.iter().flat_map(|l| l.lines()).find_map(|line| native_exe::acting_syntax(target, line)) {
            return Err(format!("syntax: {found}"));
        }
        let body: String = block.iter().map(|line| format!("  {line}\n")).collect();
        let text = format!(".section .text._start,\"ax\",@progbits\n_start:\n{body}  ret\n.section .text.other,\"ax\",@progbits\nother:\n  ret\n.section .data.d,\"aw\",@progbits\n.balign 8\nd:\n.quad _start\n");
        let sections = native_exe::parse_assembly(target, &text).map_err(|e| e.message)?;
        native_exe::link(target, &sections, "_start", &["d"]).map_err(|e| e.message)
    }
}

mod new {
    pub use ostadix_api::ocore::{ast, driver, hir, Diagnostic, Span, Target};
    #[path = "@WORK@/new/assembly.rs"] pub mod assembly;
    #[path = "@WORK@/new/assembly_aarch64.rs"] pub mod assembly_aarch64;
    #[path = "@WORK@/new/assembly_riscv64.rs"] pub mod assembly_riscv64;
    #[path = "@WORK@/new/assembly_x86_64.rs"] pub mod assembly_x86_64;
    #[path = "@WORK@/new/native_exe.rs"] pub mod native_exe;
    #[path = "@WORK@/new/native_exe_aarch64.rs"] pub mod native_exe_aarch64;
    #[path = "@WORK@/new/native_exe_common.rs"] pub mod native_exe_common;
    #[path = "@WORK@/new/native_exe_elf.rs"] pub mod native_exe_elf;
    #[path = "@WORK@/new/native_exe_rv64.rs"] pub mod native_exe_rv64;
    #[path = "@WORK@/new/native_exe_x86_64.rs"] pub mod native_exe_x86_64;
    use assembly::{Assembly, Line, Wanted};
    use native_exe_common::Machine;

    fn linked<I: Machine>(block: &[String]) -> Result<Vec<u8>, String> {
        let mut out = Assembly::<I>::new(Wanted { function_sections: true, data_sections: true, text: false, lines: true });
        let section = |name: &str, flags| Line::Section { name: name.to_string(), flags: Some(flags), kind: ",@progbits" };
        out.push(section(".text._start", "ax"));
        out.label("_start");
        for line in block { out.inline(line); }
        out.push(Line::Instruction(I::parse("ret").unwrap()));
        out.push(section(".text.other", "ax"));
        out.label("other");
        out.push(Line::Instruction(I::parse("ret").unwrap()));
        out.push(section(".data.d", "aw"));
        out.push(Line::Align(8));
        out.label("d");
        out.push(Line::Address("_start".to_string()));
        let sections = native_exe::sections(out.into_parts().0).map_err(|e| e.message)?;
        native_exe::link(&sections, "_start", &["d"]).map_err(|e| e.message)
    }

    pub fn image(target: Target, block: &[String]) -> Result<Vec<u8>, String> {
        match target {
            Target::X86_64UnknownNone => linked::<assembly_x86_64::X86_64>(block),
            Target::Aarch64UnknownNone => linked::<assembly_aarch64::Aarch64>(block),
            Target::Riscv64UnknownNone => linked::<assembly_riscv64::Riscv64>(block),
        }
    }
}

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16
    }
    fn below(&mut self, n: usize) -> usize { (self.next() % n.max(1) as u64) as usize }
    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T { &from[self.below(from.len())] }
}

const CHARS: &str = "+-*[](),:.#;/ \t\"'$%@!{}|&<>=~^0123456789abcdefxhlsprwz_\\";

fn damage(line: &str, base: &[String], r: &mut Random) -> String {
    let mut l: Vec<char> = line.chars().collect();
    let chars: Vec<char> = CHARS.chars().collect();
    for _ in 0..*r.pick(&[1, 1, 1, 2, 3]) {
        let k = r.below(l.len() + 1);
        match r.below(7) {
            0 => l.insert(k, *r.pick(&chars)),
            1 => { if k < l.len() { l.remove(k); } }
            2 => { if k < l.len() { l[k] = *r.pick(&chars); } }
            3 => { let j = r.below(l.len() + 1); let (a, b) = (j.min(k), j.max(k)); let part: Vec<char> = l[a..b].to_vec(); l.splice(b..b, part); }
            4 => { let o: Vec<char> = r.pick(base).chars().collect(); let j = r.below(o.len()); let e = (j + 1 + r.below(9)).min(o.len()); l.splice(k..k, o[j..e].iter().copied()); }
            5 => { l.insert(k, *r.pick(&['\u{a0}', '\u{b}', '\u{c}', '\r', '\u{2003}', 'é', '\0', '\u{7f}'])); }
            _ => { // operands in another order
                let text: String = l.iter().collect();
                if let Some((op, rest)) = text.split_once(' ') {
                    let mut parts: Vec<&str> = rest.split(',').map(str::trim).collect();
                    for i in (1..parts.len()).rev() { let j = r.below(i + 1); parts.swap(i, j); }
                    l = format!("{op} {}", parts.join(", ")).chars().collect();
                }
            }
        }
    }
    l.into_iter().collect()
}

fn line(target: Target, base: &[String], r: &mut Random) -> String {
    let labels = ["1", "2", "x", ".Lx", "y$1", "0", "10"];
    let refs = ["1b", "1f", "2f", "2b", "x", ".Lx", "y$1", "other", "d", "_start", "0f", "10b", "missing"];
    let number = |r: &mut Random| -> String {
        r.pick(&["0", "1", "2", "3", "4", "7", "8", "16", "64", "127", "128", "255", "256", "-1", "-128", "-129", "65535", "65536", "0x10", "010", "4096", "4294967295", "18446744073709551615", "-9223372036854775808", "+1", "1+1", "'a'", "x"]).to_string()
    };
    let jump: &[&str] = match target {
        Target::X86_64UnknownNone => &["jmp", "je", "jne", "call", "jb", "lea rax, [rip+", "mov rax, qword ptr [rip+"],
        Target::Aarch64UnknownNone => &["b", "bl", "b.eq", "cbz x0,", "tbz x1, #3,", "adrp x0,", "adr x3,", "add x0, x0, :lo12:"],
        Target::Riscv64UnknownNone => &["j", "call", "beqz a0,", "bne a0, a1,", "lla t0,", "tail", "jal", "jal ra,"],
    };
    let one = match r.below(20) {
        0..=8 => r.pick(base).clone(),
        9..=11 => {
            let j = r.pick(jump); let to = r.pick(&refs);
            if j.contains("[rip+") { format!("{j}{to}]") } else if j.ends_with(':') { format!("{j}{to}") } else { format!("{j} {to}") }
        }
        12 | 13 => {
            let d = r.pick(&[".byte", ".hword", ".short", ".half", ".2byte", ".word", ".long", ".int", ".4byte", ".quad", ".xword", ".8byte"]);
            let mut values = vec![number(r)];
            for _ in 0..r.below(4) { values.push(if r.below(5) == 0 { r.pick(&refs).to_string() } else { number(r) }); }
            format!("{d} {}", values.join(*r.pick(&[", ", ",", " , "])))
        }
        14 => format!(".balign {}", number(r)),
        15 => format!(".zero {}", number(r)),
        16 => String::new(),
        17 => r.pick(&[".text", ".section .text", ".globl x", ".previous", ".p2align 2", ".align 4", "# note", "// note", "/* note */", ".if 0", ".macro m", "nop; nop", ".set x, 1", ".ascii \"a\"", ".size x, .-x", ".type x, @function", ".intel_syntax noprefix", ".option push"]).to_string(),
        _ => r.pick(&["nop", "ret"]).to_string(),
    };
    let one = match r.below(6) { 0 => format!("{}:{}{one}", r.pick(&labels), r.pick(&["", " ", "\t", "  "])), _ => one };
    let one = if r.below(3) == 0 { damage(&one, base, r) } else { one };
    match r.below(8) { 0 => format!("  {one}"), 1 => format!("{one} "), 2 => one.replace(", ", ","), 3 => one.replacen(' ', "\t", 1), _ => one }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let target = Target::from_architecture(&a[1]).unwrap();
    let lines = std::fs::read_to_string(&a[2]).unwrap();
    // What either of the two accepts: a line that only one of them knows has to turn up.
    let accepted = |line: &&str| {
        let block = [line.to_string()];
        old::image(target, &block).is_ok() || new::image(target, &block).is_ok()
    };
    let base: Vec<String> = lines.lines().filter(accepted).map(str::to_string).collect();
    let (count, seed): (u64, u64) = (a[3].parse().unwrap(), a[4].parse().unwrap());
    let mut r = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (mut same, mut refused) = (0u64, 0u64);
    let mut differ: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    std::panic::set_hook(Box::new(|_| {}));
    for _ in 0..count {
        let n = 1 + r.below(5);
        let block: Vec<String> = (0..n).map(|_| line(target, &base, &mut r)).filter(|l| !l.contains('\n')).collect();
        let was = std::panic::catch_unwind(|| old::image(target, &block));
        let is = std::panic::catch_unwind(|| new::image(target, &block));
        let kind = match (&was, &is) {
            (Ok(Ok(x)), Ok(Ok(y))) if x == y => { same += 1; continue }
            (Ok(Err(_)), Ok(Err(_))) => { refused += 1; continue }
            (Ok(Ok(_)), Ok(Ok(_))) => "BYTES DIFFER",
            (Ok(Ok(_)), Ok(Err(_))) => "only the published one accepts",
            (Ok(Err(_)), Ok(Ok(_))) => "only the current one accepts",
            (_, Err(_)) => "THE CURRENT ONE PANICS",
            (Err(_), _) => "the published one panics",
        };
        *counts.entry(kind).or_default() += 1;
        let list = differ.entry(kind).or_default();
        if list.len() < 100000 {
            let e = |x: &std::thread::Result<Result<Vec<u8>, String>>| match x { Ok(Ok(b)) => format!("{} bytes", b.len()), Ok(Err(e)) => e.clone(), Err(_) => "panic".into() };
            list.push(format!("{block:?}\n      published: {}\n      current:   {}", e(&was), e(&is)));
        }
    }
    println!("{} seed {seed}: {count} blocks, {same} linked to the same bytes, {refused} refused by both", a[1]);
    for (kind, list) in &differ {
        println!("  {}  {kind}", counts[kind]);
        for item in list.iter().take(a[5].parse().unwrap()) { println!("    {item}"); }
    }
    // Accepting more than before is allowed.
    if differ.keys().any(|kind| *kind != "only the current one accepts") { std::process::exit(1); }
}
'''


def expose(path, functions):
    """Without its tests, and with some private functions reachable."""
    text = path.read_text()
    text = text[:text.index("#[cfg(test)]\nmod tests")].replace("\npub(super) fn acting_syntax(", "\nfn acting_syntax(")
    for item in (*functions, "struct Section", "enum Item", "enum Access"):
        assert text.count("\n" + item) == 1, (path, item)
        text = text.replace("\n" + item, "\npub " + item)
    path.write_text(text)


def build(work, commit):
    for side in ("old", "new", "src"):
        (work / side).mkdir()
    for name in LAYER:
        source = subprocess.run(["git", "-C", ROOT, "show", f"{commit}:{OCORE}/{name}.rs"], capture_output=True, text=True, check=True)
        (work / "old" / f"{name}.rs").write_text(source.stdout)
        shutil.copy(ROOT / OCORE / f"{name}.rs", work / "new")
    for path in (ROOT / OCORE).glob("assembly*.rs"):
        shutil.copy(path, work / "new")
    expose(work / "old/native_exe.rs", ["fn parse_assembly(", "fn link(", "fn acting_syntax("])
    expose(work / "new/native_exe.rs", ["fn sections<", "fn link<"])
    (work / "src/main.rs").write_text(MAIN.replace("@WORK@", str(work)))
    (work / "Cargo.toml").write_text(
        '[package]\nname = "ocorec-random-blocks"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n[profile.dev]\nopt-level = 2\n'
        f'[profile.dev.package."*"]\nopt-level = 0\n[dependencies]\nostadix-api = {{ path = "{ROOT / "crates/ostadix-api"}" }}\n')
    shutil.copy(ROOT / "Cargo.lock", work)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    subprocess.run(["cargo", "build", "--quiet", "--manifest-path", work / "Cargo.toml"], cwd=ROOT, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": "-Awarnings"})
    return target / "debug/ocorec-random-blocks"


def main():
    commit, blocks, seed, shown = [*sys.argv[1:], "3"][:4]
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        program, failed = build(work, commit), False
        for isa, key in (("x86_64", "x86_64"), ("aarch64", "aarch64"), ("riscv64", "rv64gc")):
            kinds = collections.defaultdict(list)
            for line in corpus.TARGETS[key]["synthetic"]():
                if line != REFUSED_NOW:
                    kinds[line.split()[0]].append(line)
            pick = random.Random(int(seed))
            lines = [line for kind in kinds.values() for line in pick.sample(kind, min(400, len(kind)))]
            (work / isa).write_text("\n".join(lines) + "\n")
            failed |= subprocess.run([program, isa, work / isa, blocks, seed, shown]).returncode != 0
    return failed


if __name__ == "__main__":
    sys.exit(main())
