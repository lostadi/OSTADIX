#!/usr/bin/env python3
"""Give functions and statics every name that an assembler could take for something else, and run them.

    names.py OCOREC

The names are those that Clang misread when they were measured for the native
modules (`measured_names.rs`), the lists of the two code generators that quote
names, registers of all three ISAs by number, and all of these in capitals. Only
`_GLOBAL_OFFSET_TABLE_` is left out, which belongs to the linker.

Per target one program calls them as functions, one reads and writes them as
statics, and one calls them through a table. Each program is made four times: by
`--emit exe`, by Clang and ld.lld through `--emit obj`, and by GNU as and ld from
`--emit asm`, with and without a section for each symbol. All four have to print
the same value.
"""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OCORE = ROOT / "crates/ostadix-api/src/ocore"
FIXTURES = ROOT / "tests/fixtures/ocore_native_exe"
TARGETS = {
    "x86_64": ("", "linux_x86_64.oc", []),
    "aarch64": ("aarch64-linux-gnu-", "linux_generic.oc", ["qemu-aarch64"]),
    "riscv64": ("riscv64-linux-gnu-", "linux_generic.oc", ["qemu-riscv64"]),
}
START = "@no_mangle\npub unsafe fn _start() -> never { let mut x: u64 = 1;\n"
END = "hex(x); io::exit(0); }\n"


def candidates():
    measured = (OCORE / "native_mir_lower/measured_names.rs").read_text()
    names = set(" ".join(re.findall(r'&str = "(.*?)"', measured, re.S)).split())
    for file in ("assembly_x86_64.rs", "assembly_aarch64.rs"):
        listed = re.search(r"const RESERVED: \[&str; \d+\] = \[(.*?)\];", (OCORE / file).read_text(), re.S)
        names |= set(re.findall(r'"(\w+)"', listed[1]))
    prefixes = "a b c cr d dr e f h k mm q r s st t v w x xmm y ymm z zmm".split()
    names |= {f"{prefix}{number}{end}" for prefix in prefixes for number in range(33) for end in ("", "b", "d", "w", "_hi")}
    names |= {name.upper() for name in names} | {name.capitalize() for name in names}
    names.discard("_GLOBAL_OFFSET_TABLE_")
    return sorted(name for name in names if re.fullmatch(r"[A-Za-z_]\w*", name))


def run(command):
    return subprocess.run([str(word) for word in command], capture_output=True, text=True, errors="replace")


def main():
    compiler = Path(sys.argv[1]).resolve()
    failed = False
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        for isa, (prefix, system, emulator) in TARGETS.items():
            source = work / "names.oc"

            def emit(kind, text, *flags):
                source.write_text("module names;\nuse io::hex;\n" + text)
                files = [source, FIXTURES / "io.oc", FIXTURES / system]
                return run([compiler, *files, "--target", f"{isa}-unknown-none", "--emit", kind, *flags, "-o", work / kind])

            def functions(names):
                return "".join(f"@no_mangle fn {name}(x: u64) -> u64 {{ return x * 31 + {i}; }}\n" for i, name in enumerate(names))

            def usable(names):
                """Without the words that O-core has itself."""
                if emit("asm", functions(names) + START + END).returncode == 0:
                    return names
                half = len(names) // 2
                return usable(names[:half]) + usable(names[half:]) if half else []

            names = usable(candidates())
            count = len(names)
            programs = {
                "functions": functions(names) + START + "".join(f"x = {name}(x);\n" for name in names) + END,
                "statics": "".join(f"@no_mangle static mut {name}: u64 = {i};\n" for i, name in enumerate(names))
                + START + "".join(f"x = x * 31 + {name}; {name} = x;\n" for name in names)
                + "".join(f"x = x ^ {name};\n" for name in names) + END,
                "a table": functions(names) + f"static TABLE: [fn(u64) -> u64; {count}] = [{', '.join(names)}];\n"
                + START + f"let mut i: usize = 0;\nwhile i < {count} {{ x = TABLE[i](x); i = i + 1; }}\n" + END,
            }
            for what, text in programs.items():
                def made(*steps):
                    for step in steps:
                        if step.returncode:
                            return "REFUSED " + step.stderr[:300]
                    ended = run([*emulator, work / "exe"])
                    return f"{ended.stdout.strip()}, status {ended.returncode}"

                def gnu(*flags):
                    return made(emit("asm", text, *flags), run([prefix + "as", "-o", work / "o", work / "asm"]),
                                run([prefix + "ld", "-e", "_start", "-o", work / "exe", work / "o"]))

                results = {
                    "exe": made(emit("exe", text)),
                    "clang": made(emit("obj", text), run(["ld.lld", "-e", "_start", "-o", work / "exe", work / "obj"])),
                    "GNU": gnu(),
                    "GNU, sections": gnu("--function-sections", "--data-sections"),
                }
                same = len(set(results.values())) == 1 and results["exe"].endswith("status 0")
                failed |= not same
                print(f"{isa}: {count} names as {what}: {'all four print ' + results['exe'] if same else results}", flush=True)
    sys.exit(failed)


if __name__ == "__main__":
    main()
