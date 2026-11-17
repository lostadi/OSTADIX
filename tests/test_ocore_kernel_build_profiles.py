"""Exercise actual kernel build recipes with inert command recorders.

These checks establish compiler/linker invocation contracts only. They do not
compile a kernel, measure its footprint, or run the native QEMU smoke gate.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]

RECORDER = r'''
import json
import os
from pathlib import Path
import sys

role = Path(sys.argv[0]).name
with Path(os.environ["OCORE_BUILD_TEST_CALLS"]).open("a", encoding="utf-8") as stream:
    stream.write(json.dumps({"role": role, "args": sys.argv[1:]}) + "\n")
if role == "cargo":
    raise SystemExit("the recipe test must never invoke Cargo")
if "-o" in sys.argv:
    Path(sys.argv[sys.argv.index("-o") + 1]).write_bytes(b"")
'''


class KernelBuildProfileTests(unittest.TestCase):
    def _assert_sections_preserve_sources_and_fixed_linker(self, mode: int) -> None:
        compiler_inputs = []
        for linker_name in ("rust-lld", "ld.lld"):
            with self.subTest(linker=linker_name), tempfile.TemporaryDirectory(
                prefix="ocore-build-profile-"
            ) as temporary:
                directory = Path(temporary)
                tools = directory / "tools"
                tools.mkdir()
                for name in ("ocorec", "clang", linker_name, "cargo", "file"):
                    command = tools / name
                    command.write_text(f"#!{sys.executable}\n{RECORDER}", encoding="utf-8")
                    command.chmod(0o755)

                build = directory / "build with spaces"
                calls_path = directory / "calls.jsonl"
                environment = os.environ.copy()
                environment.update(
                    OCORE_PROBE_MODE=str(mode),
                    OCORE_BOOT_INFO_ENABLED="0",
                    OCORE_BUILD_DIR=str(build),
                    OCOREC_BIN=str(tools / "ocorec"),
                    OCORE_LLD=str(tools / linker_name),
                    OCORE_BUILD_TEST_CALLS=str(calls_path),
                    PATH=str(tools) + os.pathsep + environment.get("PATH", ""),
                )
                result = subprocess.run(
                    ["bash", str(ROOT / "ocore/kernel/build.sh")],
                    cwd=ROOT,
                    env=environment,
                    text=True,
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                calls = [json.loads(line) for line in calls_path.read_text().splitlines()]
                self.assertEqual(
                    [call["role"] for call in calls],
                    ["ocorec", "clang", linker_name, "file", "file"],
                )
                compiler, assembler, linker = [call["args"] for call in calls[:3]]
                sources = [str(Path(arg).relative_to(ROOT)) for arg in compiler if arg.endswith(".oc")]
                compiler_inputs.append(sources)
                for flag in ("--function-sections", "--data-sections"):
                    self.assertEqual(compiler.count(flag), 1)
                self.assertEqual(compiler[compiler.index("--target") + 1], "x86_64-unknown-none")
                self.assertEqual(compiler[compiler.index("--emit") + 1], "obj")
                self.assertEqual(compiler[compiler.index("-o") + 1], str(build / "kernel.o"))
                self.assertEqual(len(sources), len(set(sources)))
                required_sources = (
                    "ocore/world/identity.oc",
                    "ocore/world/protocol.oc",
                    "ocore/world/value.oc",
                    "ocore/world/sha256.oc",
                    "ocore/world/value_codec.oc",
                    "ocore/world/receipt.oc",
                    "ocore/world/receipt_codec.oc",
                    "ocore/world/native_scalar.oc",
                    "ocore/kernel/world_native_scalar_semantics.oc",
                    "ocore/kernel/main.oc",
                ) if mode == 35 else (
                    "ocore/kernel/m5_selftest.oc",
                    "ocore/kernel/m5_semantics.oc",
                    "ocore/kernel/m1.oc",
                    "ocore/kernel/m2.oc",
                    "ocore/kernel/m3.oc",
                    "ocore/kernel/m3_live.oc",
                    "ocore/kernel/m4.oc",
                    "ocore/runtime/x86_64/thread.oc",
                    "ocore/kernel/main.oc",
                )
                for required in required_sources:
                    self.assertIn(required, sources)
                if mode == 35:
                    self.assertNotIn("ocore/kernel/world_native_scalar_semantics_stub.oc", sources)
                else:
                    self.assertNotIn("ocore/kernel/m5_selftest_stub.oc", sources)
                    self.assertNotIn("ocore/kernel/m5_semantics_stub.oc", sources)
                self.assertIn(f"-DOCORE_PROBE_MODE={mode}", assembler)
                self.assertIn(str(ROOT / "ocore/kernel/boot.S"), assembler)
                self.assertEqual(linker.count("--gc-sections"), 1)
                self.assertEqual(linker[linker.index("-T") + 1], str(ROOT / "ocore/kernel/linker.ld"))
                self.assertEqual(linker[linker.index("-m") + 1], "elf_x86_64")
                self.assertEqual(linker[-2:], [str(build / "boot.o"), str(build / "kernel.o")])
                self.assertEqual("-flavor" in linker, linker_name == "rust-lld")
                self.assertFalse(any(arg.startswith("--defsym") for arg in linker))
        self.assertEqual(compiler_inputs[0], compiler_inputs[1])

    def test_mode35_sections_preserve_scalar_sources_and_fixed_linker(self) -> None:
        self._assert_sections_preserve_sources_and_fixed_linker(35)

    def test_mode17_sections_preserve_semantics_sources_and_fixed_linker(self) -> None:
        self._assert_sections_preserve_sources_and_fixed_linker(17)


BOOT_ASM = ROOT / "ocore" / "kernel" / "boot.S"
KERNEL_LINKER_SCRIPT = ROOT / "ocore" / "kernel" / "linker.ld"
BOOTSTRAP_MAPPING_CEILING = 0x00400000
KERNEL_END_ASSERT = re.compile(
    r"ASSERT\(\s*__kernel_end\s*<=\s*ocore_kernel_end_limit\s*,\s*"
    r'"(?P<message>[^"]*)"\s*\)'
)
KERNEL_END_MESSAGE = "O-core bootstrap kernel exceeds the 4 MiB bootstrap mapping ceiling"


def _end_limit_assignments() -> list[tuple[int, int, str]]:
    """Return (conditional depth, line number, value text) per limit assignment."""
    depth = 0
    found = []
    for number, line in enumerate(BOOT_ASM.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if re.match(r"#\s*(if|ifdef|ifndef)\b", stripped):
            depth += 1
        elif re.match(r"#\s*endif\b", stripped):
            depth -= 1
        match = re.match(r"\.set\s+ocore_kernel_end_limit\s*,\s*(\S+)", stripped)
        if match:
            found.append((depth, number, match.group(1)))
    return found


def _linkers() -> list[str]:
    names = []
    for candidate in (os.environ.get("OCORE_LLD"), "ld.lld", "rust-lld", "ld"):
        if not candidate:
            continue
        resolved = shutil.which(candidate)
        if resolved and resolved not in names:
            names.append(resolved)
    return names


class KernelEndLimitContractTests(unittest.TestCase):
    """The kernel image limit is the real 4 MiB bootstrap mapping ceiling.

    The bootstrap maps 0..4 MiB and the legacy PVH page allocator starts at
    0x00400000, so no probe mode may carry a tighter or looser private limit.
    """

    def test_boot_asm_sets_one_unconditional_ceiling_limit(self) -> None:
        assignments = _end_limit_assignments()
        self.assertEqual(len(assignments), 1, assignments)
        depth, _line, value = assignments[0]
        self.assertEqual(depth, 0, "the limit must not depend on any preprocessor condition")
        self.assertEqual(int(value, 0), BOOTSTRAP_MAPPING_CEILING)
        self.assertRegex(BOOT_ASM.read_text(encoding="utf-8"), r"(?m)^\.globl\s+ocore_kernel_end_limit\s*$")

    def test_linker_script_keeps_kernel_end_assertion_with_ceiling_message(self) -> None:
        matches = list(KERNEL_END_ASSERT.finditer(KERNEL_LINKER_SCRIPT.read_text(encoding="utf-8")))
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].group("message"), KERNEL_END_MESSAGE)

    def test_linker_accepts_kernel_end_up_to_ceiling_and_rejects_past_it(self) -> None:
        linkers = _linkers()
        if not linkers:
            self.skipTest("no ELF linker is available")
        assertion = KERNEL_END_ASSERT.search(KERNEL_LINKER_SCRIPT.read_text(encoding="utf-8")).group(0)
        assignments = _end_limit_assignments()
        self.assertEqual(len(assignments), 1, assignments)
        value = assignments[0][2]
        accepted = (0x00380000, 0x00390000, 0x0038F000, 0x003FFFF0, BOOTSTRAP_MAPPING_CEILING)
        rejected = (BOOTSTRAP_MAPPING_CEILING + 1, BOOTSTRAP_MAPPING_CEILING + 0x1000)
        for linker in linkers:
            for kernel_end in accepted + rejected:
                with self.subTest(linker=Path(linker).name, kernel_end=hex(kernel_end)):
                    with tempfile.TemporaryDirectory(prefix="ocore-end-limit-") as temporary:
                        directory = Path(temporary)
                        (directory / "empty.bin").write_bytes(b"")
                        script = directory / "limit.ld"
                        script.write_text(
                            f"ocore_kernel_end_limit = {value};\n"
                            f"__kernel_end = {kernel_end:#x};\n{assertion}\n",
                            encoding="utf-8",
                        )
                        result = subprocess.run(
                            [linker, "-m", "elf_x86_64", "-T", str(script), "-b", "binary",
                             "empty.bin", "-o", "out.elf"],
                            cwd=directory,
                            text=True,
                            capture_output=True,
                            check=False,
                        )
                        if kernel_end in accepted:
                            self.assertEqual(result.returncode, 0, result.stderr)
                        else:
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn(KERNEL_END_MESSAGE, result.stderr)


if __name__ == "__main__":
    unittest.main()
