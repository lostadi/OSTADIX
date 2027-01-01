"""Linux musl thread access requires exact original effects and a platform provider."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_thread_pointer as base
from tests.ocore_llvm_source_inventory import InventoryMismatch, check_inventory
from tests.test_ocore_llvm_protection_inventory import FRAME_RV_FEATURES


CASES = {
    "x86_64": (
        "x86-64", "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87",
        "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
        "mov %fs:0,$0", "=r,~{dirflag},~{fpsr},~{flags}", "fs:0"),
    "aarch64": (
        "generic", "+fp-armv8,+neon,+v8a,-fmv",
        "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
        "mrs $0,tpidr_el0", "=r", "tpidr_el0"),
    "riscv64": (
        "generic-rv64", FRAME_RV_FEATURES, "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
        "mv $0, tp", "=r", "tp"),
}


def sample(arch):
    cpu, features, layout, text, constraints, _ = CASES[arch]
    rv = arch == "riscv64"
    effect = "sideeffect " if rv else ""
    memory = "" if rv else " memory(none)"
    flags = '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"target-abi", !"lp64d"}' if rv else ""
    body = f"""
define i64 @observe(ptr %base, i64 %i) #0 {{
  %p = getelementptr i64, ptr %base, i64 %i
  store i64 %i, ptr %p
  %value = tail call i64 asm {effect}"{text}", "{constraints}"() #1, !srcloc !2
  ret i64 %value
}}
attributes #0 = {{ nounwind strictfp "target-cpu"="{cpu}" "target-features"="{features}" }}
attributes #1 = {{ nounwind strictfp{memory} }}
{flags}
!2 = !{{i64 470}}
"""
    return body, arch + "-unknown-linux-musl", layout

class InlineThreadTests(unittest.TestCase):
    setUpClass = classmethod(base.ThreadPointerTests.setUpClass.__func__)
    setUp = base.ThreadPointerTests.setUp
    write = base.ThreadPointerTests.write
    bitcode = base.ThreadPointerTests.bitcode
    imported = base.ThreadPointerTests.imported

    def test_preserve_text_bitcode_and_expanded_offsets(self):
        for arch in CASES:
            path = self.write(*sample(arch))
            for unit in (path, self.bitcode(path)):
                with self.subTest(arch=arch, kind=unit.suffix):
                    module = self.imported(unit)
                    source = self.reader.read(unit)
                    self.assertFalse(check_inventory(source, module)["provider_resolution_complete"])
                    items = module["functions"][0]["blocks"][0]["instructions"]
                    self.assertEqual(len(items), 5)
                    operation = items[4]["operation"]
                    self.assertEqual(operation["op"], "linux_thread_read")
                    self.assertEqual(operation["source"]["site"]["source_instruction"], 2)
                    self.assertIs(operation["source"]["side_effects"], arch == "riscv64")
                    for key, value in [("constraints", []), ("assembly", []), ("attributes", []),
                                       ("tail_kind", 0), ("side_effects", arch != "riscv64"),
                                       ("srcloc", None), ("site", {})]:
                        changed = deepcopy(module)
                        changed["functions"][0]["blocks"][0]["instructions"][4]["operation"]["source"][key] = value
                        with self.assertRaises(InventoryMismatch, msg=key):
                            check_inventory(source, changed)

    def test_malformed_or_unrequested_assembly_is_refused(self):
        for arch in CASES:
            body, triple, layout = sample(arch)
            path = self.write(body, triple, layout)
            with self.assertRaises(importer.ImportFailure):
                self.imported(path, profile=None)
            for old, new in [(CASES[arch][3], "nop"), (CASES[arch][4], "=r,~{memory}"),
                             (", !srcloc !2", ""), ("i64 470", "i32 470"),
                             ("nounwind strictfp", "strictfp"), ("tail call", "notail call"),
                             ("asm sideeffect " if arch == "riscv64" else "asm ",
                              "asm " if arch == "riscv64" else "asm sideeffect ")]:
                with self.subTest(arch=arch, old=old):
                    with self.assertRaises(importer.ImportFailure):
                        self.imported(self.write(body.replace(old, new), triple, layout))

    def test_native_receipt_and_controls(self):
        compiler = Path(os.environ.get("OCORE_TEST_OCOREC", "target/debug/ocorec")).resolve()
        if not compiler.is_file():
            if os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS"):
                self.fail("the native ocorec executable is required")
            self.skipTest("build ocorec or set OCORE_TEST_OCOREC")
        for arch, (_, _, _, _, _, location) in CASES.items():
            path = self.write(*sample(arch))
            module = self.imported(path)
            mir = path.with_suffix(".mir")
            mir.write_text(json.dumps(module))
            receipt = path.with_suffix(".json")
            command = [compiler, mir, "--input-kind", "native-ir"]
            subprocess.run([*command, "--verify-native", "--receipt", receipt], check=True, capture_output=True)
            record = json.loads(receipt.read_bytes())
            self.assertFalse(record["platform_resource_closure_complete"])
            interface, = record["required_platform_interfaces"]
            self.assertEqual(interface["location"], location)
            self.assertFalse(interface["provider_qualified"])
            self.assertEqual(interface["readable_self_word_bytes"], 8 if arch == "x86_64" else 0)
            receipt.unlink()
            for key, value in [("constraints", []), ("side_effects", arch != "riscv64"),
                               ("attributes", []), ("dialect", 1), ("srcloc", None)]:
                altered = deepcopy(module)
                altered["functions"][0]["blocks"][0]["instructions"][4]["operation"]["source"][key] = value
                mir.write_text(json.dumps(altered))
                result = subprocess.run([*command, "--verify-native", "--receipt", receipt], capture_output=True)
                self.assertNotEqual(result.returncode, 0, key)
                self.assertFalse(receipt.exists())
