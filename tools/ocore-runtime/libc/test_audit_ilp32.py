import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("musl_ilp32", Path(__file__).with_name("audit_ilp32.py"))
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class ProfileEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "unit"

    def test_elf_class_endianness_machine_flags_and_relocatable_objects(self):
        for isa, machine, flags in [("i686", 3, 0), ("armv7", 40, 0x05000000)]:
            header = bytearray(52)
            header[:7] = b"\x7fELF\x01\x01\x01"
            struct.pack_into("<HHI", header, 16, 1, machine, 1)
            struct.pack_into("<I", header, 36, flags)
            self.path.write_bytes(header)
            audit.check_elf(self.path, isa)
            for index in (0, 4, 5, 16, 18, 36):
                broken = header.copy()
                broken[index] ^= 1
                self.path.write_bytes(broken)
                with self.assertRaisesRegex(ValueError, "ELF32"):
                    audit.check_elf(self.path, isa)

    def test_triple_and_layout_must_match_both_artifact_and_receipt(self):
        for isa, triple in [("i686", "i686-unknown-linux-musl"), ("armv7", "armv7-unknown-linux-musleabihf")]:
            layout = audit.LAYOUTS[isa]
            self.assertIn("-p:32:32-", layout)
            text = f'target triple = "{triple}"\ntarget datalayout = "{layout}"\n'
            self.path.write_text(text)
            unit = {"kind": "clang", "producer": "clang-llvm-v1", "replay_exit_code": 0,
                    "ir": dict(audit.inventory.info(self.path), format="llvm-text",
                               target_triple=triple, data_layout=layout)}
            audit.check_ir(unit, isa, self.path)
            for changed in (text.replace(triple, "i386-unknown-linux-musl"),
                            text.replace("p:32:32", "p:64:64"), text * 2):
                self.path.write_text(changed)
                with self.assertRaisesRegex(ValueError, "hash"):
                    audit.check_ir(unit, isa, self.path)
                unit["ir"].update(audit.inventory.info(self.path))
                with self.assertRaisesRegex(ValueError, "triple or layout"):
                    audit.check_ir(unit, isa, self.path)

    def test_changed_target_or_import_reason_is_recorded_as_unexpected(self):
        args = SimpleNamespace(isa="i686", output=self.path.parent, llvm_library="llvm",
                               llvm_sha256="pin", ocorec="ocorec")
        row = {"id": self.path.name, "ir": {"path": "input.ll"}}
        self.path.mkdir()
        (self.path / "target.stderr").write_text("unsupported target `i686-unknown-none`")
        for flag, code, reason in [("NumRegisterParameters", 2, "unsupported module flag NumRegisterParameters"),
                                   ("min_enum_size", 2, "unexpected result"),
                                   ("NumRegisterParameters", 0, "unexpected result")]:
            (self.path / "import.stderr").write_text(
                '{"error":{"stage":"import","message":"unsupported module flag ' + flag + '"}}')
            with patch.object(audit.inventory, "run", side_effect=[{"exit_code": code}, {"exit_code": 1}]):
                self.assertEqual(audit.attempt(row, args), reason)

    def test_readelf_missing_duplicate_and_crossed_attributes_are_not_evidence(self):
        item = "TagName: CPU_arch\nDescription: ARM v7\n"
        pair = [{"output": "a"}, {"output": "b"}]
        good = f"File: a\n{item}File: b\n{item}"
        with patch.object(audit.subprocess, "check_output", return_value=good):
            self.assertEqual(audit.arm_attributes(pair, "readelf")["b"]["CPU_arch"], "ARM v7")
        for bad in (good + item, good.replace("File: b", "File: a"), good.removesuffix(item), ""):
            with patch.object(audit.subprocess, "check_output", return_value=bad), self.assertRaises(ValueError):
                audit.arm_attributes(pair, "readelf")


if __name__ == "__main__":
    unittest.main()
