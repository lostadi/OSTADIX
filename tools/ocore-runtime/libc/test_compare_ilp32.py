"""Unit controls for the original-only musl ILP32 diagnostic."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("compare_ilp32", Path(__file__).with_name("compare_ilp32.py"))
ref = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ref)


def sample(isa="i686", segment=1, permissions=5):
    spec = ref.TARGETS[isa]
    header = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 2, spec["machine"], 1,
                         0x1054, 52, 0, spec["flags"], 52, 32, 1, 0, 0, 0)
    phdr = struct.pack("<8I", segment, 0, 0x1000, 0x1000, 88, 88, permissions, 4096)
    return header + phdr + bytes(4)


class ReferenceTests(unittest.TestCase):
    def test_machine_and_format(self):
        for isa, other in (("i686", "armv7"), ("armv7", "i686")):
            self.assertEqual(ref.validate_elf(sample(isa), isa)["entry"], 0x1054)
            for invalid in [sample(other), sample(isa)[:-1], sample(isa, permissions=4),
                            sample(isa, segment=2), sample(isa, segment=3)]:
                with self.assertRaises(ValueError):
                    ref.validate_elf(invalid, isa)
            for offset in (0, 4, 5, 16, 18, 20, 24, 28, 36, 40, 42, 44):
                mutated = bytearray(sample(isa))
                mutated[offset] ^= 128
                with self.assertRaises(ValueError):
                    ref.validate_elf(mutated, isa)

    def test_record_boundaries(self):
        full, status, output = ref.cases()["records"]
        self.assertEqual((len(full), status, len(output)), (148, 0, 2368))
        self.assertEqual(ref.cases()["short-final"], (full[:7], 73, output[:64]))
        self.assertEqual(struct.unpack("<IQ5dQI", ref.oracle(1)),
                         (0x89abcde9, 0xfedcba9964606468, -4.46875, 1.5, -4, -0.46875, -0.0,
                          0xfff8000000000001, 0xaaaaaacd))
        self.assertEqual(ref.oracle(8)[36:52], struct.pack("<QQ", 1 << 63, 1 << 63))

    def test_missing_or_altered_inputs(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            with self.assertRaises(FileNotFoundError):
                ref.inputs(root, "armv7")
            for name in ref.INPUTS:
                f = root / name
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "differ"):
                ref.inputs(root, "armv7")

    @patch.object(subprocess, "run")
    def test_pre_dispatch_guards_and_observations(self, execute):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            runner, image = root / "qemu-i386", root / "guest"
            runner.write_bytes(b"mock")
            case = ref.cases()["short-final"]

            def attempt():
                return ref.run_guest(root, root, "i686", ref.musl.info(image), "exercise", case)

            image.write_bytes(sample("armv7"))
            with self.assertRaisesRegex(ValueError, "runner"):
                attempt()
            with patch.dict(ref.TARGETS["i686"], runner_sha256=hashlib.sha256(b"mock").hexdigest()):
                with self.assertRaisesRegex(ValueError, "machine"):
                    attempt()
                execute.assert_not_called()
                image.write_bytes(sample())
                for actual in [(0, case[2], b""), (73, case[2], b"diagnostic"),
                               (73, case[2][:-1], b""), (73, ref.oracle(1), b"")]:
                    execute.return_value = subprocess.CompletedProcess([], *actual)
                    with self.assertRaisesRegex(ValueError, "mismatch"):
                        attempt()
                execute.return_value = subprocess.CompletedProcess([], 73, case[2], b"")
                attempt()
                self.assertEqual(execute.call_args.args[0], [str(runner), "-cpu", "pentium3-v1", str(image)])
                self.assertEqual(execute.call_args.kwargs["env"], ref.ENV)
                self.assertEqual(execute.call_args.kwargs["input"], case[0])


if __name__ == "__main__":
    unittest.main()
