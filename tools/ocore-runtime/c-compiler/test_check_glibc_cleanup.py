"""Native cleanup trace controls without a toolchain or an executable image."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("cleanup", Path(__file__).with_name("check_glibc_cleanup.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


class CleanupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = list(c.cases())
        cls.traces = [b"".join(c.oracle(i, f, a, mode) for i, (_, f, a) in enumerate(cls.cases))
                      for mode in (0, 1)]

    def test_native_reference(self):
        # All records from native GCC, including the complete post-call arena.
        self.assertEqual(hashlib.sha256(c.workload()).hexdigest(),
                         "17684d75d9319aa108232b061b49e726d7d42ded2adfb63a07241bac00bf467d")
        for mode, (visits, changes, digest) in enumerate([
                (140, 0, "0fc1e658f6db1bfa766ed5a440a1501a589778425d50a378f533819d79134808"),
                (88, 28, "89bfcb040c2c983b1c7b1da71f8c2e89ec84f9faaf5d1f2e4069a65b61461273")]):
            self.assertEqual(hashlib.sha256(self.traces[mode]).hexdigest(), digest)
            self.assertEqual(c.compare(self.traces[mode], mode),
                             dict(records=76, visits=visits, different_call_sequences=changes))

    def test_order_and_boundaries(self):
        # The same 19 shapes under each guard, expressed without rotating data.
        n0, n1, n2, n3 = c.NODE
        for mode, data in enumerate(self.traces):
            chains = ["", "", "", "", "", "0", "0123", "01", "3", "3", "", ""]
            heads = [0, n0, n0, 0, 0, n1, 0, n2, 0, 0, n0, 0]
            if mode:
                chains += ["023", "0", "0", "0", "01", "0123", "0"]
                heads += [0, 0, n1, n1, n2, 0, n3]
            else:
                chains += ["0123"] * 4 + ["01", "0123", "0123"]
                heads += [0, 0, 0, 0, n2, 0, 0]
            for i in range(76):
                chain = chains[i % 19]
                start = i * c.ROW
                self.assertEqual(struct.unpack_from("<QQ", data, start), (i, len(chain)))
                for j, item in enumerate(chain):
                    addr = start + c.HEADER + j * c.EVENT
                    self.assertEqual(struct.unpack_from("<Q", data, addr + 8)[0], c.NODE[int(item)] + 32)
                slot = start + c.SNAPSHOT + c.FS + 760 - c.ORIGIN
                self.assertEqual(struct.unpack_from("<Q", data, slot)[0], heads[i % 19])

    def test_changed_snapshots_or_callback_state(self):
        data = self.traces[1]
        for item in (data[:-1], data + b"\0", self.traces[0]):
            with self.assertRaises(ValueError):
                c.compare(item, 1)
        for at in (0, 8, *(c.HEADER + 8 * j for j in range(8)),
                   c.SNAPSHOT, c.SNAPSHOT + 256 + 760, c.ROW - 1):
            copy = bytearray(data)
            copy[c.ROW * 12 + at] ^= 1
            with self.assertRaises(ValueError):
                c.compare(copy, 1)
        for key in ("guard", "target", "next"):
            bad = b"".join(c.oracle(i, f, a, True, key) for i, (_, f, a) in enumerate(self.cases))
            with self.assertRaises(ValueError):
                c.compare(bad, 1)

    def test_direct_or_untracked_call_and_invalid_segments(self):
        source = "0:\tf3 0f 1e fa\tendbr64\n4:\tff d0\tcall *%rax\n6:\tc3\tret"
        self.assertEqual(c.disassembly(source)[1]["resume_offset"], 6)
        for old, new in (("4:", "3:"), ("call", "notrack call"), ("*%rax", "callee"), ("ff d0", "3e ff d0"),
                         ("call", "jmp"), ("ret", "call *%rax"), ("c3", "ff d0")):
            bad = source.replace(old, new)
            if new == "ff d0":
                bad = bad.replace("ret", "call *%rax")
            with self.assertRaises(ValueError):
                c.disassembly(bad)

        header = b"\x7fELF\x02\x01" + bytes(12) + struct.pack("<H", 62)
        load = (1, 5, 0, 4096, 0, 16, 16, 4096)
        for segments in ([(*load[:6], 8, 4096)], [(*load[:5], 24, 24, 4096)],
                         [load, load], [(*load[:3], 4097, *load[4:])]):
            with patch.object(c.trace, "static_segments", return_value=(header, segments)):
                with self.assertRaisesRegex(ValueError, "misaligned load segment"):
                    c.linked("", None, b"", 0, b"")

    def test_missing_lane_or_wrong_report_never_runs(self):
        with patch.object(c.subprocess, "run", side_effect=AssertionError("unexpected command")):
            with self.assertRaisesRegex(ValueError, "incomplete trace matrix"):
                c.execute(dict(images={}), None, None)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                source = root / "jumps.json"
                source.write_text(json.dumps(dict(schema="ostadix.glibc-jump-unwind-probe/v1")))
                tools = root / "tools.json"
                tools.write_text("{}")
                args = type("Args", (), dict(jumps=source, tools=tools, output=root / "out"))
                with patch.object(c.platform, "system", return_value="Linux"), patch.object(c.platform, "machine",
                                                                                         return_value="x86_64"):
                    self.assertEqual(c.run(args), 1)
                report = json.loads((args.output / "traces.json").read_text())
                self.assertEqual((report["status"], report["commands"], report["images"]), ("FAILED", [], {}))
                self.assertIn("--with-cleanup", report["failures"][0])


if __name__ == "__main__":
    unittest.main()
