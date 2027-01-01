"""Portable stack observation controls. No test links or executes native code."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("unwind_trace", Path(__file__).with_name("check_glibc_unwind.py"))
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class UnwindControls(unittest.TestCase):
    def setUp(self):
        self.cases = list(u.vectors())
        self.good = b"".join(u.expected(i, c) for i, c in enumerate(self.cases))

    def test_recorded_reference(self):
        self.assertEqual(len(self.cases), 63)
        self.assertEqual(hashlib.sha256(b"".join(self.cases)).hexdigest(),
                         "8442be9cbb26dbeb7971ea5113fdf3a851d3940dd7fba0c9a3ea9c2055e74d95")
        # Full native GCC trace, including both snapshots of all 200 bytes.
        self.assertEqual(hashlib.sha256(self.good).hexdigest(),
                         "9c09e17967df5aae54053e35e8676fd0769c6cd9a5c0ab2ce5d222c3fdd404e4")
        self.assertEqual(struct.unpack_from("<9q", self.good), (0, 1, -8, 0, 248, 0, 24, 8, 248))
        self.assertEqual(u.compare(self.good)["differences"], 0)

    def test_incomplete_and_altered_traces(self):
        for bad in (b"", self.good[:-552], self.good[:-1], self.good + self.good[:552]):
            with self.assertRaises(ValueError):
                u.compare(bad)
        # Every field, both snapshots, last row and padding are observable.
        for offset in (*range(0, 152, 8), *(base + n for base in (152, 352) for n in (0, 64, 68, 72, 199)), -1):
            bad = bytearray(self.good)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                u.compare(bytes(bad))

    def test_controls_are_distinct_and_cannot_pass(self):
        self.assertEqual(len(set(u.CONTROLS)), 8)
        raw = set()
        for control in u.CONTROLS:
            delta = 80 if control == "ORDINARY" else 0
            data = b"".join(u.expected(i, c, control, delta) for i, c in enumerate(self.cases))
            raw.add(data)
            self.assertEqual(u.compare(data, control, delta)["differences"], 63)
            if control == "ORDINARY":
                self.assertEqual(struct.unpack_from("<9q", data), (0, 1, -8, -16, -8, 80, 24, 8, 248))
                with self.assertRaises(ValueError):
                    u.compare(data, control, -80)
            with self.assertRaises(ValueError):
                u.compare(data)
            with self.assertRaises(ValueError):
                u.compare(self.good, control, delta)
        self.assertEqual(len(raw), 8)
        with self.assertRaises(ValueError):
            u.compare(self.good, "UNKNOWN")

    def test_text_relocation(self):
        table = """Relocation section '.rela.text' at offset 0x2c8 contains 1 entry:
 Offset Info Type Symbol's Value Symbol's Name + Addend
000000000000000d 0000001500000004 R_X86_64_PLT32 0000000000000000 __GI___pthread_cleanup_upto - 4

Symbol table '.symtab' contains 22 entries:
 21: 0000000000000000 0 NOTYPE GLOBAL HIDDEN UND __GI___pthread_cleanup_upto
"""
        self.assertEqual(u.relocation(table)["offset"], 13)
        for bad in (table.replace("000d ", "000e "), table.replace(" - ", " + "),
                    table.replace("1500000004", "1500000003"), table.replace("1500000004", "0000000004"),
                    table.replace("21:", "23:"), table.replace("PLT32", "32"), table.replace("cleanup", "other"),
                    table.replace(".text", ".data"), table + "\n" + table):
            with self.assertRaises(ValueError):
                u.relocation(bad)

    def test_linked_tail(self):
        table = """
  1: 1000 32 FUNC GLOBAL DEFAULT 1 _start
  2: 1020 17 FUNC GLOBAL DEFAULT 1 _longjmp_unwind
  3: 1040 16 FUNC LOCAL HIDDEN 1 __GI___pthread_cleanup_upto
  4: 1050 6 FUNC GLOBAL HIDDEN 1 __stack_chk_fail_local
"""
        blob = bytearray(640)
        struct.pack_into("<H", blob, 16, 2)
        struct.pack_into("<QQ", blob, 24, 0x1000, 64)
        struct.pack_into("<HH", blob, 54, 56, 3)
        for i, (kind, flags, pos, size) in enumerate(((1, 5, 512, 128), (4, 4, 256, 32), (0x6474e551, 6, 0, 0))):
            struct.pack_into("<II6Q", blob, 64 + i * 56, kind, flags, pos, 0x1000, 0, size, size, 8)
        struct.pack_into("<III4sIIII", blob, 256, 4, 16, 5, b"GNU\0", 0xc0000002, 4, 3, 0)
        for offset in (512, 576, 592):
            blob[offset:offset+4] = bytes.fromhex("f30f1efa")
        blob[596:598] = bytes.fromhex("0f0b")
        blob[544:561] = bytes.fromhex("f30f1efa554889e54889e65de90f000000")
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "image"
            path.write_bytes(blob)
            self.assertEqual(u.linked(table, path, None)["entries"][u.WRAPPER], (0x1020, 17))
            for bad in (table.replace("17 FUNC", "18 FUNC"), table.replace("1040", "1041"),
                        table.replace("HIDDEN", "DEFAULT"), table.replace("1020", "1000"), table + table):
                with self.assertRaises(ValueError):
                    u.linked(bad, path, None)
            for pos in (24, 68, 180, 280, 512, 544, 553, 556, 557, 576, 597):
                bad = blob.copy()
                bad[pos] ^= 1
                path.write_bytes(bad)
                with self.subTest(pos=pos), self.assertRaises(ValueError):
                    u.linked(table, path, None)

    def test_receipt_profile(self):
        source = dict(schema="ostadix.glibc-jump-unwind-probe/v1", status="BLOCKED", toolchain={},
                      tls_profile=u.jump.TLS, selected_units_readmitted=False, failures=[],
                      lanes={name: {} for name in u.p.linux.ROUTES}, **u.jump.LIMITS)
        for changes in ({"schema": "ostadix.glibc-jump-errno-probe/v1"}, {"selected_units_readmitted": True},
                        {"runtime_complete": True}, {"live_handler_proved": True}, {"lanes": {}},
                        {"lanes": {**source["lanes"], "other": {}}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                u.held({**source, **changes}, {}, Path.cwd())
        with self.assertRaises(ValueError):
            u.probe.held(source, {}, Path.cwd())
        with self.assertRaises(ValueError):
            u.trace.paired({}, Path.cwd(), "x86_64", {}, None, with_errno=True, with_unwind=True)


if __name__ == "__main__":
    unittest.main()
