"""Offline structure and observation controls. No cross tools or guest execution."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("oracle", Path(__file__).with_name("rv64_setjmp_oracle.py"))
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


class SaveOracleTests(unittest.TestCase):
    def setUp(self):
        self.labels = dict(_setjmp=0x20160, setjmp=0x20164, __sigsetjmp=0x20168, __GI___sigsetjmp=0x20168,
                           __GI__setjmp=0x20160, __sigjmp_save=0x2009c, changed_target=0x20094,
                           unexpected_return=0x2008c, buffers=0x40000, stack_top=0x51000)

    def rows(self, variant):
        return b"".join(s.expected(n, self.labels, variant) for n in range(35))

    def test_registers_and_untouched_regions(self):
        for n in range(35):
            route, pos = divmod(n, 7)
            row = s.expected(n, self.labels, "original")
            v = s.vector(n, self.labels)
            sentinel = s.initial(n)
            self.assertEqual((v[0], v[1], v[2], v[30]),
                             (self.labels[s.ENTRIES[route]], s.restore.CASES[pos] % (1 << 64),
                              0x51000 - 16*n, 0x40010 + 640*n))
            self.assertEqual(row[:16], sentinel[:16])
            self.assertEqual(row[224:384], sentinel[224:384])
            self.assertEqual(struct.unpack_from("<26Q", row, 16), (0x2008c, *v[6:18], v[2], *v[18:30]))
            self.assertEqual(struct.unpack_from("<32Q", row, 384),
                             (0x2009c, 0x2008c, *v[2:5], v[30], (0, 1, v[1], v[1], 0)[route], v[5], *v[6:30]))

    def test_exact_grid_and_all_control_deltas(self):
        raw = self.rows("original")
        self.assertEqual(s.compare(raw, self.labels, "original"), [])
        self.assertEqual(self.rows("zero"), self.rows("route"))
        for control in s.ALTERED:
            changed = self.rows(control)
            affected = list(range(35))
            if control in ("zero", "route"):
                affected = [*range(7), *range(28, 35)]
            elif control == "one":
                affected = list(range(7, 14))
            self.assertEqual(s.compare(changed, self.labels, control), affected)
            with self.assertRaises(ValueError):
                s.compare(changed, self.labels, "original")
        for variant in (raw[1:], raw+b"\0", raw[640:]+raw[:640]):
            with self.assertRaises(ValueError):
                s.compare(variant, self.labels, "original")
        for offset in range(0, s.ROW, 8):
            corrupt = bytearray(raw)
            corrupt[offset] ^= 1
            with self.assertRaises(ValueError):
                s.compare(corrupt, self.labels, "original")

    def test_code_and_tail(self):
        # Synthetic register stores isolate the transfer checks.
        source = bytes(range(112))
        body = bytearray(source[2:6] + source[8:108] + bytes.fromhex("6ff05fed"))
        struct.pack_into("<H", body, 2, 0xa019)
        with mock.patch.object(s, "TEXT", s.asm.sha(source)):
            s.check_code(body, source, "original", self.labels)
            route = bytearray(body)
            struct.pack_into("<H", route, 2, 0xa009)
            s.check_code(route, source, "route", self.labels)
            with self.assertRaises(ValueError):
                s.check_code(route, source, "zero", self.labels)
            with self.assertRaises(ValueError):
                s.check_code(body, source, "tail", self.labels)
            for offset in range(108):
                corrupt = bytearray(body)
                corrupt[offset] ^= 1
                with self.assertRaises(ValueError):
                    s.check_code(corrupt, source, "original", self.labels)

    def test_binding_extent_and_jump_relocations(self):
        definitions = {name: dict(binding="WEAK" if name == "__GI__setjmp" else "GLOBAL", offset=n, bytes=width)
                       for name, n, width in zip(s.ENTRIES, [2, 8, 12, 12, 2], [4, 2, 100, 100, 4])}
        relocs = [(0, 43, "", 2), (4, 45, "__GI___sigsetjmp", 0), (6, 43, "", 2),
                  (10, 43, "", 2), (108, 17, "__sigjmp_save", 0)]
        elf = dict(definitions=definitions, undefined=["__sigjmp_save"], text_sha256=s.TEXT,
                   fde_ranges=[[2, 6], [8, 10], [12, 112]],
                   relocations={".text": [dict(offset=n, kind=k, symbol=name, addend=a)
                                          for n, k, name, a in relocs]})
        s.check_object(elf, "original")
        for index in range(5):
            for field in ("offset", "kind", "symbol", "addend"):
                changed = copy.deepcopy(elf)
                changed["relocations"][".text"][index][field] = None
                with self.assertRaises(ValueError):
                    s.check_object(changed, "original")
            changed = copy.deepcopy(elf)
            changed["definitions"][s.ENTRIES[index]]["bytes"] += 2
            with self.assertRaises(ValueError):
                s.check_object(changed, "original")
        elf["fde_ranges"][1][1] = 12
        with self.assertRaises(ValueError):
            s.check_object(elf, "original")

    def test_missing_capture_or_existing_destination(self):
        with tempfile.TemporaryDirectory() as root, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            result = Path(root)/"out"
            alias = Path(root)/"alias"
            alias.symlink_to(result)
            for directory in (alias, root):
                with mock.patch.object(sys, "argv", ["probe", "--jump-asm", "missing", "--output", str(directory)]):
                    with self.assertRaises(SystemExit):
                        s.main()
            self.assertFalse(result.exists())
            with mock.patch.object(sys, "argv", ["probe", "--jump-asm", str(Path(root)/"no"), "--output", str(result)]):
                self.assertEqual(s.main(), 1)
            failed = json.loads((result/"reference.json").read_text())
            self.assertEqual((failed["status"], failed["commands"], failed["provider_qualified"]), ("FAILED", [], False))
            self.assertTrue(failed["failures"])


if __name__ == "__main__":
    unittest.main()
