"""RV64 restore guest controls without a cross toolchain or target execution."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location("restore_guest", Path(__file__).with_name("rv64_longjmp_compare.py"))
g = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(g)

ENTRIES = ("__libc_siglongjmp", "__libc_longjmp", "_longjmp", "longjmp", "siglongjmp")
LABELS = dict(rows=0x40000, landed=0x200a0, other_landing=0x20098, entry_top=0x52000, restore_top=0x51000,
              _longjmp_unwind=0x2017c, __GI___sigprocmask=0x201c4, **dict.fromkeys(ENTRIES, 0x20214))


def output(mode="original"):
    return b"".join(g.expected(n, LABELS, mode) for n in range(80))


class Relocations:
    """Synthetic pre-link vectors, including all five external entry names."""

    def __init__(self):
        self.index = {".text": 1, ".data": 3, ".rela.data": 4, ".bss": 5}
        self.sections = {i: [0]*10 for i in self.index.values()}
        self.sections[3][5] = 57608
        self.sections[4][1], self.sections[4][7] = 4, 3
        self.symbols = {name: (26+i, 16, 0, 0, 0, 0) for i, name in enumerate(ENTRIES)}
        for i, (name, sec, addr) in enumerate((("rows", 3, 0), ("landed", 1, 160), ("restore_top", 5, 4096),
                                               ("entry_top", 5, 8192), ("other_landing", 1, 152)), 5):
            self.symbols[name] = (i, 0, 0, sec, addr, 0)
        self.rows = []
        for i in range(80):
            for offset, sym, addend in ((0, 26+i//16, 0), (16, 6, 0), (120, 7, -16*i),
                                         (392, 8, -16*i), (712, 9, 0)):
                self.rows.append((720*i + offset, (sym << 32) | 2, addend))
        self.rows.append((57600, (5 << 32) | 2, 0))

    def symbol(self, name):
        return self.symbols[name]

    def relocations(self, section):
        return {".rela.data": self.rows}[section]


class RestoreTests(unittest.TestCase):
    def test_complete_buffers_and_landing_state(self):
        self.assertEqual(g.ENTRIES, ENTRIES)
        self.assertEqual(g.VALUES, (-2147483648, -13, -2, -1, 0, 1, 2, 2147483647))
        for n in range(80):
            v = g.vector(n, LABELS)
            self.assertEqual(g.vector(n)[0], ENTRIES[n//16])
            self.assertEqual(len(v), 90)
            self.assertEqual((v[0], v[2], v[15], v[49]), (0x20214, 0x200a0, 0x51000-16*n, 0x52000-16*n))
            self.assertNotEqual(v[28] >> 32, 0)
            self.assertEqual(v[28] & 0xffffffff, (1 if n % 2 else 1 << 31) if n//8 % 2 else 0)
            initial = struct.pack("<90Q", *v)
            row = g.expected(n, LABELS, "original")
            self.assertEqual(row[:400], initial[:400])
            self.assertEqual(row[456:664], initial[16:224])
            self.assertEqual(row[680:704], initial[368:392])
            self.assertEqual(struct.unpack_from("<QQ", row, 704), (0x200a0, 0x20098))

    def test_unwind_gets_original_signed_value_and_c_normalizes_before_handoff(self):
        for n in range(80):
            val, env = g.VALUES[n % 8], 0x40010 + n*720
            for mode in ("original", "flip"):
                row = g.expected(n, LABELS, mode)
                self.assertEqual(struct.unpack_from("<QQq", row, 400), (1, env, val))
                self.assertEqual(struct.unpack_from("<qq", row, 664), (val or 1, val or 1))
                active = bool(n//8 % 2) != (mode == "flip")
                self.assertEqual(bool(struct.unpack_from("<i", row, 224)[0]), active)
                self.assertEqual(struct.unpack_from("<4Q", row, 424), (1, 2, env+216, 0) if active else (0,)*4)
                if mode == "flip":
                    self.assertEqual(row[228:400], g.expected(n, LABELS, "original")[228:400])

    def test_each_control_changes_the_expected_observation(self):
        self.assertEqual(set(g.CONTROLS), {"original", "ra", "sp", "gpr", "fp", "value", "flip"})
        self.assertEqual(g.compare(output(), LABELS, "original"), [])
        for mode in g.CONTROLS[1:]:
            data = output(mode)
            self.assertEqual(g.compare(data, LABELS, mode), list(range(80)))
            self.assertRaises(ValueError, g.compare, data, LABELS, "original")
            for i in range(80):
                row = struct.unpack_from("<90Q", data, 720*i)
                if mode == "value":
                    self.assertEqual(row[83], (1+row[84]) & ((1 << 64)-1))
                elif mode == "flip":
                    self.assertEqual(row[28] & 0xffffffff, int(i//8 % 2 == 0))
                else:
                    dest, src = dict(ra=(57, 89), sp=(70, 49), gpr=(67, 13), fp=(80, 26))[mode]
                    self.assertEqual(row[dest], row[src])

    def test_reject_corrupt_output_padding_and_truncation(self):
        raw = bytearray(output())
        for at in (0, 8, 16, 120, 128, 224, 228, 232, 360, 368, 384, 392, 400, 408, 416, 424, 432,
                   440, 448, 456, 560, 568, 664, 672, 680, 688, 696, 704, 712, -1):
            raw[at] ^= 1
            self.assertRaises(ValueError, g.compare, raw, LABELS, "original")
            raw[at] ^= 1
        for data in (b"", raw[720:] + raw[:720], raw[:-1], raw + b"\0"):
            self.assertRaises(ValueError, g.compare, data, LABELS, "original")
        self.assertRaises(ValueError, g.compare, raw, LABELS, "unknown")

    def test_relocation_identities_before_alias_coalescing(self):
        g.vector_relocations(Relocations())
        for i in (0, 1, 2, 3, 4, 5, 80, 399, 400):
            for field, delta in ((0, 8), (1, 1), (1, 1 << 32), (2, 16)):
                elf = Relocations()
                row = list(elf.rows[i])
                row[field] += delta
                elf.rows[i] = tuple(row)
                self.assertRaises(ValueError, g.vector_relocations, elf)
        elf = Relocations()
        elf.symbols["longjmp"] = (29, 32, 0, 0, 0, 0)
        self.assertRaises(ValueError, g.vector_relocations, elf)
        elf = Relocations()
        elf.rows.pop()
        self.assertRaises(ValueError, g.vector_relocations, elf)

    def test_checked_call_and_local_branch_fields(self):
        for origin, size, calls, local in (
            ("gcc", 64, ((16, 0xf58080e7), (54, 0xf7a080e7), (38, 0x01a080e7)),
             ((28, 0xeb89), (30, 0xe091), (62, 0xb7c5))),
            ("clang", 62, ((16, 0xf58080e7), (38, 0xf8a080e7), (54, 0x00a080e7)), ((28, 0xc909),)),
            ("owned", 324, ((96, 0xf08080e7), (238, 0xec2080e7), (314, 0x00a080e7)), ()),
        ):
            labels = dict(LABELS, __longjmp=0x20358 if origin == "owned" else 0x20254)
            body = bytearray(size)
            for at, jalr in calls:
                struct.pack_into("<II", body, at, 0x97, jalr)
            for at, half in local:
                struct.pack_into("<H", body, at, half)
            g.check_calls(body, bytes(size), origin, labels)
            for at in range(size):
                body[at] ^= 1
                self.assertRaises(ValueError, g.check_calls, body, bytes(size), origin, labels)
                body[at] ^= 1
            for target in (1, 1 << 32):
                other = dict(labels, __longjmp=target)
                self.assertRaises(ValueError, g.check_calls, body, bytes(size), origin, other)

    def test_guest_profile_and_unused_declarations(self):
        header = bytearray(64)
        struct.pack_into("<16sHHI", header, 0, b"\x7fELF\x02\x01\x01", 2, 243, 1)
        struct.pack_into("<I", header, 48, 5)
        g.check_header(header, 2)
        self.assertRaises(ValueError, g.check_header, header, 1)
        for i in (4, 5, 6, 7, 8, 15, 16, 18, 20, 48):
            header[i] ^= 1
            self.assertRaises(ValueError, g.check_header, header, 2)
            header[i] ^= 1
        names = ("__GI_memmove", "__GI_memset", "__GI_memcpy")
        ordinary = "".join(f"7: 0000000000000000 0 NOTYPE GLOBAL DEFAULT UND {n}\n" for n in names)
        omitted = ordinary + "5: 0000000000000000 0 NOTYPE LOCAL HIDDEN UND __stack_chk_fail_local\n"
        g.declarations("", "bfd")
        g.declarations(ordinary, "lld")
        g.declarations(omitted, "lld", True)
        for table, linker, hidden in ((ordinary, "bfd", False), (omitted, "bfd", True), (ordinary, "lld", True),
                                      (omitted, "lld", False), (ordinary * 2, "lld", False), ("", "lld", False)):
            self.assertRaises(ValueError, g.declarations, table, linker, hidden)

    def test_omissions_never_run_guests(self):
        for linker in ("bfd", "lld"):
            with patch.object(g, "declarations") as check:
                step = Mock(return_value=b"")
                g.controls(step, linker, "owned")
                tools = [c.args[0] for c in step.call_args_list]
                self.assertEqual(tools, [linker]*4 + (["readelf"] if linker == "lld" else []))
                self.assertEqual(check.call_count, int(linker == "lld"))
                self.assertEqual([c.args[4] for c in step.call_args_list[:4]],
                                 ["_longjmp_unwind", "__GI___sigprocmask", "__longjmp",
                                  "__stack_chk_fail_local" if linker == "bfd" else None])

    def test_failed_capture_retained_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "new"
            missing = str(out / "missing")
            args = ["restore", "--output", str(out), "--jump-asm", missing, "--jumps", missing]
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(g.main(), 1)
                report = (out / "report.json").read_bytes()
                row = json.loads(report)
                self.assertEqual(row["status"], "FAILED")
                self.assertEqual(row["commands"], [])
                self.assertFalse(row["provider_qualified"])
                self.assertFalse(row["runtime_qualified"])
                self.assertEqual(len(row["failures"]), 1)
                self.assertRaises(SystemExit, g.main)
                self.assertEqual((out / "report.json").read_bytes(), report)


if __name__ == "__main__":
    unittest.main()
