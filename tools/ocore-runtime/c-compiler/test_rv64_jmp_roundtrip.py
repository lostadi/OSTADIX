"""Offline matched-return checks without a target toolchain or execution."""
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

SPEC = importlib.util.spec_from_file_location("guest", Path(__file__).with_name("rv64_jmp_roundtrip.py"))
g = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(g)

SAVES = ("_setjmp", "setjmp", "__sigsetjmp", "__GI___sigsetjmp", "__GI__setjmp")
RESTORES = ("__libc_siglongjmp", "__libc_longjmp", "_longjmp", "longjmp", "siglongjmp")
VALUES = (-2147483648, -13, -2, -1, 0, 1, 2, 2147483647)
LABELS = dict(stack_top=0x102000, rows=0x40000, continued=0x200a4, before_restore=0x2020c,
              **dict(zip(SAVES, (0x20478, 0x2047c, 0x20480, 0x20480, 0x20478))),
              **dict.fromkeys(RESTORES, 0x204e4))


def output(profile="both", control="original"):
    return b"".join(g.expected(n, LABELS, profile, control) for n in range(400))


class Routes:
    def __init__(self):
        self.index = {".data": 3, ".rela.data": 4, ".bss": 5, ".note.GNU-stack": 6}
        self.sections = {i: [0]*10 for i in self.index.values()}
        self.sections[3][5] = 742408
        self.sections[4][1], self.sections[4][7] = 4, 3
        self.sections[6] = (0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
        self.symbols = {name: (20+i, 16, 0, 0, 0, 0) for i, name in enumerate(SAVES+RESTORES)}
        self.symbols.update(rows=(6, 0, 0, 3, 0, 0), stack_top=(7, 0, 0, 5, 8192, 0))
        self.rows = []
        for i in range(400):
            for offset, sym, addend in ((0, 20+i//80, 0), (8, 25+(i//16)%5, 0), (32, 7, -16*(i%32))):
                self.rows.append((1856*i + offset, (sym << 32) | 2, addend))
        self.rows.append((742400, (6 << 32) | 2, 0))

    def symbol(self, name):
        return self.symbols[name]

    def relocations(self, section):
        return {".rela.data": self.rows}[section]


class RoundtripTests(unittest.TestCase):
    def test_every_route_mask_and_signed_value(self):
        self.assertEqual(g.COUNT, 400)
        self.assertEqual([g.case(i) for i in range(400)],
                         [(s, r, m, v) for s in SAVES for r in RESTORES for m in (0, 1) for v in VALUES])
        for i in range(400):
            v = g.vector(i, LABELS)
            self.assertEqual(len(v), 232)
            self.assertEqual(v[:5], (LABELS[SAVES[i//80]], 0x204e4, (i//8) % 2, VALUES[i%8] % (1 << 64),
                                     0x102000-16*(i%32)))
            self.assertNotEqual(v[7], v[8])
            self.assertEqual(v[79:], (0,)*153)

    def test_initial_nested_and_resumed_activations(self):
        for n in range(400):
            v = g.vector(n, LABELS)
            raw = g.expected(n, LABELS, "both", "original")
            pc, sp = 0x200a4, v[4]-64
            self.assertEqual(struct.unpack_from("<26Q", raw, 280), (pc, *v[10:22], sp, *v[22:34]))
            self.assertEqual(raw[280:624], raw[1496:1840])
            self.assertEqual(struct.unpack_from("<Q", raw, 632), (2,))
            guards = (v[9], v[9] ^ ((1 << 64)-1))
            self.assertEqual(struct.unpack_from("<32Q", raw, 728), (pc, 0, sp, *v[5:8], *v[10:34], *guards))
            self.assertEqual(struct.unpack_from("<32Q", raw, 984),
                             (0x2020c, 0x40118+n*1856, sp-256, v[5], v[6], v[8],
                              *([v[5]]*12), *([v[6]]*12), *guards[::-1]))
            self.assertEqual(struct.unpack_from("<32Q", raw, 1240),
                             (pc, v[3] or 1, sp, v[5], v[6], v[8], *v[10:34], *guards))
            self.assertEqual(struct.unpack_from("<2Q", raw, 1840), (pc, v[3] or 1))

    def test_mask_calls_preserve_padding_and_unwind_arguments(self):
        for n in range(400):
            first, _, mask, val = g.case(n)
            called = int(first == "setjmp" or (first in SAVES[2:4] and mask))
            initial = struct.pack("<232Q", *g.vector(n, LABELS))
            env = 0x40118+n*1856
            for profile in ("both", "save_error", "restore_error"):
                row = g.expected(n, LABELS, profile, "original")
                self.assertEqual(row[:280], initial[:280])
                self.assertEqual(struct.unpack_from("<QQQ", row, 640), (called, 0, 0))
                self.assertEqual(struct.unpack_from("<Q", row, 664), (env+216 if called else 0,))
                self.assertEqual(struct.unpack_from("<QQq", row, 672), (1, env, val))
                restore = int(called and profile != "save_error")
                self.assertEqual(struct.unpack_from("<4Q", row, 696), (1, 2, env+216, 0) if restore else (0,)*4)
                self.assertEqual(struct.unpack_from("<I", row, 488), (restore,))
                self.assertEqual(row[492:496], initial[492:496])
                self.assertEqual(row[496:624], struct.pack("<16Q", *range(16, 0, -1)) if restore else initial[496:624])
                self.assertEqual(row[624:632], initial[624:632])

    def test_assembly_controls_correspond_to_the_changed_slot(self):
        self.assertEqual(output("both"), output("restore_error"))
        self.assertNotEqual(output("both"), output("save_error"))
        for mode in g.CONTROLS:
            group = g.observations(output(control=mode), LABELS, "both", mode)
            self.assertEqual(group["save_mask_calls"], 320 if mode == "zero" else 160)
            self.assertEqual(group["restore_mask_calls"], group["save_mask_calls"])
            self.assertEqual(len(group["changed_rows"]), {"original": 0, "zero": 160}.get(mode, 400))
        fp = g.expected(0, LABELS, "both", "fp")
        self.assertEqual(fp[440:448], fp[448:456])
        self.assertEqual(fp[1432:1440], fp[1440:1448])
        gpr = g.expected(0, LABELS, "both", "gpr")
        self.assertNotEqual(gpr[360:368], gpr[368:376])
        self.assertEqual(gpr[1360:1368], gpr[1368:1376])

    def test_zero_input_and_zero_mutant_output_are_distinct(self):
        # Zero must be mapped to one by longjmp.c. The changed GNU add
        # returns zero for -1, and still reaches the second observation.
        zero = g.expected(4, LABELS, "both", "original")
        self.assertEqual(struct.unpack_from("<q", zero, 688), (0,))
        self.assertEqual(struct.unpack_from("<q", zero, 1248), (1,))
        self.assertEqual(struct.unpack_from("<q", zero, 1848), (1,))
        mutant = g.expected(3, LABELS, "both", "value")
        self.assertEqual(struct.unpack_from("<q", mutant, 1248), (0,))
        self.assertEqual(struct.unpack_from("<q", mutant, 1848), (-1,))
        self.assertEqual(struct.unpack_from("<Q", mutant, 632), (2,))

    def test_corruption_and_missing_rows_refused(self):
        data = bytearray(output())
        for at in (0, 8, 16, 24, 32, 56, 64, 72, 272, 280, 488, 492, 496, 624, 632, 640, 664, 672, 688,
                   696, 720, 728, 736, 744, 968, 984, 1000, 1240, 1248, 1488, 1496, 1840, 1848, -1):
            data[at] ^= 1
            self.assertRaises(ValueError, g.compare, data, LABELS, "both", "original")
            data[at] ^= 1
        for raw in (b"", data[:-1], data + b"\0", data[1856:] + data[:1856]):
            self.assertRaises(ValueError, g.compare, raw, LABELS, "both", "original")
        self.assertRaises(ValueError, g.compare, data, LABELS, "unknown", "original")

    def test_prelink_alias_references_and_stack_offsets(self):
        header = bytearray(64)
        struct.pack_into("<16sHHI", header, 0, b"\x7fELF\x02\x01\x01", 1, 243, 1)
        struct.pack_into("<I", header, 48, 5)
        with patch.object(g.jump, "cross_elf") as new:
            new.return_value.return_value = Routes()
            g.references(header)
            for i in (0, 1, 2, 3, 48, 240, 1199, 1200):
                for field, delta in ((0, 8), (1, 1), (1, 1 << 32), (2, 16)):
                    elf = new.return_value.return_value = Routes()
                    row = list(elf.rows[i])
                    row[field] += delta
                    elf.rows[i] = tuple(row)
                    self.assertRaises(ValueError, g.references, header)
            elf = new.return_value.return_value = Routes()
            elf.rows.pop()
            self.assertRaises(ValueError, g.references, header)

    def test_omitted_objects_require_refusal_and_are_never_run(self):
        for linker in ("bfd", "lld"):
            step = Mock()
            with patch.object(g, "refusal") as check, patch.object(Path, "read_bytes", return_value=b""):
                g.omissions(step, Path("test"), linker, "owned")
            self.assertEqual([c.args[2] for c in check.call_args_list], [
                SAVES, RESTORES, ("__longjmp",), ("__sigjmp_save",)])
            prefix = b"undefined reference to \x60" if linker == "bfd" else b"lld: error: undefined symbol: "
            suffix = b"'" if linker == "bfd" else b""
            messages = [prefix + name.encode() + suffix for name in SAVES]
            g.refusal(b"\n".join(messages), linker, SAVES)
            self.assertRaises(ValueError, g.refusal, b"\n".join(messages[1:]), linker, SAVES)
            self.assertRaises(ValueError, g.refusal, messages[-1], linker, ("_setjmp",))
            self.assertEqual([c.args[0] for c in step.call_args_list], [linker]*4)
            self.assertEqual([c.args[4] for c in step.call_args_list],
                             ["_setjmp", "__libc_siglongjmp", "__longjmp", "__sigjmp_save"])
            for i, name in enumerate(("save-original.o", "longjmp-owned.o", "restore-original.o", "sigjmp-owned.o")):
                self.assertNotIn(name, step.call_args_list[i].args[2])

    def test_missing_receipt_failure_retained_once(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "new"
            missing = str(out / "absent")
            args = ["test", "--output", str(out), "--jump-asm", missing, "--jumps", missing]
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(g.main(), 1)
                data = (out / "report.json").read_bytes()
                report = json.loads(data)
                self.assertEqual(report["status"], "FAILED")
                self.assertEqual(report["commands"], [])
                self.assertFalse(report["provider_qualified"])
                self.assertFalse(report["returns_twice_qualified"])
                self.assertEqual(len(report["failures"]), 1)
                self.assertRaises(SystemExit, g.main)
                self.assertEqual((out / "report.json").read_bytes(), data)


if __name__ == "__main__":
    unittest.main()
