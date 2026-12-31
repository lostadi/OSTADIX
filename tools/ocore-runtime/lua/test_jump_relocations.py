"""Independent inert ELF fixtures for the three observed ldo.c transports."""
import importlib.util
from pathlib import Path
import struct
import unittest


SPEC = importlib.util.spec_from_file_location("jump_relocations", Path(__file__).with_name("jump_relocations.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)

# Bytes of the two observed windows at intentionally different text offsets.
WINDOWS = {
    "x86_64": (62, 0, 4, -4, 12, 26,
               "488945b0488b45b04889c7e8000000004889c089c0488945a8",
               "488945c8488b45c84889c748c7c00100000089c089c04889c6e8000000000f0b"),
    "aarch64": (183, 0, 283, 0, 12, 28,
                "a9031bf8a9035bf8e00309aa00000094e90300aa297d40d3a9831af8",
                "a9831cf8a9835cf8e00309aa290080d2297d40d3297d40d3e10309aa00000094000020d4"),
    "riscv64": (243, 5, 19, 0, 10, 26,
                "233854fa833204fb168597000000e7800000aa82821293d20202233454fa",
                "233454fc833284fc16858542821293d20202821293d20242968597000000e78000000000"),
}


def fixture(arch):
    machine, flags, kind, addend, save, restore, first, second = WINDOWS[arch]
    raw = bytearray(512 + 5 * 64)
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, b"\x7fELF\x02\x01\x01", 1, machine, 1, 0, 0,
                     512, flags, 64, 0, 0, 64, 5, 1)
    strings = (b"\0.strtab\0.text\0.rela.text\0.symtab\0luaD_rawrunprotected\0luaD_throw\0_setjmp\0_longjmp\0")
    raw[64:64 + len(strings)] = strings
    entries = [(b".strtab", 3, 0, 64, len(strings), 0, 0, 0), (b".text", 1, 6, 160, 96, 0, 0, 0),
               (b".symtab", 2, 0, 256, 120, 1, 1, 24), (b".rela.text", 4, 64, 376, 48, 3, 2, 24)]
    for i, (name, ty, attributes, offset, size, link, info, stride) in enumerate(entries, 1):
        struct.pack_into("<IIQQQQIIQQ", raw, 512 + 64 * i, strings.index(name), ty, attributes,
                         0, offset, size, link, info, 4 if ty == 1 else 1, stride)
    for i, name in enumerate((b"luaD_rawrunprotected", b"luaD_throw", b"_setjmp", b"_longjmp"), 1):
        params = (18, 2, 2, (i - 1) * 48, 48) if i <= 2 else (16, 0, 0, 0, 0)
        struct.pack_into("<IBBHQQ", raw, 256 + i * 24, strings.index(name), *params)
    prologue, ret, trap = {
        "x86_64": ("554889e5", "4889ec5dc3", "0f0b"),
        "aarch64": ("fd7bbfa9fd030091", "fd7bc1a8c0035fd6", "000020d4"),
        "riscv64": ("411106e422e00a84", "a260026441018280", "0000"),
    }[arch]
    for base, end in ((160, ret), (208, trap)):
        raw[base:base + len(prologue) // 2] = bytes.fromhex(prologue)
        raw[base + 48 - len(end) // 2:base + 48] = bytes.fromhex(end)
    for i, (start, field, code) in enumerate(((8, save, first), (56, restore, second))):
        window = bytes.fromhex(code)
        raw[160 + start:160 + start + len(window)] = window
        struct.pack_into("<QQq", raw, 376 + 24 * i, start + field, (i + 3) << 32 | kind, addend)
    return raw


class JumpRelocations(unittest.TestCase):
    def reject(self, changes):
        for arch in WINDOWS:
            for offset, value in changes:
                raw = fixture(arch)
                raw[offset] ^= value
                with self.subTest(arch=arch, offset=offset), self.assertRaises(ValueError):
                    jump.inspect(arch, raw)

    def test_providers_and_landing_offsets_are_object_relative_only(self):
        for arch, (save, restore) in {"x86_64": (24, 86), "aarch64": (24, 88), "riscv64": (26, 90)}.items():
            report = jump.inspect(arch, fixture(arch))
            self.assertEqual(report["save"]["call_end"], save)
            self.assertEqual(report["restore"]["call_end"], restore)
            self.assertEqual(report["save"]["landing"], "result_capture")
            self.assertEqual(report["restore"]["landing"], "trap")
            self.assertIs(report["provider_qualified"], False)
            self.assertIs(report["library_exposure_admitted"], False)

    def test_incorrect_machine_abi_class_section_types_links_and_truncation(self):
        self.reject([(4, 1), (5, 1), (16, 2), (18, 1), (48, 2),
                     (644, 1), (648, 1), (688, 4), (779, 128), (736, 2), (772, 1), (800, 2), (804, 1)])
        for arch in WINDOWS:
            with self.assertRaises(ValueError):
                jump.inspect(arch, fixture(arch)[:-1])

    def test_wrong_binding_provider_definition_caller_bounds_and_aliasing(self):
        self.reject([(284, 16), (285, 2), (286, 1), (288, 32), (296, 32),
                     (312, 32), (332, 16), (333, 1), (334, 2), (336, 1), (368, 1)])

    def test_crossed_duplicate_misaligned_or_wrong_kind_and_addend(self):
        self.reject([(376, 1), (384, 1), (388, 7), (392, 2),
                     (400, 1), (408, 1), (412, 7), (416, 2)])

    def test_overlapping_relocation_cannot_change_an_argument_or_capture(self):
        for arch in WINDOWS:
            raw = fixture(arch)
            struct.pack_into("<Q", raw, 768 + 32, 72)
            struct.pack_into("<QQq", raw, 424, 8, (1 << 32) | WINDOWS[arch][2], WINDOWS[arch][3])
            with self.assertRaisesRegex(ValueError, "overlaps"):
                jump.inspect(arch, raw)

    def test_changed_argument_register_call_result_spill_or_trap(self):
        for arch, values in WINDOWS.items():
            for start, text in zip((8, 56), values[-2:], strict=True):
                for i in range(len(bytes.fromhex(text))):
                    raw = fixture(arch)
                    raw[160 + start + i] ^= 1
                    with self.subTest(arch=arch, start=start, byte=i), self.assertRaisesRegex(ValueError, "transport"):
                        jump.inspect(arch, raw)

    def test_shifted_caller_even_when_window_still_fits(self):
        self.reject([(288, 1), (296, 1), (312, 1), (320, 1)])

    def test_window_match_alone_cannot_confirm_decode_boundaries(self):
        from copy import deepcopy
        calls = jump.inspect("x86_64", fixture("x86_64"))
        self.assertIs(calls["instruction_boundaries_verified"], False)
        decoded = {}
        for role in ("save", "restore"):
            site = calls[role]
            pc = site["function_start"]
            lines = decoded[role] = []
            for length in [1, 3, 4, *jump.WIDTHS["x86_64"][role], site["function_end"] - site["transport_end"]]:
                lines.append([pc, length, "callq 0" if pc == site["call_start"] else "other"])
                pc += length
        self.assertTrue(jump.boundaries("x86_64", deepcopy(calls), decoded)["instruction_boundaries_verified"])
        for edit in ("prefix", "swallow", "wrong opcode", "gap", "trailing"):
            altered = deepcopy(decoded)
            rows = altered["save"]
            if edit == "prefix":
                rows[2][1] -= 1
                rows[3][0] -= 1
                rows[3][1] += 1
            elif edit == "swallow":
                rows[5][1] += rows.pop(6)[1]
            elif edit == "wrong opcode":
                rows[6][2] = "jmp 0"
            elif edit == "gap":
                rows[1][0] += 1
            else:
                rows.pop()
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                jump.boundaries("x86_64", deepcopy(calls), altered)

    def test_worker_never_loads_an_unverified_library(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        with TemporaryDirectory() as directory:
            obj = Path(directory).resolve() / "input.o"
            obj.write_bytes(fixture("x86_64"))
            argv = ["worker", "--decode-trusted", "x86_64", str(obj), "0" * 64, str(obj),
                    jump.sha256(obj.read_bytes()).hexdigest()]
            with patch("sys.argv", argv), patch("ctypes.CDLL") as load:
                with self.assertRaisesRegex(ValueError, "library digest"):
                    jump.main()
                load.assert_not_called()

    def test_first_trap_cannot_shorten_the_throw_function(self):
        for arch in WINDOWS:
            raw = fixture(arch)
            site = jump.inspect(arch, raw)["restore"]
            struct.pack_into("<Q", raw, 320, site["transport_end"] - site["function_start"])
            with self.assertRaisesRegex(ValueError, "extent"):
                jump.inspect(arch, raw)
