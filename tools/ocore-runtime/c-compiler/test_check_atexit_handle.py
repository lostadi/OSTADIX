"""Static CRT selection, pointer relocation and original atexit load controls."""
import copy
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("handle", Path(__file__).with_name("check_atexit_handle.py"))
handle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(handle)

# Captured GCC .text, original PIE symbol addresses and linked bytes before the tail transfer.
CASES = (
    (62, "f30f1efa488b150000000031f6e900000000", 0x1adb0, 0x22198, "f30f1efa488b15dd73000031f6", 6),
    (183, "fd7bbfa902000090010080d2fd030091fd7bc1a8420040f900000014", 0x33cd0, 0x54368,
     "fd7bbfa9020100b0010080d2fd030091fd7bc1a842b441f9", 20),
    (243, "411122e4000822641706000003360600814541011703000067000300", 0x1ff50, 0x22588,
     "411122e400082264172600000336066381454101", 12),
)


class HandleTests(unittest.TestCase):
    def test_ambiguous_and_truncated_load_mappings(self):
        elf = object.__new__(handle.Elf)
        elf.raw = bytes(8192)
        first = (1, 4, 0, 0, 0, 4000, 4096, 4096)
        second = (1, 6, 4096, 4096, 0, 4096, 8192, 4096)
        elf.segments = [first, second]
        elf.check_loads()
        for index, value in ((1, 7), (2, 8192), (3, 0), (5, 4097), (6, 4095), (7, 0), (7, 4097)):
            changed = list(second)
            changed[index] = value
            elf.segments = [first, changed]
            with self.assertRaisesRegex(ValueError, "PT_LOAD"):
                elf.check_loads()
        elf.segments = [(*first[:6], 4097, 4096), second]
        with self.assertRaisesRegex(ValueError, "PT_LOAD"):
            elf.check_loads()

    def test_linked_argument_bytes_and_wrong_register(self):
        for machine, text, pc, addr, linked, pos in CASES:
            data = bytearray.fromhex(text)
            self.assertEqual(handle.prefix(machine, data, pc, addr), bytes.fromhex(linked))
            self.assertNotEqual(handle.prefix(machine, data, pc, addr + 8), bytes.fromhex(linked))
            with self.assertRaises(ValueError):
                handle.prefix(machine, data, pc, 1 << 46)
            data[pos] ^= 8 if machine == 62 else 1
            with self.assertRaises(ValueError):
                handle.prefix(machine, data, pc, addr)

    def test_unaligned_entry_or_changed_instruction_boundaries(self):
        for machine, text, pc, addr, *_ in CASES:
            original = bytes.fromhex(text)
            if machine != 62:
                with self.assertRaises(ValueError):
                    handle.prefix(machine, original, pc + 1, addr)
            # Reported load bytes alone could be part of a longer instruction.
            changed = bytes.fromhex("909048b8") + original[4:]
            with self.assertRaisesRegex(ValueError, "different member"):
                handle.inspect(b"", changed, changed, machine)

    def test_riscv_signed_low_displacement(self):
        text = bytes.fromhex(CASES[2][1])
        result = handle.prefix(243, text, 0x1000, 0x1808)
        self.assertEqual(struct.unpack_from("<II", result, 8), (0x1617, 0x80063603))

    def test_hidden_self_pointer_only(self):
        elf = mock.Mock(index={".data.rel.local": 1}, sections=[(), (0, 1, 3, 0, 0, 8, 0, 0, 8)])
        elf.data.return_value = bytes(8)
        for machine, (_, absolute, _) in handle.CRT.items():
            elf.symbol.side_effect = {handle.HANDLE: (3, 17, 2, 1, 0, 0), "crtstuff.c": (1, 4)}.__getitem__
            row = (0, (3 << 32) | absolute, 0)
            elf.relocations.return_value = [row]
            self.assertEqual(handle.crt_slot(elf, machine)["relocation"], row)
            for changed in ([], [row, row], [(8, row[1], 0)], [(0, absolute, 0)], [(0, row[1], 1)]):
                elf.relocations.return_value = changed
                with self.assertRaises(ValueError):
                    handle.crt_slot(elf, machine)
            elf.relocations.return_value = [row]
            elf.symbol.side_effect = {handle.HANDLE: (3, 17, 0, 1, 0, 0)}.__getitem__
            with self.assertRaises(ValueError):
                handle.crt_slot(elf, machine)

    def test_loader_tables_not_just_data_words(self):
        def probe(machine, info, addend=512, plt=600, extra=()):
            tags = [(2, 24), (7, 256), (8, 24), (9, 24), (20, 7), (23, 280), (0x6ffffff9, 1), *extra, (0, 0)]
            jump = {62: 7, 183: 1026, 243: 5}[machine]
            raw = bytearray(700)
            for i, item in enumerate(tags):
                struct.pack_into("<qQ", raw, 16 * i, *item)
            struct.pack_into("<QQqQQq", raw, 256, 512, info, addend, plt, (1 << 32) | jump, 0)
            elf = object.__new__(handle.Elf)
            elf.raw = raw
            elf.segments = [(2, 6, 0, 0, 0, 16 * len(tags), 160, 8), (1, 6, 0, 0, 0, 700, 700, 8)]
            return handle.relative(elf, machine, 512)

        for machine, (_, _, relative) in handle.CRT.items():
            self.assertEqual(probe(machine, relative)["relocation"], (512, relative, 512))
            for changes in (dict(info=relative | 1 << 32), dict(info=relative + 1), dict(addend=0),
                            dict(plt=512), dict(plt=519), dict(extra=[(36, 600)]), dict(extra=[(7, 256)])):
                with self.assertRaises(ValueError):
                    probe(machine, **{"info": relative, **changes})

    def test_provider_requires_ordered_file_and_matching_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            original = root / "crtbeginS.o"
            original.write_bytes(b"fixture")
            item = handle.pin(original)
            snapshot = root / "native-inputs" / item["sha256"]
            snapshot.parent.mkdir()
            snapshot.write_bytes(original.read_bytes())
            argv = ["-pie", str(original)]
            row = dict(original=item, snapshot=handle.pin(snapshot), spelling=argv[1])
            first = dict(spelling="Scrt1.o", original=dict(sha256="1" * 64), snapshot=dict(sha256="1" * 64))
            second = dict(first, spelling="crti.o")
            order = dict(index=1, kind="file", spelling=argv[1], artifact=item)
            event = dict(argv=argv, expanded_argv=argv,
                         native_linkage=dict(ordered_argv=argv, providers=[first, second, row]),
                         link_inputs=dict(expanded_argv=argv, ordered=[order], files=[item]))
            with mock.patch.dict(handle.CRT, {62: (item["sha256"], 1, 8)}):
                self.assertEqual(handle.selected(event, root, 62)[1], b"fixture")
                alias = dict(row, spelling="alias.o")
                for providers in ([row, first], [first, second, row, row], [first, second], [first, second, row, alias]):
                    changed = copy.deepcopy(event)
                    changed["native_linkage"]["providers"] = providers
                    with self.assertRaises(ValueError):
                        handle.selected(changed, root, 62)
                with self.assertRaises(ValueError):
                    handle.selected(dict(event, link_inputs=dict(event["link_inputs"], ordered=[])), root, 62)
                snapshot.write_bytes(b"changed")
                with self.assertRaisesRegex(handle.check.Unmet, "pin"):
                    handle.selected(event, root, 62)


if __name__ == "__main__":
    unittest.main()
