"""ILP32 audit controls for the offline source release and CI suite."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_inventory
import ilp32_layout as typed


class Metadata:
    """Small stand-in for the C API. The full audit parses the real modules."""

    def __init__(self, flags, width=32):
        self.flags = flags
        self.width = width
        self.parts = {}

    def GetNamedMetadataNumOperands(self, module, name):
        return len(self.flags)

    def GetNamedMetadataOperands(self, module, name, nodes):
        for i in range(len(nodes)):
            nodes[i] = i + 1

    def GetMDNodeNumOperands(self, node):
        return len(self.flags[node - 1])

    def GetMDNodeOperands(self, node, parts):
        for i, value in enumerate(self.flags[node - 1]):
            parts[i] = node * 3 + i
            self.parts[parts[i]] = value

    def IsAMDString(self, value):
        return isinstance(self.parts[value], str)

    def IsAConstantInt(self, value):
        return type(self.parts[value]) is int

    def TypeOf(self, value):
        return self.width

    def GetIntTypeWidth(self, ty):
        return ty

    def ConstIntGetZExtValue(self, value):
        if self.width != 32:
            raise AssertionError("read wide metadata before checking the type")
        return self.parts[value]

    def GetMDString(self, value):
        return self.parts[value]

    def string(self, getter, value, length):
        return getter(value)


class LayoutTests(unittest.TestCase):
    def test_target_layout_endianness_and_type_sizes(self):
        for isa, other in (("armv7", "i686"), ("i686", "armv7")):
            good = [typed.TRIPLES[isa], typed.LAYOUTS[isa], True, 4, typed.SIZES[isa]]
            record = typed.check_layout(isa, *good)
            self.assertEqual((record["pointer_bits"], record["index_bits"]), (32, 32))
            self.assertEqual(record["types"]["double"]["abi_alignment"], 4 if isa == "i686" else 8)
            if isa == "i686":
                self.assertEqual(record["types"]["x86_fp80"],
                                 dict(store_bytes=10, allocation_bytes=12, abi_alignment=4))
            for index, wrong in [(0, typed.TRIPLES[other]), (1, typed.LAYOUTS[other]),
                                 (1, good[1].replace("p:32:32", "p:32:32:32:16")),
                                 (2, False), (3, 8), (4, dict(good[4], i64=(8, 8, 1)))]:
                values = good.copy()
                values[index] = wrong
                with self.assertRaisesRegex(ValueError, "layout"):
                    typed.check_layout(isa, *values)

    def test_flags_are_unique_typed_and_bound_to_the_original_startup_unit(self):
        for isa, flag in [("i686", (1, "NumRegisterParameters", 0)), ("armv7", (1, "min_enum_size", 4))]:
            base = [flag, (1, "wchar_size", 4), (8, "PIC Level", 2)]
            startup = [*base, (7, "PIE Level", 2)]
            self.assertEqual(typed.flags(Metadata(base), 1, isa, "src/a.c")[0],
                             {"name": flag[1], "behavior_i32": 1, "value_i32": flag[2]})
            self.assertEqual(len(typed.flags(Metadata(startup), 1, isa, "crt/crt1.c")), 4)
            with self.assertRaisesRegex(ValueError, "missing"):
                typed.flags(Metadata(base), 1, isa, "crt/crt1.c")
            with self.assertRaisesRegex(ValueError, "i32"):
                typed.flags(Metadata(base, 64), 1, isa, "src/a.c")
            variants = [startup, base[1:], base[:-1], base + [flag], base + [(1, "other", 4)]]
            for bad in [(1, flag[1], 1), (7, flag[1], flag[2]), (1, flag[1], "0"),
                        (1, 0, flag[2]), (1, flag[1])]:
                variants.append([bad, *base[1:]])
            variants.extend([[flag, (1, "wchar_size", 2), base[-1]], [*base[:2], (7, "PIC Level", 2)]])
            for variant in variants:
                with self.subTest(isa=isa, flags=variant), self.assertRaises(ValueError):
                    typed.flags(Metadata(variant), 1, isa, "src/a.c")

    def test_record_checks_input_digest_and_serialized_target_and_flags(self):
        reader = object.__new__(typed.Reader)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "input.ll"
            path.write_bytes(b"source")
            ir = build_inventory.info(path)
            layout = {"triple": "original", "data_layout": "layout"}
            record = {"layout": layout, "flags": [1]}
            for audit, readback in [(dict(layout, triple="crossed"), record),
                                    (layout, dict(record, flags=[2]))]:
                with patch.object(reader, "parse", side_effect=[(record, b"bc"), (readback, None)]), \
                        patch.object(typed.llvm, "audit_bitcode", return_value=audit), \
                        self.assertRaises(ValueError):
                    reader.inspect("i686", "a.c", ir)
            path.write_bytes(b"edited")
            with self.assertRaisesRegex(ValueError, "changed after capture"):
                reader.inspect("i686", "a.c", ir)

    @patch.object(typed, "Reader")
    def test_failed_records_survive_and_missing_units_cannot_pass(self, reader):
        def item(i):
            return {"kind": "c", "source": "a.c", "ir": {"id": i}, "id": i}

        def good():
            return {"flags": [{"name": "PIE Level"}], "layout": {}}

        rows = [{"kind": "assembly"}, item(1), item(1), item(2), item(3)]
        reader.return_value.inspect.side_effect = [ValueError("wrong profile"), good(), good(), good()]
        result = typed.check_all(rows, "i686", None, None)
        self.assertFalse(result["complete"])
        self.assertNotIn("typed_frontend", rows[0])
        self.assertEqual(rows[1]["typed_frontend"]["error"], "wrong profile")
        self.assertIn("duplicate", rows[2]["typed_frontend"]["error"])
        self.assertEqual(result["verified_round_trips"], 2)
        self.assertFalse(typed.check_all([], "i686", None, None)["complete"])
        self.assertFalse(typed.check_all([item(3)], "i686", None, None)["complete"])


if __name__ == "__main__":
    unittest.main()
