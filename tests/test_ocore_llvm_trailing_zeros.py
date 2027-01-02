"""LLVM scalar cttz source, poison controls, integer graph and direct users."""
from copy import deepcopy
import itertools
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_thread_pointer as fixtures
from tests.ocore_llvm_source_inventory import InventoryMismatch, check_inventory


def fixture(width=32, flag="true", arg="%x"):
    return f"""
declare i{width} @llvm.cttz.i{width}(i{width}, i1 immarg)
define i{width} @count(i{width} %x, i{width} %y) strictfp {{
  %r = tail call i{width} @llvm.cttz.i{width}(i{width} {arg}, i1 {flag})
  ret i{width} %r
}}
"""


def evaluate(block, width, value):
    values = {0: value}
    mask = (1 << width) - 1

    def operand(item):
        return int(item["bits"]) if item["kind"] == "int" else values[item["id"]]

    for row in block["instructions"]:
        op = row["operation"]
        if op["op"] == "freeze":
            result = operand(op["value"])
        elif op["op"] == "binary":
            a, b = operand(op["lhs"]), operand(op["rhs"])
            result = {"and": a & b, "xor": a ^ b, "sub": a - b}[op["kind"]]
        elif op["op"] == "integer_population_count":
            result = operand(op["value"]).bit_count()
        else:
            raise AssertionError(op)
        values[row["result"]["id"]] = result & mask
    return operand(block["terminator"]["value"])


class TrailingZeroTests(unittest.TestCase):
    setUpClass = classmethod(fixtures.ThreadPointerTests.setUpClass.__func__)
    setUp = fixtures.ThreadPointerTests.setUp
    write = fixtures.ThreadPointerTests.write
    bitcode = fixtures.ThreadPointerTests.bitcode

    def imported(self, path):
        module = importer.import_module(path, self.library, expected_sha256=self.library_sha256)
        source = self.reader.read(path)
        proof = check_inventory(source, module)
        self.assertFalse(proof["executable_semantics_qualified"])
        return module, source

    def test_both_flags_every_low_bit_and_zero_text_and_bitcode(self):
        for triple, width, flag in itertools.product(baseline.TRIPLES, (32, 64), ("true", "false")):
            text = self.write(fixture(width, flag), triple)
            for path in (text, self.bitcode(text)):
                with self.subTest(triple=triple, width=width, flag=flag, extension=path.suffix):
                    module, source = self.imported(path)
                    decl, fn = module["functions"]
                    self.assertEqual(decl["intrinsic"], f"llvm.cttz.i{width}")
                    self.assertEqual(source["functions"][decl["name"]]["intrinsic_id"], 74)
                    [note] = [s for s in module["provenance"]["refinements"] if s.startswith("cttz-v1 ")]
                    self.assertIn('"zero_is_poison":' + flag, note)
                    [block] = fn["blocks"]
                    # True/zero checks the selected poison refinement only.
                    self.assertEqual(evaluate(block, width, 0), width)
                    for low in range(width):
                        for value in (1 << low, (1 << width) - (1 << low)):
                            self.assertEqual(evaluate(block, width, value), low)

    def test_source_widths_counts_and_sites_keep_integer_types(self):
        module, source = self.imported(self.write(fixture()))
        for field, value in (
                ("width", True), ("width", 1.0), ("flag_type", True),
                ("fast_math", 1), ("fast_math", False),
                ("use_count", True), ("block", False), ("direct_returns", [False])):
            changed = deepcopy(source)
            [site] = changed["functions"]["count"]["intrinsic_sites"]
            if field == "width":
                site["args"][1]["type"]["bits"] = value
            elif field == "flag_type":
                site["arg_types"][1]["bits"] = value
            else:
                site[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(InventoryMismatch):
                check_inventory(changed, module)

    def test_one_stable_choice_before_reusing_the_argument(self):
        for arg in ("undef", "poison"):
            text = self.write(fixture(64, arg=arg))
            for path in (text, self.bitcode(text)):
                module, _ = self.imported(path)
                rows = module["functions"][1]["blocks"][0]["instructions"]
                self.assertEqual([r["operation"]["op"] for r in rows],
                                 ["freeze", "binary", "binary", "binary", "integer_population_count"])
                self.assertEqual(rows[0]["operation"]["value"]["kind"], arg)
                for row in rows[1:3]:
                    self.assertEqual(row["operation"]["lhs"], dict(kind="value", id=rows[0]["result"]["id"]))

    def test_mutated_graph_flags_users_and_declaration_are_rejected(self):
        for width in (32, 64):
            module, source = self.imported(self.write(fixture(width)))
            for index, field, value in (
                    (0, "value", dict(kind="value", id=1)), (1, "flags", ["nuw"]),
                    (1, "kind", "add"), (2, "lhs", dict(kind="value", id=0)),
                    (2, "kind", "or"), (3, "kind", "xor"),
                    (4, "op", "freeze"), (4, "value", dict(kind="value", id=0))):
                changed = deepcopy(module)
                changed["functions"][1]["blocks"][0]["instructions"][index]["operation"][field] = value
                with self.subTest(width=width, index=index, field=field), self.assertRaises(InventoryMismatch):
                    check_inventory(source, changed)
            for fault in ("literal", "result", "abi", "missing", "duplicate", "flag", "site"):
                changed = deepcopy(module)
                decl, fn = changed["functions"]
                [block] = fn["blocks"]
                notes = changed["provenance"]["refinements"]
                [note] = [s for s in notes if s.startswith("cttz-v1 ")]
                if fault == "literal":
                    block["instructions"][2]["operation"]["rhs"]["bits"] = "1"
                elif fault == "result":
                    block["terminator"]["value"]["id"] = block["instructions"][3]["result"]["id"]
                elif fault == "abi":
                    decl["signature"]["result_attributes"] = ["inreg"]
                elif fault == "duplicate":
                    notes.append(note)
                else:
                    notes.remove(note)
                    if fault == "flag":
                        notes.append(note.replace("true", "false"))
                    elif fault == "site":
                        notes.append(note.replace('"block":0', '"block":1'))
                with self.subTest(width=width, fault=fault), self.assertRaises(InventoryMismatch):
                    check_inventory(source, changed)

    def test_return_identifiers_keep_integer_types(self):
        for body, value in ((fixture(), 2.0), (fixture().replace(", i32 %y", ""), True)):
            module, source = self.imported(self.write(body))
            returned = module["functions"][1]["blocks"][0]["terminator"]["value"]
            self.assertEqual(returned["id"], value)
            returned["id"] = value
            with self.subTest(value=value), self.assertRaises(InventoryMismatch):
                check_inventory(source, module)

    def test_multiple_sites_cannot_swap_flags_or_consumers(self):
        body = fixture().replace("ret i32 %r", """%s = call i32 @llvm.cttz.i32(i32 %y, i1 false)
  %t = sub i32 %r, %s
  ret i32 %t""")
        module, source = self.imported(self.write(body))
        for fault in ("swap", "share", "flags"):
            changed = deepcopy(module)
            rows = changed["functions"][1]["blocks"][0]["instructions"]
            op = rows[-1]["operation"]
            if fault == "swap":
                op["lhs"], op["rhs"] = op["rhs"], op["lhs"]
            elif fault == "share":
                rows[9]["operation"]["value"] = rows[4]["operation"]["value"]
            else:
                notes = changed["provenance"]["refinements"]
                for i, note in enumerate(notes):
                    if note.startswith("cttz-v1 "):
                        notes[i] = note.replace("true", "false") if "true" in note else note.replace("false", "true")
            with self.subTest(fault=fault), self.assertRaises(InventoryMismatch):
                check_inventory(source, changed)

    def test_unsupported_signature_control_and_untracked_users(self):
        body = fixture()
        for changed in (
                fixture(16), fixture(128), fixture(flag="undef"), fixture(flag="poison"),
                body.replace("declare ", "declare hidden "), body.replace("declare ", "declare fastcc "),
                body.replace("tail call i32", "tail call fastcc i32"),
                body.replace("tail call i32", "tail call signext i32"),
                body.replace("tail call", "musttail call"),
                body.replace("true)", "true) noreturn"), body.replace("true)", "true) returns_twice"),
                body.replace("true)", 'true) [ "deopt"(i32 0) ]'),
                body.replace("ret i32 %r", "store volatile i32 %r, ptr null\n  ret i32 0"),
                "declare void @use(i32)\n" + body.replace("ret i32 %r", "call void @use(i32 %r)\n  ret i32 0")):
            with self.subTest(changed=changed):
                path = self.write(changed)
                with self.assertRaises(importer.ImportFailure):
                    importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(path)


if __name__ == "__main__":
    unittest.main()
