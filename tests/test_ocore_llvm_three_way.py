"""Check i32 three-way comparison imports and independent typed graph bindings."""

from copy import deepcopy
import itertools
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_thread_pointer as fixtures
from tests.ocore_llvm_source_inventory import InventoryMismatch, check_inventory


def fixture(kind, lhs="%a", rhs="%b"):
    return f"""
declare range(i32 -1, 2) i32 @llvm.{kind}.i32.i32(i32, i32)
define range(i32 -1, 2) i32 @compare(i32 %a, i32 %b) strictfp {{
  %r = tail call i32 @llvm.{kind}.i32.i32(i32 {lhs}, i32 {rhs})
  ret i32 %r
}}
"""


def signed(n):
    return n if n < 1 << 31 else n - (1 << 32)


def evaluate(function, lhs, rhs):
    """Exercise the imported integer graph on defined inputs only."""
    values = {p["id"]: v for p, v in zip(function["params"], (lhs, rhs), strict=True)}

    def operand(arg):
        return int(arg["bits"]) if arg["kind"] == "int" else values[arg["id"]]

    [block] = function["blocks"]
    for item in block["instructions"]:
        op = item["operation"]
        if op["op"] == "freeze":
            result = operand(op["value"])
        elif op["op"] == "i_cmp":
            a, b = operand(op["lhs"]), operand(op["rhs"])
            result = {"eq": a == b, "slt": signed(a) < signed(b), "ult": a < b}[op["predicate"]]
        elif op["op"] == "select":
            result = operand(op["on_true"] if operand(op["condition"]) else op["on_false"])
        else:
            raise AssertionError(op)
        values[item["result"]["id"]] = result
    return signed(operand(block["terminator"]["value"]))


class ThreeWayComparisonTests(unittest.TestCase):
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

    def test_exact_comparison_over_signed_boundary_text_and_bitcode(self):
        edges = (0, 1, 2, 0x7ffffffe, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
        for target, kind in itertools.product(baseline.TRIPLES, ("scmp", "ucmp")):
            path = self.write(fixture(kind), target)
            for src in (path, self.bitcode(path)):
                with self.subTest(target=target, kind=kind, suffix=src.suffix):
                    module, source = self.imported(src)
                    decl, fn = module["functions"]
                    self.assertEqual(decl["intrinsic"], f"llvm.{kind}.i32.i32")
                    self.assertEqual(source["functions"][decl["name"]]["intrinsic_id"], 326 if kind == "scmp" else 376)
                    self.assertTrue(any("nocreateundeforpoison=0" in s for s in module["provenance"]["refinements"]))
                    for a, b in itertools.product(edges, repeat=2):
                        x, y = (signed(a), signed(b)) if kind == "scmp" else (a, b)
                        self.assertEqual(evaluate(fn, a, b), (x > y) - (x < y), (a, b))

    def test_separate_freezes_for_poison_undef_and_equal_operands(self):
        for lhs, rhs in (("poison", "undef"), ("undef", "poison"), ("%a", "%a"), ("-1", "0")):
            path = self.write(fixture("ucmp", lhs, rhs))
            for src in (path, self.bitcode(path)):
                with self.subTest(lhs=lhs, rhs=rhs, suffix=src.suffix):
                    module, source = self.imported(src)
                    rows = module["functions"][1]["blocks"][0]["instructions"]
                    self.assertEqual([r["operation"]["op"] for r in rows],
                                     ["freeze", "freeze", "i_cmp", "i_cmp", "select", "select"])
                    self.assertNotEqual(rows[0]["result"]["id"], rows[1]["result"]["id"])
                    rows[1]["result"]["id"] = rows[0]["result"]["id"]
                    with self.assertRaises(InventoryMismatch):
                        check_inventory(source, module)

    def test_graph_mutations_and_missing_declaration_are_refused(self):
        for kind, other in (("ucmp", "slt"), ("scmp", "ult")):
            module, source = self.imported(self.write(fixture(kind)))
            for row, field, value in (
                    (0, "value", dict(kind="value", id=1)), (1, "value", dict(kind="value", id=0)),
                    (2, "predicate", other), (3, "predicate", "ne"), (3, "lhs", dict(kind="value", id=0)),
                    (4, "condition", dict(kind="value", id=0)), (5, "flags", [])):
                with self.subTest(kind=kind, row=row, field=field), self.assertRaises(InventoryMismatch):
                    changed = deepcopy(module)
                    changed["functions"][1]["blocks"][0]["instructions"][row]["operation"][field] = value
                    check_inventory(source, changed)
            for row, field in ((4, "on_true"), (4, "on_false"), (5, "on_true")):
                changed = deepcopy(module)
                changed["functions"][1]["blocks"][0]["instructions"][row]["operation"][field]["bits"] = "2"
                with self.assertRaises(InventoryMismatch):
                    check_inventory(source, changed)
            for change in range(8):
                with self.subTest(kind=kind, change=change), self.assertRaises(InventoryMismatch):
                    changed = deepcopy(module)
                    decl, fn = changed["functions"]
                    [block] = fn["blocks"]
                    rows = block["instructions"]
                    if change == 0:
                        changed["functions"].remove(decl)
                    elif change == 1:
                        decl["intrinsic"] = None
                    elif change == 2:
                        rows[2]["result"]["ty"] = rows[0]["result"]["ty"]
                    elif change == 3:
                        block["terminator"]["value"]["id"] = rows[4]["result"]["id"]
                    elif change == 4:
                        rows.append(dict(deepcopy(rows[0]), result=dict(rows[0]["result"], id=100)))
                    elif change == 5:
                        del rows[4]
                    elif change == 6:
                        rows[2]["operation"]["lhs"]["id"] = True
                    else:
                        decl["signature"]["abi"] = "fastcc"
                    check_inventory(source, changed)
            wrong = deepcopy(source)
            wrong["functions"][module["functions"][0]["name"]]["intrinsic_id"] = 1
            with self.assertRaises(InventoryMismatch):
                check_inventory(wrong, module)

    def test_consumer_identity_and_internal_uses_are_bound(self):
        for kind in ("scmp", "ucmp"):
            body = fixture(kind).replace("ret i32 %r", "%s = add i32 %r, %a\n  ret i32 %s")
            module, source = self.imported(self.write(body))
            for change in ("first", "second", "inner", "parameter", "swap", "escape"):
                with self.subTest(kind=kind, change=change), self.assertRaises(InventoryMismatch):
                    changed = deepcopy(module)
                    rows = changed["functions"][1]["blocks"][0]["instructions"]
                    add = rows[-1]["operation"]
                    if change == "swap":
                        add["lhs"], add["rhs"] = add["rhs"], add["lhs"]
                    elif change == "escape":
                        add["rhs"]["id"] = rows[0]["result"]["id"]
                    elif change == "parameter":
                        add["lhs"]["id"] = 0
                    else:
                        index = {"first": 0, "second": 1, "inner": 4}[change]
                        add["lhs"]["id"] = rows[index]["result"]["id"]
                    check_inventory(source, changed)

    def test_store_order_value_pointer_and_declaration_attributes_are_bound(self):
        body = fixture("scmp").replace("@compare(i32 %a, i32 %b)", "@compare(i32 %a, i32 %b, ptr %p, ptr %q)")
        body = body.replace("ret i32 %r", """store i32 %r, ptr %p, align 4
  store i32 %b, ptr %q, align 4
  ret i32 %a""")
        module, source = self.imported(self.write(body))
        for field in ("value", "pointer", "result_attributes", "param_attributes"):
            with self.subTest(field=field), self.assertRaises(InventoryMismatch):
                changed = deepcopy(module)
                decl, fn = changed["functions"]
                first, second = [row["operation"] for row in fn["blocks"][0]["instructions"][-2:]]
                if field.endswith("attributes"):
                    decl["signature"][field] = ["inreg"] if field == "result_attributes" else [["inreg"], []]
                else:
                    first[field], second[field] = second[field], first[field]
                check_inventory(source, changed)
        for unsupported in (body.replace("store i32 %r", "store volatile i32 %r"),
                            body.replace("store i32 %r", "store atomic i32 %r").replace("ptr %p, align", "ptr %p seq_cst, align"),
                            "declare void @use(i32)\n" + body.replace("store i32 %r, ptr %p, align 4", "call void @use(i32 %r)")):
            path = self.write(unsupported)
            with self.assertRaises(importer.ImportFailure):
                importer.import_module(path, self.library, expected_sha256=self.library_sha256)
            with self.assertRaises(InventoryMismatch):
                self.reader.read(path)

    def test_multiple_sites_cannot_share_synthetic_operations(self):
        body = fixture("scmp").replace("ret i32 %r", """%s = call i32 @llvm.scmp.i32.i32(i32 %a, i32 %b)
  %t = select i1 true, i32 %r, i32 %s
  ret i32 %t""")
        module, source = self.imported(self.write(body))
        rows = module["functions"][1]["blocks"][0]["instructions"]
        self.assertEqual(len(rows), 13)
        rows[11]["operation"]["condition"]["id"] = rows[2]["result"]["id"]
        with self.assertRaises(InventoryMismatch):
            check_inventory(source, module)

    def test_noncanonical_signatures_and_call_contracts_fail_closed(self):
        body = fixture("scmp")
        for label, changed in (
                ("width", body.replace("i32", "i64")),
                ("result", body.replace("scmp.i32.i32", "scmp.i64.i32").replace("range(i32 -1, 2) i32", "i64")
                 .replace("tail call i32", "tail call i64").replace("ret i32", "ret i64")),
                ("vector", body.replace("range(i32 -1, 2) ", "").replace("scmp.i32.i32", "scmp.v2.v2")
                 .replace("i32", "<2 x i32>").replace("scmp.v2.v2", "scmp.v2i32.v2i32")),
                ("declaration ABI", body.replace("declare ", "declare fastcc ")),
                ("visibility", body.replace("declare ", "declare hidden ")),
                ("noreturn", body.replace("i32 %b)\n", "i32 %b) noreturn\n")),
                ("returns_twice", body.replace("i32 %b)\n", "i32 %b) returns_twice\n")),
                ("call ABI", body.replace("tail call i32", "tail call fastcc i32")),
                ("extension", body.replace("tail call i32", "tail call signext i32")),
                ("bundle", body.replace("i32 %b)\n", 'i32 %b) [ "deopt"(i32 0) ]\n')),
                ("musttail", body.replace("tail call", "musttail call"))):
            with self.subTest(label=label):
                path = self.write(changed)
                with self.assertRaises(importer.ImportFailure):
                    importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(path)


if __name__ == "__main__":
    unittest.main()
