"""Checks the static restore selection without running a guest or a compiler."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


def local(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


recipe = local("aarch64_longjmp_recipe")
fixtures = local("test_aarch64_setjmp_recipe")


def rows():
    # Only the real source can match the production digest. These inert
    # tokens preserve the record kinds around the BL, GOT pairs and CFI.
    records = [("preprocessor", '# 1 "test.S"')] * 131
    records.extend([("symbol", ".globl __longjmp"), ("symbol", ".type __longjmp,%function"),
                    ("alignment", ".p2align 6"), ("label", "__longjmp:")])
    records.extend([("cfi", ".cfi_restore x19")] * 79)
    for i in [136, 158, 162, 163, 164, *range(168, 182), *range(203, 213)]:
        records[i] = ("instruction", "nop")
    records[135] = ("cfi", ".cfi_startproc")
    records[163] = ("instruction", "bl helper")
    records[182] = ("preprocessor", '# 104 "test.S"')
    records[212] = ("instruction", "br x30")
    records[213] = ("cfi", ".cfi_endproc")
    records.append(("symbol", ".size __longjmp,.-__longjmp"))
    return records


class AArch64RestoreTests(fixtures.RecipeInputs):
    unit_id = "__longjmp"

    def setUp(self):
        records = rows()
        self.prepare(records)
        triples = [[i, kind, text] for i, (kind, text) in enumerate(records) if kind != "preprocessor"]
        self.assertEqual(len(triples), 83)
        self.production = recipe.RECORDS
        digest = recipe.identity(json.dumps(triples, separators=(",", ":")).encode())
        self.enterContext(patch.object(recipe, "RECORDS", digest["sha256"]))

    def test_selects_the_body_and_all_cfi(self):
        result = recipe.select(self.path, self.publish())
        self.assertEqual(result["schema"], "ocore-native-assembly-unit-recipe-v1")
        self.assertEqual(result["sections"], "gnu-elf-transfers")
        self.assertEqual(result["configured"], "__longjmp.s")
        self.assertEqual(result["selection"], dict(path="selection.json",
                         identity=recipe.identity((self.owner / "selection.json").read_bytes())))
        self.assertEqual(result["syntax_inventory"], self.report["selected_inventory"])
        body, = result["bodies"]
        self.assertEqual((body["id"], body["symbol"]), (0, "__longjmp"))
        self.assertEqual(body["record_ids"], [*range(134, 182), *range(183, 214)])
        with patch.object(recipe, "RECORDS", self.production), self.assertRaisesRegex(ValueError, "unreviewed"):
            recipe.select(self.path, self.publish())

    def test_entry_frame_and_restored_continuation(self):
        def view(bank, index=None, bits=64):
            reg = dict(bank="aarch64_" + bank)
            if index is not None:
                reg["index"] = index
            return dict(register=reg, low_bit=0, bits=bits)

        incoming = [view("gpr", i) for i in (0, 1, 29, 30)] + [view("sp"), view("pc")]
        result = [view("gpr", i) for i in (0, *range(19, 31))] + [view("sp"), view("pc")]
        result.extend(view("vector", i, 128) for i in range(8, 16))
        self.assertEqual(recipe.interface(), dict(
            entry=dict(policy="no_implicit_frame_or_scratch", initialized=incoming, memory="ordered_process_data"),
            exits=[dict(id=0, kind="restored_continuation", outputs=result, preserved=[])]))

    def test_resealed_code_kind_cfi_and_marker_changes(self):
        for i, replacement in [(0, "b hidden"), (130, '# 1 "x\0y"'), (131, ".weak __longjmp"), (132, ".type __longjmp,%object"),
                               (133, ".p2align 2"), (134, "foo:"), (135, ".cfi_endproc"), (163, "bl changed"),
                               (174, "adrp x2, :got:other"), (182, "nop"), (183, ".cfi_same_value x1"),
                               (205, "ldr x3, [x2]"), (211, "csel x0, x1, x0, eq"), (212, "br x29"),
                               (213, ".cfi_startproc"), (214, ".size __longjmp,0")]:
            data = rows()
            data[i] = (data[i][0], replacement)
            self.prepare(data)
            with self.subTest(record=i), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())
        for i in (0, 131, 134, 159, 163, 174, 182, 204, 212, 214):
            self.prepare(rows())
            self.report["inventory"]["records"][i]["kind"] = "data"
            with self.subTest(kind=i), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())

    def test_rejects_wrong_abi_and_claims(self):
        for key, value in (("abi", "sysv_amd64"), ("entry_stack_alignment", 8),
                           ("features", ["user_register_bits"]), ("cfi", "optional")):
            self.prepare(rows())
            self.report["selection"]["profile"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())
        for key, value in (("machine_body_admitted", True), ("provider_qualified", True),
                           ("label_uses", [{}]), ("target", "riscv64-unknown-none")):
            self.prepare(rows())
            self.report[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())

    def test_checks_each_pinned_input(self):
        digest = self.publish()
        self.assertRaises(ValueError, recipe.select, self.path, "0"*64)
        for name in ("__longjmp.s", "macros", "pipeline", "selection.json", "syntax.json", "repeat/syntax.json"):
            source = self.owner / name
            before = source.read_bytes()
            source.write_bytes(before + b" ")
            with self.subTest(name=name), self.assertRaises(ValueError):
                recipe.select(self.path, digest)
            source.write_bytes(before)

    def test_cli_output_and_existing_file(self):
        output = self.path.parent / "recipe.json"
        digest = self.publish()
        argv = ["restore", "--syntax", str(self.path), "--syntax-sha256", digest, "--output", str(output)]
        stdout = io.StringIO()
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            recipe.main()
            raw = output.read_bytes()
            self.assertEqual(json.loads(stdout.getvalue()), dict(owner=str(self.owner), recipe=recipe.identity(raw)))
            self.assertEqual(json.loads(raw), recipe.select(self.path, digest))
            self.assertRaises(SystemExit, recipe.main)
            self.assertEqual(raw, output.read_bytes())


if __name__ == "__main__":
    unittest.main()
