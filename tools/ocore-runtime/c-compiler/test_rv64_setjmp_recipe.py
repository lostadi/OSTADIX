"""Offline tests of source selection and ABI declarations, without machine execution."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


recipe = load("rv64_setjmp_recipe")
fixture = load("test_rv64_longjmp_recipe")


def rows():
    records = [("preprocessor", '# 1 "test.S"')] * 109
    for name, body in (
        ("_setjmp", ["li a1, 0", "j __GI___sigsetjmp"]),
        ("setjmp", ["li a1, 1"]),
        ("__sigsetjmp", [
            "sd ra, 0*8(a0)",
            *(f"sd s{i},".ljust(7) + f"{i+1}*8(a0)" for i in range(12)),
            "sd sp, 13*8(a0)",
            *(f"fsd fs{i},".ljust(9) + f"14*8 +{i:2}*8(a0)" for i in range(12)),
            "j __sigjmp_save",
        ]),
    ):
        records.extend([("symbol", ".globl " + name), ("alignment", ".align 2"),
                        ("symbol", f".type {name},@function"), ("label", name + ":"),
                        ("cfi", ".cfi_startproc")])
        records.extend(("instruction", text) for text in body)
        records.extend([("cfi", ".cfi_endproc"), ("symbol", f".size {name},.-{name}")])
    records.insert(157, ("preprocessor", '# 67 "test.S"'))
    records.extend(("symbol", token) for token in (
        ".globl __GI___sigsetjmp", ".set __GI___sigsetjmp,__sigsetjmp",
        ".weak __GI__setjmp", "__GI__setjmp = _setjmp"))
    return records


class SaveRecipeTests(fixture.RecipeFixture, unittest.TestCase):
    def setUp(self):
        self.prepare("setjmp", rows())

    def test_three_exact_bodies_exclude_only_the_internal_marker(self):
        result = recipe.select(self.path, self.publish())
        self.assertEqual(result["schema"], "ocore-native-assembly-unit-recipe-v1")
        self.assertEqual(result["selection"], dict(path="selection.json",
                         identity=recipe.identity((self.owner / "selection.json").read_bytes())))
        self.assertEqual(result["syntax_inventory"], self.report["selected_inventory"])
        self.assertEqual(result["configured"], "setjmp.s")
        self.assertEqual(result["sections"], "gnu-elf-transfers")
        self.assertEqual([(b["id"], b["symbol"], b["record_ids"]) for b in result["bodies"]],
                         [(0, "_setjmp", list(range(112, 117))), (1, "setjmp", list(range(121, 125))),
                          (2, "__sigsetjmp", [*range(129, 157), 158, 159])])
        self.assertNotIn("gnu_rv64_object", result)

    def test_interfaces_describe_pending_exits_and_full_register_views(self):
        result = recipe.select(self.path, self.publish())
        for body, route in zip(result["bodies"], ["jump", "fallthrough", "jump"], strict=True):
            self.assertEqual(set(body), {"id", "symbol", "record_ids", "interface"})
            entry = body["interface"]["entry"]
            self.assertEqual(entry["policy"], "no_implicit_frame_or_scratch")
            self.assertEqual(entry["memory"], "ordered_process_data")
            registers = entry["initialized"]
            self.assertTrue(all(v["bits"] == 64 and v["low_bit"] == 0 for v in registers))
            actual = [(v["register"]["bank"], v["register"].get("index")) for v in registers]
            self.assertEqual(actual, [("riscv_pc", None), *(("riscv_gpr", n) for n in (1, 2, 10, 11)),
                                       *((bank, n) for n in (8, 9, *range(18, 28))
                                         for bank in ("riscv_gpr", "riscv_fpr"))])
            self.assertEqual(body["interface"]["exits"], [
                dict(id=0, kind="rv64_pending_" + route, outputs=registers[3:5],
                     preserved=registers[1:3] + registers[5:])])

    def test_resealed_declarations_aliases_and_instructions_are_checked(self):
        for index, token in (
            (109, ".globl setjmp"), (112, "setjmp:"), (114, "li a1, 1"),
            (115, "j __sigsetjmp"), (122, ".cfi_endproc"), (123, "li a1, 0"),
            (132, "sd s1, 1*8(a0)"), (146, "fsd fs1, 14*8 + 2*8(a0)"),
            (157, "j hidden"), (158, "j __unexpected"), (160, ".size __sigsetjmp,0"),
            (162, ".set __GI___sigsetjmp,_setjmp"), (163, ".globl __GI__setjmp"),
            (164, "__GI__setjmp = setjmp"),
        ):
            items = rows()
            items[index] = (items[index][0], token)
            self.prepare("setjmp", items)
            with self.subTest(record=index), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())

    def test_resealed_wrong_kinds_and_claims_are_rejected(self):
        records = self.report["inventory"]["records"]
        for index in (0, 112, 121, 129, 157, 158, 164):
            kind = records[index]["kind"]
            records[index]["kind"] = "data"
            with self.subTest(record=index), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())
            records[index]["kind"] = kind
        self.report["provider_qualified"] = True
        with self.assertRaises(ValueError):
            recipe.select(self.path, self.publish())

    def test_stale_digest_and_every_input_are_rejected(self):
        digest = self.publish()
        with self.assertRaises(ValueError):
            recipe.select(self.path, "0" * 64)
        for name in ("setjmp.s", "macros", "pipeline", "selection.json", "syntax.json", "repeat/syntax.json"):
            path = self.owner / name
            old = path.read_bytes()
            path.write_bytes(old + b" ")
            with self.subTest(name=name), self.assertRaises(ValueError):
                recipe.select(self.path, digest)
            path.write_bytes(old)

    def captured(self, mismatch=None, *, weak=34, jump=65, tail=68, wrong_frame=False):
        # The fixture has no executable code or usable unwind rules. It tests
        # only the selection of a pinned object and its ELF metadata.
        symbols = [("_setjmp", 18, 1, 2, 4), ("__GI___sigsetjmp", 18, 1, 12, 100),
                   ("setjmp", 18, 1, 8, 2), ("__sigsetjmp", 18, 1, 12, 100),
                   ("__sigjmp_save", 16, 0, 0, 0), ("__GI__setjmp", weak, 1, 2, 4)]
        relocs = [(0, 43, 0, 2), (4, 45, jump, 0), (6, 43, 0, 2), (10, 43, 0, 2),
                  (108, 17, tail, 0)]
        obj = self.object_bytes(112, 64, symbols, relocs)
        listing = " FDE cie=0 pc=2..6\n FDE cie=0 pc=8..a\n FDE cie=0 pc=c..70\n"
        elf = recipe.restore.syntax.assembly.inspect_elf(obj, 243, listing)
        if wrong_frame:
            listing = listing.replace("2..6", "2..8")
        return self.select_object(recipe, obj, elf, mismatch, listing)

    def test_save_object_selects_the_first_global_only_as_the_anchor(self):
        result = self.captured()
        path = self.path.parent / "capture/riscv64-lp64d/configured/setjmp/setjmp.os"
        self.assertEqual(result.pop("gnu_rv64_object"), dict(path=str(path), identity=recipe.identity(path.read_bytes()),
                                                               symbol_table=18, symbol_index=64))
        digest = fixture.syntax.pin(self.path)["sha256"]
        self.assertEqual(result, recipe.select(self.path, digest))
        capture = self.path.parent / "capture/jump-asm.json"
        for pair in ((capture, None), (None, "0"*64), (capture, "0"*64)):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                recipe.select(self.path, digest, *pair)

    def test_resealed_wrong_symbols_frames_and_jump_routes(self):
        for change in (dict(weak=18), dict(jump=67), dict(tail=67), dict(wrong_frame=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.captured(**change)

    def test_save_object_rejects_crossed_evidence(self):
        for name in ("assembly/setjmp.s", "assembly/setjmp.macros", "setjmp-pipeline.stderr",
                     "setjmp-driver.stdout", "configured/setjmp/setjmp.os", "replay/setjmp/setjmp.os"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.captured(name)

    def test_cli_keeps_existing_output_and_writes_no_file_on_bad_digest(self):
        dest = self.path.with_name("nouveau λ.json")
        command = [sys.executable, "-BI", recipe.__file__, "--syntax", self.path, "--output", dest, "--syntax-sha256"]
        failed = subprocess.run([*command, "0" * 64], capture_output=True)
        self.assertEqual(failed.returncode, 2)
        self.assertFalse(dest.exists())
        command.append(self.publish())
        first = subprocess.run(command, capture_output=True, check=True)
        self.assertEqual(json.loads(first.stdout), dict(owner=str(self.owner), recipe=recipe.identity(dest.read_bytes())))
        dest.write_bytes(b"retain")
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)
        self.assertEqual(dest.read_bytes(), b"retain")


if __name__ == "__main__":
    unittest.main()
