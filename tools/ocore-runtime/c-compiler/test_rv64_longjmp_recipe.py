"""Offline selection checks. The synthetic inventory exercises no instruction semantics."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("recipe", Path(__file__).with_name("rv64_longjmp_recipe.py"))
recipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipe)
syntax = recipe.syntax


class RecipeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="RV64 sélection ")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.path = root / "syntax.json"
        self.owner = owner = root / "riscv64-lp64d" / "__longjmp"
        (owner / "repeat").mkdir(parents=True)
        rows = ([("preprocessor", '# 1 "test.S"')] * 109
                + [("symbol", ".globl __longjmp"), ("alignment", ".align 2"),
                   ("symbol", ".type __longjmp,@function"), ("label", "__longjmp:"),
                   ("cfi", ".cfi_startproc")]
                + [("instruction", "nop")] * 29
                + [("cfi", ".cfi_endproc"), ("symbol", ".size __longjmp,.-__longjmp")])
        raw, records, coverage = bytearray(), [], []
        for index, (kind, token) in enumerate(rows):
            start = len(raw)
            raw.extend(token.encode())
            span = dict(start=start, end=len(raw))
            records.append(dict(id=index, kind=kind, span=span, origins=[dict(file=0, span=span)]))
            coverage.extend([dict(Record=dict(index=index, span=span)),
                             dict(Trivia=dict(start=len(raw), end=len(raw)+1))])
            raw.append(10)
        original = {}
        for name, content in (("preprocessed", raw), ("macros", b"test"), ("driver", b"event")):
            (root / name).write_bytes(content)
            original[name] = syntax.pin(root / name)
        target, selected = syntax.selection(owner, "riscv64-lp64d", "__longjmp", original)
        pin = syntax.save(owner / "selection.json", selected)
        self.unit = dict(selection=pin, cwd=str(owner), records=145, problems=0,
                         syntax_supported=True, status="RECOGNIZED", exit_code=0)
        source = dict(format="ocore-machine-original-source-claim-v1", unit_id="__longjmp",
                      input_form="configured_assembly_text", decoded_assembly=syntax.identity(raw),
                      files=[dict(id=0, logical_path="__longjmp.s", identity=syntax.identity(raw))],
                      build_configuration=selected["build_configuration"]["identity"],
                      frontend_event=selected["frontend_event"]["identity"])
        inventory = dict(format="ocore-selected-assembly-syntax-inventory-v1", source=source,
                         profile=selected["profile"], records=records)
        self.report = dict(format="ocore-configured-assembly-syntax-v1", target=target,
                           selection=selected, selection_sha256=pin["sha256"], inventory=inventory,
                           origin="byte offsets within configured assembly only", coverage=coverage,
                           coverage_relative_to_selected_inventory=True, syntax_supported=True,
                           required_syntax_features=[], label_uses=[], problems=[], **syntax.GATES)

    def publish(self):
        text = json.dumps(self.report["inventory"], indent=1)
        self.report.update(syntax_inventory_json=text, selected_inventory=syntax.identity(text.encode()))
        for folder in (self.owner, self.owner / "repeat"):
            (folder / "syntax.json").write_text(json.dumps(self.report), encoding="utf-8")
        self.unit.update(report=syntax.pin(self.owner / "syntax.json"),
                         repeat=dict(report=syntax.pin(self.owner / "repeat/syntax.json"), exit_code=0))
        root = dict(schema="ostadix.glibc-jump-assembly-syntax/v1", status="BLOCKED", failures=[],
                    lanes={"riscv64-lp64d": {"__longjmp": self.unit}}, **syntax.GATES)
        self.path.write_text(json.dumps(root), encoding="utf-8")
        return syntax.pin(self.path)["sha256"]

    def test_raw_inventory_and_prior_interface_only(self):
        result = recipe.select(self.path, self.publish())
        self.assertEqual(set(result), {"schema", "selection", "syntax_inventory", "configured",
                                       "sections", "bodies"})
        self.assertEqual(result["selection"], dict(path="selection.json",
                         identity=syntax.identity((self.owner / "selection.json").read_bytes())))
        self.assertEqual(result["syntax_inventory"], self.report["selected_inventory"])
        self.assertEqual(result["configured"], "__longjmp.s")
        self.assertEqual(result["sections"], "gnu-elf-text")
        body, = result["bodies"]
        self.assertEqual(set(body), {"id", "symbol", "record_ids", "interface"})
        self.assertEqual((body["id"], body["symbol"], body["record_ids"]), (0, "__longjmp", list(range(112, 144))))
        outputs, = body["interface"]["exits"]
        self.assertEqual(outputs["kind"], "restored_continuation")
        self.assertEqual(len(outputs["outputs"]), 27)
        self.assertEqual(outputs["preserved"][0]["register"], dict(bank="riscv_gpr", index=11))
        self.assertEqual(body["interface"]["entry"]["initialized"][0]["register"], dict(bank="riscv_pc"))

    def test_every_selected_file_is_pinned(self):
        digest = self.publish()
        with self.assertRaises(ValueError):
            recipe.select(self.path, "0"*64)
        for name in ("__longjmp.s", "macros", "pipeline", "selection.json", "syntax.json", "repeat/syntax.json"):
            path = self.owner / name
            old = path.read_bytes()
            path.write_bytes(old + b" ")
            with self.subTest(name=name), self.assertRaises(ValueError):
                recipe.select(self.path, digest)
            path.write_bytes(old)

    def test_resealed_bad_record_or_status_remains_blocked(self):
        for key in syntax.GATES:
            self.report[key] = True
            with self.subTest(key=key), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())
            self.report[key] = False
        self.report["inventory"]["records"][143]["kind"] = "instruction"
        with self.assertRaisesRegex(ValueError, "function inventory"):
            recipe.select(self.path, self.publish())


if __name__ == "__main__":
    unittest.main()
