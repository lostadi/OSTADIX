"""Offline source and interface checks. Synthetic rows exercise no machine execution."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("save", Path(__file__).with_name("aarch64_setjmp_recipe.py"))
recipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipe)
syntax = recipe.syntax


def rows():
    # Use inert placeholders for instruction spans that contain no label references.
    data = [("preprocessor", '# 1 "test.S"')] * 131
    for name in ("setjmp", "_setjmp", "__sigsetjmp"):
        data.extend([("symbol", ".globl " + name), ("symbol", f".type {name},%function"),
                     ("alignment", ".p2align 6"), ("label", name + ":"), ("cfi", ".cfi_startproc"),
                     ("instruction", "nop")])
        if name == "__sigsetjmp":
            data.append(("label", "1:"))
            data.extend([("instruction", "nop")] * 20)
            data.extend([("preprocessor", '# 73 "test.S"'), ("instruction", "b __sigjmp_save")])
        else:
            data.extend([("instruction", "nop"), ("instruction", "b 1f")])
        data.extend([("cfi", ".cfi_endproc"), ("symbol", f".size {name},.-{name}")])
        if name != "setjmp":
            data.extend([("symbol", ".globl __GI_" + name), ("symbol", f".set __GI_{name},{name}")])
    return data


def synthetic_digest():
    return recipe.identity(b"\n".join(text.encode() for kind, text in rows() if kind == "instruction"))["sha256"]


class RecipeInputs(unittest.TestCase):
    unit_id = "setjmp"

    def prepare(self, records):
        tmp = tempfile.TemporaryDirectory(prefix="AArch64 sélection ")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.path = root / "syntax.json"
        owner = self.owner = root / "aarch64-aapcs64" / self.unit_id
        (owner / "repeat").mkdir(parents=True)
        raw, tokens, coverage = bytearray(), [], []
        for index, (kind, text) in enumerate(records):
            start = len(raw)
            raw.extend(text.encode())
            span = dict(start=start, end=len(raw))
            tokens.append(dict(id=index, kind=kind, span=span, origins=[dict(file=0, span=span)]))
            coverage.extend([dict(Record=dict(index=index, span=span)),
                             dict(Trivia=dict(start=len(raw), end=len(raw)+1))])
            raw.append(10)
        original = {}
        for key, content in (("preprocessed", raw), ("macros", b"test"), ("driver", b"event")):
            (root / key).write_bytes(content)
            original[key] = syntax.pin(root / key)
        target, selected = syntax.selection(owner, "aarch64-aapcs64", self.unit_id, original)
        source = dict(format="ocore-machine-original-source-claim-v1", unit_id=self.unit_id,
                      input_form="configured_assembly_text", decoded_assembly=recipe.identity(raw),
                      files=[dict(id=0, logical_path=self.unit_id + ".s", identity=recipe.identity(raw))],
                      build_configuration=selected["build_configuration"]["identity"],
                      frontend_event=selected["frontend_event"]["identity"])
        inventory = dict(format="ocore-selected-assembly-syntax-inventory-v1", source=source,
                         profile=selected["profile"], records=tokens)
        self.report = dict(format="ocore-configured-assembly-syntax-v1", target=target,
                           selection=selected, inventory=inventory, coverage=coverage, problems=[],
                           origin="byte offsets within configured assembly only", syntax_supported=True,
                           coverage_relative_to_selected_inventory=True, required_syntax_features=[],
                           label_uses=[dict(record=i, number=1, direction="Forward", definition=159)
                                       for i in (138, 148)] if self.unit_id == "setjmp" else [], **syntax.GATES)

    def publish(self):
        def write(name, value):
            path = self.owner / name
            path.write_text(json.dumps(value), encoding="utf-8")
            return syntax.pin(path)

        selected = write("selection.json", self.report["selection"])
        text = json.dumps(self.report["inventory"], indent=1)
        self.report.update(syntax_inventory_json=text, selected_inventory=recipe.identity(text.encode()),
                           selection_sha256=selected["sha256"])
        unit = dict(selection=selected, cwd=str(self.owner), records=len(self.report["inventory"]["records"]),
                    problems=0, syntax_supported=True, status="RECOGNIZED", exit_code=0,
                    report=write("syntax.json", self.report),
                    repeat=dict(report=write("repeat/syntax.json", self.report), exit_code=0))
        root = dict(schema="ostadix.glibc-jump-assembly-syntax/v1", status="BLOCKED", failures=[],
                    lanes={"aarch64-aapcs64": {self.unit_id: unit}}, **syntax.GATES)
        self.path.write_text(json.dumps(root), encoding="utf-8")
        return syntax.pin(self.path)["sha256"]


class AArch64SaveTests(RecipeInputs):
    def setUp(self):
        self.prepare(rows())
        replacement = mock.patch.object(recipe, "INSTRUCTIONS", synthetic_digest())
        self.addCleanup(replacement.stop)
        self.production = recipe.INSTRUCTIONS
        replacement.start()

    def test_selects_three_pending_bodies_and_internal_label(self):
        result = recipe.select(self.path, self.publish())
        self.assertEqual(result["schema"], "ocore-native-assembly-unit-recipe-v1")
        self.assertEqual(result["sections"], "gnu-elf-transfers")
        self.assertEqual(result["configured"], "setjmp.s")
        self.assertEqual(result["selection"], dict(path="selection.json",
                         identity=recipe.identity((self.owner / "selection.json").read_bytes())))
        self.assertEqual(result["syntax_inventory"], self.report["selected_inventory"])
        self.assertEqual([(b["id"], b["symbol"], b["record_ids"]) for b in result["bodies"]],
                         [(0, "setjmp", list(range(134, 140))), (1, "_setjmp", list(range(144, 150))),
                          (2, "__sigsetjmp", [*range(156, 180), 181, 182])])

    def test_aapcs64_views_and_only_sigsetjmp_requires_mask(self):
        for body in recipe.select(self.path, self.publish())["bodies"]:
            self.assertEqual(set(body), {"id", "symbol", "record_ids", "interface"})
            entry = body["interface"]["entry"]
            self.assertEqual(entry["policy"], "no_implicit_frame_or_scratch")
            self.assertEqual(entry["memory"], "ordered_process_data")
            values = entry["initialized"]
            self.assertTrue(all(v["bits"] == 64 and v["low_bit"] == 0 for v in values))
            pairs = [(v["register"]["bank"], v["register"].get("index")) for v in values]
            expected = [("aarch64_gpr", 0), ("aarch64_pc", None),
                        *(("aarch64_gpr", i) for i in range(19, 31)),
                        *(("aarch64_vector", i) for i in range(8, 16)), ("aarch64_sp", None)]
            if body["id"] == 2:
                expected.append(("aarch64_gpr", 1))
            self.assertEqual(pairs, expected)
            x1 = dict(register=dict(bank="aarch64_gpr", index=1), bits=64, low_bit=0)
            self.assertEqual(body["interface"]["exits"], [
                dict(id=0, kind="aarch64_pending_branch", outputs=[values[0], x1], preserved=values[2:23])])

    def test_production_digest_refuses_synthetic_instructions(self):
        with mock.patch.object(recipe, "INSTRUCTIONS", self.production):
            self.assertRaisesRegex(ValueError, "unreviewed AArch64 setjmp instructions", recipe.select,
                                   self.path, self.publish())

    def test_resealed_assembly_and_alias_changes(self):
        for index, text in (
            (0, "b hidden"), (131, ".globl other"), (132, ".type setjmp,%object"), (133, ".p2align 5"),
            (134, "setjmp2:"), (135, ".cfi_endproc"), (137, "mov x1, #0"), (138, "b 1b"),
            (148, "b __sigsetjmp"), (149, ".cfi_startproc"), (151, ".weak __GI__setjmp"),
            (152, ".set __GI__setjmp,setjmp"), (159, "2:"), (168, "eor x4, x29, x3"),
            (180, "nop"), (181, "b changed"), (183, ".size __sigsetjmp,0"),
            (185, ".set __GI___sigsetjmp,_setjmp"),
        ):
            data = rows()
            data[index] = (data[index][0], text)
            self.prepare(data)
            with self.subTest(record=index), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())

    def test_resealed_profile_and_interface_changes(self):
        for key, value in (("abi", "riscv_lp64d"), ("features", ["user_register_bits"]), ("address_bits", 32),
                           ("entry_stack_remainder", 8), ("byte_order", "big"), ("cfi", "optional")):
            self.report["selection"]["profile"][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())
            self.prepare(rows())
        for key, value in (("target", "riscv64-unknown-none"), ("provider_qualified", True),
                           ("machine_body_admitted", True), ("label_uses", []),
                           ("required_syntax_features", ["pointer_authentication"])):
            self.report[key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())
            self.prepare(rows())

    def test_kind_binding_and_coverage_cannot_drift(self):
        for i in (0, 134, 138, 144, 157, 159, 180, 181, 185):
            self.report["inventory"]["records"][i]["kind"] = "data"
            with self.subTest(index=i), self.assertRaises(ValueError):
                recipe.select(self.path, self.publish())
            self.prepare(rows())
        self.report["label_uses"][1]["definition"] = 156
        self.assertRaises(ValueError, recipe.select, self.path, self.publish())
        self.prepare(rows())
        self.report["coverage"].pop()
        self.assertRaises(ValueError, recipe.select, self.path, self.publish())

    def test_pinned_capture_files_and_replay(self):
        digest = self.publish()
        self.assertRaises(ValueError, recipe.select, self.path, "0" * 64)
        for name in ("setjmp.s", "macros", "pipeline", "selection.json", "syntax.json", "repeat/syntax.json"):
            path = self.owner / name
            content = path.read_bytes()
            path.write_bytes(content + b" ")
            with self.subTest(name=name), self.assertRaises(ValueError):
                recipe.select(self.path, digest)
            path.write_bytes(content)
        raw = json.loads(self.path.read_bytes())
        repeat = self.owner / "repeat/syntax.json"
        repeat.write_bytes(repeat.read_bytes() + b"\n")
        raw["lanes"][recipe.LANE]["setjmp"]["repeat"]["report"] = syntax.pin(repeat)
        self.path.write_bytes(json.dumps(raw).encode())
        self.assertRaisesRegex(ValueError, "syntax replay differs", recipe.select, self.path,
                               syntax.pin(self.path)["sha256"])

    def test_cli_creates_once_and_reports_exact_identity(self):
        output = self.path.parent / "recipe.json"
        digest = self.publish()
        argv = ["recipe", "--syntax", str(self.path), "--syntax-sha256", digest, "--output", str(output)]
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(io.StringIO()):
            recipe.main()
            raw = output.read_bytes()
            self.assertEqual(json.loads(stdout.getvalue()), dict(recipe=recipe.identity(raw), owner=str(self.owner)))
            self.assertEqual(json.loads(raw), recipe.select(self.path, digest))
            output.write_bytes(b"keep")
            self.assertRaises(SystemExit, recipe.main)
            self.assertEqual(output.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
