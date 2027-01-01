"""Offline selection checks. The synthetic inventory exercises no instruction semantics."""

import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("recipe", Path(__file__).with_name("rv64_longjmp_recipe.py"))
recipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipe)
syntax = recipe.syntax


class RecipeFixture:
    def prepare(self, symbol, rows):
        self.symbol = symbol
        tmp = tempfile.TemporaryDirectory(prefix="RV64 sélection ")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.path = root / "syntax.json"
        self.owner = owner = root / "riscv64-lp64d" / symbol
        (owner / "repeat").mkdir(parents=True)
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
        target, selected = syntax.selection(owner, "riscv64-lp64d", symbol, original)
        pin = syntax.save(owner / "selection.json", selected)
        self.unit = dict(selection=pin, cwd=str(owner), records=len(rows), problems=0,
                         syntax_supported=True, status="RECOGNIZED", exit_code=0)
        source = dict(format="ocore-machine-original-source-claim-v1", unit_id=symbol,
                      input_form="configured_assembly_text", decoded_assembly=syntax.identity(raw),
                      files=[dict(id=0, logical_path=symbol + ".s", identity=syntax.identity(raw))],
                      build_configuration=selected["build_configuration"]["identity"],
                      frontend_event=selected["frontend_event"]["identity"])
        inventory = dict(format="ocore-selected-assembly-syntax-inventory-v1", source=source,
                         profile=selected["profile"], records=records)
        self.report = dict(format="ocore-configured-assembly-syntax-v1", target=target,
                           selection=selected, selection_sha256=pin["sha256"], inventory=inventory,
                           origin="byte offsets within configured assembly only", coverage=coverage,
                           coverage_relative_to_selected_inventory=True, syntax_supported=True,
                           required_syntax_features=[], label_uses=[], problems=[], **syntax.GATES)

    def publish(self, **extra):
        text = json.dumps(self.report["inventory"], indent=1)
        self.report.update(syntax_inventory_json=text, selected_inventory=syntax.identity(text.encode()))
        for folder in (self.owner, self.owner / "repeat"):
            (folder / "syntax.json").write_text(json.dumps(self.report), encoding="utf-8")
        self.unit.update(report=syntax.pin(self.owner / "syntax.json"),
                         repeat=dict(report=syntax.pin(self.owner / "repeat/syntax.json"), exit_code=0))
        root = dict(schema="ostadix.glibc-jump-assembly-syntax/v1", status="BLOCKED", failures=[],
                    lanes={"riscv64-lp64d": {self.symbol: self.unit}}, **syntax.GATES, **extra)
        self.path.write_text(json.dumps(root), encoding="utf-8")
        return syntax.pin(self.path)["sha256"]

    @staticmethod
    def object_bytes(length, first, symbols, relocs=None):
        # A synthetic ELF64 section/symbol inventory. No executable code.
        raw = bytearray(64)
        names = bytearray(b"\0")
        sections = [bytes(64)]

        def add(name, kind, data, flags=0, link=0, first=0, width=0):
            sections.append(struct.pack("<IIQQQQIIQQ", len(names), kind, flags, 0,
                                        len(raw), len(data), link, first, 1, width))
            names.extend(name.encode() + b"\0")
            raw.extend(data)

        add(".text", 1, bytes(length), flags=6)
        if relocs is not None:
            add(".rela.text", 4, b"".join(struct.pack("<QQq", off, (index << 32) | kind, delta)
                                         for off, kind, index, delta in relocs), 0x40, 18, 1, 24)
            add(".note.GNU-stack", 1, b"")
            add(".eh_frame", 1, bytes(80), flags=2)
            add(".rela.eh_frame", 4, struct.pack("<QQq", 28, (5 << 32) | 57, 0), 0x40, 18, 4, 24)
        for i in range(len(sections), 18):
            add(f".padding{i}", 1, b"")
        strings, entries = bytearray(b"\0"), bytearray(first*24)
        for name, info, section, offset, size in symbols:
            entries.extend(struct.pack("<IBBHQQ", len(strings), info, 0, section, offset, size))
            strings.extend(name.encode() + b"\0")
        add(".symtab", 2, entries, link=19, first=first, width=24)
        add(".strtab", 3, strings)
        add(".shstrtab", 3, bytes(names) + b".shstrtab\0")
        struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, b"\x7fELF\x02\x01\x01", 1, 243, 1, 0,
                         0, len(raw), 5, 64, 0, 0, 64, len(sections), 20)
        return bytes(raw) + b"".join(sections)

    def select_object(self, helper, obj, elf, mismatch=None, listing=None):
        asm = helper.syntax.assembly
        base = self.path.parent / "capture" / recipe.LANE
        name = self.symbol

        def artifact(name, data):
            path = base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data + (b"x" if mismatch == name else b""))
            return syntax.pin(path)

        profile = dict(source=f"sysdeps/riscv/{name}.S", action_sha256="1"*64,
                       inputs_sha256="2"*64, pipeline_sha256="3"*64)
        configured = (self.owner / f"{name}.s").read_bytes()
        entry = dict(**profile, status="REPRODUCED",
                     preprocessed=artifact(f"assembly/{name}.s", configured),
                     macros=artifact(f"assembly/{name}.macros", b"test"),
                     driver=artifact(f"{name}-pipeline.stderr", b"event"),
                     object=artifact(f"configured/setjmp/{name}.os", obj),
                     reproduced_object=artifact(f"replay/setjmp/{name}.os", obj), elf=elf)
        if listing is not None:
            entry.update(elf_report=artifact(f"assembly/{name}.elf", listing.encode()),
                         driver_preprocessed=artifact(f"{name}-driver.stdout", configured))
        profile.update(macros_sha256=entry["macros"]["sha256"], object_sha256=syntax.identity(obj)["sha256"])
        lock = dict(schema=asm.LOCK, targets={recipe.LANE: {name: profile}})
        manifest = artifact("manifest.json", json.dumps(lock).encode())
        lane = dict(arch="riscv64", machine=243, status="ASSEMBLY_CAPTURED", units={name: entry})
        report = dict(schema=asm.SCHEMA, scope=asm.SCOPE, status="BLOCKED", failures=[], manifest=manifest,
                      lanes={recipe.LANE: lane}, **asm.GATES)
        path = base.parent / "jump-asm.json"
        path.write_bytes(json.dumps(report).encode())
        pin = syntax.pin(path)
        digest = self.publish(capture=pin)
        with mock.patch.object(asm, "MANIFEST", Path(manifest["path"])):
            return helper.select(self.path, digest, path, pin["sha256"])


class RecipeTests(RecipeFixture, unittest.TestCase):
    def setUp(self):
        rows = ([("preprocessor", '# 1 "test.S"')] * 109
                + [("symbol", ".globl __longjmp"), ("alignment", ".align 2"),
                   ("symbol", ".type __longjmp,@function"), ("label", "__longjmp:"),
                   ("cfi", ".cfi_startproc")]
                + [("instruction", "nop")] * 29
                + [("cfi", ".cfi_endproc"), ("symbol", ".size __longjmp,.-__longjmp")])
        self.prepare("__longjmp", rows)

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

    def test_object_request_needs_both_arguments(self):
        for args in ((self.path, None), (None, "1"*64)):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, "together"):
                recipe.select(self.path, self.publish(), *args)

    def captured(self, *, info=18, mismatch=None):
        obj = self.object_bytes(108, 55, [("__longjmp", info, 1, 2, 104)])
        elf = dict(definitions={"__longjmp": dict(binding="GLOBAL", offset=2, bytes=104)},
                   undefined=[], text_sha256=syntax.identity(bytes(108))["sha256"])
        return self.select_object(recipe, obj, elf, mismatch)

    def test_gnu_object_only_adds_a_pinned_symbol(self):
        selected = self.captured()
        expected = self.path.parent / "capture/riscv64-lp64d/configured/setjmp/__longjmp.os"
        self.assertEqual(selected.pop("gnu_rv64_object"), dict(path=str(expected),
                         identity=syntax.identity(expected.read_bytes()), symbol_table=18, symbol_index=55))
        digest = syntax.pin(self.path)["sha256"]
        self.assertEqual(selected, recipe.select(self.path, digest))
        path = self.path.parent / "capture/jump-asm.json"
        with self.assertRaisesRegex(ValueError, "jump-asm SHA-256"):
            recipe.select(self.path, digest, path, "0"*64)
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(ValueError):
            recipe.select(self.path, digest, path, syntax.pin(path)["sha256"])

    def test_resealed_object_or_source_mismatch(self):
        for name in ("assembly/__longjmp.s", "assembly/__longjmp.macros", "__longjmp-pipeline.stderr",
                     "configured/setjmp/__longjmp.os", "replay/setjmp/__longjmp.os"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.captured(mismatch=name)
        with self.assertRaisesRegex(ValueError, "symbol"):
            self.captured(info=17)


if __name__ == "__main__":
    unittest.main()
