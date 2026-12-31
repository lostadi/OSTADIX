"""Controls for the bounded, trusted local glibc cxa_atexit evidence reader."""
import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("cxa", Path(__file__).with_name("inventory_cxa_providers.py"))
cxa = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cxa)


def example():
    visibility = dict(visibility="default", linkage="external")
    alias = dict(name="__cxa_atexit", aliasee="__GI___cxa_atexit", **visibility)
    signature = dict(kind="function", params=[dict(kind="pointer", address_space=0)] * 3,
                     result=dict(kind="int", bits=32), variadic=False)
    source = dict(aliases={alias["name"]: dict(aliasee=alias["aliasee"], alignment=0, offset=0,
                                               type=copy.deepcopy(signature), **visibility)}, globals={}, functions={})
    module = dict(aliases=[alias], globals=[], functions=[], elf_module_symbols=dict(statements=[
        dict(operation=dict(kind="assign", alias="memset", target="__GI_memset"))]))
    for name in ("__new_exitfn", "__GI___cxa_atexit", "__internal_atexit", "calloc"):
        called = name == "__new_exitfn"
        fn = dict(name=name, entry=None if name == "calloc" else 0, blocks=[], **visibility)
        op = dict(op="call", callee=dict(kind="symbol", name="calloc"))
        if called:
            fn["blocks"].append(dict(id=0, instructions=[dict(operation=op)]))
        module["functions"].append(fn)
        source["functions"][name] = dict(defined=name != "calloc", symbol_references=["calloc"] if called else [],
                                         direct_call_sites=[dict(callee="calloc", block=0, source_instruction=0)]
                                         if called else [], **visibility)
    source["functions"][alias["aliasee"]].update(type=signature, visibility="hidden")
    elf = SimpleNamespace(index={".text": 0, ".rela.text": 1}, sections=[(0, 1, 6, 0, 0, 20), (0, 4)],
                          symbols=[("", 0, 0, 0, 0, 0), ("calloc", 16, 0, 0, 0, 0),
                                   ("__GI_memset", 16, 0, 0, 0, 0), ("local", 2, 0, 1, 0, 4)],
                          relocations=lambda name: [(0, 1 << 32 | 19, 0), (0, 51, 0), (12, 3 << 32 | 17, 0)])
    return elf, module, source


class InventoryTests(unittest.TestCase):
    def test_failed_comparison_retains_report_and_rejects_nested_or_reused_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            directory, source, output = root / "saved unit", root / "glibc", root / "inventory"
            directory.mkdir()
            source.mkdir()

            def run(dest):
                return subprocess.run([sys.executable, "-IB", cxa.__file__, "--readmission", directory,
                                       "--source", source, "--output", dest, "--json"],
                                      capture_output=True, text=True, timeout=15)

            result = run(output)
            self.assertEqual((result.returncode, result.stderr), (1, ""))
            summary = json.loads(result.stdout)
            self.assertEqual(summary["status"], "FAILED")
            self.assertEqual(summary["report"], cxa.pin(output / "requirements.json"))
            self.assertFalse(summary["runtime_accepted"])
            self.assertFalse(summary["provider_resolution_complete"])
            self.assertFalse(summary["native_execution_qualified"])
            for path in (output, directory / "nested", source / "nested", root / "absent/child"):
                with self.subTest(path=path):
                    result = run(path)
                    self.assertEqual(result.returncode, 2)
                    self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(summary["report"], cxa.pin(output / "requirements.json"))
            self.assertFalse(list(directory.iterdir()) or list(source.iterdir()))

    def test_undefined_with_and_without_relocations(self):
        elf, module, source = example()
        rows, count = cxa.undefined(elf)
        cxa.references(module, source, rows)
        self.assertEqual((list(rows), count), (["calloc", "__GI_memset"], 3))
        self.assertEqual(rows["calloc"]["direct_calls"], [dict(function="__new_exitfn", block=0, source_instruction=0)])
        self.assertEqual(rows["calloc"]["relocations"], [dict(section=".text", offset=0, type=19, addend=0)])
        self.assertEqual(rows["__GI_memset"]["module_assembly"][0]["alias"], "memset")
        self.assertEqual(rows["__GI_memset"]["source_references"], [])
        self.assertEqual(rows["__GI_memset"]["relocations"], [])

    def test_bad_relocations_null_and_duplicate_symbols(self):
        elf, _, _ = example()
        for offset, info in [(0, 4 << 32 | 4), (20, 1 << 32 | 4), (0, 1 << 32)]:
            elf.relocations = lambda name: [(offset, info, 0)]
            with self.subTest(offset=offset, info=info), self.assertRaisesRegex(ValueError, "relocation"):
                cxa.undefined(elf)
        elf.symbols.append(elf.symbols[1])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            cxa.undefined(elf)
        elf.symbols.pop(0)
        with self.assertRaisesRegex(ValueError, "null"):
            cxa.undefined(elf)

    def test_crossed_declarations_calls_visibility_and_symbols(self):
        for edit in [lambda m, s, r: r.pop("calloc"), lambda m, s, r: r["calloc"].update(visibility=2),
                     lambda m, s, r: r["calloc"]["relocations"].clear(),
                     lambda m, s, r: s["functions"]["__new_exitfn"]["direct_call_sites"][0].update(block=False),
                     lambda m, s, r: s["functions"]["__new_exitfn"]["direct_call_sites"][0].update(source_instruction=2),
                     lambda m, s, r: s["functions"]["__new_exitfn"]["symbol_references"].clear(),
                     lambda m, s, r: s["aliases"]["__cxa_atexit"].update(aliasee="unrelated"),
                     lambda m, s, r: s["aliases"]["__cxa_atexit"].update(offset=8),
                     lambda m, s, r: s["aliases"]["__cxa_atexit"]["type"]["result"].update(bits=16),
                     lambda m, s, r: s["functions"]["__GI___cxa_atexit"].update(visibility="default"),
                     lambda m, s, r: s["functions"]["__GI___cxa_atexit"].update(linkage="internal"),
                     lambda m, s, r: s["functions"]["__GI___cxa_atexit"]["type"]["result"].update(bits=8),
                     lambda m, s, r: m["functions"][-1].update(visibility="hidden"),
                     lambda m, s, r: m["elf_module_symbols"]["statements"][0]["operation"].update(target="moved")]:
            elf, module, source = example()
            rows, _ = cxa.undefined(elf)
            edit(module, source, rows)
            with self.subTest(line=edit.__code__.co_firstlineno), self.assertRaises(ValueError):
                cxa.references(module, source, rows)

    def test_preservation_order_counts_and_references(self):
        _, module, source = example()
        maps = {k: list(source[k]) for k in ("functions", "globals", "aliases")}
        counts = {k: len(v) for k, v in maps.items()}
        maps["function_references"] = [dict(function=n, symbols=source["functions"][n]["symbol_references"])
                                       for n in maps["functions"]]
        cxa.preservation(module, source, dict(mappings=maps, counts=counts))
        for wrong in ({}, dict(maps, function_references=[]), dict(maps, aliases=[]),
                      dict(maps, functions=maps["functions"][::-1])):
            with self.assertRaises((KeyError, ValueError)):
                cxa.preservation(module, source, dict(mappings=wrong, counts=counts))
        with self.assertRaises(ValueError):
            cxa.preservation(module, source, dict(mappings=maps, counts=dict(counts, aliases=True)))

    def test_alternatives_unknown_and_changed_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "debug").mkdir()
            alias = root / "debug/stack_chk_fail.c"
            alias.write_text("\nstrong_alias (__stack_chk_fail, __stack_chk_fail_local)\n")
            (root / "debug/stack_chk_fail_local.c").write_text("__stack_chk_fail_local (void)\n")
            found = cxa.candidates(root, "__stack_chk_fail_local")
            self.assertEqual([item["lines"] for item in found], [[2], [1]])
            self.assertEqual(cxa.candidates(root, "unresolved"), [])
            alias.write_text("other\n")
            with self.assertRaises(ValueError):
                cxa.checked(found[0]["source"])
            with self.assertRaisesRegex(ValueError, "missing source anchor"):
                cxa.candidates(root, "__stack_chk_fail_local")

    def test_crossed_request_changed_tools_and_false_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            def write(name, data):
                (path / name).write_text(json.dumps(data))
                return cxa.pin(path / name)
            artifact = write("artifact", {})
            tools = dict(ocorec=artifact)
            unit = dict(id="original", status="GREEN", complete_olangc_artifact=False,
                        claimed_module=artifact, original_inputs=[artifact])
            request = dict(schema="ocore-original-unit-readmission-request-v1", unit_id="original",
                           original_unit=dict(original_llvm=artifact), claimed_module=artifact, target={})
            cfg = dict(schema="ocore-original-runtime-toolchain-v1", tools=tools)
            record = dict(schema="ocore-original-unit-readmission-result-v1", status="UNQUALIFIED_RUNTIME",
                          diagnostic_status="PASS", stage="diagnostic-complete", unit=unit,
                          tools_and_request_stable=True, unit_readmission_complete=True,
                          tools_before=tools, tools_after=tools, checker_before=artifact, checker_after=artifact,
                          request=write("request", request), toolchain=write("tools", cfg),
                          commands=[dict(exit_code=0)], **dict.fromkeys(cxa.GATES, False))
            self.assertEqual(cxa.verify_readmission(record), {})
            upgraded = dict(record, request_after=record["request"], toolchain_after=record["toolchain"])
            self.assertEqual(cxa.verify_readmission(upgraded), {})
            for changes in [{k: 0} for k in cxa.GATES] + [
                    dict(unit_readmission_complete=1), dict(unit=dict(unit, id="crossed")),
                    dict(unit=dict(unit, original_inputs=[])), dict(tools_after={}),
                    dict(request_after=record["request"]),
                    dict(request_after=record["request"], toolchain_after=record["request"])]:
                with self.subTest(keys=list(changes)), self.assertRaises(ValueError):
                    cxa.verify_readmission(dict(record, **changes))
            (path / "artifact").write_text("stale")
            with self.assertRaisesRegex(ValueError, "identity"):
                cxa.verify_readmission(record)

    def test_incomplete_report_retains_failure_without_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "new"
            args = ["inventory", "--readmission", str(root / "missing"), "--source", str(root / "source"),
                    "--output", str(output)]
            with patch("sys.argv", args), patch("builtins.print"):
                self.assertEqual(cxa.main(), 1)
                result = json.loads((output / "requirements.json").read_bytes())
                self.assertEqual(result["status"], "FAILED")
                self.assertIs(result["runtime_accepted"], False)
                self.assertIs(result["native_execution_qualified"], False)
                self.assertIs(result["provider_resolution_complete"], False)
                with patch("sys.stderr"), self.assertRaises(SystemExit):
                    cxa.main()


class CommandBindingTests(unittest.TestCase):
    def test_exact_job_order_paths_and_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            unit = directory / "unit"
            unit.mkdir()
            target = dict(target="x86_64-unknown-none", import_profiles={"--atomic-profile": "coherent-ram-v1"})
            tool = dict(ocorec=dict(path="/sdk/ocorec"), llvm_library=dict(path="/sdk/libLLVM.so", sha256="b"*64))
            owned = str(unit / "fresh-original.native-ir.json")
            report = dict(tools_before=tool, commands=[], unit=dict(
                claimed_module=dict(path="/claimed.json", sha256="a"*64),
                original_inputs=[dict(path="/source.ll")], module=dict(path=owned, sha256="a"*64)))

            def job(name, argv, stdout="", output=None):
                row = dict(argv=["/sdk/ocorec", *argv], cwd=str(unit), exit_code=0)
                for stream, text in (("stdout", stdout), ("stderr", f"ocorec: wrote {unit/output}\n" if output else "")):
                    path = unit / (name + "." + stream)
                    path.write_bytes(text.encode())
                    row[stream] = cxa.pin(path)
                report["commands"].append(row)

            for step, module in (("claimed", "/claimed.json"), ("fresh", owned)):
                if step == "fresh":
                    job("canonicalize-claimed", ["/claimed.json", "--input-kind", "native-ir", "--emit", "mir",
                        "--target", target["target"], "-o", str(unit / "claimed-canonical.native-ir.json")],
                        output="claimed-canonical.native-ir.json")
                    job("metadata-diagnostics-help", ["--help"], "--llvm-metadata-diagnostics\n")
                    job("import-original", ["/source.ll", "--input-kind", "llvm-ir", "--emit", "mir", "--target",
                        target["target"], "--llvm-library", "/sdk/libLLVM.so", "--llvm-sha256", "b"*64, "-o",
                        owned, "--atomic-profile", "coherent-ram-v1", "--llvm-metadata-diagnostics",
                        str(unit / "fresh-original.llvm-metadata-diagnostics.json")], output="fresh-original.native-ir.json")
                receipt = unit / ("claimed-verification.json" if step == "claimed" else "verification.json")
                job("verify-" + step, [module, "--input-kind", "native-ir", "--verify-native", "--receipt",
                    str(receipt)], "ok " + "a"*64 + "\n")
            job("emit-fresh", [owned, "--input-kind", "native-ir", "--emit", "obj", "--target", target["target"],
                "-o", str(unit / "diagnostic.o")], output="diagnostic.o")
            rows = report["commands"]
            fresh = dict(fresh_import_command=copy.deepcopy(rows[3]))
            cxa.commands(report, directory, fresh, target)
            for i, row in enumerate(rows):
                for field, bad in (("argv", row["argv"] + ["--foreign"]), ("cwd", str(directory)),
                                   ("exit_code", False), ("exit_code", 1),
                                   ("stdout", rows[i-1]["stdout"]), ("stderr", rows[i-1]["stderr"])):
                    crossed = copy.deepcopy(report)
                    crossed["commands"][i][field] = bad
                    with self.subTest(step=i, field=field), self.assertRaises(ValueError):
                        cxa.commands(crossed, directory, fresh, target)
            for changed in (rows[1:], list(reversed(rows)), rows + rows[:1]):
                with self.assertRaises(ValueError):
                    cxa.commands(dict(report, commands=changed), directory, fresh, target)
            with self.assertRaises(ValueError):
                cxa.commands(report, directory, dict(fresh_import_command=rows[0]), target)
            wrong = unit / "emit-fresh.stderr"
            wrong.write_bytes(b"ocorec: wrote other.o\n")
            rows[-1]["stderr"] = cxa.pin(wrong)
            with self.assertRaises(ValueError):
                cxa.commands(report, directory, fresh, target)


if __name__ == "__main__":
    unittest.main()
