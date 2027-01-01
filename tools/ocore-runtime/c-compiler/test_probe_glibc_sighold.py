"""Original sighold evidence controls, without a compiler, SDK or source download."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("probe", Path(__file__).with_name("probe_glibc_sighold.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
inputs, jump = probe.inputs, probe.jump


class SigholdTests(unittest.TestCase):
    def test_help_explains_blocked_results(self):
        with patch.object(probe.sys, "argv", ["probe", "--help"]), redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as exit_code:
                probe.main()
        self.assertEqual(exit_code.exception.code, 0)
        text = " ".join(out.getvalue().split())
        for detail in ("unused output directory", "sighold.json", "Exit 1", "Exit 2",
                       "STACK_GUARD_BLOCKED", "IMPORT_BLOCKED"):
            self.assertIn(detail, text)

    def test_refuse_occupied_or_dangling_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "sighold.json"
            report.write_text("previous evidence")
            link = root / "link"
            link.symlink_to(root / "not-created")
            for path in (root, link):
                argv = ["probe", "--provider", "provider.json", "--tools", "tools.json",
                        "--host-archives", "host", "--cross-archives", "cross", "--output", str(path)]
                with (self.subTest(path=path), patch.object(probe.sys, "argv", argv),
                      redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()) as out):
                    self.assertEqual(probe.main(), 2)
                    self.assertIn("unused --output", err.getvalue())
                    self.assertEqual(out.getvalue(), "")
            self.assertEqual(report.read_text(), "previous evidence")
            self.assertFalse((root / "not-created").exists())

    def test_matrix_and_profiles(self):
        versions, packages = inputs.manifests(dict(manifest=probe.pin(inputs.MANIFEST),
                                                 packages=probe.pin(jump.MANIFEST),
                                                 early_manifest=probe.pin(jump.EARLY_MANIFEST)))
        self.assertEqual(set(versions), {"x86_64-sysv", "aarch64-aapcs64", "riscv64-lp64d"})
        self.assertNotEqual(packages["host"]["version"], packages["cross"]["version"])
        for key, values in versions.items():
            self.assertEqual(values["gcc"]["source"], "signal/sighold.c")
            for field in ("headers_sha256", "llvm_sha256", "gcc_object_sha256", "clang_object_sha256"):
                self.assertRegex(values[field], "^[0-9a-f]{64}$")
            arch = jump.p.linux.ROUTES[key][1]
            self.assertEqual(inputs.interface(arch)["guard_source"],
                             "fs:40" if key == "x86_64-sysv" else "__stack_chk_guard")
        with self.assertRaises(ValueError):
            inputs.interface("unregistered")

    def test_exact_unit(self):
        inv = inputs.inventory
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            source, build = root / "source", root / "build"
            for name, base in ((inv.RULE["source"], source), (inv.OBJECT, build)):
                (base / name).parent.mkdir(parents=True)
                (base / name).write_text(name)
            src, obj = inv.pin(source / inv.RULE["source"]), inv.pin(build / inv.OBJECT)
            command = dict(name="build-sighold", argv=["{cc}", "-c", "sighold.c", "-o", "{build}/" + inv.OBJECT])
            recipe = dict(commands=[{}, command], coverage=dict(required_units=[dict(inv.RULE, id="sighold")],
                                                                 required_outputs=[inv.OBJECT]))
            argv = ["-c", "sighold.c", "-o", obj["path"]]
            unit = dict(id="0" * 32 + ":0", kind="clang", source=src, dependencies=[src],
                        producer="clang-llvm-v1", replay_argv=["cc"], replay_exit_code=0)
            event = dict(id="0" * 32, state="finished", units=[unit], outputs=[obj], exit_code=0, sources=[src],
                         kind="clang", driver_kind="clang", producer="clang-llvm-v1", cwd=str(source / "signal"),
                         build_step=dict(name=command["name"], index=1), classification="compile", capture_errors=[],
                         argv=argv, expanded_argv=argv, translation_required=True, frontend=dict(invoked_path="cc"),
                         compiler="cc")
            good = inv.inventory(recipe, source, build, [event])
            self.assertEqual(good["runtime_outputs"], [obj])
            for events in ([], [event, event], [dict(event, exit_code=False)], [dict(event, argv=[*argv, "-S"])],
                           [dict(event, units=[dict(unit, replay_exit_code=0.0)])], [dict(event, outputs=[])],
                           [dict(event, units=[dict(unit, dependencies=[])])], [dict(event, classification="link")],
                           [dict(event, build_step=dict(name=command["name"], index=True))]):
                with self.subTest(events=events), self.assertRaises(ValueError):
                    inv.inventory(recipe, source, build, events)
            (build / inv.OBJECT).write_text("changed")
            with self.assertRaises(ValueError):
                inv.inventory(recipe, source, build, [event])

    def test_original_symbols(self):
        names = ["__GI_memmove", "__GI_memset", "__GI_memcpy"]
        table = "1: 0 140 FUNC GLOBAL DEFAULT 1 sighold\n2: 0 0 NOTYPE GLOBAL HIDDEN UND __stack_chk_fail_local\n"
        table += "3: 0 0 OBJECT GLOBAL DEFAULT UND __stack_chk_guard\n"
        table += "".join(f"{idx}: 0 0 NOTYPE GLOBAL DEFAULT UND {name}\n" for idx, name in enumerate(names, 4))
        table += "".join(f"{idx}: 0 0 NOTYPE GLOBAL HIDDEN UND {name}\n"
                         for idx, name in enumerate(inputs.PROVIDERS, 7))

        def check(text):
            return inputs.symbols(text, "aarch64", "owned")

        self.assertEqual(check(table)["defined"]["bytes"], 140)
        for old, new in (("HIDDEN", "DEFAULT"), ("140", "0"), ("OBJECT", "NOTYPE"), ("1 sighold", "UND sighold"),
                         ("__stack_chk_fail_local", "__stack_chk_fail"), ("GLOBAL", "WEAK"),
                         ("__GI_sigemptyset", "__GI_sigaddset")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                check(table.replace(old, new))
        with self.assertRaises(ValueError):
            check(table + table.splitlines()[0])
        with self.assertRaises(ValueError):
            inputs.symbols(table, "riscv64", "clang")

    def test_assignment_obligations_do_not_resolve_providers(self):
        statement = dict(operation=dict(kind="assign", target=inputs.LOCAL))
        module = dict(elf_module_symbols=dict(statements=[statement], raw_sha256="raw"))
        obj = dict(undefined={inputs.LOCAL: dict(visibility="HIDDEN")})
        obligation = dict(name=inputs.LOCAL, typed_declaration=False, source_visibility=None,
                          effective_visibility="hidden", untyped_operational_use_admitted=False)
        aliases = dict(profile="undefined_symbols_v1", statement_count=1, raw_assembly_sha256="raw",
                       cross_unit_alias_exports=[], undefined_obligations=[obligation], stack_guard_relocations=[],
                       owned_object_reproduction_required=True, provider_qualification=False)

        def check(record):
            inputs.check_obligations("aarch64", module, dict(elf_module_symbols=record), obj, 2, [], {})

        check(aliases)
        for changed in (dict(cross_unit_alias_exports=["other"]), dict(undefined_obligations=[]),
                        dict(undefined_obligations=[dict(obligation, effective_visibility="default")]),
                        dict(undefined_obligations=[dict(obligation, untyped_operational_use_admitted=True)])):
            with self.assertRaises(ValueError):
                check(dict(aliases, **changed))

    def test_guard_stays_unresolved(self):
        arch = "aarch64"
        unit = dict(id="u", status=inputs.DIAGNOSTIC, failure=inputs.FAILURE, lowered=False, verified=True,
                    interface=inputs.interface(arch))
        obligations = dict(required_platform_interfaces=[dict(unit="u", interfaces=[unit["interface"]])],
                           platform_resource_closure_complete=False)
        table = dict(**obligations, closed=False, source_inventory_complete=False, inventory_complete=False,
                     declarations=[], definitions=[], definition_references=[], image_visibility={},
                     export_resolutions=[], comdat_resolutions=[])
        coverage = dict(**obligations, symbol_inventory=deepcopy(table), issues=["unit u: " + inputs.FAILURE])
        inputs.unresolved(coverage, unit, arch)
        for values in (dict(guard_source="fs:40"), dict(provider_qualified=True), dict(allocation=True),
                       dict(failure_symbol="__stack_chk_fail"), dict(bytes=128.0), dict(alignment=16)):
            altered = dict(unit, interface=dict(unit["interface"], **values))
            with self.subTest(values=values), self.assertRaises(ValueError):
                inputs.unresolved(coverage, altered, arch)
        for altered in (dict(coverage, required_platform_interfaces=[]), dict(coverage, issues=[]),
                        dict(coverage, symbol_inventory=dict(table, closed=True)),
                        dict(coverage, symbol_inventory=dict(table, definitions=["sighold"]))):
            with self.assertRaises(ValueError):
                inputs.unresolved(altered, unit, arch)

    def test_no_trace_on_import_failure_or_partial_lane(self):
        unit = dict(status=inputs.DIAGNOSTIC, failure=inputs.FAILURE, lowered=False, verified=True)
        lane = dict(status=inputs.BLOCKED, units=dict(sighold=unit), gcc=dict(sighold={}))
        inputs.selected_lane(lane)
        for altered in (dict(lane, status=inputs.IMPORT), dict(lane, gcc={}),
                        dict(lane, units=dict(sighold=dict(unit, verified=1))),
                        dict(lane, units=dict(sighold=dict(unit, lowered=True))),
                        dict(lane, units=dict(sighold=unit, sigrelse=unit))):
            with self.assertRaises(ValueError):
                inputs.selected_lane(altered)


if __name__ == "__main__":
    unittest.main()
