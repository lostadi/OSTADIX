"""Portable controls for the original shared pthread_sigmask action."""

from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("probe", Path(__file__).with_name("probe_glibc_pthread_sigmask.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
inputs = probe.load("check_pthread_sigmask_inputs")
shared = inputs.shared


class PthreadSigmaskTests(unittest.TestCase):
    def test_action_help_and_matrix(self):
        with patch.object(probe.sys, "argv", ["probe", "--help"]), redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as exit_code:
                probe.load("probe_glibc_sighold").main(inputs, probe.__doc__)
        self.assertEqual(exit_code.exception.code, 0)
        text = " ".join(out.getvalue().split())
        for name in ("unused output directory", "pthread-sigmask.json", "Exit 1", "Exit 2",
                     "SIGNAL_PROVIDERS_BLOCKED", "IMPORT_BLOCKED"):
            self.assertIn(name, text)
        files = dict(manifest=inputs.pin(inputs.MANIFEST), packages=inputs.pin(inputs.jump.MANIFEST),
                     early_manifest=inputs.pin(inputs.jump.EARLY_MANIFEST))
        lanes, _ = shared.manifests(files, spec=inputs.ACTION)
        self.assertEqual(set(lanes), {"x86_64-sysv", "aarch64-aapcs64", "riscv64-lp64d"})
        for lane in lanes.values():
            self.assertEqual(lane["gcc"]["source"], "nptl/pthread_sigmask.c")
            for field in ("llvm_sha256", "headers_sha256", "gcc_object_sha256", "clang_object_sha256"):
                self.assertRegex(lane[field], "^[0-9a-f]{64}$")
        self.assertEqual(inputs.ACTION.flags, ["--linux-syscall-profile", "linux-user-raw-v1"])
        self.assertEqual(shared.ACTION.flags, [])
        with self.assertRaises(ValueError):
            shared.manifests(files)

    def test_original_action(self):
        inv = inputs.inventory
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source, build = root / "source", root / "build"
            for path in (source / inv.RULE["source"], build / inv.OBJECT):
                path.parent.mkdir(parents=True)
                path.write_text(path.name)
            src, obj = inv.pin(source / inv.RULE["source"]), inv.pin(build / inv.OBJECT)
            command = dict(name="build-pthread_sigmask", argv=["{cc}", "-c", "pthread_sigmask.c",
                                                               "-o", "{build}/" + inv.OBJECT])
            recipe = dict(commands=[{}, command], coverage=dict(required_units=[dict(inv.RULE, id="pthread_sigmask")],
                                                                required_outputs=[inv.OBJECT]))
            argv = ["-c", "pthread_sigmask.c", "-o", obj["path"]]
            unit = dict(id="e" * 32 + ":0", source=src, dependencies=[src], kind="clang",
                        producer="clang-llvm-v1", replay_argv=["cc"], replay_exit_code=0)
            event = dict(id="e" * 32, state="finished", units=[unit], outputs=[obj], exit_code=0, sources=[src],
                         kind="clang", driver_kind="clang", producer="clang-llvm-v1", cwd=str(source / "nptl"),
                         build_step=dict(name=command["name"], index=1), classification="compile", capture_errors=[],
                         argv=argv, expanded_argv=argv, translation_required=True, frontend=dict(invoked_path="cc"),
                         compiler="cc")
            self.assertEqual(inv.inventory(recipe, source, build, [event])["runtime_outputs"], [obj])
            for altered in (dict(event, exit_code=False), dict(event, sources=[]), dict(event, cwd=str(source)),
                            dict(event, units=[dict(unit, replay_exit_code=0.0)]), dict(event, outputs=[]),
                            dict(event, build_step=dict(name=command["name"], index=True)),
                            dict(event, argv=[*argv, "-fno-stack-protector"])):
                with self.assertRaises(ValueError):
                    inv.inventory(recipe, source, build, [altered])
            (build / inv.OBJECT).write_text("changed")
            with self.assertRaises(ValueError):
                inv.inventory(recipe, source, build, [event])

    def test_alias_versions_visibility_and_extent(self):
        external = ["__GI_memmove", "__GI_memset", "__GI_memcpy"]
        table = "1: 0 100 FUNC GLOBAL HIDDEN 2 __GI___pthread_sigmask\n"
        table += "2: 0 0 NOTYPE GLOBAL HIDDEN UND __stack_chk_fail_local\n"
        table += "3: 0 0 OBJECT GLOBAL DEFAULT UND __stack_chk_guard\n"
        table += "".join(f"{i}: 0 0 NOTYPE GLOBAL DEFAULT UND {name}\n" for i, name in enumerate(external, 4))
        for i, symbol in enumerate(("__pthread_sigmask", "__pthread_sigmask_2", "pthread_sigmask@@GLIBC_2.32",
                                    "pthread_sigmask@GLIBC_2.27"), 7):
            table += f"{i}: 0 100 FUNC GLOBAL DEFAULT 2 {symbol}\n"

        def inspect(text):
            return inputs.symbols(text, "riscv64", "owned")

        self.assertEqual(len(inspect(table)["definitions"]), 5)
        for old, new in (("2.27", "2.17"), ("@@", "@"), ("HIDDEN", "DEFAULT"), ("GLOBAL", "WEAK"),
                         ("__GI_memcpy", "__GI_memset"), ("8: 0", "8: 1"), ("7: 0 100", "7: 0 99"),
                         ("__pthread_sigmask_2", "__pthread_sigmask"), ("OBJECT", "NOTYPE")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                inspect(table.replace(old, new))
        with self.assertRaises(ValueError):
            inputs.symbols(table, "aarch64", "owned")

    def test_unresolved_signal_provider(self):
        for arch, nr, position in (("x86_64", "14", 3), ("aarch64", "135", 4), ("riscv64", "135", 4)):
            guard = inputs.interface(arch)
            self.assertEqual(guard["syscall"]["sites"], [dict(function=inputs.OWNER, block=3, instruction=position,
                                                              arity=4, constant_number=nr)])
            unit = dict(id="u", interface=guard, status=shared.DIAGNOSTIC, verified=True,
                        lowered=False, failure=inputs.FAILURE)
            lane = dict(status=inputs.BLOCKED, gcc={inputs.NAME: {}}, units={inputs.NAME: unit})
            shared.selected_lane(lane, spec=inputs.ACTION)
            for status in (shared.IMPORT, shared.BLOCKED, "GREEN"):
                with self.assertRaises(ValueError):
                    shared.selected_lane(dict(lane, status=status), spec=inputs.ACTION)
            obligations = dict(required_platform_interfaces=[dict(unit="u", interfaces=[guard])],
                               platform_resource_closure_complete=False)
            table = dict(**obligations, closed=False, source_inventory_complete=False, inventory_complete=False,
                         declarations=[], definitions=[], definition_references=[], image_visibility={},
                         export_resolutions=[], comdat_resolutions=[])
            coverage = dict(**obligations, symbol_inventory=table, issues=["unit u: " + inputs.FAILURE])
            shared.unresolved(coverage, unit, arch, expected=guard)
            for change in (dict(syscall=None), dict(syscall=dict(guard["syscall"], sites=[])), dict(allocation=1),
                           dict(provider_qualified=True), dict(failure_symbol="__stack_chk_fail")):
                with self.assertRaises(ValueError):
                    shared.unresolved(coverage, dict(unit, interface=dict(guard, **change)), arch, expected=guard)

    def test_versions_are_not_provider_closure(self):
        module = dict(elf_module_symbols=dict(statements=[], raw_sha256="sha"))
        versions = {"pthread_sigmask@GLIBC_2.17": "__pthread_sigmask_2", "pthread_sigmask@@GLIBC_2.32": "__pthread_sigmask"}
        table = dict(profile="versioned_aliases_v1", versioned_definitions=versions, versioned_provider_resolution=False,
                     raw_assembly_sha256="sha", statement_count=0, cross_unit_alias_exports=[], undefined_obligations=[],
                     stack_guard_relocations=[], owned_object_reproduction_required=True, provider_qualification=False)

        def check(record):
            shared.check_obligations("aarch64", module, dict(elf_module_symbols=record), {}, 2, [], {},
                                     versions=inputs.versions("aarch64"))

        check(table)
        for change in (dict(versioned_definitions={}), dict(versioned_definitions=inputs.versions("x86_64")),
                       dict(versioned_provider_resolution=True), dict(provider_qualification=True),
                       dict(cross_unit_alias_exports=["__pthread_sigmask"])):
            with self.assertRaises(ValueError):
                check(dict(table, **change))


if __name__ == "__main__":
    unittest.main()
