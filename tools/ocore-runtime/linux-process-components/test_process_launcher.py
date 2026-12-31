"""Exercise the musl launcher with synthetic tool outputs and tiny local files."""
from contextlib import redirect_stderr
from copy import deepcopy
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load("process_check", Path(__file__).with_name("check.py"))


class LauncherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_reject_output_in_source_or_existing_directory_before_dispatch(self):
        source = self.root / "musl"
        source.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(source, target_is_directory=True)
        existing = self.root / "output"
        existing.mkdir()
        marker = existing / "process.json"
        marker.write_bytes(b"retain me")
        args = ["check", "--source", str(source), "--previous-sha256", "a" * 64]
        for key in ("bin-dir", "llvm-bin", "llvm-library", "rust-bin", "qemu-bin", "previous-ocorec"):
            args.extend(["--" + key, str(self.root / key)])
        for path in (source / "result", alias / "result", self.root / "dir/../musl/result", existing):
            with self.subTest(path=path), patch.object(sys, "argv", [*args, "--output", str(path)]), \
                    patch.object(check, "run_checks") as run, redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    check.main()
                self.assertEqual(caught.exception.code, 2)
                run.assert_not_called()
        self.assertFalse(list(source.iterdir()))
        self.assertEqual(marker.read_bytes(), b"retain me")

    def test_catalog_requires_the_full_registry_once(self):
        coverage = load("process_isa_coverage", check.COVERAGE)
        catalog = coverage.registry_catalog(check.REGISTRY.read_text())
        rows = catalog["targets"]

        def query(entries):
            output = json.dumps(dict(catalog, targets=entries)).encode()
            with patch.object(check.subprocess, "run", return_value=SimpleNamespace(stdout=output)):
                return check.catalog("unused")

        self.assertEqual(query(rows), sorted(check.CALLS))
        extra = dict(id="new", architecture="new", target="new-target", assembler_triple="new-assembler",
                     aliases=["new-target", "new-assembler"])
        for altered in (rows[1:], rows + rows[:1], rows + [extra],
                        rows + [dict(extra, architecture=rows[0]["architecture"])],
                        [dict(rows[0], id="unknown"), *rows[1:]]):
            with self.subTest(count=len(altered)), self.assertRaises(ValueError):
                query(altered)

    def launch(self, change=None, skip=False):
        """Run the real launcher and result checks, substituting builds and child tests only."""
        out = Path(tempfile.mkdtemp(dir=self.root))
        report = dict(targets={}, suites={})

        def build(args, isa, row):
            directory = args.output / isa
            directory.mkdir()

            def artifact(name):
                path = directory / name
                path.write_text(isa + "-" + name)
                return check.info(path)

            pair = {key: artifact(key) for key in ("native", "reference", "owned")}
            row.update(products={"_Exit": pair}, originals={"_Exit": artifact("llvm")},
                       source_before=[artifact("source")], commands=[dict(stdout=artifact("stdout"))])
            for key in ("capture", "plan", "packet", "readmission", "coverage", "runtime", "reopened"):
                row[key] = artifact(key)
            return dict(receipt=artifact("receipt"), packet=row["packet"], plan=row["plan"], **pair)

        def suite(name):
            count = check.SUITES[name.removeprefix("tests.")]

            def first():
                if skip:
                    raise unittest.SkipTest("missing prerequisite")
                if change and report["suites"]:
                    path = out / change
                    self.assertTrue(path.is_file())
                    path.write_text("altered")

            tests = [unittest.FunctionTestCase(first)]
            tests.extend(unittest.FunctionTestCase(lambda: None) for _ in range(count - 1))
            return unittest.TestSuite(tests)

        with patch.dict(os.environ), patch.object(check, "configure", return_value=[]), \
                patch.object(check, "build", build), patch.object(unittest.defaultTestLoader, "loadTestsFromName", suite):
            check.run_checks(SimpleNamespace(output=out), report)
        return report

    def test_recheck_manifests_receipts_and_nested_files_after_both_suites(self):
        result = self.launch()
        self.assertEqual(len(result["targets"]), len(check.CALLS))
        self.assertTrue(all(row["passed"] for row in result["suites"].values()))
        paths = ["products.json", "originals.json", next(iter(check.SUITES)) + ".log"]
        paths.extend("x86_64/" + name for name in (
            "receipt", "capture", "plan", "packet", "readmission", "coverage", "runtime",
            "reopened", "llvm", "owned", "native", "reference", "source", "stdout"))
        for path in paths:
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "evidence changed"):
                self.launch(change=path)

    def test_skip_is_incomplete_even_with_expected_count(self):
        with self.assertRaisesRegex(ValueError, "component tests failed"):
            self.launch(skip=True)

    def test_single_getuid_objects_must_match_two_unit_receipt(self):
        # The tests build a separate, one-unit getuid recipe. Exercise its
        # actual join to the locked two-unit products without invoking a compiler.
        base = load("process_syscall", check.ROOT / "tests/test_ocore_linux_syscall.py")
        for name in ("ocorec", "clang", "clang++", "llvm-nm", "llvm-dis", "rustc", "cargo", "libLLVM"):
            (self.root / name).write_text(name)
        isa = "x86_64"
        manifest, receipt = self.root / "products.json", self.root / "receipt.json"
        pair = {}
        for key in ("reference", "owned"):
            path = self.root / key
            path.write_text(key)
            pair[key] = check.info(path)

        def command(argv, timeout):
            output = Path(argv[argv.index("-o") + 1])
            output.mkdir()
            if output.name == "product":
                interface = dict(privilege="user_mode_only", execution_environment="linux_compatible_user_process_v1")
                inventory = dict(required_platform_interfaces=[dict(interface=interface)],
                                 platform_resource_closure_complete=False)
                check.save(output / "source-group.native-ir.json", dict(module_set=dict(symbol_inventory=inventory)))
                dest = output / "component-000000/build/obj/src/unistd/getuid.o"
                body = "reference"
            else:
                check.save(output / "source-readmission.json", dict(included_original_ir_body_consistency=True,
                                                                  required_platform_interfaces=[{}]))
                dest = output / "lowered/unit-000000/module.o"
                body = "owned"
            dest.parent.mkdir(parents=True)
            dest.write_text(body)

        def getuid(change):
            group = deepcopy(pair)
            if change in group:
                group[change]["sha256"] = "0" * 64
            check.save(receipt, dict(isa=isa, products=dict(getuid=group)))
            check.save(manifest, {isa: dict(receipt=check.info(receipt))})
            if change == "stale":
                receipt.write_bytes(receipt.read_bytes() + b" ")
            case = base.LinuxSyscallTests()
            case.root, case.sdk = self.root / ("case-" + change), self.root
            case.compiler, case.library, case.olangc = self.root / "ocorec", self.root / "libLLVM", "unused"
            case.command = command
            env = dict(OCORE_TEST_RUST_BIN=str(self.root), OCORE_MUSL_SOURCE=str(self.root),
                       OCORE_TEST_PROCESS_CAPTURE="1", OCORE_TEST_RANGE_PROCESS_PRODUCTS=str(manifest))
            with patch.dict(os.environ, env), patch.object(type(case), "recipe_products", {}, create=True):
                return case.ensure_recipe_pair(isa)

        self.assertEqual(getuid("positive")["owned_identity"]["sha256"], pair["owned"]["sha256"])
        for key in ("owned", "reference", "stale"):
            with self.subTest(key=key), self.assertRaises(AssertionError):
                getuid(key)


if __name__ == "__main__":
    unittest.main()
