"""Negative controls for the hosted cross-ISA comparison, without running a compiler."""
from copy import deepcopy
import importlib.util
import itertools
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("compare_linux", Path(__file__).with_name("compare_linux.py"))
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)
Unmet = compare.check.Unmet


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return compare.pin(path)


class CatalogTests(Fixture):
    def setUp(self):
        super().setUp()
        self.profile = json.loads((compare.hosted.ACCEPTANCE / "chibicc.profile.json").read_bytes())

    def report(self):
        catalog = compare.isa.registry_catalog(compare.REGISTRY.read_text())
        ids = sorted(row["id"] for row in catalog["targets"])
        compiler = self.write("ocorec", b"fixture")
        stdout = self.write("catalog", json.dumps(catalog).encode())
        stderr = self.write("stderr", b"")
        command = {"argv": [compiler["path"], "--list-targets"], "exit_code": 0,
                   "stdout": stdout, "stderr": stderr}
        registry = compare.pin(compare.REGISTRY)
        inputs = [compare.pin(compare.isa.__file__), registry, stdout, stderr]
        return {"tools_before": {"ocorec": compiler}, "commands": [command],
                "isa_inputs_before": {p["path"]: p for p in inputs},
                "isa_coverage": {"compiler": compiler, "catalog_command": deepcopy(command),
                                 "catalog": stdout, "catalog_observed": True, "source_registry": registry,
                                 "source_catalog_observed": True, "source_catalog": catalog,
                                 "catalog_differences": {}, "catalogs_match": True,
                                 "implemented_isa_ids": ids, "source_isa_ids": ids[:]}}

    def test_stale_source_catalog_cannot_claim_agreement(self):
        report = self.report()
        self.assertEqual(compare.check_catalog(report, self.profile).keys(), compare.ROUTES.keys())
        coverage = report["isa_coverage"]
        coverage["source_catalog"]["targets"][0]["assembler_triple"] = "other"
        with self.assertRaisesRegex(Unmet, "registry differ"):
            compare.check_catalog(report, self.profile)
        report = self.report()
        report["isa_coverage"]["source_isa_ids"].append("i686")
        with self.assertRaises(Unmet):
            compare.check_catalog(report, self.profile)

    def test_matching_catalogs_with_uncovered_backend_are_rejected(self):
        text = compare.REGISTRY.read_text()
        extra = '''define_targets! {
            I686 { id: "i686", architecture: "i686", name: "i686-unknown-none",
                   triple: "i686-unknown-none-elf", aliases: [] },'''
        registry = self.root / "common.rs"
        registry.write_text(text.replace("define_targets! {", extra, 1))
        with patch.object(compare, "REGISTRY", registry):
            report = self.report()
            self.assertIn("i686", report["isa_coverage"]["implemented_isa_ids"])
            with self.assertRaisesRegex(Unmet, "uncovered backend"):
                compare.check_catalog(report, self.profile)

    def test_catalog_requires_one_matching_successful_command(self):
        for changes in ({"exit_code": 1}, {"exit_code": False}, {"timed_out": True},
                        {"argv": ["/other", "--list-targets"]}, {"stdout": self.write("other", b"")}):
            report = self.report()
            report["commands"][0].update(changes)
            report["isa_coverage"]["catalog_command"].update(changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(Unmet, "invocation"):
                compare.check_catalog(report, self.profile)
        report = self.report()
        for rows in [[], report["commands"] * 2, [dict(report["commands"][0], exit_code=1)]]:
            with self.subTest(count=len(rows)), self.assertRaisesRegex(Unmet, "invocation"):
                compare.check_catalog(dict(report, commands=rows), self.profile)

    def test_missing_profile_and_unbound_catalog_input_are_rejected(self):
        report = self.report()
        with self.assertRaisesRegex(Unmet, "target profile"):
            compare.check_catalog(report, dict(self.profile, targets=self.profile["targets"][:-1]))
        report["isa_inputs_before"].pop(str(compare.REGISTRY))
        with self.assertRaisesRegex(Unmet, "not bound"):
            compare.check_catalog(report, self.profile)


class OutputTests(Fixture):
    def setUp(self):
        super().setUp()
        self.cases = ["engine.c", "test/cold.c"]
        row = {"status": 0, "stdout": self.write("stdout", b""), "stderr": self.write("stderr", b""),
               "assembly": self.write("assembly", b"ret\n")}
        self.lanes = {name: {kind: {source: deepcopy(row) for source in self.cases}
                             for kind in ("reference", "diagnostic")} for name in compare.ROUTES}

    def test_reference_owned_and_cross_lane_pairs_cover_every_case(self):
        rows = list(compare.compare_outputs(self.lanes, self.cases))
        expected = {((name, "reference"), (name, "diagnostic")) for name in self.lanes}
        expected.update(((a, kind), (b, kind)) for a, b in itertools.combinations(self.lanes, 2)
                        for kind in ("reference", "diagnostic"))
        self.assertEqual({(tuple(r["left"]), tuple(r["right"])) for r in rows}, expected)
        self.assertEqual(len(rows), len(expected))
        self.assertTrue(all(r["cases"] == 2 and not r["differences"] for r in rows))

    def test_retain_exact_stream_assembly_and_exit_differences(self):
        name = "riscv64-lp64d"
        lane = self.lanes[name]["diagnostic"]
        lane["engine.c"].update(status=False, stderr=self.write("warning", b"\n"))
        lane["test/cold.c"].update(stdout=self.write("one", b"1"), assembly=self.write("changed", b"ret\r\n"))
        expected = {"engine.c": ["exit", "stderr"], "test/cold.c": ["stdout", "assembly"]}
        for row in compare.compare_outputs(self.lanes, self.cases):
            affected = [name, "diagnostic"] in (row["left"], row["right"])
            self.assertEqual(row["differences"], expected if affected else {})

    def test_shared_failures_or_no_assembly_do_not_count_as_a_match(self):
        for lane in self.lanes.values():
            for cases in lane.values():
                cases["engine.c"].update(status=1, assembly=self.write("empty", b""))
                del cases["test/cold.c"]["assembly"]
        for row in compare.compare_outputs(self.lanes, self.cases):
            self.assertEqual(row["differences"], {"engine.c": ["exit", "assembly"], "test/cold.c": ["assembly"]})

    def test_missing_duplicate_or_mutated_outputs_are_rejected(self):
        for cases in [[], self.cases * 2]:
            with self.assertRaises(Unmet):
                list(compare.compare_outputs(self.lanes, cases))
        with self.assertRaises(Unmet):
            list(compare.compare_outputs(dict(list(self.lanes.items())[1:]), self.cases))
        partial = deepcopy(self.lanes)
        del partial["aarch64-aapcs64"]["reference"]["test/cold.c"]
        with self.assertRaises(Unmet):
            list(compare.compare_outputs(partial, self.cases))
        self.write("assembly", b"changed after capture")
        with self.assertRaises(Unmet):
            list(compare.compare_outputs(self.lanes, self.cases))


if __name__ == "__main__":
    unittest.main()
