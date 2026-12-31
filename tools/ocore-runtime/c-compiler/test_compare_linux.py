"""Negative controls for the hosted cross-ISA comparison, without running a compiler."""
from copy import deepcopy
import importlib.util
import itertools
import json
from pathlib import Path
import struct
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


class EmulatorTests(unittest.TestCase):
    def test_only_riscv_uses_the_explicit_model(self):
        for cpu in ("rv64", "max"):
            for arch in ("riscv64", "aarch64"):
                args = compare.qemu_prefix(arch, "qemu", "root", "shim", cpu)
                expected = ["-cpu", cpu] if arch == "riscv64" else []
                self.assertEqual(args, ["qemu", *expected, "-L", "root", "-E", "LD_PRELOAD=shim"])
        for arch, model in [("x86_64", "rv64"), ("riscv64", "default"), ("riscv64", "rv64,v=true")]:
            with self.assertRaises(Unmet):
                compare.qemu_prefix(arch, "qemu", "root", "shim", model)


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


class CopyRelocationTests(Fixture):
    # A sectionless ELF64 fixture with a nonzero virtual base, two RELA
    # tables, and a COPY destination in the zero-filled tail of PT_LOAD.
    def elf(self, machine, kind=0, *, jump=False):
        data = bytearray(1024)
        base, target = 0x4000, 0x4408
        data[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHIQQ", data, 16, 3, machine, 1, base, 64)
        struct.pack_into("<HHH", data, 52, 64, 56, 2)
        struct.pack_into("<II6Q", data, 64, 1, 6, 0, base, 0, len(data), 1104, 4096)
        tags = [(7, base + 448), (8, 48), (9, 24), (23, base + 512), (2, 24), (20, 7),
                (6, base + 576), (11, 24), (5, base + 672), (10, 8),
                (0x6ffffff0, base + 704), (0x6ffffffb, 0x08000000), (0, 0)]
        size = len(tags) * 16
        struct.pack_into("<II6Q", data, 120, 2, 6, 192, base + 192, 0, size, size, 8)
        for i, (tag, value) in enumerate(tags):
            struct.pack_into("<QQ", data, 192 + 16 * i, tag, value)
        if kind:
            struct.pack_into("<QQq", data, 512 if jump else 472, target, (1 << 32) | kind, -3)
        struct.pack_into("<IBBHQQ", data, 600, 1, 17, 0, 1, target, 8)
        data[672:680] = b"\0stderr\0"
        struct.pack_into("<H", data, 706, 2)
        return data

    def compare(self, name, reference, diagnostic):
        lane = {"inputs": {"reference": self.write("reference", reference)},
                "binary": self.write("diagnostic", diagnostic)}
        result = {"lanes": {name: lane}, "failures": []}
        compare.record_copy_relocations(result, name)
        return lane["copy_relocations"], result["failures"]

    def test_all_three_machines_retain_observed_extra_or_missing_copies(self):
        for name, machine, kind in [("x86_64-sysv", 62, 5), ("aarch64-aapcs64", 183, 1024),
                                    ("riscv64-lp64d", 243, 4)]:
            with self.subTest(name=name):
                clean, copy = self.elf(machine), self.elf(machine, kind)
                evidence, failures = self.compare(name, clean, clean)
                self.assertEqual(evidence, {"status": "NO_COPY", "reference": [], "diagnostic": []})
                self.assertFalse(failures)
                for a, b, side in [(clean, copy, "diagnostic"), (copy, clean, "reference")]:
                    evidence, failures = self.compare(name, a, b)
                    self.assertEqual(evidence["status"], "MISMATCH")
                    self.assertEqual(len(failures), 1)
                    self.assertEqual(evidence[side], [{
                        "table": "DT_RELA", "ordinal": 1, "offset": 0x4408, "info": (1 << 32) | kind,
                        "type": kind, "addend": -3, "symbol_index": 1, "symbol": "stderr",
                        "size": 8, "st_info": 17, "st_other": 0, "versym": 2}])

    def test_both_sides_with_copies_require_review_and_keep_every_occurrence(self):
        data = self.elf(62, 5, jump=True)
        data[448:472] = data[472:496] = data[512:536]
        evidence, failures = self.compare("x86_64-sysv", data, data)
        self.assertEqual(evidence["status"], "REVIEW_REQUIRED")
        self.assertTrue(failures)
        for side in ("reference", "diagnostic"):
            self.assertEqual([(r["table"], r["ordinal"]) for r in evidence[side]],
                             [("DT_RELA", 0), ("DT_RELA", 1), ("DT_JMPREL", 0)])

    def test_missing_tampered_or_unmapped_tables_cannot_hide_copies(self):
        for offset, fmt, value in [
            (16, "H", 2), (18, "H", 183), (54, "H", 0), (120, "I", 0),
            (192, "Q", 17), (200, "Q", 0x4400), (216, "Q", 47), (232, "Q", 16),
            (384, "Q", 1), (480, "Q", (400 << 32) | 5), (600, "I", 8), (679, "B", 1),
        ]:
            data = self.elf(62, 5)
            struct.pack_into("<" + fmt, data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(Unmet):
                compare.copy_relocations(self.write("bad", data), 62)
        binary = self.write("changed", self.elf(62, 5))
        self.write("changed", self.elf(62))
        with self.assertRaises(Unmet):
            compare.copy_relocations(binary, 62)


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
