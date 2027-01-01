"""Regression controls over a real five-target pilot, retaining original files."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check
import trust


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.top = check.read(run / "inputs.json")
        cls.report = check.read(run / "report.json")
        cls.lane = check.read(run / "x86_64/inputs.json")
        cls.profiles = check.read(root)["profiles"]
        cls.abi = Path(cls.lane["receipts"]["roles.json"]["path"]).parent
        with (run / "x86_64/results.jsonl").open() as stream:
            units = list(map(json.loads, stream))
        cls.row = next(u for u in units if u["status"] == "VERIFIED")
        cls.asm = next(u for u in units if u["kind"] == "assembly")
        with (cls.abi / "sites.jsonl").open() as stream:
            cls.sites = {
                s["entry"]: s for s in map(json.loads, stream) if s["entry"] in (cls.asm["entry"], cls.row["entry"])
            }

    def test_meta(self):
        check.check_meta(self.top, self.report, run, True)
        with self.assertRaises(ValueError):
            check.check_meta(self.top, self.report, run, False)
        for change in [
            dict(status="GREEN"),
            dict(status="RED"),
            dict(runtime_accepted=True),
            dict(source_revision="fake"),
            dict(target_program_executed=True),
            dict(probe=False),
            dict(tools_stable=False),
            dict(argv=[]),
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.check_meta(self.top, dict(self.report, **change), run, True)

    def test_lane(self):
        pin = self.profiles["x86_64"]
        llvm = self.top["tools"][1]
        check.check_lane_inputs(self.lane, "x86_64", pin, llvm)
        with self.assertRaisesRegex(ValueError, "untrusted LLVM"):
            check.check_lane_inputs(self.lane, "x86_64", pin, dict(llvm, sha256="0" * 64))
        for name in ["configure_ids", "failed_required_units", "counts", "original_inventory", "original_report"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                check.check_lane_inputs(dict(self.lane, **{name: None}), "x86_64", pin, llvm)
        for item in ["roles_sha256", "sites_sha256", "report_sha256", "proposed_inventory_sha256"]:
            with self.subTest(item=item), self.assertRaises(ValueError):
                check.check_lane_inputs(self.lane, "x86_64", dict(pin, **{item: "0" * 64}), llvm)

    def test_pilot(self):
        with (run / "x86_64/results.jsonl").open() as stream:
            sites = {r["entry"]: r for r in map(json.loads, stream)}
        self.assertEqual(check.pilot_set(sites), set(sites))
        sites[self.row["entry"]]["source"] = "unrelated.c"
        with self.assertRaises(ValueError):
            check.pilot_set(sites)

    def test_preservation_and_receipt(self):
        root = run / "x86_64" / self.row["entry"]
        proof = check.read(root / "proof.json")
        inventory = check.replay_inventory(
            check.read(root / "inventory.json"), Path(self.row["ir"]["path"]), self.top["tools"][1]
        )
        receipt = check.read(root / "verification.json")
        module = check.read(root / "module.mir")
        digest = self.row["module"]["sha256"]
        check.check_preservation(proof, inventory, module)
        check.check_verification(receipt, module, digest)
        for change in [
            dict(schema="false"),
            dict(other_abi_storage_metadata_semantics_qualified=True),
            dict(ordinary_direct_call_extension_accounting=False),
            dict(mappings={}),
            dict(counts={}),
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.check_preservation(dict(proof, **change), inventory, module)
        with self.assertRaises(check.independent.InventoryMismatch):
            check.check_preservation(proof, dict(inventory, functions={}), module)
        for change in [
            dict(verifier="fake"),
            dict(target={}),
            dict(functions=[]),
            dict(global_count=777),
            dict(format="other"),
            dict(verified=1),
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.check_verification(dict(receipt, **change), module, digest)

    def test_object(self):
        failed = dict(self.row, object={"exit_code": 137})
        with self.assertRaises(ValueError):
            check.object_status(failed, None)
        del failed["object_artifact"]
        self.assertEqual(check.object_status(failed, None), "OBJECT_REFUSED")
        self.assertEqual(check.object_status(self.asm, None), "NOT_ATTEMPTED")
        with self.assertRaises(ValueError):
            check.object_status(self.row, None)
        self.assertEqual(check.object_status(self.row, self.row["object_artifact"]), "ELF_CHECKED")

    def test_elf(self):
        target = {
            "target": "x86_64-unknown-none",
            "native_target": check.read(self.row["module"]["path"])["target"],
        }
        path = Path(self.row["object_artifact"]["path"])
        check.check_runtime.check_diagnostic_object(path, target)
        original = path.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            test = Path(tmp) / "module.o"
            for change in [
                original[:12],
                original[:18] + b"\xb7\0" + original[20:],
                original[:60] + b"\0\0" + original[62:],
            ]:
                test.write_bytes(change)
                with self.assertRaises(check.check_runtime.Unmet):
                    check.check_runtime.check_diagnostic_object(test, target)

    def test_input(self):
        for row in (self.row, self.asm):
            site = self.sites[row["entry"]]
            check.identity_check(row, site, "x86_64")
            for change in [
                dict(isa="aarch64"),
                dict(source="fake"),
                dict(entry="unknown"),
                dict(abi_row_sha256="0" * 64),
                dict(runtime_accepted=True),
                dict(event_sha256="0" * 64),
                dict(ir={}),
            ]:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    check.identity_check(dict(row, **change), site, "x86_64")

    def test_stage(self):
        cmd = self.row["verification"]
        base = run / "x86_64" / self.row["entry"]
        for change in [dict(exit_code=1), dict(argv=cmd["argv"] + ["--extra"]), dict(stderr={})]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.attest_stage(
                    dict(self.row, verification=dict(cmd, **change)),
                    base,
                    "verification",
                    "verify",
                    cmd["argv"],
                    cmd["cwd"],
                    {0, 1},
                )

    def test_probe_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in ["report.json", "proposed-inventory.json", "sites.jsonl"]:
                (folder / name).symlink_to(self.abi / name)
            proof = check.read(self.abi / "roles.json")
            pin = check.info(folder / "proposed-inventory.json")
            original = proof["proposed_inventory"]["path"]

            def save():
                raw = json.dumps(proof, sort_keys=True, indent=2) + "\n"
                (folder / "roles.json").write_text(raw.replace(original, pin["path"]))

            save()
            self.assertEqual(
                trust.role_proof("x86_64", folder, diagnostic)["canonical_roles_sha256"],
                self.profiles["x86_64"]["canonical_roles_sha256"],
            )
            (folder / "roles.json").write_text('{"partition":{},' + (folder / "roles.json").read_text()[1:])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                trust.role_proof("x86_64", folder, diagnostic)
            proof["partition"]["non_lowering_units"][0]["evidence"]["artifacts"][0]["sha256"] = "0" * 64
            save()
            with self.assertRaisesRegex(ValueError, "complete role diagnostic differs"):
                trust.role_proof("x86_64", folder, diagnostic)


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit("usage: controls.py PILOT TRUST X86_DIAGNOSTIC [-v]")
    run, root, diagnostic = (Path(v).resolve() for v in sys.argv[1:4])
    unittest.main(argv=sys.argv[:1] + sys.argv[4:])
