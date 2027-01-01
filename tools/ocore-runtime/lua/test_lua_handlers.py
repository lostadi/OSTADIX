"""Offline controls for the hosted nested Lua caller and outcome contract."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("handlers", Path(__file__).with_name("check_lua_handlers.py"))
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class Handlers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def held(self, name, payload=b""):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return h.pin(path)

    def test_return_masks_rethrow_and_both_counter_halves(self):
        raw = h.expected()
        self.assertEqual(len(raw), 160 * 88)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "fc822892bc8f4468aa748fd230e91faa98d0e1b82d0d5cee4b9019b6ff65e878")
        rows = {row[:3]: row[3:] for row in struct.iter_unpack("<22I", raw)}
        self.assertEqual(len(rows), 160)
        entries = (0x20008, 0x30009, 0x4000a, 0x5000b, 0, 0, 0, 0)
        for kind, (returned, continued, caught) in enumerate([
            (15, 7, (0, 0, 0, 0)), (15, 7, (0, 0, 0, 4)), (1, 0, (4, 0, 0, 0)),
            (15, 7, (4, 4, 4, 4)), (9, 4, (4, 0, 0, 4)),
        ]):
            self.assertEqual(rows[3, kind, 4], (15, returned, continued, *entries, *caught, 0, 0, 0, 0))
        self.assertEqual(rows[7, 3, 5][-8:], (5,) * 8)
        self.assertEqual(rows[0, 4, 2][:3], (1, 1, 0))

    def test_child_fallback_preserves_or_replaces_pending_error(self):
        raw = h.main_thread_expected()
        self.assertEqual(len(raw), 96 * 88)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "b2df21f64d072399d0521f87df99d73e6573b430494b3d8c462340e26a66a3f5")
        rows = {row[:3]: row[3:] for row in struct.iter_unpack("<22I", raw)}
        self.assertEqual(len(rows), 96)
        # Check endpoints separately from the formulas in main_thread_expected.
        self.assertEqual(rows[0, 0, 2], (1, 0, 0, 0, 0, 0, 0, 3, 2, 0, 0, 0x20008, 0x10003, 0, 1, 0, 0, 0, 0))
        self.assertEqual(rows[3, 1, 5], (15, 7, 0, 0, 0, 5, 0, 4, 1, 0, 5, 0x20008, 0x10003, 1, 1, 0, 0, 5, 1))
        self.assertEqual(rows[2, 2, 4], (7, 3, 0, 0, 4, 0, 0, 4, 1, 0, 4, 0x20008, 0x10003, 3, 3, 0, 0, 4, 1))
        self.assertEqual(rows[1, 3, 4], (3, 1, 0, 0, 0, 0, 4, 3, 2, 0, 0, 0x20008, 0x10003, 0, 1, 0, 0, 0, 0))
        self.assertEqual(rows[0, 4, 3], (1, 0, 3, 0, 0, 0, 0, 4, 1, 0, 3, 0x20008, 0x10003, 1, 1, 1, 1, 3, 1))
        self.assertEqual(rows[1, 5, 4], (3, 1, 0, 2, 0, 0, 0, 4, 1, 0, 2, 0x20008, 0x10003, 2, 2, 1, 3, 2, 1))

    def test_child_comparison_observes_every_word_and_jump_prefix(self):
        raw = h.main_thread_expected()
        h.outcome("intercept", 86, raw[:352], b"", raw)
        for i in range(0, len(raw), 4):
            changed = bytearray(raw)
            changed[i] ^= 1
            with self.assertRaises(h.check.Unmet):
                h.outcome("diagnostic", 0, bytes(changed), b"", raw)
        for code, data in [(0, raw), (86, b""), (86, raw[:351]), (87, raw[:352]), (86, h.expected()[:352])]:
            with self.assertRaises(h.check.Unmet):
                h.outcome("intercept", code, data, b"", raw)

    def test_child_report_is_distinct_and_retains_missing_coverage(self):
        report = self.held("source.json", b"{}")
        path = self.root / "missing lanes"
        with redirect_stdout(io.StringIO()):
            code = h.main(["--report", report["path"], "--output", str(path), "--main-thread",
                           "--require-rewind"])
        self.assertEqual(code, 1)
        result = json.loads((path / "handlers.json").read_bytes())
        self.assertEqual(result["schema"], "ostadix.lua-main-thread-handlers/v1")
        self.assertEqual(result["modes"], ["normal", "direct", "baselevel", "local", "close", "replace"])
        self.assertEqual((result["status"], result["cases_per_image"], result["row_bytes"]), ("FAILED", 96, 88))
        self.assertTrue(result["failures"])
        self.assertTrue(result["require_resume_flow"])
        self.assertTrue(result["require_rewind"])
        self.assertIs(result["rewind_checked"], False)
        for key in ("runtime_accepted", "provider_closure", "resume_flow_checked", "native_execution_qualified",
                    "complete_olangc_artifact", "cross_module_control_admitted", "all_isa_identity_qualified"):
            self.assertIs(result[key], False)
        self.assertEqual(result["commands"], [])

    def test_every_row_and_column_is_observed(self):
        raw = h.expected()
        for kind in ("reference", "ldo_only", "diagnostic"):
            h.outcome(kind, 0, raw, b"", raw)
        for i in range(0, len(raw), 4):
            altered = bytearray(raw)
            altered[i] ^= 1
            with self.assertRaises(h.check.Unmet):
                h.outcome("diagnostic", 0, bytes(altered), b"", raw)
        for code, data, errors in [(0, raw[:-1], b""), (0, raw + b"!", b""), (1, raw, b""),
                                   (False, raw, b""), (0, raw, b"warning")]:
            with self.assertRaises(h.check.Unmet):
                h.outcome("ldo_only", code, data, errors, raw)

    def test_interception_must_reach_first_jump_with_one(self):
        raw = h.expected()
        prefix = raw[:352]
        h.outcome("intercept", 86, prefix, b"", raw)
        for code, data in [(0, raw), (86, b""), (86, prefix[:-1]), (86, raw), (87, prefix), (-6, prefix)]:
            with self.assertRaises(h.check.Unmet):
                h.outcome("intercept", code, data, b"", raw)

    def test_library_variants_and_missing_or_substituted_input(self):
        refs = [self.held(f"ref/{i}.o", b"reference") for i in range(33)]
        owned = [self.held(f"owned/{i}.o", b"diagnostic") for i in range(33)]
        entries = [dict(source="ldo.c" if i == 9 else f"s{i}.c", reference=refs[i], diagnostic=owned[i])
                   for i in range(33)]
        for kind in ("reference", "ldo_only", "diagnostic", "intercept"):
            paths = h.objects(dict(members=entries), kind)
            expected = list(refs if kind in ("reference", "ldo_only") else owned)
            if kind == "ldo_only":
                expected[9] = owned[9]
            self.assertEqual(paths, [p["path"] for p in expected])
        for changed in [entries[1:], entries + [entries[0]], [entries[1], *entries[1:]],
                        [dict(entries[0], source="lua.c"), *entries[1:]],
                        [dict(r, source="other.c") if r["source"] == "ldo.c" else r for r in entries]]:
            with self.assertRaises(h.check.Unmet):
                h.objects(dict(members=changed), "diagnostic")
        Path(owned[9]["path"]).write_bytes(b"changed")
        with self.assertRaises(h.check.Unmet):
            h.objects(dict(members=entries), "ldo_only")

    def test_native_host_and_cross_runner_guards(self):
        with patch.object(h.platform, "machine", return_value="aarch64"):
            with self.assertRaises(h.check.Unmet):
                h.runner(dict(id="aarch64-aapcs64"), {})
        tool = self.held("qemu")
        with patch.object(h.platform, "machine", return_value="x86_64"), \
                patch.object(h.platform, "system", return_value="Linux"), \
                patch.object(h.sys, "maxsize", 2**63 - 1), \
                patch.object(h.check, "clang_target_flags", return_value=["-fuse-ld=lld"]):
            self.assertEqual(h.runner({"id": "x86_64-sysv"}, {})[-1], [])
            for key, arch, cpu in [("aarch64-aapcs64", "aarch64", []), ("riscv64-lp64d", "riscv64", ["-cpu", "rv64"])]:
                config = {"clang_targets": {key: dict(sysroot=str(self.root))}, "tools": {"qemu_" + arch: tool}}
                self.assertEqual(h.runner({"id": key}, config)[-1],
                                 [tool["path"], *cpu, "-L", str(self.root / "usr" / (arch + "-linux-gnu"))])
            Path(tool["path"]).write_bytes(b"crossed")
            with self.assertRaises(h.check.Unmet):
                h.runner({"id": key}, config)

    def test_complete_paired_inventory_and_controls(self):
        runs = {key: dict(match=True, status=86 if key == "intercept" else 0,
                          stdout=self.held(key + ".stdout", key.encode()), stderr=self.held(key + ".stderr"))
                for key in h.VARIANTS}
        targets = ("x", "y", "z")
        original = dict(failures=[], pairs=[], lanes={name: dict(runs=deepcopy(runs)) for name in targets})
        result = deepcopy(original)
        h.compare_pairs(result, targets)
        self.assertEqual(len(result["pairs"]), 12)
        self.assertEqual(result["failures"], [])
        for kind in h.VARIANTS:
            for change in [dict(match=1), dict(stderr=runs[kind]["stdout"]),
                           dict(stdout=runs[kind]["stderr"]), dict(status=False)]:
                result = deepcopy(original)
                result["lanes"]["y"]["runs"][kind].update(change)
                h.compare_pairs(result, targets)
                self.assertEqual(len(result["failures"]), 2)
        del original["lanes"]["z"]
        h.compare_pairs(original, targets)
        self.assertEqual(len(original["failures"]), 8)

    def test_missing_inventory_or_unearned_admission_writes_failed_receipt(self):
        for i, record in enumerate([{}, {"status": "GREEN"}, {"status": "RED", "complete": True}]):
            report = self.held("test.json", json.dumps(record).encode())
            path = self.root / f"trial {i}"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(h.main(["--report", report["path"], "--output", str(path)]), 1)
            out = json.loads((path / "handlers.json").read_bytes())
            self.assertEqual(out["status"], "FAILED")
            self.assertTrue(out["failures"])
            self.assertEqual(out["commands"], [])
            for key in ["runtime_accepted", "native_execution_qualified", "complete_olangc_artifact",
                        "provider_qualified", "provider_closure", "all_isa_identity_qualified",
                        "library_exposure_admitted", "cross_module_control_admitted", "resume_flow_checked"]:
                self.assertIs(out[key], False)

    def test_output_must_be_fresh_even_with_dangling_link(self):
        report = self.held("test.json", b"{}")
        (self.root / "dangling").symlink_to("absent")
        for path in [self.root, self.root / "dangling"]:
            error = io.StringIO()
            with redirect_stderr(error), self.assertRaises(SystemExit) as exit_code:
                h.main(["--report", report["path"], "--output", str(path)])
            self.assertEqual(exit_code.exception.code, 2)
            self.assertIn("new output directory", error.getvalue())
            self.assertFalse((self.root / "absent").exists())
            self.assertFalse((self.root / "handlers.json").exists())

    def test_join_requires_the_exact_member_order_and_fresh_caller(self):
        names = ["ldo"] + [f"s{i}" for i in range(32)] + ["lua"]
        sources, emitted, members = [], [], []
        for index, name in enumerate(names):
            uid = f"id{index}"
            sources.append(dict(id=uid, source=dict(path=name + ".c")))
            obj = self.held(f"lowered/unit-{index:06d}/module.o", name.encode())
            emitted.append(dict(id=uid, object=obj, verified=True, lowered=index != 0))
            if index < 33:
                ref = self.held(f"build/{name}.o", ("ref-" + name).encode())
                member = dict(index=index, member=name + ".o", bytes=ref["bytes"], sha256=ref["sha256"])
                members.append(dict(unit=uid, object=ref, provider_index=index, archive_member=member))
        archive = dict(output=self.held("build/liblua.a"), members=members, extraction_verified=False)
        stage = dict(name="original_archive_membership", status="GREEN", evidence=dict(archives=[archive]))
        row = dict(id="test", status="RED", stages=[stage],
                   capture=self.held("capture.json", json.dumps(dict(units=sources)).encode()),
                   lowering=self.held("lowered/coverage.json", json.dumps(dict(units=emitted)).encode()))
        target = dict(id="test", programs=[None, dict(required_units=["original-lua-" + n for n in names])])
        evidence = dict(status="REPRODUCED_FRAME_MATCH", provider_qualified=False, library_exposure_admitted=False,
                        buffer_layout={"bytes": 344}, buffer_candidate_sha256="c" * 64)
        caller = dict(id="id0", source=dict(sha256=h.LDO_SHA256), failure="pending", frame_evidence=evidence,
                      frame=dict(save=dict(argument_origins=[])), lowering=row["lowering"],
                      object=emitted[0]["object"], **{"mapped.o": self.held("mapped.o", b"ldo")})
        selected = h.select(row, target, caller, self.root)
        self.assertEqual(selected["members"][0]["diagnostic"], caller["mapped.o"])
        for edit in [lambda: archive.update(extraction_verified=True),
                     lambda: members.reverse(), lambda: members.pop(),
                     lambda: members[4].update(object=members[5]["object"]),
                     lambda: members[1].update(provider_index=True),
                     lambda: evidence.update(provider_qualified=True),
                     lambda: caller.update(object=emitted[1]["object"]),
                     lambda: caller.update({"mapped.o": self.held("mapped.o", b"wrong")})]:
            before = deepcopy((row, caller))
            edit()
            with self.assertRaises(h.check.Unmet):
                h.select(row, target, caller, self.root)
            row, caller = before
            archive = row["stages"][0]["evidence"]["archives"][0]
            members, evidence = archive["members"], caller["frame_evidence"]


if __name__ == "__main__":
    unittest.main()
