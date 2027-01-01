"""Negative controls for the musl assembly replay diagnostic and its offline audit."""

from copy import deepcopy
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "reimport"))
import assembly as probe


class AssemblyReplay(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="assembly replay ")
        self.addCleanup(work.cleanup)
        root = Path(work.name).resolve()
        self.args = SimpleNamespace(source=root / "source", output=root / "output", clang=root / "clang", audit=None)
        self.name = "src/string/aarch64/memcpy.S"
        self.obj = "obj/src/string/aarch64/memcpy.lo"
        self.argv = ["--target=aarch64-unknown-linux-musl", "-c", "-o", self.obj, str(self.args.source / self.name)]
        # Header-only control. A real input must also match the historical object pin.
        self.elf = bytearray(64)
        self.elf[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", self.elf, 16, 1, 183)
        self.action = dict(source=self.name, original_argv=self.argv, original_object={"sha256": probe.sha(self.elf)},
                           source_sha256=probe.sha(b"source"), event="a" * 32, entry="native-source-0001", isa="aarch64")
        self.lane = self.args.output / "aarch64"
        (self.lane / "logs").mkdir(parents=True)
        headers = []
        for name in probe.HEADERS:
            for mode in ("direct", "saved"):
                path = self.lane / mode / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"header")
            headers.append(probe.info(path))
        self.plan = {"lanes": {"aarch64": {"generated_headers": headers, "actions": [self.action]}},
                     "runtime_accepted": False}
        self.stage = (self.lane / "saved" / self.obj).with_suffix(".s")
        self.original = self.lane / "direct" / self.obj
        for label, cwd, argv, products in probe.commands(self.lane, self.action):
            out, err, receipt = probe.logs(self.lane, self.action, label)
            out.write_bytes(b"stage" if label == "preprocess" else b"")
            err.write_bytes(b"")
            command = dict(argv=[str(self.args.clang), *argv], cwd=str(cwd), exit_code=0)
            receipt.write_bytes(probe.abi.canonical(command))
            for product in products:
                path = cwd / product
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"stage" if path == self.stage else self.elf)
        for table, value in ((probe.LANES, (2, 183, 1, 1, 1)),
                             (probe.STAGES, probe.sha(probe.abi.canonical({self.name: probe.sha(b"stage")})))):
            change = patch.dict(table, {"aarch64": value})
            change.start()
            self.addCleanup(change.stop)
        self.args.audit = self.audit()

    def audit(self):
        with patch.object(probe.subprocess, "run", side_effect=AssertionError("audit invoked a compiler")):
            return probe.audit(self.args, deepcopy(self.plan))

    def test_read_only_audit_and_digest(self):
        self.assertEqual(self.audit(), self.args.audit)
        self.args.audit = "0" * 64
        with self.assertRaisesRegex(ValueError, "digest"):
            self.audit()

    def test_output_selection_and_stage_overlap(self):
        self.assertEqual(probe.object_name(self.name, self.argv, self.args.source), Path(self.obj))
        for output in ("memcpy.s", "other.s", self.obj[:-2] + "s", "../memcpy.lo", self.obj + ".o"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                probe.object_name(self.name, [*self.argv[:-2], output, self.argv[-1]], self.args.source)
        self.argv[-2] = self.obj[:-2] + "s"
        with self.assertRaisesRegex(ValueError, "overlap"):
            list(probe.commands(self.lane, self.action))

    def test_missing_duplicate_or_modified_inventory(self):
        item = [self.action["source_sha256"], self.action["original_object"]["sha256"],
                [*self.argv[:-1], "$SOURCE/" + self.name]]
        pin = probe.sha(probe.abi.canonical([{}, {self.name: item}]))
        with patch.dict(probe.INVENTORY, {"aarch64": pin}):
            probe.check_inventory("aarch64", self.args.source, {}, [self.action])
            for change in ([], [self.action] * 2, [dict(self.action, source="another.S")],
                           [dict(self.action, source_sha256="0" * 64)],
                           [dict(self.action, original_argv=["-save-temps=obj", *self.argv])]):
                with self.assertRaises(ValueError):
                    probe.check_inventory("aarch64", self.args.source, {}, change)

    def test_typed_selection_and_unqualified_object(self):
        candidate = dict(before_identity=None, eligible=True, fresh_named_file_after_original_action=True,
                         producer_attribution_proven=False, producer_source_consumption_proven=False,
                         format_validated=False, target_abi_profile_admitted=False)
        for selected in (True, False):
            profile = "separate-explicit-output-v1" if selected else "unsupported-original-object-option-grammar"
            selection = dict(argv_grammar="paired-options-and-explicit-no-operand-flags-v1",
                             profile=profile, required=selected, selected_count=int(selected), selection_complete=selected)
            row = dict(original_object_selection=selection, original_object_outputs=[candidate] if selected else [])
            probe.check_selection(row, selected)
            for change in (dict(required=not selected), dict(selected_count=selected), dict(profile="wrong")):
                with self.assertRaises(ValueError):
                    probe.check_selection(dict(row, original_object_selection=dict(selection, **change)), selected)
            if selected:
                for key, value in candidate.items():
                    with self.subTest(field=key), self.assertRaises(ValueError):
                        probe.check_selection(dict(row, original_object_outputs=[dict(candidate, **{key: not value})]), True)

    def test_retention_wrapper_matches_nested_file_and_original(self):
        path = self.lane / "copy"
        path.write_bytes(self.elf)
        original = probe.info(self.original)
        wrapper = dict(source_path=str(self.original), retained=probe.info(path),
                       bytes=len(self.elf), sha256=original["sha256"])
        probe.retained_blob(wrapper, self.lane, "copy", original)
        for change in (dict(sha256="0" * 64), dict(bytes=1), dict(source_path=str(path)),
                       dict(retained=dict(wrapper["retained"], sha256="0" * 64))):
            with self.assertRaises(ValueError):
                probe.retained_blob(dict(wrapper, **change), self.lane, "copy", original)

    def test_source_placeholder_cannot_hide_a_changed_path(self):
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            probe.portable("-I$SOURCE/arch", self.args.source)

    def test_unrecorded_extra_stage(self):
        self.original.with_suffix(".s").write_bytes(b"stage")
        with self.assertRaisesRegex(ValueError, "extra"):
            self.audit()

    def test_symbolic_and_hard_linked_artifacts(self):
        extra = self.original.with_suffix(".s")
        extra.symlink_to(self.stage)
        with self.assertRaisesRegex(ValueError, "symbolic"):
            self.audit()
        extra.unlink()
        extra.hardlink_to(self.stage)
        with self.assertRaisesRegex(ValueError, "shared"):
            self.audit()

    def test_missing_reassembly(self):
        Path(str(self.lane / "saved" / self.obj) + ".o").unlink()
        with self.assertRaises(OSError):
            self.audit()

    def test_target_mismatch_even_with_replaced_digest(self):
        struct.pack_into("<H", self.elf, 18, 62)
        self.original.write_bytes(self.elf)
        self.action["original_object"]["sha256"] = probe.sha(self.elf)
        with self.assertRaisesRegex(ValueError, "ELF target"):
            self.audit()

    def test_preprocessor_disagreement_and_consistent_stage_substitution(self):
        self.stage.write_bytes(b"another stage")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.audit()
        out, _, _ = probe.logs(self.lane, self.action, "preprocess")
        out.write_bytes(b"another stage")
        with self.assertRaisesRegex(ValueError, "independent stage"):
            self.audit()

    def test_changed_status_command_and_diagnostic(self):
        _, err, receipt = probe.logs(self.lane, self.action, "save")
        command = probe.read(receipt)
        for changed in (dict(command, exit_code=False), dict(command, exit_code=1),
                        dict(command, argv=self.argv), dict(command, cwd=str(self.lane))):
            receipt.write_bytes(probe.abi.canonical(changed))
            with self.assertRaisesRegex(ValueError, "command"):
                self.audit()
        receipt.write_bytes(probe.abi.canonical(command))
        err.write_bytes(b"warning")
        with self.assertRaisesRegex(ValueError, "diagnostic"):
            self.audit()

    def test_changed_generated_header(self):
        (self.lane / "saved" / probe.HEADERS[1]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "header"):
            self.audit()

    def test_rewritten_report_cannot_promote_a_gate(self):
        path = self.args.output / "report.json"
        replacement = dict(probe.read(path), runtime_accepted=True)
        path.write_bytes(probe.abi.canonical(replacement))
        self.args.audit = probe.sha(path.read_bytes())
        with self.assertRaisesRegex(ValueError, "report"):
            self.audit()


if __name__ == "__main__":
    unittest.main()
