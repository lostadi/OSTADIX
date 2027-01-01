"""Offline checks for the byte, profile and replay contract of glibc jump diagnostics."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("syntax", Path(__file__).with_name("check_glibc_jump_syntax.py"))
syntax = importlib.util.module_from_spec(spec)
spec.loader.exec_module(syntax)


class SyntaxChecks(unittest.TestCase):
    def setUp(self):
        storage = tempfile.TemporaryDirectory(prefix="jump profile ")
        self.addCleanup(storage.cleanup)
        self.root = Path(storage.name).resolve()
        self.raw = b"1: j 1b\nunknown\n"
        self.unit = {}
        for key, content in (("preprocessed", self.raw), ("macros", b"#define X 1\n"), ("driver", b"cc1\n")):
            path = self.root / ("orig-" + key)
            path.write_bytes(content)
            self.unit[key] = syntax.pin(path)
        self.key = "riscv64-lp64d"
        self.target, self.selected = syntax.selection(self.root, self.key, "entry", self.unit)
        self.digest = syntax.save(self.root / "selection.json", self.selected)["sha256"]

    def report(self, selected, digest):
        identity = syntax.identity(self.raw)
        source = dict(format="ocore-machine-original-source-claim-v1", unit_id="entry",
                      input_form="configured_assembly_text", decoded_assembly=identity,
                      files=[dict(id=0, logical_path="entry.s", identity=identity)],
                      build_configuration=selected["build_configuration"]["identity"],
                      frontend_event=selected["frontend_event"]["identity"])
        records, coverage = [], []
        for i, (start, end, kind) in enumerate(((0, 2, "label"), (3, 7, "instruction"), (8, 15, "instruction"))):
            span = dict(start=start, end=end)
            records.append(dict(id=i, kind=kind, span=span, origins=[dict(file=0, span=span)]))
            coverage.extend([dict(Record=dict(index=i, span=span)), dict(Trivia=dict(start=end, end=end+1))])
        inventory = dict(format="ocore-selected-assembly-syntax-inventory-v1", profile=selected["profile"],
                         records=records, source=source)
        return dict(format="ocore-configured-assembly-syntax-v1", selection=deepcopy(selected),
                    target=self.target, selection_sha256=digest, inventory=inventory, coverage=coverage,
                    origin="byte offsets within configured assembly only", coverage_relative_to_selected_inventory=True,
                    syntax_supported=False, required_syntax_features=[],
                    label_uses=[dict(record=1, number=1, direction="Backward", definition=0)],
                    problems=[dict(record=2, kind="UnsupportedInstruction", reason="unknown opcode")], **syntax.GATES)

    @staticmethod
    def seal(report):
        text = json.dumps(report["inventory"])
        report.update(syntax_inventory_json=text, selected_inventory=syntax.identity(text.encode()))
        return report

    def check(self, change=None):
        report = self.report(self.selected, self.digest)
        if change:
            change(report)
        return syntax.inspect(self.seal(report), self.selected, self.digest, self.target, self.raw)

    def test_x86_cet_declarations_cannot_substitute_for_each_other(self):
        ibt, shstk = "cet_indirect_branch_tracking", "cet_shadow_stack"
        features = syntax.PROFILES["x86_64-sysv"][-1]
        self.assertTrue({ibt, shstk}.issubset(features))
        for op, wanted, wrong in [(b"endbr64", ibt, shstk), (b"rdsspq %rax", shstk, ibt),
                                  (b"incsspq %rbx", shstk, ibt), (b"rstorssp -8(%rcx)", shstk, ibt),
                                  (b"saveprevssp", shstk, ibt)]:
            rows = [dict(kind="instruction")]
            profile = dict(architecture="x86_64", features=features)
            syntax.check_cet(rows, [op], [wanted], profile)
            with self.assertRaisesRegex(ValueError, "missing x86"):
                syntax.check_cet(rows, [b"  "], [], profile)
            for required in ([], [wrong], [wanted, wrong]):
                with self.assertRaisesRegex(ValueError, "CET"):
                    syntax.check_cet(rows, [op], required, profile)
            with self.assertRaisesRegex(ValueError, "CET"):
                syntax.check_cet(rows, [op], [wanted], dict(profile, features=[wrong]))
            with self.assertRaisesRegex(ValueError, "CET"):
                syntax.check_cet([dict(kind="data")], [op], [wanted], profile)

    def test_complete_unsupported_diagnostic(self):
        self.assertEqual(self.check(), dict(records=3, problems=1, syntax_supported=False))
        self.assertTrue(syntax.is_trivia(b"  ;\n# asm comment\n", "rv64"))
        self.assertFalse(syntax.is_trivia(b'# 41 "header"\n', "rv64"))

    def test_hold_profile_and_no_qualification(self):
        for key in syntax.GATES:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(lambda r: r.update({key: True}))
        with self.assertRaises(ValueError):
            self.check(lambda r: r["selection"]["profile"].update(abi="sysv_amd64"))
        with self.assertRaises(ValueError):
            self.check(lambda r: r["inventory"]["source"].update(build_configuration={}))

    def test_changed_spans_and_disguised_last_record(self):
        def hide(report):
            report["inventory"]["records"].pop()
            report["coverage"][-2:] = [dict(Trivia=dict(start=8, end=16))]
            report.update(syntax_supported=True, problems=[])
        for change in (hide, lambda r: r["coverage"].pop(),
                       lambda r: r["coverage"][1]["Trivia"].update(end=4),
                       lambda r: r["inventory"]["records"][1].update(origins=[])):
            with self.assertRaises(ValueError):
                self.check(change)

    def test_local_labels_and_problem_indices(self):
        for change in (lambda r: r.update(label_uses=[]), lambda r: r["label_uses"][0].update(definition=2),
                       lambda r: r["problems"][0].update(record=True),
                       lambda r: r["problems"][0].update(record=3),
                       lambda r: r["problems"][0].update(kind="Unknown"),
                       lambda r: r["problems"].extend(r["problems"]), lambda r: r.update(syntax_supported=True),
                       lambda r: r.update(required_syntax_features=["future"])):
            with self.assertRaises(ValueError):
                self.check(change)

    def test_repeat_and_exit_are_mandatory(self):
        for mode in ("same", "changed reason", "wrong exit", "changed input"):
            with self.subTest(mode=mode):
                base = self.root / mode

                def invoke(directory, tool, args, entry):
                    selection = syntax.pin(base / "selection.json")
                    report = self.report(syntax.read(selection), selection["sha256"])
                    if mode == "changed reason" and directory != base:
                        report["problems"][0]["reason"] = "changed"
                    if mode == "changed input":
                        (base / "entry.s").write_bytes(b"nop")
                    entry.update(argv=["compiler", *args], exit_code=0 if mode == "wrong exit" else 1)
                    syntax.save(directory / "syntax.json", self.seal(report))

                with mock.patch.object(syntax, "invoke", side_effect=invoke) as calls:
                    args = (base, self.key, "entry", self.unit, {}, {})
                    if mode == "same":
                        syntax.observe(*args)
                        self.assertEqual(calls.call_count, 2)
                        self.assertEqual(args[-1]["status"], "UNSUPPORTED")
                    else:
                        with self.assertRaises(ValueError):
                            syntax.observe(*args)


if __name__ == "__main__":
    unittest.main()
