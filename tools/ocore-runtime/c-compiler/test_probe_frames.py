"""Offline checks of the original function-range replay boundary."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("probe_frames", Path(__file__).with_name("probe_frames.py"))
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)
UNMET = probe.inventory.check.Unmet
ONE = (b"  .globl foo\n  .text\n  .type foo, @function\nfoo:\n  push %rbp\n  mov %rsp, %rbp\n"
       b"  sub $16, %rsp\n  .loc 1 2\n  lea g(%rip), %rax\n  mov %rbp, %rsp\n  pop %rbp\n  ret\n")
TWO = ONE.replace(b"foo", b"bar").replace(b".globl", b".local")
DATA = b"  .type data, @object\n"


class FrameProbes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.asm = self.root / "source.s"
        self.asm.write_bytes(DATA + ONE + TWO)
        self.event = dict(unit="host/reference/source.c.s", assembly=probe.pin(self.asm),
                          configuration=probe.inventory.identity(b"configuration"),
                          event=probe.inventory.identity(b"command"))
        self.reject = dict(stage="rejected", reason="construction", detail=[
            dict(record=11, body=0, stage="body", reason="unsupported")])
        self.good = dict(stage="constructed", format="ocore-machine-body-contract-v7", records=12, locations=1,
                         unresolved=1, digest=probe.inventory.identity(b"test unit"))
        self.functions = list(probe.envelopes(self.asm.read_bytes()))
        for i, row in enumerate(self.functions):
            row.update(broad=deepcopy(self.reject), integer=deepcopy(self.good if not i else self.reject))
        self.response = dict(input=deepcopy(self.event), result=dict(functions=self.functions, **probe.GATES))

    def test_envelopes_cover_each_preamble_and_terminal_return(self):
        self.assertEqual([(r["name"], r["start"], r["end"]) for r in self.functions], [
            ("foo", len(DATA), len(DATA + ONE)), ("bar", len(DATA + ONE), self.asm.stat().st_size)])
        self.assertEqual(self.functions[0]["sha256"], probe.inventory.identity(ONE)["sha256"])
        self.assertEqual(list(probe.envelopes(DATA)), [])
        for malformed in [ONE + ONE, ONE[:-1], ONE.replace(b"foo:", b"bar:"),
                          TWO.replace(b".local bar", b".local foo"), ONE.replace(b".text", b".data"),
                          ONE.replace(b"@function", b"%function"),
                          ONE.replace(b"@function", b"@object") + TWO,
                          ONE.replace(b"  .type foo, @function\n", b"") + TWO,
                          b"  .text; .type hidden, @function\n" + TWO]:
            with self.subTest(malformed=malformed), self.assertRaises(UNMET):
                list(probe.envelopes(malformed))

    def test_both_profiles_and_all_fields_are_required(self):
        self.assertEqual(probe.reconcile(self.event, self.response),
                         dict(functions=2, broad_rejected=2, integer_constructed=1, integer_rejected=1))
        result = self.response["result"]
        first, last = self.functions
        for owner, key, wrong in [
                (self.response["input"], "unit", "other"), (result, "unit_admitted", 0),
                (result, "runtime_accepted", True), (result, "compiler_output_routed_through_ocore", True),
                (result, "functions", self.functions[:1]), (result, "functions", self.functions[::-1]),
                (result, "functions", self.functions * 2), (last, "start", first["start"]),
                (last, "end", last["end"] - 1), (last, "sha256", first["sha256"]), (last, "name", "foo"),
                (first, "broad", self.good), (last, "integer", dict(self.reject, reason="")),
                (last, "broad", dict(self.reject, qualified=True)), (first["integer"], "records", 11),
                (first["integer"], "unresolved", 0), (first["integer"], "locations", True),
                (first["integer"], "format", "ocore-machine-body-contract-v5"),
                (first["integer"]["digest"], "bytes", True), (first["integer"]["digest"], "sha256", "0")]:
            with self.subTest(key=key, value=wrong):
                prior, owner[key] = owner[key], wrong
                with self.assertRaises((UNMET, ValueError)):
                    probe.reconcile(self.event, self.response)
                owner[key] = prior
        self.asm.write_bytes(ONE)
        with self.assertRaises(UNMET):
            probe.reconcile(self.event, self.response)

    def test_issue_shape_and_zero_based_record_ids(self):
        syntax = dict(kind="Operand", record=0, reason="unsupported operand")
        body = self.reject["detail"][0]
        for reason, issue in [("syntax", syntax), ("construction", body),
                              ("construction", dict(body, record=None)),
                              ("declarations", dict(body, body=None, record=None, stage="source-observation"))]:
            self.functions[0]["broad"] = dict(self.reject, reason=reason, detail=[issue])
            probe.reconcile(self.event, self.response)
            for malformed in (None, False, {}, [], [None], ["unsupported"], [{}], [dict(issue, reason=" ")],
                              [issue, dict(issue, record=12)], [dict(issue, record=True)], [dict(issue, record=-1)],
                              [dict(issue, qualified=True)], [dict(issue, body=False)], [dict(issue, body=1)],
                              [dict(issue, stage="unknown")], [dict(issue, kind="unknown")]):
                with self.subTest(reason=reason, detail=malformed), self.assertRaises(ValueError):
                    self.functions[0]["broad"]["detail"] = malformed
                    probe.reconcile(self.event, self.response)
        # The viewer checks shape without opening a producer path. A live check additionally
        # bounds syntax record IDs against the independently counted original records.
        rejected = dict(self.reject, reason="syntax", detail=[dict(syntax, record=12)])
        self.assertEqual(probe.viewer.frame_stage("integer", rejected, len(ONE)), "syntax")
        with self.assertRaises(ValueError):
            probe.viewer.frame_stage("broad", dict(rejected, detail=[]), len(ONE))
        for reason, issue in [("syntax", dict(syntax, record=None)), ("syntax", body),
                              ("declarations", body), ("construction", syntax), ("other", body)]:
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                self.functions[0]["broad"] = dict(self.reject, reason=reason, detail=[issue])
                probe.reconcile(self.event, self.response)

    def test_failure_and_complete_logs_survive_malformed_or_missing_responses(self):
        line = probe.encode(self.response) + b"\n"
        for i, (response, error, code, recorded) in enumerate([
                (line * 2, b"warning", 0, 2), (line * 2, b"", 1, 2),
                (b"bad\n" + line, b"input rejected", 1, 1),
                (line, b"", 0, 1), (line * 3, b"", 0, 2), (line + line.rstrip(), b"", 0, 1)]):
            with self.subTest(i=i):
                example = self.root / "probe"
                example.write_text("#!/usr/bin/python3\nimport sys\nsys.stdin.buffer.read()\n"
                                   f"sys.stdout.buffer.write({response!r})\nsys.stderr.buffer.write({error!r})\n"
                                   f"sys.exit({code})\n")
                example.chmod(0o700)
                folder = self.root / str(i)
                result = dict(example=probe.pin(example), lanes={}, failures=[])
                probe.batch(result, folder, "host", [self.event] * 2)
                self.assertTrue(result["failures"])
                host = result["lanes"]["host"]
                self.assertEqual((host["recorded"], host["command"]["exit"]), (recorded, code))
                self.assertEqual((folder / "records.jsonl").read_bytes(), response)
                self.assertEqual((folder / "stderr").read_bytes(), error)
                self.assertEqual([json.loads(r) for r in (folder / "requests.jsonl").read_bytes().splitlines()],
                                 [self.event, self.event])


    def test_empty_source_may_be_reported_but_zero_total_is_not_success(self):
        self.asm.write_bytes(DATA)
        self.event["assembly"] = probe.pin(self.asm)
        self.response["input"] = self.event
        self.response["result"]["functions"] = []
        self.assertFalse(probe.reconcile(self.event, self.response))

        def write(name, **data):
            path = self.root / name
            path.write_bytes(probe.encode(data))
            return probe.pin(path)

        comparison = write("comparison.json", status="HOSTED_MATCH", comparisons=[], lanes={"host": {}},
                           plain_char_profile="signed")
        report = write("inventory.json", comparison=comparison, comparison_status="HOSTED_MATCH", case_order=["empty.c"],
                       comparisons=[], plain_char_profile="signed", lanes={"host": {}})
        summary = dict(inventory_schema="ostadix.chibicc-cc1-inventory/v2", inventory_sha256=report["sha256"],
                       comparison_status="HOSTED_MATCH", comparison_differences=0, plain_char_profile="signed",
                       all_files=1)
        example = self.root / "probe"
        example.write_text("#!/usr/bin/python3\nprint(" + repr(probe.encode(self.response).decode()) + ")\n")
        example.chmod(0o700)
        result = dict(example=probe.pin(example), lanes={}, failures=[], helpers=[])
        with patch.object(probe.viewer, "inspect_assembly", return_value=summary), \
                patch.object(probe, "inputs", return_value=[self.event]), \
                self.assertRaisesRegex(UNMET, "empty or incomplete"):
            probe.probe(result, self.root, self.root)
        self.assertEqual(result["recorded"], 1)
        self.assertEqual(result["counts"]["functions"], 0)

    def test_unstartable_probe_retains_attempt_and_empty_logs(self):
        path = self.root / "not-executable"
        path.write_bytes(b"")
        root = self.root / "attempt"
        result = dict(example=probe.pin(path), lanes={}, failures=[])
        with self.assertRaises(OSError):
            probe.batch(result, root, "host", [self.event])
        command = result["lanes"]["host"]["command"]
        self.assertIsNone(command["exit"])
        self.assertEqual(command["stdout"], probe.pin(root / "records.jsonl"))
        self.assertEqual(command["stderr"], probe.pin(root / "stderr"))


if __name__ == "__main__":
    unittest.main()
