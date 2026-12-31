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
                         dict(functions=2, broad_rejected=2, integer_constructed=1, integer_rejected=1,
                              unresolved_x86_divide_faults=0, unresolved_x86_repeat_stores=0))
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

    def test_v7_binds_isolated_jumps_to_exact_source_label_records(self):
        # Reduced CC1 control flows. Keep the three original record numbers
        # and both alias spellings, with .loc in place of unrelated records.
        def body(name, count, instructions):
            lines = [f"  .loc 1 {i + 1}" for i in range(count)]
            lines[:7] = [f"  .local {name}", "  .text", f"  .type {name}, @function", name + ":",
                         "  push %rbp", "  mov %rsp, %rbp", "  sub $16, %rsp"]
            for i, text in instructions.items():
                lines[i] = text
            lines[-3:] = ["  mov %rbp, %rsp", "  pop %rbp", "  ret"]
            return ("\n".join(lines) + "\n").encode()

        switch = body("struct_test14", 66, {
            20: "cmp $0, %eax", 21: "je .L..61", 22: "jmp .L..64", 23: "jmp .L..60",
            26: ".L..61:", 30: "mov $1, %rax", 33: "jmp .L.return.struct_test14",
            53: ".L..64:", 57: "mov $2, %rax", 60: "jmp .L.return.struct_test14",
            61: ".L..60:", 62: ".L.return.struct_test14:"})
        double = body("from_hex", 156, {
            47: "cmp $0, %eax", 48: "je .L.else.102", 54: "mov $1, %rax", 62: "jmp .L.return.from_hex",
            63: "jmp .L.end.102", 64: ".L.else.102:", 65: ".L.end.102:", 71: "mov $2, %rax",
            103: "cmp $0, %eax", 104: "je .L.else.104", 110: "mov $3, %rax", 126: "jmp .L.return.from_hex",
            127: "jmp .L.end.104", 128: ".L.else.104:", 129: ".L.end.104:", 135: "mov $4, %rax",
            151: "jmp .L.return.from_hex", 152: ".L.return.from_hex:"})

        def check(data, fields):
            records = list(probe.inventory.generated_records(data))
            row = dict(self.good, records=len(records), locations=data.count(b".loc "), unresolved=0)
            return probe.observation("integer", {**row, **fields}, data, records)

        pair = [dict(record=63, target_record=65), dict(record=127, target_record=129)]
        for data, sites, alias in (
                (switch, [dict(record=23, target_record=61)], 62),
                (double, pair, 64)):
            self.assertEqual(check(data, {probe.ISOLATED: sites}), "constructed")
            with self.assertRaises(UNMET):
                check(data, {})
            for wrong in (None, [], sites[:-1], sites * 2, [dict(sites[0], target_record=alias), *sites[1:]],
                          [dict(sites[0], record=float(sites[0]["record"])), *sites[1:]],
                          [dict(sites[0], target_record=True), *sites[1:]],
                          [dict(sites[0], qualified=True), *sites[1:]]):
                with self.subTest(wrong=wrong), self.assertRaises(UNMET):
                    check(data, {probe.ISOLATED: wrong})
        with self.assertRaises(UNMET):
            check(double, {probe.ISOLATED: pair[::-1]})
        for other in (b"ret", b"retq", b"int3", b"ud2", b"iretq", b"cs jmp .L.else.102"):
            with self.subTest(other=other), self.assertRaises(UNMET):
                check(double.replace(b"mov $1, %rax", other), {probe.ISOLATED: pair})
        with self.assertRaises(UNMET):
            check(double.replace(b"  ret\n", b"  pop %rbp\n"), {probe.ISOLATED: pair})
        for before, after in ((b"jmp .L.end.102", b"jmp .L.else.102"), (b"jmp .L.end.104", b"jmp .L.else.104"),
                              (b"jmp .L.return.from_hex", b"jne .L.return.from_hex"),
                              (b"jmp .L.end.102", b"mov $5, %rax; jmp .L.end.102"),
                              (b"  .loc 1 11", b"  idiv %edi"), (b".L.end.104:", b".L.end.102:")):
            with self.subTest(after=after), self.assertRaises(UNMET):
                check(double.replace(before, after, 1), {probe.ISOLATED: pair})
        for bad in ([], pair):
            with self.assertRaises(UNMET):
                probe.observation("integer", dict(self.good, isolated_x86_jumps=bad),
                                  ONE, list(probe.inventory.generated_records(ONE)))

    def test_private_frame_repeat_requires_ordered_bounds_and_explicit_policy(self):
        first = b"  mov $12, %rcx\n  lea -12(%rbp), %rdi\n  mov $0, %al\n  rep stosb\n"
        second = b"  mov $1, %rcx\n  lea -16(%rbp), %rdi\n  mov $165, %al\n  rep\tstosb\n"
        text = ONE.replace(b"  mov %rbp", first + second + b"  mov %rbp")
        sites = []
        for op, ordinal, n, offset, byte in [(b"rep stosb", 12, 12, -12, 0), (b"rep\tstosb", 16, 1, -16, 165)]:
            start = text.index(op)
            sites.append(dict(body=0, record=ordinal, span=dict(start=start, end=start+len(op)),
                              setup=dict(count=n, rbp_offset=offset, byte=byte)))
        row = dict(self.good, format="ocore-machine-body-contract-v9", records=20,
                   entry_policy="sysv_df_clear_private_frame", unresolved_x86_repeat_stores=sites)

        def check(data, result):
            return probe.observation("integer", result, data, list(probe.inventory.generated_records(data)))

        self.assertEqual(check(text, row), "constructed")
        for version in ("v7", "v8"):
            with self.assertRaises(UNMET):
                check(text, dict(self.good, format="ocore-machine-body-contract-" + version, records=20))
        for field in ("entry_policy", probe.STORES):
            with self.assertRaises(UNMET):
                check(text, {k: v for k, v in row.items() if k != field})
        for bad in [None, [], sites[:1], sites[::-1], sites * 2, [sites[0], sites[0]]]:
            with self.assertRaises(UNMET):
                check(text, dict(row, unresolved_x86_repeat_stores=bad))
        with self.assertRaises(UNMET):
            check(text, dict(row, entry_policy="no_implicit_frame_or_scratch"))
        for key, value in [("count", 11), ("count", 12.0), ("rbp_offset", -13), ("byte", False),
                           ("qualified", True), ("byte", 256)]:
            changed = deepcopy(row)
            changed[probe.STORES][0]["setup"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(UNMET):
                check(text, changed)
        for before, after in [(b"rep stosb", b"REP STOSB"), (b"rep stosb", b"addr32 rep stosb"),
                              (b"rep stosb", b"rep stosq"), (b"rep stosb", b"{rex}rep stosb"),
                              (b"rep stosb", b"rep stosb.s"), (b"rep stosb", b"rep stosb.d32"),
                              (b"rep stosb", b".L0:.L1:rep stosb"), (b"rep stosb", b"1: rep stosb"),
                              (b"$12", b"$13"), (b"$12", b"$012"), (b"$12", b"$0"),
                              (b"$16", b"$15"), (b"$0", b"$256"), (b"-16(", b"-17("),
                              (b"%rcx", b"%ecx"), (b"%al", b"%ah"), (b"%rdi", b"%rax"),
                              (b"push %rbp", b"push %rdi")]:
            data = text.replace(before, after, 1)
            with self.subTest(after=after), self.assertRaises(UNMET):
                list(probe.repeat_stores(data, probe.inventory.generated_records(data)))

    def test_v8_requires_every_divide_site_in_source_order(self):
        raw = ONE.replace(b"  mov %rbp", b"  cltd\n  idiv %EDI; cqto\n  divq %r8  # retained\n  mov %rbp")
        first, second = raw.index(b"idiv %EDI"), raw.index(b"divq %r8")
        sites = [dict(body=0, record=10, span=dict(start=first, end=first+9), bits=32, signed=True),
                 dict(body=0, record=12, span=dict(start=second, end=second+8), bits=64, signed=False)]
        self.asm.write_bytes(DATA + raw + TWO)
        self.event["assembly"] = probe.pin(self.asm)
        self.response["input"] = self.event
        one, two = probe.envelopes(self.asm.read_bytes())
        self.functions[0].update(one)
        self.functions[1].update(two)
        result = dict(self.good, records=16, format="ocore-machine-body-contract-v8", unresolved_x86_divide_faults=sites)
        self.functions[0]["integer"] = result
        self.assertEqual(probe.reconcile(self.event, self.response)[probe.FAULTS], 2)
        for bad in (None, [], sites[::-1], sites[:1], sites * 2, [sites[0], sites[0]], [
                dict(sites[0], span=dict(start=first+1, end=first+9)), sites[1]]):
            result[probe.FAULTS] = bad
            with self.subTest(bad=bad), self.assertRaises(UNMET):
                probe.reconcile(self.event, self.response)
        for key, value in [("body", False), ("record", 9), ("signed", 1), ("signed", False), ("bits", 64),
                           ("bits", 32.0), ("span", dict(start=first, end=first+10)), ("qualified", True)]:
            result[probe.FAULTS] = [dict(sites[0], **{key: value}), sites[1]]
            with self.subTest(key=key), self.assertRaises(UNMET):
                probe.reconcile(self.event, self.response)
        del result[probe.FAULTS]
        for version in ("v7", "v8"):
            result["format"] = "ocore-machine-body-contract-" + version
            with self.assertRaises(UNMET):
                probe.reconcile(self.event, self.response)
        for other in (dict(self.good, unresolved_x86_divide_faults=[]),
                      dict(self.good, format="ocore-machine-body-contract-v8", unresolved_x86_divide_faults=sites)):
            with self.assertRaises(UNMET):
                probe.observation("integer", other, ONE, list(probe.inventory.generated_records(ONE)))

    def test_only_supported_register_divides_can_construct(self):
        def scan(data):
            return list(probe.divide_faults(data, probe.inventory.generated_records(data)))

        self.assertFalse(scan(b"div:\n call div; call div.s; jmp .L.idiv; lea idiv(%rip), %rax; jmp div # divq %rax\n"))
        for prefix in (b"", b"i"):
            for bits, register in [(32, b"eax"), (32, b"R15D"), (64, b"rsp"), (64, b"r10")]:
                for suffix in (b"", b"l" if bits == 32 else b"q"):
                    text = prefix + b"div" + suffix + b"\t%" + register
                    self.assertEqual(scan(text), [dict(body=0, record=0, bits=bits, signed=bool(prefix),
                                       span=dict(start=0, end=len(text)))])
        for text in (b"divq %edi", b"idivl %rax", b"divw %ax", b"idivb %al", b"div %rip", b"idiv %r16",
                     b"div %r09", b"divq (%rdi)", b"idiv $1", b"div rax", b"DIV %rax", b"div %rax,%rdi",
                     b"idiv.d8 %edi", b"idivq.d32 %rdi", b"div.s %edi", b"{rex}IDIV.D8 %edi",
                     b"addr32 idiv %rdi", b"rex.W/div %edi", b"{rex}idiv %edi", b"{nooptimize}{rex2}DIVQ %rax",
                     b"1:2:idiv %edi", b".L0:.L1:idiv %edi", b"idiv\xc2\xa0%edi"):
            with self.subTest(text=text), self.assertRaises(UNMET):
                scan(text)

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
                self.assertEqual(host["counts"][probe.FAULTS], 0)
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
