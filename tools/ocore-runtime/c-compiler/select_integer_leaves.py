#!/usr/bin/env python3
"""Select x86-64 integer leaves across a trusted complete CC1 inventory.

Run the specified local frame example on both producer streams. Keep every
frame result and rejection. A proposal is assembly, never an admitted object.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("probe_frames", HERE / "probe_frames.py")
frames = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(frames)
inventory = frames.inventory
require, same = frames.require, frames.same


def validate_instruction(source, selected):
    """Check the CC1 spellings accepted by this selector, before assembly."""
    original, *operands = source.split()
    actual, *args = selected.split()
    require(args == operands, "changed instruction operands or branch target")
    if original in (b"ret", b"retq"):
        require(not operands and actual in (b"ret", b"retq"), "changed return")
        return
    if original == b"jmp":
        require(len(operands) == 1 and operands[0].startswith(b".L") and actual == original,
                "changed local jump")
        return
    require(operands and re.fullmatch(
        rb"pushq?|popq?|mov[bwlq]?|movsbl|movswl|movslq|movzbl|leaq?|add[lq]?|sub[lq]?|cmpl?|setne", actual),
        "unexpected instruction in integer leaf")
    # CC1 leaves the width implicit for register operands. The selector
    # makes it explicit and expands two aliases from the original producer.
    if original in (b"mov", b"lea", b"push", b"pop", b"add", b"sub", b"cmp"):
        register = operands[0].rstrip(b",") if original == b"mov" and operands[0].startswith(b"%") else operands[-1]
        for suffix, names in (
            (b"b", b"%dil %sil %dl %cl %r8b %r9b %al"),
            (b"w", b"%di %si %dx %cx %r8w %r9w"),
            (b"l", b"%edi %esi %edx %ecx %r8d %r9d %eax"),
            (b"q", b"%rdi %rsi %rdx %rcx %r8 %r9 %rax %rbp %rsp"),
        ):
            if register in names.split():
                require(actual in (original, original + suffix), "changed instruction width or operation")
                return
        require(False, "unknown integer operand width")
    expected = {b"movsxd": b"movslq", b"movzx": b"movzbl"}.get(original, original)
    require(actual == expected, "changed integer operation")


def validate_map(raw, records, assembly):
    """Bind each selected statement or zero-width location to the original span."""
    encoded = assembly.encode("ascii")
    require(encoded and isinstance(records, list), "empty selected assembly or invalid source map")
    cursor = 0
    for i, ((start, end, instruction), row) in enumerate(
            zip(inventory.generated_records(raw), records, strict=True)):
        require(set(row) == {"source", "start", "end"} and type(row["start"]) is int
                and type(row["end"]) is int and cursor == row["start"] <= row["end"] <= len(encoded),
                "gap or overlap in selected assembly")
        source = row["source"]
        span = dict(start=start, end=end)
        require(set(source) == {"id", "kind", "span", "origins", "effects"}
                and isinstance(source["effects"], list) and source["effects"], "incomplete source record")
        same([source["id"], source["span"], source["origins"]],
             [i, span, [dict(file=0, span=span)]], "crossed or misordered source record")
        text = raw[start:end]
        out = encoded[cursor:row["end"]]
        cursor = row["end"]
        loc = re.fullmatch(rb"\.loc\s+(\d+)\s+(\d+)(?:\s+(\d+))?", text)
        if loc:
            require(source["kind"] == "debug" and not out, "source location consumed assembly bytes")
            same(source["effects"], [dict(effect="location", file=int(loc[1]), line=int(loc[2]),
                                          column=int(loc[3]) if loc[3] else None)], "changed source location")
            continue
        require(out.endswith(b"\n") and out.count(b"\n") == 1 and out.strip()
                and not any(token in out for token in (b";", b"#", b"\0", b"\r")),
                "selected record must occupy one complete line")
        effects = [dict(effect="body_item", body=0)]
        if instruction:
            require(source["kind"] == "instruction" and not out.strip().startswith(b".")
                    and b":" not in out, "instruction became a directive or label")
            validate_instruction(text, out)
        elif text.endswith(b":"):
            require(source["kind"] == "label" and out.strip() == text, "changed local or function label")
            if i == 3:
                effects.insert(0, dict(effect="define_symbol", symbol=0))
        else:
            kind = "section" if text == b".text" else "symbol"
            require(i < 3 and source["kind"] == kind
                    and (i != 0 or text.startswith((b".globl ", b".local ")))
                    and re.sub(rb"\s*,\s*", b",", out.strip()).split()
                    == re.sub(rb"\s*,\s*", b",", text).split(), "changed function preamble")
            binding = "local" if text.startswith(b".local ") else "global"
            effects = [[dict(effect="binding", symbol=0, binding=binding)],
                       [dict(effect="select_section", section=0)],
                       [dict(effect="symbol_type", symbol=0, kind="function")]][i]
        same(source["effects"], effects, "changed source record effects")
    require(cursor == len(encoded), "selected assembly has unmapped trailing bytes")


class Selections:
    def __init__(self):
        self.proposals = []
        self.outcomes = {}

    def consume(self, event, response):
        functions = response["result"]["functions"]
        require(isinstance(functions, list), "invalid function inventory")
        selections = []
        plain = []
        for function in functions:
            row = function.copy()
            selections.append(row.pop("leaf"))
            plain.append(row)
        original = dict(response, result=dict(response["result"], functions=plain))
        counts = frames.reconcile(event, original)
        _, data = inventory.check.pinned_isa_buffer(event["assembly"])
        for row, leaf in zip(plain, selections, strict=True):
            frame = row["integer"]
            raw = data[row["start"]:row["end"]]
            if frame["stage"] == "rejected":
                same(leaf, {"state": "unavailable"}, "rejected frame produced a leaf")
            elif leaf["state"] == "refused":
                require(set(leaf) == {"state", "reason"} and isinstance(leaf["reason"], str)
                        and leaf["reason"].strip(), "missing selector refusal")
                require((leaf["reason"] == frames.ISOLATED_REFUSAL) == (frames.ISOLATED in frame),
                        "inconsistent isolated jump refusal")
            else:
                require(set(leaf) == {"state", "assembly", "records"} and leaf["state"] == "selected"
                        and frame["format"] == "ocore-machine-body-contract-v7" and frame["unresolved"] == 0
                        and frames.ISOLATED not in frame,
                        "unexpected or unresolved selection")
                validate_map(raw, leaf["records"], leaf["assembly"])
                self.proposals.append(dict(input=event, source_sha256=row["sha256"], start=row["start"],
                                           end=row["end"], function=row["name"], assembly=leaf["assembly"]))
            # Unit digests depend on the frontend event. All other fields,
            # including rejection details and locations, must agree.
            profiles = [{k: v for k, v in row[p].items() if k != "digest"} for p in frames.PROFILES]
            outcome = inventory.identity(frames.encode([profiles, leaf]))
            require(self.outcomes.setdefault(row["sha256"], outcome) == outcome,
                    "identical original ranges gave conflicting selections")
            counts[leaf["state"]] += 1
        return counts

    def batch(self, result, path, lane, events):
        frames.batch(result, path, lane, events, options=("--select-x86-leaves",), consume=self.consume)

    def finish(self, result, output):
        counts = result["counts"]
        require(not result["failures"] and counts["unavailable"] == counts["integer_rejected"]
                and counts["refused"] + counts["selected"] == counts["integer_constructed"]
                and counts["selected"] == len(self.proposals) > 0, "incomplete or empty leaf selection")
        required = []
        for proposal in self.proposals:
            item = proposal.copy()
            item["assembly_sha256"] = inventory.identity(item.pop("assembly").encode("ascii"))["sha256"]
            required.append(item)
        ledgers = {"required": required, "proposals": self.proposals}
        for key, rows in ledgers.items():
            path = output / (key + ".jsonl")
            with path.open("xb") as stream:
                stream.write(frames.requests(rows))
            result[key] = frames.pin(path)
        for key, rows in ledgers.items():
            require(inventory.check.pinned_isa_buffer(result[key])[1] == frames.requests(rows),
                    "selected occurrences differ from " + key + " ledger")
        result["distinct_selected_ranges"] = len({p["source_sha256"] for p in self.proposals})
        result["status"] = "SELECTIONS_RECORDED"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "example", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    root = args.inventory.resolve(strict=True)
    output = args.output.resolve()
    if root in output.parents or output == root or output.exists():
        parser.error("use a new output directory outside the inventory")
    output.mkdir(mode=0o700)
    result = dict(schema="ostadix.chibicc-leaf-selection/v1", status="FAILED", lanes={}, failures=[],
                  scope="Selector observations and source maps only. Object bytes require independent comparison.",
                  generated_program_lowered=False, native_execution_qualified=False,
                  all_isa_identity_qualified=False, **frames.GATES)
    try:
        result["example"] = frames.pin(args.example.resolve(strict=True))
        result["helpers"] = [frames.pin(Path(x).resolve()) for x in
                             (__file__, frames.__file__, inventory.__file__, frames.viewer.__file__)]
        selections = Selections()
        frames.probe(result, root, output, run_batch=selections.batch)
        if not result["failures"]:
            selections.finish(result, output)
    except Exception as error:
        inventory.failure(result, "selection", error)
    (output / "selection.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    print(json.dumps({k: result.get(k) for k in ("status", "recorded", "counts", "failures")}))
    return int(result["status"] != "SELECTIONS_RECORDED")


if __name__ == "__main__":
    sys.exit(main())
