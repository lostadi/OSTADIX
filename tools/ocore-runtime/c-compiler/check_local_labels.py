#!/usr/bin/env python3
"""Check adjacent .L labels and direct branches in a trusted GNU-enabled CC1 inventory.

Read pinned original x86-64 source, listings and relocatable objects only.
No compiler, assembler, linker or generated program runs.
"""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import importlib.util
import json
from pathlib import Path
import re
import sys


SPEC = importlib.util.spec_from_file_location("frames", Path(__file__).with_name("probe_frames.py"))
frames = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(frames)
inventory, viewer = frames.inventory, frames.viewer
check, objects = inventory.check, inventory.objects
same, require, pin = frames.same, frames.require, frames.pin
LOCAL = rb"\.L[.$A-Za-z0-9_]+"
CC = "jo jno jb jae je jne jbe ja js jns jp jnp jl jge jle jg".split()


def destination(op, pc, code):
    """Decode only selected direct JMP/Jcc rel8 and rel32 forms."""
    if op == "jmp":
        short, near = b"\xeb", b"\xe9"
    else:
        op = {"jz": "je", "jnz": "jne"}.get(op, op)
        require(op in CC, "unsupported direct branch")
        condition = CC.index(op)
        short, near = bytes([0x70 + condition]), bytes([15, 0x80 + condition])
    prefix, width = (short, 1) if len(code) == 2 else (near, 4)
    require(code.startswith(prefix) and len(code) == len(prefix) + width,
            "branch condition, opcode or displacement width differs")
    return pc + len(code) + int.from_bytes(code[len(prefix):], "little", signed=True)


def observe(source, listing, obj):
    text, section, symbols, names, relocs, _, _ = objects.tables(obj)
    offsets = [m.start() for m in re.finditer(b"\n", source)]
    lines = listing.split(b"\n")
    functions = list(frames.envelopes(source))
    entries = [symbols[names[f["name"].encode()]] for f in functions]
    limits = [s[4] for s in entries] + [len(text)]
    require(all(s[1] in (2, 18) and s[3] == section and s[4] < limits[i+1]
                for i, s in enumerate(entries)) and limits[0] == 0, "different text function bounds")

    def listed(at, statement, instruction):
        index = bisect_right(offsets, at)
        prefix, sep, body = lines[index].partition(b"\t")
        number, *encoded = prefix.split()
        require(sep and int(number) == index + 1 and body.split() == re.sub(rb",[ \t]+", b",", statement).split(),
                "listing line or spelling differs")
        if not instruction:
            require(not encoded, "label or location consumed bytes")
            return index + 1
        address, *octets = encoded
        pc, code = int(address, 16), bytes.fromhex(b"".join(octets).decode("ascii"))
        require(0 < len(code) <= 15 and lo <= pc < pc + len(code) <= hi and text[pc:pc+len(code)] == code,
                "listing instruction outside function or different from object")
        return pc, code

    groups, targets, uses = [], {}, []
    for i, fn in enumerate(functions):
        lo, hi = limits[i:i+2]
        raw = source[fn["start"]:fn["end"]]
        pending, gaps = [], []
        for record, (a, b, instruction) in enumerate(inventory.generated_records(raw)):
            at, statement = fn["start"] + a, raw[a:b]
            if statement.endswith(b":"):
                pending.append((at, statement, record))
                continue
            if pending and re.fullmatch(rb"\.loc\s+\d+\s+\d+(?:\s+\d+)?", statement):
                gaps.append(listed(at, statement, False))
                continue
            if len(pending) > 1:
                require(instruction, "alias group has no following instruction")
                pc, _ = listed(at, statement, True)
                labels = []
                for start, label, ordinal in pending:
                    require(re.fullmatch(LOCAL + b":", label), "expected private .L labels")
                    name = label[:-1]
                    symbol = names[name]
                    require(name not in targets and symbols[symbol][1:] == (0, 0, section, pc, 0),
                            "duplicate, nonlocal or misplaced alias")
                    targets[name] = (i, pc, bool(labels))
                    labels.append(dict(name=name.decode(), record=ordinal, symbol=symbol,
                                       start=start, end=start + len(label), line=listed(start, label, False)))
                groups.append(dict(function=fn["name"], offset=pc, labels=labels, location_lines=gaps))
            pending, gaps = [], []
            if instruction and statement.lower().startswith(b"j"):
                uses.append((i, at, statement, record))
        require(not pending, "trailing label")

    # A skipped label or a directive between names must not hide a shared PC.
    by_pc = defaultdict(set)
    for name, idx in names.items():
        s = symbols[idx]
        if s[3] == section and name.startswith(b".L"):
            by_pc[s[4]].add(name)
    expected_groups = {g["offset"]: {label["name"].encode() for label in g["labels"]} for g in groups}
    require(len(expected_groups) == len(groups)
            and {pc: group for pc, group in by_pc.items() if len(group) > 1} == expected_groups,
            "source groups differ from ELF aliases")
    branches = []
    for i, at, statement, record in uses:
        op, args = statement.split(None, 1)
        match = re.match(LOCAL, args)
        if match is None or match[0] not in targets:
            continue
        require(match[0] == args, "alias branch requires a bare target")
        owner, expected, secondary = targets[args]
        lo, hi = limits[i:i+2]
        pc, code = listed(at, statement, True)
        require(i == owner and not any(p in relocs for p in range(pc-3, pc+len(code)))
                and destination(op.decode(), pc, code) == expected, "cross-function, relocated or redirected branch")
        branches.append(dict(function=functions[i]["name"], record=record, line=bisect_right(offsets, at)+1,
                             start=at, end=at + len(statement), offset=pc, code=code.hex(),
                             target=args.decode(), destination=expected, secondary=secondary))
    return dict(functions=len(functions), groups=groups, branches=branches)


def read(pin):
    return check.pinned_isa_buffer(pin)[1]


def inspect(root, result):
    result["inventory"] = pin(root / "inventory.json")
    report = viewer.load(read(result["inventory"]))
    summary = viewer.inspect_assembly(root)
    require(summary["inventory_schema"] == "ostadix.chibicc-cc1-inventory/v2"
            and summary["inventory_sha256"] == result["inventory"]["sha256"]
            and summary["reference_objects"]["objects"] == summary["all_files"], "expected complete GNU observations")
    same(check.checked(report["object_checker"])["sha256"], pin(Path(objects.__file__))["sha256"],
         "original object checker differs")
    comparison = viewer.load(read(report["comparison"]))
    same([comparison[k] for k in ("status", "comparisons", "plain_char_profile")],
         [report[k] for k in ("comparison_status", "comparisons", "plain_char_profile")], "crossed comparison")
    require(comparison["lanes"].keys() == report["lanes"].keys(), "crossed compiler hosts")
    result.update(comparison=report["comparison"], assembler=report["reference_assembler"],
                  comparison_status=summary["comparison_status"], plain_char_profile=summary["plain_char_profile"],
                  comparison_differences=summary["comparison_differences"], expected=summary["all_files"])
    held = [result["inventory"], result["comparison"], result["assembler"], *result["helpers"]]
    counts = result["counts"]
    for lane, info in report["lanes"].items():
        try:
            events = frames.inputs(root, report, lane, comparison, held)
            for event, saved in zip(events, info["reference_objects"], strict=True):
                row = dict(input=event, observation=saved, status="FAILED")
                result["units"].append(row)
                try:
                    same([saved["unit"], saved["stdin"]], [event["unit"], event["assembly"]], "crossed object")
                    held.extend(saved[k] for k in ("stdout", "stderr", "object", "bindings"))
                    require(not read(saved["stderr"]), "unexpected assembler diagnostic")
                    facts = observe(read(saved["stdin"]), read(saved["stdout"]), read(saved["object"]))
                    row.update(status="OBSERVED", **facts)
                    counts.update(files=1, functions=facts["functions"], groups=len(facts["groups"]),
                                  labels=sum(len(g["labels"]) for g in facts["groups"]),
                                  grouped_functions=len({g["function"] for g in facts["groups"]}),
                                  branches=len(facts["branches"]),
                                  secondary_branches=sum(b["secondary"] for b in facts["branches"]))
                except Exception as error:
                    inventory.failure(result, event["unit"], error)
        except Exception as error:
            inventory.failure(result, lane, error)
    for item in held:
        try:
            check.checked(item)
        except Exception as error:
            inventory.failure(result, item["path"], error)
    require(counts["files"] == result["expected"] > 0 and counts["groups"] and counts["secondary_branches"],
            "incomplete inventory or empty alias/branch observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root, output = args.inventory.resolve(strict=True), args.output.resolve()
    if output.exists() or args.output.is_symlink() or root in output.parents:
        parser.error("use a new output directory outside the inventory")
    output.mkdir(mode=0o700)
    result = dict(schema="ostadix.chibicc-local-labels/v1", status="FAILED", units=[], counts=Counter(), failures=[],
                  scope="Saved GNU x86-64 objects, local label offsets and bare direct JMP/Jcc branches only. "
                        "Record indices are function-relative. Byte spans are absolute in the supplied assembly.",
                  generated_program_lowered=False, native_execution_qualified=False,
                  all_isa_identity_qualified=False, **frames.GATES)
    try:
        result["helpers"] = [pin(Path(p).resolve()) for p in (__file__, frames.__file__, inventory.__file__,
                                                              objects.__file__, viewer.__file__, check.__file__)]
        inspect(root, result)
        if not result["failures"]:
            result["status"] = "LABELS_RECORDED"
    except Exception as error:
        inventory.failure(result, "inventory", error)
    (output / "labels.json").write_bytes(frames.encode(result) + b"\n")
    print(json.dumps({k: result.get(k) for k in ("status", "expected", "counts", "failures")}))
    return int(result["status"] != "LABELS_RECORDED")


if __name__ == "__main__":
    sys.exit(main())
