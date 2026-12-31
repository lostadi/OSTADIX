#!/usr/bin/env python3
"""Check adjacent .L labels and direct branches in a trusted GNU-enabled CC1 inventory.

Read pinned original x86-64 source, listings and relocatable objects.
Optionally compare the isolated jump records in a saved frame probe.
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


# Narrow integer subset for the independent, original-object CFG check.
# Decode one whole instruction per listing row. Check operation families
# and boundaries only, without claiming operand values or data-flow parity.
FALLTHROUGH = {
    b"push": range(0x50, 0x58), b"pop": range(0x58, 0x60),
    b"mov": (0x88, 0x89, 0x8A, 0x8B, *range(0xB8, 0xC0), 0xC7),
    b"lea": (0x8D,), b"movsxd": (0x63,), b"movsbl": (0x0FBE,),
    b"movswl": (0x0FBF,), b"movzb": (0x0FB6,), b"setle": (0x0F9E,),
    b"sub": (0x29, 0x2B, 0x81, 0x83), b"add": (0x01, 0x03, 0x81, 0x83),
    b"cmp": (0x39, 0x3B, 0x81, 0x83),
}
GROUPS = {b"mov": 0, b"setle": 0, b"add": 0, b"sub": 5, b"cmp": 7}


def fallthrough(op, code):
    """One bare long-mode integer instruction, at most one REX, no address override."""
    require(0 < len(code) <= 15, "invalid instruction size")
    pos = 0

    def byte():
        nonlocal pos
        require(pos < len(code), "truncated integer instruction")
        pos += 1
        return code[pos - 1]

    rex = byte() if 0x40 <= code[0] <= 0x4F else 0
    opcode = byte()
    if opcode == 0x0F:
        opcode = 0x0F00 | byte()
    require(opcode in FALLTHROUGH.get(op, ()), "unexpected fallthrough opcode")
    if op == b"movsxd":
        require(rex & 8, "expected 64-bit MOVSXD")
    if op in (b"movsbl", b"movswl"):
        require(not rex & 8, "expected 32-bit sign extension")
    if 0x50 <= opcode <= 0x5F:
        size = pos
    elif 0xB8 <= opcode <= 0xBF:
        size = pos + (8 if rex & 8 else 4)
    else:
        modrm = byte()
        mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
        if opcode in (0xC7, 0x81, 0x83, 0x0F9E):
            require(not rex & 4 and reg == GROUPS[op], "unexpected opcode extension")
        require(op != b"lea" or mod != 3, "LEA requires a memory operand")
        disp = (0, 1, 4, 0)[mod]
        if mod != 3 and rm == 4:
            base = byte() & 7  # SIB, base 5 with mod 0 always takes disp32.
            if mod == 0 and base == 5:
                disp = 4
        require(mod != 0 or rm != 5, "unexpected RIP-relative operand")
        immediate = 4 if opcode in (0xC7, 0x81) else 1 if opcode == 0x83 else 0
        size = pos + disp + immediate
    require(size == len(code), "truncated instruction or extra bytes in listing row")


def isolated_jumps(raw, fn, branches, listed, lo, hi, tables):
    """Recover the entire local direct CFG before describing any unreachable jump."""
    _, section, symbols, names, relocs = tables[:5]
    labels, ops, edges, targets = {}, [], {}, {}
    rows = []
    for record, (a, b, _) in enumerate(inventory.generated_records(raw)):
        if record < 4:
            continue
        stmt = raw[a:b]
        op = stmt.split()[0]
        if re.fullmatch(LOCAL + rb":|\.loc\s+\d+\s+\d+(?:\s+\d+)?", stmt):
            pass
        elif op in FALLTHROUGH:
            if not re.fullmatch(rb"(?:%[a-z0-9]+|[-0-9$(), \t])+", stmt[len(op):]) or b"%rip" in stmt:
                return []
        elif stmt != b"ret" and not re.fullmatch(rb"j[a-z]+[ \t]+" + LOCAL, stmt):
            return []
        rows.append((record, fn["start"] + a, stmt, op))

    visible = [(record, op) for record, _, _, op in rows if op != b".loc"]
    if not any(prev == op == b"jmp" and record in branches
               for (_, prev), (record, op) in zip(visible, visible[1:])):
        return []
    if any(lo - 3 <= off < hi for off in relocs):
        return []
    pc = lo
    kind = 2 if raw.startswith(b"  .local ") else 18
    require(symbols[names[fn["name"].encode()]][1:] == (kind, 0, section, lo, 0), "function binding differs")
    for record, at, stmt, op in rows:
        if stmt.endswith(b":"):
            listed(at, stmt, False)
            name = stmt[:-1]
            require(name not in labels and name in names and symbols[names[name]][1:] == (0, 0, section, pc, 0),
                    "unexpected direct CFG label")
            labels[name] = (pc, record)
            continue
        if op == b".loc":
            listed(at, stmt, False)
            continue
        address, code = listed(at, stmt, True)
        require(address == pc, "gap in direct CFG instruction coverage")
        ops.append((pc, op, record))
        pc += len(code)
        if op == b"ret":
            require(code == b"\xc3" and pc == hi, "unexpected return")
            edges[address] = []
        elif op.startswith(b"j"):
            targets[address] = stmt.split()[1]
            dest = destination(op.decode(), address, code)
            edges[address] = [dest] if op == b"jmp" else [dest, pc]
        else:
            fallthrough(op, code)
            edges[address] = [pc]
    # Iterate the entire ELF table, including unnamed symbols. Only
    # the validated STT_SECTION marker can lack a source-level name.
    expected = {names[name] for name in (*labels, fn["name"].encode())}
    require(pc == hi and {idx for idx, symbol in enumerate(symbols)
                          if symbol[3] == section and lo <= symbol[4] < hi and symbol[1] != 3}
            == expected, "unaccounted text or symbol")
    for pc, target in targets.items():
        require(target in labels and labels[target][0] == edges[pc][0] and edges[pc][0] in edges,
                "direct CFG target differs")

    pending, reached = [lo], set()
    while pending:
        pc = pending.pop()
        if pc not in reached:
            reached.add(pc)
            pending.extend(edges[pc])
    if hi - 1 not in reached:
        return []
    named = {pc for pc, _ in labels.values()}
    result = []
    for i, (pc, op, record) in enumerate(ops):
        if pc in reached:
            continue
        if not (0 < i < len(ops) - 1 and op == b"jmp" and record in branches and pc not in named
                and ops[i - 1][0] in reached and ops[i - 1][1] == b"jmp"
                and ops[i + 1][0] in (reached & named) and edges[pc][0] in reached):
            return []
        branch = branches[record]
        target = targets[pc]
        require(branch["offset"] == pc and branch["target"].encode() == target, "crossed alias target")
        result.append(dict(function=fn["name"], record=record, target_record=labels[target][1],
                           prior_jump_record=ops[i - 1][2], next_instruction_record=ops[i + 1][2]))
    return result


def observe(source, listing, obj):
    tables = objects.tables(obj)
    text, section, symbols, names, relocs, _, _ = tables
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
    grouped = defaultdict(dict)
    for branch in branches:
        if branch["code"].startswith(("eb", "e9")):
            grouped[branch["function"]][branch["record"]] = branch
    isolated = []
    for i, fn in enumerate(functions):
        if fn["name"] in grouped:
            lo, hi = limits[i:i+2]
            isolated.extend(isolated_jumps(source[fn["start"]:fn["end"]], fn, grouped[fn["name"]],
                                           listed, lo, hi, tables))
    return dict(functions=len(functions), groups=groups, branches=branches, isolated_jumps=isolated)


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
                                  isolated_jumps=len(facts["isolated_jumps"]),
                                  isolated_functions=len({b["function"] for b in facts["isolated_jumps"]}),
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


def compare_frame_sites(result, events, report, summary):
    for key in ("inventory", "comparison", "plain_char_profile", "comparison_status",
                "comparison_differences", "expected"):
        same(report[key], result[key], f"crossed frame {key}")
    expected = []
    for row in result["units"]:
        unit = row["input"]["unit"]
        same(events.pop(unit, None), row["input"], "missing or changed frame input")
        for jump in row["isolated_jumps"]:
            expected.append(dict(unit=unit, function=jump["function"], record=jump["record"],
                                 target_record=jump["target_record"]))
    require(not events and expected and len(expected) == result["counts"]["isolated_jumps"],
            "unexpected input or empty isolated jump comparison")
    # Ordering between compiler hosts is immaterial. Retain both the
    # function and its two source IDs, even for labels with identical PCs.
    require(Counter(map(frames.encode, expected)) == Counter(map(frames.encode, summary.get(frames.ISOLATED, []))),
            "frame and original object disagree on isolated jumps")
    return len(expected)


def compare_frames(result, directory):
    path, raw, report = viewer.saved_input(directory, "frames.json")
    summary = viewer.frame_inventory(path, raw, report, None, None)
    events = {}
    for lane, info in report["lanes"].items():
        for line in viewer.frame_rows(path.parent / lane, "requests.jsonl", info["command"]["stdin"]):
            event = viewer.load(line)
            require(event["unit"] not in events, "duplicate frame input")
            events[event["unit"]] = event
    count = compare_frame_sites(result, events, report, summary)
    identity = pin(path)
    require(identity["sha256"] == summary["report_sha256"], "frame report changed")
    return dict(report=identity, matched=count)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--frames", type=Path, help="require a complete, nonempty match with saved isolated jumps")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root, output = args.inventory.resolve(strict=True), args.output.resolve()
    if output.exists() or args.output.is_symlink() or root in output.parents:
        parser.error("use a new output directory outside the inventory")
    output.mkdir(mode=0o700)
    result = dict(schema="ostadix.chibicc-local-labels/v1", status="FAILED", units=[], counts=Counter(), failures=[],
                  scope="Saved GNU x86-64 objects, local label offsets and bare direct JMP/Jcc branches. "
                        "Isolated jumps cover restricted integer functions under local direct control only. "
                        "Record indices are function-relative. Byte spans are absolute in the supplied assembly.",
                  generated_program_lowered=False, native_execution_qualified=False,
                  all_isa_identity_qualified=False, **frames.GATES)
    try:
        result["helpers"] = [pin(Path(p).resolve()) for p in (__file__, frames.__file__, inventory.__file__,
                                                              objects.__file__, viewer.__file__, check.__file__)]
        inspect(root, result)
        if args.frames and not result["failures"]:
            result["frame_comparison"] = compare_frames(result, args.frames)
        if not result["failures"]:
            result["status"] = "LABELS_RECORDED"
    except Exception as error:
        inventory.failure(result, "inventory", error)
    (output / "labels.json").write_bytes(frames.encode(result) + b"\n")
    print(json.dumps({k: result.get(k) for k in ("status", "expected", "counts", "failures")}))
    return int(result["status"] != "LABELS_RECORDED")


if __name__ == "__main__":
    sys.exit(main())
