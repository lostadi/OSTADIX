#!/usr/bin/env python3
"""Probe complete chibicc function ranges from a trusted local CC1 inventory.

Only the specified ocore_cc1_frames example runs. Keep full-profile rejections
and narrower structural observations distinct. No generated program runs.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys


HERE = Path(__file__).resolve().parent


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path.resolve(strict=True))
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


inventory = module(HERE / "inventory_generated.py")
viewer = module(HERE.parent / "acceptance/runtime_report.py")
require, same, pin = inventory.require, inventory.same, inventory.held
encode, checked = inventory.encode, inventory.check.checked
GATES = dict(unit_admitted=False, compiler_output_routed_through_ocore=False, runtime_accepted=False)
PROFILES = ("broad", "integer")
HEADER = re.compile(rb"^  \.(?:globl|local) (\w+)\n  \.text\n  \.type \1, @function\n\1:\n", re.M)


def envelopes(data):
    """Select every original function, including all interleaved .loc lines."""
    starts = list(HEADER.finditer(data))
    # Count code-section switches independently. A missing .type (or a
    # function renamed @object) must not hide a range before a valid header.
    text, declarations = [], []
    for a, b, _ in inventory.generated_records(data):
        if data[a:b] == b".text":
            text.append(a)
        if data.startswith(b".type", a) and not data[a:b].endswith(b", @object"):
            declarations.append(data[a:b])
    require(text == [m.start() + m[0].index(b".text") for m in starts]
            and declarations == [b".type " + m[1] + b", @function" for m in starts]
            and len(starts) == len({m[1] for m in starts}),
            "unsupported or duplicate function declaration")
    for index, match in enumerate(starts):
        start = match.start()
        end = starts[index + 1].start() if index + 1 < len(starts) else len(data)
        raw = data[start:end]
        require(raw.endswith(b"  ret\n"), "incomplete function range")
        yield dict(name=match[1].decode("ascii"), start=start, end=end,
                   sha256=inventory.identity(raw)["sha256"])


FAULTS = "unresolved_x86_divide_faults"
DIVIDE = re.compile(
    rb"(i?div)([lq]?)[ \t]+%(?i:(e(?:[abcd]x|[sd]i|[bs]p)|r(?:[89]|1[0-5])d)"
    rb"|r(?:[abcd]x|[sd]i|[bs]p|[89]|1[0-5]))"
)


def divide_faults(raw, records):
    """Recover mandatory #DE obligations from each constructed function's own bytes."""
    for ordinal, (start, end, instruction) in enumerate(records):
        text = raw[start:end]
        # A second adjacent label can leave ".L2:idiv ..." in an apparent
        # directive. Do not treat that unsupported layout as a divide-free body.
        if not instruction and not re.match(rb"[^:\s]+:\s*\S", text):
            continue
        # Reject prefixes, aliases of unsupported widths and malformed operands.
        # GAS also accepts dotted encoding suffixes such as idiv.d8.
        # A branch or RIP-relative operand can itself name div or div.s.
        if (not re.search(rb"(?<![a-z0-9_.])i?div[bwlq]?(?![a-z0-9_])", text, re.I)
                or inventory.RIP_FORM.fullmatch(text)
                or re.fullmatch(rb"(?:j[a-z]+|callq?)[ \t]+i?div[bwlq]?(?:\.[a-z0-9_.]*)?", text, re.I)):
            continue
        match = DIVIDE.fullmatch(text)
        require(match is not None, "unsupported divide in constructed frame")
        bits = 32 if match[3] else 64
        require(match[2] in (b"", b"l" if bits == 32 else b"q"), "divide width disagrees with operand")
        yield dict(body=0, record=ordinal, span=dict(start=start, end=end), bits=bits, signed=match[1] == b"idiv")


STORES = "unresolved_x86_repeat_stores"
ENTRY = "sysv_df_clear_private_frame"


def repeat_stores(raw, records):
    """Independently bind the decimal, frame-relative setup emitted by CC1."""
    visible = []
    for ordinal, (start, end, instruction) in enumerate(records):
        text = raw[start:end]
        if re.match(rb"\.loc[ \t]", text):
            continue
        visible.append(text)
        # An adjacent label can leave a mnemonic in an apparent directive.
        if not instruction and not re.match(rb"[^:\s]+:\s*\S", text):
            continue
        if (not re.search(rb"(?<![a-z0-9_.])stos[bwlq]?(?![a-z0-9_])", text, re.I)
                or inventory.RIP_FORM.fullmatch(text)
                or re.fullmatch(rb"(?:j[a-z]+|callq?)[ \t]+stos[bwlq]?(?:\.[a-z0-9_.]*)?", text, re.I)):
            continue
        require(re.fullmatch(rb"rep[ \t]+stosb", text) and len(visible) >= 11,
                "unsupported x86 string store")
        require(re.fullmatch(rb"pushq?[ \t]+%rbp", visible[4])
                and re.fullmatch(rb"movq?[ \t]+%rsp,[ \t]*%rbp", visible[5]), "unexpected REP STOSB frame")
        allocation = re.fullmatch(rb"subq?[ \t]+\$([1-9][0-9]*),[ \t]*%rsp", visible[6])
        count = re.fullmatch(rb"movq?[ \t]+\$([1-9][0-9]*),[ \t]*%rcx", visible[-4])
        dest = re.fullmatch(rb"leaq?[ \t]+(-[1-9][0-9]*)\(%rbp\),[ \t]*%rdi", visible[-3])
        byte = re.fullmatch(rb"movb?[ \t]+\$(0|-?[1-9][0-9]*),[ \t]*%al", visible[-2])
        require(all((allocation, count, dest, byte)), "missing REP STOSB setup")
        size, n, displacement, value = (int(m[1]) for m in (allocation, count, dest, byte))
        require(size % 16 == 0 and size < 2**31 and -size <= displacement <= -n
                and -128 <= value <= 255, "out-of-frame or unencodable REP STOSB setup")
        yield dict(body=0, record=ordinal, span=dict(start=start, end=end),
                   setup=dict(count=n, rbp_offset=displacement, byte=value & 255))


ISOLATED = "isolated_x86_jumps"
ISOLATED_REFUSAL = "isolated jumps are reconstruction only"
ISOLATED_FALLTHROUGH = frozenset(
    b"push pop mov lea movsxd movsbl movswl movzb setle sub add cmp".split())


def isolated_jumps(raw, records):
    """Bind consecutive JMPs to the exact private label, even at a shared address."""
    # Keep original function-relative IDs across every .loc. Only a bare
    # second JMP can be isolated. A label between the two is an entry.
    visible = [(i, raw[a:b]) for i, (a, b, _) in enumerate(records)
               if i >= 4 and not re.fullmatch(rb"\.loc[ \t]+\d+[ \t]+\d+(?:[ \t]+\d+)?", raw[a:b])]
    sites = [record for (_, prev), (record, text) in zip(visible, visible[1:])
             if prev.lower().startswith(b"jmp") and text.lower().startswith(b"jmp")]
    if not sites:
        return []

    labels, ops = {}, []
    for record, text in visible:
        if text.endswith(b":"):
            name = text[:-1]
            require(re.fullmatch(rb"\.L[.$A-Za-z0-9_]+", name) and name not in labels,
                    "ambiguous isolated jump label")
            labels[name] = (record, len(ops))
        else:
            require(records[record][2], "unexpected directive in isolated jump frame")
            ops.append((record, text))
    groups = Counter(index for _, index in labels.values())
    require(ops and ops[-1][1] == b"ret", "expected terminal return in isolated frame")
    edges, targets = {}, {}
    for i, (_, text) in enumerate(ops):
        op = text.split()[0].lower()
        if op.startswith(b"j"):
            branch = re.fullmatch(rb"(?i:jmp|j(?:n?[ozsp]|[abgl]e?|e|ne))[ \t]+(\.L[.$A-Za-z0-9_]+)", text)
            require(branch and branch[1] in labels, "expected direct private jump")
            targets[i], dest = labels[branch[1]]
            edges[i] = [dest] if op == b"jmp" else [dest, i + 1]
        elif text == b"ret" and i == len(ops) - 1:
            edges[i] = []
        else:
            require(op in ISOLATED_FALLTHROUGH, "unexpected instruction in isolated frame")
            edges[i] = [i + 1]
    reached, pending = set(), [0]
    while pending:
        i = pending.pop()
        if i not in reached:
            require(i in edges, "jump leaves the original function")
            reached.add(i)
            pending.extend(edges[i])
    require([record for i, (record, _) in enumerate(ops) if i not in reached] == sites,
            "unexpected reachable jump or additional unreachable instructions")
    result = []
    for i, (record, _) in enumerate(ops):
        if i not in reached:
            require(i + 1 in groups and groups[edges[i][0]] > 1 and edges[i][0] in reached,
                    "isolated jump requires a following label and a reachable aliased target")
            result.append(dict(record=record, target_record=targets[i]))
    return result


def observation(profile, row, raw, records):
    if row["stage"] == "rejected":
        viewer.check_frame_rejection(row, len(records))
        return "rejected"
    faults = list(divide_faults(raw, records))
    stores = list(repeat_stores(raw, records))
    jumps = isolated_jumps(raw, records)
    fields = {"stage", "format", "records", "locations", "unresolved", "digest"}
    if jumps:
        require(not (faults or stores) and row.get("unresolved") == 0,
                "isolated jumps require a V7 frame without references")
        fields.add(ISOLATED)
    if faults:
        fields.add(FAULTS)
    if stores:
        fields.update(("entry_policy", STORES))
    version = "v9" if stores else "v8" if faults else "v7"
    require(profile == "integer" and row["stage"] == "constructed" and set(row) == fields
            and row["format"] == "ocore-machine-body-contract-" + version,
            "unexpected frame construction")
    if jumps:
        same(row[ISOLATED], jumps, "missing, changed or misordered isolated jump sites")
    if faults:
        same(row[FAULTS], faults, "missing, changed or misordered divide fault sites")
    if stores:
        require(row["entry_policy"] == ENTRY, "missing SysV DF=0 or private-frame requirement")
        same(row[STORES], stores, "missing, changed or misordered REP STOSB sites")
    digest = row["digest"]
    require(set(digest) == {"bytes", "sha256"} and type(digest["bytes"]) is int and digest["bytes"] > 0
            and viewer.frame_hash(digest["sha256"]), "invalid frame digest")
    locations = sum(bool(re.match(rb"\.loc[ \t]", raw[a:b])) for a, b, _ in records)
    references = sum(1 for _ in inventory.source_references(raw, records))
    same([row["records"], row["locations"], row["unresolved"]], [len(records), locations, references],
         "frame site counts differ")
    return "constructed"


def reconcile(event, response):
    same(response["input"], event, "changed or misordered frame input")
    result = response["result"]
    require(set(response) == {"input", "result"} and set(result) == {"functions", *GATES}
            and all(result[k] is False for k in GATES) and isinstance(result["functions"], list),
            "unexpected frame claims")
    _, data = inventory.check.pinned_isa_buffer(event["assembly"])
    counts = Counter()
    for expected, row in zip(envelopes(data), result["functions"], strict=True):
        require(set(row) == {*expected, *PROFILES}, "missing function or profile fields")
        same({k: row[k] for k in expected}, expected, "function envelope differs")
        raw = data[expected["start"]:expected["end"]]
        records = list(inventory.generated_records(raw))
        for profile in PROFILES:
            counts[profile + "_" + observation(profile, row[profile], raw, records)] += 1
        counts[FAULTS] += len(row["integer"].get(FAULTS, ()))
        counts[STORES] += len(row["integer"].get(STORES, ()))
        counts["functions"] += 1
    return counts


def inputs(root, report, lane, comparison, held):
    """Bind every request to the original comparison, source bytes and saved CC1 row."""
    info = report["lanes"][lane]
    folder = root / lane
    reader = info["reader"]
    for key, name in (("stdin", "requests.jsonl"), ("stdout", "records.jsonl"), ("stderr", "stderr")):
        same(reader[key], pin(folder / name), "changed CC1 " + key)
        held.append(reader[key])
    require(reader["stderr"]["bytes"] == 0 and reader["cwd"] == str(folder)
            and reader["environment"] == inventory.hosted.ENV
            and reader["argv"] == [report["example"]["path"], "--stdin-jsonl"], "unexpected CC1 reader command")
    data = comparison["lanes"][lane]
    events = []
    records = inventory.check.pinned_isa_buffer(reader["stdout"])[1].splitlines()
    ordered = [(kind, case) for kind in inventory.KINDS for case in report["case_order"]]
    for (kind, case), line in zip(ordered, records, strict=True):
        row = viewer.load(line)
        original = data[kind][case]
        binary = data["inputs"]["reference"] if kind == "reference" else data["binary"]
        config = dict(comparison=report["comparison"], binary=binary, clock=data["clock"],
                      source=comparison["sources"][case], plain_char=data["plain_char"],
                      generated_target=report["generated_target"])
        unit = f"{lane}/{kind}/{case}.s"
        path = Path(report["comparison"]["path"]).parent / lane / kind / (case.replace("/", "-") + ".s")
        require(type(original["status"]) is int and original["status"] == 0, "unsuccessful CC1 producer")
        event = dict(unit=unit, assembly=pin(path), configuration=inventory.identity(encode(config)),
                     event=inventory.identity(encode(original)))
        same(event["assembly"], original["assembly"], "changed original assembly")
        inventory.output_counts(event, row, Counter())
        held.append(event["assembly"])
        events.append(row["input"])
    require(events and inventory.check.pinned_isa_buffer(reader["stdin"])[1] == requests(events),
            "missing or reordered original requests")
    return events


def requests(events):
    return b"".join(encode(row) + b"\n" for row in events)


def batch(result, path, lane, events, *, options=(), consume=reconcile):
    path.mkdir()
    source, response, errors = (path / name for name in ("requests.jsonl", "records.jsonl", "stderr"))
    source.write_bytes(requests(events))
    command = dict(argv=[result["example"]["path"], "--stdin-jsonl", *options], cwd=str(path),
                   environment=inventory.hosted.ENV, stdin=pin(source))
    entry = result["lanes"][lane] = dict(command=command, requested=len(events), recorded=0,
                                         counts=Counter(unresolved_x86_divide_faults=0, unresolved_x86_repeat_stores=0))
    checked(result["example"])
    command["exit"] = None
    try:
        with source.open("rb") as src, response.open("xb") as dst, errors.open("xb") as err:
            command["exit"] = subprocess.run(command["argv"], cwd=path, env=command["environment"],
                                              stdin=src, stdout=dst, stderr=err).returncode
    finally:
        command.update(stdout=pin(response), stderr=pin(errors))
    if command["exit"] or command["stderr"]["bytes"]:
        inventory.failure(result, lane, ValueError("frame probe failed or had diagnostics"))
    with response.open("rb") as stream:
        for event in events:
            try:
                line = stream.readline()
                require(line.endswith(b"\n"), "missing or truncated response")
                row = viewer.load(line)
                encode(row)  # Reject nonfinite numbers anywhere in a response.
                entry["counts"].update(consume(event, row))
                entry["recorded"] += 1
            except Exception as exc:
                inventory.failure(result, event["unit"], exc)
        if stream.read(1):
            inventory.failure(result, lane, ValueError("extra frame responses"))
    for key in ("stdin", "stdout", "stderr"):
        checked(command[key])
    checked(result["example"])


def probe(result, root, output, *, run_batch=batch):
    result["inventory"] = pin(root / "inventory.json")
    report = viewer.load(inventory.check.pinned_isa_buffer(result["inventory"])[1])
    summary = viewer.inspect_assembly(root)
    require(summary["inventory_schema"] == "ostadix.chibicc-cc1-inventory/v2"
            and summary["inventory_sha256"] == result["inventory"]["sha256"], "expected stable v2 inventory")
    result.update(case_order=report["case_order"], comparisons=report["comparisons"],
                  comparison=report["comparison"], comparison_status=summary["comparison_status"],
                  comparison_differences=summary["comparison_differences"], plain_char_profile=summary["plain_char_profile"],
                  expected=summary["all_files"])
    comparison = viewer.load(inventory.check.pinned_isa_buffer(report["comparison"])[1])
    same([comparison["status"], comparison["comparisons"], comparison["plain_char_profile"]],
         [report["comparison_status"], report["comparisons"], report["plain_char_profile"]], "crossed comparison")
    require(comparison["lanes"].keys() == report["lanes"].keys(), "crossed compiler hosts")
    held = [result["inventory"], result["comparison"], result["example"], *result["helpers"]]
    for lane in report["lanes"]:
        try:
            events = inputs(root, report, lane, comparison, held)
            run_batch(result, output / lane, lane, events)
            held.extend(result["lanes"][lane]["command"][k] for k in ("stdin", "stdout", "stderr"))
        except Exception as exc:
            inventory.failure(result, lane, exc)
    for item in held:
        try:
            checked(item)
        except Exception as exc:
            inventory.failure(result, item["path"], exc)
    result["recorded"] = sum(row["recorded"] for row in result["lanes"].values())
    counts = result["counts"] = Counter(functions=0, broad_constructed=0, broad_rejected=0,
                                        integer_constructed=0, integer_rejected=0, unresolved_x86_divide_faults=0,
                                        unresolved_x86_repeat_stores=0)
    for row in result["lanes"].values():
        counts.update(row["counts"])
    require(result["recorded"] == result["expected"] > 0 and counts["functions"] > 0
            and counts["functions"] == counts["broad_rejected"]
            == counts["integer_constructed"] + counts["integer_rejected"], "empty or incomplete frame inventory")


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
    result = dict(schema="ostadix.chibicc-cc1-frames/v3", status="FAILED", lanes={}, failures=[],
                  scope="Original function ranges. Integer-only probes do not establish full-profile support.",
                  generated_program_lowered=False, native_execution_qualified=False,
                  all_isa_identity_qualified=False, **GATES)
    try:
        result["example"] = pin(args.example.resolve(strict=True))
        result["helpers"] = [pin(Path(m).resolve()) for m in (__file__, inventory.__file__, viewer.__file__)]
        probe(result, root, output)
        if not result["failures"]:
            result["status"] = "FRAME_PROBES_RECORDED"
    except Exception as exc:
        inventory.failure(result, "inventory", exc)
    (output / "frames.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    print(json.dumps({k: result.get(k) for k in ("status", "recorded", "counts", "failures")}))
    return int(result["status"] != "FRAME_PROBES_RECORDED")


if __name__ == "__main__":
    sys.exit(main())
