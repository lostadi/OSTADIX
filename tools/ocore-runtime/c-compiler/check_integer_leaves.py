#!/usr/bin/env python3
"""Compare trusted local CC1 integer function proposals with pinned original GNU objects.

The caller supplies a nonempty selection manifest and the GNU
assembler executable. No object is linked or run. This checks byte identity,
not the controller's selection rule or the provenance of its emitted code.
"""
import argparse
from collections import defaultdict
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("frames", HERE / "probe_frames.py")
frames = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(frames)
inventory, viewer = frames.inventory, frames.viewer
check, objects = inventory.check, inventory.objects
same, require, pin = frames.same, frames.require, frames.pin
IDENTITY = {"input", "source_sha256", "start", "end", "function"}
LABEL = rb"[A-Za-z_.][A-Za-z_0-9.]*"
HEX = rb"[0-9a-fA-F]+"
FLAGS = ["--64", "-L", "-mrelax-relocations=no", "-aln"]


def rows(data, field):
    require(data and data.endswith(b"\n"), "empty or truncated " + field + " ledger")
    result = {}
    for line in data.split(b"\n")[:-1]:
        row = viewer.load(line)
        require(isinstance(row, dict) and set(row) == IDENTITY | {field}
                and isinstance(row["input"]["unit"], str) and isinstance(row["function"], str)
                and type(row["start"]) is type(row["end"]) is int and 0 <= row["start"] < row["end"]
                and isinstance(row[field], str) and row[field], "invalid " + field + " record")
        key = (row["input"]["unit"], row["start"])
        require(key not in result, "duplicate function occurrence " + repr(key))
        result[key] = row
    return result


def reconcile(required, proposals):
    expected, actual = rows(required, "assembly_sha256"), rows(proposals, "assembly")
    require(expected.keys() == actual.keys(), "missing or extra proposed function occurrences")
    grouped = defaultdict(list)
    for key, row in actual.items():
        digest = inventory.identity(row["assembly"].encode("ascii"))["sha256"]
        same({**{k: row[k] for k in IDENTITY}, "assembly_sha256": digest}, expected[key],
             "proposal differs from required function or assembly digest " + repr(key))
        grouped[key[0]].append(row)
    return grouped


def function_lines(raw, name, *, original):
    """Only one function, integer instructions and local labels. No proposal data or file directives."""
    require(raw.endswith(b"\n") and re.fullmatch(rb"[\t\n -~]+", raw), "invalid function source bytes")
    lines = [line.strip() for line in raw.split(b"\n")[:-1]]
    require(len(lines) > 4 and re.fullmatch(rb"(?:ret|retq)", lines[-1]), "incomplete integer leaf")
    normalized = [re.sub(rb"[ \t]+", b" ", s) for s in lines[:4]]
    symbol = name.encode("ascii")
    binding = normalized[0].split()[0]
    require(binding in (b".local", b".globl") and normalized[0] == binding + b" " + symbol
            and normalized[1] == b".text" and re.sub(rb" *, *", b",", normalized[2]) == b".type " + symbol + b",@function"
            and normalized[3] == symbol + b":" and re.fullmatch(LABEL, symbol),
            "wrong function binding, section, type or label")
    labels, branches = set(), set()
    for line in lines[4:]:
        if not line or original and re.fullmatch(rb"\.loc[ \t]+[0-9]+[ \t]+[0-9]+(?:[ \t]+[0-9]+)?", line):
            continue
        if re.fullmatch(LABEL + rb":", line):
            require(line[:-1] != symbol and line[:-1] not in labels, "duplicate local label")
            labels.add(line[:-1])
            continue
        require(re.fullmatch(rb"[A-Za-z][A-Za-z0-9]*(?:[ \t]+[A-Za-z0-9_.$%()+, \t-]+)?", line),
                "unsupported instruction or directive in integer leaf")
        mnemonic, *operands = line.split()
        require(not mnemonic.lower().startswith((b"call", b"lcall")), "non-leaf call")
        if mnemonic.lower().startswith(b"j"):
            require(len(operands) == 1, "unsupported branch")
            branches.add(operands[0])
    require(branches <= labels, "branch escapes the function")
    return lines, 2 if binding == b".local" else 18


def function_bounds(source, tables):
    text, code, symbols, names = tables[:4]
    declarations = list(frames.envelopes(source))
    functions = sorted((sym[4], name) for name, i in names.items()
                       if (sym := symbols[i])[3] == code and sym[1] & 15 == 2)
    require(functions and functions[0][0] == 0
            and [name for _, name in functions] == [d["name"].encode("ascii") for d in declarations],
            "original function inventory differs from ELF symbols")
    offsets = [off for off, _ in functions] + [len(text)]
    bounds = {}
    for i, decl in enumerate(declarations):
        require(offsets[i] < offsets[i + 1], "empty or overlapping original function")
        bounds[decl["start"]] = (decl, offsets[i], offsets[i + 1])
    return bounds


def bind(lines, binding, listing, first, tables, start, end):
    """Check each listing row, instruction boundary and label against the actual text section."""
    text, code, symbols, names, relocs = tables[:5]
    require(0 <= start < end <= len(text) and not any(start - 3 <= off < end for off in relocs),
            "leaf has a text relocation or invalid text range")
    offset = start
    labels, instructions = [], []
    for n, line in enumerate(lines, first):
        prefix, sep, body = listing[n - 1].partition(b"\t")
        fields = prefix.split()
        require(sep and fields and fields[0] == str(n).encode()
                and b"".join(body.split()) == b"".join(line.split()), "listing source line differs")
        if n < first + 3 or not line or line.startswith(b".loc") or line.endswith(b":"):
            require(len(fields) == 1, "unexpected bytes on a directive or label")
            if line.endswith(b":"):
                symbol = line[:-1]
                kind = binding if n == first + 3 else 0
                require(symbol in names and symbols[names[symbol]][1:] == (kind, 0, code, offset, 0),
                        "missing, crossed or misbound function or label symbol")
                if not kind:
                    labels.append(offset - start)
            continue
        require(len(fields) >= 3 and re.fullmatch(HEX, fields[1]) and int(fields[1], 16) == offset,
                "missing or misordered instruction address")
        octets = bytes.fromhex(b"".join(fields[2:]).decode("ascii"))
        require(0 < len(octets) <= 15 and text[offset:offset + len(octets)] == octets,
                "listed bytes differ from original object")
        instructions.append(offset - start)
        offset += len(octets)
    require(offset == end and text[end - 1] == 0xc3, "incomplete function byte coverage")
    return dict(instructions=instructions, labels=labels, text=inventory.identity(text[start:end]))


def assemble(folder, assembler, raw, result):
    folder.mkdir()
    args = [assembler["path"], *FLAGS, "--debug-prefix-map", f"{folder}=.",
            "--listing-lhs-width=4", "--listing-cont-lines=0", "-o", "original.o", "-"]
    check.checked(assembler)
    source = folder / "input.s"
    source.write_bytes(raw)
    result.update(argv=args, cwd=str(folder), environment=inventory.hosted.ENV, stdin=pin(source))
    require(check.pinned_isa_buffer(result["stdin"])[1] == raw, "assembly input differs")
    stdout, stderr = folder / "listing", folder / "stderr"
    result["exit"] = None
    with stdout.open("xb") as out, stderr.open("xb") as err:
        try:
            proc = subprocess.run(args, cwd=folder, env=inventory.hosted.ENV,
                                  input=raw, stdout=out, stderr=err, timeout=30)
            result["exit"] = proc.returncode
        finally:
            result.update(stdout=pin(stdout), stderr=pin(stderr))
    check.checked(assembler)
    errors = check.pinned_isa_buffer(result["stderr"])[1]
    require(proc.returncode == 0 and not errors, "assembler failed or warned: " + errors.decode(errors="replace"))
    result["object"] = pin(folder / "original.o")
    return tuple(check.pinned_isa_buffer(result[key])[1] for key in ("stdout", "object"))


def check_retained(result):
    """Detect changes to an earlier assembly while processing later occurrences."""
    for record in (*result["units"], *result["occurrences"]):
        command = record.get("command", {})
        for key in ("stdin", "stdout", "stderr", "object"):
            if key in command:
                check.checked(command[key])


def original(event, saved, assembler, folder, result):
    """Rebuild the complete unchanged file. The inventory reader already checked the saved argv."""
    same(saved["stdin"], event["assembly"], "reference object belongs to another input")
    same(saved["unit"], event["unit"], "reference object unit differs")
    _, source = check.pinned_isa_buffer(event["assembly"])
    require(not re.search(rb"\.(?:incbin|include|macro|irp|rept)\b", source, re.I),
            "unsupported file or macro directive in original source")
    evidence = {k: check.pinned_isa_buffer(saved[k])[1] for k in ("stdout", "stderr", "object", "bindings")}
    result.update(input=event, saved=saved, command={})
    listing, data = assemble(folder, assembler, source, result["command"])
    require(not evidence["stderr"] and (listing, data) == (evidence["stdout"], evidence["object"]),
            "reassembled original listing or object differs from retained evidence")
    refs = list(inventory.source_references(source, inventory.generated_records(source)))
    actual = objects.compare(source, refs, listing, data)
    same(actual, viewer.load(evidence["bindings"]), "retained original relocation bindings differ")
    tables = objects.tables(data)
    return source, function_bounds(source, tables), listing.split(b"\n"), tables


def compare(event, original_unit, row, assembler, folder, result):
    source, bounds, listing, tables = original_unit
    same(row["input"], event, "crossed assembly, producer, unit or configuration")
    start, end, name = row["start"], row["end"], row["function"]
    require(start in bounds, "missing original function start")
    decl, begin, limit = bounds[start]
    same(dict(name=name, start=start, end=end, sha256=row["source_sha256"]), decl,
         "original source range, digest or function differs")
    first = 1 + source.count(b"\n", 0, start)
    lines, binding = function_lines(source[start:end], name, original=True)
    match = bind(lines, binding, listing, first, tables, begin, limit)
    result.update(original_text_start=begin, original_text_end=limit, original_first_line=first,
                  original=match, binding="local" if binding == 2 else "global")
    candidate = row["assembly"].encode("ascii")
    lines, actual = function_lines(candidate, name, original=False)
    require(actual == binding, "proposal changes function visibility")
    result["command"] = {}
    fresh, data = assemble(folder, assembler, candidate, result["command"])
    decoded = objects.tables(data)
    text, section, symbols, names, relocs, sections, _ = decoded
    require(not relocs and not any(s[1] in (4, 9) for s in sections)
            and not any(s[2] & 2 and s[5] for i, s in enumerate(sections) if i != section),
            "proposal contains relocations or extra allocated sections")
    require(set(names) == {s[:-1] for s in lines if s.endswith(b":")}
            and all(s[3] == section for s in symbols[1:]), "unbound or surplus proposal symbols")
    result["proposed"] = bind(lines, binding, fresh.split(b"\n"), 1, decoded, 0, len(text))
    require(text == tables[0][begin:limit], "proposed machine bytes differ")
    same(result["proposed"], match, "instruction or label offsets differ")
    result["status"] = "TEXT_MATCH"


def verify(args, output, result):
    root = args.inventory.resolve(strict=True)
    for field, path in (("inventory", root / "inventory.json"), ("assembler", args.assembler),
                        ("required", args.required), ("proposals", args.proposals)):
        result[field] = pin(path.resolve(strict=True))
    result["helpers"] = [pin(Path(p).resolve()) for p in
                         (__file__, frames.__file__, inventory.__file__, objects.__file__, viewer.__file__, check.__file__)]
    grouped = reconcile(*(check.pinned_isa_buffer(result[k])[1] for k in ("required", "proposals")))
    result["required_occurrences"] = sum(map(len, grouped.values()))
    report = viewer.load(check.pinned_isa_buffer(result["inventory"])[1])
    summary = viewer.inspect_assembly(root)
    require(summary["inventory_schema"] == "ostadix.chibicc-cc1-inventory/v2"
            and summary["inventory_sha256"] == result["inventory"]["sha256"]
            and summary["reference_objects"]["objects"] == summary["all_files"],
            "expected stable CC1 inventory with GNU assembler observations")
    assembler = result["assembler"]
    same(assembler, report["reference_assembler"], "assembler differs from original inventory pin")
    same(check.checked(report["object_checker"])["sha256"], pin(Path(objects.__file__))["sha256"],
         "original object checker differs")
    result.update(comparison=report["comparison"], comparison_status=summary["comparison_status"],
                  comparison_differences=summary["comparison_differences"], plain_char_profile=summary["plain_char_profile"])
    comparison = viewer.load(check.pinned_isa_buffer(report["comparison"])[1])
    same([comparison[k] for k in ("status", "comparisons", "plain_char_profile")],
         [report[k] for k in ("comparison_status", "comparisons", "plain_char_profile")], "crossed comparison")
    require(comparison["lanes"].keys() == report["lanes"].keys(), "crossed compiler hosts")
    held = [result[k] for k in ("inventory", "assembler", "required", "proposals", "comparison")]
    held.extend([report["object_checker"], *result["helpers"]])
    for lane, info in report["lanes"].items():
        events = frames.inputs(root, report, lane, comparison, held)
        for event, saved in zip(events, info["reference_objects"], strict=True):
            unit = event["unit"]
            if unit not in grouped:
                continue
            proposals = grouped.pop(unit)
            record = dict(unit=unit, status="FAILED")
            result["units"].append(record)
            try:
                held.extend(saved[k] for k in ("stdout", "stderr", "object", "bindings"))
                folder = output / f"source-{len(result['units']):04}"
                decoded = original(event, saved, assembler, folder, record)
                record["status"] = "REASSEMBLED"
            except Exception as error:
                inventory.failure(result, unit, error)
                continue
            for row in proposals:
                occurrence = dict(unit=unit, function=row["function"], start=row["start"], end=row["end"],
                                  source_sha256=row["source_sha256"], status="FAILED")
                result["occurrences"].append(occurrence)
                try:
                    folder = output / f"proposal-{len(result['occurrences']):04}"
                    compare(event, decoded, row, assembler, folder, occurrence)
                    result["matched"] += 1
                except Exception as error:
                    inventory.failure(result, f'{unit}@{row["start"]}', error)
    require(not grouped, "proposals lack original occurrences: " + repr(sorted(grouped)))
    check_retained(result)
    for item in held:
        check.checked(item)
    require(result["matched"] == result["required_occurrences"] > 0, "required function occurrences did not all match")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "assembler", "required", "proposals", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists() or args.inventory.resolve(strict=True) in output.parents:
        parser.error("use a fresh output directory outside the inventory")
    output.mkdir(mode=0o700)
    result = dict(schema="ostadix.chibicc-integer-leaves/v1", status="FAILED", failures=[], matched=0,
                  scope="Text bytes, instruction boundaries, binding and label offsets for the supplied selection "
                        "manifest only. Selection completeness and execution are not assessed.",
                  units=[], occurrences=[], generated_program_lowered=False, native_execution_qualified=False,
                  all_isa_identity_qualified=False, **frames.GATES)
    try:
        verify(args, output, result)
        if not result["failures"]:
            result["status"] = "MANIFEST_TEXT_MATCH"
    except Exception as error:
        inventory.failure(result, "manifest", error)
    (output / "report.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    print(json.dumps({k: result[k] for k in ("status", "matched", "failures")}))
    return int(result["status"] != "MANIFEST_TEXT_MATCH")


if __name__ == "__main__":
    sys.exit(main())
