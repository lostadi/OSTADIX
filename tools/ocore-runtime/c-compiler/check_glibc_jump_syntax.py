#!/usr/bin/env python3
"""Read every configured GNU jump assembly stream with a pinned O-core compiler.

Supply a trusted jump-asm.json with its original paths and project helpers
intact. Requires the original x86-64 Linux capture prerequisites including
Git. Select an ocorec with --emit assembly-syntax. Only the selected host
compiler runs, with --list-targets or for inspection of a single .s file.
No target code runs. See syntax.json and the individual reports for byte
spans and unsupported records. Exit 1 retains BLOCKED diagnostics, even if
the reader recognizes all syntax. Exit 2 means invalid or incomplete evidence.
"""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

SPEC = importlib.util.spec_from_file_location("assembly", Path(__file__).with_name("probe_glibc_jump_asm.py"))
assembly = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(assembly)
pin, read, checked = assembly.pin, assembly.read, assembly.checked
require, expect, exact = assembly.require, assembly.expect, assembly.exact

# Explicit syntax profiles for the original configured builds. Listing a
# state feature here does not implement it or authorize a runtime provider.
PROFILES = {
    "x86_64-sysv": ("x86_64", "sysv_amd64", "x86_64", 8,
                    ["thread_pointer", "cet_shadow_stack", "cet_indirect_branch_tracking"]),
    "aarch64-aapcs64": ("aarch64", "aapcs64", "aarch64", 0, ["scalable_matrix_za"]),
    "riscv64-lp64d": ("rv64", "riscv_lp64d", "riscv64", 0, []),
}
GATES = dict(original_source_authenticated=False, selected_floor_authority_authenticated=False,
             original_unit_completeness_qualified=False, instruction_semantics_lifted=False,
             machine_body_admitted=False, provider_qualified=False, native_qualified=False,
             runtime_qualified=False, isa_equivalence_qualified=False)


def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def save(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")
    return pin(path)


def copy_input(directory, name, record):
    data = checked(record).read_bytes()
    expect(record, **identity(data))
    with (directory / name).open("xb") as stream:
        stream.write(data)
    return dict(path=name, identity=identity(data))


def selection(directory, key, name, unit):
    arch, abi, cpu, remainder, features = PROFILES[key]
    profile = dict(architecture=arch, abi=abi, address_bits=64, byte_order="little",
                   entry_stack_alignment=16, entry_stack_remainder=remainder,
                   features=["user_register_bits", *features], cfi="required")
    return cpu + "-unknown-none", dict(
        format="ocore-configured-assembly-syntax-selection-v1",
        owner=str(directory), unit_id=name, profile=profile,
        configured=copy_input(directory, name + ".s", unit["preprocessed"]),
        build_configuration=copy_input(directory, "macros", unit["macros"]),
        frontend_event=copy_input(directory, "pipeline", unit["driver"]))


KINDS = {"instruction", "label", "cfi", "alignment", "symbol", "data", "relocation", "section",
         "debug", "preprocessor", "macro", "unknown_directive"}
PROBLEMS = {"UnsupportedInstruction", "UnsupportedDirective", "UnexpandedMacroOrConditional",
            "UnsupportedPreprocessor", "Operand", "DuplicateLabel", "UnresolvedNumericLabel",
            "UndeclaredStateFeature"}
FEATURES = {"user_register_bits", "thread_pointer", "tls_pointer_mangling", "cet_shadow_stack",
            "cet_indirect_branch_tracking", "pointer_authentication", "guarded_control_stack", "scalable_matrix_za", "floating_environment"}


def check_labels(records, tokens, uses):
    # This narrow profile has decimal local labels and simple references in
    # instructions or data. Do not interpret path names in CPP markers.
    definitions, expected = {}, []
    for index, token in enumerate(tokens):
        if records[index]["kind"] == "label" and re.fullmatch(rb"[0-9]+:", token):
            definitions.setdefault(int(token[:-1]), []).append(index)
    for index, token in enumerate(tokens):
        if records[index]["kind"] not in ("instruction", "data"):
            continue
        for number, suffix in re.findall(rb"(?<![\w.$])([0-9]+)([bf])(?![\w.$])", token):
            matches = definitions.get(int(number), [])
            if suffix == b"f":
                origin = next((pos for pos in matches if pos > index), None)
                direction = "Forward"
            else:
                origin = next((pos for pos in reversed(matches) if pos < index), None)
                direction = "Backward"
            expected.append(dict(record=index, number=int(number), direction=direction, definition=origin))
    require(exact(uses) == exact(expected), "changed local label binding")


def is_trivia(data, arch):
    # In these configured files RV64 also has assembler comments. A numeric
    # line marker is a record even when it starts with a hash.
    for line in data.split(b"\n"):
        text = line.strip(b" ;\t\r")
        if text and not (arch == "rv64" and text.startswith(b"#") and not re.match(rb"#\s*\d", text)):
            return False
    return True


def check_cet(records, tokens, required, profile):
    """Bind the two CET requirements separately to these configured instruction sites."""
    if profile["architecture"] != "x86_64":
        return
    seen = set()
    for record, token in zip(records, tokens, strict=True):
        fields = token.split(None, 1)
        require(fields, "missing x86 instruction or directive at CET inventory site")
        op = fields[0].lower()
        if op == b"endbr64":
            seen.add("cet_indirect_branch_tracking")
        elif op in (b"rdsspq", b"incsspq", b"rstorssp", b"saveprevssp"):
            seen.add("cet_shadow_stack")
        else:
            continue
        require(record["kind"] == "instruction", "CET site is not an instruction")
    require(seen == set(required).intersection({"cet_shadow_stack", "cet_indirect_branch_tracking"})
            and seen.issubset(profile["features"]), "CET state declarations differ from the selected source")


def inspect(report, selected, digest, target, source):
    expect(report, format="ocore-configured-assembly-syntax-v1", target=target, selection=selected,
           selection_sha256=digest, origin="byte offsets within configured assembly only",
           coverage_relative_to_selected_inventory=True, **GATES)
    text = report["syntax_inventory_json"]
    expect(report, inventory=json.loads(text), selected_inventory=identity(text.encode("utf-8")))
    inventory = report["inventory"]
    configured = selected["configured"]
    expect(configured, identity=identity(source))
    expect(inventory, format="ocore-selected-assembly-syntax-inventory-v1", profile=selected["profile"])
    expect(inventory["source"], format="ocore-machine-original-source-claim-v1",
           unit_id=selected["unit_id"], input_form="configured_assembly_text",
           decoded_assembly=configured["identity"],
           files=[dict(id=0, logical_path=configured["path"], identity=configured["identity"])],
           build_configuration=selected["build_configuration"]["identity"],
           frontend_event=selected["frontend_event"]["identity"])
    records = inventory["records"]
    require(isinstance(records, list) and records, "missing syntax records")
    features = report["required_syntax_features"]
    require(isinstance(features, list) and all(key in FEATURES for key in features)
            and len(set(features)) == len(features), "invalid required syntax features")
    tokens = []
    cursor = index = 0
    for part in report["coverage"]:
        require(isinstance(part, dict) and len(part) == 1, "bad coverage record")
        if "Record" in part:
            span = part["Record"]["span"]
            expect(part["Record"], index=index)
            expect(records[index], id=index, span=span, origins=[dict(file=0, span=span)])
            index += 1
        else:
            span = part["Trivia"]
        end = span["end"]
        expect(span, start=cursor)
        require(type(end) is int and cursor < end <= len(source), "bad configured byte span")
        token = source[cursor:end]
        if "Record" in part:
            require(records[index - 1]["kind"] in KINDS, "unknown syntax kind")
            tokens.append(token)
        else:
            require(is_trivia(token, selected["profile"]["architecture"]), "record hidden in trivia")
        cursor = end
    require(cursor == len(source) and index == len(records), "incomplete configured byte coverage")
    check_labels(records, tokens, report["label_uses"])
    check_cet(records, tokens, features, selected["profile"])
    problems = report["problems"]
    require(isinstance(problems, list), "missing syntax problems")
    require(len({exact(item) for item in problems}) == len(problems), "duplicate syntax problem")
    expect(report, syntax_supported=not problems)
    for problem in problems:
        n = problem["record"]
        require(type(n) is int and 0 <= n < index and isinstance(problem["reason"], str)
                and problem["reason"] and problem["kind"] in PROBLEMS,
                "invalid problem or syntax index")
    return dict(records=index, problems=len(problems), syntax_supported=not problems)


def invoke(directory, tool, args, entry):
    command = [str(checked(tool)), *map(str, args)]
    entry.update(argv=command, cwd=str(directory))
    proc = subprocess.run(command, cwd=directory, stdin=subprocess.DEVNULL, capture_output=True)
    entry["exit_code"] = proc.returncode
    for label, data in (("stdout", proc.stdout), ("stderr", proc.stderr)):
        path = directory / label
        path.write_bytes(data)
        entry[label] = pin(path)
    checked(tool)


def observe(directory, key, name, unit, tool, entry):
    directory.mkdir()
    target, selected = selection(directory, key, name, unit)
    entry["selection"] = save(directory / "selection.json", selected)
    out = directory / "syntax.json"
    invoke(directory, tool, [directory / selected["configured"]["path"], "--input-kind", "configured-assembly",
                             "--assembly-selection", checked(entry["selection"]), "--assembly-selection-sha256",
                             entry["selection"]["sha256"], "--target", target, "--emit", "assembly-syntax", "-o", out],
           entry)
    entry["report"] = pin(out)
    for role in ("configured", "build_configuration", "frontend_event"):
        item = selected[role]
        expect(item, identity=identity((directory / item["path"]).read_bytes()))
    require(exact(read(entry["selection"])) == exact(selected), "changed selection")
    result = inspect(read(entry["report"]), selected, entry["selection"]["sha256"], target,
                     checked(unit["preprocessed"]).read_bytes())
    expect(entry, exit_code=0 if result["syntax_supported"] else 1)
    # Repeat with the same held selection and a fresh output. This binds every
    # problem and flag to the original compiler even if all file pins change.
    repeated = entry["repeat"] = {}
    second = directory / "repeat"
    second.mkdir()
    invoke(second, tool, [*entry["argv"][1:-1], second / "syntax.json"], repeated)
    repeated["report"] = pin(second / "syntax.json")
    expect(repeated, exit_code=entry["exit_code"])
    require(checked(repeated["report"]).read_bytes() == checked(entry["report"]).read_bytes(),
            "syntax replay differs")
    entry.update(result, status="RECOGNIZED" if result["syntax_supported"] else "UNSUPPORTED")


def run(root, report):
    capture = assembly.recheck(checked(report["capture"]))
    require(set(capture["lanes"]) == set(PROFILES), "configured assembly profile set differs")
    catalog = report["catalog"] = {}
    invoke(root, report["ocorec"], ["--list-targets"], catalog)
    expect(catalog, exit_code=0)
    require(exact(read(catalog["stdout"])) == exact(read(capture["commands"][0]["stdout"])),
            "different compiler target set")
    for key, lane in capture["lanes"].items():
        (root / key).mkdir()
        entries = report["lanes"][key] = {}
        for name, unit in lane["units"].items():
            entry = entries[name] = dict(status="FAILED")
            try:
                observe(root / key / name, key, name, unit, report["ocorec"], entry)
            except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError, subprocess.SubprocessError) as exc:
                report["failures"].append(f"{key}/{name}: {exc}")
    require(exact(assembly.recheck(checked(report["capture"]))) == exact(capture), "changed jump capture")
    checked(report["ocorec"])
    for lane in report["lanes"].values():
        for entry in lane.values():
            if entry["status"] != "FAILED":
                checked(entry["selection"])
                for invocation in (entry, entry["repeat"]):
                    for artifact in ("report", "stdout", "stderr"):
                        checked(invocation[artifact])
    for helper in report["helpers"]:
        checked(helper)
    if not report["failures"]:
        entries = [item for lane in report["lanes"].values() for item in lane.values()]
        require(entries, "no configured assembly inputs")
        report.update(status="BLOCKED", units=len(entries), records=sum(e["records"] for e in entries),
                      problems=sum(e["problems"] for e in entries))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jump-asm", type=Path, required=True, help="original jump-asm.json")
    parser.add_argument("--ocorec", type=Path, required=True)
    parser.add_argument("--ocorec-sha256", required=True, help="expected compiler SHA-256")
    parser.add_argument("--output", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    root = args.output
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        root = root.resolve(strict=True)
    except OSError as exc:
        parser.error(str(exc))
    report = dict(schema="ostadix.glibc-jump-assembly-syntax/v1", status="FAILED", failures=[],
                  lanes={}, scope="Syntax recognition over the configured intermediate only.", **GATES)
    try:
        report.update(capture=pin(args.jump_asm), ocorec=pin(args.ocorec),
                      helpers=[pin(__file__), pin(assembly.__file__)])
        expect(report["ocorec"], sha256=args.ocorec_sha256)
        run(root, report)
    except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError, subprocess.SubprocessError) as exc:
        report["failures"].append(str(exc))
    save(root / "syntax.json", report)
    print(json.dumps({key: report[key] for key in ("status", "failures", "units", "records", "problems") if key in report}))
    return 1 if report["status"] == "BLOCKED" else 2


if __name__ == "__main__":
    sys.exit(main())
