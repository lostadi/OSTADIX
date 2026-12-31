#!/usr/bin/env python3
"""Inventory all retained generated x86-64 assembly for a chibicc CC1 comparison.

Use a trusted local result, source checkout and ocore_cc1_inventory example.
No retained command or compiler-produced program runs. --reference-as sends
trusted original assembly to GNU as for a separate static object comparison.
The original comparison verdict is independent of inventory completeness.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import importlib.util
from io import BytesIO
import json
import math
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("cc1", (HERE / "compare_linux.py").resolve(strict=True))
cc1 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cc1)
OBJECTS = importlib.util.spec_from_file_location("object_bindings", HERE / "object_bindings.py")
objects = importlib.util.module_from_spec(OBJECTS)
OBJECTS.loader.exec_module(objects)
hosted, check = cc1.hosted, cc1.check
require, pin, encode = cc1.require, cc1.pin, check.exact_json
KINDS = ("reference", "diagnostic")
# The v1 CC1 producer records this exact comparison rule. Check its declaration
# as well as reconstructing the commands, bytes and verdict below.
COMPARISON_PROFILE = (
    "Hosted PIE links of routed olangc objects, original x86-64 assembly output, fixed time(3) and UTC. "
    "Require no dynamic COPY relocations on either compiler. "
    "Compare successful exits, stdout, stderr and assembly bytes exactly."
)
TARGETS = sorted([isa, arch, arch + "-unknown-none"] for isa, arch, _ in cc1.ROUTES.values())
PROFILE = dict(architecture="x86_64", abi="sysv_amd64", address_bits=64, byte_order="little",
               entry_stack_alignment=16, entry_stack_remainder=8,
               features=["user_register_bits", "thread_pointer", "floating_environment"],
               cfi="no_cfi_declared")


def same(actual, expected, reason):
    require(encode(actual) == encode(expected), reason)


def identity(data):
    return dict(bytes=len(data), sha256=sha256(data).hexdigest())


def held(path):
    require(path.resolve(strict=True) == path and path.is_file(), f"expected canonical file {path}")
    return pin(path)


def failure(result, location, error):
    result["failures"].append(dict(location=location, error=type(error).__name__, detail=str(error)))


def command(logs, directory, label, argv, cwd, env, output=None):
    row = dict(argv=list(map(str, argv)), cwd=str(cwd), environment=env, status=0,
               stdout=held(directory / (label + ".stdout")), stderr=held(directory / (label + ".stderr")))
    if output:
        row["assembly"] = held(output)
        require(row["assembly"]["bytes"] > 0, "empty generated source")
    logs.append(row)
    return row


def check_archive(archive, files):
    # Check the recorded git archive in memory. Never re-extract it.
    data = check.pinned_isa_buffer(archive)[1]
    seen = set()
    with tarfile.open(fileobj=BytesIO(data), mode="r:") as stream:
        require(stream.pax_headers.get("comment") == hosted.REVISION, "wrong source revision")
        for entry in stream:
            if entry.isdir():
                continue
            require(entry.isfile() and entry.name in files and entry.name not in seen,
                    "unexpected or duplicate archived file")
            seen.add(entry.name)
            same(identity(stream.extractfile(entry).read()),
                 {k: files[entry.name][k] for k in ("bytes", "sha256")}, "different extracted source")
    require(seen == set(files), "missing archived input")


def check_scope(comparison):
    host = comparison.get("host")
    require(comparison["schema"] == "ostadix.chibicc-linux-cc1/v1"
            and comparison.get("profile") == COMPARISON_PROFILE
            and type(comparison["clock_epoch"]) is int and comparison["clock_epoch"] == 1609459200
            and isinstance(host, dict) and host.get("isa") == "x86_64"
            and all(isinstance(host.get(k), str) and host[k].strip() for k in ("kernel", "cpu"))
            and comparison["riscv_cpu"] in ("rv64", "max")
            and all(comparison[key] is False for key in ("runtime_accepted", "native_execution_qualified",
                    "compiler_output_routed_through_ocore", "all_isa_identity_qualified")),
            "wrong comparison scope")


def check_report(report):
    epochs = [report.get(k) for k in ("started_epoch", "finished_epoch")]
    require(report.get("schema") == "ocore-original-runtime-acceptance-result-v1"
            and report.get("stage") == "complete"
            and all(type(t) in (int, float) and math.isfinite(t) and t > 0 for t in epochs)
            and epochs[0] <= epochs[1]
            and report.get("tools_stable") is True and report.get("isa_inputs_stable") is True,
            "expected a finalized stable original-runtime report")
    same(report["tools_before"], report["tools_after"], "changed report tools")
    same(report["isa_inputs_before"], report["isa_inputs_after"], "changed report ISA inputs")
    for key in ("profile", "toolchain"):
        item = report[key]
        same(report["isa_inputs_before"].get(item["path"]), item, f"unbound report {key}")


def check_tools(tools, report):
    require(isinstance(tools, dict) and set(tools) == {"schema", "tools", "environment", "clang_targets"}
            and tools["schema"] == check.TOOL_SCHEMA and isinstance(tools["tools"], dict)
            and isinstance(tools["clang_targets"], dict), "unsupported CC1 toolchain")
    env = tools["environment"]
    require(isinstance(env, dict) and {"PATH"} <= set(env) <= {"PATH", "LD_LIBRARY_PATH"}
            and all(isinstance(v, str) and "\0" not in v for v in env.values()), "tool environment")
    # Match the acceptance runner's non-compact JSON encoding exactly.
    same(report["environment_sha256"], sha256(json.dumps(env, sort_keys=True).encode()).hexdigest(),
         "tool environment differs from acceptance")
    same(tools["tools"], report["tools_before"], "compiler host tools")


def prepare(result, comparison, root, logs):
    check_scope(comparison)
    report = hosted.read_json(comparison["report"])
    check_report(report)
    targets = cc1.check_catalog(report, hosted.read_json(report["profile"]))
    same(list(comparison["lanes"]), list(targets), "compiler host membership/order")
    same([lane["id"] for lane in report["targets"]], list(targets), "acceptance host membership/order")
    tools = hosted.read_json(report["toolchain"])
    check_tools(tools, report)
    same(comparison["tools"], tools["tools"], "comparison toolchain")
    same(comparison["sysroot"], cc1.linux.verify_sysroot(tools), "sysroot")
    same(comparison["host_tools"], {t: pin(shutil.which(t, path=hosted.ENV["PATH"])) for t in ("git", "tar", "ld")},
         "comparison utilities")
    same(comparison["helpers"], [pin(f) for f in (cc1.__file__, hosted.__file__, cc1.linux.__file__,
         check.__file__, check.OBJECT_ROUTING, cc1.isa.__file__, cc1.REGISTRY)], "comparison helpers")
    same(comparison["plain_char_profile"],
         tools["clang_targets"]["riscv64-lp64d"].get("plain_char", "target-default"), "plain char profile")
    checkout = Path(report["selected_source_checkout"])
    archive = command(logs, root, "archive", ["git", "archive", "--format=tar", hosted.REVISION], checkout, hosted.ENV)
    work = root / "source"
    command(logs, root, "extract", ["tar", "-xf", archive["stdout"]["path"]], work, hosted.ENV)
    for name, key, data in (("clock.c", "clock_source", hosted.CLOCK), ("probe.c", "probe", "__DATE__ , __TIME__\n")):
        same(comparison[key], held(root / name), key)
        require((root / name).read_bytes() == data.encode(), key + " changed")
    files = {p.relative_to(work).as_posix(): held(p) for p in sorted(work.rglob("*")) if p.is_file()}
    same(comparison["sources"], files, "retained upstream files")
    check_archive(archive["stdout"], files)
    for relative, item in files.items():
        same(identity((checkout / relative).read_bytes()), {k: item[k] for k in ("bytes", "sha256")},
             "source archive changed " + relative)
    cases = sorted(p for p in files if p.endswith(".c"))
    require(len(files) == 75 and len(cases) == 50 and sum(s.startswith("test/") for s in cases) == 41,
            "missing compiler or test sources")
    result.update(comparison_status=comparison["status"], comparison_failures=comparison["failures"],
                  comparison_host=comparison["host"], profile=report["profile"], toolchain=report["toolchain"],
                  plain_char_profile=comparison["plain_char_profile"], report=comparison["report"],
                  case_order=cases, expected_outputs=len(cases) * len(targets) * len(KINDS))
    return report, tools, targets, cases


def lane_inputs(result, comparison, root, tools, spec, cases, logs):
    lane = spec["id"]
    _, arch, machine = cc1.ROUTES[lane]
    data = comparison["lanes"][lane]
    directory = root / lane
    # This helper checks all nine independently admitted compiler modules
    # and reconstructs their ordered object route. Its Git queries are read-only.
    original_env = hosted.ENV
    try:
        hosted.ENV = dict(original_env, GIT_OPTIONAL_LOCKS="0")
        inputs = hosted.inputs(comparison["report"], lane)
    finally:
        hosted.ENV = original_env
    same(data["inputs"], inputs, "compiler inputs")
    same(data["execution"], "native" if machine == 62 else "qemu-user", "host profile")
    compiler = tools["tools"][spec["frontend_tools"]["--native-runtime-cc"]]["path"]
    flags = [] if machine == 62 else check.clang_target_flags(spec, tools["clang_targets"][lane])
    build = dict(hosted.ENV, **tools["environment"])
    macros = command(logs, directory, "predefines",
                     [compiler, *flags[:-1], "-std=c11", "-dM", "-E", "-x", "c", "/dev/null"], directory, build)
    raw = check.pinned_isa_buffer(macros["stdout"])[1].splitlines()
    unsigned = [line for line in raw if line.startswith(b"#define __CHAR_UNSIGNED__")]
    require(b"#define __CHAR_BIT__ 8" in raw and unsigned in ([], [b"#define __CHAR_UNSIGNED__ 1"])
            and data["plain_char"] == ("unsigned" if unsigned else "signed")
            and not (unsigned and comparison["plain_char_profile"] == "signed"), "char model")
    clock, binary = directory / "clock.so", directory / "diagnostic-chibicc"
    same(data["clock"], held(clock), "clock")
    same(data["binary"], hosted.executable(binary, machine, require_dyn=True), "diagnostic binary")
    command(logs, directory, "clock", [compiler, *flags, "-shared", "-fPIC", root / "clock.c", "-o", clock],
            directory, build)
    command(logs, directory, "link", [compiler, *flags, "-pie", "-Wl,-z,text",
            *(o["path"] for o in inputs["objects"]), "-o", binary], directory, build)
    copy = dict(lanes={lane: dict(inputs=inputs, binary=data["binary"])}, failures=[])
    cc1.record_copy_relocations(copy, lane)
    require(not copy["failures"], "COPY relocations")
    same(data["copy_relocations"], copy["lanes"][lane]["copy_relocations"], "COPY evidence")
    prefix, env = [], dict(hosted.ENV)
    if machine == 62:
        env["LD_PRELOAD"] = str(clock)
    else:
        cpu = comparison["riscv_cpu"]
        same(data["qemu_cpu"], cpu if arch == "riscv64" else "default", "QEMU CPU")
        loader = Path(tools["clang_targets"][lane]["sysroot"]) / "usr" / (arch + "-linux-gnu")
        prefix = cc1.qemu_prefix(arch, tools["tools"]["qemu_" + arch]["path"], loader, clock, cpu)
    events = []
    for kind in KINDS:
        folder = directory / kind
        cc = inputs["reference"] if kind == "reference" else data["binary"]
        if list(data.get(kind, {})) != cases:
            failure(result, f"{lane}/{kind}", check.Unmet("source case membership/order"))
        try:
            probe = command(logs, folder, "time", [*prefix, cc["path"], "-cc1", "-E", "-cc1-input",
                            root / "probe.c", root / "probe.c"], root / "source", env)
            require(check.pinned_isa_buffer(probe["stdout"])[1] == b'"Jan  1 2021" , "00:00:00"\n'
                    and not probe["stderr"]["bytes"], "clock probe")
        except Exception as exc:
            failure(result, f"{lane}/{kind}/time", exc)
            continue
        for source in cases:
            label = source.replace("/", "-")
            output = folder / (label + ".s")
            unit = f"{lane}/{kind}/{source}.s"
            try:
                event = command(logs, folder, label, [*prefix, cc["path"], "-cc1", "-Iinclude", "-Itest",
                                "-cc1-input", source, "-cc1-output", output, source], root / "source", env, output)
                same(event, data[kind][source], "generated compilation event")
                config = dict(comparison=result["comparison"], binary=cc, clock=data["clock"],
                              source=comparison["sources"][source], plain_char=data["plain_char"],
                              generated_target="x86_64-sysv")
                events.append(dict(unit=unit, configuration=identity(encode(config)), event=identity(encode(event)),
                                   assembly=event["assembly"]))
            except Exception as exc:
                failure(result, unit, exc)
    return events


def generated_records(source):
    """Independently count statements in this fixed CC1 output profile.

    Inline sequences can contain both ';' separators and labels such as
    '1: mov %rax,%rdi'. A segment override inside an operand is not a label.
    """
    for match in re.finditer(rb"[^;#\n]+|#[^\n]*", source):
        raw = match.group()
        text = raw.strip()
        if not text or text.startswith(b"#"):
            continue
        end = match.start() + len(raw.rstrip())
        label = re.match(rb"[^:\s]+:", text)
        if label:
            start = end - len(text)
            yield start, start + label.end(), False
            text = text[label.end():].lstrip()
        if text:
            yield end - len(text), end, not text.startswith(b".")


SYMBOL_REASON = "unresolved x86 RIP-relative symbol, layout and relocation"
# Independent transcription of the two forms in the retained CC1 language.
# Match bytes from the pinned input, including the exact case of ELF names.
RIP_FORM = re.compile(
    rb"(?-i:(lea|mov)q?)[ \t]+([A-Za-z_.][A-Za-z0-9_.]*)(@GOTPCREL)?[ \t]*"
    rb"\([ \t]*%rip[ \t]*\)[ \t]*,[ \t]*%(r(?:[abcd]x|[sd]i|bp|[89]|1[0-5]))",
    re.IGNORECASE,
)


def source_references(source, records):
    for ordinal, (start, end, instruction) in enumerate(records):
        if not instruction:
            continue
        match = RIP_FORM.fullmatch(source, start, end)
        if match is None:
            continue
        opcode, symbol, got, dest = match.groups()
        if symbol in (b".", b"_GLOBAL_OFFSET_TABLE_") or (opcode == b"mov") != bool(got):
            continue
        yield dict(record=ordinal, start=start, end=end, operand=0, atom=0,
                   symbol=symbol.decode("ascii"), destination=dest.lower().decode("ascii"),
                   kind="got_slot_pc_rel32" if got else "direct_pc_rel32")


def output_counts(event, record, issues):
    same(record["input"], event, "misordered inventory response")
    row = record["result"]
    require("error" not in row, row.get("error"))
    require(set(record) == {"input", "result"} and set(row) == {
        "targets", "profile", "floor", "coverage", "syntax_supported", "records", "categories",
        "instructions", "instruction_syntax_unavailable", "isolated_lift_rejected", "isolated_lift_supported",
        "syntax_problems", "symbolic_lift_unresolved", "symbolic_references", "issues", "sites",
        "required_features", "unit_admitted", "compiler_output_routed_through_ocore", "runtime_accepted",
    } and set(row["floor"]) == {"bytes", "sha256"}, "unexpected assembly result fields")
    same(sorted(row["targets"]), TARGETS, "reader backend inventory differs")
    same(row["profile"], PROFILE, "wrong assembly ISA or machine profile")
    floor = row["floor"]
    require(type(floor["bytes"]) is int and floor["bytes"] > 0 and re.fullmatch("[0-9a-f]{64}", floor["sha256"])
            and set(row["required_features"]) <= set(PROFILE["features"]), "missing inventory or machine feature")
    require(row["coverage"] is True and row["unit_admitted"] is False
            and row["compiler_output_routed_through_ocore"] is row["runtime_accepted"] is False,
            "incomplete or overclaiming assembly inventory")
    counts = {k: row[k] for k in ("records", "instructions", "syntax_problems",
              "instruction_syntax_unavailable", "isolated_lift_rejected", "isolated_lift_supported",
              "symbolic_lift_unresolved")}
    require(all(type(n) is int and n >= 0 for n in (*counts.values(), *row["categories"].values()))
            and row["records"] == sum(row["categories"].values())
            and row["instructions"] == row["categories"]["Instruction"] > 0
            and row["instructions"] == row["instruction_syntax_unavailable"]
            + row["isolated_lift_rejected"] + row["isolated_lift_supported"]
            and row["instruction_syntax_unavailable"] <= row["syntax_problems"]
            and row["syntax_supported"] is (row["syntax_problems"] == 0),
            "inconsistent site counts")
    source = check.pinned_isa_buffer(event["assembly"])[1]
    records = list(generated_records(source))
    require(row["records"] == len(records) and row["instructions"] == sum(r[2] for r in records),
            "record or instruction count differs from generated source")
    used = set()
    measured = Counter()
    symbolic_sites = []
    rejected = 0
    last = None
    for site in row["sites"]:
        ordinal, start, end, i = site
        require(all(type(v) is int for v in site) and 0 <= ordinal < row["records"]
                and 0 <= start < end <= len(source) and 0 <= i < len(row["issues"])
                and records[ordinal][:2] == (start, end)
                and (last is None or (ordinal > last[0] and start >= last[2])
                     or (site[:3] == last[:3] and i > last[3])), "unknown or disordered issue site")
        last = site
        used.add(i)
        issue = row["issues"][i]
        require(set(issue) == {"reason", "kind", "token"}
                and all(isinstance(issue[k], str) and issue[k] for k in ("reason", "kind", "token"))
                and issue["token"] == source[start:end].decode().split()[0]
                and (issue["kind"] != "InstructionLift" or records[ordinal][2]),
                "unbound problem description")
        rejected += issue["kind"] == "InstructionLift"
        if issue["reason"] == SYMBOL_REASON:
            require(issue["kind"] == "InstructionLift", "symbolic instruction must remain rejected")
            symbolic_sites.append(ordinal)
        measured[(issue["kind"], issue["reason"])] += 1
    require(len(used) == len(row["issues"]) and rejected == row["isolated_lift_rejected"]
            and len(row["sites"]) == rejected + row["syntax_problems"], "incomplete problem ledger")
    references = list(source_references(source, records))
    same(row["symbolic_references"], references, "symbolic references differ from generated source")
    reference_ids = {r["record"] for r in references}
    require(row["symbolic_lift_unresolved"] == len(references)
            and symbolic_sites == [r["record"] for r in references]
            and sum(site[0] in reference_ids for site in row["sites"]) == len(references),
            "symbolic rejection sites differ")
    issues.update(measured)
    return counts


def ledger_controls(event, record):
    """Exercise the same checks on altered copies of one real response."""
    row = record["result"]
    controls = {}
    mutations = [
        ("different compiler event", dict(input=dict(event, event=event["configuration"])),
         "misordered inventory response"),
        ("extra ISA", dict(result=dict(row, targets=row["targets"] + [["extra"] * 3])),
         "reader backend inventory differs"),
        ("host ISA substituted", dict(result=dict(row, profile=dict(PROFILE, architecture="aarch64"))),
         "wrong assembly ISA or machine profile"),
        ("missing coverage", dict(result=dict(row, coverage=False)), "incomplete or overclaiming assembly inventory"),
        ("unearned admission", dict(result=dict(row, unit_admitted=True)),
         "incomplete or overclaiming assembly inventory"),
        ("boolean count", dict(result=dict(row, isolated_lift_supported=True)), "inconsistent site counts"),
    ]
    if row["sites"]:
        first, *rest = row["sites"]
        mutations.extend([
            ("missing issue", dict(result=dict(row, sites=rest)), "incomplete problem ledger"),
            ("duplicate issue", dict(result=dict(row, sites=[first, *row["sites"]])),
             "unknown or disordered issue site"),
            ("missing original token", dict(result=dict(row,
                issues=[dict(issue, token="") for issue in row["issues"]])), "unbound problem description"),
        ])
    if row["symbolic_references"]:
        first, *rest = row["symbolic_references"]
        for key, value in (("symbol", first["symbol"] + "_changed"), ("atom", False), ("kind", "absolute")):
            mutations.append(("wrong reference " + key, dict(result=dict(row, symbolic_references=[
                {**first, key: value}, *rest])), "symbolic references differ from generated source"))
        mutations.append(("omitted reference", dict(result=dict(row, symbolic_references=rest,
                          symbolic_lift_unresolved=len(rest))), "symbolic references differ from generated source"))
    for name, change, expected in mutations:
        try:
            output_counts(event, {**record, **change}, Counter())
        except check.Unmet as error:
            same(str(error), expected, f"{name} rejected for wrong reason")
            controls[name] = str(error)
        else:
            raise check.Unmet("accepted " + name)
    return controls


def reference_object(directory, assembler, event, record, result):
    """Assemble a complete original stream with a fixed, non-relaxing GNU profile."""
    directory.mkdir()
    assembly, source = check.pinned_isa_buffer(event["assembly"])
    references = record["result"]["symbolic_references"]
    same(references, list(source_references(source, generated_records(source))),
         "symbolic references differ from generated source")
    argv = [assembler["path"], "--64", "-L", "-mrelax-relocations=no", "-aln",
            "--debug-prefix-map", f"{directory}=.",
            "--listing-lhs-width=4", "--listing-cont-lines=0", "-o", "original.o", "-"]
    result.update(unit=event["unit"], argv=argv, cwd=str(directory), environment=hosted.ENV,
                  stdin=assembly, status="FAILED")
    check.checked(assembler)
    with (directory / "listing").open("xb") as dst, (directory / "stderr").open("xb") as err:
        result["exit"] = subprocess.run(argv, input=source, cwd=directory, env=hosted.ENV,
                                        stdout=dst, stderr=err).returncode
    result.update(stdout=held(directory / "listing"), stderr=held(directory / "stderr"))
    check.checked(assembler)
    require(result["exit"] == 0 and result["stderr"]["bytes"] == 0, "reference assembler failed or warned")
    result["object"] = held(directory / "original.o")
    listing, obj = (check.pinned_isa_buffer(result[k])[1] for k in ("stdout", "object"))
    match = objects.compare(source, references, listing, obj)
    path = directory / "references.json"
    path.write_bytes(encode(match) + b"\n")
    result.update(bindings=held(path), forms=match["forms"], selected=len(match["selected"]),
                  unselected_text_relocations=len(match["unselected_text_relocations"]))
    for field in ("stdin", "stdout", "stderr", "object", "bindings"):
        check.checked(result[field])
    result["status"] = "REFERENCE_OBJECT_MATCH"


def batch(out, example, lane, events, assembler=None):
    directory = out / lane
    directory.mkdir()
    request, response, errors = [directory / f for f in ("requests.jsonl", "records.jsonl", "stderr")]
    request.write_bytes(b"".join(encode(row) + b"\n" for row in events))
    argv = [example["path"], "--stdin-jsonl"]
    cmd = dict(argv=argv, cwd=str(directory), environment=hosted.ENV, stdin=pin(request))
    with request.open("rb") as src, response.open("xb") as dst, errors.open("xb") as err:
        cmd["exit"] = subprocess.run(argv, cwd=directory, env=hosted.ENV, stdin=src, stdout=dst, stderr=err).returncode
    cmd.update(stdout=pin(response), stderr=pin(errors))
    row = dict(reader=cmd, requests=len(events), recorded=0, failures=[])
    if assembler:
        row["reference_objects"] = []
    counts, issues = Counter(), Counter()
    with response.open("rb") as stream:
        for index, event in enumerate(events):
            try:
                record = check.unique_json(stream.readline())
                counts.update(output_counts(event, record, issues))
                if "controls" not in row:
                    row["controls"] = ledger_controls(event, record)
                row["recorded"] += 1
                if assembler:
                    observation = dict(unit=event["unit"], status="FAILED")
                    row["reference_objects"].append(observation)
                    reference_object(directory / f"object-{index:03d}", assembler, event, record, observation)
            except Exception as exc:
                failure(row, event["unit"], exc)
        if stream.read(1):
            failure(row, lane, ValueError("extra inventory output"))
    if cmd["exit"] or cmd["stderr"]["bytes"] or not row["recorded"]:
        failure(row, lane, ValueError("reader failed or omitted all cases"))
    row["counts"] = counts
    row["issues"] = [dict(kind=k, reason=r, sites=n) for (k, r), n in sorted(issues.items())]
    for key in ("stdin", "stdout", "stderr"):
        check.checked(cmd[key])
    return row


def inventory(result, out):
    record = result["comparison"]
    comparison = hosted.read_json(record)
    root = Path(record["path"]).parent
    logs = []
    report, tools, targets, cases = prepare(result, comparison, root, logs)
    held_inputs = [record, result["example"], result["checker"], result["report"], *comparison["helpers"],
                   report["capture_verifier_python_before"], *report["isa_inputs_before"].values(),
                   comparison["clock_source"], comparison["probe"],
                   *comparison["host_tools"].values(), *tools["tools"].values(), *comparison["sources"].values()]
    work = {}
    assembler = result.get("reference_assembler")
    if assembler:
        held_inputs.extend((assembler, result["object_checker"]))
    for lane, spec in targets.items():
        try:
            events = lane_inputs(result, comparison, root, tools, spec, cases, logs)
            if events:
                work[lane] = events
            data = comparison["lanes"][lane]
            held_inputs.extend((data["clock"], data["binary"], data["inputs"]["reference"],
                                *data["inputs"]["objects"]))
        except Exception as exc:
            failure(result, lane, exc)
    try:
        same(logs, comparison["commands"], "missing, reordered or changed producer command")
        pairs = list(cc1.compare_outputs(comparison["lanes"], cases))
        same(comparison["comparisons"], pairs, "different retained comparisons")
        mismatches = any(p["differences"] for p in pairs)
        same(comparison["failures"], ["raw output differences retained in comparisons"] if mismatches else [],
             "unexpected comparison failure")
        same(comparison["status"], "FAILED" if mismatches else "HOSTED_MATCH", "incorrect comparison verdict")
        result["comparisons"] = pairs
    except Exception as exc:
        failure(result, "producer", exc)
    with ThreadPoolExecutor(max_workers=3) as pool:
        tasks = {name: pool.submit(batch, out, result["example"], name, rows, assembler) for name, rows in work.items()}
        for name, task in tasks.items():
            try:
                row = result["lanes"][name] = task.result()
                result["recorded"] += row["recorded"]
                result["failures"].extend(row["failures"])
            except Exception as exc:
                failure(result, name, exc)
    for entry in logs:
        for key in ("stdout", "stderr", "assembly"):
            if key in entry:
                held_inputs.append(entry[key])
    for item in held_inputs:
        try:
            check.checked(item)
        except Exception as exc:
            failure(result, item["path"], exc)
    cc1.linux.verify_sysroot(tools)
    require(result["recorded"] == result["expected_outputs"] > 0, "incomplete output coverage")
    if assembler:
        rows = [row for lane in result["lanes"].values() for row in lane["reference_objects"]]
        require(len(rows) == result["expected_outputs"] and all(
            row["status"] == "REFERENCE_OBJECT_MATCH" for row in rows), "incomplete reference object comparison")
        selected = sum(row["selected"] for row in rows)
        require(selected == sum(lane["counts"]["symbolic_lift_unresolved"] for lane in result["lanes"].values())
                and selected > 0, "reference comparison omitted symbolic addresses")
        result.update(reference_objects_checked=len(rows), selected_reference_sites=selected,
                      unselected_text_relocations=sum(row["unselected_text_relocations"] for row in rows))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--comparison", "--example", "--output"):
        parser.add_argument(arg, type=Path, required=True)
    parser.add_argument("--reference-as", type=Path, help="assemble trusted full streams with GNU as (x86-64)")
    args = parser.parse_args()
    path = args.comparison.resolve(strict=True)
    out = args.output.parent.resolve(strict=True) / args.output.name
    require(out != path.parent and path.parent not in out.parents, "keep inventory separate")
    out.mkdir()
    result = dict(schema="ostadix.chibicc-cc1-inventory/v2", status="FAILED", recorded=0,
                  scope="All retained CC1 outputs. Site tuples contain record ID, byte start, exclusive end and issue ID. Isolated instruction probes omit predecessor, stack, relocation, ABI and control-flow context.",
                  generated_target="x86_64-sysv", lanes={}, failures=[], inventory_complete=False,
                  unit_admitted=False, generated_program_lowered=False, runtime_accepted=False,
                  native_execution_qualified=False, compiler_output_routed_through_ocore=False,
                  all_isa_identity_qualified=False)
    try:
        result.update(checker=pin(__file__), comparison=pin(path), example=pin(args.example))
        if args.reference_as:
            result.update(reference_assembler=pin(args.reference_as), object_checker=pin(objects.__file__),
                          reference_scope="GNU as x86-64 objects only. No O-core output routing or execution.")
        inventory(result, out)
        if not result["failures"]:
            result.update(status="INVENTORIED", inventory_complete=True)
    except Exception as exc:
        failure(result, "inventory", exc)
    (out / "inventory.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(json.dumps({k: result.get(k) for k in ("status", "comparison_status", "recorded", "failures")}))
    return int(not result["inventory_complete"])


if __name__ == "__main__":
    sys.exit(main())
