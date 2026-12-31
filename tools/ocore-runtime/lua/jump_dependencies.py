#!/usr/bin/env python3
"""Follow static transfers from the selected hosted Lua jump provider bodies.

Every matched debug extent is scanned, including cold code and failure paths.
External transfers, PLT destinations, syscalls and source gaps remain explicit.
No indirect target, caller liveness, original build or runtime is qualified.
"""
import argparse
from collections import defaultdict, deque
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile

SPEC = importlib.util.spec_from_file_location("jump_edges", Path(__file__).with_name("jump_edges.py").resolve())
edge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(edge)
pin, read, checked, require, jump = edge.pin, edge.read, edge.checked, edge.require, edge.jump
# Original Ubuntu Noble glibc source and the corresponding glibc-source
# stage2 payload already selected and authenticated by jump_sources.py.
CROSS = ("f77bd47cf8170c57365ae7bf86696c118adb3b120d3259c64c502d3dc1e2d926",
         "c4815fa7c387b9ee7f3d929b7303803b960335710961978dd42c30bf5aeb6b75")


def debug_functions(table):
    """Keep aliases together. Never choose a size by alias order."""
    index = defaultdict(list)
    for line in table.splitlines():
        f = line.split()
        if len(f) == 8 and f[3] == "FUNC" and f[6].isdigit() and int(f[6]) and f[2].isdigit() and int(f[2]):
            index[int(f[1], 16)].append((f[7], int(f[2])))
    require(index, "no bounded debug symbols")
    return index


def units(text):
    for block in text.split("DW_TAG_compile_unit")[1:]:
        attrs = dict(re.findall(r'DW_AT_(\w+)\s+\("?(.*?)"?\)\s*$', block, re.M))
        if not {"comp_dir", "producer", "name"} <= attrs.keys():
            continue
        # GCC may split one compilation unit into several hot/cold ranges.
        ranges = re.findall(r"\[(0x[0-9a-f]+), (0x[0-9a-f]+)\)", block)
        if not ranges and {"low_pc", "high_pc"} <= attrs.keys():
            ranges = [(attrs["low_pc"], attrs["high_pc"])]
        for lo, hi in ranges:
            name = os.path.normpath(os.path.join(attrs["comp_dir"], attrs["name"]))
            yield dict(start=int(lo, 16), end=int(hi, 16), source=name, producer=attrs["producer"])


def locations(bodies, table, rows):
    require(len(bodies) == len(rows), "missing symbolization")
    files = set()
    for body, row in zip(bodies, rows, strict=True):
        pc = body["address"]
        require(int(row["Address"], 16) == pc and len(row["Symbol"]) == 1, "crossed DWARF entry")
        loc = body["dwarf"] = row["Symbol"][0]
        matches = [u for u in table if u["start"] <= pc and pc + body["bytes"] <= u["end"]]
        require(int(loc["StartAddress"], 16) == pc and len(matches) <= 1, "ambiguous debug address")
        if not matches or not loc["FileName"]:
            body["source_gap"] = "no_unique_compilation_unit_and_line"
            continue
        require(loc["FunctionName"] in body["aliases"], "crossed debug function")
        body["compilation_unit"] = matches[0]
        line_file = body["line_file"] = os.path.normpath(loc["FileName"])
        for path in (line_file, matches[0]["source"]):
            require(path not in ("", ".") and not os.path.isabs(path) and ".." not in Path(path).parts,
                    "debug path escapes source tree")
            files.add(path)
    return files


def verify_archive(record, expected_sha, prefix, root, files):
    """Read only regular source members. Never extract an archive over a working tree."""
    require(record["sha256"] == expected_sha and files, "unrecognized archive or no source candidates")
    found = {}
    with tarfile.open(checked(record), "r|xz") as archive:
        for member in archive:
            base, _, relative = member.name.partition("/")
            if base != prefix or relative not in files:
                continue
            require(member.isfile() and relative not in found, "duplicate or indirect archive member")
            path = root / relative
            require(path.resolve(strict=True) == path and path.is_file(), "redirected source")
            raw = archive.extractfile(member).read()
            source = pin(path)
            require(len(raw) == source["bytes"] and hashlib.sha256(raw).hexdigest() == source["sha256"],
                    "source differs from archive: " + relative)
            found[relative] = dict(member=member.name, source=source, lines=len(raw.splitlines()))
    require(found.keys() == files, "missing archive members")
    checked(record)
    return dict(archive=record, files=found)


def archive_inputs(native, cross, key):
    if key == "x86_64-sysv":
        name = "glibc_2.43.orig.tar.xz"
        root = checked(native["sources"]["nptl/pthread_sigmask.c"]).parents[1]
        return [(native["archives"][name], edge.host.ARCHIVES[name], "glibc-2.43", root)]
    site = cross["targets"][key]["sites"]["__pthread_sigmask"]
    roots = [checked(site[k]).parents[1] for k in ("package_source", "stage2_source")]
    require(roots[0] != roots[1], "crossed original and stage2 roots")
    originals = [cross["inputs"]["sources/glibc_2.39.orig.tar.xz"]["file"], cross["stage2_archive"]]
    return [(r, sha, "glibc-2.39", root) for r, sha, root in zip(originals, CROSS, roots, strict=True)]


def join_locks(ops):
    # LLVM may print F0 on its own line. A target after that prefix would
    # enter a different instruction and cannot count as the same operation.
    result = []
    pending = None
    for pc, op in ops:
        if pending is not None:
            require(pc == pending + 1 and op.split()[0] in ("addl", "subl", "cmpxchgl")
                    and "(" in op, "unsupported split LOCK instruction")
            result.append((pending, "lock " + op))
            pending = None
        elif op == "lock":
            pending = pc
        else:
            result.append((pc, op))
    require(pending is None, "orphan LOCK prefix")
    return result


def transfer(insn):
    op = insn.split()[0]
    if op in ("syscall", "svc", "ecall"):
        return "system_call", None
    if not re.fullmatch(r"callq|j\w*|b|bl|br|blr|b\.\w+|[ct]bn?z|b(?:eq|ne|lt|ge|gt|le)\w*", op):
        return None
    arg = insn.split()[-1]
    return ("direct", int(arg, 16)) if re.fullmatch("0x[0-9a-f]+", arg) else ("indirect", None)


def walk(result, roots, symbols, decode, sections, interior):
    """Scan all selected bodies and all exact direct function destinations."""
    queue = deque((r["address"], 0) for r in roots.values())
    entries = {r["address"]: r["bytes"] for r in roots.values()}
    seen, boundaries = set(), {}
    bodies, direct, gaps = result["bodies"], result["direct"], result["open_transfers"]
    while queue:
        pc, depth = queue.popleft()
        if pc in seen:
            continue
        seen.add(pc)
        sizes = {n for _, n in symbols[pc]}
        require(len(sizes) == 1, f"ambiguous function size at {pc:#x}")
        size = next(iter(sizes))
        require(entries.get(pc, size) == size, "changed seed function extent")
        body = dict(address=pc, bytes=size, aliases=[s for s, _ in symbols[pc]], depth=depth)
        bodies.append(body)
        raw, ops = decode(pc, size)
        body.update(sha256=hashlib.sha256(raw).hexdigest(), instructions=len(ops))
        boundaries[pc] = {a for a, _ in ops}
        for site, text in ops:
            decoded = transfer(text)
            # Ordinary returns are outside the direct graph. The RV64 resume
            # transfer also spells ret, so preserve that specific obligation.
            if text == "ret" and pc == roots["__longjmp"]["address"] and site == ops[-1][0]:
                decoded = ("resume_pc", None)
            if decoded is None:
                continue
            reason, target = decoded
            event = dict(caller=pc, site=site, instruction=text, target=target)
            if target is None:
                if pc == roots["__longjmp"]["address"] and site == ops[-1][0]:
                    reason = "resume_pc"
                gaps.append(dict(event, reason=reason))
                continue
            if pc <= target < pc + size:
                require(target in boundaries[pc], "local jump into instruction")
                continue
            # The original AArch64 tail transfer enters __sigsetjmp at +4.
            # Only allow an interior entry already checked in the seed map.
            destination = interior.get((site, target), target)
            if destination in symbols:
                direct.append(dict(event, function=destination))
                queue.append((destination, depth + 1))
            else:
                section = [name for name, a, n in sections if a <= target < a + n]
                gaps.append(dict(event, reason="no_debug_function_entry", section=section))
    for event in direct:
        require(event["target"] in boundaries[event["function"]], "direct jump into instruction")
    require(bodies and seen >= entries.keys(), "empty or partial seed traversal")


def check_log(old, new, expected_directory):
    require(old["cwd"] == str(expected_directory), "crossed reader working directory")
    expected = dict(new, cwd=old["cwd"])
    for key in ("stdout", "stderr"):
        path = checked(old[key])
        require(path == expected_directory / checked(new[key]).name, "wrong command log path")
        expected[key] = dict(new[key], path=str(path))
    require(jump.check.exact_json(old) == jump.check.exact_json(expected), "reader replay differs")


def collect(out, directory, key, original, selected):
    lane = out["lanes"][key] = dict(bodies=[], direct=[], open_transfers=[], source_archives=[])
    directory.mkdir()
    receipt = original["lanes"][key]
    # Re-run the bounded roots from their pinned inputs. Do not dispatch
    # commands copied from the input report.
    first = len(out["replay"]["commands"])
    edge.lane(out["replay"], key, directory / "roots", *selected)
    root_dir = Path(out["edges"]["path"]).parent / key
    previous = [row for row in original["commands"] if row["cwd"] == str(root_dir)]
    for old, new in zip(previous, out["replay"]["commands"][first:], strict=True):
        check_log(old, new, root_dir)
    fresh = out["replay"]["lanes"][key]
    require(jump.check.exact_json(receipt) == jump.check.exact_json(fresh), "changed root observations")
    machine = edge.ISA[key][1]
    provider, debug = checked(fresh["libc"]), checked(fresh["debug"])
    data = provider.read_bytes()
    roots = fresh["bodies"]
    debug_row = jump.one(row for row in out["replay"]["commands"][first:]
                         if Path(row["stdout"]["path"]).name == "debug.stdout")
    symbols = debug_functions(checked(debug_row["stdout"]).read_text())

    def run(label, tool, *args):
        log = jump.linux.command(out, directory, label, [checked(out["tools"][tool]), *args], directory, jump.ENV)
        require(log["status"] == 0, label + " failed")
        return checked(log["stdout"]).read_text()

    def decode(pc, size):
        text = run(hex(pc), "objdump", "-d", "-j", ".text", "--disassemble-zeroes", "--no-debuginfod",
                   "--debug-file-directory=/dev/null", f"--start-address={pc}", f"--stop-address={pc + size}",
                   provider)
        raw = edge.file_bytes(data, machine, pc, size)
        ops = edge.instructions(text, pc, raw, machine)
        return raw, join_locks(ops) if machine == 62 else ops

    section_text = run("sections", "readelf", "-WS", provider)
    sections = [(name, int(a, 16), int(size, 16)) for name, a, size in re.findall(
        r"\[\s*\d+\]\s+(\S+)\s+PROGBITS\s+([a-f0-9]+)\s+[a-f0-9]+\s+([a-f0-9]+)\s+\S+\s+\S*X", section_text)]
    interior = {}
    for item in fresh["direct"]:
        pc = roots[item["callee"]]["address"]
        if item["offset"]:
            interior[item["site"], pc + item["offset"]] = pc
    walk(lane, roots, symbols, decode, sections, interior)
    bodies = lane["bodies"]
    table = list(units(run("units", "dwarfdump", "--debug-info", "--show-children",
                           "--recurse-depth=0", debug)))
    lines = run("lines", "symbolizer", "--output-style=JSON", "--no-inlines", "-e", debug,
                *(hex(body["address"]) for body in bodies))
    files = locations(bodies, table, json.loads(lines, object_pairs_hook=edge.src.unique))
    for args in archive_inputs(selected[2], selected[3], key):
        archive = verify_archive(*args, files)
        lane["source_archives"].append(archive)
        for body in bodies:
            if "source_gap" not in body:
                line = body["dwarf"]["Line"]
                require(type(line) is int and 0 < line <= archive["files"][body["line_file"]]["lines"],
                        "bad candidate source line")
    # Preserve the original unmapped sites, even if more missing dependencies
    # are discovered deeper in the new graph.
    additions = lane["extended_sites"] = []
    for prior in fresh["unresolved"]:
        if prior["reason"] == "outside_source_map":
            event = jump.one(r for r in lane["direct"] if r["site"] == prior["site"])
            callee = jump.one(b for b in bodies if b["address"] == event["function"])
            require(event["instruction"] == prior["instruction"] and "source_gap" not in callee
                    and set(callee["aliases"]) == set(prior["debug_candidates"]), "unmapped prior transfer")
            additions.append(dict(previous=prior, function=event["function"]))
    require(additions, "no source extensions")
    checked(fresh["libc"])
    checked(fresh["debug"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edges", type=Path, required=True)
    parser.add_argument("--objdump", type=Path, required=True, help="trusted SDK llvm-objdump")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    directory = args.output.resolve()
    directory.mkdir(mode=0o700)
    out = dict(schema="ostadix.lua-jump-dependencies/v1", status="FAILED", lanes={}, commands=[], failures=[],
               scope="Selected static direct transfers. No path reachability, loader, data or indirect closure.",
               direct_closure_complete=False, **edge.GATES)
    try:
        out["edges"] = pin(args.edges)
        original = read(out["edges"])
        require(original["schema"] == "ostadix.lua-hosted-jump-edges/v1"
                and original["status"] == "STATIC_OBSERVATIONS" and original["failures"] == []
                and original["lanes"].keys() == edge.ISA.keys()
                and all(original[k] is False for k in edge.GATES), "invalid root inventory")
        sdk = args.objdump.resolve(strict=True).parent
        tools = out["tools"] = dict(objdump=pin(args.objdump), readelf=pin(shutil.which("readelf", path=jump.ENV["PATH"])),
                                   symbolizer=pin(sdk / "llvm-symbolizer"), dwarfdump=pin(sdk / "llvm-dwarfdump"))
        require(all(original[k] == tools[k] for k in ("objdump", "readelf")), "crossed ELF readers")
        out["helpers"] = [pin(__file__), pin(edge.__file__)]
        expected_helpers = [pin(module.__file__) for module in
                            (edge, edge.src, edge.host, edge.replay, jump, jump.lua, jump.linux, jump.check)]
        require(original["helpers"] == expected_helpers, "crossed edge helper")
        for item in original["helpers"]:
            checked(item)
        replay = out["replay"] = dict(lanes={}, commands=[], readelf=tools["readelf"], objdump=tools["objdump"])
        selected = edge.inputs(original)
        for key in original["lanes"]:
            try:
                collect(out, directory / key, key, original, selected)
            except Exception as exc:
                out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
        for item in [out["edges"], *out["helpers"], *tools.values(), *original["helpers"]]:
            checked(item)
        if not out["failures"] and out["lanes"].keys() == edge.ISA.keys():
            require(len(original["commands"]) == len(replay["commands"]), "unexpected root commands")
            out["status"] = "STATIC_GRAPH_OBSERVED"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    (directory / "dependencies.json").write_text(json.dumps(out, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(status=out["status"], failures=out["failures"])))
    return int(out["status"] != "STATIC_GRAPH_OBSERVED")


if __name__ == "__main__":
    sys.exit(main())
