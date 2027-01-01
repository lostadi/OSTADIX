"""Verify and replace the original, recursively reached musl C providers."""

from pathlib import Path
import shutil

from compare_errno import MACHINE, command, elf, pin, read, require

PINS = Path(__file__).with_name("fnmatch_provider_pins.json")
ROOT = "fnmatch.lo"
ASSEMBLY = {"x86_64": "src/string/x86_64/memcpy.s", "aarch64": "src/string/aarch64/memcpy.S"}


def inputs():
    pins = read(PINS)
    require(set(pins["lanes"]) == set(MACHINE), "target coverage changed")
    return dict(pins=pin(PINS), script=pin(Path(__file__)), tls_audit_sha256=pins["tls_audit_sha256"])


def symbols(args, isa, path, tag):
    elf(path, isa, 1)
    raw = command(args, tag, [args.llvm_bin / "llvm-nm", "-g", "--format=posix", path])
    result = {}
    for line in raw.decode().splitlines():
        name, kind, _, _ = line.split()
        require(name not in result and kind in {"T", "U", "W", "R"}, f"unexpected symbol {line}")
        result[name] = kind
    require(result, "empty symbol inventory")
    return result


def resolve(graph):
    owners = {}
    for member, unit in graph.items():
        for name, kind in unit["symbols"].items():
            if kind != "U":
                require(name not in owners, f"multiple providers for {name}")
                owners[name] = member
    stack, reached = [ROOT], set()
    while stack:
        member = stack.pop()
        if member in reached:
            continue
        reached.add(member)
        unit = graph[member]
        unit["imports"] = {}
        for name, kind in unit["symbols"].items():
            if kind == "U":
                require(name in owners, f"unresolved {member} import {name}")
                unit["imports"][name] = owners[name]
                stack.append(owners[name])
    require(reached == set(graph), "unreachable provider")


def build(args, isa, work, archive, build_root, root_object, compile_unit, translate):
    work.mkdir()
    pins = read(PINS)["lanes"][isa]
    require(len(pins) == 23 and ROOT not in pins, "wrong provider count")
    ar = args.llvm_bin / "llvm-ar"
    table = command(args, work / "table", [ar, "t", archive]).decode().splitlines()
    replacements = {}
    root_symbols = symbols(args, isa, root_object, work / "root")
    require(
        root_symbols == symbols(args, isa, work.parent / "reference.o", work / "reference"),
        "fnmatch symbols changed",
    )
    graph = {ROOT: dict(symbols=root_symbols, role="ocore", object=pin(root_object))}
    for member, row in pins.items():
        source = row["source"]
        require(
            Path(source).with_suffix(".lo").name == member and table.count(member) == 1,
            f"missing or duplicate {member}",
        )
        directory = work / Path(member).stem
        directory.mkdir()
        pin(args.source / source, row["source_sha256"])
        command(args, directory / "archive", [ar, "p", archive, member])
        original = directory / "archive.stdout"
        pin(original, row["original"])
        expected = symbols(args, isa, original, directory / "original-symbols")
        unit = graph[member] = dict(
            source=source, entry=row["entry"], original=row["original"], symbols=expected
        )
        if member == "memcpy.lo" and isa in ASSEMBLY:
            require(source == ASSEMBLY[isa] and "tls_object" not in row, "wrong assembly provider")
            unit.update(role="unsupported_assembly", object=row["original"])
            continue
        require(source.endswith(".c"), "unexpected non-C provider")
        _, ir, _ = compile_unit(args, isa, directory, build_root, source, row["original"], row["ir_body"])
        obj, proof = translate(args, isa, directory, ir, source)
        require(
            symbols(args, isa, obj, directory / "owned-symbols") == expected, f"changed symbols for {member}"
        )
        unit.update(role="ocore", ir=pin(ir), proof=proof, object=pin(obj, row["tls_object"]))
        replacements[member] = obj

    resolve(graph)
    trimmed = work / "remaining.a"
    shutil.copyfile(archive, trimmed)
    command(args, work / "remove", [ar, "d", trimmed, *replacements])
    after = command(args, work / "remaining", [ar, "t", trimmed]).decode().splitlines()
    require(after == [n for n in table if n not in replacements], "archive replacement mismatch")
    return trimmed, replacements, graph


def check_map(text, graph, roots, archive):
    # LLD omits hidden names from --cref, so check the defining input
    # section of every export, including ___errno_location and __fsmu8.
    owners = {
        name: str(roots.get(member, f"{archive}({member})"))
        for member, unit in graph.items()
        for name, kind in unit["symbols"].items()
        if kind != "U"
    }
    seen = set()
    current = None
    for line in text.split("Cross Reference Table", 1)[0].splitlines():
        parts = line.split(None, 4)
        if len(parts) != 5:
            continue
        token = parts[4]
        if ":(" in token:
            current = token.rsplit(":(", 1)[0]
        elif token in owners:
            require(token not in seen and owners[token] == current, f"wrong owner for {token}")
            seen.add(token)
    require(seen == set(owners), "missing provider symbols")


def check_programs(graph, archive, trimmed, replacements, work, details, baseline):
    original = baseline["original"]["members"]
    require(
        set(replacements) <= set(original)
        and [n for n in original if n not in replacements] == details["members"],
        "different original dependencies",
    )
    for label, name in (("original", "reference.o"), ("owned", "owned.o")):
        check_map((work / label / "link.map").read_text(), graph, {ROOT: work / name}, archive)
    check_map(
        (work / "providers/paired/link.map").read_text(),
        graph,
        {**replacements, ROOT: work / "owned.o"},
        trimmed,
    )
