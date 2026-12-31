"""Reproduce the AArch64 shared setjmp text relocations in the observed glibc."""
import hashlib
from pathlib import Path
import re
import struct

GUARD = "__pointer_chk_guard"
ADRP = "R_AARCH64_ADR_GOT_PAGE"
LOAD = "R_AARCH64_LD64_GOT_LO12_NC"
BRANCH = {"R_AARCH64_CALL26": 0x94000000, "R_AARCH64_JUMP26": 0x14000000}
FUNCTIONS = {
    "setjmp": ["setjmp", "_setjmp", "__GI__setjmp", "__sigsetjmp", "__GI___sigsetjmp"],
    "sigjmp": ["__sigjmp_save"], "bsd-setjmp": [], "bsd-_setjmp": [],
    "longjmp": ["__libc_siglongjmp", "siglongjmp", "longjmp", "_longjmp", "__libc_longjmp"],
    "__longjmp": ["__longjmp"], "jmp-unwind": ["_longjmp_unwind"],
}

# Fixed Noble stage2 profile. Every .text RELA must survive even when
# prepatched bytes would yield the same linked image.
CALL, JUMP = "R_AARCH64_CALL26", "R_AARCH64_JUMP26"
RELOCATIONS = {
    "setjmp": [(152, ADRP, GUARD), (156, LOAD, GUARD), (192, ADRP, GUARD), (196, LOAD, GUARD),
               (212, JUMP, "__sigjmp_save")],
    "sigjmp": [(52, CALL, "__GI___sigprocmask")],
    "longjmp": [(20, CALL, "_longjmp_unwind"), (44, CALL, "__longjmp"), (60, CALL, "__GI___sigprocmask")],
    "__longjmp": [(12, CALL, "__libc_arm_za_disable"), (44, ADRP, GUARD), (48, LOAD, GUARD),
                  (80, ADRP, GUARD), (84, LOAD, GUARD)],
    "jmp-unwind": [(16, JUMP, "__GI___pthread_cleanup_upto")],
}


def require(value, message):
    if not value:
        raise ValueError(message)


def one(rows):
    value, = rows
    return value


def guard_slot(libc, loader):
    """Check an exact import/export pair, not a live GOT value."""
    records = [row.split() for row in libc.splitlines()]
    name = GUARD + "@GLIBC_PRIVATE"
    imp = one(r for r in records if len(r) == 9 and r[7] == name)
    require(int(imp[1], 16) == 0 and imp[2:7] == ["0", "OBJECT", "GLOBAL", "DEFAULT", "UND"]
            and re.fullmatch(r"\(\d+\)", imp[8]), "unexpected guard import")
    export = one(r for r in map(str.split, loader.splitlines()) if len(r) == 8 and r[7] == GUARD + "@@GLIBC_PRIVATE")
    require(export[2:6] == ["8", "OBJECT", "GLOBAL", "DEFAULT"] and export[6].isdigit()
            and int(export[6]) > 0, "wrong guard export")
    owner, needs = None, {}
    for line in libc.splitlines():
        if m := re.search(r"File: (\S+)\s+Cnt:", line):
            owner = m[1]
        if m := re.search(r"Name: (\S+)\s+Flags: \S+\s+Version: (\d+)", line):
            require(m[2] not in needs, "duplicate version index")
            needs[m[2]] = (owner, m[1])
    require(needs.get(imp[8][1:-1]) == ("ld-linux-aarch64.so.1", "GLIBC_PRIVATE"), "foreign guard version")
    relocs = [r for r in records if len(r) >= 3 and r[2].startswith("R_AARCH64_")]
    slot = one(r for r in relocs if len(r) == 7 and r[4] == name)
    address, info = int(slot[0], 16), int(slot[1], 16)
    require(slot[2] == "R_AARCH64_GLOB_DAT" and slot[5:] == ["+", "0"] and int(slot[3], 16) == 0
            and sum(int(r[0], 16) == address for r in relocs) == 1 and address % 8 == 0
            and info & 0xffffffff == 0x401 and info >> 32 > 0 and imp[0] == f"{info >> 32}:",
            "wrong or ambiguous guard slot")
    return address


def relocate(raw, pc, relocs, symbols, guard, page):
    data, destinations, used = bytearray(raw), [], set()
    require(guard % 8 == 0, "unaligned pointer guard")
    for i, (offset, op, name) in enumerate(relocs):
        require(offset % 4 == 0 and 0 <= offset <= len(data) - 4 and offset not in used,
                "invalid or overlapping text relocation")
        used.add(offset)
        before, = struct.unpack_from("<I", raw, offset)
        if op in BRANCH:
            target = symbols[name][0]
            delta = target - (pc + offset)
            require(before == BRANCH[op] and delta % 4 == 0 and -(1 << 27) <= delta < 1 << 27,
                    "invalid direct branch")
            value = before | ((delta >> 2) & 0x3ffffff)
        elif op == ADRP:
            require(before == 0x90000002 and name == GUARD and i + 1 < len(relocs)
                    and relocs[i + 1] == (offset + 4, LOAD, GUARD), "invalid guard page")
            target = guard
            value = page(2, pc + offset, guard)
        elif op == LOAD:
            require(before == 0xf9400042 and name == GUARD and i
                    and relocs[i - 1] == (offset - 4, ADRP, GUARD), "invalid guard access")
            target = guard
            value = before | ((guard & 0xfff) << 7)
        else:
            raise ValueError("unsupported relocation " + op)
        destinations.append(dict(offset=offset, type=op, symbol=name, target=target))
        struct.pack_into("<I", data, offset, value)
    return bytes(data), destinations


def compare_object(lse, name, raw, table, symbols, guard, image):
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (1, 183),
            "wrong relocatable format")
    index, addr, offset, size = lse.elf.section(table, ".text", "PROGBITS")
    executable = re.findall(r"\[\s*\d+\]\s+(\S+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S*X", table)
    require(addr == 0 and offset + size <= len(raw) and executable == [".text"], "wrong executable extent")
    funcs = [row for row in map(str.split, table.splitlines()) if len(row) == 8 and row[3] == "FUNC"]
    require(sorted(row[7] for row in funcs) == sorted(FUNCTIONS[name]), "missing or unexpected function")
    if not funcs:
        require(not size and ".rela.text" not in table, "compatibility object contains code")
        return dict(bytes=0, functions=[], relocations=[], empty_text=True)
    addresses, definitions = set(), []
    for row in funcs:
        start, length, key = int(row[1], 16), int(row[2]), row[7]
        pc, actual = symbols[key]
        require(row[6] == str(index) and 0 < length == actual and start + length <= size, "crossed symbol range")
        definitions.append(dict(symbol=key, address=pc, bytes=length))
        addresses.add(pc - start)
    base = one(addresses)
    relocs = lse.elf.read_relocations(table, ".text")
    require(relocs == RELOCATIONS[name], "missing or changed shared text relocations")
    text, targets = relocate(raw[offset:offset+size], base, relocs, symbols, guard, lse.elf.page)
    require(text == lse.edge.file_bytes(image, 183, base, size), "relocated shared text differs")
    return dict(address=base, bytes=size, functions=definitions, relocations=targets, empty_text=False,
                sha256=hashlib.sha256(text).hexdigest())


def compare(out, directory, lse):
    tool = lse.checked(out["graph_replay"]["tools"]["readelf"])

    def run(label, *args):
        status = lse.jump.linux.command(out, directory, label, [tool, *args], directory, lse.jump.ENV)
        require(status["status"] == 0, label + " failed")
        return lse.checked(status["stdout"]).read_text()

    libc = lse.checked(out["libc"])
    dynamic = run("dynamic", "-WVrS", "--dyn-syms", libc)
    loader = run("loader", "-Wn", "--dyn-syms", lse.checked(out["loader"]))
    require(re.findall(r"Build ID: ([0-9a-f]+)", loader) == [out["loader_build_id"]], "wrong loader build ID")
    slot = out["guard_slot"] = guard_slot(dynamic, loader)
    _, address, _, length = lse.elf.section(dynamic, ".got", "PROGBITS")
    require(address <= slot and slot + 8 <= address + length, "outside GOT")
    debug = one(row["stdout"] for row in out["graph_replay"]["replay"]["commands"]
                if Path(row["stdout"]["path"]).name == "debug.stdout")
    table = lse.dep.debug_functions(lse.checked(debug).read_text())
    symbols = {}
    for pc, rows in table.items():
        for symbol, size in rows:
            symbols.setdefault(symbol, []).append((pc, size))
    unique = {k: rows[0] for k, rows in symbols.items() if len(rows) == 1}
    image = libc.read_bytes()
    for name in FUNCTIONS:
        try:
            obj = lse.checked(out["units"][name + ".os"]["object"])
            text = run(name + "-shared", "-WSrs", obj)
            out["shared_text"][name] = compare_object(lse, name, obj.read_bytes(), text, unique, slot, image)
        except Exception as exc:
            out["failures"].append(f"{name}: {type(exc).__name__}: {exc}")
