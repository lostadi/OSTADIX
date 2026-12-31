"""AArch64 relocation replay for selected original LSE members only."""
import hashlib
from pathlib import Path
import re
import struct

FLAG = "__aarch64_have_lse_atomics"
INIT = "init_have_lse_atomics"
PAGE = "R_AARCH64_ADR_PREL_PG_HI21"
BYTE = "R_AARCH64_LDST8_ABS_LO12_NC"


def require(value, message):
    if not value:
        raise ValueError(message)


def one(rows):
    value, = rows
    return value


def page(rd, pc, target):
    delta = (target >> 12) - (pc >> 12)
    require(-(1 << 20) <= delta < 1 << 20, "out-of-range ADRP")
    return 0x90000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7ffff) << 5) | rd


def relocate(data, relocations, pc, flag, plt=None):
    """Apply exactly the observed AArch64 RELA entries. No relaxation or inference."""
    raw = bytearray(data)
    is_init = plt is not None
    rd, adrp, mem = (1, 20, 28) if is_init else (16, 4, 8)
    symbol = ".bss" if is_init else FLAG
    expected = [(adrp, PAGE, symbol), (mem, BYTE, symbol)]
    if is_init:
        expected.insert(0, (12, "R_AARCH64_CALL26", "__getauxval"))
    require(relocations == expected, "unexpected text relocations")

    def replace(offset, prior, new):
        require(struct.unpack_from("<I", raw, offset)[0] == prior, "unexpected unrelocated instruction")
        struct.pack_into("<I", raw, offset, new)

    if is_init:
        delta = plt - (pc + 12)
        require(delta % 4 == 0 and -(1 << 27) <= delta < 1 << 27, "out-of-range CALL26")
        replace(12, 0x94000000, 0x94000000 | ((delta // 4) & 0x3ffffff))
    replace(adrp, 0x90000000 | rd, page(rd, pc + adrp, flag))
    base = 0x39000020 if is_init else 0x39400210
    replace(mem, base, base | ((flag & 0xfff) << 10))
    return bytes(raw)


def check_plt(raw, pc, slot):
    require(slot % 8 == 0 and struct.unpack("<4I", raw) ==
            (page(16, pc, slot), 0xf9400211 | ((slot & 4095) << 7),
             0x91000210 | ((slot & 4095) << 10), 0xd61f0220), "wrong __getauxval PLT slot")


def read_relocations(table, section):
    prefix = "Relocation section '.rela" + section + "'"
    lines = one(row for row in table.split("\n\n") if row.startswith(prefix)).splitlines()
    result = []
    for line in lines[2:]:
        f = line.split()
        require(len(f) == 7 and int(f[3], 16) == 0 and f[5:] == ["+", "0"], "nonzero RELA value or addend")
        result.append((int(f[0], 16), f[2], f[4]))
    return result


def symbol(table, name, kind):
    row = one(f for f in map(str.split, table.splitlines())
              if len(f) == 8 and f[3] == kind and f[7] == name and f[6].isdigit())
    return int(row[1], 16), int(row[2]), int(row[6])


def section(table, name, kind):
    index, va, offset, size = one(re.findall(
        r"\[\s*(\d+)\]\s+" + re.escape(name) + r"\s+" + kind +
        r"\s+([a-f0-9]+)\s+([a-f0-9]+)\s+([a-f0-9]+)\s", table))
    return int(index), int(va, 16), int(offset, 16), int(size, 16)


def member_body(name, data, table):
    key = ".text.startup" if name == INIT else ".text"
    idx, start, offset, size = section(table, key, "PROGBITS")
    require(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (1, 183)
            and start == 0 and size > 0 and offset + size <= len(data)
            and symbol(table, name, "FUNC") == (0, size, idx), "wrong member extent")
    if name == INIT:
        bss, _, _, length = section(table, ".bss", "NOBITS")
        require(length == 1 and symbol(table, FLAG, "OBJECT") == (0, 1, bss), "wrong original flag")
        require(read_relocations(table, ".init_array.00090") == [(0, "R_AARCH64_ABS64", key)]
                and section(table, ".init_array.00090", "INIT_ARRAY")[3] == 8, "wrong initializer priority")
    return data[offset:offset+size], read_relocations(table, key)


def dynamic_slot(table, first, init):
    rows = [line.split() for line in table.splitlines() if re.match(r"^\s*[0-9a-f]+\s+[0-9a-f]+\s+R_", line)]
    flag = one(f for f in rows if int(f[0], 16) == first)
    require(len(flag) == 4 and int(flag[1], 16) == 0x403 and flag[2] == "R_AARCH64_RELATIVE"
            and int(flag[3], 16) == init, "invalid first initializer relocation")
    name = "__getauxval@@GLIBC_2.17"
    row = one(f for f in rows if len(f) == 7 and f[2] == "R_AARCH64_JUMP_SLOT" and f[4] == name)
    slot, info = int(row[0], 16), int(row[1], 16)
    require(sum(int(f[0], 16) == slot for f in rows) == 1 and info & 0xffffffff == 0x402 and info >> 32 > 0
            and row[5:] == ["+", "0"], "conflicting or invalid jump slot")
    symbol_row = one(f for f in map(str.split, table.splitlines()) if len(f) == 8 and f[7] == name)
    require(symbol_row[0] == str(info >> 32) + ":" and symbol_row[1] == row[3]
            and symbol_row[3:6] == ["FUNC", "GLOBAL", "DEFAULT"] and symbol_row[6].isdigit(),
            "jump slot symbol mismatch")
    return slot


def match(out, directory, lane, root, dep):
    tools = out["graph_replay"]["tools"]
    checked, jump = dep.checked, dep.jump
    binary = checked(root["libc"])
    data = binary.read_bytes()
    debug = checked(one(row["stdout"] for row in out["graph_replay"]["replay"]["commands"]
                        if Path(row["stdout"]["path"]).name == "debug.stdout")).read_text()

    def run(label, tool, *argv):
        command = jump.linux.command(out, directory, label, [checked(tools[tool]), *argv], directory, jump.ENV)
        require(command["status"] == 0, "reader failed: " + label)
        return checked(command["stdout"]).read_text()

    def code(pc, n):
        return dep.edge.file_bytes(data, 183, pc, n)

    dynamic = run("dynamic", "readelf", "-WdrS", "--dyn-syms", binary)
    flag, length, index = symbol(debug, FLAG, "OBJECT")
    bss, va, _, size = section(dynamic, ".bss", "NOBITS")
    require(index == bss and length == 1 and va <= flag < va + size, "invalid linked LSE selector")
    init, _, _ = symbol(debug, INIT, "FUNC")
    _, first, _, length = section(dynamic, ".init_array", "INIT_ARRAY")
    slot = dynamic_slot(dynamic, first, init)
    plt_text = run("plt", "objdump", "--no-debuginfod", "--debug-file-directory=/dev/null",
                   "-d", "-j", ".plt", binary)
    plt = int(one(re.findall(r"^([0-9a-f]+) <__getauxval@plt>:$", plt_text, re.M)), 16)
    check_plt(code(plt, 16), plt, slot)
    require(int(one(re.findall(r"\(INIT_ARRAY\)\s+(0x[0-9a-f]+)", dynamic)), 16) == first
            and int(one(re.findall(r"\(INIT_ARRAYSZ\)\s+(\d+)", dynamic))) == length >= 8,
            "unbound first initialization slot")
    out.update(flag_address=flag, first_init_slot=first, getauxval_plt=plt, getauxval_jump_slot=slot)
    gaps = [body for body in lane["bodies"] if "source_gap" in body]
    selected = {one(body["aliases"]): body for body in gaps}
    require(len(selected) == len(gaps) == 4 and INIT not in selected, "unexpected AArch64 source gaps")
    objects = {checked(row["stripped"]): row for row in out["members"].values()}
    table = run("members-elf", "readelf", "-WSrs", *objects)
    records = {}
    for part in re.split(r"^File: ", table, flags=re.M)[1:]:
        filename, payload = part.split("\n", 1)
        path = Path(filename)
        require(path in objects and path not in records, "unexpected or duplicate member")
        records[path] = payload
    require(records.keys() == objects.keys(), "unread archive members")
    for name in [*selected, INIT]:
        try:
            pc, n, _ = symbol(debug, name, "FUNC")
            linked = code(pc, n)
            key = ".text.startup" if name == INIT else ".text"
            if name != INIT:
                body = selected[name]
                require((pc, n) == (body["address"], body["bytes"])
                        and hashlib.sha256(linked).hexdigest() == body["sha256"], "changed provider extent")
            member = one(path for path, text in records.items()
                         if any(len(row) == 8 and row[3] == "FUNC" and row[7] == name and row[6].isdigit()
                                for row in map(str.split, text.splitlines())))
            raw, entries = member_body(name, member.read_bytes(), records[member])
            actual = relocate(raw, entries, pc, flag, plt if name == INIT else None)
            require(actual == linked, "relocated text differs from hosted libc")
            out["bindings"][name] = dict(member=member.name, section=key, relocations=entries,
                                         address=pc, bytes=n, sha256=hashlib.sha256(linked).hexdigest())
        except Exception as exc:
            out["failures"].append(f"{name}: {type(exc).__name__}: {exc}")
    checked(root["libc"])
