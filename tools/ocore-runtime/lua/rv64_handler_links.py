"""Inspect local RV64 Lua jump edges in the unstripped LLD --no-relax PIE.

Use with the separately checked Lua, GNU and C input objects. The two Lua
callers have reference and diagnostic sites. Inert cleanup and mask hooks
remain test-only. This module neither executes nor admits a provider.
"""
import hashlib
import importlib.util
from pathlib import Path
import struct


PARSER = Path(__file__).resolve().parents[1] / "c-compiler/check_atexit_handle.py"
SPEC = importlib.util.spec_from_file_location("check_atexit_handle", PARSER)
elf64 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(elf64)
require, records = elf64.tables.require, elf64.tables.records

MASK = "__GI___sigprocmask"
CLEANUP = "__GI___pthread_cleanup_upto"
DESTINATION = "lua_test_jump_target"
MEMORY = ("__GI_memmove", "__GI_memset", "__GI_memcpy")
ALIASES = ("longjmp", "siglongjmp", "__libc_longjmp", "__libc_siglongjmp")

# Offsets within the functions, before the 8-byte AUIPC/JALR pairs.
# The hashes cover all other bytes, including compressed local branches,
# with just the independently checked external calls replaced by zeroes.
C_PROFILES = {
    "gcc": (
        (66, 38, "dabff40623cdc266f1bb6bd1934bc6bba8b64d97a86279c017a7dd68d8c27e41"),
        (64, 16, 54, 38, "3097dfd43313600a8e4a7fadc72154957fef952f26c781d3fa0003eb9f8b8553"),
        (20, 12, "2555efe56fc2812d8922eeff442b00a0f888da40967be85c963990f8a2fac21d")),
    "clang": (
        (54, 22, "ac2951cd2a3d0be28dd9cff736db03a8ae505d2af9434fbc80b134e449b7302d"),
        (62, 16, 38, 54, "d0e2839616a15b83ecfa56fc178d341c68f6e794bef225ae8bb392070d2cba91"),
        (24, 16, "bc32df40b54e968a4e9ebbc10032f44445d86051733ef878fde68503de93a9b6")),
    "owned": (
        (336, 194, "1eab941cc12ebc47f577b4514e83a4eb9d0e8064a931b0131c617be2c72a3801"),
        (324, 96, 238, 314, "4e219435718fce35881c90dc6c94c6c1e30ec041e928088a6c97a664a18591f2"),
        (24, 16, "bc32df40b54e968a4e9ebbc10032f44445d86051733ef878fde68503de93a9b6")),
}
LUA_SITES = {
    (78, 112): ("reference", 36, 62),
    (392, 742): ("diagnostic", 206, 220),
}
# Checked bytes immediately before and after each call in original ldo.c.
LUA_WINDOWS = {
    "reference": (("2cec2ae02800", "01e52285ca858299"), ("2300b51621058545", "aa8503b68459")),
    "diagnostic": (("233854fa833204fb1685", "aa82821293d20202233454fa"),
                   ("233454fc833284fc16858542821293d20202821293d202429685", "0000")),
}
# GNU setjmp.S after ALIGN processing, with the final JAL x0 zeroed.
SAVE = "47f9a3810d6a37474e4d06648b7db7a77df9ca9631fa9b184c01f1f5d336722b"
RESTORE = "673e894fda953182d8a9fac824bb0b8f32cd33e140096e5c48a3bcdbb9bb27f4"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def paired_target(body, offset, pc, tail=False):
    """Require AUIPC ra + JALR ra, or AUIPC t1 + JALR x0 for the cleanup tail call."""
    require(0 <= offset <= len(body) - 8 and offset % 2 == 0, "wrong RV64 call extent")
    hi, lo = struct.unpack_from("<ii", body, offset)
    require((hi & 0xfff, lo & 0xfffff) == ((0x317, 0x30067) if tail else (0x97, 0x80e7)),
            "changed RV64 call registers or instruction")
    delta = (hi & -4096) + (lo >> 20)
    require(delta % 2 == 0, "unexpected odd JALR displacement")
    return pc + delta


def jump_target(word, pc):
    require(word & 0xfff == 0x6f, "expected JAL x0")
    return pc + ((word >> 20) & 0x7fe | (word >> 9) & 0x800 | word & 0xff000) - ((word >> 31) << 20)


def dynamic(elf, rows, names):
    """Cross-check the loader's two relocation tables against ELF sections and readelf."""
    require([s[1] for s in elf.segments if s[0] == 0x6474e551] == [6], "wrong stack permissions")
    interp, = [elf.raw[s[2]:s[2]+s[5]] for s in elf.segments if s[0] == 3]
    require(interp == b"/lib/ld-linux-riscv64-lp64d.so.1\0", "wrong RV64 interpreter")
    segment, = [p for p in elf.segments if p[0] == 2]
    _, _, off, addr, _, size, _, _ = segment
    section = elf.sections[elf.index[".dynamic"]]
    require(section[3:6] == (addr, off, size)
            and elf.mapped(addr, size, 4) == off, "wrong PT_DYNAMIC mapping")
    entries = records(elf.data(elf.index[".dynamic"], 6, 16), "qQ")
    tags = {t: v for t, v in entries if t != 1}
    strings = elf.data(elf.index[".dynstr"], 3)
    deps = [elf64.tables.string(strings, v).decode() for t, v in entries if t == 1]
    require(deps == ["libm.so.6", "libc.so.6"] and entries[-1] == (0, 0)
            and len(tags) == len(entries) - 2 and tags[9] == tags[11] == 24 and tags[20] == 7
            and tags[0x6ffffffb] == 0x08000000
            and set(tags) == {0, 2, 3, 5, 6, 7, 8, 9, 11, 10, 20, 21, 23, 25, 26, 27, 28, 32, 33,
                              0x6ffffef5, 0x6ffffff0, 0x6ffffff9, 0x6ffffffb, 0x6ffffffe, 0x6fffffff},
            "unexpected dynamic profile")
    for key, address, length in ((".dynsym", 6, None), (".dynstr", 5, 10),
                                 (".rela.dyn", 7, 8), (".rela.plt", 23, 2)):
        section = elf.sections[elf.index[key]]
        require(section[3] == tags[address] and elf.mapped(section[3], section[5], 4) == section[4]
                and (length is None or section[5] == tags[length]), "changed mapping for " + key)
    require({name for name, i in elf.index.items() if elf.sections[i][1] in (4, 9, 19)}
            == {".rela.dyn", ".rela.plt"}, "unexpected relocation section")
    require(elf.sections[elf.index[".dynsym"]][6] == elf.index[".dynstr"], "wrong dynamic strings")
    symbols = elf.table(".dynsym", 11)
    require(all(s[0].split("@")[0] not in names for s in symbols), "dynamic jump symbol")
    headers = [r for r in rows if r[:2] == ["Symbol", "table"]]
    require(headers == [["Symbol", "table", repr(key), "contains", str(len(table)), "entries:"]
                        for key, table in ((".dynsym", symbols), (".symtab", elf.symbols))],
            "changed readelf tables")
    for name in MEMORY:
        for table in (symbols, elf.symbols):
            require([s[1:] for s in table if s[0] == name] == [(16, 0, 0, 0, 0)],
                    "expected declaration only for " + name)
    require(0 < tags[0x6ffffff9] <= tags[8] // 24, "wrong dynamic RELATIVE count")
    seen = []
    for key in (".rela.dyn", ".rela.plt"):
        i = elf.index[key]
        require(elf.sections[i][6] == elf.index[".dynsym"], "wrong relocation symbol table")
        for n, (at, info, addend) in enumerate(records(elf.data(i, 4, 24), "QQq")):
            elf.mapped(at, 8, 2)  # Every dynamic write must land in a writable segment.
            index = info >> 32
            expected = 5 if key == ".rela.plt" else (3 if n < tags[0x6ffffff9] else 2)
            require(info & 0xffffffff == expected and (index == 0) == (expected == 3)
                    and symbols[index][0] not in MEMORY and (expected == 3 or addend == 0),
                    "unexpected dynamic relocation")
            relocation = {2: "R_RISCV_64", 3: "R_RISCV_RELATIVE", 5: "R_RISCV_JUMP_SLOT"}[expected]
            seen.append((at, info, relocation, symbols[index][0], addend))
    listing = []
    for r in rows:
        if len(r) < 3 or not r[2].startswith("R_RISCV_"):
            continue
        if r[2] == "R_RISCV_RELATIVE":
            require(len(r) == 4, "expected a RELATIVE addend")
            target, value = "", int(r[3], 16)
        else:
            require(len(r) == 7 and int(r[3], 16) == 0 and r[5:] == ["+", "0"], "wrong readelf target")
            target, value = r[4].split("@")[0], 0
        listing.append((int(r[0], 16), int(r[1], 16), r[2], target, value))
    require(seen == listing, "readelf relocation mismatch")
    return dict(interpreter=interp[:-1].decode(), needed=deps, relocations=len(seen),
                unreferenced_declarations=list(MEMORY))


def local_functions(elf, rows, sizes, hidden):
    labels = {}
    text = elf.index[".text"]
    for name, size in sizes.items():
        index, info, other, section, addr, length = elf.symbol(name)
        require((info, other, section, length) == (2, 2 if name in hidden else 0, text, size)
                and addr % 2 == 0 and index < elf.sections[elf.index[".symtab"]][7],
                "wrong local function " + name)
        elf.at(addr, size, ".text", 5)
        expected = [str(index)+":", f"{addr:016x}", str(size), "FUNC", "LOCAL",
                    "HIDDEN" if other else "DEFAULT", str(text), name]
        require([r for r in rows if len(r) >= 8 and r[7].split("@")[0] == name] == [expected],
                "readelf symbol mismatch for " + name)
        labels[name] = addr
    start = labels["_setjmp"]
    require([labels[s] - start for s in ("__GI__setjmp", "setjmp", "__sigsetjmp", "__GI___sigsetjmp")]
            == [0, 4, 8, 8] and labels["__longjmp"] == start + 108
            and all(labels[n] == labels["_longjmp"] for n in ALIASES), "changed GNU aliases or layout")
    intervals = sorted({(addr, addr+sizes[name]) for name, addr in labels.items()})
    require(len(intervals) == len(sizes)-6 and all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])),
            "overlapping functions")
    for name, info, _, section, at, size in elf.symbols:
        if info & 15 == 2 and section == text and size and name not in labels:
            require(all(at + size <= lo or at >= hi for lo, hi in intervals), "overlapping local caller")
    return labels



def inspect(elf, listing, origin):
    require(elf.raw[:16] == b"\x7fELF\x02\x01\x01" + bytes(9), "wrong ELF ident")
    sig, restore, unwind = C_PROFILES[origin]
    sizes = {"_setjmp": 4, "__GI__setjmp": 4, "setjmp": 2, "__sigsetjmp": 100, "__GI___sigsetjmp": 100,
             "__longjmp": 104, "__sigjmp_save": sig[0], "_longjmp": restore[0], "_longjmp_unwind": unwind[0],
             CLEANUP: 86, DESTINATION: 168, MASK: 16, "__stack_chk_fail_local": 16, **dict.fromkeys(ALIASES, restore[0])}
    hidden = {"__longjmp", "__libc_longjmp", "__libc_siglongjmp", "__stack_chk_fail_local"}
    if origin != "gcc":
        hidden.update((CLEANUP, MASK))
    callers = ("luaD_rawrunprotected", "luaD_throw")
    widths = tuple(elf.symbol(n)[5] for n in callers)
    require(widths in LUA_SITES, "unknown Lua caller profile")
    route, save_site, restore_site = LUA_SITES[widths]
    sizes.update(zip(callers, widths))
    hidden.update(callers)
    rows = [line.split() for line in listing.splitlines()]
    loader = dynamic(elf, rows, sizes)
    labels = local_functions(elf, rows, sizes, hidden)
    calls = []
    bodies = {}

    def check_body(name, sites, expected=None):
        body = bytearray(elf.at(labels[name], sizes[name], ".text", 5))
        for offset, target in sites:
            pc = labels[name] + offset
            tail = target == CLEANUP
            require(paired_target(body, offset, pc, tail) == labels[target], f"wrong {name} to {target}")
            calls.append(dict(caller=name, pc=pc, target=target, tail=tail))
            body[offset:offset+8] = bytes(8)
        if expected:
            require(digest(body) == expected, "changed linked body " + name)
            bodies[name] = expected

    for caller, offset, target, (left, right) in zip(
            callers, (save_site, restore_site), ("_setjmp", "_longjmp"), LUA_WINDOWS[route]):
        code = elf.at(labels[caller], sizes[caller], ".text", 5)
        require(code[:offset].endswith(bytes.fromhex(left)) and code[offset+8:].startswith(bytes.fromhex(right)),
                "changed Lua call window")
        check_body(caller, [(offset, target)])
    save = elf.at(labels["_setjmp"], 108, ".text", 5)
    require(digest(save[:-4]+bytes(4)) == SAVE and save[:8] == bytes.fromhex("814519a085450100"),
            "changed GNU save entries")
    pc = labels["__sigsetjmp"] + 96
    require(jump_target(int.from_bytes(save[-4:], "little"), pc) == labels["__sigjmp_save"],
            "wrong GNU tail jump")
    calls.append(dict(caller="__sigsetjmp", pc=pc, target="__sigjmp_save", tail=True))
    bodies["_setjmp"] = SAVE
    check_body("__sigjmp_save", [(sig[1], MASK)], sig[-1])
    check_body("_longjmp", [(restore[1], "_longjmp_unwind"), (restore[2], MASK),
                            (restore[3], "__longjmp")], restore[-1])
    check_body("_longjmp_unwind", [(unwind[1], CLEANUP)], unwind[-1])
    check_body(CLEANUP, [(20, DESTINATION)])
    check_body("__longjmp", [], RESTORE)
    return dict(origin=origin, lua_caller=route, local_addresses=labels, loader=loader,
                checked_calls=calls, linked_body_sha256_with_calls_zeroed=bodies)


def verify(path, readelf_text, origin):
    """Require GNU readelf -W -s -r for this image and the matching C origin."""
    require(isinstance(origin, str) and origin in C_PROFILES, "unknown jump origin")
    require(isinstance(readelf_text, str), "expected GNU readelf text")
    try:
        return inspect(elf64.Elf(Path(path).read_bytes(), 243, 3), readelf_text, origin)
    except (KeyError, IndexError, OSError, TypeError, struct.error, StopIteration) as exc:
        raise ValueError("invalid linked RV64 image") from exc
