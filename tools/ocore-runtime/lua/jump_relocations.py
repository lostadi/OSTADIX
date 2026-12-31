"""Check the two original Lua jump transports in the reproduced ELF object.

All offsets are relative to .text before linking or relaxation. This profile
covers only the assembler encodings emitted for the inspected ldo.c frames.
It does not identify a linked provider or authorize a nonlocal transfer.
"""
from hashlib import sha256
from pathlib import Path
import struct


def require(test, reason):
    if not test:
        raise ValueError(reason)


# Little-endian object bytes for the argument setup and result capture checked
# separately in jump_frames.check_assembly. The saved pointer is at FP-80
# (restore FP-56), the longjmp value is one and the resumed result goes to FP-88.
# After _longjmp the original unreachable becomes UD2, BRK or C.UNIMP.
PROFILES = {
    "x86_64": dict(machine=62, flags=0, align=1, reloc=4, name="R_X86_64_PLT32", addend=-4,
                   entry="554889e5", ret="4889ec5dc3", widths={2: 4, 4: 4}, field=1, call="e800000000",
                   save="488945b0 488b45b0 4889c7", capture="4889c0 89c0 488945a8",
                   restore="488945c8 488b45c8 4889c7 48c7c001000000 89c0 89c0 4889c6", trap="0f0b"),
    "aarch64": dict(machine=183, flags=0, align=4, reloc=283, name="R_AARCH64_CALL26", addend=0,
                    entry="fd7bbfa9fd030091", ret="fd7bc1a8c0035fd6",
                    widths={275: 4, 277: 4, 283: 4}, field=0, call="00000094",
                    save="a9031bf8 a9035bf8 e00309aa", capture="e90300aa 297d40d3 a9831af8",
                    restore="a9831cf8 a9835cf8 e00309aa 290080d2 297d40d3 297d40d3 e10309aa", trap="000020d4"),
    "riscv64": dict(machine=243, flags=5, align=2, reloc=19, name="R_RISCV_CALL_PLT", addend=0,
                    entry="411106e422e00a84", ret="a260026441018280",
                    widths={19: 8, 23: 4, 24: 4}, field=0, call="97000000 e7800000",
                    save="233854fa 833204fb 1685", capture="aa82 8212 93d20202 233454fa",
                    restore="233454fc 833284fc 1685 8542 8212 93d20202 8212 93d20242 9685", trap="0000"),
}
CALLS = {"save": ("luaD_rawrunprotected", "_setjmp"), "restore": ("luaD_throw", "_longjmp")}


def name_at(data, offset):
    stop = data.find(b"\0", offset)
    require(0 <= offset <= stop, "invalid ELF string")
    return data[offset:stop].decode("ascii")


def inspect(arch, data, *, with_text=False):
    """Bind each undefined provider to one call, its containing function and its ABI transport."""
    require(arch in PROFILES and len(data) >= 64, "unsupported or truncated Lua object")
    p = PROFILES[arch]
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    _, _, _, _, _, _, table, _, _, _, _, _, count, strings = header
    require(header[:6] == (b"\x7fELF\x02\x01\x01" + bytes(9), 1, p["machine"], 1, 0, 0)
            and header[7:12] == (p["flags"], 64, 0, 0, 64) and 0 < strings < count
            and table >= 64 and table + 64 * count <= len(data), "wrong original ELF target, ABI or section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, table + i * 64) for i in range(count)]
    require(not any(sections[0]), "unexpected extended ELF section indices")
    spans = [(0, 64), (table, table + 64 * count)]
    for s in sections:
        require(s[3] == 0 and s[1] not in (8, 9) and s[4] + s[5] <= len(data),
                "unsupported or truncated Lua section")
        if s[5]:
            spans.append((s[4], s[4] + s[5]))
    spans.sort()
    require(all(x[1] <= y[0] for x, y in zip(spans, spans[1:])), "overlapping Lua ELF sections")

    def contents(index, kind, entry_size=0):
        require(0 < index < count, "invalid section link")
        s = sections[index]
        require(s[1] == kind and s[9] == entry_size and s[5] % (entry_size or 1) == 0,
                "wrong section type or entry size")
        return data[s[4]:s[4] + s[5]]

    names = contents(strings, 3)
    labels = [name_at(names, s[0]) for s in sections]
    require(len(set(labels)) == count and labels[strings] == ".strtab"
            and {".text", ".symtab", ".rela.text"} <= set(labels), "missing or ambiguous Lua sections")
    code, sym, rela = map(labels.index, (".text", ".symtab", ".rela.text"))
    alignment = sections[code][8]
    require(alignment >= p["align"] and alignment & (alignment - 1) == 0
            and sections[code][4] % alignment == 0 and sections[rela][2] == 0x40,
            "invalid text alignment or relocation flags")
    require(sections[code][2] == 6 and sections[sym][6] == strings
            and [i for i, s in enumerate(sections) if s[1] == 2] == [sym]
            and [i for i, s in enumerate(sections) if s[1] == 4 and s[7] == code] == [rela],
            "invalid text, symbol or relocation ownership")
    text = contents(code, 1)
    symbols = list(struct.iter_unpack("<IBBHQQ", contents(sym, 2, 24)))
    local_end = sections[sym][7]
    require(0 < local_end <= len(symbols) and not any(symbols[0]), "invalid ELF symbol partition")
    by_name, functions = {}, []
    wanted = {name for pair in CALLS.values() for name in pair}
    for i, (key, info, _, section, start, size) in enumerate(symbols):
        require((i < local_end) == (info >> 4 == 0), "wrong local symbol binding")
        if key:
            name = name_at(names, key)
            # Local mapping symbols ($d) and assembler labels (.L0) may repeat.
            if name in wanted:
                require(name not in by_name, "duplicate caller or jump symbol")
                by_name[name] = i
        if section == code and info & 15 == 2:
            require(size and start + size <= len(text) and start % p["align"] == size % p["align"] == 0,
                    "invalid function bounds or alignment")
            functions.append((start, start + size))
    functions.sort()
    require(all(a[1] <= b[0] for a, b in zip(functions, functions[1:])), "overlapping function symbols")

    # No other relocation may rewrite the argument setup, call or landing site.
    relocations = []
    for i, s in enumerate(sections):
        if s[1] != 4:
            continue
        require(s[6] == sym and 0 < s[7] < count, "wrong relocation symbol or target section")
        for offset, info, addend in struct.iter_unpack("<QQq", contents(i, 4, 24)):
            owner, kind = info >> 32, info & 0xffffffff
            require(0 < owner < len(symbols), "invalid relocation symbol index")
            if i == rela:
                width = p["widths"].get(kind)
                require(width and offset + width <= len(text) and offset % p["align"] == 0,
                        "unsupported, misaligned or out-of-range text relocation")
                relocations.append((offset, offset + width, owner, kind, addend))
            else:
                require(owner not in (by_name.get("_setjmp"), by_name.get("_longjmp")),
                        "unexpected jump reference outside text")
    result = dict(machine=p["machine"], flags=p["flags"], text_sha256=sha256(text).hexdigest(),
                  scope="Unlinked .text windows. Provider binding and live continuation remain unverified.",
                  instruction_boundaries_verified=False,
                  provider_qualified=False, library_exposure_admitted=False)
    for role, (caller, callee) in CALLS.items():
        require(caller in by_name and callee in by_name, "missing Lua caller or jump symbol")
        owner = by_name[callee]
        require(symbols[owner][1:] == (16, 0, 0, 0, 0), "expected undefined global jump provider")
        _, info, visibility, section, start, size = symbols[by_name[caller]]
        require((info, visibility, section) == (18, 2, code), "expected a hidden global Lua function")
        # This emitter aligns successive functions to four bytes. In particular,
        # the trap after _longjmp is not the end of luaD_throw.
        successor = min((lo for lo, _ in functions if lo > start), default=len(text))
        require(successor == ((start + size + 3) & ~3), "unexpected Lua function extent or padding")
        # Anchor the linear decode to the actual frame setup and end, so
        # shifting a symbol by one complete instruction cannot omit the prologue.
        require(text.startswith(bytes.fromhex(p["entry"]), start, start + size)
                and text.endswith(bytes.fromhex(p["ret" if role == "save" else "trap"]), start, start + size),
                "unexpected Lua caller entry or end")
        sites = [row for row in relocations if row[2] == owner]
        require(len(sites) == 1, "expected exactly one relocation for " + callee)
        offset, _, _, kind, addend = sites[0]
        require((kind, addend) == (p["reloc"], p["addend"]), "wrong jump relocation type or addend")
        prefix, call, after = (bytes.fromhex(p[key]) for key in
                               (role, "call", "capture" if role == "save" else "trap"))
        pc = offset - p["field"]
        lo, resume = pc - len(prefix), pc + len(call)
        hi = resume + len(after)
        require(start <= lo and hi <= start + size and pc % p["align"] == 0
                and text[lo:hi] == prefix + call + after, "wrong jump caller, call bytes or ABI transport")
        require([row for row in relocations if row[0] < hi and start < row[1]] == sites,
                "another relocation overlaps the path from function entry through jump transport")
        result[role] = dict(caller=caller, function_start=start, function_end=start + size, symbol=callee,
                            symbol_index=owner, relocation=p["name"], relocation_offset=offset, addend=addend,
                            transport_start=lo, call_start=pc, call_end=resume, transport_end=hi,
                            landing="result_capture" if role == "save" else "trap")
    return (result, text) if with_text else result


# The call windows above must decode into these instruction widths when
# decoding starts at the function symbol, not at a candidate call byte.
WIDTHS = {
    "x86_64": {"save": [4, 4, 3, 5, 3, 2, 4], "restore": [4, 4, 3, 7, 2, 2, 3, 5, 2]},
    "aarch64": {"save": [4] * 7, "restore": [4] * 9},
    "riscv64": {"save": [4, 4, 2, 4, 4, 2, 2, 4, 4], "restore": [4, 4, 2, 2, 2, 4, 2, 4, 2, 4, 4, 2]},
}
OPCODES = {"x86_64": ["callq"], "aarch64": ["bl"], "riscv64": ["auipc", "jalr"]}


def boundaries(arch, calls, decoded):
    """Check the retained linear decode. Never load a library while reading a report."""
    require(set(decoded) == set(CALLS), "missing or extra decoded Lua function")
    for role, lines in decoded.items():
        site = calls[role]
        pc = site["function_start"]
        widths, ops, starts = [], [], set()
        for address, length, instruction in lines:
            require(type(address) is type(length) is int and address == pc
                    and 0 < length <= (15 if arch == "x86_64" else 4) and length % PROFILES[arch]["align"] == 0
                    and isinstance(instruction, str) and instruction.strip(), "malformed instruction boundary")
            starts.add(pc)
            if site["transport_start"] <= pc < site["transport_end"]:
                widths.append(length)
            if site["call_start"] <= pc < site["call_end"]:
                ops.append(instruction.split()[0])
            pc += length
        starts.add(pc)
        require(pc == site["function_end"] and widths == WIDTHS[arch][role] and ops == OPCODES[arch]
                and all(site[k] in starts for k in ("transport_start", "call_start", "call_end", "transport_end")),
                "linear decode does not preserve the Lua call boundaries")
        site["function_instructions"] = len(lines)
    calls["instruction_boundaries_verified"] = True
    return calls


def decode(arch, text, calls, library):
    """Trusted child process only. Disassemble immutable caller bytes without executing them."""
    import ctypes as c
    dll = c.CDLL(str(library))

    def llvm(name, result, *arguments):
        function = getattr(dll, "LLVM" + name)
        function.argtypes, function.restype = arguments, result
        return function

    target = {"x86_64": "X86", "aarch64": "AArch64", "riscv64": "RISCV"}[arch]
    for part in ("TargetInfo", "Target", "TargetMC", "AsmPrinter", "Disassembler"):
        llvm("Initialize" + target + part, None)()
    ptr, string, u64, size = c.c_void_p, c.c_char_p, c.c_uint64, c.c_size_t
    create = llvm("CreateDisasmCPUFeatures", ptr, string, string, string, ptr, c.c_int, ptr, ptr)
    instruction = llvm("DisasmInstruction", size, ptr, ptr, u64, u64, ptr, size)
    dispose = llvm("DisasmDispose", None, ptr)
    features = b"+m,+a,+f,+d,+c" if arch == "riscv64" else b""
    context = create((arch + "-unknown-linux-gnu").encode(), b"", features, None, 0, None, None)
    require(context, "LLVM disassembler unavailable for " + arch)
    try:
        data = c.create_string_buffer(text)
        result = {}
        for role in CALLS:
            site = calls[role]
            pc, end = site["function_start"], site["function_end"]
            require(0 <= pc < end <= len(text), "invalid function extent")
            result[role] = []
            while pc < end:
                buffer = c.create_string_buffer(2048)
                length = instruction(context, c.byref(data, pc), end - pc, pc, buffer, len(buffer))
                require(0 < length <= end - pc, f"LLVM failed to decode {site['caller']} at {pc:#x}")
                result[role].append([pc, length, buffer.value.decode("ascii").strip()])
                pc += length
        return result
    finally:
        dispose(context)


def main():
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Trusted LLVM worker for jump_frames.py only")
    parser.add_argument("--decode-trusted", required=True, choices=PROFILES)
    parser.add_argument("library", type=Path)
    parser.add_argument("library_sha256")
    parser.add_argument("object", type=Path)
    parser.add_argument("object_sha256")
    args = parser.parse_args()

    def check_library():
        path = args.library
        require(path.resolve(strict=True) == path and path.is_file(), "expected canonical LLVM library")
        digest = sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        require(digest.hexdigest() == args.library_sha256, "LLVM library digest differs")

    raw = args.object.read_bytes()
    require(sha256(raw).hexdigest() == args.object_sha256, "original Lua object digest differs")
    arch = args.decode_trusted
    calls, text = inspect(arch, raw, with_text=True)
    check_library()
    decoded = decode(arch, text, calls, args.library)
    check_library()
    print(json.dumps(dict(arch=arch, library_sha256=args.library_sha256,
                          object_sha256=args.object_sha256, instructions=decoded)))


if __name__ == "__main__":
    main()
