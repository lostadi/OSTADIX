"""Check selected RIP-relative operands against a full GNU assembly listing and ELF64 object."""
from bisect import bisect_right
from collections import Counter
import re
import struct


def require(test, why):
    if not test:
        raise ValueError(why)


def span(data, start, length):
    require(0 <= start <= len(data) and 0 <= length <= len(data) - start, "truncated object")
    return data[start:start + length]


def string(table, offset):
    end = table.find(b"\0", offset)
    require(0 <= offset <= end, "invalid ELF string")
    return table[offset:end]


def records(data, fmt):
    row = struct.Struct("<" + fmt)
    require(len(data) % row.size == 0, "partial ELF record")
    return list(row.iter_unpack(data))


def tables(data):
    header, = records(span(data, 0, 64), "16sHHIQQQIHHHHHH")
    require(header[0] == b"\x7fELF\x02\x01\x01" + bytes(9) and header[1:4] == (1, 62, 1)
            and header[4:6] == (0, 0) and header[7:12] == (0, 64, 0, 0, 64)
            and 0 < header[13] < header[12], "expected a little-endian x86-64 relocatable object")
    sections = records(span(data, header[6], 64 * header[12]), "IIQQQQIIQQ")
    ranges = [(0, 64), (header[6], header[6] + 64 * len(sections))]
    for s in sections:
        require(s[3] == 0, "unexpected address in relocatable section")
        if s[1] != 8 and s[5]:
            require(s[4] + s[5] <= len(data), "section exceeds object")
            ranges.append((s[4], s[4] + s[5]))
    ranges.sort()
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "overlapping ELF sections")

    def contents(index, kind, entry_size):
        require(0 < index < len(sections), "invalid section index")
        s = sections[index]
        require(s[1] == kind and s[9] == entry_size, "wrong ELF section type or record size")
        return span(data, s[4], s[5])

    names = contents(header[13], 3, 0)
    labels = [string(names, s[0]) for s in sections]
    require(labels.count(b".text") == labels.count(b".symtab") == 1, "missing or ambiguous text or symbols")
    code, sym = labels.index(b".text"), labels.index(b".symtab")
    require(sections[code][2] == 6, "wrong text flags")
    text = contents(code, 1, 0)
    strings = contents(sections[sym][6], 3, 0)
    symbols = records(contents(sym, 2, 24), "IBBHQQ")
    first_global = sections[sym][7]
    require(0 < first_global <= len(symbols) and not any(symbols[0]), "invalid symbol table")
    by_name = {}
    for i, (name, info, other, section, value, size) in enumerate(symbols):
        require((i < first_global) == (info >> 4 == 0), "wrong local symbol partition")
        if info & 15 == 3:
            require(info == 3 and name == other == size == value == 0 and 0 < section < len(sections),
                    "invalid section symbol")
        if name:
            key = string(strings, name)
            require(key not in by_name, "duplicate ELF symbol")
            by_name[key] = i
    relocs = {}
    for i, s in enumerate(sections):
        if s[1] not in (4, 9) or s[7] != code:
            continue
        require(s[6] == sym and labels[i] == b".rela.text" and labels.count(b".rela.text") == 1,
                "unexpected text relocations")
        for offset, info, addend in records(contents(i, 4, 24), "QQq"):
            require(info & 0xffffffff in (2, 9, 23) and offset + 4 <= len(text)
                    and not any(pos in relocs for pos in range(offset - 3, offset + 4))
                    and 0 < info >> 32 < len(symbols),
                    "invalid text relocation")
            relocs[offset] = (info >> 32, info & 0xffffffff, addend)
    return text, code, symbols, by_name, relocs, sections, labels


def check_symbol(symbol, sections, labels, got):
    _, info, other, section, value, size = symbol
    require(other == 0, "unexpected symbol visibility")
    if got or section == 0:
        require(info == 16 and section == value == size == 0, "invalid external reference")
    elif section == 0xfff2:
        require(info == 17 and size and value and value & (value - 1) == 0, "invalid common reference")
    else:
        require(0 < section < len(sections), "invalid section")
        s = sections[section]
        require(value + size <= s[5], "selected definition exceeds section")
        if labels[section] == b".text":
            require(info in (0, 2, 18) and not size, "unexpected text definition")
        else:
            require(info in (0, 1, 17) and (labels[section], s[1], s[2]) in (
                    (b".data", 1, 3), (b".bss", 8, 3)), "unexpected data definition")


REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


def bindings(source, references, listing, obj):
    text, code, symbols, names, relocs, sections, labels = tables(obj)
    return match_listing(source, references, listing, text, code, symbols, names, relocs, sections, labels)


def match_listing(source, references, listing, text, code, symbols, names, relocs, sections, labels):
    offsets = [m.start() for m in re.finditer(b"\n", source)]
    lines = listing.split(b"\n")
    last = 0
    for ref in references:
        line = 1 + bisect_right(offsets, ref["start"])
        source_line = source[offsets[line - 2] + 1 if line > 1 else 0:offsets[line - 1] if line <= len(offsets) else len(source)]
        require(source_line.strip() == source[ref["start"]:ref["end"]], "expected one instruction per selected line")
        prefix, sep, body = lines[line - 1].partition(b"\t")
        num, address, *octets = prefix.split()
        require(sep and num.isdigit() and int(num) == line and re.fullmatch(rb"[a-fA-F0-9]+", address)
                and body.strip()
                == re.sub(rb",[ \t]+", b",", source_line.strip()), "listing differs from selected source line")
        start = int(address, 16)
        raw = span(text, start, 7)
        require(start >= last and raw == bytes.fromhex(b"".join(octets).decode("ascii")),
                "instruction bytes or original order differ")
        last = start + 7
        dest = REGISTERS.index(ref["destination"])
        got = ref["kind"] == "got_slot_pc_rel32"
        require(dest != 4 and (got or ref["kind"] == "direct_pc_rel32")
                and raw[:3] == bytes((0x48 | ((dest >> 3) << 2), 0x8b if got else 0x8d, 5 | ((dest & 7) << 3))),
                "unexpected RIP-relative opcode, REX or ModRM")
        disp, = struct.unpack("<i", raw[3:])
        index = names[ref["symbol"].encode("ascii")]
        _, info, _, section, value, _ = symbols[index]
        check_symbol(symbols[index], sections, labels, got)
        slots = [off for off in range(start - 3, last) if off in relocs]
        if not slots:
            require(not got and info >> 4 == 0 and section == code and last + disp == value,
                    "incorrect same-section displacement")
            form = "same_section"
        else:
            require(slots == [start + 3] and disp == 0, "relocation offset or placeholder differs")
            owner, kind, addend = relocs[start + 3]
            if owner == index:
                require(kind == (9 if got else 2) and addend == -4, "wrong relocation type or addend")
                form = "gotpcrel" if got else "pc32_symbol"
            else:
                _, owner_info, _, owner_section, base, _ = symbols[owner]
                require(not got and kind == 2 and info >> 4 == 0 and 0 < section < 0xff00 and section == owner_section
                        and owner_info == 3 and base == 0 and addend == value - 4, "wrong section relocation")
                form = "pc32_section"
        yield dict(record=ref["record"], line=line, symbol=ref["symbol"], symbol_index=index,
                   offset=start, section=section, form=form, displacement=disp,
                   relocation=relocs.get(start + 3))


def compare(source, references, listing, obj):
    """The caller independently enumerates source records and rechecks all reference fields."""
    decoded = tables(obj)
    items = list(match_listing(source, references, listing, *decoded))
    selected = {row["offset"] + 3 for row in items if row["relocation"]}
    other = [dict(offset=offset, symbol_index=sym, kind=kind, addend=addend)
             for offset, (sym, kind, addend) in sorted(decoded[4].items()) if offset not in selected]
    return dict(selected=items, unselected_text_relocations=other,
                forms=Counter(row["form"] for row in items))
