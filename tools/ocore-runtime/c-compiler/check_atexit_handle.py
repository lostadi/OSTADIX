#!/usr/bin/env python3
"""Inspect the CRT handle used by the retained original chibicc PIE.

Use trusted local import_atexit.py inputs. Recheck the original GCC member and
replay the Clang/O-core readmission. Do not link or execute a target program.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct


SPEC = importlib.util.spec_from_file_location("compare_atexit", Path(__file__).with_name("compare_atexit.py"))
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)
imp, gcc, linux, check = compare.imp, compare.gcc, compare.linux, compare.check
pin, checked, read, exact, require, one = imp.pin, imp.checked, imp.read, imp.exact, imp.require, gcc.one
tables = imp.load(Path(__file__).with_name("object_bindings.py"))
span, records = tables.span, tables.records
HANDLE = "__dso_handle"
# Selected crtbeginS.o plus ELF64 absolute and relative relocation types.
CRT = {
    62: ("178f90d86c9bf8c3bf0746e288bed4af492c4b65397d54caf386a9b807d8e2c5", 1, 8),
    183: ("537670c8872c8cd92c245c0266178330688258bebc6ab4206d467301f55f1693", 257, 1027),
    243: ("7f477b3ec7436fd68af71e19e8e516772b77ed57f2d2ef99fc8fb5924a8a3ab2", 2, 3),
}


def payload(item):
    identity, data = check.pinned_isa_buffer(item)
    require(exact(identity) == exact(item), "incomplete artifact identity")
    return data


class Elf:
    """The selected, unstripped ELF64 profiles only. Section indices remain significant."""

    def __init__(self, raw, machine, kind):
        self.raw = raw
        h, = records(span(raw, 0, 64), "16sHHIQQQIHHHHHH")
        require(machine in CRT and h[0][:7] == b"\x7fELF\x02\x01\x01" and h[1:4] == (kind, machine, 1)
                and h[7] == (5 if machine == 243 else 0) and h[8] == h[11] == 64
                and 0 < h[13] < h[12], "wrong target or ELF layout")
        self.sections = records(span(raw, h[6], 64 * h[12]), "IIQQQQIIQQ")
        names = self.data(h[13], 3)
        self.index = {tables.string(names, s[0]).decode(): i for i, s in enumerate(self.sections)}
        require(len(self.index) == h[12] and not any(self.sections[0]), "ambiguous ELF section names")
        self.symbols = self.table(".symtab", 2)
        self.segments = records(span(raw, h[5], 56 * h[10]), "II6Q")
        if kind == 3:
            self.check_loads()
        ranges = [(0, 64), (h[6], h[6] + h[12] * 64)]
        if h[10]:
            ranges.append((h[5], h[5] + h[10] * 56))
        for s in self.sections:
            if s[1] != 8 and s[5]:
                ranges.append((s[4], s[4] + s[5]))
        ranges.sort()
        require(ranges[-1][1] <= len(raw) and all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])),
                "overlapping or truncated ELF sections")
        require((h[9] == 56 and h[10]) if kind == 3 else h[5] == h[9] == h[10] == 0,
                "wrong program header table")

    def check_loads(self):
        # A second mapping, even zero-filled or with different permissions,
        # must not change the meaning of a file-backed address.
        end = 0
        for kind, flags, off, base, _, size, memory, align in self.segments:
            if kind != 1:
                continue
            require(flags in (4, 5, 6) and 0 < size <= memory and off + size <= len(self.raw)
                    and end <= base and base + memory <= 1 << 64
                    and align >= 4096 and align & (align - 1) == 0 and (off - base) % align == 0,
                    "invalid or overlapping PT_LOAD mapping")
            end = base + memory
        require(end, "missing PT_LOAD")

    def data(self, index, kind, size=0):
        s = self.sections[index]
        require(s[1] == kind and s[9] == size, "wrong ELF section type or record width")
        return span(self.raw, s[4], s[5])

    def table(self, name, kind):
        i = self.index[name]
        strings = self.data(self.sections[i][6], 3)
        return [(tables.string(strings, off).decode(), *fields)
                for off, *fields in records(self.data(i, kind, 24), "IBBHQQ")]

    def symbol(self, name):
        return one((i, *row[1:]) for i, row in enumerate(self.symbols) if row[0] == name)

    def relocations(self, name):
        i = self.index[name]
        require(self.sections[i][6:8] == (self.index[".symtab"], self.index[name[5:]]),
                "wrong relocation target or symbol table")
        return records(self.data(i, 4, 24), "QQq")

    def mapped(self, addr, length, access):
        return one(off + addr - base for kind, flags, off, base, _, size, _, _ in self.segments
                   if kind == 1 and flags in (4, 5, 6) and flags & access == access
                   and base <= addr and addr + length <= base + size)

    def at(self, addr, length, section, access):
        s = self.sections[self.index[section]]
        offset = self.mapped(addr, length, access)
        require(s[1:3] == (1, 6 if access == 5 else 3) and s[3] <= addr and addr + length <= s[3] + s[5]
                and offset == s[4] + addr - s[3], "wrong file mapping for " + section)
        return span(self.raw, offset, length)


def crt_slot(elf, machine):
    index, *definition = elf.symbol(HANDLE)
    section = elf.index[".data.rel.local"]
    # GCC uses -finhibit-size-directive. The section and relocation delimit the word.
    require(definition == [17, 2, section, 0, 0] and elf.symbol("crtstuff.c")[1] == 4
            and elf.sections[section][2:4] == (3, 0) and elf.sections[section][8] == 8
            and elf.data(section, 1) == bytes(8), "expected a hidden CRT handle word")
    relocation = (0, (index << 32) | CRT[machine][1], 0)
    require(elf.relocations(".rela.data.rel.local") == [relocation], "wrong handle self-relocation")
    return dict(section=section, symbol_index=index, relocation=relocation)


def relative(elf, machine, address):
    """Read the loader's RELA and JMPREL, independently of the section headers."""
    _, _, off, va, _, size, _, _ = one(p for p in elf.segments if p[0] == 2)
    require(elf.mapped(va, size, 4) == off, "wrong PT_DYNAMIC mapping")
    entries = records(span(elf.raw, off, size), "qQ")
    end = next((i for i, row in enumerate(entries) if row[0] == 0), None)
    require(end is not None and all(t == 0 for t, _ in entries[end:]), "wrong DT_NULL termination")
    tags = {k: one(v for t, v in entries if t == k) for k in (2, 7, 8, 9, 20, 23, 0x6ffffff9)}
    require(tags[9] == 24 and tags[20] == 7 and tags[2] and tags[8]
            and not any(t in {17, 18, 19, 35, 36, 37, 0x6000000f, 0x60000011} for t, _ in entries),
            "unexpected dynamic relocation layout")
    # Accept only the observed eight-byte writes. A COPY or a packed table
    # cannot be ruled out as a second writer by checking its start alone.
    glob, jump = {62: (6, 7), 183: (1025, 1026), 243: (2, 5)}[machine]
    rows = []
    for table, length in ((7, 8), (23, 2)):
        n = tags[length]
        data = span(elf.raw, elf.mapped(tags[table], n, 4), n)
        for j, row in enumerate(records(data, "QQq")):
            if table == 7 and j < tags[0x6ffffff9]:
                require(row[1] == CRT[machine][2], "wrong initial RELATIVE range")
            else:
                require(row[1] >> 32 and row[1] & 0xffffffff == (glob if table == 7 else jump),
                        "unexpected dynamic relocation")
            if abs(row[0] - address) < 8:
                rows.append((table, j, row))
    require(len(rows) == 1 and rows[0][0] == 7 and rows[0][1] < tags[0x6ffffff9] <= tags[8] // 24
            and rows[0][2] == (address, CRT[machine][2], address), "missing or conflicting handle RELATIVE")
    return dict(ordinal=rows[0][1], relocation=rows[0][2])


def prefix(machine, raw, pc, address):
    """Apply just the handle-load fixups. The tail transfer to __cxa_atexit is outside this check."""
    require(len(raw) == (18 if machine == 62 else 28) and address % 8 == 0
            and pc % {62: 1, 183: 4, 243: 2}[machine] == 0, "wrong member or slot extent")
    data = bytearray(raw)
    if machine == 62:
        # mov rdx, [rip+disp32], PC32 addend -4
        require(-(1 << 31) <= address - (pc + 11) < 1 << 31
                and data[4:11] == b"\x48\x8b\x15" + bytes(4), "wrong RIP load into RDX")
        struct.pack_into("<i", data, 7, address - (pc + 11))
        return bytes(data[:13])
    if machine == 183:
        pages = (address >> 12) - ((pc + 4) >> 12)
        require(-(1 << 20) <= pages < 1 << 20
                and struct.unpack_from("<I", data, 4)[0] == 0x90000002
                and struct.unpack_from("<I", data, 20)[0] == 0xf9400042, "wrong ADRP/LDR into X2")
        struct.pack_into("<I", data, 4, 0x90000002 | ((pages & 3) << 29) | (((pages >> 2) & 0x7ffff) << 5))
        struct.pack_into("<I", data, 20, 0xf9400042 | ((address & 4095) << 7))
        return bytes(data[:24])
    delta = address - (pc + 8)
    high = (delta + 2048) >> 12
    require(machine == 243 and -(1 << 19) <= high < 1 << 19
            and struct.unpack_from("<II", data, 8) == (0x617, 0x63603), "wrong AUIPC/LD into a2")
    struct.pack_into("<II", data, 8, 0x617 | ((high & 0xfffff) << 12), 0x63603 | ((delta & 4095) << 20))
    return bytes(data[:20])


def consumer(member, pie, machine, address):
    i, *decl = member.symbol(HANDLE)
    j, *fn = member.symbol("atexit")
    raw = member.data(member.index[".text"], 1)
    require(decl == [16, 2, 0, 0, 0] and fn == [18, 2, member.index[".text"], 0, len(raw)],
            "wrong original atexit or handle declaration")
    references = member.relocations(".rela.text")
    uses = [(off, info & 0xffffffff, addend) for off, info, addend in references if info >> 32 == i]
    expected = {62: [(7, 2, -4)], 183: [(4, 275, 0), (20, 286, 0)], 243: [(8, 23, 0)]}
    require(uses == expected[machine] and len(references) == {62: 2, 183: 3, 243: 6}[machine],
            "wrong original handle-load relocations")
    if machine == 243:
        # PCREL_LO12_I points to the local label at AUIPC, not the destination.
        lo = one(info >> 32 for off, info, addend in references if (off, info & 0xffffffff, addend) == (12, 24, 0))
        require(member.symbols[lo][1:] == (0, 0, fn[2], 8, 0), "wrong RV64 LO12 anchor")
    _, info, visibility, section, pc, length = pie.symbol("atexit")
    expected_symbol = (2, 0 if machine == 62 else 2, pie.index[".text"], {62: 18, 183: 28, 243: 22}[machine])
    require((info, visibility, section, length) == expected_symbol,
            "wrong linked atexit symbol")
    before_tail = prefix(machine, raw, pc, address)
    require(pie.at(pc, length, ".text", 5).startswith(before_tail), "linked argument load differs")
    return dict(function_address=pc, input_symbol=j, reference_index=i, text_relocations=references,
                prefix_bytes=before_tail.hex(), argument_register={62: "rdx", 183: "x2", 243: "a2"}[machine])


def inspect(provider, program, member, machine):
    # Offsets below apply only to these original instruction boundaries.
    arch = one(arch for _, arch, number in linux.ROUTES.values() if number == machine)
    require(hashlib.sha256(member).hexdigest() == gcc.PINS[arch][1]
            and hashlib.sha256(provider).hexdigest() == CRT[machine][0], "different member or CRT bytes")
    origin = crt_slot(Elf(provider, machine, 1), machine)
    pie = Elf(program, machine, 3)
    index, info, visibility, section, addr, size = pie.symbol(HANDLE)
    require((info, visibility, section, size) == (17 if machine == 62 else 1, 2, pie.index[".data"], 0)
            and addr and addr % 8 == 0 and not any(s[0] == HANDLE for s in pie.table(".dynsym", 11)),
            "wrong linked handle symbol")
    word = int.from_bytes(pie.at(addr, 8, ".data", 6), "little")
    require(word == (addr if machine == 62 else 0), "wrong initial slot contents")
    return dict(crt=origin, linked=dict(symbol_index=index, section=section, address=addr, initial_word=word,
                                       **relative(pie, machine, addr)),
                consumer=consumer(Elf(member, machine, 1), pie, machine, addr))


def selected(event, root, machine):
    """Also bind the startup object to the file argument, provider ordinal and immutable snapshot."""
    linkage = event["native_linkage"]
    argv = event["argv"]
    positions = [(i, p) for i, p in enumerate(linkage["providers"]) if Path(p["spelling"]).name.startswith("crtbegin")]
    require(len(positions) == 1 and positions[0][0] == 2 and argv.count("-pie") == 1
            and argv == event["expanded_argv"] == linkage["ordered_argv"] == event["link_inputs"]["expanded_argv"],
            "unexpected CRT selection or link arguments")
    index, item = positions[0]
    identities = [i for i, p in enumerate(linkage["providers"]) if any(
        p[key]["sha256"] == CRT[machine][0] for key in ("original", "snapshot"))]
    require(identities == [index], "missing or aliased startup provider")
    path, original, snapshot = item["spelling"], item["original"], item["snapshot"]
    require(Path(path).name == "crtbeginS.o" and path == original["path"] and argv.count(path) == 1
            and original["sha256"] == CRT[machine][0]
            and snapshot["path"] == str(root / "native-inputs" / original["sha256"]),
            "changed startup object, spelling or snapshot")
    position = argv.index(path)
    ordered = [row for row in event["link_inputs"]["ordered"] if row.get("spelling") == path]
    require(exact(ordered) == exact([dict(index=position, kind="file", spelling=path, artifact=original)])
            and event["link_inputs"]["files"].count(original) == 1, "missing or crossed CRT file argument")
    data = payload(snapshot)
    require(data == payload(original), "different live and retained CRT bytes")
    return dict(index=index, argument_index=position, **item), data


def observe(out, directory):
    helpers = [pin(__file__), pin(tables.__file__)]
    imports, obj, config, base, targets, checker, inventory, capture = compare.trusted_setup(out, directory)
    out["helpers"].extend(helpers)
    root = Path(out["imports"]["path"]).parent
    retained = []
    for key, spec in targets.items():
        lane = out["lanes"][key] = dict(commands=[], matched=False)
        try:
            dest = directory / key
            dest.mkdir()
            runner = imp.Replay(lane, dest, config, inventory)
            member, llvm, owned = compare.original_inputs(runner, imports["lanes"][key], root, obj, base, spec,
                                                         checker, capture, config)
            original = obj["lanes"][key]["reference"]
            lane.update(original=original, gcc=imports["lanes"][key]["gcc"], member=member, llvm=llvm, owned=owned)
            event = one(e for e in read(original["capture"])["invocations"] if e["id"] == original["linker"])
            program = payload(original["output"])
            role = checker.reference_pie(program, spec, event["argv"])
            machine = role["elf_machine"]
            provider, data = selected(event, Path(original["capture"]["path"]).parent, machine)
            lane.update(provider=provider, role=role)
            lane["observation"] = inspect(data, program, payload(member), machine)
            retained.extend([provider["original"], provider["snapshot"], original["capture"],
                             original["output"], member, llvm, owned])
            lane["matched"] = True
        except Exception as exc:
            out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    for item in [out["imports"], out["toolchain"], out["objects"], *out["helpers"], *imports["helpers"],
                 *config["tools"].values(), *retained]:
        checked(item)
    for lane in [out, *out["lanes"].values(), imports, *imports["lanes"].values()]:
        gcc.recheck_logs(lane["commands"])
    require(out["lanes"].keys() == linux.ROUTES.keys() and {r[2] for r in linux.ROUTES.values()} == CRT.keys(),
            "incomplete target set")
    if not out["failures"]:
        require(all(lane["matched"] is True for lane in out["lanes"].values()), "incomplete observations")
        out["status"] = "STATIC_HANDLE_LOADS_MATCHED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--imports", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    directory = args.output.resolve()
    if directory.is_relative_to(args.imports.resolve().parent):
        parser.error("place output outside the import directory")
    try:
        directory.mkdir()
    except OSError as exc:
        parser.error(str(exc))
    out = dict(schema="ostadix.glibc-atexit-handle/v1", status="FAILED", failures=[], commands=[], lanes={},
               scope="Static check of the original atexit load and hidden CRT slot in the PIE. The tail transfer, "
                     "loader behavior, CRT source lowering, __cxa_atexit and all execution remain unchecked.",
               crt_lowered=False, provider_qualified=False, runtime_accepted=False, native_execution_qualified=False,
               dependency_closure_complete=False, source_provider_ownership_complete=False,
               compiler_semantics_qualified=False)
    try:
        out["imports"] = pin(args.imports)
        observe(out, directory)
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "handle.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(dict(result=pin(path), status=out["status"], failures=out["failures"])))
    return int(out["status"] != "STATIC_HANDLE_LOADS_MATCHED")


if __name__ == "__main__":
    raise SystemExit(main())
