#!/usr/bin/env python3
"""Execution harness and independent attestation checker for the NativeIR to
MIR route (milestone M1).

The expectations are declared before any result: the corpus and its reference
digest (tests/fixtures/ocore_native_mir_route/manifest.json), the trap markers
and comparison obligations in that manifest, and the mutant matrix
(tests/fixtures/ocore_native_mir_route/mutants.json). This harness never takes
an expected value from an executed leg and never rewrites either file. A
disagreement between legs, a mutant outcome that differs from its declaration,
or a missing execution is a failure that is reported with its raw output.

Legs, per family 1-9 module and lane (x86_64, aarch64, riscv64 and the RV64
soft-float ABI lane riscv64-lp64 that the manifest declares for family 9):

- L_py: the Python reference (scripts/ocore_native_mir_reference.py) on the
  raw register images (raw_args). It is also run on the clean args; the two
  must agree vector by vector, and the ordered digest of L_py must equal the
  manifest's reference line.
- L_int: the retained interpreter (ocore_native_interpret_vectors) on the
  clean args. It must equal L_py on every vector, trap cause included.
- L_old: the object from "ocorec --native-route emitter", linked into the
  carrier and executed.
- L_mir: the object from "ocorec --native-route mir", attested by attest()
  first, then linked into the same carrier and executed.

L_old and L_mir are compared with L_py at value width, traps by the signal the
manifest's trap_markers declare per lane, leg and class; family 9 MIR results
are also compared in the full return register (abi.return_extension).

Execution is native on an x86-64 host and emulated with qemu-user for AArch64
and RV64 (labelled "emulated"). A cross-ISA binary runs only under its
emulator, after its ELF machine field is checked.

Execution is bound to attestation: right before the link the MIR object is
re-hashed against the attested receipt, and after the link every executed
carrier (L_old, L_mir, mutants, family 11) must contain the code of the
object it was linked from (bind_executable: same symbols at one base, the
object's own call relocations applied by the harness, byte-identical code in
an executable load segment); mir.exe must also differ from emitter.exe. A
miss on L_mir is an attestation failure (exit 31).

Execution is also bound to computation: every L_mir batch carries challenge
vectors drawn after the link from a per-run seed (recorded in the report),
evaluated by the Python reference in memory and sent with the declared
vectors under random labels in shuffled order. Before the run only their
SHA-256 commitment is on disk. A carrier that replays recorded results fails
them (self-test control B10). The challenge does not show that the attested
object, rather than another implementation, did the computing; with
substituted tools that remains the job of the tool pins.

Every tool is checked against the pins in
tests/fixtures/ocore_native_mir_route/tool-pins.json; a tool that is not its
pin makes the run red. --pins FILE with other bytes than that file replaces
the trust root: such a run is not evidence and is never green.

Exit status: 0 when every gate is green; 1 on any failure; 31 when attestation
fails closed (or, with --corrupt-reference, when exactly the injected
corruptions are detected and nothing else failed); 2 for usage errors.

Usage:
  check_ocore_native_mir_route.py --ocorec P --interpreter P --clang P
      --llvm-library P --qemu-aarch64 P --qemu-riscv64 P --output-dir D [--jobs N]
      [--self-test | --corrupt-reference | --calibrate] [--allow-unmet ISA,...]
      [--ld-lld P] [--pins FILE]
  check_ocore_native_mir_route.py attest --ocorec P --clang P --module M
      --receipt R --object A --kept-assembly S --target T
      [--emitter-object E] --work W   (W must not exist)
  check_ocore_native_mir_route.py bind --object O --executable E [--symbol S ...]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import getpass
import hashlib
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import platform
import random
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "ocore_native_mir_route"
MANIFEST_PATH = FIXTURES / "manifest.json"
MUTANTS_PATH = FIXTURES / "mutants.json"
PINS_PATH = FIXTURES / "tool-pins.json"
PINS_FORMAT = "ocore-native-mir-tool-pins-v1"
PINNED_TOOLS = ("ocorec", "interpreter", "clang", "ld.lld", "qemu-aarch64", "qemu-riscv64",
                "llvm-library")
DOCS_PATH = ROOT / "docs" / "OCORE.md"
CORPUS_SCRIPT = ROOT / "scripts" / "ocore_native_mir_corpus.py"
REFERENCE_SCRIPT = ROOT / "scripts" / "ocore_native_mir_reference.py"

REPORT_FORMAT = "ocore-native-mir-route-check-v1"
CALIBRATION_FORMAT = "ocore-native-mir-mutant-calibration-v1"
RECEIPT_FORMAT = "ocore-native-route-receipt-v1"
RECEIPT_SCOPE = "route attribution only; not semantic evidence"
LOWERING_ID = "ocore-native-mir-lowering-v1"
PROFILE_ID = "pure-integer-v1"
# SHA-256 of the canonical ledger JSON (ledger.rs) of the route at commit
# beb88da1, pinned here; attest() step 1 requires the receipt to carry it.
LEDGER_SHA256 = "a76eabc76b4eb30ec016702e2cf0fb0cdb34b0d601d682b0a291a345819252f0"
DECLARED_DIFFERENCES = ["D1", "D2", "D3", "D4", "D5", "D6"]

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_ATTEST = 0, 1, 2, 31
MASK64 = (1 << 64) - 1
FNV_OFFSET, FNV_PRIME = 0xCBF29CE484222325, 0x100000001B3

# The harness's own object assembler table, keyed by (target, module ABI). It
# is written from the driver's object_assembler_command (driver.rs) and
# MachineAbi::assembler_flags, not read from any receipt; attest() requires
# the receipt's assembler_argv to equal it. (The design listed RV64 with the
# ABI flag only; the driver also passes -march=rv64gc.)
_AS_COMMON = ["-ffreestanding", "-fno-stack-protector", "-c", "-x", "assembler"]
ASSEMBLER_TABLE = {
    ("x86_64-unknown-none", None):
        ["clang", "-target", "x86_64-unknown-none-elf"] + _AS_COMMON + ["<in>", "-o", "<out>"],
    ("aarch64-unknown-none", None):
        ["clang", "-target", "aarch64-unknown-none-elf"] + _AS_COMMON + ["<in>", "-o", "<out>"],
    ("riscv64-unknown-none", "lp64d"):
        ["clang", "-target", "riscv64-unknown-none-elf"] + _AS_COMMON
        + ["-march=rv64gc", "-mabi=lp64d", "<in>", "-o", "<out>"],
    ("riscv64-unknown-none", None):
        ["clang", "-target", "riscv64-unknown-none-elf"] + _AS_COMMON
        + ["-march=rv64gc", "-mabi=lp64", "<in>", "-o", "<out>"],
}

# Execution lanes. "isa" is the ISA a lane reports under; riscv64-lp64 is the
# soft-float ABI lane of RV64 that the corpus declares for family 9.
LANES = {
    "x86_64": {"isa": "x86_64", "target": "x86_64-unknown-none",
               "clang_target": "x86_64-linux-gnu", "carrier_flags": [],
               "runner": "native", "e_machine": 62, "float_abi": None},
    "aarch64": {"isa": "aarch64", "target": "aarch64-unknown-none",
                "clang_target": "aarch64-linux-gnu", "carrier_flags": [],
                "runner": "qemu-aarch64", "e_machine": 183, "float_abi": None},
    "riscv64": {"isa": "riscv64", "target": "riscv64-unknown-none",
                "clang_target": "riscv64-linux-gnu",
                "carrier_flags": ["-march=rv64gc", "-mabi=lp64d"],
                "runner": "qemu-riscv64", "e_machine": 243, "float_abi": 0x4},
    "riscv64-lp64": {"isa": "riscv64", "target": "riscv64-unknown-none",
                     "clang_target": "riscv64-linux-gnu",
                     "carrier_flags": ["-march=rv64gc", "-mabi=lp64"],
                     "runner": "qemu-riscv64", "e_machine": 243, "float_abi": 0x0},
}
PRIMARY_ISAS = ("x86_64", "aarch64", "riscv64")
# The runner the harness has for each catalog target ("ocorec --list-targets").
# A catalog target missing here is red: the run cannot execute that ISA.
RUNNERS_BY_TARGET = {"x86_64-unknown-none": "native",
                     "aarch64-unknown-none": "qemu-aarch64",
                     "riscv64-unknown-none": "qemu-riscv64"}
ISA_BY_TARGET = {"x86_64-unknown-none": "x86_64", "aarch64-unknown-none": "aarch64",
                 "riscv64-unknown-none": "riscv64"}
HOST_MACHINE_FOR_NATIVE = "x86_64"
CARRIER_BASE_FLAGS = ["-O1", "-ffreestanding", "-fno-stack-protector", "-nostdlib", "-static"]
CARRIER_LINK_FLAGS = ["-fuse-ld=lld"]

CARRIER_ADDRESS_SPACE = 1 << 30   # RLIMIT_AS of every executed carrier (and emulator)
TOOL_ADDRESS_SPACE = 8 << 30      # RLIMIT_AS of every tool child (ocorec, clang, ld.lld)
BATCH_TIMEOUT_BASE, BATCH_TIMEOUT_PER_VECTOR = 120.0, 0.004
TRAP_TIMEOUT = 30.0
TOOL_TIMEOUT = 900.0

# Execution challenge of every L_mir batch: value vectors drawn after the link
# from a per-run seed, evaluated by the Python reference in memory, mixed into
# the batch under random labels. No file holds them or their expectations
# before the carrier has run (only their SHA-256 commitment).
CHALLENGE_PER_FUNCTION = 4
CHALLENGE_CANDIDATES = 24
CHALLENGE_MAX_STEPS = 20000


# ---------------------------------------------------------------------------
# corpus and reference (loaded by path, never edited)


def _load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


reference = _load("ocore_native_mir_reference", REFERENCE_SCRIPT)
corpus = _load("ocore_native_mir_corpus", CORPUS_SCRIPT)


# ---------------------------------------------------------------------------
# small helpers


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    return sha256(Path(path).read_bytes())


def canonical_mir(document):
    """The canonical ocore-mir-v1 encoding: compact JSON in field order, one
    trailing newline (the plain MIR door refuses any other encoding)."""
    return json.dumps(document, separators=(",", ":"), ensure_ascii=False) + "\n"


def fnv_fold(digest, word):
    return ((digest ^ (word & MASK64)) * FNV_PRIME) & MASK64


def fnv_bytes(data, digest=FNV_OFFSET):
    for byte in data:
        digest = ((digest ^ byte) * FNV_PRIME) & MASK64
    return digest


def mask(width):
    return MASK64 if width >= 64 else (1 << width) - 1


def sign_extend(value, width):
    value &= mask(width)
    if width < 64 and value >> (width - 1):
        value |= MASK64 ^ mask(width)
    return value


def head_tail(text, limit=4000):
    """The whole message when short; otherwise its first and last parts."""
    if isinstance(text, bytes):
        text = text.decode(errors="replace")
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[:limit // 2] + "\n[...]\n" + text[-limit // 2:]


def tail(text, lines=8):
    if isinstance(text, bytes):
        text = text.decode(errors="replace")
    return "\n".join(text.strip().splitlines()[-lines:])


class HarnessError(Exception):
    """A setup problem that stops the run (not an attestation failure)."""


def documented_refusal_codes(text=None):
    text = text if text is not None else DOCS_PATH.read_text()
    start = text.index("**Refusal codes.**")
    paragraph = text[start:text.index("\n\n", start)]
    return sorted(set(re.findall(r"`([a-z0-9-]+)`", paragraph)))


def documented_ledger_rules(text=None):
    """The rule ids of the ledger table in docs/OCORE.md, in table order."""
    text = text if text is not None else DOCS_PATH.read_text()
    start = text.index("**Ledger rules.**")
    end = text.index("**Declared differences**", start)
    return re.findall(r"^\| `([a-z0-9_.]+)` \| (?:exact|trap_class|not_observable) \|",
                      text[start:end], re.M)


# ---------------------------------------------------------------------------
# ELF checks


def elf_header(data):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    return {"class": data[4], "data": data[5],
            "e_machine": struct.unpack_from("<H", data, 18)[0],
            "e_flags": struct.unpack_from("<I", data, 48)[0]}


def check_elf_for_lane(path, lane):
    """None when the ELF file at `path` is a 64-bit little-endian file of the
    lane's machine (and float ABI on RV64); otherwise the reason."""
    header = elf_header(Path(path).read_bytes()[:64])
    config = LANES[lane]
    if header is None:
        return "not an ELF file"
    if header["class"] != 2 or header["data"] != 1:
        return "not ELF64 little-endian"
    if header["e_machine"] != config["e_machine"]:
        return "ELF machine %d is not %d" % (header["e_machine"], config["e_machine"])
    if config["float_abi"] is not None and (header["e_flags"] & 0x6) != config["float_abi"]:
        return "RV64 float ABI flags 0x%x do not match the lane" % (header["e_flags"] & 0x6)
    return None


def text_section_range(data):
    """(offset, size) of the first non-empty .text section of an ELF64 LE file."""
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    sections = []
    for i in range(shnum):
        base = shoff + i * shentsize
        name, kind, _flags, _addr, offset, size = struct.unpack_from("<IIQQQQ", data, base)
        sections.append((name, kind, offset, size))
    strtab = sections[shstrndx]
    for name, _kind, offset, size in sections:
        end = data.index(b"\0", strtab[2] + name)
        label = data[strtab[2] + name:end].decode(errors="replace")
        if label.startswith(".text") and size > 0:
            return offset, size
    raise HarnessError("no .text section")


# ---------------------------------------------------------------------------
# binding an executed carrier to the object it was linked from


class BindingError(Exception):
    """The linked executable does not contain the object's code as linked
    from that object (a named reason; fail closed)."""

    def __init__(self, reason, detail=""):
        super().__init__("%s: %s" % (reason, detail) if detail else reason)
        self.reason = reason
        self.detail = detail


SHT_SYMTAB, SHT_RELA, SHT_NOBITS, SHT_REL = 2, 4, 8, 9
SHF_ALLOC, SHF_EXECINSTR = 0x2, 0x4
PT_LOAD, PF_X = 1, 0x1
STT_FUNC, STT_SECTION = 2, 3
STB_LOCAL, STB_GLOBAL = 0, 1
# Relocation types the binding check can apply itself, per e_machine. Any
# other type fails closed ("unbindable-relocation"). R_RISCV_RELAX is only a
# marker: it is not applied, and a relaxed call shows as differing bytes.
BIND_RELOCATIONS = {62: {2: "pc32", 4: "pc32"},                 # R_X86_64_PC32, PLT32
                    183: {282: "branch26", 283: "branch26"},    # JUMP26, CALL26
                    243: {18: "call", 19: "call", 51: "marker"}}  # CALL, CALL_PLT, RELAX


def _elf(data, what):
    header = elf_header(data)
    if header is None or header["class"] != 2 or header["data"] != 1:
        raise BindingError("not-elf64", what)
    e_type = struct.unpack_from("<H", data, 16)[0]
    phoff, shoff = struct.unpack_from("<QQ", data, 0x20)
    phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", data, 0x36)
    sections = []
    for i in range(shnum):
        (name, kind, flags, addr, offset, size, link, info, _align,
         entsize) = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
        sections.append({"name_offset": name, "type": kind, "flags": flags, "addr": addr,
                         "offset": offset, "size": size, "link": link, "info": info,
                         "entsize": entsize})
    if not sections or shstrndx >= len(sections):
        raise BindingError("no-section-table", what)
    names = sections[shstrndx]
    for section in sections:
        start = names["offset"] + section["name_offset"]
        section["name"] = data[start:data.index(b"\0", start)].decode(errors="replace")
    segments = []
    for i in range(phnum):
        kind, flags, offset, vaddr, _paddr, filesz, memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phentsize)
        segments.append({"type": kind, "flags": flags, "offset": offset, "vaddr": vaddr,
                         "filesz": filesz, "memsz": memsz})
    return {"type": e_type, "machine": header["e_machine"], "sections": sections,
            "segments": segments}


def _elf_symbols(data, elf):
    tables = [s for s in elf["sections"] if s["type"] == SHT_SYMTAB]
    if len(tables) != 1:
        return None
    table = tables[0]
    strings = elf["sections"][table["link"]]
    out = []
    for i in range(table["size"] // 24):
        name, info, _other, shndx, value, size = struct.unpack_from(
            "<IBBHQQ", data, table["offset"] + i * 24)
        start = strings["offset"] + name
        label = data[start:data.index(b"\0", start)].decode(errors="replace")
        out.append({"name": label, "type": info & 0xF, "bind": info >> 4, "shndx": shndx,
                    "value": value, "size": size})
    return out


def bind_executable(object_bytes, executable_bytes, required_symbols=()):
    """Check that `executable_bytes` contains the code of `object_bytes` as a
    linker places it, and that every function the carrier calls by name
    (`required_symbols`) is that object's code.

    The object must have exactly one non-empty allocated section, an
    executable .text. Every FUNC symbol of the object must appear in the
    executable at one common base plus its object value, with its size; the
    harness applies the object's relocations itself (only same-section call
    relocations are admitted, so their values do not depend on placement)
    and requires the executable's bytes at that base, in an executable load
    segment, to equal the relocated object section byte for byte. Raises
    BindingError with a named reason; returns a summary."""
    obj = _elf(object_bytes, "object")
    exe = _elf(executable_bytes, "executable")
    if obj["type"] != 1:
        raise BindingError("object-not-relocatable", "e_type %d" % obj["type"])
    if exe["type"] != 2:
        raise BindingError("executable-not-static", "e_type %d" % exe["type"])
    if obj["machine"] != exe["machine"]:
        raise BindingError("machine-mismatch", "%d %d" % (obj["machine"], exe["machine"]))
    allocated = [(i, s) for i, s in enumerate(obj["sections"])
                 if s["flags"] & SHF_ALLOC and s["size"] > 0]
    # Unwind tables (.eh_frame, which the linker rewrites) are not executed
    # code; they are the only other allocated section admitted, and are not
    # compared. Everything else allocated must be the one executable .text.
    code = [(i, s) for i, s in allocated if s["name"] != ".eh_frame"]
    if len(code) != 1 or code[0][1]["name"] != ".text" \
            or not code[0][1]["flags"] & SHF_EXECINSTR or code[0][1]["type"] == SHT_NOBITS:
        raise BindingError("unbindable-section", "allocated sections %s"
                           % [s["name"] for _, s in allocated])
    if any(s["flags"] & SHF_EXECINSTR for _, s in allocated if s["name"] == ".eh_frame"):
        raise BindingError("unbindable-section", "executable .eh_frame")
    text_index, text = code[0]
    unwind = {i for i, s in allocated if s["name"] == ".eh_frame"}
    for section in obj["sections"]:
        if section["type"] == SHT_REL:
            raise BindingError("unbindable-relocation", "REL section %s" % section["name"])
        if section["type"] == SHT_RELA and section["info"] not in unwind | {text_index} and \
                obj["sections"][section["info"]]["flags"] & SHF_ALLOC:
            raise BindingError("unbindable-relocation", "relocations for %s"
                               % obj["sections"][section["info"]]["name"])
    obj_symbols = _elf_symbols(object_bytes, obj)
    exe_symbols = _elf_symbols(executable_bytes, exe)
    if obj_symbols is None or exe_symbols is None:
        raise BindingError("symbol-table-missing")
    functions = [s for s in obj_symbols if s["type"] == STT_FUNC and s["name"]]
    for symbol in functions:
        if symbol["shndx"] != text_index:
            raise BindingError("unbindable-section", "function %s outside .text" % symbol["name"])
    globals_ = [s for s in functions if s["bind"] == STB_GLOBAL]
    if not globals_:
        raise BindingError("no-global-function")
    by_name = {}
    for symbol in exe_symbols:
        if symbol["type"] == STT_FUNC and symbol["name"]:
            by_name.setdefault(symbol["name"], []).append(symbol)
    base = None
    for symbol in globals_:
        found = [s for s in by_name.get(symbol["name"], []) if s["bind"] != STB_LOCAL]
        if len(found) != 1:
            raise BindingError("symbol-not-linked", "%s: %d global definitions in the "
                               "executable" % (symbol["name"], len(found)))
        here = found[0]["value"] - symbol["value"]
        if base is None:
            base = here
        if here != base or found[0]["size"] != symbol["size"]:
            raise BindingError("symbol-moved", symbol["name"])
    for symbol in functions:
        if symbol["bind"] == STB_LOCAL and not any(
                s["value"] == base + symbol["value"] and s["size"] == symbol["size"]
                for s in by_name.get(symbol["name"], [])):
            raise BindingError("symbol-not-linked", "local %s" % symbol["name"])
    global_names = {s["name"] for s in globals_}
    missing = sorted(set(required_symbols) - global_names)
    if missing:
        raise BindingError("called-function-not-in-object", ", ".join(missing[:5]))
    # Apply the object's relocations at this base.
    image = bytearray(object_bytes[text["offset"]:text["offset"] + text["size"]])
    kinds = BIND_RELOCATIONS.get(obj["machine"], {})
    applied = 0
    for section in obj["sections"]:
        if section["type"] != SHT_RELA or section["info"] != text_index:
            continue
        for i in range(section["size"] // 24):
            offset, info, addend = struct.unpack_from("<QQq", object_bytes,
                                                      section["offset"] + i * 24)
            kind = kinds.get(info & 0xFFFFFFFF)
            if kind is None:
                raise BindingError("unbindable-relocation", "type %d" % (info & 0xFFFFFFFF))
            if kind == "marker":
                continue
            symbol = obj_symbols[info >> 32]
            if symbol["shndx"] != text_index or symbol["type"] not in (STT_FUNC, STT_SECTION):
                raise BindingError("unresolved-relocation", "target %r is not in .text"
                                   % symbol["name"])
            value = (symbol["value"] + addend - offset)  # S + A - P, placement-free
            if kind == "pc32":
                if not -(1 << 31) <= value < (1 << 31):
                    raise BindingError("relocation-range")
                struct.pack_into("<i", image, offset, value)
            elif kind == "branch26":
                if value & 3 or not -(1 << 27) <= value < (1 << 27):
                    raise BindingError("relocation-range")
                word = struct.unpack_from("<I", image, offset)[0]
                struct.pack_into("<I", image, offset,
                                 (word & 0xFC000000) | ((value >> 2) & 0x03FFFFFF))
            else:  # call: auipc + jalr
                high = (value + 0x800) >> 12
                low = value - (high << 12)
                if not -(1 << 31) <= value < (1 << 31) - 0x800:
                    raise BindingError("relocation-range")
                auipc, jalr = struct.unpack_from("<II", image, offset)
                struct.pack_into("<II", image, offset,
                                 (auipc & 0xFFF) | ((high & 0xFFFFF) << 12),
                                 (jalr & 0xFFFFF) | ((low & 0xFFF) << 20))
            applied += 1
    segment = next((s for s in exe["segments"] if s["type"] == PT_LOAD
                    and s["vaddr"] <= base and base + len(image) <= s["vaddr"] + s["filesz"]),
                   None)
    if segment is None or not segment["flags"] & PF_X:
        raise BindingError("text-not-loaded", "no executable load segment holds the object code")
    start = segment["offset"] + base - segment["vaddr"]
    linked = executable_bytes[start:start + len(image)]
    if linked != bytes(image):
        first = next(i for i in range(len(image)) if i >= len(linked) or linked[i] != image[i])
        raise BindingError("text-bytes-differ", "first difference at object .text offset 0x%x"
                           % first)
    return {"base": "%x" % base, "text_bytes": len(image), "functions": len(functions),
            "relocations_applied": applied, "object_sha256": sha256(object_bytes),
            "executable_sha256": sha256(executable_bytes)}


# ---------------------------------------------------------------------------
# running tools


def _carrier_limits():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (CARRIER_ADDRESS_SPACE, CARRIER_ADDRESS_SPACE))


def _tool_limits():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (TOOL_ADDRESS_SPACE, TOOL_ADDRESS_SPACE))


class Runner:
    """Runs tools with relative paths from a working directory and logs every
    command with the tool name instead of its path, and the working
    directory relative to the output directory."""

    def __init__(self, context, log):
        self.context = context
        self.log = log

    def run(self, argv, cwd, timeout=TOOL_TIMEOUT, stdin=None, carrier=False, record=True):
        names = self.context["tool_names"]
        printable = [scrub(names.get(str(a), str(a)), self.context) for a in argv]
        started = time.monotonic()
        process = subprocess.Popen(
            [str(a) for a in argv], cwd=str(cwd), env=self.context["tool_env"],
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            preexec_fn=_carrier_limits if carrier else _tool_limits)
        timed_out = False
        try:
            stdout, stderr = process.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = process.communicate()
        seconds = time.monotonic() - started
        rc = process.returncode
        stderr = scrub(stderr, self.context)
        if record:
            self.log.append({"cwd": relative_to_output(cwd, self.context), "argv": printable,
                             "exit": rc, "timed_out": timed_out,
                             "seconds": round(seconds, 3)})
        return {"exit": rc, "stdout": stdout, "stderr": stderr, "timed_out": timed_out,
                "seconds": seconds}


def relative_to_output(path, context):
    try:
        return str(Path(path).resolve().relative_to(Path(context["output_dir"]))) or "."
    except ValueError:
        return "<outside-output>"


def scrub(data, context):
    """Replace absolute local paths that a tool echoed by neutral names."""
    if not data:
        return data
    text = data.decode(errors="replace") if isinstance(data, bytes) else data
    for needle, name in context.get("scrub", []):
        text = text.replace(needle, name)
    return text


# ---------------------------------------------------------------------------
# lanes, catalog and prerequisites


def runner_coverage(catalog, available):
    """Check that every catalog target has a runner, and which lanes can run.

    `catalog` is the parsed "ocorec --list-targets" document; `available` is
    {runner name: bool}. Returns {"targets": [...], "red": [...]}: a target
    without a runner in RUNNERS_BY_TARGET is red (missing-runner)."""
    out, red = [], []
    targets = catalog.get("targets") if isinstance(catalog, dict) else None
    if not isinstance(targets, list) or not targets:
        return {"targets": [], "red": ["target catalog is empty or malformed"]}
    for item in targets:
        target = item.get("target") if isinstance(item, dict) else None
        runner = RUNNERS_BY_TARGET.get(target)
        record = {"id": item.get("id") if isinstance(item, dict) else None,
                  "target": target, "runner": runner,
                  "isa": ISA_BY_TARGET.get(target),
                  "runner_available": bool(runner and available.get(runner))}
        if runner is None:
            red.append("missing-runner: catalog target %s has no runner in this harness" % target)
        out.append(record)
    listed = {t.get("target") for t in targets if isinstance(t, dict)}
    for target in RUNNERS_BY_TARGET:
        if target not in listed:
            red.append("runner target %s is not in the catalog" % target)
    return {"targets": out, "red": red}


def lane_statuses(lane_missing, allow_unmet):
    """Per lane "run", "red" (a missing prerequisite) or "unmet" (missing,
    and its ISA named in --allow-unmet). Unmet is never a pass. Returns
    (statuses, failures, unmet records)."""
    statuses, failures, unmet = {}, [], []
    for lane in LANES:
        missing = lane_missing.get(lane, ["lane not enumerated"])
        if not missing:
            statuses[lane] = "run"
        elif LANES[lane]["isa"] in allow_unmet:
            statuses[lane] = "unmet"
            unmet.append({"lane": lane, "missing": list(missing)})
        else:
            statuses[lane] = "red"
            failures.append("lane %s: missing prerequisite %s" % (lane, list(missing)))
    return statuses, failures, unmet


def tool_version(path, args=("--version",)):
    try:
        result = subprocess.run([str(path)] + list(args), capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (result.stdout or result.stderr).decode(errors="replace").strip()
    return text.splitlines()[0] if result.returncode == 0 and text else None


def tool_identity(path, args=("--version",)):
    path = Path(path)
    if not path.is_file() or not os.access(path, os.X_OK):
        return {"present": False}
    return {"present": True, "version": tool_version(path, args),
            "sha256": file_sha256(path.resolve())}


# ---------------------------------------------------------------------------
# the carrier (generated freestanding C, no libc)


CARRIER_RUNTIME = r"""
typedef unsigned long long u64;
typedef long long i64;
void *memset(void *d, int c, unsigned long n) {
    unsigned char *p = d; while (n--) *p++ = (unsigned char)c; return d; }
void *memcpy(void *d, const void *s, unsigned long n) {
    unsigned char *p = d; const unsigned char *q = s; while (n--) *p++ = *q++; return d; }
static long sc(long n, long a, long b, long c, long d) {
#if defined(__x86_64__)
    long r; register long r10 __asm__("r10") = d;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return r;
#elif defined(__aarch64__)
    register long x8 __asm__("x8") = n; register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b; register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
#elif defined(__riscv)
    register long a7 __asm__("a7") = n; register long a0 __asm__("a0") = a;
    register long a1 __asm__("a1") = b; register long a2 __asm__("a2") = c;
    register long a3 __asm__("a3") = d;
    __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2), "r"(a3) : "memory");
    return a0;
#else
#error unsupported ISA
#endif
}
#if defined(__x86_64__)
#define NR_READ 0
#define NR_WRITE 1
#define NR_EXIT_GROUP 231
#define NR_PRCTL 157
#define NR_RT_SIGACTION 13
#define NR_SIGALTSTACK 131
#else
#define NR_READ 63
#define NR_WRITE 64
#define NR_EXIT_GROUP 94
#define NR_PRCTL 167
#define NR_RT_SIGACTION 134
#define NR_SIGALTSTACK 132
#endif
#define PR_SET_DUMPABLE 4
#define SA_ONSTACK 0x08000000UL
#define SA_RESTORER 0x04000000UL
struct ksigaction { void (*handler)(int); unsigned long flags;
#if !defined(__riscv)
    void (*restorer)(void);
#endif
    unsigned long mask; };
struct kstack { void *sp; int flags; unsigned long size; };
static __attribute__((noreturn)) void quit(long code) {
    for (;;) sc(NR_EXIT_GROUP, code, 0, 0, 0); }
static char ob[65536]; static long on; static u64 fnv = 0xcbf29ce484222325ULL;
static void flush(void) {
    long at = 0;
    while (at < on) { long n = sc(NR_WRITE, 1, (long)(ob + at), on - at, 0);
                      if (n <= 0) quit(120); at += n; }
    on = 0; }
static void put(char c, int hash) {
    if (on == (long)sizeof ob) flush();
    ob[on++] = c;
    if (hash) fnv = (fnv ^ (unsigned char)c) * 0x100000001b3ULL; }
static void put_dec(u64 v, int hash) {
    char t[24]; int k = 0; if (!v) t[k++] = '0';
    while (v) { t[k++] = (char)('0' + v % 10); v /= 10; }
    while (k) put(t[--k], hash); }
static void put_hex(u64 v, int hash) {
    for (int i = 15; i >= 0; i--) { int d = (int)((v >> (i * 4)) & 15);
                                    put((char)(d < 10 ? '0' + d : 'a' + d - 10), hash); } }
static void on_signal(int signo) {
    flush(); put('T', 0); put(' ', 0); put_dec((u64)signo, 0); put('\n', 0); flush();
    quit(128 + signo); }
static void restorer(void) { quit(126); }
static char alt_stack[65536];
static unsigned char ib[65536]; static long il, ip; static int ieof;
static int read_u64(u64 *out) {
    unsigned char t[8];
    for (int k = 0; k < 8; k++) {
        if (ip == il) {
            if (ieof) return k == 0 ? 0 : -1;
            il = sc(NR_READ, 0, (long)ib, sizeof ib, 0); ip = 0;
            if (il <= 0) { ieof = 1; il = 0; return k == 0 ? 0 : -1; }
        }
        t[k] = ib[ip++];
    }
    u64 x = 0; for (int k = 7; k >= 0; k--) x = (x << 8) | t[k];
    *out = x; return 1; }
static __attribute__((noreturn)) void malformed(int code) {
    flush(); put('E', 0); put(' ', 0); put_dec((u64)code, 0); put('\n', 0); flush(); quit(code); }
static void line(char tag, u64 index, u64 value) {
    put(tag, 1); put(' ', 1); put_dec(index, 1); put(' ', 1); put_hex(value, 1); put('\n', 1); }
"""

CARRIER_MAIN = r"""
static __attribute__((noinline)) void run(void) {
    u64 count = 0;
    for (;;) {
        u64 index, f, a[MAXARGS + 1];
        int r = read_u64(&index);
        if (r == 0) break;
        if (r < 0 || read_u64(&f) != 1) malformed(3);
        if (f >= NFUNCTIONS) malformed(4);
        for (int k = 0; k <= MAXARGS; k++) a[k] = 0;
        for (int k = 0; k < arity[f]; k++) if (read_u64(&a[k]) != 1) malformed(3);
        line('R', index, call_register(f, a));
        u64 exact;
        if (call_exact(f, a, &exact)) line('C', index, exact);
        count++;
    }
    put('E', 0); put('N', 0); put('D', 0); put(' ', 0); put_dec(count, 0); put(' ', 0);
    put_hex(fnv, 0); put('\n', 0); flush();
}
#if defined(__x86_64__)
__attribute__((force_align_arg_pointer))
#endif
void _start(void) {
    sc(NR_PRCTL, PR_SET_DUMPABLE, 0, 0, 0);
    struct kstack st = {alt_stack, 0, sizeof alt_stack};
    sc(NR_SIGALTSTACK, (long)&st, 0, 0, 0);
    static const int signals[5] = {4, 5, 8, 11, 7};  /* ILL TRAP FPE SEGV BUS */
    for (int i = 0; i < 5; i++) {
        struct ksigaction action;
        memset(&action, 0, sizeof action);
        action.handler = on_signal;
        action.flags = SA_ONSTACK;
#if !defined(__riscv)
        action.flags |= SA_RESTORER; action.restorer = restorer;
#endif
        if (sc(NR_RT_SIGACTION, signals[i], (long)&action, 0, 8) != 0) quit(121);
    }
    run();
    quit(0);
}
"""

C_TYPES = {"_Bool", "signed char", "unsigned char", "short", "unsigned short", "int",
           "unsigned int", "long long", "unsigned long long"}


def parse_c_prototype(text):
    """(result type, [param types]) of "<type> name(<types>)"."""
    found = re.match(r"^\s*(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)\((.*)\)\s*$", text)
    if not found:
        raise HarnessError("unreadable C prototype: " + text)
    result, _, params = found.groups()
    params = [p.strip() for p in params.split(",")] if params.strip() not in ("", "void") else []
    for item in [result] + params:
        if item not in C_TYPES:
            raise HarnessError("unexpected C type %r in %s" % (item, text))
    return result, params


def carrier_plan(functions):
    """[(name, metadata)] sorted by name: the function index of the blob. The
    order must not depend on how the metadata dict was built or re-read."""
    return sorted(functions.items())


def carrier_source(functions, module_label):
    """The carrier C for one module: every external function is declared with
    its register prototype (all u64) bound to its symbol, and called through
    it; where the metadata declares an exact C prototype, it is also called
    through that prototype (C lines)."""
    plan = carrier_plan(functions)
    max_args = max([len(meta["params"]) for _, meta in plan] + [1])
    lines = ["/* carrier for %s (generated by check_ocore_native_mir_route.py) */"
             % module_label.replace("*/", ""), CARRIER_RUNTIME]
    lines.append("#define NFUNCTIONS %d" % len(plan))
    lines.append("#define MAXARGS %d" % max_args)
    arities = [len(meta["params"]) for _, meta in plan]
    lines.append("static const unsigned char arity[%d] = {%s};" % (
        max(len(plan), 1), ", ".join(str(a) for a in arities) or "0"))
    for index, (name, meta) in enumerate(plan):
        if not re.match(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$", name):
            raise HarnessError("function name not usable as a symbol: %r" % name)
        params = ", ".join("u64" for _ in meta["params"]) or "void"
        if meta["result"] is None:
            lines.append('extern void f%d(%s) __asm__("%s");' % (index, params, name))
        else:
            lines.append('extern u64 f%d(%s) __asm__("%s");' % (index, params, name))
    lines.append("static u64 call_register(u64 f, const u64 *a) {")
    lines.append("    switch (f) {")
    for index, (name, meta) in enumerate(plan):
        args = ", ".join("a[%d]" % k for k in range(len(meta["params"])))
        if meta["result"] is None:
            lines.append("    case %d: f%d(%s); return 0;" % (index, index, args))
        else:
            lines.append("    case %d: return f%d(%s);" % (index, index, args))
    lines.append("    default: malformed(4);")
    lines.append("    }")
    lines.append("}")
    lines.append("static int call_exact(u64 f, const u64 *a, u64 *out) {")
    lines.append("    switch (f) {")
    for index, (name, meta) in enumerate(plan):
        if not meta.get("c_prototype_exact") or meta["result"] is None:
            continue
        result, params = parse_c_prototype(meta["c_prototype"])
        pointer = "%s (*)(%s)" % (result, ", ".join(params) or "void")
        # The exact prototype takes the clean argument: the raw image reduced
        # to the parameter width, then converted to the C type.
        args = ", ".join("(%s)(a[%d] & 0x%xULL)" % (t, k, mask(p["width"]))
                         for k, (t, p) in enumerate(zip(params, meta["params"])))
        lines.append("    case %d: *out = (u64)((%s)f%d)(%s); return 1;"
                     % (index, pointer, index, args))
    lines.append("    default: return 0;")
    lines.append("    }")
    lines.append("}")
    lines.append(CARRIER_MAIN)
    return "\n".join(lines) + "\n"


def vector_blob(plan, items):
    """Little-endian u64 records: index, function index, raw args."""
    position = {name: k for k, (name, _) in enumerate(plan)}
    words = []
    for index, vector in items:
        words.append(index)
        words.append(position[vector["function"]])
        words.extend(int(a) & MASK64 for a in vector["raw_args"])
    return struct.pack("<%dQ" % len(words), *words)


def validate_batch(exit_status, stdout, expected_register, expected_exact, timed_out=False):
    """Decide whether one batch run counts, and read its results.

    A batch counts only when the process exited 0 (no timeout), every line is
    well formed, the last line is "END <count> <fnv64>" with the count of
    records sent and the FNV-1a of the bytes of all R and C lines, and the set
    of R indices (and C indices) equals the expected set exactly. Returns
    {"valid", "problems", "register": {index: value}, "exact": {...}}; a
    short batch, a crash, a timeout or a missing END is invalid, never zero
    mismatches."""
    problems = []
    register, exact = {}, {}
    if timed_out:
        problems.append("timeout")
    if exit_status != 0:
        problems.append("exit status %s" % exit_status)
    data = stdout if isinstance(stdout, bytes) else stdout.encode()
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    else:
        problems.append("output does not end with a newline")
    end = None
    digest = FNV_OFFSET
    for number, raw in enumerate(lines):
        if end is not None:
            problems.append("line after END: %r" % raw[:80])
            break
        found = re.match(rb"^([RC]) (\d+) ([0-9a-f]{16})$", raw)
        if found:
            tag, index, value = found.group(1), int(found.group(2)), int(found.group(3), 16)
            target = register if tag == b"R" else exact
            if index in target:
                problems.append("duplicate %s line for vector %d" % (tag.decode(), index))
            target[index] = value
            digest = fnv_bytes(raw + b"\n", digest)
            continue
        found = re.match(rb"^END (\d+) ([0-9a-f]{16})$", raw)
        if found:
            end = (int(found.group(1)), int(found.group(2), 16))
            continue
        problems.append("malformed line %d: %r" % (number, raw[:80]))
    if end is None:
        problems.append("END line missing")
    else:
        if end[0] != len(expected_register):
            problems.append("END count %d, %d records sent" % (end[0], len(expected_register)))
        if end[1] != digest:
            problems.append("END fnv64 %016x, lines fold to %016x" % (end[1], digest))
    want = set(expected_register)
    if set(register) != want:
        missing = sorted(want - set(register))
        extra = sorted(set(register) - want)
        problems.append("R line set differs: %d missing (first %s), %d unexpected" % (
            len(missing), missing[:1], len(extra)))
    if set(exact) != set(expected_exact):
        problems.append("C line set differs: %d expected, %d present" % (
            len(expected_exact), len(exact)))
    return {"valid": not problems, "problems": problems, "register": register,
            "exact": exact}


def validate_trap(exit_status, stdout, signal_number, timed_out=False):
    """A trap vector passes only when its process printed exactly
    "T <signo>" for the declared signal and exited 128 + signo."""
    expected = b"T %d\n" % signal_number
    ok = (not timed_out and exit_status == 128 + signal_number and stdout == expected)
    return {"ok": ok, "exit": exit_status, "stdout": stdout.decode(errors="replace")[:200],
            "timed_out": timed_out, "expected_signal": signal_number}


# ---------------------------------------------------------------------------
# attestation


class AttestationError(Exception):
    def __init__(self, reason, detail=""):
        super().__init__("%s: %s" % (reason, detail) if detail else reason)
        self.reason = reason
        self.detail = detail


def zero_divisor_guards(receipt):
    return sum(1 for site in receipt.get("sites") or [] for guard in site.get("guards") or []
               if guard.get("kind") == "zero_divisor")


def attest_static(module_bytes, receipt, object_bytes, kept_assembly, target,
                  ocorec_sha256, module_abi):
    """Steps 1, 2 and 6 of attest(), which need no tool: receipt identity and
    bindings, the document digest, and the static zero-guard scan. Raises
    AttestationError with a named reason; returns the step log."""
    steps = []
    if receipt is None:
        raise AttestationError("receipt-missing")
    if not isinstance(receipt, dict) or receipt.get("format") != RECEIPT_FORMAT:
        raise AttestationError("receipt-format", "format is not " + RECEIPT_FORMAT)
    if receipt.get("scope") != RECEIPT_SCOPE:
        raise AttestationError("receipt-format", "unexpected scope")
    if receipt.get("route") != "mir":
        raise AttestationError("route-not-mir", "route is %r" % receipt.get("route"))
    if receipt.get("admitted") is not True:
        raise AttestationError("not-admitted", "refusals %s" % [
            r.get("code") for r in receipt.get("refusals") or []])
    if module_bytes is None:
        raise AttestationError("module-missing")
    if receipt.get("input_kind") != "native-ir" or receipt.get("input_sha256") != sha256(module_bytes):
        raise AttestationError("input-sha256-mismatch",
                               "receipt input is not this module")
    if receipt.get("compiler_sha256") != ocorec_sha256:
        raise AttestationError("compiler-sha256-mismatch",
                               "receipt compiler %s is not the ocorec this harness runs"
                               % str(receipt.get("compiler_sha256"))[:16])
    if receipt.get("ledger_sha256") != LEDGER_SHA256:
        raise AttestationError("ledger-sha256-mismatch")
    if receipt.get("lowering") != LOWERING_ID or receipt.get("profile") != PROFILE_ID:
        raise AttestationError("lowering-identity-mismatch")
    if receipt.get("target") != target:
        raise AttestationError("target-mismatch", "receipt target %r" % receipt.get("target"))
    source = receipt.get("source_target") or {}
    if source.get("abi") != module_abi:
        raise AttestationError("source-abi-mismatch")
    if receipt.get("declared_differences") != DECLARED_DIFFERENCES:
        raise AttestationError("declared-differences-mismatch")
    own = ASSEMBLER_TABLE.get((target, module_abi))
    if own is None:
        raise AttestationError("assembler-table-missing", "%s %s" % (target, module_abi))
    if receipt.get("assembler_argv") != own:
        raise AttestationError("assembler-argv-mismatch", json.dumps(receipt.get("assembler_argv")))
    if receipt.get("artifact_kind") != "object":
        raise AttestationError("artifact-kind-mismatch")
    if object_bytes is None:
        raise AttestationError("object-missing")
    if receipt.get("artifact_sha256") != sha256(object_bytes):
        raise AttestationError("artifact-sha256-mismatch", "object bytes differ from the receipt")
    if receipt.get("artifact_bytes") != len(object_bytes):
        raise AttestationError("artifact-bytes-mismatch")
    if kept_assembly is None:
        raise AttestationError("kept-assembly-missing")
    if receipt.get("assembly_sha256") != sha256(kept_assembly):
        raise AttestationError("assembly-sha256-mismatch", "kept assembly differs from the receipt")
    steps.append({"step": 1, "ok": True})
    document = receipt.get("mir_document")
    if not isinstance(document, str):
        raise AttestationError("mir-document-missing")
    if receipt.get("mir_document_sha256") != sha256(document.encode()):
        raise AttestationError("mir-document-sha256-mismatch")
    steps.append({"step": 2, "ok": True})
    try:
        proved = reference.scan_division_guards(document)
    except reference.GuardScanError as error:
        raise AttestationError("guard-scan-rejected", error.reason)
    sited = zero_divisor_guards(receipt)
    if proved != receipt.get("guarded_divisions") or proved != sited:
        raise AttestationError("guard-count-mismatch", "scan %d, guarded_divisions %s, "
                               "zero_divisor sites %d" % (proved, receipt.get("guarded_divisions"),
                                                          sited))
    steps.append({"step": 6, "ok": True, "proved_divisions": proved})
    # Rule accounting: the receipt's rules_used, the rules with a nonzero
    # rule_counts entry and the rules its site records name must be one set
    # (the counts themselves need not equal the number of sites). The
    # coverage gate reads the site records.
    used = receipt.get("rules_used")
    counts = receipt.get("rule_counts")
    sites = receipt.get("sites")
    if not isinstance(used, list) or not isinstance(counts, dict) or not isinstance(sites, list):
        raise AttestationError("rule-accounting-mismatch", "rules_used, rule_counts or sites "
                               "missing")
    site_rules = receipt_site_rules(receipt)
    counted = {rule for rule, number in counts.items() if number}
    if set(used) != counted or counted != site_rules:
        raise AttestationError("rule-accounting-mismatch", "rules_used %s, rule_counts %s, "
                               "sites %s" % (sorted(used), sorted(counted), sorted(site_rules)))
    steps.append({"step": "6b", "ok": True, "rules": sorted(site_rules)})
    return steps


def receipt_site_rules(receipt):
    """The set of ledger rules named by the receipt's site records."""
    out = set()
    for site in receipt.get("sites") or []:
        for rule in (site.get("rules") if isinstance(site, dict) else None) or []:
            out.add(rule)
    return out


def own_assembler_argv(target, abi, clang, source, output):
    table = ASSEMBLER_TABLE[(target, abi)]
    argv = [clang] + table[1:]
    return [source if a == "<in>" else output if a == "<out>" else a for a in argv]


def attest(module, receipt, object, kept_assembly, target, *, tools=None, work=None,
           emitter_object=None, emitter_status=None, rerun=True):
    """Independent attestation of one MIR-route object (design steps 1-8).

    `module`, `receipt`, `object` and `kept_assembly` are paths; `target` is
    the ocorec target. `tools` is {"runner": Runner, "ocorec": path, "clang":
    path, "ocorec_sha256": hex}; without "runner" only the static steps run. The static steps (1, 2 and the step 6 scan)
    run first; then 3 (plain-door --check), 4 (plain-door assembly equals the
    kept assembly), 5 (the harness's own assembler gives a byte-identical
    object), 7 (a second route run is byte-identical) and 8 (the emitter
    object differs). Any miss raises AttestationError (exit 31). Without
    tools, the run stops after the static steps with "tool-steps-not-run",
    which is never a pass."""
    def read(path):
        return Path(path).read_bytes() if path is not None and Path(path).is_file() else None

    module_bytes = read(module)
    receipt_bytes = read(receipt)
    receipt_document = None
    if receipt_bytes is not None:
        try:
            receipt_document = json.loads(receipt_bytes)
        except ValueError:
            raise AttestationError("receipt-format", "receipt is not JSON")
    module_abi = None
    if module_bytes is not None:
        try:
            module_abi = json.loads(module_bytes)["target"]["abi"]
        except (ValueError, KeyError, TypeError):
            raise AttestationError("module-unreadable")
    ocorec_sha256 = tools.get("ocorec_sha256") if tools is not None else None
    steps = attest_static(module_bytes, receipt_document, read(object), read(kept_assembly),
                          target, ocorec_sha256, module_abi)
    if tools is None or "runner" not in tools:
        raise AttestationError("tool-steps-not-run", "static steps passed; steps 3, 4, 5, 7 "
                               "and 8 need the tools")
    runner, ocorec, clang = tools["runner"], tools["ocorec"], tools["clang"]
    work = Path(work)
    if work.exists():
        # attest() never deletes a directory it did not create.
        raise HarnessError("attest work directory already exists")
    work.mkdir(parents=True)
    document = receipt_document["mir_document"]
    (work / "document.json").write_text(document)
    result = runner.run([ocorec, "--input-kind", "ocore-mir", "document.json", "--check"], work)
    if result["exit"] != 0 or not result["stdout"].decode(errors="replace").startswith("ok"):
        raise AttestationError("mir-check-failed", tail(result["stderr"]))
    steps.append({"step": 3, "ok": True})
    result = runner.run([ocorec, "--input-kind", "ocore-mir", "document.json", "--target", target,
                         "--emit", "asm", "-o", "replay.s"], work)
    if result["exit"] != 0:
        raise AttestationError("replay-assembly-failed", tail(result["stderr"]))
    if (work / "replay.s").read_bytes() != read(kept_assembly):
        raise AttestationError("replay-assembly-mismatch",
                               "plain-door assembly differs from the kept assembly")
    steps.append({"step": 4, "ok": True})
    fresh = work / "assemble"
    fresh.mkdir()
    shutil.copyfile(work / "replay.s", fresh / "replay.s")
    result = runner.run(own_assembler_argv(target, module_abi, clang, "replay.s", "replay.o"), fresh)
    if result["exit"] != 0:
        raise AttestationError("reassembly-failed", tail(result["stderr"]))
    if (fresh / "replay.o").read_bytes() != read(object):
        raise AttestationError("reassembly-object-mismatch",
                               "own re-assembly is not byte-identical to the object")
    steps.append({"step": 5, "ok": True})
    if rerun:
        again = work / "rerun"
        again.mkdir()
        shutil.copyfile(module, again / "module.native.json")
        stem = Path(object).stem
        result = runner.run([ocorec, "module.native.json", "--input-kind", "native-ir",
                             "--target", target, "--native-route", "mir", "--keep-asm",
                             "--native-route-receipt", "rerun.receipt.json",
                             "-o", stem + ".o"], again)
        if result["exit"] != 0:
            raise AttestationError("nondeterministic-route", "second run failed: "
                                   + tail(result["stderr"]))
        for produced, original in ((again / "rerun.receipt.json", receipt),
                                   (again / (stem + ".s"), kept_assembly),
                                   (again / (stem + ".o"), object)):
            if read(produced) != read(original):
                raise AttestationError("nondeterministic-route",
                                       "%s differs on a second run" % produced.name)
        steps.append({"step": 7, "ok": True})
    else:
        steps.append({"step": 7, "ok": None, "note": "not run"})
    if emitter_object is not None and Path(emitter_object).is_file():
        if file_sha256(emitter_object) == sha256(read(object)):
            raise AttestationError("not-distinct-from-emitter")
        steps.append({"step": 8, "ok": True})
    elif emitter_status == "not-required-failed":
        steps.append({"step": 8, "ok": None,
                      "note": "not applicable: the emitter is not required for this module "
                              "and failed as recorded"})
    else:
        raise AttestationError("emitter-object-missing", "step 8 needs the emitter object")
    return {"ok": True, "steps": steps}


# ---------------------------------------------------------------------------
# expectations and comparisons


def outcome_tuple(outcome):
    kind = outcome.get("outcome")
    if kind == "value":
        return ("value", int(outcome["bits"]))
    if kind == "trap":
        return ("trap", outcome.get("cause"))
    return (kind, None)


def digest_words(expected):
    kind, payload = expected
    if kind == "value":
        return (corpus.OUTCOME_TAGS["value"], payload)
    if kind == "trap" and payload in corpus.TRAP_CODES:
        return (corpus.OUTCOME_TAGS["trap"], corpus.TRAP_CODES[payload])
    raise HarnessError("outcome not admitted in the digest: %r" % (expected,))


def raw_vectors_document(entry):
    return {"format": corpus.INTERPRETER_FORMAT, "max_steps": corpus.MAX_STEPS,
            "vectors": [{"function": v["function"], "args": v["raw_args"]}
                        for v in entry["vectors"]]}


def compare_leg(leg, lane, entry, expected, batch, traps, markers):
    """Compare one executed leg with the expectations.

    Returns {"mismatches": [...], "full_register": [...], "executed_values",
    "executed_traps"}. Values compare at the result's value width; exact C
    lines likewise; on the mir leg, family 9 results whose metadata carries
    return_extension also compare in the full register; on the emitter leg
    those full-register differences are listed (D2) but are not mismatches."""
    mismatches, full_register = [], []
    functions = entry["functions"]
    executed_values = executed_traps = 0
    for index, vector in enumerate(entry["vectors"]):
        want = expected[index]
        meta = functions[vector["function"]]
        if want[0] == "trap":
            observed = traps.get(index)
            if observed is None:
                mismatches.append({"index": index, "problem": "trap vector not executed"})
                continue
            executed_traps += 1
            if not observed["ok"]:
                mismatches.append({"index": index, "function": vector["function"],
                                   "args": vector["raw_args"], "expected": list(want),
                                   "observed": observed})
            continue
        if not batch["valid"]:
            continue
        executed_values += 1
        width = meta["result"]["width"]
        full = batch["register"].get(index)
        if full is None or (full & mask(width)) != want[1]:
            mismatches.append({"index": index, "function": vector["function"],
                               "args": vector["raw_args"], "expected": list(want),
                               "observed_register": None if full is None else "%016x" % full})
            continue
        if index in batch["exact"] and (batch["exact"][index] & mask(width)) != want[1]:
            mismatches.append({"index": index, "function": vector["function"],
                               "args": vector["raw_args"], "expected": list(want),
                               "observed_exact_prototype": "%016x" % batch["exact"][index]})
            continue
        extension = meta.get("return_extension")
        if extension:
            extended = (sign_extend(want[1], extension["width"]) if extension["rule"] == "sign"
                        else want[1] & mask(extension["width"]))
            if full != extended:
                record = {"index": index, "function": vector["function"],
                          "rule": extension["rule"], "expected_register": "%016x" % extended,
                          "observed_register": "%016x" % full}
                if leg == "mir":
                    record["problem"] = "full register differs from abi.return_extension"
                    mismatches.append(record)
                else:
                    full_register.append(record)
    if not batch["valid"]:
        value_count = sum(1 for w in expected if w[0] == "value")
        if value_count:
            mismatches.append({"problem": "batch invalid: %s" % "; ".join(batch["problems"][:4]),
                               "value_vectors_not_compared": value_count})
    return {"mismatches": mismatches, "full_register": full_register,
            "executed_values": executed_values, "executed_traps": executed_traps}


def corrupt_injections(semantic_entries, lane="x86_64"):
    """In-memory corruptions for --corrupt-reference: in the first module of
    every family 1-9 on `lane`, the first value vector's expected value with
    bit 0 flipped; and in the second family 2 module, the first value vector
    expected as a division_by_zero trap instead. {(lane, family, name):
    {index: kind}}."""
    out, families = {}, {}
    for entry in semantic_entries:
        if entry["isa"] != lane:
            continue
        families.setdefault(entry["family"], []).append(entry)
    for family, entries in sorted(families.items()):
        first = entries[0]
        index = next(i for i, v in enumerate(first["vectors"]) if v["kind"] == "value")
        out.setdefault((lane, family, first["name"]), {})[index] = "flip-value"
    divrem = families.get("2-divrem", [])
    if len(divrem) > 1:
        second = divrem[1]
        index = next(i for i, v in enumerate(second["vectors"]) if v["kind"] == "value")
        out.setdefault((lane, "2-divrem", second["name"]), {})[index] = "value-to-trap"
    return out


def apply_corruption(expected, injections):
    expected = list(expected)
    for index, kind in injections.items():
        want = expected[index]
        if kind == "flip-value":
            expected[index] = ("value", want[1] ^ 1)
        else:
            expected[index] = ("trap", "division_by_zero")
    return expected


def corrupt_verdict(injected, detected, digest_mismatch, other_failures):
    """--corrupt-reference passes (exit 31) only when every injected vector
    was detected on every leg that compares it, the digest differs from the
    manifest's, and nothing else failed. `injected` is {key: {index: kind}};
    `detected` is {key: {leg: set(indices)}} of mismatching vectors."""
    problems = []
    if not digest_mismatch:
        problems.append("corrupted digest still equals the manifest")
    for key, indices in injected.items():
        legs = detected.get(key, {})
        if not legs:
            problems.append("no leg ran for %s" % (key,))
        for leg, found in legs.items():
            if set(found) != set(indices):
                problems.append("%s %s: detected %s, injected %s" % (
                    key, leg, sorted(found), sorted(indices)))
    for key, legs in detected.items():
        if key not in injected and any(legs.values()):
            problems.append("unexpected mismatch in %s" % (key,))
    problems.extend(other_failures)
    return (EXIT_ATTEST if not problems else EXIT_FAIL), problems


# ---------------------------------------------------------------------------
# module jobs (run in worker processes)


def module_dir(context, lane, family, name):
    return Path(context["output_dir"]) / "modules" / lane / family / name


def compile_route(runner, context, work, route, target, stem, receipt=True):
    argv = [context["tools"]["ocorec"], "module.native.json", "--input-kind", "native-ir",
            "--target", target, "--native-route", route, "--keep-asm"]
    if receipt:
        argv += ["--native-route-receipt", stem + ".receipt.json"]
    argv += ["-o", stem + ".o"]
    result = runner.run(argv, work)
    record = {"exit": result["exit"], "object": (work / (stem + ".o")).is_file(),
              "receipt": (work / (stem + ".receipt.json")).is_file()}
    if result["exit"] != 0:
        record["stderr"] = head_tail(result["stderr"])
    if record["receipt"]:
        document = json.loads((work / (stem + ".receipt.json")).read_text())
        record["admitted"] = document.get("admitted")
        record["route"] = document.get("route")
        record["refusals"] = [r.get("code") for r in document.get("refusals") or []]
        if document.get("admitted") and route == "mir":
            record["rule_counts"] = document.get("rule_counts")
            record["site_rules"] = sorted(receipt_site_rules(document))
            record["guarded_divisions"] = document.get("guarded_divisions")
    return record


def build_carrier(runner, context, lane, work, entry):
    plan = carrier_plan(entry["functions"])
    source = carrier_source(entry["functions"], "%s/%s/%s" % (entry["isa"], entry["family"],
                                                             entry["name"]))
    (work / "carrier.c").write_text(source)
    config = LANES[lane]
    argv = ([context["tools"]["clang"], "--target=" + config["clang_target"]]
            + config["carrier_flags"] + CARRIER_BASE_FLAGS + ["-c", "carrier.c", "-o", "carrier.o"])
    result = runner.run(argv, work)
    if result["exit"] != 0:
        return plan, {"ok": False, "stderr": tail(result["stderr"], 20)}
    return plan, {"ok": True}


def linker_flags(context):
    """The link flags: lld, and exactly the selected (pinned) ld.lld."""
    return CARRIER_LINK_FLAGS + ["--ld-path=" + context["tools"]["ld.lld"]]


def link_carrier(runner, context, lane, work, objects, output, symbols=(),
                 object_sha256=None):
    """Link the carrier with `objects` and bind the result to them.

    `object_sha256`, when given, is the digest the first object must still
    have right before the link (the attested object). After the link, the
    executable must contain every object's code as linked from it, and
    every name in `symbols` (the functions the carrier calls) must be a
    function of the first object (bind_executable). A binding miss returns
    {"ok": False, "binding_failure": reason}; it is never a pass."""
    config = LANES[lane]
    if object_sha256 is not None and file_sha256(work / objects[0]) != object_sha256:
        return {"ok": False, "binding_failure": "object-changed-before-link",
                "stderr": "%s is not the attested object" % objects[0]}
    argv = ([context["tools"]["clang"], "--target=" + config["clang_target"]]
            + config["carrier_flags"] + CARRIER_BASE_FLAGS + linker_flags(context)
            + ["carrier.o"] + list(objects) + ["-o", output])
    result = runner.run(argv, work)
    if result["exit"] != 0:
        return {"ok": False, "stderr": tail(result["stderr"], 20)}
    problem = check_elf_for_lane(work / output, lane)
    if problem:
        return {"ok": False, "stderr": "ELF check: " + problem}
    return bind_link(work, objects, output, symbols)


def bind_link(work, objects, output, symbols=()):
    executable = (work / output).read_bytes()
    bindings = []
    try:
        for number, name in enumerate(objects):
            bindings.append(dict(bind_executable((work / name).read_bytes(), executable,
                                                 symbols if number == 0 else ()),
                                 object=name))
    except BindingError as error:
        record = {"ok": False, "binding_failure": error.reason,
                  "stderr": "binding of %s to %s: %s" % (output, name, error)}
        (work / (output + ".binding.json")).write_text(json.dumps(record, indent=1,
                                                                  sort_keys=True) + "\n")
        return record
    (work / (output + ".binding.json")).write_text(json.dumps(
        {"ok": True, "bindings": bindings}, indent=1, sort_keys=True) + "\n")
    return {"ok": True, "bindings": bindings}


def runner_argv(context, lane, executable):
    kind = LANES[lane]["runner"]
    if kind == "native":
        if context["host_machine"] != HOST_MACHINE_FOR_NATIVE:
            raise HarnessError("native lane on a %s host" % context["host_machine"])
        return ["./" + executable]
    return [context["tools"][kind], "./" + executable]


def _exact_call(meta):
    return bool(meta.get("c_prototype_exact")) and meta["result"] is not None


def _challenge_value(rng, width):
    """One clean argument: random bits, a small value or a width boundary."""
    top = mask(width)
    roll = rng.random()
    if roll < 0.45:
        return rng.getrandbits(width) & top
    if roll < 0.75:
        return rng.randrange(0, 17) & top
    return rng.choice([0, 1, top, top >> 1, (top >> 1) + 1, 2 & top, (top - 1) & top])


def challenge_vectors(entry, rng, per_function=CHALLENGE_PER_FUNCTION,
                      candidates=CHALLENGE_CANDIDATES, max_steps=CHALLENGE_MAX_STEPS):
    """Fresh value vectors for every external function of `entry` that takes
    parameters and returns a value, drawn from `rng` under the corpus's own
    argument contract (raw register images extended per the attribute; junk
    above value_width only where the parameter has no attribute and is
    narrower than 64 bits). The expectation of each is the Python reference
    on the raw images, which must equal the reference on the clean args;
    a candidate that traps, does not terminate within `max_steps` or whose
    raw and clean outcomes differ is discarded and counted.

    Returns {"vectors": [{"function", "raw_args", "args"}], "expected":
    [("value", bits)], "capacity": number of functions that can be
    challenged, "per_function": {name: kept}, "discarded": {kind: n}}."""
    out = {"vectors": [], "expected": [], "capacity": 0, "per_function": {}, "discarded": {}}
    pool = []
    for name, meta in carrier_plan(entry["functions"]):
        if not meta["params"] or meta["result"] is None:
            continue
        out["capacity"] += 1
        out["per_function"][name] = 0
        for _ in range(candidates):
            raws, clean = [], []
            for p in meta["params"]:
                width = p["width"]
                value = _challenge_value(rng, width)
                raw = corpus.raw_image(value, width, p["attribute"])
                if width < 64 and p["attribute"] is None and rng.random() < 0.5:
                    low = mask(p.get("value_width", width))
                    raw = (rng.getrandbits(64) & ~low & MASK64) | (value & low)
                raws.append(raw)
                clean.append(raw & mask(width))
            pool.append({"function": name, "raw_args": [str(r) for r in raws],
                         "args": [str(c) for c in clean]})
    if not pool:
        return out
    document = {"format": corpus.INTERPRETER_FORMAT, "max_steps": max_steps}
    raw_results = reference.evaluate_vectors(entry["module"], dict(document, vectors=[
        {"function": v["function"], "args": v["raw_args"]} for v in pool]))["results"]
    clean_results = reference.evaluate_vectors(entry["module"], dict(document, vectors=[
        {"function": v["function"], "args": v["args"]} for v in pool]))["results"]
    for vector, raw, clean in zip(pool, raw_results, clean_results):
        if out["per_function"][vector["function"]] >= per_function:
            continue
        observed, again = outcome_tuple(raw), outcome_tuple(clean)
        if observed[0] != "value" or observed != again:
            kind = observed[0] if observed == again else "raw-clean-differ"
            out["discarded"][kind] = out["discarded"].get(kind, 0) + 1
            continue
        out["vectors"].append(vector)
        out["expected"].append(observed)
        out["per_function"][vector["function"]] += 1
    return out


def challenge_commitment(challenge):
    """SHA-256 of the challenge vectors and their expectations, recorded
    before execution; the vectors themselves are written only afterwards."""
    return sha256(json.dumps({"vectors": challenge["vectors"],
                              "expected": [list(e) for e in challenge["expected"]]},
                             sort_keys=True, separators=(",", ":")).encode())


def compare_challenge(leg, functions, challenge, batch):
    """Mismatches of the challenge vectors in one batch: the value at width,
    the exact C line where the function has one, and on the mir leg the full
    register where the function declares abi.return_extension. An invalid
    batch is a mismatch (never zero challenge mismatches)."""
    vectors = challenge["vectors"]
    if not vectors:
        return []
    if not batch["valid"]:
        return [{"problem": "batch invalid: challenge not compared",
                 "challenge_vectors_not_compared": len(vectors)}]
    out = []
    for k, (vector, want) in enumerate(zip(vectors, challenge["expected"])):
        meta = functions[vector["function"]]
        width = meta["result"]["width"]
        full = batch["register"].get(k)
        record = {"challenge": k, "function": vector["function"], "args": vector["raw_args"],
                  "expected": list(want)}
        if full is None or (full & mask(width)) != want[1]:
            out.append(dict(record, observed_register=None if full is None else "%016x" % full))
            continue
        if _exact_call(meta):
            exact = batch["exact"].get(k)
            if exact is None or (exact & mask(width)) != want[1]:
                out.append(dict(record, observed_exact_prototype=None if exact is None
                                else "%016x" % exact))
                continue
        extension = meta.get("return_extension")
        if extension and leg == "mir":
            extended = (sign_extend(want[1], extension["width"]) if extension["rule"] == "sign"
                        else want[1] & mask(extension["width"]))
            if full != extended:
                out.append(dict(record, problem="full register differs from "
                                "abi.return_extension", expected_register="%016x" % extended,
                                observed_register="%016x" % full))
    return out


def batch_labels(rng, declared, challenge_count):
    """The labels a batch is sent under. Without `rng` the declared vectors
    keep their corpus index (and there is no challenge). With `rng` every
    record, declared or challenge, gets a distinct random 64-bit label and
    the order is shuffled, so a carrier cannot look a result up by index.
    Returns [(label, kind, key)] in send order; kind is "v" (key = vector
    index) or "c" (key = challenge number)."""
    if rng is None:
        if challenge_count:
            raise HarnessError("a challenge needs random labels")
        return [(index, "v", index) for index in declared]
    used, items = set(), []
    for kind, keys in (("v", declared), ("c", range(challenge_count))):
        for key in keys:
            label = rng.getrandbits(64)
            while label in used:
                label = rng.getrandbits(64)
            used.add(label)
            items.append((label, kind, key))
    rng.shuffle(items)
    return items


def execute_leg(runner, context, lane, work, executable, plan, entry, expected, leg, tag,
                batch_timeout=None, trap_timeout=TRAP_TIMEOUT, challenge=None, rng=None):
    """Run the batch and every trap vector of one leg. Raw outputs are kept.
    A timeout fails the batch or the trap vector; it is never skipped.

    With `challenge` (challenge_vectors(); `rng` then labels the records),
    the challenge vectors travel in the same batch as the declared ones under
    random labels; only their commitment is written before the run, and
    their mismatches count as the leg's mismatches."""
    problem = check_elf_for_lane(work / executable, lane)
    if problem:
        raise HarnessError("refusing to execute %s: %s" % (executable, problem))
    argv = runner_argv(context, lane, executable)
    functions = entry["functions"]
    batch_items = [(i, v) for i, v in enumerate(entry["vectors"]) if expected[i][0] != "trap"]
    trap_items = [(i, v) for i, v in enumerate(entry["vectors"]) if expected[i][0] == "trap"]
    challenge = challenge if challenge is not None else {"vectors": [], "expected": []}
    if challenge["vectors"] and rng is None:
        raise HarnessError("a challenge needs random labels")
    sent = batch_labels(rng, [i for i, _ in batch_items], len(challenge["vectors"]))
    vector_of = {("v", i): v for i, v in batch_items}
    vector_of.update({("c", k): v for k, v in enumerate(challenge["vectors"])})
    blob = vector_blob(plan, [(label, vector_of[(kind, key)]) for label, kind, key in sent])
    exact_labels = [label for label, kind, key in sent
                    if _exact_call(functions[vector_of[(kind, key)]["function"]])]
    if challenge["vectors"]:
        commitment = challenge_commitment(challenge)
        (work / ("%s.challenge.commitment" % tag)).write_text(commitment + "\n")
    timeout = batch_timeout or (BATCH_TIMEOUT_BASE + BATCH_TIMEOUT_PER_VECTOR * len(sent))
    result = runner.run(argv, work, timeout=timeout, stdin=blob, carrier=True)
    (work / ("%s.batch.stdout" % tag)).write_bytes(result["stdout"])
    raw_batch = validate_batch(result["exit"], result["stdout"], [label for label, _, _ in sent],
                               exact_labels, result["timed_out"])
    batch = {"valid": raw_batch["valid"], "problems": raw_batch["problems"],
             "register": {}, "exact": {}}
    found = {"valid": raw_batch["valid"], "register": {}, "exact": {}}
    for label, kind, key in sent:
        target = batch if kind == "v" else found
        for field in ("register", "exact"):
            if label in raw_batch[field]:
                target[field][key] = raw_batch[field][label]
    batch_record = {"exit": result["exit"], "timed_out": result["timed_out"],
                    "seconds": round(result["seconds"], 3), "records": len(sent),
                    "declared_records": len(batch_items),
                    "challenge_records": len(challenge["vectors"]),
                    "valid": batch["valid"], "problems": batch["problems"],
                    "stderr": tail(result["stderr"])}
    markers = context["trap_markers"][lane][leg]
    traps, trap_log = {}, []
    trap_labels = {}
    for index, vector in trap_items:
        cause = expected[index][1]
        signal_number = markers[cause]["signal_number"]
        label = index if rng is None else rng.getrandbits(64)
        trap_labels[index] = label
        one = vector_blob(plan, [(label, vector)])
        result = runner.run(argv, work, timeout=trap_timeout, stdin=one, carrier=True,
                            record=False)
        observed = validate_trap(result["exit"], result["stdout"], signal_number,
                                 result["timed_out"])
        traps[index] = observed
        trap_log.append(dict(observed, index=index, cause=cause))
    with open(work / ("%s.traps.jsonl" % tag), "w") as handle:
        for item in trap_log:
            handle.write(json.dumps(item, sort_keys=True) + "\n")
    if rng is not None:
        # Written after the run: how to read the raw stdout back.
        (work / ("%s.labels.json" % tag)).write_text(json.dumps(
            {"batch": [["%016x" % label, kind, key] for label, kind, key in sent],
             "traps": {str(i): "%016x" % label for i, label in trap_labels.items()}},
            sort_keys=True) + "\n")
    if trap_items:
        runner.log.append({"cwd": relative_to_output(work, context),
                           "argv": [context["tool_names"].get(str(a), str(a)) for a in argv],
                           "note": "%d single-vector trap processes, one record each on stdin"
                                   % len(trap_items)})
    comparison = compare_leg(leg, lane, entry, expected, batch, traps, markers)
    challenge_mismatches = compare_challenge(leg, functions, challenge, found)
    if challenge["vectors"]:
        (work / ("%s.challenge.json" % tag)).write_text(json.dumps(
            {"commitment": commitment,
             "vectors": challenge["vectors"],
             "expected": [list(e) for e in challenge["expected"]],
             "observed_register": {str(k): "%016x" % v for k, v in found["register"].items()},
             "observed_exact": {str(k): "%016x" % v for k, v in found["exact"].items()},
             "mismatches": challenge_mismatches}, indent=1, sort_keys=True) + "\n")
    mismatches = comparison["mismatches"] + challenge_mismatches
    (work / ("%s.comparison.json" % tag)).write_text(json.dumps(
        {"batch": batch_record, "mismatches": mismatches,
         "full_register_d2": comparison["full_register"]}, indent=1, sort_keys=True) + "\n")
    indices = {m.get("index", -1) for m in mismatches}
    return {"batch": batch_record, "trap_vectors": len(trap_items),
            "trap_observations": trap_log,
            "batch_stdout_tail": result_tail(work / ("%s.batch.stdout" % tag)),
            "trap_failures": sum(1 for t in traps.values() if not t["ok"]),
            "executed_values": comparison["executed_values"],
            "executed_traps": comparison["executed_traps"],
            "declared_mismatch_count": len(comparison["mismatches"]),
            "challenge": {"vectors": len(challenge["vectors"]),
                          "compared": len(challenge["vectors"]) if found["valid"] else 0,
                          "mismatch_count": len(challenge_mismatches)},
            "mismatch_count": len(mismatches),
            "mismatches": mismatches[:20],
            # -1 stands for a mismatch with no vector index (an invalid batch
            # or a challenge vector), so it can never be mistaken for a clean leg.
            "mismatch_indices": sorted(indices),
            "full_register_d2_count": len(comparison["full_register"]),
            "full_register_d2": comparison["full_register"][:20]}


def result_tail(path, size=200):
    """The last bytes of a raw output file, decoded byte for byte (latin-1)."""
    return Path(path).read_bytes()[-size:].decode("latin-1")


SIGNAL_LINE = re.compile(r"(?:^|\n)T (\d+)\n$")


def kill_kind(executed):
    """How an executed mutant differs from the expectation, or why its run
    cannot count. Returns (kinds, problems): kinds is a sorted list from
    "value" (a value vector differs in a valid batch), "trap" (a trap vector
    did not raise its declared signal: another signal, a value, or a
    timeout), "timeout" (the batch was killed at its timeout) and "signal"
    (the batch ended with the carrier's own "T n" line and exit 128 + n).
    Any other invalid batch or trap process (a loader or emulator failure,
    a malformed or missing END without a signal line) is a problem: the
    mutant run is then an engine error, never a kill."""
    kinds, problems = set(), []
    batch = executed["batch"]
    if batch["valid"]:
        if executed["mismatch_count"] - executed["trap_failures"] > 0:
            kinds.add("value")
    elif batch["timed_out"]:
        kinds.add("timeout")
    else:
        found = SIGNAL_LINE.search(executed["batch_stdout_tail"])
        if found and batch["exit"] == 128 + int(found.group(1)):
            kinds.add("signal")
        else:
            problems.append("invalid batch without a timeout or a carrier signal line: %s"
                            % "; ".join(batch["problems"][:3]))
    for trap in executed["trap_observations"]:
        if trap["ok"]:
            continue
        stdout = trap["stdout"]
        found = re.match(r"^T (\d+)\n$", stdout)
        if trap["timed_out"]:
            kinds.add("trap")
        elif found and trap["exit"] == 128 + int(found.group(1)):
            kinds.add("trap")
        elif trap["exit"] == 0 and re.match(r"^R \d+ [0-9a-f]{16}\n(C \d+ [0-9a-f]{16}\n)?"
                                            r"END 1 [0-9a-f]{16}\n$", stdout):
            kinds.add("trap")
        else:
            problems.append("trap vector %s: exit %s, output %r" % (
                trap["index"], trap["exit"], trap["stdout"][:60]))
    return sorted(kinds), problems


def run_interpreter(runner, context, work, entry):
    (work / "interpreter.vectors.json").write_bytes(
        corpus.canonical(corpus.interpreter_vectors(entry)))
    result = runner.run([context["tools"]["interpreter"], "module.native.json",
                         "interpreter.vectors.json", "interpreter.results.json"], work)
    if result["exit"] != 0 or not (work / "interpreter.results.json").is_file():
        return None, {"exit": result["exit"], "stderr": tail(result["stderr"])}
    document = json.loads((work / "interpreter.results.json").read_text())
    return [outcome_tuple(o) for o in document.get("results") or []], {"exit": 0}


def module_rng(context, lane, family, name):
    """The challenge generator of one module: the run's seed (from the
    operating system's entropy, recorded in the report after the run) and
    the module's key. The seed never reaches a file before the run ends."""
    seed = context.get("challenge_seed")
    if not seed:
        raise HarnessError("no challenge seed in this run")
    return random.Random("%s/%s/%s/%s" % (seed, lane, family, name))


def module_job(context, entry, injections=None, expected_source="reference"):
    """All four legs for one module on one lane. Returns a summary record;
    raw material stays in the module directory."""
    lane = entry["lane"]
    work = module_dir(context, lane, entry["family"], entry["name"])
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    log = []
    runner = Runner(context, log)
    started = time.monotonic()
    record = {"lane": lane, "isa": LANES[lane]["isa"], "family": entry["family"],
              "name": entry["name"], "module_sha256": sha256(entry["module_bytes"]),
              "vectors": len(entry["vectors"]), "failures": [], "notes": []}
    (work / "module.native.json").write_bytes(entry["module_bytes"])
    (work / "vectors.json").write_bytes(corpus.canonical(
        {"functions": entry["functions"], "vectors": entry["vectors"]}))
    try:
        _module_job(context, entry, injections or {}, expected_source, work, runner, record)
    except HarnessError as error:
        record["failures"].append("harness error: %s" % error)
    record["seconds"] = round(time.monotonic() - started, 2)
    with open(work / "commands.jsonl", "w") as handle:
        for item in log:
            handle.write(json.dumps(item, sort_keys=True) + "\n")
    (work / "record.json").write_text(json.dumps(
        {k: v for k, v in record.items() if k not in ("lpy_words", "lint_words")},
        indent=1, sort_keys=True) + "\n")
    return record


def _module_job(context, entry, injections, expected_source, work, runner, record):
    lane = entry["lane"]
    target = LANES[lane]["target"]
    # L_py on the raw register images and on the clean args.
    lpy = lpy_clean = None
    try:
        lpy = [outcome_tuple(o) for o in reference.evaluate_vectors(
            entry["module"], raw_vectors_document(entry))["results"]]
        lpy_clean = [outcome_tuple(o) for o in corpus.reference_outcomes(entry, reference)]
    except (reference.Unsupported, reference.ReferenceInputError, corpus.ReferenceError_) as error:
        record["lpy"] = {"status": "refused", "detail": str(error)[:300]}
        if expected_source == "reference":
            record["failures"].append("L_py refused the module: %s" % str(error)[:200])
    if lpy is not None:
        differing = [i for i, (a, b) in enumerate(zip(lpy, lpy_clean)) if a != b]
        record["lpy"] = {"status": "ok", "raw_clean_differences": differing[:20]}
        if differing:
            record["failures"].append("L_py differs between raw and clean args on %d vectors"
                                      % len(differing))
        bad = [i for i, o in enumerate(lpy) if o[0] not in ("value", "trap")]
        if bad:
            record["failures"].append("L_py gave void or step_limit on %d vectors" % len(bad))
        (work / "lpy.results.json").write_text(json.dumps([list(o) for o in lpy]) + "\n")
    # L_int on the clean args.
    lint, lint_record = run_interpreter(runner, context, work, entry)
    record["lint"] = lint_record
    if lint is None:
        record["failures"].append("interpreter refused or failed: %s" % lint_record.get("stderr"))
    elif len(lint) != len(entry["vectors"]):
        record["failures"].append("interpreter gave %d results for %d vectors"
                                  % (len(lint), len(entry["vectors"])))
        lint = None
    if lint is not None:
        record["lint"]["step_limit"] = sum(1 for o in lint if o[0] == "step_limit")
        if record["lint"]["step_limit"]:
            record["failures"].append("interpreter step_limit on %d vectors (generator error)"
                                      % record["lint"]["step_limit"])
    # The expectation is the Python reference only. An executed leg (the
    # interpreter included) never supplies expected values: for family 10 a
    # module the reference refuses is a failure, not a switch to L_int.
    expected = lpy
    if expected_source != "reference":
        record["expected_source"] = "reference" if lpy is not None else "none"
        if lpy is None:
            record["failures"].append("L_py refused the family 10 module; the interpreter is "
                                      "not used as the expectation")
    if expected is None:
        record["failures"].append("no expectation for this module")
        return
    record["lpy_words"] = [digest_words(o) for o in lpy] if lpy is not None else None
    record["lint_words"] = ([digest_words(o) if o[0] in ("value", "trap") else (9, 9)
                             for o in lint] if lint is not None else None)
    if injections:
        expected = apply_corruption(expected, injections)
        record["injected"] = {str(k): v for k, v in injections.items()}
        record["lpy_words"] = [digest_words(o) for o in expected]
    detected = {}
    if lint is not None:
        lint_mismatch = [i for i, (a, b) in enumerate(zip(lint, expected)) if a != b]
        record["lint"]["mismatches"] = lint_mismatch[:20]
        record["lint"]["mismatch_count"] = len(lint_mismatch)
        detected["L_int"] = lint_mismatch
        if lint_mismatch:
            record["failures"].append("L_int differs from L_py on %d vectors" % len(lint_mismatch))
    # Carrier.
    plan, carrier = build_carrier(runner, context, lane, work, entry)
    record["carrier"] = carrier
    if not carrier["ok"]:
        record["failures"].append("carrier did not compile")
        return
    # L_old: the default emitter.
    emitter_required = entry["expected"].get("emitter") != "not-required"
    emitter = compile_route(runner, context, work, "emitter", target, "emitter")
    record["emitter_compile"] = emitter
    emitter_status = "ok"
    if emitter["exit"] != 0 or not emitter["object"]:
        if emitter_required:
            record["failures"].append("emitter route failed: %s" % emitter.get("stderr"))
            emitter_status = "failed"
        else:
            emitter_status = "not-required-failed"
            record["notes"].append("emitter not required (%s); it failed as recorded: %s" % (
                entry["expected"].get("emitter_reason", ""), emitter.get("stderr")))
    elif emitter.get("route") != "native-emitter" or emitter.get("admitted") is not True:
        record["failures"].append("emitter receipt is not an admitted native-emitter receipt")
        emitter_status = "failed"
    record["emitter_status"] = emitter_status if emitter_required else (
        "not-required-" + emitter_status if emitter_status == "ok" else emitter_status)
    # L_mir: the MIR route, attested before execution.
    mir = compile_route(runner, context, work, "mir", target, "mir")
    record["mir_compile"] = mir
    if mir["exit"] != 0 or not mir["object"] or mir.get("admitted") is not True:
        record["failures"].append("mir route did not produce an admitted object: %s"
                                  % mir.get("stderr"))
        mir_ok = False
    else:
        mir_ok = True
        try:
            attestation = attest(work / "module.native.json", work / "mir.receipt.json",
                                 work / "mir.o", work / "mir.s", target,
                                 tools={"runner": runner, "ocorec": context["tools"]["ocorec"],
                                        "clang": context["tools"]["clang"],
                                        "ocorec_sha256": context["ocorec_sha256"]},
                                 work=work / "attest",
                                 emitter_object=(work / "emitter.o") if emitter_status == "ok"
                                 else None,
                                 emitter_status=emitter_status if emitter_status != "ok" else None)
            record["attestation"] = {"ok": True, "steps": attestation["steps"]}
        except AttestationError as error:
            record["attestation"] = {"ok": False, "reason": error.reason, "detail": error.detail}
            record["failures"].append("attestation failed: %s" % error)
            mir_ok = False
        (work / "attest.json").write_text(json.dumps(record["attestation"], indent=1,
                                                     sort_keys=True) + "\n")
    legs = {}
    called = [name for name, _ in plan]
    if emitter_status == "ok":
        link = link_carrier(runner, context, lane, work, ["emitter.o"], "emitter.exe", called)
        record["emitter_binding"] = link.get("binding_failure") or ("ok" if link["ok"] else None)
        if not link["ok"]:
            record["failures"].append("emitter carrier did not link or bind: %s" % link["stderr"])
        else:
            legs["L_old"] = execute_leg(runner, context, lane, work, "emitter.exe", plan, entry,
                                        expected, "emitter", "emitter")
            legs["L_old"].pop("trap_observations")   # kept in emitter.traps.jsonl
    if mir_ok:
        # Execution is bound to attestation: the object is re-hashed against
        # the attested receipt right before the link, and the executable must
        # contain exactly that object's code (and differ from the emitter's).
        attested = json.loads((work / "mir.receipt.json").read_text())["artifact_sha256"]
        link = link_carrier(runner, context, lane, work, ["mir.o"], "mir.exe", called,
                            object_sha256=attested)
        record["mir_binding"] = link.get("binding_failure") or ("ok" if link["ok"] else None)
        if not link["ok"] and link.get("binding_failure"):
            record["failures"].append("attestation failed: executable-not-bound: %s"
                                      % link["stderr"])
        elif not link["ok"]:
            record["failures"].append("mir carrier did not link: %s" % link["stderr"])
        elif (work / "emitter.exe").is_file() and \
                (work / "emitter.exe").read_bytes() == (work / "mir.exe").read_bytes():
            record["mir_binding"] = "executable-not-distinct-from-emitter"
            record["failures"].append("attestation failed: executable-not-distinct-from-emitter")
        else:
            # The challenge is drawn only now, after the link: nothing on disk
            # before the run holds it or its expectations.
            rng = module_rng(context, lane, entry["family"], entry["name"])
            try:
                challenge = challenge_vectors(entry, rng)
            except (reference.Unsupported, reference.ReferenceInputError) as error:
                challenge = None
                record["failures"].append("execution challenge: the reference refused: %s"
                                          % str(error)[:200])
            if challenge is not None:
                record["challenge"] = {k: challenge[k] for k in ("capacity", "per_function",
                                                                 "discarded")}
                record["challenge"]["vectors"] = len(challenge["vectors"])
                if challenge["capacity"] and not challenge["vectors"]:
                    record["failures"].append(
                        "execution challenge: no value vector for any of %d parameterised "
                        "functions; L_mir execution is not tied to the object"
                        % challenge["capacity"])
                elif not challenge["capacity"]:
                    record["notes"].append("execution challenge: no function takes parameters "
                                           "and returns a value (no challenge capacity)")
                legs["L_mir"] = execute_leg(runner, context, lane, work, "mir.exe", plan, entry,
                                            expected, "mir", "mir", challenge=challenge,
                                            rng=rng)
                legs["L_mir"].pop("trap_observations")   # kept in mir.traps.jsonl
    record["legs"] = legs
    for leg, result in legs.items():
        detected[leg] = result["mismatch_indices"]
        gating = leg == "L_mir" or emitter_required
        if result["mismatch_count"] and gating:
            record["failures"].append("%s differs from L_py on %d vectors (%s)" % (
                leg, result["mismatch_count"], json.dumps(result["mismatches"][:2])[:400]))
        elif result["mismatch_count"]:
            record["notes"].append("%s (not required) differs on %d vectors" % (
                leg, result["mismatch_count"]))
    record["detected"] = detected


# ---------------------------------------------------------------------------
# mutants


class MutantEngineError(Exception):
    pass


class EquivalentSite(MutantEngineError):
    """A guard site whose edit would change nothing (its guarded result has
    no use): recorded as an excluded, equivalent site, never as an op."""


def _types(document):
    types = document["types"]
    try:
        boolean = types.index("Bool")
        u64 = types.index({"Int": {"signed": False, "bits": 64}})
    except ValueError:
        raise MutantEngineError("document lacks the Bool or u64 type")
    return boolean, u64


def _instruction(body, block, index):
    blocks = body["blocks"]
    if not (0 <= block < len(blocks)) or index is None or not (
            0 <= index < len(blocks[block]["instructions"])):
        return None, None
    item = blocks[block]["instructions"][index]
    name = next(iter(item))
    return name, item[name]


def _definitions(body):
    out = {}
    for b, block in enumerate(body["blocks"]):
        for i, item in enumerate(block["instructions"]):
            name = next(iter(item))
            fields = item[name]
            if isinstance(fields, dict) and "dst" in fields:
                out[fields["dst"]] = (b, i, name, fields)
    return out


def _successors(terminator):
    if isinstance(terminator, dict):
        if "Branch" in terminator:
            return [terminator["Branch"]["then_block"], terminator["Branch"]["else_block"]]
        if "Jump" in terminator:
            return [terminator["Jump"]]
    return []


def _is_trap_block(body, block):
    blocks = body["blocks"]
    return (0 <= block < len(blocks) and not blocks[block]["instructions"]
            and blocks[block]["terminator"] == "Unreachable")


def _replace_uses(body, old, new, dry=False):
    """Replace every use of value `old` by `new` in one body; returns the
    number of uses. With dry=True nothing is changed (the count only)."""
    if dry:
        body = copy.deepcopy(body)
    count = 0
    for block in body["blocks"]:
        for item in block["instructions"]:
            name = next(iter(item))
            fields = item[name]
            if name == "Binary":
                for key in ("lhs", "rhs"):
                    if fields[key] == old:
                        fields[key] = new
                        count += 1
            elif name == "Unary":
                if fields["operand"] == old:
                    fields["operand"] = new
                    count += 1
            elif name == "Cast":
                if fields["value"] == old:
                    fields["value"] = new
                    count += 1
            elif name == "Call":
                count += sum(1 for a in fields["args"] if a == old)
                fields["args"] = [new if a == old else a for a in fields["args"]]
            elif name == "Phi":
                for entry in fields["incoming"]:
                    if entry[1] == old:
                        entry[1] = new
                        count += 1
            elif name not in ("Const", "Load"):
                raise MutantEngineError("unknown instruction kind %s" % name)
        terminator = block["terminator"]
        if isinstance(terminator, dict):
            if "Branch" in terminator and terminator["Branch"]["condition"] == old:
                terminator["Branch"]["condition"] = new
                count += 1
            if "Return" in terminator and terminator["Return"] == old:
                terminator["Return"] = new
                count += 1
    return count


GUARD_MUTANTS = {
    "MZ": ("zero_divisor", None),
    "MO": ("signed_overflow", None),
    "MS": ("count_mask", None),
    "MW": ("width_mask", ("binary.add", "binary.sub", "binary.mul", "binary.shl")),
    "MN": ("width_mask", ("binary.a_shr", "binary.s_div", "binary.s_rem", "cast.s_ext",
                          "integer_abs")),
    "MI": ("i1_mask", None),
    "MX": ("sign_view", None),
    "ME": ("entry_mask", None),
    "MR": ("return_extension", None),
}
PER_SITE_MUTANTS = ("MB", "MP", "MC")
NOOP_CONTROL = "M0-noop"
MC_PAIR_LIMIT = 300


def plan_mutant(mutant, receipt):
    """The instances of one declared mutant for one receipt.

    Returns {"instances": [{"id", "ops"}], "unmatched": [...], "sites": n}.
    Guard mutants (all sites at once) give one instance with every op; MB,
    MP and MC give one instance per selected site or pair. A guard site whose
    instructions do not have the declared shape is listed in "unmatched"."""
    document = json.loads(receipt["mir_document"])
    names = [f["qualified_name"] for f in document["functions"]]
    bodies = document["bodies"]
    function_body = {}
    for index, body in enumerate(bodies):
        function_body[body["source"]] = index
    unmatched, ops, instances = [], [], []
    sites = 0
    if mutant in GUARD_MUTANTS:
        kind, constructs = GUARD_MUTANTS[mutant]
        for site in receipt.get("sites") or []:
            for guard in site.get("guards") or []:
                if guard["kind"] != kind:
                    continue
                if constructs is not None and site["construct"] not in constructs:
                    continue
                sites += 1
                body_index = function_body.get(site["function"])
                if body_index is None:
                    unmatched.append({"site": site, "problem": "no body for the function"})
                    continue
                body = bodies[body_index]
                where = {"function": names[site["function"]], "native_function":
                         site["native_function"], "construct": site["construct"],
                         "guard": guard}
                try:
                    ops.extend(_guard_ops(mutant, body, body_index, guard, where))
                except EquivalentSite as error:
                    unmatched.append(dict(where, excluded=str(error)))
                except MutantEngineError as error:
                    unmatched.append(dict(where, problem=str(error)))
        if ops:
            instances.append({"id": mutant, "ops": ops})
    elif mutant == "MB":
        zero_guards = {(site["function"], guard["mir_block"])
                       for site in receipt.get("sites") or []
                       for guard in site.get("guards") or []
                       if guard["kind"] == "zero_divisor"}
        for site in receipt.get("sites") or []:
            if site["construct"] != "terminator.branch":
                continue
            sites += 1
            body_index = function_body.get(site["function"])
            body = bodies[body_index]
            terminator = body["blocks"][site["mir_block"]]["terminator"]
            label = "MB:%s:b%d" % (names[site["function"]], site["mir_block"])
            if not (isinstance(terminator, dict) and "Branch" in terminator):
                unmatched.append({"site": label, "problem": "site block does not end in Branch"})
                continue
            branch = terminator["Branch"]
            if branch["then_block"] == branch["else_block"]:
                unmatched.append({"site": label, "excluded": "Branch(c,X,X): equivalent mutant"})
                continue
            if (site["function"], site["mir_block"]) in zero_guards:
                unmatched.append({"site": label, "excluded": "zero guard Branch"})
                continue
            instances.append({"id": label, "ops": [
                ["swap_branch", body_index, site["mir_block"]]]})
    elif mutant == "MP":
        for body_index, body in enumerate(bodies):
            predecessors = {}
            for b, block in enumerate(body["blocks"]):
                for s in _successors(block["terminator"]):
                    predecessors.setdefault(s, []).append(b)
            for header, block in enumerate(body["blocks"]):
                phis = [i for i, item in enumerate(block["instructions"]) if "Phi" in item]
                if len(phis) < 2:
                    continue
                for pred in sorted(set(predecessors.get(header, []))):
                    if pred < header:
                        continue
                    inputs = []
                    for i in phis:
                        incoming = block["instructions"][i]["Phi"]["incoming"]
                        position = next((k for k, e in enumerate(incoming) if e[0] == pred), None)
                        inputs.append((i, position,
                                       None if position is None else incoming[position][1]))
                    for x in range(len(inputs)):
                        for y in range(x + 1, len(inputs)):
                            (i, pi, vi), (j, pj, vj) = inputs[x], inputs[y]
                            if pi is None or pj is None:
                                continue
                            sites += 1
                            label = "MP:%s:b%d:p%d:i%d-i%d" % (
                                names[body["source"]], header, pred, i, j)
                            if vi == vj:
                                unmatched.append({"site": label, "excluded": "same input"})
                                continue
                            instances.append({"id": label, "ops": [
                                ["swap_phi", body_index, header, i, pi, j, pj]]})
    elif mutant == "MC":
        for site in receipt.get("sites") or []:
            if site["construct"] != "terminator.switch":
                continue
            body_index = function_body.get(site["function"])
            body = bodies[body_index]
            tests = _switch_chain(body, site["mir_block"])
            ordered = sorted(tests)
            pairs = [(a, b) for x, a in enumerate(ordered) for b in ordered[x + 1:]
                     if a[1] != b[1]]
            sites += len(pairs)
            if not pairs:
                unmatched.append({"site": "MC:%s:b%d" % (names[site["function"]],
                                                        site["mir_block"]),
                                  "excluded": "fewer than two distinct test destinations"})
                continue
            step = max(1, len(pairs) // MC_PAIR_LIMIT)
            for a, b in pairs[::step]:
                label = "MC:%s:b%d-b%d" % (names[site["function"]], a[0], b[0])
                instances.append({"id": label, "ops": [
                    ["swap_targets", body_index, a[0], b[0]]]})
    else:
        raise MutantEngineError("unknown mutant %s" % mutant)
    return {"instances": instances, "unmatched": unmatched, "sites": sites}


def _switch_chain(body, start):
    """[(block, destination)] of the equality-test chain of a lowered switch."""
    tests, seen, subject = [], set(), None
    block_index = start
    while block_index not in seen and 0 <= block_index < len(body["blocks"]):
        seen.add(block_index)
        block = body["blocks"][block_index]
        terminator = block["terminator"]
        if not (isinstance(terminator, dict) and "Branch" in terminator):
            break
        condition = terminator["Branch"]["condition"]
        test = None
        for item in block["instructions"]:
            if "Binary" in item and item["Binary"]["dst"] == condition and \
                    item["Binary"]["op"] == "Eq":
                test = item["Binary"]
        if test is None:
            break
        if subject is None:
            subject = test["lhs"]
        elif test["lhs"] != subject or len(block["instructions"]) != 1:
            break
        tests.append((block_index, terminator["Branch"]["then_block"]))
        block_index = terminator["Branch"]["else_block"]
    return tests


def _guard_ops(mutant, body, body_index, guard, where):
    name, fields = _instruction(body, guard["mir_block"], guard["mir_instruction"])
    g = guard["guarded_value"]
    if name is None:
        raise MutantEngineError("guard names no instruction")
    definitions = _definitions(body)
    if mutant == "MZ":
        if not (name == "Binary" and fields["op"] == "Eq" and fields["lhs"] == g):
            raise MutantEngineError("zero_divisor guard is not Eq(g, z)")
        terminator = body["blocks"][guard["mir_block"]]["terminator"]
        if not (isinstance(terminator, dict) and "Branch" in terminator
                and terminator["Branch"]["condition"] == fields["dst"]
                and _is_trap_block(body, terminator["Branch"]["then_block"])):
            raise MutantEngineError("guard block does not end in Branch(e, TRAP, C)")
        return [["jump", body_index, guard["mir_block"], terminator["Branch"]["else_block"]]]
    if mutant == "MO":
        if not (name == "Binary" and fields["op"] == "Add" and fields["lhs"] == g):
            raise MutantEngineError("signed_overflow guard is not Add(g, Add(ov, ov))")
        casts = [(b, i) for value, (b, i, kind, f) in definitions.items()
                 if kind == "Cast" and f["value"] == fields["dst"]]
        if not casts:
            raise MutantEngineError("no Cast of the corrected divisor")
        return [["set_field", body_index, b, i, "value", g] for b, i in casts]
    if mutant == "MS":
        masked = {f["dst"] for (b, i, kind, f) in definitions.values()
                  if kind == "Binary" and f["op"] == "BitAnd" and f["lhs"] == g}
        if not masked:
            raise MutantEngineError("no BitAnd of the raw count")
        counts = set(masked)
        for (b, i, kind, f) in definitions.values():
            if kind == "Phi" and any(e[1] in masked for e in f["incoming"]) and all(
                    e[1] in masked or e[1] == g for e in f["incoming"]):
                counts.add(f["dst"])
        shifts = [(b, i) for (b, i, kind, f) in definitions.values()
                  if kind == "Binary" and f["op"] in ("ShiftLeft", "ShiftRight")
                  and f["rhs"] in counts]
        if not shifts:
            raise MutantEngineError("no shift reads the masked count")
        return [["set_field", body_index, b, i, "rhs", g] for b, i in shifts]
    if mutant in ("MW", "MN", "ME"):
        if not (name == "Binary" and fields["op"] == "BitAnd" and fields["lhs"] == g):
            raise MutantEngineError("guard is not BitAnd(v, mask)")
        if _replace_uses(body, fields["dst"], g, dry=True) == 0:
            raise EquivalentSite("the masked value has no use")
        return [["replace_uses", body_index, fields["dst"], g]]
    if mutant == "MI":
        if not (name == "Binary" and fields["op"] == "BitAnd" and fields["lhs"] == g):
            raise MutantEngineError("i1_mask guard is not BitAnd(v, 1)")
        constant = definitions.get(fields["rhs"])
        if not (constant and constant[2] == "Const" and constant[3]["value"] == 1):
            raise MutantEngineError("i1_mask guard does not AND with the constant 1")
        return [["i1_cast", body_index, guard["mir_block"], guard["mir_instruction"]]]
    if mutant in ("MX", "MR"):
        if not (name == "Binary" and fields["op"] == "BitXor" and fields["lhs"] == g):
            raise MutantEngineError("guard is not BitXor(v, h)")
        subs = [f["dst"] for (b, i, kind, f) in definitions.values()
                if kind == "Binary" and f["op"] == "Sub" and f["lhs"] == fields["dst"]
                and f["rhs"] == fields["rhs"]]
        if len(subs) != 1:
            raise MutantEngineError("expected one Sub(BitXor(v, h), h), found %d" % len(subs))
        if _replace_uses(body, subs[0], g, dry=True) == 0:
            raise EquivalentSite("the sign-extended value has no use")
        return [["replace_uses", body_index, subs[0], g]]
    raise MutantEngineError("no guard rule for %s" % mutant)


def apply_mutant(document, ops):
    """Apply edit ops to a parsed ocore-mir-v1 document (a deep copy).

    Every op must change the document: an op that changes nothing (a jump
    to the block's own successor shape, a set_field to the value already
    there, a replace_uses that replaces no use, a swap of equal values) or
    an op listed twice raises MutantEngineError, so a no-op can never hide
    inside a mutant that other modules or ops kill."""
    document = copy.deepcopy(document)
    boolean, u64 = _types(document)
    bodies = document["bodies"]
    replacements = []
    seen = set()
    for op in ops:
        key = json.dumps(op)
        if key in seen:
            raise MutantEngineError("op listed twice: %s" % key)
        seen.add(key)
        before = json.dumps(bodies[op[1]], sort_keys=True)
        kind = op[0]
        if kind == "jump":
            _, b, block, target = op
            bodies[b]["blocks"][block]["terminator"] = {"Jump": target}
        elif kind == "set_field":
            _, b, block, index, field, value = op
            item = bodies[b]["blocks"][block]["instructions"][index]
            item[next(iter(item))][field] = value
        elif kind == "replace_uses":
            _, b, old, new = op
            if _replace_uses(bodies[b], old, new) == 0:
                raise MutantEngineError("replace_uses %s -> %s replaces no use" % (old, new))
        elif kind == "i1_cast":
            replacements.append(op)
        elif kind == "swap_branch":
            _, b, block = op
            branch = bodies[b]["blocks"][block]["terminator"]["Branch"]
            branch["then_block"], branch["else_block"] = branch["else_block"], branch["then_block"]
        elif kind == "swap_phi":
            _, b, block, i, pi, j, pj = op
            instructions = bodies[b]["blocks"][block]["instructions"]
            a = instructions[i]["Phi"]["incoming"][pi]
            c = instructions[j]["Phi"]["incoming"][pj]
            a[1], c[1] = c[1], a[1]
        elif kind == "swap_targets":
            _, b, first, second = op
            x = bodies[b]["blocks"][first]["terminator"]["Branch"]
            y = bodies[b]["blocks"][second]["terminator"]["Branch"]
            x["then_block"], y["then_block"] = y["then_block"], x["then_block"]
        else:
            raise MutantEngineError("unknown op %s" % kind)
        if kind != "i1_cast" and json.dumps(bodies[op[1]], sort_keys=True) == before:
            raise MutantEngineError("op changes nothing: %s" % key)
    # Instruction insertions last, highest index first, so recorded indices
    # stay valid while the other ops apply.
    for op in sorted(replacements, key=lambda o: (o[1], o[2], o[3]), reverse=True):
        _, b, block, index = op
        body = bodies[b]
        fields = body["blocks"][block]["instructions"][index]["Binary"]
        fresh = len(body["values"])
        body["values"].append(boolean)
        body["blocks"][block]["instructions"][index:index + 1] = [
            {"Cast": {"dst": fresh, "value": fields["lhs"], "from": u64, "to": boolean}},
            {"Cast": {"dst": fields["dst"], "value": fresh, "from": boolean, "to": u64}}]
    return document


def mutant_job(context, task):
    """Run one mutant instance on one module: edit the receipt's document,
    compile it through the plain MIR door, assemble with the harness's own
    argv, link the module's carrier and run every vector."""
    lane, family, name = task["lane"], task["family"], task["name"]
    base = module_dir(context, lane, family, name)
    work = (Path(context["output_dir"]) / "mutants" / task["mutant"] / lane / family / name
            / task["slug"])
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    log = []
    runner = Runner(context, log)
    record = {"mutant": task["mutant"], "instance": task["instance"], "lane": lane,
              "isa": LANES[lane]["isa"], "family": family, "name": name}
    try:
        receipt = json.loads((base / "mir.receipt.json").read_text())
        vectors = json.loads((base / "vectors.json").read_text())
        expected = [tuple(x) for x in json.loads((base / "lpy.results.json").read_text())]
        entry = {"isa": lane, "family": family, "name": name,
                 "functions": vectors["functions"], "vectors": vectors["vectors"]}
        original = json.loads(receipt["mir_document"])
        document = apply_mutant(original, task["ops"])
        text = canonical_mir(document)
        (work / "mutant.mir.json").write_text(text)
        if task["mutant"] != NOOP_CONTROL and (not task["ops"]
                                               or text == canonical_mir(original)):
            raise MutantEngineError("the mutated document equals the original")
        try:
            reference.scan_division_guards(text)
            record["scan"] = "accepts"
        except reference.GuardScanError as error:
            record["scan"] = "rejects"
            record["scan_reason"] = error.reason
        target = LANES[lane]["target"]
        ocorec = context["tools"]["ocorec"]
        result = runner.run([ocorec, "--input-kind", "ocore-mir", "mutant.mir.json", "--check"],
                            work)
        if result["exit"] != 0:
            record["outcome"] = "engine-error"
            record["detail"] = "plain MIR door refused the mutated document: " + tail(
                result["stderr"])
            return _finish_mutant(work, log, record)
        result = runner.run([ocorec, "--input-kind", "ocore-mir", "mutant.mir.json", "--target",
                             target, "--emit", "asm", "-o", "mutant.s"], work)
        if result["exit"] != 0:
            record["outcome"] = "engine-error"
            record["detail"] = "plain MIR door did not compile: " + tail(result["stderr"])
            return _finish_mutant(work, log, record)
        abi = json.loads((base / "module.native.json").read_text())["target"]["abi"]
        result = runner.run(own_assembler_argv(target, abi, context["tools"]["clang"],
                                               "mutant.s", "mutant.o"), work)
        if result["exit"] != 0:
            record["outcome"] = "engine-error"
            record["detail"] = "assembly failed: " + tail(result["stderr"])
            return _finish_mutant(work, log, record)
        shutil.copyfile(base / "carrier.o", work / "carrier.o")
        plan = carrier_plan(entry["functions"])
        link = link_carrier(runner, context, lane, work, ["mutant.o"], "mutant.exe",
                            [name for name, _ in plan])
        if not link["ok"]:
            record["outcome"] = "engine-error"
            record["detail"] = "link or binding failed: " + link["stderr"]
            return _finish_mutant(work, log, record)
        # A mutant may not terminate (an edited loop or branch). Its batch gets
        # 30 s plus twenty times the clean MIR batch's time; a timeout is an
        # execution difference, recorded as such.
        clean = json.loads((base / "record.json").read_text())
        clean_seconds = ((clean.get("legs") or {}).get("L_mir") or {}).get("batch", {}).get(
            "seconds") or BATCH_TIMEOUT_BASE
        executed = execute_leg(runner, context, lane, work, "mutant.exe", plan, entry, expected,
                               "mir", "mutant", batch_timeout=30.0 + 20.0 * clean_seconds,
                               trap_timeout=15.0)
        record["batch_timeout_seconds"] = round(30.0 + 20.0 * clean_seconds, 1)
        kinds, problems = kill_kind(executed)
        record["execution"] = {"batch_valid": executed["batch"]["valid"],
                               "batch_problems": executed["batch"]["problems"][:4],
                               "mismatch_count": executed["mismatch_count"],
                               "first_mismatches": executed["mismatches"][:3],
                               "trap_failures": executed["trap_failures"],
                               "kill_kinds": kinds, "problems": problems[:4]}
        differs = bool(kinds)
        record["execution_differs"] = differs
        if problems:
            # An invalid run that is not a timeout or a carrier-reported
            # signal cannot count as a kill (nor as a survival).
            record["outcome"] = "engine-error"
            record["detail"] = "execution infrastructure: " + "; ".join(problems[:2])
        else:
            record["outcome"] = ("killed-by-execution" if differs else "killed-by-scan-only"
                                 if record["scan"] == "rejects" else "survives")
        for path in ("mutant.exe", "carrier.o"):
            (work / path).unlink()
    except (HarnessError, MutantEngineError, OSError, ValueError, KeyError) as error:
        record["outcome"] = "engine-error"
        record["detail"] = "%s: %s" % (type(error).__name__, error)
    return _finish_mutant(work, log, record)


def _finish_mutant(work, log, record):
    with open(work / "commands.jsonl", "w") as handle:
        for item in log:
            handle.write(json.dumps(item, sort_keys=True) + "\n")
    (work / "record.json").write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    return record


OUTCOME_ORDER = {"killed-by-execution": 0, "killed-by-scan-only": 1, "survives": 2,
                 "no-site": 3, "engine-error": 4}


def aggregate_mutant(mutant, observations, planned_modules):
    """The outcome of one mutant on one ISA from its observations.

    Guard mutants (one instance per module, all sites at once): killed by
    execution when any module's execution differs; otherwise killed by the
    scan when any mutated document fails the scan; otherwise survives.
    MB, MP and MC (one mutant per site or pair): the worst instance outcome,
    so the declared killed-by-execution holds only when every instance is
    killed by execution. An engine error is never a kill."""
    if not observations:
        return "no-site"
    outcomes = [o["outcome"] for o in observations]
    if "engine-error" in outcomes:
        return "engine-error"
    if mutant in PER_SITE_MUTANTS:
        return max(outcomes, key=lambda o: OUTCOME_ORDER[o])
    if "killed-by-execution" in outcomes:
        return "killed-by-execution"
    if "killed-by-scan-only" in outcomes:
        return "killed-by-scan-only"
    return "survives"


# ---------------------------------------------------------------------------
# frame table


_IMMEDIATE = r"#?(-?(?:0x[0-9a-fA-F]+|\d+))"


def _int(text):
    return int(text, 0)


def frame_adjustments(asm_text, isa):
    """{function: {"bytes", "method", "prologue"}}: the stack adjustment of
    each function's prologue, read from its assembly.

    The prologue is read up to the first label or branch. Explicit stack
    decrements count (x86-64: push = 8 and "sub rsp, N"; AArch64: "stp ...,
    [sp, #-N]!" and "sub sp, sp, #N[, lsl #12]"; RV64: "addi sp, sp, -N"),
    with "sub sp, REG" resolved from a constant loaded into REG in the
    prologue. When the prologue ends at a stack-probe loop (the default
    emitter), the probe register's constant is the probed frame size and the
    method is "probe-loop"; otherwise "static". The raw prologue lines are
    kept so the figure can be checked by hand."""
    functions, current, lines = {}, None, []
    for line in asm_text.splitlines():
        typed = re.match(r"^\s*\.type\s+([^,\s]+)\s*,\s*@function", line)
        if typed:
            current = typed.group(1)
            functions[current] = []
            continue
        if current is not None:
            functions[current].append(line)
    out = {}
    for name, body in functions.items():
        constants, total, method, prologue = {}, 0, "static", []
        started = False
        stop_index = len(body)
        for index, raw in enumerate(body):
            line = raw.strip()
            if not line or line.startswith(".cfi") or line.startswith("#") or line.startswith("//"):
                continue
            if line == name + ":":
                started = True
                continue
            if not started:
                continue
            if re.match(r"^[.\w$]+:$", line):
                stop_index = index
                break
            if re.match(r"^(b|jmp|j|bl|call|ret|beqz|bnez|cbz|cbnz|b\.\w+|j\w+)\s", line + " ") \
                    and not line.startswith(("bl ", "call ")):
                stop_index = index
                break
            prologue.append(line)
            total += _decrement(line, isa, constants)
        else:
            stop_index = len(body)
        # A probe loop: the stack is lowered by the register loaded before it.
        if stop_index < len(body) and re.match(r"^\s*[.\w$]+:\s*$", body[stop_index]):
            for raw in body[stop_index:stop_index + 40]:
                found = re.match(r"^\s*sub\s+(?:rsp|sp),\s*(?:sp,\s*)?([a-z]\w*)\s*$", raw)
                if found and found.group(1) in constants and found.group(1) not in ("sp", "rsp"):
                    total += constants[found.group(1)]
                    method = "probe-loop"
                    break
        out[name] = {"bytes": total, "method": method, "prologue": prologue[:16]}
    return out


def _decrement(line, isa, constants):
    if isa == "x86_64":
        found = re.match(r"^mov\s+(\w+),\s*" + _IMMEDIATE + r"$", line)
        if found:
            constants[found.group(1)] = _int(found.group(2))
        if re.match(r"^push\w?\s", line):
            return 8
        found = re.match(r"^sub\s+rsp,\s*" + _IMMEDIATE + r"$", line) or \
            re.match(r"^subq?\s+\$(\d+),\s*%rsp$", line)
        return _int(found.group(1)) if found else 0
    if isa == "aarch64":
        found = re.match(r"^movz\s+(x\d+),\s*" + _IMMEDIATE + r"(?:,\s*lsl\s*#(\d+))?$", line)
        if found:
            constants[found.group(1)] = _int(found.group(2)) << int(found.group(3) or 0)
        found = re.match(r"^movk\s+(x\d+),\s*" + _IMMEDIATE + r",\s*lsl\s*#(\d+)$", line)
        if found and found.group(1) in constants:
            constants[found.group(1)] |= _int(found.group(2)) << int(found.group(3))
        found = re.match(r"^stp\s+\S+,\s*\S+,\s*\[sp,\s*#-(\d+)\]!$", line)
        if found:
            return int(found.group(1))
        found = re.match(r"^sub\s+sp,\s*sp,\s*" + _IMMEDIATE + r"(?:,\s*lsl\s*#(\d+))?$", line)
        if found:
            return _int(found.group(1)) << int(found.group(2) or 0)
        found = re.match(r"^sub\s+sp,\s*sp,\s*(x\d+)$", line)
        if found and found.group(1) in constants:
            return constants[found.group(1)]
        return 0
    found = re.match(r"^li\s+(\w+),\s*" + _IMMEDIATE + r"$", line)
    if found:
        constants[found.group(1)] = _int(found.group(2))
    found = re.match(r"^lui\s+(\w+),\s*" + _IMMEDIATE + r"$", line)
    if found:
        constants[found.group(1)] = _int(found.group(2)) << 12
    found = re.match(r"^addiw?\s+(\w+),\s*(\w+),\s*" + _IMMEDIATE + r"$", line)
    if found and found.group(1) == found.group(2) and found.group(1) in constants:
        constants[found.group(1)] += _int(found.group(3))
    found = re.match(r"^addi\s+sp,\s*sp,\s*-(\d+)$", line)
    if found:
        return int(found.group(1))
    found = re.match(r"^sub\s+sp,\s*sp,\s*(\w+)$", line)
    if found and found.group(1) in constants:
        return constants[found.group(1)]
    return 0


FRAME_MODULES = (("8-control-calls", "switches"), ("3-shift", "shift-w64"),
                 ("3-shift", "shift-w7"), ("6-select-freeze-const", "select-freeze-const"),
                 ("7-owned", "owned-unary"))


def frame_table(context):
    table = {}
    for lane in PRIMARY_ISAS:
        for family, name in FRAME_MODULES:
            work = module_dir(context, lane, family, name)
            row = {}
            for leg in ("mir", "emitter"):
                path = work / ("%s.s" % leg)
                row[leg] = frame_adjustments(path.read_text(), lane) if path.is_file() else None
            table.setdefault(lane, {})["%s/%s" % (family, name)] = row
    return table


# ---------------------------------------------------------------------------
# negative controls (run in the main process; no carrier executes here)


def control_wrong_target(context, runner, entries):
    """Each primary module ISA against the two other targets on both routes."""
    results, failures = [], []
    base = Path(context["output_dir"]) / "controls" / "wrong-target"
    for entry in entries:
        for target in sorted(ISA_BY_TARGET):
            if target == LANES[entry["lane"]]["target"]:
                continue
            work = base / ("%s-on-%s" % (entry["lane"], ISA_BY_TARGET[target]))
            if work.exists():
                shutil.rmtree(work)
            work.mkdir(parents=True)
            (work / "module.native.json").write_bytes(entry["module_bytes"])
            mir = compile_route(runner, context, work, "mir", target, "mir")
            emitter = compile_route(runner, context, work, "emitter", target, "emitter")
            ok_mir = (mir["exit"] == 1 and not mir["object"] and mir["receipt"]
                      and mir.get("admitted") is False and "target-mismatch" in mir["refusals"])
            ok_emitter = emitter["exit"] == 1 and not emitter["object"] and not emitter["receipt"]
            record = {"module": "%s/%s/%s" % (entry["lane"], entry["family"], entry["name"]),
                      "target": target, "mir": mir, "emitter": emitter,
                      "ok": ok_mir and ok_emitter}
            results.append(record)
            if not record["ok"]:
                failures.append("wrong-target %s on %s" % (record["module"], target))
    return results, failures


def control_family12(context, runner, entries, documented):
    results, failures = [], []
    for entry in entries:
        work = (Path(context["output_dir"]) / "controls" / "family12" / entry["isa"]
                / entry["name"])
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        (work / "module.native.json").write_bytes(entry["module_bytes"])
        target = entry["target_override"] or entry["target"]
        verify = runner.run([context["tools"]["ocorec"], "module.native.json", "--input-kind",
                             "native-ir", "--verify-native"], work)
        (work / "empty.vectors.json").write_bytes(corpus.canonical(
            {"format": corpus.INTERPRETER_FORMAT, "max_steps": corpus.MAX_STEPS, "vectors": []}))
        preflight = runner.run([context["tools"]["interpreter"], "module.native.json",
                                "empty.vectors.json", "empty.results.json"], work)
        mir = compile_route(runner, context, work, "mir", target, "mir")
        emitter = compile_route(runner, context, work, "emitter", target, "emitter")
        expected = entry["expected"]
        codes = sorted(mir.get("refusals") or [])
        ok = ((verify["exit"] == 0) == expected["verified"] and mir["exit"] == 1
              and mir.get("admitted") is False and not mir["object"] and codes == expected["codes"]
              and all(c in documented for c in codes))
        record = {"isa": entry["isa"], "name": entry["name"], "target": target,
                  "verified": verify["exit"] == 0, "expected_codes": expected["codes"],
                  "codes": codes, "mir_exit": mir["exit"], "artifact": mir["object"],
                  "interpreter_preflight_exit": preflight["exit"],
                  "interpreter_preflight": tail(preflight["stderr"], 2) if preflight["exit"]
                  else "admitted",
                  "emitter_exit": emitter["exit"], "emitter_object": emitter["object"],
                  "ok": ok}
        results.append(record)
        if not ok:
            failures.append("family 12 %s on %s: codes %s, expected %s" % (
                entry["name"], entry["isa"], codes, expected["codes"]))
    return results, failures


def census_outcome(mir_record, documented):
    """Audit totality: admitted (exit 0) or refused with listed codes (exit 1
    and an unadmitted receipt). A panic, a signal or an unlisted code fails."""
    if mir_record is None:
        return "not-run"
    if mir_record["exit"] == 0 and mir_record.get("admitted") is True:
        return "admitted"
    if (mir_record["exit"] == 1 and mir_record.get("admitted") is False
            and mir_record.get("refusals")
            and all(c in documented for c in mir_record["refusals"])):
        return "refused"
    return "invalid"


# ---------------------------------------------------------------------------
# bypass controls B1-B8


def run_attest_cli(context, runner, work, module, receipt, obj, kept, target, emitter=None):
    """Spawn this script's attest command, so a control observes the real
    exit status and the named reason."""
    argv = [sys.executable, "-B", str(Path(__file__).resolve()), "attest",
            "--ocorec", context["tools"]["ocorec"], "--clang", context["tools"]["clang"],
            "--module", module, "--receipt", receipt, "--object", obj,
            "--kept-assembly", kept, "--target", target, "--work", "attest-work"]
    if emitter:
        argv += ["--emitter-object", emitter]
    environment = dict(context["tool_env"], PYTHONDONTWRITEBYTECODE="1")
    process = subprocess.run(argv, cwd=str(work), env=environment, capture_output=True,
                             timeout=TOOL_TIMEOUT)
    output = process.stdout.decode(errors="replace")
    found = re.search(r"^ATTEST (OK|FAIL) ?(\S*)", output, re.M)
    reason = found.group(2) if found and found.group(1) == "FAIL" else None
    runner.log.append({"cwd": relative_to_output(work, context),
                       "argv": ["python3", "check_ocore_native_mir_route.py", "attest", "..."],
                       "exit": process.returncode})
    return {"exit": process.returncode, "result": found.group(1) if found else None,
            "reason": reason,
            "output": scrub(tail(output + process.stderr.decode(errors="replace"), 4), context)}


BYPASS_EXPECTED = {
    "B1": "route-not-mir", "B2-missing": "receipt-missing", "B2-stale": "input-sha256-mismatch",
    "B3": "input-sha256-mismatch", "B4": "artifact-sha256-mismatch",
    "B4-rebound": "reassembly-object-mismatch",
    "B5": "assembly-sha256-mismatch", "B5-rebound": "replay-assembly-mismatch",
    "B6": "compiler-sha256-mismatch", "B7": "not-admitted", "B8": "guard-scan-rejected",
    # Execution bound to attestation (the bind command): the emitter object
    # linked where the attested object belongs, and one linked code byte
    # flipped. "B9-positive" is the real executable, which must bind.
    "B9-substituted": "symbol-moved", "B9-flipped": "text-bytes-differ",
}


def replay_carrier_source(entry, expected, markers):
    """B10: a carrier that never calls the module. It answers every declared
    vector it can find by (function, raw arguments) from a table of the
    expected results (full register per abi.return_extension, exact C line,
    trap signal), as a carrier that replays recorded results would; any other
    record gets 0 (and a C line of 0 where its function has an exact
    prototype, so the batch stays well formed). Linked with the attested object it binds, and every
    declared vector passes; only the execution challenge can see it."""
    plan = carrier_plan(entry["functions"])
    position = {name: k for k, (name, _) in enumerate(plan)}
    max_args = max([len(meta["params"]) for _, meta in plan] + [1])
    rows = []
    for vector, want in zip(entry["vectors"], expected):
        meta = entry["functions"][vector["function"]]
        args = [int(a) & MASK64 for a in vector["raw_args"]] + [0] * max_args
        signal_number = full = exact = has_exact = 0
        if want[0] == "trap":
            signal_number = markers[want[1]]["signal_number"]
        else:
            full = want[1]
            extension = meta.get("return_extension")
            if extension:
                full = (sign_extend(want[1], extension["width"]) if extension["rule"] == "sign"
                        else want[1] & mask(extension["width"]))
            has_exact = int(_exact_call(meta))
            exact = want[1]
        rows.append("{%d, {%s}, %dULL, %dULL, %d, %d}" % (
            position[vector["function"]], ", ".join("%dULL" % a for a in args[:max_args]),
            full & MASK64, exact & MASK64, has_exact, signal_number))
    body = CARRIER_MAIN.replace(
        "line('R', index, call_register(f, a));\n        u64 exact;\n"
        "        if (call_exact(f, a, &exact)) line('C', index, exact);",
        "const struct row *hit = find(f, a);\n"
        "        if (hit && hit->sig) { flush(); put('T', 0); put(' ', 0);\n"
        "            put_dec((u64)hit->sig, 0); put('\\n', 0); flush(); quit(128 + hit->sig); }\n"
        "        line('R', index, hit ? hit->full : 0);\n"
        "        if (hit ? hit->has_exact : exactf[f]) line('C', index, hit ? hit->exact : 0);")
    if "find(f, a)" not in body:
        raise HarnessError("replay carrier: CARRIER_MAIN changed shape")
    lines = ["/* B10 replay carrier: never calls the module */", CARRIER_RUNTIME,
             "#define NFUNCTIONS %d" % len(plan), "#define MAXARGS %d" % max_args,
             "static const unsigned char arity[%d] = {%s};" % (
                 max(len(plan), 1), ", ".join(str(len(m["params"])) for _, m in plan) or "0"),
             "static const unsigned char exactf[%d] = {%s};" % (
                 max(len(plan), 1), ", ".join(str(int(_exact_call(m))) for _, m in plan) or "0"),
             "struct row { u64 f; u64 a[MAXARGS]; u64 full; u64 exact; int has_exact; int sig; };",
             "static const struct row rows[%d] = {%s};" % (max(len(rows), 1),
                                                          ",\n".join(rows) or "{0}"),
             "static const struct row *find(u64 f, const u64 *a) {",
             "    for (unsigned long r = 0; r < %d; r++) {" % len(rows),
             "        if (rows[r].f != f) continue;",
             "        int same = 1;",
             "        for (int k = 0; k < arity[f]; k++) if (rows[r].a[k] != a[k]) same = 0;",
             "        if (same) return &rows[r];",
             "    }",
             "    return 0;",
             "}", body]
    return "\n".join(lines) + "\n"


def run_bind_cli(context, runner, work, obj, executable, symbols):
    argv = [sys.executable, "-B", str(Path(__file__).resolve()), "bind", "--object", obj,
            "--executable", executable]
    for name in symbols:
        argv += ["--symbol", name]
    environment = dict(context["tool_env"], PYTHONDONTWRITEBYTECODE="1")
    process = subprocess.run(argv, cwd=str(work), env=environment, capture_output=True,
                             timeout=TOOL_TIMEOUT)
    output = process.stdout.decode(errors="replace")
    found = re.search(r"^BIND (OK|FAIL) ?(\S*)", output, re.M)
    runner.log.append({"cwd": relative_to_output(work, context),
                       "argv": ["python3", "check_ocore_native_mir_route.py", "bind", "..."],
                       "exit": process.returncode})
    return {"exit": process.returncode, "result": found.group(1) if found else None,
            "reason": found.group(2) if found and found.group(1) == "FAIL" else None,
            "output": scrub(tail(output + process.stderr.decode(errors="replace"), 4), context)}


def self_test(context, runner, by_name):
    """B1-B8 on real artifacts for each primary lane. Each must make the
    attest command exit 31 with its named reason; the unmodified artifacts
    must attest (exit 0) first, so a control cannot pass by a broken setup."""
    results, failures = [], []
    for lane in PRIMARY_ISAS:
        divrem = by_name[(lane, "2-divrem", "divrem-w7")]
        other = by_name[(lane, "1-arith", "arith-w8")]
        refused = by_name[(lane, "12-refused", "memory")]
        target = LANES[lane]["target"]
        root = Path(context["output_dir"]) / "controls" / "bypass" / lane
        if root.exists():
            shutil.rmtree(root)

        def fresh(label, entry):
            work = root / label
            work.mkdir(parents=True)
            (work / "module.native.json").write_bytes(entry["module_bytes"])
            return work

        def check(label, outcome, extra=None):
            want = BYPASS_EXPECTED.get(label)
            ok = (outcome["exit"] == EXIT_ATTEST and outcome["result"] == "FAIL"
                  and outcome["reason"] == want) if want else outcome["exit"] == 0
            if extra is not None:
                ok = ok and extra
            record = dict(outcome, control=label, lane=lane, expected_reason=want, ok=ok)
            results.append(record)
            if not ok:
                failures.append("bypass %s on %s: exit %s reason %s (expected %s)" % (
                    label, lane, outcome["exit"], outcome["reason"], want))

        def mir_and_emitter(work):
            compile_route(runner, context, work, "mir", target, "mir")
            compile_route(runner, context, work, "emitter", target, "emitter")

        # positive control: the unmodified artifacts attest.
        work = fresh("positive", divrem)
        mir_and_emitter(work)
        check("positive", run_attest_cli(context, runner, work, "module.native.json",
                                         "mir.receipt.json", "mir.o", "mir.s", target,
                                         "emitter.o"))
        # B1: the MIR leg compiled with the emitter route.
        work = fresh("B1", divrem)
        compile_route(runner, context, work, "emitter", target, "mir")
        check("B1", run_attest_cli(context, runner, work, "module.native.json",
                                   "mir.receipt.json", "mir.o", "mir.s", target))
        # B2: missing receipt; a stale receipt left by an earlier run.
        work = fresh("B2-missing", divrem)
        compile_route(runner, context, work, "mir", target, "mir", receipt=False)
        check("B2-missing", run_attest_cli(context, runner, work, "module.native.json",
                                           "mir.receipt.json", "mir.o", "mir.s", target))
        work = fresh("B2-stale", other)
        compile_route(runner, context, work, "mir", target, "mir")
        (work / "module.native.json").write_bytes(divrem["module_bytes"])
        compile_route(runner, context, work, "mir", target, "mir", receipt=False)
        check("B2-stale", run_attest_cli(context, runner, work, "module.native.json",
                                         "mir.receipt.json", "mir.o", "mir.s", target))
        # B3: a receipt for another module.
        work = fresh("B3", divrem)
        compile_route(runner, context, work, "mir", target, "mir")
        (work / "other").mkdir()
        (work / "other" / "module.native.json").write_bytes(other["module_bytes"])
        compile_route(runner, context, work / "other", "mir", target, "mir")
        check("B3", run_attest_cli(context, runner, work, "module.native.json",
                                   "other/mir.receipt.json", "mir.o", "mir.s", target))
        # B4: one .text byte of the object flipped.
        work = fresh("B4", divrem)
        mir_and_emitter(work)
        data = bytearray((work / "mir.o").read_bytes())
        offset, _ = text_section_range(bytes(data))
        data[offset] ^= 0x01
        (work / "mir.o").write_bytes(bytes(data))
        check("B4", run_attest_cli(context, runner, work, "module.native.json",
                                   "mir.receipt.json", "mir.o", "mir.s", target, "emitter.o"))
        # B4 with the receipt's artifact digest rebound to the flipped object:
        # only the byte-identical re-assembly (step 5) can see it.
        work = fresh("B4-rebound", divrem)
        mir_and_emitter(work)
        data = bytearray((work / "mir.o").read_bytes())
        offset, _ = text_section_range(bytes(data))
        data[offset] ^= 0x01
        (work / "mir.o").write_bytes(bytes(data))
        receipt = json.loads((work / "mir.receipt.json").read_text())
        receipt["artifact_sha256"] = file_sha256(work / "mir.o")
        (work / "mir.receipt.json").write_text(json.dumps(receipt, separators=(",", ":")) + "\n")
        check("B4-rebound", run_attest_cli(context, runner, work, "module.native.json",
                                           "mir.receipt.json", "mir.o", "mir.s", target,
                                           "emitter.o"))
        # B5: kept assembly edited; and edited with the receipt digest rebound.
        work = fresh("B5", divrem)
        mir_and_emitter(work)
        (work / "mir.s").write_text((work / "mir.s").read_text() + "\n# edited\n")
        check("B5", run_attest_cli(context, runner, work, "module.native.json",
                                   "mir.receipt.json", "mir.o", "mir.s", target, "emitter.o"))
        work = fresh("B5-rebound", divrem)
        mir_and_emitter(work)
        (work / "mir.s").write_text((work / "mir.s").read_text() + "\n# edited\n")
        receipt = json.loads((work / "mir.receipt.json").read_text())
        receipt["assembly_sha256"] = file_sha256(work / "mir.s")
        (work / "mir.receipt.json").write_text(json.dumps(receipt, separators=(",", ":")) + "\n")
        check("B5-rebound", run_attest_cli(context, runner, work, "module.native.json",
                                           "mir.receipt.json", "mir.o", "mir.s", target,
                                           "emitter.o"))
        # B6: a different ocorec binary (a copy with one byte appended).
        work = fresh("B6", divrem)
        other_compiler = Path(context["scratch"]) / ("ocorec-b6-" + lane)
        shutil.copyfile(context["tools"]["ocorec"], other_compiler)
        with open(other_compiler, "ab") as handle:
            handle.write(b"\0")
        other_compiler.chmod(0o755)
        b6_context = dict(context, tools=dict(context["tools"], ocorec=str(other_compiler)))
        compile_route(Runner(b6_context, runner.log), b6_context, work, "mir", target, "mir")
        compile_route(runner, context, work, "emitter", target, "emitter")
        check("B6", run_attest_cli(context, runner, work, "module.native.json",
                                   "mir.receipt.json", "mir.o", "mir.s", target, "emitter.o"))
        # B7: an old-route object pre-created at the output path, then a
        # refused module compiled on the mir route.
        work = fresh("B7", refused)
        (work / "emitter-src").mkdir()
        (work / "emitter-src" / "module.native.json").write_bytes(divrem["module_bytes"])
        compile_route(runner, context, work / "emitter-src", "emitter", target, "mir")
        shutil.copyfile(work / "emitter-src" / "mir.o", work / "mir.o")
        compiled = compile_route(runner, context, work, "mir", target, "mir")
        deleted = not (work / "mir.o").exists()
        receipt_ok = compiled["receipt"] and compiled.get("admitted") is False
        check("B7", run_attest_cli(context, runner, work, "module.native.json",
                                   "mir.receipt.json", "mir.o", "mir.s", target),
              extra=deleted and receipt_ok and compiled["exit"] == 1)
        # B8: a consistent forged receipt whose document has one guard Branch
        # replaced by Jump(C) (document, assembly, object and digests rebound).
        work = fresh("B8", divrem)
        mir_and_emitter(work)
        receipt = json.loads((work / "mir.receipt.json").read_text())
        planned = plan_mutant("MZ", receipt)
        first = planned["instances"][0]["ops"][:1]
        forged = canonical_mir(apply_mutant(json.loads(receipt["mir_document"]), first))
        (work / "forged.mir.json").write_text(forged)
        runner.run([context["tools"]["ocorec"], "--input-kind", "ocore-mir", "forged.mir.json",
                    "--target", target, "--emit", "asm", "-o", "mir.s"], work)
        abi = json.loads(divrem["module_bytes"])["target"]["abi"]
        runner.run(own_assembler_argv(target, abi, context["tools"]["clang"], "mir.s", "mir.o"),
                   work)
        receipt["mir_document"] = forged
        receipt["mir_document_sha256"] = sha256(forged.encode())
        receipt["assembly_sha256"] = file_sha256(work / "mir.s")
        receipt["artifact_sha256"] = file_sha256(work / "mir.o")
        receipt["artifact_bytes"] = (work / "mir.o").stat().st_size
        (work / "mir.receipt.json").write_text(json.dumps(receipt, separators=(",", ":")) + "\n")
        check("B8", run_attest_cli(context, runner, work, "module.native.json",
                                   "mir.receipt.json", "mir.o", "mir.s", target, "emitter.o"))
        # B9: the executed carrier must contain the attested object's code.
        work = fresh("B9", divrem)
        mir_and_emitter(work)
        plan, carrier = build_carrier(runner, context, lane, work, divrem)
        called = [name for name, _ in plan]
        linked = link_carrier(runner, context, lane, work, ["mir.o"], "mir.exe", called,
                              object_sha256=file_sha256(work / "mir.o"))
        check("B9-positive", run_bind_cli(context, runner, work, "mir.o", "mir.exe", called),
              extra=carrier["ok"] and linked["ok"])
        config = LANES[lane]
        substituted = runner.run(
            [context["tools"]["clang"], "--target=" + config["clang_target"]]
            + config["carrier_flags"] + CARRIER_BASE_FLAGS + linker_flags(context)
            + ["carrier.o", "emitter.o", "-o", "substituted.exe"], work)
        check("B9-substituted", run_bind_cli(context, runner, work, "mir.o", "substituted.exe",
                                             called), extra=substituted["exit"] == 0)
        data = bytearray((work / "mir.exe").read_bytes())
        summary = bind_executable((work / "mir.o").read_bytes(), bytes(data), called)
        exe = _elf(bytes(data), "executable")
        base = int(summary["base"], 16)
        segment = next(x for x in exe["segments"] if x["type"] == PT_LOAD
                       and x["vaddr"] <= base < x["vaddr"] + x["filesz"])
        data[segment["offset"] + base - segment["vaddr"] + 8] ^= 0x01
        (work / "flipped.exe").write_bytes(bytes(data))
        check("B9-flipped", run_bind_cli(context, runner, work, "mir.o", "flipped.exe", called))
        # B10: execution must depend on the object. The real mir.exe passes
        # its declared vectors and the challenge; a replay carrier linked with
        # the same attested object binds and passes every declared vector,
        # and the challenge alone must make it fail.
        expected = [outcome_tuple(o) for o in reference.evaluate_vectors(
            divrem["module"], raw_vectors_document(divrem))["results"]]
        rng = module_rng(context, lane, "self-test", "B10")
        challenge = challenge_vectors(divrem, rng)
        executed = execute_leg(runner, context, lane, work, "mir.exe", plan, divrem, expected,
                               "mir", "b10-positive", challenge=challenge, rng=rng)
        ok = bool(challenge["vectors"]) and executed["mismatch_count"] == 0 \
            and executed["challenge"]["compared"] == len(challenge["vectors"])
        results.append({"control": "B10-positive", "lane": lane, "exit": None,
                        "result": "challenge %d/%d, mismatches %d" % (
                            executed["challenge"]["compared"], len(challenge["vectors"]),
                            executed["mismatch_count"]),
                        "reason": None, "expected_reason": None, "ok": ok})
        if not ok:
            failures.append("bypass B10-positive on %s: the real carrier did not pass its "
                            "challenge (%s)" % (lane, results[-1]["result"]))
        replay = root / "B10-replay"
        replay.mkdir()
        shutil.copyfile(work / "mir.o", replay / "mir.o")
        (replay / "carrier.c").write_text(replay_carrier_source(
            divrem, expected, context["trap_markers"][lane]["mir"]))
        built = runner.run([context["tools"]["clang"], "--target=" + config["clang_target"]]
                           + config["carrier_flags"] + CARRIER_BASE_FLAGS
                           + ["-c", "carrier.c", "-o", "carrier.o"], replay)
        linked = link_carrier(runner, context, lane, replay, ["mir.o"], "mir.exe", called,
                              object_sha256=file_sha256(work / "mir.o")) \
            if built["exit"] == 0 else {"ok": False, "stderr": tail(built["stderr"])}
        record = {"control": "B10-replay", "lane": lane, "exit": None, "reason": None,
                  "expected_reason": "challenge-mismatch", "ok": False}
        if linked["ok"]:
            rng = module_rng(context, lane, "self-test", "B10-replay")
            challenge = challenge_vectors(divrem, rng)
            executed = execute_leg(runner, context, lane, replay, "mir.exe", plan, divrem,
                                   expected, "mir", "replay", challenge=challenge, rng=rng)
            record["result"] = "bound, declared mismatches %d, challenge mismatches %d/%d" % (
                executed["declared_mismatch_count"], executed["challenge"]["mismatch_count"],
                len(challenge["vectors"]))
            record["reason"] = "challenge-mismatch" if executed["challenge"]["mismatch_count"] \
                else "passed"
            record["ok"] = (executed["declared_mismatch_count"] == 0
                            and executed["challenge"]["mismatch_count"] > 0)
        else:
            record["result"] = "replay carrier did not build, link or bind: %s" % (
                linked.get("binding_failure") or linked.get("stderr"))
        results.append(record)
        if not record["ok"]:
            failures.append("bypass B10-replay on %s: %s" % (lane, record["result"]))
    return results, failures


# ---------------------------------------------------------------------------
# families 10 and 11


def family10_entries(context, runner):
    """Capture the C fixture per primary triple and build family 10 entries."""
    entries, records = [], []
    fixture = corpus.C_FIXTURE.read_text()
    for lane in PRIMARY_ISAS:
        work = Path(context["output_dir"]) / "family10" / lane / "capture"
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        source = work / "input.c"
        source.write_text(fixture)
        triple = corpus.ISAS[lane]["triple"]
        clang = runner.run([context["tools"]["clang"], "-O1", "-S", "-emit-llvm",
                            "--target=" + triple, "input.c", "-o", "input.ll"], work)
        record = {"lane": lane, "triple": triple, "clang_exit": clang["exit"]}
        if clang["exit"] == 0:
            imported = runner.run(llvm_import_command(context, "input.ll", "input.native.json"),
                                  work)
            record["import_exit"] = imported["exit"]
            if imported["exit"] == 0:
                data = (work / "input.native.json").read_bytes()
                record["module_sha256"] = sha256(data)
                entry = corpus.family10_entry(json.loads(data), data, lane)
                entry["lane"] = lane_for_module(lane, entry["module"])
                record["execution_lane"] = entry["lane"]
                entries.append(entry)
            else:
                record["import_stderr"] = tail(imported["stderr"])
        else:
            record["clang_stderr"] = tail(clang["stderr"])
        records.append(record)
    return entries, records


def lane_for_module(isa, document):
    """The execution lane of a module: an RV64 module without a frontend ABI
    gives a soft-float (lp64) object, so it runs on the riscv64-lp64 lane."""
    if isa == "riscv64" and (document.get("target") or {}).get("abi") is None:
        return "riscv64-lp64"
    return isa


def family11_entries():
    out = []
    for entry in corpus.family11_static_entries():
        entry = dict(entry)
        entry["lane"] = lane_for_module(entry["isa"], entry["module"])
        out.append(entry)
    return out


def family11_job(context, entry):
    """Both routes over an in-tree corpus module; the switch corpus also runs
    its own golden harness, and the scalar edge fixtures their declared
    values, on each route that admits the module."""
    lane = entry["lane"]
    work = Path(context["output_dir"]) / "family11" / lane / entry["name"]
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    log = []
    runner = Runner(context, log)
    (work / "module.native.json").write_bytes(entry["module_bytes"])
    target = LANES[lane]["target"]
    record = {"lane": lane, "name": entry["name"], "source": entry.get("source"),
              "module_sha256": sha256(entry["module_bytes"]), "failures": []}
    try:
        record["mir_compile"] = compile_route(runner, context, work, "mir", target, "mir")
        record["emitter_compile"] = compile_route(runner, context, work, "emitter", target,
                                                  "emitter")
        if entry["name"] == "switch-corpus":
            record["execution"] = _family11_switch(context, runner, work, lane, entry, record)
        elif entry["name"] == "scalar-edge-fixtures":
            record["execution"] = _family11_scalar(context, runner, work, lane, entry, record)
    except HarnessError as error:
        record["failures"].append("harness error: %s" % error)
    with open(work / "commands.jsonl", "w") as handle:
        for item in log:
            handle.write(json.dumps(item, sort_keys=True) + "\n")
    (work / "record.json").write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    return record


# The switch corpus harness (tests/test_ocore_native_switch.py) has its own
# _start, which does not clear the dumpable flag. Its executables enter here
# first: prctl(PR_SET_DUMPABLE, 0), then a jump to the harness's _start with
# the initial stack untouched.
NODUMP_ENTRY = r"""
#if defined(__x86_64__)
__asm__(".text\n.globl ostadix_nodump_start\nostadix_nodump_start:\n"
        " mov $157,%eax\n mov $4,%edi\n xor %esi,%esi\n xor %edx,%edx\n xor %r10d,%r10d\n"
        " xor %r8d,%r8d\n syscall\n xor %edx,%edx\n jmp _start\n");
#elif defined(__aarch64__)
__asm__(".text\n.globl ostadix_nodump_start\nostadix_nodump_start:\n"
        " mov x8,#167\n mov x0,#4\n mov x1,#0\n mov x2,#0\n mov x3,#0\n mov x4,#0\n svc #0\n"
        " mov x0,#0\n b _start\n");
#elif defined(__riscv)
__asm__(".text\n.globl ostadix_nodump_start\nostadix_nodump_start:\n"
        " li a7,167\n li a0,4\n li a1,0\n li a2,0\n li a3,0\n li a4,0\n ecall\n"
        " li a0,0\n j _start\n");
#else
#error unsupported ISA
#endif
"""


def _family11_switch(context, runner, work, lane, entry, record):
    switch = corpus._import_test("tests.test_ocore_native_switch")
    (work / "switch-harness.c").write_text(switch.harness())
    (work / "nodump-entry.c").write_text(NODUMP_ENTRY)
    expected = entry["golden"].encode()
    config = LANES[lane]
    out = {}
    for route in ("mir", "emitter"):
        compiled = record["%s_compile" % route]
        if compiled["exit"] != 0 or not compiled["object"]:
            out[route] = {"status": "not-admitted"}
            continue
        argv = ([context["tools"]["clang"], "--target=" + config["clang_target"]]
                + config["carrier_flags"] + ["-O2", "-ffreestanding", "-fno-builtin",
                                              "-fno-stack-protector", "-fno-pic", "-fno-pie",
                                              "-nostdlib", "-static"] + linker_flags(context)
                + ["-Wl,-e,ostadix_nodump_start", "-Wl,--build-id=none",
                   "nodump-entry.c", "switch-harness.c", "%s.o" % route,
                   "-o", "%s.switch.exe" % route])
        linked = runner.run(argv, work)
        if linked["exit"] != 0:
            out[route] = {"status": "link-failed", "stderr": tail(linked["stderr"])}
            record["failures"].append("switch corpus %s carrier did not link" % route)
            continue
        problem = check_elf_for_lane(work / ("%s.switch.exe" % route), lane)
        if problem:
            raise HarnessError(problem)
        bound = bind_link(work, ["%s.o" % route], "%s.switch.exe" % route)
        if not bound["ok"]:
            out[route] = {"status": "not-bound", "stderr": bound["stderr"]}
            record["failures"].append("switch corpus %s executable is not bound to its object: "
                                      "%s" % (route, bound["stderr"]))
            continue
        result = runner.run(runner_argv(context, lane, "%s.switch.exe" % route), work,
                            timeout=BATCH_TIMEOUT_BASE, carrier=True)
        (work / ("%s.switch.stdout" % route)).write_bytes(result["stdout"])
        ok = result["exit"] == 0 and result["stdout"] == expected
        out[route] = {"status": "ok" if ok else "differs", "exit": result["exit"],
                      "stdout": result["stdout"].decode(errors="replace")[:200]}
        if not ok:
            record["failures"].append("switch corpus %s output differs from its golden" % route)
    return out


def _family11_scalar(context, runner, work, lane, entry, record):
    module = entry["module"]
    functions = {}
    for function in module["functions"]:
        if function.get("entry") is None or function["linkage"] != "external":
            continue
        rty = module["types"][function["signature"]["result"]]
        functions[function["name"]] = {
            "params": [], "result": {"width": rty["bits"], "attribute": None},
            "register_prototype": "u64 %s(void)" % function["name"]}
    entry = dict(entry, functions=functions,
                 vectors=[v for v in entry["vectors"] if v["function"] in functions])
    declared = [("value", int(v["expected_by_test"])) for v in entry["vectors"]]
    lpy = [outcome_tuple(o) for o in reference.evaluate_vectors(
        module, raw_vectors_document(entry))["results"]]
    out = {"declared_vs_lpy": [i for i, (a, b) in enumerate(zip(declared, lpy))
                               if (a[0], a[1] & MASK64) != (b[0], b[1])]}
    if out["declared_vs_lpy"]:
        record["failures"].append("scalar edge fixtures: L_py differs from the declared values")
    lint, lint_record = run_interpreter(runner, context, work, entry)
    out["lint"] = lint_record
    if lint is None:
        record["failures"].append("scalar edge fixtures: the interpreter refused or failed: %s"
                                  % lint_record.get("stderr"))
    elif lint != lpy:
        record["failures"].append("scalar edge fixtures: L_int differs from L_py")
    plan, carrier = build_carrier(runner, context, lane, work, entry)
    if not carrier["ok"]:
        record["failures"].append("scalar edge carrier did not compile")
        return out
    for route, leg in (("mir", "mir"), ("emitter", "emitter")):
        compiled = record["%s_compile" % route]
        if compiled["exit"] != 0 or not compiled["object"]:
            out[route] = {"status": "not-admitted"}
            continue
        link = link_carrier(runner, context, lane, work, ["%s.o" % route], "%s.exe" % route,
                            [name for name, _ in plan])
        if not link["ok"]:
            record["failures"].append("scalar edge %s carrier did not link or bind: %s"
                                      % (route, link["stderr"]))
            continue
        result = execute_leg(runner, context, lane, work, "%s.exe" % route, plan, entry, lpy,
                             leg, route)
        out[route] = {"mismatch_count": result["mismatch_count"],
                      "executed_values": result["executed_values"],
                      "batch_valid": result["batch"]["valid"]}
        if result["mismatch_count"]:
            record["failures"].append("scalar edge %s differs on %d vectors" % (
                route, result["mismatch_count"]))
    return out


def family11_leaves(context, runner):
    records = []
    fixtures, flags = corpus.leaf_fixture_sources()
    for name in sorted(fixtures):
        entry_name, body = fixtures[name]
        for lane in PRIMARY_ISAS:
            work = Path(context["output_dir"]) / "family11" / lane / ("leaf-" + name)
            if work.exists():
                shutil.rmtree(work)
            work.mkdir(parents=True)
            (work / "input.c").write_text(body)
            triple = corpus.ISAS[lane]["triple"]
            clang = runner.run([context["tools"]["clang"]] + list(flags)
                               + ["--target=" + triple, "input.c", "-o", "input.ll"], work)
            record = {"lane": lane, "name": "leaf-" + name, "entry": entry_name,
                      "clang_exit": clang["exit"]}
            if clang["exit"] == 0:
                imported = runner.run(
                    llvm_import_command(context, "input.ll", "module.native.json"), work)
                record["import_exit"] = imported["exit"]
                if imported["exit"] == 0:
                    target = LANES[lane]["target"]
                    record["mir_compile"] = compile_route(runner, context, work, "mir", target,
                                                          "mir")
                    record["emitter_compile"] = compile_route(runner, context, work, "emitter",
                                                              target, "emitter")
                    expected = corpus.LEAF_EXPECTED.get(name, ("admitted", []))
                    mir = record["mir_compile"]
                    record["expected"] = {
                        "route": expected[0], "codes": expected[1],
                        "source": "corpus LEAF_EXPECTED entry" if name in corpus.LEAF_EXPECTED
                        else "corpus default for a leaf without a LEAF_EXPECTED entry "
                             "(admitted), as the committed corpus census applies it"}
                    record["matches_expected"] = (
                        (mir["exit"] == 0 and mir.get("admitted") is True)
                        if expected[0] == "admitted" else
                        (mir["exit"] == 1 and sorted(set(mir.get("refusals") or []))
                         == expected[1]))
            records.append(record)
    return records


# ---------------------------------------------------------------------------
# the run


def parse_allow_unmet(text):
    if not text:
        return set()
    out = {item.strip() for item in text.split(",") if item.strip()}
    unknown = out - set(PRIMARY_ISAS)
    if unknown:
        raise HarnessError("--allow-unmet names unknown ISAs: %s" % ", ".join(sorted(unknown)))
    return out


def prepare_context(args):
    output = Path(args.output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="ocore-mir-route-"))
    _SCRATCH.append(str(scratch))
    toolbin = scratch / "bin"
    toolbin.mkdir()
    tools = {"ocorec": str(Path(args.ocorec).resolve()),
             "interpreter": str(Path(args.interpreter).resolve()),
             "clang": str(Path(args.clang).absolute()),
             "qemu-aarch64": str(Path(args.qemu_aarch64).absolute()) if args.qemu_aarch64 else "",
             "qemu-riscv64": str(Path(args.qemu_riscv64).absolute()) if args.qemu_riscv64 else ""}
    # ocorec resolves "clang" on PATH; give it exactly the selected clang.
    if Path(tools["clang"]).is_file():
        os.symlink(tools["clang"], toolbin / "clang")
    lld = args.ld_lld or shutil.which("ld.lld", path=str(Path(tools["clang"]).parent)) \
        or shutil.which("ld.lld")
    tools["ld.lld"] = str(Path(lld).absolute()) if lld else ""
    if tools["ld.lld"]:
        os.symlink(tools["ld.lld"], toolbin / "ld.lld")
    # ocorec's LLVM import (families 10 and 11) is told which library to
    # parse with and what its digest must be (llvm_import_command). Nothing is
    # found through the caller's home directory: HOME is the scratch directory.
    chosen = getattr(args, "llvm_library", None)
    tools["llvm-library"] = str(Path(chosen).resolve()) if chosen else ""
    environment = {"PATH": str(toolbin) + os.pathsep + "/usr/bin" + os.pathsep + "/bin",
                   "LC_ALL": "C", "TMPDIR": str(scratch), "HOME": str(scratch)}
    names = {path: name for name, path in tools.items() if path}
    names[sys.executable] = "python3"
    scrub_list = sorted(((str(output) + "/", ""), (str(output), "."), (str(scratch), "<scratch>"),
                         (str(ROOT), "<repo>")) + tuple((p, n) for p, n in names.items()),
                        key=lambda item: -len(item[0]))
    library = tools["llvm-library"]
    return {"output_dir": str(output), "scratch": str(scratch), "tools": tools,
            "tool_names": names, "tool_env": environment, "scrub": scrub_list,
            "host_machine": platform.machine(),
            "llvm_library_sha256": file_sha256(library) if library and Path(library).is_file()
            else ""}


def llvm_import_command(context, source, output):
    """ocorec's import of an LLVM IR file, with the library it must parse with
    and that library's digest named on the command line. The digest is the
    one this run computed and compares with the pin, so the library ocorec
    loads is the pinned one or the import fails."""
    return [context["tools"]["ocorec"], source, "--input-kind", "llvm-ir",
            "--llvm-library", context["tools"]["llvm-library"],
            "--llvm-sha256", context["llvm_library_sha256"],
            "--emit", "mir", "-o", output]


def identities(context):
    tools = context["tools"]
    out = {"ocorec": {"sha256": file_sha256(tools["ocorec"])},
           "interpreter": {"sha256": file_sha256(tools["interpreter"])},
           "clang": tool_identity(tools["clang"]),
           "ld.lld": tool_identity(tools["ld.lld"]) if tools["ld.lld"] else {"present": False},
           "qemu-aarch64": tool_identity(tools["qemu-aarch64"]) if tools["qemu-aarch64"]
           else {"present": False},
           "qemu-riscv64": tool_identity(tools["qemu-riscv64"]) if tools["qemu-riscv64"]
           else {"present": False},
           "llvm-library": {"sha256": context["llvm_library_sha256"]}
           if context.get("llvm_library_sha256") else {"present": False},
           "python": platform.python_version(),
           "host": {"machine": platform.machine(), "kernel": platform.release(),
                    "cpu_model": None, "distribution": None},
           "harness_sha256": file_sha256(Path(__file__)),
           "corpus_sha256": file_sha256(CORPUS_SCRIPT),
           "reference_sha256": file_sha256(REFERENCE_SCRIPT),
           "manifest_sha256": file_sha256(MANIFEST_PATH),
           "mutants_sha256": file_sha256(MUTANTS_PATH),
           "ledger_sha256_pinned": LEDGER_SHA256}
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                out["host"]["cpu_model"] = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                out["host"]["distribution"] = line.split("=", 1)[1].strip('"')
    except OSError:
        pass
    return out


def load_pins(path):
    """{tool: sha256} from a pin file (format ocore-native-mir-tool-pins-v1)
    that names every tool in PINNED_TOOLS. Raises HarnessError otherwise."""
    try:
        document = json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise HarnessError("pin file unreadable: %s" % type(error).__name__)
    if not isinstance(document, dict) or document.get("format") != PINS_FORMAT:
        raise HarnessError("pin file format is not " + PINS_FORMAT)
    tools = document.get("tools") or {}
    out = {}
    for name in PINNED_TOOLS:
        digest = (tools.get(name) or {}).get("sha256")
        if not isinstance(digest, str) or not re.match(r"^[0-9a-f]{64}$", digest):
            raise HarnessError("pin file has no sha256 for %s" % name)
        out[name] = digest
    return out


def pins_override_failures(path, committed=None):
    """A --pins file whose bytes differ from the committed pin file replaces
    the run's trust root: such a run is not evidence and is never green.
    (A file with the committed bytes changes nothing.)"""
    if not path:
        return []
    committed = PINS_PATH if committed is None else Path(committed)
    try:
        same = Path(path).read_bytes() == committed.read_bytes()
    except OSError as error:
        return ["tool pins: --pins or the committed pin file unreadable: %s"
                % type(error).__name__]
    if same:
        return []
    return ["tool pins replaced: the --pins file differs from the committed "
            "tests/fixtures/ocore_native_mir_route/tool-pins.json; a run under other pins is "
            "not evidence and never green"]


def check_pins(identity, pins):
    """Failures for every tool whose digest is not its pin (fail closed: a
    missing tool or digest is a failure too)."""
    failures = []
    for name in PINNED_TOOLS:
        actual = (identity.get(name) or {}).get("sha256")
        if actual != pins.get(name):
            failures.append("tool pin: %s sha256 %s is not the pinned %s" % (
                name, (actual or "missing")[:16], str(pins.get(name))[:16]))
    return failures


def prerequisites(context):
    """{name: problem or None} for every tool; and per lane its status."""
    tools = context["tools"]
    problems = {}
    for name in ("ocorec", "interpreter", "clang", "ld.lld", "qemu-aarch64", "qemu-riscv64"):
        path = tools.get(name)
        if not path or not Path(path).is_file() or not os.access(path, os.X_OK):
            problems[name] = "missing or not executable"
            continue
        if name in ("clang", "ld.lld", "qemu-aarch64", "qemu-riscv64") and \
                tool_version(path) is None:
            problems[name] = "--version failed"
            continue
        problems[name] = None
    library = tools.get("llvm-library")
    problems["llvm-library"] = None if library and Path(library).is_file() else "missing"
    which = shutil.which("clang", path=context["tool_env"]["PATH"])
    if which and tools.get("clang") and Path(which).is_file() and \
            file_sha256(Path(which).resolve()) != file_sha256(Path(tools["clang"]).resolve()):
        problems["clang"] = "the clang on the tool PATH is not the selected clang"
    lanes = {}
    for lane, config in LANES.items():
        needed = ["ocorec", "interpreter", "clang", "ld.lld", "llvm-library"]
        if config["runner"] != "native":
            needed.append(config["runner"])
        missing = [n for n in needed if problems.get(n)]
        if config["runner"] == "native" and context["host_machine"] != HOST_MACHINE_FOR_NATIVE:
            missing.append("native runner needs an %s host" % HOST_MACHINE_FOR_NATIVE)
        lanes[lane] = missing
    return problems, lanes


def self_scan(output_dir, forbidden, words=()):
    """Files under the output directory that contain a forbidden string, or
    (in non-ELF files) a forbidden word such as a short host name."""
    hits = []
    needles = [n.encode() for n in forbidden if n]
    patterns = [re.compile(rb"(?<![A-Za-z0-9_])" + re.escape(w.encode()) + rb"(?![A-Za-z0-9_])")
                for w in words if w]
    for path in sorted(Path(output_dir).rglob("*")):
        if path.is_symlink():
            hits.append({"file": str(path.relative_to(output_dir)), "needle": "symlink"})
            continue
        if not path.is_file():
            continue
        data = path.read_bytes()
        found = next((n for n in needles if n in data), None)
        if found is None and not data.startswith(b"\x7fELF"):
            found = next((p.pattern for p in patterns if p.search(data)), None)
        if found is not None:
            hits.append({"file": str(path.relative_to(output_dir)),
                         "needle_length": len(found)})
    return hits


def forbidden_strings(context):
    out = {str(Path(context["output_dir"])), str(Path.home()), str(ROOT),
           context["scratch"], "/home/", "/srv/", "/dev/shm/", "/tmp/"}
    for path in context["tools"].values():
        if path:
            out.add(path)
            out.add(str(Path(path).parent))
    try:
        out.add(getpass.getuser())
    except Exception:
        pass
    return sorted(out - {"", "/"})


def forbidden_words(context):
    host = socket.gethostname()
    return [host] if host else []


def run_pool(context, function, items, jobs):
    if not items:
        return []
    ctx = multiprocessing.get_context("spawn")
    with concurrent.futures.ProcessPoolExecutor(max_workers=jobs, mp_context=ctx) as pool:
        futures = [pool.submit(function, context, *item) for item in items]
        return [f.result() for f in futures]


def module_job_entry(context, entry, injections, expected_source):
    return module_job(context, entry, injections, expected_source)


def mutant_job_entry(context, task):
    return mutant_job(context, task)


def strip_entry(entry):
    """The fields a worker needs (module dict, bytes, functions, vectors)."""
    return {k: entry[k] for k in ("family", "name", "isa", "lane", "target", "module",
                                  "module_bytes", "functions", "vectors", "expected")}


def main_run(args):
    run_started = time.monotonic()
    try:
        allow_unmet = parse_allow_unmet(args.allow_unmet)
    except HarnessError as error:
        print("usage: %s" % error, file=sys.stderr)
        return EXIT_USAGE
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    context = prepare_context(args)
    output = Path(context["output_dir"])
    manifest = json.loads(MANIFEST_PATH.read_text())
    mutants = json.loads(MUTANTS_PATH.read_text())
    context["ocorec_sha256"] = file_sha256(context["tools"]["ocorec"])
    context["trap_markers"] = manifest["trap_markers"]["isas"]
    context["challenge_seed"] = secrets.token_hex(16)
    documented = documented_refusal_codes()
    rules = documented_ledger_rules()
    log = []
    runner = Runner(context, log)
    report = {"format": REPORT_FORMAT, "mode": ("self-test" if args.self_test else
                                                "corrupt-reference" if args.corrupt_reference
                                                else "calibrate" if args.calibrate else "clean"),
              "failures": [], "attestation_failures": [], "unmet": [], "timings": {}}
    report["challenge"] = {
        "seed": context["challenge_seed"], "per_function": CHALLENGE_PER_FUNCTION,
        "candidates_per_function": CHALLENGE_CANDIDATES, "max_steps": CHALLENGE_MAX_STEPS,
        "scope": "every L_mir batch (families 1-10 and the B10 self-test control)",
        "establishes": "the executed carrier computed the module's functions on inputs that "
                       "did not exist before the link; it rules out a carrier that replays "
                       "recorded results",
        "does_not_establish": "that the computation used the attested object rather than "
                              "another implementation of the same functions: with "
                              "substituted tools that remains the job of the tool pins"}
    failures = report["failures"]
    report["identities"] = identities(context)
    (output / "identities.json").write_text(json.dumps(report["identities"], indent=1,
                                                       sort_keys=True) + "\n")
    # Tool pins, declared before the run (the committed pin file unless
    # --pins names another one). A tool that is not its pin is red.
    pin_path = Path(args.pins) if args.pins else PINS_PATH
    report["pins"] = {"source": "committed tests/fixtures/ocore_native_mir_route/tool-pins.json"
                      if not args.pins else "--pins file", "file_sha256": None, "tools": None,
                      "failures": []}
    try:
        pins = load_pins(pin_path)
        report["pins"]["file_sha256"] = file_sha256(pin_path)
        report["pins"]["tools"] = pins
        report["pins"]["failures"] = check_pins(report["identities"], pins)
    except HarnessError as error:
        report["pins"]["failures"] = ["tool pins: %s" % error]
    report["pins"]["failures"] += pins_override_failures(args.pins)
    report["pins"]["evidence"] = not report["pins"]["failures"]
    failures.extend(report["pins"]["failures"])
    # Prerequisites and runner enumeration.
    problems, lane_missing = prerequisites(context)
    report["prerequisites"] = problems
    if problems.get("ocorec") or problems.get("interpreter") or problems.get("clang") \
            or problems.get("ld.lld"):
        failures.append("missing prerequisite: %s" % {k: v for k, v in problems.items() if v})
        return finish(context, report, log, run_started)
    catalog_run = runner.run([context["tools"]["ocorec"], "--list-targets"], output)
    try:
        catalog = json.loads(catalog_run["stdout"])
    except ValueError:
        catalog = {}
    available = {"native": context["host_machine"] == HOST_MACHINE_FOR_NATIVE,
                 "qemu-aarch64": not problems.get("qemu-aarch64"),
                 "qemu-riscv64": not problems.get("qemu-riscv64")}
    coverage = runner_coverage(catalog, available)
    report["runners"] = coverage
    failures.extend(coverage["red"])
    lane_status, lane_failures, unmet = lane_statuses(lane_missing, allow_unmet)
    failures.extend(lane_failures)
    for item in unmet:
        report["unmet"].append(item)
        print("UNMET %s (%s)" % (item["lane"], ", ".join(item["missing"])))
    lanes_to_run = [lane for lane, status in lane_status.items() if status == "run"]
    report["lane_status"] = lane_status
    entries = list(corpus.iter_corpus(corpus.ALL_ISAS, corpus.GENERATED_FAMILIES))
    for entry in entries:
        entry["lane"] = entry["isa"]
    by_name = {(e["lane"], e["family"], e["name"]): e for e in entries}
    semantic = [e for e in entries if e["family"] in corpus.SEMANTIC_FAMILIES]
    refused = [e for e in entries if e["family"] == "12-refused"]
    if args.only:
        only = set(args.only.split(","))
        semantic = [e for e in semantic if e["name"] in only]
        refused = [e for e in refused if e["name"] in only]
        failures.append("partial run (--only): not evidence and never green")

    if args.self_test:
        started = time.monotonic()
        results, control_failures = self_test(context, runner, by_name)
        report["bypass_controls"] = results
        failures.extend(control_failures)
        report["timings"]["self_test"] = round(time.monotonic() - started, 1)
        return finish(context, report, log, run_started)

    # Families 1-9: the four legs.
    injections = corrupt_injections(semantic) if args.corrupt_reference else {}
    report["injected"] = [{"module": "/".join(k), "vectors": {str(i): kind for i, kind in v.items()}}
                          for k, v in injections.items()]
    jobs = [(strip_entry(e), injections.get((e["lane"], e["family"], e["name"])), "reference")
            for e in semantic if e["lane"] in lanes_to_run]
    started = time.monotonic()
    records = run_pool(context, module_job_entry, jobs, args.jobs)
    report["timings"]["families_1_9"] = round(time.monotonic() - started, 1)
    by_record = {(r["lane"], r["family"], r["name"]): r for r in records}
    # Digest of L_py (and of L_int) in manifest order.
    digest = lint_digest = FNV_OFFSET
    cases = traps = 0
    complete = True
    module_digests = []
    for entry in semantic:
        record = by_record.get((entry["lane"], entry["family"], entry["name"]))
        if record is None or record.get("lpy_words") is None:
            complete = False
            continue
        local = FNV_OFFSET
        for tag, payload in record["lpy_words"]:
            for word in (tag, payload):
                digest = fnv_fold(digest, word)
                local = fnv_fold(local, word)
            cases += 1
            traps += tag == corpus.OUTCOME_TAGS["trap"]
        module_digests.append({"lane": entry["lane"], "family": entry["family"],
                               "name": entry["name"], "digest": "%016x" % local})
        for tag, payload in record.get("lint_words") or []:
            lint_digest = fnv_fold(fnv_fold(lint_digest, tag), payload)
    line = corpus.digest_line(digest, cases, traps)
    lint_line = corpus.digest_line(lint_digest, cases, traps)
    report["digest"] = {"line": line, "manifest_line": manifest["reference"]["line"],
                        "complete": complete, "equal": complete and line ==
                        manifest["reference"]["line"],
                        "interpreter_line": lint_line,
                        "interpreter_equal": lint_line == manifest["reference"]["line"]}
    committed = {(m["isa"], m["family"], m["name"]): m["digest"]
                 for m in manifest["reference"]["modules"]}
    report["digest"]["module_differences"] = [
        m for m in module_digests if committed.get((m["lane"], m["family"], m["name"]))
        != m["digest"]]
    print(line)
    # Per-record failures.
    detected = {}
    other_failures = []
    for record in records:
        key = (record["lane"], record["family"], record["name"])
        detected[key] = record.get("detected", {})
        for failure in record["failures"]:
            text = "%s/%s/%s: %s" % (record["lane"], record["family"], record["name"], failure)
            if "attestation failed" in failure:
                report["attestation_failures"].append(text)
            # In corrupt mode the injected modules' mismatches are judged by
            # corrupt_verdict; every other failure stays a failure.
            if args.corrupt_reference and key in injections and "differs from L_py" in failure:
                continue
            other_failures.append(text)
    if args.corrupt_reference:
        # Everything already red (pins, prerequisites, runner coverage, lanes,
        # a partial run) stops the corrupt-reference pass as well.
        other_failures = list(failures) + other_failures
        if not report["digest"]["complete"]:
            other_failures.append("digest incomplete")
        code, problems_ = corrupt_verdict(
            {k: v for k, v in injections.items()},
            {k: {leg: set(found) for leg, found in v.items()} for k, v in detected.items()},
            report["digest"]["complete"] and not report["digest"]["equal"], other_failures)
        report["corrupt_reference"] = {"exit": code, "problems": problems_[:50]}
        report["modules"] = summarize_records(records)
        report["summary"] = milestone_summary(records, lane_status, [])
        if code != EXIT_ATTEST:
            failures[:] = problems_
        report["forced_exit"] = code
        return finish(context, report, log, run_started)
    failures.extend(other_failures)
    if not report["digest"]["equal"]:
        failures.append("digest %s differs from the manifest's %s" % (
            line, manifest["reference"]["line"]))
    if report["digest"]["module_differences"]:
        failures.append("%d module digests differ from the manifest"
                        % len(report["digest"]["module_differences"]))
    if not report["digest"]["interpreter_equal"]:
        failures.append("interpreter digest %s differs from the manifest" % lint_line)
    report["modules"] = summarize_records(records)

    # Coverage gate.
    coverage_gate = {}
    for isa in PRIMARY_ISAS:
        used, executed = set(), 0
        for record in records:
            if record["isa"] != isa:
                continue
            leg = record.get("legs", {}).get("L_mir")
            if not leg or (leg["executed_values"] + leg["executed_traps"]) == 0:
                continue
            executed += leg["executed_values"] + leg["executed_traps"]
            # Rules named by the receipt's site records; attest() has checked
            # them against rules_used and rule_counts (step 6b).
            used |= set(record["mir_compile"].get("site_rules") or [])
        missing = [r for r in rules if r not in used]
        coverage_gate[isa] = {"rules": len(rules), "covered": len(rules) - len(missing),
                              "missing": missing, "executed_vectors": executed}
        if lane_status.get(isa) == "unmet":
            coverage_gate[isa]["status"] = "unmet"
            continue
        if not rules:
            failures.append("coverage gate: no ledger rule read from docs/OCORE.md")
        if missing:
            failures.append("coverage gate %s: rules without executed coverage: %s" % (
                isa, missing))
        if executed == 0:
            failures.append("coverage gate %s: zero executed vectors" % isa)
    report["coverage"] = coverage_gate
    for isa in PRIMARY_ISAS:
        if lane_status.get(isa) != "run":
            continue
        compared = sum(((r.get("legs") or {}).get("L_mir") or {}).get("challenge", {}).get(
            "compared", 0) for r in records if r["isa"] == isa)
        coverage_gate[isa]["challenge_compared"] = compared
        if compared == 0:
            failures.append("execution challenge %s: no challenge vector was compared" % isa)

    # Negative controls.
    started = time.monotonic()
    wrong_entries = [by_name[(lane, "1-arith", "arith-w8")] for lane in PRIMARY_ISAS]
    results, control_failures = control_wrong_target(context, runner, wrong_entries)
    report["wrong_target"] = results
    failures.extend(control_failures)
    results, control_failures = control_family12(context, runner, refused, documented)
    report["family12"] = results
    failures.extend(control_failures)
    fired = sorted({c for r in results for c in r["codes"]})
    declared_unreached = set(manifest.get("family12_unreached") or {})
    report["refusal_codes"] = {
        "documented": documented, "fired": fired,
        "not_fired": [c for c in documented if c not in fired],
        "not_fired_and_not_declared_unreached": [
            c for c in documented if c not in fired and c not in declared_unreached]}
    if report["refusal_codes"]["not_fired_and_not_declared_unreached"]:
        failures.append("refusal codes neither fired nor declared unreached: %s" % (
            report["refusal_codes"]["not_fired_and_not_declared_unreached"]))
    report["timings"]["controls"] = round(time.monotonic() - started, 1)

    # Families 10 and 11.
    started = time.monotonic()
    f10_entries, f10_capture = family10_entries(context, runner)
    report["family10_capture"] = f10_capture
    f10_records = run_pool(context, module_job_entry,
                           [(strip_entry(dict(e, expected={"route": "admitted"})), None,
                             "family10") for e in f10_entries
                            if e["lane"] in lanes_to_run], args.jobs)
    report["family10"] = summarize_records(f10_records)
    for lane in PRIMARY_ISAS:
        if lane_status.get(lane) != "run":
            continue
        admitted = [r for r in f10_records if r["isa"] == lane
                    and (r.get("mir_compile") or {}).get("admitted") is True]
        if not admitted:
            failures.append("family 10 admitted zero modules on %s" % lane)
    for record in f10_records:
        for failure in record["failures"]:
            failures.append("family 10 %s: %s" % (record["lane"], failure))
    f11 = [e for e in family11_entries() if e["lane"] in lanes_to_run]
    f11_records = run_pool(context, family11_job_entry, [(strip_entry_f11(e),) for e in f11],
                           args.jobs)
    report["family11"] = f11_records
    # No route outcome is declared for these in-tree corpora (their corpus
    # entries carry expected route None), so a route that does not admit
    # them is not a failure; it is listed here and in the summary, never
    # silently dropped.
    report["family11_not_executed"] = [
        "%s %s %s: %s" % (r["lane"], r["name"], route, family11_execution_status(r, route))
        for r in f11_records for route in ("mir", "emitter")
        if family11_execution_status(r, route) != "executed"]
    for record in f11_records:
        for failure in record["failures"]:
            failures.append("family 11 %s %s: %s" % (record["lane"], record["name"], failure))
    report["family11_leaves"] = family11_leaves(context, runner)
    for record in report["family11_leaves"]:
        if record.get("matches_expected") is False:
            failures.append("family 11 leaf %s on %s does not match its declared route outcome"
                            % (record["name"], record["lane"]))
    report["timings"]["families_10_11"] = round(time.monotonic() - started, 1)

    # Audit totality census.
    census = {"admitted": 0, "refused": 0, "invalid": []}
    for record in records + f10_records:
        outcome = census_outcome(record.get("mir_compile"), documented)
        if outcome == "invalid" or outcome == "not-run":
            census["invalid"].append("%s/%s/%s: %s" % (record["lane"], record["family"],
                                                       record["name"], outcome))
        elif outcome in census:
            census[outcome] += 1
    for record in report["family12"]:
        if record["mir_exit"] == 1 and all(c in documented for c in record["codes"]) and \
                record["codes"]:
            census["refused"] += 1
        else:
            census["invalid"].append("12-refused %s/%s" % (record["isa"], record["name"]))
    for record in f11_records:
        outcome = census_outcome(record.get("mir_compile"), documented)
        if outcome in ("admitted", "refused"):
            census[outcome] += 1
        else:
            census["invalid"].append("family 11 %s/%s: %s" % (record["lane"], record["name"],
                                                              outcome))
    for record in report["family11_leaves"]:
        outcome = census_outcome(record.get("mir_compile"), documented)
        if outcome in ("admitted", "refused"):
            census[outcome] += 1
        else:
            census["invalid"].append("family 11 %s/%s: %s" % (record["lane"], record["name"],
                                                              outcome))
    report["audit_census"] = census
    if census["invalid"]:
        failures.append("audit census: %d modules ended neither admitted nor refused with a "
                        "listed code" % len(census["invalid"]))

    # Frame table.
    report["frame_table"] = frame_table(context)

    # Mutants.
    started = time.monotonic()
    report["mutants"] = run_mutants(context, args, mutants, semantic, by_record, lanes_to_run,
                                    failures, unmet_isas={LANES[lane]["isa"] for lane, status
                                                          in lane_status.items()
                                                          if status == "unmet"})
    report["timings"]["mutants"] = round(time.monotonic() - started, 1)
    report["summary"] = milestone_summary(records, lane_status, report["mutants"])
    return finish(context, report, log, run_started)


def family11_execution_status(record, route):
    """"executed" when the route's object ran its family 11 vectors (whatever
    the result: a difference is a failure of its own); otherwise why not."""
    item = (record.get("execution") or {}).get(route)
    if item is None:
        return "no execution record"
    status = item.get("status")
    if status in ("ok", "differs"):
        return "executed"
    if status is None and item.get("executed_values"):
        return "executed"
    return status or "no vector executed"


def family11_job_entry(context, entry):
    return family11_job(context, entry)


def strip_entry_f11(entry):
    return {k: entry[k] for k in entry if k in ("family", "name", "isa", "lane", "target",
                                                "module", "module_bytes", "functions",
                                                "vectors", "expected", "source", "golden")}


def run_mutants(context, args, mutants, semantic, by_record, lanes_to_run, failures,
                unmet_isas=()):
    """Plan every declared mutant on every module receipt, run the instances
    and compare each (mutant, ISA) outcome with mutants.json."""
    tasks, planned = [], {}
    for declared in mutants["mutants"]:
        mutant = declared["id"]
        for entry in semantic:
            lane = entry["lane"]
            if lane not in lanes_to_run:
                continue
            record = by_record.get((lane, entry["family"], entry["name"]))
            receipt_path = module_dir(context, lane, entry["family"], entry["name"]) \
                / "mir.receipt.json"
            if record is None or not (record.get("attestation") or {}).get("ok") \
                    or not receipt_path.is_file():
                planned.setdefault((mutant, lane), {"unplannable": []})["unplannable"] = \
                    planned.get((mutant, lane), {}).get("unplannable", []) + [entry["name"]]
                continue
            receipt = json.loads(receipt_path.read_text())
            try:
                plan = plan_mutant(mutant, receipt)
            except MutantEngineError as error:
                plan = {"instances": [], "unmatched": [{"problem": str(error)}], "sites": 0}
            slot = planned.setdefault((mutant, lane), {})
            key = "modules_with_sites" if plan["sites"] else "modules_without_site"
            slot.setdefault(key, []).append("%s/%s" % (entry["family"], entry["name"]))
            slot.setdefault("sites", 0)
            slot["sites"] += plan["sites"]
            slot.setdefault("instances", 0)
            slot["instances"] += len(plan["instances"])
            if plan["unmatched"]:
                slot.setdefault("unmatched", []).append(
                    {"module": "%s/%s" % (entry["family"], entry["name"]),
                     "items": plan["unmatched"]})
            for number, instance in enumerate(plan["instances"]):
                slug = "i%04d" % number if mutant in PER_SITE_MUTANTS else "all"
                tasks.append({"mutant": mutant, "lane": lane, "family": entry["family"],
                              "name": entry["name"], "instance": instance["id"],
                              "slug": slug, "ops": instance["ops"]})
    # Control: a no-op edit of every attested module must survive. It runs the
    # same path (canonical re-encoding, plain MIR door, own assembler, the
    # module's carrier, every vector), so a kill cannot come from that path.
    controls = []
    for entry in semantic:
        lane = entry["lane"]
        record = by_record.get((lane, entry["family"], entry["name"]))
        if lane in lanes_to_run and record is not None and \
                (record.get("attestation") or {}).get("ok"):
            controls.append({"mutant": NOOP_CONTROL, "lane": lane, "family": entry["family"],
                             "name": entry["name"], "instance": NOOP_CONTROL, "slug": "noop",
                             "ops": []})
    observations = run_pool(context, mutant_job_entry, [(t,) for t in tasks + controls],
                            args.jobs)
    noop = [o for o in observations if o["mutant"] == NOOP_CONTROL]
    observations = [o for o in observations if o["mutant"] != NOOP_CONTROL]
    result = {"declared": {}, "observed": {}, "differences": [], "planned": {},
              "instances_run": len(observations)}
    bad_noop = [o for o in noop if o["outcome"] != "survives"]
    result["noop_control"] = {"instances": len(noop), "not_surviving": [
        {k: o.get(k) for k in ("lane", "family", "name", "outcome", "detail", "execution")}
        for o in bad_noop][:20]}
    if bad_noop or len(noop) != len(controls):
        failures.append("no-op mutant control: %d of %d instances did not survive" % (
            len(bad_noop) + len(controls) - len(noop), len(controls)))
    for (mutant, lane), slot in planned.items():
        result["planned"]["%s %s" % (mutant, lane)] = {
            "sites": slot.get("sites", 0), "instances": slot.get("instances", 0),
            "modules_with_sites": slot.get("modules_with_sites", []),
            "modules_without_site": slot.get("modules_without_site", []),
            "unmatched": slot.get("unmatched", []), "unplannable": slot.get("unplannable", [])}
    for declared in mutants["mutants"]:
        mutant = declared["id"]
        for isa in mutants["isas"]:
            lanes = [lane for lane in lanes_to_run if LANES[lane]["isa"] == isa]
            if not lanes and isa in unmet_isas:
                # --allow-unmet: recorded as unmet, never as the declared outcome.
                result["observed"]["%s %s" % (mutant, isa)] = "unmet"
                result["declared"]["%s %s" % (mutant, isa)] = declared["expected"][isa]
                continue
            if not lanes:
                result["observed"]["%s %s" % (mutant, isa)] = "not-run"
                result["differences"].append({"mutant": mutant, "isa": isa,
                                              "declared": declared["expected"][isa],
                                              "observed": "not-run"})
                continue
            mine = [o for o in observations if o["mutant"] == mutant and o["lane"] in lanes]
            outcome = aggregate_mutant(mutant, mine, None)
            result["observed"]["%s %s" % (mutant, isa)] = outcome
            result["declared"]["%s %s" % (mutant, isa)] = declared["expected"][isa]
            counts = {}
            for o in mine:
                counts[o["outcome"]] = counts.get(o["outcome"], 0) + 1
            result.setdefault("instance_outcomes", {})["%s %s" % (mutant, isa)] = counts
            kinds = {}
            for o in mine:
                for kind in (o.get("execution") or {}).get("kill_kinds") or []:
                    kinds[kind] = kinds.get(kind, 0) + 1
            result.setdefault("kill_kinds", {})["%s %s" % (mutant, isa)] = kinds
            if outcome != declared["expected"][isa]:
                result["differences"].append({
                    "mutant": mutant, "isa": isa, "declared": declared["expected"][isa],
                    "observed": outcome, "instance_outcomes": counts,
                    "examples": [{k: o.get(k) for k in ("lane", "family", "name", "instance",
                                                        "outcome", "detail", "scan",
                                                        "execution")}
                                 for o in mine if o["outcome"] != declared["expected"][isa]][:5]})
    result["basis_counts"] = basis_count_check(result["planned"], planned_mc_pairs(context,
                                                                                  lanes_to_run))
    for problem in result["basis_counts"]["differences"]:
        failures.append("mutant site count differs from the mutants.json basis: " + problem)
    for key, slot in result["planned"].items():
        if slot["unmatched"]:
            real = [u for u in slot["unmatched"] for item in u["items"] if "problem" in item]
            if real:
                result.setdefault("unmatched_sites", []).append(key)
    output = Path(context["output_dir"])
    result["excluded_sites"] = excluded_sites(mutants, result["planned"])
    calibration = {"format": CALIBRATION_FORMAT, "mutants_sha256": file_sha256(MUTANTS_PATH),
                   "note": "every observation of this run; mutants.json is not modified",
                   "observations": observations, "planned": result["planned"],
                   "observed": result["observed"], "declared": result["declared"],
                   "differences": result["differences"],
                   "kill_kinds": result.get("kill_kinds", {}),
                   "instance_outcomes": result.get("instance_outcomes", {}),
                   "excluded_sites": result["excluded_sites"]}
    name = "calibration.json" if args.calibrate else "mutant-observations.json"
    (output / name).write_text(json.dumps(calibration, indent=1, sort_keys=True) + "\n")
    for difference in result["differences"]:
        failures.append("mutant %s on %s: declared %s, observed %s" % (
            difference["mutant"], difference["isa"], difference["declared"],
            difference["observed"]))
    for key in result.get("unmatched_sites", []):
        failures.append("mutant sites without the declared shape: %s" % key)
    return result


def excluded_sites(mutants, planned):
    """Every site the engine left out as an equivalent mutant, with whether
    the mutant's declaration (edit or basis text) names it. An exclusion the
    declaration does not name is listed for review; it is not a failure by
    itself, because the excluded edit would not change the executed
    document."""
    texts = {m["id"]: "%s %s" % (m.get("edit", ""), m.get("basis", ""))
             for m in mutants["mutants"]}
    out = []
    for key, slot in sorted(planned.items()):
        mutant = key.split(" ")[0]
        for group in slot.get("unmatched", []):
            for item in group["items"]:
                if "excluded" not in item:
                    continue
                label = item.get("site") or "%s %s" % (item.get("function"),
                                                       item.get("native_function"))
                tokens = [t for t in re.split(r"[^A-Za-z0-9_]+", label) if "_" in t
                          or t == item.get("native_function")]
                tokens = [t.split("::")[-1] for t in tokens if t]
                named = any(t and t in texts.get(mutant, "") for t in tokens)
                out.append({"mutant_lane": key, "module": group["module"], "site": label,
                            "reason": item["excluded"], "named_in_declaration": named})
    return out


# Site and instance counts stated in the basis text of mutants.json, per
# primary ISA lane (the riscv64-lp64 lane is counted separately).
BASIS_COUNTS = {"MZ": {"sites": 238}, "MB": {"sites": 14, "instances": 13},
                "MP": {"instances": 13}}
BASIS_MC_PAIRS = {"native_ir::switch_w1": 1, "native_ir::switch_w7": 8,
                  "native_ir::switch_w33": 8, "native_ir::switch_w64": 8,
                  "native_ir::switch_300": 300}


def planned_mc_pairs(context, lanes):
    out = {}
    for lane in lanes:
        path = module_dir(context, lane, "8-control-calls", "switches") / "mir.receipt.json"
        if not path.is_file():
            continue
        counts = {}
        for instance in plan_mutant("MC", json.loads(path.read_text()))["instances"]:
            function = instance["id"].split(":", 1)[1].rsplit(":", 1)[0]
            counts[function] = counts.get(function, 0) + 1
        out[lane] = counts
    return out


def basis_count_check(planned, mc_pairs):
    """Compare planned site and instance counts with the mutants.json basis."""
    differences, observed = [], {}
    for lane in PRIMARY_ISAS:
        for mutant, counts in BASIS_COUNTS.items():
            slot = planned.get("%s %s" % (mutant, lane))
            if slot is None:
                continue
            for field, want in counts.items():
                got = slot.get(field)
                observed["%s %s %s" % (mutant, lane, field)] = got
                if got != want:
                    differences.append("%s %s %s: planned %s, basis %s" % (
                        mutant, lane, field, got, want))
        if lane in mc_pairs:
            observed["MC %s pairs" % lane] = mc_pairs[lane]
            if mc_pairs[lane] != BASIS_MC_PAIRS:
                differences.append("MC %s pairs %s, basis %s" % (lane, mc_pairs[lane],
                                                                 BASIS_MC_PAIRS))
    return {"observed": observed, "basis": {"counts": BASIS_COUNTS, "mc_pairs": BASIS_MC_PAIRS},
            "differences": differences}


def summarize_records(records):
    out = []
    for record in records:
        legs = {}
        for leg, value in (record.get("legs") or {}).items():
            legs[leg] = {k: value[k] for k in ("executed_values", "executed_traps",
                                               "mismatch_count", "trap_failures",
                                               "full_register_d2_count")}
            legs[leg]["batch_valid"] = value["batch"]["valid"]
            if value.get("challenge"):
                legs[leg]["challenge"] = value["challenge"]
        out.append({"lane": record["lane"], "family": record["family"], "name": record["name"],
                    "vectors": record["vectors"], "seconds": record.get("seconds"),
                    "attested": (record.get("attestation") or {}).get("ok"),
                    "attestation_reason": (record.get("attestation") or {}).get("reason"),
                    "emitter_status": record.get("emitter_status"),
                    "mir_admitted": (record.get("mir_compile") or {}).get("admitted"),
                    "lint_mismatches": (record.get("lint") or {}).get("mismatch_count"),
                    "expected_source": record.get("expected_source", "reference"),
                    "legs": legs, "failures": record["failures"], "notes": record["notes"]})
    return out


def milestone_summary(records, lane_status, mutants):
    out = {}
    for isa in PRIMARY_ISAS:
        mine = [r for r in records if r["isa"] == isa]
        execution = "native" if LANES[isa]["runner"] == "native" else \
            "emulated (%s user-mode)" % LANES[isa]["runner"]
        legs = {}
        for leg in ("L_old", "L_mir"):
            ran = [r["legs"][leg] for r in mine if leg in (r.get("legs") or {})]
            legs[leg] = {"modules": len(ran),
                         "value_vectors": sum(x["executed_values"] for x in ran),
                         "trap_vectors": sum(x["executed_traps"] for x in ran),
                         "mismatches": sum(x["mismatch_count"] for x in ran),
                         "invalid_batches": sum(1 for x in ran if not x["batch"]["valid"]),
                         "full_register_d2_differences":
                             sum(x["full_register_d2_count"] for x in ran),
                         "challenge_vectors": sum((x.get("challenge") or {}).get("vectors", 0)
                                                  for x in ran),
                         "challenge_compared": sum((x.get("challenge") or {}).get("compared", 0)
                                                   for x in ran),
                         "challenge_mismatches": sum((x.get("challenge") or {}).get(
                             "mismatch_count", 0) for x in ran)}
        out[isa] = {
            "status": lane_status.get(isa),
            "lanes": sorted({r["lane"] for r in mine}),
            "lowering_and_verification": {
                "modules": len(mine),
                "admitted": sum(1 for r in mine if (r.get("mir_compile") or {}).get("admitted"))},
            "artifact_construction_with_attestation": {
                "attested": sum(1 for r in mine if (r.get("attestation") or {}).get("ok")),
                "executions_bound_to_attested_object": sum(1 for r in mine
                                                           if r.get("mir_binding") == "ok"),
                "failed": sum(1 for r in mine if r.get("attestation") is not None
                              and not r["attestation"]["ok"])},
            "execution": {"kind": execution, "legs": legs},
            "semantic_comparison": {
                "interpreter_mismatches": sum((r.get("lint") or {}).get("mismatch_count") or 0
                                              for r in mine),
                "L_old_mismatches": legs["L_old"]["mismatches"],
                "L_mir_mismatches": legs["L_mir"]["mismatches"]},
        }
    return out


def finish(context, report, log, run_started):
    output = Path(context["output_dir"])
    report["timings"]["total"] = round(time.monotonic() - run_started, 1)
    with open(output / "commands.jsonl", "w") as handle:
        for item in log:
            handle.write(json.dumps(item, sort_keys=True) + "\n")
    hits = self_scan(output, forbidden_strings(context), forbidden_words(context))
    report["self_scan"] = {"files_with_local_paths": hits[:50], "count": len(hits)}
    if hits:
        report["failures"].append("output contains local paths or names in %d files" % len(hits))
    if report.get("forced_exit") is not None:
        # --corrupt-reference: its exit 31 stands only when nothing else
        # failed (corrupt_verdict already folded every earlier failure in)
        # and the output is clean; otherwise the run is red.
        code = report["forced_exit"] if not report["failures"] and not hits \
            and report["forced_exit"] == EXIT_ATTEST else EXIT_FAIL
    elif report["attestation_failures"]:
        code = EXIT_ATTEST
    elif report["failures"]:
        code = EXIT_FAIL
    else:
        code = EXIT_OK
    status = {EXIT_OK: "green", EXIT_FAIL: "red", EXIT_ATTEST: "exit-31"}[code]
    passing = EXIT_ATTEST if report.get("forced_exit") is not None else EXIT_OK
    if code == passing and report.get("unmet"):
        # --allow-unmet lets the other lanes run and be reported. The unmet
        # lanes did not pass, so the run does not end with its mode's passing
        # exit, whatever the other gates concluded.
        code, status = EXIT_FAIL, "unmet-lanes"
    report["exit"] = code
    report["status"] = status
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    for needle, name in context["scrub"]:
        text = text.replace(needle, name)
    (output / "report.json").write_text(text)
    summary = summary_text(report)
    (output / "summary.txt").write_text(summary)
    shutil.rmtree(context["scratch"], ignore_errors=True)
    print(summary, end="")
    return code


def summary_text(report):
    lines = ["OCORE-NATIVE-MIR route check: mode %s, status %s, exit %d" % (
        report["mode"], report["status"], report["exit"])]
    if report.get("digest"):
        lines.append(report["digest"]["line"] + (" (equal to the manifest)"
                                                if report["digest"]["equal"] else
                                                " (manifest: %s)" % report["digest"]["manifest_line"]))
    if report.get("pins"):
        lines.append("tool pins (%s, file sha256 %s): %s" % (
            report["pins"]["source"], str(report["pins"].get("file_sha256"))[:16],
            "all equal" if not report["pins"]["failures"]
            else "NOT EVIDENCE: %d failures" % len(report["pins"]["failures"])))
    if report.get("challenge"):
        lines.append("execution challenge seed %s" % report["challenge"]["seed"])
    for item in report.get("unmet", []):
        lines.append("UNMET %s: %s" % (item["lane"], ", ".join(item["missing"])))
    for isa, row in (report.get("summary") or {}).items():
        legs = row["execution"]["legs"]
        lines.append("%s [%s]: admitted %d/%d, attested %d, bound %d, execution %s; L_old %d values + %d "
                     "traps, %d mismatches; L_mir %d values + %d traps, %d mismatches; "
                     "interpreter mismatches %d" % (
                         isa, row["status"], row["lowering_and_verification"]["admitted"],
                         row["lowering_and_verification"]["modules"],
                         row["artifact_construction_with_attestation"]["attested"],
                         row["artifact_construction_with_attestation"][
                             "executions_bound_to_attested_object"],
                         row["execution"]["kind"], legs["L_old"]["value_vectors"],
                         legs["L_old"]["trap_vectors"], legs["L_old"]["mismatches"],
                         legs["L_mir"]["value_vectors"], legs["L_mir"]["trap_vectors"],
                         legs["L_mir"]["mismatches"],
                         row["semantic_comparison"]["interpreter_mismatches"]))
        lines.append("  %s L_mir execution challenge: %d vectors, %d compared, %d mismatches"
                     % (isa, legs["L_mir"]["challenge_vectors"],
                        legs["L_mir"]["challenge_compared"],
                        legs["L_mir"]["challenge_mismatches"]))
    mutants = report.get("mutants")
    if mutants:
        lines.append("mutants: %d instances run, %d differences from mutants.json" % (
            mutants["instances_run"], len(mutants["differences"])))
        kinds = {}
        for counts in (mutants.get("kill_kinds") or {}).values():
            for kind, number in counts.items():
                kinds[kind] = kinds.get(kind, 0) + number
        lines.append("  kill kinds (instances): %s" % json.dumps(kinds, sort_keys=True))
        unnamed = [e for e in mutants.get("excluded_sites", []) if not e["named_in_declaration"]]
        lines.append("  excluded equivalent sites: %d, not named in the declaration: %d %s" % (
            len(mutants.get("excluded_sites", [])), len(unnamed),
            json.dumps(sorted({"%s %s %s" % (e["mutant_lane"], e["module"], e["site"])
                               for e in unnamed}))[:400]))
        for key in sorted(mutants["observed"]):
            lines.append("  %s: observed %s, declared %s" % (
                key, mutants["observed"][key], mutants["declared"].get(key)))
    for record in report.get("bypass_controls") or []:
        lines.append("bypass %s %s: exit %s %s (expected %s) %s%s" % (
            record["lane"], record["control"], record["exit"], record["reason"],
            record["expected_reason"], "ok" if record["ok"] else "FAILED",
            "; " + record["result"] if record["control"].startswith("B10") else ""))
    if "family11_not_executed" in report:
        lines.append("family 11 routes without an execution: %d %s" % (
            len(report["family11_not_executed"]),
            json.dumps(report["family11_not_executed"][:12])))
    if report.get("corrupt_reference"):
        lines.append("corrupt-reference verdict: exit %d" % report["corrupt_reference"]["exit"])
    lines.append("failures: %d" % len(report["failures"]))
    for failure in report["failures"][:60]:
        lines.append("FAIL " + failure)
    lines.append("timings (s): %s" % json.dumps(report["timings"], sort_keys=True))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# command line


def attest_main(argv):
    parser = argparse.ArgumentParser(prog="check_ocore_native_mir_route.py attest")
    for name in ("--ocorec", "--clang", "--module", "--receipt", "--object", "--kept-assembly",
                 "--target", "--work"):
        parser.add_argument(name, required=True)
    parser.add_argument("--emitter-object")
    args = parser.parse_args(argv)
    work = Path(args.work)
    if work.exists():
        print("usage: --work %s already exists; attest never deletes a directory" % args.work,
              file=sys.stderr)
        return EXIT_USAGE
    context = {"output_dir": str(Path.cwd().resolve()), "tool_names": {
        str(Path(args.ocorec).resolve()): "ocorec", str(Path(args.clang).absolute()): "clang"},
        "tool_env": dict(os.environ), "scrub": [(str(Path.cwd().resolve()), ".")]}
    runner = Runner(context, [])
    tools = {"runner": runner, "ocorec": str(Path(args.ocorec).resolve()),
             "clang": str(Path(args.clang).absolute()),
             "ocorec_sha256": file_sha256(Path(args.ocorec).resolve())}
    try:
        result = attest(Path(args.module), Path(args.receipt), Path(args.object),
                        Path(args.kept_assembly), args.target, tools=tools, work=work,
                        emitter_object=Path(args.emitter_object) if args.emitter_object else None)
    except AttestationError as error:
        print("ATTEST FAIL %s %s" % (error.reason, error.detail))
        return EXIT_ATTEST
    print("ATTEST OK %s" % json.dumps(result["steps"]))
    return EXIT_OK


def bind_main(argv):
    """check_ocore_native_mir_route.py bind --object O --executable E
    [--symbol NAME ...]: exit 0 and "BIND OK" when E contains O's code as
    linked from it; exit 31 and "BIND FAIL <reason>" otherwise."""
    parser = argparse.ArgumentParser(prog="check_ocore_native_mir_route.py bind")
    parser.add_argument("--object", required=True)
    parser.add_argument("--executable", required=True)
    parser.add_argument("--symbol", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        summary = bind_executable(Path(args.object).read_bytes(),
                                  Path(args.executable).read_bytes(), args.symbol)
    except BindingError as error:
        print("BIND FAIL %s %s" % (error.reason, error.detail))
        return EXIT_ATTEST
    print("BIND OK %s" % json.dumps(summary, sort_keys=True))
    return EXIT_OK


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "attest":
        return attest_main(argv[1:])
    if argv and argv[0] == "bind":
        return bind_main(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--ocorec", required=True)
    parser.add_argument("--interpreter", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--llvm-library", required=True,
                        help="the LLVM shared library ocorec's LLVM import parses with")
    parser.add_argument("--ld-lld")
    parser.add_argument("--qemu-aarch64")
    parser.add_argument("--qemu-riscv64")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--allow-unmet", default="")
    parser.add_argument("--pins", default="",
                        help="a tool pin file in place of the committed one (recorded in the "
                             "report); unless its bytes equal the committed file the run is "
                             "not evidence and never green")
    parser.add_argument("--only", default="",
                        help="development only: comma-separated module names to run; a "
                             "filtered run is always red")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--corrupt-reference", action="store_true")
    mode.add_argument("--calibrate", action="store_true")
    args = parser.parse_args(argv)
    if not 1 <= args.jobs <= 8:
        print("usage: --jobs must be between 1 and 8", file=sys.stderr)
        return EXIT_USAGE
    try:
        return main_run(args)
    finally:
        # finish() removes the scratch directory; a crash must not leave it.
        if _SCRATCH:
            shutil.rmtree(_SCRATCH[-1], ignore_errors=True)


_SCRATCH = []


if __name__ == "__main__":
    sys.exit(main())
