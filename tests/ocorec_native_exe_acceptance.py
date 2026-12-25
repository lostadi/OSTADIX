#!/usr/bin/env python3
"""Acceptance suite for `ocorec --emit exe` (compiler-owned native executables).

The suite qualifies the in-process path O-core source -> verified MIR ->
target assembly -> in-process encoder -> fixups -> ELF64 writer -> standalone
executable. It does not trust the compiler's own unit vectors: behaviour is
compared with an independent Python model of each fixture, with a reference
executable built from the same retained assembly by an independent assembler
and linker (clang integrated assembler + ld.lld), and with an independent ELF
reader. The largest programs are World's self-checks, which the kernel also
runs: their output is pinned by the fixtures of the hosted Rust implementation.

Phases
  build  compile fixtures and negative controls with the ocorec under test;
         check CLI output safety, determinism, ELF structure, a restricted
         environment in which every execve after the compiler's own fails
         (seccomp; --emit obj is the positive control) and, with --trace, that
         strace sees no subprocess; write a bundle directory with every
         artifact, its retained assembly and a manifest of SHA-256 sums.
  run    on an execution host, verify every artifact hash, execute each
         executable natively or under qemu-user, compare with the oracle,
         build and run clang+ld.lld references, and measure size, startup,
         runtime and peak RSS (native execution only).
  all    build and run on one host.

Every check reports PASS, FAIL or UNMET. UNMET marks a missing prerequisite or
an unimplemented target capability; it is never success. Exit status: 1 when
any check fails, 2 when none fails but a required check is unmet, else 0.
Execution evidence keeps its environment label: physical (native), emulated
(qemu-user) or static (inspection only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "ocorec_native_exe"

# Per catalog id: exe status at the qualified revision, ELF machine, the
# fixture syscall module, the qemu-user runner, clang triple and the trap
# signal the bounds-check fixture must die with. A catalog target missing
# here fails the inventory check (added-backend omission is never skipped).
TARGETS = {
    "x86_64": {"exe": "implemented", "e_machine": 62, "sys": "sys_x86_64.oc",
               "qemu": "qemu-x86_64", "clang": "x86_64-unknown-linux-gnu",
               "host_arch": ("x86_64", "amd64"), "trap": (signal.SIGILL,)},
    "aarch64": {"exe": "implemented", "e_machine": 183, "sys": "sys_aarch64.oc",
                "qemu": "qemu-aarch64", "clang": "aarch64-unknown-linux-gnu",
                "host_arch": ("aarch64", "arm64"), "trap": (signal.SIGILL, signal.SIGTRAP)},
    "rv64gc": {"exe": "implemented", "e_machine": 243, "sys": "sys_riscv64.oc",
               "qemu": "qemu-riscv64", "clang": "riscv64-unknown-linux-gnu",
               "host_arch": ("riscv64",), "trap": (signal.SIGILL, signal.SIGTRAP)},
}

# --------------------------------------------------------------------------
# Independent oracle. Declared profile (fixed before any result was seen):
# two's-complement wrapping at the declared width for + - *, signed division
# truncating toward zero with the remainder taking the dividend's sign, shift
# counts below the width, `as` truncating or sign-extending. No fixture
# divides by zero or computes MIN / -1.
# --------------------------------------------------------------------------
M64 = (1 << 64) - 1


def _u(x: int, bits: int = 64) -> int:
    return x & ((1 << bits) - 1)


def _s(x: int, bits: int) -> int:
    x = _u(x, bits)
    return x - (1 << bits) if x >> (bits - 1) else x


def _tdiv(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def _trem(a: int, b: int) -> int:
    return a - b * _tdiv(a, b)


def _unsigned_mix(a: int, b: int, shift: int) -> int:
    return _u((_u(a + b) ^ _u(a - b) ^ _u(a * b)) + a // b + a % b + _u(a << shift) + (a >> shift))


def _signed_mix(a: int, b: int, shift: int) -> int:
    return _u(_tdiv(a, b) + _trem(a, b) + (a >> shift) + _s(a << shift, 64))


def _compare_mask(a: int, b: int, ua: int, ub: int) -> int:
    bits = [a < b, a <= b, a > b, a >= b, a == b, a != b, ua < ub, ua <= ub, ua > ub, ua >= ub]
    return sum(1 << i for i, bit in enumerate(bits) if bit)


def _collatz(n: int) -> int:
    steps = 0
    while n != 1:
        n = n // 2 if n % 2 == 0 else 3 * n + 1
        steps += 1
    return steps


def _primes_below(limit: int) -> int:
    return sum(1 for c in range(2, limit) if all(c % d for d in range(2, int(c ** 0.5) + 1)))


def _fib(n: int) -> int:
    a, b = 0, 1
    for _ in range(n):
        a, b = b, _u(a + b)
    return a


def _ack(m: int, n: int) -> int:
    if m == 0:
        return n + 1
    if n == 0:
        return _ack(m - 1, 1)
    return _ack(m - 1, _ack(m, n - 1))


def _lines(*values: int) -> bytes:
    return "".join(f"{v}\n" for v in values).encode()


def oracle() -> dict:
    folded = 7
    for op in (lambda x, y: _u(x + y), lambda x, y: _u(x - y), lambda x, y: _u(x * y), lambda x, y: x ^ y):
        folded = op(folded, 1000003)
    return {
        "hello": {"stdout": b"Hello, Lee\n", "exit": 0},
        "arith": {"stdout": _lines(
            _unsigned_mix(1234567, 89, 3), _unsigned_mix(M64, 3, 1),
            _unsigned_mix(1 << 63, 7, 63), _unsigned_mix(987654321987, 12345, 13),
            _unsigned_mix(5, 9, 0),
            _signed_mix(-1234567, 89, 3), _signed_mix(-9223372036854775807, -7, 1),
            _signed_mix(123456789, -1000, 13), _signed_mix(-5, 2, 0),
            _u(200 + 100, 8) * 1000 + _u(200 * 3, 8), _u(_s(-100 * 3, 8)),
            _u(60000 + 10000, 16), _u(_s(-30000 - 10000, 16)),
            _u(4294967295 * 4294967295), sum((i + 1) * (i + 1) for i in range(12))), "exit": 0},
        "control": {"stdout": _lines(
            _compare_mask(-1, 0, M64, 1),
            _compare_mask(-(1 << 63), (1 << 63) - 1, 1 << 63, (1 << 63) - 1),
            _compare_mask(7, 7, 7, 7), _compare_mask(5, -5, 5, _u(-5)),
            sum(range(1, 1001)), _collatz(27), _primes_below(2000), _fib(90),
            sum(i for i in range(1, 101) if i % 3)), "exit": 0},
        "calls": {"stdout": _lines(_fib(25), _ack(2, 3), 1, 1, 144, 999, folded), "exit": 0},
        "static_data": {"stdout": _lines(
            sum([2, 3, 5, 7, 11, 13, 17, 19]), 1 + 1000 + 1000000 + 1000000000000,
            77 + 4000000000, 42, sum(i * i for i in range(16)), 11), "exit": 0},
        "aligned_frame": {"stdout": _lines(sum(_u(i * 3, 8) for i in range(65)) * 100 + 0), "exit": 0},
        "bounds_trap": {"stdout": _lines(40), "trap": True},
        "exit_code": {"stdout": b"", "exit": 42},
        "atomic_add": {"stdout": b"", "exit": 1 * 10 + 3},
        "names": {"stdout": b"", "exit": 1 + 2 + 4 + 8 + 16 + 32 + 64 + 128},
        "static_layout": {"stdout": struct.pack("<B7xQh2xIB7xQh2xI", 1, 2**64 - 2, -3, 4, 5, 6, 32767, 2**32 - 8)
                          + struct.pack("<QB7xQB7xQB7x", 9, 10, 11, 12, 0, 0)
                          + struct.pack("<B7xB7xB7xB7x", 3, 0, 2, 2) + bytes([1, 0, 1])
                          + struct.pack("<5H3i6B", 513, 0, 1027, 65534, 255, -2, 0, 2**31 - 1, 14, 15, 16, 17, 0, 0),
                          "exit": 0},
        **{f"world_{name}": {"stdout": world_transcript(name), "exit": 0} for name in WORLD},
    }


# World's self-checks: the kernel's test program -> its probe mode and the
# modules of ocore/world that ocore/kernel/build.sh links with it.
WORLD = {
    "identity": (27, ["identity"]),
    "protocol": (28, ["identity", "protocol", "codec"]),
    "value": (29, ["protocol", "value", "sha256", "value_codec"]),
    "receipt": (30, ["identity", "protocol", "value", "sha256", "value_codec", "receipt", "receipt_codec"]),
}


def signing_preimages(corpus: bytes) -> bytes:
    """The bytes that are signed, for every record of the receipt corpus, as
    ocore/kernel/smoke-world-receipt-qemu.sh derives them."""
    out, at = b"", 0
    while at < len(corpus):
        total, body = (int.from_bytes(corpus[at + field:at + field + 4], "big") for field in (12, 16))
        record = corpus[at:at + total]
        assert total == 24 + body + 96 and len(record) == total, "malformed receipt corpus"
        out += b"OSTADIX/OWRECEIPT/V1\0" + record[8:12] + record[16:20] + record[24 + body:56 + body]
        out += record[24:24 + body]
        at += total
    return out


def world_transcript(name: str) -> bytes:
    """What a self-check prints: the corpus that the hosted Rust implementation
    wrote, then the lines that the kernel's own test requires, in its order."""
    corpus = (ROOT / "tests" / "fixtures" / f"world_{name}_v1.hex").read_text().strip()
    label = f"WORLD_{name.upper()}_V1"
    lines = [f"{label}_HEX={corpus}"]
    if name in ("value", "receipt"):
        lines.append(f"{label}_SHA256={hashlib.sha256(bytes.fromhex(corpus)).hexdigest()}")
    if name == "receipt":
        lines.append(f"{label}_PREIMAGE_HEX={signing_preimages(bytes.fromhex(corpus)).hex()}")
    smoke = (ROOT / "ocore" / "kernel" / f"smoke-world-{name}-qemu.sh").read_text()
    required = re.findall(rf'^    "(World {name} .*)\\n",$', smoke, re.M)
    assert required and required[-1].endswith("post-test timer: online"), f"{name}: {required}"
    return "".join(f"{line}\n" for line in lines + required).encode()


_ported = tempfile.TemporaryDirectory(prefix="ocorec-world-")


def world_self_check(name: str) -> str:
    """The kernel's test program with its three privileged intrinsics replaced:
    a process cannot mask interrupts, and where the kernel halts it exits. Its
    serial line and its timer are fixtures of this suite."""
    path = Path(_ported.name) / f"world_{name}_semantics.oc"
    if not path.exists():
        text = (ROOT / "ocore" / "kernel" / path.name).read_text()
        for old, new, count in (("halt();", "leave();", 3), ("disable_interrupts();", "", 2),
                                ("enable_interrupts();", "", 1),
                                ("use runtime::interrupts::", "use acceptance::world_ticks::", 1),
                                ("use runtime::serial::write;\n", "use acceptance::world_serial::write;\n"
                                 "use acceptance::world_serial::leave;\n", 1)):
            assert text.count(old) == count, f"{path.name}: {text.count(old)} times {old!r}, expected {count}"
            text = text.replace(old, new)
        path.write_text(text)
    return str(path)


def sources(fixture: str, sys_module: str) -> list[str]:
    """The files of a program, in the order they are given to the compiler."""
    if not fixture.startswith("world_"):
        return [str(FIXTURES / f"{fixture}.oc"), str(FIXTURES / sys_module)]
    name = fixture.removeprefix("world_")
    mode, modules = WORLD[name]
    start = Path(_ported.name) / f"start_{name}.oc"
    start.write_text(f"module acceptance::{fixture};\n\nuse kernel::{fixture}_semantics::start;\n\n"
                     f"@export\n@no_mangle\npub unsafe fn _start() -> never {{\n    start({mode});\n}}\n")
    # The protocol's self-check takes identity's corpus from its self-check.
    checks = [world_self_check(name)] + ([world_self_check("identity")] if name == "protocol" else [])
    return [str(start), *checks, *(str(ROOT / "ocore" / "world" / f"{module}.oc") for module in modules),
            str(FIXTURES / "world_serial.oc"), str(FIXTURES / "world_ticks.oc"), str(FIXTURES / sys_module)]


POSITIVE = ["hello", "arith", "control", "calls", "static_data", "aligned_frame", "bounds_trap", "exit_code",
            "atomic_add", "names", "static_layout", *(f"world_{name}" for name in WORLD)]
# Negative controls: fixture -> required diagnostic, for every target or one each.
NEGATIVE = {
    "reject_unresolved": "unresolved symbol 'missing_provider'",
    "reject_inline_asm": "frobnicate",
    "reject_privileged": {"x86_64": "privileged instruction 'hlt'", "aarch64": "emission: wfi",
                          "rv64gc": "emission: wfi"},
    "reject_no_start": "no _start entry symbol",
}

# --------------------------------------------------------------------------
# Result bookkeeping
# --------------------------------------------------------------------------


class Report:
    def __init__(self) -> None:
        self.checks: list[dict] = []
        self.measurements: dict = {}

    def add(self, check_id: str, status: str, detail: str = "", **extra) -> None:
        assert status in ("PASS", "FAIL", "UNMET")
        row = {"id": check_id, "status": status, "detail": detail}
        row.update(extra)
        self.checks.append(row)
        print(f"{status:5} {check_id}" + (f"  -- {detail}" if detail else ""), flush=True)

    def exit_code(self) -> int:
        statuses = {c["status"] for c in self.checks}
        if "FAIL" in statuses:
            return 1
        if "UNMET" in statuses:
            return 2
        return 0


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd, cwd=None, env=None, timeout=120, stdin=None):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout, stdin=stdin)


# --------------------------------------------------------------------------
# Independent ELF64 reader (shares no code with ocorec's writer)
# --------------------------------------------------------------------------
PT_NAMES = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 6: "PHDR", 7: "TLS",
            0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO",
            0x6474E553: "GNU_PROPERTY"}


def read_elf(data: bytes) -> dict:
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("not ELFCLASS64 little-endian")
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize,
     e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off)
        phdrs.append({"type": PT_NAMES.get(p_type, hex(p_type)), "flags": p_flags, "offset": p_offset,
                      "vaddr": p_vaddr, "filesz": p_filesz, "memsz": p_memsz, "align": p_align})
    return {"type": e_type, "machine": e_machine, "version": e_version, "entry": e_entry,
            "phoff": e_phoff, "shoff": e_shoff, "ehsize": e_ehsize, "phentsize": e_phentsize,
            "phnum": e_phnum, "shnum": e_shnum, "osabi": data[7], "phdrs": phdrs, "size": len(data)}


def elf_problems(elf: dict, expected_machine: int) -> tuple[list[str], list[str]]:
    """Return (violations, observations) for a static, freestanding ET_EXEC."""
    bad, notes = [], []
    if elf["type"] != 2:
        bad.append(f"e_type {elf['type']} is not ET_EXEC")
    if elf["machine"] != expected_machine:
        bad.append(f"e_machine {elf['machine']} != {expected_machine}")
    if elf["phoff"] != 64 or elf["ehsize"] != 64 or elf["phentsize"] != 56:
        bad.append("unexpected header geometry")
    loads = [p for p in elf["phdrs"] if p["type"] == "LOAD"]
    if not loads:
        bad.append("no PT_LOAD segment")
    for p in elf["phdrs"]:
        if p["type"] in ("INTERP", "DYNAMIC"):
            bad.append(f"PT_{p['type']} present: not a static freestanding executable")
    entry_ok = False
    file_end = 0
    for p in loads:
        if p["flags"] & 2 and p["flags"] & 1:
            bad.append(f"W+X PT_LOAD at {p['vaddr']:#x}")
        if p["align"] and (p["vaddr"] - p["offset"]) % p["align"]:
            bad.append(f"PT_LOAD {p['vaddr']:#x}: vaddr and offset not congruent modulo p_align")
        if p["memsz"] < p["filesz"]:
            bad.append("memsz < filesz")
        if p["flags"] & 1 and p["vaddr"] <= elf["entry"] < p["vaddr"] + p["memsz"]:
            entry_ok = True
        file_end = max(file_end, p["offset"] + p["filesz"])
    if not entry_ok:
        bad.append(f"entry {elf['entry']:#x} is not inside an executable PT_LOAD")
    if file_end > elf["size"]:
        bad.append("PT_LOAD extends past end of file")
    if elf["shnum"] != 0:
        notes.append(f"{elf['shnum']} section headers")
    # Page-sharing between differently-permissioned segments, per page size.
    for page in (4096, 16384, 65536):
        clash = False
        for a in loads:
            for b in loads:
                if a is b or a["flags"] == b["flags"]:
                    continue
                a_pages = set(range(a["vaddr"] // page, (a["vaddr"] + max(a["memsz"], 1) - 1) // page + 1))
                b_pages = set(range(b["vaddr"] // page, (b["vaddr"] + max(b["memsz"], 1) - 1) // page + 1))
                if a_pages & b_pages:
                    clash = True
        if clash:
            # AArch64 kernels come with any of these page sizes; the others use 4 KiB.
            (bad if page == 4096 or elf["machine"] == 183 else notes).append(
                f"segments with different permissions share a {page}-byte page")
    if not any(p["type"] == "GNU_STACK" for p in elf["phdrs"]):
        notes.append("no PT_GNU_STACK (stack executability left to the kernel default)")
    rx = [p for p in loads if p["flags"] & 1]
    if rx and rx[0]["offset"] == 0:
        notes.append("ELF header and program headers mapped inside the executable segment")
    return bad, notes


def size_breakdown(elf: dict) -> dict:
    loads = [p for p in elf["phdrs"] if p["type"] == "LOAD"]
    header = elf["ehsize"] + elf["phnum"] * elf["phentsize"]
    covered = sum(p["filesz"] for p in loads)
    rx = sum(p["filesz"] for p in loads if p["flags"] & 1)
    rw = sum(p["filesz"] for p in loads if p["flags"] & 2)
    return {"file": elf["size"], "loader_metadata": header, "rx_payload": rx - header if rx else 0,
            "rw_payload": rw, "uncovered_file_bytes": elf["size"] - covered,
            "phnum": elf["phnum"], "shnum": elf["shnum"]}


# --------------------------------------------------------------------------
# build phase
# --------------------------------------------------------------------------


def catalog(ocorec: str) -> list[dict]:
    proc = run([ocorec, "--list-targets"])
    if proc.returncode != 0:
        raise SystemExit(f"ocorec --list-targets failed: {proc.stderr.decode(errors='replace')}")
    return json.loads(proc.stdout)["targets"]


def compile_exe(ocorec, target, fixture, sys_module, output, cwd=None, env=None, extra=()):
    return run([ocorec, *sources(fixture, sys_module), "--target", target, "--emit", "exe", "-o", str(output),
                *extra], cwd=cwd, env=env)


def compile_asm(ocorec, target, fixture, sys_module, output):
    """The assembly an executable is linked from: one section per item."""
    return run([ocorec, *sources(fixture, sys_module), "--target", target, "--emit", "asm", "--function-sections",
                "--data-sections", "-o", str(output)])


def build(args, report: Report, bundle: Path) -> dict:
    ocorec = str(Path(args.ocorec).resolve())
    manifest = {"schema": "ocorec-native-exe-bundle-v1", "ocorec": ocorec, "ocorec_sha256": sha256(Path(ocorec)),
                "build_host": {"machine": platform.machine(), "system": platform.system(),
                               "release": platform.release()},
                "targets": {}, "artifacts": {}}
    targets = catalog(ocorec)
    ids = [t["id"] for t in targets]
    missing = [i for i in ids if i not in TARGETS]
    stale = [i for i in TARGETS if i not in ids]
    if missing or stale:
        report.add("inventory.targets", "FAIL",
                   f"catalog targets without suite coverage: {missing}; suite targets absent from catalog: {stale}")
    else:
        report.add("inventory.targets", "PASS", f"catalog {ids} all covered")
    for t in targets:
        tid = t["id"]
        spec = TARGETS.get(tid)
        if spec is None:
            continue
        tdir = bundle / tid
        tdir.mkdir(parents=True, exist_ok=True)
        manifest["targets"][tid] = {"triple": t["target"], **{k: v for k, v in spec.items()
                                                             if k in ("exe", "e_machine", "sys", "qemu", "clang")}}
        probe = tdir / "hello"
        proc = compile_exe(ocorec, t["target"], "hello", spec["sys"], probe)
        if spec["exe"] == "unimplemented":
            msg = proc.stderr.decode(errors="replace")
            if proc.returncode != 0 and not probe.exists() and "not yet implemented" in msg:
                report.add(f"target.{tid}.exe", "UNMET",
                           "explicitly rejected (exe emission unimplemented for this target at this revision)")
            elif proc.returncode == 0:
                report.add(f"target.{tid}.exe", "FAIL",
                           "target now emits executables; mark it implemented and supply runner and oracle coverage")
            else:
                report.add(f"target.{tid}.exe", "FAIL", f"rejection not explicit or left output: {msg[-300:]}")
            continue
        build_target(args, report, manifest, tid, t["target"], spec, tdir, ocorec)
    if args.trace:
        trace_checks(args, report, ocorec, bundle)
    restricted_checks(report, ocorec, bundle)
    cli_safety(report, ocorec, bundle)
    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True))
    return manifest


def build_target(args, report, manifest, tid, triple, spec, tdir, ocorec):
    timings = {}
    for fixture in POSITIVE:
        out = tdir / fixture
        t0 = time.perf_counter()
        proc = compile_exe(ocorec, triple, fixture, spec["sys"], out)
        elapsed = time.perf_counter() - t0
        if proc.returncode != 0 or not out.exists():
            cause = [l for l in proc.stderr.decode(errors="replace").splitlines() if l.startswith("cause:")]
            report.add(f"build.{tid}.{fixture}", "FAIL",
                       (cause[0] if cause else proc.stderr.decode(errors="replace")[-300:]))
            asm_proc = compile_asm(ocorec, triple, fixture, spec["sys"], tdir / f"{fixture}.s")
            if asm_proc.returncode == 0:
                manifest["artifacts"][f"{tid}/{fixture}.s"] = sha256(tdir / f"{fixture}.s")
            continue
        asm = tdir / f"{fixture}.s"
        asm_proc = compile_asm(ocorec, triple, fixture, spec["sys"], asm)
        digest = sha256(out)
        manifest["artifacts"][f"{tid}/{fixture}"] = digest
        if asm_proc.returncode == 0:
            manifest["artifacts"][f"{tid}/{fixture}.s"] = sha256(asm)
        mode = out.stat().st_mode & 0o777
        report.add(f"build.{tid}.{fixture}", "PASS" if mode & 0o111 else "FAIL",
                   f"{out.stat().st_size} bytes, mode {mode:o}, sha256 {digest[:16]}")
        timings[fixture] = elapsed
        # Determinism: other cwd, environment, output name; absolute inputs.
        alt_digests = []
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, TZ="Pacific/Kiritimati", LANG="C", LC_ALL="C", SOURCE_DATE_EPOCH="1")
            for name in ("again", "with spaces and.dots"):
                alt = Path(tmp) / name
                proc2 = compile_exe(ocorec, triple, fixture, spec["sys"], alt, cwd=tmp, env=env)
                alt_digests.append(sha256(alt) if proc2.returncode == 0 and alt.exists() else "compile-failed")
            # The reference is built from this assembly, so it has to be the text
            # of the operations that the executable was made from.
            kept = Path(tmp) / "kept"
            compile_exe(ocorec, triple, fixture, spec["sys"], kept, extra=["--keep-asm"])
            texts = list(Path(tmp).glob("*.s"))
            same_text = len(texts) == 1 and asm.exists() and texts[0].read_bytes() == asm.read_bytes()
            report.add(f"assembly.{tid}.{fixture}", "PASS" if same_text else "FAIL",
                       "the assembly kept beside the executable is what --emit asm prints")
        if all(d == digest for d in alt_digests):
            report.add(f"determinism.{tid}.{fixture}", "PASS", "identical across cwd, env, output name")
        else:
            report.add(f"determinism.{tid}.{fixture}", "FAIL", f"{digest} vs {alt_digests}")
        data = out.read_bytes()
        try:
            elf = read_elf(data)
            bad, notes = elf_problems(elf, spec["e_machine"])
            report.add(f"elf.{tid}.{fixture}", "FAIL" if bad else "PASS", "; ".join(bad or notes),
                       sizes=size_breakdown(elf), observations=notes)
        except ValueError as e:
            report.add(f"elf.{tid}.{fixture}", "FAIL", str(e))
    for fixture, needle in NEGATIVE.items():
        out = tdir / fixture
        proc = compile_exe(ocorec, triple, fixture, spec["sys"], out)
        msg = proc.stderr.decode(errors="replace")
        needle = needle[tid] if isinstance(needle, dict) else needle
        ok = proc.returncode != 0 and not out.exists() and needle in msg
        cause = next((l for l in msg.splitlines() if l.startswith("cause:")), msg[-200:])
        report.add(f"negative.{tid}.{fixture}", "PASS" if ok else "FAIL", cause.strip())
    # Termination contract: refuse at compile time, or give a defined exit.
    out = tdir / "start_returns"
    proc = compile_exe(ocorec, triple, "start_returns", spec["sys"], out)
    if proc.returncode != 0 and not out.exists() and "-> never" in proc.stderr.decode(errors="replace"):
        report.add(f"termination.{tid}.compile", "PASS", "a returning _start is refused at compile time")
    elif proc.returncode == 0 and out.exists():
        manifest["artifacts"][f"{tid}/start_returns"] = sha256(out)
        report.add(f"termination.{tid}.compile", "PASS",
                   "compiled; the run phase must observe a defined exit, not a signal")
        manifest.setdefault("termination_runtime", []).append(tid)
    else:
        report.add(f"termination.{tid}.compile", "FAIL", proc.stderr.decode(errors="replace")[-300:])
    mir_entry_bypass(report, ocorec, tid, triple, spec, tdir)
    # Compile latency, exe versus the external-assembler object path.
    lat = {}
    for emit in ("exe", "asm", "obj"):
        samples = []
        for _ in range(args.repeat):
            with tempfile.TemporaryDirectory() as tmp:
                t0 = time.perf_counter()
                proc = run([args.ocorec, str(FIXTURES / "control.oc"), str(FIXTURES / spec["sys"]),
                            "--target", triple, "--emit", emit, "-o", str(Path(tmp) / f"o.{emit}")])
                dt = time.perf_counter() - t0
            samples.append(dt if proc.returncode == 0 else None)
        good = [s for s in samples if s is not None]
        lat[emit] = {"median_ms": round(statistics.median(good) * 1000, 2) if good else None,
                     "samples": len(good), "failed": len(samples) - len(good)}
    manifest.setdefault("measurements", {})[f"compile_latency.{tid}.control"] = {
        "host": platform.machine(), "note": "includes process start; ocorec build profile as supplied", **lat}


def mir_entry_bypass(report, ocorec, tid, triple, spec, tdir):
    """A verified MIR document may declare _start `-> never` yet keep a Return
    (the MIR verifier admits Return(None) in a Never function). Emission must
    refuse it. The crafted document must stay valid for --emit asm, so the
    refusal is known to come from the entry check, not from verification."""
    mir = tdir / "start_returns.mir.json"
    proc = run([ocorec, str(FIXTURES / "start_returns.oc"), str(FIXTURES / spec["sys"]), "--target", triple,
                "--emit", "mir-file", "-o", str(mir)])
    if proc.returncode != 0 or not mir.exists():
        report.add(f"termination.{tid}.mir_never_with_return", "UNMET", "mir-file emission unavailable")
        return
    doc = json.loads(mir.read_text())
    never = doc["types"].index("Never")
    starts = [f for f in doc["functions"] if f.get("symbol") == "_start"]
    for f in starts:
        f["result"] = never
    crafted = tdir / "start_returns.never.mir.json"
    # Canonical ocore-mir-v1 encoding is compact JSON plus a final newline.
    crafted.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    mir.unlink()
    asm = tdir / "start_returns.never.s"
    valid = run([ocorec, "--input-kind", "ocore-mir", str(crafted), "--target", triple, "--emit", "asm",
                 "-o", str(asm)])
    out = tdir / "start_returns_never"
    proc = run([ocorec, "--input-kind", "ocore-mir", str(crafted), "--target", triple, "--emit", "exe",
                "-o", str(out)])
    msg = proc.stderr.decode(errors="replace")
    if valid.returncode != 0 or len(starts) != 1:
        report.add(f"termination.{tid}.mir_never_with_return", "FAIL",
                   "crafted document was not otherwise valid; the check would be vacuous: "
                   + valid.stderr.decode(errors="replace")[-200:])
    elif proc.returncode != 0 and not out.exists() and "contains a return" in msg:
        report.add(f"termination.{tid}.mir_never_with_return", "PASS",
                   "a Never-typed _start that still returns is refused (MIR document input)")
    else:
        report.add(f"termination.{tid}.mir_never_with_return", "FAIL", msg[-300:] or "emission succeeded")
    for leftover in (crafted, asm):
        if leftover.exists():
            leftover.unlink()


def restricted_checks(report, ocorec, bundle):
    """Restricted tool environment: a seccomp launcher lets the compiler start
    but fails every later execve/execveat (in any child) with EACCES."""
    cc = shutil.which("cc") or shutil.which("clang")
    if not cc:
        report.add("restricted.exe_without_exec", "UNMET", "no C compiler to build the seccomp launcher")
        return
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        launcher = tmp / "noexec_launcher"
        built = run([cc, "-O2", "-o", str(launcher), str(FIXTURES / "noexec_launcher.c")])
        if built.returncode != 0:
            report.add("restricted.exe_without_exec", "UNMET",
                       "seccomp launcher did not build: " + built.stderr.decode(errors="replace")[-200:])
            return
        sanity = run([str(launcher), ocorec, "--version"])
        if sanity.returncode != 0 or b"ocorec" not in sanity.stdout:
            report.add("restricted.exe_without_exec", "FAIL",
                       "the launcher could not start the compiler itself: "
                       + sanity.stderr.decode(errors="replace")[-200:])
            return
        for tid, triple in implemented(ocorec):
            restricted_target(report, ocorec, launcher, tmp, tid, triple)


def implemented(ocorec):
    return [(t["id"], t["target"]) for t in catalog(ocorec) if TARGETS.get(t["id"], {}).get("exe") == "implemented"]


def restricted_target(report, ocorec, launcher, tmp, tid, triple):
    base = [str(FIXTURES / "hello.oc"), str(FIXTURES / TARGETS[tid]["sys"]), "--target", triple]
    free = tmp / f"{tid}.free"
    run([ocorec, *base, "--emit", "exe", "-o", str(free)])
    jailed = tmp / f"{tid}.jailed"
    proc = run([str(launcher), ocorec, *base, "--emit", "exe", "-o", str(jailed)])
    same = proc.returncode == 0 and jailed.exists() and free.exists() and jailed.read_bytes() == free.read_bytes()
    report.add(f"restricted.{tid}.exe_without_exec", "PASS" if same else "FAIL",
               "byte-identical executable while every further execve fails with EACCES" if same
               else f"rc={proc.returncode} {proc.stderr.decode(errors='replace')[-200:]}")
    obj = tmp / f"{tid}.o"
    control = run([str(launcher), ocorec, *base, "--emit", "obj", "-o", str(obj)])
    why = control.stderr.decode(errors="replace")
    blocked = "permission denied" in why.lower() or "os error 13" in why.lower()
    if control.returncode != 0 and not obj.exists() and blocked:
        report.add(f"restricted.{tid}.obj_positive_control", "PASS",
                   "--emit obj fails under the same launcher because its clang cannot start: "
                   + next((l for l in why.splitlines() if l.startswith("cause:")), why[-160:]).strip())
    else:
        report.add(f"restricted.{tid}.obj_positive_control", "FAIL",
                   "the launcher did not stop --emit obj from starting clang; the restriction is ineffective")


def trace_checks(args, report, ocorec, bundle):
    strace = shutil.which("strace")
    if not strace:
        report.add("trace.no_subprocess", "UNMET", "strace not available on this host")
        return
    for tid, triple in implemented(ocorec):
        trace_target(report, ocorec, strace, tid, triple)


def trace_target(report, ocorec, strace, tid, triple):
    base = [ocorec, str(FIXTURES / "hello.oc"), str(FIXTURES / TARGETS[tid]["sys"]), "--target", triple]
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "exe.trace"
        out = Path(tmp) / "hello"
        # Newer ISAs have no fork and vfork calls; `?` skips an unknown name.
        proc = run([strace, "-f", "-qq", "-e", "trace=execve,execveat,?fork,?vfork,clone,clone3",
                    "-o", str(log), *base, "--emit", "exe", "-o", str(out)])
        if not out.exists():
            report.add(f"trace.{tid}.exe_no_subprocess", "UNMET",
                       "strace did not run the compiler: " + proc.stderr.decode(errors="replace").strip()[-200:])
            return
        lines = log.read_text(errors="replace").splitlines() if log.exists() else []
        execs = [l for l in lines if "execve(" in l or "execveat(" in l]
        spawns = [l for l in lines if any(s in l for s in ("fork(", "vfork(", "clone(", "clone3("))
                  and "CLONE_THREAD" not in l]
        ok = proc.returncode == 0 and len(execs) == 1 and not spawns
        report.add(f"trace.{tid}.exe_no_subprocess", "PASS" if ok else "FAIL",
                   f"{len(execs)} execve (the compiler itself), {len(spawns)} process spawns",
                   trace=execs + spawns)
        # Positive control: the object path really invokes clang, so the
        # tracer can see external tools when they are used.
        log2 = Path(tmp) / "obj.trace"
        proc2 = run([strace, "-f", "-qq", "-e", "trace=execve", "-o", str(log2), *base,
                     "--emit", "obj", "-o", str(Path(tmp) / "hello.o")])
        execs2 = [l for l in log2.read_text(errors="replace").splitlines() if "execve(" in l] if log2.exists() else []
        if proc2.returncode == 0 and len(execs2) > 1:
            report.add(f"trace.{tid}.obj_positive_control", "PASS",
                       f"--emit obj starts {len(execs2) - 1} external program(s); the tracer observes them")
        else:
            report.add(f"trace.{tid}.obj_positive_control", "UNMET",
                       f"object path could not be traced (rc={proc2.returncode}, execve={len(execs2)})")
        # Empty PATH as well (weaker: absolute exec would bypass it).
        np = Path(tmp) / "hello.nopath"
        proc4 = run([*base, "--emit", "exe", "-o", str(np)], env={"PATH": "/nonexistent"})
        same4 = proc4.returncode == 0 and np.exists() and np.read_bytes() == out.read_bytes()
        report.add(f"trace.{tid}.exe_empty_path", "PASS" if same4 else "FAIL", "identical with PATH=/nonexistent")


def cli_safety(report, ocorec, bundle):
    spec = TARGETS["x86_64"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        src = tmp / "hello.oc"
        sysm = tmp / spec["sys"]
        shutil.copy(FIXTURES / "hello.oc", src)
        shutil.copy(FIXTURES / spec["sys"], sysm)
        before = sha256(src)
        proc = run([ocorec, str(src), str(sysm), "--emit", "exe", "-o", str(src)])
        refused = proc.returncode != 0 and b"would replace the input" in proc.stderr
        report.add("cli.output_is_input", "PASS" if refused and sha256(src) == before else "FAIL",
                   proc.stderr.decode(errors="replace").strip()[:160])
        link = tmp / "alias"
        link.symlink_to(src)
        proc = run([ocorec, str(src), str(sysm), "--emit", "exe", "-o", str(link)])
        refused = proc.returncode != 0 and b"would replace the input" in proc.stderr
        report.add("cli.output_symlink_to_input",
                   "PASS" if refused and sha256(src) == before else "FAIL",
                   proc.stderr.decode(errors="replace").strip()[:160])
        proc = run([ocorec, str(src), str(sysm), "--emit", "exe", "-o", "-"])
        report.add("cli.stdout_rejected",
                   "PASS" if proc.returncode != 0 and not proc.stdout and b"stdout" in proc.stderr else "FAIL",
                   proc.stderr.decode(errors="replace").strip()[:160])
        existing = tmp / "previous"
        existing.write_bytes(b"previous artifact\n")
        bad = tmp / "reject_unresolved.oc"
        shutil.copy(FIXTURES / "reject_unresolved.oc", bad)
        proc = run([ocorec, str(bad), str(sysm), "--emit", "exe", "-o", str(existing)])
        kept = existing.read_bytes() == b"previous artifact\n"
        failed_as_expected = proc.returncode != 0 and b"unresolved symbol" in proc.stderr
        report.add("cli.failure_preserves_existing_output", "PASS" if failed_as_expected and kept else "FAIL",
                   "failed compilation left the existing file unchanged" if kept else "existing file modified")
        proc = run([ocorec, str(src), str(sysm), "--emit", "exe", "-o", str(existing)])
        replaced = proc.returncode == 0 and existing.read_bytes()[:4] == b"\x7fELF"
        report.add("cli.success_replaces_output", "PASS" if replaced else "FAIL",
                   "successful compilation replaces the named output (conventional)")


# --------------------------------------------------------------------------
# run phase
# --------------------------------------------------------------------------


def runner_for(spec, host):
    if host in spec["host_arch"]:
        return [], "physical"
    q = shutil.which(spec["qemu"])
    if q:
        return [q], "emulated"
    return None, "unavailable"


def execute(prefix, exe, timeout=20):
    t0 = time.perf_counter()
    proc = subprocess.run([*prefix, str(exe)], capture_output=True, timeout=timeout)
    dt = time.perf_counter() - t0
    return proc.stdout, proc.returncode, dt


def outcome_matches(expect, stdout, rc, spec):
    if stdout != expect["stdout"]:
        return False, "stdout differs"
    if expect.get("trap"):
        # Python reports death by signal as -signum (qemu-user re-raises the
        # guest's signal). An ordinary exit status of 128+N is not a trap.
        sigs = [-int(s) for s in spec["trap"]]
        return (rc in sigs), f"rc {rc}, expected death by signal {[int(s) for s in spec['trap']]}"
    return rc == expect["exit"], f"rc {rc}, expected {expect['exit']}"


def build_reference(spec, asm: Path, out: Path):
    clang = shutil.which("clang")
    if not clang:
        return False, "clang unavailable"
    proc = run([clang, f"--target={spec['clang']}", "-nostdlib", "-static", "-fuse-ld=lld",
                "-Wl,-e,_start", "-o", str(out), str(asm)])
    return proc.returncode == 0, proc.stderr.decode(errors="replace")[-300:]


def measure(prefix, exe, n):
    walls, rss = [], []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        pid = os.posix_spawn(str(exe) if not prefix else prefix[0],
                             [*prefix, str(exe)] if prefix else [str(exe)], {},
                             file_actions=[(os.POSIX_SPAWN_OPEN, 1, os.devnull, os.O_WRONLY, 0)])
        _, status, usage = os.wait4(pid, 0)
        walls.append(time.perf_counter_ns() - t0)
        rss.append(usage.ru_maxrss)
    walls.sort()
    return {"runs": n, "median_us": round(statistics.median(walls) / 1000, 1),
            "p10_us": round(walls[n // 10] / 1000, 1), "p90_us": round(walls[(9 * n) // 10] / 1000, 1),
            "peak_rss_kib_median": statistics.median(rss)}


def run_phase(args, report: Report, bundle: Path):
    manifest = json.loads((bundle / "manifest.json").read_text())
    host = platform.machine()
    report.measurements["run_host"] = {"machine": host, "release": platform.release(),
                                       "cpu": _cpu_model()}
    for rel, digest in sorted(manifest["artifacts"].items()):
        path = bundle / rel
        if not path.exists() or sha256(path) != digest:
            report.add(f"hash.{rel}", "FAIL", "artifact missing or hash differs from manifest")
            return
    report.add("hash.all", "PASS", f"{len(manifest['artifacts'])} artifacts match the manifest")
    expected = oracle()
    for tid, tinfo in manifest["targets"].items():
        spec = TARGETS[tid]
        if tinfo["exe"] != "implemented":
            continue
        prefix, env_label = runner_for(spec, host)
        for fixture in POSITIVE:
            exe = bundle / tid / fixture
            asm = bundle / tid / f"{fixture}.s"
            exp = expected[fixture]
            if prefix is None:
                report.add(f"run.{tid}.{fixture}", "UNMET", f"no {spec['qemu']} and host is {host}")
                continue
            if exe.exists():
                stdout, rc, dt = execute(prefix, exe)
                ok, why = outcome_matches(exp, stdout, rc, spec)
                report.add(f"run.{tid}.{fixture}.owned", "PASS" if ok else "FAIL",
                           f"{env_label}; {why}" + ("" if ok else f"; got {stdout[:120]!r}"),
                           environment=env_label)
            else:
                report.add(f"run.{tid}.{fixture}.owned", "FAIL", "no executable was emitted (see build phase)")
            if not asm.exists():
                report.add(f"run.{tid}.{fixture}.reference", "UNMET", "retained assembly missing from the bundle")
            else:
                with tempfile.TemporaryDirectory() as tmp:
                    ref = Path(tmp) / f"{fixture}.ref"
                    built, why = build_reference(spec, asm, ref)
                    if not built:
                        report.add(f"run.{tid}.{fixture}.reference", "UNMET", f"reference not built: {why}")
                    else:
                        stdout, rc, _ = execute(prefix, ref)
                        ok, why = outcome_matches(exp, stdout, rc, spec)
                        report.add(f"run.{tid}.{fixture}.reference", "PASS" if ok else "FAIL",
                                   f"{env_label}; clang+ld.lld from the same assembly; {why}",
                                   environment=env_label)
                        if env_label == "physical" and exe.exists() and args.measure:
                            report.measurements.setdefault(f"{tid}.{fixture}", {})["reference"] = {
                                **measure([], ref, args.measure), "file_bytes": ref.stat().st_size}
            if env_label == "physical" and exe.exists() and args.measure:
                report.measurements.setdefault(f"{tid}.{fixture}", {})["owned"] = {
                    **measure([], exe, args.measure), "file_bytes": exe.stat().st_size}
        for tid2 in manifest.get("termination_runtime", []):
            if tid2 != tid:
                continue
            exe = bundle / tid / "start_returns"
            if prefix is None:
                report.add(f"termination.{tid}.runtime", "UNMET", f"no runner for {tid} on {host}")
                continue
            stdout, rc, _ = execute(prefix, exe)
            report.add(f"termination.{tid}.runtime", "PASS" if rc == 0 else "FAIL",
                       f"{env_label}; returning _start ended with " +
                       (f"exit {rc}" if rc >= 0 else f"signal {-rc} ({signal.Signals(-rc).name})"))
    if args.measure and shutil.which("cc"):
        c_baselines(report, args.measure)
    report.measurements["compile"] = manifest.get("measurements", {})


def c_baselines(report, n):
    src = b'#include <unistd.h>\nint main(void){write(1,"Hello, Lee\\n",11);return 0;}\n'
    with tempfile.TemporaryDirectory() as tmp:
        c = Path(tmp) / "hello.c"
        c.write_bytes(src)
        for label, flags in (("c_dynamic_O2", ["-O2"]), ("c_static_O2", ["-O2", "-static"])):
            exe = Path(tmp) / label
            proc = run(["cc", *flags, "-o", str(exe), str(c)])
            if proc.returncode != 0:
                report.measurements[f"baseline.{label}"] = {"error": proc.stderr.decode(errors="replace")[-200:]}
                continue
            elf = read_elf(exe.read_bytes())
            deps = run(["ldd", str(exe)]).stdout.decode(errors="replace").strip().splitlines()
            report.measurements[f"baseline.{label}"] = {
                **measure([], exe, n), "file_bytes": exe.stat().st_size,
                "pt_types": sorted({p["type"] for p in elf["phdrs"]}), "ldd": deps[:6]}


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("model name", "hardware", "cpu model")):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("phase", choices=("build", "run", "all"))
    ap.add_argument("--ocorec", help="ocorec under test (build/all)")
    ap.add_argument("--bundle", required=True, help="bundle directory (written by build, read by run)")
    ap.add_argument("--report", help="write the JSON report here")
    ap.add_argument("--trace", action="store_true", help="prove no subprocess with strace (build)")
    ap.add_argument("--repeat", type=int, default=5, help="compile-latency samples per emit kind")
    ap.add_argument("--measure", type=int, default=0, help="runs per executable for startup/RSS (run)")
    args = ap.parse_args()
    report = Report()
    bundle = Path(args.bundle)
    if args.phase in ("build", "all"):
        if not args.ocorec:
            ap.error("--ocorec is required for build")
        if bundle.exists() and any(bundle.iterdir()):
            ap.error(f"bundle {bundle} exists and is not empty; refusing to overwrite artifacts")
        bundle.mkdir(parents=True, exist_ok=True)
        build(args, report, bundle)
    if args.phase in ("run", "all"):
        run_phase(args, report, bundle)
    summary = {s: sum(1 for c in report.checks if c["status"] == s) for s in ("PASS", "FAIL", "UNMET")}
    print(json.dumps(summary))
    if args.report:
        Path(args.report).write_text(json.dumps({"summary": summary, "checks": report.checks,
                                                 "measurements": report.measurements}, indent=1, default=str))
    return report.exit_code()


if __name__ == "__main__":
    sys.exit(main())
