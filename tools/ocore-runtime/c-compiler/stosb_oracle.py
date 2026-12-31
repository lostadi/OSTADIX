#!/usr/bin/env python3
"""Observe fixed x86-64 REP STOSB cases on a trusted Linux LP64 host.

Requires GCC, GNU binutils and static glibc development files. No externally
supplied assembly, registers or stack values are accepted. The report includes
absolute file paths and host details and should be kept private.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import os
import platform
import re
import shutil
import struct
import subprocess
import sys

ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
def pin(path):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    return dict(path=str(path), sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))


def check_host_binary(raw):
    if raw[:7] != b"\x7fELF\x02\x01\x01" or struct.unpack_from("<HH", raw, 16) != (2, 62):
        raise ValueError("expected an x86-64 ELF executable")
    offset, = struct.unpack_from("<Q", raw, 32)
    size, count = struct.unpack_from("<HH", raw, 54)
    if size != 56 or not count or offset + count * size > len(raw):
        raise ValueError("bad program header table")
    kinds = {struct.unpack_from("<I", raw, offset + n * size)[0] for n in range(count)}
    if 1 not in kinds or 2 in kinds or 3 in kinds:
        raise ValueError("expected static linking")



def check_sites(assembly):
    if len(re.findall(r"<site_stosb>:\n\s*[a-f0-9]+:\s+f3 aa\s+rep stos\b", assembly)) != 1:
        raise ValueError("missing 64-bit address-size REP STOSB")


def cases():
    for n in (1, 3, 4, 8, 12, 16, 20, 64, 128, 288):
        for prefix in sorted({0, 1, n // 3, n // 2, n - 1, n}):
            for byte in (0, 0xa5):
                yield n, prefix, 0xbadc0ffeedcafe00 | byte


def expected(count, prefix, value):
    def snapshot(stop, changed):
        flags = 0x810  # AF, OF, clear DF
        fields = [11, 2, 14, 1, 1] if stop < count else [0] * 5
        raw = struct.pack("<9Q", *fields, flags, value, stop, count - stop)
        sample = bytearray([0x5a] * 320)
        sample[16:16 + stop] = bytes([value & 255]) * stop
        sample[16:16 + changed] = bytes([0x7b]) * changed
        return raw + sample

    if count == prefix:
        return snapshot(count, 0)
    return snapshot(prefix, 0) + snapshot(count, prefix)


def check(raw, status, stderr, want):
    if raw != want or status != 0 or stderr:
        raise ValueError("unexpected registers, memory, fault, resume or process status")


def observe(out, directory, n, k, value):
    argv = [str(directory / "probe"), str(n), str(k), hex(value)]
    p = subprocess.run(argv, env=ENV, cwd=directory, capture_output=True, timeout=10)
    raw = p.stdout
    row = dict(argv=argv, count=n, prefix=k, rax=value, status=p.returncode, stdout=raw.hex(),
               stderr=p.stderr.hex(), matched=False)
    out["cases"].append(row)
    want = expected(n, k, value)
    check(raw, p.returncode, p.stderr, want)
    row["observed"] = [word for word, in struct.iter_unpack("<Q", raw)]
    for offset in range(0, len(raw), 8):
        altered = bytearray(raw)
        altered[offset] ^= 1
        try:
            check(altered, 0, b"", want)
        except ValueError:
            out["observation_negative_controls"] += 1
        else:
            raise ValueError("altered evidence accepted")
    row["matched"] = True


def run(out, directory):
    if sys.platform != "linux" or platform.machine() != "x86_64" or struct.calcsize("P") != 8:
        raise ValueError("requires a trusted native Linux x86-64 LP64 host")
    # Restrict this short-lived script and its children to one permitted CPU.
    core = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {core})
    for entry in Path("/proc/cpuinfo").read_text().split("\n\n"):
        cpu = dict(line.split(":", 1) for line in entry.splitlines() if ":" in line)
        cpu = {k.strip(): v.strip() for k, v in cpu.items()}
        if cpu.get("processor") == str(core):
            out["cpu"] = {k: cpu[k] for k in ("processor", "model", "cpu family", "model name",
                                              "stepping", "vendor_id", "microcode", "flags") if k in cpu}
            break
    if not out.get("cpu", {}).get("model name"):
        raise ValueError("missing CPU identity")
    out["host"] = dict(system=platform.system(), kernel=platform.release(), machine=platform.machine())
    source = Path(__file__).resolve().with_name("stosb_oracle.c")
    tools = {}
    for tool in ("gcc", "objdump", "as", "ld"):
        path = shutil.which(tool, path=ENV["PATH"])
        if not path:
            raise ValueError("missing GNU tool " + tool)
        tools[tool] = path
    out["inputs"] = list(map(pin, [__file__, source, sys.executable, *tools.values()]))

    def command(*argv):
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=30, env=ENV, cwd=directory)
        out["commands"].append(dict(argv=list(map(str, argv)), status=proc.returncode,
                                    stdout=proc.stdout, stderr=proc.stderr))
        proc.check_returncode()
        return proc.stdout

    for path in tools.values():
        command(path, "--version")
    libc = Path(command(tools["gcc"], "-print-file-name=libc.a").strip())
    if not libc.is_absolute():
        raise ValueError("requires static glibc development files")
    out["inputs"].append(pin(libc))
    probe = directory / "probe"
    command(tools["gcc"], "-mno-red-zone", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-static",
            "-Wl,-z,noexecstack", "-o", probe, source)
    out["probe"] = pin(probe)
    raw = probe.read_bytes()
    check_host_binary(raw)
    assembly = command(tools["objdump"], "-d", "--disassemble=main", probe)
    check_sites(assembly)
    for checker, invalid in [(check_host_binary, raw[:18] + b"\xb7" + raw[19:]),
                             (check_sites, assembly.replace("f3 aa", "f3 ab"))]:
        try:
            checker(invalid)
        except ValueError:
            out["binary_negative_controls"] += 1
        else:
            raise ValueError("wrong target or instruction accepted")
    h = hashlib.sha256()
    for n, k, value in cases():
        h.update(struct.pack("<3Q", n, k, value))
        try:
            observe(out, directory, n, k, value)
        except Exception as exc:
            out["failures"].append(f"{n} bytes, prefix {k}, {value:#x}: {exc}")
    out["workload_sha256"] = h.hexdigest()
    if any(pin(item["path"]) != item for item in [out["probe"], *out["inputs"]]):
        raise ValueError("input or probe changed")
    out["summary"] = dict(collections.Counter("restarted" if r["prefix"] < r["count"] else "normal"
                                              for r in out["cases"] if r["matched"]))
    if out["summary"] != dict(restarted=86, normal=20) or out["observation_negative_controls"] != 9408:
        raise ValueError("incomplete observations or controls")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new private directory")
    directory = parser.parse_args().output.resolve()
    directory.mkdir(mode=0o700)
    out = dict(schema="x86-stosb-restart-probe/v1", status="FAILED", commands=[], cases=[], failures=[],
               register_order=["signal", "si_code", "trapno", "site", "si_addr_at_boundary",
                               "arithmetic_flags_and_df", "rax", "rdi_delta", "rcx"],
               environment=ENV, cwd=str(directory), binary_negative_controls=0, observation_negative_controls=0,
               host_probe_only=True, generated_code_tested=False, compiler_semantics_qualified=False)
    try:
        run(out, directory)
        if not out["failures"]:
            out["status"] = "OBSERVED"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    (directory / "observations.json").write_text(json.dumps(out, indent=2) + "\n")
    print(out["status"], len(out["cases"]), "cases", out["observation_negative_controls"],
          "observation controls", out["binary_negative_controls"], "binary controls", out["failures"])
    return int(out["status"] != "OBSERVED")


if __name__ == "__main__":
    sys.exit(main())
