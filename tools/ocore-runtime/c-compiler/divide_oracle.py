#!/usr/bin/env python3
"""Observe fixed x86-64 DIV/IDIV cases on a trusted Linux LP64 host.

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
import signal
import struct
import subprocess
import sys

ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
EXPECTED = {key: dict(retired=12, zero=10, overflow=14) if key.startswith("u")
            else dict(retired=29, zero=14, overflow=23) for key in ("u32", "u64", "i32", "i64")}


def pin(path):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    return dict(path=str(path), sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))


def cases(n, signed):
    base = 1 << n
    if not signed:
        return [
            ("zero_zero", 0, 0), ("wide_zero", base**2 - 1, 0),
            ("zero", 0, 1), ("small", 123, 13), ("large_divisor", base - 2, base - 1),
            ("largest_quotient", base - 1, 1), ("wide_max", (base - 1)*base - 1, base - 1),
            ("boundary_minus_one", 3*base - 1, 3), ("equal", 3*base, 3),
            ("larger", 4*base + 37, 3), ("top_high", base**2 - 1, base - 1),
            ("full_overflow", base**2 - 1, 1),
        ]
    half = base // 2
    return [
        ("zero_zero", 0, 0), ("negative_zero", -1, 0), ("zero", 0, -1),
        ("small_positive", 123, 13), ("negative_divisor", 123, -13),
        ("negative_dividend", -123, 13), ("both_negative", -123, -13),
        ("min_quotient", -half, 1), ("max_quotient", half - 1, 1),
        ("min_overflow", -half, -1), ("min_wide_overflow", -base*half, -1),
        ("min_wide", -base*half, 1), ("max_wide", base*half - 1, 1),
        ("wide_positive_limit", 3*half - 1, 3), ("wide_positive_over", 3*half, 3),
        ("wide_negative_limit", -3*half - 2, 3), ("wide_negative_over", -3*half - 3, 3),
        ("min_divisor", half - 1, -half), ("min_divisor_bound", half**2, -half),
        ("wide_divisor_over", -(half**2), -half), ("neg_over_neg", -3*half, -3),
        ("pos_over_neg", 3*half + 3, -3),
    ]


def check(raw, status, stderr, want, code):
    if len(raw) != 72 or stderr or status != code or list(struct.unpack("<9Q", raw)) != want:
        raise ValueError("native register, signal or status mismatch")


def negative_controls(raw, code, want):
    """Change only copied observations, never code, inputs or stack contents."""
    tests = [(raw[:-1], code, b""), (raw + b"\0", code, b""), (raw, code ^ 1, b""), (raw, code, b"!")]
    for i in range(0, 72, 8):
        changed = bytearray(raw)
        changed[i] ^= 1
        tests.append((changed, code, b""))
    for changed, status, stderr in tests:
        try:
            check(changed, status, stderr, want, code)
        except ValueError:
            continue
        raise ValueError("changed observation passed")
    return len(tests)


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
    for key, opcode in [("u32", "f7 f1"), ("u64", "48 f7 f1"), ("i32", "f7 f9"), ("i64", "48 f7 f9")]:
        for alias, register in enumerate(("cx", "ax", "dx")):
            site = key + "_" + ("e" if key.endswith("32") else "r") + register
            expected = opcode[:-1] + (("1", "0", "2") if key.startswith("u") else ("9", "8", "a"))[alias]
            pattern = r"<site_" + site + r">:\n\s*[a-f0-9]+:\s+" + expected + r"\s+(?:i?div)"
            if len(re.findall(pattern, assembly)) != 1:
                raise ValueError("wrong instruction for " + site)


def observe(out, directory, key, alias, label, dividend, divisor):
    site = ["u32", "u64", "i32", "i64"].index(key) + 1 + 4*alias
    n = int(key[1:])
    mask = (1 << n) - 1
    signed = key.startswith("i")
    qlo, qhi = (-(1 << (n - 1)), (1 << (n - 1)) - 1) if signed else (0, mask)
    if not qlo*(1 << n) <= dividend < (qhi+1)*(1 << n) or not qlo <= divisor <= qhi:
        raise ValueError("oracle input out of range")
    values = [dividend & mask, (dividend >> n) & mask, divisor & mask]
    if n == 32:
        # Both source halves retain their original high halves on #DE, and
        # both must have zeroed high halves on successful 32-bit writes.
        values = [v | (junk << 32) for v, junk in zip(values, [0xa5a5ff34, 0x59da1200, 0xb5000001])]
    if alias:
        divisor = values[alias - 1] & mask
        if signed and divisor >= 1 << (n - 1):
            divisor -= 1 << n
    kind = "zero"
    if divisor:
        quotient = abs(dividend) // abs(divisor)
        if (dividend < 0) != (divisor < 0):
            quotient = -quotient
        remainder = dividend - quotient * divisor
        kind = "retired" if qlo <= quotient <= qhi else "overflow"
    if kind == "retired":
        want = [0, 0, 0, 0, 0, 0, quotient & mask, remainder & mask, values[2]]
        code = 0
    else:
        want = [signal.SIGFPE, 1, 0, site, 1, 0x810, *values]  # FPE_INTDIV, trap 0, pc and si_addr
        code = 128 + signal.SIGFPE  # deliberate _exit from handler
    argv = [str(directory / "probe"), str(site), *map(hex, values)]
    record = dict(name=label, form=key, register=["rcx", "rax", "rdx"][alias], kind=kind,
                  dividend=str(dividend), divisor=str(divisor),
                  argv=argv, expected=want, expected_status=code, matched=False)
    out["cases"].append(record)
    proc = subprocess.run(argv, capture_output=True, timeout=3, env=ENV, cwd=directory)
    record.update(status=proc.returncode, stdout=proc.stdout.hex(), stderr=proc.stderr.hex())
    record["observed"] = list(struct.unpack("<9Q", proc.stdout))
    check(proc.stdout, proc.returncode, proc.stderr, want, code)
    out["observation_negative_controls"] += negative_controls(proc.stdout, code, want)
    record["matched"] = True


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
    source = Path(__file__).resolve().with_name("divide_oracle.c")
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
    command(tools["gcc"], "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-static",
            "-Wl,-z,noexecstack", "-o", probe, source)
    out["probe"] = pin(probe)
    raw = probe.read_bytes()
    check_host_binary(raw)
    assembly = command(tools["objdump"], "-d", "--disassemble=main", probe)
    check_sites(assembly)
    for checker, invalid in [(check_host_binary, raw[:18] + b"\xb7" + raw[19:]),
                             (check_sites, assembly.replace("site_i32_eax", "site_i32_edx"))]:
        try:
            checker(invalid)
        except ValueError:
            out["binary_negative_controls"] += 1
        else:
            raise ValueError("wrong target or site accepted")
    for form in EXPECTED:
        for alias in range(3):
            for label, dividend, divisor in cases(int(form[1:]), form.startswith("i")):
                try:
                    observe(out, directory, form, alias, label, dividend, divisor)
                except Exception as exc:
                    out["failures"].append(f"{form} alias {alias} {label}: {exc}")
    if any(pin(item["path"]) != item for item in [out["probe"], *out["inputs"]]):
        raise ValueError("input or probe changed")
    out["summary"] = {key: dict(collections.Counter(r["kind"] for r in out["cases"]
                                                  if r["form"] == key and r["matched"]))
                      for key in EXPECTED}
    if out["summary"] != EXPECTED or out["observation_negative_controls"] != 204 * 13:
        raise ValueError("incomplete result, width or control coverage")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new private directory")
    directory = parser.parse_args().output.resolve()
    directory.mkdir(mode=0o700)
    out = dict(schema="x86-divide-alias-hardware-probe/v1", status="FAILED", commands=[], cases=[], failures=[],
               register_order=["signal", "si_code", "trapno", "site", "si_addr_matches_rip",
                               "arithmetic_flags_on_signal", "rax", "rdx", "rcx"],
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
