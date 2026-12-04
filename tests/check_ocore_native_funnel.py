#!/usr/bin/env python3
"""Independent scalar funnel behavior corpus; source checks never qualify native code.

self-check performs no compiler/native execution. run requires explicit pinned tools,
a separately audited compiler provenance receipt, and complete original __multf3
units for each selected ABI profile. It builds authored full LLVM units, checks
independent source inventories, and compares four reference/owned caller/provider
pairings against a bit-string oracle. Original __multf3 inventory/object admission
is separate from FP behavior and provider closure, which this harness cannot prove.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import re
import struct
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
WIDTH = 128
WIDTHS = (1, 2, 4, 8, 16, 32, 64, 128)
MASK = (1 << WIDTH) - 1
PROFILES = {
    "x86_64": ("x86_64", "elf_x86_64", 62, ()),
    "aarch64": ("aarch64", "aarch64elf", 183, ()),
    "riscv64-lp64": ("riscv64", "elf64lriscv", 243,
                      ("-march=rv64gc", "-mabi=lp64", "-msmall-data-limit=0")),
    "riscv64-lp64d": ("riscv64", "elf64lriscv", 243,
                       ("-march=rv64gc", "-mabi=lp64d", "-msmall-data-limit=0")),
}
CANDIDATE_SOURCES = ("scripts/ocore_llvm_import.py",
                     "crates/ostadix-api/src/ocore/native_verify.rs",
                     "tests/ocore_llvm_source_inventory.py")


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def load_module(name, path, expected_sha256=None):
    # Compile exactly the checked source buffer; do not execute cached bytecode.
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and actual != expected_sha256:
        raise ValueError("audited dynamic source pin mismatch before import: " + str(path))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    module.__source_sha256__ = actual
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def invalidate_qualification(report):
    """Keep observed work, but never leave a failed attempt qualified."""
    report["complete"] = False
    report["all_isa_qualified"] = False
    report["funnel_defined_integer_behavior_complete_for_selected_profiles"] = False
    report["quad_fp_behavior_qualified"] = False
    report["original_runtime_complete"] = False
    report["provider_closure_complete"] = False
    for profile in report.get("profiles", []):
        profile["complete"] = False
        profile["provenance_qualified"] = False


def finalize_qualification(report, evidence, canonical_targets):
    """Only successfully checked final inputs can qualify observed comparisons."""
    invalidate_qualification(report)
    report["provenance_finalization"] = {"attempted": True, "verified": False}
    try:
        report["evidence"] = evidence.finish()
        report["provenance_finalization"]["verified"] = True
        profiles = report.get("profiles", [])
        if (not profiles or {p["profile"] for p in profiles} != set(report["selected_profiles"])
                or len(profiles) != len(report["selected_profiles"])):
            raise ValueError("selected profile comparison membership is incomplete")
        if report.get("native_executed") is not True or report.get("compiler_import_executed") is not True:
            raise ValueError("no actual compiler/native behavior can be qualified")
        count = report["corpus"]["count"]
        if count <= 0:
            raise ValueError("empty behavior corpus cannot qualify")
        for profile in profiles:
            combinations = {(p["caller"], p["provider"]) for p in profile.get("pairings", [])}
            if (profile.get("comparison_complete") is not True
                    or profile.get("original_multf3_inventory_object_admission_observed") is not True
                    or len(profile.get("pairings", [])) != 4
                    or combinations != {(a, b) for a in ("reference", "owned") for b in ("reference", "owned")}
                    or any(p["comparisons"] != count for p in profile["pairings"])):
                raise ValueError("incomplete observed caller/provider comparisons")
        # No qualification assignment occurs above the successful finish/checks.
        for profile in profiles:
            profile["provenance_qualified"] = True
            profile["complete"] = True
        executed = {p["isa"] + "-unknown-none" for p in profiles}
        report["all_isa_qualified"] = (executed == set(canonical_targets)
                                       and set(report["selected_profiles"]) == set(PROFILES))
        report["funnel_defined_integer_behavior_complete_for_selected_profiles"] = True
    except BaseException:
        invalidate_qualification(report)
        raise


def audited_inventory_identity(args, audited):
    """Independent checker identity is separate from compiled-source membership."""
    expected = audited.get("independent_inventory_helper")
    if not isinstance(expected, dict) or expected.get("independently_reviewed") is not True:
        raise ValueError("explicit independently audited inventory helper identity is required")
    actual = checked_pin(args.inventory_helper, args.inventory_helper_sha256)
    if (expected.get("sha256") != actual["sha256"]
            or not expected.get("path")
            or Path(expected["path"]).resolve() != Path(actual["path"])):
        raise ValueError("selected inventory helper differs from independently audited identity")
    return actual


def residue(count, width=WIDTH):
    """Unsigned long division by bit scan, independent of the lowering's mask."""
    if not 0 <= count < (1 << width):
        raise ValueError("count must be a defined unsigned width-bit value")
    result = 0
    for bit in format(count, f"0{width}b"):
        result = (result * 2 + int(bit)) % width
    return result


def oracle(direction, a, b, count, width=WIDTH):
    if direction not in ("fshl", "fshr") or not all(0 <= x < (1 << width) for x in (a, b)):
        raise ValueError("defined operands and a canonical direction are required")
    text = format(a, f"0{width}b") + format(b, f"0{width}b")
    shift = residue(count, width)
    start = shift if direction == "fshl" else width - shift
    return int(text[start:start + width], 2)


def cases():
    """Complete basis for every admitted width, plus deterministic boundary cases."""
    for width in WIDTHS:
        mask = (1 << width) - 1
        for position in range(2 * width):
            a, b = ((1 << position, 0) if position < width else (0, 1 << (position - width)))
            for shift in range(width):
                for direction in ("fshl", "fshr"):
                    yield ("basis", width, direction, a, b, shift)
        a = 0x0123456789ABCDEFFEDCBA9876543210 & mask
        b = 0xDEADBEEF8055AA33CAFEBABE13579BDF & mask
        for shift in range(width):
            if width == 128:
                counts = ((high << 64) + low
                          for high in (0, 1, 1 << 63, (1 << 64) - 1)
                          for low in (shift, 128 + shift, (1 << 63) + shift))
            else:
                counts = (shift, (width + shift) & mask, ((1 << (width - 1)) | shift) & mask, mask)
            for count in counts:
                for direction in ("fshl", "fshr"):
                    yield ("high-count", width, direction, a, b, count)
        values = (0, mask, a, b, int(("10" * ((width + 1) // 2))[:width], 2),
                  int(("01" * ((width + 1) // 2))[:width], 2))
        values += tuple(1 << bit for bit in (0, 1, 62, 63, 64, 65, 126, 127) if bit < width)
        for left in values:
            for right in values:
                for count in (0, 1, 63, 64, 65, 127, 128, 129, mask):
                    for direction in ("fshl", "fshr"):
                        yield ("boundary", width, direction, left, right, count & mask)
        generator = random.Random(0x4F535441444958)
        for _ in range(512):
            left, right, count = (generator.getrandbits(width) for _ in range(3))
            for direction in ("fshl", "fshr"):
                yield ("fixed-seed", width, direction, left, right, count)


def materialize(directory):
    counts, by_width, count = Counter(), {str(w): Counter() for w in WIDTHS}, 0
    with (directory / "cases.bin").open("wb") as inputs, (directory / "expected.bin").open("wb") as expected, \
            (directory / "cases.jsonl").open("w") as descriptions:
        for category, width, direction, a, b, shift in cases():
            words = [width, int(direction == "fshr")]
            for value in (a, b, shift):
                words.extend((value & ((1 << 64) - 1), value >> 64))
            inputs.write(struct.pack("<8Q", *words))
            expected.write(oracle(direction, a, b, shift, width).to_bytes(16, "little"))
            descriptions.write(json.dumps([category, width, direction, str(a), str(b), str(shift)]) + "\n")
            counts[category] += 1
            by_width[str(width)][category] += 1
            count += 1
    for width in WIDTHS:
        if by_width[str(width)]["basis"] != 4 * width * width:
            raise AssertionError("complete operand-position x residue x direction basis is missing")
    if by_width["128"]["basis"] != 65536:
        raise AssertionError("the complete i128 basis set was not retained")
    return {"count": count, "categories": dict(counts), "categories_by_width": by_width,
            "native_fixture_widths": list(WIDTHS), "i128_basis_cases": 65536,
            "inputs": identity(directory / "cases.bin"), "expected": identity(directory / "expected.bin"),
            "case_descriptions": identity(directory / "cases.jsonl")}


def header(isa):
    return (f'target triple = "{isa}-unknown-linux-gnu"\n'
            'target datalayout = "e-p:64:64-i64:64-i128:128-n8:16:32:64-S128"\n'
            '@original_cold_marker = global i64 123456789, align 8\n'
            'declare i64 @original_unused_provider(i64)\n'
            'define i64 @original_cold() { ret i64 987654321 }\n')


def fixtures(isa):
    provider = header(isa)
    caller = header(isa).replace("original_cold", "caller_cold").replace("original_unused", "caller_unused")
    for width in WIDTHS:
        for direction in ("fshl", "fshr"):
            name = f"{direction}_{width}"
            provider += (f'declare i{width} @llvm.{direction}.i{width}(i{width}, i{width}, i{width})\n'
                         f'define i{width} @{name}(i{width} %a, i{width} %b, i{width} %c) {{\n'
                         f' %r = call i{width} @llvm.{direction}.i{width}(i{width} %a, i{width} %b, i{width} %c)\n'
                         f' ret i{width} %r\n}}\n')
            caller += (f'declare i{width} @{name}(i{width}, i{width}, i{width})\n'
                       f'define void @call_{name}(ptr %in, ptr %out) {{\n'
                       ' %bp = getelementptr i64, ptr %in, i64 2\n'
                       ' %cp = getelementptr i64, ptr %in, i64 4\n'
                       ' %a = load i128, ptr %in, align 8\n'
                       ' %b = load i128, ptr %bp, align 8\n'
                       ' %c = load i128, ptr %cp, align 8\n')
            if width != 128:
                caller += ''.join(f' %{n}w = trunc i128 %{n} to i{width}\n' for n in ('a', 'b', 'c'))
            suffix = "w" if width != 128 else ""
            caller += f' %r = call i{width} @{name}(' + ', '.join(f'i{width} %{n}{suffix}' for n in ('a', 'b', 'c')) + ')\n'
            if width != 128:
                caller += f' %wide = zext i{width} %r to i128\n'
            result = "wide" if width != 128 else "r"
            caller += f' store i128 %{result}, ptr %out, align 8\n ret void\n}}\n'
    return {"provider": provider, "caller": caller}


def carrier_source(count):
    declarations = ''.join(f'extern void call_{d}_{w}(const u64*,u64*);\n' for w in WIDTHS for d in ('fshl', 'fshr'))
    dispatch = 'switch(cases[i][0]){\n'
    for width in WIDTHS:
        dispatch += f'case {width}:if(cases[i][1])call_fshr_{width}(&cases[i][2],output[i]);else call_fshl_{width}(&cases[i][2],output[i]);break;\n'
    dispatch += 'default:return 82;}\n'
    return r'''typedef unsigned long long u64;
extern const u64 cases[][8];
''' + declarations + f'static u64 output[{count}][2];\n' + r'''
static long write_bytes(const unsigned char *p,u64 n) {
#if defined(__x86_64__)
 long r;__asm__ volatile("syscall":"=a"(r):"a"(1L),"D"(1L),"S"(p),"d"(n):"rcx","r11","memory");return r;
#elif defined(__aarch64__)
 register long x0 __asm__("x0")=1;register const void *x1 __asm__("x1")=p;
 register u64 x2 __asm__("x2")=n;register long x8 __asm__("x8")=64;
 __asm__ volatile("svc 0":"+r"(x0):"r"(x1),"r"(x2),"r"(x8):"memory");return x0;
#elif defined(__riscv) && __riscv_xlen==64
 register long a0 __asm__("a0")=1;register const void *a1 __asm__("a1")=p;
 register u64 a2 __asm__("a2")=n;register long a7 __asm__("a7")=64;
 __asm__ volatile("ecall":"+r"(a0):"r"(a1),"r"(a2),"r"(a7):"memory");return a0;
#else
#error Unsupported carrier ISA
#endif
}
int conformance_main(void) {
''' + f'for(u64 i=0;i<{count};++i){{\n' + dispatch + r'''}
 const unsigned char *p=(const unsigned char*)output;u64 left=sizeof(output);
 while(left){long n=write_bytes(p,left);if(n<=0)return 81;p+=n;left-=n;}return 0;}
#if defined(__x86_64__)
__asm__(".text\n.globl _start\n_start:\nxor %ebp,%ebp\nandq $-16,%rsp\ncall conformance_main\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
#elif defined(__aarch64__)
__asm__(".text\n.globl _start\n_start:\nmov x29,xzr\nmov x30,xzr\nbl conformance_main\nmov x8,#93\nsvc #0\n");
#else
__asm__(".text\n.globl _start\n_start:\nli s0,0\nandi sp,sp,-16\ncall conformance_main\nli a7,93\necall\n");
#endif
'''


def source_controls(directory):
    """Independent one-hot coordinate oracle cross-checks the string-window oracle."""
    before = identity(__file__)
    assertions = 0
    for width in (1, 2, 4, 8, 16, 32, 64, 128):
        for position in range(2 * width):
            a, b = (1 << position, 0) if position < width else (0, 1 << (position - width))
            # position is LSB-indexed in A or B; convert to concatenation MSB coordinates.
            source = width - 1 - position if position < width else 3 * width - 1 - position
            for shift in range(width):
                for direction in ("fshl", "fshr"):
                    start = shift if direction == "fshl" else width - shift
                    output_position = source - start
                    expected = (1 << (width - 1 - output_position)) if 0 <= output_position < width else 0
                    if oracle(direction, a, b, shift, width) != expected:
                        raise AssertionError((width, position, shift, direction))
                    assertions += 1
    a, b = 0x0123456789ABCDEFFEDCBA9876543210, 0xDEADBEEF8055AA33CAFEBABE13579BDF
    mutants = {"mask63": False, "wrong-zero": False, "high-word-count": False, "signed-count": False, "saturating-count": False, "direction-swap": False}
    for count in (0, 1, 63, 64, 65, 127, 128, (1 << 127) + 65, MASK):
        for direction in ("fshl", "fshr"):
            expected = oracle(direction, a, b, count)
            mutants["mask63"] |= oracle(direction, a, b, count & 63) != expected
            mutants["wrong-zero"] |= count == 0 and (b if direction == "fshl" else a) != expected
            mutants["high-word-count"] |= oracle(direction, a, b, count >> 64) != expected
            mutants["signed-count"] |= count >= (1 << 127) and oracle(direction, a, b, 0) != expected
            mutants["saturating-count"] |= oracle(direction, a, b, min(count, 127)) != expected
            mutants["direction-swap"] |= oracle("fshr" if direction == "fshl" else "fshl", a, b, count) != expected
            # Low-word truncation IS valid modulo 128 and must never be a negative control.
            if oracle(direction, a, b, count & ((1 << 64) - 1)) != expected:
                raise AssertionError("incorrect low-word refinement assertion")
    if not all(mutants.values()):
        raise AssertionError("oracle controls failed to distinguish a deliberate mutation")
    report = {"coordinate_assertions": assertions, "detected_mutants": mutants,
              "widths": [1, 2, 4, 8, 16, 32, 64, 128],
              "corpus": materialize(directory), "before": before, "after": identity(__file__),
              "native_executed": False, "llvm_import_executed": False, "skips": 0,
              "all_isa_qualified": False, "original_runtime_complete": False}
    if report["before"] != report["after"]:
        raise AssertionError("harness changed during controls")
    return report


def validate_build(args, compiler):
    """Bind an independently reviewed combined snapshot, never a historical V6 bin."""
    audited = json.loads(args.audited_sources.read_text())
    build = json.loads(args.build_provenance.read_text())
    if audited.get("schema") != "ostadix.funnel-audited-source-map/v1":
        raise ValueError("unknown audited combined-source map schema")
    if not audited.get("build_schema") or build.get("schema") != audited["build_schema"]:
        raise ValueError("unknown/mismatched compiler build receipt schema")
    if (build.get("stage") != "complete" or build.get("exit_code") != 0
            or build.get("compiler_build_qualified") is not True):
        raise ValueError("the combined compiler build is not qualified/terminal")
    before, after = build.get("source_before"), build.get("source_after")
    if not isinstance(before, dict) or not before or before != after:
        raise ValueError("missing or unstable complete build source maps")
    expected = audited.get("sources")
    catalog_name = "crates/ostadix-api/src/ocore/common.rs"
    required = set(CANDIDATE_SOURCES[:2]) | {catalog_name}
    if not isinstance(expected, dict) or not required.issubset(expected):
        raise ValueError("audit must bind the combined importer, verifier and target catalog")
    if expected[catalog_name] != identity(args.target_catalog)["sha256"]:
        raise ValueError("canonical target discovery is not bound to the audited build")
    if audited.get("funnel_semantics_reviewed") is not True:
        raise ValueError("explicit independent combined funnel source review is required")
    for name, digest in expected.items():
        if not isinstance(digest, str) or before.get(name) != digest:
            raise ValueError("build lacks audited combined-source binding: " + name)
    binary = build.get("binaries", {}).get("ocorec", {}).get("copied_executable")
    if not isinstance(binary, dict) or binary.get("sha256") != compiler["sha256"]:
        raise ValueError("build receipt does not bind selected copied ocorec")
    if Path(binary.get("path", "")).resolve() != Path(compiler["path"]):
        raise ValueError("selected compiler path differs from audited built executable")
    checker = audited_inventory_identity(args, audited)
    return {"audited_combined_sources": expected, "build_schema": build["schema"],
            "independent_inventory_helper": checker,
            "independent_inventory_helper_is_not_claimed_as_compiler_depfile_input": True,
            "source_maps_equal": True, "selected_binary_bound": True,
            "compiler_build_independently_repeated_here": False}


def checked_pin(path, digest):
    actual = identity(path)
    if actual["sha256"] != digest:
        raise ValueError("explicit input/tool pin mismatch: " + str(path))
    return actual


def original_unit(entry, profile, args, evidence):
    """Validate reviewed original-source capture, not just a supplied function name."""
    if not isinstance(entry, dict) or entry.get("profile") != profile or entry.get("whole_unit_audited") is not True:
        raise ValueError("reviewed complete original __multf3 unit required: " + profile)
    unit = checked_pin(entry["path"], entry["sha256"])
    source = Path(unit["path"])
    evidence.watch_source(source)
    capture = entry.get("capture_receipt", {})
    capture_identity = checked_pin(capture["path"], capture["sha256"])
    evidence.watch_source(capture_identity["path"])
    frontend = entry.get("frontend", {})
    frontend_identity = checked_pin(frontend["path"], frontend["sha256"])
    if frontend_identity["sha256"] != args.clang_sha256:
        raise ValueError("original Clang capture and selected reference frontend differ")
    evidence.watch_tool("original-clang:" + profile, frontend_identity["path"])
    argv = entry.get("frontend_argv")
    isa, _, _, flags = PROFILES[profile]
    if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
        raise ValueError("exact original frontend argv is required")
    if f"--target={isa}-unknown-linux-gnu" not in argv or not {"-S", "-emit-llvm"}.issubset(argv):
        raise ValueError("original capture lacks the declared LLVM target/producer command")
    for flag in flags:
        if flag.startswith(("-march=", "-mabi=")) and flag not in argv:
            raise ValueError("original capture lacks the explicit ISA/ABI flag: " + flag)
    original_sources = entry.get("original_sources")
    if not isinstance(original_sources, list) or not original_sources:
        raise ValueError("original implementation source/header identities must be retained")
    pinned_sources = []
    for item in original_sources:
        item = checked_pin(item["path"], item["sha256"])
        evidence.watch_source(item["path"])
        pinned_sources.append(item)
    capture_data = json.loads(Path(capture_identity["path"]).read_text())
    def values(value):
        yield value
        if isinstance(value, dict):
            for child in value.values():
                yield from values(child)
        elif isinstance(value, list):
            for child in value:
                yield from values(child)
    capture_values = list(values(capture_data))
    if not any(value == argv for value in capture_values if isinstance(value, list)):
        raise ValueError("audited capture receipt does not retain the exact frontend argv")
    if unit["sha256"] not in [value for value in capture_values if isinstance(value, str)]:
        raise ValueError("audited capture receipt does not bind the actual original LLVM bytes")
    # These retained original fixtures are text LLVM. Never synthesize text from MIR.
    triples = re.findall(rb'^target triple = "([^"\n]+)"', source.read_bytes(), re.M)
    if triples != [(isa + "-unknown-linux-gnu").encode()]:
        raise ValueError("original text LLVM target must match; no retargeting is allowed")
    return source, {"original": unit, "capture_receipt": capture_identity,
                    "frontend": frontend_identity, "frontend_argv": argv,
                    "original_sources": pinned_sources,
                    "whole_unit_source_audit_is_external": True,
                    "provider_closure_verified": False, "quad_behavior_verified": False}


def run(args, directory, report):
    helper_path = args.support_root / "scripts/check_ocore_native_equivalence.py"
    helper_before = checked_pin(helper_path, args.support_helper_sha256)
    checked_pin(args.target_catalog, args.target_catalog_sha256)
    helper = load_module("funnel_portable_evidence", helper_path, args.support_helper_sha256)
    canonical = helper.canonical_target_coverage(catalog=args.target_catalog)
    if identity(helper_path) != helper_before:
        raise ValueError("support helper changed during loading")
    current_catalog = args.target_catalog
    if set(canonical["canonical_targets"]) != {x[0] + "-unknown-none" for x in PROFILES.values()}:
        raise ValueError("behavior profiles do not cover the canonical compiler backends")
    report.update(canonical_target_coverage=canonical, selected_profiles=args.profiles,
                  all_isa_qualified=False, original_runtime_complete=False,
                  quad_fp_behavior_qualified=False, provider_closure_complete=False)
    tools = {name: checked_pin(getattr(args, name), getattr(args, name + "_sha256"))
             for name in ("compiler", "clang", "linker", "llvm_library")}
    provenance = checked_pin(args.build_provenance, args.build_provenance_sha256)
    audited = checked_pin(args.audited_sources, args.audited_sources_sha256)
    linkage = validate_build(args, tools["compiler"])
    original_manifest = checked_pin(args.original_units, args.original_units_sha256)
    original_manifest_data = json.loads(args.original_units.read_text())
    if original_manifest_data.get("schema") != "ostadix.funnel-original-unit-map/v1":
        raise ValueError("unknown original whole-unit manifest schema")
    original_units = original_manifest_data.get("profiles", {})
    evidence = helper.RunEvidence([__file__, helper_path, current_catalog, args.build_provenance,
                                   args.original_units, args.audited_sources, args.inventory_helper, *[ROOT / p for p in CANDIDATE_SOURCES[:2]]],
                                  {key: val["path"] for key, val in tools.items()})
    report.update(tools=tools, audited_build_provenance=provenance,
                  audited_combined_source_map=audited, build_linkage=linkage,
                  build_provenance_independently_rebuilt_by_this_harness=False,
                  original_unit_manifest=original_manifest, profiles=[],
                  evidence_before={"sources": evidence.sources, "tools": evidence.tools})
    inventory_path = args.inventory_helper
    inventory = load_module("funnel_source_inventory", inventory_path,
                            linkage["independent_inventory_helper"]["sha256"])
    reader = inventory.Reader(args.llvm_library, args.llvm_library_sha256)
    corpus = materialize(directory)
    report["corpus"] = corpus
    for path in (directory / "cases.bin", directory / "expected.bin", directory / "cases.jsonl"):
        evidence.watch_source(path)
    expected = (directory / "expected.bin").read_bytes()

    def command(argv, **kwargs):
        number = len(evidence.commands)
        result = evidence.run(argv, **kwargs)
        out, err = directory / f"command-{number:04d}.stdout", directory / f"command-{number:04d}.stderr"
        out.write_bytes(result.stdout); err.write_bytes(result.stderr)
        evidence.commands[-1].update(stdout_artifact=identity(out), stderr_artifact=identity(err))
        evidence.commands[-1].pop("stdout", None); evidence.commands[-1].pop("stderr", None)
        report["evidence"] = {"commands": evidence.commands}
        save(directory / "receipt.json", report)
        if result.returncode:
            raise RuntimeError(f"command {number} failed with exit {result.returncode}: {argv!r}")
        return result

    try:
        command([args.compiler, "--version"])
        version = command([args.clang, "--version"])
        if re.findall(rb"clang version ([0-9]+\.[0-9]+\.[0-9]+)", version.stdout + version.stderr) != [b"22.1.6"]:
            raise ValueError("original LLVM reference frontend must be exactly Clang22.1.6")
        command([args.linker, "--version"])
        for profile in args.profiles:
            isa, mode, machine, flags = PROFILES[profile]
            where = directory / profile
            where.mkdir()
            record = {"profile": profile, "isa": isa, "abi": profile.split("-", 1)[-1] if isa == "riscv64" else "platform-C",
                      "complete": False, "comparison_complete": False,
                      "provenance_qualified": False, "pairings": [], "modules": [],
                      "integer_only_fixture_does_not_prove_fp_abi": True,
                      "original_multf3_quad_behavior_qualified": False}
            report["profiles"].append(record)
            runner = helper.execution_prefix(isa, getattr(args, "qemu_" + isa))
            if runner:
                evidence.watch_tool("runner:" + profile, runner[0])
            record.update(execution_prefix=runner, execution_kind="QEMU" if runner else "native-host")
            common = [f"--target={isa}-unknown-linux-gnu", *flags, "-ffreestanding", "-fno-builtin",
                      "-fno-stack-protector", "-fno-pic", "-fno-pie"]

            def elf(path, kind):
                raw = path.read_bytes()
                if raw[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", raw, 16) != (kind, machine):
                    raise ValueError("incorrect ELF ISA/kind: " + str(path))
                if isa == "riscv64":
                    actual = struct.unpack_from("<I", raw, 48)[0] & 6
                    if actual != (4 if profile.endswith("lp64d") else 0):
                        raise ValueError("ELF RISC-V ABI flags do not match the selected profile")

            def owned(label, source):
                evidence.watch_source(source)
                module, verified, assembly, obj = [where / (label + suffix) for suffix in
                                                     (".native.json", ".verify.json", ".s", ".owned.o")]
                report["compiler_import_attempted"] = True
                command([args.compiler, source, "--input-kind", "llvm-ir", "--target", isa + "-unknown-none",
                         "--emit", "mir", "--llvm-library", args.llvm_library,
                         "--llvm-sha256", args.llvm_library_sha256, "-o", module])
                report["compiler_import_executed"] = True
                command([args.compiler, module, "--input-kind", "native-ir", "--verify-native", "--receipt", verified])
                verification = json.loads(verified.read_text())
                if verification.get("verified") is not True or verification.get("module_sha256") != identity(module)["sha256"]:
                    raise ValueError("native verification receipt does not bind the actual whole module")
                original = reader.read(source)
                preservation = inventory.check_inventory(original, json.loads(module.read_text()))
                save(where / (label + ".source-inventory.json"), original)
                save(where / (label + ".source-preservation.json"), preservation)
                command([args.compiler, module, "--input-kind", "native-ir", "--emit", "asm",
                         "--target", isa + "-unknown-none", "-o", assembly])
                command([args.clang, *common, "-x", "assembler", "-c", assembly, "-o", obj])
                elf(obj, 1)
                record["modules"].append({"label": label, "original": identity(source), "module": identity(module),
                                          "verification": identity(verified), "assembly": identity(assembly), "object": identity(obj),
                                          "inventory": identity(where / (label + ".source-inventory.json")),
                                          "preservation": identity(where / (label + ".source-preservation.json"))})
                return obj

            original_path, original_provenance = original_unit(original_units.get(profile), profile, args, evidence)
            record["original_multf3_provenance"] = original_provenance
            original_inventory = reader.read(original_path)
            if "__multf3" not in original_inventory["functions"]:
                raise ValueError("the original full unit does not contain __multf3")
            reference_multf3 = where / "original-multf3-full-unit.reference.o"
            command([args.clang, *common, "-O1", "-x", "ir", "-c", original_path, "-o", reference_multf3])
            elf(reference_multf3, 1)
            record["original_multf3_reference_object"] = identity(reference_multf3)
            owned("original-multf3-full-unit", original_path)
            record["original_multf3_inventory_object_admission_observed"] = True
            record["original_multf3_fp_and_provider_behavior_remains_required"] = True
            objects = {}
            for label, text in fixtures(isa).items():
                source = where / (label + ".ll")
                source.write_text(text)
                reference = where / (label + ".reference.o")
                evidence.watch_source(source)
                command([args.clang, *common, "-O1", "-x", "ir", "-c", source, "-o", reference])
                elf(reference, 1)
                objects[label] = {"reference": reference, "owned": owned(label, source)}
            carrier = where / "carrier.c"
            carrier.write_text(carrier_source(corpus["count"]))
            data = where / "data.S"
            # JSON quoting provides assembler string syntax, not shell interpolation.
            data.write_text('.section .rodata\n.balign 16\n.globl cases\ncases:\n.incbin ' + json.dumps(str(directory / "cases.bin"), ensure_ascii=False) + '\n')
            for source in (carrier, data):
                evidence.watch_source(source)
                command([args.clang, *common, "-O2", "-c", source, "-o", source.with_suffix(".o")])
                elf(source.with_suffix(".o"), 1)
            for caller in ("reference", "owned"):
                for provider in ("reference", "owned"):
                    executable = where / f"{caller}-caller-{provider}-provider.elf"
                    command([args.linker, "-static", "--no-relax", "-m", mode, "-e", "_start",
                             carrier.with_suffix(".o"), data.with_suffix(".o"), objects["caller"][caller],
                             objects["provider"][provider], "-o", executable])
                    elf(executable, 2)
                    report["native_execution_attempted"] = True
                    result = command([*runner, executable], timeout=args.timeout)
                    report["native_executed"] = True
                    actual = result.stdout
                    report["native_cases_executed"] += len(actual) // 16
                    if actual != expected:
                        mismatch = next((i for i in range(min(len(actual), len(expected)) // 16)
                                         if actual[16*i:16*i+16] != expected[16*i:16*i+16]),
                                        min(len(actual), len(expected)) // 16)
                        raise AssertionError(f"{profile} {caller}/{provider}: case {mismatch}; actual bytes {len(actual)} expected {len(expected)}")
                    record["pairings"].append({"caller": caller, "provider": provider,
                                               "executable": identity(executable), "comparisons": corpus["count"],
                                               "actual_sha256": hashlib.sha256(actual).hexdigest()})
            record["comparison_complete"] = True
            save(directory / "receipt.json", report)
    except BaseException:
        invalidate_qualification(report)
        # Preserve available command/input identities on earlier execution errors.
        try:
            report["evidence"] = evidence.finish()
        except Exception as provenance_error:
            report["provenance_finalization"] = {"attempted": True, "verified": False,
                                                  "diagnostic": str(provenance_error)}
        raise
    else:
        finalize_qualification(report, evidence, canonical["canonical_targets"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("self-check", "run"))
    parser.add_argument("--out", type=Path, required=True, help="new retained output directory")
    parser.add_argument("--profiles", nargs="+", choices=tuple(PROFILES), default=list(PROFILES))
    parser.add_argument("--support-root", type=Path)
    parser.add_argument("--support-helper-sha256")
    parser.add_argument("--parse-fixtures", action="store_true", help="self-check only: read-only pinned LLVM C API parsing")
    for name in ("compiler", "clang", "linker", "llvm-library", "build-provenance", "original-units", "audited-sources", "target-catalog", "inventory-helper"):
        parser.add_argument("--" + name, type=Path)
        parser.add_argument("--" + name + "-sha256")
    for isa in ("x86_64", "aarch64", "riscv64"):
        parser.add_argument("--qemu-" + isa)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    args.out = args.out.absolute()
    args.out.mkdir(parents=True, exist_ok=False)
    report = {"schema": "ostadix.native-funnel-behavior/v1", "action": args.action,
              "argv": sys.argv, "complete": False, "skips": 0, "all_isa_qualified": False,
              "original_runtime_complete": False, "provider_closure_complete": False,
              "quad_fp_behavior_qualified": False, "tool_shared_library_closure_verified": False,
              "authored_funnel_fixtures_are_not_an_original_runtime": True,
              "native_fixture_widths": list(WIDTHS),
              "native_executed": False, "compiler_import_executed": False, "native_cases_executed": 0,
              "poison_undef_numeric_comparisons_performed": False}
    code = 0
    try:
        if len(args.profiles) != len(set(args.profiles)):
            raise ValueError("duplicate profile selections")
        if args.action == "self-check":
            report["source_controls"] = source_controls(args.out)
            if args.parse_fixtures:
                if not args.llvm_library or not args.llvm_library_sha256:
                    raise ValueError("fixture parsing requires an explicit pinned LLVM library")
                library_before = checked_pin(args.llvm_library, args.llvm_library_sha256)
                helper_path = ROOT / "tests/ocore_llvm_source_inventory.py"
                helper_before = identity(helper_path)
                reader = load_module("funnel_fixture_reader", helper_path).Reader(args.llvm_library, args.llvm_library_sha256)
                checks = []
                for isa in sorted({profile[0] for profile in PROFILES.values()}):
                    for label, text in fixtures(isa).items():
                        source = args.out / (isa + "-" + label + ".ll")
                        source.write_text(text)
                        unit = reader.read(source)
                        names = {f"{direction}_{width}" for width in WIDTHS for direction in ("fshl", "fshr")}
                        expected = (names | {"llvm." + name.replace("_", ".i") for name in names} | {"original_cold", "original_unused_provider"}
                                    if label == "provider" else names | {"call_" + name for name in names} | {"caller_cold", "caller_unused_provider"})
                        if set(unit["functions"]) != expected:
                            raise AssertionError("fixture lost a cold function/declaration or kernel")
                        marker = "original_cold_marker" if label == "provider" else "caller_cold_marker"
                        if marker not in unit["globals"]:
                            raise AssertionError("fixture lost its original global")
                        inventory_path = source.with_suffix(".inventory.json")
                        save(inventory_path, unit)
                        checks.append({"source": identity(source), "inventory": identity(inventory_path), "inventory_keys": sorted(unit)})
                library_after, helper_after = identity(args.llvm_library), identity(helper_path)
                if library_before != library_after or helper_before != helper_after:
                    raise AssertionError("LLVM parser or independent inventory source mutated")
                report["fixture_parse_controls"] = {"checks": checks, "before": {"library": library_before, "helper": helper_before},
                                                    "after": {"library": library_after, "helper": helper_after},
                                                    "llvm_import_executed": False, "native_executed": False}
        else:
            for name in ("compiler", "clang", "linker", "llvm_library", "build_provenance", "original_units", "audited_sources", "target_catalog", "inventory_helper"):
                if not getattr(args, name) or not getattr(args, name + "_sha256"):
                    raise ValueError("run requires explicit path and SHA256 for " + name)
                if not getattr(args, name).is_absolute():
                    raise ValueError("run requires absolute paths: " + name)
            if not args.support_root or not args.support_root.is_absolute() or not args.support_helper_sha256:
                raise ValueError("run requires an absolute reviewed --support-root and --support-helper-sha256")
            run(args, args.out, report)
        report["complete"] = True
    except BaseException as error:
        code = 1
        invalidate_qualification(report)
        report["failure"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
    try:
        save(args.out / "receipt.json", report)
        print(json.dumps({"receipt": identity(args.out / "receipt.json"), "complete": report["complete"],
                          "action": args.action, "skips": 0, "all_isa_qualified": report["all_isa_qualified"]}))
    except BaseException as publication_error:
        invalidate_qualification(report)
        report["publication_failure"] = {"type": type(publication_error).__name__, "message": str(publication_error)}
        try:
            save(args.out / "receipt.json", report)
        except BaseException:
            pass  # Preserve the original publication failure; no valid receipt is assumed.
        raise
    return code


if __name__ == "__main__":
    raise SystemExit(main())
