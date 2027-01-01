"""Compare original and O-core wcscmp objects from a checked musl inventory.

Run at the matching checkout root after reimport/check.py. This Linux test
uses the captured objects, Clang and LLD. No target libc is needed.
"""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check import MUSL_COMMIT, PROFILES, ROOT, check_meta, info, read, require, rows, valid
from build_inventory import write

sys.path.insert(0, str(ROOT))
from scripts.check_ocore_foreign_frontends import HARNESS
from scripts.check_ocore_native_equivalence import execution_prefix

# The original Clang profiles disagree on wchar_t signedness.
PROFILES64 = {"x86_64": (62, True), "aarch64": (183, False), "riscv64": (243, True)}
COMMON = (0, 1, 9, 65, 127, 128, 255, 256, 0xFFFF, 0x10000, 0x10FFFF, 0x7FFFFFFF)
VALUES = COMMON + (0x80000000, 0x80000001, 0xFFFFFFFE, 0xFFFFFFFF)
PREFIXES = (0, 1, 2, 7, 15, 16, 31, 127)
SOURCE = "src/string/wcscmp.c"


def corpus():
    for shared in (True, False):
        for n, a, b in itertools.product(PREFIXES, VALUES, VALUES):
            if (a in COMMON and b in COMMON) == shared:
                yield n, a, b


def expect(signed):
    def order(x):
        return x - (1 << 32) if signed and x >= 1 << 31 else x

    def string(*words):
        # Include the first NUL in the ordering. A negative wchar_t can
        # precede NUL even when the other string ends at this position.
        return (*map(order, itertools.takewhile(bool, words)), 0)

    out = bytearray()
    for n, a, b in corpus():
        prefix = (65,) * n
        lhs = string(*prefix, a, 1, 0)
        rhs = string(*prefix, b, 2, 0)
        out.extend(struct.pack("<4i", (lhs > rhs) - (lhs < rhs), (rhs > lhs) - (rhs < lhs), 0, 0))
    return bytes(out)


def carrier():
    calls = ",\n".join(f"{{{n},{a}u,{b}u}}" for n, a, b in corpus())
    syscall = HARNESS[HARNESS.index("static u64 syscall3"):HARNESS.index("static u64 signed_bits")]
    start = HARNESS[HARNESS.index('#if defined(__x86_64__)\n__asm__'):]
    return "typedef unsigned long long u64;\n" + syscall + """
typedef __WCHAR_TYPE__ W;
_Static_assert(sizeof(W)==4 && sizeof(int)==4, "wrong word size");
_Static_assert(((W)-1 < (W)0)==SIGNED_WCHAR, "wrong wchar_t signedness");
extern int wcscmp(const W *,const W *);
static const unsigned inputs[][3] = {
""" + calls + """
};
#define N (sizeof(inputs)/sizeof(inputs[0]))
static int results[N][4];
int conformance_main(void) {
    W left[WIDTH], right[WIDTH];
    for (unsigned i = 0; i < N; ++i) {
        unsigned n = inputs[i][0];
        for (unsigned j = 0; j < n; ++j) left[j] = right[j] = 65;
        left[n] = (W)inputs[i][1];
        right[n] = (W)inputs[i][2];
        left[n+1] = 1;
        right[n+1] = 2;
        left[n+2] = right[n+2] = 0;
        results[i][0] = wcscmp(left,right);
        results[i][1] = wcscmp(right,left);
        results[i][2] = wcscmp(left,left);
        left[n] = right[n] = 0;
        results[i][3] = wcscmp(left,right);
    }
    const char *data=(const char *)results;
    u64 left_bytes=sizeof(results);
    while (left_bytes) {
#if defined(__x86_64__)
        u64 written=syscall3(1,1,(u64)data,left_bytes);
#else
        u64 written=syscall3(64,1,(u64)data,left_bytes);
#endif
        if (!written || written>left_bytes) return 99;
        data+=written;
        left_bytes-=written;
    }
    return 0;
}
""" + start


def check_elf(path, isa, kind):
    data = path.read_bytes()
    machine = PROFILES64[isa][0]
    require(data[:7] == b"\x7fELF\x02\x01\x01" and len(data) >= 64
            and struct.unpack_from("<HH", data, 16) == (kind, machine), f"unexpected {isa} ELF")
    if isa == "riscv64":
        require(struct.unpack_from("<I", data, 48)[0] & 6 == 4, "expected LP64D")


def command(argv, directory, prefix, timeout=60):
    failure = None
    try:
        process = subprocess.run(argv, cwd=directory, capture_output=True, timeout=timeout)
        code = process.returncode
    except subprocess.TimeoutExpired as error:
        failure, process, code = error, error, None
    record = dict(argv=argv, cwd=str(directory), exit_code=code, timed_out=failure is not None)
    for field in ("stdout", "stderr"):
        path = prefix.with_suffix("." + field)
        path.write_bytes(getattr(process, field) or b"")
        record[field] = info(path)
    write(prefix.with_suffix(".json"), record)
    if failure:
        raise failure
    return record


def check_summaries(root, audit, report):
    require(set(audit) == set(PROFILES), "incomplete inventory")
    for isa in PROFILES:
        path = root / isa / "summary.json"
        valid(audit[isa]["summary"], path)
        require(read(path) == report["lanes"][isa], f"summary drift for {isa}")


def objects(root, audit, isa):
    lane = root / isa
    valid(audit["summary"], lane / "summary.json")
    summary = read(lane / "summary.json")
    valid(summary["results"], lane / "results.jsonl")
    [unit] = [r for r in rows(lane / "results.jsonl") if r["source"] == SOURCE]
    require(unit["isa"] == isa and unit["status"] == "VERIFIED"
            and unit["preservation"]["status"] == "MATCH", f"{isa} wcscmp was not verified")
    owned = lane / unit["entry"] / "module.o"
    valid(unit["object_artifact"], owned)
    [verified] = [obj for obj in audit["objects"] if obj["path"] == str(owned)]
    require(verified["sha256"] == unit["object_artifact"]["sha256"], "object differs from audit")
    ir = Path(unit["ir"]["path"])
    require(info(ir)["sha256"] == unit["ir"]["sha256"]
            and unit["ir"]["target_triple"] == PROFILES[isa]["triple"], "changed source IR")
    journal = ir.parents[2] / "events" / (unit["event"] + ".json")
    require(info(journal)["sha256"] == unit["event_sha256"], "changed capture event")
    event = read(journal)
    [original] = event["outputs"]
    [source] = event["sources"]
    require(event["id"] == unit["event"] and event["exit_code"] == 0
            and original["symbols"] == dict(defined=["wcscmp"], undefined=[])
            and source["sha256"] == unit["source_sha256"] and Path(source["path"]).as_posix().endswith("/" + SOURCE),
            "wrong original function")
    valid(source, Path(source["path"]))
    reference = Path(original["path"])
    require(info(reference)["sha256"] == original["sha256"] and not reference.samefile(owned),
            "changed or aliased original object")
    pins = {"original": {k: original[k] for k in ("path", "bytes", "sha256")}, "owned": unit["object_artifact"]}
    valid(pins["original"], reference)
    return pins, [info(p) for p in (journal, ir, Path(source["path"]))]


def lane_test(isa, inputs, sdk, harness, out):
    signed = PROFILES64[isa][1]
    triple = PROFILES[isa]["triple"]
    out.mkdir()
    expected = expect(signed)
    (out / "expected.bin").write_bytes(expected)
    prefix = execution_prefix(isa, os.environ.get("OCORE_TEST_QEMU_" + isa.upper()))
    if prefix:
        prefix += ["-cpu", "cortex-a53" if isa == "aarch64" else "rv64"]
    flags = ["-march=rv64gc", "-mabi=lp64d"] if isa == "riscv64" else []
    tools = [info(p) for p in [sdk / "clang", sdk / "ld.lld", *map(Path, prefix[:1])]]
    result = dict(triple=triple, signed_wchar_t=signed, tools=tools,
                  execution="qemu-user" if prefix else "native Linux", calls=len(expected) // 4,
                  expected=info(out / "expected.bin"), runs={})
    for name, pin in inputs.items():
        obj = Path(pin["path"])
        valid(pin, obj)
        check_elf(obj, isa, 1)
        image = out / (name + ".elf")
        record = result["runs"][name] = dict(object=pin)
        argv = [str(sdk / "clang"), "--target=" + triple, *flags, "--ld-path=" + str(sdk / "ld.lld"),
                "-DSIGNED_WCHAR=" + str(int(signed)), "-DWIDTH=" + str(max(PREFIXES) + 3),
                "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic", "-fno-pie",
                "-nostdlib", "-static", "-Wl,--no-relax", "-Wl,-e,_start", "-Wl,--build-id=none",
                str(harness), str(obj), "-o", str(image)]
        record["link"] = command(argv, ROOT, out / (name + "-link"))
        require(record["link"]["exit_code"] == 0, f"{isa} {name} link failed")
        check_elf(image, isa, 2)
        record["image"] = info(image)
        execution = record["execution"] = command([*prefix, str(image)], ROOT, out / name)
        require(execution["exit_code"] == 0 and execution["stderr"]["bytes"] == 0
                and Path(execution["stdout"]["path"]).read_bytes() == expected, f"{isa} {name} mismatch")
        valid(record["image"], image)
        valid(record["object"], obj)
    for pin in [*tools, *inputs.values()]:
        valid(pin, Path(pin["path"]))
    return result


def compare(args):
    out = args.output
    out.mkdir(parents=True)
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "requires x86-64 Linux")
    audit_pin = info(args.audit)
    require(audit_pin["sha256"] == args.audit_sha256, "wrong checked inventory")
    audit = read(args.audit)
    before, summary = read(args.run / "inputs.json"), read(args.run / "report.json")
    check_meta(before, summary, args.run, False)
    check_summaries(args.run, audit, summary)
    harness = out / "carrier.c"
    harness.write_text(carrier())
    shared = len(PREFIXES) * len(COMMON) ** 2 * 16
    data = dict(schema="ostadix.musl-wcscmp/v1", source_revision=MUSL_COMMIT, audit=audit_pin,
                carrier=info(harness), driver=info(Path(__file__)), common_calls=shared // 4, lanes={},
                runtime_accepted=False, native_execution_qualified=False, all_isa_identity_qualified=False)
    observed = {}
    failures = {}
    for isa in PROFILES64:
        try:
            inputs, origins = objects(args.run, audit[isa], isa)
            result = lane_test(isa, inputs, args.llvm_bin, harness, out / isa)
            for pin in origins:
                valid(pin, Path(pin["path"]))
            result["origins"] = origins
            data["lanes"][isa] = result
            observed[isa] = (out / isa / "owned.stdout").read_bytes()
        except Exception as exc:
            failures[isa] = str(exc)
    check_summaries(args.run, audit, summary)
    valid(audit_pin, args.audit)
    valid(data["carrier"], harness)
    valid(data["driver"], Path(__file__))
    if not failures:
        require(len({v[:shared] for v in observed.values()}) == 1, "common input mismatch")
        require(observed["x86_64"] == observed["riscv64"] != observed["aarch64"],
                "signed and unsigned witnesses disagree with the declared profiles")
        data["common_sha256"] = hashlib.sha256(observed["x86_64"][:shared]).hexdigest()
    data.update(status="FAILED" if failures else "MATCH", failures=failures)
    write(out / "report.json", data)
    print(json.dumps(dict(status=data["status"], failures=failures, report=info(out / "report.json"))))
    return int(bool(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("run", "audit", "llvm-bin", "output"):
        parser.add_argument("--" + key, type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--audit-sha256", required=True)
    sys.exit(compare(parser.parse_args()))
