#!/usr/bin/env python3
"""Compare O-core RV64 context-save selection with a held GNU reference.

Use setjmp/unit/selection.json from glibc-jump-rv64-pair --gnu-objects
and reference.json from glibc-jump-rv64-save with trusted SHA-256 values.
Keep both directories, the original GNU SDK, LLD and QEMU in place.
Run on x86-64 Linux with the matching LLVM LD_LIBRARY_PATH if needed.
Both linkers target an inert recorder. No call to glibc's __sigjmp_save,
signal-mask handling, native execution or runtime admission follows.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pair = sibling("rv64_jump_pair")
oracle = sibling("rv64_setjmp_oracle")
require, expect, pin, checked = pair.require, pair.expect, pair.pin, pair.syntax.checked
exact, identity = pair.syntax.exact, pair.identity
FORMAT = "ocore-configured-rv64-save-diagnostic-v1"


def check_report(report):
    expect(report, schema="ocore-native-assembly-unit-report-v1", target=pair.TARGET, status="RECONSTRUCTED",
           records=165, syntax_problems=[], declaration_issues=[], failures=[], original_source_authenticated=False,
           frontend_invoked=False, original_unit_completeness_qualified=False,
           selected_floor_authority_authenticated=False, dependency_closure_complete=False, **pair.GATES)


def checked_summary(unit, recipe, report, fresh, *, name="setjmp"):
    # The pair summary pins the stored replay. Bind that exact file to
    # the fresh result before and after reconstructing the summary.
    previous = unit.parent / "replay.json"
    require(pair.file_bytes(previous) == fresh, "held and fresh replay bytes differ")
    summary = pair.compare(name, unit.parent, recipe, report, json.loads(fresh))
    require(summary["replay"] == pin(previous) and pair.file_bytes(previous) == fresh,
            "held replay changed during comparison")
    return summary


def diagnostic(replay, selected):
    require(selected["format"] == FORMAT, "wrong save diagnostic")
    common = {k: v for k, v in selected.items() if k != "save"}
    common["format"] = "ocore-configured-machine-unit-construction-v1"
    require(exact(common) == exact(replay), "save reconstruction changed")
    pair.open_edges(True, replay["verification"])
    output = selected["save"]
    data = output["assembly"].encode("ascii")
    require(data and exact(output) == exact(dict(
        assembly=output["assembly"], assembly_identity=identity(data),
        instruction_records=[114, 115, 123, *range(131, 157), 158],
        live_handler_proved=False, control_closure_complete=False,
        provider_qualified=False, unwind_qualified=False)),
        "changed save coverage, bytes or admission")
    return data


def compare_objects(original, selected):
    """Debug symbols can renumber indices. Compare every referenced symbol in full."""
    require(all(raw[7:16] == bytes(9) and raw[24:32] == bytes(8) for raw in (original, selected)),
            "unexpected ELF ABI identification or relocatable entry point")
    elf = oracle.asm.jump.cross_elf()
    before, after = (elf(data, 243, 1) for data in (original, selected))
    require(original[48:52] == selected[48:52] == bytes([5, 0, 0, 0]), "wrong RV64 flags")
    require(set(after.index) == {"", ".text", ".rela.text", ".data", ".bss", ".riscv.attributes",
                                ".note.GNU-stack", ".eh_frame", ".rela.eh_frame", ".symtab",
                                ".strtab", ".shstrtab"}, "unexpected selected sections")
    for key in (".data", ".bss", ".note.GNU-stack"):
        section = after.sections[after.index[key]]
        require(section[5] == 0 and not section[2] & 4, "unexpected data or stack permissions")
    results = {}
    for key, kind in ((".text", 1), (".eh_frame", 1), (".riscv.attributes", 0x70000003)):
        data = after.data(after.index[key], kind)
        a, b = before.sections[before.index[key]], after.sections[after.index[key]]
        require(data and data == before.data(before.index[key], kind)
                and a[2:4] == b[2:4] and a[8] == b[8], "changed " + key)
        results[key] = identity(data)
    for key, count in ((".rela.text", 5), (".rela.eh_frame", 9)):
        rows = []
        for obj in (before, after):
            rows.append([(off, word & 0xffffffff, addend, obj.symbols[word >> 32])
                         for off, word, addend in obj.relocations(key)])
        require(len(rows[0]) == count and rows[0] == rows[1], "changed " + key)
        results[key] = rows[0]
    return results


def altered_controls(original, candidate):
    elf = oracle.asm.jump.cross_elf()(candidate, 243, 1)
    offsets = {key: elf.sections[elf.index[key]][4]
               for key in (".text", ".eh_frame", ".riscv.attributes", ".rela.text", ".rela.eh_frame")}
    offsets.update(os_abi=7, abi_version=8, padding=9, entry=24)
    rejected = {}
    for key, offset in offsets.items():
        changed = bytearray(candidate)
        changed[offset] ^= 1
        try:
            compare_objects(original, bytes(changed))
        except ValueError as error:
            rejected[key] = dict(offset=offset, xor=1, diagnostic=str(error))
        else:
            raise ValueError("accepted changed save " + key)
    return rejected


def run(args, result):
    root = args.output.resolve()
    result["selection"], result["reference"] = pin(args.selection), pin(args.reference)
    expect(result["selection"], sha256=args.selection_sha256)
    expect(result["reference"], sha256=args.reference_sha256)
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires x86-64 Linux")
    result["host"] = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(), python=platform.python_version(),
                          cpu=next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                                   if line.startswith("model name")))
    path = checked(result["selection"])
    unit = path.parent
    ref = checked(result["reference"])
    require(path.name == "selection.json" and unit.name == "unit" and unit.parent.name == "setjmp"
            and ref.name == "reference.json", "expected setjmp/unit selection and reference.json")
    reference = json.loads(pair.file_bytes(ref))
    expect(reference, schema="ostadix.rv64-setjmp-reference/v1", status="OBSERVED", failures=[],
           execution="qemu-user", cpu="rv64", target=pair.LANE, entries=list(oracle.ENTRIES),
           cases=oracle.COUNT, row_bytes=oracle.ROW, input_masks=list(oracle.restore.CASES),
           unresolved_tail="__sigjmp_save", machine_body_admitted=False, runtime_qualified=False,
           isa_equivalence_qualified=False, native_execution_qualified=False, provider_qualified=False)
    helpers = [Path(p).resolve() for p in (__file__, pair.__file__, pair.syntax.__file__, oracle.__file__,
               oracle.restore.__file__, oracle.asm.__file__, oracle.trace.__file__, oracle.FIXTURE)]
    result["helpers"] = [pin(p) for p in helpers]
    for helper in helpers[3:]:
        require(oracle.identity(helper) == reference["scripts"][helper.name], "different oracle helper")
    result["tools"] = tools = {key: reference["tools"][key] for key in ("as", "bfd", "lld", "readelf", "qemu")}
    tools["ocorec"] = pin(args.ocorec)
    libs = checked(tools["as"]).parent.parent / "lib/x86_64-linux-gnu"

    def held(name):
        data = pair.file_bytes(ref.parent / name)
        require(identity(data) == reference["files"][name], "changed reference file " + name)
        return data

    def step(tool, label, *argv, failure=None):
        args = [str(checked(tools[tool])), *map(str, argv)]
        env = dict(LC_ALL="C")
        if tool in ("as", "bfd"):
            env["LD_LIBRARY_PATH"] = str(libs)
        elif tool in ("lld", "ocorec") and "LD_LIBRARY_PATH" in os.environ:
            env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
        proc = subprocess.run(args, cwd=root, env=env, timeout=90, capture_output=True, stdin=subprocess.DEVNULL)
        row = dict(tool=tool, argv=args, cwd=str(root), environment=env, status=proc.returncode)
        result["commands"].append(row)
        for channel in ("stdout", "stderr"):
            log = root / (label + "." + channel)
            log.write_bytes(getattr(proc, channel))
            row[channel] = pin(log)
        checked(tools[tool])
        if failure is None:
            require(proc.returncode == 0 and not proc.stderr, "failed " + label)
        else:
            require(proc.returncode == 1 and failure in proc.stderr, "missing refusal " + label)
        return proc.stdout

    def input_data():
        report = json.loads(pair.file_bytes(unit / "report.json"))
        recipe = json.loads(pair.read_floor(unit, "recipe.json", report["recipe"]))
        check_report(report)
        source = json.loads(pair.file_bytes(path))["source"]
        for key, filename in (("decoded_assembly", "source.s"), ("frontend_event", "driver.txt"),
                              ("build_configuration", "macros.txt")):
            require(source[key] == identity(held(filename)), "wrong GNU " + key)
        require(identity(held("original.S"))["sha256"] == oracle.SOURCE
                and pair.file_bytes(Path(recipe["gnu_rv64_object"]["path"])) == held("original.o"),
                "changed GNU source or object")
        return recipe, report

    recipe, report = input_data()
    argv = [unit / "configured.s", "--input-kind", "configured-assembly", "--assembly-selection", path,
            "--assembly-selection-sha256", args.selection_sha256, "--target", pair.TARGET]
    outputs = []
    for emit in ("machine-unit", "rv64-save"):
        name = root / (emit + ".json")
        step("ocorec", emit, *argv, "--emit", emit, "-o", name)
        outputs.append(json.loads(pair.file_bytes(name)))
    replay, selected = outputs
    fresh = pair.file_bytes(root / "machine-unit.json")
    require(exact(json.loads(fresh)) == exact(replay), "fresh replay changed")
    summary = checked_summary(unit, recipe, report, fresh)
    expect(summary["gnu_object"], instructions=30)
    result["original"] = summary
    (root / "selected.s").write_bytes(diagnostic(replay, selected))
    step("ocorec", "refused", *argv, "--emit", "asm", "-o", "refused.s",
         failure=b"ocore-configured-machine-unit-plan-failure-v1")
    require(not (root / "refused.s").exists(), "unresolved unit emitted assembly")

    require(held("observer.s") == oracle.FIXTURE.read_bytes() and held("vectors.inc") == oracle.include().encode(),
            "changed recorder or inputs")
    for filename in ("observer.s", "vectors.inc"):
        (root / filename).write_bytes(held(filename))
    (root / "original.o").write_bytes(held("original.o"))
    common = ["-march=rv64gc", "-mabi=lp64d", "--noexecstack"]
    step("as", "observer", *common, "-o", "observer.o", "observer.s")
    require(pair.file_bytes(root / "observer.o") == held("observer.o"), "recorder did not reproduce")
    # The SDK default arch string differs from glibc. Match the source ISA
    # revision explicitly and reject changes even when instruction bytes agree.
    step("as", "assemble", *common, "-misa-spec=20191213", "-o", "selected.o", "selected.s")
    original, candidate = held("original.o"), pair.file_bytes(root / "selected.o")
    result["matches"] = compare_objects(original, candidate)
    result["mutations"] = altered_controls(original, candidate)
    result["rejected"] = list(result["mutations"])
    obj = oracle.asm.jump.cross_elf()(candidate, 243, 1)
    text = obj.data(obj.index[".text"], 1)
    for name in ("original", "selected"):
        table = step("readelf", name, "-W", "-s", "-r", "--debug-dump=frames", name + ".o")
        elf = oracle.asm.inspect_elf(pair.file_bytes(root / (name + ".o")), 243, table.decode())
        oracle.check_object(elf, "original")
        if name == "original":
            expect(reference["observations"]["original"], object=elf)
    inputs = [pin(root / name) for name in ("observer.o", "original.o", "selected.o", "selected.s",
                                           "machine-unit.json", "rv64-save.json")]
    result["inputs"] = inputs
    for linker in ("bfd", "lld"):
        results = result["runs"][linker] = {}
        baseline = held(linker + "-original-run.stdout")
        expected = reference["observations"]["original"]["runs"][linker]
        expect(expected, output=identity(baseline), changed_rows=[])
        for name in ("original", "selected"):
            stem = linker + "-" + name
            exe = stem + ".elf"
            flags = ["-flavor", "gnu"] if linker == "lld" else []
            step(linker, stem + "-link", *flags, "-m", "elf64lriscv", "-static", "--no-relax", "--build-id=none",
                 "-z", "noexecstack", "-Ttext=0x20000", "--section-start=.rodata=0x30000",
                 "-Tdata=0x40000", "--section-start=.bss=0x50000", "-e", "_start", "-o", exe,
                 "observer.o", name + ".o")
            table = step("readelf", stem + "-symbols", "-Ws", "--debug-dump=frames", exe)
            image = pin(root / exe)
            labels = oracle.linked(checked(image), table, "original", text)
            expect(expected, labels=labels)
            for item in inputs:
                checked(item)
            raw = step("qemu", stem + "-run", "-cpu", "rv64", checked(image))
            checked(image)
            require(not oracle.compare(raw, labels, "original") and raw == baseline, "observation differs")
            results[name] = dict(image=image, output=identity(raw), rows=oracle.COUNT)
    require(diagnostic(replay, selected) == pair.file_bytes(root / "selected.s"), "save text changed")
    for item in [*inputs, *result["helpers"], *tools.values(), result["selection"], result["reference"]]:
        checked(item)
    require(pair.file_bytes(root / "machine-unit.json") == fresh and input_data() == (recipe, report)
            and summary == checked_summary(unit, recipe, report, fresh),
            "changed configured inputs")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("selection", "reference", "ocorec", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("selection", "reference"):
        parser.add_argument("--" + key + "-sha256", required=True)
    args = parser.parse_args()
    result = dict(schema="ostadix.rv64-context-save-comparison/v1", execution="qemu-user", cpu="rv64",
                  target=pair.LANE, commands=[], runs={}, status="FAILED", failures=[],
                  live_handler_proved=False, control_closure_complete=False, unwind_qualified=False,
                  scope="Only the configured RV64 save up to the inert tail recorder is compared.", **pair.GATES)
    try:
        args.output.mkdir(mode=0o700, parents=True)
    except OSError as exc:
        parser.error(str(exc))
    try:
        run(args, result)
        result["status"] = "MATCH"
    except (*pair.ERRORS, struct.error, OverflowError) as exc:
        result["failures"].append(str(exc))
        print(exc, file=sys.stderr)
    report = args.output / "report.json"
    report.write_text(json.dumps(result, indent=2) + "\n")
    print(result["status"], report, pin(report)["sha256"])
    return int(result["status"] != "MATCH")


if __name__ == "__main__":
    sys.exit(main())
