#!/usr/bin/env python3
"""Readmit four LP64 TLS alias pairs from a synthetic C/Make source archive.

Use trusted local prepare_linux_tools.py --tools and a fresh --output.
Uses Linux bubblewrap, GNU tar and Make. No Git checkout of the fixture,
link, execution, signal operation or imported-runtime qualification.
"""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import sys
import tarfile

SPEC = importlib.util.spec_from_file_location("jump", Path(__file__).with_name("probe_glibc_jumps.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)
p, linux = jump.p, jump.p.linux
pin, read, checked, require, expect = jump.pin, jump.read, jump.checked, jump.require, jump.expect
TYPES = ("char", "short", "int", "long")
ABI = {"aarch64": [], "riscv64": ["-march=rv64gc", "-mabi=lp64d"], "x86_64": ["-fcf-protection=full"]}
SOURCE = "".join(
    f'__thread unsigned {ty} slot{i} __attribute__((tls_model("initial-exec")));\n'
    f'extern __thread unsigned {ty} hidden{i} __attribute__((alias("slot{i}"),visibility("hidden"),tls_model("initial-exec")));\n'
    for i, ty in enumerate(TYPES)).encode()
MAKE = b"""all: $(BUILDDIR)/tls.o
$(BUILDDIR)/tls.o: $(SOURCE)/tls.c
\t$(CC) $(CFLAGS) -c $< -o $@
"""
INVENTORY = b"""import hashlib,json,pathlib,sys
build=pathlib.Path(sys.argv[1])
obj=build/"tls.o"
data=obj.read_bytes()
unit=dict(id="tls",kind="clang",source="tls.c",role="runtime",build_step="build")
artifact=dict(path=str(obj),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
(build/"unit-inventory.json").write_text(json.dumps(dict(schema="ocore-runtime-unit-inventory-v1",
    complete=True,units=[unit],non_lowering_units=[],runtime_outputs=[artifact])))
"""


def package(directory):
    archive = directory / "packages/tls.tar"
    archive.parent.mkdir()
    entries = []
    with tarfile.open(archive, "x", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in [("Makefile", MAKE), ("inventory.py", INVENTORY), ("tls.c", SOURCE)]:
            info = tarfile.TarInfo("pkg/" + name)
            info.size, info.mode, info.mtime = len(data), 0o644, 123
            tar.addfile(info, io.BytesIO(data))
            entries.append(dict(path=name, kind="file", mode=info.mode, bytes=len(data),
                                sha256=hashlib.sha256(data).hexdigest()))
    logical = dict(schema="ocore-original-archive-logical-source-tree-v1", entries=entries)
    identity = hashlib.sha256(json.dumps(logical, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    record = pin(archive)
    descriptor = dict(record, file=archive.name)
    del descriptor["path"]
    return record, dict(kind="original-archive-v1", name="synthetic-tls-alias", version="1",
                        url="local:synthetic-tls-alias", archive=descriptor, extractor=pin("/usr/bin/tar"),
                        extraction=dict(profile="gnu-tar-strip-v1", strip_components=1),
                        expected_tree_sha256=identity, source_date_epoch=123, authentication=dict(mode="caller-pinned"))


def inventory(inv, module, arch, reproduction):
    """Require eight distinct named ELF entries over four actual storage owners."""
    expect(inv, undefined_symbols=[], owned_code_blocks=None, section_groups=[], generated_floating_helper_requirements=[],
           initializer_checks=dict(globals=4, bytes=15, absolute_relocations=0, relative32_initializers=0,
                                   resolved_relative32_initializers=0, relocation_records=0, scope="source_defined_globals"))
    expect(module, functions=[], comdats=[], initial_exec_tls_aliases=[f"hidden{i}" for i in range(4)])
    expect(module["target"], pointer_bits=64, little_endian=True, triple=arch + "-unknown-linux-gnu",
           tls_profile=jump.TLS.replace("-", "_"), atomic_profile=None, strict_fp_profile="integer_only_v1",
           abi="lp64d" if arch == "riscv64" else None)
    if arch == "x86_64":
        branch = inv["x86_branch_protection"]
        expect(branch, feature_and_bits=3, functions=[], object_reproduction_required=True,
               provider_closure_complete=False, hardware_execution_qualified=False,
               shadow_stack_execution_qualified=False, assembly_sha256=reproduction["assembly_sha256"],
               module_sha256=reproduction["assembly_map"]["module_sha256"])
    else:
        require("x86_branch_protection" not in inv, "unexpected x86 branch protection")
    require(len(module["globals"]) == 4, "wrong number of owners")
    tls = inv["thread_local_storage"]
    expect(tls, initial_exec_aliases=module["aliases"])
    expect(tls, addresses=[], profile=jump.TLS.replace("-", "_"),
           provider_closure_complete=False, tls_platform_execution_qualified=False)
    rows = {r["name"]: r for r in inv["definitions"]}
    require(len(tls["initial_exec_aliases"]) == len(tls["storage"]) == 4
            and len(rows) == len(inv["definitions"]) == 8, "wrong TLS alias, storage or definition count")
    section = tls["storage"][0]["section"]
    require(type(section) is int and section > 0, "missing TLS section")
    for i, offset in enumerate((0, 2, 4, 8)):
        owner, alias = f"slot{i}", f"hidden{i}"
        ty = module["globals"][i]["ty"]
        require(type(ty) is int and 0 <= ty < len(module["types"]), "invalid TLS type index")
        expect(module["types"][ty], kind="int", bits=8 << i)
        expect(module["globals"][i], name=owner, linkage="external", visibility="default", constant=False,
               thread_local=True, tls_model="initial_exec", alignment=1 << i, comdat=None,
               initializer=dict(bytes=[0] * (1 << i), relocations=[]))
        expect(tls["storage"][i], section=section, offset=offset, bytes=1 << i, **{"global": owner})
        require(p.exact(tls["initial_exec_aliases"][i]) == p.exact(
            dict(name=alias, ty=ty, aliasee=owner, linkage="external", visibility="hidden")), "unexpected TLS alias")
        for name, visibility in ((owner, 0), (alias, 2)):
            expect(rows[name], kind=6, bytes=1 << i, binding=1, visibility=visibility, comdat=None)
    if arch == "aarch64":
        expect(tls, local_mapping_symbols=[dict(name="$d", section=section, offset=0, bytes=0,
                                               kind=6, binding=0, visibility=0)])
    else:
        require("local_mapping_symbols" not in tls, "unexpected TLS mapping symbol")


def lane(row, directory, config, spec, reader):
    tools = config["tools"]
    arch = linux.ROUTES[spec["id"]][1]
    flags = ["--target=" + arch + "-unknown-linux-gnu", "-O2", "-fPIC", "-fno-common"]
    flags += ABI[arch]
    row["archive"], source = package(directory)
    recipe = directory / "recipe.json"
    recipe.write_text(json.dumps(dict(
        schema="ocore-runtime-recipe-v1", name="synthetic-tls-alias-" + arch, source=source,
        toolchain=dict(llvm_version="22.1.6"),
        commands=[dict(name="build", argv=["make", "--no-print-directory", "-f", "{source}/Makefile",
                                          "SOURCE={source}", "BUILDDIR={build}", "CC={cc}",
                                          "CFLAGS=" + " ".join(flags), "all"]),
                  dict(name="inventory", argv=[sys.executable, "{source}/inventory.py", "{build}"])],
        coverage=dict(require_full_unit_inventory=True, audit_roots=["{build}"], required_outputs=["tls.o"],
                      required_units=[dict(id="tls", kind="clang", source="tls.c", role="runtime")]))))
    row["recipe"] = pin(recipe)
    product = directory / "product"
    args = [checked(tools["olangc"]), recipe, "--native-runtime", "--native-runtime-source", directory / "packages"]
    for option, tool in spec["frontend_tools"].items():
        args += [option, checked(tools[tool])]
    lib = tools["llvm_library"]
    args += ["--tls-profile", jump.TLS, "--llvm-library", checked(lib), "--llvm-sha256", lib["sha256"],
             "--native-runtime-jobs", "1", "--native-isa", spec["target"], "--native-runtime-output", "obj", "-o", product]
    runner = p.imp.Replay(row, directory, config, None)
    command = runner.command(jump.compile_command(directory, args), directory, "compile")
    row["driver"] = pin(product / "source-recipe.json")
    if (product / "lowered/coverage.json").exists():
        row["coverage"] = pin(product / "lowered/coverage.json")
    if command["status"]:
        coverage = read(row["coverage"]) if "coverage" in row else {}
        reasons = [unit["failure"] for unit in coverage.get("units", []) if unit.get("failure")]
        raise ValueError(f"olangc exit {command['status']}: " + ("; ".join(reasons) or "see compile.stderr"))
    expect(read(row["driver"]), stage="complete", success=True, capture_complete=True, lowering_complete=True,
           requested_target=spec["target"], lowering_receipt=row["coverage"], recipe=row["recipe"],
           source_origin_kind=source["kind"], runtime_complete=False, native_execution_qualified=False,
           link_performed=False, artifact_complete=False)
    coverage = read(row["coverage"])
    expect(coverage, captured_unit_count=1, capture_complete=True, unit_lowering_complete=True,
           required_lowering_unit_count=1, lowered_unit_count=1, runtime_complete=False, native_execution_qualified=False)
    unit, = coverage["units"]
    folder = product / "lowered/unit-000000"
    obj, module = pin(folder / "module.o"), pin(folder / "module.native-ir.json")
    expect(unit, required_for_lowering=True, verified=True, lowered=True, object=obj)
    expect(unit["independent_object_reproduction"], status=0, exact_byte_identity=True, module_sha256=module["sha256"],
           supplied_object_sha256=obj["sha256"], reproduced_object_sha256=obj["sha256"],
           input_files_match_verified_bytes=True, native_execution_qualified=False)
    action = unit["source_action_contract"]
    consumed = pin(folder / "original-input.ll")
    expect(action, compiler=tools["ocorec"], consumed_llvm=consumed, imported_mir=module, emitted_object=obj,
           final_byte_identity_stable=True, object_inventory=unit["object_inventory"])
    src, ref = product / "capture/source-origin/source/tls.c", product / "build/tls.o"
    expect(action["original_unit"], source=pin(src))
    require(src.read_bytes() == SOURCE and checked(action["original_llvm"]).read_bytes() == checked(consumed).read_bytes(),
            "crossed original C or LLVM bytes")
    original = action["original_action"]
    expect(original, argv=flags + ["-c", str(src), "-o", str(ref)], exit_code=0)
    expect(original["frontend"], llvm_version="22.1.6", **tools[spec["frontend_tools"]["--native-runtime-cc"]])
    output, = original["outputs"]
    expect(output, **pin(ref))
    inventory(unit["object_inventory"], read(module), arch, unit["independent_object_reproduction"])
    dest = directory / "admit"
    dest.mkdir()
    proof = row["admit"] = dict(commands=[], claimed_module=module, clang=dict(original_llvm=consumed),
                               metadata=pin(folder / "llvm-metadata-diagnostics.json"))
    runner = p.imp.Replay(proof, dest, config, reader)
    target = p.provider_target(spec, None)
    target.update(import_profiles={"--tls-profile": jump.TLS})
    target["native_target"]["tls_profile"] = jump.TLS.replace("-", "_")
    result = proof["readmission"] = p.check.Runner.readmit_unit(runner, proof["clang"], module, target, dest)
    expect(result, status="GREEN", complete_olangc_artifact=False, **p.provider_proof(runner, target))
    require(checked(result["fresh_owned_diagnostic_object"]).read_bytes() == checked(obj).read_bytes(),
            "freshly readmitted object differs")
    row.update(status="OBSERVED", original=pin(ref), owned=obj, tls=unit["object_inventory"]["thread_local_storage"])


def targets(catalog, registry, profile):
    linux.isa.validate_catalog(catalog)
    expected = {(isa, arch, arch + "-unknown-none") for isa, arch, _ in linux.ROUTES.values()}
    actual = {(r["id"], r["architecture"], r["target"]) for r in catalog["targets"]}
    specs = {s["id"]: s for s in profile["targets"]}
    require({arch for _, arch, _ in expected} == ABI.keys()
            and not linux.isa.catalog_differences(linux.isa.registry_catalog(registry), catalog)
            and actual == expected and specs.keys() == linux.ROUTES.keys() and len(specs) == len(profile["targets"])
            and all(specs[k]["target"] == arch + "-unknown-none" for k, (_, arch, _) in linux.ROUTES.items()),
            "uncovered or inconsistent compiler backend")
    return specs


def recheck_proof(proof, action):
    fresh = proof["readmission"]
    expect(fresh, original_inputs=[action["consumed_llvm"]], claimed_module=proof["claimed_module"])
    expect(action, imported_mir=proof["claimed_module"], consumed_llvm=proof["clang"]["original_llvm"])
    diagnostic = fresh["metadata_diagnostics"]
    expect(diagnostic, bytes=proof["metadata"]["bytes"], sha256=proof["metadata"]["sha256"])
    checked({key: diagnostic[key] for key in ("path", "sha256", "bytes")})
    for item in (action["capture"]["report"], action["capture"]["inventory"]["file"],
                 action["original_unit"]["source"], action["original_llvm"], action["consumed_llvm"],
                 action["verification"], proof["metadata"], proof["claimed_module"]):
        checked(item)
    for key in ("module", "verification", "claimed_verification", "original_ir_readmission",
                "metadata_diagnostic_receipt", "source_inventory", "preservation", "fresh_owned_diagnostic_object"):
        checked(fresh[key])


def run(report, root):
    require(re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(root)), "use a simple output path for GNU Make")
    config = read(report["tools"])
    expect(config, schema="ocore-original-runtime-toolchain-v1")
    tools = config["tools"]
    profile = read(report["profile"])
    registry = checked(report["registry"]).read_text()
    names = {"olangc", "ocorec", "llvm_library", "inventory_helper"}
    names.update(*(s["frontend_tools"].values() for s in profile["targets"]))
    for key in sorted(names):
        checked(tools[key])
    helper = checked(tools["inventory_helper"])
    require(helper.read_bytes() == (linux.linux.ROOT / "tests/ocore_llvm_source_inventory.py").read_bytes(),
            "wrong independent source inventory helper")
    reader = p.imp.load(helper)
    runner = p.imp.Replay(report, root, config, None)
    command = runner.command([checked(tools["ocorec"]), "--list-targets"], root, "targets")
    expect(command, status=0)
    specs = targets(read(command["stdout"]), registry, profile)
    for key, spec in specs.items():
        row = report["lanes"][key] = dict(commands=[], status="FAILED")
        try:
            directory = root / key
            directory.mkdir(mode=0o700)
            lane(row, directory, config, spec, reader)
        except Exception as error:
            report["failures"].append(f"{key}: {error}")
    for row in report["lanes"].values():
        for name in ("archive", "recipe", "driver", "coverage", "original", "owned"):
            if name in row:
                checked(row[name])
        if row["status"] == "OBSERVED":
            unit, = read(row["coverage"])["units"]
            recheck_proof(row["admit"], unit["source_action_contract"])
        p.gcc.recheck_logs(row["commands"] + row.get("admit", {}).get("commands", []))
    p.gcc.recheck_logs(report["commands"])
    for key in sorted(names):
        checked(tools[key])
    for item in (report["tools"], report["registry"], report["profile"], *report["helpers"]):
        checked(item)
    require(len(specs) == len(report["lanes"]) > 0, "incomplete source replay")
    if not report["failures"]:
        report["status"] = "OBSERVED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--tools", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    root = args.output.resolve(strict=True)
    report = dict(schema="ostadix.tls-alias-source-control/v1", status="FAILED", commands=[], lanes={}, failures=[],
                  synthetic_source=True, native_execution_qualified=False, runtime_complete=False,
                  provider_closure_complete=False, signal_handling_tested=False)
    try:
        report.update(tools=pin(args.tools.resolve()), registry=pin(linux.REGISTRY),
                      profile=pin(linux.hosted.ACCEPTANCE / "chibicc.profile.json"),
                      helpers=[pin(path) for path in (__file__, jump.__file__, p.__file__, p.imp.__file__, p.check.__file__,
                                                     linux.__file__, linux.isa.__file__, sys.executable,
                                                     "/usr/bin/tar", "/usr/bin/bwrap", "/usr/bin/make")])
        run(report, root)
    except Exception as error:
        report["failures"].append(str(error))
    (root / "storage.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], failures=report["failures"],
                          lanes={k: row["status"] for k, row in report["lanes"].items()})))
    return int(report["status"] != "OBSERVED")


if __name__ == "__main__":
    sys.exit(main())
