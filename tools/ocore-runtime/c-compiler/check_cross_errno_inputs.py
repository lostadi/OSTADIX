"""Reconcile trusted four-action cross errno receipts before a diagnostic link."""

import importlib.util
from pathlib import Path
import shlex

spec = importlib.util.spec_from_file_location("check_errno", Path(__file__).with_name("check_glibc_errno.py"))
errno = importlib.util.module_from_spec(spec)
spec.loader.exec_module(errno)
trace, jump, p = errno.trace, errno.jump, errno.p
checked, read, pin, expect, require = trace.checked, trace.read, trace.pin, trace.expect, trace.require
NAMES = jump.inventory.WITH_ERRNO


def original(lane, base, target, prior, roots, selected):
    """Rebuild GCC input inventories from the Make output and original dependency files."""
    arch = target["native_target"]["triple"].split("-")[0]
    mirror = base / "configured"
    expect(lane, gcc_tools=jump.inputs.producers(arch, roots[2], prior, prior["compile"]["argv"]))
    require(len(lane["commands"]) == 4, "unexpected build command count")
    for row, folder, label in zip(lane["commands"][:3], ("csu", "setjmp", "signal"), ("errno", "jumps", "signal")):
        targets = [roots[1] / folder / (name + ".os") for name in NAMES if jump.inventory.folder(name) == folder]
        argv = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                "--bind", mirror, roots[1], "--unshare-net", "--chdir", roots[1], "--", "/usr/bin/make",
                "-r", "-C", roots[0] / folder, "objdir=" + str(roots[1]), *targets]
        jump.inputs.command(row, "make-" + label, base, argv, prior["commands"][-2]["environment"], 0)
    compile_row = lane["commands"][-1]
    expect(compile_row, status=1, exit_code=1, cwd=str(base),
           stdout=pin(base / "compile.stdout"), stderr=pin(base / "compile.stderr"))
    for name in NAMES:
        folder = jump.inventory.folder(name)
        label = "jumps" if name in jump.UNITS else "errno" if name == jump.ERRNO else "signal"
        target_file = roots[1] / folder / (name + ".os")
        log = pin(base / f"make-{label}.stdout")
        argv = p.one(shlex.split(line) for line in checked(log).read_text().splitlines() if f"-o {target_file} " in line)
        require(pin(argv[0]) == lane["gcc_tools"]["producer"], "changed GCC")
        gcc = jump.gcc_unit(roots, mirror, name, argv)
        expect(gcc, **selected[name]["gcc"])
        diagnostic = p.check.check_diagnostic_object(checked(gcc["object"]), target)
        expect(lane["gcc"][name], **gcc, diagnostic_object=diagnostic)


def unit_commands(item, gcc, folder, config, target):
    """Bind recorded command arguments and their outputs without running them."""
    tools = config["tools"]
    compiler, lib = tools["ocorec"]["path"], tools["llvm_library"]
    claimed = item["claimed_module"]["path"]
    fresh = folder / "fresh-original.native-ir.json"
    native = ["--input-kind", "native-ir"]
    triple = target["target"]
    operations = [
        ("verify-claimed", [compiler, claimed, *native, "--verify-native", "--receipt",
                            folder / "claimed-verification.json"]),
        ("canonicalize-claimed", [compiler, claimed, *native, "--emit", "mir", "--target", triple,
                                  "-o", folder / "claimed-canonical.native-ir.json"]),
        ("metadata-diagnostics-help", [compiler, "--help"]),
        ("import-original", [compiler, item["consumed_llvm"]["path"], "--input-kind", "llvm-ir", "--emit", "mir",
                             "--target", triple, "--llvm-library", lib["path"], "--llvm-sha256", lib["sha256"],
                             "-o", fresh, "--tls-profile", jump.TLS, "--llvm-metadata-diagnostics",
                             folder / "fresh-original.llvm-metadata-diagnostics.json"]),
        ("verify-fresh", [compiler, fresh, *native, "--verify-native", "--receipt", folder / "verification.json"]),
        ("emit-fresh", [compiler, fresh, *native, "--emit", "obj", "--target", triple, "-o", folder / "diagnostic.o"]),
    ]
    for key, obj in (("gcc", gcc["object"]), ("clang", item["reference_object"]), ("owned", item["object"])):
        operations.append(("symbols-" + key, [p.READELF, "-W", "-s", obj["path"]]))
    p.comparison.held_commands(item["commands"], folder, config, [(k, folder, args) for k, args in operations])
    obj = p.check.check_diagnostic_object(folder / "diagnostic.o", target)
    expect(item["readmission"], diagnostic_object_profile=obj)


def verify_replay(verifier, action, identities):
    unit, = action["units"]
    output, = action["outputs"]
    expect(verifier.native_source_output(action, output, identities), native_source_owned=True,
           llvm_replay_owned=True, llvm_replay_unit_ids=[unit["id"]])


def capture(lane, base, target, roots, package, selected, config):
    """Require the same upstream inputs and explicit Clang-only declaration placement."""
    product, mirror = base / "product", base / "configured"
    source, build = product / "capture/source-origin/source", product / "build"
    expect(lane, recipe=pin(base / "recipe.json"), capture=pin(product / "capture/report.json"),
           inventory=pin(build / "unit-inventory.json"), driver=pin(product / "source-recipe.json"),
           lowering=pin(product / "lowered/coverage.json"))
    recipe = read(lane["recipe"])
    expected = jump.recipe(lane, roots, base, target, config, package)
    # A trace checkout may differ from the original receipt's checkout.
    helper = recipe["source_inventory_helper"]
    require(checked(helper).read_bytes() == jump.HELPER.read_bytes(), "changed inventory helper")
    expected["source_inventory_helper"] = helper
    expected["commands"][-1]["argv"][2] = helper["path"]
    require(jump.exact(recipe) == jump.exact(expected), "changed cross errno recipe")
    journal, coverage = read(lane["capture"]), read(lane["lowering"])
    expect(read(lane["driver"]), recipe=lane["recipe"], capture_complete=True, worker_capture_complete=True,
           capture_report=lane["capture"], lowering_receipt=lane["lowering"], success=False, **jump.GATES)
    expect(journal, capture_complete=True, unit_inventory_complete=True, issues=[], runtime_complete=False)
    expect(journal["runtime_output_membership"], complete=True, issues=[])
    expect(journal["tools"]["clang"], **config["tools"]["cc"])
    require(jump.exact(jump.inventory.inventory(recipe, source, build, journal["invocations"]))
            == jump.exact(read(lane["inventory"])), "changed unit inventory")
    compiler = config["tools"]["ocorec"]
    expect(coverage, capture_report=lane["capture"]["path"], capture_sha256=lane["capture"]["sha256"],
           compiler=compiler["path"], compiler_sha256=compiler["sha256"], requested_target=target["target"],
           output_kind="obj", capture_complete=True, source_lowering_preflight_complete=True,
           captured_unit_count=len(NAMES), unit_lowering_complete=True, module_set_complete=False,
           symbol_closure_complete=False, tls_profile=jump.TLS.replace("-", "_"), **jump.GATES)
    require(len(journal["units"]) == len(coverage["units"]) == len(NAMES), "wrong unit count")
    # Never import code from a path provided by a saved receipt.
    local = p.linux.linux.ROOT / "scripts/ocore_runtime_capture.py"
    require(checked(config["tools"]["capture_verifier"]).read_bytes() == local.read_bytes(),
            "capture verifier differs from the local helper")
    verifier, identities = p.imp.load(local), {}
    for name, _, action, src in jump.inventory.journal(recipe, source, build, journal["invocations"]):
        verify_replay(verifier, action, identities)
        result = lane["units"][name]
        unit, = action["units"]
        expect(action, frontend=journal["tools"]["clang"], capture_worker=journal["capture_worker"]["artifact"])
        expect(result, id=unit["id"], status="UNIT_READMITTED", source=src,
               original_llvm=pin(product / "capture/units" / action["id"] / "unit-0.ll"))
        require(src["sha256"] == lane["gcc"][name]["inputs"][0]["sha256"]
                and jump.exact(unit) == jump.exact(p.one(u for u in journal["units"] if u["id"] == unit["id"])),
                "crossed original source unit")
        expect(unit["ir"], **result["original_llvm"])
        expect(result["original_llvm"], sha256=selected[name]["llvm_sha256"])
        deps = jump.original_dependencies(lane, base, action, unit, name)
        require(jump.digest_headers(deps, (source, mirror, *roots[2:])) == selected[name]["headers_sha256"],
                "changed Clang inputs")
        row = p.one(u for u in coverage["units"] if u["id"] == unit["id"])
        expect(row["source_action_contract"], original_action=action, original_unit=unit,
               compiler=compiler, final_byte_identity_stable=True, runtime_qualified=False, final_link_qualified=False)
        expect(row["independent_object_reproduction"], exact_byte_identity=True, input_files_match_verified_bytes=True)
        unit_commands(result, lane["gcc"][name], base / ("readmit-" + name), config, target)
    arch = p.linux.ROUTES[target["id"]][1]
    modules = {name: read(lane["units"][name]["claimed_module"]) for name in jump.inventory.GROUP}
    expect(lane, signal_resolution=jump.signal_resolution(coverage, lane["units"], arch=arch),
           signal_calls=jump.signal_edges(modules, arch=arch), remaining_issues=coverage["issues"])


def held(source, tools, directory):
    trace.require_profile(source, "ostadix.glibc-jump-cross-errno-probe/v1")
    expect(source, status="BLOCKED", toolchain=tools, selected_units_readmitted=True,
           tls_profile=jump.TLS, failures=[], **jump.LIMITS)
    require(set(source["lanes"]) == set(p.linux.ROUTES) and
            {a: m for _, a, m in p.linux.ROUTES.values()} == trace.ROUTES, "unexpected target matrix")
    require({k for k in source if k.endswith("_manifest")} == {"signal_manifest", "errno_manifest", "early_manifest"},
            "changed jump profile")
    catalog, = source["commands"]
    expect(catalog, stdout=pin(directory / "targets.stdout"), cwd=str(directory), status=0, exit_code=0)
    current = p.linux.isa.registry_catalog(checked(source["source_registry"]).read_text())
    observed = read(catalog["stdout"])
    p.linux.isa.validate_catalog(observed)
    require(not p.linux.isa.catalog_differences(current, observed)
            and current == p.linux.isa.registry_catalog(p.linux.REGISTRY.read_text()), "changed ISA inventory")
    for field, local in (("manifest", jump.MANIFEST), ("signal_manifest", jump.SIGNAL_MANIFEST),
                         ("errno_manifest", jump.ERRNO_MANIFEST), ("early_manifest", jump.EARLY_MANIFEST)):
        require(checked(source[field]).read_bytes() == local.read_bytes(), "changed " + field)
    main = read(source["manifest"])
    manifests = main["targets"]
    for name, field in ((jump.SIGNAL, "signal_manifest"), (jump.ERRNO, "errno_manifest")):
        for key, selected in read(source[field])["targets"].items():
            manifests[key][name] = selected
    early, config = read(source["early_manifest"]), read(tools)
    rebuild = read(source["provider"])["objects"]
    prior = read(rebuild)["lanes"]
    for key, lane in source["lanes"].items():
        base, arch = directory / key, p.linux.ROUTES[key][1]
        host = key == errno.KEY
        expect(lane, status="SELECTED_UNITS_READMITTED")
        require(set(lane["units"]) == set(lane["gcc"]) == set(NAMES), "incomplete four-action capture")
        native = dict(pointer_bits=64, little_endian=True, triple=arch + "-unknown-linux-gnu",
                      abi="lp64d" if arch == "riscv64" else None)
        target = dict(id=key, target=arch + "-unknown-none", native_target=native)
        old = prior[key]["compile"]
        roots = (Path(old["cwd"]).parent, Path(old["object"]["path"]).parents[1],
                 Path("/usr/lib/gcc") if host else checked(rebuild).parent / "packages" / arch,
                 Path("/usr") if host else Path(config["clang_targets"][key]["sysroot"]))
        if host:
            require("early_manifest" not in lane and "early_declaration" not in lane, "changed host inputs")
        else:
            for name, fields in early["targets"][key].items():
                manifests[key][name].update(fields)
            data, inputs = jump.early_strtod(roots[0], early)
            _, captured = jump.early_strtod(base / "product/capture/source-origin/source", early)
            path = base / "declarations/hidden.h"
            require(path.read_bytes() == data, "changed declaration bytes")
            expect(lane, early_manifest=source["early_manifest"],
                   early_declaration=dict(inputs=inputs, captured_inputs=captured, generated=pin(path),
                                          actions=[jump.ERRNO, jump.SIGNAL]))
        original(lane, base, target, prior[key], roots, manifests[key])
        package = main["packages"]["host" if host else "cross"]
        capture(lane, base, target, roots, package, manifests[key], config)
    return manifests


def paired(lane, root, arch, selected, runner):
    require(p.linux.ROUTES[root.name][1] == arch, "wrong target lane")
    return trace.paired(lane, root, arch, selected, runner, with_cross_errno=True)
