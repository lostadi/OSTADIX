"""Compare GNU RV64 jump units in the trusted hosted Lua experiment.

Compare original assembly with optional selected save and restore objects.
An observer stands in for pthread cleanup. No native or provider admission.
"""
import importlib.util
import itertools
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("roundtrip", HERE.parent / "c-compiler/rv64_jmp_roundtrip.py")
trip = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trip)
shared, require, checked = trip.shared, trip.require, trip.checked
LANE = trip.LANE
ORIGINS = ("gcc", "clang", "owned")
ROUTES = ("reference", "ldo_only", "diagnostic")
PROVIDERS = ("setjmp", "__longjmp", "sigjmp", "longjmp", "jmp-unwind", "observer")
SYMBOLS = ("_setjmp", "__longjmp", "__sigjmp_save", "_longjmp", "_longjmp_unwind", "__GI___pthread_cleanup_upto")


def same_sdk(asm, c, lua):
    for other in (c, lua):
        require(other["clang_targets"][LANE] == asm["clang_targets"][LANE],
                "different RV64 target or sysroot")
        for tool in ("cc", "lld", "qemu_riscv64"):
            require(other["tools"][tool] == asm["tools"][tool], "different " + tool)
            checked(other["tools"][tool])
        require(checked(other["tools"]["sysroot_manifest"]).read_bytes()
                == checked(asm["tools"]["sysroot_manifest"]).read_bytes(), "different sysroot inventory")


def providers(assembly_path, c_path, lua, record):
    a = shared.recheck_assembly(assembly_path, reference_required=False)
    config = trip.asm.read(a["toolchain"])
    capture = trip.asm.read(trip.pin(c_path))
    same_sdk(config, trip.asm.read(capture["toolchain"]), lua)
    objects, inputs, compiler = trip.c_inputs(c_path, a, config)
    unwind, unit, tool = shared.c_inputs(c_path, a, config, name="jmp-unwind")
    require(tool == compiler, "crossed unwind compiler")
    inputs["jmp-unwind"] = dict(unwind, **{key: unit[key] for key in ("source", "consumed_llvm", "claimed_module")})
    objects["jmp-unwind"] = unwind
    record.update(compiler=compiler, units=inputs, tools=trip.helpers())
    return {origin: [inputs[symbol]["object"] for symbol in PROVIDERS[:2]] +
                    [objects[name][origin] for name in PROVIDERS[2:5]] for origin in ORIGINS}


def cleanup_trace(oracle, row):
    # Catches within each sample occur from innermost to outermost.
    # Derive their destination levels from the independent result oracle.
    require(len(oracle) == 160 * row.size, "wrong Lua observation count")
    markers = bytes(ord("0") + level for item in row.iter_unpack(oracle)
                    for level in reversed(range(8)) if item[-8 + level])
    require(len(markers) == 268, "wrong number of handler transfers")
    return markers


def wrong_destination(status, stdout, stderr, oracle, row):
    # At depth one the first oldest throw must bypass a live inner handler.
    # Depth zero contributes 20 records and 16 jumps. Depth one contributes
    # four normal returns and four nearest throws before the disputed jump.
    require(type(status) is int and status == 107 and stdout == oracle[:28 * row.size]
            and stderr == b"0" * 16 + b"1" * 4,
            "expected rejection at the first distinct rewind target")


def loader(trace, image, interp, version, fallback=None):
    """Check actual loader observations separately from deterministic output."""
    initializers = re.findall(r"^\s*\d+:\s+calling init: (.+)$", trace, re.M)
    require(initializers.count(interp) == 1, "wrong loader")
    libc, = [s for s in initializers if Path(s).name == "libc.so.6"]
    rows = re.findall(r"^\s*\d+:\s+binding file " + re.escape(str(image))
                      + r" \[0\] to (.+?) \[0\]: normal symbol \x60([^']+)'(?: \[([^]]+)\])?$", trace, re.M)
    require(any(dst == libc for dst, _, _ in rows), "missing program binding evidence")
    jumps = [(dst, sym, ver) for dst, sym, ver in rows if sym in SYMBOLS]
    require(jumps == ([(libc, fallback, version)] if fallback else []), "unexpected hosted jump resolution")
    return libc


def refused(status, stderr, path, symbol):
    require(status == 1 and not path.exists() and re.search(
        r"ld\.lld: error: undefined (?:hidden )?symbol: " + re.escape(symbol) + r"$", stderr, re.M),
        "unexpected omission result for " + symbol)


def substitutions(providers, save=None, restore=None):
    """Preserve all other inputs and their exact linker order."""
    require(len(providers) == len(PROVIDERS), "incomplete jump provider list")
    units = list(providers)
    for symbol, replacement in (("setjmp", save), ("__longjmp", restore)):
        if replacement is not None:
            units[PROVIDERS.index(symbol)] = replacement
    return units


def observe(h, result, out, asm_path, c_path, selection=None, digest=None,
            save_selection=None, save_digest=None):
    require((selection is None) == (digest is None), "incomplete restore selection")
    require((save_selection is None) == (save_digest is None), "incomplete save selection")
    if selection is not None or save_selection is not None:
        require(result["require_rewind"] is True and result["rewind_checked"] is True,
                "selection comparison requires verified handler rewind")
    require(result["schema"] == h.SCHEMA and result["require_resume_flow"] is True
            and result["resume_flow_checked"] is True and not result["failures"], "require all nested handler checks")
    links = h.helper("rv64_handler_links")
    folder = out / "rv64-jumps"
    folder.mkdir()
    report = h.read_json(result["report"])
    config = h.read_json(report["toolchain"])
    target = h.linux.check_catalog(report, h.read_json(report["profile"]))[LANE]
    machine, root, flags, prefix = h.runner(target, config)
    lane = result["lanes"][LANE]
    require(machine == 243 and prefix and str(root) == lane["target_root"], "wrong guest profile")
    cc = checked(config["tools"]["cc"])
    observer = HERE / "rv64_handler_observer.c"
    record = result["rv64_jumps"] = dict(schema="ostadix.rv64-lua-jumps/v1", status="FAILED",
        assembly=h.pin(asm_path), jumps=h.pin(c_path), runs={}, omissions={}, provider_qualified=False,
        cleanup_trace="ASCII destination levels in transfer order", live_handler_proved=False,
        unwind_qualified=False, control_closure_complete=False,
        helpers=[h.pin(f) for f in (__file__, links.__file__, links.PARSER, observer)],
        scope="GNU assembly and selected C units with inert pthread cleanup under QEMU user. No signal operations.")
    slots = providers(asm_path, c_path, config, record)
    env = dict(h.ENV, **config["environment"])

    def command(label, argv, environment=h.ENV, *, success=True):
        step = h.linux.command(result, folder, label, argv, folder, environment)
        require(not success or step["status"] == 0, f"{label} exited {step['status']}")
        return step

    stub = folder / "observer.o"
    command("compile", [cc, *flags[:-1], "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2",
                        "-fPIE", "-c", observer, "-o", stub], env)
    scope = folder / "scope"
    scope.write_text("{local: *;};\n")
    record.update(observer=h.pin(stub), version_script=h.pin(scope))
    oracle = h.expected()
    caller = result["frames"]["lanes"][LANE]
    origin, = caller["frame"]["save"]["argument_origins"]
    h.frames.fields(origin, kind="fixed_original_alloca", allocation_offset=8)
    h.frames.fields(caller["frame_evidence"]["buffer_layout"], bytes=344, alignment=8)
    markers = cleanup_trace(oracle, h.ROW)
    (folder / "expected-cleanup").write_bytes(markers)
    record["expected_cleanup"] = h.pin(folder / "expected-cleanup")
    require(h.frames.data(result["oracle"]) == oracle, "changed Lua oracle")
    for route in ROUTES:
        reference = lane["runs"][route]
        require(reference["match"] is True and h.frames.data(reference["stdout"]) == oracle,
                "missing or different hosted baseline")

    def trial(name, origin, route, omit=None, *, save=None, restore=None):
        binary = folder / name
        inputs = h.objects(lane["inputs"], route)
        require(omit is None or (restore is None and save is None), "incomplete selection comparison")
        providers = substitutions([*slots[origin], record["observer"]], save, restore)
        units = [checked(obj) for key, obj in zip(PROVIDERS, providers, strict=True)
                 if key != omit]
        command_line = [cc, *flags, "-pie", "-Wl,-z,text", "-Wl,--no-relax", "-Wl,--version-script=" + str(scope),
                        checked(lane["build"]["object"]), *inputs, *units, "-lm", "-ldl", "-o", binary]
        link = command(name + "-link", command_line, env, success=False)
        symbol = SYMBOLS[PROVIDERS.index(omit)] if omit else None
        if omit and symbol not in ("_setjmp", "_longjmp"):
            refused(link["status"], h.frames.data(link["stderr"]).decode(), binary, symbol)
            return dict(refused=symbol, diagnostic=link["stderr"])
        require(link["status"] == 0 and not h.frames.data(link["stderr"]), "unexpected link result for " + name)
        image = h.linux.hosted.executable(binary, machine, require_dyn=True)
        table = command(name + "-elf", [checked(result["readelf"]), "-W", "-s", "-r", binary])
        require(not h.frames.data(table["stderr"]), "unexpected readelf diagnostics")
        text = h.frames.data(table["stdout"]).decode()
        if omit:
            require(re.search(r"\bUND\s+" + symbol + "@" + re.escape(lane["version"]) + r"\b", text),
                    "missing expected hosted fallback")
            try:
                links.verify(binary, text, origin)
            except ValueError as error:
                evidence = dict(rejected=str(error), hosted=symbol)
            else:
                raise ValueError("omitted provider accepted as local")
        else:
            evidence = links.verify(binary, text, origin)
            require(evidence["lua_caller"] == ("reference" if route == "reference" else "diagnostic"),
                    "wrong Lua caller")
        run = command(name, [*prefix, binary])
        expected = b"" if symbol == "_longjmp" else markers
        require(h.frames.data(run["stdout"]) == oracle and h.frames.data(run["stderr"]) == expected,
                "wrong handler observations or cleanup path")
        debug = command(name + "-bindings", [*prefix, "-E", "LD_DEBUG=libs:bindings", binary])
        require(h.frames.data(debug["stdout"]) == oracle, "loader-traced output differs")
        guest = loader(h.frames.data(debug["stderr"]).decode(), binary, lane["interpreter"], lane["version"], symbol)
        require(h.providers.library(root, guest) == lane["libc"][0]["original"], "unexpected libc")
        observation = dict(image=image, calls=evidence, stdout=run["stdout"], cleanup=run["stderr"],
                           trace=debug["stderr"], records=160, cleanups=len(expected))
        if not omit:
            negative = command(name + "-nearest", [*prefix, binary, "--compare-nearest"], success=False)
            wrong_destination(negative["status"], h.frames.data(negative["stdout"]),
                              h.frames.data(negative["stderr"]), oracle, h.ROW)
            observation["wrong_destination"] = {k: negative[k] for k in ("status", "stdout", "stderr")}
        checked(image)
        return observation

    for origin, route in itertools.product(ORIGINS, ROUTES):
        name = origin + "_" + route
        record["runs"][name] = trial(name, origin, route)
    for key in PROVIDERS:
        record["omissions"][key] = trial("omit-" + key, "owned", "diagnostic", key)

    def compare(role, prefix, **selected):
        for origin, route in itertools.product(ORIGINS, ROUTES):
            name = origin + "_" + route
            run = trial(prefix + name, origin, route, **selected)
            original = record["runs"][name]
            require(all(h.frames.data(run[k]) == h.frames.data(original[k]) for k in ("stdout", "cleanup")),
                    f"selected {role} differs from original {name}")
            record[role]["runs"][name] = run

    if selection is not None:
        restore = h.helper("rv64_handler_restore").build(
            h, command, env, flags, config, record, folder, selection, digest)
        compare("restore", "selected_", restore=restore)
    if save_selection is not None:
        save = h.helper("rv64_handler_save").build(
            h, command, env, config, result["readelf"], record, folder, save_selection, save_digest)
        compare("save", "save_", save=save)
        if selection is not None:
            record["paired"] = dict(schema="ostadix.rv64-lua-selected-pair/v1", status="FAILED", runs={},
                save=save, restore=restore, live_handler_proved=False, control_closure_complete=False,
                unwind_qualified=False, native_execution_qualified=False, provider_qualified=False,
                scope="Both selected RV64 units with original C inputs, hosted libc and test cleanup.")
            compare("paired", "paired_", save=save, restore=restore)
    for role in ("restore", "save"):
        if role in record:
            chosen = record[role]
            for item in [chosen["object"], chosen["selection"], chosen["machine-unit"], chosen["rv64-" + role],
                         chosen["source"], *chosen["helpers"], chosen["original"]["report"],
                         chosen["original"]["replay"], chosen["original"]["artifact"]]:
                checked(item)
    if "save" in record:
        checked(record["save"]["assembler"])
    for item in [record["assembly"], record["jumps"], record["observer"], record["version_script"],
                 record["expected_cleanup"], result["observer"],
                 *record["helpers"], lane["build"]["object"], result["readelf"], *config["tools"].values(),
                 *(item for group in slots.values() for item in group)]:
        checked(item)
    for route in ROUTES:
        h.objects(lane["inputs"], route)
    h.linux.linux.verify_sysroot(config)
    for role in ("restore", "save", "paired"):
        if role in record:
            record[role]["status"] = "HOSTED_MATCH"
    record["status"] = "HOSTED_MATCH"
