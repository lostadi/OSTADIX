"""Compare GNU RV64 jump units in the trusted hosted Lua experiment.

These links use original assembly and a test observer in place of pthread
cleanup. They cannot admit a provider or runtime or qualify native RV64.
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
    # Count catches including rethrows independently of the guest marker.
    require(len(oracle) == 160 * row.size, "wrong Lua observation count")
    count = sum(bool(status) for item in row.iter_unpack(oracle) for status in item[-8:])
    require(count == 268, "wrong number of handler transfers")
    return b"U" * count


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


def observe(h, result, out, asm_path, c_path, selection=None, digest=None):
    require((selection is None) == (digest is None), "incomplete restore selection")
    if selection is not None:
        require(result["require_rewind"] is True and result["rewind_checked"] is True,
                "restore comparison requires verified handler rewind")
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
    markers = cleanup_trace(oracle, h.ROW)
    require(h.frames.data(result["oracle"]) == oracle, "changed Lua oracle")
    for route in ROUTES:
        reference = lane["runs"][route]
        require(reference["match"] is True and h.frames.data(reference["stdout"]) == oracle,
                "missing or different hosted baseline")

    def trial(name, origin, route, omit=None, restore=None):
        binary = folder / name
        inputs = h.objects(lane["inputs"], route)
        providers = [*slots[origin], record["observer"]]
        if restore is not None:
            require(omit is None and PROVIDERS[1] == "__longjmp", "expected a complete restore comparison")
            providers[1] = restore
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
        checked(image)
        return dict(image=image, calls=evidence, stdout=run["stdout"], cleanup=run["stderr"],
                    trace=debug["stderr"], records=160, cleanups=len(expected))

    for origin, route in itertools.product(ORIGINS, ROUTES):
        name = origin + "_" + route
        record["runs"][name] = trial(name, origin, route)
    for key in PROVIDERS:
        record["omissions"][key] = trial("omit-" + key, "owned", "diagnostic", key)
    if selection is not None:
        selected = h.helper("rv64_handler_restore").build(
            h, command, env, flags, config, record, folder, selection, digest)
        restore = record["restore"]
        for origin, route in itertools.product(ORIGINS, ROUTES):
            name = origin + "_" + route
            run = trial("selected_" + name, origin, route, restore=selected)
            original = record["runs"][name]
            require(all(h.frames.data(run[k]) == h.frames.data(original[k]) for k in ("stdout", "cleanup")),
                    "selected restore differs from original " + name)
            restore["runs"][name] = run
        for item in [selected, restore["selection"], restore["machine-unit"], restore["rv64-restore"],
                     restore["source"], *restore["helpers"]]:
            checked(item)
    for item in [record["assembly"], record["jumps"], record["observer"], record["version_script"],
                 *record["helpers"], lane["build"]["object"], result["readelf"], *config["tools"].values(),
                 *(item for group in slots.values() for item in group)]:
        checked(item)
    for route in ROUTES:
        h.objects(lane["inputs"], route)
    h.linux.linux.verify_sysroot(config)
    if selection is not None:
        record["restore"]["status"] = "HOSTED_MATCH"
    record["status"] = "HOSTED_MATCH"
