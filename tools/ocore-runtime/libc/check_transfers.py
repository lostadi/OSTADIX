#!/usr/bin/env python3
"""Independent ABI dataflow checks for the six pinned musl jump transfer streams.

Supply a trusted compare_jumps.py comparison, the Rust example's JSON and a new
output directory. No command from either input is executed. This checks explicit
dataflow against a bounded ABI oracle, without qualifying assembly lowering,
execution, unwinding or native provider ownership. Use --with-origins to
require v2 inventories, including replay of both RV64 CPP token maps.
"""
import argparse
import copy
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import re
import sys


REVISION = "0784374d561435f7c787a555aeab8ede699ed298"
LANES = {
    "x86_64-sysv": ("x86_64", "x86_64", "sysv_amd64", [
        "7b74b13ad4bdacf019ff72dc55486119b6d8caa5ba1417f88d73d2b583223425",
        "c505c42f1a48b1150f9b8ef5f8f13b224c65ee1a7c0765354dbdf66d9eb177e6"]),
    "aarch64-aapcs64": ("aarch64", "aarch64", "aapcs64", [
        "0c06b1b8653aa93217c00b6cd13f987b3eb8630fad1a72bd1554c2641c799389",
        "2333947c6aae6df011b6f1d6d92e29c0a38c5f4982cd67cfc929c160dcdda63f"]),
    "riscv64-lp64d": ("riscv64", "rv64gc", "riscv_lp64d", [
        "0d6afb1040742c02e01c5c122f0c20d083faf447ee0c75be939c93e6c96d5a66",
        "6a1caa8ac715acf78677ac7ffcb9869198f2f0ebe8317fc0b9b22b07ff58b195"]),
}
CONFIGURED_RV64 = {
    "setjmp": "3773c9e6bef8f0bd9dd0a67a3bdf16969a5137a301bc1f4c6190e3eb60ab836b",
    "longjmp": "128ed30eaa85edc81087e7dba2a11f2a1e5d9bc5aa64c38eca693a9630299e53",
}
STEMS = ("setjmp", "longjmp")
STATUSES = {"original": 0, "wrong-register": 78, "wrong-stack": 79, "wrong-value": 24}
SAMPLES = [0, 1, 2, -1, -9, -2147483648, 2147483647, 0x12345678, -0x456789a]
MASK = (1 << 64) - 1


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def encode(obj, sort=False):
    return json.dumps(obj, ensure_ascii=False, sort_keys=sort, separators=(",", ":"), allow_nan=False).encode()


def exact(actual, expected, label):
    require(encode(actual, True) == encode(expected, True), label)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def checked(pin, path=None):
    path = Path(path or pin["path"])
    require(path.resolve(strict=True) == path, "expected canonical file")
    raw = path.read_bytes()
    exact(pin, dict(path=str(path), **identity(raw)), "changed pin " + str(path))
    return raw


def records(raw):
    # These six inputs have at most one directive, label or instruction per
    # line and no quoted comments. Check every configured span independently.
    rows = []
    for line in re.finditer(rb"[^\n]+", raw):
        text = re.split(rb"/\*|//", line[0], maxsplit=1)[0].strip()
        if text:
            start = line.start() + line[0].index(text)
            span = dict(start=start, end=start + len(text))
            kind = "symbol" if text.startswith(b".") else "label" if text.endswith(b":") else "instruction"
            rows.append(dict(id=len(rows), kind=kind, span=span, origins=[dict(file=1, span=span)]))
    return rows


def validate_catalog(catalog):
    wanted = []
    for arch, target, _, _ in LANES.values():
        triple = arch + "-unknown-none"
        aliases = [triple, triple + "-elf"]
        if arch == "riscv64":
            aliases.append("riscv64gc-unknown-none-elf")
        wanted.append(dict(id=target, architecture=arch, target=triple, assembler_triple=aliases[1], aliases=aliases))
    exact(catalog, dict(schema="ocore-target-catalog-v1", scope="canonical-target-declarations-only", targets=wanted),
          "uncovered or mismatched target catalog")


def comparison_units(raw, root, maps=None):
    report = json.loads(raw, object_pairs_hook=unique)
    require(report["schema"] == "ostadix.musl-jump-callers/v1" and report["status"] == "CALLER_MATCH"
            and report["failures"] == [] and report["source"]["revision"] == REVISION
            and set(report["lanes"]) == set(LANES) and all(report[k] is False for k in (
                "provider_qualified", "provider_assembly_lowered", "runtime_accepted",
                "native_execution_qualified", "all_isa_identity_qualified", "unwind_qualified")),
            "wrong or qualified comparison")
    exact(report["pairs"], [dict(left=a, right=b, match=True) for a, b in itertools.combinations(LANES, 2)],
          "wrong pairwise comparison")
    config = checked(report["toolchain"])
    settings = json.loads(config, object_pairs_hook=unique)
    tools = settings["tools"]
    env = dict(PATH="/usr/bin:/bin", TZ="UTC", LC_ALL="C", GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    require(settings["schema"] == "ocore-original-runtime-toolchain-v1"
            and set(settings["environment"]) <= {"PATH", "LD_LIBRARY_PATH"}
            and all(type(x) is str for x in settings["environment"].values()), "unexpected toolchain or environment")
    build_env = dict(env, **settings["environment"])
    cc = tools["cc"]["path"]
    checked(tools["cc"])
    checked(report["git"])
    checked(tools["ocorec"])

    def command(base, tag, argv, environment, output=b""):
        stdout = base / (tag + ".stdout")
        row, = (r for r in report["commands"] if r["stdout"]["path"] == str(stdout))
        exact([row["cwd"], row["argv"], row["status"], row["expected"], row["environment"]],
              [str(base), argv, 0, 0, environment], "wrong " + tag + " command")
        data = checked(row["stdout"], stdout)
        require(checked(row["stderr"], base / (tag + ".stderr")) == b"", "unexpected " + tag + " diagnostic")
        if output is None:
            return data
        require(data == output, "wrong " + tag + " output")
        return identity(encode(row))

    targets = command(root, "targets", [tools["ocorec"]["path"], "--list-targets"], build_env, None)
    catalog = json.loads(targets, object_pairs_hook=unique)
    validate_catalog(catalog)
    empty = identity(b"")["sha256"]
    units = []
    for name, (arch, target, abi, shas) in LANES.items():
        lane = report["lanes"][name]
        flags = ["-march=rv64gc", "-mabi=lp64d"] if arch == "riscv64" else []
        triple = arch + "-unknown-linux-musl"
        exact(lane["profile"], dict(triple=triple, flags=flags), "wrong frontend target")
        require(lane["execution"] == ("native" if arch == "x86_64" else "qemu-user"), "wrong runner")
        exact(lane["runs"], {kind + "-" + test: dict(status=code, stdout=empty, stderr=empty)
                             for test, code in STATUSES.items() for kind in ("reference", "owned")},
              "wrong reference or control results")
        profile = dict(architecture="rv64" if flags else arch, abi=abi, address_bits=64, byte_order="little",
                       entry_stack_alignment=16, entry_stack_remainder=8 if arch == "x86_64" else 0,
                       features=["user_register_bits"], cfi="no_cfi_declared")
        for stem, sha in zip(STEMS, shas):
            asm = stem + ".s"
            src = stem + ".S" if flags else asm
            base = root / name
            original = checked(lane["original_sources"][stem],
                               Path(report["source"]["path"]) / "src/setjmp" / arch / src)
            require(identity(original)["sha256"] == sha and original == checked(lane["files"][src], base / src),
                    "wrong upstream source")
            configured = checked(lane["files"][asm], base / asm)
            checked(lane["files"][stem + ".o"], base / (stem + ".o"))
            prefix = [cc, "--target=" + triple, *flags]

            command(base, "source-" + stem,
                    [report["git"]["path"], "-C", report["source"]["path"], "cat-file", "blob",
                     f"{REVISION}:src/setjmp/{arch}/{src}"], env, original)

            if flags:
                command(base, "preprocess-" + stem, prefix + ["-E", "-P", src, "-o", asm], build_env)
                require(identity(configured)["sha256"] == CONFIGURED_RV64[stem], "changed RV64 preprocessing")
                lines = [s.split() for s in original.splitlines() if s.strip() and not s.startswith(b"#")]
                exact([b" ".join(s).decode() for s in lines],
                      [" ".join(s.split()) for s in configured.decode().splitlines() if s.strip()],
                      "wrong RV64 hard-float configuration")
            event = command(base, "assemble-" + stem, prefix + ["-c", asm, "-o", stem + ".o"], build_env)
            path = f"configured/{arch}/{asm}" if maps is None else f"src/setjmp/{arch}/{src}"
            rows = records(configured)
            if maps is not None and flags:
                # Bind the exact map bytes as well as the assembler event.
                data = checked(lane["files"][stem + ".origins.json"], base / (stem + ".origins.json"))
                exact(json.loads(data, object_pairs_hook=unique), maps[stem], "different origin map")
                physical = [r for r in records(original)
                            if original[r["span"]["start"]:r["span"]["end"]]
                            not in (b"#ifndef __riscv_float_abi_soft", b"#endif")]
                for row, source in zip(rows, physical, strict=True):
                    row["origins"] = source["origins"]
                exact(rows, maps[stem]["records"], "different original or configured record coverage")
                event = identity(encode([event, identity(data)]))
            witness = dict(format="ocore-machine-original-source-claim-v1", input_form="configured_assembly_text",
                           unit_id=path, files=[dict(id=1, logical_path=path, identity=identity(configured if maps is None else original))],
                           decoded_assembly=identity(configured), build_configuration=identity(config),
                           frontend_event=event)
            inventory = dict(format="ocore-selected-assembly-syntax-inventory-v1", profile=profile,
                             source=witness, records=rows)
            units.append(dict(lane=name, stem=stem, target=target, original=identity(original),
                              configured=identity(configured), inventory=inventory))
    return units, catalog


# Use distinct symbolic words, including the untouched FP bit patterns. SP
# and the buffer are disjoint symbolic bases. The value argument alone varies
# over bounded signed-int samples; no assumption of a fresh runtime context.
def oracle(target, restoring, n):
    effects = []
    pc = ("entry_pc", 0)
    sp = ("entry_sp", 0)

    def read(item, reg, value):
        effects.append((item, "read", reg, value))

    def write(item, reg, value):
        effects.append((item, "write", reg, value))

    def memory(item, offset, value):
        effects.append((item, "load" if restoring else "store", ("buffer", offset), value))

    def block(item, base, offset, registers):
        read(item, base, ("buffer", 0))
        words = [(r, pc if r in ("x30", "g1") else (r, 0)) for r in registers]
        for i, (reg, value) in enumerate(words):
            if not restoring:
                read(item, reg, value)
            memory(item, offset + 8 * i, value)
        if restoring:
            for reg, value in words:
                write(item, reg, value)

    if target == "x86_64":
        # XOR leaves AF undefined. Compare and add use the low 32 bits only.
        first = 6 if restoring else 19
        read(first, "eax", 0x92345678)
        read(first, "eax", 0x92345678)
        write(first, "eax", 0)
        for flag, value in zip(("CF", "OF", "AF", "SF", "ZF", "PF"), (0, 0, None, 0, 1, 1)):
            write(first, flag, value)
        if restoring:
            x = n & 0xffffffff
            for i, y in ((7, (x - 1) & 0xffffffff), (8, x or 1)):
                read(i, "esi", x)
                if i == 8:
                    read(i, "eax", 0)
                    read(i, "CF", int(x == 0))
                    write(i, "eax", y)
                flags = (int(i == 7 and x == 0), int(i == 7 and x % 16 == 0),
                         int(i == 7 and x == 1 << 31), y >> 31, int(y == 0), 1 - (y & 255).bit_count() % 2)
                for flag, value in zip(("CF", "AF", "OF", "SF", "ZF", "PF"), flags):
                    write(i, flag, value)
        else:
            # XOR is after the saves, before the final architectural pop.
            zeroing, effects = effects, []
        for i, reg in enumerate(("rbx", "rbp", "r12", "r13", "r14", "r15")):
            block(9 + i, "rdi", i * 8, [reg])
        post = ("entry_sp", 8)
        if restoring:
            read(15, "rdi", ("buffer", 0))
            memory(15, 48, post)
            effects.append((15, "sp", "rsp", post))
            read(16, "rdi", ("buffer", 0))
            memory(16, 56, pc)
            effects.append((16, "pc", "x86_jmp_memory", pc))
        else:
            read(15, "rsp", sp)
            write(15, "rdx", post)
            read(16, "rdi", ("buffer", 0))
            read(16, "rdx", post)
            memory(16, 48, post)
            read(17, "rsp", sp)
            effects.append((17, "load", sp, pc))
            write(17, "rdx", pc)
            read(18, "rdi", ("buffer", 0))
            read(18, "rdx", pc)
            memory(18, 56, pc)
            effects.extend(zeroing)
            read(20, "rsp", sp)
            effects.extend([(20, "load", sp, pc), (20, "sp", "rsp", post), (20, "pc", "x86_ret_after_pop", pc)])
    elif target == "aarch64":
        first = 6 if restoring else 9
        for i in range(6):
            block(first + i, "x0", 16 * i, [f"x{19 + 2 * i}", f"x{20 + 2 * i}"])
        # The ABI reserves +96. SP goes at +104, via x2, before D8-D15.
        if restoring:
            read(12, "x0", ("buffer", 0))
            memory(12, 104, sp)
            write(12, "x2", sp)
            read(13, "x2", sp)
            effects.append((13, "sp", "asp", sp))
        else:
            read(15, "asp", sp)
            write(15, "x2", sp)
            read(16, "x0", ("buffer", 0))
            read(16, "x2", sp)
            memory(16, 104, sp)
        for i in range(4):
            block(first + 8 + i, "x0", 112 + i * 16, [f"d{8 + 2 * i}", f"d{9 + 2 * i}"])
        if restoring:
            x = n & 0xffffffff
            nzcv = (x >> 31) * 8 + (x == 0) * 4 + 2
            read(18, "w1", x)
            write(18, "NZCV", nzcv)
            read(19, "w1", x)
            read(19, "NZCV", nzcv)
            write(19, "w0", x or 1)
            read(20, "x30", pc)
            effects.append((20, "pc", "a64_br", pc))
        else:
            write(21, "x0", 0)
            read(22, "x30", pc)
            effects.append((22, "pc", "a64_ret", pc))
    else:
        require(target == "rv64gc", "unsupported ABI")
        saved = [8, 9, *range(18, 28)]
        for i, register in enumerate(saved):
            block(9 + i, "g10", i * 8, [f"g{register}"])
        read(21, "g10", ("buffer", 0))
        if not restoring:
            read(21, "g2", sp)
        memory(21, 96, sp)
        if restoring:
            effects.append((21, "sp", "g2", sp))
        block(22, "g10", 104, ["g1"])
        for i, register in enumerate(saved):
            block(23 + i, "g10", 112 + i * 8, [f"f{register}"])
        if restoring:
            x = n & MASK   # LP64D receives a sign-extended C int.
            read(35, "g11", x)
            write(35, "g10", int(x == 0))
            read(36, "g10", int(x == 0))
            read(36, "g11", x)
            write(36, "g10", x or 1)
        else:
            write(35, "g10", 0)
        last = 37 if restoring else 36
        read(last, "g1", pc)
        effects.append((last, "pc", "rv_jalr", ("jalr_pc", 0)))
    return effects


FLAGS = dict(CF=0, PF=2, AF=4, ZF=6, SF=7, OF=11)


def view(reg):
    low, bits = 0, 64
    if reg in FLAGS:
        register = dict(bank="x86_flags")
        low, bits = FLAGS[reg], 1
    elif reg == "NZCV":
        register, bits = dict(bank="aarch64_nzcv"), 4
    elif reg == "asp":
        register = dict(bank="aarch64_sp")
    elif reg[0] in "re":
        register = dict(bank="x86_gpr", name="r" + reg[1:])
        bits = 32 if reg.startswith("e") else 64
    else:
        banks = dict(x="aarch64_gpr", w="aarch64_gpr", d="aarch64_vector", g="riscv_gpr", f="riscv_fpr")
        register = dict(bank=banks[reg[0]], index=int(reg[1:]))
        bits = 32 if reg.startswith("w") else 64
    return dict(register=register, low_bit=low, bits=bits)


def integer(value):
    require(type(value) is int, "expected integer")
    return value


def binary(kind, bits, a, b):
    if isinstance(a, tuple) or isinstance(b, tuple):
        require(bits == 64, "truncated symbolic word")
        if kind == "and" and a == ("entry_pc", 0) and b == MASK - 1:
            return ("jalr_pc", 0)
        if isinstance(b, tuple):
            a, b = b, a
        require(kind == "wrapping_add" and type(b) is int, "unsupported register arithmetic")
        return (a[0], (a[1] + b) & MASK)
    mask = (1 << bits) - 1
    if kind == "wrapping_add":
        return (a + b) & mask
    if kind == "wrapping_sub":
        return (a - b) & mask
    if kind == "and":
        return a & b
    if kind == "or":
        return a | b
    if kind == "xor":
        return a ^ b
    require(kind == "rotate_right_modulo_width", "unknown binary")
    shift = b % bits
    return ((a >> shift) | (a << (bits - shift))) & mask


def replay(unit, n):
    """Check effects in order, evaluating only local typed scalar expressions.

    Each read gets its expected value after all preceding ordered writes
    match. No values may flow between instructions except via these effects.
    """
    expected = oracle(unit["target"], unit["stem"] == "longjmp", n)
    values, sites, index = [], [], 0
    for state, event in enumerate(unit["ops"]):
        item, op, result = integer(event["source_item"]), event["operation"], event["result"]
        require(set(event) == {"source_item", "state_in", "state_out", "operation", "result"}
                and integer(event["state_in"]) == state and integer(event["state_out"]) == state + 1,
                "broken state order")
        require(index < len(expected) and expected[index][0] == item, "unbound or reordered source item")
        kind = op["op"]
        bits = None
        if result is not None:
            bits = integer(result["bits"])
            require(bits in (1, 4, 8, 16, 32, 64) and integer(result["id"]) == len(values)
                    and set(result) == {"id", "bits"}, "invalid SSA result")

        def operand(key, width):
            ref = integer(op[key])
            require(0 <= ref < len(values) and sites[ref] == item, "stale or undefined SSA input")
            size, value = values[ref]
            require(size == width, "wrong operand width")
            return value

        if kind == "constant":
            raw = op["little_endian"]
            require(bits and set(op) == {"op", "little_endian"} and len(raw) == (bits + 7) // 8
                    and all(0 <= integer(b) < 256 for b in raw), "invalid constant")
            out = int.from_bytes(bytes(raw), "little")
            require(out < 1 << bits, "nonzero unused bits")
        elif kind in ("binary", "compare"):
            require(bits and set(op) == {"op", "kind", "lhs", "rhs"}, "invalid arithmetic")
            if kind == "compare":
                require(bits == 1 and op["kind"] in ("equal", "unsigned_less"), "wrong comparison")
                width = values[integer(op["lhs"])][0]
                lhs, rhs = integer(operand("lhs", width)), integer(operand("rhs", width))
                out = int(lhs == rhs if op["kind"] == "equal" else lhs < rhs)
            else:
                out = binary(op["kind"], bits, operand("lhs", bits), operand("rhs", bits))
        elif kind == "cast":
            width = values[integer(op["value"])][0]
            how = op["kind"]
            require(bits and set(op) == {"op", "value", "kind"} and
                    (bits < width and how == "truncate" or bits > width and how in ("zero_extend", "sign_extend")),
                    "invalid scalar cast")
            out = integer(operand("value", width))
            if how == "sign_extend" and out >> (width - 1):
                out -= 1 << width
            out &= (1 << bits) - 1
        else:
            _, action, key, value = expected[index]
            index += 1
            fields = {}
            width = None
            if action in ("read", "write", "sp"):
                reg = view(key)
                fields["view"] = reg
                flag = key in FLAGS or key == "NZCV"
                if action == "read":
                    tag = "read_flags" if flag else "read_register"
                    width, out = reg["bits"], value
                elif value is None:
                    tag = "invalidate_register"
                else:
                    tag = "set_stack_pointer" if action == "sp" else "write_flags" if flag else "write_register"
                    if tag == "write_register":
                        fields["mode"] = ("zero_extend_storage" if key.startswith("d") or reg["bits"] == 32
                                          else "whole_storage")
                    require(operand("value", reg["bits"]) == value, f"wrong {key} value at item {item}")
                    fields["value"] = op["value"]
            elif action == "pc":
                tag = "transfer_pc"
                require(operand("value", 64) == value, "wrong continuation address")
                fields.update(mechanism=key, value=op["value"])
            else:
                tag = action
                require(operand("address", 64) == key, f"wrong {tag} address at item {item}")
                fields.update(address=op["address"], alignment=1)
                if action == "load":
                    width, out = 64, value
                else:
                    require(operand("value", 64) == value, f"wrong saved register at item {item}")
                    fields["value"] = op["value"]
            exact(op, dict(op=tag, **fields), f"wrong {action} effect at item {item}")
            require(bits == width, "wrong effect result width")
        if result is not None:
            values.append((bits, out))
            sites.append(item)
    require(index == len(expected), "missing effect or control transfer")
    return len(expected)


def validate_unit(unit, expected):
    exact({k: v for k, v in unit.items() if k != "ops"}, expected, "wrong input, ABI or source inventory")
    require(type(unit["ops"]) is list, "missing ordered operations")
    samples = SAMPLES if unit["stem"] == "longjmp" else [0]
    for n in samples:
        count = replay(unit, n)
    return dict(lane=unit["lane"], stem=unit["stem"], samples=samples, operations=len(unit["ops"]),
                effects=count, records=len(expected["inventory"]["records"]))


def validate_root(transfers, comparison, mapped=False):
    version = "v2" if mapped else "v1"
    exact({k: v for k, v in transfers.items() if k != "units"},
          dict(schema=f"ostadix.musl-jump-transfers/{version}", comparison=identity(comparison),
               cpp_origin_map=mapped, executable=False, provider_qualified=False, runtime_accepted=False),
          "wrong transfer scope or comparison")
    require(type(transfers["units"]) is list and len(transfers["units"]) == len(LANES) * 2, "wrong unit count")


def controls(transfers, comparison, expected, catalog, mapped=False):
    """Mutate successful transfer data in memory, keeping the baseline intact."""
    rejected = {}

    def deny(label, fn, args):
        try:
            fn(*args)
        except (ValueError, TypeError, KeyError, IndexError) as e:
            rejected[label] = f"{type(e).__name__}: {e}"
            return
        raise ValueError("accepted mutation " + label)

    extra = copy.deepcopy(catalog)
    extra["targets"].append(dict(extra["targets"][0], id="additional"))
    deny("uncovered target", validate_catalog, (extra,))
    deny("missing unit", validate_root, ({**transfers, "units": transfers["units"][:-1]}, comparison, mapped))
    deny("changed comparison", validate_root, (transfers, comparison + b"\n", mapped))
    deny("attempted qualification", validate_root, ({**transfers, "provider_qualified": True}, comparison, mapped))
    if mapped:
        deny("downgrade to v1", validate_root,
             ({**transfers, "schema": "ostadix.musl-jump-transfers/v1", "cpp_origin_map": False}, comparison, True))
    for unit, reference in zip(transfers["units"], expected):
        label = f'{unit["lane"]}/{unit["stem"]}/'
        ops = unit["ops"]

        def change(name, path, value):
            altered = copy.deepcopy(unit)
            node = altered
            for part in path[:-1]:
                node = node[part]
            node[path[-1]] = value
            deny(label + name, validate_unit, (altered, reference))

        def at(kind):
            return [i for i, e in enumerate(ops) if e["operation"]["op"] == kind]

        if mapped and unit["target"] == "rv64gc":
            change("configured as original", ["inventory", "source", "files", 0, "identity"], unit["configured"])
            rows = unit["inventory"]["records"]
            change("lost CPP provenance", ["inventory", "records", -1, "origins", 0, "span"], rows[-1]["span"])
            change("shifted CPP origin", ["inventory", "records", -1, "origins"], rows[-2]["origins"])
        change("wrong target", ["target"], "unknown")
        change("forged origin", ["inventory", "records", 0, "origins", 0, "span", "start"], -1)
        change("wrong command", ["inventory", "source", "frontend_event", "bytes"], 0)
        change("boolean ordinal", ["ops", 0, "state_in"], False)
        change("duplicate SSA", ["ops", 1, "result", "id"], 0)
        change("wrong instruction", ["ops", 0, "source_item"], 0)
        change("missing PC", ["ops"], ops[:-1])
        if unit["target"] == "aarch64":
            change("wrong PC source", ["ops", -2, "operation", "view", "register", "index"], 29)
        else:
            read = at("read_register")[-1]
            change("wrong PC producer", ["ops", -1, "operation", "value"], ops[read]["result"]["id"])
        change("wrong branch", ["ops", -1, "operation", "mechanism"], "ordinary")
        memory = at("store" if unit["stem"] == "setjmp" else "load")
        i, j = memory[:2]
        change("missing access", ["ops"], ops[:i] + ops[i + 1:])
        def offset(old, new):
            k = next(k for k in at("constant") if ops[k]["operation"]["little_endian"]
                     == list(old.to_bytes(8, "little")))
            change(f"changed offset {old}", ["ops", k, "operation", "little_endian"], list(new.to_bytes(8, "little")))

        offset(8, 16)
        stack = {"x86_64": 48, "aarch64": 104, "rv64gc": 96}[unit["target"]]
        offset(stack, stack - 8)  # AArch64's reserved slot must stay untouched.
        change("changed alignment", ["ops", i, "operation", "alignment"], 8)
        swapped = copy.deepcopy(ops)
        swapped[i]["operation"], swapped[j]["operation"] = swapped[j]["operation"], swapped[i]["operation"]
        change("swapped accesses", ["ops"], swapped)
        for i in at("set_stack_pointer"):
            change("wrong SP", ["ops", i, "operation", "value"], 0)
            change("ordinary SP write", ["ops", i, "operation", "op"], "write_register")
        if unit["stem"] == "longjmp":
            result = {"x86_64": "eax", "aarch64": "w0", "rv64gc": "g10"}[unit["target"]]
            i = next(i for i in reversed(at("write_register")) if ops[i]["operation"]["view"] == view(result))
            change("wrong result width", ["ops", i, "operation", "view", "bits"], 16)
            source = next(j for j in at("read_register") if ops[j]["source_item"] == ops[i]["source_item"])
            change("wrong result", ["ops", i, "operation", "value"], ops[source]["result"]["id"])
            if at("read_flags"):
                change("wrong flag", ["ops", at("read_flags")[0], "operation", "view", "low_bit"], 7)
        if unit["target"] != "x86_64":
            fp = next(i for i, e in enumerate(ops)
                      if e["operation"].get("view", {}).get("register", {}).get("bank")
                      in ("aarch64_vector", "riscv_fpr"))
            change("wrong FP slot", ["ops", fp, "operation", "view", "register", "index"], 13)
            if unit["stem"] == "longjmp":
                change("wrong FP write mode", ["ops", fp, "operation", "mode"], "preserve_other_bits")
        if unit["target"] == "rv64gc":
            change("missing JALR mask", ["ops", -2, "operation", "kind"], "or")
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison", type=Path, required=True)
    parser.add_argument("--transfers", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--with-origins", action="store_true", help="require v2 original-source inventories")
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    report = dict(schema="ostadix.musl-jump-dataflow-check/v1", status="FAILED", units=[], failures=[],
                  scope="Selected ABI dataflow and bounded integer samples only", cpp_origin_map=False,
                  provider_qualified=False, provider_assembly_lowered=False, runtime_accepted=False,
                  executable=False, unwind_qualified=False, native_execution_qualified=False,
                  all_isa_identity_qualified=False)
    try:
        comparison, raw = args.comparison.read_bytes(), args.transfers.read_bytes()
        report.update(comparison=identity(comparison), transfers=identity(raw),
                      validator=identity(Path(__file__).read_bytes()))
        transfers = json.loads(raw, object_pairs_hook=unique)
        validate_root(transfers, comparison, args.with_origins)
        maps = None
        if args.with_origins:
            # Import only the checker installed alongside this script. The
            # comparison may name producer files but never supplies code.
            path = Path(__file__).resolve().with_name("jump_origins.py")
            spec = importlib.util.spec_from_file_location("jump_origins", path)
            origins = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(origins)
            report["origin_validator"] = identity(path.read_bytes())
            maps = origins.verify_comparison(args.comparison)
            require(args.comparison.read_bytes() == comparison, "comparison changed during replay")
            report["origin_records"] = sum(len(m["records"]) for m in maps.values())
            report["origin_tokens"] = sum(len(m["tokens"]) for m in maps.values())
        expected, catalog = comparison_units(comparison, args.comparison.resolve().parent, maps)
        for unit, reference in zip(transfers["units"], expected):
            try:
                report["units"].append(validate_unit(unit, reference))
            except Exception as error:
                report["failures"].append(f'{reference["lane"]}/{reference["stem"]}: {type(error).__name__}: {error}')
        if not report["failures"]:
            report["rejections"] = controls(transfers, comparison, expected, catalog, args.with_origins)
            report["cpp_origin_map"] = args.with_origins
            report["status"] = "ABI_DATAFLOW_MATCH"
    except Exception as error:
        report["failures"].append(f"{type(error).__name__}: {error}")
    (args.output / "validation.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], failures=report["failures"],
                          units=len(report["units"]), rejections=len(report.get("rejections", {})))))
    return int(report["status"] != "ABI_DATAFLOW_MATCH")


if __name__ == "__main__":
    sys.exit(main())
