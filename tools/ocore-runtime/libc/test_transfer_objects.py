#!/usr/bin/env python3
"""Opt-in integration controls for olangc's paired musl transfer objects.

Use a trusted local toolchain and a pinned musl checkout. Only trusted
host tools run. No generated object is linked or executed. All changes,
including deliberate corruption, are confined to a fresh private fixture.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys


RECIPE = Path(__file__).resolve().with_name("musl-transfers.recipe.json")
REVISION = "0784374d561435f7c787a555aeab8ede699ed298"
MACHINES = {"x86_64": 62, "aarch64": 183, "riscv64": 243}


def check(condition, label):
    if not condition:
        raise ValueError(label)


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), "duplicate JSON key")
    return result


def read(path):
    check(path.resolve(strict=True) == path and path.is_file(), f"not a canonical regular file {path}")
    return path.read_bytes()


def decode(path):
    return json.loads(read(path), object_pairs_hook=unique)


def pin(path):
    content = read(path)
    return dict(bytes=len(content), sha256=hashlib.sha256(content).hexdigest())


def named(path):
    return dict(path=str(path), **pin(path))


def identity(path, claim):
    check(pin(path) == claim, "identity mismatch " + str(path))


def create(path, data):
    check(path.parent.resolve(strict=True) == path.parent, "redirected fixture parent")
    with path.open("xb") as stream:
        stream.write(data)


def elf(path, arch, aliases):
    b = read(path)
    check(b[:7] == b"\x7fELF\x02\x01\x01", "ELF type")
    t, m = struct.unpack_from("<HH", b, 16)
    flags = struct.unpack_from("<I", b, 48)[0]
    check((t, m) == (1, MACHINES[arch]), "ELF ISA")
    check(flags in ([4, 5] if m == 243 else [0]), "wrong flags")
    table = struct.unpack_from("<Q", b, 40)[0]
    stride, size, names = struct.unpack_from("<HHH", b, 58)
    check(stride == 64 and size > 1 and table + size * stride <= len(b), "sections")
    sections = [struct.unpack_from("<IIQQQQIIQQ", b, table + i * stride) for i in range(size)]

    def lookup(section, offset):
        strings = sections[section]
        check(strings[1] == 3 and offset < strings[5], "string table")
        pos = strings[4] + offset
        return b[pos:b.index(0, pos, strings[4] + strings[5])].decode("ascii")

    text, = [i for i, s in enumerate(sections) if lookup(names, s[0]) == ".text"]
    check(sections[text][1] == 1 and sections[text][2] == 6 and 0 < sections[text][5]
          and sections[text][4] + sections[text][5] <= len(b), "missing executable code")
    check(not any(s[1] in (4, 9) for s in sections), "relocations")
    syms, = [s for s in sections if s[1] == 2]
    check(syms[9] == 24 and syms[5] % 24 == 0, "symbol table")
    check(0 < syms[7] < syms[5] // 24 and b[syms[4]:syms[4]+24] == bytes(24), "null or local boundary")
    exported = []
    for index, offset in enumerate(range(syms[4], syms[4] + syms[5], 24)):
        name, info, other, shndx, value, extent = struct.unpack_from("<IBBHQQ", b, offset)
        if 0 < index < syms[7]:
            check((info, other, extent) == (0, 0, 0) and 0 < shndx < len(sections)
                  and value < sections[shndx][5], "invalid local")
        elif index >= syms[7]:
            check((info, other, shndx, value, extent) == (18, 0, text, 0, 0), "export")
            exported.append(lookup(syms[6], name))
    check(exported == aliases, "alias order")


# Interpose a small trusted local test driver for deliberate build failures.
# It forwards ordinary compilation to the pinned compiler, then modifies only
# new fixture files in the private output or independent source copy.
DRIVER = r'''#!__PYTHON__
from pathlib import Path
import subprocess
import sys

args = sys.argv[1:]
unit = Path.cwd()
out = unit.parent
tag = out.name
cc = __CC__
if out.parent != Path(__file__).resolve().parent or unit.name not in ("save", "restore"):
    raise ValueError("unexpected fixture directory")
if unit.name == "restore" and args[-1] == "reference.o" and tag.startswith("late-"):
    name = tag[5:]
    path = out / "save" / name
    if name == "source":
        path = out.parent / "original/src/setjmp/x86_64/setjmp.s"
    if name == "recipe.json":
        path = out / "recipe.json"
    if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("unexpected fixture file")
    data = path.read_bytes()
    path.unlink()
    with path.open("xb") as stream:
        stream.write(data + b"\n")
if unit.name == "save" and tag in ("elf-null", "elf-boundary") and args[-1] in ("reference.o", "selected.o"):
    import struct
    subprocess.run([cc, *args], check=True)
    path = unit / args[-1]
    if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError("unexpected object file")
    data = bytearray(path.read_bytes())
    table = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    header, = [p for p in range(table, table + count * 64, 64) if struct.unpack_from("<I", data, p+4)[0] == 2]
    if tag == "elf-null":
        data[struct.unpack_from("<Q", data, header+24)[0] + 8] = 1
    else:
        struct.pack_into("<I", data, header+44, 0)
    path.unlink()
    with path.open("xb") as stream:
        stream.write(data)
    sys.exit(0)
if unit.name == "save" and tag.startswith("elf-") and args[-1] in ("reference.o", "selected.o"):
    section = ".data" if tag == "elf-data" else ".text"
    body = {"elf-empty": "", "elf-data": ".quad 0", "elf-relocation": ".quad setjmp",
            "elf-diverge": "nop", "elf-isa": "ret", "elf-wrong-export": "ret"}[tag]
    if tag == "elf-isa":
        args[1] = "--target=aarch64-unknown-linux-musl"
    if tag != "elf-diverge" or args[-1] == "selected.o":
        names = ["__setjmp", "_setjmp", "setjmp"]
        if tag == "elf-wrong-export":
            names[-1] = "unexpected"
        lines = ([section] + [".global " + n for n in names] + [".type " + n + ", %function" for n in names]
                 + [n + ":" for n in names] + [body])
        fixture = unit / (args[-1] + ".s")
        with fixture.open("x") as stream:
            stream.write("\n".join(lines) + "\n")
        args[-3] = fixture.name
sys.exit(subprocess.run([cc, *args]).returncode)
'''


def check_positive(folder, report, lane, arch, original):
    for role, row in zip(("save", "restore"), report["units"], strict=True):
        prod = row["product"]
        recipe = lane[role]
        check(prod["aliases"] == recipe["aliases"], "alias selection")
        unit = folder / role
        source = original / recipe["path"]
        identity(source, prod["original"])
        identity(unit / "source.stdout", prod["original"])
        check(prod["original"]["sha256"] == recipe["sha256"], "wrong original")
        check(prod["configured"]["sha256"] == recipe["configured_sha256"], "wrong configured")
        if source.suffix == ".S":
            identity(unit / "original.S", prod["original"])
            check((unit / "inputs").read_bytes() == b"configured: original.S\n", "unexpected dependency")
        for basename, key in (("configured.s", "configured"), ("inventory.json", "inventory"),
                              ("operations.json", "operations"), ("selected.s", "assembly"),
                              ("selected.o", "object"), ("reference.o", "object")):
            identity(unit / basename, prod[key])
        elf(unit / "selected.o", arch, recipe["aliases"])
        check((unit / "reference.o").read_bytes() == (unit / "selected.o").read_bytes(), "object difference")
        check((unit / "selected.s").read_bytes() != (unit / "configured.s").read_bytes(), "source replay")
        steps = decode(unit / "operations.json")
        check(len(steps) == prod["operation_count"] > prod["instructions"] > 0, "empty body")
        expected = ["source", *(["preprocess"] if source.suffix == ".S" else []), "reference", "assemble"]
        check([event["action"] for event in row["events"]] == expected, "wrong frontend steps")
        for ev in row["events"]:
            check(ev["exit"] == 0, "frontend failure")
            for suffix in ("stdout", "stderr"):
                identity(unit / (ev["action"] + "." + suffix), ev[suffix])

def check_catalog(catalog, lanes):
    check(catalog["schema"] == "ocore-target-catalog-v1" and
          catalog["scope"] == "canonical-target-declarations-only", "target catalog schema")
    rows = catalog["targets"]
    check(len(rows) == len(lanes) and {r["architecture"] for r in rows} == set(lanes),
          "uncovered transfer target")
    for row in rows:
        arch = row["architecture"]
        check(row["id"] == ("rv64gc" if arch == "riscv64" else arch)
              and row["target"] == arch + "-unknown-none"
              and lanes[arch]["triple"] == arch + "-unknown-linux-musl", "wrong target profile")


def prepare(base, source, settings, report):
    check(settings["schema"] == "ocore-original-runtime-toolchain-v1", "toolchain schema")
    env = dict(LC_ALL="C", **settings["environment"])
    check(set(env) <= {"LC_ALL", "PATH", "LD_LIBRARY_PATH"} and "PATH" in env, "toolchain environment")
    compiler, ocorec, cc = (Path(settings["tools"][role]["path"]) for role in ("olangc", "ocorec", "cc"))
    git = Path(shutil.which("git", path=env["PATH"])).resolve(strict=True)
    python = Path(sys.executable).resolve(strict=True)
    inputs = report["inputs"]
    inputs.update(olangc=named(compiler), ocorec=named(ocorec), cc=named(cc), git=named(git), python=named(python),
                  recipe=named(RECIPE), checker=named(Path(__file__).resolve()))
    for role in ("olangc", "ocorec", "cc"):
        check(settings["tools"][role] == inputs[role], "wrong pinned " + role)
    recipe = decode(RECIPE)
    check(recipe["revision"] == REVISION, "musl revision")
    lanes = {row["triple"].partition("-")[0]: row for row in recipe["targets"]}
    check(len(lanes) == len(recipe["targets"]) and set(lanes) == set(MACHINES), "transfer lane coverage")
    report.update(source_checkout=str(source), revision=REVISION, environment=env)

    def command(*args):
        cmd = list(map(str, args))
        done = subprocess.run(cmd, capture_output=True, env=env, timeout=120)
        report["preparation"].append(dict(argv=cmd, exit=done.returncode,
                                           stdout=done.stdout.decode(), stderr=done.stderr.decode()))
        check(done.returncode == 0, "preparation command failed")
        return done.stdout

    catalog = json.loads(command(ocorec, "--list-targets"), object_pairs_hook=unique)
    check_catalog(catalog, lanes)
    extra = dict(catalog, targets=[*catalog["targets"], dict(architecture="new")])
    try:
        check_catalog(extra, lanes)
    except ValueError as exc:
        check(str(exc) == "uncovered transfer target", "unexpected catalog error")
        report["added_backend_omission"] = "REJECTED"
    else:
        raise ValueError("added transfer backend escaped validation")

    def checkout(*args):
        return command(git, "--no-replace-objects", *args)

    check(checkout("-C", source, "rev-parse", "HEAD").decode().strip() == REVISION,
          "expected pinned musl checkout")
    original = base / "original"
    # The local Git transport would otherwise allow hardlinks to the original
    # object store. Populate only the six pinned files with exclusive creates.
    checkout("clone", "--no-local", "--no-checkout", "--no-tags", "--depth=1",
             "--quiet", "--", source, original)
    for arch, lane in lanes.items():
        for role, stem in (("save", "setjmp"), ("restore", "longjmp")):
            entry = lane[role]
            relative = f"src/setjmp/{arch}/{stem}." + ("S" if arch == "riscv64" else "s")
            check(entry["path"] == relative, "unexpected source path")
            path = source / relative
            inputs[relative] = named(path)
            blob = checkout("-C", original, "cat-file", "blob", REVISION + ":" + relative)
            check(read(path) == blob and inputs[relative]["sha256"] == entry["sha256"], "Git blob mismatch")
            dest = original / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            create(dest, blob)

    driver = base / "test-driver"
    check(not any(c.isspace() for c in str(python)), "Python path cannot form a shebang")
    create(driver, DRIVER.replace("__CC__", repr(str(cc))).replace("__PYTHON__", str(python)).encode())
    driver.chmod(0o700)
    inputs["test_driver"] = named(driver)
    return recipe, lanes, env, compiler, cc, driver


def controls(base, source, settings, report):
    recipe, lanes, env, compiler, cc, driver = prepare(base, source, settings, report)
    original = base / "original"
    inputs = report["inputs"]

    def invoke(name, why="", *, arch="x86_64", expect="preflight", kind="transfer-objects",
               doc=None, extra=(), output=None, real=False):
        folder = output or base / name
        manifest = RECIPE
        if doc is not None:
            manifest = base / (name + ".json")
            create(manifest, (doc if type(doc) is str else json.dumps(doc)).encode())
        command = [compiler, manifest, "--native-runtime", "--native-isa", arch,
                   "--native-runtime-output", kind, "--native-runtime-source", original,
                   "--native-runtime-cc", cc if real else driver, "-o", folder, *extra]
        item = dict(name=name, expected=expect, diagnostic=why, argv=list(map(str, command)),
                    input=named(manifest), status="FAILED")
        report["cases"].append(item)
        try:
            receipt = folder / "transfers.json"
            before = pin(receipt) if receipt.is_file() else None
            done = subprocess.run(command, capture_output=True, env=env, timeout=120)
            item.update(exit=done.returncode, stdout=done.stdout.decode(), stderr=done.stderr.decode())
            check(done.returncode == (0 if expect == "matched" else 1), "unexpected CLI exit")
            check("panicked" not in item["stderr"] and why in item["stderr"], "wrong diagnostic")
            if expect == "preflight":
                after = pin(receipt) if receipt.is_file() else None
                check(before == after, "unexpected output")
            else:
                built = decode(receipt)
                item.update(receipt=named(receipt), reasons=built["failures"])
                check(built["schema"] == "ocore-native-transfer-objects-v1", "receipt schema")
                check(built["objects_matched"] is (expect == "matched"), "match claim")
                for key in ("provider_qualified", "runtime_accepted", "executable",
                            "all_isa_identity_qualified", "native_execution_qualified", "runtime_complete"):
                    check(built[key] is False, "false " + key)
                rows = built["units"]
                check([row["role"] for row in rows] == ["save", "restore"], "lost units")
                for key in ("olangc", "cc", "git"):
                    ref = inputs["test_driver" if key == "cc" and not real else key]
                    check(built["configuration"][key] == {k: ref[k] for k in ("bytes", "sha256")},
                          "wrong compiler identity")
                failed = [row["role"] for row in rows if "error" in row]
                if expect == "matched":
                    check(not failed and not built["failures"], "false success")
                    check_positive(folder, built, lanes[arch], arch, original)
                else:
                    check(built["failures"] and why in str(built["failures"]), "wrong failure receipt")
                    wanted = {"both": ["save", "restore"], "late": []}.get(expect, [expect])
                    check(failed == wanted, "wrong failed units")
                    for row in rows:
                        if row["role"] in failed:
                            check(row["error"] in built["failures"], "missing unit diagnostic")
                        else:
                            check("product" in row, "missing independently built unit")
            item["status"] = "MATCH" if expect == "matched" else "REJECTED"
        except Exception as exc:
            item["error"] = f"{type(exc).__name__} {exc}"
            report["failures"].append(name + " " + item["error"])

    for arch in MACHINES:
        invoke("real-" + arch, arch=arch, expect="matched", real=True)
    invoke("baseline-wrapper", expect="matched")
    invoke("wrong-output", "paired transfer recipes require", kind="obj")
    invoke("wrong-schema", "paired transfer recipes require", doc=dict(recipe, schema="other"))
    invoke("bad-revision", "pinned Git transfer recipe", doc=dict(recipe, revision="HEAD"))
    invoke("duplicate-key", "duplicate field", doc='{"revision":"ignored",' + json.dumps(recipe)[1:])
    lane = lanes["x86_64"]
    invoke("duplicate-target", "duplicate or unsupported transfer triple", doc=dict(recipe, targets=[lane] * 2))
    invoke("missing-target", "missing required transfer pair",
           doc=dict(recipe, targets=[v for v in lanes.values() if v != lane]))
    for arch in ("absent", "i686"):
        invoke("unsupported-" + arch, "unsupported transfer ISA", arch=arch)
    invoke("missing-restore", "missing field",
           doc=dict(recipe, targets=[{k: v for k, v in lane.items() if k != "restore"}]))
    invoke("source-output", "output must be separate", output=original / "illegal")
    invoke("existing-output", "output must be a new directory", output=base / "real-x86_64")
    (base / "checkout-alias").symlink_to(original, target_is_directory=True)
    invoke("symlink-parent", "output must be separate", output=base / "checkout-alias/illegal")
    for option, arg in (("native-runtime-jobs", "1"), ("native-runtime-provider-plan", RECIPE),
                        ("native-runtime-dependency", RECIPE), ("native-runtime-mixed-inputs", RECIPE),
                        ("native-runtime-cxx", cc), ("llvm-library", cc), ("atomic-profile", "coherent-ram-v1")):
        why = "held mixed inputs require" if option.endswith("mixed-inputs") else "transfer objects take only"
        invoke("mixed-" + option, why, extra=("--" + option, arg))

    def changed(key, value, bad="save"):
        record = copy.deepcopy(lane)
        for role in (("save", "restore") if bad == "both" else [bad]):
            record[role][key] = value
        return dict(recipe, targets=[record if v == lane else v for v in recipe["targets"]])

    for i, value in enumerate(("../bad.s", "/bad.s", "./a.s", "dir//a.s", "file.so")):
        invoke(f"invalid-path-{i}", "checkout-relative assembly source", doc=changed("path", value))
    for i, value in enumerate(([], ["X", "X"], ["longjmp"])):
        invoke(f"invalid-aliases-{i}", "empty or repeated transfer alias", doc=changed("aliases", value))
    invoke("invalid-sha256", "invalid transfer source digest", doc=changed("sha256", "bad"))
    invoke("executable", "unknown field", doc=changed("executable", True))
    invoke("wrong-git-object", "source failed", doc=dict(recipe, revision="0" * 40), expect="both")
    invoke("wrong-roles", "assembly item", doc=dict(recipe, targets=[
        dict(v, save=v["restore"], restore=v["save"]) if v == lane else v for v in recipe["targets"]]),
        expect="both")
    for bad in ("save", "both"):
        invoke("wrong-" + bad, "original source SHA-256 mismatch", doc=changed("sha256", "f" * 64, bad),
               expect=bad)
    invoke("wrong-restore", "configured assembly SHA-256 mismatch",
           doc=changed("configured_sha256", "f" * 64, "restore"), expect="restore")
    invoke("wrong-alias", "selected aliases differ", doc=changed("aliases", ["wrong"]), expect="save")

    save = original / lane["save"]["path"]
    backup = read(save)

    def replace_save(data):
        check(save.resolve(strict=True) == save and save.stat().st_nlink == 1, "unexpected save fixture")
        save.unlink()
        create(save, data)

    replace_save(backup + b"\n")
    invoke("repinned-source", "pinned Git blob", doc=changed("sha256", pin(save)["sha256"]), expect="save")
    replace_save(backup)
    save.rename(base / "real-source")
    save.symlink_to(base / "real-source")
    invoke("source-symlink", "regular checkout file", expect="save")
    save.unlink()
    invoke("source-missing", "No such file or directory", expect="save")
    (base / "real-source").rename(save)
    for suffix, why in (("empty", "unexpected transfer section"), ("data", "unexpected transfer section"),
                        ("relocation", ".rela.text"), ("isa", "unexpected transfer ELF ISA"),
                        ("null", "local symbol boundary"), ("boundary", "local symbol boundary"),
                        ("wrong-export", "object exports differ"), ("diverge", "selected object differs")):
        invoke("elf-" + suffix, why, expect="save")
    for name in ("source", "operations.json", "inventory.json", "selected.o", "reference.o",
                 "selected.s", "configured.s", "source.stdout", "recipe.json"):
        why = "tool or recipe changed" if name == "recipe.json" else "save recheck"
        invoke("late-" + name, why, expect="late")
        if name == "source":
            replace_save(backup)
    for name in ("original.S", "inputs", "preprocess.stdout"):
        invoke("late-" + name, "save recheck", arch="riscv64", expect="late")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--source-checkout", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.source_checkout.resolve(strict=True)
    base = args.output.parent.resolve(strict=True) / args.output.name
    check(base != source and source not in base.parents, "keep output separate from the source checkout")
    base.mkdir(mode=0o700)
    result = dict(schema="ostadix.musl-transfer-object-controls/v1", status="FAILED",
                  inputs={}, preparation=[], cases=[], failures=[],
                  host=dict(system=platform.system(), machine=platform.machine(), kernel=platform.release()),
                  provider_qualified=False, runtime_accepted=False, runtime_complete=False, executable=False,
                  native_execution_qualified=False, all_isa_identity_qualified=False)
    try:
        tools = args.tools.resolve(strict=True)
        result["inputs"]["toolchain"] = named(tools)
        controls(base, source, decode(tools), result)
    except Exception as exc:
        result["failures"].append(f"{type(exc).__name__} {exc}")
    for entry in result["inputs"].values():
        try:
            check(named(Path(entry["path"])) == entry, "changed input " + entry["path"])
        except Exception as exc:
            result["failures"].append(f"{type(exc).__name__} {exc}")
    matched = sum(c["status"] == "MATCH" for c in result["cases"])
    rejected = sum(c["status"] == "REJECTED" for c in result["cases"])
    result.update(matched=matched, rejected=rejected)
    if not result["failures"] and (matched, rejected) == (4, 58):
        result["status"] = "CONTROLS_MATCH"
    elif not result["failures"]:
        result["failures"].append("incomplete transfer controls")
    create(base / "validation.json", (json.dumps(result, indent=2) + "\n").encode())
    print(json.dumps({k: result[k] for k in ("status", "matched", "rejected", "failures")}))
    return int(bool(result["failures"]))


if __name__ == "__main__":
    sys.exit(main())
