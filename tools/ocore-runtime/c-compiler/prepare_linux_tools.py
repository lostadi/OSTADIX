#!/usr/bin/env python3
"""Pin a trusted local Linux x86-64 runtime build toolchain and Ubuntu cross sysroot.

The toolchain contains resolved local paths. Its sibling FILE.sysroot.json
uses only relative names and can be compared across fresh extractions.
No downloads, installations, compiler execution or admission are performed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat


ROOT = Path(__file__).resolve().parents[3]


def directory(path):
    resolved = Path(path).resolve(strict=True)
    if not resolved.is_dir() or not re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(resolved)):
        raise ValueError(f"expected a Make-safe directory, got {resolved}")
    return resolved


def pin(path):
    path = Path(path).resolve(strict=True)
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError(f"expected a regular file, got {path}")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
        for current in (os.fstat(stream.fileno()), path.stat()):
            if (not os.path.samestat(before, current) or current.st_size != size
                    or before.st_mtime_ns != current.st_mtime_ns
                    or before.st_ctime_ns != current.st_ctime_ns):
                raise ValueError(f"file changed while hashing {path}")
    return {"path": str(path), "bytes": size, "sha256": digest.hexdigest()}


def sysroot_manifest(root):
    """Keep link spelling, permissions, empty directories and every file digest."""
    root = directory(root)
    rows = []

    def visit(path):
        before = path.lstat()
        row = {"path": path.relative_to(root).as_posix(), "mode": stat.S_IMODE(before.st_mode)}
        rows.append(row)
        if stat.S_ISDIR(before.st_mode):
            row["kind"] = "directory"
            for item in sorted(path.iterdir()):
                visit(item)
        elif stat.S_ISLNK(before.st_mode):
            # An uninstalled optional package may leave a dangling link.
            # Never consume a link target outside the inventoried tree.
            target = os.readlink(path)
            if os.path.isabs(target) or not path.resolve().is_relative_to(root):
                raise ValueError(f"nonportable sysroot link {path} -> {target}")
            row.update(kind="symlink", target=target)
        elif stat.S_ISREG(before.st_mode):
            info = pin(path)
            row.update(kind="file", bytes=info["bytes"], sha256=info["sha256"])
        else:
            raise ValueError(f"unsupported sysroot entry {path}")
        after = path.lstat()
        if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
            raise ValueError(f"sysroot entry changed while reading {path}")

    visit(root)
    data = {"schema": "ostadix.linux-cross-sysroot/v1", "entries": rows}
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def clang_targets(root, signed_char=False):
    """Use the extracted Ubuntu cross layout, never a host GCC fallback."""
    targets = {}
    for target, arch, loader in [
        ("riscv64-lp64d", "riscv64", "ld-linux-riscv64-lp64d.so.1"),
        ("aarch64-aapcs64", "aarch64", "ld-linux-aarch64.so.1"),
    ]:
        triple = arch + "-linux-gnu"
        runtime = root / "usr" / triple
        for name in ("include/stdio.h", "lib/libc.so", "lib/libc.so.6", "lib/" + loader):
            if not (runtime / name).is_file():
                raise ValueError(f"missing cross input {runtime / name}")
        gcc = root / "usr/lib/gcc-cross" / triple
        candidates = [p for p in gcc.iterdir() if p.is_dir() and (p / "libgcc.a").is_file()]
        if len(candidates) != 1 or directory(candidates[0]) != candidates[0]:
            raise ValueError(f"expected a single canonical cross GCC installation under {gcc}")
        targets[target] = {"sysroot": str(root), "gcc_install_dir": str(candidates[0])}
    targets["riscv64-lp64d"].update(march="rv64gc", mabi="lp64d")
    if signed_char:
        for settings in targets.values():
            settings["plain_char"] = "signed"
    return targets


def verify_sysroot(toolchain):
    """Recompute before and after each run using the same pinned toolchain."""
    targets = toolchain["clang_targets"]
    root = directory(targets["riscv64-lp64d"]["sysroot"])
    if targets not in (clang_targets(root), clang_targets(root, True)):
        raise ValueError("cross sysroot or target options differ")
    expected = toolchain["tools"]["sysroot_manifest"]
    observed = pin(expected["path"])
    data = sysroot_manifest(root)
    if (observed != expected or type(expected["bytes"]) is not int
            or len(data) != observed["bytes"]
            or hashlib.sha256(data).hexdigest() != observed["sha256"]):
        raise ValueError("cross sysroot differs from pinned manifest")
    return observed


def archive_tools(llvm, search_path):
    """Resolve the capture worker's two LLVM archive commands without running them."""
    tools = {}
    for role, name in (("ar", "llvm-ar"), ("ranlib", "llvm-ranlib")):
        executable = shutil.which(name, path=search_path)
        # Check the spelling before pin() resolves symlinks. LLVM commonly
        # selects ranlib mode by invoking llvm-ar under the llvm-ranlib name.
        if executable is None or Path(executable) != llvm / name:
            raise ValueError(f"expected executable {llvm / name} on the capture PATH")
        tools[role] = pin(executable)
    return tools


def prepare(args):
    llvm = directory(args.llvm_root) / "bin"
    binaries = directory(args.bin_dir)
    qemu = directory(args.qemu_bin)
    root = directory(args.sysroot)
    output = args.output.absolute()
    manifest = output.with_name(output.name + ".sysroot.json")
    if output.parent.resolve().is_relative_to(root):
        raise ValueError("write toolchain evidence outside the sysroot")
    environment = {"PATH": os.pathsep.join((str(llvm), "/usr/bin", "/bin"))}
    if args.library_path:
        environment["LD_LIBRARY_PATH"] = str(directory(args.library_path))
    tools = {
        "olangc": pin(binaries / "olangc"),
        "ocorec": pin(binaries / "ocorec"),
        "llvm_library": pin(args.llvm_library),
        "inventory_helper": pin(ROOT / "tests/ocore_llvm_source_inventory.py"),
        "capture_verifier": pin(ROOT / "scripts/ocore_runtime_capture.py"),
        "nm": pin(llvm / "llvm-nm"),
        "dis": pin(llvm / "llvm-dis"),
        "lld": pin(llvm / "ld.lld"),
        "qemu_aarch64": pin(qemu / "qemu-aarch64"),
        "qemu_riscv64": pin(qemu / "qemu-riscv64"),
    }
    if args.archive_tools:
        tools.update(archive_tools(llvm, environment["PATH"]))
    for role, driver in [("cc", "clang"), ("cxx", "clang++")]:
        compiler = pin(llvm / driver)
        for suffix in ("", "_aarch64", "_x86_64"):
            tools[role + suffix] = compiler
    if Path(tools["olangc"]["path"]).with_name("ocorec") != Path(tools["ocorec"]["path"]):
        raise ValueError("selected olangc and ocorec must resolve to siblings")
    toolchain = {"schema": "ocore-original-runtime-toolchain-v1", "tools": tools,
                 "environment": environment, "clang_targets": clang_targets(root, args.signed_char)}
    data = sysroot_manifest(root)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(output)
    with manifest.open("xb") as stream:
        stream.write(data)
    tools["sysroot_manifest"] = pin(manifest)
    verify_sysroot(toolchain)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(toolchain, stream, indent=2)
        stream.write("\n")
    return {"toolchain": pin(output), "sysroot_manifest": tools["sysroot_manifest"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("llvm-root", "llvm-library", "bin-dir", "sysroot", "qemu-bin", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--signed-char", action="store_true",
                        help="match the native Linux x86-64 signed plain char convention on both cross targets")
    parser.add_argument("--archive-tools", action="store_true",
                        help="pin llvm-ar and llvm-ranlib from the LLVM SDK for archive-building recipes")
    parser.add_argument("--library-path", type=Path, help="optional LLD compatibility library directory")
    args = parser.parse_args()
    try:
        print(json.dumps(prepare(args)))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
