#!/usr/bin/env python3
"""Prepare an olangc source recipe for the original Debian ARM64 glibc provider.

The caller selects the complete patched source tree and dpkg-source identity
before invocation. This prepares a build, never admits a source package signature
or marks libc/compiler-helper closure complete. An optional explicit source
selection identifies a separately packaged Clang compatibility backport.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from stage_linux_headers import verify as verify_headers


INPUTS = [
    {"file": "glibc_2.41-12+deb13u6.dsc", "bytes": 7576,
     "sha256": "9d517f8d3de5e02723cae4a72cecb6716c12124650a1a5b64512cea6b5193bb3"},
    {"file": "glibc_2.41.orig.tar.xz", "bytes": 20323540,
     "sha256": "f24aa441021121a79266f0d75242706cab8843a47901fefe74527491807f1998"},
    {"file": "glibc_2.41-12+deb13u6.debian.tar.xz", "bytes": 538464,
     "sha256": "04dbed3792de0b90cef921e4c52720f62b1706703943dc3883d8249ecc2bf1e0"},
]


def artifact(path: Path) -> dict:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"path": str(path.resolve(strict=True)), "bytes": path.stat().st_size,
            "sha256": digest}


def prepare(args) -> dict:
    if re.fullmatch(r"[a-f0-9]{64}", args.expected_tree_sha256) is None:
        raise ValueError("select the complete patched source tree SHA-256 before preparing the recipe")
    if re.fullmatch(r"\d+\.\d+\.\d+", args.llvm_version) is None:
        raise ValueError("LLVM frontend and symbol reader need an exact version")
    for selected in INPUTS:
        observed = artifact(args.source_inputs / selected["file"])
        if any(observed[key] != selected[key] for key in ("bytes", "sha256")):
            raise ValueError("original Debian source differs: " + selected["file"])
    source_version = "2.41-12+deb13u6"
    source_inputs = INPUTS
    headers = args.linux_headers.resolve(strict=True)
    header_argument = str(headers)
    pkgversion = "Debian GLIBC " + source_version
    if args.adapted_source_selection is not None:
        adapted = json.loads(args.adapted_source_selection.read_text())
        provenance = json.loads(Path(__file__).with_name("glibc-2.41-clang-backport.json").read_text())
        if (adapted["package"] != "glibc"
                or adapted["version"] != source_version + "+ostadixclang1"
                or adapted["original_inputs"] != INPUTS
                or adapted["backport_sha256"] != provenance["backport"]["sha256"]):
            raise ValueError("adapted source identity or original provenance differs")
        source_version = adapted["version"]
        pkgversion = "OSTADIX local Clang adaptation of Debian GLIBC " + source_version
        header_identity = {"manifest_sha256": verify_headers(headers)["manifest_sha256"],
                           "tree_subdirectory": "debian/ostadix-linux-headers"}
        if adapted.get("linux_headers") != header_identity:
            raise ValueError("adapted source lacks the selected complete staged kernel headers")
        header_argument = "{source}/" + header_identity["tree_subdirectory"]
        source_inputs = [adapted["dsc"], *adapted["archives"]]
        for selected in source_inputs:
            if Path(selected["file"]).name != selected["file"]:
                raise ValueError("source input name is not one component")
            observed = artifact(args.source_inputs / selected["file"])
            if any(observed[key] != selected[key] for key in ("bytes", "sha256")):
                raise ValueError("adapted Debian source differs: " + selected["file"])
    extractor = artifact(args.extractor)
    if extractor["sha256"] != args.extractor_sha256:
        raise ValueError("selected source extractor bytes differ")
    if not all((headers / name).is_file() for name in
               ("linux/version.h", "asm/errno.h", "asm-generic/errno.h")):
        raise ValueError("Linux UAPI header root is incomplete; stage the selected multiarch headers first")
    # Retain the original Debian ARM64 multiarch/MTE/BTI/stack-protector profile.
    # These options come from debian/rules.d/build.mk and debian/sysdeps/arm64.mk
    # in the exact patched source. No compiler capability probe is overridden.
    configure = [
        "{source}/configure", "--host=aarch64-linux-gnu", "--build=aarch64-linux-gnu",
        "--prefix=/usr", "--without-selinux", "--disable-crypt", "--enable-bind-now",
        "--enable-fortify-source", "--enable-stackguard-randomization",
        "--enable-stack-protector=strong", "--with-pkgversion=" + pkgversion,
        "--with-bugurl=http://www.debian.org/Bugs/", "--enable-multi-arch",
        "--enable-memory-tagging", "--enable-kernel=3.2", "--with-headers=" + header_argument,
    ]
    return {
        "schema": "ocore-runtime-recipe-v1",
        "name": "debian-glibc-" + source_version + "-aarch64-provider",
        "source": {"kind": "debian-source-v1", "package": "glibc",
                   "version": source_version, "dsc": source_inputs[0], "archives": source_inputs[1:],
                   "extractor": extractor, "expected_tree_sha256": args.expected_tree_sha256,
                   "authentication": {"mode": "caller-pinned"}},
        "toolchain": {"llvm_version": args.llvm_version},
        "capture_profile": "original-gnu-libc-aarch64-with-debian-architecture-features",
        "intended_execution_profile": "original-linux-static-pie-provider-closure",
        "env": {"CC": "{cc} -mbranch-protection=standard -U_FILE_OFFSET_BITS -U_TIME_BITS",
                "CXX": "{cxx} -mbranch-protection=standard -U_FILE_OFFSET_BITS -U_TIME_BITS",
                "BUILD_CC": "{cc}", "AUTOCONF": "false", "MAKEINFO": ":",
                "CFLAGS": "-O2 -g", "CPPFLAGS": "", "LDFLAGS": ""},
        "commands": [{"name": "configure-original-glibc", "argv": configure},
                     {"name": "build-original-glibc", "argv": ["make", "-j{jobs}", "-k", "all"]}],
        "coverage": {
            "require_full_unit_inventory": True, "audit_roots": ["{build}"],
            "required_outputs": ["libc.a", "csu/rcrt1.o", "csu/crti.o", "csu/crtn.o"],
            "required_units": [
                {"id": "startup", "kind": "clang", "source": "sysdeps/aarch64/start.S", "role": "runtime"},
                {"id": "init", "kind": "clang", "source": "sysdeps/aarch64/crti.S", "role": "runtime"},
                {"id": "fini", "kind": "clang", "source": "sysdeps/aarch64/crtn.S", "role": "runtime"},
                {"id": "malloc", "kind": "clang", "source": "malloc/malloc.c", "role": "runtime"},
                {"id": "stdio", "kind": "clang", "source": "stdio-common/vfprintf-internal.c", "role": "runtime"},
                {"id": "pthread", "kind": "clang", "source": "nptl/pthread_create.c", "role": "runtime"},
                {"id": "tls", "kind": "clang", "source": "sysdeps/aarch64/libc-tls.c", "role": "runtime"},
            ],
        },
        "dependencies": [{"name": "gcc-14-original-libgcc-and-startup", "status": "required-unresolved"},
                         {"name": "linux-syscalls-auxv-and-TLS", "status": "requires-execution-qualification"}],
        "blockers": [
            "Original source configure/build must succeed without falsifying frontend capability probes.",
            "The complete configured make graph, including cold archive members and assembly, requires an independently bound unit inventory.",
            "No incomplete build, missing inventory or original assembly refusal qualifies O-core provider closure.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-inputs", type=Path, required=True)
    parser.add_argument("--adapted-source-selection", type=Path)
    parser.add_argument("--expected-tree-sha256", required=True)
    parser.add_argument("--extractor", type=Path, required=True)
    parser.add_argument("--extractor-sha256", required=True)
    parser.add_argument("--linux-headers", type=Path, required=True)
    parser.add_argument("--llvm-version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    recipe = prepare(args)
    with args.output.open("x") as stream:
        json.dump(recipe, stream, indent=2)
        stream.write("\n")
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
