#!/usr/bin/env python3
"""Build an embedded-CO-RE BPF policy and a static native administrator service."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent


def run(command):
    subprocess.run([str(x) for x in command], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prerequisite-root', required=True, type=Path,
                        help='Verified native Debian package staging root with libbpf/elf/z/zstd development packages')
    parser.add_argument('--output', type=Path, default=ROOT / 'build')
    parser.add_argument('--libelf-root', type=Path,
                        help='Optional separately verified staging root with a complete static libelf archive')
    args = parser.parse_args()
    machine = platform.machine()
    targets = {'aarch64': ('arm64', 'aarch64-linux-gnu'), 'x86_64': ('x86', 'x86_64-linux-gnu')}
    if machine not in targets:
        parser.error('This build recipe has not qualified the native ISA')
    arch, multiarch = targets[machine]
    clang = shutil.which(os.environ.get('BPF_CC', 'clang'))
    cc = shutil.which(os.environ.get('CC', 'cc'))
    if not clang or not cc:
        parser.error('Native C compiler and clang with BPF backend are required')
    staged = args.prerequisite_root.resolve()
    include = staged / 'usr/include'
    libs = staged / 'usr/lib' / multiarch
    archives = [libs / ('lib' + name + '.a') for name in ('bpf', 'elf', 'zstd', 'z')]
    if args.libelf_root:
        archives[1] = args.libelf_root.resolve() / 'usr/lib' / multiarch / 'libelf.a'
    for path in [include / 'bpf/bpf_helpers.h', include / 'bpf/libbpf.h', *archives]:
        if not path.is_file():
            parser.error('Missing verified build prerequisite: ' + str(path))
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    source_names = ('guard.bpf.c', 'policy.h', 'runtime.c', 'runtime.h', 'main.c', 'selftest.c',
                    'build.py', '99-ostadix-kernel-guard.sh')
    digest = hashlib.sha256()
    sources = {}
    for name in source_names:
        content = (ROOT / name).read_bytes()
        digest.update(name.encode() + b'\0' + content)
        sources[name] = hashlib.sha256(content).hexdigest()
    bpf = out / 'guard.bpf.o'
    run([clang, '-target', 'bpf', '-D__TARGET_ARCH_' + arch, '-O2', '-g',
         '-Wall', '-Werror', '-I' + str(include), '-I' + str(include / multiarch),
         '-c', ROOT / 'guard.bpf.c', '-o', bpf])
    content = bpf.read_bytes()
    (out / 'embedded_bpf.h').write_text('static const unsigned char embedded_bpf[] = {\n' +
        '\n'.join(','.join(str(x) for x in content[i:i+24]) + ',' for i in range(0, len(content), 24)) + '\n};\n')
    (out / 'build_identity.h').write_text('#define BUILD_KERNEL_RELEASE ' + json.dumps(platform.release()) +
        '\n#define BUILD_SOURCE_SHA256 ' + json.dumps(digest.hexdigest()) + '\n')
    binary = out / 'ostadix-kernel-guard'
    run([cc, '-O2', '-Wall', '-Wextra', '-Werror', '-fstack-protector-strong',
         '-D_FORTIFY_SOURCE=3', '-static-pie', '-Wl,-z,relro,-z,now,-z,noexecstack',
         '-I' + str(include), '-I' + str(include / multiarch), '-I' + str(out),
         ROOT / 'main.c', ROOT / 'runtime.c', ROOT / 'selftest.c', *archives,
         '-pthread', '-ldl', '-o', binary])
    elf = subprocess.check_output(['readelf', '-l', '-d', str(binary)], text=True)
    if any(word in elf for word in ('INTERP', '(NEEDED)', '(RPATH)', '(RUNPATH)')):
        raise RuntimeError('Refusing an executable with a loader or external runtime dependency')
    (out / 'elf.txt').write_text(elf)
    manifest = dict(schema_version=1, machine=machine, kernel_release=platform.release(),
                    kernel_btf_sha256=hashlib.sha256(Path('/sys/kernel/btf/vmlinux').read_bytes()).hexdigest(),
                    source_sha256=digest.hexdigest(), sources=sources,
                    bpf_sha256=hashlib.sha256(content).hexdigest(),
                    executable_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    compiler=subprocess.check_output([cc, '--version'], text=True).splitlines()[0],
                    bpf_compiler=subprocess.check_output([clang, '--version'], text=True).splitlines()[0],
                    static_pie_no_external_loader_dependencies=True,
                    prerequisites={x.name: hashlib.sha256(x.read_bytes()).hexdigest() for x in archives})
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
