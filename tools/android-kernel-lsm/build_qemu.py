#!/usr/bin/env python3
"""Build/test the built-in guard in an isolated ARM64 Linux VM, never flash.

Requires an exact-source kernel tree with apply_overlay.py applied, Clang/LLD,
make, flex, bison, bc, a native ARM64 static C toolchain, and QEMU system ARM64.
The intentionally small VM profile does not qualify a production Pixel kernel.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import time

HERE = Path(__file__).resolve().parent


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def newc_entry(name, mode, data=b'', ino=1, rdevmajor=0, rdevminor=0):
    name = name.encode() + b'\0'
    fields = [ino, mode, 0, 0, 1, 0, len(data), 0, 0,
              rdevmajor, rdevminor, len(name), 0]
    head = b'070701' + b''.join(f'{v:08x}'.encode() for v in fields) + name
    return head + b'\0' * (-len(head) % 4) + data + b'\0' * (-len(data) % 4)


def initramfs(binary):
    entries = []
    for i, name in enumerate(('dev', 'proc', 'sys', 'tmp'), 1):
        entries.append(newc_entry(name, stat.S_IFDIR | 0o755, ino=i))
    entries.append(newc_entry('dev/console', stat.S_IFCHR | 0o600,
                              ino=5, rdevmajor=5, rdevminor=1))
    entries.append(newc_entry('init', stat.S_IFREG | 0o700,
                              binary.read_bytes(), ino=6))
    entries.append(newc_entry('TRAILER!!!', 0, ino=7))
    return gzip.compress(b''.join(entries), mtime=0)


def run_logged(argv, output, label, env=None, timeout=None):
    print(json.dumps({'step': label, 'argv': list(map(str, argv))}), flush=True)
    started = time.monotonic()
    with (output / (label + '.log')).open('wb') as log:
        result = subprocess.run(list(map(str, argv)), env=env, stdout=log,
                                stderr=subprocess.STDOUT, timeout=timeout)
    record = {'argv': list(map(str, argv)), 'exit_code': result.returncode,
              'elapsed_seconds': time.monotonic() - started}
    (output / (label + '.json')).write_text(json.dumps(record, indent=2) + '\n')
    if result.returncode:
        print((output / (label + '.log')).read_text(errors='replace')[-12000:])
        raise SystemExit(f'{label} failed ({result.returncode})')


def build(args, output):
    if platform.machine() not in ('aarch64', 'arm64'):
        raise SystemExit('This recipe requires an ARM64 host/static userspace compiler')
    source = args.kernel_source.resolve(strict=True)
    if not (source / 'security/ostadix/lsm.c').is_file():
        raise SystemExit('Apply the reviewed kernel overlay first')
    inputs = {str(p): digest(p) for p in HERE.iterdir()
              if p.is_file() and (p.suffix in ('.c', '.h', '.py', '.config') or
                                 p.name in ('Kconfig', 'Makefile'))}
    receipt = json.loads((source / 'ostadix-overlay.json').read_text())
    for name, expected in receipt['installed_sha256'].items():
        path = source / name
        if digest(path) != expected:
            raise SystemExit(f'Overlaid kernel source changed: {name}')
        inputs[str(path)] = expected
    for name in ('lsm.c', 'ostadix_lsm.h', 'Kconfig', 'Makefile'):
        if digest(source / 'security/ostadix' / name) != digest(HERE / name):
            raise SystemExit(f'Apply the current overlay before compiling: {name}')
    (output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
    kbuild = output / 'kernel'
    kbuild.mkdir(exist_ok=True)
    env = os.environ.copy()
    # Avoid a Termux-hosted lex/yacc tool silently changing host tool closure.
    env['PATH'] = '/usr/bin:/bin:' + env.get('PATH', '')
    env['KCONFIG_ALLCONFIG'] = str(HERE / 'qemu.config')
    command = ['make', '-C', source, f'O={kbuild}', 'ARCH=arm64',
               f'LLVM={args.llvm_suffix}', f'HOSTCC={args.cc}',
               f'HOSTCXX={args.cxx}']
    run_logged(command + ['allnoconfig'], output, 'configure', env)
    config = (kbuild / '.config').read_text()
    for item in ('CONFIG_CFI_CLANG=y', 'CONFIG_SHADOW_CALL_STACK=y',
                 'CONFIG_SECURITY_OSTADIX=y', 'CONFIG_SECURITYFS=y',
                 'CONFIG_LSM="ostadix"'):
        if item not in config.splitlines():
            raise SystemExit(f'Required VM test configuration missing: {item}')
    run_logged([args.cc, '-O2', '-Wall', '-Wextra', '-Werror', '-static-pie',
                '-DOSTADIX_QEMU_INIT', HERE / 'controller.c', '-o', output / 'init'],
               output, 'controller')
    (output / 'initramfs.cpio.gz').write_bytes(initramfs(output / 'init'))
    run_logged(command + [f'-j{args.jobs}', 'Image'], output, 'kernel-build', env)
    for name, expected in inputs.items():
        if digest(name) != expected:
            raise SystemExit(f'Source changed during build; rebuild before testing: {name}')
    artifacts = {'kernel': kbuild / 'arch/arm64/boot/Image',
                 'init': output / 'init', 'initramfs': output / 'initramfs.cpio.gz',
                 'config': kbuild / '.config'}
    manifest = {'scope': 'isolated ARM64 QEMU LSM test, not Pixel boot qualification',
                'host_architecture': platform.machine(),
                'kernel_source_commit': receipt['upstream_commit'],
                'artifacts': {k: {'path': str(v), 'sha256': digest(v),
                                  'bytes': v.stat().st_size}
                              for k, v in artifacts.items()},
                'source_files': inputs}
    (output / 'build.json').write_text(json.dumps(manifest, indent=2) + '\n')


def rebuild_controller(args, output):
    """Reuse an identified kernel without relabeling its source/build evidence."""
    if platform.machine() not in ('aarch64', 'arm64'):
        raise SystemExit('This recipe requires an ARM64 host/static userspace compiler')
    previous_path = args.reuse_build.resolve(strict=True)
    if previous_path.parent == output or any(output.iterdir()):
        raise SystemExit('Controller rebuild output must be a new empty directory')
    original_bytes = previous_path.read_bytes()
    previous = json.loads(original_bytes)
    kernel_inputs = previous.get('kernel_source_files', previous['source_files'])
    # A controller refresh cannot silently test different kernel hook or UAPI
    # source against an old Image. Keep the original complete manifest intact.
    for name in ('lsm.c', 'ostadix_lsm.h', 'Kconfig', 'Makefile', 'qemu.config'):
        recorded = {value for path, value in kernel_inputs.items()
                    if Path(path).name == name and
                    (Path(path).parent.name in ('android-kernel-lsm', 'ostadix') or name == 'qemu.config')}
        if recorded != {digest(HERE / name)}:
            raise SystemExit(f'Reused kernel source/config differs from current source: {name}')
    artifacts = {}
    for name, filename in (('kernel', 'Image'), ('config', 'kernel.config')):
        item = previous['artifacts'][name]
        if digest(item['path']) != item['sha256']:
            raise SystemExit(f'Reused kernel artifact changed: {name}')
        target = output / filename
        shutil.copyfile(item['path'], target)
        if digest(target) != item['sha256']:
            raise SystemExit(f'Kernel artifact changed while copying: {name}')
        artifacts[name] = {'path': str(target), 'sha256': digest(target), 'bytes': target.stat().st_size}
    origin = output / 'kernel-origin-build.json'
    origin.write_bytes(original_bytes)
    inputs = {str(HERE / name): digest(HERE / name)
              for name in ('controller.c', 'ostadix_lsm.h', 'build_qemu.py')}
    run_logged([args.cc, '-O2', '-Wall', '-Wextra', '-Werror', '-static-pie',
                '-DOSTADIX_QEMU_INIT', HERE / 'controller.c', '-o', output / 'init'],
               output, 'controller')
    (output / 'initramfs.cpio.gz').write_bytes(initramfs(output / 'init'))
    for path, expected in inputs.items():
        if digest(path) != expected:
            raise SystemExit(f'Controller input changed during compilation: {path}')
    for name, filename in (('init', 'init'), ('initramfs', 'initramfs.cpio.gz')):
        path = output / filename
        artifacts[name] = {'path': str(path), 'sha256': digest(path), 'bytes': path.stat().st_size}
    manifest = {
        'scope': previous['scope'],
        'host_architecture': platform.machine(),
        'kernel_source_commit': previous['kernel_source_commit'],
        'kernel_rebuilt': False,
        'kernel_origin_build': {'path': str(origin), 'sha256': digest(origin)},
        'kernel_source_files': kernel_inputs,
        'source_files': inputs,
        'artifacts': artifacts,
    }
    (output / 'build.json').write_text(json.dumps(manifest, indent=2) + '\n')


def test(args, output):
    manifest = json.loads((output / 'build.json').read_text())
    if 'kernel_origin_build' in manifest:
        origin = manifest['kernel_origin_build']
        if digest(origin['path']) != origin['sha256']:
            raise SystemExit('Original kernel build manifest changed')
    for name, item in manifest['artifacts'].items():
        if digest(item['path']) != item['sha256']:
            raise SystemExit(f'Artifact changed after build: {name}')
    command = [args.qemu, '-machine', 'virt', '-cpu', 'max', '-accel', 'tcg',
               '-smp', '2', '-m', '512', '-nographic', '-no-reboot', '-nic', 'none',
               '-kernel', manifest['artifacts']['kernel']['path'],
               '-initrd', manifest['artifacts']['initramfs']['path'],
               '-append', 'console=ttyAMA0 rdinit=/init panic=-1']
    run_logged(command, output, 'qemu', timeout=args.timeout)
    log = (output / 'qemu.log').read_text(errors='replace')
    passed = ('OSTADIX_LSM_SELFTEST_PASS' in log and
              'OSTADIX_LSM_SELFTEST_FAIL' not in log and 'Kernel panic' not in log)
    (output / 'result.json').write_text(json.dumps({'passed': passed,
        'execution': 'QEMU ARM64 TCG, not direct phone kernel execution',
        'log_sha256': digest(output / 'qemu.log'),
        'build_sha256': digest(output / 'build.json')}, indent=2) + '\n')
    print(log[-16000:])
    if not passed:
        raise SystemExit('VM did not complete all LSM tests')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('build', 'test', 'all', 'controller', 'controller-test'))
    parser.add_argument('--kernel-source', type=Path)
    parser.add_argument('--reuse-build', type=Path,
                        help='Existing build.json used only for controller/controller-test')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--llvm-suffix', default='-19')
    parser.add_argument('--cc', default='/usr/bin/clang-19')
    parser.add_argument('--cxx', default='/usr/bin/clang++-19')
    parser.add_argument('--qemu', default='qemu-system-aarch64')
    parser.add_argument('--jobs', type=int, choices=range(1, 9), default=2)
    parser.add_argument('--timeout', type=int, default=180)
    args = parser.parse_args()
    if args.action in ('build', 'all') and args.kernel_source is None:
        parser.error('--kernel-source is required when building a kernel')
    if args.action in ('controller', 'controller-test') and args.reuse_build is None:
        parser.error('--reuse-build is required when reusing a kernel')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if args.action in ('build', 'all'):
        build(args, output)
    if args.action in ('controller', 'controller-test'):
        rebuild_controller(args, output)
    if args.action in ('test', 'all', 'controller-test'):
        test(args, output)


if __name__ == '__main__':
    main()
