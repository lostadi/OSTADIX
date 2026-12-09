#!/usr/bin/env python3
"""Build an unqualified ARM64 phone kernel candidate; never modify a device.

Uses the observed original configuration, pinned Android source/toolchain and
original GKI public key. The resulting kernel still needs module ABI comparison,
boot-image integration, recovery preparation and actual device qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import time
import urllib.error
import urllib.request

from module_abi import module_record

HERE = Path(__file__).resolve().parent


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def config_values(text):
    values = {}
    for line in text.splitlines():
        if line.startswith('CONFIG_') and '=' in line:
            key, value = line.split('=', 1)
            values[key] = value
        elif line.startswith('# CONFIG_') and line.endswith(' is not set'):
            values[line[2:-11]] = 'n'
    return values


def set_config(text, changes):
    lines = text.splitlines()
    for key, value in changes.items():
        lines = [line for line in lines if not
                 (line.startswith(key + '=') or line == f'# {key} is not set')]
        lines.append(f'# {key} is not set' if value == 'n' else f'{key}={value}')
    return '\n'.join(lines) + '\n'


def symbol_list(source):
    """Use exactly the additional list declaration in the pinned BUILD.bazel."""
    build = (source / 'BUILD.bazel').read_text()
    match = re.search(r'name = "aarch64_additional_kmi_symbol_lists",\s*'
                      r'srcs = \[(.*?)\]', build, re.S)
    if not match:
        raise ValueError('Pinned source has no recognized GKI symbol declaration')
    paths = ['android/abi_gki_aarch64'] + re.findall(r'"([^"]+)"', match[1])
    symbols = set()
    for name in paths:
        for line in (source / name).read_text().splitlines():
            line = line.strip()
            if not line or line.startswith(('#', '[')):
                continue
            if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.$]*', line):
                raise ValueError(f'Unexpected ABI entry in {name}: {line!r}')
            symbols.add(line)
    if not symbols:
        raise ValueError('Empty GKI whitelist')
    return '\n'.join(sorted(symbols)) + '\n', paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--profile', type=Path,
                        default=HERE / 'profiles/blazer-16252310')
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    if platform.machine() != 'x86_64':
        raise SystemExit('Pinned Android compiler requires an x86_64 build host')
    if not 1 <= args.jobs <= 32:
        raise SystemExit('jobs must be between 1 and 32')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    dist = output / 'dist'
    dist.mkdir()
    profile_dir = args.profile.resolve()
    profile = json.loads((profile_dir / 'profile.json').read_text())
    for name, expected in profile['files'].items():
        if digest(profile_dir / name) != expected:
            raise SystemExit(f'Profile input changed: {name}')
    source_inputs = {str(p.relative_to(HERE)): digest(p) for p in HERE.rglob('*')
                     if p.is_file() and '__pycache__' not in p.parts}
    write_json(dist / 'input-sha256.json', source_inputs)
    write_json(dist / 'profile.json', profile)
    steps = []

    def run(argv, label, env=None):
        print(label, flush=True)
        with (dist / (label + '.log')).open('wb') as log:
            result = subprocess.run([str(v) for v in argv], stdout=log,
                                    stderr=subprocess.STDOUT, env=env)
        steps.append({'step': label, 'command': [str(v) for v in argv],
                      'exit_code': result.returncode})
        write_json(dist / 'steps.json', steps)
        if result.returncode:
            print((dist / (label + '.log')).read_text(errors='replace')[-16000:])
            raise SystemExit(f'{label} failed ({result.returncode})')

    pin = profile['kernel_source']
    archive = output / 'common.tar.gz'
    url = ('https://android.googlesource.com/kernel/common/+archive/' +
           pin['commit'] + '.tar.gz')
    source = output / 'common'
    source.mkdir()
    download_errors = []
    for attempt in range(3):
        print(f'Download pinned kernel source (attempt {attempt + 1})', flush=True)
        try:
            with urllib.request.urlopen(url, timeout=180) as incoming, archive.open('wb') as target:
                shutil.copyfileobj(incoming, target)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            download_errors.append(str(error))
            write_json(dist / 'source-download-errors.json', download_errors)
            time.sleep(5)
            continue
        # An identity mismatch is never a reason to select another source.
        if digest(archive) != pin['archive_sha256']:
            raise SystemExit('Kernel archive SHA-256 mismatch')
        with tarfile.open(archive) as stream:
            stream.extractall(source, filter='data')
        write_json(dist / 'source-provenance.json', {
            'method': 'pinned Gitiles archive', 'commit': pin['commit'],
            'archive_sha256': pin['archive_sha256']})
        break
    else:
        # Gitiles archive generation can return 503 on hosted builders. Fetch
        # the same immutable commit through Git, verify the clean full checkout,
        # and record the tree identity before removing only this new .git dir.
        run(['git', 'init', source], 'source-init')
        run(['git', '-C', source, 'fetch', '--depth=1',
             'https://android.googlesource.com/kernel/common', pin['commit']],
            'source-fetch')
        run(['git', '-C', source, '-c', 'core.autocrlf=false', 'checkout',
             '--detach', pin['commit']], 'source-checkout')
        commit = subprocess.check_output(['git', '-C', source, 'rev-parse', 'HEAD'],
                                         text=True).strip()
        tree = subprocess.check_output(['git', '-C', source, 'rev-parse', 'HEAD^{tree}'],
                                       text=True).strip()
        status = subprocess.check_output(['git', '-C', source, 'status', '--porcelain'],
                                         text=True)
        if commit != pin['commit'] or status:
            raise SystemExit('Pinned source checkout identity/status mismatch')
        write_json(dist / 'source-provenance.json', {
            'method': 'exact Git commit checkout', 'commit': commit, 'tree': tree,
            'archive_download_errors': download_errors, 'clean_checkout': True})
        shutil.rmtree(source / '.git')
    run(['python3', HERE / 'apply_overlay.py', source], 'overlay')
    shutil.copyfile(source / 'ostadix-overlay.json', dist / 'overlay.json')

    compiler = profile['compiler']
    checkout = output / 'toolchain'
    run(['git', 'init', checkout], 'compiler-init')
    run(['git', '-C', checkout, 'remote', 'add', 'origin', compiler['repository']],
        'compiler-remote')
    run(['git', '-C', checkout, 'sparse-checkout', 'set', compiler['directory']],
        'compiler-sparse')
    run(['git', '-C', checkout, '-c', 'protocol.version=2', 'fetch', '--depth=1',
         '--filter=blob:none', 'origin', compiler['commit']], 'compiler-fetch')
    run(['git', '-C', checkout, 'checkout', '--detach', compiler['commit']],
        'compiler-checkout')
    toolchain = checkout / compiler['directory']
    version = (toolchain / 'AndroidVersion.txt').read_text()
    if not (version.startswith(compiler['version'] + '\n') and
            compiler['based_on'] in version):
        raise SystemExit('Pinned compiler version does not match profile')
    (dist / 'AndroidVersion.txt').write_text(version)
    write_json(dist / 'compiler-sha256.json',
               {p.name: digest(p) for p in (toolchain / 'bin').iterdir()
                if p.is_file() and p.name in
                ('clang', 'ld.lld', 'llvm-ar', 'llvm-nm', 'llvm-objcopy',
                 'llvm-readelf', 'llvm-strip')})
    original_text = (profile_dir / 'original.config').read_text()
    original = config_values(original_text)
    expected_changes = {
        'CONFIG_SECURITY_OSTADIX': 'y',
        'CONFIG_LSM': original['CONFIG_LSM'][:-1] + ',ostadix"',
        'CONFIG_SYSTEM_TRUSTED_KEYS': '"certs/ostadix-gki-public.pem"',
    }
    build = output / 'build'
    build.mkdir()
    (build / '.config').write_text(set_config(original_text, expected_changes))
    # Keep the original release string for module vermagic. Changed source and
    # candidate status are recorded in the manifest, never represented as stock.
    localversion = original['CONFIG_LOCALVERSION'].strip('"')
    suffix = profile['original_kernel_release'].removeprefix('6.6.127')
    if not suffix.endswith(localversion):
        raise SystemExit('Original release/localversion mismatch')
    (source / 'localversion.ostadix').write_text(suffix[:-len(localversion)] + '\n')
    shutil.copyfile(profile_dir / 'gki-public.pem',
                    source / 'certs/ostadix-gki-public.pem')
    whitelist, lists = symbol_list(source)
    (build / 'abi_symbollist.raw').write_text(whitelist)
    write_json(dist / 'kmi-inputs.json',
               {name: digest(source / name) for name in lists})
    env = os.environ.copy()
    env['PATH'] = str(toolchain / 'bin') + ':/usr/bin:/bin'
    env.update(KBUILD_BUILD_USER='ostadix', KBUILD_BUILD_HOST='candidate-builder',
               KBUILD_BUILD_VERSION='1', KBUILD_BUILD_TIMESTAMP='1970-01-01 00:00:00 UTC',
               LOCALVERSION='')
    command = ['make', '-C', source, f'O={build}', 'ARCH=arm64', 'LLVM=1',
               'LLVM_IAS=1', 'CROSS_COMPILE=aarch64-linux-gnu-']
    run(command + ['olddefconfig'], 'configure', env)
    actual = config_values((build / '.config').read_text())
    changes = {key: {'before': original.get(key, 'n'), 'after': actual.get(key, 'n')}
               for key in original.keys() | actual.keys()
               if original.get(key, 'n') != actual.get(key, 'n')}
    write_json(dist / 'config-diff.json', changes)
    metadata = {'CONFIG_CC_VERSION_TEXT', 'CONFIG_PAHOLE_VERSION'}
    unexpected = {k: v for k, v in changes.items()
                  if k not in metadata and expected_changes.get(k) != v['after']}
    if unexpected or any(actual.get(k) != v for k, v in expected_changes.items()):
        raise SystemExit(f'Unexpected config change: {unexpected}')
    for key in ('CONFIG_CFI_CLANG', 'CONFIG_SHADOW_CALL_STACK',
                'CONFIG_ARM64_PTR_AUTH_KERNEL', 'CONFIG_MODULE_SIG_PROTECT',
                'CONFIG_MODVERSIONS', 'CONFIG_SECURITY_SELINUX',
                'CONFIG_DEBUG_INFO_BTF', 'CONFIG_TRIM_UNUSED_KSYMS'):
        if original.get(key) != 'y' or actual.get(key) != 'y':
            raise SystemExit(f'Required hardening/compatibility option absent: {key}')
    run(command + [f'-j{args.jobs}', 'Image', 'modules'], 'kernel-build', env)
    release = (build / 'include/config/kernel.release').read_text().strip()
    if release != profile['original_kernel_release']:
        raise SystemExit(f'Unexpected kernel release: {release}')
    module = next(build.rglob('*.ko'), None)
    if module is None:
        raise SystemExit('Full kernel build produced no modules')
    module_identity = module_record(module)
    write_json(dist / 'candidate-vermagic.json', {
        'vermagic': module_identity['vermagic'],
        'source_module': str(module.relative_to(build)),
        'source_module_sha256': module_identity['sha256'],
    })
    outputs = {'Image': build / 'arch/arm64/boot/Image',
               'candidate.config': build / '.config',
               'Module.symvers': build / 'Module.symvers',
               'System.map': build / 'System.map',
               'modules.builtin': build / 'modules.builtin',
               'modules.builtin.modinfo': build / 'modules.builtin.modinfo',
               'abi_symbollist.raw': build / 'abi_symbollist.raw'}
    for name, path in outputs.items():
        shutil.copyfile(path, dist / name)
    # Retain BTF and compressed DWARF for later type ABI comparison. No generated
    # signing private key or unreviewed modules are uploaded.
    shutil.copyfile(build / 'vmlinux', dist / 'vmlinux')
    for name, expected in source_inputs.items():
        if digest(HERE / name) != expected:
            raise SystemExit(f'Implementation changed during build: {name}')
    write_json(dist / 'build.json', {
        'scope': 'unqualified phone kernel candidate; no phone writes or boot test',
        'kernel_source_commit': pin['commit'], 'kernel_release': release,
        'module_abi_qualified': False, 'device_boot_qualified': False,
        'implementation_inputs': source_inputs,
        'artifacts': {name: {'sha256': digest(dist / name),
                              'bytes': (dist / name).stat().st_size}
                      for name in [*outputs, 'vmlinux', 'candidate-vermagic.json']},
    })


if __name__ == '__main__':
    main()
