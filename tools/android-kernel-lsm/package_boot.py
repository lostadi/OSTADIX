#!/usr/bin/env python3
"""Package an unqualified Android v4 kernel image for offline inspection.

The selected profile has no boot ramdisk or header command line. This creates
an unsigned image with no AVB footer or legacy GKI certificates. It cannot write
partitions, sign images, change slots, provision a policy or qualify device boot.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys


TOOLS = {
    'mkbootimg.py': '37d84b3d162e0bc62e36c1f4e1c63c85ea0caa9f29be023eb2f8efe006ad948c',
    'gki/generate_gki_certificate.py': '1bb1feec68a13da18d581aa2c631798f86f6bc10b55d587b2dd31446a0f8a203',
}
TOOL_SOURCE = ('https://android.googlesource.com/platform/system/tools/mkbootimg/'
               '+/d2bb0af5ba6d3198a3e99529c97eda1be0b5a093/')


def pin(path):
    if not path.is_file():
        raise ValueError('Input must be a regular file: ' + str(path))
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return {'sha256': sha, 'bytes': path.stat().st_size}


def header(data):
    if len(data) < 4096 or data[:8] != b'ANDROID!':
        raise ValueError('Expected a complete Android boot header page')
    kernel, ramdisk, os_version, size = struct.unpack_from('<4I', data, 8)
    version = struct.unpack_from('<I', data, 40)[0]
    signature = struct.unpack_from('<I', data, 1580)[0]
    if (version != 4 or size != 1584 or not kernel or ramdisk or os_version
            or signature or any(data[24:40]) or any(data[44:1580])
            or any(data[1584:4096])):
        raise ValueError('Image differs from the selected empty-ramdisk v4 profile')
    return {'header_version': version, 'header_bytes': size, 'page_size': 4096,
            'kernel_bytes': kernel, 'ramdisk_bytes': ramdisk,
            'os_version_field': os_version, 'signature_bytes': signature,
            'command_line': ''}


def validate_envelope(data, compressed):
    fields = header(data)
    end = 4096 + len(compressed)
    padded_end = (end + 4095) // 4096 * 4096
    if (fields['kernel_bytes'] != len(compressed) or len(data) != padded_end
            or data[4096:end] != compressed or any(data[end:])):
        raise ValueError('Kernel payload, padding or unsigned envelope length differs')
    return fields


def package(args):
    if args.output.exists():
        raise ValueError('Output must be a new directory')
    candidate_bytes = args.candidate_build.read_bytes()
    candidate_identity = {'bytes': len(candidate_bytes),
                          'sha256': hashlib.sha256(candidate_bytes).hexdigest()}
    selected = json.loads(candidate_bytes)
    kernel_pin = pin(args.kernel)
    if kernel_pin != selected['artifacts']['Image']:
        raise ValueError('Kernel differs from the selected candidate build receipt')
    if selected['kernel_source_commit'] != '91d825611104e75e1a9e0e0f6b25580eddb68828':
        raise ValueError('Candidate uses another common source profile')
    if selected['kernel_release'] != '6.6.127-android15-8-g91d825611104-ab16252310-4k':
        raise ValueError('Candidate uses another kernel release profile')
    with args.kernel.open('rb') as stream:
        arm_header = stream.read(64)
    if len(arm_header) != 64 or arm_header[56:60] != b'ARM\x64':
        raise ValueError('Expected an uncompressed Linux ARM64 Image')
    inputs = [args.kernel, args.candidate_build, args.lz4,
              Path(sys.executable).resolve(), Path(__file__).resolve()]
    for name, expected in TOOLS.items():
        path = args.tools / name
        if pin(path)['sha256'] != expected:
            raise ValueError('Pinned AOSP tool differs: ' + name)
        inputs.append(path)
    before = {str(path): pin(path) for path in inputs}
    if before[str(args.candidate_build)] != candidate_identity:
        raise ValueError('Candidate receipt changed before packaging')
    # Retain room for compressed payload + image, with a one GiB reserve.
    if shutil.disk_usage(args.output.parent).free < 1024**3 + 3 * kernel_pin['bytes']:
        raise ValueError('Insufficient space for packaging and the disk reserve')
    args.output.mkdir(mode=0o700)
    result = {'schema': 'ostadix.unsigned-boot-package/v1', 'passed': False,
              'scope': 'offline unsigned envelope construction and payload roundtrip only',
              'input_identity': before, 'aosp_tool_source': TOOL_SOURCE, 'commands': [],
              'original_boot_raw_sha256': 'b51511a2b2c35afc13e13ef933e871e6805799eaa1ef97291746ad0ed20ea4a2',
              'original_certificate_tail_reused': False, 'avb_footer_present': False,
              'gki_signature_present': False, 'device_partition_writes_performed': False,
              'module_abi_qualified': False, 'device_boot_qualified': False,
              'recovery_qualified': False}

    def run(name, command, output=None):
        # Only pinned tools operate on new local output files; no shell commands.
        row = {'name': name, 'argv': list(map(str, command)), 'exit_code': None,
               'timed_out': False}
        result['commands'].append(row)
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        try:
            with (args.output / (name + '.stderr')).open('xb') as errors:
                if output is None:
                    child = subprocess.run(row['argv'], stdout=subprocess.PIPE,
                                           stderr=errors, timeout=120)
                else:
                    with output.open('xb') as stream:
                        child = subprocess.run(row['argv'], stdout=stream,
                                               stderr=errors, timeout=120)
            row['exit_code'] = child.returncode
        except BaseException as error:
            row['error'] = str(error)
            row['timed_out'] = isinstance(error, subprocess.TimeoutExpired)
            raise
        if child.returncode:
            raise ValueError('Packaging command failed: ' + name)
        return child.stdout

    try:
        compressed_path = args.output / 'Image.lz4'
        result['lz4_version'] = run('lz4-version', [args.lz4, '--version']).decode().strip()
        run('compress', [args.lz4, '-l', '-9', '-c', args.kernel], compressed_path)
        compressed = compressed_path.read_bytes()
        if compressed[:4] != b'\x02\x21\x4c\x18':
            raise ValueError('Expected Linux legacy LZ4 framing')
        decoded = run('roundtrip', [args.lz4, '-d', '-c', compressed_path])
        if {'bytes': len(decoded), 'sha256': hashlib.sha256(decoded).hexdigest()} != kernel_pin:
            raise ValueError('Compressed kernel does not roundtrip to the selected Image')
        del decoded
        image = args.output / 'boot.unsigned-unqualified.img'
        run('mkbootimg', [sys.executable, args.tools / 'mkbootimg.py',
                         '--header_version', '4', '--pagesize', '4096',
                         '--kernel', compressed_path, '--output', image])
        result['header'] = validate_envelope(image.read_bytes(), compressed)
        result['artifacts'] = {path.name: pin(path) for path in (compressed_path, image)}
        if any(pin(Path(path)) != identity for path, identity in before.items()):
            raise ValueError('A packaging input changed during execution')
        result['passed'] = True
    except BaseException as error:
        result['error'] = str(error)
        raise
    finally:
        differences = []
        for path, identity in before.items():
            try:
                if pin(Path(path)) != identity:
                    differences.append(path)
            except (OSError, ValueError):
                differences.append(path)
        result['final_identity_check'] = {'unchanged': not differences,
                                          'changed_files': differences}
        if differences:
            result['passed'] = False
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        if differences:
            raise ValueError('Packaging inputs changed: ' + ', '.join(differences))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel', 'candidate-build', 'tools', 'lz4', 'output'):
        parser.add_argument('--' + name, type=lambda value: Path(value).resolve(), required=True)
    package(parser.parse_args())
