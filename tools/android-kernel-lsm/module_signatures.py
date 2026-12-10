#!/usr/bin/env python3
"""Verify retained module signatures against a certificate embedded in an Image.

This is bounded offline cryptographic evidence. OpenSSL is not the kernel's
signature verifier; boot, keyring initialization and runtime admission remain
unqualified. Only the selected original inventory's complete signed subset is
checked. Unsigned modules are preserved in the inventory, not admitted here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


MARKER = b'~Module signature appended~\n'
SOURCE_COMMIT = '91d825611104e75e1a9e0e0f6b25580eddb68828'


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def split_signature(data: bytes) -> tuple[bytes, bytes]:
    """Apply this pinned kernel's module_signature geometry and PKCS7 checks."""
    if not data.endswith(MARKER):
        raise ValueError('module signature marker missing')
    end = len(data) - len(MARKER)
    if end <= 12:
        raise ValueError('truncated module signature information')
    header = data[end - 12:end]
    if header[:8] != b'\x00\x00\x02\x00\x00\x00\x00\x00':
        raise ValueError('unsupported or malformed PKCS7 signature information')
    length = int.from_bytes(header[8:], 'big')
    if not 0 < length < end - 12:
        raise ValueError('invalid module signature extent')
    start = end - 12 - length
    return data[:start], data[start:end - 12]


def der_entries(data: bytes) -> list[tuple[int, bytes]]:
    """Frame a complete concatenation of definite, minimally encoded DER SEQUENCEs."""
    rows = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 2 or data[offset] != 0x30:
            raise ValueError('invalid DER certificate sequence')
        first = data[offset + 1]
        header = 2
        length = first
        if first & 0x80:
            count = first & 0x7f
            if not 1 <= count <= 4 or offset + 2 + count > len(data):
                raise ValueError('invalid DER certificate length')
            encoded = data[offset + 2:offset + 2 + count]
            length = int.from_bytes(encoded, 'big')
            if encoded[0] == 0 or length < 128:
                raise ValueError('nonminimal DER certificate length')
            header += count
        end = offset + header + length
        if length == 0 or end > len(data):
            raise ValueError('truncated DER certificate')
        rows.append((offset, data[offset:end]))
        offset = end
    if not rows:
        raise ValueError('empty certificate list')
    return rows


def builtin_certificates(image: bytes, system_map: bytes) -> list[dict]:
    """Resolve the ARM64 raw Image's source-defined builtin certificate list."""
    if len(image) < 64 or image[56:60] != b'ARM\x64':
        raise ValueError('expected raw ARM64 Image')
    if int.from_bytes(image[24:32], 'little') & 1:
        raise ValueError('big-endian Image is unsupported')
    wanted = {'_text', 'system_certificate_list', 'system_certificate_list_size',
              'module_cert_size'}
    symbols = {}
    for line in system_map.decode('ascii').splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] in wanted:
            if fields[2] in symbols:
                raise ValueError('duplicate certificate map symbol')
            symbols[fields[2]] = int(fields[0], 16)
    if symbols.keys() != wanted:
        raise ValueError('missing certificate map symbol')
    offsets = {key: value - symbols['_text'] for key, value in symbols.items()}
    for name in ('system_certificate_list_size', 'module_cert_size'):
        if not 0 <= offsets[name] <= len(image) - 8 or offsets[name] % 8:
            raise ValueError('invalid certificate size field')
    # AArch64 assembler .align 8 means 2**8 bytes, not eight bytes.
    expected_module_size_offset = (offsets['system_certificate_list_size'] + 8 + 255) & ~255
    if offsets['module_cert_size'] != expected_module_size_offset:
        raise ValueError('certificate size fields disagree with pinned source layout')
    total = struct.unpack_from('<Q', image, offsets['system_certificate_list_size'])[0]
    module_size = struct.unpack_from('<Q', image, offsets['module_cert_size'])[0]
    start = offsets['system_certificate_list']
    if not 0 <= start < start + total <= offsets['system_certificate_list_size']:
        raise ValueError('invalid builtin certificate extent')
    if not 0 < module_size <= total:
        raise ValueError('invalid module certificate extent')
    entries = der_entries(image[start:start + total])
    if module_size not in {offset + len(data) for offset, data in entries}:
        raise ValueError('module certificate boundary splits a DER entry')
    return [{'offset': start + offset, 'bytes': len(data), 'sha256': digest(data),
             'source': 'module signing certificate' if offset < module_size
                       else 'additional builtin certificate', 'der': data}
            for offset, data in entries]


def verify_detached(openssl: str, content: bytes, signature: bytes,
                    certificate: bytes) -> dict:
    # nointern excludes certificates carried by the message. noverify bypasses
    # CA/path validation only: CMS signature/content verification remains on.
    # The caller separately proves exact certificate membership in the Image.
    with tempfile.TemporaryDirectory(prefix='module-signature-') as temp:
        root = Path(temp)
        for name, data in [('content', content), ('signature.der', signature),
                           ('certificate.pem', certificate)]:
            (root / name).write_bytes(data)
        command = [openssl, 'cms', '-verify', '-binary', '-inform', 'DER',
                   '-in', 'signature.der', '-content', 'content', '-nointern',
                   '-certfile', 'certificate.pem', '-noverify', '-out', '/dev/null']
        result = subprocess.run(command, cwd=root, capture_output=True, timeout=30)
        return {'command': command, 'returncode': result.returncode,
                'stdout': result.stdout.decode(errors='replace'),
                'stderr': result.stderr.decode(errors='replace'),
                'verified': result.returncode == 0}


def audit(args) -> dict:
    paths = {name: Path(getattr(args, name)) for name in
             ('inventory', 'candidate_build', 'image', 'system_map', 'certificate')}
    inputs = {name: path.read_bytes() for name, path in paths.items()}
    build = json.loads(inputs['candidate_build'])
    if build['kernel_source_commit'] != SOURCE_COMMIT:
        raise ValueError('unsupported kernel source for certificate list interpretation')
    for key, artifact in [('image', 'Image'), ('system_map', 'System.map')]:
        if build['artifacts'][artifact] != {'sha256': digest(inputs[key]),
                                           'bytes': len(inputs[key])}:
            raise ValueError(f'candidate {artifact} pin mismatch')
    inventory = json.loads(inputs['inventory'])
    selected = {}
    unsigned_count = 0
    names = set()
    for module in inventory['modules']:
        name = module['file_name']
        if name in names or Path(name).name != name or not name.endswith('.ko'):
            raise ValueError('duplicate or invalid inventory module filename')
        names.add(name)
        if type(module['signature_present']) is not bool:
            raise ValueError('missing boolean signature presence')
        if module['signature_present']:
            selected[name] = module
        else:
            unsigned_count += 1
    if not selected:
        raise ValueError('empty signed-module inventory cannot qualify')
    module_dir = Path(args.module_dir)
    actual_names = {path.name for path in module_dir.glob('*.ko')}
    if actual_names != selected.keys():
        raise ValueError('module directory differs from complete signed inventory')
    openssl = shutil.which(args.openssl)
    if not openssl:
        raise ValueError('OpenSSL executable unavailable')
    openssl = str(Path(openssl).resolve())
    openssl_hash = digest(Path(openssl).read_bytes())
    version = subprocess.run([openssl, 'version', '-a'], capture_output=True,
                             check=True, timeout=30).stdout.decode()
    der = subprocess.run([openssl, 'x509', '-inform', 'PEM', '-outform', 'DER'],
                         input=inputs['certificate'], capture_output=True,
                         check=True, timeout=30).stdout
    certificates = builtin_certificates(inputs['image'], inputs['system_map'])
    matches = [row for row in certificates if row['der'] == der]
    if len(matches) != 1:
        raise ValueError('selected certificate is not one exact builtin DER entry')
    # x509 reads the first PEM certificate. Never pass the original input bundle
    # to CMS: later certificates could otherwise authenticate an unrelated key.
    certificate = subprocess.run([openssl, 'x509', '-inform', 'DER', '-outform', 'PEM'],
                                 input=der, capture_output=True,
                                 check=True, timeout=30).stdout
    rows = []
    for name, module in sorted(selected.items()):
        data = (module_dir / name).read_bytes()
        if digest(data) != module['sha256'] or len(data) != module['bytes']:
            raise ValueError(f'original module pin mismatch: {name}')
        content, signature = split_signature(data)
        result = verify_detached(openssl, content, signature, certificate)
        rows.append({'name': name, 'sha256': digest(data), 'bytes': len(data),
                     'content_sha256': digest(content),
                     'signature_sha256': digest(signature), **result})
    # File inputs are snapshots, and changes during the audit invalidate it.
    for name, path in paths.items():
        if digest(path.read_bytes()) != digest(inputs[name]):
            raise ValueError(f'input changed during signature audit: {name}')
    if digest(Path(openssl).read_bytes()) != openssl_hash:
        raise ValueError('OpenSSL changed during signature audit')
    for name, module in selected.items():
        if digest((module_dir / name).read_bytes()) != module['sha256']:
            raise ValueError(f'module changed during signature audit: {name}')
    return {'schema': 1,
            'scope': 'offline detached CMS verification using only an exact builtin public certificate',
            'kernel_source_commit': SOURCE_COMMIT,
            'inputs': {name: digest(data) for name, data in inputs.items()},
            'openssl': {'path': openssl, 'sha256': openssl_hash, 'version': version},
            'builtin_certificates': [{key: value for key, value in row.items() if key != 'der'}
                                     for row in certificates],
            'selected_certificate_der_sha256': digest(der),
            'signed_module_count': len(rows), 'unsigned_module_count': unsigned_count,
            'modules': rows, 'all_signed_modules_verified': all(row['verified'] for row in rows),
            'kernel_signature_verifier_executed': False,
            'runtime_module_admission_qualified': False, 'device_boot_qualified': False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('inventory', 'candidate-build', 'image', 'system-map', 'certificate',
                   'module-dir', 'output'):
        parser.add_argument('--' + option, required=True)
    parser.add_argument('--openssl', default='openssl')
    args = parser.parse_args()
    output = Path(args.output)
    if output.exists():
        parser.error('output must be a new file')
    try:
        result = audit(args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result = {'schema': 1, 'error': str(exc), 'all_signed_modules_verified': False,
                  'runtime_module_admission_qualified': False, 'device_boot_qualified': False}
    with output.open('x') as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write('\n')
    return 0 if result['all_signed_modules_verified'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
