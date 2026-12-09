#!/usr/bin/env python3
"""Capture ARM64 module ABI requirements and compare a candidate symbol table.

This read-only check covers declared symbol CRCs, namespaces and vermagic. It
does not establish runtime ABI equivalence, dynamic symbol lookup compatibility,
module signature admission, bootability or recovery.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct


def cstring(data, offset=0):
    if not 0 <= offset < len(data):
        raise ValueError('String offset out of range')
    end = data.find(b'\0', offset)
    if end < 0:
        raise ValueError('Unterminated ELF string')
    return data[offset:end].decode('ascii')


def module_record(path):
    data = path.read_bytes()
    if data[:7] != b'\x7fELF\x02\x01\x01' or len(data) < 64:
        raise ValueError(f'{path.name}: expected little-endian ELF64')
    header = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)
    kind, machine, _, _, _, shoff, _, _, _, _, shsize, shnum, names = header
    if kind != 1 or machine != 183 or shsize != 64 or not 0 < names < shnum:
        raise ValueError(f'{path.name}: expected ARM64 relocatable with section names')
    if shoff + shsize * shnum > len(data):
        raise ValueError('Truncated section table')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shsize)
                for i in range(shnum)]

    def contents(index):
        if not 0 <= index < shnum:
            raise ValueError('Section index out of range')
        section = sections[index]
        if section[1] == 8:
            raise ValueError('Unexpected NOBITS data')
        start, size = section[4:6]
        if start + size > len(data):
            raise ValueError('Truncated section')
        return data[start:start + size]

    strings = contents(names)
    by_name = {cstring(strings, section[0]): i for i, section in enumerate(sections)}
    info = {}
    for row in contents(by_name['.modinfo']).split(b'\0'):
        if not row:
            continue
        key, sep, value = row.decode('ascii').partition('=')
        if not sep:
            raise ValueError('Malformed module info')
        info.setdefault(key, []).append(value)
    if len(info.get('name', [])) != 1 or len(info.get('vermagic', [])) != 1:
        raise ValueError('Missing/ambiguous module identity')
    versions = contents(by_name['__versions'])
    if len(versions) % 64:
        raise ValueError('Unexpected module version entry size')
    imports = {}
    for offset in range(0, len(versions), 64):
        value = struct.unpack_from('<Q', versions, offset)[0]
        name = cstring(versions[offset + 8:offset + 64])
        if name in imports or value > 0xffffffff:
            raise ValueError('Duplicate/invalid version requirement')
        imports[name] = value
    sym_index = by_name['.symtab']
    sym_section = sections[sym_index]
    if sym_section[9] != 24:
        raise ValueError('Unexpected ELF symbol size')
    syms, names_data = contents(sym_index), contents(sym_section[6])
    if len(syms) % 24:
        raise ValueError('Truncated ELF symbols')
    exports, namespaces, undefined = {}, {}, {}
    for offset in range(0, len(syms), 24):
        name_index, info_byte, _, shndx, value, _ = struct.unpack_from('<IBBHQQ', syms, offset)
        name = cstring(names_data, name_index)
        if name and shndx == 0 and info_byte >> 4 in (1, 2):
            undefined[name] = 'weak' if info_byte >> 4 == 2 else 'global'
        if name.startswith('__crc_'):
            if shndx == 0xfff1:
                crc = value
            else:
                body = contents(shndx)
                if value + 4 > len(body):
                    raise ValueError('Truncated export CRC')
                crc = struct.unpack_from('<I', body, value)[0]
            exports[name[6:]] = {'crc': crc, 'namespace': ''}
        elif name.startswith('__kstrtabns_'):
            namespaces[name[11:]] = cstring(contents(shndx), value)
    for name, namespace in namespaces.items():
        if name in exports:
            exports[name]['namespace'] = namespace
    return {'name': info['name'][0], 'file_name': path.name,
            'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data),
            'vermagic': info['vermagic'][0], 'imports': imports, 'exports': exports,
            'undefined': undefined,
            'import_namespaces': info.get('import_ns', []),
            'depends': info.get('depends', []),
            'signature_present': data.endswith(b'~Module signature appended~\n')}


def read_symvers(text):
    result = {}
    for line in text.splitlines():
        values = line.split()
        if len(values) not in (4, 5):
            raise ValueError('Unexpected Module.symvers line')
        crc, name, provider, export_type = values[:4]
        record = {'crc': int(crc, 16), 'provider': provider,
                  'namespace': values[4] if len(values) == 5 else '',
                  'export_type': export_type}
        if name in result:
            raise ValueError(f'Duplicate candidate export: {name}')
        result[name] = record
    if not result:
        raise ValueError('Empty candidate symbol table')
    return result


def compare(modules, candidate, vermagic):
    if ' modversions ' not in vermagic or ' ' not in vermagic:
        raise ValueError('Candidate must supply complete MODVERSIONS vermagic')
    # Only vmlinux is replaced. All captured GKI/vendor/boot module binaries are
    # retained; exports from newly compiled modules cannot satisfy their imports.
    candidate = {name: export for name, export in candidate.items()
                 if export['provider'] == 'vmlinux'}
    external = {}
    for module in modules:
        for name, export in module['exports'].items():
            if name in external or name in candidate:
                raise ValueError(f'Conflicting module export: {name}')
            external[name] = {**export, 'provider': module['name']}
    failures, checks = [], 0
    for module in modules:
        # Match exact Android 6.6 kernel/module/version.c same_magic(): modules
        # with CRCs compare the suffix beginning with the first space. Vendor
        # and boot modules legitimately have different build release strings.
        if (' ' not in module['vermagic'] or
                module['vermagic'][module['vermagic'].find(' '):] !=
                vermagic[vermagic.find(' '):]):
            failures.append({'module': module['name'], 'reason': 'vermagic mismatch',
                             'vermagic': module['vermagic']})
        if not module['imports'] or 'module_layout' not in module['imports']:
            failures.append({'module': module['name'], 'reason': 'missing module_layout version'})
        if 'undefined' not in module:
            failures.append({'module': module['name'], 'reason': 'undefined symbol inventory absent'})
        for name in module.get('undefined', {}):
            if name not in module['imports']:
                failures.append({'module': module['name'], 'symbol': name,
                                 'reason': 'undefined symbol has no captured version'})
        for name, crc in module['imports'].items():
            checks += 1
            actual = candidate.get(name) or external.get(name)
            reason = None
            if actual is None:
                reason = 'missing export'
            elif actual['crc'] != crc:
                reason = 'CRC mismatch'
            elif actual['namespace'] and actual['namespace'] not in module['import_namespaces']:
                reason = 'missing namespace import'
            if reason:
                failures.append({'module': module['name'], 'symbol': name,
                                 'expected_crc': crc, 'candidate': actual, 'reason': reason})
    if not modules:
        failures.append({'reason': 'empty module inventory'})
    return {'passed': not failures, 'module_count': len(modules),
            'symbol_version_checks': checks, 'failures': failures,
            'scope': 'declared module symbols/CRCs/namespaces/vermagic only',
            'runtime_abi_qualified': False, 'device_boot_qualified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    capture = sub.add_parser('capture')
    capture.add_argument('--modules', action='append', required=True,
                         help='GROUP=PATH; gki/vendor/boot; directories select immediate .ko files only (one ABI profile)')
    capture.add_argument('--output', type=Path, required=True)
    check = sub.add_parser('compare')
    check.add_argument('--inventory', type=Path, required=True)
    check.add_argument('--symvers', type=Path, required=True)
    check.add_argument('--vermagic-file', type=Path, required=True,
                       help='candidate-vermagic.json produced by the candidate build')
    check.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.action == 'capture':
        rows, names = [], set()
        for item in args.modules:
            group, separator, name = item.partition('=')
            if not separator or group not in ('gki', 'vendor', 'boot'):
                raise SystemExit('Each input requires gki=PATH, vendor=PATH or boot=PATH')
            root = Path(name)
            paths = [root] if root.is_file() else sorted(root.glob('*.ko'))
            if not paths:
                raise SystemExit(f'No modules under input {root}')
            for path in paths:
                row = module_record(path)
                if row['name'] in names:
                    raise SystemExit(f'Duplicate module name: {row["name"]}')
                names.add(row['name'])
                rows.append({**row, 'group': group})
        result = {'schema': 1, 'selection': 'explicit files or immediate directory entries; no recursive ABI variant selection',
                  'modules': rows}
    else:
        result = compare(json.loads(args.inventory.read_text())['modules'],
                         read_symvers(args.symvers.read_text()),
                         json.loads(args.vermagic_file.read_text())['vermagic'])
        result['input_sha256'] = {key: hashlib.sha256(path.read_bytes()).hexdigest()
                                  for key, path in (('inventory', args.inventory),
                                                    ('symvers', args.symvers),
                                                    ('vermagic', args.vermagic_file))}
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    if args.action == 'compare' and not result['passed']:
        raise SystemExit('Candidate module ABI check failed; see output')


if __name__ == '__main__':
    main()
