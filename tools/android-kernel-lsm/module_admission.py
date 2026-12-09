#!/usr/bin/env python3
"""Read-only GPL and Android GKI protection constraints for pinned original modules.

This supplements CRC/namespace/vermagic checks. Signature markers are never
successful authentication. Conditions on candidate-key verification stay explicit;
custom module loaders, runtime admission, load order and device boot are not qualified.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys

import boot_modules
import module_abi

COMMIT = '91d825611104e75e1a9e0e0f6b25580eddb68828'
SOURCE_PINS = {
    'android/abi_gki_protected_exports_aarch64': '40867d11f5de9e71462bb816eb8e74a59cb2a9b580e9e60bc5d58d9a810b5fc5',
    'include/linux/export.h': '7641f650097b4fbe1c67e26d21157c3fec9f683ebd42149b1916092f23520158',
    'include/linux/export-internal.h': '6772d24d91d324c9ad9e50f1b1e63ffd784cdc608c31a0cfcbb28f872850fe12',
    'include/linux/license.h': 'fcd903604a4382c8913ef9c5e1779a2475248b09781a3b52e743bc066f5a6ff7',
    'include/linux/module_signature.h': '8937e21537c92f7b989a1cdb1d2fae324428392e8de2fc4bc5988d1b9125140d',
    'kernel/module/Kconfig': '7d1878139517c1d4ee786c81650065f8b6b554c2dcb16933d2eea06ce33bb3f0',
    'kernel/module/Makefile': '336f9e6bc72e0f363573ce9525a8dba2f3b4afe71c065b2e7ff5b3b02a49b198',
    'kernel/module/gki_module.c': 'fe29ab30b710549ffd4457df5d511adb74ec815c7ab8a22fc23ec7139e61ee86',
    'kernel/module/internal.h': '6c2d9f647835b4fc43a5c36f453d8fb09ddfe6d53b7f200b20b984913866f71d',
    'kernel/module/main.c': '361f29b0216a921adcb0933150b5d1a21325797d86507ffa146d70af6e9be034',
    'kernel/module/signing.c': 'f7ab53d8454c6564578f54e72866aa671513c5cb38c8cc4a5511a7354269177f',
    'kernel/module_signature.c': '5e1082169f0d2668d035acb059358f2adfa4a369ac97265c1a6e2902c04022ec',
    'scripts/gen_gki_modules_headers.sh': '41a8af76fe35e68680395a85856eefb31bda31189a6b6261ba989786da4253ec',
    'scripts/mod/modpost.c': '845f4714f14a7552e6b85064ef08a87cfaa4459432c2fa10c4ecd08acd505216',
    'scripts/module.lds.S': '3e8846c812669ea3b13f1ff2931b294cfc361ebca9cd0121204c6e7da3cec00e',
}
GPL_LICENSES = {'GPL', 'GPL v2', 'GPL and additional rights',
                'Dual BSD/GPL', 'Dual MIT/GPL', 'Dual MPL/GPL'}
MARKER = b'~Module signature appended~\n'


def identity(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def signature(data):
    if not data.endswith(MARKER):
        return {'marker_present': False, 'state': 'unverified', 'sig_ok': False,
                'reason': 'ENODATA: no appended signature marker'}
    length = len(data) - len(MARKER)
    if length <= 12:
        return {'marker_present': True, 'state': 'fatal', 'sig_ok': None, 'reason': 'EBADMSG: short signature info'}
    algo, hash_id, kind, signer, key, padding, size = struct.unpack_from('>BBBBB3sI', data, length - 12)
    fields = {'marker_present': True, 'signature_bytes': size, 'id_type': kind}
    if size >= length - 12:
        return {**fields, 'state': 'fatal', 'sig_ok': None, 'reason': 'EBADMSG: signature extent'}
    if kind != 2:
        return {**fields, 'state': 'unverified', 'sig_ok': False, 'reason': 'ENOPKG: unsupported signature type'}
    if algo or hash_id or signer or key or any(padding):
        return {**fields, 'state': 'fatal', 'sig_ok': None, 'reason': 'EBADMSG: nonzero PKCS7 info fields'}
    return {**fields, 'state': 'unknown', 'sig_ok': None,
            'signature_sha256': hashlib.sha256(data[length - 12 - size:length - 12]).hexdigest(),
            'reason': 'PKCS7 cryptography, supported algorithms and candidate trusted-key admission unverified'}


def capture_module(name, data):
    row = module_abi.module_record(boot_modules.MemoryModule(name, data))
    header = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)
    offset, stride, count, names_index = header[5], header[10], header[11], header[12]
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride) for i in range(count)]

    def contents(index):
        if not 0 <= index < count or sections[index][1] == 8:
            raise ValueError('Invalid module metadata section')
        start, size = sections[index][4:6]
        if start + size > len(data):
            raise ValueError('Truncated module metadata')
        return data[start:start + size]

    strings = contents(names_index)
    names = [module_abi.cstring(strings, section[0]) for section in sections]
    # ELF permits repeated unrelated relocation-section names (the original
    # arm_smmu_v3_kvm contains them). Only selected metadata must be unambiguous.
    for selected in ('.modinfo', '.symtab', '__versions', '__ksymtab', '__ksymtab_gpl'):
        if names.count(selected) > 1:
            raise ValueError('Repeated selected ELF metadata section: ' + selected)
    indices = {name: i for i, name in enumerate(names)}
    licenses = [value[8:].decode('ascii') for value in contents(indices['.modinfo']).split(b'\0')
                if value.startswith(b'license=')]
    symbol_index = indices['.symtab']
    if [i for i, section in enumerate(sections) if section[1] == 2] != [symbol_index]:
        raise ValueError('Missing/ambiguous SHT_SYMTAB metadata')
    table = contents(symbol_index)
    symbols = [struct.unpack_from('<IBBHQQ', table, i) for i in range(0, len(table), 24)]
    symbol_names = contents(sections[symbol_index][6])
    relocation = {}
    targets = {indices[name] for name in ('__ksymtab', '__ksymtab_gpl') if name in indices}
    if any(sections[i][1] != 1 or not sections[i][2] & 2 for i in targets):
        raise ValueError('Export table must be allocated PROGBITS')
    for index, section in enumerate(sections):
        if section[1] != 4 or section[7] not in targets:
            continue
        if section[6] != symbol_index or section[9] != 24 or section[5] % 24:
            raise ValueError('Unsupported export relocation table')
        body = contents(index)
        for at in range(0, len(body), 24):
            site, info, addend = struct.unpack_from('<QQq', body, at)
            location = (section[7], site)
            if location in relocation or info >> 32 >= len(symbols):
                raise ValueError('Repeated/invalid export relocation')
            relocation[location] = (info & 0xffffffff, symbols[info >> 32], addend)
    exports, slots = {}, set()
    for name_offset, _, _, section_index, value, _ in symbols:
        symbol_name = module_abi.cstring(symbol_names, name_offset)
        if not symbol_name.startswith('__ksymtab_'):
            continue
        name = symbol_name[len('__ksymtab_'):]
        if section_index not in targets or value % 12 or value + 12 > sections[section_index][5]:
            raise ValueError('Export lacks a selected PREL32 table slot')
        if name in exports or (section_index, value) in slots:
            raise ValueError('Repeated export name/table slot')
        slots.add((section_index, value))
        kind, target, addend = relocation[(section_index, value + 4)]
        if kind != 261:  # R_AARCH64_PREL32, kernel_symbol.name_offset.
            raise ValueError('Unsupported export name relocation')
        actual_name = module_abi.cstring(contents(target[3]), target[4] + addend)
        if actual_name != name:
            raise ValueError('Export symbol and relocated name differ')
        exports[name] = 'EXPORT_SYMBOL_GPL' if names[section_index] == '__ksymtab_gpl' else 'EXPORT_SYMBOL'
    if any(sections[index][5] % 12 for index in targets) or len(slots) != sum(sections[i][5] // 12 for i in targets):
        raise ValueError('Export table has uncaptured slots')
    if set(exports) != set(row['exports']):
        raise ValueError('Export classes and versioned exports differ')
    row['exports'] = {name: {**record, 'export_type': exports[name]} for name, record in row['exports'].items()}
    row.update(license_entries=licenses, selected_license=licenses[0] if licenses else 'unspecified',
               signature=signature(data))
    return row


def symbol_list(text):
    result = set()
    for line in text.splitlines():
        name = line.strip(' \t\r\v\f')
        if not name or name.startswith('#') or name == '[abi_symbol_list]':
            continue
        if not re.fullmatch(r'[A-Za-z_.$][A-Za-z_0-9.$]*', name):
            raise ValueError('Unsupported symbol list entry')
        result.add(name)
    return result


def compare(modules, candidate, unprotected, protected):
    failures, gaps, conditions = [], [], []
    by_name = {row['name']: row for row in modules}
    if not modules or len(by_name) != len(modules):
        raise ValueError('Empty/duplicate module inventory')
    exports = {name: {**record, 'owner': None} for name, record in candidate.items()
               if record['provider'] == 'vmlinux'}
    for row in modules:
        for name, record in row['exports'].items():
            if name in exports:
                raise ValueError('Conflicting selected export: ' + name)
            exports[name] = {**record, 'owner': row['name']}
    if any(record.get('export_type') not in ('EXPORT_SYMBOL', 'EXPORT_SYMBOL_GPL') for record in exports.values()):
        raise ValueError('Missing/unsupported export class')
    initial_license_taint = {row['name'] for row in modules if row['selected_license'] not in GPL_LICENSES}
    # module_augment_kernel_taints() additionally taints these exact names.
    # ndiswrapper only taints the kernel, deliberately preserving its GPL access.
    initial_name_taint = set(by_name) & {'driverloader', 'lve'}
    tainted = initial_license_taint | initial_name_taint
    # The current complete inventory has only strong imports. Weak imports need
    # ordered resolution: a refused GPL/proprietary symbol can become NULL.
    if any(kind == 'weak' for row in modules for kind in row['undefined'].values()):
        gaps.append({'reason': 'weak imports require ordered GPL/taint resolution; not qualified'})
    changed = True
    while changed:
        changed = False
        for row in modules:
            if row['name'] in tainted:
                continue
            if any(kind == 'global' and exports.get(name, {}).get('owner') in tainted
                   for name, kind in row['undefined'].items()):
                tainted.add(row['name']); changed = True
    for row in modules:
        module = row['name']
        if row['signature']['state'] == 'fatal':
            failures.append({'module': module, 'reason': row['signature']['reason']})
        elif row['signature']['sig_ok'] is None:
            gaps.append({'module': module, 'sha256': row['sha256'], 'reason': 'candidate signature authentication unresolved'})
        if unprotected:
            for name in row['exports'].keys() & protected:
                conditions.append({'module': module, 'symbol': name, 'reason': 'protected export requires sig_ok',
                                   'any_of': [{'module': module, 'sig_ok': True}]})
        for name, binding in row['undefined'].items():
            record = exports.get(name)
            if record is None:
                if binding != 'weak':
                    failures.append({'module': module, 'symbol': name, 'reason': 'missing selected export'})
                continue
            if binding == 'weak':
                # find_symbol()/inherit_taint() can return NULL before the
                # protection check. The ordered weak-import gap above is not
                # converted into a definite protection failure.
                continue
            if binding != 'weak' and module in tainted and record['export_type'] == 'EXPORT_SYMBOL_GPL':
                failures.append({'module': module, 'symbol': name, 'reason': 'GPL-only import with proprietary or inherited taint',
                                 'initial_proprietary_license': module in initial_license_taint,
                                 'forced_proprietary_module_name': module in initial_name_taint})
            if unprotected and name not in unprotected:
                alternatives = [{'module': module, 'sig_ok': True}]
                if record['owner'] is not None:
                    alternatives.append({'module': record['owner'], 'sig_ok': False})
                conditions.append({'module': module, 'symbol': name, 'owner': record['owner'],
                                   'reason': 'protected import requires authenticated consumer or unauthenticated module provider',
                                   'any_of': alternatives})
    # Necessary signature constraints are Horn clauses, not observed sig_ok.
    # Start only from source-proven non-authentication; never infer trust from a marker.
    known = {row['name']: False for row in modules if row['signature']['sig_ok'] is False}
    required = dict(known)
    changed = True
    while changed:
        changed = False
        for condition in conditions:
            choices = condition['any_of']
            if any(required.get(x['module']) == x['sig_ok'] for x in choices if x['module'] in required):
                continue
            unknown = [x for x in choices if x['module'] not in required]
            if len(unknown) == 1:
                required[unknown[0]['module']] = unknown[0]['sig_ok']; changed = True
    for condition in conditions:
        if all(x['module'] in required and required[x['module']] != x['sig_ok'] for x in condition['any_of']):
            failures.append({**condition, 'reason': 'unsatisfiable GKI signature/protection constraints'})
    return {'schema': 'ostadix.module-admission-constraints/v1',
            'scope': 'normal pinned kernel loader GPL and GKI protection constraints only',
            'passed': not failures and not gaps, 'static_constraints_passed': not failures,
            'module_count': len(modules),
            'initial_proprietary_modules': sorted(initial_license_taint | initial_name_taint),
            'initial_proprietary_license_modules': sorted(initial_license_taint),
            'forced_proprietary_name_modules': sorted(initial_name_taint),
            'proprietary_taint_closure': sorted(tainted), 'failures': failures, 'gaps': gaps,
            'signature_conditions': conditions,
            'required_signature_states': {name: value for name, value in required.items() if name not in known},
            'required_states_are_observed_sig_ok': False,
            'unprotected_symbol_count': len(unprotected), 'protected_export_count': len(protected),
            'empty_unprotected_list_disables_protection': not unprotected,
            'module_admission_qualified': False, 'runtime_abi_qualified': False, 'device_boot_qualified': False,
            'limitations': ['Signature conditions do not verify PKCS7 or reproduce candidate keyring/crypto admission.',
                           'Necessary whole-inventory constraints do not prove module load order or successful initialization.',
                           'Custom SukiSU symbol rewriting and loader behavior remain outside this stock-loader check.']}


def audit(args, pins):
    def read(path):
        # Preserve /proc/PID/root namespace traversal for the end recheck.
        data = path.read_bytes(); record = identity(data); key = str(path.absolute())
        if key in pins and pins[key] != record:
            raise ValueError('Input changed: ' + key)
        pins[key] = record
        return data
    for path in (Path(__file__), Path(module_abi.__file__), Path(boot_modules.__file__)):
        read(path)
    for name, expected in SOURCE_PINS.items():
        if identity(read(args.kernel_source / name))['sha256'] != expected:
            raise ValueError('Pinned loader source differs: ' + name)
    inventory = json.loads(read(args.inventory))['modules']
    build = json.loads(read(args.candidate_build))
    if build['kernel_source_commit'] != COMMIT:
        raise ValueError('Candidate loader source profile differs')
    for path, name in ((args.config, 'candidate.config'), (args.symvers, 'Module.symvers'), (args.unprotected, 'abi_symbollist.raw')):
        if identity(read(path)) != build['artifacts'][name]:
            raise ValueError('Candidate artifact differs: ' + name)
    config = read(args.config).decode()
    for option in ('MODULES', 'MODVERSIONS', 'HAVE_ARCH_PREL32_RELOCATIONS', 'MODULE_SIG', 'MODULE_SIG_PROTECT'):
        if config.splitlines().count('CONFIG_' + option + '=y') != 1:
            raise ValueError('Unsupported candidate configuration: ' + option)
    if 'CONFIG_MODULE_SIG_FORCE=y' in config.splitlines():
        raise ValueError('Forced signatures conflict with selected protection profile')
    if config.splitlines().count('CONFIG_UNUSED_KSYMS_WHITELIST="abi_symbollist.raw"') != 1:
        raise ValueError('Candidate unprotected symbol-list binding differs')
    selected = {row['name']: row for row in inventory}
    if len(selected) != len(inventory) or not selected:
        raise ValueError('Empty/duplicate selected module inventory')
    wanted = {row['sha256'] for row in inventory}
    found, origins = {}, {}
    def collect(name, data, origin):
        if identity(data)['sha256'] not in wanted:
            return
        try:
            row = capture_module(name, data)
        except (ValueError, KeyError, struct.error) as error:
            raise ValueError('Selected module capture failed: ' + name + ': ' + str(error)) from error
        expected = selected[row['name']]
        for key in ('sha256', 'bytes', 'name', 'imports', 'undefined', 'vermagic', 'signature_present'):
            if row[key] != expected[key]:
                raise ValueError('Selected module metadata differs: ' + row['name'] + '/' + key)
        if {name: {k: v for k, v in export.items() if k != 'export_type'} for name, export in row['exports'].items()} != expected['exports']:
            raise ValueError('Selected module exports differ: ' + row['name'])
        found[row['name']] = row
        origins.setdefault(row['name'], []).append(origin)
    paths = list(args.module_file)
    for root in args.module_root:
        paths.extend(sorted(root.glob('*.ko')))
    for path in paths:
        collect(path.name, read(path), {'file': str(path.absolute())})
    for path in args.boot_image:
        encoded = read(path)
        raw = gzip.decompress(encoded) if encoded[:2] == b'\x1f\x8b' else encoded
        raw_sha256 = identity(raw)['sha256']
        for fragment in boot_modules.fragments(raw):
            compressed = bytes(boot_modules.span(raw, fragment['offset'], fragment['bytes']))
            if compressed[:6] in (b'070701', b'070702'):
                archive = compressed
            elif compressed[:2] == b'\x1f\x8b':
                archive = gzip.decompress(compressed)
            elif compressed[:4] in (b'\x02\x21\x4c\x18', b'\x04\x22\x4d\x18') and args.lz4 is not None:
                read(args.lz4)
                archive = subprocess.run([str(args.lz4), '-d', '-c', '-'], input=compressed,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
            else:
                raise ValueError('Unsupported original boot ramdisk compression')
            for member, content in boot_modules.cpio_members(archive):
                if member['path'].endswith('.ko'):
                    if not stat.S_ISREG(member['mode']) or member['links'] != 1 or not member['bytes']:
                        raise ValueError('Boot module is not a nonempty regular standalone CPIO entry')
                    collect(member['path'], bytes(content), {'image': str(path.absolute()),
                        'raw_sha256': raw_sha256, 'fragment': fragment['index'], 'member': member})
    missing = sorted(set(selected) - set(found))
    result = compare(list(found.values()), module_abi.read_symvers(read(args.symvers).decode()),
                     symbol_list(read(args.unprotected).decode()),
                     symbol_list(read(args.kernel_source / 'android/abi_gki_protected_exports_aarch64').decode()))
    result.update(source_commit=COMMIT, input_identity=pins, selected_module_count=len(selected),
                  captured_module_count=len(found), missing_modules=missing, capture_complete=not missing,
                  modules=[{k: v for k, v in row.items() if k not in ('imports', 'undefined', 'vermagic', 'depends')}
                           | {'origins': origins[name]} for name, row in sorted(found.items())])
    if missing:
        result['passed'] = result['static_constraints_passed'] = False
        result['failures'].append({'reason': 'selected module bytes missing', 'modules': missing})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('inventory', 'candidate-build', 'symvers', 'config', 'unprotected', 'kernel-source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--module-root', type=Path, action='append', default=[])
    parser.add_argument('--module-file', type=Path, action='append', default=[])
    parser.add_argument('--boot-image', type=Path, action='append', default=[])
    parser.add_argument('--lz4', type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('Output must be a new file')
    pins = {}
    try:
        result = audit(args, pins)
    except (OSError, ValueError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as error:
        result = {'schema': 'ostadix.module-admission-constraints/v1',
                  'passed': False, 'static_constraints_passed': False,
                  'capture_complete': False, 'failures': [{'reason': str(error)}],
                  'module_admission_qualified': False, 'runtime_abi_qualified': False,
                  'device_boot_qualified': False}
    result['command'] = sys.argv
    result['input_identity'] = pins
    changed = []
    for path, expected in pins.items():
        try:
            unchanged = identity(Path(path).read_bytes()) == expected
        except OSError:
            unchanged = False
        if not unchanged:
            changed.append(path)
    result['final_identity_check'] = {'unchanged': not changed, 'changed_files': changed}
    if changed:
        result['passed'] = result['static_constraints_passed'] = False
        result['failures'].append({'reason': 'input identities changed', 'files': changed})
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2, sort_keys=True); stream.write('\n')
    if not result['passed']:
        raise SystemExit('Module admission remains failed or unresolved; see output')


if __name__ == '__main__':
    main()
