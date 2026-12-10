#!/usr/bin/env python3
"""Compare kernel-owned symbol names without publishing runtime addresses.

This is a conservative name-resolution check for retained modules that also
resolve symbols outside the versioned export table. It is not an ABI check.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re


def records(data):
    result, excluded = [], 0
    for number, line in enumerate(data.decode('ascii').splitlines(), 1):
        parts = line.split()
        if (len(parts) not in (3, 4)
                or re.fullmatch(r'[0-9a-fA-F]{16}', parts[0]) is None
                or re.fullmatch(r'[A-Za-z?]', parts[1]) is None):
            raise ValueError(f'Malformed ARM64 symbol-table line {number}')
        if len(parts) == 4:
            if re.fullmatch(r'\[[^\[\]\s]+\]', parts[3]) is None:
                raise ValueError(f'Malformed module attribution on line {number}')
            excluded += 1
            continue
        if excluded:
            raise ValueError('Unattributed symbol appears after the runtime module boundary')
        if any(ord(c) < 33 or ord(c) > 126 for c in parts[2]):
            raise ValueError(f'Invalid symbol name on line {number}')
        result.append({'name': parts[2], 'kind': parts[1]})
    names = {row['name'] for row in result}
    if not {'_text', '_end', 'start_kernel'} <= names:
        raise ValueError('Kernel symbol table lacks required identity anchors')
    return result, excluded


def snapshot(data):
    rows, excluded = records(data)
    return {'schema': 1, 'source': 'kernel-owned /proc/kallsyms entries in original order',
            'input_sha256': hashlib.sha256(data).hexdigest(),
            'input_bytes': len(data), 'excluded_module_entries': excluded,
            'addresses_retained': False, 'symbols': rows}


def loader_key(name):
    # Exact normalization in the pinned ksuinit loader: '$' takes precedence
    # over '.llvm.', regardless of which appears earlier in the string.
    if '$' in name:
        return name.split('$', 1)[0]
    return name.split('.llvm.', 1)[0]


def groups(rows, key):
    result = defaultdict(list)
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {'name', 'kind'}
                or not isinstance(row['name'], str) or not row['name']
                or any(ord(c) < 33 or ord(c) > 126 for c in row['name'])
                or not isinstance(row['kind'], str)
                or re.fullmatch(r'[A-Za-z?]', row['kind']) is None):
            raise ValueError('Malformed address-free symbol record')
        result[key(row['name'])].append(row)
    if not {'_text', '_end', 'start_kernel'} <= {r['name'] for r in rows}:
        raise ValueError('Symbol inventory lacks required identity anchors')
    return result


def compare(original, candidate):
    failures = []
    # Compare both exact lookup and the retained loader's first-match groups.
    # Equality of each ordered group is deliberately stricter than presence.
    for mode, key in [('exact', lambda name: name), ('ksuinit', loader_key)]:
        before, after = groups(original, key), groups(candidate, key)
        for name, rows in sorted(before.items()):
            if after.get(name) != rows:
                failures.append({'lookup': mode, 'key': name,
                                 'original': rows, 'candidate': after.get(name, [])})
    old_names = {row['name'] for row in original}
    return {'symbol_names_preserved': not failures,
            'original_kernel_entries': len(original), 'candidate_kernel_entries': len(candidate),
            'failures': failures,
            'added_names': sorted({row['name'] for row in candidate} - old_names),
            'scope': 'exact symbol names/types/counts and ordered ksuinit normalization groups',
            'module_abi_qualified': False, 'device_boot_qualified': False,
            'limitations': [
                'Names and symbol kinds do not establish data layout, calling convention, CFI hashes or function behavior.',
                'Equal duplicate names/types cannot establish which function body a lookup selects.',
                'System.map may retain symbols omitted from runtime kallsyms; extra group members require review.',
                'Other dynamic lookup algorithms and runtime module-loading order are not qualified.',
                'This check cannot waive missing module versions, type changes or recovery requirements.']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    capture = commands.add_parser('snapshot')
    capture.add_argument('--kallsyms', type=Path, required=True)
    check = commands.add_parser('compare')
    check.add_argument('--original', type=Path, required=True)
    check.add_argument('--system-map', type=Path, required=True)
    for command in (capture, check):
        command.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.action == 'snapshot':
        result = snapshot(args.kallsyms.read_bytes())
    else:
        original_data = args.original.read_bytes()
        candidate_data = args.system_map.read_bytes()
        original = json.loads(original_data)
        if original.get('schema') != 1 or original.get('addresses_retained') is not False:
            raise ValueError('Expected an address-free original symbol snapshot')
        candidate, excluded = records(candidate_data)
        if excluded:
            raise ValueError('Candidate System.map unexpectedly contains runtime modules')
        result = compare(original['symbols'], candidate)
        result['input_sha256'] = {
            'original': hashlib.sha256(original_data).hexdigest(),
            'system_map': hashlib.sha256(candidate_data).hexdigest()}
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    if args.action == 'compare' and not result['symbol_names_preserved']:
        raise SystemExit('Kernel symbol-name comparison failed; see output')


if __name__ == '__main__':
    main()
