#!/usr/bin/env python3
"""Compare named kernel BTF records and their complete referenced type graphs.

This is additional static evidence, not a waiver for module CRC failures or a
device qualification. Input files may be raw BTF or ELF vmlinux with .BTF.
Requires bpftool; its identity and both complete input digests are recorded.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


KINDS = {'INT', 'PTR', 'ARRAY', 'STRUCT', 'UNION', 'ENUM', 'FWD',
         'TYPEDEF', 'VOLATILE', 'CONST', 'RESTRICT', 'FUNC', 'FUNC_PROTO',
         'VAR', 'DATASEC', 'FLOAT', 'DECL_TAG', 'TYPE_TAG', 'ENUM64'}
REFERENCES = {'type_id', 'ret_type_id', 'index_type_id'}


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


class Types:
    def __init__(self, document):
        if not isinstance(document, dict) or set(document) != {'types'}:
            raise ValueError('Expected a bpftool raw BTF type document')
        self.records = {0: {'kind': 'VOID', 'name': '(anon)'}}
        self.named = defaultdict(list)
        if not isinstance(document['types'], list) or not document['types']:
            raise ValueError('Empty or invalid BTF inventory')
        for item in document['types']:
            if not isinstance(item, dict):
                raise ValueError('Invalid BTF record')
            identifier = item.get('id')
            if type(identifier) is not int or identifier <= 0 or identifier in self.records:
                raise ValueError('Invalid or duplicate BTF id')
            if item.get('kind') not in KINDS or not isinstance(item.get('name'), str):
                raise ValueError('Unknown BTF kind or invalid name')
            record = {key: value for key, value in item.items() if key != 'id'}
            self.records[identifier] = record
            if record['name'] and record['name'] != '(anon)':
                self.named[(record['kind'], record['name'])].append(identifier)
        if not self.named:
            raise ValueError('BTF has no named records to compare')
        for record in self.records.values():
            self._validate_refs(record)

    def _validate_refs(self, value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in REFERENCES:
                    if type(child) is not int or child not in self.records:
                        raise ValueError(f'Unresolved BTF type reference: {key}={child}')
                elif key == 'id' or key.endswith('_id'):
                    raise ValueError(f'Unknown BTF identity field: {key}')
                else:
                    self._validate_refs(child)
        elif isinstance(value, list):
            for child in value:
                self._validate_refs(child)


class Equivalence:
    """Coinductive graph comparison, independent of producer-assigned type IDs."""
    def __init__(self, original, candidate):
        self.original = original
        self.candidate = candidate
        self.proved = set()

    def equal(self, left, right):
        pending = [(left, right)]
        visited = set()
        while pending:
            pair = pending.pop()
            if pair in visited or pair in self.proved:
                continue
            visited.add(pair)
            if not self._fields(self.original.records[pair[0]],
                                self.candidate.records[pair[1]], pending):
                # A speculative cycle is not a proof: commit nothing on failure.
                return False
        self.proved.update(visited)
        return True

    def _fields(self, left, right, pending):
        if type(left) is not type(right):
            return False
        if isinstance(left, dict):
            if left.keys() != right.keys():
                return False
            for key in left:
                if key in REFERENCES:
                    pending.append((left[key], right[key]))
                elif not self._fields(left[key], right[key], pending):
                    return False
            return True
        if isinstance(left, list):
            return len(left) == len(right) and all(
                self._fields(a, b, pending) for a, b in zip(left, right))
        return left == right


def compare(original, candidate):
    relation = Equivalence(original, candidate)
    failures = []
    matched = 0
    for (kind, name), original_ids in sorted(original.named.items()):
        candidate_ids = list(candidate.named.get((kind, name), []))
        if len(original_ids) != len(candidate_ids):
            failures.append({'kind': kind, 'name': name, 'reason': 'named record count changed',
                             'original_ids': original_ids, 'candidate_ids': candidate_ids})
            continue
        for original_id in original_ids:
            match = next((i for i, candidate_id in enumerate(candidate_ids)
                          if relation.equal(original_id, candidate_id)), None)
            if match is None:
                failures.append({'kind': kind, 'name': name, 'reason': 'referenced type graph changed',
                                 'original_id': original_id, 'candidate_ids': candidate_ids})
            else:
                matched += 1
                candidate_ids.pop(match)
    added = [{'kind': kind, 'name': name, 'count': len(ids)}
             for (kind, name), ids in sorted(candidate.named.items())
             if (kind, name) not in original.named]
    return {'scope': 'exact preservation of original named BTF records and recursively referenced metadata',
            'named_btf_preserved': not failures,
            'original_records': len(original.records) - 1,
            'candidate_records': len(candidate.records) - 1,
            'original_named_records': sum(map(len, original.named.values())),
            'matched_named_records': matched, 'failures': failures, 'added_named_records': added,
            'module_abi_qualified': False, 'device_boot_qualified': False,
            'limitations': ['BTF does not encode every source type or kernel symbol',
                            'Function bodies, dynamic symbol lookup, CFI type hashes, module signatures and runtime behavior are not compared',
                            'Exact metadata equality is conservative; even parameter-name changes require review',
                            'This result cannot override missing module version records or other qualification failures']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--bpftool', default='bpftool')
    args = parser.parse_args()
    tool = shutil.which(args.bpftool)
    if tool is None:
        raise SystemExit('bpftool is required')
    inputs = {key: {'sha256': digest(path), 'bytes': path.stat().st_size}
              for key, path in [('original', args.original), ('candidate', args.candidate)]}
    tool_identity = {'sha256': digest(tool),
                     'version': subprocess.check_output([tool, 'version'], text=True).strip()}
    commands = [[tool, '-j', 'btf', 'dump', 'file', str(path.resolve()), 'format', 'raw']
                for path in [args.original, args.candidate]]
    original, candidate = [Types(json.loads(subprocess.check_output(command)))
                           for command in commands]
    result = compare(original, candidate)
    for name, path in [('original', args.original), ('candidate', args.candidate)]:
        if digest(path) != inputs[name]['sha256']:
            raise SystemExit(f'Input changed during comparison: {name}')
    if digest(tool) != tool_identity['sha256']:
        raise SystemExit('bpftool changed during comparison')
    result.update(schema=1, inputs=inputs, bpftool=tool_identity, commands=commands)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps({key: result[key] for key in
                      ['named_btf_preserved', 'original_named_records', 'matched_named_records']}))
    raise SystemExit(0 if result['named_btf_preserved'] else 1)


if __name__ == '__main__':
    main()
