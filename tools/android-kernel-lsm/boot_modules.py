#!/usr/bin/env python3
"""Inventory original vendor_boot v3/v4 module providers without extraction.

Accept raw images or their gzip backups. Every fragment and module is retained;
selection uses an explicit observed page size and module directory. This reads
local backups only, never mounts, loads modules, writes partitions or qualifies
boot/runtime ABI. LZ4 decoding requires a caller-selected lz4 executable.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess

import module_abi


def digest(data):
    return hashlib.sha256(data).hexdigest()


def span(data, offset, size):
    if offset < 0 or size < 0 or offset + size > len(data):
        raise ValueError('Image/archive member outside declared extent')
    return memoryview(data)[offset:offset + size]


def u32(data, offset):
    return struct.unpack('<I', span(data, offset, 4))[0]


def align(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def fragments(raw):
    if raw[:8] != b'VNDRBOOT':
        raise ValueError('Expected an original Android vendor boot image')
    version, page = u32(raw, 8), u32(raw, 12)
    if version not in (3, 4) or page < 512 or page & (page - 1):
        raise ValueError('Unsupported vendor header version/page geometry')
    header, ramdisk, dtb = u32(raw, 2096), u32(raw, 24), u32(raw, 2100)
    if header != (2128 if version == 4 else 2112):
        raise ValueError('Unexpected vendor header size')
    start = align(header, page)
    span(raw, start, ramdisk)
    span(raw, start + align(ramdisk, page), dtb)
    if version == 3:
        return [{'index': 0, 'name': '', 'type': 1, 'board_id': [],
                 'offset': start, 'bytes': ramdisk}]
    table_bytes, count, stride = (u32(raw, p) for p in (2112, 2116, 2120))
    if not count or stride != 108 or table_bytes != count * stride:
        raise ValueError('Unsupported vendor ramdisk table geometry')
    table = start + align(ramdisk, page) + align(dtb, page)
    span(raw, table, table_bytes)
    span(raw, table + align(table_bytes, page), u32(raw, 2124))
    result, extents = [], []
    for index in range(count):
        cursor = table + stride * index
        size, offset, kind = (u32(raw, cursor + p) for p in (0, 4, 8))
        name = bytes(span(raw, cursor + 12, 32))
        if b'\0' not in name or not size or offset + size > ramdisk:
            raise ValueError('Invalid vendor fragment name/extent')
        if kind not in (0, 1, 2, 3):
            raise ValueError('Unknown vendor ramdisk type')
        extents.append((offset, offset + size))
        result.append({'index': index, 'name': name.split(b'\0')[0].decode('ascii'),
                       'type': kind, 'board_id': list(struct.unpack('<16I', span(raw, cursor + 44, 64))),
                       'offset': start + offset, 'bytes': size})
    # Every ramdisk byte must have exactly one declared fragment owner.
    cursor = 0
    for begin, end in sorted(extents):
        if begin != cursor:
            raise ValueError('Overlapping or unowned vendor ramdisk bytes')
        cursor = end
    if cursor != ramdisk:
        raise ValueError('Unowned vendor ramdisk tail')
    return result


def cpio_members(data):
    cursor, names, trailer = 0, set(), False
    while cursor < len(data):
        if not any(memoryview(data)[cursor:]):
            break
        header = bytes(span(data, cursor, 110))
        if header[:6] not in (b'070701', b'070702'):
            raise ValueError('Expected newc/crc CPIO header')
        if re.fullmatch(rb'[0-9a-fA-F]{104}', header[6:]) is None:
            raise ValueError('Invalid CPIO hexadecimal fields')
        try:
            values = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        except ValueError as error:
            raise ValueError('Invalid CPIO numeric field') from error
        inode, mode, _, _, links, _, size, _, _, _, _, name_size, checksum = values
        if name_size < 1:
            raise ValueError('Empty CPIO member name')
        name_bytes = bytes(span(data, cursor + 110, name_size))
        if name_bytes[-1:] != b'\0' or b'\0' in name_bytes[:-1]:
            raise ValueError('Invalid CPIO name terminator')
        name = name_bytes[:-1].decode('utf-8')
        start = align(cursor + 110 + name_size, 4)
        content = span(data, start, size)
        cursor = align(start + size, 4)
        if header[:6] == b'070702' and sum(content) & 0xffffffff != checksum:
            raise ValueError('CPIO CRC mismatch')
        if name == 'TRAILER!!!':
            if size:
                raise ValueError('CPIO trailer has data')
            trailer = True
            if any(memoryview(data)[cursor:]):
                raise ValueError('Concatenated/extra CPIO archive requires explicit overlay handling')
            break
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or str(path) != name or name in names:
            raise ValueError('Unsafe, noncanonical or duplicate CPIO member path')
        names.add(name)
        yield {'path': name, 'mode': mode, 'inode': inode, 'links': links,
               'offset': start, 'bytes': size, 'sha256': digest(content)}, content
    if not trailer:
        raise ValueError('CPIO trailer missing')


class MemoryModule:
    def __init__(self, name, data):
        self.name, self.data = PurePosixPath(name).name, data

    def read_bytes(self):
        return bytes(self.data)


def inspect_image(path, lz4):
    encoded = path.read_bytes()
    raw = gzip.decompress(encoded) if encoded[:2] == b'\x1f\x8b' else encoded
    result = {'path': str(path.resolve()), 'encoded_bytes': len(encoded),
              'encoded_sha256': digest(encoded), 'raw_bytes': len(raw),
              'raw_sha256': digest(raw), 'fragments': []}
    modules = []
    for fragment in fragments(raw):
        compressed = bytes(span(raw, fragment['offset'], fragment['bytes']))
        if compressed[:6] in (b'070701', b'070702'):
            archive, codec = compressed, 'uncompressed-newc'
        elif compressed[:2] == b'\x1f\x8b':
            archive, codec = gzip.decompress(compressed), 'gzip'
        elif compressed[:4] in (b'\x02\x21\x4c\x18', b'\x04\x22\x4d\x18'):
            child = subprocess.run([str(lz4), '-d', '-c', '-'], input=compressed,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            archive, codec = child.stdout, 'lz4'
        else:
            raise ValueError('Unsupported vendor ramdisk compression')
        record = {**fragment, 'compression': codec, 'sha256': digest(compressed),
                  'cpio_sha256': digest(archive), 'cpio_bytes': len(archive), 'members': []}
        for member, content in cpio_members(archive):
            record['members'].append(member)
            name = member['path']
            if name.endswith('.ko'):
                if not stat.S_ISREG(member['mode']) or member['links'] != 1 or not member['bytes']:
                    raise ValueError('Module requires a nonempty regular CPIO member without hardlinks')
                module = module_abi.module_record(MemoryModule(name, content))
                modules.append({**module, 'group': 'boot', 'origin': {
                    'image_sha256': result['raw_sha256'], 'image_path': result['path'],
                    'fragment': fragment['index'], 'fragment_name': fragment['name'],
                    'fragment_sha256': record['sha256'], 'member': member}})
            elif (PurePosixPath(name).name.startswith('modules.')
                  and not name.endswith('.bin') and stat.S_ISREG(member['mode'])):
                member['text'] = bytes(content).decode('utf-8')
        result['fragments'].append(record)
    return result, modules


def select(modules, directory, page_size):
    if page_size not in (4096, 16384, 65536):
        raise ValueError('Unsupported observed ARM64 page size')
    path = PurePosixPath(directory)
    if path.is_absolute() or '..' in path.parts or str(path) != directory:
        raise ValueError('Module directory must be a canonical CPIO-relative path')
    suffix = re.search(r'_(16|64)k$', path.name)
    if suffix and int(suffix.group(1)) * 1024 != page_size:
        raise ValueError('Selected module directory conflicts with observed page size')
    chosen, excluded = [], []
    for module in modules:
        (chosen if str(PurePosixPath(module['origin']['member']['path']).parent) == directory
         else excluded).append(module)
    if not chosen:
        raise ValueError('Selected module directory has no modules')
    return chosen, excluded


def combine(previous, selected):
    combined, duplicates = {}, []
    for module in [*previous, *selected]:
        if module['name'] in combined:
            old = combined[module['name']]
            if old['sha256'] != module['sha256']:
                raise ValueError('Conflicting original providers: ' + module['name'])
            duplicates.append({'name': module['name'], 'sha256': module['sha256'],
                               'additional_origin': module.get('origin')})
        else:
            combined[module['name']] = module
    return list(combined.values()), duplicates


def load_list(images, directory, filename, selected):
    if PurePosixPath(filename).name != filename or not filename.startswith('modules.load'):
        raise ValueError('Explicit load list must be a modules.load basename')
    path = directory + '/' + filename
    records = [member for image in images for fragment in image['fragments']
               for member in fragment['members'] if member['path'] == path]
    if not records or len({r['sha256'] for r in records}) != 1:
        raise ValueError('Missing or conflicting selected module load list')
    rows = [line.strip() for line in records[0]['text'].splitlines()
            if line.strip() and not line.lstrip().startswith('#')]
    available = {module['file_name'] for module in selected}
    if not rows or len(rows) != len(set(rows)) or any(name not in available for name in rows):
        raise ValueError('Selected load list has duplicate or unavailable module members')
    return {'path': path, 'sha256': records[0]['sha256'], 'members': rows,
            'unlisted_retained_modules': sorted(available - set(rows))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, action='append', required=True)
    parser.add_argument('--lz4', type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument('--module-directory', required=True)
    parser.add_argument('--load-list', default='modules.load')
    parser.add_argument('--page-size', type=int, required=True)
    parser.add_argument('--runtime-profile', type=Path, required=True,
                        help='Retained read-only uname/getconf evidence; its first two lines are kernel release and page size')
    parser.add_argument('--base-inventory', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError('Output must be new')
    inputs = [*args.image, args.lz4, args.runtime_profile, args.base_inventory,
              Path(__file__), Path(module_abi.__file__)]
    before = {str(p.resolve()): digest(p.read_bytes()) for p in inputs}
    profile = args.runtime_profile.read_text().splitlines()
    if len(profile) < 2 or int(profile[1]) != args.page_size or not re.fullmatch(r'\d+\.\d+\..+', profile[0]):
        raise ValueError('Observed runtime profile differs from selected page size')
    images, all_modules = [], []
    for path in args.image:
        image, modules = inspect_image(path, args.lz4)
        images.append(image)
        all_modules.extend(modules)
    chosen, excluded = select(all_modules, args.module_directory, args.page_size)
    listed = load_list(images, args.module_directory, args.load_list, chosen)
    modules, duplicates = combine(json.loads(args.base_inventory.read_text())['modules'], chosen)
    if any(digest(Path(p).read_bytes()) != value for p, value in before.items()):
        raise ValueError('Inventory inputs changed during capture')
    result = {'schema': 1, 'scope': 'Original module inventory; caller-selected observed profile, no runtime ABI/boot qualification',
              'input_sha256': before, 'images': images, 'all_ramdisk_modules': all_modules,
              'selection': {'kernel_release': profile[0], 'page_size': args.page_size,
                            'module_directory': args.module_directory, 'selected': len(chosen),
                            'load_list': listed,
                            'excluded': [{'name': m['name'], 'sha256': m['sha256'], 'origin': m['origin']} for m in excluded],
                            'identical_duplicates': duplicates}, 'modules': modules,
              'runtime_abi_qualified': False, 'device_boot_qualified': False}
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
