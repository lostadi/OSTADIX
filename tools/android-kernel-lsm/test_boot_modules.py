#!/usr/bin/env python3
"""Inert format/profile controls; no device or executable module loading."""
import copy
import struct
import unittest

import boot_modules as boot


def member(name, content=b'', mode=0o100644, magic=b'070701'):
    encoded = name.encode() + b'\0'
    fields = [1, mode, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(encoded),
              sum(content) if magic == b'070702' else 0]
    header = magic + ''.join(f'{v:08x}' for v in fields).encode() + encoded
    header += bytes((-len(header)) % 4)
    return header + content + bytes((-len(content)) % 4)


def archive():
    return member('lib/modules/modules.load', b'device.ko\n') + member('TRAILER!!!')


def image():
    payload = archive()
    header = bytearray(2128)
    header[:8] = b'VNDRBOOT'
    for at, value in [(8, 4), (12, 2048), (24, len(payload)), (2096, 2128),
                      (2112, 108), (2116, 1), (2120, 108)]:
        struct.pack_into('<I', header, at, value)
    header += bytes(4096 - len(header))
    table = struct.pack('<III32s16I', len(payload), 0, 1, b'default', *([0] * 16))
    return header + payload + bytes((-len(payload)) % 2048) + table + bytes(2048 - len(table))


class BootModulesTests(unittest.TestCase):
    def test_independent_newc_payload_and_vendor_geometry(self):
        raw = image()
        fragments = boot.fragments(raw)
        self.assertEqual(fragments[0]['offset'], 4096)
        files = list(boot.cpio_members(bytes(boot.span(raw, 4096, fragments[0]['bytes']))))
        self.assertEqual(files[0][0]['path'], 'lib/modules/modules.load')
        self.assertEqual(bytes(files[0][1]), b'device.ko\n')

    def test_truncated_and_overlapping_vendor_extents_rejected(self):
        raw = image()
        for offset, value in [(12, 1000), (2096, 2127), (2112, 109), (2116, 2), (2120, 112), (24, 999999)]:
            changed = bytearray(raw)
            struct.pack_into('<I', changed, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                boot.fragments(changed)
        with self.assertRaises(ValueError):
            boot.fragments(raw[:-1])

    def test_duplicate_and_unsafe_paths_rejected(self):
        for names in [('x', 'x'), ('../outside',), ('/absolute',), ('a/../b',), ('a//b',)]:
            data = b''.join(member(name) for name in names) + member('TRAILER!!!')
            with self.subTest(names=names), self.assertRaises(ValueError):
                list(boot.cpio_members(data))

    def test_missing_trailer_and_hidden_second_archive_rejected(self):
        for data in [member('file'), archive() + member('extra') + member('TRAILER!!!'), archive()[:-1]]:
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                list(boot.cpio_members(data))

    def test_crc_archive_checks_real_member_bytes(self):
        data = member('data', b'abc', magic=b'070702') + member('TRAILER!!!')
        self.assertEqual(bytes(list(boot.cpio_members(data))[0][1]), b'abc')
        changed = bytearray(data)
        changed[data.index(b'abc')] ^= 1
        with self.assertRaises(ValueError):
            list(boot.cpio_members(changed))

    def test_explicit_profile_retains_alternative_and_rejects_mismatch(self):
        modules = [{'name': 'default', 'origin': {'member': {'path': 'lib/modules/a.ko'}}},
                   {'name': 'alternate', 'origin': {'member': {'path': 'lib/modules/6.6_16k/a.ko'}}}]
        chosen, excluded = boot.select(modules, 'lib/modules', 4096)
        self.assertEqual(chosen, [modules[0]])
        self.assertEqual(excluded, [modules[1]])
        with self.assertRaises(ValueError):
            boot.select(modules, 'lib/modules/6.6_16k', 4096)
        self.assertEqual(boot.select(modules, 'lib/modules/6.6_16k', 16384)[0], [modules[1]])
        with self.assertRaises(ValueError):
            boot.select(modules, 'lib/modules/missing', 4096)

    def test_duplicate_module_hash_must_match_exactly(self):
        module = {'name': 'module', 'sha256': '0' * 64}
        rows, duplicates = boot.combine([module], [copy.deepcopy(module)])
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(duplicates), 1)
        with self.assertRaises(ValueError):
            boot.combine([module], [{'name': 'module', 'sha256': '1' * 64}])

    def test_load_list_cannot_omit_missing_provider_file(self):
        item = {'path': 'lib/modules/modules.load', 'sha256': '0' * 64,
                'text': 'a.ko\n'}
        images = [{'fragments': [{'members': [item]}]}]
        selected = [{'file_name': 'a.ko'}, {'file_name': 'optional.ko'}]
        result = boot.load_list(images, 'lib/modules', 'modules.load', selected)
        self.assertEqual(result['unlisted_retained_modules'], ['optional.ko'])
        for text in ['a.ko\nmissing.ko\n', 'a.ko\na.ko\n', '']:
            item['text'] = text
            with self.assertRaises(ValueError):
                boot.load_list(images, 'lib/modules', 'modules.load', selected)


if __name__ == '__main__':
    unittest.main()
