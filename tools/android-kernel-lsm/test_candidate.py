#!/usr/bin/env python3
"""Fail-closed tests for kernel candidate inputs and module provider matching."""
import copy
from pathlib import Path
import tempfile
import unittest

import build_candidate as build
import module_abi as abi


MAGIC = 'test SMP preempt mod_unload modversions aarch64'


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.modules = [{
            'name': 'retained', 'group': 'gki', 'vermagic': MAGIC,
            'imports': {'module_layout': 123, 'kernel_api': 456},
            'undefined': {'kernel_api': 'global'},
            'exports': {'gki_api': {'crc': 789, 'namespace': ''}},
            'import_namespaces': [],
        }, {
            'name': 'device', 'group': 'vendor', 'vermagic': MAGIC,
            'imports': {'module_layout': 123, 'gki_api': 789},
            'undefined': {'gki_api': 'global'},
            'exports': {}, 'import_namespaces': [],
        }]
        self.candidate = abi.read_symvers(
            '0x7b\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\n'
            '0x1c8\tkernel_api\tvmlinux\tEXPORT_SYMBOL\n'
            '0x315\tgki_api\tdrivers/retained\tEXPORT_SYMBOL\n')

    def test_actual_retained_providers_pass(self):
        self.assertTrue(abi.compare(self.modules, self.candidate, MAGIC)['passed'])

    def test_rebuilt_uninstalled_provider_cannot_satisfy_import(self):
        self.modules[0]['exports'] = {}
        result = abi.compare(self.modules, self.candidate, MAGIC)
        self.assertFalse(result['passed'])
        self.assertEqual(result['failures'][0]['reason'], 'missing export')

    def test_actual_provider_crc_wins_over_rebuilt_module(self):
        self.candidate['gki_api']['crc'] = 999
        self.assertTrue(abi.compare(self.modules, self.candidate, MAGIC)['passed'])
        self.modules[0]['exports']['gki_api']['crc'] = 1000
        self.assertFalse(abi.compare(self.modules, self.candidate, MAGIC)['passed'])

    def test_missing_kernel_export_rejected(self):
        del self.candidate['kernel_api']
        self.assertFalse(abi.compare(self.modules, self.candidate, MAGIC)['passed'])

    def test_kernel_crc_mismatch_rejected(self):
        self.candidate['kernel_api']['crc'] ^= 1
        self.assertFalse(abi.compare(self.modules, self.candidate, MAGIC)['passed'])

    def test_namespace_import_required(self):
        self.candidate['kernel_api']['namespace'] = 'EXPECTED'
        self.assertFalse(abi.compare(self.modules, self.candidate, MAGIC)['passed'])
        self.modules[0]['import_namespaces'] = ['EXPECTED']
        self.assertTrue(abi.compare(self.modules, self.candidate, MAGIC)['passed'])

    def test_versions_ignore_release_only_as_original_loader_does(self):
        self.modules[0]['vermagic'] = MAGIC.replace('test ', 'vendor-build ')
        self.assertTrue(abi.compare(self.modules, self.candidate, MAGIC)['passed'])
        self.modules[0]['vermagic'] = MAGIC.replace(' preempt', '')
        self.assertFalse(abi.compare(self.modules, self.candidate, MAGIC)['passed'])

    def test_missing_module_layout_rejected(self):
        del self.modules[0]['imports']['module_layout']
        self.assertFalse(abi.compare(self.modules, self.candidate, MAGIC)['passed'])

    def test_empty_inventory_rejected(self):
        self.assertFalse(abi.compare([], self.candidate, MAGIC)['passed'])

    def test_unversioned_undefined_symbol_rejected(self):
        self.modules[0]['undefined']['omitted'] = 'global'
        self.assertFalse(abi.compare(self.modules, self.candidate, MAGIC)['passed'])

    def test_duplicate_providers_rejected(self):
        self.modules[1]['exports'] = copy.deepcopy(self.modules[0]['exports'])
        with self.assertRaises(ValueError):
            abi.compare(self.modules, self.candidate, MAGIC)

    def test_config_edits_preserve_unrelated_hardening(self):
        original = 'CONFIG_CFI_CLANG=y\n# CONFIG_SECURITY_OSTADIX is not set\n'
        changed = build.set_config(original, {'CONFIG_SECURITY_OSTADIX': 'y'})
        self.assertEqual(build.config_values(changed), {
            'CONFIG_CFI_CLANG': 'y', 'CONFIG_SECURITY_OSTADIX': 'y'})
        self.assertEqual(build.config_values(original)['CONFIG_SECURITY_OSTADIX'], 'n')

    def test_symbol_lists_follow_explicit_upstream_declaration(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'android').mkdir()
            (root / 'BUILD.bazel').write_text(
                'name = "aarch64_additional_kmi_symbol_lists",\n'
                'srcs = ["android/abi_gki_aarch64_pixel"],\n')
            (root / 'android/abi_gki_aarch64').write_text('[abi_symbol_list]\n base\n')
            (root / 'android/abi_gki_aarch64_pixel').write_text(' # comment\n other\n base\n')
            (root / 'android/abi_gki_aarch64_unlisted').write_text('must_not_admit\n')
            symbols, files = build.symbol_list(root)
            self.assertEqual(symbols, 'base\nother\n')
            self.assertEqual(len(files), 2)
            (root / 'android/abi_gki_aarch64_pixel').write_text('malformed entry\n')
            with self.assertRaises(ValueError):
                build.symbol_list(root)


if __name__ == '__main__':
    unittest.main()
