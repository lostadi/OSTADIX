import copy
import json
import unittest

import symbol_names as symbols


class SymbolNamesTests(unittest.TestCase):
    def setUp(self):
        self.raw = (b'ffffffc000000000 T _text\n'
                    b'ffffffc000000100 T start_kernel\n'
                    b'ffffffc000000200 t worker.llvm.123\n'
                    b'ffffffc000000300 t worker.llvm.456\n'
                    b'ffffffc000001000 B _end\n'
                    b'ffffffd000001000 t worker.llvm.789 [retained]\n')
        self.original = symbols.snapshot(self.raw)

    def test_snapshot_excludes_modules_and_every_address(self):
        self.assertEqual(self.original['excluded_module_entries'], 1)
        self.assertEqual(len(self.original['symbols']), 5)
        self.assertNotIn('ffffff', json.dumps(self.original))
        self.assertFalse(self.original['addresses_retained'])

    def test_changed_addresses_and_new_unrelated_symbol_are_allowed(self):
        candidate, _ = symbols.records(self.raw.replace(b'ffffffc0', b'00000000'))
        candidate.append({'name': 'ostadix_new_hook', 'kind': 't'})
        result = symbols.compare(self.original['symbols'], candidate)
        self.assertTrue(result['symbol_names_preserved'])
        self.assertFalse(result['module_abi_qualified'])

    def test_missing_symbol_kind_change_and_added_duplicate_are_rejected(self):
        for change in range(3):
            candidate = copy.deepcopy(self.original['symbols'])
            if change == 0:
                candidate.pop(2)
            elif change == 1:
                candidate[2]['kind'] = 'd'
            else:
                candidate.append(candidate[2].copy())
            self.assertFalse(symbols.compare(self.original['symbols'], candidate)['symbol_names_preserved'])

    def test_changed_first_normalized_match_is_rejected(self):
        candidate = copy.deepcopy(self.original['symbols'])
        candidate[2], candidate[3] = candidate[3], candidate[2]
        result = symbols.compare(self.original['symbols'], candidate)
        self.assertFalse(result['symbol_names_preserved'])
        self.assertEqual([row['lookup'] for row in result['failures']], ['ksuinit'])

    def test_loader_normalization_keeps_dollar_precedence(self):
        self.assertEqual(symbols.loader_key('f.llvm.123$variant'), 'f.llvm.123')
        self.assertEqual(symbols.loader_key('f.llvm.123'), 'f')
        self.assertEqual(symbols.loader_key('f.isra.1'), 'f.isra.1')

    def test_missing_anchors_and_malformed_lines_fail(self):
        for data in [b'', self.raw.replace(b'start_kernel', b'other'),
                     self.raw + b'bad line\n', self.raw + b'0000000000000000 t x module\n',
                     self.raw + b'0000000000000000 t late_kernel\n',
                     self.raw.replace(b'start_kernel', b'bad\x00name')]:
            with self.assertRaises(ValueError):
                symbols.snapshot(data)
        with self.assertRaises(ValueError):
            symbols.compare([], [])


if __name__ == '__main__':
    unittest.main()
