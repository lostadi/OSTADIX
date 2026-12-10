import copy
import unittest

from btf_abi import Equivalence, Types, compare


def fixture():
    return {'types': [
        {'id': 1, 'kind': 'INT', 'name': 'int', 'size': 4, 'nr_bits': 32},
        {'id': 2, 'kind': 'STRUCT', 'name': 'node', 'size': 16, 'members': [
            {'name': 'next', 'type_id': 3, 'bits_offset': 0},
            {'name': 'value', 'type_id': 1, 'bits_offset': 64}]},
        {'id': 3, 'kind': 'PTR', 'name': '(anon)', 'type_id': 2},
        {'id': 4, 'kind': 'FUNC_PROTO', 'name': '(anon)', 'ret_type_id': 0,
         'params': [{'name': 'node', 'type_id': 3}]},
        {'id': 5, 'kind': 'FUNC', 'name': 'consume', 'type_id': 4, 'linkage': 'global'},
    ]}


class BtfTests(unittest.TestCase):
    def test_renumbered_cyclic_graph_is_equal(self):
        changed = fixture()

        def remap(value):
            if isinstance(value, dict):
                for key, child in value.items():
                    if key == 'id' or key.endswith('_id'):
                        value[key] = child + 10 if child else 0
                    else:
                        remap(child)
            elif isinstance(value, list):
                for child in value:
                    remap(child)

        remap(changed)
        changed['types'].reverse()
        result = compare(Types(fixture()), Types(changed))
        self.assertTrue(result['named_btf_preserved'])
        self.assertFalse(result['module_abi_qualified'])
        self.assertEqual(result['matched_named_records'], 3)

    def test_nested_member_offset_change_reaches_function(self):
        changed = fixture()
        changed['types'][1]['members'][1]['bits_offset'] = 96
        result = compare(Types(fixture()), Types(changed))
        self.assertFalse(result['named_btf_preserved'])
        self.assertEqual({x['name'] for x in result['failures']}, {'node', 'consume'})

    def test_failed_cycle_cannot_poison_later_comparison(self):
        changed = fixture()
        changed['types'][0]['size'] = 8
        relation = Equivalence(Types(fixture()), Types(changed))
        self.assertFalse(relation.equal(2, 2))
        self.assertFalse(relation.equal(3, 3))
        self.assertFalse(relation.equal(5, 5))
        self.assertFalse(relation.proved)

    def test_new_unique_names_allowed_and_recorded(self):
        changed = fixture()
        changed['types'].append({'id': 6, 'kind': 'INT', 'name': 'added', 'size': 4})
        result = compare(Types(fixture()), Types(changed))
        self.assertTrue(result['named_btf_preserved'])
        self.assertEqual(result['added_named_records'], [
            {'kind': 'INT', 'name': 'added', 'count': 1}])

    def test_duplicate_name_count_change_rejected(self):
        changed = fixture()
        extra = copy.deepcopy(changed['types'][0])
        extra['id'] = 6
        changed['types'].append(extra)
        result = compare(Types(fixture()), Types(changed))
        self.assertFalse(result['named_btf_preserved'])

    def test_removed_function_rejected(self):
        changed = fixture()
        changed['types'].pop()
        self.assertFalse(compare(Types(fixture()), Types(changed))['named_btf_preserved'])

    def test_unresolved_reference_rejected(self):
        changed = fixture()
        changed['types'][2]['type_id'] = 999
        with self.assertRaisesRegex(ValueError, 'Unresolved'):
            Types(changed)

    def test_duplicate_id_rejected(self):
        changed = fixture()
        changed['types'][2]['id'] = 1
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            Types(changed)

    def test_unknown_kind_and_reference_field_rejected(self):
        changed = fixture()
        changed['types'][2]['kind'] = 'FUTURE_KIND'
        with self.assertRaisesRegex(ValueError, 'Unknown BTF kind'):
            Types(changed)
        changed = fixture()
        changed['types'][2]['other_id'] = 1
        with self.assertRaisesRegex(ValueError, 'Unknown BTF identity'):
            Types(changed)

    def test_empty_inventory_rejected(self):
        with self.assertRaises(ValueError):
            Types({'types': []})


if __name__ == '__main__':
    unittest.main()
