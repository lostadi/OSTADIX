"""Exact parsed AArch64 protection contracts; import evidence, no runtime claims."""
import hashlib
import os
from pathlib import Path
import re
import tempfile
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline

ATTRS = '"branch-target-enforcement" "guarded-control-stack" "sign-return-address"="non-leaf" "sign-return-address-key"="a_key"'
FLAGS = '''!llvm.module.flags = !{!0, !1, !2}
!0 = !{i32 8, !"branch-target-enforcement", i32 1}
!1 = !{i32 8, !"guarded-control-stack", i32 1}
!2 = !{i32 8, !"sign-return-address", i32 1}
'''


class Aarch64BranchProtectionImport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = baseline.llvm_library()
        cls.pin = os.environ.get('OCORE_TEST_LLVM_SHA256', importer.PINNED_SHA256)
        if not re.fullmatch('[0-9a-f]{64}', cls.pin) or hashlib.sha256(cls.library.read_bytes()).hexdigest() != cls.pin:
            raise RuntimeError('LLVM parser differs from the explicit test identity')

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='ocore-branch-protection-')
        self.addCleanup(temporary.cleanup)
        self.source = Path(temporary.name) / 'source.ll'

    def imported(self, body, triple='aarch64-unknown-linux-gnu'):
        self.source.write_text(f'target triple = "{triple}"\ntarget datalayout = "{baseline.LAYOUT}"\n' + body)
        return importer.import_module(self.source, self.library, expected_sha256=self.pin)

    def fixture(self, call_attrs=''):
        return f'''declare i64 @provider(i64) #0
        define i64 @caller(i64 %x) #0 {{
          %r = call i64 @provider(i64 %x) {call_attrs}
          ret i64 %r
        }}
        attributes #0 = {{ {ATTRS} }}
        ''' + FLAGS

    def test_original_function_and_raw_call_attributes_are_independent(self):
        m = self.imported(self.fixture('"branch-target-enforcement"'))
        p = m['aarch64_branch_protection']
        self.assertEqual([p[k] for k in ('branch_target_enforcement','guarded_control_stack','sign_return_address')], [2]*3)
        self.assertEqual([r['function'] for r in p['functions']], ['provider','caller'])
        self.assertEqual(p['functions'][1]['attributes']['sign_return_address'], 'non_leaf')
        self.assertEqual(p['functions'][1]['attributes']['sign_return_address_key'], 'a_key')
        self.assertEqual(p['calls'][0]['attributes'], {'branch_target_enforcement':True})
        self.assertEqual(p['calls'][0]['site'], {'function':'caller','block':0,'instruction':0,'instruction_count':1,'source_instruction':0})
        self.assertEqual(p['calls'][0]['callee']['name'], 'provider')

    def test_empty_raw_call_binding_is_retained_without_callee_inheritance(self):
        p = self.imported(self.fixture())['aarch64_branch_protection']
        self.assertEqual(p['calls'][0]['attributes'], {})

    def test_data_only_module_keeps_all_three_flags(self):
        p = self.imported('@value = global i64 1\n'+FLAGS)['aarch64_branch_protection']
        self.assertEqual(p['functions'], [])
        self.assertEqual(p['calls'], [])
        self.assertTrue(p['guarded_control_stack'])

    def test_min_false_does_not_erase_protected_function(self):
        p = self.imported(self.fixture().replace('i32 1}', 'i32 0}'))['aarch64_branch_protection']
        self.assertFalse(p['branch_target_enforcement'])
        self.assertTrue(p['functions'][1]['attributes']['branch_target_enforcement'])

    def test_function_contract_without_module_flags_is_retained(self):
        p = self.imported(self.fixture().replace(FLAGS,''))['aarch64_branch_protection']
        self.assertIsNone(p['branch_target_enforcement'])
        self.assertEqual(p['functions'][0]['attributes']['sign_return_address'], 'non_leaf')

    def test_unknown_keys_scope_and_extension_are_rejected(self):
        for old,new in [('a_key','b_key'), ('non-leaf','unknown'),
                        ('"branch-target-enforcement"','"branch-target-enforcement"="false"'),
                        ('"guarded-control-stack"','"branch-protection-pauth-lr"')]:
            with self.subTest(new=new), self.assertRaises(importer.ImportFailure):
                self.imported(self.fixture().replace(old,new))

    def test_wrong_architecture_and_flag_types_are_rejected(self):
        for triple in ('x86_64-unknown-linux-gnu','riscv64-unknown-linux-gnu'):
            with self.subTest(triple=triple), self.assertRaises(importer.ImportFailure):
                self.imported(self.fixture(),triple)
        # Marker2 prevents LLVM22's legitimate legacy canonicalization.
        normalized = FLAGS.replace('i32 1}', 'i32 2}')
        for bad in [normalized.replace('i32 8','i64 8'), normalized.replace('i32 2}','i64 2}'),
                    FLAGS.replace('i32 1}','i32 3}'), normalized.replace('i32 8','i32 7'),
                    FLAGS.replace('!0, !1, !2','!0, !1, !2, !0')]:
            with self.subTest(flag=bad), self.assertRaises(importer.ImportFailure):
                self.imported('@value = global i64 1\n'+bad)

    def test_protected_intrinsic_is_rejected_instead_of_erased(self):
        with self.assertRaises(importer.ImportFailure):
            self.imported('''declare i64 @llvm.ctpop.i64(i64)
                define i64 @f(i64 %x) { %r = call i64 @llvm.ctpop.i64(i64 %x) "branch-target-enforcement" ret i64 %r }
            ''')

    def test_intrinsic_declaration_canonicalization_is_explicit_and_input_bound(self):
        for use in ('', 'define i64 @f(i64 %x) { %r = call i64 @llvm.ctpop.i64(i64 %x) ret i64 %r }'):
            with self.subTest(used=bool(use)):
                m = self.imported('declare i64 @llvm.ctpop.i64(i64) "branch-target-enforcement"\n' + use)
                self.assertEqual(m['functions'][0]['intrinsic'], 'llvm.ctpop.i64')
                self.assertNotIn('aarch64_branch_protection', m)
                self.assertEqual(m['provenance']['input_sha256'], hashlib.sha256(self.source.read_bytes()).hexdigest())
                self.assertTrue(any('llvmorg-22.1.6' in note and 'parser-normalized IR' in note
                                    and 'intrinsic declaration attributes' in note
                                    for note in m['provenance']['refinements']))


if __name__ == '__main__':
    unittest.main()
