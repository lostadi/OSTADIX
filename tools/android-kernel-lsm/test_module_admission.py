import struct
import unittest
import json
from pathlib import Path
import tempfile
from unittest import mock

import module_admission as admission


def module(name, *, license='GPL', imports=(), exports=(), signed=False):
    return {'name': name, 'sha256': '0' * 64, 'selected_license': license,
            'undefined': dict.fromkeys(imports, 'global'),
            'exports': {s: {'export_type': 'EXPORT_SYMBOL'} for s in exports},
            'signature': {'state': 'unknown' if signed else 'unverified',
                          'sig_ok': None if signed else False}}


def kernel(*symbols, gpl=False):
    return {s: {'provider': 'vmlinux', 'export_type': 'EXPORT_SYMBOL_GPL' if gpl else 'EXPORT_SYMBOL'}
            for s in symbols}


def elf_export(*, gpl=True, relocated_name='exported', orphan=False, duplicate_sections=()):
    names = ['', '.shstrtab', '.strtab', '.symtab', '.modinfo', '__versions',
             '__ksymtab_gpl' if gpl else '__ksymtab', '__ksymtab_strings', '.rela.exports']
    names += list(duplicate_sections)
    section_strings = b'\0'; name_offsets = []
    for name in names:
        name_offsets.append(len(section_strings)); section_strings += name.encode() + b'\0'
    symbol_strings = b'\0'; symbol_offsets = {}
    for name in ('__crc_exported', '__ksymtab_exported', '__kstrtab_exported', '__kstrtabns_exported'):
        symbol_offsets[name] = len(symbol_strings); symbol_strings += name.encode() + b'\0'
    def sym(name, section, value):
        return struct.pack('<IBBHQQ', symbol_offsets[name], 0, 0, section, value, 0)
    symbols = bytes(24) + sym('__crc_exported', 0xfff1, 123) + sym('__ksymtab_exported', 6, 0)
    symbols += sym('__kstrtab_exported', 7, 0) + sym('__kstrtabns_exported', 7, len(relocated_name) + 1)
    bodies = [b'', section_strings, symbol_strings, symbols,
              b'name=fixture\0vermagic=fixture SMP modversions aarch64\0license=Proprietary\0license=GPL\0',
              b'', bytes(24 if orphan else 12), relocated_name.encode() + b'\0\0',
              struct.pack('<QQq', 4, (3 << 32) | 261, 0)]
    bodies += [b''] * len(duplicate_sections)
    data = bytearray(64); headers = []
    for index, body in enumerate(bodies):
        offset = len(data); data.extend(body)
        kind = 0 if index == 0 else 3 if index in (1, 2) else 2 if index == 3 else 4 if index == 8 else 1
        headers.append(struct.pack('<IIQQQQIIQQ', name_offsets[index], kind, 2 if index in (6, 7) else 0, 0, offset, len(body),
            2 if index == 3 else 3 if index == 8 else 0, 6 if index == 8 else 0, 1,
            24 if index in (3, 8) else 0))
    shoff = len(data); data.extend(b''.join(headers))
    data[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, 1, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(headers), 1)
    return bytes(data)


class ModuleMetadataTests(unittest.TestCase):
    def test_relocated_export_class_and_first_license(self):
        for gpl in (True, False):
            row = admission.capture_module('fixture.ko', elf_export(gpl=gpl))
            self.assertEqual(row['license_entries'], ['Proprietary', 'GPL'])
            self.assertEqual(row['selected_license'], 'Proprietary')
            self.assertEqual(row['exports']['exported']['export_type'], 'EXPORT_SYMBOL_GPL' if gpl else 'EXPORT_SYMBOL')

    def test_rejects_symbol_name_disagreement_and_uninventoried_export_slot(self):
        for data in (elf_export(relocated_name='another'), elf_export(orphan=True)):
            with self.assertRaises(ValueError):
                admission.capture_module('fixture.ko', data)

    def test_unrelated_repeated_section_names_are_valid_but_metadata_is_unambiguous(self):
        row = admission.capture_module('fixture.ko', elf_export(duplicate_sections=('.rela.text', '.rela.text')))
        self.assertEqual(row['name'], 'fixture')
        with self.assertRaises(ValueError):
            admission.capture_module('fixture.ko', elf_export(duplicate_sections=('__ksymtab_gpl',)))

    def test_signature_marker_never_authenticates_and_structural_failures_differ(self):
        def signed(kind=2, algo=0, size=3):
            return bytes(64) + b'der' + struct.pack('>BBBBB3sI', algo, 0, kind, 0, 0, bytes(3), size) + admission.MARKER
        self.assertIsNone(admission.signature(signed())['sig_ok'])
        self.assertEqual(admission.signature(signed())['state'], 'unknown')
        self.assertEqual(admission.signature(signed(kind=1))['sig_ok'], False)
        self.assertEqual(admission.signature(signed(kind=1))['state'], 'unverified')
        self.assertEqual(admission.signature(signed(algo=1))['state'], 'fatal')
        self.assertEqual(admission.signature(signed(size=67))['state'], 'fatal')
        self.assertFalse(admission.signature(bytes(64))['sig_ok'])


class AdmissionConstraintsTests(unittest.TestCase):
    def test_exact_module_name_taint_does_not_confuse_ndiswrapper_kernel_taint(self):
        rows = [module(name, imports=['gpl_api']) for name in ('driverloader', 'lve', 'ndiswrapper', 'lve_extra')]
        result = admission.compare(rows, kernel('gpl_api', gpl=True), set(), set())
        self.assertEqual(result['forced_proprietary_name_modules'], ['driverloader', 'lve'])
        self.assertEqual(result['initial_proprietary_license_modules'], [])
        self.assertEqual({row['module'] for row in result['failures']}, {'driverloader', 'lve'})
        self.assertTrue(all(not row['initial_proprietary_license'] for row in result['failures']))

    def test_proprietary_gpl_import_and_transitive_taint_fail(self):
        rows = [module('proprietary', license='Proprietary', exports=['private']),
                module('middle', imports=['private'], exports=['middle_api']),
                module('consumer', imports=['middle_api', 'gpl_api'])]
        result = admission.compare(rows, kernel('gpl_api', gpl=True), set(), set())
        self.assertEqual(result['proprietary_taint_closure'], ['consumer', 'middle', 'proprietary'])
        self.assertTrue(any(f.get('module') == 'consumer' and f.get('symbol') == 'gpl_api' for f in result['failures']))

    def test_unsigned_kernel_access_and_protected_export_fail(self):
        row = module('vendor', imports=['kernel_api'], exports=['protected_api'])
        result = admission.compare([row], kernel('kernel_api'), {'allowed'}, {'protected_api'})
        self.assertEqual(len(result['failures']), 2)
        self.assertFalse(result['passed'])

    def test_unsigned_vendor_provider_is_allowed_outside_unprotected_list(self):
        rows = [module('provider', exports=['vendor_api']), module('consumer', imports=['vendor_api'])]
        result = admission.compare(rows, {}, {'allowed'}, set())
        self.assertTrue(result['passed'])
        self.assertFalse(result['module_admission_qualified'])

    def test_empty_unprotected_list_disables_both_protections(self):
        row = module('vendor', imports=['kernel_api'], exports=['protected_api'])
        result = admission.compare([row], kernel('kernel_api'), set(), {'protected_api'})
        self.assertTrue(result['passed'])
        self.assertEqual(result['signature_conditions'], [])

    def test_unknown_signatures_create_requirements_not_observed_trust(self):
        row = module('gki', imports=['kernel_api'], exports=['protected_api'], signed=True)
        result = admission.compare([row], kernel('kernel_api'), {'allowed'}, {'protected_api'})
        self.assertTrue(result['static_constraints_passed'])
        self.assertEqual(result['required_signature_states'], {'gki': True})
        self.assertFalse(result['passed'])
        self.assertFalse(result['required_states_are_observed_sig_ok'])

    def test_signature_constraint_conflict_is_retained(self):
        rows = [module('gki', exports=['private_api', 'protected_api'], signed=True),
                module('vendor', imports=['private_api'])]
        result = admission.compare(rows, {}, {'allowed'}, {'protected_api'})
        self.assertFalse(result['static_constraints_passed'])
        self.assertTrue(any(f['reason'] == 'unsatisfiable GKI signature/protection constraints' for f in result['failures']))

    def test_weak_gpl_refusal_is_unresolved_not_strong_import_failure(self):
        row = module('weak', license='Proprietary')
        row['undefined'] = {'gpl_api': 'weak'}
        result = admission.compare([row], kernel('gpl_api', gpl=True), {'allowed'}, set())
        self.assertEqual(result['failures'], [])
        self.assertTrue(result['gaps'])
        self.assertFalse(result['passed'])
        self.assertEqual(result['signature_conditions'], [])

    def test_generated_symbol_list_normalization(self):
        self.assertEqual(admission.symbol_list(' # comment\r\n[abi_symbol_list]\n z \na\na\n'), {'a', 'z'})


class ReceiptTests(unittest.TestCase):
    def test_failure_retains_input_identities_and_runs_final_recheck(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / 'original'
            original.write_bytes(b'original')
            output = root / 'result.json'
            def failed(args, pins):
                pins[str(original)] = admission.identity(original.read_bytes())
                original.write_bytes(b'changed')
                raise ValueError('capture failed')
            argv = ['module_admission.py', '--output', str(output)]
            for name in ('inventory', 'candidate-build', 'symvers', 'config', 'unprotected', 'kernel-source'):
                argv += ['--' + name, str(root / name)]
            with mock.patch.object(admission.sys, 'argv', argv), mock.patch.object(admission, 'audit', failed):
                with self.assertRaises(SystemExit):
                    admission.main()
            result = json.loads(output.read_text())
            self.assertEqual(result['failures'][0]['reason'], 'capture failed')
            self.assertFalse(result['capture_complete'])
            self.assertFalse(result['passed'])
            self.assertEqual(result['final_identity_check']['changed_files'], [str(original)])
            self.assertEqual(result['input_identity'][str(original)], admission.identity(b'original'))


if __name__ == '__main__':
    unittest.main()
