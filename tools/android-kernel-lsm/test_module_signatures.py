import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

import module_signatures as signatures


def envelope(content, signature):
    return (content + signature + b'\0\0\2\0\0\0\0\0'
            + struct.pack('>I', len(signature)) + signatures.MARKER)


def kernel_fixture(certificates, module_size):
    image = bytearray(8192)
    image[56:60] = b'ARM\x64'
    data = b''.join(certificates)
    image[256:256 + len(data)] = data
    struct.pack_into('<Q', image, 7680, len(data))
    struct.pack_into('<Q', image, 7936, module_size)
    base = 0xFFFFFFC080000000
    names = {'_text': 0, 'system_certificate_list': 256,
             'system_certificate_list_size': 7680, 'module_cert_size': 7936}
    system_map = ''.join(f'{base + offset:016x} D {name}\n'
                         for name, offset in names.items()).encode()
    return bytes(image), system_map


class GeometryTests(unittest.TestCase):
    def test_signature_exact_content_and_header_rejections(self):
        valid = envelope(b'original module', b'signature')
        self.assertEqual(signatures.split_signature(valid), (b'original module', b'signature'))
        for data in (valid[:-1], signatures.MARKER,
                     envelope(b'', b'signature'), envelope(b'module', b'')):
            with self.subTest(data=data), self.assertRaises(ValueError):
                signatures.split_signature(data)
        header = len(valid) - len(signatures.MARKER) - 12
        for offset in range(8):
            bad = bytearray(valid)
            bad[header + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                signatures.split_signature(bytes(bad))
        bad = bytearray(valid)
        bad[header + 8:header + 12] = b'\xff' * 4
        with self.assertRaisesRegex(ValueError, 'extent'):
            signatures.split_signature(bytes(bad))

    def test_der_framing_rejects_truncation_nonminimal_and_indefinite_lengths(self):
        first, second = b'\x30\x01a', b'\x30\x81\x80' + b'b' * 128
        self.assertEqual(signatures.der_entries(first + second), [(0, first), (3, second)])
        for data in (b'', b'\x30', b'\x30\x80', b'\x30\x00', b'\x30\x01',
                     b'\x31\x01a', b'\x30\x81\x01a', b'\x30\x82\x00\x80' + b'b' * 128,
                     first + b'\x00'):
            with self.subTest(data=data[:8]), self.assertRaises(ValueError):
                signatures.der_entries(data)

    def test_image_certificate_list_is_bounded_and_entry_aligned(self):
        first, second = b'\x30\x01a', b'\x30\x01b'
        image, mapping = kernel_fixture([first, second], len(first))
        rows = signatures.builtin_certificates(image, mapping)
        self.assertEqual([row['der'] for row in rows], [first, second])
        self.assertEqual(rows[1]['source'], 'additional builtin certificate')
        bad = bytearray(image)
        bad[256:259] = b'xxx'
        # A matching DER elsewhere cannot substitute for the named list.
        bad[512:515] = first
        with self.assertRaises(ValueError):
            signatures.builtin_certificates(bytes(bad), mapping)
        for field, value in [(7680, 10000), (7680, 0), (7936, 2), (7936, 7)]:
            bad = bytearray(image)
            struct.pack_into('<Q', bad, field, value)
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                signatures.builtin_certificates(bytes(bad), mapping)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            signatures.builtin_certificates(image, mapping + mapping.splitlines()[0] + b'\n')
        with self.assertRaisesRegex(ValueError, 'missing'):
            signatures.builtin_certificates(image, b'\n'.join(mapping.splitlines()[1:]))


class RealSignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = shutil.which('openssl')
        if not cls.openssl:
            raise RuntimeError('OpenSSL is required for signature admission controls')
        cls.temp = tempfile.TemporaryDirectory(prefix='signature-tests-')
        cls.root = Path(cls.temp.name)
        for name in ('correct', 'wrong'):
            subprocess.run([cls.openssl, 'req', '-x509', '-newkey', 'rsa:2048',
                            '-nodes', '-keyout', f'{name}.key', '-out', f'{name}.pem',
                            '-subj', f'/CN={name} test only', '-days', '1'],
                           cwd=cls.root, capture_output=True, check=True, timeout=30)
        cls.content = b'original module content\x00\xff'
        (cls.root / 'content').write_bytes(cls.content)
        subprocess.run([cls.openssl, 'cms', '-sign', '-binary', '-noattr', '-nocerts',
                        '-in', 'content', '-signer', 'correct.pem', '-inkey', 'correct.key',
                        '-md', 'sha256', '-outform', 'DER', '-out', 'signature.der'],
                       cwd=cls.root, capture_output=True, check=True, timeout=30)
        cls.signature = (cls.root / 'signature.der').read_bytes()
        cls.certificate = (cls.root / 'correct.pem').read_bytes()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_real_detached_crypto_rejects_content_signature_and_wrong_key(self):
        verify = signatures.verify_detached
        self.assertTrue(verify(self.openssl, self.content, self.signature, self.certificate)['verified'])
        self.assertFalse(verify(self.openssl, self.content + b'x', self.signature, self.certificate)['verified'])
        bad = self.signature[:-1] + bytes([self.signature[-1] ^ 1])
        self.assertFalse(verify(self.openssl, self.content, bad, self.certificate)['verified'])
        self.assertFalse(verify(self.openssl, self.content, self.signature,
                                (self.root / 'wrong.pem').read_bytes())['verified'])

    def test_complete_inventory_pins_and_builtin_membership(self):
        with tempfile.TemporaryDirectory(prefix='signature-inventory-') as temp:
            root = Path(temp)
            modules = root / 'modules'
            modules.mkdir()
            data = envelope(self.content, self.signature)
            (modules / 'original.ko').write_bytes(data)
            der = subprocess.run([self.openssl, 'x509', '-outform', 'DER'], input=self.certificate,
                                 capture_output=True, check=True, timeout=30).stdout
            image, mapping = kernel_fixture([der], len(der))
            build = {'kernel_source_commit': signatures.SOURCE_COMMIT, 'artifacts': {
                'Image': {'sha256': signatures.digest(image), 'bytes': len(image)},
                'System.map': {'sha256': signatures.digest(mapping), 'bytes': len(mapping)}}}
            inventory = {'modules': [
                {'file_name': 'original.ko', 'bytes': len(data), 'sha256': signatures.digest(data),
                 'signature_present': True},
                {'file_name': 'unsigned.ko', 'signature_present': False}]}
            values = {'image': image, 'system_map': mapping, 'certificate': self.certificate,
                      'candidate_build': json.dumps(build).encode(),
                      'inventory': json.dumps(inventory).encode()}
            for name, value in values.items():
                (root / name).write_bytes(value)
            args = argparse.Namespace(**{name: root / name for name in values},
                                      module_dir=modules, openssl=self.openssl)
            result = signatures.audit(args)
            self.assertTrue(result['all_signed_modules_verified'])
            self.assertEqual((result['signed_module_count'], result['unsigned_module_count']), (1, 1))
            self.assertFalse(result['runtime_module_admission_qualified'])
            self.assertFalse(result['kernel_signature_verifier_executed'])
            # A builtin certificate first in a PEM bundle must not authorize a
            # different signer from a later certificate in that same bundle.
            wrong_signature = subprocess.run(
                [self.openssl, 'cms', '-sign', '-binary', '-noattr', '-nocerts',
                 '-signer', str(self.root / 'wrong.pem'),
                 '-inkey', str(self.root / 'wrong.key'), '-md', 'sha256', '-outform', 'DER'],
                input=self.content, capture_output=True, check=True, timeout=30).stdout
            wrong_data = envelope(self.content, wrong_signature)
            (modules / 'original.ko').write_bytes(wrong_data)
            inventory['modules'][0].update(bytes=len(wrong_data), sha256=signatures.digest(wrong_data))
            (root / 'inventory').write_text(json.dumps(inventory))
            (root / 'certificate').write_bytes(self.certificate + (self.root / 'wrong.pem').read_bytes())
            self.assertFalse(signatures.audit(args)['all_signed_modules_verified'])
            (modules / 'original.ko').write_bytes(data)
            inventory['modules'][0].update(bytes=len(data), sha256=signatures.digest(data))
            (root / 'inventory').write_text(json.dumps(inventory))
            (root / 'certificate').write_bytes((self.root / 'wrong.pem').read_bytes())
            with self.assertRaisesRegex(ValueError, 'exact builtin DER'):
                signatures.audit(args)
            (root / 'certificate').write_bytes(self.certificate)
            (modules / 'original.ko').write_bytes(data + b'x')
            with self.assertRaisesRegex(ValueError, 'original module pin mismatch'):
                signatures.audit(args)
            (modules / 'original.ko').write_bytes(data)
            (modules / 'extra.ko').write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'complete signed inventory'):
                signatures.audit(args)
            (modules / 'extra.ko').unlink()
            inventory['modules'][0]['signature_present'] = False
            (root / 'inventory').write_text(json.dumps(inventory))
            with self.assertRaisesRegex(ValueError, 'empty signed-module inventory'):
                signatures.audit(args)


if __name__ == '__main__':
    unittest.main()
