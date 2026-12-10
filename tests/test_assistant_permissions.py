import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import os
import hashlib

spec = importlib.util.spec_from_file_location('assistant_permissions',
    Path(__file__).resolve().parents[1] / 'scripts/check_assistant_permissions.py')
doctor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(doctor)


class AssistantPermissionTests(unittest.TestCase):
    def test_canonical_checkout_link_preserves_released_source_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            checkout = directory / 'physical-checkout'
            sources = checkout / 'apps/aicore-ostadix-extension/app/src/main/java'
            sources.mkdir(parents=True)
            source = sources / 'Example.java'
            source.write_text('class Example {}\n')
            shared = checkout / 'apps/android-terminal/app/src/main/java/org/ostadix/terminal'
            shared.mkdir(parents=True)
            for name in ('HostMcpClient.java', 'OstadixRuntime.java'):
                (shared / name).write_text('class ' + name.removesuffix('.java') + ' {}\n')
            canonical = directory / 'OSTADIX'
            canonical.symlink_to(checkout, target_is_directory=True)
            other = directory / 'unrelated'
            other.mkdir()
            self.assertTrue(doctor.runtime_root_matches(str(canonical), checkout))
            self.assertFalse(doctor.runtime_root_matches(str(other), checkout))
            self.assertFalse(doctor.runtime_root_matches(str(directory / 'missing'), checkout))
            self.assertFalse(doctor.runtime_root_matches(None, checkout))
            inputs = [source, *shared.glob('*.java')]
            records = ''.join(hashlib.sha256(item.read_bytes()).hexdigest() + '  ' +
                              str(canonical / item.relative_to(checkout)) + '\n'
                              for item in sorted(inputs))
            released_identity = hashlib.sha256(records.encode()).hexdigest()
            self.assertEqual(doctor.source_identity(canonical), released_identity)
            self.assertNotEqual(doctor.source_identity(checkout), released_identity)
            for item in shared.glob('*.java'):
                original = item.read_bytes()
                item.write_bytes(original + b'// changed shared transport/runtime\n')
                self.assertNotEqual(doctor.source_identity(canonical), released_identity)
                item.unlink()
                with self.assertRaises(FileNotFoundError):
                    doctor.source_identity(canonical)
                item.write_bytes(original)
            source.write_text('class Example { int changed; }\n')
            self.assertNotEqual(doctor.source_identity(canonical), released_identity)

    def test_route_requires_explicit_selection_and_identifies_legacy_catch_all(self):
        self.assertTrue(doctor.assistant_route_status('local-o-v1')['passed'])
        for mode in ('local-all-v1', 'null', '', 'off', 'unknown', 'local-o-v2'):
            with self.subTest(mode=mode):
                report = doctor.assistant_route_status(mode)
                self.assertFalse(report['passed'])
                self.assertEqual(report['state'], mode)
                self.assertEqual(report['expected'], 'local-o-v1')
                self.assertEqual(report['unsafe_legacy_catch_all'], mode == 'local-all-v1')

    def test_android_signer_selection_honors_sdk_rotation_and_ignores_source_stamp(self):
        output = ('V3.1 Signer: (minSdkVersion=33, maxSdkVersion=2147483647) '
                  'certificate SHA-256 digest: ' + 'a' * 64 + '\n'
                  'V3.0 Signer: (minSdkVersion=24, maxSdkVersion=32) '
                  'certificate SHA-256 digest: ' + 'b' * 64 + '\n'
                  'Source Stamp Signer: certificate SHA-256 digest: ' + 'c' * 64 + '\n')
        self.assertEqual(doctor.signers_for_sdk(output, 37), ['a' * 64])
        self.assertEqual(doctor.signers_for_sdk(output, 30), ['b' * 64])
        self.assertEqual(doctor.signers_for_sdk(
            'V3.0 Signer: certificate SHA-256 digest: ' + 'd' * 64, 37), ['d' * 64])

    def test_gate_requires_complete_reviewed_tuple_not_unused_constants(self):
        source = '''static final String GSA_PACKAGE = "gsa";
        private static final long OLD_CODE = 1L;
        private static final String OLD_NAME = "old";
        private static final String OLD_APK = "old-hash";
        private static final long NEW_CODE = 2L;
        private static final String NEW_NAME = "new";
        private static final String NEW_APK = "new-hash";
        private static final String SIGNER = "trusted";
        return packageMatches(context, GSA_PACKAGE, OLD_CODE, OLD_NAME, OLD_APK, SIGNER)
            || packageMatches(context, GSA_PACKAGE, NEW_CODE, NEW_NAME, NEW_APK, SIGNER);'''
        identities = doctor.allowed_package_identities(source)['gsa']
        self.assertEqual(len(identities), 2)
        old = dict(version_code=1, version_name='old')
        new = dict(version_code=2, version_name='new')
        self.assertTrue(doctor.identity_matches(old, 'old-hash', ['trusted'], identities))
        self.assertTrue(doctor.identity_matches(new, 'new-hash', ['trusted'], identities))
        self.assertFalse(doctor.identity_matches(new, 'old-hash', ['trusted'], identities))
        self.assertFalse(doctor.identity_matches(new, 'new-hash', ['untrusted'], identities))
        self.assertFalse(doctor.identity_matches(new, 'new-hash', ['trusted', 'extra'], identities))
        without_call = source.split('||')[0]
        self.assertEqual(len(doctor.allowed_package_identities(without_call)['gsa']), 1)

    def test_current_gate_binds_package_identity_to_reviewed_firmware(self):
        gate = doctor.EXTENSION / 'app/src/main/java/org/ostadix/aicore/extension/ExtensionGate.java'
        identities = doctor.allowed_package_identities(gate.read_text())
        self.assertEqual(sum(map(len, identities.values())), 8)
        current = 'google/blazer/blazer:17/CP3A.261005.005/16271449:user/release-keys'
        approved = [(package, identity) for package, profiles in identities.items()
                    for identity in profiles if identity.get('firmware') == current]
        self.assertEqual({package for package, _ in approved}, {
            'com.google.android.googlequicksearchbox', 'com.google.android.aicore'})
        for package, identity in approved:
            with self.subTest(package=package):
                snapshot = {key: identity[key] for key in ('version_code', 'version_name')}
                args = (snapshot, identity['apk_sha256'], [identity['signer_sha256']],
                        identities[package])
                self.assertTrue(doctor.identity_matches(*args, firmware=current))
                self.assertFalse(doctor.identity_matches(*args))
                self.assertFalse(doctor.identity_matches(*args, firmware=current + 'x'))
                wrong_version = dict(snapshot, version_code=snapshot['version_code'] + 1)
                self.assertFalse(doctor.identity_matches(wrong_version, *args[1:], firmware=current))

    def test_active_package_permissions_exclude_hidden_backup(self):
        dump = '''Packages:
  Package [example]:
    appId=10191
    versionCode=123 minSdk=32
    versionName=current
    requested permissions:
      android.permission.INTERNET
      android.permission.POST_NOTIFICATIONS
      android.permission.OPTIONAL
    install permissions:
      android.permission.INTERNET: granted=true
    User 0:
      runtime permissions:
        android.permission.POST_NOTIFICATIONS: granted=false, flags=[]
Hidden system packages:
  Package [example]:
    appId=10191
    versionName=old
    runtime permissions:
      android.permission.POST_NOTIFICATIONS: granted=true
'''
        result = doctor.package_snapshot(dump)
        self.assertEqual(result['uid'], 10191)
        self.assertEqual(result['version_name'], 'current')
        self.assertEqual(result['declared_permissions'], {
            'android.permission.INTERNET': True,
            'android.permission.POST_NOTIFICATIONS': False,
            'android.permission.OPTIONAL': None})

    def test_credentials_require_all_three_fields_without_serializing_secrets(self):
        token = 'private-secret-' * 8
        host = dict(token=token, port=12345)
        client = dict(token=token, port=12345, certificate_sha256='f' * 64)
        self.assertTrue(doctor.client_matches(client, host, 'f' * 64))
        for field, replacement in [('token', 'different'), ('port', 12346),
                                   ('certificate_sha256', 'a' * 64)]:
            changed = dict(client, **{field: replacement})
            self.assertFalse(doctor.client_matches(changed, host, 'f' * 64))
        self.assertFalse(doctor.client_matches(dict(client, token=123), host, 'f' * 64))

    def test_private_permissions_reject_world_readability_and_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'configuration'
            path.write_text('not a real credential')
            path.chmod(0o600)
            self.assertTrue(doctor.file_status(path, os.getuid(), private=True)['passed'])
            self.assertFalse(doctor.file_status(path, os.getuid() + 1, private=True)['passed'])
            path.chmod(0o644)
            self.assertFalse(doctor.file_status(path, os.getuid(), private=True)['passed'])
            path.chmod(0o600)
            link = Path(temporary) / 'link'
            link.symlink_to(path)
            self.assertFalse(doctor.file_status(link, os.getuid(), private=True)['passed'])

    def test_residency_credentials_are_scoped_and_bind_aicore_uid(self):
        broker = dict(token='b' * 64, helper_state='/private/helper', expected_uid=10173)
        host = dict(token='a' * 64, port=12345, nano_residency=broker)
        client = dict(token='b' * 64, port=12345, certificate_sha256='f' * 64)
        self.assertTrue(doctor.residency_client_matches(client, host, 'f' * 64, 10173))
        for changed in (dict(host, nano_residency=None),
                        dict(host, nano_residency=dict(broker, expected_uid=10191)),
                        dict(host, nano_residency=dict(broker, expected_uid=True)),
                        dict(host, token=broker['token'])):
            self.assertFalse(doctor.residency_client_matches(client, changed, 'f' * 64, 10173))
        for key, value in (('token', 'a' * 64), ('port', 12346),
                           ('certificate_sha256', 'd' * 64)):
            self.assertFalse(doctor.residency_client_matches(
                dict(client, **{key: value}), host, 'f' * 64, 10173))

    def test_private_residency_config_requires_exact_app_label_and_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'config.json'
            path.write_text('not a credential')
            path.chmod(0o600)
            label = 'u:object_r:privapp_data_file:s0:c512,c768'
            with patch.object(doctor, 'command', return_value=label):
                self.assertTrue(doctor.private_app_config_status(path, os.getuid())['passed'])
                path.chmod(0o400)
                self.assertFalse(doctor.private_app_config_status(path, os.getuid())['passed'])
            path.chmod(0o600)
            for actual in ('u:object_r:privapp_data_file:s0:c1,c2',
                           'u:object_r:system_data_file:s0'):
                with patch.object(doctor, 'command', side_effect=[actual, label]):
                    self.assertFalse(doctor.private_app_config_status(path, os.getuid())['passed'])

    def test_helper_state_requires_private_owned_actual_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / 'state'
            state.mkdir(mode=0o700)
            self.assertTrue(doctor.helper_state_status(state, os.getuid(), state)['passed'])
            self.assertFalse(doctor.helper_state_status(state, os.getuid() + 1, state)['passed'])
            link = Path(temporary) / 'link'
            link.symlink_to(state, target_is_directory=True)
            self.assertFalse(doctor.helper_state_status(link, os.getuid(), state)['passed'])
            state.chmod(0o755)
            self.assertFalse(doctor.helper_state_status(state, os.getuid(), state)['passed'])

    def test_boot_entry_requires_executable_and_protected_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'boot.sh'
            path.write_text('#!/system/bin/sh\n')
            path.chmod(0o644)
            self.assertFalse(doctor.file_status(path, os.getuid(), executable=True)['passed'])
            path.chmod(0o755)
            self.assertTrue(doctor.file_status(path, os.getuid(), executable=True)['passed'])
            path.chmod(0o775)
            self.assertFalse(doctor.file_status(path, os.getuid(), executable=True)['passed'])


if __name__ == '__main__':
    unittest.main()
