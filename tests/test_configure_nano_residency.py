import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('configure_nano_residency',
    Path(__file__).resolve().parents[1] / 'scripts/configure_nano_residency.py')
m = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(m)


@unittest.skipUnless(os.getuid() == 0, 'Provisioning filesystem tests require root')
class ConfigureResidencyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.host = self.root / 'private' / 'host.json'; self.host.parent.mkdir(mode=0o700)
        self.google = self.root / m.PACKAGES[1] / 'files'
        self.aicore = self.root / m.PACKAGES[2] / 'files'
        for app in (self.google, self.aicore): app.mkdir(parents=True, mode=0o771)
        self.helper = self.root / 'helper'; self.helper.mkdir(mode=0o700)
        self.cert = self.root / 'certificate.pem'
        self.cert.write_text('-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n')
        self.config = dict(token='a' * 64, port=43876, certificate=str(self.cert), private_key='preserved',
                           max_timeout_ms=90000, unknown_preserved={'value': 42})
        self.write(self.host, self.config)
        self.args = argparse.Namespace(host_config=str(self.host), google_files=str(self.google),
            aicore_files=str(self.aicore), helper_state=str(self.helper), checker_sha256='b' * 64,
            backup_dir=str(self.root / 'backup'), migrate_aicore=False)
        for name, value in [('package_uid', lambda _: os.getuid()), ('checker_identity', lambda _: None),
                            ('label', lambda _: 'u:object_r:privapp_data_file:s0:c512,c768'),
                            ('set_label', lambda *_: None)]:
            patch = mock.patch.object(m, name, value); patch.start(); self.addCleanup(patch.stop)

    def argv(self, apply=False):
        argv = []
        for name in ('host_config', 'google_files', 'aicore_files', 'helper_state', 'checker_sha256'):
            argv += ['--' + name.replace('_', '-'), getattr(self.args, name)]
        if apply:
            argv += ['--apply', '--backup-dir', self.args.backup_dir]
        return argv

    def write(self, path, value):
        path.write_text(json.dumps(value)); path.chmod(0o600)

    def snapshot(self):
        return {str(p.relative_to(self.root)): (p.lstat().st_mode, p.read_bytes() if p.is_file() else None)
                for p in self.root.rglob('*')}

    def test_check_is_read_only_and_never_generates_secret(self):
        before = self.snapshot()
        with mock.patch.object(m.secrets, 'token_hex', side_effect=AssertionError('secret generated')):
            self.assertEqual(m.inspect(self.args)['state'], 'needs_apply')
        self.assertEqual(before, self.snapshot())

    def test_apply_preserves_execution_fields_and_is_idempotent(self):
        self.assertTrue(m.apply(self.args, m.inspect(self.args)))
        after = json.loads(self.host.read_text())
        self.assertEqual({key: after[key] for key in self.config}, self.config)
        client = json.loads((self.google / m.CLIENT_NAME).read_text())
        self.assertEqual(after['nano_residency']['token'], client['token'])
        self.assertNotEqual(client['token'], self.config['token'])
        self.assertFalse((self.aicore / m.CLIENT_NAME).exists())
        self.assertEqual((self.google / m.CLIENT_NAME).stat().st_mode & 0o777, 0o600)
        before = self.snapshot()
        with mock.patch.object(m.secrets, 'token_hex', side_effect=AssertionError('secret regenerated')):
            self.assertFalse(m.apply(self.args, m.inspect(self.args)))
        self.assertEqual(before, self.snapshot())

    def test_migration_rotates_only_scoped_token_and_retires_aicore(self):
        old_token = 'c' * 64
        config = dict(self.config, nano_residency=dict(token=old_token,
            helper_state=str(self.helper), expected_uid=os.getuid()))
        self.write(self.host, config)
        self.write(self.aicore / m.CLIENT_NAME,
                   dict(token=old_token, port=self.config['port'], certificate_sha256=__import__('hashlib').sha256(b'abc').hexdigest()))
        plan = m.inspect(self.args)
        self.assertEqual(plan['state'], 'needs_aicore_migration')
        with self.assertRaises(m.ConfigurationError): m.apply(self.args, plan)
        self.assertFalse(Path(self.args.backup_dir).exists())
        self.args.migrate_aicore = True; self.assertTrue(m.apply(self.args, plan))
        self.assertFalse((self.aicore / m.CLIENT_NAME).exists())
        self.assertTrue((Path(self.args.backup_dir) / 'aicore.json.retired').exists())
        now = json.loads(self.host.read_text())
        self.assertNotEqual(now['nano_residency']['token'], old_token)
        self.assertEqual(now['token'], self.config['token'])

    def test_symlink_config_rejected(self):
        actual = self.host.with_suffix('.real'); self.host.rename(actual); self.host.symlink_to(actual)
        with self.assertRaises(OSError): m.inspect(self.args)

    def test_symlink_app_parent_rejected(self):
        actual = self.google.with_name('actual'); self.google.rename(actual); self.google.symlink_to(actual)
        with self.assertRaises(m.ConfigurationError): m.inspect(self.args)

    def test_group_readable_config_rejected(self):
        self.host.chmod(0o640)
        with self.assertRaises(m.ConfigurationError): m.inspect(self.args)

    def test_world_writable_app_directory_rejected(self):
        self.google.chmod(0o777)
        with self.assertRaises(m.ConfigurationError): m.inspect(self.args)

    def test_hardlink_config_rejected(self):
        os.link(self.host, self.host.with_suffix('.alias'))
        with self.assertRaises(m.ConfigurationError): m.inspect(self.args)

    def test_wrong_selinux_type_rejected(self):
        with mock.patch.object(m, 'label', return_value='u:object_r:shell_data_file:s0'):
            with self.assertRaises(m.ConfigurationError): m.inspect(self.args)

    def test_invalid_certificate_rejected(self):
        self.cert.write_text('invalid certificate')
        with self.assertRaises(m.ConfigurationError): m.inspect(self.args)

    def test_partial_configuration_rejected(self):
        self.write(self.google / m.CLIENT_NAME, dict(token='c' * 64))
        with self.assertRaises(m.ConfigurationError): m.inspect(self.args)

    def test_changed_input_rejected_before_backup(self):
        plan = m.inspect(self.args); self.write(self.host, dict(self.config, port=443))
        with self.assertRaises(m.ConfigurationError): m.apply(self.args, plan)
        self.assertFalse(Path(self.args.backup_dir).exists())

    def test_replaced_directory_rejected_before_backup(self):
        plan = m.inspect(self.args)
        self.google.rename(self.google.with_name('original'))
        self.google.mkdir(mode=0o771)
        with self.assertRaises(m.ConfigurationError): m.apply(self.args, plan)
        self.assertFalse(Path(self.args.backup_dir).exists())

    def test_parent_swap_cannot_redirect_privileged_write(self):
        plan = m.inspect(self.args)
        victim = self.root / 'victim'; victim.mkdir(mode=0o700)
        target = victim / m.CLIENT_NAME; self.write(target, {'keep': 'unchanged'})
        before = target.read_bytes()
        original = self.google.with_name('original')
        replace = os.replace
        swapped = False

        def swap_and_replace(source, destination, **kwargs):
            nonlocal swapped
            if not swapped:
                self.google.rename(original)
                self.google.symlink_to(victim, target_is_directory=True)
                swapped = True
            return replace(source, destination, **kwargs)

        progress = {}
        with mock.patch.object(m.os, 'replace', side_effect=swap_and_replace):
            with self.assertRaises(m.ConfigurationError): m.apply(self.args, plan, progress)
        self.assertTrue(progress['writes_started'])
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(json.loads((original / m.CLIENT_NAME).read_text())['port'], self.config['port'])
        self.assertFalse(list(original.glob('.nano-residency-*')))

    def test_second_write_failure_reports_incomplete_without_secrets(self):
        original_host = self.host.read_bytes()
        atomic = m.atomic
        calls = 0

        def fail_second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError('private path: ' + str(self.host))
            return atomic(*args, **kwargs)

        stream = io.StringIO()
        with mock.patch.object(m, 'atomic', side_effect=fail_second), contextlib.redirect_stdout(stream):
            self.assertEqual(m.main(self.argv(apply=True)), 1)
        output = stream.getvalue()
        report = json.loads(output)
        self.assertEqual(report['state'], 'apply_incomplete')
        self.assertIsNone(report['changed'])
        self.assertTrue(report['changes_may_have_occurred'])
        client = json.loads((self.google / m.CLIENT_NAME).read_text())
        self.assertEqual(self.host.read_bytes(), original_host)
        self.assertEqual((Path(self.args.backup_dir) / 'host.json.before').read_bytes(), original_host)
        for private in (str(self.root), self.config['token'], client['token']):
            self.assertNotIn(private, output)
        # Interrupted multi-file state must not be silently adopted or overwritten.
        with self.assertRaises(m.ConfigurationError): m.inspect(self.args)

    def test_preflight_failure_reports_unchanged(self):
        before = self.snapshot()
        stream = io.StringIO()
        with mock.patch.object(m, 'checker_identity', side_effect=m.ConfigurationError('private details')):
            with contextlib.redirect_stdout(stream): self.assertEqual(m.main(self.argv(apply=True)), 1)
        report = json.loads(stream.getvalue())
        self.assertEqual(report['state'], 'rejected')
        self.assertIs(report['changed'], False)
        self.assertIs(report['changes_may_have_occurred'], False)
        self.assertNotIn('private details', stream.getvalue())
        self.assertEqual(before, self.snapshot())

    def test_failed_identity_check_has_no_side_effects(self):
        before = self.snapshot()
        with mock.patch.object(m, 'checker_identity', side_effect=m.ConfigurationError('wrong checker')):
            with self.assertRaises(m.ConfigurationError): m.inspect(self.args)
        self.assertEqual(before, self.snapshot())

    def test_output_contains_no_secret_or_private_config(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream): self.assertEqual(m.main(self.argv()), 0)
        output = stream.getvalue()
        self.assertNotIn(self.config['token'], output); self.assertNotIn(str(self.root), output)
        self.assertEqual(json.loads(output)['state'], 'needs_apply')


if __name__ == '__main__': unittest.main()
