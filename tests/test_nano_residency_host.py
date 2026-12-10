"""Cross-UID Nano reservations: authentication, identity, and fail-closed recovery."""
import importlib.util
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location('residency_host', Path(__file__).resolve().parents[1]
                                            / 'scripts/ostadix_appfunction_host.py')
HOST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HOST)
BOOT = '11111111-2222-3333-4444-555555555555'
LEASE = 'a' * 32
OWNER = dict(request_id='synthetic-1', pid=123, start_ticks='456', boot_id=BOOT)


class ResidencyHostTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.broker = HOST.ResidencyBroker(dict(token='b' * 64,
                helper_state=self.directory.name, expected_uid=10173))

    def checker(self, **changes):
        return dict(state='alive', reason='identity_matches', pid=123, start_ticks=456,
                    uid=10173, boot_id=BOOT, expected_uid=10173, expected_start_ticks=456, **changes)

    def test_exact_identity_and_fixed_numeric_root_bridge(self):
        reply = SimpleNamespace(returncode=0, stdout=json.dumps(self.checker()).encode())
        with patch.object(HOST.subprocess, 'run', return_value=reply) as run:
            self.assertEqual(self.broker.identity(OWNER)['state'], 'alive')
            self.assertEqual(run.call_args.args[0], ['/system/bin/su', '0', '-c',
                    self.broker.CHECKER + ' 123 456 10173 ' + BOOT])
        for key, value in [('pid', True), ('pid', '123;id'), ('start_ticks', '456;id'),
                           ('boot_id', BOOT + ';id'), ('request_id', 'bad\nrequest')]:
            with self.subTest(key=key), patch.object(HOST.subprocess, 'run') as run:
                with self.assertRaises(ValueError): self.broker.identity(dict(OWNER, **{key: value}))
                run.assert_not_called()

    def test_unknown_or_wrong_identity_never_authorizes_release(self):
        records = [dict(self.checker(), uid=1000), dict(self.checker(), start_ticks='457'),
                   dict(self.checker(), boot_id='66666666-2222-3333-4444-555555555555'),
                   dict(self.checker(), state='unknown'), {}, []]
        for record in records:
            with self.subTest(record=record), patch.object(HOST.subprocess, 'run',
                    return_value=SimpleNamespace(returncode=0, stdout=json.dumps(record).encode())):
                self.assertIsNone(self.broker.identity(OWNER))
        with patch.object(HOST.subprocess, 'run', return_value=SimpleNamespace(
                returncode=1, stdout=json.dumps(dict(self.checker(), state='dead')).encode())):
            self.assertIsNone(self.broker.identity(OWNER))

    def test_dead_proof_requires_full_echo_and_consistent_reason(self):
        dead = dict(self.checker(), state='dead', reason='matched_process_exited')
        invalid = [dict(dead, expected_uid=1000), dict(dead, expected_start_ticks=457),
                   dict(dead, expected_start_ticks=True), dict(dead, reason=[]),
                   dict(dead, reason='different_boot'), dict(dead, uid=999),
                   dict(dead, reason='different_start_ticks', start_ticks=-1, uid=None),
                   dict(dead, reason='different_start_ticks', start_ticks=457, uid=10173),
                   dict(dead, reason='different_boot', boot_id='66666666-2222-3333-4444-555555555555'),
                   dict(dead, reason='different_start_ticks'), dict(dead, reason='pid_absent')]
        invalid.append({k: v for k, v in dead.items() if k != 'expected_uid'})
        invalid.append({k: v for k, v in dead.items() if k != 'expected_start_ticks'})
        for record in invalid:
            with self.subTest(record=record), patch.object(HOST.subprocess, 'run', return_value=SimpleNamespace(
                    returncode=0, stdout=json.dumps(record).encode())):
                self.assertIsNone(self.broker.identity(OWNER))
        valid = [dead, dict(dead, reason='pid_absent', uid=None, start_ticks=None),
                 dict(dead, reason='different_start_ticks', uid=None, start_ticks=457),
                 dict(dead, reason='different_boot', uid=None, start_ticks=None,
                      boot_id='66666666-2222-3333-4444-555555555555')]
        for record in valid:
            with self.subTest(record=record), patch.object(HOST.subprocess, 'run', return_value=SimpleNamespace(
                    returncode=0, stdout=json.dumps(record).encode())):
                self.assertEqual(self.broker.identity(OWNER), record)

    def test_integer_overflow_is_rejected_before_root_bridge(self):
        with patch.object(HOST.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                self.broker.identity(dict(OWNER, start_ticks='18446744073709551616'))
            run.assert_not_called()
        with self.assertRaises(ValueError):
            HOST.ResidencyBroker(dict(token='b' * 64, helper_state=self.directory.name,
                                     expected_uid=4294967296))

    def test_only_proven_dead_owner_releases_exact_persisted_lease(self):
        for state in (None, self.checker(), dict(self.checker(), state='dead')):
            helper = Mock(return_value=dict(OWNER, lease=LEASE))
            with patch.object(self.broker, 'helper', helper), \
                    patch.object(self.broker, 'identity', return_value=state), patch.object(HOST, 'log'):
                self.broker.recover()
            calls = [call for call in helper.call_args_list if call.args == ('release_external',)]
            self.assertEqual(len(calls), int(state is not None and state['state'] == 'dead'))
            if calls: self.assertEqual(calls[0].kwargs, dict(lease=LEASE))

    def test_acquire_forwards_verified_boot_identity(self):
        result = dict(lease=LEASE, residency='idle')
        with patch.object(self.broker, 'recover'), \
                patch.object(self.broker, 'identity', return_value=self.checker()), \
                patch.object(self.broker, 'helper', return_value=result) as helper:
            actual = self.broker.request(dict(operation='acquire', **{k: v for k, v in OWNER.items()
                                                                    if k != 'boot_id'}))
            self.assertEqual(actual, result)
            helper.assert_called_once_with('reserve_external', **OWNER)

    def test_failed_identity_prevents_reservation(self):
        with patch.object(self.broker, 'recover'), patch.object(self.broker, 'identity', return_value=None), \
                patch.object(self.broker, 'helper') as helper:
            with self.assertRaises(RuntimeError):
                self.broker.request(dict(operation='acquire', request_id='x', pid=123, start_ticks='456'))
            helper.assert_not_called()

    def test_cleanup_must_be_explicit_and_token_exact(self):
        with patch.object(self.broker, 'helper', return_value=dict(released=True)) as helper:
            for body in [dict(operation='release', lease=LEASE),
                         dict(operation='release', lease=LEASE, cleanup_complete=1),
                         dict(operation='release', lease=LEASE, cleanup_complete=False),
                         dict(operation='release', lease=LEASE, cleanup_complete=True, timeout=1)]:
                with self.assertRaises(ValueError): self.broker.request(body)
            helper.assert_not_called()
            self.broker.request(dict(operation='release', lease=LEASE, cleanup_complete=True))
            helper.assert_called_once_with('release_external', lease=LEASE)

    def test_endpoint_credentials_do_not_cross_capabilities(self):
        for path, token in [('/nano_residency', 'mcp-token'), ('/o_execute', 'b' * 64)]:
            handler = HOST.Handler.__new__(HOST.Handler)
            handler.path = path
            handler.headers = {'Authorization': 'Bearer ' + token}
            handler.server = SimpleNamespace(config={'token': 'mcp-token'}, residency=self.broker)
            handler.respond = Mock()
            with patch.object(self.broker, 'request') as request, patch.object(HOST.subprocess, 'Popen') as popen:
                handler.do_POST()
                self.assertEqual(handler.respond.call_args.args[0], 403)
                request.assert_not_called(); popen.assert_not_called()

    def test_endpoint_does_not_release_after_response_disconnect(self):
        body = dict(operation='acquire', request_id='synthetic-1', pid=123, start_ticks='456')
        payload = json.dumps(body).encode()
        handler = HOST.Handler.__new__(HOST.Handler)
        handler.path = '/nano_residency'
        handler.headers = {'Authorization': 'Bearer ' + 'b' * 64, 'Content-Length': str(len(payload))}
        handler.server = SimpleNamespace(config={}, residency=self.broker)
        handler.connection = Mock(); handler.rfile = io.BytesIO(payload)
        handler.respond = Mock(side_effect=BrokenPipeError())
        with patch.object(self.broker, 'request', return_value=dict(lease=LEASE, residency='idle')) as request:
            with self.assertRaises(BrokenPipeError): handler.do_POST()
            request.assert_called_once_with(body)


if __name__ == '__main__': unittest.main()
