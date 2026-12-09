"""NPU lifecycle and persistent external-reservation tests; no actual model."""
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from local_runtime import LocalClient, LocalError, LocalRuntime, _dispatch

BOOT = '12345678-1234-1234-1234-123456789abc'

def eventually(check, seconds=4):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.01)
    raise AssertionError('condition did not settle')

class DemandEngine:
    on_demand = True
    def __init__(self, state):
        self.model = {'backend': 'litert-npu', 'parallel': 1, 'max_output_tokens': 512}
        self.alive = False
        self.closed = False
        self.started = threading.Event()
        self.gate = threading.Event()
        self.calls = []
    def start(self):
        self.alive = True
        self.started.set()
    def is_alive(self):
        return self.alive
    def run(self, task, role, tokens, cancelled, register):
        self.calls.append(task)
        while not self.gate.wait(.01):
            if cancelled.is_set():
                raise LocalError('cancelled')
        return task, {}, False
    def close(self):
        self.closed = True
        self.alive = False
        self.gate.set()

class IdleResidencyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state = Path(self.temp.name)/'state'
        self.engines = []
        self.runtime = None
    def tearDown(self):
        if self.runtime:
            self.runtime.close()
        self.temp.cleanup()
    def create(self):
        def factory(state):
            engine = DemandEngine(state)
            self.engines.append(engine)
            return engine
        self.runtime = LocalRuntime(self.state, factory)
        return self.runtime
    def reserve(self, ident='request-one'):
        return _dispatch(self.runtime, dict(command='reserve_external', request_id=ident,
                                           pid=100, start_ticks='12345', boot_id=BOOT))
    def test_status_is_passive_load_is_serial_and_idle_releases_native_engine(self):
        r=self.create()
        for _ in range(3):
            self.assertTrue(r.status()['running'])
            self.assertFalse(r.status()['ready'])
            self.assertEqual(r.status()['residency'],'idle')
        self.assertFalse(self.engines[0].started.is_set())
        first=r.submit('test','first');second=r.submit('test','second')
        eventually(lambda:r.status()['active']==1)
        self.assertEqual(r.status()['queued'],1)
        self.engines[0].gate.set()
        eventually(lambda:all(j['state']=='completed' for j in r.jobs('test')))
        self.assertEqual(self.engines[0].calls,['first','second'])
        eventually(lambda:r.status()['residency']=='idle')
        self.assertTrue(self.engines[0].closed)
        third=r.submit('test','third')
        eventually(lambda:len(self.engines)==2 and r.status()['active']==1)
        self.engines[1].gate.set()
        eventually(lambda:r.read('test',third['id'])['state']=='completed')
        self.assertEqual(len(r.jobs('test')),3)
        self.assertNotEqual(first['id'],second['id'])
    def test_reservation_is_persistent_idempotent_and_blocks_prepare_and_queue(self):
        r=self.create();lease=self.reserve()
        self.assertEqual(self.reserve(),lease)
        self.assertEqual(json.loads((self.state/'residency.json').read_text())['reservation']['boot_id'],BOOT)
        _dispatch(r,{'command':'prepare'})
        job=r.submit('test','wait for Nano')
        time.sleep(.15)
        self.assertFalse(self.engines[0].started.is_set())
        self.assertEqual(r.read('test',job['id'])['state'],'queued')
        with self.assertRaises(LocalError):_dispatch(r,{'command':'release_external','lease':'wrong'})
        with self.assertRaises(LocalError):self.reserve('other-request')
        r.close();self.runtime=None
        r=self.create();self.assertTrue(r.status()['suspended'])
        self.assertEqual(r.read('test',job['id'])['state'],'interrupted')
        r.prepare();time.sleep(.15);self.assertFalse(self.engines[-1].started.is_set())
        self.assertEqual(_dispatch(r,{'command':'external_reservation'})['lease'],lease['lease'])
        _dispatch(r,{'command':'release_external','lease':lease['lease']})
        self.assertFalse(r.status()['suspended'])
        new=r.submit('test','fresh explicit request')
        eventually(lambda:r.status()['active']==1);self.engines[-1].gate.set()
        eventually(lambda:r.read('test',new['id'])['state']=='completed')
    def test_memory_admission_failure_is_healthy_idle_and_never_retries(self):
        r=self.create()
        calls=[]
        def deny():
            calls.append(True)
            return 'NPU load was not dispatched: insufficient memory fixture'
        self.engines[0].admission_error=deny
        job=r.submit('test','must not dispatch')
        eventually(lambda:r.read('test',job['id'])['state']=='failed')
        self.assertFalse(self.engines[0].started.is_set())
        self.assertIsNone(r.status()['error'])
        self.assertEqual(r.status()['residency'],'idle')
        self.assertIn('not dispatched',r.status()['admission_error'])
        self.engines[0].admission_error=lambda:None
        time.sleep(.2)
        self.assertEqual(len(calls),1)
        self.assertFalse(self.engines[0].started.is_set())
        new=r.submit('test','new explicit request')
        eventually(lambda:r.status()['active']==1)
        self.engines[0].gate.set()
        eventually(lambda:r.read('test',new['id'])['state']=='completed')
        self.assertEqual(self.engines[0].calls,['new explicit request'])

    def test_busy_work_cannot_be_reserved_or_interrupted(self):
        r=self.create();r.submit('test','in flight')
        eventually(lambda:r.status()['active']==1)
        with self.assertRaisesRegex(LocalError,'busy'):self.reserve()
        self.assertFalse((self.state/'residency.json').exists())
        self.assertEqual(r.status()['active'],1)
    def test_bad_reservation_fails_closed_on_restart(self):
        self.state.mkdir();(self.state/'residency.json').write_text('{"bad": true}')
        with self.assertRaisesRegex(LocalError,'persisted NPU reservation'):
            self.create()
        self.assertFalse(self.engines[0].started.is_set())
    def test_reservation_argument_validation_and_protocol_fields(self):
        r=self.create()
        for changes in [{'pid':True},{'pid':0},{'start_ticks':'x;id'}, {'boot_id':'wrong'}, {'request_id':'space invalid'}]:
            request=dict(command='reserve_external',request_id='valid',pid=100,start_ticks='12345',boot_id=BOOT)
            request.update(changes)
            with self.assertRaises(LocalError):_dispatch(r,request)
        with self.assertRaises(LocalError):_dispatch(r,dict(command='prepare',unexpected=True))
        self.assertFalse(r.status()['suspended'])

class SocketReservationTests(unittest.TestCase):
    @unittest.skipIf(os.getuid() == 0, 'Actual daemon rejects root; run as ordinary Termux')
    def test_actual_same_uid_socket_protocol_carries_boot_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            state=Path(directory)/'state'
            root=Path(__file__).resolve().parents[1]
            code=("import sys;sys.path.insert(0,"+repr(str(root))+ ");sys.path.insert(0,"+
                  repr(str(root/'tests'))+");from test_idle_residency import DemandEngine;"+
                  "from local_runtime import serve;serve("+repr(str(state))+",DemandEngine)")
            process=subprocess.Popen([sys.executable,'-c',code],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            client=LocalClient(state)
            try:
                eventually(lambda:client.status()['running'])
                self.assertEqual(client.status()['residency'],'idle')
                lease=client.reserve_external('socket-request',100,'12345',BOOT)
                self.assertEqual(client.external_reservation()['boot_id'],BOOT)
                self.assertTrue(client.prepare()['suspended'])
                with self.assertRaises(LocalError):client.release_external('wrong')
                self.assertTrue(client.release_external(lease['lease'])['released'])
            finally:
                client._stop_once()
                process.communicate(timeout=8)
                self.assertEqual(process.returncode,0)

if __name__=='__main__':unittest.main()
