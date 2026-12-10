#!/usr/bin/env python3
"""Private loopback adapter: Android AppFunction -> the existing MCP o_execute.

Run as the Termux user with a mode-0600 host configuration. The Android app
receives only a loopback port and bearer token in its private files directory.
There is no source interpretation, planner, JNI fallback, or execution retry.
"""
import argparse
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import re
import select
import signal
import ssl
import socket
import struct
import subprocess
import threading
import time


class ResidencyBroker:
    """Serialize the two owned NPU paths without widening the private Unix socket.

    Reservations survive host/helper restarts. Time, disconnects and failed
    process inspection never authorize release; only cleanup or proven death do.
    """
    CHECKER = '/data/adb/ostadix/kernel/ostadix-process-identity'
    UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')

    def __init__(self, config):
        if (not isinstance(config, dict) or set(config) != {'token', 'helper_state', 'expected_uid'}
                or not isinstance(config['token'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', config['token'])
                or type(config['expected_uid']) is not int or not 1 <= config['expected_uid'] <= 4294967295):
            raise ValueError('invalid Nano residency host configuration')
        self.state = Path(config['helper_state'])
        metadata = self.state.stat()
        if (not self.state.is_absolute() or not self.state.is_dir()
                or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077):
            raise ValueError('Nano helper state must be private and owned by this account')
        self.token = config['token']
        self.uid = config['expected_uid']
        self.lock = threading.RLock()

    def helper(self, command, **parameters):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(10)
            connection.connect(str(self.state / 'control.sock'))
            _, uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != os.getuid():
                raise RuntimeError('Nano helper peer identity mismatch')
            connection.sendall(json.dumps(dict(command=command, **parameters)).encode() + b'\n')
            with connection.makefile('rb') as incoming:
                frame = incoming.readline(16385)
            if len(frame) > 16384 or not frame.endswith(b'\n'):
                raise RuntimeError('invalid Nano helper response')
            response = json.loads(frame)
            if not isinstance(response, dict) or response.get('ok') is not True:
                raise RuntimeError('Nano helper rejected residency request')
            return response['result']

    @classmethod
    def owner(cls, value, require_boot=False):
        if (not isinstance(value, dict)
                or not isinstance(value.get('request_id'), str)
                or not re.fullmatch(r'[A-Za-z0-9._:-]{1,80}', value['request_id'])
                or type(value.get('pid')) is not int or not 1 <= value['pid'] <= 2147483647
                or not isinstance(value.get('start_ticks'), str)
                or not re.fullmatch(r'[1-9][0-9]{0,19}', value['start_ticks'])
                or int(value['start_ticks']) > 18446744073709551615):
            raise ValueError('invalid Nano residency owner')
        if require_boot and (not isinstance(value.get('boot_id'), str)
                             or not cls.UUID.fullmatch(value['boot_id'])):
            raise ValueError('invalid Nano residency boot identity')

    def identity(self, owner):
        self.owner(owner, require_boot='boot_id' in owner)
        # Fixed root-owned executable and validated decimal/UUID arguments only.
        arguments = [str(owner['pid']), owner['start_ticks'], str(self.uid)]
        if 'boot_id' in owner:
            arguments.append(owner['boot_id'])
        command = self.CHECKER + ' ' + ' '.join(arguments)
        try:
            result = subprocess.run(['/system/bin/su', '0', '-c', command],
                                    capture_output=True, timeout=5, check=False)
            if result.returncode != 0 or len(result.stdout) > 4096:
                return None
            record = json.loads(result.stdout)
            if (not isinstance(record, dict) or set(record) != {'state', 'reason', 'pid', 'uid',
                    'start_ticks', 'boot_id', 'expected_uid', 'expected_start_ticks'}
                    or record.get('state') not in ('alive', 'dead')
                    or type(record.get('pid')) is not int or record['pid'] != owner['pid']
                    or (record.get('uid') is not None and (type(record['uid']) is not int
                        or not 0 <= record['uid'] <= 4294967295))
                    or (record.get('start_ticks') is not None and (type(record['start_ticks']) is not int
                        or not 1 <= record['start_ticks'] <= 18446744073709551615))
                    or type(record.get('expected_uid')) is not int or record['expected_uid'] != self.uid
                    or type(record.get('expected_start_ticks')) is not int
                    or record['expected_start_ticks'] != int(owner['start_ticks'])
                    or not isinstance(record.get('reason'), str)
                    or not isinstance(record.get('boot_id'), str)
                    or not self.UUID.fullmatch(record['boot_id'])):
                return None
            reasons = {'alive': {'identity_matches'}, 'dead': {'different_boot', 'different_start_ticks',
                                                             'matched_process_exited', 'pid_absent'}}
            if record['reason'] not in reasons[record['state']]:
                return None
            if record['state'] == 'dead':
                reason = record['reason']
                if (reason == 'different_boot' and ('boot_id' not in owner or record['boot_id'] == owner['boot_id']
                            or record['uid'] is not None or record['start_ticks'] is not None)
                        or reason != 'different_boot' and 'boot_id' in owner and record['boot_id'] != owner['boot_id']
                        or reason == 'different_start_ticks' and (record['start_ticks'] is None
                            or record['start_ticks'] == int(owner['start_ticks']) or record['uid'] is not None)
                        or reason == 'pid_absent' and (record['uid'] is not None or record['start_ticks'] is not None)
                        or reason == 'matched_process_exited' and (record['uid'] != self.uid
                            or record['start_ticks'] != int(owner['start_ticks']))):
                    return None
            if record['state'] == 'alive' and (record.get('uid') != self.uid
                    or str(record.get('start_ticks')) != owner['start_ticks']
                    or ('boot_id' in owner and record['boot_id'] != owner['boot_id'])):
                return None
            return record
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None

    def recover(self):
        with self.lock:
            reservation = self.helper('external_reservation')
            if reservation is None:
                return
            self.owner(reservation, require_boot=True)
            lease = reservation.get('lease')
            if not isinstance(lease, str) or not re.fullmatch(r'[0-9a-f]{32}', lease):
                raise RuntimeError('invalid persisted Nano reservation')
            state = self.identity(reservation)
            if state is not None and state['state'] == 'dead':
                self.helper('release_external', lease=lease)
                log('nano_residency_dead_owner_released', pid=reservation['pid'])

    def request(self, body):
        if not isinstance(body, dict):
            raise ValueError('residency request must be an object')
        with self.lock:
            if body.get('operation') == 'acquire':
                if set(body) != {'operation', 'request_id', 'pid', 'start_ticks'}:
                    raise ValueError('invalid residency acquire fields')
                self.owner(body)
                self.recover()
                state = self.identity(body)
                if state is None or state['state'] != 'alive':
                    raise RuntimeError('Nano process identity is not proven alive; not dispatched')
                result = self.helper('reserve_external', request_id=body['request_id'],
                                     pid=body['pid'], start_ticks=body['start_ticks'], boot_id=state['boot_id'])
                if (not isinstance(result, dict) or not isinstance(result.get('lease'), str)
                        or not re.fullmatch(r'[0-9a-f]{32}', result['lease'])
                        or result.get('residency') != 'idle'):
                    raise RuntimeError('Nano reservation was not confirmed; not dispatched')
                return result
            if body.get('operation') == 'release':
                if (set(body) != {'operation', 'lease', 'cleanup_complete'}
                        or body['cleanup_complete'] is not True
                        or not isinstance(body['lease'], str)
                        or not re.fullmatch(r'[0-9a-f]{32}', body['lease'])):
                    raise ValueError('invalid residency cleanup confirmation')
                return self.helper('release_external', lease=body['lease'])
            raise ValueError('unknown residency operation')

    def monitor(self):
        while True:
            try:
                self.recover()
            except Exception:
                # Unavailable helper/checker never means the owner has exited.
                pass
            time.sleep(5)


def log(event, **fields):
    print(json.dumps(dict(event=event, **fields)), flush=True)


def send(process, frame):
    process.stdin.write(json.dumps(frame, separators=(",", ":")).encode() + b"\n")
    process.stdin.flush()


def mcp_arguments(body, max_timeout_ms):
    """Validate the Android envelope and map it to the current o_execute schema."""
    if not isinstance(body, dict):
        raise ValueError('request must be a JSON object')
    if set(body) - {'source', 'bindings', 'constraints', 'action'}:
        raise ValueError('only source, bindings, constraints and action are accepted')
    action = body.get('action', 'execute')
    if action not in ('execute', 'check'):
        raise ValueError('action must be execute or check; not dispatched')
    source = body.get('source')
    if not isinstance(source, str) or len(source.encode()) > 65536:
        raise ValueError('source must be text within the 65536-byte host limit')
    bindings = body.get('bindings', {})
    if not isinstance(bindings, dict):
        raise ValueError('bindings must be a JSON object')
    if bindings:
        raise ValueError('current o_execute does not support nonempty bindings; not dispatched')
    constraints = body.get('constraints', {})
    if not isinstance(constraints, dict):
        raise ValueError('constraints must be a JSON object')
    if set(constraints) - {'timeout_ms'}:
        raise ValueError('only constraints.timeout_ms is supported; not dispatched')
    timeout = constraints.get('timeout_ms', max_timeout_ms)
    if type(timeout) is not int or not 1 <= timeout <= max_timeout_ms:
        raise ValueError('timeout exceeds host policy')
    # MCP accepts whole seconds; the host still cancels at the exact ms budget.
    arguments = dict(source=source, timeout_secs=(timeout + 999) // 1000)
    if action == 'check':
        arguments['action'] = 'check'
    return arguments, timeout


def mcp_environment(root):
    env = dict(os.environ, O_LANG_ROOT=root, O_BACKENDS_DIR=root + '/backends',
               OSTADIX_O_CLI_BIN=root + '/target/release/o-cli',
               OSTADIX_RUNTIME_PATH_MODE='discover-local')
    try:
        context = Path('/proc/self/attr/current').read_text().strip('\0\n')
    except OSError:
        context = ''
    if context == 'u:r:ksu:s0':
        # Direct app-file execution was verified in this host context. Termux's
        # automatic linker wrapper otherwise makes O's current_exe() identify
        # linker64, so admitted --o-backend launches target the wrong image.
        # Set this before MCP initializes its preload library; changing the
        # already-running Python host's environment is too late for its cache.
        env['TERMUX_EXEC__SYSTEM_LINKER_EXEC__MODE'] = 'disable'
    return env


def stop_tree(process):
    """Emergency cleanup of the owned subprocess and observed descendants."""
    if process.poll() is not None:
        return
    pending = [process.pid]
    stopped = set()
    while pending:
        pid = pending.pop()
        if pid in stopped:
            continue
        try:
            os.kill(pid, signal.SIGSTOP)
        except ProcessLookupError:
            continue
        stopped.add(pid)
        for entry in Path('/proc').iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                parent = int((entry / 'stat').read_text().rsplit(') ', 1)[1].split()[1])
                if parent == pid:
                    pending.append(int(entry.name))
            except (OSError, ValueError, IndexError):
                pass
    for pid in stopped:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait(timeout=5)


class Host(ThreadingHTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *args):
        pass

    def respond(self, status, result):
        self.connection.settimeout(5)
        data = json.dumps(result, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        config = self.server.config
        if self.path == '/nano_residency':
            broker = getattr(self.server, 'residency', None)
            if broker is None or not hmac.compare_digest(
                    self.headers.get('Authorization', ''), 'Bearer ' + broker.token):
                self.respond(403, dict(error='unauthorized'))
                return
            try:
                self.connection.settimeout(5)
                length = int(self.headers.get('Content-Length', '-1'))
                if not 1 <= length <= 1024:
                    raise ValueError('residency request exceeds transport limit')
                body = json.loads(self.rfile.read(length))
                result = broker.request(body)
                self.respond(200, dict(ok=True, result=result))
            except ValueError:
                self.respond(400, dict(error='invalid residency request; not dispatched'))
            except Exception:
                self.respond(503, dict(error='residency unavailable; no native dispatch authorized'))
            return
        if self.path != '/o_execute' or not hmac.compare_digest(
                self.headers.get('Authorization', ''), 'Bearer ' + config['token']):
            self.respond(403, dict(error='unauthorized'))
            return
        if not self.server.slots.acquire(blocking=False):
            self.respond(503, dict(error='host execution capacity reached; not dispatched'))
            return
        process = None
        dispatched = False
        caller_disconnected = False
        request_id = self.headers.get('X-Ostadix-Request', '')[:100]
        try:
            self.connection.settimeout(5)
            length = int(self.headers.get('Content-Length', '-1'))
            if not 0 <= length <= 2 * 1024 * 1024:
                raise ValueError('request exceeds host transport limit')
            body = json.loads(self.rfile.read(length))
            arguments, timeout = mcp_arguments(body, config['max_timeout_ms'])
            source = arguments['source']
            root = config['root']
            env = mcp_environment(root)
            process = subprocess.Popen([config['mcp_executable']], cwd=root, env=env,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
            frames = queue.Queue(maxsize=32)

            def read_frames():
                try:
                    while True:
                        line = process.stdout.readline(8 * 1024 * 1024 + 1)
                        if not line:
                            raise RuntimeError('MCP closed before result')
                        if len(line) > 8 * 1024 * 1024:
                            raise RuntimeError('MCP response exceeds transport limit')
                        frames.put(json.loads(line), timeout=1)
                except Exception as error:
                    try:
                        frames.put(error, timeout=1)
                    except queue.Full:
                        pass

            threading.Thread(target=read_frames, daemon=True).start()
            send(process, dict(jsonrpc='2.0', id=1, method='initialize', params=dict(
                protocolVersion='2025-03-26', capabilities={},
                clientInfo=dict(name='android-appfunction-host', version='1'))))
            initialized = frames.get(timeout=10)
            if isinstance(initialized, Exception) or 'error' in initialized:
                raise RuntimeError('MCP initialization failed; not dispatched')
            send(process, dict(jsonrpc='2.0', method='notifications/initialized'))
            deadline = time.monotonic() + timeout / 1000
            send(process, dict(jsonrpc='2.0', id=2, method='tools/call',
                               params=dict(name='o_execute', arguments=arguments)))
            dispatched = True
            self.connection.setblocking(False)
            log('mcp_dispatch', app_request=request_id, action=arguments.get('action', 'execute'),
                source_sha256=hashlib.sha256(source.encode()).hexdigest())
            cancellation_sent = False
            while True:
                try:
                    frame = frames.get(timeout=0.05)
                except queue.Empty:
                    frame = None
                if isinstance(frame, Exception):
                    raise frame
                if frame and frame.get('id') == 2:
                    if 'error' in frame:
                        raise RuntimeError('MCP returned a protocol error after dispatch; no retry')
                    result = frame['result']
                    structured = result.get('structuredContent', {})
                    if not isinstance(structured, dict):
                        structured = {}
                    log('mcp_result', app_request=request_id,
                        job_id=structured.get('job_id'), state=structured.get('state'),
                        is_error=result.get('isError', False), cancelled=cancellation_sent)
                    # A host deadline still has a caller awaiting the real result.
                    if not caller_disconnected:
                        self.respond(200, result)
                    break
                if not cancellation_sent:
                    readable, _, _ = select.select([self.connection], [], [], 0)
                    if readable:
                        try:
                            caller_disconnected = not self.connection.recv(1)
                        except (ssl.SSLWantReadError, BlockingIOError):
                            pass
                        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
                            # Android may abort TLS without a close_notify alert.
                            # Forward cancellation, then stop reading this socket.
                            caller_disconnected = True
                if not cancellation_sent and (caller_disconnected or time.monotonic() > deadline):
                    send(process, dict(jsonrpc='2.0', method='notifications/cancelled',
                                       params=dict(requestId=2, reason='Android caller cancellation or host deadline')))
                    log('mcp_cancel', app_request=request_id,
                        cause='caller_disconnect' if caller_disconnected else 'host_deadline')
                    cancellation_sent = True
                    deadline = time.monotonic() + 5
                elif cancellation_sent and time.monotonic() > deadline:
                    raise TimeoutError('MCP did not settle cancellation; no retry')
        except Exception as error:
            log('host_failure', app_request=request_id, dispatched=dispatched,
                error_class=type(error).__name__)
            if not caller_disconnected:
                try:
                    self.respond(502 if dispatched else 400, dict(
                        error=str(error), dispatched=dispatched, retry=False))
                except OSError:
                    pass
        finally:
            if process is not None:
                try:
                    process.stdin.close()
                    process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    stop_tree(process)
            self.server.slots.release()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    if args.config.stat().st_mode & 0o077:
        raise SystemExit('host config must be private (mode 0600)')
    config = json.loads(args.config.read_text())
    if len(config['token']) < 64 or not 1 <= config['max_timeout_ms'] <= 900000:
        raise SystemExit('invalid host policy')
    server = Host(('127.0.0.1', config['port']), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(config['certificate'], config['private_key'])
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.config = config
    server.slots = threading.BoundedSemaphore(4)
    server.residency = ResidencyBroker(config['nano_residency']) if 'nano_residency' in config else None
    if server.residency is not None:
        if hmac.compare_digest(server.residency.token, config['token']):
            raise SystemExit('Nano residency must have its own credential')
        threading.Thread(target=server.residency.monitor, name='nano-residency-recovery', daemon=True).start()
    log('host_ready', uid=os.getuid(), port=config['port'], tool='o_execute',
        nano_residency=server.residency is not None)
    server.serve_forever()


if __name__ == '__main__':
    main()
