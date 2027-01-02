#!/usr/bin/env python3
"""Persistent local MCP bridge for short-lived agent function invocations.

Each binary/root/backends tuple owns one private Unix socket and one stdio MCP
session. Run ``TOOL JSON`` or pipe a JSON object into ``TOOL -``. To send a
complete O document directly, use ``--check``, ``--plan`` or ``--execute`` with
a path or ``-`` for UTF-8 source on standard input.
Search the catalog with ``--find "runtime report"`` or read a workflow with
``--guide start``. Use ``--cli COMMAND [ARGS...]`` for o_cli in the caller's working directory.
If a workflow or command is missing, compare advertised names with
``o capabilities --json | ostadix-mcp-client --compare-catalog``.
Place client flags first. Every argument after COMMAND goes to that command.
Use ``--stdout-json --cli runtime-check --list-profiles --json`` to read
the command's JSON directly. Diagnostics go to stderr.
For longer runs, use ``--background --cli COMMAND [ARGS...]``. Keep the
returned job_id and use ``--job-status ID`` or ``--job-read ID`` in the
same session. Add ``--wait-ms 5000`` to a status check or export to give
the job up to five seconds to finish. Use ``--job-export ID DIRECTORY`` to save a finished job's
status and both byte streams without resubmitting the command.
The ``call_tool`` function remains compatible with existing aichat wrappers.
Use ``--compact TOOL JSON`` for a JSON envelope without an exact duplicate
of a successful tool's structuredContent. This only changes CLI output.
Execution tools have no transport deadline by default. ``--timeout`` (or the
API timeout argument) takes precedence over ``OSTADIX_MCP_CLIENT_TIMEOUT``;
either setting explicitly selects a transport deadline, with 0 unbounded.
Interactive CLI execution displays a best-effort request timer on stderr. Use ``--progress``
to also display it when redirected, or ``--no-progress`` to suppress it.
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import select
import signal
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any


MAX_FRAME_BYTES = 16 * 1024 * 1024
STARTUP_TIMEOUT = 20.0
SOCKET_PATH_ERROR = "bridge socket path is too long; set OSTADIX_MCP_CLIENT_DIR to a shorter private directory"
PROTOCOL_VERSION = "2025-03-26"
DEFAULT_TRANSPORT_TIMEOUT = 600.0
UNBOUNDED_EXECUTION_TOOLS = frozenset({
    "o_execute", "o_cli", "o_eval", "o_operation", "o_run", "o_olangc",
    "o_analyze_intent", "o_execute_intent", "o_search_run",
    "o_lean_check", "o_lean_verify",
})
PROGRESS_INTERVAL = 1.0
PROGRESS_JOIN_TIMEOUT = 0.05


class BridgeError(RuntimeError):
    """Local bridge or MCP transport failure."""


def _json_line(value: dict[str, Any]) -> bytes:
    frame = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
    if len(frame) > MAX_FRAME_BYTES:
        raise BridgeError("JSON frame exceeds the 16 MiB transport bound")
    return frame


def _read_frame(stream: Any) -> dict[str, Any]:
    line = stream.readline(MAX_FRAME_BYTES + 1)
    if not line:
        raise BridgeError("connection closed before a response arrived")
    if len(line) > MAX_FRAME_BYTES or not line.endswith(b"\n"):
        raise BridgeError("JSON frame exceeds the 16 MiB transport bound")
    try:
        value = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BridgeError("invalid JSON transport frame") from error
    if not isinstance(value, dict):
        raise BridgeError("JSON transport frame must be an object")
    return value


def _positive_timeout(value: Any) -> float:
    if isinstance(value, bool):
        raise BridgeError("timeout must be a nonnegative finite number (0 means unbounded)")
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError) as error:
        raise BridgeError("timeout must be a nonnegative finite number (0 means unbounded)") from error
    if not math.isfinite(seconds) or seconds < 0:
        raise BridgeError("timeout must be a nonnegative finite number (0 means unbounded)")
    return seconds


def _is_language_root(path: Path) -> bool:
    return all((path / name).is_file() for name in (
        "Cargo.toml", "backends/python_shim.py", "examples/hello.O",
    ))


def _installation_metadata(binary: Path) -> dict[str, Any]:
    try:
        metadata = json.loads((binary.parent / "ostadix-install.json").read_text())
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(metadata, dict) or metadata.get("schema") not in (1, "ostadix.install/v1"):
        return {}
    return metadata


def _default_root(metadata: dict[str, Any], current: Path, home: Path) -> Path:
    installed = metadata.get("repo_root")
    candidates = [Path(installed)] if isinstance(installed, str) else []
    candidates.extend([current, *current.parents, Path("/usr/src/ostadix"),
                       home / "OSTADIX", home / "Ostadix-lang", home / "O-lang"])
    return next((path.resolve() for path in candidates if _is_language_root(path)),
                home / "OSTADIX")


@dataclass(frozen=True)
class Configuration:
    binary: Path
    root: Path
    backends: Path
    directory: Path

    @classmethod
    def from_environment(cls) -> Configuration:
        home = Path.home()
        requested = os.environ.get("OSTADIX_MCP", str(home / ".local/bin/ostadix-mcp"))
        located = shutil.which(requested) if os.sep not in requested else requested
        binary = Path(located or requested).expanduser().absolute()
        metadata = _installation_metadata(binary)
        configured = os.environ.get("O_LANG_ROOT")
        if configured is None:
            root = _default_root(metadata, Path.cwd(), home).resolve()
        elif not configured:
            raise BridgeError("O_LANG_ROOT must name an existing directory")
        else:
            # Validate directories only when launching a new server. A moved
            # app must not prevent access to an existing session and its jobs.
            root = Path(configured).expanduser().resolve()
        default_backends = root / "backends"
        installed_root, installed_backends = metadata.get("repo_root"), metadata.get("backends_dir")
        if (isinstance(installed_root, str) and Path(installed_root).resolve() == root
                and isinstance(installed_backends, str) and Path(installed_backends).is_dir()):
            default_backends = Path(installed_backends)
        backends = Path(os.environ.get("O_BACKENDS_DIR", default_backends)).expanduser().resolve()
        # macOS TMPDIR can be too long for sockaddr_un. Keep the default path
        # short; the directory itself is checked for owner, mode, and symlinks.
        directory = Path(os.environ.get("OSTADIX_MCP_CLIENT_DIR", f"/tmp/ostadix-mcp-client-{os.getuid()}"))
        return cls(binary, root, backends, directory.expanduser().absolute())

    @property
    def key(self) -> str:
        encoded = json.dumps([str(self.binary), str(self.root), str(self.backends)], separators=(",", ":"))
        return hashlib.sha256(encoded.encode()).hexdigest()[:24]

    @property
    def socket_path(self) -> Path:
        return self.directory / f"{self.key}.sock"

    def private_directory(self) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check_directory(self.directory.lstat())

    def _check_directory(self, metadata: os.stat_result) -> None:
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
            raise BridgeError(f"bridge directory must be an owned, non-symlink directory with mode 0700: {self.directory}")

    @contextmanager
    def socket_address(self) -> Iterator[str]:
        """Shorten only the address passed to bind/connect, keeping the socket in place."""
        path = self.socket_path
        if len(os.fsencode(path)) < 104:
            yield str(path)
            return
        if sys.platform != "linux":
            raise BridgeError(SOCKET_PATH_ERROR)

        # A relative path would require changing cwd in a multithreaded process.
        # Hold the checked directory open until the socket operation returns.
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            metadata = os.fstat(fd)
            self._check_directory(metadata)
            alias = Path(f"/proc/self/fd/{fd}")
            try:
                if not os.path.samestat(metadata, alias.stat()):
                    raise BridgeError(SOCKET_PATH_ERROR)
            except OSError as error:
                raise BridgeError(SOCKET_PATH_ERROR) from error
            yield str(alias / path.name)
        finally:
            os.close(fd)

    def environment(self) -> dict[str, str]:
        environment = os.environ.copy()
        environment.update({
            "OSTADIX_MCP": str(self.binary),
            "O_LANG_ROOT": str(self.root),
            "O_BACKENDS_DIR": str(self.backends),
            "OSTADIX_MCP_CLIENT_DIR": str(self.directory),
        })
        environment["PATH"] = os.pathsep.join([
            str(Path.home() / ".local/bin"), str(self.root / "target/release"),
            environment.get("PATH", "/usr/bin:/bin"),
        ])
        return environment


def _private_file(path: Path) -> Any:
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    metadata = os.fstat(descriptor)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o600:
        os.close(descriptor)
        raise BridgeError(f"bridge file must be owned and mode 0600: {path}")
    return os.fdopen(descriptor, "a+b", buffering=0)


def _connect(config: Configuration) -> socket.socket | None:
    with config.socket_address() as address:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(1.0)
        try:
            connection.connect(address)
            return connection
        except OSError as error:
            connection.close()
            if error.errno in (errno.ENOENT, errno.ECONNREFUSED):
                return None
            raise BridgeError(f"cannot connect to local MCP bridge: {error}") from error


def _remove_stale_socket(config: Configuration) -> None:
    try:
        metadata = config.socket_path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise BridgeError(f"refusing to replace a non-socket or foreign socket: {config.socket_path}")
    config.socket_path.unlink()


def _ensure_connection(config: Configuration) -> socket.socket:
    config.private_directory()
    connected = _connect(config)
    if connected is not None:
        return connected
    if not config.binary.is_file() or not os.access(config.binary, os.X_OK):
        raise BridgeError(f"ostadix-mcp executable not found: {config.binary}")
    if not config.root.is_dir() or not config.backends.is_dir():
        raise BridgeError("O_LANG_ROOT and O_BACKENDS_DIR must name existing directories")
    deadline = time.monotonic() + STARTUP_TIMEOUT
    with _private_file(config.directory / f"{config.key}.lock") as lock:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise BridgeError("timed out waiting for local MCP bridge startup lock")
                time.sleep(0.025)
        connected = _connect(config)
        if connected is not None:
            return connected
        _remove_stale_socket(config)
        with _private_file(config.directory / f"{config.key}.bridge.log") as log:
            daemon = subprocess.Popen(
                [sys.executable, str(Path(__file__).absolute()), "--serve"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log,
                env=config.environment(), cwd=config.root, close_fds=True,
                start_new_session=True,
            )
        while time.monotonic() < deadline:
            connected = _connect(config)
            if connected is not None:
                # Hold and reap the launcher while this caller stays alive;
                # short-lived callers may exit while the detached bridge lives.
                threading.Thread(target=daemon.wait, daemon=True, name="mcp-bridge-reaper").start()
                return connected
            if daemon.poll() is not None:
                raise BridgeError(f"MCP bridge exited {daemon.returncode}; inspect {config.directory / (config.key + '.bridge.log')}")
            time.sleep(0.025)
    # A bound daemon may need this same lock to remove its listener.  Release
    # startup ownership before waiting for its shutdown, including on timeout.
    daemon.terminate()
    try:
        daemon.wait(timeout=2)
    except subprocess.TimeoutExpired:
        daemon.kill()
        daemon.wait()
    raise BridgeError("timed out starting local MCP bridge")


def _validate_rpc_input(value: Any, depth: int = 2) -> None:
    # serde_json rejects a 128th open container. Count the JSON-RPC root
    # and params, then nested arrays/objects. A rejected frame may have no
    # request ID for an error reply. Check before starting an unbounded call.
    if isinstance(value, (dict, list, tuple)):
        if depth >= 128:
            raise BridgeError("request exceeds the MCP JSON nesting limit")
        for child in value.values() if isinstance(value, dict) else value:
            _validate_rpc_input(child, depth + 1)
    elif isinstance(value, int) and not -(1 << 63) <= value < (1 << 64):
        # The server's signed/unsigned integer parser can otherwise round
        # the value through f64 or drop the whole request on overflow.
        raise BridgeError("integer exceeds the exact MCP JSON range")
    elif isinstance(value, float) and not math.isfinite(value):
        raise BridgeError("non-finite MCP number")


def request(method: str, params: dict[str, Any] | None = None, timeout: float | None = None, *, config: Configuration | None = None, start: bool = True) -> dict[str, Any]:
    config = config or Configuration.from_environment()
    _validate_rpc_input(params or {})
    timeout = _request_timeout(method, params or {}, timeout)
    if timeout + 2 > threading.TIMEOUT_MAX:
        raise BridgeError("timeout exceeds the local transport limit")
    # Encoding can expand a short source (for example, many quotes) beyond
    # the transport limit. Fail locally before starting or opening a bridge.
    frame = _json_line({"method": method, "params": params or {}, "timeout": timeout})
    config.private_directory()
    connection = _ensure_connection(config) if start else _connect(config)
    if connection is None:
        return {"result": {"running": False, "socket": str(config.socket_path)}}
    with connection:
        connection.settimeout(timeout + 2.0 if timeout else None)
        try:
            connection.sendall(frame)
            with connection.makefile("rb") as stream:
                return _read_frame(stream)
        except (BridgeError, OSError) as error:
            raise BridgeError(f"bridge transport failed after transmission began; execution outcome may be uncertain; no automatic retry: {error}") from error


class StdioBridge:
    def __init__(self, config: Configuration):
        self.config = config
        self.stopping = threading.Event()
        self.outgoing: queue.Queue[dict[str, Any]] = queue.Queue()
        self.pending_lock = threading.Lock()
        self.pending: dict[int, queue.Queue[dict[str, Any]]] = {}
        self.dispatch: dict[int, str] = {}
        self.next_id = 0
        self.failure: str | None = None
        self.child: subprocess.Popen[bytes] | None = None
        self.started_at = time.time()

    def send(self, message: dict[str, Any]) -> None:
        if self.stopping.is_set() or self.child is None or self.child.poll() is not None:
            raise BridgeError("MCP child is not running")
        self.outgoing.put_nowait(message)

    def write_requests(self) -> None:
        assert self.child is not None and self.child.stdin is not None
        descriptor = self.child.stdin.fileno()
        try:
            while not self.stopping.is_set():
                try:
                    message = self.outgoing.get(timeout=0.1)
                except queue.Empty:
                    continue
                request_id = message.get("id") if "method" in message else None
                if isinstance(request_id, int):
                    with self.pending_lock:
                        if request_id not in self.dispatch:
                            continue
                        self.dispatch[request_id] = "writing"
                remaining = memoryview(_json_line(message))
                while remaining and not self.stopping.is_set():
                    _, writable, _ = select.select([], [descriptor], [], 0.1)
                    if not writable:
                        continue
                    try:
                        written = os.write(descriptor, remaining)
                    except BlockingIOError:
                        continue
                    remaining = remaining[written:]
                if isinstance(request_id, int):
                    with self.pending_lock:
                        if request_id in self.dispatch:
                            self.dispatch[request_id] = "sent"
        except (BridgeError, OSError, ValueError) as error:
            self.fail_pending(f"MCP input transport failed: {error}")
            self.stopping.set()

    def submit(self, method: str, params: dict[str, Any]) -> tuple[int, queue.Queue[dict[str, Any]]]:
        with self.pending_lock:
            if self.failure is not None:
                raise BridgeError(self.failure)
            self.next_id += 1
            request_id = self.next_id
            response: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=1)
            self.pending[request_id] = response
            self.dispatch[request_id] = "queued"
        try:
            self.send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        except (OSError, BridgeError):
            with self.pending_lock:
                self.pending.pop(request_id, None)
                self.dispatch.pop(request_id, None)
            raise
        return request_id, response

    def fail_pending(self, reason: str) -> None:
        with self.pending_lock:
            self.failure = reason
            pending, self.pending = self.pending, {}
            dispatch, self.dispatch = self.dispatch, {}
        for request_id, response in pending.items():
            state = dispatch.get(request_id, "completed_or_unknown")
            response.put_nowait({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32000, "message": reason, "data": {"dispatch_state": state, "execution_uncertain": state != "queued", "automatic_retry": False}}})

    def read_responses(self) -> None:
        assert self.child is not None and self.child.stdout is not None
        try:
            while True:
                message = _read_frame(self.child.stdout)
                request_id = message.get("id")
                if "method" in message:
                    if request_id is not None:
                        self.send({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "bridge client does not advertise server-request capabilities"}})
                    continue
                with self.pending_lock:
                    response = self.pending.pop(request_id, None)
                    self.dispatch.pop(request_id, None)
                if response is not None:
                    response.put_nowait(message)
        except (BridgeError, OSError) as error:
            self.fail_pending(f"MCP transport closed: {error}")
            self.stopping.set()

    def cancel(self, request_id: int) -> str:
        with self.pending_lock:
            self.pending.pop(request_id, None)
            dispatch = self.dispatch.pop(request_id, "completed_or_unknown")
        if dispatch == "queued":
            return "cancelled_before_send"
        try:
            self.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": request_id, "reason": "local client disconnected or timed out"}})
        except (OSError, BridgeError):
            pass
        return dispatch

    def serve_client(self, connection: socket.socket) -> None:
        request_id: int | None = None
        cancel_on_disconnect = True
        stop_after_reply = False
        try:
            connection.settimeout(STARTUP_TIMEOUT)
            with connection.makefile("rb") as stream:
                incoming = _read_frame(stream)
            method = incoming.get("method")
            params = incoming.get("params", {})
            if not isinstance(method, str) or not isinstance(params, dict):
                raise BridgeError("method must be a string and params an object")
            timeout = _request_timeout(method, params, incoming.get("timeout"))
            if method in ("bridge/status", "bridge/stop"):
                assert self.child is not None
                result = {"running": self.child.poll() is None, "bridge_pid": os.getpid(), "mcp_pid": self.child.pid, "binary": str(self.config.binary), "root": str(self.config.root), "backends": str(self.config.backends), "socket": str(self.config.socket_path), "started_at": self.started_at, "stopping": method == "bridge/stop"}
                response = {"result": result}
                stop_after_reply = method == "bridge/stop"
            else:
                if method not in ("tools/call", "tools/list", "resources/list", "resources/read", "prompts/list", "prompts/get", "ping"):
                    raise BridgeError(f"unsupported bridge method: {method}")
                arguments = params.get("arguments", {})
                cancel_on_disconnect = not (
                    method == "tools/call"
                    and params.get("name") in ("o_cli", "o_eval")
                    and isinstance(arguments, dict)
                    and arguments.get("background") is True
                )
                request_id, responses = self.submit(method, params)
                deadline = time.monotonic() + timeout if timeout else None
                while True:
                    remaining = deadline - time.monotonic() if deadline is not None else None
                    if remaining is not None and remaining <= 0:
                        raise BridgeError(f"MCP request timed out after {timeout:g}s")
                    try:
                        response = responses.get(timeout=min(remaining, 0.1) if remaining is not None else 0.1)
                        request_id = None
                        break
                    except queue.Empty:
                        readable, _, _ = select.select([connection], [], [], 0)
                        if readable and not connection.recv(1, socket.MSG_PEEK):
                            return
            connection.sendall(_json_line(response))
        except (BridgeError, OSError, ValueError) as error:
            data: dict[str, Any] = {"automatic_retry": False}
            if request_id is not None and cancel_on_disconnect:
                data["dispatch_state"] = self.cancel(request_id)
                data["execution_uncertain"] = data["dispatch_state"] != "cancelled_before_send"
                request_id = None
            try:
                connection.sendall(_json_line({"error": {"code": -32000, "message": str(error), "data": data}}))
            except OSError:
                pass
        finally:
            if request_id is not None:
                if cancel_on_disconnect:
                    self.cancel(request_id)
                else:
                    with self.pending_lock:
                        self.pending.pop(request_id, None)
            connection.close()
            if stop_after_reply:
                self.stopping.set()

    def run(self) -> None:
        self.config.private_directory()
        os.umask(0o077)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound_identity: tuple[int, int] | None = None
        writer: threading.Thread | None = None
        previous_handlers = {
            signum: signal.signal(signum, lambda _number, _frame: self.stopping.set())
            for signum in (signal.SIGTERM, signal.SIGINT)
        }
        with _private_file(self.config.directory / f"{self.config.key}.stderr.log") as stderr:
            try:
                self.child = subprocess.Popen([str(self.config.binary)], cwd=self.config.root, env=self.config.environment(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, bufsize=0)
                assert self.child.stdin is not None
                os.set_blocking(self.child.stdin.fileno(), False)
                writer = threading.Thread(target=self.write_requests, daemon=True, name="mcp-stdin")
                writer.start()
                threading.Thread(target=self.read_responses, daemon=True, name="mcp-stdout").start()
                _, initialized = self.submit("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "ostadix-agent-bridge", "version": "1"}})
                deadline = time.monotonic() + STARTUP_TIMEOUT - 2
                while True:
                    if self.stopping.is_set():
                        raise BridgeError("MCP bridge stopped during initialize")
                    if time.monotonic() >= deadline:
                        raise BridgeError("MCP initialize timed out")
                    try:
                        response = initialized.get(timeout=0.1)
                        break
                    except queue.Empty:
                        continue
                if "error" in response or not isinstance(response.get("result"), dict):
                    raise BridgeError(f"MCP initialize failed: {response}")
                self.send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
                with self.config.socket_address() as address:
                    listener.bind(address)
                metadata = self.config.socket_path.lstat()
                bound_identity = (metadata.st_dev, metadata.st_ino)
                listener.listen(128)
                listener.settimeout(0.25)
                while not self.stopping.is_set():
                    try:
                        connection, _ = listener.accept()
                    except socket.timeout:
                        continue
                    threading.Thread(target=self.serve_client, args=(connection,), daemon=True).start()
            finally:
                self.stopping.set()
                if bound_identity is None:
                    # An initialize/startup failure has no socket to remove.
                    # Its launcher still holds the startup lock until we exit.
                    listener.close()
                else:
                    with _private_file(self.config.directory / f"{self.config.key}.lock") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX)
                        listener.close()
                        try:
                            metadata = self.config.socket_path.lstat()
                            if (metadata.st_dev, metadata.st_ino) == bound_identity:
                                self.config.socket_path.unlink()
                        except FileNotFoundError:
                            pass
                    # Once startup can replace the socket, never inspect or
                    # unlink this path again.  The old child's slow reap can
                    # outlive a new listener with the same recycled inode.
                self.fail_pending("MCP bridge stopped")
                if writer is not None:
                    writer.join(timeout=1)
                if self.child is not None:
                    if self.child.stdin is not None:
                        self.child.stdin.close()
                    try:
                        self.child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.child.terminate()
                        try:
                            self.child.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            self.child.kill()
                            self.child.wait()
                    if self.child.stdout is not None:
                        self.child.stdout.close()
                for signum, handler in previous_handlers.items():
                    signal.signal(signum, handler)


def _result(response: dict[str, Any]) -> dict[str, Any]:
    if "error" in response:
        raise BridgeError(json.dumps(response["error"], ensure_ascii=False))
    result = response.get("result")
    if not isinstance(result, dict):
        raise BridgeError("MCP response omitted an object result")
    return result


def _repeats_structured_content(result: dict[str, Any]) -> bool:
    value = result.get("structuredContent")
    blocks = result.get("content")
    if (result.get("isError") is not False or not isinstance(value, dict)
            or not isinstance(blocks, list) or len(blocks) != 1):
        return False
    # Only omit text that can be reconstructed exactly. Parsing it would lose
    # duplicate keys, numeric spellings and distinctions such as true vs 1.
    try:
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except ValueError:
        return False
    return blocks == [{"type": "text", "text": text}]


def _render_tool(result: dict[str, Any], *, compact: bool = False) -> str:
    if compact and _repeats_structured_content(result):
        result = {key: value for key, value in result.items() if key != "content"}
    # Compact mode always keeps the JSON envelope. The default still renders
    # legacy text successes directly for existing shell/aichat wrappers.
    if compact or "structuredContent" in result or result.get("isError") is True:
        return json.dumps(result, ensure_ascii=False)
    texts = [block.get("text", "") for block in result.get("content", []) if isinstance(block, dict) and block.get("type") == "text"]
    return "\n".join(texts) if texts else json.dumps(result, ensure_ascii=False)


def _process_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def _is_execution_tool(tool: str | None, arguments: dict[str, Any]) -> bool:
    return tool in UNBOUNDED_EXECUTION_TOOLS or (tool == "o_claim" and arguments.get("mode") == "formal")


def _tool_timeout(arguments: dict[str, Any], override: float | None, tool: str | None = None) -> float:
    if override is not None:
        return _positive_timeout(override)
    configured = os.environ.get("OSTADIX_MCP_CLIENT_TIMEOUT")
    if configured is not None:
        return _positive_timeout(configured)
    requested = arguments.get("timeout_secs")
    # An unlimited native operation must not acquire a hidden bridge deadline.
    # Treat explicit null like an omitted optional field, in both API and CLI.
    if requested is None and _is_execution_tool(tool, arguments):
        return 0.0
    if isinstance(requested, int) and requested.bit_length() > 64:
        raise BridgeError("timeout_secs exceeds the MCP timeout range")
    if isinstance(requested, (int, float)) and not isinstance(requested, bool) and math.isfinite(requested) and requested >= 0:
        if requested == 0:
            return 0.0
        return max(DEFAULT_TRANSPORT_TIMEOUT, float(requested) + 30.0)
    return DEFAULT_TRANSPORT_TIMEOUT


def _request_timeout(method: str, params: dict[str, Any], override: float | None) -> float:
    arguments = params.get("arguments", {}) if method == "tools/call" else {}
    return _tool_timeout(
        arguments if isinstance(arguments, dict) else {}, override,
        params.get("name") if method == "tools/call" else None,
    )


def _call_result(tool: str, arguments: dict[str, Any], timeout: float | None,
                 config: Configuration | None = None) -> dict[str, Any]:
    waiting = tool == "o_job_status" and "wait_ms" in arguments
    if waiting and (type(arguments["wait_ms"]) is not int or not 0 <= arguments["wait_ms"] <= 10000):
        raise BridgeError("wait_ms must be an integer from 0 to 10000")
    result = _result(request("tools/call", {"name": tool, "arguments": arguments}, timeout,
                             config=config, start=not waiting))
    if waiting and result.get("running") is False:
        raise BridgeError("job status requires the original local bridge")
    return result


def call_tool(tool: str, arguments: dict[str, Any] | None, timeout: float | None = None) -> str:
    try:
        result = _call_result(tool, arguments or {}, _tool_timeout(arguments or {}, timeout, tool))
        return _render_tool(result)
    except (BridgeError, OSError) as error:
        return json.dumps({"isError": True, "error": str(error)})


def _clock_text(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def _progress_text(tool: str, elapsed: float, operation_timeout: float | None, client_timeout: float | None) -> str:
    parts = [f"[{tool}] request elapsed {_clock_text(elapsed)}"]
    if operation_timeout is not None:
        remaining = math.ceil(max(0.0, operation_timeout - elapsed))
        parts.append(f"operation remaining ~{_clock_text(remaining)} (request clock)")
    if client_timeout is not None:
        remaining = math.ceil(max(0.0, client_timeout - elapsed))
        parts.append(f"client remaining ~{_clock_text(remaining)} (request clock)")
    if operation_timeout is None and client_timeout is None:
        parts.append("no execution timeout")
    return " | ".join(parts)


class _RequestProgress:
    """CLI request-clock display; it neither sets nor enforces a deadline."""

    def __init__(self, tool: str, arguments: dict[str, Any], override: float | None, enabled: bool, stream: Any):
        self.tool = tool
        self.stream = stream
        self.enabled = enabled
        self.terminal = False
        self.descriptor: int | None = None
        requested = arguments.get("timeout_secs")
        self.operation_timeout = (
            float(requested) if isinstance(requested, (int, float))
            and not isinstance(requested, bool) and math.isfinite(requested) and requested > 0 else None
        )
        configured = override if override is not None else os.environ.get("OSTADIX_MCP_CLIENT_TIMEOUT")
        explicit = _positive_timeout(configured) if configured is not None else 0.0
        self.client_timeout = explicit if explicit > 0 else None
        self.stopped = threading.Event()
        self.thread: threading.Thread | None = None
        self.started = 0.0

    def _write(self, final: bool = False) -> None:
        line = _progress_text(self.tool, time.monotonic() - self.started, self.operation_timeout, self.client_timeout)
        payload = (("\r\033[K" if self.terminal else "") + line + ("\n" if final or not self.terminal else "")).encode()
        try:
            # Never acquire a TextIOWrapper lock: even a daemon holding that
            # lock can block interpreter shutdown. Drop progress when stderr
            # is full. Each raw write stays within POSIX's minimum PIPE_BUF.
            if select.select([], [self.descriptor], [], 0)[1]:
                os.write(self.descriptor, payload[:512])
        except (OSError, ValueError):
            # A closed progress stream must not hide the request's result.
            self.stopped.set()

    def _run(self) -> None:
        try:
            self._write()
            while not self.stopped.wait(PROGRESS_INTERVAL):
                self._write()
            self._write(final=True)
        finally:
            os.close(self.descriptor)

    def __enter__(self):
        if self.enabled:
            self.started = time.monotonic()
            try:
                # A duplicate owns only its lifetime; do not change O_NONBLOCK
                # because dup shares file-status flags with the caller's fd.
                self.descriptor = os.dup(self.stream.fileno())
                self.terminal = os.isatty(self.descriptor)
                self.thread = threading.Thread(target=self._run, name="ostadix-request-progress", daemon=True)
                self.thread.start()
            except (AttributeError, OSError, TypeError, ValueError, RuntimeError):
                if self.descriptor is not None:
                    os.close(self.descriptor)
                self.thread = None
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.stopped.set()
        if self.thread is not None:
            # Readiness can race another stderr writer or slow device IO. A
            # stalled best-effort timer must never delay the request outcome.
            self.thread.join(timeout=PROGRESS_JOIN_TIMEOUT)
        return False


def _stdin_text() -> str:
    # A text wrapper would translate CRLF and change the program's identity.
    data = sys.stdin.buffer.read(MAX_FRAME_BYTES + 1)
    if len(data) > MAX_FRAME_BYTES:
        raise BridgeError("standard input exceeds the 16 MiB transport bound")
    text = data.decode("utf-8")
    if not text.strip():
        raise BridgeError("expected a complete document on standard input")
    return text


def _unique_fields(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise BridgeError("duplicate field in JSON input")
    return result


def _catalog_names(data: Any, label: str) -> dict[str, set[str]]:
    if (not isinstance(data, dict) or data.get("schema") != "ostadix.mcp-capabilities/v1"
            or data.get("source_catalog") is not True):
        raise BridgeError(f"expected {label} capabilities catalog (ostadix.mcp-capabilities/v1)")
    if data.get("filtered", False) is not False:
        raise BridgeError(f"expected an unfiltered {label} catalog. Omit the search query.")
    names = {}
    for field in ("guide_topics", "commands", "recipes"):
        entries = data.get(field)
        if not isinstance(entries, list) or not entries:
            raise BridgeError(f"missing or empty {label} {field}. Use unfiltered catalogs.")
        seen = set()
        for entry in entries:
            name = entry if field == "guide_topics" else entry.get("id") if isinstance(entry, dict) else None
            if (not isinstance(name, str) or not name or not name.isprintable()
                    or name.strip() != name or name in seen):
                raise BridgeError(f"invalid or duplicate {label} name in {field}")
            seen.add(name)
        names[field] = seen
    return names


def _compare_catalog(saved: str | None, timeout: float | None) -> dict[str, Any]:
    """Compare advertised names. Never run a program or recipe from either catalog."""
    def parse(text: str) -> Any:
        value = json.loads(text, object_pairs_hook=_unique_fields)
        json.dumps(value, allow_nan=False)
        return value

    if sys.stdin.isatty():
        raise BridgeError("pipe the output of o capabilities --json into --compare-catalog")
    original = parse(_stdin_text())
    cli = _catalog_names(original, "CLI")
    if saved is None:
        reply = _call_result("o_capabilities", {}, _tool_timeout({}, timeout, "o_capabilities"))
    else:
        with Path(saved).open("rb") as stream:
            raw = stream.read(MAX_FRAME_BYTES + 1)
        if len(raw) > MAX_FRAME_BYTES:
            raise BridgeError("saved MCP response exceeds the 16 MiB transport bound")
        reply = parse(raw.decode("utf-8"))
    if not isinstance(reply, dict) or reply.get("isError", False) is not False:
        raise BridgeError("expected a successful o_capabilities response")
    # A saved export may contain only the structuredContent object.
    data = reply if saved is not None and "structuredContent" not in reply else reply.get("structuredContent")
    mcp = _catalog_names(data, "MCP")
    return {
        "schema": "ostadix.catalog-comparison/v1",
        "mcp_input": "saved" if saved is not None else "local_bridge",
        "unfiltered_declared": {"cli": "filtered" in original, "mcp": "filtered" in data},
        "same_names": cli == mcp,
        "cli_only": {key: sorted(cli[key] - mcp[key]) for key in cli},
        "mcp_only": {key: sorted(mcp[key] - cli[key]) for key in cli},
        "shared_counts": {key: len(cli[key] & mcp[key]) for key in cli},
        "scope": "Advertised names only. Filtered results can hide names. Versions, flags and runtime readiness remain unchecked.",
        "next_steps": [
            "For CLI names use o guide TOPIC or o capabilities ID.",
            "For MCP names use o_guide(topic) or o_capabilities(query).",
            "Keep the original session for jobs. Inspect their status before considering a restart.",
        ],
    }


def _tool_call(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    for action, tool, key in (("guide", "o_guide", "topic"), ("find", "o_capabilities", "query")):
        values = getattr(args, action)
        if values is not None:
            if len(values) != 1 or args.tool is not None or not values[0].strip():
                raise BridgeError(f"--{action} requires one nonempty {key} without extra arguments")
            return tool, {key: values[0]}

    if args.jobs:
        if args.jobs != 1 or args.tool is not None:
            raise BridgeError("use --jobs once without extra arguments")
        return "o_job_list", {}

    if args.cli is not None:
        if (args.tool is not None or not args.cli or not args.cli[0].strip()
                or args.cli[0].startswith("-") or args.cli[0] != args.cli[0].strip()):
            raise BridgeError("--cli requires one catalog command followed by its native arguments")
        # Resolve relative inputs for this caller, even if the persistent
        # stdio session was started by another process in a different cwd.
        fields = {"command": args.cli[0], "args": args.cli[1:], "cwd": os.getcwd()}
        if args.background:
            fields["background"] = True
        return "o_cli", fields

    for ids, tool in ((args.job_status, "o_job_status"), (args.job_read, "o_job_read")):
        if ids is None:
            continue
        if len(ids) != 1 or args.tool is not None or not ids[0].strip() or ids[0] != ids[0].strip():
            raise BridgeError("provide one job ID from this session without extra arguments")
        fields = {"job_id": ids[0]}
        if args.wait_ms is not None:
            fields["wait_ms"] = args.wait_ms
        if args.stream is not None:
            if len(args.stream) != 1:
                raise BridgeError("provide only one --stream per read")
            fields["stream"] = args.stream[0]
        if args.offset is not None:
            if len(args.offset) != 1:
                raise BridgeError("provide only one --offset per read")
            offset = args.offset[0]
            if not offset.isascii() or not offset.isdecimal() or int(offset) >= (1 << 64):
                raise BridgeError("--offset must be an unsigned 64-bit decimal byte position")
            fields["offset"] = int(offset)
        if args.base64:
            fields["encoding"] = "base64"
        return tool, fields

    for action in ("check", "plan", "execute"):
        inputs = getattr(args, action)
        if inputs is None:
            continue
        if len(inputs) != 1 or args.tool is not None:
            raise BridgeError(f"--{action} takes one path or - without an additional tool or arguments")
        origin = inputs[0]
        if not origin:
            raise BridgeError(f"--{action} requires a nonempty path or -")
        if origin == "-":
            return "o_execute", {"action": action, "source": _stdin_text(), "cwd": os.getcwd()}
        # The persistent process can have started in a different directory.
        # Absolute paths let the server apply its normal file/project cwd rules.
        return "o_execute", {"action": action, "path": str(Path(origin).absolute())}

    raw = _stdin_text() if args.arguments == "-" else args.arguments
    value = json.loads(raw, object_pairs_hook=_unique_fields)
    # Refuse non-finite numbers, including exponent overflow, before dispatch.
    json.dumps(value, allow_nan=False)
    if not isinstance(value, dict):
        raise BridgeError("tool arguments must be a JSON object")
    # Keep the original top-level normalization for optional tool arguments.
    return args.tool, {key: item for key, item in value.items()
                       if item is not None or (args.tool == "o_job_status" and key == "wait_ms")}


def _job_receipt(config: Configuration, timeout: float | None, tool: str, job_id: str,
                 **fields: Any) -> dict[str, Any]:
    params = {"name": tool, "arguments": {"job_id": job_id, **fields}}
    result = _result(request("tools/call", params, timeout, config=config, start=False))
    data = result.get("structuredContent")
    if not isinstance(data, dict):
        raise BridgeError(f"{tool} requires the original local bridge and a structured response")
    if result.get("isError", False) is not False:
        raise BridgeError(f"{tool}: {data.get('error', 'request failed')}")
    if data.get("job_id") != job_id:
        raise BridgeError(f"{tool} returned a different job ID")
    return data


def _export_stream(config: Configuration, timeout: float | None, job_id: str,
                   stream: str, size: int, output: Any) -> dict[str, Any]:
    offset = 0
    digest = hashlib.sha256()
    while True:
        page = _job_receipt(config, timeout, "o_job_read", job_id,
                            stream=stream, offset=offset, encoding="base64")
        if page.get("stream") != stream or page.get("encoding") != "base64" or not isinstance(page.get("data"), str):
            raise BridgeError(f"expected a base64 {stream} page at byte {offset}")
        block = base64.b64decode(page["data"], validate=True)
        end = offset + len(block)
        expected = {"offset": offset, "bytes_read": len(block), "next_offset": end, "total_bytes": size}
        if (page.get("complete") is not True or page.get("eof") is not (end == size)
                or end > size or (not block and end < size)
                or any(type(page.get(k)) is not int or page[k] != v for k, v in expected.items())):
            raise BridgeError(f"inconsistent or incomplete {stream} page at byte {offset}")
        output.write(block)
        digest.update(block)
        if end == size:
            return {"bytes": size, "sha256": digest.hexdigest()}
        offset = end


def _export_job(config: Configuration, timeout: float | None, job_id: str, directory: Path,
                wait_ms: int | None = None) -> dict[str, Any]:
    fields = {} if wait_ms is None else {"wait_ms": wait_ms}
    status = _job_receipt(config, timeout, "o_job_status", job_id, **fields)
    state = status.get("state")
    if state not in ("completed", "failed", "cancelled", "timed_out"):
        raise BridgeError("job is not terminal; inspect --job-status ID before exporting")
    cleanup = status.get("cleanup")
    if not isinstance(cleanup, dict) or cleanup.get("logs_drained") is not True:
        raise BridgeError("cannot export incomplete job logs; inspect --job-status ID")
    summary = {"job_id": job_id, "state": state, "exit_code": status.get("exit_code"),
               "directory": str(directory.absolute())}
    # Reserve a new private directory. Write the receipt last so readers can
    # distinguish interrupted transfers. Only remove files this export created.
    with ExitStack() as rollback:
        directory.mkdir(mode=0o700)
        rollback.callback(directory.rmdir)
        for stream in ("stdout", "stderr"):
            info = status.get(stream)
            size = info.get("bytes") if isinstance(info, dict) else None
            if type(size) is not int or not 0 <= size < (1 << 64) or info.get("error") is not None:
                raise BridgeError(f"missing or invalid {stream} length in job status")
            path = directory / stream
            with path.open("xb") as output:
                rollback.callback(path.unlink)
                summary[stream] = _export_stream(config, timeout, job_id, stream, size, output)
        receipt = directory / "status.json"
        with receipt.open("xb") as output:
            rollback.callback(receipt.unlink)
            output.write(_json_line(status))
        rollback.pop_all()
    return {"isError": False, "structuredContent": summary}


def _cli_json(result: dict[str, Any], config: Configuration, timeout: float | None) -> tuple[bytes, bytes]:
    """Validate a completed foreground receipt before publishing a single JSON document."""
    job = result.get("structuredContent")
    if not isinstance(job, dict):
        raise BridgeError("o_cli returned no structured receipt")
    job_id = job.get("job_id")
    if not isinstance(job_id, str) or not job_id.strip():
        raise BridgeError("o_cli returned no job ID")
    cleanup = job.get("cleanup")
    if (result.get("isError") is not False or job.get("state") != "completed"
            or type(job.get("exit_code")) is not int or job["exit_code"] != 0
            or any(job.get(k) is not None for k in ("error", "signal", "input_error"))
            or job.get("pty") is not False or not isinstance(cleanup, dict)
            or cleanup.get("child_reaped") is not True or cleanup.get("logs_drained") is not True):
        raise BridgeError("o_cli did not complete successfully with separate, drained logs")

    def page_size(page: Any, name: str, encoding: str) -> int:
        if (not isinstance(page, dict) or page.get("job_id") != job_id or page.get("stream") != name
                or page.get("encoding") != encoding or page.get("follow_up") != []
                or page.get("complete") is not True or page.get("eof") is not True
                or page.get("merged_into") is not None or page.get("error") is not None):
            raise BridgeError(f"expected complete, unmerged {name}")
        size, limit = page.get("total_bytes"), page.get("limit_bytes")
        if (type(size) is not int or type(limit) is not int or limit < 1 or not 0 <= size <= limit
                or any(type(page.get(k)) is not int or page[k] != n for k, n in (
                    ("offset", 0), ("bytes_read", size), ("next_offset", size)))):
            raise BridgeError(f"inconsistent {name} byte positions")
        return size

    def stream(name: str) -> bytes:
        page = job.get(name)
        size = page_size(page, name, "utf8_lossy")
        text = page.get("text")
        if not isinstance(text, str):
            raise BridgeError(f"missing {name} text")
        data = text.encode("utf-8")
        if "\ufffd" in text:
            # Read the same job once in base64 to distinguish legitimate U+FFFD
            # from lossy UTF-8 decoding. Never reissue the original command.
            raw = _job_receipt(config, timeout, "o_job_read", job_id, stream=name, offset=0, encoding="base64")
            if page_size(raw, name, "base64") != size or not isinstance(raw.get("data"), str):
                raise BridgeError(f"expected lossless {name} page")
            data = base64.b64decode(raw["data"], validate=True)
            if data.decode("utf-8", errors="replace") != text:
                raise BridgeError(f"{name} changed during lossless read")
        if len(data) != size:
            raise BridgeError(f"inconsistent {name} byte count")
        return data

    stdout, stderr = stream("stdout"), stream("stderr")
    try:
        # Validate numeric tokens without imposing Python integer or float range limits.
        value = json.loads(stdout.decode("utf-8"), parse_int=str, parse_float=str, object_pairs_hook=_unique_fields)
        # Reject NaN, Infinity and unpaired surrogates. Keep the original bytes.
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, BridgeError, RecursionError, OverflowError) as error:
        raise BridgeError("expected one strict UTF-8 JSON document on stdout") from error
    return stdout, stderr


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--list-tools", action="store_true")
    action.add_argument("--status", action="store_true")
    action.add_argument("--stop", action="store_true")
    action.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    action.add_argument("--guide", metavar="TOPIC", action="append",
                        help="Read a workflow or exact command reference. Try --guide start or --guide ocorec.")
    action.add_argument("--find", metavar="QUERY", action="append",
                        help='Search the command catalog via o_capabilities. Quote phrases such as "runtime report".')
    action.add_argument("--compare-catalog", metavar="MCP_JSON", nargs="?", const=True, action="append",
                        help="Pipe in o capabilities --json. Compare names with the local bridge's o_capabilities "
                             "or supply an unfiltered saved MCP response file for offline comparison.")
    action.add_argument("--check", metavar="INPUT", action="append", help="Parse a path or piped O source (-) without execution.")
    action.add_argument("--plan", metavar="INPUT", action="append", help="Plan a path or piped O source (-) without execution.")
    action.add_argument("--execute", metavar="INPUT", action="append", help="Run a trusted path or piped O source (-).")
    action.add_argument("--cli", metavar="COMMAND",
                        help="Run a catalog command via o_cli in this directory. Put client flags first. "
                             "Everything after COMMAND goes to the command.")
    action.add_argument("--jobs", action="count", help="List jobs in the current bridge session.")
    action.add_argument("--job-status", metavar="ID", action="append",
                        help="Inspect an existing job in this session without resubmitting it.")
    action.add_argument("--job-read", metavar="ID", action="append",
                        help="Read one output page. Follow next_offset until both complete and eof are true.")
    action.add_argument("--job-export", metavar=("ID", "DIRECTORY"), nargs=2, action="append",
                        help="Save a finished job's stdout, stderr and status.json in a new directory. "
                             "Check state and exit_code separately from export success.")
    parser.add_argument("--wait-ms", metavar="MS", action="append",
                        help="Wait up to 10000 ms for completion with --job-status or --job-export. "
                             "A job still running after the wait keeps its ID and continues.")
    parser.add_argument("--background", action="store_true",
                        help="Place before --cli to start a job and return its ID.")
    parser.add_argument("--stream", action="append", choices=("stdout", "stderr"),
                        help="Stream for --job-read (default stdout).")
    parser.add_argument("--offset", action="append", help="Byte position for --job-read (default 0).")
    parser.add_argument("--base64", action="store_true", help="Request lossless bytes with --job-read.")
    parser.add_argument("--stdout-json", action="count",
                        help="Before foreground --cli, write the command's complete JSON stdout directly. "
                             "Pass native --json after the command if required. Diagnostics go to stderr.")
    parser.add_argument("--compact", action="store_true",
                        help="Print tool results as JSON. Omit a sole plain text block only when it exactly repeats successful structuredContent.")
    parser.add_argument("--timeout", type=float, help="Explicit transport deadline in seconds; 0 disables it. Execution tools default to no deadline.")
    progress = parser.add_mutually_exclusive_group()
    progress.add_argument("--progress", dest="progress", action="store_true", default=None, help="Show execution request elapsed/countdown on stderr, including when redirected.")
    progress.add_argument("--no-progress", dest="progress", action="store_false", help="Suppress the execution request timer (normally shown on a terminal).")
    parser.add_argument("tool", nargs="?")
    parser.add_argument("arguments", nargs="?", default="{}", help="JSON object, or - to read JSON from stdin")
    # argparse treats a literal "--" specially even in an optional
    # REMAINDER. Keep the native tail outside the client option parser.
    raw = sys.argv[1:] if argv is None else argv
    tail = []
    for i, token in enumerate(raw):
        if token == "--":
            break
        if token == "--cli" or token.startswith("--cli="):
            end = i + (2 if token == "--cli" else 1)
            raw, tail = raw[:end], raw[end:]
            break
    arguments = parser.parse_args(raw)
    if arguments.wait_ms is not None:
        if arguments.job_status is None and arguments.job_export is None:
            parser.error("--wait-ms requires --job-status ID or --job-export ID DIRECTORY")
        ms = arguments.wait_ms[0]
        if len(arguments.wait_ms) != 1 or not ms.isascii() or not ms.isdecimal() or len(ms) > 5 or int(ms) > 10000:
            parser.error("provide --wait-ms once as a decimal integer from 0 to 10000")
        arguments.wait_ms = int(ms)
    if arguments.stdout_json and (arguments.stdout_json != 1 or arguments.cli is None
                                  or arguments.background or arguments.compact):
        parser.error("--stdout-json requires a foreground --cli command without --compact")
    if arguments.background and arguments.cli is None:
        parser.error("--background requires --cli COMMAND")
    if arguments.job_read is None and (arguments.stream is not None or arguments.offset is not None or arguments.base64):
        parser.error("--stream, --offset and --base64 require --job-read ID")
    if arguments.cli is not None:
        arguments.cli = [arguments.cli, *tail]
    if arguments.compact and (arguments.list_tools or arguments.status or arguments.stop or arguments.serve):
        parser.error("--compact requires a tool call")
    try:
        if arguments.compare_catalog is not None:
            if len(arguments.compare_catalog) != 1 or arguments.tool is not None:
                parser.error("use --compare-catalog once with at most one MCP response file")
            source = arguments.compare_catalog[0]
            if source in ("", "-"):
                parser.error("omit the MCP response file to query the bridge, or provide a file path")
            comparison = _compare_catalog(None if source is True else source, arguments.timeout)
            print(_render_tool({"isError": False, "structuredContent": comparison}, compact=arguments.compact))
            return 0
        config = Configuration.from_environment()
        if arguments.serve:
            StdioBridge(config).run()
            return 0
        if arguments.status or arguments.stop:
            method = "bridge/stop" if arguments.stop else "bridge/status"
            result = _result(request(method, config=config, start=False, timeout=10))
            if arguments.stop and result.get("running"):
                deadline = time.monotonic() + 10
                old_pids = (result["bridge_pid"], result["mcp_pid"])
                while any(_process_exists(pid) for pid in old_pids) and time.monotonic() < deadline:
                    time.sleep(0.025)
                if any(_process_exists(pid) for pid in old_pids):
                    raise BridgeError("MCP bridge did not finish shutdown within 10s")
                result.update({"running": False, "stopped": True})
            print(json.dumps(result, ensure_ascii=False))
            return 0
        if arguments.list_tools:
            print(json.dumps(_result(request("tools/list", timeout=_tool_timeout({}, arguments.timeout), config=config)), ensure_ascii=False))
            return 0
        if arguments.job_export is not None:
            job_id, directory = arguments.job_export[0]
            if (len(arguments.job_export) != 1 or arguments.tool is not None
                    or not job_id.strip() or job_id != job_id.strip() or not directory):
                raise BridgeError("provide --job-export ID DIRECTORY once without extra arguments")
            result = _export_job(config, arguments.timeout, job_id, Path(directory), arguments.wait_ms)
            print(_render_tool(result, compact=arguments.compact))
            return 0
        if not arguments.tool and all(v is None for v in (arguments.guide, arguments.find,
                                                          arguments.check, arguments.plan, arguments.execute,
                                                          arguments.cli, arguments.jobs, arguments.job_read, arguments.job_status)):
            parser.error("provide TOOL JSON, --guide TOPIC, --find QUERY, --compare-catalog, --check INPUT, --plan INPUT, --execute INPUT, --cli COMMAND, "
                         "--jobs, --job-status ID, --job-read ID, --job-export ID DIRECTORY, --list-tools, --status, or --stop")
        tool, value = _tool_call(arguments)
        timeout = _tool_timeout(value, arguments.timeout, tool)
        show_progress = _is_execution_tool(tool, value) and (
            arguments.progress if arguments.progress is not None else sys.stderr.isatty()
        )
        with _RequestProgress(tool, value, arguments.timeout, show_progress, sys.stderr):
            result = _call_result(tool, value, timeout, config)
        if arguments.stdout_json:
            try:
                stdout, stderr = _cli_json(result, config, timeout)
            except (BridgeError, OSError, ValueError, RecursionError, OverflowError) as error:
                # Preserve the full receipt, including failed stdout and stderr,
                # without injecting a second document into a pipeline.
                diagnostic = {"isError": True, "error": str(error), "result": result}
                job = result.get("structuredContent")
                job_id = job.get("job_id") if isinstance(job, dict) else None
                if isinstance(job_id, str) and job_id:
                    diagnostic["follow_up"] = ["--job-export", job_id, "DIRECTORY"]
                print(json.dumps(diagnostic), file=sys.stderr)
                return 1
            if stderr and sys.stderr.isatty():
                # Keep warnings readable without interpreting terminal control sequences.
                text = stderr.decode("utf-8", errors="backslashreplace")
                stderr = "".join(c if c.isprintable() or c in "\n\t" else ascii(c)[1:-1] for c in text).encode()
            sys.stderr.buffer.write(stderr)
            sys.stdout.buffer.write(stdout)
            return 0
        print(_render_tool(result, compact=arguments.compact))
        return 1 if result.get("isError") is True else 0
    except (BridgeError, OSError, ValueError, RecursionError, OverflowError) as error:
        print(json.dumps({"isError": True, "error": str(error)}, ensure_ascii=bool(arguments.stdout_json)),
              file=sys.stderr if arguments.serve or arguments.stdout_json else sys.stdout)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
