"""Real Unix socket/process tests for the persistent short-lived-client bridge."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import base64
import errno
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/ostadix_mcp_client.py"
SPEC = importlib.util.spec_from_file_location("ostadix_mcp_client", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
client = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = client
SPEC.loader.exec_module(client)

LINUX_PROC_FD = sys.platform == "linux" and Path("/proc/self/fd").is_dir()

FAKE_SERVER = r'''
import json, os, pathlib, sys, threading, time
root = pathlib.Path(__file__).parent
with (root / "launches").open("a") as output:
    output.write(str(os.getpid()) + "\n")
lock = threading.Lock()
jobs = set()
cancelled = set()
def publish_request_marker(name, request_id):
    temporary = root / ("." + name + "." + str(threading.get_ident()))
    temporary.write_text(str(request_id))
    temporary.replace(root / name)
def send(value):
    with lock:
        print(json.dumps(value), flush=True)
def handle(message):
    request_id = message.get("id")
    method = message.get("method")
    if method == "notifications/cancelled":
        cancelled.add(message["params"]["requestId"])
        publish_request_marker("cancelled", message["params"]["requestId"])
        return
    if request_id is None:
        return
    if method == "initialize":
        if (root / "fail-initialize").exists():
            send({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32000, "message": "fixture initialize failure"}})
            return
        result = {"protocolVersion": message["params"]["protocolVersion"], "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "echo", "inputSchema": {"type": "object", "properties": {}}}]}
    elif method == "tools/call":
        name = message["params"]["name"]
        args = message["params"].get("arguments", {})
        if name == "block":
            publish_request_marker("blocking", request_id)
            deadline = time.monotonic() + args.get("delay", 5)
            while time.monotonic() < deadline and request_id not in cancelled:
                time.sleep(0.01)
        if name in ("delay", "o_run"):
            time.sleep(args.get("seconds", 0.1))
        if name == "o_eval" and args.get("background"):
            time.sleep(args.get("delay", 0.1))
            jobs.add(args["job_id"])
        if name == "mutation":
            (root / "mutation").write_text("executed")
        if name == "large":
            (root / "large-received").write_text(str(len(args["payload"])))
            args = {"bytes": len(args["payload"])}
        if name == "stderr":
            sys.stderr.write("x" * (256 * 1024))
            sys.stderr.flush()
        if name == "background":
            jobs.add(args["job_id"])
        if name == "die":
            os._exit(7)
        value = {"pid": os.getpid(), "name": name, "args": args, "jobs": sorted(jobs)}
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        result = {"content": [{"type": "text", "text": text}], "structuredContent": value, "isError": name == "fail"}
    else:
        result = {}
    send({"jsonrpc": "2.0", "id": request_id, "result": result})
for line in sys.stdin:
    message = json.loads(line)
    if message.get("params", {}).get("name") == "stall_input":
        handle(message)
        time.sleep(message["params"]["arguments"].get("seconds", 1))
        continue
    threading.Thread(target=handle, args=(message,), daemon=True).start()
if (root / "slow-shutdown").exists():
    time.sleep(0.6)
(root / "shutdown").write_text("stdin-closed")
'''


@unittest.skipUnless(os.name == "posix", "the bridge uses local Unix sockets")
class InstallationConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="omcp-config-")
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name)
        self.binary = self.home / ".local/bin/ostadix-mcp"
        self.binary.parent.mkdir(parents=True)

    def root(self, name):
        root = self.home / name
        for relative in ("Cargo.toml", "backends/python_shim.py", "examples/hello.O"):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture")
        return root.resolve()

    def configuration(self, **environment):
        with patch.dict(os.environ, environment, clear=True), patch.object(Path, "home", return_value=self.home), patch.object(Path, "cwd", return_value=self.home):
            return client.Configuration.from_environment()

    def test_metadata_root_and_backends_with_explicit_overrides_and_session_isolation(self):
        installed, explicit = self.root("installed"), self.root("explicit")
        backends = self.home / "installed-backends"
        backends.mkdir()
        (self.binary.parent / "ostadix-install.json").write_text(json.dumps({
            "schema": 1, "repo_root": str(installed), "backends_dir": str(backends),
        }))
        inferred = self.configuration()
        self.assertEqual(inferred.binary, self.binary)
        self.assertEqual(inferred.root, installed)
        self.assertEqual(inferred.backends, backends.resolve())
        overridden = self.configuration(O_LANG_ROOT=str(explicit))
        self.assertEqual(overridden.root, explicit)
        self.assertEqual(overridden.backends, explicit / "backends")
        self.assertNotEqual(inferred.key, overridden.key)
        self.assertEqual(self.configuration(O_BACKENDS_DIR=str(explicit / "backends")).backends,
                         explicit / "backends")

    def test_explicit_app_skips_discovery_and_rejects_an_empty_root(self):
        app = self.home / "app"
        (app / "backends").mkdir(parents=True)
        link = self.home / "active"
        link.symlink_to(app, target_is_directory=True)
        with patch.object(client, "_default_root", side_effect=AssertionError("unexpected discovery")):
            config = self.configuration(O_LANG_ROOT=str(link))
            self.assertEqual(config.root, app.resolve())
            self.assertEqual(config.backends, (app / "backends").resolve())
            with self.assertRaisesRegex(client.BridgeError, "O_LANG_ROOT"):
                self.configuration(O_LANG_ROOT="")

    def test_canonical_home_root_precedes_legacy_and_bad_metadata_falls_back(self):
        canonical, _legacy = self.root("OSTADIX"), self.root("Ostadix-lang")
        (self.binary.parent / "ostadix-install.json").write_text("invalid json")
        self.assertEqual(self.configuration().root, canonical)
        self.assertEqual(self.configuration().backends, canonical / "backends")


class PersistentBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = tempfile.TemporaryDirectory(prefix="omcp-", dir="/tmp")
        self.root = Path(self.fixture.name).resolve()
        self.backends = self.root / "backends"
        self.backends.mkdir()
        self.binary = self.root / "fake-mcp"
        self.binary.write_text(f"#!{sys.executable}\n" + FAKE_SERVER)
        self.binary.chmod(0o700)
        self.config = client.Configuration(self.binary, self.root, self.backends, self.root / "bridge")

    def tearDown(self) -> None:
        try:
            stopped = client._result(client.request("bridge/stop", config=self.config, start=False, timeout=2))
            pids = [stopped[key] for key in ("bridge_pid", "mcp_pid") if key in stopped]
            deadline = time.monotonic() + 10
            # The daemon unlinks its socket before reaping the MCP child. Wait
            # for both processes so the fixture cannot write during rmtree.
            while (self.config.socket_path.exists() or any(client._process_exists(pid) for pid in pids)) and time.monotonic() < deadline:
                time.sleep(0.025)
            self.assertFalse(self.config.socket_path.exists(), "bridge leaked after stop")
            self.assertFalse(any(client._process_exists(pid) for pid in pids), "bridge process leaked after stop")
        finally:
            self.fixture.cleanup()

    def call(self, name: str, args: dict | None = None, timeout: float = 5) -> dict:
        return client._result(client.request("tools/call", {"name": name, "arguments": args or {}}, timeout, config=self.config))

    def wait_file(self, name: str, timeout: float = 5) -> Path:
        path = self.root / name
        deadline = time.monotonic() + timeout
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(path.exists(), f"fixture omitted {name}")
        return path

    def test_separate_cli_processes_share_background_session(self) -> None:
        environment = self.config.environment()
        first = subprocess.run([sys.executable, str(SCRIPT), "background", '{"job_id":"retained"}'], env=environment, capture_output=True, text=True, timeout=10)
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
        second = subprocess.run([sys.executable, str(SCRIPT), "echo", "{}"], env=environment, capture_output=True, text=True, timeout=10)
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        first_value = json.loads(first.stdout)["structuredContent"]
        second_value = json.loads(second.stdout)["structuredContent"]
        self.assertEqual(first_value["pid"], second_value["pid"])
        self.assertEqual(second_value["jobs"], ["retained"])
        self.assertEqual((self.root / "launches").read_text().count("\n"), 1)

    def test_moved_app_keeps_existing_jobs_status_and_stop_accessible(self):
        app = self.root / "app"
        (app / "backends").mkdir(parents=True)
        self.config = replace(self.config, root=app, backends=app / "backends")
        started = self.invoke_client("background", '{"job_id":"retained"}')
        self.assertEqual(started.returncode, 0, started.stderr)
        pid = json.loads(started.stdout)["structuredContent"]["pid"]
        app.rename(self.root / "moved")
        status = self.invoke_client("--status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertEqual(json.loads(status.stdout)["root"], str(app))
        self.assertEqual(json.loads(status.stdout)["mcp_pid"], pid)
        retained = self.invoke_client("echo", "{}")
        self.assertEqual(retained.returncode, 0, retained.stderr)
        self.assertEqual(json.loads(retained.stdout)["structuredContent"]["jobs"], ["retained"])
        stopped = self.invoke_client("--stop")
        self.assertEqual(stopped.returncode, 0, stopped.stderr)
        self.assertEqual(json.loads(stopped.stdout)["mcp_pid"], pid)
        missing = self.invoke_client("echo", "{}")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("O_LANG_ROOT", json.loads(missing.stdout)["error"])
        self.assertEqual((self.root / "launches").read_text().splitlines(), [str(pid)])

    def test_simultaneous_startup_launches_only_one_mcp(self) -> None:
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda number: self.call("echo", {"number": number}), range(4)))
        self.assertEqual(len({result["structuredContent"]["pid"] for result in results}), 1)
        self.assertEqual((self.root / "launches").read_text().count("\n"), 1)

    def test_inflight_calls_route_out_of_order_without_serializing(self) -> None:
        self.call("echo")
        with ThreadPoolExecutor(max_workers=2) as executor:
            slow = executor.submit(self.call, "block", {"delay": 0.8})
            self.wait_file("blocking")
            fast = executor.submit(self.call, "echo", {"message": "fast"})
            self.assertEqual(fast.result(timeout=0.5)["structuredContent"]["args"], {"message": "fast"})
            self.assertFalse(slow.done())
            self.assertEqual(slow.result(timeout=2)["structuredContent"]["name"], "block")

    def test_disconnection_cancels_only_its_request(self) -> None:
        connection = client._ensure_connection(self.config)
        connection.sendall(client._json_line({"method": "tools/call", "params": {"name": "block", "arguments": {"delay": 5}}, "timeout": 0}))
        active = self.wait_file("blocking").read_text()
        connection.close()
        self.assertEqual(self.wait_file("cancelled").read_text(), active)
        self.assertEqual(self.call("echo")["structuredContent"]["name"], "echo")

    def test_timeout_returns_error_and_cancellation_without_stderr_wait(self) -> None:
        self.call("stderr")
        started = time.monotonic()
        with self.assertRaisesRegex(client.BridgeError, "timed out"):
            self.call("block", {"delay": 5}, timeout=0.15)
        self.assertLess(time.monotonic() - started, 1.5)
        self.wait_file("cancelled")
        self.assertGreater((self.config.directory / f"{self.config.key}.stderr.log").stat().st_size, 200_000)
        self.assertEqual(self.call("echo")["structuredContent"]["name"], "echo")

    def test_nonreading_child_cannot_block_status_timeout_or_shutdown(self) -> None:
        self.call("stall_input", {"seconds": 10})
        started = time.monotonic()
        with self.assertRaisesRegex(client.BridgeError, "execution_uncertain"):
            self.call("large", {"payload": "x" * (2 * 1024 * 1024)}, timeout=0.2)
        status = client._result(client.request("bridge/status", config=self.config))
        self.assertTrue(status["running"])
        self.assertLess(time.monotonic() - started, 1.5)
        stopped = subprocess.run([sys.executable, str(SCRIPT), "--stop"], env=self.config.environment(), capture_output=True, text=True, timeout=10)
        self.assertEqual(stopped.returncode, 0, stopped.stdout + stopped.stderr)
        self.assertLess(time.monotonic() - started, 9)

    def test_timed_out_queued_mutation_is_never_sent_later(self) -> None:
        self.call("stall_input", {"seconds": 1})
        with self.assertRaisesRegex(client.BridgeError, "execution_uncertain"):
            self.call("large", {"payload": "x" * (2 * 1024 * 1024)}, timeout=0.15)
        with self.assertRaisesRegex(client.BridgeError, "cancelled_before_send"):
            self.call("mutation", timeout=0.15)
        self.wait_file("large-received")
        self.call("echo")
        self.assertFalse((self.root / "mutation").exists())

    def test_background_request_survives_disconnect_before_response(self) -> None:
        connection = client._ensure_connection(self.config)
        connection.sendall(client._json_line({"method": "tools/call", "params": {"name": "o_eval", "arguments": {"background": True, "job_id": "recoverable", "delay": 0.2}}, "timeout": 5}))
        connection.close()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if "recoverable" in self.call("echo")["structuredContent"]["jobs"]:
                break
            time.sleep(0.025)
        else:
            self.fail("background job disappeared with its short-lived caller")
        self.assertFalse((self.root / "cancelled").exists())

    def test_tool_error_and_raw_tool_catalog_are_preserved(self) -> None:
        result = self.call("fail")
        self.assertTrue(json.loads(client._render_tool(result))["isError"])
        catalog = client._result(client.request("tools/list", config=self.config))
        self.assertEqual(catalog["tools"][0]["name"], "echo")

    def invoke_client(self, *args, data=b"", cwd=None):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args], env=self.config.environment(),
            cwd=cwd or self.root, capture_output=True, input=data, timeout=12,
        )

    def test_direct_input_preserves_source_and_resolves_per_caller(self):
        previous = None
        for action in ("check", "plan", "execute"):
            origin = self.root / f"{action} folder"
            origin.mkdir()
            source = 'python^( "λ" )_python\r\n'.encode()
            for operand, fields in [("-", {"source": source.decode(), "cwd": str(origin)}),
                                    ("some path.O", {"path": str(origin / "some path.O")})]:
                with self.subTest(action=action, operand=operand):
                    result = self.invoke_client("--compact", "--" + action, operand, data=source, cwd=origin)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    envelope = json.loads(result.stdout)
                    self.assertNotIn("content", envelope)
                    call = envelope["structuredContent"]
                    self.assertEqual(call["name"], "o_execute")
                    self.assertEqual(call["args"], dict(fields, action=action))
                    if previous is not None:
                        self.assertEqual(call["pid"], previous)
                    previous = call["pid"]

    def test_discovery_shortcuts_match_raw_tool_calls_in_the_same_session(self):
        for option, tool, fields in [
            (["--guide", "reports"], "o_guide", {"topic": "reports"}),
            (["--guide", "musl"], "o_guide", {"topic": "musl"}),
            (["--guide", "ocorec"], "o_guide", {"topic": "ocorec"}),
            (["--find", "runtime λ report"], "o_capabilities", {"query": "runtime λ report"}),
            (["--find=--cli"], "o_capabilities", {"query": "--cli"}),
        ]:
            for flags in ([], ["--compact"]):
                with self.subTest(option=option, flags=flags):
                    raw = self.invoke_client(*flags, tool, json.dumps(fields))
                    result = self.invoke_client(*flags, *option)
                    self.assertEqual(raw.returncode, 0, raw.stderr)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, raw.stdout)
                    envelope = json.loads(result.stdout)
                    self.assertEqual("content" in envelope, not flags)
                    call = envelope["structuredContent"]
                    self.assertEqual((call["name"], call["args"]), (tool, fields))

    def test_catalog_shortcut_preserves_native_tail_and_per_caller_cwd(self):
        previous = None
        for folder, command, args in [
            ("report directory", "runtime-report", ["saved copy", "--trace", "λ", "--json"]),
            ("second directory", "o", ["--check", "--timeout", "0", "", "$x", "a | b", "--", "--stop"]),
            ("third directory", "olangc", []),
            ("nested Lua handlers", "lua-handlers", ["--help"]),
            ("musl ABI help", "musl-abi", ["--help"]),
            ("musl callback help", "musl-cookie", ["--help"]),
            ("musl errno help", "musl-errno", ["--help"]),
            ("musl fnmatch help", "musl-fnmatch", ["--help"]),
            ("musl memcpy help", "musl-memcpy", ["--help"]),
            ("musl assembly help", "musl-assembly", ["--help"]),
            ("musl paired help", "musl-paired", ["--help"]),
            ("musl wcscmp help", "musl-wcscmp", ["--help"]),
            ("musl wmem help", "musl-wmem", ["--help"]),
            ("musl cttz help", "musl-cttz", ["--help"]),
            ("musl literal help", "musl-literal", ["--help"]),
            ("musl catgets help", "musl-catgets", ["--help"]),
            ("musl reimport help", "musl-reimport", ["--help"]),
            ("musl replay audit help", "musl-reimport-check", ["--help"]),
            ("musl atomic controls help", "musl-atomic-controls", ["--help"]),
            ("lua frame help", "lua-frames", ["--help"]),
            ("lua provider help", "lua-provider-stage", ["--help"]),
            ("jump assembly help", "glibc-jump-asm", ["--help"]),
            ("jump syntax help", "glibc-jump-syntax", ["--help"]),
            ("SME observation help", "glibc-jump-sme", ["--help"]),
            ("RV64 recipe help", "glibc-jump-rv64-recipe", ["--help"]),
            ("CSEL observation help", "glibc-jump-csel", ["--help"]),
            ("AArch64 setjmp save recipe", "glibc-jump-aarch64-save-recipe", ["--help"]),
            ("AArch64 __longjmp restore recipe", "glibc-jump-aarch64-restore-recipe", ["--help"]),
            ("AArch64 sigjmp comparison", "glibc-jump-aarch64-sigjmp", ["--help"]),
            ("RV64 longjmp.c QEMU", "glibc-jump-rv64-restore", ["--help"]),
            ("RV64 roundtrip QEMU", "glibc-jump-rv64-roundtrip", ["--help"]),
            ("RV64 static save edge", "glibc-jump-rv64-edge", ["--help"]),
            ("RV64 signal mask comparison", "glibc-jump-rv64-sigjmp", ["--help"]),
            ("RV64 setjmp help", "glibc-jump-rv64-save", ["--help"]),
            ("RV64 save restore pair help", "glibc-jump-rv64-pair", ["--help"]),
            ("RV64 setjmp recipe help", "glibc-jump-rv64-save-recipe", ["--help"]),
            ("RV64 observation help", "glibc-jump-rv64", ["--help"]),
            ("jump trace", "glibc-jump-trace", ["--help"]),
            ("signal source", "glibc-sighold", ["--help"]),
            ("signal trace", "glibc-sighold-trace", ["--help"]),
            ("signal mask source", "glibc-pthread-sigmask", ["--help"]),
            ("signal mask kernels", "glibc-sigmask-kernels", ["--help"]),
            ("signal mask guests", "glibc-sigmask-guests", ["--help"]),
            ("signal mask trace", "glibc-pthread-sigmask-trace", ["--help"]),
            ("native flags", "o", ["--guide", "start", "--find", "runtime report"]),
        ]:
            origin = self.root / folder
            origin.mkdir()
            result = self.invoke_client("--compact", "--cli", command, *args, cwd=origin)
            self.assertEqual(result.returncode, 0, result.stderr)
            call = json.loads(result.stdout)["structuredContent"]
            self.assertEqual(call["name"], "o_cli")
            self.assertEqual(call["args"], {"command": command, "args": args, "cwd": str(origin)})
            if previous is not None:
                self.assertEqual(call["pid"], previous)
            previous = call["pid"]

    def test_job_shortcuts_keep_session_and_forward_only_requested_fields(self):
        origin = self.root / "job directory"
        origin.mkdir()
        native = ["guide", "compiler", "--background", "--stream", "stderr"]
        arm_save = ["--syntax", "inspection λ/syntax.json", "--syntax-sha256", "1" * 64, "--output", "save file.json"]
        arm_guest = ["--jump-asm", "asm dir/jump-asm.json", "--jumps", "C dir/jumps.json", "--output", "guest λ"]
        edge = ["--pair", "save λ/pair.json", "--pair-sha256", "2" * 64,
                "--jumps", "cross unwind/jumps.json", "--jumps-sha256", "b" * 64, "--output", "new dir"]
        sigjmp = ["--jumps", "cross unwind/jumps.json", "--jump-asm", "asm dir/jump-asm.json",
                  "--reference", "save λ/reference.json", "--output", "new dir"]
        trace = ["--jumps", "retained run/jumps.json", "--tools", "tools.json", "--output", "trace dir"]
        mask = ["--provider", "retained run/provider.json", "--tools", "tools.json", "--host-archives", "host path",
                "--cross-archives", "cross path", "--output", "saved path"]
        lua = ["--report", "Lua check/report.json", "--olangc", "compiler bin/olangc", "--output", "new λ"]
        syntax = ["--jump-asm", "saved path/jump-asm.json", "--ocorec", "bin dir/ocorec",
                  "--ocorec-sha256", "ab" * 32, "--output", "syntax dir"]
        recipe = ["--syntax", "saved path/syntax.json", "--syntax-sha256", "ab" * 32,
                  "--jump-asm", "retained run/jump-asm.json", "--jump-asm-sha256", "cd" * 32,
                  "--output", "new λ.json"]
        pair = [*recipe[:-2], "--gnu-objects", "--output", "pair λ"]
        save_recipe = ["--syntax", "saved path/syntax.json", "--syntax-sha256", "ab" * 32,
                       "--output", "new λ.json"]
        observe = ["--jump-asm", "retained run/jump-asm.json", "--output", "guest λ"]
        mask_trace = ["--pthread-sigmask", "saved path/pthread-sigmask.json", *trace[2:]]
        musl = ["--source", "musl source", "--build", "run/build", "--llvm-library", "Rust/libLLVM.so"]
        abi = [*musl, "--isa", "x86_64", "--capture", "run/capture", "--compare", "ABI", "--output", "new ABI"]
        cookie = [*musl, "--llvm-bin", "LLVM bin", "--ocorec", "bin/ocorec", "--llvm-ir", "unit λ.ll",
                  "--llvm-ir-sha256", "12" * 32, "--output", "new cookie"]
        errno = ["--source", "musl source", "--build-root", "builds", "--samples", "samples λ",
                 "--llvm-bin", "LLVM bin", "--qemu-bin", "QEMU bin", "--llvm-library", "Rust/libLLVM.so",
                 "--ocorec", "bin/ocorec", "--ocorec-sha256", "34" * 32, "--output", "new errno"]
        fnmatch = ["--source", "musl source", "--build-root", "three builds", "--llvm-bin", "LLVM bin",
                   "--qemu-bin", "QEMU bin", "--llvm-library", "Rust/libLLVM.so",
                   "--ocorec", "bin/ocorec", "--ocorec-sha256", "34" * 32, "--output", "new fnmatch"]
        providers = ["--with-providers", *fnmatch[:-1], "new providers λ"]
        memcpy = ["--lane", "capture λ/x86_64", "--event-sha256", "ab" * 32]
        assembly = ["--source", "musl source", "--abi-dir", "ABI ledgers", "--trust", "trusted λ.json",
                    "--reference", "historical ABI.json", "--output", "saved assembly λ"]
        paired = [*assembly[:6], "--olangc", "compiler bin/olangc", "--olangc-sha256", "de" * 32,
                  "--output", "paired stages λ"]
        wcscmp = ["--run", "complete run", "--audit", "audit λ.json", "--audit-sha256", "ab" * 32,
                  "--llvm-bin", "LLVM bin", "--output", "new wcscmp"]
        wmem = ["--ocorec-sha256", "12" * 32, *wcscmp[:-1], "new wide λ"]
        catgets = ["--source", "original tree", "--build-root", "build λ", "--ocorec-sha256", "12" * 32,
                   *wcscmp[:-1], "new catalogs"]
        replay = ["--source", "musl source", "--abi-dir", "ABI ledgers", "--ocorec", "bin/ocorec",
                  "--llvm-library", "Rust/libLLVM.so", "--llvm-sha256", "56" * 32, "--trust", "trusted λ.json",
                  "--tls-profile", "linux-elf-static-nonpreemptive-v1", "--output", "new TLS"]
        atomic = [*replay[:-4], "--atomic-profile", "coherent-ram-v1", "--probe", "--output", "pilot λ"]
        controls = ["--pilot", "pilot λ", "--ocorec", "bin/ocorec", "--llvm-library", "Rust/libLLVM.so",
                    "--output", "new controls"]
        audit = ["new TLS", "changes λ.json", "--trust", "trusted λ.json", "--compare-default", "first run",
                 "--summary", "json"]
        calls = [
            (["--background", "--cli", "musl-fnmatch", *fnmatch], "o_cli",
             dict(command="musl-fnmatch", args=fnmatch, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-fnmatch", *providers], "o_cli",
             dict(command="musl-fnmatch", args=providers, cwd=str(origin), background=True)),
            (["--cli", "musl-memcpy", *memcpy], "o_cli",
             dict(command="musl-memcpy", args=memcpy, cwd=str(origin))),
            (["--background", "--cli", "musl-memcpy", *memcpy, "--model"], "o_cli",
             dict(command="musl-memcpy", args=[*memcpy, "--model"], cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-memcpy", *memcpy, "--reference"], "o_cli",
             dict(command="musl-memcpy", args=[*memcpy, "--reference"], cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-assembly", "--replay", *assembly], "o_cli",
             dict(command="musl-assembly", args=["--replay", *assembly], cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-assembly", "--audit", "bc" * 32, *assembly], "o_cli",
             dict(command="musl-assembly", args=["--audit", "bc" * 32, *assembly], cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-paired", *paired], "o_cli",
             dict(command="musl-paired", args=paired, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-wcscmp", *wcscmp], "o_cli",
             dict(command="musl-wcscmp", args=wcscmp, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-wmem", *wmem], "o_cli",
             dict(command="musl-wmem", args=wmem, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-cttz", *catgets], "o_cli",
             dict(command="musl-cttz", args=catgets, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-literal", *catgets], "o_cli",
             dict(command="musl-literal", args=catgets, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-catgets", *catgets], "o_cli",
             dict(command="musl-catgets", args=catgets, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-reimport", *replay], "o_cli",
             dict(command="musl-reimport", args=replay, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-reimport", *atomic], "o_cli",
             dict(command="musl-reimport", args=atomic, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-atomic-controls", *controls], "o_cli",
             dict(command="musl-atomic-controls", args=controls, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-reimport-check", *audit], "o_cli",
             dict(command="musl-reimport-check", args=audit, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-abi", *abi], "o_cli",
             dict(command="musl-abi", args=abi, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-cookie", *cookie], "o_cli",
             dict(command="musl-cookie", args=cookie, cwd=str(origin), background=True)),
            (["--background", "--cli", "musl-errno", *errno], "o_cli",
             dict(command="musl-errno", args=errno, cwd=str(origin), background=True)),
            (["--background", "--cli", "lua-provider-stage", *lua], "o_cli",
             dict(command="lua-provider-stage", args=lua, cwd=str(origin), background=True)),
            (["--background", "--cli", "lua-handlers", "--report", "Lua run/report.json",
              "--require-resume-flow", "--output", "new λ"], "o_cli",
             dict(command="lua-handlers", args=["--report", "Lua run/report.json", "--require-resume-flow",
                                               "--output", "new λ"], cwd=str(origin), background=True)),
            (["--background", "--cli", "lua-frames", "a Lua run", "--output", "new λ"], "o_cli",
             dict(command="lua-frames", args=["a Lua run", "--output", "new λ"], cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-sighold-trace", "--sighold", "saved path/sighold.json", *trace[2:]], "o_cli",
             dict(command="glibc-sighold-trace", args=["--sighold", "saved path/sighold.json", *trace[2:]],
                  cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-pthread-sigmask", *mask], "o_cli",
             dict(command="glibc-pthread-sigmask", args=mask, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-pthread-sigmask-trace", *mask_trace], "o_cli",
             dict(command="glibc-pthread-sigmask-trace", args=mask_trace, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-asm", *mask], "o_cli",
             dict(command="glibc-jump-asm", args=mask, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-syntax", *syntax], "o_cli",
             dict(command="glibc-jump-syntax", args=syntax, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-sme", *observe], "o_cli",
             dict(command="glibc-jump-sme", args=observe, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-recipe", *recipe], "o_cli",
             dict(command="glibc-jump-rv64-recipe", args=recipe, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-csel", *observe], "o_cli",
             dict(command="glibc-jump-csel", args=observe, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-aarch64-save-recipe", *arm_save], "o_cli",
             dict(command="glibc-jump-aarch64-save-recipe", args=arm_save, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-aarch64-restore-recipe", *arm_save], "o_cli",
             dict(command="glibc-jump-aarch64-restore-recipe", args=arm_save, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-aarch64-sigjmp", *arm_guest], "o_cli",
             dict(command="glibc-jump-aarch64-sigjmp", args=arm_guest, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-restore", *arm_guest], "o_cli",
             dict(command="glibc-jump-rv64-restore", args=arm_guest, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-roundtrip", *arm_guest], "o_cli",
             dict(command="glibc-jump-rv64-roundtrip", args=arm_guest, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-edge", *edge], "o_cli",
             dict(command="glibc-jump-rv64-edge", args=edge, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-edge", *edge, "--with-restore"], "o_cli",
             dict(command="glibc-jump-rv64-edge", args=[*edge, "--with-restore"], cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-sigjmp", *sigjmp], "o_cli",
             dict(command="glibc-jump-rv64-sigjmp", args=sigjmp, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-save", *observe], "o_cli",
             dict(command="glibc-jump-rv64-save", args=observe, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-pair", *pair], "o_cli",
             dict(command="glibc-jump-rv64-pair", args=pair, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-save-recipe", *recipe], "o_cli",
             dict(command="glibc-jump-rv64-save-recipe", args=recipe, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64-save-recipe", *save_recipe], "o_cli",
             dict(command="glibc-jump-rv64-save-recipe", args=save_recipe, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-rv64", *observe], "o_cli",
             dict(command="glibc-jump-rv64", args=observe, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-trace", *trace], "o_cli",
             dict(command="glibc-jump-trace", args=trace, cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-trace", "--with-errno", *trace], "o_cli",
             dict(command="glibc-jump-trace", args=["--with-errno", *trace], cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-trace", "--with-unwind", *trace], "o_cli",
             dict(command="glibc-jump-trace", args=["--with-unwind", *trace], cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-trace", "--with-cleanup", *trace], "o_cli",
             dict(command="glibc-jump-trace", args=["--with-cleanup", *trace], cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-trace", "--with-cross-unwind", *trace], "o_cli",
             dict(command="glibc-jump-trace", args=["--with-cross-unwind", *trace], cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-trace", "--with-cross-cleanup", *trace], "o_cli",
             dict(command="glibc-jump-trace", args=["--with-cross-cleanup", *trace], cwd=str(origin), background=True)),
            (["--background", "--cli", "glibc-jump-trace", "--with-cross-errno", *trace], "o_cli",
             dict(command="glibc-jump-trace", args=["--with-cross-errno", *trace], cwd=str(origin), background=True)),
            (["--background", "--cli", "o", *native], "o_cli",
             dict(command="o", args=native, cwd=str(origin), background=True)),
            (["--jobs"], "o_job_list", {}),
            (["--job-status", "job-a"], "o_job_status", dict(job_id="job-a")),
            (["--job-status", "job-a", "--wait-ms", "10000"], "o_job_status", dict(job_id="job-a", wait_ms=10000)),
            (["--wait-ms", "0", "--job-status", "job-a"], "o_job_status", dict(job_id="job-a", wait_ms=0)),
            (["--job-read", "job-a"], "o_job_read", dict(job_id="job-a")),
            (["--job-read", "job-a", "--stream", "stderr", "--offset", "132", "--base64"],
             "o_job_read", dict(job_id="job-a", stream="stderr", offset=132, encoding="base64")),
        ]
        processes = set()
        for args, name, expected in calls:
            result = self.invoke_client("--compact", *args, cwd=origin)
            self.assertEqual(result.returncode, 0, result.stderr)
            call = json.loads(result.stdout)["structuredContent"]
            self.assertEqual((call["name"], call["args"]), (name, expected))
            processes.add(call["pid"])
        self.assertEqual(len(processes), 1)

    def test_piped_json_keeps_tool_contract_for_large_arguments(self):
        data = {"payload": "O" * (256 * 1024), "optional": None, "nested": {"value": None}}
        result = self.invoke_client("echo", "-", data=json.dumps(data).encode())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["structuredContent"]["args"],
                         {"payload": data["payload"], "nested": data["nested"]})

    def test_ambiguous_or_malformed_shortcuts_never_start_the_bridge(self):
        for args, data in [
            (["--check", "-", "--execute", "-"], b"irrelevant"),
            (["--guide"], b""),
            (["--find", " "], b""),
            (["--guide", "start", "--find", "runtime"], b""),
            (["--guide", "start", "--guide", "reports"], b""),
            (["--compare-catalog", "--guide", "musl"], b""),
            (["--compare-catalog", "--compare-catalog"], b""),
            (["--compare-catalog", "file", "extra"], b""),
            (["--find=a", "--find=b"], b""),
            (["--find", "compiler", "--cli", "o"], b""),
            (["--guide", "start", "--check", "-"], b"trusted"),
            (["--background", "--guide", "start"], b""),
            (["--find", "runtime", "--background"], b""),
            (["--find", "runtime", "--offset", "1"], b""),
            (["--guide", "start", "o_jobs", "{}"], b""),
            (["o_capabilities", "--find", "runtime"], b""),
            (["--cli"], b""),
            (["--cli", ""], b""),
            (["--cli", "--stop"], b""),
            (["--execute", "a.O", "--cli", "o"], b""),
            (["o_cli", "--cli", "o"], b""),
            (["--background", "--execute", "-"], b"trusted"),
            (["--jobs", "--jobs"], b""),
            (["--jobs", "unexpected"], b""),
            (["--jobs", "--job-status", "job-a"], b""),
            (["--jobs", "--offset", "1"], b""),
            (["--job-status", " ", "--offset", "0"], b""),
            (["--job-status", "job-a", "unexpected"], b""),
            (["--job-export", "job-a"], b""),
            (["--job-export", "job-a", "out", "--stream", "stdout"], b""),
            (["--job-export", " ", "out"], b""),
            (["--job-export", "job-a", "out", "extra"], b""),
            (["--job-export", "job-a", "out", "--job-export", "job-b", "out"], b""),
            (["--job-read", ""], b""),
            (["--job-read", "job-a", "--job-read", "job-b"], b""),
            (["--job-read", "job-a", "--offset", "-1"], b""),
            (["--job-read", "job-a", "--offset", "-1", "--offset", "0"], b""),
            (["--job-read", "job-a", "--offset", "1_0"], b""),
            (["--job-read", "job-a", "--stream", "stderr", "--stream", "stdout"], b""),
            (["--job-read", "job-a", "--offset", str(1 << 64)], b""),
            (["--job-read", "job-a", "--stream", "other"], b""),
            (["--base64", "--cli", "o"], b""),
            (["o_execute", '{"action":"check","action":"execute"}'], b""),
            (["o_cli", '{"timeout_secs":1e309}'], b""),
            (["o_cli", '{"timeout_secs":' + "9" * 401 + "}"], b""),
            (["o_cli", "-"], b'{"timeout_secs":' + b"9" * 401 + b"}"),
            (["o_cli", '{"x":' + "[" * 125 + "0" + "]" * 125 + "}"], b""),
            (["o_cli", "-"], b'{"x":' + b"[" * 1100 + b"0" + b"]" * 1100 + b"}"),
            (["o_cli", '{"x":' + "9" * 401 + "}"], b""),
            (["--exe", "-"], b"irrelevant"),
            (["--check=a.O", "--check=b.O"], b""),
            (["--plan", "a.O", "--plan", "b.O"], b""),
            (["--execute", "-", "--execute", "a.O"], b"trusted"),
            (["--execute", "a.O", "--execute", "b.O"], b""),
            (["--execute", ""], b""),
            (["--execute", "-"], b" \r\n"),
            (["--plan", "-"], b"invalid-utf8-\xff"),
            (["--execute", "a.O", "another"], b""),
            (["o_execute", "-"], b'{"action":"check","action":"execute"}'),
            (["o_execute", "-"], b'{"source":"x","nested":{"n":1,"n":2}}'),
            (["o_cli", "-"], b'{"timeout_secs":1e309}'),
            (["o_execute", "-"], b'["not an object"]'),
            (["o_execute", "-"], b""),
        ]:
            with self.subTest(args=args, data=data):
                process = self.invoke_client(*args, data=data)
                self.assertNotEqual(process.returncode, 0)
                self.assertNotIn(b"Traceback", process.stderr)
                self.assertFalse((self.root / "launches").exists())

    def test_nested_inputs_count_the_rpc_envelope_not_brackets_in_strings(self):
        arg = '{"lo":-9223372036854775808,"hi":18446744073709551615,"x":' + "[" * 124 + '"{}[]"' + "]" * 124 + "}"
        process = self.invoke_client("--compact", "echo", arg)
        self.assertEqual(process.returncode, 0, process.stdout)
        self.assertEqual(json.loads(process.stdout)["structuredContent"]["args"], json.loads(arg))

    def test_encoded_request_limit_precedes_session_start(self):
        with patch.object(client, "MAX_FRAME_BYTES", 256), patch.object(client, "_ensure_connection") as connect:
            with self.assertRaisesRegex(client.BridgeError, "transport bound"):
                client.request("tools/call", {"name": "o_execute", "arguments": {
                    "source": '"' * 180, "action": "execute",
                }}, config=self.config)
            connect.assert_not_called()

    def test_stdin_bound_is_applied_before_calling_the_server(self):
        with patch.object(client, "MAX_FRAME_BYTES", 7), patch.object(
            client.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"01234567"))
        ):
            with self.assertRaisesRegex(client.BridgeError, "transport bound"):
                client._stdin_text()

    def test_compact_cli_preserves_success_data_and_full_errors(self) -> None:
        def invoke(name, *flags):
            process = subprocess.run(
                [sys.executable, str(SCRIPT), *flags, name, '{"message":"Lua λ"}'],
                env=self.config.environment(), capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(process.returncode, int(name == "fail"), process.stdout + process.stderr)
            return json.loads(process.stdout)

        full = invoke("echo")
        compact = invoke("echo", "--compact")
        self.assertNotIn("content", compact)
        text = json.dumps(compact["structuredContent"], ensure_ascii=False, separators=(",", ":"))
        self.assertEqual(dict(compact, content=[{"type": "text", "text": text}]), full)
        self.assertEqual(invoke("fail", "--compact"), invoke("fail"))

    def test_explicit_unbounded_cli_and_tool_timeouts_complete(self) -> None:
        for flags, args in (
            (["--timeout", "0"], {"seconds": 0.15}),
            ([], {"seconds": 0.15, "timeout_secs": 0}),
        ):
            with self.subTest(flags=flags, args=args):
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), *flags, "delay", json.dumps(args)],
                    env=self.config.environment(), capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout)["structuredContent"]["args"], args)

    def test_mcp_exit_does_not_leave_requests_waiting(self) -> None:
        started = time.monotonic()
        with self.assertRaisesRegex(client.BridgeError, "transport closed"):
            self.call("die", timeout=5)
        self.assertLess(time.monotonic() - started, 2)

    def test_stop_closes_mcp_stdin_and_reaps_the_child(self) -> None:
        status = client._result(client.request("bridge/status", config=self.config))
        result = subprocess.run([sys.executable, str(SCRIPT), "--stop"], env=self.config.environment(), capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue(json.loads(result.stdout)["stopped"])
        self.assertEqual(self.wait_file("shutdown").read_text(), "stdin-closed")
        with self.assertRaises(ProcessLookupError):
            os.kill(status["mcp_pid"], 0)

    def test_execution_defaults_do_not_inherit_transport_cutoff(self) -> None:
        # Compress the old fallback so the real socket/daemon regression runs
        # quickly; the native execution takes longer than that fallback.
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(client, "DEFAULT_TRANSPORT_TIMEOUT", 0.05), \
                patch.object(client.Configuration, "from_environment", return_value=self.config):
            for fields in ({}, {"timeout_secs": None}, {"timeout_secs": 0}):
                with self.subTest(fields=fields):
                    result = json.loads(client.call_tool("o_run", {"seconds": 0.15, **fields}))
                    self.assertFalse(result["isError"], result)
                    self.assertEqual(result["structuredContent"]["name"], "o_run")
            result = client._result(client.request(
                "tools/call", {"name": "o_run", "arguments": {"seconds": 0.15}},
                config=self.config,
            ))
            self.assertFalse(result["isError"], result)

    def test_explicit_environment_timeout_still_cancels_unbounded_execution(self) -> None:
        with patch.dict(os.environ, {"OSTADIX_MCP_CLIENT_TIMEOUT": "0.05"}, clear=True), \
                patch.object(client.Configuration, "from_environment", return_value=self.config):
            result = json.loads(client.call_tool("o_run", {"seconds": 0.3, "timeout_secs": 0}))
            self.assertTrue(result["isError"], result)
            self.assertIn("timed out after 0.05s", result["error"])
            self.wait_file("cancelled")

    def test_socket_address_limit_counts_encoded_path_and_filename(self):
        extra = 103 - len(os.fsencode(self.config.socket_path))
        config = replace(self.config, directory=self.root / ("bridge" + "x" * extra))
        self.assertEqual(len(os.fsencode(config.socket_path)), 103)
        with config.socket_address() as address:
            self.assertEqual(address, str(config.socket_path))
        config = replace(config, directory=Path(str(config.directory) + "x"))
        self.assertEqual(len(os.fsencode(config.socket_path)), 104)
        config.private_directory()
        with patch.object(sys, "platform", "darwin"):
            with self.assertRaisesRegex(client.BridgeError, "shorter private directory"):
                client._connect(config)

    @unittest.skipUnless(LINUX_PROC_FD, "requires Linux /proc/self/fd")
    def test_long_unicode_path_reuses_jobs_and_reports_real_socket(self):
        self.config = replace(self.config, directory=self.root / ("λ" * 36))
        self.assertLess(len(str(self.config.socket_path)), 104)
        self.assertGreater(len(os.fsencode(self.config.socket_path)), 108)
        first = self.invoke_client("background", '{"job_id":"retained"}')
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
        status = json.loads(self.invoke_client("--status").stdout)
        self.assertEqual(status["socket"], str(self.config.socket_path))
        self.assertTrue(self.config.socket_path.is_socket())
        self.assertTrue((self.config.directory / f"{self.config.key}.lock").is_file())
        self.assertTrue((self.config.directory / f"{self.config.key}.bridge.log").is_file())
        second = self.invoke_client("--cli", "o", "--help", cwd=self.backends)
        self.assertEqual(second.returncode, 0, second.stderr + second.stdout)
        value = json.loads(second.stdout)["structuredContent"]
        self.assertEqual(value["pid"], json.loads(first.stdout)["structuredContent"]["pid"])
        self.assertEqual(value["args"]["cwd"], str(self.backends))
        self.assertEqual(value["jobs"], ["retained"])
        self.assertEqual((self.root / "launches").read_text().count("\n"), 1)
        self.assertTrue(json.loads(self.invoke_client("--stop").stdout)["stopped"])
        self.assertFalse(self.config.socket_path.exists())

    @unittest.skipUnless(LINUX_PROC_FD, "requires Linux /proc/self/fd")
    def test_long_address_holds_descriptor_only_during_operation(self):
        config = replace(self.config, directory=self.root / ("nested " * 16))
        config.private_directory()
        with self.assertRaisesRegex(RuntimeError, "operation failed"):
            with config.socket_address() as address:
                self.assertEqual(Path(address).name, config.socket_path.name)
                self.assertEqual(Path(address).parent.parent, Path("/proc/self/fd"))
                fd = int(Path(address).parent.name)
                self.assertTrue(os.path.samestat(os.fstat(fd), config.directory.stat()))
                raise RuntimeError("operation failed")
        with self.assertRaises(OSError) as closed:
            os.fstat(fd)
        self.assertEqual(closed.exception.errno, errno.EBADF)

    @unittest.skipUnless(LINUX_PROC_FD, "requires Linux /proc/self/fd")
    def test_long_address_validates_open_directory_and_refuses_symlink(self):
        config = replace(self.config, directory=self.root / ("x" * 100))
        config.private_directory()
        config.directory.chmod(0o750)
        with self.assertRaisesRegex(client.BridgeError, "mode 0700"):
            client._connect(config)
        config.directory.chmod(0o700)
        foreign = SimpleNamespace(st_mode=config.directory.stat().st_mode, st_uid=os.getuid() + 1)
        with patch.object(os, "fstat", return_value=foreign):
            with self.assertRaisesRegex(client.BridgeError, "owned"):
                client._connect(config)
        config.directory.rmdir()
        config.directory.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(client.BridgeError, "non-symlink"):
            config.private_directory()
        with self.assertRaises(OSError):
            client._connect(config)

    @unittest.skipUnless(LINUX_PROC_FD, "requires Linux /proc/self/fd")
    def test_missing_or_mismatched_proc_alias_preserves_shorter_path_error(self):
        config = replace(self.config, directory=self.root / ("x" * 100))
        config.private_directory()
        with patch.object(Path, "stat", side_effect=[FileNotFoundError(), self.root.stat()]):
            for _ in range(2):
                with self.assertRaisesRegex(client.BridgeError, "OSTADIX_MCP_CLIENT_DIR.*shorter private"):
                    client._connect(config)
        self.assertEqual(list(config.directory.iterdir()), [])

    def test_private_paths_and_instance_identity(self) -> None:
        self.call("echo")
        self.assertEqual(self.config.directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.config.socket_path.stat().st_mode & 0o777, 0o700)
        changed = client.Configuration(self.binary, self.root, self.root / "other-backends", self.config.directory)
        self.assertNotEqual(self.config.key, changed.key)
        for path in self.config.directory.glob("*.log"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_old_shutdown_cannot_unlink_a_replacement_socket(self) -> None:
        old = self.call("echo")["structuredContent"]["pid"]
        (self.root / "slow-shutdown").touch()
        client.request("bridge/stop", config=self.config)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            connection = client._connect(self.config)
            if connection is None:
                break
            connection.close()
            time.sleep(0.01)
        else:
            self.fail("old listener did not close during shutdown")
        new = self.call("echo")["structuredContent"]["pid"]
        self.assertNotEqual(old, new)
        self.wait_file("shutdown")
        time.sleep(0.15)
        self.assertEqual(self.call("echo")["structuredContent"]["pid"], new)
        self.assertEqual((self.root / "launches").read_text().count("\n"), 2)

    def test_replacement_during_child_reap_survives_recycled_socket_identity(self) -> None:
        """Force the inode collision instead of depending on filesystem reuse."""
        bridge = client.StdioBridge(self.config)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        self.addCleanup(replacement.close)
        socket_identity = None
        replaced = False
        close_lock_held = []
        real_lstat = Path.lstat
        real_popen = subprocess.Popen
        lock_path = self.config.directory / f"{self.config.key}.lock"

        def bind(path):
            nonlocal socket_identity
            listener.bind(path)
            metadata = real_lstat(self.config.socket_path)
            socket_identity = (metadata.st_dev, metadata.st_ino)

        def close():
            with client._private_file(lock_path) as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    close_lock_held.append(True)
                else:
                    close_lock_held.append(False)
            listener.close()

        def accept():
            bridge.stopping.set()
            raise socket.timeout()

        def popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            wait = process.wait

            def reap(*wait_args, **wait_kwargs):
                nonlocal replaced
                if not replaced:
                    # Model a new startup as soon as the old listener closes,
                    # while its child is still waiting to finish shutdown.
                    with client._private_file(lock_path) as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        client._remove_stale_socket(self.config)
                        replacement.bind(str(self.config.socket_path))
                        replacement.listen(1)
                        replaced = True
                return wait(*wait_args, **wait_kwargs)

            process.wait = reap
            return process

        def lstat(path, *args, **kwargs):
            metadata = real_lstat(path, *args, **kwargs)
            if replaced and path == self.config.socket_path:
                # A replacement Unix pathname inode may equal the removed
                # inode.  Make that collision deterministic for this lifecycle.
                return SimpleNamespace(st_dev=socket_identity[0], st_ino=socket_identity[1])
            return metadata

        wrapped_listener = Mock(wraps=listener)
        wrapped_listener.bind.side_effect = bind
        wrapped_listener.close.side_effect = close
        wrapped_listener.accept.side_effect = accept
        with patch.object(client.socket, "socket", return_value=wrapped_listener), \
                patch.object(client.subprocess, "Popen", side_effect=popen), \
                patch.object(Path, "lstat", lstat):
            bridge.run()
        self.assertTrue(replaced)
        self.assertTrue(self.config.socket_path.exists(), "old cleanup removed the replacement")
        self.assertEqual(close_lock_held, [True], "listener close must share startup ownership")
        # The replacement remains reachable after all old-child cleanup ended.
        with client._connect(self.config) as connection:
            self.assertIsNotNone(connection)
        self.config.socket_path.unlink()

    def test_initialize_failure_exits_without_waiting_for_startup_lock(self) -> None:
        (self.root / "fail-initialize").touch()
        started = time.monotonic()
        with self.assertRaisesRegex(client.BridgeError, "MCP bridge exited"):
            client._ensure_connection(self.config)
        self.assertLess(time.monotonic() - started, 3)
        self.assertFalse(self.config.socket_path.exists())
        (self.root / "fail-initialize").unlink()
        self.assertEqual(self.call("echo")["structuredContent"]["name"], "echo")

    def test_startup_timeout_releases_lock_before_waiting_for_daemon(self) -> None:
        def reap(**_kwargs):
            with client._private_file(self.config.directory / f"{self.config.key}.lock") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return 0

        daemon = Mock()
        daemon.poll.return_value = None
        daemon.wait.side_effect = reap
        with patch.object(client, "STARTUP_TIMEOUT", 0.05), \
                patch.object(client.subprocess, "Popen", return_value=daemon):
            with self.assertRaisesRegex(client.BridgeError, "timed out starting"):
                client._ensure_connection(self.config)
        daemon.terminate.assert_called_once()
        daemon.wait.assert_called_once_with(timeout=2)


class CatalogComparisonTests(unittest.TestCase):
    @staticmethod
    def catalog():
        return {"schema": "ostadix.mcp-capabilities/v1", "source_catalog": True,
                "guide_topics": ["all", "musl"], "commands": [{"id": "o"}, {"id": "O"}],
                "recipes": [{"id": "musl-cttz", "human": "never run a recipe"}]}

    def compare(self, *options, cli=None, response=None):
        raw = json.dumps(self.catalog()).encode() if cli is None else cli
        stdout = io.StringIO()
        with patch.object(client.sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))), \
                patch.object(client.sys, "stdout", stdout), patch.object(
                    client, "request", return_value={"result": response}) as rpc:
            status = client.main(["--compare-catalog", *options])
        return status, json.loads(stdout.getvalue()), rpc

    def test_compares_names_in_both_directions_with_one_discovery_call(self):
        server = self.catalog()
        server.update(guide_topics=["all", "core"], commands=[{"id": "o"}],
                      recipes=[{"id": "first"}, {"id": "build"}])
        status, result, rpc = self.compare("--timeout", "7", response=dict(isError=False, structuredContent=server))
        self.assertEqual(status, 0)
        rpc.assert_called_once_with("tools/call", dict(name="o_capabilities", arguments={}), 7, config=None, start=True)
        data = result["structuredContent"]
        self.assertEqual(data["mcp_input"], "local_bridge")
        self.assertIs(data["same_names"], False)
        self.assertEqual(data["shared_counts"], dict(guide_topics=1, commands=1, recipes=0))
        self.assertEqual(data["cli_only"], dict(guide_topics=["musl"], commands=["O"], recipes=["musl-cttz"]))
        self.assertEqual(data["mcp_only"], dict(guide_topics=["core"], commands=[], recipes=["build", "first"]))
        self.assertNotIn("never run a recipe", json.dumps(result))

    def test_saved_response_or_structured_content_needs_no_local_server(self):
        other = self.catalog()
        other["commands"] = [{"id": "O", "available": False}, {"id": "o", "resolved_path": "private path"}]
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                client.Configuration, "from_environment", side_effect=AssertionError("offline")):
            path = Path(tmp) / "remote MCP.json"
            for saved in (other, {"isError": False, "structuredContent": other}):
                path.write_text(json.dumps(saved))
                status, result, rpc = self.compare(str(path), "--compact")
                rpc.assert_not_called()
                self.assertEqual(status, 0)
                self.assertEqual(result["structuredContent"]["mcp_input"], "saved")
                self.assertIs(result["structuredContent"]["same_names"], True)
                self.assertNotIn("private path", json.dumps(result))

    def test_queries_are_rejected_and_legacy_catalogs_identified(self):
        legacy = self.catalog()
        complete = dict(legacy, filtered=False)
        for bad in (True, None, 0, ""):
            filtered = dict(legacy, filtered=bad)
            status, result, rpc = self.compare(cli=json.dumps(filtered).encode())
            rpc.assert_not_called()
            self.assertEqual(status, 1)
            self.assertIn("unfiltered CLI", result["error"])
            status, result, _ = self.compare(response=dict(structuredContent=filtered))
            self.assertEqual(status, 1)
            self.assertIn("unfiltered MCP", result["error"])
        for cli, mcp in ((legacy, complete), (complete, legacy), (complete, complete)):
            status, result, _ = self.compare(cli=json.dumps(cli).encode(), response=dict(structuredContent=mcp))
            self.assertEqual(status, 0)
            self.assertEqual(result["structuredContent"]["unfiltered_declared"],
                             {"cli": cli is complete, "mcp": mcp is complete})

    def test_invalid_cli_input_never_contacts_the_bridge(self):
        for raw in (b"", b'{"commands":[],"commands":[]}', b'{"extra":1e999}', b"[]",
                    *(json.dumps(dict(self.catalog(), **changes)).encode() for changes in (
                        {"guide_topics": []}, {"recipes": ["recipe"]}, {"commands": [{"id": "a"}, {"id": "a"}]},
                        {"guide_topics": ["one", 2]}, {"source_catalog": 1}, {"schema": "unknown"}))):
            status, result, rpc = self.compare(cli=raw)
            rpc.assert_not_called()
            self.assertEqual(status, 1)
            self.assertIs(result["isError"], True)

    def test_unsuccessful_or_missing_mcp_catalog_never_reports_equality(self):
        for response in ({"isError": True, "structuredContent": self.catalog()}, {},
                         {"structuredContent": dict(self.catalog(), recipes=[])},
                         {"structuredContent": dict(self.catalog(), guide_topics=["all", "all"])}):
            status, result, rpc = self.compare(response=response)
            self.assertEqual(rpc.call_count, 1)
            self.assertEqual(status, 1)
            self.assertIs(result["isError"], True)
            self.assertNotIn("structuredContent", result)


class StdoutJsonTests(unittest.TestCase):
    @staticmethod
    def receipt(stdout=b'{"ok":true}\n', stderr=b''):
        def page(stream, data):
            return dict(job_id="job-1", stream=stream, text=data.decode("utf-8", "replace"), encoding="utf8_lossy",
                        complete=True, eof=True, offset=0, bytes_read=len(data), next_offset=len(data),
                        total_bytes=len(data), merged_into=None, follow_up=[], limit_bytes=65536)

        return dict(isError=False, structuredContent=dict(
            job_id="job-1", state="completed", exit_code=0, pty=False, cleanup=dict(logs_drained=True, child_reaped=True),
            stdout=page("stdout", stdout), stderr=page("stderr", stderr)))

    def invoke(self, result, *pages, terminal=False):
        args = ["runtime-report", "RUN", "--next", "--json", "--"]
        stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True)
        stderr = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True)
        stderr.isatty = lambda: terminal
        responses = [{"result": item} for item in (result, *pages)]
        with patch.object(client.Configuration, "from_environment"), patch.object(
                client, "request", side_effect=responses) as rpc, patch.object(
                client.sys, "stdout", stdout), patch.object(client.sys, "stderr", stderr):
            status = client.main(["--stdout-json", "--cli", *args])
        self.assertEqual(rpc.call_count, len(responses))
        self.assertEqual(rpc.call_args_list[0].args[1], dict(
            name="o_cli", arguments=dict(command=args[0], args=args[1:], cwd=os.getcwd())))
        for call in rpc.call_args_list[1:]:
            self.assertFalse(call.kwargs["start"])
            self.assertEqual(call.args[1], dict(name="o_job_read", arguments=dict(
                job_id="job-1", stream="stdout", offset=0, encoding="base64")))
        return status, stdout.buffer.getvalue(), stderr.buffer.getvalue()

    def reject(self, result, *pages):
        status, stdout, stderr = self.invoke(result, *pages)
        self.assertEqual((status, stdout), (1, b""))
        error = json.loads(stderr)
        self.assertIs(error["isError"], True)
        self.assertEqual(error["result"], result)
        if result.get("structuredContent", {}).get("job_id"):
            self.assertEqual(error["follow_up"], ["--job-export", "job-1", "DIRECTORY"])

    def test_exact_json_bytes_and_stderr_preserve_literal_arguments(self):
        large_numbers = b"[1e999, -2.0e-9999, " + b"9" * 5000 + b"]"
        for data in (' { "λ" : [1.00e+01, true, null] }\r\n'.encode(), b"false", b"null", b"[]", large_numbers):
            warning = "warning λ\n".encode()
            self.assertEqual(self.invoke(self.receipt(data, warning)), (0, data, warning))
        warning = b"bad\x1b[31mX\rX\x00\n"
        result = self.receipt(b"{}", warning)
        self.assertEqual(self.invoke(result), (0, b"{}", warning))
        self.assertEqual(self.invoke(result, terminal=True), (0, b"{}", b"bad\\x1b[31mX\\rX\\x00\n"))

    def test_rejects_malformed_ambiguous_or_multiple_documents(self):
        for data in (b"", b"help text", b"{} {}", b"1\n2", b"[] trailing", b'{"x":1,"x":2}',
                     b'{"nested":{"x":0,"\\u0078":1}}', b"NaN", b"-Infinity", b'"\\ud800"'):
            with self.subTest(data=data):
                self.reject(self.receipt(data, b"warning\n"))

    def test_lossy_preview_requires_exact_original_utf8_without_redispatch(self):
        for data in ('"�"'.encode(), b'"\xff"'):
            result = self.receipt(data)
            page = dict(result["structuredContent"]["stdout"], encoding="base64", data=base64.b64encode(data).decode())
            del page["text"]
            raw = dict(isError=False, structuredContent=page)
            if b"\xff" in data:
                self.reject(result, raw)
            else:
                self.assertEqual(self.invoke(result, raw), (0, data, b""))
            for change in (dict(job_id="another-job"), dict(error="bad"), dict(merged_into="stderr"),
                           dict(data="!"), dict(data="ImFiYyI=")):
                self.reject(result, dict(isError=False, structuredContent=dict(page, **change)))

    def test_failed_or_unfinished_jobs_preserve_the_full_receipt_only_on_stderr(self):
        failure = self.receipt(b'{"partial":true}', b"failed command\n")
        failure.update(isError=True, content=[dict(type="text", text="server details")])
        failure["structuredContent"].update(state="failed", exit_code=2, error="command failed")
        self.reject(failure)
        self.reject(dict(isError=True, structuredContent=dict(error="unknown command")))
        self.reject(dict(self.receipt(), isError=True))
        for change in (dict(state="running"), dict(exit_code=False), dict(exit_code=1),
                       dict(pty=True), dict(signal=9), dict(error="failed"), dict(input_error="stdin"),
                       dict(cleanup=dict(child_reaped=False, logs_drained=True)),
                       dict(cleanup=dict(child_reaped=True, logs_drained=False))):
            with self.subTest(change=change):
                result = self.receipt()
                result["structuredContent"].update(change)
                self.reject(result)

    def test_both_streams_must_be_complete_and_bound_to_the_same_job(self):
        for stream in ("stdout", "stderr"):
            for change in (dict(job_id="crossed"), dict(stream="other"), dict(encoding="base64"),
                           dict(complete=False), dict(eof=False), dict(merged_into="stdout"),
                           dict(follow_up=[{"tool": "o_job_read"}]), dict(limit_bytes=1), dict(limit_bytes=True),
                           dict(offset=False), dict(offset=1), dict(next_offset=5), dict(bytes_read=17),
                           dict(total_bytes=0, next_offset=0, bytes_read=0), dict(total_bytes=99)):
                with self.subTest(stream=stream, change=change):
                    result = self.receipt(stderr=b"warning")
                    result["structuredContent"][stream].update(change)
                    self.reject(result)

    def test_only_foreground_cli_accepts_the_option_before_dispatch(self):
        with patch.object(client, "request") as rpc, patch.object(client.sys, "stderr", io.StringIO()):
            for args in (["--background", "--cli", "o"], ["--compact", "--cli", "o"], ["--jobs"],
                         ["--stdout-json", "--cli", "o"], ["o_cli", "{}"], ["--check", "example.O"]):
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    client.main(["--stdout-json", *args])
            rpc.assert_not_called()


class JobExportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "job output"
        self.status = dict(job_id="job-a", state="failed", exit_code=2, cleanup=dict(logs_drained=True),
                           stdout=dict(bytes=4), stderr=dict(bytes=0))
        self.pages = [
            dict(job_id="job-a", stream=stream, encoding="base64", data=base64.b64encode(chunk).decode(),
                 bytes_read=len(chunk), offset=start, next_offset=start+len(chunk),
                 total_bytes=self.status[stream]["bytes"], complete=True, eof=last)
            for stream, start, chunk, last in (
                ("stdout", 0, b"\x00\xc3", False), ("stdout", 2, b"\xa9\xff", True), ("stderr", 0, b"", True)
            )
        ]

    def test_wait_checks_one_status_and_never_restarts_or_polls_a_missing_session(self):
        for value in (dict(running=False), dict(structuredContent={"job_id": "job-a", "state": "running"})):
            with patch.object(client, "request", return_value={"result": value}) as rpc, \
                    patch.object(client.sys, "stdout", io.StringIO()) as out:
                self.assertEqual(client.main(["--job-status", "job-a", "--wait-ms", "2"]), int("running" in value))
                rpc.assert_called_once()
                self.assertFalse(rpc.call_args.kwargs["start"])
                self.assertEqual(rpc.call_args.args[1], dict(name="o_job_status", arguments=dict(job_id="job-a", wait_ms=2)))
                if "running" in value:
                    self.assertTrue(json.loads(out.getvalue())["isError"])

    def test_wait_never_runs_or_exports_after_an_invalid_request(self):
        with patch.object(client, "request") as rpc, patch.object(client.sys, "stderr", io.StringIO()):
            for args in (["--job-read", "job-a"], ["--jobs"], ["--cli", "o"], ["--check", "-"],
                         ["o_job_status", "{}"], ["--wait-ms", "2", "--job-status", "job-a"]):
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    client.main(["--wait-ms", "2", *args])
            for ms in ("", "1.0", "1e2", "10001", "-1", "+1", "٢", "2 "):
                with self.subTest(ms=ms), self.assertRaises(SystemExit):
                    client.main(["--job-export", "job-a", str(self.path), "--wait-ms", ms])
            rpc.assert_not_called()

    def test_raw_status_wait_preserves_the_original_session_and_rejects_null(self):
        with patch.object(client, "request", return_value={"result": {"running": False}}) as rpc:
            for value in (None, True, "5", 5.0, 10001, -1, 0, 5000):
                with self.subTest(wait_ms=value), patch.object(client.sys, "stdout", io.StringIO()) as out:
                    fields = dict(job_id="one", wait_ms=value)
                    self.assertEqual(client.main(["o_job_status", json.dumps(fields)]), 1)
                    self.assertTrue(json.loads(out.getvalue())["isError"])
                    self.assertTrue(json.loads(client.call_tool("o_job_status", fields))["isError"])
            self.assertEqual(rpc.call_count, 4)
            self.assertTrue(all(not call.kwargs["start"] for call in rpc.call_args_list))

    def test_wait_only_applies_to_the_initial_status_before_export(self):
        with self.assertRaises(client.BridgeError):
            self.export({**self.status, "state": "running"}, wait_ms=10)
        self.assertFalse(self.path.exists())
        self.export(self.status, *self.pages, wait_ms=10)
        self.assertEqual(json.loads((self.path / "status.json").read_bytes()), self.status)

    def export(self, status, *pages, wait_ms=None):
        responses = [{"result": {"structuredContent": entry}} for entry in (status, *pages)]
        with patch.object(client, "request", side_effect=responses) as rpc:
            result = client._export_job(None, 5, "job-a", self.path, wait_ms)
        for call in rpc.call_args_list:
            self.assertFalse(call.kwargs["start"])
            self.assertEqual(call.args[0], "tools/call")
            self.assertEqual(call.args[2], 5)
        self.assertEqual([call.args[1] for call in rpc.call_args_list], [
            dict(name="o_job_status", arguments={"job_id": "job-a", **({} if wait_ms is None else {"wait_ms": wait_ms})}),
            *[dict(name="o_job_read", arguments=dict(job_id="job-a", stream=p["stream"],
                   offset=p["offset"], encoding="base64")) for p in pages],
        ])
        return result

    def test_export_preserves_exact_bytes_empty_stream_and_failed_command_status(self):
        result = self.export(self.status, *self.pages)
        self.assertFalse(result["isError"])
        summary = result["structuredContent"]
        self.assertEqual((summary["state"], summary["exit_code"]), ("failed", 2))
        self.assertEqual(self.path.stat().st_mode & 0o077, 0)
        self.assertEqual(json.loads((self.path / "status.json").read_bytes()), self.status)
        for stream, data in (("stdout", b"\x00\xc3\xa9\xff"), ("stderr", b"")):
            self.assertEqual((self.path / stream).read_bytes(), data)
            self.assertEqual(summary[stream], {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})

    def test_refuses_running_incomplete_or_misidentified_status(self):
        for change in (dict(state="running"), dict(state="unknown"), dict(job_id="other"),
                       dict(cleanup=None), dict(cleanup=dict(logs_drained=False)),
                       dict(stdout=None), dict(stdout=dict(bytes=False)), dict(stdout=dict(bytes=-1)),
                       dict(stdout=dict(bytes=None, error="unavailable"))):
            with self.subTest(change=change), self.assertRaises(client.BridgeError):
                self.export({**self.status, **change})
            self.assertFalse(self.path.exists())

    def test_no_partial_export_from_broken_second_stream(self):
        for change in (dict(job_id="other"), dict(stream="stdout"), dict(encoding="utf8_lossy"),
                       dict(complete=False), dict(eof=False), dict(offset=1), dict(total_bytes=1),
                       dict(next_offset=1), dict(bytes_read=False), dict(data=None), dict(data="!")):
            with self.subTest(change=change), self.assertRaises((client.BridgeError, ValueError)):
                self.export(self.status, *self.pages[:2], {**self.pages[2], **change})
            self.assertFalse(self.path.exists())
        for change in (dict(data="", bytes_read=0, next_offset=0), dict(eof=True)):
            with self.subTest(change=change), self.assertRaises(client.BridgeError):
                self.export(self.status, {**self.pages[0], **change})
            self.assertFalse(self.path.exists())

    def test_missing_session_and_tool_errors_never_start_or_replay_work(self):
        for result in ({"running": False}, {"isError": True, "structuredContent": {"error": "unknown job"}}):
            with patch.object(client, "request", return_value={"result": result}) as rpc:
                with self.assertRaises(client.BridgeError):
                    client._export_job(None, None, "job-a", self.path)
                rpc.assert_called_once()
                self.assertFalse(rpc.call_args.kwargs["start"])
            self.assertFalse(self.path.exists())

    def test_never_overwrites_existing_directory_or_symlink(self):
        self.path.mkdir()
        saved = self.path / "stdout"
        saved.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            self.export(self.status)
        self.assertEqual(saved.read_bytes(), b"original")
        self.path = self.path.parent / "link"
        self.path.symlink_to(saved.parent, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            self.export(self.status)
        self.assertEqual(saved.read_bytes(), b"original")


class BridgeFormattingTests(unittest.TestCase):
    def test_default_transport_timeout_covers_requested_tool_timeout(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(client._tool_timeout({"timeout_secs": 3600}, None), 3630)
            self.assertEqual(client._tool_timeout({"timeout_secs": 30}, None), 600)
            self.assertEqual(client._tool_timeout({"timeout_secs": 3600}, 10), 10)
            self.assertEqual(client._tool_timeout({"timeout_secs": 0}, None), 0)
            self.assertEqual(client._tool_timeout({"timeout_secs": 30}, 0), 0)
            self.assertEqual(client._tool_timeout({"timeout_secs": 0}, 10), 10)

    def test_execution_tools_are_unbounded_for_omitted_null_and_zero_deadlines(self) -> None:
        tools = ("o_execute", "o_cli", "o_eval", "o_operation", "o_run", "o_olangc",
                 "o_analyze_intent", "o_execute_intent", "o_search_run",
                 "o_lean_check", "o_lean_verify")
        with patch.dict(os.environ, {}, clear=True):
            for tool in tools:
                for fields in ({}, {"timeout_secs": None}, {"timeout_secs": 0}):
                    for background in (False, True):
                        with self.subTest(tool=tool, fields=fields, background=background):
                            arguments = {"background": background, **fields}
                            self.assertEqual(client._tool_timeout(arguments, None, tool), 0)
                            self.assertEqual(client._request_timeout(
                                "tools/call", {"name": tool, "arguments": arguments}, None,
                            ), 0)
            self.assertEqual(client._tool_timeout({}, None, "o_env"), 600)
            self.assertEqual(client._request_timeout("tools/list", {}, None), 600)
            for fields in ({}, {"timeout_secs": None}, {"timeout_secs": 0}):
                self.assertEqual(client._tool_timeout({"mode": "formal", **fields}, None, "o_claim"), 0)
            self.assertEqual(client._tool_timeout({"mode": "citation"}, None, "o_claim"), 600)

    def test_explicit_client_deadlines_override_native_and_environment_defaults(self) -> None:
        with patch.dict(os.environ, {"OSTADIX_MCP_CLIENT_TIMEOUT": "15"}, clear=True):
            for requested in (None, 0, 3600):
                arguments = {"timeout_secs": requested}
                self.assertEqual(client._tool_timeout(arguments, None, "o_run"), 15)
                self.assertEqual(client._tool_timeout(arguments, 10, "o_run"), 10)
                self.assertEqual(client._tool_timeout(arguments, 0, "o_run"), 0)
        with patch.dict(os.environ, {"OSTADIX_MCP_CLIENT_TIMEOUT": "0"}, clear=True):
            self.assertEqual(client._tool_timeout({"timeout_secs": 30}, None, "o_run"), 0)

    def test_legacy_text_success_remains_text(self) -> None:
        self.assertEqual(client._render_tool({"content": [{"type": "text", "text": "SMOKE_OK"}], "isError": False}), "SMOKE_OK")

    def test_compact_preserves_metadata_and_does_not_change_the_result(self) -> None:
        result = {"isError": False, "_meta": {"tag": "caller"}, "structuredContent": {"x": [None, True, -0.0]},
                  "content": [{"type": "text", "text": '{"x":[null,true,-0.0]}'}]}
        original = json.dumps(result)
        compact = json.loads(client._render_tool(result, compact=True))
        self.assertEqual(compact, {"isError": False, "_meta": result["_meta"], "structuredContent": result["structuredContent"]})
        self.assertEqual(client._render_tool(result), original)

    def test_compact_keeps_ambiguous_text_and_numeric_distinctions(self) -> None:
        for value, text in (
            (1, '{"x":0,"x":1}'), (1, '{"x":true}'), (False, '{"x":0}'),
            (1, '{"x":1.0}'), (9007199254740992.0, '{"x":9007199254740993}'),
            (1.0, '{"x":1.00000000000000001}'), (0, '{"x":-0}'), (0.0, '{"x":-0.0}'),
            (float("nan"), '{"x":NaN}'), (float("inf"), '{"x":Infinity}'),
            (float("-inf"), '{"x":-Infinity}'), (1, '{"x": 1}'), (1, "not JSON"),
        ):
            with self.subTest(text=text):
                result = {"isError": False, "structuredContent": {"x": value},
                          "content": [{"type": "text", "text": text}]}
                self.assertEqual(client._render_tool(result, compact=True), client._render_tool(result))

    def test_compact_preserves_nonduplicated_blocks_and_requires_explicit_success(self) -> None:
        block = {"type": "text", "text": '{"x":1}'}
        full = {"structuredContent": {"x": 1}, "content": [block], "isError": False}
        mixed = [block, {"type": "image", "mimeType": "image/png", "data": "eA=="}]
        for result in (
            dict(full, isError=True), dict(full, isError=0), dict(full, isError=None),
            {"structuredContent": {"x": 1}, "content": [block]},
            dict(full, content=[]), dict(full, content=[block, block]),
            dict(full, content=[dict(block, annotations={"audience": ["user"]})]),
            dict(full, content=[dict(block, _meta={"tags": ["keep"]})]),
            dict(full, content=[dict(block, type="resource")]),
            dict(full, content=mixed), {"content": mixed, "isError": False},
            {"content": [block], "isError": False},
        ):
            with self.subTest(result=result):
                self.assertEqual(json.loads(client._render_tool(result, compact=True)), result)

    def test_timeout_rejects_nan_infinity_negative_and_boolean(self) -> None:
        self.assertEqual(client._positive_timeout(0), 0)
        for value in (-1, float("nan"), float("inf"), True):
            with self.subTest(value=value), self.assertRaises(client.BridgeError):
                client._positive_timeout(value)


class RequestProgressTests(unittest.TestCase):
    def test_elapsed_and_distinct_requested_countdowns(self):
        self.assertEqual(
            client._progress_text("o_run", 3661.9, None, None),
            "[o_run] request elapsed 01:01:01 | no execution timeout",
        )
        value = client._progress_text("o_run", 1.2, 5, 3)
        self.assertIn("operation remaining ~00:00:04 (request clock)", value)
        self.assertIn("client remaining ~00:00:02 (request clock)", value)
        self.assertIn("remaining ~00:00:00", client._progress_text("o_run", 8, 5, None))
        with patch.dict(os.environ, {}, clear=True):
            for arguments in ({}, {"timeout_secs": None}, {"timeout_secs": 0}):
                progress = client._RequestProgress("o_run", arguments, None, False, io.StringIO())
                self.assertIsNone(progress.operation_timeout)
                self.assertIsNone(progress.client_timeout)
        with patch.dict(os.environ, {"OSTADIX_MCP_CLIENT_TIMEOUT": "5"}, clear=True):
            progress = client._RequestProgress("o_run", {"timeout_secs": 30}, None, False, io.StringIO())
            self.assertEqual(progress.operation_timeout, 30)
            self.assertEqual(progress.client_timeout, 5)
            overridden = client._RequestProgress("o_run", {}, 0, False, io.StringIO())
            self.assertIsNone(overridden.client_timeout)

    def test_cli_timer_uses_stderr_and_preserves_stdout_envelope(self):
        result = {"content": [], "structuredContent": {"answer": 42}, "isError": False}

        def complete(*args, **kwargs):
            time.sleep(0.04)
            return {"result": result}

        with patch.dict(os.environ, {}, clear=True), \
                patch.object(client.Configuration, "from_environment", return_value=Mock()), \
                patch.object(client, "PROGRESS_INTERVAL", 0.01), \
                patch.object(client, "request", side_effect=complete):
            for flags, terminal, expected in (([], False, False), ([], True, True),
                                               (["--progress"], False, True),
                                               (["--no-progress"], True, False)):
                with self.subTest(flags=flags, terminal=terminal), tempfile.TemporaryFile(mode="w+") as stderr:
                    stdout = io.StringIO()
                    stderr.isatty = lambda: terminal
                    with patch.object(sys, "stdout", stdout), patch.object(sys, "stderr", stderr):
                        self.assertEqual(client.main([*flags, "o_run", "{}"]), 0)
                    self.assertEqual(json.loads(stdout.getvalue()), result)
                    stderr.seek(0)
                    output = stderr.read()
                    if expected:
                        self.assertGreaterEqual(output.count("request elapsed"), 2)
                    else:
                        self.assertEqual(output, "")

    def test_timer_stops_on_success_error_and_keyboard_interrupt(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(client, "PROGRESS_INTERVAL", 0.01):
            for error in (None, client.BridgeError("failed"), KeyboardInterrupt()):
                with self.subTest(error=type(error).__name__), tempfile.TemporaryFile(mode="w+") as stream:
                    progress = client._RequestProgress("o_run", {}, None, True, stream)
                    try:
                        with progress:
                            time.sleep(0.03)
                            if error is not None:
                                raise error
                    except BaseException as caught:
                        self.assertIs(caught, error)
                    else:
                        self.assertIsNone(error, "the progress context swallowed the request exception")
                    self.assertTrue(progress.stopped.is_set())
                    self.assertIsNotNone(progress.thread)
                    # The client bounds its join to keep a slow stream from
                    # delaying the request. Allow the signalled worker to be
                    # scheduled before checking that it really shuts down.
                    progress.thread.join(timeout=1)
                    self.assertFalse(progress.thread.is_alive())
                    stream.seek(0)
                    completed = stream.read()
                    time.sleep(0.02)
                    stream.seek(0)
                    self.assertEqual(stream.read(), completed)

    def test_failed_progress_stream_does_not_mask_request_error(self):
        stream = Mock()
        stream.fileno.side_effect = OSError("stderr closed")
        with patch.dict(os.environ, {}, clear=True):
            progress = client._RequestProgress("o_run", {}, None, True, stream)
            with self.assertRaisesRegex(client.BridgeError, "request failure"):
                with progress:
                    raise client.BridgeError("request failure")
            self.assertIsNone(progress.thread)

    @unittest.skipUnless(os.name == "posix", "uses POSIX pipe descriptors")
    def test_full_stderr_pipe_does_not_block_cli_result_or_interrupt(self):
        program = r'''
import importlib.util, json, sys, time
spec = importlib.util.spec_from_file_location("progress_fixture", sys.argv[1])
client = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = client
spec.loader.exec_module(client)
client.Configuration.from_environment = lambda: None
def request(*args, **kwargs):
    time.sleep(0.05)
    if sys.argv[2] == "error":
        raise client.BridgeError("fixture failure")
    if sys.argv[2] == "interrupt":
        raise KeyboardInterrupt()
    return {"result": {"content": [], "structuredContent": {"answer": 42}, "isError": False}}
client.request = request
try:
    status = client.main(["--progress", "o_run", "{}"])
except KeyboardInterrupt:
    print(json.dumps({"interrupted": True}))
    status = 0
raise SystemExit(status)
'''
        for outcome in ("success", "error", "interrupt"):
            with self.subTest(outcome=outcome):
                reader, writer = os.pipe()
                try:
                    os.set_blocking(writer, False)
                    while True:
                        try:
                            os.write(writer, b"x" * 4096)
                        except BlockingIOError:
                            break
                    os.set_blocking(writer, True)
                    original_flags = fcntl.fcntl(writer, fcntl.F_GETFL)
                    result = subprocess.run(
                        [sys.executable, "-c", program, str(SCRIPT), outcome],
                        stdout=subprocess.PIPE, stderr=writer, text=True, timeout=3,
                    )
                    self.assertEqual(fcntl.fcntl(writer, fcntl.F_GETFL), original_flags)
                    value = json.loads(result.stdout)
                    if outcome == "success":
                        self.assertEqual(result.returncode, 0)
                        self.assertEqual(value["structuredContent"]["answer"], 42)
                    elif outcome == "error":
                        self.assertEqual(result.returncode, 1)
                        self.assertEqual(value["error"], "fixture failure")
                    else:
                        self.assertEqual(result.returncode, 0)
                        self.assertTrue(value["interrupted"])
                finally:
                    os.close(writer)
                    os.close(reader)

    def test_call_tool_api_does_not_create_cli_progress(self):
        result = {"content": [{"type": "text", "text": "done"}], "isError": False}
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(client, "_RequestProgress", side_effect=AssertionError("CLI only")), \
                patch.object(client, "request", return_value={"result": result}):
            self.assertEqual(client.call_tool("o_run", {}), "done")

    def test_stalled_raw_progress_write_cannot_delay_request_cleanup(self):
        entered, release = client.threading.Event(), client.threading.Event()

        def stalled_write(*args):
            entered.set()
            release.wait(2)
            return 0

        with tempfile.TemporaryFile(mode="w+") as stream, \
                patch.dict(os.environ, {}, clear=True), \
                patch.object(client.os, "write", side_effect=stalled_write):
            progress = client._RequestProgress("o_run", {}, None, True, stream)
            try:
                with self.assertRaisesRegex(client.BridgeError, "original failure"):
                    with progress:
                        self.assertTrue(entered.wait(1), "progress worker never attempted its write")
                        started = time.monotonic()
                        raise client.BridgeError("original failure")
                self.assertLess(time.monotonic() - started, 0.3)
            finally:
                release.set()
                progress.thread.join(timeout=1)
            self.assertFalse(progress.thread.is_alive())


if __name__ == "__main__":
    unittest.main()
