#!/usr/bin/env python3
"""Backend-owned state protocol conformance for all bundled Python shims."""

import os
import base64
import importlib.util
import math
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BACKENDS = ROOT / "backends"
EMBEDDED_PYTHON_SHIM = ROOT / "crates/ostadix-api/backends/python_shim.py"
sys.path.insert(0, str(BACKENDS))
import o_shim_common as wire  # noqa: E402


SEMANTIC = {"python_shim.py", "sql_shim.py"}
EXTERNAL = {"ubuntu_vm_shim.py"}
ALL_SHIMS = sorted(path.name for path in BACKENDS.glob("*_shim.py"))
STATELESS = set(ALL_SHIMS) - SEMANTIC - EXTERNAL


class ShimProcess:
    def __init__(self, shim_name, session_byte="11"):
        environment = os.environ.copy()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        environment["O_BACKEND_SESSION_ID"] = session_byte * 32
        self.process = subprocess.Popen(
            [sys.executable, str(BACKENDS / shim_name)],
            cwd=BACKENDS,
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def request(self, message):
        payload = wire.cbor_encode(message)
        self.process.stdin.write(len(payload).to_bytes(4, "big") + payload)
        self.process.stdin.flush()
        response = wire.read_wire_message(self.process.stdout)
        if response is None:
            stderr = self.process.stderr.read().decode("utf-8", errors="replace")
            raise AssertionError(f"shim closed without a response: {stderr}")
        return response

    def close(self):
        if self.process.poll() is None:
            response = self.request({"cmd": "shutdown"})
            if response != {"status": "ok", "value": {"t": "null"}}:
                raise AssertionError(f"invalid shutdown acknowledgement: {response!r}")
        self.process.stdin.close()
        try:
            returncode = self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
            raise
        stderr = self.process.stderr.read().decode("utf-8", errors="replace")
        self.process.stdout.close()
        self.process.stderr.close()
        if returncode != 0:
            raise AssertionError(f"shim exited {returncode}: {stderr}")


class BackendStateProtocolTests(unittest.TestCase):
    maxDiff = None

    def test_csharp_task_toolchain_disables_only_child_server_persistence(self):
        embedded = ROOT / "crates/ostadix-api/backends/csharp_shim.py"
        self.assertEqual((BACKENDS / "csharp_shim.py").read_bytes(), embedded.read_bytes())
        marker = "OSTADIX_CSHARP_TASK_ENV_PASS"
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory) / "dotnet"
            tool.write_text(f"#!{sys.executable}\n" + """
import os, pathlib, sys
expected = {'MSBUILDDISABLENODEREUSE': '1', 'DOTNET_CLI_USE_MSBUILD_SERVER': '0',
            'UseSharedCompilation': 'false', 'OSTADIX_TEST_ENV': 'retained'}
if any(os.environ.get(key) != value for key, value in expected.items()):
    sys.exit(41)
if sys.argv[1] == 'new':
    sys.exit(0)
source = (pathlib.Path(sys.argv[3]) / 'Program.cs').read_text()
if source != 'OSTADIX_CSHARP_TASK_ENV_PASS':
    sys.exit(42)
print(source)
""")
            tool.chmod(0o755)
            inherited = {
                "PATH": directory + os.pathsep + os.environ.get("PATH", ""),
                "MSBUILDDISABLENODEREUSE": "0",
                "DOTNET_CLI_USE_MSBUILD_SERVER": "1",
                "UseSharedCompilation": "true",
                "OSTADIX_TEST_ENV": "retained",
            }
            with mock.patch.dict(os.environ, inherited):
                for path in ("csharp_shim.py", embedded):
                    with self.subTest(shim=path):
                        shim = ShimProcess(path)
                        try:
                            response = shim.request({"cmd": "exec", "bindings": {}, "code": marker})
                            self.assertEqual(response["status"], "ok", response)
                            self.assertIn(marker, str(response["value"]))
                        finally:
                            shim.close()
                for key, value in inherited.items():
                    self.assertEqual(os.environ[key], value)

    def test_python_embedded_shim_matches_explicit_backend_source(self):
        self.assertEqual((BACKENDS / "python_shim.py").read_bytes(),
                         EMBEDDED_PYTHON_SHIM.read_bytes())

    def test_python_builtin_collections_do_not_attempt_optional_image_imports(self):
        for path in ("python_shim.py", EMBEDDED_PYTHON_SHIM):
            with self.subTest(shim=path):
                self._assert_python_builtin_collections_avoid_image_imports(path)

    def _assert_python_builtin_collections_avoid_image_imports(self, path):
        shim = ShimProcess(path)
        try:
            response = shim.request({"cmd": "exec", "bindings": {}, "code": """
import sys
attempted = []
class RejectOptionalImages:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'matplotlib', 'PIL'}:
            attempted.append(fullname)
            raise ImportError('unexpected optional image import')
sys.meta_path.insert(0, RejectOptionalImages())
{'nested': ([1, None, True], {2: 'value'}), 'set': {3}, 'frozen': frozenset([4])}
"""})
            self.assertEqual("ok", response["status"], response)
            value = response["value"]
            self.assertEqual("map", value["t"])
            self.assertEqual({"t": "seq", "kind": "tuple", "items": [
                {"t": "list", "v": [{"t": "int", "v": 1}, {"t": "null"},
                                       {"t": "bool", "v": True}]},
                {"t": "entries_map", "entries": [[{"t": "int", "v": 2},
                                                       {"t": "str", "v": "value"}]]},
            ]}, value["v"]["nested"])
            for key, number in [("set", 3), ("frozen", 4)]:
                self.assertEqual({"t": "set", "kind": "unordered",
                                  "items": [{"t": "int", "v": number}]}, value["v"][key])
            checked = shim.request({"cmd": "exec", "bindings": {}, "code":
                "not attempted and not any(name.split('.')[0] in {'matplotlib', 'PIL'} for name in sys.modules)"})
            self.assertEqual({"status": "ok", "value": {"t": "bool", "v": True}}, checked)
        finally:
            shim.close()

    @unittest.skipUnless(importlib.util.find_spec("PIL"), "Pillow unavailable")
    def test_python_nested_rich_images_and_collection_subclasses_keep_wire_types(self):
        for path in ("python_shim.py", EMBEDDED_PYTHON_SHIM):
            with self.subTest(shim=path):
                self._assert_python_nested_rich_images_keep_wire_types(path)

    def _assert_python_nested_rich_images_keep_wire_types(self, path):
        shim = ShimProcess(path)
        try:
            response = shim.request({"cmd": "exec", "bindings": {}, "code": """
from PIL import Image
class ListSubclass(list): pass
class TupleSubclass(tuple): pass
class DictSubclass(dict): pass
image = Image.new('RGB', (2, 2), (20, 30, 40))
{'ordinary': [image], 'subclass': ListSubclass([image, 7]),
 'tuple': TupleSubclass([8]), 'mapping': DictSubclass({9: image})}
"""})
            self.assertEqual("ok", response["status"], response)
            values = response["value"]["v"]
            self.assertEqual("list", values["ordinary"]["t"])
            self.assertEqual("list", values["subclass"]["t"])
            self.assertEqual({"t": "int", "v": 7}, values["subclass"]["v"][1])
            self.assertEqual({"t": "seq", "kind": "tuple", "items": [{"t": "int", "v": 8}]},
                             values["tuple"])
            self.assertEqual("entries_map", values["mapping"]["t"])
            self.assertEqual({"t": "int", "v": 9}, values["mapping"]["entries"][0][0])
            for blob in [values["ordinary"]["v"][0], values["subclass"]["v"][0],
                         values["mapping"]["entries"][0][1]]:
                self.assertEqual("blob", blob["t"])
                self.assertEqual("image/png", blob["mime"])
                self.assertTrue(base64.b64decode(blob["v"]).startswith(b"\x89PNG\r\n\x1a\n"))
        finally:
            shim.close()

    def test_lua_shim_writes_the_program_the_native_runner_writes(self):
        embedded = ROOT / "crates/ostadix-api/backends/lua_shim.py"
        self.assertEqual((BACKENDS / "lua_shim.py").read_bytes(), embedded.read_bytes())

        def integer(value):
            return {"t": "number", "v": {"kind": "int", "v": str(value)}}

        bindings = {
            "n": {"t": "int", "v": 42},
            "name": {"t": "text", "v": {"utf8": "Ada\nLovelace", "encoding": "utf-8"}},
            "ok": {"t": "bool", "v": True},
            "none": {"t": "null"},
            "end": integer(3),
            "low": integer(-(2**63)),
            "half": {"t": "float", "v": 0.5},
            "whole": {"t": "number", "v": {
                "kind": "binary_float", "format": "f64", "bits": list(struct.pack(">d", 3.0))}},
            "xs": {"t": "list", "v": [
                {"t": "str", "v": "a\"b\\c\r\0009\x7f\u00e9"},
                {"t": "map", "v": {"b c": {"t": "int", "v": 2}, "a": {"t": "null"}}},
            ]},
            "big": integer(2**63),
            "endless": {"t": "number", "v": {
                "kind": "binary_float", "format": "f64", "bits": list(struct.pack(">d", math.inf))}},
            "gap": {"t": "list", "v": [{"t": "int", "v": 1}, {"t": "null"}]},
            "table": {"t": "blob", "v": "cG5n", "mime": "image/png"},
        }
        numeric = ("has an unsupported numeric value (an integer beyond 64 bits, a non-finite "
                   "float or an exact rational, decimal or complex number cannot cross as a "
                   "Lua binding)")
        code = "\nprint(n)\r\n"
        expected = (
            'do local _G,error,setmetatable=_G,error,setmetatable;_G["big"]=nil;'
            '_G["end"]=3;_G["endless"]=nil;_G["gap"]=nil;_G["half"]=0.5;'
            '_G["low"]=0x8000000000000000;_G["n"]=42;_G["name"]="Ada\\010Lovelace";'
            '_G["none"]=nil;_G["ok"]=true;_G["table"]=nil;_G["whole"]=3.0;'
            '_G["xs"]={"a\\"b\\\\c\\013\\0009\\127\u00e9",{["a"]=nil,["b c"]=2}};'
            'local refused={'
            f'["big"]="lua binding `big` {numeric}",'
            f'["endless"]="lua binding `endless` {numeric}",'
            '["gap"]="lua binding `gap[2]` is null, and a Lua list cannot hold nil",'
            '["table"]="lua binding `table` has unsupported value type `blob`",};'
            'setmetatable(_G,{__index=function(_,name) '
            'if refused[name] then error(refused[name],2) end end});end;'
        ) + code
        with tempfile.TemporaryDirectory() as directory:
            # Only a versioned name is present, and the shim has to find it.
            tool = Path(directory) / "lua5.4"
            tool.write_text(f"#!{sys.executable}\n" + """
import json, pathlib, sys
print(json.dumps({
    'options': sys.argv[1:-1],
    'program': pathlib.Path(sys.argv[-1]).read_bytes().decode('utf-8'),
    'input': sys.stdin.read(),
}))
""")
            tool.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": directory}):
                shim = ShimProcess("lua_shim.py")
                try:
                    response = shim.request({"cmd": "exec", "bindings": bindings, "code": code})
                    self.assertEqual(response["status"], "ok", response)
                    report = response["value"]["v"]
                    self.assertEqual(report["program"], {"t": "str", "v": expected})
                    # The shim's own input is the runtime's request stream.
                    self.assertEqual(report["input"], {"t": "str", "v": ""})
                    flag, check = (item["v"] for item in report["options"]["v"])
                    self.assertEqual(flag, "-e")
                    native = (ROOT / "crates/ostadix-api/src/backend.rs").read_text(encoding="utf-8")
                    self.assertIn(check, native)
                finally:
                    shim.close()

    def test_lua_shim_keeps_carriage_returns_and_replaces_bytes_that_are_not_text(self):
        with tempfile.TemporaryDirectory() as directory:
            tool = Path(directory) / "lua"
            tool.write_text(f"#!{sys.executable}\n" + """
import sys
sys.stdout.buffer.write(b'50%\\r100%\\r\\n\\xff done\\n')
""")
            tool.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": directory}):
                shim = ShimProcess("lua_shim.py")
                try:
                    response = shim.request({"cmd": "exec", "bindings": {}, "code": ""})
                    self.assertEqual(
                        response,
                        {"status": "ok", "value": {"t": "str", "v": "50%\r100%\r\n\ufffd done"}},
                    )
                finally:
                    shim.close()

    def test_lua_shim_reports_a_missing_interpreter(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, {"PATH": directory}):
                shim = ShimProcess("lua_shim.py")
                try:
                    response = shim.request({"cmd": "exec", "bindings": {}, "code": "print(1)"})
                    self.assertEqual(response["status"], "err", response)
                    self.assertIn("No Lua interpreter found", response["message"])
                finally:
                    shim.close()

    def test_all_28_shims_report_their_truthful_state_tier(self):
        self.assertEqual(28, len(ALL_SHIMS))
        for shim_name in ALL_SHIMS:
            with self.subTest(shim=shim_name):
                shim = ShimProcess(shim_name)
                try:
                    response = shim.request({"cmd": "state_capabilities_v1"})
                    self.assertEqual("state_capabilities_v1", response.get("status"))
                    capabilities = response["capabilities"]
                    expected = (
                        "semantic_snapshot"
                        if shim_name in SEMANTIC
                        else "external_pinned"
                        if shim_name in EXTERNAL
                        else "stateless"
                    )
                    self.assertEqual(expected, capabilities["tier"])
                    self.assertEqual(
                        shim_name.removesuffix("_shim.py"), capabilities["backend"]
                    )
                    self.assertEqual(
                        shim_name not in EXTERNAL, capabilities["restore_supported"]
                    )
                finally:
                    shim.close()

    def test_catalog_state_identities_match_production_proxy_protocols(self):
        catalog = (
            ROOT
            / "crates"
            / "ostadix-api"
            / "src"
            / "backend_catalog.inc.rs"
        ).read_text(encoding="utf-8")
        for shim_name, catalog_field in (
            ("python_shim.py", "codec"),
            ("ubuntu_vm_shim.py", "manifest_schema"),
        ):
            with self.subTest(shim=shim_name):
                shim = ShimProcess(shim_name)
                try:
                    response = shim.request({"cmd": "state_capabilities_v1"})
                    identity = response["capabilities"]["codec"]
                finally:
                    shim.close()
                self.assertIn(f'{catalog_field}: "{identity}"', catalog)

    def test_all_25_stateless_shims_round_trip_canonical_empty_state(self):
        self.assertEqual(25, len(STATELESS))
        for shim_name in sorted(STATELESS):
            with self.subTest(shim=shim_name):
                shim = ShimProcess(shim_name)
                try:
                    response = shim.request(
                        {"cmd": "checkpoint_v1", "max_bytes": 1024 * 1024}
                    )
                    self.assertEqual("checkpoint_v1", response.get("status"))
                    checkpoint = response["checkpoint"]
                    self.assertEqual("stateless", checkpoint["tier"])
                    self.assertEqual({"kind": "empty"}, checkpoint["payload"])
                    restored = shim.request(
                        {"cmd": "restore_v1", "checkpoint": checkpoint}
                    )
                    self.assertEqual("restore_v1", restored.get("status"))
                    self.assertTrue(restored["receipt"]["restored"])
                finally:
                    shim.close()

    def test_python_graph_checkpoint_preserves_aliases_and_cycles(self):
        source = ShimProcess("python_shim.py")
        try:
            ready = source.request({
                "cmd": "exec",
                "code": "x = []\nx.append(x)\ny = x\n'ready'",
                "bindings": {},
            })
            self.assertEqual({"t": "str", "v": "ready"}, ready["value"])
            response = source.request(
                {"cmd": "checkpoint_v1", "max_bytes": 1024 * 1024}
            )
            self.assertEqual("checkpoint_v1", response.get("status"))
            checkpoint = response["checkpoint"]
        finally:
            source.close()

        target = ShimProcess("python_shim.py", session_byte="22")
        try:
            restored = target.request({"cmd": "restore_v1", "checkpoint": checkpoint})
            self.assertEqual("restore_v1", restored.get("status"))
            result = target.request({
                "cmd": "exec",
                "code": "x is y and x[0] is x",
                "bindings": {},
            })
            self.assertEqual({"t": "bool", "v": True}, result["value"])
        finally:
            target.close()

    def test_python_unsupported_object_pins_without_destroying_session(self):
        shim = ShimProcess("python_shim.py")
        try:
            shim.request({
                "cmd": "exec",
                "code": "f = lambda: 41 + 1\n'ready'",
                "bindings": {},
            })
            response = shim.request(
                {"cmd": "checkpoint_v1", "max_bytes": 1024 * 1024}
            )
            self.assertEqual("state_pin_required_v1", response.get("status"))
            self.assertEqual("$globals['f']", response["reason"]["path"])
            still_live = shim.request({
                "cmd": "exec", "code": "f()", "bindings": {}
            })
            self.assertEqual({"t": "int", "v": 42}, still_live["value"])
        finally:
            shim.close()

    def test_sql_database_checkpoint_restores_rows(self):
        source = ShimProcess("sql_shim.py")
        try:
            source.request({
                "cmd": "exec",
                "code": "CREATE TABLE items(value INTEGER); INSERT INTO items VALUES (42);",
                "bindings": {},
            })
            response = source.request(
                {"cmd": "checkpoint_v1", "max_bytes": 4 * 1024 * 1024}
            )
            self.assertEqual("checkpoint_v1", response.get("status"))
            checkpoint = response["checkpoint"]
            self.assertEqual("ostadix.sqlite-python-main/v1", checkpoint["codec"])
        finally:
            source.close()

        target = ShimProcess("sql_shim.py", session_byte="22")
        try:
            restored = target.request({"cmd": "restore_v1", "checkpoint": checkpoint})
            self.assertEqual("restore_v1", restored.get("status"))
            result = target.request({
                "cmd": "exec", "code": "SELECT value FROM items;", "bindings": {}
            })
            self.assertEqual({"t": "int", "v": 42}, result["value"])
        finally:
            target.close()

    def test_ubuntu_checkpoint_is_a_distinct_external_resource_manifest(self):
        checkpoints = []
        for session_byte in ("11", "22"):
            shim = ShimProcess("ubuntu_vm_shim.py", session_byte=session_byte)
            try:
                response = shim.request(
                    {"cmd": "checkpoint_v1", "max_bytes": 1024 * 1024}
                )
                self.assertEqual("checkpoint_v1", response.get("status"))
                checkpoints.append(response["checkpoint"])
            finally:
                shim.close()
        first, second = checkpoints
        self.assertNotEqual(first["payload"]["vm_name"], second["payload"]["vm_name"])
        self.assertNotEqual(
            first["external_resources"][0]["identity"],
            second["external_resources"][0]["identity"],
        )

        shim = ShimProcess("ubuntu_vm_shim.py")
        try:
            response = shim.request({"cmd": "restore_v1", "checkpoint": first})
            self.assertEqual("state_pin_required_v1", response.get("status"))
            self.assertEqual("continue-pinned", response["reason"]["recovery"])
        finally:
            shim.close()

    def test_unknown_state_version_and_too_small_bound_fail_explicitly(self):
        shim = ShimProcess("bash_shim.py")
        try:
            unknown = shim.request({"cmd": "checkpoint_v2", "max_bytes": 1024})
            self.assertEqual("err", unknown.get("status"))
            bounded = shim.request({"cmd": "checkpoint_v1", "max_bytes": 1})
            self.assertEqual("state_error_v1", bounded.get("status"))
            self.assertEqual("state.checkpoint-failed", bounded["error"]["code"])
        finally:
            shim.close()


if __name__ == "__main__":
    unittest.main()
