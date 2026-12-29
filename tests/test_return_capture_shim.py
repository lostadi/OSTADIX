"""Wire-level regressions for opt-in Python return capture after parser lowering."""

import os
import struct
import unittest
from unittest.mock import patch

if __package__:
    from .test_backend_state_protocol import BACKENDS, EMBEDDED_PYTHON_SHIM, ShimProcess
else:
    from test_backend_state_protocol import BACKENDS, EMBEDDED_PYTHON_SHIM, ShimProcess


PREFIX = "!ostadix-internal-capture-v1\n"


class ReturnCaptureTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, {
            "O_PYTHON_DUMP_FILE": os.devnull, "O_BACKEND_HEARTBEAT_INTERVAL_MS": "0",
        }):
            self.shim = ShimProcess("python_shim.py")
            self.addCleanup(self.shim.close)

    def execute(self, code):
        return self.shim.request({"cmd": "exec", "code": code, "bindings": {}})

    def capture(self, code):
        response = self.execute(PREFIX + code)
        self.assertEqual(response["status"], "ok", response)
        packet = response["value"]
        self.assertEqual(packet["t"], "map")
        slots = packet["v"]
        self.assertEqual(set(slots), {"primary", "exports"})
        self.assertEqual(slots["exports"]["t"], "map")
        return slots["primary"], slots["exports"]["v"]

    def test_legacy_comment_does_not_select_capture(self):
        value = self.execute("# ostadix-internal-capture-v1\n42")["value"]
        self.assertEqual(value["v"], 42)

    def test_shim_copies_match(self):
        self.assertEqual((BACKENDS / "python_shim.py").read_bytes(),
                         EMBEDDED_PYTHON_SHIM.read_bytes())

    def test_nested_capture_runs_once_at_the_guest_site(self):
        primary, exports = self.capture("""
            calls = []
            def step():
                calls.append(7)
                return calls[-1]
            def twice():
                return _ostadix_capture_v1(None, 2 * _ostadix_capture_v1('inner', step()))
            assert twice() == 14 and calls == [7]
            False and _ostadix_capture_v1('never', 1 / 0)
            for i in range(3):
                _ostadix_capture_v1('last', i)
            999
        """)
        self.assertEqual(primary, {"t": "int", "v": 14})
        self.assertEqual(exports, {
            "inner": {"t": "int", "v": 7}, "last": {"t": "int", "v": 2},
        })

    def test_mutation_preserves_value_identity_and_capture_time_bits(self):
        primary, exports = self.capture("""
            items = [{'z': complex(-0.0, 0.2)}]
            assert _ostadix_capture_v1('old', items) is items
            items[0]['z'] = 8
            __oval_result__ = items[0]['z']
            9
        """)
        self.assertEqual(primary, {"t": "int", "v": 8})
        z = exports["old"]["v"][0]["v"]["z"]["v"]
        self.assertEqual(z["kind"], "complex")
        for label, number in (("re", -0.0), ("im", 0.2)):
            self.assertEqual(z[label]["bits"], list(struct.pack(">d", number)))

    def test_null_and_skipped_anonymous_have_different_results(self):
        result, exports = self.capture("print('log')\n_ostadix_capture_v1(None, None)\n9")
        self.assertEqual((result, exports), ({"t": "null"}, {}))
        result, exports = self.capture("if False: _ostadix_capture_v1(None, 7)\nprint('log')")
        self.assertEqual((result, exports), ({"t": "str", "v": "log\n"}, {}))

    def test_failed_capture_never_publishes_even_after_catch(self):
        response = self.execute(PREFIX + """
            _ostadix_capture_v1('valid', 7)
            try:
                _ostadix_capture_v1('bad', {'a': [O.scope()]})
            except TypeError:
                pass
            42
        """)
        self.assertEqual("err", response["status"])
        self.assertIn("returns.failed-capture", response["message"])
        self.assertNotIn("value", response)

    def test_invalid_or_incomplete_programs_reject_without_results(self):
        for code, reason in [
            ("", "missing-capture"),
            ("_ostadix_capture_v1(None, 1)\n__oval_result__ = 2", "conflicting-primary"),
            ("_ostadix_capture_v1('x', object())", "unsupported-value"),
            ("_ostadix_capture_v1('x', float('inf'))", "nonfinite-number"),
            ("a = []\na.append(a)\n_ostadix_capture_v1(None, a)", "shared-or-cyclic"),
            ("_ostadix_capture_v1(None, 1 << 65536)", "capture-limit"),
            ("_ostadix_capture_v1('x', 7)\nraise SystemExit(0)", "incomplete-execution"),
            ("_ostadix_capture_v1('x', 7)\n_ostadix_capture_v1 = 1", "reserved-helper"),
        ]:
            with self.subTest(code=code):
                response = self.execute(PREFIX + code)
                self.assertEqual("err", response["status"], response)
                self.assertIn("returns." + reason, response["message"])
                self.assertNotIn("value", response)

    def test_morphism_does_not_accept_capture_frames(self):
        response = self.shim.request({
            "cmd": "exec_morphism_v1", "request_id": "a" * 64,
            "contract": "python-plain-data-lossless", "bindings": {},
            "code": PREFIX + "_ostadix_capture_v1(None, 7)",
        })
        self.assertEqual("err", response["status"])
        self.assertIn("returns.unsupported-morphism", response["message"])

    def test_legacy_state_and_capture_namespaces_stay_separate(self):
        self.execute("old = 3")
        self.capture("assert 'old' not in globals()\nold = 10\n_ostadix_capture_v1(None, 7)")
        self.execute(PREFIX + "_ostadix_capture_v1(None, 1)\nraise ValueError('stop')")
        self.assertEqual(self.execute("assert '_ostadix_capture_v1' not in globals()\nold"),
                         {"status": "ok", "value": {"t": "int", "v": 3}})


if __name__ == "__main__":
    unittest.main()
