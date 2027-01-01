"""Portable glibc errno replay controls. Tests do not link or run an image."""
import importlib.util
from pathlib import Path
import struct
import unittest

spec = importlib.util.spec_from_file_location("errno_trace", Path(__file__).with_name("check_glibc_errno.py"))
trace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trace)


class ErrnoControls(unittest.TestCase):
    def test_status_and_tls_oracle(self):
        for redirect in (False, True):
            data = trace.expected(redirect)
            observed = trace.verify_trace(data, redirect)
            self.assertEqual(observed, dict(records=252, differences_from_ordinary=180 if redirect else 0))
            self.assertEqual(struct.unpack_from("<11i", data), (0, 700000, 1, 0, 1, 1, 1, 1, 700000, -700000, -700000))
            status = 701002 if redirect else -(1 << 31)
            trap = -(1 << 31) if redirect else -701002
            self.assertEqual(struct.unpack_from("<11i", data, (84 + 2) * 44),
                             (-1, status, 1, 0, 1, 1, 1, 1, status, trap, trap))
            with self.assertRaises(ValueError):
                trace.verify_trace(data, not redirect)
            for word in range(11):
                bad = bytearray(data)
                bad[4 * word] ^= 1
                with self.assertRaises(ValueError):
                    trace.verify_trace(bytes(bad), redirect)
            with self.assertRaises(ValueError):
                trace.verify_trace(data[:-44], redirect)

    def test_linked_symbols_and_distinct_control_cell(self):
        text = """
Elf file type is EXEC (Executable file)
 TLS 0x1000 0x4000 0x4000 0x40 0x80 R 0x8
 GNU_STACK 0 0 0 0 0 RW 0x10
Properties: x86 feature: IBT, SHSTK
  1: 40 32 FUNC GLOBAL HIDDEN 3 __GI___sigprocmask
  2: 40 32 FUNC GLOBAL HIDDEN 3 __sigprocmask
  3: 40 32 FUNC WEAK DEFAULT 3 sigprocmask
  4: 80 16 FUNC GLOBAL HIDDEN 3 __GI___pthread_sigmask
  5: 64 4 TLS GLOBAL DEFAULT 8 errno
  6: 64 4 TLS GLOBAL HIDDEN 8 __libc_errno
  7: 60 4 TLS GLOBAL DEFAULT 8 __wrap___libc_errno
"""
        self.assertEqual(len(trace.linked(text, "HIDDEN", False)), 7)
        for bad in (text + " INTERP ", text + " DYNAMIC ", text.replace("IBT", "ignored"),
                    text.replace(" TLS 0x", " NULL 0x"), text.replace("0x80 R", "0x66 R"),
                    text.replace("4: 80", "4: 41"), text.replace("4: 80", "4: 3f"),
                    text.replace(" RW ", " RWE "), text.replace("7: 60", "7: 64"), text.replace("7: 60", "7: 62"),
                    text.replace("6: 64", "6: 68"), text.replace("8 __libc_errno", "9 __libc_errno"),
                    text.replace("5: 64 4", "5: 64 8"), text.replace("HIDDEN 3 __GI___pthread", "DEFAULT 3 __GI___pthread"),
                    text.replace("WEAK", "GLOBAL"), text.replace("3: 40", "3: 41"), text + text):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                trace.linked(bad, "HIDDEN", False)
        with self.assertRaises(ValueError):
            trace.linked(text, "HIDDEN", True)

    def test_incompatible_or_incomplete_probe(self):
        source = dict(schema="ostadix.glibc-jump-errno-probe/v1", status="BLOCKED", toolchain={},
                      tls_profile=trace.jump.TLS, selected_units_readmitted=False, failures=[],
                      lanes={name: {} for name in trace.p.linux.ROUTES}, **trace.jump.LIMITS)
        for changes in ({"schema": "ostadix.glibc-jump-signal-probe/v1"}, {"selected_units_readmitted": True},
                        {"runtime_complete": True}, {"live_handler_proved": True}, {"lanes": {}},
                        {"lanes": {**source["lanes"], "new-arch": {}}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                trace.held({**source, **changes}, {}, Path.cwd())


if __name__ == "__main__":
    unittest.main()
