"""Portable oracle controls. These tests never invoke a signal operation."""
from contextlib import redirect_stdout, redirect_stderr
import copy
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("mask", Path(__file__).with_name("check_glibc_pthread_sigmask.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def sample(emulated=False):
    # Independent raw kernel and whole-call byte streams. The high-bit loss
    # simulates the observed conflict. This fixture must never qualify it.
    limit = 60 if emulated else 64
    probe = b"".join(struct.pack("<Q", 1 << (n-1) if n <= limit and n not in (9, 19) else 0)
                     for n in (9, 10, 12, 14, 19, *range(31, 65)))
    records = bytearray()
    for i, (initial, how, new, flags, guard) in enumerate(struct.iter_unpack("<5Q", m.grid())):
        called = bool(flags & 1)
        errno = 22 if called and how > 2 else 0
        after = initial
        allowed = sum(1 << n for n in range(limit) if n + 1 not in (9, 19, 32, 33))
        if called and not errno:
            after = (initial | new, initial & ~new, new)[how] & allowed
        records.extend(struct.pack("<6Q", i, initial, after, errno, guard, guard))
        values = [(guard ^ i ^ (j * 72623859790382856)) % (2**64) for j in range(1, 17)]
        output = [v ^ (2**64-1) for v in values]
        if flags & 2 and not errno:
            output[0] = initial
        records.extend(struct.pack("<32Q", new, *values[1:], *output))
    return probe, bytes(records)


class Mask(unittest.TestCase):
    def test_complete_grid(self):
        rows = list(struct.iter_unpack("<5Q", m.grid()))
        self.assertEqual(len(rows), 1204)
        self.assertEqual({r[1] for r in rows}, {0, 1, 2, 3, 2**31 - 1, 2**64 - 2**31, 2**64 - 1})
        self.assertEqual({r[3] for r in rows}, {0, 1, 2, 3})
        self.assertEqual(len({r[4] for r in rows}), 4)
        self.assertTrue({1 << n for n in range(31, 64)} <= {r[2] for r in rows})
        raw, records = sample()
        self.assertEqual(records, m.expected())
        for arch in m.COMPAT:
            self.assertFalse(m.boundary_conflict(m.compare(raw, records, arch), arch))

    def test_preserve_direct_and_wrapper_conflicts(self):
        raw, records = sample(True)
        result = m.compare(raw, records, "aarch64")
        self.assertEqual([r["signal"] for r in result["raw_syscall_differences"]], [61, 62, 63, 64])
        self.assertEqual(len(result["pthread_sigmask_differences"]), 64)
        self.assertTrue(m.boundary_conflict(result, "aarch64"))
        self.assertRaises(ValueError, m.boundary_conflict, result, "x86_64")
        normal_raw, normal_records = sample()
        for probe, calls in ((normal_raw, records), (raw, normal_records)):
            self.assertRaises(ValueError, m.boundary_conflict, m.compare(probe, calls, "riscv64"), "riscv64")

    def test_invalid_kernel_or_record_bytes(self):
        raw, records = sample()
        for probe, data in ((raw[:-1], records), (raw, records+b'!'), (raw + raw, records), (raw, records[:-1])):
            self.assertRaises(ValueError, m.compare, probe, data, "x86_64")
        # Record index, before/after observations, errno, both guards, input
        # and output buffers including their tail bytes all remain visible.
        for pos in (0, 8, 16, 24, 32, 40, 48, 175, 176, 303, len(records)-1):
            changed = bytearray(records)
            changed[pos] ^= 1
            result = m.compare(raw, changed, "aarch64")
            self.assertEqual(len(result["pthread_sigmask_differences"]), 1)
            self.assertRaises(ValueError, m.boundary_conflict, result, "aarch64")

    def matrix(self, directory):
        lanes = {}
        for key, (_, arch, machine) in m.p.linux.ROUTES.items():
            raw, records = sample(arch != "x86_64")
            runs = []
            for mode, data in ((1, raw), (0, records)):
                path = directory / f"{arch}-{mode}"
                path.write_bytes(data)
                runs.append(dict(mode=mode, status=0, stderr_hex="", output=m.pin(path)))
            images = {}
            for label, (producer, linker, relaxation) in m.hold.matrix(arch).items():
                images[label] = dict(producer=producer, linker=linker, relaxation=relaxation,
                                     runs=copy.deepcopy(runs), comparison=m.compare(raw, records, arch))
            lanes[key] = dict(arch=arch, machine=machine, images=images)
        return lanes

    def test_complete_matrix_and_retained_differences(self):
        with tempfile.TemporaryDirectory() as tmp:
            lanes = self.matrix(Path(tmp))
            pairs = m.compare_all(lanes)
            self.assertEqual([(r["raw_syscall_equal"], r["pthread_sigmask_equal"]) for r in pairs],
                             [(False, False), (False, False), (True, True)])
            for lane in lanes.values():
                self.assertTrue(lane["same_target_bytes_match"])
                self.assertEqual(lane["status"], "MATCHED" if lane["arch"] == "x86_64" else "PROFILE_CONFLICT")
            key, lane = next(iter(lanes.items()))
            for altered in ({**lanes, "new-target": lane}, {k: v for k, v in lanes.items() if k != key}):
                self.assertRaises(ValueError, m.compare_all, altered)
            lane["images"].pop("owned-lld-no-relax")
            self.assertRaises(ValueError, m.assess_lane, lane)

    def test_disagreeing_producer_or_stale_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            lane = self.matrix(Path(tmp))["x86_64-sysv"]
            row = lane["images"]["owned-lld-no-relax"]
            run = row["runs"][1]
            path = Path(tmp) / "changed"
            data = bytearray(m.expected())
            data[23] ^= 1
            path.write_bytes(data)
            for key, value in (("status", 97), ("status", False), ("stderr_hex", "01"),
                               ("mode", 1), ("output", m.pin(path))):
                with patch.dict(run, {key: value}):
                    self.assertRaises(ValueError, m.assess_lane, lane)
            for key, value in (("producer", "gcc"), ("comparison", {}), ("runs", [run])):
                with patch.dict(row, {key: value}):
                    self.assertRaises(ValueError, m.assess_lane, lane)

    def test_wrong_probe_and_output_refused(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            root = Path(tmp)
            wrong = root / "source.json"
            wrong.write_text(json.dumps(dict(schema=m.hold.PROFILE)))
            args = SimpleNamespace(pthread_sigmask=wrong, tools=wrong, output=root / "out")
            with patch.object(m.hold, "observe_guarded") as observe:
                self.assertEqual(m.run(args), 1)
                report = json.loads((args.output / "traces.json").read_text())
                self.assertEqual((report["status"], report["commands"], report["lanes"]), ("FAILED", [], {}))
                self.assertFalse(report["runtime_accepted"])
                self.assertTrue(report["failures"])
                self.assertEqual(m.run(args), 2)
                args.output = root / "link"
                args.output.symlink_to(root / "missing")
                self.assertEqual(m.run(args), 2)
                self.assertFalse((root / "missing").exists())
                observe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
