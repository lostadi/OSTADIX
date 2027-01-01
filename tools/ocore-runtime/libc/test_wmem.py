"""Validate wide-word movement cases, independent expected state, and rejection paths."""

from hashlib import sha256
from itertools import product
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "reimport"))
import wmem
import wmem_cases as cases


class WideMovement(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="word movement ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_distances_and_legal_alignment(self):
        rows = list(cases.corpus())
        self.assertEqual(len(rows), 4188)
        self.assertEqual(len(set(rows)), len(rows))
        for mode, d, s, n in rows:
            self.assertTrue(0 <= min(d, s) and max(d, s) + n <= 2048)
            self.assertTrue(mode == 1 or abs(d - s) >= n)
        for operation in (0, 1):
            for count in (0, 1, 4, 7, 8, 9, 15, 16, 17, 511, 512):
                align = {(s % 4, d % 4) for opcode, d, s, n in rows if opcode == operation and n == count}
                self.assertEqual(align, set(product(range(4), repeat=2)))
        for count in (31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 1024, 1025):
            for distance in (1, 7, 8, 9):
                self.assertIn((1, 0, distance, count), rows)
                self.assertIn((1, distance, 0, count), rows)
        self.assertIn((1, 0, 0, 2048), rows)
        self.assertIn((0, 1024, 0, 1024), rows)

    def test_oracle_uses_pre_call_state(self):
        expected = wmem.read(wmem.LOCK)["workload"]
        packed = struct.Struct("<2048I")
        seed_states = [packed.unpack(cases.initial(i)) for i in range(64)]
        for state in seed_states:
            self.assertEqual(len(set(state)), 2048, "a disjoint copy could leave words unchanged")
        digest = sha256()
        for idx, row in enumerate(cases.corpus()):
            op, d, s, n = row
            start = seed_states[idx % 64]
            # Independently simulate the correct traversal direction.
            words = list(start)
            offsets = range(n - 1, -1, -1) if s < d else range(n)
            for j in offsets:
                words[d + j] = words[s + j]
            digest.update(struct.pack("<6I", idx, op, d, s, n, 4 * d))
            digest.update(packed.pack(*words))
        self.assertEqual(digest.hexdigest(), expected["expected_sha256"])

    def test_malformed_copy_or_move_rejected(self):
        for row in (
            (0, 0, 0, 1),
            (0, 1, 0, 2),
            (0, 0, 1, 2),
            (1, 0, 2048, 0),
            (1, 0, 2047, 2),
            (1, -1, 0, 1),
            (1, 0, 1, -1),
            (True, 0, 1, 1),
            (2, 0, 1, 1),
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                cases.validate(*row)
        with self.assertRaises(ValueError):
            cases.oracle((1, 0, 1, 8), 0, b"")

    def test_wrong_pointer_copy_direction_or_outside_write_is_observable(self):
        start = cases.initial(0)
        sample = cases.oracle((1, 1, 0, 9), 0, start)
        expected = self.root / "expected"
        actual = self.root / "actual"
        expected.write_bytes(sample)
        # Incorrect left-to-right handling of this rightward overlap propagates word zero.
        wrong = bytearray(sample)
        wrong[28:64] = start[:4] * 9
        actual.write_bytes(wrong)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            wmem.same_bytes(expected, actual)
        for offset in (20, 24, 28, len(sample) - 1):
            wrong = bytearray(sample)
            wrong[offset] ^= 1
            actual.write_bytes(wrong)
            with self.assertRaisesRegex(ValueError, "mismatch"):
                wmem.same_bytes(expected, actual)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            wmem.same_bytes(expected, expected)

    def test_require_both_verified_modules(self):
        pair = [
            dict(source=f"src/string/{name}.c", status="VERIFIED", preservation=dict(status="MATCH"))
            for name in wmem.NAMES
        ]
        self.assertEqual(tuple(wmem.verified_pair(pair)), wmem.NAMES)
        for bad in (pair[:1], pair + pair, [pair[0], dict(pair[1], preservation={})]):
            with self.assertRaises(ValueError):
                wmem.verified_pair(bad)
        with self.assertRaisesRegex(ValueError, "wmemcpy.*wmemmove"):
            wmem.verified_pair([dict(r, status="IMPORT_REFUSED") for r in pair])

    def test_wrong_link_owner_or_duplicate(self):
        path = self.root / "map"
        rows = "0 0 1 1 one.o:(.text)\n0 0 1 1 wmemcpy\n4 4 2 2 two.o:(.text)\n4 4 2 2 wmemmove\n"
        objects = {"wmemcpy": "one.o", "wmemmove": "two.o"}
        path.write_text(rows)
        wmem.owners(path, objects)
        for value in (rows + rows, rows.replace("one.o", "two.o"), rows.replace("wmemmove", "absent")):
            path.write_text(value)
            with self.assertRaises(ValueError):
                wmem.owners(path, objects)

    def test_bad_pin_recheck_and_existing_output(self):
        audit = self.root / "checked.json"
        audit.write_bytes(b"{}")
        args = SimpleNamespace(output=self.root, audit=audit, audit_sha256="0" * 64, llvm_bin=self.root)
        session = wmem.Comparison(args)
        with self.assertRaisesRegex(ValueError, "wrong digest"):
            wmem.input_check(session)
        session.bind(audit)
        audit.write_bytes(b"[]")
        with self.assertRaisesRegex(ValueError, "changed terminal"):
            session.terminal_checks()
        with patch.object(wmem.wcscmp, "command") as launch, self.assertRaises(FileExistsError):
            wmem.compare(args)
        launch.assert_not_called()
