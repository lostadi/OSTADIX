"""Check the catalog lookup consumer via catalog bytes, without launching target code."""

import itertools
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "reimport"))
import catgets as probe
import catgets_cases as cases


def decode_catalog(buf):
    """Read the on-disk table by its recorded offsets, separately from the fixture generator."""
    magic, sets, size, messages, strings = struct.unpack_from(">5I", buf)
    if (magic, size, messages) != (0xFF88FF89, len(buf) - 20, sets * 12):
        raise ValueError("catalog header")
    lookup = {}
    for key, count, start in struct.iter_unpack(">3I", buf[20 : 20 + messages]):
        base = 20 + messages + start * 12
        if not max(lookup, default=0) < key <= 255 or not count or base + count * 12 > 20 + strings:
            raise ValueError("set table")
        table = lookup[key] = {}
        for ident, n, off in struct.iter_unpack(">3I", buf[base : base + count * 12]):
            address = 20 + strings + off
            value = buf[address : address + n]
            if (
                not max(table, default=0) < ident <= 32767
                or len(value) != n
                or value.count(b"\0") != 1
                or value[-1]
            ):
                raise ValueError("message table")
            table[ident] = (address, value)
    return lookup


def observations(payload, catalogs):
    # Generate every query independently of the order in cases.suites.
    ids = (
        1,
        2,
        3,
        7,
        8,
        15,
        16,
        31,
        63,
        127,
        128,
        254,
        255,
        256,
        257,
        511,
        512,
        1023,
        1024,
        2047,
        2048,
        4095,
        4096,
        8191,
        16384,
        32766,
        32767,
    )
    pos = 0
    for query in itertools.product(range(3), range(1, 256), ids, [0, 1]):
        file, key, ident, trial = query
        row = struct.unpack_from("<7I", payload, pos)
        message = catalogs[file].get(key, {}).get(ident)
        off, text = message or (0, b"fallback\0")
        err = [0, 7][trial] if message else 42
        if row != (*query, err, off, len(text) - 1) or payload[pos + 28 : pos + 28 + len(text)] != text:
            raise ValueError(f"wrong lookup {query}")
        pos += 28 + len(text)
    if pos != len(payload):
        raise ValueError("trailing bytes")


class CatalogComparison(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="musl catgets ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.runlog = probe.Run(SimpleNamespace(output=self.root))

    def test_fixture_order_errno_content_and_return_offset(self):
        data, paths, counts = cases.fixtures(self.root)
        self.assertEqual(counts, probe.read(probe.PINS)["observations"])
        decoded = [decode_catalog(p.read_bytes()) for p in paths]
        observations(data, decoded)
        self.assertEqual(sum(len(table) for catalog in decoded for table in catalog.values()), 663)
        self.assertEqual(decoded[0][1][1][1], b"fallback\0")
        self.assertEqual(decoded[1][1][1][1], b"\0")
        self.assertEqual(len(decoded[1][254][32766][1]), 2048)
        self.assertEqual(decoded[1][255][32767][1], "こんにちは 🌐\0".encode())
        for idx in (0, 4, 8, 12, 16, 20, 24, 28, 36, -1):
            copy = bytearray(data)
            copy[idx] ^= 1
            with self.subTest(idx=idx), self.assertRaises(ValueError):
                observations(copy, decoded)

    def test_malformed_catalog_not_offered_to_guests(self):
        for spec in (
            {0: {1: b"x"}},
            {256: {1: b"y"}},
            {1: {}},
            {1: {32768: b"a"}},
            {1: {2: b"embedded\0NUL"}},
            {1: {1: b"x" * 2048}},
        ):
            with self.assertRaises(ValueError):
                cases.encode(spec)

    def test_mapped_owner_and_errno_alias(self):
        supplied = {
            "_start": "lib/crt1.o",
            "main": "probe.o",
            "catgets": "ours.o",
            "bsearch": "search.o",
            **{key: f"lib.a({name})" for key, name in probe.PROVIDERS.items()},
        }
        lines = "".join(f"10 10 1 1 {owner}:(.text)\n10 10 1 1 {key}\n" for key, owner in supplied.items())
        args = (Path("lib.a"), Path("."), Path("probe.o"), Path("ours.o"), Path("search.o"))
        probe.ownership(lines, *args)
        for altered in (
            lines.replace("ours.o", "fallback.o"),
            lines.replace("search.o", "fallback.o"),
            lines.replace("10 10 1 1 ___errno_location", "11 11 1 1 ___errno_location"),
            lines.replace("__init_tp", "missing"),
            lines + "10 10 1 1 catgets\n",
        ):
            with self.assertRaises(ValueError):
                probe.ownership(altered, *args)

    def test_foreign_archive_or_extra_header(self):
        path = self.root / "why"
        path.write_text("reference\textracted\tsymbol\nmain.o\tother.a(thing.lo)\tthing\n")
        with self.assertRaisesRegex(ValueError, "foreign provider"):
            probe.dependencies(path, Path("lib.a"))
        extra = self.root / "extra.h"
        extra.touch()
        path.write_text(f"probe: '{probe.PROBE}' '{extra}'\n")
        with self.assertRaises(ValueError):
            probe.headers(path, self.root / "include")

    def test_terminal_receipts_pin_each_command_field(self):
        for i, suffix in enumerate((".argv.json", ".stdout", ".stderr", ".status.json")):
            log = probe.Run(SimpleNamespace(output=self.root))
            key = self.root / f"run-{i}"
            with patch.object(
                probe.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"record", b"")
            ):
                log.command(key, ["observer"])
            key.with_suffix(suffix).write_bytes(b"changed")
            with patch.object(log, "source"), self.assertRaisesRegex(ValueError, "changed"):
                log.finish()

    def test_timeout_retains_failure_evidence(self):
        timeout = subprocess.TimeoutExpired(["tool"], 1, output=b"partial")
        with patch.object(probe.subprocess, "run", side_effect=timeout), self.assertRaises(ValueError):
            self.runlog.command(self.root / "trial", ["tool"])
        receipt = probe.read(self.root / "trial.status.json")
        self.assertTrue(receipt["timed_out"])
        self.assertIsNone(receipt["exit_code"])
        self.assertEqual((self.root / "trial.stdout").read_bytes(), b"partial")

    def test_wrong_audit_and_preexisting_output_fail_early(self):
        audit = self.root / "audit.json"
        audit.write_text("{}")
        self.runlog.args.audit = audit
        self.runlog.args.audit_sha256 = "f" * 64
        with self.assertRaisesRegex(ValueError, "changed"):
            probe.verified_replay(self.runlog)
        with patch.object(probe.subprocess, "run") as child, self.assertRaises(FileExistsError):
            probe.compare(self.runlog.args)
        child.assert_not_called()
        self.assertEqual(audit.read_bytes(), b"{}")
