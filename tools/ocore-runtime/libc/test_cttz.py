"""Exercise the trailing-zero comparison corpus and refusal boundaries offline."""

from copy import deepcopy
from pathlib import Path
import re
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "reimport"))
import cttz as test
import cttz_cases as cases


def inputs():
    return {key: {"original": key + ".lo", "owned": key + ".o"} for key in test.SOURCES}


class TrailingZeros(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="musl cttz ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.run = test.catgets.Run(SimpleNamespace(output=self.root, llvm_bin=Path("tools")))

    def test_oracle_from_inputs(self):
        expected = test.read(test.LOCK)["workload"]
        self.assertEqual(cases.fixtures(self.root), expected)
        raw = (self.root / "inputs.inc").read_text()

        def data(name):
            body = raw.split(f" {name}[]={{", 1)[1].split("}", 1)[0]
            return [int(token, 16) for token in re.findall("0x[0-9a-f]+", body)]

        words, lengths, sizes = map(data, ("words", "lengths", "sizes"))
        self.assertTrue(set(range(65536)).issubset(words))
        self.assertTrue({1 << n for n in range(64)}.issubset(words))
        self.assertEqual((len(words), len(lengths) * 2, len(sizes)), (69958, 98, 66))
        # Independent from the generator's sequential bit scan, sort and realloc loops.
        raw = (self.root / "expected.bin").read_bytes()
        offset = 0
        masked = 0
        for x in words:
            a = x & 0xFFFFFFFF
            low32, low64 = (a & -a).bit_length(), (x & -x).bit_length()
            masked += int(not a) + int(not x)
            row = struct.unpack_from("<8Q", raw, offset)
            self.assertEqual(
                row,
                (
                    x,
                    low32,
                    low64,
                    low64,
                    (low32 or 33) - 1,
                    (low64 or 65) - 1,
                    low32 - 1 if a else 2**64 - 1,
                    low64 - 1 if x else 2**64 - 1,
                ),
            )
            offset += 64
        self.assertEqual(masked, expected["true_zero_refinements"])
        from collections import Counter

        for i, n in enumerate(lengths):
            before = Counter(words[i * 81 : i * 81 + n])
            for direction in (-1, 1):
                after = struct.unpack_from("<" + str(n) + "Q", raw, offset)
                self.assertEqual(Counter(after), before)
                self.assertTrue(all(direction * (x - y) <= 0 for x, y in zip(after, after[1:])))
                offset += n * 8
        self.assertEqual(len(raw) - offset, expected["preserved_bytes"])
        for step, (old, new) in enumerate(zip(sizes, sizes[1:])):
            count = min(old, new)
            self.assertEqual(
                raw[offset : offset + count], bytes((97 * i + 59 * step) % 256 for i in range(count))
            )
            offset += count
        self.assertEqual(len(raw), offset)

    def test_exact_replacements_with_no_fallback(self):
        for isa, symbols in test.SITES.items():
            files = inputs()
            actual = test.inputs(files, isa, True)
            self.assertEqual({key for key, f in actual.items() if f.endswith(".o")}, set(symbols))
            self.assertTrue(all(f.endswith(".lo") for f in test.inputs(files, isa, False).values()))
            for key in symbols:
                withdrawn = deepcopy(files)
                del withdrawn[key]["owned"]
                with self.assertRaises(KeyError):
                    test.inputs(withdrawn, isa, True)

    def test_missing_duplicate_or_unchecked_row(self):
        for isa, symbols in test.SITES.items():
            rows = [
                dict(source=path, status="VERIFIED", preservation={"status": "MATCH"})
                if name in symbols
                else dict(source=path, status="IMPORT_REFUSED")
                for name, path in test.SOURCES.items()
            ]
            self.assertEqual(set(test.selected(rows, isa)), set(test.SOURCES))
            for i, row in enumerate(rows):
                with self.assertRaises(ValueError):
                    test.selected(rows[:i] + rows[i + 1 :], isa)
                with self.assertRaises(ValueError):
                    test.selected([*rows, row], isa)
                for change in (
                    dict(status="FAILED"),
                    dict(status="VERIFIED", preservation={"status": "REFUSED"}),
                ):
                    with self.assertRaises(ValueError):
                        test.selected(rows[:i] + [{**row, **change}] + rows[i + 1 :], isa)

    def test_site_identity(self):
        want = [("llvm.cttz.i32", "1")]
        for name, flag in [*want, ("llvm.cttz.i64", "1"), ("llvm.cttz.i32", "0")]:
            site = {"source": dict(name=name, args=[{}, dict(bits=flag)])}
            proof = {"mappings": dict(intrinsic_sites=[site])}
            if (name, flag) == want[0]:
                test.site_check(proof, want)
                proof["mappings"]["intrinsic_sites"].append(site)
            with self.assertRaises(ValueError):
                test.site_check(proof, want)

    def test_symbol_owner_alias_and_cardinality(self):
        expected = {"qsort_r": "sort.o", "__qsort_r": "sort.o", "memcpy": "providers.a(memcpy.lo)"}
        mapping = """0 0 0 1 sort.o:(.text)
10 10 0 1 __qsort_r
10 10 0 1 qsort_r
0 0 0 1 providers.a(memcpy.lo):(.text)
20 20 0 1 memcpy
"""
        test.bindings(mapping, expected)
        for changed in (
            mapping.replace("sort.o", "raw.lo"),
            mapping.replace("10 10 0 1 qsort_r", "11 11 0 1 qsort_r"),
            mapping.replace("memcpy.lo", "missing.lo"),
            mapping + mapping,
            mapping.replace("20 20 0 1 memcpy", ""),
        ):
            with self.assertRaises(ValueError):
                test.bindings(changed, expected)

    def test_extra_observer_input(self):
        def compile_stub(tag, argv):
            (self.root / "candidate.d").write_text(
                "probe: "
                + (
                    " ".join(
                        str(self.root / s).replace(" ", "\\ ")
                        for s in (test.PROBE.name, "inputs.inc", "extra.h")
                    )
                )
            )

        with (
            patch.object(self.run, "command", side_effect=compile_stub),
            self.assertRaisesRegex(ValueError, "wrong probe"),
        ):
            test.compile_probe(self.run, self.root, "x86_64", [], True, {})

    def test_terminal_recheck_and_stale_audit(self):
        path = self.root / "audit.json"
        path.write_bytes(b"{}")
        self.run.args.audit = path
        self.run.args.audit_sha256 = "0" * 64
        with self.assertRaisesRegex(ValueError, "changed"):
            test.catgets.verified_replay(self.run)
        self.run.hold(path)
        path.write_bytes(b"[]")
        with patch.object(self.run, "source"), self.assertRaisesRegex(ValueError, "changed"):
            self.run.finish()
        self.assertFalse((self.root / "local-pins.json").exists())

    def test_wrong_isa_and_rv64_abi_refused(self):
        path = self.root / "obj"
        raw = bytearray(64)
        raw[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", raw, 16, 1, 243)
        path.write_bytes(raw)
        with self.assertRaises(ValueError):
            test.verify_elf(path, "riscv64", 1)
        struct.pack_into("<I", raw, 48, 4)
        path.write_bytes(raw)
        test.verify_elf(path, "riscv64", 1)
        with self.assertRaises(ValueError):
            test.verify_elf(path, "aarch64", 1)


if __name__ == "__main__":
    unittest.main()
