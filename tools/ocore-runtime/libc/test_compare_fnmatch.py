"""Standalone controls for the two-locale musl diagnostic."""

from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_fnmatch as probe
import fnmatch_cases as corpus
import fnmatch_providers as providers


class FnmatchCases(unittest.TestCase):
    def setUp(self):
        self.rows = [row[:3] for row in corpus.ANCHORS]
        self.expected = b"".join(struct.pack("<4i", *left, *right) for _, _, _, left, right in corpus.ANCHORS)

    def test_wire_format(self):
        rows = list(corpus.cases())
        self.assertEqual(len(rows), 26686)
        self.assertEqual(probe.digest(corpus.payload(rows)), probe.read(probe.PINS)["corpus"])
        self.assertEqual({f for _, _, f in rows}, set(range(32)))
        self.assertEqual({s[0] for p, s, f in rows if p == b"?" and len(s) == 1 and f == 0}, set(range(256)))
        for change in ((b"x" * 513, b"", 0), (b"", b"x" * 513, 0), (b"", b"", 32)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                corpus.encode(change)

    def test_wrong_locale_even_when_both_threads_return_valid_results(self):
        duplicated = b"".join(struct.pack("<4i", *left, *left) for _, _, _, left, _ in corpus.ANCHORS)
        corpus.compare(self.rows, self.expected)
        with self.assertRaisesRegex(ValueError, "anchor"):
            corpus.compare(self.rows, duplicated)
        probe.check_wrong_locale(self.rows, duplicated, self.expected)
        with self.assertRaises(ValueError):
            probe.check_wrong_locale(self.rows, self.expected, self.expected)

    def test_changed_generated_result_or_errno_and_truncation(self):
        rows = [*self.rows, (b"abc?", b"abc!", 0)]
        good = self.expected + struct.pack("<4i", *corpus.YES, *corpus.YES)
        for c, u in ((corpus.NO, corpus.YES), (corpus.YES, corpus.INVALID), (corpus.YES, (0, 84))):
            actual = self.expected + struct.pack("<4i", *c, *u)
            with self.subTest(c=c, u=u), self.assertRaisesRegex(ValueError, "mismatch"):
                corpus.compare(rows, actual, good)
        for data in (b"", good[:-1], good + b"x", self.expected):
            with self.assertRaises(ValueError):
                corpus.compare(rows, data)

    def test_eilseq_on_well_formed_strings_keeps_original_errno(self):
        pattern = "?[é-ö]".encode()
        rows = [*self.rows, (pattern, b".a", 0), (pattern, b".a\0\xff", 0)]
        original = self.expected + struct.pack("<4i", 1, corpus.KEEP, 1, corpus.EILSEQ) * 2
        counts = corpus.compare(rows, original)
        self.assertEqual(counts["UTF8_EILSEQ"], 5)
        self.assertEqual(counts["UTF8_EILSEQ_well_formed_inputs"], 2)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            corpus.compare(rows, original[:-4] + struct.pack("<i", corpus.KEEP), original)

    def test_provider_map(self):
        unit = Path("test input/owned.o")
        archive = Path("test input/providers.a")
        correct = [f"fnmatch {unit}", *(f"{s} {archive}({m})" for s, m in probe.MEMBERS.items())]

        def verify(lines):
            return probe.check_map("\n".join(lines), unit, archive)

        self.assertEqual(verify(correct), dict(fnmatch=unit.name, **probe.MEMBERS))
        for bad in (
            correct[:-1],
            [*correct, correct[0]],
            [f"fnmatch {archive}(fnmatch.lo)", *correct[1:]],
            [correct[0], f"iswctype {archive}(other.lo)", *correct[2:]],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify(bad)

    def test_foreign_elf_never_runs_natively(self):
        with tempfile.TemporaryDirectory() as tmp:
            guest = Path(tmp) / "guest"
            for arch in ("aarch64", "riscv64"):
                guest.write_bytes(b"\x7fELF\2\1\1" + bytes(9) + struct.pack("<HH", 2, probe.MACHINE[arch]))
                probe.elf(guest, arch, 2)
                with self.assertRaisesRegex(ValueError, "wrong ELF type or target"):
                    probe.observe(None, "x86_64", None, guest, None, None, None)


class ProviderTests(unittest.TestCase):
    def test_every_dependency_has_one_reachable_owner(self):
        def graph():
            return {
                providers.ROOT: {"symbols": {"fnmatch": "T", "mbtowc": "U"}},
                "mbtowc.lo": {"symbols": {"mbtowc": "T", "__fsmu8": "U"}},
                "internal.lo": {"symbols": {"__fsmu8": "R"}},
            }

        units = graph()
        providers.resolve(units)
        self.assertEqual(units["mbtowc.lo"]["imports"], {"__fsmu8": "internal.lo"})
        for symbols in ({}, {"other": "R"}, {"mbtowc": "T"}):
            units = graph()
            units["internal.lo"]["symbols"] = symbols
            with self.subTest(symbols=symbols), self.assertRaises(ValueError):
                providers.resolve(units)
        with self.assertRaisesRegex(ValueError, "unreachable"):
            providers.resolve({**graph(), "extra.lo": {"symbols": {"extra": "T"}}})

    def test_hidden_symbols_cannot_fall_back_to_archive(self):
        graph = {"internal.lo": {"symbols": {"__fsmu8": "R"}}, "memcpy.lo": {"symbols": {"memcpy": "T"}}}
        roots = {"internal.lo": Path("new unit.o")}
        text = (
            "20 20 cc 16   new unit.o:(.rodata)\n20 20 cc 1     __fsmu8\n"
            "f0 f0 32 4   old.a(memcpy.lo):(.text)\nf0 f0 0 1     memcpy\n"
        )

        def verify(value):
            providers.check_map(value, graph, roots, Path("old.a"))

        verify(text)
        for bad in (
            text.replace("new unit.o", "old.a(internal.lo)"),
            text.replace("__fsmu8", "other"),
            text + text,
            text.replace("old.a(memcpy.lo)", "new unit.o"),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify(bad)


if __name__ == "__main__":
    unittest.main()
