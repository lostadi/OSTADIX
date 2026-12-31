"""Exercise the comparison oracle with synthetic data and no native tools."""
import importlib.util
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location("spelling", Path(__file__).with_name("check_gcc_spelling.py"))
spelling = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(spelling)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


class SpellingTests(unittest.TestCase):
    arm = b"[sp, -32]!\n[x3, 16]\nlsl 5\n" + b"[x5, 8]\n" * 13
    rv = b"sext.w\ta0,a0\n" * 3

    def test_separate_and_combined_objects_and_all_mutants(self):
        def arm(data):
            return data.replace(b"#", b"")

        def rv(data):
            return data.replace(b"addiw\ta0,a0,0", b"sext.w\ta0,a0")

        for key, stream, assemble, count in (("aarch64-aapcs64", self.arm, arm, 16),
                                              ("riscv64-lp64d", self.rv, rv, 3)):
            row = spelling.controls(key, stream, stream, assemble, require)
            self.assertEqual(len(row["matched"]), count)
            self.assertEqual(len(row["different"]), 3)
            self.assertEqual(len({site["start"] for site in row["different"]}), 3)
            for site in row["matched"]:
                self.assertEqual(site["object"], row["object"])
                self.assertEqual(stream[site["start"]:site["end"]].decode(), site["spelling"])
            self.assertTrue(all(site["object"] != row["object"] for site in row["different"]))

    def test_missing_extra_and_uncovered_spellings(self):
        for key, stream in (("aarch64-aapcs64", self.arm.replace(b"lsl 5", b"")),
                            ("riscv64-lp64d", self.rv * 2),
                            ("other", self.rv)):
            with self.assertRaisesRegex(ValueError, "unexpected"):
                spelling.controls(key, stream, stream, lambda _: stream, require)

    def test_requires_each_equivalence_and_a_sensitive_negative(self):
        for test, reason in ((lambda _: b"", "unchanged GCC stream"),
                             (bytes, "single alias"),
                             (lambda raw: raw if raw.count(b"addiw") == 3 else self.rv, "combined aliases"),
                             (lambda _: self.rv, "wrong instruction")):
            with self.assertRaisesRegex(ValueError, reason):
                spelling.controls("riscv64-lp64d", self.rv, self.rv, test, require)


if __name__ == "__main__":
    unittest.main()
