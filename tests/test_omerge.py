"""Unit tests for tools/omerge/omerge.py's pure parsing and policy helpers."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("omerge", ROOT / "tools/omerge/omerge.py")
omerge = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(omerge)

CC1 = ('/usr/libexec/gcc/x86_64-pc-linux-gnu/16/cc1 -E -quiet - "-march=broadwell" "-mmmx" '
       '"-mno-sse4a" "-mavx2" "--param" "l1-cache-size=32" "--param" "l2-cache-size=15360" '
       '"-mtune=broadwell" "-mtls-dialect=gnu2" "-dumpbase" "-"')


class ParseCc1Flags(unittest.TestCase):
    def test_keeps_march_mtune_features_and_param_pairs(self):
        self.assertEqual(omerge.parse_cc1_flags(CC1), [
            "-march=broadwell", "-mmmx", "-mno-sse4a", "-mavx2", "--param", "l1-cache-size=32",
            "--param", "l2-cache-size=15360", "-mtune=broadwell"])

    def test_rejects_unresolved_native(self):
        with self.assertRaises(SystemExit):
            omerge.parse_cc1_flags('cc1 "-march=native" "-mavx2"')

    def test_rejects_missing_march(self):
        with self.assertRaises(SystemExit):
            omerge.parse_cc1_flags('cc1 "-mavx2" "-mtune=generic"')


class ParseCpuid2Cpuflags(unittest.TestCase):
    def test_package_use_line(self):
        self.assertEqual(omerge.parse_cpuid2cpuflags("*/* CPU_FLAGS_X86: aes avx sse2\n"), "aes avx sse2")

    def test_legacy_form(self):
        self.assertEqual(omerge.parse_cpuid2cpuflags("CPU_FLAGS_X86: mmx sse"), "mmx sse")

    def test_failure_and_empty(self):
        for text in ("", "*/* CPU_FLAGS_X86:"):
            with self.assertRaises(SystemExit):
                omerge.parse_cpuid2cpuflags(text)


class Pins(unittest.TestCase):
    def test_signing_keys_are_full_fingerprints(self):
        for key in (omerge.RELEASE_KEY, omerge.SNAPSHOT_KEY):
            self.assertRegex(key, r"^[0-9A-F]{40}$")

    def test_unprivileged_conf_sources_machine_profile(self):
        self.assertIn("source /etc/portage/omerge-machine.conf", omerge.UNPRIVILEGED_CONF)
        self.assertIn('PORTAGE_USERNAME="root"', omerge.UNPRIVILEGED_CONF)


class Overlay(unittest.TestCase):
    overlay = ROOT / "tools/omerge/overlay"

    def test_layout_inherits_gentoo_rather_than_copying(self):
        layout = (self.overlay / "metadata/layout.conf").read_text()
        self.assertIn("masters = gentoo", layout)
        self.assertEqual((self.overlay / "profiles/repo_name").read_text().strip(), "ostadix")
        self.assertEqual(sorted(p.name for p in (self.overlay / "eclass").iterdir()),
                         ["compartment.eclass", "ocore.eclass"])

    def test_only_ostadix_category(self):
        categories = sorted(p.name for p in self.overlay.iterdir()
                            if p.is_dir() and p.name not in ("eclass", "metadata", "profiles"))
        self.assertEqual(categories, ["dev-ostadix"])
        for ebuild in self.overlay.glob("dev-ostadix/*/*.ebuild"):
            self.assertIn("LGPL-2.1", ebuild.read_text())

    def test_omerge_mounts_this_overlay(self):
        self.assertEqual(omerge.OVERLAY, self.overlay.resolve())
        self.assertEqual(omerge.OVERLAY_MOUNT, "/var/db/repos/ostadix")


if __name__ == "__main__":
    unittest.main()
