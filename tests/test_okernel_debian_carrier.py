"""Controls for the Debian 13 X12 carrier builder that need no network."""
import importlib.util
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("okernel_debian_carrier", ROOT / "scripts/build_okernel_debian_carrier.py")
carrier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(carrier)


def build_deb(directory: pathlib.Path, name: str, files: dict, links: dict | None = None) -> dict:
    tree = directory / ("tree-" + name)
    (tree / "DEBIAN").mkdir(parents=True)
    (tree / "DEBIAN/control").write_text(
        f"Package: {name}\nVersion: 1\nArchitecture: amd64\nMaintainer: test <t@example.invalid>\nDescription: t\n")
    for path, raw in files.items():
        target = tree / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    for path, link in (links or {}).items():
        target = tree / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(link)
    for path in [tree, *tree.rglob("*")]:
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() else 0o644)
    output = directory / (name + ".deb")
    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(output)],
                   check=True, capture_output=True)
    return {"package": name, "path": str(output), "file": output.name}


class MergedPathControls(unittest.TestCase):
    def test_legacy_top_directories_map_into_usr(self):
        self.assertEqual(str(carrier.merged_path("./bin/kmod")), "usr/bin/kmod")
        self.assertEqual(str(carrier.merged_path("./lib/modules/x/a.ko.xz")), "usr/lib/modules/x/a.ko.xz")
        self.assertEqual(str(carrier.merged_path("./lib64/ld-linux-x86-64.so.2")), "usr/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(str(carrier.merged_path("./usr/bin/bash")), "usr/bin/bash")

    def test_root_entry_is_skipped(self):
        self.assertIsNone(carrier.merged_path("./"))

    def test_escaping_members_are_refused(self):
        for name in ("../etc/passwd", "./usr/../../x", "/etc/shadow"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "escapes the root"):
                carrier.merged_path(name)


@unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb is required")
class UnpackControls(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.work = pathlib.Path(self.directory.name)
        self.root = self.work / "root"
        for directory in ("usr/bin", "usr/sbin", "usr/lib", "usr/lib64"):
            (self.root / directory).mkdir(parents=True)
        for name, link in carrier.MERGED.items():
            (self.root / name).symlink_to(link)

    def tearDown(self):
        self.directory.cleanup()

    def test_files_and_symlinks_land_in_the_merged_usr_tree(self):
        package = build_deb(self.work, "one", {"bin/tool": b"tool\n", "usr/share/doc/one/copyright": b"c\n"},
                            {"sbin/alias": "/bin/tool"})
        owners = {}
        carrier.unpack(package, self.root, owners)
        self.assertEqual((self.root / "usr/bin/tool").read_bytes(), b"tool\n")
        self.assertTrue((self.root / "usr/sbin/alias").is_symlink())
        self.assertEqual(os.readlink(self.root / "usr/sbin/alias"), "/bin/tool")
        self.assertTrue((self.root / "bin").is_symlink(), "merged top-level link must survive unpacking")
        self.assertEqual(owners["usr/bin/tool"], "one")

    def test_base_files_merged_usr_links_are_accepted(self):
        package = build_deb(self.work, "base-files", {"etc/os-release": b"ID=debian\n"},
                            {"bin": "usr/bin", "lib": "usr/lib", "sbin": "usr/sbin", "lib64": "usr/lib64"})
        carrier.unpack(package, self.root, {})
        for name, link in carrier.MERGED.items():
            self.assertEqual(os.readlink(self.root / name), link)

    def test_identical_shared_file_is_accepted(self):
        owners = {}
        carrier.unpack(build_deb(self.work, "one", {"usr/share/x": b"same\n"}), self.root, owners)
        carrier.unpack(build_deb(self.work, "two", {"usr/share/x": b"same\n"}), self.root, owners)
        self.assertEqual((self.root / "usr/share/x").read_bytes(), b"same\n")

    def test_installs_through_an_in_root_directory_alias(self):
        (self.root / "usr/share/actual").mkdir(parents=True)
        (self.root / "usr/share/alias").symlink_to("actual")
        package = build_deb(self.work, "alias-user", {"usr/share/alias/value": b"ok"})
        carrier.unpack(package, self.root, {})
        self.assertEqual((self.root / "usr/share/actual/value").read_bytes(), b"ok")

    def test_member_path_requires_a_directory_inside_the_root(self):
        (self.root / "alias").symlink_to(self.work)
        for create_parents in (True, False):
            with self.subTest(create_parents=create_parents), self.assertRaisesRegex(ValueError, "staging root"):
                carrier.member_path(self.root, pathlib.PurePosixPath("alias/value"), create_parents)

    def test_conflicting_file_from_another_package_is_refused(self):
        owners = {}
        carrier.unpack(build_deb(self.work, "one", {"usr/bin/x": b"first\n"}), self.root, owners)
        with self.assertRaisesRegex(ValueError, "two replaces usr/bin/x owned by one"):
            carrier.unpack(build_deb(self.work, "two", {"bin/x": b"second\n"}), self.root, owners)
        self.assertEqual((self.root / "usr/bin/x").read_bytes(), b"first\n")

    def test_symlink_replacing_a_file_is_refused(self):
        owners = {}
        carrier.unpack(build_deb(self.work, "one", {"usr/bin/x": b"first\n"}), self.root, owners)
        with self.assertRaisesRegex(ValueError, "replaces usr/bin/x"):
            carrier.unpack(build_deb(self.work, "two", {}, {"usr/bin/x": "elsewhere"}), self.root, owners)


@unittest.skipUnless(shutil.which("gpg") and os.environ.get("OKERNEL_DEBIAN_KEYRING"),
                     "set OKERNEL_DEBIAN_KEYRING to a Debian 13 archive keyring")
class KeyringControls(unittest.TestCase):
    def test_pinned_keyring_matches_exactly(self):
        keyring = pathlib.Path(os.environ["OKERNEL_DEBIAN_KEYRING"])
        self.assertEqual(carrier.keyring_fingerprints(keyring), carrier.KEY_FINGERPRINTS)

    def test_partial_keyring_does_not_match(self):
        keyring = pathlib.Path(os.environ["OKERNEL_DEBIAN_KEYRING"])
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, GNUPGHOME=home)
            subprocess.run(["gpg", "--batch", "--quiet", "--import", str(keyring)], env=env, check=True, capture_output=True)
            one = sorted(carrier.KEY_FINGERPRINTS)[0]
            exported = subprocess.run(["gpg", "--batch", "--export", one], env=env, check=True, capture_output=True).stdout
        partial = pathlib.Path(home + ".pgp")
        try:
            partial.write_bytes(exported)
            found = carrier.keyring_fingerprints(partial)
            self.assertEqual(found, {one})
            self.assertNotEqual(found, carrier.KEY_FINGERPRINTS)
        finally:
            partial.unlink()


if __name__ == "__main__":
    unittest.main()
