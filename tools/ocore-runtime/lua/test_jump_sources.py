"""Offline controls for jump_sources.py. No archive downloads or compiler required."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("jump_sources", Path(__file__).with_name("jump_sources.py"))
js = importlib.util.module_from_spec(spec)
spec.loader.exec_module(js)


class Sources(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.trees = [self.root / "source", self.root / "stage2"]
        for tree in self.trees:
            (tree / "setjmp").mkdir(parents=True)
            (tree / "setjmp/longjmp.c").write_bytes(b"one\ntwo\n")
        self.symbols = {"_longjmp": "setjmp/longjmp.c"}
        self.raw = "_longjmp W 20010 30\n"
        self.site = {"StartAddress": "0x20010", "FileName": "./setjmp/../setjmp/longjmp.c", "Line": 2}
        self.rows = [{"Address": "0x20010", "Symbol": [self.site]}]

    def mapped(self):
        return js.debug_map(self.symbols, self.raw, json.dumps(self.rows), *self.trees)["_longjmp"]

    def test_release_signer(self):
        status = "[GNUPG:] VALIDSIG " + js.UBUNTU + " 2024-04-25 ...\n"
        js.verified_signer(status, js.UBUNTU)
        for bad in ("", status.replace(js.UBUNTU, js.UPSTREAM), status * 2):
            with self.subTest(status=bad), self.assertRaises(ValueError):
                js.verified_signer(bad, js.UBUNTU)

    def test_archive_selection(self):
        source = b"Package: glibc\nVersion: 2.39-0ubuntu8\n"
        self.assertEqual(js.package_record(source, "glibc", js.GLIBC), source)
        for bad in (b"", source.replace(b"ubuntu8", b"ubuntu9"), source + b"\n" + source):
            with self.subTest(index=bad), self.assertRaises(ValueError):
                js.package_record(bad, "glibc", js.GLIBC)

    def test_duplicate_checksums(self):
        line = "a" * 64 + " 2048 source.xz\n"
        self.assertEqual(js.hashes(line), {"source.xz": ("a" * 64, 2048)})
        with self.assertRaises(ValueError):
            js.hashes(line * 2)

    def test_cached_inputs(self):
        out, cache = self.root / "output", self.root / "cache"
        out.mkdir()
        cache.mkdir()
        (cache / "index").write_bytes(b"one")
        (cache / "escape").symlink_to(self.trees[0] / "setjmp/longjmp.c")
        sel = js.Selection(out, cache, {"inputs": {}})
        sha = js.pin(cache / "index")["sha256"]
        self.assertEqual(sel.get("index", "index", sha, 3).read_bytes(), b"one")
        for path, digest, size in (("index", sha, 4), ("index", "f" * 64, 3), ("../index", sha, 3),
                                   ("escape", sha, 3)):
            with self.subTest(path=path, size=size), self.assertRaises(ValueError):
                sel.get(path, "index", digest, size)

    def test_dwarf_pair(self):
        entry = self.mapped()
        self.assertEqual((entry["address"], entry["size"]), (0x20010, 0x30))
        self.assertEqual(entry["package_source"]["sha256"], entry["stage2_source"]["sha256"])
        self.assertNotEqual(entry["package_source"]["path"], entry["stage2_source"]["path"])

    def test_wrong_debug_entries(self):
        for raw in ("", self.raw * 2, self.raw.replace("W", "U"), self.raw.replace("20010", "20011")):
            self.raw = raw
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.mapped()

    def test_wrong_debug_location(self):
        for key, wrong in (("StartAddress", "0x20"), ("FileName", "other.c"),
                           ("Line", 3), ("Line", 0), ("Line", True)):
            original = self.site[key]
            self.site[key] = wrong
            with self.subTest(site=self.site), self.assertRaises(ValueError):
                self.mapped()
            self.site[key] = original
        self.rows *= 2
        with self.assertRaises(ValueError):
            self.mapped()

    def test_changed_stage2_content(self):
        path = self.trees[1] / "setjmp/longjmp.c"
        expected = js.pin(path)
        path.write_bytes(b"one\ntoo\n")
        with self.assertRaises(ValueError):
            self.mapped()
        with self.assertRaises(ValueError):
            js.checked(expected)
        with self.assertRaises(ValueError):
            js.same_bytes(js.pin(self.trees[0] / "setjmp/longjmp.c"), path)

    def test_symlinked_stage2(self):
        path = self.trees[1] / "setjmp/longjmp.c"
        path.unlink()
        path.symlink_to(self.trees[0] / "setjmp/longjmp.c")
        with self.assertRaises(ValueError):
            self.mapped()

    def test_hosted_inventory(self):
        def save(filename, obj):
            path = self.root / filename
            path.write_text(json.dumps(obj))
            return js.pin(path)

        tools = save("tools", {"tools": {}})
        report = save("report", {"toolchain": tools, "tools_before": {}})
        comparison = save("comparison", {"status": "HOSTED_MATCH", "report": report})
        inventory = {"schema": "ostadix.lua-hosted-jump-providers/v1", "status": "HOSTED_OBSERVED",
                     "failures": [], "lanes": dict(js.TARGETS, **{"x86_64-sysv": {}}), "tools": {},
                     "comparison": comparison, "report": report, "toolchain": tools,
                     "source_provider_ownership_complete": False, "provider_qualified": False,
                     "provider_closure": False, "dependency_closure_complete": False, "artifact_complete": False,
                     "runtime_complete": False, "runtime_accepted": False, "native_execution_qualified": False,
                     "all_isa_identity_qualified": False}
        js.select_input(inventory)
        for key, wrong in (("lanes", js.TARGETS), ("runtime_accepted", True), ("failures", ["error"]),
                           ("tools", {"different": True}), ("provider_qualified", 0)):
            with self.subTest(field=key), self.assertRaises(ValueError):
                js.select_input({**inventory, key: wrong})
        (self.root / "comparison").write_text("{}")
        with self.assertRaises(ValueError):
            js.select_input(inventory)


if __name__ == "__main__":
    unittest.main()
