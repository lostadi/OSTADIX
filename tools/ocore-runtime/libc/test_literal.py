"""Independent literal-store corpus checks, evidence and refusal boundaries."""

from copy import deepcopy
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / "reimport"))
import literal as test


class LiteralTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="musl literal ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_all_guards_and_links(self):
        pins = test.read(test.LOCK)
        workload = test.literal_cases.fixtures(self.root)
        self.assertEqual(workload, pins["workload"])
        fds = [int(s[:-1]) for s in (self.root / "fds.inc").read_text().strip().split(",")]
        self.assertEqual(len(set(fds)), 195)
        self.assertTrue({0, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF}.issubset(fds))
        for n in range(10):
            self.assertTrue({10**n + i for i in (-1, 0, 1)}.issubset(fds))
        raw = (self.root / "expected.bin").read_bytes()
        cursor = 0
        for i, fd in enumerate(fds):
            for offset in range(32):
                self.assertEqual(struct.unpack_from("<II", raw, cursor), (fd, offset))
                observed = raw[cursor + 8 : cursor + 72]
                path = b"/proc/self/fd/%d\0" % fd
                self.assertEqual(observed[offset : offset + len(path)], path)
                for j in range(64):
                    if j < offset or j >= offset + len(path):
                        self.assertEqual(observed[j], 129 + (7 * i + 13 * offset + 23 * j) % 127)
                cursor += 72
        self.assertEqual(workload["path_records"], cursor // 72)
        for layout in range(2):
            for n in range(8):
                for k in range(n or 1):
                    for phase in range(3 if n else 2):
                        row = struct.unpack_from("<20I", raw, cursor)
                        self.assertEqual(row[:4], (layout, n, k, phase))
                        edges = row[4:]

                        def links(index):
                            return edges[index * 2 : index * 2 + 2]

                        # Derive each node's two links locally, independently of the
                        # corpus generator's ordered list insertion and removal.
                        for j in range(7):
                            if j >= n:
                                self.assertEqual(links(j), (j, j))
                                continue
                            nxt, prev = (j + 1 if j + 1 < n else 8), (j - 1 if j else 8)
                            if phase == 0:
                                if j == k:
                                    nxt = 7
                                if j == k + 1:
                                    prev = 7
                            elif phase == 2:
                                if j == k - 1:
                                    nxt = k + 1 if k + 1 < n else 8
                                if j == k + 1:
                                    prev = k - 1 if k else 8
                            self.assertEqual(links(j), (nxt, prev))
                        self.assertEqual(links(7), (k + 1 if k + 1 < n else 8, k if n else 8))
                        cursor += 80
        self.assertEqual(cursor, 463040)
        self.assertEqual(cursor, len(raw))

    def test_changed_text_guard_link_or_extent(self):
        test.literal_cases.fixtures(self.root)
        data = (self.root / "expected.bin").read_bytes()
        test.compare_bytes(data, data)
        for i in (8, 71, -4, -1):
            altered = bytearray(data)
            altered[i] ^= 1
            with self.assertRaises(ValueError):
                test.compare_bytes(altered, data)
        for observed in (data[:-1], data + b"\0", b""):
            with self.assertRaises(ValueError):
                test.compare_bytes(observed, data)

    def test_missing_duplicate_and_unverified(self):
        rows = [
            dict(source=path, status="VERIFIED", preservation={"status": "MATCH"})
            for path in test.SOURCES.values()
        ]
        self.assertEqual(set(test.selected(rows)), set(test.SOURCES))
        for i, row in enumerate(rows):
            others = rows[:i] + rows[i + 1 :]
            for invalid in (
                others,
                rows + [row],
                others + [{**row, "status": "IMPORT_REFUSED"}],
                others + [{**row, "preservation": {"status": "MISSING"}}],
            ):
                with self.assertRaises(ValueError):
                    test.selected(invalid)

    def test_site_identity_including_scalar_lanes(self):
        site = {
            "block": 1,
            "result_id": None,
            "result_type": {"kind": "void"},
            "operation": {
                "op": "store",
                "alignment": 8,
                "volatile": False,
                "pointer": {"kind": "value", "id": 0},
                "value": {
                    "kind": "aggregate_zero",
                    "type": {
                        "kind": "vector",
                        "element": {"kind": "pointer", "address_space": 0},
                        "len": 2,
                    },
                },
            },
        }
        proof = {"mappings": {"strict_vector_literal_stores": {"insque": [site]}}}
        self.assertEqual(test.site_check(proof, "aarch64", "insque"), 1)
        scalar = {"mappings": {}}
        for isa in ("x86_64", "riscv64"):
            self.assertEqual(test.site_check(scalar, isa, "insque"), 0)
            with self.assertRaises(ValueError):
                test.site_check(proof, isa, "insque")
        for isa, name in [
            ("aarch64", "insque"),
            ("x86_64", "procfdname"),
            ("aarch64", "procfdname"),
        ]:
            with self.assertRaises(ValueError):
                test.site_check(scalar, isa, name)
        for change in [
            dict(alignment=1),
            dict(volatile=0),
            dict(pointer={"kind": "value", "id": 1}),
            dict(value={"kind": "poison"}),
        ]:
            altered = deepcopy(proof)
            altered["mappings"]["strict_vector_literal_stores"]["insque"][0]["operation"].update(
                change
            )
            with self.assertRaises(ValueError):
                test.site_check(altered, "aarch64", "insque")

    def test_missing_object_or_wrong_owner(self):
        files = {name: {"owned": name + ".o", "original": name + ".lo"} for name in test.SOURCES}
        owned = test.inputs(files, "owned")
        self.assertEqual(set(owned.values()), {"procfdname.o", "insque.o"})
        for name in test.SOURCES:
            omitted = deepcopy(files)
            del omitted[name]["owned"]
            with self.assertRaises(KeyError):
                test.inputs(omitted, "owned")
        mapping = self.root / "map"
        mapping.write_text("0 0 0 1 insque.o:(.text)\n0 0 0 1 insque\n0 0 0 1 remque\n")
        test.wmem.owners(mapping, {"insque": "insque.o", "remque": "insque.o"})
        with self.assertRaises(ValueError):
            test.wmem.owners(mapping, {"insque": "insque.o", "remque": "insque.lo"})

    def test_added_backend_is_unmet(self):
        names = test.target_coverage()
        self.assertEqual(set(names), {isa + "-unknown-none" for isa in test.MACHINE})
        synthetic = self.root / "added.rs"
        source = test.native.TARGET_CATALOG.read_text()
        synthetic.write_text(
            source.replace(
                "define_targets! {",
                """define_targets! {
    Added { id:"added", architecture:"added", name:"added-unknown-none",
            triple:"added-unknown-none-elf", aliases:[] },""",
                1,
            )
        )
        with self.assertRaisesRegex(RuntimeError, "missing=.*added-unknown-none"):
            test.target_coverage(synthetic)

    def test_stale_holder(self):
        run = test.catgets.Run(SimpleNamespace(output=self.root))
        path = self.root / "unit"
        path.write_bytes(b"before")
        run.hold(path)
        path.write_bytes(b"after")
        with self.assertRaises(ValueError):
            run.hold(path)


if __name__ == "__main__":
    unittest.main()
