"""Offline controls for configured assembly capture. No target binaries run."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("assembly", Path(__file__).with_name("probe_glibc_jump_asm.py"))
asm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(asm)


class AssemblyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.roots = tuple(self.base / p for p in ("source", "build", "usr/lib/gcc", "usr"))

    @staticmethod
    def write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return asm.pin(path)

    def test_all_original_entries_and_no_admission(self):
        out = dict(manifest=asm.pin(asm.MANIFEST), packages=asm.pin(asm.jump.MANIFEST))
        targets, packages = asm.selections(out)
        self.assertEqual(set(packages), {"host", "cross"})
        self.assertEqual(sum(map(len, targets.values())), 9)
        for key, rows in targets.items():
            arch = asm.p.linux.ROUTES[key][1]
            self.assertEqual(set(rows), set(asm.ENTRIES[arch]))
            for name, row in rows.items():
                self.assertEqual(row["source"], str(asm.location(arch, name)[1]))
                for field in ("action", "assembly_markers", "inputs", "macros", "object", "pipeline"):
                    self.assertRegex(row[field + "_sha256"], "^[0-9a-f]{64}$")
        self.assertTrue(asm.GATES and all(value is False for value in asm.GATES.values()))
        with mock.patch.dict(asm.p.linux.ROUTES, {"added": ("new", "new", 0)}):
            with self.assertRaisesRegex(ValueError, "incomplete assembly"):
                asm.selections(out)

    def test_generated_constants_and_entry_order(self):
        source, build = self.roots[:2]
        mirror = self.base / "configured"
        for arch, expected in (("x86_64", ["constants", "jumps"]),
                               ("aarch64", ["constants", "za", "jumps"]), ("riscv64", ["jumps"])):
            steps = dict(asm.make_steps(self.roots, arch, mirror))
            self.assertEqual(list(steps), expected)
            for argv in steps.values():
                self.assertEqual(argv[:4], ["/usr/bin/bwrap", "--ro-bind", "/", "/"])
                self.assertIn("--unshare-net", argv)
                self.assertEqual(argv[argv.index("--bind") + 1:argv.index("--bind") + 3], [mirror, build])
            if "constants" in steps:
                self.assertEqual(steps["constants"][-3:], [source / "csu", "objdir=" + str(build),
                                                         build / (asm.CONSTANTS[arch] + ".h")])
            if "za" in steps:
                self.assertEqual(steps["za"][-1], build / "misc/__arm_za_disable.os")
            self.assertIn(build / "setjmp/__longjmp.os", steps["jumps"])
            self.assertNotIn(build / "setjmp/longjmp.os", steps["jumps"])

    def test_root_substitution_only_in_absolute_markers(self):
        def sample(roots):
            markers = "".join(f'# {i} "{p}/foo//bar" 1 3\n' for i, p in enumerate(roots))
            return (markers + '# 17 "../foo" 2\n# 0 "<built-in>"\n.text\n').encode()

        alternate = tuple(Path("/another/prefix") / tag for tag in ("src", "obj", "sdk", "usr"))
        original = sample(self.roots)
        expected = asm.marker_digest(original, self.roots)
        self.assertNotEqual(original, sample(alternate))
        self.assertEqual(expected, asm.marker_digest(sample(alternate), alternate))
        for old, new in ((b"foo//", b"foo/"), (b"1 3", b"1 4"), (b"0 ", b"8 "), (b".text", b".data"),
                         (str(self.roots[0]).encode(), b"$source"), (b"../foo", b"../bar")):
            self.assertNotEqual(expected, asm.marker_digest(original.replace(old, new), self.roots))
        self.assertNotEqual(asm.marker_digest(original + str(self.roots[0]).encode(), self.roots),
                            asm.marker_digest(sample(alternate) + str(alternate[0]).encode(), alternate))
        for changed in (original + b"\0", b'# 1 "/unknown/file"\n', f'# 1 "{self.roots[0]}2/file"\n'.encode()):
            with self.assertRaises(ValueError):
                asm.marker_digest(changed, self.roots)

    def test_original_action_reassembly_and_coherent_source_changes(self):
        base, mirror = self.base, self.base / "configured"
        source, build = self.roots[:2]
        rel, src = asm.location("x86_64", "setjmp")
        target = build / rel
        tools = {key: self.write(base / key, key.encode()) for key in ("producer", "frontend", "assembler")}
        self.write(source / src, b"original")
        self.write(mirror / rel, b"original object")
        self.write(mirror / "tcb-offsets.h", b"generated")
        dep = rel.with_suffix(".os.dt")
        header = build / "tcb-offsets.h"
        data = f"{target}: ../{src} {header}\n{header}:\n".encode()
        self.write(mirror / dep, data)
        argv = [tools["producer"]["path"], "-c", "-DPIC", "-DSHARED", "-DASSEMBLER", "-pipe",
                "../" + str(src), "-o", str(target), "-MD", "-MP", "-MF", str(target) + ".dt", "-MT", str(target)]

        def action():
            return asm.driver_action("x86_64", "setjmp", self.roots, mirror, argv, tools)

        row = action()
        self.assertEqual(row["inputs"][1], asm.pin(mirror / "tcb-offsets.h"))
        self.write(mirror / dep, data.replace(b"tcb-offsets", b"other"))
        self.write(mirror / "other.h", b"generated")
        with self.assertRaisesRegex(ValueError, "missing generated thread"):
            action()
        self.write(mirror / dep, data)
        plan = f' {base}/frontend -E -lang-asm -o - |\n {base}/assembler --noexecstack -o {target}\n'
        for old, new in ((" |", ""), (" -E", " -S"), ("frontend", "producer"), ("--noexecstack", ""),
                         ("setjmp.os", "wrong.os"), ("-lang-asm", "-lang-c"), (" |", " |\n extra")):
            with self.assertRaises(ValueError):
                asm.pipeline(plan.replace(old, new), tools, target)
        cpp, assembler = asm.pipeline(plan, tools, target)
        self.assertEqual(cpp[-2:], ["-o", "-"])
        folder = base / "assembly"
        row.update(driver=self.write(base / "setjmp-pipeline.stderr", plan.encode()),
                   cc1_argv=cpp, assembler_argv=assembler, pipeline_sha256=asm.vector_digest(cpp, assembler, self.roots),
                   macros=self.write(folder / "setjmp.macros", b"macros"), elf={},
                   elf_report=self.write(folder / "setjmp.elf", b"report"))
        self.write(base / "replay" / dep, data)

        def set_source(data):
            row["preprocessed"] = self.write(folder / "setjmp.s", data)
            row["driver_preprocessed"] = self.write(base / "setjmp-driver.stdout", data)

        def verify():
            asm.check_unit(row, selected, 62, self.roots, base, "x86_64", "setjmp", tools)

        set_source(b".text\n")
        selected = asm.projection(row, self.roots)
        row["reproduced_object"] = self.write(base / "replay" / rel, b"original object")
        with mock.patch.object(asm, "inspect_elf", return_value={}):
            verify()
        set_source(b".text\nextra\n")
        with self.assertRaisesRegex(ValueError, "profile changed"):
            verify()
        set_source(b".text\n")
        row["reproduced_object"] = self.write(base / "replay" / rel, b"different object")
        with self.assertRaisesRegex(ValueError, "reassembly differs"):
            verify()

    def test_definitions_aliases_relocations_and_cfi(self):
        elf = mock.Mock()
        elf.index = {".note.GNU-stack": 0, ".text": 1, ".eh_frame": 2, ".rela.text": 3, ".rela.eh_frame": 4}
        elf.sections = [(0, 1, 0)]
        elf.symbols = [("", 0, 0, 0, 0, 0), ("entry", 18, 0, 1, 0, 4), ("alias", 34, 0, 1, 0, 4),
                       ("callee", 16, 0, 0, 0, 0)]
        elf.data.return_value = bytes(4)
        records = {".rela.text": [(0, 3 << 32 | 1, -4)], ".rela.eh_frame": [(0, 1 << 32 | 2, 0)]}
        elf.relocations.side_effect = records.__getitem__
        frame = " FDE cie=00000000 pc=00000000..00000004"
        report = "x86 feature: IBT, SHSTK\n" + frame
        with mock.patch.object(asm.jump, "cross_elf", return_value=mock.Mock(return_value=elf)), \
                mock.patch.object(asm.jump, "cross_text", return_value=(1, b"\xf3\x0f\x1e\xfa")):
            result = asm.inspect_elf(b"", 62, report)
            self.assertEqual(result["fde_ranges"], [[0, 4]])
            self.assertEqual(result["definitions"]["alias"]["binding"], "WEAK")
            self.assertEqual(result["undefined"], ["callee"])
            for bad in (frame, report + frame, report[:-1] + "5"):
                with self.assertRaises(ValueError):
                    asm.inspect_elf(b"", 62, bad)
            for changed in ([], [(0, 4 << 32, 0)], [(4, 3 << 32, 0)]):
                with mock.patch.dict(records, {".rela.text": changed}):
                    with self.assertRaises(ValueError):
                        asm.inspect_elf(b"", 62, report)

    def test_recheck_rejects_upgraded_or_failed_receipts(self):
        report = self.base / "jump-asm.json"
        receipt = dict(schema=asm.SCHEMA, status="BLOCKED", failures=[], scope=asm.SCOPE, **asm.GATES)
        for changed in (dict(schema="other"), dict(status="OK"), dict(failures=["omitted action"]),
                        dict(scope="qualified"), *(dict([(key, True)]) for key in asm.GATES)):
            report.write_text(json.dumps(dict(receipt, **changed)))
            with mock.patch.object(asm, "held_inputs", side_effect=AssertionError("invalid receipt")):
                with self.assertRaisesRegex(ValueError, "unexpected"):
                    asm.recheck(report)

    def test_package_copies_require_original_bytes_and_order(self):
        directory = self.base / "packages"
        package = dict(extractor=self.write(self.base / "extractor", b"extract"), archives=[])
        files = []
        for name in ("selected.dsc", "original.tar"):
            pair = [self.write(root / name, name.encode()) for root in (self.base / "source", directory)]
            item = dict(file=name, bytes=pair[0]["bytes"], sha256=pair[0]["sha256"])
            if name.endswith(".dsc"):
                package["dsc"] = item
            else:
                package["archives"].append(item)
            files.extend(pair)
        asm.check_packages(files, package, directory)
        for bad in (files[:-1], files[2:] + files[:2], list(reversed(files)), [files[0]] * 4,
                    [item for pair in files[1::2] for item in (pair, pair)]):
            with self.assertRaises(ValueError):
                asm.check_packages(bad, package, directory)
        alias = directory / "original.tar"
        alias.unlink()
        alias.hardlink_to(Path(files[-2]["path"]))
        with self.assertRaises(ValueError):
            asm.check_packages(files, package, directory)
        alias.unlink()
        files[-1] = self.write(directory / "original.tar", b"changed")
        with self.assertRaises(ValueError):
            asm.check_packages(files, package, directory)

    def test_unused_output_is_required(self):
        link = self.base / "unused"
        target = self.base / "missing"
        link.symlink_to(target)
        for path in (link, self.base):
            argv = ["probe", "--provider", "p", "--tools", "t", "--host-archives", "h", "--cross-archives", "c",
                    "--output", str(path)]
            stderr = io.StringIO()
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
                asm.main()
            self.assertIn("unused writable --output", stderr.getvalue())
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
