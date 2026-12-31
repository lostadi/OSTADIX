"""Synthetic checks of GCC driver, cc1 and assembler evidence. No tool execution."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import shlex
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("probe_gcc_pipe", Path(__file__).with_name("probe_gcc_pipe.py"))
pipe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pipe)


class GccPipeTests(unittest.TestCase):
    target = "x86_64-sysv"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.dest = root / "out"
        self.dest.mkdir()
        mirror, mount = root / "original", root / "mount"
        mirror.mkdir()

        def file(path):
            path.write_bytes(path.name.encode())
            return pipe.pin(path)

        driver, self.cc1, self.assembler = [root / n for n in ("gcc", "cc1", "as")]
        self.argv = [str(driver), "--sysroot=/test", "-c", "-pipe", "-o", str(mount / "object"), "unit.c"]
        sandbox = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                   "--bind", str(mirror), str(mount), "--unshare-net", "--chdir", str(root), "--"]
        self.held = dict(argv=self.argv, mirror=str(mirror), mount=str(mount), source=file(root / "unit.c"),
                         object=file(mirror / "object"), dependencies=file(mirror / "unit.d"),
                         producer=file(driver), frontend=file(self.cc1), assembler=file(self.assembler),
                         private_build=pipe.tree(mirror), sandbox=sandbox, environment={"LC_ALL": "C"})
        self.debug_path = "-fdebug-prefix-map=" + str(root.parent) + "=."
        self.pipeline = [[str(self.cc1), "-g", self.debug_path, "unit.c", "-o", "-"],
                         [str(self.assembler), "--64", "-o", str(mount / "object")]]
        self.plan = ("Target: x86_64-linux-gnu\n " + shlex.join(self.pipeline[0])
                     + " |\n " + shlex.join(self.pipeline[1]) + "\n").encode()
        sha = pipe.plan_sha256(self.held, self.pipeline)
        self.enterContext(patch.dict(pipe.PIPELINE, {self.target: sha}))
        self.result = {"commands": []}
        self.cc1out = [b".text\n", b".text\n"]

    def run_tool(self, argv, *, cwd, env, input, stdout, stderr):
        self.assertEqual(argv[9], str(cwd / "build"))
        self.assertEqual(env, self.held["environment"])
        cmd = argv[15:]
        if cmd == self.argv + ["-###"]:
            stderr.write(self.plan)
        elif cmd == self.pipeline[0]:
            stdout.write(self.cc1out.pop(0))
            (cwd / "build/unit.d").write_bytes(b"unit.d")
        elif cmd == self.pipeline[1]:
            self.assertEqual(input, b".text\n")
            (cwd / "build/object").write_bytes(b"object")
        else:
            self.assertEqual(cmd, self.argv)
            (cwd / "build/object").write_bytes(b"object")
            (cwd / "build/unit.d").write_bytes(b"unit.d")
        return SimpleNamespace(returncode=0)

    def capture(self):
        with patch.object(pipe.subprocess, "run", side_effect=self.run_tool):
            pipe.capture(self.result, self.dest, self.held, self.target)

    def check(self, row):
        pipe.recheck(row, self.dest, self.held, self.target)

    def test_pipe_unchanged_driver_then_inspection_then_exact_stdin(self):
        self.capture()
        self.check(self.result)
        rows = self.result["commands"]
        self.assertEqual([r["argv"][15:] for r in rows], [self.argv, self.argv + ["-###"]] + self.pipeline * 2)
        for i in (3, 5):
            self.assertEqual(rows[i]["stdin"], rows[i - 1]["stdout"])

    def test_changed_driver_plan_rejected_before_cc1(self):
        for key, change in ((b"Target: x86_64", b"Target: aarch64"), (b" |", b" ;"),
                            (b" -g ", b" -O0 "), (b" --64 ", b" --32 "),
                            (b" -o - ", b" -o file "), (b"/mount/object", b"/mount/other"),
                            (b" -g ", b" -g @file "), (b" -g ", b" -g {build} ")):
            bad = self.plan.replace(key, change)
            self.assertNotEqual(bad, self.plan)
            with self.subTest(key=key, change=change), self.assertRaises(ValueError):
                pipe.select(self.held, self.target, bad)
        bad = self.plan.replace(self.debug_path.encode(), b'-fdebug-prefix-map={sour""ce}=.')
        with self.assertRaisesRegex(ValueError, "reserved path marker"):
            pipe.select(self.held, self.target, bad)
        self.plan += b" third-step\n"
        with self.assertRaises(ValueError):
            self.capture()
        self.assertEqual(len(self.result["commands"]), 2)

    def test_tool_replaced_after_plan_selection(self):
        self.assembler.write_bytes(b"other assembler")
        with self.assertRaisesRegex(ValueError, "assembler"):
            self.capture()
        self.assertEqual(len(self.result["commands"]), 2)

    def test_stale_build_outputs_cannot_mask_omission(self):
        build = pipe.materialize(self.held, self.dest / "capture")
        self.assertFalse((build / "object").exists())
        self.assertFalse((build / "unit.d").exists())
        with self.assertRaises(FileNotFoundError):
            pipe.match(self.held, build)

    def test_changed_cc1_repeat_stops_before_second_assembler(self):
        self.cc1out[1] += b"nop\n"
        with self.assertRaisesRegex(ValueError, "cc1 output changed"):
            self.capture()
        self.assertEqual(len(self.result["commands"]), 5)

    def test_crossed_output_dependency_or_build_tree(self):
        self.capture()
        build = self.dest / "capture/build"
        for name in ("object", "unit.d", "extra"):
            with self.subTest(name=name):
                path = build / name
                path.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    self.check(self.result)
                if name == "extra":
                    path.unlink()
                else:
                    path.write_bytes(name.encode())

    def test_missing_or_crossed_command_and_assembler_input(self):
        self.capture()
        for change in (lambda rows: rows.pop(), lambda rows: rows[1].update(status=False),
                       lambda rows: rows[3].update(stdin=rows[4]["stdout"]),
                       lambda rows: rows[2]["argv"].append("-fno-inline"),
                       lambda rows: rows[0].update(environment={})):
            row = deepcopy(self.result)
            change(row["commands"])
            with self.assertRaises(ValueError):
                self.check(row)

    def test_changed_cc1_bytes_not_hidden_by_unchanged_object(self):
        self.capture()
        Path(self.result["capture"]["assembly"]["path"]).write_bytes(b".data\n")
        with self.assertRaises(ValueError):
            self.check(self.result)

    def test_child_failure_retains_status_and_diagnostics(self):
        def rejected(argv, **kwargs):
            kwargs["stderr"].write(b"failed\n")
            return SimpleNamespace(returncode=1)

        with patch.object(pipe.subprocess, "run", side_effect=rejected), self.assertRaises(ValueError):
            pipe.capture(self.result, self.dest, self.held, self.target)
        row, = self.result["commands"]
        self.assertEqual(row["status"], 1)
        self.assertEqual(pipe.checked(row["stderr"]).read_bytes(), b"failed\n")


if __name__ == "__main__":
    unittest.main()
