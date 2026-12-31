"""Offline controls for the isolated glibc archive member reconstruction."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("rebuild_atexit", Path(__file__).with_name("rebuild_atexit.py"))
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class Rebuild(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def test_capture_and_backend_set(self):
        targets = {k: dict(target=v[1] + "-unknown-none") for k, v in probe.linux.ROUTES.items()}
        items = [dict(id=k, requested_target=t["target"]) for k, t in targets.items()]
        report = dict(schema="ocore-original-runtime-acceptance-result-v1", name="complete-original-chibicc",
                      stage="complete", tools_stable=True, isa_inputs_stable=True, tools_before={}, tools_after={},
                      profile=probe.pin(probe.check.OBJECT_ROUTING.with_name("chibicc.profile.json")),
                      isa_inputs_before={}, isa_inputs_after={}, targets=items, toolchain={})
        report["isa_inputs_before"][str(probe.check.OBJECT_ROUTING)] = {}
        report["isa_inputs_after"] = deepcopy(report["isa_inputs_before"])
        with (patch.object(probe.src, "read", return_value=dict(tools={})),
              patch.object(probe.linux, "check_catalog", return_value=targets),
              patch.object(probe.check, "routing_checker", return_value=None)):
            self.assertEqual(probe.inputs(report)[1], targets)
            for change in [dict(stage="running"), dict(isa_inputs_stable=1), dict(tools_after={"nm": 1}),
                           dict(targets=items[:-1]), dict(targets=items + [items[0]])]:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    probe.inputs(dict(report, **change))
            with patch.dict(probe.linux.ROUTES, extra=("extra", "extra", 1)), self.assertRaises(ValueError):
                probe.inputs(report)

    def test_exact_member_and_trigger(self):
        archive, digest = probe.PINS["x86_64"]
        extracted = "libc_nonshared.a(atexit.oS)"
        program = dict(name="chibicc", output={}, linker="link", archive_trace={},
                       archives=[dict(original=dict(sha256=archive), provider_indices=[2])],
                       selections=[dict(provider_index=2, symbol="atexit", member=dict(member=probe.NAME, sha256=digest),
                                        archive="libc_nonshared.a", extracted=extracted, reference="main.o")],
                       inspected={extracted: dict(object=dict(sha256=digest), defined=["atexit"],
                                                 undefined=["__cxa_atexit", "__dso_handle"])})
        self.assertEqual(probe.selected("x86_64", program)["selection"], program["selections"][0])
        for change in [dict(provider_index=1), dict(symbol="exit"), dict(reference="parse.o"),
                       dict(archive="other.a"), dict(member=dict(member=probe.NAME, sha256="0" * 64))]:
            copy = deepcopy(program)
            copy["selections"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.selected("x86_64", copy)
        with self.assertRaises(ValueError):
            probe.selected("aarch64", program)
        with self.assertRaises(ValueError):
            probe.selected("x86_64", dict(program, selections=program["selections"] * 2))
        program["inspected"][extracted]["undefined"].pop()
        with self.assertRaises(ValueError):
            probe.selected("x86_64", program)

    def test_nonshared_action(self):
        source, build = self.root / "source", self.root / "build"
        for path in (source, build):
            (path / "stdlib").mkdir(parents=True)
        (source / "stdlib/atexit.c").write_bytes(b"source")
        (source / "stdlib/header.h").write_bytes(b"header")
        obj = build / "stdlib" / probe.NAME
        obj.write_bytes(b"object")
        dep = Path(str(obj) + ".dt")
        dep.write_text(f"{obj}: atexit.c header.h\nheader.h:\n")
        log = ("gcc atexit.c -c -DPIC -fPIC -DLIBC_NONSHARED=1 -DMODULE_NAME=libc "
               f"-o {obj} -MD -MP -MF {dep} -MT {obj}\n")

        def check(text):
            return probe.action(source, build, build / "sdk", build / "sysroot", text, ["gcc"])

        self.assertEqual(check(log)["includes"], [probe.pin(source / "stdlib/header.h")])
        for text in (log * 2, log.replace("-DPIC ", ""), log.replace("-c ", "-c -DSHARED "),
                     log.replace("-DLIBC_NONSHARED=1", "-DLIBC_NONSHARED=0"), log.replace("gcc", "other")):
            with self.assertRaises(ValueError):
                check(text)
        dep.write_text(f"{obj}: atexit.c header.h\n")
        with self.assertRaisesRegex(ValueError, "incomplete GCC dependencies"):
            check(log)

    def test_equal_size_changes_are_not_ignored(self):
        spec = dict(target="x86_64-unknown-none", native_target=dict(triple="x86_64-unknown-linux-gnu",
                                                                   pointer_bits=64, little_endian=True))
        (self.root / "build").mkdir()
        original, stripped = self.root / probe.NAME, self.root / "build/stripped.oS"
        data = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 1, 62, 1,
                           0, 0, 64, 0, 64, 0, 0, 64, 1, 0) + bytes(64)
        original.write_bytes(data)
        stripped.write_bytes(data)
        header = probe.check.check_diagnostic_object
        lane = dict(original=header(original, spec), stripped=header(stripped, spec))
        probe.compare(lane, self.root, spec)
        self.assertIs(lane["identical"], True)
        with self.assertRaisesRegex(ValueError, "changed stripped"):
            probe.compare(dict(lane, stripped=lane["original"]), self.root, spec)
        for link in (stripped.hardlink_to, stripped.symlink_to):
            stripped.unlink()
            link(original)
            with self.assertRaisesRegex(ValueError, "distinct original"):
                probe.compare(lane, self.root, spec)
            self.assertIs(lane["identical"], False)
        stripped.unlink()
        stripped.write_bytes(data[:-1] + b"A")
        with self.assertRaisesRegex(ValueError, "changed stripped"):
            probe.compare(lane, self.root, spec)
        lane["stripped"] = header(stripped, spec)
        with self.assertRaisesRegex(ValueError, "differs from original"):
            probe.compare(lane, self.root, spec)
        self.assertIs(lane["identical"], False)

    def test_changed_log(self):
        log = self.root / "make.stdout"
        log.write_bytes(b"gcc atexit.c -c")
        commands = [dict(stdout=probe.pin(log))]
        probe.recheck_logs(commands)
        log.write_bytes(b"gcc atexit.c -E")
        with self.assertRaisesRegex(ValueError, "file identity changed"):
            probe.recheck_logs(commands)

    def test_retains_failure_and_refuses_overwrite(self):
        report = self.root / "report.json"
        report.write_text('{"name":"one","name":"two"}')
        output = self.root / "output"
        cmd = [sys.executable, "-IBO", probe.__file__, "--report", report, "--output", output,
               "--host-source", self.root / "host", "--cross-source", self.root / "cross"]
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 1)
        data = (output / "objects.json").read_bytes()
        result = json.loads(data)
        self.assertEqual(result["status"], "FAILED")
        self.assertIn("duplicate JSON field", result["failures"][0])
        self.assertIs(result["runtime_accepted"], False)
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertEqual(data, (output / "objects.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
