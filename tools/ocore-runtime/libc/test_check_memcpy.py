"""Self-contained checks for event selection and the two explicit test actions."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_memcpy as probe


def pin(path):
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


class MemcpyLookup(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="assembly λ ")
        self.addCleanup(work.cleanup)
        self.lane = Path(work.name).resolve() / "x86_64"
        build = self.lane / "build"
        self.source = self.lane / probe.SOURCE
        self.obj = build / probe.OBJECT
        self.inventory = build / "unit-inventory.json"
        event_id = "b" * 32
        self.event = self.lane / "capture/events" / (event_id + ".json")
        for path in (self.obj, self.source, self.event):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.source.write_bytes(b"assembly")
        self.obj.write_bytes(b"object")
        src, obj = pin(self.source), pin(self.obj)
        for key, value in [("SOURCE_SHA", src), ("OBJECT_SHA", obj)]:
            guard = patch.object(probe, key, value["sha256"])
            guard.start()
            self.addCleanup(guard.stop)
        args = ["--target=x86_64-unknown-linux-musl", "-c", "-o", probe.OBJECT, str(self.source)]
        step = "build-original-libc"
        self.unit = dict(id="asm", source=probe.SOURCE, invocation_ids=[event_id], kind="clang",
                         role="runtime-libc-startup-or-compiler-helper", build_step=step)
        plan = dict(id="asm", source=src, source_kind="assembly", directory=str(build), output=str(self.obj), argv=args)
        observation = dict(entry="asm", event=event_id, exit_code=0, native_outputs=[obj])
        self.entries = dict(schema="ocore-runtime-unit-inventory-v1", complete=True, units=[self.unit],
                            original_source_units=[plan], observed_frontend_invocations=[observation])
        self.invocation = dict(id=event_id, kind="clang", classification="compile", translation_required=True,
                               producer="clang-llvm-v1", state="finished", exit_code=0, build_step=dict(name=step),
                               cwd=str(build), sources=[src], outputs=[obj], argv=args, expanded_argv=args,
                               capture_errors=["assembly importer unavailable"])
        self.event.write_text(json.dumps(self.invocation))
        self.inventory.write_text(json.dumps(self.entries))

    def invoke(self, *args, stdout="", status=0, code=0):
        result = io.StringIO()
        with patch.object(sys, "argv", ["probe", "--lane", str(self.lane), *args]), \
                patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], status, stdout)) as child, \
                redirect_stderr(io.StringIO()), redirect_stdout(result):
            if code:
                with self.assertRaises(SystemExit) as err:
                    probe.main()
                self.assertEqual(err.exception.code, code)
                self.assertFalse(result.getvalue())
                return child
            probe.main()
        return child, json.loads(result.getvalue())

    def test_read_only_and_prior_measurement(self):
        child, result = self.invoke()
        child.assert_not_called()
        self.assertEqual(result["status"], "EVENT_FOUND")
        self.assertFalse(result["compared_with_prior"])
        expected = pin(self.event)["sha256"]
        self.assertEqual(result["event_sha256"], expected)
        self.assertTrue(self.invoke("--event-sha256", expected)[1]["compared_with_prior"])
        self.event.write_bytes(self.event.read_bytes() + b"\n")
        self.invoke("--event-sha256", expected, "--reference", code=1).assert_not_called()
        self.invoke("--model", "--reference", code=2).assert_not_called()
        self.invoke("--ref", code=2).assert_not_called()

    def test_missing_duplicate_and_misbound_units(self):
        for changes in (dict(complete=False), dict(units=[]), dict(units=[self.unit] * 2),
                        dict(units=[dict(self.unit, invocation_ids=["other"])]),
                        dict(units=[dict(self.unit, role="configure-probe")]),
                        dict(original_source_units=[]), dict(observed_frontend_invocations=[])):
            self.inventory.write_text(json.dumps(dict(self.entries, **changes)))
            self.invoke("--model", code=1).assert_not_called()

    def test_original_event_and_file_identity(self):
        for changes in (dict(state="started"), dict(exit_code=False), dict(exit_code=1), dict(producer="other"),
                        dict(id="a" * 32), dict(argv=["--target=i686"]), dict(expanded_argv=[]), dict(outputs=[]),
                        dict(sources=[dict(self.invocation["sources"][0], sha256="0" * 64)])):
            self.event.write_text(json.dumps(dict(self.invocation, **changes)))
            self.invoke("--reference", code=1).assert_not_called()
        self.event.write_text(json.dumps(self.invocation))
        for path in (self.source, self.obj):
            before = path.read_bytes()
            path.write_bytes(before + b"!")
            self.invoke("--model", code=1).assert_not_called()
            path.write_bytes(before)

    def test_model_requires_complete_suite_and_original_case(self):
        names = ["original_musl_x86_memcpy"] + [f"control{i}" for i in range(6)]
        text = "".join(f"test ocore::native_machine_lift_x86_64::tests::string_moves::{name} ... ok\n" for name in names)
        text += "test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        child, result = self.invoke("--model", stdout=text)
        self.assertEqual(result["status"], "MODEL_PASSED")
        self.assertFalse(result["lowered_execution"])
        child.assert_called_once()
        self.assertEqual(child.call_args.args[0][0], "cargo")
        self.assertEqual(child.call_args.kwargs["env"]["OCORE_MUSL_MEMCPY_EVENT_SHA256"], pin(self.event)["sha256"])
        for changed in ("", text.replace("7 passed", "0 passed"), text.replace(names[0], "different"),
                        text.replace(names[2], names[1])):
            self.invoke("--model", stdout=changed, code=1)
        self.invoke("--model", stdout=text, status=1, code=1)

    def test_reference_requires_original_and_all_controls(self):
        text = "".join(f"BAD={i} exit={v}\n" for i, v in enumerate([0, 11, 12, 13, 14]))
        child, result = self.invoke("--reference", stdout=text)
        child.assert_called_once()
        self.assertEqual(child.call_args.args[0], ["bash", str(probe.KIT / "check_memcpy_reference.sh")])
        self.assertEqual(child.call_args.kwargs["env"]["OCORE_MUSL_MEMCPY_OBJECT"], str(self.obj))
        self.assertEqual(result["status"], "REFERENCE_PASSED")
        self.assertFalse(result["lowered_execution"])
        self.invoke("--reference", stdout=text.replace("exit=14", "exit=0"), code=1)
        self.invoke("--reference", stdout=text, status=1, code=1)


if __name__ == "__main__":
    unittest.main()
