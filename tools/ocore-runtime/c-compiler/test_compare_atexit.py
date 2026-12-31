#!/usr/bin/env python3
"""Registration trace and execution guards. No target or fixture is executed."""
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("compare_atexit", Path(__file__).with_name("compare_atexit.py"))
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


def executable(machine):
    raw = bytearray(180)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQ", raw, 16, 2, machine, 1, 0x1010, 64)
    struct.pack_into("<IHHH", raw, 48, 5 if machine == 243 else 0, 64, 56, 2)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x1000, 0, 180, 180, 4096)
    struct.pack_into("<II", raw, 120, 0x6474e551, 6)
    return raw


class Observations(unittest.TestCase):
    def test_signed_replies_and_changed_provider(self):
        rows = probe.compare(probe.expected(False), b"", 0, False)
        self.assertEqual([r[4] for r in rows], [0, 1, -1, -2147483648, 2147483647, -91, 305419896, -70001])
        self.assertEqual({(r[1], r[3]) for r in rows}, {(c, h) for c in (1, 2) for h in (0, 1, 2)})
        altered = probe.compare(probe.expected(True), b"", 0, True)
        self.assertEqual(altered, [(*r[:4], r[4] ^ 1, 0) for r in rows])
        self.assertTrue(all((r[0], r[2], r[5]) == (1, 0, 0) for r in rows))

    def test_mutations_cover_every_observed_byte(self):
        for changed in (False, True):
            trace = probe.expected(changed)
            for index in range(len(trace)):
                altered = bytearray(trace)
                altered[index] ^= 1
                with self.assertRaises(ValueError):
                    probe.compare(bytes(altered), b"", 0, changed)

    def test_missing_extra_or_reordered_records_and_bad_status(self):
        trace = probe.expected(False)
        for altered in (b"", trace[:-1], trace + trace[:24], trace[24:] + trace[:24], probe.expected(True)):
            with self.assertRaises(ValueError):
                probe.compare(altered, b"", 0, False)
        for status, err in ((1, b""), (False, b""), (0, b"error"), (None, b"")):
            with self.assertRaises(ValueError):
                probe.compare(trace, err, status, False)


class HeldReadmission(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.held = Path(tmp.name) / "held"
        self.fresh = self.evidence(Path(tmp.name) / "fresh")["readmission"]

    def evidence(self, directory, *, metadata=None, admission=None):
        directory.mkdir(exist_ok=True)

        def write(name, payload):
            file = directory / name
            file.write_bytes(probe.exact(payload))
            return probe.pin(file)

        def command(label):
            return dict(stdout=write(label + ".stdout", []), status=0)

        help_row, import_row = command("metadata-diagnostics-help"), command("import-original")
        state = {field: write(field, []) for field in (
            "module", "claimed_verification", "verification", "source_inventory", "preservation",
            "fresh_owned_diagnostic_object")}
        state["diagnostic_object_profile"] = dict(state["fresh_owned_diagnostic_object"], elf_machine=62)
        diagnostics = state["metadata_diagnostics"] = dict(write("diagnostics", []), validated=True)
        receipt = dict(diagnostics=diagnostics, capability=dict(command=help_row, supported=True))
        receipt.update(metadata or {})
        state["metadata_diagnostic_receipt"] = write("metadata.json", receipt)
        body = dict(fresh_module=state["module"], claimed_typed_canonical=write("canonical", []),
                    claimed_verification=state["claimed_verification"], fresh_import_command=import_row,
                    metadata_diagnostics=diagnostics, metadata_diagnostic_receipt=state["metadata_diagnostic_receipt"],
                    same_typed_module=True, runtime_accepted=False, compiler="selected", parser="selected")
        body.update(admission or {})
        state["original_ir_readmission"] = write("readmission.json", body)
        return dict(commands=[help_row, import_row], readmission=state)

    def test_secondary_artifacts_are_mandatory(self):
        saved = self.evidence(self.held)
        probe.held_readmission(saved, self.fresh, self.held)
        for field in ("diagnostic_object_profile", "metadata_diagnostics", "metadata_diagnostic_receipt",
                      "original_ir_readmission"):
            altered = self.evidence(self.held)
            del altered["readmission"][field]
            with self.assertRaises(ValueError):
                probe.held_readmission(altered, self.fresh, self.held)
        saved["readmission"]["diagnostic_object_profile"]["elf_machine"] = 183
        with self.assertRaises(ValueError):
            probe.held_readmission(saved, self.fresh, self.held)

    def test_repinned_contradictory_receipts(self):
        for field, value in (("runtime_accepted", True), ("same_typed_module", 1), ("parser", "other"),
                             ("compiler", "other"), ("fresh_import_command", {}), ("metadata_diagnostics", {})):
            altered = self.evidence(self.held, admission={field: value})
            with self.assertRaises(ValueError):
                probe.held_readmission(altered, self.fresh, self.held)
        for field in ("capability", "diagnostics"):
            altered = self.evidence(self.held, metadata={field: {}})
            with self.assertRaises(ValueError):
                probe.held_readmission(altered, self.fresh, self.held)


class GuardedExecution(unittest.TestCase):
    def test_every_cpu_profile_and_crossed_machine(self):
        for machine in (62, 183, 243):
            raw = executable(machine)
            probe.static_image(raw, machine)
            for other in {62, 183, 243, 3} - {machine}:
                with self.assertRaises(ValueError):
                    probe.static_image(raw, other)

    def test_dynamic_writable_unmapped_and_wrong_abi(self):
        for offset, value in ((16, 3), (24, 0x2000), (48, 1), (54, 64), (56, 7), (64, 2), (64, 3),
                              (68, 7), (68, 4), (96, 512), (120, 3), (124, 7)):
            raw = executable(243)
            struct.pack_into("<H", raw, offset, value)
            with self.assertRaises(ValueError):
                probe.static_image(raw, 243)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def file(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return probe.pin(path)

    def test_held_command_requires_exact_order_flags_exit_and_logs(self):
        d = str(self.root)
        config = {"environment": {}, "tools": {}}
        env = probe.imp.Replay({}, self.root, config, None).environment
        operations = [("a", d, ["clang", "-fstack-protector-strong"]), ("b", d, ["ocorec", "--verify-native"])]
        prefix = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                  "--bind", d, d, "--unshare-net", "--chdir", d, "--"]
        a, b = [dict(argv=prefix + argv, environment=env, cwd=d, exit_code=0, status=0,
                     stdout=self.file(name + ".stdout", b""), stderr=self.file(name + ".stderr", b""))
                for name, _, argv in operations]
        probe.held_commands([a, b], self.root, config, operations)
        for altered in ([], [b], [b, a], [a, b, b], [dict(a, argv=a["argv"][:-1]), b],
                        [dict(a, status=False), b], [a, dict(b, exit_code=1)], [a, dict(b, stderr=a["stderr"])]):
            with self.assertRaises(ValueError):
                probe.held_commands(altered, self.root, config, operations)

    def test_missing_import_helpers_fail_before_any_dispatch(self):
        incomplete = dict(schema="ostadix.glibc-atexit-import/v1", status="SELECTED_UNITS_VERIFIED",
                          failures=[], lanes=dict.fromkeys(probe.linux.ROUTES), helpers=[probe.pin(probe.imp.__file__)])
        holder = self.file("imports.json", probe.exact(incomplete))
        with self.assertRaisesRegex(ValueError, "incomplete or unrecognized"):
            probe.trusted_setup(dict(imports=holder), self.root)

    @mock.patch.object(probe.platform, "system", return_value="Linux")
    @mock.patch.object(probe.platform, "machine", return_value="x86_64")
    def test_routes_are_isolated_with_no_native_fallback(self, *_):
        for key, (_, arch, machine) in probe.linux.ROUTES.items():
            image = self.file("target", executable(machine))
            tools = {"qemu_" + arch: self.file("qemu-" + arch, b"fixture")}
            argv = probe.dispatch(key, image, tools, False)
            self.assertIn("--unshare-all", argv)
            route = argv[argv.index("--") + 1:]
            if machine == 62:
                self.assertEqual(route, ["/probe"])
            else:
                self.assertEqual(route, ["/emulator", "-cpu", "rv64" if machine == 243 else "cortex-a72", "/probe"])
                with self.assertRaises(KeyError):
                    probe.dispatch(key, image, {}, False)
                with self.assertRaises(ValueError):
                    probe.dispatch(key, image, {"qemu_" + arch: self.file("qemu-other", b"fixture")}, False)
            self.assertEqual(probe.dispatch(key, image, tools, True), argv + ["change-provider-reply"])

    @mock.patch.object(probe.platform, "machine", return_value="aarch64")
    def test_unsupported_host_rejected(self, *_):
        with self.assertRaises(ValueError):
            probe.dispatch("x86_64-sysv", self.file("test", executable(62)), {}, False)

    @mock.patch.object(probe.platform, "system", return_value="Linux")
    @mock.patch.object(probe.platform, "machine", return_value="x86_64")
    def test_replaced_image_rejected_before_execution(self, *_):
        image = self.file("test", executable(62))
        self.file("test", executable(183))
        with self.assertRaises(ValueError):
            probe.dispatch("x86_64-sysv", image, {}, False)


if __name__ == "__main__":
    unittest.main()
