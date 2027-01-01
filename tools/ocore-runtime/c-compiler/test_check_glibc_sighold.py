"""Portable controls for the isolated guard observer. No target code executes."""
from contextlib import redirect_stderr, redirect_stdout
import copy
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("sighold", Path(__file__).with_name("check_glibc_sighold.py"))
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


class Sighold(unittest.TestCase):
    def test_help_explains_required_targets_and_evidence(self):
        with patch.object(s.sys, "argv", ["trace", "--help"]), redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as exit_code:
                s.main()
        self.assertEqual(exit_code.exception.code, 0)
        text = " ".join(out.getvalue().split())
        for detail in ("native x86-64 Linux", "QEMU user mode", "AArch64", "RV64GC", "STACK_GUARD_BLOCKED",
                       "IMPORT_BLOCKED", "sighold.json", "traces.json"):
            self.assertIn(detail, text)

    def test_success_and_failure_observations(self):
        cases = list(struct.iter_unpack("<7Q", s.grid()))
        self.assertEqual(len(cases), 69)
        self.assertEqual(len(set(cases)), 69)
        self.assertEqual([c[-1] for c in cases[-5:]], [1, 2, 1, 2, 3])
        for mode in range(6):
            rows = s.expected(mode)
            code = 97 if mode else 0
            self.assertEqual(s.compare(mode, code, rows, b""), 1 if mode else 64)
            for serial, old, new, calls, arg, how, path, result, state in struct.iter_unpack("<8Q128s", rows):
                signal, _, add, returned, guard, delta, stage = cases[serial]
                early = bool(add >> 63)
                self.assertEqual((arg, old, new ^ delta), (signal, guard, guard))
                self.assertEqual(bool(delta), bool(stage))
                self.assertEqual(how, s.MASK if early else 0)
                self.assertEqual(result, s.MASK if early or stage else returned)
                self.assertEqual(path, 2 if stage else 1)
                digits = ("12" if early else "123") + ("4" if stage else "")
                self.assertEqual(f"{calls:x}", digits)
                for i in (0, 63, 127):
                    self.assertEqual(state[i] ^ ((signal + i * 3) % 256), (guard + i * 29) % 256)

    def test_changed_guard_call_state_and_status(self):
        for mode in range(6):
            raw, status = s.expected(mode), 97 if mode else 0
            for offset in [*range(0, 65, 8), 127, len(raw)-1]:
                changed = bytearray(raw)
                changed[offset] ^= 1
                with self.assertRaises(ValueError):
                    s.compare(mode, status, changed, b"")
            for code, data, err in ((status, raw, b"x"), (0 if mode else 97, raw, b""),
                                    (status, raw[:-1], b""), (status, raw+b"x", b""), (-6, raw, b"")):
                with self.assertRaises(ValueError):
                    s.compare(mode, code, data, err)
        for mode in (-1, 6, True):
            with self.assertRaises(ValueError):
                s.expected(mode)

    def test_exact_cross_isa_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            runs = []
            for mode in range(6):
                out = Path(tmp) / str(mode)
                out.write_bytes(s.expected(mode))
                runs.append(dict(mode=mode, status=97 if mode else 0, records=1 if mode else 64,
                                 output=s.pin(out), stderr_hex=""))
            lanes = {}
            for k, (_, arch, machine) in s.p.linux.ROUTES.items():
                images = {name: dict(producer=p, linker=l, relaxation=m, runs=copy.deepcopy(runs))
                          for name, (p, l, m) in s.matrix(arch).items()}
                lanes[k] = dict(machine=machine, arch=arch, images=images)
            self.assertEqual(sum(len(row["images"]) for row in lanes.values()), 24)
            self.assertEqual(s.compare_all(lanes), 69)
            for field in ("producer", "linker", "relaxation", "runs"):
                stale = copy.deepcopy(lanes)
                stale["riscv64-lp64d"]["images"]["owned-lld-relax"][field] = "wrong"
                with self.assertRaises(ValueError):
                    s.compare_all(stale)
            for key in lanes:
                with self.assertRaises(ValueError):
                    s.compare_all({k: v for k, v in lanes.items() if k != key})
                stale = copy.deepcopy(lanes)
                stale[key]["images"].pop("gcc-bfd-no-relax")
                with self.assertRaises(ValueError):
                    s.compare_all(stale)

    def test_dispatch_requires_machine_and_fixed_runner(self):
        label = "owned-lld-no-relax"
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "diagnostic"
            raw = bytearray(64)
            raw[:7] = bytes.fromhex("7f454c46020101")
            struct.pack_into("<HHIQQ", raw, 16, 2, 183, 1, 4096, 64)
            struct.pack_into("<H", raw, 52, 64)
            image.write_bytes(raw)
            image.chmod(0o700)
            row = dict(image=s.pin(image), producer="owned", linker="lld", relaxation="no-relax")
            lane = dict(arch="aarch64", machine=183, images={label: row}, tool_pins={"qemu": s.pin(__file__)})
            self.assertEqual(s.dispatch(lane, label)[1:5], ["-cpu", "max", "-0", "sighold"])
            lane["machine"] = 62
            with self.assertRaises(ValueError):
                s.dispatch(lane, label)
            lane.update(arch="x86_64", tool_pins={})
            with self.assertRaises(ValueError):
                s.dispatch(lane, label)
            with patch.object(s.platform, "machine", return_value="riscv64"):
                with self.assertRaises(ValueError):
                    s.dispatch(lane, label)

    def test_changed_guard_read_and_placement(self):
        call = dict(zip(s.PROVIDERS, [30, 40, 60, 110], strict=True))
        access = bytes.fromhex("64488b042528000000")
        body = access + bytes(71) + access
        self.assertEqual(s.thread_guard_reads(body, "owned", call), [0, 80])
        for changed in (body + access, body[:80], body.replace(access, access.replace(b"(", b"@")),
                        access * 2 + bytes(78)):
            with self.assertRaises(ValueError):
                s.thread_guard_reads(changed, "owned", call)

    def test_local_branch_instruction_and_destination(self):
        for kind, instruction, imm in ((16, 0x63, 0x200), (17, 0x6f, 0x400000),
                                       (44, 0xc001, 0x10), (45, 0xa001, 0x10)):
            width = 2 if kind in (44, 45) else 4
            src = instruction.to_bytes(width, "little") + bytes(6)
            def link(delta, op):
                code = op.to_bytes(width, "little") + bytes(6)
                edges = dict(calls={}, guard_loads=[], local_branches=[[0, kind, delta]])
                return s.linked_calls("riscv64", src, code, edges, 0, {}, False, None)
            link(4, instruction | imm)
            with self.assertRaises(ValueError):
                link(6, instruction | imm)
            with self.assertRaises(ValueError):
                link(4, instruction ^ 1 | imm)

    def test_linked_provider_destinations(self):
        # Synthetic fixed calls reach 0x2000 from 0x1000. The RV linker
        # shortens its AUIPC/JALR pair to JAL only under relaxation.
        for arch, src, body, relax in [
            ("x86_64", struct.pack("<I", 0), struct.pack("<i", 4092), False),
            ("aarch64", struct.pack("<I", 0x94000000), struct.pack("<I", 0x94000400), False),
            ("riscv64", struct.pack("<II", 0x97, 0x80e7), struct.pack("<II", 0x1097, 0x80e7), False),
            ("riscv64", struct.pack("<II", 0x97, 0x80e7), struct.pack("<I", 0x10ef), True),
        ]:
            def linked(dest, code=body, enabled=relax):
                edges = dict(calls={"test": 0}, relaxation_offsets=[0], guard_loads=[], local_branches=[])
                return s.linked_calls(arch, src, code, edges, 0x1000, {"test": dest}, enabled, None)
            self.assertEqual(linked(0x2000)["relaxed_calls"], int(relax))
            with self.assertRaises(ValueError):
                linked(0x2001)
            with self.assertRaises(ValueError):
                linked(0x2000, code=body + b"x")
            if relax:
                with self.assertRaises(ValueError):
                    linked(0x2000, enabled=False)

        for arch, op, relax in [
            ("x86_64", bytes.fromhex("e9 fb ff ff ff"), False),
            ("aarch64", struct.pack("<I", 0x14000000), False),
            ("riscv64", struct.pack("<II", 0x317, 0x30067), False),
            ("riscv64", struct.pack("<H", 0xa001), True),
        ]:
            s.observer_edge(arch, 0x1000, op, 0x1000, False, relax)
            with self.assertRaises(ValueError):
                s.observer_edge(arch, 0x1000, op, 0x1002, False, relax)

    def test_changed_guard_relocation(self):
        for arch, words in [("aarch64", [0x90000001, 0xf9400021]), ("riscv64", [0x297, 0x2b283])]:
            src = struct.pack("<II", *words)
            edges = dict(calls={}, guard_loads=[[0, 4]], local_branches=[])
            def link(value, code=src):
                def mapped(address, n, flags):
                    self.assertEqual((address, n, flags), (0x1000, 8, (6,)))
                    return struct.pack("<Q", value)
                return s.linked_calls(arch, src, code, edges, 0x1000, {"__stack_chk_guard": 0x5000}, False, mapped)
            self.assertEqual(link(0x5000)["guard_slots"], [0x1000])
            with self.assertRaises(ValueError):
                link(0x5008)
            with self.assertRaises(ValueError):
                link(0x5000, code=b"\0"*8)

    def test_refusal_before_commands(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            source, tools = Path(tmp)/"source.json", Path(tmp)/"tools.json"
            tools.write_text("{}")
            for i, profile in enumerate(("old", s.PROFILE)):
                source.write_text(json.dumps(dict(schema=profile, status="BLOCKED", failures=[],
                    tls_profile=s.jump.TLS, toolchain=s.pin(tools), selected_units_readmitted=False,
                    lanes={k: dict(status="IMPORT_BLOCKED") for k in s.p.linux.ROUTES}, **s.jump.LIMITS)))
                output = Path(tmp)/str(i)
                args = SimpleNamespace(sighold=source, tools=tools, output=output)
                with patch.object(s.subprocess, "run", side_effect=AssertionError("unexpected execution")):
                    self.assertEqual(s.run(args), 1)
                report = json.loads((output/"traces.json").read_bytes())
                self.assertEqual((report["status"], report["commands"], report["lanes"]), ("FAILED", [], {}))
                self.assertTrue(report["failures"])
                self.assertIs(report["runtime_accepted"], False)

    def test_refuse_occupied_or_dangling_output(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()) as log:
            root = Path(tmp)
            (root/"link").symlink_to(root/"not-created")
            for p in (root, root/"link"):
                self.assertEqual(s.run(SimpleNamespace(output=p)), 2)
            self.assertFalse((root/"not-created").exists())
            self.assertIn("unused --output", log.getvalue())


if __name__ == "__main__":
    unittest.main()
