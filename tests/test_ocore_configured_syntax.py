"""Exercise the production configured-text inventory boundary without emitting machine code."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


def identity(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


class ConfiguredSyntax(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="selected syntax ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.compiler = Path(os.environ.get("OCORE_TEST_OCOREC") or os.environ.get("OCOREC_BIN")
                             or Path(__file__).resolve().parents[1] / "target/debug/ocorec").resolve(strict=True)

    def setup_input(self, architecture, abi, code):
        def hold(name, raw):
            (self.root / name).write_bytes(raw)
            return {"path": name, "identity": identity(raw)}

        profile = dict(architecture=architecture, abi=abi, address_bits=64, byte_order="little",
                       entry_stack_alignment=16, entry_stack_remainder=8 if architecture == "x86_64" else 0,
                       features=["user_register_bits"], cfi="no_cfi_declared")
        self.selection = dict(format="ocore-configured-assembly-syntax-selection-v1", owner=str(self.root),
                              unit_id="first", profile=profile, configured=hold("input.s", code),
                              build_configuration=hold("flags", b"-O2"), frontend_event=hold("event", b"driver"))

    def invoke(self, target, *, pin=None, emit="assembly-syntax", status=1):
        raw = json.dumps(self.selection).encode()
        desc = self.root / "descriptor.json"
        desc.write_bytes(raw)
        out = self.root / (target + ".json")
        result = subprocess.run([self.compiler, self.root / "input.s", "--input-kind", "configured-assembly",
                                 "--assembly-selection", desc, "--assembly-selection-sha256", pin or sha256(raw).hexdigest(),
                                 "--emit", emit, "--target", target + "-unknown-none", "-o", out],
                                timeout=30, capture_output=True)
        self.assertEqual(result.returncode, status, result.stderr)
        return out

    def test_exact_bytes_and_diagnostic_flags_for_every_primary_target(self):
        for target, arch, abi, insn in [("riscv64", "rv64", "riscv_lp64d", b"addi a0,a0,1"),
                                        ("aarch64", "aarch64", "aapcs64", b"ret"),
                                        ("x86_64", "x86_64", "sysv_amd64", b"ret")]:
            with self.subTest(target=target):
                data = insn + b"\n"
                self.setup_input(arch, abi, data)
                out = self.invoke(target, status=0)
                report = json.loads(out.read_bytes())
                self.assertEqual(report["selection"], self.selection)
                self.assertEqual(report["inventory"], json.loads(report["syntax_inventory_json"]))
                self.assertEqual(report["selected_inventory"], identity(report["syntax_inventory_json"].encode()))
                self.assertEqual(report["inventory"]["source"]["decoded_assembly"], identity(data))
                self.assertIs(report["syntax_supported"], True)
                self.assertEqual(report["problems"], [])
                for key in ("original_source_authenticated", "selected_floor_authority_authenticated",
                            "original_unit_completeness_qualified", "instruction_semantics_lifted",
                            "machine_body_admitted", "provider_qualified", "native_qualified",
                            "runtime_qualified", "isa_equivalence_qualified"):
                    self.assertIs(report[key], False)
                self.invoke(target)
                self.assertEqual(json.loads(out.read_bytes()), report)

    def test_unsupported_middle_statement_survives(self):
        data = b"ret\nunknown_machine_operand x0\nret\n"
        self.setup_input("aarch64", "aapcs64", data)
        report = json.loads(self.invoke("aarch64").read_bytes())
        self.assertIs(report["syntax_supported"], False)
        records = report["inventory"]["records"]
        self.assertEqual(len(records), 3)
        index = report["problems"][0]["record"]
        self.assertEqual(index, 1)
        span = records[index]["span"]
        self.assertEqual(data[span["start"]:span["end"]], b"unknown_machine_operand x0")

    def test_wrong_input_isa_and_claims_fail_before_output(self):
        for item in ("event", "flags", "input.s"):
            self.setup_input("x86_64", "sysv_amd64", b"ret\n")
            (self.root / item).write_bytes(b"other")
            self.assertFalse(self.invoke("x86_64").exists())
        self.setup_input("x86_64", "sysv_amd64", b"ret\n")
        self.assertFalse(self.invoke("aarch64").exists())
        self.assertFalse(self.invoke("x86_64", pin="1" * 64).exists())
        for kind in ("asm", "machine-unit"):
            self.assertFalse(self.invoke("x86_64", emit=kind).exists())
        self.selection["native_qualified"] = True
        self.assertFalse(self.invoke("x86_64").exists())
