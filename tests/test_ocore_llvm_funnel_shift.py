"""Whole-unit scalar funnel import controls and an explicit compiler gate.

FunnelSourceControls uses the candidate Python frontend and pinned LLVM22.
FunnelNativeControls additionally requires an explicit compiler via
OCORE_FUNNEL_OCOREC or OCOREC. Build it from the current source first.
Invocation alone cannot establish build freshness. Set OCORE_TEST_LLVM_AS or
OCORE_TEST_LLVM22_BIN to select llvm-as, and OCORE_TEST_LLVM_LIBRARY and
OCORE_TEST_LLVM_SHA256 to override the pinned parser. Missing tools fail.

The default offline multf3 inputs are complete, separately compiled upstream
translation units. See tests/fixtures/llvm-funnel/provenance.json to reproduce
them. To test another trusted capture set OCORE_FUNNEL_MULTF3_ROOT to a tree
containing <profile>/multf3/original.ll for all four profiles.
Neither class establishes runtime/provider closure or cross-ISA behavior.
"""

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import ocore_llvm_import as importer
from tests.ocore_llvm_source_inventory import Reader, check_inventory, InventoryMismatch


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/llvm-funnel"
PROFILES = ("x86_64", "aarch64", "riscv64-lp64", "riscv64-lp64d")
FAULTS = ("mask63", "modulo64", "wrong-zero-input", "wrong-direction", "nowrap")
WIDTHS = (*range(1, 65), 128)
TRIPLES = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "riscv64-unknown-linux-gnu")


def identity(path):
    path = Path(path)
    raw = path.read_bytes()
    return {"path": str(path.resolve()), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def assembler():
    command = os.environ.get("OCORE_TEST_LLVM_AS")
    if not command and os.environ.get("OCORE_TEST_LLVM22_BIN"):
        command = Path(os.environ["OCORE_TEST_LLVM22_BIN"]) / "llvm-as"
    if not command:
        command = shutil.which("llvm-as-22") or shutil.which("llvm-as")
    if not command:
        raise AssertionError("LLVM 22 assembler required. Set OCORE_TEST_LLVM_AS.")
    return Path(command).resolve(strict=True)


def original_unit(profile):
    if "OCORE_FUNNEL_MULTF3_ROOT" in os.environ:
        return Path(os.environ["OCORE_FUNNEL_MULTF3_ROOT"]) / profile / "multf3/original.ll"
    path = FIXTURES / (profile + ".ll")
    manifest = json.loads((FIXTURES / "provenance.json").read_bytes())
    if identity(FIXTURES / "LICENSE.TXT")["sha256"] != manifest["license_sha256"]:
        raise AssertionError("changed compiler-rt license notice")
    if identity(path)["sha256"] != manifest["units"][profile]["sha256"]:
        raise AssertionError(f"changed original multf3 input for {profile}")
    return path


def fixture(triple=TRIPLES[0], widths=WIDTHS):
    text = (f'target triple = "{triple}"\n'
            'target datalayout = "e-p:64:64-i64:64-i128:128-n8:16:32:64-S128"\n'
            '@original_marker = global i64 123456789, align 8\n'
            'declare i64 @original_unused_provider(i64)\n'
            'define i64 @original_cold() { ret i64 987654321 }\n')
    for width in widths:
        for kind in ("fshl", "fshr"):
            text += (f'declare i{width} @llvm.{kind}.i{width}(i{width}, i{width}, i{width})\n'
                     f'define i{width} @{kind}_{width}(i{width} %a, i{width} %b, i{width} %c) {{\n'
                     f'  %r = call i{width} @llvm.{kind}.i{width}(i{width} %a, i{width} %b, i{width} %c)\n'
                     f'  ret i{width} %r\n}}\n')
    return text.encode()


class FunnelSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        retain = os.environ.get("OCORE_FUNNEL_RETAIN")
        if retain:
            Path(retain).mkdir(parents=True, exist_ok=True)
        cls.directory = Path(tempfile.mkdtemp(prefix="funnel-source-", dir=retain))
        cls.commands, cls.records = [], []
        cls.sources = [ROOT / "scripts/ocore_llvm_import.py", ROOT / "tests/ocore_llvm_source_inventory.py",
                       ROOT / "crates/ostadix-api/src/ocore/native_verify.rs", Path(__file__)]
        override = os.environ.get("OCORE_TEST_LLVM_LIBRARY")
        if not override and os.environ.get("OCORE_TEST_LLVM_SHA256"):
            raise AssertionError("OCORE_TEST_LLVM_SHA256 requires OCORE_TEST_LLVM_LIBRARY")
        cls.library = Path(override).resolve(strict=True) if override else importer.discover_library()
        cls.pin = os.environ.get("OCORE_TEST_LLVM_SHA256", importer.PINNED_SHA256)
        cls.assembler = assembler()
        cls.tools = [cls.library, cls.assembler]
        if "OCORE_FUNNEL_MULTF3_ROOT" not in os.environ:
            cls.sources.extend([FIXTURES / "provenance.json", FIXTURES / "LICENSE.TXT"])
        cls.sources.extend(original_unit(profile) for profile in PROFILES)
        cls.before = [identity(path) for path in cls.sources + cls.tools]
        version = cls.command([cls.assembler, "--version"]).stdout.decode().split()
        if ".".join(map(str, importer.PINNED_VERSION)) not in version:
            raise AssertionError(f"unexpected llvm-as version from {cls.assembler}")
        cls.reader = Reader(cls.library, cls.pin)

    @classmethod
    def tearDownClass(cls):
        after = [identity(path) for path in cls.sources + cls.tools]
        native_before = [row[key] for row in cls.records
                         for key in ("candidate_native", "actual_compiler_output") if key in row]
        native_after, native_errors = [], []
        for row in native_before:
            try:
                native_after.append(identity(row["path"]))
            except OSError as error:
                native_after.append(None)
                native_errors.append({"path": row["path"], "expected": row,
                                      "error_type": type(error).__name__, "message": str(error)})
        native_preserved = not native_errors and native_before == native_after
        compiler = getattr(cls, "compiler", None)
        invoked = compiler is not None and any(
            command.get("argv", [])[:1] == [str(compiler)] for command in cls.commands
        )
        report = {"schema": "ocore-funnel-source-controls-v1", "commands": cls.commands,
                  "records": cls.records, "before": cls.before, "after": after,
                  "stable": cls.before == after, "candidate_worker_only": not invoked,
                  "compiler_invoked": invoked, "compiler_freshness_verified": False,
                  "native_artifact_pins_before": native_before, "native_artifact_pins_after": native_after,
                  "native_artifact_errors": native_errors, "native_artifacts_preserved": native_preserved,
                  "new_compiler_embedded": False, "native_behavior_qualified": False,
                  "original_runtime_complete": False, "provider_closure_complete": False}
        (cls.directory / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
        if cls.before != after:
            raise AssertionError("source/tool bytes changed during source controls")
        if not native_preserved:
            raise AssertionError("recorded candidate or compiled native artifact was overwritten or missing")

    @classmethod
    def command(cls, argv, success=True):
        argv = list(map(str, argv))
        result = subprocess.run(argv, capture_output=True, timeout=120)
        number = len(cls.commands)
        out, err = cls.directory / f"{number}.stdout", cls.directory / f"{number}.stderr"
        out.write_bytes(result.stdout)
        err.write_bytes(result.stderr)
        cls.commands.append({"argv": argv, "exit_code": result.returncode,
                             "stdout": identity(out), "stderr": identity(err)})
        if success and result.returncode:
            raise AssertionError(result.stderr.decode(errors="replace"))
        return result

    def imported(self, label, raw):
        path = self.directory / (label + (".bc" if raw.startswith(b"BC") else ".ll"))
        path.write_bytes(raw)
        module = importer.import_module(path, self.library, expected_sha256=self.pin)
        native = self.directory / (label + ".candidate.native.json")
        native.write_text(json.dumps(module, indent=2) + "\n")
        original = self.reader.read(path)
        source_inventory = self.directory / (label + ".source-inventory.json")
        source_inventory.write_text(json.dumps(original, indent=2) + "\n")
        preservation = check_inventory(original, module)
        receipt = self.directory / (label + ".preservation.json")
        receipt.write_text(json.dumps(preservation, indent=2) + "\n")
        self.records.append({"original": identity(path), "candidate_native": identity(native),
                             "source_inventory": identity(source_inventory), "preservation": identity(receipt)})
        return path, module, original

    def test_all_admitted_widths_both_directions_three_targets_text_and_bitcode(self):
        for triple in TRIPLES:
            path, module, _ = self.imported(triple, fixture(triple))
            bitcode = path.with_suffix(".bc")
            self.command([self.assembler, path, "-o", bitcode])
            _, binary, _ = self.imported(triple + "-bitcode", bitcode.read_bytes())
            for candidate in (module, binary):
                self.assertEqual(len(candidate["functions"]), 2 + 4 * len(WIDTHS))
                self.assertEqual([g["name"] for g in candidate["globals"]], ["original_marker"])
                for function in candidate["functions"]:
                    if function["name"].startswith(("fshl_", "fshr_")):
                        instructions = function["blocks"][0]["instructions"]
                        self.assertEqual([i["operation"]["op"] for i in instructions[:3]], ["freeze"] * 3)
                        self.assertEqual(instructions[-1]["operation"]["op"], "select")
                        self.assertEqual(instructions[-1]["result"]["id"], 3)

    def test_undef_poison_and_identical_operands_are_frozen_once_per_source_argument(self):
        for value in ("%a", "undef", "poison"):
            raw = fixture(widths=(128,)).replace(b"i128 %a, i128 %b, i128 %c)",
                                               f"i128 {value}, i128 {value}, i128 {value})".encode())
            # Replace call operands only, retaining the original function ABI.
            raw = raw.replace(f"(i128 {value}, i128 {value}, i128 {value}) {{".encode(),
                              b"(i128 %a, i128 %b, i128 %c) {")
            _, module, original = self.imported("nondefined-" + value.strip("%"), raw)
            if value in ("undef", "poison"):
                for direction in ("fshl", "fshr"):
                    arguments = original["functions"][direction + "_128"]["intrinsic_sites"][0]["args"]
                    self.assertEqual([argument["kind"] for argument in arguments], [value] * 3)
                mutant = copy.deepcopy(module)
                function = next(f for f in mutant["functions"] if f["name"] == "fshl_128")
                function["blocks"][0]["instructions"][0]["operation"]["value"]["kind"] = (
                    "poison" if value == "undef" else "undef")
                with self.assertRaisesRegex(InventoryMismatch, "missing/changed intrinsic operation llvm.fshl"):
                    check_inventory(original, mutant)
            for function in module["functions"]:
                if function["name"].startswith(("fshl_", "fshr_")):
                    freezes = [i for i in function["blocks"][0]["instructions"]
                               if i["operation"]["op"] == "freeze"]
                    self.assertEqual(len(freezes), 3)
                    self.assertEqual(len({i["result"]["id"] for i in freezes}), 3)

    def test_well_typed_graph_changes_cannot_pass_independent_source_correspondence(self):
        _, module, original = self.imported("mutant-baseline", fixture(widths=(128,)))
        for fault in FAULTS:
            mutant = copy.deepcopy(module)
            function = next(f for f in mutant["functions"] if f["name"] == "fshl_128")
            operations = [i["operation"] for i in function["blocks"][0]["instructions"]]
            if fault in ("mask63", "modulo64"):
                # The importer now normalizes both shifts by unsigned remainder.
                # Keep the original erroneous 6-bit mask control as well.
                shift, reverse = [op for op in operations if op.get("kind") == "u_rem"]
                self.assertEqual([shift["rhs"]["bits"], reverse["rhs"]["bits"]], ["128", "128"])
                if fault == "mask63":
                    shift["kind"] = "and"
                    shift["rhs"]["bits"] = "63"
                else:
                    shift["rhs"]["bits"] = "64"
            elif fault == "wrong-zero-input":
                operations[-1]["on_true"] = {"kind": "value", "id": function["blocks"][0]["instructions"][1]["result"]["id"]}
            elif fault == "wrong-direction":
                next(op for op in operations if op.get("kind") == "shl")["kind"] = "l_shr"
            else:
                next(op for op in operations if op.get("kind") == "sub")["flags"] = ["nsw"]
            artifact = self.directory / (fault + ".native.json")
            artifact.write_text(json.dumps(mutant, indent=2) + "\n")
            with self.assertRaisesRegex(InventoryMismatch, "missing/changed intrinsic operation"):
                check_inventory(original, mutant)
            self.records.append({"detected_mutation": fault, "artifact": identity(artifact),
                                 "independent_native_verification_pending": True})

    def test_llvm_valid_unsupported_scalar_vector_and_neighbor_overloads_fail_whole_import(self):
        for width in (65, 127, 129, 256):
            path = self.directory / f"unsupported-{width}.ll"
            path.write_bytes(fixture(widths=(width,)))
            self.command([self.assembler, path, "-o", path.with_suffix(".bc")])
            with self.assertRaisesRegex(importer.ImportFailure, "requires explicit"):
                importer.import_module(path, self.library, expected_sha256=self.pin)
        for name in ("llvm.fshl.i0128", "llvm.fshr.v2i64", "llvm.fshl.i128.extra"):
            self.assertNotIn(name, importer.Importer.INTEGER_FUNNEL_INTRINSICS)
        vector = (b'target triple = "x86_64-unknown-linux-gnu"\n'
                  b'target datalayout = "e-p:64:64-i64:64"\n'
                  b'declare <2 x i64> @llvm.fshr.v2i64(<2 x i64>, <2 x i64>, <2 x i64>)\n'
                  b'define <2 x i64> @original(<2 x i64> %a, <2 x i64> %b, <2 x i64> %c) {\n'
                  b'%r = call <2 x i64> @llvm.fshr.v2i64(<2 x i64> %a, <2 x i64> %b, <2 x i64> %c)\n'
                  b'ret <2 x i64> %r\n}\n')
        path = self.directory / "unsupported-vector.ll"
        path.write_bytes(vector)
        self.command([self.assembler, path, "-o", path.with_suffix(".bc")])
        with self.assertRaises(importer.ImportFailure):
            importer.import_module(path, self.library, expected_sha256=self.pin)

    def check_multf3(self, module, profile):
        arch, _, abi = profile.partition("-")
        self.assertEqual(module["target"]["triple"].split("-")[0], arch)
        if abi:
            self.assertEqual(module["target"].get("abi"), abi)
        function, = [f for f in module["functions"] if f["name"] == "__multf3"]
        self.assertIsNotNone(function["entry"])
        sig = function["signature"]
        self.assertEqual([module["types"][ty] for ty in [*sig["params"], sig["result"]]],
                         [{"kind": "float", "bits": 128}] * 3)

    def test_original_full_multf3_units_preserve_their_actual_abi_profiles(self):
        for profile in PROFILES:
            original = original_unit(profile)
            before = identity(original)
            _, module, source = self.imported("original-multf3-" + profile, original.read_bytes())
            self.assertEqual(before, identity(original))
            self.assertIn("__multf3", source["functions"])
            self.check_multf3(module, profile)
            self.assertTrue(any(f["name"] == "llvm.fshl.i128" and f["intrinsic"] == f["name"]
                                for f in module["functions"]))
            mutant = copy.deepcopy(module)
            unary = next(i["operation"] for f in mutant["functions"] for block in f["blocks"]
                         for i in block["instructions"] if i["operation"]["op"] == "integer_count_leading_zeros")
            unary["zero_is_poison"] = not unary["zero_is_poison"]
            with self.assertRaisesRegex(InventoryMismatch, "missing/changed intrinsic operation llvm.ctlz"):
                check_inventory(source, mutant)
            self.records[-1].update({"upstream_original": before, "abi_profile": profile,
                                     "module_target": module["target"], "changed_ctlz_control_rejected": True})


class FunnelNativeControls(FunnelSourceControls):
    """Invoke the selected compiler and verify its output against the source.

    Source controls are inherited deliberately; all native gates must also
    pass before this stronger class passes. This still does not execute code.
    """
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        compiler = os.environ.get("OCORE_FUNNEL_OCOREC") or os.environ.get("OCOREC")
        if not compiler:
            raise AssertionError("unmet compiler gate: OCORE_FUNNEL_OCOREC or OCOREC is required")
        cls.compiler = Path(compiler).resolve(strict=True)
        cls.tools.append(cls.compiler)
        cls.before = [identity(path) for path in cls.sources + cls.tools]

    def embedded_import(self, original, output, target):
        self.command([self.compiler, original, "--input-kind", "llvm-ir", "--emit", "mir",
                      "--target", target, "--llvm-library", self.library, "--llvm-sha256", self.pin, "-o", output])
        module = json.loads(output.read_text())
        preservation = check_inventory(self.reader.read(original), module)
        self.records.append({"actual_compiler_input": identity(original), "actual_compiler_output": identity(output),
                             "source_correspondence": preservation})
        return module

    def test_independent_native_verification_and_real_object_emission(self):
        for triple in TRIPLES:
            original, _, _ = self.imported("native-" + triple, fixture(triple))
            native = self.directory / ("native-" + triple + ".native.json")
            target = triple.replace("linux-gnu", "none")
            self.embedded_import(original, native, target)
            receipt = native.with_suffix(".verification.json")
            self.command([self.compiler, native, "--input-kind", "native-ir", "--verify-native", "--receipt", receipt])
            output = native.with_suffix(".o")
            self.command([self.compiler, native, "--input-kind", "native-ir", "--emit", "obj", "--target", target, "-o", output])
            self.assertGreater(output.stat().st_size, 0)
            self.records.append({"native_verification": identity(receipt), "object": identity(output),
                                 "target": target, "native_execution_qualified": False})

    def test_whole_original_multf3_native_verification_and_objects_keep_actual_abi(self):
        for profile in PROFILES:
            module, native, verification, output = self.emit_original_multf3(profile)
            self.check_multf3(module, profile)
            receipt = json.loads(verification.read_bytes())
            self.assertIs(receipt["verified"], True)
            self.assertEqual(receipt["module_sha256"], identity(native)["sha256"])
            # Verify the emitted ELF64 little-endian relocatable itself,
            # including the RV64 float ABI selected by the original frontend.
            header = output.read_bytes()[:64]
            self.assertEqual(len(header), 64)
            self.assertEqual(header[:7], b"\x7fELF\x02\x01\x01")
            self.assertEqual(int.from_bytes(header[16:18], "little"), 1)
            arch = profile.partition("-")[0]
            machine = {"x86_64": 62, "aarch64": 183, "riscv64": 243}[arch]
            self.assertEqual(int.from_bytes(header[18:20], "little"), machine)
            if arch == "riscv64":
                flags = int.from_bytes(header[48:52], "little")
                self.assertEqual(flags & 6, 4 if profile.endswith("lp64d") else 0)

    def emit_original_multf3(self, profile):
        target = profile.partition("-")[0] + "-unknown-none"
        original = original_unit(profile)
        self.imported("native-original-" + profile, original.read_bytes())
        native = self.directory / ("native-original-" + profile + ".native.json")
        module = self.embedded_import(original, native, target)
        verification, output = native.with_suffix(".verification.json"), native.with_suffix(".o")
        self.command([self.compiler, native, "--input-kind", "native-ir", "--verify-native", "--receipt", verification])
        self.command([self.compiler, native, "--input-kind", "native-ir", "--emit", "obj", "--target", target, "-o", output])
        self.records.append({"profile": profile, "native_verification": identity(verification),
                             "object": identity(output), "native_execution_qualified": False})
        return module, native, verification, output

    def test_unlowered_calls_and_forged_bodies_fail_verification_and_emission(self):
        _, baseline, _ = self.imported("forgery-baseline", fixture(widths=(128,)))
        for fault in ("unlowered-call", "forged-body", "ordinary-provider"):
            mutant = copy.deepcopy(baseline)
            declaration = next(f for f in mutant["functions"] if f["name"] == "llvm.fshl.i128")
            if fault == "unlowered-call":
                function = next(f for f in mutant["functions"] if f["name"] == "fshl_128")
                pointer = len(mutant["types"])
                mutant["types"].append({"kind": "pointer", "address_space": 0})
                function["blocks"][0]["instructions"][-1]["operation"] = {
                    "op": "call", "callee": {"kind": "symbol", "ty": pointer, "name": declaration["name"]},
                    "signature": declaration["signature"], "args": [{"kind": "value", "id": i} for i in range(3)]}
            elif fault == "forged-body":
                declaration["entry"] = 0
                declaration["blocks"] = [{"id": 0, "instructions": [], "terminator": {
                    "op": "return", "value": {"kind": "int", "ty": declaration["signature"]["result"], "bits": "0"}}}]
            else:
                declaration["intrinsic"] = None
            path = self.directory / (fault + ".native.json")
            path.write_text(json.dumps(mutant, indent=2) + "\n")
            for action in (["--verify-native"], ["--emit", "obj", "--target", "x86_64-unknown-none", "-o", str(path) + ".o"]):
                result = self.command([self.compiler, path, "--input-kind", "native-ir", *action], success=False)
                self.assertNotEqual(result.returncode, 0, f"forged intrinsic accepted: {fault}")
                self.assertIn(b"intrinsic", result.stderr)
            self.assertFalse(Path(str(path) + ".o").exists())

    def test_semantic_graph_mutants_are_independently_well_typed(self):
        self.test_well_typed_graph_changes_cannot_pass_independent_source_correspondence()
        for fault in FAULTS:
            path = self.directory / (fault + ".native.json")
            self.command([self.compiler, path, "--input-kind", "native-ir", "--verify-native"])


class FunnelCollectorCustodyControls(unittest.TestCase):
    def test_candidate_and_compiled_artifacts_have_separate_preserved_paths(self):
        """Exercise the real collector paths with inert stand-ins; no native semantics."""
        retain = os.environ.get("OCORE_FUNNEL_CUSTODY_RETAIN")
        directory = Path(tempfile.mkdtemp(prefix="funnel-custody-", dir=retain))
        probe = FunnelNativeControls()
        probe.directory, probe.records = directory, []
        probe.compiler = directory / "not-executed-compiler"
        probe.library, probe.pin = directory / "not-loaded-library", "custody-only"
        probe.reader = type("CustodyOnlyReader", (), {
            "read": staticmethod(lambda path: {"custody_only_source": identity(path)})})()

        def candidate_import(path, *args, **kwargs):
            return {"custody_only_producer": "candidate", "source": identity(path)}

        def command(argv, success=True):
            argv = list(map(str, argv))
            if "-o" in argv:
                destination = Path(argv[argv.index("-o") + 1])
                if "--emit" in argv and argv[argv.index("--emit") + 1] == "mir":
                    destination.write_text(json.dumps({"custody_only_producer": "compiled",
                                                       "source": identity(argv[1])}) + "\n")
                else:
                    destination.write_bytes(b"custody-only stand-in; not an ELF object\n")
            elif "--receipt" in argv:
                Path(argv[argv.index("--receipt") + 1]).write_text("{\"custody_only\":true}\n")
            else:
                raise AssertionError("unexpected collector-only command")
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        probe.command = command
        corpus = directory / "collector-only-original-paths"
        for profile in PROFILES:
            original = corpus / profile / "multf3/original.ll"
            original.parent.mkdir(parents=True)
            original.write_bytes(b"; inert collector path stand-in, not an implementation\n")
        with patch.object(importer, "import_module", side_effect=candidate_import), \
             patch.dict(globals(), {"check_inventory": lambda *args: {"custody_only": True}}), \
             patch.dict(os.environ, {"OCORE_FUNNEL_MULTF3_ROOT": str(corpus)}):
            probe.test_independent_native_verification_and_real_object_emission()
            for profile in PROFILES:
                probe.emit_original_multf3(profile)
        candidates = [row["candidate_native"] for row in probe.records if "candidate_native" in row]
        compiled = [row["actual_compiler_output"] for row in probe.records if "actual_compiler_output" in row]
        candidate_after = [identity(row["path"]) for row in candidates]
        compiled_after = [identity(row["path"]) for row in compiled]
        self.custody_observations = {"directory": str(directory), "candidate_before": candidates,
                                     "candidate_after": candidate_after, "compiled_before": compiled,
                                     "compiled_after": compiled_after, "native_execution_performed": False}
        self.assertEqual(len(candidates), 7)
        self.assertEqual(len(compiled), 7)
        self.assertTrue({row["path"] for row in candidates}.isdisjoint(row["path"] for row in compiled),
                        "candidate and compiled artifact paths must be disjoint")
        self.assertEqual(candidate_after, candidates, "candidate evidence was overwritten")
        self.assertEqual(compiled_after, compiled, "compiled evidence was overwritten")


    def custody_finalizer_fixture(self, label):
        directory = Path(tempfile.mkdtemp(prefix="funnel-finalizer-",
                                         dir=os.environ.get("OCORE_FUNNEL_CUSTODY_RETAIN")))
        candidate, compiled = directory / "candidate.native.json", directory / "compiled.native.json"
        candidate.write_bytes(b"inert candidate custody fixture\n")
        compiled.write_bytes(b"inert compiled custody fixture\n")
        records = [{"candidate_native": identity(candidate), "actual_compiler_output": identity(compiled)}]
        collector = type("CustodyOnlyCollector", (), {
            "directory": directory, "records": records, "sources": [], "tools": [], "before": [],
            "commands": [{"custody_only_marker": label}]})
        FunnelSourceControls.tearDownClass.__func__(collector)
        baseline = json.loads((directory / "receipt.json").read_text())
        self.assertTrue(baseline["native_artifacts_preserved"])
        self.assertTrue(baseline["candidate_worker_only"])
        self.assertFalse(baseline["compiler_invoked"])
        self.assertFalse(baseline["compiler_freshness_verified"])
        self.assertEqual(baseline["native_artifact_errors"], [])
        return collector, candidate, compiled, baseline

    def test_teardown_retains_report_for_overwritten_native_artifact(self):
        collector, candidate, compiled, baseline = self.custody_finalizer_fixture("overwritten")
        candidate.write_bytes(b"changed inert candidate custody fixture\n")
        with self.assertRaisesRegex(AssertionError, "recorded candidate or compiled native artifact"):
            FunnelSourceControls.tearDownClass.__func__(collector)
        receipt = collector.directory / "receipt.json"
        report = json.loads(receipt.read_text())
        self.assertFalse(report["native_artifacts_preserved"])
        self.assertEqual(report["native_artifact_pins_before"], baseline["native_artifact_pins_before"])
        self.assertEqual(report["commands"], baseline["commands"])
        self.assertEqual(report["records"], baseline["records"])
        self.assertEqual(report["native_artifact_errors"], [])
        self.assertEqual(report["native_artifact_pins_after"], [identity(candidate), identity(compiled)])
        self.custody_observations = {"positive_baseline": baseline, "failure_report": identity(receipt),
                                     "retained_failure": report, "native_execution_performed": False}

    def test_teardown_retains_report_for_missing_native_artifact(self):
        collector, candidate, compiled, baseline = self.custody_finalizer_fixture("missing")
        compiled.unlink()
        with self.assertRaisesRegex(AssertionError, "recorded candidate or compiled native artifact"):
            FunnelSourceControls.tearDownClass.__func__(collector)
        receipt = collector.directory / "receipt.json"
        report = json.loads(receipt.read_text())
        self.assertFalse(report["native_artifacts_preserved"])
        self.assertEqual(report["native_artifact_pins_before"], baseline["native_artifact_pins_before"])
        self.assertEqual(report["commands"], baseline["commands"])
        self.assertEqual(report["records"], baseline["records"])
        self.assertEqual(report["native_artifact_pins_after"], [identity(candidate), None])
        self.assertEqual(len(report["native_artifact_errors"]), 1)
        error = report["native_artifact_errors"][0]
        self.assertEqual(error["path"], str(compiled.resolve()))
        self.assertEqual(error["expected"], baseline["native_artifact_pins_before"][1])
        self.assertEqual(error["error_type"], "FileNotFoundError")
        self.custody_observations = {"positive_baseline": baseline, "failure_report": identity(receipt),
                                     "retained_failure": report, "native_execution_performed": False}


if __name__ == "__main__":
    unittest.main()
