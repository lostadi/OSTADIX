"""Callback requirements survive verification and emission, even without FS.

These synthetic inputs never link or execute a callback. No runtime, handler or
target provider is supplied. Both native compilers and pinned LLVM are required.
"""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import unittest

from scripts.okernel_native_codec import require_kernel_platform_object, require_kernel_platform_record
from tests import test_ocore_llvm_import as baseline
from tests.ocore_llvm_source_inventory import Reader, X86_LINUX_DATA_LAYOUT, check_inventory
from tests.test_ocore_llvm_protection_inventory import CALLBACK
from tests.test_ocore_native_eh_objects import Elf


TARGET = "x86_64-unknown-none"
TLS = "linux-elf-static-nonpreemptive-v1"
SLOT = "ptr addrspace(257) inttoptr (i64 760 to ptr addrspace(257))"
WITH_FS = (CALLBACK.replace("entry:\n", f"entry:\n  %first = load ptr, {SLOT}, align 8\n")
           .replace("[ %head, %entry ]", "[ %first, %entry ]")
           .replace("exit:\n", f"exit:\n  store ptr %other, {SLOT}, align 8\n"))


class NativeRecordCallbackTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)
        for name in ("ocorec", "olangc"):
            path = (os.environ.get("OCORE_TEST_" + name.upper()) or os.environ.get(name.upper())
                    or baseline.ROOT / "target/debug" / name)
            if not Path(path).is_file():
                raise RuntimeError(f"build {name} or set OCORE_TEST_{name.upper()}")
            setattr(cls, name, Path(path).resolve())

    def command(self, *argv, status=0):
        result = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, status, (argv, result.stderr))
        return result.stderr

    def compile_module(self, use_fs):
        source = self.write(WITH_FS if use_fs else CALLBACK, layout=X86_LINUX_DATA_LAYOUT)
        path = self.directory / ("mixed.json" if use_fs else "plain.json")
        self.command(self.ocorec, source, "--input-kind", "llvm-ir", "--target", TARGET,
                     "--tls-profile", TLS, "--llvm-library", self.library, "--llvm-sha256", self.library_sha256,
                     "--emit", "mir", "-o", path)
        module = json.loads(path.read_bytes())
        original = self.reader.read(source)
        self.assertFalse(check_inventory(original, module)["provider_resolution_complete"])
        self.assertEqual(len(original["x86_record_callbacks"]), 1)
        for key in ("x86_fs_reads", "x86_fs_stores"):
            self.assertEqual(len(original.get(key, [])), int(use_fs))
        return path, module

    def test_native_receipt_and_elf_preserve_unresolved_target(self):
        for use_fs in (False, True):
            with self.subTest(use_fs=use_fs):
                path, module = self.compile_module(use_fs)
                receipt, obj = path.with_suffix(".receipt"), path.with_suffix(".o")
                args = [self.ocorec, path, "--input-kind", "native-ir"]
                self.command(*args, "--verify-native", "--receipt", receipt)
                proof = json.loads(receipt.read_bytes())
                self.assertIs(proof["verified"], True)
                self.assertEqual(proof["module_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
                self.assertIs(proof["platform_resource_closure_complete"], False)
                p = module["provenance"]
                common = dict(architecture="x86_64", execution_environment="linux_compatible_user_process_v1",
                              privilege="user_mode_only", provider_qualified=False)
                thread = None
                if use_fs:
                    thread = dict(common, schema="ocore.x86-fs-thread-context/v2", address_space=257,
                                  fs_base_alignment=16, bytes_per_access=8, tls_profile=TLS.replace("-", "_"),
                                  reads=p["x86_fs_reads"], stores=p["x86_fs_stores"])
                expected = dict(common, schema="ocore.x86-record-callback/v1", target_abi="sysv_amd64_c_void_ptr",
                                target_endbr64_required=True, dynamic_targets_resolved=False,
                                sites=p["x86_record_callbacks"], thread_context=thread)
                self.assertEqual(json.dumps(proof["required_platform_interfaces"], sort_keys=True),
                                 json.dumps([expected], sort_keys=True))
                self.command(*args, "--target", TARGET, "--emit", "obj", "-o", obj)
                raw = obj.read_bytes()
                elf = Elf(raw)
                self.assertEqual(elf.machine, 62)
                note, = [s for s in elf.sections if s["name"] == ".note.ocore.platform"]
                self.assertEqual((note["kind"], note["flags"], note["alignment"]), (7, 2, 4))
                data = elf.section_data(note["index"])
                owner, size, kind = struct.unpack_from("<III", data)
                self.assertEqual((owner, kind, data[12:20]), (6, 1, b"Ocore\0\0\0"))
                self.assertEqual(data[20+size:], bytes((-size) % 4))
                self.assertEqual(json.dumps(json.loads(data[20:20+size]), sort_keys=True),
                                 json.dumps(expected, sort_keys=True))
                with self.assertRaisesRegex(ValueError, "platform"):
                    require_kernel_platform_object(raw)
                for record in (module, {"native_ir": path.read_text()}, expected):
                    with self.assertRaisesRegex(ValueError, "platform"):
                        require_kernel_platform_record(record)

    def test_ordinary_pointer_callback_cannot_close_a_module_set_or_change_routes(self):
        # No FS, syscall or undefined C symbol to trigger the older provider guards.
        path, module = self.compile_module(False)
        component = dict(name="records", unit_ids=["walk"], dependencies=[],
                         capture_sha256=module["provenance"]["input_sha256"])
        embedded = dict(component="records", unit_id="walk", native_ir=path.read_text(),
                        sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        packet = self.directory / "packet.json"
        packet.write_text(json.dumps(dict(format="ocore-native-module-set-v1", name="records",
                                         components=[component], modules=[embedded], target=module["target"],
                                         symbol_inventory={})))
        for kind in ("ir", "obj"):
            error = self.command(self.olangc, packet, "--native-runtime", "--native-runtime-output", kind,
                                 "--native-isa", TARGET, "-o", self.directory / kind, status=1)
            self.assertIn("requires resolved and verified dynamic x86 record callback targets", error)
        for target in ("aarch64-unknown-none", "riscv64-unknown-none", TARGET):
            options = ["--native-route", "mir"] if target == TARGET else []
            error = self.command(self.ocorec, path, "--input-kind", "native-ir", "--emit", "asm",
                                 "--target", target, *options, "-o", self.directory / "route.s", status=1)
            self.assertIn("native MIR route refused" if target == TARGET else "does not match", error)
            self.assertFalse((self.directory / "route.s").exists())

    def test_verifier_checks_the_only_permitted_call_and_its_loop(self):
        _, module = self.compile_module(False)
        for change in ("omitted", "duplicate", "moved", "owner", "CET", "SSP", "TLS", "target", "argument",
                       "effect", "variadic", "offset", "volatile", "before", "predicate", "backedge", "second"):
            altered = deepcopy(module)
            p = altered["provenance"]
            witness, = p["x86_record_callbacks"]
            fn, = altered["functions"]
            _, loop, dispatch, _ = fn["blocks"]
            rows = dispatch["instructions"]
            call = rows[3]["operation"]
            if change == "omitted":
                del p["x86_record_callbacks"]
            elif change == "duplicate":
                p["x86_record_callbacks"].append(witness)
            elif change == "moved":
                witness["site"]["source_instruction"] = 4
            elif change == "owner":
                witness["site"]["function"] = "other"
            elif change == "CET":
                del altered["x86_branch_protection"]
            elif change == "SSP":
                altered["stack_protection"][0]["buffer_size"] = 4
            elif change == "TLS":
                del altered["target"]["tls_profile"]
            elif change == "target":
                call["callee"]["id"] = 0
            elif change == "argument":
                call["args"][0]["id"] = 1
            elif change == "effect":
                call["control_effects"] = {"noreturn": True}
            elif change == "variadic":
                call["signature"]["variadic"] = True
            elif change == "offset":
                rows[4]["operation"]["offset"]["bits"] = "8"
            elif change == "volatile":
                rows[2]["operation"]["volatile"] = True
            elif change == "before":
                rows.insert(5, rows.pop(3))
            elif change == "predicate":
                rows[6]["operation"]["predicate"] = "ne"
            elif change == "backedge":
                loop["instructions"][0]["operation"]["incoming"][1]["value"]["id"] = 0
            else:
                # A second well-typed indirect call outside the authorized site.
                extra = deepcopy(rows[3])
                extra["operation"]["callee"]["id"] = 0
                extra["operation"]["args"][0]["id"] = 1
                loop["instructions"].append(extra)
            with self.subTest(change=change):
                path = self.directory / f"{change}.json"
                proof = path.with_suffix(".receipt")
                path.write_text(json.dumps(altered))
                error = self.command(self.ocorec, path, "--input-kind", "native-ir",
                                     "--verify-native", "--receipt", proof, status=1)
                self.assertIn("x86-64 CET", error)
                self.assertFalse(proof.exists())


if __name__ == "__main__":
    unittest.main()
