"""The raw signal mask operation and the protected frame need separate providers."""
from copy import deepcopy
import hashlib
import json
import struct
import unittest

from scripts.okernel_native_codec import require_kernel_platform_object
from tests import test_ocore_native_record_callback as baseline
from tests.ocore_llvm_source_inventory import check_inventory
from tests.test_ocore_llvm_sigmask_inventory import source
from tests.test_ocore_native_eh_objects import Elf

TARGETS = ("x86_64", "aarch64", "riscv64")


class SignalMaskTests(unittest.TestCase):
    setUpClass = classmethod(baseline.NativeRecordCallbackTests.setUpClass.__func__)
    setUp = baseline.NativeRecordCallbackTests.setUp
    write = baseline.NativeRecordCallbackTests.write
    command = baseline.NativeRecordCallbackTests.command

    def compile_mask(self, arch):
        original = self.write(*source(arch))
        target = arch + "-unknown-none"
        path = self.directory / (arch + ".json")
        self.command(self.ocorec, original, "--input-kind", "llvm-ir", "--target", target,
                     "--tls-profile", baseline.TLS, "--linux-syscall-profile", "linux-user-raw-v1",
                     "--llvm-library", self.library, "--llvm-sha256", self.library_sha256,
                     "--emit", "mir", "-o", path)
        module = json.loads(path.read_bytes())
        self.assertFalse(check_inventory(self.reader.read(original), module)["provider_resolution_complete"])
        return target, path, module

    def test_receipt_and_elf_keep_both_platform_dependencies(self):
        for arch in TARGETS:
            with self.subTest(arch=arch):
                target, path, module = self.compile_mask(arch)
                receipt = path.with_suffix(".receipt")
                args = [self.ocorec, path, "--input-kind", "native-ir"]
                self.command(*args, "--verify-native", "--receipt", receipt)
                record = json.loads(receipt.read_bytes())
                self.assertIs(record["platform_resource_closure_complete"], False)
                guard, = record["required_platform_interfaces"]
                self.assertEqual(guard["schema"], "ocore.linux-stack-guard/v1")
                self.assertEqual(guard["bytes"], 128)
                self.assertIs(guard["provider_qualified"], False)
                syscall = guard["syscall"]
                self.assertEqual(syscall["profile"], "linux_user_raw_v1")
                self.assertEqual(syscall["architecture"], arch)
                self.assertEqual(syscall["sites"], [
                    dict(function="entry", block=3, instruction=3 if arch == "x86_64" else 4,
                         arity=4, constant_number="14" if arch == "x86_64" else "135")])
                obj = path.with_suffix(".o")
                self.command(*args, "--target", target, "--emit", "obj", "-o", obj)
                raw = obj.read_bytes()
                elf = Elf(raw)
                note, = [s for s in elf.sections if s["name"] == ".note.ocore.platform"]
                data = elf.section_data(note["index"])
                name, size, kind = struct.unpack_from("<III", data)
                self.assertEqual((name, kind, data[12:20]), (6, 1, b"Ocore\0\0\0"))
                self.assertEqual(json.loads(data[20:20+size]), guard)
                with self.assertRaisesRegex(ValueError, "platform"):
                    require_kernel_platform_object(raw)
                packet = path.with_suffix(".packet")
                component = dict(name="mask", unit_ids=["body"], dependencies=[],
                                 capture_sha256=module["provenance"]["input_sha256"])
                embedded = dict(component="mask", unit_id="body", native_ir=path.read_text(),
                                sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                packet.write_text(json.dumps(dict(format="ocore-native-module-set-v1", name="mask",
                                                 components=[component], modules=[embedded], target=module["target"],
                                                 symbol_inventory={})))
                for mode in ("ir", "obj"):
                    error = self.command(self.olangc, packet, "--native-runtime", "--native-runtime-output", mode,
                                         "--native-isa", target, "-o", self.directory / mode, status=1)
                    self.assertIn("requires verified Linux stack guard and failure providers", error)

    def test_embedded_frontend_rejects_altered_mask_flow(self):
        for arch in TARGETS:
            body, triple, layout = source(arch)
            for old, new in (("sspstrong ", ""), ("icmp eq ptr", "icmp ne ptr"),
                             ("6442450944", "6442450945"), ("%slot, %copy", "%input, %copy"),
                             ("i64 %new, i64 %old", "i64 %old, i64 %new"), ("icmp ugt", "icmp ult"),
                             ("store i64 %filtered", "store i64 %word2"), ("ret i32 %value", "ret i32 %status")):
                with self.subTest(arch=arch, change=old):
                    self.assertIn(old, body)
                    path = self.write(body.replace(old, new), triple, layout)
                    self.command(self.ocorec, path, "--input-kind", "llvm-ir", "--target", arch + "-unknown-none",
                                 "--tls-profile", baseline.TLS, "--linux-syscall-profile", "linux-user-raw-v1",
                                 "--llvm-library", self.library, "--llvm-sha256", self.library_sha256,
                                 "--emit", "mir", "-o", self.directory / "invalid.json", status=1)

    def test_verifier_binds_argument_order_storage_and_result(self):
        def mutations(module):
            fn, = [f for f in module["functions"] if f["entry"] is not None]
            start, check, copy, exit_block = fn["blocks"]
            def op(block, pos):
                return block["instructions"][pos]["operation"]
            call = op(exit_block, -6)
            yield fn, "source_abi", None
            yield start["terminator"], "on_true", 2
            yield op(start, 2), "predicate", "ne"
            yield op(check, 1)["rhs"], "bits", "0"
            yield op(copy, 0)["source"], "id", 2
            yield op(copy, 2)["rhs"], "bits", "1"
            yield op(copy, 3)["value"], "id", 8
            yield op(exit_block, 0)["incoming"][0]["value"], "id", 1
            yield call["arguments"], 1, deepcopy(call["arguments"][2])
            yield call["arguments"][3], "bits", "16"
            yield call["number"], "bits", "202"
            yield call["source"], "attributes", []
            yield call["source"], "srcloc", None
            yield call["source"]["constraints"], 2, 0
            yield call["source"]["site"], "source_instruction", 0
            yield op(exit_block, -4), "predicate", "ult"
            yield op(exit_block, -3), "flags", []
            yield op(exit_block, -2), "on_false", op(exit_block, -2)["on_true"]
            yield exit_block["terminator"], "value", dict(kind="value", id=0)
        for arch in TARGETS:
            _, path, module = self.compile_mask(arch)
            for index, (row, key, value) in enumerate(mutations(module)):
                with self.subTest(arch=arch, change=index):
                    previous = row[key]
                    self.assertNotEqual(previous, value)
                    row[key] = value
                    path.write_text(json.dumps(module))
                    row[key] = previous
                    self.command(self.ocorec, path, "--input-kind", "native-ir", "--verify-native", status=1)
