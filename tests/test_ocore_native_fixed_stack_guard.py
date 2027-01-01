"""The Linux guard is an unresolved provider obligation on every target."""
from copy import deepcopy
import hashlib
import json
import struct
import unittest

from scripts.okernel_native_codec import require_kernel_platform_object, require_kernel_platform_record
from tests import test_ocore_native_record_callback as baseline
from tests.ocore_llvm_source_inventory import check_inventory
from tests.test_ocore_llvm_fixed_stack_guard import source
from tests.test_ocore_native_eh_objects import Elf


class FixedGuardTests(unittest.TestCase):
    setUpClass = classmethod(baseline.NativeRecordCallbackTests.setUpClass.__func__)
    setUp = baseline.NativeRecordCallbackTests.setUp
    write = baseline.NativeRecordCallbackTests.write
    command = baseline.NativeRecordCallbackTests.command

    def compile_guard(self, arch):
        original = self.write(*source(arch))
        target = arch + "-unknown-none"
        path = self.directory / "guard.json"
        self.command(self.ocorec, original, "--input-kind", "llvm-ir", "--target", target,
                     "--tls-profile", baseline.TLS, "--llvm-library", self.library,
                     "--llvm-sha256", self.library_sha256, "--emit", "mir", "-o", path)
        module = json.loads(path.read_bytes())
        self.assertFalse(check_inventory(self.reader.read(original), module)["provider_resolution_complete"])
        return target, path, module

    def test_entry_and_return_retain_linux_dependencies(self):
        helper, guard = "__stack_chk_fail_local", "__stack_chk_guard"
        for arch, relocations in (
                ("x86_64", [(helper, 4, -4)]),
                ("aarch64", [(guard, 311, 0), (guard, 312, 0)] * 2 + [(helper, 283, 0)]),
                ("riscv64", [(guard, 20, 0), (guard, 20, 0), (helper, 19, 0)])):
            with self.subTest(arch=arch):
                target, path, module = self.compile_guard(arch)
                policy, = module["stack_protection"]
                expected = dict(policy["guard"], schema="ocore.linux-stack-guard/v1",
                                architecture=arch, execution_environment="linux_compatible_user_process_v1",
                                privilege="user_mode_only", function=policy["function"],
                                tls_profile="linux_elf_static_nonpreemptive_v1",
                                guard_source="fs:40" if arch == "x86_64" else guard,
                                failure_symbol=helper, provider_qualified=False)
                proof = self.directory / "receipt.json"
                args = [self.ocorec, path, "--input-kind", "native-ir"]
                self.command(*args, "--verify-native", "--receipt", proof)
                receipt = json.loads(proof.read_bytes())
                self.assertEqual(receipt["required_platform_interfaces"], [expected])
                self.assertIs(receipt["platform_resource_closure_complete"], False)
                obj = self.directory / "guard.o"
                self.command(*args, "--target", target, "--emit", "obj", "-o", obj)
                raw = obj.read_bytes()
                elf = Elf(raw)
                note, = [s for s in elf.sections if s["name"] == ".note.ocore.platform"]
                data = elf.section_data(note["index"])
                owner, length, kind = struct.unpack_from("<III", data)
                self.assertEqual((owner, kind, data[12:20]), (6, 1, b"Ocore\0\0\0"))
                self.assertEqual(json.loads(data[20:20+length]), expected)
                self.assertEqual(data[20+length:], bytes((-length) % 4))
                f = elf.named[policy["function"]]
                calls = []
                for _, row in sorted(elf.relocations[f["section"]].items()):
                    sym = elf.symbols[row["symbol"]]
                    if sym["name"] in (helper, guard):
                        calls.append((sym["name"], row["kind"], row["addend"]))
                        self.assertEqual(sym["section"], 0)
                        self.assertEqual(sym["other"], 2 if sym["name"] == helper else 0)
                self.assertEqual(calls, relocations)
                with self.assertRaisesRegex(ValueError, "platform"):
                    require_kernel_platform_object(raw)
                for item in (module, {"schema": expected["schema"]}, policy["guard"],
                             {"linux_stack_guard_function": policy["function"]}):
                    with self.assertRaisesRegex(ValueError, "platform"):
                        require_kernel_platform_record(item)
                packet = self.directory / "packet.json"
                component = dict(name="stack", unit_ids=["body"], dependencies=[],
                                 capture_sha256=module["provenance"]["input_sha256"])
                embedded = dict(component="stack", unit_id="body", native_ir=path.read_text(),
                                sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                packet.write_text(json.dumps(dict(format="ocore-native-module-set-v1", name="stack",
                                                 components=[component], modules=[embedded], target=module["target"],
                                                 symbol_inventory={})))
                for mode in ("ir", "obj"):
                    error = self.command(self.olangc, packet, "--native-runtime", "--native-runtime-output", mode,
                                         "--native-isa", target, "-o", self.directory / mode, status=1)
                    self.assertIn("requires verified Linux stack guard and failure providers", error)

    def test_mismatched_policy_or_storage_cannot_be_verified(self):
        for arch in ("x86_64", "riscv64", "aarch64"):
            _, path, module = self.compile_guard(arch)
            for change in range(12):
                with self.subTest(arch=arch, change=change):
                    doc = deepcopy(module)
                    policy, = doc["stack_protection"]
                    body, = [f for f in doc["functions"] if f["entry"] is not None]
                    inst = [i["operation"] for b in body["blocks"] for i in b["instructions"]]
                    start, end = [op for op in inst if op["op"] == "lifetime"]
                    if change == 0:
                        policy.pop("guard")
                    elif change == 1:
                        doc.pop("stack_protection")
                    elif change == 2:
                        doc["provenance"].pop("linux_stack_guard_function")
                    elif change == 3:
                        policy["guard"]["bytes"] += 8
                    elif change == 4:
                        policy["guard"]["allocation"] += 1
                    elif change == 5:
                        policy["guard"]["alignment"] = 16
                    elif change == 6:
                        doc["target"]["tls_profile"] = None
                    elif change == 7:
                        start["end"] = True
                    elif change == 8:
                        end["end"] = False
                    elif change == 9:
                        doc["target"]["data_layout"] = "e-p:64:64-i64:64"
                    elif change == 10:
                        policy["buffer_size"] = 16
                    else:
                        doc["elf_module_symbols"] = None
                    path.write_text(json.dumps(doc))
                    self.command(self.ocorec, path, "--input-kind", "native-ir", "--verify-native", status=1)
