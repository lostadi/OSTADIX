"""Check the joint callback and thread dependency, including cold call sites."""
from copy import deepcopy
import hashlib
import json
import struct
import unittest

from scripts.okernel_native_codec import require_kernel_platform_object, require_kernel_platform_record
from tests import test_ocore_native_record_callback as baseline
from tests.ocore_llvm_source_inventory import check_inventory
from tests.test_ocore_llvm_linux_record_callback import source
from tests.test_ocore_native_eh_objects import Elf


class LinuxRecordCallbackTests(unittest.TestCase):
    setUpClass = classmethod(baseline.NativeRecordCallbackTests.setUpClass.__func__)
    setUp = baseline.NativeRecordCallbackTests.setUp
    write = baseline.NativeRecordCallbackTests.write
    command = baseline.NativeRecordCallbackTests.command

    def compile_module(self, rv):
        original = self.write(*source(rv))
        target = ("riscv64" if rv else "aarch64") + "-unknown-none"
        path = self.directory / "module.json"
        self.command(self.ocorec, original, "--input-kind", "llvm-ir", "--target", target,
                     "--tls-profile", baseline.TLS, "--llvm-library", self.library,
                     "--llvm-sha256", self.library_sha256, "--emit", "mir", "-o", path)
        module = json.loads(path.read_bytes())
        self.assertFalse(check_inventory(self.reader.read(original), module)["provider_resolution_complete"])
        return target, path, module

    def test_both_dependencies_survive_verification_emission_and_module_set_admission(self):
        for rv in (False, True):
            target, path, module = self.compile_module(rv)
            args = [self.ocorec, path, "--input-kind", "native-ir"]
            proof, obj = self.directory / "proof.json", self.directory / "walk.o"
            self.command(*args, "--verify-native", "--receipt", proof)
            receipt = json.loads(proof.read_bytes())
            self.assertFalse(receipt["platform_resource_closure_complete"])
            arch = target.split("-")[0]
            common = dict(architecture=arch, execution_environment="linux_compatible_user_process_v1",
                          privilege="user_mode_only", provider_qualified=False)
            thread = dict(common, schema="ocore.linux-thread-pointer/v1", function="walk",
                          block=0, instruction=0, result=2, tls_profile="linux_elf_static_nonpreemptive_v1",
                          source="riscv64_llvm_read_register_tp" if rv else "aarch64_llvm_thread_pointer",
                          intrinsic="llvm.read_register.i64" if rv else "llvm.thread.pointer.p0",
                          register="tp" if rv else "tpidr_el0")
            start = 4 if rv else 3
            site = dict(profile=arch + "_linux_record_callback_v1", instruction=3,
                        site=dict(function="walk", block=2, source_instruction=3), record=start,
                        callee=start+1, argument_address=start+2, argument=start+3,
                        next_address=start+4, next=start+5)
            expected = dict(common, schema="ocore.linux-record-callback/v1",
                            target_abi="lp64d_c_void_ptr" if rv else "aapcs64_c_void_ptr",
                            sites=[site], dynamic_targets_resolved=False, thread_context=thread)
            self.assertEqual(receipt["required_platform_interfaces"], [expected])
            self.command(*args, "--target", target, "--emit", "obj", "-o", obj)
            raw = obj.read_bytes()
            elf = Elf(raw)
            self.assertFalse([s for s in elf.named.values() if not s["section"] and s["name"]])
            note, = [s for s in elf.sections if s["name"] == ".note.ocore.platform"]
            self.assertEqual((note["kind"], note["flags"], note["alignment"]), (7, 2, 4))
            data = elf.section_data(note["index"])
            owner, size, kind = struct.unpack_from("<III", data)
            self.assertEqual((owner, kind, data[12:20]), (6, 1, b"Ocore\0\0\0"))
            self.assertEqual(data[20+size:], bytes((-size) % 4))
            self.assertEqual(json.loads(data[20:20+size]), expected)
            with self.assertRaisesRegex(ValueError, "platform"):
                require_kernel_platform_object(raw)
            with self.assertRaisesRegex(ValueError, "platform"):
                require_kernel_platform_record(expected)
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
                                     "--native-isa", target, "-o", self.directory / kind, status=1)
                self.assertIn("requires resolved and verified dynamic Linux record callback targets", error)
            for other in (target, "x86_64-unknown-none", "aarch64-unknown-none" if rv else "riscv64-unknown-none"):
                options = ["--native-route", "mir"] if other == target else []
                error = self.command(*args, "--emit", "asm", "--target", other, *options,
                                     "-o", self.directory / "route.s", status=1)
                self.assertIn("native MIR route refused" if other == target else "does not match", error)
                self.assertFalse((self.directory / "route.s").exists())

    def test_unbound_witness_and_changed_loop_fail_before_object_or_receipt(self):
        for rv in (False, True):
            target, _, original = self.compile_module(rv)
            for case in ("missing", "missing-both", "duplicate", "owner", "other-abi", "x86", "mixed",
                         "missing-ssp", "wrong-ssp", "no-tls", "other-register", "source-site", "call-site",
                         "result", "next", "callback", "arg", "snapshotted", "offset", "load", "edge", "extra", "callees"):
                with self.subTest(target=target, change=case):
                    module = deepcopy(original)
                    p = module["provenance"]
                    w, = p["linux_record_callbacks"]
                    fn = next(f for f in module["functions"] if f["name"] == "walk")
                    entry, loop, dispatch, _ = fn["blocks"]
                    rows = dispatch["instructions"]
                    call = rows[3]["operation"]
                    if case in ("missing", "missing-both"):
                        del p["linux_record_callbacks"]
                        if case == "missing-both":
                            module["stack_protection"] = []
                    elif case == "duplicate":
                        p["linux_record_callbacks"].append(w)
                    elif case == "owner":
                        w["site"]["function"] = "other"
                    elif case == "other-abi":
                        w["profile"] = ("aarch64" if rv else "riscv64") + "_linux_record_callback_v1"
                    elif case in ("x86", "mixed"):
                        p["x86_record_callbacks"] = [dict(w, profile="x86_64_linux_record_callback_v1")]
                        if case == "x86":
                            del p["linux_record_callbacks"]
                    elif case == "missing-ssp":
                        module["stack_protection"] = []
                    elif case == "wrong-ssp":
                        module["stack_protection"][0]["buffer_size"] = 4
                    elif case == "no-tls":
                        del module["target"]["tls_profile"]
                    elif case == "other-register":
                        entry["instructions"][0]["operation"]["source"] = (
                            "aarch64_llvm_thread_pointer" if rv else "riscv64_llvm_read_register_tp")
                    elif case == "source-site":
                        w["site"]["source_instruction"] = 2
                    elif case == "call-site":
                        w["instruction"] = 4
                    elif case == "result":
                        w["argument"] = 0
                    elif case == "next":
                        w["next"] = 1
                    elif case == "callback":
                        call["callee"]["id"] = 0
                    elif case == "arg":
                        call["args"][0]["id"] = 1
                    elif case == "snapshotted":
                        rows.insert(5, rows.pop(3))
                    elif case == "offset":
                        rows[4]["operation"]["offset"]["bits"] = "8"
                    elif case == "load":
                        rows[5]["operation"]["volatile"] = True
                    elif case == "edge":
                        loop["instructions"][0]["operation"]["incoming"][1]["value"]["id"] = 0
                    elif case == "callees":
                        site = dict(w["site"], instruction=3, instruction_count=1)
                        fn["call_target_constraints"] = [dict(site=site, callees=[])]
                    elif case == "extra":
                        extra = deepcopy(rows[3])
                        extra["operation"]["callee"]["id"] = 0
                        extra["operation"]["args"][0]["id"] = 1
                        loop["instructions"].append(extra)
                    else:
                        self.fail(case)
                    altered = self.directory / f"{case}.json"
                    altered.write_text(json.dumps(module))
                    args = [self.ocorec, altered, "--input-kind", "native-ir"]
                    proof = altered.with_suffix(".receipt")
                    obj = altered.with_suffix(".o")
                    for dest, flags in [(proof, ["--verify-native", "--receipt"]),
                                        (obj, ["--target", target, "--emit", "obj", "-o"])]:
                        message = self.command(*args, *flags, dest, status=1)
                        self.assertIn("error:", message)
                        self.assertNotIn("panicked", message)
                        self.assertFalse(dest.exists())
