"""Check thread-register requirements on owned input and emitted objects."""
from copy import deepcopy
import json
import struct
import unittest

from tests import test_ocore_native_frame_address as frames
from tests.test_ocore_llvm_thread_pointer import source, TLS
from tests.test_ocore_native_eh_objects import Elf


class ThreadPointerContractTests(unittest.TestCase):
    setUpClass = classmethod(frames.NativeFrameAddressTests.setUpClass.__func__)
    setUp = frames.NativeFrameAddressTests.setUp
    write = frames.NativeFrameAddressTests.write
    command = frames.NativeFrameAddressTests.command

    def compile_input(self, rv):
        path = self.directory / "module.json"
        target = ("riscv64" if rv else "aarch64") + "-unknown-none"
        self.command(self.write(*source(rv)), "llvm-ir", "--target", target,
                     "--tls-profile", TLS, "--llvm-library", self.library,
                     "--llvm-sha256", self.library_sha256, "--emit", "mir", "-o", path)
        return path, target, json.loads(path.read_bytes())

    def test_external_requirement_survives_without_an_undefined_symbol(self):
        for rv in (False, True):
            path, target, _ = self.compile_input(rv)
            receipt = self.directory / "receipt.json"
            self.command(path, "native-ir", "--verify-native", "--receipt", receipt)
            proof = json.loads(receipt.read_bytes())
            self.assertIs(proof["platform_resource_closure_complete"], False)
            requirement, = proof["required_platform_interfaces"]
            self.assertEqual(requirement, dict(
                schema="ocore.linux-thread-pointer/v1", architecture="riscv64" if rv else "aarch64",
                execution_environment="linux_compatible_user_process_v1", privilege="user_mode_only",
                tls_profile="linux_elf_static_nonpreemptive_v1", function="observe_tp",
                block=0, instruction=0, result=0, provider_qualified=False,
                source="riscv64_llvm_read_register_tp" if rv else "aarch64_llvm_thread_pointer",
                intrinsic="llvm.read_register.i64" if rv else "llvm.thread.pointer.p0",
                register="tp" if rv else "tpidr_el0"))
            obj = self.directory / "read.o"
            self.command(path, "native-ir", "--target", target, "--emit", "obj", "-o", obj)
            elf = Elf(obj.read_bytes())
            self.assertFalse([s for s in elf.named.values() if not s["section"] and s["name"]])
            note, = [s for s in elf.sections if s["name"] == ".note.ocore.platform"]
            self.assertEqual((note["kind"], note["flags"], note["alignment"]), (7, 2, 4))
            payload = json.dumps(requirement, separators=(",", ":")).encode()
            expected = struct.pack("<III", 6, len(payload), 1) + b"Ocore\0\0\0" + payload
            self.assertEqual(elf.section_data(note["index"]), expected + bytes(-len(payload) % 4))

    def test_unsupported_profiles_and_missing_or_rebound_sites_fail_before_emission(self):
        for rv in (False, True):
            _, target, original = self.compile_input(rv)
            rv_metadata = ("metadata-id", "missing-attrs") if rv else ()
            for case in (*rv_metadata, "tls", "atomic", "syscall", "wide", "float", "cpu", "features", "triple", "abi",
                         "layout", "variadic", "intrinsic", "alignment", "missing-read", "missing-declaration",
                         "duplicate", "late", "result", "register", "source", "unknown",
                         "decl-abi", "site", "opcode", "span", "renumber"):
                with self.subTest(target=target, change=case):
                    module = deepcopy(original)
                    profile = module["target"]
                    owner, decl = module["functions"]
                    instructions = owner["blocks"][0]["instructions"]
                    read = instructions[0]
                    if case == "tls":
                        del profile["tls_profile"]
                    elif case == "atomic":
                        profile["atomic_profile"] = "coherent_ram_v1"
                    elif case == "syscall":
                        profile["linux_syscall_profile"] = "linux_user_raw_v1"
                    elif case == "wide":
                        profile["wide_volatile_profile"] = "ordinary_ram_split_v1"
                    elif case == "float":
                        profile["strict_fp_profile"] = "scalar_dynamic_mul_v1"
                    elif case == "cpu":
                        owner["source_abi"]["target_cpu"] = "generic-other"
                    elif case == "features":
                        owner["source_abi"]["target_features"] += ",+v"
                    elif case == "triple":
                        profile["triple"] = profile["triple"].replace("gnu", "musl")
                    elif case == "abi":
                        profile["abi"] = "lp64"
                    elif case == "layout":
                        profile["data_layout"] += "-p1:64:64"
                    elif case == "variadic":
                        owner["signature"]["variadic"] = True
                    elif case == "intrinsic":
                        decl["intrinsic"] = None
                    elif case == "alignment":
                        decl["alignment"] = 16
                    elif case == "missing-read":
                        module["functions"].remove(owner)
                    elif case == "missing-declaration":
                        module["functions"].remove(decl)
                    elif case == "duplicate":
                        copy = deepcopy(owner)
                        copy["name"] += "_second"
                        module["functions"].append(copy)
                    elif case == "late":
                        instructions.insert(0, dict(result=dict(id=2, ty=0),
                                                    operation=dict(op="alloca", size=8, alignment=8)))
                    elif case == "metadata-id":
                        decl["params"][0]["id"] = 99
                    elif case == "missing-attrs":
                        decl["signature"]["param_attributes"] = []
                    elif case == "decl-abi":
                        decl["source_abi"] = dict(target_cpu="haswell")
                    elif case == "renumber":
                        read["result"]["id"] = 65431
                        if rv:
                            instructions[1]["operation"]["value"]["id"] = 65431
                        else:
                            owner["blocks"][0]["terminator"]["value"]["id"] = 65431
                    elif case in ("site", "opcode", "span"):
                        debug = module["provenance"]["debug_metadata_source"]
                        row = debug["functions"][0]["blocks"][0]["instructions"][0]
                        row.update(dict(site={"intrinsic": None}, opcode={"opcode": 1},
                                        span={"instruction_count": 0})[case])
                    elif case == "result":
                        read["result"]["ty"] = 0 if rv else 1
                    elif case == "register":
                        read["operation"]["register"] = "sp"
                    elif case == "source":
                        read["operation"]["source"] = ("aarch64_llvm_thread_pointer" if rv
                                                       else "riscv64_llvm_read_register_tp")
                    elif case == "unknown":
                        read["operation"]["source"] = "read_register"
                    else:
                        self.fail(case)
                    altered = self.directory / "altered.json"
                    altered.write_text(json.dumps(module))
                    receipt, obj = self.directory / "invalid-proof.json", self.directory / "invalid.o"
                    self.command(altered, "native-ir", "--verify-native", "--receipt", receipt, status=1)
                    self.assertFalse(receipt.exists())
                    self.command(altered, "native-ir", "--target", target, "--emit", "obj", "-o", obj, status=1)
                    self.assertFalse(obj.exists())
