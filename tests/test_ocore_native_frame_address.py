"""Verify fixed frame observers and decode their ELF transfer and unwind records.

Every input is synthetic. The two target objects are inspected without loading
foreign code into the host or supplying a runtime or hidden sibling.
"""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import unittest

from tests import test_ocore_llvm_import as baseline
from tests.ocore_llvm_source_inventory import Reader, check_inventory
from tests.test_ocore_llvm_protection_inventory import frame_source
from tests.test_ocore_native_eh_objects import Elf, dwarf_frames


class NativeFrameAddressTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)
        cls.compiler = Path(os.environ.get("OCORE_TEST_OCOREC") or os.environ.get("OCOREC")
                            or baseline.ROOT / "target/debug/ocorec").resolve(strict=True)

    def command(self, path, kind, *args, status=0):
        result = subprocess.run([self.compiler, path, "--input-kind", kind, *args],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, status, result.stderr)
        if status:
            self.assertIn("error:", result.stderr)
            self.assertNotIn("panicked", result.stderr)

    def compile_input(self, rv, tls):
        source = self.write(*frame_source(rv))
        path = self.directory / "module.json"
        target = ("riscv64" if rv else "aarch64") + "-unknown-none"
        flags = ["--tls-profile", "linux-elf-static-nonpreemptive-v1"] if tls else []
        self.command(source, "llvm-ir", "--target", target, *flags, "--llvm-library", self.library,
                     "--llvm-sha256", self.library_sha256, "--emit", "mir", "-o", path)
        module = json.loads(path.read_bytes())
        self.assertFalse(check_inventory(self.reader.read(source), module)["provider_resolution_complete"])
        receipt = self.directory / "proof.json"
        self.command(path, "native-ir", "--verify-native", "--receipt", receipt)
        proof = json.loads(receipt.read_bytes())
        self.assertIs(proof["verified"], True)
        self.assertEqual(proof["module_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        return path, target, module

    def test_frame_and_hidden_sibling_relocation(self):
        for rv in (False, True):
            isa = "riscv64" if rv else "aarch64"
            for tls in (False, True):
                with self.subTest(isa=isa, tls=tls):
                    path, target, _ = self.compile_input(rv, tls)
                    obj = self.directory / f"{isa}-{tls}.o"
                    self.command(path, "native-ir", "--target", target, "--emit", "obj", "-o", obj)
                    elf = Elf(obj.read_bytes())
                    self.assertEqual(elf.machine, 243 if rv else 183)
                    owner = elf.named["wrapper"]
                    other = elf.named["other"]
                    section = owner["section"]
                    self.assertEqual(elf.sections[section]["name"], ".text")
                    self.assertEqual((owner["info"], owner["value"]), (18, 0))
                    self.assertEqual((other["info"], other["other"], other["section"]), (16, 2, 0))
                    self.assertNotIn("llvm.frameaddress.p0", elf.named)
                    # A64 stores x29 and x30 below SP, forwards x29 in x1 and
                    # pops both before B. RV64 saves ra and s0, sets s0=entry
                    # SP, copies it into a1 and restores both before AUIPC/JR.
                    text = bytes.fromhex("4111 06e4 22e0 0008 a285 a260 0264 4101 17030000 67000300" if rv
                                         else "fd7bbfa9 fd030091 e1031daa fd7bc1a8 00000014")
                    self.assertEqual(elf.section_data(section), text)
                    self.assertEqual(owner["size"], len(text))
                    self.assertEqual(set(elf.relocations[section]), {16})
                    transfer = elf.relocation(section, 16, 19 if rv else 282)
                    self.assertEqual((elf.symbols[transfer["symbol"]], transfer["addend"]), (other, 0))
                    frame, = dwarf_frames(elf, isa)
                    self.assertEqual((frame["code_section"], frame["start"], frame["size"]), (section, 0, len(text)))
                    self.check_cfi(frame, rv)

    def check_cfi(self, frame, rv):
        fp, link, sp = (8, 1, 2) if rv else (29, 30, 31)
        self.assertEqual(frame["cie"]["return_register"], link)
        same, saved_fp, saved_link = ("same", 0), ("offset", -16), ("offset", -8)

        def state(reg, offset, first=same, second=same):
            return dict(cfa=(reg, offset), rules={fp: first, link: second})

        rows = {0: state(sp, 0), 16: state(sp, 0)}
        if rv:
            rows.update({2: state(sp, 16), 4: state(sp, 16, same, saved_link),
                         6: state(sp, 16, saved_fp, saved_link), 8: state(fp, 0, saved_fp, saved_link),
                         12: state(sp, 16, saved_fp), 14: state(sp, 16)})
        else:
            rows.update({4: state(sp, 16, saved_fp, saved_link), 8: state(fp, 16, saved_fp, saved_link)})
        self.assertEqual(frame["rows"], rows)

    def test_native_verifier_rejects_changed_frame_transfer(self):
        for rv in (False, True):
            _, target, original = self.compile_input(rv, True)
            for case in ("depth", "depth-type", "missing", "result", "wrong-arg", "swap", "declaration",
                         "extra-call", "terminator", "wrong-linkage", "visible", "fast", "variadic", "noreturn",
                         "callee-effect", "caller-effect", "invalid-intrinsic", "wrong-width", "extension",
                         "intrinsic-extension", "signature", "cpu", "callee-abi", "features", "layout", "triple",
                         "abi", "no-ssp", "size", "strict", "mixed-protection", "read-kind", "missing-abi",
                         "atomic", "wide-volatile", "caller-align", "sibling-align", "intrinsic-align",
                         "intrinsic-abi", "empty-slots", "orphan", "extra-symbol", "unbound-argument"):
                module = deepcopy(original)
                owner, sibling, intrinsic = module["functions"]
                body = owner["blocks"][0]
                read, transfer = body["instructions"]
                operation, call = read["operation"], transfer["operation"]
                args, profile = call["args"], module["target"]
                effect = dict(returns_twice=False, noreturn=True)

                def features():
                    for fn in (owner, sibling):
                        fn["source_abi"]["target_features"] = "+bogus"

                def orphan():
                    # A frameaddress declaration with no observation must also
                    # fail when the remaining direct call is otherwise valid.
                    body["instructions"].pop(0)
                    args[1]["id"] = 0
                    module["provenance"].pop("debug_metadata_source")
                    module["provenance"].pop("noalias_metadata_source", None)

                edits = {
                    "atomic": lambda: profile.update(atomic_profile="coherent_ram_v1"),
                    "wide-volatile": lambda: profile.update(wide_volatile_profile="ordinary_ram_split_v1"),
                    "caller-align": lambda: owner.update(alignment=16),
                    "sibling-align": lambda: sibling.update(alignment=16),
                    "intrinsic-align": lambda: intrinsic.update(alignment=16),
                    "intrinsic-abi": lambda: intrinsic.update(source_abi=owner["source_abi"]),
                    "empty-slots": lambda: owner["signature"].update(param_attributes=[]),
                    "orphan": orphan,
                    "extra-symbol": lambda: module["functions"].append(dict(sibling, name="second_sibling")),
                    "unbound-argument": lambda: args[0].update(id=2),
                    "depth": lambda: operation.update(depth=1),
                    "depth-type": lambda: operation.update(depth=False),
                    "missing": lambda: module["functions"].pop(),
                    "result": lambda: read.update(result=None),
                    "wrong-arg": lambda: args[1].update(id=0),
                    "swap": args.reverse,
                    "declaration": lambda: sibling.update(linkage="weak"),
                    "extra-call": lambda: body["instructions"].append(deepcopy(transfer)),
                    "terminator": lambda: body.update(terminator=dict(op="unreachable")),
                    "wrong-linkage": lambda: owner.update(visibility="hidden"),
                    "visible": lambda: sibling.update(visibility="default"),
                    "fast": lambda: owner["signature"].update(abi="fast"),
                    "variadic": lambda: owner["signature"].update(variadic=True),
                    "noreturn": lambda: call.update(control_effects=effect),
                    "callee-effect": lambda: sibling.update(control_effects=effect),
                    "caller-effect": lambda: owner.update(control_effects=effect),
                    "invalid-intrinsic": lambda: intrinsic.update(intrinsic=None),
                    "wrong-width": lambda: module["types"][intrinsic["signature"]["params"][0]].update(bits=64),
                    "extension": lambda: owner["signature"].update(param_attributes=[[], [] if rv else ["signext"]]),
                    "intrinsic-extension": lambda: intrinsic["signature"].update(param_attributes=[["signext"]]),
                    "signature": lambda: call["signature"].update(variadic=True),
                    "cpu": lambda: owner["source_abi"].update(target_cpu="native"),
                    "callee-abi": lambda: sibling["source_abi"].update(target_cpu="native"),
                    "features": features,
                    "layout": lambda: profile.update(data_layout=profile["data_layout"].replace("i64:64", "i64:32")),
                    "triple": lambda: profile.update(triple=profile["triple"].replace("linux", "other")),
                    "abi": lambda: profile.update(abi="lp64"),
                    "no-ssp": lambda: module.pop("stack_protection"),
                    "size": lambda: module["stack_protection"][0].update(buffer_size=16),
                    "strict": lambda: profile.pop("strict_fp_profile"),
                    "mixed-protection": lambda: module.update(x86_branch_protection=dict(
                        cf_protection_branch=1, cf_protection_return=1)),
                    "read-kind": lambda: read.update(operation=dict(op="x86_frame_stack_pointer", srcloc=1)),
                    "missing-abi": lambda: owner.pop("source_abi"),
                }
                edits[case]()
                with self.subTest(target=target, change=case):
                    altered = self.directory / "changed.json"
                    altered.write_text(json.dumps(module))
                    self.assertNotEqual(altered.read_text(), json.dumps(original))
                    receipt = self.directory / "rejected.json"
                    self.command(altered, "native-ir", "--verify-native", "--receipt", receipt, status=1)
                    self.assertFalse(receipt.exists())
                    obj = self.directory / "rejected.o"
                    self.command(altered, "native-ir", "--target", target, "--emit", "obj", "-o", obj, status=1)
                    self.assertFalse(obj.exists())
