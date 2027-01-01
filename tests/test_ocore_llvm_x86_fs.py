"""Source, MIR and object checks. No thread state is accessed."""
import copy
import unittest

from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory

LAYOUT = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
POINTER = "ptr addrspace(257) inttoptr (i64 48 to ptr addrspace(257))"
LOAD = "load i64, " + POINTER + ", align 16"
BODY = f"""define i64 @two() {{
  %a = {LOAD}
  %b = {LOAD.replace("48", "56").replace("16", "8")}
  %sum = xor i64 %a, %b
  ret i64 %sum
}}
"""
ROTATE = """define ptr @mix(ptr %other, ptr %input) strictfp {
  %bits = ptrtoint ptr %input to i64
  %guard = LOAD
  %mixed = xor i64 %guard, %bits
  %pointer = inttoptr i64 %mixed to ptr
  %rot = tail call ptr asm "rol $$2*8+1, $0", "=r,0,~{dirflag},~{fpsr},~{flags}"(ptr %pointer) nounwind strictfp memory(none), !srcloc !0
  ret ptr %rot
}
!0 = !{i64 2149275673}
""".replace("LOAD", LOAD)


class X86FsTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def candidate(self, path, **kwargs):
        return baseline.importer.import_module(
            path, library_path=self.library, expected_sha256=self.library_sha256, **kwargs)

    def test_direct_fs_to_rotate_edges_are_bound_only_when_present(self):
        swapped = ROTATE.replace(f"%bits = ptrtoint ptr %input to i64\n  %guard = {LOAD}",
                                 f"%guard = {LOAD}\n  %bits = ptrtoint ptr %input to i64")
        for body in (ROTATE, swapped.replace("%guard, %bits", "%bits, %guard")):
            source = self.write(body, layout=LAYOUT)
            for path in (source, self.bitcode(source)):
                original, module = self.reader.read(path), self.candidate(path)
                link, = original["x86_fs_rotate_inputs"]
                self.assertEqual(link["parameter"], 1)
                self.assertEqual(link["prefix"], [2, 3, 4, 5])
                self.assertEqual(link["load"], 3 if body == ROTATE else 2)
                self.assertFalse(check_inventory(original, module)["provider_resolution_complete"])
                for change in ("argument", "formal-order", "xor-left", "xor-right", "xor-order",
                               "flags", "cast", "result-id", "operand-type"):
                    bad = copy.deepcopy(module)
                    fn = bad["functions"][0]
                    rows = fn["blocks"][0]["instructions"]
                    xor = rows[2]["operation"]
                    if change == "argument":
                        rows[0 if body == ROTATE else 1]["operation"]["value"]["id"] = 0
                    elif change == "formal-order":
                        fn["params"].reverse()
                    elif change == "xor-left":
                        xor["lhs"] = xor["rhs"]
                    elif change == "xor-right":
                        xor["rhs"] = xor["lhs"]
                    elif change == "xor-order":
                        xor["lhs"], xor["rhs"] = xor["rhs"], xor["lhs"]
                    elif change == "flags":
                        xor["flags"] = ["nuw"]
                    elif change == "cast":
                        rows[3]["operation"]["value"]["id"] = 2
                    elif change == "result-id":
                        rows[2]["result"]["id"] = 77
                    else:
                        xor["lhs"]["id"] = float(xor["lhs"]["id"])
                    # The general rotate inventory now checks formal order before the FS edge.
                    expected = ("x86 rotate parameter assignment changed" if change == "formal-order"
                                else "x86 FS rotate")
                    with self.subTest(path=path.suffix, change=change), self.assertRaisesRegex(
                            InventoryMismatch, expected):
                        check_inventory(original, bad)

        # Both sites are valid independently when the rotate takes a different input.
        path = self.write(ROTATE.replace("(ptr %pointer)", "(ptr %other)"), layout=LAYOUT)
        original = self.reader.read(path)
        self.assertNotIn("x86_fs_rotate_inputs", original)
        check_inventory(original, self.candidate(path))

    def test_every_read_has_an_ordered_source_site_and_no_as0_conversion(self):
        source = self.write(BODY, layout=LAYOUT)
        for path in (source, self.bitcode(source)):
            with self.subTest(format=path.suffix):
                module = self.candidate(path)
                original = self.reader.read(path)
                report = check_inventory(original, module)
                self.assertFalse(report["provider_resolution_complete"])
                self.assertFalse(report["executable_semantics_qualified"])
                reads = original["x86_fs_reads"]
                self.assertEqual(module["provenance"]["x86_fs_reads"], reads)
                self.assertEqual(len(reads), 2)
                for index, (offset, alignment) in enumerate(((48, 16), (56, 8))):
                    self.assertEqual(reads[index], {
                        "profile": "x86_64_linux_fs_load64_v1", "offset": offset, "alignment": alignment,
                        "site": {"function": "two", "block": 0, "source_instruction": index},
                        "result": index, "instruction": index})
                    instruction = module["functions"][0]["blocks"][0]["instructions"][index]
                    self.assertEqual(instruction["operation"],
                                     {"op": "x86_fs_load64", "offset": offset, "alignment": alignment})
                    self.assertEqual(module["types"][instruction["result"]["ty"]], {"kind": "int", "bits": 64})

    def test_independent_inventory_rejects_erasure_movement_and_rebinding(self):
        source = self.write(BODY, layout=LAYOUT)
        original, candidate = self.reader.read(source), self.candidate(source)
        for case in ("omit", "swap", "offset", "alignment", "source", "id", "order", "as0", "profile", "target",
                     "pointer_bits", "pointer_type"):
            bad = copy.deepcopy(candidate)
            sites = bad["provenance"]["x86_fs_reads"]
            rows = bad["functions"][0]["blocks"][0]["instructions"]
            if case == "omit":
                sites.pop()
            elif case == "swap":
                sites.reverse()
            elif case == "offset":
                rows[0]["operation"]["offset"] = sites[0]["offset"] = 64
            elif case == "alignment":
                rows[1]["operation"]["alignment"] = 1
            elif case == "source":
                sites[0]["site"]["source_instruction"] = False
            elif case == "id":
                rows[0]["result"]["id"] = 1
            elif case == "order":
                rows[0], rows[1] = rows[1], rows[0]
            elif case == "as0":
                rows[0]["operation"] = {"op":"load", "pointer":{"kind":"null", "ty":0}, "alignment":16, "volatile":False}
            elif case == "profile":
                sites[0]["profile"] = "unknown"
            elif case == "target":
                bad["target"]["triple"] = baseline.TRIPLES[1]
            elif case == "pointer_bits":
                bad["target"]["pointer_bits"] = 64.0
            elif case == "pointer_type":
                bad["types"].append({"kind":"pointer", "address_space":257})
            with self.subTest(case=case), self.assertRaisesRegex(InventoryMismatch, "x86 FS"):
                check_inventory(original, bad)

    def test_other_source_shapes_fail_closed(self):
        for replacement in (
                LOAD.replace("load", "load volatile"),
                LOAD.replace("load", "load atomic").replace(", align", " monotonic, align"),
                LOAD.replace("48", "0"), LOAD.replace("48", "-16"), LOAD.replace("48", "2147483648"),
                LOAD.replace("48", "8"), LOAD.replace("48", "1").replace("align 16", "align 1"),
                LOAD.replace("align 16", "align 32"), LOAD.replace("i64 48", "i32 48")):
            path = self.write(BODY.replace(LOAD, replacement), layout=LAYOUT)
            with self.subTest(replacement=replacement):
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.candidate(path)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(path)
        for body in (BODY.replace("257", "256"), BODY.replace("257", "258"),
                     BODY.replace("i64", "i32").replace("inttoptr (i32", "inttoptr (i64"),
                     BODY.replace("@two()", "@two(ptr addrspace(257) %p)").replace(POINTER, "ptr addrspace(257) %p"),
                     "define void @write() {\n  store i64 1, " + POINTER + ", align 16\n  ret void\n}\n"):
            with self.subTest(body=body), self.assertRaises(baseline.importer.ImportFailure):
                self.candidate(self.write(body, layout=LAYOUT))

    def test_no_other_segmented_effects_or_unchecked_source_profiles(self):
        for extra in (f"store i64 0, {POINTER}, align 16", f"store atomic i64 0, {POINTER} monotonic, align 16",
                      f"%z = atomicrmw xchg {POINTER}, i64 0 seq_cst", f"%z = ptrtoint {POINTER} to i64",
                      f"%z = getelementptr i8, {POINTER}, i64 8", "%z = " + LOAD.replace("257", "256"),
                      "%z = " + LOAD.replace("257", "258")):
            path = self.write(BODY.replace("  ret", f"  {extra}\n  ret"), layout=LAYOUT)
            with self.subTest(extra=extra):
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.candidate(path)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(path)
        for body in (BODY.replace("two() {", 'two() "target-cpu"="x86-64-v2" {'),
                     BODY.replace(LOAD, LOAD + ", !invariant.load !0") + "!0 = !{}\n"):
            path = self.write(body, layout=LAYOUT)
            with self.subTest(body=body):
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.candidate(path)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(path)

    def test_unsupported_target_layout_and_platform_mixtures(self):
        for triple in (*baseline.TRIPLES[1:], "x86_64-unknown-linux-musl", "x86_64-unknown-none"):
            with self.subTest(triple=triple), self.assertRaises(baseline.importer.ImportFailure):
                self.candidate(self.write(BODY, triple=triple, layout=LAYOUT))
        for extra in ("-p257:32:32", "-ni:257", "-p:32:32"):
            with self.subTest(extra=extra), self.assertRaises(baseline.importer.ImportFailure):
                self.candidate(self.write(BODY, layout=LAYOUT + extra))
        for option in ({"tls_profile":"linux-elf-static-nonpreemptive-v1"}, {"linux_syscall_profile":"linux-user-raw-v1"}):
            with self.subTest(option=option), self.assertRaises(baseline.importer.ImportFailure):
                self.candidate(self.write(BODY, layout=LAYOUT), **option)

    def test_relocatable_keeps_the_ordered_reads_and_external_context(self):
        """Inspect the x86-64 object without loading it into a process."""
        import json
        import os
        from pathlib import Path
        import struct
        import subprocess
        from tests.test_ocore_native_eh_objects import Elf

        compiler = Path(os.environ.get("OCOREC", os.environ.get(
            "OCORE_TEST_OCOREC", baseline.ROOT / "target/debug/ocorec"))).resolve()
        if not compiler.is_file():
            if os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS") == "1":
                self.fail("set OCOREC to the built compiler")
            self.skipTest("requires ocorec for object emission")
        source = self.write(BODY, layout=LAYOUT)
        module = self.directory / "two.json"
        obj = self.directory / "two.o"
        for path, kind, emit, output, options in (
                (source, "llvm-ir", "mir", module, ["--llvm-library", self.library,
                                                     "--llvm-sha256", self.library_sha256]),
                (module, "native-ir", "obj", obj, [])):
            result = subprocess.run([compiler, path, "--input-kind", kind, "--target", "x86_64-unknown-none",
                                     "--emit", emit, "-o", output, *options],
                                    cwd=self.directory, capture_output=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stderr)
        original = self.reader.read(source)
        check_inventory(original, json.loads(module.read_bytes()))
        elf = Elf(obj.read_bytes())
        self.assertEqual(elf.machine, 62)
        text, = [s for s in elf.sections if s["name"] == ".text"]
        code = elf.section_data(text["index"])
        # FS prefix, MOV RAX, [disp32] using a no-base SIB, then the byte offset.
        prefix = bytes.fromhex("64 48 8b 04 25")
        self.assertEqual(code.count(prefix), 2)
        self.assertLess(code.index(prefix + struct.pack("<I", 48)),
                        code.index(prefix + struct.pack("<I", 56)))
        note, = [s for s in elf.sections if s["name"] == ".note.ocore.platform"]
        self.assertEqual((note["kind"], note["flags"]), (7, 2))
        raw = elf.section_data(note["index"])
        owner_size, size, kind = struct.unpack_from("<III", raw)
        self.assertEqual((owner_size, kind, raw[12:20]), (6, 1, b"Ocore\0\0\0"))
        self.assertEqual(raw[20+size:], bytes((-size) % 4))
        self.assertEqual(json.loads(raw[20:20+size]), {
            "schema": "ocore.x86-fs-thread-context/v1", "architecture": "x86_64",
            "execution_environment": "linux_compatible_user_process_v1", "privilege": "user_mode_only",
            "address_space": 257, "fs_base_alignment": 16, "bytes_per_read": 8,
            "sites": original["x86_fs_reads"], "provider_qualified": False,
        })
