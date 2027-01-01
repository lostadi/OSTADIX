"""Source, MIR and object checks. No thread state is accessed."""
import copy
import unittest

from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory

LAYOUT = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
POINTER = "ptr addrspace(257) inttoptr (i64 48 to ptr addrspace(257))"
LOAD = "load i64, " + POINTER + ", align 16"
TLS = "linux-elf-static-nonpreemptive-v1"
SLOT = "ptr addrspace(257) inttoptr (i64 760 to ptr addrspace(257))"
STORE = "store ptr %arg, " + SLOT + ", align 8"
ROR17 = ('tail call i64 asm "ror $$2*8+1, $0", "=r,0,~{dirflag},~{fpsr},~{flags}"'
         '(i64 %bits) nounwind strictfp memory(none)')
EXCHANGE = f"""define ptr @exchange(ptr %arg, ptr %other) {{
  %old = load ptr, {SLOT}, align 8
  {STORE}
  %new = load ptr, {SLOT}, align 8
  store ptr %old, {SLOT}, align 8
  ret ptr %new
}}
"""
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

    def test_pointer_access_preserves_ssa_and_order_in_text_and_bitcode(self):
        source = self.write(EXCHANGE, layout=LAYOUT)
        for path in (source, self.bitcode(source)):
            with self.subTest(format=path.suffix):
                original = self.reader.read(path)
                module = self.candidate(path, tls_profile=TLS)
                report = check_inventory(original, module)
                self.assertFalse(report["provider_resolution_complete"])
                self.assertFalse(report["executable_semantics_qualified"])
                rows = module["functions"][0]["blocks"][0]["instructions"]
                for name, op, ids in (("x86_fs_reads", "load_ptr", (2, 3)),
                                      ("x86_fs_stores", "store_ptr", (0, 2))):
                    sites = original[name]
                    self.assertEqual(module["provenance"][name], sites)
                    self.assertEqual(len(sites), 2)
                    for i, (site, value) in enumerate(zip(sites, ids)):
                        store = op == "store_ptr"
                        pos = 2 * i + int(store)
                        self.assertEqual(site, {
                            "site": {"function":"exchange", "block":0, "source_instruction":pos},
                            "instruction":pos, "profile":f"x86_64_linux_fs_{op}_v1",
                            "offset":760, "alignment":8, ("value" if store else "result"):value})
                        operation = dict(op=f"x86_fs_{op}", offset=760, alignment=8)
                        result = rows[pos]["result"]
                        if store:
                            operation["value"] = dict(kind="value", id=value)
                            self.assertIsNone(result)
                        else:
                            self.assertEqual(result["id"], value)
                            self.assertEqual(module["types"][result["ty"]], dict(kind="pointer", address_space=0))
                        self.assertEqual(rows[pos]["operation"], operation)

    def test_pointer_access_requires_a_fixed_segmented_address_and_ssa_value(self):
        for body in (EXCHANGE, f"define ptr @get() {{\n  %p = load ptr, {SLOT}, align 8\n  ret ptr %p\n}}\n",
                     f"define void @set(ptr %arg) {{\n  {STORE}\n  ret void\n}}\n"):
            path = self.write(body, layout=LAYOUT)
            with self.subTest(body=body):
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.candidate(path)
                check_inventory(self.reader.read(path), self.candidate(path, tls_profile=TLS))
        global_tls = "@slot = hidden thread_local(initialexec) global i32 0, align 4\n"
        with self.assertRaises(baseline.importer.ImportFailure):
            self.candidate(self.write(global_tls + EXCHANGE, layout=LAYOUT), tls_profile=TLS)
        for replacement in (STORE.replace("%arg", "null"), STORE.replace("%arg", "undef"),
                            STORE.replace("%arg", "inttoptr (i64 8 to ptr)"),
                            STORE.replace("ptr %arg", "i64 0"), STORE.replace("store", "store volatile"),
                            STORE.replace("store", "store atomic").replace(", align", " release, align"),
                            STORE.replace("257", "258"), STORE.replace("i64 760", "i32 760"),
                            STORE.replace("760", "0"), STORE.replace("760", "2147483648"),
                            STORE.replace("align 8", "align 16")):
            path = self.write(EXCHANGE.replace(STORE, replacement), layout=LAYOUT)
            with self.subTest(store=replacement):
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.candidate(path, tls_profile=TLS)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(path)

    def test_independent_inventory_rejects_pointer_rebinding(self):
        path = self.write(EXCHANGE, layout=LAYOUT)
        original, module = self.reader.read(path), self.candidate(path, tls_profile=TLS)
        for case in ("formal", "swapped", "load", "value", "constant", "result", "witness", "duplicate",
                     "moved", "missing", "tls", "global", "type", "extras"):
            bad = copy.deepcopy(module)
            fn = bad["functions"][0]
            rows = fn["blocks"][0]["instructions"]
            store = rows[1]["operation"]
            if case == "formal":
                fn["params"].reverse()
            elif case == "swapped":
                store["value"]["id"] = 1
            elif case == "load":
                rows[3]["operation"]["value"]["id"] = 3
            elif case == "value":
                store["value"]["id"] = False
            elif case == "constant":
                store["value"] = dict(kind="null", ty=0)
            elif case == "result":
                rows[1]["result"] = dict(id=55, ty=0)
            elif case == "witness":
                bad["provenance"]["x86_fs_stores"][0]["value"] = store["value"]["id"] = 1
            elif case == "duplicate":
                rows[2]["result"]["id"] = 2
            elif case == "moved":
                rows[0], rows[1] = rows[1], rows[0]
            elif case == "missing":
                bad["provenance"].pop("x86_fs_stores")
            elif case == "tls":
                bad["target"].pop("tls_profile")
            elif case == "global":
                bad["globals"].append(dict(thread_local=True))
            elif case == "type":
                bad["types"].append([])
            else:
                rows[0]["result"]["extra"] = 1
            with self.subTest(case=case), self.assertRaisesRegex(InventoryMismatch, "x86 FS"):
                check_inventory(original, bad)
        # A load needs a unique result even in a function with no FS store.
        getter = f"define ptr @get(ptr %arg) {{\n  %p = load ptr, {SLOT}, align 8\n  ret ptr %p\n}}\n"
        path = self.write(getter, layout=LAYOUT)
        original, module = self.reader.read(path), self.candidate(path, tls_profile=TLS)
        check_inventory(original, module)
        module["functions"][0]["params"][0]["id"] = 1
        with self.assertRaisesRegex(InventoryMismatch, "x86 FS"):
            check_inventory(original, module)

    def test_mixed_fs_ordinals_count_only_preceding_rotates_in_the_same_block(self):
        body = f"""define ptr @both(ptr %arg, i64 %bits) strictfp {{
  %a = tail call ptr asm "rol $$2*8+1, $0", "=r,0,~{{dirflag}},~{{fpsr}},~{{flags}}"(ptr %arg) nounwind strictfp memory(none), !srcloc !0
  %b = tail call i64 asm "ror $$2*8+1, $0", "=r,0,~{{dirflag}},~{{fpsr}},~{{flags}}"(i64 %bits) nounwind strictfp memory(none), !srcloc !1
  %c = {LOAD}
  store ptr %a, {SLOT}, align 8
  br label %done
done:
  %d = load ptr, {SLOT}, align 8
  ret ptr %d
}}
!0 = !{{i64 2149275673}}
!1 = !{{i64 2149275674}}
"""
        path = self.write(body, layout=LAYOUT)
        original, module = self.reader.read(path), self.candidate(path, tls_profile=TLS)
        check_inventory(original, module)
        sites = original["x86_fs_reads"] + original["x86_fs_stores"]
        self.assertEqual([(s["site"]["block"], s["site"]["source_instruction"], s["instruction"]) for s in sites],
                         [(0, 2, 10), (1, 0, 0), (0, 3, 11)])
        for name, pos, changed in (("x86_pointer_rotates", 1, 1), ("x86_fs_reads", 0, 2),
                                   ("x86_fs_reads", 1, 8), ("x86_fs_stores", 0, 3)):
            bad = copy.deepcopy(module)
            bad["provenance"][name][pos]["instruction"] = changed
            with self.subTest(name=name, pos=pos), self.assertRaisesRegex(InventoryMismatch, "x86 FS"):
                check_inventory(original, bad)

    def test_repeated_fs_accesses_resume_the_prefix_in_each_block_and_function(self):
        lines, metadata, expected = [], [], []
        for name in ("left", "right"):
            lines.append(f"define ptr @{name}(ptr %arg, i64 %bits) strictfp {{")
            for block in (0, 1):
                if block:
                    lines += ["  br label %next", "next:"]
                for i in range(8):
                    n = len(metadata)
                    lines += [f"  %p{n} = load ptr, {SLOT}, align 8",
                              f"  %r{n} = {ROR17}, !srcloc !{n}",
                              f"  {STORE}", f"  %v{n} = {LOAD}"]
                    metadata.append(f"!{n} = !{{i64 {2149275674 + n}}}")
                    # Four source instructions produce seven native instructions.
                    expected += [(name, block, 4 * i + raw, 7 * i + emitted)
                                 for raw, emitted in ((0, 0), (2, 5), (3, 6))]
            lines += ["  ret ptr %arg", "}"]
        path = self.write("\n".join(lines + metadata) + "\n", layout=LAYOUT)
        original, module = self.reader.read(path), self.candidate(path, tls_profile=TLS)
        check_inventory(original, module)
        self.assertEqual(len(original["x86_pointer_rotates"]), 32)
        sites = original["x86_fs_reads"] + original["x86_fs_stores"]
        self.assertEqual(sorted((s["site"]["function"], s["site"]["block"],
                                 s["site"]["source_instruction"], s["instruction"]) for s in sites),
                         expected)

    def test_fs_prefix_rejects_other_expansions_only_before_an_access_in_the_block(self):
        # A dynamic i64 index adds synthetic arithmetic, never a rotate witness.
        gep = "  %p = getelementptr i64, ptr %arg, i64 %bits\n"
        rotate = f"  %r = {ROR17}, !srcloc !0\n"
        start = "define ptr @walk(ptr %arg, i64 %bits) strictfp {\n  " + STORE + "\n"
        end = f"  %v = {LOAD}\n  ret ptr %arg\n}}\n!0 = !{{i64 2149275674}}\n"
        for middle, reason in ((gep + rotate, "unordered x86 FS rotate prefix"),
                               (rotate + gep, "x86 FS access requires a witnessed source instruction ordinal")):
            path = self.write(start + middle + end, layout=LAYOUT)
            with self.subTest(reason=reason), self.assertRaisesRegex(baseline.importer.ImportFailure, reason):
                self.candidate(path, tls_profile=TLS)
        path = self.write(start + gep + rotate + "  br label %next\nnext:\n" + end, layout=LAYOUT)
        check_inventory(self.reader.read(path), self.candidate(path, tls_profile=TLS))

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
