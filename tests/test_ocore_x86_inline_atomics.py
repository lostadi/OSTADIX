"""Narrow x86-64 Linux musl locked memory source contracts."""
from copy import deepcopy
import json
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_thread_pointer as base
from tests.ocore_llvm_source_inventory import InventoryMismatch, check_inventory
from tests.test_ocore_linux_thread_read import CASES

PROFILE = "coherent-ram-v1"
PREFIX = "x86-inline-atomic-v1 "
TRIPLE = "x86_64-unknown-linux-musl"
CPU, FEATURES, LAYOUT = CASES["x86_64"][:3]
CONSTRAINTS = "=r,=*m,0,~{memory},~{dirflag},~{fpsr},~{flags}"
BODY = f"""
define i32 @both(ptr %p, i32 %n) #0 {{
  %old = call i32 asm sideeffect "xchg $0, $1", "{CONSTRAINTS}"(ptr elementtype(i32) %p, i32 -1) #1, !srcloc !0
  %sum = tail call i32 asm sideeffect "lock ; xadd $0, $1", "{CONSTRAINTS}"(ptr nonnull elementtype(i32) %p, i32 range(i32 0, -2147483648) %n) #1, !srcloc !1
  ret i32 %sum
}}
attributes #0 = {{ nounwind strictfp "target-cpu"="{CPU}" "target-features"="{FEATURES}" }}
attributes #1 = {{ nounwind strictfp }}
!0 = !{{i64 33010}}
!1 = !{{i64 33196}}
"""


CAS = """
define i32 @locked(ptr %p, i32 %expected, i32 %replacement) #0 {
  %old = call i32 asm sideeffect "lock ; cmpxchg $3, $1", "={ax},=*m,{ax},r,~{memory},~{dirflag},~{fpsr},~{flags}"(ptr elementtype(i32) %p, i32 range(i32 0, 64) %expected, i32 range(i32 0, 32) %replacement) #1, !srcloc !0
  %again = tail call i32 asm sideeffect "lock ; cmpxchg $3, $1", "={ax},=*m,{ax},r,~{memory},~{dirflag},~{fpsr},~{flags}"(ptr nonnull elementtype(i32) %p, i32 %old, i32 16) #1, !srcloc !0
  %next = call i32 asm sideeffect "xchg $0, $1", "=r,=*m,0,~{memory},~{dirflag},~{fpsr},~{flags}"(ptr elementtype(i32) %p, i32 %again) #1, !srcloc !1
  ret i32 %next
}
attributes #0 = """ + BODY.split("attributes #0 = ")[1]


class InlineAtomicTests(unittest.TestCase):
    setUpClass = classmethod(base.ThreadPointerTests.setUpClass.__func__)
    setUp = base.ThreadPointerTests.setUp
    write = base.ThreadPointerTests.write
    bitcode = base.ThreadPointerTests.bitcode

    def imported(self, path, profile=PROFILE, **kwargs):
        return importer.import_module(path, self.library, expected_sha256=self.library_sha256,
                                      atomic_profile=profile, **kwargs)

    def test_two_operations_and_typed_source_on_text_and_bitcode(self):
        path = self.write(BODY, TRIPLE, LAYOUT)
        for src in (path, self.bitcode(path)):
            with self.subTest(suffix=src.suffix):
                source, module = self.reader.read(src), self.imported(src)
                proof = check_inventory(source, module)
                self.assertFalse(proof["provider_resolution_complete"])
                self.assertFalse(proof["executable_semantics_qualified"])
                self.assertEqual(module["target"]["atomic_profile"], "coherent_ram_v1")
                self.assertEqual(module["atomic_sync_scopes"],
                                 [dict(id=0, name=list(b"singlethread")), dict(id=1, name=[])])
                sites = source["x86_inline_atomics"]
                self.assertEqual([bytes(s["assembly"]) for s in sites], [b"xchg $0, $1", b"lock ; xadd $0, $1"])
                self.assertEqual(sites[1]["constant_ranges"][0]["upper"], "2147483648")
                self.assertEqual(sites[1]["constant_ranges"][0]["index"], 2)
                rows = module["functions"][0]["blocks"][0]["instructions"]
                self.assertEqual(len(rows), 2)
                for i, (site, row) in enumerate(zip(sites, rows, strict=True)):
                    self.assertEqual(site["constraints"], list(CONSTRAINTS.encode()))
                    self.assertEqual(site["srcloc"]["operands"][0]["bits"], ("33010", "33196")[i])
                    self.assertEqual(site["tail_kind"], i)
                    self.assertEqual(site["requires"], dict(profile="coherent_ram_v1", ordinary_coherent_ram=True,
                                                            natural_alignment=4, read_write_bytes=4, mmio=False))
                    self.assertEqual(site["attributes"][0],
                                     dict(index=1, name="elementtype", type=dict(kind="int", bits=32)))
                    op = row["operation"]
                    self.assertEqual(row["result"]["id"], 2 + i)
                    self.assertEqual(op, dict(op="atomic_rmw", kind=("xchg", "add")[i], alignment=4, volatile=True,
                                              sync_scope=1, ordering="seq_cst", pointer=dict(kind="value", id=0),
                                              value=(dict(kind="value", id=1) if i else
                                                     dict(kind="int", ty=row["result"]["ty"], bits="4294967295"))))

    def test_original_address_forms_and_shared_srcloc(self):
        for prefix, pointer, globals_ in [
                ("  %q = getelementptr inbounds i8, ptr %p, i64 140\n", "%q", ""),
                ("  %q = load ptr, ptr %p, align 8\n", "%q", ""),
                ("", "@vmlock", "@vmlock = internal global [2 x i32] zeroinitializer, align 4\n"),
                ("", "getelementptr inbounds (i8, ptr @file, i64 140)", "@file = external global [144 x i8], align 8\n"),
                ("  br label %loop\nloop:\n  %q = phi ptr [ %p, %0 ]\n", "%q", ""),
                ("  %i = sext i32 %n to i64\n  %base = getelementptr inbounds i8, ptr %p, i64 %i\n"
                 "  %q = getelementptr inbounds i8, ptr %base, i64 -16\n", "%q", "")]:
            with self.subTest(pointer=pointer, prefix=prefix):
                text = BODY.replace("  %old =", prefix + "  %old =").replace("!srcloc !1", "!srcloc !0")
                path = self.write(globals_ + text.replace("elementtype(i32) %p", "elementtype(i32) " + pointer),
                                  TRIPLE, LAYOUT)
                original, module = self.reader.read(path), self.imported(path)
                self.assertEqual([s["srcloc"]["node"] for s in original["x86_inline_atomics"]], [0, 0])
                check_inventory(original, module)

    def test_compare_exchange_preserves_old_value_and_both_ranges(self):
        path = self.write(CAS, TRIPLE, LAYOUT)
        for src in (path, self.bitcode(path)):
            with self.subTest(suffix=src.suffix):
                source, module = self.reader.read(src), self.imported(src)
                check_inventory(source, module)
                first, second, _ = source["x86_inline_atomics"]
                self.assertEqual([r["index"] for r in first["constant_ranges"]], [2, 3])
                self.assertEqual(second["operation"]["expected"], {"kind": "value", "id": first["result_id"]})
                rows = module["functions"][0]["blocks"][0]["instructions"]
                self.assertEqual(len(rows), 5)
                for site, event, extract in ((first, *rows[:2]), (second, *rows[2:4])):
                    op = event["operation"]
                    self.assertEqual(op["op"], "atomic_compare_exchange")
                    self.assertEqual([op[k] for k in ("success_ordering", "failure_ordering")], ["seq_cst"] * 2)
                    self.assertIs(op["volatile"], True)
                    self.assertIs(op["weak"], False)
                    self.assertEqual(extract["result"]["id"], site["result_id"])
                    self.assertEqual(extract["operation"], dict(op="extract_value", indices=[0],
                                     aggregate=dict(kind="value", id=event["result"]["id"])))

    def test_compare_exchange_needs_exact_locked_form(self):
        for old, new in [
                ("lock ; cmpxchg", "cmpxchg"), ("$3, $1", "$2, $1"),
                ("={ax}", "=r"),
                (",=*m,{ax},r,", ",=*m,r,{ax},"), ("~{memory},", ""),
                ("i32 %old, i32 16", "i32 undef, i32 16"), ("i32 16", "i32 poison"),
                ("elementtype(i32)", "elementtype(i16)"), ("asm sideeffect", "asm")]:
            with self.subTest(old=old, new=new):
                self.assertIn(old, CAS)
                path = self.write(CAS.replace(old, new, 1), TRIPLE, LAYOUT)
                with self.assertRaises(importer.ImportFailure):
                    self.imported(path)

    def test_compare_exchange_binds_pair_and_projection(self):
        path = self.write(CAS, TRIPLE, LAYOUT)
        source, module = self.reader.read(path), self.imported(path)
        for key, value in [("expected", {"kind": "value", "id": 2}),
                           ("replacement", {"kind": "value", "id": 1}),
                           ("weak", True), ("volatile", False), ("alignment", 1),
                           ("success_ordering", "monotonic"), ("failure_ordering", "acquire")]:
            changed = deepcopy(module)
            changed["functions"][0]["blocks"][0]["instructions"][0]["operation"][key] = value
            with self.subTest(key=key), self.assertRaises(InventoryMismatch):
                check_inventory(source, changed)
        for edit in ("success", "id", "miss", "delay", "reuse", "flag", "packed", "reload", "bool"):
            changed = deepcopy(module)
            rows = changed["functions"][0]["blocks"][0]["instructions"]
            pair = changed["types"][rows[0]["result"]["ty"]]
            if edit == "success":
                rows[1]["operation"]["indices"] = [1]
            elif edit == "id":
                rows[1]["result"]["id"] += 9
            elif edit == "miss":
                del rows[1]
            elif edit == "delay":
                rows[1], rows[2] = rows[2], rows[1]
            elif edit == "reuse":
                rows[3]["operation"]["aggregate"] = rows[1]["operation"]["aggregate"]
            elif edit == "flag":
                pair["fields"][1] = pair["fields"][0]
            elif edit == "packed":
                pair["packed"] = True
            elif edit == "reload":
                rows[1]["operation"] = dict(op="load", alignment=4, volatile=True, pointer=dict(kind="value", id=0))
            else:
                rows[1]["operation"]["indices"] = [False]
            with self.subTest(edit=edit), self.assertRaises(InventoryMismatch):
                check_inventory(source, changed)

    def test_compare_exchange_has_no_hidden_reads(self):
        # A spin trylock returns the old memory value directly.
        body = CAS[:CAS.index("  %again")] + "  ret i32 %old\n}\nattributes #0 = " + CAS.split("attributes #0 = ")[1]
        path = self.write(body, TRIPLE, LAYOUT)
        source, module = self.reader.read(path), self.imported(path)
        check_inventory(source, module)
        for index in (0, 2):
            for volatile in (True, False):
                changed = deepcopy(module)
                rows = changed["functions"][0]["blocks"][0]["instructions"]
                rows.insert(index, dict(
                    result=dict(id=rows[0]["result"]["id"] + 1, ty=rows[1]["result"]["ty"]),
                    operation=dict(op="load", pointer=rows[0]["operation"]["pointer"],
                                   alignment=4, volatile=volatile)))
                with self.subTest(index=index, volatile=volatile), self.assertRaises(InventoryMismatch):
                    check_inventory(source, changed)

    def test_compare_exchange_binds_stack_and_effects(self):
        body = CAS.replace("  %old =", """  %tmp = alloca i32, align 4
  call void @llvm.lifetime.start.p0(ptr %tmp)
  %old =""").replace("  ret i32 %next", """  call void @llvm.lifetime.end.p0(ptr %tmp)
  ret i32 %next""")
        path = self.write("""declare void @llvm.lifetime.start.p0(ptr)
declare void @llvm.lifetime.end.p0(ptr)
""" + body, TRIPLE, LAYOUT)
        for src in (path, self.bitcode(path)):
            source, module = self.reader.read(src), self.imported(src)
            check_inventory(source, module)
            for change in ("size", "alignment", "lifetime", "alloca", "trap", "assume", "memory_set", "memory_copy"):
                changed = deepcopy(module)
                fn = next(f for f in changed["functions"] if f["name"] == "locked")
                rows = fn["blocks"][0]["instructions"]
                if change in ("size", "alignment"):
                    rows[0]["operation"][change] = 1
                elif change == "lifetime":
                    rows.append(deepcopy(rows[-1]))
                elif change == "alloca":
                    extra = deepcopy(rows[0])
                    extra["result"]["id"] = 50
                    rows.append(extra)
                else:
                    rows.append(dict(result=None, operation=dict(op=change)))
                with self.subTest(change=change, suffix=src.suffix), self.assertRaises(InventoryMismatch):
                    check_inventory(source, changed)

    def test_compare_exchange_binds_retry_edges_and_return_selection(self):
        body = CAS.replace("  ret i32 %next", """  %ok = icmp eq i32 %next, 0
  %code = select i1 %ok, i32 0, i32 16
  br i1 %ok, label %done, label %busy
busy:
  switch i32 %code, label %done [ i32 16, label %wait ]
wait:
  br label %done
done:
  %out = phi i32 [ 0, %0 ], [ %code, %busy ], [ 11, %wait ]
  store i32 %out, ptr %p, align 4
  ret i32 %out""")
        path = self.write(body, TRIPLE, LAYOUT)
        for src in (path, self.bitcode(path)):
            source, module = self.reader.read(src), self.imported(src)
            check_inventory(source, module)
            for edit in ("predicate", "select", "branch", "case", "default", "jump", "incoming", "store"):
                changed = deepcopy(module)
                entry, busy, wait, done = changed["functions"][0]["blocks"]
                if edit == "predicate":
                    entry["instructions"][-2]["operation"]["predicate"] = "ne"
                elif edit == "select":
                    entry["instructions"][-1]["operation"]["on_false"]["bits"] = "0"
                elif edit == "branch":
                    term = entry["terminator"]
                    term["on_true"], term["on_false"] = term["on_false"], term["on_true"]
                elif edit == "case":
                    busy["terminator"]["cases"][0]["value"]["bits"] = "17"
                elif edit == "default":
                    busy["terminator"]["default"] = 2
                elif edit == "jump":
                    wait["terminator"]["target"] = 1
                elif edit == "incoming":
                    done["instructions"][0]["operation"]["incoming"][2]["value"]["bits"] = "12"
                else:
                    done["instructions"][1]["operation"]["alignment"] = 1
                with self.subTest(edit=edit, suffix=src.suffix), self.assertRaises(InventoryMismatch):
                    check_inventory(source, changed)

    def test_required_profile_and_rejected_neighbors(self):
        path = self.write(BODY, TRIPLE, LAYOUT)
        for profile, options in [(None, {}), (PROFILE, {"tls_profile": "linux-elf-static-nonpreemptive-v1"}),
                                 (PROFILE, {"wide_volatile_profile": "ordinary-ram-split-v1"}),
                                 (PROFILE, {"linux_syscall_profile": "linux-user-raw-v1"})]:
            with self.subTest(options=options), self.assertRaises(importer.ImportFailure):
                self.imported(path, profile, **options)
        for triple in ("x86_64-unknown-linux-gnu", "i686-unknown-linux-musl", "aarch64-unknown-linux-musl",
                       "riscv64-unknown-linux-musl", "armv7-unknown-linux-musleabihf"):
            with self.subTest(triple=triple), self.assertRaises(importer.ImportFailure):
                self.imported(self.write(BODY, triple, LAYOUT))
        for old, new in [
                ("lock ; xadd", "xadd"), ("lock ; xadd", "lock ; cmpxchg"), ("xchg $0", "xchg $1"),
                ("xchg $0", "xchg $0; nop"), ("xchg $0", "xchg $0\\00"),
                ("asm sideeffect", "asm"), ("asm sideeffect", "asm sideeffect alignstack"),
                ("asm sideeffect", "asm sideeffect inteldialect"),
                ("~{memory},", ""), ("~{flags}", "~{cc}"), ("=*m,0", "=*m,r"),
                ("elementtype(i32)", "elementtype(i64)"), ("ptr %p, i32 %n", "ptr align 1 %p, i32 %n"),
                ("ptr elementtype", "ptr align 1 elementtype"), ("elementtype(i32) %p", "elementtype(i32) null"),
                ("elementtype(i32) %p", "elementtype(i32) undef"), ("i32 -1", "i32 poison"),
                ("#1, !srcloc !0", "#1"), ("!{i64 33010}", "!{i32 33010}"),
                ("!{i64 33010}", "distinct !{i64 33010}"), ("!{i64 33010}", "!{i64 1, i64 2}"),
                ("!srcloc !0", "!srcloc !0, !other !1"), ("nounwind strictfp }", "nounwind }"),
                ("nounwind strictfp }", "strictfp }"), ("nounwind strictfp }", "nounwind strictfp readnone }"),
                ("tail call i32", "notail call i32"), ("call i32 asm", "call fastcc i32 asm"),
                (CPU, "haswell"), (FEATURES, FEATURES + ",+avx"), ("  %old =", "  fence seq_cst\n  %old =")]:
            with self.subTest(old=old, new=new):
                self.assertIn(old, BODY)
                with self.assertRaises(importer.ImportFailure):
                    self.imported(self.write(BODY.replace(old, new, 1), TRIPLE, LAYOUT))

    def test_reject_misaligned_or_constant_address(self):
        for prefix, pointer, globals_ in [
                ("  %q = getelementptr inbounds i8, ptr %p, i64 1\n", "%q", ""),
                ("", "@bad", "@bad = global i32 0, align 2\n"),
                ("", "@bad", "@bad = constant i32 0, align 4\n")]:
            text = globals_ + BODY.replace("  %old =", prefix + "  %old =")
            path = self.write(text.replace("elementtype(i32) %p", "elementtype(i32) " + pointer), TRIPLE, LAYOUT)
            with self.subTest(pointer=pointer), self.assertRaises(importer.ImportFailure):
                self.imported(path)
            with self.assertRaises(InventoryMismatch):
                self.reader.read(path)

    def test_static_storage_must_cover_the_whole_word(self):
        block = "  br label %loop\nloop:\n  %q = phi ptr [ {}, %0 ]\n"
        for glob, prefix, pointer in [
                ("@g = global i8 0, align 4\n", "", "@g"),
                ("@g = global [7 x i8] zeroinitializer, align 4\n", "",
                 "getelementptr inbounds (i8, ptr @g, i64 4)"),
                ("@g = global i32 0, align 4\n", "  %q = getelementptr inbounds i8, ptr @g, i64 -4\n", "%q"),
                ("@g = global i32 0, align 4\n", "  %q = getelementptr inbounds i8, ptr @g, i64 4\n", "%q"),
                ("@g = global i32 0, align 2\n", block.format("@g"), "%q"),
                ("@g = constant i32 1, align 4\n", block.format("@g"), "%q"),
                ("", block.format("null"), "%q")]:
            with self.subTest(glob=glob, prefix=prefix, pointer=pointer):
                body = BODY.replace("  %old =", prefix + "  %old =")
                body = body.replace("ptr elementtype", "ptr nonnull elementtype")
                path = self.write(glob + body.replace("elementtype(i32) %p", "elementtype(i32) " + pointer),
                                  TRIPLE, LAYOUT)
                for source in (path, self.bitcode(path)):
                    with self.assertRaises(importer.ImportFailure):
                        self.imported(source)
                    with self.assertRaises(InventoryMismatch):
                        self.reader.read(source)

    def test_argument_ids_bind_even_when_types_repeat(self):
        body = BODY.replace("ptr %p, i32 %n", "ptr %p, i32 %n, ptr %other, i32 %amount")
        path = self.write(body, TRIPLE, LAYOUT)
        source, module = self.reader.read(path), self.imported(path)
        check_inventory(source, module)
        for i in (0, 1):
            changed = deepcopy(module)
            params = changed["functions"][0]["params"]
            params[i]["id"], params[i + 2]["id"] = params[i + 2]["id"], params[i]["id"]
            with self.assertRaises(InventoryMismatch):
                check_inventory(source, changed)

    def test_reader_rejects_forged_packets_and_operations(self):
        path = self.write(BODY, TRIPLE, LAYOUT)
        source, module = self.reader.read(path), self.imported(path)
        for action in ("remove", "extra", "alter", "reorder", "replace", "scope", "profile", "result"):
            changed = deepcopy(module)
            notes = changed["provenance"]["refinements"]
            idx = next(i for i, s in enumerate(notes) if s.startswith(PREFIX))
            rows = changed["functions"][0]["blocks"][0]["instructions"]
            if action == "remove":
                notes.pop(idx)
            elif action == "extra":
                notes.append(notes[idx])
            elif action == "alter":
                obj = json.loads(notes[idx][len(PREFIX):])
                obj["requires"]["natural_alignment"] = 1
                notes[idx] = PREFIX + json.dumps(obj, sort_keys=True, separators=(",", ":"))
            elif action == "reorder":
                rows.reverse()
            elif action == "replace":
                rows[0]["operation"]["op"] = "store"
            elif action == "scope":
                changed["atomic_sync_scopes"][1]["name"] = [1]
            elif action == "profile":
                changed["target"].pop("atomic_profile")
            elif action == "result":
                rows[0]["result"]["id"] += 1
            with self.subTest(action=action), self.assertRaises(InventoryMismatch):
                check_inventory(source, changed)
        for key, value in [("pointer", dict(kind="value", id=1)), ("value", dict(kind="value", id=0)),
                           ("volatile", False), ("alignment", 1), ("sync_scope", True), ("kind", "add"),
                           ("ordering", "monotonic")]:
            changed = deepcopy(module)
            changed["functions"][0]["blocks"][0]["instructions"][0]["operation"][key] = value
            with self.subTest(key=key), self.assertRaises(InventoryMismatch):
                check_inventory(source, changed)


if __name__ == "__main__":
    unittest.main()
