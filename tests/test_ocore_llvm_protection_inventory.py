"""Independent checks for source protection policies and fixed scalar call storage."""

import copy
import hashlib
import importlib.util
import unittest

from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import Reader, check_inventory, InventoryMismatch, X86_LINUX_DATA_LAYOUT


STRONG = 'sspstrong "stack-protector-buffer-size"="8"'
CET = """
!llvm.module.flags = !{!0, !1}
!0 = !{i32 8, !"cf-protection-return", i32 1}
!1 = !{i32 8, !"cf-protection-branch", i32 1}
"""
BODY = f"""
declare void @finish(ptr)
define void @save(ptr %p) {STRONG} {{
  call void @finish(ptr %p)
  ret void
}}
"""


CALLBACK = f"""
define void @walk(ptr %head, ptr %other) nounwind strictfp {STRONG} {{
entry:
  br label %loop
loop:
  %record = phi ptr [ %head, %entry ], [ %next, %dispatch ]
  br label %dispatch
dispatch:
  %target = load ptr, ptr %record, align 8
  %field = getelementptr inbounds nuw i8, ptr %record, i64 8
  %arg = load ptr, ptr %field, align 8
  tail call void %target(ptr noundef %arg) nounwind strictfp
  %link = getelementptr inbounds nuw i8, ptr %record, i64 24
  %next = load ptr, ptr %link, align 8
  %last = icmp eq ptr %next, null
  br i1 %last, label %exit, label %loop
exit:
  ret void
}}
""" + CET


# Pinned target-feature vector from Clang 22.1.6's generic RV64GC ABI.
FRAME_RV_FEATURES = (
    "+64bit,+a,+c,+d,+f,+i,+m,+relax,+zaamo,+zalrsc,+zca,+zcd,+zicsr,+zifencei,+zmmul,-b,-e,"
    "-experimental-p,-experimental-smpmpmt,-experimental-svukte,-experimental-xrivosvisni,"
    "-experimental-xrivosvizip,-experimental-xsfmclic,-experimental-xsfsclic,-experimental-zibi,"
    "-experimental-zicfilp,-experimental-zicfiss,-experimental-zvbc32e,-experimental-zvfbfa,"
    "-experimental-zvfofp8min,-experimental-zvkgs,-experimental-zvqdotq,-h,-q,-sdext,-sdtrig,-sha,"
    "-shcounterenw,-shgatpa,-shlcofideleg,-shtvala,-shvsatpa,-shvstvala,-shvstvecd,-smaia,-smcdeleg,"
    "-smcntrpmf,-smcsrind,-smctr,-smdbltrp,-smepmp,-smmpm,-smnpm,-smrnmi,-smstateen,-ssaia,-ssccfg,"
    "-ssccptr,-sscofpmf,-sscounterenw,-sscsrind,-ssctr,-ssdbltrp,-ssnpm,-sspm,-ssqosid,-ssstateen,"
    "-ssstrict,-sstc,-sstvala,-sstvecd,-ssu64xl,-supm,-svade,-svadu,-svbare,-svinval,-svnapot,"
    "-svpbmt,-svvptc,-v,-xandesbfhcvt,-xandesperf,-xandesvbfhcvt,-xandesvdot,-xandesvpackfph,"
    "-xandesvsinth,-xandesvsintload,-xcvalu,-xcvbi,-xcvbitmanip,-xcvelw,-xcvmac,-xcvmem,-xcvsimd,"
    "-xmipscbop,-xmipscmov,-xmipsexectl,-xmipslsp,-xqccmp,-xqci,-xqcia,-xqciac,-xqcibi,-xqcibm,"
    "-xqcicli,-xqcicm,-xqcics,-xqcicsr,-xqciint,-xqciio,-xqcilb,-xqcili,-xqcilia,-xqcilo,-xqcilsm,"
    "-xqcisim,-xqcisls,-xqcisync,-xsfcease,-xsfmm128t,-xsfmm16t,-xsfmm32a16f,-xsfmm32a32f,"
    "-xsfmm32a8f,-xsfmm32a8i,-xsfmm32t,-xsfmm64a64f,-xsfmm64t,-xsfmmbase,-xsfvcp,-xsfvfbfexp16e,"
    "-xsfvfexp16e,-xsfvfexp32e,-xsfvfexpa,-xsfvfexpa64e,-xsfvfnrclipxfqf,-xsfvfwmaccqqq,"
    "-xsfvqmaccdod,-xsfvqmaccqoq,-xsifivecdiscarddlone,-xsifivecflushdlone,-xsmtvdot,-xtheadba,"
    "-xtheadbb,-xtheadbs,-xtheadcmo,-xtheadcondmov,-xtheadfmemidx,-xtheadmac,-xtheadmemidx,"
    "-xtheadmempair,-xtheadsync,-xtheadvdot,-xventanacondops,-xwchc,-za128rs,-za64rs,-zabha,-zacas,"
    "-zalasr,-zama16b,-zawrs,-zba,-zbb,-zbc,-zbkb,-zbkc,-zbkx,-zbs,-zcb,-zce,-zcf,-zclsd,-zcmop,"
    "-zcmp,-zcmt,-zdinx,-zfa,-zfbfmin,-zfh,-zfhmin,-zfinx,-zhinx,-zhinxmin,-zic64b,-zicbom,-zicbop,"
    "-zicboz,-ziccamoa,-ziccamoc,-ziccif,-zicclsm,-ziccrse,-zicntr,-zicond,-zihintntl,-zihintpause,"
    "-zihpm,-zilsd,-zimop,-zk,-zkn,-zknd,-zkne,-zknh,-zkr,-zks,-zksed,-zksh,-zkt,-ztso,-zvbb,-zvbc,"
    "-zve32f,-zve32x,-zve64d,-zve64f,-zve64x,-zvfbfmin,-zvfbfwma,-zvfh,-zvfhmin,-zvkb,-zvkg,-zvkn,"
    "-zvknc,-zvkned,-zvkng,-zvknha,-zvknhb,-zvks,-zvksc,-zvksed,-zvksg,-zvksh,-zvkt,-zvl1024b,"
    "-zvl128b,-zvl16384b,-zvl2048b,-zvl256b,-zvl32768b,-zvl32b,-zvl4096b,-zvl512b,-zvl64b,-zvl65536b,"
    "-zvl8192b"
)


def frame_source(rv):
    cpu, features = (("generic-rv64", FRAME_RV_FEATURES) if rv
                     else ("generic", "+fp-armv8,+neon,+outline-atomics,+v8a,-fmv"))
    triple = ("riscv64" if rv else "aarch64") + "-unknown-linux-gnu"
    layout = ("e-m:e-p:64:64-i64:64-i128:128-n32:64-S128" if rv
              else "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32")
    flags = ('!llvm.module.flags = !{!0, !1, !2}\n!1 = !{i32 1, !"target-abi", !"lp64d"}' if rv
             else '!llvm.module.flags = !{!0, !2}')
    common = ('"frame-pointer"="all" "stack-protector-buffer-size"="8" "no-trapping-math"="true" '
              f'"target-cpu"="{cpu}" "target-features"="{features}"')
    body = f"""
module asm "local_ref = other_ref"
define void @wrapper(ptr noundef %input, i32 noundef {"signext " if rv else ""}%n) #0 {{
  %frame = tail call ptr @llvm.frameaddress.p0(i32 0) strictfp
  tail call void @other(ptr noundef %input, ptr noundef %frame) nounwind strictfp
  ret void
}}
declare hidden void @other(ptr noundef, ptr noundef) #1
declare ptr @llvm.frameaddress.p0(i32 immarg)
attributes #0 = {{ nounwind sspstrong strictfp uwtable {common} }}
attributes #1 = {{ {common} }}
{flags}
!0 = !{{i32 7, !"frame-pointer", i32 2}}
!2 = !{{i32 7, !"debug-info-assignment-tracking", i1 true}}
"""
    return body, triple, layout


class ProtectionInventoryTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    import_ir = baseline.LlvmImportTests.import_ir
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def import_frame(self, path, tls=None):
        return baseline.importer.import_module(path, tls_profile=tls, library_path=self.library,
                                               expected_sha256=self.library_sha256)

    def test_frame_address_both_abis_with_and_without_static_tls(self):
        for rv in (False, True):
            path = self.write(*frame_source(rv))
            for src in (path, self.bitcode(path)):
                original = self.reader.read(src)
                for tls in (None, "linux-elf-static-nonpreemptive-v1"):
                    with self.subTest(rv=rv, kind=src.suffix, tls=tls):
                        module = self.import_frame(src, tls)
                        owner, target, intrinsic = module["functions"]
                        read, transfer = owner["blocks"][0]["instructions"]
                        self.assertEqual(read["operation"], {"op": "frame_address", "depth": 0})
                        self.assertEqual(intrinsic["intrinsic"], "llvm.frameaddress.p0")
                        self.assertEqual(owner["signature"]["param_attributes"], [[], ["signext"] if rv else []])
                        self.assertEqual(transfer["operation"]["args"][1], {"kind": "value", "id": 2})
                        self.assertFalse(check_inventory(original, module)["provider_resolution_complete"])
                        # Rust materializes optional result storage explicitly.
                        for f in (owner, target, intrinsic):
                            f["signature"]["return_storage"] = None
                        transfer["operation"]["signature"]["return_storage"] = None
                        self.assertFalse(check_inventory(original, module)["executable_semantics_qualified"])

    def test_frame_address_rejects_noncanonical_source(self):
        for rv in (False, True):
            source, triple, layout = frame_source(rv)
            abi = (("noundef signext", "noundef"), ('!"lp64d"', '!"lp64"')) if rv else (
                ("i32 noundef", "i32 noundef signext"), ("+fp-armv8,+neon", "+fp-armv8"))
            for old, new in (*abi, ("i32 0)", "i32 1)"), ("tail call ptr", "call ptr"),
                             ("tail call void", "call void"), ("ptr noundef %frame", "ptr noundef %input"),
                             ("@other(ptr noundef %input", "@other(ptr noundef %frame"),
                             ("hidden void", "void"), ("sspstrong", ""), ("strictfp uwtable", "uwtable"),
                             ('size"="8"', 'size"="16"'),
                             ('"frame-pointer"="all"', '"frame-pointer"="none"'),
                             ('!"frame-pointer", i32 2', '!"frame-pointer", i32 1'),
                             ('!"frame-pointer", i32 2', '!"sign-return-address-all", i32 2'),
                             ("i32 0) strictfp", "i32 0) strictfp nounwind"),
                             ("i32 0) strictfp", "i32 0) strictfp, !other !9"),
                             ("  ret void", "  %extra = load ptr, ptr %frame\n  ret void"),
                             ("  ret void", "  ret void, !other !9"),
                             ("define void", "declare void @extra()\ndefine void"),
                             ("define void", "@extra = global i32 0\ndefine void")):
                with self.subTest(rv=rv, change=(old, new)):
                    self.assertIn(old, source)
                    path = self.write(source.replace(old, new) + "!9 = !{}\n", triple, layout)
                    with self.assertRaises(baseline.importer.ImportFailure):
                        self.import_frame(path)
                    with self.assertRaises(InventoryMismatch):
                        self.reader.read(path)
        unused = self.write("declare ptr @llvm.frameaddress.p0(i32 immarg)\n")
        with self.assertRaises(baseline.importer.ImportFailure):
            self.import_frame(unused)
        with self.assertRaises(InventoryMismatch):
            self.reader.read(unused)

    def test_frame_address_binds_formals_result_and_hidden_transfer(self):
        for rv in (False, True):
            path = self.write(*frame_source(rv))
            source, module = self.reader.read(path), self.import_frame(path)
            check_inventory(source, module)
            for label in ("depth", "kind", "formal", "sign", "abi", "site", "callee", "attributes", "frame",
                          "swap", "effect", "visibility", "declaration", "alignment", "extra", "branch", "profile",
                          "asm", "span", "debug"):
                modified = copy.deepcopy(module)
                fn, hidden, intrinsic = modified["functions"]
                block = fn["blocks"][0]
                read, transfer = block["instructions"]
                call = transfer["operation"]
                debug = modified["provenance"]["debug_metadata_source"]
                assembly = modified["elf_module_symbols"]["statements"][0]
                edits = {
                    "debug": lambda: debug["functions"][0]["blocks"][0]["instructions"][0].update(instruction=1),
                    "asm": lambda: assembly["operation"].update(target="another"),
                    "span": lambda: assembly.update(source_start=1),
                    "depth": lambda: read["operation"].update(depth=False),
                    "kind": lambda: read["operation"].update(op="x86_frame_stack_pointer"),
                    "formal": lambda: fn["params"].reverse(),
                    "sign": lambda: fn["signature"]["param_attributes"].__setitem__(1, [] if rv else ["signext"]),
                    "abi": lambda: modified["target"].update(abi=None if rv else "lp64d"),
                    "site": lambda: read["result"].update(id=True),
                    "callee": lambda: call["callee"].update(name="other2"),
                    "attributes": lambda: call["signature"].update(return_storage={}),
                    "frame": lambda: call["args"][1].update(id=0),
                    "swap": lambda: call["args"].reverse(),
                    "effect": lambda: call.update(control_effects={"returns_twice": False, "noreturn": True}),
                    "visibility": lambda: hidden.update(visibility="default"),
                    "declaration": lambda: intrinsic.update(intrinsic=None),
                    "alignment": lambda: fn.update(alignment=16),
                    "extra": lambda: block["instructions"].append(copy.deepcopy(read)),
                    "branch": lambda: modified.update(aarch64_branch_protection={}),
                    "profile": lambda: modified["target"].update(atomic_profile="coherent_ram_v1"),
                }
                edits[label]()
                with self.subTest(rv=rv, change=label), self.assertRaises(InventoryMismatch):
                    check_inventory(source, modified)

    def record_callback(self, body):
        path = self.write(body, layout=X86_LINUX_DATA_LAYOUT)
        return baseline.importer.import_module(path, tls_profile="linux-elf-static-nonpreemptive-v1",
                                               library_path=self.library, expected_sha256=self.library_sha256)

    def test_record_callback_protected_loop_and_explicit_storage_absence(self):
        self.record_callback(CALLBACK)
        for path in (self.source, self.bitcode(self.source)):
            original = self.reader.read(path)
            module = baseline.importer.import_module(path, library_path=self.library, expected_sha256=self.library_sha256,
                                                     tls_profile="linux-elf-static-nonpreemptive-v1")
            with self.subTest(fmt=path.suffix):
                self.assertEqual(module["provenance"]["x86_record_callbacks"], [dict(
                    profile="x86_64_linux_record_callback_v1", site=dict(function="walk", block=2, source_instruction=3),
                    instruction=3, record=2, callee=3, argument_address=4, argument=5, next_address=6, next=7)])
                self.assertFalse(check_inventory(original, module)["provider_resolution_complete"])
                # Rust explicitly serializes empty optional return-storage contracts.
                fn, = module["functions"]
                fn["signature"]["return_storage"] = None
                call = fn["blocks"][2]["instructions"][3]["operation"]
                call["signature"]["return_storage"] = None
                self.assertFalse(check_inventory(original, module)["executable_semantics_qualified"])
        with self.assertRaises(baseline.importer.ImportFailure):
            self.import_ir(CALLBACK, layout=X86_LINUX_DATA_LAYOUT)

    def test_record_callback_rejects_changed_llvm_edges_and_attributes(self):
        for old, new in (
            ("nounwind strictfp sspstrong", "strictfp sspstrong"),
            ("nounwind strictfp sspstrong", "nounwind sspstrong"),
            ("nounwind strictfp sspstrong", 'nounwind strictfp "target-cpu"="haswell" sspstrong'),
            ('size"="8"', 'size"="16"'), (CET, ""),
            ("[ %head,", "[ null,"), ("%next, %dispatch", "%other, %dispatch"),
            ("load ptr, ptr %record", "load volatile ptr, ptr %record"),
            ("load ptr, ptr %record", "load ptr, ptr %head"),
            ("align 8\n  %field", "align 8, !invariant.load !2\n  %field"),
            ("align 8", "align 4"), ("i64 8", "i64 16"), ("i64 24", "i32 24"),
            ("inbounds nuw", "inbounds"), ("inbounds nuw", "nuw"),
            ("ptr %field, align", "ptr %record, align"), ("ptr %link, align", "ptr %field, align"),
            ("tail call", "call"), ("tail call void", "tail call fastcc void"),
            ("%target(ptr", "%arg(ptr"), ("ptr noundef %arg", "ptr %arg"),
            ("ptr noundef %arg", "ptr noundef %target"),
            ("%arg) nounwind", "%arg) noreturn nounwind"),
            ("%arg) nounwind", "%arg) nocf_check nounwind"),
            ("%arg) nounwind", "%arg)"), ("%arg) nounwind strictfp", "%arg) nounwind"),
            ("strictfp\n  %link", "strictfp, !callees !2\n  %link"),
            ("icmp eq", "icmp ne"), ("icmp eq ptr %next", "icmp eq ptr %arg"),
            ("br i1 %last", "br i1 false"), ("label %exit, label %loop", "label %loop, label %exit"),
            ("  %target =", "  %extra = load ptr, ptr %head\n  %target ="),
        ):
            body = CALLBACK.replace(old, new) + "!2 = !{}\n"
            with self.subTest(old=old, new=new):
                self.assertIn(old, CALLBACK)
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.record_callback(body)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(self.source)

    def test_record_callback_rechecks_entire_mir_block_and_carried_pointer(self):
        module = self.record_callback(CALLBACK)
        source = self.reader.read(self.source)
        for label in ("omit", "target", "stack", "owner-storage", "storage", "argument", "callee",
                      "effect", "moved", "reordered", "volatile", "align", "offset", "inbounds", "field",
                      "next", "predicate", "condition", "exit", "header", "initial", "carried", "extra",
                      *("witness-" + field for field in source["x86_record_callbacks"][0])):
            forged = copy.deepcopy(module)
            fn, = forged["functions"]
            header, body = fn["blocks"][1:3]
            phi = header["instructions"][0]["operation"]["incoming"]
            rows = body["instructions"]
            first, field, arg, call, link, following, cmp = [row["operation"] for row in rows]
            branch = body["terminator"]
            sites = forged["provenance"]["x86_record_callbacks"]
            changes = {
                "omit": sites.clear, "target": lambda: forged["target"].update(tls_profile=None),
                "stack": lambda: forged["stack_protection"].clear(),
                "owner-storage": lambda: fn["signature"].update(return_storage={}),
                "storage": lambda: call["signature"].update(return_storage={}),
                "argument": lambda: call["args"][0].update(id=0),
                "callee": lambda: call["callee"].update(id=1),
                "effect": lambda: call.update(control_effects=dict(returns_twice=False, noreturn=True)),
                "moved": lambda: rows.insert(2, rows.pop(3)),
                "reordered": lambda: rows.insert(5, rows.pop(3)),
                "volatile": lambda: first.update(volatile=True),
                "align": lambda: arg.update(alignment=4.0),
                "offset": lambda: link["offset"].update(bits="16"),
                "inbounds": lambda: field.update(inbounds=False),
                "field": lambda: field["base"].update(id=0),
                "next": lambda: following["pointer"].update(id=4),
                "predicate": lambda: cmp.update(predicate="ne"),
                "condition": lambda: branch["condition"].update(id=1),
                "exit": lambda: branch.update(on_true=1),
                "header": lambda: branch.update(on_false=3),
                "initial": lambda: phi[0]["value"].update(id=1),
                "carried": lambda: phi[1]["value"].update(id=1),
                "extra": lambda: phi[1].update(invalid=0),
            }
            if label in changes:
                changes[label]()
            else:
                sites[0][label.removeprefix("witness-")] = False
            with self.subTest(change=label), self.assertRaises(InventoryMismatch):
                check_inventory(source, forged)

    def test_initial_exec_tls_aliases_bind_one_template_and_preserve_the_source_order(self):
        body = """
            @state = thread_local(initialexec) global i32 0, align 4
            @choose = hidden thread_local(initialexec) alias i32, ptr @state
            @second = hidden thread_local(initialexec) alias i32, ptr @state
        """
        options = dict(library_path=self.library, expected_sha256=self.library_sha256)
        for triple in baseline.TRIPLES:
            source = self.write(body + (CET if triple.startswith("x86_64") else ""), triple=triple)
            for path in (source, self.bitcode(source)):
                with self.subTest(triple=triple, fmt=path.suffix):
                    with self.assertRaises(baseline.importer.ImportFailure):
                        baseline.importer.import_module(path, **options)
                    module = baseline.importer.import_module(
                        path, tls_profile="linux-elf-static-nonpreemptive-v1", **options)
                    original = self.reader.read(path)
                    check_inventory(original, module)
                    self.assertEqual(module["target"]["strict_fp_profile"], "integer_only_v1")
                    with self.assertRaises(InventoryMismatch):
                        check_inventory(original, {**module, "target": {**module["target"], "strict_fp_profile": None}})
                    self.assertEqual(module["initial_exec_tls_aliases"], ["choose", "second"])
                    self.assertEqual([g["name"] for g in module["globals"]], ["state"])
                    for key, names in (("initial_exec_tls_aliases", []),
                                       ("initial_exec_tls_aliases", ["choose", "choose"]),
                                       ("initial_exec_tls_aliases", ["second", "choose"]),
                                       ("aliases", module["aliases"][::-1])):
                        with self.assertRaises(InventoryMismatch):
                            check_inventory(original, {**module, key: names})
                    del module["initial_exec_tls_aliases"]
                    with self.assertRaises(InventoryMismatch):
                        check_inventory(original, module)

    def test_initial_exec_tls_alias_storage_does_not_generalize_to_unbound_aliases(self):
        body = """
            @state = thread_local(initialexec) global i32 0, align 4
            @other = hidden thread_local(initialexec) alias i32, ptr @state
        """
        for change in (body.replace("hidden ", ""), body.replace("hidden", "weak hidden"),
                       body.replace("initialexec) global", "localexec) global"),
                       body.replace("initialexec) alias", "localexec) alias"),
                       body.replace("i32 0", "i32 7"),
                       body + "define void @called() { ret void }"):
            source = self.write(change, triple="x86_64-unknown-linux-gnu")
            for path in (source, self.bitcode(source)):
                with self.subTest(body=change, fmt=path.suffix):
                    with self.assertRaises(baseline.importer.ImportFailure):
                        baseline.importer.import_module(
                            path, library_path=self.library, expected_sha256=self.library_sha256,
                            tls_profile="linux-elf-static-nonpreemptive-v1")

    def test_protected_tls_address_and_function_alias_chain_are_source_bound(self):
        body = f"""
            @state = external thread_local(initialexec) global i32, align 4
            @outer = weak alias ptr (), ptr @middle
            @middle = alias ptr (), ptr @address
            declare ptr @llvm.threadlocal.address.p0(ptr)
            define hidden ptr @address() {STRONG} {{
              %p = tail call align 4 ptr @llvm.threadlocal.address.p0(ptr align 4 @state)
              ret ptr %p
            }}
        """
        for triple in baseline.TRIPLES:
            source = self.write(body + (CET if triple.startswith("x86_64") else ""), triple=triple)
            for path in (source, self.bitcode(source)):
                with self.subTest(triple=triple, fmt=path.suffix):
                    kw = dict(library_path=self.library, expected_sha256=self.library_sha256)
                    with self.assertRaises(baseline.importer.ImportFailure):
                        baseline.importer.import_module(path, **kw)
                    module = baseline.importer.import_module(
                        path, **kw, tls_profile="linux-elf-static-nonpreemptive-v1")
                    original = self.reader.read(path)
                    check_inventory(original, module)
                    self.assertEqual(original["aliases"]["outer"]["aliasee"], "middle")
                    self.assertEqual([(a["name"], a["linkage"], a["aliasee"]) for a in module["aliases"]],
                                     [("outer", "weak", "address"), ("middle", "external", "address")])
                    self.assertEqual(module["globals"][0]["tls_model"], "initial_exec")
                    fn = next(f for f in module["functions"] if f["name"] == "address")
                    seq = fn["blocks"][0]["instructions"]
                    self.assertEqual(seq[0]["operation"], {"op": "thread_local_address", "global": "state"})
                    for record, key, changed in [
                        (module["target"], "tls_profile", None),
                        (module["globals"][0], "tls_model", "local_exec"),
                        (module["aliases"][0], "aliasee", "middle"),
                        (module["aliases"][1], "linkage", "weak"),
                        (module["aliases"][0], "ty", module["aliases"][0]["ty"] - len(module["types"])),
                        (seq[0]["result"], "ty", False),
                        (seq[0]["result"], "ty", seq[0]["result"]["ty"] - len(module["types"])),
                        (module["provenance"], "refinements", []),
                        (seq[0], "operation", {"op": "thread_local_address", "global": "other"}),
                        (seq[0]["result"], "ty", module["globals"][0]["ty"]),
                    ]:
                        saved, record[key] = record[key], changed
                        with self.assertRaises(InventoryMismatch):
                            check_inventory(original, module)
                        record[key] = saved
                    extra = copy.deepcopy(seq[0])
                    extra["result"]["id"] += 1
                    seq.append(extra)
                    with self.assertRaisesRegex(InventoryMismatch, "unaccounted scalar intrinsic"):
                        check_inventory(original, module)

    def test_function_alias_chains_require_strong_same_typed_links(self):
        body = """
            @outer = weak alias i32 (), ptr @middle
            @middle = alias i32 (), ptr @owner
            define i32 @owner() { ret i32 1 }
        """
        for triple in baseline.TRIPLES:
            # LLVM itself rejects a chain through an interposable alias.
            text = self.write(body.replace("middle = alias", "middle = weak alias"), triple=triple)
            with self.assertRaisesRegex(baseline.importer.ImportFailure, "interposable alias"):
                baseline.importer.import_module(text, library_path=self.library, expected_sha256=self.library_sha256)
            for old, new in (("middle = alias", "middle = internal alias"),
                             ("define i32", "define weak i32"),
                             ("weak alias i32", "weak alias i64")):
                source = self.write(body.replace(old, new), triple=triple)
                for path in (source, self.bitcode(source)):
                    with self.subTest(triple=triple, fmt=path.suffix, change=new):
                        with self.assertRaises(baseline.importer.ImportFailure):
                            baseline.importer.import_module(path, library_path=self.library,
                                                            expected_sha256=self.library_sha256)

    def test_embedded_provider_checker_requires_both_original_policies(self):
        # Execute the asset shipped by olangc even when this test runs alone.
        path = baseline.ROOT / "src/bin/olangc/native_runtime/source_inventory.py"
        spec = importlib.util.spec_from_file_location("embedded_inventory", path)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        reader = helper.Reader(self.library, self.library_sha256)
        source = self.write(BODY + CET)
        for path in (source, self.bitcode(source)):
            original = reader.read(path)
            candidate = baseline.importer.import_module(
                path, library_path=self.library, expected_sha256=self.library_sha256)
            helper.check_inventory(original, candidate)
            for key in ("stack_protection", "x86_branch_protection"):
                with self.subTest(format=path.suffix, removed=key):
                    self.assertEqual(original[key], candidate[key])
                    stripped = dict(candidate)
                    del stripped[key]
                    with self.assertRaisesRegex(helper.InventoryMismatch, "original " + key + " changed"):
                        helper.check_inventory(original, stripped)

    def test_unsupported_protection_cannot_hide_behind_rebound_digest(self):
        module = self.import_ir(BODY + CET)
        check_inventory(self.reader.read(self.source), module)
        changes = [(STRONG, "nocf_check " + STRONG),
                   ("@finish(ptr)", "@finish(ptr) nocf_check")]
        for attr in ("nocf_check", '"nocf_check"', "ssp", STRONG, "sspreq"):
            changes.append(("@finish(ptr %p)", "@finish(ptr %p) " + attr))
        for old, new in changes:
            path = self.write(BODY.replace(old, new) + CET)
            for source in (path, self.bitcode(path)):
                with self.subTest(attribute=new, format=source.suffix):
                    changed = copy.deepcopy(module)
                    changed["provenance"]["input_sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
                    with self.assertRaisesRegex(InventoryMismatch, "protection override"):
                        check_inventory(self.reader.read(source), changed)

    def test_protected_scalars_and_cold_calls_are_checked_on_each_target(self):
        for triple in baseline.TRIPLES:
            with self.subTest(triple=triple):
                source = self.write(f"""
                    declare i64 @finish(ptr, i1, i32)
                    define i64 @save(ptr %p) {STRONG} {{
                      ret i64 0
                    cold:
                      %r = call i64 @finish(ptr %p, i1 true, i32 1)
                      ret i64 %r
                    }}
                """, triple=triple)
                self.assertEqual(self.reader.read(source)["stack_protection"],
                                 [dict(function="save", kind="sspstrong", buffer_size=8)])
            for ty in ("i65", "float", "<2 x i32>", "{i64, i64}", "ptr addrspace(1)"):
                for body in (f"define void @f({ty} %a) {STRONG} {{ ret void }}",
                             f"define {ty} @f() {STRONG} {{ ret {ty} zeroinitializer }}",
                             f"""declare {ty} @provider()
                                 define void @f() {STRONG} {{
                                   ret void
                                 cold:
                                   %r = call {ty} @provider()
                                   ret void
                                 }}"""):
                    with self.subTest(triple=triple, body=body):
                        with self.assertRaisesRegex(InventoryMismatch, "sspstrong requires scalar"):
                            self.reader.read(self.write(body, triple=triple))

    def test_scalar_minmax_under_strong_policy_retains_operation_and_operands(self):
        for triple in baseline.TRIPLES:
            for family, width in (("smin", 1), ("smax", 9), ("umin", 64), ("umax", 32)):
                ty = f"i{width}"
                intrinsic = f"llvm.{family}.{ty}"
                source = self.write(f"""
                    declare {ty} @{intrinsic}({ty}, {ty})
                    define {ty} @pick({ty} %x) {STRONG} {{
                      %r = tail call {ty} @{intrinsic}({ty} %x, {ty} 1)
                      ret {ty} %r
                    }}
                """, triple=triple)
                for path in (source, self.bitcode(source)):
                    with self.subTest(triple=triple, intrinsic=intrinsic, fmt=path.suffix):
                        original = self.reader.read(path)
                        module = baseline.importer.import_module(
                            path, library_path=self.library, expected_sha256=self.library_sha256)
                        check_inventory(original, module)
                        self.assertEqual(module["stack_protection"],
                                         [dict(function="pick", kind="sspstrong", buffer_size=8)])
                        pick = next(f for f in module["functions"] if f["name"] == "pick")
                        ins, = pick["blocks"][0]["instructions"]
                        op = ins["operation"]
                        self.assertEqual((op["op"], op["kind"]), ("integer_min_max", family))
                        self.assertEqual(op["lhs"]["kind"], "value")
                        self.assertEqual(op["rhs"]["bits"], "1")
                        op["kind"] = "smin" if family != "smin" else "umin"
                        with self.assertRaises(InventoryMismatch):
                            check_inventory(original, module)
                        op["kind"] = family
                        op["rhs"]["bits"] = "0"
                        with self.assertRaises(InventoryMismatch):
                            check_inventory(original, module)

    def test_minmax_cannot_change_width_or_gain_an_extra_unused_operation(self):
        for triple in baseline.TRIPLES:
            source = self.write(f"""
                declare i32 @llvm.smin.i32(i32, i32)
                define i64 @choose(i64 %a, i64 %b, i8 %unused) {STRONG} {{
                  %x = trunc i64 %a to i32
                  %y = trunc i64 %b to i32
                  %r = call i32 @llvm.smin.i32(i32 %x, i32 %y)
                  %out = zext i32 %r to i64
                  ret i64 %out
                }}
            """, triple=triple)
            for path in (source, self.bitcode(source)):
                with self.subTest(triple=triple, fmt=path.suffix):
                    original = self.reader.read(path)
                    module = baseline.importer.import_module(
                        path, library_path=self.library, expected_sha256=self.library_sha256)
                    check_inventory(original, module)
                    choose = next(f for f in module["functions"] if f["name"] == "choose")
                    seq = choose["blocks"][0]["instructions"]
                    self.assertEqual(seq[2]["operation"]["op"], "integer_min_max")
                    extra = copy.deepcopy(seq[2])
                    extra["result"]["id"] = seq[-1]["result"]["id"] + 1
                    seq.append(extra)
                    with self.assertRaisesRegex(InventoryMismatch, "unaccounted scalar intrinsic"):
                        check_inventory(original, module)
                    seq.pop()
                    # Preserve SSA identities and change both operand producers
                    # and the result together, leaving a well-typed i8 operation.
                    for ins in seq[:3]:
                        ins["result"]["ty"] = module["types"].index(dict(kind="int", bits=8))
                    with self.assertRaisesRegex(InventoryMismatch, "intrinsic operation"):
                        check_inventory(original, module)

    def test_minmax_accepts_an_invoke_result_only_on_the_normal_edge(self):
        body = """
            declare i32 @llvm.umax.i32(i32, i32)
            declare i32 @personality(i32, i32, i64, ptr, ptr)
            declare i32 @compute(i32)
            define i32 @wrapped(i32 %a) personality ptr @personality {
              %x = invoke i32 @compute(i32 %a) to label %normal unwind label %landing
            normal:
              %v = call i32 @llvm.umax.i32(i32 %x, i32 1)
              ret i32 %v
            landing:
              %e = landingpad {ptr, i32} cleanup
              resume {ptr, i32} %e
            }
        """
        for triple in baseline.TRIPLES:
            with self.subTest(triple=triple):
                module = self.import_ir(body, triple=triple)
                source = self.reader.read(self.source)
                check_inventory(source, module)
                wrapped = next(f for f in module["functions"] if f["name"] == "wrapped")
                entry, normal, _ = wrapped["blocks"]
                op = normal["instructions"][0]["operation"]
                self.assertEqual(op["lhs"]["id"], entry["terminator"]["result"]["id"])
                op["lhs"]["id"] = wrapped["params"][0]["id"]
                with self.assertRaisesRegex(InventoryMismatch, "intrinsic operation"):
                    check_inventory(source, module)
                protected = body.replace("personality ptr", STRONG + " personality ptr")
                with self.assertRaisesRegex(baseline.importer.ImportFailure, "sspstrong"):
                    self.import_ir(protected, triple=triple)
                with self.assertRaisesRegex(InventoryMismatch, "stack protection"):
                    self.reader.read(self.source)

    def test_protected_minmax_does_not_admit_storage_or_other_intrinsics(self):
        body = f"""
            declare i32 @llvm.umax.i32(i32, i32)
            define i32 @pick(i32 %x) {STRONG} {{
              %r = call i32 @llvm.umax.i32(i32 %x, i32 1)
              ret i32 %r
            cold:
              unreachable
            }}
        """
        for triple in baseline.TRIPLES:
            for changed in (body.replace("unreachable", "%p = alloca i8\n unreachable"),
                            body.replace("llvm.umax", "llvm.usub.sat"),
                            body.replace("i32", "i65"),
                            body.replace("i32 1)", 'i32 1) [ "deopt"() ]')):
                path = self.write(changed, triple=triple)
                for source in (path, self.bitcode(path)):
                    with self.subTest(triple=triple, body=changed, fmt=source.suffix):
                        with self.assertRaisesRegex(InventoryMismatch, "sspstrong"):
                            self.reader.read(source)
                        failure = r"llvm\.umax\.i65 requires explicit lowering" if "i65" in changed else "sspstrong"
                        with self.assertRaisesRegex(baseline.importer.ImportFailure, failure):
                            baseline.importer.import_module(
                                source, library_path=self.library, expected_sha256=self.library_sha256)

    def test_storage_and_indirect_calls_in_cold_blocks_are_rejected(self):
        for attribute in ("sret(i64)", "byval(i32)", "byref(i32)"):
            for token in ("@save(ptr", "@finish(ptr)", "@finish(ptr %p)"):
                with self.subTest(attribute=attribute, token=token):
                    changed = BODY.replace(token, token.replace("ptr", "ptr " + attribute))
                    changed = changed.replace("  call", "  ret void\ncold:\n  call")
                    with self.assertRaisesRegex(InventoryMismatch, "typed ABI storage"):
                        self.reader.read(self.write(changed))
        for instruction in ("call void %p()", "call i32 @finish(ptr %p)", "%x = alloca i8"):
            with self.subTest(instruction=instruction):
                changed = BODY.replace("call void @finish(ptr %p)", "ret void\ncold:\n  " + instruction)
                with self.assertRaisesRegex(InventoryMismatch, "sspstrong"):
                    self.reader.read(self.write(changed))

    def test_native_storage_cannot_be_added_to_any_signature(self):
        module = self.import_ir(BODY)
        original = self.reader.read(self.source)
        check_inventory(original, module)
        for role in ("save", "finish", "call"):
            for key, value in (("return_storage", {"param": 0, "ty": 0}), ("param_attributes", [["byval"]])):
                with self.subTest(role=role, field=key):
                    changed = copy.deepcopy(module)
                    functions = {f["name"]: f for f in changed["functions"]}
                    call = functions["save"]["blocks"][0]["instructions"][0]["operation"]
                    owner = call if role == "call" else functions[role]
                    owner["signature"][key] = value
                    with self.assertRaisesRegex(InventoryMismatch, "sspstrong .*storage"):
                        check_inventory(original, changed)
