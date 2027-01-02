"""Qualify integer-only strictfp while keeping real FP execution fail closed.

These are capability-boundary tests, not evidence of floating-point lowering.
The original musl vfprintf unit requires both strictfp and constrained f80
operations with dynamic rounding; stripping an attribute cannot qualify it.
"""
import hashlib
import copy
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests.ocore_llvm_source_inventory import Reader, InventoryMismatch, check_inventory
from tests import test_ocore_llvm_memory_import as memory
from tests import test_ocore_native_weak as weak
from scripts.check_ocore_native_equivalence import TARGETS, canonical_target_coverage, execution_prefix


INTEGER_BODY = '''
declare i64 @read_environment()
declare void @write_environment(i64)
define i64 @integer_only(i64 %value) strictfp {
  %a = mul i64 %value, 17
  %b = xor i64 %a, 42
  ret i64 %b
}
define i64 @wide_integer_only(i64 %value) strictfp {
  %w = zext i64 %value to i128
  %a = mul i128 %w, 18446744073709551617
  %upper = lshr i128 %a, 64
  %r = trunc i128 %upper to i64
  ret i64 %r
}
define i64 @ordered_effects(i64 %value, i64 %environment) strictfp {
  call void @write_environment(i64 %environment) strictfp
  %actual = call i64 @read_environment() strictfp
  %integer = call i64 @integer_only(i64 %value) strictfp
  %r = xor i64 %actual, %integer
  ret i64 %r
}
'''


def integer_copy_body():
    # Keep all eight integer lane shapes live across the first store. The
    # driver deliberately aliases source and destination in both directions.
    loads, stores = [], []
    offset = 0
    for width in (64, 128):
        for lane in (8, 16, 32, 64):
            ty = f"<{width // lane} x i{lane}>"
            loads += [f"  %s{offset} = getelementptr i8, ptr %src, i64 {offset}",
                      f"  %v{offset} = load {ty}, ptr %s{offset}, align 1"]
            stores += [f"  %d{offset} = getelementptr i8, ptr %dst, i64 {offset}",
                       f"  store {ty} %v{offset}, ptr %d{offset}, align 1"]
            offset += width // 8
    return "\n".join(["define void @copy_vectors(ptr %src, ptr %dst) strictfp {",
                      *loads, *stores, "  ret void", "}", ""])


def literal_store_body():
    # Use a distinct byte pattern for each lane width, plus aggregate zero.
    # All 19 stores have the same weak alignment at every actual address.
    rows = ["define void @put_literals(ptr %base) strictfp {"]
    slot = 0
    for width in (32, 64, 128):
        for lane in (8, 16, 32, 64):
            if lane >= width:
                continue
            ty = f"<{width // lane} x i{lane}>"
            raw = bytes((131 + 17 * (slot + 1 + i)) % 256 for i in range(width // 8))
            size = lane // 8
            fields = [f"i{lane} {int.from_bytes(raw[i:i+size], 'little')}"
                      for i in range(0, len(raw), size)]
            for value in ("<" + ", ".join(fields) + ">", "zeroinitializer"):
                rows.extend([f"  %p{slot} = getelementptr i8, ptr %base, i64 {slot * 24}",
                             f"  store {ty} {value}, ptr %p{slot}, align 1"])
                slot += 1
    rows.extend([f"  %ptrs = getelementptr i8, ptr %base, i64 {slot * 24}",
                 "  store <2 x ptr> zeroinitializer, ptr %ptrs, align 1", "  ret void", "}"])
    return "\n".join(rows) + "\n"


def trailing_zeros_body():
    rows = []
    for width in (32, 64):
        name = f"llvm.cttz.i{width}"
        rows.append(f"declare i{width} @{name}(i{width}, i1 immarg)")
        for flag in ("true", "false"):
            # Keep the C interface i64 on every target, including RV64.
            rows.append(f"define i64 @zeros{width}_{flag}(i64 %x) strictfp {{")
            if width == 32:
                rows.append("  %lo = trunc i64 %x to i32")
            arg = "%lo" if width == 32 else "%x"
            rows.append(f"  %count = call i{width} @{name}(i{width} {arg}, i1 {flag})")
            if width == 32:
                rows.extend(["  %wide = zext i32 %count to i64", "  ret i64 %wide"])
            else:
                rows.append("  ret i64 %count")
            rows.append("}")
    return "\n".join(rows) + "\n"


def carrier():
    prefix = weak.carrier(11).split("extern u64 chosen_global", 1)[0]
    return prefix + r'''
#if defined(__x86_64__)
u64 read_environment(void) {
 unsigned short cw,sw; unsigned int mx;
 __asm__ volatile("fnstcw %0":"=m"(cw));
 __asm__ volatile("fnstsw %0":"=m"(sw));
 __asm__ volatile("stmxcsr %0":"=m"(mx));
 return cw|((u64)sw<<16)|((u64)mx<<32);
}
void write_environment(u64 state) {
 unsigned short cw=state; unsigned int mx=state>>32;
 __asm__ volatile("fldcw %0"::"m"(cw));
 __asm__ volatile("ldmxcsr %0"::"m"(mx));
}
static u64 environment_case(u64 original,u64 mode,u64 flags) {
 return (original & ~((3ULL<<10)|(3ULL<<45)|(63ULL<<32)))
        |(mode<<10)|(mode<<45)|(flags<<32);
}
#elif defined(__aarch64__)
u64 read_environment(void) {
 u64 control,status;
 __asm__ volatile("mrs %0,fpcr":"=r"(control));
 __asm__ volatile("mrs %0,fpsr":"=r"(status));
 return control|(status<<32);
}
void write_environment(u64 state) {
 u64 control=(unsigned int)state,status=state>>32;
 __asm__ volatile("msr fpcr,%0"::"r"(control));
 __asm__ volatile("msr fpsr,%0"::"r"(status));
}
static u64 environment_case(u64 original,u64 mode,u64 flags) {
 return (original & ~((3ULL<<22)|(31ULL<<32)))|(mode<<22)|((flags&31)<<32);
}
#else
u64 read_environment(void) {
 u64 state; __asm__ volatile("csrr %0,fcsr":"=r"(state)); return state;
}
void write_environment(u64 state) { __asm__ volatile("csrw fcsr,%0"::"r"(state)); }
static u64 environment_case(u64 original,u64 mode,u64 flags) {
 return (original & ~255ULL)|(mode<<5)|(flags&31);
}
#endif
extern u64 integer_only(u64),wide_integer_only(u64),ordered_effects(u64,u64);
extern void copy_vectors(const unsigned char *,unsigned char *);
extern u64 zeros32_true(u64),zeros32_false(u64),zeros64_true(u64),zeros64_false(u64);
extern void put_literals(unsigned char *);
static int check_literals(u64 state) {
 _Alignas(16) unsigned char area[480];
 const unsigned widths[]={4,4,8,8,8,16,16,16,16};
 for(unsigned offset=0;offset<16;offset++) {
  for(unsigned j=0;j<sizeof area;j++)area[j]=(j*13+73)&255;
  put_literals(area+offset);
  if(read_environment()!=state)return 45;
  for(unsigned j=0;j<sizeof area;j++) {
   unsigned slot=j<offset ? 19 : (j-offset)/24;
   unsigned k=(j-offset)%24, expected=(j*13+73)&255;
   if(slot<18 && k<widths[slot/2])
    expected=(slot&1) ? 0 : (131+17*(slot+1+k))&255;
   if(slot==18 && k<16)expected=0;
   if(area[j]!=expected)return 46;
  }
 }
 return 0;
}
static int check_counts(u64 state) {
 // Only false defines the original result at zero.
 if(zeros32_false(0)!=32 || read_environment()!=state)return 39;
 if(zeros64_false(0)!=64 || read_environment()!=state)return 40;
 for(unsigned bit=0;bit<64;bit++) {
  u64 one=1ULL<<bit;
  for(unsigned upper=0;upper<2;upper++) {
   u64 value=upper ? 0ULL-one : one;
   if(zeros64_false(value)!=bit || read_environment()!=state)return 41;
   if(zeros64_true(value)!=bit || read_environment()!=state)return 42;
   if(bit<32) {
    if(zeros32_false(value)!=bit || read_environment()!=state)return 43;
    if(zeros32_true(value)!=bit || read_environment()!=state)return 44;
   }
  }
 }
 return 0;
}
static int check_copies(u64 state) {
 unsigned char area[160],original[160];
 const int shifts[]={0,-17,-1,1,7,16,23};
 for(unsigned i=0;i<7;i++) {
  for(unsigned j=0;j<sizeof(area);j++)
   original[j]=area[j]=(j*173+19+(unsigned)state)&255;
  const unsigned source=33,dest=33+shifts[i];
  copy_vectors(area+source,area+dest);
  if(read_environment()!=state)return 37;
  for(unsigned j=0;j<sizeof(area);j++) {
   unsigned index=(j>=dest&&j<dest+96)?j-dest+source:j;
   if(area[j]!=original[index])return 38;
  }
 }
 return 0;
}
int conformance_main(void) {
 const u64 original=read_environment();
 const u64 flags[]={0,1,2,4,8,16,31};
 const u64 inputs[]={0,1,42,0xffffffffULL,0x8000000000000000ULL,~0ULL};
 for(u64 mode=0;mode<4;mode++)for(u64 flag=0;flag<7;flag++) {
  const u64 state=environment_case(original,mode,flags[flag]);
  write_environment(state);
  if(read_environment()!=state)return 30;
  int error=check_copies(state); if(error)return error;
  error=check_counts(state); if(error)return error;
  error=check_literals(state); if(error)return error;
  for(u64 i=0;i<6;i++) {
   const u64 expected=(inputs[i]*17)^42;
   if(integer_only(inputs[i])!=expected)return 31;
   if(read_environment()!=state)return 32;
   if(wide_integer_only(inputs[i])!=inputs[i])return 35;
   if(read_environment()!=state)return 36;
   // The next call must preserve the original provider's state transition
   // and read it back before the ordinary integer calculation.
   write_environment(original);
   if(ordered_effects(inputs[i],state)!=(expected^state))return 33;
   if(read_environment()!=state)return 34;
  }
 }
 write_environment(original);
 static const char message[]="OCORE-STRICTFP-INTEGER PASS\n";
#if defined(__x86_64__)
 syscall3(1,1,(u64)message,sizeof(message)-1);
#else
 syscall3(64,1,(u64)message,sizeof(message)-1);
#endif
 return 0;
}
#if defined(__x86_64__)
__asm__(".global _start\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall conformance_main\nmov %eax,%edi\nmov $60,%eax\nsyscall\nud2\n");
#elif defined(__aarch64__)
__asm__(".global _start\n_start:\nbl conformance_main\nmov x8,#93\nsvc #0\nbrk #0\n");
#else
__asm__(".global _start\n_start:\ncall conformance_main\nli a7,93\necall\nebreak\n");
#endif
'''


def required_copy_coverage(records, targets):
    """Require an observed original and O-core pair per canonical backend."""
    catalog = canonical_target_coverage(targets)
    if not {"x86_64", "aarch64", "riscv64"}.issubset(targets):
        raise RuntimeError("missing primary ISA")
    expected = Counter((isa, kind) for isa in targets for kind in ("reference", "native"))
    observed = Counter((row["isa"], row["kind"]) for row in records)
    if observed != expected or any(
            row["exit_code"] != 0 or row["stdout"] != "OCORE-STRICTFP-INTEGER PASS\n"
            for row in records):
        raise RuntimeError("incomplete or failed strict integer execution pairs")
    return catalog["canonical_targets"]


class StrictFloatingPointTests(unittest.TestCase):
    setUpClass = classmethod(baseline.LlvmImportTests.setUpClass.__func__)
    write = baseline.LlvmImportTests.write

    def setUp(self):
        retained = os.environ.get("OCORE_TEST_STRICT_FP_OUTPUT_DIR")
        if retained:
            Path(retained).mkdir(parents=True, exist_ok=True)
            self.directory = Path(tempfile.mkdtemp(prefix="run-", dir=retained))
            self.source = self.directory / "input.ll"
        else:
            baseline.LlvmImportTests.setUp(self)

    def assert_rejected_text_and_bitcode(self, body, fragments, *, text_only=False):
        for triple in baseline.TRIPLES:
            source = self.write(body, triple=triple)
            paths = (source,) if text_only else (
                source, memory.LlvmMemoryImportTests.bitcode(self, source))
            for path in paths:
                with self.subTest(triple=triple, format=path.suffix):
                    with self.assertRaises(importer.ImportFailure) as raised:
                        importer.import_module(path, library_path=self.library,
                                               expected_sha256=self.library_sha256)
                    self.assertEqual(raised.exception.stage, "import")
                    for fragment in fragments:
                        self.assertIn(fragment, str(raised.exception))

    def test_strictfp_integer_profile_preserves_calls_and_provenance(self):
        for triple in baseline.TRIPLES:
            source = self.write(INTEGER_BODY, triple=triple)
            binary = memory.LlvmMemoryImportTests.bitcode(self, source)
            for path in (source, binary):
                module = importer.import_module(path, library_path=self.library,
                                                expected_sha256=self.library_sha256)
                notes = module["provenance"]["refinements"]
                self.assertEqual(module["target"]["strict_fp_profile"], "integer_only_v1")
                self.assertTrue(any("strictfp-integer-v1 function" in n for n in notes))
                self.assertTrue(any("strictfp-integer-v1 callsite" in n for n in notes))
                self.assertEqual(module["provenance"]["input_sha256"],
                                 hashlib.sha256(path.read_bytes()).hexdigest())
                function = next(fn for fn in module["functions"] if fn["name"] == "ordered_effects")
                calls = [item["operation"]["callee"]["name"]
                         for block in function["blocks"] for item in block["instructions"]
                         if item["operation"]["op"] == "call"]
                self.assertEqual(calls, ["write_environment", "read_environment", "integer_only"])

    def test_strict_literal_stores_bind_lanes_addresses_and_neighboring_effects(self):
        reader = Reader(self.library, self.library_sha256)
        body = """
define void @put(ptr %out, ptr %src) strictfp {
  %dst = getelementptr i8, ptr %out, i64 13
  %v = load <2 x i32>, ptr %src, align 1
  store <4 x i8> <i8 -1, i8 4, i8 7, i8 0>, ptr %dst, align 1
  store i8 1, ptr %src, align 1
  store <4 x i16> zeroinitializer, ptr %src, align 1
  store <2 x i32> <i32 4, i32 -1>, ptr %out, align 1
  store <2 x i64> <i64 0, i64 -1>, ptr %src, align 1
  store <2 x ptr> zeroinitializer, ptr %out, align 1
  store <2 x i32> %v, ptr %dst, align 1
  ret void
}
"""
        for triple in baseline.TRIPLES:
            source = self.write(body, triple=triple)
            for path in (source, memory.LlvmMemoryImportTests.bitcode(self, source)):
                with self.subTest(triple=triple, format=path.suffix):
                    original = reader.read(path)
                    module = importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                    proof = check_inventory(original, module)
                    self.assertFalse(proof["executable_semantics_qualified"])
                    self.assertEqual(module["target"]["strict_fp_profile"], "integer_only_v1")
                    self.assertTrue(any("ordinary vector literal stores" in note
                                        for note in module["provenance"]["refinements"]))
                    self.assertEqual(len(proof["mappings"]["strict_integer_copies"]["put"]), 1)
                    literals = proof["mappings"]["strict_vector_literal_stores"]["put"]
                    self.assertEqual(len(literals), 5)
                    first = literals[0]["operation"]["value"]
                    self.assertEqual([x["bits"] for x in first["elements"]], ["255", "4", "7", "0"])
                    self.assertEqual(literals[-1]["operation"]["value"], {
                        "kind": "aggregate_zero", "type": {"kind": "vector", "len": 2,
                            "element": {"kind": "pointer", "address_space": 0}}})
                    for fault in ("lane", "width", "poison", "null", "offset", "order", "volatile",
                                  "align", "destination", "missing", "profile"):
                        changed = copy.deepcopy(module)
                        rows = changed["functions"][0]["blocks"][0]["instructions"]
                        value = rows[2]["operation"]["value"]
                        if fault == "lane":
                            value["elements"][0]["bits"] = "254"
                        elif fault == "width":
                            changed["types"][value["ty"]]["len"] = 4.0
                        elif fault == "poison":
                            lane = value["elements"][0]
                            value["elements"][0] = dict(kind="poison", ty=lane["ty"])
                        elif fault == "null":
                            rows[7]["operation"]["value"] = rows[4]["operation"]["value"]
                        elif fault == "offset":
                            rows[0]["operation"]["offset"]["bits"] = "14"
                        elif fault == "order":
                            rows[2], rows[3] = rows[3], rows[2]
                        elif fault == "volatile":
                            rows[2]["operation"]["volatile"] = True
                        elif fault == "align":
                            rows[2]["operation"]["alignment"] = True
                        elif fault == "destination":
                            rows[2]["operation"]["pointer"]["id"] = 0
                        elif fault == "missing":
                            del rows[2]
                        elif fault == "profile":
                            changed["target"]["strict_fp_profile"] = "scalar_dynamic_mul_v1"
                        with self.assertRaises(InventoryMismatch, msg=fault):
                            check_inventory(original, changed)

    def test_strict_literal_stores_reject_unsupported_bits_and_operations(self):
        for value in (
            "<2 x i32> poison", "<2 x i32> undef", "<2 x i32> <i32 0, i32 poison>",
            "<2 x i32> <i32 undef, i32 3>", "<64 x i1> zeroinitializer",
            "<1 x i64> zeroinitializer", "<3 x i8> zeroinitializer",
            "<4 x i64> zeroinitializer", "<2 x float> zeroinitializer",
            "<1 x ptr> zeroinitializer", "<2 x ptr> <ptr null, ptr @other>",
            "volatile <2 x ptr> zeroinitializer", "volatile <2 x i64> zeroinitializer",
        ):
            body = f"""
@other = external global i8
define void @put(ptr %out) strictfp {{
  store {value}, ptr %out, align 1
  ret void
}}
"""
            with self.subTest(value=value):
                self.assert_rejected_text_and_bitcode(body, ())

    def test_strict_literal_store_stack_and_memory_effects(self):
        reader = Reader(self.library, self.library_sha256)
        body = """
declare void @llvm.lifetime.start.p0(ptr)
declare void @llvm.lifetime.end.p0(ptr)
declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1 immarg)
define void @put(ptr %src) strictfp {
  %buf = alloca [32 x i8], align 16
  call void @llvm.lifetime.start.p0(ptr %buf) strictfp
  call void @llvm.memcpy.p0.p0.i64(ptr align 16 %buf, ptr align 2 %src, i64 32, i1 false) strictfp
  call void @llvm.memset.p0.i64(ptr align 8 %buf, i8 7, i64 16, i1 false) strictfp
  store <2 x i64> zeroinitializer, ptr %buf, align 16
  call void @llvm.lifetime.end.p0(ptr %buf) strictfp
  ret void
}
"""
        for triple in baseline.TRIPLES:
            source = self.write(body, triple=triple)
            for path in (source, memory.LlvmMemoryImportTests.bitcode(self, source)):
                original = reader.read(path)
                module = importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                check_inventory(original, module)
                effects = original["functions"]["put"]["strict_copy_effects"]
                self.assertEqual([row["operation"]["op"] for row in effects],
                                 ["alloca", "lifetime", "memory_copy", "memory_set", "store", "lifetime"])
                for index, key, value in (
                        (0, "size", 64), (0, "alignment", 8), (1, "end", True),
                        (2, "destination_alignment", 1), (2, "source_alignment", 1),
                        (2, "allow_overlap", True), (2, "volatile", True), (3, "alignment", 1),
                        (3, "value", dict(kind="value", id=0)), (5, "pointer", dict(kind="value", id=0)),
                        (4, "swap", 3), (2, "swap", 3), (1, "swap", 2), (4, "swap", 5)):
                    with self.subTest(triple=triple, format=path.suffix, index=index, key=key):
                        changed = copy.deepcopy(module)
                        rows = next(f for f in changed["functions"] if f["name"] == "put")["blocks"][0]["instructions"]
                        if key == "swap":
                            rows[index], rows[value] = rows[value], rows[index]
                        else:
                            rows[index]["operation"][key] = value
                        with self.assertRaises(InventoryMismatch):
                            check_inventory(original, changed)

    def test_strict_literal_stores_bind_producers_through_calls(self):
        reader = Reader(self.library, self.library_sha256)
        body = """
declare ptr @ident(ptr)
declare void @consume(ptr)
define void @put(ptr %out, i8 %v) strictfp {
  %start = getelementptr i8, ptr %out, i64 1
  %dst = call ptr @ident(ptr %start) strictfp
  br label %write
write:
  %later = getelementptr i8, ptr %out, i64 2
  %byte = add i8 %v, 3
  store <2 x i32> <i32 1, i32 2>, ptr %dst, align 1
  store i8 %byte, ptr %dst, align 1
  call void @consume(ptr %later) strictfp
  ret void
}
"""
        for triple in baseline.TRIPLES:
            source = self.write(body, triple=triple)
            for path in (source, memory.LlvmMemoryImportTests.bitcode(self, source)):
                original = reader.read(path)
                module = importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                check_inventory(original, module)
                # The call and store operand IDs are unchanged in every case.
                for block, index, field in ((0, 0, "offset"), (1, 0, "offset"), (1, 1, "rhs")):
                    with self.subTest(triple=triple, format=path.suffix, block=block, index=index):
                        changed = copy.deepcopy(module)
                        fn = next(f for f in changed["functions"] if f["name"] == "put")
                        op = fn["blocks"][block]["instructions"][index]["operation"]
                        op[field]["bits"] = "4"
                        with self.assertRaisesRegex(InventoryMismatch, "producer changed"):
                            check_inventory(original, changed)

    def test_strict_literal_store_unchecked_neighbors_remain_refused(self):
        reader = Reader(self.library, self.library_sha256)
        for name, call in (
                ("llvm.ctpop.i32", "%n = call i32 @llvm.ctpop.i32(i32 1) strictfp"),
                ("llvm.memset.p0.i64", "call void @llvm.memset.p0.i64(ptr %out, i8 0, i64 4, i1 true) strictfp"),
                ("llvm.memmove.p0.p0.i64",
                 "call void @llvm.memmove.p0.p0.i64(ptr %out, ptr %in, i64 8, i1 false) strictfp")):
            source = self.write(f"""
declare i32 @llvm.ctpop.i32(i32)
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1 immarg)
declare void @llvm.memmove.p0.p0.i64(ptr, ptr, i64, i1 immarg)
define void @put(ptr %out, ptr %in) strictfp {{
  {call}
  store <2 x i32> zeroinitializer, ptr %out, align 1
  ret void
}}
""")
            for path in (source, memory.LlvmMemoryImportTests.bitcode(self, source)):
                with self.subTest(name=name, format=path.suffix):
                    original = reader.read(path)
                    record = original["functions"]["put"]
                    self.assertEqual(len(record["vector_sites"]), 1)
                    self.assertIn("intrinsic", record["strict_copy_refusal"])
                    module = importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                    with self.assertRaisesRegex(InventoryMismatch, "intrinsic"):
                        check_inventory(original, module)

    def test_strict_integer_copy_sites_and_mutations(self):
        reader = Reader(self.library, self.library_sha256)
        for triple in baseline.TRIPLES:
            source = self.write(integer_copy_body(), triple=triple)
            for path in (source, memory.LlvmMemoryImportTests.bitcode(self, source)):
                with self.subTest(triple=triple, format=path.suffix):
                    original = reader.read(path)
                    module = importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                    report = check_inventory(original, module)
                    pairs = report["mappings"]["strict_integer_copies"]["copy_vectors"]
                    self.assertEqual(len(pairs), 8)
                    self.assertFalse(report["executable_semantics_qualified"])
                    for pair in pairs:
                        load, store = pair["load"], pair["store"]
                        self.assertEqual(load["result_id"], store["operation"]["value"]["id"])
                        for site in (load, store):
                            self.assertEqual(site["operation"]["alignment"], 1)
                            self.assertIs(site["operation"]["volatile"], False)
                    for fault in ("alignment", "pointer", "order", "missing", "volatile", "rewired"):
                        altered = copy.deepcopy(module)
                        rows = altered["functions"][0]["blocks"][0]["instructions"]
                        stores = [i for i, row in enumerate(rows) if row["operation"]["op"] == "store"]
                        first, second = stores[:2]
                        op = rows[first]["operation"]
                        if fault == "alignment":
                            op["alignment"] = 8
                        elif fault == "pointer":
                            op["pointer"] = rows[second]["operation"]["pointer"]
                        elif fault == "order":
                            rows[first], rows[second] = rows[second], rows[first]
                        elif fault == "missing":
                            del rows[first]
                        elif fault == "volatile":
                            op["volatile"] = True
                        else:
                            op["value"] = rows[second]["operation"]["value"]
                        with self.assertRaises(InventoryMismatch, msg=fault):
                            check_inventory(original, altered)

    def test_strict_integer_copy_binds_neighboring_effects(self):
        reader = Reader(self.library, self.library_sha256)
        source = self.write("""
declare void @touch(ptr)
define void @copy(ptr %src, ptr %dst) strictfp {
  %v = load <16 x i8>, ptr %src, align 1
  store i8 99, ptr %dst, align 1
  call void @touch(ptr %dst) strictfp
  %y = load i8, ptr %dst, align 1
  store <16 x i8> %v, ptr %dst, align 1
  ret void
}
""")
        module = importer.import_module(source, self.library, expected_sha256=self.library_sha256)
        original = reader.read(source)
        check_inventory(original, module)
        for index in (1, 2, 3):
            altered = copy.deepcopy(module)
            rows = next(fn for fn in altered["functions"] if fn["name"] == "copy")["blocks"][0]["instructions"]
            rows[index], rows[4] = rows[4], rows[index]
            with self.assertRaisesRegex(InventoryMismatch, "strictfp copy effect order"):
                check_inventory(original, altered)

    def test_strict_integer_copy_binds_address_producers(self):
        reader = Reader(self.library, self.library_sha256)
        for triple in baseline.TRIPLES:
            source = self.write("""
define void @copy(ptr %src, ptr %dst, i32 %index) strictfp {
  %start = add i32 %index, 1
  %p = getelementptr i8, ptr %src, i64 -1
  %q = getelementptr inbounds i32, ptr %dst, i32 %start
  %v = load <4 x i32>, ptr %p, align 1
  store <4 x i32> %v, ptr %q, align 1
  ret void
}
""", triple=triple)
            for path in (source, memory.LlvmMemoryImportTests.bitcode(self, source)):
                module = importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                original = reader.read(path)
                check_inventory(original, module)
                for fault in ("base", "constant", "bounds", "scale", "index", "extension"):
                    with self.subTest(triple=triple, format=path.suffix, fault=fault):
                        altered = copy.deepcopy(module)
                        ops = [row["operation"] for row in altered["functions"][0]["blocks"][0]["instructions"]]
                        p, q = [op for op in ops if op["op"] == "gep"]
                        if fault == "base":
                            q["base"]["id"] = 0
                        elif fault == "constant":
                            p["offset"]["bits"] = "5"
                        elif fault == "bounds":
                            p["inbounds"] = True
                        elif fault == "scale":
                            next(op for op in ops if op.get("kind") == "mul")["rhs"]["bits"] = "8"
                        elif fault == "index":
                            ops[0]["rhs"]["bits"] = "17"
                        else:
                            next(op for op in ops if op.get("kind") == "s_ext")["kind"] = "z_ext"
                        with self.assertRaisesRegex(InventoryMismatch, "strictfp copy address"):
                            check_inventory(original, altered)

    def test_unsupported_copy_keeps_the_original_inventory(self):
        reader = Reader(self.library, self.library_sha256)
        for triple in baseline.TRIPLES:
            source = self.write("""
declare i32 @llvm.ctpop.i32(i32)
define i32 @copy(ptr %src, ptr %dst, i32 %bits) strictfp {
  %v = load <4 x i32>, ptr %src, align 1
  %count = call i32 @llvm.ctpop.i32(i32 %bits)
  store <4 x i32> %v, ptr %dst, align 1
  ret i32 %count
}
""", triple=triple)
            for path in (source, memory.LlvmMemoryImportTests.bitcode(self, source)):
                with self.subTest(triple=triple, format=path.suffix):
                    original = reader.read(path)
                    record = original["functions"]["copy"]
                    self.assertEqual([row["operation"]["op"] for row in record["vector_sites"]],
                                     ["load", "store"])
                    self.assertIn("unsupported intrinsic", record["strict_copy_refusal"])
                    module = importer.import_module(path, self.library, expected_sha256=self.library_sha256)
                    with self.assertRaisesRegex(InventoryMismatch, "unsupported intrinsic"):
                        check_inventory(original, module)

    def test_strict_integer_copy_excludes_other_vector_behavior(self):
        body = '''
define void @copy(ptr %src, ptr %dst) strictfp {
  %v = load <4 x i32>, ptr %src, align 1
  store <4 x i32> %v, ptr %dst, align 1
  ret void
}
'''
        store = "  store <4 x i32> %v, ptr %dst, align 1"
        for altered in (
            *(body.replace("<4 x i32>", ty) for ty in (
                "<64 x i1>", "<1 x i32>", "<6 x i32>", "<2 x double>", "<2 x ptr>")),
            body.replace("load ", "load volatile "),
            body.replace("store ", "store volatile "),
            body.replace("load ", "load atomic ").replace("%src, align 1", "%src unordered, align 16"),
            body.replace("store ", "store atomic ").replace("%dst, align 1", "%dst unordered, align 16"),
            body.replace(store, ""),
            body.replace(store, store + "\n" + store),
            body.replace(store, "  br label %out\nout:\n" + store),
            body.replace(store, "  %sum = add <4 x i32> %v, %v\n" + store),
            body.replace(store, "  %lane = extractelement <4 x i32> %v, i32 0\n" + store),
            body.replace("ptr %dst)", "ptr %dst, <4 x i32> %arg)"),
            body.replace("define void", "define <4 x i32>").replace("ret void", "ret <4 x i32> %v"),
        ):
            with self.subTest(altered=altered):
                self.assert_rejected_text_and_bitcode(altered, ())

    def test_native_verifier_rechecks_strict_integer_copy(self):
        compiler = Path(os.environ.get("OCOREC", str(baseline.ROOT / "target/debug/ocorec")))
        if not compiler.is_file():
            self.skipTest("built ocorec required")
        module = importer.import_module(self.write(integer_copy_body()), self.library,
                                        expected_sha256=self.library_sha256)
        for fault in ("none", "volatile_load", "volatile_store", "unused", "twice", "width", "float"):
            altered = copy.deepcopy(module)
            rows = altered["functions"][0]["blocks"][0]["instructions"]
            load = next(row for row in rows if row["operation"]["op"] == "load")
            store = next(row for row in rows if row["operation"]["op"] == "store")
            shape = altered["types"][load["result"]["ty"]]
            if fault == "volatile_load":
                load["operation"]["volatile"] = True
            elif fault == "volatile_store":
                store["operation"]["volatile"] = True
            elif fault == "unused":
                rows.remove(store)
            elif fault == "twice":
                rows.append(store)
            elif fault == "width":
                shape["len"] = 3
            elif fault == "float":
                shape.update(len=2, element=len(altered["types"]))
                altered["types"].append({"kind": "float", "bits": 32})
            path = self.directory / f"{fault}.json"
            path.write_text(json.dumps(altered))
            result = subprocess.run([compiler, path, "--input-kind", "native-ir", "--verify-native",
                                     "--receipt", self.directory / f"{fault}.receipt"],
                                    capture_output=True, text=True, timeout=30)
            if fault == "none":
                self.assertEqual(result.returncode, 0, result.stderr)
            else:
                self.assertNotEqual(result.returncode, 0, fault)
                diagnostic = "unsupported floating or pointer vector" if fault == "float" else "strict_fp_profile"
                self.assertIn(diagnostic, result.stderr, fault)

    def test_real_fp_cannot_enter_through_a_strict_integer_result(self):
        self.assert_rejected_text_and_bitcode('''
define i32 @not_integer_only(ptr %value) strictfp {
  %x = load double, ptr %value
  %r = fptosi double %x to i32
  ret i32 %r
}
''', ("strictfp-integer-v1",))

    def test_constrained_dynamic_rounding_remains_explicit_unsupported(self):
        self.assert_rejected_text_and_bitcode('''
declare double @llvm.experimental.constrained.fadd.f64(double, double, metadata, metadata)
define double @add(double %x, double %y) strictfp {
  %r = call double @llvm.experimental.constrained.fadd.f64(double %x, double %y,
    metadata !"round.dynamic", metadata !"fpexcept.strict") strictfp
  ret double %r
}
''', ("intrinsic llvm.experimental.constrained.fadd.f64 requires explicit lowering",))

    def test_existing_integer_admission_and_source_identity_are_preserved(self):
        for triple in baseline.TRIPLES:
            source = self.write('''
define i32 @integer_only(i32 %value) nounwind {
  %r = add i32 %value, 1
  ret i32 %r
}
''', triple=triple)
            module = importer.import_module(source, library_path=self.library,
                                            expected_sha256=self.library_sha256)
            self.assertEqual(module["provenance"]["input_sha256"],
                             hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertEqual(module["functions"][0]["name"], "integer_only")
            self.assertNotIn("strict_fp_profile", module["target"])

    def test_profile_does_not_silently_expand_to_new_operations(self):
        source = self.write(INTEGER_BODY)
        module = importer.import_module(source, library_path=self.library,
                                        expected_sha256=self.library_sha256)
        fake = object.__new__(importer.Importer)
        fake.types = module["types"]
        altered = copy.deepcopy(module["functions"])
        operation = altered[-1]["blocks"][0]["instructions"][0]["operation"]
        operation["op"] = "future_floating_operation"
        with self.assertRaisesRegex(importer.ImportFailure, "no audited environment-preserving realization"):
            fake.audit_strict_fp_integer_operations(altered)

    def test_required_copy_runs_reject_target_and_result_omissions(self):
        records = [dict(isa=isa, kind=kind, exit_code=0, stdout="OCORE-STRICTFP-INTEGER PASS\n")
                   for isa in TARGETS for kind in ("reference", "native")]
        required_copy_coverage(records, TARGETS)
        reduced = {k: v for k, v in TARGETS.items() if k != "riscv64"}
        with self.assertRaisesRegex(RuntimeError, "coverage differs"):
            required_copy_coverage([row for row in records if row["isa"] != "riscv64"], reduced)
        for result in (records[:-1], records + records[:1], [*records[:-1], dict(records[-1], exit_code=1)]):
            with self.assertRaisesRegex(RuntimeError, "execution pairs"):
                required_copy_coverage(result, TARGETS)

    def test_native_and_original_preserve_control_status_and_provider_effects(self):
        compiler = Path(os.environ.get("OCOREC", str(baseline.ROOT / "target/debug/ocorec")))
        sdk = Path(os.environ.get("OCORE_TEST_LLVM22_BIN", str(weak.SDK)))
        linker = shutil.which("ld.lld")
        if not compiler.is_file() or not (sdk / "clang").is_file() or not linker:
            self.skipTest("built compiler, LLVM22 SDK and ld.lld required")
        harness = self.directory / "carrier.c"
        harness.write_text(carrier())
        require_all = os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS") == "1"
        if require_all:
            canonical_target_coverage(TARGETS)
        records = []
        def run(command):
            result = subprocess.run(list(map(str, command)), capture_output=True, timeout=180)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            return result
        for isa, (target, triple, _, flags) in TARGETS.items():
            try:
                prefix = execution_prefix(isa, os.environ.get("OCORE_TEST_QEMU_" + isa.upper()))
            except RuntimeError:
                if require_all:
                    raise
                continue
            source = self.write(INTEGER_BODY + integer_copy_body() + literal_store_body() + trailing_zeros_body(), triple=triple)
            module = importer.import_module(source, library_path=self.library,
                                            expected_sha256=self.library_sha256)
            original = Reader(self.library, self.library_sha256).read(source)
            proof = check_inventory(original, module)
            self.assertEqual(len(proof["mappings"]["strict_vector_literal_stores"]["put_literals"]), 19)
            imported = self.directory / f"{isa}.json"
            imported.write_text(json.dumps(module))
            native, reference, host = [self.directory / f"{isa}-{name}.o"
                                       for name in ("native", "reference", "carrier")]
            run([compiler, imported, "--input-kind", "native-ir", "--emit", "obj",
                 "--target", target, "-o", native])
            options = ["--target=" + triple, *flags, "-O1", "-ffreestanding", "-fno-builtin",
                       "-fno-pic", "-fno-pie", "-fno-stack-protector", "-fno-unwind-tables",
                       "-fno-asynchronous-unwind-tables"]
            run([sdk / "clang", *options, "-c", source, "-o", reference])
            run([sdk / "clang", *options, "-c", harness, "-o", host])
            for kind, obj in (("native", native), ("reference", reference)):
                executable = self.directory / f"{isa}-{kind}"
                run([linker, "-static", "--build-id=none", "-e", "_start", host, obj, "-o", executable])
                result = run([*prefix, executable])
                self.assertEqual(result.stdout, b"OCORE-STRICTFP-INTEGER PASS\n")
                self.assertEqual(result.stderr, b"")
                records.append({"isa": isa, "kind": kind, "exit_code": result.returncode,
                                "stdout": result.stdout.decode(), "executable": str(executable),
                                "sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
                                "runner": prefix, "triple": triple})
        self.assertTrue(any(r["isa"] == "x86_64" for r in records))
        covered = required_copy_coverage(records, TARGETS) if require_all else None
        (self.directory / "execution.json").write_text(json.dumps({"ok": True,
            "scope": "Integer copies, literal stores and calls under strictfp. Floating-point arithmetic remains unqualified.",
            "required_targets_checked": covered,
            "rounding_modes": 4, "exception_flag_patterns": 7, "integer_inputs": 6,
            "literal_stores_per_call": 19, "literal_offsets_per_environment": 16,
            "trailing_zero_calls_per_environment": 386, "unaligned_copy_bytes": 96, "integer_vector_shapes": 8, "overlap_cases": 7,
            "records": records}, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main()
