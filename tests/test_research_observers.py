"""Research controls for compiler candidates and reconstruction observers.

No learned model is invoked. Candidates are deterministic controls: compile
success, ordinary return equivalence, and richer observations are distinct.
Run using python3 -m unittest tests.test_research_observers.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


def required_tool(name):
    path = shutil.which(name)
    if path is None:
        if os.environ.get("OSTADIX_REQUIRE_RESEARCH_TOOLS") == "1":
            raise RuntimeError(f"required tool absent: {name}")
        raise unittest.SkipTest(f"requires {name}")
    return path


def command(args, cwd, ok=True):
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=60)
    if ok and result.returncode != 0:
        raise AssertionError(f"{args}: {result.stdout}\n{result.stderr}")
    return result


# A native consumer cannot infer the bytes from the return value alone.
REFERENCE = """
#include <stdint.h>
uint32_t candidate(uint8_t *p, uint32_t value) {
  p[0] = (uint8_t)(value >> 24);
  p[1] = (uint8_t)(value >> 16);
  p[2] = (uint8_t)(value >> 8);
  p[3] = (uint8_t)value;
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | p[3];
}
"""
DRIVER = """
#include <stdint.h>
#include <stdio.h>
extern uint32_t candidate(uint8_t *, uint32_t);
int main(void) {
  uint32_t values[] = {0, 1, 0x10203040U, 0xffffffffU, 0x80000001U, 0xdeadbeefU};
  for (unsigned i=0; i<sizeof(values)/sizeof(values[0]); ++i) {
    uint8_t bytes[4] = {0};
    uint32_t out = candidate(bytes, values[i]);
    printf("%08x %02x%02x%02x%02x\\n", out,
           bytes[0], bytes[1], bytes[2], bytes[3]);
  }
  return 0;
}
"""


def candidate_ir(byte_order):
    # Return value has the correct mathematical value even in the mutant:
    # swapping the writer's layout and its reader together hides the fault.
    lines = ["define i32 @candidate(ptr %p, i32 %v) {", "entry:"]
    for i, shift in enumerate(byte_order):
        lines += [
            f"  %s{i} = lshr i32 %v, {shift}",
            f"  %b{i} = trunc i32 %s{i} to i8",
            f"  %p{i} = getelementptr i8, ptr %p, i64 {i}",
            f"  store i8 %b{i}, ptr %p{i}, align 1",
            f"  %r{i} = load i8, ptr %p{i}, align 1",
            f"  %w{i} = zext i8 %r{i} to i32",
            f"  %sh{i} = shl i32 %w{i}, {shift}",
        ]
    lines += ["  %a = or i32 %sh0, %sh1", "  %b = or i32 %sh2, %sh3",
              "  %result = or i32 %a, %b", "  ret i32 %result", "}"]
    return "\n".join(lines) + "\n"


class CompilerCandidateObservers(unittest.TestCase):
    def test_return_only_accepts_wrong_layout_but_byte_observer_rejects(self):
        gcc, clang = required_tool("gcc"), required_tool("clang")
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "reference.c").write_text(REFERENCE)
            (root / "driver.c").write_text(DRIVER)
            command([gcc, "-O0", "-fdump-tree-gimple", "-c", "reference.c", "-o", "reference.o"], root)
            dumps = list(root.glob("*.gimple"))
            self.assertEqual(len(dumps), 1)
            self.assertIn("candidate", dumps[0].read_text())
            command([gcc, "driver.c", "reference.o", "-o", "reference"], root)
            reference = command(["./reference"], root).stdout.splitlines()
            self.assertEqual(reference, [f"{x:08x} {x:08x}" for x in
                (0, 1, 0x10203040, 0xffffffff, 0x80000001, 0xdeadbeef)])
            observations = {}
            for label, order in (("exact", (24, 16, 8, 0)),
                                 ("paired_wrong_layout", (0, 8, 16, 24))):
                (root / f"{label}.ll").write_text(candidate_ir(order))
                command([clang, "-O0", "driver.c", f"{label}.ll", "-o", label], root)
                observations[label] = command([f"./{label}"], root).stdout.splitlines()
            self.assertEqual(observations["exact"], reference)
            mutant = observations["paired_wrong_layout"]
            self.assertEqual([line.split()[0] for line in mutant],
                             [line.split()[0] for line in reference])
            self.assertNotEqual(mutant, reference)
            self.assertIn("10203040 40302010", mutant)

    def test_abi_symbol_collision_is_not_a_valid_candidate(self):
        clang = required_tool("clang")
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            good = ("define i32 @one(i32 %x) { ret i32 %x }\n"
                    "define i32 @two(i32 %x, i32 %y) { ret i32 %y }\n"
                    "define i32 @main() {\n"
                    "  %a = call i32 @one(i32 17)\n"
                    "  %b = call i32 @two(i32 0, i32 25)\n"
                    "  %s = add i32 %a, %b\n  ret i32 %s\n}\n")
            (root / "good.ll").write_text(good)
            command([clang, "good.ll", "-o", "good"], root)
            self.assertEqual(command(["./good"], root, ok=False).returncode, 42)
            (root / "collision.ll").write_text(good.replace("@two", "@one"))
            bad = command([clang, "-c", "collision.ll", "-o", "collision.o"], root, ok=False)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("one", bad.stderr)
            self.assertFalse((root / "collision.o").exists())

    def test_reconstruction_legend_is_distinct_from_final_answer(self):
        # The same final product for two source states, with distinct
        # intermediates. This is an independent finite mathematical oracle,
        # not a claim about LLVM emitting particular debugger metadata.
        observations = [(a*c*d, a*c, (a, c)) for a, c, d in ((2,3,5),(3,5,2))]
        self.assertEqual(observations[0][0], observations[1][0])
        self.assertNotEqual(observations[0][1], observations[1][1])
        for final, intermediate, legend in observations:
            self.assertEqual(legend[0] * legend[1], intermediate)
            self.assertEqual(final, 30)


    def test_debug_reconstruction_observer_distinguishes_valid_ir_and_right_legend(self):
        clang, opt = required_tool("clang"), required_tool("opt")
        majors = []
        for tool in (clang, opt):
            version = command([tool, "--version"], Path.cwd()).stdout
            match = re.search(r"(?:clang|LLVM) version (\d+)", version, re.I)
            self.assertIsNotNone(match, version)
            majors.append(int(match.group(1)))
        if min(majors) < 21 or majors[0] != majors[1]:
            message = f"debug-record fixture requires matching clang/opt >=21, found {majors}"
            if os.environ.get("OSTADIX_EXPECT_LLVM_SALVAGE") == "1":
                self.fail(message)
            self.skipTest(message)
        src = """unsigned example(unsigned a, unsigned b, unsigned c, unsigned d) {
    unsigned x = a * c;
    unsigned y = b * c;
    unsigned u = x * d;
    unsigned v = y * d;
    return u ^ v;
}
"""
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "source.c").write_text(src)
            command([clang, "-O0", "-Xclang", "-disable-O0-optnone", "-g",
                     "-S", "-emit-llvm", "source.c", "-o", "source.ll"], root)
            command([opt, "-passes=mem2reg,reassociate", "-S", "source.ll", "-o", "optimized.ll"], root)
            ir = (root / "optimized.ll").read_text()
            ids = dict((name, ident) for ident, name in re.findall(
                r'^!(\d+) = !DILocalVariable\(name: "([^"]+)"', ir, re.M))
            def record(var, text):
                lines = [line for line in text.splitlines()
                         if "#dbg_value(" in line and re.search(r", !" + ids[var] + r",", line)]
                self.assertEqual(len(lines), 1)
                return lines[0]
            args = {}
            for var in ("a", "b", "c", "d"):
                m = re.search(r"#dbg_value\(i32 (%[\w.]+),", record(var, ir))
                self.assertIsNotNone(m)
                args[var] = m.group(1)
            def recipe(var, rhs):
                return ("!DIArgList(i32 " + args[var] + ", i32 " + args[rhs] +
                        "), !DIExpression(DW_OP_LLVM_arg, 0, DW_OP_LLVM_arg, 1, "
                        "DW_OP_mul, DW_OP_stack_value)")
            def replace_record(text, var, expression):
                old = record(var, text)
                new = re.sub(r"(#dbg_value\()(.*?)(, !" + ids[var] +
                             r", )!DIExpression\([^)]*\)",
                             lambda m: m.group(1) + expression.split(", !DIExpression",1)[0] +
                             m.group(3) + "!DIExpression" +
                             expression.split(", !DIExpression",1)[1], old)
                self.assertNotEqual(new, old)
                return text.replace(old, new)
            original = [record(var, ir) for var in ("x", "y")]
            # On pre-fix LLVM, both records may be poison. A strict patched-tool
            # run explicitly requires actual salvage; never call our control
            # evidence that the installed optimizer implements that patch.
            if os.environ.get("OSTADIX_EXPECT_LLVM_SALVAGE") == "1":
                self.assertTrue(all("!DIArgList" in line and "poison" not in line for line in original), original)
            print("actual LLVM reassociation debug records:", original)
            # Independently construct the legend positive and wrong-operand
            # negative controls from the surviving formal arguments.
            control = ir
            for variable, lhs in (("x", "a"), ("y", "b")):
                line = record(variable, control)
                if "poison" in line:
                    control = replace_record(control, variable, recipe(lhs, "c"))
                else:
                    self.assertIn("!DIArgList", line)
            # Construct one wrong-but-well-typed recipe; LLVM verification
            # has no access to the intended source-level intermediate.
            old = record("x", control)
            bad = old.replace(args["c"], args["d"])
            self.assertNotEqual(bad, old)
            mutant = control.replace(old, bad)
            for label, text in (("positive", control), ("wrong_legend", mutant)):
                (root / f"{label}.ll").write_text(text)
                command([opt, "-passes=verify", "-disable-output", f"{label}.ll"], root)
            def observed(var, text, values):
                line = record(var, text)
                m = re.search(r"!DIArgList\(i32 (%[\w.]+), i32 (%[\w.]+)\)", line)
                self.assertIsNotNone(m, line)
                self.assertIn("DW_OP_mul", line)
                by_arg = {arg: values[key] for key, arg in args.items()}
                return by_arg[m.group(1)] * by_arg[m.group(2)] & 0xffffffff
            mismatches = 0
            for a,b,c,d in [(2,3,5,7),(0,1,3,4),(0xffffffff,2,11,4)]:
                values = dict(a=a,b=b,c=c,d=d)
                self.assertEqual(observed("x", control, values), a*c & 0xffffffff)
                self.assertEqual(observed("y", control, values), b*c & 0xffffffff)
                mismatches += observed("x", mutant, values) != (a*c & 0xffffffff)
            self.assertGreater(mismatches, 0)

            driver = """
#include <stdio.h>
unsigned example(unsigned, unsigned, unsigned, unsigned);
int main(void) {
    printf("%u %u %u\\n", example(2,3,5,7), example(0,1,3,4),
           example(0xffffffffU,2,11,4));
    return 0;
}
"""
            (root / "driver.c").write_text(driver)
            results = []
            for label in ("source", "optimized", "positive", "wrong_legend"):
                command([clang, "driver.c", f"{label}.ll", "-o", label], root)
                results.append(command([f"./{label}"], root).stdout)
            self.assertEqual(results, [results[0]] * 4)



    def test_recorded_errno_observer_replays_scope_and_counterexamples(self):
        # This is validation of an immutable recorded execution, not a fresh
        # cross-ISA run. A fresh run needs the pinned musl SDK and build tree.
        import json
        from copy import deepcopy
        path = Path(__file__).resolve().parents[1] / "tools/ocore-runtime/validation/musl-errno-20270101.json"
        report = json.loads(path.read_text())
        def validate(r):
            self.assertEqual(r["status"], "MODULE_MATCH")
            self.assertFalse(r["complete_provider"])
            self.assertEqual(len(r["execution_attempts"]), 24)
            self.assertEqual(set(r["lanes"]), {"x86_64", "aarch64", "riscv64"})
            for isa, lane in r["lanes"].items():
                results = lane["results"]
                self.assertEqual(results["owned"]["runs"], results["reference"]["runs"])
                for role in ("reference", "owned"):
                    runs = results[role]["runs"]
                    for negative in ("shared-tp", "bad-tp"):
                        self.assertEqual(runs[negative]["exit"], 42)
                        self.assertEqual(runs[negative]["output"], [])
                    offset, field = (52, 52) if isa == "x86_64" else (-164, 36)
                    for label, initial in (("original", 4491), ("changed-value", 4492)):
                        self.assertEqual(runs[label]["exit"], 0)
                        self.assertEqual(runs[label]["output"], [
                            offset, field, -1703, 80807, initial, 80807,
                            offset, field, initial, -55191, 80807, -55191])
        validate(report)
        # An equal reference/owned pair is not enough: mutate both to share
        # a wrong parent result. The independent expected value catches it.
        mutant = deepcopy(report)
        for role in ("owned", "reference"):
            mutant["lanes"]["x86_64"]["results"][role]["runs"]["original"]["output"][5] = -55191
        with self.assertRaises(AssertionError):
            validate(mutant)


if __name__ == "__main__":
    unittest.main()
