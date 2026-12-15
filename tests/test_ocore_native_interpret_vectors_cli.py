"""Exit status of the ocore_native_interpret_vectors program.

The program is the command of the retained NativeIR reference interpreter
(crates/ostadix-api/examples/ocore_native_interpret_vectors.rs), a test
oracle driver. The NativeIR to MIR route check reads its exit status and its
results file, so these tests run the built program itself:

- a good run exits 0 and writes the results document;
- wrong usage exits 2 and neither writes nor removes anything;
- a module or a vector file the interpreter refuses exits 1 and leaves no
  results file, whether or not one existed before the run.

OCORE_TEST_INTERPRETER names the program. Cargo builds it with
"cargo build -p ostadix-api --example ocore_native_interpret_vectors";
"cargo test" builds the example only as a test harness, not as a program.
When the variable is unset or does not name an executable file, every test
here fails. None is skipped.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

VARIABLE = "OCORE_TEST_INTERPRETER"
OLD_RESULTS = b"old results"


def _value(identifier):
    return {"kind": "value", "id": identifier}


def _module():
    """quot(a, b): one unsigned i32 division."""
    return {
        "format": "ocore-native-module-v1", "name": "interpret-vectors-cli",
        "target": {"triple": "x86_64-unknown-linux-gnu", "data_layout": "e-p:64:64-i64:64",
                   "pointer_bits": 64, "little_endian": True},
        "semantics": "llvm_defined_behavior_v1",
        "types": [{"kind": "void"}, {"kind": "int", "bits": 32}],
        "globals": [],
        "functions": [{
            "name": "quot", "linkage": "external",
            "signature": {"params": [1, 1], "result": 1, "abi": "c", "variadic": False},
            "params": [{"id": 0, "ty": 1}, {"id": 1, "ty": 1}], "entry": 0,
            "blocks": [{"id": 0, "instructions": [
                {"result": {"id": 2, "ty": 1},
                 "operation": {"op": "binary", "kind": "u_div", "lhs": _value(0),
                               "rhs": _value(1), "flags": []}}],
                "terminator": {"op": "return", "value": _value(2)}}]}],
        "provenance": {"input_sha256": "0" * 64, "frontend": "interpret-vectors-cli",
                       "frontend_version": "1", "importer": "interpret-vectors-cli",
                       "importer_version": "1", "source_function_count": 1,
                       "source_global_count": 0, "refinements": []},
    }


def _vectors(function):
    return {"format": "ocore-native-interpret-vectors-v1", "max_steps": 100,
            "vectors": [{"function": function, "args": ["9", "0"]},
                        {"function": function, "args": ["9", "3"]}]}


class InterpreterProgramExitStatusTests(unittest.TestCase):
    def setUp(self):
        configured = os.environ.get(VARIABLE)
        if not configured:
            self.fail(f"{VARIABLE} is not set; it must name the built "
                      "ocore_native_interpret_vectors program")
        self.program = Path(configured)
        if not (self.program.is_file() and os.access(self.program, os.X_OK)):
            self.fail(f"{VARIABLE} does not name an executable file: {configured}")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self._write("m.json", _module())
        self._write("good.json", _vectors("quot"))
        self._write("missing.json", _vectors("missing"))
        self.results = self.directory / "r.json"

    def _write(self, name, document):
        (self.directory / name).write_text(json.dumps(document), encoding="utf-8")

    def _run(self, *arguments):
        return subprocess.run([str(self.program), *arguments], cwd=self.directory,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=120,
                              check=False)

    def test_a_good_run_exits_0_and_writes_the_results(self):
        self.assertFalse(self.results.exists())
        done = self._run("m.json", "good.json", "r.json")
        self.assertEqual(done.returncode, 0, done)
        self.assertEqual(done.stdout, b"", done)
        document = json.loads(self.results.read_bytes())
        self.assertEqual(document["results"],
                         [{"outcome": "trap", "cause": "division_by_zero"},
                          {"outcome": "value", "bits": "3"}], document)

    def test_wrong_usage_exits_2_and_writes_or_removes_nothing(self):
        for arguments in ((), ("m.json", "good.json"),
                          ("m.json", "good.json", "r.json", "extra.json")):
            for existed in (True, False):
                with self.subTest(arguments=arguments, results_existed=existed):
                    if existed:
                        self.results.write_bytes(OLD_RESULTS)
                    elif self.results.exists():
                        self.results.unlink()
                    done = self._run(*arguments)
                    self.assertEqual(done.returncode, 2, done)
                    self.assertEqual(done.stdout, b"", done)
                    self.assertIn(b"usage: ocore_native_interpret_vectors", done.stderr, done)
                    if existed:
                        self.assertEqual(self.results.read_bytes(), OLD_RESULTS,
                                         "wrong usage must leave RESULTS alone")
                    else:
                        self.assertFalse(self.results.exists(),
                                         "wrong usage must not write RESULTS")
                    self.assertFalse((self.directory / "extra.json").exists())

    def test_a_refusal_exits_1_and_leaves_no_results(self):
        # An unknown function, and a file that is not a vector document.
        for vectors in ("missing.json", "m.json"):
            for existed in (True, False):
                with self.subTest(vectors=vectors, results_existed=existed):
                    if existed:
                        self.results.write_bytes(OLD_RESULTS)
                    elif self.results.exists():
                        self.results.unlink()
                    done = self._run("m.json", vectors, "r.json")
                    self.assertEqual(done.returncode, 1, done)
                    self.assertEqual(done.stdout, b"", done)
                    self.assertIn(b"ocore_native_interpret_vectors: refused: ", done.stderr,
                                  done)
                    self.assertFalse(self.results.exists(),
                                     "a refusal must leave no RESULTS, old or new")


if __name__ == "__main__":
    unittest.main()
