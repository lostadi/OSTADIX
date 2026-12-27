#!/usr/bin/env python3
"""Check native inventory matching and the isolated capture verifier.

A hostile PATH catches accidental interpreter lookup. The selector is compiled
directly and compared with the capture worker's Python matching semantics.
The real capture verifier must reject an invalid report.
"""
import fnmatch
import itertools
from pathlib import Path
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/bin/olangc/native_runtime.rs"


def function(name):
    source = SOURCE.read_text()
    start = source.index("fn " + name + "(")
    match = re.search(r"\n(?:pub(?:\([^\n]*\))? )?fn \w+\(", source[start + 1:])
    return source[start:] if match is None else source[start:start + 1 + match.start()]


class ProviderGroupRepairDriverTests(unittest.TestCase):
    def hostile_environment(self, directory):
        sentinel = directory / "python3"
        sentinel.write_text("#!/bin/sh\nprintf 'hostile-python3\\n' >&2\nexit 97\n")
        sentinel.chmod(0o755)
        env = dict(os.environ, PATH=str(directory), TMPDIR=str(directory))
        baseline = subprocess.run(["python3", "-I", "-c", "raise SystemExit(0)"],
                                  env=env, capture_output=True)
        self.assertEqual(baseline.returncode, 97)
        self.assertEqual(baseline.stderr, b"hostile-python3\n")
        return env

    def test_native_source_selector_matches_python_with_hostile_path(self):
        # Compile the exact, std-only production module. Its process cannot rely
        # on a working Python in PATH. Exercise the independent Python oracle
        # here in the test process, including original positive/negative controls.
        patterns = ["generated/*.c", "configure/*.c", "*.c", "*a*b*ab", "?", "**", "[?",
                    "[!a-z]", "[]-]", "[z-a!b]", "[!z-a]", "[A-Z]?", r"[\]", "a?b",
                    "[&~|]", "[[]", "[!]]", "[]", "[!]", "[[]*", "[α-ω]", "a**b"]
        # Descending prefixes expose a leading negation marker. A following
        # range must retain its original boundaries even after this rewrite.
        patterns += ["[α--!-[----z]", "[b--a-!!-[-C]", "[b-C!-α-a-[[-]", "[[--!--b[-b]",
                     "[C--!--a-~-b-]", "[b-Ca--!----a]", "[--!!--!-a]", "[]-!!--^@!-/#]"]
        patterns.extend("[" + "".join(chars) + "]" for chars in itertools.product("!-ab]", repeat=4))
        sources = ["generated/config.c", "runtime.c", "generated/src/foo.c", "configure/a.c",
                   "generated/a.C", "a\nb", "a/b", "aaab", "a", "!", "-", "b", "&",
                   "AΩ", "/", "\n", "", "]", "[", "\\", "*", "🦀", "ω", "#", "C", "z", "~", "α", "@"]
        pairs = list(itertools.product(patterns, sources))
        payload = "".join(pattern + "\0" + src + "\0" for pattern, src in pairs).encode()
        with tempfile.TemporaryDirectory(prefix="provider-native-partition-") as name:
            directory = Path(name)
            module = SOURCE.parent / "native_runtime/source_selector.rs"
            (directory / module.name).write_bytes(module.read_bytes())
            (directory / "main.rs").write_text(r"""
mod source_selector;
use std::io::{self, Read};
fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let mut pairs = input.split_terminator('\0');
    let mut output = String::new();
    while let Some(pattern) = pairs.next() {
        let matches = source_selector::Selector::new(pattern).matches(pairs.next().unwrap());
        output.push(if matches { '1' } else { '0' });
    }
    print!("{output}");
}
""")
            exe = directory / "selector"
            subprocess.run(["rustc", "--edition=2021", directory / "main.rs", "-o", exe],
                           check=True, timeout=60)
            child = subprocess.run([exe], input=payload, env=self.hostile_environment(directory),
                                   capture_output=True, check=True, timeout=30)
            self.assertEqual(child.stderr, b"")
            self.assertEqual(len(child.stdout), len(pairs))
            for (pattern, src), actual in zip(pairs, child.stdout):
                self.assertEqual(actual, ord("1" if fnmatch.fnmatchcase(src, pattern) else "0"),
                                 (pattern, src))

    def test_selected_python_runs_real_capture_refusal_with_hostile_path(self):
        body = function("reverify_capture_with_python")
        self.assertRegex(body, r'python_command\(python\)\s*\.args\(\["-c", program\]\)')
        match = re.search(r'let program = ("(?:[^"\\]|\\.)*");', body)
        self.assertIsNotNone(match)
        program = json.loads(match.group(1))
        worker = (ROOT / "scripts/ocore_runtime_capture.py").read_text()
        import hashlib
        payload = {"source": worker, "worker_sha256": hashlib.sha256(worker.encode()).hexdigest(),
                   "report": {"schema": "intentionally-invalid-control"}}
        with tempfile.TemporaryDirectory(prefix="provider-python-capture-") as name:
            env = self.hostile_environment(Path(name))
            child = subprocess.run([str(Path(sys.executable).resolve()), "-I", "-c", program],
                                   input=json.dumps(payload).encode(), env=env, capture_output=True)
            self.assertEqual(child.returncode, 1)
            self.assertEqual(child.stdout, b"")
            self.assertIn(b"CaptureError: unsupported source capture report version", child.stderr)
            self.assertNotIn(b"hostile-python3", child.stderr)

    def test_selected_interpreter_is_threaded_through_actual_admission_helpers(self):
        self.assertIn("Command::new(python)", function("python_command"))
        self.assertIn('command.arg("-I")', function("python_command"))
        partition = function("lowering_partition")
        self.assertIn("source_selector::Selector::new(pattern)", partition)
        self.assertIn("selector.matches(source)", partition)
        self.assertNotIn("python_command(", partition)
        self.assertNotIn("Command::new(", partition)
        self.assertIn("lowering_partition(capture)", function("capture_admission"))
        wrapper = function("lower_with_compiler")
        self.assertRegex(wrapper, r'lower_held_capture_with_compiler\([\s\S]*selected_python,')
        lower = function("lower_held_capture_with_compiler")
        self.assertIn("capture_admission(&capture)", lower)
        self.assertRegex(lower, r'AdmittedCapture::reverify\([^;]*selected_python\.unwrap_or_else')
        self.assertNotIn('Command::new("python3")', function("reverify_capture_with_python"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
