"""Runner controls for the serialized O-core MIR corpus check.

A stand-in compiler makes each failure mode appear on demand, so these tests
show that the runner fails when the property it reports does not hold. Every
violation is planted in one unit of a two-unit corpus: the run must fail
because that unit failed, while the other unit is still covered. The real
compiler is exercised separately over every tracked unit.
"""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_ocore_mir_file.py"
sys.path.insert(0, str(ROOT / "scripts"))
import check_ocore_mir_file as runner

TARGETS = ["x86_64-unknown-none", "aarch64-unknown-none", "riscv64-unknown-none"]

# Modes act only on a unit whose source says TRIGGER, on either route.
STAND_IN = textwrap.dedent('''\
    #!/usr/bin/env python3
    import hashlib, json, os, signal, sys
    mode = os.environ.get("STAND_IN_MODE", "")
    catalog = os.environ.get("STAND_IN_CATALOG", "")
    names = os.environ["STAND_IN_TARGETS"].split(",")
    args, inputs, sections = sys.argv[1:], [], []
    emit, output, kind, target, check = "obj", None, "ocore", names[0], False
    if args == ["--list-targets"]:
        if catalog == "fails":
            sys.exit(1)
        print(json.dumps({
            "schema": "other" if catalog == "unknown-schema" else "ocore-target-catalog-v1",
            "targets": [] if catalog == "empty" else [{"target": name} for name in names],
        }))
        sys.exit(0)
    index = 0
    while index < len(args):
        name = args[index]
        if name in ("--emit", "-o", "--input-kind", "--target"):
            value = args[index + 1]
            index += 2
            if name == "--emit": emit = value
            elif name == "-o": output = value
            elif name == "--input-kind": kind = value
            else: target = value
        elif name == "--check":
            check = True
            index += 1
        elif name in ("--function-sections", "--data-sections"):
            sections.append(name)
            index += 1
        else:
            inputs.append(name)
            index += 1
    def refuse(reason):
        sys.stderr.write("error: ocorec failed\\ncause: " + reason + "\\n")
        sys.exit(1)
    from_document = kind == "ocore-mir"
    if from_document:
        stored = json.load(open(inputs[0]))
        identity, triggered = stored["identity"], stored["triggered"]
    else:
        text = "".join(open(path).read() for path in inputs)
        if "REFUSED" in text:
            refuse("refused source")
        identity = hashlib.sha256(text.encode()).hexdigest()
        triggered = "TRIGGER" in text
    active = mode if triggered else ""
    if active == "crashes-at-once" and not from_document:
        sys.stderr.write("thread 'main' panicked at stand-in\\n")
        sys.exit(101)
    if check:
        if active == "check-rejects":
            refuse("document rejected")
        print("ok")
        sys.exit(0)
    if emit == "mir":
        out = "mir " + identity + "\\n"
        if active == "text-run-to-run":
            out += "; process " + str(os.getpid()) + "\\n"
        if active == "text-differs-from-document" and from_document:
            out += "; changed\\n"
    elif emit == "mir-file":
        if active == "no-document":
            refuse("no documents here")
        if active == "repeats-refused" and os.path.basename(output) == "repeat.out":
            refuse("refused on repetition")
        document = {"identity": identity, "triggered": triggered,
                    "inline_assembly_functions": [], "bodies": []}
        if active == "run-to-run":
            document["process"] = os.getpid()
        if active == "target-dependent":
            document["target"] = target
        if active == "not-a-fixed-point" and from_document:
            document["reread"] = True
        out = json.dumps(document) + "\\n"
    else:
        foreign = target != names[0]
        last = target == names[-1]
        if active == "target-refuses" and foreign:
            refuse("unsupported on " + target)
        if active == "refusal-on-source-only" and foreign and not from_document:
            refuse("unsupported on " + target)
        if active == "refusal-message-differs" and foreign:
            refuse(("document" if from_document else "source") + " route refuses " + target)
        if active == "panics-on-both-routes" and foreign:
            sys.stderr.write("thread 'main' panicked at stand-in\\ncause: looks orderly\\n")
            sys.exit(101)
        if active == "aborts-on-both-routes" and foreign:
            os.kill(os.getpid(), signal.SIGABRT)
        if active == "success-without-output" and foreign:
            sys.exit(0)
        out = " ".join([target, *sections, identity]) + "\\n"
        if active == "empty-output" and foreign:
            out = ""
        if active == "assembly-differs" and from_document:
            out += "; changed\\n"
        if active == "last-target-differs" and last and from_document:
            out += "; changed\\n"
        if active == "ignores-sections":
            out = " ".join([target, identity]) + "\\n"
    open(output, "w").write(out)
''')


class MirFileRunnerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)
        self.repository = self.base / "repository"
        self.repository.mkdir()
        self.compiler = self.base / "stand-in-ocorec"
        self.compiler.write_text(STAND_IN, encoding="utf-8")
        self.compiler.chmod(0o755)

    def track(self, files):
        for name, text in files.items():
            path = self.repository / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=self.repository, check=True)
        subprocess.run(["git", "add", "-A"], cwd=self.repository, check=True)

    def track_good_and_triggering_units(self):
        self.track({"good.oc": "module good;\n", "bad.oc": "module bad;\n// TRIGGER\n"})

    def run_runner(self, mode="", *extra, targets=TARGETS, catalog=""):
        report = self.base / "report.json"
        if report.exists():
            report.unlink()
        environment = {**os.environ, "STAND_IN_MODE": mode, "STAND_IN_CATALOG": catalog,
                       "STAND_IN_TARGETS": ",".join(targets)}
        done = subprocess.run(
            [sys.executable, str(SCRIPT), "--ocorec", str(self.compiler), "--root", str(self.repository),
             "--runs", "3", "--jobs", "2", "--report", str(report), *extra],
            capture_output=True, text=True, env=environment)
        return done, json.loads(report.read_text()) if report.exists() else None

    def unit(self, report, root):
        return next(result for result in report["results"] if result["root"] == root)

    def test_consistent_compiler_covers_every_unit_on_every_catalog_target(self):
        self.track({"a.oc": "module a;\nuse b::value;\n", "b.oc": "module b;\n"})
        done, report = self.run_runner()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((report["units"], report["covered"], report["failed"]), (2, 2, 0))
        self.assertEqual(report["targets"], TARGETS)
        for target in TARGETS:
            self.assertEqual(report["target_results"][target],
                             {"emitted_identically": 4, "rejected_identically": 0})
        # the section flags reach the compiler: the two modes are different outputs.
        emitted = self.unit(report, "b.oc")["targets"]
        self.assertNotEqual(emitted["x86_64-unknown-none/default"], emitted["x86_64-unknown-none/sections"])
        self.assertEqual(len(set(emitted.values())), 6)

    def test_each_violated_property_fails_the_run_while_the_other_unit_is_covered(self):
        self.track_good_and_triggering_units()
        foreign = "aarch64-unknown-none/default"
        cases = {
            "run-to-run": "mir-file output differs between runs (3 distinct of 3)",
            "text-run-to-run": "mir output differs between runs (3 distinct of 3)",
            "repeats-refused": "mir-file emission did not repeat: cause: refused on repetition",
            "no-document": "mir-file emission did not repeat: cause: no documents here",
            "not-a-fixed-point": "document is not a fixed point of the reader",
            "text-differs-from-document": "MIR text from the document differs from source",
            "target-dependent": "aarch64-unknown-none: the document depends on the selected target",
            "check-rejects": "--check rejected the document: cause: document rejected",
            "assembly-differs": "riscv64-unknown-none/sections: assembly from the document differs from source",
            "refusal-on-source-only": foreign + ": source is rejected but the document route differs",
            "refusal-message-differs": foreign + ": source is rejected but the document route differs: "
                                       "'cause: source route refuses aarch64-unknown-none' vs "
                                       "'cause: document route refuses aarch64-unknown-none'",
            # Both routes fail alike below; alike is not enough.
            "panics-on-both-routes": foreign + ": source route: the compiler ended abnormally (status 101)",
            "aborts-on-both-routes": foreign + ": document route: the compiler ended abnormally (signal 6)",
            "success-without-output": foreign + ": source route: the compiler reported success "
                                      "without writing its output",
            "empty-output": foreign + ": document route: the compiler wrote an empty output",
            "crashes-at-once": "MIR text emission: the compiler ended abnormally (status 101)",
        }
        for mode, expected in cases.items():
            with self.subTest(mode=mode):
                done, report = self.run_runner(mode)
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertEqual((report["covered"], report["failed"], report["not_compilable"]), (1, 1, 0))
                self.assertEqual(self.unit(report, "good.oc")["status"], "covered")
                self.assertIn("FAILED bad.oc: " + expected, done.stderr)
                self.assertNotIn("FAILED good.oc", done.stderr)

    def test_section_flags_are_part_of_what_is_compared(self):
        self.track_good_and_triggering_units()
        done, report = self.run_runner("ignores-sections")
        self.assertEqual(done.returncode, 0, done.stderr)
        emitted = self.unit(report, "bad.oc")["targets"]
        self.assertEqual(emitted["x86_64-unknown-none/default"], emitted["x86_64-unknown-none/sections"])
        emitted = self.unit(report, "good.oc")["targets"]
        self.assertNotEqual(emitted["x86_64-unknown-none/default"], emitted["x86_64-unknown-none/sections"])

    def test_identical_orderly_refusal_on_both_routes_is_recorded_not_failed(self):
        self.track_good_and_triggering_units()
        done, report = self.run_runner("target-refuses")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((report["covered"], report["failed"]), (2, 0))
        self.assertEqual(report["target_results"]["aarch64-unknown-none"],
                         {"emitted_identically": 2, "rejected_identically": 2})
        self.assertEqual(self.unit(report, "bad.oc")["target_rejections"]["aarch64-unknown-none/default"],
                         "cause: unsupported on aarch64-unknown-none")

    def test_target_added_to_the_compiler_catalog_is_checked_without_a_runner_change(self):
        self.track_good_and_triggering_units()
        added = [*TARGETS, "loongarch64-unknown-none"]
        done, report = self.run_runner(targets=added)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(report["targets"], added)
        self.assertEqual(report["target_results"]["loongarch64-unknown-none"],
                         {"emitted_identically": 4, "rejected_identically": 0})
        # A difference that exists only on the added target fails the run.
        done, report = self.run_runner("last-target-differs", targets=added)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("FAILED bad.oc: loongarch64-unknown-none/default: assembly from the document "
                      "differs from source", done.stderr)
        self.assertNotIn("FAILED bad.oc: riscv64-unknown-none", done.stderr)

    def test_unreadable_target_catalog_is_an_error_not_an_empty_check(self):
        self.track_good_and_triggering_units()
        for catalog in ("fails", "empty", "unknown-schema"):
            with self.subTest(catalog=catalog):
                done, report = self.run_runner(catalog=catalog)
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertIsNone(report)
                self.assertIn("cannot enumerate the compiler's targets", done.stderr)

    def test_text_only_repeats_text_and_needs_neither_documents_nor_the_catalog(self):
        self.track_good_and_triggering_units()
        done, report = self.run_runner("no-document", "--text-only", catalog="fails")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((report["covered"], report["failed"], report["targets"]), (2, 0, []))
        self.assertNotIn("distinct_mir_file_outputs", self.unit(report, "bad.oc"))
        done, report = self.run_runner("text-run-to-run", "--text-only")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("FAILED bad.oc: mir output differs between runs", done.stderr)

    def test_unit_that_does_not_compile_is_reported_and_never_counted_as_covered(self):
        self.track({"a.oc": "module a;\n", "broken.oc": "module broken;\nREFUSED\n"})
        done, report = self.run_runner()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((report["covered"], report["not_compilable"]), (1, 1))
        self.assertIn("NOT COMPILABLE AS A ROOT broken.oc: cause: refused source", done.stderr)
        done, _ = self.run_runner("", "--require-all")
        self.assertEqual(done.returncode, 1)
        self.assertIn("1 unit(s) did not compile as a root", done.stderr)

    def test_run_without_any_covered_unit_fails(self):
        self.track({"broken.oc": "module broken;\nREFUSED\n"})
        done, report = self.run_runner()
        self.assertEqual(done.returncode, 1)
        self.assertEqual((report["covered"], report["failed"]), (0, 0))
        self.assertIn("no unit was covered", done.stderr)

    def test_repository_without_units_and_single_run_are_usage_errors(self):
        self.track({"README.md": "no units\n"})
        done, report = self.run_runner()
        self.assertEqual(done.returncode, 2)
        self.assertIsNone(report)
        done, _ = self.run_runner("", "--runs", "1")
        self.assertEqual(done.returncode, 2)
        self.assertIn("--runs must be at least 2", done.stderr)

    def test_excluded_prefixes_leave_units_out_and_are_recorded(self):
        self.track({"a.oc": "module a;\n", "evidence/old/a.oc": "module a;\n// TRIGGER\n",
                    "skip/b.oc": "module b;\n// TRIGGER\n"})
        done, report = self.run_runner("assembly-differs")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertEqual(report["excluded_prefixes"], ["evidence/"])
        self.assertEqual(sorted(result["root"] for result in report["results"]), ["a.oc", "skip/b.oc"])
        done, report = self.run_runner("assembly-differs", "--exclude", "evidence/", "--exclude", "skip/")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([result["root"] for result in report["results"]], ["a.oc"])
        done, report = self.run_runner("assembly-differs", "--exclude", "none/")
        self.assertEqual(report["units"], 3)
        self.assertEqual(report["failed"], 2)

    def test_report_binds_the_compiler_the_revision_and_a_modified_tree(self):
        self.track({"a.oc": "module a;\n"})
        git = ["git", "-c", "user.name=runner test", "-c", "user.email=runner@test.invalid"]
        subprocess.run([*git, "commit", "-q", "-m", "units"], cwd=self.repository, check=True)
        revision = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repository, check=True,
                                  capture_output=True, text=True).stdout.strip()
        _, report = self.run_runner()
        self.assertEqual((report["source_revision"], report["source_tree_modified"]), (revision, False))
        self.assertEqual(report["ocorec_sha256"], runner.digest(self.compiler.read_bytes()))
        (self.repository / "a.oc").write_text("module a;\n// edited\n", encoding="utf-8")
        _, report = self.run_runner()
        self.assertEqual((report["source_revision"], report["source_tree_modified"]), (revision, True))

    def test_generated_module_is_supplied_explicitly(self):
        self.track({"a.oc": "module a;\nuse generated::profile::VALUE;\n"})
        profile = self.base / "profile.oc"
        profile.write_text("module generated::profile;\n", encoding="utf-8")
        _, report = self.run_runner()
        self.assertEqual(report["results"][0]["inputs"], ["a.oc"])
        done, report = self.run_runner("", "--extra-source", str(profile))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(report["units"], 2)
        self.assertEqual(report["results"][0]["inputs"], ["a.oc", str(profile)])
        self.assertEqual(list(report["extra_sources"]), [str(profile)])

    def test_closure_follows_imports_and_prefers_the_root_architecture(self):
        self.track({
            "kernel/aarch64/boot.oc": "module boot;\nuse platform::uart::write;\nuse shared::codec::encode;\n",
            "runtime/aarch64/uart.oc": "module platform::uart;\n",
            "runtime/x86_64/uart.oc": "module platform::uart;\n",
            "runtime/codec.oc": "module shared::codec;\nfn f() -> u64 { return shared::limits::MAX; }\n",
            "runtime/limits.oc": "module shared::limits;\n",
            "runtime/limits_stub.oc": "module shared::limits;\n",
            "x/one.oc": "module twin;\n",
            "y/one.oc": "module twin;\n",
            "z/user.oc": "module user;\nuse twin::item;\n",
        })
        corpus = runner.Corpus(self.repository, runner.tracked_sources(self.repository, []), [])
        files, ties = corpus.closure("kernel/aarch64/boot.oc")
        self.assertEqual(files, ["kernel/aarch64/boot.oc", "runtime/aarch64/uart.oc",
                                 "runtime/codec.oc", "runtime/limits.oc"])
        self.assertEqual(ties, [])
        files, ties = corpus.closure("z/user.oc")
        self.assertEqual((files, ties), (["z/user.oc", "x/one.oc"], ["twin"]))


if __name__ == "__main__":
    unittest.main()
