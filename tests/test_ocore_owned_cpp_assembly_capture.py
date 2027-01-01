"""Controls for the clang-owned-cpp-assembly-v1 capture policy.

These cover policy selection, original-argument rewriting, environment
refusals, dependency parsing and host Clang controls for assembly and
preprocessing. The tests compare a newly saved stage with an independent
CPP action. No linked runtime, execution, or old-assembler authority is inferred.
"""
import hashlib
import importlib.util
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("owned_cpp_capture_candidate", ROOT / "scripts/ocore_runtime_capture.py")
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)

SOURCE = b"""#include "defs.h"
    .text
    .globl entry
    .type entry, @function
entry:
    li a0, ANSWER
    ret
    .size entry, .-entry
"""
HEADER = b"#define ANSWER 42\n"


def pin(path, raw):
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class OwnedCppFixture:
    def __init__(self, directory, clang):
        self.root = pathlib.Path(directory).resolve()
        self.source = self.root / "entry.S"
        self.header = self.root / "defs.h"
        self.source.write_bytes(SOURCE)
        self.header.write_bytes(HEADER)
        physical = pathlib.Path(clang).resolve(strict=True)
        raw = physical.read_bytes()
        self.policy = {
            "schema": "ocore-clang-owned-cpp-assembly-policy-v1",
            "policy": capture.OWNED_CPP_POLICY,
            "compiler": {"path": str(physical), "invoked_path": str(pathlib.Path(clang)),
                         "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
            "source_root": str(self.root),
            "target_triple": "riscv64-unknown-linux-gnu",
            "march": "rv64gc",
            "mabi": "lp64d",
            "source_files": [pin("entry.S", SOURCE)],
            "input_files": [pin(self.header, HEADER)],
        }

    def recipe(self, **changes):
        policy = dict(self.policy, **changes)
        return {"toolchain": {"clang_owned_cpp_assembly": policy}}

    def args(self, *extra):
        return ["--no-default-config", "--target=riscv64-unknown-linux-gnu", "-march=rv64gc",
                "-mabi=lp64d", "-x", "assembler-with-cpp", *extra, "-c", "entry.S", "-o", "entry.o"]


class OwnedCppPolicyControls(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.fixture = OwnedCppFixture(self.directory.name, shutil.which("clang") or "/bin/sh")

    def tearDown(self):
        self.directory.cleanup()

    def test_unselected_policy_is_none_and_keeps_default_report(self):
        self.assertIsNone(capture.owned_cpp_policy({"toolchain": {}}))
        self.assertEqual(capture.capture_report_schema({"toolchain": {}}), capture.REPORT_SCHEMA)

    def test_selected_policy_is_returned_and_selects_v2_report(self):
        recipe = self.fixture.recipe()
        self.assertEqual(capture.owned_cpp_policy(recipe)["policy"], capture.OWNED_CPP_POLICY)
        self.assertEqual(capture.capture_report_schema(recipe), "ocore-runtime-capture-v2")

    def test_registry_keeps_owned_cpp_unimported(self):
        selected = capture.registered_producer("clang")["capture"]["policies"][capture.OWNED_CPP_POLICY]
        self.assertEqual(selected, {"format": capture.OWNED_CPP_FORMAT, "frontend_replay": True,
                                    "import_available": False})

    def test_extra_or_missing_policy_keys_are_refused(self):
        recipe = self.fixture.recipe(extra=True)
        with self.assertRaises(RuntimeError):
            capture.owned_cpp_policy(recipe)
        policy = dict(self.fixture.policy)
        del policy["input_files"]
        with self.assertRaises(RuntimeError):
            capture.owned_cpp_policy({"toolchain": {"clang_owned_cpp_assembly": policy}})

    def test_non_rv64_targets_and_abis_are_refused(self):
        for change in ({"target_triple": "x86_64-unknown-linux-gnu"}, {"march": "rv32gc"},
                       {"mabi": "ilp32"}, {"mabi": "lp64f"}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                capture.owned_cpp_policy(self.fixture.recipe(**change))

    def test_relative_symlinked_or_missing_source_root_is_refused(self):
        link = pathlib.Path(self.directory.name) / "link"
        link.symlink_to(self.fixture.root)
        for root in ("relative/root", str(link), str(self.fixture.root / "absent")):
            with self.subTest(root=root), self.assertRaisesRegex(RuntimeError, "source root is not physical"):
                capture.owned_cpp_policy(self.fixture.recipe(source_root=root))

    def test_bad_source_pins_are_refused(self):
        good = self.fixture.policy["source_files"][0]
        for files in ([], [dict(good, path="/abs/entry.S")], [dict(good, path="../entry.S")],
                      [dict(good, path="entry.s")], [good, dict(good)]):
            with self.subTest(files=files), self.assertRaisesRegex(RuntimeError, "original CPP source|selection absent"):
                capture.owned_cpp_policy(self.fixture.recipe(source_files=files))

    def test_relative_or_duplicate_closure_inputs_are_refused(self):
        good = self.fixture.policy["input_files"][0]
        for files in ([dict(good, path="defs.h")], [good, dict(good)]):
            with self.subTest(files=files), self.assertRaisesRegex(RuntimeError, "CPP closure input"):
                capture.owned_cpp_policy(self.fixture.recipe(input_files=files))

    def test_compiler_alias_must_resolve_to_held_physical_compiler(self):
        compiler = dict(self.fixture.policy["compiler"], invoked_path=str(self.fixture.source))
        with self.assertRaisesRegex(RuntimeError, "compiler alias differs"):
            capture.owned_cpp_policy(self.fixture.recipe(compiler=compiler))


class OwnedCppArgumentControls(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.fixture = OwnedCppFixture(self.directory.name, shutil.which("clang") or "/bin/sh")
        self.dependency = self.fixture.root / "configured.d"

    def tearDown(self):
        self.directory.cleanup()

    def rewrite(self, args):
        return capture._owned_cpp_arguments(args, "entry.S", self.fixture.root, self.fixture.policy, self.dependency)

    def test_compile_and_output_are_replaced_by_preprocess_and_dependency_output(self):
        output, dispositions = self.rewrite(self.fixture.args("-I", "inc", "-DMODE=1"))
        self.assertNotIn("-c", output)
        self.assertNotIn("-o", output)
        self.assertNotIn("entry.o", output)
        self.assertEqual(output[-4:], ["-E", "-MD", "-MF", str(self.dependency)])
        self.assertIn("entry.S", output)
        self.assertEqual([row["disposition"] for row in dispositions if row["argv"] == ["-c"]],
                         ["original-compile-mode-replaced-in-new-action"])
        self.assertEqual([row["disposition"] for row in dispositions if row["argv"][0] == "-o"],
                         ["original-object-output-not-used-by-new-action"])

    def test_original_dependency_flags_are_not_reused(self):
        output, _ = self.rewrite(self.fixture.args("-MD", "-MF", "entry.d"))
        self.assertNotIn("entry.d", output)
        self.assertEqual(output.count("-MF"), 1)

    def test_source_compile_and_output_must_each_occur_once(self):
        for args in (self.fixture.args()[:-4] + ["-c", "-o", "entry.o"],
                     self.fixture.args("-c"),
                     [arg for arg in self.fixture.args() if arg != "-c"],
                     self.fixture.args()[:-2]):
            with self.subTest(args=args), self.assertRaisesRegex(RuntimeError, "one original source/-c/-o"):
                self.rewrite(args)

    def test_stdout_or_missing_output_is_refused(self):
        for tail in (["-o", "-"], ["-o"]):
            args = self.fixture.args()[:-2] + tail
            with self.subTest(tail=tail), self.assertRaises(RuntimeError):
                self.rewrite(args)

    def test_target_profile_must_match_held_policy_exactly_once(self):
        args = self.fixture.args()
        for changed in ([a if a != "-march=rv64gc" else "-march=rv64imac" for a in args],
                        args + ["--target=riscv64-unknown-linux-gnu"],
                        [a for a in args if a != "-mabi=lp64d"]):
            with self.subTest(args=changed), self.assertRaises(RuntimeError):
                self.rewrite(changed)

    def test_language_must_be_assembler_with_cpp(self):
        args = self.fixture.args()
        args[args.index("assembler-with-cpp")] = "assembler"
        with self.assertRaises(RuntimeError):
            self.rewrite(args)

    def test_stdin_include_and_unknown_flags_are_refused(self):
        for extra in (("-include", "-"), ("-fplugin=evil.so",), ("-Xclang", "-load")):
            with self.subTest(extra=extra), self.assertRaises(RuntimeError):
                self.rewrite(self.fixture.args(*extra))

    def test_second_positional_input_is_refused(self):
        (self.fixture.root / "other.S").write_bytes(SOURCE)
        with self.assertRaises(RuntimeError):
            self.rewrite(self.fixture.args("other.S"))


class OwnedCppSavedStageControls(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.fixture = OwnedCppFixture(self.directory.name, shutil.which("clang") or "/bin/sh")

    def rewrite(self, args):
        return capture._owned_cpp_arguments(args, "entry.S", self.fixture.root,
                                            self.fixture.policy, self.fixture.root / "configured.d")

    SAVED_TARGETS = (
        ["--target=aarch64-unknown-linux-musl"],
        ["--target=i686-unknown-linux-musl", "-march=i686", "-mtune=generic"],
        ["--target=armv7-unknown-linux-musleabihf", "-march=armv7-a",
         "-marm", "-mfpu=vfpv3-d16", "-mfloat-abi=hard"],
    )

    def saved_policy(self, fixture, flags):
        policy = dict(fixture.policy, target_triple=flags[0].split("=")[1], saved_target_flags=flags)
        del policy["march"], policy["mabi"]
        return capture.owned_cpp_policy({"toolchain": {"clang_owned_cpp_assembly": policy}})

    def test_saved_target_flags_are_exact_and_mutually_exclusive(self):
        for flags in self.SAVED_TARGETS:
            policy = self.saved_policy(self.fixture, flags)
            for change in [
                    {"target_triple": "riscv64-unknown-linux-musl"}, {"target_triple": "armv7-unknown-linux-musleabi"},
                    {"target_triple": "aarch64-unknown-linux-gnu"}, {"target_triple": "i686-unknown-linux-gnu"},
                    {"saved_target_flags": flags[1:]}, {"saved_target_flags": [*flags, "-marm"]},
                    {"saved_target_flags": None}, {"march": "rv64gc"}, {"mabi": "lp64d"}]:
                with self.subTest(target=flags, change=change), self.assertRaises(RuntimeError):
                    capture.owned_cpp_policy({"toolchain": {"clang_owned_cpp_assembly": dict(policy, **change)}})
            for i in range(len(flags)):
                with self.subTest(target=flags, index=i), self.assertRaises(RuntimeError):
                    self.saved_policy(self.fixture, [*flags[:i], flags[i] + "-other", *flags[i+1:]])

    def test_saved_flags_are_parsed_once_and_preserved_in_order(self):
        original = self.fixture.policy
        for flags in self.SAVED_TARGETS:
            self.fixture.policy = original
            self.fixture.policy = self.saved_policy(self.fixture, flags)
            head = ["--no-default-config", *flags]
            tail = ["-save-temps=obj", "-fPIC", "-c", "entry.S", "-o", "entry.lo"]
            rewritten, dispositions = self.rewrite(head + tail)
            self.assertEqual([x for d in dispositions for x in d["argv"]], head + tail)
            self.assertEqual(rewritten[:-4], [*head, "-fPIC", "entry.S"])
            bad = [head + tail[1:], [*head, "-D", *tail]]
            for i, flag in enumerate(flags, start=1):
                bad.extend([head[:i] + head[i+1:] + tail, head + [flag] + tail,
                            head[:i] + ["-D"] + head[i:] + tail, head + ["-U", flag] + tail])
            bad += [head + [extra] + tail for extra in (
                "-target=armv7-unknown-linux-musleabihf", "-march=armv8-a", "-mabi=ilp32",
                "-mthumb", "-mfpu=neon", "-mfloat-abi=soft", "-mtune=pentium", "-mcpu=native",
                "-m32", "-m64", "-mno-sse", "-Wa,-march=i686", "-Xclang", "-MD", "-MFside")]
            if len(flags) > 1:
                bad.append([head[0], *reversed(flags), *tail])
            for argv in bad:
                with self.subTest(argv=argv), self.assertRaises(RuntimeError):
                    self.rewrite(argv)

    def test_only_original_compile_saves_temps(self):
        args = self.fixture.args("-Qunused-arguments", "-fPIC", "-Wa,--noexecstack", "-save-temps=obj")
        original = args.copy()
        output, dispositions = self.rewrite(args)
        self.assertEqual(args, original)
        self.assertEqual([arg for item in dispositions for arg in item["argv"]], original)
        self.assertEqual(output, original[:-5] + ["entry.S", "-E", "-MD", "-MF",
                                                  str(self.fixture.root / "configured.d")])
        self.assertEqual(dispositions[-4]["disposition"], "original-saved-stage-not-recreated-by-new-action")
        with self.assertRaises(RuntimeError):
            self.rewrite(self.fixture.args("-fPIC"))  # Ordinary policy remains unchanged.

    def test_conflicting_or_spurious_save_and_output_flags_are_refused(self):
        saved = "-save-temps=obj"
        args = self.fixture.args(saved)
        bad = [self.fixture.args("-D", saved), self.fixture.args("-I", saved),
               ["-D", *args], self.fixture.args("-include", "--no-default-config", saved),
               self.fixture.args("-U", saved, saved), self.fixture.args("-o", "other.o", saved),
               self.fixture.args("-D", "-save-temps=cwd", saved)]
        bad += [[*args[:-1], output] for output in ("entry.s", "entry.S", "../entry.o", "entry.d", "-")]
        bad += [self.fixture.args(saved, flag) for flag in (
            saved, "-save-temps", "-save-temps=cwd", "-save-temps=other", "-dumpdir=X", "-dumpbase=X",
            "-MD", "-MMD", "-MP", "-MF", "-MFfoo", "-MT", "-MQ", "-MJfile", "-Wp,-MF,f",
            "-Wa,--noexecstack,-o,other", "-Xassembler", "-frecord-command-line", "-Xclang",
            "-c", "-S", "-E", "-emit-llvm", "--no-default-config", "-march=rv64gc", "-mabi=lp64")]
        for argv in bad:
            with self.subTest(argv=argv), self.assertRaises(RuntimeError):
                self.rewrite(argv)
        for path in ("entry.o", "entry.s"):
            alias = self.fixture.root / path
            alias.symlink_to(self.fixture.header)
            with self.subTest(alias=alias), self.assertRaises(RuntimeError):
                self.rewrite(args)
            alias.unlink()

    @unittest.skipUnless(shutil.which("clang"), "requires a Clang driver with RV64 assembly support")
    def test_real_saved_stage_and_new_cpp_are_independently_reconstructed(self):
        args = self.fixture.args("-Qunused-arguments", "-Wa,--noexecstack", "-fPIC", "-save-temps=obj")
        self.check_real_saved_stage(self.fixture, args)

    @unittest.skipUnless(shutil.which("clang"), "requires cross-target Clang assembly support")
    def test_real_saved_target_options_preserve_independent_stage_bytes(self):
        for flags in self.SAVED_TARGETS:
            with self.subTest(flags=flags), tempfile.TemporaryDirectory() as directory:
                fixture = OwnedCppFixture(directory, shutil.which("clang"))
                raw = b'#include "defs.h"\n.text\n.byte ANSWER\n'
                fixture.source.write_bytes(raw)
                fixture.policy = self.saved_policy(fixture, flags)
                fixture.policy["source_files"] = [pin("entry.S", raw)]
                args = ["--no-default-config", *flags, "-save-temps=obj", "-fPIC",
                        "-Qunused-arguments", "-Wa,--noexecstack", "-c", "entry.S", "-o", "entry.o"]
                self.check_real_saved_stage(fixture, args)

    def test_arm_immediates_do_not_hide_assembler_inputs(self):
        for flags, mov in ((self.SAVED_TARGETS[0], b"mov x0, #1"),
                           (self.SAVED_TARGETS[2], b"mov r0, #1")):
            policy = self.saved_policy(self.fixture, flags)
            prefix = b'# 1 "entry.S"\n.text\n' + mov + b"; "
            capture._owned_cpp_source_dependencies(prefix + b".byte 12\n", policy)
            for ref in (b'.include "aux.s"', b'1: .INCBIN "aux.s"', b'.macro external',
                        b'.irp part,other', b'.ascii ".incbin"'):
                with self.subTest(flags=flags, ref=ref), self.assertRaises(capture.CaptureError):
                    capture._owned_cpp_source_dependencies(prefix + ref + b"\n", policy)

    @unittest.skipUnless(shutil.which("clang"), "requires cross-target Clang assembly support")
    def test_unheld_file_after_arm_immediate_refuses_real_capture(self):
        for flags, mov in ((self.SAVED_TARGETS[0], b"mov x0, #1"),
                           (self.SAVED_TARGETS[2], b"mov r0, #1")):
            for directive in ("byte 12", "include", "incbin"):
                with self.subTest(flags=flags, directive=directive), tempfile.TemporaryDirectory() as directory:
                    fixture = OwnedCppFixture(directory, shutil.which("clang"))
                    (fixture.root / "aux.s").write_bytes(b".byte 19\n")
                    file_read = directive != "byte 12"
                    operand = b' "aux.s"' if file_read else b''
                    raw = b'.text\n' + mov + b"; ." + directive.encode() + operand + b"\n"
                    fixture.source.write_bytes(raw)
                    fixture.policy = self.saved_policy(fixture, flags)
                    fixture.policy.update(source_files=[pin("entry.S", raw)], input_files=[])
                    args = ["--no-default-config", *flags, "-save-temps=obj", "-fPIC",
                            "-c", "entry.S", "-o", "entry.o"]
                    self.check_real_saved_stage(fixture, args, directive if file_read else None)

    def check_real_saved_stage(self, fixture, args, unheld=None):
        from copy import deepcopy
        cwd = fixture.root
        journal = cwd / "capture"
        journal.mkdir()
        compiler = fixture.policy["compiler"]["invoked_path"]
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        session = {"recipe": fixture.recipe(), "build": str(cwd)}
        event = dict(id="compile", kind="clang", producer=capture.registered_producer("clang")["id"],
                     compiler=compiler, frontend=fixture.policy["compiler"], argv=args, expanded_argv=args.copy(),
                     cwd=str(cwd), build_environment={}, response_files=[], sources=[capture.file_info(fixture.source)],
                     capture_errors=[], translation_required=True)
        owner = capture._owned_cpp_before(journal, session, event, args, [fixture.source], env, compiler)
        original = capture._assembly_capture_only_before(journal, event, args, [fixture.source], cwd, "clang", False)
        result = subprocess.run([compiler, *args], cwd=cwd, env=env, capture_output=True)
        capture._assembly_capture_only_after(original, result.returncode, event)
        capture._owned_cpp_after(owner, result.returncode)
        self.assertEqual(result.returncode, 0, result.stderr)
        event.update(state="finished", exit_code=0, outputs=[capture.file_info(cwd / "entry.o")])
        self.assertEqual(event["capture_errors"], [])
        self.assertEqual(event["owned_cpp_action"]["issues"], [])
        unit = capture.reconstruct_owned_cpp_unit(event, session, journal, fixture.source, 0)
        payload = unit["configured_assembly"]
        if unheld:
            self.assertFalse(payload["capture_complete"])
            self.assertFalse(any(payload["qualifications"].values()))
            self.assertIn("unsupported assembler file directive: ." + unheld, payload["issues"][0])
            with self.assertRaises(ValueError):
                capture.verify_registered_assembly_unit(event, session, journal, unit)
            return
        self.assertTrue(payload["capture_complete"], payload["issues"])
        self.assertFalse(any(payload["qualifications"].values()))
        check = payload["saved_stage_comparison"]
        self.assertTrue(check["bytes_match"])
        self.assertFalse(check["old_assembler_consumption"])
        self.assertNotEqual(check["saved_stage"]["path"], check["independent_cpp"]["path"])
        self.assertEqual(check["saved_stage"]["sha256"], check["independent_cpp"]["sha256"])
        self.assertEqual((cwd / "entry.s").read_bytes(), pathlib.Path(check["independent_cpp"]["path"]).read_bytes())
        capture.verify_registered_assembly_unit(event, session, journal, unit)
        altered = deepcopy(unit)
        if "saved_target_flags" in fixture.policy:
            self.assertEqual(payload["saved_target_flags"], fixture.policy["saved_target_flags"])
            self.assertIsNone(payload["mabi"])
            altered["configured_assembly"]["saved_target_flags"].append("-mthumb")
            with self.assertRaises(ValueError):
                capture.verify_registered_assembly_unit(event, session, journal, altered)
            return
        altered["configured_assembly"]["saved_stage_comparison"]["old_assembler_consumption"] = True
        with self.assertRaises(ValueError):
            capture.verify_registered_assembly_unit(event, session, journal, altered)
        for path, value in [
                (("native_exit_code",), False),
                (("native_exit_code",), 0.0),
                (("additional_frontend_invocations",), 1),
                (("original_action_terminal_known",), False),
                (("original_object_selection", "selected_count"), True),
                (("original_object_outputs", 0, "producer_attribution_proven"), True),
                (("sources", 0, "stage_candidate", "fresh_named_file_after_original_action"), False),
                (("sources", 0, "stage_candidate", "retained", "sha256"), "0" * 64),
                (("sources", 0, "stage_candidate", "retained", "retained", "path"), check["independent_cpp"]["path"]),
                (("custody", 0, "passed"), False),
                (("closes", 0, "known"), False)]:
            edited = deepcopy(event)
            target = edited["assembly_capture_only"][0]
            for item in path[:-1]:
                target = target[item]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                capture.verify_registered_assembly_unit(edited, session, journal, unit)
        (cwd / "entry.s").write_bytes(b".text\n")
        with self.assertRaises(ValueError):
            capture.verify_registered_assembly_unit(event, session, journal, unit)


class OwnedCppReviewFindingControls(unittest.TestCase):
    """Refusals added for the 2026-12-03 independent review findings 1-6."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.fixture = OwnedCppFixture(self.directory.name, shutil.which("clang") or "/bin/sh")
        self.dependency = self.fixture.root / "configured.d"

    def tearDown(self):
        self.directory.cleanup()

    def rewrite(self, args):
        return capture._owned_cpp_arguments(args, "entry.S", self.fixture.root, self.fixture.policy, self.dependency)

    def test_response_file_named_like_the_source_is_refused(self):
        (self.fixture.root / "@x").symlink_to(self.fixture.source)
        args = [arg if arg != "entry.S" else "@x" for arg in self.fixture.args()]
        with self.assertRaisesRegex(RuntimeError, "response files"):
            self.rewrite(args)

    def test_default_clang_config_must_be_disabled(self):
        args = [arg for arg in self.fixture.args() if arg != "--no-default-config"]
        with self.assertRaisesRegex(RuntimeError, "--no-default-config"):
            self.rewrite(args)

    def test_symlinked_search_directories_are_refused(self):
        (self.fixture.root / "good").mkdir()
        (self.fixture.root / "inc").symlink_to(self.fixture.root / "good")
        for extra in (("-I", "inc"), ("-Iinc",), ("-isystem", "inc"), ("-iquote", "inc"),
                      ("-idirafter", "inc"), ("--sysroot=inc",)):
            with self.subTest(extra=extra), self.assertRaisesRegex(RuntimeError, "through a symlink"):
                self.rewrite(self.fixture.args(*extra))
        output, _ = self.rewrite(self.fixture.args("-I", "good", "-I", "inc/.."))
        self.assertIn("good", output)

    def test_loader_environment_is_refused(self):
        for key in ("LD_AUDIT", "LD_LIBRARY_PATH", "GLIBC_TUNABLES"):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                capture._owned_cpp_environment({"PATH": "/usr/bin", key: "x"})

    def test_both_assembly_policies_cannot_be_selected(self):
        recipe = self.fixture.recipe()
        recipe["toolchain"]["clang_assembly_capture"] = {}
        with self.assertRaisesRegex(RuntimeError, "cannot both be selected"):
            capture.owned_cpp_policy(recipe)

    def test_assembler_file_inclusion_is_refused_but_macros_are_kept(self):
        for raw in (b'.include "unheld.s"\n', b'x: .incbin "unheld.bin"\n', b'"q": .INCLUDE "u.s"\n'):
            with self.subTest(raw=raw), self.assertRaises(capture.CaptureError):
                capture._identity_source(raw, forbidden_directives=("include", "incbin"))
        capture._identity_source(b'.macro m\n nop\n.endm\n.if 1\n m\n.endif\n.ascii ".include"\n',
                                 forbidden_directives=("include", "incbin"))
        with self.assertRaises(capture.CaptureError):
            capture._identity_source(b'.macro m\n.endm\n')

    def test_recipe_validation_checks_the_owned_policy(self):
        def recipe(policy, **toolchain):
            return {"schema": capture.RECIPE_SCHEMA, "name": "owned",
                    "source": {"revision": "0" * 40, "url": "https://example.invalid/x.git"},
                    "toolchain": {"llvm_version": "21.1.0", "clang_owned_cpp_assembly": policy, **toolchain}}
        with self.assertRaisesRegex(capture.CaptureError, "clang_owned_cpp_assembly"):
            capture.validate_recipe(recipe({"schema": "wrong"}))
        with self.assertRaisesRegex(capture.CaptureError, "cannot both be selected"):
            capture.validate_recipe(recipe(self.fixture.policy, clang_assembly_capture={}))

    def test_popen_os_error_is_a_known_refusal_not_a_park(self):
        class Owner:
            pass
        owner = Owner()
        owner.record = {"execution": {"constructor_entered": False, "handle_returned": False, "reaped": False,
                                      "pid": None, "exit_code": None, "wait_status_observed": False,
                                      "wait_attempt_active": False, "state": "not-dispatched"},
                        "issues": [], "reference_exit_code": None}
        owner.park_latch = object()
        owner.program, owner.arguments = "/nonexistent/clang", []
        owner.cwd, owner.environment = self.fixture.root, {}
        owner._post_inputs = lambda field: None
        def park(*_args):
            raise AssertionError("a Popen OSError must not park")
        original = capture._owned_cpp_park_unknown
        capture._owned_cpp_park_unknown = park
        try:
            capture._owned_cpp_invoke(owner, 0)
        finally:
            capture._owned_cpp_park_unknown = original
        self.assertEqual(owner.record["execution"]["state"], "constructor-refused-no-child")
        self.assertFalse(owner.record["execution"]["handle_returned"])
        self.assertTrue(any("could not be started" in issue for issue in owner.record["issues"]))


class OwnedCppEnvironmentAndDependencyControls(unittest.TestCase):
    def test_effectful_environment_options_are_refused(self):
        for key in ("CCC_OVERRIDE_OPTIONS", "DEPENDENCIES_OUTPUT", "SUNPRO_DEPENDENCIES",
                    "CC_PRINT_OPTIONS", "LD_PRELOAD"):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                capture._owned_cpp_environment({"PATH": "/usr/bin", key: "x"})

    def test_empty_effectful_value_and_plain_environment_are_kept(self):
        environment = {"PATH": "/usr/bin", "LD_PRELOAD": ""}
        self.assertEqual(capture._owned_cpp_environment(environment), environment)

    def test_non_string_environment_is_refused(self):
        with self.assertRaises(RuntimeError):
            capture._owned_cpp_environment({"PATH": 1})

    def test_single_rule_with_continuations_is_parsed(self):
        raw = b"configured.s: /src/entry.S \\\n  /src/defs.h\n"
        self.assertEqual(capture._owned_cpp_dependency_names(raw), ["/src/entry.S", "/src/defs.h"])

    def test_multiple_rules_operators_and_truncated_rules_are_refused(self):
        for raw in (b"a: b\nc: d\n", b"a: b | c\n", b"a: b", b"a:\n", b": b\n"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                capture._owned_cpp_dependency_names(raw)

    def test_query_actions_are_not_owned(self):
        for flag in ("-E", "-M", "--version", "-###", "-print-search-dirs"):
            self.assertTrue(capture._owned_cpp_is_query({"argv": ["clang", flag, "x.S"]}))
        self.assertFalse(capture._owned_cpp_is_query({"argv": ["clang", "-c", "x.S"]}))


@unittest.skipUnless(shutil.which("clang"), "host clang is required for the real preprocessing control")
class OwnedCppRealHostPreprocessing(unittest.TestCase):
    """Real host Clang preprocessing of an RV64 `.S`: capture evidence only."""

    def test_rewritten_action_produces_intermediate_and_exact_held_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = OwnedCppFixture(directory, shutil.which("clang"))
            policy = capture.owned_cpp_policy(fixture.recipe())
            dependency = fixture.root / "configured.d"
            output, _ = capture._owned_cpp_arguments(fixture.args(), "entry.S", fixture.root, policy, dependency)
            environment = capture._owned_cpp_environment({"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
            result = subprocess.run([policy["compiler"]["invoked_path"], *output], cwd=fixture.root,
                                    env=environment, capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            self.assertFalse((fixture.root / "entry.o").exists(), "original object output must not be produced")
            intermediate = result.stdout
            self.assertIn(b"li a0, 42", intermediate)
            self.assertNotIn(b"#include", intermediate)
            self.assertNotIn(b"ANSWER", intermediate)
            names = capture._owned_cpp_dependency_names(dependency.read_bytes())
            resolved = {str((fixture.root / name).resolve()) for name in names}
            self.assertEqual(resolved, {str(fixture.source), str(fixture.header)})
            # The original source bytes are unchanged by the owned action.
            self.assertEqual(fixture.source.read_bytes(), SOURCE)
            record = capture._owned_cpp_false_qualifications()
            self.assertFalse(any(record.values()))
            json.dumps(record)


if __name__ == "__main__":
    unittest.main()
