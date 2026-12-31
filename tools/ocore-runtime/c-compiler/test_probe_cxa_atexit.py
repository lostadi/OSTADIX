"""Synthetic controls for the original glibc __cxa_atexit provider diagnostic."""
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("probe_cxa_atexit", Path(__file__).with_name("probe_cxa_atexit.py"))
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class ProviderVersionTests(unittest.TestCase):
    @staticmethod
    def binding(version="GLIBC_2.2.5", kind=7, relocation="R_X86_64_JUMP_SLOT"):
        program = (f"3: 0 0 FUNC GLOBAL DEFAULT UND __cxa_atexit@{version} (2)\n"
                   f"1000 {3 << 32 | kind:x} {relocation} 0 __cxa_atexit@{version} + 0\n"
                   "File: libc.so.6 Cnt: 1\n"
                   f"Name: {version} Flags: none Version: 2\n")
        return program, f"6: 4000 32 FUNC GLOBAL DEFAULT 12 __cxa_atexit@@{version}\n"

    def test_all_selected_versioned_slots(self):
        for arch, version, kind, name in (("x86_64", "GLIBC_2.2.5", 7, "R_X86_64_JUMP_SLOT"),
                                          ("aarch64", "GLIBC_2.17", 1026, "R_AARCH64_JUMP_SLOT"),
                                          ("riscv64", "GLIBC_2.27", 5, "R_RISCV_JUMP_SLOT")):
            with self.subTest(arch=arch):
                self.assertEqual(probe.versioned_edge(arch, *self.binding(version, kind, name)),
                                 dict(version=version, slot=4096, import_index=3, export_index=6,
                                      libc_address=16384, libc_size=32))

    def test_wrong_provider_or_ambiguous_export(self):
        program, libc = self.binding()
        for bad in (libc * 2, libc.replace("@@", "@"), libc.split("@")[0],
                    libc.replace("DEFAULT", "HIDDEN"), libc.replace("GLIBC_2.2.5", "GLIBC_2.17"),
                    libc.replace("6:", "0:"), libc.replace(" 12 ", " UND ")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                probe.versioned_edge("x86_64", program, bad)
        self.assertTrue(probe.candidates([libc.split("@")[0].split()]))

    def test_crossed_version_owner_or_index(self):
        program, libc = self.binding()
        for bad in (program.replace("libc.so.6", "libbad.so"), program.replace("Flags: none", "Flags: WEAK"),
                    program + program.splitlines()[-1], program.replace("Version: 2", "Version: 3"),
                    program.replace("(2)", "(0)").replace("Version: 2", "Version: 0")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                probe.versioned_edge("x86_64", bad, libc)

    def test_wrong_or_aliased_relocation(self):
        program, libc = self.binding()
        for bad in (program.replace("3:", "4:"), program.replace("300000007", "300000006"),
                    program.replace("+ 0", "+ 8"), program.replace("JUMP_SLOT", "GLOB_DAT"),
                    program.replace("1000", "1004"), program + program.splitlines()[1],
                    program + "1004 8 R_X86_64_RELATIVE 20\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                probe.versioned_edge("x86_64", bad, libc)


class ProviderInputTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.stderr = self.root / "stderr"

    def diagnostic(self, stage, text, status=1):
        self.stderr.write_text(text + "\n")
        return probe.rejection(self.lane, stage, dict(status=status, stderr=probe.pin(self.stderr)))

    def test_first_source_blocker_and_broken_driver(self):
        self.lane = {}
        first = "../include/stdlib.h:272:20: error: cannot apply asm label"
        self.assertTrue(self.diagnostic("clang", first + "\nother.c:3:1: error: second"))
        self.assertEqual(self.lane["blocked"]["message"], first)
        self.assertEqual(self.lane["blocked"]["stderr"], probe.pin(self.stderr))
        for text, status in ((first, True), (first, -11), ("clang: error: unable to execute command", 1),
                             ("cxa_atexit.c:1:1: fatal error: missing input", 1)):
            with self.subTest(text=text, status=status), self.assertRaises(ValueError):
                self.diagnostic("clang", text, status)

    def test_import_rejection_requires_bound_diagnostic(self):
        error = dict(stage="import", symbol="__internal_atexit", message="unsupported required operation")
        data = json.dumps(dict(error=error))
        metadata = self.root / "metadata.json"
        metadata.write_text(data)
        self.lane = dict(metadata=probe.pin(metadata))
        marker = "cause: LLVM import failed: child exit status: 1; "
        self.assertTrue(self.diagnostic("import", marker + data))
        self.assertEqual(self.lane["blocked"]["stage"], "import")
        for text in (marker + "Traceback", marker + data.replace("import", "parser"),
                     marker + data.replace("__internal_atexit", "unrelated")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.diagnostic("import", text)

    def test_native_verifier_rejection_after_complete_import(self):
        def artifact(name, data):
            path = self.root / name
            path.write_text(data)
            return probe.pin(path)

        llvm = artifact("original-input.ll", "original")
        tools = dict(ocorec=artifact("ocorec", "compiler"), llvm_library=artifact("llvm", "library"))
        receipt = dict(schema="ocore.raw-llvm-metadata-diagnostics/v1", input_bytes=llvm["bytes"],
                       input_sha256=llvm["sha256"], import_complete=True,
                       parser=dict(sha256=tools["llvm_library"]["sha256"], version=[22, 1, 6]))
        mir = self.root / "module.native-ir.json"

        def admit(status=1, stderr=probe.CET_REJECTION, stdout="", target="x86_64-unknown-none", **changes):
            consumer = dict(readmission=dict(metadata_diagnostics=dict(parser=receipt["parser"])))
            self.lane = dict(clang=dict(original_llvm=llvm), consumer=consumer)
            artifact("import-metadata.json", json.dumps(dict(receipt, **changes)))
            child = dict(status=status, stderr=artifact("stderr", stderr), stdout=artifact("stdout", stdout))
            runner = SimpleNamespace(directory=self.root, lane=self.lane, tools=tools, command=lambda *_: child)
            probe.admit(runner, dict(import_profiles={}, native_target=dict(atomic_profile=None), target=target))

        admit()
        self.assertEqual(self.lane["blocked"], dict(stage="verify", status=1, stderr=probe.pin(self.stderr),
                         message="cause: x86-64 CET: expected scalar definitions and external data without nonlocal effects"))
        self.assertNotIn("claimed_module", self.lane)
        for changes in (dict(import_complete=False), dict(import_complete=1), dict(error={}),
                        dict(input_sha256="0" * 64), dict(input_bytes=0), dict(parser=dict(sha256="0" * 64)),
                        dict(input_bytes=float(llvm["bytes"])), dict(parser=dict(receipt["parser"], version=[22, 1, 7])),
                        dict(target="aarch64-unknown-none"), dict(status=True), dict(status=-11),
                        dict(stdout="unexpected"), dict(stderr=probe.CET_REJECTION + "Traceback\n"),
                        dict(stderr=probe.CET_REJECTION.replace("native compilation", "command")),
                        dict(stderr=probe.CET_REJECTION.replace("<native-module>", "<driver>")),
                        dict(stderr="error: ocorec failed\nphase: native compilation\ncause: output failed\n")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                admit(**changes)
            self.assertNotIn("blocked", self.lane)
        mir.write_bytes(b"stale")
        with self.assertRaisesRegex(ValueError, "unexpected module"):
            admit()
        self.assertNotIn("blocked", self.lane)

    def test_private_header_mapping_and_ordered_flags(self):
        source, build, sdk, sysroot, mirror = [self.root / name for name in ("src", "build", "sdk", "root", "copy")]
        roots = source, build, sdk, sysroot
        (source / "stdlib").mkdir(parents=True)
        mirror.mkdir()
        unit = source / "stdlib" / probe.SOURCE
        unit.write_bytes(b"unit")
        header = mirror / "config.h"
        header.write_bytes(b"header")
        dep = mirror / "deps.d"
        dep.write_bytes(b"deps")
        argv = ["/usr/bin/cc", probe.SOURCE, "-DSHARED", "-fstack-protector-strong"]
        fields = ["unit.os:", probe.SOURCE, str(build / "config.h")]
        logical = dict(argv=argv, source=probe.pin(unit), includes=[dict(path=fields[2])])
        digest = probe.glibc.action_digest({probe.SOURCE: logical}, *roots)
        with patch.dict(probe.ACTIONS, test=(digest, "distinct-clang-action")):
            matched = probe.action("test", roots, mirror, argv, fields, dep, False)
            self.assertEqual(matched["includes"], [probe.pin(header)])
            for args, files, clang in ((argv, fields, True), (argv[:-1], fields, False),
                                       (argv + ["-fno-inline"], fields, False), (argv, fields[:-1], False),
                                       (argv, fields + fields[2:], False)):
                with self.subTest(args=args, files=files, clang=clang), self.assertRaises(ValueError):
                    probe.action("test", roots, mirror, args, files, dep, clang)

    def test_atomic_profile_is_explicit_and_provider_only(self):
        spec = dict(target=probe.X86, import_profiles={}, native_target=dict(atomic_profile=None))
        unprofiled = probe.provider_target(spec, None)
        selected = probe.provider_target(spec, "coherent-ram-v1")
        self.assertEqual(selected["import_profiles"], {"--atomic-profile": "coherent-ram-v1"})
        self.assertEqual(selected["native_target"]["atomic_profile"], "coherent_ram_v1")
        self.assertIsNone(unprofiled["native_target"]["atomic_profile"])
        self.assertEqual(spec, dict(target=probe.X86, import_profiles={}, native_target=dict(atomic_profile=None)))
        for unit, profile in ((spec, "coherent_ram_v1"), (spec, "auto"), (selected, None),
                              (dict(spec, target="aarch64-unknown-none"), probe.ATOMIC_PROFILE),
                              (dict(spec, native_target=selected["native_target"]), None)):
            with self.subTest(unit=unit, profile=profile), self.assertRaises(ValueError):
                probe.provider_target(unit, profile)

    def test_omitted_profile_requires_exact_failed_emission(self):
        unit = self.root / "fresh-original.native-ir.json"
        obj = self.root / "diagnostic.o"
        unit.write_text("{}")
        compiler = str(self.root / "ocorec")
        target = dict(target=probe.X86, import_profiles={}, native_target=dict(atomic_profile=None))
        args = ["--", compiler, str(unit), "--input-kind", "native-ir", "--emit", "obj",
                "--target", probe.X86, "-o", str(obj)]
        evidence = dict(module=probe.pin(unit))

        def attempt(text=probe.ATOMIC_REJECTION, *, selected=target, **changes):
            self.stderr = self.root / "emit-fresh.stderr"
            self.stderr.write_text(text)
            stdout = self.root / "emit-fresh.stdout"
            stdout.touch()
            row = dict(argv=args, status=1, exit_code=1, stderr=probe.pin(self.stderr), stdout=probe.pin(stdout))
            self.lane = dict(commands=[dict(row, **changes)])
            runner = SimpleNamespace(directory=self.root, lane=self.lane, tools=dict(ocorec=dict(path=compiler)))
            with patch.object(probe, "provider_proof", return_value=evidence):
                probe.omitted_atomic_profile(runner, selected)

        attempt()
        self.assertEqual(self.lane["blocked"]["stage"], "emit")
        self.assertEqual(self.lane["before_rejected_emission"], evidence)
        self.assertNotIn("readmission", self.lane)
        for changes in (dict(text=probe.CET_REJECTION), dict(text=probe.ATOMIC_REJECTION + "panic\n"),
                        dict(selected=probe.provider_target(target, probe.ATOMIC_PROFILE)),
                        dict(status=-11), dict(exit_code=True), dict(argv=args[:-1])):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                attempt(**changes)
            self.assertNotIn("blocked", self.lane)
        obj.write_bytes(b"stale")
        with self.assertRaises(ValueError):
            attempt()

    def test_readmission_binds_profile_to_fresh_import_and_verification(self):
        def save(name, data):
            path = self.root / name
            path.write_text(json.dumps(data))
            return probe.pin(path)

        spec = dict(target=probe.X86, import_profiles={}, native_target=dict(atomic_profile=None))
        selected = probe.provider_target(spec, probe.ATOMIC_PROFILE)
        native = selected["native_target"]
        compiler, lib = save("ocorec", {}), save("library", {})
        llvm = save("input.ll", {})
        claimed = save("module.native-ir.json", dict(target=native))
        fresh = save("fresh-original.native-ir.json", dict(target=native))
        canonical = save("claimed-canonical.native-ir.json", dict(target=native))
        metadata = save("fresh-original.llvm-metadata-diagnostics.json", {})
        raw = dict(metadata, validated=True)
        for name in ("original.json", "preservation.json"):
            save(name, {})
        args = ["--", compiler["path"], llvm["path"], "--input-kind", "llvm-ir", "--emit", "mir",
                "--target", probe.X86, "--llvm-library", lib["path"], "--llvm-sha256", lib["sha256"],
                "-o", fresh["path"], "--atomic-profile", probe.ATOMIC_PROFILE,
                "--llvm-metadata-diagnostics", str(self.root / "fresh-original.llvm-metadata-diagnostics.json")]

        def attempt(argv=args, verification=native, **changes):
            imported = dict(argv=argv, exit_code=0)
            verified = dict(format="ocore-native-verification-v1", verifier="ocore-native-v1",
                            scope="structural_ir_verification", verified=True, target=native,
                            module_sha256=claimed["sha256"])
            proof = dict(schema="ocore-original-unit-body-readmission-v1",
                         original_inputs=[llvm], compiler=compiler, parser=lib, fresh_import_command=imported,
                         same_typed_module=True, runtime_accepted=False, claimed_module=claimed, fresh_module=fresh,
                         claimed_typed_canonical=canonical, metadata_diagnostics=raw,
                         metadata_diagnostic_receipt=save("diag.json", dict(diagnostics=raw)),
                         claimed_verification=save("verified.json", verified))
            save("readmission.json", dict(proof, **changes))
            save("verification.json", dict(verified, target=verification, module_sha256=fresh["sha256"]))
            lane = dict(commands=[imported, {}, {}], claimed_module=claimed, clang=dict(original_llvm=llvm),
                        metadata=metadata)
            runner = SimpleNamespace(directory=self.root, lane=lane, tools=dict(ocorec=compiler, llvm_library=lib),
                                     reader=SimpleNamespace(read=lambda _: {}),
                                     inventory=SimpleNamespace(check_inventory=lambda *_: {}))
            return probe.provider_proof(runner, selected)

        self.assertEqual(attempt()["module"], fresh)
        for changes in (dict(argv=args[:-4] + args[-2:]), dict(verification=spec["native_target"]),
                        dict(runtime_accepted=True), dict(same_typed_module=1), dict(fresh_module=claimed),
                        dict(claimed_typed_canonical=claimed), dict(metadata_diagnostics=dict(raw, validated=False)),
                        dict(original_inputs=[]), dict(compiler=lib), dict(parser=compiler), dict(schema="wrong")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                attempt(**changes)
        save("preservation.json", dict(executable_semantics_qualified=True))
        with self.assertRaisesRegex(ValueError, "source comparison"):
            attempt()

    def test_changed_held_provider_files(self):
        original, mirror = self.root / "original", self.root / "copy"
        original.mkdir()
        mirror.mkdir()
        unit = self.root / "source.c"
        output = mirror / probe.OBJECT
        dep = mirror / "unit.dt"
        meta = self.root / "metadata.json"
        for path in (unit, dep, meta, output):
            path.write_bytes(b"old")
        action = dict(source=probe.pin(unit), includes=[], dependencies=probe.pin(dep))
        lane = dict(gcc=dict(action, object=probe.pin(output)), clang=action, metadata=probe.pin(meta),
                    build_before=probe.glibc.tree_identity(original), private_build=probe.glibc.tree_identity(mirror))
        probe.recheck(lane, original, mirror)
        for path in (unit, dep, meta, output):
            path.write_bytes(b"new")
            with self.subTest(path=path), self.assertRaises(ValueError):
                probe.recheck(lane, original, mirror)
            path.write_bytes(b"old")


if __name__ == "__main__":
    unittest.main()
