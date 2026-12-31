"""Controls for trusted local cxa_atexit GCC source, command and tool bindings."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("gcc_pipe_inputs", Path(__file__).with_name("gcc_pipe_inputs.py"))
inputs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inputs)
pin, probe = inputs.pin, inputs.probe


class PipeInputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.mount = self.root / "build"
        self.mirror = self.root / "private"
        self.source = self.root / "source"
        for directory in (self.mount, self.mirror, self.source):
            (directory / "stdlib").mkdir(parents=True)
        self.target = self.mount / "stdlib/cxa_atexit.os"
        self.object = self.mirror / "stdlib/cxa_atexit.os"
        self.dep = self.object.with_suffix(".os.dt")
        self.unit = self.source / "stdlib/cxa_atexit.c"
        self.unit.write_bytes(b"source")

    def test_exact_producer_frontend_and_assembler(self):
        prefix = self.root / "usr"
        driver = prefix / "bin/aarch64-linux-gnu-gcc-13"
        frontend = prefix / "libexec/gcc-cross/aarch64-linux-gnu/13/cc1"
        assembler = prefix / "bin/aarch64-linux-gnu-as"
        paths = driver, frontend, assembler
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(path.name)
            path.chmod(0o700)
        recorded = dict(tools=[pin(driver), {}, pin(assembler)])
        with patch.dict(inputs.TOOLS, aarch64=tuple(pin(p)["sha256"] for p in paths)):
            def tools(argv):
                return inputs.producers("aarch64", self.root, recorded, argv)
            self.assertEqual(tools([str(driver)]), dict(producer=pin(driver), frontend=pin(frontend), assembler=pin(assembler)))
            with self.assertRaises(ValueError):
                tools([str(assembler)])
            for path in paths:
                path.write_text("different")
                with self.assertRaises(ValueError):
                    tools([str(driver)])
                path.write_text(path.name)
            frontend.chmod(0o600)
            with self.assertRaises(ValueError):
                tools([str(driver)])

    def test_private_copy_only_allows_expected_make_changes(self):
        for directory in self.mount, self.mirror:
            (directory / "config.h").write_bytes(b"original")
        (self.mount / "stdlib/atexit.oS.dt").write_text(str(self.mount / "config.h"))
        dep = self.mirror / "stdlib/atexit.oS.d"
        dep.write_text("$(common-objpfx)config.h")
        self.object.write_bytes(b"obj")
        self.dep.write_bytes(b"dep")
        original = inputs.glibc.tree_identity(self.mount)

        def check():
            # Re-pin the changed copy. Comparison to the original must still fail.
            saved = dict(build_before=original, build_after=original,
                         private_build=inputs.glibc.tree_identity(self.mirror))
            inputs.builds(saved, self.mount, self.mirror)
        check()
        for path in (self.mirror / "config.h", dep):
            prior = path.read_bytes()
            path.write_bytes(b"other")
            with self.assertRaises(ValueError):
                check()
            path.write_bytes(prior)
        crossed = self.root / "other.o"
        crossed.hardlink_to(self.object)
        with self.assertRaises(ValueError):
            check()
        crossed.unlink()
        self.dep.unlink()
        self.dep.symlink_to(self.object)
        with self.assertRaises(ValueError):
            check()

    def test_make_status_environment_arguments_and_outputs(self):
        old = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
               "--bind", str(self.mount), str(self.mount), "--unshare-net", "--chdir", str(self.mount), "--",
               "/usr/bin/make", str(self.target.with_name(inputs.gcc.NAME))]
        env = {"CC": "cc"}
        held = dict(commands=[dict(argv=old, environment=env), {}])
        args = [*old[:-1], str(self.target)]
        args[9] = str(self.mirror)
        roots = self.source, self.mount, self.root, self.root
        argv = ["cc", "cxa_atexit.c", "-c", "-pipe", "-DSHARED", "-fstack-protector-strong",
                "-o", str(self.target), "-MD", "-MP", "-MF", str(self.target) + ".dt", "-MT", str(self.target)]
        stdout = self.root / "make-provider.stdout"
        stderr = self.root / "make-provider.stderr"
        stderr.write_bytes(b"")
        cwd = self.source / "stdlib"

        def record():
            stdout.write_text(f"make: Entering directory '{cwd}'\n{' '.join(argv)}\nmake: Leaving directory '{cwd}'\n")
            return dict(argv=args, status=0, cwd=str(self.root), environment=env, stdout=pin(stdout), stderr=pin(stderr))

        row = record()
        self.assertEqual(inputs.make(held, self.root, row, roots, self.mirror), (argv, args[:15], env))
        for changed in (dict(status=False), dict(status=0.0), dict(argv=old), dict(cwd=str(self.mount)),
                        dict(environment=dict(env, CFLAGS="-fno-inline")), dict(stderr=pin(stdout))):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                inputs.make(held, self.root, dict(row, **changed), roots, self.mirror)
        for index, value in ((3, "-fno-inline"), (4, "-DLIBC_NONSHARED=1"), (5, "-fno-stack-protector"),
                             (-7, "other.o"), (-3, "other.dt"), (-1, "other-target"), (0, "$source")):
            prior = argv[index]
            argv[index] = value
            with self.assertRaises(ValueError):
                inputs.make(held, self.root, record(), roots, self.mirror)
            argv[index] = prior

    def test_changed_flags_omitted_or_reordered_dependencies(self):
        roots = self.source, self.mount, self.root / "sdk", self.root / "sysroot"
        headers = [self.unit.with_name(n) for n in ("first.h", "second.h")]
        for path in headers:
            path.write_bytes(b"header")
        argv = ["cc", "cxa_atexit.c", "-c", "-pipe", "-DSHARED", "-o", str(self.target)]
        fields = [str(self.target) + ":", "cxa_atexit.c", "first.h", "second.h"]
        self.dep.write_text(" ".join(fields) + "\nfirst.h:\nsecond.h:\n")
        expected = dict(argv=argv, source=pin(self.unit), includes=[pin(p) for p in headers])
        digest = inputs.glibc.action_digest({probe.SOURCE: expected}, *roots)
        with patch.dict(probe.ACTIONS, aarch64=(digest, "unselected")):
            def check(args, deps):
                return probe.action("aarch64", roots, self.mirror, args, deps, self.dep, False)
            self.assertEqual(check(argv, fields)["includes"], expected["includes"])
            for args, deps in ((argv + ["-fno-inline"], fields), (argv + ["-o", "other.o"], fields),
                               (argv, fields[:-1]), (argv, fields[:2] + fields[:1:-1])):
                with self.assertRaises(ValueError):
                    check(args, deps)

    def test_original_clang_blocker_must_be_retained(self):
        # Exercise a recorded error with a fixture-only diagnostic hash. No
        # command is run, and missing LLVM output is required in this lane.
        key, arch = "aarch64-aapcs64", "aarch64"
        frontend = pin(self.unit)
        config = dict(environment={}, tools=dict(cc=frontend, capture_verifier=frontend),
                      clang_targets={key: dict(gcc_install_dir="/sdk")})
        spec = dict(native_target=dict(triple="aarch64-unknown-linux-gnu"), frontend_tools={"--native-runtime-cc": "cc"})
        directory, cwd = self.root, self.unit.parent
        llvm, dep = directory / "original-input.ll", directory / "clang.d"
        roots = self.source, self.mount, self.root / "sdk", self.root / "sysroot"
        dep.write_text(f"{llvm}: cxa_atexit.c\n")
        out, err = directory / "clang.stdout", directory / "clang.stderr"
        out.write_bytes(b"")
        message = "../include/stdlib.h:272:20: error: cannot apply asm label to function after its first use"
        err.write_text(message + "\n")
        replay = ["-o", str(llvm), "-MF", str(dep), "cxa_atexit.c"]
        args = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                "--ro-bind", self.mirror, self.mount, "--bind", directory, directory, "--unshare-net",
                "--chdir", cwd, "--", self.unit, *replay]
        env = inputs.imp.Replay({}, directory, config, None).environment
        command = dict(argv=list(map(str, args)), cwd=str(directory), environment=env,
                       stdout=pin(out), stderr=pin(err), status=1)
        norm = ["-o", "$llvm", "-MF", "$dependencies", "cxa_atexit.c"]
        unit = dict(argv=norm, source=frontend, includes=[])
        digest = inputs.glibc.action_digest({probe.SOURCE: unit}, *roots)
        original = dict(frontend=frontend, commands=[{}] * 6 + [command], status="BLOCKED",
                        blocked=dict(stage="clang", message=message, status=1, stderr=pin(err)),
                        clang=dict(source=frontend, action_sha256=digest, dependencies=pin(dep), includes=[]))
        with patch.dict(inputs.TOOLS, aarch64=(None, None, None, pin(err)["sha256"])), \
                patch.dict(probe.ACTIONS, aarch64=(None, digest)), patch.object(inputs.imp, "load") as load:
            load.return_value.clang_inputs.return_value = [self.unit]
            load.return_value.clang_replay.return_value = replay

            def verify(record):
                inputs.clang(record, directory, key, spec, config, roots, self.mirror, arch, ["cc"])
            verify(original)
            for edit in [lambda r: r.update(status="UNIT_READMITTED"),
                         lambda r: r.update(readmission={}),
                         lambda r: r["blocked"].update(message="other"),
                         lambda r: r["commands"][-1].update(status=True),
                         lambda r: r["commands"][-1]["argv"].append("-fno-inline")]:
                record = copy.deepcopy(original)
                edit(record)
                with self.assertRaises(ValueError):
                    verify(record)
            llvm.touch()
            with self.assertRaisesRegex(ValueError, "rejection"):
                verify(original)

    def test_missing_lane_or_qualification_claim(self):
        comparison = probe.comparison
        paths = (comparison.__file__, comparison.PROBE, inputs.sys.executable, "/usr/bin/bwrap",
                 inputs.imp.__file__, probe.__file__, probe.READELF)
        other = (inputs.imp.__file__, inputs.gcc.__file__, inputs.check.__file__, inputs.glibc.__file__,
                 "/usr/bin/bwrap", "/usr/bin/python3")
        # GNU tools are only names in this fixture. No compiler invocation.
        base = dict(failures=[], lanes=dict.fromkeys(probe.linux.ROUTES), **dict.fromkeys(inputs.GATES, False))
        imports = dict(base, schema="ostadix.glibc-atexit-import/v1", status="SELECTED_UNITS_VERIFIED",
                       helpers=list(map(str, other)))
        provider = dict(base, schema="ostadix.glibc-cxa-atexit-probe/v1", status="BLOCKED", imports={},
                        objects={"path": "objects.json"}, x86_64_provider_atomic_profile=probe.ATOMIC_PROFILE,
                        helpers=list(map(str, paths)), linked_provider_identity_verified=False)
        for edit in [dict(lanes={"x86_64-sysv": {}}), dict(failures=["missing"]), dict(status="FAILED"),
                     dict(linked_provider_identity_verified=True), dict(helpers=[]),
                     *[{key: True} for key in inputs.GATES]]:
            with patch.object(inputs, "read", side_effect=[dict(provider, **edit), imports]), \
                    patch.object(inputs, "pin", side_effect=lambda p: {"path": "provider.json"} if p == self.root else str(p)), \
                    self.assertRaisesRegex(ValueError, "incomplete"):
                inputs.setup(self.root)


if __name__ == "__main__":
    unittest.main()
