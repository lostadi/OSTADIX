"""No compiler, execution or external glibc checkout needed for these controls."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("probe_lowlevellock", Path(__file__).with_name("probe_lowlevellock.py"))
lock = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lock)


class LockProbeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source, self.build, self.mirror = [self.root / k for k in ("source", "build", "mirror")]
        for path in (self.source, self.build, self.mirror / "nptl"):
            path.mkdir(parents=True)

    def file(self, name):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(name)
        return lock.pin(path)

    def test_fresh_tool_manifest(self):
        tools = {k: self.file(k) for k in ("ocorec", "llvm_library", "cc_x86_64")}
        tools.update(capture_verifier=self.file("scripts/ocore_runtime_capture.py"),
                     inventory_helper=self.file("tests/ocore_llvm_source_inventory.py"))
        fresh = dict(schema=lock.p.check.TOOL_SCHEMA, environment={}, clang_targets={}, tools=tools)
        original = deepcopy(fresh)
        original["tools"].update(ocorec=self.file("older"), inventory_helper=self.file("old.py"))
        lock.toolchain(fresh, original)
        for role in tools:
            altered = deepcopy(fresh)
            if role == "ocorec":
                altered["tools"][role]["sha256"] = "0" * 64
            else:
                altered["tools"][role] = original["tools"]["ocorec"]
            with self.assertRaises(ValueError, msg=role):
                lock.toolchain(altered, original)
        for field in ("clang_targets", "environment"):
            with self.assertRaises(ValueError):
                lock.toolchain(dict(fresh, **{field: {"extra": 1}}), original)

    def test_extra_system_header_is_pinned_before_and_after_capture(self):
        header = self.file("stdarg.h")
        old = dict(includes=[dict(path="/usr/include/limits.h", bytes=4)])
        # A relocated fixture exercises the same digest check without GCC.
        with patch.object(lock, "STDARG", header), patch.object(Path, "is_relative_to", return_value=True):
            new = dict(includes=[header, *old["includes"]])
            lock.system_headers(old, new)
            for includes in (old["includes"], new["includes"] * 2, [dict(header, bytes=1), *old["includes"]]):
                with self.assertRaises(ValueError):
                    lock.system_headers(old, dict(includes=includes))
            (self.root / "stdarg.h").write_text("different")
            with self.assertRaisesRegex(ValueError, "file identity changed"):
                lock.system_headers(old, new)

    def test_private_build_outputs(self):
        for name in ("build/config.h", "mirror/config.h"):
            (self.root / name).write_bytes(b"same")
        for name in ("descr-const.h", "unwindbuf.h", "descr-const.h.d", "unwindbuf.h.d",
                     "nptl/multidir.mk", "nptl/lowlevellock.os", "nptl/lowlevellock.os.dt"):
            self.file("mirror/" + name)
        def check():
            return lock.generated(self.build, self.mirror)

        self.assertEqual(len(check()), 7)
        for file in (self.mirror / "config.h", self.mirror / lock.OBJECT):
            data = file.read_bytes()
            file.unlink()
            file.symlink_to(self.build / "config.h")
            with self.assertRaises(ValueError):
                check()
            file.unlink()
            file.write_bytes(data)
        self.file("mirror/extra.h")
        with self.assertRaises(ValueError):
            check()
        (self.mirror / "extra.h").unlink()
        (self.root / "shared.os").hardlink_to(self.mirror / lock.OBJECT)
        with self.assertRaises(ValueError):
            check()

    def test_exact_action_and_dependency_order(self):
        roots = (self.source, self.build, Path("/usr/lib/gcc"), Path("/usr"))
        src = self.file("source/nptl/lowlevellock.c")
        header = self.file("source/nptl/lock.h")
        self.file("mirror/config.h")
        dep = self.mirror / "deps"
        dep.write_text("deps")
        argv = ["gcc", "-DSHARED", "-fcf-protection"]
        files = ["out:", "lowlevellock.c", "lock.h", str(self.build / "config.h")]
        logical = dict(argv=argv, source=src, includes=[header, dict(path=files[3])])
        digest = lock.p.glibc.action_digest({"lowlevellock.c": logical}, *roots)
        with patch.dict(lock.ACTIONS, gcc=digest):
            def action(args, fields):
                return lock.action("gcc", roots, self.mirror, args, fields, dep)
            self.assertEqual(action(argv, files)["includes"][-1], lock.pin(self.mirror / "config.h"))
            for args, fields in ((argv[:-1], files), (argv, files[:-1]),
                                 (argv, files[:2] + files[2:][::-1]), (argv, files + ["lock.h"])):
                with self.assertRaises(ValueError):
                    action(args, fields)

    def test_catalog_rejects_added_backend(self):
        registry = self.root / "crates/ostadix-api/src/ocore/common.rs"
        registry.parent.mkdir(parents=True)
        registry.write_bytes(lock.p.linux.REGISTRY.read_bytes())
        catalog = lock.p.linux.isa.registry_catalog(registry.read_text())
        file = self.root / "catalog"
        file.write_text(json.dumps(catalog))
        record = lock.pin(file)
        ctx = dict(targets=lock.p.linux.ROUTES, report=dict(commands=[dict(stdout=record)]))
        config = dict(environment={}, tools=dict(ocorec=self.file("compiler"),
                      capture_verifier=self.file("scripts/ocore_runtime_capture.py")))
        with patch.object(lock.p.imp.Replay, "command", return_value=dict(status=0, stdout=record)):
            lock.catalog({}, self.root, ctx, config)
            extra = self.root / "unreviewed"
            catalog["targets"].append(dict(id="new", architecture="new", target="new-unknown-none",
                                           assembler_triple="new-linux", aliases=["new-unknown-none", "new-linux"]))
            extra.write_text(json.dumps(catalog))
            with self.assertRaisesRegex(ValueError, "catalog"):
                lock.catalog({}, self.root, dict(ctx, report=dict(commands=[dict(stdout=lock.pin(extra))])), config)

    def test_failed_import_keeps_actual_diagnostic_and_parser_identity(self):
        llvm, lib = self.file("source.ll"), self.file("LLVM")
        error = dict(stage="import", message="unsupported")
        text = "cause: LLVM import failed: child exit status: 1; " + json.dumps(dict(error=error))
        err = self.root / "failed.stderr"
        err.write_text(text)
        child = dict(status=1, stderr=lock.pin(err))
        receipt = dict(schema="ocore.raw-llvm-metadata-diagnostics/v1", import_complete=False,
                       parser=dict(sha256=lib["sha256"], version=[22, 1, 6]), input_bytes=llvm["bytes"],
                       input_sha256=llvm["sha256"], error=error)
        tools = dict(ocorec=self.file("compiler"), llvm_library=lib)
        spec = dict(target=lock.p.X86, import_profiles={}, native_target={})

        def fail(**edits):
            (self.root / "import-metadata.json").write_text(json.dumps(dict(receipt, **edits)))
            lane = dict(clang=dict(original_llvm=llvm))
            runner = SimpleNamespace(directory=self.root, tools=tools, lane=lane, command=lambda *args: child)
            lock.readmit(runner, spec)
            return lane

        lane = fail()
        self.assertEqual(lane["blocked"]["message"], text)
        self.assertNotIn("readmission", lane)
        for edit in (dict(parser=dict(sha256=lib["sha256"])), dict(parser=dict(receipt["parser"], version=[1])),
                     dict(input_bytes=True), dict(error=dict(error, message="different")), dict(import_complete=True)):
            with self.assertRaises(ValueError):
                fail(**edit)
        self.file("module.native-ir.json")
        with self.assertRaisesRegex(ValueError, "left a module"):
            fail()

    def test_lock_obligations_and_source_sites(self):
        functions, sites = {}, []
        for name, block, i, ptr, mask, count, bits in (
                ("wait_private", 2, 1, 5, 128, 2, 64), ("wait", 2, 2, 7, 128, 2, 64),
                ("wake_private", 0, 1, 1, 129, 1, 32), ("wake", 0, 2, 3, 129, 1, 32)):
            key = "__GI___lll_lock_" + name
            cast = dict(op="cast", kind="ptr_to_int", value=dict(kind="value", id=0))
            inputs = [dict(block=block, source_instruction=i-1, result=ptr, operation=cast, type=dict(kind="int", bits=64))]
            op = lock.constant(32, mask)
            if i == 2:
                xor = dict(op="binary", kind="xor", flags=[], lhs=dict(kind="value", id=1), rhs=op)
                inputs.insert(0, dict(block=block, source_instruction=0, result=ptr-1, operation=xor,
                                     type=dict(kind="int", bits=32)))
                op = dict(kind="value", id=ptr-1)
            args = [lock.constant(64, 202), dict(kind="value", id=ptr), op,
                    lock.constant(32, count), lock.constant(bits, 0)]
            site = dict(function=key, block=block, source_instruction=i)
            functions[key] = dict(linux_syscalls=[dict(site=site, futex_inputs=inputs, args=args)])
            sites.append(dict(function=key, block=block, instruction=i, arity=4, constant_number="202"))
        obligation = dict(schema="ocore.linux-provider-requirement/v1", architecture="x86_64", profile="linux_user_raw_v1",
                          execution_environment="linux_compatible_user_process_v1", privilege="user_mode_only", sites=sites)
        source = dict(functions=functions)
        verify = dict(platform_resource_closure_complete=False, required_platform_interfaces=[obligation])
        self.assertEqual(lock.futex_sites(source, verify), obligation)
        for edit in (dict(platform_resource_closure_complete=True), dict(required_platform_interfaces=[]),
                     dict(required_platform_interfaces=[dict(obligation, sites=sites[1:])])):
            with self.assertRaises(ValueError):
                lock.futex_sites(source, dict(verify, **edit))
        for mutate in (lambda site: site["futex_inputs"].pop(), lambda site: site["site"].update(block=False),
                       lambda site: site["futex_inputs"][0]["operation"]["lhs"].update(id=0),
                       lambda site: site["futex_inputs"][1]["operation"]["value"].update(id=1),
                       lambda site: site["futex_inputs"][0].update(result=True),
                       lambda site: site["args"][4].update(bits="1"), lambda site: site["args"][1].update(id=0)):
            bad = deepcopy(source)
            mutate(bad["functions"]["__GI___lll_lock_wake"]["linux_syscalls"][0])
            with self.assertRaises(ValueError):
                lock.futex_sites(bad, verify)


if __name__ == "__main__":
    unittest.main()
