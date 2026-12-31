#!/usr/bin/env python3
"""Local replay controls. Fixtures exercise the checker, never the actual compiler."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("import_atexit", Path(__file__).with_name("import_atexit.py"))
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)


def module(arch):
    def sig(n):
        return dict(abi="c", params=[0] * n, variadic=False, result=1, return_storage=None,
                    param_attributes=[[] for _ in range(n)], result_attributes=["signext"] if arch == "riscv64" else [])

    registration = dict(name="atexit", visibility="hidden", linkage="external", comdat=None,
                        params=[dict(ty=0, id=0)], entry=0, signature=sig(1), blocks=[dict(
                            id=0, instructions=[
                                dict(result=dict(id=1, ty=0), operation=dict(
                                    op="load", pointer=dict(kind="symbol", ty=0, name="__dso_handle"),
                                    alignment=8, volatile=False)),
                                dict(result=dict(id=2, ty=1), operation=dict(
                                    op="call", callee=dict(kind="symbol", ty=0, name="__cxa_atexit"),
                                    args=[dict(kind="value", id=0), dict(kind="null", ty=0), dict(kind="value", id=1)],
                                    signature=sig(3)))],
                            terminator=dict(op="return", value=dict(kind="value", id=2)))])
    provider = dict(name="__cxa_atexit", visibility="default", linkage="external", comdat=None,
                    signature=sig(3), entry=None, blocks=[])
    handle = dict(name="__dso_handle", ty=0, linkage="external", visibility="hidden", comdat=None, alignment=8,
                  constant=False, thread_local=False, tls_model=None, initializer=None)
    result = dict(types=[dict(kind="pointer", address_space=0), dict(kind="int", bits=32)], globals=[handle],
                  functions=[registration, provider], aliases=[], comdats=[],
                  stack_protection=[dict(function="atexit", kind="sspstrong", buffer_size=8)])
    if arch == "x86_64":
        result["x86_branch_protection"] = dict(cf_protection_branch=1, cf_protection_return=1)
    return result


class AtexitBodyTests(unittest.TestCase):
    def test_registration_and_mandatory_profiles(self):
        for arch in ("x86_64", "aarch64", "riscv64"):
            replay.validate_body(module(arch), arch)

    def test_missing_repeated_or_weakened_protection(self):
        for item in ([], module("aarch64")["stack_protection"] * 2,
                     [dict(function="atexit", kind="ssp", buffer_size=8)],
                     [dict(function="atexit", kind="sspstrong", buffer_size=8.0)],
                     [dict(function="__cxa_atexit", kind="sspstrong", buffer_size=8)]):
            with self.assertRaises(ValueError):
                replay.validate_body(dict(module("aarch64"), stack_protection=item), "aarch64")

    def test_reject_unrequested_aarch64_protection(self):
        for protection in [None, dict(branch_target_enforcement=1, functions=[], calls=[])]:
            with self.assertRaisesRegex(ValueError, "hardening"):
                replay.validate_body(dict(module("aarch64"), aarch64_branch_protection=protection), "aarch64")

    def test_wrong_or_missing_cet_flags(self):
        for key in ("cf_protection_branch", "cf_protection_return"):
            for value in (True, 1.0, 0, None):
                m = module("x86_64")
                m["x86_branch_protection"][key] = value
                with self.assertRaises(ValueError):
                    replay.validate_body(m, "x86_64")
        for arch, wrong in (("aarch64", "x86_64"), ("x86_64", "aarch64")):
            with self.assertRaises(ValueError):
                replay.validate_body(module(arch), wrong)

    def test_swapped_callback_or_handle_and_wrong_return(self):
        for change in ("swap", "return", "handle", "entry", "callee"):
            m = module("aarch64")
            body = m["functions"][0]
            block = body["blocks"][0]
            call = block["instructions"][1]["operation"]
            if change == "swap":
                call["args"].reverse()
            elif change == "return":
                block["terminator"]["value"]["id"] = 0
            elif change == "handle":
                m["globals"][0]["visibility"] = "default"
            elif change == "entry":
                body["entry"] = False
            else:
                call["callee"]["name"] = "atexit"
            with self.assertRaises(ValueError):
                replay.validate_body(m, "aarch64")

    def test_lost_rv_sign_extension(self):
        for slot in (0, 1):
            m = module("riscv64")
            m["functions"][slot]["signature"]["result_attributes"] = []
            with self.assertRaises(ValueError):
                replay.validate_body(m, "riscv64")


class PackageEvidenceTests(unittest.TestCase):
    def test_pin_original_inputs_status_signer_and_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "logs").mkdir()

            def file(relative, content):
                path = root / relative
                path.write_text(content)
                return replay.pin(path)

            release = file("InRelease", "fixture")
            key = file("keyring", "key")
            tool = file("gpgv", "test tool")
            log = file("logs/release.stdout", "[GNUPG:] VALIDSIG " + replay.src.UBUNTU + " 1\n")
            row = dict(argv=[tool["path"], "--keyring", key["path"]], cwd=str(root), tool=tool,
                       stdout=log, stderr=file("logs/release.stderr", ""), exit_code=0)
            data = dict(inputs=dict(InRelease=dict(file=release, url="fixture")), commands=[row], keyring=key,
                        signer=replay.src.UBUNTU, release=file("Release", "signed data"), release_date="today")
            expected = replay.package_recipe(data, root)
            with (mock.patch.object(replay, "KEYRING", Path(key["path"])),
                  mock.patch.object(replay.src, "RELEASE", release["sha256"]),
                  mock.patch.object(replay, "PACKAGE_RECIPES", {expected})):
                replay.package_evidence(data, root)
                for change in [dict(inputs={}), dict(commands=[]), dict(keyring=tool), dict(signer="unknown"),
                               dict(commands=[dict(row, argv=[tool["path"]])]), dict(commands=[row, row]),
                               dict(commands=[dict(row, exit_code=False)]), dict(commands=[dict(row, exit_code=1)])]:
                    with self.assertRaises(ValueError):
                        replay.package_evidence(dict(data, **change), root)
                row["stdout"] = file("logs/release.stdout", "[GNUPG:] VALIDSIG " + "0" * 40 + " 1\n")
                with self.assertRaisesRegex(ValueError, "signing key"):
                    replay.package_evidence(data, root)


class ReplayInputsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        self.roots = [d / p for p in ("source", "build", "sdk", "sysroot")]
        cwd = self.roots[0] / "stdlib"
        cwd.mkdir(parents=True)
        for path in ("atexit.c", "a.h", "b.h"):
            (cwd / path).write_text(path)
        self.record = dict(source=replay.pin(cwd / "atexit.c"), cwd=str(cwd),
                           includes=[replay.pin(cwd / p) for p in ("a.h", "b.h")])
        self.llvm, self.dep = d / "unit.ll", d / "deps.d"
        self.llvm.write_text("fixture only")
        self.args = ["-fstack-protector-strong", "-o", str(self.llvm), "-MF", str(self.dep)]
        unit = dict(self.record, argv=["-fstack-protector-strong", "-o", "$llvm", "-MF", "$dependencies"])
        digest = replay.glibc.action_digest({"atexit.c": unit}, *self.roots)
        patch = mock.patch.dict(replay.PROFILES, aarch64=(digest, replay.pin(self.llvm)["sha256"]))
        patch.start()
        self.addCleanup(patch.stop)

    def capture(self, fields="atexit.c a.h b.h"):
        self.dep.write_text(f"{self.llvm}: {fields}\n")
        return replay.replay_inputs("aarch64", self.record, self.roots, self.args, self.llvm, self.dep)

    def test_chibicc_plain_char_option_does_not_change_provider_command(self):
        capture = replay.load(replay.ROOT / "scripts/ocore_runtime_capture.py")
        target = {"native_target": {"triple": "aarch64-unknown-linux-gnu"}}
        key = "aarch64-aapcs64"
        config = dict(clang_targets={key: {"gcc_install_dir": "/gcc"}})
        command = dict(self.record, argv=["gcc", "atexit.c", "-c", "-fstack-protector-strong"])
        flags = replay.replay_args(capture, key, target, config, command, self.llvm, self.dep)
        config["clang_targets"][key]["plain_char"] = "signed"
        self.assertEqual(flags, replay.replay_args(capture, key, target, config, command, self.llvm, self.dep))
        self.assertIn("-fstack-protector-strong", flags)
        self.assertNotIn("-fsigned-char", flags)

    def test_dependency_set_and_order(self):
        self.assertEqual(self.capture()["includes"], self.record["includes"])
        for row in ("a.h b.h", "atexit.c b.h a.h", "atexit.c a.h a.h b.h", "atexit.c b.h"):
            with self.assertRaises(ValueError):
                self.capture(row)

    def test_changed_flags_and_input_bytes(self):
        self.args[0] = "-fno-stack-protector"
        with self.assertRaises(ValueError):
            self.capture()
        self.args[0] = "-fstack-protector-strong"
        for path in (self.llvm, Path(self.record["source"]["path"]), Path(self.record["includes"][0]["path"])):
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.assertRaises(ValueError):
                self.capture()
            path.write_bytes(original)

    def test_gcc_command_and_directory_identity(self):
        record = dict(commands=[dict(argv=["make"], cwd="/build", environment={"CC": "gcc"},
                                    stdout=dict(path="/stdout"), stderr=dict(path="/stderr"))],
                      tools=[], configuration=[], build_inputs=[])
        args = ("/build", "/src", "/sdk")
        expected = replay.gcc_commands(record, *args)
        for name, value in (("argv", ["strip"]), ("environment", {}), ("cwd", "/other")):
            updated = copy.deepcopy(record)
            updated["commands"][0][name] = value
            self.assertNotEqual(expected, replay.gcc_commands(updated, *args))


if __name__ == "__main__":
    unittest.main()
