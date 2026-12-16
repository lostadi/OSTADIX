"""Exercise real Git staging and patching with a simulated Rust toolchain."""

import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
API = Path("crates/ostadix-api/src")
spec = importlib.util.spec_from_file_location("tune_build", ROOT / "scripts/ostadix_tune/build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)

PASS = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out;"
CHAIN = "reversed chain: 2000 edges; incremental 25ms, 11998 visits; full scan 10s, 8004000 visits"
DOM = "native dominance 32768 blocks/queries: cached=800µs, parent_walk=2s"


def passed(name, extra=""):
    return f"running 1 test\ntest {name} ... {extra}\nok\n\n{PASS}\n"


class TrialTests(unittest.TestCase):
    def test_both_workloads(self):
        for key, line, expected in (("solver", CHAIN, (.025, 10)), ("dominance", DOM, (.0008, 2))):
            result = build.parse_trial(passed(build.BENCHES[key][0], line), key)
            self.assertAlmostEqual(result["optimized_s"], expected[0])
            self.assertAlmostEqual(result["reference_s"], expected[1])

    def test_missing_wrong_or_duplicate_result(self):
        name = build.BENCHES["solver"][0]
        good = passed(name, CHAIN)
        for text in (good.replace("1 passed", "0 passed"), good.replace(name, name + "_other"),
                     good.replace("0 failed", "1 failed"), good.replace(CHAIN, ""),
                     good.replace("11998 visits", "11999 visits"), good + CHAIN,
                     good + PASS, good + "test result: FAILED. 0 passed; 1 failed; 0 ignored;"):
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                build.parse_trial(text, "solver")

    def test_invalid_time(self):
        for token in ("0ns", "-1s", "nan", "inf", "123", "2min", "0.0ms",
                      "9" * 400 + "s", "0." + "0" * 319 + "1ns"):
            with self.subTest(token=token), self.assertRaises(RuntimeError):
                build.duration(token)


class BuildTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root, self.out = base / "checkout", base / "run"
        self.root.mkdir()
        self.out.mkdir()
        self.report, self.thermal = {"host": {"machine": "arm64"}}, Mock()
        self.host = "aarch64-unknown-linux-gnu"
        self.real_run = subprocess.run
        # Keep the fixture independent of any parent worktree or global Git hooks.
        env = patch.dict(os.environ, {"PATH": os.environ["PATH"], "HOME": str(base),
                                     "GIT_CONFIG_NOSYSTEM": "1", "OSTADIX_TUNE_JOBS": "3",
                                     "RUSTFLAGS": "stale", "CARGO_BUILD_TARGET": "wrong",
                                     "RUSTC": "other-compiler", "RUSTC_WRAPPER": "wrapper",
                                     "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER": "qemu",
                                     "CARGO_ENCODED_RUSTFLAGS": "stale"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.git("init", "-q")
        for relative, *_ in build.PATCHES.values():
            dst = self.root / API / relative
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / API / relative, dst)
        (self.root / "Cargo.lock").write_text("fixture lock\n")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                 "commit", "-qm", "Tiny local test fixture")

    def git(self, *args):
        return self.real_run(["git", *args], cwd=self.root, capture_output=True,
                             check=True, text=True).stdout.strip()

    def simulate(self, args, **options):
        if args[0] in ("git", "tar"):
            return self.real_run(args, **options)
        env = options["env"]
        self.assertEqual(options["cwd"], self.out / "source")
        self.assertEqual(env["RUSTFLAGS"], "-C target-cpu=native")
        self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", env)
        self.assertNotIn("CARGO_BUILD_TARGET", env)
        self.assertNotIn("RUSTC_WRAPPER", env)
        self.assertNotEqual(env.get("RUSTC"), "other-compiler")
        self.assertNotIn("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER", env)
        binaries = self.out / "target" / self.host / "release"
        if args[0] == "rustc":
            text = {"-vV": "rustc test", "host-tuple": self.host,
                    "target-cpus": "    native - fixture CPU"}[args[-1]]
        elif args == ["cargo", "-V"]:
            text = "cargo test fixture"
        elif args[0] == "cargo":
            self.assertEqual(Path(env["CARGO_TARGET_DIR"]), self.out / "target")
            self.assertIn("--locked", args)
            self.assertEqual(args[args.index("--target") + 1], self.host)
            self.assertEqual(args[args.index("-j") + 1], "3")
            if args[1] == "test":
                name = args[args.index("--exact") + 1]
                measurements = {build.BENCHES["solver"][0]: CHAIN, build.BENCHES["dominance"][0]: DOM}
                self.assertEqual("--ignored" in args, name in measurements)
                text = passed(name, measurements.get(name, ""))
            else:
                self.assertEqual(args[1], "build")
                self.assertIn("--release", args)
                binaries.mkdir(parents=True)
                for exe in ("O", "olangc", "ocorec"):
                    (binaries / exe).write_bytes(exe.encode())
                text = "simulated build"
        elif args[0] == str(binaries / "olangc"):
            dest = Path(args[args.index("--materialize-only") + 1])
            for relative, *_ in build.PATCHES.values():
                original = self.out / "source" / API / relative
                output = dest / "src" / relative
                output.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(original, output)
                if getattr(self, "stale", False):
                    output.write_bytes(b"stale")
            text = "materialized"
        else:
            self.assertEqual(args[0], str(binaries / "O"))
            text = '{"ok":true,"value":{"t":"number","v":{"kind":"int","v":"42"}}}'
        return subprocess.CompletedProcess(args, 0, stdout=text)

    def invoke(self):
        with patch.object(build.subprocess, "run", side_effect=self.simulate):
            build.run(self.root, self.out, self.report, self.thermal)

    def test_native_build_uses_only_private_committed_copy(self):
        original = self.root / API / build.PATCHES["solver"][0]
        original.write_text("local changes\n")
        (self.root / "untracked").write_text("local work")
        self.invoke()
        receipt = self.report["build"]
        self.assertEqual(receipt["source_commit"], self.git("rev-parse", "HEAD"))
        self.assertEqual(original.read_text(), "local changes\n")
        self.assertEqual(self.git("status", "--porcelain").splitlines(),
                         [f"M {original.relative_to(self.root)}", "?? untracked"])
        staged = self.out / "source"
        self.assertFalse((staged / "untracked").exists())
        self.assertEqual((staged / "Cargo.lock").read_bytes(), (self.root / "Cargo.lock").read_bytes())
        for name, (relative, patch_hash, before, after) in build.PATCHES.items():
            self.assertEqual(hashlib.sha256((ROOT / API / relative).read_bytes()).hexdigest(), before)
            self.assertEqual(hashlib.sha256((staged / API / relative).read_bytes()).hexdigest(), after)
            self.assertEqual(receipt["patches"][name],
                             dict(input=before, patch=patch_hash, output=after, applied=True))
        self.assertEqual(receipt["checks_passed"], 6)
        self.assertEqual(receipt["smoke"], 42)
        self.assertEqual((self.out / "bin/O").read_bytes(), b"O")
        self.assertEqual(set(receipt["executables"]), {"O", "olangc", "ocorec"})
        for name, expected in (("solver", 400), ("dominance", 2500)):
            self.assertEqual(len(receipt["benchmarks"][name]["trials"]), 3)
            self.assertAlmostEqual(receipt["benchmarks"][name]["ratio"], expected)
        self.assertGreaterEqual(self.thermal.call_count, 12)

    def test_reject_unreviewed_input_and_output(self):
        relative, patch_hash, before, after = build.PATCHES["solver"]
        for field in ("input", "output", "patch"):
            self.out = self.out.parent / field
            self.out.mkdir()
            hashes = dict(input=before, output=after, patch=patch_hash)
            hashes[field] = "0" * 64
            entry = (relative, hashes["patch"], hashes["input"], hashes["output"])
            with self.subTest(field=field), patch.dict(build.PATCHES, solver=entry):
                with self.assertRaisesRegex(RuntimeError, "Unreviewed|Unexpected"):
                    self.invoke()
                self.assertTrue(all(step["argv"][0] in ("git", "tar")
                                    for step in self.report["build"]["commands"]))

    def test_reject_stale_embedded_runtime(self):
        self.stale = True
        with self.assertRaisesRegex(RuntimeError, "Generated source mismatch"):
            self.invoke()
        self.assertFalse((self.out / "bin").exists())

    def test_cross_target_is_rejected_before_compiling(self):
        self.report["host"]["machine"] = "x86_64"
        with self.assertRaisesRegex(RuntimeError, "Rust host and CPU"):
            self.invoke()
        for step in self.report["build"]["commands"]:
            self.assertNotIn(step["argv"][:2], (["cargo", "test"], ["cargo", "build"]))

    def test_no_release_if_selected_test_did_not_run(self):
        with patch(__name__ + ".passed", return_value="test result: ok. 0 passed; 0 failed; 0 ignored;"):
            with self.assertRaisesRegex(RuntimeError, "exactly one passing test"):
                self.invoke()
        self.assertFalse((self.out / "target").exists())
        self.assertNotIn("executables", self.report["build"])


if __name__ == "__main__":
    unittest.main()
