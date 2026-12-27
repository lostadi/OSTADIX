"""Regression tests for setup planning and isolated installation dispatch."""

from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SETUP = PROJECT_ROOT / "setup.sh"
BASH = Path("/bin/bash")
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


class SetupScriptTests(unittest.TestCase):
    maxDiff = None

    def test_nix_profile_preflight_dispatch_preserves_read_only_modes(self) -> None:
        source = SETUP.read_text(encoding="utf-8")
        body = source.split("\npreflight_nix_profiles() {\n", 1)[1].split("\n}\n", 1)[0]
        profiles = "/etc/bashrc /etc/profile.d/nix.sh /etc/zshrc /etc/bash.bashrc /etc/zsh/zshrc"
        self.assertIn(f"for profile in {profiles}; do", body)
        body = body.replace(f"for profile in {profiles}; do", 'for profile in "$PROFILE_FIXTURE"; do')
        cases = (
            # name, enabled, installed, backup, repair, check, dry, plan status,
            # apply status, exit status, helper argument lists, privileged calls
            ("disabled", False, False, True, True, False, False, 3, 0, 0, [], 0),
            ("installed", True, True, True, True, False, False, 3, 0, 0, [], 0),
            ("no backup", True, False, False, True, False, False, 3, 0, 0, [], 0),
            ("inspect", True, False, True, False, False, False, 3, 0, 1, [[]], 0),
            ("check", True, False, True, True, True, False, 3, 0, 1, [[]], 0),
            ("dry inspect", True, False, True, False, False, True, 3, 0, 1, [[]], 0),
            ("dry repair", True, False, True, True, False, True, 3, 0, 0, [["--repair", "--dry-run"]], 0),
            ("repair", True, False, True, True, False, False, 3, 0, 0, [["--plan-repair"], ["--repair"]], 1),
            ("plan clean", True, False, True, True, False, False, 0, 0, 0, [["--plan-repair"]], 0),
            ("unsafe", True, False, True, True, False, False, 1, 0, 1, [["--plan-repair"]], 0),
            ("probe failed", True, False, True, True, False, False, 7, 0, 7, [["--plan-repair"]], 0),
            ("repair failed", True, False, True, True, False, False, 3, 8, 8, [["--plan-repair"], ["--repair"]], 1),
        )
        for name, enabled, installed, backup, repair, check, dry, plan_status, apply_status, status, calls, privileged in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix="nix preflight ") as directory:
                root = Path(directory)
                profile = root / "profile with spaces"
                backup_path = Path(f"{profile}.backup-before-nix")
                if backup:
                    backup_path.write_text("untouched backup\n")
                helper = root / "source with spaces/scripts/nix_profile_recovery.py"
                python = root / "python with spaces"
                capture = root / "calls"
                privilege_capture = root / "privileged"
                python.write_text(
                    "#!/bin/bash\n"
                    'printf "%s\\0" "$@" >> "$CALL_CAPTURE"\n'
                    'printf "\\n" >> "$CALL_CAPTURE"\n'
                    'case "${2:-}" in\n'
                    '  --plan-repair) exit "$PLAN_STATUS" ;;\n'
                    '  --repair) exit "$APPLY_STATUS" ;;\n'
                    '  *) exit 1 ;;\n'
                    "esac\n"
                )
                python.chmod(0o755)
                script = (
                    "set -euo pipefail\n"
                    "find_tool_path() {\n"
                    '  if [[ "$1" == nix ]]; then\n'
                    '    if $NIX_INSTALLED; then printf "%s\\n" "$EXISTING_NIX"; else return 1; fi\n'
                    '  else printf "%s\\n" "$PYTHON_FIXTURE"; fi\n'
                    "}\n"
                    'run_privileged() { printf "called\\n" >> "$PRIVILEGE_CAPTURE"; "$@"; }\n'
                    f"preflight_nix_profiles() {{\n{body}\n}}\npreflight_nix_profiles\n"
                )
                result = subprocess.run([str(BASH), "-c", script], cwd=root, env={
                    "PATH": SYSTEM_PATH, "PROJECT_ROOT": str(root / "source with spaces"),
                    "WITH_NIX": str(enabled).lower(), "NIX_INSTALLED": str(installed).lower(),
                    "CHECK_ONLY": str(check).lower(), "DRY_RUN": str(dry).lower(),
                    "REPAIR_NIX_PROFILES": str(repair).lower(), "PROFILE_FIXTURE": str(profile),
                    "EXISTING_NIX": str(root / "existing nix"), "PYTHON_FIXTURE": str(python),
                    "CALL_CAPTURE": str(capture), "PRIVILEGE_CAPTURE": str(privilege_capture),
                    "PLAN_STATUS": str(plan_status), "APPLY_STATUS": str(apply_status),
                }, text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, status, self.combined_output(result))
                actual = capture.read_bytes().splitlines() if capture.exists() else []
                expected = [b"".join(arg.encode() + b"\0" for arg in [str(helper), *args]) for args in calls]
                self.assertEqual(actual, expected)
                actual_privileged = len(privilege_capture.read_text().splitlines()) if privilege_capture.exists() else 0
                self.assertEqual(actual_privileged, privileged)
                if backup:
                    self.assertEqual(backup_path.read_text(), "untouched backup\n")
                self.assertFalse(profile.exists())

    def test_nix_preflight_failure_stops_main_before_package_or_editor_changes(self) -> None:
        main_flow = SETUP.read_text(encoding="utf-8").split("# --- Main flow ---\n", 1)[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "side-effects"
            script = (
                "set -euo pipefail\n"
                "preflight_setup() { return 0; }\n"
                "preflight_nix_profiles() { return 19; }\n"
                'install_system_deps() { printf "packages\\n" >> "$MARKER"; exit 98; }\n'
                'install_editor_support() { printf "editor\\n" >> "$MARKER"; exit 99; }\n'
                + main_flow
            )
            for check in (False, True):
                with self.subTest(check=check):
                    result = subprocess.run([str(BASH), "-c", script], cwd=root, env={
                        "PATH": SYSTEM_PATH, "RISCV_DEBIAN": "false", "CHECK_ONLY": str(check).lower(), "MARKER": str(marker),
                    }, text=True, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 19, self.combined_output(result))
                    self.assertFalse(marker.exists())

    def test_nix_install_uses_discovered_binary_when_profile_activation_fails(self) -> None:
        source = SETUP.read_text(encoding="utf-8")
        body = source.split("\ninstall_nix() {\n", 1)[1].split("\n}\n", 1)[0]
        for probe, expected_status in (("2", 0), ("unexpected", 1)):
            with self.subTest(probe=probe), tempfile.TemporaryDirectory(prefix="nix installed ") as directory:
                root = Path(directory)
                binary = root / "existing nix"
                capture = root / "calls"
                binary.write_text(
                    "#!/bin/bash\n"
                    'printf "%s\\0" "$@" >> "$CALL_CAPTURE"\n'
                    'printf "\\n" >> "$CALL_CAPTURE"\n'
                    'if [[ "$1" == --version ]]; then printf "nix fixture\\n"; else printf "%s" "$PROBE_OUTPUT"; fi\n'
                )
                binary.chmod(0o755)
                script = (
                    "set -euo pipefail\n"
                    "source_nix_profile() { return 1; }\n"
                    'find_tool_path() { test "$1" = nix; printf "%s\\n" "$NIX_FIXTURE"; }\n'
                    "curl() { echo 'unexpected installer download' >&2; return 97; }\n"
                    f"install_nix() {{\n{body}\n}}\ninstall_nix\n"
                )
                result = subprocess.run([str(BASH), "-c", script], cwd=root, env={
                    "PATH": SYSTEM_PATH, "WITH_NIX": "true", "DRY_RUN": "false",
                    "NIX_FIXTURE": str(binary), "CALL_CAPTURE": str(capture), "PROBE_OUTPUT": probe,
                }, text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, expected_status, self.combined_output(result))
                self.assertEqual(capture.read_bytes().splitlines(), [
                    b"--version\0",
                    b"--extra-experimental-features\0nix-command\0eval\0--raw\0--expr\0toString (1 + 1)\0",
                ])
                self.assertNotIn("unexpected installer download", self.combined_output(result))

    def test_python_smoke_is_fixed_exact_and_cleans_up_on_success_and_failure(self) -> None:
        source = SETUP.read_text(encoding="utf-8")
        body = source.split("\nverify_python_smoke() (\n", 1)[1].split("\n)\n", 1)[0]
        expected_source = "O^(\npython^(\n__oval_result__ = 1 + 1\n)_python\n)_O\n"
        for output, status, expected_status in (("2", 0, 0), ("[number] 2", 0, 0),
                                                ("12", 0, 1), ("2", 7, 1),
                                                ("2\nextra", 0, 1)):
            with self.subTest(output=output, status=status), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "examples").mkdir()
                (root / "examples/hello.O").write_text("not the smoke computation")
                temporary = root / "scratch"
                temporary.mkdir()
                script = (
                    "set -euo pipefail\n"
                    "fake_runner() {\n"
                    '  printf "%s" "$1" > "$PROJECT_ROOT/source-path"\n'
                    '  cp "$1" "$PROJECT_ROOT/source-copy"\n'
                    '  test "$O_BACKENDS_DIR" = "$PROJECT_ROOT/backends"\n'
                    '  printf "%s" "$SMOKE_OUTPUT"\n'
                    '  return "$SMOKE_STATUS"\n'
                    "}\n"
                    f"verify_python_smoke() (\n{body}\n)\nverify_python_smoke fake_runner\n"
                )
                result = subprocess.run([str(BASH), "-c", script], cwd=root, env={
                    "PATH": SYSTEM_PATH, "PROJECT_ROOT": str(root), "TMPDIR": str(temporary),
                    "SMOKE_OUTPUT": output, "SMOKE_STATUS": str(status),
                }, text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, expected_status, self.combined_output(result))
                self.assertEqual((root / "source-copy").read_text(), expected_source)
                staged = Path((root / "source-path").read_text())
                self.assertNotEqual(staged, root / "examples/hello.O")
                self.assertFalse(staged.exists())
                self.assertEqual(list(temporary.iterdir()), [])

    def test_runtime_only_selects_four_core_bins_and_mcp_without_alternate_editions(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            result = self.run_setup("--runtime-only", "--dry-run", "--no-env", "--verify", home=home)
            self.assertEqual(result.returncode, 0, self.combined_output(result))
            cargo = next(line for line in result.stdout.splitlines() if line.startswith("[DRY] cargo build") and "--package ostadix " in line)
            words = shlex.split(cargo)
            self.assertEqual([words[i + 1] for i, word in enumerate(words) if word == "--bin"], ["O", "o-cli", "olangc", "ocorec"])
            self.assertIn("Building ostadix-mcp", result.stdout)
            self.assertIn("Verify runtime-only", result.stdout)
            self.assertIn("runtime_only=true", result.stdout)
            self.assertNotIn("Building C17 edition", result.stdout)
            self.assertNotIn("--features notebook", result.stdout)
            self.assertIn("editor_support=false", result.stdout)
            self.assertNotIn("--package ostadix --bins", result.stdout)
            self.assertFalse((home / ".config").exists())

    def test_runtime_only_no_mcp_and_mutually_exclusive_profile_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            result = self.run_setup("--runtime-only", "--no-mcp", "--dry-run", "--no-env", home=home)
            self.assertEqual(result.returncode, 0, self.combined_output(result))
            self.assertNotIn("Building ostadix-mcp", result.stdout)
            for incompatible in ["--minimal", "--full"]:
                result = self.run_setup("--runtime-only", incompatible, "--dry-run", "--no-env", home=home)
                self.assertEqual(result.returncode, 2)
                self.assertIn("cannot be combined", self.combined_output(result))

    def test_native_install_dispatch_keeps_required_argv_under_system_bash_nounset(self) -> None:
        # Execute the real function bodies, not setup's global installation
        # flow. On macOS /bin/bash is 3.2, whose nounset rejects empty arrays.
        # A shell stub captures argv without invoking Python or installing files.
        source = SETUP.read_text(encoding="utf-8")
        for name in ("refresh_cargo_bin_binaries", "install_local_binaries"):
            body = source.split(f"\n{name}() {{\n", 1)[1].split("\n}\n", 1)[0]
            for dry_run, full in ((False, False), (False, True), (True, False), (True, True)):
                with self.subTest(function=name, dry_run=dry_run, full=full):
                    with tempfile.TemporaryDirectory(prefix="native install test ") as directory:
                        home = Path(directory)
                        root = home / "source with spaces"
                        cargo_bin = home / "cargo with spaces" / "bin"
                        capture = home / "arguments"
                        script = (
                            'set -euo pipefail\n'
                            'python3() { printf "%s\\0" "$@" > "$NATIVE_ARGV_CAPTURE"; }\n'
                            f"{name}() {{\n{body}\n}}\n{name}\n"
                        )
                        result = subprocess.run(
                            [str(BASH), "-c", script],
                            cwd=home,
                            env={
                                "HOME": str(home),
                                "PATH": SYSTEM_PATH,
                                "PROJECT_ROOT": str(root),
                                "CARGO_BIN_DIR": str(cargo_bin),
                                "DRY_RUN": str(dry_run).lower(),
                                "FULL": str(full).lower(),
                                "INSTALL_NOTEBOOK": str(full).lower(),
                                "BUILD_WORKSPACE_TOOLS": str(full).lower(),
                                "INSTALL_LOCAL_BINS": "true",
                                "NATIVE_ARGV_CAPTURE": str(capture),
                            },
                            text=True,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            timeout=10,
                            check=False,
                        )
                        self.assertEqual(result.returncode, 0, self.combined_output(result))
                        expected = [
                            str(root / "scripts/install_native_binaries.py"),
                            "--repo-root", str(root), "--bin-dir",
                            str(cargo_bin if name == "refresh_cargo_bin_binaries" else home / ".local/bin"),
                        ]
                        if name == "install_local_binaries":
                            expected.append("--include-c")
                        if dry_run:
                            expected.append("--dry-run")
                        if full:
                            expected.append("--include-notebook")
                            expected.append("--include-workspace-tools")
                        self.assertEqual(
                            capture.read_bytes(),
                            b"".join(argument.encode() + b"\0" for argument in expected),
                        )
                        self.assertFalse(root.exists())
                        self.assertFalse(cargo_bin.exists())
                        self.assertFalse((home / ".local").exists())

    def test_editor_setup_dispatch_is_default_optional_and_forwards_read_only_modes(self) -> None:
        source = SETUP.read_text(encoding="utf-8")
        body = source.split("\ninstall_editor_support() {\n", 1)[1].split("\n}\n", 1)[0]
        for enabled, check, dry_run, failure in ((True, False, False, False), (True, True, False, False), (True, False, True, False), (False, False, False, False), (True, False, False, True)):
            with self.subTest(enabled=enabled, check=check, dry_run=dry_run, failure=failure), tempfile.TemporaryDirectory(prefix="editor setup test ") as directory:
                home = Path(directory)
                root = home / "source with spaces"
                capture = home / "arguments"
                script = (
                    "set -euo pipefail\n"
                    "has_cmd() { return 0; }\n"
                    'python3() { printf "%s\\0" "$@" > "$EDITOR_ARGV_CAPTURE"; return "$EDITOR_FAKE_EXIT"; }\n'
                    f"install_editor_support() {{\n{body}\n}}\ninstall_editor_support\n"
                )
                result = subprocess.run([str(BASH), "-c", script], cwd=home, env={
                    "HOME": str(home), "PATH": SYSTEM_PATH, "PROJECT_ROOT": str(root),
                    "INSTALL_EDITOR_SUPPORT": str(enabled).lower(), "CHECK_ONLY": str(check).lower(), "DRY_RUN": str(dry_run).lower(),
                    "EDITOR_ARGV_CAPTURE": str(capture), "EDITOR_FAKE_EXIT": "7" if failure else "0",
                }, text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, self.combined_output(result))
                if enabled:
                    expected = [str(root / "tools/syntax/install.py"), "--auto"]
                    if check:
                        expected.append("--check")
                    elif dry_run:
                        expected.append("--dry-run")
                    self.assertEqual(capture.read_bytes(), b"".join(value.encode() + b"\0" for value in expected))
                else:
                    self.assertFalse(capture.exists())
                if failure:
                    self.assertIn("Setup will continue", result.stderr)
                self.assertFalse(root.exists())

    def test_editor_support_opt_out_aliases_and_default_dry_run_do_not_change_home(self) -> None:
        for option in (None, "--no-editor-support", "--no-syntax"):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as directory:
                home = Path(directory)
                arguments = ["--minimal", "--yes", "--dry-run", "--deps-only", "--no-env"]
                if option:
                    arguments.append(option)
                result = self.run_setup(*arguments, home=home)
                self.assertEqual(result.returncode, 0, self.combined_output(result))
                self.assertIn(f"editor_support={'false' if option else 'true'}", result.stdout)
                self.assertIn("Editor syntax support skipped" if option else "Setting up syntax support for available editors", result.stdout)
                self.assertFalse((home / ".nanorc").exists())
                self.assertFalse((home / ".zshrc").exists())
                self.assertFalse((home / ".vim").exists())
                self.assertFalse((home / ".config").exists())
                self.assertFalse((home / "data").exists())

    def test_full_profile_plans_the_optional_mcp_service_step(self) -> None:
        heading = ">>> Setting up the MCP HTTP service and its daily updater"
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            result = self.run_setup("--full", "--dry-run", "--no-env", home=home)
            self.assertEqual(result.returncode, 0, self.combined_output(result))
            self.assertIn("mcp_service=true", result.stdout)
            self.assertIn(heading, result.stdout)
            self.assertLess(result.stdout.index(heading), result.stdout.index("=== Dry run complete."))
            # Planning the step registers nothing and writes nothing.
            for created in (".config/systemd", ".config/rc", ".config/ostadix-mcp", ".config/service",
                            ".local/share/ostadix-mcp", "Library", "service"):
                self.assertFalse((home / created).exists(), created)
            for arguments, option in (
                (("--full", "--no-mcp-service"), "mcp_service=false"),
                (("--full", "--no-mcp"), "mcp=false"),
                (("--full", "--deps-only"), "deps_only=true"),
                ((), "full=false"),
                (("--runtime-only",), "full=false"),
                (("--minimal",), "full=false"),
            ):
                with self.subTest(arguments=arguments):
                    result = self.run_setup(*arguments, "--dry-run", "--no-env", home=home)
                    self.assertEqual(result.returncode, 0, self.combined_output(result))
                    self.assertIn(option, result.stdout)
                    self.assertNotIn(heading, result.stdout)
            usage = self.run_setup("--help", home=home)
            self.assertEqual(usage.returncode, 0, self.combined_output(usage))
            self.assertIn("--no-mcp-service", usage.stdout)

    def test_mcp_service_step_is_a_skip_note_for_a_prefix_install(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            prefix = home / "prefix"
            prefix.mkdir()
            result = self.run_setup("--full", "--dry-run", "--no-env", "--prefix", str(prefix), home=home)
            self.assertEqual(result.returncode, 0, self.combined_output(result))
            self.assertIn("  [skip] MCP service: not set up for a --prefix install", result.stdout)
            self.assertNotIn("MCP service: setting up", result.stdout)

    def test_mcp_service_step_cannot_fail_the_install(self) -> None:
        # The step is optional: whatever the service installer reports, setup
        # prints a warning and still finishes.
        source = SETUP.read_text()
        start = source.index("install_mcp_service() {\n")
        body = source[start:source.index("\n}\n", start)]
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            script = home / "step.sh"
            script.write_text(
                "set -euo pipefail\n"
                "FULL=true INSTALL_MCP=true INSTALL_MCP_SERVICE=true DRY_RUN=false INSTALL_PREFIX=''\n"
                f"PLATFORM=linux PROJECT_ROOT={shlex.quote(str(home))}\n"
                f"{body}\n}}\n"
                "install_mcp_service\n"
                "echo reached-the-end\n"
            )
            (home / "scripts").mkdir()
            installer = home / "scripts/install_ostadix_mcp_service.sh"
            for status, warned in ((0, False), (1, True), (7, True)):
                with self.subTest(status=status):
                    installer.write_text(f'printf "%s\\n" "arguments: $*"\nexit {status}\n')
                    result = subprocess.run([str(BASH), str(script)], cwd=home, text=True, capture_output=True,
                                            env={"HOME": str(home), "PATH": SYSTEM_PATH}, timeout=30, check=False)
                    self.assertEqual(result.returncode, 0, self.combined_output(result))
                    self.assertIn("arguments: --platform linux\n", result.stdout)
                    self.assertTrue(result.stdout.endswith("reached-the-end\n"), result.stdout)
                    self.assertEqual("MCP service setup did not finish" in result.stderr, warned)

    def run_setup(
        self,
        *arguments: str,
        home: Path,
        platform: str = "linux",
        distro: str = "debian",
        extra_env: dict[str, str] | None = None,
        entrypoint: Path = SETUP,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "HOME": str(home),
            "PATH": SYSTEM_PATH,
            "LANG": "C",
            "LC_ALL": "C",
            "SHELL": str(BASH),
            "TMPDIR": str(home),
            "CARGO_HOME": str(home / "cargo"),
            "XDG_DATA_HOME": str(home / "data"),
            "OSTADIX_ENV_FILE": str(home / "config" / "env.sh"),
            "OSTADIX_GUESTS_DIR": str(home / "guests"),
            "OSTADIX_SHELL_RC": str(home / "shellrc"),
            "OSTADIX_SETUP_PLATFORM": platform,
            "OSTADIX_SETUP_DISTRO": distro,
            "OSTADIX_SETUP_ARCH": "x86_64",
            "OSTADIX_SETUP_TEST_OVERRIDES": "1",
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [str(entrypoint), *arguments],
            cwd=cwd or home,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )

    @staticmethod
    def combined_output(result: subprocess.CompletedProcess[str]) -> str:
        return result.stdout + result.stderr

    @staticmethod
    def dry_run_packages(output: str, command: str) -> list[str]:
        line = next(
            candidate
            for candidate in output.splitlines()
            if candidate.startswith("[DRY]") and command in candidate
        )
        words = shlex.split(line)
        marker = words.index("--no-install-recommends")
        return words[marker + 1 :]

    def test_unknown_option_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup("--not-a-real-option", home=Path(temp_dir))

        self.assertEqual(result.returncode, 2, self.combined_output(result))
        self.assertIn("Unknown option: --not-a-real-option", result.stderr)

    def test_existing_system_packages_allow_builds_without_package_manager(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--dry-run", "--no-system-packages", "--with-ubuntu-vm", "--no-env", home=Path(temp_dir)
            )
        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        planned_commands = "\n".join(line for line in output.splitlines() if line.startswith("[DRY]"))
        self.assertNotIn("apt-get", planned_commands)
        self.assertNotIn("snap install", planned_commands)
        self.assertIn("capability checks remain enabled", output)
        self.assertIn("--package ostadix ", output)
        self.assertIn("Building ostadix-mcp", output)
        self.assertIn("Building C17 edition", output)

    def test_platform_override_is_rejected_without_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup("--deps-only", home=Path(temp_dir))

        self.assertEqual(result.returncode, 2, self.combined_output(result))
        self.assertIn("test-only and require --dry-run", result.stderr)

    def test_unmanaged_env_target_fails_before_package_plan(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            env_file = home / "unmanaged.sh"
            env_file.write_text("export USER_DATA=keep\n", encoding="utf-8")
            result = self.run_setup(
                "--dry-run",
                "--deps-only",
                "--env-file",
                str(env_file),
                home=home,
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 1, output)
        self.assertIn("refusing to overwrite unmanaged environment file", output)
        self.assertNotIn("apt-get", output)

    def test_minimal_and_full_conflict_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup("--minimal", "--full", home=Path(temp_dir))

        self.assertEqual(result.returncode, 2, self.combined_output(result))
        self.assertIn("--minimal and --full are mutually exclusive", result.stdout)

    def test_full_macos_plan_has_ocore_and_nix_but_not_guest_lab(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--full",
                "--yes",
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
                platform="macos",
                distro="unknown",
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        brew_line = next(
            line
            for line in output.splitlines()
            if line.startswith("[DRY]") and "brew install --quiet" in line
        )
        brew_words = shlex.split(brew_line)
        quiet_index = brew_words.index("--quiet")
        self.assertEqual(
            brew_words[quiet_index + 1 :],
            [
                "gcc",
                "make",
                "python@3.12",
                "curl",
                "git",
                "pkg-config",
                "openssl",
                "sqlite",
                "racket",
                "llvm",
                "lld",
                "binutils",
                "qemu",
                "cmake",
                "node", "ruby", "ghc", "ocaml", "sbcl", "mono", "wabt", "wasmtime", "openjdk",
            ],
        )
        self.assertIn("nix=true", output)
        self.assertIn("ocore=true", output)
        self.assertIn("guest_tools=false", output)
        self.assertIn("ubuntu_vm=false", output)
        self.assertNotIn("Guest lab directory:", output)
        self.assertNotIn("multipass", output.lower())

    @staticmethod
    def apt_cache_reporting(directory: Path, candidate: str) -> dict[str, str]:
        """A PATH whose apt-cache names `candidate` as the nodejs version to install."""
        stub = directory / "apt-cache"
        stub.write_text(
            "#!/bin/sh\n"
            '[ "$#" -eq 2 ] && [ "$1" = policy ] && [ "$2" = nodejs ] || exit 99\n'
            f"printf 'nodejs:\\n  Installed: (none)\\n  Candidate: %s\\n' '{candidate}'\n"
        )
        stub.chmod(0o755)
        return {"PATH": f"{directory}:{SYSTEM_PATH}"}

    def test_debian_riscv64_provider_plans(self) -> None:
        # Both boards advertise mono-devel even when mono-runtime has no build.
        for candidates, lisp, mono in (
            ("ecl mono-devel", "ecl", False),
            ("ecl clisp mono-devel", "clisp", False),
            ("sbcl ecl clisp mono-devel mono-runtime", "sbcl", True),
        ):
            with self.subTest(candidates=candidates), tempfile.TemporaryDirectory() as directory:
                home = Path(directory)
                stub = home / "apt-cache"
                stub.write_text(
                    "#!/bin/sh\n"
                    '[ "$1" = policy ] || exit 99\n'
                    'case " $CANDIDATES " in *" $2 "*) version=1 ;; *) version="(none)" ;; esac\n'
                    'echo "  Candidate: $version"\n'
                )
                stub.chmod(0o755)
                result = self.run_setup(
                    "--full", "--dry-run", "--no-env", "--no-editor-support", home=home,
                    extra_env={"PATH": f"{home}:{SYSTEM_PATH}", "OSTADIX_SETUP_ARCH": "riscv64",
                               "CANDIDATES": candidates},
                )
                output = self.combined_output(result)
                self.assertEqual(result.returncode, 0, output)
                packages = self.dry_run_packages(output, "apt-get install")
                self.assertEqual(set(packages) & {"sbcl", "clisp", "ecl"}, {lisp})
                self.assertEqual("mono-devel" in packages, mono)
                self.assertEqual("[skip] Mono packages" in output, not mono)
                self.assertIn("--no-remove", output)
                self.assertNotIn("nixos.org/nix/install", output)
                self.assertTrue("nix-bin" in packages or "/nix --version" in output, output)
                self.assertIn("jni=true", output)
                self.assertIn("default-jdk-headless", packages)

    def test_runtime_check_uses_pinned_cargo_without_racket_or_wasi(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            tools = home / "cargo/bin"
            tools.mkdir(parents=True)
            (tools / "python3").symlink_to(sys.executable)
            for name in ("cargo", "rustc", "cc", "make", "curl", "git", "sqlite3", "rustup"):
                stub = tools / name
                stub.write_text(f"#!/bin/sh\necho '{name} 1.97.1'\n")
                stub.chmod(0o755)
            result = self.run_setup(
                "runtime", "--check", home=home, platform="", distro="",
                extra_env={"OSTADIX_SETUP_ARCH": ""},
            )
            output = self.combined_output(result)
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(str(tools / "cargo"), output)
            self.assertNotIn("Racket backend", output)
            self.assertNotIn("Rust WASI target", output)
            for version in ("1.75.0", "1.93.0", "broken", "1.93.1.2"):
                with self.subTest(version=version):
                    (tools / "cargo").write_text(f"#!/bin/sh\necho 'cargo {version}'\n")
                    result = self.run_setup("runtime", "--check", home=home, platform="", distro="",
                                            extra_env={"OSTADIX_SETUP_ARCH": ""})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("cargo is missing, broken or older", result.stderr)

    def test_architecture_override_cannot_redirect_package_installation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_setup(
                "--check", home=Path(directory), platform="", distro="",
                extra_env={"OSTADIX_SETUP_ARCH": "riscv64"},
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("test-only and require --dry-run", result.stderr)

    def test_debian_composed_native_kernel_guest_plan(self) -> None:
        # The plan must not depend on where this host's own Node.js comes from.
        with tempfile.TemporaryDirectory() as temp_dir, tempfile.TemporaryDirectory() as tools:
            result = self.run_setup(
                "--with-ocore",
                "--with-linux-kernel-tools",
                "--with-guest-tools",
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
                extra_env=self.apt_cache_reporting(Path(tools), "18.19.1+dfsg-6ubuntu5"),
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        self.assertEqual(
            self.dry_run_packages(output, "apt-get install"),
            [
                "build-essential",
                "gcc",
                "g++",
                "make",
                "python3",
                "python3-pip",
                "python3-venv",
                "curl",
                "git",
                "pkg-config",
                "libssl-dev",
                "sqlite3",
                "ca-certificates",
                "perl",
                "file",
                "clang",
                "lld",
                "llvm",
                "binutils",
                "qemu-system-x86",
                "qemu-system-arm",
                "cmake",
                "nodejs", "ruby", "racket", "ghc", "ocaml", "sbcl", "mono-devel", "octave", "wabt", "default-jdk-headless", "python3-matplotlib",
                "qemu-efi-aarch64",
                "qemu-utils",
                "gzip",
                "xz-utils",
                "zstd",
                "xorriso",
                "cpio",
                "squashfs-tools",
                "openssl",
                "bc",
                "bison",
                "flex",
                "libelf-dev",
                "dwarves",
                "rsync",
                "kmod",
                "libncurses-dev",
                # A distribution Node.js does not bring npm with it.
                "npm",
            ],
        )
        self.assertNotIn("NodeSource selected", output)
        self.assertIn("[DRY] /usr/bin/node --version", output)
        self.assertIn("[DRY] env PATH=/usr/bin:/bin /usr/bin/npm --version", output)
        self.assertIn("ocore=true", output)
        self.assertIn("linux_kernel_tools=true", output)
        self.assertIn("guest_tools=true", output)
        self.assertNotIn("multipass", output.lower())

    def test_debian_nodesource_nodejs_brings_its_own_npm(self) -> None:
        # NodeSource packages bundle npm and conflict with the distribution's.
        with tempfile.TemporaryDirectory() as temp_dir, tempfile.TemporaryDirectory() as tools:
            result = self.run_setup(
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
                extra_env=self.apt_cache_reporting(Path(tools), "22.21.0-1nodesource1"),
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        packages = self.dry_run_packages(output, "apt-get install")
        self.assertIn("nodejs", packages)
        self.assertNotIn("npm", packages)
        self.assertIn("NodeSource selected: using its bundled npm.", output)
        self.assertIn("[DRY] /usr/bin/node --version", output)
        self.assertIn("[DRY] env PATH=/usr/bin:/bin /usr/bin/npm --version", output)

    def test_debian_plan_without_hosted_runtimes_never_asks_about_nodejs(self) -> None:
        # The stub refuses every other query, so reaching it at all would fail.
        with tempfile.TemporaryDirectory() as temp_dir, tempfile.TemporaryDirectory() as tools:
            result = self.run_setup(
                "--minimal",
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
                extra_env=self.apt_cache_reporting(Path(tools), "22.21.0-1nodesource1"),
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        packages = self.dry_run_packages(output, "apt-get install")
        self.assertNotIn("nodejs", packages)
        self.assertNotIn("npm", packages)
        self.assertNotIn("NodeSource", output)
        self.assertNotIn("npm --version", output)

    def test_fedora_guest_tools_dry_run_requires_manual_install(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--with-guest-tools",
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
                platform="linux",
                distro="fedora",
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 2, output)
        self.assertIn(
            "automatic --with-guest-tools installation is validated only for "
            "macOS/Homebrew and Debian-family Linux hosts",
            output,
        )
        self.assertIn("then use --with-guest-tools --check", output)
        self.assertNotIn("dnf install", output)

    def test_windows_ubuntu_vm_plan_remains_independent_of_guest_lab(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--with-ubuntu-vm",
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
                platform="windows",
                distro="unknown",
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        self.assertIn("winget install --id Canonical.Multipass", output)
        self.assertNotIn("SoftwareFreedomConservancy.QEMU", output)
        self.assertIn("guest_tools=false", output)
        self.assertIn("ubuntu_vm=true", output)

    def test_dry_run_does_not_create_env_hook_or_guest_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            env_file = home / "nested" / "ostadix-env.sh"
            shell_rc = home / "custom-shell.rc"
            guests_dir = home / "guest-media"
            result = self.run_setup(
                "--with-guest-tools",
                "--persist-env",
                "--dry-run",
                "--deps-only",
                "--env-file",
                str(env_file),
                home=home,
                extra_env={
                    "OSTADIX_SHELL_RC": str(shell_rc),
                    "OSTADIX_GUESTS_DIR": str(guests_dir),
                },
            )
            output = self.combined_output(result)
            self.assertEqual(result.returncode, 0, output)
            self.assertIn(f"[DRY] write managed environment file: {env_file}", output)
            self.assertIn(f"[DRY] append managed environment hook to {shell_rc}", output)
            self.assertIn(f"[DRY] mkdir -p {guests_dir}", output)
            self.assertFalse(env_file.exists())
            self.assertFalse(shell_rc.exists())
            self.assertFalse(guests_dir.exists())
            self.assertEqual(list(home.iterdir()), [])

    def test_read_only_modes_do_not_write_python_import_caches(self) -> None:
        # Force an empty bytecode-cache destination on every host, including
        # hosts whose Python normally writes beside already-cached sources.
        for option in ("--dry-run", "--check"):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                home = root / "home"
                home.mkdir()
                tools = root / "tools"
                tools.mkdir()
                (tools / "python3").symlink_to(sys.executable)
                # The check must not depend on Rust being installed in a system
                # directory or the isolated HOME. Reject any build dispatch.
                for name in ("rustc", "cargo"):
                    tool = tools / name
                    tool.write_text(
                        '#!/bin/sh\n[ "$#" -eq 1 ] && [ "$1" = --version ] || exit 99\n'
                        f"printf '%s\\n' '{name} 1.97.1 (test fixture)'\n"
                    )
                    tool.chmod(0o755)
                cache = home / "python-cache"
                environment = {"PYTHONPYCACHEPREFIX": str(cache),
                               "PATH": f"{tools}:{SYSTEM_PATH}"}
                if option == "--check":
                    # OS simulation is intentionally allowed only in dry-run.
                    environment.update(OSTADIX_SETUP_PLATFORM="", OSTADIX_SETUP_DISTRO="", OSTADIX_SETUP_ARCH="")
                result = self.run_setup("--minimal", "--no-env", option, home=home,
                                        extra_env=environment)
                self.assertEqual(result.returncode, 0, self.combined_output(result))
                self.assertFalse(cache.exists(), self.combined_output(result))
                self.assertEqual(list(home.iterdir()), [])

    def test_dry_run_makes_gemini_registration_device_conditional(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--minimal", "--yes", "--dry-run", "--no-env",
                home=Path(temp_dir),
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        self.assertIn("/.gemini exists, register ostadix", output)

    def test_guest_plan_states_explicit_nonclaim(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--with-guest-tools",
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        self.assertIn(
            "Pinned Alpine/FreeBSD/9front/Guix/Redox media is fetched only by an explicit lab command.",
            output,
        )
        self.assertIn("Supply any additional foreign media explicitly.", output)
        self.assertIn(
            "No foreign OS image is downloaded or booted by setup.sh.",
            output,
        )
        self.assertIn(
            "These host-side boots do not establish foreign-kernel support in O-core.",
            output,
        )

    def test_help_lists_profile_and_safety_options(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup("--help", home=Path(temp_dir))

        self.assertEqual(result.returncode, 0, self.combined_output(result))
        for option in (
            "--minimal",
            "--full",
            "--with-nix",
            "--no-nix",
            "--repair-nix-profiles",
            "--with-ocore",
            "--with-ocore-media",
            "--with-hosted-runtimes",
            "--with-linux-kernel-tools",
            "--with-guest-tools",
            "--with-ubuntu-vm",
            "--verify-ocore",
            "--check",
            "--deps-only",
            "--env-file PATH",
            "--no-env",
            "--persist-env",
            "--dry-run",
        ):
            with self.subTest(option=option):
                self.assertIn(option, result.stdout)

    def test_install_matches_the_existing_setup_commands(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer test ") as temp_dir:
            home = Path(temp_dir)
            options = ["--dry-run", "--env-file", str(home / "shell config")]
            for new, old, status in (
                ([], [], 0),
                (["minimal"], ["--minimal"], 0),
                (["runtime", "--verify"], ["--runtime-only", "--verify"], 0),
                (["full", "--no-nix"], ["--full", "--no-nix"], 0),
                (["--no-wrappers", "-m"], ["--no-wrappers", "-m"], 0),
                (["runtime", "--full"], ["--runtime-only", "--full"], 2),
                (["--unknown"], ["--unknown"], 2),
            ):
                with self.subTest(arguments=new):
                    alias = self.run_setup(*new, *options, home=home, entrypoint=PROJECT_ROOT / "install")
                    legacy = self.run_setup(*old, *options, home=home)
                    self.assertEqual(alias.returncode, status, self.combined_output(alias))
                    self.assertEqual((alias.returncode, alias.stdout, alias.stderr),
                                     (legacy.returncode, legacy.stdout, legacy.stderr))

    def install_dry_run(self, *arguments: str, home: Path, entrypoint: Path | None = None,
                        extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return self.run_setup(*arguments, "--dry-run", "--env-file", str(home / "env.sh"),
                              home=home, entrypoint=entrypoint or PROJECT_ROOT / "install",
                              extra_env=extra_env)

    def test_install_help_documents_the_short_forms_and_every_legacy_flag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer help ") as temp_dir:
            home = Path(temp_dir)
            outputs = {name: self.run_setup(*arguments, home=home, entrypoint=entry)
                       for name, (arguments, entry) in {
                           "install --help": (("--help",), PROJECT_ROOT / "install"),
                           "install -h": (("-h",), PROJECT_ROOT / "install"),
                           "install help": (("help",), PROJECT_ROOT / "install"),
                           "setup --help": (("--help",), SETUP),
                           "setup help": (("help",), SETUP),
                       }.items()}
            reference = outputs["setup --help"]
            self.assertEqual(reference.returncode, 0)
            for name, result in outputs.items():
                with self.subTest(command=name):
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (0, reference.stdout, ""))
            for text in ("./install [minimal|runtime|full]", "./setup.sh [OPTIONS]", "make install",
                         "./install --dry-run", "--prefix DIR", "--user", "--no-wrappers",
                         "--no-local-bins", "--runtime-only", "--minimal", "--full"):
                with self.subTest(text=text):
                    self.assertIn(text, reference.stdout)

    def test_every_documented_legacy_setup_form_still_plans_the_same_through_install(self) -> None:
        legacy = (
            ["--minimal"], ["-m"], ["--runtime-only", "--verify"], ["--full", "--no-nix"], ["-f", "-y"],
            ["--with-ocore", "--verify-ocore"], ["--with-ocore-media", "--deps-only"],
            ["--full", "--with-hosted-runtimes"], ["--full", "--repair-nix-profiles"],
            ["--with-linux-kernel-tools", "--deps-only"],
            ["--with-guest-tools", "--with-ubuntu-vm", "--deps-only"],
            ["--no-local-bins", "--minimal"], ["--no-wrappers", "--minimal"], ["--no-mcp", "--minimal"],
            ["--persist-env", "--minimal"], ["--no-env", "--minimal"], ["--minimal", "--no-system-packages"],
        )
        with tempfile.TemporaryDirectory(prefix="installer legacy ") as temp_dir:
            home = Path(temp_dir)
            for arguments in legacy:
                with self.subTest(arguments=arguments):
                    direct = self.run_setup(*arguments, "--dry-run", "--env-file", str(home / "env.sh"), home=home)
                    short = self.install_dry_run(*arguments, home=home)
                    self.assertEqual(direct.returncode, 0, self.combined_output(direct))
                    self.assertEqual((short.returncode, short.stdout, short.stderr),
                                     (direct.returncode, direct.stdout, direct.stderr))
                    self.assertNotIn("prefix=", short.stdout)

    def test_install_user_is_the_explicit_default_location(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer user ") as temp_dir:
            home = Path(temp_dir)
            default = self.install_dry_run("minimal", home=home)
            explicit = self.install_dry_run("minimal", "--user", home=home)
            self.assertEqual(default.returncode, 0, self.combined_output(default))
            self.assertEqual((explicit.returncode, explicit.stdout, explicit.stderr),
                             (default.returncode, default.stdout, default.stderr))

    def test_install_prefix_redirects_commands_environment_and_servers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer prefix ") as temp_dir:
            home = Path(temp_dir) / "home dir"
            home.mkdir()
            prefix = Path(temp_dir) / "pre fix"
            for arguments in (["--prefix", str(prefix)], [f"--prefix={prefix}"], [f"--prefix={prefix}/"]):
                with self.subTest(arguments=arguments):
                    result = self.install_dry_run("minimal", *arguments, home=home)
                    legacy = self.install_dry_run("--minimal", *arguments, home=home, entrypoint=SETUP)
                    self.assertEqual(result.returncode, 0, self.combined_output(result))
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (legacy.returncode, legacy.stdout, legacy.stderr))
                    out = result.stdout
                    self.assertIn(f">>> Installing native commands in {prefix}/bin...", out)
                    self.assertIn(f"[DRY] replace {prefix}/bin/O from ", out)
                    self.assertIn(f"[DRY] replace {prefix}/bin/o-cli from ", out)
                    self.assertNotIn(f"replace {home}/.local/bin/", out)
                    self.assertIn(f"using {prefix}/bin/ostadix-mcp", out)
                    self.assertIn(f"_ostadix_prepend_path {str(prefix / 'bin').replace(' ', chr(92) + ' ')}", out)
                    self.assertIn(f"prefix={prefix}", out)
            self.assertFalse(prefix.exists(), "dry-run must not create the prefix")
            self.assertEqual(sorted(path.name for path in home.iterdir()), [])

    def test_install_prefix_is_resolved_from_the_invoking_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer relative ") as temp_dir:
            home = Path(temp_dir).resolve()
            result = self.install_dry_run("runtime", "--prefix", "relative/tree", home=home)
            self.assertEqual(result.returncode, 0, self.combined_output(result))
            self.assertIn(f"[DRY] replace {home}/relative/tree/bin/O from ", result.stdout)
            self.assertIn(f"[DRY] replace {home}/relative/tree/bin/o from ", result.stdout)
            self.assertNotIn(str(PROJECT_ROOT / "relative"), result.stdout)

    def test_install_rejects_unusable_prefix_choices_before_planning(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer reject ") as temp_dir:
            home = Path(temp_dir)
            (home / "file").write_text("x")
            (home / "binfile").mkdir()
            (home / "binfile" / "bin").write_text("x")
            cases = (
                (["--prefix"], "--prefix requires a directory"),
                (["--prefix", "--dry-run"], "--prefix requires a directory"),
                ([ "--prefix", ""], "--prefix requires a directory"),
                (["--prefix="], "--prefix requires a directory"),
                (["--user", "--prefix", str(home / "p")], "--user and --prefix are mutually exclusive"),
                (["--prefix", str(home / "p"), "--no-local-bins"], "cannot be combined with --no-local-bins"),
                (["--prefix", str(home / "p"), "--no-wrappers"], "cannot be combined with --no-local-bins"),
                (["--prefix", str(home / "file")], "--prefix is not a directory"),
                (["--prefix", str(home / "binfile")], "--prefix bin path is not a directory"),
            )
            for arguments, message in cases:
                with self.subTest(arguments=arguments):
                    result = self.install_dry_run("minimal", *arguments, home=home)
                    self.assertEqual(result.returncode, 2, self.combined_output(result))
                    self.assertIn(message, result.stderr)
                    self.assertNotIn("=== O-lang cross-platform setup ===", result.stdout)
                    self.assertFalse((home / "p").exists())

    def test_install_expands_a_leading_tilde_in_prefix_and_env_file_values(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer tilde ") as temp_dir:
            root = Path(temp_dir).resolve()
            home = root / "home dir"
            elsewhere = root / "elsewhere"
            home.mkdir()
            elsewhere.mkdir()

            def plan(*arguments: str) -> subprocess.CompletedProcess[str]:
                return self.run_setup("minimal", "--dry-run", *arguments, home=home,
                                      entrypoint=PROJECT_ROOT / "install", cwd=elsewhere)

            for argument, expected in (
                ("--prefix=~/zz", home / "zz"),
                ("--prefix=~/zz/", home / "zz"),
                ("--prefix=~", home),
                ("--prefix=~/", home),
                ("--prefix=./~literal", f"{elsewhere}/./~literal"),
                ("--prefix=rel/tree", elsewhere / "rel/tree"),
                (f"--prefix={root}/abs", root / "abs"),
            ):
                with self.subTest(argument=argument):
                    result = plan(argument, "--env-file", str(root / "env.sh"))
                    self.assertEqual(result.returncode, 0, self.combined_output(result))
                    self.assertIn(f">>> Installing native commands in {expected}/bin...", result.stdout)
                    self.assertNotIn(f"{elsewhere}/~/", result.stdout)
            spaced = plan("--prefix", "~/zz")
            self.assertEqual(spaced.returncode, 0, self.combined_output(spaced))
            self.assertIn(f"{home}/zz/bin", spaced.stdout)
            for argument, expected in (
                ("--env-file=~/e.sh", home / "e.sh"),
                ("--env-file=relenv.sh", "relenv.sh"),
                ("--env-file=sub/relenv.sh", "sub/relenv.sh"),
                (f"--env-file={root}/abs-env.sh", root / "abs-env.sh"),
            ):
                with self.subTest(argument=argument):
                    result = plan(argument)
                    self.assertEqual(result.returncode, 0, self.combined_output(result))
                    self.assertIn(f"[DRY] write managed environment file: {expected}\n", result.stdout)
            from_home = self.run_setup("minimal", "--dry-run", "--env-file", "relenv.sh", home=home,
                                       entrypoint=PROJECT_ROOT / "install")
            self.assertEqual(plan("--env-file", "relenv.sh").stdout, from_home.stdout)
            # A relative --env-file keeps its historical meaning: the value is kept
            # as written and, because setup runs from the repository root, resolves there.
            source = SETUP.read_text(encoding="utf-8")
            self.assertIn('absolute_user_path --env-file "$ENV_FILE")', source)
            self.assertNotIn('absolute_user_path --env-file "$ENV_FILE" invocation', source)
            separate = plan("--env-file", "~/split.sh")
            self.assertIn(f"managed environment file: {home}/split.sh\n", separate.stdout)
            self.assertEqual(sorted(path.name for path in home.iterdir()), [])
            self.assertEqual(sorted(path.name for path in elsewhere.iterdir()), [])

    def test_install_refuses_another_users_tilde_before_planning(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer tilde user ") as temp_dir:
            home = Path(temp_dir)
            for arguments in (["--prefix=~root/x"], ["--prefix", "~someone"], ["--env-file=~root/env.sh"],
                              ["--env-file", "~someone/env.sh"]):
                with self.subTest(arguments=arguments):
                    result = self.run_setup("minimal", "--dry-run", *arguments, home=home,
                                            entrypoint=PROJECT_ROOT / "install")
                    self.assertEqual(result.returncode, 2, self.combined_output(result))
                    self.assertIn("does not expand ~", result.stderr)
                    self.assertNotIn("=== O-lang cross-platform setup ===", result.stdout)

    def test_install_names_the_profiles_for_a_mistyped_profile_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer typo ") as temp_dir:
            home = Path(temp_dir)
            typo = self.install_dry_run("minmal", home=home)
            self.assertEqual(typo.returncode, 2)
            self.assertIn("Unknown option: minmal", typo.stderr)
            self.assertIn("Profiles are minimal, runtime and full", typo.stderr)
            flag = self.install_dry_run("--unknown", home=home)
            self.assertEqual(flag.returncode, 2)
            self.assertIn("Unknown option: --unknown", flag.stderr)
            self.assertNotIn("Profiles are", flag.stderr)

    def test_install_launcher_follows_symlinks_and_fails_closed_without_bash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer launcher ") as temp_dir:
            home = Path(temp_dir).resolve()
            link = home / "bin" / "ostadix-install"
            link.parent.mkdir()
            link.symlink_to(PROJECT_ROOT / "install")
            nested = home / "bin" / "second"
            nested.symlink_to("ostadix-install")
            direct = self.install_dry_run("minimal", home=home)
            self.assertEqual(direct.returncode, 0, self.combined_output(direct))
            for entry in (link, nested):
                with self.subTest(entry=entry.name):
                    through = self.install_dry_run("minimal", home=home, entrypoint=entry)
                    self.assertEqual((through.returncode, through.stdout, through.stderr),
                                     (0, direct.stdout, direct.stderr))
            tools = home / "tools"
            tools.mkdir()
            for name in ("dirname",):
                (tools / name).symlink_to(shutil.which(name, path=SYSTEM_PATH))
            result = subprocess.run(["/bin/sh", str(PROJECT_ROOT / "install"), "--help"],
                                    env={"PATH": str(tools), "HOME": str(home)}, cwd=home, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30)
            self.assertEqual(result.returncode, 2)
            self.assertIn("bash is required", result.stderr)
            self.assertEqual(result.stdout, "")

    def make_runner(self, home: Path, extra_env: dict[str, str] | None = None):
        make = shutil.which("make", path=SYSTEM_PATH)
        if make is None:
            self.skipTest("make is not installed")
        env = {"HOME": str(home), "PATH": SYSTEM_PATH, "LANG": "C", "LC_ALL": "C",
               "OSTADIX_SETUP_TEST_OVERRIDES": "1", "OSTADIX_SETUP_PLATFORM": "linux",
               "OSTADIX_SETUP_DISTRO": "debian", "TMPDIR": str(home), **(extra_env or {})}

        def run_make(*arguments: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run([make, "-s", "-C", str(PROJECT_ROOT), *arguments], env=env, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=60)

        return run_make, env

    def test_make_targets_forward_to_the_installer_unchanged(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer-make-") as temp_dir:
            home = Path(temp_dir).resolve()
            run_make, env = self.make_runner(home)
            bare = run_make()
            helped = run_make("help")
            direct_help = self.run_setup("--help", home=home, entrypoint=PROJECT_ROOT / "install")
            self.assertEqual((bare.returncode, bare.stdout), (0, direct_help.stdout))
            self.assertEqual((helped.returncode, helped.stdout), (0, direct_help.stdout))
            prefix = home / "make prefix"
            env_file = home / "make-env.sh"
            made = run_make("dry-run", "PROFILE=minimal", f"PREFIX={prefix}", f"ARGS=--env-file {env_file}")
            direct = subprocess.run(
                [str(PROJECT_ROOT / "install"), "minimal", "--prefix", str(prefix), "--env-file", str(env_file), "--dry-run"],
                env=env, cwd=PROJECT_ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=60)
            self.assertEqual(direct.returncode, 0, self.combined_output(direct))
            self.assertEqual((made.returncode, made.stdout), (0, direct.stdout))
            self.assertIn(f"{prefix}/bin/O from ", made.stdout)
            failed = run_make("install", "PROFILE=minmal", "ARGS=--dry-run")
            self.assertEqual(failed.returncode, 2)
            self.assertIn("Unknown option: minmal", failed.stderr)
            planned = run_make("-n", "install", "PROFILE=runtime", "PREFIX=a b", "ARGS=-y --verify")
            self.assertEqual(planned.stdout.strip(), "./install 'runtime' --prefix='a b' '-y' '--verify'")

    def test_make_reads_profile_prefix_and_args_only_from_the_command_line(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer make env ") as temp_dir:
            home = Path(temp_dir).resolve()
            run_make, env = self.make_runner(home, {"PREFIX": str(home / "env prefix"), "PROFILE": "full",
                                                    "ARGS": "--runtime-only --verify"})
            plain = {key: value for key, value in env.items() if key not in {"PREFIX", "PROFILE", "ARGS"}}
            direct = subprocess.run([str(PROJECT_ROOT / "install"), "--dry-run"], env=plain, cwd=PROJECT_ROOT,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=60)
            self.assertEqual(direct.returncode, 0, self.combined_output(direct))
            made = run_make("dry-run")
            self.assertEqual((made.returncode, made.stdout), (0, direct.stdout))
            self.assertNotIn("env prefix", made.stdout)
            self.assertNotIn("prefix=", made.stdout)
            self.assertEqual(run_make("-n", "install").stdout.strip(), "./install")
            # A command-line value still wins over an exported one.
            override = run_make("-n", "install", "PREFIX=/command/line")
            self.assertEqual(override.stdout.split(), ["./install", "--prefix='/command/line'"])

    def test_make_variable_text_is_never_evaluated_by_make_or_the_shell(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer-inject-") as temp_dir:
            home = Path(temp_dir).resolve()
            canary = home / "canary"
            run_make, _ = self.make_runner(home)
            root_entries = sorted(os.listdir(PROJECT_ROOT))
            payloads = (
                f'x"; touch {canary}; "',
                f"x'; touch {canary}; '",
                f"$(touch {canary})",
                f"$(shell touch {canary})",
                f"`touch {canary}`",
                f";touch {canary}",
                f"x && touch {canary}",
                "$(info BOOM)",
                f"$(shell touch {canary})$(info BOOM)",
            )
            for payload in payloads:
                for variable in ("PREFIX", "PROFILE", "ARGS"):
                    with self.subTest(variable=variable, payload=payload):
                        # ARGS payloads go only to the read-only targets; the others
                        # run the install target as a dry run.
                        for target in (("dry-run", "check") if variable == "ARGS" else ("dry-run", "install", "check")):
                            ran = run_make(target, f"{variable}={payload}", *(["ARGS=--dry-run"] if target == "install" else []))
                            self.assertNotIn("BOOM", ran.stdout.splitlines() + ran.stderr.splitlines())
                        self.assertFalse(canary.exists(), "make evaluated variable text")
                        self.assertEqual(sorted(os.listdir(PROJECT_ROOT)), root_entries)
                        planned = run_make("-n", "dry-run", f"{variable}={payload}")
                        self.assertEqual(planned.returncode, 0, self.combined_output(planned))
                        # Every character of the value is inside single-quoted words.
                        words = shlex.split(planned.stdout.strip())
                        self.assertEqual(words[:2], ["./install", "--dry-run"])
                        rebuilt = " ".join(words[2:])
                        if variable == "ARGS":
                            self.assertEqual(rebuilt, " ".join(payload.split()))
                        elif variable == "PROFILE":
                            self.assertEqual(words[2:], [payload])
                        else:
                            self.assertEqual(words[2:], [f"--prefix={payload}"])

    def test_make_refuses_a_line_break_in_a_variable_even_when_errors_are_ignored(self) -> None:
        # make runs each recipe line as its own command, so text after a line
        # break in a value would run as a command once -i lets the first fail.
        with tempfile.TemporaryDirectory(prefix="installer-newline-") as temp_dir:
            home = Path(temp_dir).resolve()
            canary = home / "canary"
            run_make, _ = self.make_runner(home)
            for variable in ("PREFIX", "PROFILE", "ARGS"):
                for flags in ((), ("-i",), ("-k", "-i")):
                    for target in ("dry-run", "install", "check", "help"):
                        with self.subTest(variable=variable, flags=flags, target=target):
                            ran = run_make(*flags, target, f"{variable}=x\ntouch {canary} #")
                            self.assertEqual(ran.returncode, 2, self.combined_output(ran))
                            self.assertIn("cannot contain a line break", ran.stderr)
                            self.assertEqual(ran.stdout, "")
                            self.assertFalse(canary.exists(), "make ran text after a line break")

    def test_make_dry_run_and_check_keep_their_mode_when_the_arguments_end_in_a_value_option(self) -> None:
        # An option that takes a value, left dangling at the end of the caller's
        # words, must not take --dry-run or --check as its value. If it did, the
        # run would be a real install; here the test-only platform override
        # would stop that run with its own message, so the two are told apart.
        with tempfile.TemporaryDirectory(prefix="installer-mode-") as temp_dir:
            home = Path(temp_dir).resolve()
            run_make, env = self.make_runner(home)
            for target, flag in (("dry-run", "--dry-run"), ("check", "--check")):
                for variable in ("ARGS", "PROFILE"):
                    for dangling, message in (("--env-file", "--env-file requires a path"),
                                              ("--prefix", "--prefix requires a directory")):
                        with self.subTest(target=target, variable=variable, dangling=dangling):
                            planned = run_make("-n", target, f"{variable}={dangling}")
                            self.assertEqual(shlex.split(planned.stdout.strip()), ["./install", flag, dangling])
                            ran = run_make(target, f"{variable}={dangling}")
                            self.assertEqual(ran.returncode, 2, self.combined_output(ran))
                            self.assertIn(message, ran.stderr)
                            self.assertNotIn("are test-only and require --dry-run", ran.stderr)
                            self.assertEqual(sorted(path.name for path in home.iterdir()), [])
            # The same refusal without make: a flag is never taken as the path.
            for arguments in (["minimal", "--env-file", "--dry-run"], ["--env-file", "--check"],
                              ["--dry-run", "--env-file"]):
                with self.subTest(arguments=arguments):
                    direct = subprocess.run([str(PROJECT_ROOT / "install"), *arguments], env=env, cwd=PROJECT_ROOT,
                                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            check=False, timeout=60)
                    self.assertEqual(direct.returncode, 2, self.combined_output(direct))
                    self.assertIn("--env-file requires a path", direct.stderr)
                    self.assertNotIn("are test-only and require --dry-run", direct.stderr)
            # A name that really starts with a dash is still reachable, as the
            # refusal says: relative after =, written with ./, or absolute.
            for spelling, shown in (("--env-file=-env.sh", "./-env.sh"), ("--env-file=./-env.sh", "./-env.sh"),
                                    (f"--env-file={home}/-env.sh", f"{home}/-env.sh")):
                with self.subTest(spelling=spelling):
                    dashed = subprocess.run([str(PROJECT_ROOT / "install"), "minimal", spelling, "--dry-run"],
                                            env=env, cwd=PROJECT_ROOT, text=True, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, check=False, timeout=60)
                    self.assertEqual(dashed.returncode, 0, self.combined_output(dashed))
                    self.assertIn(f"[DRY] write managed environment file: {shown}\n", dashed.stdout)
                    self.assertFalse((PROJECT_ROOT / "-env.sh").exists())
            self.assertEqual(sorted(path.name for path in home.iterdir()), [])

    def test_make_keeps_its_own_variables_and_passes_an_environment_prefix_on(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer-own-") as temp_dir:
            home = Path(temp_dir).resolve()
            canary = home / "canary"
            run_make, _ = self.make_runner(home)
            # The names the Makefile defines for itself cannot be replaced from
            # the command line, so neither the arguments nor the line-break
            # check can be switched off that way.
            for override in ("INSTALL_ARGS=--version", f"PROFILE_TEXT=$(shell touch {canary})", "ARGS_TEXT=full",
                             "PREFIX_TEXT=/elsewhere", "PREFIX_GIVEN=yes", "cli_only=full"):
                with self.subTest(override=override):
                    planned = run_make("-n", "dry-run", override)
                    self.assertEqual((planned.returncode, planned.stdout.split()), (0, ["./install", "--dry-run"]))
                    self.assertFalse(canary.exists(), "make evaluated a replacement for one of its own variables")
            # A replacement cannot stand in for a real input either.
            for given, override, expected in (("PREFIX=/given", "PREFIX_TEXT=/elsewhere", "--prefix='/given'"),
                                              ("PROFILE=minimal", "PROFILE_TEXT=full", "'minimal'"),
                                              ("ARGS=-y", "ARGS_TEXT=--verify", "'-y'")):
                with self.subTest(given=given, override=override):
                    planned = run_make("-n", "dry-run", given, override)
                    self.assertEqual((planned.returncode, planned.stdout.split()),
                                     (0, ["./install", "--dry-run", expected]))
            refused = run_make("-i", "dry-run", "line_break=ZZ", f"PROFILE=x\ntouch {canary} #")
            self.assertEqual(refused.returncode, 2, self.combined_output(refused))
            self.assertIn("cannot contain a line break", refused.stderr)
            self.assertFalse(canary.exists())
            # A stand-in installer shows what make hands on. An exported PREFIX
            # arrives unchanged and unexpanded, as Termux needs; a PREFIX given
            # on the command line is an argument and is kept out of the environment.
            wrapper = home / "wrapper"
            wrapper.mkdir()
            shutil.copy2(PROJECT_ROOT / "Makefile", wrapper / "Makefile")
            stub = wrapper / "install"
            stub.write_text('#!/bin/sh\nprintf \'%s\\n\' "PREFIX=${PREFIX-unset}" "PROFILE=${PROFILE-unset}" '
                            '"ARGS=${ARGS-unset}" "MAKEFLAGS=${MAKEFLAGS-unset}" "$@"\n', encoding="utf-8")
            stub.chmod(0o755)
            make = shutil.which("make", path=SYSTEM_PATH)
            exported = f"/callers own/usr $HOME $(shell touch {canary})"

            def through_make(*arguments: str) -> list[str]:
                ran = subprocess.run([make, "-s", "-C", str(wrapper), *arguments], text=True, check=False, timeout=60,
                                     env={"HOME": str(home), "PATH": SYSTEM_PATH, "PREFIX": exported,
                                          "PROFILE": "callers profile", "ARGS": "callers args"},
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(ran.returncode, 0, self.combined_output(ran))
                lines = ran.stdout.splitlines()
                # No command-line variable is handed down to a make below this one.
                self.assertTrue(lines[3].startswith("MAKEFLAGS="), lines)
                for name in ("PREFIX", "PROFILE", "ARGS"):
                    self.assertNotIn(f"{name}=", lines[3][len("MAKEFLAGS="):])
                return lines[:3] + lines[4:]

            kept = [f"PREFIX={exported}", "PROFILE=callers profile", "ARGS=callers args"]
            for target, flag in (("install", []), ("dry-run", ["--dry-run"]), ("check", ["--check"])):
                with self.subTest(target=target):
                    self.assertEqual(through_make(target), [*kept, *flag])
                    self.assertEqual(through_make(target, "PREFIX=/command line"),
                                     ["PREFIX=unset", *kept[1:], *flag, "--prefix=/command line"])
                    self.assertEqual(through_make(target, "PROFILE=minimal", "ARGS=-y --verify"),
                                     [kept[0], "PROFILE=unset", "ARGS=unset", *flag, "minimal", "-y", "--verify"])
            self.assertFalse(canary.exists(), "make expanded an environment value")

    def test_install_refuses_a_prefix_made_only_of_whitespace(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer-blank-") as temp_dir:
            home = Path(temp_dir).resolve()
            for arguments in (["--prefix= "], ["--prefix", "  "], ["--prefix=\t"]):
                with self.subTest(arguments=arguments):
                    result = self.run_setup("minimal", *arguments, "--dry-run", home=home,
                                            entrypoint=PROJECT_ROOT / "install")
                    self.assertEqual(result.returncode, 2, self.combined_output(result))
                    self.assertIn("--prefix requires a directory", result.stderr)
            self.assertEqual(sorted(path.name for path in home.iterdir()), [])

    def test_make_passes_an_empty_prefix_on_so_the_installer_refuses_it(self) -> None:
        # PREFIX="$DEST" with DEST unset must not become a default install.
        with tempfile.TemporaryDirectory(prefix="installer-empty-") as temp_dir:
            home = Path(temp_dir).resolve()
            run_make, _ = self.make_runner(home)
            for target in ("dry-run", "install", "check"):
                with self.subTest(target=target):
                    ran = run_make(target, "PREFIX=")
                    self.assertEqual(ran.returncode, 2, self.combined_output(ran))
                    self.assertIn("--prefix requires a directory", ran.stderr)
            self.assertEqual(run_make("-n", "install", "PREFIX=").stdout.split(), ["./install", "--prefix=''"])
            self.assertEqual(sorted(path.name for path in home.iterdir()), [])

    def test_install_rejects_an_unwritable_prefix_before_any_build(self) -> None:
        with tempfile.TemporaryDirectory(prefix="installer writable ") as temp_dir:
            home = Path(temp_dir)
            (home / "file").write_text("x")
            cases = [(["--prefix", str(home / "file" / "sub")], "nearest existing path")]
            readonly = home / "readonly"
            readonly.mkdir()
            readonly.chmod(0o500)
            try:
                if not os.access(readonly, os.W_OK):
                    cases.append((["--prefix", str(readonly / "inner" / "deep")], "--prefix cannot be created or written"))
                for arguments, message in cases:
                    with self.subTest(arguments=arguments):
                        for mode in ("--dry-run", "--check"):
                            result = self.run_setup("minimal", mode, *arguments, home=home,
                                                    entrypoint=PROJECT_ROOT / "install")
                            self.assertEqual(result.returncode, 2, self.combined_output(result))
                            self.assertIn("--prefix cannot be created or written", result.stderr)
                            self.assertIn(message, result.stderr)
                            self.assertNotIn("=== O-lang cross-platform setup ===", result.stdout)
                ok = self.run_setup("minimal", "--dry-run", "--prefix", str(home / "new" / "deep"),
                                    home=home, entrypoint=PROJECT_ROOT / "install")
                self.assertEqual(ok.returncode, 0, self.combined_output(ok))
                self.assertFalse((home / "new").exists())
                self.assertIn("--prefix does not move this step", ok.stdout)
                self.assertIn(f"Installing native Rust binaries in {home}/cargo/bin", ok.stdout)
            finally:
                readonly.chmod(0o700)

    def test_prefix_install_stage_lands_commands_in_the_prefix_and_the_cargo_bin_copy(self) -> None:
        source = SETUP.read_text(encoding="utf-8")
        bodies = {name: source.split(f"\n{name}() {{\n", 1)[1].split("\n}\n", 1)[0]
                  for name in ("refresh_cargo_bin_binaries", "install_local_binaries")}
        with tempfile.TemporaryDirectory(prefix="prefix stage ") as temp_dir:
            root = Path(temp_dir).resolve()
            home, prefix, project = root / "home", root / "pre fix", root / "project"
            (project / "scripts").mkdir(parents=True)
            home.mkdir()
            shutil.copy2(PROJECT_ROOT / "scripts/install_native_binaries.py", project / "scripts")
            release = project / "target/release"
            release.mkdir(parents=True)
            for name in ("O", "o-cli", "olangc", "ocorec"):
                tool = release / name
                tool.write_bytes(b"\x7fELF" + name.encode() + b"\n")
                tool.chmod(0o755)
            script = ("set -euo pipefail\n" + "".join(f"{name}() {{\n{body}\n}}\n{name}\n"
                                                      for name, body in bodies.items()))
            environment = {
                "HOME": str(home), "PATH": SYSTEM_PATH, "PROJECT_ROOT": str(project),
                "PYTHONDONTWRITEBYTECODE": "1",
                "CARGO_BIN_DIR": str(home / "cargo-bin"), "LOCAL_BIN_DIR": str(prefix / "bin"),
                "LOCAL_BIN_LABEL": str(prefix / "bin"), "INSTALL_PREFIX": str(prefix), "RUNTIME_ONLY": "true",
                "DRY_RUN": "false", "INSTALL_NOTEBOOK": "false", "BUILD_WORKSPACE_TOOLS": "false",
                "INSTALL_LOCAL_BINS": "true",
            }
            result = subprocess.run([str(BASH), "-c", script], cwd=root, env=environment, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
            self.assertEqual(result.returncode, 0, self.combined_output(result))
            expected = {"O", "o-cli", "olangc", "ocorec", "o", "ostadix", "ostadix-evaluator",
                        "ostadix-install.json"}
            for directory in (prefix / "bin", home / "cargo-bin"):
                self.assert_runtime_install(directory, release, expected)
            self.assertEqual(sorted(path.name for path in home.iterdir()), ["cargo-bin"])
            self.assertIn("--prefix does not move this step", result.stdout)
            self.assertFalse((home / ".local").exists())

    def assert_runtime_install(self, directory: Path, release: Path, expected: set[str]) -> None:
        # The raw evaluator has a dedicated alias on case-insensitive volumes.
        shared = (directory / "o").samefile(directory / "O")
        self.assertEqual({path.name for path in directory.iterdir()}, expected - {"O"} if shared else expected)
        self.assertEqual((directory / "ostadix-evaluator").read_bytes(), (release / "O").read_bytes())
        self.assertEqual((directory / "O").read_bytes(), (release / ("o-cli" if shared else "O")).read_bytes())
        for front_door in ("o", "ostadix"):
            self.assertEqual((directory / front_door).read_bytes(), (release / "o-cli").read_bytes())

    def test_real_prefix_install_writes_the_prefix_and_the_cargo_bin_copy_under_an_isolated_home(self) -> None:
        # Run the real installer, not --dry-run and not extracted functions, in a
        # copy of the installer files. A stub toolchain on PATH stands in for
        # Cargo, Make and the other capability checks, so nothing is compiled and
        # nothing outside the temporary directory is read or written.
        with tempfile.TemporaryDirectory(prefix="real install ") as temp_dir:
            root = Path(temp_dir).resolve()
            tools, log = root / "stub bin", root / "stub.log"
            tools.mkdir()
            (tools / "python3").symlink_to(sys.executable)
            cargo = (
                "#!/bin/sh\n"
                '[ "$1" != --version ] || { echo "cargo 1.97.1"; exit 0; }\n'
                'echo "cargo $*" >> "$STUB_LOG"\n'
                'echo "child PREFIX=${PREFIX-unset}" >> "$STUB_LOG"\n'
                'if [ "$1" = build ]; then\n'
                '  target=""\n'
                '  while [ $# -gt 0 ]; do [ "$1" = --target-dir ] && target=$2; shift; done\n'
                '  mkdir -p "$target/release"\n'
                "  for tool in O o-cli olangc ocorec; do\n"
                "    printf '\\177ELF%s\\n' \"$tool\" > \"$target/release/$tool\"\n"
                '    chmod +x "$target/release/$tool"\n'
                "  done\n"
                "fi\n"
            )
            rustup = '#!/bin/sh\n[ "$1 $2" = "target list" ] && echo wasm32-wasip1\nexit 0\n'
            for name, body in (("cargo", cargo), ("rustup", rustup), ("rustc", "#!/bin/sh\necho rustc 1.97.1\n"),
                               ("make", "#!/bin/sh\nexit 0\n"), ("sqlite3", "#!/bin/sh\nexit 0\n"),
                               ("racket", "#!/bin/sh\nexit 0\n")):
                (tools / name).write_text(body, encoding="utf-8")
                (tools / name).chmod(0o755)
            flags = ["-y", "--no-system-packages", "--no-nix", "--no-env", "--no-mcp", "--no-editor-support",
                     "--no-apps", "--no-jni", "--no-notebook"]
            expected = {"O", "o-cli", "olangc", "ocorec", "o", "ostadix", "ostadix-evaluator",
                        "ostadix-install.json"}
            for label, extra in (("prefix", ["--prefix", None]), ("default", [])):
                with self.subTest(install=label):
                    home, project = root / label / "home", root / label / "project"
                    prefix = root / label / "pre fix"
                    home.mkdir(parents=True)
                    project.mkdir()
                    for name in ("setup.sh", "install", "Cargo.toml", "Cargo.lock"):
                        shutil.copy2(PROJECT_ROOT / name, project / name)
                    shutil.copytree(PROJECT_ROOT / "scripts", project / "scripts")
                    arguments = [str(prefix) if item is None else item for item in extra]
                    # PREFIX is the caller's own exported variable (Termux exports
                    # one). The installer must hand it to its children untouched,
                    # with and without --prefix.
                    environment = {"HOME": str(home), "PATH": f"{tools}:{SYSTEM_PATH}", "STUB_LOG": str(log),
                                   "PREFIX": "/callers own/prefix"}
                    result = subprocess.run([str(project / "install"), "runtime", *arguments, *flags],
                                            cwd=project, env=environment, text=True, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, timeout=120, check=False)
                    self.assertEqual(result.returncode, 0, self.combined_output(result))
                    release = project / "target/release"
                    cargo_bin = home / ".cargo/bin"
                    local_bin = prefix / "bin" if label == "prefix" else home / ".local/bin"
                    for directory in (local_bin, cargo_bin):
                        self.assert_runtime_install(directory, release, expected)
                    if label == "prefix":
                        self.assertIn(f">>> Installing native commands in {prefix}/bin...", result.stdout)
                        self.assertIn("--prefix does not move this step", result.stdout)
                        self.assertEqual(sorted(path.name for path in home.iterdir()), [".cargo"])
                        self.assertFalse((home / ".local").exists())
                    else:
                        self.assertNotIn("--prefix does not move this step", result.stdout)
                        self.assertEqual(sorted(path.name for path in home.iterdir()), [".cargo", ".local"])
                        self.assertFalse(prefix.exists())
            logged = log.read_text(encoding="utf-8").splitlines()
            builds = [line for line in logged if line.startswith("cargo build")]
            self.assertEqual(len(builds), 2, builds)
            seen = {line for line in logged if line.startswith("child PREFIX=")}
            self.assertEqual(seen, {"child PREFIX=/callers own/prefix"})

    def test_macos_ocore_media_profile_is_explicit_and_composable(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--with-ocore-media",
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
                platform="macos",
                distro="unknown",
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        brew_line = next(
            line
            for line in output.splitlines()
            if line.startswith("[DRY]") and "brew install --quiet" in line
        )
        packages = shlex.split(brew_line)
        self.assertIn("x86_64-elf-grub", packages)
        self.assertIn("mtools", packages)
        self.assertIn("xorriso", packages)
        self.assertIn("qemu", packages)
        self.assertIn("ocore=true", output)
        self.assertIn("ocore_media=true", output)

    def test_debian_ocore_media_profile_has_firmware_and_fat_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--with-ocore-media",
                "--dry-run",
                "--deps-only",
                "--no-env",
                home=Path(temp_dir),
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        packages = self.dry_run_packages(output, "apt-get install")
        self.assertIn("grub-efi-amd64-bin", packages)
        self.assertIn("mtools", packages)
        self.assertIn("ovmf", packages)
        self.assertIn("xorriso", packages)

    def test_ocore_media_check_requires_iso_grub_platform_modules(self) -> None:
        setup = SETUP.read_text(encoding="utf-8")

        self.assertIn('${OSTADIX_GRUB_EFI_DIRECTORY:-}', setup)
        self.assertIn('"GRUB x86_64 EFI platform"', setup)
        for module in ("modinfo.sh", "normal.mod", "multiboot2.mod"):
            with self.subTest(module=module):
                self.assertIn(module, setup)
        self.assertIn("GRUB x86_64 EFI/rescue modules, mtools, xorriso, and OVMF", setup)
        self.assertIn("resolve-x86_64-ovmf-code.sh", setup)
        self.assertIn("resolve_ostadix_x86_64_ovmf_code qemu-system-x86_64", setup)

    def test_normal_build_plans_every_public_rust_binary(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            result = self.run_setup(
                "--minimal",
                "--dry-run",
                "--no-env",
                home=home,
            )

            output = self.combined_output(result)
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("cargo build --release --locked", output)
            for binary in (
                "O",
                "o-cli",
                "ostadix",
                "olangc",
                "ocorec",
                "o-link",
                "o-unlink",
                "ogit",
                "o-live-host",
                "o-node",
                "octl",
                "o-registry",
                "o-info",
                "ostadix-device",
                "ocore-kernel-world-record",
            ):
                with self.subTest(binary=binary):
                    self.assertIn(f"--bin {binary}", output)
                    installed = home / "cargo" / "bin" / binary
                    self.assertIn(f"replace {installed}", output)
            native_device = home / ".local" / "bin" / "ostadix-device"
            build_directory = (PROJECT_ROOT / "target" / "release").resolve()
            self.assertIn(
                f"replace {native_device} from {build_directory / 'ostadix-device'}",
                output,
            )
            evaluator_alias = home / "cargo" / "bin" / "ostadix-evaluator"
            self.assertIn(
                f"replace {evaluator_alias} from {build_directory / 'O'}",
                output,
            )
            local_alias = home / ".local" / "bin" / "ostadix-evaluator"
            self.assertIn(
                f"replace {local_alias} from {build_directory / 'O'}",
                output,
            )

    def test_full_build_selects_the_notebook_target_explicitly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_setup("--full", "--dry-run", "--no-env", home=Path(directory))
        self.assertEqual(result.returncode, 0, self.combined_output(result))
        self.assertIn("--features notebook --bin o-notebook", result.stdout)
        self.assertIn("/bin/o-notebook from", result.stdout)

    def test_default_setup_selects_all_root_bins_workspace_and_host_supported_apps(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            tools = home / "fake-tools"
            tools.mkdir()
            cargo = tools / "cargo"
            unexpected_dispatch = home / "cargo-dispatched"
            # A real rustup installation normally lives outside SYSTEM_PATH.
            # Declare this capability explicitly without building any artifacts.
            cargo.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(unexpected_dispatch))}\nexit 99\n")
            cargo.chmod(0o755)
            result = self.run_setup("--dry-run", "--no-env", home=home,
                                    extra_env={"PATH": f"{tools}:{SYSTEM_PATH}"})
            self.assertFalse(unexpected_dispatch.exists(), self.combined_output(result))
        self.assertEqual(result.returncode, 0, self.combined_output(result))
        import tomllib
        manifest = tomllib.loads((PROJECT_ROOT / "Cargo.toml").read_text())
        for target in manifest["bin"]:
            self.assertIn(f"--bin {target['name']}", result.stdout)
        self.assertIn("--package ostadix-shell --bins", result.stdout)
        self.assertIn("--features notebook", result.stdout)
        self.assertIn("default-jdk-headless", result.stdout)
        self.assertIn("[DRY]", result.stdout)
        # Dependency-package planning above is simulated Linux; independent
        # component capability checks deliberately inspect the actual host.
        # Keep the Linux-only USB/configfs app unavailable on other hosts.
        if platform.system() == "Linux":
            self.assertIn("mobile-console/Cargo.toml", result.stdout)
        else:
            self.assertIn("[skip] mobile-console: Linux/Android USB configfs implementation", result.stdout)
        self.assertIn("android-terminal/runtime/Cargo.toml", result.stdout)
        self.assertIn("Android platform jar", result.stdout)

    def test_release_guard_checks_native_front_door_plans_on_both_platforms(self) -> None:
        guard = (PROJECT_ROOT / "scripts/check_release_claims.sh").read_text()
        block = guard.split("# Verify native front-door installation plans through the public installer.\n", 1)[1]
        block = block.split("require_fixed AGENTS.md", 1)[0]
        source = (PROJECT_ROOT / "scripts/install_native_binaries.py").read_text()
        mutations = {
            "valid": source,
            "wrong-front-door": source.replace('copy_pair(build, "o-cli", "o")',
                                                 'copy_pair(build, "o-cli", "O")'),
            "lost-exe-suffix": source.replace('suffix = ".exe" if source.suffix.lower() == ".exe" else ""',
                                                'suffix = ""'),
        }
        for name, implementation in mutations.items():
            with self.subTest(implementation=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "scripts").mkdir()
                (root / "scripts/install_native_binaries.py").write_text(implementation)
                result = subprocess.run([str(BASH), "-c", "fail=0\n" + block + '\nexit "$fail"\n'],
                                        env={"PATH": SYSTEM_PATH, "ROOT": str(root)},
                                        text=True, capture_output=True, timeout=10)
                output = self.combined_output(result)
                if name == "valid":
                    self.assertEqual(result.returncode, 0, output)
                    self.assertIn("PASS (POSIX and .exe)", output)
                else:
                    self.assertNotEqual(implementation, source)
                    self.assertNotEqual(result.returncode, 0, output)
                    self.assertIn("WORLD CONTRACT DRIFT", output)

    def test_complete_profile_opt_outs_preserve_base_commands_and_report_scope(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_setup("--dry-run", "--no-env", "--no-notebook", "--no-apps", "--no-jni", "--no-hosted-runtimes", "--no-ocore", "--no-nix", home=Path(directory))
        self.assertEqual(result.returncode, 0, self.combined_output(result))
        self.assertNotIn("--features notebook", result.stdout)
        self.assertNotIn("--bin o-notebook", result.stdout)
        self.assertNotIn("mobile-console/Cargo.toml", result.stdout)
        self.assertIn("--bin ocore-kernel-world-record", result.stdout)
        self.assertIn("standalone-apps: disabled", result.stdout)
        self.assertIn("jni-runtime: disabled", result.stdout)
        self.assertNotIn("default-jdk-headless", result.stdout)

    def test_windows_mcp_native_copy_keeps_exe_suffix(self) -> None:
        source = SETUP.read_text()
        body = source.split("\nbuild_mcp_server() {\n", 1)[1].split("\n}\n", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            root = home / "source with spaces"
            mcp = root / "mcp/ostadix_lang_mcp_server"
            (mcp / "target/release").mkdir(parents=True)
            (mcp / "Cargo.toml").write_text('[package]\nname="fixture"\n')
            binary = mcp / "target/release/ostadix-mcp.exe"
            binary.write_bytes(b"MZ test native MCP")
            (root / "scripts").mkdir()
            (root / "scripts/ostadix_mcp_client.py").write_text("#!/usr/bin/env python3\n")
            script = 'set -euo pipefail\nrun_cmd() { :; }\nremove_managed_file() { rm -f "$1"; }\nhas_cmd() { return 0; }\n' + f"build_mcp_server() {{\n{body}\n}}\nbuild_mcp_server\n"
            result = subprocess.run([str(BASH), "-c", script], env={"HOME": str(home), "PATH": SYSTEM_PATH, "PROJECT_ROOT": str(root), "PLATFORM": "windows", "INSTALL_MCP": "true", "INSTALL_LOCAL_BINS": "true", "DRY_RUN": "false"}, text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, self.combined_output(result))
            self.assertEqual((home / ".local/bin/ostadix-mcp.exe").read_bytes(), binary.read_bytes())
            self.assertFalse((home / ".local/bin/ostadix-mcp").exists())

    def test_managed_env_activates_later_created_python_and_preserves_custom_interpreters(self) -> None:
        source = SETUP.read_text()
        body = source.split("\nrender_environment_file() {\n", 1)[1].split("\nwrite_environment_file() {", 1)[0].rsplit("\n}", 1)[0]
        with tempfile.TemporaryDirectory(prefix="python environment test ") as directory:
            home = Path(directory)
            python_env = home / "managed Python"
            profile = home / "env.sh"
            script = f"render_environment_file() {{\n{body}\n}}\nrender_environment_file\n"
            env = {"HOME": str(home), "PATH": SYSTEM_PATH, "PROJECT_ROOT": str(home / "source"), "GUESTS_DIR": str(home / "guests"), "PYTHON_ENV": str(python_env)}
            rendered = subprocess.run([str(BASH), "-c", script], env=env, text=True, capture_output=True, check=True)
            profile.write_text(rendered.stdout)
            # Setup writes the env first and builds the virtual environment later.
            (python_env / "bin").mkdir(parents=True)
            for name in ("python", "python3"):
                path = python_env / "bin" / name
                path.write_text("#!/bin/sh\nexit 0\n")
                path.chmod(0o755)
            custom = home / "custom Python/bin"
            custom.mkdir(parents=True)
            executable = custom / "python3"
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o755)
            for mode in ("default", "home-custom", "virtualenv", "conda"):
                with self.subTest(mode=mode):
                    active_env = dict(env)
                    if mode != "default":
                        active_env["PATH"] = str(custom) + ":" + SYSTEM_PATH
                    if mode == "virtualenv":
                        active_env["VIRTUAL_ENV"] = str(custom.parent)
                    if mode == "conda":
                        active_env["CONDA_PREFIX"] = str(custom.parent)
                    result = subprocess.run([str(BASH), "-c", f"source {shlex.quote(str(profile))}\ncommand -v python3"], env=active_env, text=True, capture_output=True, check=True)
                    expected = python_env / "bin/python3" if mode == "default" else executable
                    self.assertEqual(result.stdout.strip(), str(expected))

    def test_native_install_opt_out_and_legacy_alias_have_the_same_scope(self) -> None:
        for option in ("--no-local-bins", "--no-wrappers"):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as directory:
                result = self.run_setup("--minimal", "--dry-run", "--no-env", option, home=Path(directory))
                self.assertEqual(result.returncode, 0, self.combined_output(result))
                self.assertNotIn(f"replace {Path(directory) / '.local/bin/o-cli'}", result.stdout)
                self.assertIn(f"replace {Path(directory) / 'cargo/bin/o-cli'}", result.stdout)

    def test_verify_preflights_installed_hosted_v2_command_surfaces_in_temp_state(self) -> None:
        setup = SETUP.read_text(encoding="utf-8")

        self.assertIn('"$CARGO_BIN_DIR/o-node" serve --help', setup)
        self.assertIn('"$CARGO_BIN_DIR/octl" node session --help', setup)
        self.assertIn("ostadix-hosted-verify.XXXXXX", setup)
        self.assertIn('"$CARGO_BIN_DIR/o-node" pki init', setup)
        self.assertIn('"$CARGO_BIN_DIR/o-node" identity init', setup)
        self.assertIn('"$CARGO_BIN_DIR/octl" node session principal', setup)
        self.assertIn("trap 'rm -rf -- \"$hosted_verify_dir\"' EXIT HUP INT TERM", setup)

    def test_python_setup_is_repository_local_and_never_runs_pip(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = self.run_setup(
                "--minimal",
                "--dry-run",
                "--no-env",
                home=Path(temp_dir),
            )

        output = self.combined_output(result)
        self.assertEqual(result.returncode, 0, output)
        self.assertIn("repository-local o_lang package", output)
        self.assertNotIn("pip install", output)

    def test_python_reference_version_matches_rust_package(self) -> None:
        cargo_toml = (PROJECT_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        package_version = next(
            line.split("=", 1)[1].strip().strip('"')
            for line in cargo_toml.splitlines()
            if line.startswith("version")
        )
        python_version = next(
            line.split("=", 1)[1].strip().strip('"')
            for line in (PROJECT_ROOT / "o_lang" / "__init__.py")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.startswith("__version__")
        )
        self.assertEqual(python_version, package_version)

    def test_platform_entrypoints_are_thin_canonical_delegates(self) -> None:
        scripts = sorted((PROJECT_ROOT / "setup" / "os").glob("setup-*.sh"))
        self.assertEqual(len(scripts), 12)
        for script in scripts:
            with self.subTest(script=script.name):
                text = script.read_text(encoding="utf-8")
                self.assertIn('exec "$SCRIPT_DIR/../../setup.sh" "$@"', text)
                self.assertNotIn("cargo build", text)
                self.assertNotIn("pip install", text)


class BMDevEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="BM development environment ")
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name).resolve() / "home with spaces"
        self.root = self.home / "BM source"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "backends").mkdir()
        self.script = self.root / "scripts/bm-dev-env.sh"
        shutil.copyfile(PROJECT_ROOT / "scripts/bm-dev-env.sh", self.script)
        self.environment = {"HOME": str(self.home), "PATH": SYSTEM_PATH}

    @staticmethod
    def executable(path: Path, body: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/bash\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def run_helper(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(BASH), str(self.script), *arguments],
                              cwd=self.home, env=self.environment,
                              capture_output=True, text=True, timeout=15)

    def test_prefers_checkout_debug_and_keeps_native_front_door(self) -> None:
        for profile in ("debug", "release"):
            for name in ("O", "o-cli", "ocorec", "olangc"):
                self.executable(self.root / "target" / profile / name,
                                f"printf '%s\\n' {shlex.quote(profile + ' ' + name)}\n")
        result = self.run_helper("python3", "-c", """
import json, os, shutil, subprocess
print(json.dumps({"root": os.environ["O_LANG_ROOT"], "backends": os.environ["O_BACKENDS_DIR"],
    "ocorec": os.environ["OCOREC"], "olangc": os.environ["OLANGC"],
    "evaluator": os.environ["O_LANG_EVALUATOR_BIN"],
    "front_door": subprocess.check_output(["o"], text=True).strip(),
    "o": shutil.which("o")}))
""")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["root"], str(self.root))
        self.assertEqual(report["backends"], str(self.root / "backends"))
        for name in ("ocorec", "olangc"):
            self.assertEqual(report[name], str(self.root / "target/debug" / name))
        self.assertEqual(report["evaluator"], str(self.root / "target/debug/O"))
        self.assertEqual(report["front_door"], "debug o-cli")
        self.assertTrue(Path(report["o"]).is_symlink())
        self.assertFalse((self.home / "OSTADIX").exists())

    def test_sourcing_preserves_shell_options_and_stable_search_path(self) -> None:
        script = """
set -euo pipefail
before=$-
source "$1"
first=$PATH
source "$1"
[[ "$before" == "$-" && "$first" == "$PATH" ]]
! declare -F o
printf '%s\\n' "$O_LANG_ROOT"
"""
        result = subprocess.run([str(BASH), "-c", script, "BM source test", str(self.script)],
                                cwd=self.home, env=self.environment,
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), str(self.root))

    def test_private_tools_scope_libraries_to_their_child_and_preserve_arguments(self) -> None:
        host = self.home / ".local/share/ostadix/bm-dev/host"
        library = host / "usr/lib/x86_64-linux-gnu"
        library.mkdir(parents=True)
        self.executable(host / "usr/bin/qemu-aarch64", """
exec /usr/bin/python3 -c 'import json,os,sys; print(json.dumps([os.environ["LD_LIBRARY_PATH"],sys.argv[1:]]))' "$@"
""")
        self.environment["LD_LIBRARY_PATH"] = "existing-search-path"
        literal = "spaces and $dollars; $(never-run) `literal`"
        command = """
set -euo pipefail
source "$1"
qemu-aarch64 "$2"
printf '%s\\n' "$LD_LIBRARY_PATH"
"""
        result = subprocess.run([str(BASH), "-c", command, "BM wrapper test", str(self.script), literal],
                                cwd=self.home, env=self.environment,
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        child, parent = result.stdout.splitlines()
        search, arguments = json.loads(child)
        self.assertEqual(arguments, [literal])
        self.assertTrue(search.startswith(str(library) + ":"), search)
        self.assertTrue(search.endswith(":existing-search-path"), search)
        self.assertEqual(parent, "existing-search-path")

    def test_only_exact_complete_sdk_activates_original_frontend_variables(self) -> None:
        sdk = self.home / ".cache/ostadix-toolchains/llvm-22.1.6/sdk/LLVM-22.1.6-Linux-X64/bin"
        tools = ("clang", "clang++", "llvm-nm", "llvm-ar", "llvm-as", "llvm-dis", "llvm-readobj",
                 "llvm-objdump", "llvm-objcopy", "llvm-dwarfdump", "ld.lld")
        probe = "import json,os; print(json.dumps({name:os.environ.get(name) for name in ('OCORE_TEST_LLVM22_BIN','OCORE_TEST_CLANG22','LD_LLD')}))"
        for version in ("22.1.60", "22.1.6"):
            for tool in tools:
                self.executable(sdk / tool, f"printf '%s\\n' 'clang version {version}'\n")
            result = self.run_helper("python3", "-c", probe)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            if version == "22.1.60":
                self.assertEqual(report, dict.fromkeys(report))
            else:
                self.assertEqual(report, {"OCORE_TEST_LLVM22_BIN": str(sdk),
                                          "OCORE_TEST_CLANG22": str(sdk / "clang"),
                                          "LD_LLD": str(sdk / "ld.lld")})
        # Re-sourcing after an SDK becomes incomplete must clear this helper's
        # prior qualified selection, rather than retain a stale frontend pin.
        result = subprocess.run([str(BASH), "-c", """
set -euo pipefail
source "$1"
chmod a-x "$2/clang"
source "$1"
exec python3 -c "$3"
""", "BM SDK refresh", str(self.script), str(sdk), probe],
                                cwd=self.home, env=self.environment,
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report, dict.fromkeys(report))

    def test_command_exit_status_is_preserved(self) -> None:
        result = self.run_helper("/bin/bash", "-c", "exit 17")
        self.assertEqual(result.returncode, 17, result.stdout + result.stderr)


MCP_SERVICE_INSTALLER = PROJECT_ROOT / "scripts" / "install_ostadix_mcp_service.sh"
MCP_TEMPLATES = PROJECT_ROOT / "deployment" / "mcp"


class McpServiceInstallerTests(unittest.TestCase):
    """scripts/install_ostadix_mcp_service.sh against stand-in service managers.

    HOME is a temporary directory and every service manager is a recording
    stand-in placed first on PATH, so no test registers, starts or stops
    anything on the machine that runs it.
    """

    maxDiff = None

    def setUp(self) -> None:
        # Exercise literal underscores in a valid installation path.
        temporary = tempfile.TemporaryDirectory(prefix="mcp-service-__")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / "home"
        self.tools = self.root / "tools"
        self.calls = self.root / "calls.log"
        self.home.mkdir()
        self.tools.mkdir()
        self.calls.write_text("")
        self.base = self.home / ".local/share/ostadix-mcp"
        self.token = self.home / ".config/ostadix-mcp/token"
        # A release that is already selected keeps Git, Cargo and the network
        # out of these tests; only the service registration is under test.
        (self.base / "state/current").mkdir(parents=True)
        self.python = self.tool(
            "python3",
            'case "$*" in\n'
            '  --version) echo "Python ${FAKE_PYTHON_VERSION:-3.12.0}"; exit 0 ;;\n'
            '  *" update --help")\n'
            '    echo "--restart {none,systemd-user,systemd,launchd${FAKE_NEW_RESTART_MODES:+,openrc-user,runit}}"\n'
            "    exit 0 ;;\n"
            "esac\n"
            'printf \'%s\\n\' "python3 $*" >> "$MCP_TEST_CALLS"\n',
            record=False,
        )
        self.tool("id", 'case "${1:-}" in -u) echo "${FAKE_UID:-1000}" ;; -un) echo tester ;; *) echo "uid=1000(tester)" ;; esac\n',
                  record=False)
        self.tool("curl", "echo 'ostadix-mcp ok'\n", record=False)

    def tool(self, name: str, body: str = "", *, record: bool = True) -> Path:
        path = self.tools / name
        log = f'printf \'%s\\n\' "{name} $*" >> "$MCP_TEST_CALLS"\n' if record else ""
        path.write_text("#!/bin/bash\n" + log + body)
        path.chmod(0o755)
        return path

    def systemd_tools(self) -> None:
        self.tool(
            "systemctl",
            'case "$*" in\n'
            '  "--user show-environment") exit "${FAKE_USER_MANAGER_STATUS:-0}" ;;\n'
            '  "--user cat "*) exit "${FAKE_UNIT_KNOWN_STATUS:-1}" ;;\n'
            "esac\n",
        )
        self.tool("loginctl", "echo Linger=no\n")

    def environment(self, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "HOME": str(self.home),
            "PATH": f"{self.tools}:{SYSTEM_PATH}",
            "LANG": "C",
            "LC_ALL": "C",
            "TMPDIR": str(self.root),
            "MCP_TEST_CALLS": str(self.calls),
            "OSTADIX_MCP_PYTHON": str(self.python),
        }
        if extra_env:
            env.update(extra_env)
        return env

    def run_installer(self, *arguments: str,
                      extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(BASH), str(MCP_SERVICE_INSTALLER), *arguments],
            cwd=self.root, env=self.environment(extra_env), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
        )

    def recorded(self) -> list[str]:
        return self.calls.read_text().splitlines()

    def tree(self) -> dict[str, object]:
        """Everything under HOME: file contents, link targets and directories."""
        found: dict[str, object] = {}
        for path in sorted(self.home.rglob("*")):
            name = str(path.relative_to(self.home))
            if path.is_symlink():
                found[name] = ("link", os.readlink(path))
            elif path.is_dir():
                found[name] = "directory"
            else:
                found[name] = (path.stat().st_mode & 0o777, path.read_bytes())
        return found

    @staticmethod
    def output(result: subprocess.CompletedProcess[str]) -> str:
        return result.stdout + result.stderr

    def test_systemd_user_install_keeps_stock_units_and_writes_this_machines_drop_ins(self) -> None:
        self.systemd_tools()
        result = self.run_installer("--init", "systemd-user")
        self.assertEqual(result.returncode, 0, self.output(result))
        units = self.home / ".config/systemd/user"
        for name in ("ostadix-mcp-http.service", "ostadix-mcp-http-update.service",
                     "ostadix-mcp-http-update.timer"):
            self.assertEqual((units / name).read_bytes(), (MCP_TEMPLATES / name).read_bytes(), name)
        drop_in = (units / "ostadix-mcp-http.service.d/10-install.conf").read_text()
        self.assertIn(
            "\nExecStart=\n"
            f"ExecStart={self.python} {self.base}/controller/scripts/update_ostadix_mcp_http.py "
            f"--state-dir {self.base}/state run -- --transport http --bind 127.0.0.1:8787 "
            f"--token-file {self.token}\n",
            drop_in,
        )
        # Local only until a host name is given: the template's placeholder
        # host must not reach the command line.
        self.assertNotIn("mcp.example.com", drop_in)
        self.assertNotIn("--allowed-host", drop_in)
        update_drop_in = (units / "ostadix-mcp-http-update.service.d/10-install.conf").read_text()
        self.assertIn(
            "\nExecStart=\n"
            f"ExecStart={self.python} {self.base}/state/current/scripts/update_ostadix_mcp_http.py "
            f"--state-dir {self.base}/state update --restart systemd-user "
            "--service-name ostadix-mcp-http --health-url http://127.0.0.1:8787/healthz\n",
            update_drop_in,
        )
        self.assertEqual(self.token.stat().st_mode & 0o777, 0o600)
        secret = self.token.read_text().strip()
        self.assertGreaterEqual(len(secret), 43)
        self.assertNotIn(secret, self.output(result))
        self.assertEqual(self.recorded(), [
            "systemctl --user show-environment",
            "systemctl --user cat ostadix-mcp-http.service",
            "systemctl --user daemon-reload",
            "systemctl --user enable --now ostadix-mcp-http.service",
            "systemctl --user enable --now ostadix-mcp-http-update.timer",
            "loginctl show-user tester --property=Linger",
        ])
        self.assertIn("MCP service: installed", result.stdout)
        self.assertIn("sudo loginctl enable-linger tester", result.stdout)

    def test_host_bind_and_no_updater_options_shape_the_systemd_install(self) -> None:
        self.systemd_tools()
        result = self.run_installer("--init", "systemd-user", "--host", "mcp.example.org",
                                    "--bind", "127.0.0.1:9000", "--no-updater")
        self.assertEqual(result.returncode, 0, self.output(result))
        units = self.home / ".config/systemd/user"
        drop_in = (units / "ostadix-mcp-http.service.d/10-install.conf").read_text()
        self.assertIn(
            f"--bind 127.0.0.1:9000 --token-file {self.token} --allowed-host mcp.example.org "
            f"--oauth-public-url https://mcp.example.org/mcp --oauth-state-dir {self.base}/oauth\n",
            drop_in,
        )
        self.assertEqual(sorted(path.name for path in units.iterdir()),
                         ["ostadix-mcp-http.service", "ostadix-mcp-http.service.d"])
        self.assertNotIn("systemctl --user enable --now ostadix-mcp-http-update.timer", self.recorded())
        self.assertIn("connector: https://mcp.example.org/mcp", result.stdout)

    def test_dry_run_prints_the_plan_and_changes_nothing(self) -> None:
        self.systemd_tools()
        before = self.tree()
        result = self.run_installer("--init", "systemd-user", "--dry-run")
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertEqual(self.tree(), before)
        self.assertEqual([call for call in self.recorded() if call.startswith("systemctl")],
                         ["systemctl --user show-environment", "systemctl --user cat ostadix-mcp-http.service"])
        for line in (
            f"[DRY] write {self.token} (mode 600, a new random bearer token)",
            f"[DRY] write {self.home}/.config/systemd/user/ostadix-mcp-http.service (mode 644)",
            "[DRY] systemctl --user daemon-reload",
            "[DRY] systemctl --user enable --now ostadix-mcp-http.service",
            "[DRY] systemctl --user enable --now ostadix-mcp-http-update.timer",
            "  MCP service: dry run, nothing was changed",
        ):
            self.assertIn(line + "\n", result.stdout)

    def test_existing_install_and_its_overrides_are_left_exactly_as_they_are(self) -> None:
        self.systemd_tools()
        override = self.home / ".config/systemd/user/ostadix-mcp-http.service.d/20-oauth.conf"
        override.parent.mkdir(parents=True)
        override.write_text("[Service]\nExecStart=\nExecStart=/opt/custom/server --bind 127.0.0.1:8790\n")
        before = self.tree()
        for arguments in ((), ("--dry-run",), ("--host", "mcp.example.org", "--bind", "127.0.0.1:9000")):
            with self.subTest(arguments=arguments):
                result = self.run_installer("--init", "systemd-user", *arguments)
                self.assertEqual(result.returncode, 0, self.output(result))
                self.assertIn(f"MCP service: already installed ({override.parent}). Left as it is.\n",
                              result.stdout)
                self.assertEqual(self.tree(), before)
        # Only the read-only reachability question was ever asked.
        self.assertEqual(set(self.recorded()), {"systemctl --user show-environment"})

    def test_a_unit_systemd_already_knows_counts_as_an_existing_install(self) -> None:
        self.systemd_tools()
        before = self.tree()
        result = self.run_installer("--init", "systemd-user", extra_env={"FAKE_UNIT_KNOWN_STATUS": "0"})
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("MCP service: already installed (the ostadix-mcp-http.service unit that "
                      "systemctl --user already knows). Left as it is.\n", result.stdout)
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.recorded(), ["systemctl --user show-environment",
                                           "systemctl --user cat ostadix-mcp-http.service"])

    def test_machines_that_cannot_host_the_service_get_one_note_and_status_zero(self) -> None:
        self.systemd_tools()
        for name in ("rc-service", "rc-update", "rc-status"):
            self.tool(name)
        termux_prefix = self.root / "data/data/com.termux/files/usr"
        termux_prefix.mkdir(parents=True)
        cases = (
            ("root", (), {"FAKE_UID": "0"}, "running as root"),
            ("turned off", ("--init", "none"), {}, "turned off (--init none)"),
            ("other platform", ("--platform", "windows"), {}, "Linux, macOS and Termux only (this is windows)"),
            ("no user manager", ("--init", "systemd-user"), {"FAKE_USER_MANAGER_STATUS": "1"},
             "cannot reach your user service manager"),
            ("openrc without a session", ("--init", "openrc-user"), {}, "OpenRC user services need XDG_RUNTIME_DIR"),
            ("runit without a service directory", ("--init", "runit"), {}, ""),
            ("not termux", ("--init", "termux"), {}, "this is not a Termux environment"),
            ("termux without termux-services", (), {"PREFIX": str(termux_prefix)},
             "termux-services is not installed"),
            ("old python", ("--init", "systemd-user"), {"FAKE_PYTHON_VERSION": "3.9.6"},
             "needs Python 3.10 or newer"),
        )
        before = self.tree()
        changing = ("daemon-reload", "enable", "start", "add", "bootstrap")
        for name, arguments, extra_env, note in cases:
            with self.subTest(case=name):
                self.calls.write_text("")
                result = self.run_installer(*arguments, extra_env=extra_env)
                self.assertEqual(result.returncode, 0, self.output(result))
                notes = [line for line in result.stdout.splitlines() if line.startswith("  [skip] MCP service: ")]
                self.assertEqual(len(notes), 1, result.stdout)
                self.assertIn(note, notes[0])
                self.assertEqual(self.tree(), before)
                self.assertFalse([call for call in self.recorded() if set(call.split()) & set(changing)],
                                 self.recorded())

    def test_bad_arguments_stop_with_status_two_before_anything_is_written(self) -> None:
        self.systemd_tools()
        before = self.tree()
        for arguments in (("--bind", "nonsense"), ("--host", "bad host"), ("--host", "https://mcp.example.org"),
                          ("--init", "sysvinit"), ("--init",), ("--unknown",)):
            with self.subTest(arguments=arguments):
                result = self.run_installer("--init", "systemd-user", *arguments)
                self.assertEqual(result.returncode, 2, self.output(result))
                self.assertIn("Error: ", result.stderr)
                self.assertEqual(self.tree(), before)
        self.assertFalse([call for call in self.recorded() if "enable" in call])
        usage = self.run_installer("--help")
        self.assertEqual((usage.returncode, usage.stderr), (0, ""))
        for text in ("--dry-run", "--init KIND", "--host NAME", "--bind ADDR:PORT", "--no-updater"):
            self.assertIn(text, usage.stdout)

    def test_a_first_release_that_cannot_be_fetched_stops_before_anything_is_registered(self) -> None:
        self.systemd_tools()
        (self.base / "state/current").rmdir()
        repository = "https://git.invalid/ostadix.git"
        updater = (f"python3 {self.base}/controller/scripts/update_ostadix_mcp_http.py "
                   f"--state-dir {self.base}/state update --repo {repository} --branch master")
        self.tool("cargo")
        self.tool("git", "exit 1\n")
        result = self.run_installer("--init", "systemd-user", extra_env={"OSTADIX_MCP_REPO": repository})
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn(f"  [skip] MCP service: could not clone {repository}", result.stdout)
        self.assertEqual([call for call in self.recorded() if not call.startswith("systemctl --user show")],
                         ["systemctl --user cat ostadix-mcp-http.service",
                          f"git clone {repository} {self.base}/controller"])
        self.assertFalse(self.token.exists())
        self.assertFalse((self.home / ".config").exists())
        # Once the clone works, the updater builds the first release from the
        # chosen repository before the service is registered.
        self.calls.write_text("")
        self.tool("git")
        result = self.run_installer("--init", "systemd-user", extra_env={"OSTADIX_MCP_REPO": repository})
        self.assertEqual(result.returncode, 0, self.output(result))
        calls = self.recorded()
        self.assertIn(updater, calls)
        self.assertLess(calls.index(updater), calls.index("systemctl --user daemon-reload"))
        self.assertIn("MCP service: installed", result.stdout)

    def test_runit_install_links_two_supervised_services(self) -> None:
        self.tool("sv")
        service_directory = self.home / "service"
        service_directory.mkdir()
        result = self.run_installer("--init", "runit")
        self.assertEqual(result.returncode, 0, self.output(result))
        for name, action in (("ostadix-mcp-http", "serve"), ("ostadix-mcp-http-update", "update-loop")):
            link = service_directory / name
            self.assertTrue(link.is_symlink(), name)
            self.assertEqual(Path(os.readlink(link)), self.base / "sv" / name)
            run = self.base / "sv" / name / "run"
            self.assertTrue(os.access(run, os.X_OK), name)
            text = run.read_text()
            self.assertTrue(text.startswith("#!/"), text)
            self.assertIn(f'\nexec "{self.base}/bin/ostadix-mcp-http-launch" "{self.base}" {action}\n', text)
            self.assertNotIn("__BASE__", text)
        launcher = self.base / "bin/ostadix-mcp-http-launch"
        self.assertTrue(os.access(launcher, os.X_OK))
        self.assertEqual(launcher.read_text().split("\n", 1)[1],
                         (MCP_TEMPLATES / "ostadix-mcp-http-launch.sh").read_text().split("\n", 1)[1])
        settings = self.base / "service.env"
        self.assertEqual(settings.stat().st_mode & 0o777, 0o600)
        text = settings.read_text()
        for line in ("OSTADIX_MCP_RESTART='runit'", f"OSTADIX_MCP_SVDIR='{service_directory}'",
                     "OSTADIX_MCP_BIND='127.0.0.1:8787'", "OSTADIX_MCP_HOST=''",
                     f"OSTADIX_MCP_PYTHON='{self.python}'", f"OSTADIX_MCP_TOKEN_FILE='{self.token}'"):
            self.assertIn(line + "\n", text)
        self.assertTrue((self.base / "update.stamp").read_text().strip().isdigit())
        # The supervisor picks the new links up by itself; nothing is started here.
        self.assertEqual(self.recorded(), [])
        after = self.tree()
        again = self.run_installer("--init", "runit", "--bind", "127.0.0.1:9000")
        self.assertEqual(again.returncode, 0, self.output(again))
        self.assertIn(f"MCP service: already installed ({service_directory}/ostadix-mcp-http). Left as it is.\n",
                      again.stdout)
        self.assertEqual(self.tree(), after)

    def test_launcher_serves_and_passes_a_restart_mode_only_to_a_release_that_knows_it(self) -> None:
        self.tool("sv")
        (self.home / "service").mkdir()
        result = self.run_installer("--init", "runit")
        self.assertEqual(result.returncode, 0, self.output(result))
        launcher = self.base / "bin/ostadix-mcp-http-launch"
        updater = f"python3 {self.base}/state/current/scripts/update_ostadix_mcp_http.py --state-dir {self.base}/state update"
        for known, expected in (
            ({}, f"{updater} --restart none --health-url http://127.0.0.1:8787/healthz"),
            ({"FAKE_NEW_RESTART_MODES": "1"},
             f"{updater} --restart runit --service-name ostadix-mcp-http --health-url http://127.0.0.1:8787/healthz"),
        ):
            with self.subTest(release_knows_runit=bool(known)):
                self.calls.write_text("")
                update = subprocess.run([str(launcher), str(self.base), "update-once"], cwd=self.root,
                                        env=self.environment(known), text=True, capture_output=True, timeout=30)
                self.assertEqual(update.returncode, 0, self.output(update))
                self.assertEqual(self.recorded(), [expected])
                self.assertEqual("promoting without a restart" in update.stdout, not known)
        self.calls.write_text("")
        serve = subprocess.run([str(launcher), str(self.base), "serve"], cwd=self.root,
                               env=self.environment(), text=True, capture_output=True, timeout=30)
        self.assertEqual(serve.returncode, 0, self.output(serve))
        self.assertEqual(self.recorded(), [
            f"python3 {self.base}/controller/scripts/update_ostadix_mcp_http.py --state-dir {self.base}/state "
            f"run -- --transport http --bind 127.0.0.1:8787 --token-file {self.token}"
        ])
        for arguments in ((str(self.base),), (str(self.base), "restart")):
            bad = subprocess.run([str(launcher), *arguments], cwd=self.root, env=self.environment(),
                                 text=True, capture_output=True, timeout=30)
            self.assertEqual(bad.returncode, 2, self.output(bad))

    def test_openrc_user_install_adds_two_user_services(self) -> None:
        for name in ("rc-service", "rc-update", "rc-status"):
            self.tool(name)
        runtime = self.root / "runtime"
        runtime.mkdir()
        result = self.run_installer("--init", "openrc-user", extra_env={"XDG_RUNTIME_DIR": str(runtime)})
        self.assertEqual(result.returncode, 0, self.output(result))
        for name, action in (("ostadix-mcp-http", "serve"), ("ostadix-mcp-http-update", "update-loop")):
            script = self.home / ".config/rc/init.d" / name
            self.assertTrue(os.access(script, os.X_OK), name)
            text = script.read_text()
            first = text.split("\n", 1)[0]
            self.assertTrue(first.startswith("#!/") and first.endswith("openrc-run"), first)
            self.assertIn(f'\ncommand="{self.base}/bin/ostadix-mcp-http-launch"\n', text)
            self.assertIn(f'\ncommand_args="{self.base} {action}"\n', text)
            self.assertNotIn("__BASE__", text)
        self.assertIn("OSTADIX_MCP_RESTART='openrc-user'\n", (self.base / "service.env").read_text())
        self.assertEqual(self.recorded(), [
            "rc-status --user",
            "rc-update --user add ostadix-mcp-http default",
            "rc-service --user ostadix-mcp-http start",
            "rc-update --user add ostadix-mcp-http-update default",
            "rc-service --user ostadix-mcp-http-update start",
        ])

    def test_macos_install_fills_and_loads_two_launchd_agents(self) -> None:
        self.tool("launchctl", 'case "$*" in "print gui/1000") exit 0 ;; "print gui/1000/"*) exit 1 ;; esac\n')
        agents = self.home / "Library/LaunchAgents"
        for host in ("", "mcp.example.org"):
            with self.subTest(host=host):
                if agents.exists():
                    shutil.rmtree(agents)
                self.calls.write_text("")
                arguments = ("--host", host) if host else ()
                result = self.run_installer("--platform", "macos", *arguments)
                self.assertEqual(result.returncode, 0, self.output(result))
                with (agents / "com.ostadix.mcp-http.plist").open("rb") as stream:
                    server = plistlib.load(stream)
                with (agents / "com.ostadix.mcp-http-update.plist").open("rb") as stream:
                    update = plistlib.load(stream)
                expected = [str(self.python), f"{self.base}/controller/scripts/update_ostadix_mcp_http.py",
                            "--state-dir", f"{self.base}/state", "run", "--", "--transport", "http",
                            "--bind", "127.0.0.1:8787", "--token-file", str(self.token)]
                if host:
                    expected += ["--allowed-host", host, "--oauth-public-url", f"https://{host}/mcp",
                                 "--oauth-state-dir", f"{self.base}/oauth"]
                self.assertEqual(server["ProgramArguments"], expected)
                self.assertEqual(update["ProgramArguments"], [
                    str(self.python), f"{self.base}/state/current/scripts/update_ostadix_mcp_http.py",
                    "--state-dir", f"{self.base}/state", "update", "--restart", "launchd",
                    "--service-name", "com.ostadix.mcp-http",
                    "--health-url", "http://127.0.0.1:8787/healthz"])
                self.assertEqual(server["WorkingDirectory"], str(self.base))
                # Reject unexpanded template markers, not ordinary path characters.
                rendered = json.dumps([server, update])
                for marker in ("__BASE__", "__HOME__", "__HOST__", "__PATH__", "__PYTHON__"):
                    self.assertNotIn(marker, rendered)
                self.assertEqual(self.recorded(), [
                    "launchctl print gui/1000",
                    "launchctl print gui/1000/com.ostadix.mcp-http",
                    f"launchctl bootstrap gui/1000 {agents}/com.ostadix.mcp-http.plist",
                    f"launchctl bootstrap gui/1000 {agents}/com.ostadix.mcp-http-update.plist",
                ])

    def test_termux_is_detected_and_uses_the_termux_services_directory(self) -> None:
        self.tool("sv")
        prefix = self.root / "data/data/com.termux/files/usr"
        service_directory = prefix / "var/service"
        service_directory.mkdir(parents=True)
        result = self.run_installer(extra_env={"PREFIX": str(prefix)})
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("MCP service: setting up with termux ", result.stdout)
        for name in ("ostadix-mcp-http", "ostadix-mcp-http-update"):
            self.assertEqual(Path(os.readlink(service_directory / name)), self.base / "sv" / name)
        settings = (self.base / "service.env").read_text()
        self.assertIn(f"OSTADIX_MCP_SVDIR='{service_directory}'\n", settings)
        self.assertIn("OSTADIX_MCP_RESTART='runit'\n", settings)
        path = next(line for line in settings.splitlines() if line.startswith("OSTADIX_MCP_PATH="))
        self.assertIn(f"{prefix}/bin", path.split("'")[1].split(":"))


if __name__ == "__main__":
    unittest.main()
