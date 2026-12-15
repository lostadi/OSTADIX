"""Orchestration tests for scripts/ostadix_rebuild.py and its .O entry point.

The MCP updater, node probes and systemd are replaced by fakes; the updater's
own release behavior is covered by test_mcp_http_updater.py.
"""

from __future__ import annotations

import argparse
from contextlib import redirect_stderr
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/ostadix_rebuild.py"
SPEC = importlib.util.spec_from_file_location("ostadix_rebuild", SCRIPT)
assert SPEC and SPEC.loader
rebuild = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = rebuild
SPEC.loader.exec_module(rebuild)

COMMIT = "c" * 40
OLD = "a" * 40


def make_release(state: Path, name: str, commands: tuple[str, ...] = ("O", "o", "octl")) -> Path:
    release = state / "releases" / name
    bin_dir = release / "target/release"
    bin_dir.mkdir(parents=True)
    for command in commands:
        (bin_dir / command).write_text(f"#!/bin/sh\necho {name} {command}\n")
        (bin_dir / command).chmod(0o755)
    (bin_dir / "notes.txt").write_text("not a command")
    return release


def select(state: Path, name: str, link: str = "current") -> None:
    (state / link).unlink(missing_ok=True)
    (state / link).symlink_to(Path("releases") / name, target_is_directory=True)


class RebuildTestCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.state = self.base / "state"
        self.state.mkdir()
        self.shell = self.base / "bin"

    def args(self, *extra: str) -> argparse.Namespace:
        arguments = rebuild.parse_args(["--state-dir", str(self.state), "--shell-bin", str(self.shell),
                                        "--peer-retry-seconds", "0", "--update-unit", "", *extra])
        arguments.updater = rebuild.UPDATER
        return arguments


def scheduled_update(state: Path, health: str = "--health-url http://127.0.0.1:8790/healthz") -> str:
    """What systemd 262 prints for `systemctl --user show UNIT --property=ExecStart --value`."""
    return (f"{{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 {state}/current/scripts/update_ostadix_mcp_http.py "
            f"--state-dir {state} update --restart systemd-user --service-name ostadix-mcp-http {health} ; "
            "ignore_errors=no ; start_time=[Mon 2026-12-14 00:15:06 EST] ; stop_time=[Mon 2026-12-14 00:15:12 EST] "
            "; pid=1486126 ; code=exited ; status=0 }\n")


class RestartOptionTests(RebuildTestCase):
    def shown(self, stdout: str, code: int = 0):
        return patch.object(rebuild, "run", return_value=subprocess.CompletedProcess([], code, stdout, ""))

    def test_restart_options_come_from_the_scheduled_update_unit(self) -> None:
        args = self.args("--update-unit", rebuild.UPDATE_UNIT)
        with self.shown(scheduled_update(self.state)) as shown:
            found = rebuild.resolve_restart_options(args)
        self.assertEqual(shown.call_args.args[0][:4], ["systemctl", "--user", "show", rebuild.UPDATE_UNIT])
        self.assertEqual(found["--health-url"], "http://127.0.0.1:8790/healthz")
        self.assertEqual(rebuild.restart_arguments(args),
                         ["--restart", "systemd-user", "--service-name", "ostadix-mcp-http",
                          "--health-url", "http://127.0.0.1:8790/healthz"])

    def test_options_given_here_win_over_the_unit(self) -> None:
        args = self.args("--update-unit", rebuild.UPDATE_UNIT, "--restart", "none",
                         "--health-url", "http://127.0.0.1:9000/healthz", "--mcp-service", "")
        with self.shown(scheduled_update(self.state)):
            rebuild.resolve_restart_options(args)
        self.assertEqual(rebuild.restart_arguments(args),
                         ["--restart", "none", "--health-url", "http://127.0.0.1:9000/healthz"])

    def test_without_the_unit_the_updater_defaults_apply(self) -> None:
        for shown in (self.shown("", code=1), self.shown("{ path=/usr/bin/env ; argv[]=/usr/bin/env true ; }")):
            args = self.args("--update-unit", rebuild.UPDATE_UNIT)
            with shown:
                self.assertEqual(rebuild.resolve_restart_options(args), {})
            self.assertEqual(rebuild.restart_arguments(args),
                             ["--restart", "systemd-user", "--service-name", "ostadix-mcp-http"])

    def test_only_the_unit_that_updates_this_state_and_service_counts(self) -> None:
        cases = [(scheduled_update(self.base / "other-state"), ()),
                 (scheduled_update(self.state), ("--mcp-service", "ostadix-mcp-second")),
                 ("{ path=/bin/sh ; argv[]=/bin/sh -c 'python3 update_ostadix_mcp_http.py update' ; }", ())]
        for shown, extra in cases:
            args = self.args("--update-unit", rebuild.UPDATE_UNIT, *extra)
            with self.shown(shown):
                self.assertEqual(rebuild.resolve_restart_options(args), {})
            self.assertIsNone(args.health_url)

    def test_the_unit_is_adopted_for_the_same_service_however_it_is_named(self) -> None:
        for extra in (("--mcp-service", "ostadix-mcp-http.service"), ("--mcp-service", "")):
            args = self.args("--update-unit", rebuild.UPDATE_UNIT, *extra)
            with self.shown(scheduled_update(self.state)):
                rebuild.resolve_restart_options(args)
            self.assertEqual(args.health_url, "http://127.0.0.1:8790/healthz")

    def test_a_unit_without_a_service_name_restarts_the_default_service(self) -> None:
        args = self.args("--update-unit", rebuild.UPDATE_UNIT, "--mcp-service", "ostadix-mcp-http")
        shown = scheduled_update(self.state).replace(" --service-name ostadix-mcp-http", "")
        with self.shown(shown):
            rebuild.resolve_restart_options(args)
        self.assertEqual(args.health_url, "http://127.0.0.1:8790/healthz")

    def test_a_later_matching_updater_entry_is_still_found(self) -> None:
        args = self.args("--update-unit", rebuild.UPDATE_UNIT)
        with self.shown(scheduled_update(self.base / "other") + scheduled_update(self.state)):
            rebuild.resolve_restart_options(args)
        self.assertEqual(args.health_url, "http://127.0.0.1:8790/healthz")

    def test_the_equals_form_of_an_option_is_read(self) -> None:
        args = self.args("--update-unit", rebuild.UPDATE_UNIT)
        with self.shown(scheduled_update(self.state, "--health-url=http://127.0.0.1:8791/healthz --health-timeout=20")):
            rebuild.resolve_restart_options(args)
        self.assertEqual((args.health_url, args.health_timeout), ("http://127.0.0.1:8791/healthz", 20.0))

    def test_an_empty_update_unit_skips_the_lookup(self) -> None:
        args = self.args()
        with self.shown(scheduled_update(self.state)) as shown:
            rebuild.resolve_restart_options(args)
        shown.assert_not_called()
        self.assertIsNone(args.health_url)


class ToolchainTests(RebuildTestCase):
    def test_the_commit_being_built_selects_the_rust_toolchain(self) -> None:
        replies = {"show": subprocess.CompletedProcess([], 0, '[toolchain]\nchannel = "1.98.0" # pinned\n', ""),
                   "list": subprocess.CompletedProcess([], 0, "1.98.01-x86_64-unknown-linux-gnu\n", ""),
                   "install": subprocess.CompletedProcess([], 0, "", "")}
        seen: list[list[str]] = []

        def run(argv: list[str], **_: object) -> subprocess.CompletedProcess[str]:
            seen.append(argv)
            return replies["show" if "show" in argv else argv[2]]

        with patch.object(rebuild, "run", side_effect=run), redirect_stderr(io.StringIO()):
            channel = rebuild.ensure_toolchain(self.state, COMMIT)
        self.assertEqual(channel, "1.98.0")
        self.assertEqual(seen[0][-1], f"{COMMIT}:rust-toolchain.toml")
        self.assertEqual(seen[-1][1:], ["toolchain", "install", "1.98.0", "--profile", "minimal"])


class RunTests(unittest.TestCase):
    def test_a_timed_out_command_still_returns_text(self) -> None:
        result = rebuild.run([sys.executable, "-c", "import time; print('partial', flush=True); time.sleep(30)"],
                             timeout=2)
        self.assertEqual((result.returncode, result.stdout), (124, "partial\n"))
        self.assertIn("partial", rebuild.tail(result))


class ShellLinkTests(RebuildTestCase):
    def test_commands_become_links_that_follow_every_switch(self) -> None:
        make_release(self.state, OLD)
        make_release(self.state, COMMIT)
        select(self.state, OLD)
        self.shell.mkdir()
        (self.shell / "O").write_text("old copy from setup.sh")
        (self.shell / "octl").symlink_to("/somewhere/else/octl")
        (self.shell / "unrelated").write_text("keep me")
        result = rebuild.link_shell_commands(self.state, self.shell, self.state / "rebuild/shell-backups")
        self.assertEqual(result["linked"], ["O", "o", "octl"])
        for name in ("O", "o", "octl"):
            self.assertEqual(os.readlink(self.shell / name), str(self.state / "current/target/release" / name))
        backup = Path(result["backup"])
        self.assertEqual((backup / "O").read_text(), "old copy from setup.sh")
        self.assertEqual(os.readlink(backup / "octl"), "/somewhere/else/octl")
        self.assertEqual((self.shell / "unrelated").read_text(), "keep me")
        self.assertFalse((self.shell / "notes.txt").exists())
        again = rebuild.link_shell_commands(self.state, self.shell, self.state / "rebuild/shell-backups")
        self.assertEqual(again, {"linked": [], "backup": None})
        select(self.state, COMMIT)
        self.assertIn(COMMIT, (self.shell / "octl").resolve().parts[-4])


class NodeCheckTests(RebuildTestCase):
    def test_a_peer_counts_against_the_release_only_when_the_old_octl_still_reaches_it(self) -> None:
        new, old = make_release(self.state, COMMIT), make_release(self.state, OLD)
        reachable = {(new, "peer-ok"), (old, "regressed"), (old, "peer-ok")}
        flaky = {"slow-peer": 0}

        def fake_probe(release: Path, peer: str, probe_file: Path, deadline: int) -> bool:
            if peer == "slow-peer" and release == new:
                flaky["slow-peer"] += 1
                return flaky["slow-peer"] > 1  # answers the second probe
            return (release, peer) in reachable

        ok = subprocess.CompletedProcess([], 0, "", "")
        with patch.object(rebuild, "run", return_value=ok), patch.object(rebuild, "probe", side_effect=fake_probe), \
                patch.object(rebuild, "systemctl") as systemctl, redirect_stderr(io.StringIO()):
            problems = rebuild.check_node(self.args(), new, old, ["peer-ok", "regressed", "gone", "slow-peer"],
                                          self.base / "p.O")
        self.assertEqual(problems, ["peer regressed answers the previous release's octl but not the new one"])
        systemctl.assert_not_called()

    def test_failed_loopback_smoke_stops_before_any_restart(self) -> None:
        new = make_release(self.state, COMMIT)
        failed = subprocess.CompletedProcess([], 1, "", "TLS handshake failed")
        with patch.object(rebuild, "run", return_value=failed), patch.object(rebuild, "systemctl") as systemctl:
            problems = rebuild.check_node(self.args(), new, None, ["peer"], self.base / "p.O")
        self.assertIn("loopback node smoke failed", problems[0])
        systemctl.assert_not_called()

    def test_restarted_node_must_stay_up_and_listening(self) -> None:
        new = make_release(self.state, COMMIT)
        ok = subprocess.CompletedProcess([], 0, "", "")
        replies = {"is-active": "active", "show": "0"}

        def fake_systemctl(*arguments: str) -> subprocess.CompletedProcess[str]:
            reply = replies.get(arguments[0], "")
            if arguments[0] == "show":
                replies["show"] = "1"  # the unit restarted itself while settling
            return subprocess.CompletedProcess(list(arguments), 0, reply + "\n", "")

        arguments = self.args("--node-settle-seconds", "0", "--node-ready-seconds", "1")
        with patch.object(rebuild, "run", return_value=ok), patch.object(rebuild, "systemctl", side_effect=fake_systemctl), \
                patch.object(rebuild, "listening", return_value=True):
            problems = rebuild.check_node(arguments, new, None, [], self.base / "p.O")
        self.assertEqual(problems, ["ostadix-node did not stay up and listening on port 7337 after the restart"])


def fake_systemctl(active: str = "active"):
    def systemctl(*arguments: str) -> subprocess.CompletedProcess[str]:
        reply = active if arguments[0] == "is-active" else ""
        return subprocess.CompletedProcess(list(arguments), 0, reply + "\n", "")
    return systemctl


class FlowTests(RebuildTestCase):
    def fake_updater(self, calls: list[list[str]], fail_on: str | None = None):
        def updater(args: argparse.Namespace, *arguments: str) -> dict:
            calls.append(list(arguments))
            if arguments[0] == "rollback":
                select(self.state, OLD)
                return {"current": OLD}
            rejected = self.state / rebuild.REJECTED
            if arguments[0] == "check":
                return {"candidate": COMMIT, "update_available": True,
                        **({"rejected": True} if rejected.exists() and COMMIT in rejected.read_text() else {})}
            profile = arguments[arguments.index("--profile") + 1]
            if profile == fail_on:
                raise rebuild.RebuildError(f"updater update failed: {profile} build failed")
            name = COMMIT if profile == "sealed" else f"{COMMIT}-fast"
            if not (self.state / "releases" / name).exists():
                make_release(self.state, name)
            select(self.state, name)
            return {"candidate": COMMIT, "current": name, "update_available": True, "profile": profile}
        return updater

    def setUp(self) -> None:
        super().setUp()
        make_release(self.state, OLD)
        select(self.state, OLD)
        for name, value in (("unit_loaded", True), ("ensure_toolchain", None)):
            patcher = patch.object(rebuild, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(rebuild, "systemctl", side_effect=fake_systemctl())
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_rebuild(self, *extra: str, check: list[str] | None = None, **patches) -> tuple[int, dict, list]:
        calls: list[list[str]] = []
        updater = patches.pop("updater", self.fake_updater(calls, patches.pop("fail_on", None)))
        with patch.object(rebuild, "updater", side_effect=updater), \
                patch.object(rebuild, "remembered_peers", return_value=patches.pop("peers", [])), \
                patch.object(rebuild, "probe", return_value=True), \
                patch.object(rebuild, "check_node", side_effect=patches.pop("check_node", None),
                             return_value=check or []) as checker, \
                patch.object(rebuild, "node_alive", return_value=patches.pop("node_alive", True)), \
                redirect_stderr(io.StringIO()):
            code, report = rebuild.rebuild(self.args(*extra))
        self.checker = checker
        return code, report, calls

    def test_fast_goes_live_then_sealed_follows_the_same_commit(self) -> None:
        code, report, calls = self.run_rebuild(peers=["peer"])
        self.assertEqual(code, 0)
        self.assertEqual(report["peers_answering_before"], ["peer"])
        self.assertEqual([call[0] for call in calls], ["check", "update", "update"])
        fast, sealed = calls[1], calls[2]
        self.assertEqual([fast[fast.index("--profile") + 1], sealed[sealed.index("--profile") + 1]], ["fast", "sealed"])
        for call in (fast, sealed):
            self.assertEqual(call[call.index("--commit") + 1], COMMIT)
            self.assertIn("--incremental", call)
            self.assertEqual(call[call.index("--keep-releases") + 1], "4")
        self.assertEqual(sealed[sealed.index("--expect-current") + 1], f"{COMMIT}-fast")
        self.assertNotIn("--expect-current", fast)
        pairs = [(c.args[1].name, c.args[2].name) for c in self.checker.call_args_list]
        self.assertEqual(pairs, [(f"{COMMIT}-fast", OLD), (COMMIT, f"{COMMIT}-fast")])
        self.assertEqual(os.readlink(self.shell / "octl"), str(self.state / "current/target/release/octl"))
        self.assertIn('"done"', (self.state / "rebuild/status.json").read_text())

    def test_shell_commands_are_linked_before_the_node_check(self) -> None:
        seen: list[str] = []

        def checking(args, new, old, baseline, probe_file):
            seen.append(os.readlink(self.shell / "octl"))
            return []

        code, _, _ = self.run_rebuild("--tiers", "fast", check_node=checking)
        self.assertEqual((code, seen), (0, [str(self.state / "current/target/release/octl")]))

    def test_node_failure_rolls_back_rejects_the_commit_and_skips_the_sealed_tier(self) -> None:
        code, report, calls = self.run_rebuild(check=["node did not come back"])
        self.assertEqual(code, 1)
        self.assertEqual([call[0] for call in calls], ["check", "update", "rollback"])
        self.assertEqual(report["rolled_back"]["reasons"], ["node did not come back"])
        self.assertEqual(rebuild.selected(self.state, "current").name, OLD)
        # The shell commands were linked before the node check, so they follow the rollback.
        self.assertIn(OLD, (self.shell / "octl").resolve().parts)
        # The list lives in the state directory, where the scheduled update reads it too.
        self.assertEqual((self.state / rebuild.REJECTED).read_text().split(), [COMMIT])
        self.assertFalse((self.state / "rebuild" / rebuild.ATTENTION).exists())
        code, report, calls = self.run_rebuild()
        self.assertEqual((code, [call[0] for call in calls]), (0, ["check"]))
        self.assertIn("stays skipped", report["skipped"])
        self.assertIn(str(self.state / rebuild.REJECTED), report["skipped"])
        code, report, calls = self.run_rebuild("--retry-rejected", fail_on="fast")
        self.assertEqual((code, [call[0] for call in calls]), (1, ["check", "update"]))
        # A retry that stops before its node checks leaves the commit rejected.
        self.assertEqual((self.state / rebuild.REJECTED).read_text().split(), [COMMIT])
        code, report, calls = self.run_rebuild("--retry-rejected")
        self.assertEqual((code, [call[0] for call in calls]), (0, ["check", "update", "update"]))
        for call in calls[1:]:
            self.assertEqual(call[call.index("--allow-rejected") + 1], COMMIT)
        self.assertEqual((self.state / rebuild.REJECTED).read_text().split(), [])
        self.assertEqual(report["no_longer_rejected"], COMMIT)

    def test_a_failed_rollback_stops_later_runs_until_someone_looks(self) -> None:
        def failing(args: argparse.Namespace, *arguments: str) -> dict:
            if arguments[0] == "rollback":
                raise rebuild.RebuildError("updater rollback failed: previous release failed its health check")
            return self.fake_updater([])(args, *arguments)

        code, report, _ = self.run_rebuild(check=["node did not come back"], updater=failing)
        self.assertEqual(code, 1)
        attention = self.state / "rebuild" / rebuild.ATTENTION
        self.assertIn("the rollback failed", json.loads(attention.read_text())["problem"])
        self.assertEqual(report["needs_attention"], str(attention))
        self.assertEqual((self.state / rebuild.REJECTED).read_text().split(), [COMMIT])
        self.assertIn('"rollback failed"', (self.state / "rebuild/status.json").read_text())
        with self.assertRaisesRegex(rebuild.RebuildError, "needing attention"):
            self.run_rebuild()

    def test_a_rollback_that_lands_anywhere_but_the_replaced_release_needs_attention(self) -> None:
        def daily_update_switched_during_the_check(args: argparse.Namespace, *arguments: str) -> dict:
            if arguments[0] == "rollback":
                # The daily update selected COMMIT meanwhile, so the swap restores COMMIT-fast.
                select(self.state, f"{COMMIT}-fast")
                return {"current": f"{COMMIT}-fast"}
            return self.fake_updater([])(args, *arguments)

        code, _, _ = self.run_rebuild("--tiers", "fast", check=["node did not come back"],
                                      updater=daily_update_switched_during_the_check)
        self.assertEqual(code, 1)
        problem = json.loads((self.state / "rebuild" / rebuild.ATTENTION).read_text())["problem"]
        self.assertIn(f"{COMMIT}-fast is selected, not {OLD}", problem)

    def test_rolling_back_to_a_release_that_ignores_rejections_needs_attention(self) -> None:
        scripts = self.state / "releases" / OLD / "scripts"
        scripts.mkdir()
        (scripts / rebuild.UPDATER.name).write_text("# an updater from before rejected commits\n")
        code, _, _ = self.run_rebuild(check=["node did not come back"])
        self.assertEqual(code, 1)
        self.assertEqual(rebuild.selected(self.state, "current").name, OLD)
        problem = json.loads((self.state / "rebuild" / rebuild.ATTENTION).read_text())["problem"]
        self.assertIn("stop ostadix-mcp-http-update.timer", problem)
        (self.state / "rebuild" / rebuild.ATTENTION).unlink()
        (self.state / rebuild.REJECTED).unlink()
        code, _, _ = self.run_rebuild("--tiers", "fast", check=["node did not come back"], node_alive=False)
        self.assertEqual(code, 1)
        problem = json.loads((self.state / "rebuild" / rebuild.ATTENTION).read_text())["problem"]
        # Every reason is reported, not only the first.
        self.assertIn("did not come back after the rollback", problem)
        self.assertIn("stop ostadix-mcp-http-update.timer", problem)
        (scripts / rebuild.UPDATER.name).write_text(rebuild.UPDATER.read_text())
        self.assertTrue(rebuild.knows_rejections(self.state / "releases" / OLD))

    def test_a_node_that_does_not_come_back_after_the_rollback_needs_attention(self) -> None:
        code, report, _ = self.run_rebuild(check=["node did not come back"], node_alive=False)
        self.assertEqual(code, 1)
        self.assertIn("did not come back after the rollback",
                      json.loads((self.state / "rebuild" / rebuild.ATTENTION).read_text())["problem"])

    def test_a_linking_error_still_runs_the_node_check(self) -> None:
        with patch.object(rebuild, "link_shell_commands", side_effect=PermissionError("read-only bin")):
            code, report, _ = self.run_rebuild("--tiers", "fast")
        self.assertEqual(code, 0)
        self.assertEqual(self.checker.call_count, 1)
        self.assertIn("read-only bin", report["shell_error"])

    def test_a_node_that_was_restarting_is_restarted_but_its_liveness_is_not_held_against_the_release(self) -> None:
        with patch.object(rebuild, "systemctl", side_effect=fake_systemctl("activating")) as systemctl, \
                patch.object(rebuild, "run", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                patch.object(rebuild, "node_alive", return_value=False), redirect_stderr(io.StringIO()):
            args = self.args()
            args.node_was_active, args.node_state = True, "activating"
            problems = rebuild.check_node(args, rebuild.selected(self.state, "current"), None, [], self.base / "p.O")
        self.assertEqual(problems, [])
        self.assertIn("restart", [c.args[0] for c in systemctl.call_args_list])

    def test_the_rollback_is_as_lenient_with_a_node_that_was_already_restarting(self) -> None:
        with patch.object(rebuild, "updater", side_effect=lambda *_: {"current": OLD}), \
                patch.object(rebuild, "node_alive", return_value=False), redirect_stderr(io.StringIO()):
            args = self.args()
            args.node_was_active, args.node_state = True, "activating"
            lenient = rebuild.roll_back(args, ["node did not come back"])
            args.node_state = "active"
            strict = rebuild.roll_back(args, ["node did not come back"])
        self.assertEqual((lenient["node_restarted"], lenient["node_alive"]), (True, False))
        self.assertEqual(strict["node_restarted"], False)

    def test_a_stopped_node_is_left_stopped(self) -> None:
        with patch.object(rebuild, "systemctl", side_effect=fake_systemctl("inactive")) as systemctl, \
                patch.object(rebuild, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
            code, _, calls = self.run_rebuild(check=["node did not come back"])
            args = self.args()
            args.node_was_active = False
            self.assertEqual(rebuild.check_node(args, rebuild.selected(self.state, "current"), None, [],
                                                self.base / "p.O"), [])
        self.assertEqual(code, 1)
        verbs = [c.args[0] for c in systemctl.call_args_list]
        self.assertNotIn("restart", verbs)

    def test_switch_and_rollback_use_the_scheduled_update_health_check(self) -> None:
        unit = {"--restart": "systemd-user", "--service-name": "ostadix-mcp-http",
                "--health-url": "http://127.0.0.1:8790/healthz"}
        with patch.object(rebuild, "scheduled_update_options", return_value=unit):
            code, report, calls = self.run_rebuild("--update-unit", rebuild.UPDATE_UNIT,
                                                   check=["node did not come back"])
        self.assertEqual(code, 1)
        self.assertEqual([call[0] for call in calls], ["check", "update", "rollback"])
        for call in calls[1:]:
            self.assertEqual(call[call.index("--health-url") + 1], "http://127.0.0.1:8790/healthz")
        self.assertEqual(report["mcp_restart"]["from_unit"], rebuild.UPDATE_UNIT)
        self.assertNotIn("warning", report["mcp_restart"])

    def test_a_run_without_a_known_health_address_says_so(self) -> None:
        _, report, _ = self.run_rebuild("--tiers", "fast")
        self.assertIn("default address", report["mcp_restart"]["warning"])

    def test_a_failure_reported_after_the_switch_still_checks_the_live_release(self) -> None:
        def switched_then_failed(args: argparse.Namespace, *arguments: str) -> dict:
            if arguments[0] == "check":
                return {"candidate": COMMIT, "update_available": True}
            make_release(self.state, f"{COMMIT}-fast")
            select(self.state, f"{COMMIT}-fast")
            raise rebuild.RebuildError("updater update failed: pruning trouble")

        code, _, _ = self.run_rebuild(updater=switched_then_failed)
        self.assertEqual(code, 1)
        self.assertEqual(self.checker.call_args.args[1].name, f"{COMMIT}-fast")
        self.assertIn("pruning trouble", (self.state / "rebuild/status.json").read_text())

    def test_a_switch_made_while_waiting_for_the_lock_is_checked(self) -> None:
        def scheduled_update_won(args: argparse.Namespace, *arguments: str) -> dict:
            if arguments[0] == "check":
                return {"candidate": COMMIT, "update_available": True}
            if not (self.state / "releases" / COMMIT).exists():
                make_release(self.state, COMMIT)  # the daily update built the sealed release meanwhile
            select(self.state, COMMIT)
            return {"candidate": COMMIT, "current": COMMIT, "update_available": False}

        code, _, _ = self.run_rebuild(updater=scheduled_update_won)
        self.assertEqual(code, 0)
        self.assertEqual(self.checker.call_args_list[0].args[1].name, COMMIT)

    def test_a_switch_made_while_the_first_check_waits_is_checked(self) -> None:
        calls: list[list[str]] = []
        normal = self.fake_updater(calls)

        def daily_update_finished_first(args: argparse.Namespace, *arguments: str) -> dict:
            if arguments[0] == "check" and not (self.state / "releases/daily").exists():
                make_release(self.state, "daily")
                select(self.state, "daily")
            return normal(args, *arguments)

        code, _, _ = self.run_rebuild(updater=daily_update_finished_first)
        self.assertEqual(code, 0)
        checked = [(c.args[1].name, c.args[2].name) for c in self.checker.call_args_list]
        self.assertEqual(checked[0], ("daily", OLD))
        self.assertEqual(checked[1], (f"{COMMIT}-fast", "daily"))

    def test_a_missing_node_unit_stops_before_any_build(self) -> None:
        with patch.object(rebuild, "unit_loaded", return_value=False), \
                patch.object(rebuild, "updater") as updater, self.assertRaises(rebuild.RebuildError):
            rebuild.rebuild(self.args())
        updater.assert_not_called()

    def test_the_updater_runs_from_a_private_copy_and_waits_for_the_lock(self) -> None:
        seen: list[Path] = []

        def checking(args: argparse.Namespace, *arguments: str) -> dict:
            seen.append(args.updater)
            return {"candidate": COMMIT, "update_available": False}

        self.run_rebuild("--dry-run", updater=checking)
        self.assertEqual(seen[0], self.state / "rebuild" / rebuild.UPDATER.name)
        self.assertEqual(seen[0].read_bytes(), rebuild.UPDATER.read_bytes())
        args = self.args()
        args.updater = seen[0]
        with patch.object(rebuild, "run", return_value=subprocess.CompletedProcess([], 0, "{}", "")) as run:
            rebuild.updater(args, "check")
        self.assertEqual(run.call_args.args[0][2:6], ["--state-dir", str(self.state), "--wait-for-lock", "check"])

    def test_a_failed_fast_build_stops_the_run(self) -> None:
        code, report, calls = self.run_rebuild(fail_on="fast")
        self.assertEqual((code, [call[0] for call in calls]), (1, ["check", "update"]))
        self.assertIn("fast build failed", report["tiers"][0]["error"])
        self.assertEqual(rebuild.selected(self.state, "current").name, OLD)

    def test_dry_run_only_checks(self) -> None:
        calls: list[list[str]] = []

        def checking(args: argparse.Namespace, *arguments: str) -> dict:
            calls.append(list(arguments))
            return {"candidate": COMMIT, "update_available": True}

        code, _, _ = self.run_rebuild("--dry-run", updater=checking)
        self.assertEqual(code, 0)
        self.assertEqual(calls, [["check", "--profile", "fast"], ["check", "--profile", "sealed"]])
        self.assertFalse(self.shell.exists())

    def test_a_second_concurrent_run_is_refused(self) -> None:
        (self.state / "rebuild").mkdir()
        with rebuild.exclusive(self.state / "rebuild/rebuild.lock"):
            with self.assertRaises(rebuild.RebuildError):
                rebuild.rebuild(self.args())

    def test_a_refused_second_run_leaves_the_running_one_status_alone(self) -> None:
        (self.state / "rebuild").mkdir()
        status = self.state / "rebuild/status.json"
        status.write_text('{"phase": "fast update"}\n')
        with rebuild.exclusive(self.state / "rebuild/rebuild.lock"), redirect_stderr(io.StringIO()):
            code = rebuild.main(["--state-dir", str(self.state), "--update-unit", ""])
        self.assertEqual((code, json.loads(status.read_text())["phase"]), (1, "fast update"))

    def test_an_early_failure_is_written_to_the_status_file(self) -> None:
        with patch.object(rebuild, "unit_loaded", return_value=False), redirect_stderr(io.StringIO()):
            code = rebuild.main(["--state-dir", str(self.state), "--update-unit", ""])
        self.assertEqual(code, 1)
        status = json.loads((self.state / "rebuild/status.json").read_text())
        self.assertEqual(status["phase"], "failed")
        self.assertIn("not a loaded systemd user unit", status["error"])

    def test_option_validation(self) -> None:
        for bad in (["--tiers", "fast,fast"], ["--tiers", "turbo"], ["--keep-releases", "1"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.args(*bad)
        self.assertIsNone(self.args("--shell-bin", "").shell_bin)


FIXTURE_INSTALLER = textwrap.dedent('''\
    import os, sys
    from pathlib import Path
    root = Path(sys.argv[sys.argv.index("--root") + 1])
    server = root / "mcp/ostadix_lang_mcp_server/target/release/ostadix-mcp"
    if "--build-runtime" in sys.argv:
        for path in (root / "target/release/O", root / "target/release/octl", server):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("#!/bin/sh\\nexit 0\\n")
            path.chmod(0o755)
    assert server.exists()
''')


class EndToEndTests(RebuildTestCase):
    """The orchestrator driving the real updater against a local Git fixture."""

    def git(self, *arguments: str) -> str:
        result = subprocess.run(["git", "-C", str(self.repo), *arguments], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def updater(self, *arguments: str) -> dict:
        result = subprocess.run([sys.executable, str(rebuild.UPDATER), "--state-dir", str(self.state), *arguments],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def two_commits(self) -> tuple[str, str]:
        self.repo = self.base / "developer"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "backends").mkdir()
        (self.repo / "backends/.keep").write_text("")
        (self.repo / "scripts/setup_ostadix_mcp_http.sh").write_text(
            '#!/bin/sh\nexec python3 "$(dirname "$0")/fixture_installer.py" "$@"\n')
        (self.repo / "scripts/fixture_installer.py").write_text(FIXTURE_INSTALLER)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Rebuild fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "first")
        first = self.git("rev-parse", "HEAD")
        self.updater("update", "--repo", str(self.repo), "--branch", "main")
        (self.repo / "version").write_text("second")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "second")
        return first, self.git("rev-parse", "HEAD")

    def test_fast_then_sealed_release_of_the_new_commit_with_shell_links(self) -> None:
        _, second = self.two_commits()
        with redirect_stderr(io.StringIO()):
            code, report = rebuild.rebuild(self.args("--restart", "none", "--node-service", ""))
        self.assertEqual(code, 0, json.dumps(report, indent=2))
        self.assertEqual(rebuild.selected(self.state, "current").name, second)
        self.assertEqual(rebuild.selected(self.state, "previous").name, f"{second}-fast")
        self.assertEqual([tier["current"] for tier in report["tiers"]], [f"{second}-fast", second])
        self.assertEqual(os.readlink(self.shell / "octl"), str(self.state / "current/target/release/octl"))
        self.assertTrue((self.state / "incremental/fast/checkout").is_dir())
        self.assertTrue((self.state / "incremental/sealed/checkout").is_dir())

    def test_the_scheduled_update_never_brings_back_a_rejected_commit(self) -> None:
        first, second = self.two_commits()
        with patch.object(rebuild, "unit_loaded", return_value=True), \
                patch.object(rebuild, "systemctl", side_effect=fake_systemctl()), \
                patch.object(rebuild, "node_alive", return_value=True), \
                patch.object(rebuild, "remembered_peers", return_value=[]), \
                patch.object(rebuild, "check_node", return_value=["peer x answers only the previous release"]), \
                redirect_stderr(io.StringIO()):
            code, report = rebuild.rebuild(self.args("--restart", "none"))
        self.assertEqual(code, 1, json.dumps(report, indent=2))
        self.assertEqual(rebuild.selected(self.state, "current").name, first)
        # What the daily timer runs: the selected release's updater, plain update.
        result = self.updater("update")
        self.assertEqual((result["rejected"], result["update_available"]), (True, False))
        self.assertEqual(rebuild.selected(self.state, "current").name, first)
        # A newer commit is built as usual.
        (self.repo / "version").write_text("third")
        self.git("commit", "-q", "-am", "third")
        self.updater("update")
        self.assertEqual(rebuild.selected(self.state, "current").name, self.git("rev-parse", "HEAD"))
        self.assertNotEqual(second, self.git("rev-parse", "HEAD"))


class FakeSubprocess(types.ModuleType):
    """Stands in for subprocess inside the entry point's Python block."""

    def __init__(self, active: str) -> None:
        super().__init__("subprocess")
        self.active, self.calls = active, []

    def run(self, argv: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        reply = ""
        if argv[:3] == ["systemctl", "--user", "is-active"]:
            reply = self.active
        elif argv[:3] == ["systemctl", "--user", "show"]:
            reply = "PATH=/usr/bin:/bin CARGO_BUILD_JOBS=1"
        return subprocess.CompletedProcess(argv, 0, reply + "\n", "")


class EntryPointTests(unittest.TestCase):
    def run_block(self, active: str, *, locked: bool = False, cgroup: str = "0::/user.slice/user@1000.service/x",
                  inline: bool = False) -> tuple[str, FakeSubprocess]:
        source = (ROOT / "scripts/ostadix_rebuild.O").read_text()
        block = source.split("python" + chr(94) + "(\n", 1)[1].rsplit(")_python\n", 1)[0]
        fake = FakeSubprocess(active)
        with tempfile.TemporaryDirectory() as temporary:
            scripts = Path(temporary) / "scripts"
            scripts.mkdir()
            (scripts / "ostadix_rebuild.py").write_text("")
            state = Path(temporary) / "state"
            environment = {"OSTADIX_REBUILD_SCRIPTS": str(scripts), "OSTADIX_REBUILD_STATE": str(state),
                           "XDG_RUNTIME_DIR": "/run/user/1000", "OSTADIX_REBUILD_INLINE": "1" if inline else ""}
            which = {"git": "/usr/bin/git", "rustup": "/usr/bin/rustup", "systemd-run": "/usr/bin/systemd-run"}
            real_read_text = Path.read_text

            def read_text(path: Path, *args, **kwargs) -> str:
                return cgroup if str(path) == "/proc/self/cgroup" else real_read_text(path, *args, **kwargs)

            holder = None
            if locked:
                (state / "rebuild").mkdir(parents=True)
                holder = rebuild.exclusive(state / "rebuild/rebuild.lock")
                holder.__enter__()
            try:
                with patch.dict(os.environ, environment), patch.dict(sys.modules, {"subprocess": fake}), \
                        patch("shutil.which", side_effect=which.get), patch("pathlib.Path.exists", return_value=True), \
                        patch("pathlib.Path.read_text", read_text):
                    namespace: dict = {}
                    exec(compile(block, "ostadix_rebuild.O", "exec"), namespace)
            finally:
                if holder is not None:
                    holder.__exit__(None, None, None)
        return namespace["__oval_result__"], fake

    def test_entry_point_launches_the_orchestrator_as_its_own_unit(self) -> None:
        result, fake = self.run_block("inactive")
        launch = next(call for call in fake.calls if call[0] == "systemd-run")
        self.assertEqual(launch[1:5], ["--user", "--unit", "ostadix-rebuild", "--collect"])
        self.assertIn("CARGO_BUILD_JOBS=1", launch)
        self.assertIn("XDG_RUNTIME_DIR=/run/user/1000", launch)
        self.assertTrue(launch[launch.index("--state-dir") - 1].endswith("ostadix_rebuild.py"))
        self.assertIn("started ostadix-rebuild.service", result)

    def test_entry_point_never_starts_a_second_run(self) -> None:
        result, fake = self.run_block("active")
        self.assertFalse(any(call[0] == "systemd-run" for call in fake.calls))
        self.assertIn("already running", result)

    def test_entry_point_sees_a_rebuild_started_any_other_way(self) -> None:
        result, fake = self.run_block("inactive", locked=True)
        self.assertEqual(fake.calls, [])
        self.assertIn("already running", result)

    def test_entry_point_never_runs_inline_inside_the_mcp_service(self) -> None:
        mcp = "0::/user.slice/user@1000.service/app.slice/ostadix-mcp-http.service"
        result, fake = self.run_block("inactive", cgroup=mcp, inline=True)
        self.assertEqual(fake.calls, [])
        self.assertIn("not running inline inside the MCP service", result)
        result, fake = self.run_block("inactive", inline=True)
        self.assertTrue(fake.calls[0][1].endswith("ostadix_rebuild.py"))
        self.assertNotIn("systemd-run", [call[0] for call in fake.calls])

    def test_entry_point_block_avoids_text_that_o_would_interpret(self) -> None:
        source = (ROOT / "scripts/ostadix_rebuild.O").read_text()
        opener, closer = "python" + chr(94) + "(\n", ")_python\n"
        block = source.split(opener, 1)[1].rsplit(closer, 1)[0]
        # O splices dollar names and would read delimiter-shaped text as nested blocks.
        self.assertNotIn(chr(36), block)
        self.assertEqual(re.findall(r"[A-Za-z0-9_]\^\(|\)_[A-Za-z]", block), [])
        compile(block, "ostadix_rebuild.O", "exec")
        self.assertIn("ostadix_rebuild.py", block)
        self.assertIn("systemd-run", block)


if __name__ == "__main__":
    unittest.main()
