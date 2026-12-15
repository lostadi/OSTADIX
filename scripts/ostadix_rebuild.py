#!/usr/bin/env python3
"""Bring this machine's MCP, mesh node and shell commands up to the latest commit.

One run, normally started by scripts/ostadix_rebuild.O:

1. Probe every remembered mesh peer with the selected release's octl, so later
   checks compare against what worked before anything changed.
2. Fetch once to fix the commit every tier builds, and install the Rust
   channel that commit pins if rustup lacks it. A commit listed in
   STATE/rejected-commits is skipped; --retry-rejected builds it, and it leaves
   the list once its node checks pass.
3. Fast tier: the MCP updater builds that commit with --incremental --profile
   fast (no LTO, incremental rustc) in its long-lived fast checkout, smokes it,
   and switches the MCP with its health check and automatic restore.
4. After every switch, the runtime commands in --shell-bin become links into
   state/current (once; from then on they follow every switch and rollback),
   and the mesh node is checked: a disposable loopback node smoke with the
   new binaries, a probe of every peer that answered before (a failure counts
   only while the previous octl still reaches that peer, each probed twice),
   a node restart, and a liveness check. Any failure adds the commit to
   STATE/rejected-commits, which every update honours, and rolls the MCP and
   the node back. If that rollback fails, lands on another release, or restores
   one whose updater ignores the list, state/rebuild/needs-attention.json stops
   later runs until someone removes it.
5. Sealed tier: the same commit is built incrementally with the repository's
   release profile. It replaces the fast release only while that fast release
   is still selected, and step 4 repeats after that switch.

The updater runs from a private copy in state/rebuild, so pruning or a moving
checkout cannot remove the code a later rollback needs, and it waits for any
other update or rollback to finish. Restart options not given on the command
line come from the scheduled update's unit (ostadix-mcp-http-update.service),
so the MCP is restarted and health-checked on the address this host actually
serves. A node unit that was not running is left stopped.

Example:
  python3 scripts/ostadix_rebuild.py --state-dir ~/.local/share/ostadix-mcp/state
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
UPDATER = HERE / "update_ostadix_mcp_http.py"
SERVER = Path("mcp/ostadix_lang_mcp_server/target/release/ostadix-mcp")
PROBE_TEXT = "ostadix-rebuild-probe"
PROBE_SOURCE = "O^(\nbash^(\necho " + PROBE_TEXT + "\n)_bash\n)_O\n"
TIERS = ("fast", "sealed")
UPDATE_UNIT = "ostadix-mcp-http-update.service"
REJECTED = "rejected-commits"  # in the state directory; the updater reads it too
ATTENTION = "needs-attention.json"  # in state/rebuild; blocks later runs
TOOLCHAIN_CHANNEL = re.compile(r'(?m)^\s*channel\s*=\s*"([^"\n]+)"')
RESTART_FLAGS = ("--restart", "--service-name", "--health-url", "--health-timeout")
RESTART_CHOICES = ("none", "systemd-user", "systemd", "launchd")
RUNNING = ("active", "activating", "reloading")
DEFAULT_SERVICE = "ostadix-mcp-http"  # what the updater restarts when no --service-name is given


class RebuildError(RuntimeError):
    pass


class AlreadyRunning(RebuildError):
    pass


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(message: str) -> None:
    print(f"[{stamp()}] {message}", file=sys.stderr, flush=True)


def tail(result: subprocess.CompletedProcess[str], limit: int = 1500) -> str:
    return ((result.stderr or "") + (result.stdout or "")).strip()[-limit:]


def run(argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
        timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, cwd=cwd, env=env, text=True, capture_output=True,
                              check=False, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        # The partial output of a timed-out child is bytes even in text mode.
        output = error.stdout.decode(errors="replace") if isinstance(error.stdout, bytes) else error.stdout or ""
        return subprocess.CompletedProcess(argv, 124, output, f"no answer within {timeout} s")
    except OSError as error:
        return subprocess.CompletedProcess(argv, 127, "", str(error))


def selected(state: Path, name: str) -> Path | None:
    link = state / name
    return link.resolve(strict=True) if link.is_symlink() else None


def release_env(release: Path) -> dict[str, str]:
    environment = os.environ.copy()
    environment.update(O_LANG_ROOT=str(release), O_BACKENDS_DIR=str(release / "backends"))
    environment["PATH"] = f"{release / 'target/release'}{os.pathsep}{environment.get('PATH', '')}"
    return environment


def scheduled_update_options(unit: str, state: Path, service: str | None = None) -> dict[str, str]:
    """The restart options this host's scheduled MCP update passes to the updater,
    if that update manages this state directory (and the given MCP service)."""
    shown = run(["systemctl", "--user", "show", unit, "--property=ExecStart", "--value"])
    if shown.returncode:
        return {}
    for command in re.findall(r"argv\[\]=(.*?)(?: ;|$)", shown.stdout, re.M):
        try:
            argv = shlex.split(command)
        except ValueError:
            continue
        if not any(Path(word).name == UPDATER.name for word in argv):
            continue
        options: dict[str, str] = {}
        for index, word in enumerate(argv):
            name, equals, value = word.partition("=")
            if name in RESTART_FLAGS + ("--state-dir",):
                if equals:
                    options[name] = value
                elif index + 1 < len(argv):
                    options[name] = argv[index + 1]
        default_state = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))) / "ostadix-mcp-http"
        if Path(options.pop("--state-dir", None) or default_state).expanduser().resolve() != state:
            continue
        if service and unit_name(options.get("--service-name", DEFAULT_SERVICE)) != unit_name(service):
            continue
        return options
    return {}


def unit_name(name: str) -> str:
    return name.strip().removesuffix(".service")


def resolve_restart_options(args: argparse.Namespace) -> dict[str, str]:
    """Fill the restart options not given here from the scheduled update's unit,
    so a rebuild restarts and health-checks the MCP the way the daily update does."""
    found = scheduled_update_options(args.update_unit, args.state_dir, args.mcp_service) if args.update_unit else {}
    if args.restart is None:
        args.restart = found.get("--restart") if found.get("--restart") in RESTART_CHOICES else "systemd-user"
    if args.mcp_service is None:
        args.mcp_service = found.get("--service-name", DEFAULT_SERVICE)
    if args.health_url is None:
        args.health_url = found.get("--health-url")
    if args.health_timeout is None and found.get("--health-timeout"):
        try:
            args.health_timeout = float(found["--health-timeout"])
        except ValueError:
            pass
    return found


def restart_arguments(args: argparse.Namespace) -> list[str]:
    arguments = ["--restart", args.restart]
    if args.mcp_service:
        arguments += ["--service-name", args.mcp_service]
    if args.health_url:
        arguments += ["--health-url", args.health_url]
    if args.health_timeout:
        arguments += ["--health-timeout", str(args.health_timeout)]
    return arguments


def updater(args: argparse.Namespace, *arguments: str) -> dict:
    # --wait-for-lock: queue behind a scheduled update instead of failing or racing it.
    result = run([sys.executable, str(args.updater), "--state-dir", str(args.state_dir), "--wait-for-lock",
                  *arguments])
    if result.stderr.strip():
        log("updater: " + result.stderr.strip()[-4000:])
    if result.returncode:
        raise RebuildError(f"updater {arguments[0]} failed: {tail(result)}")
    return json.loads(result.stdout)


def remembered_peers(release: Path) -> list[str]:
    result = run([str(release / "target/release/o-cli"), "node", "list"], cwd=release, env=release_env(release))
    if result.returncode:
        log(f"could not list mesh peers: {tail(result)}")
        return []
    try:
        entries = json.loads(result.stdout)
    except ValueError:
        log("mesh peer list was not JSON; skipping peer probes")
        return []
    return sorted({entry["node_id"] for entry in entries
                   if isinstance(entry, dict) and entry.get("remembered") and entry.get("node_id")})


def probe(release: Path, peer: str, probe_file: Path, deadline: int) -> bool:
    """Run a one-line bash document on peer through this release's octl."""
    result = run([str(release / "target/release/octl"), "node", "run", str(probe_file), "--node", peer,
                  "--deadline-seconds", str(deadline)],
                 cwd=probe_file.parent, env=release_env(release), timeout=deadline + 120)
    if result.returncode:
        return False
    try:
        outcome = json.loads(result.stdout).get("outcome") or {}
    except (ValueError, AttributeError):
        return False
    value = ((outcome.get("value") or {}).get("v") or {}).get("utf8", "")
    return outcome.get("status") == "succeeded" and PROBE_TEXT in str(value)


def systemctl(*arguments: str) -> subprocess.CompletedProcess[str]:
    return run(["systemctl", "--user", *arguments])


def listening(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            return True
    except OSError:
        return False


def node_alive(args: argparse.Namespace) -> bool:
    """The node must come up, listen, and still be the same process after settling."""
    deadline = time.monotonic() + args.node_ready_seconds
    while True:
        if systemctl("is-active", args.node_service).stdout.strip() == "active" and listening(args.node_port):
            break
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)
    restarts = systemctl("show", "--property=NRestarts", "--value", args.node_service).stdout.strip()
    time.sleep(args.node_settle_seconds)
    return (systemctl("is-active", args.node_service).stdout.strip() == "active" and listening(args.node_port)
            and systemctl("show", "--property=NRestarts", "--value", args.node_service).stdout.strip() == restarts)


def answers(args: argparse.Namespace, release: Path, peer: str, probe_file: Path) -> bool:
    """A peer answers if one probe succeeds, or a second one after a short pause."""
    if probe(release, peer, probe_file, args.peer_deadline):
        return True
    time.sleep(args.peer_retry_seconds)
    return probe(release, peer, probe_file, args.peer_deadline)


def check_node(args: argparse.Namespace, new: Path, old: Path | None, baseline: list[str],
               probe_file: Path) -> list[str]:
    """Return the reasons this release must not keep running the mesh node."""
    smoke = run([sys.executable, str(new / "scripts/smoke_ostadix_mcp_node.py"), "--root", str(new),
                 "--binary", str(new / SERVER), "--runtime-bin-dir", str(new / "target/release")],
                cwd=new, env=release_env(new))
    if smoke.returncode:
        return [f"disposable loopback node smoke failed: {tail(smoke)}"]
    problems = []
    for peer in baseline:
        if answers(args, new, peer, probe_file):
            continue
        if old is not None and answers(args, old, peer, probe_file):
            problems.append(f"peer {peer} answers the previous release's octl but not the new one")
        else:
            log(f"peer {peer} no longer answers either release; not counted against this release")
    if problems:
        return problems
    if not args.node_was_active:
        log(f"{args.node_service} was not running when this run started; leaving it stopped")
        return []
    restart = systemctl("restart", args.node_service)
    if restart.returncode:
        return [f"node restart failed: {tail(restart)}"]
    if not node_alive(args):
        if args.node_state != "active":
            log(f"{args.node_service} was {args.node_state} before this run, not active; its liveness after "
                "the restart is not counted against this release")
            return []
        return [f"{args.node_service} did not stay up and listening on port {args.node_port} after the restart"]
    return []


def roll_back(args: argparse.Namespace, reasons: list[str]) -> dict:
    log("rolling back: " + "; ".join(reasons))
    result = updater(args, "rollback", *restart_arguments(args))
    if args.node_service and args.node_was_active:
        restart = systemctl("restart", args.node_service)
        result["node_alive"] = restart.returncode == 0 and node_alive(args)
        # A node that was not active before this run is not this run's to fix.
        result["node_restarted"] = result["node_alive"] or args.node_state != "active"
    return result


def link_shell_commands(state: Path, shell_bin: Path, backups: Path) -> dict:
    """Point each runtime command at state/current, keeping whatever it replaces."""
    through_current = state / "current" / "target/release"
    names = sorted(entry.name for entry in through_current.resolve(strict=True).iterdir()
                   if entry.is_file() and not entry.is_symlink() and os.access(entry, os.X_OK))
    shell_bin.mkdir(parents=True, exist_ok=True)
    linked: list[str] = []
    backup: Path | None = None
    for name in names:
        link, target = shell_bin / name, through_current / name
        if link.is_symlink() and os.readlink(link) == str(target):
            continue
        if link.exists() and not link.is_file():
            log(f"left {link} alone: it is not a file or link")
            continue
        if link.is_symlink() or link.exists():
            if backup is None:
                backup = backups / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                backup.mkdir(mode=0o700, parents=True)
            if link.is_symlink():
                os.symlink(os.readlink(link), backup / name)
            else:
                try:
                    os.link(link, backup / name)
                except OSError:
                    shutil.copy2(link, backup / name)
        temporary = shell_bin / f".{name}.ostadix-rebuild"
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(target)
        os.replace(temporary, link)
        linked.append(name)
    return {"linked": linked, "backup": str(backup) if backup else None}


def unit_loaded(name: str) -> bool:
    return systemctl("show", "--property=LoadState", "--value", name).stdout.strip() == "loaded"


def ensure_toolchain(state: Path, commit: str) -> str | None:
    """Install the Rust channel that the commit being built pins, when rustup lacks it."""
    shown = run(["git", "--git-dir", str(state / "repository.git"), "show", f"{commit}:rust-toolchain.toml"])
    match = TOOLCHAIN_CHANNEL.search(shown.stdout) if shown.returncode == 0 else None
    if match is None:
        return None
    channel = match.group(1)
    rustup = shutil.which("rustup") or str(Path.home() / ".cargo/bin/rustup")
    listed = run([rustup, "toolchain", "list"])
    if listed.returncode:
        raise RebuildError(f"rustup is needed to build {commit}: {tail(listed)}")
    names = [line.split()[0] for line in listed.stdout.splitlines() if line.strip()]
    if not any(name == channel or name.startswith(channel + "-") for name in names):
        log(f"installing Rust {channel} for {commit}")
        installed = run([rustup, "toolchain", "install", channel, "--profile", "minimal"])
        if installed.returncode:
            raise RebuildError(f"could not install Rust {channel}: {tail(installed)}")
    return channel


def set_rejected(state: Path, commit: str, rejected: bool) -> None:
    path = state / REJECTED
    lines = path.read_text().splitlines() if path.exists() else []
    kept = [line for line in lines if line.split()[:1] != [commit]]
    write_text(path, "".join(line + "\n" for line in kept + ([commit] if rejected else [])))


def knows_rejections(release: Path | None) -> bool:
    """Whether the release's own updater, which the daily update runs, honours rejected-commits."""
    try:
        return release is None or REJECTED in (release / "scripts" / UPDATER.name).read_text()
    except OSError:
        return True  # without an updater there is no daily update to select anything


def link_quietly(state: Path, shell_bin: Path, work: Path, report: dict) -> None:
    try:
        report["shell"] = link_shell_commands(state, shell_bin, work / "shell-backups")
    except OSError as error:
        report["shell_error"] = str(error)
        log(f"could not link the shell commands: {error}")


def release_commit(release: Path) -> str:
    try:
        receipt = json.loads((release / ".ostadix-mcp-release.json").read_text(encoding="utf-8"))
        return receipt.get("source_commit", receipt.get("commit", release.name))
    except (OSError, ValueError, AttributeError):
        return release.name.removesuffix("-fast")


@contextmanager
def exclusive(path: Path):
    with path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise AlreadyRunning("another rebuild is already running") from error
        yield


def write_text(path: Path, value: str) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(value)
    os.replace(temporary, path)


def write_json(path: Path, value: dict) -> None:
    write_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


def write_status(path: Path, **values: object) -> None:
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(json.dumps(dict(values, pid=os.getpid(), updated=stamp()), sort_keys=True) + "\n")
    os.replace(temporary, path)


def after_switch(args: argparse.Namespace, state: Path, work: Path, new: Path, old: Path | None,
                 baseline: list[str], probe_file: Path, report: dict) -> bool:
    """Link the shell commands, then keep the switch only if the mesh node passes."""
    if args.shell_bin:
        # Link first, so a node unit that runs a linked command restarts on
        # the new binary and a rollback moves every command back with it.
        # A linking problem is reported but never skips the node checks.
        link_quietly(state, args.shell_bin, work, report)
    if not args.node_service:
        return True
    write_status(work / "status.json", phase="node check", release=new.name)
    problems = check_node(args, new, old, baseline, probe_file)
    commit = release_commit(new)
    if not problems:
        if commit == args.allow_rejected:
            # A retried commit leaves the list only once its node checks pass.
            set_rejected(state, commit, False)
            report["no_longer_rejected"] = commit
        return True
    # Record the rejection first: whatever the rollback does, no update (this
    # script's or the scheduled one) may select this commit again.
    set_rejected(state, commit, True)
    troubles: list[str] = []
    try:
        restored = roll_back(args, problems)
        if not restored.get("node_restarted", True):
            troubles.append("the node did not come back after the rollback")
    except RebuildError as error:
        restored = {"error": str(error)}
        troubles.append(f"the rollback failed: {error}")
    now = selected(state, "current")
    if not troubles and (old is None or now != old):
        # The rollback waited for the lock; an update that ran meanwhile can
        # leave a release other than the one this switch replaced.
        troubles.append(f"after the rollback {now.name if now else 'no release'} is selected, "
                        f"not {old.name if old else 'the release before the switch'}")
    if not knows_rejections(now):
        troubles.append(f"{now.name} predates rejected-commits, and the daily update runs its updater, so that "
                        f"update can still select a release without these checks, {commit} included: stop "
                        "ostadix-mcp-http-update.timer until a newer commit lands, then remove this file")
    trouble = "; ".join(troubles) or None
    report["rolled_back"] = {"release": new.name, "reasons": problems, "result": restored}
    if trouble:
        # Fail closed: later runs stop until someone has looked at this host.
        write_json(work / ATTENTION, {"release": new.name, "commit": commit, "reasons": problems,
                                      "problem": trouble, "at": stamp()})
        report["needs_attention"] = str(work / ATTENTION)
    write_status(work / "status.json", phase="rollback failed" if trouble else "rolled back", release=new.name)
    return False


def rebuild(args: argparse.Namespace) -> tuple[int, dict]:
    state = args.state_dir
    work = state / "rebuild"
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    status = work / "status.json"
    report: dict = {"started": stamp(), "tiers": []}
    found = resolve_restart_options(args)
    report["mcp_restart"] = {"restart": args.restart, "service": args.mcp_service, "health_url": args.health_url,
                             "from_unit": args.update_unit if found else None}
    if args.restart != "none" and not args.health_url:
        report["mcp_restart"]["warning"] = ("no --health-url given or found in the scheduled update's unit; "
                                            "the updater checks its default address")
        log(report["mcp_restart"]["warning"])
    with exclusive(work / "rebuild.lock"):
        attention = work / ATTENTION
        if attention.exists() and not args.dry_run:
            raise RebuildError(f"an earlier run left this host needing attention: {attention.read_text().strip()} "
                               f"-- remove {attention} once the MCP and the mesh node are healthy")
        # Run the updater from a private copy: pruning or a moving checkout
        # must never remove the code that a later rollback needs.
        args.updater = work / UPDATER.name
        shutil.copy2(UPDATER, args.updater)
        args.node_was_active, args.node_state = False, "inactive"
        if args.node_service:
            if not args.dry_run and not unit_loaded(args.node_service):
                raise RebuildError(f"{args.node_service} is not a loaded systemd user unit; "
                                   "pass --node-service '' to skip the mesh node steps")
            args.node_state = systemctl("is-active", args.node_service).stdout.strip()
            args.node_was_active = args.node_state in RUNNING
        probe_file = work / "probe.O"
        probe_file.write_text(PROBE_SOURCE)
        before = selected(state, "current")
        baseline: list[str] = []
        if args.node_service and args.peer_probes and before is not None:
            write_status(status, phase="probing peers")
            baseline = [peer for peer in remembered_peers(before)
                        if probe(before, peer, probe_file, args.peer_deadline)]
        report["peers_answering_before"] = baseline
        commit = None
        if not args.dry_run:
            # One check fixes the commit that every tier builds.
            write_status(status, phase="fetching")
            checked = updater(args, "check", "--profile", args.tiers[0])
            commit = checked.get("candidate")
            report["commit"] = commit
            # The check may have waited behind the daily update; a release it
            # selected meanwhile gets the node checks before anything else.
            now = selected(state, "current")
            if now is not None and now != before:
                if not after_switch(args, state, work, now, before, baseline, probe_file, report):
                    return 1, report
            if checked.get("rejected"):
                rejected_path = state / REJECTED
                if not args.retry_rejected:
                    report["skipped"] = (f"{commit} failed its node checks in an earlier run and stays skipped "
                                         f"until a newer commit lands; pass --retry-rejected or remove it from "
                                         f"{rejected_path} to try it again")
                    log(report["skipped"])
                    if args.shell_bin and before is not None:
                        link_quietly(state, args.shell_bin, work, report)
                    write_status(status, phase="done", skipped=commit, current=before.name if before else "")
                    report["finished"] = stamp()
                    return 0, report
                # The entry stays until the node checks pass, so a run that stops
                # early never leaves the commit selectable by the daily update.
                args.allow_rejected = commit
                log(f"trying {commit} again although an earlier run rejected it")
            report["rust"] = ensure_toolchain(state, commit)
        done: list[str] = []
        for tier in args.tiers:
            current = selected(state, "current")
            if args.dry_run:
                options = ["check", "--profile", tier]
            else:
                options = ["update", "--incremental", "--profile", tier, "--keep-releases", str(args.keep_releases),
                           "--commit", commit]
                if args.allow_rejected:
                    options += ["--allow-rejected", args.allow_rejected]
                if tier == "sealed" and "fast" in done:
                    # Replace the fast release only while it is still selected.
                    if current is None or current.name not in {commit, f"{commit}-fast"}:
                        report["tiers"].append({"profile": tier, "skipped": "the fast tier did not select its commit"})
                        continue
                    options += ["--expect-current", current.name]
                options += restart_arguments(args)
            write_status(status, phase=f"{tier} update", commit=commit)
            try:
                result = updater(args, *options)
            except RebuildError as error:
                report["tiers"].append({"profile": tier, "error": str(error)})
                after = selected(state, "current")
                # A failure reported after the switch still leaves the new
                # release live, so it gets the same checks before stopping.
                if after is not None and after != current and not args.dry_run:
                    after_switch(args, state, work, after, current, baseline, probe_file, report)
                write_status(status, phase="failed", tier=tier, error=str(error)[-500:])
                return 1, report
            report["tiers"].append(result)
            done.append(tier)
            after = selected(state, "current")
            # current was read before the updater waited for the lock, so a
            # switch made meanwhile by the scheduled update is checked too.
            if after is not None and after != current and not args.dry_run:
                if not after_switch(args, state, work, after, current, baseline, probe_file, report):
                    return 1, report
            elif args.shell_bin and not args.dry_run and after is not None:
                link_quietly(state, args.shell_bin, work, report)
        write_status(status, phase="done", current=(selected(state, "current") or Path("")).name)
        report["finished"] = stamp()
        return 0, report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".local/share/ostadix-mcp/state")
    parser.add_argument("--tiers", default="fast,sealed",
                        help="comma-separated tiers to run in order: fast, sealed (default: fast,sealed)")
    parser.add_argument("--keep-releases", type=int, default=4,
                        help="passed to the updater: keep current, previous and the newest releases up to N")
    parser.add_argument("--update-unit", default=UPDATE_UNIT,
                        help="systemd user unit of the scheduled MCP update; the --restart, --service-name, "
                             "--health-url and --health-timeout it passes fill the options not given here "
                             "(empty skips; otherwise systemd-user, ostadix-mcp-http and the updater's defaults)")
    parser.add_argument("--restart", choices=RESTART_CHOICES)
    parser.add_argument("--mcp-service")
    parser.add_argument("--health-url")
    parser.add_argument("--health-timeout", type=float)
    parser.add_argument("--node-service", default="ostadix-node",
                        help="systemd user unit of the mesh node; empty skips every node step")
    parser.add_argument("--node-port", type=int, default=7337)
    parser.add_argument("--node-ready-seconds", type=float, default=60.0)
    parser.add_argument("--node-settle-seconds", type=float, default=10.0)
    parser.add_argument("--peer-deadline", type=int, default=120,
                        help="seconds a peer probe may take before that peer counts as not answering")
    parser.add_argument("--peer-retry-seconds", type=float, default=10.0,
                        help="pause before probing a silent peer a second time")
    parser.add_argument("--no-peer-probes", dest="peer_probes", action="store_false",
                        help="do not run the one-line probe document on remembered mesh peers")
    parser.add_argument("--shell-bin", default=str(Path.home() / ".local/bin"),
                        help="directory whose runtime commands become links into state/current; empty skips")
    parser.add_argument("--retry-rejected", action="store_true",
                        help="build the branch head even if an earlier run rejected it after failed node checks")
    parser.add_argument("--dry-run", action="store_true", help="probe and check only; change nothing")
    args = parser.parse_args(argv)
    tiers = [tier.strip() for tier in args.tiers.split(",") if tier.strip()]
    if not tiers or any(tier not in TIERS for tier in tiers) or len(set(tiers)) != len(tiers):
        parser.error("--tiers takes fast and/or sealed, each at most once")
    if args.keep_releases != 0 and args.keep_releases < 2:
        parser.error("--keep-releases takes 0 (keep every release) or at least 2")
    args.tiers = tiers
    args.node_was_active, args.node_state = True, "active"  # rebuild() records the node's real state first
    args.allow_rejected = None
    args.state_dir = args.state_dir.expanduser().resolve()
    args.shell_bin = Path(args.shell_bin).expanduser() if args.shell_bin else None
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        code, report = rebuild(args)
    except (RebuildError, OSError, ValueError) as error:
        print(f"ostadix rebuild: {error}", file=sys.stderr)
        if isinstance(error, AlreadyRunning):
            return 1  # the running rebuild owns status.json
        try:
            write_status(args.state_dir / "rebuild" / "status.json", phase="failed", error=str(error)[-1500:])
        except OSError:
            pass
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
