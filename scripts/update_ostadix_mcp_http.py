#!/usr/bin/env python3
"""Build pinned MCP releases without modifying the developer checkout.

Examples (Python 3.10+, Git, and preinstalled compiler/runtime dependencies):
  python3 scripts/update_ostadix_mcp_http.py --state-dir ~/.local/state/ostadix-mcp-http update --repo https://github.com/lostadi/OSTADIX --branch master
  python3 scripts/update_ostadix_mcp_http.py check
  python3 scripts/update_ostadix_mcp_http.py update --restart systemd-user
  python3 scripts/update_ostadix_mcp_http.py update --incremental --profile fast --keep-releases 4 --restart systemd-user
  python3 scripts/update_ostadix_mcp_http.py update --incremental --commit C --expect-current C-fast --restart systemd-user
  python3 scripts/update_ostadix_mcp_http.py rollback --restart systemd-user
  python3 scripts/update_ostadix_mcp_http.py run -- --transport http --token-file /path/to/token

Schedule the update command using cron, a systemd timer, or launchd. No scheduler
is installed by this program. A commit listed in STATE/rejected-commits (one per
line; scripts/ostadix_rebuild.py adds a commit whose mesh node checks failed) is
never built or selected. --wait-for-lock waits for a running update or rollback
instead of failing. Without --restart, the current process continues
running its original release until restarted. Restarting ends in-memory MCP
sessions, intent handles, and managed jobs; schedule restarts while idle.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import stat
import tempfile
import subprocess
import sys
import threading
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener


SERVER = Path("mcp/ostadix_lang_mcp_server/target/release/ostadix-mcp")
RECEIPT = ".ostadix-mcp-release.json"
SOURCE = "SOURCE-MANIFEST.json"
INSTALL = "ostadix-install.json"
BIN_DIRS = (SERVER.parent, Path("target/release"))
REJECTED = "rejected-commits"
SCHEMA = "ostadix.mcp-http-release/v1"
DEFAULT_HEALTH_URL = "http://127.0.0.1:8787/healthz"
RUNTIME_OVERRIDES = {
    "OLANG", "O_LANG_ROOT", "O_BACKENDS_DIR", "OSTADIX_O_INFO_BIN",
    "OSTADIX_O_CLI_BIN", "OSTADIX_OCTL_BIN",
}
# "sealed" is the repository's own release profile. "fast" keeps its
# optimization level, panic, strip and overflow settings but drops link-time
# optimization and turns on rustc incremental compilation, so a small change
# recompiles in minutes. Releases of one commit are named by profile.
PROFILES = {
    "sealed": {"suffix": "", "cargo": {}},
    "fast": {"suffix": "-fast", "cargo": {
        "CARGO_PROFILE_RELEASE_LTO": "off",
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "256",
        "CARGO_PROFILE_RELEASE_INCREMENTAL": "true",
    }},
}


class UpdateError(RuntimeError):
    pass


def command(argv: list[str], *, cwd: Path | None = None, capture: bool = True,
            check: bool = True) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["GIT_TERMINAL_PROMPT"] = "0"
    # Repository selection comes exclusively from argv, never inherited Git state.
    for key in list(environment):
        if key.startswith("GIT_") and key != "GIT_TERMINAL_PROMPT":
            environment.pop(key)
    result = subprocess.run(argv, cwd=cwd, env=environment, text=True,
                            capture_output=capture, check=False)
    if check and result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise UpdateError(f"{argv[0]} exited {result.returncode}: {detail}")
    return result


def git(repository: Path, *args: str, check: bool = True) -> str:
    return command(["git", "-C", str(repository), *args], check=check).stdout.strip()


def clear_runtime_overrides(environment: dict[str, str]) -> None:
    for key in list(environment):
        if key in RUNTIME_OVERRIDES or (key.startswith("O_LANG_") and key.endswith("_BIN")):
            environment.pop(key)


def write_json(path: Path, value: dict) -> None:
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    with temporary.open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)


def validate_remote(value: str) -> str:
    if not value or value.startswith("-") or any(c.isspace() for c in value):
        raise UpdateError("repository must be one Git URL or absolute local repository path")
    if Path(value).is_absolute():
        path = Path(value).resolve(strict=True)
        git(path, "rev-parse", "--git-dir")
        return str(path)
    parsed = urlsplit(value)
    if parsed.scheme in {"https", "http", "ssh", "git", "file"}:
        if parsed.password:
            raise UpdateError("do not embed passwords in the repository URL; configure Git credentials")
        if parsed.scheme != "file" and not parsed.hostname:
            raise UpdateError("repository URL is missing its hostname")
        return value
    if re.fullmatch(r"[^/@:\s]+@[^/:\s]+:[^\s]+", value):
        return value
    raise UpdateError("unsupported repository URL; use HTTPS, SSH, or an absolute local path")


@contextmanager
def update_lock(state: Path, wait: bool = False):
    if (state / "update.lock").is_symlink():
        raise UpdateError("update.lock must not be a symlink")
    with (state / "update.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            if not wait:
                raise UpdateError("another update or rollback is already running") from error
            print("ostadix-mcp update: waiting for another update or rollback to finish", file=sys.stderr, flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def rejected_commits(state: Path) -> set[str]:
    """Commits whose node checks failed after a rebuild; no update selects them."""
    path = state / REJECTED
    if not path.is_file():
        return set()
    return {line.split()[0] for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")}


def configure(state: Path, repo: str | None, branch: str | None) -> dict:
    path = state / "config.json"
    if path.exists():
        config = json.loads(path.read_text(encoding="utf-8"))
        if config.get("schema") != SCHEMA:
            raise UpdateError("unrecognized updater configuration")
        if repo and validate_remote(repo) != config["repo"]:
            raise UpdateError("repository differs from this deployment; use a separate state directory")
        if branch and branch != config["branch"]:
            raise UpdateError("branch differs from this deployment; use a separate state directory")
        return config
    if not repo or not branch:
        raise UpdateError("first check/update requires --repo and --branch")
    remote = validate_remote(repo)
    command(["git", "check-ref-format", f"refs/heads/{branch}"])
    if branch.startswith("-"):
        raise UpdateError("invalid branch name")
    if Path(remote).is_absolute() and state.is_relative_to(Path(remote)):
        raise UpdateError("state directory must be outside the source repository")
    config = {"schema": SCHEMA, "repo": remote, "branch": branch}
    write_json(path, config)
    return config


def fetch_candidate(state: Path, config: dict, commit: str | None) -> tuple[Path, str]:
    repository = state / "repository.git"
    if repository.is_symlink():
        raise UpdateError("managed repository must not be a symlink")
    if not repository.exists():
        command(["git", "init", "--bare", str(repository)])
        git(repository, "remote", "add", "origin", config["repo"])
    if git(repository, "rev-parse", "--is-bare-repository") != "true":
        raise UpdateError("managed repository is not bare")
    if git(repository, "remote", "get-url", "origin") != config["repo"]:
        raise UpdateError("managed origin differs from pinned deployment repository")
    branch_ref = f"refs/remotes/origin/{config['branch']}"
    git(repository, "fetch", "--no-tags", "origin",
        f"+refs/heads/{config['branch']}:{branch_ref}")
    selected = git(repository, "rev-parse", "--verify", f"{branch_ref}^{{commit}}")
    if commit:
        if not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit):
            raise UpdateError("--commit must be a hexadecimal commit ID on the configured branch")
        selected = git(repository, "rev-parse", "--verify", f"{commit}^{{commit}}")
        ancestor = command(["git", "-C", str(repository), "merge-base", "--is-ancestor",
                            selected, branch_ref], check=False)
        if ancestor.returncode:
            raise UpdateError("selected commit is not in the fetched branch history")
    return repository, selected


def release_at(state: Path, name: str) -> Path | None:
    link = state / name
    if not link.is_symlink():
        if link.exists():
            raise UpdateError(f"{link} is not an updater symlink")
        return None
    release = link.resolve(strict=True)
    if release.parent != state / "releases":
        raise UpdateError(f"{name} points outside managed releases")
    validate_release(release)
    return release


def release_name(commit: str, profile: str) -> str:
    return commit + PROFILES[profile]["suffix"]


def release_source(receipt: dict) -> str:
    """The Git commit a release was built from."""
    return receipt.get("source_commit", receipt["commit"])


def sha256(path: Path) -> str:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise UpdateError(f"expected a regular release file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def source_manifest(root: Path, commit: str) -> dict:
    # The Git tree binds tracked contents, modes and names. This is a managed
    # checkout identity, not a claim to have built a source-release archive.
    if (git(root, "rev-parse", "HEAD") != commit
            or git(root, "status", "--porcelain=v1", "--untracked-files=normal")):
        raise UpdateError(f"release source differs from {commit}: {root}")
    return {"schema": "ostadix.mcp-http-source/v1", "source_commit": commit,
            "git_tree": git(root, "rev-parse", "HEAD^{tree}")}


def installation_manifest(root: Path, commit: str) -> dict:
    binaries = {}
    for directory in BIN_DIRS:
        folder = root / directory
        if folder.resolve(strict=True) != folder:
            raise UpdateError(f"release directory is a symlink: {folder}")
        for path in sorted(folder.iterdir()):
            if path.name == INSTALL:
                continue
            if not os.access(path, os.X_OK):
                raise UpdateError(f"unexpected entry in release binary directory: {path}")
            binaries[path.relative_to(root).as_posix()] = sha256(path)
    if SERVER.as_posix() not in binaries or "target/release/O" not in binaries:
        raise UpdateError(f"incomplete release executables: {root}")
    return {"schema": 1, "profile": "mcp-http", "repo_root": str(root),
            "backends_dir": str(root / "backends"), "source_commit": commit,
            "source_manifest_sha256": sha256(root / SOURCE), "executables_sha256": binaries}


def freeze_release(root: Path) -> None:
    # Guard against accidental writes. The account owner can of course undo
    # chmod; validation must still check content. Never chmod another inode
    # through a symlink or a hard link into the build cache.
    for folder, directories, files in os.walk(root, topdown=False, onerror=raise_walk_error):
        for name in directories + files:
            path = Path(folder) / name
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) and not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
                raise UpdateError(f"cannot seal linked or special release entry: {path}")
            path.chmod(stat.S_IMODE(info.st_mode) & ~0o222)
    root.chmod(stat.S_IMODE(root.stat().st_mode) & ~0o222)
    # Refresh the worktree index after all ctime changes. Read-only clients
    # can then check the tracked tree without repeatedly rehashing the checkout.
    git(root, "update-index", "--refresh")


def raise_walk_error(error: OSError) -> None:
    raise error


def remove_release(repository: Path, root: Path) -> subprocess.CompletedProcess[str]:
    # Only a registered worktree is eligible for thawing. Unlinking needs
    # writable directories, never writable files or symlink targets.
    managed = git(repository, "worktree", "list", "--porcelain", "-z").split("\0")
    if not root.is_symlink() and f"worktree {root}" in managed:
        for folder, _, _ in os.walk(root, followlinks=False, onerror=raise_walk_error):
            path = Path(folder)
            path.chmod(stat.S_IMODE(path.stat().st_mode) | 0o700)
    return command(["git", "-C", str(repository), "worktree", "remove", "--force", str(root)], check=False)


def release_metadata(path: Path) -> dict:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 2 * 1024 * 1024:
        raise UpdateError(f"invalid release metadata: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise UpdateError(f"invalid release metadata: {path}")
    return value


def validate_release(release: Path) -> dict:
    receipt = release_metadata(release / RECEIPT)
    # Receipts written before profiles existed describe sealed releases. The
    # "commit" field always equals the release directory name, so updaters and
    # service launchers that predate profiles still accept a "-fast" release;
    # "source_commit" records the commit it was built from.
    profile = receipt.get("profile", "sealed")
    source = receipt.get("source_commit", receipt.get("commit"))
    if (receipt.get("schema") != SCHEMA or profile not in PROFILES or not isinstance(source, str)
            or receipt.get("commit") != release.name or release.name != release_name(source, profile)
            or not receipt.get("http_smoke_passed") or receipt.get("verified_root") != str(release)):
        raise UpdateError(f"release is not verified: {release}")
    if not (release / SERVER).is_file() or not os.access(release / SERVER, os.X_OK):
        raise UpdateError(f"release executable is missing: {release / SERVER}")
    # Historical receipts remain usable for rollback without being treated
    # as hash-bound releases. Reject partial or inconsistent new metadata.
    if "installation_sha256" in receipt or (release / SOURCE).exists() or any(
            (release / folder / INSTALL).exists() for folder in BIN_DIRS):
        required = [release, release / RECEIPT, release / SOURCE]
        for directory in BIN_DIRS:
            folder = release / directory
            if folder.resolve(strict=True) != folder:
                raise UpdateError(f"release directory is a symlink: {folder}")
            required.extend([folder, *folder.iterdir()])
        if (any(path.lstat().st_mode & 0o222 for path in required)
                or release_metadata(release / SOURCE) != source_manifest(release, source)
                or any(sha256(release / folder / INSTALL) != receipt.get("installation_sha256")
                       for folder in BIN_DIRS)
                or release_metadata(release / SERVER.parent / INSTALL) != installation_manifest(release, source)):
            raise UpdateError(f"release manifest verification failed: {release}")
    return receipt


def set_link(state: Path, name: str, release: Path | None) -> None:
    destination = state / name
    if destination.exists() and not destination.is_symlink():
        raise UpdateError(f"refusing to replace non-symlink {destination}")
    if release is None:
        destination.unlink(missing_ok=True)
        return
    temporary = state / f".{name}.{uuid.uuid4().hex}"
    temporary.symlink_to(release.relative_to(state), target_is_directory=True)
    os.replace(temporary, destination)


def restart_service(mode: str, name: str | None) -> None:
    if mode == "none":
        return
    if mode == "launchd":
        default = "com.ostadix.mcp-http"
    elif mode in ("openrc-user", "runit"):
        default = "ostadix-mcp-http"
    else:
        default = "ostadix-mcp-http.service"
    service = name or default
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]*", service):
        raise UpdateError("invalid service name")
    if mode == "launchd":
        command(["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{service}"])
    elif mode == "systemd-user":
        command(["systemctl", "--user", "restart", service])
    elif mode == "openrc-user":
        command(["rc-service", "--user", service, "restart"])
    elif mode == "runit":
        # sv finds the service through SVDIR, which is also how Termux runs services.
        command(["sv", "-w", "30", "restart", service])
    else:
        command(["systemctl", "restart", service])


def health_url(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username or parsed.password or parsed.fragment
            or any(character.isspace() for character in value)):
        raise argparse.ArgumentTypeError("health URL must be an HTTP(S) URL without credentials or fragment")
    try:
        parsed.port
    except ValueError as error:
        raise argparse.ArgumentTypeError("health URL has an invalid port") from error
    return value


def keep_count(value: str) -> int:
    count = int(value)
    if count != 0 and count < 2:
        raise argparse.ArgumentTypeError("keep 0 (every release) or at least 2 (current and previous)")
    return count


def health_timeout(value: str) -> float:
    timeout = float(value)
    if not 0 < timeout <= 30:
        raise argparse.ArgumentTypeError("health timeout must be greater than zero and at most 30 seconds")
    return timeout


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def wait_for_health(url: str, timeout: float) -> None:
    """Require the connector's own health response, with no redirect acceptance."""
    def probe(remaining: float, outcome: queue.Queue) -> None:
        try:
            with build_opener(ProxyHandler({}), NoRedirect()).open(url, timeout=min(2.0, remaining)) as response:
                if response.status == 200 and response.read(1024) == b"ostadix-mcp ok\n":
                    outcome.put(None)
                else:
                    outcome.put("unexpected HTTP status or health response body")
        except (HTTPError, URLError, OSError) as error:
            outcome.put(str(error))

    deadline = time.monotonic() + timeout
    last_error = "no response"
    while (remaining := deadline - time.monotonic()) > 0:
        outcome: queue.Queue = queue.Queue(maxsize=1)
        # A daemon probe bounds DNS lookup and slow response bodies as well as
        # socket connect/read operations; none can extend this readiness wait.
        threading.Thread(target=probe, args=(remaining, outcome), daemon=True).start()
        try:
            result = outcome.get(timeout=max(0.001, deadline - time.monotonic()))
        except queue.Empty:
            last_error = "health request exceeded readiness deadline"
            break
        if result is None:
            return
        last_error = result
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.25, remaining))
    raise UpdateError(f"server failed health check at {url}: {last_error}")


def activate(state: Path, candidate: Path, restart: str, service_name: str | None,
             health_url: str = DEFAULT_HEALTH_URL, health_timeout: float = 15.0) -> None:
    old = release_at(state, "current")
    previous = release_at(state, "previous")
    if candidate == old:
        return
    set_link(state, "previous", old)
    set_link(state, "current", candidate)
    try:
        restart_service(restart, service_name)
        if restart != "none":
            wait_for_health(health_url, health_timeout)
    except (UpdateError, OSError) as error:
        set_link(state, "current", old)
        set_link(state, "previous", previous)
        recovery = ""
        if old is not None:
            try:
                restart_service(restart, service_name)
                wait_for_health(health_url, health_timeout)
            except (UpdateError, OSError) as retry_error:
                recovery = f"; restarting the prior release also failed: {retry_error}"
        raise UpdateError(f"restart failed; release selection restored: {error}{recovery}") from error


def installer_environment(profile: str | None, cache: Path | None = None) -> dict[str, str]:
    environment = os.environ.copy()
    # Keep builds and setup inside the selected checkout. Never inherit
    # another checkout's root, target directory, or executable overrides.
    clear_runtime_overrides(environment)
    for key in list(environment):
        if key.startswith("GIT_") or key == "CARGO_TARGET_DIR":
            environment.pop(key)
    if profile is not None:
        # A named profile owns every release-profile override; inherited
        # settings would silently change what "sealed" or "fast" means.
        for key in list(environment):
            if key.startswith("CARGO_PROFILE_RELEASE_") or key == "CARGO_INCREMENTAL":
                environment.pop(key)
        environment.update(PROFILES[profile]["cargo"])
    if cache is not None:
        environment["OSTADIX_MCP_BUILD_CACHE"] = str(cache)
    return environment


def run_installer(state: Path, root: Path, name: str, phase: str, options: list[str],
                  environment: dict[str, str], logs: dict[str, str]) -> Path:
    installer = root / "scripts/setup_ostadix_mcp_http.sh"
    if not installer.is_file():
        raise UpdateError("candidate has no portable MCP installer; publish the HTTP deployment changes first")
    environment = dict(environment, O_LANG_ROOT=str(root), O_BACKENDS_DIR=str(root / "backends"))
    log = state / "logs" / f"{name}-{phase}-{uuid.uuid4().hex}.log"
    logs[phase] = str(log)
    with log.open("x", encoding="utf-8") as output:
        result = subprocess.run(["bash", str(installer), "--root", str(root), *options],
                                cwd=root, env=environment, stdout=output,
                                stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        raise UpdateError(f"candidate {phase}/HTTP smoke failed ({result.returncode}); log: {log}")
    return log


def check_installed_tree(root: Path, commit: str, log: Path) -> None:
    if not os.access(root / SERVER, os.X_OK):
        raise UpdateError(f"installer succeeded without an executable MCP server; log: {log}")
    if git(root, "rev-parse", "HEAD") != commit or git(root, "diff", "--name-only", "HEAD"):
        raise UpdateError(f"installer changed tracked source files; log: {log}")


def prepare_incremental_checkout(repository: Path, checkout: Path, commit: str) -> None:
    """Move one long-lived worktree to commit, rewriting only the files that differ.

    Git leaves files that are identical in the previous and the new commit
    untouched, so their modification times stay older than Cargo's dependency
    records and Cargo recompiles only crates whose inputs changed. Each checkout
    feeds exactly one dedicated cache: Cargo's freshness check is only sound
    while every artifact in that cache was compiled from this same tree, which
    also keeps an interrupted build correct on the next run.
    """
    if checkout.is_symlink():
        raise UpdateError("incremental checkout must not be a symlink")
    if checkout.exists():
        common = command(["git", "-C", str(checkout), "rev-parse", "--git-common-dir"], check=False)
        common_path = Path(common.stdout.strip())
        if not common_path.is_absolute():
            common_path = checkout / common_path
        if common.returncode or common_path.resolve() != repository.resolve():
            raise UpdateError(f"incremental checkout is not a worktree of the managed repository: {checkout}; "
                              "remove it to rebuild that profile from scratch")
        try:
            git(checkout, "checkout", "--quiet", "--detach", "--force", commit)
        except UpdateError:
            # A checkout stopped from outside can leave this worktree's
            # index.lock behind. The caller holds update.lock, so no other
            # updater is using the tree; remove the stale lock and retry once.
            lock = Path(git(checkout, "rev-parse", "--git-path", "index.lock"))
            (lock if lock.is_absolute() else checkout / lock).unlink(missing_ok=True)
            git(checkout, "checkout", "--quiet", "--detach", "--force", commit)
        git(checkout, "clean", "-ffdxq")
    else:
        git(repository, "worktree", "prune")
        git(repository, "worktree", "add", "--detach", str(checkout), commit)
    if git(checkout, "rev-parse", "HEAD") != commit or git(checkout, "status", "--porcelain", "--untracked-files=all"):
        raise UpdateError(f"incremental checkout does not match candidate {commit}")


def copy_built_executables(source: Path, destination: Path) -> list[str]:
    """Copy the executables the installer placed in a build checkout into a release."""
    copied: list[str] = []
    for directory, only in ((Path("target/release"), None), (SERVER.parent, {SERVER.name})):
        origin = source / directory
        names = sorted(entry.name for entry in origin.iterdir()
                       if entry.is_file() and not entry.is_symlink() and os.access(entry, os.X_OK)
                       and (only is None or entry.name in only)) if origin.is_dir() else []
        if not names:
            raise UpdateError(f"incremental build left no executables in {origin}")
        (destination / directory).mkdir(parents=True, exist_ok=True)
        for name in names:
            target = destination / directory / name
            temporary = target.with_name(f".{name}.{uuid.uuid4().hex}")
            try:
                shutil.copyfile(origin / name, temporary)
                os.chmod(temporary, 0o755)
                os.replace(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
            copied.append(str(directory / name))
    return copied


def build_candidate(state: Path, repository: Path, commit: str, profile: str = "sealed",
                    incremental: bool = False) -> Path:
    name = release_name(commit, profile)
    release = state / "releases" / name
    for directory in ("releases", "staging", "logs"):
        path = state / directory
        if path.is_symlink():
            raise UpdateError(f"managed {directory} directory must not be a symlink")
        path.mkdir(mode=0o700, exist_ok=True)
    if release.is_symlink():
        raise UpdateError("release directory must not be a symlink")
    if release.exists():
        try:
            validate_release(release)
            return release
        except (UpdateError, OSError, ValueError, KeyError):
            # An update stopped during relocated verification leaves a release
            # that was never selectable; replace it with a fresh build.
            if release in {release_at(state, "current"), release_at(state, "previous")}:
                raise
            remove_release(repository, release)
            if release.exists():
                raise UpdateError(f"unverified release is not a managed worktree: {release}")
    logs: dict[str, str] = {}
    build_checkout = None
    if incremental:
        build_root = state / "incremental" / profile
        build_checkout, cache = build_root / "checkout", build_root / "cache"
        for path in (state / "incremental", build_root, cache):
            if path.is_symlink():
                raise UpdateError(f"incremental build directory must not be a symlink: {path}")
            path.mkdir(mode=0o700, exist_ok=True)
        prepare_incremental_checkout(repository, build_checkout, commit)
        log = run_installer(state, build_checkout, name, "incremental-build",
                            ["--build-runtime", "--skip-smoke"], installer_environment(profile, cache), logs)
        check_installed_tree(build_checkout, commit, log)
    staging = state / "staging" / f"{name}-{uuid.uuid4().hex}"
    git(repository, "worktree", "add", "--detach", str(staging), commit)
    owned_path = staging
    try:
        if build_checkout is not None:
            copy_built_executables(build_checkout, staging)
        else:
            # The original layout builds every release from its own checkout.
            # A sealed profile keeps the caller's environment unchanged.
            environment = installer_environment("fast" if profile == "fast" else None)
            # Keep Cargo intermediates and hard links outside the frozen tree.
            with tempfile.TemporaryDirectory(dir=state, prefix="build-") as cache:
                if not environment.get("OSTADIX_MCP_BUILD_CACHE"):
                    environment["OSTADIX_MCP_BUILD_CACHE"] = cache
                log = run_installer(state, staging, name, "build", ["--build-runtime"], environment, logs)
            check_installed_tree(staging, commit, log)
        git(repository, "worktree", "move", str(staging), str(release))
        owned_path = release
        write_json(release / SOURCE, source_manifest(release, commit))
        installation = installation_manifest(release, commit)
        for folder in BIN_DIRS:
            write_json(release / folder / INSTALL, installation)
        installation_hash = sha256(release / SERVER.parent / INSTALL)
        log = run_installer(state, release, name, "relocated-verify", ["--verify-only"],
                            installer_environment(None), logs)
        check_installed_tree(release, commit, log)
        receipt = {"schema": SCHEMA, "commit": name, "source_commit": commit, "profile": profile,
                   "incremental": build_checkout is not None, "installation_sha256": installation_hash,
                   "built_at": datetime.now(timezone.utc).isoformat(),
                   "http_smoke_passed": True, "verified_root": str(release), "logs": logs}
        write_json(release / RECEIPT, receipt)
        freeze_release(release)
        validate_release(release)
        return release
    except BaseException:
        # Only the worktree created by this invocation is removed. Other releases
        # and the developer's checkout are never reset, cleaned, or overwritten.
        cleanup = remove_release(repository, owned_path)
        if cleanup.returncode:
            print(f"failed candidate cleanup: {cleanup.stderr.strip()}", file=sys.stderr)
        raise


def sweep_staging(state: Path, repository: Path) -> list[str]:
    """Remove candidate worktrees left behind by interrupted updates.

    A build stopped from outside (SIGTERM, a reboot) never reaches the cleanup
    in build_candidate. Callers hold update.lock, so no other updater can own
    anything in staging while this runs.
    """
    staging = state / "staging"
    removed: list[str] = []
    if staging.is_symlink() or not staging.is_dir():
        return removed
    for entry in sorted(staging.iterdir()):
        if entry.is_symlink() or not entry.is_dir():
            continue
        result = command(["git", "-C", str(repository), "worktree", "remove", "--force", "--force", str(entry)],
                         check=False)
        if result.returncode:
            print(f"left staging entry that is not a managed worktree: {entry}", file=sys.stderr)
        else:
            removed.append(entry.name)
    git(repository, "worktree", "prune")
    return removed


def release_age(release: Path) -> float:
    try:
        return datetime.fromisoformat(validate_release(release)["built_at"]).timestamp()
    except (UpdateError, OSError, ValueError, KeyError, TypeError):
        return release.stat().st_mtime


def prune_releases(state: Path, repository: Path, keep: int) -> list[str]:
    """Keep current, previous and the newest releases up to keep; remove the rest with Git."""
    releases = state / "releases"
    if keep <= 0 or releases.is_symlink() or not releases.is_dir():
        return []
    kept = {release for release in (release_at(state, "current"), release_at(state, "previous")) if release}
    entries = sorted((entry for entry in releases.iterdir() if entry.is_dir() and not entry.is_symlink()),
                     key=release_age, reverse=True)
    for entry in entries:
        if len(kept) >= keep:
            break
        kept.add(entry)
    removed: list[str] = []
    for entry in entries:
        if entry in kept:
            continue
        result = remove_release(repository, entry)
        if result.returncode:
            print(f"left release that is not a managed worktree: {entry}", file=sys.stderr)
        else:
            removed.append(entry.name)
    git(repository, "worktree", "prune")
    return removed


def update(args: argparse.Namespace, state: Path) -> dict:
    config = configure(state, args.repo, args.branch)
    repository, commit = fetch_candidate(state, config, args.commit)
    profile = args.profile
    wanted = release_name(commit, profile)
    current = release_at(state, "current")
    current_commit = release_source(validate_release(current)) if current else None
    # A fast build never replaces any release of the same commit; a sealed
    # build replaces anything but the sealed release of that commit.
    available = current is None or (current.name != wanted if profile == "sealed" else current_commit != commit)
    result = {"current": current.name if current else None, "candidate": commit, "profile": profile,
              "release": wanted, "update_available": available}
    expected = getattr(args, "expect_current", None)
    if expected is not None and (current.name if current else "") != expected:
        # A background follow-up build is moot once anything else is selected.
        result.update(update_available=False, superseded=True)
        return result
    if commit in rejected_commits(state) and commit != getattr(args, "allow_rejected", None):
        # A rebuild rolled this commit back after its mesh node checks failed;
        # no update, scheduled or not, may select it again.
        result.update(update_available=False, rejected=True)
        return result
    if args.action == "check" or not available:
        return result
    if current_commit and not args.allow_rewind:
        ancestry = command(["git", "-C", str(repository), "merge-base", "--is-ancestor",
                            current_commit, commit], check=False)
        if ancestry.returncode:
            raise UpdateError("candidate rewinds/diverges from current release; use rollback or explicit --allow-rewind")
    swept = sweep_staging(state, repository)
    if swept:
        result["swept_staging"] = swept
    candidate = build_candidate(state, repository, commit, profile, args.incremental)
    activate(state, candidate, args.restart, args.service_name, args.health_url, args.health_timeout)
    result["current"] = candidate.name
    result["restart"] = args.restart
    result["process_restart_required"] = args.restart == "none"
    if args.keep_releases:
        # The switch has already happened; a pruning problem must not turn a
        # successful update into a reported failure.
        try:
            result["pruned_releases"] = prune_releases(state, repository, args.keep_releases)
        except (UpdateError, OSError, ValueError) as error:
            result["prune_error"] = str(error)
    return result


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    default_state = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))) / "ostadix-mcp-http"
    parser.add_argument("--state-dir", type=Path, default=default_state)
    parser.add_argument("--wait-for-lock", action="store_true",
                        help="wait for a running update or rollback to finish instead of failing")
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("check", "update"):
        sub = actions.add_parser(action, help="fetch branch and report" if action == "check" else "build, smoke, then atomically select a release")
        sub.add_argument("--repo", help="Git remote URL (required on first use)")
        sub.add_argument("--branch", help="exact branch (required on first use)")
        sub.add_argument("--commit", help="optional commit ID within the branch history")
        sub.add_argument("--allow-rejected", metavar="COMMIT",
                         help="build and select this commit even though rejected-commits lists it")
        sub.add_argument("--profile", choices=sorted(PROFILES), default="sealed",
                         help="sealed: the repository's release profile (default); fast: no LTO, incremental rustc")
        if action == "update":
            sub.add_argument("--allow-rewind", action="store_true")
            sub.add_argument("--incremental", action="store_true",
                             help="build in a long-lived per-profile checkout so Cargo recompiles only what changed")
            sub.add_argument("--expect-current", metavar="RELEASE",
                             help="do nothing unless this release is selected (for background follow-up builds)")
            sub.add_argument("--keep-releases", type=keep_count, default=0, metavar="N",
                             help="after a switch, keep current, previous and the newest releases up to N (0 keeps all)")
            add_restart_arguments(sub)
    add_restart_arguments(actions.add_parser("rollback", help="swap current and previous verified releases"))
    actions.add_parser("status", help="show selected releases without network access")
    runner = actions.add_parser("run", help="exec the selected server with its own runtime and backends")
    runner.add_argument("server_args", nargs=argparse.REMAINDER)
    return parser.parse_args(argv)


def add_restart_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--restart",
                        choices=("none", "systemd-user", "systemd", "launchd", "openrc-user", "runit"),
                        default="none",
                        help="explicit restart ends MCP sessions/jobs; default leaves the running process alone")
    parser.add_argument("--service-name", help="systemd unit, launchd label, or OpenRC/runit service name")
    parser.add_argument("--health-url", type=health_url, default=DEFAULT_HEALTH_URL,
                        help="public healthz URL to verify after an explicit service restart")
    parser.add_argument("--health-timeout", type=health_timeout, default=15.0,
                        help="readiness deadline in seconds, greater than zero and at most 30 (default: 15)")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    state = args.state_dir.expanduser().resolve()
    try:
        if args.action in {"update", "check"}:
            state.mkdir(mode=0o700, parents=True, exist_ok=True)
            with update_lock(state, args.wait_for_lock):
                result = update(args, state)
        elif args.action == "rollback":
            with update_lock(state, args.wait_for_lock):
                previous = release_at(state, "previous")
                if previous is None:
                    raise UpdateError("no previous verified release is available")
                activate(state, previous, args.restart, args.service_name, args.health_url, args.health_timeout)
                result = {"current": previous.name, "restart": args.restart,
                          "process_restart_required": args.restart == "none"}
        elif args.action == "status":
            result = {name: str(release_at(state, name) or "") for name in ("current", "previous")}
        else:
            release = release_at(state, "current")
            if release is None:
                raise UpdateError("no verified release selected; run update first")
            environment = os.environ.copy()
            clear_runtime_overrides(environment)
            environment.update(O_LANG_ROOT=str(release), O_BACKENDS_DIR=str(release / "backends"))
            environment["PATH"] = f"{release / 'target/release'}{os.pathsep}{environment.get('PATH', '')}"
            server_args = args.server_args[1:] if args.server_args[:1] == ["--"] else args.server_args
            os.chdir(release)
            os.execve(str(release / SERVER), [str(release / SERVER), *server_args], environment)
            return 0
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (UpdateError, OSError, ValueError, KeyError) as error:
        print(f"ostadix-mcp update: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
