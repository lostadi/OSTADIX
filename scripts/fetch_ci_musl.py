#!/usr/bin/env python3
"""Fetch the unchanged required musl source, retaining every transport failure."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import time

COMMIT = "0784374d561435f7c787a555aeab8ede699ed298"
TREE = "2deb5f7c62d8c9e9733c9ed77d9210b708bbb69e"
SOURCES = (("https://git.musl-libc.org/git/musl", 2),
           ("https://github.com/ifduyue/musl.git", 1))


def identity(path: Path) -> dict:
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def verify_worktree(root: Path, listing: bytes) -> list[dict]:
    """Bind literal tracked bytes/modes, including Git's checkout conversions."""
    files = []
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        mode, kind, object_id = header.split()
        relative = Path(os.fsdecode(name))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("invalid tracked source path")
        path = root / relative
        actual_mode = path.lstat().st_mode
        if kind != b"blob":
            raise ValueError("source requires an unsupported non-blob tree entry")
        if mode == b"120000" and stat.S_ISLNK(actual_mode):
            data = os.fsencode(os.readlink(path))
        elif mode in (b"100644", b"100755") and stat.S_ISREG(actual_mode):
            if bool(actual_mode & 0o111) != (mode == b"100755"):
                raise ValueError("tracked source executable mode differs from the pinned tree")
            data = path.read_bytes()
        else:
            raise ValueError("tracked source file type differs from the pinned tree")
        digest = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if digest.encode() != object_id:
            raise ValueError("literal tracked source bytes differ from the pinned blob")
        files.append({"path": relative.as_posix(), "mode": mode.decode(),
                      "git_blob": digest, "bytes": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()})
    if not files:
        raise ValueError("pinned source tree is empty")
    return files


def acquire(destination: Path, evidence: Path, *, sources=SOURCES,
            commit=COMMIT, tree=TREE, timeout=60) -> dict:
    destination, evidence = destination.resolve(), evidence.resolve()
    if destination.exists():
        raise ValueError("source destination already exists")
    git = shutil.which("git")
    if git is None:
        raise ValueError("git is required")
    git = str(Path(git).resolve(strict=True))
    evidence.mkdir(parents=True, exist_ok=False)
    destination.parent.mkdir(parents=True, exist_ok=True)
    record = {"schema": "ostadix.ci-pinned-musl-fetch/v1", "status": "failed",
              "required_commit": commit, "required_tree": tree,
              "destination": str(destination), "git": identity(Path(git)),
              "helper": identity(Path(__file__)), "commands": [], "attempts": [],
              "mirror_scope": "Alternate transport only; exact commit and tree remain mandatory.",
              "source_lowering_qualified": False}
    env = dict(os.environ)
    # Do not let a caller's repository or global URL/filter settings change the
    # selected source, object database, or checked-out source bytes.
    for key in list(env):
        if key.startswith("GIT_"):
            del env[key]
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C")

    def run(arguments, cwd=None):
        log = evidence / ("command-%03d.log" % len(record["commands"]))
        argv = [git, "-c", "core.hooksPath=" + os.devnull,
                "-c", "core.autocrlf=false", *arguments]
        item = {"argv": argv, "cwd": str(cwd) if cwd else None,
                "timeout_seconds": timeout}
        record["commands"].append(item)
        started = time.monotonic()
        interrupted = None
        with log.open("wb") as stream:
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stream,
                                       stderr=subprocess.STDOUT, start_new_session=True)
            def terminate():
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
                # A group leader can exit while a TERM-ignoring descendant
                # remains. Always finish cleanup of this owned process group.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                return process.wait()
            try:
                code = process.wait(timeout=timeout)
                item["timed_out"] = False
            except subprocess.TimeoutExpired:
                item["timed_out"] = True
                code = terminate()
            except BaseException as error:
                interrupted = error
                item.update(timed_out=False, interrupted=type(error).__name__)
                code = terminate()
        item.update(exit_code=code, elapsed_seconds=time.monotonic() - started,
                    log=identity(log))
        if interrupted is not None:
            raise interrupted
        return item, log.read_bytes()

    def require(arguments, cwd=None):
        item, output = run(arguments, cwd)
        if item["exit_code"] or item["timed_out"]:
            raise ValueError("required source verification command failed; see retained command log")
        return output

    try:
        for url, count in sources:
            for number in range(count):
                candidate = destination.parent / ("." + destination.name + "-fetch-" + str(len(record["attempts"])))
                candidate.mkdir(exist_ok=False)
                attempt = {"url": url, "url_attempt": number + 1,
                           "repository": str(candidate), "status": "failed"}
                record["attempts"].append(attempt)
                require(["init", "--quiet", str(candidate)])
                item, _ = run(["-c", "fetch.fsckObjects=true", "fetch", "--no-tags",
                               "--depth=1", url, commit], candidate)
                attempt["fetch_command"] = len(record["commands"]) - 1
                if item["exit_code"] or item["timed_out"]:
                    attempt["status"] = "transport_failed"
                    continue
                actual_commit = require(["rev-parse", "--verify", "FETCH_HEAD^{commit}"], candidate).decode().strip()
                actual_tree = require(["rev-parse", "--verify", "FETCH_HEAD^{tree}"], candidate).decode().strip()
                attempt.update(actual_commit=actual_commit, actual_tree=actual_tree)
                if actual_commit != commit or actual_tree != tree:
                    raise ValueError("fetched source commit/tree differs from the required original; no fallback after identity failure")
                require(["fsck", "--strict", "--no-reflogs"], candidate)
                require(["checkout", "--detach", "--quiet", commit], candidate)
                if require(["status", "--porcelain=v1", "--untracked-files=all"], candidate):
                    raise ValueError("fetched source checkout is not clean")
                listing = require(["ls-tree", "-rz", "--full-tree", "HEAD"], candidate)
                attempt["tree_listing_sha256"] = hashlib.sha256(listing).hexdigest()
                files = verify_worktree(candidate, listing)
                manifest = evidence / "tracked-source.json"
                manifest.write_text(json.dumps(files, indent=2) + "\n")
                record["tracked_source"] = identity(manifest)
                record["tracked_file_count"] = len(files)
                if identity(Path(git)) != record["git"] or identity(Path(__file__)) != record["helper"]:
                    raise ValueError("source-fetch tool changed during acquisition")
                if destination.exists():
                    raise ValueError("source destination appeared during acquisition")
                candidate.rename(destination)
                attempt["status"] = "accepted"
                record.update(status="passed", selected_url=url, commit=actual_commit, tree=actual_tree)
                return record
        raise ValueError("all bounded source transport attempts failed")
    except BaseException as error:
        record["error"] = str(error)
        raise
    finally:
        (evidence / "result.json").write_text(json.dumps(record, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = acquire(args.destination, args.evidence)
    except (OSError, ValueError) as error:
        raise SystemExit(str(error))
    print(json.dumps({key: result[key] for key in ("status", "commit", "tree", "selected_url")}))


if __name__ == "__main__":
    main()
