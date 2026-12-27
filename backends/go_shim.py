#!/usr/bin/env python3
"""Backend shim for go^(...)_go blocks.

Builds the block with `go build`, runs the resulting binary, and captures
stdout. The block is a whole program: `package main` with a `func main`.
"""
import sys
import json
import subprocess
import tempfile
import os
import traceback
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import o_shim_common
from o_shim_common import command_loop, write_wire_message
from o_shim_common import stdout_result


def send_ok(value):
    write_wire_message({"status": "ok", "value": value})


def send_err(message):
    write_wire_message({"status": "err", "message": message})


def _o_opt_args():
    """Compiler flags for O_OPT, matching NativeOptProfile::go_args in backend.rs.

    The Go compiler optimizes by default and has no numbered levels, so only
    the unoptimized profile changes its arguments.
    """
    raw = os.environ.get("O_OPT")
    key = "2" if raw is None else raw.strip().lower()
    level = {"": "2", "2": "2", "o2": "2", "release": "2", "default": "2",
             "0": "0", "o0": "0", "debug": "0", "1": "1", "o1": "1",
             "3": "3", "o3": "3", "native": "native"}.get(key)
    if level is None:
        raise ValueError("invalid O_OPT=" + repr(raw)
                         + "; expected one of: 0, 1, 2, 3, debug, release, native")
    return ["-gcflags=all=-N -l"] if level == "0" else []


def _build_env(tmpdir):
    """Go refuses to build without a cache directory. With no home to keep
    one in, the block's own directory holds it for this build."""
    if any(os.environ.get(name) for name in ("GOCACHE", "XDG_CACHE_HOME", "HOME")):
        return None
    env = dict(os.environ)
    env["GOCACHE"] = os.path.join(tmpdir, "gocache")
    return env


def handle_exec(cmd):
    code = cmd.get("code", "")

    try:
        opt_args = _o_opt_args()
        with tempfile.TemporaryDirectory() as tmpdir:
            src = os.path.join(tmpdir, "main.go")
            binary = os.path.join(tmpdir, "main")

            with open(src, "w") as f:
                f.write(code)

            # Build from the block's own directory: `go build` reads the
            # module around its working directory, so a go.mod near the
            # caller would otherwise decide what a one-file build may import.
            comp = subprocess.run(
                ["go", "build", *opt_args, "-o", binary, src],
                capture_output=True, text=True, cwd=tmpdir,
                env=_build_env(tmpdir), timeout=o_shim_common.step_timeout(),
            )
            if comp.returncode != 0:
                stderr = comp.stderr.strip()
                send_err(f"go build failed\n{stderr}")
                return

            result = subprocess.run(
                [binary],
                capture_output=True, text=True, timeout=o_shim_common.step_timeout(),
            )
            if result.returncode != 0:
                stderr = result.stderr.strip()
                send_err(f"go program exited with code {result.returncode}\n{stderr}")
            else:
                send_ok(stdout_result(result.stdout))

    except subprocess.TimeoutExpired:
        send_err("go build or execution timed out")
    except FileNotFoundError:
        send_err("go is not installed or not in PATH")
    except ValueError as exc:
        send_err(str(exc))
    except Exception:
        send_err(traceback.format_exc())


command_loop(handle_exec)
