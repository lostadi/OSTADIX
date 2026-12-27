#!/usr/bin/env python3
"""Backend shim for kotlin^(...)_kotlin blocks.

Compiles the block with kotlinc into a runnable jar, runs it with java, and
captures stdout. The block is a whole program with a top-level `fun main`.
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


def handle_exec(cmd):
    code = cmd.get("code", "")

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            src = os.path.join(tmpdir, "main.kt")
            jar = os.path.join(tmpdir, "main.jar")

            with open(src, "w") as f:
                f.write(code)

            # Compile
            comp = subprocess.run(
                ["kotlinc", src, "-include-runtime", "-d", jar],
                capture_output=True, text=True, timeout=o_shim_common.step_timeout(),
            )
            if comp.returncode != 0:
                stderr = comp.stderr.strip()
                send_err(f"kotlinc compilation failed\n{stderr}")
                return

            # Run
            result = subprocess.run(
                ["java", "-jar", jar],
                capture_output=True, text=True, timeout=o_shim_common.step_timeout(),
            )
            if result.returncode != 0:
                stderr = result.stderr.strip()
                send_err(f"java exited with code {result.returncode}\n{stderr}")
            else:
                send_ok(stdout_result(result.stdout))

    except subprocess.TimeoutExpired:
        send_err("Kotlin compilation or execution timed out")
    except FileNotFoundError:
        send_err("kotlinc/java is not installed or not in PATH")
    except Exception:
        send_err(traceback.format_exc())


command_loop(handle_exec)
