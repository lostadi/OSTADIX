#!/usr/bin/env python3
"""Backend shim for erlang^(...)_erlang blocks.

Runs the block as an escript and captures stdout. The block holds Erlang
forms with a main/1.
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

ESCRIPT_INTERPRETER_LINE = "#!/usr/bin/env escript"


def send_ok(value):
    write_wire_message({"status": "ok", "value": value})


def send_err(message):
    write_wire_message({"status": "err", "message": message})


def escript_source(code):
    """The text of the escript file for a block, matching
    erlang_escript_source in backend.rs.

    escript never reads the first line of a script as Erlang; it is the
    interpreter line. A block body normally opens with the rest of its `^(`
    line, which is blank, so the interpreter line takes that line's place and
    every position escript reports is a line of the block. A body that
    supplies its own `#!` line is a whole escript and is run as written.
    """
    if code.startswith("#!"):
        return code
    first, newline, rest = code.partition("\n")
    if newline and not first.strip():
        if rest.startswith("#!"):
            return rest
        return ESCRIPT_INTERPRETER_LINE + "\n" + rest
    return ESCRIPT_INTERPRETER_LINE + "\n" + code


def _failure_detail(completed):
    stderr = completed.stderr.strip()
    stdout = completed.stdout.strip()
    return stderr if not stdout else f"STDERR:\n{stderr}\nSTDOUT:\n{stdout}"


def handle_exec(cmd):
    code = cmd.get("code", "")

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            src = os.path.join(tmpdir, "main.erl")

            with open(src, "w") as f:
                f.write(escript_source(code))

            # escript compiles a script before running it, by default since
            # Erlang/OTP 27 and on any release when the script says
            # `-mode(compile).`, and the compiler prints its warnings on
            # stdout, where they would become part of the block's value. A
            # check-only pass finds them first. A block with warnings then
            # runs interpreted, which reports them on stderr; a block without
            # any runs in escript's own mode for that release.
            check = subprocess.run(
                ["escript", "-s", src],
                capture_output=True, text=True, timeout=o_shim_common.step_timeout(),
            )
            if check.returncode != 0:
                send_err("escript found errors in the Erlang block\n"
                         + _failure_detail(check))
                return
            mode = ["-i"] if check.stdout.strip() else []

            result = subprocess.run(
                ["escript", *mode, src],
                capture_output=True, text=True, timeout=o_shim_common.step_timeout(),
            )
            if result.returncode != 0:
                send_err(f"escript exited with code {result.returncode}\n"
                         + _failure_detail(result))
            else:
                send_ok(stdout_result(result.stdout))

    except subprocess.TimeoutExpired:
        send_err("Erlang execution timed out")
    except FileNotFoundError:
        send_err("escript is not installed or not in PATH")
    except Exception:
        send_err(traceback.format_exc())


command_loop(handle_exec)
