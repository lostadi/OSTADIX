#!/usr/bin/env python3
"""Backend shim for lua^(...)_lua blocks.

Runs the block as a Lua script and captures stdout as the result. O values
arrive as Lua globals, set the way lua_preamble in backend.rs sets them.
"""
import sys
import shutil
import subprocess
import tempfile
import os
import traceback
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import o_shim_common
from o_shim_common import command_loop, write_wire_message
from o_shim_common import stdout_result

LUA_INTERPRETERS = ("lua", "lua5.5", "lua5.4", "lua5.3")

# Matches LUA_VERSION_CHECK in backend.rs.
LUA_VERSION_CHECK = 'if not math.type then error(_VERSION .. " is too old for a lua block, which needs Lua 5.3 or newer", 0) end'


def send_ok(value):
    write_wire_message({"status": "ok", "value": value})


def send_err(message):
    write_wire_message({"status": "err", "message": message})


def lua_string(text):
    """A Lua string on one line. Lua strings are bytes, so UTF-8 passes as it
    is; a control character is written by its three-digit code."""
    literal = []
    for ch in text:
        if ch in '"\\':
            literal.append("\\" + ch)
        elif ch < " " or ch == "\x7f":
            literal.append(f"\\{ord(ch):03d}")
        else:
            literal.append(ch)
    return '"' + "".join(literal) + '"'


def _number(oval):
    """The Python number in a numeric wire value, or None when it is neither
    an integer nor a binary float."""
    v = oval.get("v")
    if oval["t"] == "int":
        return int(v)
    if oval["t"] == "float":
        return float(v)
    if v.get("kind") == "int":
        return int(v["v"])
    if v.get("kind") == "binary_float":
        code = {"f32": ">f", "f64": ">d"}[v["format"]]
        return o_shim_common.struct.unpack(code, bytes(v["bits"]))[0]
    return None


def lua_value(oval, path):
    """Write a wire value as a Lua expression. `path` names a place in a list
    the way Lua indexes it, from 1."""
    t = oval.get("t")
    v = oval.get("v")
    if t == "null":
        return "nil"
    if t == "bool":
        return "true" if v else "false"
    if t == "str":
        return lua_string(v)
    if t == "text":
        return lua_string(v["utf8"])
    if t in ("int", "float", "number"):
        value = _number(oval)
        if isinstance(value, int) and -(2**63) <= value < 2**63:
            # Lua reads the digits before the sign, and 2^63 is a float. Only a
            # hexadecimal integer wraps around.
            return "0x8000000000000000" if value == -(2**63) else str(value)
        if isinstance(value, float) and o_shim_common.math.isfinite(value):
            return repr(value)
        raise ValueError(
            f"lua binding `{path}` has an unsupported numeric value (an integer beyond 64 "
            "bits, a non-finite float or an exact rational, decimal or complex number cannot "
            "cross as a Lua binding)"
        )
    if t == "list":
        items = []
        for index, item in enumerate(v, 1):
            place = f"{path}[{index}]"
            if item.get("t") == "null":
                raise ValueError(
                    f"lua binding `{place}` is null, and a Lua list cannot hold nil"
                )
            items.append(lua_value(item, place))
        return "{" + ",".join(items) + "}"
    if t == "map":
        return "{" + ",".join(
            f"[{lua_string(key)}]={lua_value(v[key], f'{path}.{key}')}" for key in sorted(v)
        ) + "}"
    raise ValueError(f"lua binding `{path}` has unsupported value type `{t}`")


def lua_preamble(bindings):
    """Set each O value as a Lua global, all on the block's first line. Reading
    one that Lua cannot hold raises the reason instead of giving nil. The
    locals keep this working when an O value replaces a global it uses."""
    if not bindings:
        return ""
    preamble = "do local _G,error,setmetatable=_G,error,setmetatable;"
    refused = ""
    for name in sorted(bindings):
        key = lua_string(name)
        try:
            literal = lua_value(bindings[name], name)
        except ValueError as reason:
            refused += f"[{key}]={lua_string(str(reason))},"
            literal = "nil"
        preamble += f"_G[{key}]={literal};"
    if refused:
        preamble += (
            f"local refused={{{refused}}};"
            "setmetatable(_G,{__index=function(_,name) "
            "if refused[name] then error(refused[name],2) end end});"
        )
    return preamble + "end;"


def handle_exec(cmd):
    code = cmd.get("code", "")
    bindings = cmd.get("bindings", {})

    try:
        interpreter = next(filter(None, map(shutil.which, LUA_INTERPRETERS)), None)
        if interpreter is None:
            send_err("No Lua interpreter found. Install Lua 5.3 or newer and make sure "
                     "that lua, lua5.5, lua5.4 or lua5.3 is in PATH.")
            return

        with tempfile.TemporaryDirectory() as tmpdir:
            src = os.path.join(tmpdir, "main.lua")
            with open(src, "w", encoding="utf-8", newline="") as f:
                f.write(lua_preamble(bindings) + code)

            result = subprocess.run(
                [interpreter, "-e", LUA_VERSION_CHECK, src],
                stdin=subprocess.DEVNULL, capture_output=True,
                timeout=o_shim_common.step_timeout(),
            )
        if result.returncode != 0:
            stderr = result.stderr.decode("utf-8", "replace").strip()
            send_err(f"lua exited with code {result.returncode}\n{stderr}")
        else:
            send_ok(stdout_result(result.stdout.decode("utf-8", "replace")))
    except subprocess.TimeoutExpired:
        send_err("lua execution exceeded the opt-in limit O_BACKEND_STEP_TIMEOUT_MS")
    except Exception:
        send_err(traceback.format_exc())


command_loop(handle_exec)
