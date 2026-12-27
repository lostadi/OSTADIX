#!/usr/bin/env python3
"""Backend shim for typescript^(...)_typescript blocks.

Type-checks and compiles the block with tsc, runs the result with Node.js,
and captures stdout. A type error fails the block before any of it runs.
O bindings arrive as the same constants a JavaScript block receives.
"""
import sys
import json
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


def send_ok(value):
    write_wire_message({"status": "ok", "value": value})


def send_err(message):
    write_wire_message({"status": "err", "message": message})


_MAX_SAFE_INTEGER = 9007199254740991
_IDENT_RE = o_shim_common.re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _int_literal(val):
    n = int(val)
    if -_MAX_SAFE_INTEGER <= n <= _MAX_SAFE_INTEGER:
        return str(n)
    return f"{n}n"


def _float_literal(val, path):
    f = float(val)
    if not o_shim_common.math.isfinite(f):
        raise ValueError(
            f"typescript binding `{path}` has unsupported non-finite float"
        )
    if f == 0.0 and o_shim_common.math.copysign(1.0, f) < 0.0:
        return "-0"
    return repr(f)


def _number_literal(num, path):
    if not isinstance(num, dict):
        raise ValueError(f"typescript binding `{path}` has invalid number payload")
    kind = num.get("kind")
    if kind == "int":
        return _int_literal(num.get("v", 0))
    if kind == "binary_float":
        fmt = num.get("format")
        bits = bytes(num.get("bits", []))
        if fmt == "f32" and len(bits) == 4:
            val = o_shim_common.struct.unpack(">f", bits)[0]
            return _float_literal(val, path)
        if fmt == "f64" and len(bits) == 8:
            val = o_shim_common.struct.unpack(">d", bits)[0]
            return _float_literal(val, path)
    raise ValueError(
        f"typescript binding `{path}` has unsupported numeric value `{kind}`"
    )


def _oval_to_ts_literal(oval, path):
    """Bindings are JavaScript literals, as in javascript_shim.py; tsc infers
    their types."""
    if not isinstance(oval, dict):
        return json.dumps(oval)
    t = oval.get("t")
    v = oval.get("v")
    if t == "str":
        return json.dumps(v)
    if t == "text":
        return json.dumps(v.get("utf8", "") if isinstance(v, dict) else "")
    if t == "int":
        return _int_literal(v)
    if t == "float":
        return _float_literal(v, path)
    if t == "number":
        return _number_literal(v, path)
    if t == "bool":
        return "true" if v else "false"
    if t == "null":
        return "null"
    if t == "list":
        items = [
            _oval_to_ts_literal(item, f"{path}[{idx}]")
            for idx, item in enumerate(v or [])
        ]
        return "[" + ", ".join(items) + "]"
    if t == "map":
        entries = []
        for key in sorted((v or {}).keys()):
            entries.append(
                f"{json.dumps(str(key))}: {_oval_to_ts_literal(v[key], f'{path}.{key}')}"
            )
        return "{" + ", ".join(entries) + "}"
    if t == "native":
        return json.dumps(oval)
    raise ValueError(f"typescript binding `{path}` has unsupported value type `{t}`")


def node_type_root(tsc):
    """Node's own type declarations, when they are installed beside the
    TypeScript compiler: `<packages>/typescript/bin/tsc` next to
    `<packages>/@types/node`. Matches typescript_node_type_root in backend.rs.
    """
    if not tsc:
        return None
    packages = Path(os.path.realpath(tsc)).parent.parent.parent
    root = packages / "@types"
    if (root / "node" / "package.json").is_file():
        return str(root)
    return None


def project(type_root):
    """The project file for one block, matching typescript_project in
    backend.rs: an ES module checked under `strict` and compiled for Node."""
    options = {
        "target": "es2022",
        "module": "nodenext",
        "moduleDetection": "force",
        "strict": True,
        "noEmitOnError": True,
        "skipLibCheck": True,
        "rootDir": ".",
        "outDir": "out",
    }
    if type_root is not None:
        options["lib"] = ["esnext"]
        options["typeRoots"] = [type_root]
        options["types"] = ["node"]
    return {"compilerOptions": options, "files": ["main.mts"]}


def handle_exec(cmd):
    code = cmd.get("code", "")
    bindings = cmd.get("bindings", {})

    # Inject bindings as top-level const declarations.
    preamble = ""
    try:
        for name in sorted(bindings.keys()):
            if not _IDENT_RE.match(name):
                continue
            oval = bindings[name]
            t = oval.get("t") if isinstance(oval, dict) else None
            if t in ("str", "text", "int", "float", "number", "bool", "null", "list", "map", "native"):
                preamble += f"const {name} = {_oval_to_ts_literal(oval, name)};\n"
    except ValueError as exc:
        send_err(str(exc))
        return

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "main.mts"), "w") as f:
                f.write(preamble + code)
            with open(os.path.join(tmpdir, "tsconfig.json"), "w") as f:
                json.dump(project(node_type_root(shutil.which("tsc"))), f)

            # Compile from the project's own directory, so diagnostics name
            # main.mts and not a path to this run's temporary directory.
            comp = subprocess.run(
                ["tsc", "--pretty", "false", "-p", "."],
                capture_output=True, text=True, cwd=tmpdir,
                timeout=o_shim_common.step_timeout(),
            )
            if comp.returncode != 0:
                # tsc reports diagnostics on stdout.
                detail = "\n".join(
                    part for part in (comp.stderr.strip(), comp.stdout.strip()) if part
                )
                send_err(f"tsc compilation failed\n{detail}")
                return

            result = subprocess.run(
                ["node", os.path.join(tmpdir, "out", "main.mjs")],
                capture_output=True, text=True, timeout=o_shim_common.step_timeout(),
            )
            if result.returncode != 0:
                stderr = result.stderr.strip()
                send_err(f"node exited with code {result.returncode}\n{stderr}")
            else:
                send_ok(stdout_result(result.stdout))

    except subprocess.TimeoutExpired:
        send_err("TypeScript compilation or execution timed out")
    except FileNotFoundError:
        send_err("tsc/node is not installed or not in PATH")
    except Exception:
        send_err(traceback.format_exc())


command_loop(handle_exec)
