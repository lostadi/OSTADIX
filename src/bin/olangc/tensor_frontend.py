"""Isolated syntax importer for olangc. Reads text from stdin, never runs it.

Profile: a single NumPy function of rank-two float32 arguments, immutable
single-assignment intermediates and a final return. A transpose is borrowed
only as a matrix-product operand. Every binding owns a fresh arithmetic result.
"""
import ast
import json
import keyword
import math
import sys

OPS = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.MatMult: "matmul"}
CMP = {ast.Gt: ">", ast.GtE: ">=", ast.Lt: "<", ast.LtE: "<=", ast.Eq: "==", ast.NotEq: "!="}


def require(ok, node, msg):
    if not ok:
        raise ValueError(f"line {getattr(node, 'lineno', 1)}: {msg}")


def identifier(s, node):
    require(s.isascii() and s.isidentifier() and not keyword.iskeyword(s)
            and not s.startswith(("_ot_", "__"))
            and s not in {"np", "type", "TypeError"}, node, "reserved or invalid name")
    return s


def literal(n):
    neg = isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub)
    scalar = n.operand if neg else n
    require(isinstance(scalar, ast.Constant) and type(scalar.value) in (int, float),
            n, "expected a numeric literal")
    v = scalar.value
    require((type(v) is int and abs(v) <= 2**24) or
            (type(v) is float and math.isfinite(v) and abs(v) <= 3.4028234663852886e38),
            n, "literal outside the supported domain")
    return repr(-v if neg else v)


def read(src):
    tree = ast.parse(src)
    require(len(tree.body) == 2, tree, "expected import numpy as np and one function")
    imp, fn = tree.body
    require(isinstance(imp, ast.Import) and len(imp.names) == 1 and
            (imp.names[0].name, imp.names[0].asname) == ("numpy", "np"),
            imp, "expected import numpy as np")
    require(isinstance(fn, ast.FunctionDef) and not fn.decorator_list and
            not fn.returns and not getattr(fn, "type_params", None), fn, "unsupported definition")
    name = identifier(fn.name, fn)
    a = fn.args
    require(a.args and not (a.posonlyargs or a.vararg or a.kwarg or a.kwonlyargs or a.defaults)
            and not any(arg.annotation for arg in a.args), fn, "plain arguments required")
    args = [identifier(arg.arg, arg) for arg in a.args]
    available = set(args)
    require(len(available) == len(args), fn, "duplicate argument")

    def load(n):
        require(isinstance(n, ast.Name) and n.id in available, n, "unknown tensor")
        return n.id

    def operand(n, op):
        if isinstance(n, ast.Name):
            return dict(kind="tensor", name=load(n))
        if op == "matmul":
            require(isinstance(n, ast.Attribute) and n.attr == "T", n, "expected matrix or transpose")
            return dict(kind="transpose", name=load(n.value))
        if isinstance(n, ast.Compare):
            require(op == "mul" and len(n.ops) == 1 and type(n.ops[0]) in CMP,
                    n, "only scalar comparisons inside products are supported")
            return dict(kind="predicate", name=load(n.left), cmp=CMP[type(n.ops[0])],
                        scalar=literal(n.comparators[0]))
        return dict(kind="scalar", text=literal(n))

    bindings = []
    for line in fn.body[:-1]:
        require(isinstance(line, ast.Assign) and len(line.targets) == 1 and
                isinstance(line.targets[0], ast.Name), line, "expected a fresh name")
        out = identifier(line.targets[0].id, line)
        require(out not in available, line, "rebinding or mutation")
        expr = line.value
        if isinstance(expr, ast.BinOp) and type(expr.op) in OPS:
            op, lhs, rhs = OPS[type(expr.op)], expr.left, expr.right
        elif (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
              and expr.func.attr in ("maximum", "minimum")
              and isinstance(expr.func.value, ast.Name) and expr.func.value.id == "np"
              and len(expr.args) == 2 and not expr.keywords):
            op, (lhs, rhs) = expr.func.attr, expr.args
        else:
            raise ValueError(f"line {line.lineno}: unsupported operation or escaping alias")
        left, right = operand(lhs, op), operand(rhs, op)
        require(any(t["kind"] in ("tensor", "transpose") for t in (left, right)),
                line, "expected a numeric tensor operand")
        bindings.append(dict(out=out, op=op, left=left, right=right))
        available.add(out)
    ret = fn.body[-1]
    require(isinstance(ret, ast.Return), ret, "expected final return")
    many = isinstance(ret.value, ast.Tuple)
    results = [load(t) for t in (ret.value.elts if many else [ret.value])]
    return dict(name=name, args=args, bindings=bindings, results=results, many=many)


if __name__ == "__main__":
    try:
        print(json.dumps(read(sys.stdin.buffer.read().decode("utf-8")), allow_nan=False))
    except (SyntaxError, ValueError, RecursionError) as exc:
        sys.exit(str(exc))
