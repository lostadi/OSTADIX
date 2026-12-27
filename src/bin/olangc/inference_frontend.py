"""Syntax only. The compiler runs this importer with python3 -I -S."""
import ast
import json
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def variable(node):
    require(type(node) is ast.Name and type(node.ctx) is ast.Load, 'need a variable')
    return node.id


def operand(node):
    if type(node) is ast.Constant and type(node.value) is int:
        return node.value
    return variable(node)


def parse(text):
    mod = ast.parse(text)
    compile(mod, "<inference>", "exec", dont_inherit=True)  # validate only
    require(len(mod.body) == 1 and type(mod.body[0]) is ast.FunctionDef,
            'expected one function')
    fn = mod.body[0]
    args = fn.args
    require(not (fn.decorator_list or fn.returns or getattr(fn, 'type_params', [])
                 or args.posonlyargs or args.defaults or args.vararg or args.kwarg
                 or args.kwonlyargs or any(a.annotation for a in args.args))
            and len(args.args) == 2, 'need two plain arguments')
    params = [a.arg for a in args.args]
    bound = set(params)
    require(len(bound) == 2, 'duplicate parameter')
    ops = []
    for stmt in fn.body[:-1]:
        require(type(stmt) is ast.Assign and len(stmt.targets) == 1
                and type(stmt.targets[0]) is ast.Name, 'need single assignments')
        dst = stmt.targets[0].id
        require(dst not in bound, 'no mutation or rebinding')
        call = stmt.value
        require(type(call) is ast.Call and type(call.func) is ast.Attribute
                and not call.keywords, 'need a direct method call')
        ops.append(dict(dst=dst, obj=variable(call.func.value), op=call.func.attr,
                        args=[operand(v) for v in call.args]))
        bound.add(dst)
    require(type(fn.body[-1]) is ast.Return, 'missing return')
    ret = fn.body[-1].value
    exports = [variable(t) for t in ret.elts] if type(ret) is ast.Tuple else [variable(ret)]
    require(type(ret) is not ast.Tuple or len(exports) >= 2, 'unsupported tuple')
    return dict(params=params, ops=ops, exports=exports)


if __name__ == '__main__':
    try:
        print(json.dumps(parse(sys.stdin.buffer.read().decode('utf-8'))))
    except (SyntaxError, ValueError, TypeError, RecursionError) as exc:
        sys.exit(str(exc))
