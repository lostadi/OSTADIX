#!/usr/bin/env python3
"""Structural comparison of two capture-worker revisions.

Usage:  python3 -I -B compare_workers.py OLD_WORKER.py NEW_WORKER.py HELPER.py

HELPER.py is tools/ocore-runtime/libc/build_inventory.py, which executes an
allowlisted worker. The output says which top-level definitions changed, were
added or were removed, whether imports and other module-level statements are
identical, and whether anything the helper reaches in the worker changed.
"""
import ast
import hashlib
import json
import re
import sys
from pathlib import Path


def top_level(tree):
    out = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out[node.name] = ("definition", node)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    out[target.id] = ("constant", node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            out[node.target.id] = ("constant", node)
    return out


def dump(node):
    return ast.dump(node, include_attributes=False)


def closure(names, roots):
    seen, stack = set(), list(roots)
    while stack:
        name = stack.pop()
        if name in seen or name not in names:
            continue
        seen.add(name)
        stack.extend(node.id for node in ast.walk(names[name][1]) if isinstance(node, ast.Name))
    return seen


def main(argv):
    old_raw, new_raw = Path(argv[1]).read_bytes(), Path(argv[2]).read_bytes()
    helper = Path(argv[3]).read_text()
    old_tree, new_tree = ast.parse(old_raw.decode()), ast.parse(new_raw.decode())
    old, new = top_level(old_tree), top_level(new_tree)
    changed = sorted(name for name in new if name in old and dump(new[name][1]) != dump(old[name][1]))
    added = sorted(name for name in new if name not in old)
    plain = (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Assign, ast.AnnAssign)
    other = lambda tree: [dump(node) for node in tree.body if not isinstance(node, plain)]
    imports = lambda tree: [dump(node) for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    literal = (ast.Constant, ast.Tuple, ast.List, ast.Set, ast.Dict, ast.Load)
    used = sorted(set(re.findall(r'worker\["([A-Za-z_0-9]+)"\]', helper)))
    reached_old, reached_new = closure(old, used), closure(new, used)
    result = {
        "old": {"bytes": len(old_raw), "sha256": hashlib.sha256(old_raw).hexdigest(), "top_level_names": len(old)},
        "new": {"bytes": len(new_raw), "sha256": hashlib.sha256(new_raw).hexdigest(), "top_level_names": len(new)},
        "removed": sorted(name for name in old if name not in new),
        "changed": changed,
        "added_constants": [name for name in added if new[name][0] == "constant"],
        "added_constants_are_pure_literals": all(
            all(isinstance(node, literal) for node in ast.walk(new[name][1].value))
            for name in added if new[name][0] == "constant"),
        "added_definitions": [name for name in added if new[name][0] == "definition"],
        "imports_identical": imports(old_tree) == imports(new_tree),
        "other_module_level_statements_identical": other(old_tree) == other(new_tree),
        "other_module_level_statements": [type(node).__name__ for node in new_tree.body if not isinstance(node, plain)],
        "helper_uses_from_worker": used,
        "helper_reaches": sorted(reached_new),
        "helper_reach_same_set": reached_old == reached_new,
        "helper_reach_changed_or_added": sorted(name for name in reached_new if name in changed or name in added),
    }
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
