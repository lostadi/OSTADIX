#!/usr/bin/env python3
"""Structural comparison of two capture-worker revisions.

Usage:  python3 -I -B compare_workers.py OLD_WORKER.py NEW_WORKER.py HELPER.py

HELPER.py is tools/ocore-runtime/libc/build_inventory.py, which executes an
allowlisted worker and then uses names from the executed namespace.

The output lists every module-level statement that is not a function or class
definition and was added, removed or changed (assignments to any target
included), every top-level definition that was added, removed or changed,
code inside added or changed definitions that runs when the module is
executed (decorators, argument defaults, class bodies), and whether anything
the helper reaches changed.

Limits. Names the helper uses are found by the text pattern worker["name"];
every other line of the helper that mentions the worker is printed so a
reader can check for uses the pattern misses. Reach is followed through plain
names only, not through attribute access or globals().
"""
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

DEFINITION = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
LITERAL = (ast.Constant, ast.Tuple, ast.List, ast.Set, ast.Dict, ast.Load)


def dump(node):
    return ast.dump(node, include_attributes=False)


def definitions(tree):
    return {node.name: node for node in tree.body if isinstance(node, DEFINITION)}


def statements(tree):
    """Module-level statements other than definitions, keyed by their source text."""
    return {ast.unparse(node): node for node in tree.body if not isinstance(node, DEFINITION)}


def assigned_names(node):
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        targets = [node.target]
    else:
        targets = []
    return sorted({leaf.id for target in targets for leaf in ast.walk(target) if isinstance(leaf, ast.Name)})


def execution_time_code(node):
    """What runs when this definition statement itself is executed."""
    found = []
    for decorator in node.decorator_list:
        found.append("decorator " + ast.unparse(decorator))
    if isinstance(node, ast.ClassDef):
        for base in node.bases:
            if not isinstance(base, ast.Name):
                found.append("base " + ast.unparse(base))
        for item in node.body:
            if isinstance(item, DEFINITION):
                found.extend(f"{item.name}: {entry}" for entry in execution_time_code(item))
            elif not (isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant)):
                found.append("class body statement " + ast.unparse(item)[:80])
    else:
        arguments = node.args
        for default in [*arguments.defaults, *[value for value in arguments.kw_defaults if value is not None]]:
            if not all(isinstance(leaf, LITERAL) for leaf in ast.walk(default)):
                found.append("non-literal default " + ast.unparse(default))
    return found


def closure(tree, roots):
    names = dict(definitions(tree))
    for node in tree.body:
        for name in assigned_names(node):
            names[name] = node
    seen, stack = set(), list(roots)
    while stack:
        name = stack.pop()
        if name in seen or name not in names:
            continue
        seen.add(name)
        stack.extend(leaf.id for leaf in ast.walk(names[name]) if isinstance(leaf, ast.Name))
    return seen


def main(argv):
    old_raw, new_raw = Path(argv[1]).read_bytes(), Path(argv[2]).read_bytes()
    helper = Path(argv[3]).read_text()
    old_tree, new_tree = ast.parse(old_raw.decode()), ast.parse(new_raw.decode())
    old_defs, new_defs = definitions(old_tree), definitions(new_tree)
    old_statements, new_statements = statements(old_tree), statements(new_tree)
    changed_defs = sorted(name for name in new_defs if name in old_defs and dump(new_defs[name]) != dump(old_defs[name]))
    added_defs = sorted(name for name in new_defs if name not in old_defs)
    added_statements = [text for text in new_statements if text not in old_statements]
    removed_statements = [text for text in old_statements if text not in new_statements]
    touched_names = sorted({name for text in added_statements + removed_statements
                            for name in assigned_names(new_statements.get(text) or old_statements.get(text))})
    used = sorted(set(re.findall(r'worker\["([A-Za-z_0-9]+)"\]', helper)))
    reached_old, reached_new = closure(old_tree, used), closure(new_tree, used)
    imports = lambda tree: [dump(node) for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    execution = {name: execution_time_code(new_defs[name]) for name in added_defs + changed_defs}
    result = {
        "old": {"bytes": len(old_raw), "sha256": hashlib.sha256(old_raw).hexdigest(),
                "module_level_statements": len(old_tree.body)},
        "new": {"bytes": len(new_raw), "sha256": hashlib.sha256(new_raw).hexdigest(),
                "module_level_statements": len(new_tree.body)},
        "definitions": {"removed": sorted(name for name in old_defs if name not in new_defs),
                        "changed": changed_defs, "added": added_defs},
        "other_module_level_statements": {
            "added": [text[:160] for text in added_statements],
            "removed": [text[:160] for text in removed_statements],
            "names_they_assign": touched_names,
            "added_are_literal_assignments_to_plain_names": all(
                isinstance(new_statements[text], ast.Assign)
                and all(isinstance(target, ast.Name) for target in new_statements[text].targets)
                and all(isinstance(leaf, LITERAL) for leaf in ast.walk(new_statements[text].value))
                for text in added_statements),
            "imports_identical": imports(old_tree) == imports(new_tree)},
        "code_that_runs_when_added_or_changed_definitions_execute": {
            name: entries for name, entries in execution.items() if entries},
        "helper": {"names_used_by_pattern": used,
                   "other_lines_that_mention_the_worker": [
                       line.strip()[:140] for line in helper.splitlines()
                       if re.search(r"\bworker\b", line) and not re.search(r'worker\["[A-Za-z_0-9]+"\]', line)
                       and not line.lstrip().startswith("#")],
                   "reaches": sorted(reached_new), "reach_is_the_same_set": reached_old == reached_new,
                   "reached_names_that_changed_or_are_new": sorted(
                       name for name in reached_new
                       if name in changed_defs or name in added_defs or name in touched_names)},
    }
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
