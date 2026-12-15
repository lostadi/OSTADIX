"""Tests for scripts/ocore_native_mir_reference.py.

Every expected value below is a literal computed by hand from the documented
rule it names; none is computed with the evaluator itself. Tests that need the
ocorec binary read its path from OCORE_TEST_OCOREC, or look for
target/release/ocorec and target/debug/ocorec in the repository. A missing
binary fails those tests unless OCORE_TEST_ALLOW_MISSING_OCOREC=1 is set, in
which case they are skipped with a message. No test needs an ISA toolchain or
executes compiled code: ocorec is used only to verify modules and to produce
lowered ocore-mir-v1 documents (--emit asm).
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "ocore_native_mir_reference.py"

_spec = importlib.util.spec_from_file_location("ocore_native_mir_reference", SCRIPT)
ref = importlib.util.module_from_spec(_spec)
sys.modules["ocore_native_mir_reference"] = ref
_spec.loader.exec_module(ref)

M64 = 18446744073709551615  # 2^64 - 1
TOP64 = 9223372036854775808  # 2^63

# ---------------------------------------------------------------------------
# Module builder (ocore-native-module-v1, field names from native_ir.rs)
# ---------------------------------------------------------------------------

# Type ids: 0 void, w = int w for w in 1..64, 65 pointer, 66 i128, 67 f64.
PTR, I128, F64 = 65, 66, 67


def _types():
    types = [{"kind": "void"}]
    types += [{"kind": "int", "bits": w} for w in range(1, 65)]
    types += [{"kind": "pointer", "address_space": 0}, {"kind": "int", "bits": 128},
              {"kind": "float", "bits": 64}]
    return types


def sig(params, result):
    return {"params": list(params), "result": result, "abi": "c", "variadic": False,
            "param_attributes": [], "result_attributes": [], "return_storage": None}


def fn(name, params, result, blocks, linkage="external", entry=None):
    return {"name": name, "linkage": linkage, "visibility": "default", "comdat": None,
            "alignment": 0, "signature": sig(params, result),
            "params": [{"id": i + 1, "ty": p} for i, p in enumerate(params)],
            "entry": blocks[0]["id"] if entry is None else entry, "blocks": blocks,
            "managed_method": None, "intrinsic": None, "exception_handling": None}


def decl(name, params, result, intrinsic=None):
    return {"name": name, "linkage": "external", "visibility": "default", "comdat": None,
            "alignment": 0, "signature": sig(params, result),
            "params": [{"id": i + 1, "ty": p} for i, p in enumerate(params)],
            "entry": None, "blocks": [], "managed_method": None, "intrinsic": intrinsic,
            "exception_handling": None}


def module(functions, triple="x86_64-unknown-linux-gnu", abi=None):
    return {
        "format": "ocore-native-module-v1", "name": "reference-tests",
        "target": {"triple": triple, "data_layout": "e-p:64:64-i64:64-i128:128",
                   "pointer_bits": 64, "little_endian": True, "abi": abi,
                   "tls_profile": None, "atomic_profile": None},
        "semantics": "llvm_defined_behavior_v1", "types": _types(), "globals": [],
        "functions": functions, "aliases": [], "comdats": [],
        "noalias_metadata": {"domains": [], "scopes": [], "lists": [], "attachments": []},
        "atomic_sync_scopes": [],
        "provenance": {"input_sha256": "0" * 64, "frontend": "reference-tests",
                       "frontend_version": "1", "importer": "reference-tests",
                       "importer_version": "1", "source_function_count": len(functions),
                       "source_global_count": 0, "source_alias_count": 0,
                       "referenced_comdat_count": 0, "noalias_metadata_source": [],
                       "refinements": []},
    }


def V(i):
    return {"kind": "value", "id": i}


def C(w, bits):
    return {"kind": "int", "ty": w, "bits": str(bits)}


def UNDEF(w):
    return {"kind": "undef", "ty": w}


def POISON(w):
    return {"kind": "poison", "ty": w}


def ins(rid, w, op):
    return {"result": None if rid is None else {"id": rid, "ty": w}, "operation": op}


def binop(kind, lhs, rhs, flags=()):
    return {"op": "binary", "kind": kind, "lhs": lhs, "rhs": rhs, "flags": list(flags)}


def block(bid, instructions, terminator):
    return {"id": bid, "instructions": instructions, "terminator": terminator}


def ret(value=None):
    return {"op": "return", "value": value}


def jump(target):
    return {"op": "jump", "target": target}


def branch(cond, on_true, on_false):
    return {"op": "branch", "condition": cond, "on_true": on_true, "on_false": on_false}


def single(params, result, instructions, value=V(10), linkage="external"):
    """A module with one function f(params) whose entry block runs
    `instructions` and returns `value`."""
    return module([fn("f", params, result, [block(0, instructions, ret(value))], linkage)])


def binary_module(kind, w, flags=()):
    linkage = "external" if w in (1, 8, 16, 32, 64) else "internal"
    return single([w, w], w, [ins(10, w, binop(kind, V(1), V(2), flags))], linkage=linkage)


def unary_module(op, w_in, w_out):
    return single([w_in], w_out, [ins(10, w_out, op)], linkage="internal")


def ev(mod, args, function="f", steps=100000):
    return ref.evaluate(mod, function, args, steps)


def value(bits):
    return {"outcome": "value", "bits": bits}


TRAP_DIV = {"outcome": "trap", "cause": "division_by_zero"}

# ---------------------------------------------------------------------------
# Hand-computed tables: (width, a, b, expected)
# ---------------------------------------------------------------------------

BINARY_CASES = {
    # [L:width.mask] wrap at w
    "add": [(1, 1, 1, 0), (7, 100, 50, 22), (13, 8000, 500, 308),
            (32, 4294967295, 2, 1), (33, 8589934591, 1, 0), (64, M64, 5, 4)],
    "sub": [(1, 0, 1, 1), (7, 3, 5, 126), (13, 0, 1, 8191),
            (32, 5, 7, 4294967294), (33, 0, 1, 8589934591), (64, 0, 1, M64)],
    "mul": [(1, 1, 1, 1), (7, 12, 11, 4), (13, 100, 100, 1808),
            (32, 65536, 65536, 0), (33, 65536, 65536, 4294967296),
            (64, 9223372036854775809, 3, 9223372036854775811)],
    "and": [(1, 1, 1, 1), (7, 85, 51, 17), (13, 8191, 4660, 4660),
            (32, 4294967295, 2863311530, 2863311530), (33, 8589934591, 4294967296, 4294967296),
            (64, M64, 12345, 12345)],
    "or": [(1, 0, 1, 1), (7, 85, 51, 119), (13, 4096, 1, 4097),
           (32, 2147483648, 1, 2147483649), (33, 4294967296, 1, 4294967297),
           (64, TOP64, 1, 9223372036854775809)],
    "xor": [(1, 1, 1, 0), (7, 85, 51, 102), (13, 8191, 1, 8190),
            (32, 4294967295, 4294967295, 0), (33, 8589934591, 4294967296, 4294967295),
            (64, M64, 1, 18446744073709551614)],
    # [L:shift.count_mask] count < w kept, count >= w ANDed with w-1
    "shl": [(1, 1, 0, 1), (1, 1, 1, 1),            # i1: count 1 -> 1&0 = 0
            (7, 3, 2, 12), (7, 127, 1, 126),
            (7, 1, 7, 64),                          # 7&6 = 6 (mod-7 reading: 1)
            (7, 1, 9, 1),                           # 9&6 = 0
            (13, 1, 12, 4096), (13, 1, 13, 4096),   # 13&12 = 12 (mod-13 reading: 1)
            (32, 5, 32, 5), (32, 5, 33, 10),        # 32&31 = 0, 33&31 = 1
            (33, 1, 32, 4294967296), (33, 1, 34, 4294967296),  # 34&32 = 32 (mod-33: 2)
            (64, 1, 64, 1), (64, 1, M64, TOP64)],   # 64&63 = 0, (2^64-1)&63 = 63
    "l_shr": [(1, 1, 1, 1), (7, 127, 7, 1),         # 7&6 = 6
              (13, 8191, 3, 1023), (32, 2147483648, 31, 1),
              (33, 8589934591, 33, 1),              # 33&32 = 32
              (64, M64, 63, 1), (64, M64, 65, 9223372036854775807)],  # 65&63 = 1
    "a_shr": [(1, 1, 1, 1),                         # -1 >> 0 = -1
              (7, 64, 7, 127), (7, 63, 7, 0),       # shift 6: -64>>6 = -1; 63>>6 = 0
              (13, 4096, 3, 7680),                  # -4096>>3 = -512 -> 8192-512
              (32, 2147483648, 4, 4160749568),      # -2^31>>4 = -2^27
              (33, 4294967296, 32, 8589934591),     # -2^32>>32 = -1
              (64, TOP64, 63, M64)],
    # [DIV] only a zero divisor traps
    "u_div": [(1, 1, 1, 1), (7, 127, 3, 42), (13, 8191, 10, 819), (32, 7, 9, 0),
              (33, 8589934591, 2, 4294967295), (64, M64, 2, 9223372036854775807)],
    "u_rem": [(1, 1, 1, 0), (7, 127, 3, 1), (13, 8191, 10, 1), (32, 7, 9, 7),
              (33, 8589934591, 4294967296, 4294967295), (64, M64, 2, 1)],
    # [DIV] truncating; MIN sdiv -1 = MIN, MIN srem -1 = 0; i1: -1/-1 = -1
    "s_div": [(1, 1, 1, 1),
              (7, 121, 2, 125),                     # -7/2 = -3
              (7, 7, 126, 125),                     # 7/-2 = -3
              (7, 64, 127, 64),                     # MIN/-1 = MIN
              (13, 8191, 8191, 1),                  # -1/-1 = 1
              (32, 4294967196, 7, 4294967282),      # -100/7 = -14
              (33, 4294967296, 8589934591, 4294967296),
              (64, TOP64, M64, TOP64),
              (64, M64, 2, 0),                      # -1/2 = 0
              (64, 100, 18446744073709551613, 18446744073709551583)],  # 100/-3 = -33
    "s_rem": [(1, 1, 1, 0),
              (7, 121, 2, 127),                     # -7 srem 2 = -1
              (7, 7, 126, 1),                       # 7 srem -2 = 1
              (7, 64, 127, 0),
              (13, 8191, 8191, 0),
              (32, 4294967196, 7, 4294967294),      # -100 srem 7 = -2
              (33, 4294967296, 8589934591, 0),
              (64, TOP64, M64, 0),
              (64, 100, 18446744073709551613, 1)],
}

ICMP_CASES = [
    ("eq", 13, 5, 5, 1), ("ne", 13, 5, 5, 0), ("eq", 64, M64, M64, 1), ("ne", 33, 1, 2, 1),
    ("ult", 7, 127, 0, 0), ("slt", 7, 127, 0, 1),
    ("ugt", 7, 63, 64, 0), ("sgt", 7, 63, 64, 1),
    ("sge", 7, 64, 64, 1), ("sle", 7, 127, 64, 0),
    ("uge", 33, 4294967296, 4294967295, 1), ("sge", 33, 4294967296, 4294967295, 0),
    ("slt", 1, 1, 0, 1), ("sgt", 1, 1, 0, 0), ("ult", 1, 1, 0, 0), ("ule", 1, 0, 1, 1),
    ("ule", 64, 0, M64, 1), ("sle", 64, 0, M64, 0),
    ("slt", 64, TOP64, 9223372036854775807, 1),
    ("sgt", 32, 2147483647, 2147483648, 1), ("ugt", 32, 2147483647, 2147483648, 0),
]

CAST_CASES = [
    # (kind, from, to, value, expected)
    ("trunc", 33, 7, 8589934591, 127), ("trunc", 64, 32, 4294967301, 5),
    ("trunc", 64, 1, 2, 0), ("trunc", 64, 1, 3, 1),          # [L:i1.mask]
    ("trunc", 13, 1, 4097, 1), ("trunc", 64, 13, M64, 8191),
    ("z_ext", 7, 64, 127, 127), ("z_ext", 1, 33, 1, 1), ("z_ext", 32, 33, 4294967295, 4294967295),
    ("s_ext", 7, 13, 64, 8128), ("s_ext", 1, 64, 1, M64),
    ("s_ext", 33, 64, 4294967296, 18446744069414584320), ("s_ext", 7, 64, 63, 63),
    ("s_ext", 32, 33, 2147483648, 6442450944), ("s_ext", 1, 7, 0, 0),
    ("bitcast", 32, 32, 123456, 123456), ("bitcast", 64, 64, M64, M64),
    ("bitcast", 13, 13, 8191, 8191),
]

MINMAX_CASES = [
    ("smin", 7, 127, 1, 127), ("smax", 7, 127, 1, 1), ("umin", 7, 127, 1, 1), ("umax", 7, 127, 1, 127),
    ("smin", 1, 1, 0, 1), ("smax", 1, 1, 0, 0), ("umin", 1, 1, 0, 0), ("umax", 1, 1, 0, 1),
    ("smin", 13, 4096, 4095, 4096), ("umin", 13, 4096, 4095, 4095),
    ("smax", 33, 4294967296, 5, 5), ("umax", 33, 4294967296, 5, 4294967296),
    ("smin", 32, 2147483648, 2147483647, 2147483648), ("umax", 32, 2147483648, 2147483647, 2147483648),
    ("smin", 64, TOP64, 0, TOP64), ("smax", 64, TOP64, 0, 0), ("umin", 64, TOP64, 0, 0),
]

CTPOP_CASES = [(32, 61680, 8), (32, 0, 0), (32, 4294967295, 32), (64, M64, 64), (64, TOP64, 1)]
CTLZ_CASES = [(32, 0, 32), (32, 1, 31), (32, 2147483648, 0), (64, 0, 64), (64, 1, 63),
              (64, TOP64, 0), (64, 4294967296, 31)]
ABS_CASES = [(32, 2147483648, 2147483648), (32, 4294967291, 5), (32, 5, 5),
             (64, M64, 1), (64, TOP64, TOP64), (64, 0, 0)]


def icmp_module(predicate, w):
    return single([w, w], 1, [ins(10, 1, {"op": "i_cmp", "predicate": predicate,
                                           "lhs": V(1), "rhs": V(2)})], linkage="internal")


def cast_module(kind, w_from, w_to):
    return unary_module({"op": "cast", "kind": kind, "value": V(1)}, w_from, w_to)


def minmax_module(kind, w):
    return single([w, w], w, [ins(10, w, {"op": "integer_min_max", "kind": kind,
                                           "lhs": V(1), "rhs": V(2)})], linkage="internal")


def ctpop_module(w):
    return unary_module({"op": "integer_population_count", "value": V(1)}, w, w)


def ctlz_module(w, poison):
    return unary_module({"op": "integer_count_leading_zeros", "value": V(1),
                         "zero_is_poison": poison}, w, w)


def abs_module(w, poison):
    return unary_module({"op": "integer_abs", "value": V(1), "int_min_is_poison": poison}, w, w)


def select_module(w):
    return module([fn("f", [1, w, w], w, [block(0, [ins(10, w, {
        "op": "select", "condition": V(1), "on_true": V(2), "on_false": V(3)})], ret(V(10)))],
        "internal")])


def sum_loop_module(w):
    """sum(n) = 0 + 1 + ... + (n-1) at width w, with phis."""
    return module([fn("sum", [w], w, [
        block(0, [], jump(1)),
        block(1, [ins(20, w, {"op": "phi", "incoming": [{"block": 0, "value": C(w, 0)},
                                                        {"block": 2, "value": V(23)}]}),
                  ins(21, w, {"op": "phi", "incoming": [{"block": 0, "value": C(w, 0)},
                                                        {"block": 2, "value": V(22)}]}),
                  ins(24, 1, {"op": "i_cmp", "predicate": "ult", "lhs": V(20), "rhs": V(1)})],
              branch(V(24), 2, 3)),
        block(2, [ins(22, w, binop("add", V(21), V(20))),
                  ins(23, w, binop("add", V(20), C(w, 1)))], jump(1)),
        block(3, [], ret(V(21))),
    ], "internal")])


def swap_loop_module():
    """swap(a, b, n): swap (x, y) n times through parallel phis; return x."""
    return module([fn("swap", [32, 32, 32], 32, [
        block(0, [], jump(1)),
        block(1, [ins(20, 32, {"op": "phi", "incoming": [{"block": 0, "value": V(1)},
                                                         {"block": 2, "value": V(21)}]}),
                  ins(21, 32, {"op": "phi", "incoming": [{"block": 0, "value": V(2)},
                                                         {"block": 2, "value": V(20)}]}),
                  ins(22, 32, {"op": "phi", "incoming": [{"block": 0, "value": V(3)},
                                                         {"block": 2, "value": V(23)}]}),
                  ins(24, 1, {"op": "i_cmp", "predicate": "eq", "lhs": V(22), "rhs": C(32, 0)})],
              branch(V(24), 3, 2)),
        block(2, [ins(23, 32, binop("sub", V(22), C(32, 1)))], jump(1)),
        block(3, [], ret(V(20))),
    ])])


def switch_module():
    w = 13
    return module([fn("sw", [w], 32, [
        block(0, [], {"op": "switch", "condition": V(1), "default": 4, "cases": [
            {"value": C(w, 0), "target": 1}, {"value": C(w, 4096), "target": 2},
            {"value": C(w, 8191), "target": 3}, {"value": C(w, 7), "target": 1}]}),
        block(1, [], ret(C(32, 10))),
        block(2, [], ret(C(32, 20))),
        block(3, [], ret(C(32, 30))),
        block(4, [], ret(C(32, 40))),
    ], "internal")])


def calls_module():
    fact = fn("fact", [64], 64, [
        block(0, [ins(10, 1, {"op": "i_cmp", "predicate": "eq", "lhs": V(1), "rhs": C(64, 0)})],
              branch(V(10), 1, 2)),
        block(1, [], ret(C(64, 1))),
        block(2, [ins(11, 64, binop("sub", V(1), C(64, 1))),
                  ins(12, 64, {"op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": "fact"},
                               "signature": sig([64], 64), "args": [V(11)]}),
                  ins(13, 64, binop("mul", V(1), V(12)))], ret(V(13))),
    ])

    def parity(name, other, base):
        return fn(name, [32], 1, [
            block(0, [ins(10, 1, {"op": "i_cmp", "predicate": "eq", "lhs": V(1), "rhs": C(32, 0)})],
                  branch(V(10), 1, 2)),
            block(1, [], ret(C(1, base))),
            block(2, [ins(11, 32, binop("sub", V(1), C(32, 1))),
                      ins(12, 1, {"op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": other},
                                  "signature": sig([32], 1), "args": [V(11)]})], ret(V(12))),
        ], "internal")

    depth = fn("depth", [32], 32, [
        block(0, [ins(10, 1, {"op": "i_cmp", "predicate": "eq", "lhs": V(1), "rhs": C(32, 0)})],
              branch(V(10), 1, 2)),
        block(1, [], ret(C(32, 0))),
        block(2, [ins(11, 32, binop("sub", V(1), C(32, 1))),
                  ins(12, 32, {"op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": "depth"},
                               "signature": sig([32], 32), "args": [V(11)]}),
                  ins(13, 32, binop("add", V(12), C(32, 1)))], ret(V(13))),
    ])
    forever = fn("forever", [32], 32, [
        block(0, [ins(10, 32, {"op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": "forever"},
                               "signature": sig([32], 32), "args": [V(1)]})], ret(V(10))),
    ])
    nothing = fn("nothing", [], 0, [block(0, [], ret())], "internal")
    after_void = fn("after_void", [], 32, [
        block(0, [ins(None, 0, {"op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": "nothing"},
                                "signature": sig([], 0), "args": []})], ret(C(32, 3)))])
    narrow = fn("narrow7", [7], 7, [block(0, [ins(10, 7, binop("add", V(1), C(7, 1)))], ret(V(10)))],
                "internal")
    calls_narrow = fn("calls_narrow", [7], 7, [
        block(0, [ins(10, 7, {"op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": "narrow7"},
                              "signature": sig([7], 7), "args": [V(1)]})], ret(V(10)))], "internal")
    return module([fact, parity("is_even", "is_odd", 1), parity("is_odd", "is_even", 0),
                   depth, forever, nothing, after_void, narrow, calls_narrow])


def traps_module():
    return module([
        fn("explicit", [32], 32, [block(0, [ins(10, 32, binop("add", V(1), C(32, 1))),
                                            ins(None, 0, {"op": "trap"}),
                                            ins(11, 32, binop("add", V(10), C(32, 1)))],
                                        ret(V(11)))]),
        fn("cold_trap", [1, 32], 32, [
            block(0, [], branch(V(1), 1, 2)),
            block(1, [ins(None, 0, {"op": "trap"})], ret(C(32, 9))),
            block(2, [], ret(V(2)))]),
        fn("unreach", [8], 8, [
            block(0, [ins(10, 1, {"op": "i_cmp", "predicate": "eq", "lhs": V(1), "rhs": C(8, 1)})],
                  branch(V(10), 1, 2)),
            block(1, [], {"op": "unreachable"}),
            block(2, [], ret(V(1)))]),
        fn("same_target", [1, 32], 32, [
            block(0, [], branch(V(1), 1, 1)),
            block(1, [ins(10, 32, {"op": "phi", "incoming": [{"block": 0, "value": V(2)}]})],
                  ret(V(10)))], "internal"),
        fn("spin", [32], 32, [block(0, [], jump(1)), block(1, [], jump(1))]),
        fn("two_steps", [32], 32, [block(0, [ins(10, 32, binop("add", V(1), C(32, 1)))], ret(V(10)))]),
        fn("void_fn", [32], 0, [block(0, [], ret())]),
        fn("markers", [32], 32, [block(0, [
            ins(None, 0, {"op": "assume", "condition": C(1, 1)}),
            ins(None, 0, {"op": "assume", "condition": C(1, 0)}),
            ins(10, 32, binop("add", V(1), C(32, 2)))], ret(V(10)))]),
    ])


def poison_module():
    return module([
        fn("add_undef", [13], 13, [block(0, [ins(10, 13, binop("add", V(1), UNDEF(13)))], ret(V(10)))],
           "internal"),
        fn("add_poison", [64], 64, [block(0, [ins(10, 64, binop("add", POISON(64), V(1)))], ret(V(10)))]),
        fn("freeze_undef", [], 33, [block(0, [ins(10, 33, {"op": "freeze", "value": UNDEF(33)})],
                                          ret(V(10)))], "internal"),
        fn("freeze_poison", [], 7, [block(0, [ins(10, 7, {"op": "freeze", "value": POISON(7)})],
                                          ret(V(10)))], "internal"),
        fn("freeze_value", [32], 32, [block(0, [ins(10, 32, {"op": "freeze", "value": V(1)})],
                                            ret(V(10)))]),
        fn("select_poison", [32, 32], 32, [block(0, [ins(10, 32, {
            "op": "select", "condition": POISON(1), "on_true": V(1), "on_false": V(2)})], ret(V(10)))]),
        fn("udiv_undef", [32], 32, [block(0, [ins(10, 32, binop("u_div", V(1), UNDEF(32)))],
                                          ret(V(10)))]),
        fn("branch_undef", [], 32, [block(0, [], branch(UNDEF(1), 1, 2)),
                                    block(1, [], ret(C(32, 1))), block(2, [], ret(C(32, 2)))]),
        fn("return_poison", [], 64, [block(0, [], ret(POISON(64)))]),
    ])


def identity_module(w):
    return module([fn("id", [w], w, [block(0, [], ret(V(1)))], "internal")])


def flags_module():
    return module([
        fn("add_nsw", [8, 8], 8, [block(0, [ins(10, 8, binop("add", V(1), V(2), ["nsw", "nuw"]))],
                                        ret(V(10)))]),
        fn("shl_nuw", [8, 8], 8, [block(0, [ins(10, 8, binop("shl", V(1), V(2), ["nuw"]))],
                                        ret(V(10)))]),
        fn("udiv_exact", [8, 8], 8, [block(0, [ins(10, 8, binop("u_div", V(1), V(2), ["exact"]))],
                                           ret(V(10)))]),
        fn("or_disjoint", [8, 8], 8, [block(0, [ins(10, 8, binop("or", V(1), V(2), ["disjoint"]))],
                                            ret(V(10)))]),
    ])


def signext_module():
    """An i8 result with the signext attribute; D2: compared at value width."""
    f = fn("narrow_return", [8], 8, [block(0, [ins(10, 8, binop("add", V(1), C(8, 100)))],
                                           ret(V(10)))])
    f["signature"]["result_attributes"] = ["signext"]
    g = fn("plain", [32], 32, [block(0, [], ret(V(1)))])
    g["control_effects"] = {"returns_twice": False}
    return module([f, g])


def positive_modules():
    """Every module the positive evaluator tests use, for structural verification."""
    seen = set()
    for kind, cases in BINARY_CASES.items():
        for w, *_ in cases:
            if (kind, w) not in seen:
                seen.add((kind, w))
                yield f"binary-{kind}-{w}", binary_module(kind, w)
    for predicate, w, *_ in ICMP_CASES:
        yield f"icmp-{predicate}-{w}", icmp_module(predicate, w)
    for kind, wf, wt, *_ in CAST_CASES:
        yield f"cast-{kind}-{wf}-{wt}", cast_module(kind, wf, wt)
    for kind, w, *_ in MINMAX_CASES:
        yield f"minmax-{kind}-{w}", minmax_module(kind, w)
    for w in (32, 64):
        yield f"ctpop-{w}", ctpop_module(w)
        for poison in (False, True):
            yield f"ctlz-{w}-{poison}", ctlz_module(w, poison)
            yield f"abs-{w}-{poison}", abs_module(w, poison)
    for w in (1, 7, 13, 32, 33, 64):
        yield f"select-{w}", select_module(w)
        yield f"identity-{w}", identity_module(w)
    yield "sum-13", sum_loop_module(13)
    yield "sum-64", sum_loop_module(64)
    yield "swap", swap_loop_module()
    yield "switch", switch_module()
    yield "calls", calls_module()
    yield "traps", traps_module()
    yield "poison", poison_module()
    yield "flags", flags_module()
    yield "signext", signext_module()


# ---------------------------------------------------------------------------
# Evaluator tests
# ---------------------------------------------------------------------------


class BinaryOperationTests(unittest.TestCase):
    def test_every_binary_operation_at_several_widths(self):
        for kind, cases in BINARY_CASES.items():
            for w, a, b, expected in cases:
                with self.subTest(kind=kind, w=w, a=a, b=b):
                    self.assertEqual(ev(binary_module(kind, w), [a, b]), value(expected))

    def test_widths_cover_the_required_set(self):
        for kind, cases in BINARY_CASES.items():
            widths = {w for w, *_ in cases}
            self.assertTrue({1, 7, 13, 32, 33, 64} <= widths, kind)

    def test_zero_divisor_traps_for_every_division_kind(self):
        for kind in ("u_div", "s_div", "u_rem", "s_rem"):
            for w, a in ((1, 1), (7, 64), (13, 5), (32, 0), (33, 4294967296), (64, TOP64)):
                with self.subTest(kind=kind, w=w):
                    self.assertEqual(ev(binary_module(kind, w), [a, 0]), TRAP_DIV)

    def test_zero_divisor_above_width_traps_after_entry_mask(self):
        # [L:entry.mask]: divisor 256 at i8 is 0 after masking.
        self.assertEqual(ev(binary_module("u_div", 8), [9, 256]), TRAP_DIV)
        self.assertEqual(ev(binary_module("s_rem", 7), [9, 128]), TRAP_DIV)

    def test_poison_flags_do_not_change_the_wrapped_result(self):
        mod = flags_module()
        self.assertEqual(ev(mod, [200, 100], "add_nsw"), value(44))   # 300 mod 256
        self.assertEqual(ev(mod, [129, 1], "shl_nuw"), value(2))      # 258 mod 256
        self.assertEqual(ev(mod, [7, 2], "udiv_exact"), value(3))
        self.assertEqual(ev(mod, [3, 3], "or_disjoint"), value(3))  # overlapping bits: plain or


class CompareCastSelectTests(unittest.TestCase):
    def test_integer_compares(self):
        for predicate, w, a, b, expected in ICMP_CASES:
            with self.subTest(predicate=predicate, w=w, a=a, b=b):
                self.assertEqual(ev(icmp_module(predicate, w), [a, b]), value(expected))

    def test_casts(self):
        for kind, wf, wt, v, expected in CAST_CASES:
            with self.subTest(kind=kind, wf=wf, wt=wt, v=v):
                self.assertEqual(ev(cast_module(kind, wf, wt), [v]), value(expected))

    def test_select(self):
        for w, a, b in ((1, 1, 0), (7, 100, 3), (13, 8191, 0), (32, 7, 9),
                        (33, 8589934591, 1), (64, M64, 2)):
            with self.subTest(w=w):
                self.assertEqual(ev(select_module(w), [1, a, b]), value(a))
                self.assertEqual(ev(select_module(w), [0, a, b]), value(b))
                # condition bit above i1 is masked: 2 -> 0
                self.assertEqual(ev(select_module(w), [2, a, b]), value(b))


class IntrinsicTests(unittest.TestCase):
    def test_min_max(self):
        for kind, w, a, b, expected in MINMAX_CASES:
            with self.subTest(kind=kind, w=w, a=a, b=b):
                self.assertEqual(ev(minmax_module(kind, w), [a, b]), value(expected))

    def test_ctpop(self):
        for w, v, expected in CTPOP_CASES:
            with self.subTest(w=w, v=v):
                self.assertEqual(ev(ctpop_module(w), [v]), value(expected))

    def test_ctlz_zero_gives_width_whatever_the_flag(self):
        for poison in (False, True):
            for w, v, expected in CTLZ_CASES:
                with self.subTest(w=w, v=v, poison=poison):
                    self.assertEqual(ev(ctlz_module(w, poison), [v]), value(expected))

    def test_abs_min_stays_min_whatever_the_flag(self):
        for poison in (False, True):
            for w, v, expected in ABS_CASES:
                with self.subTest(w=w, v=v, poison=poison):
                    self.assertEqual(ev(abs_module(w, poison), [v]), value(expected))

    def test_assume_and_markers_have_no_effect(self):
        # assume(false) is retained but does not change computation.
        self.assertEqual(ev(traps_module(), [5], "markers"), value(7))

    def test_noalias_scope_declaration_has_no_effect(self):
        mod = single([32], 32, [
            ins(None, 0, {"op": "no_alias_scope_decl", "scope_list": 0, "source_instruction": 0}),
            ins(10, 32, binop("add", V(1), C(32, 1)))])
        self.assertEqual(ev(mod, [41]), value(42))


class PoisonUndefTests(unittest.TestCase):
    # [L:poison.undef.zero] undef and poison operands are the constant 0.
    def test_undef_and_poison_operands_are_zero(self):
        mod = poison_module()
        self.assertEqual(ev(mod, [8191], "add_undef"), value(8191))
        self.assertEqual(ev(mod, [M64], "add_poison"), value(M64))
        self.assertEqual(ev(mod, [], "freeze_undef"), value(0))
        self.assertEqual(ev(mod, [], "freeze_poison"), value(0))
        self.assertEqual(ev(mod, [77], "freeze_value"), value(77))
        self.assertEqual(ev(mod, [1, 2], "select_poison"), value(2))
        self.assertEqual(ev(mod, [5], "udiv_undef"), TRAP_DIV)
        self.assertEqual(ev(mod, [], "branch_undef"), value(2))
        self.assertEqual(ev(mod, [], "return_poison"), value(0))


class ControlFlowTests(unittest.TestCase):
    def test_phi_loop(self):
        self.assertEqual(ev(sum_loop_module(13), [10], "sum"), value(45))
        self.assertEqual(ev(sum_loop_module(13), [200], "sum"), value(3516))  # 19900 mod 8192
        self.assertEqual(ev(sum_loop_module(64), [0], "sum"), value(0))

    def test_phis_are_parallel_transfers(self):
        mod = swap_loop_module()
        self.assertEqual(ev(mod, [1, 2, 0], "swap"), value(1))
        self.assertEqual(ev(mod, [1, 2, 1], "swap"), value(2))
        self.assertEqual(ev(mod, [1, 2, 2], "swap"), value(1))  # sequential reading gives 2
        self.assertEqual(ev(mod, [1, 2, 3], "swap"), value(2))

    def test_switch_chain_and_default(self):
        mod = switch_module()
        self.assertEqual(ev(mod, [0], "sw"), value(10))
        self.assertEqual(ev(mod, [4096], "sw"), value(20))
        self.assertEqual(ev(mod, [8191], "sw"), value(30))
        self.assertEqual(ev(mod, [7], "sw"), value(10))     # shared destination
        self.assertEqual(ev(mod, [5], "sw"), value(40))
        self.assertEqual(ev(mod, [8192], "sw"), value(10))  # masked to 0
        self.assertEqual(ev(mod, [M64], "sw"), value(30))   # masked to 8191

    def test_branch_with_both_edges_to_one_block(self):
        mod = traps_module()
        self.assertEqual(ev(mod, [1, 9], "same_target"), value(9))
        self.assertEqual(ev(mod, [0, 9], "same_target"), value(9))

    def test_explicit_trap_and_unreachable(self):
        mod = traps_module()
        self.assertEqual(ev(mod, [1], "explicit"), {"outcome": "trap", "cause": "explicit_trap"})
        self.assertEqual(ev(mod, [1, 4], "cold_trap"), {"outcome": "trap", "cause": "explicit_trap"})
        self.assertEqual(ev(mod, [0, 4], "cold_trap"), value(4))
        self.assertEqual(ev(mod, [1], "unreach"), {"outcome": "trap", "cause": "unreachable"})
        self.assertEqual(ev(mod, [2], "unreach"), value(2))

    def test_signext_result_is_compared_at_value_width(self):
        # [L:abi.return_extension] extends registers only; D2 "Routes are
        # compared at value width". 100 + 100 = 200 at i8 (-56 signed).
        self.assertEqual(ev(signext_module(), [100], "narrow_return"), value(200))

    def test_false_returns_twice_record_is_ordinary(self):
        self.assertEqual(ev(signext_module(), [9], "plain"), value(9))

    def test_void_return(self):
        self.assertEqual(ev(traps_module(), [3], "void_fn"), {"outcome": "void"})


class CallTests(unittest.TestCase):
    def test_recursion(self):
        mod = calls_module()
        self.assertEqual(ev(mod, [0], "fact"), value(1))
        self.assertEqual(ev(mod, [20], "fact"), value(2432902008176640000))
        self.assertEqual(ev(mod, [21], "fact"), value(14197454024290336768))  # 21! mod 2^64

    def test_mutual_recursion(self):
        mod = calls_module()
        self.assertEqual(ev(mod, [10], "is_even"), value(1))
        self.assertEqual(ev(mod, [7], "is_even"), value(0))
        self.assertEqual(ev(mod, [7], "is_odd"), value(1))

    def test_deep_recursion_does_not_use_host_recursion(self):
        self.assertEqual(ev(calls_module(), [50000], "depth", steps=10_000_000), value(50000))

    def test_unbounded_recursion_reaches_step_limit(self):
        self.assertEqual(ev(calls_module(), [1], "forever", steps=20000), {"outcome": "step_limit"})

    def test_void_callee_and_narrow_call(self):
        mod = calls_module()
        self.assertEqual(ev(mod, [], "after_void"), value(3))
        self.assertEqual(ev(mod, [127], "calls_narrow"), value(0))  # 127 + 1 at i7


class StepAndArgumentTests(unittest.TestCase):
    def test_step_definition(self):
        # one instruction plus one terminator are two steps
        mod = traps_module()
        self.assertEqual(ev(mod, [1], "two_steps", steps=2), value(2))
        self.assertEqual(ev(mod, [1], "two_steps", steps=1), {"outcome": "step_limit"})
        self.assertEqual(ev(mod, [1], "two_steps", steps=0), {"outcome": "step_limit"})

    def test_non_terminating_loop(self):
        self.assertEqual(ev(traps_module(), [1], "spin", steps=1000), {"outcome": "step_limit"})

    def test_entry_mask_discards_bits_above_the_width(self):
        # [L:entry.mask]
        self.assertEqual(ev(identity_module(7), [M64], "id"), value(127))
        self.assertEqual(ev(identity_module(1), [2], "id"), value(0))
        self.assertEqual(ev(identity_module(1), [3], "id"), value(1))
        self.assertEqual(ev(identity_module(13), [8192 + 5], "id"), value(5))
        self.assertEqual(ev(identity_module(32), [4294967296 + 9], "id"), value(9))
        self.assertEqual(ev(identity_module(33), [M64], "id"), value(8589934591))
        self.assertEqual(ev(identity_module(64), [M64], "id"), value(M64))

    def test_bad_arguments_are_refused(self):
        mod = identity_module(7)
        for args in ([1 << 64], [-1], [], [1, 2], [True], ["1"]):
            with self.subTest(args=args):
                with self.assertRaises(ref.ReferenceInputError):
                    ev(mod, args, "id")
        with self.assertRaises(ref.ReferenceInputError):
            ev(mod, [1], "missing")
        with self.assertRaises(ref.ReferenceInputError):
            ref.evaluate(mod, "id", [1], -1)


class UnsupportedTests(unittest.TestCase):
    def assertUnsupported(self, mod, function="f", args=(1,)):
        with self.assertRaises(ref.Unsupported):
            ref.evaluate(mod, function, list(args), 1000)

    def test_operations_outside_the_subset(self):
        cases = {
            "load": single([PTR], 32, [ins(10, 32, {"op": "load", "pointer": V(1), "alignment": 4,
                                                     "volatile": False})]),
            "alloca": single([32], 32, [ins(9, PTR, {"op": "alloca", "size": 4, "alignment": 4}),
                                        ins(10, 32, binop("add", V(1), V(1)))]),
            "float": single([F64, F64], F64, [ins(10, F64, {"op": "float_binary", "kind": "add",
                                                             "lhs": V(1), "rhs": V(2)})]),
            "overflow": single([32, 32], 32, [ins(10, 32, {"op": "integer_overflow", "kind": "add",
                                                            "signed": True, "lhs": V(1), "rhs": V(2)})]),
            "ptrtoint": single([PTR], 64, [ins(10, 64, {"op": "cast", "kind": "ptr_to_int",
                                                         "value": V(1)})]),
            "i128": single([I128, I128], I128, [ins(10, I128, binop("add", V(1), V(2)))]),
            "pointer-param": single([PTR], 32, [], value=C(32, 1)),
            "symbol-operand": single([64], 64, [ins(10, 64, binop("add", V(1), {
                "kind": "symbol", "ty": PTR, "name": "f"}))]),
            "null-operand": single([64], 1, [ins(10, 1, {"op": "i_cmp", "predicate": "eq",
                                                          "lhs": {"kind": "null", "ty": PTR},
                                                          "rhs": {"kind": "null", "ty": PTR}})]),
        }
        for name, mod in cases.items():
            with self.subTest(name=name):
                self.assertUnsupported(mod)

    def test_terminators_outside_the_subset(self):
        for name, term in {
            "indirect_branch": {"op": "indirect_branch", "address": V(1), "destinations": [1]},
            "resume": {"op": "resume", "value": V(1)},
            "invoke": {"op": "invoke", "callee": {"kind": "symbol", "ty": PTR, "name": "f"},
                       "signature": sig([32], 32), "args": [V(1)], "result": None,
                       "normal": 1, "unwind": 1},
        }.items():
            with self.subTest(name=name):
                mod = module([fn("f", [32], 32, [block(0, [], term), block(1, [], ret(V(1)))])])
                self.assertUnsupported(mod)

    def test_calls_outside_the_subset(self):
        to_declaration = module([
            fn("f", [32], 32, [block(0, [ins(10, 32, {
                "op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": "llvm.ctpop.i32"},
                "signature": sig([32], 32), "args": [V(1)]})], ret(V(10)))]),
            decl("llvm.ctpop.i32", [32], 32, "llvm.ctpop.i32")])
        indirect = single([PTR], 32, [ins(10, 32, {"op": "call", "callee": V(1),
                                                    "signature": sig([], 32), "args": []})])
        external = module([
            fn("f", [32], 32, [block(0, [ins(10, 32, {
                "op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": "elsewhere"},
                "signature": sig([32], 32), "args": [V(1)]})], ret(V(10)))]),
            decl("elsewhere", [32], 32)])
        for name, mod in {"declaration": to_declaration, "indirect": indirect,
                          "external": external}.items():
            with self.subTest(name=name):
                self.assertUnsupported(mod)

    def test_returns_twice_is_unsupported(self):
        mod = identity_module(32)
        mod["functions"][0]["control_effects"] = {"returns_twice": True}
        self.assertUnsupported(mod, "id")

    def test_unsupported_construct_in_an_uncalled_function_refuses_the_module(self):
        mod = module([
            fn("f", [32], 32, [block(0, [], ret(V(1)))]),
            fn("g", [PTR], 32, [block(0, [ins(10, 32, {"op": "load", "pointer": V(1),
                                                        "alignment": 4, "volatile": False})],
                                      ret(V(10)))]),
        ])
        self.assertUnsupported(mod)

    def test_retained_intrinsic_declarations_alone_are_accepted(self):
        mod = module([fn("f", [32], 32, [block(0, [], ret(V(1)))]),
                      decl("llvm.assume", [1], 0, "llvm.assume")])
        self.assertEqual(ref.evaluate(mod, "f", [5], 10), value(5))


class VectorsTests(unittest.TestCase):
    def test_results_document_shape(self):
        mod = binary_module("s_div", 7)
        vectors = {"format": "ocore-native-interpret-vectors-v1", "max_steps": 100,
                   "vectors": [{"function": "f", "args": ["121", "2"]},
                               {"function": "f", "args": ["1", "0"]},
                               {"function": "f", "args": ["64", "18446744073709551615"]}]}
        self.assertEqual(ref.evaluate_vectors(mod, vectors), {
            "format": "ocore-native-reference-results-v1",
            "results": [{"outcome": "value", "bits": "125"}, TRAP_DIV,
                        {"outcome": "value", "bits": "64"}]})

    def test_step_limit_and_void_in_vectors(self):
        mod = traps_module()
        vectors = {"format": "ocore-native-interpret-vectors-v1", "max_steps": 50,
                   "vectors": [{"function": "spin", "args": ["0"]},
                               {"function": "void_fn", "args": ["0"]}]}
        self.assertEqual(ref.evaluate_vectors(mod, vectors)["results"],
                         [{"outcome": "step_limit"}, {"outcome": "void"}])

    def test_malformed_vectors_refuse_the_document(self):
        mod = identity_module(7)
        for vectors in ({"format": "other", "max_steps": 1, "vectors": []},
                        {"format": "ocore-native-interpret-vectors-v1", "max_steps": 1,
                         "vectors": [{"function": "id", "args": ["-1"]}]},
                        {"format": "ocore-native-interpret-vectors-v1", "max_steps": 1,
                         "vectors": [{"function": "id", "args": [1]}]},
                        {"format": "ocore-native-interpret-vectors-v1", "max_steps": "1",
                         "vectors": []}):
            with self.subTest(vectors=vectors):
                with self.assertRaises(ref.ReferenceInputError):
                    ref.evaluate_vectors(mod, vectors)

    def test_command_line_eval(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "m.json").write_text(json.dumps(binary_module("u_rem", 13)))
            (tmp / "v.json").write_text(json.dumps({
                "format": "ocore-native-interpret-vectors-v1", "max_steps": 10,
                "vectors": [{"function": "f", "args": ["8191", "10"]}]}))
            run = subprocess.run([sys.executable, str(SCRIPT), "eval", str(tmp / "m.json"),
                                  str(tmp / "v.json"), str(tmp / "r.json")],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            results = json.loads((tmp / "r.json").read_text())
            self.assertEqual(results["format"], "ocore-native-reference-results-v1")
            self.assertEqual(len(results["module_sha256"]), 64)
            self.assertEqual(results["results"], [{"outcome": "value", "bits": "1"}])
            # a results path naming an input is refused
            run = subprocess.run([sys.executable, str(SCRIPT), "eval", str(tmp / "m.json"),
                                  str(tmp / "v.json"), str(tmp / "v.json")],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            # an unsupported module is refused and leaves no results
            (tmp / "bad.json").write_text(json.dumps(single([F64, F64], F64, [ins(10, F64, {
                "op": "float_binary", "kind": "add", "lhs": V(1), "rhs": V(2)})])))
            run = subprocess.run([sys.executable, str(SCRIPT), "eval", str(tmp / "bad.json"),
                                  str(tmp / "v.json"), str(tmp / "r.json")],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertFalse((tmp / "r.json").exists())
            run = subprocess.run([sys.executable, str(SCRIPT), "eval"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)


# ---------------------------------------------------------------------------
# ocorec-dependent tests
# ---------------------------------------------------------------------------


def _ocorec(test: unittest.TestCase) -> str:
    configured = os.environ.get("OCORE_TEST_OCOREC")
    candidates = [Path(configured)] if configured else [
        REPO / "target" / "release" / "ocorec", REPO / "target" / "debug" / "ocorec"]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    message = ("ocorec binary not found (set OCORE_TEST_OCOREC or build target/release/ocorec): "
               + ", ".join(str(c) for c in candidates))
    if os.environ.get("OCORE_TEST_ALLOW_MISSING_OCOREC") == "1":
        test.skipTest(message)
    test.fail(message)


TARGETS = {
    "x86_64-unknown-linux-gnu": "x86_64-unknown-none",
    "aarch64-unknown-linux-gnu": "aarch64-unknown-none",
    "riscv64-unknown-linux-gnu": "riscv64-unknown-none",
}


def _lower(test, ocorec, mod) -> dict:
    """Lower a module through --native-route mir --emit asm and return the
    receipt's mir_document (parsed). Nothing is assembled or executed."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "m.json").write_text(json.dumps(mod))
        run = subprocess.run([ocorec, str(tmp / "m.json"), "--input-kind", "native-ir",
                              "--target", TARGETS[mod["target"]["triple"]], "--native-route", "mir",
                              "--emit", "asm", "--native-route-receipt", str(tmp / "r.json"),
                              "-o", str(tmp / "m.s")], capture_output=True, text=True, cwd=tmp)
        test.assertEqual(run.returncode, 0, run.stderr)
        receipt = json.loads((tmp / "r.json").read_text())
        test.assertTrue(receipt["admitted"])
        return json.loads(receipt["mir_document"])


def division_module(triple="x86_64-unknown-linux-gnu", abi=None):
    """Every division kind at widths 1..64 samples, plus constant, undef,
    poison, repeated, post-trap, loop and x/x divisors. It contains exactly
    DIVISION_COUNT NativeIR division and remainder instructions."""
    functions = []
    for kind in ("u_div", "s_div", "u_rem", "s_rem"):
        for w in (1, 7, 8, 13, 16, 32, 33, 63, 64):
            linkage = "external" if w in (1, 8, 16, 32, 64) else "internal"
            functions.append(fn(f"{kind}_{w}", [w, w], w, [
                block(0, [ins(10, w, binop(kind, V(1), V(2)))], ret(V(10)))], linkage))
    functions += [
        fn("lit_nonzero", [64], 64, [block(0, [ins(10, 64, binop("s_div", V(1), C(64, 7)))], ret(V(10)))]),
        fn("lit_zero", [32], 32, [block(0, [ins(10, 32, binop("u_div", V(1), C(32, 0)))], ret(V(10)))]),
        fn("undef_div", [32], 32, [block(0, [ins(10, 32, binop("s_rem", V(1), UNDEF(32)))], ret(V(10)))]),
        fn("poison_div", [64], 64, [block(0, [ins(10, 64, binop("u_rem", V(1), POISON(64)))], ret(V(10)))]),
        fn("two_div", [16, 16], 16, [block(0, [ins(10, 16, binop("u_div", V(1), V(2))),
                                               ins(11, 16, binop("s_rem", V(10), V(2)))], ret(V(11)))]),
        fn("after_trap", [32, 32], 32, [block(0, [ins(None, 0, {"op": "trap"}),
                                                  ins(10, 32, binop("u_div", V(1), V(2)))], ret(V(10)))]),
        fn("x_over_x", [64], 64, [block(0, [ins(10, 64, binop("s_div", V(1), V(1)))], ret(V(10)))]),
        fn("const_dividend", [64], 64, [block(0, [ins(10, 64, binop("s_div", C(64, TOP64), V(1)))],
                                              ret(V(10)))]),
        fn("loop_div", [32, 32], 32, [
            block(0, [], jump(1)),
            block(1, [ins(20, 32, {"op": "phi", "incoming": [{"block": 0, "value": V(1)},
                                                             {"block": 2, "value": V(22)}]}),
                      ins(21, 32, {"op": "phi", "incoming": [{"block": 0, "value": V(2)},
                                                             {"block": 2, "value": V(23)}]}),
                      ins(24, 1, {"op": "i_cmp", "predicate": "eq", "lhs": V(21), "rhs": C(32, 0)})],
                  branch(V(24), 3, 2)),
            block(2, [ins(22, 32, binop("s_div", V(20), V(21))),
                      ins(23, 32, binop("sub", V(21), C(32, 1)))], jump(1)),
            block(3, [], ret(V(20)))]),
        # divisions right after control diamonds, helpers and calls
        fn("after_select", [1, 32, 32], 32, [block(0, [
            ins(10, 32, {"op": "select", "condition": V(1), "on_true": V(2), "on_false": V(3)}),
            ins(11, 32, binop("s_div", V(2), V(10)))], ret(V(11)))]),
        fn("after_minmax", [32, 32], 32, [block(0, [
            ins(10, 32, {"op": "integer_min_max", "kind": "smin", "lhs": V(1), "rhs": V(2)}),
            ins(11, 32, binop("u_rem", V(1), V(10)))], ret(V(11)))]),
        fn("after_abs", [64], 64, [block(0, [
            ins(10, 64, {"op": "integer_abs", "value": V(1), "int_min_is_poison": False}),
            ins(11, 64, binop("s_div", V(1), V(10)))], ret(V(11)))]),
        fn("after_shift", [13, 13], 13, [block(0, [
            ins(10, 13, binop("shl", V(1), V(2))),
            ins(11, 13, binop("s_rem", V(1), V(10)))], ret(V(11)))], "internal"),
        fn("after_ctlz", [64], 64, [block(0, [
            ins(10, 64, {"op": "integer_count_leading_zeros", "value": V(1), "zero_is_poison": False}),
            ins(11, 64, binop("u_div", V(1), V(10)))], ret(V(11)))]),
        fn("callee", [16], 16, [block(0, [], ret(V(1)))], "internal"),
        fn("call_divisor", [16, 16], 16, [block(0, [
            ins(10, 16, {"op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": "callee"},
                         "signature": sig([16], 16), "args": [V(2)]}),
            ins(11, 16, binop("s_div", V(1), V(10)))], ret(V(11)))]),
    ]
    return module(functions, triple, abi)


# 4 kinds x 9 widths + lit_nonzero, lit_zero, undef_div, poison_div, two_div (2),
# after_trap, x_over_x, const_dividend, loop_div, after_select, after_minmax,
# after_abs, after_shift, after_ctlz, call_divisor
DIVISION_COUNT = 52


def _locate(doc, qualified_name):
    """Find the first Div/Rem of a body and its guard (test helper; the scan
    itself does not use it)."""
    names = [f["qualified_name"] for f in doc["functions"]]
    for bi, body in enumerate(doc["bodies"]):
        if names[body["source"]] != qualified_name:
            continue
        for c, blk in enumerate(body["blocks"]):
            for xi, instruction in enumerate(blk["instructions"]):
                if "Binary" in instruction and instruction["Binary"]["op"] in ("Div", "Rem"):
                    preds = [g for g, b in enumerate(body["blocks"])
                             if isinstance(b["terminator"], dict) and (
                                 b["terminator"].get("Jump") == c
                                 or c in (b["terminator"].get("Branch", {}).get("then_block"),
                                          b["terminator"].get("Branch", {}).get("else_block")))]
                    g_block = preds[0]
                    br = body["blocks"][g_block]["terminator"]["Branch"]
                    defs = {}
                    for b2 in body["blocks"]:
                        for i2 in b2["instructions"]:
                            (_, f2), = i2.items()
                            if "dst" in f2:
                                defs[f2["dst"]] = i2
                    eq = defs[br["condition"]]["Binary"]
                    zero = eq["rhs"] if "Const" in defs[eq["rhs"]] else eq["lhs"]
                    g = eq["lhs"] if zero == eq["rhs"] else eq["rhs"]
                    return {"body": bi, "C": c, "x": xi, "G": g_block, "trap": br["then_block"],
                            "e": br["condition"], "g": g, "zero": zero, "defs": defs,
                            "X": instruction["Binary"]}
    raise AssertionError(f"no division in {qualified_name}")


class GuardScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {}

    def doc(self, triple="x86_64-unknown-linux-gnu", abi=None):
        key = (triple, abi)
        if key not in self.docs:
            self.docs[key] = _lower(self, _ocorec(self), division_module(triple, abi))
        return copy.deepcopy(self.docs[key])

    def test_verifies_every_positive_evaluator_module(self):
        # The evaluator tests are about structurally valid modules.
        ocorec = _ocorec(self)
        with tempfile.TemporaryDirectory() as tmp:
            for name, mod in positive_modules():
                path = Path(tmp) / f"{name}.json"
                path.write_text(json.dumps(mod))
                run = subprocess.run([ocorec, str(path), "--input-kind", "native-ir",
                                      "--verify-native"], capture_output=True, text=True, cwd=tmp)
                self.assertEqual(run.returncode, 0, f"{name}: {run.stderr}")

    def test_accepts_real_lowered_documents_on_every_isa(self):
        for triple, abi in (("x86_64-unknown-linux-gnu", None), ("aarch64-unknown-linux-gnu", None),
                            ("riscv64-unknown-linux-gnu", "lp64d"), ("riscv64-unknown-linux-gnu", None)):
            with self.subTest(triple=triple, abi=abi):
                doc = self.doc(triple, abi)
                self.assertEqual(ref.scan_division_guards(doc), DIVISION_COUNT)
                self.assertEqual(ref.scan_division_guards(json.dumps(doc)), DIVISION_COUNT)

    def test_document_without_division_scans_zero(self):
        doc = _lower(self, _ocorec(self), module([fn("f", [32], 32, [block(0, [], ret(V(1)))])]))
        self.assertEqual(ref.scan_division_guards(doc), 0)

    def test_command_line_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.json"
            good.write_text(json.dumps(self.doc()))
            run = subprocess.run([sys.executable, str(SCRIPT), "scan", str(good)],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout.strip(), str(DIVISION_COUNT))
            bad = self.doc()
            loc = _locate(bad, "native_ir::u_div_64")
            bad["bodies"][loc["body"]]["blocks"][loc["G"]]["terminator"] = {"Jump": loc["C"]}
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps(bad))
            run = subprocess.run([sys.executable, str(SCRIPT), "scan", str(path)],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            run = subprocess.run([sys.executable, str(SCRIPT), "scan"], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)

    # -- accepted, semantically equivalent variants --------------------------

    def test_accepts_swapped_commutative_operands(self):
        doc = self.doc()
        loc = _locate(doc, "native_ir::u_div_64")
        eq = loc["defs"][loc["e"]]["Binary"]
        eq["lhs"], eq["rhs"] = eq["rhs"], eq["lhs"]
        self.assertEqual(ref.scan_division_guards(doc), DIVISION_COUNT)

    # -- mutations that must be rejected -------------------------------------

    def assertRejected(self, doc, fragment=None):
        with self.assertRaises(ref.GuardScanError) as caught:
            ref.scan_division_guards(doc)
        if fragment is not None:
            self.assertIn(fragment, caught.exception.reason)

    def mutate(self, name, change):
        doc = self.doc()
        loc = _locate(doc, name)
        change(doc["bodies"][loc["body"]], loc)
        return doc

    def test_rejects_guard_branch_replaced_by_jump(self):
        for name in ("native_ir::u_div_64", "native_ir::s_rem_32", "native_ir::s_div_64"):
            with self.subTest(name=name):
                def change(body, loc):
                    body["blocks"][loc["G"]]["terminator"] = {"Jump": loc["C"]}
                self.assertRejected(self.mutate(name, change), "conditional branch")

    def test_rejects_guard_testing_a_different_value(self):
        def change(body, loc):
            eq = loc["defs"][loc["e"]]["Binary"]
            other = loc["X"]["lhs"]  # the dividend
            if eq["lhs"] == loc["g"]:
                eq["lhs"] = other
            else:
                eq["rhs"] = other
        for name in ("native_ir::u_div_64", "native_ir::s_rem_32", "native_ir::s_div_64"):
            with self.subTest(name=name):
                doc = self.doc()
                loc = _locate(doc, name)
                if name != "native_ir::u_div_64":
                    # signed: the dividend's u64 source
                    loc["X"] = {"lhs": loc["defs"][loc["X"]["lhs"]]["Cast"]["value"]}
                change(doc["bodies"][loc["body"]], loc)
                self.assertRejected(doc)

    def test_rejects_trap_block_with_instructions(self):
        def change(body, loc):
            fresh = len(body["values"])
            body["values"].append(body["values"][loc["g"]])
            body["blocks"][loc["trap"]]["instructions"].append({"Const": {"dst": fresh, "value": 0}})
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "empty Unreachable")

    def test_rejects_trap_block_that_does_not_trap(self):
        def change(body, loc):
            body["blocks"][loc["trap"]]["terminator"] = {"Return": loc["g"]}
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "empty Unreachable")

    def test_rejects_second_predecessor(self):
        def change(body, loc):
            body["blocks"].append({"instructions": [], "terminator": {"Jump": loc["C"]}})
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "2 predecessors")

    def test_rejects_divisor_not_derived_from_the_guarded_value(self):
        def change(body, loc):
            loc["X"]["rhs"] = loc["X"]["lhs"]
        for name in ("native_ir::u_div_64", "native_ir::s_rem_32", "native_ir::s_div_64",
                     "native_ir_local::f10"):
            with self.subTest(name=name):
                self.assertRejected(self.mutate(name, change))

    def test_rejects_swapped_branch_polarity(self):
        def change(body, loc):
            br = body["blocks"][loc["G"]]["terminator"]["Branch"]
            br["then_block"], br["else_block"] = br["else_block"], br["then_block"]
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "equal-to-zero")

    def test_rejects_wrong_all_ones_constant_in_signed_64_adjustment(self):
        def change(body, loc):
            for d in loc["defs"].values():
                if "Const" in d and d["Const"]["value"] == M64:
                    d["Const"]["value"] = M64 - 1
        self.assertRejected(self.mutate("native_ir::s_div_64", change), "2^64-1")

    def test_rejects_signed_64_overflow_test_on_another_value(self):
        def change(body, loc):
            for d in loc["defs"].values():
                b = d.get("Binary")
                if b and b["op"] == "Eq" and loc["g"] in (b["lhs"], b["rhs"]) and d is not loc["defs"][loc["e"]]:
                    if b["lhs"] == loc["g"]:
                        b["lhs"] = loc["defs"][loc["X"]["lhs"]]["Cast"]["value"]
                    else:
                        b["rhs"] = loc["defs"][loc["X"]["lhs"]]["Cast"]["value"]
        self.assertRejected(self.mutate("native_ir::s_div_64", change))

    def test_rejects_narrow_signed_shape_changes(self):
        def bad_h(body, loc):
            for d in loc["defs"].values():
                if "Const" in d and d["Const"]["value"] == 2147483648:
                    d["Const"]["value"] = 3
        self.assertRejected(self.mutate("native_ir::s_rem_32", bad_h))

        def swapped_sub(body, loc):
            source = loc["defs"][loc["X"]["rhs"]]["Cast"]["value"]
            sub = loc["defs"][source]["Binary"]
            sub["lhs"], sub["rhs"] = sub["rhs"], sub["lhs"]
        self.assertRejected(self.mutate("native_ir::s_rem_32", swapped_sub))

    def test_rejects_division_in_the_entry_block(self):
        def change(body, loc):
            body["entry"] = loc["C"]
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "entry block")

    def test_rejects_duplicate_definition(self):
        def change(body, loc):
            body["blocks"][loc["C"]]["instructions"].insert(0, {"Const": {"dst": loc["g"], "value": 1}})
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "more than one definition")

    def test_rejects_guarded_value_defined_in_the_divided_block(self):
        def change(body, loc):
            for b in body["blocks"]:
                for i, instruction in enumerate(b["instructions"]):
                    (_, fields), = instruction.items()
                    if fields.get("dst") == loc["g"]:
                        moved = b["instructions"].pop(i)
                        body["blocks"][loc["C"]]["instructions"].insert(0, moved)
                        return
            raise AssertionError("definition of g not found")
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "redefined in the divided block")

    def test_rejects_guarded_value_without_definition(self):
        def change(body, loc):
            fresh = len(body["values"])
            body["values"].append(body["values"][loc["g"]])
            eq = loc["defs"][loc["e"]]["Binary"]
            if eq["lhs"] == loc["g"]:
                eq["lhs"] = fresh
            else:
                eq["rhs"] = fresh
            loc["X"]["rhs"] = fresh
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "no definition")

    def test_rejects_second_division_in_the_block(self):
        def change(body, loc):
            fresh = len(body["values"])
            body["values"].append(body["values"][loc["X"]["dst"]])
            body["blocks"][loc["C"]]["instructions"].insert(
                0, {"Binary": {"dst": fresh, "op": "Div", "lhs": loc["X"]["lhs"], "rhs": loc["X"]["rhs"]}})
        self.assertRejected(self.mutate("native_ir::u_div_64", change), "not the first division")

    def test_rejects_guard_that_is_not_an_equality_with_zero(self):
        def not_eq(body, loc):
            loc["defs"][loc["e"]]["Binary"]["op"] = "Less"
        self.assertRejected(self.mutate("native_ir::u_div_64", not_eq), "Bool Eq")

        def nonzero(body, loc):
            loc["defs"][loc["zero"]]["Const"]["value"] = 1
        self.assertRejected(self.mutate("native_ir::u_div_64", nonzero), "constant 0")

    def test_rejects_malformed_documents(self):
        for doc in ("not json", {"format": "other"}, {"format": "ocore-mir-v1", "types": []}):
            with self.subTest(doc=doc):
                with self.assertRaises(ref.GuardScanError):
                    ref.scan_division_guards(doc)


if __name__ == "__main__":
    unittest.main()
