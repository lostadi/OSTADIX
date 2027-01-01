#!/usr/bin/env python3
"""Independent reference evaluator and division-guard scan for the NativeIR
to MIR route (M1).

This file is written from the documented contract only (docs/OCORE.md, the
data format in native_ir.rs, the structural rules in native_verify.rs and the
ocore-mir-v1 document format in mir.rs / mir_file.rs). It does not use the
retained Rust reference interpreter or the lowering, so that it can disagree
with them. Every evaluation rule below cites, in a short comment, the
document statement it rests on. Abbreviations used in those comments:

  [L:<rule>]   the ledger table in docs/OCORE.md, "NativeIR to MIR route
               (M1, opt-in)", row <rule>.
  [DIV]        docs/OCORE.md, "Implemented native import boundary":
               "NativeIR integer division (udiv, sdiv, urem, srem) has one
               rule at every width from 1 through 64 ...".
  [MINMAX]     same section: "The imported scalar llvm.smin.iN ... Signed
               selection compares values at their declared width ...".
  [WIDTH]      same section: "Integer operations normalize to their declared
               width. Every legal LLVM shift count is preserved ...".
  [IR]         native_ir.rs data format (field names, doc comments).
  [VERIFY]     native_verify.rs structural rules.
  [OC]         docs/OCORE.md section 4, .oc integer rules ("Boolean values
               are normalized to 0 or 1", "Integer results are narrowed to
               their declared width after each operation").
  [LLVM]       the LLVM Language Reference, for defined integer behavior.

Nobody may edit this evaluator only to make it agree with another leg. A
disagreement is a finding to be reported, not a reason to change a rule.

Public API:
  evaluate(module, function, args, max_steps) -> outcome dict
  evaluate_vectors(module, vectors) -> results document
  scan_division_guards(document) -> int
  Unsupported, ReferenceInputError, GuardScanError

Command line:
  ocore_native_mir_reference.py eval MODULE.json VECTORS.json RESULTS.json
  ocore_native_mir_reference.py scan DOCUMENT.json
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any

MODULE_FORMAT = "ocore-native-module-v1"
VECTORS_FORMAT = "ocore-native-interpret-vectors-v1"
RESULTS_FORMAT = "ocore-native-reference-results-v1"
MIR_FORMAT = "ocore-mir-v1"

U64_LIMIT = 1 << 64


class Unsupported(Exception):
    """A construct outside the pure-integer subset, or a module this
    evaluator cannot read as a well-formed module. The evaluator never
    guesses a value for such a construct."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class ReferenceInputError(ValueError):
    """A malformed vector, argument list or function name (not a module
    construct)."""


class GuardScanError(Exception):
    """The static scan could not prove a division or remainder guarded."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# Width helpers
# ---------------------------------------------------------------------------


def _mask(w: int) -> int:
    return (1 << w) - 1


def _signed(v: int, w: int) -> int:
    # [L:sign.view] "Two's-complement reading at width w:
    # (v ^ 2^(w-1)) - 2^(w-1)". Signed i1 reads bit 1 as minus one
    # ([MINMAX] "signed i1 therefore treats the bit 1 as minus one").
    h = 1 << (w - 1)
    return (v ^ h) - h


def _wrap(v: int, w: int) -> int:
    # [L:width.mask] results are ANDed with 2^w-1; [WIDTH] "Integer
    # operations normalize to their declared width."
    return v & _mask(w)


# ---------------------------------------------------------------------------
# Module reading and whole-module audit
# ---------------------------------------------------------------------------

_SUPPORTED_OPS = {
    "binary",
    "i_cmp",
    "cast",
    "select",
    "freeze",
    "phi",
    "assume",
    "trap",
    "no_alias_scope_decl",
    "integer_min_max",
    "integer_abs",
    "integer_count_leading_zeros",
    "integer_population_count",
    "call",
}
_SUPPORTED_TERMINATORS = {"return", "jump", "branch", "switch", "unreachable"}
_BINARY_KINDS = {
    "add", "sub", "mul", "u_div", "s_div", "u_rem", "s_rem",
    "shl", "l_shr", "a_shr", "and", "or", "xor",
}
_ICMP_PREDICATES = {"eq", "ne", "ugt", "uge", "ult", "ule", "sgt", "sge", "slt", "sle"}
_CAST_KINDS = {"trunc", "z_ext", "s_ext", "bitcast"}
_MINMAX_KINDS = {"smin", "smax", "umin", "umax"}


class _Function:
    __slots__ = ("name", "params", "result_width", "entry", "blocks", "block_order")

    def __init__(self, name, params, result_width, entry, blocks, block_order):
        self.name = name
        # list of (value id, width)
        self.params = params
        # None for void
        self.result_width = result_width
        self.entry = entry
        # block id -> (phis, others, terminator)
        self.blocks = blocks
        self.block_order = block_order


class _Module:
    """A read-only, audited view of one ocore-native-module-v1 document."""

    def __init__(self, module: dict):
        if not isinstance(module, dict):
            raise Unsupported("module is not a JSON object")
        if module.get("format") != MODULE_FORMAT:
            raise Unsupported(f"module format is not {MODULE_FORMAT}")
        # [IR] Semantics::LlvmDefinedBehaviorV1 is the only declared semantics.
        if module.get("semantics") != "llvm_defined_behavior_v1":
            raise Unsupported("module semantics is not llvm_defined_behavior_v1")
        types = module.get("types")
        if not isinstance(types, list):
            raise Unsupported("module has no type table")
        self.types = types
        functions = module.get("functions")
        if not isinstance(functions, list):
            raise Unsupported("module has no function list")
        self.functions: dict[str, _Function] = {}
        self.declarations: set[str] = set()
        names = set()
        raw_defs = []
        for index, function in enumerate(functions):
            if not isinstance(function, dict) or not isinstance(function.get("name"), str):
                raise Unsupported(f"function {index} is malformed")
            name = function["name"]
            if name in names:
                raise Unsupported(f"duplicate function name {name!r}")
            names.add(name)
            # [IR] "None denotes an external declaration. A definition has an
            # entry block."
            if function.get("entry") is None:
                self.declarations.add(name)
                continue
            raw_defs.append(function)
        # Audit every definition, reachable or not, before any evaluation, so
        # that a module outside the subset is refused whatever path a vector
        # takes. This mirrors the documented whole-inventory admission audit
        # ("run an admission audit over the whole inventory (every function,
        # declaration, block, instruction, operand, attribute and terminator,
        # reachable or not)") without reproducing its refusal codes.
        for function in raw_defs:
            self.functions[function["name"]] = self._read_function(function)
        for function in raw_defs:
            self._audit_calls(function)

    # -- types -------------------------------------------------------------

    def int_width(self, type_id: Any, where: str) -> int:
        if not isinstance(type_id, int) or isinstance(type_id, bool):
            raise Unsupported(f"{where}: type id is not an integer")
        if not 0 <= type_id < len(self.types):
            raise Unsupported(f"{where}: type id {type_id} is out of range")
        ty = self.types[type_id]
        if not isinstance(ty, dict):
            raise Unsupported(f"{where}: malformed type {type_id}")
        if ty.get("kind") != "int":
            raise Unsupported(f"{where}: type {type_id} ({ty.get('kind')}) is not an integer")
        bits = ty.get("bits")
        # Subset: "Every NativeIR integer of width 1..64" ([Value model]).
        if not isinstance(bits, int) or not 1 <= bits <= 64:
            raise Unsupported(f"{where}: integer width {bits} is outside 1..64")
        return bits

    def is_void(self, type_id: Any) -> bool:
        return (
            isinstance(type_id, int)
            and 0 <= type_id < len(self.types)
            and isinstance(self.types[type_id], dict)
            and self.types[type_id].get("kind") == "void"
        )

    # -- operands ----------------------------------------------------------

    def operand(self, operand: Any, where: str):
        """Return a compiled operand: ("v", id, None) or ("c", bits, width)."""
        if not isinstance(operand, dict):
            raise Unsupported(f"{where}: malformed operand")
        kind = operand.get("kind")
        if kind == "value":
            vid = operand.get("id")
            if not isinstance(vid, int) or isinstance(vid, bool):
                raise Unsupported(f"{where}: malformed value operand")
            return ("v", vid, None)
        if kind == "int":
            w = self.int_width(operand.get("ty"), where)
            text = operand.get("bits")
            # [IR] Operand::Int: "Unsigned decimal representation of the exact
            # bit pattern."
            if not isinstance(text, str) or not text.isdigit() or not text.isascii():
                raise Unsupported(f"{where}: integer constant is not unsigned decimal")
            bits = int(text)
            if bits > _mask(w):
                raise Unsupported(f"{where}: integer constant {bits} exceeds width {w}")
            return ("c", bits, w)
        if kind in ("undef", "poison"):
            w = self.int_width(operand.get("ty"), where)
            # [L:poison.undef.zero] "Undef and poison operands are the constant
            # 0, as in the reference interpreter."
            return ("c", 0, w)
        raise Unsupported(f"{where}: operand kind {kind!r} is outside the pure-integer subset")

    # -- functions ---------------------------------------------------------

    def _read_function(self, function: dict) -> _Function:
        name = function["name"]
        where = f"function {name!r}"
        signature = function.get("signature")
        if not isinstance(signature, dict):
            raise Unsupported(f"{where}: missing signature")
        if signature.get("variadic"):
            raise Unsupported(f"{where}: variadic signature")
        if signature.get("return_storage") is not None:
            raise Unsupported(f"{where}: sret return storage")
        for field in ("exception_handling", "managed_method"):
            if function.get(field) is not None:
                raise Unsupported(f"{where}: {field} is outside the subset")
        # Like the reduced MIR, never infer an unreachable path or a
        # nonlocal transfer from a raw noreturn promise.
        if _returns_twice(function.get("control_effects")):
            raise Unsupported(f"{where}: returns_twice is outside the subset")
        if function.get("intrinsic") is not None:
            raise Unsupported(f"{where}: an intrinsic with a body")
        params_types = signature.get("params")
        params = function.get("params")
        if not isinstance(params_types, list) or not isinstance(params, list):
            raise Unsupported(f"{where}: malformed parameters")
        if len(params_types) != len(params):
            raise Unsupported(f"{where}: parameter count differs from its signature")
        compiled_params = []
        for i, (value, ty) in enumerate(zip(params, params_types)):
            if not isinstance(value, dict) or value.get("ty") != ty:
                raise Unsupported(f"{where}: parameter {i} type differs from its signature")
            compiled_params.append((value.get("id"), self.int_width(ty, f"{where} parameter {i}")))
        result_ty = signature.get("result")
        result_width = None if self.is_void(result_ty) else self.int_width(result_ty, f"{where} result")

        blocks = function.get("blocks")
        if not isinstance(blocks, list) or not blocks:
            raise Unsupported(f"{where}: a definition without blocks")
        compiled = {}
        order = []
        for block in blocks:
            if not isinstance(block, dict) or not isinstance(block.get("id"), int):
                raise Unsupported(f"{where}: malformed block")
            bid = block["id"]
            # [IR] BlockId values are identifiers, not positions (blocks may
            # appear in any order); look them up by id.
            if bid in compiled:
                raise Unsupported(f"{where}: duplicate block id {bid}")
            compiled[bid] = self._read_block(block, f"{where} block {bid}")
            order.append(bid)
        entry = function.get("entry")
        if entry not in compiled:
            raise Unsupported(f"{where}: entry block {entry} does not exist")
        # [VERIFY] the entry block has no phi.
        if compiled[entry][0]:
            raise Unsupported(f"{where}: phi in the entry block")
        for bid, (_, _, terminator) in compiled.items():
            for target in _successors(terminator):
                if target not in compiled:
                    raise Unsupported(f"{where} block {bid}: branch to unknown block {target}")
        for bid, (phis, _, _) in compiled.items():
            for _, _, incoming in phis:
                for pred, _ in incoming:
                    if pred not in compiled:
                        raise Unsupported(f"{where} block {bid}: phi names unknown block {pred}")
        return _Function(name, compiled_params, result_width, entry, compiled, order)

    def _read_block(self, block: dict, where: str):
        instructions = block.get("instructions")
        if not isinstance(instructions, list):
            raise Unsupported(f"{where}: malformed instruction list")
        phis = []
        others = []
        for index, instruction in enumerate(instructions):
            here = f"{where} instruction {index}"
            if not isinstance(instruction, dict) or not isinstance(instruction.get("operation"), dict):
                raise Unsupported(f"{here}: malformed instruction")
            op = instruction["operation"]
            name = op.get("op")
            if name not in _SUPPORTED_OPS:
                raise Unsupported(f"{here}: operation {name!r} is outside the pure-integer subset")
            result = instruction.get("result")
            if result is None:
                result_id, result_width = None, None
            else:
                if not isinstance(result, dict) or not isinstance(result.get("id"), int):
                    raise Unsupported(f"{here}: malformed result")
                result_id = result["id"]
                result_width = self.int_width(result.get("ty"), here)
            if name == "phi":
                # [VERIFY] "phi must precede ordinary instructions".
                if others:
                    raise Unsupported(f"{here}: phi after an ordinary instruction")
                incoming = op.get("incoming")
                if result_id is None or not isinstance(incoming, list) or not incoming:
                    raise Unsupported(f"{here}: malformed phi")
                compiled_incoming = []
                for entry in incoming:
                    if not isinstance(entry, dict) or not isinstance(entry.get("block"), int):
                        raise Unsupported(f"{here}: malformed phi incoming entry")
                    compiled_incoming.append((entry["block"], self.operand(entry.get("value"), here)))
                phis.append((result_id, result_width, compiled_incoming))
                continue
            others.append(self._read_operation(name, op, result_id, result_width, here))
        terminator = self._read_terminator(block.get("terminator"), where)
        return (phis, others, terminator)

    def _read_operation(self, name, op, result_id, result_width, here):
        needs_result = name not in ("assume", "trap", "no_alias_scope_decl", "call")
        if needs_result and result_id is None:
            raise Unsupported(f"{here}: {name} without a result")
        if name in ("assume", "trap", "no_alias_scope_decl") and result_id is not None:
            raise Unsupported(f"{here}: {name} with a result")
        if name == "binary":
            kind = op.get("kind")
            if kind not in _BINARY_KINDS:
                raise Unsupported(f"{here}: binary kind {kind!r}")
            flags = op.get("flags", [])
            # [VERIFY] admits the LLVM poison flags nsw, nuw, exact and
            # disjoint (on or); they are ignored below (see _binary).
            if not isinstance(flags, list) or any(
                    f not in ("nsw", "nuw", "exact", "disjoint") for f in flags):
                raise Unsupported(f"{here}: unknown binary flags {flags!r}")
            return ("binary", result_id, result_width, kind,
                    self.operand(op.get("lhs"), here), self.operand(op.get("rhs"), here))
        if name == "i_cmp":
            predicate = op.get("predicate")
            if predicate not in _ICMP_PREDICATES:
                raise Unsupported(f"{here}: icmp predicate {predicate!r}")
            # [VERIFY] icmp yields a boolean (i1) result.
            if result_width != 1:
                raise Unsupported(f"{here}: icmp result is not i1")
            return ("i_cmp", result_id, result_width, predicate,
                    self.operand(op.get("lhs"), here), self.operand(op.get("rhs"), here))
        if name == "cast":
            kind = op.get("kind")
            if kind not in _CAST_KINDS:
                raise Unsupported(f"{here}: cast kind {kind!r} is outside the pure-integer subset")
            return ("cast", result_id, result_width, kind, self.operand(op.get("value"), here))
        if name == "select":
            return ("select", result_id, result_width,
                    self.operand(op.get("condition"), here),
                    self.operand(op.get("on_true"), here),
                    self.operand(op.get("on_false"), here))
        if name == "freeze":
            return ("freeze", result_id, result_width, self.operand(op.get("value"), here))
        if name == "assume":
            return ("assume", None, None, self.operand(op.get("condition"), here))
        if name == "trap":
            return ("trap", None, None)
        if name == "no_alias_scope_decl":
            return ("no_alias_scope_decl", None, None)
        if name == "integer_min_max":
            kind = op.get("kind")
            if kind not in _MINMAX_KINDS:
                raise Unsupported(f"{here}: min/max kind {kind!r}")
            return ("integer_min_max", result_id, result_width, kind,
                    self.operand(op.get("lhs"), here), self.operand(op.get("rhs"), here))
        if name == "integer_abs":
            if not isinstance(op.get("int_min_is_poison"), bool):
                raise Unsupported(f"{here}: malformed abs")
            return ("integer_abs", result_id, result_width, self.operand(op.get("value"), here))
        if name == "integer_count_leading_zeros":
            if not isinstance(op.get("zero_is_poison"), bool):
                raise Unsupported(f"{here}: malformed ctlz")
            return ("integer_count_leading_zeros", result_id, result_width,
                    self.operand(op.get("value"), here))
        if name == "integer_population_count":
            return ("integer_population_count", result_id, result_width,
                    self.operand(op.get("value"), here))
        if name == "call":
            if _returns_twice(op.get("control_effects")):
                raise Unsupported(f"{here}: a returns_twice call is outside the subset")
            callee = op.get("callee")
            # Subset: "direct calls between the module's own definitions".
            if not isinstance(callee, dict) or callee.get("kind") != "symbol" \
                    or not isinstance(callee.get("name"), str):
                raise Unsupported(f"{here}: call target is not a direct symbol")
            signature = op.get("signature")
            if not isinstance(signature, dict) or signature.get("variadic") \
                    or signature.get("return_storage") is not None:
                raise Unsupported(f"{here}: call signature is outside the subset")
            args = op.get("args")
            if not isinstance(args, list):
                raise Unsupported(f"{here}: malformed call arguments")
            return ("call", result_id, result_width, callee["name"],
                    [self.operand(a, here) for a in args])
        raise Unsupported(f"{here}: operation {name!r}")  # pragma: no cover

    def _read_terminator(self, terminator: Any, where: str):
        if not isinstance(terminator, dict):
            raise Unsupported(f"{where}: malformed terminator")
        name = terminator.get("op")
        if name not in _SUPPORTED_TERMINATORS:
            raise Unsupported(f"{where}: terminator {name!r} is outside the pure-integer subset")
        here = f"{where} terminator"
        if name == "return":
            value = terminator.get("value")
            return ("return", None if value is None else self.operand(value, here))
        if name == "jump":
            return ("jump", terminator.get("target"))
        if name == "branch":
            return ("branch", self.operand(terminator.get("condition"), here),
                    terminator.get("on_true"), terminator.get("on_false"))
        if name == "switch":
            cases = terminator.get("cases")
            if not isinstance(cases, list):
                raise Unsupported(f"{here}: malformed switch")
            compiled = []
            for case in cases:
                if not isinstance(case, dict):
                    raise Unsupported(f"{here}: malformed switch case")
                value = self.operand(case.get("value"), here)
                if value[0] != "c":
                    raise Unsupported(f"{here}: switch case is not a constant")
                compiled.append((value[1], value[2], case.get("target")))
            return ("switch", self.operand(terminator.get("condition"), here),
                    terminator.get("default"), compiled)
        return ("unreachable",)

    def _audit_calls(self, function: dict) -> None:
        compiled = self.functions[function["name"]]
        for bid in compiled.block_order:
            for instruction in compiled.blocks[bid][1]:
                if instruction[0] != "call":
                    continue
                callee_name = instruction[3]
                where = f"function {function['name']!r} block {bid}"
                if callee_name in self.declarations:
                    # A declaration has no body to evaluate (intrinsic or
                    # external); calling one is outside the subset.
                    raise Unsupported(f"{where}: call to declaration {callee_name!r}")
                callee = self.functions.get(callee_name)
                if callee is None:
                    raise Unsupported(f"{where}: call to unknown symbol {callee_name!r}")
                if len(instruction[4]) != len(callee.params):
                    raise Unsupported(f"{where}: call to {callee_name!r} has the wrong arity")
                if (instruction[1] is None) != (callee.result_width is None):
                    raise Unsupported(f"{where}: call to {callee_name!r} result shape differs")
                if instruction[2] is not None and instruction[2] != callee.result_width:
                    raise Unsupported(f"{where}: call to {callee_name!r} result width differs")


def _returns_twice(effects: Any) -> bool:
    if effects is None:
        return False
    if (not isinstance(effects, dict) or set(effects) - {"returns_twice", "noreturn"}
            or any(type(flag) is not bool for flag in effects.values())):
        raise Unsupported("malformed control_effects")
    return effects.get("returns_twice") is True


def _successors(terminator) -> list:
    name = terminator[0]
    if name == "jump":
        return [terminator[1]]
    if name == "branch":
        return [terminator[2], terminator[3]]
    if name == "switch":
        return [terminator[2]] + [target for _, _, target in terminator[3]]
    return []


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


class _Trap(Exception):
    def __init__(self, cause: str):
        super().__init__(cause)
        self.cause = cause


class _StepLimit(Exception):
    pass


class _Frame:
    __slots__ = ("function", "values", "block", "index", "previous", "call_result")

    def __init__(self, function: _Function, values: dict):
        self.function = function
        self.values = values
        self.block = function.entry
        self.index = 0
        self.previous = None
        # (result id, width) of the call this frame is waiting on
        self.call_result = None


def _read(frame: _Frame, operand, width: int | None = None) -> int:
    if operand[0] == "c":
        value, w = operand[1], operand[2]
    else:
        vid = operand[1]
        if vid not in frame.values:
            raise Unsupported(
                f"function {frame.function.name!r}: use of value {vid} before its definition")
        value, w = frame.values[vid]
    if width is not None and w != width:
        raise Unsupported(
            f"function {frame.function.name!r}: operand width {w} differs from {width}")
    return value


def _read_with_width(frame: _Frame, operand) -> tuple[int, int]:
    if operand[0] == "c":
        return operand[1], operand[2]
    vid = operand[1]
    if vid not in frame.values:
        raise Unsupported(
            f"function {frame.function.name!r}: use of value {vid} before its definition")
    return frame.values[vid]


def _binary(kind: str, a: int, b: int, w: int) -> int:
    # Flags (nsw, nuw, exact, disjoint) are ignored: [WIDTH] "Integer operations
    # normalize to their declared width", and [IR] Semantics: "no
    # optimization may assume dropped poison flags". The result is the
    # wrapped value (see the report's ambiguity on poison-producing flags).
    if kind == "add":
        return _wrap(a + b, w)  # [L:width.mask]
    if kind == "sub":
        return _wrap(a - b, w)  # [L:width.mask]
    if kind == "mul":
        return _wrap(a * b, w)  # [L:width.mask]
    if kind == "and":
        return a & b
    if kind == "or":
        return a | b
    if kind == "xor":
        return a ^ b
    if kind in ("shl", "l_shr", "a_shr"):
        # [L:shift.count_mask] "A count below w is kept; a count of w or more
        # is ANDed with w-1." The count is the rhs bit pattern at width w.
        # [WIDTH]: "Every legal LLVM shift count is preserved, including
        # non-power-of-two widths; poison-producing overshifts remain a
        # separately recorded refinement."
        count = b if b < w else b & (w - 1)
        if kind == "shl":
            return _wrap(a << count, w)  # [L:width.mask]
        if kind == "l_shr":
            return a >> count  # [LLVM] lshr fills with zero bits
        # [LLVM] ashr fills with the sign bit; [L:sign.view] gives the signed
        # reading and [L:width.mask] narrows the result.
        return _wrap(_signed(a, w) >> count, w)
    if kind in ("u_div", "u_rem", "s_div", "s_rem"):
        # [DIV] "Only a zero divisor traps"; [L:div.zero_trap].
        if b == 0:
            raise _Trap("division_by_zero")
        if kind == "u_div":
            return a // b
        if kind == "u_rem":
            return a % b
        sa, sb = _signed(a, w), _signed(b, w)
        # [LLVM] sdiv truncates toward zero; srem has the sign of the
        # dividend and satisfies a == (a sdiv b) * b + (a srem b).
        q = abs(sa) // abs(sb)
        if (sa < 0) != (sb < 0):
            q = -q
        if kind == "s_div":
            # [DIV] "Signed minimum divided by -1 does not trap: sdiv yields
            # the minimum, the wrapped quotient"; at i1 "-1 sdiv -1 is -1".
            # Wrapping the exact quotient 2^(w-1) gives exactly that.
            return _wrap(q, w)
        # [DIV] "srem yields 0" for minimum by -1 (and "-1 srem -1 is 0" at
        # i1); the exact remainder sa - q*sb is 0 there.
        return _wrap(sa - q * sb, w)
    raise Unsupported(f"binary kind {kind!r}")  # pragma: no cover


def _icmp(predicate: str, a: int, b: int, w: int) -> int:
    if predicate == "eq":
        return int(a == b)
    if predicate == "ne":
        return int(a != b)
    if predicate == "ugt":
        return int(a > b)
    if predicate == "uge":
        return int(a >= b)
    if predicate == "ult":
        return int(a < b)
    if predicate == "ule":
        return int(a <= b)
    # [L:signed.order] signed compares order the two's-complement readings
    # ([L:sign.view]) at width w.
    sa, sb = _signed(a, w), _signed(b, w)
    if predicate == "sgt":
        return int(sa > sb)
    if predicate == "sge":
        return int(sa >= sb)
    if predicate == "slt":
        return int(sa < sb)
    return int(sa <= sb)  # sle


def _cast(kind: str, value: int, from_w: int, to_w: int) -> int:
    if kind == "trunc":
        # [VERIFY] trunc requires from > to; [L:width.mask] / [L:i1.mask]
        # "Truncation to i1 is AND with 1, never a cast to bool."
        if not from_w > to_w:
            raise Unsupported("trunc does not narrow")
        return value & _mask(to_w)
    if kind == "z_ext":
        # [VERIFY] zext requires from < to. [Value model] "zext ... emit no
        # instruction": the zero-extended pattern is unchanged.
        if not from_w < to_w:
            raise Unsupported("zext does not widen")
        return value
    if kind == "s_ext":
        # [VERIFY] sext requires from < to; [LLVM] sext replicates the sign
        # bit; [L:sign.view] then [L:width.mask] at the destination width.
        if not from_w < to_w:
            raise Unsupported("sext does not widen")
        return _wrap(_signed(value, from_w), to_w)
    # bitcast: [VERIFY] integer bitcast requires equal widths; [Value model]
    # "a same-width integer bitcast ... emit no instruction".
    if from_w != to_w:
        raise Unsupported("integer bitcast changes width")
    return value


def _minmax(kind: str, a: int, b: int, w: int) -> int:
    # [L:intrinsic.minmax] "Signed and unsigned min/max select one operand by
    # the compare"; [MINMAX] "Signed selection compares values at their
    # declared width"; [L:signed.order].
    if kind == "umin":
        return a if a <= b else b
    if kind == "umax":
        return a if a >= b else b
    sa, sb = _signed(a, w), _signed(b, w)
    if kind == "smin":
        return a if sa <= sb else b
    return a if sa >= sb else b


def _abs(value: int, w: int) -> int:
    # [L:intrinsic.abs] "Wrapping magnitude; abs(MIN) is MIN whatever the
    # poison flag says." [IR] IntegerAbs: "INT_MIN remains INT_MIN".
    return _wrap(abs(_signed(value, w)), w)


def _ctlz(value: int, w: int) -> int:
    # [L:intrinsic.ctlz] "zero gives w whatever the poison flag says";
    # [IR] "LlvmDefinedBehaviorV1 realizes zero as the source width".
    return w - value.bit_length()


def _ctpop(value: int) -> int:
    # [L:intrinsic.ctpop]; [IR] "Same-width population count".
    return bin(value).count("1")


def _check_max_steps(max_steps: Any) -> int:
    if not isinstance(max_steps, int) or isinstance(max_steps, bool) or max_steps < 0:
        raise ReferenceInputError("max_steps must be a non-negative integer")
    return max_steps


def _run(mod: _Module, function: _Function, args: list[int], max_steps: int) -> dict:
    # STEP DEFINITION (not fixed by the documents; see the report): one step
    # is one executed NativeIR instruction (phis, markers and calls included)
    # or one executed terminator, in the caller and in every callee. A step
    # is taken only while fewer than max_steps steps have been taken;
    # otherwise the outcome is step_limit. Only the existence of a
    # step_limit outcome for a non-terminating vector is meaningful when
    # comparing with another leg (declared difference D6).
    steps = 0

    def step():
        nonlocal steps
        if steps >= max_steps:
            raise _StepLimit()
        steps += 1

    stack: list[_Frame] = []

    def enter(callee: _Function, raw_args: list[int]) -> _Frame:
        values = {}
        for (vid, w), raw in zip(callee.params, raw_args):
            # [L:entry.mask] "Every parameter is masked to its width on entry,
            # whatever the caller left above it."
            values[vid] = (raw & _mask(w), w)
        return _Frame(callee, values)

    def transfer(frame: _Frame, target: int) -> None:
        # [IR]/[VERIFY] phis are parallel transfers: "parallel phi transfers
        # snapshot every incoming leaf before replacing any destination".
        # [L:control.phi_edges] the incoming entry used is the first one
        # naming the predecessor block.
        phis = frame.function.blocks[target][0]
        pending = []
        for result_id, width, incoming in phis:
            step()
            for pred, operand in incoming:
                if pred == frame.block:
                    pending.append((result_id, _read(frame, operand, width), width))
                    break
            else:
                raise Unsupported(
                    f"function {frame.function.name!r} block {target}: phi has no entry "
                    f"for predecessor {frame.block}")
        for result_id, value, width in pending:
            frame.values[result_id] = (value, width)
        frame.previous = frame.block
        frame.block = target
        frame.index = 0

    stack.append(enter(function, args))
    try:
        while True:
            frame = stack[-1]
            phis, others, terminator = frame.function.blocks[frame.block]
            if frame.index < len(others):
                instruction = others[frame.index]
                frame.index += 1
                step()
                kind = instruction[0]
                if kind == "binary":
                    _, rid, w, op, lhs, rhs = instruction
                    a = _read(frame, lhs, w)
                    b = _read(frame, rhs, w)
                    frame.values[rid] = (_binary(op, a, b, w), w)
                elif kind == "i_cmp":
                    _, rid, w, predicate, lhs, rhs = instruction
                    a, aw = _read_with_width(frame, lhs)
                    b = _read(frame, rhs, aw)
                    frame.values[rid] = (_icmp(predicate, a, b, aw), 1)
                elif kind == "cast":
                    _, rid, w, op, value = instruction
                    v, vw = _read_with_width(frame, value)
                    frame.values[rid] = (_cast(op, v, vw, w), w)
                elif kind == "select":
                    _, rid, w, condition, on_true, on_false = instruction
                    c = _read(frame, condition, 1)
                    t = _read(frame, on_true, w)
                    f = _read(frame, on_false, w)
                    # [LLVM] select picks on_true when the i1 condition is 1.
                    frame.values[rid] = (t if c == 1 else f, w)
                elif kind == "freeze":
                    _, rid, w, value = instruction
                    # [Value model] "freeze ... emit no instruction"; operands
                    # are already deterministic ([L:poison.undef.zero]).
                    frame.values[rid] = (_read(frame, value, w), w)
                elif kind == "assume":
                    # [L:erase.no_code] "assume ... emit nothing"; [IR] "This
                    # unoptimized profile retains the assertion as IR but does
                    # not use it to transform computation." The condition is
                    # read (it must be a defined i1) and has no effect.
                    _read(frame, instruction[3], 1)
                elif kind == "no_alias_scope_decl":
                    pass  # [L:erase.no_code]
                elif kind == "trap":
                    # [L:trap.explicit_unreachable]; [IR] Trap: "Unconditionally
                    # end the executing path".
                    raise _Trap("explicit_trap")
                elif kind == "integer_min_max":
                    _, rid, w, op, lhs, rhs = instruction
                    a = _read(frame, lhs, w)
                    b = _read(frame, rhs, w)
                    frame.values[rid] = (_minmax(op, a, b, w), w)
                elif kind == "integer_abs":
                    _, rid, w, value = instruction
                    frame.values[rid] = (_abs(_read(frame, value, w), w), w)
                elif kind == "integer_count_leading_zeros":
                    _, rid, w, value = instruction
                    frame.values[rid] = (_ctlz(_read(frame, value, w), w), w)
                elif kind == "integer_population_count":
                    _, rid, w, value = instruction
                    frame.values[rid] = (_ctpop(_read(frame, value, w)), w)
                elif kind == "call":
                    _, rid, w, callee_name, call_args = instruction
                    callee = mod.functions[callee_name]
                    raw = [_read(frame, a, pw) for a, (_, pw) in zip(call_args, callee.params)]
                    frame.call_result = (rid, w)
                    stack.append(enter(callee, raw))
                else:  # pragma: no cover
                    raise Unsupported(f"operation {kind!r}")
                continue

            # terminator
            step()
            kind = terminator[0]
            if kind == "return":
                operand = terminator[1]
                result_width = frame.function.result_width
                if (operand is None) != (result_width is None):
                    raise Unsupported(
                        f"function {frame.function.name!r}: return does not match its result type")
                value = None if operand is None else _read(frame, operand, result_width)
                stack.pop()
                if not stack:
                    if value is None:
                        return {"outcome": "void"}
                    # The value at its width ([Value model]: "the exact w-bit
                    # pattern"); D2: "Routes are compared at value width", so
                    # signext/zeroext result attributes do not change it.
                    return {"outcome": "value", "bits": value}
                caller = stack[-1]
                rid, w = caller.call_result
                caller.call_result = None
                if rid is not None:
                    caller.values[rid] = (value, w)
            elif kind == "jump":
                transfer(frame, terminator[1])
            elif kind == "branch":
                c = _read(frame, terminator[1], 1)
                # [LLVM] br i1 takes on_true when the condition is 1.
                transfer(frame, terminator[2] if c == 1 else terminator[3])
            elif kind == "switch":
                v, w = _read_with_width(frame, terminator[1])
                # [L:control.switch_chain] "a chain of equality tests in case
                # order, then a jump to the default".
                target = terminator[2]
                for case_value, case_width, case_target in terminator[3]:
                    if case_width != w:
                        raise Unsupported(
                            f"function {frame.function.name!r}: switch case width differs")
                    if case_value == v:
                        target = case_target
                        break
                transfer(frame, target)
            else:
                # [L:control.unreachable] "The unreachable terminator becomes
                # MIR Unreachable" (trap class).
                raise _Trap("unreachable")
    except _Trap as trap:
        return {"outcome": "trap", "cause": trap.cause}
    except _StepLimit:
        return {"outcome": "step_limit"}


def _parse_args(args: Any, function: _Function) -> list[int]:
    if not isinstance(args, list):
        raise ReferenceInputError("args must be a list")
    if len(args) != len(function.params):
        raise ReferenceInputError(
            f"function {function.name!r} takes {len(function.params)} arguments, got {len(args)}")
    parsed = []
    for value in args:
        if not isinstance(value, int) or isinstance(value, bool):
            raise ReferenceInputError("arguments must be integers")
        # Arguments model 64-bit argument registers: bits above the parameter
        # width may be set and are masked by [L:entry.mask]. A value outside
        # 0..2^64-1 cannot be such a register and is refused.
        if not 0 <= value < U64_LIMIT:
            raise ReferenceInputError(f"argument {value} is outside 0..2^64-1")
        parsed.append(value)
    return parsed


def evaluate(module: dict, function: str, args: list, max_steps: int) -> dict:
    """Evaluate one call of `function` in `module`.

    Returns exactly one of {"outcome":"value","bits":int},
    {"outcome":"void"}, {"outcome":"trap","cause":...} or
    {"outcome":"step_limit"}. Raises Unsupported for a module outside the
    pure-integer subset and ReferenceInputError for a bad call.
    """
    return _evaluate_with(_Module(module), function, args, max_steps)


def _evaluate_with(mod: _Module, function: str, args: list, max_steps: int) -> dict:
    max_steps = _check_max_steps(max_steps)
    if not isinstance(function, str):
        raise ReferenceInputError("function name must be a string")
    target = mod.functions.get(function)
    if target is None:
        raise ReferenceInputError(f"no defined function named {function!r}")
    return _run(mod, target, _parse_args(args, target), max_steps)


def _parse_decimal(text: Any) -> int:
    if not isinstance(text, str) or not text.isascii() or not text.isdigit():
        raise ReferenceInputError(f"argument {text!r} is not an unsigned decimal string")
    return int(text)


def evaluate_vectors(module: dict, vectors: dict) -> dict:
    """Evaluate an ocore-native-interpret-vectors-v1 document.

    The result has format ocore-native-reference-results-v1 and the same
    "results" list shape as ocore-native-interpret-results-v1, with value bits
    as decimal strings. Any Unsupported or ReferenceInputError refuses the
    whole document (it propagates), as an interpreter error refuses the
    whole module.
    """
    if not isinstance(vectors, dict) or vectors.get("format") != VECTORS_FORMAT:
        raise ReferenceInputError(f"vectors format is not {VECTORS_FORMAT}")
    max_steps = _check_max_steps(vectors.get("max_steps"))
    entries = vectors.get("vectors")
    if not isinstance(entries, list):
        raise ReferenceInputError("vectors must be a list")
    mod = _Module(module)
    results = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("args"), list):
            raise ReferenceInputError("malformed vector entry")
        args = [_parse_decimal(a) for a in entry["args"]]
        outcome = _evaluate_with(mod, entry.get("function"), args, max_steps)
        if outcome["outcome"] == "value":
            outcome = {"outcome": "value", "bits": str(outcome["bits"])}
        results.append(outcome)
    return {"format": RESULTS_FORMAT, "results": results}


# ---------------------------------------------------------------------------
# Static zero-divisor guard scan over an ocore-mir-v1 document
# ---------------------------------------------------------------------------
#
# PRECONDITION. The scan reads the document's JSON and checks for itself that
# every value it relies on has exactly one definition in the body. It relies
# on the ocore-mir-v1 reader/verifier for the remaining SSA property:
# "definitions dominating their uses" (docs/OCORE.md, "Serialized O-core
# MIR"). A document the reader refuses is not one the backends compile, so
# this assumption costs nothing for documents taken from a route receipt.
#
# PROPERTY. For every Binary Div or Rem X in block C of a body:
#  (1) C is not the entry block (the entry has an implicit predecessor);
#      C has exactly one predecessor block G, G != C; G ends in
#      Branch{condition e, then_block T, else_block C} with T != C, and T has
#      no instructions and terminator Unreachable; e is defined by
#      Binary Eq whose operands are a value g and a value z defined by
#      Const 0; e is Bool, g and z are u64. g is not defined in C.
#  (2) X is the first Div or Rem in C (a block holds no branch before its
#      terminator, so no branch precedes X in C).
#  (3) The divisor of X is derived from g by one of three shapes, each with
#      its argument that nonzero g gives a nonzero divisor (below).
#
# WHY (1) MAKES g NONZERO AT X. When the then-edge is taken, the Eq is true
# and control reaches T, which traps (Unreachable) without executing
# anything. C is entered only from G through the else-edge, i.e. when
# Eq(g, 0) is false, i.e. g != 0 for the value of g current at G's
# terminator. g is not redefined in C, and no block runs between G and C, so
# the current value of g at X is the tested one. Any intermediate value v
# derived from g and used by X is current with respect to g: if a path ran
# from the last execution of g's definition to X without passing v's
# definition, then (since g's definition dominates v's) there would be a
# path from the entry to X avoiding v's definition, contradicting the
# verified rule that v's definition dominates its use at X.

_BOOL = "Bool"
_U64 = {"Int": {"signed": False, "bits": 64}}
_I64 = {"Int": {"signed": True, "bits": 64}}
_DIVISION_OPS = ("Div", "Rem")
_TOP_BIT = 1 << 63
_ALL_ONES = U64_LIMIT - 1


def _instruction_parts(instruction: Any) -> tuple[str, dict]:
    if not isinstance(instruction, dict) or len(instruction) != 1:
        raise GuardScanError("malformed MIR instruction")
    (name, body), = instruction.items()
    if not isinstance(body, dict):
        raise GuardScanError(f"malformed MIR {name} instruction")
    return name, body


def _unique_type(types: list, wanted: Any, label: str) -> int:
    matches = [i for i, t in enumerate(types) if t == wanted]
    if len(matches) != 1:
        raise GuardScanError(f"type table has {len(matches)} entries for {label}")
    return matches[0]


def _terminator_targets(terminator: Any) -> list[int]:
    if terminator == "Unreachable" or terminator == "Pending":
        return []
    if isinstance(terminator, dict) and len(terminator) == 1:
        (name, body), = terminator.items()
        if name == "Return":
            return []
        if name == "Jump":
            return [body]
        if name == "Branch" and isinstance(body, dict):
            return [body.get("then_block"), body.get("else_block")]
    raise GuardScanError(f"malformed MIR terminator {terminator!r}")


class _BodyScan:
    def __init__(self, document: dict, body: dict, body_index: int, types: dict):
        self.where = f"body {body_index}"
        self.types = types
        blocks = body.get("blocks")
        values = body.get("values")
        if not isinstance(blocks, list) or not isinstance(values, list):
            raise GuardScanError(f"{self.where}: malformed body")
        self.blocks = blocks
        self.value_types = values
        self.entry = body.get("entry")
        if not isinstance(self.entry, int) or not 0 <= self.entry < len(blocks):
            raise GuardScanError(f"{self.where}: malformed entry block")
        # value id -> (block index, instruction index, name, body)
        self.defs: dict[int, tuple[int, int, str, dict]] = {}
        self.preds: dict[int, set[int]] = {i: set() for i in range(len(blocks))}
        for bi, block in enumerate(blocks):
            if not isinstance(block, dict) or not isinstance(block.get("instructions"), list):
                raise GuardScanError(f"{self.where}: malformed block {bi}")
            for ii, instruction in enumerate(block["instructions"]):
                name, fields = _instruction_parts(instruction)
                dst = fields.get("dst")
                if dst is None:
                    continue
                if not isinstance(dst, int) or isinstance(dst, bool):
                    raise GuardScanError(f"{self.where}: malformed dst in block {bi}")
                # One definition per value, checked here rather than trusted.
                if dst in self.defs:
                    raise GuardScanError(f"{self.where}: value {dst} has more than one definition")
                self.defs[dst] = (bi, ii, name, fields)
            for target in _terminator_targets(block.get("terminator")):
                if not isinstance(target, int) or not 0 <= target < len(blocks):
                    raise GuardScanError(f"{self.where}: branch to unknown block {target!r}")
                self.preds[target].add(bi)

    # -- helpers -----------------------------------------------------------

    def type_of(self, value: Any) -> Any:
        if not isinstance(value, int) or not 0 <= value < len(self.value_types):
            raise GuardScanError(f"{self.where}: value {value!r} out of range")
        return self.value_types[value]

    def define(self, value: Any) -> tuple[int, int, str, dict]:
        if value not in self.defs:
            raise GuardScanError(f"{self.where}: value {value!r} has no definition")
        return self.defs[value]

    def is_const(self, value: Any, constant: int, type_index: int) -> bool:
        if value not in self.defs:
            return False
        _, _, name, fields = self.defs[value]
        return (name == "Const" and fields.get("value") == constant
                and self.type_of(value) == type_index)

    def binary(self, value: Any, op: str) -> dict | None:
        if value not in self.defs:
            return None
        _, _, name, fields = self.defs[value]
        if name == "Binary" and fields.get("op") == op:
            return fields
        return None

    def cast(self, value: Any, from_type: int, to_type: int) -> Any:
        """Return the cast source if `value` is Cast(from_type -> to_type)."""
        if value not in self.defs:
            return None
        _, _, name, fields = self.defs[value]
        if (name == "Cast" and fields.get("from") == from_type
                and fields.get("to") == to_type
                and self.type_of(value) == to_type
                and self.type_of(fields.get("value")) == from_type):
            return fields.get("value")
        return None

    # -- the property --------------------------------------------------------

    def check(self, c: int, x_index: int, x: dict) -> None:
        where = f"{self.where} block {c} instruction {x_index} ({x.get('op')})"
        u64, i64, boolean = self.types["u64"], self.types["i64"], self.types["bool"]

        # (2) X is the first Div or Rem in C.
        for earlier in self.blocks[c]["instructions"][:x_index]:
            name, fields = _instruction_parts(earlier)
            if name == "Binary" and fields.get("op") in _DIVISION_OPS:
                raise GuardScanError(f"{where}: not the first division in its block")

        # (1) single predecessor G, guard branch, empty trap block.
        if c == self.entry:
            raise GuardScanError(f"{where}: division in the entry block")
        preds = self.preds[c]
        if len(preds) != 1:
            raise GuardScanError(f"{where}: block has {len(preds)} predecessors, not 1")
        (g_block,) = preds
        if g_block == c:
            raise GuardScanError(f"{where}: block is its own predecessor")
        terminator = self.blocks[g_block].get("terminator")
        if not (isinstance(terminator, dict) and "Branch" in terminator):
            raise GuardScanError(f"{where}: predecessor {g_block} does not end in a conditional branch")
        branch = terminator["Branch"]
        trap = branch.get("then_block")
        if branch.get("else_block") != c or trap == c:
            raise GuardScanError(
                f"{where}: guard branch in block {g_block} does not send the equal-to-zero "
                f"edge to a trap block and the other edge to this block")
        trap_block = self.blocks[trap]
        if trap_block.get("instructions") != [] or trap_block.get("terminator") != "Unreachable":
            raise GuardScanError(f"{where}: guard target {trap} is not an empty Unreachable block")
        e = branch.get("condition")
        eq = self.binary(e, "Eq")
        if eq is None or self.type_of(e) != boolean:
            raise GuardScanError(f"{where}: guard condition {e!r} is not a Bool Eq")
        lhs, rhs = eq.get("lhs"), eq.get("rhs")
        candidates = []
        # Either operand order; if both are the zero constant, g is that
        # constant (observed when the NativeIR divisor is literal 0 or undef).
        if self.is_const(rhs, 0, u64):
            candidates.append(lhs)
        if self.is_const(lhs, 0, u64) and lhs != rhs:
            candidates.append(rhs)
        if not candidates:
            raise GuardScanError(f"{where}: guard Eq does not test against a u64 constant 0")

        x_type = self.type_of(x.get("dst"))
        if self.type_of(x.get("lhs")) != x_type or self.type_of(x.get("rhs")) != x_type:
            raise GuardScanError(f"{where}: division operands and result differ in type")
        reasons = []
        for g in candidates:
            try:
                self.define(g)  # exactly one definition (uniqueness checked above)
                if self.type_of(g) != u64:
                    raise GuardScanError(f"{where}: guarded value {g} is not u64")
                if g in self.defs and self.defs[g][0] == c:
                    raise GuardScanError(f"{where}: guarded value {g} is redefined in the divided block")
                if x_type == u64:
                    self.shape_unsigned(where, x, g)
                elif x_type == i64:
                    self.shape_signed(where, x, g, u64, i64, boolean)
                else:
                    raise GuardScanError(f"{where}: division type is neither u64 nor i64")
                return
            except GuardScanError as error:
                reasons.append(error.reason)
        raise GuardScanError("; ".join(reasons))

    def shape_unsigned(self, where: str, x: dict, g: int) -> None:
        # Shape U: the unsigned divisor is g itself. Nonzero g is a nonzero
        # divisor trivially.
        if x.get("rhs") != g:
            raise GuardScanError(f"{where}: unsigned divisor {x.get('rhs')} is not the guarded value {g}")

    def shape_signed(self, where, x, g, u64, i64, boolean) -> None:
        source = self.cast(x.get("rhs"), u64, i64)
        if source is None:
            raise GuardScanError(f"{where}: signed divisor is not a u64-to-i64 cast")
        # The cast preserves the 64-bit pattern: a same-width integer cast
        # changes no bits ([OC] "Integer results are narrowed to their
        # declared width after each operation" -- here there is nothing to
        # narrow; see the report's ambiguity list). A nonzero u64 pattern is
        # therefore a nonzero i64.
        if self.binary(source, "Sub") is not None:
            self.shape_signed_narrow(where, source, g, u64)
        elif self.binary(source, "Add") is not None:
            self.shape_signed_64(where, x, source, g, u64, i64, boolean)
        else:
            raise GuardScanError(f"{where}: signed divisor source is neither Sub nor Add")

    def shape_signed_narrow(self, where, source, g, u64) -> None:
        # Shape N: source = Sub(BitXor(g, h), h) with h = 2^(w-1), w in 1..63.
        # Argument: on 64-bit patterns, x -> x xor h and y -> y - h (mod 2^64)
        # are bijections, so f(x) = (x xor h) - h is a bijection, and
        # f(0) = h - h = 0. Hence f(g) = 0 only for g = 0: nonzero g gives a
        # nonzero divisor, for any h (the power-of-two requirement is checked
        # only to match the designed shape). Sub's operand order is fixed: the
        # pattern Sub(h, x xor h) is also a bijection with 0 -> 0, but it is
        # not the designed shape and is rejected.
        sub = self.binary(source, "Sub")
        if self.type_of(source) != u64:
            raise GuardScanError(f"{where}: narrow signed divisor source is not u64")
        xor_value, h_value = sub.get("lhs"), sub.get("rhs")
        xor = self.binary(xor_value, "BitXor")
        if xor is None or self.type_of(xor_value) != u64:
            raise GuardScanError(f"{where}: narrow signed divisor is not Sub(BitXor(g, h), h)")
        if xor.get("lhs") == g:
            h_other = xor.get("rhs")
        elif xor.get("rhs") == g:
            h_other = xor.get("lhs")
        else:
            raise GuardScanError(f"{where}: narrow signed divisor is not derived from guarded value {g}")
        h = self.const_value(h_value, u64)
        if h is None or self.const_value(h_other, u64) != h:
            raise GuardScanError(f"{where}: narrow signed divisor does not use one constant h twice")
        if h == 0 or h & (h - 1) or h > (1 << 62):
            raise GuardScanError(f"{where}: narrow signed divisor constant {h} is not 2^(w-1), w in 1..63")

    def shape_signed_64(self, where, x, source, g, u64, i64, boolean) -> None:
        # Shape S: source = Add(g, Add(ov, ov)), ov = BitAnd(c1, c2),
        # c1 = Cast(Bool->u64, Eq(a, 2^63)), c2 = Cast(Bool->u64, Eq(g, 2^64-1)),
        # where a is the u64 value whose i64 cast is the dividend of X.
        # Argument: each Bool is 0 or 1 ([OC] "Boolean values are normalized
        # to 0 or 1"), so each cast is 0 or 1 and ov = c1 AND c2 is 0 or 1.
        # If ov = 0 the divisor is g, nonzero. If ov = 1 then c2 = 1, so
        # g = 2^64-1 and g + 2 = 1 (mod 2^64), nonzero. The second conjunct
        # MUST test the same g against 2^64-1; with any other constant k, g = k
        # would not be ruled out and g = 2^64-2 (for example) gives 0.
        # The conjunct on the dividend is not needed for nonzeroness; it is
        # required only to match the designed shape.
        add = self.binary(source, "Add")
        if self.type_of(source) != u64:
            raise GuardScanError(f"{where}: signed 64-bit divisor source is not u64")
        if add.get("lhs") == g:
            twice = add.get("rhs")
        elif add.get("rhs") == g:
            twice = add.get("lhs")
        else:
            raise GuardScanError(f"{where}: signed 64-bit divisor is not derived from guarded value {g}")
        doubled = self.binary(twice, "Add")
        if doubled is None or self.type_of(twice) != u64 or doubled.get("lhs") != doubled.get("rhs"):
            raise GuardScanError(f"{where}: signed 64-bit adjustment is not Add(ov, ov)")
        ov = doubled.get("lhs")
        conj = self.binary(ov, "BitAnd")
        if conj is None or self.type_of(ov) != u64:
            raise GuardScanError(f"{where}: signed 64-bit ov is not a BitAnd")
        tests = []
        for c in (conj.get("lhs"), conj.get("rhs")):
            flag = self.cast(c, boolean, u64)
            eq = self.binary(flag, "Eq") if flag is not None else None
            if eq is None or self.type_of(flag) != boolean:
                raise GuardScanError(f"{where}: signed 64-bit ov conjunct is not a Bool-to-u64 cast of Eq")
            tests.append(eq)
        dividend_source = self.cast(x.get("lhs"), u64, i64)
        if dividend_source is None:
            raise GuardScanError(f"{where}: signed 64-bit dividend is not a u64-to-i64 cast")

        def tests_against(eq: dict, value: Any, constant: int) -> bool:
            a, b = eq.get("lhs"), eq.get("rhs")
            return ((a == value and self.const_value(b, u64) == constant)
                    or (b == value and self.const_value(a, u64) == constant))

        # One conjunct must be Eq(g, 2^64-1) and the other Eq(dividend, 2^63).
        if not any(tests_against(eq, g, _ALL_ONES) for eq in tests):
            raise GuardScanError(
                f"{where}: signed 64-bit ov does not test the guarded value {g} against 2^64-1")
        if not any(tests_against(tests[i], g, _ALL_ONES)
                   and tests_against(tests[1 - i], dividend_source, _TOP_BIT) for i in (0, 1)):
            raise GuardScanError(f"{where}: signed 64-bit ov does not test the dividend against 2^63")

    def const_value(self, value: Any, type_index: int) -> int | None:
        if value not in self.defs:
            return None
        _, _, name, fields = self.defs[value]
        if name != "Const" or self.type_of(value) != type_index:
            return None
        constant = fields.get("value")
        return constant if isinstance(constant, int) else None


def scan_division_guards(document: Any) -> int:
    """Return the number of Div/Rem instructions proved zero-guarded in an
    ocore-mir-v1 document (parsed JSON or its text); raise GuardScanError at
    the first one that cannot be proved."""
    if isinstance(document, (str, bytes, bytearray)):
        try:
            document = json.loads(document)
        except ValueError as error:
            raise GuardScanError(f"document is not JSON: {error}") from None
    if not isinstance(document, dict) or document.get("format") != MIR_FORMAT:
        raise GuardScanError(f"document format is not {MIR_FORMAT}")
    types = document.get("types")
    bodies = document.get("bodies")
    if not isinstance(types, list) or not isinstance(bodies, list):
        raise GuardScanError("document has no type table or bodies")
    resolved = {
        "bool": _unique_type(types, _BOOL, "Bool"),
        "u64": _unique_type(types, _U64, "u64"),
        "i64": _unique_type(types, _I64, "i64"),
    }
    proved = 0
    for body_index, body in enumerate(bodies):
        if not isinstance(body, dict):
            raise GuardScanError(f"body {body_index} is malformed")
        scan = _BodyScan(document, body, body_index, resolved)
        for c, block in enumerate(scan.blocks):
            for x_index, instruction in enumerate(block["instructions"]):
                name, fields = _instruction_parts(instruction)
                if name == "Binary" and fields.get("op") in _DIVISION_OPS:
                    scan.check(c, x_index, fields)
                    proved += 1
    return proved


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

_USAGE = (
    "usage: ocore_native_mir_reference.py eval MODULE.json VECTORS.json RESULTS.json\n"
    "       ocore_native_mir_reference.py scan DOCUMENT.json\n"
)


def _same_file(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.abspath(a) == os.path.abspath(b)


def _cmd_eval(module_path: str, vectors_path: str, results_path: str) -> int:
    for other in (module_path, vectors_path):
        if _same_file(results_path, other):
            sys.stderr.write("ocore_native_mir_reference: results path names an input\n")
            return 1
    try:
        os.remove(results_path)
    except FileNotFoundError:
        pass
    except OSError as error:
        sys.stderr.write(f"ocore_native_mir_reference: cannot remove old results: {error}\n")
        return 1
    try:
        with open(module_path, "rb") as handle:
            module_bytes = handle.read()
        with open(vectors_path, "rb") as handle:
            vectors = json.loads(handle.read())
        module = json.loads(module_bytes)
        results = evaluate_vectors(module, vectors)
    except (OSError, ValueError, Unsupported) as error:
        sys.stderr.write(f"ocore_native_mir_reference: refused: {error}\n")
        return 1
    document = {
        "format": results["format"],
        "module_sha256": hashlib.sha256(module_bytes).hexdigest(),
        "results": results["results"],
    }
    temporary = results_path + ".partial"
    try:
        with open(temporary, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, separators=(",", ":")) + "\n")
        os.replace(temporary, results_path)
    except OSError as error:
        sys.stderr.write(f"ocore_native_mir_reference: cannot write results: {error}\n")
        return 1
    return 0


def _cmd_scan(document_path: str) -> int:
    try:
        with open(document_path, "rb") as handle:
            text = handle.read()
        count = scan_division_guards(text)
    except OSError as error:
        sys.stderr.write(f"ocore_native_mir_reference: {error}\n")
        return 1
    except GuardScanError as error:
        sys.stderr.write(f"ocore_native_mir_reference: not proved: {error.reason}\n")
        return 1
    print(count)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "eval":
        return _cmd_eval(argv[1], argv[2], argv[3])
    if len(argv) == 2 and argv[0] == "scan":
        return _cmd_scan(argv[1])
    sys.stderr.write(_USAGE)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
