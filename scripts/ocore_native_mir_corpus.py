#!/usr/bin/env python3
"""Deterministic test corpus for the NativeIR to MIR route (milestone M1).

This module declares inputs only. It writes hand-constructed
``ocore-native-module-v1`` modules and their vector files, records their
digests in ``tests/fixtures/ocore_native_mir_route/manifest.json`` and runs
an admission census. It never executes compiled code. The only expected
values it records come from the independent Python reference
(``scripts/ocore_native_mir_reference.py``): the manifest step evaluates every
family 1-9 vector with that reference alone and stores the ordered result
digest in the manifest's ``reference`` field (see "Reference digest" below).
No other leg (interpreter, emitter or MIR-route object) can supply an expected
value.

Reference digest
----------------

The corpus is folded in manifest order: ``iter_corpus(ALL_ISAS,
SEMANTIC_FAMILIES)`` (per family builder, per ISA), then each module's
vectors in order, value and trap vectors alike, each evaluated with
``evaluate_vectors`` on its clean ``args``. FNV-1a over 64-bit words
(offset 0xcbf29ce484222325, prime 0x100000001b3, as the OCORE-SWITCH golden
in tests/test_ocore_native_switch.py): every vector folds two words, its
outcome class and its payload:

- value: ``0`` then the value bits;
- trap: ``1`` then the cause code, ``1`` division_by_zero, ``2`` explicit_trap,
  ``3`` unreachable.

The tag word keeps a value from colliding with a trap code. ``cases`` counts
vectors and ``traps`` counts trap outcomes of the reference (never the
declared ``kind``). The printed line is ``OCORE-NATIVE-MIR digest=<16 hex>
cases=<n> traps=<m>``. Each module also has its own digest (folded from the
offset basis over that module's vectors only), and each ISA its own line.
A ``void`` or ``step_limit`` outcome, or an ``Unsupported`` refusal by the
reference, stops the manifest step with an error: it is a finding to report,
not a value to fold. A vector whose reference outcome class differs from its
declared ``kind`` is listed in ``declared_kind_mismatches``; the digest still
uses the reference outcome.

Trap markers
------------

The manifest's ``trap_markers`` field declares, before any execution, the
trap instruction and Linux signal of each trap class for each ISA and leg
(``emitter`` and ``mir``): ud2 and SIGILL on x86-64, brk and SIGTRAP on
AArch64 (``brk #1`` for the emitter's division and explicit traps, ``brk #0``
otherwise), unimp and SIGILL on RV64. D1 still compares legs with each other
by trap class only; within a leg the harness requires the declared signal,
which separates a deliberate trap from a hardware fault (mutant MZ on
x86-64 ends with SIGFPE). The census re-reads the instructions from the
assembly of both routes; the signals stay unmeasured until calibration.

Families (see docs/OCORE.md, "NativeIR to MIR route (M1, opt-in)"):

1. arith: add, sub, mul, and, or, xor over W x V(w) x V(w); and the
   ``mask-consumers`` module: for every w < 64, add, sub, mul and shl at
   width w read in the same external body, before any re-mask, by a zext
   to i64, an lshr by 1 and an unsigned compare with 2^(w-1)
   (``c_<op>_w<w>_<consumer>``, clean args only). These make a
   missing width mask (rule width.mask) visible at value width (at w=1 only
   for add and sub: a 1-bit product and a shift by the masked count 0 stay
   within the width, so those two sites are equivalent); in the
   other modules a narrow result reaches a return only through a call
   result the caller masks again or a value-width compare. The
   ``mask-consumers-signed`` module does the same for the other width.mask
   constructs, whose negative results have every bit above w set before the
   mask: a_shr, s_div and s_rem at every w < 64 (``c_<op>_w<w>_<consumer>``),
   s_ext for every pair a < b < 64 of W (``c_sext_<a>_<b>_<consumer>``) and
   abs at i32 (``c_abs_w32_<consumer>``), each read by a zext to i64, an lshr
   by 1 and an equality test with all ones (an unsigned compare with
   2^(w-1) cannot see these masks).
2. divrem: udiv, urem, sdiv, srem over W x V x (V minus 0), plus trap vectors.
3. shift: shl, lshr, ashr over W x V x counts below 2^w.
4. icmp: the ten predicates over W x V x V.
5. cast: trunc, zext and sext for every ordered pair of widths in W.
6. select_freeze_const: select, freeze, undef, poison, bitcast, assume,
   the noalias scope declaration, a leading-zero literal, a branch on poison.
7. owned: smin, smax, umin, umax over W x V x V; abs, ctlz (both flags) and
   ctpop at i32 and i64.
8. control and calls: phi swap loops, an accumulator, nested and irreducible
   loops, switches, Branch(c,X,X), explicit trap and unreachable, internal
   callees of odd widths, recursion, a void callee, internal names that are
   register names or keywords.
9. boundary: external functions with signext/zeroext boundaries, each with
   its C prototype and full-register return rule.
10. importer-produced: tests/fixtures/ocore_native_mir_scalar.c captured with
   clang per triple and imported with ocorec (census only, never committed).
11. in-tree corpora: adapters over existing tests (switch corpus, scalar edge
   fixtures, HGraph leaf fixtures).
12. refused constructs: one minimal verified module per reachable refusal
   code, plus dead-block and unused-function placements.

W = {1,2,3,7,8,9,13,15,16,17,24,31,32,33,63,64}. External functions may only
have boundary widths 1, 8, 16, 32 and 64 (refusal odd-width-external-boundary),
so in families 1-5 and 7 each operation at width w is an internal function
``i_*`` of width w, reached through an external wrapper ``b_*`` whose
parameters have the narrowest boundary width P >= w (trunc on entry, zext on
return). At boundary widths a direct external ``d_*`` is added. Some family
2, 6 and 8 functions (``u_*`` undef divisors, ``sel_w7``, ``rotate3``,
``switch_w7``/``switch_w33``) also compute odd widths inside an external body;
only their boundaries are restricted. Every external argument is used clean
and, where the parameter is narrower than 64 bits and has no signext/zeroext
attribute, with 0xA5 junk above the width the body reads.

Python API for the harness
--------------------------

``iter_corpus(isas=ALL_ISAS, families=GENERATED_FAMILIES)`` yields one
``Entry`` (a dict) per generated module and ISA, in a stable order:

- ``family``: e.g. ``"1-arith"``; ``name``: module name, unique per family;
- ``isa``: a key of ``ISAS``; ``target``: the ocorec ``--target`` to use;
- ``module``: the module dict; ``module_bytes``: its canonical JSON bytes
  (exactly what ``generate`` writes and the manifest hashes);
- ``functions``: {external name: metadata}. Metadata has ``params`` (each
  ``{"width", "attribute", "value_width"}``), ``result`` (``{"width",
  "attribute"}`` or null for void), ``register_prototype`` (all-u64 C
  prototype used to pass raw register images and read the full return
  register) and, for family 9, ``c_prototype``, ``c_prototype_exact`` and
  ``return_extension`` (``{"rule": "sign"|"zero", "width": w}``: the MIR
  route returns the value extended to 64 bits by that rule).
  ``c_prototype_exact`` says whether clang gives that C prototype exactly the
  module's signext/zeroext attributes on this ISA (the census re-measures
  it); where it is false the harness must call through the register
  prototype only;
- ``vectors``: list of vector dicts ``{"function", "args", "raw_args",
  "junk", "kind", "trap", "notes"}``. ``args`` are clean decimal values at
  the parameter width (what the reference interpreter takes); ``raw_args``
  are the 64-bit register images the native harness passes (junk or
  extension included). ``kind`` is ``"value"`` or ``"trap"``; a trap vector
  names its class in ``trap`` (``division_by_zero``, ``explicit_trap`` or
  ``unreachable``) and must run in its own process. ``notes`` mark inputs
  whose LLVM meaning is undefined or poison and whose value the ledger
  defines (e.g. ``llvm-ub:signed-division-overflow``);
- ``expected``: ``{"route": "admitted"}`` or ``{"route": "refused",
  "code": c, "codes": [...], "verified": bool}`` (the complete sorted
  refusal code list; ``verified`` is false only for the labelled
  module-verification control). An admitted entry may add ``"emitter":
  "not-required"`` with a reason: the default emitter is not required to
  compile it (family 8 ``renaming``, whose internal names are register names
  that some assemblers misread), so the harness runs only the MIR leg there;
- ``target_override``: for family 12 target-mismatch pairs, the target that
  must refuse the module (otherwise null).

``interpreter_vectors(entry)`` returns the ``ocore-native-interpret-vectors-v1``
document for an entry (one record per corpus vector, in order).
``capture_c(clang, ocorec, source_text, triple, work, flags)`` captures
family 10 (clang, then the ocorec LLVM IR import) and
``family10_entry(module_document, module_bytes, isa)`` builds its entry;
both are used by ``census``. ``family11_static_entries()`` and
``family11_static_manifest()`` adapt the in-tree corpora (no tool needed).

Command line
------------

  generate OUT_DIR [--isa ISA ...] [--family F ...]
  manifest                      write the committed manifest, including the
                                reference digest (prints its line) and the
                                declared per-ISA, per-leg trap markers
                                (TRAP_MARKERS; see "Trap markers" below)
  check                         regenerate, recompute the reference digest and
                                compare both with the manifest (exit 1 on any
                                difference); hashes in memory, writes no file
  census --ocorec P --interpreter P --report R [--clang P] [--jobs N]
                                compiles every module (never runs one) in a
                                temporary directory: set TMPDIR to a volume
                                with free space; also compiles the trap probes
                                to assembly and checks their trap instructions
                                against TRAP_MARKERS
"""

import argparse
import ast
import concurrent.futures
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

FRONTEND = "ocore native MIR oracle generator"
FRONTEND_VERSION = "1"
ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tests" / "fixtures" / "ocore_native_mir_route" / "manifest.json"
C_FIXTURE = ROOT / "tests" / "fixtures" / "ocore_native_mir_scalar.c"
REFERENCE_SCRIPT = ROOT / "scripts" / "ocore_native_mir_reference.py"
MANIFEST_FORMAT = "ocore-native-mir-corpus-manifest-v1"
VECTORS_FORMAT = "ocore-native-mir-corpus-vectors-v1"
INTERPRETER_FORMAT = "ocore-native-interpret-vectors-v1"
CENSUS_FORMAT = "ocore-native-mir-corpus-census-v1"

ISAS = {
    "x86_64": {"triple": "x86_64-unknown-linux-gnu", "abi": None,
               "target": "x86_64-unknown-none"},
    "aarch64": {"triple": "aarch64-unknown-linux-gnu", "abi": None,
                "target": "aarch64-unknown-none"},
    "riscv64": {"triple": "riscv64-unknown-linux-gnu", "abi": "lp64d",
                "target": "riscv64-unknown-none"},
    # RV64 with no frontend ABI: the route emits an lp64 (soft-float) object.
    "riscv64-lp64": {"triple": "riscv64-unknown-linux-gnu", "abi": None,
                     "target": "riscv64-unknown-none"},
}
PRIMARY_ISAS = ("x86_64", "aarch64", "riscv64")
ALL_ISAS = tuple(ISAS)
# Families whose RV64 modules are also produced with no frontend ABI.
LP64_FAMILIES = ("9-boundary",)
DATA_LAYOUT = "e-p:64:64-i64:64-i128:128"

WIDTHS = (1, 2, 3, 7, 8, 9, 13, 15, 16, 17, 24, 31, 32, 33, 63, 64)
BOUNDARY_WIDTHS = (1, 8, 16, 32, 64)
JUNK = 0xA5A5A5A5A5A5A5A5
MASK64 = (1 << 64) - 1
MAX_STEPS = 1000000

# Fixed type table: index w is iN for 1 <= w <= 64.
VOID, PTR, I128, F64 = 0, 65, 66, 67
BASE_TYPES = ([{"kind": "void"}] + [{"kind": "int", "bits": b} for b in range(1, 65)]
              + [{"kind": "pointer", "address_space": 0}, {"kind": "int", "bits": 128},
                 {"kind": "float", "bits": 64}])
EXTRA = 68  # first type index a module may append

GENERATED_FAMILIES = ("1-arith", "2-divrem", "3-shift", "4-icmp", "5-cast",
                      "6-select-freeze-const", "7-owned", "8-control-calls",
                      "9-boundary", "12-refused")
SEMANTIC_FAMILIES = GENERATED_FAMILIES[:-1]


# ----------------------------------------------------------------------------
# small helpers


def canonical(document):
    """Canonical JSON bytes: sorted keys, fixed separators, trailing newline."""
    return (json.dumps(document, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True) + "\n").encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def mask(width):
    return (1 << width) - 1


def boundary(width):
    """The narrowest external boundary width that holds `width` bits."""
    return next(b for b in BOUNDARY_WIDTHS if b >= width)


def to_signed(value, width):
    value &= mask(width)
    return value - (1 << width) if value >> (width - 1) else value


def values(width):
    """V(w), masked to w bits, deduplicated and sorted."""
    raw = [0, 1, 2, 3, width - 1, width, width + 1, 2 * width, 63, 64, 65,
           (1 << (width - 1)) - 1, 1 << (width - 1), (1 << (width - 1)) + 1,
           (1 << width) - 2, (1 << width) - 1, 0x5555555555555555, 0xAAAAAAAAAAAAAAAA]
    return sorted({v & mask(width) for v in raw})


def shift_counts(width):
    """Design counts, keeping only those representable at width w (< 2^w)."""
    raw = [0, 1, width - 1, width, width + 1, 2 * width - 1, 2 * width, 63, 64,
           65, (1 << width) - 1]
    return sorted({c for c in raw if c < (1 << width)})


def value(identifier):
    return {"kind": "value", "id": identifier}


def const(width, bits):
    return {"kind": "int", "ty": width, "bits": str(bits & mask(width))}


def undef(ty):
    return {"kind": "undef", "ty": ty}


def poison(ty):
    return {"kind": "poison", "ty": ty}


def signature(params, result, param_attributes=None, result_attributes=None):
    attributes = param_attributes or []
    if any(attributes):
        attributes = [list(a) for a in attributes]
    else:
        attributes = []
    return {"params": list(params), "result": result, "abi": "c", "variadic": False,
            "param_attributes": attributes,
            "result_attributes": list(result_attributes or []),
            "return_storage": None}


def binary(kind, lhs, rhs):
    return {"op": "binary", "kind": kind, "lhs": lhs, "rhs": rhs, "flags": []}


def icmp(predicate, lhs, rhs):
    return {"op": "i_cmp", "predicate": predicate, "lhs": lhs, "rhs": rhs}


def cast(kind, operand):
    return {"op": "cast", "kind": kind, "value": operand}


def select(condition, on_true, on_false):
    return {"op": "select", "condition": condition, "on_true": on_true,
            "on_false": on_false}


def phi(incoming):
    return {"op": "phi", "incoming": [{"block": b, "value": v} for b, v in incoming]}


class Fn:
    """Builds one NativeIR function. Parameters are values 1..n."""

    def __init__(self, name, params, result, linkage="external",
                 param_attributes=None, result_attributes=None):
        self.name, self.linkage = name, linkage
        self.params = list(params)
        self.result = result
        self.param_attributes = [list(a) for a in (param_attributes or [[] for _ in params])]
        self.result_attributes = list(result_attributes or [])
        self.blocks = []
        self.next_id = 100
        self.extra = {}

    @property
    def signature(self):
        return signature(self.params, self.result, self.param_attributes,
                         self.result_attributes)

    def arg(self, index):
        return value(index + 1)

    def block(self, identifier):
        block = {"id": identifier, "instructions": [], "terminator": None}
        self.blocks.append(block)
        return block

    def op(self, block, ty, operation, identifier=None):
        if identifier is None:
            identifier = self.next_id
            self.next_id += 1
        block["instructions"].append({"result": {"id": identifier, "ty": ty},
                                      "operation": operation})
        return value(identifier)

    def effect(self, block, operation):
        block["instructions"].append({"result": None, "operation": operation})

    def ret(self, block, operand=None):
        block["terminator"] = {"op": "return", "value": operand}

    def jump(self, block, target):
        block["terminator"] = {"op": "jump", "target": target}

    def branch(self, block, condition, on_true, on_false):
        block["terminator"] = {"op": "branch", "condition": condition,
                               "on_true": on_true, "on_false": on_false}

    def switch(self, block, condition, default, cases):
        block["terminator"] = {"op": "switch", "condition": condition, "default": default,
                               "cases": [{"value": c, "target": t} for c, t in cases]}

    def unreachable(self, block):
        block["terminator"] = {"op": "unreachable"}

    def call(self, block, callee, args):
        """Call a defined function `callee` (an Fn) with `args`."""
        operation = {"op": "call", "callee": {"kind": "symbol", "ty": PTR, "name": callee.name},
                     "signature": callee.signature, "args": list(args)}
        if callee.result == VOID:
            self.effect(block, operation)
            return None
        return self.op(block, callee.result, operation)

    def build(self):
        out = {"name": self.name, "linkage": self.linkage, "visibility": "default",
               "comdat": None, "alignment": 0, "signature": self.signature,
               "params": [{"id": i + 1, "ty": t} for i, t in enumerate(self.params)],
               "entry": self.blocks[0]["id"] if self.blocks else None,
               "blocks": self.blocks, "managed_method": None, "intrinsic": None,
               "exception_handling": None}
        out.update(self.extra)
        return out


def resize(fn, block, operand, source, target):
    """Trunc or zext `operand` from `source` to `target` bits (no-op if equal)."""
    if source == target:
        return operand
    return fn.op(block, target, cast("trunc" if target < source else "z_ext", operand))


def module(isa, name, functions, *, types=None, extra=None, target=None):
    """A complete module for `isa`. Only the target block depends on the ISA."""
    config = ISAS[isa]
    layout = {"triple": config["triple"], "data_layout": DATA_LAYOUT, "pointer_bits": 64,
              "little_endian": True, "abi": config["abi"], "tls_profile": None,
              "atomic_profile": None}
    if target:
        layout.update(target)
    functions = [f.build() if isinstance(f, Fn) else f for f in functions]
    document = {
        "format": "ocore-native-module-v1",
        "name": "ocore-native-mir-corpus/" + name,
        "target": layout,
        "semantics": "llvm_defined_behavior_v1",
        "types": BASE_TYPES + list(types or []),
        "globals": [], "functions": functions, "aliases": [], "comdats": [],
        "noalias_metadata": {"domains": [], "scopes": [], "lists": [], "attachments": []},
        "atomic_sync_scopes": [],
        "provenance": {
            "input_sha256": "0" * 64, "frontend": FRONTEND,
            "frontend_version": FRONTEND_VERSION, "importer": FRONTEND,
            "importer_version": FRONTEND_VERSION,
            "source_function_count": len(functions), "source_global_count": 0,
            "source_alias_count": 0, "referenced_comdat_count": 0,
            "noalias_metadata_source": [], "refinements": []},
    }
    for key, item in (extra or {}).items():
        document[key] = item
    provenance = document["provenance"]
    provenance["source_global_count"] = len(document["globals"])
    provenance["source_alias_count"] = len(document["aliases"])
    provenance["referenced_comdat_count"] = len(document["comdats"])
    return document


# ----------------------------------------------------------------------------
# external function metadata and vectors


def c_type(width):
    return {1: "_Bool", 8: "unsigned char", 16: "unsigned short",
            32: "unsigned int", 64: "unsigned long long"}[width]


def metadata(fn, value_widths=None):
    """Harness metadata of an external Fn."""
    value_widths = value_widths or fn.params
    params = [{"width": w, "attribute": (a[0] if a else None), "value_width": vw}
              for w, a, vw in zip(fn.params, fn.param_attributes, value_widths)]
    result = None if fn.result == VOID else {
        "width": fn.result,
        "attribute": fn.result_attributes[0] if fn.result_attributes else None}
    returned = "void" if result is None else "u64"
    prototype = "%s %s(%s)" % (returned, fn.name,
                               ", ".join("u64" for _ in fn.params) or "void")
    return {"params": params, "result": result, "register_prototype": prototype}


def raw_image(value_, width, attribute):
    """Register image of a clean argument: extended per the attribute."""
    if attribute == "signext":
        return to_signed(value_, width) & MASK64
    return value_ & mask(width)


def vectors_for(meta, name, clean, kind="value", trap=None, notes=(), junk=True):
    """The clean vector and, where some parameter admits junk, the junk one."""
    params = meta["params"]
    clean = [a & mask(p["width"]) for a, p in zip(clean, params)]
    out = [{"function": name, "args": [str(a) for a in clean],
            "raw_args": [str(raw_image(a, p["width"], p["attribute"]))
                         for a, p in zip(clean, params)],
            "junk": False, "kind": kind, "trap": trap, "notes": sorted(notes)}]
    junkable = [p["width"] < 64 and p["attribute"] is None for p in params]
    if junk and any(junkable):
        raws, args = [], []
        for a, p, j in zip(clean, params, junkable):
            if j:
                low = mask(p["value_width"])
                raw = (JUNK & ~low & MASK64) | (a & low)
            else:
                raw = raw_image(a, p["width"], p["attribute"])
            raws.append(raw)
            args.append(raw & mask(p["width"]))
        out.append({"function": name, "args": [str(a) for a in args],
                    "raw_args": [str(r) for r in raws], "junk": True, "kind": kind,
                    "trap": trap, "notes": sorted(notes)})
    return out


class Builder:
    """Collects functions, external metadata and vectors for one module."""

    def __init__(self):
        self.functions, self.meta, self.vectors = [], {}, []

    def add(self, fn, value_widths=None):
        self.functions.append(fn)
        if fn.linkage == "external":
            self.meta[fn.name] = metadata(fn, value_widths)
        return fn

    def vec(self, name, args, **kwargs):
        self.vectors.extend(vectors_for(self.meta[name], name, args, **kwargs))


# ----------------------------------------------------------------------------
# families 1-4 and 7 (binary shapes)


def binary_shape(builder, label, width, result_width, body):
    """i_<label> internal (w,w)->r; b_<label> wrapper (P,P)->P(r);
    d_<label> direct external (w,w)->r when w is a boundary width."""
    inner = Fn("i_%s" % label, [width, width], result_width, linkage="internal")
    b0 = inner.block(0)
    inner.ret(b0, body(inner, b0, inner.arg(0), inner.arg(1)))
    builder.add(inner)
    p, pr = boundary(width), boundary(result_width)
    wrapper = Fn("b_%s" % label, [p, p], pr)
    b0 = wrapper.block(0)
    a = resize(wrapper, b0, wrapper.arg(0), p, width)
    b = resize(wrapper, b0, wrapper.arg(1), p, width)
    r = wrapper.call(b0, inner, [a, b])
    wrapper.ret(b0, resize(wrapper, b0, r, result_width, pr))
    builder.add(wrapper, [width, width])
    names = [wrapper.name]
    if width in BOUNDARY_WIDTHS:
        direct = Fn("d_%s" % label, [width, width], result_width)
        b0 = direct.block(0)
        direct.ret(b0, body(direct, b0, direct.arg(0), direct.arg(1)))
        builder.add(direct)
        names.append(direct.name)
    return names


def op_body(kind, width):
    def body(fn, block, a, b):
        return fn.op(block, width, binary(kind, a, b))
    return body


ARITH = ("add", "sub", "mul", "and", "or", "xor")
DIVREM = ("u_div", "u_rem", "s_div", "s_rem")
SHIFTS = ("shl", "l_shr", "a_shr")
PREDICATES = ("eq", "ne", "ugt", "uge", "ult", "ule", "sgt", "sge", "slt", "sle")
MINMAX = ("smin", "smax", "umin", "umax")


def family_arith(width):
    builder = Builder()
    vs = values(width)
    for kind in ARITH:
        for name in binary_shape(builder, "%s_w%d" % (kind, width), width, width,
                                 op_body(kind, width)):
            for a in vs:
                for b in vs:
                    builder.vec(name, [a, b])
    return builder


# Operations whose lowering ANDs the result with 2^w-1 (ledger rule
# width.mask), and consumers that read that result in the same body without
# masking it again: a zext (no instruction), an lshr by 1 (moves bit w into
# bit w-1) and an unsigned compare with 2^(w-1). No division consumer: its
# zero_divisor guard on a constant divisor would be a site no vector reaches
# with a zero divisor.
WIDTH_MASK_OPS = ("add", "sub", "mul", "shl")
MASK_CONSUMERS = ("zext", "lshr", "ult")


def family_mask_consumers():
    """c_<op>_w<w>_<consumer> (P,P)->r for w < 64: r = op(a, b) at width w,
    then the consumer, with no call, return or cast in between that masks
    r again. Without these, a narrow add/mul/shl result reaches an external
    return only through a re-masking call result or a value-width compare,
    so no vector shows the missing width mask."""
    builder = Builder()
    for width in WIDTHS:
        if width == 64:
            continue
        p = boundary(width)
        vs = values(width)
        for kind in WIDTH_MASK_OPS:
            for consumer in MASK_CONSUMERS:
                result = {"zext": 64, "ult": 1}.get(consumer, p)
                fn = Fn("c_%s_w%d_%s" % (kind, width, consumer), [p, p], result)
                b0 = fn.block(0)
                a = resize(fn, b0, fn.arg(0), p, width)
                b = resize(fn, b0, fn.arg(1), p, width)
                r = fn.op(b0, width, binary(kind, a, b))
                if consumer == "zext":
                    y = resize(fn, b0, r, width, 64)
                elif consumer == "lshr":
                    y = fn.op(b0, width, binary("l_shr", r, const(width, 1)))
                    y = resize(fn, b0, y, width, p)
                else:
                    y = fn.op(b0, 1, icmp("ult", r, const(width, 1 << (width - 1))))
                fn.ret(b0, y)
                builder.add(fn, [width, width])
                for x in vs:
                    for c in vs:
                        notes = set()
                        if (kind == "shl" and c >= width) or (consumer == "lshr"
                                                              and width == 1):
                            notes.add("llvm-poison:shift-count-at-least-width")
                        builder.vec(fn.name, [x, c], notes=notes, junk=False)
    return builder


# Signed and sign-extending constructs whose lowering also ANDs the result with
# 2^w-1 (width.mask "sign extension and narrow results"): the 64-bit signed
# reading of a negative narrow result has every bit above w set until that
# mask clears it.
SIGNED_MASK_OPS = ("a_shr", "s_div", "s_rem")
# An unsigned compare with 2^(w-1) cannot see the missing mask here (a
# negative result is at least 2^(w-1) masked or not), so the third consumer
# is an equality test with the all-ones value -1.
SIGNED_MASK_CONSUMERS = ("zext", "lshr", "eq")


def _consume(fn, block, r, width, p, consumer):
    """Apply one MASK_CONSUMERS or SIGNED_MASK_CONSUMERS reader to the width-w
    value r (boundary p)."""
    if consumer == "zext":
        return resize(fn, block, r, width, 64)
    if consumer == "lshr":
        y = fn.op(block, width, binary("l_shr", r, const(width, 1)))
        return resize(fn, block, y, width, p)
    if consumer == "eq":
        return fn.op(block, 1, icmp("eq", r, const(width, mask(width))))
    return fn.op(block, 1, icmp("ult", r, const(width, 1 << (width - 1))))


def family_mask_consumers_signed():
    """The mask-consumers shape for the remaining width_mask constructs, w < 64:

    - c_<op>_w<w>_<consumer> (P,P)->r for a_shr, s_div and s_rem;
    - c_sext_<a>_<b>_<consumer> (P(a))->r for every a < b < 64 in W;
    - c_abs_w32_<consumer> (i32)->r for integer_abs (the verifier admits it at
      i32 and i64 only).

    Each result is read in the same body, before any re-mask, by the zext,
    lshr and equal-to-all-ones consumers (SIGNED_MASK_CONSUMERS). Division
    vectors take every nonzero divisor of V(w); the divisor 0 gives two
    declared division_by_zero trap vectors (dividends 0 and MIN, as in
    family 2), so every zero_divisor site of this module is reached by a
    zero divisor."""
    builder = Builder()
    narrow = [w for w in WIDTHS if w < 64]
    for width in narrow:
        p = boundary(width)
        vs = values(width)
        for kind in SIGNED_MASK_OPS:
            for consumer in SIGNED_MASK_CONSUMERS:
                result = {"zext": 64, "eq": 1}.get(consumer, p)
                fn = Fn("c_%s_w%d_%s" % (kind, width, consumer), [p, p], result)
                b0 = fn.block(0)
                a = resize(fn, b0, fn.arg(0), p, width)
                b = resize(fn, b0, fn.arg(1), p, width)
                r = fn.op(b0, width, binary(kind, a, b))
                fn.ret(b0, _consume(fn, b0, r, width, p, consumer))
                builder.add(fn, [width, width])
                for x in vs:
                    for c in vs:
                        notes = set()
                        if (kind == "a_shr" and c >= width) or (consumer == "lshr"
                                                                and width == 1):
                            notes.add("llvm-poison:shift-count-at-least-width")
                        if signed_overflow(kind, width, x, c):
                            notes.add("llvm-ub:signed-division-overflow")
                        if kind != "a_shr" and c == 0:
                            continue
                        builder.vec(fn.name, [x, c], notes=notes, junk=False)
                if kind != "a_shr":
                    for x in (0, 1 << (width - 1)):
                        builder.vec(fn.name, [x, 0], kind="trap",
                                    trap="division_by_zero", junk=False)
    for source in narrow:
        ps = boundary(source)
        for target in (w for w in narrow if w > source):
            pt = boundary(target)
            for consumer in SIGNED_MASK_CONSUMERS:
                result = {"zext": 64, "eq": 1}.get(consumer, pt)
                fn = Fn("c_sext_%d_%d_%s" % (source, target, consumer), [ps], result)
                b0 = fn.block(0)
                x = resize(fn, b0, fn.arg(0), ps, source)
                r = fn.op(b0, target, cast("s_ext", x))
                fn.ret(b0, _consume(fn, b0, r, target, pt, consumer))
                builder.add(fn, [source])
                for a in values(source):
                    builder.vec(fn.name, [a], junk=False)
    for width in (32,):  # the verifier admits integer_abs at i32 and i64 only
        p = boundary(width)
        for consumer in SIGNED_MASK_CONSUMERS:
            result = {"zext": 64, "eq": 1}.get(consumer, p)
            fn = Fn("c_abs_w%d_%s" % (width, consumer), [p], result)
            b0 = fn.block(0)
            x = resize(fn, b0, fn.arg(0), p, width)
            r = fn.op(b0, width, {"op": "integer_abs", "value": x,
                                  "int_min_is_poison": False})
            fn.ret(b0, _consume(fn, b0, r, width, p, consumer))
            builder.add(fn, [width])
            inputs = sorted(set(values(width)) | {1 << i for i in range(width)})
            for a in inputs:
                builder.vec(fn.name, [a], junk=False)
    return builder


def signed_overflow(kind, width, a, b):
    return kind in ("s_div", "s_rem") and a == 1 << (width - 1) and b == mask(width)


def family_divrem(width):
    builder = Builder()
    vs = values(width)
    low = 1 << (width - 1)
    for kind in DIVREM:
        label = "%s_w%d" % (kind, width)
        names = binary_shape(builder, label, width, width, op_body(kind, width))
        for name in names:
            for a in vs:
                for b in vs:
                    if b == 0:
                        continue
                    notes = (("llvm-ub:signed-division-overflow",)
                             if signed_overflow(kind, width, a, b) else ())
                    builder.vec(name, [a, b], notes=notes)
            # Trap vectors: dividend 0 and MIN with divisor 0. The junk copy
            # (divisor 0 with junk above w) is kept for the wrapper only.
            builder.vec(name, [0, 0], kind="trap", trap="division_by_zero", junk=False)
            builder.vec(name, [low, 0], kind="trap", trap="division_by_zero",
                        junk=name.startswith("b_"))
        # Divisor undef: the reference interpreter reads undef as 0.
        p = boundary(width)
        fn = Fn("u_%s" % label, [p], p)
        b0 = fn.block(0)
        a = resize(fn, b0, fn.arg(0), p, width)
        r = fn.op(b0, width, binary(kind, a, undef(width)))
        fn.ret(b0, resize(fn, b0, r, width, p))
        builder.add(fn, [width])
        builder.vec(fn.name, [low], kind="trap", trap="division_by_zero",
                    notes=("undef-divisor",), junk=False)
        # Divisor 2^w truncated to 0: needs a parameter wider than w.
        if width < 64:
            inner = next(f for f in builder.functions if f.name == "i_" + label)
            fn = Fn("x_%s" % label, [64, 64], 64)
            b0 = fn.block(0)
            a = resize(fn, b0, fn.arg(0), 64, width)
            b = resize(fn, b0, fn.arg(1), 64, width)
            r = fn.call(b0, inner, [a, b])
            fn.ret(b0, resize(fn, b0, r, width, 64))
            builder.add(fn, [width, width])
            builder.vec(fn.name, [low, 1 << width], kind="trap",
                        trap="division_by_zero", junk=False)
            builder.vec(fn.name, [low, (1 << width) + 1], junk=False)
    return builder


def family_shift(width):
    builder = Builder()
    vs, counts = values(width), shift_counts(width)
    for kind in SHIFTS:
        for name in binary_shape(builder, "%s_w%d" % (kind, width), width, width,
                                 op_body(kind, width)):
            for a in vs:
                for c in counts:
                    notes = ("llvm-poison:shift-count-at-least-width",) if c >= width else ()
                    builder.vec(name, [a, c], notes=notes)
    return builder


def family_icmp(width):
    builder = Builder()
    vs = values(width)
    for predicate in PREDICATES:
        def body(fn, block, a, b, predicate=predicate):
            return fn.op(block, 1, icmp(predicate, a, b))
        for name in binary_shape(builder, "%s_w%d" % (predicate, width), width, 1, body):
            for a in vs:
                for b in vs:
                    builder.vec(name, [a, b])
    return builder


def family_minmax(width):
    builder = Builder()
    vs = values(width)
    for kind in MINMAX:
        def body(fn, block, a, b, kind=kind):
            return fn.op(block, width, {"op": "integer_min_max", "kind": kind,
                                        "lhs": a, "rhs": b})
        for name in binary_shape(builder, "%s_w%d" % (kind, width), width, width, body):
            for a in vs:
                for b in vs:
                    builder.vec(name, [a, b])
    return builder


def family_owned_unary():
    builder = Builder()
    for width in (32, 64):
        inputs = sorted(set(values(width)) | {1 << i for i in range(width)} | {mask(width)})
        for flag in (False, True):
            tag = "p" if flag else "n"
            fn = Fn("abs_%s_w%d" % (tag, width), [width], width)
            b0 = fn.block(0)
            fn.ret(b0, fn.op(b0, width, {"op": "integer_abs", "value": fn.arg(0),
                                          "int_min_is_poison": flag}))
            builder.add(fn)
            for x in inputs:
                notes = (("llvm-poison:abs-int-min",)
                         if flag and x == 1 << (width - 1) else ())
                builder.vec(fn.name, [x], notes=notes)
            fn = Fn("ctlz_%s_w%d" % (tag, width), [width], width)
            b0 = fn.block(0)
            fn.ret(b0, fn.op(b0, width, {"op": "integer_count_leading_zeros",
                                          "value": fn.arg(0), "zero_is_poison": flag}))
            builder.add(fn)
            for x in inputs:
                notes = ("llvm-poison:ctlz-zero",) if flag and x == 0 else ()
                builder.vec(fn.name, [x], notes=notes)
        fn = Fn("ctpop_w%d" % width, [width], width)
        b0 = fn.block(0)
        fn.ret(b0, fn.op(b0, width, {"op": "integer_population_count", "value": fn.arg(0)}))
        builder.add(fn)
        for x in inputs:
            builder.vec(fn.name, [x])
    return builder


# ----------------------------------------------------------------------------
# family 5 (casts)


CAST_KINDS = ("trunc", "z_ext", "s_ext")


def cast_targets(kind, source):
    if kind == "trunc":
        return [w for w in WIDTHS if w < source]
    return [w for w in WIDTHS if w > source]


def family_cast(kind, source):
    """One module per (cast kind, source width): for every target width,
    i_<kind>_<a>_<b> internal (a)->b and its wrapper b_<kind>_<a>_<b>
    (P(a))->P(b)."""
    builder = Builder()
    vs = values(source)
    ps = boundary(source)
    for target in cast_targets(kind, source):
        pt = boundary(target)
        label = "%s_%d_%d" % (kind, source, target)
        inner = Fn("i_" + label, [source], target, linkage="internal")
        b0 = inner.block(0)
        inner.ret(b0, inner.op(b0, target, cast(kind, inner.arg(0))))
        builder.add(inner)
        fn = Fn("b_" + label, [ps], pt)
        b0 = fn.block(0)
        x = resize(fn, b0, fn.arg(0), ps, source)
        y = fn.call(b0, inner, [x])
        fn.ret(b0, resize(fn, b0, y, target, pt))
        builder.add(fn, [source])
        for a in vs:
            builder.vec(fn.name, [a])
    return builder


# ----------------------------------------------------------------------------
# family 6 (select, freeze, constants)


NOALIAS_METADATA = {
    "domains": [{"id": 100, "storage": "distinct", "identity": {"kind": "self_reference"},
                 "description": None}],
    "scopes": [{"id": 101, "storage": "distinct", "identity": {"kind": "self_reference"},
                "domain": 100, "description": None}],
    "lists": [{"id": 201, "storage": "distinct", "scopes": [101]}],
    "attachments": []}
METADATA_TYPE = EXTRA  # appended {"kind": "metadata"} in family 6


def family_select_freeze_const():
    builder = Builder()
    pairs = [(0x11111111, 0x22222222), (0, 0xFFFFFFFF), (0x80000000, 0x7FFFFFFF)]
    conditions = (0, 1, 2, 3, 0xFE)

    fn = Fn("sel_trunc", [8, 32, 32], 32)
    b0 = fn.block(0)
    c = fn.op(b0, 1, cast("trunc", fn.arg(0)))
    fn.ret(b0, fn.op(b0, 32, select(c, fn.arg(1), fn.arg(2))))
    builder.add(fn)
    for k in conditions:
        for x, y in pairs:
            builder.vec(fn.name, [k, x, y])

    for k in conditions:
        fn = Fn("sel_trunc_k%d" % k, [32, 32], 32)
        b0 = fn.block(0)
        c = fn.op(b0, 1, cast("trunc", const(8, k)))
        fn.ret(b0, fn.op(b0, 32, select(c, fn.arg(0), fn.arg(1))))
        builder.add(fn)
        for x, y in pairs:
            builder.vec(fn.name, [x, y])

    fn = Fn("sel_param", [1, 32, 32], 32)
    b0 = fn.block(0)
    fn.ret(b0, fn.op(b0, 32, select(fn.arg(0), fn.arg(1), fn.arg(2))))
    builder.add(fn)
    for k in (0, 1):
        for x, y in pairs:
            builder.vec(fn.name, [k, x, y])

    # Select at an internal width (i7) inside an external i8 boundary.
    fn = Fn("sel_w7", [1, 8, 8], 8)
    b0 = fn.block(0)
    x = fn.op(b0, 7, cast("trunc", fn.arg(1)))
    y = fn.op(b0, 7, cast("trunc", fn.arg(2)))
    s = fn.op(b0, 7, select(fn.arg(0), x, y))
    fn.ret(b0, fn.op(b0, 8, cast("z_ext", s)))
    builder.add(fn, [1, 7, 7])
    for k in (0, 1):
        for x, y in ((0x7F, 0x01), (0x40, 0x3F), (0, 0x55)):
            builder.vec(fn.name, [k, x, y])

    for kind, operand in (("undef", undef(1)), ("poison", poison(1))):
        fn = Fn("sel_%s_cond" % kind, [64, 64], 64)
        b0 = fn.block(0)
        fn.ret(b0, fn.op(b0, 64, select(operand, fn.arg(0), fn.arg(1))))
        builder.add(fn)
        for x, y in ((1, 2), (MASK64, 0x8000000000000000)):
            builder.vec(fn.name, [x, y], notes=("%s-as-zero" % kind,))

    fn = Fn("sel_undef_value", [1, 32], 32)
    b0 = fn.block(0)
    fn.ret(b0, fn.op(b0, 32, select(fn.arg(0), undef(32), fn.arg(1))))
    builder.add(fn)
    for k in (0, 1):
        builder.vec(fn.name, [k, 0x12345678], notes=("undef-as-zero",))

    fn = Fn("freeze_poison", [32], 32)
    b0 = fn.block(0)
    f = fn.op(b0, 32, {"op": "freeze", "value": poison(32)})
    s = fn.op(b0, 32, binary("add", fn.arg(0), f))
    fn.ret(b0, fn.op(b0, 32, {"op": "freeze", "value": s}))
    builder.add(fn)
    for x in (0, 7, 0xFFFFFFFF):
        builder.vec(fn.name, [x], notes=("poison-as-zero",))

    for width in (32, 64):
        fn = Fn("bitcast_w%d" % width, [width], width)
        b0 = fn.block(0)
        x = fn.op(b0, width, cast("bitcast", fn.arg(0)))
        fn.ret(b0, fn.op(b0, width, binary("add", x, const(width, 5))))
        builder.add(fn)
        for x in (0, 1, mask(width)):
            builder.vec(fn.name, [x])

    fn = Fn("assume_true", [32], 32)
    b0 = fn.block(0)
    fn.effect(b0, {"op": "assume", "condition": const(1, 1)})
    fn.ret(b0, fn.op(b0, 32, binary("mul", fn.arg(0), const(32, 3))))
    builder.add(fn)
    for x in (0, 5, 0x80000000):
        builder.vec(fn.name, [x])

    fn = Fn("noalias_decl", [32], 32)
    b0 = fn.block(0)
    fn.effect(b0, {"op": "no_alias_scope_decl", "scope_list": 201, "source_instruction": 0})
    fn.ret(b0, fn.op(b0, 32, binary("add", fn.arg(0), const(32, 1))))
    builder.add(fn)
    for x in (0, 0xFFFFFFFF):
        builder.vec(fn.name, [x])

    fn = Fn("leading_zero_literal", [32], 32)
    b0 = fn.block(0)
    fn.ret(b0, fn.op(b0, 32, binary("add", fn.arg(0),
                                    {"kind": "int", "ty": 32, "bits": "0007"})))
    builder.add(fn)
    for x in (0, 0xFFFFFFF9):
        builder.vec(fn.name, [x])

    for kind, operand in (("poison", poison(1)), ("undef", undef(1))):
        fn = Fn("branch_%s" % kind, [32], 32)
        b0, b1, b2 = fn.block(0), fn.block(1), fn.block(2)
        fn.branch(b0, operand, 1, 2)
        fn.ret(b1, const(32, 111))
        fn.ret(b2, fn.arg(0))
        builder.add(fn)
        for x in (0, 42):
            builder.vec(fn.name, [x], notes=("%s-as-zero" % kind,))

    declaration = {"name": "llvm.experimental.noalias.scope.decl", "linkage": "external",
                   "visibility": "default", "comdat": None, "alignment": 0,
                   "signature": signature([METADATA_TYPE], VOID, [[]]),
                   "params": [{"id": 1, "ty": METADATA_TYPE}], "entry": None, "blocks": [],
                   "managed_method": None, "intrinsic": "llvm.experimental.noalias.scope.decl",
                   "exception_handling": None}
    builder.functions.append(declaration)
    builder.types = [{"kind": "metadata"}]
    builder.extra = {"noalias_metadata": NOALIAS_METADATA}
    return builder


# ----------------------------------------------------------------------------
# family 8 (control and calls)


def family_loops():
    builder = Builder()
    counts = (0, 1, 2, 7)

    # Two-phi swap loop (i32).
    fn = Fn("swap2", [32, 32, 32], 32)
    b0, b1, b2, b3 = fn.block(0), fn.block(1), fn.block(2), fn.block(3)
    fn.jump(b0, 1)
    x = fn.op(b1, 32, phi([(0, fn.arg(1)), (2, value(11))]), 10)
    y = fn.op(b1, 32, phi([(0, fn.arg(2)), (2, value(10))]), 11)
    i = fn.op(b1, 32, phi([(0, const(32, 0)), (2, value(14))]), 12)
    c = fn.op(b1, 1, icmp("ult", i, fn.arg(0)), 13)
    fn.branch(b1, c, 2, 3)
    fn.op(b2, 32, binary("add", i, const(32, 1)), 14)
    fn.jump(b2, 1)
    m = fn.op(b3, 32, binary("mul", x, const(32, 3)))
    fn.ret(b3, fn.op(b3, 32, binary("add", m, y)))
    builder.add(fn)
    for n in counts:
        for a, b in ((5, 9), (0xFFFFFFFF, 0x80000000)):
            builder.vec(fn.name, [n, a, b])

    # Three-phi rotate loop at i7 inside an i8 boundary.
    fn = Fn("rotate3", [8, 8, 8, 8], 8)
    b0, b1, b2, b3 = fn.block(0), fn.block(1), fn.block(2), fn.block(3)
    a = fn.op(b0, 7, cast("trunc", fn.arg(1)))
    b = fn.op(b0, 7, cast("trunc", fn.arg(2)))
    c = fn.op(b0, 7, cast("trunc", fn.arg(3)))
    fn.jump(b0, 1)
    p = fn.op(b1, 7, phi([(0, a), (2, value(21))]), 20)
    q = fn.op(b1, 7, phi([(0, b), (2, value(22))]), 21)
    r = fn.op(b1, 7, phi([(0, c), (2, value(20))]), 22)
    i = fn.op(b1, 8, phi([(0, const(8, 0)), (2, value(25))]), 23)
    t = fn.op(b1, 1, icmp("ult", i, fn.arg(0)), 24)
    fn.branch(b1, t, 2, 3)
    fn.op(b2, 8, binary("add", i, const(8, 1)), 25)
    fn.jump(b2, 1)
    m = fn.op(b3, 7, binary("mul", p, const(7, 5)))
    s = fn.op(b3, 7, binary("add", m, q))
    d = fn.op(b3, 7, binary("sub", s, r))
    fn.ret(b3, fn.op(b3, 8, cast("z_ext", d)))
    builder.add(fn, [8, 7, 7, 7])
    for n in counts:
        for args in ((1, 2, 3), (0x7F, 0x40, 0x01)):
            builder.vec(fn.name, [n] + list(args))

    # i32 wrapping accumulator.
    fn = Fn("accumulate", [32, 32], 32)
    b0, b1, b2, b3 = fn.block(0), fn.block(1), fn.block(2), fn.block(3)
    fn.jump(b0, 1)
    i = fn.op(b1, 32, phi([(0, const(32, 0)), (2, value(14))]), 10)
    acc = fn.op(b1, 32, phi([(0, fn.arg(1)), (2, value(13))]), 11)
    t = fn.op(b1, 1, icmp("ult", i, fn.arg(0)), 12)
    fn.branch(b1, t, 2, 3)
    m = fn.op(b2, 32, binary("mul", acc, const(32, 0x01000193)))
    x = fn.op(b2, 32, binary("xor", m, i))
    fn.op(b2, 32, binary("add", x, const(32, 0x9E3779B9)), 13)
    fn.op(b2, 32, binary("add", i, const(32, 1)), 14)
    fn.jump(b2, 1)
    fn.ret(b3, acc)
    builder.add(fn)
    for n in counts + (31, 1000):
        for seed in (0, 0x811C9DC5):
            builder.vec(fn.name, [n, seed])

    # Nested loops: sum over i < n, j < m of (i * j + 1), wrapping at 32.
    fn = Fn("nested", [32, 32], 32)
    for identifier in range(6):
        fn.block(identifier)
    b0, b1, b2, b3, b4, b5 = fn.blocks
    fn.jump(b0, 1)
    i = fn.op(b1, 32, phi([(0, const(32, 0)), (4, value(30))]), 10)
    outer = fn.op(b1, 32, phi([(0, const(32, 0)), (4, value(22))]), 11)
    t = fn.op(b1, 1, icmp("ult", i, fn.arg(0)), 12)
    fn.branch(b1, t, 2, 5)
    fn.jump(b2, 3)
    j = fn.op(b3, 32, phi([(2, const(32, 0)), (3, value(23))]), 20)
    inner = fn.op(b3, 32, phi([(2, outer), (3, value(22))]), 21)
    prod = fn.op(b3, 32, binary("mul", i, j))
    term = fn.op(b3, 32, binary("add", prod, const(32, 1)))
    fn.op(b3, 32, binary("add", inner, term), 22)
    fn.op(b3, 32, binary("add", j, const(32, 1)), 23)
    u = fn.op(b3, 1, icmp("ult", value(23), fn.arg(1)))
    fn.branch(b3, u, 3, 4)
    fn.op(b4, 32, binary("add", i, const(32, 1)), 30)
    fn.jump(b4, 1)
    fn.ret(b5, outer)
    builder.add(fn)
    for n in counts:
        for m in (1, 2, 7):
            builder.vec(fn.name, [n, m])

    # Irreducible two-entry loop: blocks 1 and 2 are both loop entries.
    fn = Fn("irreducible", [1, 32, 32], 32)
    for identifier in range(5):
        fn.block(identifier)
    b0, b1, b2, b3, b4 = fn.blocks
    seed = fn.op(b0, 32, binary("xor", fn.arg(2), const(32, 5)))
    fn.branch(b0, fn.arg(0), 1, 2)
    i = fn.op(b1, 32, phi([(0, const(32, 0)), (2, value(21))]), 10)
    acc = fn.op(b1, 32, phi([(0, fn.arg(2)), (2, value(22))]), 11)
    i1 = fn.op(b1, 32, binary("add", i, const(32, 1)), 12)
    t3 = fn.op(b1, 32, binary("mul", acc, const(32, 3)))
    fn.op(b1, 32, binary("add", t3, const(32, 1)), 13)
    t = fn.op(b1, 1, icmp("uge", i1, fn.arg(1)))
    fn.branch(b1, t, 3, 2)
    j = fn.op(b2, 32, phi([(0, const(32, 0)), (1, i1)]), 20)
    accb = fn.op(b2, 32, phi([(0, seed), (1, value(13))]), 23)
    fn.op(b2, 32, binary("add", j, const(32, 1)), 21)
    fn.op(b2, 32, binary("add", accb, const(32, 7)), 22)
    u = fn.op(b2, 1, icmp("uge", value(21), fn.arg(1)))
    fn.branch(b2, u, 4, 1)
    fn.ret(b3, value(13))
    fn.ret(b4, value(22))
    builder.add(fn)
    for k in (0, 1):
        for n in counts:
            builder.vec(fn.name, [k, n, 0x1234])
    return builder


SWITCH_FACTOR = 0x9E3779B97F4A7C15


def family_switches():
    builder = Builder()
    for width in (1, 7, 33, 64):
        p = boundary(width)
        low = 1 << (width - 1)
        if width == 1:
            cases = [(0, 2), (1, 3)]
        else:
            # 0, MIN and -1 plus two duplicate destinations.
            cases = [(0, 2), (low, 3), (mask(width), 4), (5, 2), (low + 1, 4)]
        fn = Fn("switch_w%d" % width, [p], 64)
        b0 = fn.block(0)
        x = resize(fn, b0, fn.arg(0), p, width)
        fn.switch(b0, x, 1, [(const(width, v), t) for v, t in cases])
        b1 = fn.block(1)
        wide = fn.op(b1, 64, cast("z_ext", x)) if width < 64 else x
        fn.ret(b1, fn.op(b1, 64, binary("mul", wide, const(64, 3))))
        destinations = sorted({t for _, t in cases})
        for t in destinations:
            fn.jump(fn.block(t), 9)
        join = fn.block(9)
        r = fn.op(join, 64, phi([(t, const(64, (SWITCH_FACTOR * t) & MASK64))
                                 for t in destinations]))
        fn.ret(join, r)
        builder.add(fn, [width])
        inputs = set(values(width))
        for v, _ in cases:
            inputs |= {v, (v + 1) & mask(width), (v - 1) & mask(width)}
        for v in sorted(inputs):
            builder.vec(fn.name, [v])

    fn = Fn("switch_default_only", [64], 64)
    b0, b1 = fn.block(0), fn.block(1)
    fn.switch(b0, fn.arg(0), 1, [])
    fn.ret(b1, fn.op(b1, 64, binary("xor", fn.arg(0), const(64, SWITCH_FACTOR))))
    builder.add(fn)
    for v in (0, 1, MASK64):
        builder.vec(fn.name, [v])

    fn = Fn("switch_300", [32], 64)
    b0 = fn.block(0)
    keys = [0, 0x80000000, 0xFFFFFFFF] + [(0x10000 + 977 * k) & mask(32) for k in range(297)]
    fn.switch(b0, fn.arg(0), 1, [(const(32, v), 2 + k % 50) for k, v in enumerate(keys)])
    b1 = fn.block(1)
    fn.ret(b1, const(64, 0xDEFA017))
    for t in range(2, 52):
        fn.ret(fn.block(t), const(64, (SWITCH_FACTOR * t) & MASK64))
    builder.add(fn)
    inputs = set()
    for v in keys:
        inputs |= {v, (v + 1) & mask(32)}
    inputs |= {1, 0x7FFFFFFF, 0x0FFFF}
    for v in sorted(inputs):
        builder.vec(fn.name, [v])
    return builder


def family_traps():
    builder = Builder()
    # Branch(c, X, X) with a one-entry phi.
    fn = Fn("same_target", [1, 32], 32)
    b0, b1 = fn.block(0), fn.block(1)
    fn.branch(b0, fn.arg(0), 1, 1)
    fn.ret(b1, fn.op(b1, 32, phi([(0, fn.arg(1))])))
    builder.add(fn)
    for k in (0, 1):
        builder.vec(fn.name, [k, 0xCAFE])

    # A mid-block trap whose parked tail feeds a phi.
    fn = Fn("parked", [32], 32)
    b0, b1, b4, b2, b3 = (fn.block(0), fn.block(1), fn.block(4), fn.block(2), fn.block(3))
    t = fn.op(b0, 1, icmp("eq", fn.arg(0), const(32, 5)))
    fn.branch(b0, t, 1, 2)
    x = fn.op(b1, 32, binary("add", fn.arg(0), const(32, 1)))
    fn.effect(b1, {"op": "trap"})
    y = fn.op(b1, 32, binary("add", x, const(32, 2)))
    fn.jump(b1, 4)
    z = fn.op(b4, 32, binary("add", y, const(32, 3)))
    fn.jump(b4, 3)
    fn.jump(b2, 3)
    fn.ret(b3, fn.op(b3, 32, phi([(4, z), (2, fn.arg(0))])))
    builder.add(fn)
    for x in (0, 4, 6, 0xFFFFFFFF):
        builder.vec(fn.name, [x])
    builder.vec(fn.name, [5], kind="trap", trap="explicit_trap")

    # An unreachable terminator.
    fn = Fn("unreachable_end", [8], 8)
    b0, b1, b2 = fn.block(0), fn.block(1), fn.block(2)
    t = fn.op(b0, 1, icmp("eq", fn.arg(0), const(8, 1)))
    fn.branch(b0, t, 1, 2)
    fn.unreachable(b1)
    fn.ret(b2, fn.arg(0))
    builder.add(fn)
    for x in (0, 2, 0x81, 0xFF):
        builder.vec(fn.name, [x])
    builder.vec(fn.name, [1], kind="trap", trap="unreachable")
    return builder


def family_calls():
    builder = Builder()
    g7 = Fn("g7", [7, 7], 7, linkage="internal")
    b0 = g7.block(0)
    g7.ret(b0, g7.op(b0, 7, binary("add", g7.arg(0), g7.arg(1))))
    g33 = Fn("g33", [33], 33, linkage="internal")
    b0 = g33.block(0)
    g33.ret(b0, g33.op(b0, 33, binary("mul", g33.arg(0), const(33, 3))))
    neg8 = Fn("neg8", [8], 8, linkage="internal", param_attributes=[["signext"]],
              result_attributes=["signext"])
    b0 = neg8.block(0)
    neg8.ret(b0, neg8.op(b0, 8, binary("sub", const(8, 0), neg8.arg(0))))
    # Recursive internal function at i13.
    rec13 = Fn("rec13", [13], 13, linkage="internal")
    b0, b1, b2 = rec13.block(0), rec13.block(1), rec13.block(2)
    t = rec13.op(b0, 1, icmp("eq", rec13.arg(0), const(13, 0)))
    rec13.branch(b0, t, 1, 2)
    rec13.ret(b1, const(13, 0))
    d = rec13.op(b2, 13, binary("sub", rec13.arg(0), const(13, 1)))
    r = rec13.call(b2, rec13, [d])
    rec13.ret(b2, rec13.op(b2, 13, binary("add", r, rec13.arg(0))))
    # Void internal callee.
    sink = Fn("sink", [32], VOID, linkage="internal")
    sink.ret(sink.block(0), None)
    for fn in (g7, g33, neg8, rec13, sink):
        builder.add(fn)

    caller = Fn("caller", [64, 64], 64)
    b0 = caller.block(0)
    a7 = caller.op(b0, 7, cast("trunc", caller.arg(0)))
    b7 = caller.op(b0, 7, cast("trunc", caller.arg(1)))
    r7 = caller.call(b0, g7, [a7, b7])
    w7 = caller.op(b0, 64, cast("z_ext", r7))
    a33 = caller.op(b0, 33, cast("trunc", caller.arg(0)))
    r33 = caller.call(b0, g33, [a33])
    w33 = caller.op(b0, 64, cast("z_ext", r33))
    a8 = caller.op(b0, 8, cast("trunc", caller.arg(1)))
    r8 = caller.call(b0, neg8, [a8])
    w8 = caller.op(b0, 64, cast("s_ext", r8))
    caller.call(b0, sink, [const(32, 4)])
    s = caller.op(b0, 64, binary("add", w7, w33))
    caller.ret(b0, caller.op(b0, 64, binary("add", s, w8)))
    builder.add(caller)
    vs = values(64)
    for a in vs:
        for b in vs[::3]:
            builder.vec(caller.name, [a, b])

    recurse = Fn("recurse", [16], 16)
    b0 = recurse.block(0)
    n = recurse.op(b0, 13, cast("trunc", recurse.arg(0)))
    r = recurse.call(b0, rec13, [n])
    recurse.ret(b0, recurse.op(b0, 16, cast("z_ext", r)))
    builder.add(recurse, [13])
    for depth in range(21):
        builder.vec(recurse.name, [depth])
    return builder


# Internal names that are O-core keywords or register names of some ISA. The
# route renames internal functions, so it admits them; the default emitter
# keeps the source spelling, which some assemblers read as a register.
RENAMED_INTERNAL_NAMES = ("loop", "fn", "rax", "rsp", "r8d", "s8", "x0", "w30", "sp",
                          "a0", "ra", "zero")


def family_renaming():
    builder = Builder()
    callees = []
    for index, name in enumerate(RENAMED_INTERNAL_NAMES):
        fn = Fn(name, [32], 32, linkage="internal")
        b0 = fn.block(0)
        fn.ret(b0, fn.op(b0, 32, binary("add", fn.arg(0), const(32, index + 1))))
        builder.add(fn)
        callees.append(fn)
    outer = Fn("renamed_calls", [32], 32)
    b0 = outer.block(0)
    acc = outer.arg(0)
    for fn in callees:
        r = outer.call(b0, fn, [outer.arg(0)])
        acc = outer.op(b0, 32, binary("xor", acc, r))
    outer.ret(b0, acc)
    builder.add(outer)
    for x in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF):
        builder.vec(outer.name, [x])
    builder.emitter = "not-required"
    builder.emitter_reason = ("the default emitter keeps internal source names, and its "
                              "assembly reads some of them as registers (D4/D5); only the "
                              "MIR route is required to compile this module")
    return builder


# ----------------------------------------------------------------------------
# family 9 (external boundaries)


C_SIGNED = {1: "_Bool", 8: "signed char", 16: "short", 32: "int", 64: "long long"}
C_UNSIGNED = {1: "_Bool", 8: "unsigned char", 16: "unsigned short", 32: "unsigned int",
              64: "unsigned long long"}


def c_param_type(width, attribute):
    return (C_SIGNED if attribute == "signext" else C_UNSIGNED)[width]


def family_boundary():
    builder = Builder()

    def unary(name, width, attribute, body):
        attrs = [[attribute]] if attribute else [[]]
        fn = Fn(name, [width], width, param_attributes=attrs,
                result_attributes=[attribute] if attribute else [])
        b0 = fn.block(0)
        fn.ret(b0, body(fn, b0, fn.arg(0), width))
        builder.add(fn)
        return fn

    def affine(fn, block, x, width):
        m = fn.op(block, width, binary("mul", x, const(width, 3)))
        return fn.op(block, width, binary("add", m, const(width, 0x41)))

    def flip(fn, block, x, width):
        return fn.op(block, width, binary("xor", x, const(width, 1)))

    # Names carry a prefix: bare names such as z1 or s8 are AArch64 register
    # names, which the route refuses for external symbols.
    specs = [("bnd_zext_i1", 1, "zeroext", flip), ("bnd_plain_i1", 1, None, flip),
             ("bnd_sext_i8", 8, "signext", affine), ("bnd_zext_i8", 8, "zeroext", affine),
             ("bnd_plain_i8", 8, None, affine),
             ("bnd_sext_i16", 16, "signext", affine), ("bnd_zext_i16", 16, "zeroext", affine),
             ("bnd_plain_i16", 16, None, affine),
             ("bnd_sext_i32", 32, "signext", affine), ("bnd_zext_i32", 32, "zeroext", affine),
             ("bnd_plain_i32", 32, None, affine), ("bnd_plain_i64", 64, None, affine)]
    for name, width, attribute, body in specs:
        fn = unary(name, width, attribute, body)
        inputs = sorted(set(values(width)) | ({0x3F, 0x40, 0x80, 0xC0} if width == 8 else set()))
        for x in inputs:
            builder.vec(fn.name, [x])

    # zeroext i32 returning 0x80000001 (bit 31 set): the RV64 psABI case.
    fn = Fn("bnd_zext_i32_high", [32], 32, param_attributes=[["zeroext"]], result_attributes=["zeroext"])
    b0 = fn.block(0)
    fn.ret(b0, fn.op(b0, 32, binary("xor", fn.arg(0), const(32, 0x80000001))))
    builder.add(fn)
    for x in (0, 1, 0x80000001, 0xFFFFFFFF):
        builder.vec(fn.name, [x])

    # signext i8 result from an i64 argument: returns with bit 7 set.
    fn = Fn("bnd_sext_i8_from_i64", [64], 8, result_attributes=["signext"])
    b0 = fn.block(0)
    fn.ret(b0, fn.op(b0, 8, cast("trunc", fn.arg(0))))
    builder.add(fn)
    for x in (0, 0x7F, 0x80, 0xFF, 0x1234567890ABCDEF):
        builder.vec(fn.name, [x])

    # Mixed boundary attributes in one signature.
    fn = Fn("bnd_mixed", [8, 16, 32, 64], 64,
            param_attributes=[["signext"], ["zeroext"], [], []])
    b0 = fn.block(0)
    a = fn.op(b0, 64, cast("s_ext", fn.arg(0)))
    b = fn.op(b0, 64, cast("z_ext", fn.arg(1)))
    c = fn.op(b0, 64, cast("z_ext", fn.arg(2)))
    t1 = fn.op(b0, 64, binary("mul", b, const(64, 0x10001)))
    t2 = fn.op(b0, 64, binary("mul", c, const(64, 7)))
    s = fn.op(b0, 64, binary("add", a, t1))
    s = fn.op(b0, 64, binary("add", s, t2))
    fn.ret(b0, fn.op(b0, 64, binary("xor", s, fn.arg(3))))
    builder.add(fn)
    for args in ((0x80, 0xFFFF, 0xFFFFFFFF, 0), (0x7F, 0x8000, 0x80000000, MASK64),
                 (0, 0, 0, 1), (0xFF, 1, 2, 0x5555555555555555)):
        builder.vec(fn.name, list(args))

    # Ten u64 parameters (stack arguments on some ISAs).
    fn = Fn("bnd_ten_u64", [64] * 10, 64)
    b0 = fn.block(0)
    acc = fn.arg(0)
    for index in range(1, 10):
        term = fn.op(b0, 64, binary("mul", fn.arg(index), const(64, index + 1)))
        acc = fn.op(b0, 64, binary("add", acc, term))
    fn.ret(b0, acc)
    builder.add(fn)
    builder.vec(fn.name, list(range(1, 11)))
    builder.vec(fn.name, [MASK64 - i for i in range(10)])
    builder.vec(fn.name, [(SWITCH_FACTOR * (i + 1)) & MASK64 for i in range(10)])

    for name, meta in builder.meta.items():
        result = meta["result"]
        meta["return_extension"] = {
            "rule": "sign" if result["attribute"] == "signext" else "zero",
            "width": result["width"]}
        meta["c_prototype"] = "%s %s(%s)" % (
            c_param_type(result["width"], result["attribute"]), name,
            ", ".join(c_param_type(p["width"], p["attribute"]) for p in meta["params"]))
    return builder


# ----------------------------------------------------------------------------
# family 12 (refused constructs)


def ok_function(name="ok"):
    fn = Fn(name, [32, 32], 32, linkage="internal")
    b0 = fn.block(0)
    fn.ret(b0, fn.op(b0, 32, binary("add", fn.arg(0), fn.arg(1)), 10))
    return fn


def declaration(name, params, result, intrinsic=None, attributes=None):
    return {"name": name, "linkage": "external", "visibility": "default", "comdat": None,
            "alignment": 0, "signature": signature(params, result, attributes),
            "params": [{"id": i + 1, "ty": t} for i, t in enumerate(params)],
            "entry": None, "blocks": [], "managed_method": None, "intrinsic": intrinsic,
            "exception_handling": None}


def with_instruction(ty, operation):
    fn = ok_function()
    fn.blocks = []
    b0 = fn.block(0)
    if ty is None:
        fn.effect(b0, operation)
    else:
        fn.op(b0, ty, operation, 90)
    fn.ret(b0, fn.arg(0))
    return fn


VECTOR_TYPE, PAIR_TYPE, OVERFLOW_TYPE, FUNCTION_TYPE = EXTRA, EXTRA + 1, EXTRA + 2, EXTRA + 3
REFUSAL_TYPES = [{"kind": "vector", "element": 32, "len": 2},
                 {"kind": "struct", "fields": [64, 64], "packed": False},
                 {"kind": "struct", "fields": [32, 1], "packed": False},
                 {"kind": "function", "signature": signature([32, 32], 32)}]
FLOAT_ZERO = {"kind": "float", "ty": F64, "bits": "0"}
NULL = {"kind": "null", "ty": PTR}
REGISTER_NAMES = {"x86_64": "rsp", "aarch64": "x0"}
BUILTIN_SCOPES = [{"id": 0, "name": list(b"singlethread")}, {"id": 1, "name": []}]
SYSCALL = {
    "x86_64": (b"syscall", "={ax},{ax},~{rcx},~{r11},~{memory},~{dirflag},~{fpsr},~{flags}"),
    "aarch64": (b"svc 0", "={x0},{x8},~{memory},~{cc}"),
    "riscv64": (b"ecall\n\t", "={x10},{x17},~{memory}"),
}

# Codes that no verified module given to `ocorec --native-route mir` can carry.
UNREACHED = {
    "module-verification": "by definition no verified module carries it; the corpus keeps one "
    "labelled unverified control (refused-module-verification, expected verified: false) "
    "that the CLI refuses with this code and an unadmitted receipt",
    "internal-lowering-error": "reports a defect after a passing audit; no input is meant to "
    "produce it",
    "signature-attribute": "native_verify admits only signext and zeroext signature "
    "attributes, which the route admits",
    "metadata-value": "metadata is unsized; only the noalias scope declaration has a metadata "
    "parameter, and the audit exempts it",
    "opaque-value": "opaque structures type only external global declarations, which are "
    "refused as globals before any value is typed",
}
UNREACHED_PER_ISA = {
    ("riscv64", "symbol-register-name"): "the route reserves no register names for RV64 "
    "(is_reserved_register_name returns false for every RV64 name), so no external name "
    "reaches this code on RV64",
}
PAIR_PROPERTY = {
    "target-mismatch": "a property of a (module ISA, --target) pair, not of a module: each "
    "verified module is refused when compiled for one of the two other targets",
}


def refusal_cases(isa):
    """[(name, code, module dict, expected sorted code list, note)] for `isa`."""
    cases = []

    def case(name, code, functions, expected, note="", types=REFUSAL_TYPES, extra=None,
             target=None):
        document = module(isa, "refused-" + name, functions, types=types, extra=extra,
                          target=target)
        cases.append((name, code, document, sorted(expected), note))
        return document

    def internal(name, params, result, body=None):
        fn = Fn(name, params, result, linkage="internal")
        b0 = fn.block(0)
        if body:
            body(fn, b0)
        else:
            fn.ret(b0, None if result == VOID else const(32, 0))
        return fn

    triple_arch = ISAS[isa]["triple"].split("-")[0]
    case("module-verification", "module-verification", [ok_function()],
         ["module-verification"],
         note="NOT a verified module: the provenance function count is wrong on purpose. "
         "module-verification cannot come from a verified module; this labelled control "
         "shows the CLI reports it with a receipt")
    cases[-1][2]["provenance"]["source_function_count"] = 7
    case("unsupported-frontend-abi", "unsupported-frontend-abi", [ok_function()],
         ["unsupported-frontend-abi"], target={"abi": "lp64f" if isa.startswith("riscv64") else "lp64"})
    case("non-elf-profile", "non-elf-profile", [ok_function()], ["non-elf-profile"],
         target={"triple": triple_arch + "-apple-darwin", "abi": None})
    case("data-model", "data-model", [ok_function()], ["data-model"],
         target={"pointer_bits": 32, "data_layout": "e-p:32:32-i64:64"})
    case("realization-profile", "realization-profile", [ok_function()],
         ["realization-profile"], target={"strict_fp_profile": "integer_only_v1"})
    case("atomic-sync-scopes", "atomic-sync-scopes", [ok_function()], ["atomic-sync-scopes"],
         extra={"atomic_sync_scopes": BUILTIN_SCOPES})
    global_ = {"name": "counter", "ty": 32, "linkage": "external", "visibility": "default",
               "comdat": None, "alignment": 4, "constant": False, "thread_local": False,
               "tls_model": None, "initializer": None}
    document_extra = {"globals": [global_]}
    case("global", "global", [ok_function()], ["global"], extra=document_extra)
    alias = {"name": "ok_alias", "ty": FUNCTION_TYPE, "aliasee": "ok", "linkage": "external",
             "visibility": "default"}
    case("alias", "alias", [ok_function()], ["alias"], extra={"aliases": [alias]})
    fn = ok_function()
    fn.extra["comdat"] = "ok"
    case("comdat", "comdat", [fn], ["comdat", "comdat"],
         note="the function's membership and the module's COMDAT table are both reported",
         extra={"comdats": [{"name": "ok", "selection": "any"}]})
    fn = ok_function()
    fn.extra["control_effects"] = {"returns_twice": True}
    case("returns-twice", "returns-twice", [fn], ["returns-twice"])
    case("external-declaration", "external-declaration",
         [ok_function(), declaration("puts", [32], 32)], ["external-declaration"])
    case("intrinsic-declaration", "intrinsic-declaration",
         [ok_function(), declaration("llvm.usub.sat.i128", [I128, I128], I128,
                                     "llvm.usub.sat.i128")], ["intrinsic-declaration"])
    fn = ok_function()
    fn.linkage = "weak"
    case("linkage", "linkage", [fn], ["linkage"])
    fn = ok_function()
    fn.linkage = "external"
    fn.extra["visibility"] = "hidden"
    case("visibility", "visibility", [fn], ["visibility"])
    fn = ok_function()
    fn.extra["alignment"] = 8192
    case("function-alignment", "function-alignment", [fn], ["function-alignment"])
    fn = ok_function("while")
    fn.linkage = "external"
    case("symbol-name", "symbol-name", [fn], ["symbol-name"])
    if isa in REGISTER_NAMES:
        fn = ok_function(REGISTER_NAMES[isa])
        fn.linkage = "external"
        case("symbol-register-name", "symbol-register-name", [fn], ["symbol-register-name"])
    fn = ok_function()
    fn.extra["signature"] = dict(fn.signature, abi="fastcc")
    case("calling-convention", "calling-convention", [fn], ["calling-convention"])
    fn = ok_function()
    fn.extra["signature"] = dict(fn.signature, variadic=True, param_attributes=[[], []])
    case("variadic", "variadic", [fn], ["variadic"])
    sret = internal("sret", [PTR], VOID)
    sret.extra["signature"] = dict(sret.signature,
                                   return_storage={"param": 0, "ty": 32})
    case("return-storage", "return-storage", [sret],
         ["pointer-value", "pointer-value", "return-storage"],
         note="LLVM sret storage is a pointer parameter, so its signature and parameter "
         "are also refused as pointer values")
    fn = ok_function()
    fn.extra["managed_method"] = {"module": "m", "loader_namespace": "app", "class_name": "C",
                                  "method_name": "ok", "descriptor": "(II)I",
                                  "class_sha256": "0" * 64, "code_sha256": "0" * 64}
    case("managed-method", "managed-method", [fn], ["managed-method"])
    personality = declaration("personality", [32, 32, 64, PTR, PTR], 32)
    fn = ok_function()
    fn.extra["exception_handling"] = {"model": "itanium_dwarf_v1",
                                      "personality": {"kind": "symbol", "ty": PTR,
                                                      "name": "personality"}}
    case("exception-handling", "exception-handling", [fn, personality],
         ["exception-handling", "external-declaration", "pointer-value"],
         note="the verifier requires the personality to be a declaration with the "
         "five-argument C unwinder ABI, whose pointer parameters are also refused")
    case("integer-width", "integer-width",
         [with_instruction(I128, binary("add", const(I128, 1) | {"ty": I128},
                                        const(I128, 2) | {"ty": I128}))],
         ["integer-width", "integer-width"],
         note="the i128 result and its i128 constant operand are both reported")
    odd = Fn("odd", [7], 7)
    odd.ret(odd.block(0), odd.arg(0))
    case("odd-width-external-boundary", "odd-width-external-boundary", [odd],
         ["odd-width-external-boundary"])
    case("pointer-value", "pointer-value", [internal("pointer", [PTR], 32)],
         ["pointer-value", "pointer-value"],
         note="the signature and the parameter are both reported")
    case("float-value", "float-value", [internal("float", [F64], 32)],
         ["float-value", "float-value"])
    case("vector-value", "vector-value", [internal("vector", [VECTOR_TYPE], 32)],
         ["vector-value", "vector-value"])
    case("aggregate-value", "aggregate-value", [internal("pair", [PAIR_TYPE], 32)],
         ["aggregate-value", "aggregate-value"])
    case("memory", "memory",
         [with_instruction(None, {"op": "store", "pointer": NULL, "value": const(32, 1),
                                  "alignment": 4, "volatile": False})], ["memory"],
         note="a store to a null constant: the refused variant's operands are not inspected")
    tls = internal("tls", [], 32)
    tls.blocks = []
    b0 = tls.block(0)
    tls.op(b0, PTR, {"op": "thread_local_address", "global": "slot"}, 10)
    tls.ret(b0, const(32, 0))
    slot = dict(global_, name="slot", thread_local=True, tls_model="local_exec")
    case("thread-local", "thread-local", [tls],
         ["global", "realization-profile", "pointer-value", "thread-local"],
         note="a thread-local address needs a thread-local global and the TLS realization "
         "profile, both refused, and its result is a pointer",
         extra={"globals": [slot]},
         target={"tls_profile": "linux_elf_static_nonpreemptive_v1"})
    case("atomic", "atomic",
         [with_instruction(None, {"op": "atomic_fence", "ordering": "seq_cst",
                                  "sync_scope": 1})],
         ["atomic", "atomic-sync-scopes"],
         note="an atomic operation names a synchronization scope, and the module's scope "
         "table is refused", extra={"atomic_sync_scopes": BUILTIN_SCOPES})
    case("float", "float",
         [with_instruction(1, {"op": "f_cmp", "predicate": "oeq", "lhs": FLOAT_ZERO,
                               "rhs": FLOAT_ZERO,
                               "flags": {}})], ["float"])
    case("pointer-cast", "pointer-cast", [with_instruction(64, cast("ptr_to_int", NULL))],
         ["pointer-cast"])
    case("vector", "vector",
         [with_instruction(32, {"op": "extract_element",
                                "vector": {"kind": "aggregate", "ty": VECTOR_TYPE,
                                           "elements": [const(32, 7), const(32, 11)]},
                                "index": const(32, 0)})], ["vector"])
    case("aggregate", "aggregate",
         [with_instruction(64, {"op": "extract_value",
                                "aggregate": {"kind": "aggregate_zero", "ty": PAIR_TYPE},
                                "indices": [1]})], ["aggregate"])
    case("integer-overflow", "integer-overflow",
         [with_instruction(OVERFLOW_TYPE, {"op": "integer_overflow", "kind": "add",
                                           "signed": False, "lhs": value(1), "rhs": value(2)})],
         ["aggregate-value", "integer-overflow"],
         note="the overflow intrinsic's result is a {iN, i1} aggregate")
    syscall_fn = internal("raw0", [], 64)
    syscall_fn.blocks = []
    b0 = syscall_fn.block(0)
    assembly, constraints = SYSCALL[triple_arch]
    source = {"schema": "ocore.llvm-linux-syscall-source/v1",
              "site": {"function": "raw0", "block": 0, "source_instruction": 0},
              "assembly": list(assembly), "constraints": list(constraints.encode()),
              "side_effects": True, "align_stack": False, "dialect": 0, "can_unwind": False,
              "calling_convention": 0, "tail_kind": 0,
              "signature": {"params": [64], "result": 64, "abi": "c", "variadic": False,
                            "param_attributes": [[]], "result_attributes": []},
              "attributes": [], "srcloc": None}
    syscall_fn.op(b0, 64, {"op": "linux_syscall", "number": const(64, 102),
                           "arguments": [], "source": source}, 10)
    syscall_fn.ret(b0, value(10))
    syscall_target = {"linux_syscall_profile": "linux_user_raw_v1",
                      "strict_fp_profile": "integer_linux_syscall_v1"}
    if isa == "riscv64-lp64":
        syscall_target["abi"] = "lp64d"
    case("linux-syscall", "linux-syscall", [syscall_fn],
         ["linux-syscall", "realization-profile", "realization-profile"],
         note="a raw system call requires the Linux syscall and strict-FP realization "
         "profiles, which the route refuses", target=syscall_target)
    case("exception", "exception",
         [with_instruction(32, {"op": "eh_type_id", "typeinfo": NULL})], ["exception"])
    caller = with_instruction(32, {"op": "call", "callee": NULL,
                                   "signature": signature([], 32), "args": []})
    case("indirect-call", "indirect-call", [caller], ["indirect-call"])
    puts = declaration("puts", [32], 32)
    caller = with_instruction(32, {"op": "call",
                                   "callee": {"kind": "symbol", "ty": PTR, "name": "puts"},
                                   "signature": signature([32], 32),
                                   "args": [value(1)]})
    case("call-to-declaration", "call-to-declaration", [puts, caller],
         ["call-to-declaration", "external-declaration"],
         note="the callee must be a declaration, which is refused itself; the verifier "
         "rejects calls to intrinsic declarations")
    case("pointer-constant", "pointer-constant",
         [with_instruction(1, icmp("eq", NULL, NULL))], ["pointer-constant"])
    case("float-constant", "float-constant",
         [with_instruction(F64, select(const(1, 1), FLOAT_ZERO, FLOAT_ZERO))],
         ["float-constant", "float-value"],
         note="every position that inspects a float constant also has a float type")
    case("aggregate-constant", "aggregate-constant",
         [with_instruction(PAIR_TYPE, {"op": "freeze",
                                       "value": {"kind": "aggregate_zero", "ty": PAIR_TYPE}})],
         ["aggregate-constant", "aggregate-value"],
         note="every position that inspects an aggregate constant also has an aggregate type")
    fn = ok_function()
    fn.blocks = []
    b0, b1 = fn.block(0), fn.block(1)
    b0["terminator"] = {"op": "indirect_branch",
                        "address": {"kind": "block_address", "ty": PTR, "function": "ok",
                                    "block": 1, "addend": 0},
                        "destinations": [1]}
    fn.ret(b1, fn.arg(0))
    case("indirect-branch", "indirect-branch", [fn], ["indirect-branch"])

    # Placements: only in a dead block, and only in an unused function.
    placed = {
        "memory": (None, {"op": "store", "pointer": NULL, "value": const(32, 1),
                          "alignment": 4, "volatile": False}, ["memory"]),
        "float": (1, {"op": "f_cmp", "predicate": "oeq", "lhs": FLOAT_ZERO,
                      "rhs": FLOAT_ZERO, "flags": {}}, ["float"]),
        "indirect-call": (32, {"op": "call", "callee": NULL, "signature": signature([], 32),
                               "args": []}, ["indirect-call"]),
        "integer-width": (I128, binary("add", const(I128, 1) | {"ty": I128},
                                       const(I128, 1) | {"ty": I128}),
                          ["integer-width", "integer-width"]),
        "pointer-value": (PTR, {"op": "freeze", "value": undef(PTR)},
                          ["pointer-value", "pointer-value"]),
    }
    for code, (ty, operation, expected) in placed.items():
        fn = ok_function()
        dead = fn.block(99)
        if ty is None:
            fn.effect(dead, operation)
        else:
            fn.op(dead, ty, operation, 90)
        fn.unreachable(dead)
        case("dead-block-" + code, code, [fn], expected,
             note="the construct is only in a block no edge reaches")
        unused = internal("unused", [], VOID)
        unused.blocks = []
        b0 = unused.block(0)
        if ty is None:
            unused.effect(b0, operation)
        else:
            unused.op(b0, ty, operation, 90)
        unused.ret(b0, None)
        case("unused-function-" + code, code, [ok_function(), unused], expected,
             note="the construct is only in a function nothing calls")
    case("unused-function-intrinsic-declaration", "intrinsic-declaration",
         [ok_function(), declaration("llvm.fshl.i32", [32, 32, 32], 32, "llvm.fshl.i32")],
         ["intrinsic-declaration"],
         note="an intrinsic declaration outside the admitted set that nothing calls; a "
         "declaration has no blocks, so it has no dead-block placement")
    return cases


def target_mismatch_cases():
    """(name, module isa, refusing target, module, expected codes): each module ISA
    with each target of another architecture. An lp64d RV64 module also carries an
    ABI the other targets do not support."""
    out = []
    for isa in ALL_ISAS:
        document = module(isa, "refused-target-mismatch", [ok_function()])
        arch = ISAS[isa]["target"]
        for other in PRIMARY_ISAS:
            if ISAS[other]["target"] == arch:
                continue
            expected = ["target-mismatch"]
            if ISAS[isa]["abi"] is not None:
                expected.append("unsupported-frontend-abi")
            out.append(("target-mismatch-" + other, isa, ISAS[other]["target"], document,
                        sorted(expected)))
    return out


# ----------------------------------------------------------------------------
# the corpus


def family_builders():
    """[(family, module name, builder factory)] in a stable order."""
    out = []
    for w in WIDTHS:
        out.append(("1-arith", "arith-w%d" % w, lambda w=w: family_arith(w)))
    out.append(("1-arith", "mask-consumers", family_mask_consumers))
    out.append(("1-arith", "mask-consumers-signed", family_mask_consumers_signed))
    for w in WIDTHS:
        out.append(("2-divrem", "divrem-w%d" % w, lambda w=w: family_divrem(w)))
    for w in WIDTHS:
        out.append(("3-shift", "shift-w%d" % w, lambda w=w: family_shift(w)))
    for w in WIDTHS:
        out.append(("4-icmp", "icmp-w%d" % w, lambda w=w: family_icmp(w)))
    for kind in CAST_KINDS:
        for w in WIDTHS:
            if cast_targets(kind, w):
                out.append(("5-cast", "%s-from-w%d" % (kind.replace("_", ""), w),
                            lambda kind=kind, w=w: family_cast(kind, w)))
    out.append(("6-select-freeze-const", "select-freeze-const", family_select_freeze_const))
    for w in WIDTHS:
        out.append(("7-owned", "minmax-w%d" % w, lambda w=w: family_minmax(w)))
    out.append(("7-owned", "owned-unary", family_owned_unary))
    out.append(("8-control-calls", "loops", family_loops))
    out.append(("8-control-calls", "switches", family_switches))
    out.append(("8-control-calls", "traps", family_traps))
    out.append(("8-control-calls", "calls", family_calls))
    out.append(("8-control-calls", "renaming", family_renaming))
    out.append(("9-boundary", "boundary", family_boundary))
    return out


def expected_admitted(builder):
    expected = {"route": "admitted"}
    if getattr(builder, "emitter", None):
        expected["emitter"] = builder.emitter
        expected["emitter_reason"] = builder.emitter_reason
    return expected


def c_abi_attribute(isa, width, signed):
    """The extension attribute clang gives a C integer of `width` bits on `isa`
    (Linux psABIs): x86-64 extends 1/8/16-bit values; AArch64 attributes
    nothing; RV64 extends 1/8/16-bit values and sign-extends every 32-bit one."""
    arch = ISAS[isa]["triple"].split("-")[0]
    if arch == "aarch64" or width == 64:
        return None
    if width == 32:
        return "signext" if arch == "riscv64" else None
    return "signext" if signed and width > 1 else "zeroext"


def annotate_prototypes(meta, isa):
    for item in meta.values():
        if "c_prototype" not in item:
            continue
        slots = list(item["params"]) + [item["result"]]
        item["c_prototype_exact"] = all(
            c_abi_attribute(isa, slot["width"], slot["attribute"] == "signext")
            == slot["attribute"] for slot in slots)
    return meta


def family_isas(family, isas):
    extra = ("riscv64-lp64",) if family in LP64_FAMILIES else ()
    return [isa for isa in ALL_ISAS if isa in isas and (isa in PRIMARY_ISAS or isa in extra)]


def iter_corpus(isas=ALL_ISAS, families=GENERATED_FAMILIES):
    """Yield corpus entries (see the module docstring) in a stable order."""
    isas = tuple(isas)
    for family, name, factory in family_builders():
        if family not in families:
            continue
        selected = family_isas(family, isas)
        if not selected:
            continue
        builder = factory()
        for isa in selected:
            document = module(isa, name, builder.functions,
                              types=getattr(builder, "types", None),
                              extra=getattr(builder, "extra", None))
            yield {"family": family, "name": name, "isa": isa,
                   "target": ISAS[isa]["target"], "module": document,
                   "module_bytes": canonical(document),
                   "functions": annotate_prototypes(copy.deepcopy(builder.meta), isa),
                   "vectors": copy.deepcopy(builder.vectors),
                   "expected": expected_admitted(builder), "target_override": None}
    if "12-refused" in families:
        for isa in ALL_ISAS:
            if isa not in isas:
                continue
            for name, code, document, expected, note in refusal_cases(isa):
                yield {"family": "12-refused", "name": name, "isa": isa,
                       "target": ISAS[isa]["target"], "module": document,
                       "module_bytes": canonical(document), "functions": {}, "vectors": [],
                       "expected": {"route": "refused", "code": code, "codes": expected,
                                    "verified": code != "module-verification",
                                    "note": note},
                       "target_override": None}
            for name, module_isa, target, document, expected in target_mismatch_cases():
                if module_isa != isa:
                    continue
                yield {"family": "12-refused", "name": name, "isa": isa,
                       "target": target, "module": document,
                       "module_bytes": canonical(document), "functions": {},
                       "vectors": [],
                       "expected": {"route": "refused", "code": "target-mismatch",
                                    "codes": expected, "verified": True,
                                    "note": PAIR_PROPERTY["target-mismatch"]},
                       "target_override": target}


def vectors_document(entry):
    return {"format": VECTORS_FORMAT, "family": entry["family"], "module": entry["name"],
            "isa": entry["isa"], "module_sha256": sha256(entry["module_bytes"]),
            "max_steps": MAX_STEPS, "functions": entry["functions"],
            "vectors": entry["vectors"]}


def interpreter_vectors(entry):
    return {"format": INTERPRETER_FORMAT, "max_steps": MAX_STEPS,
            "vectors": [{"function": v["function"], "args": v["args"]}
                        for v in entry["vectors"]]}


def entry_files(entry):
    """{relative path: bytes} written for one entry."""
    stem = "%s/%s/%s" % (entry["isa"], entry["family"], entry["name"])
    files = {stem + ".native.json": entry["module_bytes"]}
    if entry["family"] != "12-refused":
        files[stem + ".vectors.json"] = canonical(vectors_document(entry))
        files[stem + ".interpreter.json"] = canonical(interpreter_vectors(entry))
    else:
        files[stem + ".expected.json"] = canonical({
            "expected": entry["expected"], "target": entry["target"],
            "target_override": entry["target_override"]})
    return files


def generate(out_dir, isas=None, families=None):
    out = Path(out_dir)
    count = 0
    for entry in iter_corpus(isas or ALL_ISAS, families or GENERATED_FAMILIES):
        for relative, data in entry_files(entry).items():
            path = out / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            count += 1
    return count


# ----------------------------------------------------------------------------
# family 11 (in-tree corpora)


def _import_test(name):
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import importlib
    return importlib.import_module(name)


def leaf_fixture_sources():
    """The HGraph leaf fixtures dict and FLAGS, read with ast from the test file
    (they live in setUpClass, which needs tools this corpus does not)."""
    path = ROOT / "tests" / "test_ocore_native_hgraph_cli.py"
    tree = ast.parse(path.read_text())
    fixtures = flags = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name) and target.id == "fixtures":
                fixtures = ast.literal_eval(node.value)
            if isinstance(target, ast.Name) and target.id == "FLAGS":
                flags = ast.literal_eval(node.value)
    if fixtures is None or flags is None:
        raise RuntimeError("leaf fixtures not found in " + path.name)
    return fixtures, flags


# Declared route outcome of the HGraph leaf fixtures: the impure fixture keeps
# a global and its store, the external one calls a declaration.
LEAF_EXPECTED = {
    "impure": ("refused", ["global", "memory"]),
    "external": ("refused", ["call-to-declaration", "external-declaration"]),
}


def family11_static_entries():
    """Family 11 entries that need no tool: switch corpus and scalar edge fixtures."""
    switch = _import_test("tests.test_ocore_native_switch")
    backend = _import_test("tests.test_ocore_native_import_backend")
    golden = switch.golden().decode()
    harness = switch.harness()
    for isa in PRIMARY_ISAS:
        document = switch.corpus(isa)
        yield {"family": "11-in-tree", "name": "switch-corpus", "isa": isa,
               "target": ISAS[isa]["target"], "module": document,
               "module_bytes": canonical(document), "functions": {}, "vectors": [],
               "expected": {"route": None}, "target_override": None,
               "source": "tests/test_ocore_native_switch.py corpus()",
               "golden": golden, "harness_sha256": sha256(harness.encode())}
    functions, _, cases = backend.scalar_edge_fixtures()
    for isa in PRIMARY_ISAS:
        document = backend.module(isa, copy.deepcopy(functions))
        vectors = [{"function": name, "args": [], "raw_args": [], "junk": False,
                    "kind": "value", "trap": None, "notes": [],
                    "expected_by_test": str(expected)} for name, expected in cases]
        yield {"family": "11-in-tree", "name": "scalar-edge-fixtures", "isa": isa,
               "target": ISAS[isa]["target"], "module": document,
               "module_bytes": canonical(document), "functions": {}, "vectors": vectors,
               "expected": {"route": None}, "target_override": None,
               "source": "tests/test_ocore_native_import_backend.py scalar_edge_fixtures()"}


def family11_static_manifest():
    out = []
    for entry in family11_static_entries():
        item = {"isa": entry["isa"], "name": entry["name"], "source": entry["source"],
                "sha256": sha256(entry["module_bytes"]),
                "function_count": len(entry["module"]["functions"]),
                "value_vectors": len(entry["vectors"]), "trap_vectors": 0}
        if "golden" in entry:
            item["golden"] = entry["golden"].strip()
            item["harness_sha256"] = entry["harness_sha256"]
        out.append(item)
    fixtures, flags = leaf_fixture_sources()
    for name in sorted(fixtures):
        entry, body = fixtures[name]
        out.append({"isa": None, "name": "leaf-" + name, "entry": entry,
                    "source": "tests/test_ocore_native_hgraph_cli.py fixtures",
                    "c_source_sha256": sha256(body.encode()), "clang_flags": flags})
    return out


# ----------------------------------------------------------------------------
# trap markers (declared, not measured)


def _marker(instruction, signal):
    return {"instruction": instruction, "signal": signal,
            "signal_number": {"SIGILL": 4, "SIGTRAP": 5, "SIGFPE": 8}[signal]}


# The trap instruction each leg emits for each trap class, and the Linux
# signal the harness must observe for it (generic Linux numbering on all
# three ISAs, native or under user-mode emulation). Declared before any
# execution from a static reading of "ocorec --emit asm" for both routes at
# the pinned commit; the census re-reads the assembly (it never runs it).
# Calibration confirms the signals; no signal has been observed yet.
TRAP_MARKERS = {
    "status": "declared-unmeasured",
    "comparison": (
        "D1: legs are compared with each other by trap class only. Within each "
        "leg, a trap vector passes only when the process ends with the signal "
        "declared here for its ISA, leg and class; any other signal, or an exit, "
        "fails that leg. The marker distinguishes a deliberate trap from a "
        "hardware fault: on x86-64 a division by zero that reaches the divide "
        "instruction ends with SIGFPE, not the declared SIGILL, which is how "
        "mutant MZ is killed there."),
    "isas": {
        "x86_64": {
            "emitter": {"division_by_zero": _marker("ud2", "SIGILL"),
                        "explicit_trap": _marker("ud2", "SIGILL"),
                        "unreachable": _marker("ud2", "SIGILL")},
            "mir": {"division_by_zero": _marker("ud2", "SIGILL"),
                    "explicit_trap": _marker("ud2", "SIGILL"),
                    "unreachable": _marker("ud2", "SIGILL")}},
        "aarch64": {
            "emitter": {"division_by_zero": _marker("brk #1", "SIGTRAP"),
                        "explicit_trap": _marker("brk #1", "SIGTRAP"),
                        "unreachable": _marker("brk #0", "SIGTRAP")},
            "mir": {"division_by_zero": _marker("brk #0", "SIGTRAP"),
                    "explicit_trap": _marker("brk #0", "SIGTRAP"),
                    "unreachable": _marker("brk #0", "SIGTRAP")}},
        "riscv64": {
            "emitter": {"division_by_zero": _marker("unimp", "SIGILL"),
                        "explicit_trap": _marker("unimp", "SIGILL"),
                        "unreachable": _marker("unimp", "SIGILL")},
            "mir": {"division_by_zero": _marker("unimp", "SIGILL"),
                    "explicit_trap": _marker("unimp", "SIGILL"),
                    "unreachable": _marker("unimp", "SIGILL")}},
    },
}
# riscv64-lp64 objects share the RV64 code (only the float-ABI flags differ).
TRAP_MARKERS["isas"]["riscv64-lp64"] = copy.deepcopy(TRAP_MARKERS["isas"]["riscv64"])

# What the harness must compare, declared with the corpus and before any
# execution, so that a harness cannot quietly compare less.
COMPARISON_OBLIGATIONS = {
    "value_width": (
        "D2: every executed leg is compared with the Python reference at the "
        "value width of the result, and trap vectors by trap class."
    ),
    "full_register": (
        "For every family 9 function whose metadata carries return_extension, "
        "the MIR-route leg must also return its result extended to 64 bits by "
        "that rule: the full return register, read through the register "
        "prototype, must equal the extension. This is what observes "
        "abi.return_extension. The emitter-route leg is compared at value "
        "width only; its full-register differences are counted and listed."
    ),
    "step_limit": (
        "A step_limit outcome is not compared between legs: the reference and "
        "the interpreter count steps differently. A corpus vector that ends in "
        "step_limit on any leg is a generator error."
    ),
    "interpreter_arguments": (
        "The interpreter leg is given each argument at its parameter width "
        "(args); it refuses an argument that exceeds the width. The executed "
        "legs and the reference are given the raw register images (raw_args)."
    ),
}

TRAP_INSTRUCTION = re.compile(r"^\s*(ud2|ud1\b.*|int3|brk\s+#\w+|udf\b.*|hlt\b.*|"
                              r"unimp|ebreak|c\.ebreak)\s*(?:[#;/].*)?$")
# (module, function, class) read by the census: every trap instruction in the
# body of that external function must be the declared one for that class.
TRAP_MARKER_PROBES = (("traps", "parked", "explicit_trap"),
                      ("traps", "unreachable_end", "unreachable"),
                      ("divrem-w7", None, "division_by_zero"),
                      ("divrem-w64", None, "division_by_zero"))


def trap_instructions(asm_text):
    """{function name or None: sorted set of trap instructions} of an
    assembly listing, split at ".type NAME, @function" lines."""
    out, current = {}, None
    for line in asm_text.splitlines():
        typed = re.match(r"^\s*\.type\s+([^,\s]+)\s*,\s*@function", line)
        if typed:
            current = typed.group(1)
            continue
        found = TRAP_INSTRUCTION.match(line)
        if found:
            out.setdefault(current, set()).add(re.sub(r"\s+", " ", found.group(1)))
    return {k: sorted(v) for k, v in out.items()}


# ----------------------------------------------------------------------------
# manifest and check


FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
REFERENCE_LINE = "OCORE-NATIVE-MIR"
OUTCOME_TAGS = {"value": 0, "trap": 1}
TRAP_CODES = {"division_by_zero": 1, "explicit_trap": 2, "unreachable": 3}


class ReferenceError_(Exception):
    """The reference refused a module or produced an outcome the digest does
    not admit (void, step_limit). A finding to report, never a value."""


def load_reference():
    """Import scripts/ocore_native_mir_reference.py by path (no sys.path edit)."""
    import importlib.util
    name = "ocore_native_mir_reference"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REFERENCE_SCRIPT)
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[name] = loaded
    spec.loader.exec_module(loaded)
    return loaded


def fnv_fold(digest, word):
    return ((digest ^ (word & MASK64)) * FNV_PRIME) & MASK64


def outcome_words(outcome):
    """The two digest words of one reference outcome (see the docstring)."""
    kind = outcome.get("outcome")
    if kind == "value":
        return OUTCOME_TAGS["value"], int(outcome["bits"])
    if kind == "trap" and outcome.get("cause") in TRAP_CODES:
        return OUTCOME_TAGS["trap"], TRAP_CODES[outcome["cause"]]
    raise ReferenceError_("outcome not admitted in the digest: %r" % (outcome,))


def digest_line(digest, cases, traps):
    return "%s digest=%016x cases=%d traps=%d" % (REFERENCE_LINE, digest, cases, traps)


def reference_outcomes(entry, reference=None):
    """The Python reference's outcomes for an entry's vectors, in order."""
    reference = reference or load_reference()
    try:
        return reference.evaluate_vectors(entry["module"], interpreter_vectors(entry))["results"]
    except reference.Unsupported as error:
        raise ReferenceError_("%s/%s/%s: reference refused the module (Unsupported): %s" % (
            entry["isa"], entry["family"], entry["name"], error.reason))
    except reference.ReferenceInputError as error:
        raise ReferenceError_("%s/%s/%s: reference input error: %s" % (
            entry["isa"], entry["family"], entry["name"], error))


class ReferenceFold:
    """Folds reference outcomes in manifest order (see "Reference digest")."""

    def __init__(self):
        self.digest, self.cases, self.traps = FNV_OFFSET, 0, 0
        self.per_isa = {}
        self.modules = []
        self.mismatches = []

    def add_entry(self, entry, outcomes):
        if len(outcomes) != len(entry["vectors"]):
            raise ReferenceError_("%s/%s/%s: %d outcomes for %d vectors" % (
                entry["isa"], entry["family"], entry["name"], len(outcomes),
                len(entry["vectors"])))
        isa = self.per_isa.setdefault(entry["isa"], [FNV_OFFSET, 0, 0])
        local, local_traps = FNV_OFFSET, 0
        for index, (vector, outcome) in enumerate(zip(entry["vectors"], outcomes)):
            try:
                words = outcome_words(outcome)
            except ReferenceError_ as error:
                raise ReferenceError_("%s/%s/%s vector %d (%s %s): %s" % (
                    entry["isa"], entry["family"], entry["name"], index,
                    vector["function"], vector["args"], error))
            trap = outcome["outcome"] == "trap"
            for word in words:
                self.digest = fnv_fold(self.digest, word)
                isa[0] = fnv_fold(isa[0], word)
                local = fnv_fold(local, word)
            self.cases += 1
            isa[1] += 1
            self.traps += trap
            isa[2] += trap
            local_traps += trap
            if outcome["outcome"] != vector["kind"] or (
                    trap and outcome.get("cause") != vector.get("trap")):
                self.mismatches.append({
                    "isa": entry["isa"], "family": entry["family"], "module": entry["name"],
                    "index": index, "function": vector["function"], "args": vector["args"],
                    "declared": {"kind": vector["kind"], "trap": vector.get("trap")},
                    "reference": outcome})
        self.modules.append({"isa": entry["isa"], "family": entry["family"],
                             "name": entry["name"],
                             "module_sha256": sha256(entry["module_bytes"]),
                             "cases": len(outcomes), "traps": local_traps,
                             "digest": "%016x" % local})

    def document(self):
        return {
            "source": "Python reference only (scripts/ocore_native_mir_reference.py, "
                      "evaluate_vectors on each module's clean args); no other leg",
            "reference_script": "scripts/ocore_native_mir_reference.py",
            "reference_sha256": sha256(REFERENCE_SCRIPT.read_bytes()),
            "line": digest_line(self.digest, self.cases, self.traps),
            "digest": "%016x" % self.digest, "cases": self.cases, "traps": self.traps,
            "encoding": {
                "hash": "FNV-1a over 64-bit words, offset 0xcbf29ce484222325, "
                        "prime 0x100000001b3",
                "order": "iter_corpus(ALL_ISAS, SEMANTIC_FAMILIES) order, then vector "
                         "order within each module",
                "per_vector": "two words: outcome tag, then payload (value bits, or "
                              "the trap cause code)",
                "outcome_tags": OUTCOME_TAGS, "trap_codes": TRAP_CODES},
            "per_isa": {isa: {"line": digest_line(*state), "digest": "%016x" % state[0],
                              "cases": state[1], "traps": state[2]}
                        for isa, state in self.per_isa.items()},
            "modules": self.modules,
            "declared_kind_mismatches": self.mismatches,
        }


def reference_document(entries=None):
    """The manifest's ``reference`` field, from the Python reference alone."""
    reference = load_reference()
    fold = ReferenceFold()
    for entry in entries if entries is not None else iter_corpus(ALL_ISAS,
                                                                  SEMANTIC_FAMILIES):
        fold.add_entry(entry, reference_outcomes(entry, reference))
    return fold.document()


def manifest_document(with_reference=True):
    """The manifest. ``with_reference=False`` (tests only) leaves out the
    reference pass and sets ``reference`` to None; the committed manifest
    and ``check`` always include it."""
    families = {}
    totals = {"modules": 0, "functions": 0, "value_vectors": 0, "trap_vectors": 0}
    reference = load_reference()
    fold = ReferenceFold()
    for entry in iter_corpus(ALL_ISAS, GENERATED_FAMILIES):
        if with_reference and entry["family"] in SEMANTIC_FAMILIES:
            fold.add_entry(entry, reference_outcomes(entry, reference))
        files = entry_files(entry)
        stem = "%s/%s/%s" % (entry["isa"], entry["family"], entry["name"])
        value_count = sum(1 for v in entry["vectors"] if v["kind"] == "value")
        trap_count = sum(1 for v in entry["vectors"] if v["kind"] == "trap")
        record = {"name": entry["name"], "sha256": sha256(entry["module_bytes"]),
                  "function_count": len(entry["module"]["functions"]),
                  "value_vectors": value_count, "trap_vectors": trap_count}
        if entry["family"] == "12-refused":
            record["expected"] = entry["expected"]
            record["target"] = entry["target"]
        else:
            record["vectors_sha256"] = sha256(files[stem + ".vectors.json"])
            record["interpreter_vectors_sha256"] = sha256(files[stem + ".interpreter.json"])
            record["junk_vectors"] = sum(1 for v in entry["vectors"] if v["junk"])
        per_isa = families.setdefault(entry["family"], {}).setdefault(
            entry["isa"], {"modules": [], "totals": dict.fromkeys(totals, 0)})
        per_isa["modules"].append(record)
        for key, amount in (("modules", 1), ("functions", record["function_count"]),
                            ("value_vectors", value_count), ("trap_vectors", trap_count)):
            per_isa["totals"][key] += amount
            totals[key] += amount
    unreached = dict(UNREACHED)
    for (isa, code), reason in UNREACHED_PER_ISA.items():
        unreached["%s on %s" % (code, isa)] = reason
    fixture = C_FIXTURE.read_bytes()
    return {
        "format": MANIFEST_FORMAT,
        "generator": "scripts/ocore_native_mir_corpus.py",
        "frontend": FRONTEND,
        "widths": list(WIDTHS), "boundary_widths": list(BOUNDARY_WIDTHS),
        "junk": "0x%016X" % JUNK, "max_steps": MAX_STEPS,
        "isas": {isa: dict(config) for isa, config in ISAS.items()},
        "families": families,
        "totals": totals,
        "family10": {"c_fixture": "tests/fixtures/ocore_native_mir_scalar.c",
                     "c_fixture_sha256": sha256(fixture),
                     "capture": "clang -O1 -S -emit-llvm --target=<triple>; ocorec "
                                "--input-kind llvm-ir --emit mir (captured modules are "
                                "not committed; the census records them)"},
        "family11": family11_static_manifest(),
        "family12_unreached": unreached,
        "family12_pair_property": PAIR_PROPERTY,
        "trap_markers": TRAP_MARKERS,
        "comparison_obligations": COMPARISON_OBLIGATIONS,
        "reference": fold.document() if with_reference else None,
    }


def write_manifest():
    # The reference field is always recomputed from the Python reference; no
    # earlier value is carried over and no result is read from a file.
    document = manifest_document()
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n")
    return document


def check_manifest():
    if not MANIFEST.is_file():
        print("manifest missing: " + str(MANIFEST.relative_to(ROOT)))
        return 1
    committed = json.loads(MANIFEST.read_text())
    # Recomputes the reference digest with the Python reference too.
    current = manifest_document()
    # A second, independent generation: every file "generate" would write
    # must hash to what the manifest records. The bytes are hashed in memory
    # (generate writes exactly entry_files), so check needs no temporary
    # directory.
    records = {}
    for family, per_family in current["families"].items():
        for isa, per_isa in per_family.items():
            for record in per_isa["modules"]:
                records["%s/%s/%s" % (isa, family, record["name"])] = record
    mismatches, seen = [], set()
    for entry in iter_corpus(ALL_ISAS, GENERATED_FAMILIES):
        stem = "%s/%s/%s" % (entry["isa"], entry["family"], entry["name"])
        seen.add(stem)
        record = records.get(stem)
        if record is None:
            mismatches.append(stem)
            continue
        files = entry_files(entry)
        for suffix, key in ((".native.json", "sha256"), (".vectors.json", "vectors_sha256"),
                            (".interpreter.json", "interpreter_vectors_sha256")):
            data = files.get(stem + suffix)
            if (data is None) != (key not in record) or (
                    data is not None and sha256(data) != record[key]):
                mismatches.append(stem + suffix)
    mismatches.extend(sorted(set(records) - seen))
    if mismatches:
        print("generated files differ from their recorded digests: %d (first %s)" % (
            len(mismatches), mismatches[0]))
        return 1
    if committed != current:
        differing = sorted(key for key in set(committed) | set(current)
                           if committed.get(key) != current.get(key))
        print("manifest differs in: " + ", ".join(differing))
        old, new = committed.get("reference") or {}, current["reference"]
        if old != new:
            for key in ("line", "reference_sha256"):
                if old.get(key) != new.get(key):
                    print("reference %s: committed %s, recomputed %s" % (
                        key, old.get(key), new.get(key)))
            modules = {(m["isa"], m["family"], m["name"]): m for m in old.get("modules") or []}
            for record in new["modules"]:
                key = (record["isa"], record["family"], record["name"])
                if modules.get(key) != record:
                    print("reference module differs: %s/%s/%s" % key)
        return 1
    print("manifest equal: %d modules, %d value vectors, %d trap vectors" % (
        current["totals"]["modules"], current["totals"]["value_vectors"],
        current["totals"]["trap_vectors"]))
    print("reference equal: " + current["reference"]["line"])
    return 0


# ----------------------------------------------------------------------------
# census


def run(argv, timeout=600, cwd=None):
    started = time.monotonic()
    result = subprocess.run([str(a) for a in argv], capture_output=True, timeout=timeout,
                            cwd=None if cwd is None else str(cwd))
    return (result.returncode, result.stdout.decode(errors="replace"),
            result.stderr.decode(errors="replace"), time.monotonic() - started)


def tail(text, lines=6):
    return "\n".join(text.strip().splitlines()[-lines:])


def route_compile(ocorec, module_path, target, work, route):
    out = work / ("%s.%s.o" % (module_path.stem, route))
    receipt = work / ("%s.%s.receipt.json" % (module_path.stem, route))
    code, stdout, stderr, _ = run([ocorec, module_path, "--input-kind", "native-ir",
                                   "--target", target, "--native-route", route,
                                   "--native-route-receipt", receipt, "-o", out])
    document = None
    if receipt.is_file():
        try:
            document = json.loads(receipt.read_text())
        except ValueError:
            document = None
    result = {"exit": code, "artifact": out.is_file(),
              "admitted": None if document is None else document.get("admitted"),
              "refusals": [] if document is None else [r["code"] for r in document["refusals"]]}
    if code != 0:
        result["stderr"] = tail(stderr)
    if document is not None and route == "mir" and document.get("admitted"):
        guards = set()
        for site in document.get("sites") or []:
            for guard in site.get("guards") or []:
                guards.add(guard["kind"])
        result["rules_used"] = document.get("rules_used") or []
        result["guard_kinds"] = sorted(guards)
        result["guarded_divisions"] = document.get("guarded_divisions")
    for path in (out, receipt):
        if path.exists():
            path.unlink()
    return result


def census_module(ocorec, interpreter, entry, work):
    """The four validations for a family 1-9 entry (or a family 10/11 entry)."""
    work.mkdir(parents=True, exist_ok=True)
    module_path = work / "module.json"
    module_path.write_bytes(entry["module_bytes"])
    record = {"family": entry["family"], "name": entry["name"], "isa": entry["isa"],
              "module_sha256": sha256(entry["module_bytes"]),
              "functions": len(entry["module"]["functions"]),
              "value_vectors": sum(1 for v in entry["vectors"] if v["kind"] == "value"),
              "trap_vectors": sum(1 for v in entry["vectors"] if v["kind"] == "trap"),
              "emitter_expected": entry["expected"].get("emitter", "required")}
    code, stdout, stderr, _ = run([ocorec, module_path, "--input-kind", "native-ir",
                                   "--verify-native"])
    record["verify"] = {"exit": code, "ok": code == 0 and stdout.startswith(
        "ok " + record["module_sha256"])}
    if code:
        record["verify"]["stderr"] = tail(stderr)
    if entry["vectors"] and all(v["args"] is not None for v in entry["vectors"]):
        vectors_path = work / "interpreter-vectors.json"
        results_path = work / "interpreter-results.json"
        vectors_path.write_bytes(canonical(interpreter_vectors(entry)))
        code, stdout, stderr, seconds = run([interpreter, module_path, vectors_path,
                                             results_path])
        # Only the exit status is recorded; the result values are compared by
        # another step against the Python reference.
        record["interpreter"] = {"exit": code, "seconds": round(seconds, 3)}
        if code:
            record["interpreter"]["stderr"] = tail(stderr)
        if results_path.exists():
            # D6: a step_limit outcome is a generator error. Only that outcome
            # class is read; no value is recorded or compared here.
            outcomes = json.loads(results_path.read_text()).get("results") or []
            record["interpreter"]["step_limit"] = sum(
                1 for item in outcomes if item.get("outcome") == "step_limit")
            record["interpreter"]["result_count_matches"] = len(outcomes) == len(
                entry["vectors"])
            results_path.unlink()
    else:
        record["interpreter"] = None
    record["route_mir"] = route_compile(ocorec, module_path, entry["target"], work, "mir")
    record["route_emitter"] = route_compile(ocorec, module_path, entry["target"], work,
                                            "emitter")
    shutil.rmtree(work, ignore_errors=True)
    return record


def census_refused(ocorec, interpreter, entry, work):
    work.mkdir(parents=True, exist_ok=True)
    module_path = work / "module.json"
    module_path.write_bytes(entry["module_bytes"])
    target = entry["target_override"] or entry["target"]
    code, stdout, stderr, _ = run([ocorec, module_path, "--input-kind", "native-ir",
                                   "--verify-native"])
    verified = code == 0
    empty = work / "empty-vectors.json"
    empty.write_bytes(canonical({"format": INTERPRETER_FORMAT, "max_steps": MAX_STEPS,
                                 "vectors": []}))
    icode, _, istderr, _ = run([interpreter, module_path, empty, work / "empty-results.json"])
    mir = route_compile(ocorec, module_path, target, work, "mir")
    emitter = route_compile(ocorec, module_path, target, work, "emitter")
    expected = entry["expected"]
    got = sorted(mir["refusals"])
    ok = (verified == expected["verified"] and mir["exit"] == 1 and mir["admitted"] is False and not mir["artifact"]
          and got == expected["codes"] and expected["code"] in got)
    shutil.rmtree(work, ignore_errors=True)
    return {"family": entry["family"], "name": entry["name"], "isa": entry["isa"],
            "target": target, "module_sha256": sha256(entry["module_bytes"]),
            "verified": verified, "verify_stderr": None if verified else tail(stderr),
            "interpreter_preflight_exit": icode,
            "interpreter_preflight": None if icode == 0 else tail(istderr, 2),
            "expected_code": expected["code"], "expected_codes": expected["codes"],
            "route_mir": mir, "route_emitter_exit": emitter["exit"],
            "route_emitter_refusals": emitter["refusals"], "ok": ok}


def module_passes(record):
    interpreter = record["interpreter"]
    return (record["verify"]["ok"]
            and (interpreter is None
                 or (interpreter["exit"] == 0 and interpreter.get("step_limit") == 0
                     and interpreter.get("result_count_matches") is True))
            and record["route_mir"]["exit"] == 0 and record["route_mir"]["admitted"] is True
            and record["route_mir"]["artifact"] is True
            and (record["route_emitter"]["exit"] == 0
                 or record.get("emitter_expected") == "not-required"))


def measure_prototypes(clang, meta, isa, work):
    """Compile a caller of every family 9 C prototype with clang for `isa` and
    compare the declared extension attributes with the module signature."""
    work.mkdir(parents=True, exist_ok=True)
    lines = ["typedef unsigned long long u64;"]
    calls = []
    for name, item in sorted(meta.items()):
        lines.append(item["c_prototype"] + ";")
        types = re.match(r".*\((.*)\)$", item["c_prototype"]).group(1).split(", ")
        calls.append("    s += (u64)%s(%s);" % (name, ", ".join("(%s)x" % t for t in types)))
    lines += ["u64 use_all(u64 x) {", "    u64 s = 0;"] + calls + ["    return s;", "}"]
    source = work / "prototypes.c"
    source.write_text("\n".join(lines) + "\n")
    code, stdout, stderr, _ = run([clang, "-O1", "-S", "-emit-llvm",
                                   "--target=" + ISAS[isa]["triple"], source, "-o", "-"])
    if code:
        return {"exit": code, "stderr": tail(stderr)}
    measured = {}
    for line in stdout.splitlines():
        found = re.match(r"declare (.*?)@(\w+)\((.*)\)", line)
        if not found or found.group(2) not in meta:
            continue
        result, name, params = found.groups()
        pick = lambda text: next((a for a in ("signext", "zeroext") if a in text.split()), None)
        measured[name] = [pick(p) for p in params.split(",")] + [pick(result)]
    mismatches = []
    for name, item in sorted(meta.items()):
        declared = [p["attribute"] for p in item["params"]] + [item["result"]["attribute"]]
        exact = measured.get(name) == declared
        if exact != item["c_prototype_exact"]:
            mismatches.append(name)
    return {"exit": 0, "measured_exact": sorted(n for n, item in meta.items()
                                                if measured.get(n) == (
                                                    [p["attribute"] for p in item["params"]]
                                                    + [item["result"]["attribute"]])),
            "declared_exact": sorted(n for n, item in meta.items()
                                     if item["c_prototype_exact"]),
            "mismatches": mismatches}


def clang_identity(clang):
    path = shutil.which(str(clang)) or str(clang)
    code, stdout, _, _ = run([path, "--version"])
    version = stdout.splitlines()[0] if code == 0 and stdout else None
    digest = sha256(Path(path).read_bytes()) if Path(path).is_file() else None
    return {"version": version, "sha256": digest}


FAMILY10_VECTORS = {
    "scalar_is_odd": [[0], [1], [2], [0xFFFFFFFF]],
    "scalar_in_range": [[5, 1, 10], [0, 1, 10], [11, 1, 10], [-5, -10, -1], [10, 10, 10]],
    "scalar_clamp_add": [[1, 2], [100, 100], [-100, -100], [-128, 127], [60, 41], [-60, -41]],
    "scalar_half_signed": [[0], [1], [-1], [127], [-128], [-3]],
    "scalar_classify": [[-7], [0], [3], [100], [1000], [65536], [5], [-1], [0x7FFFFFFF]],
    "scalar_collatz_steps": [[0], [1], [2], [7], [27], [97]],
    "scalar_fib": [[0], [1], [2], [10], [50], [93]],
    "scalar_gcd": [[0, 0], [12, 18], [17, 5], [0, 9], [9, 0], [0xFFFFFFFF, 3]],
    "scalar_div_mod": [[7, 2], [-7, 2], [7, -2], [-7, -2], [1 << 40, 12345],
                       [-(1 << 40), 3]],
    "scalar_bits": [[0], [1], [0xFF], [(1 << 64) - 1], [0x8000000000000001]],
    "scalar_leading": [[0], [1], [0x80000000], [0x00010000], [0xFFFFFFFF]],
    "scalar_max3": [[1, 2, 3], [3, 2, 1], [-1, -2, -3], [-(1 << 31), 0, (1 << 31) - 1]],
    "scalar_umin": [[1, 2], [0xFFFFFFFF, 0], [7, 7]],
    "scalar_state_machine": [[0, 0], [0x55, 8], [0xAA, 13], [-1, 20], [12345, 31]],
    "scalar_mix16": [[0, 0], [0xFFFF, 0xFFFF], [0x1234, 0x8000], [2114, 7]],
    "scalar_driver": [[0, 0], [1, 2], [0x1234, 0x5678], [-1, -1], [31, 255]],
}


def family10_entry(module_document, module_bytes, triple_isa):
    """Vectors for a captured family 10 module, from its imported signatures."""
    meta, vectors = {}, []
    for function in module_document["functions"]:
        if function.get("entry") is None or function["linkage"] != "external":
            continue
        name = function["name"]
        sig = function["signature"]
        widths = [module_document["types"][t]["bits"] for t in sig["params"]]
        attributes = sig.get("param_attributes") or [[] for _ in widths]
        params = [{"width": w, "attribute": (a[0] if a else None), "value_width": w}
                  for w, a in zip(widths, attributes)]
        rty = module_document["types"][sig["result"]]
        result = None if rty["kind"] == "void" else {
            "width": rty["bits"],
            "attribute": sig["result_attributes"][0] if sig.get("result_attributes") else None}
        meta[name] = {"params": params, "result": result,
                      "register_prototype": "%s %s(%s)" % (
                          "void" if result is None else "u64", name,
                          ", ".join("u64" for _ in params) or "void")}
        for args in FAMILY10_VECTORS.get(name, []):
            vectors.extend(vectors_for(meta[name], name, [a & MASK64 for a in args]))
    return {"family": "10-importer", "name": "scalar-c", "isa": triple_isa,
            "target": ISAS[triple_isa]["target"], "module": module_document,
            "module_bytes": module_bytes, "functions": meta, "vectors": vectors,
            "expected": {"route": "admitted"}, "target_override": None}


def tool_path(tool):
    """An absolute spelling of a tool (looked up on PATH if bare), for runs
    whose working directory changes. The final name is kept (no symlink
    resolution), since clang reads its own name."""
    found = shutil.which(str(tool))
    return os.path.abspath(found) if found else str(tool)


def capture_c(clang, ocorec, source_text, triple, work, flags):
    """clang -> .ll -> ocorec llvm-ir import. Returns (record, module bytes or None)."""
    work.mkdir(parents=True, exist_ok=True)
    source = work / "input.c"
    source.write_text(source_text)
    llvm = work / "input.ll"
    native = work / "input.native.json"
    record = {"triple": triple, "c_sha256": sha256(source_text.encode())}
    # Relative names in the work directory: clang records the source path in
    # the .ll (ModuleID, source_filename), so an absolute temporary path would
    # make the captured digests differ from run to run.
    code, _, stderr, _ = run([tool_path(clang)] + list(flags) + ["--target=" + triple, source.name, "-o",
                                                      llvm.name], cwd=work)
    record["clang_exit"] = code
    if code:
        record["clang_stderr"] = tail(stderr)
        return record, None
    record["ll_sha256"] = sha256(llvm.read_bytes())
    record["ll_globals"] = sum(1 for line in llvm.read_text().splitlines()
                               if line.startswith("@"))
    # The imported module's "name" is the .ll path as given; keep it relative.
    code, _, stderr, _ = run([tool_path(ocorec), llvm.name, "--input-kind", "llvm-ir",
                              "--emit", "mir", "-o", native.name], cwd=work)
    record["import_exit"] = code
    if code:
        record["import_stderr"] = tail(stderr)
        return record, None
    data = native.read_bytes()
    record["module_sha256"] = sha256(data)
    return record, data


def census_trap_markers(ocorec, semantic, work):
    """Compile each TRAP_MARKER_PROBES module to assembly through both routes
    (never assembled or run) and compare its trap instructions with
    TRAP_MARKERS. Returns (records, failures)."""
    records, failures = [], []
    by_key = {(e["isa"], e["name"]): e for e in semantic}
    for isa in PRIMARY_ISAS:
        for module_name, function, trap_class in TRAP_MARKER_PROBES:
            entry = by_key[(isa, module_name)]
            folder = work / ("traps-%s-%s" % (isa, module_name))
            folder.mkdir(parents=True, exist_ok=True)
            module_path = folder / "module.json"
            module_path.write_bytes(entry["module_bytes"])
            for route in ("emitter", "mir"):
                declared = TRAP_MARKERS["isas"][isa][route][trap_class]["instruction"]
                asm = folder / ("%s.s" % route)
                code, _, stderr, _ = run([ocorec, module_path, "--input-kind", "native-ir",
                                          "--target", entry["target"], "--native-route",
                                          route, "--emit", "asm", "-o", asm])
                found = trap_instructions(asm.read_text()) if code == 0 else {}
                if function is None:
                    seen = sorted({i for items in found.values() for i in items})
                else:
                    seen = found.get(function, [])
                ok = code == 0 and seen == [declared]
                record = {"isa": isa, "module": module_name, "function": function,
                          "class": trap_class, "route": route, "exit": code,
                          "declared": declared, "found": seen, "ok": ok}
                if code:
                    record["stderr"] = tail(stderr)
                records.append(record)
                if not ok:
                    failures.append("trap marker %s %s %s on %s: found %s" % (
                        route, module_name, trap_class, isa, seen))
            shutil.rmtree(folder, ignore_errors=True)
    return records, failures


def census(args):
    started = time.monotonic()
    ocorec = str(Path(args.ocorec).resolve())
    interpreter = str(Path(args.interpreter).resolve())
    report = {"format": CENSUS_FORMAT, "ocorec_sha256": sha256(Path(ocorec).read_bytes()),
              "interpreter_sha256": sha256(Path(interpreter).read_bytes())}
    failures = []
    with tempfile.TemporaryDirectory(prefix="ocore-mir-census-") as temporary:
        work = Path(temporary)
        t0 = time.monotonic()
        entries = list(iter_corpus(ALL_ISAS, GENERATED_FAMILIES))
        report["generation_seconds"] = round(time.monotonic() - t0, 2)
        semantic = [e for e in entries if e["family"] != "12-refused"]
        refused = [e for e in entries if e["family"] == "12-refused"]
        t0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            records = list(pool.map(
                lambda pair: census_module(ocorec, interpreter, pair[1],
                                           work / ("m%05d" % pair[0])),
                enumerate(semantic)))
            refused_records = list(pool.map(
                lambda pair: census_refused(ocorec, interpreter, pair[1],
                                            work / ("r%05d" % pair[0])),
                enumerate(refused)))
        report["families_1_9_seconds"] = round(time.monotonic() - t0, 2)
        coverage = {}
        for record in records:
            record["pass"] = module_passes(record)
            if not record["pass"]:
                failures.append("family %s %s on %s" % (record["family"], record["name"],
                                                        record["isa"]))
            per = coverage.setdefault(record["isa"], {"rules": set(), "guards": set()})
            per["rules"] |= set(record["route_mir"].get("rules_used") or [])
            per["guards"] |= set(record["route_mir"].get("guard_kinds") or [])
        report["families_1_9"] = records
        prototypes = {}
        for entry in semantic:
            if entry["family"] == "9-boundary":
                result = measure_prototypes(args.clang, entry["functions"], entry["isa"],
                                            work / ("proto-" + entry["isa"]))
                prototypes[entry["isa"]] = result
                if result["exit"] or result["mismatches"]:
                    failures.append("family 9 C prototype exactness differs on "
                                    + entry["isa"])
        report["family9_prototypes"] = prototypes
        marker_records, marker_failures = census_trap_markers(ocorec, semantic, work)
        report["trap_markers"] = marker_records
        failures.extend(marker_failures)
        report["coverage"] = {isa: {"rules_used": sorted(v["rules"]),
                                    "guard_kinds": sorted(v["guards"])}
                              for isa, v in sorted(coverage.items())}
        for record in refused_records:
            if not record["ok"]:
                failures.append("family 12 %s on %s" % (record["name"], record["isa"]))
        report["family12"] = refused_records
        fired = {}
        for record in refused_records:
            for code in record["route_mir"]["refusals"]:
                fired.setdefault(code, set()).add(record["isa"])
        report["family12_codes_fired"] = {c: sorted(i) for c, i in sorted(fired.items())}
        report["family12_unreached"] = dict(UNREACHED)
        report["family12_unreached_per_isa"] = {"%s on %s" % (c, i): r for (i, c), r
                                                in UNREACHED_PER_ISA.items()}

        # Family 10: capture the C fixture per triple.
        t0 = time.monotonic()
        clang = args.clang
        report["clang"] = clang_identity(clang)
        family10 = []
        fixture = C_FIXTURE.read_text()
        for isa in PRIMARY_ISAS:
            triple = ISAS[isa]["triple"]
            capture, data = capture_c(clang, ocorec, fixture, triple, work / ("c10-" + isa),
                                      ["-O1", "-S", "-emit-llvm"])
            item = {"isa": isa, "capture": capture}
            if data is not None:
                document = json.loads(data)
                entry = family10_entry(document, data, isa)
                record = census_module(ocorec, interpreter, entry, work / ("c10m-" + isa))
                item["census"] = record
                refusals = record["route_mir"]["refusals"]
                defined = [f["name"] for f in document["functions"] if f.get("entry") is not None]
                item["functions"] = defined
                item["module_admitted"] = record["route_mir"]["admitted"] is True
                item["admitted_functions"] = len(defined) if item["module_admitted"] else 0
                item["refusals"] = refusals
                item["pass"] = module_passes(record)
            else:
                item["module_admitted"] = False
                item["admitted_functions"] = 0
                item["pass"] = False
            if item["admitted_functions"] == 0:
                failures.append("family 10 admitted zero functions on " + isa)
            elif not item["pass"]:
                failures.append("family 10 validation failed on " + isa)
            family10.append(item)
        report["family10"] = family10
        report["family10_seconds"] = round(time.monotonic() - t0, 2)

        # Family 11: in-tree corpora.
        t0 = time.monotonic()
        family11 = []
        for index, entry in enumerate(family11_static_entries()):
            record = census_module(ocorec, interpreter, entry, work / ("c11-%d" % index))
            record["source"] = entry["source"]
            family11.append(record)
        fixtures, flags = leaf_fixture_sources()
        for name in sorted(fixtures):
            entry_name, body = fixtures[name]
            for isa in PRIMARY_ISAS:
                capture, data = capture_c(clang, ocorec, body, ISAS[isa]["triple"],
                                          work / ("leaf-%s-%s" % (name, isa)), flags)
                item = {"family": "11-in-tree", "name": "leaf-" + name, "isa": isa,
                        "entry": entry_name, "capture": capture,
                        "source": "tests/test_ocore_native_hgraph_cli.py fixtures"}
                if data is not None:
                    module_path = work / ("leaf-%s-%s" % (name, isa)) / "input.native.json"
                    item["route_mir"] = route_compile(ocorec, module_path,
                                                      ISAS[isa]["target"],
                                                      module_path.parent, "mir")
                    item["route_emitter"] = route_compile(ocorec, module_path,
                                                          ISAS[isa]["target"],
                                                          module_path.parent, "emitter")
                    expected = LEAF_EXPECTED.get(name, ("admitted", []))
                    item["expected"] = {"route": expected[0], "codes": expected[1]}
                    mir = item["route_mir"]
                    item["matches_expected"] = (
                        (mir["exit"] == 0 and mir["admitted"] is True)
                        if expected[0] == "admitted" else
                        (mir["exit"] == 1 and sorted(set(mir["refusals"])) == expected[1]))
                family11.append(item)
        report["family11"] = family11
        report["family11_seconds"] = round(time.monotonic() - t0, 2)
    totals = {}
    for record in records:
        key = "%s/%s" % (record["family"], record["isa"])
        per = totals.setdefault(key, {"modules": 0, "functions": 0, "value_vectors": 0,
                                      "trap_vectors": 0, "passed": 0})
        per["modules"] += 1
        per["functions"] += record["functions"]
        per["value_vectors"] += record["value_vectors"]
        per["trap_vectors"] += record["trap_vectors"]
        per["passed"] += int(record["pass"])
    report["totals"] = totals
    report["failures"] = failures
    report["seconds"] = round(time.monotonic() - started, 2)
    Path(args.report).write_text(json.dumps(report, indent=1, sort_keys=True) + "\n")
    summary = {"modules_1_9": len(records), "passed_1_9": sum(r["pass"] for r in records),
               "family12": len(refused_records),
               "family12_ok": sum(r["ok"] for r in refused_records),
               "family10_admitted": {i["isa"]: i["admitted_functions"] for i in family10},
               "trap_markers_ok": "%d/%d" % (sum(r["ok"] for r in marker_records),
                                             len(marker_records)),
               "failures": len(failures), "seconds": report["seconds"]}
    print(json.dumps(summary, sort_keys=True))
    for failure in failures[:50]:
        print("FAIL " + failure)
    return 0 if not failures else 1


# ----------------------------------------------------------------------------
# command line


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate", help="write modules and vector files")
    gen.add_argument("out_dir")
    gen.add_argument("--isa", action="append", choices=ALL_ISAS)
    gen.add_argument("--family", action="append", choices=GENERATED_FAMILIES)
    commands.add_parser("manifest", help="write the committed manifest")
    commands.add_parser("check", help="regenerate and compare with the manifest")
    cen = commands.add_parser("census", help="validate every module with the tools")
    cen.add_argument("--ocorec", required=True)
    cen.add_argument("--interpreter", required=True)
    cen.add_argument("--report", required=True)
    cen.add_argument("--clang", default="clang")
    cen.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args(argv)
    if args.command == "generate":
        started = time.monotonic()
        count = generate(args.out_dir, args.isa, args.family)
        print("wrote %d files in %.1f s" % (count, time.monotonic() - started))
        return 0
    if args.command == "manifest":
        document = write_manifest()
        print("wrote %s: %d modules, %d value vectors, %d trap vectors" % (
            MANIFEST.relative_to(ROOT), document["totals"]["modules"],
            document["totals"]["value_vectors"], document["totals"]["trap_vectors"]))
        print(document["reference"]["line"])
        mismatches = document["reference"]["declared_kind_mismatches"]
        if mismatches:
            print("reference outcome differs from the declared kind on %d vectors"
                  % len(mismatches))
        return 0
    if args.command == "check":
        return check_manifest()
    return census(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ReferenceError_ as error:
        print("reference digest not computed: %s" % error, file=sys.stderr)
        sys.exit(1)
