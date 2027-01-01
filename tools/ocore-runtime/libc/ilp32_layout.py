"""Inspect the pinned static musl frontend profiles using the importer's LLVM API.

The inputs are trusted local captures. Only the verified module's declared
layout and module flags are checked here. Function attributes, instructions
and any O-core representation still require their own independent checks.
"""
import ctypes as C
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "scripts"))
import ocore_llvm_import as llvm

LAYOUTS = {
    "i686": "e-m:e-p:32:32-p270:32:32-p271:32:32-p272:64:64-i128:128-f64:32:64-f80:32-n8:16:32-S128",
    "armv7": "e-m:e-p:32:32-Fi8-i64:64-v128:64:128-a:0:32-n32-S64",
}
C_MODULES = {"i686": 1343, "armv7": 1402}
MODULE_FLAGS = {"i686": "NumRegisterParameters", "armv7": "min_enum_size"}
# The triples are independent of the capture recipe's target selection.
TRIPLES = {"i686": "i686-unknown-linux-musl", "armv7": "armv7-unknown-linux-musleabihf"}
# LLVM store size, allocation size and ABI alignment, in bytes.
SIZES = {
    "i686": {"ptr": (4, 4, 4), "i64": (8, 8, 4), "double": (8, 8, 4), "i128": (16, 16, 16),
             "v4i32": (16, 16, 16), "x86_fp80": (10, 12, 4)},
    "armv7": {"ptr": (4, 4, 4), "i64": (8, 8, 8), "double": (8, 8, 8), "i128": (16, 16, 8),
              "v4i32": (16, 16, 8)},
}


def flags(a, module, isa, source):
    """LLVM Error=1, Max=7 and Min=8. Preserve the original operand order."""
    expected = {"wchar_size": (1, 4), "PIC Level": (8, 2),
                MODULE_FLAGS[isa]: (1, 0 if isa == "i686" else 4)}
    if source == "crt/crt1.c":
        expected["PIE Level"] = (7, 2)
    name = b"llvm.module.flags"
    nodes = (llvm.P * a.GetNamedMetadataNumOperands(module, name))()
    a.GetNamedMetadataOperands(module, name, nodes)
    checked = []
    for node in nodes:
        if not node or a.GetMDNodeNumOperands(node) != 3:
            raise ValueError("malformed module flag tuple")
        parts = (llvm.P * 3)()
        a.GetMDNodeOperands(node, parts)
        if not all(parts) or not a.IsAMDString(parts[1]):
            raise ValueError("invalid module flag operands")
        key = a.string(a.GetMDString, parts[1], llvm.U)
        # Check widths before extracting integers. LLVM can narrow wider
        # constants to values indistinguishable from this profile's defaults.
        if any(not a.IsAConstantInt(v) or a.GetIntTypeWidth(a.TypeOf(v)) != 32
               for v in (parts[0], parts[2])):
            raise ValueError(f"{key} requires i32 behavior and i32 value")
        behavior, value = (a.ConstIntGetZExtValue(v) for v in (parts[0], parts[2]))
        if expected.pop(key, None) != (behavior, value):
            raise ValueError(f"unexpected or duplicate {key} behavior={behavior} value={value}")
        checked.append({"name": key, "behavior_i32": behavior, "value_i32": value})
    if expected:
        raise ValueError(f"missing module flags: {sorted(expected)}")
    return checked


def check_layout(isa, triple, layout, little, pointer_bytes, sizes):
    # Both exact strings specify p:32:32. The omitted AS0 index width
    # defaults to the pointer width, independently of nonzero spaces.
    if (triple != TRIPLES[isa] or layout != LAYOUTS[isa] or not little
            or pointer_bytes != 4 or sizes != SIZES[isa]):
        raise ValueError(f"{isa} typed LLVM layout differs: {triple}, {layout}, "
                         f"little_endian={little}, pointer_bytes={pointer_bytes}, sizes={sizes}")
    return {"triple": triple, "data_layout": layout, "little_endian": little,
            "pointer_bits": 8 * pointer_bytes, "index_bits": 32,
            "types": {name: dict(store_bytes=s, allocation_bytes=n, abi_alignment=a)
                      for name, (s, n, a) in sizes.items()}}


class Reader:
    def __init__(self, library, sha256):
        self.api = llvm.LLVM(library, sha256)
        # Add only the type constructors needed to query the module layout.
        for name, args in (("DoubleTypeInContext", [llvm.P]), ("X86FP80TypeInContext", [llvm.P]),
                           ("PointerTypeInContext", [llvm.P, llvm.U]), ("VectorType", [llvm.P, llvm.U])):
            fn = getattr(self.api.lib, "LLVM" + name)
            fn.restype, fn.argtypes = llvm.P, args
            setattr(self.api, name, fn)

    def layout(self, context, module, isa):
        a = self.api
        triple, layout = a.GetTarget(module).decode(), a.GetDataLayoutStr(module).decode()
        types = {"ptr": a.PointerTypeInContext(context, 0), "i64": a.IntTypeInContext(context, 64),
                 "i128": a.IntTypeInContext(context, 128), "double": a.DoubleTypeInContext(context),
                 "v4i32": a.VectorType(a.IntTypeInContext(context, 32), 4)}
        if isa == "i686":
            types["x86_fp80"] = a.X86FP80TypeInContext(context)
        dl = a.CreateTargetData(layout.encode())
        try:
            sizes = {name: (a.StoreSizeOfType(dl, ty), a.ABISizeOfType(dl, ty), a.ABIAlignmentOfType(dl, ty))
                     for name, ty in types.items()}
            return check_layout(isa, triple, layout, a.ByteOrder(dl) == 1, a.PointerSize(dl), sizes)
        finally:
            a.DisposeTargetData(dl)

    def record(self, context, module, isa, source):
        return {"layout": self.layout(context, module, isa),
                "flags": flags(self.api, module, isa, source)}

    def parse(self, data, isa, source, serialize):
        a = self.api
        context, module, message = a.ContextCreate(), llvm.P(), llvm.P()
        buffer = a.CreateMemoryBufferWithMemoryRangeCopy(data, len(data), b"ilp32-frontend")
        errors = []

        @C.CFUNCTYPE(None, llvm.P, llvm.P)
        def diagnostics(info, _):
            if a.GetDiagInfoSeverity(info) in (0, 1):
                text = a.GetDiagInfoDescription(info)
                if text:
                    errors.append(C.string_at(text).decode(errors="replace"))
                    a.DisposeMessage(text)
                else:
                    errors.append("LLVM diagnostic")

        a.ContextSetDiagnosticHandler(context, diagnostics, None)
        try:
            if (a.ParseIRInContext2(context, buffer, C.byref(module), C.byref(message))
                    or errors or a.VerifyModule(module, 2, C.byref(message)) or errors):
                detail = C.string_at(message).decode(errors="replace") if message else ""
                raise ValueError("LLVM parse or verification failed: " + detail + " ".join(errors))
            record = self.record(context, module, isa, source)
            if not serialize:
                return record, None
            serialized = a.WriteBitcodeToMemoryBuffer(module)
            if not serialized:
                raise ValueError("LLVM serialization failed")
            try:
                return record, C.string_at(a.GetBufferStart(serialized), a.GetBufferSize(serialized))
            finally:
                a.DisposeMemoryBuffer(serialized)
        finally:
            if message:
                a.DisposeMessage(message)
            if module:
                a.DisposeModule(module)
            a.DisposeMemoryBuffer(buffer)
            a.ContextDispose(context)

    def inspect(self, isa, source, ir):
        data = Path(ir["path"]).read_bytes()
        if len(data) != ir["bytes"] or hashlib.sha256(data).hexdigest() != ir["sha256"]:
            raise ValueError("LLVM input changed after capture")
        record, bitcode = self.parse(data, isa, source, True)
        audit = llvm.audit_bitcode(bitcode)
        if (audit["triple"] != record["layout"]["triple"]
                or audit["data_layout"] != record["layout"]["data_layout"]):
            raise ValueError("serialized target differs from the LLVM API")
        repeated, _ = self.parse(bitcode, isa, source, False)
        if repeated != record:
            raise ValueError("typed layout or module flags changed in the bitcode round trip")
        return dict(record, bitcode_sha256=hashlib.sha256(bitcode).hexdigest())


def check_all(rows, isa, library, digest):
    """Retain every row and each failure, including a missing production IR."""
    reader = Reader(library, digest)
    ids = set()
    total = valid = pie = 0
    layout = None
    for row in rows:
        if row["kind"] == "assembly":
            continue
        total += 1
        try:
            if row["kind"] != "c" or not row.get("ir"):
                raise ValueError("missing C LLVM input")
            if row["id"] in ids:
                raise ValueError("duplicate C unit ID")
            ids.add(row["id"])
            record = reader.inspect(isa, row["source"], row["ir"])
            layout = record.pop("layout")
            row["typed_frontend"] = record
            valid += 1
            pie += int(any(f["name"] == "PIE Level" for f in record["flags"]))
        except (OSError, ValueError, llvm.ImportFailure, llvm.BitcodeFailure) as exc:
            row["typed_frontend"] = {"error": str(exc)}
    return {"layout": layout, "required": C_MODULES[isa], "observed": total,
            "verified_round_trips": valid, "pie_modules": pie,
            "complete": valid == total == C_MODULES[isa] and pie == 1}
