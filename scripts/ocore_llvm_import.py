#!/usr/bin/env python3
"""Parse and verify LLVM IR with a pinned LLVM, then import supported whole units.

This is a deliberately fail-closed scalar importer, not a runtime coverage claim.
The consumer must run the independent NativeModule verifier before emission.
No LLVM object emitter or printed-IR semantic inference is used. ConstantRange
printer candidates require exact original C API constructor identity. The CLI isolates
LLVM's native parser and its handle lifetimes from the compiler process.
"""

from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
import re
import os
from pathlib import Path
import sys
import tempfile

if "audit_bitcode" not in globals():
    try:
        from ocore_llvm_bitcode import BitcodeFailure, audit_bitcode
    except ModuleNotFoundError:
        from scripts.ocore_llvm_bitcode import BitcodeFailure, audit_bitcode


PINNED_VERSION = (22, 1, 6)
PINNED_SHA256 = "ed4f320c4e1ed6de7d2db6fd89faccf764d63186c2f877057ddf31065b1fac09"
PINNED_RUST = "1.97.1"
FORMAT = "ocore-native-module-v1"
P, U, Q, B, S = C.c_void_p, C.c_uint, C.c_uint64, C.c_int, C.c_size_t


class ImportFailure(Exception):
    """A complete input unit could not be imported; no partial output is valid."""

    def __init__(self, message: str, stage: str = "import", symbol: str = ""):
        self.stage, self.symbol = stage, symbol
        super().__init__(message)


FAILURE_SRCLOC_SCHEMA = "ocore.llvm.srcloc-failure-diagnostics/v1"


def ordinary_elf_module_symbol(name):
    # Dot is the assembler location counter; local/$/numeric/quoted names and
    # GOT pseudo-symbols have distinct target/linker semantics, not this profile.
    return (len(name) <= 1024 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is not None
            and name not in {"_GLOBAL_OFFSET_TABLE_", "_GLOBAL_OFFSET_TABLE", "_PROCEDURE_LINKAGE_TABLE_"})


def elf_symbol_version(text):
    # No wildcard exports, remove, triple-@, user-defined version scripts or
    # generic assembler syntax. Preserve the original alias and version bytes.
    match = re.fullmatch(r"\.symver[ \t]+([^,]+),([^@]+)(@@?)(GLIBC_[0-9.]+)", text)
    if (not match or not all(ordinary_elf_module_symbol(name) for name in match.group(1, 2))
            or len(match[4]) > 64 or not re.fullmatch(r"GLIBC_(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){1,2}", match[4])):
        raise ImportFailure("unsupported ELF symbol version directive")
    return dict(kind="symver", symbol=match[1], alias=match[2], version=match[4], default=match[3] == "@@")


def parse_elf_module_symbols(raw):
    if (not raw or len(raw) > 1024 * 1024 or not raw.isascii()
            or any(ord(c) < 32 and c not in "\t\r\n" or ord(c) == 127 for c in raw)):
        raise ImportFailure("ELF module symbols require nonempty bounded ASCII assembly")
    statements, offset = [], 0
    # Only LF separates statements; splitlines would also consume standalone CR.
    lines = raw.split("\n")
    for ordinal, part in enumerate(lines):
        if ordinal == len(lines) - 1 and not part:
            continue
        line = part + ("\n" if ordinal < len(lines) - 1 else "")
        text = line.strip(" \t\r\n")
        if text:
            match = re.fullmatch(r"\.hidden[ \t]+([^ \t]+)", text)
            if match:
                symbol = match[1]
                if not ordinary_elf_module_symbol(symbol):
                    raise ImportFailure("ELF module hidden requires one ordinary symbol")
                operation = {"kind": "hidden", "symbol": symbol}
            elif text.startswith(".symver"):
                operation = elf_symbol_version(text)
            else:
                parts = text.split("=")
                if len(parts) != 2 or not all(ordinary_elf_module_symbol(p.strip(" \t")) for p in parts):
                    raise ImportFailure("unsupported module assembly; assignment requires two ordinary symbols")
                operation = {"kind": "assign", "alias": parts[0].strip(" \t"), "target": parts[1].strip(" \t")}
            statements.append({"source_start": offset, "source_end": offset + len(line), "operation": operation})
            if len(statements) > 65536:
                raise ImportFailure("too many ELF module symbol statements")
        offset += len(line)
    if not statements:
        raise ImportFailure("empty ELF module symbol program")
    versions = [row["operation"] for row in statements if row["operation"]["kind"] == "symver"]
    if versions:
        if len(versions) != 2 or versions != [row["operation"] for row in statements[-2:]]:
            raise ImportFailure("ELF symbol versions require two terminal directives")
        first, second = versions
        if (not first["default"] or second["default"] or first["alias"] != second["alias"]
                or first["version"] == second["version"]
                or len({first["symbol"], second["symbol"], first["alias"]}) != 3):
            raise ImportFailure("expected distinct default and compatibility ELF symbol versions")
    return {"profile": "versioned_aliases_v1" if versions else "undefined_symbols_v1", "raw_assembly": raw,
            "raw_sha256": hashlib.sha256(raw.encode("ascii")).hexdigest(), "statements": statements}


def validate_elf_module_symbols(program, module):
    assignments, hidden = {}, set()
    for row in program["statements"]:
        op = row["operation"]
        if op["kind"] == "hidden":
            hidden.add(op["symbol"])
        elif op["kind"] == "assign":
            name, target = op["alias"], op["target"]
            if name == target or name in assignments and assignments[name] != target:
                raise ImportFailure("ELF module self or conflicting assignment requires separate lowering")
            assignments[name] = target
    targets = set(assignments.values())
    if hidden - targets or assignments.keys() & targets:
        raise ImportFailure("ELF module chains, cycles and hidden names outside assignment targets are unsupported")
    symbols = {r["name"] for kind in ("functions", "globals", "aliases", "comdats") for r in module[kind]}
    if assignments.keys() & symbols:
        raise ImportFailure("ELF module assignment LHS collides with a source symbol or group")
    for name in targets:
        if any(r["name"] == name for kind in ("aliases", "comdats") for r in module[kind]):
            raise ImportFailure("ELF module alias/group target requires separate lowering")
        declarations = [r for kind in ("functions", "globals") for r in module[kind] if r["name"] == name]
        if len(declarations) > 1:
            raise ImportFailure("ELF module target has duplicate declarations")
        for row in declarations:
            if (row.get("entry") is not None or row.get("initializer") is not None
                    or row["linkage"] != "external" or row.get("intrinsic") is not None
                    or row.get("thread_local", False) or row.get("visibility", "default") not in {"default", "hidden"}):
                raise ImportFailure("ELF module target requires an ordinary external non-TLS declaration")

    if program["profile"] == "versioned_aliases_v1":
        first, second = (row["operation"] for row in program["statements"][-2:])
        if (first["alias"] in symbols | assignments.keys() | targets
                or any("@" in name or chr(1) in name for name in symbols)):
            raise ImportFailure("ELF versioned export collides with an existing symbol")
        validate_versioned_aliases(module, first["symbol"], second["symbol"])


def require_linux_lp64(target, feature):
    layouts = {
        "x86_64-unknown-linux-gnu": "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
        "riscv64-unknown-linux-gnu": "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
        "aarch64-unknown-linux-gnu": "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
    }
    rv = target["triple"] == "riscv64-unknown-linux-gnu"
    if (layouts.get(target["triple"]) != target["data_layout"]
            or target.get("abi") != ("lp64d" if rv else None)):
        raise ImportFailure(f"{feature} require a supported Linux GNU LP64 profile")


def validate_versioned_aliases(module, default, compatibility):
    """Two external aliases share the entry of one strong, hidden C definition."""
    target = module["target"]
    require_linux_lp64(target, "ELF symbol versions")
    links = [r for r in module["aliases"] if r["name"] in (default, compatibility)]
    if (len(links) != 2 or len({r["aliasee"] for r in links}) != 1
            or any(r["linkage"] != "external" or r["visibility"] != "default" for r in links)):
        raise ImportFailure("ELF versions require two strong public aliases of one definition")
    owner = links[0]["aliasee"]
    if any(group["name"] in (owner, default, compatibility) for group in module["comdats"]):
        raise ImportFailure("ELF versioned alias or owner collides with COMDAT")
    fn = next((f for f in module["functions"] if f["name"] == owner), None)
    if (not fn or not ordinary_elf_module_symbol(owner) or fn["linkage"] != "external"
            or fn["visibility"] != "hidden" or fn.get("entry") is None or fn.get("intrinsic")
            or fn.get("comdat") or fn["signature"]["abi"] != "c" or fn["signature"]["variadic"]):
        raise ImportFailure("ELF versions require a hidden strong fixed C function")


def _failure_srcloc_initial(data):
    """A distinct, opt-in failure channel; never a NativeModule or raw-v1 packet."""
    return {"schema": FAILURE_SRCLOC_SCHEMA,
            "input_sha256": hashlib.sha256(data).hexdigest() if data is not None else None,
            "input_bytes": len(data) if data is not None else None,
            "parser": None, "status": "not_started", "import_complete": False,
            "parse_status": "not_started", "verification_status": "not_started",
            "diagnostic_parse_status": "not_started", "diagnostic_verification_status": "not_started",
            "primary_import_error": None, "target_triple": None, "data_layout": None,
            "scan": None,
            "authority": {"native_module": False, "source_authentication": False,
                          "operation_realization": False, "provider": False, "pure_leaf": False}}


def _failure_srcloc_scan(a, context, module):
    """Survey original attachments without invoking any operation recognizer.

    The caller owns an independently parsed, verified, unnormalized module.
    Only the ORIGINAL MetadataRef determines node class, sharing and storage.
    MetadataAsValue may unwrap singleton tuples and is only an operand adapter.
    """
    scan = {"scan_complete": False, "typed_custody_complete": False,
            "status": "scanning", "globals": 0, "functions": 0, "blocks": 0,
            "instructions": 0, "attachments": 0, "other_attachments": 0,
            "roots": [], "nodes": [], "errors": []}
    identities = {}
    srcloc = a.GetMDKindIDInContext(context, b"srcloc", 6)
    print_type = a.lib.LLVMPrintTypeToString
    print_type.restype, print_type.argtypes = P, [P]

    def text(printer, value):
        pointer = printer(value)
        if not pointer:
            raise ValueError("LLVM diagnostic printer returned null")
        try:
            return list(C.string_at(pointer))
        finally:
            a.DisposeMessage(pointer)

    def bytes_(getter, value):
        length = S()
        pointer = getter(value, C.byref(length))
        if length.value and not pointer:
            raise ValueError("LLVM diagnostic byte getter returned null")
        return list(C.string_at(pointer, length.value)) if length.value else []

    def node(original):
        if not original:
            return None, "null_metadata"
        if a.GetMetadataKind(original) != 4:  # actual LLVMMDTupleMetadataKind
            return None, "not_original_mdtuple"
        if original in identities:
            return identities[original], None
        adapter = a.MetadataAsValue(context, original)
        if not adapter or not a.IsAMDNode(adapter):
            return None, "no_tuple_operand_adapter"
        count = a.GetMDNodeNumOperands(adapter)
        if not count:
            return None, "empty_tuple"
        operands = (P * count)()
        a.GetMDNodeOperands(adapter, operands)
        integers = []
        for operand in operands:
            if not operand or not a.IsAConstantInt(operand):
                return None, "not_constant_integer"
            width = a.GetIntTypeWidth(a.TypeOf(operand))
            if not 1 <= width <= 64:
                return None, "integer_width_outside_1_64"
            integers.append({"width": width, "bits": str(a.ConstIntGetZExtValue(operand))})
        members = (P * count)(*(a.ValueAsMetadata(value) for value in operands))
        interned = a.MDNodeInContext2(context, members, count)
        if not interned:
            return None, "no_storage_identity_witness"
        identity = len(scan["nodes"])
        identities[original] = identity
        scan["nodes"].append({"id": identity,
                              "storage": "uniqued" if original == interned else "distinct",
                              "operands": integers})
        return identity, None

    def owner(value, opcode):
        # All getters below require the already established ordinary CallInst
        # and actual InlineAsm callee. Wrong owners never reach CallInst APIs.
        callee = a.GetCalledValue(value)
        if not callee or not a.IsAInlineAsm(callee):
            return None
        return {"opcode": opcode, "source_llvm": text(a.PrintValueToString, value),
                "assembly": bytes_(a.GetInlineAsmAsmString, callee),
                "constraints": bytes_(a.GetInlineAsmConstraintString, callee),
                "signature_llvm": text(print_type, a.GetCalledFunctionType(value)),
                "result_type_llvm": text(print_type, a.TypeOf(value)),
                "argument_types_llvm": [text(print_type, a.TypeOf(a.GetOperand(value, i)))
                                        for i in range(a.GetNumArgOperands(value))],
                "arguments_llvm": [text(a.PrintValueToString, a.GetOperand(value, i))
                                   for i in range(a.GetNumArgOperands(value))],
                "side_effects": bool(a.GetInlineAsmHasSideEffects(callee)),
                "align_stack": bool(a.GetInlineAsmNeedsAlignedStack(callee)),
                "dialect": a.GetInlineAsmDialect(callee),
                "can_unwind": bool(a.GetInlineAsmCanUnwind(callee)),
                "calling_convention": a.GetInstructionCallConv(value),
                "tail_kind": a.GetTailCallKind(value),
                "operand_bundles": a.GetNumOperandBundles(value),
                "fast_math": (a.GetFastMathFlags(value)
                              if a.CanValueUseFastMathFlags(value) else None)}

    def attachments(value, site, opcode=None):
        number = S()
        # Pinned LLVM22 Core.cpp explicitly supports both Instruction and
        # GlobalObject here. Unlike the other instruction getter, it includes
        # debug locations, so the complete attachment count is not truncated.
        entries = a.GlobalCopyAllMetadata(value, C.byref(number))
        try:
            if number.value and not entries:
                raise ValueError("LLVM metadata entry array returned null")
            for index in range(number.value):
                scan["attachments"] += 1
                if a.ValueMetadataEntriesGetKind(entries, index) != srcloc:
                    scan["other_attachments"] += 1
                    continue
                original = a.ValueMetadataEntriesGetMetadata(entries, index)
                root = {"site": site, "name": "srcloc", "owner": None,
                        "opcode": opcode, "owner_source_llvm": text(a.PrintValueToString, value),
                        "original_metadata_kind": a.GetMetadataKind(original) if original else None,
                        "node": None, "status": "rejected", "error": None}
                scan["roots"].append(root)
                if site["kind"] != "instruction" or opcode != 45:
                    root["error"] = "owner_not_ordinary_inline_asm_call"
                    continue
                root["owner"] = owner(value, opcode)
                if root["owner"] is None:
                    root["error"] = "owner_not_ordinary_inline_asm_call"
                    continue
                root["node"], root["error"] = node(original)
                if root["error"] is None:
                    root["status"] = "typed_diagnostic_only"
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)

    try:
        for ordinal, value in enumerate(a.sequence(a.GetFirstGlobal, a.GetNextGlobal, module)):
            scan["globals"] += 1
            attachments(value, {"kind": "global", "global_index": ordinal,
                                "name": bytes_(a.GetValueName2, value)})
        for ordinal, function in enumerate(a.sequence(a.GetFirstFunction, a.GetNextFunction, module)):
            scan["functions"] += 1
            name = bytes_(a.GetValueName2, function)
            function_text = bytes(text(a.PrintValueToString, function))
            function_source = {"bytes": len(function_text),
                               "sha256": hashlib.sha256(function_text).hexdigest()}
            attachments(function, {"kind": "function", "function_index": ordinal, "name": name})
            for block_id, block in enumerate(a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, function)):
                scan["blocks"] += 1
                for instruction_id, value in enumerate(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block)):
                    scan["instructions"] += 1
                    attachments(value, {"kind": "instruction", "function_index": ordinal,
                                        "name": name, "block": block_id,
                                        "source_instruction": instruction_id,
                                        "function_source_llvm": function_source}, a.GetInstructionOpcode(value))
        scan["scan_complete"] = True
        scan["typed_custody_complete"] = all(root["error"] is None for root in scan["roots"])
        scan["status"] = "complete" if scan["typed_custody_complete"] else "complete_with_rejections"
    except Exception as error:
        # Keep the actual original import error primary even on an unexpected
        # diagnostic failure. Partial survey facts are explicitly incomplete.
        scan["status"] = "internal_error"
        scan["errors"].append({"class": type(error).__name__, "message": str(error)})
    return scan


def _failure_srcloc_collect(a, data, primary_error, verified, diagnostics):
    diagnostics["primary_import_error"] = {"stage": getattr(primary_error, "stage", "io"),
                                            "symbol": getattr(primary_error, "symbol", ""),
                                            "message": str(primary_error)}
    if not verified:
        diagnostics["status"] = "unavailable_unverified_source"
        return
    # Translation can normalize/delete legacy declarations. A new diagnostic
    # parse of the IMMUTABLE original bytes observes every original site and
    # never adopts the partially normalized translation module as the source.
    context, module, buffer = None, P(), None
    stage = "diagnostic_context"
    try:
        context = a.ContextCreate()
        if not context:
            raise ValueError("LLVM diagnostic context creation failed")
        buffer = a.CreateMemoryBufferWithMemoryRangeCopy(data, len(data), b"failure-srcloc-original")
        stage = "diagnostic_parse"
        diagnostics["diagnostic_parse_status"] = "attempted"
        message = P()
        if a.ParseIRInContext2(context, buffer, C.byref(module), C.byref(message)):
            diagnostics["diagnostic_parse_status"] = "rejected"
            try:
                detail = C.string_at(message).decode(errors="replace") if message else "LLVM diagnostic parse failed"
            finally:
                if message:
                    a.DisposeMessage(message)
            raise ValueError(detail)
        diagnostics["diagnostic_parse_status"] = "accepted"
        stage = "diagnostic_pre_verifier_safety"
        preflight_scoped_alias_metadata(a, context, module)
        preflight_debug_assignment_metadata(a, context, module)
        message = P()
        stage = "diagnostic_verify"
        diagnostics["diagnostic_verification_status"] = "attempted"
        invalid = a.VerifyModule(module, 2, C.byref(message))
        try:
            detail = C.string_at(message).decode(errors="replace") if message else ""
        finally:
            if message:
                a.DisposeMessage(message)
        if invalid:
            diagnostics["diagnostic_verification_status"] = "rejected"
            raise ValueError(detail or "LLVM diagnostic verification failed")
        diagnostics["diagnostic_verification_status"] = "accepted"
        diagnostics["target_triple"] = (a.GetTarget(module) or b"").decode()
        diagnostics["data_layout"] = (a.GetDataLayoutStr(module) or b"").decode()
        diagnostics["status"] = "rejected_valid_source"
        stage = "diagnostic_scan"
        diagnostics["scan"] = _failure_srcloc_scan(a, context, module)
    except Exception as error:
        diagnostics["status"] = "diagnostic_error"
        diagnostics["diagnostic_error"] = {"stage": stage, "class": type(error).__name__, "message": str(error)}
    finally:
        if module:
            a.DisposeModule(module)
        if buffer:
            a.DisposeMemoryBuffer(buffer)
        if context:
            a.ContextDispose(context)


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def constant_range_candidates(text):
    """Untrusted printer transport only; C API identity proves any payload.

    Skip quoted LLVM strings/names. The pinned writer emits signed decimal
    APInts, so reject noncanonical syntax and bounds before any native call.
    """
    masked, quoted, index = list(text), False, 0
    while index < len(text):
        char = text[index]
        if char == '"':
            quoted = not quoted
            masked[index] = " "
        elif quoted:
            if char == "\\":
                if not re.fullmatch(r"[0-9A-Fa-f]{2}", text[index + 1:index + 3]):
                    raise ImportFailure("unknown quoted ConstantRange candidate transport escape")
                masked[index:index + 3] = [" "] * 3
                index += 3
                continue
            masked[index] = " "
        index += 1
    if quoted:
        raise ImportFailure("unterminated quoted ConstantRange candidate transport")
    masked = "".join(masked)
    result = set()
    for start in re.finditer(r"(?<![A-Za-z0-9_.$@%])range\(", masked):
        found = re.match(r"range\(i([1-9][0-9]*) (-?(?:0|[1-9][0-9]*)), (-?(?:0|[1-9][0-9]*))\)", masked[start.start():])
        if not found or len(found[1]) > 3:
            raise ImportFailure("unsupported ConstantRange candidate transport syntax")
        width = int(found[1])
        if not (1 <= width <= 64 or width == 128):
            raise ImportFailure("unsupported ConstantRange candidate integer width")
        # This semantic bound prevents unbounded integer parsing/shift work.
        maximum_digits = len(str(1 << (width - 1)))
        if any(len(part.lstrip('-')) > maximum_digits for part in (found[2], found[3])):
            raise ImportFailure("ConstantRange candidate endpoint exceeds source width")
        signed = [int(found[2]), int(found[3])]
        if any(not -(1 << (width - 1)) <= item < (1 << (width - 1))
               or str(item) != spelling for item, spelling in zip(signed, (found[2], found[3]))):
            raise ImportFailure("ConstantRange candidates require canonical signed printer bits")
        lower, upper = (item % (1 << width) for item in signed)
        if lower == upper and lower != 0:
            raise ImportFailure("ConstantRange equal endpoints require empty [0,0); full attributes are invalid")
        result.add((width, lower, upper))
    return sorted(result)


def discover_library() -> Path:
    rustup = Path(os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")))
    matches = list((rustup / "toolchains").glob(
        f"{PINNED_RUST}-*/lib/libLLVM.so.22.1-rust-{PINNED_RUST}-stable"))
    if len(matches) != 1:
        raise ImportFailure("exactly one pinned Rust LLVM ELF is required; pass --llvm-library and --llvm-sha256", "toolchain")
    return matches[0]


class LLVM:
    def __init__(self, path: Path, expected_sha256: str):
        self.digest = _digest(path)
        if self.digest != expected_sha256:
            raise ImportFailure(f"LLVM library digest mismatch: expected {expected_sha256}, got {self.digest}", "toolchain")
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ImportFailure("LLVM library is not an ELF shared library", "toolchain")
        try:
            self.lib = C.CDLL(str(path.resolve()))
        except OSError as error:
            raise ImportFailure(str(error), "toolchain") from error
        bindings = {
            "LLVMGetVersion": (None, [C.POINTER(U)] * 3),
            "LLVMContextCreate": (P, []), "LLVMContextDispose": (None, [P]),
            "LLVMContextSetDiagnosticHandler": (None, [P, P, P]),
            "LLVMGetDiagInfoSeverity": (U, [P]), "LLVMGetDiagInfoDescription": (P, [P]),
            "LLVMCreateMemoryBufferWithMemoryRangeCopy": (P, [C.c_char_p, S, C.c_char_p]),
            "LLVMDisposeMemoryBuffer": (None, [P]),
            "LLVMWriteBitcodeToMemoryBuffer": (P, [P]),
            "LLVMGetBufferStart": (P, [P]), "LLVMGetBufferSize": (S, [P]),
            "LLVMParseIRInContext2": (B, [P, P, C.POINTER(P), C.POINTER(P)]),
            "LLVMDisposeModule": (None, [P]), "LLVMDisposeMessage": (None, [P]),
            "LLVMVerifyModule": (B, [P, B, C.POINTER(P)]),
            "LLVMGetTarget": (C.c_char_p, [P]), "LLVMGetDataLayoutStr": (C.c_char_p, [P]),
            "LLVMCreateTargetData": (P, [C.c_char_p]), "LLVMDisposeTargetData": (None, [P]),
            "LLVMPointerSize": (U, [P]), "LLVMByteOrder": (B, [P]),
            "LLVMABISizeOfType": (Q, [P, P]), "LLVMStoreSizeOfType": (Q, [P, P]),
            "LLVMABIAlignmentOfType": (U, [P, P]), "LLVMOffsetOfElement": (Q, [P, P, U]),
            "LLVMGetModuleIdentifier": (P, [P, C.POINTER(S)]),
            "LLVMGetModuleInlineAsm": (P, [P, C.POINTER(S)]),
            "LLVMGetFirstFunction": (P, [P]), "LLVMGetNextFunction": (P, [P]),
            "LLVMGetNamedFunction": (P, [P, C.c_char_p]),
            "LLVMDeleteFunction": (None, [P]),
            "LLVMGetFirstGlobal": (P, [P]), "LLVMGetNextGlobal": (P, [P]),
            "LLVMGetFirstGlobalAlias": (P, [P]), "LLVMGetNextGlobalAlias": (P, [P]),
            "LLVMAliasGetAliasee": (P, [P]), "LLVMIsAGlobalAlias": (P, [P]),
            "LLVMGetFirstGlobalIFunc": (P, [P]),
            "LLVMGetValueName2": (P, [P, C.POINTER(S)]), "LLVMTypeOf": (P, [P]),
            "LLVMGetFirstUse": (P, [P]), "LLVMGetNextUse": (P, [P]),
            "LLVMGetUser": (P, [P]),
            "LLVMGlobalGetValueType": (P, [P]), "LLVMGetTypeKind": (B, [P]),
            "LLVMIntTypeInContext": (P, [P, U]), "LLVMConstBitCast": (P, [P, P]),
            "LLVMGetIntTypeWidth": (U, [P]), "LLVMGetPointerAddressSpace": (U, [P]),
            "LLVMGetArrayLength2": (Q, [P]), "LLVMGetElementType": (P, [P]),
            "LLVMGetVectorSize": (U, [P]),
            "LLVMGetNumMaskElements": (U, [P]), "LLVMGetMaskValue": (B, [P, U]),
            "LLVMGetUndefMaskElem": (B, []),
            "LLVMCountStructElementTypes": (U, [P]), "LLVMGetStructElementTypes": (None, [P, C.POINTER(P)]),
            "LLVMIsPackedStruct": (B, [P]), "LLVMIsOpaqueStruct": (B, [P]),
            "LLVMGetStructName": (C.c_char_p, [P]), "LLVMIsLiteralStruct": (B, [P]),
            "LLVMTypeIsSized": (B, [P]),
            "LLVMCountParamTypes": (U, [P]), "LLVMGetParamTypes": (None, [P, C.POINTER(P)]),
            "LLVMGetReturnType": (P, [P]), "LLVMIsFunctionVarArg": (B, [P]),
            "LLVMGetLinkage": (B, [P]), "LLVMGetVisibility": (B, [P]),
            "LLVMGetDLLStorageClass": (B, [P]), "LLVMGetSection": (C.c_char_p, [P]),
            "LLVMGetUnnamedAddress": (B, [P]),
            "LLVMGetComdat": (P, [P]), "LLVMGetAlignment": (U, [P]),
            "LLVMGetOrInsertComdat": (P, [P, C.c_char_p]),
            "LLVMGetComdatSelectionKind": (B, [P]),
            "LLVMIsThreadLocal": (B, [P]), "LLVMIsExternallyInitialized": (B, [P]),
            "LLVMGetThreadLocalMode": (B, [P]),
            "LLVMIsGlobalConstant": (B, [P]), "LLVMGetInitializer": (P, [P]),
            "LLVMGetGC": (C.c_char_p, [P]), "LLVMHasPersonalityFn": (B, [P]),
            "LLVMGetPersonalityFn": (P, [P]),
            "LLVMHasPrefixData": (B, [P]), "LLVMHasPrologueData": (B, [P]),
            "LLVMGetFunctionCallConv": (U, [P]), "LLVMGetIntrinsicID": (U, [P]),
            "LLVMLookupIntrinsicID": (U, [C.c_char_p, S]),
            "LLVMGetAttributeCountAtIndex": (U, [P, U]),
            "LLVMGetAttributesAtIndex": (None, [P, U, C.POINTER(P)]),
            "LLVMGetCallSiteAttributeCount": (U, [P, U]),
            "LLVMGetCallSiteAttributes": (None, [P, U, C.POINTER(P)]),
            "LLVMCreateConstantRangeAttribute": (P, [P, U, U, C.POINTER(Q), C.POINTER(Q)]),
            "LLVMGetEnumAttributeKindForName": (U, [C.c_char_p, S]),
            "LLVMGetEnumAttributeKind": (U, [P]), "LLVMGetEnumAttributeValue": (Q, [P]),
            "LLVMIsEnumAttribute": (B, [P]), "LLVMIsStringAttribute": (B, [P]),
            "LLVMIsTypeAttribute": (B, [P]), "LLVMGetTypeAttributeValue": (P, [P]),
            "LLVMGetStringAttributeKind": (P, [P, C.POINTER(U)]),
            "LLVMGetStringAttributeValue": (P, [P, C.POINTER(U)]),
            "LLVMCountParams": (U, [P]), "LLVMGetParams": (None, [P, C.POINTER(P)]),
            "LLVMBasicBlockAsValue": (P, [P]),
            "LLVMGetFirstBasicBlock": (P, [P]), "LLVMGetNextBasicBlock": (P, [P]),
            "LLVMGetBasicBlockParent": (P, [P]), "LLVMValueAsBasicBlock": (P, [P]),
            "LLVMGetBlockAddressFunction": (P, [P]), "LLVMGetBlockAddressBasicBlock": (P, [P]),
            "LLVMValueIsBasicBlock": (B, [P]), "LLVMIsABlockAddress": (P, [P]),
            "LLVMGetFirstInstruction": (P, [P]), "LLVMGetNextInstruction": (P, [P]),
            "LLVMGetBasicBlockTerminator": (P, [P]), "LLVMGetInstructionOpcode": (B, [P]),
            "LLVMGetInstructionParent": (P, [P]),
            "LLVMGetFirstDbgRecord": (P, [P]), "LLVMGetNextDbgRecord": (P, [P]),
            "LLVMDbgRecordGetKind": (U, [P]),
            "LLVMGetNumOperands": (B, [P]), "LLVMGetOperand": (P, [P, U]),
            "LLVMConstIntGetZExtValue": (Q, [P]), "LLVMGetConstOpcode": (B, [P]),
            "LLVMIsNull": (B, [P]),
            "LLVMGetAggregateElement": (P, [P, U]),
            "LLVMGetFCmpPredicate": (B, [P]), "LLVMGetFastMathFlags": (U, [P]),
            "LLVMCanValueUseFastMathFlags": (B, [P]),
            "LLVMGetICmpPredicate": (B, [P]), "LLVMGetICmpSameSign": (B, [P]),
            "LLVMGetNUW": (B, [P]), "LLVMGetNSW": (B, [P]), "LLVMGetExact": (B, [P]),
            "LLVMGetIsDisjoint": (B, [P]), "LLVMGetNNeg": (B, [P]),
            "LLVMIsInBounds": (B, [P]), "LLVMGEPGetNoWrapFlags": (U, [P]),
            "LLVMGetGEPSourceElementType": (P, [P]), "LLVMGetAllocatedType": (P, [P]),
            "LLVMGetVolatile": (B, [P]), "LLVMGetOrdering": (B, [P]),
            "LLVMIsAtomic": (B, [P]), "LLVMGetAtomicSyncScopeID": (U, [P]),
            "LLVMGetAtomicRMWBinOp": (B, [P]), "LLVMGetWeak": (B, [P]),
            "LLVMGetCmpXchgSuccessOrdering": (B, [P]),
            "LLVMGetCmpXchgFailureOrdering": (B, [P]),
            "LLVMIsAInlineAsm": (P, [P]), "LLVMIsAArgument": (P, [P]), "LLVMIsAInstruction": (P, [P]),
            "LLVMGetInlineAsmAsmString": (P, [P, C.POINTER(S)]),
            "LLVMGetInlineAsmConstraintString": (P, [P, C.POINTER(S)]),
            "LLVMGetInlineAsmDialect": (U, [P]),
            "LLVMGetInlineAsmFunctionType": (P, [P]),
            "LLVMGetInlineAsmHasSideEffects": (B, [P]),
            "LLVMGetInlineAsmNeedsAlignedStack": (B, [P]),
            "LLVMGetInlineAsmCanUnwind": (B, [P]),
            "LLVMGetCalledValue": (P, [P]), "LLVMGetCalledFunctionType": (P, [P]),
            "LLVMGetNumArgOperands": (U, [P]),
            "LLVMGetInstructionCallConv": (U, [P]), "LLVMGetNumOperandBundles": (U, [P]),
            "LLVMGetTailCallKind": (B, [P]),
            "LLVMGetNormalDest": (P, [P]), "LLVMGetUnwindDest": (P, [P]),
            "LLVMGetNumClauses": (U, [P]), "LLVMGetClause": (P, [P, U]),
            "LLVMIsCleanup": (B, [P]),
            "LLVMCountIncoming": (U, [P]), "LLVMGetIncomingValue": (P, [P, U]),
            "LLVMGetIncomingBlock": (P, [P, U]),
            "LLVMGetNumIndices": (U, [P]), "LLVMGetIndices": (C.POINTER(U), [P]),
            "LLVMGetNumSuccessors": (U, [P]), "LLVMGetSuccessor": (P, [P, U]),
            "LLVMGetCondition": (P, [P]),
            "LLVMGetSwitchCaseValue": (P, [P, U]),
            "LLVMGetMDKindIDInContext": (U, [P, C.c_char_p, U]),
            "LLVMInstructionGetAllMetadataOtherThanDebugLoc": (P, [P, C.POINTER(S)]),
            "LLVMGetMetadata": (P, [P, U]),
            "LLVMGlobalCopyAllMetadata": (P, [P, C.POINTER(S)]),
            "LLVMValueMetadataEntriesGetKind": (U, [P, U]),
            "LLVMValueMetadataEntriesGetMetadata": (P, [P, U]),
            "LLVMMetadataAsValue": (P, [P, P]),
            "LLVMValueAsMetadata": (P, [P]),
            "LLVMGetMetadataKind": (U, [P]),
            "LLVMPrintValueToString": (P, [P]),
            "LLVMDisposeValueMetadataEntries": (None, [P]),
            "LLVMGetFirstNamedMetadata": (P, [P]), "LLVMGetNextNamedMetadata": (P, [P]),
            "LLVMGetNamedMetadataName": (P, [P, C.POINTER(S)]),
            "LLVMGetNamedMetadataNumOperands": (U, [P, C.c_char_p]),
            "LLVMGetNamedMetadataOperands": (None, [P, C.c_char_p, C.POINTER(P)]),
            "LLVMMDNodeInContext2": (P, [P, C.POINTER(P), S]),
            "LLVMGetMDNodeNumOperands": (U, [P]), "LLVMGetMDNodeOperands": (None, [P, C.POINTER(P)]),
            "LLVMGetMDString": (P, [P, C.POINTER(U)]),
        }
        for name in ("Constant", "ConstantInt", "ConstantFP", "ConstantPointerNull", "ConstantAggregateZero", "ConstantExpr", "AllocaInst",
                     "Function", "GlobalVariable", "UndefValue", "PoisonValue", "MDString", "MDNode",
                     "LoadInst", "StoreInst", "FenceInst", "AtomicRMWInst", "AtomicCmpXchgInst"):
            bindings["LLVMIsA" + name] = (P, [P])
        try:
            for name, (result, args) in bindings.items():
                fn = getattr(self.lib, name)
                fn.restype, fn.argtypes = result, args
                setattr(self, name.removeprefix("LLVM"), fn)
        except AttributeError as error:
            raise ImportFailure(f"pinned LLVM C API missing: {error}", "toolchain") from error
        version = [U(), U(), U()]
        self.GetVersion(*(C.byref(part) for part in version))
        self.version = tuple(part.value for part in version)
        if self.version != PINNED_VERSION:
            raise ImportFailure(f"LLVM {self.version} is not supported; expected {PINNED_VERSION}", "toolchain")

    @staticmethod
    def string(fn, value, length_type=S) -> str:
        length = length_type()
        pointer = fn(value, C.byref(length))
        try:
            return C.string_at(pointer, length.value).decode("utf-8") if pointer else ""
        except UnicodeDecodeError as error:
            raise ImportFailure("non-UTF8 names are not representable in native module v1") from error

    @staticmethod
    def sequence(first, next_value, owner):
        value = first(owner)
        while value:
            yield value
            value = next_value(value)

    def name(self, value):
        return self.string(self.GetValueName2, value)


class Importer:
    VISIBILITY = {0: "default", 1: "hidden", 2: "protected"}
    TLS_PROFILE = "linux-elf-static-nonpreemptive-v1"
    ATOMIC_PROFILE = "coherent-ram-v1"
    # Required whole-module FP-environment contract, never an erased hint.
    STRICT_FP_INTEGER_OPERATIONS = {
        "alloca", "assume", "binary", "cast", "i_cmp", "select", "freeze",
        "extract_value", "insert_value", "gep", "load", "store", "call",
        "phi", "memory_copy", "memory_set", "lifetime", "no_alias_scope_decl",
        "integer_overflow", "integer_min_max", "thread_local_address", "trap",
        "atomic_load", "atomic_store", "atomic_fence", "atomic_compare_exchange", "atomic_rmw",
        "landing_pad", "eh_type_id", "invoke", "resume", "return", "jump", "branch",
        "switch", "unreachable", "integer_count_leading_zeros", "integer_abs",
        "integer_population_count", "ptr_mask", "indirect_branch", "x86_fs_load64", "x86_fs_load_ptr", "x86_fs_store_ptr", "x86_frame_stack_pointer", "frame_address", "thread_pointer", "linux_thread_read",
    }
    WIDE_VOLATILE_PROFILE = "ordinary-ram-split-v1"
    ATOMIC_ORDERINGS = {1: "unordered", 2: "monotonic", 4: "acquire", 5: "release",
                        6: "acq_rel", 7: "seq_cst"}
    # Public LLVMAtomicRMWBinOp differs from the internal C++ enum after14.
    ATOMIC_RMW_OPS = dict(enumerate(("xchg", "add", "sub", "and", "nand", "or", "xor",
                                   "max", "min", "umax", "umin", "fadd", "fsub", "fmax", "fmin",
                                   "uinc_wrap", "udec_wrap", "usub_cond", "usub_sat",
                                   "fmaximum", "fminimum")))
    TLS_MODELS = {1: "general_dynamic", 2: "local_dynamic", 3: "initial_exec", 4: "local_exec"}
    LIFETIME_INTRINSICS = {"llvm.lifetime.start.p0", "llvm.lifetime.end.p0"}
    MEMORY_INTRINSICS = {f"llvm.memset.p0.i{bits}" for bits in (32, 64)} | {
        f"llvm.{operation}.p0.p0.i{bits}" for operation in ("memcpy", "memmove") for bits in (32, 64)}
    OVERFLOW_INTRINSICS = {f"llvm.{operation}.with.overflow.i{bits}"
                           for operation in ("sadd", "uadd", "ssub", "usub", "smul", "umul")
                           for bits in range(1, 65)}
    # Exact selected LLVM22 provider IDs, not recognition by a name prefix.
    INTEGER_UNARY_INTRINSICS = {f"llvm.{kind}.i{bits}": (kind, bits)
                                for kind in ("ctlz", "cttz", "abs") for bits in (32, 64)}
    INTEGER_POPULATION_COUNT_INTRINSICS = {f"llvm.ctpop.i{bits}": bits for bits in (32, 64)}
    INTEGER_BYTE_SWAP_INTRINSICS = {f"llvm.bswap.i{bits}": bits for bits in (16, 32, 48, 64, 128)}
    INTEGER_FUNNEL_INTRINSICS = {f"llvm.{kind}.i{bits}": (kind, bits)
                                 for kind in ("fshl", "fshr")
                                 for bits in (*range(1, 65), 128)}
    THREE_WAY_INTRINSICS = {"llvm.scmp.i32.i32": ("slt", 326), "llvm.ucmp.i32.i32": ("ult", 376)}
    INTEGER_SATURATING_SUB_INTRINSICS = {f"llvm.usub.sat.i{bits}": bits
                                         for bits in (*range(1, 65), 128)}
    CONSTRAINED_MUL_INTRINSICS = {f"llvm.experimental.constrained.fmul.f{bits}": bits for bits in (32, 64)}
    FLOAT_ABS_INTRINSICS = {f"llvm.fabs.f{bits}": bits for bits in (32, 64, 80, 128)}
    FLOAT_INTEGRAL_INTRINSICS = {f"llvm.{kind}.f{bits}": (kind, bits)
                                 for kind in ("floor", "ceil", "trunc") for bits in (32, 64, 128)}
    MINMAX_IDS = {"smin": 343, "smax": 342, "umin": 380, "umax": 379}
    MINMAX_INTRINSICS = {f"llvm.{kind}.i{bits}": intrinsic_id
                         for kind, intrinsic_id in MINMAX_IDS.items() for bits in range(1, 65)}
    FUNNEL_IDS = {"fshl": 188, "fshr": 189}
    FUNNEL_INTRINSICS = {f"llvm.{kind}.i{bits}": intrinsic_id
                         for kind, intrinsic_id in FUNNEL_IDS.items() for bits in range(1, 65)}
    RELATIVE_INTRINSICS = {"llvm.load.relative.i32", "llvm.load.relative.i64"}
    POINTER_MASK_INTRINSIC = "llvm.ptrmask.p0.i64"
    VARIADIC_INTRINSICS = {"llvm.va_start.p0", "llvm.va_end.p0", "llvm.va_copy.p0"}
    NOALIAS_INTRINSIC = "llvm.experimental.noalias.scope.decl"
    THREAD_POINTERS = {
        "llvm.thread.pointer.p0": "aarch64_llvm_thread_pointer",
        "llvm.read_register.i64": "riscv64_llvm_read_register_tp",
    }
    INTRINSICS = set(THREAD_POINTERS) | {"llvm.frameaddress.p0", "llvm.assume", "llvm.trap", "llvm.eh.typeid.for.p0", "llvm.threadlocal.address.p0", NOALIAS_INTRINSIC} | LIFETIME_INTRINSICS | MEMORY_INTRINSICS | OVERFLOW_INTRINSICS | RELATIVE_INTRINSICS | VARIADIC_INTRINSICS | set(MINMAX_INTRINSICS) | set(FLOAT_ABS_INTRINSICS) | set(CONSTRAINED_MUL_INTRINSICS) | {POINTER_MASK_INTRINSIC} | set(INTEGER_UNARY_INTRINSICS) | set(INTEGER_POPULATION_COUNT_INTRINSICS) | set(INTEGER_BYTE_SWAP_INTRINSICS) | set(INTEGER_FUNNEL_INTRINSICS) | set(FUNNEL_INTRINSICS) | set(FLOAT_INTEGRAL_INTRINSICS) | set(INTEGER_SATURATING_SUB_INTRINSICS) | set(THREE_WAY_INTRINSICS)
    BIN = {8: "add", 10: "sub", 12: "mul", 14: "u_div", 15: "s_div", 17: "u_rem", 18: "s_rem",
           20: "shl", 21: "l_shr", 22: "a_shr", 23: "and", 24: "or", 25: "xor"}
    FLOAT_BIN = {9: "add", 11: "sub", 13: "mul", 16: "div", 19: "rem"}
    FLOAT_CMP = dict(enumerate(("false", "oeq", "ogt", "oge", "olt", "ole", "one", "ord",
                                "uno", "ueq", "ugt", "uge", "ult", "ule", "une", "true")))
    CAST = {33: "fp_to_ui", 34: "fp_to_si", 35: "ui_to_fp", 36: "si_to_fp",
            37: "fp_trunc", 38: "fp_ext", 30: "trunc", 31: "z_ext", 32: "s_ext", 39: "ptr_to_int", 40: "int_to_ptr", 41: "bitcast"}
    CMP = dict(zip(range(32, 42), ("eq", "ne", "ugt", "uge", "ult", "ule", "sgt", "sge", "slt", "sle")))
    LINKAGES = {0: "external", 2: "linkonce", 3: "linkonce_odr", 5: "weak",
                6: "weak_odr", 8: "internal", 9: "private", 12: "extern_weak"}
    BITCODE_LINKAGES = {0: 0, 2: 18, 3: 19, 5: 16, 6: 17, 8: 3, 9: 9}
    MERGEABLE_DEFINITIONS = {"linkonce", "linkonce_odr", "weak", "weak_odr"}
    # These assumptions may be erased because emission never uses them to optimize.
    # ABI attributes and code generation requirements are handled separately.
    ERASED = {"noundef", "nonnull", "noalias", "readnone", "readonly", "writeonly", "nounwind",
              "norecurse", "nosync", "nofree", "willreturn", "mustprogress", "speculatable",
              "alwaysinline", "noinline", "inlinehint", "optnone", "optsize", "minsize", "cold", "hot", "memory",
              "vscale_range", "nonlazybind", "nobuiltin", "captures", "nocallback"}
    # Restriction payloads are not reused by the unoptimized native emitters.
    # The original bytes are identified by input_sha256 for audit/reproduction.
    ERASED_RESTRICTIONS = {"range", "initializes"}
    METADATA = {"dbg", "tbaa", "tbaa.struct", "alias.scope", "noalias", "range", "nonnull",
                "nontemporal", "invariant.load", "invariant.group", "llvm.loop", "prof",
                "align", "dereferenceable", "dereferenceable_or_null", "unpredictable"}

    def __init__(self, api: LLVM, context, module, tls_profile=None, atomic_profile=None, wide_volatile_profile=None, linux_syscall_profile=None):
        self.a, self.context, self.module = api, context, module
        if linux_syscall_profile not in {None, "linux-user-raw-v1"}:
            raise ImportFailure("unsupported Linux syscall realization profile")
        self.linux_syscall_profile = linux_syscall_profile
        self.linux_locations, self.linux_srcloc = {}, {}
        self.x86_atomic_locations = {}
        self.srcloc_metadata_kind = None
        if tls_profile not in {None, self.TLS_PROFILE}:
            raise ImportFailure(f"unsupported TLS profile {tls_profile}")
        self.tls_profile = tls_profile
        if atomic_profile not in {None, self.ATOMIC_PROFILE}:
            raise ImportFailure(f"unsupported atomic profile {atomic_profile}")
        self.atomic_profile = atomic_profile
        if wide_volatile_profile not in {None, self.WIDE_VOLATILE_PROFILE}:
            raise ImportFailure(f"unsupported wide volatile profile {wide_volatile_profile}")
        self.wide_volatile_profile = wide_volatile_profile
        self.atomic_sync_scope_names = None
        self.atomic_sync_scope_ids = set()
        self.stack_protection = []
        self.x86_module_protection = {}
        self.frame_reads = {}
        self.frame_address_site = None
        self.thread_register = self.thread_pointer_site = None
        self.frame_pointer_all = False
        self.frame_abi_flag = False
        self.aarch64_module_protection = {}
        self.aarch64_function_protection = []
        self.aarch64_call_protection = []
        self.debug_assignment_tracking = None
        self.debug_assignment_ids = {}
        self.debug_attachments = []
        self.debug_records = []
        self.debug_functions = []
        self.debug_record_codes = None
        self.types, self.type_ids, self.refinements = [], {}, {
            "Debug contracts bind parser-normalized LLVM22.1.6 IR, not raw attachment fidelity: LLParser parseInstructionMetadata stages DIAssignID forward references and parseStandaloneMetadata installs them only for typed DIAssignID; a non-DIAssignID raw forward reference may be silently omitted by LLVM before the C API boundary. Original input_sha256 binds all raw bytes; source debugger and raw attachment fidelity are unqualified. Parser source rust-lang/llvm-project dcc3606807c989700e0ac1cac18c31741bcd40d9 llvm/lib/AsmParser/LLParser.cpp#L1032 (https://github.com/rust-lang/llvm-project/blob/dcc3606807c989700e0ac1cac18c31741bcd40d9/llvm/lib/AsmParser/LLParser.cpp#L1032). Parser warning/error diagnostics reject instead of admitting stripped invalid debug info."}
        self.values, self.block_ids, self.next_id = {}, {}, 0
        self.instruction_positions = {}
        self.source_sites = {}
        self.noalias_metadata = {"domains": [], "scopes": [], "lists": [], "attachments": []}
        self.noalias_nodes = {}
        self.noalias_node_sources = []
        # Raw LLVM identities live only while this parsed module is alive.
        # Serialize an independently traversed typed graph, not display labels.
        self.noalias_source_roots = []
        self.noalias_graph_source = None
        self.producer_ident = []
        self.target_abi = None
        self.metadata_checked = False
        self.symbol_alignments = {}
        self.global_sections = []
        self.alias_contracts = {}
        self.comdats = []
        self.symbol_comdats = {}
        self.comdat_handles = {}
        self.symbol_values = {}
        self.metadata_personalities = set()
        self.exception_handling = None
        self.byval_signatures = {}
        self.indirect_callees = set()
        self.fast_thread_readers = set()
        self.symbol = ""
        self.strict_fp_sites = set()
        self.constrained_mul_seen = False
        self.fp_register_barrier_seen = False
        self.x86_rotates = []
        self.record_callbacks, self.x86_callbacks, self.linux_callbacks = {}, [], []
        self.x86_fs_reads = []
        self.x86_fs_stores = []
        self.rotate_locations = {}
        self.fp_locations, self.fp_srcloc = {}, {}
        self.attribute_names = {}
        for name in self.ERASED | self.ERASED_RESTRICTIONS | {"returns_twice", "noreturn",
                "signext", "zeroext", "uwtable", "align", "dereferenceable", "dereferenceable_or_null",
                "immarg", "dead_on_unwind", "dead_on_return", "allockind", "allocsize", "allocalign", "allocptr",
                "writable", "returned", "builtin", "sret", "byval", "elementtype",
                "nocreateundeforpoison", "strictfp", "sspstrong"}:
            kind = api.GetEnumAttributeKindForName(name.encode(), len(name))
            if kind:
                self.attribute_names[kind] = name
        self.metadata_names = {api.GetMDKindIDInContext(context, name.encode(), len(name)): name for name in self.METADATA}
        self.noundef_metadata_kind = api.GetMDKindIDInContext(context, b"noundef", 7)
        self.callees_metadata_kind = api.GetMDKindIDInContext(context, b"callees", 7)
        self.srcloc_metadata_kind = api.GetMDKindIDInContext(context, b"srcloc", 6)
        self.call_target_constraints = []
        self.diassign_metadata_kind = api.GetMDKindIDInContext(context, b"DIAssignID", 10)

    def reject(self, message):
        raise ImportFailure(message, symbol=self.symbol)

    @staticmethod
    def vector_reduce_add_name(name):
        match = re.fullmatch(r"llvm\.vector\.reduce\.add\.v([1-9][0-9]*)i(1|8|16|32|64)", name)
        return (int(match[1]), int(match[2])) if match else None

    def supported_intrinsic(self, name):
        return name in self.INTRINSICS or self.vector_reduce_add_name(name) is not None

    def vector_reduce_add_identity(self, value, name):
        base = b"llvm.vector.reduce.add"
        expected = self.a.LookupIntrinsicID(base, len(base))
        if (self.vector_reduce_add_name(name) is None or not expected
                or not self.a.IsAFunction(value) or self.a.GetIntrinsicID(value) != expected
                or self.a.GetLinkage(value) != 0 or self.a.GetFirstBasicBlock(value)
                or self.a.GetPointerAddressSpace(self.a.TypeOf(value)) != 0):
            self.reject("vector reduction requires its exact pinned intrinsic identity and external AS0 declaration")

    def ty(self, llvm_type, *, vector_transport=False):
        a, kind = self.a, self.a.GetTypeKind(llvm_type)
        # Only direct operands/results of the transport operations may use
        # pointer or floating lanes. Check before the cache, and never inherit
        # permission in an aggregate field, ABI type, or global initializer.
        if kind == 13 and not vector_transport and a.GetTypeKind(a.GetElementType(llvm_type)) != 8:
            self.reject("fixed vectors require positive length and supported integer lanes i1/i8/i16/i32/i64")
        if llvm_type in self.type_ids:
            return self.type_ids[llvm_type]
        ident = len(self.types)
        self.type_ids[llvm_type] = ident
        self.types.append(None)
        if kind == 0:
            result = {"kind": "void"}
        elif kind in {2, 3, 4, 5}:
            bits = {2: 32, 3: 64, 4: 80, 5: 128}[kind]
            expected_size, expected_alignment = {32: (4, 4), 64: (8, 8),
                                                 80: (16, 16), 128: (16, 16)}[bits]
            if bits == 80 and not (a.GetTarget(self.module) or b"" ).startswith(b"x86_64-"):
                self.reject("x87 extended80 requires the x86-64 ELF target profile")
            if (a.ABISizeOfType(self.layout, llvm_type), a.ABIAlignmentOfType(self.layout, llvm_type)) != (expected_size, expected_alignment):
                self.reject(f"floating-point f{bits} requires original ABI layout ({expected_size},{expected_alignment})")
            if a.StoreSizeOfType(self.layout, llvm_type) != (bits + 7) // 8:
                self.reject("floating-point significant-bit storage size disagrees with LLVM DataLayout")
            result = {"kind": "float", "bits": bits}
        elif kind == 8:
            bits = a.GetIntTypeWidth(llvm_type)
            if not (1 <= bits <= 64 or bits == 128):
                self.reject(f"unsupported integer width i{bits}")
            result = {"kind": "int", "bits": bits}
        elif kind == 12:
            space = a.GetPointerAddressSpace(llvm_type)
            if space != 0:
                self.reject(f"unsupported pointer address space {space}")
            result = {"kind": "pointer", "address_space": space}
        elif kind == 13:
            element, count = a.GetElementType(llvm_type), a.GetVectorSize(llvm_type)
            lane_kind = a.GetTypeKind(element)
            if lane_kind == 8:
                lane_bits = a.GetIntTypeWidth(element)
            else:
                lane_bits = {2: 32, 3: 64, 12: 64}.get(lane_kind)
            if not count or lane_bits not in {1, 8, 16, 32, 64}:
                self.reject("fixed vectors require positive length and supported integer lanes i1/i8/i16/i32/i64")
            store = (count * lane_bits + 7) // 8
            if (a.StoreSizeOfType(self.layout, llvm_type) != store
                    or a.ABISizeOfType(self.layout, llvm_type) < store):
                self.reject("fixed vector original significant-bit store/allocation layout disagrees")
            result = {"kind": "vector", "element": self.ty(element), "len": count}
        elif kind == 11:
            result = {"kind": "array", "element": self.ty(a.GetElementType(llvm_type)), "len": a.GetArrayLength2(llvm_type)}
        elif kind == 10:
            if a.IsOpaqueStruct(llvm_type):
                name = a.GetStructName(llvm_type)
                result = {"kind": "opaque_struct", "name": name.decode() if name else None}
            else:
                fields = (P * a.CountStructElementTypes(llvm_type))()
                a.GetStructElementTypes(llvm_type, fields)
                result = {"kind": "struct", "fields": [self.ty(field) for field in fields], "packed": bool(a.IsPackedStruct(llvm_type))}
        elif kind == 9:
            result = {"kind": "function", "signature": self.signature(llvm_type)}
        else:
            self.reject(f"unsupported LLVM type kind {kind} (half, bfloat, PPC128, scalable vector, token and target types require another lowering)")
        self.types[ident] = result
        return ident

    def contains_binary128(self, ty):
        pending, seen = [ty], set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            record = self.types[current]
            if record["kind"] == "float" and record["bits"] == 128:
                return True
            if record["kind"] == "struct":
                pending.extend(record["fields"])
            elif record["kind"] == "array":
                # Even zero-length first-class array types retain this contract.
                pending.append(record["element"])
        return False

    def scalar(self, llvm_type):
        ty = self.ty(llvm_type)
        if self.types[ty]["kind"] not in {"int", "float", "pointer"}:
            self.reject("aggregate SSA/call values are unsupported")
        return ty

    def value_type(self, llvm_type, *, vector_transport=False):
        """Preserve sized scalar or aggregate value types without ABI coercion."""
        kind = self.a.GetTypeKind(llvm_type)
        if kind in {10, 11, 13} and not self.a.TypeIsSized(llvm_type):
            self.reject("aggregate SSA requires a supported sized struct or array")
        ty = self.ty(llvm_type, vector_transport=vector_transport)
        if self.types[ty]["kind"] not in {"int", "float", "pointer", "struct", "array", "vector"}:
            self.reject("unsupported SSA value type")
        if kind == 13 and self.a.GetTypeKind(self.a.GetElementType(llvm_type)) != 8:
            self.refinements.add("fixed AS0 pointer and f32/f64 vectors retain ordered typed lanes in inserts, shuffles and ordinary stores; floating bitcasts retain original bits; no vector arithmetic or call ABI inferred")
        elif kind == 13:
            self.refinements.add("fixed integer vector SSA preserves typed lanes, partial poison/undef and lane order; source memory packs lane significant bits at lane_index*lane_bits, with exact store size distinct from allocation stride and original ABI alignment; vector C/fastcc call ABI remains separately unsupported except exact owned intrinsic declarations")
        if kind in {10, 11}:
            self.refinements.add("aggregate SSA retains original nested struct fields and array elements, typed poison/undef, PHI/select and element-wise freeze; padding is not an SSA field; memory lowering requires original DataLayout leaf offsets and allocation strides; native aggregate C/fastcc ABI classification remains mandatory")
        return ty

    def attribute_records(self, value, index, call=False):
        a = self.a
        count = (a.GetCallSiteAttributeCount if call else a.GetAttributeCountAtIndex)(value, index)
        attributes = (P * count)()
        (a.GetCallSiteAttributes if call else a.GetAttributesAtIndex)(value, index, attributes)
        return attributes

    def riscv_abi_features(self, text):
        if self.target_abi != "lp64d":
            return
        # This is a bounded compatibility check against the declared own
        # RV64GC execution profile, not reconstruction of the producer's CPU.
        # Pinned LLVM processes feature tokens in order: enabling sets implied
        # features; disabling clears their reverse dependents. D -> F -> Zicsr.
        d, e, uncertain = True, False, False
        for feature in text.split(","):
            if feature in {"+d", "+q", "+zcd", "+zve64d", "+v"}:
                d, uncertain = True, False
            elif feature in {"-d", "-f", "-zicsr"}:
                d, uncertain = False, False
            elif feature == "+e":
                e = True
            elif feature == "-e":
                e = False
            elif feature.startswith("+") and feature not in {"+f", "+zicsr"} and not d:
                # An unmodeled positive dependency may restore D. Do not
                # misdiagnose a verified but unsupported sequence as invalid.
                uncertain = True
        if e:
            self.reject("lp64d conflicts with the enabled E feature under the own RV64GC profile")
        if not d:
            if uncertain:
                self.reject("unsupported lp64d target-feature implication sequence under the own RV64GC profile")
            self.reject("lp64d requires enabled D/F/Zicsr features under the own RV64GC profile")
        self.refinements.add("lp64d target-feature ordering checked against the declared own RV64GC D/F/Zicsr-enabled, E-disabled execution profile; known implications retained, unknown restoring sequences remain unsupported; no original CPU normalization or ABI inference")

    def allocator_profile(self, value, call, intrinsic):
        a = self.a
        function_type = (a.GetCalledFunctionType if call else a.GlobalGetValueType)(value)
        convention = (a.GetInstructionCallConv if call else a.GetFunctionCallConv)(value)
        if intrinsic is not None or convention != 0 or a.IsFunctionVarArg(function_type):
            self.reject("allocator descriptions require an ordinary supported fixed C function or callsite")
        return function_type

    def allocator_description(self, value, index, name, payload, call):
        site = "callsite" if call else "function"
        if call:
            block, instruction = self.instruction_positions[value]
            position = f"parsed block {block} instruction {instruction}"
        else:
            position = f"parsed function {self.a.name(value)}"
        self.refinements.add(f"{self.symbol}: {site} attribute index {index}: validated allocator description {name}={payload}; {position}; original body, calls, arguments, memory effects and dependency symbols retained; no allocator substitution, elision, zeroing, purity, runtime value guard or provider closure inferred")
        self.refinements.add("allocator descriptions validated after pinned LLVM parsing and attribute normalization; input_sha256 binds the original bytes; exact parsed names, values and attribute positions retained without callee inheritance; allocptr pointer types and actual free/realloc effects are preserved")

    def control_effects(self, value, call=False):
        # Read only this raw site, never copy declaration effects into a call.
        effects = {}
        for attribute in self.attribute_records(value, 0xffffffff, call):
            if not self.a.IsEnumAttribute(attribute):
                continue
            name = self.attribute_names.get(self.a.GetEnumAttributeKind(attribute))
            if name in {"returns_twice", "noreturn"}:
                if self.a.GetEnumAttributeValue(attribute) != 0:
                    self.reject(f"{name} requires the exact zero-payload function control effect")
                effects[name] = True
        if effects:
            effects.setdefault("returns_twice", False)
        return effects

    AARCH64_PROTECTION_KEYS = {
        "branch-target-enforcement", "guarded-control-stack",
        "sign-return-address", "sign-return-address-key",
    }

    def aarch64_protection(self, value, call=False):
        """Preserve exactly this parsed function slot, without callee inheritance."""
        a, result = self.a, {}
        for attribute in self.attribute_records(value, 0xffffffff, call):
            if not a.IsStringAttribute(attribute):
                continue
            key = a.string(a.GetStringAttributeKind, attribute, U)
            if key not in self.AARCH64_PROTECTION_KEYS:
                continue
            text = a.string(a.GetStringAttributeValue, attribute, U)
            if (a.GetTarget(self.module) or b"").split(b"-")[0] != b"aarch64":
                self.reject("AArch64 branch protection requires the AArch64 target")
            field = key.replace("-", "_")
            if field in result:
                self.reject("duplicate AArch64 protection attribute")
            if key in {"branch-target-enforcement", "guarded-control-stack"}:
                if text != "":
                    self.reject(f"{key} requires the original empty presence attribute")
                result[field] = True
            elif key == "sign-return-address":
                if text not in {"none", "non-leaf", "all"}:
                    self.reject("unsupported AArch64 return-signing scope")
                result[field] = text.replace("-", "_")
            else:
                if text != "a_key":
                    self.reject("only A-key return signing is currently realized; B-key requires separate unwind admission")
                result[field] = text
        return result

    def stack_protector_signature(self, value, *, call=False):
        # An aggregate result can cause the ABI planner to pass a pointer
        # into our frame even when the LLVM function has no alloca.
        a = self.a
        signature = a.GetCalledFunctionType(value) if call else a.GlobalGetValueType(value)
        parameters = (P * a.CountParamTypes(signature))()
        a.GetParamTypes(signature, parameters)
        for index, ty in enumerate([a.GetReturnType(signature), *parameters]):
            kind = a.GetTypeKind(ty)
            if not ((index == 0 and kind == 0) or (kind == 8 and a.GetIntTypeWidth(ty) <= 64)
                    or (kind == 12 and a.GetPointerAddressSpace(ty) == 0)):
                self.reject("sspstrong requires scalar integer or pointer signatures")
            if any(a.IsTypeAttribute(attr) for attr in self.attribute_records(value, index, call)):
                self.reject("sspstrong does not support typed storage attributes")

    def record_callback(self, function, call, buffer_size):
        """Bind a single protected callback to the record fields and its loop backedge."""
        a = self.a
        body = a.GetInstructionParent(call)
        rows = list(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, body))
        signature = a.GetCalledFunctionType(call)
        owner = a.GlobalGetValueType(function)
        triple = a.GetTarget(self.module)
        if triple in (b"aarch64-unknown-linux-gnu", b"riscv64-unknown-linux-gnu"):
            # During the SSP scan no operations have been lowered yet. Reuse
            # the full contract for the first instruction of this very owner.
            read = a.GetFirstInstruction(a.GetFirstBasicBlock(function))
            intrinsic = a.GetCalledValue(read) if a.GetInstructionOpcode(read) == 45 else None
            if not intrinsic or not a.IsAFunction(intrinsic) or a.name(intrinsic) not in self.THREAD_POINTERS:
                self.reject("Linux record callback requires entry thread-pointer read")
            self.thread_pointer_contract(read, intrinsic, a.name(intrinsic))
        elif (triple != b"x86_64-unknown-linux-gnu" or len(self.x86_module_protection) != 2
                or a.GetDataLayoutStr(self.module) != (b"e-m:e-p270:32:32-p271:32:32-p272:64:64-"
                                                     b"i64:64-i128:128-f80:128-n8:16:32:64-S128")
                or self.source_abi_witness(function) not in (
                    None, {"target_cpu":"x86-64", "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"})):
            self.reject("sspstrong requires ordinary fixed direct calls or a protected record callback")
        if (self.record_callbacks or self.x86_callbacks or self.linux_callbacks or buffer_size != 8
                or self.tls_profile != self.TLS_PROFILE or self.linux_syscall_profile is not None
                or not self.has_strict_fp(function) or self.control_effects(function)
                or not any(a.IsEnumAttribute(attr) and a.GetEnumAttributeKind(attr) ==
                           a.GetEnumAttributeKindForName(b"nounwind", 8) and not a.GetEnumAttributeValue(attr)
                           for attr in self.attribute_records(function, 0xffffffff))
                or a.GetTypeKind(a.GetReturnType(owner)) != 0 or a.CountParamTypes(owner) != 2
                or a.GetTailCallKind(call) != 1 or a.GetInstructionCallConv(call)
                or a.GetNumOperandBundles(call) or a.GetNumArgOperands(call) != 1
                or a.IsFunctionVarArg(signature) or a.CountParamTypes(signature) != 1
                or a.GetTypeKind(a.GetReturnType(signature)) != 0
                or [a.GetInstructionOpcode(v) for v in rows] != [27, 29, 27, 45, 29, 27, 42, 2]):
            self.reject("sspstrong requires ordinary fixed direct calls or a protected record callback")
        scope = "x86" if triple == b"x86_64-unknown-linux-gnu" else "Linux"
        callee, address, arg, inst, next_address, next_value, cond, branch = rows
        record = a.GetOperand(callee, 0)
        ty = a.TypeOf(record)
        args = (P * 2)()
        a.GetParamTypes(owner, args)
        if (inst != call or a.GetTypeKind(ty) != 12 or a.GetPointerAddressSpace(ty)
                or list(args) != [ty, ty] or a.GetCalledValue(call) != callee
                or a.GetOperand(call, 0) != arg or not a.IsAInstruction(record)
                or a.GetInstructionOpcode(record) != 44 or a.CountIncoming(record) != 2):
            self.reject(f"invalid {scope} record callback operands")
        for slot, expected in ((0, set()), (1, {"noundef"}), (0xffffffff, {"nounwind", "strictfp"})):
            attrs = self.attribute_records(call, slot, True)
            if (len(attrs) != len(expected)
                    or any(not a.IsEnumAttribute(attr) or a.GetEnumAttributeValue(attr)
                           or self.attribute_names.get(a.GetEnumAttributeKind(attr)) not in expected for attr in attrs)):
                self.reject(f"invalid {scope} record callback attributes")
        debug = a.GetMDKindIDInContext(self.context, b"dbg", 3)
        tbaa = a.GetMDKindIDInContext(self.context, b"tbaa", 4)
        loop = a.GetMDKindIDInContext(self.context, b"llvm.loop", 9)
        for row in rows:
            allowed = (debug, tbaa) if row in (callee, arg, next_value) else (debug, loop) if row == branch else (debug,)
            count = S()
            entries = a.InstructionGetAllMetadataOtherThanDebugLoc(row, C.byref(count))
            try:
                if any(a.ValueMetadataEntriesGetKind(entries, i) not in allowed for i in range(count.value)):
                    self.reject(f"unexpected {scope} record callback metadata")
            finally:
                if entries:
                    a.DisposeValueMetadataEntries(entries)
        for load, pointer in ((callee, record), (arg, address), (next_value, next_address)):
            if (a.TypeOf(load) != ty or a.GetOperand(load, 0) != pointer
                    or a.GetVolatile(load) or a.GetOrdering(load) or a.GetAlignment(load) != 8):
                self.reject(f"invalid {scope} record callback load")
        for gep, expected in ((address, 8), (next_address, 24)):
            base = a.GetGEPSourceElementType(gep)
            if (a.GetTypeKind(base) != 8 or a.GetIntTypeWidth(base) != 8 or a.GetNumOperands(gep) != 2
                    or a.GetOperand(gep, 0) != record or a.GEPGetNoWrapFlags(gep) != 7):
                self.reject(f"invalid {scope} record callback address")
            index = a.GetOperand(gep, 1)
            if (not a.IsAConstantInt(index) or a.GetIntTypeWidth(a.TypeOf(index)) != 64
                    or a.ConstIntGetZExtValue(index) != expected):
                self.reject(f"invalid {scope} record callback field")
        header = a.GetInstructionParent(record)
        incoming = {a.GetIncomingBlock(record, i): a.GetIncomingValue(record, i) for i in range(2)}
        if (header == body or a.GetFirstInstruction(header) != record or len(incoming) != 2
                or incoming.get(body) != next_value
                or not all(a.IsAArgument(v) or a.IsAInstruction(v) for v in incoming.values())
                or a.GetICmpPredicate(cond) != 32 or a.GetICmpSameSign(cond)
                or a.GetOperand(cond, 0) != next_value or not a.IsNull(a.GetOperand(cond, 1))
                or a.GetNumSuccessors(branch) != 2 or a.GetCondition(branch) != cond
                or a.GetSuccessor(branch, 0) in (body, header) or a.GetSuccessor(branch, 1) != header):
            self.reject(f"invalid {scope} record callback loop")
        self.stack_protector_signature(call, call=True)
        self.record_callbacks[call] = dict(record=record, callee=callee, argument_address=address, argument=arg,
                                           next_address=next_address, next=next_value)

    def fixed_stack_protector(self, value, instructions, sizes):
        """Retain a guard obligation for one address-exposed fixed slot."""
        a = self.a
        slot = instructions[0]
        mask = self.linux_syscall_profile == "linux-user-raw-v1"
        if (sizes != ["8"] or self.tls_profile != self.TLS_PROFILE
                or self.atomic_profile or self.wide_volatile_profile
                or self.control_effects(value) or not a.IsAAllocaInst(slot)
                or a.GetPointerAddressSpace(a.TypeOf(slot)) or self.instruction_alignment(slot) != 8):
            self.reject("sspstrong storage requires the fixed Linux stack guard profile")
        count = a.GetOperand(slot, 0)
        if not a.IsAConstantInt(count) or a.GetIntTypeWidth(a.TypeOf(count)) > 64:
            self.reject("fixed stack guard requires a constant allocation count")
        message = a.PrintValueToString(slot)
        try:
            # LLVM-C exposes no accessor for these two storage flags.
            if not message or re.search(rb"\balloca\s+(?:inalloca|swifterror)\b", C.string_at(message)):
                self.reject("unsupported ABI-dependent alloca in fixed stack guard")
        finally:
            if message:
                a.DisposeMessage(message)
        allocated = a.GetAllocatedType(slot)
        self.ty(allocated)
        size = a.ABISizeOfType(self.layout, allocated) * self.bounded_integer(count)
        if not 0 < size < 1 << 64 or size % 8:
            self.reject("fixed stack guard requires a nonempty whole number of eight-byte words")
        markers, returns, exposed = [], [], False
        copies = calls = 0
        for ordinal, inst in enumerate(instructions[1:], 1):
            opcode = a.GetInstructionOpcode(inst)
            if opcode == 1:
                returns.append(ordinal)
            elif opcode == 45:
                callee = a.GetCalledValue(inst)
                if mask and a.IsAInlineAsm(callee) and self.signal_mask_shape(inst, callee):
                    self.stack_protector_signature(inst, call=True)
                    calls += 1
                    continue
                if (not a.IsAFunction(callee) or a.GetFirstBasicBlock(callee)
                        or a.GetPointerAddressSpace(a.TypeOf(callee)) or a.GetLinkage(callee)
                        or a.GetNumOperandBundles(inst) or a.GetTailCallKind(inst)
                        or a.GetCalledFunctionType(inst) != a.GlobalGetValueType(callee)
                        or a.GetFunctionCallConv(callee) or a.GetInstructionCallConv(inst)
                        or a.IsFunctionVarArg(a.GetCalledFunctionType(inst))
                        or self.control_effects(inst, call=True) or self.control_effects(callee)):
                    self.reject("fixed stack guard requires ordinary direct external C calls")
                self.stack_protector_signature(inst, call=True)
                self.stack_protector_signature(callee)
                args = [a.GetOperand(inst, i) for i in range(a.GetNumArgOperands(inst))]
                if mask and a.GetIntrinsicID(callee) and a.name(callee) == "llvm.memcpy.p0.p0.i64":
                    if (len(args) != 4 or args[0] != slot or not a.IsAConstantInt(args[2])
                            or self.bounded_integer(args[2]) != size or not a.IsNull(args[3])):
                        self.reject("signal mask requires a complete nonvolatile stack copy")
                    copies += 1
                elif a.GetIntrinsicID(callee):
                    if a.name(callee) not in self.LIFETIME_INTRINSICS or args != [slot]:
                        self.reject("fixed stack guard requires direct lifetime markers")
                    markers.append((ordinal, a.name(callee)))
                else:
                    exposed |= slot in args
            elif mask and opcode in {10, 23, 27, 28, 30, 32, 39, 46}:
                continue  # sub, and, load, store, trunc, sext, ptrtoint, select
            elif opcode not in {2, 42, 44}:  # br, icmp, phi
                self.reject("unsupported operation under fixed stack guard")
        if mask:
            if exposed or (copies, calls, size) != (1, 1, 128):
                self.reject("signal mask requires a fixed set, one copy and one raw call")
            exposed = True
        if (not exposed or len(returns) != 1 or markers != [
                (1, "llvm.lifetime.start.p0"), (returns[0] - 1, "llvm.lifetime.end.p0")]):
            self.reject("fixed stack guard requires an exposed allocation and a direct lifetime pair")
        # The first instruction follows the formal parameters in SSA numbering.
        guard = dict(profile="linux_glibc_fixed_v1", allocation=a.CountParams(value), bytes=size, alignment=8)
        self.stack_protection.append(dict(function=self.symbol, kind="sspstrong", buffer_size=8, guard=guard))
        self.refinements.add("Fixed stack guard retained. Platform guard storage and failure provider remain unresolved.")

    def verify_signal_mask_flow(self, function, fn, target):
        """Bind the set chosen by the original filter to the Linux argument registers."""
        def require(ok):
            if not ok:
                self.reject("unsupported guarded signal mask flow")

        arch = target["triple"].partition("-")[0]
        if arch == "x86_64":
            require(fn.get("source_abi") == dict(target_cpu="x86-64",
                                                target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"))
        else:
            require(self.lp64_linux_register_profile(function))
        ext = ["signext"] if arch == "riscv64" else []
        sig = fn["signature"]
        require(sig["param_attributes"] == [ext, [], []] and sig["result_attributes"] == ext)
        blocks = fn["blocks"]
        casts = {"x86_64": 2, "aarch64": 3, "riscv64": 3}[arch]
        require([len(b["instructions"]) for b in blocks] == [3, 3, 4, 7 + casts])
        start, check, copy, exit_block = blocks
        slot, _, null = start["instructions"]
        word, masked, empty = check["instructions"]
        transfer, local, filtered, store = copy["instructions"]
        chosen, *conversions, raw, status, failed, error, result, _ = exit_block["instructions"]

        def ref(row):
            value = row.get("result", row)
            require(value is not None)
            return dict(kind="value", id=value["id"])

        def integer(row, bits):
            return self.types[row["ty"]] == dict(kind="int", bits=bits)

        def literal(value, width, bits):
            return value.get("kind") == "int" and integer(value, width) and value["bits"] == str(bits)

        def match(row, op, **fields):
            item = row["operation"]
            require(item["op"] == op and all(item.get(k) == v for k, v in fields.items()))
            return item

        how, requested, previous = fn["params"]
        require(integer(how, 32))
        compare = match(null, "i_cmp", predicate="eq", lhs=ref(requested))
        require(compare["rhs"]["kind"] == "null")
        for block, cond, other in ((start, null, check), (check, empty, copy)):
            require(block["terminator"] == dict(op="branch", condition=ref(cond),
                                               on_true=exit_block["id"], on_false=other["id"]))
        require(copy["terminator"] == dict(op="jump", target=exit_block["id"]))
        # The original code tests signals 32 and 33 and clears only those
        # bits in the local copy. Reads and the final store use the first word.
        reserved = (1 << 31) | (1 << 32)
        for value, pointer, out, mask in ((word, requested, masked, reserved),
                                          (local, slot, filtered, (1 << 64) - 1 - reserved)):
            match(value, "load", pointer=ref(pointer), alignment=8, volatile=False)
            op = match(out, "binary", kind="and", flags=[], lhs=ref(value))
            require(literal(op["rhs"], 64, mask))
        require(literal(match(empty, "i_cmp", predicate="eq", lhs=ref(masked))["rhs"], 64, 0))
        match(transfer, "memory_copy", destination=ref(slot), source=ref(requested), destination_alignment=8,
              source_alignment=8, volatile=False, allow_overlap=False)
        match(store, "store", pointer=ref(slot), value=ref(filtered), alignment=8, volatile=False)
        incoming = match(chosen, "phi")["incoming"]
        require(len(incoming) == 3 and {e["block"]: e["value"] for e in incoming} == {
            start["id"]: compare["rhs"], check["id"]: ref(requested), copy["id"]: ref(slot)})
        mode, new, old, _ = match(raw, "linux_syscall")["arguments"]
        sources = [(old, "ptr_to_int", previous), (new, "ptr_to_int", chosen)]
        if arch == "x86_64":
            require(mode == ref(how))
        else:
            sources.append((mode, "s_ext", how))
        if arch == "riscv64":
            sources.reverse()
        for row, (dst, kind, src) in zip(conversions, sources, strict=True):
            match(row, "cast", kind=kind, value=ref(src))
            require(dst == ref(row))
        match(status, "cast", kind="trunc", value=ref(raw))
        compare = match(failed, "i_cmp", predicate="ugt", lhs=ref(status))
        require(literal(compare["rhs"], 32, (1 << 32) - 4096))
        sub = match(error, "binary", kind="sub", rhs=ref(status), flags=["nsw"])
        require(literal(sub["lhs"], 32, 0))
        match(result, "select", condition=ref(failed), on_true=ref(error), on_false=sub["lhs"])
        require(exit_block["terminator"] == dict(op="return", value=ref(result)))

    def fixed_stack_module(self, module, symbol_program, guards):
        target = module["target"]
        require_linux_lp64(target, "Fixed stack guards")
        mask = self.linux_syscall_profile == "linux-user-raw-v1"
        profiles = ("integer_linux_syscall_v1",) if mask else (None, "integer_only_v1")
        symbols = "versioned_aliases_v1" if mask else "undefined_symbols_v1"
        if (len(self.stack_protection) != 1 or (target.get("abi") == "lp64d" and not self.frame_abi_flag)
                or target.get("strict_fp_profile") not in profiles
                or module["globals"] or (not mask and module["aliases"]) or module["comdats"]
                or not symbol_program or symbol_program["profile"] != symbols):
            self.reject("unsupported fixed stack guard module")
        reserved = {"__stack_chk_guard", "__stack_chk_fail", "__stack_chk_fail_local"}
        for fn in module["functions"]:
            name = fn["name"]
            source = self.symbol_values[name]
            self.stack_protector_signature(source)
            if mask and fn["entry"] is not None:
                self.verify_signal_mask_flow(source, fn, target)
            marker = name in self.LIFETIME_INTRINSICS or (mask and name == "llvm.memcpy.p0.p0.i64")
            if (name in reserved or (not marker and not ordinary_elf_module_symbol(name))
                    or self.a.GetFunctionCallConv(source) or self.a.IsFunctionVarArg(self.a.GlobalGetValueType(source))
                    or fn.get("call_target_constraints") or fn.get("managed_method") or fn.get("exception_handling")
                    or fn["linkage"] != "external" or fn.get("control_effects")
                    or (fn["entry"] is not None) != (name == guards[0]["function"])):
                self.reject("unsupported fixed stack guard function or helper collision")
        related = [row["operation"] for row in symbol_program["statements"]
                   if reserved.intersection(row["operation"].values())]
        if related != [dict(kind="hidden", symbol="__stack_chk_fail_local"),
                       dict(kind="assign", alias="__stack_chk_fail", target="__stack_chk_fail_local")]:
            self.reject("fixed stack guard requires one hidden failure helper assignment")
        module["provenance"]["linux_stack_guard_function"] = guards[0]["function"]

    def stack_protector(self, value, attributes):
        """Preserve a supported fixed guard or retain the policy on storage-free definitions.

        LLVM 22.1.6 SSPLayoutAnalysis::requiresStackProtector walks all
        AllocaInsts for StackProtectStrong. Never apply this rule to a
        mandatory protector, or infer safe storage from an optimized path.
        """
        a = self.a
        if a.GetTarget(self.module) not in {b"x86_64-unknown-linux-gnu", b"aarch64-unknown-linux-gnu",
                                            b"riscv64-unknown-linux-gnu"}:
            self.reject("unsupported sspstrong target")
        sizes = [a.string(a.GetStringAttributeValue, attr, U) for attr in attributes
                 if a.IsStringAttribute(attr)
                 and a.string(a.GetStringAttributeKind, attr, U) == "stack-protector-buffer-size"]
        if len(sizes) != 1 or not re.fullmatch("[1-9][0-9]{0,9}", sizes[0]) or int(sizes[0]) > 0xffffffff:
            self.reject("sspstrong requires an explicit canonical positive u32 stack-protector-buffer-size")
        if (a.GetFunctionCallConv(value) != 0 or a.IsFunctionVarArg(a.GlobalGetValueType(value))
                or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.HasPersonalityFn(value) or self.control_effects(value).get("returns_twice")):
            self.reject("sspstrong requires a fixed ordinary C definition")
        self.stack_protector_signature(value)
        first = a.GetFirstInstruction(a.GetFirstBasicBlock(value))
        if first and a.IsAAllocaInst(first):
            instructions = [inst for block in a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, value)
                            for inst in a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block)]
            return self.fixed_stack_protector(value, instructions, sizes)
        for block in a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, value):
            for inst in a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block):
                if a.IsAAllocaInst(inst):
                    self.reject("sspstrong storage requires stack guard lowering")
                opcode = a.GetInstructionOpcode(inst)
                if opcode in {4, 5, 67}:
                    self.reject("unsupported sspstrong indirect or exceptional transfer")
                if opcode == 45:
                    callee = a.GetCalledValue(inst)
                    if a.IsAInlineAsm(callee) and self.frame_stack_read(value, inst, callee, attributes):
                        continue
                    if a.IsAInlineAsm(callee) and self.pointer_rotate_candidate(inst, callee):
                        # This one exact register operation introduces neither
                        # a call boundary nor addressable stack storage.
                        self.pointer_rotate_contract(inst, callee)
                        continue
                    if (a.IsAInlineAsm(callee) and self.linux_syscall_profile == "linux-user-raw-v1"
                            and self.x86_futex_shape(inst, callee)):
                        # No source stack storage or call frame. The full
                        # InlineAsm and attribute contract is checked on import.
                        self.stack_protector_signature(inst, call=True)
                        continue
                    if a.IsAFunction(callee) and a.GetIntrinsicID(callee):
                        # These become typed operations without a call frame.
                        # Import rechecks the full signatures and operands.
                        name = a.name(callee)
                        if name in self.MINMAX_INTRINSICS:
                            self.minmax_identity(callee, name)
                        elif name in self.THREAD_POINTERS:
                            # No call frame or addressable stack slot.
                            self.thread_pointer_contract(inst, callee, name)
                            continue
                        elif name == "llvm.frameaddress.p0":
                            self.frame_address(value, inst, callee)
                        elif name == "llvm.threadlocal.address.p0" and self.tls_profile == self.TLS_PROFILE:
                            family = b"llvm.threadlocal.address"
                            if (a.GetIntrinsicID(callee) != a.LookupIntrinsicID(family, len(family))
                                    or a.GetLinkage(callee) or a.GetFirstBasicBlock(callee)):
                                self.reject("invalid TLS intrinsic in sspstrong definition")
                        else:
                            self.reject("unsupported intrinsic in sspstrong definition")
                    if a.IsAInstruction(callee):
                        self.record_callback(value, inst, int(sizes[0]))
                        continue
                    if (not a.IsAFunction(callee)
                            or a.GetPointerAddressSpace(a.TypeOf(callee)) != 0 or a.GetNumOperandBundles(inst)
                            or a.GetCalledFunctionType(inst) != a.GlobalGetValueType(callee)
                            or a.GetFunctionCallConv(callee) != 0
                            or a.GetInstructionCallConv(inst) != 0 or a.IsFunctionVarArg(a.GetCalledFunctionType(inst))
                            or self.control_effects(inst, call=True).get("returns_twice")
                            or self.control_effects(callee).get("returns_twice")):
                        self.reject("sspstrong requires ordinary fixed direct calls")
                    self.stack_protector_signature(inst, call=True)
                    self.stack_protector_signature(callee)
        self.stack_protection.append({"function": self.symbol, "kind": "sspstrong", "buffer_size": int(sizes[0])})
        self.refinements.add(f"{self.symbol}: retained sspstrong with stack-protector-buffer-size={sizes[0]}. "
                             "All original blocks lack alloca storage. The verifier checks the imported body again.")

    def attrs(self, value, index, call=False, intrinsic=None, attribute_type=None, *, byval=False):
        a = self.a
        attributes = list(self.attribute_records(value, index, call))
        protected = any(a.IsEnumAttribute(attr) and self.attribute_names.get(a.GetEnumAttributeKind(attr))
                        == "sspstrong" for attr in attributes)
        preserved = []
        for attribute in attributes:
            if a.IsStringAttribute(attribute):
                key = a.string(a.GetStringAttributeKind, attribute, U)
                text = a.string(a.GetStringAttributeValue, attribute, U)
                if key == "stack-protector-buffer-size" and protected:
                    continue  # Validated and retained by stack_protector.
                if key in self.AARCH64_PROTECTION_KEYS:
                    if index != 0xffffffff:
                        self.reject("AArch64 protection requires the function attribute slot")
                    self.aarch64_protection(value, call)
                    continue
                if key in {"alloc-family", "alloc-variant-zeroed"}:
                    self.allocator_profile(value, call, intrinsic)
                    if index != 0xffffffff or not text or "\0" in text:
                        self.reject(f"{key} requires a nonempty ordinary function-slot string description without NUL")
                    self.allocator_description(value, index, key, repr(text), call)
                    if key == "alloc-variant-zeroed":
                        # LLVM verifies a present Function's compatible family,
                        # zeroed kind and exact type. An absent alternative is
                        # valid: no optimization here chooses or calls it.
                        self.refinements.add(f"{self.symbol}: alloc-variant-zeroed={text!r} remains an optional optimizer alternative; no function, dependency, call or zero-fill is synthesized from this hint")
                    continue
                # Tuning preferences cannot introduce an ABI/security contract.
                if key in {"target-cpu", "tune-cpu", "target-features"} and index == 0xffffffff:
                    if key == "target-features":
                        self.riscv_abi_features(text)
                    disposition = "retained in original function source ABI witness" if not call and key in {"target-cpu", "target-features"} else "erased tuning preference"
                    self.refinements.add(f"{disposition}: {key}={text}; no target intrinsic lowering or C/fastcc equivalence inferred")
                    continue
                if index == 0xffffffff and (
                    (key == "min-legal-vector-width" and text == "0")
                    or (key == "no-trapping-math" and text in {"true", "false"})
                    or (key == "stack-protector-buffer-size" and text.isdecimal())
                    or (key == "frame-pointer" and text in {"none", "non-leaf", "all", "non-leaf-no-reserve"})
                    or (key == "no-builtins" and text == "")
                    or (key == "probe-stack" and text == "inline-asm")
                ):
                    if key == "probe-stack":
                        self.refinements.add("required own-emitter guard-page stack probing; frontend probe-stack=inline-asm is not imported machine code")
                    elif key == "frame-pointer":
                        self.refinements.add(f"re-lowered frame-pointer={text}; own emitters preserve a frame pointer in every function")
                    else:
                        self.refinements.add(f"erased scalar codegen preference {key}={text}; no FP/vector/stack-protector operation")
                    continue
                self.reject(f"unsupported string attribute {key}={text}")
            kind = a.GetEnumAttributeKind(attribute)
            name = self.attribute_names.get(kind)
            if (call and value in self.x86_atomic_locations and
                    (index, name) in ((1, "elementtype"), (1, "nonnull"), (2, "range"), (3, "range"))):
                # x86_inline_atomic checks the exact typed payloads and retains them.
                continue
            if byval and name in {"byval", "align"}:
                # Both fields belong to this slot's typed argument storage.
                # In particular, align cannot be erased as a pointer hint.
                continue
            if name == "sspstrong":
                if (call or index != 0xffffffff or intrinsic or not a.IsEnumAttribute(attribute)
                        or a.GetEnumAttributeValue(attribute) != 0 or not a.GetFirstBasicBlock(value)):
                    self.reject("unsupported attribute kind sspstrong outside a definition's function slot")
                self.stack_protector(value, attributes)
                continue
            if name == "strictfp":
                if (index != 0xffffffff or not a.IsEnumAttribute(attribute)
                        or a.GetEnumAttributeValue(attribute) != 0):
                    self.reject("strictfp requires an enum-zero function-slot attribute")
                site = "callsite" if call else "function"
                self.strict_fp_sites.add((self.symbol, site, index))
                if self.linux_syscall_profile is not None:
                    self.refinements.add("strictfp-integer-linux-syscall-v1: separately audited ordered opaque Linux operation allowed; original provider effects and ambient FP state remain external obligations; not integer_only_v1 ASM admission")
                realization = f"{self.symbol}: strictfp-integer-v1 {site} attribute index {index}: preserve ambient floating-point rounding/control and exception state through independently audited integer/pointer operations; retain ordered original calls and their provider effects; no floating SSA/ABI, constrained operation, vector execution or inline assembly admitted; no floating operation or fixed rounding introduced; dependency providers remain separate obligations"
                if self.linux_syscall_profile is not None:
                    realization = realization.replace("strictfp-integer-v1", "strictfp-integer-linux-syscall-v1").replace("or inline assembly admitted", "admitted; only the explicit Linux raw-syscall operation has an independently audited opaque-provider realization")
                self.refinements.add(realization)
                continue
            pointer_indices = {1} if intrinsic and intrinsic.startswith("llvm.memset.") else {1, 2}
            if intrinsic == "llvm.threadlocal.address.p0" and name == "align":
                if (not a.IsEnumAttribute(attribute) or index not in {0, 1}
                        or attribute_type is None or a.GetTypeKind(attribute_type) != 12
                        or a.GetPointerAddressSpace(attribute_type) != 0):
                    self.reject("TLS intrinsic align requires an AS0 pointer return or its sole fixed parameter")
                payload = a.GetEnumAttributeValue(attribute)
                if not payload or payload > 1 << 32 or payload & (payload - 1):
                    self.reject("TLS intrinsic pointer alignment must be a positive power of two, at most 2^32")
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} attribute index {index}: erased TLS intrinsic pointer promise align={payload}; original current-thread address operation, global identity, source storage alignment and all memory operations retained; no memory alignment/effect, provider binding or optimization inferred")
                self.refinements.add("TLS intrinsic pointer alignment promises validated after pinned LLVM parsing and attribute normalization; input_sha256 binds the original bytes; no declaration-to-callsite inheritance")
            elif intrinsic == "llvm.ptrmask.p0.i64" and name == "align":
                if (not a.IsEnumAttribute(attribute) or not call or index != 0
                        or attribute_type is None or a.GetTypeKind(attribute_type) != 12
                        or a.GetPointerAddressSpace(attribute_type) != 0):
                    self.reject("ptrmask alignment currently requires its call-result integral AS0 pointer; input/declaration alignment promises need separate proof or constraint transport")
                payload = a.GetEnumAttributeValue(attribute)
                if not payload or payload > 1 << 32 or payload & (payload - 1):
                    self.reject("ptrmask pointer alignment must be a positive power of two, at most 2^32")
                if a.GetNumArgOperands(value) != 2:
                    self.reject("ptrmask alignment proof requires the exact two original arguments")
                mask = a.GetOperand(value, 1)
                if a.GetTypeKind(a.TypeOf(mask)) != 8 or a.GetIntTypeWidth(a.TypeOf(mask)) != 64:
                    self.reject("ptrmask alignment proof requires the exact original i64 mask")
                if payload > 1:
                    if not a.IsAConstantInt(mask):
                        self.reject("ptrmask return alignment is unproved for a variable mask; general constraint transport is unsupported")
                    if self.bounded_integer(mask) & (payload - 1):
                        self.reject("ptrmask constant mask does not prove the original return alignment")
                self.refinements.add(f"{self.symbol}: callsite attribute index 0: retained ptrmask return_alignment={payload}; proved cleared low address bits by literal i64 mask & (alignment-1)==0, or vacuous alignment1; exact original pointer, mask, result and underlying object/provenance retained; independently checked typed constraint, no storage/byval alignment, stronger memory access, callee inheritance or runtime guard inferred")
                self.refinements.add("original LLVM ptrmask call-return alignment is explicit NativeModule constraint transport, not unconditional promise erasure; pinned LLVM22 parsing/normalization and input_sha256 retain original source identity; unproved masks and input pointer promises remain unsupported")
            elif (intrinsic in self.MEMORY_INTRINSICS and index in pointer_indices
                    and name in {"align", "dereferenceable", "dereferenceable_or_null"}
                    and a.IsEnumAttribute(attribute)):
                payload = a.GetEnumAttributeValue(attribute)
                if name == "align" and (not payload or payload > 1 << 32 or payload & (payload - 1)):
                    self.reject("memory intrinsic pointer alignment must be a positive power of two, at most 2^32")
                self.refinements.add(f"{self.symbol}: {intrinsic} pointer index {index}: {name}={payload} validated; own memory operations retain callsite alignment and do not optimize using pointer assumptions")
            elif intrinsic is None and name in {"align", "dereferenceable", "dereferenceable_or_null"}:
                if (not a.IsEnumAttribute(attribute) or index == 0xffffffff
                        or attribute_type is None or a.GetTypeKind(attribute_type) != 12
                        or a.GetPointerAddressSpace(attribute_type) != 0):
                    self.reject(f"{name} requires an integral AS0 pointer result or fixed parameter")
                payload = a.GetEnumAttributeValue(attribute)
                if name == "align":
                    if not payload or payload > 1 << 32 or payload & (payload - 1):
                        self.reject("pointer alignment must be a positive power of two, at most 2^32")
                elif not payload:
                    self.reject(f"{name} requires a positive uint64 byte count")
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} attribute index {index}: erased pointer promise {name}={payload}; no native optimization, runtime guard, allocation or speculative memory access assumes this promise")
                self.refinements.add("pointer promises validated after pinned LLVM parsing and attribute normalization; input_sha256 binds the original bytes")
            elif (name == "sret" and intrinsic is None and index in {1, 2}
                    and a.IsTypeAttribute(attribute)):
                # signature() validates the complete return-storage contract
                # and records the actual type payload independently of scalar
                # extension attributes. Never erase or infer this ABI feature.
                continue
            elif name == "writable":
                if (not a.IsEnumAttribute(attribute) or index in {0, 0xffffffff}
                        or attribute_type is None or a.GetTypeKind(attribute_type) != 12
                        or a.GetPointerAddressSpace(attribute_type) != 0
                        or a.GetEnumAttributeValue(attribute) != 0):
                    self.reject("writable requires an integral AS0 pointer fixed parameter/call argument with enum payload zero")
                extents = []
                for paired in attributes:
                    if a.IsEnumAttribute(paired):
                        paired_name = self.attribute_names.get(a.GetEnumAttributeKind(paired))
                        if paired_name in {"dereferenceable", "dereferenceable_or_null"}:
                            condition = " if nonnull" if paired_name == "dereferenceable_or_null" else ""
                            extents.append(f"{paired_name}={a.GetEnumAttributeValue(paired)}{condition}")
                prefix = ", ".join(sorted(extents)) or "no explicit dereferenceable prefix"
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} attribute index {index}: validated writable=0 entry-only memory permission ({prefix}); original calls, loads and stores retained; no entry access, speculative store, runtime guard, allocation or lifetime-wide writability inferred")
                self.refinements.add("writable entry permissions are an explicit defined-behavior refinement under nonoptimizing lowering, not an ABI extension; validated after pinned LLVM parsing and normalization; input_sha256 binds the original bytes")
            elif name == "returned":
                if (not a.IsEnumAttribute(attribute) or index in {0, 0xffffffff}
                        or attribute_type is None or a.GetTypeKind(attribute_type) not in {8, 12}
                        or a.GetEnumAttributeValue(attribute) != 0):
                    self.reject("returned requires a supported scalar fixed parameter/call argument with enum payload zero")
                function_type = (a.GetCalledFunctionType if call else a.GlobalGetValueType)(value)
                count = a.CountParamTypes(function_type)
                if index > count or attribute_type != a.GetReturnType(function_type):
                    self.reject("returned requires the exact same supported scalar argument and result type")
                returned_count = sum(
                    a.IsEnumAttribute(candidate)
                    and self.attribute_names.get(a.GetEnumAttributeKind(candidate)) == "returned"
                    for parameter in range(1, count + 1)
                    for candidate in self.attribute_records(value, parameter, call))
                if returned_count != 1:
                    self.reject("returned requires exactly one annotated fixed parameter")
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} attribute index {index}: validated returned=0 with exact result type {self.types[self.ty(attribute_type)]}; actual body, calls and result operands retained; no argument substitution, call removal or return-register optimization")
                self.refinements.add("returned is an optional independently validated function/callsite semantic hint under the nonoptimizing C profile; signext/zeroext ABI attributes remain exact; pinned LLVM normalization and input_sha256 bind the original contract")
            elif name == "builtin":
                if (not call or index != 0xffffffff or intrinsic is not None
                        or not a.IsEnumAttribute(attribute) or a.GetEnumAttributeValue(attribute) != 0):
                    self.reject("builtin requires an ordinary direct-call function attribute with enum payload zero")
                callee = a.GetCalledValue(value)
                if not a.IsAFunction(callee) or a.GetIntrinsicID(callee):
                    self.reject("builtin requires an actual direct function callee, not an alias, indirect call or intrinsic")
                nobuiltin = [candidate for candidate in self.attribute_records(callee, 0xffffffff)
                             if a.IsEnumAttribute(candidate)
                             and self.attribute_names.get(a.GetEnumAttributeKind(candidate)) == "nobuiltin"]
                if len(nobuiltin) != 1 or a.GetEnumAttributeValue(nobuiltin[0]) != 0:
                    self.reject("builtin requires the actual direct callee's nobuiltin enum attribute with payload zero")
                self.refinements.add(f"{self.symbol}: callsite function attribute index 4294967295: validated builtin=0 direct callee {a.name(callee)} with underlying nobuiltin=0; original ordinary call, body, side effects and dependency symbol retained; no builtin replacement or intrinsic admission")
                self.refinements.add("builtin recognition permission is ignored by nonoptimizing lowering only after explicit direct-callee validation; input_sha256 binds the original function/callsite contract")
            elif name in {"readnone", "dead_on_unwind"}:
                if (not a.IsEnumAttribute(attribute) or index in {0, 0xffffffff}
                        or attribute_type is None or a.GetTypeKind(attribute_type) != 12
                        or a.GetPointerAddressSpace(attribute_type) != 0
                        or a.GetEnumAttributeValue(attribute) != 0):
                    self.reject(f"{name} requires a pointer parameter/call argument with enum payload zero")
                site = "callsite" if call else "function"
                consequence = ("no native optimization or function purity is inferred" if name == "readnone"
                               else "no unwind-path optimization or exception-handling support is inferred")
                self.refinements.add(f"{self.symbol}: {site} attribute index {index}: erased optimization assumption {name}=0; all calls, loads and stores retained; {consequence}")
                self.refinements.add("optimizer promises validated after pinned LLVM parsing and attribute normalization; input_sha256 binds the original bytes")
            elif name == "allocsize":
                if (not a.IsEnumAttribute(attribute) or index != 0xffffffff
                        or intrinsic is not None):
                    self.reject("allocsize requires an ordinary function or callsite function integer attribute")
                function_type = (a.GetCalledFunctionType if call else a.GlobalGetValueType)(value)
                result_type = a.GetReturnType(function_type)
                convention = (a.GetInstructionCallConv if call else a.GetFunctionCallConv)(value)
                if (a.IsFunctionVarArg(function_type) or convention != 0
                        or a.GetTypeKind(result_type) != 12
                        or a.GetPointerAddressSpace(result_type) != 0):
                    self.reject("allocsize requires the supported fixed C profile with an AS0 pointer result")
                # Integer attributes retain the full uint64 payload, including
                # zero. LLVM packs ordered uint32 indices, with low FFFFFFFF
                # denoting absence; text/bitcode normalization is authoritative.
                payload = a.GetEnumAttributeValue(attribute)
                element = payload >> 32
                count_index = payload & 0xffffffff
                count_index = None if count_index == 0xffffffff else count_index
                if count_index == element:
                    self.reject("allocsize duplicate indices are unsupported by the own fixed C profile")
                count = a.CountParamTypes(function_type)
                params = (P * count)()
                a.GetParamTypes(function_type, params)
                indices = [element] + ([] if count_index is None else [count_index])
                for parameter in indices:
                    if (parameter >= count or a.GetTypeKind(params[parameter]) != 8
                            or not 1 <= a.GetIntTypeWidth(params[parameter]) <= 64):
                        self.reject("allocsize indices require fixed scalar integer parameters of width 1..64")
                site = "callsite" if call else "function"
                number = "absent" if count_index is None else str(count_index)
                self.refinements.add(f"{self.symbol}: {site} attribute index {index}: validated allocsize raw={payload}, element_index={element}, count_index={number}; original body, calls, memory effects, null results and dependency symbols retained; no allocation, zeroing, product computation, runtime guard, trap, purity or nonnull assumption is introduced")
                self.refinements.add("allocsize is an optional allocator-size hint validated after pinned LLVM parsing and integer-attribute normalization; input_sha256 binds the original bytes; raw uint64 and ordered decoded indices retained without callee inheritance or allocator rewriting")
            elif name in {"allocalign", "allocptr"}:
                function_type = self.allocator_profile(value, call, intrinsic)
                if (not a.IsEnumAttribute(attribute) or a.GetEnumAttributeValue(attribute) != 0
                        or not 1 <= index <= a.CountParamTypes(function_type)
                        or attribute_type is None):
                    self.reject(f"{name} requires an enum-zero attribute on an ordinary fixed parameter or call argument")
                kind = a.GetTypeKind(attribute_type)
                if name == "allocalign":
                    if kind != 8 or not 1 <= a.GetIntTypeWidth(attribute_type) <= 64:
                        self.reject("allocalign requires a scalar integer parameter of width 1..64")
                elif kind != 12 or a.GetPointerAddressSpace(attribute_type) != 0:
                    self.reject("allocptr requires an AS0 scalar pointer parameter")
                self.allocator_description(value, index, name, 0, call)
            elif name == "allockind":
                if not a.IsEnumAttribute(attribute) or index != 0xffffffff:
                    self.reject("allockind requires a function or callsite function attribute")
                function_type = self.allocator_profile(value, call, intrinsic)
                payload = a.GetEnumAttributeValue(attribute)
                # Pinned LLVM22 Attributes.h AllocFnKind: these are the six
                # documented bits, not a permissive guessed integer mask.
                alloc, realloc, free, uninitialized, zeroed, aligned = 1, 2, 4, 8, 16, 32
                primary, modifiers = alloc | realloc | free, uninitialized | zeroed | aligned
                base = payload & primary
                if (payload & ~(primary | modifiers) or base not in {alloc, realloc, free}
                        or (payload & (uninitialized | zeroed)) == (uninitialized | zeroed)
                        or (base == free and payload & modifiers)):
                    self.reject(f"unsupported allockind payload {payload}; requires one allocation kind and compatible modifiers")
                if base == free and a.GetTypeKind(a.GetReturnType(function_type)) != 0:
                    self.reject("allockind free requires a void result")
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} attribute index {index}: erased allocator description allockind={payload}; original body, calls and dependency symbols retained; no allocator substitution, purity or native optimization assumes this description")
                self.refinements.add("optimizer promises validated after pinned LLVM parsing and attribute normalization; input_sha256 binds the original bytes")
                self.allocator_description(value, index, name, payload, call)
            elif (intrinsic in self.OVERFLOW_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} nocreateundeforpoison=0 realized by the exact owned integer-overflow operation; defined integer operands yield a defined wrapped result and overflow bit; input poison/undef remain represented; no ordinary function purity or optimization inferred")
            elif (intrinsic in self.MINMAX_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} nocreateundeforpoison=0 realized by the exact owned integer-min/max operation; defined integer operands select a defined original-width input; input poison/undef remain represented; no input noundef, ordinary function purity or optimization inferred")
            elif (intrinsic in self.INTEGER_FUNNEL_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                self.refinements.add(f"{self.symbol}: exact scalar funnel-shift nocreateundeforpoison=0 promise realized by normalized in-range shifts for defined inputs; no ordinary-function promise or attribute erasure inferred")
            elif (intrinsic in self.INTEGER_BYTE_SWAP_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                self.refinements.add(f"{self.symbol}: scalar byte-swap nocreateundeforpoison=0 realized by a byte permutation with in-range shifts; no ordinary-function promise or blanket attribute erasure inferred")
            elif (intrinsic in self.INTEGER_POPULATION_COUNT_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} nocreateundeforpoison=0 realized by the exact owned scalar population-count operation; defined i32/i64 bits yield a defined same-width count from zero through the operand width; original poison/undef operands remain represented; no input noundef, ordinary-function purity or optimization inferred")
            elif (intrinsic in self.FLOAT_INTEGRAL_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                self.refinements.add(f"{self.symbol}: exact scalar rounding nocreateundeforpoison=0 promise realized by defined bit operations with all shift counts in range; no input noundef or ordinary-function promise inferred")
            elif (intrinsic in self.THREE_WAY_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                self.refinements.add(f"{intrinsic}: nocreateundeforpoison=0 realized by total integer comparisons and constant selections on defined operands. No noundef assumption.")
            elif (intrinsic in self.INTEGER_SATURATING_SUB_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} exact scalar unsigned-saturating subtraction creates no undef/poison from defined inputs; per-source-argument freeze is an explicit permitted stable undef/poison refinement, not poison equivalence or assumed noundef; no ordinary-function promise inferred")
            elif (intrinsic in self.FLOAT_ABS_INTRINSICS and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                # llvmorg-22.1.6 LangRef: defined arguments produce a defined
                # result before return attributes. Exact sign-bit clearing
                # realizes this promise without inferring ordinary purity.
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} nocreateundeforpoison=0 realized by the exact owned scalar-fabs sign-bit clear; defined operand bits yield a defined same-format result; input poison/undef and all fast-math flags remain represented; no input noundef, ordinary function purity or optimization inferred")
            elif (intrinsic == self.POINTER_MASK_INTRINSIC and name == "nocreateundeforpoison"
                    and index == 0xffffffff and a.IsEnumAttribute(attribute)
                    and a.GetEnumAttributeValue(attribute) == 0):
                self.refinements.add(f"{self.symbol}: exact scalar pointer-mask nocreateundeforpoison promise realized for defined pointer/mask inputs; original underlying-object provenance and input poison/undef retained; no ordinary function purity or integer pointer reconstruction inferred")
            elif (intrinsic == "llvm.frameaddress.p0" and name == "immarg" and index == 1
                    and not call and a.IsEnumAttribute(attribute) and a.GetEnumAttributeValue(attribute) == 0):
                self.refinements.add("frameaddress constant depth is zero in a protected Linux sibling forwarder")
            elif (intrinsic in self.INTEGER_UNARY_INTRINSICS and name == "immarg" and index == 2
                    and not call and a.IsEnumAttribute(attribute) and a.GetEnumAttributeValue(attribute) == 0):
                if intrinsic.startswith("llvm.cttz."):
                    self.refinements.add(f"{intrinsic}: original constant i1 immarg recorded at each source site. Zero yields the width, exactly for false and as a permitted poison refinement for true.")
                    continue
                self.refinements.add(f"{intrinsic}: original second-argument immarg retained as an exact constant i1 poison-control field on every owned operation")
            elif (intrinsic in self.MEMORY_INTRINSICS and name == "immarg" and index == 4
                    and not call and a.IsEnumAttribute(attribute) and a.GetEnumAttributeValue(attribute) == 0):
                self.refinements.add(f"{intrinsic}: volatile immarg contract retained by validating every direct call's constant i1 operand")
            elif name == "uwtable" and a.IsEnumAttribute(attribute):
                level = a.GetEnumAttributeValue(attribute)
                if (index != 0xffffffff or call or level not in {1, 2}
                        or intrinsic is not None):
                    self.reject(f"unsupported uwtable attribute level {level} at index {index}; requires an ordinary function declaration or definition, Sync/Async level and no callsite contract")
                level_name = "Sync" if level == 1 else "Async"
                if a.GetFirstBasicBlock(value):
                    self.refinements.add(f"{self.symbol}: realized function uwtable={level} ({level_name}) with required own-emitter instruction-precise DWARF unwind tables; external provider unwind realization and EH services are not inferred")
                else:
                    self.refinements.add(f"{self.symbol}: retained ordinary declaration uwtable={level} ({level_name}) at function attribute index 4294967295; no function body or consumer unwind-table entry emitted; source declaration, calls and dependencies retained; own native definitions emit instruction-precise CFI, external provider unwind realization and EH services are not inferred")
                self.refinements.add("UWTable attributes validated after pinned LLVM parsing and attribute normalization; input_sha256 binds the original bytes")
            elif name == "dead_on_return":
                argument_count = (a.GetNumArgOperands(value) if call else
                                  a.CountParamTypes(a.GlobalGetValueType(value)))
                if (not 1 <= index <= argument_count or attribute_type is None
                        or a.GetTypeKind(attribute_type) != 12
                        or a.GetPointerAddressSpace(attribute_type) != 0
                        or not a.IsEnumAttribute(attribute)
                        or a.GetEnumAttributeValue(attribute) != 0):
                    self.reject("dead_on_return requires an exact zero-payload AS0 pointer-argument promise")
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} argument index {index}: validated dead_on_return=0 from LLVM22.1.6; erased the poison-on-normal-or-unwind-return memory promise while retaining every original call, memory operation and operand; no synthesized poison, store elimination, aliasing assumption, ABI adaptation or hidden copy; original input_sha256 binds the attribute bytes")
            elif name in {"signext", "zeroext"} and index != 0xffffffff:
                preserved.append(name)
            elif name in {"returns_twice", "noreturn"}:
                if (index != 0xffffffff or not a.IsEnumAttribute(attribute)
                        or a.GetEnumAttributeValue(attribute) != 0):
                    self.reject(f"{name} requires the exact zero-payload function control effect")
                if name == "returns_twice":
                    self.refinements.add(f"{self.symbol}: raw {'callsite' if call else 'function'} returns_twice control effect retained explicitly; no attribute erasure, native frame or original jump-provider qualification")
                else:
                    self.refinements.add(f"{self.symbol}: raw {'callsite' if call else 'function'} noreturn promises no normal return. Ordinary calls and invokes keep the raw site separately from declarations. No unwind, nonlocal transfer or provider identity inferred.")
            elif name in self.ERASED and a.IsEnumAttribute(attribute):
                self.refinements.add(f"{self.symbol}: attribute index {index}: erased optimization assumption {name}={a.GetEnumAttributeValue(attribute)}")
            elif name in self.ERASED_RESTRICTIONS:
                if (name == "range" and call and self.linux_syscall_profile is not None
                        and a.IsAInlineAsm(a.GetCalledValue(value))):
                    # Signature storage is unchanged; the complete typed
                    # payload is proved and retained by linux_syscall_source.
                    continue
                self.refinements.add(f"{self.symbol}: attribute index {index}: erased {name} restriction payload; no native optimization assumes it")
            else:
                self.reject(f"unsupported attribute kind {kind} at index {index}")
        return sorted(preserved)

    def byval_parameter(self, parameter, parameter_type, attribute, attributes, call):
        a = self.a
        kind = a.GetEnumAttributeKind(attribute)
        unsupported = f"unsupported attribute kind {kind} at index {parameter + 1}: byval"
        if (not a.IsTypeAttribute(attribute) or a.GetTypeKind(parameter_type) != 12
                or a.GetPointerAddressSpace(parameter_type) != 0):
            self.reject(f"{unsupported} requires a typed AS0 pointer parameter")
        payload = a.GetTypeAttributeValue(attribute)
        if not payload or a.GetTypeKind(payload) not in {10, 11} or not a.TypeIsSized(payload):
            self.reject(f"{unsupported} requires a sized struct or array")
        alignments = [a.GetEnumAttributeValue(item) for item in attributes if a.IsEnumAttribute(item)
                      and self.attribute_names.get(a.GetEnumAttributeKind(item)) == "align"]
        if alignments not in ([8], [16]):
            self.reject(f"{unsupported} requires explicit align 8 or 16")
        alignment = alignments[0]
        # Use the module's type graph, including arrays' element types. Reject
        # unsupported nested types before asking LLVM for a fixed byte size.
        ty = self.ty(payload)
        pending, seen = [ty], set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            part = self.types[current]
            if part["kind"] == "array":
                pending.append(part["element"])
            elif part["kind"] == "struct":
                pending.extend(part["fields"])
            elif not (part["kind"] in {"int", "pointer"}
                      or part["kind"] == "float" and part["bits"] in {32, 64, 80}):
                self.reject(f"{unsupported} contains an unsupported memory type")
        size = a.ABISizeOfType(self.layout, payload)
        if not size or a.ABIAlignmentOfType(self.layout, payload) > alignment:
            self.reject(f"{unsupported} requires positive allocation size and sufficient alignment")
        site = "callsite" if call else "function"
        self.refinements.add(f"{self.symbol}: {site} typed byval parameter {parameter} retains its "
                             f"AS0 pointer, payload type, {size} allocation bytes and explicit alignment "
                             f"{alignment}. The caller must copy the full allocation into its outgoing "
                             "argument area. No declaration-to-callsite inference.")
        return {"param": parameter, "ty": ty, "alignment": alignment}

    def signature_storage(self, owner, call, params, result_type, intrinsic):
        a = self.a
        storage, arguments = None, []
        for parameter, parameter_type in enumerate(params):
            attributes = self.attribute_records(owner, parameter + 1, call)
            for attribute in attributes:
                if a.IsStringAttribute(attribute):
                    continue
                name = self.attribute_names.get(a.GetEnumAttributeKind(attribute))
                if name == "byval":
                    if arguments and arguments[-1]["param"] == parameter:
                        self.reject("duplicate byval argument storage")
                    arguments.append(self.byval_parameter(parameter, parameter_type, attribute, attributes, call))
                    continue
                if name != "sret":
                    continue
                if (intrinsic is not None or not a.IsTypeAttribute(attribute)
                        or storage is not None or parameter not in {0, 1}
                        or a.GetTypeKind(result_type) != 0
                        or a.GetTypeKind(parameter_type) != 12
                        or a.GetPointerAddressSpace(parameter_type) != 0):
                    self.reject("sret requires exactly one typed AS0 pointer first or second fixed parameter and a void result")
                payload = a.GetTypeAttributeValue(attribute)
                # LLVMVerifyModule does not enforce sret sizedness. This guard
                # precedes any DataLayout access, including nested type layout.
                if not payload or not a.TypeIsSized(payload):
                    self.reject("sret requires a supported sized in-memory type payload")
                storage = {"param": parameter, "ty": self.ty(payload)}
                alignments = [a.GetEnumAttributeValue(candidate) for candidate in attributes
                              if a.IsEnumAttribute(candidate)
                              and self.attribute_names.get(a.GetEnumAttributeKind(candidate)) == "align"]
                alignment = str(alignments[0]) if alignments else "not explicitly specified"
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} typed sret parameter {parameter} retains exact in-memory type and explicit alignment {alignment}; original pointer, parameter order, void result, calls and stores retained; caller must provide valid properly aligned return storage; no scalar return or callee attribute inference")
                self.refinements.add("sret ABI metadata validated after pinned LLVM parsing and type-attribute normalization; input_sha256 binds the original bytes; explicit function and callsite return-storage contracts require native ABI validation")
        if arguments:
            triple = (a.GetTarget(self.module) or b"").decode()
            if (not re.fullmatch(r"x86_64-[^-]+-linux-(?:gnu|musl)", triple)
                    or self.target_abi is not None or intrinsic or storage is not None
                    or a.GetTypeKind(result_type) not in {0, 2, 3, 4, 5, 8, 12}):
                self.reject("byval requires x86-64 Linux SysV C, scalar or void result and no sret or intrinsic")
            if call and (a.GetInstructionOpcode(owner) != 45 or not a.IsAFunction(a.GetCalledValue(owner))):
                self.reject("byval requires an ordinary direct call")
        return storage, arguments

    def check_byval_uses(self):
        """LLVM opaque pointer types alone cannot prove ABI agreement."""
        a = self.a
        original = self.symbol
        for owner, signature in self.byval_signatures.items():
            if a.IsAFunction(owner):
                self.symbol = a.name(owner)
                if owner in self.indirect_callees:
                    self.reject("byval functions cannot be indirect callees metadata targets")
                for use in a.sequence(a.GetFirstUse, a.GetNextUse, owner):
                    site = a.GetUser(use)
                    if (not a.IsAInstruction(site) or a.GetInstructionOpcode(site) != 45
                            or a.GetCalledValue(site) != owner
                            or any(a.GetOperand(site, i) == owner for i in range(a.GetNumArgOperands(site)))):
                        self.reject("byval functions require ordinary direct uses")
                    if self.byval_signatures.get(site) != signature:
                        self.reject("direct byval call differs from the declared ABI")
            else:
                self.symbol = a.name(a.GetBasicBlockParent(a.GetInstructionParent(owner)))
                if self.byval_signatures.get(a.GetCalledValue(owner)) != signature:
                    self.reject("direct byval call differs from the declared ABI")
        self.symbol = original

    def signature(self, llvm_type, owner=None, call=False, intrinsic=None):
        a = self.a
        convention = (a.GetInstructionCallConv if call else a.GetFunctionCallConv)(owner) if owner else 0
        abi = {0: "c", 8: "fastcc"}.get(convention)
        if abi is None:
            self.reject(f"unsupported calling convention {convention}")
        if intrinsic is not None and convention != 0:
            self.reject("owned intrinsic requires the exact C calling convention")
        count = a.CountParamTypes(llvm_type)
        params = (P * count)()
        a.GetParamTypes(llvm_type, params)
        result_type = a.GetReturnType(llvm_type)
        variadic = bool(a.IsFunctionVarArg(llvm_type))
        metadata_personality = bool(owner and not call and owner in self.metadata_personalities)
        if variadic and abi != "c":
            self.reject("variadic signatures require the exact C calling convention")
        result = self.ty(result_type) if a.GetTypeKind(result_type) == 0 else self.value_type(result_type)
        if intrinsic in self.CONSTRAINED_MUL_INTRINSICS:
            bits = self.CONSTRAINED_MUL_INTRINSICS[intrinsic]
            if (count != 4 or variadic or a.GetTypeKind(result_type) != {32: 2, 64: 3}[bits]
                    or any(params[i] != result_type for i in (0, 1))
                    or any(a.GetTypeKind(params[i]) != 14 for i in (2, 3))):
                self.reject("constrained multiply requires exact scalar (T,T,metadata,metadata)->T signature")
            metadata_type = params[2]
            if metadata_type not in self.type_ids:
                self.type_ids[metadata_type] = len(self.types)
                self.types.append({"kind": "metadata"})
            param_types = [result, result, self.type_ids[metadata_type], self.type_ids[metadata_type]]
        elif intrinsic in {self.NOALIAS_INTRINSIC, "llvm.read_register.i64"}:
            if count != 1 or a.GetTypeKind(params[0]) != 14:
                self.reject(f"{intrinsic} requires a single metadata parameter")
            if intrinsic == self.NOALIAS_INTRINSIC and a.GetTypeKind(result_type) != 0:
                self.reject("llvm.experimental.noalias.scope.decl requires exact void(metadata) signature")
            metadata_type = params[0]
            if metadata_type not in self.type_ids:
                self.type_ids[metadata_type] = len(self.types)
                self.types.append({"kind": "metadata"})
            param_types = [self.type_ids[metadata_type]]
        else:
            param_types = [self.value_type(param) for param in params]
        signature = {"params": param_types, "result": result, "abi": abi, "variadic": variadic,
                     "param_attributes": [[] for _ in params], "result_attributes": []}
        if owner:
            if convention == 8 or any(a.GetTypeKind(ty) in {10, 11} for ty in [result_type, *params]):
                site = "callsite" if call else "function"
                self.refinements.add(f"{self.symbol}: {site} exact calling convention {convention} retained as {abi}; original aggregate parameter/result types, parameter order and explicit ABI attributes retained; native target/profile ABI classification required; no signature flattening, callee inheritance or convention substitution")
            storage, arguments = self.signature_storage(owner, call, params, result_type, intrinsic)
            if storage is not None:
                signature["return_storage"] = storage
            if arguments:
                if convention or variadic:
                    self.reject("byval requires a fixed C signature")
                signature["argument_storage"] = arguments
                self.byval_signatures[owner] = signature
            self.attrs(owner, 0xffffffff, call, intrinsic)
            signature["result_attributes"] = self.attrs(owner, 0, call, intrinsic, result_type)
            attribute_types = list(params)
            if call and variadic:
                argument_count = a.GetNumArgOperands(owner)
                if argument_count < count:
                    self.reject("variadic call has fewer arguments than its fixed prefix")
                attribute_types = [a.TypeOf(a.GetOperand(owner, i)) for i in range(argument_count)]
                for i in range(count, argument_count):
                    if any(self.attribute_names.get(a.GetEnumAttributeKind(attr)) == "sret"
                           for attr in self.attribute_records(owner, i + 1, True)):
                        self.reject("return storage cannot annotate a variadic trailing argument")
                self.refinements.add(f"{self.symbol}: variadic call retains the original fixed parameter prefix, every actual operand type and each actual argument's independent ABI attributes, including the unnamed tail; no default promotion, declaration attribute inheritance or argument filtering")
            byval = {item["param"] for item in arguments}
            signature["param_attributes"] = [self.attrs(owner, i + 1, call, intrinsic, param, byval=i in byval)
                                             for i, param in enumerate(attribute_types)]
            if metadata_personality:
                if (signature["param_attributes"] or signature["result_attributes"]
                        or signature.get("return_storage") is not None):
                    self.reject("metadata-only personality declaration requires no ABI extension attributes")
                self.refinements.add(f"{self.symbol}: retained metadata-only personality declaration i32(...) with exact C convention and no ABI extension attributes; original declaration, personality references and dependency identity retained; explicit included five-argument C unwinder callback adaptation required; no ordinary variadic call admission")
        return signature

    def has_strict_fp(self, value, call=False):
        return any(self.a.IsEnumAttribute(attr)
                   and self.a.GetEnumAttributeKind(attr) == self.a.GetEnumAttributeKindForName(b"strictfp", 8)
                   and self.a.GetEnumAttributeValue(attr) == 0
                   for attr in self.attribute_records(value, 0xffffffff, call))

    def constrained_mul_identity(self, value, name):
        a = self.a
        base = b"llvm.experimental.constrained.fmul"
        expected = a.LookupIntrinsicID(base, len(base))
        if (name not in self.CONSTRAINED_MUL_INTRINSICS or not expected
                or not a.IsAFunction(value) or a.GetIntrinsicID(value) != expected
                or a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject("constrained multiply requires its actual pinned external AS0 strictfp intrinsic identity")

    def constrained_mul_metadata(self, value, index, expected):
        operand = self.a.GetOperand(value, index)
        if self.a.GetTypeKind(self.a.TypeOf(operand)) != 14:
            self.reject("constrained multiply requires genuine metadata arguments")
        metadata = self.a.ValueAsMetadata(operand)
        if not metadata or self.a.GetMetadataKind(metadata) != 0:
            self.reject("constrained multiply mode must be an actual MDString")
        raw = bytes(self.noalias_bytes(metadata))
        if raw != expected:
            self.reject("unsupported constrained multiply mode: " + repr(raw))

    def integer_byte_swap_identity(self, value, name):
        a = self.a
        expected = a.LookupIntrinsicID(b"llvm.bswap", len(b"llvm.bswap"))
        if (name not in self.INTEGER_BYTE_SWAP_INTRINSICS or not expected
                or not a.IsAFunction(value) or a.GetIntrinsicID(value) != expected
                or a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires its exact pinned LLVM scalar byte-swap declaration identity")

    def integer_population_count_identity(self, value, name):
        a = self.a
        expected = a.LookupIntrinsicID(b"llvm.ctpop", len(b"llvm.ctpop"))
        if (name not in self.INTEGER_POPULATION_COUNT_INTRINSICS or not expected
                or not a.IsAFunction(value) or a.GetIntrinsicID(value) != expected
                or a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires its exact pinned LLVM population-count declaration identity")
        self.refinements.add(f"{name}: exact intrinsic declaration validated after pinned LLVM22.1.6 UpgradeIntrinsicFunction attribute normalization; input_sha256 binds original unit bytes; call-site ABI attributes are checked independently")

    def integer_unary_identity(self, value, name):
        a = self.a
        kind, _ = self.INTEGER_UNARY_INTRINSICS[name]
        base = f"llvm.{kind}".encode("ascii")
        expected = a.LookupIntrinsicID(base, len(base))
        if (not expected or not a.IsAFunction(value) or a.GetIntrinsicID(value) != expected
                or a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires its exact pinned LLVM integer-{kind} declaration identity")

        if kind == "cttz" and (expected != 74 or a.GetVisibility(value) or a.GetFunctionCallConv(value)
                               or self.control_effects(value)):
            self.reject(f"intrinsic {name} requires a returning external LLVM22 cttz declaration")
        self.refinements.add(f"{name}: exact intrinsic declaration validated after pinned LLVM22.1.6 UpgradeIntrinsicFunction attribute normalization; input_sha256 binds the original unit bytes; declaration defaults are not inherited by call sites, whose ABI extension attributes remain independently checked")

    def float_abs_identity(self, value, name):
        a = self.a
        expected = a.LookupIntrinsicID(b"llvm.fabs", len(b"llvm.fabs"))
        if (not expected or name not in self.FLOAT_ABS_INTRINSICS or not a.IsAFunction(value)
                or a.GetIntrinsicID(value) != expected or a.GetLinkage(value) != 0
                or a.GetPointerAddressSpace(a.TypeOf(value)) != 0 or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires the exact pinned LLVM fabs intrinsic declaration")

    def integer_funnel_identity(self, value, name):
        a = self.a
        kind, _ = self.INTEGER_FUNNEL_INTRINSICS[name]
        base = f"llvm.{kind}".encode("ascii")
        expected = a.LookupIntrinsicID(base, len(base))
        if (not expected or not a.IsAFunction(value) or a.GetIntrinsicID(value) != expected
                or a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires its exact pinned LLVM scalar funnel-shift declaration identity")

    def float_integral_identity(self, value, name):
        a = self.a
        kind, _ = self.FLOAT_INTEGRAL_INTRINSICS[name]
        base = f"llvm.{kind}".encode("ascii")
        expected = a.LookupIntrinsicID(base, len(base))
        if (not expected or not a.IsAFunction(value) or a.GetIntrinsicID(value) != expected
                or a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires its exact pinned LLVM scalar integral-rounding declaration identity")

    def three_way_identity(self, value, name):
        a = self.a
        family = name.removesuffix(".i32.i32").encode("ascii")
        _, expected = self.THREE_WAY_INTRINSICS[name]
        if (not a.IsAFunction(value) or a.GetIntrinsicID(value) != expected
                or a.LookupIntrinsicID(family, len(family)) != expected
                or a.GetLinkage(value) or a.GetVisibility(value) or a.GetFirstBasicBlock(value)
                or a.GetFunctionCallConv(value) or a.GetPointerAddressSpace(a.TypeOf(value))
                or self.control_effects(value)):
            self.reject(f"intrinsic {name} requires the exact external LLVM i32 three-way comparison declaration")
        self.refinements.add(f"{name}: overload spelling, signature and actual intrinsic identity checked after LLVM22 parser normalization. The input_sha256 binds the original bytes.")

    def integer_saturating_sub_identity(self, value, name):
        a = self.a
        base = b"llvm.usub.sat"
        expected = a.LookupIntrinsicID(base, len(base))
        if (name not in self.INTEGER_SATURATING_SUB_INTRINSICS or not expected
                or not a.IsAFunction(value) or a.GetIntrinsicID(value) != expected
                or a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires its exact pinned LLVM scalar unsigned-saturation declaration identity")

    def pointer_mask_identity(self, value, name):
        a = self.a
        expected = a.LookupIntrinsicID(b"llvm.ptrmask", len(b"llvm.ptrmask"))
        if (name != self.POINTER_MASK_INTRINSIC or not expected or not a.IsAFunction(value)
                or a.GetIntrinsicID(value) != expected or a.GetLinkage(value) != 0
                or a.GetPointerAddressSpace(a.TypeOf(value)) != 0 or a.GetFirstBasicBlock(value)):
            self.reject("pointer mask requires the exact pinned llvm.ptrmask.p0.i64 declaration")
        pointer = a.GetReturnType(a.GlobalGetValueType(value))
        layout = (a.GetDataLayoutStr(self.module) or b"").decode()
        if (a.GetTypeKind(pointer) != 12 or a.GetPointerAddressSpace(pointer) != 0
                or a.ABISizeOfType(self.layout, pointer) != 8 or not layout.startswith("e")):
            self.reject("pointer mask requires an integral little-endian AS0 64-bit pointer/index profile")
        for token in layout.split("-"):
            if token.startswith(("p:", "p0:")):
                fields = token.split(":")
                if fields[1] != "64" or (len(fields) >= 5 and fields[4] != "64"):
                    self.reject("pointer mask requires equal64-bit pointer and index widths")
            if token.startswith("ni:") and "0" in token.split(":")[1:]:
                self.reject("pointer mask requires integral AS0 pointers")
            if token[:1] in {"A", "G", "P"} and token[1:] != "0":
                self.reject("pointer mask requires default address spaces")

    def minmax_identity(self, value, name):
        a = self.a
        if (not a.IsAFunction(value) or name not in self.MINMAX_INTRINSICS
                or a.GetIntrinsicID(value) != self.MINMAX_INTRINSICS[name]):
            self.reject(f"intrinsic {name} requires its exact actual pinned integer-min/max intrinsic ID")
        if (a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires an external AS0 owned intrinsic declaration")

    def funnel_identity(self, value, name):
        a = self.a
        if (not a.IsAFunction(value) or name not in self.FUNNEL_INTRINSICS
                or a.GetIntrinsicID(value) != self.FUNNEL_INTRINSICS[name]):
            self.reject(f"intrinsic {name} requires its exact actual pinned funnel-shift intrinsic ID")
        if (a.GetLinkage(value) != 0 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0
                or a.GetFirstBasicBlock(value)):
            self.reject(f"intrinsic {name} requires an external AS0 owned intrinsic declaration")

    def intrinsic_signature(self, name, signature):
        pointer = {"kind": "pointer", "address_space": 0}
        integer = lambda bits: {"kind": "int", "bits": bits}
        reduction = self.vector_reduce_add_name(name)
        if reduction is not None:
            lanes, width = reduction
            params = [self.types[ty] for ty in signature["params"]]
            if (len(params) != 1 or params[0].get("kind") != "vector"
                    or params[0]["len"] != lanes or self.types[params[0]["element"]] != integer(width)
                    or self.types[signature["result"]] != integer(width)
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject("vector reduction requires its exact integer-vector operand and scalar-element result signature without ABI attributes")
            return
        if name in self.CONSTRAINED_MUL_INTRINSICS:
            expected = {"kind": "float", "bits": self.CONSTRAINED_MUL_INTRINSICS[name]}
            if (self.types[signature["result"]] != expected
                    or [self.types[t] for t in signature["params"]] != [expected, expected, {"kind": "metadata"}, {"kind": "metadata"}]
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject("invalid owned constrained multiply declaration signature")
            return
        if name in self.INTEGER_BYTE_SWAP_INTRINSICS:
            width = self.INTEGER_BYTE_SWAP_INTRINSICS[name]
            if (self.types[signature["result"]] != integer(width)
                    or [self.types[ty] for ty in signature["params"]] != [integer(width)]
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject(f"intrinsic {name} requires exact i{width}(i{width}) C signature without ABI attributes")
            return
        if name in self.FLOAT_INTEGRAL_INTRINSICS:
            _, width = self.FLOAT_INTEGRAL_INTRINSICS[name]
            expected = {"kind": "float", "bits": width}
            if (self.types[signature["result"]] != expected
                    or [self.types[ty] for ty in signature["params"]] != [expected]
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject(f"intrinsic {name} requires its exact scalar floating unary C signature without ABI attributes")
            return
        if name in self.INTEGER_POPULATION_COUNT_INTRINSICS:
            width = self.INTEGER_POPULATION_COUNT_INTRINSICS[name]
            if (self.types[signature["result"]] != integer(width)
                    or [self.types[ty] for ty in signature["params"]] != [integer(width)]
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject(f"intrinsic {name} requires exact i{width}(i{width}) C signature without ABI extension attributes")
            return
        if name in self.THREE_WAY_INTRINSICS or name in self.INTEGER_SATURATING_SUB_INTRINSICS:
            width = 32 if name in self.THREE_WAY_INTRINSICS else self.INTEGER_SATURATING_SUB_INTRINSICS[name]
            if (self.types[signature["result"]] != integer(width)
                    or [self.types[ty] for ty in signature["params"]] != [integer(width)] * 2
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None or signature.get("argument_storage")):
                self.reject(f"intrinsic {name} requires exact i{width}(i{width},i{width}) C signature without ABI attributes")
            return
        if name in self.INTEGER_FUNNEL_INTRINSICS:
            _, width = self.INTEGER_FUNNEL_INTRINSICS[name]
            if (self.types[signature["result"]] != integer(width)
                    or [self.types[ty] for ty in signature["params"]] != [integer(width)] * 3
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject(f"intrinsic {name} requires exact i{width}(i{width},i{width},i{width}) C signature without ABI attributes")
            return
        if name in self.INTEGER_UNARY_INTRINSICS:
            _, width = self.INTEGER_UNARY_INTRINSICS[name]
            if (self.types[signature["result"]] != integer(width)
                    or [self.types[ty] for ty in signature["params"]] != [integer(width), integer(1)]
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject(f"intrinsic {name} requires exact i{width}(i{width},i1) C signature without ABI extension attributes")
            return
        if name in self.FLOAT_ABS_INTRINSICS:
            expected = {"kind": "float", "bits": self.FLOAT_ABS_INTRINSICS[name]}
            if (self.types[signature["result"]] != expected
                    or [self.types[ty] for ty in signature["params"]] != [expected]
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject(f"intrinsic {name} requires its exact scalar floating unary C signature")
            return
        if name == self.NOALIAS_INTRINSIC:
            if (self.types[signature["result"]] != {"kind": "void"}
                    or [self.types[ty] for ty in signature["params"]] != [{"kind": "metadata"}]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject("llvm.experimental.noalias.scope.decl requires exact void(metadata) signature without ABI extension attributes")
            return
        if name in self.THREAD_POINTERS:
            rv = name == "llvm.read_register.i64"
            if (signature["abi"] != "c" or signature["variadic"] or signature.get("return_storage") is not None
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or self.types[signature["result"]] != (integer(64) if rv else pointer)
                    or [self.types[i] for i in signature["params"]] != ([dict(kind="metadata")] if rv else [])):
                self.reject("invalid Linux thread-pointer intrinsic signature")
            return
        if name == "llvm.frameaddress.p0":
            if (signature["abi"] != "c" or signature["variadic"] or len(signature["params"]) != 1
                    or self.types[signature["params"][0]] != integer(32) or self.types[signature["result"]] != pointer
                    or any(signature["param_attributes"]) or signature["result_attributes"]):
                self.reject("frameaddress requires exact ptrAS0(i32) C signature")
            return
        if name == "llvm.threadlocal.address.p0":
            if self.tls_profile is None:
                self.reject("thread-local intrinsic requires explicit TLS profile")
            if (self.types[signature["result"]] != pointer
                    or [self.types[ty] for ty in signature["params"]] != [pointer]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject("llvm.threadlocal.address.p0 requires exact ptrAS0(ptrAS0) signature without ABI extension attributes")
            return
        if name == self.POINTER_MASK_INTRINSIC:
            if (self.types[signature["result"]] != pointer
                    or [self.types[ty] for ty in signature["params"]] != [pointer, integer(64)]
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject("pointer mask requires exact C ptrAS0(ptrAS0,i64) signature without ABI attributes")
            return
        if name in self.RELATIVE_INTRINSICS:
            width = int(name.rsplit(".i", 1)[1])
            if (self.types[signature["result"]] != pointer
                    or [self.types[ty] for ty in signature["params"]] != [pointer, integer(width)]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject(f"intrinsic {name} requires exact ptrAS0(ptrAS0,i{width}) signature without ABI extension attributes")
            return
        if name == "llvm.eh.typeid.for.p0":
            if (self.types[signature["result"]] != integer(32)
                    or [self.types[ty] for ty in signature["params"]] != [pointer]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject("llvm.eh.typeid.for.p0 requires exact i32(ptrAS0) signature without ABI extension attributes")
            return
        if name in self.OVERFLOW_INTRINSICS:
            width = int(name.rsplit(".i", 1)[1])
            result = self.types[signature["result"]]
            if (result.get("kind") != "struct" or result["packed"]
                    or [self.types[ty] for ty in result["fields"]] != [integer(width), integer(1)]
                    or [self.types[ty] for ty in signature["params"]] != [integer(width), integer(width)]
                    or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])):
                self.reject(f"intrinsic {name} requires its exact unpacked {{i{width}, i1}} result and two i{width} parameters without ABI extension attributes")
            return
        if name in self.MINMAX_INTRINSICS:
            width = int(name.rsplit(".i", 1)[1])
            if (self.types[signature["result"]] != integer(width)
                    or [self.types[ty] for ty in signature["params"]] != [integer(width), integer(width)]
                    or signature["abi"] != "c" or signature["variadic"]
                    or signature["result_attributes"] or any(signature["param_attributes"])
                    or signature.get("return_storage") is not None):
                self.reject(f"intrinsic {name} requires exact i{width}(i{width},i{width}) C signature without ABI extension attributes")
            self.refinements.add("integer-min/max intrinsic identity, canonical overload name, signatures and attributes validated after pinned LLVM parsing and intrinsic normalization; input_sha256 binds original spelling and bytes; raw callsite attributes are checked independently without declaration inheritance")
            return
        if name == "llvm.assume":
            expected = [integer(1)]
        elif name in self.VARIADIC_INTRINSICS:
            expected = [pointer, pointer] if name == "llvm.va_copy.p0" else [pointer]
        elif name == "llvm.trap":
            expected = []
        elif name in self.LIFETIME_INTRINSICS:
            expected = [pointer]
        elif name in self.MEMORY_INTRINSICS:
            width = int(name.rsplit(".i", 1)[1])
            expected = [pointer, integer(8) if name.startswith("llvm.memset.") else pointer,
                        integer(width), integer(1)]
        else:
            self.reject(f"intrinsic {name} requires explicit lowering")
        if (self.types[signature["result"]] != {"kind": "void"}
                or [self.types[ty] for ty in signature["params"]] != expected
                or signature["abi"] != "c" or signature["variadic"]
                or signature.get("return_storage") is not None
                or signature["result_attributes"] or any(signature["param_attributes"])):
            self.reject(f"intrinsic {name} requires its exact void signature without ABI extension attributes")

    def memory_alignment(self, value, index):
        a = self.a
        count = a.GetCallSiteAttributeCount(value, index)
        attributes = (P * count)()
        a.GetCallSiteAttributes(value, index, attributes)
        for attribute in attributes:
            if (a.IsEnumAttribute(attribute)
                    and self.attribute_names.get(a.GetEnumAttributeKind(attribute)) == "align"):
                return a.GetEnumAttributeValue(attribute)
        return 1

    def capture_noalias_source_roots(self, functions):
        """Read original source order before instruction lowering changes ranges.

        A declaration's metadata argument is an instruction operand; access
        attachments follow it in LLVM's actual attachment enumeration order.
        Only noalias-relevant attachment order is recorded here.
        """
        a = self.a
        for function in functions:
            function_name = a.name(function)
            for block_index, block in enumerate(a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, function)):
                for ordinal, value in enumerate(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block)):
                    site = {"function": function_name, "block": block_index,
                            "source_instruction": ordinal}
                    if a.GetInstructionOpcode(value) == 45:
                        callee = a.GetCalledValue(value)
                        if (callee and a.IsAFunction(callee) and a.name(callee) == self.NOALIAS_INTRINSIC
                                and a.GetNumArgOperands(value) == 1):
                            argument = a.GetOperand(value, 0)
                            if a.GetTypeKind(a.TypeOf(argument)) == 14:
                                self.noalias_source_roots.append({"kind": "scope_declaration", "site": site,
                                                                  "metadata": a.ValueAsMetadata(argument)})
                    count = S()
                    entries = a.InstructionGetAllMetadataOtherThanDebugLoc(value, C.byref(count))
                    try:
                        seen = set()
                        for index in range(count.value):
                            name = self.metadata_names.get(a.ValueMetadataEntriesGetKind(entries, index))
                            if name not in {"alias.scope", "noalias"}:
                                continue
                            if name in seen:
                                self.reject("duplicate scoped alias source attachment kind")
                            seen.add(name)
                            self.noalias_source_roots.append({
                                "kind": "alias_scope" if name == "alias.scope" else "noalias",
                                "site": site,
                                "metadata": a.ValueMetadataEntriesGetMetadata(entries, index)})
                    finally:
                        if entries:
                            a.DisposeValueMetadataEntries(entries)

    def build_noalias_graph_source(self):
        """Serialize actual tuple/string identities with deterministic graph IDs.

        Pre-registration preserves sharing and cycles. No raw LLVM printer
        address or slot is parsed as an identity, renamed, stripped, or emitted.
        Raw MDString bytes are opaque, including NULs and address-like text.
        """
        if not self.noalias_nodes:
            if self.noalias_source_roots:
                self.reject("scoped alias source roots lack a parsed graph")
            return None
        nodes, identities = [], {}
        def visit(metadata):
            if not metadata:
                self.reject("null scoped alias source graph operand")
            if metadata in identities:
                return identities[metadata]
            kind = self.a.GetMetadataKind(metadata)
            node_id = len(nodes)
            identities[metadata] = node_id
            nodes.append(None)  # register before following self cycles
            if kind == 0:
                nodes[node_id] = {"kind": "string", "id": node_id, "metadata_kind": kind,
                                  "bytes": self.noalias_bytes(metadata)}
            elif kind == 4:
                alias = self.noalias_nodes.get(metadata)
                if alias is None:
                    self.reject("source metadata tuple is outside the admitted alias graph")
                _, operands = self.noalias_tuple(metadata)
                nodes[node_id] = {"kind": "tuple", "id": node_id, "metadata_kind": kind,
                                  "storage": alias["storage"],
                                  "operands": [visit(operand) for operand in operands]}
            else:
                self.reject("unsupported metadata subclass in scoped alias source graph")
            return node_id
        roots = [{"kind": root["kind"], "site": root["site"], "node": visit(root["metadata"])}
                 for root in self.noalias_source_roots]
        bindings = []
        for metadata, alias in sorted(self.noalias_nodes.items(), key=lambda item: item[1]["id"]):
            if metadata not in identities:
                self.reject("unrooted node in scoped alias source inventory")
            bindings.append({"alias_id": alias["id"], "node": identities[metadata]})
        return {"schema": "ocore.llvm-metadata-graph/v1", "nodes": nodes,
                "alias_bindings": bindings, "roots": roots}

    def noalias_tuple(self, metadata):
        """Validate the real metadata subclass before assertion-based getters."""
        a = self.a
        if not metadata or a.GetMetadataKind(metadata) != 4:  # LLVMMDTupleMetadataKind
            self.reject("scoped alias metadata requires an actual MDTuple")
        value = a.MetadataAsValue(self.context, metadata)
        if not value or a.ValueAsMetadata(value) != metadata:
            self.reject("scoped alias MDTuple must preserve parsed metadata identity")
        count = a.GetMDNodeNumOperands(value)
        operands = (P * count)()
        a.GetMDNodeOperands(value, operands)
        return value, [a.ValueAsMetadata(item) if item else None for item in operands]

    def noalias_bytes(self, metadata):
        a = self.a
        if not metadata or a.GetMetadataKind(metadata) != 0:  # LLVMMDStringMetadataKind
            self.reject("scoped alias identity and description require raw MDString bytes")
        value = a.MetadataAsValue(self.context, metadata)
        if not value or a.ValueAsMetadata(value) != metadata:
            self.reject("scoped alias MDString must preserve parsed metadata identity")
        length = U()
        data = a.GetMDString(value, C.byref(length))
        if not data and length.value:
            self.reject("scoped alias MDString has no byte storage")
        return list(C.string_at(data, length.value)) if length.value else []

    def noalias_register(self, metadata, role):
        if metadata in self.noalias_nodes:
            node = self.noalias_nodes[metadata]
            if node["role"] != role:
                self.reject("scoped alias metadata node has incompatible graph roles")
            return node, None
        value, operands = self.noalias_tuple(metadata)
        message = self.a.PrintValueToString(value)
        if not message:
            self.reject("scoped alias MDTuple storage requires trusted LLVM printer evidence")
        try:
            raw = C.string_at(message)
        finally:
            self.a.DisposeMessage(message)
        prefix, separator, body = raw.partition(b" = ")
        numbered = prefix.startswith(b"!") and prefix[1:].isdigit()
        pointer = (prefix.startswith(b"<0x") and prefix.endswith(b">")
                   and bool(prefix[3:-1])
                   and all(byte in b"0123456789abcdefABCDEF" for byte in prefix[3:-1]))
        if not separator or not (numbered or pointer):
            self.reject("scoped alias MDTuple printer requires an anchored node body")
        if body.startswith(b"<temporary!> "):
            self.reject("temporary scoped alias metadata is unsupported")
        if body.startswith(b"distinct !{"):
            storage = "distinct"
        elif body.startswith(b"!{"):
            storage = "uniqued"
        else:
            self.reject("scoped alias MDTuple printer has unsupported storage syntax")
        node = {"id": len(self.noalias_nodes), "storage": storage, "role": role}
        # Register before following operands: permitted self cycles are identity.
        self.noalias_nodes[metadata] = node
        self.noalias_node_sources.append({"id": node["id"], "metadata_kind": 4,
                                         "printer_bytes": list(raw),
                                         "printer_sha256": hashlib.sha256(raw).hexdigest()})
        return node, operands

    def noalias_identity(self, metadata, identity):
        return ({"kind": "self_reference"} if identity == metadata else
                {"kind": "bytes", "bytes": self.noalias_bytes(identity)})

    def noalias_domain(self, metadata):
        node, operands = self.noalias_register(metadata, "domain")
        if operands is not None:
            if len(operands) not in {1, 2}:
                self.reject("scoped alias domain requires one or two operands")
            record = {"id": node["id"], "storage": node["storage"],
                      "identity": self.noalias_identity(metadata, operands[0]),
                      "description": self.noalias_bytes(operands[1]) if len(operands) == 2 else None}
            self.noalias_metadata["domains"].append(record)
        return node["id"]

    def noalias_scope(self, metadata):
        node, operands = self.noalias_register(metadata, "scope")
        if operands is not None:
            if len(operands) not in {2, 3}:
                self.reject("scoped alias scope requires two or three operands")
            record = {"id": node["id"], "storage": node["storage"],
                      "identity": self.noalias_identity(metadata, operands[0]),
                      "domain": self.noalias_domain(operands[1]),
                      "description": self.noalias_bytes(operands[2]) if len(operands) == 3 else None}
            self.noalias_metadata["scopes"].append(record)
        return node["id"]

    def noalias_list(self, metadata, declaration=False):
        node, operands = self.noalias_register(metadata, "list")
        if operands is not None:
            node["record"] = {"id": node["id"], "storage": node["storage"],
                              "scopes": [self.noalias_scope(item) for item in operands]}
            self.noalias_metadata["lists"].append(node["record"])
        record = node["record"]
        if declaration and len(record["scopes"]) != 1:
            self.reject("noalias scope declaration requires a list containing exactly one scope")
        return node["id"]

    def register_source_location(self, metadata, owner="FP register barrier"):
        a = self.a
        value = a.MetadataAsValue(self.context, metadata) if metadata else None
        if not value or a.GetMetadataKind(metadata) != 4 or not a.IsAMDNode(value):
            self.reject(f"{owner} srcloc requires an actual MDTuple")
        count = a.GetMDNodeNumOperands(value)
        if not count:
            self.reject(f"{owner} srcloc requires a nonempty constant-integer tuple")
        operands = (P * count)()
        a.GetMDNodeOperands(value, operands)
        integers = []
        for operand in operands:
            if not operand or not a.IsAConstantInt(operand):
                self.reject(f"{owner} srcloc only admits typed constant integers")
            width = a.GetIntTypeWidth(a.TypeOf(operand))
            if not 1 <= width <= 64:
                self.reject(f"{owner} srcloc integer width must be 1..64")
            integers.append({"width": width, "bits": str(a.ConstIntGetZExtValue(operand))})
        # Reconstruct only an interned tuple in the same context, without
        # changing any module attachment. Identity against this uniqued node
        # distinguishes original distinct storage; parsed verified source has
        # no temporary nodes. Single-constant MetadataAsValue printers unwrap
        # tuples, so no printer text or context numeric kind is used here.
        members = (P * count)(*(a.ValueAsMetadata(operand) for operand in operands))
        interned = a.MDNodeInContext2(self.context, members, count)
        storage = "uniqued" if interned == metadata else "distinct"
        if metadata not in self.fp_locations:
            self.fp_locations[metadata] = len(self.fp_locations)
        return {"node": self.fp_locations[metadata], "storage": storage, "operands": integers}

    def lp64_linux_register_profile(self, function):
        a = self.a
        triple = a.GetTarget(self.module)
        layout = a.GetDataLayoutStr(self.module)
        abi = self.source_abi_witness(function)
        rv = triple == b"riscv64-unknown-linux-gnu"
        if rv:
            profile = (layout == b"e-m:e-p:64:64-i64:64-i128:128-n32:64-S128" and self.target_abi == "lp64d"
                       and self.frame_abi_flag
                       and abi and abi.get("target_cpu") == "generic-rv64"
                       and hashlib.sha256((abi.get("target_features") or "").encode()).hexdigest()
                       == "3bbb0b065d7c348bc95dcccad2c3f6925cd5396e5c3dd8578bfe1a98a93801dc")
        else:
            profile = (triple == b"aarch64-unknown-linux-gnu" and self.target_abi is None
                       and layout == b"e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"
                       and abi == dict(target_cpu="generic", target_features="+fp-armv8,+neon,+outline-atomics,+v8a,-fmv"))
        return profile

    def thread_pointer_contract(self, inst, callee, intrinsic):
        """A single observation of the current thread register, never its provider."""
        a = self.a
        function = a.GetBasicBlockParent(a.GetInstructionParent(inst))
        rv = intrinsic == "llvm.read_register.i64"
        family = b"llvm.read_register" if rv else b"llvm.thread.pointer"
        expected = b"riscv64-unknown-linux-gnu" if rv else b"aarch64-unknown-linux-gnu"
        use = a.GetFirstUse(callee)
        if (a.GetTarget(self.module) != expected or not self.lp64_linux_register_profile(function)
                or self.tls_profile != self.TLS_PROFILE or self.aarch64_module_protection or self.x86_module_protection
                or self.linux_syscall_profile or self.atomic_profile or self.wide_volatile_profile
                or self.thread_pointer_site is not None or inst != a.GetFirstInstruction(a.GetFirstBasicBlock(function))
                or a.GetFunctionCallConv(function) or a.IsFunctionVarArg(a.GlobalGetValueType(function))
                or a.HasPersonalityFn(function) or a.GetGC(function) or a.GetComdat(function)
                or a.GetFunctionCallConv(callee) or a.GetInstructionCallConv(inst)
                or a.GetGC(callee) or a.HasPersonalityFn(callee) or self.source_abi_witness(callee)
                or not use or a.GetNextUse(use) or a.GetUser(use) != inst
                or a.GetIntrinsicID(callee) != a.LookupIntrinsicID(family, len(family))
                or a.GetLinkage(callee) or a.GetVisibility(callee) or a.GetFirstBasicBlock(callee)
                or a.GetPointerAddressSpace(a.TypeOf(callee)) or a.GetAlignment(callee) or a.GetComdat(callee)
                or a.GetCalledFunctionType(inst) != a.GlobalGetValueType(callee) or a.GetNumOperandBundles(inst)
                or a.GetTailCallKind(inst) not in (0, 1) or a.GetNumArgOperands(inst) != int(rv)
                or self.control_effects(inst, call=True) or self.control_effects(callee)):
            self.reject("unsupported Linux thread-pointer profile, declaration or site")
        for value in (inst, callee):
            if any(self.attribute_records(value, i, value == inst) for i in range(1 + int(rv))):
                self.reject("thread-pointer result and metadata slots require no attributes")
        for attr in self.attribute_records(inst, 0xffffffff, True):
            if (not a.IsEnumAttribute(attr) or a.GetEnumAttributeValue(attr)
                    or self.attribute_names.get(a.GetEnumAttributeKind(attr)) not in ("strictfp", "nounwind")):
                self.reject("unsupported thread-pointer call attribute")
        count = S()
        entries = a.InstructionGetAllMetadataOtherThanDebugLoc(inst, C.byref(count))
        debug = a.GetMDKindIDInContext(self.context, b"dbg", 3)
        try:
            if any(a.ValueMetadataEntriesGetKind(entries, i) != debug for i in range(count.value)):
                self.reject("thread-pointer read permits only debug metadata")
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)
        if rv and (not self.thread_register or a.GetOperand(inst, 0) != self.thread_register):
            self.reject("read_register requires the module's unique tp metadata")

    def thread_pointer(self, inst, callee, intrinsic):
        self.thread_pointer_contract(inst, callee, intrinsic)
        self.thread_pointer_site = inst
        self.refinements.add("Linux thread-pointer read requires an initialized platform thread register. "
                             "No TLS image, thread lifecycle or pointer validity is inferred.")
        return dict(op="thread_pointer", source=self.THREAD_POINTERS[intrinsic])

    def frame_address(self, function, inst, intrinsic):
        """Only the exact frame-address sibling forwarder observed on LP64 Linux."""
        a = self.a
        family = b"llvm.frameaddress"
        first = a.GetFirstBasicBlock(function)
        block = list(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, first))
        if (a.GetNextBasicBlock(first) or len(block) != 3 or block[0] != inst
                or a.GetInstructionOpcode(block[1]) != 45 or a.GetInstructionOpcode(block[2]) != 1
                or a.GetNumOperands(block[2]) or a.CountParams(function) != 2
                or a.GetIntrinsicID(intrinsic) != a.LookupIntrinsicID(family, len(family))
                or a.GetNumArgOperands(inst) != 1 or not a.IsAConstantInt(a.GetOperand(inst, 0))
                or self.bounded_integer(a.GetOperand(inst, 0)) != 0):
            self.reject("frameaddress requires depth zero and one sibling transfer")
        call = block[1]
        callee = a.GetCalledValue(call)
        params = (P * 2)()
        a.GetParams(function, params)
        if (not a.IsAFunction(callee) or a.GetFirstBasicBlock(callee) or a.GetIntrinsicID(callee)
                or a.GetTypeKind(a.TypeOf(params[0])) != 12 or a.GetPointerAddressSpace(a.TypeOf(params[0]))
                or a.GetTypeKind(a.TypeOf(params[1])) != 8 or a.GetIntTypeWidth(a.TypeOf(params[1])) != 32
                or a.GetTypeKind(a.TypeOf(call)) != 0 or a.GetNumArgOperands(call) != 2
                or a.GetOperand(call, 0) != params[0] or a.GetOperand(call, 1) != inst):
            self.reject("frameaddress must be argument two of void(ptr,ptr)")
        for site, target in ((inst, intrinsic), (call, callee)):
            if (a.GetInstructionCallConv(site) or a.GetNumOperandBundles(site) or a.GetTailCallKind(site) != 1
                    or a.GetCalledFunctionType(site) != a.GlobalGetValueType(target)):
                self.reject("frameaddress requires fixed ordinary C tail calls")
        abi = self.source_abi_witness(function)
        rv = a.GetTarget(self.module) == b"riscv64-unknown-linux-gnu"
        profile = self.lp64_linux_register_profile(function)
        if (not profile or self.aarch64_module_protection or self.x86_module_protection
                or self.linux_syscall_profile or self.atomic_profile or self.wide_volatile_profile
                or not self.frame_pointer_all or self.frame_address_site is not None):
            self.reject("unsupported frameaddress target, ABI, frame policy or protection")
        for value, visibility in ((function, 0), (intrinsic, 0), (callee, 1)):
            if (a.GetLinkage(value) or a.GetVisibility(value) != visibility or a.GetFunctionCallConv(value)
                    or a.GetPointerAddressSpace(a.TypeOf(value)) or a.IsFunctionVarArg(a.GlobalGetValueType(value))
                    or a.HasPersonalityFn(value) or a.GetGC(value) or a.GetAlignment(value) or a.GetComdat(value)):
                self.reject("unsupported frameaddress function or declaration")
        debug = a.GetMDKindIDInContext(self.context, b"dbg", 3)
        for row in (function, callee, intrinsic, *block):
            if row in block and any(a.DbgRecordGetKind(r) != 2
                                    for r in a.sequence(a.GetFirstDbgRecord, a.GetNextDbgRecord, row)):
                self.reject("frameaddress permits only debug value records")
            count = S()
            getter = a.InstructionGetAllMetadataOtherThanDebugLoc if row in block else a.GlobalCopyAllMetadata
            entries = getter(row, C.byref(count))
            try:
                if any(a.ValueMetadataEntriesGetKind(entries, i) != debug for i in range(count.value)):
                    self.reject("unsupported frameaddress instruction metadata")
            finally:
                if entries:
                    a.DisposeValueMetadataEntries(entries)

        def attrs(owner, index, expected, strings=None):
            fields = self.attribute_records(owner, index, owner in (inst, call))
            enums, text = {}, {}
            for attr in fields:
                if a.IsEnumAttribute(attr):
                    enums[self.attribute_names.get(a.GetEnumAttributeKind(attr))] = a.GetEnumAttributeValue(attr)
                elif a.IsStringAttribute(attr):
                    text[a.string(a.GetStringAttributeKind, attr, U)] = a.string(a.GetStringAttributeValue, attr, U)
            if len(enums) + len(text) != len(fields) or enums != expected or text != (strings or {}):
                self.reject("unexpected frameaddress attributes")

        strings = {"frame-pointer":"all", "stack-protector-buffer-size":"8", "no-trapping-math":"true",
                   "target-cpu":abi["target_cpu"], "target-features":abi["target_features"]}
        attrs(function, 0xffffffff, dict(nounwind=0, sspstrong=0, strictfp=0, uwtable=2), strings)
        attrs(callee, 0xffffffff, {}, strings)
        attrs(intrinsic, 0xffffffff, dict(nocallback=0, nofree=0, nosync=0, nounwind=0, willreturn=0, memory=0))
        attrs(inst, 0xffffffff, dict(strictfp=0))
        attrs(call, 0xffffffff, dict(nounwind=0, strictfp=0))
        attrs(intrinsic, 1, dict(immarg=0))
        attrs(inst, 1, {})
        for owner in (function, callee, intrinsic, inst, call):
            attrs(owner, 0, {})
        for owner in (function, callee, call):
            attrs(owner, 1, dict(noundef=0))
            attrs(owner, 2, dict(noundef=0, signext=0) if owner == function and rv else dict(noundef=0))
        self.frame_address_site = inst

    def frame_stack_read(self, function, inst, callee, attributes):
        """A fixed frame is observable through RSP. Only a spill-free tail forwarder qualifies."""
        a = self.a
        size = S()
        constraints = a.GetInlineAsmConstraintString(callee, C.byref(size))
        if C.string_at(constraints, size.value) != b"={rsp},~{dirflag},~{fpsr},~{flags}":
            return False
        a.GetInlineAsmAsmString(callee, C.byref(size))
        sig = a.GetInlineAsmFunctionType(callee)
        frame = [a.string(a.GetStringAttributeValue, attr, U) for attr in attributes
                 if a.IsStringAttribute(attr) and a.string(a.GetStringAttributeKind, attr, U) == "frame-pointer"]
        if (size.value or not a.GetInlineAsmHasSideEffects(callee) or a.GetInlineAsmNeedsAlignedStack(callee)
                or a.GetInlineAsmDialect(callee) or a.GetInlineAsmCanUnwind(callee)
                or a.GetTarget(self.module) != b"x86_64-unknown-linux-gnu"
                or a.GetDataLayoutStr(self.module) != b"e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
                or frame != ["all"] or not self.has_strict_fp(function)
                or self.source_abi_witness(function) != {"target_cpu":"x86-64", "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"}
                or a.GetInstructionCallConv(inst) or a.GetNumOperandBundles(inst) or a.GetTailCallKind(inst) != 1
                or a.GetCalledFunctionType(inst) != sig or a.IsFunctionVarArg(sig) or a.CountParamTypes(sig)
                or a.GetNumArgOperands(inst) or a.GetPointerAddressSpace(a.TypeOf(callee))
                or a.GetTypeKind(a.TypeOf(inst)) != 12 or a.GetPointerAddressSpace(a.TypeOf(inst))):
            self.reject("unsupported x86 stack pointer read")
        first = a.GetFirstBasicBlock(function)
        block = list(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, first))
        if (a.GetNextBasicBlock(first) or len(block) != 3 or block[0] != inst or a.GetInstructionOpcode(block[1]) != 45
                or a.GetInstructionOpcode(block[2]) != 1 or a.GetNumOperands(block[2]) or a.CountParams(function) != 2):
            self.reject("x86 stack pointer read requires one direct tail transfer")
        params = (P * 2)()
        a.GetParams(function, params)
        call = block[1]
        target = a.GetCalledValue(call)
        if (a.GetTypeKind(a.TypeOf(params[0])) != 12 or a.GetPointerAddressSpace(a.TypeOf(params[0]))
                or a.GetTypeKind(a.TypeOf(params[1])) != 8 or a.GetIntTypeWidth(a.TypeOf(params[1])) != 32
                or not a.IsAFunction(target) or a.GetFirstBasicBlock(target) or a.GetLinkage(target)
                or a.GetVisibility(target) != 1 or a.GetInstructionCallConv(call) or a.GetNumOperandBundles(call)
                or a.GetTailCallKind(call) != 1 or a.GetNumArgOperands(call) != 2
                or a.GetOperand(call, 0) != params[0] or a.GetOperand(call, 1) != inst
                or a.GetTypeKind(a.TypeOf(call)) != 0 or a.GetCalledFunctionType(call) != a.GlobalGetValueType(target)):
            self.reject("x86 stack pointer must reach the hidden tail declaration as argument two")
        if (a.IsFunctionVarArg(a.GlobalGetValueType(target)) or a.GetFunctionCallConv(target)
                or a.GetPointerAddressSpace(a.TypeOf(target)) or self.control_effects(target)
                or self.control_effects(function) or a.GetGC(function)):
            self.reject("invalid x86 stack pointer caller or declaration")
        allowed = {"frame-pointer", "target-cpu", "target-features", "stack-protector-buffer-size",
                   "tune-cpu", "min-legal-vector-width"}
        for attr in attributes:
            if a.IsStringAttribute(attr):
                if a.string(a.GetStringAttributeKind, attr, U) in allowed:
                    continue
            elif a.IsEnumAttribute(attr):
                if self.attribute_names.get(a.GetEnumAttributeKind(attr)) in {"sspstrong", "strictfp", "nounwind", "uwtable"}:
                    continue
            self.reject("unsupported x86 stack pointer caller attributes")
        for site in (inst, call):
            attrs = list(self.attribute_records(site, 0xffffffff, True))
            if (len(attrs) != 2 or any(not a.IsEnumAttribute(x) or a.GetEnumAttributeValue(x) for x in attrs)
                    or {self.attribute_names.get(a.GetEnumAttributeKind(x)) for x in attrs} != {"nounwind", "strictfp"}):
                self.reject("x86 stack pointer forwarding requires nounwind strictfp")
        for site, is_call, count in ((function, False, 2), (target, False, 2), (inst, True, 0), (call, True, 2)):
            if list(self.attribute_records(site, 0, is_call)):
                self.reject("unsupported x86 stack pointer result attributes")
            for slot in range(1, count + 1):
                for attr in self.attribute_records(site, slot, is_call):
                    if (not a.IsEnumAttribute(attr) or a.GetEnumAttributeValue(attr)
                            or self.attribute_names.get(a.GetEnumAttributeKind(attr)) != "noundef"):
                        self.reject("unsupported x86 stack pointer parameter attributes")
        self.frame_reads[inst] = None
        return True

    def pointer_rotate_candidate(self, value, callee):
        # A candidate has no authority to bypass the complete contract below.
        size = S()
        data = self.a.GetInlineAsmAsmString(callee, C.byref(size))
        ty = self.a.TypeOf(value)
        kind = self.a.GetTypeKind(ty)
        if kind == 12:
            pattern = b"rol $$2*8+1, $0"
        elif kind == 8 and self.a.GetIntTypeWidth(ty) == 64:
            pattern = b"ror $$2*8+1, $0"
        else:
            return False
        return size.value == len(pattern) and C.string_at(data, size.value) == pattern

    def pointer_rotate_contract(self, value, callee):
        """Recognize one parsed x86-64 instruction, never assemble source text."""
        if value in self.rotate_locations:
            return
        a = self.a
        function = a.GetBasicBlockParent(a.GetInstructionParent(value))
        ty = a.TypeOf(value)
        sig = a.GetInlineAsmFunctionType(callee)
        n = S()
        raw = a.GetInlineAsmConstraintString(callee, C.byref(n))
        layout = (a.GetDataLayoutStr(self.module) or b"").decode()
        abi = self.source_abi_witness(function)
        if (not self.pointer_rotate_candidate(value, callee)
                or a.GetTarget(self.module) != b"x86_64-unknown-linux-gnu" or not layout.startswith("e-")
                or self.linux_syscall_profile is not None or not self.has_strict_fp(function)
                or abi not in (None, {"target_cpu":"x86-64", "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"})
                or a.ABISizeOfType(self.layout, ty) != 8
                or (a.GetTypeKind(ty) == 12 and a.GetPointerAddressSpace(ty))
                or C.string_at(raw, n.value) != b"=r,0,~{dirflag},~{fpsr},~{flags}"
                or a.GetInlineAsmDialect(callee) or a.GetInlineAsmNeedsAlignedStack(callee)
                or a.GetInlineAsmHasSideEffects(callee) or a.GetInlineAsmCanUnwind(callee)
                or a.GetInstructionCallConv(value) or a.GetNumOperandBundles(value) or a.GetTailCallKind(value) != 1
                or a.GetInstructionOpcode(value) != 45 or sig != a.GetCalledFunctionType(value)
                or a.IsFunctionVarArg(sig) or a.CountParamTypes(sig) != 1 or a.GetReturnType(sig) != ty
                or a.GetNumArgOperands(value) != 1 or a.GetPointerAddressSpace(a.TypeOf(callee))):
            self.reject("unsupported x86 pointer rotate contract")
        for token in layout.split("-"):
            fields = token.split(":")
            if ((re.fullmatch("p0*", fields[0]) and (fields[1] != "64" or len(fields) >= 5 and fields[4] != "64"))
                    or token.startswith("ni:") or token[:1] in {"A", "G", "P"} and token[1:] != "0"):
                self.reject("x86 pointer rotate requires an integral 64-bit AS0 pointer and index")
        arg = a.GetOperand(value, 0)
        if (a.TypeOf(arg) != ty or not (a.IsAArgument(arg) or a.IsAInstruction(arg))):
            self.reject("x86 pointer rotate requires a matching SSA operand")
        attrs = []
        for slot in (0, 1, 0xffffffff):
            for attr in self.attribute_records(value, slot, True):
                if slot != 0xffffffff or not a.IsEnumAttribute(attr) or a.GetEnumAttributeValue(attr):
                    self.reject("unsupported x86 pointer rotate attributes")
                attrs.append(self.attribute_names.get(a.GetEnumAttributeKind(attr)))
        if len(attrs) != 3 or set(attrs) != {"memory", "nounwind", "strictfp"}:
            self.reject("x86 pointer rotate requires exact nounwind strictfp memory(none)")
        entries = a.InstructionGetAllMetadataOtherThanDebugLoc(value, C.byref(n))
        try:
            debug = a.GetMDKindIDInContext(self.context, b"dbg", 3)
            positions = [i for i in range(n.value) if a.ValueMetadataEntriesGetKind(entries, i) != debug]
            if (len(positions) != 1 or a.ValueMetadataEntriesGetKind(entries, positions[0]) != self.srcloc_metadata_kind):
                self.reject("x86 pointer rotate requires only the original srcloc attachment")
            md = a.ValueMetadataEntriesGetMetadata(entries, positions[0])
            site = self.register_source_location(md, "x86 pointer rotate")
            if (site["storage"] != "uniqued" or len(site["operands"]) != 1
                    or site["operands"][0]["width"] != 64):
                self.reject("x86 pointer rotate requires a uniqued i64 srcloc")
            self.rotate_locations[value] = int(site["operands"][0]["bits"])
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)

    def pointer_rotate(self, value, callee, args, instructions):
        self.pointer_rotate_contract(value, callee)
        if len(args) != 1 or args[0]["kind"] != "value":
            self.reject("x86 pointer rotate requires an SSA value")
        integer_input = self.a.GetTypeKind(self.a.TypeOf(value)) == 8
        self.x86_rotates.append({
            "profile": "x86_64_linux_ror17_i64_v1" if integer_input else "x86_64_linux_rol17_ptr_v1",
            "site": {k: self.source_sites[value][k] for k in ("function", "block", "source_instruction")},
            "instruction": len(instructions), "input": args[0]["id"], "result": self.values[value],
            "srcloc": self.rotate_locations[value]})
        ty = self.integer_type(64)
        def binary(kind, lhs, rhs):
            return self.synthetic({"op":"binary", "kind":kind, "lhs":lhs, "rhs":rhs, "flags":[]}, ty, instructions)
        if integer_input:
            stable = self.synthetic({"op":"freeze", "value":args[0]}, ty, instructions)
            right = binary("l_shr", stable, self.literal(17))
            left = binary("shl", stable, self.literal(47))
            return {"op":"binary", "kind":"or", "lhs":right, "rhs":left, "flags":[]}
        integer = self.synthetic({"op":"cast", "kind":"ptr_to_int", "value":args[0]}, ty, instructions)
        stable = self.synthetic({"op":"freeze", "value":integer}, ty, instructions)
        left = binary("shl", stable, self.literal(17))
        right = binary("l_shr", stable, self.literal(47))
        return {"op":"cast", "kind":"int_to_ptr", "value":binary("or", left, right)}

    def fp_register_barrier_shape(self, value, callee):
        a = self.a
        triple = a.GetTarget(self.module).decode()
        size, constraints_size = S(), S()
        asm = a.GetInlineAsmAsmString(callee, C.byref(size))
        constraints = a.GetInlineAsmConstraintString(callee, C.byref(constraints_size))
        return (a.GetInstructionOpcode(value) == 45 and a.GetTypeKind(a.TypeOf(value)) in {2, 3}
                and triple.split("-")[0] == "aarch64"
                and size.value == 0 and C.string_at(constraints, constraints_size.value) == b"=w,0")

    def fp_register_barrier(self, value, callee, signature, args):
        a = self.a
        source_type = a.GetInlineAsmFunctionType(callee)
        if (not self.fp_register_barrier_shape(value, callee)
                or self.linux_syscall_profile is not None
                or not a.GetInlineAsmHasSideEffects(callee)
                or a.GetInlineAsmNeedsAlignedStack(callee) or a.GetInlineAsmDialect(callee) != 0
                or a.GetInlineAsmCanUnwind(callee) or a.GetInstructionCallConv(value) != 0
                or a.GetTailCallKind(value) not in {0, 1, 3} or a.GetNumOperandBundles(value)
                or a.GetFastMathFlags(value) != 0 or source_type != a.GetCalledFunctionType(value)
                or a.IsFunctionVarArg(source_type) or signature["abi"] != "c" or signature["variadic"]
                or len(args) != 1 or signature["params"] != [signature["result"]]
                or self.types[signature["result"]] not in [{"kind":"float","bits":32},{"kind":"float","bits":64}]
                or signature.get("return_storage") is not None or signature.get("result_attributes")
                or any(signature.get("param_attributes", []))):
            self.reject("unsupported exact ordered FP register barrier InlineAsm/source contract")
        attributes = []
        for index in [0, 1, 0xffffffff]:
            for attribute in self.attribute_records(value, index, True):
                if not a.IsEnumAttribute(attribute):
                    self.reject("FP register barrier requires enum-zero source attributes")
                name = self.attribute_names.get(a.GetEnumAttributeKind(attribute))
                if (a.GetEnumAttributeValue(attribute) != 0
                        or index == 0xffffffff and name not in {"nounwind", "strictfp"}
                        or index != 0xffffffff and name != "noundef"):
                    self.reject("unsupported FP register barrier call attribute")
                attributes.append({"index":index,"name":name,"value":0})
        attributes.sort(key=lambda item:(item["index"],item["name"]))
        source = {"schema":"ocore.llvm-fp-register-barrier-source/v1",
                  "site":{key:self.source_sites[value][key] for key in ("function","block","source_instruction")},
                  "original_target":a.GetTarget(self.module).decode(),
                  "assembly":[],"constraints":list(b"=w,0"),"side_effects":True,"align_stack":False,
                  "dialect":0,"can_unwind":False,"calling_convention":0,"tail_kind":a.GetTailCallKind(value),
                  "fast_math":0,"operand_bundles":0,"call_opcode":45,"signature":signature,"attributes":attributes,
                  "srcloc":self.fp_srcloc.get(value)}
        self.fp_register_barrier_seen = True
        self.refinements.add("ordered scalar FP register barrier/v1: exact original AArch64 empty sideeffect tied =w,0 scalar32/64 contract; genuine call attributes/FMF/effects/typed contextual srcloc retained; ordered bit materialization including unused operand computation, not arithmetic, platform authority, a pure leaf, universal flags/traps or a provider")
        return {"op":"fp_register_barrier","value":args[0],"source":source}

    # Capture only the canonical Clang Linux musl spellings. FS:0 reads a
    # memory word, whereas TPIDR_EL0 and tp are architectural registers.
    THREAD_READS = {
        b"x86_64-unknown-linux-musl": (
            b"mov %fs:0,$0", b"=r,~{dirflag},~{fpsr},~{flags}", False,
            b"e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            "x86-64", "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"),
        b"aarch64-unknown-linux-musl": (
            b"mrs $0,tpidr_el0", b"=r", False,
            b"e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
            "generic", "+fp-armv8,+neon,+v8a,-fmv"),
        b"riscv64-unknown-linux-musl": (
            b"mv $0, tp", b"=r", True, b"e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
            "generic-rv64", "3bbb0b065d7c348bc95dcccad2c3f6925cd5396e5c3dd8578bfe1a98a93801dc"),
    }

    def check_fast_thread_readers(self):
        """The enclosing helper may use fastcc. Its inline assembly must still use C."""
        a = self.a
        original = self.symbol
        for fn in sorted(self.fast_thread_readers, key=a.name):
            self.symbol = a.name(fn)
            ty = a.GlobalGetValueType(fn)
            if (a.GetLinkage(fn) != 8 or a.IsFunctionVarArg(ty) or fn in self.indirect_callees):
                self.reject("fastcc thread reader requires an internal fixed direct-call ABI")
            # A blockaddress refers to the label, not to the Function in
            # LLVM 22's use list. Check the labels independently.
            for block in a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, fn):
                label = a.BasicBlockAsValue(block)
                if any(a.IsABlockAddress(a.GetUser(use))
                       for use in a.sequence(a.GetFirstUse, a.GetNextUse, label)):
                    self.reject("block address exposes a fastcc thread reader")
            signature = self.signature(ty, fn)
            for use in a.sequence(a.GetFirstUse, a.GetNextUse, fn):
                call = a.GetUser(use)
                if (not a.IsAInstruction(call) or a.GetInstructionOpcode(call) != 45
                        or a.GetCalledValue(call) != fn or a.GetCalledFunctionType(call) != ty
                        or a.GetNumOperandBundles(call) or a.GetInstructionCallConv(call) != 8
                        or any(a.GetOperand(call, i) == fn for i in range(a.GetNumArgOperands(call)))
                        or self.signature(ty, call, call=True) != signature):
                    self.reject("fastcc thread reader requires ordinary matching direct calls")
        self.symbol = original

    def check_x86_atomic_storage(self, pointer, fn, nonnull):
        """Reject known conflicts with the four-byte coherent RAM precondition.

        Pointer loads, calls and run-time offsets still need the execution
        contract. A type annotation alone says nothing about alignment.
        """
        a = self.a
        work = [(pointer, 0)]
        seen = {}
        has_origin = False
        while work:
            root, delta = work.pop()
            if root in seen:
                if seen[root] != delta:
                    self.reject("inconsistent offsets on x86 inline atomic storage")
                continue
            seen[root] = delta
            code = (a.GetInstructionOpcode(root) if a.IsAInstruction(root)
                    else a.GetConstOpcode(root) if a.IsAConstantExpr(root) else None)
            if code == 29:
                element = a.GetGEPSourceElementType(root)
                if (not a.IsInBounds(root) or a.GetNumOperands(root) != 2
                        or a.GetTypeKind(element) != 8 or a.GetIntTypeWidth(element) != 8):
                    self.reject("x86 inline atomic requires an inbounds byte offset")
                offset = a.GetOperand(root, 1)
                t = a.TypeOf(offset)
                if a.GetTypeKind(t) != 8 or a.GetIntTypeWidth(t) != 64:
                    self.reject("x86 inline atomic requires an i64 index")
                if a.IsAConstantInt(offset):
                    n = a.ConstIntGetZExtValue(offset)
                    if n % 4:
                        self.reject("x86 inline atomic byte offset must be a multiple of four")
                    if delta is not None:
                        delta += n - (1 << 64) if n >= 1 << 63 else n
                elif root != pointer and a.IsAInstruction(offset):
                    delta = None
                else:
                    self.reject("x86 inline atomic requires a fixed outer offset")
                work.append((a.GetOperand(root, 0), delta))
            elif code == 44:
                work.extend((a.GetIncomingValue(root, i), delta) for i in range(a.CountIncoming(root)))
            elif code == 46 and root != pointer:
                work.extend((a.GetOperand(root, i), delta) for i in (1, 2))
            elif a.IsAArgument(root):
                for attr in self.attribute_records(fn, self.values[root] + 1):
                    if (a.IsEnumAttribute(attr) and self.attribute_names.get(a.GetEnumAttributeKind(attr)) == "align"
                            and a.GetEnumAttributeValue(attr) < 4):
                        self.reject("x86 inline atomic pointer has a weaker explicit alignment")
                has_origin = True
            elif a.IsAGlobalVariable(root):
                ty = a.GlobalGetValueType(root)
                self.ty(ty)
                if (a.IsGlobalConstant(root) or a.GetAlignment(root) < 4 or not a.TypeIsSized(ty)
                        or delta is None or delta < 0 or delta + 4 > a.StoreSizeOfType(self.layout, ty)):
                    self.reject("x86 inline atomic lacks four writable aligned global bytes")
                has_origin = True
            elif code == 27 or (root != pointer and code == 45):
                has_origin = True
            elif root != pointer and code == 40 and a.IsAInstruction(a.GetOperand(root, 0)):
                has_origin = True
            elif root != pointer and nonnull and a.IsAConstantPointerNull(root):
                # A nullable merge must still have a live, non-null origin.
                continue
            else:
                self.reject("unsupported x86 inline atomic storage root")
        if not has_origin:
            self.reject("x86 inline atomic has no storage origin")

    def x86_inline_atomic(self, value, callee, signature, args, instructions):
        """Translate only the Clang x86-64 musl volatile i32 locked memory operations."""
        a = self.a
        def raw(getter):
            count = S()
            data = getter(callee, C.byref(count))
            return C.string_at(data, count.value) if count.value else b""

        text = raw(a.GetInlineAsmAsmString)
        constraints = raw(a.GetInlineAsmConstraintString)
        operation = {b"xchg $0, $1": "xchg", b"lock ; xadd $0, $1": "add",
                     b"lock ; cmpxchg $3, $1": "cmpxchg"}.get(text)
        compare = operation == "cmpxchg"
        required = (b"={ax},=*m,{ax},r,~{memory},~{dirflag},~{fpsr},~{flags}" if compare else
                    b"=r,=*m,0,~{memory},~{dirflag},~{fpsr},~{flags}")
        fn = a.GetBasicBlockParent(a.GetInstructionParent(value))
        abi = self.source_abi_witness(fn) or {}
        _, _, _, layout, cpu, features = self.THREAD_READS[b"x86_64-unknown-linux-musl"]
        word, ptr = {"kind": "int", "bits": 32}, {"kind": "pointer", "address_space": 0}
        params = [ptr, word, word] if compare else [ptr, word]
        if (not operation or constraints != required
                or self.atomic_profile != self.ATOMIC_PROFILE or self.tls_profile
                or self.wide_volatile_profile or self.linux_syscall_profile
                or self.target_abi or a.GetDataLayoutStr(self.module) != layout
                or abi.get("target_cpu") != cpu or abi.get("target_features") != features
                or self.current_abi not in ("c", "fastcc") or not self.current_strict_fp
                or self.current_variadic or a.GetInstructionCallConv(value)
                or a.GetTailCallKind(value) not in (0, 1) or a.GetNumOperandBundles(value)
                or a.GetPointerAddressSpace(a.TypeOf(callee)) or a.GetInlineAsmDialect(callee)
                or a.GetInlineAsmNeedsAlignedStack(callee) or a.GetInlineAsmCanUnwind(callee)
                or not a.GetInlineAsmHasSideEffects(callee)
                or a.GetInlineAsmFunctionType(callee) != a.GetCalledFunctionType(value)
                or signature["variadic"] or signature["abi"] != "c"
                or signature.get("return_storage") is not None or signature.get("argument_storage")
                or signature.get("result_attributes") or any(signature.get("param_attributes", []))
                or self.types[signature["result"]] != word
                or [self.types[i] for i in signature["params"]] != params
                or len(args) != len(params) or any(arg["kind"] not in ("value", "int") for arg in args[1:])):
            self.reject("unsupported x86 inline atomic target, assembly or call shape")
        attrs, ranges = [], []
        for index in (*range(len(args) + 1), 0xffffffff):
            for attr in self.attribute_records(value, index, True):
                if a.IsStringAttribute(attr):
                    self.reject("unsupported x86 inline atomic string attribute")
                name = self.attribute_names.get(a.GetEnumAttributeKind(attr))
                if index == 1 and name == "elementtype" and a.IsTypeAttribute(attr):
                    if a.GetTypeAttributeValue(attr) != a.TypeOf(value):
                        self.reject("x86 inline atomic requires elementtype(i32)")
                    attrs.append(dict(index=index, name=name, type=word))
                elif 2 <= index <= len(args) and name == "range":
                    ranges.append(self.linux_constant_range(value, index, attr, width_required=32))
                elif (a.IsEnumAttribute(attr) and not a.GetEnumAttributeValue(attr)
                      and ((index == 1 and name == "nonnull")
                           or (index == 0xffffffff and name in ("nounwind", "strictfp")))):
                    attrs.append(dict(index=index, name=name, value=0))
                else:
                    self.reject("unsupported x86 inline atomic attribute")
        attrs.sort(key=lambda row: (row["index"], row["name"]))
        if ([row["name"] for row in attrs] not in (["elementtype", "nounwind", "strictfp"],
                                                    ["elementtype", "nonnull", "nounwind", "strictfp"])
                or len(ranges) != len({r["index"] for r in ranges})):
            self.reject("missing x86 inline atomic element type or call effects")
        location = self.x86_atomic_locations[value]
        if (location["storage"] != "uniqued" or len(location["operands"]) != 1
                or location["operands"][0]["width"] != 64):
            self.reject("x86 inline atomic requires one uniqued i64 srcloc")

        self.check_x86_atomic_storage(a.GetOperand(value, 0), fn, any(r["name"] == "nonnull" for r in attrs))
        if self.current_abi == "fastcc":
            self.fast_thread_readers.add(fn)

        def normalized(item):
            item = dict(item)
            if "ty" in item:
                item["type"] = self.types[item.pop("ty")]
            return item
        site = self.source_sites[value]
        if compare:
            rmw = dict(op="atomic_compare_exchange", pointer=args[0], expected=args[1], replacement=args[2],
                       success_ordering="seq_cst", failure_ordering="seq_cst", weak=False,
                       sync_scope=1, alignment=4, volatile=True)
            operands = ("pointer", "expected", "replacement")
        else:
            rmw = dict(op="atomic_rmw", kind=operation, ordering="seq_cst", sync_scope=1,
                       alignment=4, volatile=True, pointer=args[0], value=args[1])
            operands = ("pointer", "value")
        source = dict(schema="ocore.llvm-x86-inline-atomic-source/v1",
                      site={k: site[k] for k in ("function", "block", "source_instruction")},
                      assembly=list(text), constraints=list(constraints), side_effects=True,
                      align_stack=False, dialect=0, can_unwind=False, calling_convention=0,
                      tail_kind=a.GetTailCallKind(value), attributes=attrs, srcloc=location,
                      signature=dict(kind="function", params=params, result=word, variadic=False),
                      result_id=self.values[value], result_type=word,
                      operation=dict(rmw, **{key: normalized(rmw[key]) for key in operands}),
                      requires=dict(profile="coherent_ram_v1", ordinary_coherent_ram=True,
                                    natural_alignment=4, read_write_bytes=4, mmio=False))
        if ranges:
            source["constant_ranges"] = ranges
        self.refinements.add("x86-inline-atomic-v1 " + json.dumps(source, sort_keys=True, separators=(",", ":")))
        if compare:
            # CMPXCHG returns the observed old value in EAX on either path.
            # Extract it once from the same atomic event, never reload memory.
            fields = [signature["result"], self.ty(a.IntTypeInContext(self.context, 1))]
            pair = dict(kind="struct", fields=fields, packed=False)
            if pair not in self.types:
                self.types.append(pair)
            result = self.synthetic(rmw, self.types.index(pair), instructions)
            return dict(op="extract_value", aggregate=result, indices=[0])
        return rmw

    def inline_thread_read(self, value, callee, signature, args):
        a = self.a
        def raw(getter):
            size = S()
            ptr = getter(callee, C.byref(size))
            return C.string_at(ptr, size.value) if size.value else b""
        template, constraints, side, layout, cpu, features = self.THREAD_READS[a.GetTarget(self.module)]
        fn = a.GetBasicBlockParent(a.GetInstructionParent(value))
        abi = self.source_abi_witness(fn) or {}
        actual = abi.get("target_features") or ""
        rv = cpu == "generic-rv64"
        if (self.tls_profile != self.TLS_PROFILE or self.linux_syscall_profile
                or self.atomic_profile or self.wide_volatile_profile or self.current_abi not in ("c", "fastcc")
                or not self.current_strict_fp or a.GetDataLayoutStr(self.module) != layout
                or abi.get("target_cpu") != cpu or self.target_abi != ("lp64d" if rv else None)
                or (hashlib.sha256(actual.encode()).hexdigest() if rv else actual) != features
                or a.GetInstructionOpcode(value) != 45 or a.GetInstructionCallConv(value)
                or a.GetTailCallKind(value) not in (0, 1) or a.GetNumOperandBundles(value)
                or a.GetPointerAddressSpace(a.TypeOf(callee)) or a.GetInlineAsmDialect(callee)
                or a.GetInlineAsmNeedsAlignedStack(callee) or a.GetInlineAsmCanUnwind(callee)
                or bool(a.GetInlineAsmHasSideEffects(callee)) != side
                or raw(a.GetInlineAsmAsmString) != template or raw(a.GetInlineAsmConstraintString) != constraints
                or a.GetInlineAsmFunctionType(callee) != a.GetCalledFunctionType(value)
                or args or signature["params"] or signature["variadic"] or signature["abi"] != "c"
                or signature.get("return_storage") is not None or signature.get("argument_storage")
                or signature.get("result_attributes") or self.types[signature["result"]] != {"kind":"int","bits":64}
                or self.attribute_records(value, 0, True)):
            self.reject("unsupported Linux inline thread read target, signature or assembly")
        attrs = []
        for attr in self.attribute_records(value, 0xffffffff, True):
            if not a.IsEnumAttribute(attr) or a.GetEnumAttributeValue(attr):
                self.reject("unsupported Linux inline thread read attribute")
            attrs.append(self.attribute_names.get(a.GetEnumAttributeKind(attr)))
        expected = ["nounwind", "strictfp"] if side else ["memory", "nounwind", "strictfp"]
        if len(attrs) != len(expected) or set(attrs) != set(expected):
            self.reject("Linux inline thread read requires exact call effects")
        location = self.linux_srcloc[value]
        if (location["storage"] != "uniqued" or len(location["operands"]) != 1
                or location["operands"][0]["width"] != 64):
            self.reject("Linux inline thread read requires one uniqued i64 srcloc")
        site = self.source_sites[value]
        source = dict(schema="ocore.llvm-linux-thread-read-source/v1",
                      site={k:site[k] for k in ("function","block","source_instruction")},
                      assembly=list(template), constraints=list(constraints), side_effects=side,
                      align_stack=False, dialect=0, can_unwind=False, calling_convention=0,
                      tail_kind=a.GetTailCallKind(value), signature=signature, srcloc=location,
                      attributes=[dict(index=0xffffffff, name=name, value=0) for name in expected])
        if self.current_abi == "fastcc":
            self.fast_thread_readers.add(fn)
        self.refinements.add("Linux thread read requires per-thread ABI setup and a stable thread pointer. "
                             "On x86-64 FS:0 must be a readable, stable 64-bit self word. No provider is supplied.")
        return dict(op="linux_thread_read", source=source)

    def linux_source_location(self, metadata):
        a = self.a
        value = a.MetadataAsValue(self.context, metadata) if metadata else None
        if not value or a.GetMetadataKind(metadata) != 4 or not a.IsAMDNode(value):
            self.reject("Linux raw-syscall srcloc requires an actual MDTuple")
        count = a.GetMDNodeNumOperands(value)
        if not count:
            self.reject("Linux raw-syscall srcloc requires a nonempty constant-integer tuple")
        operands = (P * count)()
        a.GetMDNodeOperands(value, operands)
        integers = []
        for operand in operands:
            if not operand or not a.IsAConstantInt(operand):
                self.reject("Linux raw-syscall srcloc only admits typed constant integers")
            width = a.GetIntTypeWidth(a.TypeOf(operand))
            if not 1 <= width <= 64:
                self.reject("Linux raw-syscall srcloc integer width must be 1..64")
            integers.append({"width": width, "bits": str(a.ConstIntGetZExtValue(operand))})
        # Reconstruct only an interned tuple in the same context, without
        # changing any module attachment. Identity against this uniqued node
        # distinguishes original distinct storage; parsed verified source has
        # no temporary nodes. Single-constant MetadataAsValue printers unwrap
        # tuples, so no printer text or context numeric kind is used here.
        members = (P * count)(*(a.ValueAsMetadata(operand) for operand in operands))
        interned = a.MDNodeInContext2(self.context, members, count)
        storage = "uniqued" if interned == metadata else "distinct"
        if metadata not in self.linux_locations:
            self.linux_locations[metadata] = len(self.linux_locations)
        return {"node": self.linux_locations[metadata], "storage": storage, "operands": integers}

    def x86_futex_shape(self, value, callee):
        a = self.a
        def raw(getter):
            size = S()
            data = getter(callee, C.byref(size))
            return C.string_at(data, size.value) if size.value else b""
        if (a.GetTarget(self.module) != b"x86_64-unknown-linux-gnu"
                or a.GetDataLayoutStr(self.module) !=
                b"e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
                or self.source_abi_witness(a.GetBasicBlockParent(a.GetInstructionParent(value))) not in (
                    None, {"target_cpu":"x86-64", "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"})
                or a.GetPointerAddressSpace(a.TypeOf(callee))
                or raw(a.GetInlineAsmAsmString) != b"syscall\n\t"
                or raw(a.GetInlineAsmConstraintString) !=
                b"={ax},0,{rdi},{rsi},{rdx},{r10},~{memory},~{cc},~{r11},~{cx},~{dirflag},~{fpsr},~{flags}"
                or a.GetNumArgOperands(value) != 5 or a.GetNumOperandBundles(value)):
            return False
        operands = [a.GetOperand(value, i) for i in range(5)]
        types = [a.TypeOf(v) for v in [value, *operands]]
        return (all(a.GetTypeKind(ty) == 8 for ty in types)
                and [a.GetIntTypeWidth(ty) for ty in types] in (
                    [64, 64, 64, 32, 32, 64], [64, 64, 64, 32, 32, 32])
                and all(a.IsAConstantInt(v) and a.ConstIntGetZExtValue(v) == bits
                        for v, bits in ((operands[0], 202), (operands[4], 0))))

    def signal_mask_shape(self, value, callee):
        """Match the three LP64 glibc rt_sigprocmask call signatures."""
        a = self.a
        target = a.GetTarget(self.module)
        spec = {
            b"x86_64-unknown-linux-gnu": (
                b"syscall\n\t", b"={ax},0,{rdi},{rsi},{rdx},{r10},~{memory},~{cc},~{r11},~{cx},~{dirflag},~{fpsr},~{flags}",
                [64, 64, 32, 64, 64, 32], 14, 4),
            b"aarch64-unknown-linux-gnu": (
                b"svc\t0\t// syscall SYS_ify(rt_sigprocmask)", b"={x0},{x8},{x0},{x1},{x2},{x3},~{memory}",
                [64] * 6, 135, 4),
            b"riscv64-unknown-linux-gnu": (
                b"scall\n\t", b"={x10},{x17},{x11},{x12},{x13},{x10},~{memory}",
                [64] * 6, 135, 3),
        }.get(target)
        if (not spec or a.GetNumArgOperands(value) != 5 or a.GetNumOperandBundles(value)
                or a.GetPointerAddressSpace(a.TypeOf(callee)) or a.GetTailCallKind(value)):
            return False
        assembly, constraints, widths, number, size_slot = spec
        for getter, expected in ((a.GetInlineAsmAsmString, assembly), (a.GetInlineAsmConstraintString, constraints)):
            length = S()
            raw = getter(callee, C.byref(length))
            if length.value != len(expected) or C.string_at(raw, length.value) != expected:
                return False
        args = [a.GetOperand(value, i) for i in range(5)]
        types = [a.TypeOf(v) for v in [value, *args]]
        return (all(a.GetTypeKind(t) == 8 for t in types)
                and [a.GetIntTypeWidth(t) for t in types] == widths
                and all(a.IsAConstantInt(v) and a.ConstIntGetZExtValue(v) == bits
                        for v, bits in ((args[0], number), (args[size_slot], 8))))

    def linux_syscall(self, value, callee, signature, args):
        a = self.a
        if self.linux_syscall_profile != "linux-user-raw-v1":
            self.reject("InlineAsm requires explicit audited --linux-syscall-profile linux-user-raw-v1")
        triple = a.GetTarget(self.module).decode()
        fields = triple.split("-")
        if "linux" not in fields:
            self.reject("Linux syscall profile requires the original Linux source target")
        arch = fields[0]
        descriptors = {
            "x86_64": (b"syscall", ["={ax}", "{ax}"], ["{di}", "{si}", "{dx}", "{r10}", "{r8}", "{r9}"], ["~{rcx}", "~{r11}", "~{memory}", "~{dirflag}", "~{fpsr}", "~{flags}"]),
            "aarch64": (b"svc 0", ["={x0}", "{x8}"], ["{x0}", "{x1}", "{x2}", "{x3}", "{x4}", "{x5}"], ["~{memory}", "~{cc}"]),
            "riscv64": (b"ecall\n\t", ["={x10}", "{x17}"], ["{x10}", "{x11}", "{x12}", "{x13}", "{x14}", "{x15}"], ["~{memory}"]),
        }
        if arch not in descriptors or not 1 <= len(args) <= 7:
            self.reject("unsupported Linux raw-syscall ISA/arity")
        template, fixed, registers, clobbers = descriptors[arch]
        def raw(getter):
            size = S()
            pointer = getter(callee, C.byref(size))
            return C.string_at(pointer, size.value) if size.value else b""
        assembly = raw(a.GetInlineAsmAsmString)
        constraints = raw(a.GetInlineAsmConstraintString)
        expected = ",".join(fixed + registers[:len(args)-1] + clobbers).encode()
        source_type = a.GetInlineAsmFunctionType(callee)
        futex = self.x86_futex_shape(value, callee)
        mask = self.signal_mask_shape(value, callee)
        if ((not (futex or mask) and (assembly != template or constraints != expected))
                or not a.GetInlineAsmHasSideEffects(callee)
                or a.GetInlineAsmNeedsAlignedStack(callee) or a.GetInlineAsmDialect(callee) != 0
                or a.GetInlineAsmCanUnwind(callee) or a.GetInstructionCallConv(value) != 0
                or a.GetTailCallKind(value) not in {0, 1, 3}
                or source_type != a.GetCalledFunctionType(value)
                or a.IsFunctionVarArg(source_type)
                or signature["abi"] != "c" or signature["variadic"]
                or (not (futex or mask) and any(self.types[ty] != {"kind": "int", "bits": 64}
                                      for ty in [signature["result"], *signature["params"]]))
                or len(signature["params"]) != len(args)
                or signature.get("return_storage") is not None
                or signature.get("result_attributes")
                or any(signature.get("param_attributes", []))):
            self.reject("unsupported exact Linux raw-syscall InlineAsm/signature/constraint contract")
        attributes, constant_ranges = [], []
        for index in [0, *range(1, len(args)+1), 0xffffffff]:
            for attribute in self.attribute_records(value, index, True):
                if not a.IsEnumAttribute(attribute):
                    if (not a.IsStringAttribute(attribute) and not a.IsTypeAttribute(attribute)
                            and a.GetEnumAttributeKind(attribute) == a.GetEnumAttributeKindForName(b"range", 5)):
                        constant_ranges.append(self.linux_constant_range(value, index, attribute))
                        continue
                    self.reject("raw-syscall source attributes require supported enum-zero witnesses")
                name = self.attribute_names.get(a.GetEnumAttributeKind(attribute))
                if ((index == 0xffffffff and name not in {"nounwind", "strictfp"})
                        or index != 0xffffffff and name != "noundef"
                        or a.GetEnumAttributeValue(attribute) != 0):
                    self.reject("unsupported exact raw-syscall callsite attribute witness")
                attributes.append({"index": index, "name": name, "value": 0})
        attributes.sort(key=lambda item: (item["index"], item["name"]))
        constant_ranges.sort(key=lambda item: item["index"])
        witness = {"schema": "ocore.llvm-linux-syscall-source/v2" if constant_ranges else "ocore.llvm-linux-syscall-source/v1", "site": {key: self.source_sites[value][key] for key in ("function", "block", "source_instruction")},
                   "assembly": list(assembly), "constraints": list(constraints),
                   "side_effects": True, "align_stack": False, "dialect": 0, "can_unwind": False,
                   "calling_convention": 0, "tail_kind": a.GetTailCallKind(value),
                   "signature": signature, "attributes": attributes, "srcloc": self.linux_srcloc.get(value)}
        if constant_ranges:
            witness["constant_ranges"] = constant_ranges
            self.refinements.add("linux raw-syscall source/v2: exact typed ConstantRange callslot endpoints retained through same-context original AttributeRef constructor identity; unsigned modular lower-inclusive/upper-exclusive range, empty [0,0), poison outside; no value-in-range assumption, optimization, ABI narrowing, purity, no-return or provider discharge")
        if futex:
            if constant_ranges:
                self.reject("unsupported futex range witness")
            self.refinements.add("linux-user-raw-v1: x86-64 Linux futex 202 with tied RAX, 64-bit address, 32-bit operation and value, and literal zero in R10. The original operand widths and memory effects are retained. No Linux provider or scheduling behavior is inferred.")
        elif not mask:
            self.refinements.add("linux-user-raw-v1: original Linux target, exact fixed-register i64 operands/result, ordered opaque memory/platform effects, source constraints/clobbers/flags/call attributes and contextual typed srcloc witness retained; own ISA syscall instruction only; no number translation, syscall purity, errno wrapper, provider implementation or resource closure inferred")
        arguments = args[1:]
        if mask:
            if (not any(p["function"] == self.symbol and "guard" in p for p in self.stack_protection)
                    or constant_ranges or not witness["srcloc"] or attributes != [
                        dict(index=0xffffffff, name=name, value=0) for name in ("nounwind", "strictfp")]):
                self.reject("unsupported signal mask source, guard or attribute witness")
            # The RV64 wrapper lists a1,a2,a3,a0. The operation is always
            # in Linux argument order. The source witness stays untouched.
            if arch == "riscv64":
                arguments = [args[4], *args[1:4]]
            self.refinements.add("Linux rt_sigprocmask arguments follow the original register constraints. Signal state and kernel services require an explicit provider.")
        return {"op": "linux_syscall", "number": args[0], "arguments": arguments, "source": witness}

    def linux_constant_range(self, instruction, slot, original, *, width_required=64):
        a = self.a
        count = a.GetNumArgOperands(instruction)
        # Reject before GetOperand: the native C API must never see an invalid
        # function slot or out-of-bounds operand, even on a forged caller.
        if slot == 0xffffffff or not 0 <= slot <= count:
            self.reject("ConstantRange requires an actual call result/argument slot")
        llvm_type = a.TypeOf(instruction) if slot == 0 else a.TypeOf(a.GetOperand(instruction, slot - 1))
        if a.GetTypeKind(llvm_type) != 8:
            self.reject("ConstantRange raw-syscall slot requires an integer type")
        width = a.GetIntTypeWidth(llvm_type)
        if width != width_required:
            self.reject(f"ConstantRange inline assembly slot requires its original i{width_required} type")
        kind = a.GetEnumAttributeKindForName(b"range", 5)
        if (not kind or a.IsEnumAttribute(original) or a.IsStringAttribute(original)
                or a.IsTypeAttribute(original) or a.GetEnumAttributeKind(original) != kind):
            self.reject("ConstantRange requires its actual non-enum source attribute kind")
        message = a.PrintValueToString(instruction)
        try:
            text = C.string_at(message).decode()
        finally:
            a.DisposeMessage(message)
        try:
            candidates = constant_range_candidates(text)
        except ImportFailure as error:
            self.reject(str(error))
        matches = []
        for bits, lower, upper in candidates:
            if bits != width:
                continue
            words = (width + 63) // 64
            lo = (Q * words)(*((lower >> (64 * index)) & ((1 << 64) - 1) for index in range(words)))
            hi = (Q * words)(*((upper >> (64 * index)) & ((1 << 64) - 1) for index in range(words)))
            if a.CreateConstantRangeAttribute(self.context, kind, width, lo, hi) == original:
                matches.append((lower, upper))
        if len(matches) != 1:
            self.reject("ConstantRange candidate lacks unique exact original callslot AttributeRef identity")
        lower, upper = matches[0]
        return {"index": slot, "name": "range", "schema": "ocore.llvm-constant-range-attribute/v1",
                "storage": "context_uniqued_constant_range_attribute", "width": width,
                "lower": str(lower), "upper": str(upper)}

    def bind_debug_records(self, audit):
        """Cross-check the typed API with the independently decoded bitcode.

        LLVM22's C API cannot distinguish dbg_declare_value from dbg_assign.
        The bitcode audit rejects that unsupported record before this walk.
        Records describe debugger locations, never executable assignments.
        """
        a = self.a
        definitions = [value for value in a.sequence(a.GetFirstFunction, a.GetNextFunction, self.module)
                       if a.GetFirstBasicBlock(value)]
        codes = audit["function_debug_record_codes"]
        if len(definitions) != len(codes):
            self.reject("debug record audit and C API definition inventories disagree")
        code_kinds = {61: 2, 62: 1, 63: 3, 64: 2, 65: 0}
        names = {0: "label", 1: "declare", 2: "value", 3: "assign"}
        self.debug_record_codes = dict(zip(definitions, codes))
        for function, expected in zip(definitions, codes):
            observed = []
            for block, bb in enumerate(a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, function)):
                for index, inst in enumerate(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, bb)):
                    for ordinal, record in enumerate(a.sequence(a.GetFirstDbgRecord, a.GetNextDbgRecord, inst)):
                        kind = a.DbgRecordGetKind(record)
                        if kind not in names:
                            self.reject(f"unsupported parsed debug record kind {kind}")
                        observed.append(kind)
                        self.debug_records.append({"kind": names[kind], "ordinal": ordinal,
                            "site": {"function": a.name(function), "block": block, "source_instruction": index}})
            if any(code not in code_kinds for code in expected) or observed != [code_kinds[code] for code in expected]:
                self.reject("debug record bitcode and C API ordered inventories disagree")

    def debug_assignment_attachment(self, value, metadata, global_value):
        validate_diassign_attachment(self.a, self.context, value, metadata, global_value)
        if value not in self.source_sites:
            self.reject("DIAssignID requires an owned original instruction site")
        ident = self.debug_assignment_ids.setdefault(metadata, len(self.debug_assignment_ids))
        source = self.source_sites[value]
        self.debug_attachments.append({"id": ident, "site": {key: source[key]
            for key in ("function", "block", "source_instruction")}})

    def metadata(self, value, global_value=False):
        a, count = self.a, S()
        entries = (a.GlobalCopyAllMetadata if global_value else a.InstructionGetAllMetadataOtherThanDebugLoc)(value, C.byref(count))
        alias_roots = {}
        try:
            for i in range(count.value):
                kind = a.ValueMetadataEntriesGetKind(entries, i)
                if kind == self.diassign_metadata_kind:
                    self.debug_assignment_attachment(value, a.ValueMetadataEntriesGetMetadata(entries, i), global_value)
                    continue
                if kind == self.srcloc_metadata_kind and value in self.frame_reads:
                    location = self.register_source_location(a.ValueMetadataEntriesGetMetadata(entries, i), "x86 stack pointer")
                    fields = location["operands"]
                    if location["storage"] != "uniqued" or len(fields) != 1 or fields[0]["width"] != 64:
                        self.reject("x86 stack pointer requires one uniqued i64 srcloc")
                    self.frame_reads[value] = int(fields[0]["bits"])
                    continue
                if kind == self.srcloc_metadata_kind and value in self.rotate_locations:
                    continue
                if (kind == self.srcloc_metadata_kind and not global_value
                        and self.tls_profile == self.TLS_PROFILE and not self.linux_syscall_profile
                        and a.GetTarget(self.module) in self.THREAD_READS
                        and a.GetInstructionOpcode(value) == 45 and a.IsAInlineAsm(a.GetCalledValue(value))
                        and not a.GetNumArgOperands(value) and a.GetTypeKind(a.TypeOf(value)) == 8):
                    self.linux_srcloc[value] = self.linux_source_location(a.ValueMetadataEntriesGetMetadata(entries, i))
                    continue
                if (kind == self.srcloc_metadata_kind and not global_value
                        and self.atomic_profile == self.ATOMIC_PROFILE
                        and a.GetTarget(self.module) == b"x86_64-unknown-linux-musl"
                        and a.GetInstructionOpcode(value) == 45 and a.IsAInlineAsm(a.GetCalledValue(value))
                        and a.GetNumArgOperands(value) in (2, 3) and a.GetTypeKind(a.TypeOf(value)) == 8
                        and a.GetIntTypeWidth(a.TypeOf(value)) == 32):
                    if count.value != 1:
                        self.reject("x86 inline atomic requires only srcloc")
                    self.x86_atomic_locations[value] = self.linux_source_location(a.ValueMetadataEntriesGetMetadata(entries, i))
                    continue
                if kind == self.srcloc_metadata_kind and self.linux_syscall_profile is not None:
                    if (global_value or a.GetInstructionOpcode(value) != 45
                            or not a.IsAInlineAsm(a.GetCalledValue(value))):
                        self.reject("srcloc realization is limited to the exact supported InlineAsm call")
                    self.linux_srcloc[value] = self.linux_source_location(a.ValueMetadataEntriesGetMetadata(entries, i))
                    continue
                if (kind == self.srcloc_metadata_kind and not global_value
                        and a.GetInstructionOpcode(value) == 45
                        and a.IsAInlineAsm(a.GetCalledValue(value))
                        and self.fp_register_barrier_shape(value, a.GetCalledValue(value))):
                    self.fp_srcloc[value] = self.register_source_location(a.ValueMetadataEntriesGetMetadata(entries, i))
                    continue
                if kind == self.noundef_metadata_kind:
                    if global_value or a.GetInstructionOpcode(value) != 27:
                        self.reject("noundef metadata requires a LoadInst owner")
                    metadata = a.ValueMetadataEntriesGetMetadata(entries, i)
                    node = a.MetadataAsValue(self.context, metadata) if metadata else None
                    if (not node or a.ValueAsMetadata(node) != metadata
                            or not a.IsAMDNode(node) or a.GetMDNodeNumOperands(node) != 0):
                        self.reject("noundef load metadata requires an empty MDNode")
                    block = self.block_ids[a.GetInstructionParent(value)]
                    self.refinements.add(f"{self.symbol}: block {block} load value {self.values[value]}: erased empty !noundef load promise; original load, volatile flag, alignment and type retained; atomic and other memory contracts remain independently validated; no native optimization, purity, runtime guard, trap, ABI, provider or MemorySanitizer support inferred")
                    self.refinements.add("noundef metadata validated by exact parsed context name and empty MDNode on LoadInst only; input_sha256 binds the original bytes")
                    continue
                if kind == self.callees_metadata_kind:
                    if global_value or a.GetInstructionOpcode(value) not in {5, 45}:
                        self.reject("callees metadata requires an original ordinary call or invoke")
                    callee = a.GetCalledValue(value)
                    direct = bool(a.IsAFunction(callee))
                    if ((not direct and callee not in self.values)
                            or direct and a.GetIntrinsicID(callee)
                            or a.IsFunctionVarArg(a.GetCalledFunctionType(value))):
                        self.reject("callees metadata requires an SSA or ordinary named direct target and fixed signature")
                    metadata = a.ValueMetadataEntriesGetMetadata(entries, i)
                    node = a.MetadataAsValue(self.context, metadata) if metadata else None
                    if (not node or a.GetMetadataKind(metadata) != 4 or not a.IsAMDNode(node)):
                        self.reject("callees metadata requires an MDTuple of original functions")
                    operands = (P * a.GetMDNodeNumOperands(node))()
                    a.GetMDNodeOperands(node, operands)
                    if any(not target or not a.IsAFunction(target) or a.GetIntrinsicID(target)
                           for target in operands):
                        self.reject("callees metadata members require ordinary original Function values")
                    names = [a.name(target) for target in operands]
                    if not direct:
                        # Metadata references do not appear in LLVM's use list.
                        self.indirect_callees.update(operands)
                    else:
                        if a.name(callee) not in names:
                            self.reject("direct callees promise does not include its actual original target")
                        signature = self.signature(a.GetCalledFunctionType(value), owner=value, call=True)
                        if any(self.signature(a.GlobalGetValueType(target), owner=target) != signature
                               for target in operands):
                            self.reject("direct callees members require the exact original fixed call ABI")
                    self.call_target_constraints.append({"site": self.source_sites[value],
                                                         "callees": names})
                    self.refinements.add("retained exact per-call callees target promise and original SSA or named direct operand; direct target membership and exact fixed ABI are checked; outside-set targets are LLVM source UB; all original calls and bodies remain without promotion, runtime check or fabricated executable provider references")
                    continue
                name = self.metadata_names.get(kind)
                if name is None:
                    self.reject(f"unsupported metadata kind {kind}")
                if name in {"alias.scope", "noalias"}:
                    if global_value or value not in self.source_sites:
                        self.reject("scoped alias access metadata requires an original instruction site")
                    metadata = a.ValueMetadataEntriesGetMetadata(entries, i)
                    key = "alias_scope" if name == "alias.scope" else "noalias"
                    if key in alias_roots:
                        self.reject("duplicate scoped alias access attachment kind")
                    alias_roots[key] = metadata
                    self.refinements.add(f"{self.symbol}: retained original scoped alias access graph and source/native instruction range; all original memory operations retained; no alias-based optimization, purity or runtime effect inferred")
                else:
                    self.refinements.add(f"erased non-codegen metadata {name}")
            if alias_roots:
                attachment = {"site": self.source_sites[value], "alias_scope": None, "noalias": None,
                              "source_order": list(alias_roots)}
                # A fixed name order avoids depending on context metadata IDs.
                for key in ("alias_scope", "noalias"):
                    if key in alias_roots:
                        attachment[key] = self.noalias_list(alias_roots[key])
                self.noalias_metadata["attachments"].append(attachment)
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)

    def bind_comdats(self, audit):
        """Bind every referenced serialized group to live GlobalObject handles."""
        a = self.a
        inventories = [
            (list(a.sequence(a.GetFirstGlobal, a.GetNextGlobal, self.module)),
             audit["global_comdat_ids"]),
            (list(a.sequence(a.GetFirstFunction, a.GetNextFunction, self.module)),
             audit["function_comdat_ids"]),
        ]
        contracts = audit["comdat_contracts"]
        if len(contracts) != audit["comdat_count"] or any(
                len(symbols) != len(ids) for symbols, ids in inventories):
            raise ImportFailure("LLVM bitcode COMDAT audit and C API inventories disagree", "bitcode-audit")
        # GetComdat is valid on these GlobalObjects, never on an alias. Collect
        # existing referenced handles before the name lookup, so a mismatched
        # decoder name cannot fabricate an accepted group through insertion.
        actual = {value: a.GetComdat(value) for symbols, _ in inventories for value in symbols}
        referenced = {handle for handle in actual.values() if handle}
        if len(referenced) != len(contracts):
            raise ImportFailure("LLVM bitcode COMDAT audit and C API referenced groups disagree", "bitcode-audit")
        handles = [None]
        selections = {1: (0, "any"), 4: (3, "no_deduplicate")}
        for record in contracts:
            if record["selection_encoding"] not in selections:
                raise ImportFailure("unsupported ELF COMDAT selection in verified bitcode audit", "bitcode-audit")
            expected_kind, selection = selections[record["selection_encoding"]]
            # The fresh verified writer supplies an already-existing exact
            # name. LLVM-C has no read-only group-name getter; on success this
            # lookup does not insert. A mismatch discards the whole module.
            handle = a.GetOrInsertComdat(self.module, record["name"].encode("utf-8"))
            if (handle not in referenced or handle in self.comdat_handles
                    or a.GetComdatSelectionKind(handle) != expected_kind):
                raise ImportFailure("LLVM bitcode names/selections and C API COMDAT handles disagree", "bitcode-audit")
            self.comdat_handles[handle] = record["name"]
            handles.append(handle)
            self.comdats.append({"name": record["name"], "selection": selection})
        used = set()
        for symbols, ids in inventories:
            for value, ident in zip(symbols, ids):
                if not 0 <= ident < len(handles) or actual[value] != handles[ident]:
                    raise ImportFailure("LLVM bitcode IDs and C API COMDAT memberships disagree", "bitcode-audit")
                self.symbol_comdats[value] = self.comdat_handles.get(handles[ident]) if ident else None
                if ident:
                    used.add(ident)
        if used != set(range(1, len(handles))):
            raise ImportFailure("verified bitcode COMDAT inventory contains an unreferenced group", "bitcode-audit")
        self.refinements.add("COMDAT inventory includes every group referenced by verified normalized LLVM globals/functions; unused nonexecutable declarations omitted by LLVM serialization are bound only by original input_sha256, not counted as executable groups")

    def global_contract(self, value):
        a = self.a
        if value not in self.symbol_alignments:
            self.reject("symbol alignment requires the verified LLVM bitcode alignment audit")
        alignment = self.symbol_alignments[value]
        if a.GetAlignment(value) != alignment & 0xffffffff:
            self.reject("LLVM C API and verified bitcode symbol alignments disagree")
        if alignment == 1 << 32:
            self.refinements.add(f"{self.symbol}: full byte alignment 4294967296 retained from verified LLVM bitcode; the uint32 C API accessor truncates this alignment to zero")
        visibility = self.VISIBILITY.get(a.GetVisibility(value))
        if visibility is None:
            self.reject("unsupported symbol visibility")
        if a.GetDLLStorageClass(value) or (a.IsAFunction(value) and a.GetSection(value)):
            self.reject("unsupported DLL storage or explicit section")
        if value not in self.symbol_comdats:
            self.reject("symbol COMDAT membership requires the verified LLVM bitcode contract audit")
        comdat = self.symbol_comdats[value]
        actual_comdat = a.GetComdat(value)
        if (self.comdat_handles.get(actual_comdat) if actual_comdat else None) != comdat:
            self.reject("LLVM C API and verified bitcode COMDAT memberships disagree")
        source_linkage = a.GetLinkage(value)
        linkage = self.LINKAGES.get(source_linkage)
        if linkage is None:
            self.reject(f"unsupported linkage {source_linkage}")
        if linkage in self.MERGEABLE_DEFINITIONS:
            definition = (a.GetFirstBasicBlock(value) if a.IsAFunction(value)
                          else a.GetInitializer(value))
            if not definition:
                self.reject(f"{linkage} linkage requires a definition; mergeable declarations require separate resolution")
        if linkage == "extern_weak":
            definition = (a.GetFirstBasicBlock(value) if a.IsAFunction(value)
                          else a.GetInitializer(value))
            if definition:
                self.reject("extern_weak linkage requires a declaration")
            if self.symbol.startswith("llvm."):
                self.reject("extern_weak does not apply to LLVM intrinsics")
            self.refinements.add(f"{self.symbol}: retained LLVMExternalWeakLinkage=12 declaration, exact type/alignment/visibility and original named references; native STB_WEAK undefined binding and final ELF linker resolution required; no body, storage, null value or fallback implementation synthesized")
        if linkage == "weak":
            self.refinements.add(f"{self.symbol}: preserved ordinary weak definition (LLVMWeakAnyLinkage=5); native STB_WEAK binding and qualified closure/link selection required; no ODR or COMDAT contract inferred")
        elif linkage in self.MERGEABLE_DEFINITIONS:
            self.refinements.add(f"{self.symbol}: preserved exact LLVM {linkage} definition linkage; no collapse to ordinary weak or inferred COMDAT membership; native binding, qualified closure and whole-group selection remain explicit")
        if comdat is not None:
            self.refinements.add(f"{self.symbol}: preserved exact referenced COMDAT membership {comdat}; complete function/global/alias dependencies require atomic native group realization and selection, not independent weak-symbol substitution")
        self.scalar(a.TypeOf(value))  # Checks the global/function address space.
        if a.GetUnnamedAddress(value):
            self.refinements.add(f"{self.symbol}: unnamed-address identity optimization assumption erased")
        if visibility != "default":
            elf_code = 2 if visibility == "hidden" else 3
            resolution = ("an absent extern_weak declaration retains real weak undefined ELF resolution"
                          if linkage == "extern_weak"
                          else "nondefault external symbols must resolve within the included native image")
            self.refinements.add(f"{self.symbol}: preserved {visibility} symbol visibility as ELF st_other={elf_code}; required own-emitter visibility directives on definitions and declarations within the static, non-preemptive native linkage profile; {resolution}")
        self.metadata(value, global_value=True)
        return linkage, visibility, alignment, comdat

    def instruction_alignment(self, value):
        # Alloca/Load/Store carry a nonzero llvm::Align, unlike the optional
        # alignment on globals/functions. Their only legal zero uint32 result
        # is the maximum 2^32-byte alignment, which must not become a default.
        alignment = self.a.GetAlignment(value)
        if not alignment:
            self.refinements.add(f"{self.symbol}: mandatory instruction alignment 4294967296 retained despite uint32 LLVMGetAlignment truncation; no default alignment substitution")
            return 1 << 32
        return alignment

    def bind_atomic_sync_scopes(self, audit):
        names = audit.get("sync_scope_names")
        if names is None:
            return
        if (not isinstance(names, list) or not 2 <= len(names) <= 256
                or any(not isinstance(name, bytes) for name in names)
                or names[:2] != [b"singlethread", b""] or len(set(names)) != len(names)):
            raise ImportFailure("verified LLVM bitcode synchronization scope table is invalid", "bitcode-audit")
        self.atomic_sync_scope_names = tuple(names)

    def atomic_operation(self, value, opcode):
        a = self.a
        classes = {27: (a.IsALoadInst, 1), 28: (a.IsAStoreInst, 2),
                   55: (a.IsAFenceInst, 0), 56: (a.IsAAtomicCmpXchgInst, 3),
                   57: (a.IsAAtomicRMWInst, 2)}
        guard, count = classes[opcode]
        if not guard(value) or a.GetNumOperands(value) != count or not a.IsAtomic(value):
            self.reject("atomic instruction subclass or operand inventory is invalid")
        scope = a.GetAtomicSyncScopeID(value)
        names = self.atomic_sync_scope_names
        if names is None or scope >= len(names) or scope > 255:
            raise ImportFailure("atomic synchronization scope ID requires its exact verified LLVM bitcode name", "bitcode-audit", self.symbol)
        self.atomic_sync_scope_ids.update((0, 1, scope))

        def ordering(raw, allowed):
            if raw not in allowed or raw not in self.ATOMIC_ORDERINGS:
                self.reject(f"unsupported atomic ordering enum {raw} for opcode {opcode}")
            return self.ATOMIC_ORDERINGS[raw]

        operation = {"op": {27: "atomic_load", 28: "atomic_store", 55: "atomic_fence",
                            56: "atomic_compare_exchange", 57: "atomic_rmw"}[opcode],
                     "sync_scope": scope}
        detail = []
        if opcode == 56:
            # The generic LLVMGetOrdering casts its final receiver to RMW,
            # so compare-exchange requires these two dedicated typed getters.
            success, failure = a.GetCmpXchgSuccessOrdering(value), a.GetCmpXchgFailureOrdering(value)
            operation["success_ordering"] = ordering(success, {2, 4, 5, 6, 7})
            operation["failure_ordering"] = ordering(failure, {2, 4, 7})
            operation["weak"] = bool(a.GetWeak(value))
            detail += [f"success_ordering={success}:{operation['success_ordering']}",
                       f"failure_ordering={failure}:{operation['failure_ordering']}",
                       f"weak={str(operation['weak']).lower()}"]
            # LLVM22 permits every pair from these sets, including failure
            # ordering stronger than success. Do not import a legacy .oc ban.
        else:
            raw = a.GetOrdering(value)
            allowed = {27: {1, 2, 4, 7}, 28: {1, 2, 5, 7},
                       55: {4, 5, 6, 7}, 57: {2, 4, 5, 6, 7}}[opcode]
            operation["ordering"] = ordering(raw, allowed)
            detail.append(f"ordering={raw}:{operation['ordering']}")
        if opcode != 55:
            pointer = a.GetOperand(value, 1 if opcode == 28 else 0)
            if a.GetTypeKind(a.TypeOf(pointer)) != 12:
                self.reject("atomic address operand must be a scalar pointer")
            operation["pointer"] = self.operand(pointer)
            value_type = a.TypeOf(value) if opcode == 27 else a.TypeOf(a.GetOperand(value, 0 if opcode == 28 else 1))
            ty = self.scalar(value_type)
            if self.types[ty]["kind"] == "int" and self.types[ty]["bits"] not in {8, 16, 32, 64}:
                self.reject(f"unsupported atomic integer width i{self.types[ty]['bits']}")
            operation["alignment"] = self.instruction_alignment(value)
            operation["volatile"] = bool(a.GetVolatile(value))
            detail += [f"alignment={operation['alignment']}", f"volatile={str(operation['volatile']).lower()}"]
            if opcode == 28:
                operation["value"] = self.operand(a.GetOperand(value, 0))
            elif opcode == 57:
                raw = a.GetAtomicRMWBinOp(value)
                if raw not in self.ATOMIC_RMW_OPS:
                    self.reject(f"unsupported public LLVMAtomicRMWBinOp enum {raw}")
                operation["kind"] = self.ATOMIC_RMW_OPS[raw]
                if self.types[ty]["kind"] == "pointer" and raw != 0:
                    self.reject("atomic RMW pointer values require xchg")
                operation["value"] = self.operand(a.GetOperand(value, 1))
                detail.append(f"RMW_operation={raw}:{operation['kind']}")
            elif opcode == 56:
                if a.TypeOf(a.GetOperand(value, 2)) != value_type:
                    self.reject("compare-exchange expected and replacement types must match")
                result_type = a.TypeOf(value)
                if (a.GetTypeKind(result_type) != 10 or a.IsPackedStruct(result_type)
                        or a.CountStructElementTypes(result_type) != 2):
                    self.reject("compare-exchange requires original unpacked {T,i1} result")
                fields = (P * 2)()
                a.GetStructElementTypes(result_type, fields)
                if fields[0] != value_type or a.GetTypeKind(fields[1]) != 8 or a.GetIntTypeWidth(fields[1]) != 1:
                    self.reject("compare-exchange requires original unpacked {T,i1} result")
                operation["expected"] = self.operand(a.GetOperand(value, 1))
                operation["replacement"] = self.operand(a.GetOperand(value, 2))
        site = self.source_sites[value]
        detail += [f"sync_scope={scope}", f"name_bytes={names[scope].hex()}"]
        self.refinements.add(f"{self.symbol}: retained {operation['op']} at block {site['block']} source instruction {site['source_instruction']}: "
                             + ", ".join(detail) + "; original atomic event and operands retained; no ordinary-memory substitution, alias optimization or provider/realization admission inferred")
        return operation

    def alias(self, value, definitions):
        """Retain an independent symbol for a direct same-module definition."""
        a = self.a
        self.symbol = a.name(value)
        if not self.symbol or self.symbol.startswith("llvm."):
            self.reject("unnamed/special alias is unsupported")
        audit = self.alias_contracts.get(value)
        if audit is None:
            self.reject("alias requires the verified LLVM bitcode contract audit")
        # These are GlobalValue getters. GlobalObject metadata/COMDAT and
        # alignment getters, and GlobalVariable TLS getters, cannot read aliases.
        source_linkage = a.GetLinkage(value)
        encoded_linkage = self.BITCODE_LINKAGES.get(source_linkage)
        linkage = self.LINKAGES.get(source_linkage)
        if linkage is None or linkage == "extern_weak":
            self.reject(f"unsupported alias linkage {source_linkage}")
        source_visibility = a.GetVisibility(value)
        visibility = self.VISIBILITY.get(source_visibility)
        if visibility is None or (linkage in {"internal", "private"} and visibility != "default"):
            self.reject("unsupported alias visibility")
        unnamed = {0: 0, 1: 2, 2: 1}.get(a.GetUnnamedAddress(value))
        if (audit["linkage_encoding"] != encoded_linkage
                or audit["visibility"] != source_visibility
                or audit["dll_storage_class"] != a.GetDLLStorageClass(value)
                or audit["unnamed_address"] != unnamed):
            self.reject("LLVM C API and verified bitcode alias contracts disagree")
        if audit["address_space"] != 0 or audit["dll_storage_class"] or audit["partition_length"]:
            self.reject("alias address spaces, DLL storage and partitions require explicit lowering")
        self.scalar(a.TypeOf(value))
        target = a.AliasGetAliasee(value)
        tls = audit["thread_local_mode"]
        if tls and (tls != 3 or self.tls_profile != self.TLS_PROFILE
                    or linkage != "external" or visibility != "hidden" or unnamed
                    or not target or not a.IsAGlobalVariable(target)
                    or a.GetThreadLocalMode(target) != 3 or not a.IsThreadLocal(target)):
            self.reject("TLS alias requires a direct hidden initial-exec storage binding")
        if target and a.IsAGlobalAlias(target):
            # Preserve each symbol independently but bind its address to the
            # shared body. Never fold through a replaceable intermediate alias.
            if linkage not in {"external", "weak"}:
                self.reject("unsupported outer linkage in function alias chain")
            seen = {value}
            via = a.name(target)
            while target and a.IsAGlobalAlias(target):
                if (target in seen or a.GetLinkage(target) != 0
                        or a.GlobalGetValueType(value) != a.GlobalGetValueType(target)):
                    self.reject("function alias chain requires distinct same-typed strong links")
                seen.add(target)
                target = a.AliasGetAliasee(target)
            if not target or not a.IsAFunction(target) or a.GetLinkage(target) != 0 or a.GetComdat(target):
                self.reject("function alias chain requires an ungrouped strong function definition")
            self.refinements.add(f"{self.symbol}: source function alias via {via} shares the entry of {a.name(target)}")
        if not target or not (a.IsAFunction(target) or a.IsAGlobalVariable(target)):
            self.reject("alias requires a direct zero-offset function/global definition; chains and expressions require explicit lowering")
        if target not in definitions:
            self.reject("alias target requires a definition in the same module")
        if a.IsAFunction(target) and a.GetIntrinsicID(target):
            self.reject("owned intrinsic cannot be an alias target")
        if a.IsAGlobalVariable(target) and a.IsThreadLocal(target) and not tls:
            self.reject("TLS aliases require explicit thread-local alias lowering")
        if a.GlobalGetValueType(value) != a.GlobalGetValueType(target):
            self.reject("alias and target require the exact same value type, not merely the same opaque pointer type")
        self.scalar(a.TypeOf(target))
        if unnamed:
            self.refinements.add(f"{self.symbol}: alias unnamed-address identity optimization assumption erased")
        self.refinements.add(f"{self.symbol}: retained direct zero-offset alias to same-module definition {a.name(target)}; calls, addresses and relocations keep the alias name and independent binding/visibility; no body or storage copied and no selected global-name provider substituted")
        self.refinements.add("alias contracts validated after pinned LLVM parsing and attribute normalization; input_sha256 binds the original bytes")
        return {"name": self.symbol, "ty": self.ty(a.GlobalGetValueType(value)),
                "aliasee": a.name(target), "linkage": linkage, "visibility": visibility}

    def bounded_integer(self, value):
        a = self.a
        if (not a.IsAConstantInt(value) or a.GetIntTypeWidth(a.TypeOf(value)) > 64):
            self.reject("bounded native index, size or metadata integer requires at most 64 bits")
        return a.ConstIntGetZExtValue(value)

    def integer_bits(self, value):
        a = self.a
        if not a.IsAConstantInt(value):
            self.reject("integer bits require an exact APInt constant")
        width = a.GetIntTypeWidth(a.TypeOf(value))
        if width <= 64:
            return self.bounded_integer(value)
        if width != 128:
            self.reject(f"unsupported integer width i{width}")
        message = a.PrintValueToString(value)
        try:
            text = C.string_at(message).decode("ascii")
        finally:
            a.DisposeMessage(message)
        match = re.fullmatch(r"i128 (-?[0-9]+)", text)
        if not match:
            self.reject("unexpected exact i128 APInt printer representation")
        return int(match[1]) % (1 << 128)

    def float_bits(self, value):
        """Read APFloat bits by exact constant bitcast; never convert to host double.

        The temporary integer LLVM type is not interned in NativeModule.types.
        Its only role is extracting all significant bits, including NaN payloads.
        """
        a = self.a
        llvm_type = a.TypeOf(value)
        ty = self.ty(llvm_type)
        if self.types[ty]["kind"] != "float" or not a.IsAConstantFP(value):
            self.reject("floating constant requires exact supported APFloat value")
        width = self.types[ty]["bits"]
        integer = a.ConstBitCast(value, a.IntTypeInContext(self.context, width))
        if not integer or not a.IsAConstantInt(integer):
            self.reject("LLVM failed to expose exact floating-point constant bits")
        if width <= 64:
            return self.bounded_integer(integer)
        message = a.PrintValueToString(integer)
        try:
            text = C.string_at(message).decode("ascii")
        finally:
            a.DisposeMessage(message)
        match = re.fullmatch(r"i" + str(width) + r" (-?[0-9]+)", text)
        if not match:
            self.reject("unexpected exact APInt bitcast printer representation")
        return int(match[1]) % (1 << width)

    def fast_math(self, value):
        mask = self.a.GetFastMathFlags(value)
        if mask & ~127:
            self.reject("unknown LLVM22 fast-math flag bit")
        return {name: bool(mask & (1 << bit)) for bit, name in
                enumerate(("reassoc", "nnan", "ninf", "nsz", "arcp", "contract", "afn"))}

    def operand(self, value, *, vector_transport=False):
        a = self.a
        llvm_type = a.TypeOf(value)
        ty = self.value_type(llvm_type, vector_transport=vector_transport)
        if value in self.values:
            return {"kind": "value", "id": self.values[value]}
        if a.IsAPoisonValue(value):
            return {"kind": "poison", "ty": ty}
        if a.IsAUndefValue(value):
            return {"kind": "undef", "ty": ty}
        if self.types[ty]["kind"] in {"struct", "array", "vector"}:
            if a.IsAConstantAggregateZero(value):
                return {"kind": "aggregate_zero", "ty": ty}
            if a.GetTypeKind(llvm_type) == 13 and a.GetTypeKind(a.GetElementType(llvm_type)) != 8:
                self.reject("pointer and floating vector literals require whole-vector zero, poison or undef")
            if not a.IsAConstant(value):
                self.reject("aggregate literal requires a constant; SSA construction uses insertvalue")
            if a.GetTypeKind(llvm_type) == 10:
                fields = (P * a.CountStructElementTypes(llvm_type))()
                a.GetStructElementTypes(llvm_type, fields)
                children = enumerate(fields)
            else:
                element_type = a.GetElementType(llvm_type)
                children = ((index, element_type) for index in range(a.GetVectorSize(llvm_type) if a.GetTypeKind(llvm_type) == 13 else a.GetArrayLength2(llvm_type)))
            elements = []
            for index, child_type in children:
                # This is the actual public C API index domain, not a graph
                # size policy. Compact zero/poison/undef never enumerate it.
                if index > 0xffffffff:
                    self.reject("constant aggregate element index exceeds the LLVM C API unsigned range")
                child = a.GetAggregateElement(value, index)
                if (not child or not a.IsAConstant(child)
                        or a.TypeOf(child) != child_type):
                    self.reject("aggregate constant requires exact typed constant fields/elements")
                elements.append(self.operand(child))
            return {"kind": "aggregate", "ty": ty, "elements": elements}
        if a.IsAConstantFP(value):
            return {"kind": "float", "ty": ty, "bits": str(self.float_bits(value))}
        if a.IsAConstantInt(value):
            return {"kind": "int", "ty": ty, "bits": str(self.integer_bits(value))}
        if a.IsAConstantPointerNull(value):
            return {"kind": "null", "ty": ty}
        if a.IsAConstantExpr(value) and a.GetConstOpcode(value) == 39:
            self.constant_pointer_integer_profile(value)
            pointer = self.operand(a.GetOperand(value, 0))
            self.refinements.add(f"{self.symbol}: executable constant ptrtoint retains exact AS0 pointer object/provenance and linker dependency; low representation bits truncate for narrower integers and zero-extend for i128, without a numeric-address, initializer, dereference, lifetime, alias or purity inference")
            return {"kind": "pointer_to_integer", "ty": ty, "pointer": pointer}
        block = self.block_constant(value)
        if block is not None:
            function, target, addend = block
            return {"kind": "block_address", "ty": ty, "function": function,
                    "block": target, "addend": addend}
        if a.IsAConstantExpr(value) and a.GetConstOpcode(value) == 40:
            return {"kind": "pointer_bits", "ty": ty, "bits": str(self.pointer_literal_bits(value))}
        if a.IsAConstantExpr(value) and a.GetConstOpcode(value) in {29, 41}:
            name, offset = self.symbol_constant(value)
            # AS0's admitted pointer and GEP index widths are both 64 bits.
            # Keep a tracked symbol even when constant address arithmetic wraps.
            addend = (offset + (1 << 63)) % (1 << 64) - (1 << 63)
            self.refinements.add(f"{self.symbol}: constant symbolic AS0 address retains original root {name} and signed i64 byte addend {addend} modulo 2^64; no provider substitution, dereference or new runtime memory access")
            if addend == 0:
                return {"kind": "symbol", "ty": ty, "name": name}
            return {"kind": "symbol_offset", "ty": ty, "name": name, "addend": addend}
        if a.IsAFunction(value) or a.IsAGlobalVariable(value) or a.IsAGlobalAlias(value):
            if a.IsAFunction(value) and a.GetIntrinsicID(value):
                self.reject("intrinsic address cannot cross as an ordinary native symbol")
            if a.IsAGlobalVariable(value) and a.IsThreadLocal(value):
                self.reject("TLS address cannot cross as an ordinary native symbol")
            return {"kind": "symbol", "ty": ty, "name": a.name(value)}
        self.reject("unsupported constant expression or non-scalar operand")

    def integer_type(self, bits=64):
        for index, ty in enumerate(self.types):
            if ty == {"kind": "int", "bits": bits}:
                return index
        self.types.append({"kind": "int", "bits": bits})
        return len(self.types) - 1

    def literal(self, value, bits=64):
        return {"kind": "int", "ty": self.integer_type(bits), "bits": str(value % (1 << bits))}

    def synthetic(self, operation, ty, instructions):
        ident = self.next_id
        self.next_id += 1
        instructions.append({"result": {"id": ident, "ty": ty}, "operation": operation})
        return {"kind": "value", "id": ident}

    def integer_byte_swap(self, name, argument, ty, instructions):
        """Reverse original bytes using only in-range typed integer primitives.

        A single freeze before reuse makes one permitted stable undef/poison
        refinement without assuming noundef; defined input bits stay exact.
        No target instruction extension or native provider is required.
        """
        width = self.INTEGER_BYTE_SWAP_INTRINSICS[name]
        source = self.synthetic({"op": "freeze", "value": argument}, ty, instructions)

        def binary(kind, lhs, rhs):
            return self.synthetic({"op": "binary", "kind": kind, "lhs": lhs,
                                   "rhs": rhs, "flags": []}, ty, instructions)

        terms = []
        for offset in range(0, width, 8):
            byte = binary("and", binary("l_shr", source, self.literal(offset, width)),
                          self.literal(255, width))
            terms.append(binary("shl", byte, self.literal(width - 8 - offset, width)))
        joined = terms[0]
        for term in terms[1:-1]:
            joined = binary("or", joined, term)
        self.refinements.add(f"{name}: complete original declaration and same-width input/result retained; exact scalar byte reversal using in-range logical shifts, byte masks and disjoint OR terms; one stable permitted undef/poison freeze refinement without noundef, source sanitization, optional ISA instructions, helper providers or implementation-IR interpretation")
        return {"op": "binary", "kind": "or", "lhs": joined,
                "rhs": terms[-1], "flags": []}

    def scalar_graph_consumers(self, result, description):
        # Only consumers which the independent source inventory can bind.
        a = self.a
        for use in a.sequence(a.GetFirstUse, a.GetNextUse, result):
            user = a.GetUser(use)
            opcode = a.GetInstructionOpcode(user) if a.IsAInstruction(user) else None
            if opcode in {1, 8, 10, 12, 14, 15, 17, 18, 20, 21, 22, 23, 24, 25, 30, 31, 32, 42, 44, 46, 68}:
                continue
            if opcode == 28 and not a.GetOrdering(user) and not a.GetVolatile(user):
                continue
            if opcode == 45:
                callee = a.GetCalledValue(user)
                if a.IsAFunction(callee) and a.name(callee) in self.THREE_WAY_INTRINSICS:
                    continue
            self.reject(f"unsupported consumer of {description}")

    def trailing_zeros(self, instruction, name, arg, ty, width, flag, instructions):
        """The low zeros of x are exactly the ones of (x-1) & ~x, including x=0."""
        self.scalar_graph_consumers(instruction, "a trailing-zero count")
        value = self.synthetic({"op": "freeze", "value": arg}, ty, instructions)

        def binary(kind, lhs, rhs):
            return self.synthetic({"op": "binary", "kind": kind, "lhs": lhs, "rhs": rhs, "flags": []},
                                  ty, instructions)

        minus_one = binary("sub", value, self.literal(1, width))
        inverted = binary("xor", value, self.literal(-1, width))
        mask = binary("and", minus_one, inverted)
        block, ordinal = self.instruction_positions[instruction]
        record = dict(function=self.symbol, block=block, source_instruction=ordinal, name=name,
                      result_id=self.values[instruction], zero_is_poison=bool(flag))
        self.refinements.add("cttz-v1 " + json.dumps(record, sort_keys=True, separators=(",", ":")))
        self.refinements.add(f"{name}: one freeze preserves defined bits and chooses a permitted stable undef/poison refinement without assuming noundef. Flag-free modular (x-1) & ~x has one bit per trailing zero. Its population count at zero is the width, defined for false and a deterministic poison refinement for true.")
        return {"op": "integer_population_count", "value": mask}

    def three_way_comparison(self, name, args, ty, instructions):
        """Select the comparison result without subtracting potentially extreme operands."""
        predicate, _ = self.THREE_WAY_INTRINSICS[name]
        lhs, rhs = [self.synthetic({"op": "freeze", "value": arg}, ty, instructions) for arg in args]

        def compare(test):
            return self.synthetic({"op": "i_cmp", "predicate": test, "lhs": lhs, "rhs": rhs},
                                  self.integer_type(1), instructions)

        less, equal = compare(predicate), compare("eq")
        greater_or_equal = self.synthetic({"op": "select", "condition": equal,
                                           "on_true": self.literal(0, 32), "on_false": self.literal(1, 32)},
                                          ty, instructions)
        self.refinements.add(f"{name}: i32 three-way comparison uses {predicate} and eq to select -1, 0 or 1. Each source operand is frozen separately before reuse, preserving defined bits and choosing one permitted stable undef/poison refinement without assuming noundef.")
        return {"op": "select", "condition": less, "on_true": self.literal(-1, 32), "on_false": greater_or_equal}

    def integer_saturating_sub(self, name, args, ty, instructions):
        """Five-node defined-exact graph; one permitted stable choice per argument."""
        lhs, rhs = [self.synthetic({"op": "freeze", "value": value}, ty, instructions)
                    for value in args]
        difference = self.synthetic({"op": "binary", "kind": "sub", "lhs": lhs,
                                     "rhs": rhs, "flags": []}, ty, instructions)
        underflow = self.synthetic({"op": "i_cmp", "predicate": "ult", "lhs": lhs,
                                    "rhs": rhs}, self.integer_type(1), instructions)
        width = self.INTEGER_SATURATING_SUB_INTRINSICS[name]
        self.refinements.add(f"{name}: original complete declaration/result and both typed input occurrences retained; distinct per-source-argument freeze chooses a stable permitted undef/poison refinement without assuming noundef; flag-free subtraction and unsigned comparison select zero on underflow, exact max(a-b,0) for defined i{width} inputs; no helper/provider or implementation-IR interpreter")
        return {"op": "select", "condition": underflow,
                "on_true": self.literal(0, width), "on_false": difference}

    def integer_funnel(self, name, args, ty, instructions):
        """Expand the scalar funnel without a width-sized or poisoned shift.

        LLVM's third operand is unsigned modulo the element width. Each
        original argument is frozen once before reuse: defined bits stay
        exact; undef/poison receive one permitted stable refinement under
        llvm_defined_behavior_v1. This introduces no noundef assumption.
        """
        kind, width = self.INTEGER_FUNNEL_INTRINSICS[name]
        high, low, count = [self.synthetic({"op": "freeze", "value": value}, ty, instructions)
                            for value in args]

        def binary(operation, lhs, rhs):
            return self.synthetic({"op": "binary", "kind": operation, "lhs": lhs,
                                   "rhs": rhs, "flags": []}, ty, instructions)

        divisor, zero = self.literal(width, width), self.literal(0, width)
        shift = binary("u_rem", count, divisor)
        reverse = binary("u_rem", binary("sub", divisor, shift), divisor)
        is_zero = self.synthetic({"op": "i_cmp", "predicate": "eq", "lhs": shift,
                                  "rhs": zero}, self.integer_type(1), instructions)
        left = binary("shl", high, shift if kind == "fshl" else reverse)
        right = binary("l_shr", low, reverse if kind == "fshl" else shift)
        joined = binary("or", left, right)
        self.refinements.add(f"{name}: original declaration/result and each input retained; per-argument freeze chooses one stable permitted undef/poison refinement without assuming noundef; exact unsigned count modulo {width}, complementary count normalized before both shifts, explicit zero-count selection; existing typed integer primitives only, no helper/provider or implementation-IR interpreter")
        return {"op": "select", "condition": is_zero,
                "on_true": high if kind == "fshl" else low, "on_false": joined}

    def float_integral(self, name, argument, ty, instructions):
        """Round IEEE binary32/64/128 via existing typed integer primitives.

        Only default LLVM FP semantics are admitted: strictfp, constrained
        intrinsics and nondefault denormal attributes remain rejected. No
        ambient rounding mode, target optional instruction or helper is used.
        Freeze chooses one stable permitted undef/poison refinement before
        reusing the argument; it is not an input noundef assumption.
        """
        kind, width = self.FLOAT_INTEGRAL_INTRINSICS[name]
        fraction, exponent, bias = {32: (23, 8, 127), 64: (52, 11, 1023),
                                    128: (112, 15, 16383)}[width]
        integer, boolean = self.integer_type(width), self.integer_type(1)
        const = lambda n: self.literal(n, width)

        def binary(kind, lhs, rhs):
            return self.synthetic({"op": "binary", "kind": kind, "lhs": lhs,
                                   "rhs": rhs, "flags": []}, integer, instructions)

        def compare(predicate, lhs, rhs):
            return self.synthetic({"op": "i_cmp", "predicate": predicate,
                                   "lhs": lhs, "rhs": rhs}, boolean, instructions)

        def select(condition, on_true, on_false):
            return self.synthetic({"op": "select", "condition": condition,
                                   "on_true": on_true, "on_false": on_false}, integer, instructions)

        frozen = self.synthetic({"op": "freeze", "value": argument}, ty, instructions)
        bits = self.synthetic({"op": "cast", "kind": "bitcast", "value": frozen}, integer, instructions)
        sign = binary("and", bits, const(1 << (width - 1)))
        magnitude = binary("and", bits, const((1 << (width - 1)) - 1)) if kind != "trunc" else None
        negative = compare("ne", sign, const(0)) if kind != "trunc" else None
        is_zero = compare("eq", magnitude, const(0)) if kind != "trunc" else None
        exp = binary("and", binary("l_shr", bits, const(fraction)), const((1 << exponent) - 1))
        small = compare("ult", exp, const(bias))
        # The middle range alone needs a variable mask. Clamp BEFORE every
        # shift, including for zero, NaN, infinity and huge finite exponents.
        below_integral = compare("ult", exp, const(bias + fraction))
        middle = self.synthetic({"op": "binary", "kind": "and", "lhs": below_integral,
                                 "rhs": compare("uge", exp, const(bias)), "flags": []}, boolean, instructions)
        shift = select(middle, binary("sub", const(bias + fraction), exp), const(1))
        unit = binary("shl", const(1), shift)
        mask = binary("sub", unit, const(1))
        whole = binary("and", bits, binary("xor", mask, const((1 << width) - 1)))
        if kind == "trunc":
            rounded, tiny = whole, sign
        else:
            non_integral = compare("ne", binary("and", bits, mask), const(0))
            direction = negative if kind == "floor" else compare("eq", sign, const(0))
            increment = self.synthetic({"op": "binary", "kind": "and", "lhs": direction,
                                        "rhs": non_integral, "flags": []}, boolean, instructions)
            rounded = select(increment, binary("add", whole, unit), whole)
            one = const(bias << fraction)
            tiny_nonzero = (select(negative, const((1 << (width - 1)) | (bias << fraction)), const(0))
                            if kind == "floor" else select(negative, sign, one))
            tiny = select(is_zero, bits, tiny_nonzero)
        finite_or_inf = select(small, tiny, select(middle, rounded, bits))
        is_nan = self.synthetic({"op": "binary", "kind": "and",
            "lhs": compare("eq", exp, const((1 << exponent) - 1)),
            "rhs": compare("ne", binary("and", bits, const((1 << fraction) - 1)), const(0)),
            "flags": []}, boolean, instructions)
        result = select(is_nan, binary("or", bits, const(1 << (fraction - 1))), finite_or_inf)
        self.refinements.add(f"{name}: exact original format/input/result retained through a per-argument freeze and IEEE sign/exponent/fraction integer graph; default LLVM FP environment only; exact directed integral rounding, signed zero, infinity and subnormal behavior; deterministic permitted quieted input NaN payload, not arbitrary NaN/strict or dynamic-fenv equivalence; no target rounding-mode change, float-to-int conversion, runtime helper or implementation-IR interpreter")
        return {"op": "cast", "kind": "bitcast", "value": result}

    def gep_offset(self, value, instructions=None):
        a, total, current = self.a, 0, self.a.GetGEPSourceElementType(value)
        self.ty(current)
        dynamic = []
        for i in range(1, a.GetNumOperands(value)):
            index = a.GetOperand(value, i)
            self.scalar(a.TypeOf(index))
            width = a.GetIntTypeWidth(a.TypeOf(index))
            if width > 64:
                self.reject("GEP index requires at most 64 bits; no implicit i128 truncation")
            if i > 1 and a.GetTypeKind(current) == 10:
                if not a.IsAConstantInt(index):
                    self.reject("nonconstant struct GEP index")
                field = self.bounded_integer(index)
                fields = (P * a.CountStructElementTypes(current))()
                a.GetStructElementTypes(current, fields)
                total += a.OffsetOfElement(self.layout, current, field)
                current = fields[field]
                continue
            if i > 1:
                if a.GetTypeKind(current) != 11:
                    self.reject("unsupported GEP indexing type")
                current = a.GetElementType(current)
            stride = a.ABISizeOfType(self.layout, current)
            if a.IsAConstantInt(index):
                bits = self.bounded_integer(index)
                signed = bits - (1 << width) if bits & (1 << (width - 1)) else bits
                total += signed * stride
            elif instructions is None:
                self.reject("nonconstant initializer GEP offset")
            else:
                operand = self.operand(index)
                if width < 64:
                    operand = self.synthetic({"op": "cast", "kind": "s_ext", "value": operand}, self.integer_type(), instructions)
                if stride != 1:
                    operand = self.synthetic({"op": "binary", "kind": "mul", "lhs": operand, "rhs": self.literal(stride), "flags": []}, self.integer_type(), instructions)
                dynamic.append(operand)
        if instructions is None:
            return total
        offset = self.literal(total)
        for term in dynamic:
            offset = self.synthetic({"op": "binary", "kind": "add", "lhs": offset, "rhs": term, "flags": []}, self.integer_type(), instructions)
        if a.GEPGetNoWrapFlags(value):
            self.refinements.add("GEP no-wrap/inbounds poison is refined without using it as an optimization assumption")
        return offset

    def block_constant(self, value):
        """Retain actual pinned LLVM function/block identity, not printed names.

        Pointer GEP/bitcast wrappers keep exact DataLayout byte addends. The
        original address may travel opaquely or through reversible arithmetic;
        no dereference, ordinary native call or label-equality promise follows.
        """
        a, current, offsets = self.a, value, []
        while a.IsAConstantExpr(current):
            opcode = a.GetConstOpcode(current)
            if opcode == 29:
                offsets.append(current)
            elif opcode != 41:
                return None
            current = a.GetOperand(current, 0)
        if not a.IsABlockAddress(current):
            return None
        # LLVM22.1.6 BlockAddress has one BasicBlock operand; its function is
        # the block's parent. Use the public typed getters, not an old layout.
        if a.GetNumOperands(current) != 1:
            self.reject("blockaddress requires exact pinned basic-block operand")
        label = a.GetOperand(current, 0)
        function, block = a.GetBlockAddressFunction(current), a.GetBlockAddressBasicBlock(current)
        if (not a.IsAFunction(function) or not a.ValueIsBasicBlock(label)
                or a.ValueAsBasicBlock(label) != block
                or a.GetPointerAddressSpace(a.TypeOf(function)) != 0
                or a.GetPointerAddressSpace(a.TypeOf(value)) != 0):
            self.reject("blockaddress requires owned AS0 function and block pointer identity")
        name = a.name(function)
        blocks = list(a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, function))
        if (not name or a.GetNamedFunction(self.module, name.encode()) != function
                or a.GetBasicBlockParent(block) != function or block not in blocks
                or not blocks or block == blocks[0] or a.GetIntrinsicID(function)):
            self.reject("blockaddress requires an included defined function and its non-entry block")
        addend = sum(self.gep_offset(item) for item in offsets)
        addend = (addend + (1 << 63)) % (1 << 64) - (1 << 63)
        self.refinements.add("LLVM blockaddress retains exact owned function/non-entry-block identity and integral AS0 signed byte addend modulo2^64; original code address and destination CFG retained; opaque/reversible address flow only, no label-equality, dereference, ordinary function ABI, provider substitution or interpreter inferred")
        return name, blocks.index(block), addend

    def symbol_constant(self, value):
        a = self.a
        if a.GetTypeKind(a.TypeOf(value)) != 12:
            self.reject("symbolic address requires a scalar pointer")
        self.scalar(a.TypeOf(value))
        if a.IsAGlobalVariable(value) or a.IsAFunction(value) or a.IsAGlobalAlias(value):
            if a.IsAFunction(value) and a.GetIntrinsicID(value):
                self.reject("intrinsic address cannot be a native relocation")
            if a.IsAGlobalVariable(value) and a.IsThreadLocal(value):
                self.reject("TLS address cannot be a static initializer relocation or ordinary symbolic address")
            return a.name(value), 0
        if a.IsAConstantExpr(value):
            opcode = a.GetConstOpcode(value)
            if opcode == 29:
                self.refinements.add(f"{self.symbol}: constant GEP inrange/no-wrap restrictions erased; exact DataLayout address retained")
                name, offset = self.symbol_constant(a.GetOperand(value, 0))
                return name, offset + self.gep_offset(value)
            if opcode == 41:
                if a.GetTypeKind(a.TypeOf(a.GetOperand(value, 0))) != 12:
                    self.reject("symbolic bitcast requires a pointer-to-pointer cast")
                return self.symbol_constant(a.GetOperand(value, 0))
        self.reject("unsupported symbolic initializer (only symbol, pointer bitcast and constant GEP are supported)")

    def constant_pointer_integer_profile(self, value):
        """Check the exact executable scalar cast before native C API access."""
        a = self.a
        if (not a.IsAConstantExpr(value) or a.GetConstOpcode(value) != 39
                or a.GetNumOperands(value) != 1
                or a.GetTypeKind(a.TypeOf(value)) != 8):
            self.reject("constant ptrtoint requires one original scalar pointer and integer result")
        width = a.GetIntTypeWidth(a.TypeOf(value))
        if not (1 <= width <= 64 or width == 128):
            self.reject("constant ptrtoint requires a native scalar integer width")
        pointer = a.TypeOf(a.GetOperand(value, 0))
        layout = (a.GetDataLayoutStr(self.module) or b"").decode()
        if (a.GetTypeKind(pointer) != 12 or a.GetPointerAddressSpace(pointer) != 0
                or a.ABISizeOfType(self.layout, pointer) != 8 or not layout.startswith("e")):
            self.reject("constant ptrtoint requires integral little-endian AS0 64-bit pointer/index layout")
        for token in layout.split("-"):
            if token.startswith(("p:", "p0:")):
                fields = token.split(":")
                if fields[1] != "64" or (len(fields) >= 5 and fields[4] != "64"):
                    self.reject("constant ptrtoint requires equal 64-bit pointer and index widths")
            if token.startswith("ni:") and "0" in token.split(":")[1:]:
                self.reject("constant ptrtoint requires integral AS0 pointers")
            if token[:1] in {"A", "G", "P"} and token[1:] != "0":
                self.reject("constant ptrtoint requires default address spaces")

    def pointer_literal_bits(self, value):
        """Fold only an immediate integral AS0 inttoptr constant, exactly."""
        a = self.a
        integer = a.GetOperand(value, 0)
        integer_type = a.TypeOf(integer)
        if not a.IsAConstantInt(integer) or a.GetTypeKind(integer_type) != 8:
            self.reject("constant inttoptr requires an integer literal; symbolic integer expressions need explicit relocation lowering")
        width = a.GetIntTypeWidth(integer_type)
        if not 1 <= width <= 64:
            self.reject(f"unsupported constant inttoptr source integer width i{width}")
        # This compile-time source width is folded into exact pointer bits; it
        # is not an executable integer type or a new native arithmetic promise.
        self.refinements.add(f"{self.symbol}: constant integer-to-pointer source i{width} retains exact zero-extended integral AS0 address bits; no symbol relocation or dereference is introduced")
        return self.bounded_integer(integer)

    def relative_initializer(self, value, offset):
        """Recognize the exact parsed i32 trunc(i64(target - base)) form."""
        a = self.a
        diagnostic = "relative initializer requires exact i32 trunc(i64 sub(ptrtoint AS0 target,ptrtoint AS0 containing base))"
        if (a.GetTypeKind(a.TypeOf(value)) != 8 or a.GetIntTypeWidth(a.TypeOf(value)) != 32
                or not a.IsAConstantExpr(value) or a.GetConstOpcode(value) != 30
                or a.GetNumOperands(value) != 1):
            self.reject(diagnostic)
        difference = a.GetOperand(value, 0)
        if (a.GetTypeKind(a.TypeOf(difference)) != 8 or a.GetIntTypeWidth(a.TypeOf(difference)) != 64
                or not a.IsAConstantExpr(difference) or a.GetConstOpcode(difference) != 10
                or a.GetNumOperands(difference) != 2):
            self.reject(diagnostic)
        roots = []
        for index in range(2):
            integer = a.GetOperand(difference, index)
            if (a.GetTypeKind(a.TypeOf(integer)) != 8 or a.GetIntTypeWidth(a.TypeOf(integer)) != 64
                    or not a.IsAConstantExpr(integer) or a.GetConstOpcode(integer) != 39
                    or a.GetNumOperands(integer) != 1):
                self.reject(diagnostic)
            roots.append(self.symbol_constant(a.GetOperand(integer, 0)))
        (target, target_offset), (base, base_offset) = roots
        containing = self.symbol_values.get(self.symbol)
        if (base != self.symbol or not containing or not a.IsAGlobalVariable(containing)
                or a.GetLinkage(containing) not in {8, 9}
                or not a.GetInitializer(containing) or a.IsThreadLocal(containing)):
            self.reject("relative initializer base must be its containing initialized private/internal nonTLS global")
        root = self.symbol_values.get(target)
        if not root or not (a.IsAFunction(root) or a.IsAGlobalVariable(root) or a.IsAGlobalAlias(root)):
            self.reject("relative initializer target requires an ordinary named function/global/alias")
        if a.IsAGlobalVariable(root) and a.IsThreadLocal(root):
            self.reject("relative initializer target cannot be thread-local")
        # ptrtoint/sub are i64 modular operations; the stored difference is
        # truncated to i32. A signed i64 addend preserves those exact bits.
        addend = ((target_offset - base_offset + (1 << 63)) % (1 << 64)) - (1 << 63)
        self.refinements.add(f"{self.symbol}: relative i32 initializer at byte offset {offset} retains target {target}, containing base {base} and signed addend {addend}; constant GEP byte offsets use original DataLayout, i64 subtraction wraps and stored displacement truncates modulo 2^32; included native linking must realize the relocation; no link-span or medium-code-model guarantee inferred")
        return {"offset": offset, "width": 32, "symbol": target, "addend": addend, "relative_to": base}

    def initializer(self, value, llvm_type, data, relocations, offset=0):
        a, kind = self.a, self.a.GetTypeKind(llvm_type)
        ty = self.ty(llvm_type)
        if a.IsAConstantAggregateZero(value) or a.IsAConstantPointerNull(value):
            return
        if a.IsAPoisonValue(value) or a.IsAUndefValue(value):
            self.refinements.add("global undef/poison initializer refined to zero bytes")
            return
        if kind in {2, 3, 4, 5}:
            size = a.StoreSizeOfType(self.layout, llvm_type)
            data[offset:offset + size] = self.float_bits(value).to_bytes(size, "little")
            return
        if kind == 8 and a.IsAConstantInt(value):
            size = a.StoreSizeOfType(self.layout, llvm_type)
            data[offset:offset + size] = self.integer_bits(value).to_bytes(size, "little")
        elif kind == 8 and a.IsAConstantExpr(value):
            relocations.append(self.relative_initializer(value, offset))
        elif kind == 12:
            if a.IsAConstantExpr(value) and a.GetConstOpcode(value) == 40:
                # run() and ty() already require integral, little-endian,
                # 64-bit AS0 pointers. LLVM inttoptr zero-extends a narrower
                # integer; a signed spelling such as i8 -1 therefore denotes
                # address 255, not 64-bit -1. No native symbol is referenced.
                size = a.StoreSizeOfType(self.layout, llvm_type)
                data[offset:offset + size] = self.pointer_literal_bits(value).to_bytes(size, "little")
                return
            block = self.block_constant(value)
            if block is not None:
                function, target, addend = block
                relocations.append({"offset": offset, "width": 64, "symbol": "", "addend": addend,
                                    "block": {"function": function, "block": target}})
                return
            name, addend = self.symbol_constant(value)
            if not -(1 << 63) <= addend < (1 << 63):
                self.reject("relocation addend exceeds signed 64-bit range")
            relocations.append({"offset": offset, "width": 64, "symbol": name, "addend": addend})
        elif kind == 13:
            element_type = a.GetElementType(llvm_type)
            width, count = a.GetIntTypeWidth(element_type), a.GetVectorSize(llvm_type)
            packed = 0
            for index in range(count):
                lane = a.GetAggregateElement(value, index)
                if not lane or a.TypeOf(lane) != element_type:
                    self.reject("vector initializer requires exact typed constant lanes")
                if a.IsAPoisonValue(lane) or a.IsAUndefValue(lane):
                    self.refinements.add(f"vector initializer lane {index} at bit offset {offset*8+index*width} refined independently to zero; defined neighboring lanes preserved")
                elif a.IsAConstantInt(lane):
                    packed |= self.integer_bits(lane) << (index * width)
                else:
                    self.reject("integer vector initializer requires literal integer/poison/undef lanes")
            size = a.StoreSizeOfType(self.layout, llvm_type)
            data[offset:offset+size] = packed.to_bytes(size, "little")
        elif kind in {10, 11}:
            if kind == 10:
                fields = (P * a.CountStructElementTypes(llvm_type))()
                a.GetStructElementTypes(llvm_type, fields)
                for i, field in enumerate(fields):
                    element = a.GetAggregateElement(value, i)
                    if not element:
                        self.reject("unsupported aggregate initializer")
                    self.initializer(element, field, data, relocations, offset + a.OffsetOfElement(self.layout, llvm_type, i))
            else:
                element_type = a.GetElementType(llvm_type)
                stride = a.ABISizeOfType(self.layout, element_type)
                for i in range(a.GetArrayLength2(llvm_type)):
                    element = a.GetAggregateElement(value, i)
                    if not element:
                        self.reject("unsupported array initializer")
                    self.initializer(element, element_type, data, relocations, offset + i * stride)
        else:
            self.reject("unsupported initializer value")

    def exception_aggregate(self, llvm_type):
        ty = self.value_type(llvm_type)
        aggregate = self.types[ty]
        if (aggregate.get("kind") != "struct" or aggregate["packed"]
                or [self.types[field] for field in aggregate["fields"]]
                != [{"kind": "pointer", "address_space": 0}, {"kind": "int", "bits": 32}]):
            self.reject("landingpad requires original unpacked {ptrAS0,i32}")
        return ty

    def exception_pointer(self, value, *, personality=False, filter_entry=False):
        a = self.a
        diagnostic = ("exception personality requires a named zero-offset AS0 source function"
                      if personality else "exception typeinfo requires null or a named zero-offset AS0 pointer")
        if a.GetTypeKind(a.TypeOf(value)) != 12 or a.GetPointerAddressSpace(a.TypeOf(value)) != 0:
            self.reject(diagnostic)
        if a.IsAConstantPointerNull(value) and not personality and not filter_entry:
            return self.operand(value)
        if not (a.IsAFunction(value) or a.IsAGlobalVariable(value) or a.IsAGlobalAlias(value)
                or a.IsAConstantExpr(value) and a.GetConstOpcode(value) in {29, 41}):
            self.reject("nonempty filter entries require named zero-offset GlobalValues" if filter_entry else diagnostic)
        name, offset = self.symbol_constant(value)
        if offset % (1 << 64):
            self.reject(diagnostic)
        root = self.symbol_values.get(name)
        if root and a.IsAGlobalAlias(root):
            root = a.AliasGetAliasee(root)
        if not root or not (a.IsAFunction(root) or a.IsAGlobalVariable(root)):
            self.reject(diagnostic)
        if a.name(root) == "llvm.eh.catch.all.value":
            self.reject("llvm.eh.catch.all.value requires explicit initializer normalization")
        if a.IsAFunction(root) and (a.GetIntrinsicID(root) or a.name(root).startswith("llvm.")):
            self.reject("intrinsic cannot be exception personality or typeinfo")
        if personality and not a.IsAFunction(root):
            self.reject(diagnostic)
        if personality:
            signature = a.GlobalGetValueType(root)
            result = a.GetReturnType(signature)
            count = a.CountParamTypes(signature)
            params = (P * count)()
            a.GetParamTypes(signature, params)
            valid_result = a.GetTypeKind(result) == 8 and a.GetIntTypeWidth(result) == 32
            if a.IsFunctionVarArg(signature):
                valid = not a.GetFirstBasicBlock(root) and a.GetLinkage(root) == 0 and count == 0
            else:
                valid = (count == 5 and [a.GetTypeKind(param) for param in params] == [8, 8, 8, 12, 12]
                         and [a.GetIntTypeWidth(param) for param in params[:3]] == [32, 32, 64]
                         and all(a.GetPointerAddressSpace(param) == 0 for param in params[3:]))
            if not valid_result or a.GetFunctionCallConv(root) != 0 or not valid:
                self.reject("personality requires the exact five-argument C unwinder callback ABI or a metadata-only i32(...) declaration")
        return self.operand(value)

    def classify_metadata_personalities(self, functions):
        """Permit only actual personality-only i32(...) source declarations."""
        a = self.a
        referenced = set()
        for function in functions:
            if a.HasPersonalityFn(function):
                self.symbol = a.name(function)
                operand = self.exception_pointer(a.GetPersonalityFn(function), personality=True)
                referenced.add(self.symbol_values[operand["name"]])
        for function in referenced:
            if not a.IsAFunction(function):
                continue
            llvm_type = a.GlobalGetValueType(function)
            if not a.IsFunctionVarArg(llvm_type):
                continue
            self.symbol = a.name(function)
            result = a.GetReturnType(llvm_type)
            if (a.GetFirstBasicBlock(function) or a.GetLinkage(function) != 0
                    or a.GetFunctionCallConv(function) != 0 or a.CountParamTypes(llvm_type)
                    or a.GetTypeKind(result) != 8 or a.GetIntTypeWidth(result) != 32):
                self.reject("metadata-only personality requires an external C i32(...) declaration with zero fixed parameters")
            pending, visited = [function], set()
            while pending:
                value = pending.pop()
                if value in visited:
                    continue
                visited.add(value)
                for use in a.sequence(a.GetFirstUse, a.GetNextUse, value):
                    user = a.GetUser(use)
                    if (a.IsAFunction(user) and a.HasPersonalityFn(user)
                            and a.GetPersonalityFn(user) == value
                            and not a.HasPrefixData(user) and not a.HasPrologueData(user)):
                        continue
                    if a.IsAConstantExpr(user) and a.GetConstOpcode(user) in {29, 41}:
                        name, offset = self.symbol_constant(user)
                        if name == self.symbol and offset % (1 << 64) == 0:
                            pending.append(user)
                            continue
                    self.reject("metadata-only variadic personality declaration cannot escape into ordinary uses")
            self.metadata_personalities.add(function)

    def instruction_result_type(self, value):
        return self.value_type(self.a.TypeOf(value),
                               vector_transport=self.a.GetInstructionOpcode(value) in {51, 52})

    def vector_bitcast(self, source, target):
        """Same-width floating lanes to integers, or a scalar to little-endian bytes."""
        a = self.a
        if a.GetTypeKind(target) != 13 or a.GetTypeKind(a.GetElementType(target)) != 8:
            return False
        bits, count = a.GetIntTypeWidth(a.GetElementType(target)), a.GetVectorSize(target)
        if a.GetTypeKind(source) == 13:
            return (a.GetVectorSize(source) == count
                    and {2: 32, 3: 64}.get(a.GetTypeKind(a.GetElementType(source))) == bits)
        return bits == 8 and {2: 4, 3: 8}.get(a.GetTypeKind(source)) == count

    def shuffle_mask(self, value):
        a = self.a
        width = a.GetVectorSize(a.TypeOf(a.GetOperand(value, 0)))
        count, poison = a.GetNumMaskElements(value), a.GetUndefMaskElem()
        if count != a.GetVectorSize(a.TypeOf(value)):
            self.reject("shuffle mask length disagrees with result type")
        mask = []
        for index in range(count):
            lane = a.GetMaskValue(value, index)
            if lane != poison and not 0 <= lane < 2 * width:
                self.reject("shuffle mask index outside concatenated input vectors")
            mask.append(None if lane == poison else lane)
        return mask

    def x86_fs_access(self, value, store, memory_type):
        """Keep the AS257 address separate from the AS0 pointer stored there."""
        a = self.a
        ptr = a.GetOperand(value, int(store))
        kind = a.GetTypeKind(memory_type)
        pointer = kind == 12 and a.GetPointerAddressSpace(memory_type) == 0
        integer = kind == 8 and a.GetIntTypeWidth(memory_type) == 64
        function = a.GetBasicBlockParent(a.GetInstructionParent(value))
        abi = self.source_abi_witness(function)
        layout = (a.GetDataLayoutStr(self.module) or b"").decode()
        if (a.GetTarget(self.module) != b"x86_64-unknown-linux-gnu"
                or layout != "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
                or self.linux_syscall_profile is not None
                or not (pointer or (integer and not store))
                or (pointer and self.tls_profile != self.TLS_PROFILE)
                or abi not in (None, {"target_cpu":"x86-64", "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"})
                or a.GetVolatile(value) or a.GetOrdering(value)
                or not a.IsAConstantExpr(ptr) or a.GetConstOpcode(ptr) != 40 or a.GetNumOperands(ptr) != 1):
            self.reject("unsupported pointer address space 257 for this x86 FS access profile")
        allowed = {a.GetMDKindIDInContext(self.context, name, len(name)) for name in (b"dbg", b"tbaa")}
        count = S()
        entries = a.InstructionGetAllMetadataOtherThanDebugLoc(value, C.byref(count))
        try:
            if any(a.ValueMetadataEntriesGetKind(entries, i) not in allowed for i in range(count.value)):
                self.reject("unexpected metadata on x86 FS read")
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)
        raw = a.GetOperand(ptr, 0)
        if not a.IsAConstantInt(raw) or a.GetIntTypeWidth(a.TypeOf(raw)) != 64:
            self.reject("x86 FS reads require a fixed i64 byte displacement")
        offset, alignment = a.ConstIntGetZExtValue(raw), self.instruction_alignment(value)
        if (not 0 < offset <= 0x7fffffff or offset % 8
                or alignment not in (1, 2, 4, 8, 16) or offset % alignment):
            self.reject("unsupported x86 FS displacement or alignment")
        site = self.source_sites[value]
        # A witnessed rotate may expand one source instruction into four or six.
        # No other operation may shift a segmented access within its block.
        start, extra = self.fs_rotate_prefix
        for index in range(start, len(self.x86_rotates)):
            rotate = self.x86_rotates[index]
            origin = rotate["site"]
            if ((origin["function"], origin["block"]) != (site["function"], site["block"])
                    or origin["source_instruction"] >= site["source_instruction"]
                    or rotate["instruction"] != origin["source_instruction"] + extra):
                self.reject("unordered x86 FS rotate prefix")
            extra += 3 if rotate["profile"] == "x86_64_linux_ror17_i64_v1" else 5
        if site["instruction"] != site["source_instruction"] + extra:
            self.reject("x86 FS access requires a witnessed source instruction ordinal")
        self.fs_rotate_prefix = (len(self.x86_rotates), extra)
        access = "store_ptr" if store else "load_ptr" if pointer else "load64"
        record = {"profile": f"x86_64_linux_fs_{access}_v1",
                  "site": {key: site[key] for key in ("function", "block", "source_instruction")},
                  "instruction": site["instruction"], "offset": offset, "alignment": alignment}
        operation = {"op": f"x86_fs_{access}", "offset": offset, "alignment": alignment}
        if store:
            stored = a.GetOperand(value, 0)
            if stored not in self.values:
                self.reject("x86 FS pointer store requires an SSA pointer")
            operation["value"] = self.operand(stored)
            self.x86_fs_stores.append(dict(record, value=self.values[stored]))
        else:
            self.x86_fs_reads.append(dict(record, result=self.values[value]))
        if pointer:
            self.refinements.add(
                "Plain AS0 pointer access at a fixed AS257 displacement. Requires a 16-byte aligned "
                "Linux FS base and valid thread storage with the declared access permissions. "
                "Thread initialization, memory provider and fault behavior remain unqualified.")
        else:
            self.refinements.add(
                "x86_64_linux_fs_load64_v1: plain i64 AS257 constant displacement read from current FS base. "
                "Requires an initialized 16-byte aligned thread context and readable storage at each source site. "
                "Thread provider, fault behavior and execution remain unqualified.")
        return operation

    def instruction(self, value, instructions):
        a, opcode = self.a, self.a.GetInstructionOpcode(value)
        if opcode == 45 and a.IsAInlineAsm(a.GetCalledValue(value)) and self.pointer_rotate_candidate(value, a.GetCalledValue(value)):
            self.pointer_rotate_contract(value, a.GetCalledValue(value))
        self.metadata(value)
        fabs_call = (opcode == 45 and a.IsAFunction(a.GetCalledValue(value))
                     and a.name(a.GetCalledValue(value)) in self.FLOAT_ABS_INTRINSICS)
        if fabs_call:
            self.float_abs_identity(a.GetCalledValue(value), a.name(a.GetCalledValue(value)))
        if not fabs_call and opcode not in self.FLOAT_BIN and opcode not in {43, 66} and a.CanValueUseFastMathFlags(value):
            if any(self.fast_math(value).values()):
                self.reject("nonzero fast-math flags on cast/select/phi/call require explicit flag representation")
        operand = lambda i: self.operand(a.GetOperand(value, i), vector_transport=opcode in {28, 41, 51, 52})
        if opcode == 59:
            self.exception_aggregate(a.TypeOf(value))
            if self.exception_handling is None:
                self.reject("landingpad requires a retained exception personality")
            clauses = []
            for index in range(a.GetNumClauses(value)):
                clause = a.GetClause(value, index)
                clause_type = a.TypeOf(clause)
                if a.GetTypeKind(clause_type) == 12:
                    clauses.append({"kind": "catch", "typeinfo": self.exception_pointer(clause)})
                elif a.GetTypeKind(clause_type) == 11:
                    element = a.GetElementType(clause_type)
                    if a.GetTypeKind(element) != 12 or a.GetPointerAddressSpace(element) != 0:
                        self.reject("landingpad filter requires an original constant [N x ptrAS0] array")
                    typeinfos = []
                    for member in range(a.GetArrayLength2(clause_type)):
                        if member > 0xffffffff:
                            self.reject("landingpad filter element index exceeds LLVM C API unsigned range")
                        item = a.GetAggregateElement(clause, member)
                        if not item or a.TypeOf(item) != element:
                            self.reject("landingpad filter requires exact typed constant elements")
                        typeinfos.append(self.exception_pointer(item, filter_entry=True))
                    clauses.append({"kind": "filter", "typeinfos": typeinfos})
                else:
                    self.reject("landingpad requires supported ordered catch/filter clauses")
            cleanup = bool(a.IsCleanup(value))
            if not cleanup and not clauses:
                self.reject("landingpad requires cleanup or at least one clause")
            operation = {"op": "landing_pad", "cleanup": cleanup, "clauses": clauses}
            self.refinements.add(f"{self.symbol}: landingpad retains original unpacked {{ptrAS0,i32}}, cleanup flag and ordered catch/filter typeinfos including empty filters; required native LSDA/CFI and genuine provider closure are separate; no catch-all or cleanup substitution")
        elif opcode in self.FLOAT_BIN:
            operation = {"op": "float_binary", "kind": self.FLOAT_BIN[opcode],
                         "lhs": operand(0), "rhs": operand(1), "flags": self.fast_math(value)}
        elif opcode == 66:
            operation = {"op": "float_neg", "value": operand(0), "flags": self.fast_math(value)}
        elif opcode == 43:
            predicate = self.FLOAT_CMP.get(a.GetFCmpPredicate(value))
            if predicate is None:
                self.reject("unknown LLVM floating-point comparison predicate")
            operation = {"op": "f_cmp", "predicate": predicate,
                         "lhs": operand(0), "rhs": operand(1), "flags": self.fast_math(value)}
        elif opcode in self.BIN:
            if a.GetTypeKind(a.TypeOf(value)) == 13 and opcode in {14, 15, 17, 18}:
                self.reject("vector div/rem requires nontrapping poison-lane realization")
            flags = []
            if opcode in {8, 10, 12, 20}:
                flags += [name for name, fn in (("nsw", a.GetNSW), ("nuw", a.GetNUW)) if fn(value)]
            if opcode in {14, 15, 21, 22} and a.GetExact(value):
                flags.append("exact")
            if opcode == 24 and a.GetIsDisjoint(value):
                flags.append("disjoint")
            operation = {"op": "binary", "kind": self.BIN[opcode], "lhs": operand(0), "rhs": operand(1), "flags": flags}
        elif opcode in self.CAST:
            source, target = a.TypeOf(a.GetOperand(value, 0)), a.TypeOf(value)
            if (a.GetTypeKind(target) == 13 or a.GetTypeKind(source) == 13) and opcode not in {30, 31, 32}:
                if opcode != 41 or not self.vector_bitcast(source, target):
                    self.reject("fixed vectors require lane-wise integer casts or exact floating bit transport")
            integer_type = a.TypeOf(value) if opcode in {33, 34} else a.TypeOf(a.GetOperand(value, 0))
            if (opcode in {33, 34, 35, 36} and a.GetTypeKind(integer_type) == 8
                    and a.GetIntTypeWidth(integer_type) > 64):
                self.reject("numeric floating/integer128 conversion requires an explicit supported bridge")
            if opcode in {31, 35} and a.GetNNeg(value):
                self.refinements.add("zext nneg poison assumption erased")
            if opcode == 30 and (a.GetNSW(value) or a.GetNUW(value)):
                self.refinements.add("trunc nowrap poison assumptions erased")
            operation = {"op": "cast", "kind": self.CAST[opcode], "value": operand(0)}
        elif opcode == 42:
            if a.GetICmpSameSign(value):
                self.refinements.add("icmp samesign poison assumption erased")
            operation = {"op": "i_cmp", "predicate": self.CMP[a.GetICmpPredicate(value)], "lhs": operand(0), "rhs": operand(1)}
        elif opcode == 46:
            operation = {"op": "select", "condition": operand(0), "on_true": operand(1), "on_false": operand(2)}
        elif opcode == 68:
            operation = {"op": "freeze", "value": operand(0)}
        elif opcode in {50, 51}:
            operation = {"op": "extract_element" if opcode == 50 else "insert_element", "vector": operand(0),
                         "index": operand(1 if opcode == 50 else 2)}
            if opcode == 51:
                operation["value"] = operand(1)
        elif opcode == 52:
            operation = {"op": "shuffle_vector", "lhs": operand(0), "rhs": operand(1),
                         "mask": self.shuffle_mask(value)}
        elif opcode in {53, 54}:
            # Extract/insert paths are unsigned integer metadata on the
            # instruction, not ordinary LLVM value operands or GEP indices.
            count = a.GetNumIndices(value)
            path = a.GetIndices(value)
            if not count or not path:
                self.reject("extractvalue/insertvalue requires a nonempty constant index path")
            indices = [int(path[index]) for index in range(count)]
            operation = {"op": "extract_value" if opcode == 53 else "insert_value",
                         "aggregate": operand(0), "indices": indices}
            if opcode == 54:
                operation["value"] = operand(1)
        elif opcode == 26:
            if self.block_ids[a.GetInstructionParent(value)] != 0:
                self.reject("non-entry alloca needs dynamic stack lifetime lowering")
            count = a.GetOperand(value, 0)
            if not a.IsAConstantInt(count):
                self.reject("dynamic alloca is unsupported")
            self.scalar(a.TypeOf(count))
            self.refinements.add(f"{self.symbol}: alloca inalloca/swifterror restrictions, if present, refined to ordinary storage; every ABI-dependent use is rejected")
            allocated = a.GetAllocatedType(value)
            element, length = self.ty(allocated), self.bounded_integer(count)
            size = a.ABISizeOfType(self.layout, allocated) * length
            if size >= 1 << 64:
                self.reject("alloca byte extent exceeds u64")
            operation = {"op": "alloca", "size": size,
                         "alignment": self.instruction_alignment(value)}
            self.frame_allocas.append((operation, element, length))
        elif opcode == 29:
            operation = {"op": "gep", "base": operand(0), "offset": self.gep_offset(value, instructions), "inbounds": bool(a.IsInBounds(value))}
        elif opcode in {27, 28}:
            if not (a.IsALoadInst if opcode == 27 else a.IsAStoreInst)(value):
                self.reject("load/store instruction subclass is invalid")
            memory_type = a.TypeOf(value) if opcode == 27 else a.TypeOf(a.GetOperand(value, 0))
            if a.GetTypeKind(memory_type) == 13 and (a.GetOrdering(value) or a.GetVolatile(value)):
                self.reject("volatile/atomic vector memory requires an explicit supported effect realization")
            if a.GetPointerAddressSpace(a.TypeOf(a.GetOperand(value, int(opcode == 28)))) == 257:
                operation = self.x86_fs_access(value, opcode == 28, memory_type)
            elif a.GetOrdering(value):
                operation = self.atomic_operation(value, opcode)
            elif opcode == 27:
                operation = {"op": "load", "pointer": operand(0), "alignment": self.instruction_alignment(value), "volatile": bool(a.GetVolatile(value))}
            else:
                operation = {"op": "store", "pointer": operand(1), "value": operand(0), "alignment": self.instruction_alignment(value), "volatile": bool(a.GetVolatile(value))}
        elif opcode in {55, 56, 57}:
            operation = self.atomic_operation(value, opcode)
        elif opcode == 45:
            if a.GetNumOperandBundles(value) or a.GetTailCallKind(value) == 2:
                self.reject("operand bundles and musttail calls are unsupported")
            callee = a.GetCalledValue(value)
            intrinsic = None
            if a.IsAFunction(callee) and a.GetIntrinsicID(callee):
                intrinsic = a.name(callee)
                if not self.supported_intrinsic(intrinsic):
                    self.reject(f"intrinsic {intrinsic} requires explicit call lowering")
                if self.vector_reduce_add_name(intrinsic) is not None:
                    self.vector_reduce_add_identity(callee, intrinsic)
                if intrinsic in self.CONSTRAINED_MUL_INTRINSICS:
                    self.constrained_mul_identity(callee, intrinsic)
                if intrinsic in self.INTEGER_BYTE_SWAP_INTRINSICS:
                    self.integer_byte_swap_identity(callee, intrinsic)
                if intrinsic in self.INTEGER_POPULATION_COUNT_INTRINSICS:
                    self.integer_population_count_identity(callee, intrinsic)
                if intrinsic in self.INTEGER_UNARY_INTRINSICS:
                    self.integer_unary_identity(callee, intrinsic)
                if intrinsic in self.INTEGER_FUNNEL_INTRINSICS:
                    self.integer_funnel_identity(callee, intrinsic)
                if intrinsic in self.FLOAT_INTEGRAL_INTRINSICS:
                    self.float_integral_identity(callee, intrinsic)
                if intrinsic in self.THREE_WAY_INTRINSICS:
                    self.three_way_identity(callee, intrinsic)
                if intrinsic in self.INTEGER_SATURATING_SUB_INTRINSICS:
                    self.integer_saturating_sub_identity(callee, intrinsic)
                if intrinsic in self.MINMAX_INTRINSICS:
                    self.minmax_identity(callee, intrinsic)
                if intrinsic in self.FLOAT_ABS_INTRINSICS:
                    self.float_abs_identity(callee, intrinsic)
                if intrinsic == self.POINTER_MASK_INTRINSIC:
                    self.pointer_mask_identity(callee, intrinsic)
            signature = self.signature(a.GetCalledFunctionType(value), value, call=True, intrinsic=intrinsic)
            protection_attributes = self.aarch64_protection(value, call=True)
            if protection_attributes and (intrinsic or a.IsAInlineAsm(callee)):
                self.reject("protected intrinsic/inline-assembly call requires separate attribute realization")
            site_effects = self.control_effects(value, call=True)
            declared_effects = self.control_effects(callee) if a.IsAFunction(callee) else {}
            if intrinsic in {"llvm.cttz.i32", "llvm.cttz.i64"} and (
                    site_effects or a.GetCalledFunctionType(value) != a.GlobalGetValueType(callee)):
                self.reject("trailing-zero counts require ordinary returning calls with exact declaration types")
            if intrinsic in self.THREE_WAY_INTRINSICS and site_effects:
                self.reject("three-way comparisons require ordinary returning call sites")
            if site_effects.get("returns_twice") or declared_effects.get("returns_twice"):
                self.returns_twice_frame = True
                if (not a.IsAFunction(callee) or intrinsic or signature["abi"] != "c"
                        or signature["variadic"] or self.current_abi != "c"
                        or self.exception_handling is not None):
                    self.reject("returns_twice requires a direct ordinary nonvariadic C call without EH/indirect combinations")
            # A TLS GlobalVariable is the descriptor of current-thread storage,
            # not an ordinary constant Symbol address. Only this owned call
            # reads its literal global argument without materializing a Symbol.
            args = ([] if intrinsic in {"llvm.threadlocal.address.p0", self.NOALIAS_INTRINSIC, "llvm.read_register.i64"} else
                    [self.operand(a.GetOperand(value, i)) for i in range(2 if intrinsic in self.CONSTRAINED_MUL_INTRINSICS else a.GetNumArgOperands(value))])
            if intrinsic:
                self.intrinsic_signature(intrinsic, signature)
            if intrinsic in self.THREAD_POINTERS:
                operation = self.thread_pointer(value, callee, intrinsic)
            elif intrinsic == "llvm.frameaddress.p0":
                if value != self.frame_address_site:
                    self.reject("frameaddress requires a protected sibling forwarder")
                operation = {"op": "frame_address", "depth": 0}
            elif value in self.frame_reads:
                if self.frame_reads[value] is None:
                    self.reject("x86 stack pointer requires srcloc")
                operation = {"op": "x86_frame_stack_pointer", "srcloc": self.frame_reads[value]}
            elif value in self.rotate_locations:
                operation = self.pointer_rotate(value, callee, args, instructions)
            elif value in self.x86_atomic_locations:
                operation = self.x86_inline_atomic(value, callee, signature, args, instructions)
            elif value in self.linux_srcloc and self.linux_syscall_profile is None:
                operation = self.inline_thread_read(value, callee, signature, args)
            elif a.IsAInlineAsm(callee) and self.linux_syscall_profile is not None:
                operation = self.linux_syscall(value, callee, signature, args)
            elif a.IsAInlineAsm(callee):
                operation = self.fp_register_barrier(value, callee, signature, args)
            elif intrinsic in self.CONSTRAINED_MUL_INTRINSICS:
                if (not self.current_strict_fp or not (self.has_strict_fp(value, True) or self.has_strict_fp(callee))
                        or any(self.fast_math(value).values())):
                    self.reject("constrained multiply requires enclosing/call strictfp and no fast-math assumptions")
                self.constrained_mul_metadata(value, 2, b"round.dynamic")
                self.constrained_mul_metadata(value, 3, b"fpexcept.ignore")
                self.constrained_mul_seen = True
                operation = {"op": "constrained_float_binary", "kind": "mul", "lhs": args[0], "rhs": args[1],
                             "rounding": "dynamic", "exceptions": "ignore"}
                self.refinements.add("constrained scalar multiply retains actual intrinsic identity, metadata signature, strictfp sites, dynamic rounding and exception-ignore; ordered own hardware instruction under unchanged ambient controls; flags/traps are not strict exception guarantees")
            elif intrinsic == self.NOALIAS_INTRINSIC:
                argument = a.GetOperand(value, 0)
                if a.GetTypeKind(a.TypeOf(argument)) != 14:
                    self.reject("noalias scope declaration requires a compiler-only metadata argument")
                scope_list = self.noalias_list(a.ValueAsMetadata(argument), declaration=True)
                operation = {"op": "no_alias_scope_decl", "scope_list": scope_list,
                             "source_instruction": self.instruction_positions[value][1]}
                self.refinements.add(f"{self.symbol}: retained llvm.experimental.noalias.scope.decl as an exact compiler-only scope marker; original list/scope/domain identity and declaration placement retained; no runtime instruction, metadata ABI, alias-based optimization, purity or memory-effect inference")
                self.refinements.add("scoped alias metadata graph uses actual parsed tuple/string identity, ordered source roots and deterministic local traversal IDs; trusted LLVM printer prefixes classify storage while exact raw diagnostics remain separate from canonical graph source; input_sha256 binds original spelling and bytes; no associated alias assumptions are used for optimization")
            elif intrinsic and self.vector_reduce_add_name(intrinsic) is not None:
                operation = {"op": "vector_reduce_add", "value": args[0]}
                self.refinements.add("owned fixed integer vector reduction retains exact original declaration, typed input lanes and element-width modular sum; no helper/provider forwarding or vector call ABI inferred")
            elif intrinsic == self.POINTER_MASK_INTRINSIC:
                operation = {"op": "ptr_mask", "pointer": args[0], "mask": args[1]}
                alignments = [a.GetEnumAttributeValue(attr) for attr in self.attribute_records(value, 0, True)
                              if a.IsEnumAttribute(attr) and self.attribute_names.get(a.GetEnumAttributeKind(attr)) == "align"]
                if alignments:
                    if len(alignments) != 1:
                        self.reject("ptrmask requires an unambiguous original return-alignment constraint")
                    operation["return_alignment"] = alignments[0]
                self.refinements.add("llvm.ptrmask.p0.i64 retained as explicit typed pointer-base and mask operands with same AS0 pointer result; exact integral64-bit pointer/index address masking preserves the original underlying object/provenance per llvmorg-22.1.6 LangRef; no ptrtoint/inttoptr reconstruction, fresh allocation, alias optimization or unresolved intrinsic provider")
            elif intrinsic in self.INTEGER_BYTE_SWAP_INTRINSICS:
                operation = self.integer_byte_swap(intrinsic, args[0], signature["result"], instructions)
            elif intrinsic in self.INTEGER_POPULATION_COUNT_INTRINSICS:
                operation = {"op": "integer_population_count", "value": args[0]}
                self.refinements.add(f"{intrinsic}: original same-width single scalar operand/result retained as owned population count; zero is defined as zero and no poison-control flag, helper dependency, vector operation or optional target instruction is introduced")
            elif intrinsic in self.THREE_WAY_INTRINSICS:
                self.scalar_graph_consumers(value, "an i32 three-way comparison")
                operation = self.three_way_comparison(intrinsic, args, signature["result"], instructions)
            elif intrinsic in self.INTEGER_SATURATING_SUB_INTRINSICS:
                operation = self.integer_saturating_sub(intrinsic, args, signature["result"], instructions)
            elif intrinsic in self.INTEGER_FUNNEL_INTRINSICS:
                operation = self.integer_funnel(intrinsic, args, signature["result"], instructions)
            elif intrinsic in self.FLOAT_INTEGRAL_INTRINSICS:
                if any(self.fast_math(value).values()):
                    self.reject("integral-rounding fast-math constraints require explicit supported transport")
                operation = self.float_integral(intrinsic, args[0], signature["result"], instructions)
            elif intrinsic in self.INTEGER_UNARY_INTRINSICS:
                control = a.GetOperand(value, 1)
                if (not a.IsAConstantInt(control) or a.GetTypeKind(a.TypeOf(control)) != 8
                        or a.GetIntTypeWidth(a.TypeOf(control)) != 1):
                    self.reject(f"{intrinsic} requires an exact constant i1 poison-control operand")
                flag = self.bounded_integer(control)
                if flag not in {0, 1}:
                    self.reject(f"{intrinsic} has a non-boolean poison control")
                kind, width = self.INTEGER_UNARY_INTRINSICS[intrinsic]
                if kind == "cttz":
                    operation = self.trailing_zeros(value, intrinsic, args[0], signature["result"], width, flag, instructions)
                else:
                    operation = {"op": "integer_count_leading_zeros" if kind == "ctlz" else "integer_abs",
                                 "value": args[0],
                                 "zero_is_poison" if kind == "ctlz" else "int_min_is_poison": bool(flag)}
                    boundary = "zero yields the original source width" if kind == "ctlz" else "INT_MIN yields its original wrapped bit pattern"
                    self.refinements.add(f"{intrinsic}: exact original i{width} operand/result and constant poison flag={flag} retained; {boundary}; when flag=true the boundary result is a permitted deterministic poison refinement under llvm_defined_behavior_v1, and when false it is defined LLVM behavior; no duplicated operand use, optimization assumption, target-extension instruction or runtime helper")
            elif intrinsic in self.FLOAT_ABS_INTRINSICS:
                operation = {"op": "float_abs", "value": args[0], "flags": self.fast_math(value)}
                self.refinements.add(f"{intrinsic}: exact owned significant-bit sign clearing retains original scalar format, operand, result, NaN payloads and all seven call-site fast-math flags; no comparison, host conversion, arithmetic helper or unresolved intrinsic provider")
            elif intrinsic in self.VARIADIC_INTRINSICS:
                if intrinsic == "llvm.va_start.p0" and not self.current_variadic:
                    self.reject("llvm.va_start requires an enclosing variadic function definition")
                operation = {"op": "call", "callee": {"kind": "symbol", "ty": self.value_type(a.TypeOf(callee)),
                             "name": intrinsic}, "signature": signature, "args": args}
                self.refinements.add(f"{self.symbol}: {intrinsic} retains its exact owned declaration, direct intrinsic identity and original AS0 pointer operands; target-native variadic register-save/va_list initialization, copy and end realization is required; no ordinary unresolved intrinsic symbol, guessed va_list layout or erased effect")
            elif intrinsic == "llvm.assume":
                operation = {"op": "assume", "condition": args[0]}
                self.refinements.add("llvm.assume with empty operand bundles retained as an explicit assumption; defined true has no effect, false/poison are UB; own no-opt emitter may erase it")
            elif intrinsic == "llvm.trap":
                operation = {"op": "trap"}
                self.refinements.add("llvm.trap with exact void() signature retained as an explicit terminating effect after preceding operations; own native lowering uses the target-specific trap instruction, with signal and debugger delivery qualified by the execution profile; no native helper symbol or unreachable substitution")
            elif intrinsic == "llvm.eh.typeid.for.p0":
                operation = {"op": "eh_type_id", "typeinfo": self.exception_pointer(a.GetOperand(value, 0))}
                self.refinements.add(f"{self.symbol}: llvm.eh.typeid.for.p0 retains exact declaration identity and static typeinfo in the function-local LSDA type table shared with catch/filter clauses; no ordinary intrinsic call or global type-id substitution")
            elif intrinsic == "llvm.threadlocal.address.p0":
                global_ = a.GetOperand(value, 0)
                if (a.GetNumArgOperands(value) != 1 or not a.IsAGlobalVariable(global_)
                        or not a.IsThreadLocal(global_)):
                    self.reject("thread-local address requires a direct TLS GlobalVariable argument")
                operation = {"op": "thread_local_address", "global": a.name(global_)}
                self.refinements.add(f"{self.symbol}: llvm.threadlocal.address.p0 retains current-thread address identity for TLS global {operation['global']} and original result; no ordinary Symbol address, static TLS relocation, resolver substitution or provider closure inferred")
            elif intrinsic in self.RELATIVE_INTRINSICS:
                width = int(intrinsic.rsplit(".i", 1)[1])
                index = args[1]
                if width == 32:
                    index = self.synthetic({"op": "cast", "kind": "s_ext", "value": index}, self.integer_type(), instructions)
                slot = self.synthetic({"op": "gep", "base": args[0], "offset": index, "inbounds": False}, signature["result"], instructions)
                displacement = self.synthetic({"op": "load", "pointer": slot, "alignment": 4, "volatile": False}, self.integer_type(32), instructions)
                displacement = self.synthetic({"op": "cast", "kind": "s_ext", "value": displacement}, self.integer_type(), instructions)
                operation = {"op": "gep", "base": args[0], "offset": displacement, "inbounds": False}
                self.refinements.add(f"{self.symbol}: {intrinsic} retains exact declaration and original result identity; signed byte index addresses a nonvolatile aligned-4 i32 load, whose signed displacement is added to the ORIGINAL base; lowered with existing native GEP/load/cast operations, no helper or invoke admission; no link-span guarantee inferred")
            elif intrinsic in self.FUNNEL_INTRINSICS:
                # LLVM22 LangRef: concatenate {a:b}, reduce unsigned count
                # modulo N, then select the high (left) or low (right) N bits.
                # Freeze each original argument once before duplicated uses:
                # this refines undef/poison without making inconsistent choices.
                width = int(intrinsic.rsplit(".i", 1)[1])
                ty = signature["result"]
                a_, b_, count = [self.synthetic({"op": "freeze", "value": arg}, ty, instructions)
                                 for arg in args]
                def binary(kind, lhs, rhs):
                    return self.synthetic({"op": "binary", "kind": kind,
                                           "lhs": lhs, "rhs": rhs, "flags": []}, ty, instructions)
                amount = binary("u_rem", count, self.literal(width, width))
                # The complement is also reduced, so even the unselected zero
                # case contains no over-wide shift (including the i1 profile).
                complement = binary("u_rem", binary("sub", self.literal(width, width), amount),
                                    self.literal(width, width))
                left = intrinsic.split(".")[1] == "fshl"
                upper = binary("shl", a_, amount if left else complement)
                lower = binary("l_shr", b_, complement if left else amount)
                combined = binary("or", upper, lower)
                zero = self.synthetic({"op": "i_cmp", "predicate": "eq", "lhs": amount,
                                       "rhs": self.literal(0, width)}, self.integer_type(1), instructions)
                operation = {"op": "select", "condition": zero,
                             "on_true": a_ if left else b_, "on_false": combined}
                self.refinements.add(f"{intrinsic}: exact owned scalar i{width} funnel shift lowered to existing verified integer operations; unsigned count modulo width, correct zero-count half, no oversized shifts or runtime helper; freeze original inputs once as explicit undef/poison refinement under llvm_defined_behavior_v1")
            elif intrinsic in self.OVERFLOW_INTRINSICS:
                family = intrinsic.split(".")[1]
                operation = {"op": "integer_overflow", "kind": family[1:], "signed": family[0] == "s",
                             "lhs": args[0], "rhs": args[1]}
                width = int(intrinsic.rsplit(".i", 1)[1])
                self.refinements.add(f"{intrinsic}: exact owned {'signed' if operation['signed'] else 'unsigned'} {operation['kind']} retains wrapped i{width} result and i1 mathematical overflow; input poison/undef retained; no nsw/nuw substitution, ordinary runtime call or trapping overflow")
            elif intrinsic in self.MINMAX_INTRINSICS:
                kind = intrinsic.split(".")[1]
                operation = {"op": "integer_min_max", "kind": kind, "lhs": args[0], "rhs": args[1]}
                width = int(intrinsic.rsplit(".i", 1)[1])
                self.refinements.add(f"{intrinsic}: exact owned integer {kind} retains original i{width} operands and result with {'signed' if kind.startswith('s') else 'unsigned'} ordering; each original operand represented once, poison/undef retained under llvm_defined_behavior_v1; signed i1 true orders as -1 before false; no arithmetic/no-wrap flags, duplicated cmp/select uses, runtime helper or purity inference")
            elif intrinsic in self.LIFETIME_INTRINSICS:
                pointer = a.GetOperand(value, 0)
                if not a.IsAAllocaInst(pointer) and not a.IsAPoisonValue(pointer):
                    self.reject("lifetime requires a direct alloca SSA pointer or poison")
                operation = {"op": "lifetime", "pointer": args[0], "end": intrinsic == "llvm.lifetime.end.p0"}
                self.refinements.add("owned lifetime start/end retained; fixed distinct alloca storage and address identity are preserved without marker-driven slot reuse or optimization; poison markers have no effect")
                self.refinements.add("lifetime contracts validated after pinned LLVM parsing and legacy upgrades; input_sha256 binds the original bytes")
            elif intrinsic in self.MEMORY_INTRINSICS:
                volatility = a.GetOperand(value, 3)
                if not a.IsAConstantInt(volatility):
                    self.reject("memory intrinsic volatility must be a constant i1")
                volatile = self.bounded_integer(volatility)
                if volatile not in {0, 1}:
                    self.reject("memory intrinsic volatility must be exactly false or true")
                if intrinsic.startswith("llvm.memset."):
                    operation = {"op": "memory_set", "destination": args[0], "value": args[1],
                                 "length": args[2], "alignment": self.memory_alignment(value, 1), "volatile": bool(volatile)}
                else:
                    operation = {"op": "memory_copy", "destination": args[0], "source": args[1], "length": args[2],
                                 "destination_alignment": self.memory_alignment(value, 1),
                                 "source_alignment": self.memory_alignment(value, 2),
                                 "volatile": bool(volatile), "allow_overlap": intrinsic.startswith("llvm.memmove.")}
                self.refinements.add(f"{intrinsic}: owned exact-byte memory operation retains unsigned length, callsite alignment and volatility; zero length accesses no memory; overlap policy is explicit; no native helper symbol or erased memory effect")
            else:
                operation = {"op": "call", "callee": self.operand(callee), "signature": signature, "args": args}
                if site_effects:
                    operation["control_effects"] = site_effects

        elif opcode == 44:
            incoming = {}
            for i in range(a.CountIncoming(value)):
                block = self.block_ids[a.GetIncomingBlock(value, i)]
                operand_ = self.operand(a.GetIncomingValue(value, i))
                if block in incoming:
                    if incoming[block] != operand_:
                        self.reject("duplicate PHI edges have different values")
                    self.refinements.add(f"{self.symbol}: duplicate CFG edges with identical PHI values coalesced")
                else:
                    incoming[block] = operand_
            operation = {"op": "phi", "incoming": [{"block": block, "value": operand_} for block, operand_ in incoming.items()]}
        else:
            self.reject(f"unsupported instruction opcode {opcode}")
        if opcode == 45 and operation["op"] == "call":
            self.aarch64_call_protection.append({"site": self.source_sites[value],
                "callee": operation["callee"], "attributes": protection_attributes})
        result = None if a.GetTypeKind(a.TypeOf(value)) == 0 else {"id": self.values[value], "ty": self.instruction_result_type(value)}
        instructions.append({"result": result, "operation": operation})

    def terminator(self, value):
        a, opcode = self.a, self.a.GetInstructionOpcode(value)
        if a.CanValueUseFastMathFlags(value) and any(self.fast_math(value).values()):
            self.reject("nonzero fast-math flags on invoke require explicit flag representation")
        self.metadata(value)
        if opcode == 5:
            if self.exception_handling is None:
                self.reject("invoke requires a retained Itanium exception personality")
            if a.GetNumOperandBundles(value):
                self.reject("operand bundles on invoke are unsupported")
            callee = a.GetCalledValue(value)
            if a.IsAFunction(callee) and (a.GetIntrinsicID(callee) or a.name(callee).startswith("llvm.")):
                self.reject("intrinsic cannot be invoked through an ordinary unwind call")
            site_effects = self.control_effects(value, call=True)
            if (site_effects.get("returns_twice") or
                    (a.IsAFunction(callee) and self.control_effects(callee).get("returns_twice"))):
                self.reject("returns_twice invoke/EH combinations are unsupported")
            # Invoke is a CallBase but not a CallInst: no TailCallKind getter.
            signature = self.signature(a.GetCalledFunctionType(value), value, call=True)
            args = [self.operand(a.GetOperand(value, i)) for i in range(a.GetNumArgOperands(value))]
            result = None if a.GetTypeKind(a.TypeOf(value)) == 0 else {"id": self.values[value], "ty": self.value_type(a.TypeOf(value))}
            block = self.block_ids[a.GetInstructionParent(value)]
            self.refinements.add(f"{self.symbol}: invoke block {block} retains original callee, raw callsite signature/CC/arguments, result and normal/unwind destinations; result is available only on the normal edge; pinned LLVM and mandatory NativeModule edge-aware SSA verification required")
            self.aarch64_call_protection.append({"site": self.source_sites[value],
                "callee": self.operand(callee), "attributes": self.aarch64_protection(value, call=True)})
            return {"op": "invoke", "callee": self.operand(callee), "signature": signature,
                    **({"control_effects": site_effects} if site_effects else {}),
                    "args": args, "result": result, "normal": self.block_ids[a.GetNormalDest(value)],
                    "unwind": self.block_ids[a.GetUnwindDest(value)]}
        if opcode == 58:
            if self.exception_handling is None:
                self.reject("resume requires a retained exception personality")
            exception = a.GetOperand(value, 0)
            self.exception_aggregate(a.TypeOf(exception))
            self.refinements.add(f"{self.symbol}: resume retains the original exception aggregate and explicit _Unwind_Resume provider interface; no ordinary return, fabricated exception or manual unwinder")
            return {"op": "resume", "value": self.operand(exception)}
        if opcode == 1:
            return {"op": "return", "value": self.operand(a.GetOperand(value, 0)) if a.GetNumOperands(value) else None}
        if opcode == 2:
            successors = [self.block_ids[a.GetSuccessor(value, i)] for i in range(a.GetNumSuccessors(value))]
            if len(successors) == 1:
                return {"op": "jump", "target": successors[0]}
            return {"op": "branch", "condition": self.operand(a.GetCondition(value)), "on_true": successors[0], "on_false": successors[1]}
        if opcode == 3:
            successors = a.GetNumSuccessors(value)
            if not successors or a.GetNumOperands(value) != successors + 1:
                self.reject("unsupported LLVM switch operand layout")
            condition = a.GetOperand(value, 0)
            condition_type = a.TypeOf(condition)
            if a.GetTypeKind(condition_type) != 8:
                self.reject("switch condition must have scalar integer type")
            imported_condition = self.operand(condition)
            cases = []
            # LLVM 22 stores case integers outside the ordinary operands.
            # Its dedicated getter and successor API share one-based indices.
            for index in range(1, successors):
                case = a.GetSwitchCaseValue(value, index)
                if not case or not a.IsAConstantInt(case) or a.TypeOf(case) != condition_type:
                    self.reject("switch case must be a constant integer of the condition type")
                cases.append({"value": self.operand(case),
                              "target": self.block_ids[a.GetSuccessor(value, index)]})
            return {"op": "switch", "condition": imported_condition,
                    "default": self.block_ids[a.GetSuccessor(value, 0)], "cases": cases}
        if opcode == 4:
            count = a.GetNumSuccessors(value)
            if a.GetNumOperands(value) != count + 1:
                self.reject("indirectbr requires exact pinned address/destination operand layout")
            address = a.GetOperand(value, 0)
            if a.GetTypeKind(a.TypeOf(address)) != 12 or a.GetPointerAddressSpace(a.TypeOf(address)) != 0:
                self.reject("indirectbr requires its original integral AS0 pointer")
            destinations = [self.block_ids[a.GetSuccessor(value, index)] for index in range(count)]
            self.refinements.add("LLVM indirectbr retains the original AS0 address and complete ordered destination list including repeats; target choice occurs at runtime before that edge's PHI copies; out-of-list/cross-function/undef/poison addresses are source UB, never an ordinary native call or implementation-IR interpreter")
            return {"op": "indirect_branch", "address": self.operand(address), "destinations": destinations}
        if opcode == 7:
            return {"op": "unreachable"}
        self.reject(f"unsupported terminator opcode {opcode}")

    def assume_signature(self, signature):
        if (self.types[signature["result"]] != {"kind": "void"}
                or len(signature["params"]) != 1
                or self.types[signature["params"][0]] != {"kind": "int", "bits": 1}
                or signature["result_attributes"]
                or any(signature["param_attributes"])):
            self.reject("llvm.assume requires exact void(i1) signature without ABI extension attributes")

    def source_abi_witness(self, value):
        witness = {}
        for attribute in self.attribute_records(value, 0xffffffff):
            if self.a.IsStringAttribute(attribute):
                key = self.a.string(self.a.GetStringAttributeKind, attribute, U)
                if key in {"target-cpu", "target-features"}:
                    witness[key.replace("-", "_")] = self.a.string(self.a.GetStringAttributeValue, attribute, U)
        return witness or None

    def function(self, value):
        a = self.a
        self.symbol = a.name(value)
        count = S()
        entries = a.GlobalCopyAllMetadata(value, C.byref(count))
        try:
            if any(a.ValueMetadataEntriesGetKind(entries, index) == self.callees_metadata_kind
                   for index in range(count.value)):
                self.reject("callees metadata requires an original indirect call or invoke owner")
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)
        if not self.symbol:
            self.reject("unnamed function")
        linkage, visibility, alignment, comdat = self.global_contract(value)
        intrinsic = None
        if a.GetIntrinsicID(value) or self.symbol.startswith("llvm."):
            if not self.supported_intrinsic(self.symbol) or not a.GetIntrinsicID(value):
                self.reject(f"intrinsic {self.symbol} requires explicit lowering")
            intrinsic = self.symbol
            self.refinements.add(
                "LLVM22.1.6 UpgradeIntrinsicFunction canonicalizes valid intrinsic declaration attributes before the C API boundary; raw intrinsic declaration attributes may be replaced by LLVM builtin attributes; contracts bind parser-normalized IR and original input_sha256 retains raw bytes; canonicalization source llvmorg-22.1.6 llvm/lib/IR/AutoUpgrade.cpp (https://github.com/llvm/llvm-project/blob/llvmorg-22.1.6/llvm/lib/IR/AutoUpgrade.cpp#L1848); surviving protection attributes still require separate realization")
            if self.aarch64_protection(value):
                self.reject("protected intrinsic declaration requires separate attribute realization")
            if self.vector_reduce_add_name(intrinsic) is not None:
                self.vector_reduce_add_identity(value, intrinsic)
            if intrinsic in self.CONSTRAINED_MUL_INTRINSICS:
                self.constrained_mul_identity(value, intrinsic)
            if intrinsic in self.INTEGER_BYTE_SWAP_INTRINSICS:
                self.integer_byte_swap_identity(value, intrinsic)
            if intrinsic in self.INTEGER_POPULATION_COUNT_INTRINSICS:
                self.integer_population_count_identity(value, intrinsic)
            if intrinsic in self.INTEGER_UNARY_INTRINSICS:
                self.integer_unary_identity(value, intrinsic)
            if intrinsic in self.INTEGER_FUNNEL_INTRINSICS:
                self.integer_funnel_identity(value, intrinsic)
            if intrinsic in self.FLOAT_INTEGRAL_INTRINSICS:
                self.float_integral_identity(value, intrinsic)
            if intrinsic in self.THREE_WAY_INTRINSICS:
                self.three_way_identity(value, intrinsic)
            if intrinsic in self.INTEGER_SATURATING_SUB_INTRINSICS:
                self.integer_saturating_sub_identity(value, intrinsic)
            if intrinsic in self.MINMAX_INTRINSICS:
                self.minmax_identity(value, intrinsic)
            if intrinsic in self.FLOAT_ABS_INTRINSICS:
                self.float_abs_identity(value, intrinsic)
            if intrinsic == self.POINTER_MASK_INTRINSIC:
                self.pointer_mask_identity(value, intrinsic)
        if a.GetGC(value) or a.HasPrefixData(value) or a.HasPrologueData(value):
            self.reject("unsupported function GC or prefix/prologue data")
        self.exception_handling = None
        if a.HasPersonalityFn(value):
            if intrinsic or not a.GetFirstBasicBlock(value):
                self.reject("exception personality requires an ordinary function definition")
            self.exception_handling = {"model": "itanium_dwarf_v1",
                                       "personality": self.exception_pointer(a.GetPersonalityFn(value), personality=True)}
            self.refinements.add(f"{self.symbol}: retained original Itanium/DWARF personality identity without callback substitution; native instruction-precise CFI/LSDA, unwind services and complete included provider closure require independent realization")
        signature = self.signature(a.GlobalGetValueType(value), value, intrinsic=intrinsic)
        self.current_strict_fp = self.has_strict_fp(value)
        self.current_variadic = signature["variadic"]
        self.current_abi = signature["abi"]
        function_effects = self.control_effects(value)
        if function_effects.get("returns_twice") and (
                signature["abi"] != "c" or signature["variadic"] or intrinsic or self.exception_handling is not None):
            self.reject("returns_twice declaration requires an ordinary nonvariadic C function without intrinsic/EH contracts")
        if intrinsic:
            if visibility != "default":
                self.reject("owned intrinsic requires default symbol visibility")
            self.intrinsic_signature(intrinsic, signature)
            if a.GetFirstBasicBlock(value):
                self.reject(f"{intrinsic} must remain an owned intrinsic declaration")
        params = (P * a.CountParams(value))()
        a.GetParams(value, params)
        blocks = list(a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, value))
        self.values, self.block_ids = {}, {block: i for i, block in enumerate(blocks)}
        self.instruction_positions = {}
        self.source_sites = {}
        self.call_target_constraints = []
        self.frame_allocas = []
        self.returns_twice_frame = False
        for param in params:
            self.values[param] = len(self.values)
        for block in blocks:
            for ordinal, inst in enumerate(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block)):
                self.instruction_positions[inst] = (self.block_ids[block], ordinal)
                if a.GetTypeKind(a.TypeOf(inst)) != 0:
                    self.instruction_result_type(inst)
                    self.values[inst] = len(self.values)
        self.next_id = len(self.values)
        imported = []
        debug_blocks = []
        for block in blocks:
            # Only validate new rotate witnesses since the previous FS access in this block.
            self.fs_rotate_prefix = (len(self.x86_rotates), 0)
            terminator = a.GetBasicBlockTerminator(block)
            instructions = []
            debug_instructions = []
            for inst in a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block):
                self.source_sites[inst] = {"function": self.symbol, "block": self.block_ids[block],
                                           "instruction": len(instructions), "instruction_count": 0,
                                           "source_instruction": self.instruction_positions[inst][1]}
                if inst != terminator:
                    start = len(instructions)
                    self.instruction(inst, instructions)
                    self.source_sites[inst]["instruction_count"] = len(instructions) - start
                opcode = a.GetInstructionOpcode(inst)
                callee = a.GetCalledValue(inst) if opcode in {5, 45} else None
                debug_instructions.append({"instruction": self.source_sites[inst]["instruction"],
                    "instruction_count": self.source_sites[inst]["instruction_count"], "opcode": opcode,
                    "intrinsic": a.name(callee) if callee and a.IsAFunction(callee) and a.GetIntrinsicID(callee) else None})
            debug_blocks.append({"block": self.block_ids[block], "instructions": debug_instructions})
            imported.append({"id": self.block_ids[block], "instructions": instructions, "terminator": self.terminator(terminator)})
        if self.byval_signatures and (value in self.byval_signatures
                                      or any(i in self.byval_signatures for i in self.instruction_positions)):
            if (self.exception_handling is not None or self.returns_twice_frame
                    or function_effects.get("returns_twice")
                    or any(row["function"] == self.symbol for row in self.stack_protection)):
                self.reject("byval functions and callers exclude EH, returns_twice and stack protection")
        # A direct declaration or a call site can expose the frame. Keep the
        # original element identity even when several layouts have equal size.
        if self.returns_twice_frame:
            for operation, element, count in self.frame_allocas:
                operation["source_layout"] = {"element": element, "count": count}
        for call, fields in self.record_callbacks.items():
            site = self.source_sites[call]
            if site["instruction"] != 3 or site["source_instruction"] != 3 or site["instruction_count"] != 1:
                self.reject("unexpected expansion before x86 record callback" if a.GetTarget(self.module).startswith(b"x86_64-")
                            else "unexpected expansion before Linux record callback")
            arch = a.GetTarget(self.module).split(b"-", 1)[0].decode()
            callbacks = self.x86_callbacks if arch == "x86_64" else self.linux_callbacks
            callbacks.append(dict(profile=arch + "_linux_record_callback_v1",
                site=dict(function=self.symbol, block=site["block"], source_instruction=3), instruction=3,
                **{key:self.values[v] for key, v in fields.items()}))
        self.record_callbacks.clear()
        self.debug_functions.append({"function": self.symbol, "blocks": debug_blocks})
        function = {"name": self.symbol, "linkage": linkage, "visibility": visibility, "alignment": alignment, "comdat": comdat, "signature": signature,
                "params": [{"id": self.values[param], "ty": signature["params"][index]}
                           for index, param in enumerate(params)],
                "entry": 0 if blocks else None, "blocks": imported, "managed_method": None, "intrinsic": intrinsic,
                "exception_handling": self.exception_handling,
                "call_target_constraints": self.call_target_constraints}
        if function_effects:
            function["control_effects"] = function_effects
        source_abi = self.source_abi_witness(value)
        if source_abi is not None:
            function["source_abi"] = source_abi
        self.aarch64_function_protection.append({"function": self.symbol,
            "attributes": self.aarch64_protection(value)})
        return function

    def module_metadata(self):
        if self.metadata_checked:
            return
        a = self.a
        riscv64 = (a.GetTarget(self.module) or b"").split(b"-")[0] == b"riscv64"
        relocation_flags = set()
        unwind_table_seen = False
        for node in a.sequence(a.GetFirstNamedMetadata, a.GetNextNamedMetadata, self.module):
            name = a.string(a.GetNamedMetadataName, node)
            if name == "llvm.named.register.tp":
                # A uniqued MDTuple containing one literal MDString. Require
                # identity with the operand, never a textual name search.
                if (not riscv64 or self.thread_register or self.tls_profile != self.TLS_PROFILE
                        or a.GetNamedMetadataNumOperands(self.module, name.encode()) != 1):
                    self.reject("unexpected tp named metadata")
                nodes, members = (P * 1)(), (P * 1)()
                a.GetNamedMetadataOperands(self.module, name.encode(), nodes)
                node = nodes[0]
                if not node or not a.IsAMDNode(node) or a.GetMDNodeNumOperands(node) != 1:
                    self.reject("tp metadata requires a singleton tuple")
                a.GetMDNodeOperands(node, members)
                if not members[0] or not a.IsAMDString(members[0]) or a.string(a.GetMDString, members[0], U) != "tp":
                    self.reject("invalid tp register name")
                item = (P * 1)(a.ValueAsMetadata(members[0]))
                if a.MDNodeInContext2(self.context, item, 1) != a.ValueAsMetadata(node):
                    self.reject("tp metadata must be an ordinary uniqued tuple")
                self.thread_register = node
                continue
            if name == "llvm.errno.tbaa":
                # LLVMVerifyModule validates the TBAA nodes. They only constrain
                # alias analysis (LangRef: llvm.errno.tbaa); emission performs no
                # such optimization and retains actual calls and memory effects.
                self.refinements.add("erased llvm.errno.tbaa alias-analysis assumptions; calls and memory effects retained")
                continue
            if name in {"llvm.ident", "llvm.dbg.cu"}:
                if name == "llvm.ident":
                    entries = (P * a.GetNamedMetadataNumOperands(self.module, name.encode()))()
                    a.GetNamedMetadataOperands(self.module, name.encode(), entries)
                    for entry in entries:
                        parts = (P * a.GetMDNodeNumOperands(entry))()
                        a.GetMDNodeOperands(entry, parts)
                        self.producer_ident.extend(a.string(a.GetMDString, part, U) for part in parts if part and a.IsAMDString(part))
                self.refinements.add(f"erased descriptive named metadata {name}")
                continue
            if name != "llvm.module.flags":
                self.reject(f"unsupported named metadata {name}")
            entries = (P * a.GetNamedMetadataNumOperands(self.module, name.encode()))()
            a.GetNamedMetadataOperands(self.module, name.encode(), entries)
            for entry in entries:
                if a.GetMDNodeNumOperands(entry) != 3:
                    self.reject("unsupported module flag structure")
                parts = (P * 3)()
                a.GetMDNodeOperands(entry, parts)
                if not a.IsAMDString(parts[1]):
                    self.reject("module flag has no string key")
                key = a.string(a.GetMDString, parts[1], U)
                # Other flags may change code generation, linking, EH or security.
                if key == "debug-info-assignment-tracking":
                    if (not a.IsAConstantInt(parts[0]) or not a.IsAConstantInt(parts[2])
                            or a.GetIntTypeWidth(a.TypeOf(parts[0])) != 32
                            or a.GetIntTypeWidth(a.TypeOf(parts[2])) != 1
                            or self.bounded_integer(parts[0]) != 7
                            or self.debug_assignment_tracking is not None):
                        self.reject("debug-info-assignment-tracking requires a unique i32 Max/i1 boolean module flag")
                    self.debug_assignment_tracking = bool(a.ConstIntGetZExtValue(parts[2]))
                elif key in {"wchar_size", "Debug Info Version", "Dwarf Version"}:
                    self.refinements.add(f"erased descriptive module flag {key}")
                elif key in {"cf-protection-branch", "cf-protection-return"}:
                    field = key.replace("-", "_")
                    if (a.GetTarget(self.module) != b"x86_64-unknown-linux-gnu"
                            or field in self.x86_module_protection
                            or any(not a.IsAConstantInt(parts[i]) or a.GetIntTypeWidth(a.TypeOf(parts[i])) != 32
                                   for i in (0, 2))
                            or self.bounded_integer(parts[0]) != 8 or self.bounded_integer(parts[2]) != 1):
                        self.reject(f"unsupported or duplicate x86 CET flag {key}, expected i32 Min 1")
                    self.x86_module_protection[field] = 1
                elif key in {"branch-target-enforcement", "guarded-control-stack", "sign-return-address"}:
                    field = key.replace("-", "_")
                    if ((a.GetTarget(self.module) or b"").split(b"-")[0] != b"aarch64"
                            or not a.IsAConstantInt(parts[0]) or not a.IsAConstantInt(parts[2])
                            or a.GetIntTypeWidth(a.TypeOf(parts[0])) != 32
                            or a.GetIntTypeWidth(a.TypeOf(parts[2])) != 32):
                        self.reject(f"{key} requires AArch64 i32 Min module flag")
                    behavior, flag = self.bounded_integer(parts[0]), self.bounded_integer(parts[2])
                    if behavior != 8 or flag not in {0, 1, 2} or field in self.aarch64_module_protection:
                        self.reject(f"unsupported or duplicate AArch64 module flag {key}: behavior={behavior}, value={flag}")
                    # LLVM22 upgrades legacy enabled1 to marker2 and may add
                    # missing definition attrs. Preserve the parsed value; both
                    # nonzero forms have the same ELF feature-AND meaning.
                    self.aarch64_module_protection[field] = flag
                elif key in {"PIC Level", "PIE Level"}:
                    expected_behavior = 8 if key == "PIC Level" else 7
                    if (not a.IsAConstantInt(parts[0]) or not a.IsAConstantInt(parts[2])
                            or a.GetIntTypeWidth(a.TypeOf(parts[0])) != 32
                            or a.GetIntTypeWidth(a.TypeOf(parts[2])) != 32):
                        self.reject(f"unsupported module flag {key} types; expected i32 behavior and level")
                    behavior = self.bounded_integer(parts[0])
                    level = self.bounded_integer(parts[2])
                    if behavior != expected_behavior or level not in {0, 1, 2} or key in relocation_flags:
                        self.reject(f"unsupported module flag {key}={level}, behavior={behavior}")
                    relocation_flags.add(key)
                    # LLVM IR linking merges PIC (Min) and PIE (Max) separately;
                    # equal levels are a Clang producer choice, not an IR rule.
                    level_name = ({0: "NotPIC", 1: "SmallPIC", 2: "BigPIC"} if key == "PIC Level"
                                  else {0: "Default", 1: "Small", 2: "Large"})[level]
                    merge_name = "Min" if key == "PIC Level" else "Max"
                    self.refinements.add(f"re-lowered parsed LLVM {key}={level} ({level_name}), behavior={behavior} ({merge_name}) under the required static, non-preemptive native linkage profile; symbol operands, calls and initializer relocations retained; dynamic ELF linking/PIE publication and mixed precompiled PIC interoperability are unsupported")
                    self.refinements.add("PIC/PIE metadata validated after pinned LLVM parsing and legacy upgrades; input_sha256 binds the original bytes")
                elif key == "uwtable":
                    if (not a.IsAConstantInt(parts[0]) or not a.IsAConstantInt(parts[2])
                            or a.GetIntTypeWidth(a.TypeOf(parts[0])) != 32
                            or a.GetIntTypeWidth(a.TypeOf(parts[2])) != 32):
                        self.reject("unsupported module flag uwtable types; expected i32 behavior and level")
                    behavior = self.bounded_integer(parts[0])
                    level = self.bounded_integer(parts[2])
                    if behavior != 7 or level not in {0, 1, 2} or unwind_table_seen:
                        self.reject(f"unsupported module flag uwtable={level}, behavior={behavior}")
                    unwind_table_seen = True
                    # The module flag requests the default for synthesized
                    # functions. None is not a ban on additional unwind tables.
                    # Own emitters realize the strongest supported requirement
                    # with instruction-precise CFI in every native definition.
                    level_name = {0: "None", 1: "Sync", 2: "Async"}[level]
                    self.refinements.add(f"realized parsed LLVM module uwtable={level} ({level_name}), behavior=7 (Max) with required own-emitter instruction-precise DWARF unwind tables in every native definition; exception personalities, EH landing pads and runtime unwind services require separate supported paths")
                elif key == "target-abi" and a.IsAMDString(parts[2]):
                    abi = a.string(a.GetMDString, parts[2], U)
                    if not riscv64 or abi not in {"lp64", "lp64d"} or self.target_abi not in {None, abi}:
                        self.reject(f"unsupported target ABI {abi}")
                    self.frame_abi_flag = (a.IsAConstantInt(parts[0]) and a.GetIntTypeWidth(a.TypeOf(parts[0])) == 32
                                           and self.bounded_integer(parts[0]) == 1)
                    self.target_abi = abi
                    self.refinements.add(f"verified RISC-V {abi} target ABI")
                    self.refinements.add("exact RISC-V scalar ABI identity retained independently of target tuning; floating-point values retain original formats and require independently verified target ABI classification")
                    if abi == "lp64d":
                        self.refinements.add("lp64d requires the own RV64GC D/F/Zicsr-enabled, E-disabled execution profile and matching native ELF ABI identity; absent target tuning is qualified by that profile, not inferred from the producer CPU")
                elif key == "riscv-isa" and riscv64:
                    self.refinements.add("frontend RISC-V ISA tuning erased; own RV64GC emitter consumes scalar operations only")
                elif key == "Code Model" and a.IsAConstantInt(parts[2]):
                    if a.GetIntTypeWidth(a.TypeOf(parts[2])) != 32:
                        self.reject(f"unsupported module flag {key} integer width; expected i32")
                    number = self.bounded_integer(parts[2])
                    if not riscv64 or number != 3:
                        self.reject(f"unsupported module flag {key}={number}")
                    self.refinements.add("re-lowered RISC-V Code Model=3 (Medium) under the required static, non-preemptive scalar native linkage profile; own emission and linking must resolve address materialization and relocation spans; mixed precompiled code models are unsupported")
                elif key in {"frame-pointer", "RtLibUseGOT", "SmallDataLimit"} and a.IsAConstantInt(parts[2]):
                    if a.GetIntTypeWidth(a.TypeOf(parts[2])) != 32:
                        self.reject(f"unsupported module flag {key} integer width; expected i32")
                    number = self.bounded_integer(parts[2])
                    if (key == "frame-pointer" and number not in {0, 1, 2, 4}) or (key == "RtLibUseGOT" and number not in {0, 1}):
                        self.reject(f"unsupported module flag {key}={number}")
                    if key == "frame-pointer":
                        self.frame_pointer_all = (number == 2 and a.IsAConstantInt(parts[0])
                                                  and a.GetIntTypeWidth(a.TypeOf(parts[0])) == 32
                                                  and self.bounded_integer(parts[0]) == 7)
                    self.refinements.add(f"erased scalar codegen module flag {key}={number}; own emitters use frame pointers and introduce no LLVM runtime libcalls")
                else:
                    self.reject(f"unsupported module flag {key}")
        if self.x86_module_protection and len(self.x86_module_protection) != 2:
            self.reject("x86 CET requires paired cf-protection-branch and cf-protection-return")
        self.metadata_checked = True

    def check_target_profile(self):
        a = self.a
        triple = (a.GetTarget(self.module) or b"").decode()
        layout = (a.GetDataLayoutStr(self.module) or b"").decode()
        parts = triple.split("-")
        elf_profile = len(parts) in {3, 4} and bool(parts[1]) and (
            (parts[2] == "linux" and len(parts) == 4 and parts[3] in {"gnu", "musl"})
            or (parts[2] == "none" and (len(parts) == 3 or parts[3] in {"elf", "eabi"}))
        )
        bare_riscv = triple == "riscv64" and self.target_abi in {"lp64", "lp64d"}
        if parts[0] not in {"x86_64", "aarch64", "riscv64"} or not (elf_profile or bare_riscv) or not layout:
            self.reject("explicit supported target triple and DataLayout are required")
        if self.tls_profile is not None and not (
                len(parts) == 4 and bool(parts[1]) and parts[2] == "linux"
                and parts[3] in {"gnu", "musl"}):
            self.reject("native TLS profile requires a qualified Linux GNU/musl target triple")
        if self.wide_volatile_profile is not None:
            for token in layout.split("-"):
                if token.startswith(("p:", "p0:")):
                    fields = token.split(":")
                    if fields[1] != "64" or (len(fields) >= 5 and fields[4] != "64"):
                        self.reject("ordinary-RAM wide volatile profile requires 64-bit AS0 pointers and indices")
                if token.startswith("ni:") and "0" in token.split(":")[1:]:
                    self.reject("ordinary-RAM wide volatile profile requires integral AS0 pointers")
                if token[:1] in {"A", "G", "P"} and token[1:] != "0":
                    self.reject("ordinary-RAM wide volatile profile requires default address spaces")
        return triple, layout

    def run(self, input_digest, frontend, frontend_version):
        a = self.a
        self.module_metadata()
        triple, layout = self.check_target_profile()
        self.layout = a.CreateTargetData(layout.encode())
        try:
            if a.PointerSize(self.layout) != 8 or a.ByteOrder(self.layout) != 1:
                self.reject("only 64-bit little-endian target layouts are supported")
            # Non-integral pointers, alternate program/alloca/global spaces and
            # non-64-bit GEP indices cannot be represented by this schema.
            for field in layout.split("-"):
                if field.startswith(("ni:", "A", "P", "G")):
                    self.reject(f"unsupported DataLayout component {field}")
                if field.startswith(("p:", "p0:")) and len(field.split(":")) > 4 and field.split(":")[-1] != "64":
                    self.reject("non-64-bit pointer index width is unsupported")
            length = S()
            assembly = a.GetModuleInlineAsm(self.module, C.byref(length))
            if a.GetFirstGlobalIFunc(self.module):
                self.reject("IFUNCs require explicit resolver lowering")
            module_symbols = None
            if length.value:
                if length.value > 1024 * 1024:
                    self.reject("ELF module assembly exceeds the bounded symbol profile")
                raw = C.string_at(assembly, length.value)
                try:
                    module_symbols = parse_elf_module_symbols(raw.decode("ascii"))
                except UnicodeDecodeError:
                    self.reject("ELF module symbol assembly must be ASCII")
            source_functions = list(a.sequence(a.GetFirstFunction, a.GetNextFunction, self.module))
            source_globals = list(a.sequence(a.GetFirstGlobal, a.GetNextGlobal, self.module))
            source_aliases = list(a.sequence(a.GetFirstGlobalAlias, a.GetNextGlobalAlias, self.module))
            self.symbol_values = {a.name(value): value for value in [*source_functions, *source_globals, *source_aliases]}
            if module_symbols and module_symbols["profile"] == "versioned_aliases_v1":
                if ((self.target_abi == "lp64d" and not self.frame_abi_flag)
                        or any("@" in name or chr(1) in name for name in self.symbol_values)
                        or module_symbols["statements"][-1]["operation"]["alias"] in self.symbol_values):
                    self.reject("ELF versioned aliases require a distinct export and exact target ABI")
            if module_symbols and any(row["operation"]["kind"] == "assign"
                    and row["operation"]["alias"] in self.symbol_values for row in module_symbols["statements"]):
                self.reject("ELF module assignment LHS collides with an original LLVM symbol")
            self.classify_metadata_personalities(source_functions)
            globals_ = []
            if len(source_globals) != len(self.global_sections):
                self.reject("global section inventory differs from verified bitcode")
            for value, section in zip(source_globals, self.global_sections):
                self.symbol = a.name(value)
                if not self.symbol or self.symbol.startswith("llvm."):
                    self.reject("unnamed/special global (constructors, retention, annotations) is unsupported")
                linkage, visibility, alignment, comdat = self.global_contract(value)
                if a.IsExternallyInitialized(value):
                    self.reject("externally initialized globals are unsupported")
                mode = a.GetThreadLocalMode(value)
                thread_local = bool(a.IsThreadLocal(value))
                if (mode not in {0, *self.TLS_MODELS} or thread_local != bool(mode)):
                    self.reject(f"unsupported or inconsistent TLS mode {mode}")
                tls_model = self.TLS_MODELS.get(mode)
                if thread_local and self.tls_profile is None:
                    self.reject("TLS globals require explicit --tls-profile linux-elf-static-nonpreemptive-v1")
                if thread_local and linkage == "extern_weak":
                    self.reject("extern_weak TLS requires a separately qualified weak TLS realization")
                llvm_type = a.GlobalGetValueType(value)
                ty = self.ty(llvm_type)
                initializer = a.GetInitializer(value)
                opaque = self.types[ty]["kind"] == "opaque_struct"
                if not opaque and not a.TypeIsSized(llvm_type):
                    self.reject("unsized global aggregates require separate lowering; only direct opaque external structure declarations are supported")
                if opaque and a.GetPointerAddressSpace(a.TypeOf(value)) != 0:
                    self.reject("opaque external declarations require the existing default AS0 global profile")
                if opaque and (initializer or linkage != "external" or thread_local or comdat is not None):
                    self.reject("opaque structure is supported only as a non-TLS external global declaration without a COMDAT or initializer")
                init = None
                if initializer:
                    data = bytearray(a.ABISizeOfType(self.layout, llvm_type))
                    relocations = []
                    self.initializer(initializer, llvm_type, data, relocations)
                    init = {"bytes": list(data), "relocations": relocations}
                global_ = {"name": self.symbol, "ty": ty, "linkage": linkage, "visibility": visibility,
                                 "comdat": comdat,
                                 "alignment": alignment if opaque else (alignment or a.ABIAlignmentOfType(self.layout, llvm_type)),
                                  "constant": bool(a.IsGlobalConstant(value)), "thread_local": thread_local, "initializer": init}
                if (a.GetSection(value) or b"") != (section or "").encode("ascii"):
                    self.reject("LLVM C API and verified bitcode global sections disagree")
                if section is not None:
                    if (section != ".data.rel.ro" or initializer or linkage != "external" or opaque
                            or thread_local or comdat is not None
                            or not re.fullmatch(r"(?:x86_64|aarch64|riscv64)-[^-]+-linux-(?:gnu|musl)", triple)):
                        self.reject("unsupported explicit section on global")
                    global_["declaration_section"] = section
                    self.refinements.add(f"{self.symbol}: external declaration requires provider section {section}; the reference allocates no storage and final placement remains unverified")
                if tls_model is not None:
                    global_["tls_model"] = tls_model
                    self.refinements.add(f"{self.symbol}: retained TLS storage and original access model {tls_model} (LLVM mode {mode}); original type, template initializer, alignment, linkage, visibility and COMDAT retained; own local-exec realization requires complete executable-local nonpreemptive bindings and genuine TLS image/thread-pointer lifecycle providers; no relaxation, interposition or provider closure inferred")
                globals_.append(global_)
            self.capture_noalias_source_roots(source_functions)
            functions = [self.function(value) for value in source_functions]
            self.check_byval_uses()
            self.check_fast_thread_readers()
            register_decls = [f["intrinsic"] for f in functions if f["intrinsic"] in self.THREAD_POINTERS]
            if (len(register_decls) != int(self.thread_pointer_site is not None)
                    or bool(self.thread_register) != ("llvm.read_register.i64" in register_decls)):
                self.reject("thread-pointer declaration, read and register metadata must agree")
            if any(f["intrinsic"] == "llvm.frameaddress.p0" for f in functions):
                if self.frame_address_site is None or len(functions) != 3 or globals_ or source_aliases:
                    self.reject("frameaddress requires a single complete protected sibling forwarder")
            self.noalias_graph_source = self.build_noalias_graph_source()
            definitions = {value for value in source_functions if a.GetFirstBasicBlock(value)}
            definitions.update(value for value in source_globals if a.GetInitializer(value))
            aliases = [self.alias(value, definitions) for value in source_aliases]
            tls_aliases = [a.name(v) for v in source_aliases if self.alias_contracts[v]["thread_local_mode"]]
            if tls_aliases:
                if (functions or len(tls_aliases) != len(aliases) or not globals_
                        or any(g["linkage"] != "external" or g["visibility"] != "default"
                               or not g["thread_local"] or g["tls_model"] != "initial_exec"
                               or g["constant"] or g["comdat"] or not g["initializer"]
                               or g["initializer"]["relocations"] or any(g["initializer"]["bytes"])
                               or self.types[g["ty"]]["kind"] != "int"
                               or self.types[g["ty"]]["bits"] not in (8, 16, 32, 64)
                               for g in globals_)):
                    self.reject("initial-exec aliases require a data-only unit of strong zero-filled TLS integers")
                self.refinements.add("Hidden initial-exec aliases retain distinct symbol names for their direct TLS definitions. No additional TLS storage, dynamic binding or thread lifecycle provider inferred.")
            if frontend_version == "producer version not declared" and self.producer_ident:
                frontend_version = "self-reported !llvm.ident: " + "; ".join(self.producer_ident)
            self.refinements.add("LLVM poison/undef may be refined deterministically; dropped assumptions are never used for optimization")
            projection = (self.strict_fp_sites and len(functions) == 1 and not globals_ and not aliases
                          and not self.comdats and not self.stack_protection and not module_symbols
                          and not self.x86_module_protection and not self.aarch64_module_protection
                          and self.strict_x87_projection(source_functions[0], functions[0]))
            if projection:
                self.refinements = {
                    note.replace("no FP/vector/stack-protector operation",
                                 "x87 component transport only, no FP arithmetic or vector operation")
                    if note.startswith("erased scalar codegen preference ") else note
                    for note in self.refinements if ": strictfp-integer-v1 " not in note
                }
                self.refinements.add(f"{functions[0]['name']}: strictfp-x87-byval-projection-v1 function attribute index 4294967295: load one aligned extended-precision component from a SysV byval pair and return via FLD and FWAIT with unchanged controls. Requires valid x87 encodings, an empty x87 stack and no pending unmasked exceptions. No arithmetic or general strict FP support.")
            elif self.strict_fp_sites or self.fp_register_barrier_seen:
                self.audit_strict_fp_integer_operations(functions)
            if self.constrained_mul_seen:
                if self.linux_syscall_profile is not None:
                    self.reject("scalar dynamic multiply does not admit the separate Linux syscall profile")
                self.refinements = {note for note in self.refinements if ": strictfp-integer-v1 " not in note}
                for symbol, site, index in self.strict_fp_sites:
                    self.refinements.add(f"{symbol}: strictfp-scalar-dynamic-mul-v1 {site} attribute index {index}: audited scalar32/64 transport, bit/sign operations and ordered dynamic-rounding multiplication; ambient controls retained, exception-ignore not strict flags/traps; required original calls/providers remain separate obligations")
            target = {"triple": triple, "data_layout": layout, "pointer_bits": 64, "little_endian": True}
            if tls_aliases:
                # This bounded storage unit has no executable operations.
                # Record its realization without inventing a strictfp attribute.
                target["strict_fp_profile"] = "integer_only_v1"
            elif projection:
                target["strict_fp_profile"] = "x87_byval_projection_v1"
            elif self.fp_register_barrier_seen:
                target["strict_fp_profile"] = "scalar_dynamic_mul_register_barrier_v1"
            elif self.strict_fp_sites:
                target["strict_fp_profile"] = ("scalar_dynamic_mul_v1" if self.constrained_mul_seen else "integer_linux_syscall_v1" if self.linux_syscall_profile else "integer_only_v1")
            if self.byval_signatures and not projection and target.get("strict_fp_profile") not in (None, "integer_only_v1"):
                self.reject("byval allows only the audited integer-only strict FP profile")
            inline_reads = any(ins["operation"]["op"] == "linux_thread_read"
                               for fn in functions for b in fn["blocks"] for ins in b["instructions"])
            if inline_reads and (target.get("strict_fp_profile") != "integer_only_v1"
                                 or self.thread_pointer_site is not None or self.x86_fs_reads or self.x86_fs_stores
                                 or self.aarch64_module_protection or self.x86_module_protection
                                 or any("tls_model" in g for g in globals_)):
                self.reject("unsupported Linux thread read profile combination")
            if self.thread_pointer_site is not None:
                if target.get("strict_fp_profile") not in (None, "integer_only_v1"):
                    self.reject("unsupported thread-pointer strict FP profile")
                # Dropping SSP on a thread-pointer owner (or a separate
                # function) must not bypass callback verification.
                indirect = [(fn["name"], block["id"], i)
                            for fn in functions for block in fn["blocks"]
                            for i, op in enumerate([row["operation"] for row in block["instructions"]]
                                                  + [block["terminator"]])
                            if op["op"] in ("call", "invoke") and op["callee"]["kind"] != "symbol"]
                if indirect != [(w["site"]["function"], w["site"]["block"], w["instruction"])
                                for w in self.linux_callbacks]:
                    self.reject("thread-pointer module requires exact protected record callback")
            if self.linux_syscall_profile is not None:
                target["linux_syscall_profile"] = "linux_user_raw_v1"
            if self.target_abi is not None:
                target["abi"] = self.target_abi
            if self.tls_profile is not None:
                target["tls_profile"] = "linux_elf_static_nonpreemptive_v1"
                self.refinements.add("explicit linux-elf-static-nonpreemptive-v1 TLS realization profile retained independently of original source access models; native linking and execution must establish complete static nonpreemptive TLS bindings, genuine TLS templates and each thread's initialized thread pointer; no automatic provider or lifecycle admission")
            if self.atomic_profile is not None:
                target["atomic_profile"] = "coherent_ram_v1"
                self.refinements.add("explicit coherent-ram-v1 atomic realization profile retained independently of source orderings, synchronization scopes and volatility; ordinary coherent RAM only, no MMIO; masked subword realization requires the complete containing word mapped as coherent RAM; RV LR/SC realization requires the platform's eventuality-region property, and a constrained loop alone does not establish liveness or starvation freedom; native realization, threading providers and dependency closure are not inferred")
            if self.wide_volatile_profile is not None:
                target["wide_volatile_profile"] = "ordinary_ram_split_v1"
                self.refinements.add("explicit ordinary-ram-split-v1 wide volatile realization contract retained independently of each original operation's type, volatility, width and alignment; ordinary RAM only, no MMIO, no indivisibility or atomicity promise; target-sized ordered parts may realize one source access; no native execution, provider closure or platform qualification inferred")
            if self.atomic_sync_scope_ids:
                self.refinements.add("atomic synchronization scopes retain exact parsed LLVM context-local IDs and arbitrary name bytes from verified LLVM bitcode serialization; original input_sha256 binds reader scope-ID normalization; IDs are not global linkage or capability identities")
                if self.atomic_profile is None:
                    self.refinements.add("original atomic operations preserved as source IR without an inferred atomic profile; own native backend requires an explicit coherent-ram-v1 realization contract")
            if self.x86_atomic_locations:
                if (target.get("strict_fp_profile") != "integer_only_v1" or self.atomic_sync_scope_ids
                        or self.thread_pointer_site is not None or self.x86_fs_reads or self.x86_fs_stores
                        or self.x86_rotates or self.x86_module_protection or self.aarch64_module_protection
                        or any("tls_model" in g for g in globals_)):
                    self.reject("unsupported x86 inline atomic profile combination")
                # InlineAsm has no LLVM syncscope field. The locked instruction
                # realizes system scope. Do not infer any LLVM atomic scope IDs.
                self.atomic_sync_scope_names = (b"singlethread", b"")
                self.atomic_sync_scope_ids.update((0, 1))
                self.refinements = {
                    row.replace("or inline assembly admitted", "or unrecognized assembly admitted")
                    if ": strictfp-integer-v1 " in row else row for row in self.refinements}
                self.refinements.add(
                    "x86-64 i32 memory xchg, lock xadd and lock cmpxchg require four naturally aligned readable and writable "
                    "bytes of ordinary coherent RAM at each access. Alignment is an execution precondition, "
                    "never inferred from elementtype. System seq_cst and volatility realize the locked operation "
                    "and memory clobber. No MMIO, thread provider or all-trace equivalence is established.")
            result = {"format": FORMAT, "name": a.string(a.GetModuleIdentifier, self.module),
                    "target": target,
                    "semantics": "llvm_defined_behavior_v1", "types": self.types, "globals": globals_, "functions": functions, "aliases": aliases,
                    "comdats": self.comdats,
                    "noalias_metadata": self.noalias_metadata,
                    "atomic_sync_scopes": [{"id": ident, "name": list(self.atomic_sync_scope_names[ident])}
                                           for ident in sorted(self.atomic_sync_scope_ids)],
                    "provenance": {"input_sha256": input_digest, "frontend": frontend, "frontend_version": frontend_version,
                                   "importer": "ocore_llvm_import.py", "importer_version": f"1; LLVM 22.1.6; library-sha256={a.digest}",
                                   "source_function_count": len(source_functions), "source_global_count": len(source_globals),
                                   "source_alias_count": len(source_aliases),
                                   "referenced_comdat_count": len(self.comdats),
                                   "noalias_metadata_source": [],
                                   "refinements": sorted(self.refinements)}}
            if tls_aliases:
                result["initial_exec_tls_aliases"] = tls_aliases
            if self.x86_fs_reads or self.x86_fs_stores:
                pointers = self.x86_fs_stores or any(r["profile"] == "x86_64_linux_fs_load_ptr_v1"
                                                    for r in self.x86_fs_reads)
                if bool(pointers) != (self.tls_profile is not None) or any("tls_model" in g for g in globals_):
                    self.reject("x86 FS pointers require the static Linux TLS profile without TLS globals")
                if target.get("strict_fp_profile") not in (None, "integer_only_v1"):
                    self.reject("unsupported x86 FS mixed FP profile")
                if self.x86_fs_reads:
                    result["provenance"]["x86_fs_reads"] = self.x86_fs_reads
                if self.x86_fs_stores:
                    result["provenance"]["x86_fs_stores"] = self.x86_fs_stores
            if self.linux_callbacks:
                if target.get("strict_fp_profile") != "integer_only_v1" or self.thread_pointer_site is None:
                    self.reject("unsupported Linux record callback profile")
                result["provenance"]["linux_record_callbacks"] = self.linux_callbacks
                result["provenance"]["refinements"].append(
                    "Linux record callback preserves the loaded AS0 function pointer and argument, then reloads "
                    "the next pointer after the call. Thread state and dynamic targets remain external obligations.")
            if self.x86_callbacks:
                if target.get("strict_fp_profile") != "integer_only_v1":
                    self.reject("unsupported x86 record callback strict profile")
                result["provenance"]["x86_record_callbacks"] = self.x86_callbacks
                self.refinements.add("x86 record callback preserves the original AS0 function pointer and argument, "
                                     "followed by the chain load. Dynamic targets and CET dispatch remain unresolved.")
            if self.x86_rotates:
                if len(self.x86_rotates) != len(self.rotate_locations) or target.get("strict_fp_profile") != "integer_only_v1":
                    self.reject("incomplete x86 pointer rotate inventory or mixed profile")
                result["provenance"]["x86_pointer_rotates"] = self.x86_rotates
                result["provenance"]["refinements"] = sorted({
                    row.replace("or inline assembly admitted", "or executable inline assembly admitted")
                    for row in self.refinements} | {
                    "x86_64_linux_rol17_ptr_v1: exact tied AS0 pointer register rotation by 17 bits. One stable permitted undef/poison refinement under llvm_defined_behavior_v1. No memory or floating operation. Declared clobbers permit loss of arithmetic flags, but no source operation reads them. Preserve DF and FP status. No arbitrary machine code or address-space conversion."})
            if module_symbols is not None:
                validate_elf_module_symbols(module_symbols, result)
                result["elf_module_symbols"] = module_symbols
                if module_symbols["profile"] == "versioned_aliases_v1":
                    result["provenance"]["refinements"].append(
                        "Two typed ELF symbol versions share one function entry. Dynamic binding, "
                        "version scripts and provider admission remain unresolved.")
                else:
                    result["provenance"]["refinements"].append(
                        "Exact parser-returned module assembly retained as a complete typed undefined-symbol program; source bytes are never forwarded to an assembler. Assignment-only RHS obligations do not invent function signatures, storage or cross-unit alias exports. Effective hidden visibility is derived separately from original declaration visibility. Owned lowering and object admission must reject generated LHS redirection and operational use of untyped RHS symbols; executable assembly, IFUNC resolvers and unsupported symbol programs remain unqualified.")
            if self.stack_protection:
                result["stack_protection"] = self.stack_protection
                guards = [row for row in self.stack_protection if "guard" in row]
                if guards:
                    self.fixed_stack_module(result, module_symbols, guards)
            if self.frame_reads and (len(self.x86_module_protection) != 2 or target.get("strict_fp_profile") != "integer_only_v1"):
                self.reject("x86 stack pointer forwarding requires CET and integer-only strict FP")
            if self.x86_module_protection:
                result["x86_branch_protection"] = self.x86_module_protection
            if (self.aarch64_module_protection
                    or any(row["attributes"] for row in self.aarch64_function_protection)
                    or any(row["attributes"] for row in self.aarch64_call_protection)):
                result["aarch64_branch_protection"] = {
                    "branch_target_enforcement": None, "guarded_control_stack": None,
                    "sign_return_address": None, **self.aarch64_module_protection,
                    "functions": self.aarch64_function_protection,
                    "calls": self.aarch64_call_protection}
                result["provenance"]["refinements"].append(
                    "AArch64 module Min flags retain exact parsed 0/1/2; LLVM22.1.6 copyModuleAttrToFunctions upgrades legacy enabled 1 to 2 and normalizes definition attributes; canonicalization source llvmorg-22.1.6 llvm/lib/IR/AutoUpgrade.cpp (https://github.com/llvm/llvm-project/blob/llvmorg-22.1.6/llvm/lib/IR/AutoUpgrade.cpp#L6328); original input_sha256 binds pre-upgrade bytes; parsed function/callsite protection attributes retained independently; own PAC-A, BTI and ordinary BL/RET GCS-compatible emission required; GNU feature-AND property is compatibility, not runtime enablement; original nonlocal/unwind/GCS providers remain unqualified")
            if (self.debug_assignment_tracking is not None or self.debug_attachments or self.debug_records):
                result["provenance"]["debug_metadata_source"] = {
                    "schema": "ocore.llvm-debug-source/v1",
                    "assignment_tracking": self.debug_assignment_tracking,
                    "source_debug_fidelity": False,
                    "functions": self.debug_functions,
                    "assignment_id_count": len(self.debug_assignment_ids),
                    "assignment_attachments": self.debug_attachments,
                    "records": self.debug_records}
                result["provenance"]["refinements"].append(
                    "Executable-only debug import: typed DIAssignID attachment identities and parser-normalized debug record kinds/anchors retained; record-to-assignment-ID edges, variable expressions/locations and emitted source debugger fidelity are not realized; records do not execute assignments or add dependency edges; original executable instructions and input_sha256 retained. LLVM22.1.6 upgrades legacy llvm.dbg.* intrinsics to records before this boundary; llvmorg-22.1.6 llvm/lib/IR/DebugInfo.cpp and llvm/docs/AssignmentTracking.md define debug-only semantics; bitcode record audit rejects unsupported dbg_declare_value before the LLVM22 C API kind blind spot.")
            if self.noalias_graph_source is not None:
                result["provenance"]["noalias_metadata_graph_source"] = self.noalias_graph_source
            return result
        finally:
            a.DisposeTargetData(self.layout)


    def strict_x87_projection(self, source, fn):
        """Require the original load of one component, even before GEP folding."""
        a = self.a
        sig = fn["signature"]
        if (self.strict_fp_sites != {(fn["name"], "function", 0xffffffff)}
                or a.GetDataLayoutStr(self.module) != b"e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
                or fn.get("source_abi") != {"target_cpu": "x86-64",
                                            "target_features": "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"}
                or sig["abi"] != "c" or sig["variadic"] or len(sig["params"]) != 1
                or self.types[sig["result"]] != {"kind": "float", "bits": 80}
                or len(sig.get("argument_storage", [])) != 1
                or len(fn["blocks"]) != 1 or fn.get("control_effects")
                or fn.get("exception_handling") or fn.get("managed_method")
                or fn.get("intrinsic") or fn.get("comdat")):
            return False
        byval = sig["argument_storage"][0]
        fields = [sig["result"]] * 2
        if (byval["param"] != 0 or byval["alignment"] != 16
                or self.types[byval["ty"]] != {"kind": "struct", "fields": fields, "packed": False}):
            return False
        attr = next(attr for attr in self.attribute_records(source, 1, False)
                    if a.IsTypeAttribute(attr) and self.attribute_names.get(a.GetEnumAttributeKind(attr)) == "byval")
        if not a.IsLiteralStruct(a.GetTypeAttributeValue(attr)):
            return False
        # Require an actual LLVM i8 GEP by the constant i64 16. A dynamic
        # expression or a differently typed index can fold to the same bytes.
        body = a.GetFirstBasicBlock(source)
        rows = list(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, body))
        for row in (source, *rows):
            count = S()
            getter = a.GlobalCopyAllMetadata if row == source else a.InstructionGetAllMetadataOtherThanDebugLoc
            entries = getter(row, C.byref(count))
            if entries:
                a.DisposeValueMetadataEntries(entries)
            if count.value:
                return False
        params = (P * 1)()
        a.GetParams(source, params)
        address = params[0]
        if len(rows) == 3:
            gep = rows.pop(0)
            if a.GetInstructionOpcode(gep) != 29 or a.GetNumOperands(gep) != 2 or not a.IsInBounds(gep):
                return False
            byte = a.GetGEPSourceElementType(gep)
            index = a.GetOperand(gep, 1)
            if (a.GetTypeKind(byte) != 8 or a.GetIntTypeWidth(byte) != 8
                    or a.GetOperand(gep, 0) != address or not a.IsAConstantInt(index)
                    or a.GetIntTypeWidth(a.TypeOf(index)) != 64 or self.bounded_integer(index) != 16):
                return False
            address = gep
        return ([a.GetInstructionOpcode(inst) for inst in rows] == [27, 1]
                and a.GetOperand(rows[0], 0) == address and a.GetAlignment(rows[0]) == 16
                and not a.GetVolatile(rows[0]) and not a.GetOrdering(rows[0])
                and a.GetOperand(rows[1], 0) == rows[0])

    def audit_strict_fp_integer_operations(self, functions):
        """Bound the strictfp realization independently of future IR expansion."""
        def value_type(ident):
            record = self.types[ident]
            if record["kind"] == "float" and (self.constrained_mul_seen or self.fp_register_barrier_seen) and record["bits"] in {32, 64}:
                return
            if record["kind"] in {"void", "int", "pointer", "metadata"}:
                return
            if record["kind"] == "struct":
                for field in record["fields"]:
                    value_type(field)
                return
            if record["kind"] == "array":
                value_type(record["element"])
                return
            self.reject("strictfp-integer-v1 excludes floating-point and unsupported first-class value/ABI types")

        def values(record):
            if isinstance(record, dict):
                if record.get("kind") == "value" and record["id"] in vectors:
                    self.reject("strictfp vector load requires exactly one ordinary same-block store")
                for key, child in record.items():
                    if key == "ty":
                        value_type(child)
                    elif key == "signature":
                        signature(child)
                    else:
                        values(child)
            elif isinstance(record, list):
                for child in record:
                    values(child)

        def signature(record):
            value_type(record["result"])
            for parameter in record["params"]:
                value_type(parameter)
            if record.get("return_storage") is not None:
                value_type(record["return_storage"]["ty"])
            for storage in record.get("argument_storage", ()):
                value_type(storage["ty"])

        def literal_store(value):
            if (self.constrained_mul_seen or self.fp_register_barrier_seen or self.linux_syscall_profile
                    or value["kind"] not in {"aggregate", "aggregate_zero"}):
                return False
            shape = self.types[value["ty"]]
            if shape["kind"] != "vector" or shape["len"] < 2:
                return False
            lane = self.types[shape["element"]]
            zero = value["kind"] == "aggregate_zero"
            if lane["kind"] == "pointer":
                return zero and lane["address_space"] == 0 and shape["len"] == 2
            return (lane["kind"] == "int" and lane["bits"] in (8, 16, 32, 64)
                    and shape["len"] * lane["bits"] in (32, 64, 128)
                    and (zero or (len(value["elements"]) == shape["len"]
                                  and all(v["kind"] == "int" and v["ty"] == shape["element"]
                                          for v in value["elements"]))))

        transport = literals = False
        for function in functions:
            self.symbol = function["name"]
            signature(function["signature"])
            # Pre-index all vector results, including references from cold
            # blocks that precede their definitions in the serialized module.
            vectors = {result["id"] for block in function["blocks"] for item in block["instructions"]
                       if (result := item.get("result")) and self.types[result["ty"]]["kind"] == "vector"}
            for block in function["blocks"]:
                pending = set()
                for item in block["instructions"]:
                    op, result = item["operation"], item.get("result")
                    if result and result["id"] in vectors:
                        shape = self.types[result["ty"]]
                        lane = self.types[shape["element"]]
                        if (self.constrained_mul_seen or self.fp_register_barrier_seen or self.linux_syscall_profile
                                or op["op"] != "load" or op["volatile"] or lane["kind"] != "int"
                                or lane["bits"] not in (8, 16, 32, 64)
                                or shape["len"] * lane["bits"] not in (64, 128)):
                            self.reject("strictfp requires ordinary 64/128-bit integer vector copy loads")
                        values(op)
                        pending.add(result["id"])
                        transport = True
                    elif (op["op"] == "store" and not op["volatile"] and op["value"]["kind"] == "value"
                          and op["value"]["id"] in pending):
                        values(op["pointer"])
                        pending.remove(op["value"]["id"])
                    elif (op["op"] == "store" and result is None and not op["volatile"]
                          and literal_store(op["value"])):
                        values(op["pointer"])
                        literals = True
                    else:
                        values(item)
                if pending:
                    self.reject("strictfp vector load requires exactly one ordinary same-block store")
                values(block["terminator"])
                operations = [item["operation"] for item in block["instructions"]]
                operations.append(block["terminator"])
                for operation in operations:
                    name = operation["op"]
                    if name == "linux_syscall" and self.linux_syscall_profile == "linux-user-raw-v1":
                        continue
                    if name == "fp_register_barrier" and self.fp_register_barrier_seen:
                        continue
                    if name in {"constrained_float_binary", "float_neg", "float_abs"} and (self.constrained_mul_seen or self.fp_register_barrier_seen):
                        if name == "constrained_float_binary" and (operation["kind"] != "mul" or operation["rounding"] != "dynamic" or operation["exceptions"] != "ignore"):
                            self.reject("unsupported constrained scalar operation")
                        if name in {"float_neg", "float_abs"} and any(operation["flags"].values()):
                            self.reject("strict scalar sign operation cannot use fast-math assumptions")
                        continue
                    if name not in self.STRICT_FP_INTEGER_OPERATIONS:
                        self.reject(f"strictfp-integer-v1 has no audited environment-preserving realization for {name}")
                    if name == "binary" and operation["kind"] not in {
                            "add", "sub", "mul", "u_div", "s_div", "u_rem", "s_rem",
                            "shl", "l_shr", "a_shr", "and", "or", "xor"}:
                        self.reject("strictfp-integer-v1 requires integer-only binary operations")
                    if name == "atomic_rmw" and operation["kind"] in {
                            "fadd", "fsub", "fmax", "fmin", "fmaximum", "fminimum"}:
                        self.reject("strictfp-integer-v1 excludes floating-point atomic operations")
                    if name == "cast" and operation["kind"] not in {
                            "trunc", "z_ext", "s_ext", "ptr_to_int", "int_to_ptr", "bitcast"}:
                        self.reject("strictfp-integer-v1 requires integer/pointer-only casts")
        if transport or literals:
            self.refinements = {
                note.replace("no FP/vector/stack-protector operation", "no FP/vector arithmetic or stack-protector operation")
                    .replace("vector execution", "vector arithmetic")
                for note in self.refinements}
        if literals:
            self.refinements.add("strictfp-integer-v1: ordinary vector literal stores retain defined 32/64/128-bit integer data or two zero AS0 pointers with exact alignment and order, without vector arithmetic or vector ABI")
        if transport:
            prefix = "vector SSA copies" if literals else "fixed integer vectors"
            self.refinements.add(f"strictfp-integer-v1: {prefix} only transport 64 or 128 raw bits from one ordinary load to one same-block store, preserving alignment and order without vector arithmetic or vector ABI")



def preflight_scoped_alias_metadata(a, context, module):
    """Reject unsafe scoped graph nulls before the pinned verifier visits them.

    LLVM 22's scoped-alias verifier uses null-unsafe casts in list, scope and
    domain operands. This is only a native-call safety boundary: nonnull shape
    and subclass errors still receive mandatory LLVM verification, followed by
    the importer's stricter graph contract. No metadata is rewritten or erased.
    """
    kinds = {a.GetMDKindIDInContext(context, name, len(name))
             for name in (b"alias.scope", b"noalias")}
    visited = set()
    symbol = ""

    def reject(detail):
        raise ImportFailure("pre-verifier scoped alias metadata safety: " + detail,
                            symbol=symbol)

    def operands(metadata):
        if not metadata:
            reject("null metadata graph node")
        # MDString, ValueAsMetadata and DistinctMDOperandPlaceholder are not
        # MDNodes. LLVMIsAMDNode also accepts ValueAsMetadata, so exclude them
        # before any assertion-based operand getter. Specialized MDNodes stay
        # eligible for verification; supported import still requires MDTuple.
        if a.GetMetadataKind(metadata) in {0, 1, 2, 3}:
            return None
        value = a.MetadataAsValue(context, metadata)
        if not value or a.ValueAsMetadata(value) != metadata:
            reject("metadata wrapper canonicalization loses parsed node identity")
        if not a.IsAMDNode(value):
            return None
        count = a.GetMDNodeNumOperands(value)
        items = (P * count)()
        a.GetMDNodeOperands(value, items)
        return [a.ValueAsMetadata(item) if item else None for item in items]

    def visit(metadata, role):
        key = (metadata, role)
        if key in visited:
            return
        visited.add(key)
        items = operands(metadata)
        if items is None:
            return
        if role == "list":
            for item in items:
                if not item:
                    reject("null scope list member")
                visit(item, "scope")
        elif role == "scope" and len(items) in {2, 3}:
            if not items[0]:
                reject("null scope identity")
            if not items[1]:
                reject("null scope domain")
            if len(items) == 3 and not items[2]:
                reject("null scope description")
            visit(items[1], "domain")
        elif role == "domain":
            # The child getter wraps each node through MetadataAsValue::get:
            # an original one-null domain is exposed as an empty MDTuple, so
            # its raw identity cannot be recovered through this C API. Both
            # that unsafe case and a real empty domain violate the 1/2 grammar.
            if not items:
                reject("empty domain or canonicalized null domain violates the required one-or-two-operand grammar")
            if len(items) in {1, 2}:
                if not items[0]:
                    reject("null domain identity")
                if len(items) == 2 and not items[1]:
                    reject("null domain description")

    def attachments(value, global_value=False):
        count = S()
        entries = (a.GlobalCopyAllMetadata if global_value else
                   a.InstructionGetAllMetadataOtherThanDebugLoc)(value, C.byref(count))
        try:
            for index in range(count.value):
                if a.ValueMetadataEntriesGetKind(entries, index) in kinds:
                    visit(a.ValueMetadataEntriesGetMetadata(entries, index), "list")
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)

    def raw_name(value):
        length = S()
        name = a.GetValueName2(value, C.byref(length))
        return C.string_at(name, length.value) if name else b""

    for global_ in a.sequence(a.GetFirstGlobal, a.GetNextGlobal, module):
        symbol = raw_name(global_).decode(errors="replace")
        attachments(global_, global_value=True)
    for function in a.sequence(a.GetFirstFunction, a.GetNextFunction, module):
        symbol = raw_name(function).decode(errors="replace")
        attachments(function, global_value=True)
        for block in a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, function):
            for instruction in a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block):
                attachments(instruction)
                # All three are CallBase; never use CallInst-only tail getters.
                if a.GetInstructionOpcode(instruction) not in {5, 45, 67}:
                    continue
                callee = a.GetCalledValue(instruction)
                if (not a.IsAFunction(callee) or not a.GetIntrinsicID(callee)
                        or raw_name(callee) != Importer.NOALIAS_INTRINSIC.encode()
                        or not a.GetNumArgOperands(instruction)):
                    continue
                argument = a.GetOperand(instruction, 0)
                if a.GetTypeKind(a.TypeOf(argument)) == 14:  # LLVMMetadataTypeKind
                    visit(a.ValueAsMetadata(argument), "list")


def audit_verified_module(a, module):
    serialized = a.WriteBitcodeToMemoryBuffer(module)
    if not serialized:
        raise ImportFailure("LLVM could not serialize verified module for blind-field audit", "bitcode-audit")
    try:
        try:
            return audit_bitcode(C.string_at(a.GetBufferStart(serialized), a.GetBufferSize(serialized)))
        except BitcodeFailure as error:
            raise ImportFailure(str(error), "bitcode-audit") from error
    finally:
        a.DisposeMemoryBuffer(serialized)


def metadata_references_any(a, context, module, candidates):
    """Include metadata uses, which LLVMGetFirstUse does not enumerate."""
    pending, visited = [], set()

    def attachments(value, global_value=False):
        count = S()
        entries = (a.GlobalCopyAllMetadata if global_value else
                   a.InstructionGetAllMetadataOtherThanDebugLoc)(value, C.byref(count))
        try:
            for index in range(count.value):
                metadata = a.ValueMetadataEntriesGetMetadata(entries, index)
                if metadata:
                    pending.append(a.MetadataAsValue(context, metadata))
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)

    for node in a.sequence(a.GetFirstNamedMetadata, a.GetNextNamedMetadata, module):
        name = a.string(a.GetNamedMetadataName, node).encode()
        values = (P * a.GetNamedMetadataNumOperands(module, name))()
        a.GetNamedMetadataOperands(module, name, values)
        pending.extend(values)
    for global_ in a.sequence(a.GetFirstGlobal, a.GetNextGlobal, module):
        attachments(global_, True)
    debug_kind = a.GetMDKindIDInContext(context, b"dbg", 3)
    for function in a.sequence(a.GetFirstFunction, a.GetNextFunction, module):
        attachments(function, True)
        for block in a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, function):
            for instruction in a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block):
                attachments(instruction)
                pending.append(a.GetMetadata(instruction, debug_kind))
                for index in range(a.GetNumOperands(instruction)):
                    operand = a.GetOperand(instruction, index)
                    if operand and a.GetTypeKind(a.TypeOf(operand)) == 14:
                        pending.append(operand)
    while pending:
        value = pending.pop()
        if not value:
            continue
        if value in candidates:
            return True
        if value in visited:
            continue
        visited.add(value)
        # LLVM22's getters also expose the underlying ValueAsMetadata operand.
        if a.IsAMDNode(value):
            values = (P * a.GetMDNodeNumOperands(value))()
            a.GetMDNodeOperands(value, values)
            pending.extend(values)
    return False


def normalize_legacy_lifetime_artifacts(a, context, module, audit):
    """Remove only the unused declarations left by LLVM22's legacy upgrade bug.

    LLVM PR204601 (https://github.com/llvm/llvm-project/pull/204601) fixes
    the old (i64 size, ptr) upgrade choosing the size's
    type for an unused declaration, while actual calls become canonical p0.
    This is not admission of lifetime.i64 calls or arbitrary malformed IR.
    Audit the original parsed module first so deletion cannot hide blind fields.
    """
    kinds = (("start", 219), ("end", 218))
    candidates = {kind: a.GetNamedFunction(module, f"llvm.lifetime.{kind}.i64".encode())
                  for kind, _ in kinds}
    if not any(candidates.values()):
        return []
    functions = list(a.sequence(a.GetFirstFunction, a.GetNextFunction, module))
    if len(functions) != len(audit["function_alignments"]):
        raise ImportFailure("LLVM bitcode alignment audit and C API symbol inventories disagree", "bitcode-audit")
    alignments = dict(zip(functions, audit["function_alignments"]))
    by_name = {a.name(value): value for value in functions}
    removed = []
    for kind, intrinsic_id in kinds:
        name = f"llvm.lifetime.{kind}.i64"
        value = candidates[kind]
        if not value:
            continue
        canonical = by_name.get(f"llvm.lifetime.{kind}.p0")

        def parameter(function, expected_kind):
            ty = a.GlobalGetValueType(function)
            if (a.CountParamTypes(ty) != 1 or a.IsFunctionVarArg(ty)
                    or a.GetTypeKind(a.GetReturnType(ty)) != 0):
                return False
            params = (P * 1)()
            a.GetParamTypes(ty, params)
            return (a.GetTypeKind(params[0]) == expected_kind
                    and (a.GetIntTypeWidth(params[0]) == 64 if expected_kind == 8
                         else a.GetPointerAddressSpace(params[0]) == 0))

        count = S()
        metadata = a.GlobalCopyAllMetadata(value, C.byref(count))
        a.DisposeValueMetadataEntries(metadata)
        if (not canonical or not parameter(value, 8) or not parameter(canonical, 12)
                or a.GetIntrinsicID(value) != intrinsic_id
                or a.GetIntrinsicID(canonical) != intrinsic_id
                or a.GetFirstUse(value) or a.GetFirstBasicBlock(value)
                or a.GetFirstBasicBlock(canonical) or a.GetFunctionCallConv(canonical)
                or a.GetLinkage(canonical) or a.GetVisibility(canonical)
                or a.GetPointerAddressSpace(a.TypeOf(canonical))
                or a.GetFunctionCallConv(value) or a.GetLinkage(value) or a.GetVisibility(value)
                or a.GetPointerAddressSpace(a.TypeOf(value)) or alignments[value]
                or a.GetDLLStorageClass(value) or a.GetSection(value) or a.GetComdat(value)
                or a.GetUnnamedAddress(value) or a.GetGC(value) or a.HasPersonalityFn(value)
                or a.HasPrefixData(value) or a.HasPrologueData(value) or count.value
                or any(a.GetAttributeCountAtIndex(value, index) for index in (0xffffffff, 0, 1))):
            raise ImportFailure("legacy lifetime upgrade artifact requires an unused unannotated external void(i64) declaration and its canonical void(ptr AS0) counterpart", symbol=name)
        removed.append((name, value))
    if removed and metadata_references_any(a, context, module, {value for _, value in removed}):
        raise ImportFailure("legacy lifetime upgrade artifact has metadata references")
    for _, value in removed:
        a.DeleteFunction(value)
    return [(functions.index(value), f"{name}: removed exact unused void(i64) declaration left by pinned LLVM22 legacy lifetime auto-upgrade (LLVM PR204601); canonical pointer lifetime calls and original input_sha256 retained; complete module audited before and after normalization")
            for name, value in removed]


def validate_diassign_attachment(a, context, value, metadata, global_value):
    # Before LLVMVerifyModule: its DIAssignID cast assumes this exact node kind.
    node = a.MetadataAsValue(context, metadata) if metadata else None
    if (global_value or not metadata or a.GetMetadataKind(metadata) != 35
            or not node or not a.IsAMDNode(node) or a.GetMDNodeNumOperands(node) != 0):
        raise ImportFailure("DIAssignID requires a zero-operand typed DIAssignID instruction attachment")
    opcode = a.GetInstructionOpcode(value)
    callee = a.GetCalledValue(value) if opcode == 45 else None
    if opcode not in {26, 28} and not (callee and a.IsAFunction(callee) and a.GetIntrinsicID(callee)):
        raise ImportFailure("DIAssignID requires an alloca, store or intrinsic-call owner")


def preflight_debug_assignment_metadata(a, context, module):
    kind = a.GetMDKindIDInContext(context, b"DIAssignID", 10)
    def check(value, global_value):
        count = S()
        entries = (a.GlobalCopyAllMetadata if global_value else a.InstructionGetAllMetadataOtherThanDebugLoc)(value, C.byref(count))
        try:
            for index in range(count.value):
                if a.ValueMetadataEntriesGetKind(entries, index) == kind:
                    validate_diassign_attachment(a, context, value,
                        a.ValueMetadataEntriesGetMetadata(entries, index), global_value)
        finally:
            if entries:
                a.DisposeValueMetadataEntries(entries)
    for global_value in a.sequence(a.GetFirstGlobal, a.GetNextGlobal, module):
        check(global_value, True)
    for function in a.sequence(a.GetFirstFunction, a.GetNextFunction, module):
        check(function, True)
        for block in a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, function):
            for inst in a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block):
                check(inst, False)


def import_module(path, library_path=None, *, expected_sha256=PINNED_SHA256,
                  frontend="LLVM IR", frontend_version="producer version not declared", tls_profile=None,
                  atomic_profile=None, wide_volatile_profile=None, linux_syscall_profile=None, metadata_diagnostics=None,
                  failure_srcloc_diagnostics=None):
    """Return a fully traversed supported module; reject unsupported whole units."""
    path = Path(path)
    data = path.read_bytes()
    if failure_srcloc_diagnostics is not None:
        if not isinstance(failure_srcloc_diagnostics, dict):
            raise ImportFailure("failure srcloc diagnostics require a separate dictionary", "command")
        if failure_srcloc_diagnostics is metadata_diagnostics:
            raise ImportFailure("failure srcloc diagnostics must not share the raw-v1 dictionary", "command")
        failure_srcloc_diagnostics.clear()
        failure_srcloc_diagnostics.update(_failure_srcloc_initial(data))
    if metadata_diagnostics is not None:
        metadata_diagnostics.clear()
        metadata_diagnostics.update({"schema": "ocore.raw-llvm-metadata-diagnostics/v1",
                                     "input_sha256": hashlib.sha256(data).hexdigest(),
                                     "input_bytes": len(data), "import_complete": False,
                                     "parser": None, "alias_nodes": [], "graph_source": None})
    try:
        a = LLVM(Path(library_path) if library_path else discover_library(), expected_sha256)
    except Exception as error:
        if failure_srcloc_diagnostics is not None:
            _failure_srcloc_collect(None, data, error, False, failure_srcloc_diagnostics)
            failure_srcloc_diagnostics["status"] = "unavailable_parser"
        raise
    if metadata_diagnostics is not None:
        metadata_diagnostics["parser"] = {"version": list(a.version), "sha256": a.digest}
    if failure_srcloc_diagnostics is not None:
        failure_srcloc_diagnostics["parser"] = {"version": list(a.version), "sha256": a.digest}
    context, module, buffer = a.ContextCreate(), P(), None
    importer = None
    original_verified = False
    parser_diagnostics = []
    @C.CFUNCTYPE(None, P, P)
    def diagnostic_handler(info, opaque):
        description = a.GetDiagInfoDescription(info)
        try:
            parser_diagnostics.append((a.GetDiagInfoSeverity(info),
                C.string_at(description).decode(errors="replace") if description else "LLVM diagnostic"))
        finally:
            if description:
                a.DisposeMessage(description)
    # Keep the callback alive until ContextDispose; do not throw through C++.
    a.ContextSetDiagnosticHandler(context, diagnostic_handler, None)
    try:
        buffer = a.CreateMemoryBufferWithMemoryRangeCopy(data, len(data), os.fsencode(path))
        message = P()
        if a.ParseIRInContext2(context, buffer, C.byref(module), C.byref(message)):
            if failure_srcloc_diagnostics is not None:
                failure_srcloc_diagnostics["parse_status"] = "rejected"
            detail = C.string_at(message).decode(errors="replace") if message else "LLVM parse failed"
            if message:
                a.DisposeMessage(message)
            raise ImportFailure(detail, "parse")
        if any(severity in {0, 1} for severity, _ in parser_diagnostics):
            raise ImportFailure("; ".join(detail for severity, detail in parser_diagnostics
                if severity in {0, 1}), "parse-diagnostic")
        if failure_srcloc_diagnostics is not None:
            failure_srcloc_diagnostics["parse_status"] = "accepted"
        preflight_scoped_alias_metadata(a, context, module)
        preflight_debug_assignment_metadata(a, context, module)
        message = P()
        invalid = a.VerifyModule(module, 2, C.byref(message))  # LLVMReturnStatusAction
        detail = C.string_at(message).decode(errors="replace") if message else ""
        if message:
            a.DisposeMessage(message)
        if invalid:
            if failure_srcloc_diagnostics is not None:
                failure_srcloc_diagnostics["verification_status"] = "rejected"
            raise ImportFailure(detail or "LLVM verification failed", "llvm-verify")
        original_verified = True
        if failure_srcloc_diagnostics is not None:
            failure_srcloc_diagnostics["verification_status"] = "accepted"
        importer = Importer(a, context, module, tls_profile=tls_profile, atomic_profile=atomic_profile, wide_volatile_profile=wide_volatile_profile, linux_syscall_profile=linux_syscall_profile)
        importer.module_metadata()
        importer.check_target_profile()
        audit = audit_verified_module(a, module)
        normalized = normalize_legacy_lifetime_artifacts(a, context, module, audit)
        if normalized:
            removed_indices = {index for index, _ in normalized}
            importer.refinements.update(note for _, note in normalized)
            original_audit, audit = audit, audit_verified_module(a, module)
            if (original_audit["function_count"] != audit["function_count"] + len(normalized)
                    or any(original_audit[key] != audit[key] for key in
                           ("dso_local_count", "global_count", "global_alignments", "global_comdat_ids",
                            "section_names", "global_section_ids",
                            "alias_count", "comdat_count", "comdat_contracts", "function_debug_record_codes"))
                    or any([value for index, value in enumerate(original_audit[key])
                            if index not in removed_indices] != audit[key]
                           for key in ("function_alignments", "function_comdat_ids"))):
                raise ImportFailure("legacy lifetime normalization changed additional audited symbol contracts")
        if ((audit["triple"] or "") != (a.GetTarget(module) or b"").decode()
                or (audit["data_layout"] or "") != (a.GetDataLayoutStr(module) or b"").decode()):
            raise ImportFailure("LLVM bitcode audit and C API target strings disagree", "bitcode-audit")
        for first, next_value, alignments in (
                (a.GetFirstGlobal, a.GetNextGlobal, audit["global_alignments"]),
                (a.GetFirstFunction, a.GetNextFunction, audit["function_alignments"])):
            symbols = list(a.sequence(first, next_value, module))
            if len(symbols) != len(alignments):
                raise ImportFailure("LLVM bitcode alignment audit and C API symbol inventories disagree", "bitcode-audit")
            importer.symbol_alignments.update(zip(symbols, alignments))
        aliases = list(a.sequence(a.GetFirstGlobalAlias, a.GetNextGlobalAlias, module))
        if len(aliases) != audit["alias_count"] or len(aliases) != len(audit["alias_contracts"]):
            raise ImportFailure("LLVM bitcode alias audit and C API inventories disagree", "bitcode-audit")
        importer.alias_contracts.update(zip(aliases, audit["alias_contracts"]))
        importer.global_sections = [audit["section_names"][index - 1] if index else None
                                    for index in audit["global_section_ids"]]
        importer.bind_comdats(audit)
        importer.bind_atomic_sync_scopes(audit)
        importer.bind_debug_records(audit)
        if audit["dso_local_count"]:
            importer.refinements.add("dso_local symbol constraints retained by the required static, non-preemptive native linkage profile; dynamic ELF preemption is unsupported")
        result = importer.run(hashlib.sha256(data).hexdigest(), frontend, frontend_version)
        if (audit["function_count"] != len(result["functions"]) or audit["global_count"] != len(result["globals"])
                or audit["alias_count"] != len(result["aliases"])
                or audit["comdat_count"] != len(result["comdats"])):
            raise ImportFailure("LLVM bitcode audit and C API inventories disagree", "bitcode-audit")
        if metadata_diagnostics is not None:
            metadata_diagnostics["import_complete"] = True
        if failure_srcloc_diagnostics is not None:
            failure_srcloc_diagnostics["status"] = "not_applicable_success"
            failure_srcloc_diagnostics["import_complete"] = True
        return result
    except Exception as error:
        if failure_srcloc_diagnostics is not None:
            _failure_srcloc_collect(a, data, error, original_verified, failure_srcloc_diagnostics)
        raise
    finally:
        if metadata_diagnostics is not None and importer is not None:
            # Plainly raw, process-specific LLVM printer diagnostics. They are
            # not serialized into, or excluded from equality of, NativeModule.
            metadata_diagnostics["alias_nodes"] = importer.noalias_node_sources
            metadata_diagnostics["graph_source"] = importer.noalias_graph_source
        if module:
            a.DisposeModule(module)
        if buffer:
            a.DisposeMemoryBuffer(buffer)  # ParseIRInContext2 borrows this buffer.
        a.ContextDispose(context)


def _publish_json(path, value):
    encoded = json.dumps(value, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as stream:
        temporary = Path(stream.name)
        stream.write(encoded)
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", "-o", type=Path)
    parser.add_argument("--llvm-library", type=Path)
    parser.add_argument("--llvm-sha256", default=PINNED_SHA256)
    parser.add_argument("--frontend", default="LLVM IR")
    parser.add_argument("--frontend-version", default="producer version not declared")
    parser.add_argument("--tls-profile")
    parser.add_argument("--atomic-profile")
    parser.add_argument("--wide-volatile-profile")
    parser.add_argument("--metadata-diagnostics", type=Path,
                        help="retain raw process-specific LLVM metadata printer diagnostics separately")
    parser.add_argument("--failure-srcloc-diagnostics", type=Path,
                        help="separate failure-only typed srcloc diagnostics; never NativeModule/source admission")
    parser.add_argument("--linux-syscall-profile", choices=["linux-user-raw-v1"])
    args = parser.parse_args()
    diagnostics = {}
    diagnostic_path_safe = False
    failure_diagnostics = {}
    failure_diagnostic_path_safe = False
    try:
        selected_library = args.llvm_library
        if args.metadata_diagnostics:
            destination = args.metadata_diagnostics.resolve()
            selected_library = selected_library or discover_library()
            reserved = [args.input, selected_library]
            if args.output:
                reserved.append(args.output)
            if "__file__" in globals() and Path(__file__).is_file():
                reserved.append(Path(__file__))
            if any(destination == path.resolve() for path in reserved):
                raise ImportFailure("metadata diagnostics must not replace input, selected LLVM library, worker or module output", "command")
            diagnostic_path_safe = True
        if args.failure_srcloc_diagnostics:
            destination = args.failure_srcloc_diagnostics.resolve()
            selected_library = selected_library or discover_library()
            reserved = [args.input, selected_library]
            if args.output:
                reserved.append(args.output)
            if args.metadata_diagnostics:
                reserved.append(args.metadata_diagnostics)
            if "__file__" in globals() and Path(__file__).is_file():
                reserved.append(Path(__file__))
            if any(destination == path.resolve() for path in reserved):
                raise ImportFailure("failure srcloc diagnostics require a distinct output path", "command")
            failure_diagnostic_path_safe = True
        module = import_module(args.input, selected_library, expected_sha256=args.llvm_sha256,
                               frontend=args.frontend, frontend_version=args.frontend_version,
                               tls_profile=args.tls_profile, atomic_profile=args.atomic_profile,
                               wide_volatile_profile=args.wide_volatile_profile,
                               linux_syscall_profile=args.linux_syscall_profile,
                               metadata_diagnostics=diagnostics if args.metadata_diagnostics else None,
                               failure_srcloc_diagnostics=failure_diagnostics if args.failure_srcloc_diagnostics else None)
        if args.metadata_diagnostics:
            _publish_json(args.metadata_diagnostics, diagnostics)
        if args.failure_srcloc_diagnostics:
            _publish_json(args.failure_srcloc_diagnostics, failure_diagnostics)
        if args.output:
            # Publish the whole module last, only after complete traversal and
            # successful requested diagnostic retention. This is not native
            # verification or complete runtime admission.
            _publish_json(args.output, module)
        else:
            sys.stdout.write(json.dumps(module, indent=2) + "\n")
        return 0
    except (ImportFailure, OSError, ValueError) as error:
        failure = {"stage": getattr(error, "stage", "io"), "symbol": getattr(error, "symbol", ""), "message": str(error)}
        if args.metadata_diagnostics and diagnostic_path_safe:
            diagnostics.setdefault("schema", "ocore.raw-llvm-metadata-diagnostics/v1")
            diagnostics["import_complete"] = False
            diagnostics["error"] = failure
            try:
                _publish_json(args.metadata_diagnostics, diagnostics)
            except OSError as diagnostic_error:
                failure["diagnostic_output_error"] = str(diagnostic_error)
        reported = {"error": failure}
        if args.failure_srcloc_diagnostics and failure_diagnostic_path_safe:
            if not failure_diagnostics:
                failure_diagnostics.update(_failure_srcloc_initial(None))
                failure_diagnostics.update(status="unavailable_input", primary_import_error=dict(failure))
            try:
                _publish_json(args.failure_srcloc_diagnostics, failure_diagnostics)
            except OSError as diagnostic_error:
                # Secondary retention errors do not replace the import error.
                reported["failure_srcloc_output_error"] = str(diagnostic_error)
        print(json.dumps(reported), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
