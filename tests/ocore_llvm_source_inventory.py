"""Independent LLVM22 unit inventory for native compiler test evidence.

This uses LLVM's C API directly, not the production importer's inventory or
initializer encoder. It checks source interfaces and static data. It does not
prove executable instruction equivalence or resolve external providers.
"""

from collections import Counter
import ctypes as c
import hashlib
import json
import re
from pathlib import Path


class InventoryMismatch(AssertionError):
    pass


def artifact(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


FUTEX_CONSTRAINTS = b"={ax},0,{rdi},{rsi},{rdx},{r10},~{memory},~{cc},~{r11},~{cx},~{dirflag},~{fpsr},~{flags}"
X86_LINUX_DATA_LAYOUT = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
X86_BASELINE_ABI = {"target_cpu":"x86-64", "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"}


# Each tuple records the source operands in LLVM order, followed by the
# fixed argument registers in Linux ABI order. The x86 clobbers are shared
# with futex, but neither the signature nor the syscall number is shared.
SIGMASK_CALLS = {
    "x86_64": (b"syscall\n\t", FUTEX_CONSTRAINTS, (64, 32, 64, 64, 32), 14,
               (b"{rdi}", b"{rsi}", b"{rdx}", b"{r10}")),
    "aarch64": (b"svc\t0\t// syscall SYS_ify(rt_sigprocmask)", b"={x0},{x8},{x0},{x1},{x2},{x3},~{memory}",
                (64,) * 5, 135, (b"{x0}", b"{x1}", b"{x2}", b"{x3}")),
    "riscv64": (b"scall\n\t", b"={x10},{x17},{x11},{x12},{x13},{x10},~{memory}",
                (64,) * 5, 135, (b"{x10}", b"{x11}", b"{x12}", b"{x13}")),
}


def sigmask_order(arch):
    _, constraints, _, _, registers = SIGMASK_CALLS[arch]
    inputs = constraints.split(b",")[1:6]
    return [0, *(inputs.index(reg) for reg in registers)]


# Exact intrinsic identifiers for the pinned LLVM 22 parser.
THREE_WAY_IDS = {"llvm.scmp.i32.i32": 326, "llvm.ucmp.i32.i32": 376}
TRAILING_WIDTHS = {"llvm.cttz.i32": 32, "llvm.cttz.i64": 64}
SCALAR_GRAPH_IDS = {**THREE_WAY_IDS, "llvm.cttz.i32": 74, "llvm.cttz.i64": 74}


THREAD_POINTERS = {
    "llvm.thread.pointer.p0": ("aarch64_llvm_thread_pointer", "tpidr_el0"),
    "llvm.read_register.i64": ("riscv64_llvm_read_register_tp", "tp"),
}


def version_identifier(token):
    return (len(token) <= 1024 and token.isascii() and token.isidentifier()
            and token not in ("_GLOBAL_OFFSET_TABLE_", "_GLOBAL_OFFSET_TABLE", "_PROCEDURE_LINKAGE_TABLE_"))


def symbol_program(assembly, *, fixed_guard=False):
    """Independently recover every LF-delimited statement in a guarded or versioned program."""
    def require(ok):
        if not ok:
            raise InventoryMismatch("invalid ELF symbol program")

    def name(token):
        require(version_identifier(token))
        return token

    require(len(assembly) <= 1024 * 1024 and re.fullmatch(rb"[\t\r\n -~]+", assembly))
    raw = assembly.decode("ascii")
    rows, versions, assignments, hidden = [], [], {}, set()
    for line in re.finditer(r"[^\n]*\n|[^\n]+$", raw):
        text = line.group().strip(" \t\r\n")
        if not text:
            continue
        if text.startswith(".symver"):
            tokens = re.split(r"[ \t]+", text)
            require(len(tokens) == 2 and tokens[0] == ".symver")
            left, comma, destination = tokens[1].partition(",")
            alias, at, tag = destination.partition("@")
            require(comma and at)
            default = tag.startswith("@")
            version = tag[1:] if default else tag
            require(len(version) <= 64 and version.startswith("GLIBC_"))
            numbers = version[6:].split(".")
            require(len(numbers) in (2, 3) and all(n.isdecimal() and str(int(n)) == n for n in numbers))
            op = dict(kind="symver", symbol=name(left), alias=name(alias), version=version, default=default)
            versions.append(op)
        elif text.startswith(".hidden"):
            tokens = re.split(r"[ \t]+", text)
            require(not versions and len(tokens) == 2 and tokens[0] == ".hidden")
            hidden.add(name(tokens[1]))
            op = dict(kind="hidden", symbol=tokens[1])
        else:
            left, equal, right = text.partition("=")
            require(not versions and equal)
            alias, target = name(left.strip(" \t")), name(right.strip(" \t"))
            require(assignments.setdefault(alias, target) == target)
            op = dict(kind="assign", alias=alias, target=target)
        rows.append(dict(source_start=line.start(), source_end=line.end(), operation=op))
        require(len(rows) <= 65536)
    if fixed_guard:
        require(hidden <= set(assignments.values())
                and not set(assignments).intersection(assignments.values()))
        reserved = {"__stack_chk_guard", "__stack_chk_fail", "__stack_chk_fail_local"}
        helpers = [row["operation"] for row in rows if reserved.intersection(row["operation"].values())]
        require(helpers == [dict(kind="hidden", symbol="__stack_chk_fail_local"),
                            dict(kind="assign", alias="__stack_chk_fail", target="__stack_chk_fail_local")])
        if not versions:
            return dict(profile="undefined_symbols_v1", raw_assembly=raw,
                        raw_sha256=hashlib.sha256(assembly).hexdigest(), statements=rows)
    require(len(versions) == 2)
    first, second = versions
    export = first["alias"]
    require(first["default"] and not second["default"] and export == second["alias"]
            and first["version"] != second["version"])
    names = {first["symbol"], second["symbol"], export}
    targets = set(assignments.values())
    require(len(names) == 3 and hidden <= targets and not targets.intersection(assignments)
            and not names.intersection(assignments) and not names.intersection(targets))
    return dict(profile="versioned_aliases_v1", raw_assembly=raw,
                raw_sha256=hashlib.sha256(assembly).hexdigest(), statements=rows)


class Reader:
    def __init__(self, library, expected_sha256):
        self.library = artifact(library)
        if self.library["sha256"] != expected_sha256:
            raise InventoryMismatch("independent inventory LLVM library pin mismatch")
        self.dll = c.CDLL(str(library))
        P, U, Z, Q = c.c_void_p, c.c_uint, c.c_size_t, c.c_ulonglong
        declarations = {
            "ContextCreate": (P, []), "ContextDispose": (None, [P]),
            "GetVersion": (None, [c.POINTER(U), c.POINTER(U), c.POINTER(U)]),
            "CreateMemoryBufferWithMemoryRangeCopy": (P, [c.c_char_p, Z, c.c_char_p]),
            "ParseIRInContext": (c.c_int, [P, P, c.POINTER(P), c.POINTER(P)]),
            "VerifyModule": (c.c_int, [P, c.c_int, c.POINTER(P)]),
            "DisposeModule": (None, [P]), "DisposeMessage": (None, [P]),
            "GetDataLayoutStr": (c.c_char_p, [P]), "GetTarget": (c.c_char_p, [P]),
            "CreateTargetData": (P, [c.c_char_p]),
            "DisposeTargetData": (None, [P]), "ABISizeOfType": (Q, [P, P]),
            "StoreSizeOfType": (Q, [P, P]), "OffsetOfElement": (Q, [P, P, U]),
            "GetValueName2": (P, [P, c.POINTER(Z)]), "PrintValueToString": (P, [P]),
            "GetTypeKind": (c.c_int, [P]), "TypeOf": (P, [P]),
            "GlobalGetValueType": (P, [P]), "GetIntTypeWidth": (U, [P]),
            "GetPointerAddressSpace": (U, [P]), "GetElementType": (P, [P]),
            "GetArrayLength2": (Q, [P]), "GetVectorSize": (U, [P]), "CountStructElementTypes": (U, [P]),
            "GetNumMaskElements": (U, [P]), "GetMaskValue": (c.c_int, [P, U]),
            "GetUndefMaskElem": (c.c_int, []), "GetOrdering": (U, [P]),
            "GetAllocatedType": (P, [P]), "GetTypeAttributeValue": (P, [P]),
            "IsLiteralStruct": (c.c_int, [P]), "IsInBounds": (c.c_int, [P]), "GetFirstGlobalIFunc": (P, [P]),
            "GetStructElementTypes": (None, [P, c.POINTER(P)]), "IsPackedStruct": (c.c_int, [P]),
            "IsOpaqueStruct": (c.c_int, [P]), "GetStructName": (c.c_char_p, [P]),
            "CountParamTypes": (U, [P]), "GetParamTypes": (None, [P, c.POINTER(P)]),
            "GetReturnType": (P, [P]), "IsFunctionVarArg": (c.c_int, [P]),
            "GetFirstDbgRecord": (P, [P]), "GetNextDbgRecord": (P, [P]), "DbgRecordGetKind": (U, [P]),
            "GetFirstFunction": (P, [P]), "GetNextFunction": (P, [P]),
            "GetFirstGlobal": (P, [P]), "GetNextGlobal": (P, [P]),
            "GetFirstGlobalAlias": (P, [P]), "GetNextGlobalAlias": (P, [P]),
            "AliasGetAliasee": (P, [P]), "GetInitializer": (P, [P]),
            "BasicBlockAsValue": (P, [P]),
            "GetFirstBasicBlock": (P, [P]), "GetNextBasicBlock": (P, [P]),
            "GetBasicBlockParent": (P, [P]), "ValueAsBasicBlock": (P, [P]),
            "ValueIsBasicBlock": (c.c_int, [P]),
            "GetNumSuccessors": (U, [P]), "GetSuccessor": (P, [P, U]),
            "GetSwitchCaseValue": (P, [P, U]),
            "CountIncoming": (U, [P]), "GetIncomingBlock": (P, [P, U]),
            "GetIncomingValue": (P, [P, U]),
            "GetFirstInstruction": (P, [P]), "GetNextInstruction": (P, [P]),
            "GetInstructionOpcode": (U, [P]), "GetCalledValue": (P, [P]),
            "IsAInlineAsm": (P, [P]),
            "GetInlineAsmAsmString": (P, [P, c.POINTER(Z)]),
            "GetInlineAsmConstraintString": (P, [P, c.POINTER(Z)]),
            "GetInlineAsmDialect": (U, [P]),
            "GetInlineAsmFunctionType": (P, [P]),
            "GetInlineAsmHasSideEffects": (c.c_int, [P]),
            "GetInlineAsmNeedsAlignedStack": (c.c_int, [P]),
            "GetInlineAsmCanUnwind": (c.c_int, [P]),
            "GetTailCallKind": (U, [P]),
            "ConstIntGetZExtValue": (Q, [P]),
            "GetCalledFunctionType": (P, [P]), "GetInstructionCallConv": (U, [P]),
            "GetMDKindIDInContext": (U, [P, c.c_char_p, U]),
            "GetMetadata": (P, [P, U]), "IsAMDNode": (P, [P]),
            "GetFirstUse": (P, [P]), "GetNextUse": (P, [P]), "GetUser": (P, [P]),
            "GetFirstNamedMetadata": (P, [P]), "GetNextNamedMetadata": (P, [P]),
            "GetNamedMetadataName": (P, [P, c.POINTER(Z)]),
            "GetNamedMetadataNumOperands": (U, [P, c.c_char_p]),
            "GetNamedMetadataOperands": (None, [P, c.c_char_p, c.POINTER(P)]),
            "IsAMDString": (P, [P]), "IsAAllocaInst": (P, [P]),
            "GetMDNodeNumOperands": (U, [P]),
            "InstructionGetAllMetadataOtherThanDebugLoc": (P, [P, c.POINTER(Z)]),
            "ValueMetadataEntriesGetKind": (U, [P, U]),
            "ValueMetadataEntriesGetMetadata": (P, [P, U]),
            "DisposeValueMetadataEntries": (None, [P]),
            "MetadataAsValue": (P, [P, P]), "ValueAsMetadata": (P, [P]),
            "GetMetadataKind": (U, [P]), "GetMDString": (P, [P, c.POINTER(U)]),
            "LookupIntrinsicID": (U, [c.c_char_p, Z]),
            "MDNodeInContext2": (P, [P, c.POINTER(P), Z]),
            "GetMDNodeOperands": (None, [P, c.POINTER(P)]),
            "GetIntrinsicID": (U, [P]), "GetFunctionCallConv": (U, [P]),
            "GetAttributeCountAtIndex": (U, [P, U]),
            "GetAttributesAtIndex": (None, [P, U, c.POINTER(P)]),
            "IsStringAttribute": (c.c_int, [P]),
            "IsTypeAttribute": (c.c_int, [P]),
            "GetStringAttributeKind": (P, [P, c.POINTER(U)]),
            "GetStringAttributeValue": (P, [P, c.POINTER(U)]),
            "GetGC": (c.c_char_p, [P]), "HasPrefixData": (c.c_int, [P]), "HasPrologueData": (c.c_int, [P]),
            "GetModuleInlineAsm": (P, [P, c.POINTER(Z)]),
            "GlobalCopyAllMetadata": (P, [P, c.POINTER(Z)]),
            "HasPersonalityFn": (c.c_int, [P]), "GetPersonalityFn": (P, [P]),
            "CountParams": (U, [P]), "GetParams": (None, [P, c.POINTER(P)]),
            "GetNumArgOperands": (U, [P]), "GetNumOperandBundles": (U, [P]), "GetFastMathFlags": (U, [P]),
            "GetICmpPredicate": (U, [P]), "GetNUW": (c.c_int, [P]),
            "GetICmpSameSign": (c.c_int, [P]), "GetCondition": (P, [P]), "GEPGetNoWrapFlags": (U, [P]),
            "GetNSW": (c.c_int, [P]), "GetExact": (c.c_int, [P]),
            "GetIsDisjoint": (c.c_int, [P]), "GetVolatile": (c.c_int, [P]),
            "GetNumIndices": (U, [P]), "GetIndices": (c.POINTER(U), [P]),
            "GetCallSiteAttributeCount": (U, [P, U]),
            "GetCallSiteAttributes": (None, [P, U, c.POINTER(P)]),
            "CreateConstantRangeAttribute": (P, [P, U, U, c.POINTER(Q), c.POINTER(Q)]),
            "IsEnumAttribute": (c.c_int, [P]), "GetEnumAttributeKind": (U, [P]),
            "GetEnumAttributeValue": (Q, [P]),
            "GetEnumAttributeKindForName": (U, [c.c_char_p, Z]),
            "GetLinkage": (c.c_int, [P]), "GetVisibility": (c.c_int, [P]),
            "GetThreadLocalMode": (c.c_int, [P]),
            "GetSection": (c.c_char_p, [P]), "GetComdat": (P, [P]), "TypeIsSized": (c.c_int, [P]),
            "GetDLLStorageClass": (c.c_int, [P]), "IsExternallyInitialized": (c.c_int, [P]),
            "PointerSize": (U, [P]), "ByteOrder": (c.c_int, [P]), "ABIAlignmentOfType": (U, [P, P]),
            "GetAlignment": (U, [P]), "IsGlobalConstant": (c.c_int, [P]),
            "IsThreadLocal": (c.c_int, [P]), "GetOperand": (P, [P, U]),
            "GetNumOperands": (c.c_int, [P]), "GetConstOpcode": (U, [P]),
            "GetGEPSourceElementType": (P, [P]), "GetAggregateElement": (P, [P, U]),
            "IntTypeInContext": (P, [P, U]), "ConstBitCast": (P, [P, P]),
        }
        for name in ("Argument", "ConstantAggregateZero", "ConstantPointerNull", "UndefValue", "PoisonValue",
                     "ConstantInt", "ConstantExpr", "GlobalVariable", "Function", "GlobalAlias", "BlockAddress", "Instruction"):
            declarations["IsA" + name] = (P, [P])
        for name, (result, arguments) in declarations.items():
            function = getattr(self.dll, "LLVM" + name)
            function.restype, function.argtypes = result, arguments
            setattr(self, name, function)
        self.protection_kinds = {self.GetEnumAttributeKindForName(k, len(k)): k
                                 for k in (b"ssp", b"sspstrong", b"sspreq", b"nocf_check")}
        if 0 in self.protection_kinds or len(self.protection_kinds) != 4:
            raise InventoryMismatch("independent inventory cannot identify LLVM protection attributes")
        version = [U() for _ in range(3)]
        self.GetVersion(*(c.byref(item) for item in version))
        if tuple(item.value for item in version) != (22, 1, 6):
            raise InventoryMismatch("independent inventory requires LLVM22.1.6")

    @staticmethod
    def sequence(first, following, owner):
        value = first(owner)
        while value:
            yield value
            value = following(value)

    def name(self, value):
        length = c.c_size_t()
        pointer = self.GetValueName2(value, c.byref(length))
        return c.string_at(pointer, length.value).decode()

    def printed(self, value):
        pointer = self.PrintValueToString(value)
        try:
            return c.string_at(pointer).decode()
        finally:
            self.DisposeMessage(pointer)

    def integer(self, value):
        text = self.printed(value).split(None, 1)[1]
        return {"true": 1, "false": 0}[text] if text in ("true", "false") else int(text)

    def extension_vectors(self, value, call=False):
        # Independently read both source sites. This is not a proof of other
        # ABI storage attributes, metadata, or arbitrary instruction semantics.
        names = {kind: name for name in ("signext", "zeroext", "noext")
                 if (kind := self.GetEnumAttributeKindForName(name.encode(), len(name)))}
        def at(index):
            count = (self.GetCallSiteAttributeCount if call else self.GetAttributeCountAtIndex)(value, index)
            attrs = (c.c_void_p * count)()
            (self.GetCallSiteAttributes if call else self.GetAttributesAtIndex)(value, index, attrs)
            result = []
            for attr in attrs:
                if self.IsTypeAttribute(attr) and self.has_vector(self.GetTypeAttributeValue(attr)):
                    self.shape(self.GetTypeAttributeValue(attr))
                if self.IsEnumAttribute(attr) and self.GetEnumAttributeKind(attr) in names:
                    if self.GetEnumAttributeValue(attr) != 0:
                        raise InventoryMismatch("malformed source integer extension attribute")
                    result.append(names[self.GetEnumAttributeKind(attr)])
            return sorted(result)
        count = self.GetNumArgOperands(value) if call else self.CountParams(value)
        return {"params": [at(index + 1) for index in range(count)], "result": at(0)}

    def scalar_graph_source(self, fn, name):
        integer = dict(kind="int", bits=TRAILING_WIDTHS.get(name, 32))
        second = dict(kind="int", bits=1) if name in TRAILING_WIDTHS else integer
        signature = dict(kind="function", params=[integer, second], result=integer, variadic=False)
        family = name.split(".i", 1)[0].encode("ascii")
        if (name not in SCALAR_GRAPH_IDS or self.GetIntrinsicID(fn) != SCALAR_GRAPH_IDS[name]
                or self.LookupIntrinsicID(family, len(family)) != SCALAR_GRAPH_IDS[name]
                or self.GetLinkage(fn) or self.GetVisibility(fn) or self.GetFirstBasicBlock(fn)
                or self.GetPointerAddressSpace(self.TypeOf(fn)) or self.GetFunctionCallConv(fn)
                or self.shape(self.GlobalGetValueType(fn)) != signature or any(self.control_effects(fn).values())
                or self.extension_vectors(fn) != dict(params=[[], []], result=[])):
            raise InventoryMismatch("expected an exact external C scalar comparison or trailing-zero intrinsic")

    def control_effects(self, value, call=False):
        attrs = self.slot_attributes(value, 0xffffffff, call)
        effects = {"returns_twice": False}
        for name in ("returns_twice", "noreturn"):
            kind = self.GetEnumAttributeKindForName(name.encode(), len(name))
            for attribute in attrs:
                if self.IsEnumAttribute(attribute) and self.GetEnumAttributeKind(attribute) == kind:
                    if self.GetEnumAttributeValue(attribute) != 0:
                        raise InventoryMismatch(f"malformed source {name} effect")
                    effects[name] = True
        return effects

    def strict_fp(self, value, call=False):
        attributes = self.slot_attributes(value, 0xffffffff, call)
        kind = self.GetEnumAttributeKindForName(b"strictfp", 8)
        found = False
        for attribute in attributes:
            if self.IsEnumAttribute(attribute) and self.GetEnumAttributeKind(attribute) == kind:
                if self.GetEnumAttributeValue(attribute) != 0:
                    raise InventoryMismatch("original strictfp has a nonzero enum value")
                found = True
        return found

    def x86_protection(self, module):
        """Recover both original CET requirements via LLVM metadata, without the importer."""
        key = b"llvm.module.flags"
        nodes = (c.c_void_p * self.GetNamedMetadataNumOperands(module, key))()
        if not nodes:
            return None
        self.GetNamedMetadataOperands(module, key, nodes)
        result = {}
        for node in nodes:
            if self.GetMDNodeNumOperands(node) != 3:
                raise InventoryMismatch("malformed module flags")
            parts = (c.c_void_p * 3)()
            self.GetMDNodeOperands(node, parts)
            if not self.IsAMDString(parts[1]):
                raise InventoryMismatch("malformed module flag key")
            n = c.c_uint()
            data = self.GetMDString(parts[1], c.byref(n))
            name = c.string_at(data, n.value)
            if name not in (b"cf-protection-return", b"cf-protection-branch"):
                continue
            field = name.decode().replace("-", "_")
            if (field in result or self.source_target != "x86_64-unknown-linux-gnu"
                    or any(not self.IsAConstantInt(v) or self.GetIntTypeWidth(self.TypeOf(v)) != 32
                           or self.ConstIntGetZExtValue(v) != expected
                           for v, expected in ((parts[0], 8), (parts[2], 1)))):
                raise InventoryMismatch("unexpected x86 branch protection flag")
            result[field] = 1
        if result and len(result) != 2:
            raise InventoryMismatch("incomplete x86 branch protection flags")
        return result or None

    def slot_attributes(self, value, index, call):
        count = (self.GetCallSiteAttributeCount if call else self.GetAttributeCountAtIndex)(value, index)
        attributes = (c.c_void_p * count)()
        (self.GetCallSiteAttributes if call else self.GetAttributesAtIndex)(value, index, attributes)
        return attributes

    def byval_arguments(self, owner, call=False):
        """Recover typed, explicitly aligned argument copies at this exact site."""
        count = self.GetNumArgOperands(owner) if call else self.CountParams(owner)
        typed = []
        for index in range(count):
            attrs = self.slot_attributes(owner, index + 1, call)
            typed.extend((index, attr, attrs) for attr in attrs if self.IsTypeAttribute(attr))
        byval = self.GetEnumAttributeKindForName(b"byval", 5)
        if not any(self.GetEnumAttributeKind(attr) == byval for _, attr, _ in typed):
            return []
        signature = (self.GetCalledFunctionType if call else self.GlobalGetValueType)(owner)
        convention = (self.GetInstructionCallConv if call else self.GetFunctionCallConv)(owner)
        if (not re.fullmatch("x86_64-[^-]+-linux-(?:gnu|musl)", self.source_target)
                or self.source_data_layout not in (X86_LINUX_DATA_LAYOUT,
                    "e-p:64:64-i64:64-i128:128-n8:16:32:64-S128-f80:128")
                or self.IsFunctionVarArg(signature)
                or convention or self.CountParamTypes(signature) != count
                or self.GetTypeKind(self.GetReturnType(signature)) not in (0, 2, 3, 4, 5, 8, 12)
                or self.control_effects(owner, call)["returns_twice"]):
            raise InventoryMismatch("typed ABI storage: byval requires ordinary x86-64 Linux fixed C ABI")
        if call:
            target = self.GetCalledValue(owner)
            if (self.GetInstructionOpcode(owner) != 45 or not self.IsAFunction(target)
                    or self.GetIntrinsicID(target) or self.GetNumOperandBundles(owner)
                    or self.GetCalledFunctionType(owner) != self.GlobalGetValueType(target)
                    or self.extension_vectors(owner, True) != self.extension_vectors(target)):
                raise InventoryMismatch("byval requires an ordinary matching direct call")
        else:
            if self.GetIntrinsicID(owner) or not self.name(owner):
                raise InventoryMismatch("byval requires a named ordinary function")
            for use in self.sequence(self.GetFirstUse, self.GetNextUse, owner):
                site = self.GetUser(use)
                if (not self.IsAInstruction(site) or self.GetInstructionOpcode(site) != 45
                        or self.GetCalledValue(site) != owner
                        or any(self.GetOperand(site, i) == owner for i in range(self.GetNumArgOperands(site)))):
                    raise InventoryMismatch("unsupported address use of byval function")

        def allowed(shape):
            kind = shape["kind"]
            if kind == "float":
                self.byval_uses_fp = True
            if kind == "struct":
                return all(allowed(field) for field in shape["fields"])
            if kind == "array":
                return allowed(shape["element"])
            return ((kind == "int" and (1 <= shape["bits"] <= 64 or shape["bits"] == 128))
                    or (kind == "float" and shape["bits"] in (32, 64, 80))
                    or (kind == "pointer" and not shape["address_space"]))

        params = (c.c_void_p * count)()
        self.GetParamTypes(signature, params)
        self.byval_uses_fp |= any(self.GetTypeKind(t) in (2, 3, 4, 5) for t in (self.GetReturnType(signature), *params))
        copies = []
        align = self.GetEnumAttributeKindForName(b"align", 5)
        for index, attr, attrs in typed:
            payload = self.GetTypeAttributeValue(attr)
            alignments = [self.GetEnumAttributeValue(a) for a in attrs
                          if self.IsEnumAttribute(a) and self.GetEnumAttributeKind(a) == align]
            if (self.GetEnumAttributeKind(attr) != byval or self.GetTypeKind(params[index]) != 12
                    or self.GetPointerAddressSpace(params[index]) or not payload
                    or self.GetTypeKind(payload) not in (10, 11) or not self.TypeIsSized(payload)
                    or alignments not in ([8], [16])):
                raise InventoryMismatch("invalid byval parameter, alignment or conflicting typed storage")
            shape = self.shape(payload)
            if (not allowed(shape) or not self.ABISizeOfType(self.layout, payload)
                    or self.ABIAlignmentOfType(self.layout, payload) > alignments[0]):
                raise InventoryMismatch("unsupported byval type, size or alignment")
            copies.append(dict(param=index, type=shape, alignment=alignments[0]))
        self.byval_payloads[owner] = [self.GetTypeAttributeValue(a) for _, a, _ in typed]
        return copies

    def x87_projection(self, module, functions, output):
        """Read the two permitted byte offsets directly from the LLVM use chain."""
        def require(ok):
            if not ok:
                raise InventoryMismatch("strict FP byval requires integer-only values or an x87 pair projection")
        require(len(functions) == 1 and not output["globals"] and not output["aliases"]
                and not self.GetFirstGlobalIFunc(module) and not output.get("x86_branch_protection"))
        fn, = functions
        record = output["functions"][self.name(fn)]
        fp = dict(kind="float", bits=80)
        pair = dict(kind="struct", fields=[fp, fp], packed=False)
        require(record["defined"] and record["type"]["result"] == fp and self.CountParams(fn) == 1
                and record.get("argument_storage") == [dict(param=0, type=pair, alignment=16)]
                and self.IsLiteralStruct(self.byval_payloads[fn][0])
                and self.source_data_layout == X86_LINUX_DATA_LAYOUT
                and record["source_abi"] == X86_BASELINE_ABI
                and not self.GetPointerAddressSpace(self.TypeOf(fn))
                and not self.GetGC(fn) and not self.GetComdat(fn)
                and not self.HasPrefixData(fn) and not self.HasPrologueData(fn)
                and record["block_ids"] == [0])
        size = c.c_size_t()
        self.GetModuleInlineAsm(module, c.byref(size))
        require(not size.value)
        metadata = self.GlobalCopyAllMetadata(fn, c.byref(size))
        if metadata:
            self.DisposeValueMetadataEntries(metadata)
        require(not size.value)
        # Instrumentation can insert additional operations into a leaf.
        allowed = {self.GetEnumAttributeKindForName(k, len(k)) for k in
                   (b"mustprogress", b"nofree", b"norecurse", b"nosync", b"nounwind",
                    b"strictfp", b"willreturn", b"memory")}
        for attr in self.slot_attributes(fn, 0xffffffff, False):
            if self.IsStringAttribute(attr):
                n = c.c_uint()
                key = self.GetStringAttributeKind(attr, c.byref(n))
                require(c.string_at(key, n.value) in (
                    b"min-legal-vector-width", b"no-builtins", b"no-trapping-math",
                    b"stack-protector-buffer-size", b"target-cpu", b"target-features", b"tune-cpu"))
            else:
                require(self.IsEnumAttribute(attr) and self.GetEnumAttributeKind(attr) in allowed)
        params = (c.c_void_p * 1)()
        self.GetParams(fn, params)
        start = params[0]
        body = list(self.sequence(self.GetFirstInstruction, self.GetNextInstruction, self.GetFirstBasicBlock(fn)))
        opcodes = [self.GetInstructionOpcode(inst) for inst in body]
        require(opcodes in ([27, 1], [29, 27, 1]))
        for inst in body:
            entries = self.InstructionGetAllMetadataOtherThanDebugLoc(inst, c.byref(size))
            if entries:
                self.DisposeValueMetadataEntries(entries)
            require(not size.value)
        if len(body) == 3:
            gep = body[0]
            require(self.IsInBounds(gep) and self.GetNumOperands(gep) == 2
                    and self.shape(self.GetGEPSourceElementType(gep)) == dict(kind="int", bits=8)
                    and self.GetOperand(gep, 0) == start)
            index = self.GetOperand(gep, 1)
            require(self.IsAConstantInt(index) and self.GetIntTypeWidth(self.TypeOf(index)) == 64
                    and self.ConstIntGetZExtValue(index) == 16)
            start = gep
        load, ret = body[-2:]
        require(self.shape(self.TypeOf(load)) == fp and self.GetOperand(load, 0) == start
                and self.GetAlignment(load) == 16 and not self.GetOrdering(load) and not self.GetVolatile(load)
                and self.GetNumOperands(ret) == 1 and self.GetOperand(ret, 0) == load)
        return dict(function=self.name(fn), offset=16 if len(body) == 3 else 0)

    def protected_signature(self, value, call=False):
        """Check both sides of each direct call. Opaque pointers can hide storage ABI attributes."""
        signature = (self.GetCalledFunctionType if call else self.GlobalGetValueType)(value)
        convention = (self.GetInstructionCallConv if call else self.GetFunctionCallConv)(value)
        if convention or self.IsFunctionVarArg(signature) or self.control_effects(value, call)["returns_twice"]:
            raise InventoryMismatch("sspstrong requires ordinary fixed C control")
        params = (c.c_void_p * self.CountParamTypes(signature))()
        self.GetParamTypes(signature, params)
        for slot, ty in enumerate((self.GetReturnType(signature), *params)):
            kind = self.GetTypeKind(ty)
            if not ((slot == 0 and kind == 0)
                    or (kind == 8 and 1 <= self.GetIntTypeWidth(ty) <= 64)
                    or (kind == 12 and self.GetPointerAddressSpace(ty) == 0)):
                raise InventoryMismatch("sspstrong requires scalar integer or AS0 pointer signatures")
            # Includes sret, byval, byref, inalloca and preallocated.
            if any(self.IsTypeAttribute(attr) for attr in self.slot_attributes(value, slot, call)):
                raise InventoryMismatch("sspstrong does not support typed ABI storage")
        return signature

    def protected_futex(self, inst, callee):
        """Recheck the parsed call independently of the imported operation."""
        def data(getter):
            size = c.c_size_t()
            value = getter(callee, c.byref(size))
            return c.string_at(value, size.value) if size.value else b""

        if (self.source_target != "x86_64-unknown-linux-gnu" or self.GetNumArgOperands(inst) != 5
                or self.GetNumOperandBundles(inst) or self.GetInlineAsmNeedsAlignedStack(callee)
                or not self.GetInlineAsmHasSideEffects(callee) or self.GetInlineAsmDialect(callee)
                or self.GetInlineAsmCanUnwind(callee) or self.GetTailCallKind(inst) not in (0, 1, 3)
                or self.GetInlineAsmFunctionType(callee) != self.protected_signature(inst, call=True)
                or data(self.GetInlineAsmAsmString) != b"syscall\n\t"
                or data(self.GetInlineAsmConstraintString) != FUTEX_CONSTRAINTS):
            return False
        values = [self.GetOperand(inst, i) for i in range(5)]
        args = [self.shape(self.TypeOf(v)) for v in values]
        i32, i64 = dict(kind="int", bits=32), dict(kind="int", bits=64)
        return (self.shape(self.TypeOf(inst)) == i64 and args[:4] == [i64, i64, i32, i32]
                and args[4] in (i32, i64) and self.IsAConstantInt(values[0])
                and self.ConstIntGetZExtValue(values[0]) == 202
                and self.IsAConstantInt(values[4]) and self.ConstIntGetZExtValue(values[4]) == 0)

    def futex_inputs(self, function, call, positions, params, values):
        """Bind direct address and mode producers where present. Other SSA
        inputs retain their ordinary identity without a producer claim."""
        if (self.source_data_layout != X86_LINUX_DATA_LAYOUT or self.source_abi_witness(function) not in (None, X86_BASELINE_ABI)
                or not self.protected_futex(call, self.GetCalledValue(call))):
            raise InventoryMismatch("unsupported source x86 futex ABI")
        rows = []
        def record(inst, op):
            rows.append(dict(**positions[inst], result=values[inst], type=self.shape(self.TypeOf(inst)), operation=op))
        address, mode = (self.GetOperand(call, index) for index in (1, 2))
        if address in positions and self.GetInstructionOpcode(address) == 39:
            pointer = self.GetOperand(address, 0)
            if pointer in params:
                record(address, dict(op="cast", kind="ptr_to_int", value=self.operand(pointer, values)))
        # Clang also emits xor(and(formal, mask), op). Bind this short
        # integer chain only if the source actually contains it.
        chain = []
        for code, kind in ((25, "xor"), (23, "and")):
            if mode not in positions or self.GetInstructionOpcode(mode) != code:
                break
            left, right = (self.GetOperand(mode, i) for i in (0, 1))
            if not self.IsAConstantInt(right):
                break
            chain.append((mode, dict(op="binary", kind=kind, flags=[], lhs=self.operand(left, values),
                                     rhs=self.operand(right, values))))
            mode = left
        if mode in params:
            for inst, op in chain:
                record(inst, op)
        return sorted(rows, key=lambda row: (row["block"], row["source_instruction"]))

    def record_callback_source(self, function, call, positions, values, blocks, cet, tp_read):
        """Recover the complete callback block from original LLVM SSA."""
        def require(ok):
            if not ok:
                name = "x86" if self.source_target.startswith("x86_64-") else "Linux"
                raise InventoryMismatch(f"unsupported protected {name} record callback")

        nounwind = self.GetEnumAttributeKindForName(b"nounwind", 8)
        require(any(self.IsEnumAttribute(a) and self.GetEnumAttributeKind(a) == nounwind
                    and self.GetEnumAttributeValue(a) == 0 for a in self.slot_attributes(function, 0xffffffff, False)))
        pointer = dict(kind="pointer", address_space=0)
        signature = dict(kind="function", params=[pointer], result=dict(kind="void"), variadic=False)
        if self.source_target in ("aarch64-unknown-linux-gnu", "riscv64-unknown-linux-gnu"):
            # This exact register intrinsic was checked in thread_pointer_source.
            require(not cet and tp_read is not None and self.GetFirstInstruction(blocks[0]) == tp_read)
        else:
            require(cet and self.source_target == "x86_64-unknown-linux-gnu"
                    and self.source_data_layout == X86_LINUX_DATA_LAYOUT
                    and self.source_abi_witness(function) in (None, X86_BASELINE_ABI))
        require(self.strict_fp(function) and self.control_effects(function) == {"returns_twice":False}
                and self.shape(self.GlobalGetValueType(function)) == dict(signature, params=[pointer, pointer])
                and self.shape(self.protected_signature(call, call=True)) == signature
                and self.GetTailCallKind(call) == 1 and not self.GetNumOperandBundles(call))
        for slot, names in ((0, []), (1, [b"noundef"]), (0xffffffff, [b"nounwind", b"strictfp"])):
            attrs = self.slot_attributes(call, slot, True)
            require(all(self.IsEnumAttribute(a) and not self.GetEnumAttributeValue(a) for a in attrs)
                    and sorted(self.GetEnumAttributeKind(a) for a in attrs)
                    == sorted(self.GetEnumAttributeKindForName(n, len(n)) for n in names))
        position = positions[call]
        body = blocks[position["block"]]
        rows = list(self.sequence(self.GetFirstInstruction, self.GetNextInstruction, body))
        require(position["source_instruction"] == 3 and
                [self.GetInstructionOpcode(v) for v in rows] == [27, 29, 27, 45, 29, 27, 42, 2])
        callee, address, argument, _, link, following, test, branch = rows
        for i, row in enumerate(rows):
            names = (b"dbg", b"tbaa") if i in (0, 2, 5) else (b"dbg", b"llvm.loop") if i == 7 else (b"dbg",)
            allowed = {self.GetMDKindIDInContext(self.context, name, len(name)) for name in names}
            size = c.c_size_t()
            entries = self.InstructionGetAllMetadataOtherThanDebugLoc(row, c.byref(size))
            try:
                require(all(self.ValueMetadataEntriesGetKind(entries, i) in allowed for i in range(size.value)))
            finally:
                if entries:
                    self.DisposeValueMetadataEntries(entries)
        record = self.GetOperand(callee, 0)
        require(record in positions and self.GetInstructionOpcode(record) == 44 and self.CountIncoming(record) == 2
                and positions[record]["source_instruction"] == 0 and self.GetCalledValue(call) == callee
                and self.GetOperand(call, 0) == argument)
        for inst, parent in ((callee, record), (argument, address), (following, link)):
            require(self.GetOperand(inst, 0) == parent and self.shape(self.TypeOf(inst)) == pointer
                    and not self.GetVolatile(inst) and not self.GetOrdering(inst) and self.GetAlignment(inst) == 8)
        for gep, at in ((address, 8), (link, 24)):
            require(self.GetNumOperands(gep) == 2 and self.GetOperand(gep, 0) == record
                    and self.shape(self.GetGEPSourceElementType(gep)) == dict(kind="int", bits=8)
                    and self.GEPGetNoWrapFlags(gep) == 7 and self.printed(self.GetOperand(gep, 1)) == f"i64 {at}")
        header = positions[record]["block"]
        incoming = [dict(block=blocks.index(self.GetIncomingBlock(record, i)),
                         value=self.operand(self.GetIncomingValue(record, i), values)) for i in range(2)]
        require(header != position["block"] and self.shape(self.TypeOf(record)) == pointer
                and all(edge["value"]["kind"] == "value" for edge in incoming)
                and incoming[0]["block"] != incoming[1]["block"]
                and dict(block=position["block"], value=dict(kind="value", id=values[following])) in incoming
                and self.GetICmpPredicate(test) == 32 and not self.GetICmpSameSign(test)
                and self.GetOperand(test, 0) == following and self.IsAConstantPointerNull(self.GetOperand(test, 1))
                and self.GetNumSuccessors(branch) == 2 and self.GetCondition(branch) == test
                and self.GetSuccessor(branch, 1) == blocks[header]
                and self.GetSuccessor(branch, 0) not in (blocks[header], body))
        profile = self.source_target.partition("-")[0] + "_linux_record_callback_v1"
        site = dict(profile=profile, site=dict(function=self.name(function), **position),
                    instruction=3, record=values[record], callee=values[callee], argument_address=values[address],
                    argument=values[argument], next_address=values[link], next=values[following])
        edges = dict(header=header, exit=blocks.index(self.GetSuccessor(branch, 0)), incoming=incoming,
                     condition=values[test])
        return site, edges

    def sigmask_source(self, function, positions, values, blocks, guard):
        """Bind the guarded LP64 mask filter, raw operation and error return from LLVM-C."""
        def require(ok):
            if not ok:
                raise InventoryMismatch("unsupported guarded signal mask SSA or ABI")

        arch = self.source_target.partition("-")[0]
        asm, constraints, widths, number, _ = SIGMASK_CALLS[arch]
        if arch == "x86_64":
            require(self.source_abi_witness(function) == X86_BASELINE_ABI)
        else:
            self.linux_register_profile(function, require)
        ptr, i32, i64 = dict(kind="pointer", address_space=0), dict(kind="int", bits=32), dict(kind="int", bits=64)
        extension = ["signext"] if arch == "riscv64" else []
        require(self.strict_fp(function) and self.shape(self.GlobalGetValueType(function)) == dict(
            kind="function", params=[i32, ptr, ptr], result=i32, variadic=False)
            and self.extension_vectors(function) == dict(params=[extension, [], []], result=extension))
        require(len(blocks) == 4)
        how, requested, previous = list(values)[:3]
        groups = [[inst for inst, loc in positions.items() if loc["block"] == i] for i in range(len(blocks))]
        casts = {"x86_64": [39, 39], "aarch64": [39, 39, 32], "riscv64": [32, 39, 39]}[arch]
        require([[self.GetInstructionOpcode(v) for v in row] for row in groups] == [
            [26, 45, 42, 2], [27, 23, 42, 2], [45, 27, 23, 28, 2], [44, *casts, 45, 30, 42, 10, 46, 45, 1]])
        slot, start, null, first = groups[0]
        word, mask, clear, second = groups[1]
        copy, local, filtered, store, done = groups[2]
        selected, *conversions, raw, status, failed, negated, result, end, ret = groups[3]
        require(self.shape(self.GetAllocatedType(slot)) == dict(kind="struct", packed=False,
                fields=[dict(kind="array", len=16, element=i64)]))
        graph = [dict(id=i, instructions=[]) for i in range(len(blocks))]

        def operand(value):
            return self.operand(value, values)

        def row(inst, op, **fields):
            location = positions[inst]
            block = graph[location["block"]]
            require(len(block["instructions"]) == location["source_instruction"])
            operation = dict(op=op, **fields)
            if op in ("branch", "jump", "return"):
                block["terminator"] = operation
            else:
                value = dict(id=values[inst], ty=self.shape(self.TypeOf(inst))) if inst in values else None
                block["instructions"].append(dict(result=value, operation=operation))

        def call(inst, name, count):
            target = self.GetCalledValue(inst)
            require(not self.GetTailCallKind(inst) and not self.GetNumOperandBundles(inst)
                    and not self.GetPointerAddressSpace(self.TypeOf(target))
                    and self.GetNumArgOperands(inst) == count
                    and not self.GetMetadata(inst, self.GetMDKindIDInContext(self.context, b"callees", 7))
                    and not any(self.control_effects(inst, call=True).values()))
            signature = self.protected_signature(inst, call=True)
            if name:
                require(self.IsAFunction(target) and self.name(target) == name and self.GetIntrinsicID(target)
                        and self.GlobalGetValueType(target) == signature)
            else:
                require(self.IsAInlineAsm(target) and self.GetInlineAsmFunctionType(target) == signature)
            return [self.GetOperand(inst, i) for i in range(count)]

        def marker(inst, finish):
            name = "llvm.lifetime.end.p0" if finish else "llvm.lifetime.start.p0"
            require(call(inst, name, 1) == [slot])
            row(inst, "lifetime", pointer=operand(slot), end=finish)

        def branch(inst, condition, yes, no):
            require(self.GetNumSuccessors(inst) == 2 and self.GetCondition(inst) == condition
                    and self.GetSuccessor(inst, 0) == blocks[yes] and self.GetSuccessor(inst, 1) == blocks[no])
            row(inst, "branch", condition=operand(condition), on_true=yes, on_false=no)

        def memory(inst, pointer):
            require(not self.GetVolatile(inst) and not self.GetOrdering(inst) and self.GetAlignment(inst) == 8)
            if inst == store:
                require(self.GetOperand(inst, 0) == filtered and self.GetOperand(inst, 1) == pointer)
                row(inst, "store", pointer=operand(pointer), value=operand(filtered), alignment=8, volatile=False)
            else:
                require(self.GetOperand(inst, 0) == pointer and self.shape(self.TypeOf(inst)) == i64)
                row(inst, "load", pointer=operand(pointer), alignment=8, volatile=False)

        def compare(inst, left, predicate, right):
            a, b = self.GetOperand(inst, 0), self.GetOperand(inst, 1)
            require(a == left and self.GetICmpPredicate(inst) == {"eq": 32, "ugt": 34}[predicate]
                    and not self.GetICmpSameSign(inst) and self.printed(b) == right)
            row(inst, "i_cmp", predicate=predicate, lhs=operand(a), rhs=operand(b))

        def bit_and(inst, load, literal):
            a, b = self.GetOperand(inst, 0), self.GetOperand(inst, 1)
            require(a == load and self.printed(b) == literal)
            row(inst, "binary", kind="and", lhs=operand(a), rhs=operand(b), flags=[])

        row(slot, "alloca", size=guard["bytes"], alignment=guard["alignment"])
        marker(start, False)
        compare(null, requested, "eq", "ptr null")
        branch(first, null, 3, 1)
        memory(word, requested)
        bit_and(mask, word, "i64 6442450944")
        compare(clear, mask, "eq", "i64 0")
        branch(second, clear, 3, 2)
        dst, src, size, volatile = call(copy, "llvm.memcpy.p0.p0.i64", 4)
        require(dst == slot and src == requested and self.printed(size) == "i64 128"
                and self.printed(volatile) == "i1 false")
        for index in (1, 2):
            alignment = [self.GetEnumAttributeValue(a) for a in self.slot_attributes(copy, index, True)
                         if self.IsEnumAttribute(a) and self.GetEnumAttributeKind(a)
                         == self.GetEnumAttributeKindForName(b"align", 5)]
            require(alignment == [8])
        row(copy, "memory_copy", destination=operand(dst), source=operand(src), length=operand(size),
            destination_alignment=8, source_alignment=8, volatile=False, allow_overlap=False)
        memory(local, slot)
        bit_and(filtered, local, "i64 -6442450945")
        memory(store, slot)
        require(self.GetNumSuccessors(done) == 1 and self.GetSuccessor(done, 0) == blocks[3])
        row(done, "jump", target=3)
        incoming = [dict(block=blocks.index(self.GetIncomingBlock(selected, i)),
                         value=operand(self.GetIncomingValue(selected, i))) for i in range(self.CountIncoming(selected))]
        require(len(incoming) == 3 and {edge["block"]: edge["value"] for edge in incoming} ==
                {0: dict(kind="null", type=ptr), 1: operand(requested), 2: operand(slot)})
        row(selected, "phi", incoming=incoming)
        producers = {}
        for inst in conversions:
            value = self.GetOperand(inst, 0)
            require(value in (selected, previous, how) and self.shape(self.TypeOf(inst)) == i64)
            producers[value] = inst
            row(inst, "cast", kind="s_ext" if value == how else "ptr_to_int", value=operand(value))
        args = call(raw, None, 5)
        site = self.linux_syscall_site(raw, self.GetCalledValue(raw), self.name(function), 3,
                                       positions[raw]["source_instruction"], values)
        require(site["assembly"] == list(asm) and site["constraints"] == list(constraints)
                and site["signature"]["params"] == [dict(kind="int", bits=w) for w in widths]
                and site.get("srcloc") and site["result_type"] == i64 and site["side_effects"] and not site["dialect"]
                and not site["align_stack"] and not site["can_unwind"] and not site.get("constant_ranges")
                and site["attributes"] == [dict(index=0xffffffff, name=n, value=0) for n in ("nounwind", "strictfp")])
        nr, mode, new, old, length = (args[i] for i in sigmask_order(arch))
        require(self.printed(nr) == f"i64 {number}" and self.IsAConstantInt(length)
                and self.ConstIntGetZExtValue(length) == 8 and new == producers.get(selected)
                and old == producers.get(previous) and mode == (how if arch == "x86_64" else producers.get(how)))
        # check_linux_syscall_sites separately compares the complete original witness.
        row(raw, "linux_syscall", number=operand(nr), arguments=list(map(operand, (mode, new, old, length))))
        require(self.GetOperand(status, 0) == raw and self.shape(self.TypeOf(status)) == i32
                and not self.GetNUW(status) and not self.GetNSW(status))
        row(status, "cast", kind="trunc", value=operand(raw))
        compare(failed, status, "ugt", "i32 -4096")
        zero = self.GetOperand(negated, 0)
        require(self.printed(zero) == "i32 0" and self.GetOperand(negated, 1) == status
                and self.GetNSW(negated) and not self.GetNUW(negated))
        row(negated, "binary", kind="sub", lhs=operand(zero), rhs=operand(status), flags=["nsw"])
        require([self.GetOperand(result, i) for i in range(3)] == [failed, negated, zero])
        row(result, "select", condition=operand(failed), on_true=operand(negated), on_false=operand(zero))
        marker(end, True)
        require(self.GetNumOperands(ret) == 1 and self.GetOperand(ret, 0) == result)
        row(ret, "return", value=operand(result))
        return graph

    def fixed_guard_source(self, module, function, positions, values, blocks):
        """Read allocation, lifetime, exposed arguments and return edges from LLVM-C."""
        def require(ok):
            if not ok:
                raise InventoryMismatch("unsupported fixed stack guard source")

        self.check_linux_lp64(module, fixed_guard=True)
        length = c.c_size_t()
        ptr = self.GetModuleInlineAsm(module, c.byref(length))
        require(length.value and not self.GetFirstGlobal(module))
        program = symbol_program(c.string_at(ptr, length.value), fixed_guard=True)
        lifetimes = ("llvm.lifetime.start.p0", "llvm.lifetime.end.p0")
        mask = program["profile"] == "versioned_aliases_v1"
        allowed = (*lifetimes, "llvm.memcpy.p0.p0.i64") if mask else lifetimes
        if mask:
            # versioned_alias_source has already checked the alias chain and
            # two .symver statements. Nothing else may introduce a definition.
            require(sum(1 for _ in self.sequence(self.GetFirstGlobalAlias, self.GetNextGlobalAlias, module)) == 2)
        else:
            require(not self.GetFirstGlobalAlias(module))
        forbidden = {"__stack_chk_guard", "__stack_chk_fail", "__stack_chk_fail_local"}
        forbidden.update(row["operation"]["alias"] for row in program["statements"]
                         if row["operation"]["kind"] == "assign")
        for fn in self.sequence(self.GetFirstFunction, self.GetNextFunction, module):
            name = self.name(fn)
            for attr in self.slot_attributes(fn, 0xffffffff, False):
                if self.IsStringAttribute(attr):
                    n = c.c_uint()
                    key = self.GetStringAttributeKind(attr, c.byref(n))
                    require(not c.string_at(key, n.value).startswith((b"stack-protector-guard", b"stack-guard")))
            require(not self.GetLinkage(fn) and not self.GetComdat(fn)
                    and bool(self.GetFirstBasicBlock(fn)) == (fn == function)
                    and not any(self.control_effects(fn).values()) and name not in forbidden
                    and ((name in allowed and self.GetIntrinsicID(fn))
                         or (version_identifier(name) and not self.GetIntrinsicID(fn) and (not mask or fn == function))))
            self.protected_signature(fn)
        slot = next(iter(positions))
        count, allocated = self.GetOperand(slot, 0), self.GetAllocatedType(slot)
        require(self.IsAConstantInt(count) and self.GetIntTypeWidth(self.TypeOf(count)) <= 64
                and self.TypeIsSized(allocated) and self.GetAlignment(slot) == 8
                and not self.GetPointerAddressSpace(self.TypeOf(slot))
                and not re.search(r"\balloca\s+(inalloca|swifterror)\b", self.printed(slot)))
        self.shape(allocated)
        size = self.ABISizeOfType(self.layout, allocated) * self.ConstIntGetZExtValue(count)
        require(0 < size < 2**64 and not size % 8)
        guard = dict(profile="linux_glibc_fixed_v1", allocation=values[slot], bytes=size, alignment=8)
        if mask:
            require(size == 128 and self.ConstIntGetZExtValue(count) == 1)
            graph = self.sigmask_source(function, positions, values, blocks, guard)
            return guard, dict(program=program, sigmask_blocks=graph)
        flow, markers, returns, exposed = [[] for _ in blocks], [], [], []
        for inst, site in positions.items():
            block, ix, op = site["block"], site["source_instruction"], self.GetInstructionOpcode(inst)
            if inst == slot:
                event = "alloca"
            elif op == 1:
                returns.append((block, ix))
                event = "return"
            elif op == 2:
                event = [blocks.index(self.GetSuccessor(inst, i)) for i in range(self.GetNumSuccessors(inst))]
            elif op in (42, 44):
                event = "i_cmp" if op == 42 else "phi"
            elif op == 45:
                callee = self.GetCalledValue(inst)
                require(self.IsAFunction(callee) and not self.GetFirstBasicBlock(callee)
                        and not self.GetPointerAddressSpace(self.TypeOf(callee))
                        and self.protected_signature(inst, call=True) == self.GlobalGetValueType(callee)
                        and not self.GetTailCallKind(inst) and not self.GetNumOperandBundles(inst)
                        and not self.GetMetadata(inst, self.GetMDKindIDInContext(self.context, b"callees", 7))
                        and not any(self.control_effects(inst, call=True).values()))
                args = [self.GetOperand(inst, n) for n in range(self.GetNumArgOperands(inst))]
                name = self.name(callee)
                if name in lifetimes:
                    require(args == [slot] and self.shape(self.GetCalledFunctionType(inst)) == dict(
                        kind="function", params=[dict(kind="pointer", address_space=0)],
                        result=dict(kind="void"), variadic=False))
                    event = "lifetime"
                    markers.append((block, ix, name))
                else:
                    event = "call"
                    exposed.extend((block, ix, n) for n, arg in enumerate(args) if arg == slot)
            else:
                raise InventoryMismatch("unsupported fixed stack guard opcode")
            flow[block].append(event)
        require(exposed and len(returns) == 1 and markers == [
            (0, 1, lifetimes[0]), (returns[0][0], returns[0][1] - 1, lifetimes[1])])
        return guard, dict(program=program, flow=flow, exposed=exposed)

    def stack_policy(self, function, instructions, call=False, *, registers=(), record_context=None):
        requirements, sizes = [], []
        for attr in self.slot_attributes(function, 0xffffffff, call):
            if self.IsEnumAttribute(attr):
                key = self.protection_kinds.get(self.GetEnumAttributeKind(attr))
                if key == b"nocf_check" or (call and key):
                    raise InventoryMismatch("unsupported protection override on function or call")
                if key:
                    requirements.append((key, self.GetEnumAttributeValue(attr)))
            if self.IsStringAttribute(attr):
                n = c.c_uint()
                ptr = self.GetStringAttributeKind(attr, c.byref(n))
                key = c.string_at(ptr, n.value)
                if key in self.protection_kinds.values():
                    raise InventoryMismatch("unsupported string protection override")
                if key == b"stack-protector-buffer-size":
                    ptr = self.GetStringAttributeValue(attr, c.byref(n))
                    sizes.append(c.string_at(ptr, n.value))
        if not requirements:
            return None
        if (requirements != [(b"sspstrong", 0)] or len(sizes) != 1
                or not re.fullmatch(rb"[1-9][0-9]{0,9}", sizes[0]) or int(sizes[0]) >= 2**32
                or self.source_target not in {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
                                              "riscv64-unknown-linux-gnu"}
                or not self.GetFirstBasicBlock(function) or self.HasPersonalityFn(function)
                or self.GetPointerAddressSpace(self.TypeOf(function))):
            raise InventoryMismatch("unsupported original stack protection requirement")
        self.protected_signature(function)
        if instructions and self.IsAAllocaInst(next(iter(instructions))):
            if sizes != [b"8"] or not record_context:
                raise InventoryMismatch("fixed stack guard requires buffer size 8")
            output, values, blocks, _, _, module = record_context
            guard, output["fixed_stack_guard"] = self.fixed_guard_source(module, function, instructions, values, blocks)
            return dict(function=self.name(function), kind="sspstrong", buffer_size=8, guard=guard)
        for inst in instructions:
            opcode = self.GetInstructionOpcode(inst)
            if self.IsAAllocaInst(inst) or opcode in (4, 5, 67):
                raise InventoryMismatch("unsupported sspstrong storage or transfer")
            if opcode == 45:
                if inst in registers:  # Exact register contract already checked.
                    continue
                callee = self.GetCalledValue(inst)
                if self.IsAInstruction(callee) and record_context:
                    output, values, blocks, cet, tp_read, _ = record_context
                    if "x86_record_callbacks" in output or "linux_record_callbacks" in output or sizes != [b"8"]:
                        name = "x86" if self.source_target.startswith("x86_64-") else "Linux"
                        raise InventoryMismatch(f"unexpected protected {name} record callback")
                    site, edges = self.record_callback_source(function, inst, instructions, values, blocks, cet, tp_read)
                    prefix = "x86" if self.source_target == "x86_64-unknown-linux-gnu" else "linux"
                    output[prefix + "_record_callbacks"] = [site]
                    output[prefix + "_record_callback_edges"] = edges
                    continue
                if self.IsAInlineAsm(callee) and self.protected_futex(inst, callee):
                    continue
                if (not self.IsAFunction(callee) or self.GetPointerAddressSpace(self.TypeOf(callee))
                        or self.GetNumOperandBundles(inst)
                        or self.protected_signature(inst, call=True) != self.protected_signature(callee)):
                    raise InventoryMismatch("sspstrong requires matching direct C calls")
                intrinsic = self.GetIntrinsicID(callee)
                if intrinsic:
                    if self.name(callee) == "llvm.frameaddress.p0":
                        # The dedicated shape check runs on the complete function.
                        continue
                    if self.name(callee) == "llvm.threadlocal.address.p0":
                        family = b"llvm.threadlocal.address"
                        pointer = dict(kind="pointer", address_space=0)
                        expected = dict(kind="function", params=[pointer], result=pointer, variadic=False)
                        if (intrinsic != self.LookupIntrinsicID(family, len(family))
                                or self.GetLinkage(callee) or self.GetFirstBasicBlock(callee)
                                or self.GetNumArgOperands(inst) != 1
                                or not self.IsAGlobalVariable(self.GetOperand(inst, 0))
                                or not self.IsThreadLocal(self.GetOperand(inst, 0))
                                or self.shape(self.GetCalledFunctionType(inst)) != expected):
                            raise InventoryMismatch("wrong sspstrong TLS intrinsic or global")
                        continue
                    # Identify this register-only operation independently by
                    # LLVM family and full overload, including in cold blocks.
                    match = re.fullmatch(r"(llvm\.[su](?:min|max))\.i([1-9][0-9]?)", self.name(callee))
                    if not match or self.GetLinkage(callee) or self.GetFirstBasicBlock(callee):
                        raise InventoryMismatch("unsupported intrinsic in sspstrong definition")
                    family = match[1].encode()
                    scalar = dict(kind="int", bits=int(match[2]))
                    expected = dict(kind="function", params=[scalar, scalar], result=scalar, variadic=False)
                    if (intrinsic != self.LookupIntrinsicID(family, len(family))
                            or self.shape(self.GetCalledFunctionType(inst)) != expected):
                        raise InventoryMismatch("wrong sspstrong min/max intrinsic identity or signature")
        return dict(function=self.name(function), kind="sspstrong", buffer_size=int(sizes[0]))

    def source_abi_witness(self, function):
        count = self.GetAttributeCountAtIndex(function, 0xffffffff)
        attributes = (c.c_void_p * count)()
        self.GetAttributesAtIndex(function, 0xffffffff, attributes)
        witness = {}
        for attribute in attributes:
            if self.IsStringAttribute(attribute):
                length = c.c_uint()
                pointer = self.GetStringAttributeKind(attribute, c.byref(length))
                key = c.string_at(pointer, length.value).decode()
                if key in {"target-cpu", "target-features"}:
                    field = key.replace("-", "_")
                    if field in witness:
                        raise InventoryMismatch("ambiguous original source ABI witness")
                    pointer = self.GetStringAttributeValue(attribute, c.byref(length))
                    witness[field] = c.string_at(pointer, length.value).decode()
        return witness or None

    def call_return_alignment(self, instruction):
        count = self.GetCallSiteAttributeCount(instruction, 0)
        attributes = (c.c_void_p * count)()
        self.GetCallSiteAttributes(instruction, 0, attributes)
        kind = self.GetEnumAttributeKindForName(b"align", 5)
        alignments = [self.GetEnumAttributeValue(attribute) for attribute in attributes
                      if self.IsEnumAttribute(attribute) and self.GetEnumAttributeKind(attribute) == kind]
        if len(alignments) > 1:
            raise InventoryMismatch("ambiguous original intrinsic return alignment")
        return alignments[0] if alignments else None

    def operand(self, value, values, *, transport=False):
        ty = self.shape(self.TypeOf(value), transport=transport)
        if value in values:
            return {"kind": "value", "id": values[value]}
        if self.IsAConstantInt(value):
            return {"kind": "int", "type": ty, "bits": str(self.integer(value) % (1 << ty["bits"]))}
        if self.IsAConstantPointerNull(value):
            return {"kind": "null", "type": ty}
        if self.IsAUndefValue(value) or self.IsAPoisonValue(value):
            # LLVM PoisonValue is also an UndefValue subclass: test the more
            # specific predicate first, preserving the original distinction.
            return {"kind": "poison" if self.IsAPoisonValue(value) else "undef", "type": ty}
        if ty["kind"] in {"struct", "array", "vector"}:
            if self.IsAConstantAggregateZero(value):
                return {"kind": "aggregate_zero", "type": ty}
            if ty["kind"] == "vector" and ty["element"]["kind"] != "int":
                raise InventoryMismatch("explicit pointer or floating vector lanes require separate literal support")
            llvm_type = self.TypeOf(value)
            if ty["kind"] == "struct":
                children = (c.c_void_p * self.CountStructElementTypes(llvm_type))()
                self.GetStructElementTypes(llvm_type, children)
                children = enumerate(children)
            else:
                element = self.GetElementType(llvm_type)
                children = ((index, element) for index in range(ty["len"]))
            elements = []
            for index, element_type in children:
                if index > 0xffffffff:
                    raise InventoryMismatch("independent aggregate lane index exceeds C API unsigned range")
                lane = self.GetAggregateElement(value, index)
                if not lane or self.TypeOf(lane) != element_type:
                    raise InventoryMismatch("independent aggregate/vector literal requires exact typed lanes")
                elements.append(self.operand(lane, values))
            return {"kind": "aggregate", "type": ty, "elements": elements}
        if self.IsAConstantExpr(value) and self.GetConstOpcode(value) == 39:
            return self.constant_pointer_integer(value, values)
        block = self.code_address(value)
        if block is not None:
            return {"kind": "block_address", "type": ty, **block}
        if self.IsAGlobalVariable(value) or self.IsAFunction(value) or self.IsAGlobalAlias(value):
            return {"kind": "symbol", "name": self.name(value), "type": ty}
        if self.IsAConstantExpr(value) and self.GetConstOpcode(value) in (29, 41):
            name, offset = self.address(value)
            offset = (offset + (1 << 63)) % (1 << 64) - (1 << 63)
            return ({"kind": "symbol", "name": name, "type": ty} if offset == 0 else
                    {"kind": "symbol_offset", "name": name, "type": ty, "addend": offset})
        if self.IsAConstantExpr(value) and self.GetConstOpcode(value) == 40:
            integer = self.GetOperand(value, 0)
            return {"kind": "pointer_bits", "type": ty,
                    "bits": str(self.integer(integer) % (1 << self.GetIntTypeWidth(self.TypeOf(integer))))}
        if ty["kind"] == "float":
            integer = self.ConstBitCast(value, self.IntTypeInContext(self.context, ty["bits"]))
            return {"kind": "float", "type": ty, "bits": str(self.integer(integer) % (1 << ty["bits"]))}
        if ty["kind"] == "metadata":
            result = {"kind": "compiler_metadata", "printed_sha256": hashlib.sha256(self.printed(value).encode()).hexdigest()}
            metadata = self.ValueAsMetadata(value)
            if metadata and self.GetMetadataKind(metadata) == 0:
                length = c.c_uint()
                raw = self.GetMDString(value, c.byref(length))
                if not raw and length.value:
                    raise InventoryMismatch("actual MDString has no byte storage")
                result["mdstring_bytes"] = list(c.string_at(raw, length.value)) if length.value else []
            return result
        raise InventoryMismatch("independent inventory has no intrinsic operand mapping")

    def constant_pointer_integer(self, value, values):
        """Independent actual C API scalar constant conversion reconstruction."""
        if (not self.IsAConstantExpr(value) or self.GetConstOpcode(value) != 39
                or self.GetNumOperands(value) != 1
                or self.GetTypeKind(self.TypeOf(value)) != 8):
            raise InventoryMismatch("constant ptrtoint inventory requires one pointer and integer result")
        width = self.GetIntTypeWidth(self.TypeOf(value))
        if not (1 <= width <= 64 or width == 128):
            raise InventoryMismatch("constant ptrtoint inventory requires a supported integer width")
        child = self.GetOperand(value, 0)
        ty = self.TypeOf(child)
        layout = self.source_data_layout
        if (self.GetTypeKind(ty) != 12 or self.GetPointerAddressSpace(ty) != 0
                or self.ABISizeOfType(self.layout, ty) != 8 or not layout.startswith("e")):
            raise InventoryMismatch("constant ptrtoint inventory requires integral little-endian AS0 64-bit pointers")
        for piece in layout.split("-"):
            if piece.startswith(("p:", "p0:")):
                numbers = piece.split(":")
                if numbers[1] != "64" or (len(numbers) >= 5 and numbers[4] != "64"):
                    raise InventoryMismatch("constant ptrtoint inventory pointer/index width mismatch")
            if piece.startswith("ni:") and "0" in piece.split(":")[1:]:
                raise InventoryMismatch("constant ptrtoint inventory requires integral pointers")
            if piece[:1] in {"A", "P", "G"} and piece[1:] != "0":
                raise InventoryMismatch("constant ptrtoint inventory requires default address spaces")
        return {"kind": "pointer_to_integer", "type": self.shape(self.TypeOf(value)),
                "pointer": self.operand(child, values)}

    def instruction_constant_pointer_integers(self, instruction, values, blocks):
        """Exact typed tree, SSA owner/edge/field path and ordered use sites.

        This primitive proof supplements dependency and full fresh body equality;
        it does not replace the latter with an instruction-count approximation.
        Unknown expression-bearing contexts fail closed rather than omit a site.
        """
        def leaves(value, path):
            if value in values:
                return []
            if self.IsAConstantExpr(value):
                if self.GetConstOpcode(value) == 39:
                    return [{"path": path, "value": self.constant_pointer_integer(value, values)}]
                if any(leaves(self.GetOperand(value, i), []) for i in range(self.GetNumOperands(value))):
                    raise InventoryMismatch("unmapped enclosing constant ptrtoint expression")
                return []
            kind = self.GetTypeKind(self.TypeOf(value))
            if kind in (10, 11, 13) and not (self.IsAConstantAggregateZero(value)
                    or self.IsAUndefValue(value) or self.IsAPoisonValue(value)):
                ty = self.TypeOf(value)
                count = self.CountStructElementTypes(ty) if kind == 10 else (self.GetVectorSize(ty) if kind == 13 else self.GetArrayLength2(ty))
                output = []
                for index in range(count):
                    if index > 0xffffffff:
                        raise InventoryMismatch("constant ptrtoint aggregate C API index overflow")
                    item = self.GetAggregateElement(value, index)
                    if not item:
                        raise InventoryMismatch("constant ptrtoint aggregate element absent")
                    found = leaves(item, path + ["elements", index])
                    if kind == 13 and found:
                        raise InventoryMismatch("symbolic constant ptrtoint packed-vector lanes are unsupported")
                    output.extend(found)
                return output
            return []
        direct = [leaves(self.GetOperand(instruction, i), []) for i in range(self.GetNumOperands(instruction))]
        if not any(direct):
            return None
        opcode = self.GetInstructionOpcode(instruction)
        fields = {1: ("return", ["value"]), 3: ("switch", ["value"]),
                  27: ("load", ["pointer"]), 28: ("store", ["value", "pointer"]),
                  29: ("gep", ["base"]), 42: ("i_cmp", ["lhs", "rhs"]),
                  46: ("select", ["condition", "on_true", "on_false"]),
                  53: ("extract_value", ["aggregate"]), 54: ("insert_value", ["aggregate", "value"]),
                  68: ("freeze", ["value"])}
        if opcode == 2 and self.GetNumSuccessors(instruction) == 2:
            fields[2] = ("branch", ["condition"])
        if opcode in (8, 10, 12, 14, 15, 17, 18, 20, 21, 22, 23, 24, 25):
            fields[opcode] = ("binary", ["lhs", "rhs"])
        if opcode in (30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 60):
            fields[opcode] = ("cast", ["value"])
        if opcode == 44:
            found, predecessors = [], {}
            for index in range(self.CountIncoming(instruction)):
                block = blocks.index(self.GetIncomingBlock(instruction, index))
                if block not in predecessors:
                    predecessors[block] = len(predecessors)
                    found.extend(leaves(self.GetIncomingValue(instruction, index), ["incoming", predecessors[block], "value"]))
            return "phi", found
        if opcode in (5, 45):
            callee = self.GetCalledValue(instruction)
            if self.IsAFunction(callee) and self.GetIntrinsicID(callee):
                raise InventoryMismatch("constant ptrtoint intrinsic-graph arguments require a separate exact mapping")
            if self.IsAInlineAsm(callee):
                if opcode != 45:
                    raise InventoryMismatch("constant ptrtoint InlineAsm only supports owned raw call")
                found = leaves(self.GetOperand(instruction, 0), ["number"])
                for index in range(1, self.GetNumArgOperands(instruction)):
                    found.extend(leaves(self.GetOperand(instruction, index), ["arguments", index-1]))
                return "linux_syscall", found
            found = leaves(callee, ["callee"])
            for index in range(self.GetNumArgOperands(instruction)):
                found.extend(leaves(self.GetOperand(instruction, index), ["args", index]))
            return ("invoke" if opcode == 5 else "call"), found
        if opcode not in fields:
            raise InventoryMismatch(f"unmapped constant ptrtoint instruction context {opcode}")
        operation, names = fields[opcode]
        found = []
        for index, group in enumerate(direct):
            if group:
                if index >= len(names):
                    raise InventoryMismatch("unmapped constant ptrtoint operand role")
                found.extend({"path": [names[index], *item["path"]], "value": item["value"]} for item in group)
        return operation, found

    def contract(self, value):
        # The producer/core already admit this exact public LLVM linkage only
        # on optional declarations. Keep original linkage, type, storage and
        # visibility; do not confuse it with a weak definition or a provider.
        actual_linkage = self.GetLinkage(value)
        if actual_linkage == 12:
            declaration = ((self.IsAFunction(value) and not self.GetFirstBasicBlock(value)
                            and not self.GetIntrinsicID(value) and not self.name(value).startswith("llvm."))
                           or (self.IsAGlobalVariable(value) and not self.GetInitializer(value)
                               and not self.IsThreadLocal(value)))
            if not declaration:
                raise InventoryMismatch("extern_weak source inventory requires an ordinary nonTLS declaration")
        linkage = {0: "external", 2: "linkonce", 3: "linkonce_odr", 5: "weak", 6: "weak_odr", 8: "internal", 9: "private", 12: "extern_weak"}
        visibility = {0: "default", 1: "hidden", 2: "protected"}
        return {"linkage": linkage.get(actual_linkage, "unsupported"),
                "visibility": visibility.get(self.GetVisibility(value), "unsupported"),
                "alignment": 0 if self.IsAGlobalAlias(value) else self.GetAlignment(value)}

    def shape(self, ty, *, transport=False):
        kind = self.GetTypeKind(ty)
        if kind in (0, 14):
            return {"kind": "void" if kind == 0 else "metadata"}
        if kind == 8:
            return {"kind": "int", "bits": self.GetIntTypeWidth(ty)}
        if kind in (2, 3, 4, 5):
            return {"kind": "float", "bits": {2: 32, 3: 64, 4: 80, 5: 128}[kind]}
        if kind == 12:
            return {"kind": "pointer", "address_space": self.GetPointerAddressSpace(ty)}
        if kind == 13:
            element = self.shape(self.GetElementType(ty))
            if element["kind"] == "int":
                if element["bits"] not in (1, 8, 16, 32, 64):
                    raise InventoryMismatch("independent fixed vector integer width unsupported")
            elif not transport or element not in ({"kind": "float", "bits": 32},
                                                  {"kind": "float", "bits": 64},
                                                  {"kind": "pointer", "address_space": 0}):
                raise InventoryMismatch("independent vector lane type outside permitted transport site")
            return {"kind": "vector", "len": self.GetVectorSize(ty), "element": element}
        if kind == 11:
            return {"kind": "array", "len": self.GetArrayLength2(ty), "element": self.shape(self.GetElementType(ty))}
        if kind == 10:
            if self.IsOpaqueStruct(ty):
                name = self.GetStructName(ty)
                return {"kind": "opaque_struct", "name": name.decode() if name else None}
            fields = (c.c_void_p * self.CountStructElementTypes(ty))()
            self.GetStructElementTypes(ty, fields)
            return {"kind": "struct", "packed": bool(self.IsPackedStruct(ty)), "fields": [self.shape(x) for x in fields]}
        if kind == 9:
            params = (c.c_void_p * self.CountParamTypes(ty))()
            self.GetParamTypes(ty, params)
            return {"kind": "function", "params": [self.shape(x) for x in params],
                    "result": self.shape(self.GetReturnType(ty)), "variadic": bool(self.IsFunctionVarArg(ty))}
        raise InventoryMismatch(f"independent inventory has no type mapping for LLVM kind {kind}")

    def address_root(self, value):
        offset = 0
        while self.IsAConstantExpr(value):
            opcode = self.GetConstOpcode(value)
            if opcode == 41:
                value = self.GetOperand(value, 0)
                continue
            if opcode != 29:
                raise InventoryMismatch("unmapped source symbolic initializer expression")
            ty = self.GetGEPSourceElementType(value)
            if self.has_vector(ty):
                self.shape(ty)
            for index in range(1, self.GetNumOperands(value)):
                number = self.integer(self.GetOperand(value, index))
                if index == 1:
                    offset += number * self.ABISizeOfType(self.layout, ty)
                elif self.GetTypeKind(ty) == 10:
                    fields = (c.c_void_p * self.CountStructElementTypes(ty))()
                    self.GetStructElementTypes(ty, fields)
                    offset += self.OffsetOfElement(self.layout, ty, number)
                    ty = fields[number]
                else:
                    ty = self.GetElementType(ty)
                    offset += number * self.ABISizeOfType(self.layout, ty)
            value = self.GetOperand(value, 0)
        return value, offset

    def code_address(self, value):
        # Resolve original LLVM objects independently of production block IDs.
        # No printed label parsing and no source numeric-address assumptions.
        root, offset = self.address_root(value) if self.IsAConstantExpr(value) and self.GetConstOpcode(value) in (29, 41) else (value, 0)
        if not self.IsABlockAddress(root):
            return None
        if self.GetNumOperands(root) != 1:
            raise InventoryMismatch("invalid original blockaddress arity")
        label = self.GetOperand(root, 0)
        if not self.ValueIsBasicBlock(label):
            raise InventoryMismatch("invalid original blockaddress identity")
        block = self.ValueAsBasicBlock(label)
        owner = self.GetBasicBlockParent(block)
        if not owner or not self.IsAFunction(owner):
            raise InventoryMismatch("invalid original blockaddress parent")
        blocks = list(self.sequence(self.GetFirstBasicBlock, self.GetNextBasicBlock, owner))
        if self.GetBasicBlockParent(block) != owner or block not in blocks or block == blocks[0]:
            raise InventoryMismatch("invalid original blockaddress owner/entry")
        return {"function": self.name(owner), "block": blocks.index(block),
                "addend": (offset + (1 << 63)) % (1 << 64) - (1 << 63)}

    def address(self, value):
        value, offset = self.address_root(value)
        if not (self.IsAGlobalVariable(value) or self.IsAFunction(value) or self.IsAGlobalAlias(value)):
            raise InventoryMismatch("unmapped source relocation base")
        return self.name(value), offset

    def initializer(self, value, ty):
        data = bytearray(self.ABISizeOfType(self.layout, ty))
        relocations, refinements = [], []
        pending = [(value, ty, 0)]
        while pending:
            value, ty, offset = pending.pop()
            if self.IsAConstantAggregateZero(value) or self.IsAConstantPointerNull(value):
                continue
            if self.IsAUndefValue(value) or self.IsAPoisonValue(value):
                refinements.append({"offset": offset, "size": self.ABISizeOfType(self.layout, ty),
                                    "mapping": "explicit LLVM-defined-behavior zero refinement"})
                continue
            kind, size = self.GetTypeKind(ty), self.StoreSizeOfType(self.layout, ty)
            if kind in (2, 3, 4, 5):
                bits = {2: 32, 3: 64, 4: 80, 5: 128}[kind]
                integer = self.ConstBitCast(value, self.IntTypeInContext(self.context, bits))
                data[offset:offset+size] = (self.integer(integer) % (1 << bits)).to_bytes(size, "little")
            elif kind == 8 and self.IsAConstantInt(value):
                data[offset:offset+size] = (self.integer(value) % (1 << self.GetIntTypeWidth(ty))).to_bytes(size, "little")
            elif kind == 12:
                if self.IsAConstantExpr(value) and self.GetConstOpcode(value) == 40:
                    integer = self.GetOperand(value, 0)
                    bits = self.GetIntTypeWidth(self.TypeOf(integer))
                    data[offset:offset+size] = (self.integer(integer) % (1 << bits)).to_bytes(size, "little")
                else:
                    block = self.code_address(value)
                    if block is not None:
                        relocations.append({"offset": offset, "width": size*8, "symbol": "",
                                            "addend": block["addend"], "relative_to": None,
                                            "block": {key: block[key] for key in ("function", "block")}})
                    else:
                        symbol, addend = self.address(value)
                        relocations.append({"offset": offset, "width": size*8, "symbol": symbol,
                                            "addend": addend, "relative_to": None})
            elif kind == 8 and self.IsAConstantExpr(value):
                expression = value
                if self.GetConstOpcode(expression) != 30:
                    raise InventoryMismatch("unmapped integer relocation expression")
                expression = self.GetOperand(expression, 0)
                if self.GetConstOpcode(expression) != 10:
                    raise InventoryMismatch("unmapped relative relocation expression")
                operands = [self.GetOperand(expression, i) for i in (0, 1)]
                if any(not self.IsAConstantExpr(x) or self.GetConstOpcode(x) != 39 for x in operands):
                    raise InventoryMismatch("unmapped relative relocation operands")
                (symbol, addend), (base, base_addend) = [self.address(self.GetOperand(x, 0)) for x in operands]
                relocations.append({"offset": offset, "width": self.GetIntTypeWidth(ty), "symbol": symbol,
                                    "addend": addend-base_addend, "relative_to": base})
            elif kind == 13:
                element = self.GetElementType(ty)
                if self.GetTypeKind(element) != 8:
                    raise InventoryMismatch("independent fixed vector initializer requires integer elements")
                width, packed = self.GetIntTypeWidth(element), 0
                for index in range(self.GetVectorSize(ty)):
                    lane = self.GetAggregateElement(value, index)
                    if not lane or self.TypeOf(lane) != element:
                        raise InventoryMismatch("independent vector initializer lane type differs")
                    if self.IsAPoisonValue(lane) or self.IsAUndefValue(lane):
                        refinements.append({"bit_offset": offset*8+index*width, "bits": width,
                                            "mapping": "explicit per-lane LLVM-defined-behavior zero refinement"})
                    elif self.IsAConstantInt(lane):
                        packed |= (self.integer(lane) % (1 << width)) << (index*width)
                    else:
                        raise InventoryMismatch("independent vector initializer has unmapped lane")
                data[offset:offset+size] = packed.to_bytes(size, "little")
            elif kind in (10, 11):
                if kind == 10:
                    fields = (c.c_void_p * self.CountStructElementTypes(ty))()
                    self.GetStructElementTypes(ty, fields)
                    children = [(field, self.OffsetOfElement(self.layout, ty, index)) for index, field in enumerate(fields)]
                else:
                    element = self.GetElementType(ty)
                    children = ((element, index*self.ABISizeOfType(self.layout, element)) for index in range(self.GetArrayLength2(ty)))
                for index, (field, position) in enumerate(children):
                    item = self.GetAggregateElement(value, index)
                    if not item:
                        raise InventoryMismatch("unmapped source aggregate initializer element")
                    pending.append((item, field, offset+position))
            else:
                raise InventoryMismatch("unmapped source initializer kind")
        return {"bytes": list(data), "relocations": sorted(relocations, key=lambda r: r["offset"])}, refinements

    def instruction_code_addresses(self, instruction, values, blocks):
        """Retain the semantic operand position, not just its owner dependency.

        Unknown address-bearing instruction forms fail closed. This supplements
        static inventory and does not claim equivalence for other instructions.
        """
        opcode = self.GetInstructionOpcode(instruction)

        def leaves(value, path):
            if value in values:
                return []
            address = self.code_address(value)
            if address is not None:
                return [{"path": path, "value": {"kind": "block_address",
                         "type": self.shape(self.TypeOf(value)), **address}}]
            if self.IsAConstantExpr(value) and self.GetConstOpcode(value) == 39:
                return leaves(self.GetOperand(value, 0), path + ["pointer"])
            if self.IsAConstantExpr(value):
                nested = [leaf for index in range(self.GetNumOperands(value))
                          for leaf in leaves(self.GetOperand(value, index), [])]
                if nested:
                    raise InventoryMismatch("unmapped block-address constant expression")
            kind = self.GetTypeKind(self.TypeOf(value))
            if kind in (10, 11) and not (self.IsAConstantAggregateZero(value)
                    or self.IsAUndefValue(value) or self.IsAPoisonValue(value)):
                ty = self.TypeOf(value)
                count = self.CountStructElementTypes(ty) if kind == 10 else self.GetArrayLength2(ty)
                output = []
                for index in range(count):
                    element = self.GetAggregateElement(value, index)
                    if not element:
                        raise InventoryMismatch("unmapped aggregate code-address operand")
                    output.extend(leaves(element, path + ["elements", index]))
                return output
            return []

        direct = [leaves(self.GetOperand(instruction, index), [])
                  for index in range(self.GetNumOperands(instruction))]
        if not any(direct):
            return []
        fields = {1: ("return", ["value"]), 4: ("indirect_branch", ["address"]),
                  27: ("load", ["pointer"]), 28: ("store", ["value", "pointer"]),
                  29: ("gep", ["base"]), 42: ("i_cmp", ["lhs", "rhs"]),
                  46: ("select", ["condition", "on_true", "on_false"]),
                  51: ("insert_element", ["vector", "value", "index"]),
                  52: ("shuffle_vector", ["lhs", "rhs"]),
                  68: ("freeze", ["value"])}
        if opcode == 2 and self.GetNumSuccessors(instruction) == 2:
            fields[2] = ("branch", ["condition"])
        if opcode in (8, 10, 12, 14, 15, 17, 18, 20, 21, 22, 23, 24, 25):
            fields[opcode] = ("binary", ["lhs", "rhs"])
        if opcode in (30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 60):
            fields[opcode] = ("cast", ["value"])
        if opcode == 44:
            addresses, seen = [], {}
            for index in range(self.CountIncoming(instruction)):
                block = blocks.index(self.GetIncomingBlock(instruction, index))
                value = self.GetIncomingValue(instruction, index)
                if block not in seen:
                    seen[block] = len(seen)
                    addresses.extend(leaves(value, ["incoming", seen[block], "value"]))
            return "phi", addresses
        if opcode in (5, 45):
            callee = self.GetCalledValue(instruction)
            if self.IsAInlineAsm(callee):
                if opcode != 45:
                    raise InventoryMismatch("unmapped block-address InlineAsm context")
                addresses = leaves(self.GetOperand(instruction, 0), ["number"])
                for index in range(1, self.GetNumArgOperands(instruction)):
                    addresses.extend(leaves(self.GetOperand(instruction, index), ["arguments", index-1]))
                return "linux_syscall", addresses
            addresses = leaves(callee, ["callee"])
            for index in range(self.GetNumArgOperands(instruction)):
                addresses.extend(leaves(self.GetOperand(instruction, index), ["args", index]))
            return ("invoke" if opcode == 5 else "call"), addresses
        if opcode not in fields:
            raise InventoryMismatch(f"unmapped code-address instruction opcode {opcode}")
        operation, names = fields[opcode]
        addresses = []
        for index, group in enumerate(direct):
            if group:
                if index >= len(names):
                    raise InventoryMismatch("unmapped code-address operand position")
                addresses.extend({"path": [names[index], *item["path"]], "value": item["value"]}
                                 for item in group)
        return operation, addresses

    def has_vector(self, ty):
        kind = self.GetTypeKind(ty)
        if kind == 13:
            return True
        if kind == 11:
            return self.has_vector(self.GetElementType(ty))
        if kind == 10 and not self.IsOpaqueStruct(ty):
            fields = (c.c_void_p * self.CountStructElementTypes(ty))()
            self.GetStructElementTypes(ty, fields)
            return any(self.has_vector(field) for field in fields)
        return False

    def vector_site(self, instruction, values, blocks, block_id):
        opcode = self.GetInstructionOpcode(instruction)
        if opcode in (26, 29):
            storage = (self.GetAllocatedType if opcode == 26 else self.GetGEPSourceElementType)(instruction)
            if self.has_vector(storage):
                self.shape(storage)
        operands = [self.GetOperand(instruction, index) for index in range(self.GetNumOperands(instruction))]
        if not (self.has_vector(self.TypeOf(instruction))
                or any(self.has_vector(self.TypeOf(value)) for value in operands)):
            return None
        if opcode == 27 and self.GetOrdering(instruction):
            raise InventoryMismatch("ordered vector load cannot be recorded as an ordinary load")
        return self.typed_source_site(instruction, values, blocks, block_id)

    def strict_copy_address(self, inst, values):
        """Reconstruct byte displacement from the source types and data layout."""
        def word(n):
            return dict(kind="int", type=dict(kind="int", bits=64), bits=str(n % (1 << 64)))
        ty = self.GetGEPSourceElementType(inst)
        fixed, scaled = 0, []
        for i in range(1, self.GetNumOperands(inst)):
            index = self.GetOperand(inst, i)
            if i > 1:
                if self.GetTypeKind(ty) == 10 and self.IsAConstantInt(index):
                    field = self.integer(index)
                    fields = (c.c_void_p * self.CountStructElementTypes(ty))()
                    self.GetStructElementTypes(ty, fields)
                    fixed += self.OffsetOfElement(self.layout, ty, field)
                    ty = fields[field]
                    continue
                if self.GetTypeKind(ty) != 11:
                    raise InventoryMismatch("unsupported strictfp address index")
                ty = self.GetElementType(ty)
            stride = self.ABISizeOfType(self.layout, ty)
            width = self.GetIntTypeWidth(self.TypeOf(index))
            if width > 64:
                raise InventoryMismatch("unsupported wide strictfp address index")
            if self.IsAConstantInt(index):
                sign = 1 << (width - 1)
                fixed += ((self.integer(index) + sign) % (2 * sign) - sign) * stride
            else:
                part = self.operand(index, values)
                if width < 64:
                    part = dict(op="cast", kind="s_ext", value=part)
                if stride != 1:
                    part = dict(op="binary", kind="mul", flags=[], lhs=part, rhs=word(stride))
                scaled.append(part)
        offset = word(fixed)
        for part in scaled:
            offset = dict(op="binary", kind="add", flags=[], lhs=offset, rhs=part)
        return dict(op="gep", base=self.operand(self.GetOperand(inst, 0), values),
                    offset=offset, inbounds=bool(self.IsInBounds(inst)))

    def strict_copy_allocation(self, inst):
        count, ty = self.GetOperand(inst, 0), self.GetAllocatedType(inst)
        if (not self.IsAConstantInt(count) or self.GetIntTypeWidth(self.TypeOf(count)) > 64
                or not self.TypeIsSized(ty)):
            raise InventoryMismatch("unsupported strictfp copy allocation")
        return dict(op="alloca", size=self.ConstIntGetZExtValue(count) * self.ABISizeOfType(self.layout, ty),
                    alignment=self.GetAlignment(inst) or (1 << 32))

    def literal_block_intrinsic(self, inst, callee, args):
        """Pin neighboring lifetime and byte effects to the original callsite."""
        name = self.name(callee)
        lifetime = name in ("llvm.lifetime.start.p0", "llvm.lifetime.end.p0")
        copy = name == "llvm.memcpy.p0.p0.i64"
        pointer = dict(kind="pointer", address_space=0)
        params = [pointer] if lifetime else [pointer, pointer if copy else dict(kind="int", bits=8),
                                             dict(kind="int", bits=64), dict(kind="int", bits=1)]
        family = name.partition(".p0")[0].encode()
        if (not (lifetime or copy or name == "llvm.memset.p0.i64")
                or self.GetIntrinsicID(callee) != self.LookupIntrinsicID(family, len(family))
                or self.GetFunctionCallConv(callee) or self.GetInstructionCallConv(inst)
                or self.GetFirstBasicBlock(callee) or self.GetNumOperandBundles(inst)
                or self.GetCalledFunctionType(inst) != self.GlobalGetValueType(callee)
                or len(args) != len(params) or self.shape(self.GetCalledFunctionType(inst)) != dict(
                    kind="function", params=params, result=dict(kind="void"), variadic=False)):
            raise InventoryMismatch("unsupported intrinsic in strictfp literal store block")
        if lifetime:
            return dict(op="lifetime", pointer=args[0], end=name == "llvm.lifetime.end.p0")
        if args[3].get("kind") != "int" or args[3].get("bits") != "0":
            raise InventoryMismatch("unsupported volatile intrinsic in strictfp literal store block")

        def alignment(index):
            kind = self.GetEnumAttributeKindForName(b"align", 5)
            found = [self.GetEnumAttributeValue(a) for a in self.slot_attributes(inst, index, True)
                     if self.IsEnumAttribute(a) and self.GetEnumAttributeKind(a) == kind]
            if len(found) > 1:
                raise InventoryMismatch("ambiguous strictfp literal block intrinsic alignment")
            return found[0] if found else 1

        if copy:
            return dict(op="memory_copy", destination=args[0], source=args[1], length=args[2],
                        destination_alignment=alignment(1), source_alignment=alignment(2),
                        volatile=False, allow_overlap=False)
        return dict(op="memory_set", destination=args[0], value=args[1], length=args[2],
                    alignment=alignment(1), volatile=False)

    def strict_copy_inputs(self, vector_sites, positions, values, blocks):
        """Trace endpoints and operands of neighboring effects in literal blocks."""
        wanted = {site["block"] for site in vector_sites}
        literals = {site["block"] for site in vector_sites
                    if site["operation"]["op"] == "store" and strict_vector_literal(site["operation"]["value"])}
        pending, seen, rows = [], set(), []
        for inst, pos in positions.items():
            code = self.GetInstructionOpcode(inst)
            if pos["block"] in wanted and code in (27, 28):
                pending.append(self.GetOperand(inst, 1 if code == 28 else 0))
                if code == 28 and pos["block"] in literals:
                    pending.append(self.GetOperand(inst, 0))
            elif pos["block"] in literals and code == 45:
                pending.append(inst)
        while pending:
            inst = pending.pop()
            if inst not in positions or inst in seen:
                continue
            seen.add(inst)
            block, code = positions[inst]["block"], self.GetInstructionOpcode(inst)
            if code == 29:
                operation = self.strict_copy_address(inst, values)
            elif code == 26:
                operation = self.strict_copy_allocation(inst)
            elif code in (39, 40):
                operation = dict(op="cast", kind="ptr_to_int" if code == 39 else "int_to_ptr",
                                 value=self.operand(self.GetOperand(inst, 0), values))
            elif code == 45:
                # The call audit binds the operand IDs. A changed producer can
                # keep its ID and still redirect a literal through a call.
                if literals:
                    pending.extend(self.GetOperand(inst, i) for i in range(self.GetNumArgOperands(inst)))
                    pending.append(self.GetCalledValue(inst))
                continue
            elif code in (8, 10, 12, 14, 15, 17, 18, 20, 21, 22, 23, 24, 25, 27, 30, 31, 32, 42, 44, 46, 68):
                if code == 27 and self.GetOrdering(inst):
                    raise InventoryMismatch("ordered pointer load in strictfp copy")
                operation = self.typed_source_site(inst, values, blocks, block)["operation"]
            else:
                raise InventoryMismatch("unsupported strictfp copy address input")
            rows.append(dict(block=block, result_id=values[inst], result_type=self.shape(self.TypeOf(inst)),
                             operation=operation))
            pending.extend(self.GetOperand(inst, i) for i in range(self.GetNumOperands(inst)))
        return dict(values=len(values), sites=sorted(rows, key=lambda row: row["result_id"]))

    def strict_copy_effects(self, vector_sites, positions, values, blocks):
        """Bind memory accesses and calls in copy blocks in source order.

        GEP lowering inserts pure integer operations. Counting only vector
        sites would let a scalar store move across a vector copy unnoticed.
        """
        wanted = {site["block"] for site in vector_sites}
        literals = {site["block"] for site in vector_sites
                    if site["operation"]["op"] == "store" and strict_vector_literal(site["operation"]["value"])}
        effects = []
        for inst, position in positions.items():
            block = position["block"]
            if block not in wanted:
                continue
            code = self.GetInstructionOpcode(inst)
            if code in (27, 28) and not self.GetOrdering(inst):
                effects.append(self.typed_source_site(inst, values, blocks, block))
            elif code == 26 and block == 0 and block in literals:
                effects.append(dict(block=block, result_id=values[inst], result_type=self.shape(self.TypeOf(inst)),
                                    operation=self.strict_copy_allocation(inst)))
            elif code == 45:
                callee = self.GetCalledValue(inst)
                intrinsic = self.IsAFunction(callee) and self.GetIntrinsicID(callee)
                if self.IsAInlineAsm(callee) or (intrinsic and block not in literals):
                    raise InventoryMismatch("unsupported intrinsic or assembly in strictfp copy block")
                arguments = [self.operand(self.GetOperand(inst, i), values) for i in range(self.GetNumArgOperands(inst))]
                operation = (self.literal_block_intrinsic(inst, callee, arguments) if intrinsic else
                             dict(op="call", callee=self.operand(callee, values), args=arguments))
                effects.append(dict(block=block, result_id=values.get(inst), result_type=self.shape(self.TypeOf(inst)),
                                    operation=operation))
            elif code not in (1, 2, 3, 4, 7, 8, 10, 12, 14, 15, 17, 18, 20, 21, 22, 23, 24, 25,
                              29, 30, 31, 32, 39, 40, 41, 42, 44, 46, 53, 54, 68):
                raise InventoryMismatch("unsupported effect in strictfp copy block")
        return effects

    def typed_source_site(self, instruction, values, blocks, block_id):
        opcode = self.GetInstructionOpcode(instruction)
        operands = [self.GetOperand(instruction, index) for index in range(self.GetNumOperands(instruction))]
        result = self.shape(self.TypeOf(instruction), transport=opcode in (51, 52))
        arg = lambda index: self.operand(operands[index], values, transport=opcode in (28, 41, 51, 52))
        binary = {8:"add", 10:"sub", 12:"mul", 14:"u_div", 15:"s_div", 17:"u_rem", 18:"s_rem",
                  20:"shl", 21:"l_shr", 22:"a_shr", 23:"and", 24:"or", 25:"xor"}
        if opcode in binary:
            flags = []
            if opcode in (8,10,12,20):
                flags += [name for name, query in (("nsw", self.GetNSW), ("nuw", self.GetNUW)) if query(instruction)]
            if opcode in (14,15,21,22) and self.GetExact(instruction):
                flags.append("exact")
            if opcode == 24 and self.GetIsDisjoint(instruction):
                flags.append("disjoint")
            operation = {"op":"binary", "kind":binary[opcode], "lhs":arg(0), "rhs":arg(1), "flags":flags}
        elif opcode == 42:
            predicates = dict(zip(range(32,42), ("eq","ne","ugt","uge","ult","ule","sgt","sge","slt","sle")))
            operation = {"op":"i_cmp", "predicate":predicates[self.GetICmpPredicate(instruction)], "lhs":arg(0), "rhs":arg(1)}
        elif opcode in (30,31,32):
            operation = {"op":"cast", "kind":{30:"trunc",31:"z_ext",32:"s_ext"}[opcode], "value":arg(0)}
        elif opcode == 41:
            source = self.shape(self.TypeOf(operands[0]), transport=True)
            if source["kind"] == "float" and source["bits"] in (32, 64):
                expected = {"kind": "vector", "len": source["bits"] // 8, "element": {"kind": "int", "bits": 8}}
            elif source["kind"] == "vector" and source["element"]["kind"] == "float":
                expected = {"kind": "vector", "len": source["len"], "element": {"kind": "int", "bits": source["element"]["bits"]}}
            else:
                raise InventoryMismatch("independent vector bitcast requires floating source")
            if result != expected:
                raise InventoryMismatch("independent vector bitcast changes floating bit transport")
            operation = {"op": "cast", "kind": "bitcast", "value": arg(0)}
        elif opcode == 46:
            operation = {"op":"select", "condition":arg(0), "on_true":arg(1), "on_false":arg(2)}
        elif opcode == 68:
            operation = {"op":"freeze", "value":arg(0)}
        elif opcode in (50,51):
            operation = {"op":"extract_element" if opcode == 50 else "insert_element", "vector":arg(0), "index":arg(1 if opcode == 50 else 2)}
            if opcode == 51:
                operation["value"] = arg(1)
        elif opcode == 52:
            # LLVM stores the shuffle mask on the instruction, separately
            # from the two input vectors. Its length is the result width.
            width = self.GetVectorSize(self.TypeOf(operands[0]))
            if len(operands) != 2 or self.GetNumMaskElements(instruction) != result["len"]:
                raise InventoryMismatch("independent vector shuffle arity or mask extent differs")
            poison = self.GetUndefMaskElem()
            mask = [self.GetMaskValue(instruction, i) for i in range(result["len"])]
            if any(index != poison and index not in range(width * 2) for index in mask):
                raise InventoryMismatch("independent vector shuffle selector outside both inputs")
            operation = {"op": "shuffle_vector", "lhs": arg(0), "rhs": arg(1),
                         "mask": [None if index == poison else index for index in mask]}
        elif opcode in (53,54):
            indices = self.GetIndices(instruction)
            operation = {"op":"extract_value" if opcode == 53 else "insert_value", "aggregate":arg(0),
                         "indices":[int(indices[index]) for index in range(self.GetNumIndices(instruction))]}
            if opcode == 54:
                operation["value"] = arg(1)
        elif opcode == 27:
            operation = {"op":"load", "pointer":arg(0), "alignment":self.GetAlignment(instruction), "volatile":bool(self.GetVolatile(instruction))}
        elif opcode == 28:
            if self.GetVolatile(instruction) or self.GetOrdering(instruction):
                raise InventoryMismatch("independent vector store requires ordinary nonvolatile access")
            operation = {"op":"store", "pointer":arg(1), "value":arg(0), "alignment":self.GetAlignment(instruction), "volatile":bool(self.GetVolatile(instruction))}
        elif opcode == 44:
            incoming = {}
            for index in range(self.CountIncoming(instruction)):
                block = blocks.index(self.GetIncomingBlock(instruction,index))
                value = self.operand(self.GetIncomingValue(instruction,index),values)
                if block in incoming and incoming[block] != value:
                    raise InventoryMismatch("vector PHI duplicate edge values disagree")
                incoming[block] = value
            operation = {"op":"phi", "incoming":[{"block":block,"value":value} for block,value in incoming.items()]}
        elif opcode == 45:
            callee = self.GetCalledValue(instruction)
            if not (self.IsAFunction(callee) and self.GetIntrinsicID(callee)
                    and re.fullmatch(r"llvm\.vector\.reduce\.add\.v[1-9][0-9]*i(?:1|8|16|32|64)", self.name(callee))):
                raise InventoryMismatch("vector call requires a separately supported source operation inventory")
            operation = {"op":"vector_reduce_add", "value":arg(0)}
        else:
            raise InventoryMismatch(f"unmapped fixed vector source instruction {opcode}")
        return {"block":block_id, "result_id":values.get(instruction),
                "result_type":result, "operation":operation}

    def linux_syscall_site(self, instruction, callee, function, block, ordinal, values):
        return self.inline_site(instruction, callee, function, block, ordinal, values)

    def inline_site(self, instruction, callee, function, block, ordinal, values, *,
                    strict_register=False, strict_atomic=False):
        # Independent CAPI inventory. No production recognizer, operation schema
        # classifier, source extractor or code generator is imported here.
        def bytes_(getter):
            count = c.c_size_t()
            value = getter(callee, c.byref(count))
            return list(c.string_at(value, count.value)) if count.value else []
        attributes, constant_ranges = [], []
        names = {self.GetEnumAttributeKindForName(name.encode(), len(name)): name
                 for name in ("nounwind", "strictfp", "noundef")}
        if strict_register:
            names[self.GetEnumAttributeKindForName(b"memory", 6)] = "memory"
        if strict_atomic:
            names[self.GetEnumAttributeKindForName(b"nonnull", 7)] = "nonnull"
        count = self.GetNumArgOperands(instruction)
        for slot in [0, *range(1, count+1), 0xffffffff]:
            number = self.GetCallSiteAttributeCount(instruction, slot)
            entries = (c.c_void_p * number)()
            self.GetCallSiteAttributes(instruction, slot, entries)
            for entry in entries:
                if (strict_atomic and slot == 1 and self.IsTypeAttribute(entry)
                        and self.GetEnumAttributeKind(entry) == self.GetEnumAttributeKindForName(b"elementtype", 11)):
                    attributes.append(dict(index=1, name="elementtype", type=self.shape(self.GetTypeAttributeValue(entry))))
                    continue
                if (not self.IsEnumAttribute(entry) and not self.IsStringAttribute(entry)
                        and not self.IsTypeAttribute(entry)
                        and self.GetEnumAttributeKind(entry) == self.GetEnumAttributeKindForName(b"range", 5)):
                    constant_ranges.append(self.linux_constant_range(
                        instruction, slot, entry, width_required=32 if strict_atomic else 64))
                    continue
                if not self.IsEnumAttribute(entry) or self.GetEnumAttributeKind(entry) not in names:
                    raise InventoryMismatch("unsupported raw syscall attribute source witness")
                attributes.append({"index":slot, "name":names[self.GetEnumAttributeKind(entry)],
                                   "value":self.GetEnumAttributeValue(entry)})
        attributes.sort(key=lambda item:(item["index"],item["name"]))
        constant_ranges.sort(key=lambda item:item["index"])
        kind = self.GetMDKindIDInContext(self.context, b"srcloc", 6)
        attachment_count = c.c_size_t()
        attachments = self.InstructionGetAllMetadataOtherThanDebugLoc(instruction,c.byref(attachment_count))
        metadata = None
        try:
            for index in range(attachment_count.value):
                key = self.ValueMetadataEntriesGetKind(attachments,index)
                if strict_atomic and key != kind:
                    raise InventoryMismatch("unexpected x86 inline atomic attachment")
                if strict_register and key not in {kind, self.GetMDKindIDInContext(self.context, b"dbg", 3)}:
                    raise InventoryMismatch("unexpected x86 register attachment")
                if key == kind:
                    if metadata is not None:
                        raise InventoryMismatch("duplicate contextual srcloc attachment")
                    metadata = self.ValueMetadataEntriesGetMetadata(attachments,index)
        finally:
            if attachments: self.DisposeValueMetadataEntries(attachments)
        if strict_register and (not metadata or self.GetMetadataKind(metadata) != 4):
            raise InventoryMismatch("x86 register requires srcloc MDTuple")
        if metadata and self.GetMetadataKind(metadata) != 4:
            raise InventoryMismatch("inline asm srcloc requires an MDTuple")
        node = self.MetadataAsValue(self.context,metadata) if metadata else None
        location = None
        if node:
            if not self.IsAMDNode(node):
                raise InventoryMismatch("raw syscall srcloc must be an actual tuple")
            entries = (c.c_void_p * self.GetMDNodeNumOperands(node))()
            self.GetMDNodeOperands(node, entries)
            integers = []
            for entry in entries:
                if not entry or not self.IsAConstantInt(entry):
                    raise InventoryMismatch("raw syscall srcloc must contain constant integers")
                width = self.GetIntTypeWidth(self.TypeOf(entry))
                if not 1 <= width <= 64:
                    raise InventoryMismatch("unsupported raw syscall srcloc integer width")
                integers.append({"width":width, "bits":str(self.ConstIntGetZExtValue(entry))})
            if not integers:
                raise InventoryMismatch("empty raw syscall srcloc tuple")
            members = (c.c_void_p * len(entries))(*(self.ValueAsMetadata(entry) for entry in entries))
            storage = "uniqued" if self.MDNodeInContext2(self.context,members,len(entries)) == metadata else "distinct"
            if metadata not in self.platform_locations:
                self.platform_locations[metadata] = len(self.platform_locations)
            location = {"node":self.platform_locations[metadata], "storage":storage, "operands":integers}
        if instruction not in values:
            raise InventoryMismatch(f"{function}: inline assembly at block {block}, instruction {ordinal} "
                                    "requires an SSA result in this inventory")
        return {"site":{"function":function,"block":block,"source_instruction":ordinal},
                "assembly":bytes_(self.GetInlineAsmAsmString),
                "constraints":bytes_(self.GetInlineAsmConstraintString),
                "side_effects":bool(self.GetInlineAsmHasSideEffects(callee)),
                "align_stack":bool(self.GetInlineAsmNeedsAlignedStack(callee)),
                "dialect":self.GetInlineAsmDialect(callee), "can_unwind":bool(self.GetInlineAsmCanUnwind(callee)),
                "calling_convention":self.GetInstructionCallConv(instruction),
                "tail_kind":self.GetTailCallKind(instruction), "attributes":attributes,"srcloc":location,
                **({"constant_ranges":constant_ranges} if constant_ranges else {}),
                "signature":self.shape(self.GetInlineAsmFunctionType(callee)),
                "extension_attributes":self.extension_vectors(instruction,call=True),
                "args":[self.operand(self.GetOperand(instruction,index),values) for index in range(count)],
                "result_id":values[instruction],"result_type":self.shape(self.TypeOf(instruction))}

    def x86_atomic_bindings(self, atomics, positions, values, blocks):
        """Bind immediate data inputs and the byte-address producers, independently of MIR."""
        pending = [self.GetOperand(inst, i) for inst in atomics for i in range(self.GetNumArgOperands(inst))]
        sites, seen = [], set()
        while pending:
            inst = pending.pop()
            if not self.IsAInstruction(inst) or inst in seen or inst in atomics:
                continue
            seen.add(inst)
            opcode = self.GetInstructionOpcode(inst)
            pos = positions[inst]
            if opcode == 29:
                if (self.GetNumOperands(inst) != 2 or not self.IsInBounds(inst)
                        or self.shape(self.GetGEPSourceElementType(inst)) != dict(kind="int", bits=8)
                        or self.shape(self.TypeOf(self.GetOperand(inst, 1))) != dict(kind="int", bits=64)):
                    raise InventoryMismatch("unsupported x86 atomic byte address")
                base, offset = (self.GetOperand(inst, i) for i in (0, 1))
                op = dict(op="gep", base=self.operand(base, values), offset=self.operand(offset, values), inbounds=True)
                row = dict(result_id=values[inst], result_type=self.shape(self.TypeOf(inst)), operation=op)
                pending.extend((offset, base))
            elif opcode in (8, 10, 12, 23, 24, 25, 27, 30, 31, 32, 39, 44, 46):
                # Bind the SSA edges at loads, PHIs, pointer casts and selects.
                # Their transitive producers remain separate source obligations.
                if opcode == 39:
                    row = dict(result_id=values[inst], result_type=self.shape(self.TypeOf(inst)),
                               operation=dict(op="cast", kind="ptr_to_int",
                                              value=self.operand(self.GetOperand(inst, 0), values)))
                else:
                    row = self.typed_source_site(inst, values, blocks, pos["block"])
                if opcode in (8, 10, 12, 23, 24, 25, 30, 31, 32):
                    pending.extend(self.GetOperand(inst, i) for i in range(self.GetNumOperands(inst)))
            else:
                raise InventoryMismatch("unsupported x86 atomic input producer")
            sites.append({**pos, **row})
        # Capture the scalar decisions around the operation as well as
        # its direct arguments. Include cold exits and both sides of a retry.
        exits, stores, effects = [], [], []
        for inst, pos in positions.items():
            opcode = self.GetInstructionOpcode(inst)
            block = pos["block"]
            # Retain the position of each memory effect and ordinary call.
            # Intrinsic operand checks are shared with the full source audit.
            effect = {26: "alloca", 27: "load", 28: "store"}.get(opcode)
            if opcode == 45 and inst not in atomics:
                callee = self.GetCalledValue(inst)
                name = self.name(callee) if self.IsAFunction(callee) else ""
                if not name.startswith("llvm."):
                    effect = "call"
                elif name.startswith("llvm.lifetime."):
                    effect = "lifetime"
                elif name.startswith(("llvm.memcpy.", "llvm.memmove.")):
                    effect = "memory_copy"
                elif name.startswith("llvm.memset."):
                    effect = "memory_set"
                elif name in ("llvm.assume", "llvm.trap"):
                    effect = name[5:]
            if effect:
                effects.append(dict(**pos, op=effect, result_id=values.get(inst)))
            if opcode == 26:
                count, ty = self.GetOperand(inst, 0), self.GetAllocatedType(inst)
                if (block != 0 or not self.IsAConstantInt(count)
                        or self.GetIntTypeWidth(self.TypeOf(count)) > 64 or not self.TypeIsSized(ty)):
                    raise InventoryMismatch("unsupported x86 atomic stack allocation")
                self.shape(ty)
                size = self.ConstIntGetZExtValue(count) * self.ABISizeOfType(self.layout, ty)
                sites.append(dict(**pos, result_id=values[inst], result_type=self.shape(self.TypeOf(inst)),
                                  operation=dict(op="alloca", size=size, alignment=self.GetAlignment(inst) or (1 << 32))))
                continue
            if opcode in (8, 10, 12, 20, 21, 22, 23, 24, 25, 27, 30, 31, 32, 42, 44, 46):
                if inst not in seen:
                    sites.append({**pos, **self.typed_source_site(inst, values, blocks, block)})
                continue
            if opcode == 28:
                stores.append(dict(block=block, value=self.operand(self.GetOperand(inst, 0), values),
                                   pointer=self.operand(self.GetOperand(inst, 1), values),
                                   alignment=self.GetAlignment(inst), volatile=bool(self.GetVolatile(inst))))
                continue
            if opcode == 1:
                value = self.operand(self.GetOperand(inst, 0), values) if self.GetNumOperands(inst) else None
                term = dict(op="return", value=value)
            elif opcode in (2, 3):
                targets = [blocks.index(self.GetSuccessor(inst, i)) for i in range(self.GetNumSuccessors(inst))]
                if opcode == 3:
                    # LLVM 22 exposes case values separately from operands.
                    cases = [dict(value=self.operand(self.GetSwitchCaseValue(inst, i), values), target=targets[i])
                             for i in range(1, len(targets))]
                    term = dict(op="switch", condition=self.operand(self.GetOperand(inst, 0), values),
                                default=targets[0], cases=cases)
                elif len(targets) == 1:
                    term = dict(op="jump", target=targets[0])
                else:
                    term = dict(op="branch", condition=self.operand(self.GetCondition(inst), values),
                                on_true=targets[0], on_false=targets[1])
            elif opcode == 7:
                term = dict(op="unreachable")
            else:
                continue
            exits.append(dict(block=block, terminator=term))
        if len(exits) != len(blocks):
            raise InventoryMismatch("unsupported x86 inline atomic control flow")
        return dict(sites=sorted(sites, key=lambda item: item["result_id"]), values=len(values),
                    exits=exits, stores=stores, effects=effects)

    def check_atomic_address(self, address, function, values, nonnull):
        """Audit static storage independently, retaining dynamic obligations."""
        def require(ok):
            if not ok:
                raise InventoryMismatch("unsupported x86 inline atomic address")

        pending = [(address, 0)]
        offsets = {}
        origins = set()
        while pending:
            value, offset = pending.pop()
            if value in offsets:
                require(offsets[value] == offset)
                continue
            offsets[value] = offset
            if self.IsAGlobalVariable(value):
                ty = self.GlobalGetValueType(value)
                self.shape(ty)
                require(not self.IsGlobalConstant(value) and self.GetAlignment(value) >= 4
                        and self.TypeIsSized(ty) and offset is not None
                        and 0 <= offset <= self.StoreSizeOfType(self.layout, ty) - 4)
                origins.add(value)
            elif self.IsAArgument(value):
                for attr in self.slot_attributes(function, values[value] + 1, False):
                    if (self.IsEnumAttribute(attr)
                            and self.GetEnumAttributeKind(attr) == self.GetEnumAttributeKindForName(b"align", 5)):
                        require(self.GetEnumAttributeValue(attr) >= 4)
                origins.add(value)
            elif self.IsAConstantPointerNull(value):
                require(nonnull and value != address)
            else:
                is_inst = self.IsAInstruction(value)
                require(is_inst or self.IsAConstantExpr(value))
                op = self.GetInstructionOpcode(value) if is_inst else self.GetConstOpcode(value)
                if op == 29:
                    require(self.GetNumOperands(value) == 2 and self.IsInBounds(value)
                            and self.shape(self.GetGEPSourceElementType(value)) == dict(kind="int", bits=8))
                    index = self.GetOperand(value, 1)
                    require(self.shape(self.TypeOf(index)) == dict(kind="int", bits=64))
                    if self.IsAConstantInt(index):
                        n = self.integer(index)
                        require(n % 4 == 0)
                        if offset is not None:
                            offset += n
                    else:
                        require(value != address and self.IsAInstruction(index))
                        offset = None
                    pending.append((self.GetOperand(value, 0), offset))
                elif op == 44:
                    pending.extend((self.GetIncomingValue(value, i), offset) for i in range(self.CountIncoming(value)))
                elif op == 46:
                    require(value != address)
                    pending.extend((self.GetOperand(value, i), offset) for i in (1, 2))
                else:
                    require(is_inst and (op == 27 or (value != address and
                            (op == 45 or (op == 40 and self.IsAInstruction(self.GetOperand(value, 0)))))))
                    origins.add(value)
        require(origins)

    def x86_inline_atomic_site(self, inst, callee, function, position, values):
        def require(ok):
            if not ok:
                raise InventoryMismatch("unsupported original x86 inline atomic contract")
        site = self.inline_site(inst, callee, self.name(function), position["block"],
                                position["source_instruction"], values, strict_atomic=True)
        word, ptr = dict(kind="int", bits=32), dict(kind="pointer", address_space=0)
        require(self.source_target == "x86_64-unknown-linux-musl"
                and self.source_data_layout == X86_LINUX_DATA_LAYOUT
                and self.source_abi_witness(function) == X86_BASELINE_ABI
                and self.strict_fp(function) and self.GetFunctionCallConv(function) in (0, 8)
                and not self.IsFunctionVarArg(self.GlobalGetValueType(function))
                and self.GetCalledFunctionType(inst) == self.GetInlineAsmFunctionType(callee)
                and not self.GetPointerAddressSpace(self.TypeOf(callee)) and not self.GetNumOperandBundles(inst))
        compare = bytes(site["assembly"]) == b"lock ; cmpxchg $3, $1"
        inputs = [ptr, word, word] if compare else [ptr, word]
        constraints = (b"={ax},=*m,{ax},r,~{memory},~{dirflag},~{fpsr},~{flags}" if compare else
                       b"=r,=*m,0,~{memory},~{dirflag},~{fpsr},~{flags}")
        require(site["signature"] == dict(kind="function", params=inputs, result=word, variadic=False)
                and site.pop("extension_attributes") == dict(params=[[] for _ in inputs], result=[])
                and site["result_type"] == word and site["side_effects"] and not site["align_stack"]
                and not site["dialect"] and not site["can_unwind"] and not site["calling_convention"]
                and site["tail_kind"] in (0, 1)
                and bytes(site["constraints"]) == constraints)
        attrs = [dict(index=1, name="elementtype", type=word), dict(index=0xffffffff, name="nounwind", value=0),
                 dict(index=0xffffffff, name="strictfp", value=0)]
        extra = [dict(index=1, name="nonnull", value=0)]
        location = site["srcloc"]
        require(site["attributes"] in (attrs, attrs[:1] + extra + attrs[1:])
                and len(site.get("constant_ranges", [])) == len({r["index"] for r in site.get("constant_ranges", [])})
                and all(2 <= r["index"] <= len(inputs) and r["width"] == 32 for r in site.get("constant_ranges", []))
                and location and location["storage"] == "uniqued" and len(location["operands"]) == 1
                and location["operands"][0]["width"] == 64)
        self.check_atomic_address(self.GetOperand(inst, 0), function, values,
                                  any(r["name"] == "nonnull" for r in site["attributes"]))
        pointer, *args = site.pop("args")
        require(len(args) == len(inputs) - 1 and all(arg["kind"] in ("value", "int") for arg in args))
        operation = dict(pointer=pointer, volatile=True, alignment=4, sync_scope=1)
        if compare:
            operation.update(op="atomic_compare_exchange", expected=args[0], replacement=args[1],
                             weak=False, success_ordering="seq_cst", failure_ordering="seq_cst")
        else:
            kind = {b"xchg $0, $1": "xchg", b"lock ; xadd $0, $1": "add"}[bytes(site["assembly"])]
            operation.update(op="atomic_rmw", kind=kind, value=args[0], ordering="seq_cst")
        site.update(schema="ocore.llvm-x86-inline-atomic-source/v1", operation=operation,
                    requires=dict(profile="coherent_ram_v1", ordinary_coherent_ram=True,
                                  natural_alignment=4, read_write_bytes=4, mmio=False))
        return site

    def fs_source(self, function, inst, position, values, drift):
        """Check the segmented address separately from the ordinary SSA value."""
        store = self.GetInstructionOpcode(inst) == 28
        text = self.printed(self.GetOperand(inst, 1 if store else 0))
        value = self.GetOperand(inst, 0) if store else inst
        shape = self.shape(self.TypeOf(value))
        pointer = shape == {"kind":"pointer", "address_space":0}
        match = re.fullmatch(r"ptr addrspace\(257\) inttoptr \(i64 ([1-9][0-9]*) to ptr addrspace\(257\)\)", text)
        if (not match or self.source_target != "x86_64-unknown-linux-gnu"
                or self.source_data_layout != X86_LINUX_DATA_LAYOUT
                or value not in values or (not pointer and (store or shape != {"kind":"int","bits":64}))
                or self.GetVolatile(inst) or self.GetOrdering(inst)):
            raise InventoryMismatch("unsupported source x86 FS read or store")
        if self.source_abi_witness(function) not in (
                None, {"target_cpu":"x86-64", "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"}):
            raise InventoryMismatch("unsupported x86 FS source ABI")
        allowed = {self.GetMDKindIDInContext(self.context, name, len(name)) for name in (b"dbg", b"tbaa")}
        count = c.c_size_t()
        entries = self.InstructionGetAllMetadataOtherThanDebugLoc(inst, c.byref(count))
        try:
            if any(self.ValueMetadataEntriesGetKind(entries, i) not in allowed for i in range(count.value)):
                raise InventoryMismatch("unexpected metadata on source x86 FS access")
        finally:
            if entries:
                self.DisposeValueMetadataEntries(entries)
        offset, alignment = int(match[1]), self.GetAlignment(inst)
        if (offset >= 2**31 or offset % 8 or alignment not in (1, 2, 4, 8, 16)
                or offset % alignment):
            raise InventoryMismatch("unsupported source x86 FS displacement or alignment")
        op = "store_ptr" if store else "load_ptr" if pointer else "load64"
        return {"profile": f"x86_64_linux_fs_{op}_v1", ("value" if store else "result"): values[value],
                "site": {"function": self.name(function), **position},
                "instruction": position["source_instruction"] + drift, "offset": offset, "alignment": alignment}

    def linux_register_profile(self, function, require):
        rv = self.source_target == "riscv64-unknown-linux-gnu"
        abi = self.source_abi_witness(function)
        if rv:
            require(self.source_data_layout == "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
                    and abi and abi.get("target_cpu") == "generic-rv64"
                    and hashlib.sha256((abi.get("target_features") or "").encode()).hexdigest()
                    == "3bbb0b065d7c348bc95dcccad2c3f6925cd5396e5c3dd8578bfe1a98a93801dc")
        else:
            require(self.source_target == "aarch64-unknown-linux-gnu"
                    and self.source_data_layout == "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"
                    and abi == dict(target_cpu="generic", target_features="+fp-armv8,+neon,+outline-atomics,+v8a,-fmv"))
        return rv

    def tp_metadata(self, module):
        """Bind the sole named RV64 register to an ordinary singleton MDString tuple."""
        key = b"llvm.named.register.tp"
        names = []
        for node in self.sequence(self.GetFirstNamedMetadata, self.GetNextNamedMetadata, module):
            n = c.c_size_t()
            name = c.string_at(self.GetNamedMetadataName(node, c.byref(n)), n.value)
            if name.startswith(b"llvm.named.register"):
                names.append(name)
        if not names:
            return None
        if (names != [key] or self.source_target != "riscv64-unknown-linux-gnu"
                or self.GetNamedMetadataNumOperands(module, key) != 1):
            raise InventoryMismatch("unsupported named register metadata")
        nodes = (c.c_void_p * 1)()
        self.GetNamedMetadataOperands(module, key, nodes)
        node = nodes[0]
        if not node or not self.IsAMDNode(node) or self.GetMDNodeNumOperands(node) != 1:
            raise InventoryMismatch("invalid tp metadata tuple")
        part = (c.c_void_p * 1)()
        self.GetMDNodeOperands(node, part)
        if not part[0] or not self.IsAMDString(part[0]):
            raise InventoryMismatch("tp metadata requires an MDString")
        n = c.c_uint()
        text = self.GetMDString(part[0], c.byref(n))
        members = (c.c_void_p * 1)(self.ValueAsMetadata(part[0]))
        if (not text or n.value != 2 or c.string_at(text, n.value) != b"tp"
                or self.MDNodeInContext2(self.context, members, 1) != self.ValueAsMetadata(node)):
            raise InventoryMismatch("changed tp register or tuple identity")
        return node

    def thread_pointer_source(self, module, function, inst, position, values, register):
        def require(ok):
            if not ok:
                raise InventoryMismatch("unsupported thread-pointer source")

        rv = self.linux_register_profile(function, require)
        name = "llvm.read_register.i64" if rv else "llvm.thread.pointer.p0"
        family = b"llvm.read_register" if rv else b"llvm.thread.pointer"
        callee = self.GetCalledValue(inst)
        result = dict(kind="int", bits=64) if rv else dict(kind="pointer", address_space=0)
        args = [dict(kind="metadata")] if rv else []
        use = self.GetFirstUse(callee)
        require(self.name(callee) == name and self.GetIntrinsicID(callee)
                and self.GetIntrinsicID(callee) == self.LookupIntrinsicID(family, len(family))
                and position == dict(block=0, source_instruction=0)
                and use and not self.GetNextUse(use) and self.GetUser(use) == inst
                and not self.GetFirstBasicBlock(callee) and not self.GetVisibility(callee)
                and not self.GetLinkage(callee) and not self.GetPointerAddressSpace(self.TypeOf(callee))
                and not self.GetComdat(callee) and not self.GetAlignment(callee)
                and not self.GetFunctionCallConv(function) and not self.HasPersonalityFn(function)
                and not self.GetGC(function) and not self.GetComdat(function)
                and not self.GetGC(callee) and not self.HasPersonalityFn(callee) and not self.source_abi_witness(callee)
                and not self.IsFunctionVarArg(self.GlobalGetValueType(function))
                and not self.GetInstructionCallConv(inst) and not self.GetFunctionCallConv(callee)
                and self.GetTailCallKind(inst) in (0, 1) and not self.GetNumOperandBundles(inst)
                and self.GetCalledFunctionType(inst) == self.GlobalGetValueType(callee)
                and self.shape(self.GetCalledFunctionType(inst)) == dict(kind="function", result=result, params=args, variadic=False)
                and self.GetNumArgOperands(inst) == int(rv)
                and (not rv or register and self.GetOperand(inst, 0) == register))
        for value, call in ((inst, True), (callee, False)):
            require(self.control_effects(value, call) == dict(returns_twice=False)
                    and all(not self.slot_attributes(value, i, call) for i in range(1 + len(args))))
        allowed = {self.GetEnumAttributeKindForName(k, len(k)) for k in (b"strictfp", b"nounwind")}
        for attr in self.slot_attributes(inst, 0xffffffff, True):
            require(self.IsEnumAttribute(attr) and not self.GetEnumAttributeValue(attr)
                    and self.GetEnumAttributeKind(attr) in allowed)
        count = c.c_size_t()
        entries = self.InstructionGetAllMetadataOtherThanDebugLoc(inst, c.byref(count))
        debug = self.GetMDKindIDInContext(self.context, b"dbg", 3)
        try:
            require(all(self.ValueMetadataEntriesGetKind(entries, i) == debug for i in range(count.value)))
        finally:
            if entries:
                self.DisposeValueMetadataEntries(entries)

        self.check_linux_abi_flag(module, rv)
        source, key = THREAD_POINTERS[name]
        return dict(function=self.name(function), **position, instruction=0, result=values[inst],
                    source=source, intrinsic=name, register=key)

    def check_linux_abi_flag(self, module, rv, *, fixed_guard=False):
        def require(ok):
            if not ok:
                raise InventoryMismatch("invalid target ABI module flag")

        def text(item):
            length = c.c_uint()
            ptr = self.GetMDString(item, c.byref(length))
            return c.string_at(ptr, length.value) if ptr else b""

        key = b"llvm.module.flags"
        flags = (c.c_void_p * self.GetNamedMetadataNumOperands(module, key))()
        self.GetNamedMetadataOperands(module, key, flags)
        abi = []
        for node in flags:
            require(self.GetMDNodeNumOperands(node) == 3)
            items = (c.c_void_p * 3)()
            self.GetMDNodeOperands(node, items)
            require(self.IsAMDString(items[1]))
            if fixed_guard:
                require(not text(items[1]).startswith((b"stack-protector", b"stack-guard")))
            if text(items[1]) == b"target-abi":
                require(self.IsAConstantInt(items[0]) and self.GetIntTypeWidth(self.TypeOf(items[0])) == 32
                        and self.integer(items[0]) == 1 and self.IsAMDString(items[2]))
                abi.append(text(items[2]))
        require(abi == ([b"lp64d"] if rv else []))

    def check_linux_lp64(self, module, *, fixed_guard=False):
        layouts = {
            "x86_64-unknown-linux-gnu": X86_LINUX_DATA_LAYOUT,
            "aarch64-unknown-linux-gnu": "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
            "riscv64-unknown-linux-gnu": "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
        }
        if layouts.get(self.source_target) != self.source_data_layout:
            raise InventoryMismatch("unsupported original Linux LP64 layout")
        self.check_linux_abi_flag(module, self.source_target == "riscv64-unknown-linux-gnu", fixed_guard=fixed_guard)

    def versioned_alias_source(self, module):
        length = c.c_size_t()
        ptr = self.GetModuleInlineAsm(module, c.byref(length))
        if not length.value:
            return None
        raw = c.string_at(ptr, length.value)
        if b".symver" not in raw.lower():
            return None
        program = symbol_program(raw)

        def require(ok):
            if not ok:
                raise InventoryMismatch("unsupported versioned ELF source binding")

        self.check_linux_lp64(module)
        aliases = {self.name(a): a for a in self.sequence(self.GetFirstGlobalAlias, self.GetNextGlobalAlias, module)}
        symbols = set(aliases)
        for first, following in ((self.GetFirstFunction, self.GetNextFunction), (self.GetFirstGlobal, self.GetNextGlobal)):
            symbols.update(self.name(s) for s in self.sequence(first, following, module))
        require(not any("@" in name or chr(1) in name for name in symbols))
        owner = None
        for row in program["statements"]:
            op = row["operation"]
            if op["kind"] == "assign":
                require(op["alias"] not in symbols and op["target"] not in aliases)
            if op["kind"] != "symver":
                continue
            require(op["alias"] not in symbols and op["symbol"] in aliases)
            link = aliases[op["symbol"]]
            require(self.GetVisibility(link) == 0)
            seen = set()
            while self.IsAGlobalAlias(link):
                require(link not in seen and self.GetLinkage(link) == 0)
                seen.add(link)
                dest = self.AliasGetAliasee(link)
                require(dest and (self.IsAFunction(dest) or self.IsAGlobalAlias(dest))
                        and self.GlobalGetValueType(link) == self.GlobalGetValueType(dest))
                link = dest
            require((owner is None or owner == link) and self.GetFirstBasicBlock(link) and not self.GetComdat(link)
                    and version_identifier(self.name(link)) and self.GetLinkage(link) == 0 and self.GetVisibility(link) == 1
                    and not self.GetIntrinsicID(link) and not self.GetFunctionCallConv(link)
                    and not self.IsFunctionVarArg(self.GlobalGetValueType(link)))
            owner = link
        return program

    def frame_address_source(self, module, function, positions, params, values):
        """Independently recover a fixed frame observation and its only transfer."""
        def require(ok):
            if not ok:
                raise InventoryMismatch("unsupported source frameaddress sibling transfer")

        rv = self.linux_register_profile(function, require)
        require(list(positions.values()) == [dict(block=0, source_instruction=i) for i in range(3)]
                and [self.GetInstructionOpcode(i) for i in positions] == [45, 45, 1])
        read, transfer, ret = positions
        intrinsic, target = self.GetCalledValue(read), self.GetCalledValue(transfer)
        family = b"llvm.frameaddress"
        require(self.IsAFunction(target) and not self.GetIntrinsicID(target) and self.IsAFunction(intrinsic)
                and self.name(intrinsic) == "llvm.frameaddress.p0" and self.GetIntrinsicID(intrinsic)
                and self.GetIntrinsicID(intrinsic) == self.LookupIntrinsicID(family, len(family))
                and not self.GetFirstBasicBlock(intrinsic) and not self.GetFirstBasicBlock(target)
                and self.GetNumOperands(ret) == 0 and self.GetNumArgOperands(read) == 1
                and self.GetNumArgOperands(transfer) == 2 and self.IsAConstantInt(self.GetOperand(read, 0))
                and self.integer(self.GetOperand(read, 0)) == 0 and values.get(read) == 2 and len(params) == 2
                and self.GetOperand(transfer, 0) == params[0] and self.GetOperand(transfer, 1) == read)
        void, ptr, word = dict(kind="void"), dict(kind="pointer", address_space=0), dict(kind="int", bits=32)
        debug = self.GetMDKindIDInContext(self.context, b"dbg", 3)

        def metadata(value, getter):
            count = c.c_size_t()
            entries = getter(value, c.byref(count))
            try:
                require(all(self.ValueMetadataEntriesGetKind(entries, i) == debug for i in range(count.value)))
            finally:
                if entries:
                    self.DisposeValueMetadataEntries(entries)

        for fn, visibility, result, args in ((function, 0, void, [ptr, word]), (target, 1, void, [ptr, ptr]),
                                              (intrinsic, 0, ptr, [word])):
            require(not self.GetLinkage(fn) and not self.GetPointerAddressSpace(self.TypeOf(fn))
                    and self.GetVisibility(fn) == visibility and not self.GetDLLStorageClass(fn)
                    and not self.GetGC(fn) and not self.HasPersonalityFn(fn) and not self.GetComdat(fn)
                    and not self.HasPrefixData(fn) and not self.HasPrologueData(fn) and not self.GetAlignment(fn)
                    and self.shape(self.protected_signature(fn)) == dict(kind="function", params=args,
                                                                       result=result, variadic=False))
            metadata(fn, self.GlobalCopyAllMetadata)
        for inst, decl in ((read, intrinsic), (transfer, target)):
            require(self.GetTailCallKind(inst) == 1 and not self.GetNumOperandBundles(inst)
                    and self.protected_signature(inst, True) == self.GlobalGetValueType(decl))
        for inst in positions:
            metadata(inst, self.InstructionGetAllMetadataOtherThanDebugLoc)

        def string(getter, attr):
            size = c.c_uint()
            buf = getter(attr, c.byref(size))
            return c.string_at(buf, size.value).decode()

        def slots(value, attrs, args, strings=None):
            for index, expected in [(0xffffffff, attrs), (0, {}), *enumerate(args, 1)]:
                actual = self.slot_attributes(value, index, value in (read, transfer))
                enums = [(self.GetEnumAttributeKind(a), self.GetEnumAttributeValue(a)) for a in actual
                         if self.IsEnumAttribute(a)]
                text = [(string(self.GetStringAttributeKind, a), string(self.GetStringAttributeValue, a))
                        for a in actual if self.IsStringAttribute(a)]
                require(len(actual) == len(enums) + len(text)
                        and sorted(text) == sorted((strings or {}).items() if index == 0xffffffff else ())
                        and sorted(enums) == sorted((self.GetEnumAttributeKindForName(k.encode(), len(k)), n)
                                                     for k, n in expected.items()))

        abi = self.source_abi_witness(function)
        options = {"frame-pointer": "all", "stack-protector-buffer-size": "8", "no-trapping-math": "true",
                   "target-cpu": abi["target_cpu"], "target-features": abi["target_features"]}
        defined = dict(noundef=0)
        slots(function, dict(sspstrong=0, nounwind=0, uwtable=2, strictfp=0),
              [defined, dict(noundef=0, signext=0) if rv else defined], options)
        slots(target, {}, [defined, defined], options)
        slots(intrinsic, dict(nosync=0, nofree=0, memory=0, nounwind=0, nocallback=0, willreturn=0), [dict(immarg=0)])
        slots(read, dict(strictfp=0), [{}])
        slots(transfer, dict(strictfp=0, nounwind=0), [defined, defined])

        key = b"llvm.module.flags"
        flags = (c.c_void_p * self.GetNamedMetadataNumOperands(module, key))()
        self.GetNamedMetadataOperands(module, key, flags)
        frame, target_abi, debug_tracking = [], [], None
        for node in flags:
            require(self.GetMDNodeNumOperands(node) == 3)
            fields = (c.c_void_p * 3)()
            self.GetMDNodeOperands(node, fields)
            require(self.IsAMDString(fields[1]))
            key = string(self.GetMDString, fields[1])
            require(not key.startswith(("sign-return-address", "branch-target-enforcement", "guarded-control-stack")))
            if key == "frame-pointer":
                require(all(self.IsAConstantInt(x) and self.GetIntTypeWidth(self.TypeOf(x)) == 32
                            for x in (fields[0], fields[2])))
                frame.append((self.integer(fields[0]), self.integer(fields[2])))
            if key == "target-abi":
                require(self.IsAMDString(fields[2]) and self.IsAConstantInt(fields[0])
                        and self.GetIntTypeWidth(self.TypeOf(fields[0])) == 32 and self.integer(fields[0]) == 1)
                target_abi.append(string(self.GetMDString, fields[2]))
            if key == "debug-info-assignment-tracking":
                require(debug_tracking is None and self.IsAConstantInt(fields[0])
                        and self.GetIntTypeWidth(self.TypeOf(fields[0])) == 32 and self.integer(fields[0]) == 7)
                require(self.IsAConstantInt(fields[2]) and self.GetIntTypeWidth(self.TypeOf(fields[2])) == 1)
                debug_tracking = bool(self.ConstIntGetZExtValue(fields[2]))
        require(frame == [(7, 2)] and target_abi == (["lp64d"] if rv else []))
        records = []
        for inst, position in positions.items():
            for i, record in enumerate(self.sequence(self.GetFirstDbgRecord, self.GetNextDbgRecord, inst)):
                require(self.DbgRecordGetKind(record) == 2)
                records.append(dict(kind="value", ordinal=i, site=dict(function=self.name(function), **position)))
        return dict(function=self.name(function), callee=self.name(target), tracking=debug_tracking, records=records)

    def frame_stack_source(self, function, inst, positions, params, values, cet):
        """Independently recover the single RSP observation and its only consumer."""
        def require(ok):
            if not ok:
                raise InventoryMismatch("unsupported source x86 frame stack pointer transfer")

        pointer, void = dict(kind="pointer", address_space=0), dict(kind="void")
        def signature(result, *args):
            return dict(kind="function", params=list(args), result=result, variadic=False)

        def enum(name):
            return self.GetEnumAttributeKindForName(name, len(name))

        def argument_slots(value, call=False):
            require(not self.slot_attributes(value, 0, call))
            for slot in (1, 2):
                for attr in self.slot_attributes(value, slot, call):
                    require(self.IsEnumAttribute(attr) and self.GetEnumAttributeKind(attr) == enum(b"noundef")
                            and not self.GetEnumAttributeValue(attr))

        def ordinary(fn):
            require(not self.GetPointerAddressSpace(self.TypeOf(fn)) and not self.GetComdat(fn)
                    and not self.GetDLLStorageClass(fn) and not self.GetGC(fn) and not self.HasPersonalityFn(fn)
                    and not self.HasPrefixData(fn) and not self.HasPrologueData(fn)
                    and not self.control_effects(fn).get("noreturn"))
            argument_slots(fn)

        def debug_only(row, getter):
            count = c.c_size_t()
            entries = getter(row, c.byref(count))
            try:
                dbg = self.GetMDKindIDInContext(self.context, b"dbg", 3)
                require(all(self.ValueMetadataEntriesGetKind(entries, i) == dbg for i in range(count.value)))
            finally:
                if entries:
                    self.DisposeValueMetadataEntries(entries)

        ordinary(function)
        debug_only(function, self.GlobalCopyAllMetadata)
        require(cet and self.source_target == "x86_64-unknown-linux-gnu"
                and self.source_data_layout == X86_LINUX_DATA_LAYOUT and self.source_abi_witness(function) == X86_BASELINE_ABI
                and self.GetLinkage(function) in (0, 8, 9)
                and self.shape(self.protected_signature(function)) == signature(void, pointer, dict(kind="int", bits=32))
                and self.strict_fp(function))
        frame = []
        allowed = {enum(k) for k in (b"sspstrong", b"strictfp", b"nounwind", b"uwtable")}
        for attr in self.slot_attributes(function, 0xffffffff, False):
            if self.IsEnumAttribute(attr):
                require(self.GetEnumAttributeKind(attr) in allowed)
                continue
            require(self.IsStringAttribute(attr))
            n = c.c_uint()
            data = self.GetStringAttributeKind(attr, c.byref(n))
            key = c.string_at(data, n.value)
            data = self.GetStringAttributeValue(attr, c.byref(n))
            value = c.string_at(data, n.value)
            if key == b"frame-pointer":
                frame.append(value)
            else:
                require(key in (b"target-cpu", b"target-features", b"stack-protector-buffer-size", b"tune-cpu")
                        or (key, value) == (b"min-legal-vector-width", b"0"))
        require(frame == [b"all"] and len(positions) == 3 and next(iter(positions)) == inst
                and all(pos["block"] == 0 for pos in positions.values())
                and [self.GetInstructionOpcode(row) for row in positions] == [45, 45, 1])
        _, call, ret = positions
        asm, target = self.GetCalledValue(inst), self.GetCalledValue(call)
        require(not self.GetNumOperands(ret) and self.IsAFunction(target) and not self.GetIntrinsicID(target)
                and not self.GetFirstBasicBlock(target) and not self.GetLinkage(target) and self.GetVisibility(target) == 1
                and self.protected_signature(call, call=True) == self.protected_signature(target)
                and self.shape(self.GetCalledFunctionType(call)) == signature(void, pointer, pointer)
                and self.GetNumArgOperands(call) == 2 and not self.GetNumOperandBundles(call)
                and self.GetTailCallKind(call) == 1 and self.GetOperand(call, 0) == params[0]
                and self.GetOperand(call, 1) == inst and not self.GetNumArgOperands(inst)
                and not self.GetNumOperandBundles(inst) and not self.GetPointerAddressSpace(self.TypeOf(asm))
                and self.GetCalledFunctionType(inst) == self.GetInlineAsmFunctionType(asm))
        ordinary(target)
        debug_only(target, self.GlobalCopyAllMetadata)
        argument_slots(call, True)
        attrs = self.slot_attributes(call, 0xffffffff, True)
        require(len(attrs) == 2 and all(self.IsEnumAttribute(a) and not self.GetEnumAttributeValue(a) for a in attrs)
                and {self.GetEnumAttributeKind(a) for a in attrs} == {enum(b"nounwind"), enum(b"strictfp")})
        for row in (call, ret):
            debug_only(row, self.InstructionGetAllMetadataOtherThanDebugLoc)
        site = self.inline_site(inst, asm, self.name(function), 0, 0, values, strict_register=True)
        location = site["srcloc"]
        require(not site["assembly"] and bytes(site["constraints"]) == b"={rsp},~{dirflag},~{fpsr},~{flags}"
                and site["side_effects"] and site["tail_kind"] == 1 and not site.get("constant_ranges")
                and not any(site[k] for k in ("align_stack", "dialect", "can_unwind", "calling_convention"))
                and site["attributes"] == [dict(index=0xffffffff, name=k, value=0) for k in ("nounwind","strictfp")]
                and site["signature"] == signature(pointer) and site["result_type"] == pointer
                and location and location["storage"] == "uniqued" and len(location["operands"]) == 1
                and location["operands"][0]["width"] == 64)
        return dict(site=site["site"], result=site["result_id"], srcloc=int(location["operands"][0]["bits"]),
                    callee=self.name(target))

    def rotate_source(self, function, inst, position, values):
        callee = self.GetCalledValue(inst)
        integer = self.GetTypeKind(self.TypeOf(inst)) == 8
        arg = {"kind":"int", "bits":64} if integer else {"kind":"pointer", "address_space":0}
        profile = "x86_64_linux_ror17_i64_v1" if integer else "x86_64_linux_rol17_ptr_v1"
        if (self.source_target != "x86_64-unknown-linux-gnu" or self.PointerSize(self.layout) != 8
                or self.ByteOrder(self.layout) != 1 or self.GetNumOperandBundles(inst)
                or not self.strict_fp(function) or self.GetNumArgOperands(inst) != 1
                or self.GetCalledFunctionType(inst) != self.GetInlineAsmFunctionType(callee)
                or self.GetPointerAddressSpace(self.TypeOf(callee))
                or self.source_abi_witness(function) not in (
                    None, {"target_cpu":"x86-64", "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"})):
            raise InventoryMismatch("unsupported x86 rotate target or ABI")
        for token in self.source_data_layout.split("-"):
            fields = token.split(":")
            if (re.fullmatch("p0*", fields[0]) and (fields[1] != "64" or len(fields) >= 5 and fields[4] != "64")
                    or fields[0] == "ni" or token[:1] in "AGP" and token[1:] != "0"):
                raise InventoryMismatch("unsupported x86 rotate pointer layout")
        site = self.inline_site(inst, callee, self.name(function), position["block"],
                                position["source_instruction"], values, strict_register=True)
        location = site["srcloc"]
        if (bytes(site["assembly"]) != (b"ror $$2*8+1, $0" if integer else b"rol $$2*8+1, $0")
                or bytes(site["constraints"]) != b"=r,0,~{dirflag},~{fpsr},~{flags}"
                or any(site[key] for key in ("side_effects", "align_stack", "dialect", "can_unwind", "calling_convention"))
                or site["tail_kind"] != 1 or site.get("constant_ranges")
                or site["attributes"] != [dict(index=0xffffffff, name=k, value=0) for k in ("memory","nounwind","strictfp")]
                or site["signature"] != dict(kind="function", params=[arg], result=arg, variadic=False)
                or site["result_type"] != arg or self.GetOperand(inst, 0) not in values
                or not location or location["storage"] != "uniqued" or len(location["operands"]) != 1
                or location["operands"][0]["width"] != 64):
            raise InventoryMismatch("unsupported x86 rotate contract")
        return dict(profile=profile, site=site["site"], input=values[self.GetOperand(inst, 0)],
                    result=site["result_id"], srcloc=int(location["operands"][0]["bits"]))

    def fs_rotate_inputs(self, positions, rotates, params, values):
        """Recognize only a direct same-block XOR of an FS read and a pointer formal."""
        ordered = list(positions)
        formals = set(params)
        for index, rotate in enumerate(ordered):
            if rotate not in rotates or positions[rotate]["source_instruction"] < 4:
                continue
            prefix = ordered[index - 4:index]
            cast, load, mix, pointer = prefix
            if self.GetInstructionOpcode(cast) == 27:
                cast, load = load, cast
            if [self.GetInstructionOpcode(i) for i in (cast, load, mix, pointer)] != [39, 27, 25, 40]:
                continue
            formal = self.GetOperand(cast, 0)
            operands = [self.GetOperand(mix, i) for i in (0, 1)]
            if (formal not in formals or self.GetTypeKind(self.TypeOf(formal)) != 12
                    or self.GetPointerAddressSpace(self.TypeOf(formal)) != 0
                    or self.GetPointerAddressSpace(self.TypeOf(self.GetOperand(load, 0))) != 257
                    or set(operands) != {cast, load} or self.GetOperand(pointer, 0) != mix
                    or self.GetOperand(rotate, 0) != pointer):
                continue
            yield dict(function=rotates[rotate]["site"]["function"], result=values[rotate],
                       parameter=values[formal], load=values[load], prefix=[values[i] for i in prefix],
                       operands=[values[i] for i in operands])

    def fp_register_barrier_site(self, instruction, callee, function, block, ordinal, values):
        # Read genuine LLVM objects independently; no production shape predicate.
        number = c.c_size_t()
        attachments = self.InstructionGetAllMetadataOtherThanDebugLoc(instruction, c.byref(number))
        kind = self.GetMDKindIDInContext(self.context, b"srcloc", 6)
        try:
            for index in range(number.value):
                if self.ValueMetadataEntriesGetKind(attachments, index) == kind:
                    if self.GetMetadataKind(self.ValueMetadataEntriesGetMetadata(attachments, index)) != 4:
                        raise InventoryMismatch("FP register barrier srcloc is not an actual MDTuple")
        finally:
            if attachments: self.DisposeValueMetadataEntries(attachments)
        site = self.linux_syscall_site(instruction, callee, function, block, ordinal, values)
        site.update(original_target=self.source_target,
                    fast_math=self.GetFastMathFlags(instruction),
                    operand_bundles=self.GetNumOperandBundles(instruction),
                    call_opcode=self.GetInstructionOpcode(instruction))
        return site

    def linux_constant_range(self, instruction, slot, original, *, width_required=64):
        """Independent actual-slot identity proof, not a production decoder."""
        count = self.GetNumArgOperands(instruction)
        if slot == 0xffffffff or type(slot) is not int or slot < 0 or slot > count:
            raise InventoryMismatch("source ConstantRange has no result/argument slot")
        ty = self.TypeOf(instruction) if slot == 0 else self.TypeOf(self.GetOperand(instruction, slot - 1))
        if self.GetTypeKind(ty) != 8 or self.GetIntTypeWidth(ty) != width_required:
            raise InventoryMismatch(f"source inline assembly ConstantRange is not its original i{width_required} slot")
        kind = self.GetEnumAttributeKindForName(b"range", 5)
        if (not kind or self.IsStringAttribute(original) or self.IsTypeAttribute(original)
                or self.IsEnumAttribute(original) or self.GetEnumAttributeKind(original) != kind):
            raise InventoryMismatch("source ConstantRange kind/storage mismatch")
        # Quoted source identifiers and strings cannot contribute candidates.
        text, pieces, start = self.printed(instruction), [], 0
        while start < len(text):
            quote = text.find('"', start)
            if quote < 0:
                pieces.append(text[start:]);break
            pieces.append(text[start:quote]);index = quote + 1
            while index < len(text) and text[index] != '"':
                if text[index] == "\\":
                    if not re.fullmatch(r"[A-Fa-f0-9]{2}", text[index + 1:index + 3]):
                        raise InventoryMismatch("unknown independent range transport escape")
                    index += 3
                else:index += 1
            if index >= len(text):
                raise InventoryMismatch("unterminated independent range transport quote")
            pieces.append(" ");start = index + 1
        candidates = set()
        for segment in pieces:
            for hit in re.finditer(r"(?<![A-Za-z0-9_.$@%])range\(", segment):
                parsed = re.match(r"range\(i([1-9][0-9]*) (-?(?:0|[1-9][0-9]*)), (-?(?:0|[1-9][0-9]*))\)", segment[hit.start():])
                if parsed is None or len(parsed[1]) > 3:
                    raise InventoryMismatch("unknown independent range candidate syntax")
                width = int(parsed[1])
                if not (1 <= width <= 64 or width == 128):
                    raise InventoryMismatch("independent range width outside native integer profile")
                spellings = parsed[2], parsed[3]
                if any(len(part.lstrip('-')) > len(str(1 << (width - 1))) for part in spellings):
                    raise InventoryMismatch("independent range candidate exceeds source integer width")
                endpoints = tuple(int(part) for part in spellings)
                if any(str(number) != spelling or not -(1 << (width - 1)) <= number < (1 << (width - 1))
                       for number, spelling in zip(endpoints,spellings)):
                    raise InventoryMismatch("noncanonical independent range printer bits")
                lower, upper = (number % (1 << width) for number in endpoints)
                if lower == upper and lower != 0:
                    raise InventoryMismatch("independent range rejects full/invalid equal bounds")
                candidates.add((width,lower,upper))
        matches = []
        for width, lower, upper in sorted(candidates):
            if width != width_required:continue
            limbs = (width + 63) // 64
            word = c.c_ulonglong
            lows = (word * limbs)(*((lower >> (64 * i)) & ((1 << 64) - 1) for i in range(limbs)))
            highs = (word * limbs)(*((upper >> (64 * i)) & ((1 << 64) - 1) for i in range(limbs)))
            if self.CreateConstantRangeAttribute(self.context, kind, width, lows, highs) == original:
                matches.append((lower,upper))
        if len(matches) != 1:
            raise InventoryMismatch("independent range lacks unique original callslot AttributeRef identity")
        lower, upper = matches[0]
        return {"index":slot,"name":"range","schema":"ocore.llvm-constant-range-attribute/v1",
                "storage":"context_uniqued_constant_range_attribute","width":width_required,
                "lower":str(lower),"upper":str(upper)}

    def read(self, path):
        source = artifact(path)
        raw = Path(path).read_bytes()
        self.context = self.ContextCreate()
        self.platform_locations = {}
        module, error = c.c_void_p(), c.c_void_p()
        buffer = self.CreateMemoryBufferWithMemoryRangeCopy(raw, len(raw), b"independent-inventory")
        self.layout = None
        try:
            if self.ParseIRInContext(self.context, buffer, c.byref(module), c.byref(error)):
                raise InventoryMismatch("independent LLVM parse failed")
            if self.VerifyModule(module, 2, c.byref(error)):
                raise InventoryMismatch("independent LLVM verifier rejected source")
            self.source_target = (self.GetTarget(module) or b"").decode()
            self.source_data_layout = self.GetDataLayoutStr(module).decode()
            self.layout = self.CreateTargetData(self.GetDataLayoutStr(module))
            output = {"source": source, "llvm_library": self.library, "data_layout": self.GetDataLayoutStr(module).decode(),
                      "target_triple": (self.GetTarget(module) or b"").decode(),
                      "functions": {}, "globals": {}, "aliases": {}, "strict_fp_required": False}
            program = self.versioned_alias_source(module)
            if program is not None:
                output["elf_module_symbols"] = program
            tp_register = self.tp_metadata(module)
            cet = self.x86_protection(module)
            if cet:
                output["x86_branch_protection"] = cet
            effects = {f: self.control_effects(f)
                       for f in self.sequence(self.GetFirstFunction, self.GetNextFunction, module)}
            self.byval_payloads = {}
            self.byval_uses_fp = False
            copies = {fn: self.byval_arguments(fn) for fn in effects}
            byval_use = None
            if any(copies.values()):
                self.check_linux_abi_flag(module, False)
                # Count source operations even in cold blocks and siblings.
                # A missing MIR operation cannot make an active profile inert.
                length = c.c_size_t()
                self.GetModuleInlineAsm(module, c.byref(length))
                byval_use = dict(atomic_instructions=0, inline_assembly=0, module_assembly_bytes=length.value)
                output["byval_profile_use"] = byval_use
            vector_functions = {}
            for function in effects:
                name = self.name(function)
                if name.startswith(("llvm.scmp.", "llvm.ucmp.", "llvm.cttz.")):
                    self.scalar_graph_source(function, name)
                if self.GetSection(function) is not None:
                    raise InventoryMismatch("unsupported source function section")
                output["strict_fp_required"] |= self.strict_fp(function)
                uses = Counter()
                params = (c.c_void_p * self.CountParams(function))()
                self.GetParams(function, params)
                values = {value: index for index, value in enumerate(params)}
                blocks = list(self.sequence(self.GetFirstBasicBlock, self.GetNextBasicBlock, function))
                positions = {}
                for block_id, block in enumerate(blocks):
                    for ordinal, instruction in enumerate(self.sequence(self.GetFirstInstruction, self.GetNextInstruction, block)):
                        positions[instruction] = {"block": block_id, "source_instruction": ordinal}
                        if self.GetTypeKind(self.TypeOf(instruction)) != 0:
                            values[instruction] = len(values)
                rotates, frames, tp_read, thread_reads, atomics = {}, {}, None, set(), set()
                for inst, position in positions.items():
                    if self.GetInstructionOpcode(inst) != 45:
                        continue
                    callee = self.GetCalledValue(inst)
                    if self.IsAFunction(callee) and self.name(callee) in THREAD_POINTERS:
                        if "thread_pointer_reads" in output:
                            raise InventoryMismatch("multiple thread-pointer reads")
                        site = self.thread_pointer_source(module, function, inst, position, values, tp_register)
                        output["thread_pointer_reads"] = [site]
                        tp_read = inst
                    if not self.IsAInlineAsm(callee):
                        continue
                    kind = self.GetTypeKind(self.TypeOf(inst))
                    if kind == 8:
                        size = c.c_size_t()
                        asm = self.GetInlineAsmAsmString(self.GetCalledValue(inst), c.byref(size))
                        text = c.string_at(asm, size.value)
                        if text in (b"mov %fs:0,$0", b"mrs $0,tpidr_el0", b"mv $0, tp"):
                            site = self.inline_site(inst, callee, name, position["block"],
                                                    position["source_instruction"], values, strict_register=True)
                            output.setdefault("linux_thread_reads", []).append(site)
                            thread_reads.add(inst)
                        if text in (b"xchg $0, $1", b"lock ; xadd $0, $1", b"lock ; cmpxchg $3, $1"):
                            site = self.x86_inline_atomic_site(inst, callee, function, position, values)
                            output.setdefault("x86_inline_atomics", []).append(site)
                            atomics.add(inst)
                        if text == b"ror $$2*8+1, $0":
                            rotates[inst] = self.rotate_source(function, inst, position, values)
                        continue
                    if kind != 12:
                        continue
                    if self.GetNumArgOperands(inst):
                        rotates[inst] = self.rotate_source(function, inst, position, values)
                    else:
                        frames[inst] = self.frame_stack_source(function, inst, positions, params, values, cet)
                if rotates:
                    output.setdefault("x86_pointer_rotates", []).extend(rotates.values())
                    for link in self.fs_rotate_inputs(positions, rotates, params, values):
                        output.setdefault("x86_fs_rotate_inputs", []).append(link)
                if atomics:
                    output.setdefault("x86_atomic_inputs", {})[name] = self.x86_atomic_bindings(
                        atomics, positions, values, blocks)
                registers = rotates.keys() | frames.keys() | thread_reads | atomics
                if tp_read is not None:
                    registers.add(tp_read)
                policy = self.stack_policy(function, positions, registers=registers,
                                           record_context=(output, values, blocks, cet, tp_read, module))
                if any(self.GetInstructionOpcode(i) == 45 and self.IsAFunction(self.GetCalledValue(i))
                       and self.name(self.GetCalledValue(i)) == "llvm.frameaddress.p0" for i in positions):
                    if not policy or "frame_address" in output:
                        raise InventoryMismatch("frameaddress requires a unique protected forwarder")
                    output["frame_address"] = self.frame_address_source(module, function, positions, params, values)
                if frames:
                    if not policy:
                        raise InventoryMismatch("original x86 stack pointer read requires sspstrong")
                    output.setdefault("x86_frame_stack_pointers", []).extend(frames.values())
                if policy:
                    output.setdefault("stack_protection", []).append(policy)
                sites, direct_calls, references, indirect, phis, code_sites, control_calls = [], [], set(), [], [], [], []
                has_checkpoint = False
                primitive_counts, gep_counts = Counter(), Counter()
                ssa_calls, vector_sites, linux_syscalls, pointer_integer_sites, fp_register_barriers = [], [], [], [], []
                if self.HasPersonalityFn(function):
                    references.add(self.address(self.GetPersonalityFn(function))[0])
                for block_id, block in enumerate(blocks):
                    drift = 0
                    for ordinal, instruction in enumerate(self.sequence(self.GetFirstInstruction, self.GetNextInstruction, block)):
                        opcode = self.GetInstructionOpcode(instruction)
                        if byval_use is not None:
                            if opcode in (55, 56, 57) or (opcode in (27, 28) and self.GetOrdering(instruction)):
                                byval_use["atomic_instructions"] += 1
                            if opcode in (5, 45, 67) and self.IsAInlineAsm(self.GetCalledValue(instruction)):
                                byval_use["inline_assembly"] += 1
                        result_type = self.TypeOf(instruction)
                        if instruction in rotates:
                            drift += FS_ROTATE_DRIFT[rotates[instruction]["profile"]]
                        if self.GetTypeKind(result_type) == 12 and self.GetPointerAddressSpace(result_type):
                            raise InventoryMismatch("unsupported non-default pointer instruction result")
                        fs_pointer = None
                        if opcode in (27, 28):
                            pointer = self.GetOperand(instruction, 1 if opcode == 28 else 0)
                            if self.GetPointerAddressSpace(self.TypeOf(pointer)) == 257:
                                fs_pointer = pointer
                                key = "x86_fs_stores" if opcode == 28 else "x86_fs_reads"
                                output.setdefault(key, []).append(
                                    self.fs_source(function, instruction, positions[instruction], values, drift))
                        vector_site = self.vector_site(instruction, values, blocks, block_id)
                        if vector_site is not None:
                            vector_sites.append(vector_site)
                        primitive = {8: "binary:add", 10: "binary:sub", 12: "binary:mul",
                                     14: "binary:u_div", 15: "binary:s_div", 17: "binary:u_rem", 18: "binary:s_rem",
                                     20: "binary:shl", 21: "binary:l_shr", 22: "binary:a_shr",
                                     23: "binary:and", 24: "binary:or", 25: "binary:xor",
                                     42: "i_cmp", 46: "select", 68: "freeze", 29: "gep",
                                     30: "cast:trunc", 31: "cast:z_ext", 32: "cast:s_ext",
                                     33: "cast:fp_to_ui", 34: "cast:fp_to_si", 35: "cast:ui_to_fp",
                                     36: "cast:si_to_fp", 37: "cast:fp_trunc", 38: "cast:fp_ext",
                                     39: "cast:ptr_to_int", 40: "cast:int_to_ptr", 41: "cast:bitcast"}.get(opcode)
                        if primitive:
                            primitive_counts[primitive] += 1
                        # Byte-offset GEP lowering contributes integer arithmetic
                        # without corresponding source binary instructions. Derive
                        # only those exact counts independently from source types.
                        if opcode == 29:
                            current = self.GetGEPSourceElementType(instruction)
                            for index in range(1, self.GetNumOperands(instruction)):
                                value = self.GetOperand(instruction, index)
                                if index > 1 and self.GetTypeKind(current) == 10:
                                    if not self.IsAConstantInt(value):
                                        raise InventoryMismatch("nonconstant source struct GEP field")
                                    fields = (c.c_void_p * self.CountStructElementTypes(current))()
                                    self.GetStructElementTypes(current, fields)
                                    current = fields[self.integer(value)]
                                    continue
                                if index > 1:
                                    if self.GetTypeKind(current) != 11:
                                        raise InventoryMismatch("unmapped source GEP index type")
                                    current = self.GetElementType(current)
                                if not self.IsAConstantInt(value):
                                    index_type = self.TypeOf(value)
                                    if self.GetTypeKind(index_type) != 8:
                                        raise InventoryMismatch("unmapped nonscalar source GEP index")
                                    index_width = self.GetIntTypeWidth(index_type)
                                    if index_width < 64:
                                        gep_counts["cast:s_ext"] += 1
                                    if self.ABISizeOfType(self.layout, current) != 1:
                                        gep_counts["binary:mul"] += 1
                                    gep_counts["binary:add"] += 1
                        pending = [self.GetOperand(instruction, index) for index in range(self.GetNumOperands(instruction))]
                        while pending:
                            value = pending.pop()
                            # Only a fixed FS memory address may be a non-AS0 pointer operand.
                            # Walk nested constant expressions too, before counting symbols.
                            ty = self.TypeOf(value)
                            if value != fs_pointer and self.GetTypeKind(ty) == 12 and self.GetPointerAddressSpace(ty):
                                raise InventoryMismatch("unsupported non-default pointer operand")
                            if self.IsAGlobalVariable(value) or self.IsAFunction(value) or self.IsAGlobalAlias(value):
                                references.add(self.name(value))
                            elif self.IsABlockAddress(value):
                                references.add(self.code_address(value)["function"])
                            elif self.IsAConstantExpr(value) or (value not in values and self.GetTypeKind(self.TypeOf(value)) in (10, 11)):
                                pending.extend(self.GetOperand(value, index) for index in range(self.GetNumOperands(value)))
                        opcode = self.GetInstructionOpcode(instruction)
                        pointer_site = self.instruction_constant_pointer_integers(instruction, values, blocks)
                        if pointer_site:
                            pointer_op, conversions = pointer_site
                            pointer_integer_sites.append({"block": block_id, "result_id": values.get(instruction),
                                "op": pointer_op, "conversions": sorted(conversions, key=lambda item: repr(item["path"]))})
                        code_site = self.instruction_code_addresses(instruction, values, blocks)
                        if code_site:
                            operation, addresses = code_site
                            code_sites.append({"block": block_id, "result_id": values.get(instruction),
                                "op": operation, "addresses": sorted(addresses, key=lambda item: repr(item["path"]))})
                        if opcode == 4:
                            indirect.append({"block": block_id,
                                "address": self.operand(self.GetOperand(instruction, 0), values),
                                "destinations": [blocks.index(self.GetSuccessor(instruction, index))
                                                 for index in range(self.GetNumSuccessors(instruction))]})
                        if opcode == 44:
                            phis.append({"block": block_id, "result_id": values[instruction],
                                "result_type": self.shape(self.TypeOf(instruction)),
                                "incoming": [{"block": blocks.index(self.GetIncomingBlock(instruction, index)),
                                              "value": self.operand(self.GetIncomingValue(instruction, index), values)}
                                             for index in range(self.CountIncoming(instruction))]})
                        if self.GetInstructionOpcode(instruction) in (5, 45, 67):
                            self.stack_policy(instruction, (), call=True)
                            output["strict_fp_required"] |= self.strict_fp(instruction, call=True)
                            callee = self.GetCalledValue(instruction)
                            byval = self.byval_arguments(instruction, call=True)
                            if (byval != copies.get(callee, [])
                                    or self.byval_payloads.get(instruction) != self.byval_payloads.get(callee)):
                                raise InventoryMismatch("byval call and declaration disagree")
                            if self.IsAInlineAsm(callee) and instruction not in registers:
                                shape = self.shape(self.TypeOf(instruction))
                                if shape.get("kind") == "float":
                                    fp_register_barriers.append(self.fp_register_barrier_site(instruction, callee, name, block_id, ordinal, values))
                                else:
                                    site = self.linux_syscall_site(instruction, callee, name, block_id, ordinal, values)
                                    mask = "sigmask_blocks" in output.get("fixed_stack_guard", {})
                                    if not mask and site["constraints"] == list(FUTEX_CONSTRAINTS):
                                        site["futex_inputs"] = self.futex_inputs(function, instruction, positions, params, values)
                                    elif not mask and any(site["constraints"] == list(row[1])
                                                          for row in SIGMASK_CALLS.values()):
                                        raise InventoryMismatch("unprotected signal mask register binding")
                                    linux_syscalls.append(site)
                            if self.IsAFunction(callee) and not self.GetIntrinsicID(callee):
                                args = [self.GetOperand(instruction, index) for index in range(self.GetNumArgOperands(instruction))]
                                witnesses = {}
                                for index, value in enumerate(args):
                                    if self.IsAInstruction(value) and self.GetInstructionOpcode(value) == 31:
                                        operand = self.GetOperand(value, 0)
                                        witnesses[str(index)] = {"result_id": values[value],
                                            "source_type": self.shape(self.TypeOf(operand)),
                                            "result_type": self.shape(self.TypeOf(value)),
                                            "operand": self.operand(operand, values), **positions[value]}
                                direct_targets = None
                                node = self.GetMetadata(instruction, self.GetMDKindIDInContext(self.context, b"callees", 7))
                                if node:
                                    if opcode not in (5, 45) or not self.IsAMDNode(node):
                                        raise InventoryMismatch("direct callees requires an original call/invoke MDTuple")
                                    members = (c.c_void_p * self.GetMDNodeNumOperands(node))()
                                    self.GetMDNodeOperands(node, members)
                                    if any(not item or not self.IsAFunction(item) or self.GetIntrinsicID(item) for item in members):
                                        raise InventoryMismatch("direct callees requires ordinary original functions")
                                    direct_targets = [self.name(item) for item in members]
                                    if self.name(callee) not in direct_targets:
                                        raise InventoryMismatch("direct callees excludes its original named target")
                                direct_calls.append({"callee": self.name(callee),
                                    "kind": {45: "call", 5: "invoke", 67: "call_br"}[opcode],
                                    "block": block_id, "source_instruction": ordinal,
                                    "result_id": values.get(instruction),
                                    "type": self.shape(self.GetCalledFunctionType(instruction)),
                                    "calling_convention": self.GetInstructionCallConv(instruction),
                                    **({"argument_storage": byval} if byval else {}),
                                    "extension_attributes": self.extension_vectors(instruction, call=True),
                                    "arg_types": [self.shape(self.TypeOf(value)) for value in args],
                                    "args": [self.operand(value, values) for value in args],
                                    "z_ext_producers": witnesses, "callees": direct_targets})

                            if not self.IsAInlineAsm(callee) and not (self.IsAFunction(callee) and self.GetIntrinsicID(callee)):
                                control_calls.append({"op": {45: "call", 5: "invoke", 67: "call_br"}[self.GetInstructionOpcode(instruction)],
                                    "block": block_id, "callee": self.operand(callee, values),
                                    "result_id": values.get(instruction),
                                    "result_type": self.shape(self.TypeOf(instruction)),
                                    "args": [self.operand(self.GetOperand(instruction, i), values)
                                             for i in range(self.GetNumArgOperands(instruction))],
                                    "control_effects": self.control_effects(instruction, call=True)})
                                if (opcode == 45 and (control_calls[-1]["control_effects"]["returns_twice"]
                                                     or effects.get(callee, {}).get("returns_twice"))):
                                    has_checkpoint = True

                            if callee in values:
                                kind = self.GetMDKindIDInContext(self.context, b"callees", 7)
                                node = self.GetMetadata(instruction, kind)
                                targets = None
                                if node:
                                    if not self.IsAMDNode(node):
                                        raise InventoryMismatch("callees requires an independently parsed MDTuple")
                                    members = (c.c_void_p * self.GetMDNodeNumOperands(node))()
                                    self.GetMDNodeOperands(node, members)
                                    if any(not item or not self.IsAFunction(item) or self.GetIntrinsicID(item)
                                           for item in members):
                                        raise InventoryMismatch("callees requires ordinary original function members")
                                    if any(copies[item] for item in members):
                                        raise InventoryMismatch("indirect target uses byval storage")
                                    targets = [self.name(item) for item in members]
                                ssa_calls.append({"block": block_id, "source_instruction": ordinal,
                                    "op": {5: "invoke", 45: "call", 67: "callbr"}[opcode],
                                    "callee": self.operand(callee, values),
                                    "result_id": values.get(instruction),
                                    "type": self.shape(self.GetCalledFunctionType(instruction)),
                                    "calling_convention": self.GetInstructionCallConv(instruction),
                                    "args": [self.operand(self.GetOperand(instruction, index), values)
                                             for index in range(self.GetNumArgOperands(instruction))],
                                    "callees": targets})
                            if self.IsAFunction(callee) and self.GetIntrinsicID(callee):
                                uses[self.name(callee)] += 1
                                intrinsic_name = self.name(callee)
                                sites.append({"name": intrinsic_name, "block": block_id, "source_instruction": ordinal,
                                    "result_id": values.get(instruction),
                                    "result_type": self.shape(self.TypeOf(instruction)),
                                    "arg_types": [self.shape(self.TypeOf(self.GetOperand(instruction, index)))
                                                  for index in range(self.GetNumArgOperands(instruction))],
                                    "args": [self.operand(self.GetOperand(instruction, index), values)
                                             for index in range(self.GetNumArgOperands(instruction))],
                                    "fast_math": self.GetFastMathFlags(instruction) if intrinsic_name.startswith(("llvm.fabs.", "llvm.floor.", "llvm.ceil.", "llvm.trunc.", "llvm.experimental.constrained.fmul.")) else 0})
                                if intrinsic_name in SCALAR_GRAPH_IDS:
                                    if intrinsic_name in TRAILING_WIDTHS and (
                                            self.GetNumArgOperands(instruction) != 2
                                            or not self.IsAConstantInt(self.GetOperand(instruction, 1))):
                                        raise InventoryMismatch("expected constant i1 trailing-zero poison flag")
                                    if (opcode != 45 or self.GetInstructionCallConv(instruction)
                                            or self.GetNumOperandBundles(instruction) or self.GetTailCallKind(instruction) == 2
                                            or self.GetCalledFunctionType(instruction) != self.GlobalGetValueType(callee)
                                            or any(self.control_effects(instruction, call=True).values())
                                            or self.extension_vectors(instruction, call=True) != dict(params=[[], []], result=[])):
                                        raise InventoryMismatch("changed scalar graph call contract")
                                    users = [self.GetUser(use) for use in self.sequence(
                                        self.GetFirstUse, self.GetNextUse, instruction)]
                                    if any(user not in positions for user in users):
                                        raise InventoryMismatch("scalar graph result used outside its source function")
                                    sites[-1]["use_count"] = len(users)
                                    sites[-1]["direct_returns"] = sorted(
                                        positions[user]["block"] for user in users if self.GetInstructionOpcode(user) == 1)
                                    # Bind direct arithmetic, comparison, select, cast, PHI and freeze consumers
                                    # to their original owner, result and operand slots.
                                    scalar = {8, 10, 12, 14, 15, 17, 18, *range(20, 26), 30, 31, 32, 42, 44, 46, 68}
                                    for user in users:
                                        consumer = self.GetInstructionOpcode(user)
                                        if consumer == 45:
                                            dest = self.GetCalledValue(user)
                                            if self.IsAFunction(dest) and self.name(dest) in THREE_WAY_IDS:
                                                continue
                                        if consumer == 28 and (self.GetOrdering(user) or self.GetVolatile(user)):
                                            raise InventoryMismatch("unsupported ordered scalar graph store")
                                        if consumer not in scalar | {1, 28}:
                                            raise InventoryMismatch("unsupported scalar graph result consumer")
                                    if any(self.GetInstructionOpcode(u) == 28 for u in users):
                                        # Count all ordinary stores in block order, even stores of other values.
                                        indices = Counter()
                                        sites[-1]["store_users"] = []
                                        for u, pos in positions.items():
                                            if self.GetInstructionOpcode(u) != 28 or self.GetOrdering(u):
                                                continue
                                            block_index = pos["block"]
                                            if u in users:
                                                store = self.typed_source_site(u, values, blocks, block_index)
                                                sites[-1]["store_users"].append(dict(store, index=indices[block_index]))
                                            indices[block_index] += 1
                                    sites[-1]["scalar_users"] = [
                                        self.typed_source_site(user, values, blocks, positions[user]["block"])
                                        for user in sorted((u for u in set(users) if self.GetInstructionOpcode(u) in scalar),
                                                           key=values.get)]
                                if instruction == tp_read and intrinsic_name == "llvm.read_register.i64":
                                    # Serialized metadata node numbers are context-local. Record the checked raw bytes.
                                    sites[-1]["args"] = [dict(kind="compiler_metadata", register="tp")]
                                if intrinsic_name in {"llvm.experimental.constrained.fmul.f32", "llvm.experimental.constrained.fmul.f64"}:
                                    base = b"llvm.experimental.constrained.fmul"
                                    sites[-1]["constrained_fp_source"] = {
                                        "actual_intrinsic_id": self.GetIntrinsicID(callee),
                                        "expected_intrinsic_id": self.LookupIntrinsicID(base, len(base)),
                                        "enclosing_strictfp": self.strict_fp(function),
                                        "call_or_declaration_strictfp": self.strict_fp(instruction, call=True) or self.strict_fp(callee)}
                                if intrinsic_name == "llvm.ptrmask.p0.i64":
                                    sites[-1]["return_alignment"] = self.call_return_alignment(instruction)
                if copies[function] or any("argument_storage" in site for site in direct_calls):
                    if (policy or self.HasPersonalityFn(function) or effects[function]["returns_twice"]
                            or has_checkpoint):
                        raise InventoryMismatch("unsupported protected or nonlocal byval function")
                output["functions"][name] = {"type": self.shape(self.GlobalGetValueType(function)),
                    **({"argument_storage": copies[function]} if copies[function] else {}),
                    "source_abi": self.source_abi_witness(function),
                    "defined": bool(self.GetFirstBasicBlock(function)), "calling_convention": self.GetFunctionCallConv(function),
                    "intrinsic_id": self.GetIntrinsicID(function), "intrinsic_uses": dict(uses),
                    "intrinsic_sites": sites, "direct_call_sites": direct_calls,
                    "extension_attributes": self.extension_vectors(function), "primitive_graph_counts": dict(primitive_counts),
                    "gep_offset_graph_counts": dict(gep_counts), "symbol_references": sorted(references),
                    "control_effects": effects[function], "control_call_sites": control_calls,
                    "block_ids": list(range(len(blocks))), "indirect_branches": indirect, "phis": phis,
                    "block_address_sites": code_sites, "constant_pointer_integer_sites": pointer_integer_sites, "ssa_indirect_calls": ssa_calls, "vector_sites": vector_sites, "linux_syscalls": linux_syscalls, "fp_register_barriers": fp_register_barriers,
                    **self.contract(function)}
                if vector_sites:
                    vector_functions[name] = vector_sites, positions, values, blocks
                if has_checkpoint:
                    # Collect the whole frame, including storage not passed to
                    # the call. LLVM source IDs precede expansion in the MIR.
                    slots = output["functions"][name]["nonlocal_allocas"] = []
                    for inst, position in positions.items():
                        if self.GetInstructionOpcode(inst) != 26:
                            continue
                        count = self.GetOperand(inst, 0)
                        if (position["block"] != 0 or not self.IsAConstantInt(count)
                                or self.GetIntTypeWidth(self.TypeOf(count)) > 64):
                            raise InventoryMismatch("unsupported nonlocal alloca")
                        count = self.ConstIntGetZExtValue(count)
                        ty = self.GetAllocatedType(inst)
                        element = self.shape(ty)
                        slots.append(dict(block=position["block"], result_id=values[inst], count=count,
                                          element=element, size=count * self.ABISizeOfType(self.layout, ty),
                                          alignment=self.GetAlignment(inst) or (1 << 32)))
            if output["strict_fp_required"]:
                for name, context in vector_functions.items():
                    # Keep the complete source inventory for unsupported
                    # vectors. A failed copy audit must still reject the MIR.
                    record = output["functions"][name]
                    try:
                        record.update(strict_copy_effects=self.strict_copy_effects(*context),
                                      strict_copy_inputs=self.strict_copy_inputs(*context))
                    except InventoryMismatch as exc:
                        record["strict_copy_refusal"] = str(exc)
            opaque_groups = {}
            for global_ in self.sequence(self.GetFirstGlobal, self.GetNextGlobal, module):
                ty, initial = self.GlobalGetValueType(global_), self.GetInitializer(global_)
                if self.GetTypeKind(ty) == 10 and self.IsOpaqueStruct(ty):
                    group = opaque_groups.setdefault(ty, {"name": self.shape(ty)["name"], "globals": []})
                    group["globals"].append(self.name(global_))
                section = self.GetSection(global_)
                if section is not None:
                    # LLVM22 returns NULL for absence. An empty C string may
                    # instead be an embedded NUL prefix. Also check the full
                    # escaped spelling against hidden suffixes.
                    if (section != b".data.rel.ro" or initial or self.GetLinkage(global_)
                            or self.GetComdat(global_) or self.IsThreadLocal(global_) or self.GetDLLStorageClass(global_)
                            or self.IsExternallyInitialized(global_) or self.GetPointerAddressSpace(self.TypeOf(global_))
                            or self.PointerSize(self.layout) != 8 or self.ByteOrder(self.layout) != 1
                            or not re.fullmatch(r"(?:x86_64|aarch64|riscv64)-[^-]+-linux-(?:gnu|musl)", self.source_target)
                            or not self.TypeIsSized(ty)):
                        raise InventoryMismatch("unsupported source global section")
                    # Quotes inside LLVM identifiers are escaped. Reject any
                    # extra placement, metadata or attribute following the tag.
                    suffix = self.printed(global_).partition(', section "')[2]
                    match = re.fullmatch(r'\.data\.rel\.ro"(?:, align ([0-9]+))?', suffix)
                    if not match:
                        raise InventoryMismatch("unsupported source global section suffix")
                    # LLVMGetAlignment truncates 2^32 to zero. The importer
                    # materializes ABI alignment only if the source omits it.
                    explicit = int(match[1] or "0")
                    if (explicit & 0xffffffff) != self.GetAlignment(global_):
                        raise InventoryMismatch("source global section alignment mismatch")
                encoded, refinements = self.initializer(initial, ty) if initial else (None, [])
                output["globals"][self.name(global_)] = {"type": self.shape(ty), "initializer": encoded,
                    "address_space": self.GetPointerAddressSpace(self.TypeOf(global_)),
                    "constant": bool(self.IsGlobalConstant(global_)), "thread_local": bool(self.IsThreadLocal(global_)),
                    "tls_model": {0: None, 1: "general_dynamic", 2: "local_dynamic", 3: "initial_exec", 4: "local_exec"}.get(self.GetThreadLocalMode(global_), "unsupported"),
                    "initializer_refinements": refinements, **self.contract(global_)}
                if section:
                    output["globals"][self.name(global_)].update(
                        declaration_section=section.decode("ascii"),
                        alignment=explicit or self.ABIAlignmentOfType(self.layout, ty))
            output["opaque_global_types"] = sorted(
                ({"name": group["name"], "globals": sorted(group["globals"])} for group in opaque_groups.values()),
                key=lambda group: (group["name"] or "", group["globals"]))
            for alias in self.sequence(self.GetFirstGlobalAlias, self.GetNextGlobalAlias, module):
                symbol, offset = self.address(self.AliasGetAliasee(alias))
                output["aliases"][self.name(alias)] = {"type": self.shape(self.GlobalGetValueType(alias)), "aliasee": symbol, "offset": offset, **self.contract(alias)}
                # The C API's TLS-mode getter requires a GlobalVariable.
                # Independently check the exact parsed alias spelling for this
                # data-only profile, including the absence of a GEP or cast.
                storage = output["globals"].get(symbol)
                rendered = self.printed(alias)
                if (storage and storage["thread_local"]) or " thread_local" in rendered.partition(" alias ")[0]:
                    if not storage or storage["type"]["kind"] != "int":
                        raise InventoryMismatch("unsupported TLS alias target")
                    width = storage["type"]["bits"]
                    expected = f"@{self.name(alias)} = hidden thread_local(initialexec) alias i{width}, ptr @{symbol}\n"
                    if (rendered != expected or not self.IsAGlobalVariable(self.AliasGetAliasee(alias))
                            or storage["tls_model"] != "initial_exec"):
                        raise InventoryMismatch("expected hidden initial-exec TLS alias")
                    output.setdefault("initial_exec_tls_aliases", []).append(self.name(alias))
            # Metadata-only callee sets do not appear in LLVM's use list.
            indirect_targets = {target for f in output["functions"].values()
                                for site in f["ssa_indirect_calls"] for target in site["callees"] or []}
            readers = {site["site"]["function"] for field in ("linux_thread_reads", "x86_inline_atomics")
                       for site in output.get(field, [])}
            for fn in effects:
                name = self.name(fn)
                if name not in readers or not self.GetFunctionCallConv(fn):
                    continue
                sig = self.GlobalGetValueType(fn)
                if (self.GetFunctionCallConv(fn) != 8 or self.GetLinkage(fn) != 8
                        or self.IsFunctionVarArg(sig) or name in indirect_targets):
                    raise InventoryMismatch("unsupported fastcc thread reader binding")
                for block in self.sequence(self.GetFirstBasicBlock, self.GetNextBasicBlock, fn):
                    label = self.BasicBlockAsValue(block)
                    for use in self.sequence(self.GetFirstUse, self.GetNextUse, label):
                        if self.IsABlockAddress(self.GetUser(use)):
                            raise InventoryMismatch("fastcc thread reader has an addressable block")
                for use in self.sequence(self.GetFirstUse, self.GetNextUse, fn):
                    call = self.GetUser(use)
                    if (not self.IsAInstruction(call) or self.GetInstructionOpcode(call) != 45
                            or self.GetCalledValue(call) != fn or self.GetCalledFunctionType(call) != sig
                            or self.GetInstructionCallConv(call) != 8 or self.GetNumOperandBundles(call)
                            or self.extension_vectors(fn) != self.extension_vectors(call, True)
                            or any(self.GetOperand(call, i) == fn for i in range(self.GetNumArgOperands(call)))):
                        raise InventoryMismatch("fastcc thread reader lacks a matching direct call")
            tp_names = THREAD_POINTERS.keys() & output["functions"].keys()
            if (tp_names != {s["intrinsic"] for s in output.get("thread_pointer_reads", [])}
                    or bool(tp_register) != ("llvm.read_register.i64" in tp_names)):
                raise InventoryMismatch("thread-pointer source declaration or observation changed")
            if tp_names:
                indirect = [(name, call["block"]) for name, f in output["functions"].items()
                            for call in f["control_call_sites"] if call["callee"]["kind"] != "symbol"]
                if indirect != [(w["site"]["function"], w["site"]["block"])
                                for w in output.get("linux_record_callbacks", [])]:
                    raise InventoryMismatch("unwitnessed thread-pointer indirect call")
            if "llvm.frameaddress.p0" in output["functions"]:
                if ("frame_address" not in output or len(output["functions"]) != 3
                        or output["globals"] or output["aliases"]):
                    raise InventoryMismatch("incomplete frameaddress module")
            if output.get("x86_frame_stack_pointers") or "frame_address" in output:
                size = c.c_size_t()
                raw = self.GetModuleInlineAsm(module, c.byref(size))
                if size.value:
                    asm = c.string_at(raw, size.value)
                    for line in asm.splitlines():
                        lhs, equal, _ = line.partition(b"=")
                        if equal and lhs.strip().decode("ascii") in output["functions"]:
                            raise InventoryMismatch("module assembly rebinds a function")
                    field = "frame_address_asm_sha256" if "frame_address" in output else "x86_frame_module_asm_sha256"
                    output[field] = hashlib.sha256(asm).hexdigest()
            if artifact(path) != source:
                raise InventoryMismatch("source changed during independent inventory")
            if self.byval_uses_fp and output["strict_fp_required"]:
                output["x87_byval_projection"] = self.x87_projection(module, effects, output)
            return output
        finally:
            if error.value:
                self.DisposeMessage(error)
            if self.layout:
                self.DisposeTargetData(self.layout)
            if module.value:
                self.DisposeModule(module)
            self.ContextDispose(self.context)


def native_shape(types, index):
    if type(index) is not int or not 0 <= index < len(types):
        raise InventoryMismatch("invalid module type index")
    ty = dict(types[index])
    if ty["kind"] in {"array", "vector"}:
        ty["element"] = native_shape(types, ty["element"])
    elif ty["kind"] == "struct":
        ty["fields"] = [native_shape(types, item) for item in ty["fields"]]
    elif ty["kind"] == "function":
        signature = ty["signature"]
        return {"kind": "function", "params": [native_shape(types, item) for item in signature["params"]],
                "result": native_shape(types, signature["result"]), "variadic": signature["variadic"]}
    return ty


def native_operand(operand, types):
    output = dict(operand)
    if "ty" in output:
        output["type"] = native_shape(types, output.pop("ty"))
    if output.get("kind") == "pointer_to_integer":
        output["pointer"] = native_operand(output["pointer"], types)
    if "elements" in output:
        output["elements"] = [native_operand(element, types) for element in output["elements"]]
    return output


def contains_vector(shape):
    if not isinstance(shape, dict):
        return False
    return (shape.get("kind") == "vector"
            or any(contains_vector(value) for value in shape.values() if isinstance(value, dict))
            or any(contains_vector(value) for values in shape.values() if isinstance(values, list) for value in values))


def strict_vector_literal(value):
    """Recognize fully defined scalar lane bits in the independent LLVM census."""
    shape = value.get("type", {})
    if shape.get("kind") != "vector" or type(shape.get("len")) is not int or shape["len"] < 2:
        return False
    lane = shape["element"]
    zero = value["kind"] == "aggregate_zero"
    if lane["kind"] == "pointer":
        return (zero and shape["len"] == 2 and type(lane.get("address_space")) is int
                and lane["address_space"] == 0)
    width = lane.get("bits")
    if (lane["kind"] != "int" or type(width) is not int or width not in (8, 16, 32, 64)
            or width * shape["len"] not in (32, 64, 128)):
        return False
    if zero:
        return True
    if value["kind"] != "aggregate" or len(value["elements"]) != shape["len"]:
        return False
    for element in value["elements"]:
        bits = element.get("bits")
        if (element["kind"] != "int" or element["type"] != lane or type(element["type"]["bits"]) is not int
                or not isinstance(bits, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", bits)
                or int(bits) >= 1 << width):
            return False
    return True


def strict_integer_copies(original, profile):
    """Pair original vector memory sites independently of importer dispatch."""
    if contains_vector(original["type"]):
        raise InventoryMismatch("strictfp excludes vector function ABI")
    pending, copies, literals = {}, [], []
    for site in original["vector_sites"]:
        op, ty, result = site["operation"], site["result_type"], site["result_id"]
        if profile != "integer_only_v1" or op.get("volatile") is not False:
            raise InventoryMismatch("strictfp vector copy requires an ordinary integer-only access")
        if op["op"] == "load" and ty["kind"] == "vector":
            lane = ty["element"]
            if (lane["kind"] != "int" or lane["bits"] not in (8, 16, 32, 64)
                    or ty["len"] * lane["bits"] not in (64, 128) or result is None or result in pending):
                raise InventoryMismatch("wrong strictfp integer vector copy width or definition")
            pending[result] = site
        elif op["op"] == "store" and op["value"]["kind"] == "value" and result is None:
            load = pending.pop(op["value"]["id"], None)
            if load is None or load["block"] != site["block"]:
                raise InventoryMismatch("strictfp integer vector store lacks its same-block load")
            copies.append({"load": load, "store": site})
        elif op["op"] == "store" and result is None and strict_vector_literal(op["value"]):
            literals.append(site)
        else:
            raise InventoryMismatch("strictfp vector use outside integer copy or literal store")
    if pending:
        raise InventoryMismatch("unused strictfp vector load")
    return copies, literals


def check_copy_inputs(expected, function, types, normalize):
    """Match source pointer producers and each synthetic i64 offset expression."""
    def require(ok):
        if not ok:
            raise InventoryMismatch("strictfp copy address producer changed: " + function["name"])
    def equal(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    require(equal(function["params"], [dict(id=i, ty=ty) for i, ty in enumerate(function["signature"]["params"])]))
    definitions = {}
    for block in function["blocks"]:
        for index, row in enumerate(block["instructions"]):
            if row.get("result"):
                ident = row["result"]["id"]
                require(type(ident) is int and ident not in definitions)
                definitions[ident] = block, index, row

    def expand(source, value, block, before):
        if "op" not in source:
            return value
        ident = value.get("id")
        require(type(ident) is int and ident >= expected["values"] and ident in definitions
                and equal(value, dict(kind="value", id=ident)))
        owner, index, row = definitions[ident]
        require(owner is block and index < before
                and equal(native_shape(types, row["result"]["ty"]), dict(kind="int", bits=64)))
        op = normalize(row["operation"])
        for key in ("lhs", "rhs", "value"):
            if key in source:
                require(key in op)
                op[key] = expand(source[key], op[key], block, index)
        return op

    for site in expected["sites"]:
        ident = site["result_id"]
        require(ident in definitions)
        block, index, row = definitions[ident]
        op, source = normalize(row["operation"]), site["operation"]
        if source["op"] == "gep":
            require(op["op"] == "gep")
            op["offset"] = expand(source["offset"], op["offset"], block, index)
        require(equal(site, dict(block=block["id"], result_id=ident, result_type=native_shape(types, row["result"]["ty"]),
                                 operation=op)))


def check_vector_sites(original, function, types, *, strict=False):
    """Exact independent vector instruction/operand census, including unused ops.

    Match original result identities and block order; synthetic scalar GEP
    instructions do not change those identities or become vector operations.
    """
    value_types = {param["id"]: native_shape(types, param["ty"]) for param in function["params"]}
    value_types.update({instruction["result"]["id"]: native_shape(types, instruction["result"]["ty"])
                       for block in function["blocks"] for instruction in block["instructions"] if instruction.get("result")})
    def vector_operand(item):
        if isinstance(item, list):
            return any(vector_operand(value) for value in item)
        if not isinstance(item, dict):
            return False
        if item.get("kind") == "value" and contains_vector(value_types.get(item["id"])):
            return True
        if "ty" in item and contains_vector(native_shape(types, item["ty"])):
            return True
        return any(vector_operand(value) for value in item.values())
    def normalize(item):
        if isinstance(item, list):
            return [normalize(value) for value in item]
        if isinstance(item, dict):
            return {("type" if key == "ty" else key): (native_shape(types, value) if key == "ty" else normalize(value))
                    for key, value in item.items()}
        return item
    if strict and "strict_copy_refusal" in original:
        raise InventoryMismatch(original["strict_copy_refusal"])
    actual, effects = [], []
    copy_blocks = {site["block"] for site in original["vector_sites"]} if strict else set()
    for block in function["blocks"]:
        if strict and vector_operand(block["terminator"]):
            raise InventoryMismatch("strictfp vector escaped through terminator")
        for instruction in block["instructions"]:
            result, operation = instruction.get("result"), instruction["operation"]
            result_type = native_shape(types, result["ty"]) if result else {"kind": "void"}
            if block["id"] in copy_blocks and operation["op"] not in (
                    "binary", "gep", "cast", "i_cmp", "phi", "select", "freeze", "extract_value", "insert_value"):
                effect = ({key: operation[key] for key in ("op", "callee", "args")}
                          if operation["op"] == "call" else operation)
                effects.append(dict(block=block["id"], result_id=result["id"] if result else None,
                                    result_type=result_type, operation=normalize(effect)))
            if (contains_vector(result_type) or vector_operand(operation)
                    or operation["op"] in {"extract_element", "insert_element", "shuffle_vector", "vector_reduce_add"}):
                actual.append({"block": block["id"], "result_id": result["id"] if result else None,
                               "result_type": result_type, "operation": normalize(operation)})
    # JSON identity distinguishes integer lane selectors from bools and
    # floating numbers, which Python would otherwise compare as equal.
    if json.dumps(actual, sort_keys=True) != json.dumps(original.get("vector_sites", []), sort_keys=True):
        raise InventoryMismatch("fixed vector operation/type/operand inventory changed: " + function["name"])
    if copy_blocks and json.dumps(effects, sort_keys=True) != json.dumps(original.get("strict_copy_effects"), sort_keys=True):
        raise InventoryMismatch("strictfp copy effect order or operands changed: " + function["name"])
    if copy_blocks:
        check_copy_inputs(original["strict_copy_inputs"], function, types, normalize)
    return len(actual)


def integral_rounding_graph(site, function, block, operation, result, types, graph_claims=None):
    """Independent IEEE sign/exponent/fraction contract, not importer dispatch.

    Match every edge, type, flag and shared SSA identity. Constants and the
    source's sole original argument are leaves; all other edges must resolve
    to distinct, exact typed definitions in this original block.
    """
    parsed = re.fullmatch(r"llvm\.(floor|ceil|trunc)\.f(32|64|128)", site["name"])
    if not parsed:
        return False
    rounding, width = parsed[1], int(parsed[2])
    precision, exponent_bits = {32: (24, 8), 64: (53, 11), 128: (113, 15)}[width]
    fraction = precision - 1
    bias = (1 << (exponent_bits - 1)) - 1
    integer, floating, boolean = ({"kind": "int", "bits": width},
                                 {"kind": "float", "bits": width}, {"kind": "int", "bits": 1})
    if (len(site["args"]) != 1 or site.get("arg_types") != [floating]
            or site.get("result_type") != floating or site.get("fast_math") != 0
            or result is None or native_shape(types, result["ty"]) != floating):
        return False

    def node(ty, **fields):
        return {"type": ty, "operation": fields}

    def constant(n):
        return {"constant": n % (1 << width), "type": integer}

    def binary(kind, lhs, rhs, ty=integer):
        return node(ty, op="binary", kind=kind, lhs=lhs, rhs=rhs, flags=[])

    def comparison(predicate, lhs, rhs):
        return node(boolean, op="i_cmp", predicate=predicate, lhs=lhs, rhs=rhs)

    def select(condition, on_true, on_false):
        return node(integer, op="select", condition=condition, on_true=on_true, on_false=on_false)

    frozen = node(floating, op="freeze", value={"source": site["args"][0]})
    raw = node(integer, op="cast", kind="bitcast", value=frozen)
    sign = binary("and", raw, constant(1 << (width - 1)))
    exponent = binary("and", binary("l_shr", raw, constant(fraction)), constant((1 << exponent_bits) - 1))
    below_one = comparison("ult", exponent, constant(bias))
    middle = binary("and", comparison("ult", exponent, constant(bias + fraction)),
                    comparison("uge", exponent, constant(bias)), boolean)
    shift = select(middle, binary("sub", constant(bias + fraction), exponent), constant(1))
    unit = binary("shl", constant(1), shift)
    mask = binary("sub", unit, constant(1))
    truncated = binary("and", raw, binary("xor", mask, constant((1 << width) - 1)))
    if rounding == "trunc":
        rounded, tiny = truncated, sign
    else:
        negative = comparison("ne", sign, constant(0))
        zero = comparison("eq", binary("and", raw, constant((1 << (width - 1)) - 1)), constant(0))
        direction = negative if rounding == "floor" else comparison("eq", sign, constant(0))
        discarded = comparison("ne", binary("and", raw, mask), constant(0))
        add_one = binary("and", direction, discarded, boolean)
        rounded = select(add_one, binary("add", truncated, unit), truncated)
        tiny_nonzero = (select(negative, constant((1 << (width - 1)) | (bias << fraction)), constant(0))
                        if rounding == "floor" else select(negative, sign, constant(bias << fraction)))
        tiny = select(zero, raw, tiny_nonzero)
    non_nan = select(below_one, tiny, select(middle, rounded, raw))
    nan = binary("and", comparison("eq", exponent, constant((1 << exponent_bits) - 1)),
                 comparison("ne", binary("and", raw, constant((1 << fraction) - 1)), constant(0)), boolean)
    selected = select(nan, binary("or", raw, constant(1 << (fraction - 1))), non_nan)
    expected = node(floating, op="cast", kind="bitcast", value=selected)
    definitions = {item["result"]["id"]: item for item in block["instructions"] if item.get("result")}
    bindings, owners = {}, {}

    def edge(actual, wanted):
        if "source" in wanted:
            return native_operand(actual, types) == wanted["source"]
        if "constant" in wanted:
            return native_operand(actual, types) == {"kind": "int", "type": wanted["type"],
                                                       "bits": str(wanted["constant"])}
        if actual.get("kind") != "value":
            return False
        key, value_id = id(wanted), actual["id"]
        if key in bindings:
            return bindings[key] == value_id
        if value_id in owners:
            return False
        instruction = definitions.get(value_id)
        if not instruction or native_shape(types, instruction["result"]["ty"]) != wanted["type"]:
            return False
        bindings[key], owners[value_id] = value_id, key
        return match(instruction["operation"], wanted["operation"])

    def match(actual, wanted):
        if set(actual) != set(wanted):
            return False
        for field, value in wanted.items():
            if isinstance(value, dict):
                if not edge(actual[field], value):
                    return False
            elif actual[field] != value:
                return False
        return True

    if not match(operation, expected["operation"]) or result["id"] in owners:
        return False
    if graph_claims is not None:
        graph_claims[result["id"]] = set(owners) | {result["id"]}
    return True


def byte_swap_graph(site, block, operation, result, types, graph_claims=None):
    """Independent exact byte-position DAG, with one stable original operand."""
    width = int(site["name"].removeprefix("llvm.bswap.i"))
    integer = {"kind": "int", "bits": width}
    if (width not in (16, 32, 48, 64, 128) or len(site["args"]) != 1
            or site.get("arg_types") != [integer] or site.get("result_type") != integer
            or result is None or native_shape(types, result["ty"]) != integer):
        return False
    definitions = {item["result"]["id"]: item for item in block["instructions"] if item.get("result")}
    frozen = {"op": "freeze", "value": {"source": site["args"][0]}}
    literal = lambda bits: {"literal": bits}
    binary = lambda kind, lhs, rhs: {"op": "binary", "kind": kind,
                                    "lhs": lhs, "rhs": rhs, "flags": []}
    terms = [binary("shl", binary("and", binary("l_shr", frozen, literal(8 * index)),
                                    literal(255)), literal(width - 8 * (index + 1)))
             for index in range(width // 8)]
    expected = terms[0]
    for term in terms[1:]:
        expected = binary("or", expected, term)
    bindings = {}

    def edge(value, wanted):
        if "source" in wanted:
            return native_operand(value, types) == wanted["source"]
        if "literal" in wanted:
            return native_operand(value, types) == {"kind": "int", "type": integer,
                                                     "bits": str(wanted["literal"])}
        if value.get("kind") != "value":
            return False
        identity = id(wanted)
        if identity in bindings:
            return bindings[identity] == value["id"]
        item = definitions.get(value["id"])
        if not item or native_shape(types, item["result"]["ty"]) != integer:
            return False
        bindings[identity] = value["id"]
        return node(item["operation"], wanted)

    def node(actual, wanted):
        return (set(actual) == set(wanted) and all(
            edge(actual[key], value) if isinstance(value, dict) else actual[key] == value
            for key, value in wanted.items()))

    if not node(operation, expected):
        return False
    claimed = set(bindings.values()) | {result["id"]}
    if len(bindings) != len(set(bindings.values())) or len(claimed) != width // 2:
        return False
    if graph_claims is not None:
        graph_claims[result["id"]] = claimed
    return True


def funnel_width(name):
    match = re.fullmatch(r"llvm\.fs(?:hl|hr)\.i([1-9][0-9]*)", name)
    if match:
        width = int(match[1])
        if 1 <= width <= 64 or width == 128:
            return width
    return None


def same_scalar_shape(actual, expected):
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def scalar_graph_users(sites, function, types, claims):
    """Synthetic intermediates have no consumers beyond their verified local graph."""
    uses = Counter()
    def count(item):
        if isinstance(item, list):
            for child in item:
                count(child)
        elif isinstance(item, dict):
            if item.get("kind") == "value":
                uses[item["id"]] += 1
            else:
                for child in item.values():
                    count(child)
    def normalize(item):
        if isinstance(item, list):
            return [normalize(v) for v in item]
        if isinstance(item, dict):
            return {("type" if key == "ty" else key): (native_shape(types, value) if key == "ty" else normalize(value))
                    for key, value in item.items()}
        return item
    count(function["blocks"])
    definitions = {row["result"]["id"]: (block["id"], row) for block in function["blocks"]
                   for row in block["instructions"] if row.get("result")}
    for site in sites:
        output = site["result_id"]
        if type(site["use_count"]) is not int or uses[output] != site["use_count"]:
            raise InventoryMismatch("changed scalar graph result use count")
        for ident in claims[output] - {output}:
            expected = 2 if definitions[ident][1]["operation"]["op"] == "freeze" else 1
            if uses[ident] != expected:
                raise InventoryMismatch("escaped scalar graph intermediate")
        for store in site.get("store_users", []):
            block = next(b for b in function["blocks"] if b["id"] == store["block"])
            stores = [row for row in block["instructions"] if row["operation"]["op"] == "store"]
            index = store["index"]
            if type(index) is not int or not 0 <= index < len(stores) or stores[index].get("result") is not None or (
                    json.dumps(normalize(stores[index]["operation"]), sort_keys=True)
                    != json.dumps(store["operation"], sort_keys=True)):
                raise InventoryMismatch("changed scalar graph store consumer")
        for user in site["scalar_users"]:
            ident = user["result_id"]
            if ident not in definitions:
                raise InventoryMismatch("missing scalar graph result user")
            block, row = definitions[ident]
            actual = dict(block=block, result_id=ident, result_type=native_shape(types, row["result"]["ty"]),
                          operation=normalize(row["operation"]))
            if not same_scalar_shape(actual, user):
                raise InventoryMismatch("changed scalar graph result user")


def check_trailing_zero_sites(source, module):
    expected = []
    for owner, fn in source["functions"].items():
        for site in fn["intrinsic_sites"]:
            if site["name"] not in TRAILING_WIDTHS:
                continue
            control = site["args"][1]
            # Matching JSON integers by Python equality would also accept
            # true or 1.0 as the i1 width. Keep the literal and type exact.
            flag = control["bits"]
            if flag not in ("0", "1") or not same_scalar_shape(
                    control, dict(kind="int", type=dict(kind="int", bits=1), bits=flag)):
                raise InventoryMismatch("invalid source cttz poison flag")
            record = {k: site[k] for k in ("name", "source_instruction", "block", "result_id")}
            if any(type(record[k]) is not int or record[k] < 0 for k in ("source_instruction", "block", "result_id")):
                raise InventoryMismatch("invalid source cttz location")
            record.update(function=owner, zero_is_poison=flag == "1")
            expected.append("cttz-v1 " + json.dumps(record, separators=(",", ":"), sort_keys=True))
    actual = [s for s in module["provenance"]["refinements"] if s.startswith("cttz-v1 ")]
    if sorted(expected) != sorted(actual):
        raise InventoryMismatch("changed cttz source sites or poison controls")


def trailing_zero_graph(site, function, block, result, types, operand_type, graph_claims):
    """The mask is one below the lowest set bit, or all ones at zero."""
    width = TRAILING_WIDTHS[site["name"]]
    word, bit = dict(kind="int", bits=width), dict(kind="int", bits=1)
    if (not result or len(site["args"]) != 2 or not same_scalar_shape(site["arg_types"], [word, bit])
            or not same_scalar_shape(site["result_type"], word) or not same_scalar_shape(site.get("fast_math"), 0)):
        return False
    rows = block["instructions"]
    end = next(i for i, item in enumerate(rows) if item.get("result") is result)
    graph = rows[max(0, end - 4):end + 1]
    if (len(graph) != 5 or any(not item.get("result") or native_shape(types, item["result"]["ty"]) != word
                               for item in graph)):
        return False
    ids = [item["result"]["id"] for item in graph]
    if len(set(ids)) != 5 or not all(type(i) is int for i in ids):
        return False
    value, predecessor, inverse, mask, count = [dict(kind="value", id=i) for i in ids]
    expected = [
        dict(op="freeze", value=site["args"][0]),
        dict(op="binary", kind="sub", flags=[], lhs=value, rhs=dict(kind="int", type=word, bits="1")),
        dict(op="binary", kind="xor", flags=[], lhs=value, rhs=dict(kind="int", type=word, bits=str((1 << width)-1))),
        dict(op="binary", kind="and", flags=[], lhs=predecessor, rhs=inverse),
        dict(op="integer_population_count", value=mask),
    ]
    actual = [{k: native_operand(v, types) if isinstance(v, dict) else v for k, v in row["operation"].items()}
              for row in graph]
    if not same_scalar_shape(actual, expected):
        return False
    if operand_type(graph[0]["operation"]["value"]) != word:
        return False
    returns = sorted(b["id"] for b in function["blocks"]
                     if same_scalar_shape(b["terminator"], dict(op="return", value=count)))
    if not same_scalar_shape(returns, site.get("direct_returns")):
        return False
    if graph_claims is not None:
        graph_claims[result["id"]] = set(ids)
    return True


def three_way_graph(site, function, block, result, types, operand_type, graph_claims):
    """Bind both freezes, both tests, two selections and all direct returns."""
    word, bit = dict(kind="int", bits=32), dict(kind="int", bits=1)
    rows = block["instructions"]
    if (not result or len(site["args"]) != 2 or site["arg_types"] != [word, word] or site["result_type"] != word):
        return False
    end = next(i for i, item in enumerate(rows) if item.get("result") is result)
    graph = rows[max(0, end - 5):end + 1]
    if len(graph) != 6 or not all(item.get("result") for item in graph):
        return False
    ids = [item["result"]["id"] for item in graph]
    if len(set(ids)) != 6 or not all(type(i) is int for i in ids):
        return False
    shapes = [native_shape(types, item["result"]["ty"]) for item in graph]
    if shapes != [word, word, bit, bit, word, word]:
        return False
    def value(index):
        return dict(kind="value", id=ids[index])
    def literal(bits):
        return dict(kind="int", type=word, bits=str(bits))
    def comparison(test):
        return dict(op="i_cmp", predicate=test, lhs=value(0), rhs=value(1))
    def selection(index, yes, no):
        return dict(op="select", condition=value(index), on_true=yes, on_false=no)
    predicate = "ult" if site["name"] == "llvm.ucmp.i32.i32" else "slt"
    expected = [dict(op="freeze", value=arg) for arg in site["args"]]
    expected.extend([comparison(predicate), comparison("eq"), selection(3, literal(0), literal(1)),
                     selection(2, literal(4294967295), value(4))])
    actual = []
    for item in graph:
        op = item["operation"]
        actual.append({key: native_operand(v, types) if isinstance(v, dict) else v for key, v in op.items()})
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        return False
    if any(operand_type(row["operation"]["value"]) != word for row in graph[:2]):
        return False
    returns = sorted(b["id"] for b in function["blocks"] if b["terminator"] == dict(op="return", value=value(5)))
    if returns != site.get("direct_returns"):
        return False
    if graph_claims is not None:
        graph_claims[result["id"]] = set(ids)
    return True



def intrinsic_mapping(site, function, types, graph_claims=None):
    """Account for each actual source call by retained identity/operands.

    This is an independently specified test contract, not a production-importer
    dispatch table. Compiler-only metadata identity remains a separate gate.
    """
    name, args = site["name"], site["args"]
    value_types = {value["id"]: native_shape(types, value["ty"]) for value in function["params"]}
    value_types.update({instruction["result"]["id"]: native_shape(types, instruction["result"]["ty"])
                        for original_block in function["blocks"] for instruction in original_block["instructions"]
                        if instruction.get("result")})

    for original_block in function["blocks"]:
        # An invoke defines its result on the normal edge.
        result = original_block["terminator"].get("result")
        if result is not None:
            value_types[result["id"]] = native_shape(types, result["ty"])

    def operand_type(operand):
        if operand.get("kind") == "value":
            return value_types.get(operand["id"])
        return native_shape(types, operand["ty"]) if "ty" in operand else None

    block = next((block for block in function["blocks"] if block["id"] == site["block"]), None)
    if block is None:
        raise InventoryMismatch(f"missing original block for intrinsic {name}")
    candidates = list(enumerate(block["instructions"]))
    # Void instructions have result:null, whereas nonvoid results carry a value.
    if site["result_id"] is not None:
        candidates = [(index, instruction) for index, instruction in enumerate(block["instructions"])
                      if instruction.get("result") and instruction["result"]["id"] == site["result_id"]]

    def matches(operation, result):
        op = operation["op"]
        same = lambda field, index: native_operand(operation[field], types) == args[index]
        reduction = re.fullmatch(r"llvm\.vector\.reduce\.add\.v([1-9][0-9]*)i(1|8|16|32|64)", name)
        if reduction:
            count, width = int(reduction[1]), int(reduction[2])
            element = {"kind": "int", "bits": width}
            return (op == "vector_reduce_add" and set(operation) == {"op", "value"}
                    and site["arg_types"] == [{"kind": "vector", "len": count, "element": element}]
                    and site["result_type"] == element and result is not None
                    and native_shape(types, result["ty"]) == element and same("value", 0)
                    and operand_type(operation["value"]) == site["arg_types"][0])
        if re.fullmatch(r"llvm\.bswap\.i(?:16|32|48|64|128)", name):
            return byte_swap_graph(site, block, operation, result, types, graph_claims)
        if re.fullmatch(r"llvm\.(floor|ceil|trunc)\.f(32|64|128)", name):
            return integral_rounding_graph(site, function, block, operation, result, types, graph_claims)
        if name == "llvm.ptrmask.p0.i64":
            pointer, integer = {"kind": "pointer", "address_space": 0}, {"kind": "int", "bits": 64}
            if "return_alignment" not in site:
                raise InventoryMismatch("original ptrmask return-alignment accounting is missing")
            alignment = site["return_alignment"]
            actual_alignment = operation.get("return_alignment")
            if (actual_alignment is not None and type(actual_alignment) is not int) or actual_alignment != alignment:
                return False
            if alignment is not None:
                if type(alignment) is not int or alignment < 1 or alignment > 1 << 32 or alignment & (alignment - 1):
                    return False
                if alignment > 1 and (len(args) != 2 or args[1].get("kind") != "int"
                                      or args[1].get("type") != integer
                                      or int(args[1]["bits"]) & (alignment - 1)):
                    return False
            return (len(args) == 2 and site.get("arg_types") == [pointer, integer]
                    and site.get("result_type") == pointer
                    and result is not None and native_shape(types, result["ty"]) == pointer
                    and op == "ptr_mask" and same("pointer", 0) and same("mask", 1)
                    and operand_type(operation["pointer"]) == pointer
                    and operand_type(operation["mask"]) == integer)
        if name in ("llvm.ctpop.i32", "llvm.ctpop.i64"):
            integer = {"kind": "int", "bits": int(name.rsplit("i", 1)[1])}
            return (len(args) == 1 and site.get("arg_types") == [integer]
                    and site.get("result_type") == integer
                    and result is not None and native_shape(types, result["ty"]) == integer
                    and op == "integer_population_count" and set(operation) == {"op", "value"}
                    and same("value", 0) and operand_type(operation["value"]) == integer)
        if name in ("llvm.ctlz.i32", "llvm.ctlz.i64", "llvm.abs.i32", "llvm.abs.i64"):
            integer = {"kind": "int", "bits": int(name.rsplit("i", 1)[1])}
            boolean = {"kind": "int", "bits": 1}
            leading = name.startswith("llvm.ctlz.")
            flag = "zero_is_poison" if leading else "int_min_is_poison"
            return (len(args) == 2 and site.get("arg_types") == [integer, boolean]
                    and site.get("result_type") == integer
                    and result is not None and native_shape(types, result["ty"]) == integer
                    and args[1].get("kind") == "int" and args[1].get("type") == boolean
                    and args[1].get("bits") in ("0", "1")
                    and op == ("integer_count_leading_zeros" if leading else "integer_abs")
                    and same("value", 0) and operand_type(operation["value"]) == integer
                    and type(operation.get(flag)) is bool
                    and operation[flag] is (args[1]["bits"] == "1"))
        if name in ("llvm.va_start.p0", "llvm.va_end.p0", "llvm.va_copy.p0"):
            return (op == "call" and operation["callee"].get("name") == name
                    and [native_operand(value, types) for value in operation["args"]] == args)
        if name.startswith("llvm.memset."):
            return (op == "memory_set" and same("destination", 0) and same("value", 1)
                    and same("length", 2) and operation["volatile"] == bool(int(args[3]["bits"])))
        if name.startswith(("llvm.memcpy.", "llvm.memmove.")):
            return (op == "memory_copy" and same("destination", 0) and same("source", 1) and same("length", 2)
                    and operation["volatile"] == bool(int(args[3]["bits"]))
                    and operation["allow_overlap"] == name.startswith("llvm.memmove."))
        if name in ("llvm.lifetime.start.p0", "llvm.lifetime.end.p0"):
            return op == "lifetime" and same("pointer", 0) and operation["end"] == name.startswith("llvm.lifetime.end.")
        if name == "llvm.assume":
            return op == "assume" and same("condition", 0)
        if name == "llvm.trap":
            return op == "trap"
        if name in {"llvm.experimental.constrained.fmul.f32", "llvm.experimental.constrained.fmul.f64"}:
            width = 32 if name.endswith("f32") else 64
            scalar = {"kind": "float", "bits": width}
            fact = site.get("constrained_fp_source", {})
            if (not fact.get("expected_intrinsic_id") or fact.get("actual_intrinsic_id") != fact["expected_intrinsic_id"]
                    or not fact.get("enclosing_strictfp") or not fact.get("call_or_declaration_strictfp")
                    or site.get("fast_math") != 0
                    or site.get("arg_types") != [scalar, scalar, {"kind": "metadata"}, {"kind": "metadata"}]
                    or site.get("result_type") != scalar or len(args) != 4
                    or args[2].get("mdstring_bytes") != list(b"round.dynamic")
                    or args[3].get("mdstring_bytes") != list(b"fpexcept.ignore")):
                raise InventoryMismatch("original constrained multiply identity/signature/metadata/strictfp mismatch")
            return (op == "constrained_float_binary" and operation.get("kind") == "mul"
                    and same("lhs", 0) and same("rhs", 1)
                    and operation.get("rounding") == "dynamic" and operation.get("exceptions") == "ignore"
                    and result is not None and native_shape(types, result["ty"]) == scalar)
        if name.startswith("llvm.fabs."):
            flags = {flag: bool(site["fast_math"] & (1 << bit))
                     for bit, flag in enumerate(("reassoc", "nnan", "ninf", "nsz", "arcp", "contract", "afn"))}
            return op == "float_abs" and same("value", 0) and operation["flags"] == flags
        if name in TRAILING_WIDTHS:
            return trailing_zero_graph(site, function, block, result, types, operand_type, graph_claims)
        if name in THREE_WAY_IDS:
            return three_way_graph(site, function, block, result, types, operand_type, graph_claims)
        if name.startswith("llvm.usub.sat.i"):
            spelling = name.removeprefix("llvm.usub.sat.i")
            if not spelling.isdecimal():
                return False
            width = int(spelling)
            integer = {"kind": "int", "bits": width}
            if (str(width) != spelling or not (1 <= width <= 64 or width == 128)
                    or site.get("arg_types") != [integer, integer] or site.get("result_type") != integer
                    or result is None or native_shape(types, result["ty"]) != integer):
                return False
            definitions = {item["result"]["id"]: item for item in block["instructions"] if item.get("result")}
            lhs, rhs = [{"op": "freeze", "value": {"source": arg}} for arg in args]
            difference = {"op": "binary", "kind": "sub", "lhs": lhs, "rhs": rhs, "flags": []}
            underflow = {"op": "i_cmp", "predicate": "ult", "lhs": lhs, "rhs": rhs}
            expected = {"op": "select", "condition": underflow,
                        "on_true": {"literal": 0}, "on_false": difference}
            bindings = {}

            def edge(value, wanted, bits):
                if "source" in wanted:
                    return native_operand(value, types) == wanted["source"]
                if "literal" in wanted:
                    return native_operand(value, types) == {"kind": "int", "type": {"kind": "int", "bits": bits}, "bits": str(wanted["literal"])}
                if value.get("kind") != "value":
                    return False
                identity = id(wanted)
                if identity in bindings:
                    return bindings[identity] == value["id"]
                item = definitions.get(value["id"])
                if not item or native_shape(types, item["result"]["ty"]) != {"kind": "int", "bits": bits}:
                    return False
                bindings[identity] = value["id"]
                return node(item["operation"], wanted)

            def node(actual, wanted):
                if set(actual) != set(wanted):
                    return False
                for field, expected_value in wanted.items():
                    if isinstance(expected_value, dict):
                        if not edge(actual[field], expected_value, 1 if field == "condition" else width):
                            return False
                    elif actual[field] != expected_value:
                        return False
                return True

            if not node(operation, expected) or len(set(bindings.values())) != 4:
                return False
            claimed = set(bindings.values()) | {result["id"]}
            if len(claimed) != 5:
                return False
            if graph_claims is not None:
                graph_claims[result["id"]] = claimed
            return True
        if funnel_width(name) is not None:
            width = int(name.rsplit(".i", 1)[1])
            integer = {"kind": "int", "bits": width}
            if (site.get("arg_types") != [integer] * 3 or site.get("result_type") != integer
                    or result is None or native_shape(types, result["ty"]) != integer):
                return False
            definitions = {item["result"]["id"]: item for item in block["instructions"]
                           if item.get("result")}
            source = lambda index: {"source": args[index]}
            literal = lambda value: {"literal": value}
            binary = lambda kind, lhs, rhs: {"op": "binary", "kind": kind,
                                             "lhs": lhs, "rhs": rhs, "flags": []}
            high, low, count = [{"op": "freeze", "value": source(index)} for index in range(3)]
            leftward = name.startswith("llvm.fshl.")
            def expansion(remainder):
                if remainder:
                    shift = binary("u_rem", count, literal(width))
                    reverse = binary("u_rem", binary("sub", literal(width), shift), literal(width))
                else:
                    shift = binary("and", count, literal(width - 1))
                    reverse = binary("and", binary("sub", literal(0), shift), literal(width - 1))
                return {"op": "select",
                        "condition": {"op": "i_cmp", "predicate": "eq", "lhs": shift, "rhs": literal(0)},
                        "on_true": high if leftward else low,
                        "on_false": binary("or", binary("shl", high, shift if leftward else reverse),
                                           binary("l_shr", low, reverse if leftward else shift))}
            # Both qualified canonical expansions are independently checked.
            # Bit-mask normalization is valid only at a power-of-two width.
            expected = [expansion(True)]
            if width & (width - 1) == 0:
                expected.append(expansion(False))
            # Repeated graph nodes must reference the SAME frozen SSA value.
            # In-range shifts and the correct zero-count source operand are
            # checked even when the source input happens to be a constant.
            bindings = {}

            def node(actual, wanted):
                if set(actual) != set(wanted):
                    return False
                for field, expected_value in wanted.items():
                    value = actual[field]
                    if isinstance(expected_value, dict):
                        bits = 1 if field == "condition" else width
                        if not edge(value, expected_value, bits):
                            return False
                    elif value != expected_value:
                        return False
                return True

            def edge(value, wanted, bits):
                if "source" in wanted:
                    return native_operand(value, types) == wanted["source"]
                if "literal" in wanted:
                    return native_operand(value, types) == {
                        "kind": "int", "type": {"kind": "int", "bits": bits},
                        "bits": str(wanted["literal"])}
                if value.get("kind") != "value":
                    return False
                identity = id(wanted)
                if identity in bindings:
                    return bindings[identity] == value["id"]
                instruction = definitions.get(value["id"])
                if (not instruction or native_shape(types, instruction["result"]["ty"])
                        != {"kind": "int", "bits": bits}):
                    return False
                bindings[identity] = value["id"]
                return node(instruction["operation"], wanted)

            for candidate in expected:
                bindings.clear()
                if node(operation, candidate):
                    if graph_claims is not None:
                        graph_claims[result["id"]] = set(bindings.values()) | {result["id"]}
                    return True
            return False
        if ".with.overflow." in name:
            family = name.split(".")[1]
            return (op == "integer_overflow" and operation["kind"] == family[1:]
                    and operation["signed"] == family.startswith("s") and same("lhs", 0) and same("rhs", 1))
        if re.fullmatch(r"llvm\.[su](?:min|max)\.i\d+", name):
            width = int(name.rsplit(".i", 1)[1])
            scalar = {"kind": "int", "bits": width}
            return (op == "integer_min_max" and set(operation) == {"op", "kind", "lhs", "rhs"}
                    and operation["kind"] == name.split(".")[1] and 1 <= width <= 64
                    and site["arg_types"] == [scalar, scalar] and site["result_type"] == scalar
                    and result is not None and native_shape(types, result["ty"]) == scalar
                    and same("lhs", 0) and same("rhs", 1)
                    and operand_type(operation["lhs"]) == operand_type(operation["rhs"]) == scalar)
        if name in THREAD_POINTERS:
            rv = name == "llvm.read_register.i64"
            ty = dict(kind="int", bits=64) if rv else dict(kind="pointer", address_space=0)
            return (operation == dict(op="thread_pointer", source=THREAD_POINTERS[name][0])
                    and site["arg_types"] == ([dict(kind="metadata")] if rv else [])
                    and site["result_type"] == ty and result is not None and native_shape(types, result["ty"]) == ty)
        if name == "llvm.frameaddress.p0":
            word, ptr = dict(kind="int", bits=32), dict(kind="pointer", address_space=0)
            return (operation == dict(op="frame_address", depth=0) and site["arg_types"] == [word]
                    and args == [dict(kind="int", type=word, bits="0")] and site["result_type"] == ptr
                    and result is not None and native_shape(types, result["ty"]) == ptr)
        if name == "llvm.threadlocal.address.p0":
            pointer = {"kind": "pointer", "address_space": 0}
            return (operation == {"op": "thread_local_address", "global": args[0]["name"]}
                    and site["arg_types"] == [pointer] and site["result_type"] == pointer
                    and result is not None and native_shape(types, result["ty"]) == pointer)
        if name == "llvm.eh.typeid.for.p0":
            return op == "eh_type_id" and same("typeinfo", 0)
        if name == "llvm.experimental.noalias.scope.decl":
            return op == "no_alias_scope_decl" and operation["source_instruction"] == site["source_instruction"]
        if name in ("llvm.load.relative.i32", "llvm.load.relative.i64"):
            if op != "gep" or not same("base", 0) or operation["inbounds"]:
                return False
            definitions = {item["result"]["id"]: item for b in function["blocks"] for item in b["instructions"] if item.get("result")}
            def definition(value):
                return definitions.get(value.get("id"), {}) if value.get("kind") == "value" else {}
            def producer(value):
                return definition(value).get("operation", {})
            def result_type(value):
                result = definition(value).get("result")
                return native_shape(types, result["ty"]) if result else None
            signed = producer(operation["offset"])
            load = producer(signed.get("value", {}))
            address = producer(load.get("pointer", {}))
            if not (signed.get("op") == "cast" and signed.get("kind") == "s_ext"
                    and load.get("op") == "load" and load.get("alignment") == 4 and not load.get("volatile")
                    and result_type(operation["offset"]) == {"kind": "int", "bits": 64}
                    and result_type(signed.get("value", {})) == {"kind": "int", "bits": 32}
                    and address.get("op") == "gep" and not address.get("inbounds")
                    and result_type(load.get("pointer", {})) == {"kind": "pointer", "address_space": 0}
                    and native_operand(address["base"], types) == args[0]):
                return False
            index = address["offset"]
            if name.endswith("i32"):
                extension = producer(index)
                return (extension.get("op") == "cast" and extension.get("kind") == "s_ext"
                        and result_type(index) == {"kind": "int", "bits": 64}
                        and native_operand(extension["value"], types) == args[1])
            return native_operand(index, types) == args[1]
        raise InventoryMismatch(f"independent intrinsic mapping is unavailable: {name}")

    found = [(index, instruction) for index, instruction in candidates
             if matches(instruction["operation"], instruction.get("result"))]
    if not found:
        raise InventoryMismatch(f"missing/changed intrinsic operation {name} in {function['name']}")
    return found


def check_argument_storage(original, signature, types):
    """Compare shapes rather than module-local type IDs. No implicit copy."""
    expected = original.get("argument_storage")
    if expected is None:
        if "argument_storage" in signature:
            raise InventoryMismatch("unexpected native argument storage")
        return
    copies = signature.get("argument_storage")
    if (not isinstance(copies, list) or len(copies) != len(expected) or not copies
            or signature.get("return_storage") is not None or signature.get("abi") != "c"
            or signature.get("variadic") is not False):
        raise InventoryMismatch("changed byval signature or argument count")
    for entry, source in zip(copies, expected):
        if (not isinstance(entry, dict) or set(entry) != {"param", "ty", "alignment"}
                or type(entry["param"]) is not int or type(entry["alignment"]) is not int
                or entry["param"] != source["param"] or entry["alignment"] != source["alignment"]):
            raise InventoryMismatch("changed byval argument position or alignment")
        try:
            shape = native_shape(types, entry["ty"])
        except (ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
            raise InventoryMismatch("invalid byval payload type") from exc
        if json.dumps(shape, sort_keys=True) != json.dumps(source["type"], sort_keys=True):
            raise InventoryMismatch("changed byval argument memory type")


def native_extension_vectors(signature, actual_count=None):
    count = len(signature["params"]) if actual_count is None else actual_count
    attrs = signature.get("param_attributes", [])
    if attrs and len(attrs) != count:
        raise InventoryMismatch("native extension attribute inventory has wrong length")
    names = {"signext", "zeroext", "noext"}
    return {"params": [sorted(name for name in (attrs[index] if attrs else []) if name in names)
                       for index in range(count)],
            "result": sorted(name for name in signature.get("result_attributes", []) if name in names)}


def check_direct_call_extensions(original, function, types):
    """Exact ordinary direct-site extensions, typed args and z_ext witnesses.

    Other ABI storage/metadata, indirect callees and arbitrary body semantics
    require separate proofs. This function never adapts source signatures.
    """
    definitions = {instruction["result"]["id"]: (block["id"], instruction)
                   for block in function["blocks"] for instruction in block["instructions"]
                   if instruction.get("result")}
    value_types = {value["id"]: native_shape(types, value["ty"]) for value in function["params"]}
    value_types.update({key: native_shape(types, instruction["result"]["ty"])
                        for key, (_, instruction) in definitions.items()})
    for block in function["blocks"]:
        if block["terminator"].get("result"):
            result = block["terminator"]["result"]
            value_types[result["id"]] = native_shape(types, result["ty"])
    def operand_type(value):
        return value_types.get(value["id"]) if value.get("kind") == "value" else native_shape(types, value["ty"])
    candidates = []
    for block in function["blocks"]:
        for index, instruction in enumerate(block["instructions"]):
            if instruction["operation"]["op"] == "call":
                candidates.append((block["id"], index, instruction.get("result"), instruction["operation"]))
        term = block["terminator"]
        if term["op"] == "invoke":
            candidates.append((block["id"], len(block["instructions"]), term.get("result"), term))
    consumed, previous, proofs = set(), {}, []
    for site in original["direct_call_sites"]:
        found = None
        for block, index, result, operation in candidates:
            callee = operation["callee"]
            if (block != site["block"] or (block, index) in consumed
                    or index <= previous.get(block, -1) or callee.get("kind") != "symbol"
                    or callee.get("name") != site["callee"] or operation["op"] != site["kind"]):
                continue
            signature = operation["signature"]
            shape = {"kind": "function", "params": [native_shape(types, ty) for ty in signature["params"]],
                     "result": native_shape(types, signature["result"]), "variadic": signature["variadic"]}
            if ((result["id"] if result else None) != site["result_id"] or shape != site["type"]
                    or signature["abi"] != {0: "c", 8: "fastcc"}.get(site["calling_convention"])
                    or [native_operand(value, types) for value in operation["args"]] != site["args"]
                    or [operand_type(value) for value in operation["args"]] != site["arg_types"]
                    or native_extension_vectors(signature, len(operation["args"])) != site["extension_attributes"]):
                continue
            check_argument_storage(site, signature, types)
            found = (block, index)
            break
        if found is None:
            raise InventoryMismatch(f"ordinary direct call extension/operand site changed: {function['name']}/{site['callee']}")
        for witness in site["z_ext_producers"].values():
            definition = definitions.get(witness["result_id"])
            if not definition:
                raise InventoryMismatch(f"ordinary call z_ext witness missing: {function['name']}/{site['callee']}")
            block, instruction = definition
            operation = instruction["operation"]
            if (block != witness["block"] or native_shape(types, instruction["result"]["ty"]) != witness["result_type"]
                    or operation != {"op": "cast", "kind": "z_ext", "value": operation.get("value")}
                    or native_operand(operation["value"], types) != witness["operand"]
                    or operand_type(operation["value"]) != witness["source_type"]):
                raise InventoryMismatch(f"ordinary call z_ext witness changed: {function['name']}/{site['callee']}")
        consumed.add(found); previous[found[0]] = found[1]
        proofs.append({"source_site": site, "native_block": found[0], "native_instruction": found[1]})
    return proofs, consumed, candidates

def normalized_control_effects(value):
    if not isinstance(value, dict) or set(value) - {"returns_twice", "noreturn"}:
        raise InventoryMismatch("unknown native control effect")
    for name, flag in value.items():
        if type(flag) is not bool:
            raise InventoryMismatch(f"native {name} effect must be boolean")
    effects = {"returns_twice": value.get("returns_twice", False)}
    if value.get("noreturn"):
        effects["noreturn"] = True
    return effects


def check_nonlocal_allocas(original, function, types):
    """Match the ordered typed stack slots by block and original SSA identity."""
    expected = original.get("nonlocal_allocas")
    actual = []
    message = f"nonlocal alloca layout changed: {function['name']}"
    try:
        if expected:
            definitions = Counter(p["id"] for p in function["params"])
            definitions.update(i["result"]["id"] for b in function["blocks"]
                               for i in b["instructions"] if i.get("result") is not None)
        for block in function["blocks"]:
            for ins in block["instructions"]:
                op = ins["operation"]
                if expected is None or op["op"] != "alloca":
                    if "source_layout" in op:
                        raise InventoryMismatch(message)
                    continue
                layout = op["source_layout"]
                result = ins["result"]
                pointer = native_shape(types, result["ty"])
                if (not expected or set(op) != {"op", "size", "alignment", "source_layout"}
                        or set(result) != {"id", "ty"} or definitions[result["id"]] != 1
                        or set(layout) != {"element", "count"}
                        or pointer != {"kind": "pointer", "address_space": 0}
                        or type(pointer["address_space"]) is not int):
                    raise InventoryMismatch(message)
                actual.append(dict(block=block["id"], result_id=result["id"], alignment=op["alignment"],
                                   size=op["size"], count=layout["count"],
                                   element=native_shape(types, layout["element"])))
        if expected is not None and json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise InventoryMismatch(message)
    except (KeyError, IndexError, TypeError, ValueError, RecursionError) as exc:
        raise InventoryMismatch(message) from exc


def check_control_call_sites(original, function, types, intrinsic_names):
    sites = []
    value_types = {v["id"]: v["ty"] for v in function["params"]}
    for block in function["blocks"]:
        for instruction in block["instructions"]:
            if instruction.get("result"):
                value_types[instruction["result"]["id"]] = instruction["result"]["ty"]
    for block in function["blocks"]:
        calls = [(i["operation"], i.get("result")) for i in block["instructions"]
                 if i["operation"]["op"] == "call"]
        term = block["terminator"]
        if term["op"] == "invoke":
            calls.append((term, term.get("result")))
        for operation, result in calls:
            callee = operation["callee"]
            if callee.get("kind") == "symbol" and callee["name"] in intrinsic_names:
                continue
            sites.append({"op": operation["op"], "block": block["id"],
                "callee": native_operand(callee, types),
                "result_id": result["id"] if result else None,
                "result_type": native_shape(types, result["ty"]) if result else {"kind": "void"},
                "args": [native_operand(value, types) for value in operation["args"]],
                "control_effects": normalized_control_effects(operation.get("control_effects", {}))})
    if sites != original["control_call_sites"]:
        raise InventoryMismatch(f"ordinary call control-effect site/operand inventory changed: {function['name']}")
    return sites

def check_call_target_constraints(original, function, types):
    """Bind every SSA call and original named-direct target promise in order.

    Metadata function names do not become executable symbol dependencies.
    This is source/IR accounting, not a dynamic membership proof or provider
    resolution. Empty and absent target lists remain different contracts.
    """
    candidates = []
    for block in function["blocks"]:
        for index, item in enumerate(block["instructions"]):
            op = item["operation"]
            if op["op"] == "call" and op["callee"].get("kind") == "value":
                candidates.append((block["id"], index, item.get("result"), op))
        op = block["terminator"]
        if op["op"] == "invoke" and op["callee"].get("kind") == "value":
            candidates.append((block["id"], len(block["instructions"]), op.get("result"), op))
    source_calls = original["ssa_indirect_calls"]
    if len(candidates) != len(source_calls):
        raise InventoryMismatch(f"SSA indirect call membership changed: {function['name']}")
    expected, proofs = [], []
    for site, (block, index, result, op) in zip(source_calls, candidates):
        sig = op["signature"]
        shape = {"kind": "function", "params": [native_shape(types, ty) for ty in sig["params"]],
                 "result": native_shape(types, sig["result"]), "variadic": sig["variadic"]}
        if (block != site["block"] or op["op"] != site["op"]
                or native_operand(op["callee"], types) != site["callee"]
                or (result["id"] if result else None) != site["result_id"]
                or shape != site["type"]
                or sig["abi"] != {0: "c", 8: "fastcc"}.get(site["calling_convention"])
                or [native_operand(value, types) for value in op["args"]] != site["args"]):
            raise InventoryMismatch(f"SSA indirect call/source operand identity changed: {function['name']}")
        if site["callees"] is not None:
            expected.append({"site": {"function": function["name"], "block": block,
                            "instruction": index, "instruction_count": int(op["op"] == "call"),
                            "source_instruction": site["source_instruction"]},
                             "callees": site["callees"]})
        proofs.append({"source": site, "native_block": block, "native_instruction": index})
    if any(site.get("callees") is not None for site in original["direct_call_sites"]):
        direct_proofs, _, _ = check_direct_call_extensions(original, function, types)
        for proof in direct_proofs:
            site = proof["source_site"]
            if site.get("callees") is None:
                continue
            if site["kind"] not in ("call", "invoke") or site["type"]["variadic"] or site["callee"] not in site["callees"]:
                raise InventoryMismatch(f"unsupported direct callee promise: {function['name']}")
            block, index = proof["native_block"], proof["native_instruction"]
            expected.append({"site": {"function": function["name"], "block": block,
                            "instruction": index, "instruction_count": int(site["kind"] == "call"),
                            "source_instruction": site["source_instruction"]}, "callees": site["callees"]})
            proofs.append({"source": site, "native_block": block, "native_instruction": index, "direct": True})
    expected.sort(key=lambda promise: (promise["site"]["block"], promise["site"]["source_instruction"]))
    if function.get("call_target_constraints", []) != expected:
        raise InventoryMismatch(f"callees target promise/site changed: {function['name']}")
    return proofs


def check_futex_inputs(original, translated, types, sites):
    """Resolve the source SSA identities before comparing operand id numbers."""
    def same(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    def require(ok):
        if not ok:
            raise InventoryMismatch("changed x86 futex SSA producer, signature or site")

    def index(n, limit=1 << 64):
        require(type(n) is int and 0 <= n < limit)
        return n

    def shape(ty):
        return native_shape(types, index(ty, len(types)))

    defined, blocks = {}, set()
    def define(value, position, op=None):
        key = index(value["id"])
        require(key not in defined)
        defined[key] = (shape(value["ty"]), position, op)

    require(original["source_abi"] in (None, X86_BASELINE_ABI))
    params = translated["params"]
    signature = translated["signature"]
    require(len(params) == len(signature["params"]) == len(original["type"]["params"]))
    for i, param in enumerate(params):
        define(param, None)
        require(same(param, dict(id=i, ty=signature["params"][i]))
                and same(defined[i][0], original["type"]["params"][i]))
    for block in translated["blocks"]:
        key = index(block["id"])
        require(key not in blocks)
        blocks.add(key)
        for i, row in enumerate(block["instructions"]):
            if row.get("result") is not None:
                define(row["result"], (key, i), row["operation"])

    for site in sites:
        result = index(site["result_id"])
        require(result in defined and "futex_inputs" in site and not site.get("constant_ranges"))
        ty, location, op = defined[result]
        require(same(ty, site["result_type"])
                and location == (site["site"]["block"], site["site"]["source_instruction"])
                and op["op"] == "linux_syscall")
        signature = op["source"]["signature"]
        require(same([shape(t) for t in signature["params"]], site["signature"]["params"])
                and same(shape(signature["result"]), ty)
                and signature.get("return_storage") is None and signature["param_attributes"] == [[]] * 5
                and signature["result_attributes"] == [] and signature["variadic"] is False)
        for value, expected in zip([op["number"], *op["arguments"]], site["signature"]["params"]):
            if value["kind"] == "value":
                ident = index(value["id"])
                require(ident in defined and same(defined[ident][0], expected))
            else:
                require(same(shape(value["ty"]), expected))
        for producer in site["futex_inputs"]:
            ident = index(producer["result"])
            require(ident in defined)
            ty, location, operation = defined[ident]
            require(location == (producer["block"], producer["source_instruction"]) and same(ty, producer["type"]))
            actual = dict(operation)
            for key in ("lhs", "rhs", "value"):
                if key in actual:
                    operand = actual[key]
                    if "ty" in operand:
                        shape(operand["ty"])
                    actual[key] = native_operand(operand, types)
            require(same(actual, producer["operation"]))


def check_linux_syscall_sites(original, translated, types, *, sigmask=None):
    sites = original.get("linux_syscalls", [])
    futex = [site for site in sites if not sigmask and site["constraints"] == list(FUTEX_CONSTRAINTS)]
    if futex:
        try:
            check_futex_inputs(original, translated, types, futex)
        except (KeyError, TypeError, IndexError, ValueError) as exc:
            raise InventoryMismatch("malformed x86 futex source binding") from exc
    operations = [(block["id"], item) for block in translated["blocks"] for item in block["instructions"]
                  if item["operation"]["op"] == "linux_syscall"]
    if len(operations) != len(sites):
        raise InventoryMismatch("missing/extra Linux syscall operation sites")
    proofs = []
    for site, (block, item) in zip(sites, operations):
        operation = item["operation"]
        witness = dict(operation["source"])
        expected_schema = ("ocore.llvm-linux-syscall-source/v2" if site.get("constant_ranges")
                           else "ocore.llvm-linux-syscall-source/v1")
        if witness.pop("schema",None) != expected_schema:
            raise InventoryMismatch("Linux syscall source schema changed")
        signature = witness.pop("signature")
        if "argument_storage" in signature or signature.get("return_storage") is not None:
            raise InventoryMismatch("unexpected ABI storage in instruction source signature")
        shape = {"kind":"function", "params":[native_shape(types,ty) for ty in signature["params"]],
                 "result":native_shape(types,signature["result"]),"variadic":signature["variadic"]}
        expected = {key:value for key,value in site.items() if key not in {"signature","extension_attributes","args","result_id","result_type","futex_inputs"}}
        # Reorder the execution arguments only. Original assembly, signature,
        # attributes and operand inventory retain their LLVM positions.
        args = site["args"]
        if sigmask:
            args = [args[i] for i in sigmask_order(sigmask)]
        operands = [native_operand(v, types) for v in [operation["number"], *operation["arguments"]]]
        if (json.dumps(witness, sort_keys=True) != json.dumps(expected, sort_keys=True) or shape != site["signature"]
                or signature["abi"] != {0:"c",8:"fastcc"}.get(site["calling_convention"])
                or native_extension_vectors(signature) != site["extension_attributes"]
                or block != site["site"]["block"] or item.get("result") is None
                or item["result"]["id"] != site["result_id"]
                or native_shape(types,item["result"]["ty"]) != site["result_type"]
                or json.dumps(operands, sort_keys=True) != json.dumps(args, sort_keys=True)):
            raise InventoryMismatch("Linux syscall original operands/signature/constraints/effects/attributes/srcloc/site changed")
        proofs.append({"site":site["site"],"arity":len(operation["arguments"]),
                       "required_provider":"linux-user-raw-v1","source_witness_complete":True})
    return proofs


def check_fp_register_barrier_sites(original, translated, types):
    sites = original.get("fp_register_barriers", [])
    operations = [(block["id"], item) for block in translated["blocks"]
                  for item in block["instructions"] if item["operation"]["op"] == "fp_register_barrier"]
    if len(sites) != len(operations):
        raise InventoryMismatch("FP register barrier source site inventory changed")
    proofs = []
    for site, (block, item) in zip(sites, operations):
        operation = item["operation"]; witness = dict(operation["source"])
        if witness.pop("schema", None) != "ocore.llvm-fp-register-barrier-source/v1":
            raise InventoryMismatch("FP register barrier source schema changed")
        signature = witness.pop("signature")
        if "argument_storage" in signature or signature.get("return_storage") is not None:
            raise InventoryMismatch("unexpected ABI storage in instruction source signature")
        shape = {"kind":"function", "params":[native_shape(types,x) for x in signature["params"]],
                 "result":native_shape(types,signature["result"]),"variadic":signature["variadic"]}
        expected = {key:value for key,value in site.items()
                    if key not in {"signature","extension_attributes","args","result_id","result_type"}}
        if (witness != expected or shape != site["signature"] or signature["abi"] != "c"
                or site["call_opcode"] != 45 or site["fast_math"] != 0 or site["operand_bundles"] != 0
                or native_extension_vectors(signature) != site["extension_attributes"]
                or block != site["site"]["block"] or item.get("result") is None
                or item["result"]["id"] != site["result_id"]
                or native_shape(types,item["result"]["ty"]) != site["result_type"]
                or [native_operand(operation["value"],types)] != site["args"]):
            raise InventoryMismatch("FP register barrier original source contract/operand/site changed")
        proofs.append({"site":site["site"],"source_witness_complete":True,"ordered":True})
    return proofs


# Number of extra O-core instructions for each independently checked expansion.
FS_ROTATE_DRIFT = {"x86_64_linux_rol17_ptr_v1": 5, "x86_64_linux_ror17_i64_v1": 3}


def check_fs_reads(source, module):
    reads, stores = source.get("x86_fs_reads", []), source.get("x86_fs_stores", [])
    same = lambda x, y: json.dumps(x, sort_keys=True) == json.dumps(y, sort_keys=True)
    if (not same(reads, module["provenance"].get("x86_fs_reads", []))
            or not same(stores, module["provenance"].get("x86_fs_stores", []))):
        raise InventoryMismatch("changed source x86 FS inventory")
    pointer = {"kind": "pointer", "address_space": 0}
    types, target = module["types"], module["target"]
    pointers = bool(stores) or any(r["profile"] == "x86_64_linux_fs_load_ptr_v1" for r in reads)
    if (reads or stores) and (
            target.get("triple") != "x86_64-unknown-linux-gnu" or target.get("data_layout") != X86_LINUX_DATA_LAYOUT
            or not same(target.get("pointer_bits"), 64) or target.get("little_endian") is not True
            or any(t.get("kind") == "pointer" and not same(t, pointer) for t in types)
            or any(target.get(key) is not None for key in ("abi", "linux_syscall_profile"))
            or target.get("strict_fp_profile") not in (None, "integer_only_v1")
            or target.get("tls_profile") != ("linux_elf_static_nonpreemptive_v1" if pointers else None)
            or any(g["thread_local"] for g in source["globals"].values())
            or any(g.get("thread_local") or g.get("tls_model") is not None for g in module["globals"])):
        raise InventoryMismatch("changed x86 FS target or TLS profile")

    # A source ordinal can move only past an exact rotate expansion in this
    # block. check_rotate_graphs binds the witness to the actual typed span.
    last = {}
    for access in reads + stores:
        site = access["site"]
        key = (site["function"], site["block"])
        last[key] = max(last.get(key, -1), site["source_instruction"])
    drift = Counter()
    rotations = source.get("x86_pointer_rotates", []) if last else []
    witnesses = module["provenance"].get("x86_pointer_rotates", []) if rotations else []
    if not isinstance(witnesses, list) or len(rotations) != len(witnesses):
        raise InventoryMismatch("changed x86 FS rotate witnesses")
    for rotate, witness in zip(rotations, witnesses):
        site = rotate["site"]
        key = (site["function"], site["block"])
        if site["source_instruction"] < last.get(key, -1):
            if not isinstance(witness, dict) or not same(witness.get("instruction"), site["source_instruction"] + drift[key]):
                raise InventoryMismatch("changed x86 FS rotate prefix")
            drift[key] += FS_ROTATE_DRIFT[rotate["profile"]]

    # Store operands include formals, PHIs and other SSA results, never
    # literals. Equal pointer types cannot make parameter slots interchangeable.
    covered = {row["site"]["function"] for row in reads + stores}
    rotated = {row["site"]["function"] for row in rotations}
    definitions = {}

    def record(name, value):
        if value is None:
            return
        if not isinstance(value, dict) or set(value) != {"ty", "id"}:
            raise InventoryMismatch("invalid x86 FS SSA result")
        ty, index = value["ty"], value["id"]
        if (type(ty) is not int or not 0 <= ty < len(types) or type(index) is not int or index < 0
                or (name, index) in definitions):
            raise InventoryMismatch("invalid x86 FS SSA definition")
        definitions[name, index] = types[ty]

    actual_reads, actual_stores = [], []
    for fn in module["functions"]:
        name = fn["name"]
        if name in covered:
            # check_rotate_graphs checks the same invariant for rotate sites.
            if name not in rotated and not same(fn["params"], [
                    dict(id=i, ty=t) for i, t in enumerate(fn["signature"]["params"])]):
                raise InventoryMismatch("changed x86 FS formal assignment")
            for param in fn["params"]:
                record(name, param)
        for block in fn["blocks"]:
            for pos, row in enumerate(block["instructions"]):
                if name in covered:
                    record(name, row.get("result"))
                op = row["operation"]["op"]
                if op in ("x86_fs_load64", "x86_fs_load_ptr", "x86_fs_store_ptr"):
                    rows = actual_stores if op == "x86_fs_store_ptr" else actual_reads
                    rows.append((name, block["id"], pos, row))
            if name in covered:
                record(name, block["terminator"].get("result"))
    if len(reads) != len(actual_reads) or len(stores) != len(actual_stores):
        raise InventoryMismatch("changed x86 FS access count")
    for site, (name, block, index, row) in zip(reads + stores, actual_reads + actual_stores):
        if not same([name, block, index], [site["site"]["function"], site["site"]["block"], site["instruction"]]):
            raise InventoryMismatch("changed x86 FS instruction position")
        result = row.get("result")
        op = dict(offset=site["offset"], alignment=site["alignment"])
        if site["profile"] == "x86_64_linux_fs_store_ptr_v1":
            op.update(op="x86_fs_store_ptr", value=dict(kind="value", id=site["value"]))
            if result is not None or not same(definitions.get((name, site["value"])), pointer):
                raise InventoryMismatch("changed x86 FS store type")
        else:
            scalar = site["profile"] == "x86_64_linux_fs_load64_v1"
            op.update(op="x86_fs_load64" if scalar else "x86_fs_load_ptr")
            ty = (result or {}).get("ty")
            if (not same((result or {}).get("id"), site["result"]) or type(ty) is not int or not 0 <= ty < len(types)
                    or not same(types[ty], {"kind":"int", "bits":64} if scalar else pointer)):
                raise InventoryMismatch("changed x86 FS read result")
        if not same(row["operation"], op):
            raise InventoryMismatch("changed x86 FS instruction")


def check_x86_inline_atomics(source, module):
    """Compare independent C API records to the canonical packet and ordered MIR."""
    def require(ok):
        if not ok:
            raise InventoryMismatch("x86 inline atomic provenance, profile, site or operation changed")
    def canonical(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"))
    sites = source.get("x86_inline_atomics", [])
    notes = module.get("provenance", {}).get("refinements", [])
    packets = [note for note in notes if note.startswith("x86-inline-atomic")]
    require(packets == sorted("x86-inline-atomic-v1 " + canonical(site) for site in sites))
    if not sites:
        return
    target = module["target"]
    require(module["format"] == "ocore-native-module-v1" and module["semantics"] == "llvm_defined_behavior_v1"
            and set(module) <= {"format", "name", "target", "semantics", "types", "globals", "functions",
                                "aliases", "comdats", "noalias_metadata", "atomic_sync_scopes",
                                "stack_protection", "elf_module_symbols", "provenance"}
            and set(module["provenance"]) <= {"input_sha256", "frontend", "frontend_version", "importer",
                "importer_version", "source_function_count", "source_global_count", "source_alias_count",
                "referenced_comdat_count", "noalias_metadata_source", "noalias_metadata_graph_source",
                "debug_metadata_source", "refinements"}
            and source["target_triple"] == "x86_64-unknown-linux-musl" and source["data_layout"] == X86_LINUX_DATA_LAYOUT
            and canonical({"abi": None, "tls_profile": None, **target}) == canonical(dict(
                triple=source["target_triple"], data_layout=source["data_layout"], little_endian=True,
                pointer_bits=64, abi=None, tls_profile=None, strict_fp_profile="integer_only_v1",
                atomic_profile="coherent_ram_v1"))
            and not any(k in source for k in ("thread_pointer_reads", "x86_fs_reads", "x86_fs_stores",
                                              "x86_pointer_rotates", "x86_branch_protection"))
            and canonical(module["atomic_sync_scopes"]) == canonical(
                [dict(id=0, name=list(b"singlethread")), dict(id=1, name=[])]))
    observed = [(fn, block, index, ins) for fn in module["functions"] for block in fn["blocks"]
                for index, ins in enumerate(block["instructions"])
                if ins["operation"]["op"].startswith("atomic_") or ins["operation"]["op"] == "fence"]
    require(len(observed) == len(sites))
    types = module["types"]
    def operand(arg):
        if arg is None:
            return None
        require("type" not in arg)
        if "ty" in arg:
            require(type(arg["ty"]) is int and 0 <= arg["ty"] < len(types))
        return native_operand(arg, types)

    def check_inputs(fn, expected):
        require(canonical(fn["params"]) == canonical([
            dict(id=i, ty=t) for i, t in enumerate(fn["signature"]["params"])
        ]))
        definitions, exits, stores, effects = {}, [], [], []
        for block in fn["blocks"]:
            ordinal = 0
            for index, ins in enumerate(block["instructions"]):
                if ins["result"] is not None:
                    ident = ins["result"]["id"]
                    require(type(ident) is int and ident not in definitions)
                    definitions[ident] = block, index, ins
                op = ins["operation"]["op"]
                if op in {"alloca", "load", "store", "call", "lifetime", "memory_copy", "memory_set", "trap", "assume"}:
                    effects.append(dict(block=block["id"], source_instruction=ordinal, op=op,
                                        result_id=ins["result"]["id"] if ins["result"] is not None else None))
                if ins["result"] is None or ins["result"]["id"] < expected["values"]:
                    ordinal += 1
                if ins["operation"]["op"] == "store":
                    storage = dict(ins["operation"])
                    del storage["op"]
                    stores.append(dict(storage, block=block["id"], value=operand(storage["value"]),
                                       pointer=operand(storage["pointer"])))
            term = dict(block["terminator"])
            for key in ("value", "condition"):
                if key in term:
                    term[key] = operand(term[key])
            if term["op"] == "switch":
                term["cases"] = [dict(row, value=operand(row["value"])) for row in term["cases"]]
            exits.append(dict(block=block["id"], terminator=term))
        # Source ordinals skip expansion temporaries. A fresh result ID
        # cannot justify another read, even if no one consumes the value.
        require(canonical(exits) == canonical(expected["exits"])
                and canonical(stores) == canonical(expected["stores"])
                and canonical(effects) == canonical(expected["effects"]))
        for site in expected["sites"]:
            block, index, ins = definitions[site["result_id"]]
            ty = ins["result"]["ty"]
            require(type(ty) is int and 0 <= ty < len(types)
                    and canonical(types[ty]) == canonical(site["result_type"]))
            before = block["instructions"][:index]
            ordinal = sum(row["result"] is None or row["result"]["id"] < expected["values"] for row in before)
            require(canonical(block["id"]) == canonical(site["block"]) and ordinal == site["source_instruction"])
            op = dict(ins["operation"])
            for key in ("lhs", "rhs", "condition", "on_true", "on_false", "base", "offset", "pointer", "value"):
                if key in op:
                    op[key] = operand(op[key])
            if op["op"] == "phi":
                op["incoming"] = [dict(row, value=operand(row["value"])) for row in op["incoming"]]
            if site["operation"]["op"] == "gep" and site["operation"]["offset"]["kind"] == "value":
                # Dynamic i8 GEP indices are transported through one synthetic
                # i64 add of zero immediately before the address instruction.
                tmp = op["offset"]["id"]
                require(type(tmp) is int and tmp >= expected["values"]
                        and op["offset"] == dict(kind="value", id=tmp))
                pred, at, extra = definitions[tmp]
                index_ty = extra["result"]["ty"]
                i64 = dict(kind="int", bits=64)
                add = dict(extra["operation"])
                add["lhs"] = operand(add["lhs"])
                require(pred is block and at + 1 == index
                        and type(index_ty) is int and 0 <= index_ty < len(types)
                        and canonical(types[index_ty]) == canonical(i64)
                        and canonical(add) == canonical(dict(op="binary", kind="add", flags=[],
                            lhs=dict(kind="int", type=i64, bits="0"), rhs=site["operation"]["offset"])))
                op["offset"] = add["rhs"]
            require(canonical(op) == canonical(site["operation"]))

    checked = set()
    for site, (fn, block, index, ins) in zip(sites, observed):
        owner = source["functions"][fn["name"]]
        require(fn["source_abi"] == owner["source_abi"] == X86_BASELINE_ABI and canonical(fn["entry"]) == "0"
                and "calling_convention" not in fn and fn["signature"]["variadic"] is False)
        if fn["name"] not in checked:
            check_inputs(fn, source["x86_atomic_inputs"][fn["name"]])
            checked.add(fn["name"])
        if owner["calling_convention"]:
            require(owner["calling_convention"] == 8 and fn["signature"]["abi"] == "fastcc"
                    and fn["linkage"] == owner["linkage"] == "internal")
        # Expansion temporaries have IDs above all original LLVM SSA results.
        ordinal = sum(prev["result"] is None or prev["result"]["id"] < site["result_id"]
                      for prev in block["instructions"][:index])
        result = ins["result"]
        compare = site["operation"]["op"] == "atomic_compare_exchange"
        if compare:
            # The original result must be field zero of this exact strong
            # compare-exchange, immediately following the synthetic event.
            identity = result["id"]
            pair_ty = result["ty"]
            require(type(identity) is int and identity >= source["x86_atomic_inputs"][fn["name"]]["values"]
                    and type(pair_ty) is int and 0 <= pair_ty < len(types)
                    and index + 1 < len(block["instructions"]))
            projection = block["instructions"][index + 1]
            require(canonical(projection["operation"]) == canonical(dict(
                op="extract_value", indices=[0], aggregate=dict(kind="value", id=identity))))
            result = projection["result"]
            pair = types[pair_ty]
            fields = pair["fields"]
            require(len(fields) == 2 and type(fields[1]) is int and 0 <= fields[1] < len(types)
                    and canonical(types[fields[1]]) == canonical(dict(kind="int", bits=1))
                    and canonical(pair) == canonical(dict(kind="struct", fields=[result["ty"], fields[1]], packed=False)))
        require(canonical(site["site"]) == canonical(dict(function=fn["name"], block=block["id"],
                                                           source_instruction=ordinal))
                and canonical(result["id"]) == canonical(site["result_id"])
                and type(result["ty"]) is int and 0 <= result["ty"] < len(types)
                and canonical(types[result["ty"]]) == canonical(site["result_type"]))
        operation = dict(ins["operation"])
        for name in (("pointer", "expected", "replacement") if compare else ("pointer", "value")):
            operation[name] = operand(operation[name])
        require(canonical(operation) == canonical(site["operation"]))


def check_linux_thread_reads(source, module):
    """Bind the original operands, effects, site and target before native emission."""
    def same(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    original = source.get("linux_thread_reads", [])
    actual = [(fn, block["id"], i, ins) for fn in module["functions"]
              for block in fn["blocks"] for i, ins in enumerate(block["instructions"])
              if ins["operation"]["op"] == "linux_thread_read"]
    def require(ok):
        if not ok:
            raise InventoryMismatch("Linux thread read source, effects, site or target changed")
    require(len(actual) == len(original))
    if not original:
        return
    arch = source["target_triple"].split("-")[0]
    rv = arch == "riscv64"
    layout, cpu, features, assembly, constraints = {
        "x86_64": (X86_LINUX_DATA_LAYOUT, "x86-64", "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87",
                   b"mov %fs:0,$0", b"=r,~{dirflag},~{fpsr},~{flags}"),
        "aarch64": ("e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
                    "generic", "+fp-armv8,+neon,+v8a,-fmv", b"mrs $0,tpidr_el0", b"=r"),
        "riscv64": ("e-m:e-p:64:64-i64:64-i128:128-n32:64-S128", "generic-rv64",
                    "3bbb0b065d7c348bc95dcccad2c3f6925cd5396e5c3dd8578bfe1a98a93801dc", b"mv $0, tp", b"=r"),
    }[arch]
    t = module["target"]
    require(t["triple"] == source["target_triple"] == arch + "-unknown-linux-musl"
            and t["data_layout"] == source["data_layout"] == layout
            and t.get("abi") == ("lp64d" if rv else None) and t.get("little_endian") is True
            and t["pointer_bits"] == 64 and t.get("strict_fp_profile") == "integer_only_v1"
            and t.get("tls_profile") == "linux_elf_static_nonpreemptive_v1"
            and all(t.get(k) is None for k in ("linux_syscall_profile", "atomic_profile", "wide_volatile_profile")))
    for site, (fn, block, index, ins) in zip(original, actual):
        owner = source["functions"][fn["name"]]
        if owner["calling_convention"]:
            require(owner["calling_convention"] == 8 and owner["type"]["variadic"] is False
                    and fn["signature"]["abi"] == "fastcc" and fn["signature"]["variadic"] is False
                    and fn["linkage"] == owner["linkage"] == "internal")
        abi = fn["source_abi"]
        observed = abi["target_features"]
        require(abi == source["functions"][fn["name"]]["source_abi"] and abi["target_cpu"] == cpu
                and (hashlib.sha256(observed.encode()).hexdigest() if rv else observed) == features)
        witness = dict(ins["operation"]["source"])
        sig = witness.pop("signature")
        ty = ins["result"]["ty"]
        shape = native_shape(module["types"], ty)
        before = next(b for b in fn["blocks"] if b["id"] == block)["instructions"][:index]
        ordinal = sum(item.get("result") is None or item["result"]["id"] < site["result_id"] for item in before)
        require(witness.pop("schema") == "ocore.llvm-linux-thread-read-source/v1"
                and same(witness, {k:v for k,v in site.items() if k not in (
                    "signature", "extension_attributes", "args", "result_id", "result_type")})
                and same(witness["site"], dict(function=fn["name"], block=block, source_instruction=ordinal))
                and site["args"] == [] and site["result_id"] == ins["result"]["id"]
                and same(shape, site["result_type"])
                and same(site["signature"], dict(kind="function", params=[], result=shape, variadic=False))
                and native_extension_vectors(sig) == site["extension_attributes"]
                and same({"return_storage":None, **sig}, dict(abi="c", params=[], result=ty, variadic=False, return_storage=None,
                                  result_attributes=[], param_attributes=[]))
                and module["types"][ty] == dict(kind="int",bits=64)
                and witness["assembly"] == list(assembly) and witness["constraints"] == list(constraints)
                and witness["side_effects"] is rv and witness["tail_kind"] in (0, 1)
                and not (witness["dialect"] or witness["calling_convention"]
                         or witness["align_stack"] or witness["can_unwind"]))
        slots = ["nounwind","strictfp"] if rv else ["memory","nounwind","strictfp"]
        location = witness["srcloc"]
        require(same(witness["attributes"], [dict(index=0xffffffff, name=k, value=0) for k in slots])
                and location["storage"] == "uniqued" and len(location["operands"]) == 1
                and location["operands"][0]["width"] == 64)


def check_thread_pointers(source, module):
    """A read from a platform register is never an ordinary TLS symbol or a constant."""
    def require(ok):
        if not ok:
            raise InventoryMismatch("changed thread-pointer source, binding or site")

    def same(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    sites = [(name, site) for name, row in source["functions"].items()
             for site in row["intrinsic_sites"] if site["name"] in THREAD_POINTERS]
    declarations = [f for f in module["functions"] if f.get("intrinsic") in THREAD_POINTERS or f["name"] in THREAD_POINTERS]
    actual = [(f, block["id"], i, ins) for f in module["functions"] for block in f["blocks"]
              for i, ins in enumerate(block["instructions"]) if ins["operation"]["op"] == "thread_pointer"]
    if "thread_pointer_reads" not in source:
        require(not actual and not sites and not declarations and not (THREAD_POINTERS.keys() & source["functions"].keys()))
        return
    witness, = source["thread_pointer_reads"]
    (name, site), = sites
    decl, = declarations
    (fn, block, index, read), = actual
    rv = source["target_triple"] == "riscv64-unknown-linux-gnu"
    intrinsic = "llvm.read_register.i64" if rv else "llvm.thread.pointer.p0"
    kind, register = THREAD_POINTERS[intrinsic]
    result = site["result_id"]
    shape = dict(kind="int", bits=64) if rv else dict(kind="pointer", address_space=0)
    target = module["target"]
    types = module["types"]
    ty, args = decl["signature"]["result"], decl["signature"]["params"]
    metadata = [dict(kind="metadata")] if rv else []
    require(type(result) is int and result == len(fn["params"]) and fn["name"] == name
            and type(args) is list and len(args) == int(rv)
            and all(type(t) is int and 0 <= t < len(types) for t in [ty, *args])
            and same(types[ty], shape) and same([types[t] for t in args], metadata)
            and same({"return_storage": None, **decl["signature"]},
                     dict(params=args, result=ty, abi="c", variadic=False, param_attributes=[[] for _ in args],
                          result_attributes=[], return_storage=None))
            and same(decl["params"], [dict(id=i, ty=t) for i, t in enumerate(args)])
            and same(decl["alignment"], 0) and decl.get("call_target_constraints", []) == []
            and all(decl.get(k) is None for k in ("managed_method", "exception_handling", "control_effects", "source_abi"))
            and fn.get("comdat") is None and fn.get("source_abi") == source["functions"][name]["source_abi"]
            and same(site, dict(name=intrinsic, block=0, source_instruction=0, result_id=result,
                                result_type=shape, arg_types=metadata, fast_math=0,
                                args=[dict(kind="compiler_metadata", register="tp")] if rv else []))
            and same([fn["entry"], block, index, site["block"], site["source_instruction"]], [0] * 5)
            and same(witness, dict(function=name, block=0, instruction=0, source_instruction=0,
                                   source=kind, intrinsic=intrinsic, register=register, result=result))
            and site["name"] == decl["name"] == decl["intrinsic"] == intrinsic
            and decl["entry"] is None and not decl["blocks"] and decl["linkage"] == "external"
            and decl["visibility"] == "default" and decl.get("comdat") is None
            and same(read, dict(result=dict(id=result, ty=ty), operation=dict(op="thread_pointer", source=kind)))
            and target["triple"] == source["target_triple"] == ("riscv64" if rv else "aarch64") + "-unknown-linux-gnu"
            and target.get("strict_fp_profile") in (None, "integer_only_v1")
            and target.get("tls_profile") == "linux_elf_static_nonpreemptive_v1"
            and same(target["pointer_bits"], 64) and target["little_endian"] is True
            and target.get("abi") == ("lp64d" if rv else None)
            and module.get("aarch64_branch_protection") is None and module.get("x86_branch_protection") is None
            and all(target.get(k) is None for k in ("wide_volatile_profile", "linux_syscall_profile", "atomic_profile")))

    debug = module["provenance"].get("debug_metadata_source")
    if debug is not None:
        require(debug["schema"] == "ocore.llvm-debug-source/v1"
                and [f["function"] for f in debug["functions"]] == [f["name"] for f in module["functions"]])
        owner, = (f for f in debug["functions"] if f["function"] == name)
        require(same([b["block"] for b in owner["blocks"]], source["functions"][name]["block_ids"])
                and same(owner["blocks"][0]["instructions"][0],
                         dict(instruction=0, instruction_count=1, opcode=45, intrinsic=intrinsic)))
        require(sum(row.get("intrinsic") in THREAD_POINTERS for f in debug["functions"]
                    for b in f["blocks"] for row in b["instructions"]) == 1)


def check_frame_address(source, module):
    """Conserve both SSA operands, the hidden C transfer and the depth-zero read."""
    name = "llvm.frameaddress.p0"
    witness = source.get("frame_address")
    actual = [(fn["name"], b["id"], index) for fn in module["functions"] for b in fn["blocks"]
              for index, item in enumerate(b["instructions"]) if item["operation"]["op"] == "frame_address"]

    def require(ok):
        if not ok:
            raise InventoryMismatch("changed frameaddress sibling forwarder")

    def same(left, right):
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)

    if witness is None:
        require(not actual and name not in source["functions"]
                and not any(f.get("intrinsic") == name for f in module["functions"]))
        return
    owner, callee = witness["function"], witness["callee"]
    require(same(actual, [(owner, 0, 0)]) and not module.get("globals") and not module.get("aliases"))
    target = module["target"]
    rv = source["target_triple"] == "riscv64-unknown-linux-gnu"
    require(same(target["pointer_bits"], 64) and target["little_endian"] is True
            and target.get("abi") == ("lp64d" if rv else None) and target.get("strict_fp_profile") == "integer_only_v1"
            and target.get("tls_profile") in (None, "linux_elf_static_nonpreemptive_v1")
            and not any(target.get(k) is not None for k in ("atomic_profile", "wide_volatile_profile", "linux_syscall_profile"))
            and module.get("aarch64_branch_protection") is None and module.get("x86_branch_protection") is None)
    functions = {fn["name"]: fn for fn in module["functions"]}
    require(len(module["functions"]) == 3 and set(functions) == {owner, callee, name})
    wrapper, target_fn, builtin = (functions[k] for k in (owner, callee, name))
    ptr, word = wrapper["signature"]["params"]
    void = wrapper["signature"]["result"]
    types = module["types"]
    require(all(type(t) is int and 0 <= t < len(types) for t in (ptr, word, void))
            and same([types[ptr], types[word], types[void]],
                     [dict(kind="pointer", address_space=0), dict(kind="int", bits=32), dict(kind="void")]))
    for fn, args, result in ((wrapper, [ptr, word], void), (target_fn, [ptr, ptr], void), (builtin, [word], ptr)):
        params = [[] for _ in args]
        if rv and fn is wrapper:
            params[1].append("signext")
        require(same({"return_storage": None, **fn["signature"]},
                     dict(params=args, result=result, abi="c", variadic=False, param_attributes=params,
                          result_attributes=[], return_storage=None)))
        require(fn["linkage"] == "external" and fn["visibility"] == ("hidden" if fn is target_fn else "default")
                and fn.get("intrinsic") == (name if fn is builtin else None) and same(fn["alignment"], 0)
                and same(fn["params"], [dict(id=i, ty=ty) for i, ty in enumerate(args)])
                and fn.get("call_target_constraints", []) == []
                and all(fn.get(k) is None for k in ("comdat", "exception_handling", "managed_method", "control_effects"))
                and fn.get("source_abi") == source["functions"][fn["name"]]["source_abi"])
        if fn is not wrapper:
            require(fn["blocks"] == [] and fn["entry"] is None)
    read = dict(result=dict(id=2, ty=ptr), operation=dict(op="frame_address", depth=0))
    transfer = dict(result=None, operation=dict(op="call", callee=dict(kind="symbol", ty=ptr, name=callee),
                    signature=target_fn["signature"], args=[dict(kind="value", id=0), dict(kind="value", id=2)]))
    block = dict(id=0, instructions=[read, transfer], terminator=dict(op="return", value=None))
    require(same(wrapper["entry"], 0) and same(wrapper["blocks"], [block]))
    assembly = module.get("elf_module_symbols")
    digest = source.get("frame_address_asm_sha256")
    if digest is None:
        require(assembly is None)
    else:
        raw = assembly["raw_assembly"]
        require(raw.isascii() and hashlib.sha256(raw.encode()).hexdigest() == digest)
        expected = []
        for line in re.finditer(r"[^\n]*\n|[^\n]+$", raw):
            text = line.group().strip(" \t\r\n")
            if not text:
                continue
            hidden = re.fullmatch(r"\.hidden[ \t]+([A-Za-z_][A-Za-z_0-9]*)", text)
            if hidden:
                operation = dict(kind="hidden", symbol=hidden[1])
            else:
                alias, target_name = (s.strip(" \t") for s in text.split("="))
                require(alias not in functions)
                operation = dict(kind="assign", alias=alias, target=target_name)
            expected.append(dict(source_start=line.start(), source_end=line.end(), operation=operation))
        require(same(assembly, dict(profile="undefined_symbols_v1", raw_assembly=raw,
                                    raw_sha256=digest, statements=expected)))
    debug = module["provenance"].get("debug_metadata_source")
    if witness["tracking"] is None and not witness["records"]:
        require(debug is None)
    else:
        instructions = [dict(instruction=i, instruction_count=int(i < 2), opcode=45 if i < 2 else 1,
                             intrinsic=name if i == 0 else None) for i in range(3)]
        rows = [dict(function=k, blocks=[dict(block=0, instructions=instructions)] if k == owner else [])
                for k in source["functions"]]
        require(same(debug, dict(schema="ocore.llvm-debug-source/v1", assignment_tracking=witness["tracking"],
                                 source_debug_fidelity=False, assignment_id_count=0, assignment_attachments=[],
                                 functions=rows, records=witness["records"])))


def check_frame_stack_pointers(source, module):
    """Conserve exactly one typed frame read and the same tail forwarding shape."""
    op = "x86_frame_stack_pointer"
    sites = source.get("x86_frame_stack_pointers", [])
    actual = Counter(f["name"] for f in module["functions"] for block in f["blocks"]
                     for row in block["instructions"] if row["operation"]["op"] == op)
    def require(ok):
        if not ok:
            raise InventoryMismatch("changed x86 frame stack pointer inventory or transfer")

    def same(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    require(actual == Counter(s["site"]["function"] for s in sites))
    if not sites:
        return
    target, types = module["target"], module["types"]
    require(target["triple"] == "x86_64-unknown-linux-gnu" and target["data_layout"] == X86_LINUX_DATA_LAYOUT
            and same(target["pointer_bits"], 64) and target["little_endian"] is True and target.get("abi") is None
            and target.get("strict_fp_profile") == "integer_only_v1" and source.get("x86_branch_protection"))
    functions = {f["name"]: f for f in module["functions"]}
    # Retain the raw module assembly identity across the transfer. The full
    # statement parser and disjoint namespace policy remain in the verifier.
    symbols = module.get("elf_module_symbols")
    digest = source.get("x86_frame_module_asm_sha256")
    if digest is None:
        require(symbols is None)
    else:
        require(symbols and symbols["profile"] == "undefined_symbols_v1" and symbols["raw_sha256"] == digest
                and hashlib.sha256(symbols["raw_assembly"].encode()).hexdigest() == digest
                and all(statement["operation"].get("alias") not in functions for statement in symbols["statements"]))
    for site in sites:
        wrapper = functions[site["site"]["function"]]
        declared = functions.get(site["callee"])
        require(declared and declared["blocks"] == [] and declared["entry"] is None
                and declared["linkage"] == "external" and declared["visibility"] == "hidden"
                and same(wrapper["entry"], 0) and len(wrapper["blocks"]) == 1
                and any(item["function"] == wrapper["name"] for item in source.get("stack_protection", [])))
        require(len(wrapper["signature"]["params"]) == 2)
        ptr, integer = wrapper["signature"]["params"]
        void = wrapper["signature"]["result"]
        require(all(type(idx) is int and 0 <= idx < len(types) for idx in (ptr, integer, void))
                and same(types[ptr], dict(kind="pointer", address_space=0))
                and same(types[integer], dict(kind="int", bits=32))
                and same(types[void], dict(kind="void")))
        for f, other in ((wrapper, integer), (declared, ptr)):
            sig = dict(params=[ptr, other], result=void, abi="c", variadic=False,
                       param_attributes=[[], []], result_attributes=[])
            require(all(f.get(k) is None for k in ("exception_handling", "managed_method", "comdat"))
                    and f.get("call_target_constraints", []) == []
                    and same(f["params"], [dict(id=0, ty=ptr), dict(id=1, ty=other)])
                    and same({"return_storage": None, **f["signature"]}, dict(sig, return_storage=None)))
        block = wrapper["blocks"][0]
        require(same(block["id"], 0) and len(block["instructions"]) == 2
                and same(block["terminator"], dict(op="return", value=None)))
        read, call = block["instructions"]
        require(same(read, dict(result=dict(id=site["result"], ty=ptr), operation=dict(op=op, srcloc=site["srcloc"])))
                and same(call, dict(result=None, operation=dict(op="call",
                    callee=dict(kind="symbol", ty=ptr, name=site["callee"]), signature=declared["signature"],
                    args=[dict(kind="value", id=0), dict(kind="value", id=site["result"])]))))


def check_rotate_graphs(source, module):
    """Require each source result at the end of its exact typed register expansion."""
    witnesses = module["provenance"].get("x86_pointer_rotates", [])
    sites = source.get("x86_pointer_rotates", [])
    if not isinstance(witnesses, list) or len(witnesses) != len(sites):
        raise InventoryMismatch("changed x86 pointer rotate inventory")
    if sites and (module["target"].get("strict_fp_profile") != "integer_only_v1"
                  or module["target"].get("linux_syscall_profile") is not None):
        raise InventoryMismatch("unsupported x86 pointer rotate profile")
    if not sites:
        return
    # Check the JSON representation before using SSA keys or indexing the
    # type table. Python aliases True/1/1.0 and accepts negative list indices.
    def index(value, limit=1 << 64):
        return type(value) is int and 0 <= value < limit

    def default_pointer(value):
        return value == {"kind":"pointer", "address_space":0} and type(value["address_space"]) is int

    types = module["types"]
    if not isinstance(types, list):
        raise InventoryMismatch("invalid x86 pointer rotate type table")
    covered = {site["site"]["function"] for site in sites}
    inputs, positions, parameters = {}, {}, {}
    links = {(row["function"], row["result"]): row for row in source.get("x86_fs_rotate_inputs", [])}
    for function in module["functions"]:
        name = function["name"]
        if name not in covered:
            continue
        signature = function["signature"]
        if not all(index(ty, len(types)) for ty in [*signature["params"], signature["result"]]):
            raise InventoryMismatch("invalid x86 pointer rotate signature type index")

        def record(value):
            if (not isinstance(value, dict) or set(value) != {"id", "ty"} or not index(value["id"])
                    or not index(value["ty"], len(types))):
                raise InventoryMismatch("invalid x86 pointer rotate SSA value or type index")
            key = (name, value["id"])
            if key in inputs:
                raise InventoryMismatch("duplicate x86 pointer rotate SSA definition")
            inputs[key] = types[value["ty"]]
        for param in function["params"]:
            record(param)
        # The independent source inventory assigns formal IDs in LLVM order.
        # Equal-width operands still designate distinct argument slots.
        if function["params"] != [dict(id=i, ty=ty) for i, ty in enumerate(signature["params"])]:
            raise InventoryMismatch("x86 rotate parameter assignment changed")
        parameters[name] = [param["id"] for param in function["params"]]
        for block in function["blocks"]:
            if not index(block["id"]):
                raise InventoryMismatch("invalid x86 pointer rotate block ID")
            for position, row in enumerate(block["instructions"]):
                if row.get("result") is not None:
                    record(row["result"])
                    positions[name, block["id"], row["result"]["id"]] = (block, position)
            if block["terminator"].get("result") is not None:
                record(block["terminator"]["result"])
    for site, witness in zip(sites, witnesses):
        name = site["site"]["function"]
        value = inputs.get((name, site["input"]))
        integer_input = site["profile"] == "x86_64_linux_ror17_i64_v1"
        if integer_input:
            if value != {"kind":"int", "bits":64} or type(value["bits"]) is not int:
                raise InventoryMismatch("x86 scalar rotate input must be i64")
        elif site["profile"] != "x86_64_linux_rol17_ptr_v1" or not default_pointer(value):
            raise InventoryMismatch("x86 pointer rotate input must be a default-space SSA pointer")
        count = 4 if integer_input else 6
        block, end = positions.get((name, site["site"]["block"], site["result"]), (None, -1))
        start = end + 1 - count
        if start < 0:
            raise InventoryMismatch("missing x86 pointer rotate result")
        if json.dumps(witness, sort_keys=True) != json.dumps(dict(site, instruction=start), sort_keys=True):
            raise InventoryMismatch("x86 pointer rotate source identity changed")
        graph = block["instructions"][start:end+1]
        results = [row.get("result") for row in graph]
        if not all(results) or len({r["id"] for r in results}) != count:
            raise InventoryMismatch("invalid x86 pointer rotate definitions")
        ids = [dict(kind="value", id=r["id"]) for r in results]
        integer = results[0]["ty"]
        numbers = results if integer_input else results[:5]
        if (any(r["ty"] != integer for r in numbers) or types[integer] != {"kind":"int", "bits":64}
                or type(types[integer]["bits"]) is not int
                or (not integer_input and not default_pointer(types[results[5]["ty"]]))):
            raise InventoryMismatch("x86 pointer rotate type changed")
        original = dict(kind="value", id=site["input"])
        if integer_input:
            expected = [
                dict(op="freeze", value=original),
                dict(op="binary", kind="l_shr", lhs=ids[0], rhs=dict(kind="int", ty=integer, bits="17"), flags=[]),
                dict(op="binary", kind="shl", lhs=ids[0], rhs=dict(kind="int", ty=integer, bits="47"), flags=[]),
                dict(op="binary", kind="or", lhs=ids[1], rhs=ids[2], flags=[])]
        else:
            expected = [
                dict(op="cast", kind="ptr_to_int", value=original),
                dict(op="freeze", value=ids[0]),
                dict(op="binary", kind="shl", lhs=ids[1], rhs=dict(kind="int", ty=integer, bits="17"), flags=[]),
                dict(op="binary", kind="l_shr", lhs=ids[1], rhs=dict(kind="int", ty=integer, bits="47"), flags=[]),
                dict(op="binary", kind="or", lhs=ids[2], rhs=ids[3], flags=[]),
                dict(op="cast", kind="int_to_ptr", value=ids[4])]
        if json.dumps([row["operation"] for row in graph], sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise InventoryMismatch("x86 pointer rotate graph changed")
        link = links.get((name, site["result"]))
        if link:
            # check_fs_reads binds the load itself. Preserve its position and
            # every intervening SSA edge up to the verified register input.
            parameter = link["parameter"]
            if (parameter >= len(parameters[name]) or parameters[name][parameter] != parameter
                    or not default_pointer(inputs[name, parameter]) or start < 4):
                raise InventoryMismatch("x86 FS rotate pointer parameter changed")
            incoming = block["instructions"][start - 4:start]
            if [row.get("result") and row["result"]["id"] for row in incoming] != link["prefix"]:
                raise InventoryMismatch("x86 FS rotate input definitions changed")
            load = link["prefix"].index(link["load"])
            lhs, rhs = link["operands"]
            before = [dict(op="cast", kind="ptr_to_int", value=dict(kind="value", id=parameter)),
                      dict(op="binary", kind="xor", lhs=dict(kind="value", id=lhs), rhs=dict(kind="value", id=rhs), flags=[]),
                      dict(op="cast", kind="int_to_ptr", value=dict(kind="value", id=link["prefix"][2]))]
            operations = [row["operation"] for i, row in enumerate(incoming) if i != load]
            if (incoming[load]["operation"]["op"] != "x86_fs_load64"
                    or any(row["result"]["ty"] != integer for row in incoming[:3])
                    or json.dumps(operations, sort_keys=True) != json.dumps(before, sort_keys=True)):
                raise InventoryMismatch("x86 FS rotate input edges changed")


def check_record_callback(source, module):
    """Only the call at the witnessed block and index can satisfy the stack-policy exception."""
    def require(ok):
        if not ok:
            name = "Linux" if source.get("linux_record_callbacks") else "x86"
            raise InventoryMismatch(f"changed {name} record callback")

    def same(left, right):
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)

    x86 = source.get("x86_record_callbacks", [])
    linux = source.get("linux_record_callbacks", [])
    require(same(x86, module["provenance"].get("x86_record_callbacks", []))
            and same(linux, module["provenance"].get("linux_record_callbacks", []))
            and isinstance(x86, list) and isinstance(linux, list)
            and bool(linux) == ("linux_record_callback_edges" in source))
    if not x86 and not linux:
        return None
    site, = x86 + linux
    edges = source["linux_record_callback_edges" if linux else "x86_record_callback_edges"]
    name = site["site"]["function"]
    fn, = [f for f in module["functions"] if f["name"] == name]
    block, = [b for b in fn["blocks"] if b["id"] == site["site"]["block"]]
    loop, = [b for b in fn["blocks"] if b["id"] == edges["header"]]
    types, target = module["types"], module["target"]
    if linux:
        # check_thread_pointers already binds the exact ABI and read to the original.
        tp, = source["thread_pointer_reads"]
        arch = target["triple"].partition("-")[0]
        require(arch in ("aarch64", "riscv64") and tp["function"] == name
                and site["profile"] == arch + "_linux_record_callback_v1"
                and same(source["stack_protection"], module["stack_protection"])
                and any(same(policy, dict(function=name, kind="sspstrong", buffer_size=8))
                        for policy in source["stack_protection"])
                and same(site["site"], dict(function=name, block=block["id"], source_instruction=3))
                and same(site["instruction"], 3))
        debug = module["provenance"].get("debug_metadata_source")
        if debug is not None:
            owner, = (f for f in debug["functions"] if f["function"] == name)
            mapping, = (b for b in owner["blocks"] if b["block"] == block["id"])
            require(same(mapping["instructions"], [
                dict(instruction=i, instruction_count=int(i < 7), opcode=op, intrinsic=None)
                for i, op in enumerate((27, 29, 27, 45, 29, 27, 42, 2))]))
    else:
        require(target["triple"] == "x86_64-unknown-linux-gnu" and target["data_layout"] == X86_LINUX_DATA_LAYOUT
                and target.get("abi") is None and source.get("x86_branch_protection")
                and fn.get("source_abi") in (None, X86_BASELINE_ABI))
    require(target.get("linux_syscall_profile") is None
            and target.get("tls_profile") == "linux_elf_static_nonpreemptive_v1"
            and same(target["pointer_bits"], 64) and target["little_endian"] is True
            and target.get("strict_fp_profile") == "integer_only_v1"
            and all(fn.get(key) is None for key in ("managed_method", "intrinsic", "exception_handling"))
            and not fn.get("control_effects") and not fn.get("call_target_constraints")
            and type(block["id"]) is int and type(loop["id"]) is int)
    def ty(index, expected):
        require(type(index) is int and 0 <= index < len(types) and same(types[index], expected))
        return index
    def value(index):
        return dict(kind="value", id=index)

    ptr = ty(fn["signature"]["params"][0], dict(kind="pointer", address_space=0))
    void = ty(fn["signature"]["result"], dict(kind="void"))
    signature = dict(params=[ptr], result=void, abi="c", variadic=False, param_attributes=[[]], result_attributes=[])
    def normalized(sig):
        # Rust serializes an absent return-storage contract as explicit null.
        require(sig.get("return_storage") is None)
        return {k:v for k, v in sig.items() if k != "return_storage"}

    require(same(normalized(fn["signature"]), dict(signature, params=[ptr, ptr], param_attributes=[[], []]))
            and same(fn["params"], [dict(id=i, ty=ptr) for i in range(2)]))
    phi = loop["instructions"][0]
    require(same(phi["result"], dict(id=site["record"], ty=ptr))
            and same(phi["operation"], dict(op="phi", incoming=edges["incoming"])))
    rows = block["instructions"]
    require(len(rows) == 7)
    if linux:
        require(all(set(row) == {"result", "operation"} for row in (phi, *rows)))
    def load(ref):
        return dict(op="load", pointer=value(site[ref]), alignment=8, volatile=False)
    def field(index, offset):
        width = ty(rows[index]["operation"]["offset"]["ty"], dict(kind="int", bits=64))
        return dict(op="gep", base=value(site["record"]), inbounds=True,
                    offset=dict(kind="int", ty=width, bits=str(offset)))
    for index, key, operation in (
            (0, "callee", load("record")), (1, "argument_address", field(1, 8)),
            (2, "argument", load("argument_address")), (4, "next_address", field(4, 24)),
            (5, "next", load("next_address"))):
        require(same(rows[index]["result"], dict(id=site[key], ty=ptr)) and same(rows[index]["operation"], operation))
    call = rows[3]
    operation = call["operation"]
    require(call["result"] is None and same(dict(operation, signature=normalized(operation["signature"])),
            dict(op="call", callee=value(site["callee"]), signature=signature, args=[value(site["argument"])])))
    bit = ty(rows[6]["result"]["ty"], dict(kind="int", bits=1))
    require(same(rows[6]["result"], dict(id=edges["condition"], ty=bit))
            and same(rows[6]["operation"], dict(op="i_cmp", predicate="eq", lhs=value(site["next"]),
                                                rhs=dict(kind="null", ty=ptr)))
            and same(block["terminator"], dict(op="branch", condition=value(edges["condition"]),
                                                on_false=edges["header"], on_true=edges["exit"])))
    return call


def check_symbol_versions(source, module):
    """Version bindings are source obligations, never provider or linker evidence."""
    original = source.get("elf_module_symbols")
    current = module.get("elf_module_symbols")
    if original is None:
        if current is not None and (current["profile"] != "undefined_symbols_v1"
                                    or ".symver" in current["raw_assembly"].lower()
                                    or any(r["operation"]["kind"] == "symver" for r in current["statements"])):
            raise InventoryMismatch("invented ELF symbol versions")
        return

    def same(left, right):
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)

    target = module["target"]
    rv = source["target_triple"] == "riscv64-unknown-linux-gnu"
    if (not same(original, current) or not same(original, symbol_program(original["raw_assembly"].encode()))
            or target["triple"] != source["target_triple"] or target["data_layout"] != source["data_layout"]
            or target.get("abi") != ("lp64d" if rv else None)
            or target["little_endian"] is not True or not same(target["pointer_bits"], 64)):
        raise InventoryMismatch("changed ELF versioned symbol program or target")
    # Generic symbol checks below also verify each source alias and any
    # intermediate edge. Check the shared NativeIR entry and export namespace.
    symbols = [row["operation"] for row in original["statements"][-2:]]
    a, b = (row["symbol"] for row in symbols)
    aliases = {row["name"]: row for row in module["aliases"]}
    owner = aliases[a]["aliasee"]
    functions = {row["name"]: row for row in module["functions"]}
    name = symbols[0]["alias"]
    fields = {"name", "ty", "aliasee", "linkage", "visibility"}
    if (any(set(aliases[key]) != fields for key in (a, b))
            or owner != aliases[b]["aliasee"] or not same(aliases[a]["ty"], aliases[b]["ty"])
            or type(aliases[a]["ty"]) is not int or functions[owner].get("comdat") is not None
            or any(row["name"] in (name, a, b, owner) or "@" in row["name"] or chr(1) in row["name"]
                   for row in module["comdats"])):
        raise InventoryMismatch("changed versioned ELF alias owner, type or group")


def check_sigmask_blocks(source, module, body, expected):
    """Compare every original producer, type and edge, including unused values."""
    def require(ok):
        if not ok:
            raise InventoryMismatch("changed guarded signal mask block, signature or SSA operand")

    types = module["types"]

    def typed(item):
        if isinstance(item, list):
            return [typed(entry) for entry in item]
        if not isinstance(item, dict):
            return item
        require("type" not in item)
        row = {name: typed(v) for name, v in item.items() if name != "ty"}
        if "ty" in item:
            shape = native_shape(types, item["ty"])
            row["ty" if "id" in item else "type"] = shape
        return row

    def signature(sig, attrs, shape):
        require(sig.get("return_storage") is None
                and set(sig) - {"return_storage"} == {"params", "result", "abi", "variadic", "param_attributes", "result_attributes"}
                and sig["abi"] == "c" and sig["variadic"] is False
                and sig["param_attributes"] == attrs["params"] and sig["result_attributes"] == attrs["result"])
        represented = dict(kind="function", variadic=False, result=native_shape(types, sig["result"]),
                           params=[native_shape(types, index) for index in sig["params"]])
        require(json.dumps(represented, sort_keys=True) == json.dumps(shape, sort_keys=True))

    for fn in module["functions"]:
        original = source["functions"][fn["name"]]
        signature(fn["signature"], original["extension_attributes"], original["type"])
        require(fn is body or fn["blocks"] == [])
    for alias in module["aliases"]:
        sig = types[alias["ty"]]["signature"]
        signature(sig, dict(params=[[], [], []], result=[]), source["aliases"][alias["name"]]["type"])
    [site] = source["functions"][body["name"]]["linux_syscalls"]
    graph = []
    for block in body["blocks"]:
        instructions = []
        for inst in block["instructions"]:
            op = inst["operation"]
            if op["op"] == "linux_syscall":
                signature(op["source"]["signature"], site["extension_attributes"], site["signature"])
                op = dict(op)
                del op["source"]
            instructions.append(typed(dict(inst, operation=op)))
        graph.append(dict(block, instructions=instructions))
    require(json.dumps(graph, sort_keys=True) == json.dumps(expected, sort_keys=True))


def check_fixed_guard(source, module):
    """Require the same policy owner, stack slot, helper assignment and control flow."""
    def require(ok):
        if not ok:
            raise InventoryMismatch("changed fixed Linux stack guard")

    def same(left, right):
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)

    provenance = module["provenance"]
    if "fixed_stack_guard" not in source:
        require("linux_stack_guard_function" not in provenance)
        return False
    [policy] = source["stack_protection"]
    owner, guard, data = policy["function"], policy["guard"], source["fixed_stack_guard"]
    target = module["target"]
    require(provenance["linux_stack_guard_function"] == owner and same(module["elf_module_symbols"], data["program"])
            and target["triple"] == source["target_triple"] and target["data_layout"] == source["data_layout"]
            and target.get("abi") == ("lp64d" if target["triple"].startswith("riscv64-") else None)
            and target["little_endian"] is True and same(target["pointer_bits"], 64)
            and target.get("tls_profile") == "linux_elf_static_nonpreemptive_v1"
            and target.get("atomic_profile") is None and target.get("wide_volatile_profile") is None
            and not module["globals"] and not module["comdats"])
    mask = "sigmask_blocks" in data
    if mask:
        require(target.get("strict_fp_profile") == "integer_linux_syscall_v1"
                and target.get("linux_syscall_profile") == "linux_user_raw_v1"
                and len(module["aliases"]) == 2 and same(source["elf_module_symbols"], data["program"]))
    else:
        require(target.get("strict_fp_profile") in (None, "integer_only_v1")
                and target.get("linux_syscall_profile") is None and not module["aliases"])
    for fn in module["functions"]:
        # Bind the formal SSA declarations separately from the function
        # signature. In particular, both lifetime declarations take AS0 ptr.
        sig = fn["signature"]
        require(all(type(ty) is int and 0 <= ty < len(module["types"]) for ty in [*sig["params"], sig["result"]])
                and same(fn["params"], [dict(id=i, ty=ty) for i, ty in enumerate(sig["params"])])
                and sig["abi"] == "c" and sig["variadic"] is False and sig.get("return_storage") is None)
        if fn["name"] in ("llvm.lifetime.start.p0", "llvm.lifetime.end.p0"):
            require(fn["intrinsic"] == fn["name"] and sig["param_attributes"] == [[]]
                    and sig["result_attributes"] == [] and len(sig["params"]) == 1
                    and same(module["types"][sig["params"][0]], dict(kind="pointer", address_space=0))
                    and same(module["types"][sig["result"]], dict(kind="void")))
        require(same(fn["entry"], 0 if fn["name"] == owner else None) and fn["linkage"] == "external"
                and fn.get("call_target_constraints", []) == []
                and fn.get("control_effects") is None and fn.get("comdat") is None
                and fn.get("exception_handling") is None and fn.get("managed_method") is None)
    [body] = [f for f in module["functions"] if f["name"] == owner]
    if mask:
        check_sigmask_blocks(source, module, body, data["sigmask_blocks"])
        return True
    allocation = guard["allocation"]
    pointer = dict(kind="value", id=allocation)
    flow, exposed = [], []
    for block, row in enumerate(body["blocks"]):
        require(same(row["id"], block))
        operations = []
        for ix, inst in enumerate(row["instructions"]):
            op = inst["operation"]
            operations.append(op["op"])
            if op["op"] == "alloca":
                result = inst["result"]
                require(set(inst) == {"result", "operation"} and set(result) == {"id", "ty"}
                        and same(result["id"], allocation) and type(result["ty"]) is int and result["ty"] >= 0
                        and same(module["types"][result["ty"]], dict(kind="pointer", address_space=0))
                        and same(op, dict(op="alloca", size=guard["bytes"], alignment=guard["alignment"])))
            if op["op"] == "lifetime":
                marker = dict(op="lifetime", pointer=pointer, end=(block, ix) != (0, 1))
                require(same(inst, dict(result=None, operation=marker)))
            if op["op"] == "call":
                exposed.extend((block, ix, i) for i, arg in enumerate(op["args"]) if same(pointer, arg))
        term = row["terminator"]
        if term["op"] == "jump":
            operations.append([term["target"]])
        elif term["op"] == "branch":
            operations.append([term["on_true"], term["on_false"]])
        else:
            require(term["op"] == "return")
            operations.append("return")
        flow.append(operations)
    require(same(flow, data["flow"]) and same(exposed, data["exposed"]))
    return True


def check_byval_profile(source, module):
    """Permit one unused realization option on a strict x86-64 Linux byval module.

    Check both the original inventory and all retained MIR, including cold
    functions. An external callee's own effects remain provider obligations.
    """
    target = module["target"]
    strict = "integer_only_v1" if source["strict_fp_required"] else None
    if source.get("x87_byval_projection"):
        strict = "x87_byval_projection_v1"
    tls, atomic = target.get("tls_profile"), target.get("atomic_profile")
    def require(ok):
        if not ok:
            raise InventoryMismatch("unexpected byval target profile")
    require(target.get("abi") is None and target.get("strict_fp_profile") == strict
            and target.get("little_endian") is True and type(target.get("pointer_bits")) is int
            and target["pointer_bits"] == 64
            and all(v is None or k in ("strict_fp_profile", "tls_profile", "atomic_profile")
                    for k, v in target.items() if k.endswith("_profile")))
    notes = [s for s in module["provenance"]["refinements"] if s.startswith("explicit ")]
    if tls is None and atomic is None:
        require(not notes)
        return
    require(strict is not None and source["data_layout"] == X86_LINUX_DATA_LAYOUT
            and re.fullmatch("x86_64-[^-]+-linux-(?:gnu|musl)", source["target_triple"])
            and (tls, atomic) in (("linux_elf_static_nonpreemptive_v1", None), (None, "coherent_ram_v1"))
            and set(target) <= {"triple", "data_layout", "pointer_bits", "little_endian", "abi",
                                "strict_fp_profile", "tls_profile", "atomic_profile"})
    # Pin the full original opt-in note, including its scope and limits.
    note_sha = ("d09d4822b0b177341bf96441ec96a1c6193ffc0820b4b760978d040255aa6e5a" if tls else
                "723afe13084ccde08e565875d787c03e17d86c4254d36823fb01e210e47ac1de")
    require(len(notes) == 1 and hashlib.sha256(notes[0].encode()).hexdigest() == note_sha)
    empty = dict(atomic_instructions=0, inline_assembly=0, module_assembly_bytes=0)
    require(json.dumps(source.get("byval_profile_use"), sort_keys=True) == json.dumps(empty, sort_keys=True))
    require(module.get("atomic_sync_scopes", []) == [] and module.get("initial_exec_tls_aliases", []) == []
            and not any(source.get(k) for k in ("initial_exec_tls_aliases", "x86_fs_reads", "x86_fs_stores",
                                                "thread_pointer_reads", "linux_thread_reads"))
            and not any(item.get("thread_local") or item.get("tls_model") is not None
                        for rows in (source["globals"].values(), module["globals"]) for item in rows))
    require(not (set(source["functions"]) & (set(THREAD_POINTERS) | {"llvm.threadlocal.address.p0"})))
    # Keep new operations out of this composition until independently checked.
    ordinary = {"alloca", "assume", "binary", "cast", "i_cmp", "select", "freeze", "extract_value",
                "insert_value", "gep", "load", "store", "call", "phi", "memory_copy", "memory_set",
                "lifetime", "no_alias_scope_decl", "integer_overflow", "integer_min_max", "trap",
                "integer_count_leading_zeros", "integer_abs", "integer_population_count", "ptr_mask"}
    for fn in module["functions"]:
        for block in fn["blocks"]:
            require(block["terminator"]["op"] in ("return", "jump", "branch", "switch", "unreachable")
                    and all(i["operation"]["op"] in ordinary for i in block["instructions"]))


def check_x87_projection(source, module):
    """Bind one leaf to the precise projected field and the returned load."""
    def require(ok):
        if not ok:
            raise InventoryMismatch("changed x87 byval projection")
    profile = "x87_byval_projection_v1"
    witness = source.get("x87_byval_projection")
    require((witness is not None) == (module["target"].get("strict_fp_profile") == profile))
    if witness is None:
        return
    require(source["strict_fp_required"] and len(module["functions"]) == 1
            and not any(module.get(k) for k in ("globals", "aliases", "comdats", "atomic_sync_scopes",
                                               "stack_protection", "x86_branch_protection"))
            and module.get("elf_module_symbols") is None and module.get("aarch64_branch_protection") is None
            and not any(module.get("noalias_metadata", {}).values()))
    fn = module["functions"][0]
    require(source["data_layout"] == module["target"]["data_layout"] == X86_LINUX_DATA_LAYOUT)
    require(source["functions"][fn["name"]].get("source_abi") == fn.get("source_abi") == X86_BASELINE_ABI)
    offset = witness["offset"]
    require(fn["name"] == witness["function"] and type(offset) is int and offset in (0, 16)
            and type(fn["entry"]) is int and fn["entry"] == 0
            and all(fn.get(k) is None for k in ("comdat", "managed_method", "intrinsic", "exception_handling"))
            and not fn.get("call_target_constraints") and not fn.get("control_effects"))
    types = module["types"]
    signature = fn["signature"]
    pointer, = signature["params"]
    result = signature["result"]
    slot, = signature["argument_storage"]
    require(native_shape(types, result) == dict(kind="float", bits=80)
            and native_shape(types, pointer) == dict(kind="pointer", address_space=0)
            and types[slot["ty"]] == dict(kind="struct", fields=[result, result], packed=False))
    instructions = []
    if offset:
        block, = fn["blocks"]
        index = block["instructions"][0]["operation"]["offset"]["ty"]
        require(native_shape(types, index) == dict(kind="int", bits=64))
        instructions.append(dict(result=dict(id=1, ty=pointer),
                                 operation=dict(op="gep", base=dict(kind="value", id=0),
                                                offset=dict(kind="int", ty=index, bits="16"), inbounds=True)))
    address = len(instructions)
    instructions.append(dict(result=dict(id=address + 1, ty=result),
                             operation=dict(op="load", pointer=dict(kind="value", id=address),
                                            alignment=16, volatile=False)))
    term = dict(op="return", value=dict(kind="value", id=address + 1))
    expected = [[dict(id=0, ty=pointer)], [dict(id=0, instructions=instructions, terminator=term)]]
    require(json.dumps([fn["params"], fn["blocks"]], sort_keys=True) == json.dumps(expected, sort_keys=True))


def check_inventory(source, module):
    """Fail closed on a missing or changed source interface/static datum.

    Intrinsic declarations remain bindings to owned operations, not unresolved
    provider obligations. Executable body semantics need separate execution
    and lowering tests; this inventory does not replace those gates.
    """
    def require(condition, message):
        if not condition:
            raise InventoryMismatch(message)
    try:
        check_x87_projection(source, module)
        if any("argument_storage" in fn for fn in source["functions"].values()):
            check_byval_profile(source, module)
    except (KeyError, TypeError, IndexError, ValueError, AttributeError) as exc:
        raise InventoryMismatch("malformed byval target or x87 projection") from exc
    try:
        check_symbol_versions(source, module)
    except (KeyError, TypeError, IndexError, ValueError, AttributeError) as exc:
        raise InventoryMismatch("malformed ELF versioned symbols") from exc
    try:
        check_fs_reads(source, module)
    except (KeyError, TypeError, IndexError, ValueError, AttributeError) as exc:
        raise InventoryMismatch("malformed x86 FS access inventory") from exc
    check_rotate_graphs(source, module)
    try:
        check_trailing_zero_sites(source, module)
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise InventoryMismatch("malformed cttz sites or controls") from exc
    try:
        check_x86_inline_atomics(source, module)
    except (KeyError, TypeError, IndexError, ValueError, AttributeError) as exc:
        raise InventoryMismatch("malformed x86 inline atomic transfer") from exc
    try:
        check_linux_thread_reads(source, module)
        check_thread_pointers(source, module)
        check_frame_stack_pointers(source, module)
        check_frame_address(source, module)
    except (KeyError, TypeError, IndexError, ValueError, AttributeError) as exc:
        raise InventoryMismatch('malformed thread-pointer, x86 frame stack pointer or frameaddress transfer') from exc
    for key in ("x86_branch_protection", "stack_protection"):
        require((key in source) == (key in module)
                and json.dumps(source.get(key), sort_keys=True) == json.dumps(module.get(key), sort_keys=True),
                "original " + key + " changed")
    try:
        fixed_guard = check_fixed_guard(source, module)
    except (KeyError, TypeError, AttributeError, IndexError, ValueError) as exc:
        raise InventoryMismatch("malformed fixed stack guard") from exc
    try:
        record_call = check_record_callback(source, module)
        if "thread_pointer_reads" in source:
            for fn in module["functions"]:
                for block in fn["blocks"]:
                    for row in block["instructions"]:
                        op = row["operation"]
                        if op["op"] == "call" and op["callee"]["kind"] != "symbol":
                            require(row is record_call, "unwitnessed thread-pointer indirect call")
                    term = block["terminator"]
                    if term["op"] == "invoke":
                        require(term["callee"]["kind"] == "symbol", "unexpected thread-pointer indirect invoke")
    except (KeyError, ValueError, AttributeError, IndexError, TypeError) as exc:
        kind = "Linux" if source.get("linux_record_callbacks") else "x86"
        raise InventoryMismatch(f"malformed {kind} record callback") from exc
    protected = [entry["function"] for entry in source.get("stack_protection", [])]
    if protected:
        def no_storage(signature):
            slots = [signature.get("result_attributes", []), *signature.get("param_attributes", [])]
            return (signature.get("return_storage") is None
                    and all(attr in ("signext", "zeroext") for slot in slots for attr in slot))

        functions = {f["name"]: f for f in module["functions"]}
        for name in protected:
            require(name in functions, "missing sspstrong definition")
            function = functions[name]
            require(no_storage(function["signature"]), "added sspstrong ABI storage")
            for block in function["blocks"]:
                for instruction in block["instructions"]:
                    op = instruction["operation"]
                    require(fixed_guard or op["op"] != "alloca", "added addressable stack storage under sspstrong")
                    if op["op"] == "linux_syscall":
                        require(module["target"].get("linux_syscall_profile") == "linux_user_raw_v1"
                                and no_storage(op["source"]["signature"]),
                                "changed sspstrong Linux profile or added ABI storage")
                    if op["op"] == "call":
                        if instruction is record_call:
                            continue
                        callee = functions.get(op["callee"].get("name"))
                        require(op["callee"]["kind"] == "symbol" and callee
                                and no_storage(op["signature"]) and no_storage(callee["signature"]),
                                "changed sspstrong direct call or ABI storage")
    barriers = any(function.get("fp_register_barriers") for function in source["functions"].values())
    if source.get("strict_fp_required") or barriers:
        constrained_mul = any(site["name"] in {"llvm.experimental.constrained.fmul.f32", "llvm.experimental.constrained.fmul.f64"}
                              for function in source["functions"].values() for site in function["intrinsic_sites"])
        if source.get("x87_byval_projection"):
            expected_strict = "x87_byval_projection_v1"
        elif barriers:
            expected_strict = "scalar_dynamic_mul_register_barrier_v1"
        elif constrained_mul:
            expected_strict = "scalar_dynamic_mul_v1"
        elif module["target"].get("linux_syscall_profile") == "linux_user_raw_v1":
            expected_strict = "integer_linux_syscall_v1"
        else:
            expected_strict = "integer_only_v1"
        require(module["target"].get("strict_fp_profile") == expected_strict,
                "original strictfp requires its independently verified realization profile")
    types = module["types"]
    # TypeIds, not a fabricated common name or empty field list, distinguish
    # anonymous identified opaque structures. Compare their complete global
    # membership partition independently of either implementation's TypeIds.
    opaque_groups = {}
    for global_ in module.get("globals", []):
        ty = types[global_["ty"]]
        if ty["kind"] == "opaque_struct":
            group = opaque_groups.setdefault(global_["ty"], {"name": ty.get("name"), "globals": []})
            group["globals"].append(global_["name"])
    native_opaque = sorted(
        ({"name": group["name"], "globals": sorted(group["globals"])} for group in opaque_groups.values()),
        key=lambda group: (group["name"] or "", group["globals"]))
    require(native_opaque == source.get("opaque_global_types", []),
            "opaque global type identity partition changed (including anonymous structures)")
    require(module["target"]["data_layout"] == source["data_layout"], "source data layout changed")
    require(module["target"]["triple"] == source["target_triple"], "original source target triple changed")
    require(module["provenance"]["input_sha256"] == source["source"]["sha256"], "original LLVM input identity changed")
    if any(g["thread_local"] for g in source["globals"].values()):
        require(module["target"].get("tls_profile") == "linux_elf_static_nonpreemptive_v1",
                "missing static TLS execution profile")
    tls_aliases = source.get("initial_exec_tls_aliases", [])
    require(module.get("initial_exec_tls_aliases", []) == tls_aliases, "TLS alias inventory changed")
    if tls_aliases:
        require(module["target"].get("strict_fp_profile") == "integer_only_v1"
                and not source["functions"] and [a["name"] for a in module["aliases"]] == tls_aliases
                and all(g["thread_local"] and g["tls_model"] == "initial_exec" and not g["constant"]
                        and g["linkage"] == "external" and g["visibility"] == "default"
                        and g["type"]["kind"] == "int" and g["type"]["bits"] in (8, 16, 32, 64)
                        and g["initializer"] and not g["initializer"]["relocations"]
                        and not any(g["initializer"]["bytes"]) for g in source["globals"].values()),
                "expected data-only initial-exec alias storage")
    mappings = {"functions": [], "globals": [], "aliases": [], "external_declarations": [],
                "intrinsic_bindings": [], "intrinsic_sites": [], "initializer_references": [], "function_references": [],
                "indirect_control_flow": [], "declaration_extension_vectors": [], "ordinary_direct_call_extensions": [], "call_target_constraints": [],
                "function_source_abi_witnesses": [], "fast_float_source_edges": [], "opaque_external_declarations": []}
    # Only visit each source declaration and rotate once to index them.
    intrinsic_names = {symbol for symbol, item in source["functions"].items() if item["intrinsic_id"]}
    ordinary_names = source["functions"].keys() - intrinsic_names
    rotations = {}
    for row in source.get("x86_pointer_rotates", []):
        rotations.setdefault(row["site"]["function"], []).append(row)
    for category in ("functions", "globals", "aliases"):
        native = {item["name"]: item for item in module.get(category, [])}
        require(len(native) == len(module.get(category, [])), f"duplicate native {category}")
        require(set(native) == set(source[category]), f"{category} source/native inventory mismatch: missing={sorted(set(source[category])-set(native))}, extra={sorted(set(native)-set(source[category]))}")
        for name, original in source[category].items():
            translated = native[name]
            require(translated["linkage"] == original["linkage"] and translated.get("visibility", "default") == original["visibility"], f"{category} linkage/visibility changed: {name}")
            if category == "functions":
                signature = translated["signature"]
                shape = {"kind": "function", "params": [native_shape(types, item) for item in signature["params"]],
                         "result": native_shape(types, signature["result"]), "variadic": signature["variadic"]}
                require(shape == original["type"], f"function signature changed: {name}")
                require((translated["entry"] is not None) == original["defined"], f"function definition/declaration changed: {name}")
                require(signature["abi"] == {0: "c", 8: "fastcc"}.get(original["calling_convention"]), f"calling convention changed: {name}")
                require(translated.get("source_abi") == original["source_abi"], f"function source ABI witness changed: {name}")
                mappings["function_source_abi_witnesses"].append({"function": name, "source_abi": original["source_abi"]})
                check_argument_storage(original, signature, types)
                if "argument_storage" in original:
                    mappings.setdefault("argument_storage", []).append({
                        "function": name, "arguments": original["argument_storage"]})
                require(native_extension_vectors(signature) == original["extension_attributes"],
                        f"function integer extension attributes changed: {name}")
                mappings["declaration_extension_vectors"].append({"function": name, "extensions": original["extension_attributes"]})
                mask = "sigmask_blocks" in source.get("fixed_stack_guard", {}) and original["defined"]
                if not mask and any(site["constraints"] == list(FUTEX_CONSTRAINTS) for site in original.get("linux_syscalls", [])):
                    require(source["target_triple"] == "x86_64-unknown-linux-gnu"
                            and source["data_layout"] == X86_LINUX_DATA_LAYOUT
                            and module["target"].get("abi") is None
                            and module["target"].get("linux_syscall_profile") == "linux_user_raw_v1",
                            "changed x86 futex profile or source data layout")
                check_linux_syscall_sites(original, translated, types,
                                          sigmask=source["target_triple"].partition("-")[0] if mask else None)
                check_fp_register_barrier_sites(original, translated, types)
                check_vector_sites(original, translated, types, strict=source["strict_fp_required"])
                if source.get("strict_fp_required"):
                    copies, literals = strict_integer_copies(original, module["target"]["strict_fp_profile"])
                    if copies:
                        mappings.setdefault("strict_integer_copies", {})[name] = copies
                    if literals:
                        mappings.setdefault("strict_vector_literal_stores", {})[name] = literals
                calls, consumed_calls, candidates = check_direct_call_extensions(original, translated, types)
                for block_id, index, result, operation in candidates:
                    callee = operation["callee"]
                    if "argument_storage" in operation["signature"]:
                        require((block_id, index) in consumed_calls and operation["op"] == "call"
                                and callee.get("kind") == "symbol" and callee.get("name") in ordinary_names
                                and operation["signature"]["argument_storage"]
                                == native[callee["name"]]["signature"].get("argument_storage"),
                                "unwitnessed or inconsistent byval call")
                    if callee.get("kind") == "symbol" and callee.get("name") in ordinary_names:
                        require((block_id, index) in consumed_calls, f"unaccounted ordinary direct call: {name}")
                mappings["ordinary_direct_call_extensions"].extend(calls)
                for proof in calls:
                    site = proof["source_site"]
                    if (site["calling_convention"] == 8
                            and any(ty.get("kind") == "float" for ty in site["type"]["params"] + [site["type"]["result"]])):
                        mappings["fast_float_source_edges"].append({"caller": name, "callee": site["callee"],
                            "caller_source_abi": original["source_abi"],
                            "callee_source_abi": source["functions"][site["callee"]]["source_abi"],
                            "source_site": site, "native_block": proof["native_block"],
                            "native_instruction": proof["native_instruction"]})

                require(normalized_control_effects(translated.get("control_effects", {})) == original["control_effects"],
                        f"function control effects changed: {name}")
                check_control_call_sites(original, translated, types, intrinsic_names)
                check_nonlocal_allocas(original, translated, types)

                call_proofs = check_call_target_constraints(original, translated, types)
                mappings["call_target_constraints"].append({"function": name, "ssa_call_sites": call_proofs})
                if name in SCALAR_GRAPH_IDS:
                    require(original["intrinsic_id"] == SCALAR_GRAPH_IDS[name] and not translated["blocks"]
                            and signature["abi"] == "c" and signature.get("return_storage") is None
                            and signature.get("result_attributes", []) == []
                            and signature.get("param_attributes", []) in ([], [[], []]),
                            "changed LLVM integer comparison or trailing-zero declaration")
                if original["intrinsic_id"]:
                    require(translated.get("intrinsic") == name, f"missing intrinsic semantic binding: {name}")
                    mappings["intrinsic_bindings"].append({"name": name, "llvm_id": original["intrinsic_id"], "mapping": "retained typed intrinsic binding; not an ordinary external provider"})
                else:
                    require(translated.get("intrinsic") is None, f"ordinary function relabeled intrinsic: {name}")
                    if not original["defined"]:
                        mappings["external_declarations"].append(name)
                require(translated.get("alignment", 0) == original["alignment"], f"function alignment changed: {name}")
                def code_leaves(item, path=()):
                    if isinstance(item, dict):
                        if item.get("kind") == "block_address":
                            return [{"path": list(path), "value": native_operand(item, types)}]
                        return [leaf for key, value in item.items()
                                for leaf in code_leaves(value, (*path, key))]
                    if isinstance(item, list):
                        return [leaf for index, value in enumerate(item)
                                for leaf in code_leaves(value, (*path, index))]
                    return []
                native_code_sites = []
                for block in translated["blocks"]:
                    for result_id, operation in [
                            *((instruction["result"]["id"] if instruction.get("result") else None,
                               instruction["operation"]) for instruction in block["instructions"]),
                            ((block["terminator"].get("result") or {}).get("id"), block["terminator"])]:
                        addresses = code_leaves(operation)
                        if addresses:
                            native_code_sites.append({"block": block["id"], "result_id": result_id,
                                "op": operation["op"], "addresses": sorted(addresses, key=lambda item: repr(item["path"]))})
                def pointer_integer_leaves(item, path=()):
                    if isinstance(item, dict):
                        if item.get("kind") == "pointer_to_integer":
                            return [{"path": list(path), "value": native_operand(item, types)}]
                        return [leaf for key, value in item.items() for leaf in pointer_integer_leaves(value, (*path, key))]
                    if isinstance(item, list):
                        return [leaf for index, value in enumerate(item) for leaf in pointer_integer_leaves(value, (*path, index))]
                    return []
                native_pointer_sites = []
                for block in translated["blocks"]:
                    for result_id, operation in [
                            *((instruction["result"]["id"] if instruction.get("result") else None,
                               instruction["operation"]) for instruction in block["instructions"]),
                            ((block["terminator"].get("result") or {}).get("id"), block["terminator"])]:
                        conversions = pointer_integer_leaves(operation)
                        if conversions:
                            native_pointer_sites.append({"block": block["id"], "result_id": result_id,
                                "op": operation["op"], "conversions": sorted(conversions, key=lambda item: repr(item["path"]))})
                require(native_pointer_sites == original.get("constant_pointer_integer_sites", []),
                        f"constant ptrtoint tree/type/source SSA/edge/operand position changed: {name}")
                require(native_code_sites == original.get("block_address_sites", []),
                        f"code-block address operand identity/position changed: {name}")
                native_indirect = [{"block": block["id"],
                    "address": native_operand(block["terminator"]["address"], types),
                    "destinations": block["terminator"]["destinations"]}
                    for block in translated["blocks"] if block["terminator"]["op"] == "indirect_branch"]
                require(native_indirect == original.get("indirect_branches", []),
                        f"indirect branch address/destination list changed: {name}")
                if native_indirect:
                    require([block["id"] for block in translated["blocks"]] == original["block_ids"],
                            f"indirect function original block inventory changed: {name}")
                    expected_phis = []
                    for phi in original["phis"]:
                        unique = {}
                        for edge in phi["incoming"]:
                            require(edge["block"] not in unique or unique[edge["block"]] == edge["value"],
                                    f"conflicting original repeated PHI edge: {name}")
                            unique[edge["block"]] = edge["value"]
                        expected_phis.append({"block": phi["block"], "result_id": phi["result_id"],
                            "result_type": phi["result_type"],
                            "incoming": [{"block": block, "value": value} for block, value in unique.items()]})
                    native_phis = [{"block": block["id"], "result_id": instruction["result"]["id"],
                        "result_type": native_shape(types, instruction["result"]["ty"]),
                        "incoming": [{"block": edge["block"], "value": native_operand(edge["value"], types)}
                                     for edge in instruction["operation"]["incoming"]]}
                        for block in translated["blocks"] for instruction in block["instructions"]
                        if instruction["operation"]["op"] == "phi"]
                    require(native_phis == expected_phis, f"indirect function PHI edge/value inventory changed: {name}")
                    mappings["indirect_control_flow"].append({"function": name,
                        "indirect_branches": native_indirect, "original_phis": original["phis"],
                        "native_phis": native_phis, "native_execution_qualified_here": False})
                consumed, previous, graph_claims, consumed_graph = set(), {}, {}, set()
                for site in original["intrinsic_sites"]:
                    found = intrinsic_mapping(site, translated, types, graph_claims)
                    match = next(((index, instruction) for index, instruction in found
                                  if (site["block"], index) not in consumed and index > previous.get(site["block"], -1)), None)
                    require(match is not None, f"intrinsic site count/order changed: {name}/{site['name']}")
                    consumed.add((site["block"], match[0])); previous[site["block"]] = match[0]
                    if (site["name"] in SCALAR_GRAPH_IDS or site["name"].startswith("llvm.usub.sat.i")
                            or re.fullmatch(r"llvm\.bswap\.i(?:16|32|48|64|128)", site["name"])
                            or re.fullmatch(r"llvm\.(floor|ceil|trunc)\.f(32|64|128)", site["name"])
                            or funnel_width(site["name"]) is not None):
                        claimed = graph_claims.get(match[1]["result"]["id"], set())
                        graph_kind = ("trailing-zero" if site["name"] in TRAILING_WIDTHS else
                                      "three-way comparison" if site["name"] in THREE_WAY_IDS else
                                      "saturation" if site["name"].startswith("llvm.usub.sat.i") else
                                      "byte-swap" if site["name"].startswith("llvm.bswap.i") else
                                      "funnel" if funnel_width(site["name"]) is not None else "rounding")
                        require(claimed and not (claimed & consumed_graph)
                                and (not site["name"].startswith("llvm.usub.sat.i") or len(claimed) == 5),
                                f"shared/missing {graph_kind} graph nodes: {name}")
                        consumed_graph.update(claimed)
                    mappings["intrinsic_sites"].append({"function": name, "source": site,
                        "native_block": site["block"], "native_instruction": match[0],
                        "native_operation": match[1]["operation"], "ordinary_external_provider_required": False,
                        "metadata_graph_identity_qualified_here": False})
                graphs = [site for site in original["intrinsic_sites"] if site["name"] in SCALAR_GRAPH_IDS]
                if graphs:
                    scalar_graph_users(graphs, translated, types, graph_claims)
                # These operations are one-to-one translations of source calls.
                # An extra well-typed unused operation must not evade accounting
                # merely because every required source site was also retained.
                for block in translated["blocks"]:
                    for index, instruction in enumerate(block["instructions"]):
                        if instruction["operation"]["op"] in {
                                "thread_local_address", "thread_pointer", "integer_min_max", "ptr_mask", "integer_count_leading_zeros", "integer_abs",
                                "integer_population_count", "vector_reduce_add", "constrained_float_binary"}:
                            require((block["id"], index) in consumed,
                                    f"unaccounted scalar intrinsic operation: {name}")
                if name in rotations or any(
                       site["name"] in SCALAR_GRAPH_IDS or site["name"].startswith("llvm.usub.sat.i")
                       or re.fullmatch(r"llvm\.bswap\.i(?:16|32|48|64|128)", site["name"])
                       or re.fullmatch(r"llvm\.(floor|ceil|trunc)\.f(32|64|128)", site["name"])
                       or funnel_width(site["name"]) is not None
                       for site in original["intrinsic_sites"]):
                    expected_counts = Counter(original["primitive_graph_counts"])
                    for rotate in rotations.get(name, ()):
                        expected_counts.update({"freeze":1, "binary:shl":1, "binary:l_shr":1, "binary:or":1})
                        if rotate["profile"] == "x86_64_linux_rol17_ptr_v1":
                            expected_counts.update({"cast:ptr_to_int":1, "cast:int_to_ptr":1})
                    expected_counts.update(original["gep_offset_graph_counts"])
                    definitions = {i["result"]["id"]: i for b in translated["blocks"]
                                   for i in b["instructions"] if i.get("result")}
                    for site in original["intrinsic_sites"]:
                        if re.fullmatch(r"llvm\.bswap\.i(?:16|32|48|64|128)", site["name"]):
                            count = int(site["name"].rsplit("i", 1)[1]) // 8
                            expected_counts.update({"freeze": 1, "binary:l_shr": count,
                                "binary:and": count, "binary:shl": count, "binary:or": count - 1})
                        elif site["name"] in TRAILING_WIDTHS:
                            expected_counts.update({"freeze": 1, "binary:sub": 1, "binary:xor": 1, "binary:and": 1})
                        elif site["name"] in THREE_WAY_IDS:
                            expected_counts.update({"freeze": 2, "i_cmp": 2, "select": 2})
                        elif site["name"].startswith("llvm.usub.sat.i"):
                            expected_counts.update({"freeze": 2, "binary:sub": 1, "i_cmp": 1, "select": 1})
                        elif re.fullmatch(r"llvm\.(floor|ceil|trunc)\.f(32|64|128)", site["name"]):
                            # All claimed nodes have already matched the exact
                            # independently specified typed DAG. Count only that
                            # proven graph; unused additional graphs stay extra.
                            for value_id in graph_claims[site["result_id"]]:
                                operation = definitions[value_id]["operation"]
                                if operation["op"] == "binary":
                                    expected_counts["binary:" + operation["kind"]] += 1
                                elif operation["op"] == "cast":
                                    expected_counts["cast:" + operation["kind"]] += 1
                                elif operation["op"] in ("freeze", "i_cmp", "select"):
                                    expected_counts[operation["op"]] += 1
                        elif funnel_width(site["name"]) is not None:
                            for value_id in graph_claims[site["result_id"]]:
                                operation = definitions[value_id]["operation"]
                                key = "binary:" + operation["kind"] if operation["op"] == "binary" else operation["op"]
                                expected_counts[key] += 1
                        elif site["name"] in ("llvm.load.relative.i32", "llvm.load.relative.i64"):
                            expected_counts.update({"gep": 2, "cast:s_ext": 2 if site["name"].endswith("i32") else 1})
                    actual_counts = Counter()
                    for block in translated["blocks"]:
                        for instruction in block["instructions"]:
                            operation = instruction["operation"]
                            if operation["op"] == "binary":
                                actual_counts["binary:" + operation["kind"]] += 1
                            elif operation["op"] == "cast":
                                actual_counts["cast:" + operation["kind"]] += 1
                            elif operation["op"] in ("freeze", "i_cmp", "select", "gep"):
                                actual_counts[operation["op"]] += 1
                    require(actual_counts == expected_counts,
                            f"integer intrinsic graph primitive inventory changed: {name}")
                original_refs = set(original["symbol_references"]) - intrinsic_names
                native_refs, pending = set(), [translated["blocks"], translated.get("exception_handling")]
                while pending:
                    item = pending.pop()
                    if isinstance(item, list):
                        pending.extend(item)
                    elif isinstance(item, dict):
                        if item.get("kind") in ("symbol", "symbol_offset"):
                            native_refs.add(item["name"])
                        if item.get("kind") == "block_address":
                            native_refs.add(item["function"])
                        if item.get("op") == "thread_local_address":
                            native_refs.add(item["global"])
                        pending.extend(item.values())
                require(not native_refs.intersection(SCALAR_GRAPH_IDS), "integer graph intrinsic escaped as a symbol")
                require(native_refs - intrinsic_names == original_refs, f"function source symbol dependencies changed: {name}")
                mappings["function_references"].append({"function": name, "symbols": sorted(original_refs)})
            else:
                require(native_shape(types, translated["ty"]) == original["type"], f"{category} type changed: {name}")
                if category == "globals":
                    if original["type"]["kind"] == "opaque_struct":
                        require(original["address_space"] == 0 and translated["linkage"] == "external"
                                and translated.get("comdat") is None and translated["initializer"] is None
                                and not translated["thread_local"] and translated.get("tls_model") is None,
                                f"opaque declaration requires direct unsized AS0 external storage: {name}")
                        mappings["opaque_external_declarations"].append({"name": name,
                            "source_type": original["type"], "native_type_id": translated["ty"],
                            "source_identity_partition": source["opaque_global_types"],
                            "address_space": original["address_space"], "alignment": original["alignment"],
                            "storage_layout": None, "sized_provider_required": True})
                    require(translated.get("declaration_section") == original.get("declaration_section"),
                            f"global declaration section changed: {name}")
                    require(translated["alignment"] == original["alignment"], f"global alignment changed: {name}")
                    require(translated["constant"] == original["constant"] and translated["thread_local"] == original["thread_local"] and translated.get("tls_model") == original["tls_model"], f"global storage contract changed: {name}")
                    initializer = translated["initializer"]
                    if initializer is not None:
                        initializer = {"bytes": initializer["bytes"], "relocations": sorted([
                            {**{key: item.get(key) for key in ("offset", "width", "symbol", "addend", "relative_to")},
                             **({"block": item["block"]} if item.get("block") is not None else {})}
                            for item in initializer["relocations"]], key=lambda item: item["offset"])}
                    require(initializer == original["initializer"], f"global initializer bytes/relocations changed: {name}")
                    if initializer:
                        mappings["initializer_references"].append({"global": name, "relocations": initializer["relocations"], "explicit_refinements": original["initializer_refinements"]})
                else:
                    owner = original["aliasee"]
                    if owner in source["aliases"]:
                        require(original["linkage"] in ("weak", "external"), "unsupported alias chain linkage")
                        seen = {name}
                        while owner in source["aliases"]:
                            link = source["aliases"][owner]
                            require(owner not in seen and link["linkage"] == "external"
                                    and link["type"] == original["type"], "invalid intermediate function alias")
                            seen.add(owner)
                            owner = link["aliasee"]
                        fn = source["functions"].get(owner)
                        require(fn and fn["defined"] and fn["linkage"] == "external" and fn["type"] == original["type"],
                                "missing strong alias chain owner")
                        edge = f"{name}: source function alias via {original['aliasee']} shares the entry of {owner}"
                        require(edge in module["provenance"]["refinements"], "missing original alias edge")
                    require(type(original["offset"]) is int and original["offset"] == 0 and "offset" not in translated
                            and translated["aliasee"] == owner, f"alias target changed: {name}")
            mappings[category].append(name)
    return {"schema": "ocore-independent-source-inventory-v1", "source": source["source"],
            "llvm_library": source["llvm_library"], "mappings": mappings,
            "counts": {kind: len(source[kind]) for kind in ("functions", "globals", "aliases")},
            "provider_resolution_complete": False, "executable_semantics_qualified": False,
            "ordinary_direct_call_extension_accounting": True,
            "other_abi_storage_metadata_semantics_qualified": False}


def audit_native_module(llvm_path, module, library, expected_sha256):
    return check_inventory(Reader(library, expected_sha256).read(llvm_path), module)


def failure_srcloc_inventory(reader, context, original_module, original_bytes):
    """Independently survey a caller-owned, original LLVM-verified module.

    This does not parse, normalize, translate or admit anything. The caller must
    retain the actual original input bytes and verified context/module lifetime.
    Existing Reader.read and its bounded Linux/FP witnesses are not used here.
    """
    pointer, size = c.c_void_p, c.c_size_t
    copy_metadata = reader.dll.LLVMGlobalCopyAllMetadata
    copy_metadata.restype, copy_metadata.argtypes = pointer, [pointer, c.POINTER(size)]
    print_type = reader.dll.LLVMPrintTypeToString
    print_type.restype, print_type.argtypes = pointer, [pointer]
    can_fmf = reader.dll.LLVMCanValueUseFastMathFlags
    can_fmf.restype, can_fmf.argtypes = c.c_int, [pointer]

    def octets(getter, value):
        number = size()
        address = getter(value, c.byref(number))
        if number.value and not address:
            raise InventoryMismatch("independent diagnostic byte getter returned null")
        return list(c.string_at(address, number.value)) if number.value else []

    def printed(getter, value):
        address = getter(value)
        if not address:
            raise InventoryMismatch("independent diagnostic printer returned null")
        try:
            return list(c.string_at(address))
        finally:
            reader.DisposeMessage(address)

    globals_ = list(reader.sequence(reader.GetFirstGlobal, reader.GetNextGlobal, original_module))
    functions = list(reader.sequence(reader.GetFirstFunction, reader.GetNextFunction, original_module))
    visited = [(value, {"kind":"global", "global_index":index,
                       "name":octets(reader.GetValueName2,value)}, None)
               for index,value in enumerate(globals_)]
    blocks_count = instructions_count = 0
    for index,function in enumerate(functions):
        name = octets(reader.GetValueName2,function)
        function_text = bytes(printed(reader.PrintValueToString,function))
        function_source = {"bytes":len(function_text),"sha256":hashlib.sha256(function_text).hexdigest()}
        visited.append((function,{"kind":"function","function_index":index,"name":name},None))
        blocks = list(reader.sequence(reader.GetFirstBasicBlock,reader.GetNextBasicBlock,function))
        blocks_count += len(blocks)
        for block_index,block in enumerate(blocks):
            instructions = list(reader.sequence(reader.GetFirstInstruction,reader.GetNextInstruction,block))
            instructions_count += len(instructions)
            visited.extend((instruction,{"kind":"instruction","function_index":index,"name":name,
                                         "block":block_index,"source_instruction":ordinal,
                                         "function_source_llvm":function_source},
                            reader.GetInstructionOpcode(instruction))
                           for ordinal,instruction in enumerate(instructions))
    expected = {"scan_complete":True,"typed_custody_complete":True,"status":"complete",
                "globals":len(globals_),"functions":len(functions),"blocks":blocks_count,
                "instructions":instructions_count,"attachments":0,"other_attachments":0,
                "roots":[],"nodes":[],"errors":[]}
    original_tuple_ids = {}
    srcloc_name_id = reader.GetMDKindIDInContext(context,b"srcloc",6)

    def tuple_record(metadata):
        if not metadata:
            return None,"null_metadata"
        if reader.GetMetadataKind(metadata) != 4:
            return None,"not_original_mdtuple"
        if metadata in original_tuple_ids:
            return original_tuple_ids[metadata],None
        # The original class gate precedes every operand getter. Do not infer
        # class/storage from the compatibility wrapper or require its identity.
        wrapper = reader.MetadataAsValue(context,metadata)
        if not wrapper or not reader.IsAMDNode(wrapper):
            return None,"no_tuple_operand_adapter"
        n = reader.GetMDNodeNumOperands(wrapper)
        if n == 0:
            return None,"empty_tuple"
        members = (pointer*n)()
        reader.GetMDNodeOperands(wrapper,members)
        values = []
        for member in members:
            if not member or not reader.IsAConstantInt(member):
                return None,"not_constant_integer"
            bits = reader.GetIntTypeWidth(reader.TypeOf(member))
            if bits < 1 or bits > 64:
                return None,"integer_width_outside_1_64"
            values.append({"width":bits,"bits":str(reader.ConstIntGetZExtValue(member))})
        constant_members = (pointer*n)()
        for i,member in enumerate(members):
            constant_members[i] = reader.ValueAsMetadata(member)
        unique = reader.MDNodeInContext2(context,constant_members,n)
        if not unique:
            return None,"no_storage_identity_witness"
        number = len(expected["nodes"])
        original_tuple_ids[metadata] = number
        expected["nodes"].append({"id":number,"storage":"uniqued" if unique==metadata else "distinct",
                                  "operands":values})
        return number,None

    for value,site,opcode in visited:
        n = size()
        entries = copy_metadata(value,c.byref(n))
        try:
            if n.value and not entries:
                raise InventoryMismatch("independent diagnostic metadata array returned null")
            expected["attachments"] += n.value
            for position in range(n.value):
                if reader.ValueMetadataEntriesGetKind(entries,position) != srcloc_name_id:
                    expected["other_attachments"] += 1
                    continue
                metadata = reader.ValueMetadataEntriesGetMetadata(entries,position)
                root = {"site":site,"name":"srcloc","owner":None,"opcode":opcode,
                        "owner_source_llvm":printed(reader.PrintValueToString,value),
                        "original_metadata_kind":reader.GetMetadataKind(metadata) if metadata else None,
                        "node":None,"status":"rejected","error":None}
                expected["roots"].append(root)
                if site["kind"] != "instruction" or opcode != 45:
                    root["error"] = "owner_not_ordinary_inline_asm_call"
                    continue
                callee = reader.GetCalledValue(value)
                if not callee or not reader.IsAInlineAsm(callee):
                    root["error"] = "owner_not_ordinary_inline_asm_call"
                    continue
                argument_count = reader.GetNumArgOperands(value)
                arguments = [reader.GetOperand(value,i) for i in range(argument_count)]
                root["owner"] = {
                    "opcode":opcode,"source_llvm":printed(reader.PrintValueToString,value),
                    "assembly":octets(reader.GetInlineAsmAsmString,callee),
                    "constraints":octets(reader.GetInlineAsmConstraintString,callee),
                    "signature_llvm":printed(print_type,reader.GetCalledFunctionType(value)),
                    "result_type_llvm":printed(print_type,reader.TypeOf(value)),
                    "argument_types_llvm":[printed(print_type,reader.TypeOf(arg)) for arg in arguments],
                    "arguments_llvm":[printed(reader.PrintValueToString,arg) for arg in arguments],
                    "side_effects":bool(reader.GetInlineAsmHasSideEffects(callee)),
                    "align_stack":bool(reader.GetInlineAsmNeedsAlignedStack(callee)),
                    "dialect":reader.GetInlineAsmDialect(callee),
                    "can_unwind":bool(reader.GetInlineAsmCanUnwind(callee)),
                    "calling_convention":reader.GetInstructionCallConv(value),
                    "tail_kind":reader.GetTailCallKind(value),
                    "operand_bundles":reader.GetNumOperandBundles(value),
                    "fast_math":reader.GetFastMathFlags(value) if can_fmf(value) else None}
                root["node"],root["error"] = tuple_record(metadata)
                if root["error"] is None:
                    root["status"] = "typed_diagnostic_only"
        finally:
            if entries:
                reader.DisposeValueMetadataEntries(entries)
    if any(root["error"] is not None for root in expected["roots"]):
        expected["typed_custody_complete"] = False
        expected["status"] = "complete_with_rejections"
    version = [c.c_uint() for _ in range(3)]
    reader.GetVersion(*(c.byref(v) for v in version))
    return {"schema":"ocore.llvm.srcloc-failure-inventory/v1",
            "input_sha256":hashlib.sha256(original_bytes).hexdigest(),"input_bytes":len(original_bytes),
            "parser":{"version":[v.value for v in version],"sha256":reader.library["sha256"]},
            "target_triple":(reader.GetTarget(original_module) or b"").decode(),
            "data_layout":(reader.GetDataLayoutStr(original_module) or b"").decode(),"scan":expected}


def check_failure_srcloc_diagnostics(original, diagnostics, primary_import_error):
    """Compare a complete independent original-site survey, never admit code.

    The primary error comes from the actual refused import, not the diagnostic
    packet's own claim. Callers retain/verify their original source lifetimes.
    """
    def encode(value):
        try:
            return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)
        except (TypeError,ValueError) as error:
            raise InventoryMismatch("failure diagnostics are not strict JSON data") from error
    if not isinstance(original,dict) or original.get("schema") != "ocore.llvm.srcloc-failure-inventory/v1":
        raise InventoryMismatch("independent failure srcloc inventory schema mismatch")
    expected = {"schema":"ocore.llvm.srcloc-failure-diagnostics/v1",
                **{key:original[key] for key in ("input_sha256","input_bytes","parser","target_triple","data_layout","scan")},
                "status":"rejected_valid_source","import_complete":False,
                "parse_status":"accepted","verification_status":"accepted",
                "diagnostic_parse_status":"accepted","diagnostic_verification_status":"accepted",
                "primary_import_error":primary_import_error,
                "authority":{"native_module":False,"source_authentication":False,
                             "operation_realization":False,"provider":False,"pure_leaf":False}}
    if not original["scan"]["scan_complete"] or original["scan"]["status"] not in {"complete","complete_with_rejections"}:
        raise InventoryMismatch("independent failure srcloc survey is incomplete")
    if encode(diagnostics) != encode(expected):
        raise InventoryMismatch("failure srcloc source/header/site/node/owner/primary error mismatch")
    return {"schema":"ocore.llvm.srcloc-failure-comparison/v1","complete_original_site_comparison":True,
            "native_module":False,"source_authentication":False,"operation_realization":False,
            "provider":False,"pure_leaf":False}
