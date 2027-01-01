"""Inventory LLVM ABI sites in a trusted original musl capture.

Every run reconstructs the original report and proposed configure partition.
This offline measurement never imports, executes or admits a module.
"""
import argparse
from collections import Counter
import ctypes as C
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check_configure_probes import check as check_roles, musl, require, worker
import ilp32_layout as typed
from ilp32_layout import llvm


LAYOUTS = dict(typed.LAYOUTS,
    x86_64="e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
    aarch64="e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
    riscv64="e-m:e-p:64:64-i64:64-i128:128-n32:64-S128")
CALLS = {45: "call", 5: "invoke", 67: "callbr"}
# Preserve original slot attributes. Memory effects and optimization promises
# are outside this ABI comparison and remain bound by the complete IR hash.
ABI = {"align", "alignstack", "signext", "zeroext", "sret", "byval", "byref", "inalloca",
       "preallocated", "inreg", "nest", "swiftself", "swifterror", "swiftasync", "elementtype"}
OTHER = {"noundef", "nonnull", "noalias", "returned", "immarg", "readnone", "readonly", "writeonly",
         "writable", "range", "dereferenceable", "dereferenceable_or_null", "captures", "initializes",
         "dead_on_unwind", "dead_on_return"}
ORDINARY = {"definition", "declaration", "direct", "indirect"}


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def differing_fields(declared, call):
    """Compare only the fixed prefix. Keep all unnamed operands in the call."""
    changes = [key for key in ("convention", "variadic", "fixed_count") if declared[key] != call[key]]
    n = min(declared["fixed_count"], call["fixed_count"])
    for index in range(n + 1):
        left, right = (s["arguments"][index - 1] if index else s["result"] for s in (declared, call))
        for key in sorted(left.keys() | right.keys()):
            if left.get(key) != right.get(key):
                prefix = f"argument[{index - 1}]" if index else "result"
                changes.append(f"{prefix}.{key}")
    return changes


class Sites:
    """Read the verified LLVM module directly, before any importer refinements."""

    def __init__(self, api, layout):
        self.a, self.dl = api, layout
        self.names = {api.GetEnumAttributeKindForName(k.encode(), len(k)): k for k in ABI | OTHER}
        require(0 not in self.names, "unknown LLVM attribute in ABI vocabulary")
        self.types = {}

    def ty(self, value):
        # Keep field order, packing and names. Never ask DataLayout for a
        # fixed size of a scalable vector, unsized type or unknown aggregate.
        if value in self.types:
            return self.types[value]
        a = self.a
        kind = a.GetTypeKind(value)
        if kind == 8:
            result = "i" + str(a.GetIntTypeWidth(value))
        elif kind == 12:
            result = {"pointer_address_space": a.GetPointerAddressSpace(value)}
        elif kind in (11, 13):
            n = (a.GetArrayLength2 if kind == 11 else a.GetVectorSize)(value)
            result = {"array" if kind == 11 else "vector": n, "element": self.ty(a.GetElementType(value))}
        elif kind == 10:
            require(not a.IsOpaqueStruct(value), "unsupported opaque aggregate")
            fields = (llvm.P * a.CountStructElementTypes(value))()
            a.GetStructElementTypes(value, fields)
            name = a.GetStructName(value)
            result = {"struct": [self.ty(t) for t in fields], "packed": bool(a.IsPackedStruct(value)),
                      "name": name.decode() if name else None}
        else:
            result = {0: "void", 1: "half", 2: "float", 3: "double", 4: "x86_fp80", 5: "fp128",
                      6: "ppc_fp128", 14: "metadata", 16: "token"}.get(kind)
            require(result, f"unsupported type kind {kind}")
        self.types[value] = result
        return result

    def slot(self, owner, index, ty, call):
        a = self.a
        count = (a.GetCallSiteAttributeCount if call else a.GetAttributeCountAtIndex)(owner, index)
        attrs = (llvm.P * count)()
        (a.GetCallSiteAttributes if call else a.GetAttributesAtIndex)(owner, index, attrs)
        result = {"type": self.ty(ty), "align": None}
        for attr in attrs:
            require(not a.IsStringAttribute(attr), f"unsupported string attribute at slot {index}")
            ident = a.GetEnumAttributeKind(attr)
            name = self.names.get(ident)
            require(name, f"unclassified attribute {ident} at slot {index}")
            if name not in ABI:
                continue
            if a.IsTypeAttribute(attr):
                t = a.GetTypeAttributeValue(attr)
                require(t and a.TypeIsSized(t), f"unsized {name} at slot {index}")
                result[name] = {"type": self.ty(t), "allocation_bytes": a.ABISizeOfType(self.dl, t),
                                "abi_alignment": a.ABIAlignmentOfType(self.dl, t)}
            else:
                require(a.IsEnumAttribute(attr), f"unexpected {name} payload")
                result[name] = a.GetEnumAttributeValue(attr)
        return result

    def signature(self, owner, call):
        a = self.a
        ft = (a.GetCalledFunctionType if call else a.GlobalGetValueType)(owner)
        cc = (a.GetInstructionCallConv if call else a.GetFunctionCallConv)(owner)
        fixed = (llvm.P * a.CountParamTypes(ft))()
        a.GetParamTypes(ft, fixed)
        args = list(fixed)
        variadic = bool(a.IsFunctionVarArg(ft))
        if call:
            args = [a.TypeOf(a.GetOperand(owner, i)) for i in range(a.GetNumArgOperands(owner))]
            require(args[:len(fixed)] == list(fixed) and (variadic or len(args) == len(fixed)),
                    "actual operands disagree with call type")
        return {"convention": cc, "variadic": variadic, "fixed_count": len(fixed),
                "result": self.slot(owner, 0, a.GetReturnType(ft), call),
                "arguments": [self.slot(owner, i, t, call) for i, t in enumerate(args, 1)]}

    def site(self, value, kind, **identity):
        row = dict(identity, kind=kind)
        try:
            signature = self.signature(value, "opcode" in row)
            row["signature"] = signature
            if signature["convention"] not in (0, 8):
                row["unsupported"] = "unclassified calling convention"
            elif kind not in {"definition", "declaration", "direct"}:
                row["unsupported"] = kind
            elif row.get("opcode", "call") != "call":
                row["unsupported"] = row["opcode"]
        except (ValueError, KeyError, IndexError) as exc:
            row["error"] = str(exc)
        return row

    def read(self, module):
        a = self.a
        functions = list(a.sequence(a.GetFirstFunction, a.GetNextFunction, module))
        records = {}
        for i, fn in enumerate(functions):
            kind = "definition" if a.GetFirstBasicBlock(fn) else "declaration"
            if a.GetIntrinsicID(fn):
                kind = "intrinsic_declaration"
            records[fn] = self.site(fn, kind, function=i, name=a.name(fn), linkage=a.GetLinkage(fn))
        calls = []
        for i, fn in enumerate(functions):
            for bi, block in enumerate(a.sequence(a.GetFirstBasicBlock, a.GetNextBasicBlock, fn)):
                for ii, inst in enumerate(a.sequence(a.GetFirstInstruction, a.GetNextInstruction, block)):
                    opcode = CALLS.get(a.GetInstructionOpcode(inst))
                    if not opcode:
                        continue
                    callee = a.GetCalledValue(inst)
                    target = records.get(callee)
                    if target:
                        kind = "intrinsic_call" if target["kind"] == "intrinsic_declaration" else "direct"
                    else:
                        kind = "inline_assembly" if a.IsAInlineAsm(callee) else "indirect"
                    site = self.site(inst, kind, function=i, block=bi, instruction=ii, opcode=opcode,
                                     target=target["function"] if target else None)
                    if target and "signature" in target and "signature" in site:
                        diff = differing_fields(target["signature"], site["signature"])
                        if diff:
                            site["different_from_target"] = diff
                    calls.append(site)
        return dict(functions=list(records.values()), calls=calls)


class Reader(typed.Reader):
    def record(self, context, module, isa, source):
        a = self.api
        triple, layout = a.GetTarget(module).decode(), a.GetDataLayoutStr(module).decode()
        require(triple == musl.PROFILES[isa]["triple"] and layout == LAYOUTS[isa], "wrong LLVM profile")
        if isa in typed.TRIPLES:
            record = super().record(context, module, isa, source)
        else:
            record = {"layout": {"triple": triple, "data_layout": layout}}
        dl = a.CreateTargetData(layout.encode())
        try:
            return dict(record, **Sites(a, dl).read(module))
        finally:
            a.DisposeTargetData(dl)


def read_originals(source, build, capture, roles, journal):
    """Resolve only exact production IDs from the reconstructed partition."""
    inv = build / "unit-inventory.json"
    require(musl.info(inv) == roles["original_inventory"], "inventory changed after role check")
    inventory = worker.read_json(inv)
    selected = set(roles["partition"]["lowering_unit_ids"])
    failures = dict(roles["assembly_failures"])
    require(len(selected) == roles["summary"]["production_c"] == len(roles["partition"]["lowering_unit_ids"])
            and len(failures) == roles["summary"]["blocked_assembly"], "ambiguous production partition")
    for entry, row, observed in zip(inventory["original_source_units"], inventory["units"],
                                    inventory["observed_frontend_invocations"], strict=True):
        path = capture / "events" / (observed["event"] + ".json")
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        require(digest == journal[path], "event changed during report reconstruction")
        event = json.loads(data)
        src = entry["source"]
        require(entry["id"] == row["id"] == observed["entry"] and row["invocation_ids"] == [event["id"]]
                and event["id"] == observed["event"] and event["build_step"]["name"] == "build-original-libc"
                and event["sources"] == [src] and src == musl.info(source / row["source"]),
                "production identity changed after role check")
        record = {"entry": entry["id"], "kind": entry["source_kind"], "source": row["source"],
                  "source_sha256": src["sha256"], "event": event["id"],
                  "event_sha256": digest}
        if entry["source_kind"] == "assembly":
            require(not event["units"] and event["capture_errors"] == failures.pop(entry["id"]),
                    "changed assembly failure")
            record["unsupported"] = event["capture_errors"]
        else:
            [unit] = event["units"]
            require(entry["source_kind"] == "c" and unit["source"] == src and unit["id"] in selected
                    and unit["id"] == event["id"] + ":0"
                    and unit["ir"]["path"] == str(capture / "units" / event["id"] / "unit-0.ll"),
                    "missing or substituted production C unit")
            selected.remove(unit["id"])
            record.update(unit=unit["id"], ir=unit["ir"])
        yield record
    require(not selected and not failures, "incomplete production journal")


def scan(reader, isa, records, stream):
    counts = Counter()
    for row in records:
        counts[row["kind"]] += 1
        if row["kind"] == "c":
            try:
                ir = row["ir"]
                require(ir["format"] == "llvm-text" and ir["target_triple"] == musl.PROFILES[isa]["triple"]
                        and ir["data_layout"] == LAYOUTS[isa], "unexpected capture profile")
                module = reader.inspect(isa, row["source"], ir)
                row.update(module)
                counts["verified_modules"] += 1
                for site in module["functions"] + module["calls"]:
                    counts[site["kind"]] += 1
                    if "error" in site:
                        counts["errors"] += 1
                    elif site["kind"] in ORDINARY:
                        sig = site["signature"]
                        counts[f"convention_{sig['convention']}"] += 1
                        if sig["variadic"]:
                            counts["variadic_" + site["kind"]] += 1
                        if "different_from_target" in site:
                            counts["different_direct_calls"] += 1
                            changes = site["different_from_target"]
                            if "variadic" in changes:
                                counts["different_variadic_calls"] += 1
                            if any(k.endswith(".sret") for k in changes):
                                counts["different_sret_calls"] += 1
                            if all(k.endswith(".align") for k in changes):
                                counts["different_alignment_only_calls"] += 1
                        for slot in [sig["result"], *sig["arguments"]]:
                            counts.update((ABI - {"align"}) & slot.keys())
            except (ValueError, OSError, llvm.BitcodeFailure, llvm.ImportFailure) as exc:
                row["error"] = str(exc)
                counts["errors"] += 1
        stream.write(canonical(row))
    return counts


def check_counts(counts, summary):
    require(counts["c"] == counts["verified_modules"] == summary["production_c"] > 0
            and counts["assembly"] == summary["blocked_assembly"] > 0 and not counts["errors"]
            and all(counts[k] > 0 for k in ORDINARY), "incomplete ABI inventory")


def partition_receipt(folder):
    # The only output-dependent field is the new inventory's absolute path.
    raw = (folder / "roles.json").read_bytes()
    roles = json.loads(raw)
    require(raw == (json.dumps(roles, sort_keys=True, indent=2) + "\n").encode(),
            "noncanonical or duplicate role serialization")
    inventory = musl.info(folder / "proposed-inventory.json")
    for pin in [roles["proposed_inventory"],
                *(row["evidence"]["inventory"] for row in roles["partition"]["non_lowering_units"])]:
        require(pin == inventory, "role evidence refers to a different inventory")
        pin["path"] = "proposed-inventory.json"
    return canonical(roles)


def compare(current, prior):
    # Rebuild from the original inputs. Never trust a submitted total or digest.
    require(partition_receipt(current) == partition_receipt(prior), "reconstructed partition differs")
    for filename in ("sites.jsonl", "report.json", "proposed-inventory.json"):
        require(musl.info(current / filename)["sha256"] == musl.info(prior / filename)["sha256"],
                f"reconstructed {filename} differs")


def run(args, result):
    capture, output = args.capture, args.output
    reader = Reader(args.llvm_library, args.llvm_sha256)
    journal = {p: musl.info(p)["sha256"] for p in (capture / "events").glob("*.json")}
    roles = check_roles(args.isa, args.source, args.build, capture, output)
    musl.write(output / "roles.json", roles)
    result.update(original_report=roles["original_report"], original_inventory=roles["original_inventory"],
                  proposed_inventory_sha256=roles["proposed_inventory"]["sha256"],
                  configure_ids=[row["unit_id"] for row in roles["partition"]["non_lowering_units"]],
                  lowering_unit_ids=roles["partition"]["lowering_unit_ids"],
                  failed_required_units=roles["failed_required_units"], llvm_sha256=reader.api.digest)
    rows = read_originals(args.source, args.build, capture, roles, journal)
    with (output / "sites.jsonl").open("xb") as stream:
        counts = scan(reader, args.isa, rows, stream)
    result.update(counts=counts, sites_sha256=musl.info(output / "sites.jsonl")["sha256"])
    check_counts(counts, roles["summary"])
    require(musl.info(capture / "report.json") == roles["original_report"], "original report changed")
    result["status"] = "ABI_RECORDED"
    musl.write(output / "report.json", result)
    if args.compare:
        compare(output, args.compare)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isa", choices=musl.PROFILES, required=True)
    for name in ("source", "build", "capture", "output", "llvm-library", "compare"):
        parser.add_argument("--" + name, type=lambda arg: Path(arg).resolve(), required=name != "compare")
    parser.add_argument("--llvm-sha256", default=llvm.PINNED_SHA256)
    args = parser.parse_args()
    if any(args.output.is_relative_to(p) for p in (args.source, args.build, args.capture, args.compare) if p):
        parser.error("select a new output directory outside the inputs")
    args.output.mkdir(parents=True, exist_ok=False)
    musl.write(args.output / "command.json", {"argv": sys.argv})
    result = {"schema": "ostadix.musl-function-abi/v1", "isa": args.isa, "diagnostic_only": True,
              "capture_complete": False, "assembly_lowered": False, "import_accepted": False,
              "abi_qualified": False, "native_execution_qualified": False}
    try:
        run(args, result)
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError,
            worker.CaptureError, llvm.ImportFailure, llvm.BitcodeFailure) as exc:
        result.update(status="FAILED", error=str(exc))
        musl.write(args.output / "report.json", result)
    print(json.dumps({k: result[k] for k in ("isa", "status", "counts", "error") if k in result}))
    return int(result["status"] != "ABI_RECORDED")


if __name__ == "__main__":
    sys.exit(main())
