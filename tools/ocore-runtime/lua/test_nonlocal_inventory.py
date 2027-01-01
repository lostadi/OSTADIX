"""Check the Lua nonlocal-control diagnostic from a complete retained RED run.

This test never executes the recorded programs. It independently reconstructs
the ordinary candidate relationships in this Lua profile, then mutates the
diagnostic to test rejection. It makes no provider or control-flow proof.
"""
import argparse
from collections import defaultdict, deque
from hashlib import sha256
import json
import math
import re
from pathlib import Path


# The current Lua test profile has no dependency modules or weak/linkonce
# definitions. Reject unmodeled inputs, including future backend additions.
LANES = {"x86_64-sysv": ("x86_64", "x86_64"),
         "aarch64-aapcs64": ("aarch64", "aarch64"),
         "riscv64-lp64d": ("rv64gc", "riscv64")}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        seen = set()
        for key, _ in pairs:
            require(key not in seen, "duplicate JSON key " + key)
            seen.add(key)
    return result


def decode(content):
    def reject(token):
        raise ValueError("nonfinite JSON number " + token)

    return json.loads(content, object_pairs_hook=unique, parse_constant=reject)


def packed(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def same(got, expected, label):
    # JSON booleans must not compare equal to integers.
    require(packed(got) == packed(expected), label)


def fields(record, **expected):
    for key, value in expected.items():
        same(record[key], value, key)


def pin(path, content):
    return dict(path=str(path), bytes=len(content), sha256=sha256(content).hexdigest())


def data(record):
    path = Path(record["path"])
    require(path.resolve(strict=True) == path and path.is_file(), "noncanonical file")
    content = path.read_bytes()
    fields(record, **pin(path, content))
    return content


def read(record):
    return decode(data(record))


def mutate(rejections, label, record, key, value, check, reason):
    old, record[key] = record[key], value
    try:
        check()
    except ValueError as exc:
        require(str(exc) == reason, f"{label} failed for unexpected reason {exc}")
        rejections.append(label)
    else:
        raise ValueError("mutation escaped: " + label)
    finally:
        record[key] = old


def raw_effects(record):
    flags = record.get("control_effects", {"returns_twice": False})
    require(isinstance(flags, dict) and set(flags) <= {"returns_twice", "noreturn"}
            and all(type(flag) is bool for flag in flags.values()) and "returns_twice" in flags,
            "invalid control effect")
    return flags


def effect(record):
    return raw_effects(record)["returns_twice"]


def signature(types, sig):
    def expand(index):
        require(type(index) is int and 0 <= index < len(types), "invalid ABI type")
        ty = types[index].copy()
        if "fields" in ty:
            ty["fields"] = list(map(expand, ty["fields"]))
        if "element" in ty:
            ty["element"] = expand(ty["element"])
        return ty

    fields(sig, return_storage=None)
    # Variadic argument attributes can extend past the fixed declaration.
    attributes = sig["param_attributes"][:len(sig["params"])]
    return dict(kind="function", params=list(map(expand, sig["params"])),
                result=expand(sig["result"]), abi=sig["abi"], variadic=sig["variadic"],
                param_attributes=[sorted(a) for a in attributes]
                + [[] for _ in range(len(sig["params"]) - len(attributes))],
                result_attributes=sorted(sig["result_attributes"]), return_storage=None)


def verified_inputs(original, row, checked, arch, capture):
    contract = row["source_action_contract"]
    fields(contract["capture"], report=capture)
    fields(contract, original_unit=original, final_byte_identity_stable=True,
           final_link_qualified=False, runtime_qualified=False)
    fields(row, input=original["ir"], verified=True, required_for_lowering=True)
    fields(checked, body_independently_checked=True, original_inputs=[contract["original_llvm"]],
           claimed_module=contract["imported_mir"])
    fields(original["ir"], **contract["original_llvm"])
    data(original["ir"])
    source = read(checked["source_inventory"])
    fields(source, source=contract["original_llvm"], target_triple=original["ir"]["target_triple"],
           data_layout=original["ir"]["data_layout"])
    require(source["target_triple"].split("-")[0] == arch, "source ISA")
    content = data(checked["module"])
    require(content == data(checked["claimed_module"]), "independent MIR differs")
    module = decode(content)
    fields(row["module"], path=checked["claimed_module"]["path"],
           sha256=checked["module"]["sha256"], target=module["target"])
    fields(module["target"], triple=source["target_triple"], data_layout=source["data_layout"],
           little_endian=True, pointer_bits=64, abi="lp64d" if arch == "riscv64" else None)
    fields(module["provenance"], input_sha256=source["source"]["sha256"])
    fields(contract["verification"], path=row["verification_receipt"],
           sha256=row["verification_sha256"])
    receipt = data(checked["verification"])
    require(receipt == data(checked["claimed_verification"]) == data(contract["verification"]),
            "independent verification differs")
    fields(decode(receipt), verified=True,
           module_sha256=checked["module"]["sha256"], target=module["target"])
    return module, source["functions"]


def inspect_unit(unit, row, module, originals):
    req = row["nonlocal_control_requirements"]
    funcs = module["functions"]
    index = {fn["name"]: i for i, fn in enumerate(funcs)}
    require(len(index) == len(funcs) == len(req["functions"])
            and set(index) == set(originals), "function membership")
    fields(module, aliases=[], comdats=[])
    definitions = {}
    calls = []
    affected = False
    effective = defaultdict(list)
    for i, (fn, reported) in enumerate(zip(funcs, req["functions"])):
        name = fn["name"]
        defined = fn["entry"] is not None
        abi = signature(module["types"], fn["signature"])
        decl = raw_effects(fn)
        affected |= effect(fn)
        fields(originals[name], control_effects=decl, defined=defined)
        fields(reported, symbol=name, function_index=i, linkage=fn["linkage"],
               definition_present=defined, raw_declaration_effects=decl,
               canonical_signature=abi)
        require(fn["linkage"] in ("external", "internal"), "unsupported linkage")
        if defined:
            definitions[name] = (unit, i, effect(fn), abi, fn["linkage"])
        visited = []
        sites = iter(reported["call_sites"])
        for block in fn["blocks"]:
            require(block["terminator"]["op"] != "invoke", "unexpected invoke in Lua")
            for j, inst in enumerate(block["instructions"]):
                op = inst["operation"]
                if op["op"] != "call":
                    continue
                site = dict(caller_function_index=i, block=block["id"], instruction=j, kind="call")
                operand = op["callee"]
                require(operand["kind"] in ("symbol", "value"), "unmodeled callee")
                symbol = operand["name"] if operand["kind"] == "symbol" else None
                target = funcs[index[symbol]] if symbol is not None else None
                raw = effect(op)
                affected |= raw
                declared = effect(target) if target else None
                local = raw or declared is True
                if local and target:
                    effective[symbol].append(site)
                callee = (dict(kind="direct_function", symbol=symbol,
                               function_index=index[symbol], definition_present=target["entry"] is not None)
                          if target else dict(kind="non_direct_unresolved"))
                record = next(sites, None)
                require(record is not None, "missing per-function site")
                fields(record, site=site, original_callee_operand=operand, callee=callee,
                       original_arguments=op["args"],
                       canonical_signature=signature(module["types"], op["signature"]),
                       raw_site_effects=raw_effects(op),
                       raw_direct_declaration_effects=raw_effects(target) if target else None,
                       same_module_effective_returns_twice=local)
                # LLVM's inventory keeps intrinsic uses separate from ordinary calls.
                if not (target and originals[symbol]["intrinsic_id"]):
                    visited.append((block["id"], symbol, raw_effects(op)))
                else:
                    require(not local, "effectful intrinsic")
                calls.append((dict(unit=unit, site=site, symbol=symbol, raw_site_returns_twice=raw,
                                   raw_declaration_returns_twice=declared,
                                   same_module_effective_returns_twice=local),
                              signature(module["types"], target["signature"]) if target else None))
        require(not list(sites), "extra per-function site")
        same(visited, [(s["block"], s["callee"].get("name"), raw_effects(s))
                       for s in originals[name]["control_call_sites"]], "original control sites")
    providers = [dict(function_index=i, symbol=fn["name"], original_definition_present=fn["entry"] is not None,
                      raw_declaration_effects=raw_effects(fn),
                      canonical_signature=signature(module["types"], fn["signature"]),
                      effective_local_sites=effective[fn["name"]], status="unmet")
                 for i, fn in enumerate(funcs) if effect(fn) or fn["name"] in effective]
    summary = dict(module_file_sha256=row["module"]["sha256"], has_nonlocal_effects=affected,
                   call_site_count=len(calls),
                   unresolved_call_site_count=sum(c["symbol"] is None for c, _ in calls))
    fields(req, schema="ocore-native-control-requirements-v1", unit_id=row["id"],
           input_sha256=row["input"]["sha256"], source_target=module["target"],
           function_count=len(funcs), returns_twice_provider_requirements=providers,
           provider_qualified=False, library_exposure_admitted=False,
           rust_ovalue_boundary_qualified=False, frame_or_assembly_proof_included=False, **summary)
    require(bool(req["unmet"]) == affected and all(r["status"] == "unmet" for r in req["unmet"]),
            "control obligations")
    return dict(unit=unit, **summary), definitions, calls


def membership(lane, captured, lowering):
    ids = captured["lowering_unit_ids"]
    require(len(ids) == len(set(ids)) == 34, "missing or duplicate Lua modules")
    for rows in (captured["units"], lowering["units"], lane["units"]):
        same([row["id"] for row in rows], ids, "ordered unit membership")
    rules = captured["required_units"]
    require(all(r["complete"] is True and r["captured_unit_ids"] for r in rules)
            and {i for r in rules for i in r["captured_unit_ids"]} == set(ids),
            "required unit membership")


def exposure(definitions, declarations, exports, calls):
    """Replay the Lua profile's direct-call paths in source order.

    A witness identifies a path to a raw effect. It never propagates the
    returns_twice attribute onto a caller. Include unused declarations in
    the compatibility check, independently of the call graph.
    """
    conflicts = []
    for unit, index, symbol, raw, abi in declarations:
        target = exports.get(symbol)
        if target:
            same(abi, target[3], "external declaration ABI")
            if raw != target[2]:
                conflicts.append(dict(unit=unit, function_index=index, symbol=symbol,
                                      declaration_returns_twice=raw, candidate_unit=target[0],
                                      candidate_function_index=target[1], candidate_returns_twice=target[2]))

    names = {(unit, row[1]): symbol for (unit, symbol), row in definitions.items()}

    def witness(node, distance, reason, site=None, target=(None, None)):
        return dict(unit=node[0], function_index=node[1], symbol=names[node],
                    distance=distance, reason=reason, site=site,
                    next_unit=target[0], next_function_index=target[1])

    found = {}
    for unit, index, raw, _, _ in definitions.values():
        if raw:
            found[unit, index] = witness((unit, index), 0, "definition")
    unbound, edges = [], []
    for call in calls:
        unit, site, symbol = call["unit"], call["site"], call["symbol"]
        caller = unit, site["caller_function_index"]
        if call["same_module_effective_returns_twice"] and caller not in found:
            found[caller] = witness(caller, 0, "site", site)
        if call["candidate_unit"] is None:
            unbound.append(dict(unit=unit, site=site, symbol=symbol,
                                reason="indirect" if symbol is None else "unresolved"))
        else:
            edges.append((caller, site, (call["candidate_unit"], call["candidate_function_index"])))

    # Scan forward edges against the previous layer only. Adding the next
    # layer in one batch preserves shortest paths through cycles and ties.
    frontier = set(found)
    depth = 0
    while frontier:
        depth += 1
        pending = {}
        for caller, site, target in edges:
            if caller not in found and caller not in pending and target in frontier:
                pending[caller] = witness(caller, depth, "caller", site, target)
        found.update(pending)
        frontier = set(pending)

    # Keep real alternate choices for the mutation controls. Both alternatives
    # follow a selected call site and a complete suffix of the verified path.
    alternatives = {}
    for caller, site, target in edges:
        if caller not in found or target not in found or caller == target:
            continue
        best = found[caller]
        if best["distance"] and best["site"] != site and found[target]["distance"] <= best["distance"]:
            length = 1 + found[target]["distance"]
            require(length >= best["distance"], "shorter exposure path missed")
            label = "later shortest path" if length == best["distance"] else "longer path"
            alternatives.setdefault(label, witness(caller, length, "caller", site, target))

    expected = dict(schema="ocore-native-nonlocal-exposure-v1",
                    candidate_edge_count=len(edges), unbound_sites=unbound, conflicts=conflicts,
                    witnesses=[found[node] for node in names if node in found],
                    admitted=False, complete=False)
    return expected, alternatives


def callback_digest(value):
    # The receipt hashes a compact JSON tuple in declaration order.
    return sha256(json.dumps(value, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def callback_abi(lane, arity):
    """The three fixed C signatures in this pinned Lua callback chain."""
    require(arity in (2, 3, 5), "unexpected callback arity")
    registers, result, width, extension = {
        "x86_64-sysv": (["rdi", "rsi", "rdx", "rcx", "r8"], "rax", 8, "None"),
        "riscv64-lp64d": (["a0", "a1", "a2", "a3", "a4"], "a0", 64, "Zero"),
        "aarch64-aapcs64": (["x0", "x1", "x2", "x3", "x4"], "x0", 32, "Any"),
    }[lane]
    params = [dict(kind="pointer", address_space=0)] * min(3, arity)
    params.extend([dict(kind="int", bits=64)] * (arity - len(params)))
    returns = arity != 2
    ty = dict(kind="int", bits=8) if returns else dict(kind="void")
    attrs = ["zeroext"] if returns and lane != "aarch64-aapcs64" else []
    sig = dict(kind="function", params=params, result=ty, abi="c", variadic=False,
               param_attributes=[[] for _ in params], result_attributes=attrs, return_storage=None)

    def part(index, value, register, bits=64, ext="None"):
        return {"param": index, "leaf": 0, "ty": value, "offset": 0, "location": {"Register": register},
                "extension": ext, "location_bits": bits, "class": "General", "value_bits": value.get("bits", 64),
                "bit_offset": 0, "nan_box": False}

    plan = dict(args=[part(i, p, registers[i]) for i, p in enumerate(params)],
                results=[part(None, ty, result, width, extension)] if returns else [],
                storage=None, stack_bytes=0, stack_alignment=16, variadic=None)
    return sig, callback_digest([sig, plan])


def callback_arguments(params, args):
    """Map the actual SSA operands to formal positions independently of their numeric IDs."""
    require(len(params) == 3 and all(type(p["id"]) is int and p["id"] >= 0 for p in params),
            "invalid protected-call formals")
    positions = {packed(dict(kind="value", id=p["id"])): i for i, p in enumerate(params)}
    require(len(positions) == len(params), "duplicate protected-call formal")
    require(isinstance(args, list), "invalid callback argument list")
    origins = []
    for arg in args:
        position = positions.get(packed(arg))
        require(position is not None, "callback argument is not an unchanged formal")
        origins.append(dict(forwarded_parameter=position))
    # Both operands are pointers. Signatures alone cannot distinguish them.
    same(origins, [dict(forwarded_parameter=0), dict(forwarded_parameter=2)],
         "expected Lua callback state then userdata")
    return origins


def transfer_digest(lane, sig):
    """Independent fixed scalar C transport in these Lua captures, including the seventh SysV argument."""
    gp, fp = {
        "x86_64-sysv": ("rdi rsi rdx rcx r8 r9", "xmm"),
        "aarch64-aapcs64": ("x0 x1 x2 x3 x4 x5 x6 x7", "d"),
        "riscv64-lp64d": ("a0 a1 a2 a3 a4 a5 a6 a7", "fa"),
    }[lane]
    gp = gp.split()
    registers, floats, stack = 0, 0, 0
    fields(sig, abi="c", variadic=False, return_storage=None)

    def part(i, ty, attrs):
        nonlocal registers, floats, stack
        require(ty in (dict(kind="pointer", address_space=0), dict(kind="float", bits=64),
                       *(dict(kind="int", bits=n) for n in (8, 32, 64)))
                and attrs in ([], ["signext"], ["zeroext"]), "unsupported Lua transfer type or attributes")
        bits = ty.get("bits", 64)
        floating = ty["kind"] == "float"
        if floating:
            require(floats < 8 or i is None, "unsupported Lua FP spill")
            location = {"Register": fp + str(0 if i is None else floats)}
            floats += 1
        elif i is None:
            location = {"Register": "rax" if lane == "x86_64-sysv" else gp[0]}
        elif registers < len(gp):
            location = {"Register": gp[registers]}
            registers += 1
        else:
            location = {"Stack": {"offset": stack}}
            stack += 8
        width = 64 if lane == "riscv64-lp64d" else max(bits, 32)
        if lane == "x86_64-sysv" and i is None:
            width = bits
        ext = "None" if width == bits else {"signext": "Sign", "zeroext": "Zero"}.get(next(iter(attrs), ""), "Any")
        return {"param": i, "leaf": 0, "ty": ty, "offset": 0, "location": location, "extension": ext,
                "location_bits": width, "class": "Float" if floating else "General", "value_bits": bits,
                "bit_offset": 0, "nan_box": False}

    args = [part(i, ty, sig["param_attributes"][i]) for i, ty in enumerate(sig["params"])]
    results = [] if sig["result"] == {"kind": "void"} else [part(None, sig["result"], sig["result_attributes"])]
    return callback_digest([sig, dict(args=args, results=results, storage=None, stack_bytes=(stack + 15) // 16 * 16,
                                      stack_alignment=16, variadic=None)])


class TransferCheck:
    """Project verified MIR in module order, then resolve direct calls without consulting the transfer rows."""

    def __init__(self, lane):
        self.lane = lane
        self.exports, self.definitions, self.calls = {}, {}, []

    @staticmethod
    def subtarget(fn):
        """Original ordered source spelling only. This does not validate CPU capabilities."""
        witness = fn.get("source_abi")
        if not isinstance(witness, dict):
            return None
        cpu, features = witness.get("target_cpu"), witness.get("target_features")
        token = r"[A-Za-z0-9_.-]+"
        if (isinstance(cpu, str) and re.fullmatch(token, cpu) and isinstance(features, str)
                and re.fullmatch(rf"[-+]{token}(?:,[-+]{token})*", features)):
            return cpu, features
        return None

    @staticmethod
    def eligible(fn):
        return (not effect(fn) and not any(fn.get(k) for k in ("intrinsic", "exception_handling", "managed_method",
                                                              "call_target_constraints", "comdat"))
                and fn["signature"]["abi"] == "c" and not fn["signature"]["variadic"]
                and (fn["linkage"] in ("internal", "private")
                     or fn["linkage"] == "external" and fn["visibility"] == "hidden"))

    def collect(self, unit, digest, module):
        functions, types = module["functions"], module["types"]
        keys = {f["name"]: (unit, i) for i, f in enumerate(functions)}
        subtargets = [self.subtarget(f) for f in functions]
        for i, f in enumerate(functions):
            if f["entry"] is None:
                continue
            caller = (unit, i)
            if f["linkage"] == "external":
                require(f["name"] not in self.exports, "ambiguous transfer provider")
                self.exports[f["name"]] = caller
            identity = dict(unit=unit, module_file_sha256=digest, function_index=i, symbol=f["name"])
            self.definitions[caller] = (identity, signature(types, f["signature"]), self.eligible(f), subtargets[i])
            params = {packed(dict(kind="value", id=p["id"])): k for k, p in enumerate(f["params"])
                      if types[p["ty"]] == dict(kind="pointer", address_space=0)}
            for block in f["blocks"]:
                for j, ins in enumerate(block["instructions"]):
                    op = ins["operation"]
                    if op["op"] != "call":
                        continue
                    site = dict(caller_function_index=i, block=block["id"], instruction=j, kind="call")
                    name = op["callee"].get("name")
                    declaration = functions[keys[name][1]] if name is not None else None
                    source = {a: params[packed(arg)] for a, arg in enumerate(op["args"]) if packed(arg) in params}
                    contract = signature(types, op["signature"])
                    key, reason = None, None
                    if declaration is None:
                        reason = "indirect"
                    elif not self.eligible(f) or not self.eligible(declaration) or effect(op):
                        reason = "unsupported_caller_or_declaration"
                    elif not subtargets[i] or subtargets[i] != subtargets[keys[name][1]]:
                        reason = "missing_or_mismatched_subtarget"
                    elif packed(signature(types, declaration["signature"])) != packed(contract):
                        reason = "incompatible_call"
                    elif declaration["entry"] is not None:
                        key = keys[name]
                    elif declaration["linkage"] != "external":
                        reason = "unresolved_local"
                    self.calls.append((caller, site, name, source, contract, key, reason))

    def candidates(self):
        transfers, exclusions = [], defaultdict(list)
        for caller, site, name, source, sig, local, reason in self.calls:
            receiver = self.definitions.get(local or self.exports.get(name))
            if not reason and (not receiver or not receiver[2] or packed(receiver[1]) != packed(sig)):
                reason = "missing_or_incompatible_body"
            if not reason and self.definitions[caller][3] != receiver[3]:
                reason = "missing_or_mismatched_subtarget"
            for to, origin in source.items():
                node = (*caller, origin)
                if reason:
                    exclusions[node].append(dict(site=site, argument=to, symbol=name, reason=reason))
                    continue
                same(sig["params"][to], dict(kind="pointer", address_space=0), "transfer type")
                row = dict(caller=self.definitions[caller][0], site=site, receiver=receiver[0],
                           from_parameter=origin, to_parameter=to, contract_sha256=transfer_digest(self.lane, sig))
                transfers.append(row)
        return transfers, exclusions

    def check(self, rows, targets, arguments, rejected):
        def node(identity, p):
            return identity["unit"], identity["function_index"], p

        candidates, exclusions = self.candidates()
        require(len({packed(row) for row in candidates}) == len(candidates), "ambiguous transfer rows")
        edges = defaultdict(list)
        for i, row in enumerate(candidates):
            edges[node(row["caller"], row["from_parameter"])].append((i, node(row["receiver"], row["to_parameter"])))
        sink = (*self.exports["luaD_throw"], 0)
        state, = [i for i, origin in enumerate(arguments) if origin == dict(forwarded_parameter=0)]
        paths, required, visited = [], set(), set()
        for target in targets:
            root = node(target, state)
            queue, prev = deque([root]), {root: None}
            while queue:
                caller = queue.popleft()
                if caller == sink:
                    continue  # Stop before the null-handler fallback in luaD_throw.
                for i, dest in edges[caller]:
                    if dest not in prev:
                        prev[dest] = (caller, i)
                        queue.append(dest)
            require(sink in prev and root != sink, "no direct pointer witness for " + target["symbol"])
            visited.update(prev)
            dest, hops = sink, []
            while dest != root:
                dest, i = prev[dest]
                required.add(i)
                hops.append(candidates[i])
            paths.append(dict(target=target, hops=hops[::-1]))

        label = "invalid or missing Lua pointer transfer"

        # Require the complete inventory, including edges outside the paths.
        # Compare typed JSON so a Boolean cannot stand for a parameter index.
        expected = packed(candidates)

        def check(given):
            require(isinstance(given, list) and packed(given) == expected, label)

        check(rows)
        receipt = {"rows": rows}
        anchor = min(required)
        valid = rows[anchor]
        unrelated = next((i for i in range(len(rows)) if i not in required), None)
        for name, changed in (
            ("lost witness", rows[:anchor] + rows[anchor+1:]),
            ("repeated edge", rows + [valid]),
            ("reordered edges", rows[::-1]),
            ("wrong formal", dict(valid, from_parameter=False)),
            ("wrong argument", dict(valid, to_parameter=valid["to_parameter"] + 1)),
            ("wrong receiver", dict(valid, receiver=valid["caller"])),
            ("wrong instruction", dict(valid, site=dict(valid["site"], instruction=-1))),
            ("wrong ABI", dict(valid, contract_sha256="0" * 64)),
        ):
            if isinstance(changed, dict):
                changed = rows[:anchor] + [changed] + rows[anchor+1:]
            mutate(rejected, "transfer " + name, receipt, "rows", changed, lambda: check(receipt["rows"]), label)
        if unrelated is not None:
            mutate(rejected, "transfer lost unrelated edge", receipt, "rows",
                   rows[:unrelated] + rows[unrelated+1:], lambda: check(receipt["rows"]), label)
        # If the same formal never appears as an actual, no transfer is derived.
        # Retain these sites even when some other pointer parameter was forwarded.
        visited.discard(sink)
        by_caller = defaultdict(set)
        for u, i, p in visited:
            by_caller[u, i].add(p)
        for caller, site, name, source, *_ in self.calls:
            for p in by_caller.get(caller, set()).difference(source.values()):
                exclusions[(*caller, p)].append(dict(site=site, argument=None, symbol=name,
                                                       reason="no_exact_state_operand"))
        blocked = [dict(caller=self.definitions[(u, i)][0], parameter=p, **row)
                   for u, i, p in sorted(visited) for row in exclusions[(u, i, p)]]
        result = dict(scope="All eligible direct pointer transfers with one shortest path per callback to luaD_throw. "
                            "No inference through transformed operands, indirect calls or handler lifetimes.",
                      reported=len(rows), candidates=len(candidates), witness_edges=len(required),
                      paths=paths, excluded=blocked, admitted=False, control_closure_complete=False)
        return result, candidates


class CallbackCheck:
    """Reconstruct the pinned Lua paths from the imported operands, independently of the resolver."""

    RAW, FORWARD = "luaD_rawrunprotected", "luaD_pcall"

    @classmethod
    def check_references(cls, module):
        # Check every spelling outside a function declaration and a plain
        # direct callee. This also catches nested constants and global fixups.
        require(not module.get("elf_module_symbols") and not module.get("aliases"),
                "unsupported module symbol operation")
        pending = [module["globals"]]
        for fn in module["functions"]:
            pending.extend(value for key, value in fn.items() if key != "name")
        while pending:
            value = pending.pop()
            if isinstance(value, list):
                pending.extend(value)
            elif isinstance(value, dict):
                if value.get("op") == "call" and value["callee"].get("kind") == "symbol":
                    pending.extend(v for k, v in value.items() if k != "callee")
                else:
                    pending.extend(value.values())
            elif isinstance(value, str):
                require(value not in (cls.RAW, cls.FORWARD), "exposed callback receiver")

    def __init__(self, lane, transfers=False):
        self.transfers = TransferCheck(lane) if transfers else None
        self.abi = {n: callback_abi(lane, n) for n in (2, 3, 5)}
        self.modules = []
        self.receivers = {}
        self.calls = {self.RAW: [], self.FORWARD: []}
        self.targets = {}
        self.sites = []

    def collect(self, unit, digest, module):
        self.check_references(module)
        if self.transfers is not None:
            self.transfers.collect(unit, digest, module)
        self.modules.append([unit, digest])
        functions, types = module["functions"], module["types"]
        indices = {fn["name"]: i for i, fn in enumerate(functions)}

        def identity(index):
            return dict(unit=unit, module_file_sha256=digest, function_index=index, symbol=functions[index]["name"])

        def check_signature(record, arity):
            same(signature(types, record["signature"]), self.abi[arity][0], "Lua callback signature")
            require(not effect(record), "unexpected callback control effect")

        for i, fn in enumerate(functions):
            name = fn["name"]
            if name in self.calls:
                fields(fn, linkage="external", visibility="hidden")
                check_signature(fn, 3 if name == self.RAW else 5)
                if fn["entry"] is not None:
                    require(name not in self.receivers, "ambiguous callback receiver")
                    self.receivers[name] = identity(i)
            for block in fn["blocks"]:
                for j, inst in enumerate(block["instructions"]):
                    op = inst["operation"]
                    if op["op"] != "call":
                        continue
                    site = dict(caller_function_index=i, block=block["id"], instruction=j, kind="call")
                    callee = op["callee"].get("name")
                    if callee is None and name == self.RAW:
                        require(not fn.get("call_target_constraints"), "unexpected callback constraints")
                        same(op["callee"], dict(kind="value", id=fn["params"][1]["id"]), "indirect callback operand")
                        check_signature(op, 2)
                        self.sites.append((site, fn["params"], op))
                    if callee not in self.calls:
                        continue
                    require(not fn.get("call_target_constraints"), "unexpected receiver call constraints")
                    arity = 3 if callee == self.RAW else 5
                    check_signature(op, arity)
                    arg = op["args"][1]
                    if name == self.FORWARD and callee == self.RAW:
                        same(arg, dict(kind="value", id=fn["params"][1]["id"]), "forwarded parameter")
                        origin = dict(forwarded_parameter=1)
                    else:
                        fields(arg, kind="symbol")
                        index = indices[arg["name"]]
                        target = functions[index]
                        fields(target, linkage="internal")
                        require(target["entry"] is not None, "missing callback definition")
                        check_signature(target, 2)
                        self.targets[len(self.modules), index] = identity(index)
                        origin = dict(local_function_index=index)
                    self.calls[callee].append(dict(caller=identity(i), site=site,
                                                   receiver_contract_sha256=self.abi[arity][1], parameter=1, origin=origin))

    def check(self, observed, rejected, require_arguments=False):
        require(len(self.modules) == 34 and len(self.sites) == 1 and len(self.targets) == 9
                and [len(self.calls[name]) for name in (self.RAW, self.FORWARD)] == [9, 2],
                "unexpected Lua callback inventory")
        edges = [dict(edge, receiver=self.receivers[name]) for name in (self.RAW, self.FORWARD)
                 for edge in self.calls[name]]
        targets = [self.targets[key] for key in sorted(self.targets)]
        forwarded, = [i for i, e in enumerate(edges) if "forwarded_parameter" in e["origin"]]
        binding = dict(parameter=1, contract_sha256=self.abi[2][1], edges=edges, targets=targets)
        site, params, call = self.sites[0]
        actual = observed["sites"][0]["binding"]
        require(isinstance(actual, dict), "missing callback binding")
        if require_arguments or self.transfers is not None or "argument_origins" in actual:
            require("argument_origins" in actual, "missing callback argument origins")
            binding["argument_origins"] = callback_arguments(params, call["args"])
        site = dict(caller=self.receivers[self.RAW], site=site, binding=binding, failure=None)
        expected = dict(schema="ocore-native-nonlocal-callback-bindings-v1", scope=observed["scope"],
                        supplied_modules_intact=True, ordered_module_identities_sha256=callback_digest(self.modules),
                        sites=[site], admitted=False, provider_qualified=False, control_closure_complete=False)
        require(isinstance(expected["scope"], str) and expected["scope"], "missing callback scope")
        if self.transfers is not None:
            require("pointer_transfers" in observed, "missing pointer transfers")
            transfers, expected["pointer_transfers"] = self.transfers.check(
                observed["pointer_transfers"], targets, binding["argument_origins"], rejected)
        label = "callback diagnostic differs from verified MIR"

        def check():
            same(observed, expected, label)

        check()
        for name, record, key, new in (
            ("missing callback", actual, "targets", targets[:-1]),
            ("missing caller", actual, "edges", edges[1:]),
            ("wrong forwarded parameter", actual["edges"][forwarded]["origin"], "forwarded_parameter", 0),
            ("wrong callback ABI", actual, "contract_sha256", "0" * 64),
            ("wrong receiver ABI", actual["edges"][0], "receiver_contract_sha256", "0" * 64),
            ("crossed module", actual["targets"][0], "module_file_sha256", "0" * 64),
            ("changed module order", observed, "ordered_module_identities_sha256", callback_digest(self.modules[::-1])),
            ("callback admission", observed, "admitted", True),
            ("incomplete modules", observed, "supplied_modules_intact", False),
        ):
            mutate(rejected, name, record, key, new, check, label)
        result = dict(edges=len(edges), targets=len(targets), parameter=1, forwarded=1,
                      contract_sha256=binding["contract_sha256"], admitted=False)
        if self.transfers is not None:
            result["pointer_transfers"] = transfers
        if "argument_origins" in binding:
            origins = binding["argument_origins"]
            result["argument_origins"] = origins
            # Challenge the verified operands and the receipt independently.
            for name, indices in (("swapped", (1, 0)), ("lost", (0,)), ("repeated", (0, 0))):
                mutate(rejected, name + " callback actuals", call, "args",
                       [call["args"][i] for i in indices], lambda: callback_arguments(params, call["args"]),
                       "expected Lua callback state then userdata")
                mutate(rejected, name + " callback origins", actual, "argument_origins",
                       [origins[i] for i in indices], check, label)
        return result


def control_bindings(attributes, exports, declarations):
    """Reconstruct the pinned Lua profile with unique strong exports and no aliases."""
    comparisons = []

    def compare(unit, symbol, defined):
        if symbol not in exports:
            return
        provider = exports[symbol][0]
        required = attributes[unit, symbol]
        offered = attributes[provider, symbol]
        if not any(required.values()) and not any(offered.values()):
            return
        compatible = (required["returns_twice"] == offered["returns_twice"]
                      and (not required.get("noreturn") or offered.get("noreturn", False)))
        comparisons.append(dict(unit=unit, symbol=symbol, definition=defined, required=required,
                                candidate_unit=provider, candidate=offered, compatible=compatible))

    for symbol in sorted(exports):
        compare(exports[symbol][0], symbol, True)
    for unit, _, symbol, _, _ in declarations:
        compare(unit, symbol, False)
    return comparisons


def reconstruct(lane, captured, lowering, bad, callbacks=None, require_bindings=False):
    membership(lane, captured, lowering)
    mutate(bad, "missing independent verification", lane, "units", lane["units"][:-1],
           lambda: membership(lane, captured, lowering), "ordered unit membership")
    modules, calls, definitions, exports = [], [], {}, {}
    declarations = []
    attributes = {}
    for original, row, checked in zip(captured["units"], lowering["units"], lane["units"]):
        unit = packed([captured["name"], row["id"]])
        try:
            module, originals = verified_inputs(original, row, checked, lowering["architecture"],
                                                 lane["capture"])
            info, defined, sites = inspect_unit(unit, row, module, originals)
            if callbacks is not None:
                if callbacks.transfers is not None:
                    for f, record in zip(module["functions"], row["nonlocal_control_requirements"]["functions"]):
                        witness = f.get("source_abi")
                        fields(originals[f["name"]], source_abi=witness)
                        fields(record, source_abi=witness)
                callbacks.collect(unit, info["module_file_sha256"], module)
        except Exception as exc:
            raise ValueError(f"{unit} {type(exc).__name__} {exc}") from exc
        modules.append(info)
        calls.extend(sites)
        for index, fn in enumerate(module["functions"]):
            attributes[unit, fn["name"]] = raw_effects(fn)
            if fn["entry"] is None:
                require(fn["linkage"] == "external", "unresolved local declaration")
                declarations.append((unit, index, fn["name"], effect(fn),
                                     signature(module["types"], fn["signature"])))
        for name, entry in defined.items():
            definitions[unit, name] = entry
            if entry[-1] == "external":
                require(name not in exports, "ambiguous external definition")
                exports[name] = entry
        fields(row, lowered=not info["has_nonlocal_effects"])
        fields(checked, status="RED" if info["has_nonlocal_effects"] else "GREEN")
        if info["has_nonlocal_effects"]:
            require(Path(original["source"]["path"]).name == "ldo.c"
                    and "returns_twice symbol closure" in row["failure"], "unexpected failure")

            # Change the independent LLVM side while leaving the diagnostic,
            # per-module requirements and MIR untouched.
            def inspect():
                inspect_unit(unit, row, module, originals)

            declaration, = [fn for fn in originals.values() if effect(fn)]
            site, = [s for fn in originals.values() for s in fn["control_call_sites"] if effect(s)]
            mutate(bad, "LLVM declaration mismatch", declaration["control_effects"],
                   "returns_twice", False, inspect, "control_effects")
            mutate(bad, "LLVM site mismatch", site["control_effects"],
                   "returns_twice", False, inspect, "original control sites")
            mutate(bad, "unmodeled aliases", module, "aliases", [{}], inspect, "aliases")
    affected, = [m["unit"] for m in modules if m["has_nonlocal_effects"]]
    selected, all_calls = [], []
    for call, abi in calls:
        unit, symbol = call["unit"], call["symbol"]
        candidate = definitions.get((unit, symbol), exports.get(symbol))
        if candidate:
            same(candidate[3], abi, "declared versus defined ABI")
        target, index, flag = candidate[:3] if candidate else (None, None, None)
        bound = dict(call, candidate_unit=target, candidate_function_index=index,
                     candidate_returns_twice=flag)
        all_calls.append(bound)
        if unit == affected or target == affected:
            selected.append(bound)
    paths, alternatives = exposure(definitions, declarations, exports, all_calls)
    if require_bindings or "control_bindings" in lowering["nonlocal_control_inventory"]["exposure"]:
        paths["control_bindings"] = control_bindings(attributes, exports, declarations)
    return dict(schema="ocore-native-nonlocal-control-inventory-v1", modules=modules,
                calls=selected, exposure=paths,
                module_count=len(modules), call_site_count=len(calls),
                unresolved_call_site_count=sum(c["symbol"] is None for c, _ in calls), failures=[],
                source_inventory_complete=True, provider_admission_complete=False,
                admitted=False, provider_qualified=False, control_closure_complete=False), alternatives


def check_lane(lane, require_callbacks=False, require_arguments=False, require_transfers=False, require_bindings=False):
    arch = LANES[lane["id"]][1]
    fields(lane, status="RED", requested_target=arch + "-unknown-none")
    captured, lowering = read(lane["capture"]), read(lane["lowering"])
    fields(captured, schema="ocore-runtime-capture-v1", capture_complete=True,
           unit_inventory_complete=True, unit_roles_complete=True)
    fields(lowering, schema="ocore-runtime-lowering-v1", capture_complete=True,
           capture_report=lane["capture"]["path"], capture_sha256=lane["capture"]["sha256"],
           name=captured["name"], architecture=arch, requested_target=lane["requested_target"],
           captured_unit_count=34, required_lowering_unit_count=34, lowered_unit_count=33,
           source_lowering_preflight_complete=True, provider_admission_complete=False,
           dependency_modules=[], dependencies=[], module_set_artifact=None,
           symbol_closure_complete=False, unit_lowering_complete=False, lowering_complete=False,
           dependency_closure_complete=False, module_set_complete=False, artifact_complete=False,
           link_performed=False, runtime_complete=False, native_execution_qualified=False)
    fields(lowering["symbol_inventory"], closed=False, inventory_complete=False,
           source_inventory_complete=False)
    for k in ("capture_reverification", "source_action_capture_postguard"):
        fields(lowering[k], verified=True, admitted_report=lane["capture"],
               lowering_unit_ids=captured["lowering_unit_ids"])
    rejected = []
    key = "nonlocal_callback_bindings"
    if require_callbacks or require_arguments or require_transfers:
        require(key in lowering, "missing callback evidence")
    transfers = require_transfers or "pointer_transfers" in lowering.get(key, {})
    callbacks = CallbackCheck(lane["id"], transfers) if key in lowering else None
    expected, alternatives = reconstruct(lane, captured, lowering, rejected, callbacks, require_bindings)
    observed = lowering.get("nonlocal_control_inventory")
    require(isinstance(observed, dict), "missing nonlocal control inventory")
    require(isinstance(observed.get("scope"), str) and observed["scope"], "missing inventory scope")
    expected["scope"] = observed["scope"]
    match(observed, expected)
    result = summarize(lane, observed, expected, rejected, alternatives)
    if callbacks is not None:
        result["callbacks"] = callbacks.check(lowering[key], rejected, require_arguments)
    return result


def match(observed, expected):
    same(observed, expected, "diagnostic differs from verified MIR")


def check_exposure(observed, alternatives, save, reject):
    paths = observed["exposure"]
    witnesses = paths["witnesses"]
    seed, = [row for row in witnesses if row["distance"] == 0]
    fields(seed, unit=save["unit"], function_index=save["site"]["caller_function_index"],
           reason="site", site=save["site"])
    deepest = max(witnesses, key=lambda row: row["distance"])
    cross = next(w for w in witnesses if w["distance"] > 1 and w["unit"] != w["next_unit"])
    unbound = paths["unbound_sites"]
    indirect = [s for s in unbound if s["reason"] == "indirect"]
    unresolved = [s for s in unbound if s["reason"] == "unresolved"]
    same(paths["candidate_edge_count"] + len(unbound), observed["call_site_count"],
         "candidate and unbound site membership")
    require(indirect and unresolved and not paths["conflicts"], "unexpected Lua exposure classes")

    if "control_bindings" in paths:
        bindings = paths["control_bindings"]
        stronger = next(row for row in bindings if not row["definition"] and row["candidate"].get("noreturn")
                        and not row["required"].get("noreturn"))
        require(stronger["compatible"] is True, "an unannotated declaration may bind a noreturn definition")
        reject("missing comparisons", paths, "control_bindings", [])
        reject("substituted control provider", stronger, "candidate_unit", stronger["unit"])
        reject("lost provider guarantee", stronger["candidate"], "noreturn", False)
        reject("invented control conflict", stronger, "compatible", False)
    reject("missing exposure", observed, "exposure", None)
    reject("exposure admission", paths, "admitted", True)
    reject("exposure completeness", paths, "complete", True)
    reject("candidate edge count", paths, "candidate_edge_count", observed["call_site_count"])
    reject("missing unbound sites", paths, "unbound_sites", unresolved)
    reject("misclassified unbound site", indirect[0], "reason", "unresolved")
    reject("lost unbound symbol", unresolved[0], "symbol", None)
    reject("unbound site order", paths, "unbound_sites", list(reversed(unbound)))
    reject("invented declaration conflict", paths, "conflicts", [
        dict(unit=cross["unit"], function_index=cross["function_index"], symbol=cross["symbol"],
             declaration_returns_twice=True, candidate_unit=cross["next_unit"],
             candidate_function_index=cross["next_function_index"], candidate_returns_twice=False)])
    reject("missing seed", paths, "witnesses", [w for w in witnesses if w != seed])
    reject("seed mistaken for definition", seed, "reason", "definition")
    reject("boolean distance", seed, "distance", False)
    reject("seed with successor", seed, "next_unit", seed["unit"])
    reject("lost seed site", seed, "site", None)
    reject("omitted distant caller", paths, "witnesses", [w for w in witnesses if w != deepest])
    reject("witness order", paths, "witnesses", list(reversed(witnesses)))
    reject("wrong caller symbol", cross, "symbol", seed["symbol"])
    reject("missing cross-module edge", cross, "next_unit", None)
    reject("cyclic witness", witnesses, witnesses.index(cross),
           dict(cross, next_unit=cross["unit"], next_function_index=cross["function_index"]))
    for label in ("later shortest path", "longer path"):
        row = alternatives[label]
        index = next(i for i, w in enumerate(witnesses) if w["unit"] == row["unit"]
                     and w["function_index"] == row["function_index"])
        reject(label, witnesses, index, row)

    return dict(candidate_edges=paths["candidate_edge_count"], unbound_sites=len(unbound),
                indirect=len(indirect), unresolved=len(unresolved), conflicts=len(paths["conflicts"]),
                witnesses=len(witnesses), modules=len({row["unit"] for row in witnesses}),
                max_distance=deepest["distance"], complete=False, admitted=False)


def summarize(lane, observed, expected, bad, alternatives):
    modules, calls = observed["modules"], observed["calls"]
    affected, = [m for m in modules if m["has_nonlocal_effects"]]
    inbound = [c for c in calls if c["unit"] != affected["unit"]]
    indirect = [c for c in calls if c["symbol"] is None]
    candidates = [c for c in calls if c["candidate_unit"] is not None]
    jumps = [c for c in calls if c["symbol"] in ("_setjmp", "_longjmp")]
    save, = [c for c in jumps if c["symbol"] == "_setjmp"]
    restore, = [c for c in jumps if c["symbol"] == "_longjmp"]
    fields(save, candidate_unit=None, raw_site_returns_twice=True,
           raw_declaration_returns_twice=True, same_module_effective_returns_twice=True)
    fields(restore, candidate_unit=None, raw_site_returns_twice=False,
           raw_declaration_returns_twice=False, same_module_effective_returns_twice=False)
    require(inbound and candidates and indirect, "missing call classes")
    require(all(c["candidate_unit"] == affected["unit"] for c in inbound), "inbound target")

    # Compare each mutated diagnostic with the independently reconstructed
    # data, bypassing hashes so a stale pin cannot mask the intended failure.
    def reject(label, record, key, value):
        mutate(bad, label, record, key, value, lambda: match(observed, expected),
               "diagnostic differs from verified MIR")

    reject("missing affected module", observed, "modules", [m for m in modules if m != affected])
    reject("missing unrelated module", observed, "modules", [affected])
    reject("duplicate module", observed, "modules", modules + modules[:1])
    reject("swapped digest", affected, "module_file_sha256",
           next(m["module_file_sha256"] for m in modules if m != affected))
    reject("lost effect", affected, "has_nonlocal_effects", False)
    reject("missing inbound calls", observed, "calls", [c for c in calls if c not in inbound])
    reject("missing indirect calls", observed, "calls", [c for c in calls if c not in indirect])
    reject("reordered calls", observed, "calls", list(reversed(calls)))
    reject("misclassified indirect", indirect[0], "symbol", save["symbol"])
    reject("invented indirect candidate", indirect[0], "candidate_unit", affected["unit"])
    reject("lost unresolved calls", observed, "unresolved_call_site_count", 0)
    reject("invented jump provider", save, "candidate_unit", affected["unit"])
    reject("lost site attribute", save, "raw_site_returns_twice", False)
    reject("lost declaration attribute", save, "raw_declaration_returns_twice", False)
    reject("lost effective attribute", save, "same_module_effective_returns_twice", False)
    reject("invented restore effect", restore, "raw_site_returns_twice", True)
    reject("wrong incoming candidate", inbound[0], "candidate_unit", inbound[0]["unit"])
    reject("wrong function", inbound[0], "candidate_function_index", None)
    reject("candidate effect mismatch", inbound[0], "candidate_returns_twice",
           not inbound[0]["candidate_returns_twice"])
    reject("wrong site", save["site"], "instruction", save["site"]["instruction"] + 1)
    reject("boolean index", save["site"], "block", False)
    for key in ("provider_admission_complete", "provider_qualified", "control_closure_complete", "admitted"):
        reject("false " + key, observed, key, True)
    return dict(id=lane["id"], capture=lane["capture"], lowering=lane["lowering"],
                module_count=len(modules), call_site_count=observed["call_site_count"],
                unresolved_call_site_count=observed["unresolved_call_site_count"],
                selected_calls=len(calls), outgoing=len(calls) - len(inbound), incoming=len(inbound),
                indirect=len(indirect), candidates=len(candidates),
                missing_direct_candidates=len(calls) - len(indirect) - len(candidates),
                exposure=check_exposure(observed, alternatives, save, reject), controls=bad)


def check_matrix(report):
    finished = report.get("finished_epoch")
    require(type(finished) in (int, float) and finished > 0 and math.isfinite(finished),
            "invalid finished_epoch")
    fields(report, schema="ocore-original-runtime-acceptance-result-v1",
           name="complete-original-lua", stage="complete", status="RED", complete=False,
           runtime_accepted=False, runtime_complete=False, semantic_equivalence_qualified=False,
           native_execution_qualified=False, all_isa_identity_qualified=False,
           tools_stable=True, isa_inputs_stable=True)
    catalog = sorted(isa for isa, _ in LANES.values())
    fields(report["isa_coverage"], catalogs_match=True, matrix_gaps={}, catalog_differences={},
           source_isa_ids=catalog, implemented_isa_ids=catalog)
    same(sorted(lane["id"] for lane in report["targets"]), sorted(LANES), "target matrix")


def matrix_controls(report, rejected):
    check_matrix(report)
    mutate(rejected, "missing lane", report, "targets", report["targets"][:-1],
           lambda: check_matrix(report), "target matrix")
    isa = report["isa_coverage"]
    mutate(rejected, "added backend omitted", isa, "source_isa_ids", isa["source_isa_ids"] + ["new"],
           lambda: check_matrix(report), "source_isa_ids")
    for invalid in (False, 0, -1, math.inf, math.nan):
        mutate(rejected, f"invalid completion time {invalid}", report, "finished_epoch", invalid,
               lambda: check_matrix(report), "invalid finished_epoch")
    try:
        decode('{"a":{"finished_epoch":1,"finished_epoch":2}}')
    except ValueError as exc:
        require(str(exc) == "duplicate JSON key finished_epoch", "unexpected duplicate error")
        rejected.append("duplicate JSON key")
    else:
        raise ValueError("duplicate JSON key accepted")


def validate(path, require_callbacks=False, require_arguments=False, require_transfers=False, require_bindings=False):
    failures, lanes, rejected = [], [], []
    result = dict(schema="ostadix.lua-nonlocal-diagnostic-check/v1",
                  checker=pin(Path(__file__).resolve(), Path(__file__).read_bytes()),
                  report=None, targets=lanes, failures=failures, matrix_controls=rejected,
                  status="FAILED", controls_rejected=0, provider_qualified=False,
                  control_closure_complete=False, runtime_accepted=False, runtime_complete=False,
                  admitted=False, artifact_complete=False, native_execution_qualified=False)

    def failure(where, exc):
        failures.append(dict(location=where, error=type(exc).__name__, detail=str(exc)))

    try:
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        result["report"] = pin(path, raw)
        report = decode(raw)
        targets = report["targets"]
        require(isinstance(targets, list), "invalid targets")
    except Exception as exc:
        failure("report", exc)
        return result
    try:
        matrix_controls(report, rejected)
    except Exception as exc:
        failure("matrix", exc)
    for i, lane in enumerate(targets):
        label = lane.get("id") if isinstance(lane, dict) else None
        if not isinstance(label, str):
            label = f"targets[{i}]"
        try:
            row = check_lane(lane, require_callbacks, require_arguments, require_transfers, require_bindings)
        except Exception as exc:
            failure(label, exc)
            lanes.append(dict(id=label, status="FAILED", failure=failures[-1]))
        else:
            lanes.append(dict(row, status="DIAGNOSTIC_MATCH"))
            result["controls_rejected"] += len(row["controls"])
    for missing in sorted(set(LANES) - {lane["id"] for lane in lanes}):
        failure(missing, ValueError("missing required target"))
        lanes.append(dict(id=missing, status="FAILED", failure=failures[-1]))
    result["controls_rejected"] += len(rejected)
    if not failures and lanes and len(lanes) == len(LANES):
        result["status"] = "DIAGNOSTIC_MATCH"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--require-callbacks", action="store_true", help="reject historical inventories without callback evidence")
    parser.add_argument("--require-arguments", action="store_true",
                        help="require callback evidence and ordered state and userdata origins (implies --require-callbacks)")
    parser.add_argument("--require-bindings", action="store_true",
                        help="require every binding comparison involving a nonempty control effect")
    parser.add_argument("--require-transfers", action="store_true",
                        help="check all eligible transfers and a state-pointer path from every callback (implies --require-arguments)")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    result = validate(args.report, args.require_callbacks, args.require_arguments, args.require_transfers, args.require_bindings)
    (args.output / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    passed = sum(lane["status"] == "DIAGNOSTIC_MATCH" for lane in result["targets"])
    print(f"{result['status']} {passed} lanes matched, {result['controls_rejected']} controls rejected")
    for item in result["failures"]:
        print(item["location"], item["error"], item["detail"])
    if result["status"] == "FAILED":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
