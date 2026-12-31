"""Two static lock edges in the pinned x86-64 glibc diagnostic.

The caller checks original sources, flags, tool pins and command receipts.
Inspect saved units and selected byte windows only. No instruction-boundary
or control-flow proof, linking, execution, provider selection or qualification.
"""
import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("crt", Path(__file__).with_name("check_atexit_handle.py").resolve())
crt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(crt)
require, pin, read, exact, one = crt.require, crt.pin, crt.read, crt.exact, crt.one

WAIT, WAKE = NAMES = ("__GI___lll_lock_wait_private", "__GI___lll_lock_wake_private")
CALLER, PUBLIC_OWNER, LOCK = "__internal_atexit", "__GI___cxa_atexit", "__exit_funcs_lock"
PTR, VOID = dict(kind="pointer", address_space=0), dict(kind="void")
FUNCTION = dict(kind="function", params=[PTR], result=VOID, variadic=False)
EXT = dict(params=[[]], result=[])
CPU = dict(target_cpu="x86-64", target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
CET = dict(cf_protection_return=1, cf_protection_branch=1)
TARGET = dict(triple="x86_64-unknown-linux-gnu", pointer_bits=64, little_endian=True,
              data_layout="e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
              abi=None, tls_profile=None, atomic_profile="coherent_ram_v1")
FATAL = "__GI___libc_fatal"
PROPERTY = bytes.fromhex("040000001000000005000000474e5500020000c0040000000300000000000000")


def equal(actual, expected, label):
    require(exact(actual) == exact(expected), "inconsistent lock " + label)


def named(rows, name):
    return one(row for row in rows if row["name"] == name)


def check_abi(source, module, provider):
    """Normalize module-local TypeIds through the corresponding type tables."""
    def tid(expected):
        return one(i for i, ty in enumerate(module["types"]) if exact(ty) == exact(expected))

    pointer = tid(PTR)
    sig = dict(params=[pointer], result=tid(VOID), abi="c", variadic=False,
               param_attributes=[[]], result_attributes=[], return_storage=None)
    for name in NAMES:
        raw = source["functions"][name]
        func = named(module["functions"], name)
        expected = dict(type=FUNCTION, source_abi=CPU, defined=provider, calling_convention=0,
                        intrinsic_id=0, extension_attributes=EXT, control_effects=dict(returns_twice=False),
                        linkage="external", visibility="hidden", alignment=0)
        equal({k: raw[k] for k in expected}, expected, "source ABI " + name)
        blocks = func["blocks"]
        equal([b["id"] for b in blocks], raw["block_ids"], "block identities")
        require(bool(blocks) == provider, "wrong declaration/definition " + name)
        equal({k: v for k, v in func.items() if k != "blocks"},
              dict(name=name, source_abi=CPU, signature=sig, params=[dict(id=0, ty=pointer)],
                   entry=0 if provider else None, linkage="external", visibility="hidden", alignment=0,
                   comdat=None, managed_method=None, intrinsic=None, exception_handling=None), "typed ABI " + name)
        alias = name.removeprefix("__GI_")
        aliases = [a for a, row in source["aliases"].items() if row["aliasee"] == name or a == alias]
        equal(aliases, [alias] if provider else [], "alias set")
        equal([a["name"] for a in module["aliases"] if a["aliasee"] == name or a["name"] == alias],
              aliases, "typed alias set")
        if provider:
            equal(source["aliases"][alias], dict(type=FUNCTION, offset=0, alignment=0, aliasee=name,
                  linkage="external", visibility="default"), "source alias")
            equal(named(module["aliases"], alias), dict(name=alias, aliasee=name, linkage="external",
                  visibility="default", ty=tid(dict(kind="function", signature=sig))), "typed alias")
    if provider:
        return []
    storage = dict(initializer=dict(bytes=[0] * 4, relocations=[]), constant=False, thread_local=False,
                   tls_model=None, linkage="external", visibility="default", alignment=4)
    word = dict(kind="int", bits=32)
    equal(source["globals"][LOCK], dict(storage, type=word, address_space=0, initializer_refinements=[]),
          "source word")
    equal(named(module["globals"], LOCK), dict(storage, name=LOCK, ty=tid(word), comdat=None), "typed word")
    arg = dict(kind="symbol", name=LOCK, type=PTR)
    calls = [(caller, site) for caller, fn in source["functions"].items()
             for site in fn["direct_call_sites"] if site["callee"] in NAMES]
    control = [(caller, site) for caller, fn in source["functions"].items()
               for site in fn["control_call_sites"] if site["callee"].get("name") in NAMES]
    typed = [(fn["name"], b["id"], i, ins) for fn in module["functions"] for b in fn["blocks"]
             for i, ins in enumerate(b["instructions"])
             if ins["operation"].get("callee", {}).get("name") in NAMES]
    require(len(calls) == len(control) == len(typed) == 2, "missing or extra lock call")
    result = []
    for (name, block, ordinal), raw, ctl, ir in zip(((WAIT, 3, 0), (WAKE, 20, 1)), calls, control, typed):
        site = dict(callee=name, block=block, source_instruction=ordinal)
        equal(raw, (CALLER, dict(site, kind="call", result_id=None, type=FUNCTION, calling_convention=0,
              extension_attributes=EXT, arg_types=[PTR], args=[arg], z_ext_producers={}, callees=None)),
              "source call " + name)
        equal(ctl, (CALLER, dict(op="call", block=block, callee=dict(kind="symbol", name=name, type=PTR),
              result_id=None, result_type=VOID, args=[arg], control_effects=dict(returns_twice=False))),
              "control effects " + name)
        op = dict(op="call", signature=sig, callee=dict(kind="symbol", name=name, ty=pointer),
                  args=[dict(kind="symbol", name=LOCK, ty=pointer)])
        equal(ir, (CALLER, block, ordinal, dict(result=None, operation=op)), "typed call " + name)
        result.append(dict(site, caller=CALLER, argument=LOCK))
    return result


def unit(directory, provider):
    paths = {name: pin(directory / (name + ".json")) for name in
             ("readmission", "original", "preservation", "verification", "fresh-original.native-ir")}
    proof, source, preserved, verification, module = map(read, paths.values())
    llvm = one(proof["original_inputs"])
    filename = b"lowlevellock.c" if provider else b"cxa_atexit.c"
    require(crt.payload(llvm).splitlines()[1] == b'source_filename = "' + filename + b'"'
            and proof["schema"] == "ocore-original-unit-body-readmission-v1"
            and proof["runtime_accepted"] is False and proof["same_typed_module"] is True
            and preserved["schema"] == "ocore-independent-source-inventory-v1"
            and preserved["provider_resolution_complete"] is preserved["executable_semantics_qualified"] is False
            and module["provenance"]["input_sha256"] == llvm["sha256"], "wrong lock unit proof")
    for key in ("parser", "compiler"):
        crt.checked(proof[key])
    command = proof["fresh_import_command"]
    args = [proof["compiler"]["path"], llvm["path"], "--input-kind", "llvm-ir", "--emit", "mir",
            "--target", "x86_64-unknown-none", "--llvm-library", proof["parser"]["path"],
            "--llvm-sha256", proof["parser"]["sha256"], "-o", proof["fresh_module"]["path"],
            "--atomic-profile", "coherent-ram-v1"]
    if provider:
        args += ["--linux-syscall-profile", "linux-user-raw-v1"]
    args += ["--llvm-metadata-diagnostics", str(directory / "fresh-original.llvm-metadata-diagnostics.json")]
    equal([command["status"], command["exit_code"]], [0, 0], "readmission exit")
    equal(command["argv"][command["argv"].index("--")+1:], args, "readmission arguments")
    for inventory in (source, preserved):
        equal(inventory["source"], llvm, "LLVM input")
        equal(inventory["llvm_library"], proof["parser"], "LLVM library")
    equal(proof["fresh_module"], paths["fresh-original.native-ir"], "fresh module")
    equal(read(proof["claimed_typed_canonical"]), module, "canonical module")
    equal(read(proof["claimed_verification"]), verification, "claimed verification")
    for key in ("globals", "aliases", "functions"):
        names = [row["name"] for row in module[key]]
        equal(preserved["mappings"][key], names, key)
        equal(preserved["counts"][key], len(names), key)
        require(sorted(source[key]) == sorted(names), "missing or duplicate lock unit " + key)
    target = dict(TARGET, strict_fp_profile="integer_only_v1")
    if provider:
        target.update(strict_fp_profile="integer_linux_syscall_v1", linux_syscall_profile="linux_user_raw_v1")
    equal(module["target"], target, "target ABI")
    equal(verification["target"], target, "verified target ABI")
    require(source["target_triple"] == target["triple"] and source["data_layout"] == target["data_layout"]
            and verification["format"] == "ocore-native-verification-v1"
            and verification["verifier"] == "ocore-native-v1" and verification["verified"] is True
            and verification["scope"] == "structural_ir_verification"
            and verification["module_sha256"] == proof["fresh_module"]["sha256"]
            and verification["platform_resource_closure_complete"] is False, "wrong lock verification")
    interface = one(verification["required_platform_interfaces"])
    schema = "ocore.linux-provider-requirement/v1" if provider else "ocore.x86-fs-thread-context/v1"
    require(interface["schema"] == schema and interface["architecture"] == "x86_64"
            and interface["sites"] and interface.get("provider_qualified", False) is False,
            "missing lock platform requirements")
    for inventory in (source, module):
        equal(inventory["x86_branch_protection"], CET, "CET flags")
        defs = [fn["name"] for fn in module["functions"] if fn["blocks"]]
        equal(inventory["stack_protection"], [dict(function=n, kind="sspstrong", buffer_size=8) for n in defs],
              "stack protection")
    return dict(files=paths, compiler=proof["compiler"], parser=proof["parser"], llvm=llvm, target=target,
                required_interface=interface, typed_calls=check_abi(source, module, provider))


def definition(elf, text, name):
    index, info, other, section, start, size = elf.symbol(name)
    require((info, other, section) == (18, 2, elf.index[".text"])
            and size >= 4 and start + size <= len(text) and text[start:start+4] == b"\xf3\x0f\x1e\xfa",
            "wrong hidden entry " + name)
    result = dict(name=name, symbol_index=index, section=section, value=start, bytes=size)
    expected = {name}
    if name.startswith("__GI_"):
        alias = name.removeprefix("__GI_")
        n, *fields = elf.symbol(alias)
        require(fields == [18, 0, section, start, size], "wrong public alias " + alias)
        result.update(alias=alias, alias_index=n)
        expected.add(alias)
    overlapping = [sym for sym, ty, _, sec, pos, length in elf.symbols if sec == section and ty & 15 == 2
                   and pos < start + size and start < pos + length]
    require(sorted(overlapping) == sorted(expected), "ambiguous entry " + name)
    return result


def calls(elf, text, gcc):
    """ELF64 RELA, only the observed direct x86-64 argument and call sequences."""
    callers = [definition(elf, text, name) for name in (CALLER, PUBLIC_OWNER)]
    for name in NAMES:
        require(elf.symbol(name)[1:] == (16, 0 if gcc else 2, 0, 0, 0), "wrong lock reference " + name)
    lock, info, other, sec, off, size = elf.symbol(LOCK)
    s = elf.sections[sec]
    require((info, other, size) == (17, 0, 4) and sec == elf.index[".bss" if gcc else ".data"]
            and s[1:3] == (8 if gcc else 1, 3) and s[8] >= 4 and off % 4 == 0 and off + 4 <= s[5]
            and (gcc or elf.data(sec, 1)[off:off+4] == bytes(4)), "wrong lock storage")
    if not gcc:
        require(all(bits & 0xffffffff == 1 and (pos + 8 <= off or off + 4 <= pos)
                    for pos, bits, _ in elf.relocations(".rela.data")), "relocated lock word")
    result = []
    relocs = elf.relocations(".rela.text")
    end = 0
    for i, (pos, bits, add) in enumerate(relocs):
        sym, kind = bits >> 32, bits & 0xffffffff
        require(end <= pos <= len(text) - 4 and kind in (2, 4, 42) and sym < len(elf.symbols),
                "unexpected or conflicting text relocation")
        end = pos + 4
        require(all(end <= row["value"] or pos >= row["value"] + 4 for row in callers),
                "relocated lock caller entry")
        name = elf.symbols[sym][0]
        if name not in NAMES:
            continue
        owner = one(row for row in callers if row["value"] <= pos < row["value"] + row["bytes"])
        # The GCC build uses GOTPCRELX and spills RCX at just one wait.
        # The diagnostic object uses a PC32 LEA and passes RAX in RDI.
        if gcc:
            prefix = bytes.fromhex("48 8b 3d 00 00 00 00")
            if (owner["name"], name) == (CALLER, WAIT):
                prefix += bytes.fromhex("48 89 4d d8")
        else:
            prefix = bytes.fromhex("48 8d 05 00 00 00 00 48 89 c7")
        start = pos - 1 - len(prefix)
        require(kind == 4 and add == -4 and owner["value"] + 4 < start
                and text[start-1] in (0, 0x90, 0x2f)
                and end <= owner["value"] + owner["bytes"]
                and text[start:end] == prefix + b"\xe8\0\0\0\0", "wrong direct lock call or argument")
        addr_type = 42 if gcc else 2
        require(i > 0 and relocs[i-1] == (start+3, (lock << 32) | addr_type, -4)
                and (i == 1 or relocs[i-2][0] + 4 <= start), "wrong lock address relocation")
        result.append(dict(caller=owner["name"], caller_index=owner["symbol_index"], callee=name,
                           section=".rela.text", ordinal=i, offset=pos, symbol_index=sym, type=kind, addend=add,
                           argument=dict(name=LOCK, ordinal=i-1, offset=start+3, symbol_index=lock,
                                         type=addr_type, addend=-4)))
    # Optimized GCC duplicates the release path and inlines the caller. The
    # separately emitted diagnostic has one call per typed site.
    expected = ([(c, n) for c in (CALLER, PUBLIC_OWNER) for n in (WAKE, WAIT, WAKE)]
                if gcc else [(CALLER, n) for n in NAMES])
    require([(r["caller"], r["callee"]) for r in result] == expected, "wrong lock relocation order or count")
    return result


def fatal_calls(elf, text, gcc):
    """Check every provider .text fixup, including the unresolved error paths."""
    fatal, *fields = elf.symbol(FATAL)
    require(fields == [16, 0 if gcc else 2, 0, 0, 0], "wrong fatal declaration")
    sec = elf.index[".rodata.str1.8" if gcc else ".rodata"]
    label = (".LC0", 0) if gcc else ("", 3)
    message = one(i for i, row in enumerate(elf.symbols) if row == (*label, 0, sec, 0, 0))
    require(elf.data(sec, 1, int(gcc)) == b"The futex facility returned an unexpected error code.\n\0",
            "wrong lock failure diagnostic")
    pair = bytes.fromhex("488d3d000000004889e5" if gcc else "488d05000000004889c7") + b"\xe8\0\0\0\0"
    rows = elf.relocations(".rela.text")
    require(len(rows) == 4, "unexpected lock provider relocations")
    calls = []
    for i, name in enumerate((WAIT, WAIT.removesuffix("_private"))):
        owner = definition(elf, text, name)
        pos = rows[2*i][0]
        require(owner["value"] + 4 <= pos - 3 and pos + 12 <= owner["value"] + owner["bytes"]
                and text[pos-3:pos+12] == pair and rows[2*i:2*i+2] ==
                [(pos, (message << 32) | 2, -4), (pos+8, (fatal << 32) | 4, -4)],
                "wrong lock error path or relocated entry")
        calls.append(dict(caller=name, callee=FATAL, symbol_index=fatal, section=".rela.text",
                          ordinal=2*i+1, offset=pos+8, type=4, addend=-4))
    return calls


def artifact(path, provider, gcc):
    item = pin(path)
    elf = crt.Elf(crt.payload(item), 62, 1)
    text = elf.data(elf.index[".text"], 1)
    note = elf.index[".note.gnu.property"]
    require(elf.sections[elf.index[".text"]][2:4] == (6, 0)
            and elf.sections[elf.index[".rela.text"]][2:4] == (64, 0)
            and elf.sections[note][2:4] == (2, 0) and elf.sections[note][8] == 8
            and elf.data(note, 7) == PROPERTY, "wrong text or CET property")
    for name, index in elf.index.items():
        kind = elf.sections[index][1]
        require(kind not in (9, 19), "unexpected relocation encoding")
        if kind == 4 and name != ".rela.text":
            require(name.startswith(".rela.") and all(elf.symbols[bits >> 32][0] not in NAMES
                    for _, bits, _ in elf.relocations(name)), "unexpected non-text lock reference")
    if provider:
        defs = [definition(elf, text, n) for n in NAMES]
        require(defs[0]["value"] == 0 < defs[1]["value"], "crossed lock definitions")
        for row in defs:
            body = text[row["value"]:row["value"] + row["bytes"]]
            require(body.endswith(b"\xc3") and body.count(b"\x0f\x05") == 1, "unexpected lock function extent")
        return dict(object=item, definitions=defs, unresolved_text_calls=fatal_calls(elf, text, gcc))
    return dict(object=item, calls=calls(elf, text, gcc))


def inspect(consumer_root, original_provider_object, provider_root=None):
    """Only owned_definitions changes on successful lowlevellock readmission."""
    consumer = unit(consumer_root, False)
    original = artifact(consumer_root / "configured/stdlib/cxa_atexit.os", False, True)
    owned = artifact(consumer_root / "diagnostic.o", False, False)
    definitions = artifact(original_provider_object, True, True)
    candidate = None
    if provider_root is not None:
        candidate = unit(provider_root, True)
        equal(candidate["parser"], consumer["parser"], "parser identity")
        candidate.update(artifact(provider_root / "diagnostic.o", True, False))
    return dict(schema="ocore-x86-64-static-lock-bindings-v1", symbols=list(NAMES),
                contract=dict(type=FUNCTION, source_abi=CPU, extension_attributes=EXT, calling_convention=0),
                consumer=consumer, original_consumer=original, owned_consumer=owned,
                original_definitions=definitions, owned_definitions=candidate,
                linked=False, executed=False, provider_resolution_complete=False, runtime_accepted=False)
