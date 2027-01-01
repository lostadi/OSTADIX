"""Retain the original glibc nptl/pthread_sigmask.c source, aliases and unresolved interfaces."""

import hashlib
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("shared", Path(__file__).with_name("check_sighold_inputs.py"))
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
cross, jump, trace, p = shared.cross, shared.jump, shared.trace, shared.p
pin, read, require, expect, checked, exact = jump.pin, jump.read, jump.require, jump.expect, jump.checked, jump.exact
HELPER = Path(__file__).with_name("pthread_sigmask_inventory.py").resolve()
MANIFEST = HELPER.with_name("glibc-pthread-sigmask.lock.json")
inventory = p.imp.load(HELPER)
NAME = "pthread_sigmask"
PROFILE = "ostadix.glibc-pthread-sigmask-probe/v1"
SYSCALL = "linux-user-raw-v1"
BLOCKED = "SIGNAL_PROVIDERS_BLOCKED"
FAILURE = "symbol closure requires verified Linux stack guard and failure providers"
OWNER = "__GI___pthread_sigmask"
ACTION = shared.Action(NAME, "nptl", inventory, HELPER, MANIFEST, PROFILE, BLOCKED, FAILURE, SYSCALL,
                       OWNER, "sspstrong storage requires the fixed Linux stack guard profile")

# Original public symbol versions use target-specific compatibility baselines.
BASELINES = {"x86_64": "2.2.5", "aarch64": "2.17", "riscv64": "2.27"}
LAYOUTS = {
    "x86_64": "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
    "aarch64": "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
    "riscv64": "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
}
# Ordered assembler effects and the whole verified function (including the
# reserved-signal check, local copy, mask, result conversion and lifetimes).
BODIES = {
    "x86_64": ("a8d2c6f2885dd10486235b5f7802dac50b707c2b4d6b6fb49ff5d6368dab2159",
               "a3325af6a8b3d99d07ed20b3d99a77345f6f849ca2c37f87b3e25af9506b5d47"),
    "aarch64": ("a802e8060f1886418fd5841ac6b9c0e5dc64d388ea9ada60dc870cd595f3c28d",
                "35a1787ef1c51ecccccc2f7d819bcb0ab65409c3c29e65e8116b0294e0f3b384"),
    "riscv64": ("167d23e415a5fd45e82c87aa343fbddce44f6637dcb6221785d87c22d01b387f",
                "9f4d61b01acc0741537f52abc19462b69aa69ec8134bd3e7f3971b7a8c7d09a9"),
}


def versions(arch):
    return {NAME + "@@GLIBC_2.32": "__pthread_sigmask",
            NAME + "@GLIBC_" + BASELINES[arch]: "__pthread_sigmask_2"}


def symbols(table, arch, producer):
    """Bind both aliases and both versions to the same hidden definition."""
    expected = shared.assignment_symbols(arch, producer)
    if arch == "x86_64":
        expected["__GI___stpcpy"] = ("NOTYPE", "DEFAULT")
    names = {OWNER, *versions(arch), *versions(arch).values()}
    definitions, undefined, entry = [], {}, None
    for fields in map(str.split, table.splitlines()):
        if not fields or not fields[0].endswith(":") or not fields[0][:-1].isdigit():
            continue
        if fields[4] == "LOCAL":
            require(len(fields) == 7 or fields[-1] not in names.union(expected), "local signal symbol substitution")
            continue
        index, value, size, kind, binding, visibility, section, name = fields
        require(binding == "GLOBAL" and int(value, 16) == 0, "changed signal binding or offset")
        if name in names:
            require(name not in definitions and kind == "FUNC" and int(section) > 0 and int(size) > 0
                    and visibility == ("HIDDEN" if name == OWNER else "DEFAULT"), "changed signal definition")
            row = dict(name=OWNER, section=int(section), bytes=int(size))
            require(not entry or entry == row, "changed signal alias extent")
            entry = row
            definitions.append(name)
        else:
            require(name not in undefined and section == "UND" and size == "0"
                    and expected.get(name) == (kind, visibility), "changed external signal symbol " + name)
            undefined[name] = dict(kind=kind, visibility=visibility)
    require(set(definitions) == names and undefined.keys() == expected.keys(), "incomplete signal symbols")
    return dict(defined=entry, definitions=definitions, undefined=undefined)


def references(pins, arch):
    """Distinguish externals used in .text from assembler-only undefined names."""
    require(pins.keys() == {"gcc", "clang", "owned"}, "missing producer")
    result = {}
    guard = "__stack_chk_guard"
    for name, artifact in pins.items():
        elf = jump.cross_elf()(checked(artifact).read_bytes(), trace.ROUTES[arch], 1)
        text, code = jump.cross_text(elf)
        require(elf.symbol(OWNER)[3:] == (text, 0, len(code)), "wrong signal text")
        rows = [(off, elf.symbols[info >> 32][0], info & 0xffffffff, addend)
                for off, info, addend in elf.relocations(".rela.text")
                if info >> 32 and not elf.symbols[info >> 32][3]]
        if arch == "x86_64":
            wanted = [(shared.LOCAL, 4, -4)]
        elif arch == "aarch64":
            wanted = [(guard, 311, 0), (guard, 312, 0)] * 2 + [(shared.LOCAL, 283, 0)]
        else:
            wanted = [(guard, 20, 0)] * (2 if name == "owned" else 1)
            if name == "clang":
                wanted.append(("__GI_memcpy", 19, 0))
            wanted.append((shared.LOCAL, 19, 0))
        end = 0
        for off, _, reloc, _ in rows:
            require(off >= end, "overlapping signal relocations")
            end = off + (8 if arch == "riscv64" and reloc == 19 else 4)
        require(end <= len(code) and [r[1:] for r in rows] == wanted, "changed external signal text references")
        result[name] = rows
    return result


def interface(arch):
    guard = shared.interface(arch)
    site = dict(function=OWNER, block=3, instruction=3 if arch == "x86_64" else 4, arity=4,
                constant_number="14" if arch == "x86_64" else "135")
    call = dict(schema="ocore.linux-provider-requirement/v1", architecture=arch, sites=[site],
                execution_environment=guard["execution_environment"], privilege=guard["privilege"],
                profile=SYSCALL.replace("-", "_"))
    return dict(guard, function=OWNER, allocation=3, syscall=call)


def contract(module, arch):
    guard = interface(arch)
    rv, host = arch == "riscv64", arch == "x86_64"
    expect(module, target=dict(triple=arch + "-unknown-linux-gnu", pointer_bits=64, little_endian=True,
                               abi="lp64d" if rv else None, data_layout=LAYOUTS[arch], tls_profile=guard["tls_profile"],
                               atomic_profile=None, strict_fp_profile="integer_linux_syscall_v1",
                               linux_syscall_profile=guard["syscall"]["profile"]))
    if host:
        expect(module, x86_branch_protection=dict(cf_protection_return=1, cf_protection_branch=1))
    else:
        require(module.get("x86_branch_protection") is None, "unexpected CET policy")
    expect(module["provenance"], linux_stack_guard_function=OWNER, source_function_count=4,
           source_global_count=0, source_alias_count=2, referenced_comdat_count=0)
    shape = {k: guard[k] for k in ("profile", "allocation", "bytes", "alignment")}
    aliases = [dict(name=a, ty=7, aliasee=OWNER, linkage="external", visibility="default")
               for a in versions(arch).values()]
    sig = dict(params=[1, 0, 0], result=1, abi="c", variadic=False, param_attributes=[[], [], []],
               result_attributes=[], return_storage=None)
    expect(module, aliases=aliases, globals=[], comdats=[],
           stack_protection=[dict(function=OWNER, kind="sspstrong", buffer_size=8, guard=shape)],
           types=[dict(kind="pointer", address_space=0), dict(kind="int", bits=32),
                  dict(kind="struct", fields=[3], packed=False), dict(kind="array", element=4, len=16),
                  dict(kind="int", bits=64), dict(kind="int", bits=1), dict(kind="void"),
                  dict(kind="function", signature=sig)])
    fn, *intrinsics = module["functions"]
    ext = ["signext"] if rv else []
    expect(fn, name=OWNER, linkage="external", visibility="hidden", comdat=None, managed_method=None,
           intrinsic=None, exception_handling=None, entry=0,
           signature=dict(sig, param_attributes=[ext, [], []], result_attributes=ext),
           params=[dict(id=i, ty=t) for i, t in enumerate(sig["params"])])
    if host:
        expect(fn, source_abi=dict(target_cpu="x86-64", target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"))
    else:
        jump.cross_signal_cpu(fn, arch)
    for item in module["functions"]:
        require("control_effects" not in item and "call_target_constraints" not in item, "changed signal control")
    declared = {"llvm.lifetime.start.p0": [0], "llvm.memcpy.p0.p0.i64": [0, 0, 4, 5], "llvm.lifetime.end.p0": [0]}
    for item, (name, params) in zip(intrinsics, declared.items(), strict=True):
        expect(item, name=name, linkage="external", visibility="default", comdat=None, managed_method=None,
               intrinsic=name, exception_handling=None, entry=None, blocks=[],
               signature=dict(sig, params=params, result=6, param_attributes=[[] for _ in params]),
               params=[dict(id=i, ty=t) for i, t in enumerate(params)])
    # Native order is how, set, oldset and Linux sigset size. The source
    # register constraints (including RV's permutation) remain in the digest.
    site, = guard["syscall"]["sites"]
    op = fn["blocks"][site["block"]]["instructions"][site["instruction"]]["operation"]
    ids = {"x86_64": (0, 12, 11), "aarch64": (13, 12, 11), "riscv64": (11, 12, 13)}[arch]
    expect(op, op="linux_syscall", number=dict(kind="int", ty=4, bits=site["constant_number"]),
           arguments=[*(dict(kind="value", id=i) for i in ids), dict(kind="int", ty=1 if host else 4, bits="8")])
    expect(op["source"], schema="ocore.llvm-linux-syscall-source/v1", side_effects=True, can_unwind=False,
           site=dict(function=OWNER, block=site["block"], source_instruction=site["instruction"]))
    require(tuple(hashlib.sha256(exact(item)).hexdigest() for item in (module["elf_module_symbols"], fn["blocks"]))
            == BODIES[arch], "changed signal version assignments or body")
    return guard


def diagnostic(unit, coverage, target, capture_file, base, config, gcc):
    arch = p.linux.ROUTES[target["id"]][1]
    expect(unit, external_relocations=references(shared.objects(unit, gcc), arch))
    shared.diagnostic(unit, coverage, target, capture_file, base, config, gcc, spec=ACTION, shape=contract,
                      inspect=symbols, versions=versions(arch))


def held(source, tools, directory):
    return shared.held(source, tools, directory, spec=ACTION, verify=diagnostic)


def paired(lane, root, arch, selected, runner):
    return shared.paired(lane, root, arch, selected, runner, spec=ACTION, shape=contract, inspect=symbols)
