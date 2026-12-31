"""No compiler, live glibc inputs, linker or executable required."""
import copy
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location("bindings", Path(__file__).with_name("lock_bindings.py"))
b = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(b)


def typed(provider):
    # Type table indices intentionally differ across the two units.
    types = [b.VOID, b.PTR, dict(kind="int", bits=32)]
    if provider:
        types.reverse()
    ptr, result = types.index(b.PTR), types.index(b.VOID)
    sig = dict(params=[ptr], result=result, variadic=False, abi="c", param_attributes=[[]],
               result_attributes=[], return_storage=None)
    types.append(dict(kind="function", signature=sig))
    raw = dict(functions={}, aliases={})
    mir = dict(types=types, functions=[], aliases=[])
    for name in b.NAMES:
        both = dict(source_abi=b.CPU, alignment=0, linkage="external", visibility="hidden")
        raw["functions"][name] = dict(both, defined=provider, type=b.FUNCTION, intrinsic_id=0,
            calling_convention=0, extension_attributes=b.EXT, control_effects=dict(returns_twice=False),
            block_ids=[0] if provider else [], direct_call_sites=[], control_call_sites=[])
        mir["functions"].append(dict(both, name=name, signature=sig, params=[dict(id=0, ty=ptr)],
            entry=0 if provider else None, blocks=[dict(id=0)] if provider else [], intrinsic=None,
            managed_method=None, exception_handling=None, comdat=None))
        if provider:
            alias = name.removeprefix("__GI_")
            base = dict(aliasee=name, linkage="external", visibility="default")
            raw["aliases"][alias] = dict(base, type=b.FUNCTION, offset=0, alignment=0)
            mir["aliases"].append(dict(base, ty=3, name=alias))
    if not provider:
        word = dict(initializer=dict(bytes=[0]*4, relocations=[]), constant=False, thread_local=False,
                    tls_model=None, linkage="external", visibility="default", alignment=4)
        raw["globals"] = {b.LOCK: dict(word, type=types[2], address_space=0, initializer_refinements=[])}
        mir["globals"] = [dict(word, name=b.LOCK, ty=2, comdat=None)]
        calls, blocks, control = [], [], []
        for name, block, pos in ((b.WAIT, 3, 0), (b.WAKE, 20, 1)):
            args = [dict(name=b.LOCK, kind="symbol", type=b.PTR)]
            calls.append(dict(callee=name, block=block, source_instruction=pos, result_id=None, kind="call",
                type=b.FUNCTION, calling_convention=0, extension_attributes=b.EXT, arg_types=[b.PTR],
                args=args, z_ext_producers={}, callees=None))
            control.append(dict(op="call", block=block, callee=dict(kind="symbol", name=name, type=b.PTR),
                args=args, result_id=None, result_type=b.VOID, control_effects=dict(returns_twice=False)))
            op = dict(op="call", callee=dict(name=name, kind="symbol", ty=ptr),
                      signature=sig, args=[dict(name=b.LOCK, kind="symbol", ty=ptr)])
            blocks.append(dict(id=block, instructions=[dict(operation={})]*pos + [dict(result=None, operation=op)]))
        raw["functions"][b.CALLER] = dict(direct_call_sites=calls, control_call_sites=control)
        mir["functions"].append(dict(name=b.CALLER, blocks=blocks))
    return copy.deepcopy((raw, mir))


def consumer(gcc):
    elf = object.__new__(b.crt.Elf)
    elf.index = {".text": 1, ".bss" if gcc else ".data": 2}
    elf.sections = [None, None, (0, 8 if gcc else 1, 3, 0, 0, 4, 0, 0, 4, 0)]
    elf.raw = bytes(4)
    elf.symbols = [("", 0, 0, 0, 0, 0), (b.LOCK, 17, 0, 2, 0, 4)]
    elf.symbols.extend((n, 16, 0 if gcc else 2, 0, 0, 0) for n in b.NAMES)
    text, rows = bytearray(), []
    for owner in (b.CALLER, b.PUBLIC_OWNER):
        start = len(text)
        text += bytes.fromhex("f30f1efa90")
        names = (b.WAKE, b.WAIT, b.WAKE) if gcc else b.NAMES if owner == b.CALLER else ()
        for name in names:
            rows.append((len(text)+3, (1 << 32) | (42 if gcc else 2), -4))
            text += bytes.fromhex("488b3d00000000" if gcc else "488d05000000004889c7")
            if gcc and (owner, name) == (b.CALLER, b.WAIT):
                text += bytes.fromhex("48894dd8")
            rows.append((len(text)+1, (elf.symbol(name)[0] << 32) | 4, -4))
            text += bytes.fromhex("e800000000")
        text += b"\xc3"
        elf.symbols.append((owner, 18, 2, 1, start, len(text)-start))
        if owner == b.PUBLIC_OWNER:
            elf.symbols.append(("__cxa_atexit", 18, 0, 1, start, len(text)-start))
    elf.relocations = lambda section: rows if section == ".rela.text" else []
    return elf, text, rows


class LockBindings(unittest.TestCase):
    def test_abi_normalizes_local_types_and_rejects_alias_or_storage_changes(self):
        for provider in (False, True):
            self.assertEqual(len(b.check_abi(*typed(provider), provider)), 0 if provider else 2)
            for change in (lambda s, m: s["functions"][b.WAIT].update(defined=not provider),
                           lambda s, m: s["functions"][b.WAKE].update(calling_convention=False),
                           lambda s, m: m["functions"][1].update(visibility="default"),
                           lambda s, m: m["functions"][0]["signature"].update(return_storage=0),
                           lambda s, m: m["types"][1].update(address_space=1),
                           lambda s, m: m["functions"][1]["signature"].update(variadic=True)):
                raw, ir = typed(provider)
                change(raw, ir)
                with self.assertRaises(ValueError):
                    b.check_abi(raw, ir, provider)
        for change in (lambda s, m: s["aliases"]["__lll_lock_wait_private"].update(offset=4),
                       lambda s, m: m["aliases"][0].update(aliasee=b.WAKE),
                       lambda s, m: m["aliases"][1].update(ty=2)):
            raw, ir = typed(True)
            change(raw, ir)
            with self.assertRaises(ValueError):
                b.check_abi(raw, ir, True)

    def test_rejects_crossed_original_or_typed_call(self):
        for change in (lambda f, g, op: f["direct_call_sites"][1].update(source_instruction=0),
                       lambda f, g, op: f["control_call_sites"][1].update(control_effects=dict(returns_twice=True)),
                       lambda f, g, op: op["args"][0].update(name="other"),
                       lambda f, g, op: op["callee"].update(name=b.WAKE),
                       lambda f, g, op: g.update(thread_local=True)):
            raw, ir = typed(False)
            change(raw["functions"][b.CALLER], ir["globals"][0],
                   ir["functions"][-1]["blocks"][0]["instructions"][0]["operation"])
            with self.assertRaises(ValueError):
                b.check_abi(raw, ir, False)

    def test_distinct_gcc_and_owned_lock_calls(self):
        for gcc in (False, True):
            elf, text, rows = consumer(gcc)
            calls = b.calls(elf, text, gcc)
            self.assertEqual([row["callee"] for row in calls],
                             [b.WAKE, b.WAIT, b.WAKE]*2 if gcc else list(b.NAMES))
            self.assertEqual(calls[0]["ordinal"], 1)
            self.assertEqual(calls[0]["argument"]["type"], 42 if gcc else 2)
            for i in (0, 1):
                pos, bits, add = rows[i]
                for row in ((pos, bits, 0), (pos+1, bits, add), (pos, bits ^ 1, add),
                            (pos, bits ^ (1 << 32), add)):
                    rows[i] = row
                    with self.assertRaises(ValueError):
                        b.calls(elf, text, gcc)
                rows[i] = pos, bits, add
            for pos in (0, rows[0][0]-4, rows[0][0]-1, rows[1][0]-2, rows[1][0]-1):
                bad = bytearray(text)
                bad[pos] ^= 1
                with self.assertRaises(ValueError):
                    b.calls(elf, bad, gcc)
            rows.pop()
            with self.assertRaises(ValueError):
                b.calls(elf, text, gcc)

    def test_provider_error_path_does_not_relocate_landing_pad(self):
        elf = object.__new__(b.crt.Elf)
        elf.index = {".text": 1, ".rodata": 2}
        elf.raw = b"The futex facility returned an unexpected error code.\n\0"
        elf.sections = [None, None, (0, 1, 2, 0, 0, len(elf.raw), 0, 0, 1, 0)]
        elf.symbols = [("", 3, 0, 2, 0, 0), (b.FATAL, 16, 2, 0, 0, 0)]
        code = bytes.fromhex("f30f1efa488d05000000004889c7e800000000c3")
        rows = []
        for i, name in enumerate((b.WAIT, "__GI___lll_lock_wait")):
            start = i * len(code)
            elf.symbols += [(name, 18, 2, 1, start, len(code)),
                            (name.removeprefix("__GI_"), 18, 0, 1, start, len(code))]
            rows += [(start+7, 2, -4), (start+15, (1 << 32) | 4, -4)]
        elf.relocations = lambda section: rows
        self.assertEqual([c["callee"] for c in b.fatal_calls(elf, code*2, False)], [b.FATAL]*2)
        for index, replacement in ((0, (0, 2, -4)), (2, (7, 2, -4)), (1, (15, 4, -4)), (0, (7, 2, 0))):
            old, rows[index] = rows[index], replacement
            with self.assertRaises(ValueError):
                b.fatal_calls(elf, code*2, False)
            rows[index] = old

    def test_hidden_entry_requires_unique_public_alias_at_same_extent(self):
        elf, text, _ = consumer(False)
        elf.symbols = [("", 0, 0, 0, 0, 0), (b.WAIT, 18, 2, 1, 0, 12),
                       ("__lll_lock_wait_private", 18, 0, 1, 0, 12)]
        self.assertEqual(b.definition(elf, text, b.WAIT)["alias_index"], 2)
        for i, field, value in ((1, 1, 34), (1, 2, 0), (2, 2, 2), (2, 4, 4), (2, 5, 8)):
            old = elf.symbols[i]
            elf.symbols[i] = old[:field] + (value,) + old[field+1:]
            with self.assertRaises(ValueError):
                b.definition(elf, text, b.WAIT)
            elf.symbols[i] = old


if __name__ == "__main__":
    unittest.main()
