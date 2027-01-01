"""Portable controls for the opt-in static RV64 reciprocal interface."""
from contextlib import redirect_stdout
from importlib import util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SPEC = util.spec_from_file_location("restore", Path(__file__).with_name("rv64_restore_edge.py"))
r = util.module_from_spec(SPEC)
SPEC.loader.exec_module(r)
e = r.save


def c_inputs():
    """Minimum independent three-block IR projection consumed by c_owner."""
    def sig(params, result, attrs, result_attrs=()):
        return dict(params=params, result=result, abi="c", variadic=False, return_storage=None,
                    param_attributes=attrs, result_attributes=list(result_attrs))

    def function(name, signature, hidden, noreturn=False, intrinsic=False):
        fn = dict(name=name, linkage="external", alignment=0, comdat=None, signature=signature, blocks=[],
                  params=[dict(id=i, ty=t) for i, t in enumerate(signature["params"])],
                  exception_handling=None, managed_method=None, entry=None, intrinsic=name if intrinsic else None,
                  visibility="hidden" if hidden else "default", source_abi={})
        if intrinsic:
            del fn["source_abi"]
        if noreturn:
            fn["control_effects"] = dict(returns_twice=False, noreturn=True)
        return fn

    jump = sig([0, 2], 1, [[], ["signext"]])
    mask = sig([2, 0, 0], 2, [["signext"], [], []], ["signext"])
    owner = function("__libc_siglongjmp", jump, True, True)
    owner["entry"] = 0
    functions = [owner, function("_longjmp_unwind", jump, False),
                 function("__GI___sigprocmask", mask, True), function("__longjmp", jump, True, True),
                 function("llvm.umax.i32", sig([2, 2], 2, [[], []]), False, intrinsic=True)]
    aliases = [dict(name=n, ty=6, aliasee=owner["name"], linkage="weak" if i else "external",
                    visibility="default" if i else "hidden")
               for i, n in enumerate(["__libc_longjmp", "_longjmp", "longjmp", "siglongjmp"])]
    types = [dict(kind="pointer", address_space=0), dict(kind="void"),
             *(dict(kind="int", bits=n) for n in (32, 1, 8, 64)),
             dict(kind="function", signature=sig([0, 2], 1, [[], []]))]
    module = dict(format="ocore-native-module-v1", types=types, functions=functions, aliases=aliases,
                  globals=[], comdats=[], target=dict(e.C_TARGET),
                  provenance=dict(frontend="LLVM IR", input_sha256="a"*64),
                  stack_protection=[dict(function=owner["name"], kind="sspstrong", buffer_size=8)])

    def result(i, ty, **op):
        return dict(result=dict(id=i, ty=ty), operation=op)

    def call(i, args):
        op = dict(op="call", callee=dict(kind="symbol", ty=0, name=functions[i]["name"]),
                  signature=functions[i]["signature"], args=args)
        if i == 3:
            op.update(control_effects=dict(returns_twice=False, noreturn=True))
        return dict(result=dict(id=6, ty=2) if i == 2 else None, operation=op)

    def field(i, at):
        return result(i, 0, op="gep", inbounds=True, base=dict(kind="value", id=0),
                      offset=dict(kind="int", ty=5, bits=str(at)))

    env, val, status, flag, predicate, address, _, converted = [dict(kind="value", id=i) for i in range(8)]
    owner["blocks"] = [
        dict(id=0, instructions=[call(1, [env, val]), field(2, 208),
             result(3, 2, op="load", pointer=status, alignment=8, volatile=False),
             result(4, 3, op="i_cmp", lhs=flag, rhs=dict(kind="int", ty=2, bits="0"), predicate="eq")],
             terminator=dict(op="branch", condition=predicate, on_true=2, on_false=1)),
        dict(id=1, instructions=[field(5, 216), call(2, [dict(kind="int", ty=2, bits="2"), address,
             dict(kind="null", ty=0)])], terminator=dict(op="jump", target=2)),
        dict(id=2, instructions=[result(7, 2, op="integer_min_max", kind="umax", lhs=val,
             rhs=dict(kind="int", ty=2, bits="1")), call(3, [env, converted])],
             terminator=dict(op="unreachable"))]
    return module, dict(consumed_llvm=dict(sha256="a"*64))


class RestoreTests(unittest.TestCase):
    def test_unsigned_result_uses_sign_extended_argument(self):
        self.assertTrue({0, -1, -2, -(1 << 31), (1 << 31)-1}.issubset(r.VALUES))
        for val in (*r.VALUES, -4096, 65537):
            with self.subTest(val=val):
                case = r.result_case(val)
                expected = 1 if val == 0 else val
                self.assertEqual(case["expected_i32"], expected)
                self.assertEqual(case["umax_u32"], int.from_bytes(expected.to_bytes(4, "little", signed=True), "little"))
                for register in ("x10", "x11"):
                    self.assertEqual(bytes.fromhex(case[register]), expected.to_bytes(8, "big", signed=True))
        for invalid in (False, 1.0, "0", 1 << 31, -(1 << 31)-1):
            with self.assertRaises(ValueError):
                r.result_case(invalid)

    def test_noreturn_owner_and_mask_flow(self):
        module, unit = c_inputs()
        owner, _, mask, decl, _ = module["functions"]
        start, signal, final = owner["blocks"]
        maximum, call = [row["operation"] for row in final["instructions"]]
        # Only omit the separately hash-pinned long CPU feature string here.
        with patch.object(e.jump, "cross_signal_cpu"):
            self.assertEqual(r.c_owner(module, unit)["param_attributes"], [[], ["signext"]])
            for record, key, wrong in [
                    (decl, "visibility", "default"), (owner, "control_effects", {}), (mask, "name", "changed"),
                    (owner["signature"], "param_attributes", [[], []]), (module["aliases"][1], "linkage", "external"),
                    (start["terminator"], "on_true", 1), (start["instructions"][2]["operation"], "volatile", True),
                    (signal["instructions"][0]["operation"]["offset"], "bits", "208"),
                    (signal["instructions"][1]["operation"]["args"][0], "bits", "1"),
                    (maximum, "kind", "smax"), (maximum["rhs"], "bits", "0"),
                    (call, "control_effects", {}), (call["args"][1], "id", 1), (call["callee"], "name", "longjmp"),
                    (final["terminator"], "op", "return"), (unit["consumed_llvm"], "sha256", "0"*64)]:
                with self.subTest(field=key), patch.dict(record, {key: wrong}), self.assertRaises(ValueError):
                    r.c_owner(module, unit)

    def test_pairs_both_directions_with_the_restore_interface(self):
        _, report = e.sibling("test_rv64_save_edge").save()
        interface = e.pair.restore.interface()
        stores = report["instructions"][3:-1]
        loads = [dict(record=114+i, primitives=5,
                      decoded=dict(operation="load", base=row["decoded"]["base"],
                                   dst=row["decoded"]["src"], displacement=i*8))
                 for i, row in enumerate(stores)]
        self.assertEqual(len(r.register_slots(stores, loads, interface)), 26)
        for record, field, wrong in [
                (loads[13], "record", 126), (stores[0], "primitives", 0),
                (stores[1]["decoded"], "offset", 16), (loads[-1]["decoded"], "displacement", 208),
                (loads[0]["decoded"], "dst", loads[1]["decoded"]["dst"]),
                (stores[2]["decoded"], "base", stores[2]["decoded"]["src"])]:
            with self.subTest(field=field), patch.dict(record, {field: wrong}), self.assertRaises(ValueError):
                r.register_slots(stores, loads, interface)
        # Even simultaneous bank substitutions must fail against the declared interface.
        stores[14]["decoded"]["src"] = loads[14]["decoded"]["dst"] = stores[1]["decoded"]["src"]
        with self.assertRaises(ValueError):
            r.register_slots(stores, loads, interface)

    def test_reject_non_rv_restore_selection(self):
        for key, name in (("aarch64-aapcs64", "longjmp"), ("riscv64-lp64d", "../sigjmp")):
            with self.assertRaisesRegex(ValueError, "unsupported jump action"):
                r.signal.c_inputs(None, None, None, key, name=name)

    def test_restore_failure_clears_both_statuses(self):
        with tempfile.TemporaryDirectory() as root:
            parent, out = Path(root), Path(root) / "out"
            source = parent / "held" / "input.json"
            source.parent.mkdir()
            source.write_text("{}")
            args = ["edge", "--pair", str(source), "--pair-sha256", "0"*64, "--jumps", str(source),
                    "--jumps-sha256", "1"*64, "--output", str(out), "--with-restore"]
            std = io.StringIO()
            with patch.object(sys, "argv", args), redirect_stdout(std):
                self.assertEqual(e.main(), 1)
            full = json.loads((out / "edge.json").read_bytes())
            self.assertEqual(full["schema"], "ostadix.rv64-save-restore-edges/v1")
            for record in (full, json.loads(std.getvalue())):
                self.assertEqual(record["status"], "FAILED")
                self.assertTrue(record["failures"])
                self.assertNotIn("edge", record)
                self.assertNotIn("restore_edge", record)
                for flag in ("static_interface_checked", "restore_interface_checked", *e.GATES):
                    self.assertIs(record[flag], False)


if __name__ == "__main__":
    unittest.main()
