"""Small graph controls for the independent Lua nonlocal inventory checker."""
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("inventory", Path(__file__).with_name("test_nonlocal_inventory.py"))
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


def call(fn, instruction, target=None, symbol=None, effect=False):
    unit, index = target if target else (None, None)
    return dict(unit="m", site=dict(caller_function_index=fn, block=0, instruction=instruction,
                                     kind="call"), symbol=symbol,
                same_module_effective_returns_twice=effect,
                candidate_unit=unit, candidate_function_index=index)


class CallbackReferences(unittest.TestCase):
    def test_callback_origins_follow_formal_positions_and_operand_order(self):
        # These value IDs deliberately disagree with their formal positions.
        params = [dict(id=i, ty=0) for i in (7, 2, 0)]
        state, callback, userdata = [dict(kind="value", id=p["id"]) for p in params]
        check = inventory.callback_arguments
        self.assertEqual(check(params, [state, userdata]),
                         [dict(forwarded_parameter=0), dict(forwarded_parameter=2)])
        for args in ([userdata, state], [state], [state, state], [state, userdata, userdata],
                     [callback, userdata], [state, dict(kind="null", ty=0)],
                     [state, dict(userdata, id=False)], [state, dict(userdata, id=999)]):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, "callback"):
                check(params, args)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            check([params[0], params[1], params[0]], [state, userdata])

    def test_only_plain_receiver_calls_are_permitted(self):
        receiver = dict(kind="symbol", name="luaD_rawrunprotected", ty=0)
        call = dict(op="call", callee=receiver, args=[])
        module = dict(globals=[], functions=[dict(name="luaD_rawrunprotected", blocks=[call])])
        check = inventory.CallbackCheck.check_references
        check(module)
        for hidden in (receiver, dict(kind="block_address", function="luaD_pcall"),
                       dict(kind="pointer_to_integer", pointer=dict(receiver, kind="symbol_offset"))):
            call["args"] = [hidden]
            with self.subTest(hidden=hidden), self.assertRaisesRegex(ValueError, "exposed"):
                check(module)
        call["args"] = []
        for key in ("symbol", "relative_to"):
            module["globals"] = [dict(initializer=dict(relocations=[{key: "luaD_pcall"}]))]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "exposed"):
                check(module)


class PointerTransfers(unittest.TestCase):
    def test_fixed_scalar_transport_matches_callback_controls(self):
        for lane in inventory.LANES:
            for arity in (2, 3, 5):
                sig, digest = inventory.callback_abi(lane, arity)
                self.assertEqual(inventory.transfer_digest(lane, sig), digest)

    def test_cross_module_witness_and_unrelated_edges_are_both_required(self):
        types = [dict(kind="pointer", address_space=0), dict(kind="void")]
        sig = dict(abi="c", params=[0], result=1, variadic=False, return_storage=None,
                   param_attributes=[[]], result_attributes=[])

        abi = dict(target_cpu="x86-64", target_features="+sse,+sse2")

        def function(name, targets=(), defined=True):
            calls = [dict(operation=dict(op="call", callee=dict(kind="symbol", name=t),
                                         signature=sig, args=[dict(kind="value", id=8)])) for t in targets]
            return dict(name=name, entry=4 if defined else None, params=[dict(id=8, ty=0)],
                        linkage="external", visibility="hidden", signature=sig, source_abi=abi,
                        blocks=[dict(id=4, instructions=calls)] if defined else [])

        check = inventory.TransferCheck("x86_64-sysv")
        a = [function("root", ["via"]), function("via", defined=False), function("other", ["via"])]
        b = [function("via", ["luaD_throw"]), function("luaD_throw")]
        # Both the root and sink have an indirect call. The path search
        # stops at the sink, so only the root's call belongs to its exclusions.
        for f in (a[0], b[1]):
            f["blocks"][0]["instructions"].append(dict(operation=dict(
                op="call", callee=dict(kind="value", id=9), signature=sig, args=[dict(kind="value", id=8)])))
        check.collect("a", "a" * 64, dict(types=types, functions=a))
        check.collect("b", "b" * 64, dict(types=types, functions=b))
        first, optional, last = check.candidates()[0]
        args = ([first["caller"]], [dict(forwarded_parameter=0)], [])
        required = [first, last]
        complete = [first, optional, last]
        result, rows = check.check(complete, *args)
        self.assertEqual((rows, result["paths"][0]["hops"]), (complete, required))
        self.assertEqual((result["candidates"], result["reported"]), (3, 3))
        self.assertEqual([(row["caller"]["symbol"], row["reason"]) for row in result["excluded"]],
                         [("root", "indirect")])
        self.assertEqual(len(args[2]), 9)
        for wrong in (required, [optional, last], [first, optional], [last, first], [first, first, last],
                      [dict(first, from_parameter=False), last]):
            with self.subTest(rows=wrong), self.assertRaisesRegex(ValueError, "invalid or missing"):
                check.check(wrong, *args)
        # The same C signature and physical registers cannot excuse missing
        # or reordered source evidence on any participant in the direct edge.
        for f, replacement in ((a[0], None), (a[1], dict(abi, target_features="+sse2,+sse")),
                               (b[0], dict(abi, target_cpu="generic"))):
            f["source_abi"] = replacement
            changed = inventory.TransferCheck("x86_64-sysv")
            changed.collect("a", "a" * 64, dict(types=types, functions=a))
            changed.collect("b", "b" * 64, dict(types=types, functions=b))
            self.assertNotIn(first, changed.candidates()[0])
            with self.assertRaisesRegex(ValueError, "no direct pointer witness"):
                changed.check(required, *args)
            f["source_abi"] = abi
        # An unresolved local must never be satisfied by the external spelling.
        a[1]["linkage"] = "internal"
        local = inventory.TransferCheck("x86_64-sysv")
        local.collect("a", "a" * 64, dict(types=types, functions=a))
        local.collect("b", "b" * 64, dict(types=types, functions=b))
        self.assertEqual(local.candidates()[0], [last])


class DirectExposure(unittest.TestCase):
    def test_unused_declaration_and_definition_precedence(self):
        provider = ("m", 0, True, {"abi": "c"}, "external")
        declarations = [("unused", 7, "body", False, {"abi": "c"})]
        args = ({("m", "body"): provider}, declarations, {"body": provider},
                [call(0, 1, symbol="missing", effect=True)])
        paths, _ = inventory.exposure(*args)
        self.assertEqual(paths["conflicts"], [
            dict(unit="unused", function_index=7, symbol="body", declaration_returns_twice=False,
                 candidate_unit="m", candidate_function_index=0, candidate_returns_twice=True)])
        self.assertEqual(paths["witnesses"], [
            dict(unit="m", function_index=0, symbol="body", reason="definition",
                 distance=0, site=None, next_unit=None, next_function_index=None)])
        declarations[0][-1]["abi"] = "fast"
        with self.assertRaisesRegex(ValueError, "external declaration ABI"):
            inventory.exposure(*args)

    def test_first_effective_site_and_unbound_order(self):
        functions = {("m", "entry"): ("m", 0, False, {}, "internal")}
        calls = [call(0, 1), call(0, 3, symbol="save", effect=True),
                 call(0, 4, symbol="save", effect=True), call(0, 9)]
        paths, _ = inventory.exposure(functions, [], {}, calls)
        seed, = paths["witnesses"]
        self.assertEqual((seed["reason"], seed["site"]), ("site", calls[1]["site"]))
        self.assertEqual([row["site"] for row in paths["unbound_sites"]], [c["site"] for c in calls])
        self.assertEqual([row["reason"] for row in paths["unbound_sites"]],
                         ["indirect", "unresolved", "unresolved", "indirect"])
        self.assertEqual(paths["candidate_edge_count"], 0)
        self.assertFalse(paths["complete"])
        self.assertFalse(paths["admitted"])

    def test_cycles_and_source_order_among_shortest_paths(self):
        names = ["entry", "a", "b", "via", "x", "y"]
        functions = {("m", name): ("m", i, False, {}, "internal") for i, name in enumerate(names)}
        functions["n", "seed"] = ("n", 0, True, {}, "external")
        # The entry's first edge is longer. Its next two tie, with b first
        # in source order even though a has the smaller function index.
        calls = [call(0, 1, ("m", 3), "via"), call(0, 2, ("m", 2), "b"),
                 call(0, 3, ("m", 1), "a"), call(1, 0, ("m", 0), "entry"),
                 call(1, 1, ("n", 0), "seed"), call(2, 0, ("n", 0), "seed"),
                 call(3, 0, ("m", 1), "a"), call(4, 0, ("m", 5), "y"),
                 call(5, 0, ("m", 4), "x")]
        paths, alternatives = inventory.exposure(functions, [], {"seed": functions["n", "seed"]}, calls)
        self.assertEqual(paths["candidate_edge_count"], len(calls))
        self.assertEqual([(w["symbol"], w["distance"]) for w in paths["witnesses"]],
                         [("entry", 2), ("a", 1), ("b", 1), ("via", 2), ("seed", 0)])
        entry = paths["witnesses"][0]
        self.assertEqual((entry["site"], entry["next_function_index"]), (calls[1]["site"], 2))
        self.assertEqual(alternatives["later shortest path"]["site"], calls[2]["site"])
        self.assertEqual(alternatives["longer path"]["site"], calls[0]["site"])
