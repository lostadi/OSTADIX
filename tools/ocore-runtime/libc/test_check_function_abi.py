"""Regression controls for the independent, non-admitting ABI diagnostic."""
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_function_abi as abi


def signature(*args, cc=0, variadic=False, tail=()):
    return {"result": {"type": "void", "align": None}, "arguments": [*args, *tail],
            "fixed_count": len(args), "convention": cc, "variadic": variadic}


class Signatures(unittest.TestCase):
    def test_call_storage_and_variadic_asymmetry(self):
        pointer = {"type": {"pointer_address_space": 0}, "align": None}
        pair = {"type": {"struct": ["double", "double"]}, "allocation_bytes": 16, "abi_alignment": 4}
        call = signature(dict(pointer, sret=pair, align=4))
        self.assertEqual(abi.differing_fields(signature(pointer), call),
                         ["argument[0].align", "argument[0].sret"])
        self.assertEqual(abi.differing_fields(signature(variadic=True), signature()), ["variadic"])
        target = signature(pointer, variadic=True)
        tail = signature(pointer, variadic=True, tail=[{"type": "x86_fp80"}])
        self.assertFalse(abi.differing_fields(target, tail))
        self.assertEqual(len(tail["arguments"]), 2)
        self.assertEqual(abi.differing_fields(target, signature(pointer, cc=8)), ["convention", "variadic"])

    def test_original_attribute_slots_and_typed_payload(self):
        api = Mock()
        ids = {name: i for i, name in enumerate(sorted(abi.ABI | abi.OTHER), 1)}
        api.GetEnumAttributeKindForName.side_effect = lambda b, n: ids[b.decode()]
        api.GetTypeKind.side_effect = {1: 12, 2: 8}.__getitem__
        api.GetIntTypeWidth.return_value = 32
        api.GetPointerAddressSpace.return_value = 0
        api.GetCallSiteAttributeCount.return_value = 2
        api.GetAttributeCountAtIndex.return_value = 0

        def supply_attributes(owner, index, out):
            self.assertEqual((owner, index), (1, 2))
            out[0], out[1] = ids["byval"], ids["align"]

        api.GetCallSiteAttributes.side_effect = supply_attributes
        api.IsStringAttribute.return_value = False
        api.GetEnumAttributeKind.side_effect = lambda n: n
        api.IsTypeAttribute.side_effect = lambda n: n == ids["byval"]
        api.GetTypeAttributeValue.return_value = 2
        api.TypeIsSized.return_value = True
        api.ABISizeOfType.return_value = api.ABIAlignmentOfType.return_value = 4
        api.GetEnumAttributeValue.return_value = 8
        sites = abi.Sites(api, 123)
        self.assertEqual(sites.slot(1, 2, 1, False), {"type": {"pointer_address_space": 0}, "align": None})
        call = sites.slot(1, 2, 1, True)
        self.assertEqual(call["align"], 8)
        self.assertEqual(call["byval"], {"type": "i32", "allocation_bytes": 4, "abi_alignment": 4})
        api.TypeIsSized.return_value = False
        with self.assertRaisesRegex(ValueError, "unsized"):
            sites.slot(1, 2, 1, True)
        api.ABISizeOfType.assert_called_once_with(123, 2)

    def test_default_reader_record_is_unchanged(self):
        reader = object.__new__(abi.typed.Reader)
        reader.api = object()
        with patch.object(reader, "layout", return_value={"profile": 1}), \
                patch.object(abi.typed, "flags", return_value=[2]) as flags:
            self.assertEqual(reader.record(3, 4, "armv7", "x.c"), {"layout": {"profile": 1}, "flags": [2]})
            flags.assert_called_once_with(reader.api, 4, "armv7", "x.c")

    def test_failed_units_and_unsupported_sites_survive(self):
        ir = {"format": "llvm-text", "target_triple": abi.typed.TRIPLES["armv7"],
              "data_layout": abi.LAYOUTS["armv7"]}
        rows = [{"kind": "assembly", "unsupported": ["no IR"]},
                *({"kind": "c", "ir": ir, "source": n} for n in ("bad.c", "ok.c"))]
        sites = object.__new__(abi.Sites)
        with patch.object(sites, "signature", side_effect=[signature(cc=68), signature(), ValueError("type")]):
            fn = sites.site(1, "definition", function=0)
            asm = sites.site(2, "inline_assembly", opcode="call")
            bad = sites.site(3, "indirect", opcode="invoke")
        reader = Mock()
        reader.inspect.side_effect = [ValueError("stale"), {"functions": [fn], "calls": [asm, bad]}]
        stream = io.BytesIO()
        totals = abi.scan(reader, "armv7", rows, stream)
        assembly, failure, last = map(json.loads, stream.getvalue().splitlines())
        self.assertEqual(assembly["unsupported"], ["no IR"])
        self.assertEqual(failure["error"], "stale")
        self.assertEqual(last["functions"][0]["signature"]["convention"], 68)
        self.assertIn("unsupported", last["functions"][0])
        self.assertEqual(last["calls"][0]["unsupported"], "inline_assembly")
        self.assertEqual(last["calls"][1]["error"], "type")
        self.assertEqual(totals["errors"], 2)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            abi.check_counts(totals, {"production_c": 2, "blocked_assembly": 1})


class Receipts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_event_unit_and_partition_are_bound_together(self):
        source = self.root / "x.c"
        source.write_text("int x;")
        pin = abi.musl.info(source)
        unit = {"id": "a:0", "source": pin, "ir": {"path": str(self.root / "units/a/unit-0.ll")}}
        event = {"id": "a", "sources": [pin], "build_step": {"name": "build-original-libc"}, "units": [unit]}
        path = self.root / "events/a.json"
        abi.musl.write(path, event)
        journal = {path: abi.musl.info(path)["sha256"]}
        inv = self.root / "unit-inventory.json"
        abi.musl.write(inv, {"original_source_units": [{"id": "0", "source_kind": "c", "source": pin}],
                            "units": [{"id": "0", "invocation_ids": ["a"], "source": "x.c"}],
                            "observed_frontend_invocations": [{"entry": "0", "event": "a"}]})

        def load(ids):
            roles = {"original_inventory": abi.musl.info(inv), "partition": {"lowering_unit_ids": ids},
                     "assembly_failures": {}, "summary": {"production_c": len(ids), "blocked_assembly": 0}}
            return list(abi.read_originals(self.root, self.root, self.root, roles, journal))

        self.assertEqual(load(["a:0"])[0]["unit"], "a:0")
        for ids in ([], ["b:0"], ["a:0", "a:0"], ["a:0", "b:0"]):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                load(ids)
        abi.musl.write(path, dict(event, units=[dict(unit, id="b:0")]))
        with self.assertRaisesRegex(ValueError, "event changed"):
            load(["a:0"])
        journal[path] = abi.musl.info(path)["sha256"]
        with self.assertRaisesRegex(ValueError, "substituted"):
            load(["b:0"])


    def test_compare_rejects_rehashed_site_edits_and_probe_reclassification(self):
        current, prior = self.root / "current", self.root / "prior"
        pair = {"type": {"struct": ["double", "double"]}, "allocation_bytes": 16, "abi_alignment": 4}
        fn = signature({"type": "ptr", "byval": pair, "align": 4})

        def write(folder, sites, probe="x:0"):
            inventory = folder / "proposed-inventory.json"
            abi.musl.write(inventory, {"complete": True})
            pin = abi.musl.info(inventory)
            item = {"unit_id": probe, "evidence": {"inventory": pin}}
            abi.musl.write(folder / "roles.json", {"proposed_inventory": pin,
                           "partition": {"non_lowering_units": [item]}})
            rows = folder / "sites.jsonl"
            rows.write_bytes(abi.canonical(sites))
            abi.musl.write(folder / "report.json", {"sites_sha256": abi.musl.info(rows)["sha256"]})

        write(current, [fn])
        write(prior, [fn])
        abi.compare(current, prior)
        changed = copy.deepcopy(fn)
        changed["arguments"][0]["byval"]["type"]["struct"] = ["i64", "i64"]
        for variant in ([], [fn, fn], [changed], [dict(fn, convention=8)], [dict(fn, variadic=True)]):
            write(prior, variant)
            with self.assertRaisesRegex(ValueError, "sites.jsonl"):
                abi.compare(current, prior)
        write(prior, [fn], probe="y:0")
        with self.assertRaisesRegex(ValueError, "partition"):
            abi.compare(current, prior)
        write(prior, [fn])
        path = prior / "roles.json"
        path.write_text('{"partition": {},' + path.read_text()[1:])
        with self.assertRaisesRegex(ValueError, "serialization"):
            abi.compare(current, prior)


if __name__ == "__main__":
    unittest.main()
