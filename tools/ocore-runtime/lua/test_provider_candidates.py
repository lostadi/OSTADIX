"""Report-shape tests for the Lua checker. No original sources or compiler run."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("provider", Path(__file__).with_name("test_provider_stage.py"))
provider = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provider)


def sample():
    blocked = dict(admitted=False, provider_qualified=False, control_closure_complete=False)
    capture = dict(name="original", units=[])
    units, modules, members = [], [], []
    target = {"isa": "fixture"}
    for ordinal in range(34):
        name = str(ordinal)
        sha = f"{ordinal:064x}"
        source = f"{ordinal + 34:064x}"
        capture["units"].append(dict(id=name, ir=dict(sha256=source)))
        shared = dict(module_file_sha256=sha, has_nonlocal_effects=ordinal == 0,
                      call_site_count=2 if ordinal == 0 else 0, unresolved_call_site_count=2 if ordinal == 0 else 0)
        requirements = dict(unit_id=name, source_target=target, input_sha256=source,
                            library_exposure_admitted=False, provider_qualified=False, **shared)
        units.append(dict(module=dict(target=target, sha256=sha), nonlocal_control_requirements=requirements))
        modules.append(dict(unit=f'["original","{name}"]', **shared))
        members.append(dict(unit=f'["lua","{name}"]', component="lua", source_id=name,
                            pending_control=ordinal == 0, input_sha256=source, module_file_sha256=sha))

    def detail(rows):
        src, dest = rows[0]["unit"], rows[1]["unit"]
        calls = [dict(unit=src, symbol=symbol, candidate_unit=None, candidate_function_index=None,
                      candidate_returns_twice=None, same_module_effective_returns_twice=symbol == "_setjmp")
                 for symbol in ("_setjmp", "_longjmp")]
        exposure = dict(witnesses=[dict(unit=src, next_unit=dest)], unbound_sites=calls,
                        complete=False, admitted=False, conflicts=[], candidate_edge_count=0)
        callbacks = dict(schema="ocore-native-nonlocal-callback-bindings-v1", supplied_modules_intact=True,
                         ordered_module_identities_sha256=provider.control.callback_digest(
                             [[row["unit"], row["module_file_sha256"]] for row in rows]),
                         sites=[dict(unit=src, candidate_unit=dest)], pointer_transfers=[dict(unit=dest)], **blocked)
        return dict(calls=calls, exposure=exposure, callbacks=callbacks, module_count=34, call_site_count=2,
                    source_inventory_complete=True, failures=[], **blocked)

    local = detail(modules)
    coverage = dict(units=units, nonlocal_callback_bindings=local.pop("callbacks"),
                    nonlocal_control_inventory=dict(schema="ocore-native-nonlocal-control-inventory-v1",
                                                    provider_admission_complete=False, modules=modules,
                                                    unresolved_call_site_count=2, **local))
    group = dict(schema="ocore-native-group-control-candidates-v1", scope="test", target=target,
                 modules=members, **detail(members))
    return group, capture, coverage, "0"


class ProviderCandidates(unittest.TestCase):
    def test_group_translation_and_controls_leave_original_report_intact(self):
        args = sample()
        original = deepcopy(args)
        result = provider.group_candidates(*args)
        self.assertEqual(len(set(result["controls_rejected"])), 15)
        self.assertEqual(result["unbound_sites"], 2)
        self.assertFalse(result["admitted"])
        self.assertEqual(args, original)

    def test_missing_inventory_cannot_carry_candidates(self):
        self.assertIsNone(provider.candidates({}, True))
        with self.assertRaisesRegex(ValueError, "without an original inventory"):
            provider.candidates({"nonlocal_control_candidates": None}, True)
        with self.assertRaisesRegex(ValueError, "missing group"):
            provider.candidates({}, False)

    def test_false_is_not_an_integer(self):
        args = sample()
        args[0]["admitted"] = 0
        with self.assertRaisesRegex(ValueError, "differ in admitted"):
            provider.group_candidates(*args)

    def test_nested_witnesses_must_use_plan_component_ids(self):
        args = sample()
        args[0]["exposure"]["witnesses"][0]["next_unit"] = '["original","1"]'
        with self.assertRaisesRegex(ValueError, "differ in exposure"):
            provider.group_candidates(*args)

    def test_consistent_but_invented_jump_definition_is_rejected(self):
        args = sample()
        for record in (args[0], args[2]["nonlocal_control_inventory"]):
            record["calls"][0]["candidate_unit"] = record["modules"][1]["unit"]
        with self.assertRaisesRegex(ValueError, "candidate_unit"):
            provider.group_candidates(*args)
