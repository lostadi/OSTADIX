"""Small synthetic consistency checks. No native compiler or Linux execution."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("process_check", Path(__file__).with_name("check.py"))
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


def sample(root, isa, change):
    """Rebuild the surrounding receipts even for altered inputs, so tests reach the inner checks."""
    source, lowered = root / "sources", root / "reopened/lowered"
    target = dict(triple=isa + "-unknown-linux-musl", linux_syscall_profile="linux_user_raw_v1", data_layout="layout")
    uid, group, thread = ("102", "231", "60") if isa == "x86_64" else ("174", "94", "93")
    sites = {"getuid": [(0, 0, uid, 0)], "_Exit": [(0, 1, group, 1), (1, 0, thread, 1)]}
    capture = dict(schema="ocore-runtime-capture-v1", name="musl", source=dict(path=str(source)), units=[],
                   lowering_unit_ids=["1", "0"], capture_complete=True, unit_inventory_complete=True,
                   unit_roles_complete=True, failed_required_units=[], issues=[])
    record = dict(name="musl", unit_ids=["0", "1"])
    component = dict(name="musl", units=[])
    interfaces = []
    inventory = dict(platform_resource_closure_complete=False, required_platform_interfaces=interfaces)
    modules = dict(format="ocore-native-module-set-v1", name="musl", target=target,
                   components=[record], modules=[], symbol_inventory=inventory)
    packet = dict(format="ocore-native-source-group-v1", root="musl", components=[component], module_set=modules)
    admission = dict(schema="ocore-source-group-readmission-v1", units=[], issues=[], runtime_complete=False,
                     original_checkout_build_reverified=False, platform_resource_closure_complete=False,
                     native_execution_qualified=False, artifact_complete=False, included_original_ir_body_consistency=True,
                     required_platform_interfaces=interfaces)
    coverage = dict(schema="ocore-runtime-lowering-v1", architecture=isa, output_kind="obj", units=[], issues=[],
                    symbol_inventory=inventory, unit_lowering_complete=True, lowering_complete=True, link_performed=False,
                    dependency_closure_complete=False, native_execution_qualified=False, artifact_complete=False,
                    runtime_complete=False)
    for i, (name, rel) in enumerate(check.UNITS.items()):
        key, src = str(i), source / rel
        src.parent.mkdir(parents=True)
        src.write_text(name)
        llvm = src.with_suffix(".ll")
        llvm.write_text("LLVM " + name)
        ir = dict(check.info(llvm), target_triple=target["triple"], data_layout=target["data_layout"])
        capture["units"].append(dict(id=key, source=check.info(src), ir=ir, replay_exit_code=0,
                                     producer="clang-llvm-v1", kind="clang"))
        component["units"].insert(0, dict(id=key, input=ir, original_ir_hex=llvm.read_bytes().hex()))
        preservation = dict(source=ir, mappings=dict(functions=[name]))
        admission["units"].insert(0, dict(component="musl", id=key, fresh_typed_import_match=True,
            source_inventory=dict(preservation=preservation), metadata_diagnostics=dict(validated=True,
            input_sha256=ir["sha256"])))
        interface = dict(schema="ocore.linux-provider-requirement/v1", profile="linux_user_raw_v1",
                         architecture=isa, execution_environment="linux_compatible_user_process_v1",
                         privilege="user_mode_only", sites=[])
        interfaces.append(dict(module=json.dumps(["musl", key]), interface=interface))
        blocks = []
        for block, index, number, arity in sites[name]:
            interface["sites"].append(dict(function=name, block=block, instruction=index,
                                           constant_number=number, arity=arity))
            op = dict(op="linux_syscall", number=dict(bits=number), arguments=[{}]*arity)
            instructions = [dict(operation=dict(op="cast"))]*index + [dict(operation=op)]
            blocks.append(dict(id=block, instructions=instructions))
        body = dict(functions=[dict(name=name, blocks=blocks)], provenance=dict(input_sha256=ir["sha256"]),
                    target=target)
        path = lowered / f"unit-{1-i:06}" / "module.native-ir.json"
        path.parent.mkdir(parents=True)
        check.save(path, body)
        obj = path.with_name("module.o")
        obj.write_text("object " + name)
        modules["modules"].append(dict(component="musl", unit_id=key, native_ir=path.read_text(),
                                       sha256=check.info(path)["sha256"]))
        coverage["units"].insert(0, dict(component="musl", unit_id=key, verified=True, lowered=True,
            module=check.pin(path), object=check.info(obj), object_inventory=dict(platform_resource_closure_complete=False,
            required_platform_interfaces=[interface], definitions=[dict(name=name)])))
    change(capture, packet, admission, coverage, lowered)
    component["capture_json"] = json.dumps(capture)
    component["capture_sha256"] = record["capture_sha256"] = hashlib.sha256(component["capture_json"].encode()).hexdigest()
    check.save(lowered / "runtime.native-ir.json", modules)
    coverage["input_sha256"] = check.info(lowered / "runtime.native-ir.json")["sha256"]
    check.save(lowered / "coverage.json", coverage)
    path = lowered.parent / "source-group.native-ir.json"
    check.save(path, packet)
    admission["source_group_sha256"] = check.info(path)["sha256"]
    return check.check_units(isa, source, capture, packet, admission, lowered)


class CheckProcess(unittest.TestCase):
    def test_identity_not_array_or_directory_order(self):
        for isa in ("x86_64", "aarch64", "riscv64"):
            with self.subTest(isa=isa), tempfile.TemporaryDirectory() as temp:
                originals, products = sample(Path(temp), isa, lambda *args: None)
                for name in ("getuid", "_Exit"):
                    self.assertEqual(Path(originals[name]["path"]).read_text(), "LLVM " + name)
                    self.assertEqual(Path(products[name]["owned"]["path"]).read_text(), "object " + name)

    def reject(self, *changes):
        for change in changes:
            with self.subTest(line=change.__code__.co_firstlineno), tempfile.TemporaryDirectory() as temp:
                with self.assertRaises(ValueError):
                    sample(Path(temp), "x86_64", change)

    def test_incomplete_or_crossed_unit_evidence(self):
        self.reject(lambda c, p, a, o, d: c["units"].pop(),
                    lambda c, p, a, o, d: p["components"][0]["units"].pop(),
                    lambda c, p, a, o, d: p["module_set"]["modules"].pop(),
                    lambda c, p, a, o, d: a["units"].pop(),
                    lambda c, p, a, o, d: o["units"][0].update(unit_id="0"),
                    lambda c, p, a, o, d: a["units"][0].update(fresh_typed_import_match=False),
                    lambda c, p, a, o, d: c["units"][0].update(replay_exit_code=False),
                    lambda c, p, a, o, d: p.update(root="other"),
                    lambda c, p, a, o, d: a.update(runtime_complete=True))

    def test_rejects_changed_bytes_and_receipts(self):
        def stale_body(c, p, a, o, d):
            row = p["module_set"]["modules"][0]
            body = json.loads(row["native_ir"])
            body["functions"][0]["blocks"] = []
            row["native_ir"] = json.dumps(body)
            row["sha256"] = hashlib.sha256(row["native_ir"].encode()).hexdigest()

        self.reject(stale_body, lambda c, p, a, o, d: Path(c["units"][0]["source"]["path"]).write_text("other"),
                    lambda c, p, a, o, d: p["components"][0]["units"][0].update(original_ir_hex="00"),
                    lambda c, p, a, o, d: (d / "unit-000001/module.o").write_bytes(b"wrong"),
                    lambda c, p, a, o, d: o["units"][0].update(object=o["units"][1]["object"]))

    def test_linux_requirements_even_when_reports_agree(self):
        for update in (dict(arity=False), dict(block=1), dict(instruction=1), dict(constant_number="174")):
            self.reject(lambda c, p, a, o, d: a["required_platform_interfaces"][0]["interface"]["sites"][0].update(update))
        self.reject(lambda c, p, a, o, d: a["required_platform_interfaces"][0]["interface"].update(architecture="riscv64"),
                    lambda c, p, a, o, d: p["module_set"]["target"].update(triple="aarch64-unknown-linux-musl"),
                    lambda c, p, a, o, d: a["required_platform_interfaces"][1]["interface"]["sites"].pop())


if __name__ == "__main__":
    unittest.main()
