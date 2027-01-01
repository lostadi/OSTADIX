"""Regression controls over a real five-target pilot, retaining original files."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check
import portable
import trust


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.top = check.read(run / "inputs.json")
        cls.report = check.read(run / "report.json")
        cls.profile = check.run_profile(cls.top)
        cls.lane = check.read(run / "x86_64/inputs.json")
        cls.profiles = check.read(root)["profiles"]
        cls.abi = Path(cls.lane["receipts"]["roles.json"]["path"]).parent
        with (run / "x86_64/results.jsonl").open() as stream:
            units = list(map(json.loads, stream))
        cls.row = next(u for u in units if u["status"] == "VERIFIED")
        cls.asm = next(u for u in units if u["kind"] == "assembly")
        with (cls.abi / "sites.jsonl").open() as stream:
            cls.sites = {
                s["entry"]: s for s in map(json.loads, stream) if s["entry"] in (cls.asm["entry"], cls.row["entry"])
            }

    def test_direct_import_display_keeps_raw_argv_and_checks_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            alias = Path(tmp) / "python3"
            alias.symlink_to(sys.executable)
            raw = [str(alias), "-IB", "import.py"]
            pin = self.top["tools"][2]
            self.assertEqual(portable.display_argv("direct_import", raw, pin), ["$PYTHON", "-IB", "import.py"])
            self.assertEqual(raw[0], str(alias))
            self.assertEqual(portable.display_argv("import", raw, pin), raw)
            alias.unlink()
            alias.symlink_to(Path(__file__).resolve())
            with self.assertRaisesRegex(ValueError, "unexpected direct import interpreter"):
                portable.display_argv("direct_import", raw, pin)

    def test_meta(self):
        check.check_meta(self.top, self.report, run, True)
        with self.assertRaises(ValueError):
            check.check_meta(self.top, self.report, run, False)
        for change in [
            dict(status="GREEN"),
            dict(status="RED"),
            dict(runtime_accepted=True),
            dict(source_revision="fake"),
            dict(target_program_executed=True),
            dict(probe=False),
            dict(tools_stable=False),
            dict(counts={}),
            dict(units=0),
            dict(argv=[]),
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.check_meta(self.top, dict(self.report, **change), run, True)

    def test_lane(self):
        pin = self.profiles["x86_64"]
        llvm = self.top["tools"][1]
        check.check_lane_inputs(self.lane, "x86_64", pin, llvm)
        with self.assertRaisesRegex(ValueError, "untrusted LLVM"):
            check.check_lane_inputs(self.lane, "x86_64", pin, dict(llvm, sha256="0" * 64))
        for name in ["configure_ids", "failed_required_units", "counts", "original_inventory", "original_report"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                check.check_lane_inputs(dict(self.lane, **{name: None}), "x86_64", pin, llvm)
        for item in ["roles_sha256", "sites_sha256", "report_sha256", "proposed_inventory_sha256"]:
            with self.subTest(item=item), self.assertRaises(ValueError):
                check.check_lane_inputs(self.lane, "x86_64", dict(pin, **{item: "0" * 64}), llvm)

    def test_profile_is_explicit(self):
        for profile, key in check.PROFILE_FIELDS.items():
            flag = check.option(profile)
            record = {key: profile, "argv": ["reimport.py", flag, profile]}
            self.assertEqual(check.run_profile(record), profile)
            self.assertEqual(check.run_profile(dict(record, argv=[flag + "=" + profile])), profile)
            for argv in [[], [flag], [flag, "wrong"], [flag, profile, flag + "=" + profile]]:
                with self.assertRaises(ValueError):
                    check.run_profile(dict(record, argv=argv))
            with self.assertRaises(ValueError):
                check.run_profile(dict(argv=record["argv"]))
            row = {key: profile, "kind": "c"}
            if profile == check.ATOMIC:
                with self.assertRaises(ValueError):
                    check.unit_profile(row, "x86_64", profile)
                row["atomic_scan"] = {}
                for other in (check.SYSCALL, check.TLS):
                    with self.assertRaises(ValueError):
                        check.run_profile(dict(record, argv=[flag, profile, check.option(other), other]))
            self.assertEqual(check.unit_profile(row, "x86_64", profile), profile)
            for isa, item, selected in (
                ("x86_64", row, None),
                ("aarch64", {"kind": "c"}, profile),
                ("i686", row, profile),
                ("armv7", row, profile),
                ("unregistered", row, profile),
                ("x86_64", dict(row, kind="assembly"), profile),
            ):
                with self.assertRaises(ValueError):
                    check.unit_profile(item, isa, selected)
        mixed = dict(linux_syscall_profile=check.SYSCALL, tls_profile=check.TLS)
        with self.assertRaises(ValueError):
            check.run_profile(dict(mixed, argv=[
                "--tls-profile", check.TLS, "--linux-syscall-profile=" + check.SYSCALL
            ]))
        with self.assertRaises(ValueError):
            check.unit_profile(dict(mixed, kind="c"), "riscv64", check.TLS)

    def test_comparison_requires_the_same_tools_and_source(self):
        base = dict(self.top, probe=False)
        selected = self.profile or check.SYSCALL
        field = check.PROFILE_FIELDS[selected]
        flag = check.option(selected)
        base.pop(field, None)
        base["argv"] = [
            a for a in base["argv"] if a not in ("--probe", flag, selected, flag + "=" + selected)
        ]
        opt = {**base, field: selected, "argv": [*base["argv"], flag, selected]}
        check.compare_inputs(opt, base)
        for i in (0, 1, 2, 9, 13):
            tools = list(base["tools"])
            tools[i] = dict(tools[i], sha256="0" * 64)
            with self.subTest(tool=i), self.assertRaises(ValueError):
                check.compare_inputs(opt, dict(base, tools=tools))
        for option in ("--source", "--abi-dir"):
            argv = list(base["argv"])
            argv[argv.index(option) + 1] = "other"
            with self.assertRaises(ValueError):
                check.compare_inputs(opt, dict(base, argv=argv))
        with self.assertRaises(ValueError):
            check.compare_inputs(opt, dict(base, probe=True))

    def check_thread_reads(self, isa, lane):
        item = next(r for r in check.rows(lane / "results.jsonl") if r["source"] == "src/errno/__errno_location.c")
        self.assertEqual(item["status"], "VERIFIED")
        root = lane / item["entry"]
        module = check.read(root / "module.mir")
        receipt = check.read(root / "verification.json")
        digest = item["module"]["sha256"]
        check.check_target(module["target"], self.profile)
        check.check_verification(receipt, module, digest)
        (interface,) = receipt["required_platform_interfaces"]
        (site,) = interface["sites"]
        self.assertEqual(site, dict(site=dict(function="__errno_location", block=0, source_instruction=0), result=0))
        self.assertEqual(interface["location"], {"x86_64": "fs:0", "aarch64": "tpidr_el0", "riscv64": "tp"}[isa])
        self.assertEqual(interface["readable_self_word_bytes"], 8 if isa == "x86_64" else 0)
        self.assertIs(interface["stable_thread_pointer_required"], True)
        self.assertIs(interface["provider_qualified"], False)
        self.assertIs(receipt["platform_resource_closure_complete"], False)
        for field, altered in (
            ("tls_profile", "other"),
            ("architecture", "unsupported"),
            ("privilege", "kernel"),
            ("execution_environment", "other"),
            ("provider_qualified", True),
            ("stable_thread_pointer_required", False),
            ("readable_self_word_bytes", 1),
            ("location", "other"),
            ("sites", []),
            ("sites", [site, site]),
            ("sites", [dict(site, result=False)]),
            ("sites", [dict(site, site=dict(site["site"], source_instruction=1))]),
        ):
            mutant = dict(receipt, required_platform_interfaces=[dict(interface, **{field: altered})])
            with self.subTest(isa=isa, field=field), self.assertRaises(ValueError):
                check.check_verification(mutant, module, digest)
        for bad in (
            dict(receipt, platform_resource_closure_complete=True),
            {k: v for k, v in receipt.items() if k != "required_platform_interfaces"},
        ):
            with self.assertRaises(ValueError):
                check.check_verification(bad, module, digest)
        for change in (
            dict(tls_profile=None),
            dict(linux_syscall_profile="linux_user_raw_v1"),
            dict(triple="i686-unknown-linux-musl"),
        ):
            bad = dict(module, target=dict(module["target"], **change))
            with self.assertRaises(ValueError):
                check.thread_requirement(bad)
        function = next(fn for fn in module["functions"] if fn["name"] == "__errno_location")
        source = function["blocks"][0]["instructions"][0]["operation"]["source"]
        for key, value in [
            ("calling_convention", 7),
            ("site", dict(source["site"], function="other")),
            ("signature", dict(source["signature"], params=[0])),
        ]:
            original = source[key]
            source[key] = value
            with self.assertRaises(ValueError):
                check.thread_requirement(module)
            source[key] = original

    def test_fast_thread_reader_binding(self):
        signature = dict(abi="fastcc", variadic=False, params=[0], result=0)
        owner = dict(name="helper", signature=signature, linkage="internal", blocks=[])
        symbol = dict(kind="symbol", name="helper", ty=0)
        arg = dict(kind="value", id=1)
        direct = dict(op="call", callee=symbol, signature=signature, args=[arg])

        def verify(call, **changes):
            module = dict(
                functions=[owner, dict(blocks=[dict(instructions=[dict(operation=call)])])],
                aliases=[], globals=[], types=[dict(kind="pointer", address_space=0)],
            )
            check.check_fast_thread_reader(dict(module, **changes), owner)

        verify(direct)
        for change in (
            dict(op="invoke"),
            dict(callee=dict(symbol, kind="symbol_offset", addend=0)),
            dict(args=[symbol]),
            dict(args=[dict(kind="pointer_to_integer", pointer=symbol)]),
            dict(args=[dict(kind="block_address", function="helper", block=1)]),
            dict(signature=dict(signature, abi="c")),
            dict(signature=dict(signature, result=1)),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify(dict(direct, **change))
        with self.assertRaises(ValueError):
            verify(direct, aliases=[dict(aliasee="helper")])
        for relocation in (dict(symbol="helper"), dict(symbol="", block=dict(function="helper", block=1))):
            with self.assertRaises(ValueError):
                verify(direct, globals=[dict(initializer=dict(relocations=[relocation]))])
        for change in (
            dict(linkage="external"),
            dict(signature=dict(signature, abi="other")),
            dict(signature=dict(signature, variadic=True)),
        ):
            with self.assertRaises(ValueError):
                check.check_fast_thread_reader({}, dict(owner, **change))

    def check_atomic(self, isa, lane):
        rows = list(check.rows(lane / "results.jsonl"))
        summary = check.atomic_summary(rows)
        self.assertEqual(summary["c_modules"], 5)
        self.assertEqual(summary["llvm_atomic_instructions"], 0)
        self.assertIs(summary["concurrency_qualified"], False)
        spin = next(r for r in rows if r["source"] == "src/thread/pthread_spin_trylock.c")
        if isa == "x86_64":
            self.assertEqual(spin["status"], "VERIFIED")
            self.assertEqual(spin["preservation"]["status"], "MATCH")
            original = check.replay_inventory(check.read(spin["reader"]["artifact"]["path"]),
                                              Path(spin["ir"]["path"]), self.top["tools"][1])
            module = check.read(spin["module"]["path"])
            check.check_atomic_target(module, original)
            with self.assertRaises(ValueError):
                check.check_atomic_target(module)
            with self.assertRaises(ValueError):
                check.check_atomic_target(module, dict(original, x86_inline_atomics=[]))
            with self.assertRaises(ValueError):
                check.check_atomic_target(dict(module, atomic_sync_scopes=[]), original)
            cmpxchg, extract = next(f for f in module["functions"] if f["blocks"])["blocks"][0]["instructions"]
            self.assertEqual(cmpxchg["operation"]["op"], "atomic_compare_exchange")
            self.assertEqual(extract["operation"]["indices"], [0])
            for op, key, value in [(cmpxchg, "weak", True), (cmpxchg, "failure_ordering", "monotonic"),
                                   (extract, "indices", [1])]:
                before = op["operation"][key]
                op["operation"][key] = value
                with self.assertRaises(ValueError):
                    check.check_atomic_target(module, original)
                op["operation"][key] = before
        else:
            self.assertEqual(spin["status"], "IMPORT_REFUSED")
        self.assertGreater(spin["atomic_scan"]["calls"]["inline_assembly"], 0)
        item = next(r for r in rows if r["source"] == "src/stdlib/abs.c")
        pins = self.top["tools"]
        sites = Path(check.read(lane / "inputs.json")["receipts"]["sites.jsonl"]["path"])
        site = next(s for s in check.rows(sites) if s["entry"] == item["entry"])
        check.check_atomic_scan(item, site, pins[1])
        for change in [dict(llvm_atomic_instructions=[{"opcode": 55}]), dict(calls={}), dict(qualified=True)]:
            bad = dict(item, atomic_scan=dict(item["atomic_scan"], **change))
            with self.assertRaises(ValueError):
                check.check_atomic_scan(bad, site, pins[1])
        if isa not in check.LOCATIONS:
            self.assertNotIn("atomic_profile", item)
            return
        module = check.read(item["module"]["path"])
        receipt = check.read(item["receipt"]["path"])
        check.check_atomic_target(module)
        digest = item["module"]["sha256"]
        check.check_verification(receipt, module, digest)
        for change in [dict(atomic_profile=None), dict(atomic_profile=check.ATOMIC),
                       dict(linux_syscall_profile="linux_user_raw_v1"), dict(pointer_bits=32),
                       dict(pointer_bits=64.0), dict(unknown_profile="rogue"), dict(data_layout="E-i8:8"),
                       dict(strict_fp_profile="scalar_dynamic_mul_v1"),
                       dict(wide_volatile_profile="ordinary_ram_split_v1"), dict(abi="ilp32"),
                       dict(tls_profile="linux_elf_static_nonpreemptive_v1")]:
            target = dict(module["target"], **change)
            with self.assertRaises(ValueError):
                check.check_atomic_target(dict(module, target=target))
            with self.assertRaises(ValueError):
                check.check_verification(dict(receipt, target=target), module, digest)
        with self.assertRaises(ValueError):
            check.check_atomic_target(dict(module, atomic_sync_scopes=[dict(id=1, name=[])]))
        with self.assertRaises(ValueError):
            check.check_verification(dict(receipt, concurrency_qualified=True), module, digest)
        fn = next(fn for fn in module["functions"] if fn["blocks"])
        fn["blocks"][0]["instructions"].append({"operation": {"op": "atomic_fence"}})
        with self.assertRaises(ValueError):
            check.check_atomic_target(module)

    def test_platform_obligations(self):
        if self.profile == check.ATOMIC:
            for isa in check.PROFILES:
                self.check_atomic(isa, run / isa)
            return
        for isa in ("x86_64", "aarch64", "riscv64"):
            lane = run / isa
            if self.profile == check.TLS:
                self.check_thread_reads(isa, lane)
                continue
            if self.profile:
                item = next(r for r in check.rows(lane / "results.jsonl") if r["source"] == "src/stat/umask.c")
                self.assertEqual(item["status"], "VERIFIED")
                root = lane / item["entry"]
            else:
                item = self.row
                root = run / "x86_64" / item["entry"]
            module = check.read(root / "module.mir")
            receipt = check.read(root / "verification.json")
            digest = item["module"]["sha256"]
            check.check_verification(receipt, module, digest)
            if not self.profile:
                with self.assertRaises(ValueError):
                    check.check_verification(dict(receipt, required_platform_interfaces=[]), module, digest)
                break
            (interface,) = receipt["required_platform_interfaces"]
            (site,) = interface["sites"]
            self.assertFalse(receipt["platform_resource_closure_complete"])
            self.assertEqual(interface["architecture"], isa)
            self.assertEqual(site["function"], "umask")
            self.assertEqual(site["arity"], 1)
            self.assertIsInstance(site["constant_number"], str)
            for field, altered in (
                ("profile", "linux-user-raw-v1"),
                ("architecture", "unsupported"),
                ("privilege", "kernel"),
                ("execution_environment", "other"),
                ("sites", []),
                ("sites", [dict(site, constant_number=None)]),
                ("sites", [dict(site, arity=True)]),
                ("sites", [dict(site, block=77)]),
                ("sites", [dict(site, instruction=77)]),
            ):
                mutant = dict(receipt, required_platform_interfaces=[dict(interface, **{field: altered})])
                with self.subTest(isa=isa, field=field), self.assertRaises(ValueError):
                    check.check_verification(mutant, module, digest)
            target = dict(receipt["target"])
            del target["linux_syscall_profile"]
            for bad in (
                dict(receipt, target=target),
                dict(receipt, platform_resource_closure_complete=True),
                {k: v for k, v in receipt.items() if k != "required_platform_interfaces"},
            ):
                with self.assertRaises(ValueError):
                    check.check_verification(bad, module, digest)
            # A dynamic syscall number has no claimed constant.
            function = next(fn for fn in module["functions"] if fn["name"] == "umask")
            op = function["blocks"][0]["instructions"][site["instruction"]]["operation"]
            op["number"] = {"kind": "int", "bits": None}
            with self.assertRaises(ValueError):
                check.syscall_requirement(module)
            op["number"] = {"kind": "value", "id": 0}
            self.assertIsNone(check.syscall_requirement(module)["sites"][0]["constant_number"])
            with self.assertRaises(ValueError):
                check.check_verification(receipt, module, digest)

    def test_pilot(self):
        with (run / "x86_64/results.jsonl").open() as stream:
            sites = {r["entry"]: r for r in map(json.loads, stream)}
        self.assertEqual(check.pilot_set(sites, self.profile), set(sites))
        sites[self.row["entry"]]["source"] = "unrelated.c"
        with self.assertRaises(ValueError):
            check.pilot_set(sites, self.profile)

    def test_preservation_and_receipt(self):
        if self.profile in (check.TLS, check.ATOMIC):
            lane = run / "x86_64"
            item = next(r for r in check.rows(lane / "results.jsonl") if r["source"] == "src/stdio/fopencookie.c")
            root = lane / item["entry"]
            self.assertEqual(item["status"], "VERIFIED")
            self.assertEqual(item["preservation"]["status"], "MATCH")
            inventory = check.replay_inventory(
                check.read(root / "inventory.json"), Path(item["ir"]["path"]), self.top["tools"][1]
            )
            module = check.read(root / "module.mir")
            check.check_preservation(check.read(root / "proof.json"), inventory, module)
            self.assertEqual(module["target"]["strict_fp_profile"], "integer_only_v1")
            self.assertEqual(module["target"][check.PROFILE_FIELDS[self.profile]], self.profile.replace("-", "_"))
            # Preserve exact refusal checks on a mixed-profile control.
            mixed = dict(module, target=dict(module["target"], atomic_profile="coherent_ram_v1",
                                             tls_profile="linux_elf_static_nonpreemptive_v1"))
            refusal = dict(status="REFUSED", error_type="InventoryMismatch", diagnostic="unexpected byval target profile")
            with self.assertRaisesRegex(ValueError, "was not reproduced"):
                check.replay_preservation_refusal(refusal, inventory, module)
            check.replay_preservation_refusal(refusal, inventory, mixed)
            for change in [dict(diagnostic="other"), dict(status="ERROR"), dict(error_type="KeyError")]:
                with self.assertRaises(ValueError):
                    check.replay_preservation_refusal(dict(refusal, **change), inventory, mixed)
        root = run / "x86_64" / self.row["entry"]
        proof = check.read(root / "proof.json")
        inventory = check.replay_inventory(
            check.read(root / "inventory.json"), Path(self.row["ir"]["path"]), self.top["tools"][1]
        )
        receipt = check.read(root / "verification.json")
        module = check.read(root / "module.mir")
        digest = self.row["module"]["sha256"]
        check.check_preservation(proof, inventory, module)
        with self.assertRaisesRegex(ValueError, "was not reproduced"):
            check.replay_preservation_refusal(dict(status="REFUSED"), inventory, module)
        check.check_verification(receipt, module, digest)
        for change in [
            dict(schema="false"),
            dict(other_abi_storage_metadata_semantics_qualified=True),
            dict(ordinary_direct_call_extension_accounting=False),
            dict(mappings={}),
            dict(counts={}),
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.check_preservation(dict(proof, **change), inventory, module)
        with self.assertRaises(check.independent.InventoryMismatch):
            check.check_preservation(proof, dict(inventory, functions={}), module)
        for change in [
            dict(verifier="fake"),
            dict(target={}),
            dict(functions=[]),
            dict(global_count=777),
            dict(format="other"),
            dict(verified=1),
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.check_verification(dict(receipt, **change), module, digest)

    def test_object(self):
        failed = dict(self.row, object={"exit_code": 137})
        with self.assertRaises(ValueError):
            check.object_status(failed, None)
        del failed["object_artifact"]
        self.assertEqual(check.object_status(failed, None), "OBJECT_REFUSED")
        self.assertEqual(check.object_status(self.asm, None), "NOT_ATTEMPTED")
        with self.assertRaises(ValueError):
            check.object_status(self.row, None)
        self.assertEqual(check.object_status(self.row, self.row["object_artifact"]), "ELF_CHECKED")

    def test_elf(self):
        target = {
            "target": "x86_64-unknown-none",
            "native_target": check.read(self.row["module"]["path"])["target"],
        }
        path = Path(self.row["object_artifact"]["path"])
        check.check_runtime.check_diagnostic_object(path, target)
        original = path.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            test = Path(tmp) / "module.o"
            for change in [
                original[:12],
                original[:18] + b"\xb7\0" + original[20:],
                original[:60] + b"\0\0" + original[62:],
            ]:
                test.write_bytes(change)
                with self.assertRaises(check.check_runtime.Unmet):
                    check.check_runtime.check_diagnostic_object(test, target)

    def test_input(self):
        for row in (self.row, self.asm):
            site = self.sites[row["entry"]]
            check.identity_check(row, site, "x86_64")
            for change in [
                dict(isa="aarch64"),
                dict(source="fake"),
                dict(entry="unknown"),
                dict(abi_row_sha256="0" * 64),
                dict(runtime_accepted=True),
                dict(event_sha256="0" * 64),
                dict(ir={}),
            ]:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    check.identity_check(dict(row, **change), site, "x86_64")

    def test_stage(self):
        cmd = self.row["verification"]
        base = run / "x86_64" / self.row["entry"]
        for change in [dict(exit_code=1), dict(argv=cmd["argv"] + ["--extra"]), dict(stderr={})]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.attest_stage(
                    dict(self.row, verification=dict(cmd, **change)),
                    base,
                    "verification",
                    "verify",
                    cmd["argv"],
                    cmd["cwd"],
                    {0, 1},
                )

    def test_probe_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in ["report.json", "proposed-inventory.json", "sites.jsonl"]:
                (folder / name).symlink_to(self.abi / name)
            proof = check.read(self.abi / "roles.json")
            pin = check.info(folder / "proposed-inventory.json")
            original = proof["proposed_inventory"]["path"]

            def save():
                raw = json.dumps(proof, sort_keys=True, indent=2) + "\n"
                (folder / "roles.json").write_text(raw.replace(original, pin["path"]))

            save()
            self.assertEqual(
                trust.role_proof("x86_64", folder, diagnostic)["canonical_roles_sha256"],
                self.profiles["x86_64"]["canonical_roles_sha256"],
            )
            (folder / "roles.json").write_text('{"partition":{},' + (folder / "roles.json").read_text()[1:])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                trust.role_proof("x86_64", folder, diagnostic)
            proof["partition"]["non_lowering_units"][0]["evidence"]["artifacts"][0]["sha256"] = "0" * 64
            save()
            with self.assertRaisesRegex(ValueError, "complete role diagnostic differs"):
                trust.role_proof("x86_64", folder, diagnostic)


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit("usage: controls.py PILOT TRUST X86_DIAGNOSTIC [-v]")
    run, root, diagnostic = (Path(v).resolve() for v in sys.argv[1:4])
    unittest.main(argv=sys.argv[:1] + sys.argv[4:])
