"""Exercise the production configured-text inventory boundary without emitting machine code."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


def identity(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def syntax_selection(root, architecture, abi, code, filename):
    def hold(name, raw):
        (root / name).write_bytes(raw)
        return {"path": name, "identity": identity(raw)}

    profile = dict(architecture=architecture, abi=abi, address_bits=64, byte_order="little",
                   entry_stack_alignment=16, entry_stack_remainder=8 if architecture == "x86_64" else 0,
                   features=["user_register_bits"], cfi="no_cfi_declared")
    return dict(format="ocore-configured-assembly-syntax-selection-v1", owner=str(root),
                unit_id="first", profile=profile, configured=hold(filename, code),
                build_configuration=hold("flags", b"-O2"), frontend_event=hold("event", b"driver"))


class ConfiguredSyntax(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="selected syntax ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.compiler = Path(os.environ.get("OCORE_TEST_OCOREC") or os.environ.get("OCOREC_BIN")
                             or Path(__file__).resolve().parents[1] / "target/debug/ocorec").resolve(strict=True)

    def setup_input(self, architecture, abi, code):
        self.selection = syntax_selection(self.root, architecture, abi, code, "input.s")

    def invoke(self, target, *, pin=None, emit="assembly-syntax", status=1):
        raw = json.dumps(self.selection).encode()
        desc = self.root / "descriptor.json"
        desc.write_bytes(raw)
        out = self.root / (target + ".json")
        result = subprocess.run([self.compiler, self.root / "input.s", "--input-kind", "configured-assembly",
                                 "--assembly-selection", desc, "--assembly-selection-sha256", pin or sha256(raw).hexdigest(),
                                 "--emit", emit, "--target", target + "-unknown-none", "-o", out],
                                timeout=30, capture_output=True)
        self.assertEqual(result.returncode, status, result.stderr)
        return out

    def test_exact_bytes_and_diagnostic_flags_for_every_primary_target(self):
        for target, arch, abi, insn in [("riscv64", "rv64", "riscv_lp64d", b"addi a0,a0,1"),
                                        ("aarch64", "aarch64", "aapcs64", b"ret"),
                                        ("x86_64", "x86_64", "sysv_amd64", b"ret")]:
            with self.subTest(target=target):
                data = insn + b"\n"
                self.setup_input(arch, abi, data)
                out = self.invoke(target, status=0)
                report = json.loads(out.read_bytes())
                self.assertEqual(report["selection"], self.selection)
                self.assertEqual(report["inventory"], json.loads(report["syntax_inventory_json"]))
                self.assertEqual(report["selected_inventory"], identity(report["syntax_inventory_json"].encode()))
                self.assertEqual(report["inventory"]["source"]["decoded_assembly"], identity(data))
                self.assertIs(report["syntax_supported"], True)
                self.assertEqual(report["problems"], [])
                for key in ("original_source_authenticated", "selected_floor_authority_authenticated",
                            "original_unit_completeness_qualified", "instruction_semantics_lifted",
                            "machine_body_admitted", "provider_qualified", "native_qualified",
                            "runtime_qualified", "isa_equivalence_qualified"):
                    self.assertIs(report[key], False)
                self.invoke(target)
                self.assertEqual(json.loads(out.read_bytes()), report)

    def test_unsupported_middle_statement_survives(self):
        data = b"ret\nunknown_machine_operand x0\nret\n"
        self.setup_input("aarch64", "aapcs64", data)
        report = json.loads(self.invoke("aarch64").read_bytes())
        self.assertIs(report["syntax_supported"], False)
        records = report["inventory"]["records"]
        self.assertEqual(len(records), 3)
        index = report["problems"][0]["record"]
        self.assertEqual(index, 1)
        span = records[index]["span"]
        self.assertEqual(data[span["start"]:span["end"]], b"unknown_machine_operand x0")

    def test_wrong_input_isa_and_claims_fail_before_output(self):
        for item in ("event", "flags", "input.s"):
            self.setup_input("x86_64", "sysv_amd64", b"ret\n")
            (self.root / item).write_bytes(b"other")
            self.assertFalse(self.invoke("x86_64").exists())
        self.setup_input("x86_64", "sysv_amd64", b"ret\n")
        self.assertFalse(self.invoke("aarch64").exists())
        self.assertFalse(self.invoke("x86_64", pin="1" * 64).exists())
        for kind in ("asm", "machine-unit"):
            self.assertFalse(self.invoke("x86_64", emit=kind).exists())
        self.selection["native_qualified"] = True
        self.assertFalse(self.invoke("x86_64").exists())


ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return json.loads(path.read_bytes())


def file_identity(path):
    return identity(path.read_bytes())


def word(bank, **fields):
    return dict(register=dict(bank=bank, **fields), low_bit=0, bits=64)


def interface(arch):
    if arch == "x86_64":
        sp = word("x86_gpr", name="rsp")
        entry = [sp, word("x86_pc"), word("x86_gpr", name="rdi")]
        outputs = [sp, word("x86_gpr", name="rax")]
    elif arch == "aarch64":
        entry = [word("aarch64_gpr", index=i) for i in (0, 1, 30)]
        entry += [word("aarch64_sp"), word("aarch64_pc")]
        outputs = entry[:1]
    else:
        entry = [word("riscv_gpr", index=i) for i in (10, 1, 2)] + [word("riscv_pc")]
        outputs = entry[:1]
    return dict(entry=dict(policy="no_implicit_frame_or_scratch", initialized=entry,
                           memory="ordered_process_data" if arch == "x86_64" else "none"),
                exits=[dict(id=0, kind="ordinary_return", outputs=outputs, preserved=[])])


class AssemblyUnit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="configured assembly unit ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.owner = self.root / "input"
        self.owner.mkdir()
        self.compiler = os.getenv("OCORE_TEST_OCOREC") or os.getenv("OCOREC_BIN") or ROOT / "target/debug/ocorec"
        self.driver = os.getenv("OCORE_TEST_OLANGC") or os.getenv("OLANGC_BIN") or ROOT / "target/debug/olangc"
        self.recipe = self.root / "recipe.json"

    def replay(self, directory, target, emit="machine-unit", success=True):
        desc = directory / "selection.json"
        out = self.root / (directory.name + "-replay.json")
        out.unlink(missing_ok=True)
        result = subprocess.run([self.compiler, directory / "configured.s", "--input-kind", "configured-assembly",
                                 "--assembly-selection", desc, "--assembly-selection-sha256", file_identity(desc)["sha256"],
                                 "--target", target + "-unknown-none", "--emit", emit, "-o", out],
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
        if success:
            return read(out)

    def fixture(self, target="riscv64", arch="rv64", abi="riscv_lp64d", instructions="addi a0,a0,1\nret",
                symbols=("f",)):
        source = ".text\n"
        bodies = []
        for idx, name in enumerate(symbols):
            source += f".globl {name}\n.type {name},@function\n{name}:\n{instructions}\n"
            end = source.count("\n")
            bodies.append(dict(id=idx, symbol=name, record_ids=list(range(end - instructions.count("\n") - 2, end)),
                               interface=interface(arch)))
            source += f".size {name},.-{name}\n"
        desc = syntax_selection(self.owner, arch, abi, source.encode(), "configured.s")
        path = self.owner / "selection.json"
        path.write_text(json.dumps(desc), encoding="utf-8")
        selection = dict(path=path.name, identity=file_identity(path))
        syntax = self.replay(self.owner, target, "assembly-syntax")
        return dict(schema="ocore-native-assembly-unit-recipe-v1", selection=selection,
                    configured="configured.s", syntax_inventory=syntax["selected_inventory"],
                    sections="explicit", bodies=bodies)

    def lower(self, recipe, target="riscv64", *, name="output", kind="machine-unit", extra=(), status=0):
        self.recipe.write_text(json.dumps(recipe), encoding="utf-8")
        out = self.root / name
        proc = subprocess.run([self.driver, self.recipe, "--native-runtime", "--native-isa", target,
                               "--native-runtime-output", kind, "--native-runtime-source", self.owner,
                               "-o", out, *extra], capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, status, proc.stderr)
        if status and not (out / "report.json").exists():
            self.assertFalse((out / "machine-unit.json").exists())
            return
        report = read(out / "report.json")
        for flag in ("native_execution_qualified", "provider_qualified", "runtime_qualified",
                     "original_unit_completeness_qualified", "isa_equivalence_qualified"):
            self.assertIs(report[flag], False)
        if status:
            self.assertEqual(report["status"], "BLOCKED")
            self.assertTrue(report["failures"])
            self.assertFalse((out / "machine-unit.json").exists())
        else:
            self.assertEqual(report["status"], "RECONSTRUCTED")
            self.assertEqual(report["failures"], [])
        return out

    def test_reconstruct_and_replay_all_primary_targets(self):
        for params in (("riscv64", "rv64", "riscv_lp64d", "addi a0,a0,1\nret"),
                       ("aarch64", "aarch64", "aapcs64", "add x0,x0,x1\nret"),
                       ("x86_64", "x86_64", "sysv_amd64", "push %rdi\npop %rax\nretq")):
            target = params[0]
            with self.subTest(target=target):
                recipe = self.fixture(*params)
                out = self.lower(recipe, target, name=target)
                report = read(out / "report.json")
                replay = self.replay(out, target)
                self.assertEqual(report["verification"], replay["verification"])
                self.assertEqual(report["verification"]["checked_records"], len(read(out / "syntax.json")["records"]))
                self.assertEqual(report["artifact"]["identity"], file_identity(out / "machine-unit.json"))
                self.assertEqual(report["replay_selection"]["identity"], file_identity(out / "selection.json"))
                typed = read(out / "machine-unit.json")["typed_unit"]
                self.assertEqual(json.loads(bytes(typed["bytes"])), replay["unit"])
                (out / "body-0.json").write_text("{}", encoding="utf-8")
                self.replay(out, target, success=False)

    def test_every_body_and_record_is_required(self):
        recipe = self.fixture(symbols=("f", "cold"))
        out = self.lower(recipe)
        self.assertEqual(self.replay(out, "riscv64")["verification"]["checked_bodies"], 2)
        for i, mutate in enumerate((lambda x: x.pop(), lambda x: x[1]["record_ids"].pop(),
                                    lambda x: x[1]["record_ids"].reverse(),
                                    lambda x: x[1].update(id=0), lambda x: x[1].update(symbol="f"),
                                    lambda x: x[1]["interface"]["entry"].update(initialized=[]))):
            with self.subTest(case=i):
                bad = deepcopy(recipe)
                mutate(bad["bodies"])
                self.assertIsNotNone(self.lower(bad, name=f"bad-{i}", status=1))

    def test_reject_conflicts_and_altered_selections(self):
        recipe = self.fixture()
        for i, flags in enumerate((dict(kind="ir"), dict(extra=["--native-runtime-jobs", "2"]),
                                   dict(extra=["--native-runtime-dependency", "missing"]),
                                   dict(extra=["--native-runtime-cc", "missing"]))):
            with self.subTest(flags=flags):
                self.lower(recipe, name=f"conflict-{i}", status=1, **flags)
        for i, patch in enumerate((dict(configured="../input/configured.s"), dict(configured="event"),
                                   dict(syntax_inventory=file_identity(self.owner / "event")),
                                   dict(selection=dict(recipe["selection"], identity=file_identity(self.owner / "event"))))):
            with self.subTest(patch=patch):
                self.assertIsNotNone(self.lower(dict(recipe, **patch), name=f"altered-{i}", status=1))
        self.assertIsNotNone(self.lower(recipe, "aarch64", name="wrong-target", status=1))
        path = self.owner / "configured.s"
        path.write_bytes(path.read_bytes().replace(b",1", b",2"))
        self.assertIsNotNone(self.lower(recipe, name="changed", status=1))
        path.rename(self.owner / "other")
        (self.owner / "other").write_bytes((self.owner / "other").read_bytes().replace(b",2", b",1"))
        path.symlink_to("other")
        self.assertIsNotNone(self.lower(recipe, name="linked", status=1))

    def test_reject_wrong_abi_and_preserve_existing_output(self):
        recipe = self.fixture()
        path = self.owner / "selection.json"
        foreign = read(path)
        foreign["profile"]["abi"] = "aapcs64"
        path.write_text(json.dumps(foreign), encoding="utf-8")
        recipe["selection"]["identity"] = file_identity(path)
        out = self.lower(recipe, name="wrong-abi", status=1)
        self.assertIsNotNone(out)
        self.assertNotIn("records", read(out / "report.json"))
        marker = self.root / "output"
        marker.mkdir()
        (marker / "sentinel").write_bytes(b"intact")
        self.lower(self.fixture(), status=1)
        self.assertEqual((marker / "sentinel").read_bytes(), b"intact")
        self.assertFalse((marker / "report.json").exists())
        self.lower(self.fixture(), name="input/nested", status=1)
        self.assertFalse((self.owner / "nested").exists())

    def test_requested_gnu_object_never_falls_back_to_source_only(self):
        recipe = self.fixture()
        recipe["sections"] = "gnu-elf-text"
        # The source and ABI by themselves are valid for structural verification.
        self.lower(recipe)
        obj = self.root / "original.o"
        obj.write_bytes(b"invalid object")
        alias = self.root / "alias.o"
        alias.symlink_to(obj.name)
        selected = dict(path=str(obj), identity=file_identity(obj), symbol_table=18, symbol_index=55)
        for i, change in enumerate((dict(path=obj.name), dict(path=str(alias)),
                                    dict(identity=file_identity(self.owner / "flags")), {})):
            with self.subTest(change=change):
                bad = dict(recipe, gnu_rv64_object=dict(selected, **change))
                out = self.lower(bad, name=f"wrong-object-{i}", status=1)
                self.assertIsNotNone(out)
                report = read(out / "report.json")
                self.assertNotIn("gnu_rv64_object", report)
                if change:
                    self.assertNotIn("records", report)
                else:
                    self.assertIn("comparison failed", report["failures"][0])
        for i, invalid in enumerate((None, {}, dict(selected, linked=True))):
            with self.subTest(invalid=invalid):
                self.assertIsNone(self.lower(dict(recipe, gnu_rv64_object=invalid),
                                             name=f"invalid-object-{i}", status=1))

    def test_gnu_rv64_transfers_stay_pending_across_replay(self):
        def recipe(alignment=".align 2", call="j __GI_impl", before=(), after=()):
            lines = list(before)
            bodies = []
            for name, ops, exit_kind in (
                ("skip", ["li a1,0", call], "rv64_pending_jump"),
                ("save", ["li a1,1"], "rv64_pending_fallthrough"),
                ("impl", ["sd ra,0(a0)", "j save_mask"], "rv64_pending_jump"),
            ):
                lines.extend([f".globl {name}", alignment, f".type {name},@function"])
                start = len(lines)
                lines.extend([name + ":", ".cfi_startproc", *ops, ".cfi_endproc"])
                abi = interface("rv64")
                abi["entry"]["memory"] = "ordered_process_data"
                abi["exits"][0]["kind"] = exit_kind
                bodies.append(dict(id=len(bodies), symbol=name, record_ids=list(range(start, len(lines))),
                                   interface=abi))
                lines.append(f".size {name},.-{name}")
            lines.extend([".globl __GI_impl", ".set __GI_impl,impl", *after])
            raw = ("\n".join(lines) + "\n").encode()
            selection = syntax_selection(self.owner, "rv64", "riscv_lp64d", raw, "configured.s")
            selection["profile"]["cfi"] = "required"
            path = self.owner / "selection.json"
            path.write_text(json.dumps(selection), encoding="utf-8")
            syntax = self.replay(self.owner, "riscv64", "assembly-syntax")
            return dict(schema="ocore-native-assembly-unit-recipe-v1",
                        selection=dict(path=path.name, identity=file_identity(path)), configured="configured.s",
                        syntax_inventory=syntax["selected_inventory"], sections="gnu-elf-transfers", bodies=bodies)

        selected = recipe()
        out = self.lower(selected)
        report = read(out / "report.json")
        replay = self.replay(out, "riscv64")
        self.assertEqual(report["verification"], replay["verification"])
        transfers = report["verification"]["unresolved_rv64_transfers"]
        self.assertEqual([(t["body"], t["record"], t["target"]["route"], t["target"]["name"])
                          for t in transfers], [(0, 6, "named_jump", "__GI_impl"),
                                                (1, 14, "fallthrough", "impl"),
                                                (2, 23, "named_jump", "save_mask")])
        self.assertEqual(transfers[1]["target"]["alignment"], 18)
        self.assertEqual(transfers[1]["target"]["entry"], 20)
        checks = report["verification"]["rv64_entry_checks"]
        self.assertEqual([(c["caller"], c["record"]) for c in checks], [(0, 6), (1, 14), (2, 23)])
        jump, fall, external = checks
        self.assertEqual(jump["symbol_path"], [transfers[0]["target"]["symbol"], transfers[1]["target"]["symbol"]])
        self.assertEqual(fall["symbol_path"], [transfers[1]["target"]["symbol"]])
        self.assertEqual(external["destination"], {"kind": "undefined"})
        # This recipe declares only a0 as an output. Entry initialization
        # of ra and sp cannot substitute for a preservation promise.
        ra, sp = [word("riscv_gpr", index=i) for i in (1, 2)]
        for check in (jump, fall):
            self.assertEqual(check["destination"], dict(
                kind="candidate", body=2, required_non_pc=3, missing=[ra, sp],
                needs_target_pc=True, stack_pointer_preserved=False,
                needs_ordered_memory=True, caller_has_ordered_memory=True))
        revised = deepcopy(selected)
        revised["bodies"][0]["interface"]["exits"][0]["preserved"] = [sp, ra]
        revised["bodies"].reverse()
        updated = self.lower(revised, name="changed-interface")
        new = read(updated / "report.json")["verification"]
        self.assertEqual(new["unresolved_rv64_transfers"], transfers)
        new_jump, new_fall, new_external = new["rv64_entry_checks"]
        self.assertEqual(new_jump["destination"], dict(jump["destination"], missing=[], stack_pointer_preserved=True))
        self.assertEqual((new_fall, new_external), (fall, external))
        obj = self.root / "save.o"
        obj.write_bytes(b"invalid object")
        witness = dict(path=str(obj), identity=file_identity(obj), symbol_table=18, symbol_index=64)
        failed = self.lower(dict(selected, gnu_rv64_object=witness), name="bad-save", status=1)
        rejected = read(failed / "report.json")
        self.assertEqual(rejected["verification"], report["verification"])
        self.assertIn("save entry comparison failed", rejected["failures"][0])
        self.assertNotIn("gnu_rv64_object", rejected)
        obj.write_bytes(b"changed object")
        stale = self.lower(dict(selected, gnu_rv64_object=witness), name="changed-save", status=1)
        self.assertNotIn("verification", read(stale / "report.json"))
        self.lower(dict(selected, sections="gnu-elf-text"), name="old", status=1)
        self.lower(dict(selected, bodies=selected["bodies"][:-1]), name="missing", status=1)
        wrong = recipe()
        wrong["bodies"][1]["interface"]["exits"][0]["kind"] = "rv64_pending_jump"
        self.lower(wrong, name="wrong-exit", status=1)
        self.lower(recipe(alignment=".align 3"), name="padding", status=1)
        self.lower(selected, name="stale", status=1)
        self.lower(recipe(call="j __GI_impl+4"), name="addend", status=1)

        # The assembler can bind the branch before the final .set. Neither
        # a direct nor a transitive reassignment can name a candidate body.
        for case, before, after, depth in [
            ("direct", [".set localedge,skip"], [".set localedge,impl"], 1),
            ("nested", [".set intermediate,skip", ".set localedge,intermediate"],
             [".set intermediate,impl", ".local intermediate"], 2),
        ]:
            with self.subTest(case=case):
                update = recipe(call="j localedge", before=before, after=[*after, ".local localedge"])
                report = self.replay(self.lower(update, name=case), "riscv64")["verification"]
                self.assertEqual(len(report["unresolved_rv64_transfers"]), 3)
                branch, fall, external = report["rv64_entry_checks"]
                self.assertEqual(branch["destination"], {"kind": "reassigned_alias"})
                self.assertEqual(len(branch["symbol_path"]), depth)
                self.assertEqual(fall["destination"]["kind"], "candidate")
                self.assertEqual(external["destination"]["kind"], "undefined")

    def test_aarch64_guarded_restore_frame_and_continuation(self):
        def reg(i):
            return word("aarch64_gpr", index=i)

        def guard(dst):
            return ["adrp x2,:got:guard", "ldr x2,[x2,#:got_lo12:guard]",
                    "ldr x3,[x2]", f"eor x{dst},x4,x3"]

        slots = [(f"x{i}", 8 * (i - 19)) for i in range(19, 31)]
        slots += [(f"d{i}", 112 + 8 * (i - 8)) for i in range(8, 16)]
        lines = [".globl resume", ".type resume,%function", ".p2align 6",
                 "resume:", ".cfi_startproc", "nop", ".cfi_def_cfa x0,0"]
        lines.extend(f".cfi_offset {name},{offset}" for name, offset in slots)
        lines += ["stp x29,x30,[sp,-16]!", ".cfi_adjust_cfa_offset 16", ".cfi_rel_offset x29,0",
                  ".cfi_rel_offset x30,8", "mov x29,sp", "bl helper", "ldp x29,x30,[sp],16",
                  ".cfi_adjust_cfa_offset -16", ".cfi_restore x29", ".cfi_restore x30"]
        lines.extend(f"ldp x{i},x{i+1},[x0,#{8*(i-19)}]" for i in range(19, 29, 2))
        lines += ["ldp x29,x4,[x0,#80]", *guard(30)]
        lines.extend(f"ldp d{i},d{i+1},[x0,#{112+8*(i-8)}]" for i in range(8, 16, 2))
        lines.extend(f".cfi_same_value {name}" for name, _ in slots)
        lines += ["ldr x4,[x0,#104]", *guard(5), "mov sp,x5", "cmp x1,#0", "mov x0,#1",
                  "csel x0,x1,x0,ne", "br x30", ".cfi_endproc", ".size resume,.-resume"]

        def recipe(change=None, include_za=True, guard="guard"):
            source = [line.replace(":guard", ":" + guard) for line in lines]
            if change:
                source[source.index(change[0])] = change[1]
            raw = ("\n".join(source) + "\n").encode()
            selected = syntax_selection(self.owner, "aarch64", "aapcs64", raw, "configured.s")
            selected["profile"]["cfi"] = "required"
            if include_za:
                selected["profile"]["features"].append("scalable_matrix_za")
            path = self.owner / "selection.json"
            path.write_text(json.dumps(selected), encoding="utf-8")
            syntax = self.replay(self.owner, "aarch64", "assembly-syntax")
            abi = interface("aarch64")
            abi["entry"]["initialized"].insert(2, reg(29))
            abi["entry"]["memory"] = "ordered_process_data"
            outputs = [reg(0), *map(reg, range(19, 31)), word("aarch64_sp"), word("aarch64_pc")]
            outputs += [dict(word("aarch64_vector", index=i), bits=128) for i in range(8, 16)]
            abi["exits"][0].update(kind="restored_continuation", outputs=outputs)
            body = dict(id=0, symbol="resume", record_ids=list(range(3, len(source) - 1)), interface=abi)
            return dict(schema="ocore-native-assembly-unit-recipe-v1",
                        selection=dict(path=path.name, identity=file_identity(path)), configured="configured.s",
                        syntax_inventory=syntax["selected_inventory"], sections="gnu-elf-transfers", bodies=[body])

        out = self.lower(recipe(), "aarch64")
        replay = self.replay(out, "aarch64")
        ver = replay["verification"]
        self.assertEqual(ver, read(out / "report.json")["verification"])
        self.assertEqual(ver["unresolved_aarch64_features"], ["scalable_matrix_za"])
        self.assertEqual([v["symbol"] for v in ver["unresolved_aarch64_got"]], ["guard"] * 4)
        site, = ver["unresolved_aarch64_continuations"]
        self.assertEqual((site["call"], site["name"], site["branch"]),
                         (lines.index("bl helper"), "helper", lines.index("br x30")))
        self.assertTrue(site["requires_return_with_x0_x1_sp_and_frame"])
        contract = replay["unit"]["bodies"][0]["contract"]
        self.assertEqual(contract["format"], "ocore-machine-body-contract-v13")
        frame, transfer = contract["blocks"]
        self.assertEqual(frame["terminator"]["control"]["control"], "aarch64_pending_call")
        self.assertEqual(transfer["terminator"]["control"]["control"], "aarch64_resume")
        self.assertEqual([op["kind"] for block in (frame, transfer) for ins in block["instructions"]
                          if (op := ins["operation"])["op"] == "aarch64_write_stack"],
                         ["pre_indexed", "post_indexed", "restore"])
        for i, change in enumerate((
            ("ldp x29,x30,[sp],16", "ldpsw x29,x30,[sp],16"),
            ("ldp x29,x30,[sp],16", "ldp x29,x30,[sp],32"),
            ("bl helper", "bl resume"),
            ("ldp x29,x4,[x0,#80]", "ldp x29,x4,[x0,#72]"),
            ("ldr x4,[x0,#104]", "ldr x4,[x0,#96]"),
            ("ldp d8,d9,[x0,#112]", "ldp d9,d8,[x0,#112]"),
            (".cfi_adjust_cfa_offset 16", ".cfi_adjust_cfa_offset 32"),
            (".cfi_rel_offset x30,8", ".cfi_rel_offset x30,0"),
            (".cfi_restore x29", ".cfi_restore x30"),
            (".cfi_same_value d15", ".cfi_same_value d14"),
            ("eor x30,x4,x3", "eor x30,x4,x2"),
            ("mov sp,x5", "mov sp,x4"),
            ("cmp x1,#0", "cmp w1,#0"),
            ("mov x0,#1", "mov x0,#2"),
            ("csel x0,x1,x0,ne", "csel x0,x1,x0,eq"),
            ("br x30", "br x4"),
            ("br x30", "ret"),
        )):
            with self.subTest(change=change):
                self.lower(recipe(change), "aarch64", name=f"mutation{i}", status=1)
        for guard in ("resume", "helper"):
            with self.subTest(guard=guard):
                self.lower(recipe(guard=guard), "aarch64", name="guard-" + guard, status=1)
        self.lower(recipe(include_za=False), "aarch64", name="omitted-feature", status=1)
        for name in ("entry", "output", "narrow", "ordinary"):
            with self.subTest(interface=name):
                data = recipe()
                abi = data["bodies"][0]["interface"]
                exit_ = abi["exits"][0]
                if name == "entry":
                    abi["entry"]["initialized"].pop(2)
                elif name == "output":
                    exit_["outputs"].pop()
                elif name == "narrow":
                    exit_["outputs"][-1]["bits"] = 64
                else:
                    exit_["kind"] = "ordinary_return"
                self.lower(data, "aarch64", name="abi-" + name, status=1)

    def test_aarch64_secondary_entry_and_unresolved_got(self):
        def recipe(prefix="nop", branch="b 1f", low="guard", include_za=True):
            lines, bodies = [], []
            for name, code in (
                ("skip", ["nop", "mov x1,#0", branch]),
                ("save", [prefix, "1:", "adrp x2,:got:guard", f"ldr x2,[x2,#:got_lo12:{low}]",
                          "ldr x3,[x2]", "eor x4,x30,x3", "stp x29,x4,[x0]", "b helper"]),
            ):
                lines += [f".globl {name}", f".type {name},%function", ".p2align 6"]
                start = len(lines)
                lines += [name + ":", ".cfi_startproc", *code, ".cfi_endproc"]
                abi = interface("aarch64")
                preserved = [word("aarch64_sp"), word("aarch64_gpr", index=29), word("aarch64_gpr", index=30)]
                abi["entry"]["initialized"].append(preserved[1])
                abi["entry"]["memory"] = "ordered_process_data"
                abi["exits"][0].update(kind="aarch64_pending_branch", outputs=abi["entry"]["initialized"][:2],
                                       preserved=preserved)
                bodies.append(dict(id=len(bodies), symbol=name, record_ids=list(range(start, len(lines))),
                                   interface=abi))
                lines.append(f".size {name},.-{name}")
            raw = ("\n".join(lines) + "\n").encode()
            selected = syntax_selection(self.owner, "aarch64", "aapcs64", raw, "configured.s")
            selected["profile"]["cfi"] = "required"
            if include_za:
                selected["profile"]["features"].append("scalable_matrix_za")
            path = self.owner / "selection.json"
            path.write_text(json.dumps(selected), encoding="utf-8")
            if low != "guard" or branch == "b 2f":
                self.replay(self.owner, "aarch64", "assembly-syntax", success=False)
                syntax = read(self.root / "input-replay.json")
                self.assertTrue(syntax["problems"])
            else:
                syntax = self.replay(self.owner, "aarch64", "assembly-syntax")
            return dict(schema="ocore-native-assembly-unit-recipe-v1",
                        selection=dict(path=path.name, identity=file_identity(path)), configured="configured.s",
                        syntax_inventory=syntax["selected_inventory"], sections="gnu-elf-transfers", bodies=bodies)

        out = self.lower(recipe(), "aarch64")
        replay = self.replay(out, "aarch64")
        ver = replay["verification"]
        self.assertEqual(ver, read(out / "report.json")["verification"])
        self.assertEqual(ver["checked_records"], 25)
        self.assertEqual(ver["unresolved_external_symbols"], 2)
        self.assertEqual(ver["unresolved_aarch64_features"], ["scalable_matrix_za"])
        skip, save = ver["unresolved_aarch64_branches"]
        self.assertEqual((skip["record"], skip["target"]["route"], skip["target"]["body"],
                          skip["target"]["label"]), (7, "numeric", 1, 16))
        self.assertEqual((save["record"], save["target"]["name"]), (22, "helper"))
        self.assertEqual([(x["record"], x["relocation"], x["symbol"]) for x in ver["unresolved_aarch64_got"]],
                         [(17, "R_AARCH64_ADR_GOT_PAGE", "guard"), (18, "R_AARCH64_LD64_GOT_LO12_NC", "guard")])
        first, shared = replay["unit"]["bodies"][1]["contract"]["blocks"]
        self.assertEqual([x["operation"]["op"] for x in first["instructions"]], ["aarch64_nop"])
        self.assertEqual(first["terminator"]["control"]["edge"]["target"], shared["id"])
        self.assertEqual(shared["source_label"], skip["target"]["label"])
        self.assertEqual([x["operation"]["op"] for x in shared["instructions"] if x["source_item"] in (17, 18)],
                         ["aarch64_got_page", "write_register", "read_register", "aarch64_got_offset",
                          "binary", "load", "write_register"])
        self.assertFalse(ver["native_realization_verified"])
        self.assertFalse(ver["target_relocation_realization_verified"])
        self.assertEqual(json.loads(bytes(read(out / "machine-unit.json")["typed_unit"]["bytes"])), replay["unit"])
        for name, variant in (("skip-write", dict(prefix="mov x1,#1")), ("bad-pair", dict(low="other")),
                              ("addend", dict(branch="b 1f+4")), ("missing", dict(branch="b 2f")),
                              ("own-entry", dict(branch="b skip"))):
            with self.subTest(name=name):
                self.lower(recipe(**variant), "aarch64", name=name, status=1)
        for name in ("input", "stack", "pc", "omission", "mem", "ordinary", "legacy"):
            with self.subTest(name=name):
                data = recipe(include_za=False)
                caller, callee = data["bodies"]
                exit_ = caller["interface"]["exits"][0]
                if name == "input":
                    exit_["outputs"].pop()
                elif name == "stack":
                    exit_["preserved"].pop(0)
                elif name == "pc":
                    exit_["outputs"].append(word("aarch64_pc"))
                elif name == "omission":
                    callee["record_ids"].remove(18)
                elif name == "mem":
                    callee["interface"]["entry"]["memory"] = "none"
                elif name == "ordinary":
                    exit_["kind"] = "ordinary_return"
                else:
                    data["sections"] = "gnu-elf-text"
                self.assertIsNotNone(self.lower(data, "aarch64", name="reject-" + name, status=1))
