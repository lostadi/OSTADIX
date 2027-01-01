"""Independent mutation controls. No glibc checkout, compiler or execution required."""
from copy import deepcopy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("jump", Path(__file__).with_name("probe_glibc_jumps.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)


class JumpInventoryTests(unittest.TestCase):
    def test_cross_cleanup_requires_explicit_separate_profile(self):
        lock = jump.read(jump.pin(jump.CROSS_CLEANUP_MANIFEST))
        self.assertEqual(lock["schema"], "ostadix.glibc-cross-cleanup/v1")
        self.assertEqual(set(lock["targets"]), set(jump.p.linux.ROUTES) - {jump.lock.KEY})
        for row in lock["targets"].values():
            self.assertEqual(set(row), {"headers_sha256", "llvm_sha256"})
            for digest in row.values():
                self.assertRegex(digest, "^[0-9a-f]{64}$")
        out = self.root / "never"
        args = [sys.executable, "-IB", jump.__file__, "--with-cross-cleanup", "--output", out,
                "--host-archives", out, "--cross-archives", out, "--tools", out, "--provider", out]
        for flag in ("cleanup", "unwind", "errno", "sigprocmask", "cross-errno", "cross-unwind"):
            result = subprocess.run([*args, "--with-" + flag], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"separate six-action build", result.stderr)
            self.assertFalse(out.exists())

    def test_cross_cleanup_requires_both_relative_headers(self):
        cwd = self.root / "product/capture/source-origin/source/nptl"
        cwd.mkdir(parents=True)
        generated = self.root / "configured/libc-modules.h"
        hidden = self.root / "declarations/hidden.h"
        for path in (generated, hidden):
            path.parent.mkdir()
            path.write_text(path.name)
        prefix = ["-include", os.path.relpath(generated, cwd), "-include", "../include/libc-symbols.h"]
        suffix = ["-include", os.path.relpath(hidden, cwd)]
        args = prefix + suffix
        deps = [jump.pin(generated), jump.pin(hidden)]
        unit = dict(dependencies=deps, replay_argv=[*args, "-o", "output.ll"])
        event = dict(cwd=str(cwd), argv=args, units=[unit])
        lane = dict(early_manifest={}, cross_unwind_manifest={}, cross_cleanup_manifest={},
                    early_declaration=dict(actions=[jump.UNWIND, jump.ERRNO, jump.SIGNAL, jump.CLEANUP],
                                           generated=jump.pin(hidden)))
        jump.check_unwind_include(event, self.root, jump.CLEANUP, early=True)
        self.assertEqual(jump.original_dependencies(lane, self.root, event, unit, jump.CLEANUP), deps[:1])
        for stale in (dict(unit, replay_argv=prefix), dict(unit, replay_argv=suffix + prefix),
                      dict(unit, dependencies=deps[:1]), dict(unit, dependencies=deps + deps[-1:])):
            with self.assertRaises(ValueError):
                jump.original_dependencies(lane, self.root, event, stale, jump.CLEANUP)
        del lane["cross_unwind_manifest"]
        with self.assertRaises(ValueError):
            jump.early_actions(lane)

    def test_build_mask_is_fixed_inside_private_child_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = [sys.executable, "-IB", "-c", "from pathlib import Path; Path('sample').touch()"]
            for mask in (0o077, 0o022, 0o002):
                subprocess.run(jump.compile_command(root, args), cwd=root, check=True, umask=mask)
                self.assertEqual((root / "sample").stat().st_mode & 0o777, 0o664)
                (root / "sample").unlink()
            root.chmod(0o750)
            with self.assertRaisesRegex(ValueError, "private build directory"):
                jump.compile_command(root, args)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source, self.build = self.root / "source", self.root / "build"
        self.make_events(jump.UNITS)

    def early_inputs(self):
        rows = {
            "stdlib/stdlib.h": b"\n" * 117 + b"extern double strtod\n(args)\nattr;\nother\n",
            "include/stdlib.h": b"\n" * 271 + b"libc_hidden_proto (strtod)\nother\n",
            "stdlib/bits/stdlib-float.h": b"inline atof\n",
            "include/features.h": b"features\n",
        }
        expected = b"#include <features.h>\nextern double strtod\n(args)\nattr;\nlibc_hidden_proto (strtod)\n"
        manifest = dict(schema="ostadix.glibc-early-strtod/v1", headers={},
                        include_sha256=hashlib.sha256(expected).hexdigest())
        for name, data in rows.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            manifest["headers"][name] = jump.pin(path)["sha256"]
        return rows, manifest, expected

    def test_early_declaration_uses_only_pinned_original_lines(self):
        rows, manifest, expected = self.early_inputs()
        generated, inputs = jump.early_strtod(self.source, manifest)
        self.assertEqual(generated, expected)
        self.assertEqual(set(inputs), set(rows))
        for name, data in rows.items():
            path = self.source / name
            path.write_bytes(data + b"changed")
            with self.subTest(header=name), self.assertRaisesRegex(ValueError, "sha256"):
                jump.early_strtod(self.source, manifest)
            path.write_bytes(data)
        manifest["include_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "changed early strtod"):
            jump.early_strtod(self.source, manifest)

    def test_early_declaration_is_separate_and_bound_to_capture_and_replay(self):
        _, manifest, _ = self.early_inputs()
        lock = self.root / "lock"
        lock.write_text(json.dumps(manifest))
        lane = dict(early_manifest=jump.pin(lock))
        jump.prepare_early_strtod(lane, self.source, self.build)
        header = lane["early_declaration"]["generated"]
        keep = jump.pin(self.source / "include/features.h")
        for name in jump.inventory.WITH_ERRNO:
            cwd = self.build / "product/capture/source-origin/source" / jump.inventory.folder(name)
            cwd.mkdir(parents=True, exist_ok=True)
            spelling = os.path.relpath(header["path"], cwd)
            prefix = ["-include", str(self.build / "configured/libc-modules.h"),
                      "-include", "../include/libc-symbols.h"]
            selected = name in (jump.SIGNAL, jump.ERRNO)
            suffix = ["-include", spelling]
            args = prefix + (suffix if selected else [])
            action = dict(argv=args, cwd=str(cwd))
            deps = [keep, header] if selected else [keep]
            unit = dict(dependencies=deps, replay_argv=args + ["-o", "output.ll"])
            validate = jump.original_dependencies
            self.assertEqual(validate(lane, self.build, action, unit, name), [keep])
            self.assertEqual(validate({}, self.build, action, unit, name), deps)
            other = prefix if selected else prefix + suffix
            for new_action, new_unit in (
                    (dict(action, cwd=str(self.root)), unit),
                    (dict(action, argv=other), unit),
                    (dict(action, argv=args + suffix), unit),
                    (dict(action, argv=["-include", "unexpected"] + args), unit),
                    (action, dict(unit, replay_argv=other)),
                    (action, dict(unit, replay_argv=args + ["-include"])),
                    (action, dict(unit, dependencies=deps + [header])),
                    (action, dict(unit, dependencies=[keep] if selected else [keep, header]))):
                with self.subTest(name=name, action=new_action, unit=new_unit), self.assertRaises(ValueError):
                    validate(lane, self.build, new_action, new_unit, name)
        Path(header["path"]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "generated"):
            validate(lane, self.build, action, unit, name)

    def make_events(self, names):
        for folder in {jump.inventory.folder(name) for name in names}:
            for tree in (self.source, self.build):
                (tree / folder).mkdir(parents=True, exist_ok=True)
        self.events = []
        rules, commands = [], [dict(name="prepare")]
        for index, name in enumerate(names, 1):
            step, event_id = "build-" + name, str(index) * 32
            path = self.source / jump.inventory.folder(name) / (name + ".c")
            path.write_bytes(name.encode())
            source = jump.pin(path)
            output = self.build / jump.inventory.folder(name) / (name + ".os")
            output.write_bytes(step.encode())
            obj = jump.pin(output)
            argv = ["-fstack-protector-strong", "-c", path.name, "-o", obj["path"]]
            commands.append(dict(name=step, argv=["{cc}", *argv]))
            rules.append(dict(id=name, source=str(path.relative_to(self.source)), role="runtime",
                              kind="clang", build_step=step))
            unit = dict(id=event_id + ":0", source=source, replay_exit_code=0, replay_argv=["clang"],
                        dependencies=[source], kind="clang", producer="clang-llvm-v1")
            self.events.append(dict(id=event_id, build_step=dict(index=index, name=step), state="finished",
                                    classification="compile", kind="clang", driver_kind="clang",
                                    translation_required=True, producer=unit["producer"], exit_code=0,
                                    capture_errors=[], argv=argv, expanded_argv=list(argv),
                                    cwd=str(path.parent), sources=[source], compiler="clang",
                                    frontend=dict(invoked_path="clang"), units=[unit], outputs=[obj]))
        self.recipe = dict(commands=commands, coverage=dict(required_units=rules))

    def collect(self, events):
        return jump.inventory.inventory(self.recipe, self.source, self.build, events)

    def test_exact_events(self):
        selected = self.collect(list(reversed(self.events)))
        self.assertEqual([u["id"] for u in selected["units"]], ["original-sigjmp", "original-longjmp"])
        for events in ([], self.events[:1], [self.events[0]] * 2, self.events + self.events[:1]):
            with self.assertRaises(ValueError):
                self.collect(events)
        for path, changed in (
                (("id",), ""), (("id",), self.events[1]["id"]), (("build_step", "index"), True),
                (("exit_code",), False), (("translation_required",), False), (("driver_kind",), "clang++"),
                (("producer",), "other"), (("compiler",), "other"), (("capture_errors",), ["error"]),
                (("sources",), []), (("argv",), ["other"]), (("expanded_argv",), ["other"]),
                (("units", 0, "replay_exit_code"), False), (("units", 0, "replay_argv"), ["other"]),
                (("units", 0, "kind"), "rustc"), (("units", 0, "id"), "forged"),
                (("units", 0, "dependencies"), []), (("units", 0, "producer"), "other"),
                (("outputs", 0, "sha256"), "0" * 64)):
            events = deepcopy(self.events)
            row = events[0]
            for key in path[:-1]:
                row = row[key]
            row[path[-1]] = changed
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.collect(events)

    def test_edited_inputs_and_output(self):
        for key in ("sources", "outputs"):
            path = Path(self.events[0][key][0]["path"])
            before = path.read_bytes()
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                self.collect(self.events)
            path.write_bytes(before)

    def test_alias_definitions_and_visibility(self):
        exports = ["longjmp", "siglongjmp", "_longjmp"]
        aliases = [dict(name=name, aliasee="__libc_siglongjmp", linkage="weak", visibility="default")
                   for name in exports]
        owner = dict(name="__libc_siglongjmp", entry=0, visibility="hidden",
                     control_effects=dict(noreturn=True, returns_twice=False))
        module = dict(functions=[owner], aliases=[*aliases, dict(aliases[0], name="__libc_longjmp",
                                                               linkage="external", visibility="hidden")],
                      stack_protection=[dict(function=owner["name"], kind="sspstrong")])
        jump.check_module(module, "longjmp", False)
        for entry, attrs in ((0, dict(linkage="external")), (1, dict(aliasee="__longjmp")),
                             (2, dict(visibility="hidden")), (3, dict(visibility="default"))):
            altered = deepcopy(module)
            altered["aliases"][entry].update(attrs)
            with self.assertRaises(ValueError):
                jump.check_module(altered, "longjmp", False)
        with self.assertRaises(ValueError):
            jump.check_module(dict(module, stack_protection=[]), "longjmp", False)
        with self.assertRaises(ValueError):
            jump.check_module(module, "longjmp", True)

    def test_entry_positions_and_unresolved_references(self):
        table = """1: 0000 69 FUNC GLOBAL HIDDEN 1 __libc_siglongjmp
2: 0000 69 FUNC WEAK DEFAULT 1 _longjmp
3: 0000 69 FUNC WEAK DEFAULT 1 longjmp
4: 0000 69 FUNC WEAK DEFAULT 1 siglongjmp
5: 0050 75 FUNC GLOBAL DEFAULT 1 __libc_longjmp
6: 0000 0 NOTYPE GLOBAL HIDDEN UND __longjmp_cancel
7: 0000 0 NOTYPE GLOBAL HIDDEN UND __longjmp
8: 0000 0 NOTYPE GLOBAL DEFAULT UND _longjmp_unwind
9: 0000 0 NOTYPE GLOBAL HIDDEN UND __GI___sigprocmask
"""
        jump.symbols(table, "longjmp", True, False)
        for old, new in (("2: 0000", "2: 0004"), ("3: 0000 69", "3: 0000 0"),
                         ("WEAK DEFAULT", "GLOBAL DEFAULT"), ("0050", "0000"),
                         ("0050", "0001"), ("NOTYPE", "OBJECT"), ("0 NOTYPE", "1 NOTYPE"),
                         ("__longjmp_cancel", "__other"), ("__GI___sigprocmask", "sigprocmask")):
            with self.assertRaises(ValueError):
                jump.symbols(table.replace(old, new), "longjmp", True, False)
        with self.assertRaises(ValueError):
            jump.symbols(table, "longjmp", True, True)

    def test_manifest_covers_original_positions(self):
        data = jump.read(jump.pin(jump.MANIFEST))
        self.assertEqual(set(data["targets"]), set(jump.p.linux.ROUTES))
        for key, rows in data["targets"].items():
            self.assertEqual(set(rows), set(jump.UNITS))
            self.assertEqual(rows["sigjmp"]["gcc"]["source"], "setjmp/sigjmp.c")
            self.assertEqual(rows["longjmp"]["gcc"]["source"], "sysdeps/unix/sysv/linux/x86/longjmp.c"
                             if key == jump.lock.KEY else "setjmp/longjmp.c")
            for values in rows.values():
                for digest in (values["llvm_sha256"], values["headers_sha256"],
                               values["gcc"]["content_sha256"], values["gcc"]["action_sha256"]):
                    self.assertRegex(digest, "^[0-9a-f]{64}$")


    def test_signal_action_requires_an_explicit_third_journal_entry(self):
        self.recipe["name"] = jump.inventory.GROUP_NAME + jump.lock.KEY
        with self.assertRaises(ValueError):
            self.collect(self.events)
        self.make_events(jump.inventory.GROUP)
        self.recipe["name"] = jump.inventory.GROUP_NAME + jump.lock.KEY
        report = self.collect(self.events)
        self.assertEqual([u["id"] for u in report["units"]][-1], "original-sigprocmask")
        for changes in (dict(exit_code=1), dict(cwd=str(self.source / "setjmp")),
                        dict(outputs=self.events[0]["outputs"]), dict(units=[])):
            with self.assertRaises(ValueError):
                self.collect([*self.events[:-1], dict(self.events[-1], **changes)])
        self.recipe.pop("name")
        with self.assertRaises(ValueError):
            self.collect(self.events)

    def test_errno_requires_the_complete_four_action_journal(self):
        self.make_events(jump.inventory.WITH_ERRNO)
        self.recipe["name"] = jump.inventory.ERRNO_GROUP + jump.lock.KEY
        self.assertEqual([u["id"] for u in self.collect(self.events)["units"]],
                         ["original-sigjmp", "original-longjmp", "original-errno", "original-sigprocmask"])
        for changes in (dict(cwd=str(self.source / "signal")), dict(build_step=self.events[3]["build_step"]),
                        dict(outputs=self.events[1]["outputs"]), dict(units=[])):
            with self.assertRaises(ValueError):
                self.collect([*self.events[:2], dict(self.events[2], **changes), self.events[3]])
        for omitted in range(4):
            with self.assertRaises(ValueError):
                self.collect(self.events[:omitted] + self.events[omitted + 1:])
        # The failed frontend journal ends early, but the manifest must still require sigprocmask.
        stopped = [*self.events[:2], dict(self.events[2], exit_code=1, units=[], outputs=[])]
        path = "sysdeps/unix/sysv/linux/sigprocmask.c"
        self.recipe["coverage"]["required_units"][-1]["source"] = path
        self.recipe["commands"][-1].update(cwd="{source}/signal",
                                          argv=["{cc}", "../" + path, "-c", "-o", "{build}/signal/sigprocmask.os"])

        def captured(recipe):
            return [r[0] for r in jump.inventory.journal(recipe, self.source, self.build, stopped, stopped_at=jump.ERRNO)]

        self.assertEqual(captured(self.recipe), ["sigjmp", "longjmp", "errno"])
        for key, changes in (("commands", dict(argv=[])), ("commands", dict(name="other")),
                             ("coverage", dict(source="elsewhere.c")), ("coverage", dict(role="skipped")),
                             ("commands", None), ("coverage", None)):
            bad = deepcopy(self.recipe)
            rows = bad["coverage"]["required_units"] if key == "coverage" else bad["commands"]
            if changes is None:
                rows.pop()
            else:
                rows[-1].update(changes)
            with self.assertRaises(ValueError):
                captured(bad)

    def test_errno_template_and_elf_alias(self):
        module = dict(functions=[], initial_exec_tls_aliases=["__libc_errno"], types=[dict(kind="int", bits=32)],
                      target=dict(tls_profile=jump.TLS.replace("-", "_"), strict_fp_profile="integer_only_v1"),
                      aliases=[dict(name="__libc_errno", aliasee="errno", linkage="external", visibility="hidden", ty=0)],
                      globals=[dict(name="errno", linkage="external", visibility="default", thread_local=True, ty=0,
                                    initializer=dict(bytes=[0] * 4, relocations=[]), constant=False,
                                    tls_model="initial_exec", alignment=4, comdat=None)])
        jump.check_module(module, "errno", True)
        for key, changes in (("aliases", dict(visibility="default")), ("aliases", dict(ty=False)),
                             ("aliases", dict(offset=4)), ("aliases", dict(comdat="fake")),
                             ("types", dict(bits=64)), ("globals", dict(tls_model="local_exec")),
                             ("globals", dict(thread_local=1)), ("globals", dict(ty=False)),
                             ("globals", dict(constant=True)), ("globals", dict(initializer=None))):
            bad = deepcopy(module)
            bad[key][0].update(changes)
            with self.assertRaises(ValueError):
                jump.check_module(bad, "errno", True)
        table = "1: 0000 4 TLS GLOBAL DEFAULT 1 errno\n2: 0000 4 TLS GLOBAL HIDDEN 1 __libc_errno"
        jump.symbols(table, "errno", True, False)
        for row in ("3: 0000 16 FUNC GLOBAL DEFAULT 3", "3: 0010 4 OBJECT GLOBAL DEFAULT 4 unused",
                    "3: 0010 4 TLS GLOBAL DEFAULT 4"):
            with self.assertRaises(ValueError):
                jump.symbols(table + "\n" + row, "errno", True, False)
        for old, new in (("HIDDEN 1", "HIDDEN 2"), ("HIDDEN", "DEFAULT"), ("2: 0000", "2: 0004"),
                         ("TLS", "OBJECT"), ("4 TLS", "8 TLS"), ("GLOBAL", "WEAK")):
            with self.assertRaises(ValueError):
                jump.symbols(table.replace(old, new), "errno", True, False)

    def test_errno_selected_template_and_signal_references(self):
        ids = dict(errno="storage", sigprocmask="signal")
        wrapper = dict(definitions=["__GI___sigprocmask"], entry_aliases={"sigprocmask": (), "__sigprocmask": ()})
        symbol = "__libc_errno"
        contract = dict(kind="global", type=dict(kind="int", bits=32), constant=False, thread_local=True)
        access = dict(kind="static_nonpreemptive_tls_realization", profile=jump.TLS.replace("-", "_"),
                      source_access_model="initial_exec", native_access_model="local_exec",
                      static_image_binding_required=True, tls_platform_execution_qualified=False)
        declaration = dict(symbol=symbol, unit="signal", contract=contract, resolved_unit="storage",
                           compatible=True, abi_adaptation=access, storage_refinement=None)
        refs = [dict(symbol=symbol, unit="signal", resolved_unit="storage", resolved=True, builtin=False, definition=k)
                for k in ["__GI___sigprocmask", "__sigprocmask", "sigprocmask"]]
        table = dict(declarations=[declaration], definition_references=refs, definitions=[], export_resolutions=[],
                     image_visibility=dict(errno="default", __libc_errno="hidden"))
        for name, alias in (("errno", None), (symbol, "errno")):
            entry = dict(linkage="external", alignment=4, unit="storage", contract=contract, comdat=None,
                         retained_group=True, alias_of=alias)
            table["definitions"].append(dict(symbol=name, storage_layout=dict(size=4, abi_alignment=4), **entry))
            table["export_resolutions"].append(dict(symbol=name, selected_unit="storage", selected_linkage="external",
                                                    candidates=[dict(ordinal=0, **entry)], compatible=True,
                                                    rule="strong definition overrides weak definitions"))
        self.assertFalse(jump.errno_resolution(table, ids, wrapper)["tls_platform_execution_qualified"])
        for key, changes in (("definitions", dict(alias_of=None)), ("definitions", dict(storage_layout=None)),
                             ("export_resolutions", dict(candidates=[])), ("declarations", dict(compatible=1)),
                             ("declarations", dict(abi_adaptation=dict(access, tls_platform_execution_qualified=True))),
                             ("declarations", dict(abi_adaptation=dict(access, static_image_binding_required=False))),
                             ("definition_references", dict(resolved_unit="other"))):
            bad = deepcopy(table)
            bad[key][-1].update(changes)
            with self.assertRaises(ValueError):
                jump.errno_resolution(bad, ids, wrapper)
        with self.assertRaises(ValueError):
            jump.errno_resolution(dict(table, definition_references=refs[:2]), ids, wrapper)

    def test_five_actions_and_both_unattempted_providers(self):
        self.check_trailing(jump.inventory.WITH_UNWIND, jump.inventory.UNWIND_GROUP)

    def test_six_actions_and_all_three_unattempted_providers(self):
        self.check_trailing(jump.inventory.WITH_CLEANUP, jump.inventory.CLEANUP_GROUP)
        manifest = jump.read(jump.pin(jump.CLEANUP_MANIFEST))
        self.assertEqual(set(manifest["targets"]), set(jump.p.linux.ROUTES))
        for lane, action in manifest["targets"].items():
            self.assertEqual(action["gcc"]["source"], "nptl/pthread_cleanup_upto.c")
            self.assertIn("llvm_sha256" if lane == jump.lock.KEY else "source_sha256", action)

    def check_trailing(self, actions, prefix):
        self.make_events(actions)
        self.recipe["name"] = prefix + jump.lock.KEY
        self.assertEqual([r["id"] for r in self.collect(self.events)["units"]],
                         ["original-" + n for n in actions])
        for omitted in range(len(actions)):
            with self.assertRaises(ValueError):
                self.collect(self.events[:omitted] + self.events[omitted + 1:])
        events = [*self.events[:2], dict(self.events[2], exit_code=1, units=[], outputs=[])]
        path = "sysdeps/unix/sysv/linux/sigprocmask.c"
        self.recipe["coverage"]["required_units"][4]["source"] = path
        remaining = [("csu", "errno.c", "errno"), ("signal", "../" + path, "sigprocmask")]
        if jump.CLEANUP in actions:
            remaining.append(("nptl", "pthread_cleanup_upto.c", jump.CLEANUP))
        for i, (folder, src, target) in enumerate(remaining, 4):
            output = "{build}/" + folder + "/" + target + ".os"
            self.recipe["commands"][i].update(cwd="{source}/" + folder, argv=["{cc}", src, "-c", "-o", output])

        def captured(recipe):
            return [r[0] for r in jump.inventory.journal(recipe, self.source, self.build, events, stopped_at=jump.UNWIND)]

        self.assertEqual(captured(self.recipe), ["sigjmp", "longjmp", "jmp-unwind"])
        for index in range(4, len(actions) + 1):
            for key in ("commands", "coverage"):
                bad = deepcopy(self.recipe)
                if key == "commands":
                    bad[key][index]["argv"].pop()
                else:
                    bad[key]["required_units"][index - 1]["role"] = "excluded"
                with self.assertRaises(ValueError):
                    captured(bad)

    def test_cleanup_loop_and_alias(self):
        def val(index):
            return dict(kind="value", id=index)

        def item(index, op, **values):
            result = None if index is None else {"id": index, "ty": 3 if index == 29 else 0}
            return {"operation": dict(op=op, **values), "result": result}

        def load(index, source):
            return item(index, "load", pointer=val(source), alignment=8, volatile=False)

        def gep(index, amount):
            return item(index, "gep", base=val(14), offset=dict(kind="int", ty=2, bits=str(amount)), inbounds=True)

        signature = dict(params=[0], result=1, abi="c", variadic=False, param_attributes=[[]],
                         result_attributes=[], return_storage=None)
        header = item(14, "phi", incoming=[dict(block=1, value=val(11)), dict(block=4, value=val(28))])
        call = item(None, "call", callee=val(24), signature=signature, args=[val(26)])
        end = item(29, "i_cmp", predicate="eq", lhs=val(28), rhs=dict(kind="null", ty=0))
        loop = [load(24, 14), gep(25, 8), load(26, 25), call, gep(27, 24), load(28, 27), end]
        body = dict(id=4, instructions=loop, terminator=dict(op="branch", condition=val(29), on_true=5, on_false=2))
        blocks = [dict(id=2, instructions=[header]), body]
        jump.check_cleanup_loop(blocks, signature)
        for i in range(len(loop)):
            altered = deepcopy(blocks)
            rows = altered[1]["instructions"]
            rows[i]["operation"]["op"] = "other"
            with self.assertRaises(ValueError):
                jump.check_cleanup_loop(altered, signature)
        for change in (lambda r: r.insert(3, r.pop(5)), lambda r: r[0]["operation"].update(pointer=val(11)),
                       lambda r: r[3]["operation"].update(args=[val(24)]), lambda r: r[4]["operation"]["offset"].update(bits="16"),
                       lambda r: r[5]["operation"].update(pointer=val(25))):
            altered = deepcopy(blocks)
            change(altered[1]["instructions"])
            with self.assertRaises(ValueError):
                jump.check_cleanup_loop(altered, signature)
        table = ("1: 0000 100 FUNC GLOBAL HIDDEN 1 __GI___pthread_cleanup_upto\n"
                 "2: 0000 100 FUNC GLOBAL DEFAULT 1 __pthread_cleanup_upto\n")
        jump.symbols(table, jump.CLEANUP, True, False)
        for old, new in (("HIDDEN", "DEFAULT"), ("DEFAULT", "HIDDEN"), ("2: 0000", "2: 0001"), ("GLOBAL", "WEAK")):
            with self.assertRaises(ValueError):
                jump.symbols(table.replace(old, new), jump.CLEANUP, True, False)

    def test_cleanup_diagnostic_needs_bound_object_and_unresolved_interface(self):
        def file(label, contents):
            path = self.root / label
            path.write_bytes(contents)
            return jump.pin(path)

        interface = [dict(dynamic_targets_resolved=False, provider_qualified=False)]
        module = file("module", b"module")
        receipt = dict(verified=True, module_sha256=module["sha256"], scope="structural_ir_verification",
                       required_platform_interfaces=interface, platform_resource_closure_complete=False)
        data = json.dumps(receipt).encode()
        original, consumed = file("source.ll", b"llvm"), file("input", b"llvm")
        verified, obj = file("verified", data), file("object", b"object")
        held = dict(status="GREEN", claimed_module=module, original_inputs=[consumed], complete_olangc_artifact=False,
                    module=file("fresh", b"module"), verification=file("verification", data),
                    claimed_verification=file("claimed", data), fresh_owned_diagnostic_object=file("output", b"object"))
        record = dict(claimed_module=module, original_llvm=original, consumed_llvm=consumed,
                      verification=verified, object=obj, readmission=held)
        source = dict(imported_mir=module, original_llvm=original, consumed_llvm=consumed,
                      verification=verified, emitted_object=obj)
        proof = dict(status=0, exact_byte_identity=True, input_files_match_verified_bytes=True,
                     module_sha256=module["sha256"], supplied_object_sha256=obj["sha256"],
                     reproduced_object_sha256=obj["sha256"], native_execution_qualified=False)
        row = dict(failure=jump.CALLBACK_FAILURE, required_platform_interfaces=interface,
                   verification_receipt=verified["path"], verification_sha256=verified["sha256"],
                   platform_resource_closure_complete=False, source_action_contract=source,
                   independent_object_reproduction=proof)
        jump.check_cleanup_diagnostic(row, record, interface)
        for arch in ("aarch64", "riscv64"):
            cross = dict(row, failure=jump.callback_failure(arch))
            jump.check_cleanup_diagnostic(cross, record, interface, arch=arch)
            false_claim = dict(receipt, required_platform_interfaces=[dict(interface[0], provider_qualified=True)])
            altered = file("altered", json.dumps(false_claim).encode())
            with self.assertRaisesRegex(ValueError, "required_platform_interfaces"):
                jump.check_cleanup_diagnostic(cross, dict(record, readmission=dict(held, verification=altered)),
                                              interface, arch=arch)
            with self.assertRaisesRegex(ValueError, "failure"):
                jump.check_cleanup_diagnostic(row, record, interface, arch=arch)
        for key, value in (("failure", ""), ("required_platform_interfaces", []),
                           ("platform_resource_closure_complete", True), ("verification_sha256", "0" * 64),
                           ("independent_object_reproduction", dict(proof, status=False)),
                           ("independent_object_reproduction", dict(proof, native_execution_qualified=True))):
            with self.assertRaises(ValueError):
                jump.check_cleanup_diagnostic({**row, key: value}, record, interface)
        verified_wrong = file("wrong", json.dumps(dict(receipt, platform_resource_closure_complete=True)).encode())
        for key, value in (("complete_olangc_artifact", True), ("claimed_verification", verified_wrong),
                           ("verification", verified_wrong), ("fresh_owned_diagnostic_object", module)):
            with self.assertRaises(ValueError):
                jump.check_cleanup_diagnostic(row, dict(record, readmission={**held, key: value}), interface)

    def test_unwind_header_relative_spelling_and_identity(self):
        for action in (jump.UNWIND, jump.CLEANUP):
            self.compare_includes(action)

    def compare_includes(self, action):
        spellings = []
        for length in (3, 41):
            directory = self.root / action / ("x" * length)
            cwd = directory / "product/capture/source-origin/source" / jump.inventory.folder(action)
            cwd.mkdir(parents=True)
            header = directory / "configured/libc-modules.h"
            header.parent.mkdir()
            header.write_text("original")
            options = ["-include", str(header), "-include", "../include/libc-symbols.h"]
            args = jump.unwind_include(options, directory, action)
            self.assertEqual(options[1], str(header))
            event = dict(argv=args, cwd=str(cwd), units=[dict(replay_argv=args, dependencies=[jump.pin(header)])])
            spellings.append(jump.check_unwind_include(event, directory, action)["relative_path"])
            for altered in (dict(argv=options), dict(cwd=str(header.parent)),
                            dict(units=[dict(replay_argv=options, dependencies=[jump.pin(header)])])):
                with self.assertRaises(ValueError):
                    jump.check_unwind_include(dict(event, **altered), directory, action)
            header.write_text("modified")
            with self.assertRaises(ValueError):
                jump.check_unwind_include(event, directory, action)
        self.assertEqual(spellings[0], spellings[1])

    def test_unwind_stack_and_environment_arguments(self):
        owner, cleanup = "_longjmp_unwind", "__GI___pthread_cleanup_upto"

        def function(name, arg, hidden):
            sig = dict(params=[0, arg], result=1, abi="c", variadic=False, param_attributes=[[], []],
                       result_attributes=[], return_storage=None)
            return dict(name=name, signature=sig, linkage="external", visibility="hidden" if hidden else "default",
                        comdat=None, alignment=0, intrinsic=None, managed_method=None, exception_handling=None,
                        params=[dict(id=0, ty=0), dict(id=1, ty=arg)], entry=None if hidden else 0, blocks=[],
                        source_abi=dict(target_cpu="x86-64", target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"))

        wrapper, provider = function(owner, 2, False), function(cleanup, 0, True)
        location = jump.read(jump.pin(jump.UNWIND_MANIFEST))["targets"][jump.lock.KEY]["stack_srcloc"]
        stack = dict(result=dict(id=2, ty=0), operation=dict(op="x86_frame_stack_pointer", srcloc=location))
        call = dict(result=None, operation=dict(op="call", callee=dict(kind="symbol", ty=0, name=cleanup),
                    args=[dict(kind="value", id=0), dict(kind="value", id=2)], signature=provider["signature"]))
        wrapper["blocks"].append(dict(id=0, instructions=[stack, call], terminator=dict(op="return", value=None)))
        module = dict(globals=[], aliases=[], functions=[wrapper, provider],
                      types=[dict(kind="pointer", address_space=0), dict(kind="void"), dict(kind="int", bits=32)],
                      target=dict(triple="x86_64-unknown-linux-gnu", tls_profile=jump.TLS.replace("-", "_"),
                                  strict_fp_profile="integer_only_v1"),
                      stack_protection=[dict(function=owner, kind="sspstrong", buffer_size=8)],
                      x86_branch_protection=dict(cf_protection_return=1, cf_protection_branch=1))
        jump.check_module(module, jump.UNWIND, True)
        for index in range(9):
            bad = deepcopy(module)
            sample, invoke = bad["functions"][0]["blocks"][0]["instructions"]
            if index < 2:
                invoke["operation"]["args"][index]["id"] = 1
            elif index == 2:
                sample["operation"]["srcloc"] += 1
            elif index == 3:
                sample["operation"]["op"] = "constant"
            elif index == 4:
                bad["functions"][1]["signature"]["params"][1] = 2
            elif index == 5:
                bad["functions"][1]["visibility"] = "default"
            elif index == 6:
                bad["x86_branch_protection"]["cf_protection_branch"] = False
            elif index == 7:
                bad["functions"][0]["intrinsic"] = "replacement"
            else:
                bad["target"]["triple"] = "aarch64-unknown-linux-gnu"
            with self.subTest(index=index), self.assertRaises(ValueError):
                jump.check_module(bad, jump.UNWIND, True)

    def test_unwind_requires_real_cleanup_reference(self):
        table = ("1: 0000 17 FUNC GLOBAL DEFAULT 1 _longjmp_unwind\n"
                 "2: 0000 0 NOTYPE GLOBAL HIDDEN UND __GI___pthread_cleanup_upto")
        jump.symbols(table, jump.UNWIND, True, False)
        jump.symbols(table.replace("HIDDEN", "DEFAULT"), jump.UNWIND, True, True)
        for old, new in (("17 FUNC", "0 FUNC"), ("HIDDEN", "DEFAULT"), ("UND", "1"), ("NOTYPE", "OBJECT"),
                         ("_upto", "_other"), ("GLOBAL DEFAULT", "WEAK DEFAULT")):
            with self.assertRaises(ValueError):
                jump.symbols(table.replace(old, new), jump.UNWIND, True, False)

    def test_signal_declaration_and_definition_abi(self):
        abi = dict(target_cpu="x86-64", target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
        integer, pointer = dict(kind="int", bits=32), dict(kind="pointer", address_space=0)
        modules = {}
        for name, callers in (("sigjmp", ["__sigjmp_save"]), ("longjmp", ["__libc_longjmp", "__libc_siglongjmp"]),
                              (jump.SIGNAL, [])):
            num, ptr = (0, 1) if callers else (1, 0)
            sig = dict(params=[num, ptr, ptr], result=num, abi="c", variadic=False, param_attributes=[[], [], []],
                       return_storage=None, result_attributes=[])
            decl = dict(name="__GI___sigprocmask", linkage="external", visibility="hidden", source_abi=abi,
                        entry=None if callers else 0, signature=sig, blocks=[])
            op = dict(op="call", callee=dict(name=decl["name"], kind="symbol", ty=ptr),
                      signature=sig, args=[{}, {}, {}])
            block = dict(instructions=[dict(operation=op)])
            modules[name] = dict(types=[integer, pointer] if callers else [pointer, integer],
                                 target=dict(triple="x86_64-unknown-linux-gnu", tls_profile=jump.TLS.replace("-", "_")),
                                 functions=[decl, *(dict(name=f, blocks=[block]) for f in callers)])
        self.assertEqual(len(jump.signal_edges(modules)["callers"]), 3)
        for variant in range(9):
            bad = deepcopy(modules)
            provider = bad[jump.SIGNAL]["functions"][0]
            if variant == 0:
                provider["source_abi"] = dict(abi, target_cpu="other")
            elif variant == 1:
                provider["entry"] = None
            elif variant == 2:
                provider["signature"]["result"] = 0
            elif variant == 3:
                bad["longjmp"]["functions"].pop()
            elif variant == 4:
                bad["sigjmp"]["target"]["tls_profile"] = None
            elif variant == 5:
                provider["signature"]["result"] = True
            else:
                operation = bad["sigjmp"]["functions"][1]["blocks"][0]["instructions"][0]["operation"]
                if variant == 6:
                    operation["signature"] = {}
                elif variant == 7:
                    operation["args"] = []
                else:
                    operation["callee"]["ty"] = 0
            with self.assertRaises(ValueError):
                jump.signal_edges(bad)

    def test_selected_signal_unit_and_aliases_must_resolve(self):
        name = "__GI___sigprocmask"
        units = {k: dict(id=k, definitions=[k], entry_aliases={}) for k in jump.inventory.GROUP}
        units["longjmp"]["entry_aliases"]["_longjmp"] = ("longjmp", "weak")
        provider = '["group","sigprocmask"]'
        consumers = ['["group","sigjmp"]', '["group","longjmp"]']
        integer, pointer = dict(kind="int", bits=32), dict(kind="pointer", address_space=0)
        contract = dict(kind="function", params=[integer, pointer, pointer], result=integer, abi="c",
                        variadic=False, param_attributes=[[], [], []], result_attributes=[], return_storage=None)
        entry = dict(unit=provider, linkage="external", alignment=0, alias_of=None, contract=contract,
                     retained_group=True, comdat=None)
        declarations = [dict(symbol=name, unit=uid, compatible=True, resolved_unit=provider,
                             abi_adaptation=None, storage_refinement=None, contract=contract) for uid in consumers]
        references = [dict(symbol=name, unit=consumers[i], definition=fn, resolved_unit=provider,
                           builtin=False, resolved=True)
                      for i, fn in ((0, "sigjmp"), (1, "longjmp"), (1, "_longjmp"))]
        table = dict(closed=False, inventory_complete=True, source_inventory_complete=True,
                     image_visibility={name: "hidden"}, definition_references=references,
                     definitions=[dict(symbol=name, storage_layout=None, **entry)],
                     export_resolutions=[dict(symbol=name, selected_unit=provider,
                                              selected_linkage="external", compatible=True,
                                              candidates=[dict(ordinal=0, **entry)],
                                              rule="strong definition overrides weak definitions")],
                     declarations=declarations + [dict(symbol=n, compatible=False) for n in
                         ("__GI___pthread_sigmask", "__libc_errno", "__longjmp", "__longjmp_cancel", "_longjmp_unwind")])
        coverage = dict(name="group", symbol_inventory=table)
        result = jump.signal_resolution(coverage, units)
        self.assertEqual(result["resolved_unit"], provider)
        for category, change in (("definitions", dict(alias_of="other")),
                                 ("definitions", dict(retained_group=False)),
                                 ("export_resolutions", dict(candidates=[])),
                                 ("export_resolutions", dict(rule="weak")),
                                 ("export_resolutions", dict(selected_unit=consumers[0])),
                                 ("declarations", dict(compatible=1)), ("declarations", dict(contract="other")),
                                 ("definition_references", dict(resolved_unit=consumers[0])),
                                 ("definition_references", dict(builtin=True))):
            crossed = deepcopy(coverage)
            crossed["symbol_inventory"][category][0].update(change)
            with self.assertRaises(ValueError):
                jump.signal_resolution(crossed, units)
        for category in ("declarations", "definition_references"):
            missing = deepcopy(coverage)
            missing["symbol_inventory"][category].pop()
            with self.assertRaises(ValueError):
                jump.signal_resolution(missing, units)

    def test_signal_tls_and_alias_placement(self):
        table = """1: 0000 38 FUNC GLOBAL HIDDEN 2 __GI___sigprocmask
2: 0000 38 FUNC GLOBAL DEFAULT 2 __sigprocmask
3: 0000 38 FUNC WEAK DEFAULT 2 sigprocmask
4: 0000 0 NOTYPE GLOBAL HIDDEN UND __GI___pthread_sigmask
5: 0000 0 TLS GLOBAL DEFAULT UND __libc_errno
"""
        jump.symbols(table, jump.SIGNAL, True, False)
        for old, new in (("2: 0000", "2: 0004"), ("3: 0000", "3: 0001"), ("TLS", "NOTYPE"),
                         ("38 FUNC WEAK", "38 FUNC GLOBAL"), ("HIDDEN UND", "DEFAULT UND")):
            with self.assertRaises(ValueError):
                jump.symbols(table.replace(old, new), jump.SIGNAL, True, False)
        jump.symbols(table.replace("HIDDEN UND", "DEFAULT UND"), jump.SIGNAL, True, True)

    def test_original_cross_signal_failure(self):
        reason = "cannot apply asm label to function after its first use"
        text = "../include/stdlib.h:272:20: error: " + reason + "\n  272 | libc_hidden_proto (strtod)\n"
        jump.require_signal_diagnostic(text, reason)
        for bad in ("", text + text, text + "fatal error: missing header", text.replace("strtod", "strtol"),
                    text.replace("272:20", "271:20")):
            with self.assertRaises(ValueError):
                jump.require_signal_diagnostic(bad, reason)


if __name__ == "__main__":
    unittest.main()
