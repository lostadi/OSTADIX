"""Independent mutation controls. No glibc checkout, compiler or execution required."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("jump", Path(__file__).with_name("probe_glibc_jumps.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)


class JumpInventoryTests(unittest.TestCase):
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
        for tree in (self.source, self.build):
            (tree / "setjmp").mkdir(parents=True)
        self.events = []
        rules, commands = [], [dict(name="prepare")]
        for index, name in enumerate(jump.UNITS, 1):
            step, event_id = "build-" + name, str(index) * 32
            path = self.source / "setjmp" / (name + ".c")
            path.write_bytes(name.encode())
            source = jump.pin(path)
            output = self.build / "setjmp" / (name + ".os")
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


if __name__ == "__main__":
    unittest.main()
