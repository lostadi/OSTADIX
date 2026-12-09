import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


HELPER = Path(__file__).with_name("export_glibc_make_graph.py")
SPEC = importlib.util.spec_from_file_location("glibc_make_graph", HELPER)
GRAPH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GRAPH)


class GraphFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.build = self.root / "build"
        self.source.mkdir()
        self.build.mkdir()
        (self.source / "Makefile").write_text(
            "subdirs = alpha beta\nall:\n\t@touch root-target-ran\n")
        for name in ("alpha", "beta"):
            directory = self.source / name
            directory.mkdir()
            (directory / "Makefile").write_text(
                "sources = " + name + ".c\nall:\n\t@touch target-ran\n")


class GraphTests(GraphFixture):
    def test_relative_output_retains_every_subdirectory_without_running_recipes(self):
        process = subprocess.run(
            [sys.executable, str(HELPER), "--source", str(self.source),
             "--build", str(self.build), "--output", "relative-output"],
            cwd=self.root, text=True, capture_output=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        result = json.loads((self.root / "relative-output/graph.json").read_text())
        self.assertEqual([row["subdir"] for row in result["rows"]], [None, "alpha", "beta"])
        self.assertEqual(len(result["discovery_rows"]), 3)
        self.assertFalse(result["unit_inventory_complete"])
        self.assertTrue(result["make_expansion_complete"])
        self.assertTrue(result["make"]["sha256"])
        self.assertIn("GNU Make", result["make"]["version"])
        self.assertEqual(len(result["bound_makefiles"]), 4)
        self.assertFalse(list(self.source.rglob("*target-ran")))

    def test_missing_required_include_fails_without_running_its_remake(self):
        with (self.source / "Makefile").open("a") as stream:
            stream.write("include missing.mk\nmissing.mk:\n\t@touch remake-ran missing.mk\n")
        with self.assertRaisesRegex(ValueError, "required make include was not parsed"):
            GRAPH.export(self.source, self.build, self.root / "output", "make")
        self.assertFalse((self.source / "remake-ran").exists())
        self.assertFalse((self.source / "missing.mk").exists())
        self.assertFalse((self.root / "output/graph.json").exists())

    def test_makefile_mutation_between_bound_rows_is_rejected(self):
        # The discovery pass runs three commands. The first bound command then
        # changes a previously discovered makefile without changing its fields.
        wrapper = self.root / "make-wrapper.py"
        wrapper.write_text(
            "#!/usr/bin/env python3\nimport os, pathlib, sys\n"
            "count = pathlib.Path(" + repr(str(self.root / "count")) + ")\n"
            "if sys.argv[1:] != ['--version']:\n"
            " n = int(count.read_text()) + 1 if count.exists() else 1\n"
            " count.write_text(str(n))\n"
            " if n == 4:\n"
            "  with pathlib.Path(" + repr(str(self.source / "Makefile")) + ").open('a') as f: f.write('# mutation\\n')\n"
            "os.execv(" + repr(shutil.which("make")) + ", ['make', *sys.argv[1:]])\n")
        wrapper.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "makefile bytes changed"):
            GRAPH.export(self.source, self.build, self.root / "output", str(wrapper))
        self.assertFalse((self.root / "output/graph.json").exists())

    def test_absent_optional_include_is_recorded_without_running_its_recipe(self):
        with (self.source / "Makefile").open("a") as stream:
            stream.write("-include optional.mk\noptional.mk:\n\t@touch optional-ran optional.mk\n")
        result = GRAPH.export(self.source, self.build, self.root / "output", "make")
        self.assertIn({"path": "optional.mk", "required": False, "parsed": False},
                      result["rows"][0]["include_attempts"])
        self.assertFalse((self.source / "optional-ran").exists())
        self.assertFalse((self.source / "optional.mk").exists())

    def test_duplicate_subdirectory_fails(self):
        (self.source / "Makefile").write_text("subdirs = alpha alpha\n")
        with self.assertRaisesRegex(ValueError, "membership is absent or repeated"):
            GRAPH.export(self.source, self.build, self.root / "output", "make")


class DiagnosticTests(GraphFixture):
    def overrides(self):
        (self.source / 'old.mk').write_text('repeated:\n\t@touch old-ran\n')
        (self.source / 'new.mk').write_text(
            'repeated:\n\t@touch new-ran\nrepeated:\n\t@touch newest-ran\n')
        with (self.source / 'Makefile').open('a') as f:
            f.write('include old.mk new.mk\n')

    def run_graph(self):
        return GRAPH.export(self.source, self.build, self.root / 'output', 'make')

    def original_diagnostics(self):
        self.overrides()
        row = self.run_graph()['rows'][0]
        raw = Path(row['stderr']['path']).read_text()
        return row, raw, raw.splitlines()[-1]

    def test_real_make_repeated_overrides_retain_order_origins_and_raw_bytes(self):
        self.overrides()
        result = self.run_graph()
        row = result['rows'][0]
        diagnostics = row['parse_diagnostics']
        self.assertEqual([d['target'] for d in diagnostics], ['repeated', 'repeated'])
        self.assertEqual([(d['new']['line'], d['old']['line']) for d in diagnostics], [(2, 2), (4, 2)])
        self.assertEqual(diagnostics[0]['old']['path'], str(self.source / 'old.mk'))
        self.assertEqual(diagnostics[0]['new']['path'], str(self.source / 'new.mk'))
        self.assertEqual(diagnostics, result['discovery_rows'][0]['parse_diagnostics'])
        raw = Path(row['stderr']['path']).read_text().splitlines()
        self.assertEqual([line for d in diagnostics for line in d['raw']], raw[:-1])
        self.assertFalse(list(self.source.rglob('*-ran')))

    def test_real_make_duplicate_target_is_bound(self):
        with (self.source / 'Makefile').open('a') as f:
            f.write('duplicate duplicate: ;\n')
        diagnostic = self.run_graph()['rows'][0]['parse_diagnostics'][0]
        self.assertEqual(diagnostic['kind'], 'duplicate_target')
        self.assertEqual(diagnostic['origin']['line'], 4)

    def test_real_make_paired_warnings_do_not_hide_missing_required_include(self):
        self.overrides()
        with (self.source / 'Makefile').open('a') as f:
            f.write('include missing.mk\nmissing.mk:\n\t@touch missing.mk remake-ran\n')
        with self.assertRaisesRegex(ValueError, 'required make include was not parsed'):
            self.run_graph()
        self.assertFalse(list(self.source.rglob('*-ran')))
        self.assertFalse((self.source / 'missing.mk').exists())

    def test_real_make_extra_warning_is_not_waived(self):
        self.overrides()
        with (self.source / 'Makefile').open('a') as f:
            f.write('$(warning additional diagnostic)\n')
        with self.assertRaisesRegex(ValueError, 'unexpected make parse diagnostic'):
            self.run_graph()

    def test_real_make_warning_function_cannot_spoof_paired_recipe_origins(self):
        with (self.source / 'Makefile').open('a') as f:
            f.write("$(warning warning: overriding recipe for target 'spoof')\n"
                    "$(warning warning: ignoring old recipe for target 'spoof')\n")
        with self.assertRaisesRegex(ValueError, 'no source-stored recipe origin'):
            self.run_graph()

    def test_real_make_warning_function_cannot_spoof_duplicate_rule_origin(self):
        with (self.source / 'Makefile').open('a') as f:
            f.write("$(warning target 'spoof:with-colon' given more than once in the same rule)\n")
        with self.assertRaisesRegex(ValueError, 'no source-stored rule origin'):
            self.run_graph()

    def test_real_make_assignment_cannot_spoof_duplicate_rule_origin(self):
        for index, assignment in enumerate(('value := ', 'value = colon: ', 'value ::= ', 'value ?= colon: ')):
            with self.subTest(assignment=assignment):
                (self.source / 'Makefile').write_text(
                    'subdirs = alpha beta\n' + assignment
                    + "$(warning target 'spoof' given more than once in the same rule)\n"
                    + '$(info $(value))\n')
                with self.assertRaisesRegex(ValueError, 'no source-stored rule origin'):
                    GRAPH.export(self.source, self.build,
                                 self.root / ('output-' + str(index)), 'make')

    def test_unpaired_mismatched_reversed_and_malformed_pairs_reject(self):
        row, raw, stop = self.original_diagnostics()
        lines = raw.splitlines()
        variants = {
            'missing-old': [lines[0], stop],
            'missing-new': [lines[1], stop],
            'mismatched-target': [lines[0], lines[1].replace("'repeated'", "'other'"), stop],
            'reversed': [lines[1], lines[0], stop],
            'interleaved': [lines[0], lines[2], lines[1], lines[3], stop],
            'malformed': [lines[0].replace('warning:', 'warning'), lines[1], stop],
            'additional': [*lines[:-1], 'unrelated diagnostic', stop],
            'duplicate-stop': [*lines, stop],
            'after-stop': [*lines, lines[0], lines[1]],
        }
        for name, changed in variants.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                GRAPH.parse_diagnostics('\n'.join(changed)+'\n', stop, self.source, row['makefiles'])

    def test_unparsed_out_of_range_zero_and_non_recipe_origins_reject(self):
        row, raw, stop = self.original_diagnostics()
        (self.source / 'unparsed.mk').write_text('repeated:\n\t@true\n')
        variants = {
            'new-unparsed': raw.replace('new.mk:', 'unparsed.mk:'),
            'old-unparsed': raw.replace('old.mk:', 'unparsed.mk:'),
            'new-range': raw.replace('new.mk:2:', 'new.mk:200:'),
            'old-range': raw.replace('old.mk:2:', 'old.mk:200:'),
            'zero-line': raw.replace('new.mk:2:', 'new.mk:0:'),
            'new-rule-line': raw.replace('new.mk:2:', 'new.mk:1:'),
            'old-rule-line': raw.replace('old.mk:2:', 'old.mk:1:'),
        }
        for name, changed in variants.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                GRAPH.parse_diagnostics(changed, stop, self.source, row['makefiles'])

    def test_origin_mutation_after_parse_identity_rejects(self):
        row, raw, stop = self.original_diagnostics()
        with (self.source / 'old.mk').open('a') as f:
            f.write('# changed\n')
        with self.assertRaisesRegex(ValueError, 'bytes changed while binding diagnostics'):
            GRAPH.parse_diagnostics(raw, stop, self.source, row['makefiles'])

    def wrapper(self, behavior):
        wrapper = self.root / 'make-wrapper.py'
        wrapper.write_text(
            '#!/usr/bin/env python3\nimport pathlib, subprocess, sys\n'
            'count=pathlib.Path('+repr(str(self.root/'count'))+')\n'
            'n=0\n'
            "if sys.argv[1:] != ['--version']:\n"
            ' n=int(count.read_text())+1 if count.exists() else 1\n'
            ' count.write_text(str(n))\n'
            + behavior + '\n')
        wrapper.chmod(0o755)
        return str(wrapper)

    def test_diagnostics_changed_between_discovery_and_bound_reject(self):
        self.overrides()
        wrapper = self.wrapper(
            'p=subprocess.run(['+repr(shutil.which('make'))+',*sys.argv[1:]],capture_output=True)\n'
            'sys.stdout.buffer.write(p.stdout)\n'
            'err=p.stderr\n'
            "if n==4: err=err.replace(b\"target 'repeated'\",b\"target 'changed'\")\n"
            'sys.stderr.buffer.write(err)\n'
            'sys.exit(p.returncode)')
        with self.assertRaisesRegex(ValueError, 'parse diagnostics changed'):
            GRAPH.export(self.source, self.build, self.root/'output', wrapper)
        self.assertFalse((self.root/'output/graph.json').exists())

    def test_source_mutation_during_discovery_rejects_even_with_same_fields(self):
        wrapper = self.wrapper(
            'if n==2:\n'
            ' with pathlib.Path('+repr(str(self.source/'Makefile'))+").open('a') as f: f.write('# changed\\n')\n"
            'p=subprocess.run(['+repr(shutil.which('make'))+',*sys.argv[1:]])\n'
            'sys.exit(p.returncode)')
        with self.assertRaisesRegex(ValueError, 'makefile bytes changed'):
            GRAPH.export(self.source, self.build, self.root/'output', wrapper)
        self.assertFalse((self.root/'output/graph.json').exists())


if __name__ == "__main__":
    unittest.main()
