import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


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
            "subdirs = alpha beta\nbuild-shared = no\nall:\n\t@touch root-target-ran\n")
        for name in ("alpha", "beta"):
            directory = self.source / name
            directory.mkdir()
            (directory / "Makefile").write_text(
                "sources = " + name + ".c\nall:\n\t@touch target-ran\n")


class GraphTests(GraphFixture):
    def test_multiline_make_fields_retain_every_line_and_ignore_embedded_debug_text(self):
        with (self.source / "alpha/Makefile").open("a") as stream:
            stream.write(
                "define sources\nfirst.c\n\nsecond.c  \nthird.c\n\nendef\n"
                "define CPPFLAGS\n-DONE\nReading makefile 'not-an-include.mk'...\n"
                "OCORE_GLIBC_GRAPH_sources=not-a-field\nendef\n"
                "define install-others\nfirst-location\nsecond-location\nendef\n")
        result = GRAPH.export(self.source, self.build, self.root / "output", "make")
        for rows in (result["discovery_rows"], result["rows"]):
            fields = rows[1]["fields"]
            self.assertEqual(fields["sources"], "first.c\n\nsecond.c  \nthird.c\n")
            self.assertEqual(fields["CPPFLAGS"], "-DONE\nReading makefile 'not-an-include.mk'...\n"
                             "OCORE_GLIBC_GRAPH_sources=not-a-field")
            self.assertIn("install-only-locations:first-location\nsecond-location;", fields["declared-output-classes"])
        self.assertFalse(list(self.source.rglob("*target-ran")))

    def test_ambiguous_make_field_framing_fails(self):
        with (self.source / "alpha/Makefile").open("a") as stream:
            stream.write("sources = first.c\x1fsecond.c\n")
        with self.assertRaisesRegex(ValueError, "ambiguous expanded make graph"):
            GRAPH.export(self.source, self.build, self.root / "output", "make")
        self.assertFalse((self.root / "output/graph.json").exists())

    def test_changed_second_source_line_between_passes_is_refused(self):
        # Only a later line in the expansion changes. The makefile bytes and
        # first line of the field are identical in both passes.
        with (self.source / "alpha/Makefile").open("a") as stream:
            stream.write(
                "define sources :=\nfirst.c\n$(if $(wildcard $(objdir)/seen),changed.c,second.c)\nendef\n"
                "$(file >$(objdir)/seen,seen)\n")
        with self.assertRaisesRegex(ValueError, "make graph changed between discovery and bound"):
            GRAPH.export(self.source, self.build, self.root / "output", "make")
        self.assertFalse((self.root / "output/graph.json").exists())

    def test_unsupported_or_missing_program_profile_cannot_hide_outputs(self):
        for index, profile in enumerate(("maybe", "yes no", "", "yes\nno")):
            with self.subTest(profile=profile):
                (self.source / "alpha/Makefile").write_text(
                    "define build-programs\n" + profile + "\nendef\n"
                    "install-bin = tool\ninstall-bin-script = script\n")
                output = self.root / ("output-" + str(index))
                with self.assertRaisesRegex(ValueError, "build-programs profile"):
                    GRAPH.export(self.source, self.build, output, "make")
                self.assertFalse((output / "graph.json").exists())

    def test_undefined_profile_cannot_hide_any_program_class(self):
        for key in ("install-bin", "install-sbin", "install-rootsbin", "install-bin-script", "others", "sysdep-others"):
            with self.subTest(key=key):
                (self.source / "beta/Makefile").write_text(key + " = required\n")
                with self.assertRaisesRegex(ValueError, "build-programs profile"):
                    GRAPH.export(self.source, self.build, self.root / key, "make")

    def test_recursive_make_reexpansion_cannot_discard_required_programs_or_scripts(self):
        for index, variable in enumerate(("build-programs", "install-bin", "install-bin-script")):
            with self.subTest(variable=variable):
                initial, later = ("yes", "no") if variable == "build-programs" else ("required", "")
                (self.source / "alpha/Makefile").write_text(
                    "build-programs = yes\ninstall-bin = tool\ninstall-bin-script = script\n"
                    "first := true\n" + variable + " = $(if $(first)," + initial + "," + later + ")$(eval first:=)\n")
                output = self.root / ("output-" + str(index))
                with self.assertRaisesRegex(ValueError, "output class differs"):
                    GRAPH.export(self.source, self.build, output, "make")
                self.assertFalse((output / "graph.json").exists())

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

    def test_subdirectory_named_root_cannot_collide_with_root_context(self):
        directory = self.source / 'root'
        directory.mkdir()
        (directory / 'Makefile').write_text('sources = root-subdir.c\n')
        with (self.source / 'Makefile').open('a') as stream:
            stream.write('subdirs += root\n')
        result = GRAPH.export(self.source, self.build, self.root / 'output', 'make')
        self.assertEqual(len(set(row['context']['id'] for row in result['rows'])), 4)
        self.assertNotEqual(result['rows'][0]['stdout']['path'], result['rows'][-1]['stdout']['path'])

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
        self.assertEqual(diagnostic['origin']['line'], 5)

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




class RtldTests(GraphFixture):
    """Small original-shape make contexts; exact upstream rules get a separate replay."""
    def setUp(self):
        super().setUp()
        (self.source / 'elf').mkdir()
        (self.build / 'elf').mkdir()
        (self.source / 'Makefile').write_text('subdirs = alpha beta elf\nbuild-shared = yes\n')
        (self.source / 'Makeconfig').write_text(
            'build-shared = yes\nbuild-programs = yes\n'
            'common-objpfx = $(objdir)/\nobjpfx = $(objdir)/$(subdir)/\n')
        (self.source / 'elf/Makefile').write_text(
            'include ../Makeconfig\n'
            '$(objpfx)rtld-libc.a: $(objpfx)librtld.mk FORCE\n'
            '\t$(MAKE) -f $< -f rtld-Rules\n')
        for name in ('alpha', 'beta'):
            (self.source / name / 'Makefile').write_text(
                'include ../Makeconfig\nall:\n\t@touch child-target-ran\n')
        self.generated = self.build / 'elf/librtld.mk'
        self.generated.write_text('rtld-alpha = one.os one.os two.os\n'
                                  'rtld-beta = three.os\nrtld-subdirs = alpha beta\n')
        (self.source / 'elf/rtld-Rules').write_text(
            '.PHONY: rtld-all\nrtld-all:\n'
            'ifndef rtld-modules\ninclude ../Makeconfig\n'
            'rtld-all: $(objpfx)rtld-libc.a\n'
            'define rtld-subdir-make\n'
            '$(MAKE) $(subdir-args) objdir=$(objdir) -f Makefile -f ../elf/rtld-Rules rtld-all '
            "rtld-modules='$(addprefix rtld-,$(rtld-$*))'\nendef\n"
            'subdir-args = subdir=$* -C $(..)$* ..=../\n'
            'else\nrtld-all: $(addprefix $(objpfx),$(rtld-modules))\nendif\n')

    def run_graph(self):
        return GRAPH.export(self.source, self.build, self.root / 'output', 'make')

    def test_dynamic_contexts_preserve_repeated_members_original_command_and_order(self):
        result = self.run_graph()
        self.assertEqual([c['id'] for c in result['context_inventory']],
                         ['ordinary-root', 'ordinary-subdir-alpha', 'ordinary-subdir-beta', 'ordinary-subdir-elf',
                          'rtld-driver', 'rtld-child-alpha', 'rtld-child-beta'])
        driver, alpha, beta = result['rows'][-3:]
        self.assertEqual(alpha['context']['modules'], ['rtld-one.os', 'rtld-one.os', 'rtld-two.os'])
        self.assertEqual(alpha['context']['original_recursive_command'][-1],
                         'rtld-modules=rtld-one.os rtld-one.os rtld-two.os')
        self.assertEqual(driver['fields']['MAKECMDGOALS'], '')
        self.assertEqual(driver['driver_origin']['explicit_goals'], [])
        self.assertEqual([Path(f['path']).name for f in driver['makefiles']],
                         ['librtld.mk', 'rtld-Rules', 'Makeconfig', 'graph.mk'])
        self.assertEqual([Path(f['path']).name for f in alpha['makefiles']],
                         ['Makefile', 'Makeconfig', 'rtld-Rules', 'graph.mk'])
        self.assertEqual(driver['fields']['rtld-archive-inputs'].split(),
                         alpha['fields']['rtld-required-outputs'].split()
                         + beta['fields']['rtld-required-outputs'].split())
        self.assertTrue(result['declared_context_inventory_complete'])
        for key in ('dependency_graph_complete', 'action_graph_complete',
                    'unit_inventory_complete', 'assembly_lowering_qualified'):
            self.assertFalse(result[key])
        self.assertFalse(list(self.source.rglob('*target-ran')))

    def test_child_membership_is_dynamic_not_a_fixed_directory_list(self):
        self.generated.write_text('rtld-beta = beta.os beta.os\nrtld-subdirs = beta\n')
        result = self.run_graph()
        self.assertEqual([r['subdir'] for r in result['rows'] if r['context']['kind'] == 'rtld-child'], ['beta'])
        self.assertEqual(result['rows'][-1]['context']['modules'], ['rtld-beta.os', 'rtld-beta.os'])

    def test_missing_generated_driver_input_does_not_run_a_generator(self):
        self.generated.unlink()
        with self.assertRaisesRegex(ValueError, 'required make include was not parsed'):
            self.run_graph()
        self.assertFalse(self.generated.exists())

    def test_missing_rtld_child_include_is_not_hidden_by_stop(self):
        with (self.source / 'alpha/Makefile').open('a') as stream:
            stream.write('ifdef rtld-modules\ninclude missing-child.mk\nendif\n')
        with self.assertRaisesRegex(ValueError, 'required make include was not parsed'):
            self.run_graph()

    def test_unknown_driver_callsite_is_refused(self):
        path = self.source / 'elf/Makefile'
        path.write_text(path.read_text().replace('-f $< -f rtld-Rules', '-f $< -f rtld-Rules changed-goal'))
        with self.assertRaisesRegex(ValueError, 'driver callsite'):
            self.run_graph()

    def test_changed_recursive_command_is_refused(self):
        path = self.source / 'elf/rtld-Rules'
        path.write_text(path.read_text().replace(' -f Makefile', ' -f other.mk'))
        with self.assertRaisesRegex(ValueError, 'original rtld recursive command'):
            self.run_graph()

    def test_recursive_executable_must_match_selected_make_even_with_identical_tail(self):
        path = self.source / 'elf/rtld-Rules'
        original = path.read_text()
        for index, executable in enumerate(('/bin/false', 'false', '/missing/make')):
            with self.subTest(executable=executable):
                path.write_text(original.replace('$(MAKE) $(subdir-args)', executable + ' $(subdir-args)'))
                with self.assertRaisesRegex(ValueError, 'recursive executable is not the selected pinned make'):
                    GRAPH.export(self.source, self.build, self.root / ('executable-' + str(index)), 'make')

    def test_recursive_executable_accepts_canonical_alias_but_not_another_make_basename(self):
        path = self.source / 'elf/rtld-Rules'
        original = path.read_text()
        alias = self.root / 'selected-make-alias'
        alias.symlink_to(Path(shutil.which('make')).resolve())
        path.write_text(original.replace('$(MAKE) $(subdir-args)', str(alias) + ' $(subdir-args)'))
        result = self.run_graph()
        self.assertEqual(result['rows'][-1]['context']['original_recursive_command'][0], str(alias))
        impostor = self.root / 'other/make'
        impostor.parent.mkdir()
        impostor.write_text('#!/bin/sh\nexit 0\n')
        impostor.chmod(0o755)
        path.write_text(original.replace('$(MAKE) $(subdir-args)', str(impostor) + ' $(subdir-args)'))
        with self.assertRaisesRegex(ValueError, 'recursive executable is not the selected pinned make'):
            GRAPH.export(self.source, self.build, self.root / 'impostor', 'make')

    def test_recursive_make_path_entries_resolve_from_driver_cwd(self):
        rule = self.source / 'elf/rtld-Rules'
        rule.write_text(rule.read_text().replace('$(MAKE) $(subdir-args)', 'make $(subdir-args)'))
        selected = Path(shutil.which('make')).resolve()
        previous = Path.cwd()
        os.chdir(self.root)
        try:
            for index, entry in enumerate(('relative-tools', '')):
                with self.subTest(entry=entry):
                    directory = self.source / 'elf' / entry
                    directory.mkdir(exist_ok=True)
                    impostor = directory / 'make'
                    impostor.write_text('#!/bin/sh\nexit 0\n')
                    impostor.chmod(0o755)
                    search = entry + os.pathsep + str(selected.parent)
                    with mock.patch.dict(os.environ, {'PATH': search}):
                        self.assertEqual(Path(shutil.which('make')).resolve(), selected)
                        with self.assertRaisesRegex(ValueError, 'recursive executable is not the selected pinned make'):
                            GRAPH.export(self.source, self.build, self.root / ('path-negative-' + str(index)), 'make')
                    impostor.unlink()
                    impostor.symlink_to(selected)
                    with mock.patch.dict(os.environ, {'PATH': search}):
                        result = GRAPH.export(self.source, self.build, self.root / ('path-positive-' + str(index)), 'make')
                    self.assertEqual(result['rows'][-1]['context']['original_recursive_command'][0], 'make')
                    impostor.unlink()
        finally:
            os.chdir(previous)

    def test_child_shared_profile_cannot_conflict_with_driver(self):
        with (self.source / 'alpha/Makefile').open('a') as stream:
            stream.write('ifdef rtld-modules\nbuild-shared = no\nendif\n')
        with self.assertRaisesRegex(ValueError, 'rtld child has a conflicting build-shared profile'):
            self.run_graph()

    def test_child_cannot_discard_required_repeated_modules(self):
        with (self.source / 'alpha/Makefile').open('a') as stream:
            stream.write('ifdef rtld-modules\noverride rtld-modules := rtld-two.os\nendif\n')
        with self.assertRaisesRegex(ValueError, 'discarded or changed'):
            self.run_graph()

    def test_external_source_override_is_explicitly_unsupported(self):
        with self.generated.open('a') as stream:
            stream.write('alpha-srcdir = /different/source\n')
        with self.assertRaisesRegex(ValueError, 'external rtld source overrides'):
            self.run_graph()

    def test_child_outside_ordinary_inventory_is_refused(self):
        self.generated.write_text('rtld-omitted = one.os\nrtld-subdirs = omitted\n')
        with self.assertRaisesRegex(ValueError, 'outside configured'):
            self.run_graph()

    def test_duplicate_child_directory_is_refused_without_losing_object_duplicates(self):
        with self.generated.open('a') as stream:
            stream.write('rtld-subdirs = alpha alpha\n')
        with self.assertRaisesRegex(ValueError, 'rtld subdirectory membership'):
            self.run_graph()

    def test_root_cannot_suppress_an_enabled_subdirectory_shared_profile(self):
        path = self.source / 'Makefile'
        path.write_text(path.read_text().replace('build-shared = yes', 'build-shared = no'))
        with self.assertRaisesRegex(ValueError, 'conflicting build-shared profiles'):
            self.run_graph()

    def test_rtld_driver_does_not_accept_a_new_default_goal(self):
        self.generated.write_text('different-default:\n' + self.generated.read_text())
        with self.assertRaisesRegex(ValueError, 'original default goal'):
            self.run_graph()

    def test_unknown_shared_profile_is_not_treated_as_disabled(self):
        path = self.source / 'Makefile'
        path.write_text(path.read_text().replace('build-shared = yes', 'build-shared = maybe'))
        with self.assertRaisesRegex(ValueError, 'build-shared profile'):
            self.run_graph()

    def test_added_removed_or_reordered_context_between_passes_is_refused(self):
        original = self.generated.read_text()
        for index, replacement in enumerate((
            'rtld-beta = three.os\nrtld-subdirs = beta\n',
            original.replace('alpha beta', 'beta alpha'),
            original + 'rtld-elf = elf.os\nrtld-subdirs = alpha beta elf\n')):
            with self.subTest(index=index):
                self.generated.write_text(original)
                count = self.root / ('count-' + str(index))
                wrapper = self.root / ('make-wrapper-' + str(index))
                wrapper.write_text(
                    '#!/usr/bin/env python3\nimport os, pathlib, sys\n'
                    'count = pathlib.Path(' + repr(str(count)) + ')\n'
                    "if sys.argv[1:] != ['--version']:\n"
                    ' n = int(count.read_text()) + 1 if count.exists() else 1\n'
                    ' count.write_text(str(n))\n'
                    ' if n == 8: pathlib.Path(' + repr(str(self.generated)) + ').write_text(' + repr(replacement) + ')\n'
                    'os.execv(' + repr(shutil.which('make')) + ", [sys.argv[0], *sys.argv[1:]])\n")
                wrapper.chmod(0o755)
                with self.assertRaisesRegex(ValueError, 'context inventory changed'):
                    GRAPH.export(self.source, self.build, self.root / ('changed-' + str(index)), str(wrapper))

    def test_library_variants_and_root_classes_use_make_filters_and_profile(self):
        with (self.source / 'alpha/Makefile').open('a') as stream:
            stream.write(
                'extra-libs = libone libtwo\n'
                'object-suffixes-libone = .o .os .oS\nobject-suffixes-libtwo = .os\n'
                'all-libone-routines = common static shared common\n'
                'all-libtwo-routines = secondary shared\n'
                'libone-static-only-routines = static\nlibone-shared-only-routines = shared\n'
                'libtwo-static-only-routines = shared\nlibtwo-inhibit-o = .o\n'
                'alltypes-libone = $(objpfx)libone.a $(objpfx)libone_pic.a $(objpfx)libone_nonshared.a\n'
                'install-bin = tool\ninstall-bin-script = shell-script shell-script\n'
                'install-rootsbin = root-tool\ninstall-sbin = sys-tool\nsysdep-others = tool\n'
                'install-others = /installed/loader\nothers = helper\n'
                'extra-objs = startup.os\ninstall-lib = library.a\n')
        result = self.run_graph()
        row = result['rows'][1]
        groups = dict(part.strip().split(':', 1) for part in row['fields']['extra-library-objects'].split(';') if part.strip())
        prefix = str(self.build / 'alpha') + '/'
        self.assertEqual(groups['libone/.o'].split(), [prefix + name for name in ['common.o', 'static.o', 'common.o']])
        self.assertEqual(groups['libone/.os'].split(), [prefix + name for name in ['common.os', 'shared.os', 'common.os']])
        self.assertEqual(groups['libone/.oS'].split(), [prefix + 'static.oS'])
        self.assertEqual(groups['libtwo/.os'].split(), [prefix + 'secondary.os'])
        self.assertNotIn('libtwo/.o', groups)
        roots = dict(part.strip().split(':', 1) for part in row['fields']['declared-output-classes'].split(';') if part.strip())
        self.assertEqual(roots['scripts'].split(), [prefix + 'shell-script'] * 2)
        self.assertEqual(roots['programs'].split(), [prefix + name for name in
                                                  ['tool', 'root-tool', 'sys-tool', 'helper', 'tool']])
        self.assertEqual(roots['install-only-locations'], '/installed/loader')
        self.assertEqual(roots['extra-objects'], prefix + 'startup.os')
        self.assertTrue(any(origin['variable'] == 'install-bin-script' and origin['path'].endswith('/alpha/Makefile')
                            for origin in result['profile_and_script_definition_candidates']))
        with (self.source / 'alpha/Makefile').open('a') as stream:
            stream.write('build-programs = no\n')
        result = GRAPH.export(self.source, self.build, self.root / 'disabled', 'make')
        roots = dict(part.strip().split(':', 1) for part in result['rows'][1]['fields']['declared-output-classes'].split(';') if part.strip())
        self.assertEqual(roots['scripts'], '')
        self.assertEqual(roots['programs'], '')
        self.assertEqual(roots['extra-objects'], prefix + 'startup.os')


if __name__ == "__main__":
    unittest.main()
