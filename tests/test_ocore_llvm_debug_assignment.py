"""Typed parser-normalized debug provenance; no emitted debugger fidelity claim."""
import hashlib
import ctypes as C
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline

DEBUG_VERSION = '\n!llvm.module.flags = !{!100}\n!100 = !{i32 2, !\"Debug Info Version\", i32 3}\n'

BODY = '''
define void @f(ptr %p, i32 %x) !dbg !3 {
entry:
  %local = alloca i32, align 4, !DIAssignID !11
  #dbg_declare(ptr %local, !6, !DIExpression(), !7)
  #dbg_value(i32 poison, !6, !DIExpression(), !7)
  store volatile i32 %x, ptr %p, align 4, !DIAssignID !8
  #dbg_assign(i32 undef, !6, !DIExpression(), !8, ptr %p, !DIExpression(), !7)
  #dbg_label(!9, !7)
  ret void
}
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!4, !12}
!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, producer: "fixture", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "debug.c", directory: "/fixture")
!2 = !DISubroutineType(types: !10)
!3 = distinct !DISubprogram(name: "f", scope: !1, file: !1, line: 1, type: !2, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0, retainedNodes: !10)
!4 = !{i32 2, !"Debug Info Version", i32 3}
!5 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!6 = !DILocalVariable(name: "x", scope: !3, file: !1, line: 1, type: !5)
!7 = !DILocation(line: 1, column: 1, scope: !3)
!8 = distinct !DIAssignID()
!9 = !DILabel(scope: !3, name: "label", file: !1, line: 1)
!10 = !{}
!11 = distinct !DIAssignID()
!12 = !{i32 7, !"debug-info-assignment-tracking", i1 true}
'''


class DebugAssignmentImport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = baseline.llvm_library()
        cls.pin = os.environ.get('OCORE_TEST_LLVM_SHA256', importer.PINNED_SHA256)
        if not re.fullmatch('[0-9a-f]{64}', cls.pin) or hashlib.sha256(cls.library.read_bytes()).hexdigest() != cls.pin:
            raise RuntimeError('LLVM parser differs from the explicit test identity')

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='ocore-debug-assignment-')
        self.addCleanup(temporary.cleanup)
        self.source = Path(temporary.name) / 'source.ll'

    def write(self, body):
        self.source.write_text('target triple = "aarch64-unknown-linux-gnu"\n'
                               f'target datalayout = "{baseline.LAYOUT}"\n' + body)

    def imported(self, body=BODY):
        self.write(body)
        return importer.import_module(self.source, self.library, expected_sha256=self.pin)

    def rejected_isolated(self, body):
        self.write(body)
        command = [sys.executable, '-c', '''import sys
from scripts.ocore_llvm_import import import_module, ImportFailure
try:
 import_module(sys.argv[1], sys.argv[2], expected_sha256=sys.argv[3])
except ImportFailure as error:
 print(str(error)); sys.exit(7)
sys.exit(9)
''', str(self.source), str(self.library), self.pin]
        result = subprocess.run(command, cwd=baseline.ROOT, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        return result.stdout

    def test_complete_record_anchors_and_typed_attachment_identities(self):
        module = self.imported()
        debug = module['provenance']['debug_metadata_source']
        self.assertTrue(debug['assignment_tracking'])
        self.assertFalse(debug['source_debug_fidelity'])
        self.assertEqual(debug['assignment_id_count'], 2)
        self.assertEqual([(r['id'], r['site']['source_instruction']) for r in debug['assignment_attachments']], [(0, 0), (1, 1)])
        self.assertEqual([(r['kind'], r['site']['source_instruction'], r['ordinal']) for r in debug['records']],
                         [('declare', 1, 0), ('value', 1, 1), ('assign', 2, 0), ('label', 2, 1)])
        rows = debug['functions'][0]['blocks'][0]['instructions']
        self.assertEqual([(r['opcode'], r['instruction'], r['instruction_count']) for r in rows], [(26, 0, 1), (28, 1, 1), (1, 2, 0)])
        operations = [row['operation'] for row in module['functions'][0]['blocks'][0]['instructions']]
        self.assertEqual([op['op'] for op in operations], ['alloca', 'store'])
        self.assertTrue(operations[1]['volatile'])
        self.assertEqual(module['provenance']['input_sha256'], hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertTrue(any('record-to-assignment-ID edges' in text and 'not realized' in text for text in module['provenance']['refinements']))

    def test_absent_false_and_true_flags_are_distinct(self):
        for flag, expected in [('', None), ('false', False), ('true', True)]:
            body = BODY.replace('!4, !12', '!4') if not flag else BODY.replace('i1 true', 'i1 ' + flag)
            self.assertIs(self.imported(body)['provenance']['debug_metadata_source']['assignment_tracking'], expected)
        module = self.imported('define void @plain() { ret void }')
        self.assertNotIn('debug_metadata_source', module['provenance'])

    def test_shared_attachment_identity_and_store_without_debug_record(self):
        module = self.imported('''define void @f(ptr %p) {
          store i32 1, ptr %p, !DIAssignID !0
          store volatile i32 2, ptr %p, !DIAssignID !0
          ret void
        }
        !0 = distinct !DIAssignID()
        ''' + DEBUG_VERSION)
        debug = module['provenance']['debug_metadata_source']
        self.assertEqual(debug['assignment_id_count'], 1)
        self.assertEqual([row['id'] for row in debug['assignment_attachments']], [0, 0])
        self.assertEqual(debug['records'], [])

    def test_intrinsic_owner_is_retained_with_actual_declaration(self):
        module = self.imported('''declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
        define void @f(ptr %p) {
          call void @llvm.memset.p0.i64(ptr %p, i8 0, i64 4, i1 false), !DIAssignID !0
          ret void
        }
        !0 = distinct !DIAssignID()
        ''' + DEBUG_VERSION)
        debug = module['provenance']['debug_metadata_source']
        self.assertEqual(debug['functions'][0]['blocks'], [])
        self.assertEqual(debug['functions'][1]['blocks'][0]['instructions'][0]['intrinsic'], 'llvm.memset.p0.i64')
        self.assertEqual(module['functions'][1]['blocks'][0]['instructions'][0]['operation']['op'], 'memory_set')

    def test_legacy_assign_is_explicitly_parser_normalized(self):
        body = BODY.replace('  #dbg_assign(i32 undef, !6, !DIExpression(), !8, ptr %p, !DIExpression(), !7)',
            '  call void @llvm.dbg.assign(metadata i32 undef, metadata !6, metadata !DIExpression(), metadata !8, metadata ptr %p, metadata !DIExpression()), !dbg !7')
        # A module cannot mix legacy intrinsics and new debug records.
        body = re.sub(r'^  #dbg_(declare|value|label).*\n', '', body, flags=re.M)
        body = 'declare void @llvm.dbg.assign(metadata, metadata, metadata, metadata, metadata, metadata)\n' + body
        module = self.imported(body)
        self.assertEqual([r['kind'] for r in module['provenance']['debug_metadata_source']['records']], ['assign'])
        self.assertFalse(any(f['name'].startswith('llvm.dbg.') for f in module['functions']))
        self.assertTrue(any('upgrades legacy llvm.dbg.*' in text for text in module['provenance']['refinements']))

    def test_wrong_flag_shape_behavior_and_duplicate_reject(self):
        for before, after in [('i32 7', 'i32 2'), ('i32 7', 'i64 7'), ('i1 true', 'i32 1')]:
            with self.subTest(after=after):
                self.rejected_isolated(BODY.replace(before, after))

    @contextmanager
    def parsed(self, body=BODY):
        self.write(body)
        a = importer.LLVM(self.library, self.pin)
        context, module, message = a.ContextCreate(), importer.P(), importer.P()
        data = self.source.read_bytes()
        buffer = a.CreateMemoryBufferWithMemoryRangeCopy(data, len(data), b"debug-test")
        try:
            self.assertEqual(a.ParseIRInContext2(context, buffer, C.byref(module), C.byref(message)), 0)
            yield a, context, module
        finally:
            if message:
                a.DisposeMessage(message)
            if module:
                a.DisposeModule(module)
            a.DisposeMemoryBuffer(buffer)
            a.ContextDispose(context)

    def test_parsed_duplicate_flag_and_malformed_node_are_rejected(self):
        # Inject via the real C API after parsing, before our shape preflight;
        # raw duplicate flags may abort inside LLVM's parser itself.
        with self.parsed() as (a, context, module):
            entries = (importer.P * a.GetNamedMetadataNumOperands(module, b"llvm.module.flags"))()
            a.GetNamedMetadataOperands(module, b"llvm.module.flags", entries)
            add = a.lib.LLVMAddNamedMetadataOperand
            add.argtypes, add.restype = [importer.P, C.c_char_p, importer.P], None
            add(module, b"llvm.module.flags", entries[-1])
            with self.assertRaisesRegex(importer.ImportFailure, "unique i32 Max/i1"):
                importer.Importer(a, context, module).module_metadata()
        with self.parsed() as (a, context, module):
            function = a.GetFirstFunction(module)
            block = a.GetFirstBasicBlock(function)
            instruction = a.GetFirstInstruction(block)
            kind = a.GetMDKindIDInContext(context, b"DIAssignID", 10)
            empty = a.MDNodeInContext2(context, None, 0)
            assign = a.lib.LLVMSetMetadata
            assign.argtypes, assign.restype = [importer.P, importer.U, importer.P], None
            assign(instruction, kind, a.MetadataAsValue(context, empty))
            with self.assertRaisesRegex(importer.ImportFailure, "zero-operand typed DIAssignID"):
                importer.preflight_debug_assignment_metadata(a, context, module)

    def test_raw_wrong_kind_forward_reference_is_explicit_parser_normalization(self):
        body = 'define void @f(ptr %p) { store i32 1, ptr %p, !DIAssignID !0 ret void }\n!0 = !{}' + DEBUG_VERSION
        module = self.imported(body)
        self.assertNotIn('debug_metadata_source', module['provenance'])
        self.assertEqual(module['provenance']['input_sha256'], hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertTrue(any('silently omitted' in note and 'dcc3606807c989700e0ac1cac18c31741bcd40d9' in note
                            for note in module['provenance']['refinements']))

    def test_wrong_attachment_node_owner_and_global_reject_without_assert(self):
        for body in ['define i32 @f(i32 %x) { %v = add i32 %x, 1, !DIAssignID !0 ret i32 %v }\n!0 = distinct !DIAssignID()',
                     '@g = global i32 1, !DIAssignID !0\n!0 = distinct !DIAssignID()']:
            with self.subTest(body=body):
                self.rejected_isolated(body + DEBUG_VERSION)

    def test_unsupported_real_declare_value_and_unknown_metadata_reject(self):
        self.assertIn('DEBUG_RECORD_DECLARE_VALUE', self.rejected_isolated(BODY.replace('#dbg_value(', '#dbg_declare_value(')))
        self.assertIn('unsupported metadata', self.rejected_isolated('define void @f(ptr %p) { store i32 1, ptr %p, !novel.contract !0 ret void }\n!0 = !{}'))

    def test_unknown_c_api_kind_and_audit_mismatch_reject(self):
        original = importer.LLVM.__init__
        for kind in (99, 0):
            def changed(api, *args):
                original(api, *args)
                api.DbgRecordGetKind = lambda record: kind
            with self.subTest(kind=kind), patch.object(importer.LLVM, '__init__', changed), self.assertRaises(importer.ImportFailure):
                self.imported()

    def test_source_ranges_retain_compiler_only_intrinsic_operations(self):
        module = self.imported('''declare void @llvm.assume(i1)
        define void @f(i1 %x) {
          call void @llvm.assume(i1 %x)
          ret void
        }
        !llvm.module.flags = !{!0}
        !0 = !{i32 7, !"debug-info-assignment-tracking", i1 false}
        ''')
        debug = module['provenance']['debug_metadata_source']
        row = debug['functions'][1]['blocks'][0]['instructions'][0]
        self.assertEqual(row['intrinsic'], 'llvm.assume')
        self.assertEqual(row['opcode'], 45)
        self.assertEqual(row['instruction_count'], 1)
        self.assertEqual(len(module['functions']), 2)


if __name__ == '__main__':
    unittest.main()
