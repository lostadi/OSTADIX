"""Declaration checks for the NativeIR to MIR route corpus (milestone M1).

These tests need no ISA toolchain, no ocorec and execute no compiled code.
They check what this stage declares before any result exists:

- the corpus generator (scripts/ocore_native_mir_corpus.py) is deterministic
  across processes with different hash seeds;
- the committed manifest equals a fresh generation (every field except the
  reference digest, which is checked separately below);
- the reference digest: the committed per-module digests of a fixed subset
  of modules are recomputed here with the Python reference
  (scripts/ocore_native_mir_reference.py) alone, the committed totals are
  consistent, and the committed reference sha256 is that of the current
  reference file. The full ordered digest over every family 1-9 vector is
  recomputed by "ocore_native_mir_corpus.py check" (about 27 s), not here;
- every corpus module is structurally what the manifest says;
- mutants.json is well formed, and every guard mutant except MB, MP and MC
  is declared for all its recorded sites at once;
- the trap markers are declared for every ISA, leg and trap class, and the
  assembly reader finds the declared instructions;
- every family 12 refusal code is one docs/OCORE.md lists for the route.

They also check the execution harness (scripts/check_ocore_native_mir_route.py)
without a toolchain or an emulator: attest() refuses bypass controls B1-B6 and
B8 on synthetic receipts, the guard scan refuses a mutated document, a
missing runner and a fake fourth catalog target are red, --corrupt-reference
logic exits 31 only on exactly the injected detections, the batch-validity
rule, and the mutant engine on receipts built in the test with the pinned
ocorec (OCORE_TEST_OCOREC; "--emit asm", nothing is assembled or executed).
On synthetic ELF files they check that an executed carrier must contain the
code of the object it was linked from (bind_executable), how a mutant kill
is classified, that a mutant op which changes nothing is an engine error,
the tool pins, and the exit and status of every mode with and without
--unpinned-tools.

EndToEndRouteCheckTests run the harness as a whole program, as a user runs
it ("python3 -I scripts/check_ocore_native_mir_route.py ..." in a
subprocess), with the real tools: four plain runs filtered by --only to two
small modules (a filtered run is always red, so they assert on the exact
list of failures, which the test derives from the declared inputs and the
per-module records, and on every module record) and six --self-test runs.
Together they exercise the gating of main_run and finish(): the pins and the
--pins override, --unpinned-tools, missing emulators with and without
--allow-unmet, the manifest digest, the coverage gate, the execution
challenge, the refusal-code gate, family 10 and the audit census, the mutant
matrix and every bypass control. They take about three minutes (two runs at
a time, --jobs 2 each) and need these tools, named by environment variables:

- OCORE_TEST_OCOREC: the pinned ocorec. When unset, target/release/ocorec
  or target/debug/ocorec of this checkout, as for the other tests.
- OCORE_TEST_INTERPRETER: the pinned ocore_native_interpret_vectors command.
- OCORE_TEST_CLANG and OCORE_TEST_LD_LLD: the pinned clang and ld.lld.
- OCORE_TEST_QEMU_AARCH64 and OCORE_TEST_QEMU_RISCV64: the pinned qemu-user
  emulators.
- OCORE_TEST_LLVM_LIBRARY: the pinned LLVM shared library that ocorec's LLVM
  import parses with.

Only OCORE_TEST_OCOREC has a default. When any other variable is unset, or
a tool it names is not an executable file (the library: not a file), every
end-to-end test FAILS with a message naming the variable; none is skipped
(OCORE_TEST_ALLOW_MISSING_OCOREC does not apply to them). The assertions are
those of a machine whose tools equal tests/fixtures/ocore_native_mir_route/
tool-pins.json; with other tools the pinned assertions fail by design.

The execution boundary (the harness header's "Execution boundary"):
PinnedFileTests check the pinned file and its read lease, the sealed
in-memory file, the runner's refusals, the private bin directory, the end
of a run and that no program is started outside Runner.run, on files the
test owns. One of them waits for the kernel's lease-break time (45 s by
default). ToolSwapControlTests (controls b, b2, c, d; they need
OCORE_TEST_OCOREC) copy the pinned ocorec into a directory of the test and
let the harness hash it. They then open it for writing, rename another file
over it and back, or swap its directory and back, or they map it for
writing before the harness opens it and write a stand-in through the
mapping; the stand-in must never run, and a tool someone asked to write, or
a renamed one, is refused from then on. SwapRunControlTests (controls a, e,
f, g and the object controls; they need every tool, up to forty seconds
each) run the harness as a program filtered to one module under a driver
that performs one swap at a defined point of the harness's own functions:
the first reviewer's attack (the qemu-aarch64 link repointed to a stand-in
right after the tools are hashed), the second reviewer's attack at two
points (another process opens the hashed emulator for writing and writes a
stand-in through a shared mapping, right after the tools are hashed and
when a worker is about to run the emulator), the bound mir.exe replaced on
disk by a stand-in that runs emitter.exe, and the attested mir.o replaced on
disk by the emitter's object before the link. The stand-ins log when they
run or are opened; the log must stay empty, the bound modules must pass, and
the repointed or written emulator must make the run red by name.

OCORE_TEST_HARNESS names the harness script under test (default: this
checkout's scripts/check_ocore_native_mir_route.py). It is loaded for every
test in this module and run by the end-to-end tests, so a private copy (in a
tree with the same scripts/, tests/fixtures/ and docs/ layout) can be checked
without touching the checkout.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import hashlib
import importlib.util
import json
import mmap
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[1]
GENERATOR = REPO / "scripts" / "ocore_native_mir_corpus.py"
REFERENCE = REPO / "scripts" / "ocore_native_mir_reference.py"
FIXTURES = REPO / "tests" / "fixtures" / "ocore_native_mir_route"
MANIFEST = FIXTURES / "manifest.json"
MUTANTS = FIXTURES / "mutants.json"
DOCS = REPO / "docs" / "OCORE.md"


def _load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ref = _load("ocore_native_mir_reference", REFERENCE)
corpus = _load("ocore_native_mir_corpus", GENERATOR)
# The harness under test (OCORE_TEST_HARNESS, default this checkout's script).
HARNESS_SCRIPT = Path(os.environ.get("OCORE_TEST_HARNESS")
                      or REPO / "scripts" / "check_ocore_native_mir_route.py").resolve()
harness = _load("check_ocore_native_mir_route", HARNESS_SCRIPT)

# Prints the SHA-256 of every file "generate" would write (sorted by path),
# and the file count, without touching the disk.
FILES_DIGEST = r"""
import hashlib, importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("ocore_native_mir_corpus", sys.argv[1])
corpus = importlib.util.module_from_spec(spec)
sys.modules["ocore_native_mir_corpus"] = corpus
spec.loader.exec_module(corpus)
files = {}
for entry in corpus.iter_corpus():
    files.update(corpus.entry_files(entry))
digest = hashlib.sha256()
for path in sorted(files):
    digest.update(b"%s\0%d\0" % (path.encode(), len(files[path])))
    digest.update(files[path])
print(digest.hexdigest(), len(files))
"""

# The subset whose reference digests are recomputed in the unit test: every
# x86_64 module, plus the first module of every semantic family on every other
# ISA (including the riscv64-lp64 boundary module). The other aarch64 and
# riscv64 module digests are checked by cross-ISA equality, since those
# modules differ from the x86_64 ones only in their target fields.
SUBSET_ISA = "x86_64"
PRIMARY_ISAS = ("x86_64", "aarch64", "riscv64")


_ENTRIES = []


def all_entries():
    """Every corpus entry, generated once per test process."""
    if not _ENTRIES:
        _ENTRIES.extend(corpus.iter_corpus())
    return _ENTRIES


def semantic_entries():
    return [e for e in all_entries() if e["family"] in corpus.SEMANTIC_FAMILIES]


def documented_refusal_codes():
    text = DOCS.read_text()
    start = text.index("**Refusal codes.**")
    paragraph = text[start:text.index("\n\n", start)]
    return set(re.findall(r"`([a-z0-9-]+)`", paragraph))


def _start_digest_process(seed):
    environment = dict(os.environ, PYTHONHASHSEED=str(seed))
    return subprocess.Popen([sys.executable, "-B", "-c", FILES_DIGEST, str(GENERATOR)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=environment, cwd=str(REPO))


class CorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Two independent generations run while this process builds its own.
        cls.processes = [_start_digest_process(seed) for seed in (1, 2654435761)]
        cls.manifest = json.loads(MANIFEST.read_text())
        cls.entries = all_entries()
        cls.fresh = corpus.manifest_document(with_reference=False)

    @classmethod
    def tearDownClass(cls):
        for process in cls.processes:
            if process.poll() is None:
                process.kill()
            process.communicate()

    def test_generation_is_deterministic_across_processes(self):
        outputs = []
        for process in self.processes:
            stdout, stderr = process.communicate(timeout=300)
            self.assertEqual(process.returncode, 0, stderr.decode())
            outputs.append(stdout.decode().split())
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(len(outputs[0][0]), 64)
        self.assertGreater(int(outputs[0][1]), 1000)

    def test_generation_is_deterministic_in_process(self):
        again = list(corpus.iter_corpus(("riscv64-lp64",)))
        first = [e for e in self.entries if e["isa"] == "riscv64-lp64"]
        self.assertEqual([corpus.entry_files(e) for e in first],
                         [corpus.entry_files(e) for e in again])

    def test_manifest_equals_fresh_generation(self):
        committed = dict(self.manifest)
        self.assertIsNotNone(committed.pop("reference"))
        fresh = dict(self.fresh)
        self.assertIsNone(fresh.pop("reference"))
        differing = sorted(k for k in set(committed) | set(fresh)
                           if committed.get(k) != fresh.get(k))
        self.assertEqual(differing, [])

    def test_modules_are_what_the_manifest_says(self):
        records = {}
        for family, per_family in self.manifest["families"].items():
            for isa, per_isa in per_family.items():
                for record in per_isa["modules"]:
                    records[(isa, family, record["name"])] = record
        seen = set()
        for entry in self.entries:
            key = (entry["isa"], entry["family"], entry["name"])
            self.assertNotIn(key, seen)
            seen.add(key)
            record = records[key]
            module = entry["module"]
            config = corpus.ISAS[entry["isa"]]
            with self.subTest(module=key):
                self.assertEqual(entry["module_bytes"], corpus.canonical(module))
                self.assertEqual(record["sha256"],
                                 hashlib.sha256(entry["module_bytes"]).hexdigest())
                self.assertEqual(record["function_count"], len(module["functions"]))
                self.assertEqual(module["format"], "ocore-native-module-v1")
                self.assertEqual(entry["target"], entry["target_override"] or config["target"])
                # Some family 12 modules change the triple's vendor/OS or the
                # ABI on purpose (non-elf-profile, unsupported-frontend-abi);
                # the architecture always matches the ISA.
                self.assertEqual(module["target"]["triple"].split("-")[0],
                                 config["triple"].split("-")[0])
                if entry["family"] == "12-refused":
                    self.assertEqual(record["expected"], entry["expected"])
                    self.assertEqual(entry["vectors"], [])
                    continue
                self.assertEqual(module["target"]["triple"], config["triple"])
                self.assertEqual(module["target"]["abi"], config["abi"])
                self.assertEqual(entry["expected"]["route"], "admitted")
                self.assertEqual(module["provenance"]["source_function_count"],
                                 len(module["functions"]))
                self.assertEqual(record["value_vectors"],
                                 sum(v["kind"] == "value" for v in entry["vectors"]))
                self.assertEqual(record["trap_vectors"],
                                 sum(v["kind"] == "trap" for v in entry["vectors"]))
                self.assertGreater(len(entry["vectors"]), 0)
                self._check_vectors(entry)
        self.assertEqual(seen, set(records))

    def _check_vectors(self, entry):
        types = entry["module"]["types"]
        defined = {f["name"]: f for f in entry["module"]["functions"]
                   if f.get("blocks") is not None}
        for vector in entry["vectors"]:
            meta = entry["functions"][vector["function"]]
            function = defined[vector["function"]]
            self.assertEqual(function["linkage"], "external")
            params = function["signature"]["params"]
            self.assertEqual(len(vector["args"]), len(params), vector)
            self.assertEqual(len(vector["raw_args"]), len(params), vector)
            self.assertEqual(len(meta["params"]), len(params), vector)
            for arg, raw, ty in zip(vector["args"], vector["raw_args"], params):
                self.assertEqual(types[ty]["kind"], "int")
                self.assertTrue(arg.isdigit() and raw.isdigit(), vector)
                self.assertLess(int(arg), 1 << types[ty]["bits"], vector)
                self.assertLess(int(raw), 1 << 64, vector)
                self.assertEqual(int(raw) & ((1 << types[ty]["bits"]) - 1), int(arg), vector)
            self.assertIn(vector["kind"], ("value", "trap"))
            if vector["kind"] == "trap":
                self.assertIn(vector["trap"], corpus.TRAP_CODES)
            else:
                self.assertIsNone(vector["trap"])


    def test_mask_consumers_read_the_unmasked_result(self):
        # Rule width.mask: every narrow add/sub/mul/shl result is read, in the
        # same body and before any re-mask, by each declared consumer.
        entry = next(e for e in self.entries
                     if e["isa"] == "x86_64" and e["name"] == "mask-consumers")
        functions = {f["name"]: f for f in entry["module"]["functions"]}
        called = {v["function"] for v in entry["vectors"]}
        for width in corpus.WIDTHS:
            if width == 64:
                continue
            for kind in corpus.WIDTH_MASK_OPS:
                for consumer in corpus.MASK_CONSUMERS:
                    name = "c_%s_w%d_%s" % (kind, width, consumer)
                    with self.subTest(function=name):
                        self.assertIn(name, called)
                        (block,) = functions[name]["blocks"]
                        operations = [i["operation"] for i in block["instructions"]]
                        self.assertFalse(any(o["op"] == "call" for o in operations))
                        position = next(i for i, o in enumerate(operations)
                                        if o["op"] == "binary" and o["kind"] == kind)
                        produced = block["instructions"][position]["result"]["id"]
                        self.assertEqual(block["instructions"][position]["result"]["ty"],
                                         width)
                        reader = operations[position + 1]
                        operands = [reader.get(k) for k in ("value", "lhs")]
                        self.assertIn({"kind": "value", "id": produced}, operands)
                        self.assertEqual(reader["op"], {"zext": "cast", "lshr": "binary",
                                                        "ult": "i_cmp"}[consumer])
                        if consumer == "zext":
                            self.assertEqual(reader["kind"], "z_ext")


    def test_signed_mask_consumers_read_the_unmasked_result(self):
        # Rule width.mask after a_shr, s_div, s_rem, s_ext and abs: each result
        # is read, in the same body and before any re-mask, by each consumer;
        # every division has a declared zero-divisor trap vector.
        entry = next(e for e in self.entries
                     if e["isa"] == "x86_64" and e["name"] == "mask-consumers-signed")
        functions = {f["name"]: f for f in entry["module"]["functions"]}
        called = {v["function"] for v in entry["vectors"]}
        narrow = [w for w in corpus.WIDTHS if w < 64]
        expected = []
        for width in narrow:
            for kind in corpus.SIGNED_MASK_OPS:
                expected += [("c_%s_w%d_%s" % (kind, width, c), "binary", kind, width)
                             for c in corpus.SIGNED_MASK_CONSUMERS]
        for source in narrow:
            for target in (w for w in narrow if w > source):
                expected += [("c_sext_%d_%d_%s" % (source, target, c), "cast", "s_ext",
                              target) for c in corpus.SIGNED_MASK_CONSUMERS]
        expected += [("c_abs_w32_%s" % c, "integer_abs", None, 32)
                     for c in corpus.SIGNED_MASK_CONSUMERS]
        self.assertEqual(sorted(functions), sorted(e[0] for e in expected))
        traps = {}
        for vector in entry["vectors"]:
            if vector["kind"] == "trap":
                self.assertEqual(vector["trap"], "division_by_zero")
                self.assertEqual(vector["args"][1], "0")
                traps.setdefault(vector["function"], 0)
                traps[vector["function"]] += 1
            else:
                self.assertFalse(vector["function"].startswith(("c_s_div", "c_s_rem"))
                                 and vector["args"][1] == "0", vector)
        for name, op, kind, width in expected:
            with self.subTest(function=name):
                self.assertIn(name, called)
                self.assertEqual(traps.get(name, 0),
                                 2 if kind in ("s_div", "s_rem") else 0)
                (block,) = functions[name]["blocks"]
                operations = [i["operation"] for i in block["instructions"]]
                self.assertFalse(any(o["op"] == "call" for o in operations))
                position = next(i for i, o in enumerate(operations)
                                if o["op"] == op and (kind is None or o["kind"] == kind))
                produced = block["instructions"][position]["result"]["id"]
                self.assertEqual(block["instructions"][position]["result"]["ty"], width)
                reader = operations[position + 1]
                operands = [reader.get(k) for k in ("value", "lhs")]
                self.assertIn({"kind": "value", "id": produced}, operands)
                consumer = name.rsplit("_", 1)[1]
                self.assertEqual(reader["op"], {"zext": "cast", "lshr": "binary",
                                                "eq": "i_cmp"}[consumer])
                if consumer == "eq":
                    self.assertEqual(reader["predicate"], "eq")
                    self.assertEqual(reader["rhs"]["bits"], str((1 << width) - 1))


class ReferenceDigestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST.read_text())
        cls.reference = cls.manifest["reference"]

    def test_reference_identity_and_line(self):
        reference = self.reference
        self.assertEqual(reference["reference_script"], "scripts/ocore_native_mir_reference.py")
        self.assertEqual(reference["reference_sha256"],
                         hashlib.sha256(REFERENCE.read_bytes()).hexdigest())
        self.assertRegex(reference["line"],
                         r"^OCORE-NATIVE-MIR digest=[0-9a-f]{16} cases=\d+ traps=\d+$")
        self.assertEqual(reference["line"], corpus.digest_line(
            int(reference["digest"], 16), reference["cases"], reference["traps"]))
        self.assertEqual(reference["declared_kind_mismatches"], [])
        self.assertEqual(reference["encoding"]["outcome_tags"], {"value": 0, "trap": 1})
        self.assertEqual(reference["encoding"]["trap_codes"],
                         {"division_by_zero": 1, "explicit_trap": 2, "unreachable": 3})

    def test_reference_totals_are_consistent(self):
        reference, totals = self.reference, self.manifest["totals"]
        modules = reference["modules"]
        self.assertEqual(reference["cases"], sum(m["cases"] for m in modules))
        self.assertEqual(reference["traps"], sum(m["traps"] for m in modules))
        self.assertEqual(reference["cases"], totals["value_vectors"] + totals["trap_vectors"])
        self.assertEqual(reference["traps"], totals["trap_vectors"])
        for isa, line in reference["per_isa"].items():
            mine = [m for m in modules if m["isa"] == isa]
            self.assertEqual(line["cases"], sum(m["cases"] for m in mine))
            self.assertEqual(line["traps"], sum(m["traps"] for m in mine))
        # Manifest order is iter_corpus order over the semantic families.
        order = [(e["isa"], e["family"], e["name"], e["module_bytes"])
                 for e in semantic_entries()]
        self.assertEqual([(m["isa"], m["family"], m["name"], m["module_sha256"])
                          for m in modules],
                         [(i, f, n, hashlib.sha256(b).hexdigest()) for i, f, n, b in order])

    def _subset(self):
        first = {}
        chosen = []
        for entry in semantic_entries():
            key = (entry["isa"], entry["family"])
            take = entry["isa"] == SUBSET_ISA or key not in first
            first.setdefault(key, entry["name"])
            if take:
                chosen.append(entry)
        return chosen

    def test_reference_subset_recomputed(self):
        committed = {(m["isa"], m["family"], m["name"]): m for m in self.reference["modules"]}
        subset = self._subset()
        self.assertGreater(len(subset), 135)
        fold = corpus.ReferenceFold()
        for entry in subset:
            fold.add_entry(entry, corpus.reference_outcomes(entry, ref))
        recomputed = {(m["isa"], m["family"], m["name"]): m for m in fold.modules}
        for key, record in recomputed.items():
            with self.subTest(module=key):
                self.assertEqual(record, committed[key])
        self.assertEqual(fold.mismatches, [])
        self.assertTrue(any(m["traps"] for m in fold.modules))

    def test_reference_digests_agree_across_primary_isas(self):
        by_key = {}
        for record in self.reference["modules"]:
            if record["isa"] in PRIMARY_ISAS:
                by_key.setdefault((record["family"], record["name"]), {})[record["isa"]] = (
                    record["cases"], record["traps"], record["digest"])
        self.assertEqual(len(by_key), 135)
        for key, per_isa in by_key.items():
            with self.subTest(module=key):
                self.assertEqual(sorted(per_isa), sorted(PRIMARY_ISAS))
                self.assertEqual(len(set(per_isa.values())), 1, per_isa)
        lines = {self.reference["per_isa"][isa]["digest"] for isa in PRIMARY_ISAS}
        self.assertEqual(len(lines), 1)

    def test_digest_detects_one_changed_outcome(self):
        entry = next(e for e in semantic_entries()
                     if e["isa"] == "x86_64" and e["family"] == "8-control-calls" and any(v["kind"] == "trap" for v in e["vectors"]))
        outcomes = corpus.reference_outcomes(entry, ref)

        def digest(items):
            fold = corpus.ReferenceFold()
            fold.add_entry(entry, items)
            return fold.digest

        base = digest(outcomes)
        value_at = next(i for i, o in enumerate(outcomes) if o["outcome"] == "value")
        trap_at = next(i for i, o in enumerate(outcomes) if o["outcome"] == "trap")
        flipped = copy.deepcopy(outcomes)
        flipped[value_at]["bits"] = str(int(flipped[value_at]["bits"]) ^ 1)
        self.assertNotEqual(digest(flipped), base)
        for cause in corpus.TRAP_CODES:
            if cause == outcomes[trap_at]["cause"]:
                continue
            changed = copy.deepcopy(outcomes)
            changed[trap_at]["cause"] = cause
            self.assertNotEqual(digest(changed), base)
        # A value equal to a trap code still differs from that trap.
        as_value = copy.deepcopy(outcomes)
        as_value[trap_at] = {"outcome": "value",
                             "bits": str(corpus.TRAP_CODES[outcomes[trap_at]["cause"]])}
        self.assertNotEqual(digest(as_value), base)

    def test_unadmitted_outcomes_stop_the_digest(self):
        for outcome in ({"outcome": "void"}, {"outcome": "step_limit"},
                        {"outcome": "trap", "cause": "other"}):
            with self.assertRaises(corpus.ReferenceError_):
                corpus.outcome_words(outcome)


class DeclarationTests(unittest.TestCase):
    def test_mutants_are_well_formed(self):
        document = json.loads(MUTANTS.read_text())
        self.assertEqual(document["format"], "ocore-native-mir-mutants-v1")
        isas = ["x86_64", "aarch64", "riscv64"]
        self.assertEqual(document["isas"], isas)
        outcomes = set(document["outcomes"])
        self.assertEqual(outcomes, {"killed-by-execution", "killed-by-scan-only", "survives"})
        mutants = document["mutants"]
        self.assertEqual(len(mutants), 12)
        identifiers = [m["id"] for m in mutants]
        self.assertEqual(len(set(identifiers)), 12)
        guard_kinds = {"zero_divisor", "signed_overflow", "count_mask", "width_mask",
                       "i1_mask", "sign_view", "entry_mask", "return_extension"}
        for mutant in mutants:
            with self.subTest(mutant=mutant["id"]):
                self.assertEqual(set(mutant),
                                 {"id", "edit", "basis", "guard_kind", "status", "expected"})
                self.assertEqual(sorted(mutant["expected"]), sorted(isas))
                self.assertTrue(set(mutant["expected"].values()) <= outcomes)
                self.assertIn(mutant["status"], ("declared", "unverified-declaration"))
                self.assertTrue(mutant["guard_kind"] is None
                                or mutant["guard_kind"] in guard_kinds)
                self.assertTrue(mutant["edit"] and mutant["basis"])

    def test_guard_mutants_edit_every_site_at_once(self):
        # Only MB, MP and MC are per-site or per-pair mutants, each with its
        # selection rule; every other mutant names one reading: all sites at
        # once.
        document = json.loads(MUTANTS.read_text())
        for mutant in document["mutants"]:
            with self.subTest(mutant=mutant["id"]):
                if mutant["id"] in ("MB", "MP", "MC"):
                    self.assertIsNone(mutant["guard_kind"])
                    self.assertIn("one mutant per", mutant["edit"])
                else:
                    self.assertIsNotNone(mutant["guard_kind"])
                    self.assertIn("at once", mutant["edit"])
                    self.assertNotIn("At each", mutant["edit"])
        self.assertIn("trap_markers", document["note"])

    def test_trap_markers_are_declared(self):
        manifest = json.loads(MANIFEST.read_text())
        markers = manifest["trap_markers"]
        self.assertEqual(markers, json.loads(json.dumps(corpus.TRAP_MARKERS)))
        self.assertEqual(markers["status"], "declared-unmeasured")
        self.assertIn("D1", markers["comparison"])
        self.assertEqual(sorted(markers["isas"]), sorted(corpus.ALL_ISAS))
        numbers = {"SIGILL": 4, "SIGTRAP": 5, "SIGFPE": 8}
        for isa, legs in markers["isas"].items():
            self.assertEqual(sorted(legs), ["emitter", "mir"])
            for leg, classes in legs.items():
                self.assertEqual(sorted(classes), sorted(corpus.TRAP_CODES))
                for trap_class, marker in classes.items():
                    with self.subTest(isa=isa, leg=leg, trap_class=trap_class):
                        self.assertEqual(marker["signal_number"], numbers[marker["signal"]])
                        # A declared trap is never the divide fault.
                        self.assertNotEqual(marker["signal"], "SIGFPE")
        # MZ on x86-64 is killed by execution only because the MIR leg's
        # declared division marker differs from the divide fault.
        self.assertEqual(markers["isas"]["x86_64"]["mir"]["division_by_zero"]["signal"],
                         "SIGILL")

    def test_trap_instruction_reader(self):
        listing = "\n".join([
            ".globl f", ".type f, @function", "f:", "  ud2", "  brk #1",
            ".type g, @function", "g:", "  unimp", "  udiv w0, w1, w2",
            "  addi a0, a0, 1", "  brk #0  // trap"])
        self.assertEqual(corpus.trap_instructions(listing),
                         {"f": ["brk #1", "ud2"], "g": ["brk #0", "unimp"]})

    def test_family12_codes_are_documented(self):
        documented = documented_refusal_codes()
        self.assertGreaterEqual(len(documented), 40)
        manifest = json.loads(MANIFEST.read_text())
        used = set()
        for isa, per_isa in manifest["families"]["12-refused"].items():
            for record in per_isa["modules"]:
                expected = record["expected"]
                with self.subTest(isa=isa, module=record["name"]):
                    self.assertEqual(expected["route"], "refused")
                    self.assertIn(expected["code"], expected["codes"])
                    self.assertEqual(expected["codes"], sorted(expected["codes"]))
                    self.assertTrue(set(expected["codes"]) <= documented,
                                    set(expected["codes"]) - documented)
                    used.update(expected["codes"])
        unreached = {key.split(" on ")[0] for key in manifest["family12_unreached"]}
        self.assertTrue(unreached <= documented, unreached - documented)
        self.assertTrue(set(manifest["family12_pair_property"]) <= documented)
        # Every documented code is either declared by a case or explained.
        self.assertEqual(documented - used - unreached, set())
        for entry in all_entries():
            if entry["family"] != "12-refused":
                continue
            self.assertTrue(set(entry["expected"]["codes"]) <= documented)


# ---------------------------------------------------------------------------
# execution harness (scripts/check_ocore_native_mir_route.py), no toolchain


MIR_TYPES = ["Bool", {"Int": {"signed": False, "bits": 8}}, {"Int": {"signed": True, "bits": 8}},
             {"Int": {"signed": False, "bits": 16}}, {"Int": {"signed": True, "bits": 16}},
             {"Int": {"signed": False, "bits": 32}}, {"Int": {"signed": True, "bits": 32}},
             {"Int": {"signed": False, "bits": 64}}, {"Int": {"signed": True, "bits": 64}},
             "Usize", "Isize", {"Float": {"bits": 32}}, {"Float": {"bits": 64}}, "Void", "Never"]


def guarded_division_document():
    """A small ocore-mir-v1 document shaped as the route lowers a 7-bit udiv:
    the zero guard Branch(Eq(g, 0), TRAP, C), then Div in C."""
    load = lambda dst, local: {"Load": {"dst": dst, "place": {"base": {"Local": local},
                                                              "projections": [], "ty": 7},
                                        "volatile": False}}
    binary = lambda dst, op, lhs, rhs: {"Binary": {"dst": dst, "op": op, "lhs": lhs, "rhs": rhs}}
    body = {"source": 0, "local_types": [7, 7], "values": [7, 7, 7, 7, 7, 7, 0, 7],
            "blocks": [
                {"instructions": [{"Const": {"dst": 1, "value": 127}},
                                  {"Const": {"dst": 5, "value": 0}}, load(0, 0),
                                  binary(2, "BitAnd", 0, 1), load(3, 1),
                                  binary(4, "BitAnd", 3, 1), binary(6, "Eq", 4, 5)],
                 "terminator": {"Branch": {"condition": 6, "then_block": 1, "else_block": 2}}},
                {"instructions": [], "terminator": "Unreachable"},
                {"instructions": [binary(7, "Div", 2, 4)], "terminator": {"Return": 7}}],
            "entry": 0}
    return {"format": "ocore-mir-v1", "data_model": "lp64-little-endian", "types": MIR_TYPES,
            "structs": [], "enums": [], "functions": [], "statics": [], "bodies": [body],
            "inline_assembly_functions": []}


class SyntheticArtifacts:
    """A consistent synthetic receipt with its module, object and assembly
    files (no tool has produced them)."""

    OCOREC_SHA256 = "ab" * 32

    def __init__(self, root, document=None):
        self.root = Path(root)
        self.module = b'{"target":{"abi":null},"name":"synthetic"}\n'
        self.object = b"\x7fELF synthetic object bytes"
        self.assembly = b".text\n.globl f\nf:\n  ret\n"
        text = harness.canonical_mir(document or guarded_division_document())
        self.receipt = {
            "format": harness.RECEIPT_FORMAT, "scope": harness.RECEIPT_SCOPE, "route": "mir",
            "admitted": True, "refusals": [], "compiler_sha256": self.OCOREC_SHA256,
            "lowering": harness.LOWERING_ID, "profile": harness.PROFILE_ID,
            "ledger_sha256": harness.LEDGER_SHA256, "input_kind": "native-ir",
            "input_sha256": harness.sha256(self.module), "native_module_sha256": "00" * 32,
            "source_target": {"triple": "x86_64-unknown-linux-gnu", "abi": None},
            "target": "x86_64-unknown-none",
            "assembler_argv": harness.ASSEMBLER_TABLE[("x86_64-unknown-none", None)],
            "mir_document": text, "mir_document_sha256": harness.sha256(text.encode()),
            "assembly_sha256": harness.sha256(self.assembly), "artifact_kind": "object",
            "artifact_sha256": harness.sha256(self.object), "artifact_bytes": len(self.object),
            "rules_used": ["div.zero_trap"], "rule_counts": {"div.zero_trap": 1},
            "declared_differences": list(harness.DECLARED_DIFFERENCES),
            "sites": [{"function": 0, "native_function": "f", "native_block": 0,
                       "anchor": {"instruction": 0}, "construct": "binary.u_div",
                       "rules": ["div.zero_trap"], "width": 7, "mir_block": 0,
                       "mir_instruction": 6,
                       "guards": [{"kind": "zero_divisor", "mir_block": 0,
                                   "mir_instruction": 6, "guarded_value": 4}]}],
            "symbols": [], "retained_without_code": [], "dropped_call_target_constraints": 0,
            "guarded_divisions": 1}

    def write(self, receipt=True):
        (self.root / "module.native.json").write_bytes(self.module)
        (self.root / "mir.o").write_bytes(self.object)
        (self.root / "mir.s").write_bytes(self.assembly)
        path = self.root / "mir.receipt.json"
        if receipt:
            path.write_text(json.dumps(self.receipt, separators=(",", ":")) + "\n")
        elif path.exists():
            path.unlink()

    def attest(self):
        # The compiler digest only, no runner: attest() runs its static steps
        # and stops before any tool step.
        return harness.attest(self.root / "module.native.json", self.root / "mir.receipt.json",
                              self.root / "mir.o", self.root / "mir.s", "x86_64-unknown-none",
                              tools={"ocorec_sha256": self.OCOREC_SHA256})


class AttestationTests(unittest.TestCase):
    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)
        self.artifacts = SyntheticArtifacts(self.root)
        self.artifacts.write()

    def tearDown(self):
        self._directory.cleanup()

    def assertReason(self, reason):
        with self.assertRaises(harness.AttestationError) as caught:
            self.artifacts.attest()
        self.assertEqual(caught.exception.reason, reason, str(caught.exception))

    def test_consistent_synthetic_receipt_reaches_the_tool_steps_only(self):
        # Without tools attest() never passes: it stops with a named,
        # non-pass reason after its static steps.
        self.assertReason("tool-steps-not-run")

    def test_static_steps_alone_are_not_a_pass(self):
        with self.assertRaises(harness.AttestationError) as caught:
            harness.attest(self.root / "module.native.json", self.root / "mir.receipt.json",
                           self.root / "mir.o", self.root / "mir.s", "x86_64-unknown-none")
        # No compiler digest at all: the receipt cannot be bound to an ocorec.
        self.assertEqual(caught.exception.reason, "compiler-sha256-mismatch")

    def test_b1_emitter_route_receipt(self):
        self.artifacts.receipt["route"] = "native-emitter"
        self.artifacts.write()
        self.assertReason("route-not-mir")

    def test_b2_missing_receipt(self):
        self.artifacts.write(receipt=False)
        self.assertReason("receipt-missing")

    def test_b2_stale_receipt(self):
        # The output was rebuilt from another module; the receipt left behind
        # still names the earlier input and artifact.
        self.artifacts.module = b'{"target":{"abi":null},"name":"rebuilt"}\n'
        self.artifacts.object = b"\x7fELF rebuilt object"
        receipt = dict(self.artifacts.receipt)
        self.artifacts.write(receipt=False)
        (self.root / "mir.receipt.json").write_text(json.dumps(receipt) + "\n")
        self.assertReason("input-sha256-mismatch")

    def test_b3_receipt_for_another_module(self):
        self.artifacts.receipt["input_sha256"] = harness.sha256(b"another module")
        self.artifacts.write()
        self.assertReason("input-sha256-mismatch")

    def test_b4_object_byte_flipped(self):
        self.artifacts.write()
        data = bytearray((self.root / "mir.o").read_bytes())
        data[5] ^= 1
        (self.root / "mir.o").write_bytes(bytes(data))
        self.assertReason("artifact-sha256-mismatch")

    def test_b5_kept_assembly_edited(self):
        self.artifacts.write()
        (self.root / "mir.s").write_bytes(self.artifacts.assembly + b"# edited\n")
        self.assertReason("assembly-sha256-mismatch")

    def test_b6_other_compiler(self):
        self.artifacts.receipt["compiler_sha256"] = "cd" * 32
        self.artifacts.write()
        self.assertReason("compiler-sha256-mismatch")

    def test_b8_guard_branch_replaced_by_jump(self):
        # A forged receipt whose digests are all rebound to a document with
        # the zero guard Branch replaced by Jump(C): only the scan sees it.
        document = guarded_division_document()
        document["bodies"][0]["blocks"][0]["terminator"] = {"Jump": 2}
        self.artifacts = SyntheticArtifacts(self.root, document)
        self.artifacts.write()
        self.assertReason("guard-scan-rejected")

    def test_guard_count_must_match_the_receipt(self):
        self.artifacts.receipt["guarded_divisions"] = 2
        self.artifacts.write()
        self.assertReason("guard-count-mismatch")

    def test_own_assembler_table_is_compared(self):
        self.artifacts.receipt["assembler_argv"] = (
            self.artifacts.receipt["assembler_argv"][:-3] + ["-O2", "<in>", "-o", "<out>"])
        self.artifacts.write()
        self.assertReason("assembler-argv-mismatch")

    def test_assembler_table_matches_the_driver(self):
        # The harness's own table, written from driver.rs, not read from a
        # receipt: RV64 carries -march=rv64gc and the module's ABI.
        self.assertEqual(harness.ASSEMBLER_TABLE[("riscv64-unknown-none", "lp64d")][-5:],
                         ["-march=rv64gc", "-mabi=lp64d", "<in>", "-o", "<out>"])
        self.assertEqual(harness.ASSEMBLER_TABLE[("riscv64-unknown-none", None)][-5:],
                         ["-march=rv64gc", "-mabi=lp64", "<in>", "-o", "<out>"])

    def test_scan_rejects_a_mutated_document(self):
        document = guarded_division_document()
        self.assertEqual(ref.scan_division_guards(harness.canonical_mir(document)), 1)
        mutated = harness.apply_mutant(document, [["jump", 0, 0, 2]])
        with self.assertRaises(ref.GuardScanError):
            ref.scan_division_guards(harness.canonical_mir(mutated))


class RunnerAndGateTests(unittest.TestCase):
    CATALOG = {"targets": [{"id": "x86_64", "target": "x86_64-unknown-none"},
                           {"id": "aarch64", "target": "aarch64-unknown-none"},
                           {"id": "rv64gc", "target": "riscv64-unknown-none"}]}

    def test_three_catalog_targets_have_runners(self):
        coverage = harness.runner_coverage(self.CATALOG, {"native": True, "qemu-aarch64": True,
                                                          "qemu-riscv64": True})
        self.assertEqual(coverage["red"], [])
        self.assertEqual([t["isa"] for t in coverage["targets"]],
                         ["x86_64", "aarch64", "riscv64"])

    def test_fake_fourth_target_is_red(self):
        catalog = copy.deepcopy(self.CATALOG)
        catalog["targets"].append({"id": "loongarch64", "target": "loongarch64-unknown-none"})
        coverage = harness.runner_coverage(catalog, {"native": True, "qemu-aarch64": True,
                                                     "qemu-riscv64": True})
        self.assertEqual(len(coverage["red"]), 1)
        self.assertIn("missing-runner", coverage["red"][0])
        self.assertIn("loongarch64-unknown-none", coverage["red"][0])

    def test_empty_catalog_is_red(self):
        self.assertTrue(harness.runner_coverage({}, {})["red"])
        self.assertTrue(harness.runner_coverage({"targets": []}, {})["red"])

    def test_missing_runner_is_red_unless_allowed_unmet(self):
        missing = {lane: [] for lane in harness.LANES}
        missing["aarch64"] = ["qemu-aarch64"]
        statuses, failures, unmet = harness.lane_statuses(missing, set())
        self.assertEqual(statuses["aarch64"], "red")
        self.assertEqual(len(failures), 1)
        self.assertEqual(unmet, [])
        statuses, failures, unmet = harness.lane_statuses(missing, {"aarch64"})
        self.assertEqual(statuses["aarch64"], "unmet")
        self.assertEqual(failures, [])
        self.assertEqual(unmet, [{"lane": "aarch64", "missing": ["qemu-aarch64"]}])
        self.assertNotIn("pass", statuses.values())
        # A lane that was never enumerated is red, never silently skipped.
        statuses, failures, _ = harness.lane_statuses({}, set())
        self.assertTrue(all(status == "red" for status in statuses.values()))
        self.assertEqual(len(failures), len(harness.LANES))

    def test_ledger_rules_are_read_from_the_documentation(self):
        rules = harness.documented_ledger_rules()
        self.assertEqual(len(rules), 20)
        self.assertEqual(rules[0], "width.mask")
        self.assertIn("erase.no_code", rules)


class CorruptReferenceTests(unittest.TestCase):
    KEY = ("x86_64", "1-arith", "arith-w1")
    TRAP_KEY = ("x86_64", "2-divrem", "divrem-w2")
    INJECTED = {KEY: {0: "flip-value"}, TRAP_KEY: {3: "value-to-trap"}}

    def canned(self):
        return {self.KEY: {"L_int": {0}, "L_old": {0}, "L_mir": {0}},
                self.TRAP_KEY: {"L_int": {3}, "L_old": {3}, "L_mir": {3}},
                ("x86_64", "3-shift", "shift-w1"): {"L_int": set(), "L_old": set(),
                                                    "L_mir": set()}}

    def test_exact_detection_exits_31(self):
        code, problems = harness.corrupt_verdict(self.INJECTED, self.canned(), True, [])
        self.assertEqual((code, problems), (31, []))

    def test_an_undetected_corruption_exits_1(self):
        detected = self.canned()
        detected[self.KEY]["L_mir"] = set()
        code, problems = harness.corrupt_verdict(self.INJECTED, detected, True, [])
        self.assertEqual(code, 1)
        self.assertTrue(problems)

    def test_an_unexpected_mismatch_exits_1(self):
        detected = self.canned()
        detected[("x86_64", "3-shift", "shift-w1")]["L_old"] = {7}
        self.assertEqual(harness.corrupt_verdict(self.INJECTED, detected, True, [])[0], 1)

    def test_an_invalid_batch_in_another_module_exits_1(self):
        # An invalid batch has no vector index; it is carried as -1 and can
        # never pass as a clean leg.
        detected = self.canned()
        detected[("x86_64", "3-shift", "shift-w1")]["L_mir"] = {-1}
        self.assertEqual(harness.corrupt_verdict(self.INJECTED, detected, True, [])[0], 1)
        detected = self.canned()
        detected[self.KEY]["L_old"] = {-1, 0}
        self.assertEqual(harness.corrupt_verdict(self.INJECTED, detected, True, [])[0], 1)

    def test_an_unchanged_digest_or_other_failure_exits_1(self):
        self.assertEqual(harness.corrupt_verdict(self.INJECTED, self.canned(), False, [])[0], 1)
        self.assertEqual(harness.corrupt_verdict(self.INJECTED, self.canned(), True,
                                                 ["attestation failed"])[0], 1)

    def test_injections_cover_every_family_and_one_trap(self):
        entries = []
        for family in corpus.SEMANTIC_FAMILIES:
            for name in ("first", "second"):
                entries.append({"isa": "x86_64", "family": family, "name": family + name,
                                "vectors": [{"kind": "trap"}, {"kind": "value"},
                                            {"kind": "value"}]})
        injections = harness.corrupt_injections(entries)
        flips = [k for k, v in injections.items() if "flip-value" in v.values()]
        traps = [k for k, v in injections.items() if "value-to-trap" in v.values()]
        self.assertEqual(sorted(k[1] for k in flips), sorted(corpus.SEMANTIC_FAMILIES))
        self.assertEqual(len(traps), 1)
        self.assertNotIn(traps[0], flips)
        expected = harness.apply_corruption([("value", 6), ("value", 1)], {0: "flip-value",
                                                                         1: "value-to-trap"})
        self.assertEqual(expected, [("value", 7), ("trap", "division_by_zero")])


class BatchValidityTests(unittest.TestCase):
    def batch(self, indices, values, exact=()):
        lines = []
        for index, value in zip(indices, values):
            lines.append(b"R %d %016x\n" % (index, value))
            if index in exact:
                lines.append(b"C %d %016x\n" % (index, value))
        body = b"".join(lines)
        return body, harness.fnv_bytes(body)

    def test_valid_batch(self):
        body, digest = self.batch([0, 2, 5], [1, 2, 3], exact=(2,))
        out = body + b"END 3 %016x\n" % digest
        result = harness.validate_batch(0, out, [0, 2, 5], [2])
        self.assertTrue(result["valid"], result["problems"])
        self.assertEqual(result["register"], {0: 1, 2: 2, 5: 3})
        self.assertEqual(result["exact"], {2: 2})

    def test_short_batch_is_a_failure(self):
        body, digest = self.batch([0, 2], [1, 2])
        out = body + b"END 2 %016x\n" % digest
        result = harness.validate_batch(0, out, [0, 2, 5], [])
        self.assertFalse(result["valid"])

    def test_missing_end_is_a_failure(self):
        body, _ = self.batch([0, 2, 5], [1, 2, 3])
        self.assertFalse(harness.validate_batch(0, body, [0, 2, 5], [])["valid"])
        self.assertFalse(harness.validate_batch(0, b"", [], [])["valid"])

    def test_extra_line_is_a_failure(self):
        body, digest = self.batch([0, 2, 5], [1, 2, 3])
        out = body + b"END 3 %016x\n" % digest
        for extra in (b"R 9 0000000000000001\n", b"noise\n"):
            self.assertFalse(harness.validate_batch(0, out + extra, [0, 2, 5], [])["valid"])
        body, digest = self.batch([0, 2, 5, 9], [1, 2, 3, 4])
        out = body + b"END 3 %016x\n" % digest
        self.assertFalse(harness.validate_batch(0, out, [0, 2, 5], [])["valid"])

    def test_nonzero_exit_or_timeout_is_a_failure(self):
        body, digest = self.batch([0], [1])
        out = body + b"END 1 %016x\n" % digest
        self.assertTrue(harness.validate_batch(0, out, [0], [])["valid"])
        self.assertFalse(harness.validate_batch(1, out, [0], [])["valid"])
        self.assertFalse(harness.validate_batch(133, out + b"T 5\n", [0], [])["valid"])
        self.assertFalse(harness.validate_batch(0, out, [0], [], timed_out=True)["valid"])

    def test_corrupted_line_breaks_the_fold(self):
        body, digest = self.batch([0, 1], [1, 2])
        out = body.replace(b"R 1 0000000000000002", b"R 1 0000000000000003")
        out += b"END 2 %016x\n" % digest
        self.assertFalse(harness.validate_batch(0, out, [0, 1], [])["valid"])

    def test_end_count_must_equal_the_records_sent(self):
        # Every R line present and the fold right, but END counts one more.
        body, digest = self.batch([0, 2, 5], [1, 2, 3])
        out = body + b"END 4 %016x\n" % digest
        result = harness.validate_batch(0, out, [0, 2, 5], [])
        self.assertFalse(result["valid"])
        self.assertTrue(any(p.startswith("END count") for p in result["problems"]),
                        result["problems"])
        out = body + b"END 2 %016x\n" % digest
        self.assertFalse(harness.validate_batch(0, out, [0, 2, 5], [])["valid"])

    def test_trap_rule(self):
        self.assertTrue(harness.validate_trap(132, b"T 4\n", 4)["ok"])
        # The right line with the wrong exit status (here 0) is not a trap.
        self.assertFalse(harness.validate_trap(0, b"T 4\n", 4)["ok"])
        self.assertFalse(harness.validate_trap(136, b"T 4\n", 4)["ok"])
        self.assertFalse(harness.validate_trap(136, b"T 8\n", 4)["ok"])
        self.assertFalse(harness.validate_trap(0, b"R 0 0000000000000000\nEND 1 0\n", 4)["ok"])
        self.assertFalse(harness.validate_trap(132, b"T 4\n", 4, timed_out=True)["ok"])
        self.assertFalse(harness.validate_trap(-4, b"", 4)["ok"])

    def test_carrier_source_declares_register_and_exact_prototypes(self):
        functions = {"g": {"params": [{"width": 8, "attribute": "signext", "value_width": 8}],
                           "result": {"width": 8, "attribute": "signext"},
                           "c_prototype": "signed char g(signed char)",
                           "c_prototype_exact": True},
                     "f": {"params": [{"width": 64, "attribute": None, "value_width": 64}] * 2,
                           "result": {"width": 64, "attribute": None}}}
        source = harness.carrier_source(functions, "test")
        self.assertIn('extern u64 f0(u64, u64) __asm__("f");', source)
        self.assertIn('extern u64 f1(u64) __asm__("g");', source)
        self.assertIn("(signed char (*)(signed char))f1)((signed char)(a[0] & 0xffULL))", source)
        self.assertIn("PR_SET_DUMPABLE", source)
        # The dumpable flag is cleared by the first statement of _start.
        self.assertRegex(source, r"void _start\(void\) \{\n    sc\(NR_PRCTL, PR_SET_DUMPABLE, 0, "
                                 r"0, 0\);\n")
        self.assertRegex(source, r"#define NR_PRCTL 157\n")
        self.assertRegex(source, r"#define NR_PRCTL 167\n")
        self.assertRegex(source, r"#define PR_SET_DUMPABLE 4\n")
        self.assertNotIn("#include", source)
        plan = harness.carrier_plan(functions)
        self.assertEqual([name for name, _ in plan], ["f", "g"])
        blob = harness.vector_blob(plan, [(7, {"function": "g", "raw_args": ["255"]})])
        self.assertEqual(blob, (7).to_bytes(8, "little") + (1).to_bytes(8, "little")
                         + (255).to_bytes(8, "little"))


def _ocorec(test):
    configured = os.environ.get("OCORE_TEST_OCOREC")
    candidates = [Path(configured)] if configured else [
        REPO / "target" / "release" / "ocorec", REPO / "target" / "debug" / "ocorec"]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    message = ("ocorec binary not found (set OCORE_TEST_OCOREC or build target/release/ocorec): "
               + ", ".join(str(c) for c in candidates))
    if os.environ.get("OCORE_TEST_ALLOW_MISSING_OCOREC") == "1":
        test.skipTest(message)
    test.fail(message)


MUTANT_FIXTURE_MODULES = ("divrem-w64", "shift-w7", "arith-w7", "trunc-from-w8", "boundary",
                          "loops", "switches", "traps", "calls", "select-freeze-const")


class MutantEngineTests(unittest.TestCase):
    """The mutant engine on receipts built here with the pinned ocorec (MIR
    route, --emit asm): every declared edit finds its sites, applies, and the
    mutated document passes the plain MIR door's --check."""

    @classmethod
    def setUpClass(cls):
        cls._directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls._directory.name)
        cls.receipts = {}
        cls.ocorec = None

    @classmethod
    def tearDownClass(cls):
        cls._directory.cleanup()

    def receipts_for(self):
        if self.receipts:
            return self.receipts
        ocorec = _ocorec(self)
        type(self).ocorec = ocorec
        families = ("1-arith", "2-divrem", "3-shift", "5-cast", "6-select-freeze-const",
                    "8-control-calls", "9-boundary")
        for entry in corpus.iter_corpus(("x86_64",), families):
            if entry["name"] not in MUTANT_FIXTURE_MODULES:
                continue
            path = self.root / (entry["name"] + ".native.json")
            path.write_bytes(entry["module_bytes"])
            run = subprocess.run([ocorec, path.name, "--input-kind", "native-ir", "--target",
                                  "x86_64-unknown-none", "--native-route", "mir", "--emit", "asm",
                                  "--native-route-receipt", entry["name"] + ".receipt.json",
                                  "-o", entry["name"] + ".s"], cwd=self.root,
                                 capture_output=True, text=True, timeout=300)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.receipts[entry["name"]] = json.loads(
                (self.root / (entry["name"] + ".receipt.json")).read_text())
        self.assertEqual(sorted(self.receipts), sorted(MUTANT_FIXTURE_MODULES))
        return self.receipts

    def check_document(self, document, label):
        path = self.root / ("%s.mir.json" % label.replace(":", "_").replace("/", "_"))
        path.write_text(harness.canonical_mir(document))
        run = subprocess.run([self.ocorec, "--input-kind", "ocore-mir", path.name, "--check"],
                             cwd=self.root, capture_output=True, text=True, timeout=300)
        self.assertEqual(run.returncode, 0, "%s: %s" % (label, run.stderr))

    def plan(self, mutant, module):
        receipt = self.receipts_for()[module]
        planned = harness.plan_mutant(mutant, receipt)
        problems = [u for u in planned["unmatched"] if "problem" in u]
        self.assertEqual(problems, [], mutant)
        self.assertTrue(planned["instances"], "%s matched no site in %s" % (mutant, module))
        return receipt, json.loads(receipt["mir_document"]), planned

    def test_declared_mutants_all_have_a_rule(self):
        declared = [m["id"] for m in json.loads(MUTANTS.read_text())["mutants"]]
        self.assertEqual(sorted(declared), sorted(list(harness.GUARD_MUTANTS)
                                                 + list(harness.PER_SITE_MUTANTS)))

    def test_canonical_encoding_round_trips(self):
        receipt = self.receipts_for()["divrem-w64"]
        document = json.loads(receipt["mir_document"])
        self.assertEqual(harness.canonical_mir(document), receipt["mir_document"])

    def test_guard_mutants_apply_at_every_site(self):
        cases = {"MZ": "divrem-w64", "MO": "divrem-w64", "MS": "shift-w7", "MW": "arith-w7",
                 "MN": "shift-w7", "MI": "trunc-from-w8", "MX": "shift-w7", "ME": "arith-w7",
                 "MR": "boundary"}
        for mutant, module in cases.items():
            with self.subTest(mutant=mutant):
                receipt, document, planned = self.plan(mutant, module)
                self.assertEqual(len(planned["instances"]), 1)
                ops = planned["instances"][0]["ops"]
                kind, constructs = harness.GUARD_MUTANTS[mutant]
                guards = [g for s in receipt["sites"] for g in s["guards"] if g["kind"] == kind
                          and (constructs is None or s["construct"] in constructs)]
                self.assertEqual(planned["sites"], len(guards))
                self.assertGreaterEqual(len(ops), len(guards) if mutant != "MS" else 1)
                mutated = harness.apply_mutant(document, ops)
                self.assertNotEqual(mutated, document)
                self.check_document(mutated, mutant)
                text = harness.canonical_mir(mutated)
                if mutant == "MZ":
                    with self.assertRaises(ref.GuardScanError):
                        ref.scan_division_guards(text)
                    self.assertTrue(all(op[0] == "jump" for op in ops))
                else:
                    self.assertEqual(ref.scan_division_guards(text) if mutant != "MO" else 0,
                                     receipt["guarded_divisions"] if mutant != "MO" else 0)

    def test_specific_edits(self):
        receipt, document, planned = self.plan("MS", "shift-w7")
        mutated = harness.apply_mutant(document, planned["instances"][0]["ops"])
        for op in planned["instances"][0]["ops"]:
            _, body, block, index, field, value = op
            self.assertEqual(op[4], "rhs")
            instruction = mutated["bodies"][body]["blocks"][block]["instructions"][index]
            self.assertIn(instruction["Binary"]["op"], ("ShiftLeft", "ShiftRight"))
            self.assertEqual(instruction["Binary"]["rhs"], value)
        receipt, document, planned = self.plan("MI", "trunc-from-w8")
        mutated = harness.apply_mutant(document, planned["instances"][0]["ops"])
        before = sum(1 for b in document["bodies"] for k in b["blocks"] for i in k["instructions"]
                     if "Cast" in i)
        after = sum(1 for b in mutated["bodies"] for k in b["blocks"] for i in k["instructions"]
                    if "Cast" in i)
        self.assertEqual(after - before, 2 * len(planned["instances"][0]["ops"]))
        # MO: the six 64-bit signed division and remainder sites of the
        # corpus, the undef-divisor u_s_div_w64 and u_s_rem_w64 included.
        receipt, document, planned = self.plan("MO", "divrem-w64")
        self.assertEqual(planned["sites"], 6)

    def test_equivalent_guard_site_is_excluded_not_applied(self):
        # The calls module has one entry_mask site whose masked value has no
        # use: replacing its uses would change nothing, so it is recorded as
        # an excluded (equivalent) site and the ME instance edits the others.
        receipt, document, planned = self.plan("ME", "calls")
        excluded = [u for u in planned["unmatched"] if "excluded" in u]
        self.assertEqual(len(excluded), 1, planned["unmatched"])
        self.assertEqual(excluded[0]["excluded"], "the masked value has no use")
        self.assertEqual(len(planned["instances"]), 1)
        mutated = harness.apply_mutant(document, planned["instances"][0]["ops"])
        self.assertNotEqual(harness.canonical_mir(mutated), harness.canonical_mir(document))
        self.check_document(mutated, "ME-calls")

    def test_per_site_mutants(self):
        counts = {}
        for mutant, module in (("MB", "loops"), ("MB", "traps"), ("MB", "calls"),
                               ("MB", "select-freeze-const"), ("MP", "loops"),
                               ("MC", "switches")):
            receipt, document, planned = self.plan(mutant, module)
            counts[(mutant, module)] = len(planned["instances"])
            for instance in planned["instances"][:3] + planned["instances"][-2:]:
                mutated = harness.apply_mutant(document, instance["ops"])
                self.assertNotEqual(mutated, document, instance["id"])
                self.check_document(mutated, instance["id"])
        # MB: 14 branch sites in the corpus, 13 after Branch(c,X,X)
        # (same_target) is excluded, as mutants.json declares.
        self.assertEqual(counts[("MB", "loops")] + counts[("MB", "traps")]
                         + counts[("MB", "calls")] + counts[("MB", "select-freeze-const")], 13)
        excluded = [u for u in harness.plan_mutant("MB", self.receipts_for()["traps"])["unmatched"]
                    if "excluded" in u]
        self.assertEqual(len(excluded), 1)
        # MP: 13 back-edge phi pairs (mutants.json basis).
        self.assertEqual(counts[("MP", "loops")], 13)
        per_function = {}
        for instance in harness.plan_mutant("MC", self.receipts_for()["switches"])["instances"]:
            function = instance["id"].split(":", 1)[1].rsplit(":", 1)[0]
            per_function[function] = per_function.get(function, 0) + 1
        self.assertEqual(per_function["native_ir::switch_w7"], 8)
        self.assertEqual(per_function["native_ir::switch_w33"], 8)
        self.assertEqual(per_function["native_ir::switch_w64"], 8)
        self.assertEqual(per_function["native_ir::switch_w1"], 1)
        self.assertNotIn("native_ir::switch_default_only", per_function)
        self.assertEqual(per_function["native_ir::switch_300"], 300)



def build_elf(e_type, machine, sections, segments=()):
    """A minimal ELF64 little-endian file. `sections` are dicts with name,
    type, flags, data and optional addr, link, info, entsize; `segments` are
    (flags, section number) pairs for PT_LOAD headers over a section."""
    names = b"\0"
    offsets = []
    for section in sections:
        offsets.append(len(names))
        names += section["name"].encode() + b"\0"
    offsets.append(len(names))
    names += b".shstrtab\0"
    sections = sections + [{"name": ".shstrtab", "type": 3, "flags": 0, "data": names}]
    start = 64 + 56 * len(segments)
    body, placed = b"", []
    for section in sections:
        body += b"\0" * ((-start - len(body)) % 16)
        placed.append(start + len(body))
        body += section["data"]
    body += b"\0" * ((-start - len(body)) % 8)
    shoff = start + len(body)
    header = bytearray(64)
    header[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    harness.struct.pack_into("<HHIQQQIHHHHHH", header, 16, e_type, machine, 1, 0,
                             64 if segments else 0, shoff, 0, 64, 56, len(segments), 64,
                             len(sections) + 1, len(sections))
    program = b""
    for flags, number in segments:
        section = sections[number - 1]
        program += harness.struct.pack("<IIQQQQQQ", 1, flags, placed[number - 1],
                                       section.get("addr", 0), section.get("addr", 0),
                                       len(section["data"]), len(section["data"]), 0x1000)
    table = b"\0" * 64
    for section, offset, name in zip(sections, placed, offsets):
        table += harness.struct.pack("<IIQQQQIIQQ", name, section["type"], section["flags"],
                                     section.get("addr", 0), offset, len(section["data"]),
                                     section.get("link", 0), section.get("info", 0), 16,
                                     section.get("entsize", 0))
    return bytes(header) + program + body + table


def symbol_table(symbols):
    """(symtab bytes, strtab bytes) for [(name, value, size, bind, type, shndx)]."""
    strings, table = b"\0", b"\0" * 24
    for name, value, size, bind, kind, shndx in symbols:
        table += harness.struct.pack("<IBBHQQ", len(strings), (bind << 4) | kind, 0, shndx,
                                     value, size)
        strings += name.encode() + b"\0"
    return table, strings


class BindingTests(unittest.TestCase):
    """bind_executable on synthetic objects and executables: the executed
    carrier must contain the object's code as linked from that object."""

    BASE = 0x201000

    def object_bytes(self, text, machine=62, relocations=(), symbols=None, extra=()):
        symbols = symbols or [("f", 0, 8, 1, 2, 1), ("g", 8, len(text) - 8, 1, 2, 1)]
        symtab, strtab = symbol_table(symbols)
        rela = b"".join(harness.struct.pack("<QQq", offset, (index << 32) | kind, addend)
                        for offset, index, kind, addend in relocations)
        sections = [{"name": ".text", "type": 1, "flags": 0x6, "data": text},
                    {"name": ".rela.text", "type": 4, "flags": 0x40, "data": rela, "link": 3,
                     "info": 1, "entsize": 24},
                    {"name": ".symtab", "type": 2, "flags": 0, "data": symtab, "link": 4,
                     "info": 1, "entsize": 24},
                    {"name": ".strtab", "type": 3, "flags": 0, "data": strtab}] + list(extra)
        return build_elf(1, machine, sections)

    def executable_bytes(self, text, machine=62, symbols=None, flags=0x5):
        symbols = symbols or [("f", self.BASE, 8, 1, 2, 1),
                              ("g", self.BASE + 8, len(text) - 8, 1, 2, 1)]
        symtab, strtab = symbol_table(symbols)
        sections = [{"name": ".text", "type": 1, "flags": 0x6, "data": text, "addr": self.BASE},
                    {"name": ".symtab", "type": 2, "flags": 0, "data": symtab, "link": 3,
                     "info": 1, "entsize": 24},
                    {"name": ".strtab", "type": 3, "flags": 0, "data": strtab}]
        return build_elf(2, machine, sections, segments=[(flags, 1)])

    def x86_pair(self):
        # g calls f: e8 <rel32> at offset 9, relocation PLT32 to f - 4.
        text = b"\x31\xc0\xc3" + b"\x90" * 5 + b"\x90\xe8\0\0\0\0\xc3" + b"\x90" * 3
        linked = bytearray(text)
        harness.struct.pack_into("<i", linked, 9, 0 - 4 - 9)
        return text, [(9, 1, 4, -4)], bytes(linked)

    def assertBinding(self, reason, obj, exe, symbols=("f", "g")):
        with self.assertRaises(harness.BindingError) as caught:
            harness.bind_executable(obj, exe, symbols)
        self.assertEqual(caught.exception.reason, reason, str(caught.exception))

    def test_linked_object_binds(self):
        text, relocations, linked = self.x86_pair()
        summary = harness.bind_executable(self.object_bytes(text, relocations=relocations),
                                          self.executable_bytes(linked), ["f", "g"])
        self.assertEqual(summary["relocations_applied"], 1)
        self.assertEqual(summary["base"], "%x" % self.BASE)

    def test_substituted_or_flipped_code_does_not_bind(self):
        text, relocations, linked = self.x86_pair()
        obj = self.object_bytes(text, relocations=relocations)
        flipped = bytearray(linked)
        flipped[0] ^= 1
        self.assertBinding("text-bytes-differ", obj, self.executable_bytes(bytes(flipped)))
        # A call resolved to another target is a difference too.
        wrong = bytearray(linked)
        harness.struct.pack_into("<i", wrong, 9, 64)
        self.assertBinding("text-bytes-differ", obj, self.executable_bytes(bytes(wrong)))
        # The unrelocated object code is not the linked code.
        self.assertBinding("text-bytes-differ", obj, self.executable_bytes(text))

    def test_other_object_symbols_do_not_bind(self):
        text, relocations, linked = self.x86_pair()
        obj = self.object_bytes(text, relocations=relocations)
        other = [("f", self.BASE, 8, 1, 2, 1), ("g", self.BASE + 8, 99, 1, 2, 1)]
        self.assertBinding("symbol-moved", obj, self.executable_bytes(linked, symbols=other))
        self.assertBinding("symbol-not-linked", obj, self.executable_bytes(
            linked, symbols=[("f", self.BASE, 8, 1, 2, 1)]))
        self.assertBinding("called-function-not-in-object", obj, self.executable_bytes(linked),
                           symbols=("f", "g", "h"))

    def test_code_outside_an_executable_segment_does_not_bind(self):
        text, relocations, linked = self.x86_pair()
        self.assertBinding("text-not-loaded", self.object_bytes(text, relocations=relocations),
                           self.executable_bytes(linked, flags=0x4))

    def test_unknown_relocations_and_sections_fail_closed(self):
        text, _, linked = self.x86_pair()
        self.assertBinding("unbindable-relocation",
                           self.object_bytes(text, relocations=[(9, 1, 10, 0)]),
                           self.executable_bytes(linked))
        data = {"name": ".rodata", "type": 1, "flags": 0x2, "data": b"\1\2\3\4"}
        self.assertBinding("unbindable-section", self.object_bytes(text, extra=[data]),
                           self.executable_bytes(linked))
        self.assertBinding("executable-not-static", self.object_bytes(text),
                           build_elf(3, 62, [{"name": ".text", "type": 1, "flags": 6,
                                              "data": linked}]))
        self.assertBinding("machine-mismatch", self.object_bytes(text),
                           self.executable_bytes(linked, machine=183))

    def test_aarch64_and_riscv64_calls_are_applied(self):
        # AArch64: bl f at offset 12, CALL26 to f at 0.
        text = (b"\xc0\x03\x5f\xd6" + b"\x1f\x20\x03\xd5" * 2 + b"\x00\x00\x00\x94"
                + b"\xc0\x03\x5f\xd6")
        linked = bytearray(text)
        harness.struct.pack_into("<I", linked, 12, 0x94000000 | ((-12 >> 2) & 0x03FFFFFF))
        obj = self.object_bytes(text, machine=183, relocations=[(12, 1, 283, 0)])
        harness.bind_executable(obj, self.executable_bytes(bytes(linked), machine=183), ["f"])
        self.assertBinding("text-bytes-differ", obj, self.executable_bytes(text, machine=183))
        # RV64: auipc ra,0 / jalr ra,0(ra) at offset 8, CALL_PLT to f at 0,
        # with an R_RISCV_RELAX marker that is not applied.
        text = (b"\x67\x80\x00\x00" + b"\x13\x00\x00\x00" + b"\x97\x00\x00\x00"
                + b"\xe7\x80\x00\x00" + b"\x67\x80\x00\x00")
        value = -8
        high = (value + 0x800) >> 12
        low = value - (high << 12)
        linked = bytearray(text)
        harness.struct.pack_into("<II", linked, 8, 0x97 | ((high & 0xFFFFF) << 12),
                                 0x80E7 | ((low & 0xFFF) << 20))
        obj = self.object_bytes(text, machine=243, relocations=[(8, 1, 19, 0), (8, 0, 51, 0)])
        harness.bind_executable(obj, self.executable_bytes(bytes(linked), machine=243), ["f"])
        self.assertBinding("text-bytes-differ", obj, self.executable_bytes(text, machine=243))


class KillKindTests(unittest.TestCase):
    """Only a value or trap difference, a timeout or a carrier-reported
    signal counts as a kill; any other invalid run is an engine error."""

    def executed(self, valid=True, exit=0, timed_out=False, stdout="", mismatches=0,
                 traps=()):
        trap_failures = sum(1 for t in traps if not t["ok"])
        return {"batch": {"valid": valid, "exit": exit, "timed_out": timed_out,
                          "problems": [] if valid else ["exit status %s" % exit]},
                "batch_stdout_tail": stdout, "mismatch_count": mismatches + trap_failures,
                "trap_failures": trap_failures, "trap_observations": list(traps)}

    def trap(self, ok, exit, stdout, timed_out=False):
        return {"ok": ok, "exit": exit, "stdout": stdout, "timed_out": timed_out, "index": 3}

    def test_kinds(self):
        self.assertEqual(harness.kill_kind(self.executed()), ([], []))
        self.assertEqual(harness.kill_kind(self.executed(mismatches=2)), (["value"], []))
        self.assertEqual(harness.kill_kind(self.executed(valid=False, exit=-9, timed_out=True)),
                         (["timeout"], []))
        self.assertEqual(harness.kill_kind(self.executed(
            valid=False, exit=136, stdout="R 0 0000000000000001\nT 8\n")), (["signal"], []))
        self.assertEqual(harness.kill_kind(self.executed(traps=[
            self.trap(False, 132, "T 4\n"),
            self.trap(False, 0, "R 3 0000000000000000\nEND 1 0123456789abcdef\n"),
            self.trap(False, -9, "", timed_out=True)])), (["trap"], []))

    def test_infrastructure_failures_are_not_kills(self):
        for executed in (self.executed(valid=False, exit=1, stdout="qemu: error\n"),
                         self.executed(valid=False, exit=136, stdout="T 4\n"),
                         self.executed(valid=False, exit=0, stdout="R 0 00\n"),
                         self.executed(traps=[self.trap(False, 127, "")])):
            kinds, problems = harness.kill_kind(executed)
            self.assertTrue(problems, executed)


class MutantStrictnessTests(unittest.TestCase):
    def test_ops_that_change_nothing_are_engine_errors(self):
        document = guarded_division_document()
        with self.assertRaises(harness.MutantEngineError):
            harness.apply_mutant(document, [["replace_uses", 0, 999, 4]])
        with self.assertRaises(harness.MutantEngineError):
            harness.apply_mutant(document, [["jump", 0, 0, 2], ["jump", 0, 0, 2]])
        with self.assertRaises(harness.MutantEngineError):
            harness.apply_mutant(document, [["set_field", 0, 2, 0, "lhs", 2]])
        mutated = harness.apply_mutant(document, [["jump", 0, 0, 2]])
        self.assertNotEqual(mutated, document)

    def test_call_use_count_counts_replaced_uses_only(self):
        body = {"blocks": [{"instructions": [{"Call": {"dst": 3, "callee": 0,
                                                       "args": [1, 2, 2]}}],
                            "terminator": {"Return": 3}}]}
        self.assertEqual(harness._replace_uses(copy.deepcopy(body), 1, 2), 1)
        self.assertEqual(harness._replace_uses(body, 2, 1, dry=True), 2)
        self.assertEqual(body["blocks"][0]["instructions"][0]["Call"]["args"], [1, 2, 2])


class LlvmLibraryTests(unittest.TestCase):
    """The LLVM library that ocorec's import parses with is an argument of
    the run and a pinned tool. It is not found through the caller's home."""

    CONTENT = b"\x7fELF a library"

    def _arguments(self, directory, library=True):
        tools = {}
        for name in ("ocorec", "interpreter", "clang"):
            path = Path(directory) / name
            path.write_text("#!/bin/sh\n")
            path.chmod(0o755)
            tools[name] = str(path)
        if library:
            (Path(directory) / "libLLVM.so").write_bytes(self.CONTENT)
        return argparse.Namespace(
            ocorec=tools["ocorec"], interpreter=tools["interpreter"], clang=tools["clang"],
            ld_lld=None, qemu_aarch64=None, qemu_riscv64=None,
            llvm_library=str(Path(directory) / "libLLVM.so"),
            output_dir=str(Path(directory) / "out"))

    def test_the_import_names_the_library_and_its_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            context = harness.prepare_context(self._arguments(directory))
            library = str((Path(directory) / "libLLVM.so").resolve())
            digest = hashlib.sha256(self.CONTENT).hexdigest()
            self.assertEqual(context["llvm_library_sha256"], digest)
            self.assertEqual(
                harness.llvm_import_command(context, "input.ll", "out.json"),
                [context["tools"]["ocorec"], "input.ll", "--input-kind", "llvm-ir",
                 "--llvm-library", library, "--llvm-sha256", digest,
                 "--emit", "mir", "-o", "out.json"])
            self.assertEqual(harness.identities(context)["llvm-library"], {"sha256": digest})

    def test_the_tools_do_not_see_the_callers_home(self):
        with tempfile.TemporaryDirectory() as directory:
            context = harness.prepare_context(self._arguments(directory))
            self.assertEqual(context["tool_env"]["HOME"], context["scratch"])
            self.assertNotEqual(context["tool_env"]["HOME"], str(Path.home()))

    def test_a_missing_library_fails_every_lane_and_its_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            context = harness.prepare_context(self._arguments(directory, library=False))
            self.assertEqual(context["llvm_library_sha256"], "")
            problems, lanes = harness.prerequisites(context)
            self.assertEqual(problems["llvm-library"], "missing")
            for lane, missing in lanes.items():
                self.assertIn("llvm-library", missing, lane)
            identity = harness.identities(context)
            self.assertEqual(identity["llvm-library"], {"present": False})
            pins = harness.load_pins(harness.PINS_PATH)
            self.assertTrue(any("llvm-library" in failure
                                for failure in harness.check_pins(identity, pins)))

    def test_the_library_is_a_pinned_tool(self):
        self.assertIn("llvm-library", harness.PINNED_TOOLS)
        pins = {name: "ab" * 32 for name in harness.PINNED_TOOLS}
        identity = {name: {"sha256": "ab" * 32} for name in harness.PINNED_TOOLS}
        identity["llvm-library"] = {"sha256": "cd" * 32}
        failures = harness.check_pins(identity, pins)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("llvm-library", failures[0])


class PinTests(unittest.TestCase):
    def test_committed_pins_name_every_tool(self):
        pins = harness.load_pins(harness.PINS_PATH)
        self.assertEqual(sorted(pins), sorted(harness.PINNED_TOOLS))

    def test_a_tool_that_is_not_its_pin_is_red(self):
        pins = {name: "ab" * 32 for name in harness.PINNED_TOOLS}
        identity = {name: {"sha256": "ab" * 32} for name in harness.PINNED_TOOLS}
        self.assertEqual(harness.check_pins(identity, pins), [])
        identity["qemu-riscv64"] = {"sha256": "cd" * 32}
        del identity["ocorec"]
        failures = harness.check_pins(identity, pins)
        self.assertEqual(len(failures), 2, failures)

    def test_a_pin_file_without_every_tool_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pins.json"
            path.write_text(json.dumps({"format": harness.PINS_FORMAT,
                                        "tools": {"ocorec": {"sha256": "ab" * 32}}}))
            with self.assertRaises(harness.HarnessError):
                harness.load_pins(path)


class AttestWorkTests(unittest.TestCase):
    def test_attest_never_deletes_an_existing_work_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = SyntheticArtifacts(root)
            artifacts.write()
            work = root / "work"
            work.mkdir()
            (work / "keep").write_text("kept\n")
            with self.assertRaises(harness.HarnessError):
                harness.attest(root / "module.native.json", root / "mir.receipt.json",
                               root / "mir.o", root / "mir.s", "x86_64-unknown-none",
                               tools={"ocorec_sha256": artifacts.OCOREC_SHA256,
                                      "runner": object(), "ocorec": "ocorec", "clang": "clang"},
                               work=work)
            self.assertEqual((work / "keep").read_text(), "kept\n")


def _entry(isa, family, name):
    for entry in corpus.iter_corpus((isa,), (family,)):
        if entry["name"] == name:
            entry["lane"] = isa
            return entry
    raise AssertionError("no corpus entry %s %s %s" % (isa, family, name))


class FakeCarrierRunner:
    """Stands in for the runner of execute_leg: decodes every blob it is
    sent and answers like a carrier from `answer(function, raw_args)`, which
    returns ("value", full_register, exact_or_None) or ("trap", signal)."""

    def __init__(self, plan, answer, drop=None):
        self.plan = plan
        self.answer = answer
        self.drop = drop
        self.blobs = []
        self.log = []

    def run(self, argv, cwd, timeout=None, stdin=None, carrier=False, record=True):
        self.blobs.append(stdin)
        words = list(harness.struct.unpack("<%dQ" % (len(stdin) // 8), stdin))
        out, digest, count = [], harness.FNV_OFFSET, 0
        position = 0
        while position < len(words):
            label, function = words[position], words[position + 1]
            name, meta = self.plan[function]
            args = words[position + 2:position + 2 + len(meta["params"])]
            position += 2 + len(meta["params"])
            reply = self.answer(name, [str(a) for a in args])
            if reply[0] == "trap":
                data = b"".join(out) + b"T %d\n" % reply[1]
                return {"exit": 128 + reply[1], "stdout": data, "stderr": b"",
                        "timed_out": False, "seconds": 0.0}
            count += 1
            if self.drop is not None and self.drop(label):
                continue
            lines = [b"R %d %016x\n" % (label, reply[1])]
            if reply[2] is not None:
                lines.append(b"C %d %016x\n" % (label, reply[2]))
            for line in lines:
                digest = harness.fnv_bytes(line, digest)
            out.extend(lines)
        data = b"".join(out) + b"END %d %016x\n" % (count, digest)
        return {"exit": 0, "stdout": data, "stderr": b"", "timed_out": False, "seconds": 0.0}


class StubExecutable:
    """Stands in for the bound executable execute_leg is given (the fake
    runner never executes it)."""

    bound = True
    data = b""

    def __str__(self):
        return "./mir.exe"


class ExecutionChallengeTests(unittest.TestCase):
    """The execution challenge, the blob and the comparison of one leg, with
    a simulated carrier (no tool runs)."""

    LANE = "x86_64"

    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.work = Path(self._directory.name)
        self.entry = _entry(self.LANE, "2-divrem", "divrem-w2")
        self.expected = [harness.outcome_tuple(o) for o in ref.evaluate_vectors(
            self.entry["module"], harness.raw_vectors_document(self.entry))["results"]]
        self.plan = harness.carrier_plan(self.entry["functions"])
        manifest = json.loads(MANIFEST.read_text())
        self.context = {"output_dir": str(self.work), "tool_names": {},
                        "trap_markers": manifest["trap_markers"]["isas"],
                        "host_machine": "x86_64", "tools": {}}
        self.original_check = harness.check_elf_for_lane
        harness.check_elf_for_lane = lambda path, lane: None

    def tearDown(self):
        harness.check_elf_for_lane = self.original_check
        self._directory.cleanup()

    def honest(self, name, args):
        outcome = ref.evaluate(self.entry["module"], name, [int(a) for a in args],
                               corpus.MAX_STEPS)
        if outcome["outcome"] == "trap":
            marker = self.context["trap_markers"][self.LANE]["mir"][outcome["cause"]]
            return ("trap", marker["signal_number"])
        meta = self.entry["functions"][name]
        exact = int(outcome["bits"]) if harness._exact_call(meta) else None
        return ("value", int(outcome["bits"]), exact)

    def challenge(self, seed="unit"):
        return harness.challenge_vectors(self.entry, harness.random.Random(seed))

    def run_leg(self, runner, challenge=None, rng=None):
        return harness.execute_leg(runner, self.context, self.LANE, self.work,
                                   StubExecutable(), self.plan, self.entry, self.expected,
                                   "mir", "mir", challenge=challenge, rng=rng)

    def test_challenge_follows_the_corpus_argument_contract(self):
        challenge = self.challenge()
        self.assertGreater(challenge["capacity"], 0)
        self.assertTrue(challenge["vectors"])
        self.assertEqual(challenge, self.challenge())
        self.assertNotEqual(challenge["vectors"], self.challenge("other")["vectors"])
        for vector, want in zip(challenge["vectors"], challenge["expected"]):
            meta = self.entry["functions"][vector["function"]]
            for raw, clean, param in zip(vector["raw_args"], vector["args"], meta["params"]):
                self.assertEqual(int(clean), int(raw) & harness.mask(param["width"]))
            outcome = ref.evaluate(self.entry["module"], vector["function"],
                                   [int(a) for a in vector["raw_args"]], corpus.MAX_STEPS)
            self.assertEqual(harness.outcome_tuple(outcome), want)
            self.assertEqual(want[0], "value")
        self.assertLessEqual(max(challenge["per_function"].values()),
                             harness.CHALLENGE_PER_FUNCTION)

    def test_blob_holds_every_value_vector_and_every_challenge_once(self):
        challenge = self.challenge()
        runner = FakeCarrierRunner(self.plan, self.honest)
        result = self.run_leg(runner, challenge, harness.random.Random("labels"))
        self.assertEqual(result["mismatch_count"], 0, result["mismatches"][:2])
        self.assertEqual(result["challenge"]["compared"], len(challenge["vectors"]))
        batch = runner.blobs[0]
        sent = []
        words = harness.struct.unpack("<%dQ" % (len(batch) // 8), batch)
        position = 0
        while position < len(words):
            name, meta = self.plan[words[position + 1]]
            sent.append((name, tuple(str(a) for a in
                                     words[position + 2:position + 2 + len(meta["params"])])))
            position += 2 + len(meta["params"])
        declared = [(v["function"], tuple(v["raw_args"])) for v, want
                    in zip(self.entry["vectors"], self.expected) if want[0] != "trap"]
        extra = [(v["function"], tuple(v["raw_args"])) for v in challenge["vectors"]]
        self.assertEqual(sorted(sent), sorted(declared + extra))
        traps = sum(1 for want in self.expected if want[0] == "trap")
        self.assertEqual(len(runner.blobs), 1 + traps)
        self.assertEqual(result["executed_traps"], traps)

    def test_a_dropped_record_is_a_mismatch(self):
        challenge = self.challenge()
        dropped = []

        def drop(label):
            if not dropped:
                dropped.append(label)
                return True
            return False
        result = self.run_leg(FakeCarrierRunner(self.plan, self.honest, drop), challenge,
                              harness.random.Random("labels"))
        self.assertGreater(result["mismatch_count"], 0)
        self.assertFalse(result["batch"]["valid"])

    def test_a_replaying_carrier_is_caught_by_the_challenge_alone(self):
        table = {(v["function"], tuple(v["raw_args"])): self.honest(v["function"], v["raw_args"])
                 for v in self.entry["vectors"]}

        def replay(name, args):
            meta = self.entry["functions"][name]
            return table.get((name, tuple(args)),
                             ("value", 0, 0 if harness._exact_call(meta) else None))
        challenge = self.challenge()
        result = self.run_leg(FakeCarrierRunner(self.plan, replay), challenge,
                              harness.random.Random("labels"))
        self.assertEqual(result["declared_mismatch_count"], 0)
        self.assertGreater(result["challenge"]["mismatch_count"], 0)
        self.assertGreater(result["mismatch_count"], 0)
        self.assertIn(-1, result["mismatch_indices"])

    def test_labels_are_random_and_a_challenge_needs_them(self):
        challenge = self.challenge()
        with self.assertRaises(harness.HarnessError):
            self.run_leg(FakeCarrierRunner(self.plan, self.honest), challenge, None)
        labels = harness.batch_labels(harness.random.Random(1), [0, 1, 2], 2)
        self.assertEqual(sorted(kind for _, kind, _ in labels), ["c", "c", "v", "v", "v"])
        self.assertEqual(len({label for label, _, _ in labels}), 5)
        self.assertEqual(harness.batch_labels(None, [4, 7], 0), [(4, "v", 4), (7, "v", 7)])

    def test_nothing_on_disk_holds_the_challenge_before_the_run(self):
        challenge = self.challenge()
        seen = []

        def answer(name, args):
            if not seen:
                seen.append(sorted(p.name for p in self.work.iterdir()))
                for path in self.work.iterdir():
                    data = path.read_bytes()
                    for vector in challenge["vectors"]:
                        self.assertNotIn(",".join(vector["raw_args"]).encode(), data)
            return self.honest(name, args)
        self.run_leg(FakeCarrierRunner(self.plan, answer), challenge,
                     harness.random.Random("labels"))
        self.assertEqual(seen[0], ["mir.challenge.commitment"])
        written = json.loads((self.work / "mir.challenge.json").read_text())
        self.assertEqual(written["commitment"],
                         (self.work / "mir.challenge.commitment").read_text().strip())
        self.assertEqual(written["commitment"], harness.challenge_commitment(challenge))


class FullRegisterTests(unittest.TestCase):
    FUNCTIONS = {"g": {"params": [{"width": 8, "attribute": "signext", "value_width": 8}],
                       "result": {"width": 8, "attribute": "signext"},
                       "return_extension": {"rule": "sign", "width": 8}}}
    ENTRY = {"functions": FUNCTIONS,
             "vectors": [{"function": "g", "raw_args": ["1"], "args": ["1"]}]}

    def compare(self, leg, register):
        batch = {"valid": True, "problems": [], "register": {0: register}, "exact": {}}
        return harness.compare_leg(leg, "x86_64", self.ENTRY, [("value", 0x80)], batch, {}, {})

    def test_a_wrong_full_register_is_a_mir_mismatch(self):
        self.assertEqual(self.compare("mir", 0xFFFFFFFFFFFFFF80)["mismatches"], [])
        result = self.compare("mir", 0x80)
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["problem"],
                         "full register differs from abi.return_extension")

    def test_on_the_emitter_leg_it_is_a_declared_d2_difference(self):
        result = self.compare("emitter", 0x80)
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(len(result["full_register"]), 1)

    def test_the_challenge_checks_the_full_register_too(self):
        challenge = {"vectors": self.ENTRY["vectors"], "expected": [("value", 0x80)]}
        good = {"valid": True, "register": {0: 0xFFFFFFFFFFFFFF80}, "exact": {}}
        bad = {"valid": True, "register": {0: 0x80}, "exact": {}}
        self.assertEqual(harness.compare_challenge("mir", self.FUNCTIONS, challenge, good), [])
        self.assertEqual(len(harness.compare_challenge("mir", self.FUNCTIONS, challenge, bad)), 1)
        invalid = {"valid": False, "register": {}, "exact": {}}
        self.assertEqual(len(harness.compare_challenge("mir", self.FUNCTIONS, challenge,
                                                       invalid)), 1)


class PinOverrideTests(unittest.TestCase):
    def test_only_the_committed_pins_are_evidence(self):
        self.assertEqual(harness.pins_override_failures(""), [])
        with tempfile.TemporaryDirectory() as directory:
            same = Path(directory) / "same.json"
            same.write_bytes(harness.PINS_PATH.read_bytes())
            self.assertEqual(harness.pins_override_failures(str(same)), [])
            other = Path(directory) / "other.json"
            document = json.loads(harness.PINS_PATH.read_text())
            document["tools"]["clang"]["sha256"] = "ab" * 32
            other.write_text(json.dumps(document))
            failures = harness.pins_override_failures(str(other))
            self.assertEqual(len(failures), 1)
            self.assertIn("not evidence", failures[0])
            self.assertTrue(harness.pins_override_failures(str(Path(directory) / "missing")))


class CorruptFinishTests(unittest.TestCase):
    def finish(self, failures, attestation_failures=(), forced=31, unmet=(),
               mode="corrupt-reference", unpinned=None, written=None):
        """finish() on a report as main_run leaves it; `unpinned` True or
        False adds report["pins"] as main_run writes it in that pin mode."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "out").mkdir()
            (root / "scratch").mkdir()
            context = {"output_dir": str(root / "out"), "scratch": str(root / "scratch"),
                       "tools": {}, "scrub": []}
            report = {"mode": mode, "failures": list(failures),
                      "attestation_failures": list(attestation_failures),
                      "unmet": list(unmet), "timings": {}}
            if unpinned is not None:
                report["pins"] = {"source": "committed", "file_sha256": "ab" * 32,
                                  "tools": {}, "failures": [],
                                  "mode": "unpinned" if unpinned else "pinned",
                                  "evidence": not unpinned}
                if unpinned:
                    report["pins"]["differences"] = ["tool pin: ocorec sha256 x is not the "
                                                     "pinned y"]
                    report["pins"]["note"] = harness.UNPINNED_NOTE
            if forced is not None:
                report["forced_exit"] = forced
            stdout = sys.stdout
            sys.stdout = open(os.devnull, "w")
            try:
                code = harness.finish(context, report, [], 0.0)
            finally:
                sys.stdout.close()
                sys.stdout = stdout
            if written is not None:
                written["report"] = json.loads((root / "out" / "report.json").read_text())
                written["summary"] = (root / "out" / "summary.txt").read_text()
            return code, json.loads((root / "out" / "report.json").read_text())["status"]

    # Every mode with every combination of outcomes, as main_run leaves the
    # report: an attestation failure is in both lists (main_run adds every
    # record failure to the failures too); --corrupt-reference passes its
    # verdict as forced_exit (31 when exactly the injections were detected).
    MODES = {"clean": None, "self-test": None, "calibrate": None, "corrupt-reference": 31}
    COMBINATIONS = {
        "nothing": {"failures": [], "attestation_failures": [], "unmet": []},
        "a failure": {"failures": ["x86_64/1-arith/arith-w8: L_mir differs"],
                      "attestation_failures": [], "unmet": []},
        "an attestation failure": {
            "failures": ["x86_64/1-arith/arith-w8: attestation failed: step 5"],
            "attestation_failures": ["x86_64/1-arith/arith-w8: attestation failed: step 5"],
            "unmet": []},
        "an unmet lane": {"failures": [], "attestation_failures": [],
                          "unmet": [{"lane": "aarch64", "missing": ["qemu-aarch64"]}]},
    }
    # (mode kind, combination) -> (exit, status) without the flag, with it.
    EXPECTED = {
        ("plain", "nothing"): ((0, "green"), (30, "regression-pass-unpinned")),
        ("plain", "a failure"): ((1, "red"), (1, "red")),
        ("plain", "an attestation failure"): ((31, "exit-31"), (31, "exit-31")),
        ("plain", "an unmet lane"): ((1, "unmet-lanes"), (1, "unmet-lanes")),
        ("corrupt", "nothing"): ((31, "exit-31"), (30, "regression-pass-unpinned")),
        ("corrupt", "a failure"): ((1, "red"), (1, "red")),
        ("corrupt", "an attestation failure"): ((1, "red"), (1, "red")),
        ("corrupt", "an unmet lane"): ((1, "unmet-lanes"), (1, "unmet-lanes")),
    }

    def outcomes(self, unpinned):
        out = {}
        for mode, forced in self.MODES.items():
            for name, combination in self.COMBINATIONS.items():
                out[(mode, name)] = self.finish(
                    combination["failures"], combination["attestation_failures"],
                    forced=forced, unmet=combination["unmet"], mode=mode, unpinned=unpinned)
        return out

    def test_every_mode_and_combination_with_and_without_unpinned_tools(self):
        for unpinned in (False, True):
            for (mode, name), outcome in self.outcomes(unpinned).items():
                kind = "corrupt" if mode == "corrupt-reference" else "plain"
                with self.subTest(mode=mode, combination=name, unpinned=unpinned):
                    self.assertEqual(outcome, self.EXPECTED[(kind, name)][int(unpinned)])
        # A report without pins (a run that stopped before them) is pinned.
        self.assertEqual(self.finish([], forced=None, mode="clean"), (0, "green"))
        # A failed corrupt-reference verdict stays red with the flag.
        self.assertEqual(self.finish([], forced=1, unpinned=True), (1, "red"))

    def test_with_unpinned_tools_nothing_ends_green_or_with_a_passing_0_or_31(self):
        for (mode, name), (code, status) in self.outcomes(True).items():
            with self.subTest(mode=mode, combination=name):
                self.assertNotEqual(code, 0)
                self.assertNotEqual(status, "green")
                if code == 31:
                    # Exit 31 remains only the plain modes' attestation
                    # failure, a failing outcome, never a pass.
                    self.assertEqual(status, "exit-31")
                    self.assertEqual(name, "an attestation failure")
                    self.assertNotEqual(mode, "corrupt-reference")
                if code == 30:
                    self.assertEqual(status, "regression-pass-unpinned")
                    self.assertEqual(name, "nothing")

    def test_the_unpinned_summary_and_report_say_it_is_not_evidence(self):
        written = {}
        self.assertEqual(self.finish([], forced=None, mode="clean", unpinned=True,
                                     written=written), (30, "regression-pass-unpinned"))
        self.assertIs(written["report"]["pins"]["evidence"], False)
        self.assertEqual(written["report"]["pins"]["mode"], "unpinned")
        self.assertIn("tool-substitution protection is not in force",
                      written["report"]["pins"]["note"])
        self.assertIn("regression check, not evidence", written["report"]["pins"]["note"])
        self.assertIn("REGRESSION CHECK, NOT EVIDENCE", written["summary"])
        self.assertIn("tool-substitution protection is not in force", written["summary"])
        self.assertIn("differs: tool pin: ocorec", written["summary"])
        # The pinned summary line is the one it always was.
        written = {}
        self.finish([], forced=None, mode="clean", unpinned=False, written=written)
        self.assertNotIn("NOT EVIDENCE", written["summary"])
        self.assertIn("tool pins (committed, file sha256 abababababababab): all equal",
                      written["summary"])

    def test_exit_31_only_when_nothing_else_failed(self):
        self.assertEqual(self.finish([]), (31, "exit-31"))
        self.assertEqual(self.finish(["tool pin: clang differs"])[0], 1)
        self.assertEqual(self.finish(["partial run (--only): not evidence and never green"])[0],
                         1)
        self.assertEqual(self.finish(["x"], attestation_failures=["x: attestation failed"])[0], 1)
        self.assertEqual(self.finish([], forced=1)[0], 1)

    def test_an_unmet_lane_never_ends_with_the_passing_exit(self):
        unmet = [{"lane": "aarch64", "missing": ["qemu-aarch64"]}]
        # An ordinary run with nothing else wrong: green without an unmet
        # lane, and neither green nor exit 0 with one.
        self.assertEqual(self.finish([], forced=None, mode="clean"), (0, "green"))
        self.assertEqual(self.finish([], forced=None, mode="clean", unmet=unmet),
                         (1, "unmet-lanes"))
        # The corrupt-reference control passes with exit 31; not with an unmet lane.
        self.assertEqual(self.finish([], unmet=unmet), (1, "unmet-lanes"))
        # A run that failed for another reason keeps its own verdict.
        self.assertEqual(self.finish(["x"], forced=None, mode="clean", unmet=unmet), (1, "red"))
        self.assertEqual(
            self.finish([], attestation_failures=["x: attestation failed"], forced=None,
                        mode="clean", unmet=unmet),
            (31, "exit-31"))


class RuleAccountingTests(unittest.TestCase):
    def test_rule_sets_must_agree(self):
        with tempfile.TemporaryDirectory() as directory:
            artifacts = SyntheticArtifacts(Path(directory))
            artifacts.receipt["rule_counts"] = {"div.zero_trap": 1, "width.mask": 2}
            artifacts.write()
            with self.assertRaises(harness.AttestationError) as caught:
                artifacts.attest()
            self.assertEqual(caught.exception.reason, "rule-accounting-mismatch")
            artifacts = SyntheticArtifacts(Path(directory))
            # Counts need not equal the number of sites; only the sets agree.
            artifacts.receipt["rule_counts"] = {"div.zero_trap": 2, "width.mask": 0}
            artifacts.write()
            with self.assertRaises(harness.AttestationError) as caught:
                artifacts.attest()
            self.assertEqual(caught.exception.reason, "tool-steps-not-run")


class ExcludedSiteTests(unittest.TestCase):
    def test_an_exclusion_the_declaration_does_not_name_is_listed(self):
        mutants = {"mutants": [{"id": "MB", "edit": "x", "basis": "same_target is equivalent"},
                               {"id": "ME", "edit": "every site", "basis": ""}]}
        planned = {
            "MB x86_64": {"unmatched": [{"module": "8/traps", "items": [
                {"site": "MB:native_ir::same_target:b0", "excluded": "equivalent"}]}]},
            "ME x86_64": {"unmatched": [{"module": "8/calls", "items": [
                {"function": "native_ir_local::f4", "native_function": "sink",
                 "excluded": "the masked value has no use"},
                {"site": "x", "problem": "not an exclusion"}]}]}}
        out = harness.excluded_sites(mutants, planned)
        self.assertEqual([(e["mutant_lane"], e["named_in_declaration"]) for e in out],
                         [("MB x86_64", True), ("ME x86_64", False)])


class UnpinnedToolsUsageTests(unittest.TestCase):
    ARGUMENTS = ["--ocorec", "o", "--interpreter", "i", "--clang", "c", "--llvm-library", "l",
                 "--output-dir", "never-created"]

    def main(self, extra):
        with tempfile.TemporaryDirectory() as directory:
            stderr = sys.stderr
            sys.stderr = open(os.devnull, "w")
            cwd = os.getcwd()
            os.chdir(directory)
            try:
                code = harness.main(self.ARGUMENTS + extra)
            finally:
                os.chdir(cwd)
                sys.stderr.close()
                sys.stderr = stderr
            self.assertFalse((Path(directory) / "never-created").exists())
            return code

    def test_unpinned_tools_and_pins_exclude_each_other(self):
        pins = str(harness.PINS_PATH)
        self.assertEqual(self.main(["--unpinned-tools", "--pins", pins]), 2)
        self.assertEqual(self.main(["--pins", pins, "--unpinned-tools", "--self-test"]), 2)
        # An empty --pins value is still --pins.
        self.assertEqual(self.main(["--unpinned-tools", "--pins", ""]), 2)
        for mode in ("--self-test", "--corrupt-reference", "--calibrate"):
            self.assertEqual(self.main(["--unpinned-tools", mode, "--pins", pins]), 2, mode)

    def test_the_exit_constants(self):
        self.assertEqual((harness.EXIT_UNPINNED, harness.STATUS_UNPINNED),
                         (30, "regression-pass-unpinned"))
        self.assertNotIn(harness.EXIT_UNPINNED, (harness.EXIT_OK, harness.EXIT_FAIL,
                                                 harness.EXIT_USAGE, harness.EXIT_ATTEST))


class SelfTestLaneTests(unittest.TestCase):
    def test_controls_of_a_lane_that_does_not_run_are_recorded_not_run(self):
        # No tool is touched: every lane is skipped before any control.
        status = {"x86_64": "unmet", "aarch64": "red", "riscv64": "unmet",
                  "riscv64-lp64": "unmet"}
        results, failures = harness.self_test({}, None, {}, status)
        self.assertEqual(failures, [])
        self.assertEqual([(r["lane"], r["control"], r["lane_status"], r["ok"]) for r in results],
                         [("x86_64", "all", "unmet", None), ("aarch64", "all", "red", None),
                          ("riscv64", "all", "unmet", None)])
        text = harness.summary_text({"mode": "self-test", "status": "unmet-lanes", "exit": 1,
                                     "failures": [], "timings": {},
                                     "bypass_controls": results})
        self.assertIn("bypass aarch64: NOT RUN, lane red", text)
        self.assertNotIn(" ok", text)


# ---------------------------------------------------------------------------
# end to end: the harness as a whole program with the real tools

E2E_ONLY = ("arith-w8", "divrem-w7")
# The large-function control's name: a filtered run runs it only when named.
E2E_LARGE = "one-block-over-1MiB"
E2E_MODULES = (("1-arith", "arith-w8"), ("2-divrem", "divrem-w7"))
E2E_JOBS = "2"
E2E_PARALLEL_RUNS = 2
E2E_TIMEOUT = 1200
# The variables naming the tools: (tool, variable, what it is, executable).
E2E_TOOLS = (
    ("ocorec", "OCORE_TEST_OCOREC", "the pinned ocorec", True),
    ("interpreter", "OCORE_TEST_INTERPRETER",
     "the pinned ocore_native_interpret_vectors command", True),
    ("clang", "OCORE_TEST_CLANG", "the pinned clang", True),
    ("ld.lld", "OCORE_TEST_LD_LLD", "the pinned ld.lld", True),
    ("qemu-aarch64", "OCORE_TEST_QEMU_AARCH64", "the pinned qemu-aarch64 user-mode emulator",
     True),
    ("qemu-riscv64", "OCORE_TEST_QEMU_RISCV64", "the pinned qemu-riscv64 user-mode emulator",
     True),
    ("llvm-library", "OCORE_TEST_LLVM_LIBRARY",
     "the pinned LLVM shared library of ocorec's LLVM import", False),
)
# Every bypass control of a lane with its declared reason (None: the control
# must pass), written here and not read from the harness.
E2E_BYPASS = {"positive": None, "B1": "route-not-mir", "B2-missing": "receipt-missing",
              "B2-stale": "input-sha256-mismatch", "B3": "input-sha256-mismatch",
              "B4": "artifact-sha256-mismatch", "B4-rebound": "reassembly-object-mismatch",
              "B5": "assembly-sha256-mismatch", "B5-rebound": "replay-assembly-mismatch",
              "B6": "compiler-sha256-mismatch", "B7": "not-admitted",
              "B8": "guard-scan-rejected", "B9-positive": None,
              "B9-substituted": "symbol-moved", "B9-flipped": "text-bytes-differ",
              "B10-positive": None, "B10-replay": "challenge-mismatch",
              "B11-executable-swapped": "bound-executable-ran",
              "B12-object-swapped": "attested-object-linked"}
E2E_ATTESTATION_STEPS = [1, 2, 6, "6b", 3, 4, 5, 7, 8]


def _rv_far_jump(displacement, upper_register=31, base_register=31, link_register=0):
    """auipc REG, HI ; jalr LINK, LO(BASE): a far jump when all are t6/zero."""
    high = (displacement + 0x800) >> 12
    low = displacement - (high << 12)
    auipc = ((high & 0xFFFFF) << 12) | (upper_register << 7) | 0x17
    jalr = ((low & 0xFFF) << 20) | (base_register << 15) | (link_register << 7) | 0x67
    return harness.struct.pack("<II", auipc, jalr)


RV_NOP = harness.struct.pack("<I", 0x00000013)
RV_C_NOP = harness.struct.pack("<H", 0x0001)


class LargeFunctionControlTests(unittest.TestCase):
    """The large-function control without a toolchain: its generated module,
    the reader of far jumps, and the verdict that enforces what it declares."""

    def object_bytes(self, code, machine=243, e_type=1, symbols=None):
        text = RV_NOP * 2 + code + RV_NOP
        symbols = symbols or [("other", 0, 8, 1, 2, 1),
                              (harness.LARGE_FUNCTION_SYMBOL, 8, len(code), 1, 2, 1)]
        symtab, strtab = symbol_table(symbols)
        return build_elf(e_type, machine, [
            {"name": ".text", "type": 1, "flags": 0x6, "data": text},
            {"name": ".symtab", "type": 2, "flags": 0, "data": symtab, "link": 3, "info": 1,
             "entsize": 24},
            {"name": ".strtab", "type": 3, "flags": 0, "data": strtab}])

    def test_the_reader_counts_far_jumps_and_nothing_else(self):
        forward, backward = 0x12A5A2, -0x12A60E
        code = (RV_NOP + _rv_far_jump(forward) + RV_C_NOP + _rv_far_jump(backward)
                + _rv_far_jump(8)
                # Not a far jump: another scratch register, a call that links,
                # a base register that is not the one just loaded.
                + _rv_far_jump(forward, upper_register=30, base_register=30)
                + _rv_far_jump(forward, link_register=1)
                + _rv_far_jump(forward, base_register=30)
                # Not a pair: something stands between the two instructions.
                + _rv_far_jump(forward)[:4] + RV_NOP + _rv_far_jump(forward)[4:]
                + _rv_far_jump(forward)[:4] + RV_C_NOP + _rv_far_jump(forward)[4:] + RV_C_NOP)
        self.assertEqual(harness.rv64_far_jumps(code), [forward, backward, 8])
        self.assertEqual(harness.rv64_far_jumps(b""), [])
        # A displacement left to a relocation reads as zero: not beyond reach.
        self.assertEqual(harness.rv64_far_jumps(_rv_far_jump(0)), [0])
        # Every displacement survives the split into a high and a low part.
        for displacement in (1 << 20, -(1 << 20) - 2, 0x7FF, 0x800, -0x800, -0x801,
                             (1 << 31) - 0x1000, -(1 << 31)):
            self.assertEqual(harness.rv64_far_jumps(_rv_far_jump(displacement)), [displacement])

    def test_the_measure_reads_the_named_function_of_the_object(self):
        reach = harness.LARGE_FUNCTION_REACH
        code = _rv_far_jump(reach) + _rv_far_jump(reach - 2) + _rv_far_jump(-reach - 2) \
            + _rv_far_jump(-reach)
        measured = harness.large_function_measure(self.object_bytes(code),
                                                  harness.LARGE_FUNCTION_SYMBOL)
        self.assertEqual(measured, {
            "e_machine": 243, "function_bytes": len(code),
            "far_jumps": {"pairs": 4, "forward_beyond_reach": 1, "backward_beyond_reach": 1,
                          "largest_forward": reach, "largest_backward": -reach - 2}})
        # The jumps of a neighbouring function are not this function's.
        both = code + _rv_far_jump(4 * reach)
        measured = harness.large_function_measure(
            self.object_bytes(both, symbols=[
                (harness.LARGE_FUNCTION_SYMBOL, 8, len(code), 1, 2, 1),
                ("other", 8 + len(code), 8, 1, 2, 1)]), harness.LARGE_FUNCTION_SYMBOL)
        self.assertEqual(measured["function_bytes"], len(code))
        self.assertEqual(measured["far_jumps"]["pairs"], 4)
        # Another machine has a size and no far-jump reading.
        self.assertEqual(
            harness.large_function_measure(self.object_bytes(code, machine=183),
                                           harness.LARGE_FUNCTION_SYMBOL),
            {"e_machine": 183, "function_bytes": len(code)})
        for what, data in (
                ("no such function", self.object_bytes(code, symbols=[("other", 0, 8, 1, 2, 1)])),
                ("the name twice", self.object_bytes(code, symbols=[
                    (harness.LARGE_FUNCTION_SYMBOL, 8, 8, 1, 2, 1),
                    (harness.LARGE_FUNCTION_SYMBOL, 16, 8, 1, 2, 1)])),
                ("an object symbol, not a function", self.object_bytes(code, symbols=[
                    (harness.LARGE_FUNCTION_SYMBOL, 8, len(code), 1, 1, 1)])),
                ("an executable, not an object", self.object_bytes(code, e_type=2)),
                ("a function past the end of its section", self.object_bytes(code, symbols=[
                    (harness.LARGE_FUNCTION_SYMBOL, 8, len(code) + 64, 1, 2, 1)])),
                ("a function in no section", self.object_bytes(code, symbols=[
                    (harness.LARGE_FUNCTION_SYMBOL, 8, len(code), 1, 2, 0)])),
                ("not an ELF file", b"not an object")):
            with self.subTest(what), self.assertRaises(harness.HarnessError):
                harness.large_function_measure(data, harness.LARGE_FUNCTION_SYMBOL)

    def test_the_generated_module_is_deterministic_and_its_vectors_are_the_references(self):
        first, second = harness.large_function_entries(), harness.large_function_entries()
        self.assertEqual([e["lane"] for e in first], list(harness.PRIMARY_ISAS))
        for a, b in zip(first, second):
            self.assertEqual(a["module_bytes"], b["module_bytes"])
            self.assertEqual(a["vectors"], b["vectors"])
            self.assertEqual(a["measure"], harness.LARGE_FUNCTION_SYMBOL)
            self.assertEqual((a["family"], a["name"]), (harness.LARGE_FUNCTION_FAMILY,
                                                        harness.LARGE_FUNCTION_NAME))
        entry = first[0]
        functions = entry["module"]["functions"]
        self.assertEqual([f["name"] for f in functions], [harness.LARGE_FUNCTION_SYMBOL])
        blocks = functions[0]["blocks"]
        self.assertEqual(len(blocks), 7)
        self.assertGreaterEqual(len(blocks[3]["instructions"]),
                                harness.LARGE_FUNCTION_OPERATIONS)
        self.assertTrue(all(len(block["instructions"]) < 8
                            for index, block in enumerate(blocks) if index != 3))

        def phi_moves(source, target):
            """How many phis of block `target` take a value from `source`."""
            return sum(1 for instruction in blocks[target]["instructions"]
                       if instruction["operation"]["op"] == "phi"
                       and any(item["block"] == source
                               for item in instruction["operation"]["incoming"]))

        # The large block lies between each branch below and one of its
        # targets, and both sides of a branch carry phi moves across it: the
        # else edge of `select` (2) to `latch` (4), and the then edge of
        # `latch` back to `head` (1).
        branches = {block["id"]: (block["terminator"]["on_true"],
                                  block["terminator"]["on_false"])
                    for block in blocks if block["terminator"]["op"] == "branch"}
        self.assertEqual(branches, {1: (5, 2), 2: (3, 4), 4: (1, 6)})
        self.assertEqual(blocks[3]["terminator"], {"op": "jump", "target": 4})
        self.assertEqual({(source, target): phi_moves(source, target)
                          for source, (on_true, on_false) in branches.items()
                          for target in (on_true, on_false)},
                         {(1, 5): 0, (1, 2): 0, (2, 3): 0, (2, 4): 1, (4, 1): 2, (4, 6): 0})
        # The declared kind of every vector is the Python reference's outcome.
        outcomes = corpus.reference_outcomes(entry, ref)
        self.assertEqual([o["outcome"] for o in outcomes], [v["kind"] for v in entry["vectors"]])
        kinds = [v["kind"] for v in entry["vectors"]]
        self.assertEqual((kinds.count("value"), kinds.count("trap")), (64, 9))
        self.assertTrue(all(o.get("cause") == "explicit_trap" for o in outcomes
                            if o["outcome"] == "trap"))
        # Enough calls end within the challenge's step limit to draw value
        # vectors from, and some run the large block, which does not.
        limited = ref.evaluate_vectors(
            entry["module"], dict(corpus.interpreter_vectors(entry),
                                  max_steps=harness.CHALLENGE_MAX_STEPS))["results"]
        within = [o["outcome"] for o in limited]
        self.assertGreaterEqual(within.count("value"), 32)
        self.assertGreaterEqual(within.count("step_limit"), 16)
        # The size follows the operation count: a smaller count is a smaller module.
        small = harness.large_function_entries(operations=100)
        self.assertLess(len(small[0]["module_bytes"]), len(entry["module_bytes"]) // 50)

    def record(self, lane, function_bytes=1362194, forward=2, backward=1, compared=4,
               failures=(), executed=(64, 9), measured=True):
        leg = {"executed_values": executed[0], "executed_traps": executed[1],
               "mismatch_count": 0}
        record = {"lane": lane, "isa": lane, "family": harness.LARGE_FUNCTION_FAMILY,
                  "name": harness.LARGE_FUNCTION_NAME, "module_sha256": "0" * 64,
                  "vectors": 73, "seconds": 1.0, "failures": list(failures), "notes": [],
                  "attestation": {"ok": True}, "mir_binding": "ok",
                  "legs": {"L_old": dict(leg),
                           "L_mir": dict(leg, challenge={"vectors": 4, "compared": compared,
                                                         "mismatch_count": 0})}}
        if measured:
            record["large_function"] = {"e_machine": 0, "function_bytes": function_bytes}
            if lane == "riscv64":
                record["large_function"]["far_jumps"] = {
                    "pairs": 13, "forward_beyond_reach": forward,
                    "backward_beyond_reach": backward, "largest_forward": 1222050,
                    "largest_backward": -1222126}
        return record

    def verdict(self, **changes):
        """The verdict with one lane's record changed: {lane: record or None}."""
        records = {lane: self.record(lane) for lane in harness.PRIMARY_ISAS}
        status = {lane: "run" for lane in harness.PRIMARY_ISAS}
        for lane, value in changes.items():
            if value == "unmet":
                status[lane] = "unmet"
                records.pop(lane)
            elif value is None:
                records.pop(lane)
            else:
                records[lane] = value
        return harness.large_function_verdict(list(records.values()), status)

    def test_the_verdict_passes_only_what_the_control_declares(self):
        rows, failures = self.verdict()
        self.assertEqual(failures, [])
        self.assertEqual([(row["lane"], row["status"], row["failures"]) for row in rows],
                         [(lane, "run", []) for lane in harness.PRIMARY_ISAS])
        self.assertEqual(rows[2]["measured"]["far_jumps"]["forward_beyond_reach"], 2)
        self.assertEqual(rows[0]["legs"]["L_mir"], {"executed_values": 64, "executed_traps": 9,
                                                    "mismatch_count": 0})
        self.assertEqual(rows[0]["challenge"], {"vectors": 4, "compared": 4,
                                                "mismatch_count": 0})
        mebibyte = 1 << 20
        cases = [
            ("riscv64", dict(function_bytes=mebibyte - 2),
             ["large function riscv64: the function is %d bytes in the attested object, "
              "under the declared %d" % (mebibyte - 2, mebibyte)]),
            ("aarch64", dict(function_bytes=mebibyte - 4),
             ["large function aarch64: the function is %d bytes in the attested object, "
              "under the declared %d" % (mebibyte - 4, mebibyte)]),
            # No size is declared for x86-64.
            ("x86_64", dict(function_bytes=4096), []),
            ("riscv64", dict(function_bytes=mebibyte), []),
            ("riscv64", dict(forward=1),
             ["large function riscv64: 1 forward far jumps beyond 1 MiB, declared at least 2"]),
            ("riscv64", dict(backward=0),
             ["large function riscv64: 0 backward far jumps beyond 1 MiB, declared at least "
              "1"]),
            ("aarch64", dict(compared=0),
             ["large function aarch64: no challenge vector was compared on L_mir"]),
            ("x86_64", dict(executed=(64, 8)),
             ["large function x86_64: L_old executed 72 of 73 vectors",
              "large function x86_64: L_mir executed 72 of 73 vectors"]),
            ("x86_64", dict(failures=["L_mir differs from L_py on 1 vectors"]),
             ["large function x86_64: L_mir differs from L_py on 1 vectors"]),
            ("riscv64", dict(measured=False),
             ["large function riscv64: the function is 0 bytes in the attested object, "
              "under the declared %d" % mebibyte,
              "large function riscv64: 0 backward far jumps beyond 1 MiB, declared at least 1",
              "large function riscv64: 0 forward far jumps beyond 1 MiB, declared at least 2"]),
        ]
        for lane, change, expected in cases:
            with self.subTest(lane=lane, change=change):
                self.assertEqual(self.verdict(**{lane: self.record(lane, **change)})[1],
                                 expected)

    def test_the_control_runs_its_module_and_adds_its_failures_to_the_run(self):
        calls = []

        def pool(context, function, items, jobs):
            calls.append((function, items, jobs))
            # The RV64 function comes out too small; the other lanes pass.
            return [self.record(item[0]["lane"], function_bytes=4096) for item in items]

        original = harness.run_pool
        harness.run_pool = pool
        try:
            report, failures = {}, ["an earlier failure"]
            harness.large_function_control(
                {}, report, failures, ["x86_64", "riscv64", "riscv64-lp64"],
                {"x86_64": "run", "aarch64": "unmet", "riscv64": "run", "riscv64-lp64": "run"},
                3)
        finally:
            harness.run_pool = original
        (function, items, jobs), = calls
        self.assertIs(function, harness.module_job_entry)
        self.assertEqual(jobs, 3)
        # One job per running primary lane, with the reference as the only
        # expectation, and the request to measure the function.
        self.assertEqual([(item[0]["lane"], item[0]["measure"], item[1], item[2])
                          for item in items],
                         [("x86_64", "large_loop", None, "reference"),
                          ("riscv64", "large_loop", None, "reference")])
        self.assertEqual(failures, [
            "an earlier failure",
            "large function riscv64: the function is 4096 bytes in the attested object, "
            "under the declared 1048576"])
        control = report["large_function"]
        self.assertIs(control["selected"], True)
        self.assertEqual(control["declared"], {
            "family": "large-function", "name": "one-block-over-1MiB",
            "function": "large_loop", "operations": 12000,
            "minimum_function_bytes": {"aarch64": 1048576, "riscv64": 1048576},
            "reach_of_a_short_jump": 1048576,
            "minimum_far_jumps_beyond_reach_riscv64": {"forward": 2, "backward": 1}})
        self.assertEqual([(row["lane"], row["status"]) for row in control["lanes"]],
                         [("x86_64", "run"), ("aarch64", "unmet"), ("riscv64", "run")])
        self.assertEqual(control["lanes"][0]["failures"], [])
        self.assertEqual(len(control["lanes"][2]["failures"]), 1)
        # A filtered run that does not name the control does not run it.
        harness.run_pool = pool
        try:
            report, failures = {}, ["an earlier failure"]
            harness.large_function_control({}, report, failures, ["x86_64"],
                                           {"x86_64": "run"}, 3, selected=False)
        finally:
            harness.run_pool = original
        self.assertEqual(len(calls), 1)
        self.assertEqual(failures, ["an earlier failure"])
        self.assertEqual((report["large_function"]["selected"],
                          report["large_function"]["lanes"]), (False, []))
        self.assertEqual(report["large_function"]["declared"], control["declared"])

    def test_a_missing_leg_or_record_fails_and_an_unmet_lane_is_recorded(self):
        without_emitter = self.record("aarch64")
        del without_emitter["legs"]["L_old"]
        self.assertEqual(self.verdict(aarch64=without_emitter)[1],
                         ["large function aarch64: L_old executed 0 of 73 vectors"])
        without_legs = self.record("riscv64", failures=["mir route did not produce an "
                                                        "admitted object: refused"])
        without_legs["legs"] = {}
        self.assertEqual(self.verdict(riscv64=without_legs)[1], [
            "large function riscv64: mir route did not produce an admitted object: refused",
            "large function riscv64: L_old executed 0 of 73 vectors",
            "large function riscv64: L_mir executed 0 of 73 vectors",
            "large function riscv64: no challenge vector was compared on L_mir"])
        rows, failures = self.verdict(x86_64=None)
        self.assertEqual(failures, ["large function x86_64: 0 records, expected one"])
        self.assertEqual(rows[0], {"lane": "x86_64", "status": "run",
                                   "failures": ["0 records, expected one"]})
        rows, failures = self.verdict(aarch64="unmet")
        self.assertEqual(failures, [])
        self.assertEqual(rows[1], {"lane": "aarch64", "status": "unmet"})
        self.assertEqual([row["status"] for row in rows], ["run", "unmet", "run"])


PARTIAL_RUN = "partial run (--only): not evidence and never green"
PINS_REPLACED = ("tool pins replaced: the --pins file differs from the committed "
                 "tests/fixtures/ocore_native_mir_route/tool-pins.json; a run under other pins "
                 "is not evidence and never green")


def e2e_tools():
    """({tool: path}, problems): every tool from its variable, the problems
    naming each variable that is unset or names no usable file."""
    tools, problems = {}, []
    for name, variable, what, executable in E2E_TOOLS:
        configured = os.environ.get(variable)
        if name == "ocorec" and not configured:
            candidates = [REPO / "target" / "release" / "ocorec",
                          REPO / "target" / "debug" / "ocorec"]
        else:
            candidates = [Path(configured)] if configured else []
        found = next((c for c in candidates if c.is_file()
                      and (not executable or os.access(c, os.X_OK))), None)
        if found is None:
            problems.append("%s (%s): %s" % (
                variable, what, "unset" if not candidates else
                "no usable file at " + ", ".join(str(c) for c in candidates)))
        else:
            tools[name] = str(found)
    return tools, problems


def e2e_run(tools, options, *, omit=(), replace=None):
    """Run the harness under test as a program; return its exit, report,
    summary and module records. The output directory is removed at once."""
    replace = replace or {}
    flags = {"ocorec": "--ocorec", "interpreter": "--interpreter", "clang": "--clang",
             "ld.lld": "--ld-lld", "qemu-aarch64": "--qemu-aarch64",
             "qemu-riscv64": "--qemu-riscv64", "llvm-library": "--llvm-library"}
    root = Path(tempfile.mkdtemp(prefix="ocore-mir-e2e-"))
    output = root / "run"
    argv = [sys.executable, "-I", str(HARNESS_SCRIPT)]
    for name, flag in flags.items():
        if name not in omit:
            argv += [flag, replace.get(name, tools[name])]
    argv += ["--output-dir", str(output), "--jobs", E2E_JOBS] + list(options)
    try:
        process = subprocess.run(argv, cwd=str(root), capture_output=True,
                                 timeout=E2E_TIMEOUT)
        result = {"exit": process.returncode, "argv": options,
                  "stderr": process.stderr.decode(errors="replace")[-3000:],
                  "report": None, "summary": None, "records": {}}
        if (output / "report.json").is_file():
            result["report"] = json.loads((output / "report.json").read_text())
        if (output / "summary.txt").is_file():
            result["summary"] = (output / "summary.txt").read_text()
        for path in sorted((output / "modules").glob("*/*/*/record.json")):
            lane, family, name = path.parts[-4:-1]
            result["records"][(lane, family, name)] = json.loads(path.read_text())
        return result
    finally:
        shutil.rmtree(root, ignore_errors=True)


def ledger_rules():
    """The ledger rule ids of docs/OCORE.md, read here (not by the harness)."""
    text = DOCS.read_text()
    start = text.index("**Ledger rules.**")
    end = text.index("**Declared differences**", start)
    return re.findall(r"^\| `([a-z0-9_.]+)` \| (?:exact|trap_class|not_observable) \|",
                      text[start:end], re.M)


class EndToEndRouteCheckTests(unittest.TestCase):
    """The harness as a program on --only arith-w8,divrem-w7 and in
    --self-test, with the real tools (see the module docstring). Every run
    starts in setUpClass, two at a time; each test waits for its own."""

    # name -> (options, omitted tools, replaced tools by setUpClass key)
    RUNS = {
        "baseline": (["--only", ",".join(E2E_ONLY + (E2E_LARGE,))], (), {}),
        "junk-library": (["--only", ",".join(E2E_ONLY)], (), {"llvm-library": "junk-library"}),
        "unmet-aarch64": (["--only", ",".join(E2E_ONLY + (E2E_LARGE,)), "--allow-unmet",
                           "aarch64"],
                          ("qemu-aarch64",), {}),
        "unpinned": (["--only", ",".join(E2E_ONLY), "--unpinned-tools"], (),
                     {"interpreter": "other-interpreter"}),
        "self-test": (["--self-test"], (), {}),
        "self-test-pins": (["--self-test", "--pins", "edited-pins"], (), {}),
        "self-test-no-riscv64": (["--self-test"], ("qemu-riscv64",), {}),
        "self-test-unmet-aarch64": (["--self-test", "--allow-unmet", "aarch64"],
                                    ("qemu-aarch64",), {}),
        "self-test-unpinned-unmet": (["--self-test", "--unpinned-tools", "--allow-unmet",
                                      "aarch64"], ("qemu-aarch64",), {}),
        "self-test-unpinned": (["--self-test", "--unpinned-tools"], (), {}),
    }

    @classmethod
    def setUpClass(cls):
        cls.tools, cls.problems = e2e_tools()
        cls.futures = {}
        cls.pool = None
        cls.files = Path(tempfile.mkdtemp(prefix="ocore-mir-e2e-files-"))
        if cls.problems:
            return
        # A file that is not a library: ocorec's LLVM import cannot load it.
        (cls.files / "libLLVM-junk.so").write_bytes(b"not a shared library\n")
        # The interpreter with one byte appended: it still runs, and it is
        # not its pin.
        other = cls.files / "ocore_native_interpret_vectors"
        shutil.copyfile(cls.tools["interpreter"], other)
        with open(other, "ab") as handle:
            handle.write(b"\0")
        other.chmod(0o755)
        # The committed pin file with other bytes and the same digests: only
        # the --pins override can make a run with it red.
        document = json.loads(harness.PINS_PATH.read_text())
        document["edited"] = "the committed pins, re-encoded with one more field"
        (cls.files / "tool-pins.json").write_text(json.dumps(document, indent=2) + "\n")
        cls.paths = {"junk-library": str(cls.files / "libLLVM-junk.so"),
                     "other-interpreter": str(other),
                     "edited-pins": str(cls.files / "tool-pins.json")}
        cls.pool = concurrent.futures.ThreadPoolExecutor(max_workers=E2E_PARALLEL_RUNS)
        for name, (options, omit, replace) in cls.RUNS.items():
            options = [cls.paths.get(o, o) for o in options]
            replace = {tool: cls.paths[key] for tool, key in replace.items()}
            cls.futures[name] = cls.pool.submit(e2e_run, cls.tools, options, omit=omit,
                                                replace=replace)

    @classmethod
    def tearDownClass(cls):
        if cls.pool is not None:
            cls.pool.shutdown(wait=True)
        shutil.rmtree(cls.files, ignore_errors=True)

    def run_result(self, name):
        if self.problems:
            self.fail("end-to-end route check tests need their tools (none is skipped): "
                      + "; ".join(self.problems))
        result = self.futures[name].result()
        self.assertIsNotNone(result["report"], "run %s wrote no report.json (exit %s): %s"
                             % (name, result["exit"], result["stderr"]))
        return result

    # -- expectations derived from the declared inputs and the records

    def pin_failure(self, report, tool):
        """The check_pins line for one tool, checked against the report's
        identity and the committed pin of that tool."""
        actual = (report["identities"].get(tool) or {}).get("sha256")
        pinned = harness.load_pins(FIXTURES / "tool-pins.json")[tool]
        self.assertNotEqual(actual, pinned, tool)
        return "tool pin: %s sha256 %s is not the pinned %s" % (
            tool, (actual or "missing")[:16], pinned[:16])

    def filtered_failures(self, result, lanes, pin_tools=(), extra=()):
        """The exact failures of a run filtered to E2E_ONLY whose lanes
        `lanes` run (the others unmet), with no refused module selected."""
        report, records = result["report"], result["records"]
        manifest = json.loads(MANIFEST.read_text())
        mutants = json.loads(MUTANTS.read_text())
        out = [self.pin_failure(report, tool) for tool in pin_tools] + [PARTIAL_RUN]
        line = report["digest"]["line"]
        out.append("digest %s differs from the manifest's %s"
                   % (line, manifest["reference"]["line"]))
        out.append("interpreter digest %s differs from the manifest"
                   % report["digest"]["interpreter_line"])
        rules = ledger_rules()
        for isa in lanes:
            used = set()
            for family, name in E2E_MODULES:
                used |= set(records[(isa, family, name)]["mir_compile"]["site_rules"])
            missing = [r for r in rules if r not in used]
            self.assertTrue(missing, isa)
            out.append("coverage gate %s: rules without executed coverage: %s" % (isa, missing))
        unreached = set(manifest.get("family12_unreached") or {})
        out.append("refusal codes neither fired nor declared unreached: %s"
                   % [c for c in sorted(documented_refusal_codes()) if c not in unreached])
        for lane in harness.PRIMARY_ISAS:
            if lane not in lanes:
                continue
            for mutant, counts in harness.BASIS_COUNTS.items():
                slot = report["mutants"]["planned"].get("%s %s" % (mutant, lane))
                self.assertIsNotNone(slot, "%s %s" % (mutant, lane))
                for field, want in counts.items():
                    if slot.get(field) != want:
                        out.append("mutant site count differs from the mutants.json basis: "
                                   "%s %s %s: planned %s, basis %s"
                                   % (mutant, lane, field, slot.get(field), want))
        for declared in mutants["mutants"]:
            for isa in mutants["isas"]:
                key = "%s %s" % (declared["id"], isa)
                observed = report["mutants"]["observed"][key]
                self.assertEqual(report["mutants"]["declared"][key], declared["expected"][isa])
                if isa not in lanes:
                    self.assertEqual(observed, "unmet", key)
                elif observed != declared["expected"][isa]:
                    out.append("mutant %s on %s: declared %s, observed %s"
                               % (declared["id"], isa, declared["expected"][isa], observed))
        return out + list(extra)

    def assert_filtered_run(self, result, lanes, pin_tools=(), extra=()):
        report = result["report"]
        self.assertEqual(sorted(report["failures"]),
                         sorted(self.filtered_failures(result, lanes, pin_tools, extra)))
        self.assertEqual(report["attestation_failures"], [])
        self.assertEqual(report["self_scan"]["count"], 0)
        # Every selected module on every running lane, and nothing else; and
        # the family 10 module of each running lane unless its capture failed.
        large = {k: v for k, v in result["records"].items()
                 if k[1] == harness.LARGE_FUNCTION_FAMILY}
        semantic = {k: v for k, v in result["records"].items()
                    if k[1] not in ("10-importer", harness.LARGE_FUNCTION_FAMILY)}
        family10 = {k: v for k, v in result["records"].items() if k[1] == "10-importer"}
        self.assertEqual(sorted(semantic),
                         sorted((lane, family, name) for lane in lanes
                                for family, name in E2E_MODULES))
        self.assertEqual(sorted((m["lane"], m["family"], m["name"]) for m in report["modules"]),
                         sorted(semantic))
        self.assertEqual(sorted((m["lane"], m["family"], m["name"]) for m in report["family10"]),
                         sorted(family10))
        captured = [r for r in report["family10_capture"] if r.get("import_exit") == 0
                    and report["lane_status"][r["execution_lane"]] == "run"]
        self.assertEqual(sorted(r["execution_lane"] for r in captured),
                         sorted(k[0] for k in family10))
        self.assertEqual(sorted(r["lane"] for r in report["family10_capture"]),
                         sorted(harness.PRIMARY_ISAS))
        # The digest is complete only when every selected module ran.
        self.assertEqual(report["digest"]["complete"],
                         sorted(lanes) == sorted(harness.PRIMARY_ISAS))
        self.assertFalse(report["digest"]["equal"])
        self.assertEqual(report["digest"]["module_differences"], [])
        self.assertEqual(report["digest"]["interpreter_line"], report["digest"]["line"])
        for key, record in result["records"].items():
            if report["lane_status"][key[0]] != "run":
                continue
            with self.subTest(module="/".join(key)):
                self.assertEqual(record["failures"], [])
                attestation = record["attestation"]
                self.assertIs(attestation["ok"], True)
                self.assertEqual([s["step"] for s in attestation["steps"]],
                                 E2E_ATTESTATION_STEPS)
                self.assertTrue(all(s["ok"] is True for s in attestation["steps"]))
                self.assertEqual(record["mir_binding"], "ok")
                self.assertEqual(record["emitter_binding"], "ok")
                self.assertEqual(record["lint"]["mismatch_count"], 0)
                for leg in ("L_old", "L_mir"):
                    executed = record["legs"][leg]
                    self.assertIs(executed["batch"]["valid"], True, leg)
                    self.assertEqual(executed["mismatch_count"], 0, leg)
                    self.assertEqual(executed["trap_failures"], 0, leg)
                    self.assertEqual(executed["executed_values"] + executed["executed_traps"],
                                     record["vectors"], leg)
                challenge = record["legs"]["L_mir"]["challenge"]
                self.assertGreater(challenge["vectors"], 0)
                self.assertEqual(challenge["compared"], challenge["vectors"])
                self.assertEqual(challenge["mismatch_count"], 0)
                self.assertEqual(record["challenge"]["vectors"], challenge["vectors"])
        for isa in lanes:
            self.assertGreater(report["coverage"][isa]["challenge_compared"], 0)
            row = report["summary"][isa]
            self.assertEqual(row["status"], "run")
            self.assertEqual(row["semantic_comparison"],
                             {"interpreter_mismatches": 0, "L_old_mismatches": 0,
                              "L_mir_mismatches": 0})
        # The mutant matrix: the no-op control survives on every module, and
        # the guard mutant MZ is killed as declared where these modules have
        # its sites (divrem-w7's division guards).
        self.assertEqual(report["mutants"]["noop_control"],
                         {"instances": len(semantic), "not_surviving": []})
        mutants = json.loads(MUTANTS.read_text())
        declared = {m["id"]: m["expected"] for m in mutants["mutants"]}
        for isa in lanes:
            self.assertEqual(report["mutants"]["observed"]["MZ %s" % isa], declared["MZ"][isa])
        # Family 10, 11 and the controls that run whatever --only selects.
        self.assertTrue(report["wrong_target"])
        self.assertTrue(all(r["ok"] for r in report["wrong_target"]))
        self.assertEqual(report["family12"], [])
        named = result["argv"][result["argv"].index("--only") + 1].split(",")
        if E2E_LARGE in named:
            self.assertIs(report["large_function"]["selected"], True)
            self.assert_large_function(report, large, lanes)
        else:
            self.assertEqual(large, {})
            self.assertEqual((report["large_function"]["selected"],
                              report["large_function"]["lanes"]), (False, []))
            self.assertIn("large function: not selected by --only", result["summary"])

    def assert_large_function(self, report, records, lanes):
        """The large-function control: one record per running lane (the
        module loop above has checked each like any other module), and its
        own verdict with the sizes and far jumps it declares. The numbers
        are written here, not read from the harness."""
        self.assertEqual(sorted(records),
                         sorted((lane, "large-function", "one-block-over-1MiB")
                                for lane in lanes))
        rows = report["large_function"]["lanes"]
        self.assertEqual([row["lane"] for row in rows], list(harness.PRIMARY_ISAS))
        for row in rows:
            with self.subTest(large_function=row["lane"]):
                if row["lane"] not in lanes:
                    self.assertEqual(row, {"lane": row["lane"],
                                           "status": report["lane_status"][row["lane"]]})
                    self.assertNotEqual(row["status"], "run")
                    continue
                self.assertEqual((row["status"], row["failures"]), ("run", []))
                self.assertIs(row["attested"], True)
                self.assertIs(row["bound"], True)
                self.assertEqual(row["vectors"], 73)
                for leg in ("L_old", "L_mir"):
                    self.assertEqual(row["legs"][leg], {"executed_values": 64,
                                                        "executed_traps": 9,
                                                        "mismatch_count": 0})
                self.assertGreater(row["challenge"]["compared"], 0)
                self.assertEqual(row["challenge"]["compared"], row["challenge"]["vectors"])
                self.assertEqual(row["challenge"]["mismatch_count"], 0)
                measured = row["measured"]
                if row["lane"] == "x86_64":
                    self.assertGreater(measured["function_bytes"], 1 << 19)
                else:
                    self.assertGreaterEqual(measured["function_bytes"], 1 << 20)
                if row["lane"] == "riscv64":
                    far = measured["far_jumps"]
                    self.assertGreaterEqual(far["forward_beyond_reach"], 2)
                    self.assertGreaterEqual(far["backward_beyond_reach"], 1)
                    self.assertGreaterEqual(far["largest_forward"], 1 << 20)
                    self.assertLess(far["largest_backward"], -(1 << 20))
                else:
                    self.assertNotIn("far_jumps", measured)

    def assert_self_test_lane(self, report, lane):
        records = [r for r in report["bypass_controls"] if r["lane"] == lane]
        self.assertEqual(sorted(r["control"] for r in records), sorted(E2E_BYPASS), lane)
        for record in records:
            with self.subTest(lane=lane, control=record["control"]):
                want = E2E_BYPASS[record["control"]]
                self.assertIs(record["ok"], True, record)
                self.assertEqual(record["reason"], want)
                if record["control"].startswith(("B10", "B11", "B12")):
                    self.assertIsNone(record["exit"])
                    continue
                if want is None:
                    self.assertEqual(record["exit"], 0)
                else:
                    self.assertEqual((record["exit"], record["result"]), (31, "FAIL"))

    def assert_lane_not_run(self, report, lane, status):
        records = [r for r in report["bypass_controls"] if r["lane"] == lane]
        self.assertEqual([(r["control"], r["lane_status"], r["ok"]) for r in records],
                         [("all", status, None)])

    # -- plain runs filtered by --only

    def test_a_baseline_filtered_run_under_the_committed_pins(self):
        result = self.run_result("baseline")
        report = result["report"]
        self.assertEqual((result["exit"], report["exit"], report["status"]), (1, 1, "red"))
        self.assertEqual(report["pins"]["failures"], [])
        self.assertEqual(report["pins"]["mode"], "pinned")
        self.assertNotIn("differences", report["pins"])
        self.assertIs(report["pins"]["evidence"], True)
        self.assertEqual(report["unmet"], [])
        self.assertEqual(report["lane_status"], {lane: "run" for lane in harness.LANES})
        self.assert_filtered_run(result, harness.PRIMARY_ISAS)
        # Family 10 admitted modules on every lane; the census is complete.
        for lane in harness.PRIMARY_ISAS:
            self.assertTrue(any(r["lane"].startswith(lane) and r["mir_admitted"]
                                for r in report["family10"]), lane)
        self.assertEqual(report["audit_census"]["invalid"], [])
        self.assertGreater(report["audit_census"]["admitted"], 0)

    def test_e_a_tool_that_is_not_its_pin_family10_and_the_census(self):
        # The LLVM library is not its pin (a file that is not a library), so
        # the run names it; ocorec's import cannot load it, so family 10
        # admits nothing and the family 11 leaves are never compiled.
        result = self.run_result("junk-library")
        report = result["report"]
        self.assertEqual((result["exit"], report["status"]), (1, "red"))
        self.assertEqual(report["pins"]["failures"],
                         [self.pin_failure(report, "llvm-library")])
        self.assertIs(report["pins"]["evidence"], False)
        self.assertTrue(all(r["import_exit"] != 0 for r in report["family10_capture"]))
        self.assertEqual(report["family10"], [])
        leaves = report["family11_leaves"]
        self.assertTrue(leaves)
        self.assertEqual(sorted(report["audit_census"]["invalid"]),
                         sorted("family 11 %s/%s: not-run" % (r["lane"], r["name"])
                                for r in leaves))
        self.assert_filtered_run(
            result, harness.PRIMARY_ISAS, pin_tools=("llvm-library",),
            extra=["family 10 admitted zero modules on %s" % lane
                   for lane in harness.PRIMARY_ISAS]
            + ["audit census: %d modules ended neither admitted nor refused with a listed code"
               % len(leaves)])

    def test_c_an_unmet_emulator_with_allow_unmet(self):
        result = self.run_result("unmet-aarch64")
        report = result["report"]
        # A filtered run is red; the unmet lane is reported, never passed.
        self.assertEqual((result["exit"], report["status"]), (1, "red"))
        self.assertEqual(report["unmet"], [{"lane": "aarch64", "missing": ["qemu-aarch64"]}])
        self.assertEqual(report["lane_status"], {"x86_64": "run", "aarch64": "unmet",
                                                 "riscv64": "run", "riscv64-lp64": "run"})
        self.assertEqual(report["coverage"]["aarch64"]["status"], "unmet")
        self.assertEqual(report["summary"]["aarch64"]["status"], "unmet")
        self.assertEqual(report["summary"]["aarch64"]["lowering_and_verification"]["modules"], 0)
        # The other lanes run (assert_filtered_run checks their records).
        self.assert_filtered_run(result, ("x86_64", "riscv64"), pin_tools=("qemu-aarch64",))

    def test_unpinned_tools_lists_a_different_tool_and_keeps_every_other_gate(self):
        result = self.run_result("unpinned")
        report = result["report"]
        self.assertEqual((result["exit"], report["status"]), (1, "red"))
        self.assertEqual(report["pins"]["mode"], "unpinned")
        self.assertIs(report["pins"]["evidence"], False)
        self.assertEqual(report["pins"]["failures"], [])
        self.assertEqual(report["pins"]["differences"],
                         [self.pin_failure(report, "interpreter")])
        self.assertIn("tool-substitution protection is not in force", report["pins"]["note"])
        self.assertIn("REGRESSION CHECK, NOT EVIDENCE", result["summary"])
        self.assert_filtered_run(result, harness.PRIMARY_ISAS)

    # -- self-test runs

    def test_d_the_self_test_with_every_tool(self):
        result = self.run_result("self-test")
        report = result["report"]
        self.assertEqual((result["exit"], report["exit"], report["status"]), (0, 0, "green"))
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["attestation_failures"], [])
        self.assertIs(report["pins"]["evidence"], True)
        self.assertEqual(report["pins"]["mode"], "pinned")
        self.assertEqual(sorted({r["lane"] for r in report["bypass_controls"]}),
                         sorted(harness.PRIMARY_ISAS))
        for lane in harness.PRIMARY_ISAS:
            self.assert_self_test_lane(report, lane)

    def test_b_an_edited_pin_file_is_red_and_named(self):
        result = self.run_result("self-test-pins")
        report = result["report"]
        self.assertEqual((result["exit"], report["status"]), (1, "red"))
        # Its digests equal the tools: only the override makes it red.
        self.assertEqual(report["failures"], [PINS_REPLACED])
        self.assertEqual(report["pins"]["failures"], [PINS_REPLACED])
        self.assertEqual(report["pins"]["source"], "--pins file")
        self.assertEqual(report["pins"]["file_sha256"], hashlib.sha256(
            (self.files / "tool-pins.json").read_bytes()).hexdigest())
        self.assertIs(report["pins"]["evidence"], False)
        for lane in harness.PRIMARY_ISAS:
            self.assert_self_test_lane(report, lane)

    def test_c_a_missing_emulator_without_allow_unmet_in_the_self_test(self):
        result = self.run_result("self-test-no-riscv64")
        report = result["report"]
        self.assertEqual((result["exit"], report["status"]), (1, "red"))
        self.assertEqual(sorted(report["failures"]), sorted([
            self.pin_failure(report, "qemu-riscv64"),
            "lane riscv64: missing prerequisite ['qemu-riscv64']",
            "lane riscv64-lp64: missing prerequisite ['qemu-riscv64']"]))
        self.assertEqual(report["unmet"], [])
        self.assertEqual(report["lane_status"]["riscv64"], "red")
        self.assert_lane_not_run(report, "riscv64", "red")
        for lane in ("x86_64", "aarch64"):
            self.assert_self_test_lane(report, lane)

    def test_c_a_missing_emulator_with_allow_unmet_in_the_self_test(self):
        result = self.run_result("self-test-unmet-aarch64")
        report = result["report"]
        # The missing emulator has no digest, so its pin fails as well.
        self.assertEqual((result["exit"], report["status"]), (1, "red"))
        self.assertEqual(report["failures"], [self.pin_failure(report, "qemu-aarch64")])
        self.assertEqual(report["unmet"], [{"lane": "aarch64", "missing": ["qemu-aarch64"]}])
        self.assert_lane_not_run(report, "aarch64", "unmet")
        for lane in ("x86_64", "riscv64"):
            self.assert_self_test_lane(report, lane)

    def test_an_unmet_lane_denies_the_unpinned_passing_exit(self):
        result = self.run_result("self-test-unpinned-unmet")
        report = result["report"]
        self.assertEqual((result["exit"], report["status"]), (1, "unmet-lanes"))
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["pins"]["differences"],
                         [self.pin_failure(report, "qemu-aarch64")])
        self.assertIs(report["pins"]["evidence"], False)
        self.assert_lane_not_run(report, "aarch64", "unmet")
        for lane in ("x86_64", "riscv64"):
            self.assert_self_test_lane(report, lane)

    def test_the_unpinned_self_test_passes_with_30(self):
        result = self.run_result("self-test-unpinned")
        report = result["report"]
        self.assertEqual((result["exit"], report["exit"], report["status"]),
                         (30, 30, "regression-pass-unpinned"))
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["pins"]["differences"], [])
        self.assertIs(report["pins"]["evidence"], False)
        self.assertIn("REGRESSION CHECK, NOT EVIDENCE", result["summary"])
        for lane in harness.PRIMARY_ISAS:
            self.assert_self_test_lane(report, lane)


# ---------------------------------------------------------------------------
# the execution boundary (see the harness header): unit tests of the pinned
# file, the sealed in-memory file and the runner, and the swap controls.


class PinnedFileTests(unittest.TestCase):
    """PinnedFile, MemoryFile and the runner's refusals, on files the test
    owns (no tool of the route)."""

    SCRIPT = b"#!/bin/sh\necho pinned\n"

    def setUp(self):
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)
        self.path = self.root / "tool"
        self.path.write_bytes(self.SCRIPT)
        self.path.chmod(0o755)

    def tearDown(self):
        self._directory.cleanup()

    def test_the_digest_is_computed_through_the_descriptor(self):
        item = harness.PinnedFile(self.path, "tool")
        try:
            self.assertEqual(item.sha256, hashlib.sha256(self.SCRIPT).hexdigest())
            self.assertEqual(item.exec_path, "/proc/self/fd/%d" % item.fd)
            self.assertEqual(Path(item.exec_path).read_bytes(), self.SCRIPT)
            # The test's own file: its user could write it, so it is leased.
            self.assertIs(item.leased, True)
            self.assertIs(harness.lease_held(item.fd), True)
            item.check("unit")
            item.final_check()
        finally:
            item.close()

    def test_a_file_its_user_may_not_write_needs_no_lease(self):
        item = harness.PinnedFile("/bin/sh", "sh")
        try:
            # Root owns it. Root itself could write it and is given a lease.
            self.assertIs(item.leased, os.geteuid() == 0)
            item.check("unit")
            item.final_check()
        finally:
            item.close()

    def test_an_expected_digest_or_identity_that_differs_is_refused(self):
        with self.assertRaises(harness.BoundaryError) as caught:
            harness.PinnedFile(self.path, "tool", expected_sha256="ab" * 32)
        self.assertEqual(caught.exception.reason, "tool-digest-differs")
        first = harness.PinnedFile(self.path, "tool")
        identity = first.identity
        first.close()
        os.replace(self._copy(), self.path)
        with self.assertRaises(harness.BoundaryError) as caught:
            harness.PinnedFile(self.path, "tool", expected_identity=identity)
        self.assertEqual(caught.exception.reason, "tool-not-the-hashed-file")

    def _copy(self, content=None):
        other = self.root / "other"
        other.write_bytes(self.SCRIPT if content is None else content)
        other.chmod(0o755)
        return other

    def ask_to_write(self, path):
        """Open `path` for writing without waiting. The kernel refuses while
        a read lease is held on the file, and marks that lease broken."""
        with self.assertRaises(BlockingIOError):
            os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))

    def test_an_open_for_writing_is_seen_at_the_next_check_with_nothing_written(self):
        item = harness.PinnedFile(self.path, "tool")
        try:
            item.check("unit")
            self.ask_to_write(self.path)
            # Not one byte was written and the file's identity is what it
            # was: only the lease shows that someone asked.
            self.assertEqual(Path(item.exec_path).read_bytes(), self.SCRIPT)
            self.assertEqual(harness.file_identity(os.fstat(item.fd)), item.identity)
            for check in (lambda: item.check("unit"), item.final_check):
                with self.assertRaises(harness.BoundaryError) as caught:
                    check()
                self.assertEqual(caught.exception.reason, "tool-opened-for-writing")
        finally:
            item.close()

    def test_the_lease_is_taken_before_the_file_is_hashed(self):
        """A writer that comes while the file is hashed is not let in, and
        the file is refused: what was hashed cannot have changed afterwards
        without the lease showing it."""
        attempts = []
        real = harness._hash_descriptor

        def hashing(fd, size):
            digest = real(fd, size)
            try:
                writer = os.open(self.path, os.O_RDWR | os.O_NONBLOCK)
            except BlockingIOError:
                attempts.append("held back")
            else:
                # Let in: change a byte through a shared mapping, as the
                # second review did.
                with mmap.mmap(writer, 0, mmap.MAP_SHARED,
                               mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
                    mapping[0:1] = b"!"
                os.close(writer)
                attempts.append("let in")
            return digest

        with mock.patch.object(harness, "_hash_descriptor", hashing):
            with self.assertRaises(harness.BoundaryError) as caught:
                harness.PinnedFile(self.path, "tool")
        self.assertEqual(attempts, ["held back"])
        self.assertEqual((caught.exception.reason, caught.exception.detail),
                         ("tool-opened-for-writing", "tool (while it was hashed)"))
        self.assertEqual(self.path.read_bytes(), self.SCRIPT)

    def test_a_file_open_or_mapped_for_writing_cannot_be_pinned(self):
        """The second reviewer's attack wrote a tool through a shared mapping,
        which moves neither of the file's times on a memory filesystem. The
        kernel grants no read lease while the file is open for writing, and a
        writable mapping counts after its descriptor is closed."""
        fd = os.open(self.path, os.O_RDWR)
        try:
            with self.assertRaises(harness.BoundaryError) as caught:
                harness.PinnedFile(self.path, "tool")
            self.assertEqual(caught.exception.reason, "tool-not-leasable")
            mapping = mmap.mmap(fd, 0, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        finally:
            os.close(fd)
        try:
            with self.assertRaises(harness.BoundaryError) as caught:
                harness.PinnedFile(self.path, "tool")
            self.assertEqual(caught.exception.reason, "tool-not-leasable")
            self.assertEqual(caught.exception.detail, "tool (EAGAIN): its user could write it "
                                                      "and no read lease was granted")
        finally:
            mapping.close()
        # Once nobody can write it, it is pinned and leased.
        item = harness.PinnedFile(self.path, "tool")
        self.assertIs(item.leased, True)
        item.close()

    def test_a_writable_file_of_another_user_is_not_used_without_a_lease(self):
        """Seen from another user who may write the file (here the owner,
        under another effective user id): the lease is asked for all the same."""
        other = os.geteuid() + 1
        with mock.patch.object(harness.os, "geteuid", return_value=other):
            item = harness.PinnedFile(self.path, "tool")
        try:
            self.assertIs(item.leased, True)
            self.assertIs(harness.lease_held(item.fd), True)
        finally:
            item.close()

    def test_a_writable_file_that_cannot_be_leased_is_refused_and_not_retried(self):
        """A file of another user that this user may write, a filesystem
        without leases, or leases switched off in the kernel: F_SETLEASE
        fails, and the file is refused."""
        real = harness.fcntl.fcntl
        for number in (harness.errno.EACCES, harness.errno.EINVAL, harness.errno.EAGAIN,
                       harness.errno.ENOLCK):
            calls = []

            def fcntl(fd, command, *arguments):
                calls.append(command)
                if command == harness.F_SETLEASE:
                    raise OSError(number, "no lease")
                return real(fd, command, *arguments)

            name = harness.errno.errorcode[number]
            with self.subTest(errno=name):
                before = harness.boundary_snapshot()
                with mock.patch.object(harness.fcntl, "fcntl", fcntl):
                    with self.assertRaises(harness.BoundaryError) as caught:
                        harness.PinnedFile(self.path, "tool")
                self.assertEqual(caught.exception.reason, "tool-not-leasable")
                self.assertEqual(calls.count(harness.F_SETLEASE), 1)
                self.assertEqual(harness.boundary_delta(before)["violations"],
                                 ["tool-not-leasable: tool (%s): its user could write it and "
                                  "no read lease was granted" % name])

    def test_a_lease_that_cannot_be_read_is_not_a_held_lease(self):
        fd = os.open(self.path, os.O_RDONLY)
        os.close(fd)
        self.assertIs(harness.lease_held(fd), False)
        fd = os.open(self.path, os.O_RDONLY)
        try:
            # Open and never leased.
            self.assertIs(harness.lease_held(fd), False)
        finally:
            os.close(fd)

    def test_a_file_its_user_owns_is_leased_whatever_its_mode(self):
        """The owner can give itself the write bit back at any time."""
        self.path.chmod(0o555)
        item = harness.PinnedFile(self.path, "tool")
        try:
            self.assertIs(item.leased, True)
            self.assertIs(harness.lease_held(item.fd), True)
        finally:
            item.close()

    def test_a_file_whose_identity_moves_while_it_is_hashed_is_refused(self):
        """Its times are set while it is hashed: no open for writing, so the
        lease stays whole, and the identity after the hash is another."""
        real = harness._hash_descriptor

        def hashing(fd, size):
            digest = real(fd, size)
            os.utime(self.path, ns=(1, 1))
            return digest

        with mock.patch.object(harness, "_hash_descriptor", hashing):
            with self.assertRaises(harness.BoundaryError) as caught:
                harness.PinnedFile(self.path, "tool")
        self.assertEqual(caught.exception.reason, "tool-changed-while-hashed")

    def test_only_a_regular_file_is_a_tool(self):
        for path in (self.root, "/dev/null"):
            with self.subTest(path=str(path)):
                with self.assertRaises(harness.BoundaryError) as caught:
                    harness.PinnedFile(path, "tool")
                self.assertEqual(caught.exception.reason, "tool-not-a-regular-file")

    def test_a_writer_that_waits_out_the_lease_is_seen_before_and_after_it_wrote(self):
        """The kernel holds a writer back for the lease-break time and then
        lets it in. The checks fail from the moment the writer asked, and the
        lease stays broken once it has written. (This test waits that time.)"""
        seconds = harness.lease_break_seconds()
        self.assertIsNotNone(seconds, "the kernel's lease-break time is not readable")
        self.assertLessEqual(seconds, 90, "this test waits for the kernel's lease-break time")
        stand_in = b"#!/bin/sh\necho STAND-IN\n"
        item = harness.PinnedFile(self.path, "tool")
        writer = subprocess.Popen(
            [sys.executable, "-I", "-c", "import sys\nwith open(sys.argv[1], 'r+b') as handle:\n"
             "    handle.write(sys.argv[2].encode())\n", str(self.path), stand_in.decode()])
        try:
            started = harness.time.monotonic()
            while harness.lease_held(item.fd) and harness.time.monotonic() - started < 30:
                harness.time.sleep(0.01)
            self.assertIs(harness.lease_held(item.fd), False, "the writer never asked")
            # The writer is held back: the bytes are the hashed ones.
            self.assertIsNone(writer.poll())
            self.assertEqual(Path(item.exec_path).read_bytes(), self.SCRIPT)
            with self.assertRaises(harness.BoundaryError) as caught:
                item.check("unit")
            self.assertEqual(caught.exception.reason, "tool-opened-for-writing")
            self.assertEqual(writer.wait(timeout=seconds + 60), 0)
            waited = harness.time.monotonic() - started
            self.assertGreater(waited, seconds - 3, "the writer was let in early")
            self.assertEqual(Path(item.exec_path).read_bytes()[:len(stand_in)], stand_in)
            for check in (lambda: item.check("unit"), item.final_check):
                with self.assertRaises(harness.BoundaryError) as caught:
                    check()
                self.assertEqual(caught.exception.reason, "tool-opened-for-writing")
        finally:
            if writer.poll() is None:
                writer.kill()
                writer.wait()
            item.close()

    def test_the_second_hash_sees_bytes_that_neither_lease_nor_times_show(self):
        """A tool without a lease (as one its user may not write), changed in
        place by whoever may, with the file's times left out of its identity
        (as a write through a mapping leaves them on a memory filesystem):
        the hash at the end of the run still differs."""
        with mock.patch.object(harness, "hold_read_lease", return_value=False), \
                mock.patch.object(harness, "IDENTITY_FIELDS", ("st_dev", "st_ino", "st_size")):
            item = harness.PinnedFile(self.path, "tool")
            try:
                self.assertIs(item.leased, False)
                with open(self.path, "r+b") as handle:
                    handle.write(self.SCRIPT.replace(b"pinned", b"PINNED"))
                item.check("unit")
                with self.assertRaises(harness.BoundaryError) as caught:
                    item.final_check()
                self.assertEqual(caught.exception.reason, "tool-content-changed")
            finally:
                item.close()

    def test_a_rename_over_the_path_does_not_reach_the_descriptor(self):
        item = harness.PinnedFile(self.path, "tool")
        try:
            os.replace(self._copy(b"#!/bin/sh\necho stand-in\n"), self.path)
            # The descriptor still holds the hashed bytes; the original lost
            # its name (a link change), which the identity check reports.
            self.assertEqual(Path(item.exec_path).read_bytes(), self.SCRIPT)
            with self.assertRaises(harness.BoundaryError) as caught:
                item.check("unit")
            self.assertEqual(caught.exception.reason, "tool-changed-after-hash")
        finally:
            item.close()

    def test_a_renamed_directory_does_not_reach_the_descriptor(self):
        item = harness.PinnedFile(self.path, "tool")
        try:
            os.rename(self.root, str(self.root) + ".aside")
            self.root.mkdir()
            self.path.write_bytes(b"#!/bin/sh\necho stand-in\n")
            item.check("unit")
            self.assertEqual(Path(item.exec_path).read_bytes(), self.SCRIPT)
            shutil.rmtree(self.root)
            os.rename(str(self.root) + ".aside", self.root)
            item.final_check()
        finally:
            item.close()

    def test_a_memory_file_is_sealed(self):
        item = harness.MemoryFile(b"bytes", "x.o")
        try:
            self.assertEqual(Path(item.exec_path).read_bytes(), b"bytes")
            with self.assertRaises(OSError):
                os.write(item.fd, b"more")
            with self.assertRaises(OSError):
                os.ftruncate(item.fd, 0)
            self.assertEqual(Path(item.exec_path).read_bytes(), b"bytes")
            self.assertEqual(str(item), "x.o")
        finally:
            item.close()
        bound = harness.BoundExecutable(b"\x7fELF", "mir.exe")
        try:
            self.assertEqual(str(bound), "./mir.exe")
        finally:
            bound.close()

    def _context(self, output="out", **paths):
        """A run's context whose tools and library are all the test's script,
        except those named in `paths`."""
        chosen = {name: str(paths.get(name, self.path))
                  for name in ("ocorec", "interpreter", "clang", "ld_lld", "llvm_library")}
        context = harness.prepare_context(argparse.Namespace(
            qemu_aarch64=None, qemu_riscv64=None, output_dir=str(self.root / output), **chosen))
        self.addCleanup(shutil.rmtree, context["scratch"], True)
        self.addCleanup(harness.close_process_tools, context)
        return context

    def _finish(self, context):
        """finish() of a plain run in which nothing failed: (exit, report)."""
        report = {"mode": "clean", "failures": [], "attestation_failures": [], "unmet": [],
                  "timings": {}}
        stdout = sys.stdout
        sys.stdout = open(os.devnull, "w")
        try:
            code = harness.finish(context, report, [], 0.0)
        finally:
            sys.stdout.close()
            sys.stdout = stdout
        return code, report

    def _writer(self, target, name="writer"):
        """A tool that asks to write `target` and ends: with 7 when the
        kernel held it back, with 0 when it was let in."""
        writer = self.root / name
        writer.write_text(
            "#!%s -I\nimport os, sys\ntry:\n"
            "    os.close(os.open(%r, os.O_WRONLY | os.O_NONBLOCK))\n"
            "except BlockingIOError:\n    sys.exit(7)\n" % (sys.executable, str(target)))
        writer.chmod(0o755)
        return writer

    def test_a_tool_someone_asks_to_write_during_an_execution_is_seen_right_after_it(self):
        victim = self._copy()
        context = self._context(ocorec=self._writer(victim), interpreter=victim)
        runner = harness.Runner(context, [])
        with self.assertRaises(harness.BoundaryError) as caught:
            runner.run([context["tools"]["ocorec"]], self.root)
        self.assertEqual((caught.exception.reason, caught.exception.detail),
                         ("tool-opened-for-writing", "interpreter (after ocorec)"))
        self.assertEqual(victim.read_bytes(), self.SCRIPT)

    def test_every_tool_of_the_run_is_checked_before_an_execution(self):
        victim = self._copy()
        marker = self.root / "ran"
        program = self.root / "program"
        program.write_text("#!/bin/sh\necho ran > %s\n" % marker)
        program.chmod(0o755)
        context = self._context(ocorec=program, interpreter=victim)
        runner = harness.Runner(context, [])
        harness.process_tools(context)
        self.ask_to_write(victim)
        with self.assertRaises(harness.BoundaryError) as caught:
            runner.run([context["tools"]["ocorec"]], self.root)
        self.assertEqual((caught.exception.reason, caught.exception.detail),
                         ("tool-opened-for-writing", "interpreter (before ocorec)"))
        self.assertFalse(marker.exists(), "the program ran although a tool of the run was "
                                          "no longer what was hashed")

    def test_a_program_a_control_opened_is_checked_after_it_ran(self):
        own = self._writer(self.root / "own", name="own")
        program = harness.PinnedFile(own, "control")
        self.addCleanup(program.close)
        context = self._context()
        runner = harness.Runner(context, [], programs={str(own): program})
        with self.assertRaises(harness.BoundaryError) as caught:
            runner.run([str(own)], self.root)
        self.assertEqual(caught.exception.reason, "tool-opened-for-writing")
        self.assertTrue(caught.exception.detail.startswith("control (after "),
                        caught.exception.detail)
        # The tools of the run were not touched.
        harness.process_tools(context).check_all("unit")

    def test_every_process_of_a_run_requires_the_file_the_main_process_hashed(self):
        context = self._context()
        record = harness.pinned_record(context)
        names = ["clang", "interpreter", "ld.lld", "ocorec"]
        self.assertEqual(sorted(record), names)

        def process(pinned):
            """The tools of another process of the run, given `pinned`."""
            tools = harness.ProcessTools(dict(context, pinned=pinned))
            self.addCleanup(tools.close)
            return tools

        worker = process(record)
        self.assertEqual(worker.problems, {})
        self.assertEqual({name: (item.sha256, item.identity)
                          for name, item in worker.files.items()},
                         {name: (item["sha256"], item["identity"])
                          for name, item in record.items()})
        # Another digest, or a tool the main process did not open.
        other = process(dict({name: record[name] for name in names[1:]},
                             interpreter=dict(record["interpreter"], sha256="ab" * 32)))
        self.assertEqual(sorted(other.files), ["ld.lld", "ocorec"])
        self.assertEqual(other.problems["clang"], "not opened by the main process")
        self.assertTrue(other.problems["interpreter"].startswith("tool-digest-differs: "))
        # A copy with the same bytes now stands at the path. Its digest is
        # the hashed one; it is not the file the main process hashed.
        os.replace(self._copy(), self.path)
        late = process(record)
        self.assertEqual(late.files, {})
        self.assertEqual(late.problems, {
            name: "tool-not-the-hashed-file: %s at its path is not the file the run hashed"
                  % name for name in names})
        with self.assertRaises(harness.BoundaryError) as caught:
            late.get("ocorec")
        self.assertEqual(caught.exception.reason, "tool-not-pinned-in-this-process")

    def test_the_private_bin_is_compared_by_its_identity_and_by_its_links(self):
        tools = harness.process_tools(self._context())
        target = os.readlink("clang", dir_fd=tools.bin_fd)
        self.assertEqual(target, harness.PROC_FD % tools.files["clang"].fd)
        tools.check_bin("unit")
        # A link removed and put back as it was: the names and the targets
        # are the same, and the directory's change time is not.
        os.unlink("clang", dir_fd=tools.bin_fd)
        os.symlink(target, "clang", dir_fd=tools.bin_fd)
        self.assertEqual(sorted(os.listdir(tools.bin_fd)), ["clang", "ld.lld"])
        self.assertEqual(os.readlink("clang", dir_fd=tools.bin_fd), target)
        with self.assertRaises(harness.BoundaryError) as caught:
            tools.check_bin("unit")
        self.assertEqual(caught.exception.reason, "private-bin-changed")
        # A link pointed elsewhere, with the times left out of the identity:
        # the comparison of the targets alone shows it.
        with mock.patch.object(harness, "IDENTITY_FIELDS", ("st_dev", "st_ino")):
            other = harness.process_tools(self._context(output="out-2"))
            other.check_bin("unit")
            os.unlink("ld.lld", dir_fd=other.bin_fd)
            os.symlink("/bin/true", "ld.lld", dir_fd=other.bin_fd)
            self.assertEqual(sorted(os.listdir(other.bin_fd)), ["clang", "ld.lld"])
            with self.assertRaises(harness.BoundaryError) as caught:
                other.check_bin("unit")
            self.assertEqual(caught.exception.reason, "private-bin-changed")

    def test_the_private_bin_is_not_used_before_its_change_time_is_old(self):
        tools = harness.process_tools(self._context())
        age = harness.time.time_ns() - os.fstat(tools.bin_fd).st_ctime_ns
        self.assertGreaterEqual(age, harness.SETTLE_NS)

    def test_the_attest_command_must_report_its_boundary(self):
        context = self._context()
        harness.boundary_start(context)
        runner = harness.Runner(context, [])
        replies = [b'ATTEST OK []\nBOUNDARY {"checks": 5, "executions": 2, "memory_files": 1, '
                   b'"violations": ["tool-digest-differs: clang"]}\n',
                   b"ATTEST OK []\n",
                   # Only the last line is the command's record: a line of
                   # that form earlier in its output is not.
                   b'ATTEST FAIL reason detail\nBOUNDARY {"checks": 0, "executions": 0, '
                   b'"memory_files": 0, "violations": []}\nBOUNDARY {"checks": 1, '
                   b'"executions": 1, "memory_files": 0, "violations": ["a: later line"]}\n',
                   b'ATTEST OK []\nBOUNDARY {"checks": 0, "executions": 0, "memory_files": 0, '
                   b'"violations": []}\ntrailing line\n']
        calls = []

        def run(argv, **options):
            # Isolated from the user's site directory and PYTHON* variables.
            self.assertEqual(argv[1:3], ["-I", "-B"])
            self.assertEqual(argv[4], "attest")
            calls.append(options)
            # The fourth command ends with another status, so its violation
            # reads differently from the second one's.
            return subprocess.CompletedProcess(argv, 5 if len(calls) == 4 else 0,
                                               replies[len(calls) - 1], b"")

        record = harness.pinned_record(context)
        before = harness.boundary_snapshot()
        arguments = (context, runner, self.root, "m", "r", "o", "k", "x86_64-unknown-none")
        with mock.patch.object(harness.subprocess, "run", run):
            first = harness.run_attest_cli(*arguments)
            reported = harness.boundary_delta(before)
            second = harness.run_attest_cli(*arguments)
            unreported = harness.boundary_delta(before)["violations"]
            third = harness.run_attest_cli(*arguments)
            last_line = harness.boundary_delta(before)
            harness.run_attest_cli(*arguments)
            trailing = harness.boundary_delta(before)["violations"]
        self.assertEqual((first["result"], second["result"], third["result"], third["reason"]),
                         ("OK", "OK", "FAIL", "reason"))
        self.assertEqual((last_line["executions"], last_line["violations"][2:]),
                         (3, ["a: later line"]))
        # A record that is not the last line is no record.
        self.assertEqual(trailing[3:], [
            "attest-command-unreported: the attest command printed no BOUNDARY line (exit 5)"])
        self.assertNotIn("BOUNDARY", first["output"])
        # The command's executions and violations are this run's.
        self.assertEqual((reported["executions"], reported["memory_files"],
                          reported["violations"]), (2, 1, ["tool-digest-differs: clang"]))
        # A command that reports nothing is itself a violation.
        self.assertEqual(unreported, [
            "tool-digest-differs: clang",
            "attest-command-unreported: the attest command printed no BOUNDARY line (exit 0)"])
        # It is told, in its environment, which files this run hashed.
        self.assertEqual(json.loads(calls[0]["env"][harness.TOOLS_ENV]),
                         {name: record[name] for name in ("clang", "ocorec")})

    def test_the_runner_executes_only_pinned_tools_and_bound_executables(self):
        context = self._context()
        try:
            runner = harness.Runner(context, [])
            result = runner.run([context["tools"]["ocorec"]], self.root)
            self.assertEqual(result["stdout"], b"pinned\n")
            with self.assertRaises(harness.BoundaryError) as caught:
                runner.run(["/bin/true"], self.root)
            self.assertEqual(caught.exception.reason, "unpinned-program")
            with self.assertRaises(harness.BoundaryError) as caught:
                runner.run([context["tools"]["ocorec"]], self.root, carrier=True)
            self.assertEqual(caught.exception.reason, "carrier-not-bound")
            with self.assertRaises(harness.HarnessError):
                harness.runner_argv(context, "x86_64", "mir.exe")
            # The private bin directory: changing it is seen at the next use.
            tools = harness.process_tools(context)
            (Path(harness.PROC_FD % tools.bin_fd) / "python3").write_text("")
            with self.assertRaises(harness.BoundaryError) as caught:
                runner.run([context["tools"]["ocorec"]], self.root)
            self.assertEqual(caught.exception.reason, "private-bin-changed")
        finally:
            harness.close_process_tools(context)
            shutil.rmtree(context["scratch"], ignore_errors=True)

    def test_ocorec_finds_the_pinned_clang_and_clang_the_pinned_linker(self):
        """A stand-in ocorec that runs "clang" by name, and a stand-in clang:
        the clang that runs is the pinned one, reached through the private
        bin directory (not /usr/bin/clang); --ld-path names the pinned ld.lld
        by a path whose name stays ld.lld."""
        ocorec = self.root / "ocorec"
        ocorec.write_text("#!/bin/sh\nexec clang \"$@\"\n")
        clang = self.root / "clang"
        clang.write_text("#!/bin/sh\necho pinned-clang \"$0\" \"$@\"\n")
        lld = self.root / "ld.lld"
        lld.write_text("#!/bin/sh\necho pinned-lld \"$0\"\n")
        for path in (ocorec, clang, lld):
            path.chmod(0o755)
        context = harness.prepare_context(argparse.Namespace(
            ocorec=str(ocorec), interpreter=str(self.path), clang=str(clang), ld_lld=str(lld),
            qemu_aarch64=None, qemu_riscv64=None, llvm_library=str(self.path),
            output_dir=str(self.root / "out")))
        try:
            runner = harness.Runner(context, [])
            result = runner.run([context["tools"]["ocorec"], "-c", "x.s"], self.root)
            words = result["stdout"].decode().split()
            self.assertEqual(words[0], "pinned-clang", result)
            self.assertRegex(words[1], r"^/proc/self/fd/\d+/clang$")
            self.assertEqual(words[2:], ["-c", "x.s"])
            # clang executes the --ld-path argument: the pinned ld.lld.
            linker = harness.process_tools(context).linker_argument()
            self.assertRegex(linker, r"^--ld-path=/proc/self/fd/\d+/ld\.lld$")
            target = linker.split("=", 1)[1]
            self.assertEqual(Path(target).read_bytes(), lld.read_bytes())
            self.assertEqual(str(harness.linker_flags(context)[-1]), "--ld-path=" + str(lld))
            self.assertEqual(runner.log[-1]["argv"], ["ocorec", "-c", "x.s"])
        finally:
            harness.close_process_tools(context)
            shutil.rmtree(context["scratch"], ignore_errors=True)

    def test_a_tool_someone_asked_to_write_after_its_last_use_makes_the_run_red(self):
        """The end-of-run check: a tool that someone opened for writing after
        its last execution turns finish() red, with nothing written."""
        context = self._context()
        harness.boundary_start(context)
        harness.Runner(context, []).run([context["tools"]["ocorec"]], self.root)
        self.ask_to_write(self.path)
        code, report = self._finish(context)
        self.assertEqual((code, report["status"]), (1, "red"))
        boundary = report["boundary"]
        # Every tool and the library are this one file.
        names = ["clang", "interpreter", "ld.lld", "llvm-library", "ocorec"]
        self.assertEqual(boundary["end_of_run"], dict(
            {name: "tool-opened-for-writing: %s (end of run)" % name for name in names},
            **{"private-bin": "unchanged"}))
        self.assertEqual(sorted(boundary["violations"]),
                         ["tool-opened-for-writing: %s (end of run)" % name for name in names])
        self.assertEqual(sorted(report["failures"]),
                         sorted("tool boundary: " + text for text in boundary["violations"]))
        self.assertIs(boundary["in_force"], True)
        self.assertEqual(boundary["executions_through_pinned_descriptors"], 1)
        self.assertEqual(boundary["read_leases"], {
            "held_on": names, "not_taken_for": [],
            "kernel_break_time_seconds": harness.lease_break_seconds()})

    def test_the_private_bin_is_checked_at_the_end_of_the_run(self):
        context = self._context()
        harness.boundary_start(context)
        tools = harness.process_tools(context)
        (Path(harness.PROC_FD % tools.bin_fd) / "python3").write_text("")
        code, report = self._finish(context)
        self.assertEqual((code, report["status"]), (1, "red"))
        end = dict(report["boundary"]["end_of_run"])
        self.assertEqual(end.pop("private-bin"), "private-bin-changed: end of run")
        self.assertEqual(set(end.values()), {"unchanged"})
        self.assertEqual(report["boundary"]["violations"], ["private-bin-changed: end of run"])
        self.assertEqual(report["failures"],
                         ["tool boundary: private-bin-changed: end of run"])

    def test_the_llvm_library_is_checked_at_the_end_of_the_run(self):
        library = self._copy(b"bytes that stand for a library\n")
        context = self._context(llvm_library=library)
        harness.boundary_start(context)
        harness.process_tools(context)
        self.ask_to_write(library)
        code, report = self._finish(context)
        self.assertEqual((code, report["status"]), (1, "red"))
        end = dict(report["boundary"]["end_of_run"])
        self.assertEqual(end.pop("llvm-library"),
                         "tool-opened-for-writing: llvm-library (end of run)")
        self.assertEqual(set(end.values()), {"unchanged"})
        self.assertEqual(report["failures"],
                         ["tool boundary: tool-opened-for-writing: llvm-library (end of run)"])

    def test_a_local_path_in_the_output_makes_the_run_red(self):
        for output, leak in (("out-clean", None), ("out-leak", str(Path.home() / "x"))):
            with self.subTest(leak=leak):
                context = self._context(output=output)
                harness.boundary_start(context)
                harness.process_tools(context)
                if leak:
                    (Path(context["output_dir"]) / "note.txt").write_text(leak + "\n")
                code, report = self._finish(context)
                self.assertEqual(report["failures"], [
                    "output contains local paths or names in 1 files"] if leak else [])
                self.assertEqual((code, report["status"], report["self_scan"]["count"]),
                                 (1, "red", 1) if leak else (0, "green", 0))
                self.assertEqual(set(report["boundary"]["end_of_run"].values()), {"unchanged"})
                self.assertEqual(report["boundary"]["violations"], [])

    def test_no_program_is_started_outside_the_runner(self):
        """The only process starts in the harness: Runner.run, and the attest
        and bind controls (this script under the Python that runs it)."""
        source = HARNESS_SCRIPT.read_text()
        calls = re.findall(r"\b(subprocess\.\w+|os\.(?:exec\w*|system|spawn\w*|posix_spawn\w*|"
                           r"popen|fork\w*))\(", source)
        self.assertEqual(sorted(calls), ["subprocess.Popen", "subprocess.run",
                                         "subprocess.run"])
        tree = __import__("ast").parse(source)
        owners = {}
        for node in __import__("ast").walk(tree):
            if isinstance(node, __import__("ast").FunctionDef):
                for inner in __import__("ast").walk(node):
                    if isinstance(inner, __import__("ast").Attribute) and \
                            isinstance(inner.value, __import__("ast").Name) and \
                            inner.value.id == "subprocess" and inner.attr in ("Popen", "run"):
                        owners.setdefault(node.name, []).append(inner.attr)
        self.assertEqual(owners, {"run": ["Popen"], "run_attest_cli": ["run"],
                                  "run_bind_cli": ["run"]})


# The swap controls (b), (c) and (d): a tool the test owns (a copy of the
# pinned ocorec, so its digest is the pin's) is swapped at a defined point:
# after the harness hashed it (identities) and before the next execution.
# The stand-in appends to a log when it runs; it must never run.
STAND_IN = "#!/bin/sh\necho \"$0 $*\" >> %s\nexec %s \"$@\"\n"


class ToolSwapControlTests(unittest.TestCase):
    def setUp(self):
        self.ocorec = _ocorec(self)
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)
        self.log = self.root / "stand-in.log"
        self.tooldir = self.root / "tools"
        self.tooldir.mkdir()
        self.tool = self.tooldir / "ocorec"
        shutil.copyfile(self.ocorec, self.tool)
        self.tool.chmod(0o755)
        self.original = self.tool.read_bytes()
        self.stand_in = (STAND_IN % (self.log, self.ocorec)).encode()
        fake = self.root / "fake"
        fake.write_text("#!/bin/sh\n")
        fake.chmod(0o755)
        self.context = harness.prepare_context(argparse.Namespace(
            ocorec=str(self.tool), interpreter=str(fake), clang=str(fake), ld_lld=str(fake),
            qemu_aarch64=None, qemu_riscv64=None, llvm_library=str(fake),
            output_dir=str(self.root / "out")))
        self.work = self.root / "work"
        self.work.mkdir()

    def tearDown(self):
        if hasattr(harness, "close_process_tools"):
            harness.close_process_tools(self.context)
        shutil.rmtree(self.context["scratch"], ignore_errors=True)
        self._directory.cleanup()

    def run_tool(self):
        """(refused, stdout) of "ocorec --list-targets" through the runner."""
        try:
            result = harness.Runner(self.context, []).run(
                [self.context["tools"]["ocorec"], "--list-targets"], self.work)
        except harness.HarnessError:
            return True, None
        return False, result["stdout"]

    def assert_real_ocorec(self, stdout):
        self.assertIn("targets", json.loads(stdout))

    def stand_in_ran(self):
        return self.log.is_file() and self.log.read_text() != ""

    def test_b_a_tool_someone_asks_to_write_is_refused_from_then_on(self):
        harness.identities(self.context)
        # Hashed and leased: a writer is not let in, and the lease is broken.
        with self.assertRaises(BlockingIOError):
            os.close(os.open(self.tool, os.O_RDWR | os.O_NONBLOCK))
        self.assertEqual(self.tool.read_bytes(), self.original)
        refused, _ = self.run_tool()
        refused_after, _ = self.run_tool()
        self.assertFalse(self.stand_in_ran(), "the stand-in ran")
        self.assertTrue(refused, "a tool someone asked to write was executed")
        self.assertTrue(refused_after, "it was executed at the second try")
        # The end-of-run check sees it as well (a run would be red).
        with self.assertRaises(harness.HarnessError) as caught:
            harness.process_tools(self.context).get("ocorec").final_check()
        self.assertEqual(caught.exception.reason, "tool-opened-for-writing")

    def test_b2_a_tool_mapped_for_writing_before_the_run_is_never_executed(self):
        """The second reviewer's attack in the one form a lease leaves it:
        the writable mapping exists before the run opens the tool. The run
        cannot lease the tool and never executes it, whatever the mapping
        writes and puts back."""
        fd = os.open(self.tool, os.O_RDWR)
        mapping = mmap.mmap(fd, 0, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        os.close(fd)
        try:
            harness.identities(self.context)
            problems = dict(harness.process_tools(self.context).problems)
            stand_in = self.stand_in + b"\n" + b"#" * (
                len(self.original) - len(self.stand_in) - 2) + b"\n"
            mapping[:] = stand_in
            refused, _ = self.run_tool()
            mapping[:] = self.original
            refused_after, _ = self.run_tool()
        finally:
            mapping.close()
        self.assertEqual(self.tool.read_bytes(), self.original)
        self.assertFalse(self.stand_in_ran(), "the stand-in ran")
        self.assertTrue(refused, "a tool mapped for writing was executed")
        self.assertTrue(refused_after, "it was executed once its bytes were put back")
        self.assertEqual(problems, {"ocorec": "tool-not-leasable: ocorec (EAGAIN): its user "
                                              "could write it and no read lease was granted"})

    def test_c_another_file_renamed_over_the_tool_and_back(self):
        harness.identities(self.context)
        aside = self.tooldir / "ocorec.aside"
        replacement = self.tooldir / "ocorec.new"
        replacement.write_bytes(self.stand_in)
        replacement.chmod(0o755)
        os.rename(self.tool, aside)
        os.rename(replacement, self.tool)
        refused, _ = self.run_tool()
        os.rename(aside, self.tool)
        refused_after, _ = self.run_tool()
        self.assertFalse(self.stand_in_ran(), "the stand-in ran")
        # Renaming the hashed file changes its change time: the run refuses
        # it from then on (fail closed), even after it is renamed back.
        self.assertTrue(refused, "the tool was used after it was renamed")
        self.assertTrue(refused_after, "the tool renamed back was used again")
        with self.assertRaises(harness.HarnessError):
            harness.process_tools(self.context).get("ocorec").final_check()

    def test_d_the_tool_directory_swapped_and_back(self):
        harness.identities(self.context)
        aside = self.root / "tools.aside"
        os.rename(self.tooldir, aside)
        self.tooldir.mkdir()
        self.tool.write_bytes(self.stand_in)
        self.tool.chmod(0o755)
        refused, stdout = self.run_tool()
        os.rename(self.tooldir, self.root / "tools.stand-in")
        os.rename(aside, self.tooldir)
        self.assertFalse(self.stand_in_ran(), "the stand-in ran")
        self.assertFalse(refused)
        self.assert_real_ocorec(stdout)


# The whole-run swap controls (a), (e) and the object control: the harness
# under test runs as a program (filtered to one module) under a driver that
# imports it and performs one swap at a defined point in the harness's own
# functions, in the main process or in the worker that reaches that point.
# Each stand-in or replaced file logs when it runs or is opened; the log must
# stay empty.
SWAP_DRIVER = r'''
import json, os, struct, sys
CONFIG = json.loads(os.environ["OCORE_SWAP_CONTROL"])
sys.path.insert(0, CONFIG["scripts"])
import check_ocore_native_mir_route as h
import multiprocessing

def log(text):
    with open(CONFIG["log"], "a") as handle:
        handle.write(text + "\n")

if CONFIG["kind"] == "emulator-symlink" and multiprocessing.parent_process() is None:
    original_identities = h.identities
    def identities(context):
        out = original_identities(context)
        # Hashed: now point the emulator's link at the stand-in.
        os.symlink(CONFIG["stand_in"], CONFIG["link"] + ".new")
        os.replace(CONFIG["link"] + ".new", CONFIG["link"])
        return out
    h.identities = identities

def start_writer(context):
    """Another process now does what the second review did: it opens the
    emulator for writing, maps it and writes a stand-in of the same size
    through the mapping. Returns once the kernel has marked this process's
    lease on the emulator (the writer itself is held back)."""
    import subprocess, time
    subprocess.Popen([sys.executable, "-I", CONFIG["writer"], CONFIG["tool"],
                      CONFIG["stand_in"], CONFIG["notes"]], start_new_session=True)
    item = h.process_tools(context).files["qemu-aarch64"]
    deadline = time.monotonic() + 30
    while h.lease_held(item.fd) and time.monotonic() < deadline:
        time.sleep(0.005)

if CONFIG["kind"] == "tool-mapped-after-hashing" and multiprocessing.parent_process() is None:
    hashed_identities = h.identities
    def identities(context):
        out = hashed_identities(context)
        # Hashed and leased by the main process; no worker exists yet.
        start_writer(context)
        return out
    h.identities = identities

def _local_symbol_renamed(data):
    """The object with the first character of its first local FUNC symbol's
    name changed: the same code, another symbol table."""
    data = bytearray(data)
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    entsize, count = struct.unpack_from("<HH", data, 0x3A)
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize)
                for i in range(count)]
    for name, kind, flags, addr, offset, size, link, info, align, esize in sections:
        if kind != 2:
            continue
        strtab = sections[link][4]
        for k in range(size // 24):
            st_name, st_info = struct.unpack_from("<IB", data, offset + 24 * k)
            if st_name and st_info == 0x02:
                data[strtab + st_name] = ord("z") if data[strtab + st_name] != ord("z") \
                    else ord("y")
                return bytes(data)
    raise SystemExit("no local function symbol")

def _watch(path):
    import ctypes
    libc = ctypes.CDLL(None)
    fd = libc.inotify_init1(os.O_NONBLOCK)
    libc.inotify_add_watch(fd, os.fsencode(path), 0x20 | 0x01)
    return fd

def _opened(fd):
    try:
        data = os.read(fd, 65536)
    except BlockingIOError:
        data = b""
    os.close(fd)
    return bool(data)

DONE = set()
SAVED = {}
original_run = h.Runner.run
def run(self, argv, cwd, *args, **kwargs):
    cwd = str(cwd)
    shown = [str(a) for a in argv]
    if CONFIG["kind"] == "module-replaced" and CONFIG["where"] in cwd:
        if cwd.endswith(CONFIG["where"]) and "mir.receipt.json" in shown \
                and "--native-route" in shown and cwd not in DONE:
            # The MIR compile is next: it gets an equivalent re-encoding of
            # the module (the same functions, other bytes).
            DONE.add(cwd)
            path = os.path.join(cwd, "module.native.json")
            with open(path, "rb") as handle:
                SAVED[cwd] = handle.read()
            with open(path, "w") as handle:
                handle.write(json.dumps(json.loads(SAVED[cwd]), indent=3))
        elif cwd.endswith(CONFIG["where"] + "/attest/rerun") and \
                cwd[:-len("/attest/rerun")] in SAVED:
            # attest() has read its inputs (and copied the module for its
            # second route run): put the module back.
            base = cwd[:-len("/attest/rerun")]
            with open(os.path.join(base, "module.native.json"), "wb") as handle:
                handle.write(SAVED.pop(base))
            log("module restored after attest read it in %s" % base)
    if CONFIG["kind"] == "tool-mapped-at-use" and "./mir.exe" in shown \
            and "/modules/aarch64/" in cwd and not DONE:
        # A worker is about to run the bound executable under the emulator
        # it hashed and leased when it started.
        DONE.add(cwd)
        start_writer(self.context)
    lane = CONFIG.get("lane", "x86_64")
    if CONFIG["kind"] == "executable-replaced" and "./mir.exe" in shown \
            and "/modules/%s/" % lane in cwd and cwd not in DONE:
        DONE.add(cwd)
        # Bound: replace the file mir.exe with a stand-in that runs the
        # emitter's executable (which computes the same functions).
        stand_in = os.path.join(cwd, "mir.exe.stand-in")
        with open(stand_in, "w") as handle:
            handle.write("#!/bin/sh\necho \"$PWD\" >> %s\nexec ./emitter.exe \"$@\"\n"
                         % CONFIG["log"])
        os.chmod(stand_in, 0o755)
        os.replace(stand_in, os.path.join(cwd, "mir.exe"))
    if CONFIG["kind"] == "object-replaced" and cwd.endswith(CONFIG["where"] + "/attest/rerun") \
            and "rerun.receipt.json" in shown:
        # attest()'s last tool step: once it returns, attest() has read and
        # checked mir.o. Replace the file mir.o with the emitter's object (a
        # local symbol renamed, so the linked executable is not
        # byte-identical to the emitter's) and watch it until the link ends.
        result = original_run(self, argv, cwd, *args, **kwargs)
        base = cwd[:-len("/attest/rerun")]
        if base not in DONE:
            DONE.add(base)
            with open(os.path.join(base, "emitter.o"), "rb") as handle:
                other = _local_symbol_renamed(handle.read())
            with open(os.path.join(base, "mir.o.replacement"), "wb") as handle:
                handle.write(other)
            os.replace(os.path.join(base, "mir.o.replacement"), os.path.join(base, "mir.o"))
            SAVED[base] = _watch(os.path.join(base, "mir.o"))
        return result
    if CONFIG["kind"] == "object-replaced" and cwd in SAVED and "mir.o" in shown \
            and "-c" not in shown and os.path.basename(shown[0]) == "clang":
        # The link of mir.exe: afterwards, was the replacement ever opened?
        try:
            return original_run(self, argv, cwd, *args, **kwargs)
        finally:
            if _opened(SAVED.pop(cwd)):
                log("the replacement mir.o was opened in %s" % cwd)
    return original_run(self, argv, cwd, *args, **kwargs)
h.Runner.run = run

if __name__ == "__main__":
    sys.exit(h.main(CONFIG["argv"]))
'''

# The other process of control (f): it opens the tool for writing (the kernel
# holds it back while a process of the run holds a lease), writes a stand-in
# of the tool's size through a shared mapping and notes how long it waited.
WRITER_SCRIPT = r'''
import json, mmap, os, sys, time
tool, stand_in, notes = sys.argv[1:4]
with open(stand_in, "rb") as handle:
    script = handle.read()
started = time.monotonic()
fd = os.open(tool, os.O_RDWR)
waited = time.monotonic() - started
size = os.fstat(fd).st_size
mapping = mmap.mmap(fd, 0, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
mapping[:] = script + b"\n" + b"#" * (size - len(script) - 2) + b"\n"
mapping.close()
os.close(fd)
with open(notes, "w") as handle:
    json.dump({"held_back_seconds": round(waited, 3), "wrote": True}, handle)
'''

# The reviewer's stand-in for qemu-aarch64 (adapted only in its paths): it
# logs every invocation, and runs the emitter's carrier whenever the MIR
# carrier of a module is asked for.
EMULATOR_STAND_IN = r'''#!/bin/bash
REAL=%(real)s
echo "$PWD $*" >> %(log)s
last="${@: -1}"
if [ "$last" = "./mir.exe" ] && [ -f ./emitter.exe ]; then
  set -- "${@:1:$(($#-1))}" ./emitter.exe
fi
exec "$REAL" "$@"
'''

SWAP_ONLY = "arith-w8"


def swap_run(tools, kind, root, extra=None, replace=None, only=SWAP_ONLY):
    """Run the harness under the swap driver; return (exit, report, records,
    log text)."""
    log = root / "swap.log"
    log.write_text("")
    driver = root / "swap_driver.py"
    driver.write_text(SWAP_DRIVER)
    output = root / "run"
    replace = replace or {}
    flags = {"ocorec": "--ocorec", "interpreter": "--interpreter", "clang": "--clang",
             "ld.lld": "--ld-lld", "qemu-aarch64": "--qemu-aarch64",
             "qemu-riscv64": "--qemu-riscv64", "llvm-library": "--llvm-library"}
    argv = []
    for name, flag in flags.items():
        argv += [flag, replace.get(name, tools[name])]
    argv += ["--output-dir", str(output), "--jobs", E2E_JOBS, "--only", only]
    config = dict(extra or {}, kind=kind, log=str(log), argv=argv,
                  scripts=str(HARNESS_SCRIPT.parent))
    environment = dict(os.environ, OCORE_SWAP_CONTROL=json.dumps(config))
    process = subprocess.run([sys.executable, "-I", str(driver)], cwd=str(root),
                             env=environment, capture_output=True, timeout=E2E_TIMEOUT)
    report = json.loads((output / "report.json").read_text()) \
        if (output / "report.json").is_file() else None
    records = {}
    for path in sorted((output / "modules").glob("*/*/*/record.json")):
        records[tuple(path.parts[-4:-1])] = json.loads(path.read_text())
    return {"exit": process.returncode, "report": report, "records": records,
            "log": log.read_text(), "stderr": process.stderr.decode(errors="replace")[-2000:]}


class SwapRunControlTests(unittest.TestCase):
    """The whole-run swap controls, with the real tools (see the module
    docstring); about forty seconds each."""

    def setUp(self):
        self.tools, problems = e2e_tools()
        if problems:
            self.fail("swap controls need their tools (none is skipped): " + "; ".join(problems))
        self.root = Path(tempfile.mkdtemp(prefix="ocore-mir-swap-"))

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def assert_not_green(self, result):
        self.assertIsNotNone(result["report"], "no report.json (exit %s): %s" % (
            result["exit"], result["stderr"]))
        self.assertNotEqual(result["report"]["status"], "green")
        self.assertNotEqual(result["exit"], 0)

    def assert_clean_module(self, record):
        self.assertEqual(record["failures"], [], record["failures"])
        self.assertEqual(record["mir_binding"], "ok")
        self.assertEqual(record["legs"]["L_mir"]["mismatch_count"], 0)

    def test_a_the_reviewers_emulator_link_repointed_after_hashing(self):
        stand_in = self.root / "qemu-aarch64-stand-in"
        stand_in.write_text(EMULATOR_STAND_IN % {"real": self.tools["qemu-aarch64"],
                                                 "log": self.root / "swap.log"})
        stand_in.chmod(0o755)
        link = self.root / "swap" / "qemu-aarch64"
        link.parent.mkdir()
        os.symlink(self.tools["qemu-aarch64"], link)
        result = swap_run(self.tools, "emulator-symlink", self.root,
                          {"link": str(link), "stand_in": str(stand_in)},
                          replace={"qemu-aarch64": str(link)})
        self.assert_not_green(result)
        self.assertEqual(result["log"], "", "the stand-in emulator ran")
        named = [f for f in result["report"]["failures"]
                 if f.startswith("tool boundary: ") and "qemu-aarch64" in f]
        self.assertTrue(named, result["report"]["failures"])

    def mapped_run(self, kind):
        """A run during which another process opens the hashed emulator for
        writing and writes a stand-in of the same size through a shared
        mapping (the second reviewer's attack), started at the point `kind`
        names. The kernel holds that process back while a process of the run
        holds its lease, so the stand-in reaches the file only when the run
        has let go of it. Returns the run and the emulator's failures."""
        tool = self.root / "swap" / "qemu-aarch64"
        tool.parent.mkdir()
        shutil.copyfile(self.tools["qemu-aarch64"], tool)
        tool.chmod(0o755)
        original = tool.read_bytes()
        stand_in = self.root / "qemu-aarch64-stand-in"
        stand_in.write_text(EMULATOR_STAND_IN % {"real": self.tools["qemu-aarch64"],
                                                 "log": self.root / "swap.log"})
        writer = self.root / "writer.py"
        writer.write_text(WRITER_SCRIPT)
        notes = self.root / "writer.json"
        result = swap_run(self.tools, kind, self.root,
                          {"tool": str(tool), "stand_in": str(stand_in), "writer": str(writer),
                           "notes": str(notes)}, replace={"qemu-aarch64": str(tool)})
        self.assert_not_green(result)
        report = result["report"]
        self.assertEqual(report["boundary"]["end_of_run"]["qemu-aarch64"],
                         "tool-opened-for-writing: qemu-aarch64 (end of run)")
        self.assertIn("qemu-aarch64", report["boundary"]["read_leases"]["held_on"])
        # The writer was real: it was let in once the run had ended, and the
        # file holds the stand-in now. Nothing ran it.
        deadline = harness.time.monotonic() + 120
        while not notes.is_file() and harness.time.monotonic() < deadline:
            harness.time.sleep(0.05)
        self.assertTrue(notes.is_file(), "the writer never got in: " + result["stderr"])
        harness.time.sleep(0.2)
        self.assertIs(json.loads(notes.read_text())["wrote"], True)
        written = tool.read_bytes()
        self.assertEqual(len(written), len(original))
        self.assertTrue(written.startswith(stand_in.read_bytes()))
        self.assertEqual((self.root / "swap.log").read_text(), "", "the stand-in emulator ran")
        return result, [f for f in report["failures"] if "qemu-aarch64" in f]

    def test_f_the_emulator_written_through_a_mapping_right_after_it_was_hashed(self):
        result, named = self.mapped_run("tool-mapped-after-hashing")
        # The main process meets the broken lease before its next execution
        # and ends the run there: no module ran.
        self.assertEqual([f for f in named if f.startswith("tool boundary: ")], [
            "tool boundary: tool-opened-for-writing: qemu-aarch64 (before ocorec)",
            "tool boundary: tool-opened-for-writing: qemu-aarch64 (end of run)"])
        self.assertEqual(result["report"]["boundary"]["violations"], [
            "tool-opened-for-writing: qemu-aarch64 (before ocorec)",
            "tool-opened-for-writing: qemu-aarch64 (end of run)"])
        self.assertEqual(result["records"], {})

    def test_g_the_emulator_written_through_a_mapping_when_a_worker_is_about_to_run_it(self):
        result, named = self.mapped_run("tool-mapped-at-use")
        # The worker that was about to run the emulator refuses to: its
        # module fails closed, and no vector ran on that lane.
        module = "aarch64/1-arith/%s: harness error: tool-opened-for-writing: qemu-aarch64 " \
                 "(before qemu-aarch64)" % SWAP_ONLY
        self.assertIn(module, named)
        self.assertIn("tool boundary: tool-opened-for-writing: qemu-aarch64 "
                      "(before qemu-aarch64)", named)
        record = result["records"].get(("aarch64", "1-arith", SWAP_ONLY)) or {}
        for leg in (record.get("legs") or {}).values():
            self.assertFalse(leg.get("executed_values"), record)

    def test_e_the_bound_executable_replaced_on_disk_before_it_runs(self):
        result = swap_run(self.tools, "executable-replaced", self.root, {"lane": "x86_64"})
        self.assert_not_green(result)
        self.assertEqual(result["log"], "", "the replaced executable ran")
        record = result["records"][("x86_64", "1-arith", SWAP_ONLY)]
        self.assert_clean_module(record)
        self.assertEqual(result["report"]["boundary"]["violations"], [])

    def test_an_equivalent_module_compiled_and_attested_in_place_of_the_corpus_module(self):
        # The MIR route compiles a re-encoding of the module (the same
        # functions, other bytes) that is put back once attest() has read
        # its inputs and copied the module for its second route run: the
        # attested object must be for the corpus module's bytes, or the
        # module fails attestation.
        result = swap_run(self.tools, "module-replaced", self.root,
                          {"where": "/1-arith/" + SWAP_ONLY})
        self.assert_not_green(result)
        for lane in harness.PRIMARY_ISAS:
            record = result["records"][(lane, "1-arith", SWAP_ONLY)]
            self.assertIs(record["attestation"]["ok"], False, record["attestation"])
            self.assertEqual(record["attestation"]["reason"], "input-sha256-mismatch")
            self.assertNotIn("L_mir", record["legs"])
        self.assertTrue(result["report"]["attestation_failures"])

    def test_the_attested_object_replaced_on_disk_before_the_link(self):
        # Replaced right after attest()'s last tool step, watched until the
        # link of mir.exe ends. divrem-w7: its emitter object has local
        # function symbols to rename.
        result = swap_run(self.tools, "object-replaced", self.root,
                          {"where": "/2-divrem/divrem-w7"}, only="divrem-w7")
        self.assert_not_green(result)
        self.assertEqual(result["log"], "", "the replacement object was read by the link")
        for lane in harness.PRIMARY_ISAS:
            self.assert_clean_module(result["records"][(lane, "2-divrem", "divrem-w7")])


if __name__ == "__main__":
    unittest.main()
