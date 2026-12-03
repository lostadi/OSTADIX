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
and the tool pins.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
harness = _load("check_ocore_native_mir_route", REPO / "scripts" / "check_ocore_native_mir_route.py")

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
        return harness.execute_leg(runner, self.context, self.LANE, self.work, "mir.exe",
                                   self.plan, self.entry, self.expected, "mir", "mir",
                                   challenge=challenge, rng=rng)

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
               mode="corrupt-reference"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "out").mkdir()
            (root / "scratch").mkdir()
            context = {"output_dir": str(root / "out"), "scratch": str(root / "scratch"),
                       "tools": {}, "scrub": []}
            report = {"mode": mode, "failures": list(failures),
                      "attestation_failures": list(attestation_failures),
                      "unmet": list(unmet), "timings": {}}
            if forced is not None:
                report["forced_exit"] = forced
            stdout = sys.stdout
            sys.stdout = open(os.devnull, "w")
            try:
                code = harness.finish(context, report, [], 0.0)
            finally:
                sys.stdout.close()
                sys.stdout = stdout
            return code, json.loads((root / "out" / "report.json").read_text())["status"]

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


if __name__ == "__main__":
    unittest.main()
