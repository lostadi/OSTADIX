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
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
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


if __name__ == "__main__":
    unittest.main()
