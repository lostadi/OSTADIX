"""Write the README of the evidence packet from the retained reports. usage: readme.py EVIDENCE_DIR"""
import json, sys, textwrap
from pathlib import Path
E = Path(sys.argv[1])
clean = json.loads((E / "clean" / "report.json").read_text())
selftest = json.loads((E / "self-test" / "report.json").read_text())
corrupt = json.loads((E / "corrupt-reference" / "report.json").read_text())
calibration = json.loads((E / "calibrate" / "calibration.json").read_text())
record = json.loads((E / "run-record.json").read_text())
ids, S = clean["identities"], clean["summary"]

def para(text):
    return textwrap.fill(" ".join(text.split()), width=78, break_long_words=False, break_on_hyphens=False)
def item(text):
    return textwrap.fill(" ".join(text.split()), width=78, initial_indent="- ", subsequent_indent="  ",
                         break_long_words=False, break_on_hyphens=False)

NAMES = {"x86_64": "x86-64", "aarch64": "AArch64", "riscv64": "RV64GC"}
rows = []
for isa in ("x86_64", "aarch64", "riscv64"):
    s = S[isa]; mir = s["execution"]["legs"]["L_mir"]; old = s["execution"]["legs"]["L_old"]
    assert s["semantic_comparison"] == {"L_mir_mismatches": 0, "L_old_mismatches": 0, "interpreter_mismatches": 0}
    assert s["artifact_construction_with_attestation"]["failed"] == 0 and mir["invalid_batches"] == 0
    kind = "native" if s["execution"]["kind"] == "native" else "emulated, " + s["execution"]["kind"].split("(")[1].rstrip(")")
    rows.append(f"| {NAMES[isa]} | {s['lowering_and_verification']['admitted']} of {s['lowering_and_verification']['modules']} | "
                f"{s['artifact_construction_with_attestation']['attested']} attested, "
                f"{s['artifact_construction_with_attestation']['executions_bound_to_attested_object']} bound | {kind} | "
                f"{mir['value_vectors']:,} values and {mir['trap_vectors']} traps, {mir['mismatches']} mismatches | "
                f"{old['value_vectors']:,} values and {old['trap_vectors']} traps, {old['mismatches']} mismatches | "
                f"{mir['challenge_compared']:,} compared, {mir['challenge_mismatches']} mismatches |")
controls = selftest["bypass_controls"]
control_count = sum(len(v) if isinstance(v, list) else 1 for v in (controls.values() if isinstance(controls, dict) else [controls]))
flat = [c for v in controls.values() for c in v] if isinstance(controls, dict) else controls
assert all(c.get("ok") for c in flat), [c for c in flat if not c.get("ok")][:2]
family12 = clean["family12"]
assert all(not f.get("failures") and f["artifact"] is False for f in family12)
assert all(not f.get("failures") for f in clean["family10"]) and all(not f.get("failures") for f in clean["family11"])
assert all(w["mir"]["object"] is False and w["emitter"]["object"] is False for w in clean["wrong_target"])
outcomes = {}
for lane, group in clean["mutants"]["instance_outcomes"].items():
    for outcome, count in group.items():
        outcomes[outcome] = outcomes.get(outcome, 0) + count
    killed = group.get("killed-by-execution", 0)
    assert killed >= 1 or lane in ("MZ aarch64", "MZ riscv64"), lane
assert sum(outcomes.values()) == clean["mutants"]["instances_run"] == calibration["instances_run"]
assert set(outcomes) == {"killed-by-execution", "killed-by-scan-only", "survives"}
assert clean["mutants"]["differences"] == [] and clean["mutants"]["noop_control"]["not_surviving"] == []
runs = record["runs"]
tools = "\n".join(
    f"| {label} | {(ids[key].get('version') or '') if isinstance(ids[key], dict) else ''} | `{ids[key]['sha256']}` |"
    for key, label in (("ocorec", "`ocorec`"), ("interpreter", "the interpreter example"), ("clang", "`clang`"),
                       ("ld.lld", "`ld.lld`"), ("qemu-aarch64", "`qemu-aarch64`"), ("qemu-riscv64", "`qemu-riscv64`"),
                       ("llvm-library", "the LLVM library of the import")))
injected = corrupt["injected"]
text = f"""# The NativeIR to MIR route on three ISAs: the evidence run of milestone M1

3 December 2026. Commit `{record['commit'][:8]}` of branch `native-mir-route-m1`.

This is the record of one run. It has not been independently reviewed, and
the milestone is not called qualified.

## What the milestone is

{para('''A verified pure-integer NativeIR module is lowered to a published `ocore-mir-v1` document, which the
existing O-core MIR backend then emits for the module's own ISA. `ocorec --native-route mir` selects that route;
the earlier emitter stays the default. Nothing here concerns memory, floating point, calls into a runtime or any
other part of NativeIR; the audit refuses modules that use them.''')}

## What was run

{para(f'''`scripts/check_ocore_native_mir_route.py`, four times, from a clean tree at that commit (clean before
and after): once plainly, once with `--self-test`, once with `--corrupt-reference` and once with `--calibrate`.
`ocorec` and the interpreter example were built from commit `32a92d02`; between that commit and this one only
the route check, its unit tests and its pins changed. Every tool was equal to its pin in
`tests/fixtures/ocore_native_mir_route/tool-pins.json`.''')}

| Tool | Version | SHA-256 |
| --- | --- | --- |
{tools}

{para(f'''The machine: {ids['host']['cpu_model']}, {ids['host']['distribution']}, kernel {ids['host']['kernel']},
Python {ids['python']}. The x86-64 lane ran natively. The AArch64 and RV64GC lanes ran under user-mode emulation,
not on hardware.''')}

| Run | Exit | Seconds |
| --- | ---: | ---: |
| plain | {runs['clean']['exit']} | {runs['clean']['wall_seconds']} |
| `--self-test` | {runs['self-test']['exit']} | {runs['self-test']['wall_seconds']} |
| `--corrupt-reference` | {runs['corrupt-reference']['exit']} | {runs['corrupt-reference']['wall_seconds']} |
| `--calibrate` | {runs['calibrate']['exit']} | {runs['calibrate']['wall_seconds']} |

Exit 31 is what the corrupted-reference run must end with.

## What the plain run found

{para(f'''The corpus is {clean['digest']['line'].split(' ', 1)[1]}. The Python reference, which is the only
source of expected values, gave the digest the manifest commits to, and the interpreter gave the same.''')}

| ISA | Lowered and verified | Objects | Execution | The MIR route against the reference | The earlier emitter against the reference | Challenge vectors |
| --- | --- | --- | --- | --- | --- | --- |
{chr(10).join(rows)}

{item('''"Lowered and verified" counts the modules of families 1 to 10 that the route admitted, out of those
offered to it on that ISA.''')}
{item('''An object is attested when the check's own attestation has gone through its eight steps with the
object's receipt. The receipt names the MIR route and carries the digests of the module, the object, the kept
assembly and the compiler; the document it embeds passes the guard scan and the check of the plain MIR door; that
door's assembly of the document equals the kept assembly; the check's own assembler turns the assembly into a
byte-identical object; a second run of the route gives the same bytes; and the object differs from the earlier
emitter's. An execution is bound when every function of the attested object sits in the linked executable with
the same code bytes.''')}
{item(f'''Challenge vectors are drawn after the link, with expected values from the reference that are on disk
only as a commitment until the run is over. {clean['challenge']['establishes'][0].upper() + clean['challenge']['establishes'][1:]}.
They do not establish {clean['challenge']['does_not_establish']}.''')}
{item(f'''The coverage gate: each of the {clean['coverage']['x86_64']['rules']} rules of the lowering ledger was
exercised by an executed vector on each ISA.''')}

## Controls

{item(f'''Wrong target: {len(clean['wrong_target'])} attempts to compile a module for an ISA other than its own.
Neither route produced an object for any.''')}
{item(f'''Refusals: {len(family12)} modules that the route must refuse, each refused with the codes expected of
it and with no object. The audit census over the whole corpus admitted {clean['audit_census']['admitted']} and
refused {clean['audit_census']['refused']}, none invalid.''')}
{item(f'''Importer-captured modules (family 10): {len(clean['family10'])}, one for each ISA, with no failure.
In-tree corpora through both routes (family 11): {len(clean['family11'])} programs and
{len(clean['family11_leaves'])} leaf modules, with no failure.''')}
{item(f'''Bypass controls (`--self-test`): {len(flat)} controls over the three ISAs, each ending as declared.
They include a receipt of the other route, a missing or stale receipt, a changed input, object or assembly, a
changed compiler, a module the audit does not admit, a document with a guard removed, an executable whose code
was substituted or altered after attestation, and a carrier that replays recorded results.''')}
{item(f'''Mutants (`--calibrate` and the plain run): the twelve declared mutants, planted in the lowered
documents as `mutants.json` declares (nine at all their sites in a module at once, three at selected sites or
pairs), {calibration['instances_run']:,} instances over the three ISAs.
{outcomes['killed-by-execution']:,} were killed by execution, {outcomes['killed-by-scan-only']} by the static guard
scan alone, and {outcomes['survives']} survived: with the mutant planted, that module's vectors give the results
they give without it. For every mutant on every ISA the outcome is the one `mutants.json` declares
({len(calibration['differences'])} differences): each is killed by execution in at least one module, except the
removed zero-divisor guard on AArch64 and RV64GC, where the backends trap on a zero divisor themselves and only
the scan sees the edit. `calibrate/calibration.json` has the observed matrix beside the declared one.''')}
{item(f'''Corrupted reference: {len(injected)} expected values of the reference were altered. The run reported
exactly those, on both routes and the interpreter, and ended with exit 31.''')}
{item('''A replaced tool: given a working copy of the pinned LLVM library with one byte appended, the plain run
is red on the pin alone (`llvm-library-negative.txt`; made once by the author, outside the four runs).''')}

## What is retained

{para('''For the plain run: its report, summary, tool identities, every command with its exit status, and the
outcome of every mutant instance. For the self-test and the corrupted-reference run: report and summary. For the
calibration: summary and the observed mutant matrix. `run-record.json` has the commit, the state of the tree, the
exit and time of each run, and a SHA-256 manifest digest of every file each run wrote, in total and for each
top-level directory.''')}

{para('''The files themselves (receipts, lowered documents, objects, assembly, executables and per-vector
results, about 2.7 GB for the four runs) are on the machine that made them and are not published. Putting them in
the project's artifact store is left to the maintainer.''')}

## What this does not establish

{item('''The AArch64 and RV64GC results are from `qemu-user` emulation and rest on the emulator's pin. With that
pin replaced, an emulator stand-in that computes every answer itself would pass.''')}
{item('''The corpus is constructed: generated refinement families, one importer-captured module for each ISA
and the in-tree corpora the audit admits. Agreement on it is not agreement on every admitted module.''')}
{item('''Only pure-integer modules. Everything else is refused by the audit, and the refusals are tested only
as refusals.''')}
{item('''The route check has known weaknesses that its own unit tests do not catch: the execution challenge
disabled for all but one module, and attestation step 5 removed, both pass them. The mutant engine checks a
guard's shape less strictly than the declarations describe. The register-table drift check of the design is not
implemented.''')}
{item('''The Rust tests of the route step leave rules untested: an audit that planted 45 defects in it found 16
that no test noticed.''')}
{item('''No job in continuous integration runs the route check or its unit tests yet.''')}
{item('''The tool pins are the digests of one build machine. The LLVM library pinned is that of the Rust 1.97.1
toolchain for x86-64 Linux.''')}
{item('''No reviewer has checked this run, the recipes against the NativeIR contract, the strength of the
oracle or the bounds of these claims. Until one has, nothing here is more than the author's own run.''')}
"""
(E / "README.md").write_text(text)
print(len(text), "bytes;", len(flat), "bypass controls;", len(injected), "injected corruptions")
