# Capture worker after 3e4141c4: review, two restored refusals, and the pins

`3e4141c4` changed `scripts/ocore_runtime_capture.py` and
`scripts/ocore_producer_registry.json` and left every pin on the earlier
worker. Its own message says a fresh native build and oracle execution were
still pending. The pins are an allowlist and a set of fixture identities, so
before moving them the whole change to the worker was read, compared with the
last pinned revision, and tested against it.

That found two ways in which a capture journal edited after capture was
admitted where the last pinned worker refused it. The first was found before
the pins were moved. The second was found by independent review of the first
fix. Both are closed here. This packet records the review, both findings, the
fixes, what the reviewers said, and what was run. `validation.json` holds the
identities and numbers, and `independent-review.json` the review record.

No lowered runtime was built or executed. Everything here is about the capture
worker's own behavior on a small real C and C++ fixture and on synthetic
journal events, on one x86-64 host.

## Identities

| Worker | SHA-256 | Bytes | Status |
|---|---|---|---|
| Before `3e4141c4` (from `c0b02c32`) | `3d43ce75…095a` | 261,585 | The last pinned revision |
| After `3e4141c4` | `a68531d2…cf3f` | 338,309 | Never pinned |
| With the first refusal | `142996db…0e92` | 339,467 | First round of this branch. Reviewed, found incomplete, never on master |
| With both refusals | `dda68b5b…5f56` | 339,964 | Pinned by this change |

The producer registry went from `62d74350…4052` to `abc0b506…e962` in
`3e4141c4`. The musl inventory helper goes from `66aa0554…c2e5` to
`2dbfef3a…` with the new allowlist entry.

Host and tools: Linux x86-64, Python 3.14.4, clang 21.1.8 as the fixture's
frontend, rustc 1.97.1 and 1.93.1, dpkg-source 1.23.7.

## What was read

The whole of `git diff c0b02c32 3e4141c4 -- scripts/ocore_runtime_capture.py`
(1,281 lines added, 23 removed, 24 hunks in the default diff) and the registry
change.

`compare_workers.py` compares two worker files by syntax tree. For the change
in `3e4141c4` (`structure-1-before-to-after-3e4141c4.json`):

- No definition was removed. Eight functions changed. Twenty-eight functions
  and one class were added.
- Imports are identical. Six module-level constants were added and one, the
  registry digest, changed. All seven are literal assignments to plain names.
  The only code that runs when an added or changed definition executes is one
  `staticmethod` decorator.
- The musl inventory helper, `tools/ocore-runtime/libc/build_inventory.py`,
  executes an allowlisted worker and then uses one name from it,
  `native_archive_members`. That function and everything it reaches are
  unchanged. The script also prints every other helper line that mentions the
  worker, so a reader can check that nothing else is used.
- The three musl recipes select no assembly policy.

The script follows plain names only. It would not see a use through attribute
access or `globals()`. A reviewer confirmed the helper's reach with a separate
tool.

## Edits that apply to every recipe

The new assembly capture route is selected by `toolchain.clang_assembly_capture`
in a recipe. These edits run whether or not a recipe selects it. A reviewer
tested each row against all three revisions; the table includes what that
added.

| Edit in `3e4141c4` | Effect when the recipe selects no assembly policy |
|---|---|
| `validate_recipe` calls `identity_assembly_policy` | Returns nothing |
| `validate_recipe` checks `representation` on required units | New refusal of any value other than absent or `llvm`. An unhashable value raises `TypeError`, not a capture refusal |
| `_assembly_capture_object_options` accepts `--no-default-config` and every joined `-x<lang>` | These used to add an unsupported-option problem and a capture error. The capture-only record now selects and retains the original object. The event is still refused, by the importer refusal below |
| `compiler` calls `_identity_before` for clang | Returns nothing, the original call is unchanged, and `_identity_after` returns at once. With a session file that lacks its recipe, the call raises before the original compile runs; see "Left as found" |
| `compiler`, importer refusal for assembly sources | Unchanged |
| `compiler` calls `retain_identity_assembly_refusal_units` | Returns at once |
| `check_requirements` counts a unit by `captured_producer_unit`, not by having IR | **Finding 1** |
| `partition_units` takes owners from any journal unit whose id the report carries | **Finding 2** |
| `make_report` | Same unit filter. Unknown `representation` refused. Errors while checking a unit become retained issues. A journal unit without an id now raises |
| `verify_report` | Units without IR refused explicitly. A v1 report with assembly units refused. The report schema must match the recipe |
| `main` | New `verify-mixed-report` subcommand |
| Producer registry | Every report and receipt now carries the registry with the new clang policy entry |

## Finding 1: a unit with no IR met a requirement

A report for a recipe without an assembly policy carries and verifies LLVM
units only. After `3e4141c4` the requirement check also counted a journal unit
that has no IR but carries `representation`, `configured_assembly` or the
identity value of `capture_policy`. Such a unit met its requirement without
being in the report or verified, and its id was listed as a lowering unit.

## Finding 2: a stub took over a unit's owner

`3e4141c4` also changed how `partition_units` finds the event that owns a
unit: from units that have IR to any journal unit whose id the report carries,
with the last event winning. An added event holding a stub that only reuses a
carried unit's id, with no IR and none of the keys above, became that unit's
owner. The check that refuses an inventory rule excluding a unit which
contributes to a declared runtime output then looked at the stub's event.

The first refusal did not cover this, because it counted only units that
present a producer representation. Two reviewers found it independently.

## What the worker does, by revision

`experiment.py` runs real captures with one worker revision, edits the journal
and asks the same worker to rebuild and verify the report. The four
`experiment-*.json` files hold its output for the four revisions. Each cell is
`capture_complete`, then what `verify_partition` did.

One journal unit edited, recipe without an assembly policy:

| Edit | Before `3e4141c4` | After `3e4141c4` | First refusal | Both refusals |
|---|---|---|---|---|
| None (control) | true, verified | true, verified | true, verified | true, verified |
| Unit loses its IR, no key | false, refused | false, refused | false, refused | false, refused |
| Unit loses its IR and gains a key (four variants) | false, refused | **true, verified** | false, refused | false, refused |
| Extra unit reuses another unit's id, with a key | true, verified | true, verified | false, refused | false, refused |
| Extra unit reuses another unit's id, no key | true, verified | true, verified | true, verified | false, refused |

In the last two rows the worker before `3e4141c4` ignored the extra unit, which
changed nothing in that capture. With both refusals any such reuse is refused.

A capture the worker refuses because an inventory rule declares a linked unit
a host tool, then one event added:

| Added event | Before `3e4141c4` | After `3e4141c4` | First refusal | Both refusals |
|---|---|---|---|---|
| No units | false, refused | false, refused | false, refused | false, refused |
| Stub reusing the unit's id, no key, sorts first | false, refused | false, refused | false, refused | false, refused |
| Stub reusing the unit's id, no key, sorts last | false, refused | **true, verified** | **true, verified** | false, refused |
| Stub reusing the unit's id, with a key, sorts last | false, refused | **true, verified** | false, refused | false, refused |

With both refusals the original reason, that the excluded unit contributes to
a declared runtime output, is reported again in every row.

The worker writes the three keys in one place,
`reconstruct_identity_assembly_unit`, which is reached only when the recipe
selects the policy, and unit ids are unique per event and index. A journal the
worker writes for a recipe without the policy never contains either pattern.
Reaching either finding needs a journal changed after capture.

The script's first part calls `check_requirements` and `partition_units`
directly on synthetic events. It applies by hand the filter `make_report`
uses, so it tests those two functions and not `make_report`.

## The change

`partition_units` counts, per unit id, the units the report carries, the
journal units that present a producer representation, and all journal units.
It refuses an id that is presented more often than it is carried, and an id of
a carried unit that the journal uses more often than the report carries it. A
refused id is named in an issue and removed from every requirement that
counted it; those requirements are marked incomplete and named. Owners and the
per-event unit sets are taken only from journal units equal to the unit the
report carries.

Nothing else in the worker changed
(`structure-2-after-3e4141c4-to-both-refusals.json`).

A report for a recipe that selects the assembly policy carries every journal
unit, so neither refusal can apply there. A reviewer checked the first refusal
against every way the worker writes units and found it cannot fire on a
journal the worker writes. With an instrumented worker over the capture suite
it fired on all 10 edited journals and on none of 68 unedited ones. The
second refusal has the same argument: the worker gives every unit its own id.
A second reviewer re-ran the check on the worker with both refusals. Of 105
calls, 14 gave a different result from the worker after `3e4141c4`, and all
14 came from the three tests that edit journals.

## Tests

Four tests were added to `tools/ocore-runtime/test_capture.py`, which the
`ocore-qemu` CI job runs. Each drives a real capture.

- A unit that loses its IR and gains one of the three keys cannot meet a
  requirement. There are four variants, because `representation` is tried with
  two values. The journal is then restored and must be complete again.
- A second unit that reuses a carried unit's id is refused, with and without
  a key.
- An added event whose unit reuses an id cannot take over that unit's owner.
- An assembly source under a recipe without the policy keeps the importer
  refusal, and its original compile still runs. Nothing guarded that
  condition before: inverting it passed every suite.

On the worker after `3e4141c4` the first three fail, seven checks in all,
because the edited journals are accepted. On the worker with the first refusal
the takeover test and the keyless reuse fail for that reason. The other five
checks fail there only on the issue text: the refusal is worded differently,
and the line that names each incomplete inventory requirement is missing.

## Pins

Moved to the worker with both refusals: the musl helper's allowlist, the three
musl recipes and the contract test bound to the helper, four test files, and
the source pins of the 62-fixture CI step, which also cover two of those test
files. Neither `a68531d2` nor `142996db` is named anywhere outside this
packet.

The 33 assembly-action controls execute the worker's own original-action
statements. That fragment gained one statement. The controls now require
exactly four statements by name and order and load the worker's own identity
hooks. Each control checks that both hooks are called exactly once, that the
after hook receives no context and the recorded status, and that no identity
context or event record is created. Deleting the after-hook call now fails
the controls. Passing it a constant instead of the recorded status fails the
controls whose status differs from that constant. The controls do not show
that the hooks are skipped for other producer kinds, and they do not exercise
a recipe that selects the policy.

Not moved:

- `tests/test_ocore_general_order_bridge.py` and
  `tests/test_ocore_rust_native_byte_edges.py` were added on 2026-11-04
  already pinned to bytes that no committed revision of the pinned files has,
  and they also pin the registry from before `3e4141c4`. They have not passed
  in this repository and no CI step runs them.
- `docs/acceptance/apk-source/*.json` record a past capture and keep the
  registry digest of that capture.

## Left as found

These differences from the last pinned worker fail closed. They are recorded
for whoever continues the assembly capture work, and are not changed here.

- A session file edited to remove its recipe makes `_identity_before` raise
  before the original compile, so the wrapper exits 1 and the compile does not
  run. The last pinned worker ran it. A capture always writes the recipe.
- A journal unit without an id, or with an unhashable id, now raises instead
  of being ignored or reported.
- A required-unit `representation` that is not hashable raises `TypeError`.
- Without a policy, `--no-default-config` and every joined `-x<lang>` are
  accepted by the capture-only option reader, which does not check the
  language. The record admits nothing.

The reviewers also found three weaknesses that are the same in every revision,
including the last pinned one. They are outside this change:

- Verification reads the recipe and inventory paths from the session file
  inside the capture directory. Rewriting that file can remove a requirement.
- A unit's IR is checked against its own record, not against its source. A
  unit labelled with one source can carry another unit's IR.
- When the recipe and the inventory both require a source glob, one matching
  unit satisfies it, so another source can lose its unit unnoticed. The musl
  inventories name exact sources.

## What was run

Listed in `validation.json`. In short, on the final tree:

| Check | Result |
|---|---|
| CI step: inventory worker and recipe bindings | 17 pass |
| CI step: capture-only assembly action evidence | 33 of 33 |
| CI step: original archive source origin | 16 of 16 |
| CI step: acceptance, ISA catalog and provider-group controls | 70 of 70 |
| CI step: 62 native link, stdin, Debian and PAX fixtures | 62 of 62 |
| `tools/ocore-runtime/test_capture.py` with rustc 1.97.1 | 51 pass |
| Identity-assembly and held mixed-capture suites | 31 and 16 pass |
| Link-map, stdin, Cargo-parent, ownership and PAX suites | 15, 14, 31, 16 and 8 pass |
| `olangc` unit tests with the worker embedded | 400 pass, 1 ignored |
| Workspace check at Rust 1.93.1, the supported floor | pass |
| Contract-surface unit tests | 255 pass |

GitHub CI ran on the first round of this branch (`88bd59cf`). Every job passed
except the Rust 1.93.1 job, which failed on one import that the same branch
now fixes. That was the first run since about 2026-11-25 to get past the first
job.

## Not established

- The identity-assembly capture route is not qualified by any of this. What
  `3e4141c4` left pending, a fresh native build and oracle execution, is still
  pending.
- The 47 tests added with `3e4141c4` were not run by any CI step before this
  change. They now run in the `ocore-qemu` job. They check that the refusals
  do not fire on legitimate mixed journals; they do not detect a refusal being
  removed. The four tests above do.
- Nothing was run on AArch64 or RV64.

## Independent review

All commits in this repository carry one author name, so the history cannot
show who reviewed what. For the record: `3e4141c4` was written in another
working session. Its review here, the first refusal and the pins were made in
one session. Four separate reviewer sessions then examined that first round at
`88bd59cf`, each with a different task and without being given the author's
conclusions: attacking the refusal, checking it against journals the worker
writes, checking the pins and the test harness, and reading `3e4141c4` again
for other regressions. Each serious finding went to a further session whose
task was to refute it.

Outcome of that round: two reviewers found Finding 2. One found two sentences
in the first round's commit messages that overstated what was checked, and
several inaccuracies in this packet. All of that is corrected in the final
history, and `independent-review.json` lists each finding with its resolution.
The first round is retained on the branch `repair-capture-pins-round1`, with
its original commit messages, as the record of what was reviewed.

The second refusal, the tighter controls and this packet were written after
that round, and four further reviewer sessions examined them at `3850187d`.
One made 77 paired attempts, each an edited capture given to the last pinned
worker and to the worker with both refusals, and found none that the second
admits and the first refuses. One re-ran the check against journals the
worker writes, as described above. One reviewed the three small repairs in
the same history and had no objection. One checked the statements in the
commit messages and in this packet against the code and its own reruns; it
confirmed the pins, counts and result tables and found wording errors, which
are corrected here. Round 2 raised no finding against the worker change.

## To rerun

```
mkdir -p /tmp/w/before /tmp/w/after
for pair in "c0b02c32 before" "3e4141c4 after"; do set -- $pair
  git show $1:scripts/ocore_runtime_capture.py     > /tmp/w/$2/ocore_runtime_capture.py
  git show $1:scripts/ocore_producer_registry.json > /tmp/w/$2/ocore_producer_registry.json
done
E=evidence/ocore-capture-worker-review-20261201
python3 -I -B $E/experiment.py /tmp/w/before/ocore_runtime_capture.py . before-3e4141c4
python3 -I -B $E/experiment.py /tmp/w/after/ocore_runtime_capture.py  . after-3e4141c4
python3 -I -B $E/experiment.py scripts/ocore_runtime_capture.py       . both-refusals
python3 -I -B $E/compare_workers.py /tmp/w/before/ocore_runtime_capture.py \
    /tmp/w/after/ocore_runtime_capture.py tools/ocore-runtime/libc/build_inventory.py
```

The worker with the first refusal is on `repair-capture-pins-round1`.
`experiment.py` needs `clang` and `git` on the path.
