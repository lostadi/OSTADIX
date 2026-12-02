# Capture worker after 3e4141c4: review, one restored refusal, and the pins

`3e4141c4` changed `scripts/ocore_runtime_capture.py` and
`scripts/ocore_producer_registry.json` and left every pin on the earlier
worker. Its own message says a fresh native build and oracle execution were
still pending. The pins are an allowlist and a set of fixture identities, so
before moving them the whole change to the worker was read, compared with the
last pinned revision, and tested against it. This packet records that, the one
defect it found, the fix, and what was run. `validation.json` holds the
identities and numbers.

No lowered runtime was built or executed. Everything here is about the capture
worker's own behavior on a small real C and C++ fixture and on synthetic
journal events, on one x86-64 host.

## Identities

| | |
|---|---|
| Last pinned worker (from `c0b02c32`) | `3d43ce75…095a`, 261,585 bytes |
| Worker left by `3e4141c4` | `a68531d2…cf3f`, 338,309 bytes. Never pinned, and not pinned here |
| Worker with the refusal (`9edba90c`) | `142996db…0e92`, 339,467 bytes |
| Producer registry | `62d74350…4052` before `3e4141c4`, `abc0b506…e962` since |
| Musl inventory helper | `66aa0554…c2e5` before, `bc179ea5…` with the new allowlist entry |
| Commits | `9edba90c` the refusal and its tests, `08cd0918` the pins, `8acb1124` two more suites in CI |
| Host and tools | Linux x86-64, Python 3.14.4, clang 21.1.8 as the fixture's frontend, rustc 1.97.1, dpkg-source 1.23.7 |

## What was read

Every hunk of `git diff c0b02c32 3e4141c4 -- scripts/ocore_runtime_capture.py`
(22 hunks) and the registry change.

`compare_workers.py` compares two worker files by syntax tree. Its output for
the change is `structure-before-to-after-3e4141c4.json`:

- Nothing was removed. Nine top-level definitions changed. Six constants were
  added, all plain literals, and 29 definitions.
- Imports are identical. The only module-level statements besides imports,
  constants and definitions are the docstring and the `__main__` guard, and
  they are identical.
- The musl inventory helper, `tools/ocore-runtime/libc/build_inventory.py`,
  executes an allowlisted worker and then uses one name from it,
  `native_archive_members`. That function and everything it reaches are
  unchanged.
- The three musl recipes select no assembly policy.

## Edits that apply to every recipe

The new assembly capture route is selected by `toolchain.clang_assembly_capture`
in a recipe. These edits run whether or not a recipe selects it.

| Edit | Effect when the recipe selects no assembly policy |
|---|---|
| `validate_recipe` calls `identity_assembly_policy` | Returns nothing |
| `validate_recipe` checks `representation` on required units | New refusal of unknown values, and of `configured-assembly` |
| `_assembly_capture_object_options` accepts `--no-default-config` and joined `-x<lang>` | These used to add an unsupported-option problem to the capture-only record. That record never admits anything, and `-x lang` as two arguments was already accepted |
| `compiler` calls `_identity_before` for clang | Returns nothing, the original `subprocess.run` call is unchanged, and `_identity_after` returns at once. The 33 assembly-action controls now assert this |
| `compiler`, importer refusal for assembly sources | Unchanged |
| `compiler` calls `retain_identity_assembly_refusal_units` | Returns at once |
| `check_requirements` counts a unit by `captured_producer_unit`, not by having IR | **The finding below** |
| `partition_units` takes owners from units whose id the report carries | Same for journals the worker writes. Differs when a unit without IR reuses an id, cases E and F below |
| `make_report` | Same unit filter. Unknown `representation` refused. `KeyError`, `TypeError` and `IndexError` while checking a unit become retained issues |
| `verify_report` | Units without IR refused explicitly. A v1 report with assembly units refused. The report schema must match the recipe |
| `main` | New `verify-mixed-report` subcommand |

## The finding

A report for a recipe without an assembly policy carries and verifies LLVM
units only. After `3e4141c4` the requirement check also counted a journal unit
that has no IR but carries `representation`, `configured_assembly` or the
identity `capture_policy`. Such a unit met its requirement without being in
the report and without being verified.

`experiment.py` runs a real capture with one worker revision, then removes the
IR from one journal unit and adds `"representation": "llvm"`, then asks the
same worker to rebuild and verify the report.

| Worker | Unedited capture | Edited: `capture_complete` | Edited: failed required units | Edited: `verify_partition` |
|---|---|---|---|---|
| Before `3e4141c4` (`3d43ce75`) | complete | false | `c`, `all-c` | refused |
| After `3e4141c4` (`a68531d2`) | complete | **true** | none | **verified** |
| With the refusal (`142996db`) | complete | false | `c`, `all-c` | refused |

After `3e4141c4` the edited unit's id was in `lowering_unit_ids` and absent
from `units`.

The worker writes those keys in one place, `reconstruct_identity_assembly_unit`,
which is reached only when the recipe selects the policy. A journal the worker
writes for a recipe without the policy never contains such a unit. Reaching
the defect needs a journal changed after capture.

The same script also calls the two functions directly on synthetic events:

| Case | Before `3e4141c4` | After `3e4141c4` | With the refusal |
|---|---|---|---|
| A, unit with IR | counted | counted | counted |
| B, unit with no IR and no new key | not counted | not counted | not counted |
| C, no IR, `representation` | not counted | counted | refused with an issue |
| D, no IR, `configured_assembly` | not counted | counted | refused with an issue |
| E and F, an IR unit and a keyed unit without IR share an id | keyed unit ignored, requirement complete | counted twice, requirement complete | refused with an issue |

In cases E and F the worker with the refusal is stricter than the revision
before `3e4141c4`: it refuses a journal in which two units share an id, where
the earlier revision ignored the one without IR.

## The change

`partition_units` now counts the producer units the journal presents and the
units the report carries, per id. A presented unit that the report does not
carry is refused: an issue names it, it is removed from every requirement that
counted it, and those requirements are marked incomplete. The report is then
incomplete and `verify_partition` refuses it. Nothing else in the worker
changed (`structure-after-3e4141c4-to-refusal.json`).

A report for a recipe that selects the assembly policy carries every journal
unit, so the refusal never applies there.

## Tests

Two tests were added to `tools/ocore-runtime/test_capture.py`, which the
`ocore-qemu` CI job runs. Each drives a real capture and then edits its
journal. One covers the four keys and then restores the journal and checks it
is complete again. The other covers a unit that reuses a carried unit's id.

On the worker left by `3e4141c4` they fail with five failures. On the worker
with the refusal they pass.

## Pins

Moved to the worker with the refusal: the musl helper's allowlist, the three
musl recipes and the contract test bound to the helper, four test files, and
the source pins of the 62-fixture CI step, which also cover two of those test
files.

The 33 assembly-action controls execute the worker's own original-action
statements. That fragment gained one statement, so the controls now require
exactly four statements by name and order, load the worker's own identity
hooks, and assert that no identity capture is created. No control was added
or removed.

Not moved:

- `tests/test_ocore_general_order_bridge.py` and
  `tests/test_ocore_rust_native_byte_edges.py` pin other, older bytes and fail
  on them today. No CI step runs them. They are left as they are.
- `docs/acceptance/apk-source/*.json` record a past capture and keep the
  registry digest of that capture.

## What was run

All on commit `08cd0918`, on the host above.

| Check | Result |
|---|---|
| CI step: complete-source inventory worker and recipe bindings | 17 tests pass |
| CI step: capture-only assembly action evidence | 33 of 33 pass |
| CI step: original archive source origin fixtures | 16 of 16 pass |
| CI step: 62 native link, stdin, Debian and PAX fixtures, script taken from the edited workflow | 62 of 62 pass |
| `tools/ocore-runtime/test_capture.py` with rustc 1.97.1 | 49 pass, including the two new tests |
| Identity-assembly and held mixed-capture suites | 31 and 16 pass |
| Link-map, stdin, Cargo-parent, ownership and PAX suites | 15, 14, 31, 16 and 8 pass |
| Provider-source and three Rust inventory suites | 7, 17, 9 and 33 pass |
| `olangc` unit tests with the worker embedded | 400 pass, 1 ignored |
| Contract-surface unit tests | 255 pass |
| CI posture, contract surfaces, architecture boundaries, HTML exports, commit authors | pass |

The `olangc` run was made on the working tree before the pins were committed.
The worker bytes were already the committed ones and no Rust source changed
afterwards.

## Not established

- The identity-assembly capture route is not qualified by any of this. What
  `3e4141c4` left pending, a fresh native build and oracle execution, is still
  pending.
- The 47 tests added with `3e4141c4`, the identity-assembly and held
  mixed-capture suites, were not run by any CI step. `8acb1124` adds them to the
  `ocore-qemu` job, next to the neighbouring capture suites. They pass here in
  an empty environment. That job has not yet run with them.
- The `ocore-qemu` CI job has not run since the worker changed, because the
  job before it was failing. Only the steps listed above were run locally.
- `tests/test_ocore_runtime_capture_rust_cgu.py` needs toolchain variables that
  a CI step prepares. It was not run in that configuration here.
- Nothing was run on AArch64 or RV64.

## Independent review

The review of `3e4141c4` recorded here was made by someone other than that
change's author. The refusal, its tests and the pin changes had not been
checked by a separate reviewer when this was written. The pull request is held
until that is done, and the result will be added to this packet.

## To rerun

```
mkdir -p /tmp/w/before /tmp/w/after
for pair in "c0b02c32 before" "3e4141c4 after"; do set -- $pair
  git show $1:scripts/ocore_runtime_capture.py   > /tmp/w/$2/ocore_runtime_capture.py
  git show $1:scripts/ocore_producer_registry.json > /tmp/w/$2/ocore_producer_registry.json
done
E=evidence/ocore-capture-worker-review-20261201
python3 -I -B $E/experiment.py /tmp/w/before/ocore_runtime_capture.py . before-3e4141c4
python3 -I -B $E/experiment.py /tmp/w/after/ocore_runtime_capture.py  . after-3e4141c4
python3 -I -B $E/experiment.py scripts/ocore_runtime_capture.py       . with-the-refusal
python3 -I -B $E/compare_workers.py /tmp/w/before/ocore_runtime_capture.py \
    /tmp/w/after/ocore_runtime_capture.py tools/ocore-runtime/libc/build_inventory.py
```

`experiment.py` needs `clang` and `git` on the path. Unit ids are random per
run, so the script prints placeholders for them.
