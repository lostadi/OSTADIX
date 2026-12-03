# Held directory compared with its name by identity

Recorded 2026-12-02, against master at `0196e2e9`.

## What was wrong

`Held::directory` in `crates/ostadix-api/src/ocore/driver/configured_assembly.rs`
opens every directory from the root down to the owner without following links.
For each one it compared the held descriptor's metadata with the metadata its
name then resolved to, and it required every field to be equal: device, inode,
mode, user, group, link count, size and both timestamps.

Link count, size and timestamps of a directory change when an entry is added
or removed. Any other thread or process that touched a shared ancestor, such as
the temporary directory, between the two reads made the construction refuse
with `physical directory held/named identity differs`.

Tests of this module create and remove directories in the
shared temporary directory, so they did this to each other. The broad Rust
test job runs them on every push.

## What changed

The comparison at open time now uses device, inode, mode, user and group,
which is what the postguard in the same file already uses for directories
(`Native::core`). A different directory under the same name, a symbolic link,
or a different mode or owner is still refused. Regular-file inputs keep the
full comparison.

A new test, `ordinary_driver_constructs_while_a_sibling_directory_comes_and_goes`,
holds a construction 32 times while a helper thread creates and removes a
sibling directory. It fails if the helper did not run.

## Measurements

One x86-64 Linux machine, tmpfs temporary directory, debug test binary. A run
is one execution of the module's tests. Full figures and the reviewer's own
are in `measurements.json`; `measure.sh` is the counting script.

| Production comparison | Tests | Runs | Failing runs |
|---|---|---|---|
| as it was | the 15 that existed | 300 | 18 |
| as it was | the new test alone | 40 | 40 |
| as changed | all 16 | 300 | 0 |
| as changed | the new test alone | 100 | 0 |

An earlier build of the same comparison failed 27 of 300 runs, and the
reviewer measured 24 of 300. The rate depends on load.

## Review

Two independent reviewers found no blocker and no major problem. Their three
minor findings (comment wording, a test that could pass without exercising the
race, a possible hang on panic) and the round count were applied. The applied
version was checked by tests and by the measurements above, not by another
reviewer. `independent-review.json` has every finding and what was done.

## What this does not establish

- Behaviour on file systems other than tmpfs and ext4, or on systems other
  than Linux.
- Anything about the configured-assembly route beyond this one comparison. The
  route's own qualification status is unchanged.
- That no other intermittent test failure exists. This removes one measured
  cause.
