# Serialized O-core MIR: validation and independent review

This packet covers the change that makes `.oc` MIR a deterministic,
serialized and verified input, `ocore-mir-v1`. It records what was run, on
which sources and tools, what the results were, and what was not established.
`validation.json` holds the identities and numbers; this file summarizes them.

## Identities

| | |
|---|---|
| Base | `321bfad95116ae52dde5e04b3ff357cda7e0a5ba` |
| Repairs to existing breakage | `66c74acfef6e1e70938944a487b67717464e142a` |
| The change | `be4efa5329f96a0ff432e1aae95efa3ad573b0a9` |
| Compiler under test | release `ocorec` built from the change with a clean tree, SHA-256 `67bfcc1e…2539` |
| Host and tools | Linux x86-64, rustc 1.97.1, clang 21.1.8 for objects |

No compiled program was executed. Everything below is about the compiler's
own outputs.

## Determinism

Each unit was compiled 20 times and the outputs compared.

| Compiler | Units | Units whose MIR text differed between runs |
|---|---|---|
| Before the change | 184 | 17 |
| After the change | 184 | 0 |

After the change the serialized documents were also identical across all 20
runs for every unit. `determinism-before-fix.json` lists the 17 units.

## Document route against source route

For each unit, a document was written, read back, and compiled on every target
in the compiler's catalog, with and without function and data sections. The
document had to be a fixed point of the reader, independent of the selected
target, and had to produce byte-identical assembly to the source, or be
refused with the same diagnostic.

| Corpus | Units | Covered | Failed | Not compilable |
|---|---|---|---|---|
| Tracked units outside `evidence/`, plus the generated profile module | 184 | 184 | 0 | 0 |
| Every tracked unit, snapshots included | 377 | 377 | 0 | 0 |
| The tree of open pull request 110 | 181 | 181 | 0 | 0 |

For the 184 units, per target and section mode:

| Target | Identical assembly | Identical refusal |
|---|---|---|
| x86-64 | 368 | 0 |
| AArch64 | 226 | 142 |
| RV64 | 226 | 142 |

The 142 refusals are 71 x86-specific units. Their causes are the `sysv64`
convention (57 units), x86 port I/O (12), inline assembly written for x86
registers (1) and a `sysv64` function address (1). `validation.json` lists the
exact diagnostics.

Two aarch64 units import `runtime::aarch64::kernel_world_profile`, which the
unified-world build generates and does not track. It was supplied with the
build script's text, recorded in `validation.json`.

Pull request 110 was used only as additional input. It was not merged or
modified.

`object-identity-sample.json` records one unit assembled to objects on all
three targets from both routes. The objects were byte-identical.

## Tests

| Suite | Result |
|---|---|
| Serialized-MIR unit tests, including about 100 tampered documents | 14 passed |
| `ostadix-api` library tests | 1953 passed, 1 failed, 3 ignored |
| `ocorec` CLI integration tests | 8 passed |
| Corpus-runner control tests | 14 passed |
| Contract-surface unit tests | 254 passed, 1 failed |
| `o-cli` and `ocorec` binary tests | 43 and 6 passed |
| Source-release unit tests | 131 passed, 1 failed |
| `cargo check` of the MCP server and fuzz crates | pass |
| Architecture boundaries | pass |
| HTML exports | 113 documents, none drifted |
| clippy, changed files | 0 findings |
| rustfmt, changed files | 0 differences |

`review-reproductions.json` replays the reviewer's findings against the
compiler under test: 20 cases, all with the intended outcome.

The evaluator and `olangc` built from the change were also run on
`examples/hello.O`, interpreted and compiled ahead of time. Both printed what
the base checkout's evaluator prints. With the `.mcp.json` failure below
neutralized in scratch copies that were never pushed, the source-release
builder succeeds at the base and at the head of this branch.

## Failures that predate the change

None of these is in code the change touches, and each was reproduced without
the change.

- `hosted_remote::v2::server::tests::fabric_dual_tls_config_tracks_mesh_opt_in_exactly`
  fails at the repairs commit. The library tests do not compile at the base.
- `test_configured_inventory_ordinary_source_retains_root_dependency_checks`
  fails on the untouched base. It keeps the Contract surfaces job red, and
  every later CI job is skipped while it fails.
- `test_cli_actual_tree_closes_readme_links_and_excludes_private_debris` fails
  on the untouched base.
- rustfmt reports differences in 14 other files, and clippy reports 110
  findings in other files.

The repairs commit fixes two further breakages from `925feffd`: a path the
architecture check could not analyze, and a test call missing an argument.

## Not established

- Execution of any compiled program. Assembly and object identity describe
  the emitters.
- Any lowering of imported native modules into this MIR.
- The provenance of a document. Verification is structural.
- The 1.93.1 MSRV check. That toolchain was not installed on this machine.
- The GitHub CI lanes after Contract surfaces, for the reason above.
- Emission cost. A verified document can declare data whose emission is very
  large, as source can.

## Independent review

A separate reviewer agent that did not write the change reviewed it in three
rounds. It read the code and experimented with the built compiler; it edited
nothing and did not run cargo. Across the rounds it ran about 560,000 mutated
documents, of which about 174,000 passed verification and went through all
three backends, with no abnormal termination. It checked dominance against a
brute-force oracle on 11,430 random control-flow graphs with no mismatch.

It raised 28 findings. 24 are resolved and 4 are kept by decision, each with
its reason in `independent-review.json`. The four kept are the emission cost
of a huge repeated initializer, flags that do not apply being accepted
silently, per-place layout walks that stay unmemoized, and a dominator
construction that is quadratic on one shape.

This is a review of code and of the compiler's behavior on documents. It is
not execution evidence.

## Files

- `validation.json`: identities, commands, results and limits.
- `corpus-*.json`, `determinism-*.json`: complete per-unit reports.
- `object-identity-sample.json`, `review-reproductions.json`.
- `independent-review.json`: findings, resolutions and what was not examined.
- `*.log`: raw output of the test and lint runs, with local paths replaced by
  placeholders.
