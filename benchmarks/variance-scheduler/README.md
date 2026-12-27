# Variance-proportional worker scheduling

The graph executor can spend scarce worker slots on branches that are likely to finish late.
For a batch with four one-stage jobs followed by a four-stage chain and two workers,
source order starts that chain fifth. The new policies start it first. No additional
workers are created.

## Using it

Run the same program with one of these settings on a build containing this change.

```sh
O_GRAPH_SCHEDULER=ordinal  O --executor graph --workers 2 program.O backends
O_GRAPH_SCHEDULER=critical O --executor graph --workers 2 program.O backends
O_GRAPH_SCHEDULER=variance O --executor graph --workers 2 program.O backends
```

The default is ordinal. An unrecognized policy also selects ordinal.
Critical ranks by predicted remaining path. Variance adds feedback to that rank.
The serial executor, project route selection and Nix request scheduler are separate.

The coordinator retains its normal readiness checks, autonomous group boundary,
strict fallible prefix, worker capacity, and deterministic settlement order.
Ranking runs only when a candidate set exceeds the remaining slots. Within an
autonomous group the targets are its direct member results, since waiting for
the enclosing batch would collapse all paths into one time. For other
infallible workers the targets are the document roots with producing operations.
Ties retain the existing source order. Observed start order can change.

## Calculation

For each operation, estimate remaining cost in milliseconds. A fresh hosted
shim starts at 10 ms and other operations at 0.1 ms. These are heuristic priors.
Within this evaluation, successful worker samples update a moving average per
dispatch adapter and backend, starting with the first sample. A sample spans
submission to receipt and includes polling. In-flight costs subtract elapsed time
and retain a 0.001 ms floor. A finished operation has zero remaining work.

1. Traverse the admitted producer dependencies in topological order. For pending
   work, add cost to the latest predecessor finish or the current time, whichever
   is later. Keep observed finish times for completed targets. These forecasts
   ignore future competition for slots.
2. Let `mean` and `variance` describe those target times, using population
   variance. Compute `gain = min(cap, k * variance / mean²)`, or zero at zero
   mean. The normalization keeps the gain independent of the time unit.
3. Give each unfinished target a bonus of `gain * max(0, finish - mean)`.
   Traverse in reverse order to propagate the largest remaining path plus
   endpoint bonus to each ready operation. Shared paths receive one maximum.
   The full bonus reaches each feeder, including a short sibling of a long
   chain. This differs from the fractional weighting in the historical patch.
4. Dispatch the highest ranks within the slots the coordinator has made available.

Each contested decision uses two graph passes and a stable sort of the eligible
set. For V operations, E producer links and K candidates that costs
O(V + E + K log K) time, with O(V + E) graph storage. The implementation avoids
a table of all operation-to-root paths.

| Environment variable | Default | Meaning |
|---|---:|---|
| `O_GRAPH_VARIANCE_GAIN` | 4 | Nonnegative proportional multiplier k |
| `O_GRAPH_MAX_GAIN` | 16 | Nonnegative cap, limited to 16 |
| `O_GRAPH_COST_ALPHA` | 0.25 | Weight of the newest sample, greater than 0 and at most 1 |

## Measurements on Apple M1 Max

Median wall time in milliseconds, including process launch, graph construction,
execution, JSON evidence and exit. Stock is unmodified `c537d1a026b793275dc61e9da46d235a181495ac`.
Ordinal is the new binary with priority disabled. Speedup is the stock median
divided by the variance median. Negative changes indicate less time.

| Case | Rounds | Stock | Ordinal | Critical | Variance | Time change | Speedup |
|---|---:|---:|---:|---:|---:|---:|---:|
| cpu-late | 9 | 648.37 | 654.02 | 446.09 | 448.69 | -30.8% | 1.45x |
| cpu-early | 9 | 428.17 | 440.49 | 447.38 | 439.62 | +2.7% | 0.97x |
| compile-late | 9 | 764.68 | 714.75 | 512.31 | 511.45 | -33.1% | 1.50x |
| join | 9 | 904.19 | 869.82 | 760.98 | 780.65 | -13.7% | 1.16x |
| balanced | 9 | 328.64 | 332.28 | 328.04 | 337.27 | +2.6% | 0.97x |
| serial | 9 | 445.00 | 438.82 | 434.21 | 429.39 | -3.5% | 1.04x |
| delay-late | 9 | 933.06 | 936.15 | 680.14 | 679.71 | -27.2% | 1.37x |
| wide | 9 | 645.32 | 643.67 | 467.54 | 452.60 | -29.9% | 1.43x |
| inline-join | 24 | 212.57 | 219.65 | 194.49 | 189.41 | -10.9% | 1.12x |

The CPU case computes a checked integer sum in each Python block. The compilation
case compiles a generated 10,001-assignment Python program per stage. The delay
case uses 30 ms sleeps. The wide case uses four workers. All others use two.
The serial control is a width-one graph and cannot gain from reordering.
The early case puts the same four-stage chain first. Balanced uses six leaves.
Join adds two nested Python inputs to one branch. Within-member dependencies
can constrain the order of these inputs. Inline-join uses only native text
renderers, so separate inputs to a late root can be ready together.

On cpu-late the median variance of per-member finish times fell from 38,262
to 15,706 ms². Critical alone reached 16,436 ms². Each hosted endpoint records
a monotonic timestamp just before returning. It is a guest measurement, distinct
from deterministic result settlement. No guest timestamps are available in
inline-join.

All 384 measured runs matched their expected outputs and within-case result
digests. For independent chains the feedback often preserves critical-path
order. On inline-join it changed the first pair in 23 of 24 rounds and beat
critical in 15 of 24 wall times. On the hosted join, critical beat variance in
all nine paired rounds. These measurements support keeping ordinal as the default
and comparing both alternatives on the intended workload. They establish no
general advantage of variance over critical-path priority.

## Reproduction

Use an Apple M1 Max, macOS 26.5.2 arm64, Rust 1.97.1 and Python 3.15.3 for
the closest comparison. Use a fresh directory for outputs. Both binaries
used the same optimized Cargo settings with LTO disabled and 16 codegen units.
The measured candidate contains the scheduler before its file was moved to
the conventional Rust submodule directory and before generated-runtime
packaging and implementation-identity updates. The algorithm and dispatch
points are unchanged. The exact executables are identified by SHA-256 in
[samples.jsonl](samples.jsonl).

Run from the repository root with Python shims available.

```sh
export CARGO_PROFILE_RELEASE_LTO=off
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_BUILD_JOBS=7
out=$(mktemp -d)
git worktree add --detach "$out/base" c537d1a026b793275dc61e9da46d235a181495ac
cargo build --manifest-path "$out/base/Cargo.toml" --target-dir "$out/stock" --locked --release --bin O
cargo build --locked --release --bin O
run_cases() {
    python3 benchmarks/variance_scheduler.py --stock "$out/stock/release/O" --candidate target/release/O --out "$out/$1.jsonl" --rounds "$2" --cases "${@:3}"
}
run_cases a 9 cpu-late cpu-early compile-late
run_cases b 9 join balanced serial
run_cases c 9 delay-late wide
run_cases inline 24 inline-join
```

The candidate runs [the O planner](../variance_scheduler.O) once before
timing starts. It builds the branch dependencies, expected values and policy
orders. The [Python driver](../variance_scheduler.py) checks every case against
[the original source hashes, expected outputs and worker counts](reference.json)
and independently reproduces the seeded order before launching any timed work.
It runs each sample in a separate process and writes one JSON record per measured sample.
Check all nine workloads against the original generator with
`O_BIN=target/release/O python3 benchmarks/test_variance_scheduler.py`.

The shell example uses Bash. Each block starts a new seeded shuffle (27).
Each case warms each policy once, then randomizes policy order within rounds.
The driver records subprocess wall time, operation
starts, endpoint times, variance and result digest. The combined samples add
a block label to each record. Timing variability includes machine load and
interpreter startup. This is a small controlled workload suite on one host.
