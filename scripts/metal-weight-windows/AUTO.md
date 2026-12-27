# Automatic weight retention for a repeated Metal graph

This opt-in experiment adds `HGraph::infer_weight_retention` to `ostadix-api`.
The Rust planner receives a fenced reader graph, measured times, an estimate of available memory
and whether another pass is expected. It has no list of possible budgets.
The driver in `run/auto_study.py` measures the costs and launches controls. It does not solve
for the budget. The latency target comes from one separate measurement of the previous
policy on the same medium. The old policy's byte count is read from a prior trace
only for the control workers. No held-out observation enters the calculation.

## Derivation

First call the existing last-use pass. Round each operand to mapped whole pages,
unify overlapping uses across readers of the same file, and issue release ranges only after
the corresponding GPU completion fence. Keep the same fence locations for all arms.
A release is an invalidation request on a private experiment's read-only model file.
The OS can retain or evict other pages independently. This experiment requires
exclusive access to both model shards while it runs.

Let N be the number of distinct complete pages the plan covers. Exclude untouched bytes
and partial end pages. Define three times in nanoseconds.

* C is the measured direct decode read cost plus fixed cost.
* H is the median hot read time per byte extrapolated to the traced whole pages,
  rounded up, plus the same fixed cost.
* D is the incumbent's mean time per decode step during calibration.

The fixed cost combines the direct residual time with the positive part of the measured
increase in release time. Under uniform reuse and additive costs, the modeled time using
k retained pages is `C - floor((C-H)*k/N)`. Choose zero if C <= D. Otherwise the least
feasible integer k is `ceil(N*(C-D)/(C-H))` when H <= D. Reject an infeasible deadline
or insufficient estimated headroom for k plus a live group. Use zero for the known
final graph, where there is no future reuse. The latest-used k pages receive no
invalidation request. Each decision records its estimated time and the time for one
fewer page when k is positive.

This is a conditional minimum for a linear model and a suffix policy. Real page costs
can depend on access order, compression, other applications, the SSD and macOS readahead.
The calculation cannot establish the physical RAM minimum or guarantee the deadline.
The raw Metal results test the prediction separately. A different model or device needs
a new calibration. Changed graph structure is rejected. The backend is responsible for
complete read tracing, immutable mappings and completed GPU work.

## Reproduce

On a 64 GiB M1 Max, use the pinned build and two checked Mistral Large Instruct 2407
Q4_K_M shards described in README.md. Use Python 3.11 or later. Run from a fresh
private directory after setup. Set MODELS to a private copy of the two original shards
and BASE_TRACE to the previous scheduled control's first trace (1.json). Close any
other model workers. Connect AC power. This experiment reads several TiB across
its full series. It checks model hashes, model ownership, power, disk headroom,
memory pressure and swap. It invalidates the two experiment files only.

```sh
caffeinate -i python3 -Bu run/auto_study.py "$MODELS" study \
  --reference-trace "$BASE_TRACE" --blocks 6 --steps 3
python3 -B run/report_auto.py study > study/results.json
python3 -B run/verify_auto.py --self-test --profile study/profile.json \
  study/*-direct study/*-legacy study/*-auto
```

The `direct` arm uses the same GPU staging and waits, with no cache invalidation.
The `legacy` arm applies the earlier fixed policy. The `auto` arm invokes the native
planner for each graph with OW_PROFILE, graph ordinal and prediction horizon.
Each arm starts a fresh worker after checking a cold file cache. A 128 MiB hot probe
and the first direct and legacy workers are excluded from scoring. Six comparison blocks
use each order of the three arms once. The first prediction consumes the prompt. The
remaining predictions each consume one generated token. Timing includes graph planning,
staging, Metal execution, score checks and release calls. It excludes model setup and
the final six-second wait for residency sampling. The reported wall metric includes both.

The independent verifier reconstructs the release plan from page last readers, checks the
decision inequalities, confirms worker counters and compares every FP32 score byte.
The report uses one-sided 95% Student bounds on within-block log time ratios and
paired differences in GiB. The no-slowdown rule requires upper bounds at or below
1.0 for prompt processing, mean decode time and their timed sequence total separately.
The incumbent is the primary reference. The direct comparison is reported separately.
Inference timing and cache results are separate endpoints. With six blocks and one
short prompt, bounds are exploratory and sensitive to drift and serial dependence.

Model-file residency comes from repeated mincore scans. It can miss short-lived peaks.
Occupied host RAM is physical memory minus free pages and includes unrelated activity.
Neither is a GPU-only allocation metric. Do not sum unified memory figures or add
the file cache to host occupancy. Worker footprint can omit model pages in file cache.

For local tests from the source root run the following commands.

```sh
cargo test --locked -p ostadix-api --lib hgraph::weight_windows
python3 -B -m unittest discover -s scripts/metal-weight-windows/run
```
