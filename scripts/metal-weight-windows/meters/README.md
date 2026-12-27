# Monitoring one native Apple silicon worker

Build and smoke-test on the target with the macOS command-line tools.

```sh
xcrun clang++ -O2 -Wall -Wextra -std=c++17 mac_meter.cpp -o mac_meter
./mac_meter 0
python3 check_meter.py
```

The first argument is the process ID of the inference worker. Zero selects the observer itself. The optional second argument sets the sampling interval in milliseconds. It defaults to zero for a single snapshot. Use at least 10 ms when sampling repeatedly. Subsequent arguments are model shard paths, one per file. Supply real paths to distinct, regular, owned files. Include all shards in the desired measurement. Do not modify the files during a run. Without files the helper samples host and process state only.

```sh
./mac_meter 0 0 "$shard1" "$shard2" > before.jsonl
./mac_meter "$worker_pid" 200 "$shard1" "$shard2" > samples.jsonl
./mac_meter 0 0 "$shard1" "$shard2" > after.jsonl
```

Use a fresh worker per trial. Start it paused at a barrier until the observer records its first sample. Keep the worker alive at the end until its last sample has been recorded. Close the observer after the last sample if the same PID will remain alive. Avoid unrelated activity and use the same monitoring policy for both conditions. A separate timing-only run with cache probes disabled can detect interference.

## Reading the JSON lines

- `t_ns` is CLOCK_MONOTONIC in nanoseconds before each sample. `start_id` identifies the target process lifetime. The observer stops at a PID change. If the worker exits before sampling begins, the observer fails.
- `rss`, `phys_footprint` and `peak_phys_footprint` describe one process in bytes. The latter two come from Darwin's ledger, which includes charges for some compressed memory and generally excludes clean file-backed pages. A falling footprint alone is insufficient evidence of lower physical residency.
- `read_bytes`, `write_bytes` and `proc_pageins` are cumulative kernel counters attributed to the worker. Subtract snapshots within the same worker. Storage traffic charged elsewhere may be invisible. Page counts do not imply an exact storage byte count.
- `ram`, `free`, `speculative`, `wired`, `external`, `internal`, `purgeable`, `active`, `inactive`, `compressor` and `swap_used` are host-wide bytes. These categories overlap. Free includes speculative pages. The other host counters are lifetime page counts. `pressure` is the raw kernel pressure level, usually 1 for normal, 2 for warning or 4 for critical. Unavailable counters are null.
- `model_cached` counts bytes of resident file pages across all provided shards using mincore, with the last page rounded up. The helper maps each file read-only without loading model values. A cache probe runs on the first sample and at least five seconds after the previous probe ends. Filter out nulls between probes. `probe_ns` records probe duration. Each sweep observes different pages at different times, so its reported maximum can miss peaks. Checkpoint cache residency includes pages shared with other processes. No process owns the full count.
- Do not sum footprint, RSS, and cache. Compare measured model residency across arms alongside host memory pressure, compressor, wired memory, swap activity and process footprint. A change in one category may be offset by another. These samples cannot establish a hard minimum memory requirement. Host-level differences require comparable starting conditions and repeated trials.

## API references

- [Apple process resource counters](https://developer.apple.com/documentation/kernel/rusage_info_v4)
- [XNU VM statistics](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/vm_statistics.h)
- [XNU mincore implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_mman.c)
