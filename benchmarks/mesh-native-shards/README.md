# Native sharded mesh witness

This source-closed project partitions a deterministic integer computation into
four disjoint ranges. Each remote route compiles the same C source for its own
compiler target, computes one range, and reports the architecture macro and
checksum. The verifier checks every range against an independently written
Python reference, requires a successful remote actor dispatch/settlement for
each shard, and rejects local fallback.

From this directory, store results **outside** the project to keep bundle identity
stable between runs:

```sh
o run . --mesh=required --mesh-local-fallback never --route all-shards --mesh-trace-out /tmp/native-shards-trace.json --no-record > /tmp/native-shards.stdout
python3 verify.py /tmp/native-shards.stdout /tmp/native-shards-trace.json
```

The expected combined checksum is 17926299356850489165. Multiple distinct node
IDs and compiler architectures establish heterogeneous remote placement for the
run; fewer available peers may execute multiple shards. The trace and compiler
architecture do not independently attest bare-metal hardware or rule out
emulation. This is a correctness/placement witness, not a throughput claim,
automatic decomposition of arbitrary source, a distributed filesystem, or
live process migration.
