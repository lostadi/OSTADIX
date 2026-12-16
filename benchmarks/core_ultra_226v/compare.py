"""Compare two host.py reports from the same static program on the same cores."""
import argparse
import json
from pathlib import Path
import re
from statistics import median
import sys

from host import CPUS
from kernel import COUNTS


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate(r):
    check(r['schema'] == 'ostadix.226v.host/v1' and r['status'] == 'complete', 'incomplete host data')
    check(r['counts'] == COUNTS and r['warmup_batches'] == 1, 'workload mismatch')
    check(re.fullmatch('[a-f0-9]{64}', r['sha256']['binary']), 'missing binary digest')
    check([t['cpu'] for t in r['trials']] == [0, 4, 4, 0, 0, 4], 'unexpected launch sequence')
    samples = {str(c): {k: [] for k in COUNTS} for c in CPUS}
    for row in r['trials']:
        batches = row['batches_ns']
        check(row['exit'] == 0 and len(batches) == 6, 'failed or missing batches')
        for k, count in COUNTS.items():
            check(all(type(b[k]) is int and b[k] > 0 for b in batches), 'invalid time')
            sample = median(b[k] for b in batches[1:]) / count
            check(row['ns_per_op'][k] == sample, 'invalid launch median')
            samples[str(row['cpu'])][k].append(sample)
    calc = {c: {k: median(v) for k, v in data.items()} for c, data in samples.items()}
    check(calc == r['summary'], 'invalid summary')


def compare(base, other):
    for report in (base, other):
        validate(report)
    check(base['sha256']['binary'] == other['sha256']['binary'], 'binary mismatch')
    check(base['before']['model'] == other['before']['model'], 'CPU model mismatch')
    check(base['pmu_cpus'] == other['pmu_cpus'] and all(base['pmu_cpus'].values()),
          'different or missing core types')
    warnings = set()
    for report in (base, other):
        for key in ('policies', 'ac_online'):
            if any(report[t][key] != base['before'][key] for t in ('before', 'after')):
                warnings.add(f'{key} changed')
        if not report['before']['core_throttles']:
            warnings.add('missing throttle counters')
        if report['before']['core_throttles'] != report['after']['core_throttles']:
            warnings.add('core throttle counters changed')
    rows = []
    for cpu, data in base['summary'].items():
        for k, before in data.items():
            after = other['summary'][cpu][k]
            rows.append((cpu, k, before, after, 100*(after/before - 1)))
    return rows, sorted(warnings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    args = parser.parse_args()
    try:
        a, b = [json.loads(p.read_text()) for p in (args.before, args.after)]
        rows, warnings = compare(a, b)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    print(a['before']['kernel'], '->', b['before']['kernel'])
    for warning in warnings:
        print('Check conditions:', warning, file=sys.stderr)
    print('CPU  operation   before ns    after ns   elapsed change')
    for cpu, name, before, after, delta in rows:
        print(f'{cpu:>3}  {name:<9} {before:>10.2f}  {after:>10.2f}  {delta:>+11.2f}%')


if __name__ == '__main__':
    main()
