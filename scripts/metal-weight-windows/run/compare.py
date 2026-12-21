#!/usr/bin/env python3
"""Compare paired M1 runs. Inputs are a fixed series, never the best subset.

Only evidence within a pair is matched on prompt. The statistic is the paired
log elapsed-time ratio, scheduled/direct. One-sided Student bounds assume
independent pairs and roughly normal log ratios. The speed decision requires
all phase bounds to pass. Repeated looks or selecting the best policy on the
same data invalidate the nominal coverage. Recheck any selected policy using
fresh pairs. File-cache residency is sampled, never an exact physical peak.
"""
import argparse
import json
import math
from pathlib import Path
import re
from statistics import fmean, stdev
from download import pins

MODES = ("direct", "scheduled")
PHASES = ("prefill_s", "decode_s_per_token", "inference_s")
GIB = 1 << 30
# Upper .95 t quantiles, rounded up, using the next smaller tabulated df.
T95 = {**dict(enumerate([
    6.313752, 2.919986, 2.353364, 2.131847, 2.015049, 1.943181, 1.894579,
    1.859549, 1.833113, 1.812462, 1.795885, 1.782288, 1.770934, 1.761311,
    1.753051, 1.745884, 1.739607, 1.734064, 1.729133, 1.724719,
], start=1)), 25: 1.708141, 30: 1.697261, 40: 1.683852, 50: 1.675906,
    60: 1.670649, 80: 1.664125, 100: 1.660235, 120: 1.657651, 240: 1.651228}


def check(valid, reason):
    if not valid:
        raise ValueError(reason)


def integer(n, low=0):
    return type(n) is int and n >= low


def digest(s):
    return isinstance(s, str) and bool(re.fullmatch('[a-fA-F0-9]{64}', s))


def margin(values):
    n = len(values)
    return stdev(values) * T95[max(k for k in T95 if k < n)] / math.sqrt(n)


def duration(n):
    return type(n) in (int, float) and math.isfinite(n) and n > 0


MODEL_BYTES = sum(size for size, _ in pins)
SETTINGS = ('build_sha', 'model_sha', 'shape', 'placement', 'staging',
            'keep_gib', 'group_bytes', 'header')


def validate_steps(r):
    """Cross-check cumulative Metal and HGraph counters against per-step evidence."""
    check(r['placement'] == 'Metal' and r['staging'] == 'matched HGraph fences',
          'expected Metal with matched staging and fences')
    check(r['group_bytes'] == 512 << 20 and r['shape'] == [512, 64, 8], 'group or shape')
    check(digest(r['build_sha']) and r['model_sha'] == [sha for _, sha in pins],
          'unidentified build or wrong Mistral 2407 Q4_K_M shard digests')
    h = r['header']
    check((h['params'], h['layers'], h['vocab']) == (122610069504, 88, 32768)
          and integer(h['prompt_tokens'], 1) and h['prompt_tokens'] <= 64,
          'wrong Mistral dimensions or prompt length')
    sec = r['seconds']
    check(2 <= len(sec) == len(r['tokens']) == len(r['steps']) == len(r['hashes']) <= 128
          and all(integer(t) and t < h['vocab'] for t in r['tokens'])
          and all(map(digest, r['hashes'])), 'need IDs and full score hashes at every step')
    check(all(map(duration, sec)) and duration(r['elapsed']) and sum(sec) <= r['elapsed'],
          'invalid step or wall time')
    counters = ('metal_checks', 'timed_checks', 'metal_bytes', 'cuts', 'rows', 'advised')
    prev = dict.fromkeys(counters, 0)
    for i, step in enumerate(r['steps']):
        check(integer(step['token']) and step['token'] == r['tokens'][i] and
              duration(step['sec']) and step['sec'] == sec[i], 'step token or time mismatch')
        check(all(integer(step[k]) for k in counters), 'missing Metal or schedule evidence')
        delta = {k: step[k]-prev[k] for k in counters}
        check(0 < delta['timed_checks'] <= delta['metal_checks'] and
              delta['metal_bytes'] > 0.95 * MODEL_BYTES, 'incomplete Metal evaluation')
        if r['mode'] == 'scheduled':
            check(0 < delta['cuts'] <= delta['rows'] and
                  0 < delta['advised'] <= MODEL_BYTES and delta['advised'] % 16384 == 0,
                  'missing or inconsistent page releases')
        else:
            check(step['cuts'] == step['rows'] == step['advised'] == 0, 'direct arm released pages')
        prev = step
    check(integer(r['cuts']) and prev['cuts'] == r['cuts'], 'incorrect final release count')


def telemetry(r):
    """Require continuous 500 ms worker metering and repeated in-run file probes.

    Allow scheduling jitter and time spent in the observer's 5 s cache scans.
    The bounds below are data-quality checks, not statements about RAM limits.
    """
    s, before, after = r['samples'], r['before'], r['after']
    check(len(s) >= 4, 'incomplete worker telemetry')
    rows = [before, *s, after]
    check(all(integer(x['t_ns']) for x in rows) and
          all(a['t_ns'] < b['t_ns'] for a, b in zip(rows, rows[1:])),
          'meter observations out of order')
    check(all(integer(x['pid'], 1) and integer(x['start_id'], 1) for x in s)
          and len({(x['pid'], x['start_id']) for x in s}) == 1, 'worker identity changed')
    for x in rows:
        check(x['ram'] == 64*GIB and x['page_size'] == 16384 and x['model_bytes'] == MODEL_BYTES,
              'wrong RAM, page size or checkpoint length')
        check(all(integer(x[k]) and x[k] <= x['ram'] for k in (
              'free', 'speculative', 'wired', 'compressor', 'external')) and
              x['speculative'] <= x['free'], 'invalid host memory counters')
        check(integer(x['pressure']) and x['pressure'] == 1, 'host pressure not normal')
        check(integer(x['swap_used']) and integer(x['swapouts']) and
              x['swap_used'] - before['swap_used'] < GIB and
              0 <= (x['swapouts'] - before['swapouts'])*x['page_size'] < GIB,
              'invalid or excessive swap activity')
        cached = x['model_cached']
        if cached is None:
            check(x['probe_ns'] is None, 'failed file probe')
        else:
            check(integer(cached) and cached % x['page_size'] == 0 and cached <= x['ram']
                  and integer(x['probe_ns'], 1), 'invalid cached pages or probe timing')
    check(before['model_cached'] is not None and before['model_cached'] <= 4 << 20 and
          after['model_cached'] is not None, 'failed cold reset or missing final probe')
    check(all(integer(x['rss']) and integer(x['phys_footprint']) and
              integer(x['peak_phys_footprint']) and x['phys_footprint'] < 8*GIB and
              x['wired'] < before['wired']+10*GIB for x in s) and
          max(x['phys_footprint'] for x in s) > 0 and max(x['rss'] for x in s) > 0,
          'missing or excessive worker memory counters')
    for k in ('read_bytes', 'write_bytes'):
        check(all(integer(x[k]) for x in s) and
              all(a[k] <= b[k] for a, b in zip(s, s[1:])), 'invalid ' + k)
    start, end = s[0]['t_ns'], s[-1]['t_ns']
    span = (end-start)/1e9
    check(sum(r['seconds']) - 5 <= span <= r['elapsed'] + 1 and
          (after['t_ns']-before['t_ns'])/1e9 >= sum(r['seconds']),
          'inconsistent worker time coverage')
    check(all(b['t_ns']-a['t_ns'] <= 5e9+(a['probe_ns'] or 0)
              for a,b in zip(rows, rows[1:])) and len(s) >= span,
          'too few samples or large worker sampling gap')
    probes = [x for x in s if x['model_cached'] is not None]
    check(sum(0.05 < (x['t_ns']-start)/(end-start) < 0.95 and
              x['model_cached'] > before['model_cached'] for x in probes) >= 2,
          'need two nontrivial cache probes away from startup and shutdown')
    check(probes[0]['t_ns']-start <= 8e9 and
          all(b['t_ns']-a['t_ns'] <= 12e9+a['probe_ns']
              for a,b in zip(probes, [*probes[1:],s[-1]])) and len(probes)*10 >= span,
          'sparse checkpoint residency telemetry')
    return probes


def metrics(r):
    """Validate a fresh worker and compute summaries in bytes and seconds."""
    check(r['ok'] is True and r['mode'] in MODES, 'failed or unknown arm')
    check(integer(r['pair']) and integer(r['order']) and r['order'] < 2, 'pair/order')
    check(integer(r['keep_gib']) and r['keep_gib'] < 65 and
          isinstance(r['prompt'], str) and r['prompt'], 'policy or prompt')
    validate_steps(r)
    probes = telemetry(r)
    s, before, after = r['samples'], r['before'], r['after']
    rows = [before, *s, after]
    sec = r['seconds']
    dec = fmean(sec[1:])
    free = min(x['free'] for x in s)
    return dict(prefill_s=sec[0], decode_s_per_token=dec, inference_s=sum(sec),
                wall_s=r['elapsed'], decode_tok_s=1/dec,
                peak_model_cached=max(x['model_cached'] for x in probes),
                before_model_cached=before['model_cached'], after_model_cached=after['model_cached'],
                cache_probes=len(probes), samples=len(s), peak_rss=max(x['rss'] for x in s),
                peak_phys_footprint=max(max(x['peak_phys_footprint'], x['phys_footprint']) for x in s),
                worker_read_bytes=s[-1]['read_bytes'], worker_write_bytes=s[-1]['write_bytes'],
                worker_io_bytes=s[-1]['read_bytes'] + s[-1]['write_bytes'],
                staged_bytes=r['steps'][-1]['metal_bytes'],
                host_before_free=before['free'], host_min_free=free,
                host_peak_occupied=before['ram']-free,
                host_peak_external=max(x['external'] for x in s),
                host_peak_wired=max(x['wired'] for x in s),
                host_peak_compressor=max(x['compressor'] for x in s),
                host_peak_pressure=max(x['pressure'] for x in rows),
                host_swap_growth=max(x['swap_used'] for x in rows) - before['swap_used'],
                host_swapout_pages=after['swapouts'] - before['swapouts'])


def compare(records):
    groups, seen = {}, set()
    for r in records:
        m = metrics(r)
        worker = r['samples'][0]
        key = worker['pid'], worker['start_id']
        check(key not in seen, 'duplicated worker')
        seen.add(key)
        g = groups.setdefault(r['pair'], {})
        check(r['mode'] not in g, 'duplicated arm')
        g[r['mode']] = r, m
    check(groups, 'no records')
    rows, fixed = [], None
    for pair, g in sorted(groups.items()):
        check(set(g) == set(MODES), f'pair {pair} incomplete')
        (a, ma), (b, mb) = [g[k] for k in MODES]
        for k in SETTINGS + ('prompt', 'tokens', 'hashes'):
            check(a[k] == b[k], f'pair {pair} mismatch in {k}')
        for k in ('ram', 'page_size', 'model_bytes'):
            check(a['before'][k] == b['before'][k], f'pair {pair} mismatch in {k}')
        identity = dict({k:a[k] for k in SETTINGS}, outputs=len(a['tokens']),
                        ram=a['before']['ram'], model_bytes=a['before']['model_bytes'],
                        page_size=a['before']['page_size'])
        check(fixed is None or fixed == identity, 'mixed series')
        fixed = identity
        check(a['order'] != b['order'], 'duplicate order')
        first, last = (a, b) if a['order'] == 0 else (b, a)
        check(first['samples'][-1]['t_ns'] < last['samples'][0]['t_ns'],
              'order disagrees with worker times or workers overlap')
        rows.append(dict(pair=pair, first=first['mode'], direct=ma, scheduled=mb))
    n = len(rows)
    balanced = 2 * sum(row['first'] == 'direct' for row in rows) == n
    # Repeated decodes within a single worker are not independent replicates.
    bounds = {}
    for k in PHASES:
        logs = [math.log(x['scheduled'][k]/x['direct'][k]) for x in rows]
        mean = fmean(logs)
        bounds[k] = dict(ratio=math.exp(mean),
                         upper95=math.exp(mean + margin(logs)) if n > 1 else None)
    differences = [x['direct']['peak_model_cached'] - x['scheduled']['peak_model_cached']
                   for x in rows]
    lower = fmean(differences) - margin(differences) if n > 1 else None
    occupied = [x['direct']['host_peak_occupied'] - x['scheduled']['host_peak_occupied']
                for x in rows]
    means = {arm: {k: fmean(x[arm][k] for x in rows) for k in rows[0][arm]
                   if k != 'host_peak_pressure'}
             for arm in MODES}
    pressure = {arm: max(x[arm]['host_peak_pressure'] for x in rows) for arm in MODES}
    eligible = n >= 6 and balanced
    supported = eligible and all(v['upper95'] <= 1.0 for v in bounds.values())
    return dict(series=fixed, pairs=n, balanced=balanced, pilot=not eligible, score_match=True,
                no_slowdown_supported=supported, phase_seconds=bounds,
                sampled_cache_saving_bytes=fmean(differences), sampled_cache_lower95_bytes=lower,
                sampled_host_saving_bytes=fmean(occupied),
                sampled_host_lower95_bytes=fmean(occupied)-margin(occupied) if n > 1 else None,
                means=means, worst_host_pressure=pressure, records=rows,
                limits='Host occupied RAM is RAM minus free, including some reclaimable cache. '
                'Darwin counts speculative pages as free. Host counters include other workloads. '
                'Model cache scans can miss peaks and count shared pages. RSS, footprint and '
                'cache overlap. Worker reads, writes and combined I/O are sampled lower bounds '
                'on process-attributed lifetime counters, excluding any unobserved tail. '
                'Staged bytes are logical transfers. Total device I/O is unavailable. '
                'The control uses matched Metal staging and fences. A speed pass applies '
                'only to timed inference. No minimum RAM requirement follows.')


def report(result):
    print(f"{result['pairs']} matched pairs, balanced order {result['balanced']}, "
          f"all {result['series']['outputs']} token IDs and score hashes matched per pair.")
    if result['pilot']:
        print('Pilot only. Require six or more pairs with balanced order.')
    for k, v in result['phase_seconds'].items():
        upper = 'n/a' if v['upper95'] is None else f"{v['upper95']:.6f}"
        print(f"{k} scheduled/direct {v['ratio']:.6f}   upper 95% {upper}")
    print('No slowdown supported' if result['no_slowdown_supported'] else 'No slowdown remains unproven')
    print(f"{'Mean per worker':28s} {'Direct':>12s} {'Scheduled':>12s}")
    for key in result['means']['direct']:
        raw = key in PHASES + ('wall_s', 'decode_tok_s', 'samples', 'cache_probes', 'host_swapout_pages')
        label = key if raw else key + ' GiB'
        values = [result['means'][arm][key] / (1 if raw else GIB) for arm in MODES]
        print(f"{label:28s} {values[0]:12.4f} {values[1]:12.4f}")
    pressure = result['worst_host_pressure']
    print(f"{'Worst host pressure code':28s} {pressure['direct']:12d} {pressure['scheduled']:12d}")
    for name, key in (('checkpoint', 'cache'), ('host occupied', 'host')):
        lower = result[f'sampled_{key}_lower95_bytes']
        limit = 'n/a' if lower is None else f'{lower/GIB:.4f} GiB'
        diff = result[f'sampled_{key}_saving_bytes']
        print(f"Sampled peak {name}, direct minus scheduled {diff/GIB:.4f} GiB,"
              f" lower 95% {limit}")
    print(result['limits'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--json', action='store_true')
    p.add_argument('roots', type=Path, nargs='+')
    args = p.parse_args()
    try:
        records = []
        for root in args.roots:
            files = sorted(root.rglob('record.json')) if root.is_dir() else [root]
            check(files, f'no record.json in {root}')
            records.extend(json.loads(f.read_text()) for f in files)
        result = compare(records)
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as e:
        p.error(str(e))
    if args.json:
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        report(result)


if __name__ == '__main__':
    main()
