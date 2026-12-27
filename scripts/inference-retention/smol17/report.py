"""Audit completed Pixel trials offline with the standard library. Run with python3 -B."""
from pathlib import Path
import json
import math
from statistics import mean, median
from analyze import analyze
from measure import validate_row, ordering, check, sha

root = Path(__file__).resolve().parent


def same(x, y):
    if isinstance(x, dict):
        return (isinstance(y, dict) and x.keys() == y.keys()
                and all(same(v, y[k]) for k, v in x.items()))
    if isinstance(x, float):
        return math.isclose(x, y, rel_tol=1e-10, abs_tol=1e-10)
    return x == y


def audit():
    plan = json.loads((root/'plan.json').read_text())
    facts = json.loads((root/'facts.json').read_text())
    check(plan["executable"] and plan["schema"] == "ostadix.hgraph-retention/v2", "Refused plan")
    check(all(plan.get(k) == v for k, v in facts.items()), "Probe mismatch")
    check(json.loads((root/'watch.json').read_text())['worker']['watch_trace']
          == facts['mapping']['trace'], 'Trace mismatch')
    files = dict(source='Generate.O', prompts='prompts.json', probe='facts.json')
    for key, file in files.items():
        check(sha(root/file) == plan[key+'_sha256'], file)
    if (root/'build.json').exists():
        build = json.loads((root/'build.json').read_text())
        for file in ['worker.cpp', 'page_hint.h']:
            check(sha(root/file) == build[file], file)
        check(build['worker'] == plan['worker_sha256'], 'Native build fingerprint')
    triggers = plan['hgraph']['residency']['trigger_basis_points'] + [10000]
    common = dict(plan_sha256=sha(root/'plan.json'), cpu=5, target_groups=6,
                  measure_sha256=sha(root/'measure.py'), analysis_sha256=sha(root/'analyze.py'),
                  metadata=plan['observed'])
    for key in [*files, 'model', 'worker']:
        common[key+'_sha256'] = plan[key+'_sha256']
    across, n, checked, calls = {}, 0, 0, 0
    for baseline, alternative in [('default', 'trim_only'), ('window', 'specialized')]:
        path = root/'results'/(baseline+'-'+alternative)/'result.json'
        r = json.loads(path.read_text())
        ident = r['identity']
        common.setdefault('cpuset', ident['cpuset'])
        check(ident == dict(common, reference=baseline, candidate=alternative), 'Identity mismatch')
        check(r['complete'] and len(r['groups']) == 6, 'Study still incomplete')
        a = analyze(r['groups'])
        check(same(a, r['analysis']), 'Recomputed statistics disagree')
        for i, group in enumerate(r['groups']):
            for key, row in zip(ordering(i, ident), group):
                name = baseline if key == 'base' else alternative
                choice = plan['schedules'][i % 3]['plans'][name]
                validate_row(row, across, i % 3, key, choice, ident)
                events = row['trim_events']
                check([e[0] for e in events] == ([] if key == 'base' else triggers),
                      'Unexpected release progress')
                check(all(e[1] > 0 and e[2] > 0 for e in events)
                      and sum(e[1] for e in events) == row['advice_calls'], 'Missing release')
                check(row['peak_kib'] == max(row[k] for k in ('vmhwm_kib','ru_maxrss_kib','rss_end_kib')),
                      'Inconsistent high-water mark')
                checked += row['logit_bytes']
                calls += row['advice_calls']
                n += 1
        m = a['medians']
        p, q = m['base'], m[a['candidate']]
        print(f'\n{baseline} -> {alternative}   {a["groups"]} reversal groups   {a["workers"]} workers')
        print('Mean peak RSS saved %.2f MiB (%.2f%%)' % (a['peak_saved_mib']['mean'], a['mean_peak_saved_pct']))
        for k, v in a['end_saved_mib'].items():
            if v is not None:
                print(f'End {k:14} saved {v:9.2f} MiB')
        print('Median peak MiB %.2f -> %.2f    decode tok/s %.3f -> %.3f' %
              (p['peak_mib'], q['peak_mib'], p['decode_tps'], q['decode_tps']))
        print('                     latency ratio   upper95')
        for k, v in a['latency'].items():
            print(f'{k:21} {v["ratio"]:10.4f} {v["upper95"]:9.4f}')
        print('Strict warm', a['pass_warm'], 'including setup', a['pass_with_startup'])
        for i in range(3):
            rows = [row for g in r['groups'][i::3] for row in g]
            before, after = [[row for row in rows if row['plan'] == name] for name in ('base', a['candidate'])]
            peak = lambda seq: mean(row['peak_kib']/1024 for row in seq)
            print('Prompt %3d   mean peak MiB %.2f -> %.2f   effective ctx %d -> %d' %
                  (rows[0]['prompt'], peak(before), peak(after), before[0]['actual_shape'][0], after[0]['actual_shape'][0]))
    print(f'\nPASS integrity across {n} workers on CPU 5 in {common["cpuset"]}.')
    print(f'All token IDs and full FP32 score digests agreed per prompt. {checked//2**20} MiB of scores hashed.')
    print(f'{calls} successful mapped-range calls. Every planned threshold and final release verified.')


if __name__ == '__main__':
    audit()
