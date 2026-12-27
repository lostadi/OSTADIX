"""One fixed schedule vs the unchanged loader on 12 held-out reversal groups."""
from collections import Counter
from math import exp, isfinite, log, sqrt
from statistics import mean, stdev

T95 = 1.795885  # df 11, one-sided
TARGET_MIB = 130.0
WARM = ('prefill_ms', 'decode_ms', 'warm_ms')
START = ('setup_ms', 'first_token_ms', 'initial_decode_ms')
DIRECT = ('model_load_ms', 'setup_ms', 'initial_prefill_ms', 'initial_decode_ms',
          'prefill_ms', 'decode_ms', 'process_ms')
METRICS = DIRECT + ('first_token_ms', 'warm_ms')
FAULTS = tuple(p + '_' + k for p in ('setup', 'initial', 'warm') for k in ('minflt', 'majflt'))


def _limits(xs):
    center = mean(xs)
    width = T95 * stdev(xs) / sqrt(len(xs))
    return center, center - width, center + width


def _measure(sample):
    for key in DIRECT + ('peak_kib', 'file_kib', 'anon_kib') + FAULTS:
        x = sample[key]
        if type(x) not in (int, float) or not isfinite(x) or x < 0:
            raise ValueError('Invalid measurement ' + key)
        if (key in DIRECT or key == 'peak_kib') and x == 0:
            raise ValueError('Zero measurement ' + key)
    return dict(sample, warm_ms=sample['prefill_ms'] + sample['decode_ms'],
                first_token_ms=sample['setup_ms'] + sample['initial_prefill_ms'])


def _group(g):
    order = g['order']
    if (order not in (['auto','candidate','candidate','auto'], ['candidate','auto','auto','candidate'])
            or len(g['samples']) != 4):
        raise ValueError('Need a full reversal group')
    samples = [_measure(x) for x in g['samples']]
    if len({x['prompt'] for x in samples}) != 1:
        raise ValueError('Mixed prompt lengths in group')
    # Two consecutive pairs with opposite order. Only the group means
    # enter the t bounds. Each fresh worker contributes exactly once.
    pairs = [samples[i:i+2] if order[i] == 'auto' else samples[i:i+2][::-1] for i in (0, 2)]
    return dict(prompt_id=g['prompt_id'], prompt=samples[0]['prompt'],
                log_ratios={k:mean(log(b[k]/a[k]) for a,b in pairs) for k in METRICS},
                saved_mib={k:mean((a[k+'_kib']-b[k+'_kib'])/1024 for a,b in pairs)
                           for k in ('peak', 'anon', 'file')},
                faults={k:mean(b[k]-a[k] for a,b in pairs) for k in FAULTS})


def analyze(groups):
    """Score complete, prevalidated groups. Positive RSS savings favor the candidate."""
    if len(groups) != 12 or Counter(g['prompt_id'] for g in groups) != {0:4, 1:4, 2:4}:
        raise ValueError('Expected four reversal groups per prompt')
    rows = [_group(g) for g in groups]
    by_prompt = []
    for j in range(3):
        subset = [r for r in rows if r['prompt_id'] == j]
        if len({r['prompt'] for r in subset}) != 1:
            raise ValueError('Inconsistent prompt length')
        by_prompt.append(dict(prompt_id=j, prompt=subset[0]['prompt'],
                              peak_saved_mib=mean(r['saved_mib']['peak'] for r in subset),
                              ratios={k:exp(mean(r['log_ratios'][k] for r in subset)) for k in METRICS}))
    center, low, high = _limits([r['saved_mib']['peak'] for r in rows])
    rss_ok = low >= TARGET_MIB
    latency = {}
    for key in METRICS:
        logs = [r['log_ratios'][key] for r in rows]
        g, lo, hi = _limits(logs)
        latency[key] = dict(ratio=exp(g), lower95=exp(lo), upper95=exp(hi),
                            faster_groups=sum(x < 0 for x in logs),
                            status='pass' if hi <= 0 else 'slower' if lo > 0 else 'unresolved')
    def outcome(keys):
        if high < TARGET_MIB or any(latency[k]['status'] == 'slower' for k in keys):
            return 'miss'
        if rss_ok and all(latency[k]['status'] == 'pass' for k in keys):
            return 'pass'
        return 'inconclusive'
    warm, inclusive = outcome(WARM), outcome(WARM + START)
    return dict(groups=len(rows), target_mib=TARGET_MIB, t95=T95, df=11,
                peak_saved_mib=dict(mean=center, lower95=low, upper95=high,
                                    status='pass' if rss_ok else 'below target' if high < TARGET_MIB else 'unresolved'),
                end_saved_mib={k:mean(r['saved_mib'][k] for r in rows) for k in ('file','anon')},
                fault_change={k:mean(r['faults'][k] for r in rows) for k in FAULTS},
                latency=latency, by_prompt=by_prompt, warm_status=warm, startup_inclusive_status=inclusive,
                pass_warm=warm=='pass', pass_with_startup=inclusive=='pass')


def show(stats):
    rss, end = stats['peak_saved_mib'], stats['end_saved_mib']
    print('Held out   12 reversal groups   48 workers   3 prompts')
    print('Peak RSS saved %+.3f MiB   lower95 %+.3f   target 130 MiB   %s' %
          (rss['mean'], rss['lower95'], rss['status']))
    print('End RSS saved in MiB   file %+.2f   anonymous %+.2f' % (end['file'],end['anon']))
    print('Latency ratios   candidate / default   lower is faster')
    print('metric            geomean   lower95   upper95   result')
    for k in ('model_load_ms','setup_ms','initial_prefill_ms','first_token_ms','initial_decode_ms') + WARM:
        x = stats['latency'][k]
        print('%-16s  %7.4f   %7.4f   %7.4f   %s' %
              (k[:-3], x['ratio'], x['lower95'], x['upper95'], x['status']))
    print('First token = setup + initial prefill. Warm = prefill + decode.')
    print('Mean fault change per worker   candidate minus default')
    for k in ('setup','initial','warm'):
        f = stats['fault_change']
        print('%-8s  minor %+8.2f    major %+7.2f' % (k,f[k+'_minflt'],f[k+'_majflt']))
    print('tokens   saved MiB   prefill   decode     warm')
    for row in stats['by_prompt']:
        print('%6d   %+9.2f   %7.4f  %7.4f  %7.4f' %
              (row['prompt'],row['peak_saved_mib'],*(row['ratios'][k] for k in WARM)))
    print('130 MiB + strict warm',stats['warm_status'])
    print('Also requiring setup, first token and initial decode',stats['startup_inclusive_status'])
    print('Each required latency upper95 must be <= 1. Decisions use unrounded values.')
    print('One-sided bounds per metric assume independent groups. Drift may affect them.')
