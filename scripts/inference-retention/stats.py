"""Paired inference measurements. Each pair is one independent replicate.

The one-sided bound is exp(mean(log(plan/base)) + t95 * s / sqrt(n)),
where s is the sample standard deviation of the paired log latency ratios.
It bounds the geometric mean ratio under approximately normal independent
log ratios. It is per metric. Reusing tuning samples, thermal drift or
serial correlation can invalidate a nominal 95% confidence level.
"""
from math import exp, isfinite, log, sqrt
from statistics import mean, median, stdev


# One-sided Student t quantiles for degrees of freedom 1 to 40, rounded up.
# Use df=40 conservatively beyond this range.
_T95 = (None,
        6.313752, 2.919986, 2.353364, 2.131847, 2.015049,
        1.943181, 1.894579, 1.859549, 1.833113, 1.812462,
        1.795885, 1.782288, 1.770934, 1.761311, 1.753051,
        1.745884, 1.739607, 1.734064, 1.729133, 1.724719,
        1.720743, 1.717145, 1.713872, 1.710883, 1.708141,
        1.705618, 1.703289, 1.701131, 1.699128, 1.697261,
        1.695519, 1.693889, 1.692361, 1.690925, 1.689573,
        1.688298, 1.687094, 1.685955, 1.684876, 1.683852)


def _measure(row):
    peak, pre, dec, steps = (row[k] for k in
                            ('peak_kib', 'prefill_ms', 'decode_ms', 'steps'))
    for value in (peak, pre, dec, steps):
        if isinstance(value, bool) or not isfinite(value) or value <= 0:
            raise ValueError('Each measurement must be positive and finite')
    if steps != int(steps):
        raise ValueError('Expected an integer count of subsequent tokens')
    return dict(peak_kib=peak, peak_mib=peak / 1024, prefill_ms=pre,
                decode_ms=dec, total_ms=pre+dec, steps=steps,
                decode_tps=1000*steps/dec, total_tps=1000*(steps+1)/(pre+dec))


def _ratios(values):
    n = len(values)
    logs = [log(v) for v in values]
    center = mean(logs)
    critical = _T95[min(n-1, 40)]
    upper = exp(center + critical * stdev(logs)/sqrt(n)) if n > 1 else None
    return dict(median_ratio=median(values), geometric_mean_ratio=exp(center),
                upper95_ratio=upper, t95=critical,
                pass_strict=n >= 6 and upper <= 1,
                pass_5pct=n >= 6 and upper <= 1.05)


def summarize(pairs):
    """Return medians and optimized/baseline ratios for already verified pairs.

    Peak input is process RSS in KiB. The first token uses the prefill logits.
    Steps counts the remaining tokens. Total throughput includes that first
    token. Saved percent is the average of per-pair fractional savings × 100.
    Each rate is calculated within a trial before taking its median.
    """
    rows = [(_measure(a), _measure(b)) for a, b in pairs]
    if not rows or any(a['steps'] != b['steps'] for a, b in rows):
        raise ValueError('Need one or more pairs with matched decode lengths')

    def medians(i):
        return {k: median(row[i][k] for row in rows) for k in rows[0][i]}

    return dict(n=len(rows), baseline=medians(0), optimized=medians(1),
                mean_saved_mib=mean(a['peak_mib']-b['peak_mib'] for a, b in rows),
                mean_saved_pct=mean(100*(1-b['peak_kib']/a['peak_kib']) for a, b in rows),
                ratios={k: _ratios([b[k]/a[k] for a, b in rows])
                        for k in ('prefill_ms', 'decode_ms', 'total_ms')})


if __name__ == '__main__':
    a = dict(peak_kib=2048, prefill_ms=100, decode_ms=200, steps=4)
    b = dict(a, peak_kib=1024, prefill_ms=90, decode_ms=206)
    report = summarize([(a, b)]*6)
    assert report['mean_saved_mib'] == 1 and report['mean_saved_pct'] == 50
    assert report['baseline']['decode_tps'] == 20
    assert report['ratios']['prefill_ms']['pass_strict']
    assert report['ratios']['decode_ms']['pass_5pct']
    assert not report['ratios']['decode_ms']['pass_strict']
    assert not summarize([(a, b)]*5)['ratios']['prefill_ms']['pass_strict']
    assert _ratios([1, 1])['upper95_ratio'] == 1
    assert _ratios([1])['upper95_ratio'] is None
    assert not _ratios([0.5, 1.5]*3)['pass_5pct']
    try:
        summarize([(a, dict(b, steps=3))])
    except ValueError:
        pass
    else:
        raise AssertionError('Mismatched lengths accepted')
    print('PASS paired statistics')
