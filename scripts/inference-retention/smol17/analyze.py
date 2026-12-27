"""Analyze complete ABBA or BAAB groups of fresh inference workers.

A reversal group, not a worker, is the unit for uncertainty. Positive savings
favor the alternative. Latency ratios divide candidate time by baseline time.
One-sided bounds are per metric and assume independent, approximately normal
group log ratios. Repeating prompts or thermal drift can limit that inference.
"""
from collections import Counter
from math import cos, exp, isfinite, log, pi, sin, sqrt, tan
from statistics import mean, median, stdev
import re

WARM = ("prefill_ms", "decode_ms", "warm_ms")
DIRECT = ("prefill_ms", "decode_ms", "model_load_ms", "setup_ms", "process_ms")
METRICS = DIRECT + ("warm_ms", "setup_warm_ms")
MEMORY = ("anon", "file", "pss", "pss_anon", "pss_file", "swap_pss", "private_dirty")


def _critical(df):
    """Student t 95th percentile via x = sqrt(df) tan(theta)."""
    if df == 0:
        return None

    def integral(theta):
        # Integral of cos(theta)^(df-1) from 0 to theta, by parts.
        s, c = sin(theta), cos(theta)
        power = df - 1
        area = s if power % 2 else theta
        for k in range(2 + power % 2, power + 1, 2):
            area = (s * c**(k - 1) + (k - 1) * area) / k
        return area

    lo, hi = 0., pi / 2
    target = .9 * integral(hi)
    for _ in range(55):
        mid = (lo + hi) / 2
        if integral(mid) < target:
            lo = mid
        else:
            hi = mid
    return sqrt(df) * tan(hi)


def _bounds(values, critical, transform=float):
    center = mean(values)
    width = None if critical is None else critical * stdev(values) / sqrt(len(values))
    return dict(mean=transform(center),
                lower95=None if width is None else transform(center - width),
                upper95=None if width is None else transform(center + width))


def _measure(row):
    for key in DIRECT + ("peak_kib", "anon_kib", "file_kib") + tuple(
            k + "_kib" for k in MEMORY[2:] if row.get(k + "_kib") is not None):
        x = row.get(key)
        if type(x) not in (int, float) or not isfinite(x) or x < 0:
            raise ValueError("Invalid measurement " + key)
        if x == 0 and (key in DIRECT or key == "peak_kib"):
            raise ValueError("Expected a positive value for " + key)
    if any(type(row.get(k)) is not int or row[k] <= 0 for k in ("prompt", "steps")):
        raise ValueError("Invalid prompt or decode length")
    tokens = row.get("tokens")
    if (not isinstance(tokens, list) or len(tokens) != row["steps"] + 1
            or any(type(t) is not int or t < 0 for t in tokens)):
        raise ValueError("Invalid token IDs or count")
    digest = row.get("logit_sha256")
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest):
        raise ValueError("Invalid score digest")
    warm = row["prefill_ms"] + row["decode_ms"]
    return dict(row, warm_ms=warm, setup_warm_ms=row["setup_ms"] + warm,
                decode_tps=1000 * row["steps"] / row["decode_ms"],
                warm_tps=1000 * len(tokens) / warm)


def analyze(groups):
    """Compare base to one alternative. Use prompt_id for equal-length prompts."""
    groups = list(groups)
    if not groups:
        raise ValueError("No reversal groups")
    candidate = None
    reference, counts, rows, pairs = {}, Counter(), [], []
    for group in groups:
        if len(group) != 4:
            raise ValueError("Incomplete reversal group")
        a, b, c, d = order = [r.get("plan") for r in group]
        if a != d or b != c or {a, b} not in ({"base", "trim"}, {"base", "bounded"}):
            raise ValueError("Expected ABBA or BAAB")
        alt = b if a == "base" else a
        if candidate is not None and candidate != alt:
            raise ValueError("Mixed candidate plans")
        candidate = alt
        samples = [_measure(r) for r in group]
        prompt = samples[0]["prompt"]
        key = samples[0].get("prompt_id", prompt)
        for r in samples:
            if r["prompt"] != prompt or r.get("prompt_id", prompt) != key:
                raise ValueError("Mixed prompts")
            result = (prompt, r["tokens"], r["logit_sha256"].lower())
            if reference.setdefault(key, result) != result:
                raise ValueError("Token or full score disagreement")
        counts[prompt] += 1
        rows.extend(samples)
        pairs.extend((samples[i], samples[i+1]) if order[i] == "base"
                     else (samples[i+1], samples[i]) for i in (0, 2))

    n = len(groups)
    critical = _critical(n - 1)

    def by_group(values):
        return [(a + b) / 2 for a, b in zip(values[::2], values[1::2])]

    savings = [(x["peak_kib"] - y["peak_kib"]) / 1024 for x, y in pairs]
    peak = _bounds(by_group(savings), critical)
    pct = mean(100 * (1 - y["peak_kib"] / x["peak_kib"]) for x, y in pairs)
    ends, coverage = {}, {}
    for field in MEMORY:
        key = field + "_kib"
        vals = [(x[key] - y[key]) / 1024 for x, y in pairs
                if x.get(key) is not None and y.get(key) is not None]
        ends[field] = mean(vals) if vals else None
        coverage[field] = len(vals)

    latency = {}
    for key in METRICS:
        logs = [log(y[key] / x[key]) for x, y in pairs]
        means = by_group(logs)
        result = _bounds(means, critical, exp)
        result["ratio"] = result.pop("mean")
        result["faster_pairs"] = sum(t < 0 for t in logs)
        result["faster_groups"] = sum(t < 0 for t in means)
        result["pass"] = n >= 6 and result["upper95"] <= 1
        latency[key] = result

    medians = {}
    for plan in ("base", candidate):
        selected = [x for x in rows if x["plan"] == plan]
        rec = {key: median(x[key] for x in selected)
               for key in METRICS + ("decode_tps", "warm_tps")}
        for field in ("peak",) + MEMORY:
            vals = [x[field + "_kib"] / 1024 for x in selected
                    if x.get(field + "_kib") is not None]
            rec[field + "_mib"] = median(vals) if vals else None
        medians[plan] = rec
    warm = peak["mean"] > 0 and all(latency[k]["pass"] for k in WARM)
    startup = warm and all(latency[k]["pass"] for k in ("setup_ms", "setup_warm_ms"))
    return dict(groups=n, pairs=2*n, workers=4*n, candidate=candidate, df=n-1,
                t95=critical, prompt_groups={str(k): v for k, v in sorted(counts.items())},
                peak_saved_mib=peak, mean_peak_saved_pct=pct, end_saved_mib=ends,
                end_pairs=coverage, medians=medians, latency=latency,
                pass_warm=warm, pass_with_startup=startup)
