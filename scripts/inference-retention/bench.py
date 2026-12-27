"""Run the native worker only with a compiled, terminal single-sequence plan."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import random
from statistics import mean, median
import subprocess
import tempfile
import time

from get_model import digest, model_name, verify
from stats import summarize, _ratios

root = Path(__file__).resolve().parent
model = root / model_name
worker = root / 'worker'
backend = 'llama.cpp-f16-last-v1'
names = ('default', 'sizes_only', 'specialized', 'window')


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as src:
        for block in iter(lambda: src.read(1048576), b''):
            h.update(block)
    return h.hexdigest()


def run(prompt, *args):
    start = time.monotonic()
    p = subprocess.run([str(worker), str(model), *map(str, args)], input=prompt,
                       capture_output=True, text=True, timeout=120)
    elapsed = 1000*(time.monotonic()-start)
    check(p.returncode == 0, f'worker {p.returncode} {p.stderr[-600:]}')
    return json.loads(p.stdout), elapsed, p.stderr


def probe(generate):
    verify(model)
    raw = (root / 'prompts.json').read_bytes()
    prompts = json.loads(raw)
    check(type(generate) is int and 2 <= generate <= 256, 'generation bound')
    check(type(prompts) is list and 1 <= len(prompts) <= 12 and
          all(type(p) is str and p for p in prompts), 'prompt array')
    metadata = dict(backend=backend, model_sha256=digest, worker_sha256=sha(worker),
                    prompts_sha256=hashlib.sha256(raw).hexdigest(), generate=generate,
                    observed=[run(p)[0] for p in prompts])
    return metadata, prompts


def validate(plan, meta, policies):
    check(plan.get('schema') == 'ostadix.inference-retention/v1' and
          plan.get('executable') is True, 'need executable terminal compiler plan')
    for k in ('model_sha256', 'worker_sha256', 'prompts_sha256', 'generate', 'observed'):
        check(meta[k] == plan.get(k), 'probe/plan mismatch '+k)
    check(plan.get('backend') == backend, 'backend mismatch')
    check(plan.get('source_sha256') == sha(root/'Generate.O'), 'program mismatch')
    fresh = (json.dumps(meta)+'\n').encode('utf8')
    check(plan.get('probe_sha256') == hashlib.sha256(fresh).hexdigest(), 'probe mismatch')
    check(len(plan['schedules']) == len(meta['observed']), 'schedule count')
    for item, s in zip(meta['observed'], plan['schedules']):
        check(s.get('accepted') is True and s.get('state_escapes') is False and
              s.get('score_escapes') is False, 'schedule refused')
        pos = item['prompt'] + meta['generate']
        check(s['prompt'] == item['prompt'] and s['required_positions'] == pos and
              s['max_cache_writes'] == pos-1 and s['live_score_rows'] == 1 and
              s['aligned'] == 256*((pos+255)//256), 'unsupported demand')
        stride = 4*item['layers']*item['kv_heads']*(item['width']//item['heads'])
        check(s['kv_bytes_per_position'] == stride, 'KV stride mismatch')
        for name in policies:
            pl = s['plans'][name]
            c, b, u, o = pl['shape']
            check(all(type(x) is int for x in (c, b, u, o)) and
                  item['prompt']+meta['generate'] <= c <= item['window'] and
                  item['prompt'] <= u <= b <= item['defaults'][1] and
                  u <= item['defaults'][2] and o in (0, 1), 'invalid worker shape')
            check(pl['kv_bytes'] == c*stride, 'KV capacity mismatch')
            if name in ('sizes_only','specialized'):
                check(pl['shape'] == [s['aligned'],item['prompt'],item['prompt'],1] and
                      pl['load'] == ('trim' if name == 'specialized' else 'auto'),
                      'mislabeled inference policy')
            if name == 'default':
                check(pl['shape'] == item['defaults'] and pl['load'] == 'auto',
                      'default must use native defaults')
            if name == 'window':
                check(pl['shape'] == [item['window'], *item['defaults'][1:]] and
                      pl['load'] == 'auto', 'invalid window reference')


def measure(prompt, item, pl, generate, cpu):
    with tempfile.TemporaryDirectory() as temp:
        logits = Path(temp)/'scores'
        r, wall, log = run(prompt, 1, *pl['shape'], generate, logits, pl['load'], cpu)
        check(r['cpu'] == cpu and r['threads'] == 1 and
              r['affinity_checks'] == 2*generate+3, 'affinity evidence')
        check((r['advice_calls'] > 0) == (pl['load'] == 'trim'), 'page advice mismatch')
        check(r['prompt'] == item['prompt'] and r['steps'] == generate-1 and
              len(r['tokens']) == generate and r['actual_shape'][0] == pl['shape'][0]
              and min(r['actual_shape'][1:]) >= item['prompt'], 'executed shape')
        check(logits.stat().st_size == generate*item['vocab']*4, 'logit bytes')
        r['logit_sha256'] = sha(logits)
        r['process_ms'] = wall
        r['buffers'] = [x for x in log.splitlines() if 'buffer size =' in x]
        return r


def summarize_runs(runs, policies):
    summaries, selected = {}, {}
    for base in ('default', 'window'):
        if base not in policies:
            continue
        eligible = []
        for name in policies:
            if name in ('default', 'window'):
                continue
            pairs = [(r['samples'][base], r['samples'][name]) for r in runs]
            v = summarize(pairs)
            for key in ('setup_ms', 'model_load_ms', 'process_ms', 'anon_kib',
                        'file_kib', 'rss_end_kib'):
                for i, side in enumerate(('baseline', 'optimized')):
                    v[side][key] = median(x[i][key] for x in pairs)
                if key.endswith('_kib'):
                    v['mean_saved_'+key[:-4]+'_mib'] = mean((a[key]-b[key])/1024 for a,b in pairs)
            v['setup_ratio'] = _ratios([b['setup_ms']/a['setup_ms'] for a,b in pairs])
            v['strict_speed'] = all(x['pass_strict'] for x in v['ratios'].values())
            v['strict_including_setup'] = v['strict_speed'] and v['setup_ratio']['pass_strict']
            if v['strict_speed'] and v['mean_saved_mib'] > 0:
                eligible.append((v['optimized']['peak_mib'], name))
            summaries[base+'__'+name] = v
        selected[base] = min(eligible)[1] if eligible else base
    return summaries, selected


def write(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False)+'\n')


def bench(args):
    raw = args.plan.read_bytes()
    plan = json.loads(raw)
    policies = args.policies.split(',')
    check(len(set(policies)) == len(policies) and set(policies) <= set(names)
          and set(policies) & {'default','window'} and set(policies) & {'sizes_only', 'specialized'},
          'need unique candidates and a baseline')
    check(1 <= args.repeats <= 60 and args.cpu in os.sched_getaffinity(0),
          'repeats out of range or CPU excluded')
    meta, prompts = probe(plan['generate'])
    validate(plan, meta, policies)
    out = Path(tempfile.mkdtemp(prefix='trial-', dir=root))
    print(out, flush=True)
    seed = 20261221
    data = dict(compiled=plan, plan_sha256=hashlib.sha256(raw).hexdigest(),
                cpu=args.cpu, threads=1, policies=policies, repeats=args.repeats,
                seed=seed, start=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                platform=platform.platform(), sources={k:sha(root/k) for k in
                    ('Generate.O','bench.py','stats.py','worker.cpp','page_hint.h','build.py','get_model.py','prompts.json','pixel.py','report.py') if (root/k).is_file()})
    (out/'plan.json').write_bytes(raw)
    write(out/'setup.json', data)
    refs, runs = {}, []
    with (out/'pairs.jsonl').open('x') as f:
        for i in range(args.repeats):
            turn, j = divmod(i, len(prompts))
            order = policies.copy()
            random.Random(seed+j).shuffle(order)
            shift = (turn//2) % len(order)
            order = order[shift:] + order[:shift]
            if turn % 2:
                order.reverse()
            rec = dict(index=i, prompt_id=j, order=order, samples={})
            for name in order:
                pl = plan['schedules'][j]['plans'][name]
                try:
                    r = measure(prompts[j], meta['observed'][j], pl, plan['generate'], args.cpu)
                    rec['samples'][name] = r
                    key = (r['logit_sha256'], r['tokens'])
                    check(refs.setdefault(j, key) == key, 'token or FP32 logit mismatch')
                except Exception as exc:
                    write(out/'failure.json', dict(error=str(exc), policy=name,
                                                  partial=rec, reference=refs.get(j)))
                    raise
            print(json.dumps(rec, separators=(',',':'), allow_nan=False), file=f, flush=True)
            runs.append(rec)
            print('Verified block', i+1, 'of', args.repeats, flush=True)
    summaries, selected = summarize_runs(runs, policies)
    data.update(runs=runs, summaries=summaries, strict_selection=selected)
    write(out/'result.json', data)
    print(json.dumps({'verified':len(runs)*len(policies), 'strict_selection':selected,
                      'summaries':summaries}, allow_nan=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--probe', action='store_true')
    mode.add_argument('--plan', type=Path)
    parser.add_argument('--generate', type=int, default=32, help='used when probing')
    parser.add_argument('--cpu', type=int, default=5)
    parser.add_argument('--repeats', type=int, default=24)
    parser.add_argument('--policies', default=','.join(names))
    args = parser.parse_args()
    if args.probe:
        print(json.dumps(probe(args.generate)[0]))
    else:
        bench(args)
