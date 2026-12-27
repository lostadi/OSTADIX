"""Run and resume CPU-5 reversal groups for one digest-bound HGraph plan."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from analyze import analyze

ROOT = Path(__file__).resolve().parent
MODEL = ROOT / 'SmolLM2-1.7B-Instruct-Q8_0.gguf'
WORKER = ROOT / 'worker'
BATTERY = Path('/sys/class/power_supply/battery')
CPU = 5


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def save(file, value):
    tmp = file.with_suffix('.tmp')
    with tmp.open('w') as f:
        json.dump(value, f, allow_nan=False, separators=(',', ':'))
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(file)


def cpuset():
    return Path('/proc/self/cpuset').read_text().strip()


def battery():
    temp = int((BATTERY/'temp').read_text()) / 10
    pct = int((BATTERY/'capacity').read_text())
    check(0 <= temp < 45 and 15 <= pct <= 100,
          f'Battery guard. Stopped at {temp} C and {pct}%')
    return {'temperature_C':temp, 'charge_pct':pct}


def cool():
    reading = battery()
    if reading['temperature_C'] >= 42.5:
        print('Cooling before next worker', reading, flush=True)
        for _ in range(60):
            time.sleep(5)
            reading = battery()
            if reading['temperature_C'] < 41.5:
                break
        else:
            raise RuntimeError('Cooling timeout. Only complete groups were saved.')
    return reading


def validate(p, actual):
    c, b, u, o = p['shape']
    check(all(type(i) is int for i in [c,b,u,o]) and
          c % 256 == 0 and actual['prompt'] + 32 <= c <= actual['window']
          and actual['prompt'] <= u <= b <= 65536 and o in [0,1],
          'Invalid backend capacities')
    loader = p['load']
    if loader not in ('auto','end'):
        check(loader.startswith('at:'), 'Unknown loading policy')
        pts = list(map(int, loader[3:].split(',')))
        check(pts == sorted(set(pts)) and 0 <= pts[0] <= pts[-1] < 10000, 'Invalid release points')


def load(args):
    files = {'model_sha256': MODEL, 'worker_sha256': WORKER,
             'source_sha256': ROOT/'Generate.O', 'prompts_sha256': ROOT/'prompts.json',
             'probe_sha256': ROOT/'facts.json'}
    plan_data = (ROOT/'plan.json').read_bytes()
    check(hashlib.sha256(plan_data).hexdigest() == args.plan_sha256, 'Plan digest mismatch')
    plan = json.loads(plan_data)
    check(plan['schema'] == 'ostadix.hgraph-retention/v2' and plan['executable'] is True
          and plan['generate'] == 32, 'Unsupported or refused inference plan')
    stamps = {p:p.stat() for p in files.values()}
    for k, path in files.items():
        check(sha(path) == plan[k], 'Digest mismatch for '+path.name)
    prompts = json.loads(files['prompts_sha256'].read_text())
    schedules = plan['schedules']
    check(len(prompts) == len(schedules) == 3, 'Expected three prompts')
    metadata = []
    for text, sched in zip(prompts,schedules):
        cp = subprocess.run([str(WORKER), str(MODEL)], input=text.encode(),
                            capture_output=True, check=True, timeout=90)
        meta = json.loads(cp.stdout)
        metadata.append(meta)
        check(meta['prompt'] == sched['prompt'] and meta['vocab'] > 0, 'Stale tokenizer data')
        base = sched['plans'][args.reference]
        alt = sched['plans'][args.candidate]
        validate(base,meta)
        validate(alt,meta)
        expected = list(meta['defaults'])
        if args.reference == 'window':
            expected[0] = meta['window']
        check(base['shape'] == expected and base['load'] == 'auto', 'Unexpected baseline')
        if args.candidate == 'trim_only':
            check(base['shape'] == alt['shape'], 'Trimming may not change capacities')
        check(alt['load'] != 'auto', 'No mapping optimization available')
    identity = dict(plan_sha256=args.plan_sha256, cpu=CPU, cpuset=cpuset(),
                    reference=args.reference, candidate=args.candidate,
                    target_groups=args.groups, measure_sha256=sha(Path(__file__)),
                    analysis_sha256=sha(ROOT/'analyze.py'), metadata=metadata,
                    **{k:plan[k] for k in files})
    return prompts,schedules,identity,stamps


def still_bound(stamps):
    for path, prior in stamps.items():
        s = path.stat()
        check((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns) ==
              (prior.st_dev,prior.st_ino,prior.st_size,prior.st_mtime_ns,prior.st_ctime_ns),
              'Changed input '+path.name)


def ordering(index, ident):
    alt = 'trim' if ident['candidate']=='trim_only' else 'bounded'
    return ['base',alt,alt,'base'] if index % 2 == 0 else [alt,'base','base',alt]


def validate_row(row, ref, prompt_id, key, plan, ident):
    name = ident['reference'] if key == 'base' else ident['candidate']
    meta = ident['metadata'][prompt_id]
    check(row['plan'] == key and row['request'] == name and row['prompt_id'] == prompt_id
          and row['prompt'] == meta['prompt'] and row['threads']==1
          and row['cpu']==CPU and row['affinity_checks']==67
          and row['cpuset']==ident['cpuset'] and row['mask']==[CPU], 'Placement or cohort mismatch')
    check(row['steps']==31 and len(row['tokens'])==32 and
          all(0 <= t < meta['vocab'] for t in row['tokens'])
          and row['logit_bytes']==32*meta['vocab']*4, 'Incomplete worker outputs')
    check(row['requested_shape']==plan['shape'] and row['loader']==plan['load'] and
          row['advice_errors']==0 and (row['advice_calls']>0)==(plan['load']!='auto'),
          'Requested loader or shape was not applied')
    check(row['actual_shape'][0]==plan['shape'][0] and min(row['actual_shape'][1:])>=meta['prompt'],
          'Insufficient effective dimensions')
    token_key = (row['tokens'],row['logit_sha256'])
    check(ref.setdefault(prompt_id,token_key)==token_key,'Token or FP32 score disagreement')
    if ident['candidate']=='trim_only':
        check(ref.setdefault(('shape',prompt_id),row['actual_shape'])==row['actual_shape'],
              'Effective batch changed during trim-only comparison')


def measure(text, index, key, plan, identity, stamps):
    before = cool()
    still_bound(stamps)
    mask = sorted(os.sched_getaffinity(0))
    check(mask==[CPU] and cpuset()==identity['cpuset'], 'Placement changed')
    with tempfile.TemporaryDirectory(dir=ROOT) as scratch:
        logits = Path(scratch)/'scores'
        args = [str(WORKER),str(MODEL),'1',*map(str,plan['shape']),'32',
                str(logits),plan['load'],str(CPU)]
        start = time.monotonic()
        run = subprocess.run(args,input=text.encode(),capture_output=True,timeout=480)
        elapsed = 1000*(time.monotonic()-start)
        check(run.returncode==0,run.stderr.decode(errors='replace')[-800:])
        row = json.loads(run.stdout)
        row.update(plan=key, prompt_id=index, process_ms=elapsed, mask=mask, cpuset=cpuset(),
                   request=identity['reference'] if key=='base' else identity['candidate'],
                   requested_shape=plan['shape'], battery_before=before, battery_after=battery(),
                   logit_sha256=sha(logits), logit_bytes=logits.stat().st_size,
                   buffers=run.stderr.decode(errors='replace').splitlines())
    still_bound(stamps)
    return row


def conduct(args, folder):
    check(CPU in os.sched_getaffinity(0),'CPU 5 is outside this process mask')
    os.sched_setaffinity(0,{CPU})
    cool()
    prompts,schedules,identity,stamps=load(args)
    file = folder/'result.json'
    rejected = folder/'rejected.json'
    check(not rejected.exists(),'An earlier mismatch invalidated this experiment')
    groups,refs=[],{}
    if file.exists():
        cached = json.loads(file.read_text())
        check(cached['identity']==identity,'Changed experiment identity. Keep prior evidence separate.')
        groups = cached['groups']
        check(0<len(groups)<=args.groups,'Invalid checkpoint size')
        for i, group in enumerate(groups):
            check(len(group)==4, 'Invalid checkpoint group')
            for key,r in zip(ordering(i,identity),group):
                name=identity['reference'] if key=='base' else identity['candidate']
                validate_row(r,refs,i%3,key,schedules[i%3]['plans'][name],identity)
        analyze(groups)
    print(folder,'verified groups',len(groups),'of',args.groups,flush=True)
    target = min(args.groups,len(groups)+args.limit) if args.limit else args.groups
    for i in range(len(groups),target):
        j=i%3
        work=[]
        for key in ordering(i,identity):
            name=identity['reference'] if key=='base' else identity['candidate']
            plan=schedules[j]['plans'][name]
            print(f'group {i+1} trial {len(work)+1} prompt {schedules[j]["prompt"]} {name}',flush=True)
            r=measure(prompts[j],j,key,plan,identity,stamps)
            try:
                validate_row(r,refs,j,key,plan,identity)
            except ValueError as e:
                save(rejected,dict(identity=identity,index=i,rows=work+[r],error=str(e)))
                raise
            work.append(r)
            print(f'  {r["peak_kib"]/1024:.1f} MiB  prefill {r["prefill_ms"]:.1f} ms  '
                  f'decode {r["decode_ms"]:.1f} ms  battery {r["battery_after"]["temperature_C"]:.1f} C',flush=True)
        groups.append(work)
        report=analyze(groups)
        save(file,dict(identity=identity,groups=groups,analysis=report,complete=len(groups)==args.groups))
        print('checkpoint',len(groups),'mean saved MiB',round(report['peak_saved_mib']['mean'],2),flush=True)
    print('Result',file,flush=True)


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan-sha256',required=True)
    p.add_argument('--reference',choices=['window','default'],default='default')
    p.add_argument('--candidate',choices=['trim_only','specialized'],default='trim_only')
    p.add_argument('--groups',type=int,default=6)
    p.add_argument('--limit',type=int,default=0,help='Limit new groups in this invocation')
    args=p.parse_args()
    check(1 <= args.groups <= 60 and args.limit >= 0,'Bad group count')
    output=ROOT/'results'/(args.reference+'-'+args.candidate)
    output.mkdir(parents=True,exist_ok=True)
    with (ROOT/'results'/'measure.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        conduct(args,output)
