"""Use the built olangc, with small mock metadata and no model download."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from bench import validate, sha

here = Path(__file__).resolve().parent
source = (here/'Generate.O').read_text()
compiler = Path(sys.argv[1]).resolve()
meta = dict(backend='llama.cpp-f16-last-v1', model_sha256='a'*64,worker_sha256='b'*64,
            prompts_sha256='c'*64,generate=32,observed=[
                dict(prompt=p,window=8192,vocab=49152,layers=30,width=576,heads=9,
                     kv_heads=3,native_threads=4,native_batch_threads=4,defaults=[512,2048,512,0])
                for p in (38,119,224,225,291,481)])
cases=0


def run(text=source, facts=meta, ok=True, extra=()):
    global cases
    cases += 1
    with tempfile.TemporaryDirectory() as tmp:
        inp, probe = Path(tmp)/'input.O', Path(tmp)/'probe.json'
        inp.write_text(text)
        probe.write_text(json.dumps(facts)+'\n')
        proc = subprocess.run([compiler,inp,'--inference-retention',probe,*extra],
                              text=True, capture_output=True, timeout=20)
        if not ok:
            if proc.returncode==0 or proc.stdout.strip():
                raise AssertionError(('expected refusal',proc.stdout[:350]))
            return
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        pkg = json.loads(proc.stdout)
        assert pkg['source_sha256']==sha(inp) and pkg['probe_sha256']==sha(probe)
        return pkg


plan=run()
assert plan['executable'] and [s['aligned'] for s in plan['schedules']]==[256,256,256,512,512,768]
assert 'default' not in plan['schedules'][-1]['plans']
assert plan['schedules'][0]['kv_bytes_per_position']==23040
assert plan['schedules'][0]['plans']['sizes_only']['kv_bytes']==5898240
assert plan['schedules'][0]['plans']['window']['kv_bytes']==188743680
assert run(source.replace('state','mutable_cache'))['schedules']==plan['schedules']
validate(plan,meta,['window','sizes_only','specialized'])
for field,bad in [('backend','other'),('executable',False),('probe_sha256','0'*64),('source_sha256','f'*64)]:
    try: validate(dict(plan,**{field:bad}),meta,['window','specialized'])
    except ValueError: pass
    else: raise AssertionError(('accepted stale plan',field))
for mutation in ('state_escapes','load','shape'):
    bad=copy.deepcopy(plan)
    sched=bad['schedules'][0]
    if mutation=='state_escapes': sched[mutation]=True
    if mutation=='shape': sched['plans']['specialized'][mutation][0]=512
    if mutation=='load': sched['plans']['specialized'][mutation]='auto'
    try: validate(bad,meta,['window','specialized'])
    except ValueError: pass
    else: raise AssertionError(('accepted modified schedule',mutation))
for extra in (', state',', scores',', state, scores'):
    held=run(source.replace('return tokens','return tokens'+extra))
    assert not held['executable'] and all(s['plans']=={} for s in held['schedules'])
    if 'state' in extra: assert all(s['aligned']==8192 for s in held['schedules'])
for a,b in [('greedy','beam'),('31','prompt'),('31','False'),('31','30'),('31','256'),
            ('last_logits','all_logits'),('state.greedy','model.greedy'),('argmax()','argmax(1)'),
            ('first, 31','scores, 31'),('return tokens','return tokens, prompt'),
            ('def generate','def __debug__'),('python^','python[1]^'),
            ('return tokens','print(scores)\n    return tokens'),('prefill(prompt)','prefill(model)'),
            ('scores =','state ='),('def generate','@table\ndef generate')]:
    run(source.replace(a,b),ok=False)
for k,v in [('backend','unknown'),('observed',[]),('generate',True),('worker_sha256','oops')]:
    run(facts=dict(meta,**{k:v}),ok=False)
for k,v in [('width',0),('width',577),('heads',0),('kv_heads',2),('window',8000),
            ('defaults',[256,64,64,0]),('prompt',8192),('layers',0)]:
    run(facts=dict(meta,observed=[dict(meta['observed'][-1],**{k:v})]),ok=False)
run(facts=dict(meta,observed=[dict(meta['observed'][0],layers=2**32-1,heads=1,
                                  kv_heads=1,width=2**32-1)]),ok=False)
run(extra=['--target','ir'],ok=False)
run(extra=['--tensor-retention'],ok=False)
print(f'PASS {cases} compiler invocations and 7 tamper controls')
