"""Synthetic integration. Simulated worker, actual Node and CPU affinity. Optional real pass via argv[1]."""
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

root=Path(__file__).resolve().parent.parent
def sha(s):return hashlib.sha256(s).hexdigest()
def read(p):return json.loads(p.read_text())
module=read(Path(sys.argv[1])) if len(sys.argv)>1 else None
cpus=sorted(os.sched_getaffinity(0))
assert len(cpus)>=2
with TemporaryDirectory() as d:
    h=Path(d)
    lab=h/'OSTADIX-SmolLab'
    lab.mkdir()
    model=lab/'SmolLM2-135M-Instruct-Q8_0.gguf'
    page=os.sysconf('SC_PAGE_SIZE')
    if module:
        with model.open('wb') as handle:handle.truncate(module['file_bytes'])
    else: model.write_bytes(bytes(4*page))
    model_sha=sha(model.read_bytes())
    ll=h/'ostadix-voice/runtime/llama-cpp'
    for f in ['build/src/libllama.a','build/ggml/src/libggml.a','build/ggml/src/libggml-cpu.a',
              'build/ggml/src/libggml-base.a','include/llama.h','ggml/include/ggml.h','ggml/include/ggml-backend.h']:
        p=ll/f
        p.parent.mkdir(parents=True,exist_ok=True)
        p.touch()
    cxx=h/'clang++'
    cxx.write_text("""#!/usr/bin/env python3
import sys,shutil,os
if '--version' in sys.argv:print('fixture clang')
else:
 assert '-Wl,--wrap=ggml_backend_tensor_set' in sys.argv and '-Wl,--wrap=ggml_backend_tensor_alloc' in sys.argv
 shutil.copyfile(os.environ['HOME']+'/fake','worker')
 os.chmod('worker',0o700)
""")
    cxx.chmod(0o700)
    (h/'fake').write_text("""#!/usr/bin/env python3
from pathlib import Path
import sys,time,os,json
lab=Path.home()
a=json.loads(Path('mapping.json').read_text())
p=sys.stdin.read()
j=json.loads(Path('prompts.json').read_text())
n=[38,119,291][j.index(p)] if p in j else 22
if len(sys.argv)==2:
 print(json.dumps(dict(a['observed'][0],prompt=n,native_threads=16)))
 raise SystemExit
assert os.sched_getaffinity(0)=={int(os.environ['SMOL_CPU'])}
assert sys.argv[2:8]==['1','512','2048','512','0','32']
mode=sys.argv[9]
if (lab/'widen').exists() and n!=22:
 os.sched_setaffinity(0,set(map(int,os.environ['ALL_CPUS'].split(','))))
time.sleep(.11)
with (lab/'calls').open('a') as f: f.write(str(n)+' '+mode+chr(10))
q=os.sysconf('SC_PAGE_SIZE')
state=2 if (lab/'none').exists() else 1
events=[] if mode=='auto' else [[state,0,q],[2,q,q]]
if mode=='apply':
 expected=['OSTADIX1 %d %d 2 %d'% (a['file_bytes'],q,int(state==1)),'%d 0 %d'%(state,q),'2 %d %d'%(q,q)]
 if state==1: expected.append('0 0 %d'%q)
 assert Path('schedule.txt').read_text().splitlines()==expected
 if (lab/'change').exists(): events[0][2]-=1
k=int(mode=='apply' and state==1)
t=9 if k else 10
token=5 if (lab/'mismatch').exists() and n!=22 and k else 4
with open(sys.argv[8],'wb') as f:f.truncate(49152*4*32)
print(json.dumps(dict(prompt=n,actual_shape=[512,512,512],threads=1,steps=31,initial_steps=3,
tokens=[token]*32,loader=mode,advice_calls=k,advice_kib=k*q//1024,advice_errors=0,events=events,page_size=q,
peak_kib=1024*(310-131*k),file_kib=1024*(142-131*k),anon_kib=165000,rss_end_kib=1024*(306-131*k),
initial_prefill_ms=t,initial_decode_ms=t,prefill_ms=t,decode_ms=t,setup_ms=11 if k else 10,model_load_ms=t,
setup_minflt=0,setup_majflt=0,initial_minflt=0,initial_majflt=0,warm_minflt=0,warm_majflt=0)))
""")
    env={**{k:v for k,v in os.environ.items() if not k.startswith('SMOL_')},'HOME':str(h),
         'PATH':str(h)+':'+os.environ['PATH'],'SMOL_CPU':str(cpus[0]),'ALL_CPUS':','.join(map(str,cpus))}
    out=h/('smol-derive-main-cpu'+str(cpus[0]))
    def job(**kw):
        with TemporaryDirectory(dir=h) as d2:
            w=Path(d2)
            for k in ('pixel.py','get_model.py','prompts.json','identity.json','verdict.py'):
                shutil.copyfile(root/k,w/k)
            for k in ('worker.cpp','page_hint.h','Generate.O'):
                (w/k).write_text(k)
            info=dict(schema='ostadix.mapping-retention/v1',backend='llama.cpp-gguf-sync-v1',generate=32,
                      model_sha256=model_sha,file_bytes=model.stat().st_size,wasm_hex=b'\0asm'.hex(),pass_sha256=sha(b'\0asm'),
                      observed=[dict(prompt=x,defaults=[512,2048,512,0],vocab=49152,window=8192,layers=30,
                                     width=576,heads=9,kv_heads=3,native_threads=4) for x in [38,119,291]])
            for k,f in [('source_sha256','Generate.O'),('worker_source_sha256','worker.cpp'),
                        ('header_sha256','page_hint.h'),('prompts_sha256','prompts.json')]:
                info[k]=sha((w/f).read_bytes())
            if module:
                for k in ('wasm_hex','pass_sha256'):info[k]=module[k]
            (w/'mapping.json').write_text(json.dumps(info))
            (w/'get_model.py').write_text(re.sub("digest='[^']+'","digest='"+info['model_sha256']+"'",(w/'get_model.py').read_text()))
            (w/'compile.js').write_text("""const x=JSON.parse(require('fs').readFileSync(0, 'utf8'));
if(Object.keys(x).sort().join('/')!=='events/file_bytes/page_size') process.exit(1);
console.log(JSON.stringify({core_sha256:require('./mapping.json').pass_sha256,
 releases:x.events[0][0]==1?[[0,0,x.page_size]]:[]}));""")
            if module:shutil.copyfile(root/'compile.js',w/'compile.js')
            r=subprocess.run([sys.executable,'-B','pixel.py'],cwd=w,text=True,capture_output=True,env={**env,**kw},timeout=65)
            if r.stderr:print(r.stderr[-600:],flush=True)
            print(r.stdout[-280:],flush=True)
            return r.stdout
    assert 'Smoke only' in job(SMOL_PROBE='1')
    lock=(out/'locked.json').read_bytes()
    assert read(out/'locked.json')['payload']['lowering']['releases']==[[0,0,page]]
    assert (h/'calls').read_text().splitlines()==['22 trace','22 auto','22 apply']
    assert 'CHECKPOINT 1 / 12' in job(SMOL_BLOCKS='1')
    assert 'Locked True' in job(SMOL_STATUS='1')
    (h/'widen').touch()
    assert 'mask changed' in job()
    (h/'widen').unlink()
    assert 'CHECKPOINT 2 / 12' in job(SMOL_BLOCKS='1')
    first=out/'group-01.json'
    old=first.read_bytes()
    body=read(first)
    body['payload']['samples'][0]['peak_kib']=3
    first.write_text(json.dumps(body))
    assert 'digest mismatch' in job()
    first.write_bytes(old)
    assert 'strict warm pass' in job()
    results=read(out/'result.json')
    assert results['stats']['pass_warm'] and not results['stats']['pass_with_startup']
    assert len(results['groups'])==12 and results['stats']['peak_saved_mib']['mean']==131
    assert lock==(out/'locked.json').read_bytes()
    raw=(h/'calls').read_bytes()
    assert 'strict warm pass' in job() and (h/'calls').read_bytes()==raw
    (h/'mismatch').touch()
    assert 'Decision blocked' in job(SMOL_SERIES='error')
    assert 'Previous output mismatch' in job(SMOL_SERIES='error')
    (h/'mismatch').unlink()
    (h/'change').touch()
    assert 'transfer trace changed' in job(SMOL_SERIES='wrong')
    (h/'change').unlink()
    (h/'none').touch()
    assert 'Keep default' in job(SMOL_SERIES='flat')
    print('PASS synthetic integration, including source bindings, lock, restart, interruption, 48 workers, replay mismatch, digest, abstention')
