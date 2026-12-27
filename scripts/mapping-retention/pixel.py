import datetime
import fcntl
import hashlib
import math
import json
import os
from pathlib import Path
import random
import re
import subprocess
import tempfile
import time
from get_model import verify,model_name,digest as model_digest
from verdict import analyze, show
import shutil

CALIBRATION=("<|im_start|>user\nWhat does a rain gauge measure and where would you place one?"
             "<|im_end|>\n<|im_start|>assistant\n")

def design():
    # Four waves. Each prompt has two ABBA and two BAAB groups.
    rng=random.Random(2106128)
    sequences=[]
    for j in range(3):
        starts=[True,False,True,False]
        rng.shuffle(starts)
        sequences.append(starts)
    groups=[]
    for i in range(4):
        prompts=list(range(3))
        rng.shuffle(prompts)
        for j in prompts:
            a,b=('auto','candidate') if sequences[j][i] else ('candidate','auto')
            groups.append(dict(prompt_id=j,order=[a,b,b,a]))
    return groups

root = Path(__file__).resolve().parent
lab = Path(os.environ.get('SMOL_LAB', Path.home() / 'OSTADIX-SmolLab')).expanduser().resolve()
worker=root/'worker'
model=lab/model_name
def check(ok,reason):
    if not ok: raise ValueError(reason)

def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1048576),b""):h.update(block)
    return h.hexdigest()

android = Path('/system/bin/getprop').exists() or hasattr(__import__('sys'),'getandroidapilevel')

class PlacementError(Exception):
    pass

def log(name, **record):
    with (root/name).open('a') as f:
        f.write(json.dumps(dict(time=time.time(), **record),allow_nan=False)+'\n')

def cpuset(pid):
    try:
        return Path('/proc',str(pid),'cpuset').read_text().strip()[:80]
    except OSError:
        return '?'

def placement_error(cpu, stage, pid=0, mask=None, seen=0, detail=''):
    if mask is None:
        try: mask = sorted(os.sched_getaffinity(pid))
        except OSError: mask = None
    return PlacementError(f'{stage} target={cpu} mask={mask} worker_set={cpuset(pid or "self")} '
                          f'parent={sorted(os.sched_getaffinity(0))} parent_set={cpuset("self")} '
                          f'good_samples={seen} {detail}'.rstrip())

def thermal(stage, start=False):
    if not android: return
    p = subprocess.run(['/system/bin/dumpsys','-t','2','thermalservice'],capture_output=True,
                       text=True,timeout=5)
    live = p.stdout.split('Current temperatures from HAL:')[-1]
    temp = re.findall(r'mValue=([-+.0-9]+),\s*mType=0,\s*mName=([^,}]+),\s*mStatus=(\d+)',live)
    cpus = [(float(x),name,int(state)) for x,name,state in temp if 1<float(x)<150]
    check(p.returncode==0 and cpus,'No valid CPU reading from Android thermalservice.')
    peak,name,_ = max(cpus)
    status = max([k for t,n,k in cpus]+[int(x) for x in re.findall(r'Thermal Status:\s*(\d+)',p.stdout)])
    log('thermal.jsonl',stage=stage,peak_C=peak,sensor=name,status=status)
    limit,level = (75,2) if start else (90,3)
    check(peak<limit and status<level, f'Thermal stop at {stage}, {name} {peak:.1f} C, status {status}. Let the phone cool.')

def attach(proc,cpu):
    # This binary reads stdin to EOF before calling llama_backend_init().
    # While still idle it may have inherited a broad mask. Never expand it.
    pid=proc.pid
    initial=sorted(os.sched_getaffinity(pid))
    if cpu not in initial:
        raise placement_error(cpu,'worker excluded before input',pid,initial)
    for i in range(3):
        allowed=os.sched_getaffinity(pid)
        if cpu not in allowed:
            raise placement_error(cpu,'worker excluded before input',pid,sorted(allowed))
        if allowed!={cpu}:
            try: os.sched_setaffinity(pid,{cpu})
            except OSError as e:
                if e.errno==22:
                    raise placement_error(cpu,'pin failed before input',pid,detail=str(e))
                raise
        time.sleep(0.012)
        mask=os.sched_getaffinity(pid)
        if mask=={cpu}:
            return initial,i+1
    raise placement_error(cpu,'unstable before input',pid,sorted(mask))

def measure(prompt,item,pl,generate,cpu):
    if cpu not in os.sched_getaffinity(0):
        raise placement_error(cpu,'controller excludes requested core')
    with tempfile.TemporaryDirectory(dir=root) as td:
        scores=Path(td)/'scores'
        argv=[str(worker),str(model),'1',*map(str,pl['shape']),
              str(generate),str(scores),pl['load']]
        start=time.monotonic()
        seen=0
        with subprocess.Popen(argv,cwd=root,text=True,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                initial,attempts=attach(proc,cpu)
                worker_group=cpuset(proc.pid)
                parent_group=cpuset("self")
                launched=time.monotonic()
                payload=prompt
                while True:
                    try:
                        stdout,stderr=proc.communicate(payload,timeout=0.064)
                        break
                    except subprocess.TimeoutExpired:
                        payload=None
                        if proc.poll() is not None:
                            stdout,stderr=proc.communicate()
                            break
                        check(time.monotonic()-launched<120,'worker timeout')
                        try: mask=os.sched_getaffinity(proc.pid)
                        except ProcessLookupError: continue
                        if mask!={cpu}:
                            raise placement_error(cpu,'worker mask changed after input',proc.pid,
                                  sorted(mask),seen,'at %.1f ms, start worker_set=%s parent_set=%s initial_mask=%s'%(
                                      (time.monotonic()-launched)*1000,worker_group,parent_group,initial))
                        group=cpuset(proc.pid)
                        if group!='?' and group!=worker_group:
                            raise placement_error(cpu,'worker cpuset changed from '+worker_group,proc.pid,sorted(mask),seen)
                        seen+=1
            except BaseException:
                if proc.poll() is None: proc.kill()
                proc.wait()
                raise
        elapsed=(time.monotonic()-start)*1000
        check(proc.returncode==0,'worker exit '+str(proc.returncode)+' '+stderr[-400:])
        check(seen>0,'worker completed without an in-run affinity sample')
        r=json.loads(stdout)
        check(r['threads']==1 and r['prompt']==item['prompt'] and r['steps']==generate-1
              and len(r['tokens'])==generate and r['actual_shape'][0]==pl['shape'][0]
              and min(r['actual_shape'][1:])>=item['prompt'],'bad native shape')
        check(r['loader']==pl['load'],'loader mismatch')
        check(scores.stat().st_size==generate*item['vocab']*4,'score length')
        r.update(requested=pl['shape'],loader=pl['load'],cpu=cpu,initial_mask=initial,worker_set=worker_group,parent_set=parent_group,pin_before_input=[cpu],pin_tries=attempts,
                 sampled_masks=seen,logit_sha256=sha(scores),process_ms=elapsed,
                 pre_input_ms=1000*(launched-start),buffers=[x for x in stderr.splitlines() if 'buffer size =' in x])
        return r


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def read(path):
    return json.loads(path.read_text())

def encoded(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()

def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()

def commit(path,obj):
    # A partial write cannot replace the preceding set of completed blocks.
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as tmp:
        json.dump(obj,tmp,allow_nan=False,indent=2)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name,path)

def domain():
    try:
        return Path('/proc/self/attr/current').read_text().strip().rstrip(chr(0))
    except OSError:
        return '?'

def context():
    return dict(uid=os.getuid(),domain=domain(),cpuset=cpuset('self'),
                allowed=sorted(os.sched_getaffinity(0)),kernel=os.uname().release,
                machine=os.uname().machine)

def ensure_context(expected):
    seen=context()
    if seen!=expected:
        raise PlacementError(f'Controller context changed, cpuset {expected["cpuset"]} -> {seen["cpuset"]}, '
                             f'mask {expected["allowed"]} -> {seen["allowed"]}. Resume in the original context.')

def reference(s):
    return (s['logit_sha256'],s['tokens'])

def build():
    ll=Path(os.getenv('LLAMA_ROOT',Path.home()/'ostadix-voice/runtime/llama-cpp')).expanduser().resolve()
    libs=[ll/'build'/f for f in ('src/libllama.a','ggml/src/libggml.a','ggml/src/libggml-cpu.a','ggml/src/libggml-base.a')]
    inc=[ll/'include/llama.h',ll/'ggml/include/ggml.h',ll/'ggml/include/ggml-backend.h']
    for p in libs+inc:
        check(p.is_file(),f'Missing {p}. Point LLAMA_ROOT at the existing SmolLab llama-cpp tree.')
    hashes={p.name:sha(p) for p in libs+inc}
    if android:
        for k,v in read(root/'identity.json')['pixel'].items():
            check(hashes[k]==v,'Pixel SmolLab build has changed at '+k+'. Keep the original libraries for this test.')
    cxx=shutil.which('clang++')
    check(cxx,'Need clang++ from the local SmolLab build.')
    args=[cxx,'-std=c++17','-O3','-DNDEBUG','-I'+str(ll/'include'),'-I'+str(ll/'ggml/include'),
          'worker.cpp','-Wl,--wrap=ggml_backend_tensor_set','-Wl,--wrap=ggml_backend_tensor_alloc',
          '-Wl,--start-group',*map(str,libs),'-Wl,--end-group','-ldl','-lm','-pthread','-o','worker']
    p=subprocess.run(args,cwd=root,text=True,capture_output=True,timeout=120)
    check(p.returncode==0,'Worker build failed. '+p.stderr[-550:])
    return dict(inputs=hashes,worker_sha256=sha(worker),args=args,
                compiler=subprocess.check_output([cxx,'--version'],text=True).splitlines()[0])

def metadata(text):
    p=subprocess.run([str(worker),str(model)],input=text,capture_output=True,text=True,timeout=35)
    check(p.returncode==0,'metadata failure '+p.stderr[-220:])
    v=json.loads(p.stdout)
    check(v['defaults']==[512,2048,512,0] and v['vocab']==49152 and 0<v['prompt']<=480,
          'unexpected vocabulary, prompt length or context defaults')
    return v

def compilation():
    plan=read(root/'mapping.json')
    check(plan['schema']=='ostadix.mapping-retention/v1' and
          plan['backend']=='llama.cpp-gguf-sync-v1','wrong compiler profile')
    for field,name in (('source_sha256','Generate.O'),('worker_source_sha256','worker.cpp'),
                       ('header_sha256','page_hint.h'),('prompts_sha256','prompts.json')):
        check(plan[field]==sha(root/name),'Source identity mismatch '+name)
    check(plan['model_sha256']==model_digest and plan['file_bytes']==model.stat().st_size and
          plan['generate']==32,'model or generation configuration mismatch')
    wasm=bytes.fromhex(plan['wasm_hex'])
    check(wasm.startswith(b'\x00asm') and hashlib.sha256(wasm).hexdigest()==plan['pass_sha256'],
          'invalid compiler pass')
    check(shutil.which('node'),'Node.js is required for the compiler pass')
    return plan

def package_spec(cpu,prompts):
    check(model.is_file(),'Expected existing local SmolLM2-135M-Instruct-Q8_0.gguf under '+str(lab))
    check(cpu in os.sched_getaffinity(0),'Selected CPU excluded, allowed '+str(sorted(os.sched_getaffinity(0))))
    thermal('start',True)
    ctx=context()
    plan=compilation()
    verify(model)
    info=build()
    meta=list(map(metadata,prompts))
    check([x['prompt'] for x in meta[:3]]==[38,119,291] and len(set(prompts))==4,'unexpected prompt set')
    keys=('prompt','window','vocab','layers','width','heads','kv_heads','defaults')
    check(len(plan['observed'])==3 and
          all(expected[k]==actual[k] for expected,actual in zip(plan['observed'],meta[:3]) for k in keys),
          'tokenizer or architecture changed since compilation')
    ensure_context(ctx)
    src={p.name:sha(p) for p in sorted(root.iterdir()) if p.suffix in ('.cpp','.h','.py','.js','.O') or p.name in ('identity.json','prompts.json','mapping.json')}
    return dict(schema='ostadix.smol.derive/v1',cpu=cpu,context=ctx,build=info,model_sha256=model_digest,
                sources=src,file_bytes=plan['file_bytes'],page_size=os.sysconf('SC_PAGE_SIZE'),
                pass_sha256=plan['pass_sha256'],meta=meta,design=design(),
                calibration=CALIBRATION,target_mib=130,latency_ceiling=1.0,steps=32,threads=1)

def validate_sample(s,item,mode,spec,locked=None):
    cpu=spec['cpu']
    check(s['loader']==mode and s['requested']==item['defaults'] and
          s['threads']==1 and s['actual_shape']==[512,512,512],'wrong loader or actual worker shape')
    check(s['cpu']==cpu and s['pin_before_input']==[cpu] and cpu in s['initial_mask']
          and s['sampled_masks']>0 and s['parent_set']==spec['context']['cpuset'],'incomplete pin evidence')
    check(s['prompt']==item['prompt'] and s['steps']==31 and s['initial_steps']==3 and
          len(s['tokens'])==32 and all(type(k) is int and 0<=k<item['vocab'] for k in s['tokens']) and
          re.fullmatch('[0-9a-f]{64}',s['logit_sha256']),'different task or missing score digest')
    events=s['events']
    check(s['page_size']==spec['page_size'] and s['advice_errors']==0,'wrong page size or advice failure')
    if mode=='auto':
        check(events==[],'unexpected activity in baseline')
    if mode=='trace':
        for kind,start,size in events:
            check(all(type(k) is int for k in (kind,start,size)) and kind in (1,2)
                  and start>=0 and size>0 and start+size<=spec['file_bytes'],'invalid mapping event')
    if mode=='apply':
        check(locked is not None and events==locked['events'],'transfer trace changed')
        releases=locked['lowering']['releases']
        check(s['advice_calls']==len(releases) and s['advice_kib']*1024==sum(r[2] for r in releases),
              'runtime did not execute the exact compiler plan')
    else:
        check(s['advice_calls']==s['advice_kib']==0,'unexpected advice')
    for k in ('prefill_ms','decode_ms','model_load_ms','setup_ms','initial_prefill_ms','initial_decode_ms',
              'peak_kib','rss_end_kib','anon_kib','file_kib','process_ms'):
        check(math.isfinite(s[k]) and s[k]>0,'invalid '+k)

def record(path,identity,body):
    commit(path,dict(binding=identity,sha256=digest(body),payload=body))

def recover(path,identity):
    x=read(path)
    check(x['binding']==identity and x['sha256']==digest(x['payload']),'checkpoint identity or digest mismatch '+path.name)
    return x['payload']

def run_one(spec,prompts,j,mode,stage,locked=None):
    ensure_context(spec['context'])
    thermal(stage)
    item=spec['meta'][j]
    s=measure(prompts[j],item,dict(shape=item['defaults'],load=mode),32,spec['cpu'])
    validate_sample(s,item,mode,spec,locked)
    ensure_context(spec['context'])
    thermal(stage+' done')
    return s

def same(out,j,s,refs):
    key=reference(s)
    if refs.setdefault(j,key)!=key:
        commit(out/'mismatch.json',dict(prompt_id=j,mode=s['loader'],expected=refs[j],observed=key))
        raise ValueError('Token IDs or full FP32 logits differ. Decision blocked.')


def lower(spec,events):
    # The compiler's portable Rust pass receives only facts. Benchmarks,
    # memory targets and latency thresholds stay out of the derivation.
    facts=dict(events=events,page_size=spec['page_size'],file_bytes=spec['file_bytes'])
    r=subprocess.run(['node',str(root/'compile.js')],cwd=root,input=encoded(facts),
                     capture_output=True,timeout=30)
    check(r.returncode==0,'Cannot lower trace. '+r.stderr.decode(errors='replace')[-480:])
    result=json.loads(r.stdout)
    check(result['core_sha256']==spec['pass_sha256'],'compiler pass identity changed')
    releases=result['releases']
    check(0<len(events)<=8192 and len(releases)<=65536 and len(events)*len(releases)<=16777216,
          'unsupported event or release count')
    page=spec['page_size']
    last=-1
    for index,off,length in releases:
        check(all(type(k) is int for k in (index,off,length)) and 0<=index<len(events)
              and index>=last and off>=0 and length>0 and off+length<=spec['file_bytes']
              and off%page==0 and length%page==0,'invalid compiler release')
        last=index
    return result

def manifest(spec,locked):
    events=locked['events']
    releases=locked['lowering']['releases']
    header=['OSTADIX1',spec['file_bytes'],spec['page_size'],len(events),len(releases)]
    return ''.join(' '.join(map(str,row))+'\n' for row in [header,*events,*releases])

def derive(out,spec,prompts):
    ident=digest(spec)
    tp=out/'trace.json'
    lp=out/'locked.json'
    sp=out/'smoke.json'
    if not tp.exists():
        check(not lp.exists(),'original trace missing')
        record(tp,ident,run_one(spec,prompts,3,'trace','observing mapped tensor transfers'))
    trace=recover(tp,ident)
    validate_sample(trace,spec['meta'][3],'trace',spec)
    events=trace['events']
    locked=dict(spec=ident,trace=digest(trace),events=events,lowering=lower(spec,events))
    if lp.exists():
        check(recover(lp,ident)==locked,'compiler result differs from original locked plan')
    else:
        check(not sp.exists() and not list(out.glob('group-*.json')),'original plan missing')
        record(lp,ident,locked)
    (root/'schedule.txt').write_text(manifest(spec,locked),encoding='ascii')
    for kind,lab in [(1,'Copied'),(2,'Borrowed')]:
        lengths=[length for k,off,length in events if k==kind]
        print('%-9s %4d transfers   %8.3f MiB'%(lab,len(lengths),sum(lengths)/2**20))
    releases=locked['lowering']['releases']
    print('Compiler derived %d releases at %d event boundaries, %.3f MiB in full pages.'%
          (len(releases),len({r[0] for r in releases}),sum(r[2] for r in releases)/2**20))
    print('Transfer totals can overlap. Released byte ranges do not measure saved RSS.')
    refs={3:reference(trace)}
    if not sp.exists():
        check(not list(out.glob('group-*.json')),'original verification pair missing')
        rows={}
        for mode in ('auto','apply'):
            rows[mode]=run_one(spec,prompts,3,mode,'checking '+mode,locked)
            same(out,3,rows[mode],refs)
        record(sp,digest(locked),rows)
    rows=recover(sp,digest(locked))
    for mode in ('auto','apply'):
        validate_sample(rows[mode],spec['meta'][3],mode,spec,locked)
        same(out,3,rows[mode],refs)
    a,b=rows['auto'],rows['apply']
    print('Smoke PASS. Exact transfer replay. Matching tokens and all FP32 score digests.')
    print('One pair, excluded from scoring. Peak RSS %.2f -> %.2f MiB, saved %+.2f MiB.'%
          (a['peak_kib']/1024,b['peak_kib']/1024,(a['peak_kib']-b['peak_kib'])/1024))
    return locked

def confirm(out,spec,prompts,locked,limit):
    mode='apply'
    if not locked['lowering']['releases']:
        print('Keep default. Compiler found no eligible full pages.')
        print('Held-out phase skipped. No performance claim.')
        return
    paths=sorted(out.glob('group-*.json'))
    check([x.name for x in paths]==[f'group-{n+1:02d}.json' for n in range(len(paths))] and len(paths)<=12,
          'missing or unexpected held-out group')
    check(len(paths)==12 or not (out/'result.json').exists(),'lost completed group')
    if os.getenv('SMOL_PROBE')=='1' and len(paths)<12:
        print('Smoke only. Compiler plan locked. Run without SMOL_PROBE for confirmation.')
        return
    old=len(paths)
    ident=digest(locked)
    groups=[]
    refs={}
    for i,item in enumerate(spec['design']):
        j=item['prompt_id']
        path=out/f'group-{i+1:02d}.json'
        if not path.exists():
            if i>=old+limit:break
            block=dict(**item,index=i,start=now(),session=root.name,samples=[])
            try:
                for name in item['order']:
                    load=mode if name=='candidate' else 'auto'
                    s=run_one(spec,prompts,j,load,f'confirmation {i+1} {name}',locked)
                    same(out,j,s,refs)
                    block['samples'].append(s)
                block['end']=now()
                record(path,ident,block)
            except (Exception,KeyboardInterrupt) as exc:
                commit(out/('discard-'+root.name+'.json'),dict(error=str(exc),partial=block))
                print('Interrupted group',i+1,'discarded.',i,'complete. Resume with the same command.')
                raise
        block=recover(path,ident)
        check(block['index']==i and block['prompt_id']==j and block['order']==item['order'] and
              len(block['samples'])==4,'incomplete or reordered group')
        for name,s in zip(item['order'],block['samples']):
            validate_sample(s,spec['meta'][j],mode if name=='candidate' else 'auto',spec,locked)
            same(out,j,s,refs)
        groups.append(block)
    if len(groups)<12:
        print('CHECKPOINT',len(groups),'/ 12 groups. Repeat the command to resume. No score.')
        return
    stats=analyze(groups)
    hist=read(root/'identity.json')['reference']
    matched=sum([refs[j][1],refs[j][0]]==hist[j] for j in range(3))
    print('Tokens and full FP32 score digests match by prompt in all 48 workers.')
    if android:print('Same outputs as earlier Pixel study',matched,'/ 3 prompts.')
    print('Complete groups across',len({g['session'] for g in groups}),'sessions. Discarded groups',
          len(list(out.glob('discard-*.json'))))
    if android and matched!=3:
        raise ValueError('Pixel baseline changed from SmolLab. Review before comparing.')
    result=dict(setup=spec,locked=locked,groups=groups,stats=stats,
                retain_for_warm=mode if stats['pass_warm'] else 'auto',
                retain_with_startup=mode if stats['pass_with_startup'] else 'auto')
    if (out/'result.json').exists():
        check(read(out/'result.json')==result,'saved result changed')
    else: commit(out/'result.json',result)
    show(stats)
    print('No device or runtime defaults were changed.')

def main():
    tag=os.getenv('SMOL_SERIES','main')
    check(re.fullmatch('[A-Za-z0-9_-]{1,40}',tag),'invalid SMOL_SERIES')
    cpu=int(os.getenv('SMOL_CPU','5'))
    out=root.parent/f'smol-derive-{tag}-cpu{cpu}'
    print('OSTADIX   SmolLM2 mapped tensor lifetimes   CPU',cpu)
    print('Evidence',out)
    if os.getenv('SMOL_STATUS')=='1':
        print('Locked',(out/'locked.json').exists(),'   group files',len(list(out.glob('group-*.json'))),'/ 12')
        print('Verified smoke file',(out/'smoke.json').exists(),'   completed report',(out/'result.json').exists(),'   mismatch',(out/'mismatch.json').exists())
        return
    if android:check(os.getuid()!=0,'Run as your Termux user.')
    limit=int(os.getenv('SMOL_BLOCKS','12'))
    check(1<=limit<=12,'SMOL_BLOCKS must be between 1 and 12')
    out.mkdir(mode=0o700,exist_ok=True)
    prompts=read(root/'prompts.json')+[CALIBRATION]
    with (out/'series.lock').open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        check(not (out/'mismatch.json').exists(),'Previous output mismatch. Review before starting a new series.')
        spec=package_spec(cpu,prompts)
        setup=out/'setup.json'
        if setup.exists():
            previous=read(setup)
            fields=[k for k in spec if spec[k]!=previous.get(k)]
            check(previous==spec,'Refusing to pool different '+', '.join(fields)+'. Resume in the original context or set a fresh SMOL_SERIES.')
        else:
            check(not list(out.glob('*.json')),'Original series metadata missing')
            commit(setup,spec)
        print('Verified GGUF and local worker build. Fixed default sizes, one thread, 32 tokens.')
        locked=derive(out,spec,prompts)
        confirm(out,spec,prompts,locked,limit)

if __name__=='__main__':
    try:main()
    except (Exception, KeyboardInterrupt) as exc:
        print('STOPPED without a score.',type(exc).__name__,str(exc)[:760])
        print('Session',root)
        raise SystemExit(1)
