"""Fresh worker per prediction sequence. Automatic planning has no retention parameter."""
from pathlib import Path
import argparse, ctypes as ct, fcntl, hashlib, itertools, json, math, os, signal
import shutil, statistics, subprocess as sp, time
from series import (root, worker, planner, meter, G, need, dump, status, hashfile,
                    one, on_power, identity, reset, gate, prompt, pins, stem)
from verify_auto import audit_arm, PILOT

auto = planner.with_name('hgraph_auto_plan')
orders = list(itertools.permutations(('direct','legacy','auto')))
# Reverse each pair of orders, balancing both adjacency and position across a full block.
orders = [orders[i] for i in (0,5,2,4,1,3)]
def read(path):
    return json.loads(path.read_text())

def build():
    return hashlib.sha256(''.join(map(hashfile,(worker,planner,auto,meter))).encode()).hexdigest()

def hot_probe(path):
    """Warm pread cost into an already touched buffer. Excluded from all trials."""
    block=2<<20
    libc=ct.CDLL(None,use_errno=True)
    libc.pread.argtypes=(ct.c_int,ct.c_void_p,ct.c_size_t,ct.c_int64)
    libc.pread.restype=ct.c_ssize_t
    buf=ct.create_string_buffer(block)
    count=min(64,path.stat().st_size//block)
    need(count>0,'probe file')
    times=[]
    with path.open('rb') as f:
        for _ in range(6):
            start=time.monotonic_ns()
            for j in range(count):
                need(libc.pread(f.fileno(),buf,block,j*block)==block,'short read')
            times.append(time.monotonic_ns()-start)
    return dict(size=count*block,prime_ns=times[0],times_ns=times[1:])

def profile(direct, incumbent, probe, layout):
    """Translate reference timings into observations only. HGraph owns the inverse."""
    ref=incumbent['steps'][1:]
    cold=direct['steps'][1:]
    def ns(x):return round(x*1e9)
    # Non-read overhead includes the direct path's matched barriers.
    residual=[ns(i['sec'])-i['read_ns'] for i in cold]
    need(min(residual)>=0,'read timer exceeds elapsed')
    # Use the measured incremental retirement cost as an estimate for the next pass.
    def sync(r):
        return (r['steps'][-1]['sync_s']-r['steps'][0]['sync_s'])/(len(r['steps'])-1)
    overhead=max(0,ns(sync(incumbent)-sync(direct)))
    # Screen for non-cache demand during calibration, including the observed staging buffers.
    live=max(max(0,m['ram']-m['free']-m['external']) for r in (direct,incumbent) for m in r['samples'])
    return dict(layout_sha256=layout,deadline_ns=ns(statistics.mean(s['sec'] for s in ref)),
        cold_read_ns=round(statistics.mean(s['read_ns'] for s in cold)),
        nonread_ns=round(statistics.mean(residual)),release_ns=overhead,
        hot_probe_ns=statistics.median(probe['times_ns']),hot_probe_bytes=probe['size'],
        ram_bytes=direct['before']['ram'],non_model_bytes=live)

def layout_id(trace):
    obj=read(trace)
    obj.pop('keep_bytes',None)
    return sp.check_output([auto,'layout'],input=json.dumps(obj).encode()).decode().strip()

def trial(out, name, mode, pair, order, args, files, ids, hashes, prior, signature):
    path=out/name
    gate(files)
    need(identity(files)==ids and build()==signature,'changed input or executable')
    reset(files)
    before=one(files)
    need(before['model_cached'] is not None and before['model_cached']<=4<<20 and before['pressure']==1,'cold reset or pressure')
    path.mkdir()
    group=(16 if args.smoke else 512)<<20
    env=dict(os.environ,OW_FINAL_PROBE='1')
    env.pop('OW_PROFILE',None)
    if mode=='auto':
        command=[worker,'auto',auto,'infer']
        env['OW_PROFILE']=str(out/'profile.json')
    elif mode=='legacy':
        command=[worker,'scheduled',planner,str(prior)]
    else:
        need(mode=='direct','unknown mode')
        command=[worker,'direct',planner,'0']
    command.extend([str(group),'8',str(args.steps),prompt,*files])
    samples=[]
    start=time.monotonic()
    status('begin',name,'cache',before['model_cached'])
    with (path/'steps.jsonl').open('x') as so,(path/'log').open('x') as err,(path/'meter.jsonl').open('x') as m:
        w=sp.Popen(command,cwd=path,stdout=so,stderr=err,start_new_session=True,env=env)
        watch=None
        try:
            watch=sp.Popen([meter,str(w.pid),'20' if args.smoke else '500',*files],stdout=sp.PIPE,text=True)
            last=0
            for line in watch.stdout:
                s=json.loads(line)
                samples.append(s);m.write(line);m.flush()
                need(s['pressure']==1 and s['swap_used']-before['swap_used']<G and
                     (s['swapouts']-before['swapouts'])*s['page_size']<G and
                     s['phys_footprint']<8*G and s['wired']<before['wired']+10*G,'pressure, swap or footprint guard')
                need(time.monotonic()-start < args.steps*3600+600,'timeout')
                if time.monotonic()-last>20:
                    last=time.monotonic()
                    need(shutil.disk_usage(root).free>=3*G and on_power(),'disk or AC guard')
                    need(identity(files)==ids,'checkpoint changed')
                    status(name,'elapsed',round(last-start),'read GiB',round(s['read_bytes']/G,2))
                if w.poll() is not None:break
            need(w.wait(timeout=10)==0,'worker failed, see '+str(path/'log'))
        finally:
            if w.poll() is None:
                os.killpg(w.pid,signal.SIGTERM)
                try:w.wait(timeout=10)
                except sp.TimeoutExpired:
                    os.killpg(w.pid,signal.SIGKILL);w.wait()
            if watch is not None and watch.poll() is None:
                watch.terminate();watch.wait()
    after=one(files)
    need(identity(files)==ids and build()==signature,'changed checkpoint or tool')
    raw=[json.loads(s) for s in (path/'steps.jsonl').read_text().splitlines()]
    header=raw[0];steps=raw[1:]
    need(len(steps)==args.steps,'step count')
    log=(path/'log').read_text()
    layers=header['layers']+1
    need('MTL0 (Apple M1 Max)' in log and f'offloaded {layers}/{layers} layers to GPU' in log,'GPU placement')
    n=header['vocab']*4
    scores=(path/'scores.bin').read_bytes()
    need(len(scores)==n*len(steps),'logit count')
    record=dict(mode=mode,pair=pair,order=order,shape=[512,64,8],model_sha=hashes,build_sha=signature,
        prompt=prompt,header=header,tokens=[s['token'] for s in steps],
        hashes=[hashlib.sha256(scores[i:i+n]).hexdigest() for i in range(0,len(scores),n)],
        seconds=[s['sec'] for s in steps],before=before,samples=samples,after=after,
        cuts=steps[-1]['cuts'],ok=True,steps=steps,
        elapsed=time.monotonic()-start,placement='Metal',staging='matched HGraph fences',group_bytes=group)
    dump(path/'record.json',record)
    status('completed',name,record['seconds'],record['tokens'],'cache GiB',round(max(s['model_cached'] or 0 for s in samples)/G,3))
    return record

def main():
    p=argparse.ArgumentParser()
    p.add_argument('models',type=Path)
    p.add_argument('output',type=Path)
    p.add_argument('--reference-trace',type=Path,help='legacy benchmark only')
    p.add_argument('--blocks',type=int,default=6)
    p.add_argument('--steps',type=int,default=3)
    p.add_argument('--smoke',action='store_true')
    args=p.parse_args()
    need(1<=args.blocks<=24 and 2<=args.steps<=128,'parameters')
    os.umask(0o077)
    lock=open(root/'series.lock','a')
    fcntl.flock(lock,fcntl.LOCK_NB|fcntl.LOCK_EX)
    folder=args.models.resolve(strict=True)
    if args.smoke:
        files=[folder/'tiny.gguf']
        hashes=['5a1395716f7913741cc51d98581b9b1228d80987a9f7d3664106742eb06bba83']
        prior=0
    else:
        files=[folder/f'{stem}-{i:05d}-of-00002.gguf' for i in (1,2)]
        hashes=[pin[1] for pin in pins]
        need([x.stat().st_size for x in files]==[pin[0] for pin in pins],'wrong split sizes')
        ref=read(args.reference_trace)
        prior=ref['keep_bytes']
        need(ref['shard_bytes']==[f.stat().st_size for f in files] and 0<prior<sum(ref['shard_bytes']),'reference')
    gate(files)
    ids=identity(files)
    status('checking model digests')
    need([hashfile(f) for f in files]==hashes and identity(files)==ids,'digest mismatch')
    out=args.output.resolve()
    out.mkdir()
    signature=build()
    probe=hot_probe(files[0])
    dump(out/'probe.json',probe)
    dump(out/'protocol.json',dict(steps=args.steps,blocks=args.blocks,orders=orders,smoke=args.smoke,
        model_sha=hashes,build_sha=signature,legacy_keep_bytes=prior,internal=folder.stat().st_dev==root.stat().st_dev,
        macos=sp.check_output(['sw_vers','-productVersion'],text=True).strip()))
    common={}
    def get(name,mode,pair,order):
        r=trial(out,name,mode,pair,order,args,files,ids,hashes,prior,signature)
        if not args.smoke:
            result=audit_arm(out/name,common,read(out/'profile.json') if mode=='auto' else None)
            need(result['pilot_prefix_matches'] and r['hashes'][:2]==PILOT,'pilot score mismatch')
            if mode=='legacy':need(set(result['plan_keep_bytes'])=={prior},'legacy policy changed')
            if mode=='direct':need(set(result['plan_keep_bytes'])=={0},'control trace mismatch')
        return r
    d=get('cal-direct','direct',-1,0)
    l=get('cal-legacy','legacy',-1,1)
    need(d['hashes']==l['hashes'] and d['tokens']==l['tokens'],'calibration mismatch')
    layouts={layout_id(out/a/(str(s)+'.json')) for a in ('cal-direct','cal-legacy') for s in range(1,args.steps+1)}
    need(len(layouts)==1,'not a repeated reader graph')
    pr=profile(d,l,probe,layouts.pop())
    if args.smoke:
        # A tiny checkpoint fits in file cache. Only exercise the protocol here.
        pr.update(nonread_ns=0,release_ns=0,deadline_ns=50_000_000,cold_read_ns=100_000_000,hot_probe_bytes=G,hot_probe_ns=1_000_000)
    dump(out/'profile.json',pr)
    status('observations fixed',pr)
    for b in range(args.blocks):
        for order,mode in enumerate(orders[b%6]):
            need(read(out/'profile.json')==pr,'profile changed')
            r=get(f'{b:02d}-{mode}',mode,b,order)
            need(r['tokens']==d['tokens'] and r['hashes']==d['hashes'],'score mismatch')
            if mode=='auto':
                status('retained bytes per step',[read(out/f'{b:02d}-auto'/(str(j+1)+'.decision.json'))['keep_bytes'] for j in range(args.steps)])
    status('all arms finished')
if __name__=='__main__':main()
