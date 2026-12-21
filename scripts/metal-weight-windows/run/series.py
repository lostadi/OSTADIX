"""Metal-only, one fresh worker per arm. Run from a private experiment directory."""
from pathlib import Path
import ctypes as ct,os,sys,subprocess as sp,shutil,time,hashlib,json,fcntl,argparse,signal
from download import stem,pins
from compare import compare,report
G=1<<30
root=Path.cwd()
planner=root/'src/target/debug/examples/hgraph_weight_plan'
worker=root/'gpu_worker'
meter=root/'mac_meter'
prompt='[INST] What is the capital of France? [/INST]'

def need(ok,why):
    if not ok: raise RuntimeError(why)

def dump(p,v):
    tmp=p.with_suffix('.tmp')
    tmp.write_text(json.dumps(v,allow_nan=False)+'\n')
    tmp.replace(p)

def status(*values):
    print(time.strftime('%F %T'),*values,flush=True)

def hashfile(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def one(files,pid=0):
    return json.loads(sp.check_output([meter,str(pid),'0',*files],timeout=120))

def idle():
    return sp.run(['pgrep','-x','llama-completion|llama-cli|llama-bench|gpu_worker'],capture_output=True).returncode==1

def on_power():
    return 'AC Power' in sp.check_output(['pmset','-g','batt'],text=True).splitlines()[0]

def identity(files):
    return [(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns) for s in (f.stat() for f in files)]

def reset(files):
    # The files are private to this run. Never purge the system file cache.
    lib=ct.CDLL(None,use_errno=True)
    lib.mmap.restype=ct.c_void_p
    invalid=ct.c_void_p(-1).value
    for p in files:
        need(not p.is_symlink() and p.is_file() and p.stat().st_uid==os.geteuid(),'model ownership')
        other=sp.run(['lsof','-nP',p],capture_output=True,timeout=60)
        need(other.returncode==1 and not other.stdout,'checkpoint busy')
        with p.open('rb') as f:
            size=p.stat().st_size
            addr=lib.mmap(None,ct.c_size_t(size),1,1,f.fileno(),0)
            need(addr and addr!=invalid,'mapping')
            try:
                for off in range(0,size,256<<20):
                    n=min(size-off,256<<20)
                    need(lib.msync(ct.c_void_p(addr+off),ct.c_size_t(n),18)==0,'msync failed')
            finally:lib.munmap(ct.c_void_p(addr),ct.c_size_t(size))

def gate(files):
    t=time.monotonic()
    while time.monotonic()-t<5400:
        s=one([])
        if (len(files)==1 or idle()) and s['pressure']==1 and on_power() and shutil.disk_usage(root).free>=3*G and s['wired']<12*G:
            return
        status('waiting for AC, quiet model workers, space and normal pressure',s['pressure'],s['wired'])
        time.sleep(30)
    raise RuntimeError('machine remained busy or low on resources')

def trial(out,mode,pair,order,args,files,ids,hashes):
    status('preparing',pair,mode)
    gate(files)
    need(identity(files)==ids,'changed checkpoint')
    reset(files)
    before=one(files)
    need(before['model_cached'] is not None and before['model_cached']<=4<<20,'failed cold reset')
    need(before['pressure']==1,'pressure')
    path=out/f'{pair:02d}-{mode}'
    path.mkdir()
    build=hashlib.sha256(''.join(hashfile(p) for p in (planner,worker,meter)).encode()).hexdigest()
    group=(16 if args.smoke else 512)<<20
    keep=args.keep_gib*G
    command=[worker,mode,planner,str(keep),str(group),'8',str(args.steps),prompt,*files]
    samples=[]
    t=time.monotonic()
    status('begin',pair,mode,'before',before['model_cached'])
    with (path/'steps.jsonl').open('w') as so,(path/'log').open('w') as err,(path/'meter.jsonl').open('w') as m:
        # The monitor runs independently of worker scheduling and sees the
        # unprivileged host, I/O and private checkpoint mappings.
        w=sp.Popen(command,cwd=path,stdout=so,stderr=err,start_new_session=True,env={**os.environ,**({} if args.smoke else {"OW_FINAL_PROBE":"1"})})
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
                need(time.monotonic()-t < args.steps*3600+600,'timeout')
                if time.monotonic()-last>30:
                    last=time.monotonic()
                    need(shutil.disk_usage(root).free>=2*G and on_power(),'disk or AC guard')
                    need(all(f.exists() for f in files),'disk gone')
                    status(mode,'elapsed',round(last-t),'read GiB',round(s['read_bytes']/G,2),'footprint MiB',round(s['phys_footprint']/2**20))
                if w.poll() is not None:break
            need(w.wait(timeout=10)==0,'worker failed')
        finally:
            if w.poll() is None:
                os.killpg(w.pid,signal.SIGTERM)
                try:w.wait(timeout=10)
                except sp.TimeoutExpired:
                    os.killpg(w.pid,signal.SIGKILL);w.wait()
            if watch is not None and watch.poll() is None:
                watch.terminate();watch.wait()
    after=one(files)
    need(identity(files)==ids,'model changed')
    raw=[json.loads(s) for s in (path/'steps.jsonl').read_text().splitlines()]
    header=raw[0];steps=raw[1:]
    need(len(steps)==args.steps,'step count')
    log=(path/'log').read_text()
    layers=header['layers']+1
    need('Apple M1 Max' in log and f'offloaded {layers}/{layers} layers to GPU' in log,'GPU placement')
    if not args.smoke:
        need((header['params'],header['layers'],header['vocab'])==(122610069504,88,32768),'wrong model')
    n=header['vocab']*4
    scores=(path/'scores.bin').read_bytes()
    need(len(scores)==n*len(steps),'logit count')
    prev={'timed_checks':0,'metal_bytes':0,'cuts':0}
    for s in steps:
        need(s['timed_checks']>prev['timed_checks'] and s['metal_bytes']-prev['metal_bytes']>0.95*sum(f.stat().st_size for f in files),'incomplete Metal evaluation')
        need((s['cuts']>prev['cuts'])==(mode=='scheduled'),'release activation')
        prev=s
    record=dict(mode=mode,pair=pair,order=order,shape=[512,64,8],model_sha=hashes,build_sha=build,
        prompt=prompt,header=header,tokens=[s['token'] for s in steps],
        hashes=[hashlib.sha256(scores[i:i+n]).hexdigest() for i in range(0,len(scores),n)],
        seconds=[s['sec'] for s in steps],before=before,samples=samples,after=after,
        cuts=steps[-1]['cuts'],keep_gib=args.keep_gib,ok=True,steps=steps,
        elapsed=time.monotonic()-t,placement='Metal',staging='matched HGraph fences',group_bytes=group)
    dump(path/'record.json',record)
    status('completed',pair,mode,record['seconds'],record['tokens'],len(samples))
    return record

def main():
    p=argparse.ArgumentParser()
    p.add_argument('models',type=Path)
    p.add_argument('output',type=Path)
    p.add_argument('--pairs',type=int,default=1)
    p.add_argument('--steps',type=int,default=2)
    p.add_argument('--keep-gib',type=int,default=32)
    p.add_argument('--smoke',action='store_true')
    args=p.parse_args()
    need(1<=args.pairs<=12 and 2<=args.steps<=128 and 0<=args.keep_gib<65,'parameters')
    lock=open(root/'series.lock','a')
    fcntl.flock(lock,fcntl.LOCK_NB|fcntl.LOCK_EX)
    folder=args.models.resolve(strict=True)
    if args.smoke:
        files=[folder/'tiny.gguf'];args.keep_gib=0
        hashes=['5a1395716f7913741cc51d98581b9b1228d80987a9f7d3664106742eb06bba83']
    else:
        files=[folder/f'{stem}-{i:05d}-of-00002.gguf' for i in (1,2)]
        hashes=[pin[1] for pin in pins]
        need([x.stat().st_size for x in files]==[pin[0] for pin in pins],'wrong split sizes')
    ids=identity(files)
    status('verifying on-disk sha256')
    need([hashfile(f) for f in files]==hashes and identity(files)==ids,'digest mismatch')
    status('verified',hashes)
    out=args.output.resolve()
    out.mkdir()
    records=[]
    for pair in range(args.pairs):
        batch=[]
        for order,mode in enumerate(('direct','scheduled')[::1 if pair%2==0 else -1]):
            batch.append(trial(out,mode,pair,order,args,files,ids,hashes))
        for k in ('tokens','hashes','build_sha'):
            need(batch[0][k]==batch[1][k],'pair mismatch '+k)
        if args.smoke:
            status('matched Metal smoke',batch[0]['tokens'],batch[0]['hashes'])
        else:
            records.extend(batch)
            result=compare(records)
            dump(out/'summary.json',result)
            report(result)
    status('series finished')
if __name__=='__main__':main()
