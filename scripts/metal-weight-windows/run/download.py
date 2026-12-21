import concurrent.futures,hashlib,os,shutil,time,urllib.request
from pathlib import Path
repo = 'bartowski/Mistral-Large-Instruct-2407-GGUF'
rev = '948e70cf583002c3b3218d88be46fcb960b7d661'
stem = 'Mistral-Large-Instruct-2407-Q4_K_M'
pins = [(39965180608,'fbb8f14d7af39355c93ec98001cbde60f63ad2396331f240e6daaeef65c44d92'),(33254446272,'0b4558293226dd4e24a1d757c8f174fb245f582c2d3d891062b6c852bb7c8de5')]
def fetch(i):
    n,sha=pins[i-1]
    dst=Path(f'{stem}-{i:05d}-of-00002.gguf')
    part=Path(str(dst)+'.part')
    url=f'https://huggingface.co/{repo}/resolve/{rev}/{stem}/{dst}'
    h=hashlib.sha256()
    if dst.exists() or part.exists():
        with (dst if dst.exists() else part).open('rb') as f:
            for b in iter(lambda:f.read(4*2**20),b''): h.update(b)
        if dst.exists():
            if dst.stat().st_size!=n or h.hexdigest()!=sha:raise ValueError('bad target')
            return
    start=time.monotonic()
    for t in range(12):
        pos=part.stat().st_size if part.exists() else 0
        if pos==n:break
        if pos>n or shutil.disk_usage('.').free<n-pos+10*2**30:raise RuntimeError('size or space')
        try:
            req=urllib.request.Request(url,headers={'Range':f'bytes={pos}-','Accept-Encoding':'identity'})
            with urllib.request.urlopen(req,timeout=65) as resp:
                if not ((not pos and resp.status==200) or (resp.status==206 and resp.headers.get('Content-Range','').startswith(f'bytes {pos}-'))): raise ValueError('range')
                last=0
                with part.open('ab') as f:
                    while pos<n:
                        b=resp.read(min(n-pos,2**21))
                        if not b:break
                        if f.write(b)!=len(b): raise RuntimeError('short write')
                        h.update(b)
                        pos+=len(b)
                        if time.monotonic()-last>15:
                            last=time.monotonic()
                            print(i,round(last-start,2),pos,n,flush=True)
                    f.flush()
                    os.fsync(f.fileno())
        except (OSError,ValueError) as e:
            if isinstance(e,OSError) and e.errno is not None:raise
            print(i,type(e).__name__,getattr(e,'code',''),flush=True)
            time.sleep(min(t*2+1,30))
    if part.stat().st_size!=n or h.hexdigest()!=sha or dst.exists():raise ValueError('incomplete or digest mismatch')
    part.rename(dst)
    print('verified',i,n,sha,flush=True)
if __name__=='__main__':
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as p:list(p.map(fetch,[1,2]))
