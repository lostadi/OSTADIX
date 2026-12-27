"""Collect measurements, never a list of loader schedules. Run inside the private kit."""
import hashlib,json,os,subprocess,tempfile
from pathlib import Path
model_name='SmolLM2-1.7B-Instruct-Q8_0.gguf'
revision='1f03464768bfcc0319fc50da8ff5fb20b6417ba2'
digest='0c6e8955788b1253f418c354a4bdc4cf507b8cfe49c48bb10c7c58ae713cfa2a'
size=1820414944
url='https://huggingface.co/bartowski/SmolLM2-1.7B-Instruct-GGUF/resolve/'+revision+'/'+model_name

def sha(path):
    with open(path,'rb') as f:
        h=hashlib.sha256()
        while block:=f.read(2**20):h.update(block)
        return h.hexdigest()
def invoke(args,p):
    r=subprocess.run(['./worker',model_name,*map(str,args)],input=p,text=True,capture_output=True,timeout=180)
    if r.returncode: raise RuntimeError(r.stderr[:800])
    return json.loads(r.stdout),r.stderr
def write(name,record):
    Path(name).write_text(json.dumps(record,indent=2,allow_nan=False)+'\n')
if __name__=='__main__':
    os.chdir(Path(__file__).resolve().parent)
    if Path(model_name).stat().st_size!=size or sha(model_name)!=digest:raise RuntimeError('need verified Q8_0 GGUF')
    prompts=json.loads(Path('prompts.json').read_text())
    observed=[invoke([],p)[0] for p in prompts]
    print('GGUF',digest,observed,flush=True)
    calibration='<|im_start|>user\nWhat do the seasons have in common?<|im_end|>\n<|im_start|>assistant\n'
    with tempfile.TemporaryDirectory() as td:
        logits=Path(td)/'scores'
        row,log=invoke([1,*observed[0]['defaults'],4,logits,'watch',5],calibration)
        if row['affinity_checks']!=11 or row['cpu']!=5:raise RuntimeError('CPU')
        row['logit_sha256']=sha(logits)
    write('watch.json',dict(calibration=calibration,worker=row,buffers=log))
    print(log,row['peak_kib'],len(row['watch_trace']),row['watch_trace'][0],row['watch_trace'][-1],flush=True)
    facts=dict(backend='llama.cpp-f16-last-v1',model_sha256=digest,worker_sha256=sha('worker'),
         prompts_sha256=sha('prompts.json'),generate=32,observed=observed,
         mapping=dict(model_bytes=size,readonly=True,stable=True,
            repacked='CPU_REPACK model buffer size' in log and 'CPU_Mapped model buffer size' in log,
            trace=row['watch_trace']))
    write('facts.json',facts)
