"""Run the real native CLI with small synthetic timing and score records."""
from pathlib import Path
import json,sys,copy,tempfile,subprocess
compiler=Path(sys.argv[1]).resolve()
source=Path(__file__).resolve().parent.joinpath('Generate.O').read_text()
facts=json.loads(Path(__file__).resolve().parent.joinpath('facts.json').read_text())
total=0
def evaluate(profile,program=source,good=True):
    global total
    total+=1
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)
        (p/'unit.O').write_text(program)
        (p/'input.json').write_text(json.dumps(profile))
        cp=subprocess.run([compiler,'unit.O','--inference-retention','input.json'],cwd=p,capture_output=True,text=True,timeout=30)
        if not good:
            assert cp.returncode and not cp.stdout.strip(),cp.stdout[:100]
            return None
        if cp.returncode: raise RuntimeError(cp.stderr[:500])
        v=json.loads(cp.stdout)
        assert v['admitted_as_default'] is False
        return v
for gpu in [False,True]:
    data=dict(feedback='ostadix.hgraph-feedback/v1',device='cuda-gemma3' if gpu else 'pixel-smol',
        prompts=[38,119,291],vocab=49152,window=8192,
        model_sha256='0'*64,worker_sha256='1'*64,prompts_sha256='2'*64,mapping=copy.deepcopy(facts['mapping']))
    if gpu:data['mapping'].update(trace=[],repacked=False)
    d=evaluate(data)
    assert len(d['choices'])==(8 if gpu else 3) and 'selected' not in d
    evaluate(data,source.replace('return tokens','return tokens, scores'),False)
    evaluate(data,source.replace('return tokens','return tokens, state'),False)
    evaluate(data,source.replace('greedy','opaque'),False)
    for k,v in [('device','unsupported'),('prompts',[1,0,3]),('worker_sha256','modified')]:
        evaluate(dict(data,**{k:v}),good=False)
    rows=[]
    for i in ([0,1,2] if gpu else [0,2]):
        for key in ['window']+[k for k in d['choices'] if k!='window']:
            info=d['choices'][key]
            shape=info['shapes'][i]
            time=1 if key=='ctx' else 1.5 if key=='window' else 2
            ram=shape[0]+shape[2]
            row=dict(prompt_id=i,prompt=data['prompts'][i],request=key,requested_shape=shape,loader=info['loader'],
                simd=info['simd'],tokens=[4]*32,logit_bytes=49152*128,logit_sha256='b'*64,
                prefill_ms=time,decode_ms=time,peak_kib=ram*1024,kv_mib=shape[0],compute_mib=shape[2])
            rows.append(row)
            if gpu:rows.append(copy.deepcopy(row))
    data['pilot']=rows
    assert evaluate(data)['selected']=='ctx'
    for row in rows:
        if row['request']=='specialized':row.update(prefill_ms=.5,decode_ms=.5)
    assert evaluate(data)['selected']=='specialized'
    for row in rows:
        if row['request']=='specialized':row['logit_sha256']='c'*64
    assert evaluate(data)['selected']=='ctx'
    evaluate(dict(data,pilot=rows[:-1]),good=False)
    for key,value in [('decode_ms',0),('loader','unknown'),('requested_shape',[8,7,6,1]),('tokens',[]),('prompt_id',99)]:
        copydata=copy.deepcopy(data)
        copydata['pilot'][0][key]=value
        evaluate(copydata,good=False)
print('PASS',total,'native feedback invocations')
