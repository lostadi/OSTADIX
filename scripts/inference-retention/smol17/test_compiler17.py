"""Use the actual native olangc. No guest program or LLM is run by the importer."""
from pathlib import Path
import copy, hashlib, json, subprocess, sys, tempfile
root=Path(__file__).resolve().parent
compiler=Path(sys.argv[1]).resolve()
source=(root/'Generate.O').read_text()
facts=json.loads((root/'facts.json').read_text())
count=0
def emit(text=source,probe=facts,accept=True):
    global count
    count+=1
    with tempfile.TemporaryDirectory() as tmp:
        doc=Path(tmp)/'generate.O'
        inp=Path(tmp)/'facts.json'
        doc.write_text(text)
        inp.write_text(json.dumps(probe)+'\n')
        p=subprocess.run([compiler,doc,'--inference-retention',inp],capture_output=True,text=True,timeout=60)
        if not accept:
            assert p.returncode and not p.stdout.strip(),p.stdout[:250]
            return
        assert not p.returncode,p.stderr[:600]
        data=json.loads(p.stdout)
        for k,f in [('source_sha256',doc),('probe_sha256',inp)]:
            assert hashlib.sha256(f.read_bytes()).hexdigest()==data[k]
        assert data['schema']=='ostadix.hgraph-retention/v2'
        return data
plan=emit()
assert plan['executable']
assert len(plan['hgraph']['mapping_consumers'])==3
assert plan['hgraph']['source_execute'] is not None
assert [s['aligned'] for s in plan['schedules']]==[256,256,512]
assert all(s['kv_bytes_per_position']==196608 for s in plan['schedules'])
s=plan['schedules'][0]
assert s['plans']['window']['kv_bytes']==1536*2**20
assert s['plans']['trim_only']['shape']==s['plans']['default']['shape']
loader=s['plans']['trim_only']['load']
assert loader.startswith('at:') and loader==s['plans']['specialized']['load']
assert emit(source.replace('state','cache'))['schedules']==plan['schedules']
for export in [', state',', scores',', state, scores']:
    r=emit(source.replace('return tokens','return tokens'+export))
    assert not r['executable'] and all(s['plans']=={} for s in r['schedules'])
    assert 'blocked' in r['hgraph']['residency']
for src in [source+'python^(print(42))_python',source.replace('return tokens','return tokens, model'),
            source.replace('scores.argmax()','state.argmax()'),source.replace('greedy','beam'),
            source.replace('last_logits','all_logits'),source.replace('return tokens','x = state.last_logits()\n    return tokens'),
            source.replace('31','32'),source.replace('31','prompt'),source.replace('31','True'),
            source.replace('python^','python[3]^'),source.replace('def generate','@unknown\ndef generate')]:
    emit(src,accept=False)
for key in ['repacked','stable','readonly']:
    m=copy.deepcopy(facts);m['mapping'][key]=False
    r=emit(probe=m)
    assert 'blocked' in r['hgraph']['residency']
    for s in r['schedules']:
        assert 'trim_only' not in s['plans'] and s['plans']['specialized']['load']=='auto'
m=copy.deepcopy(facts)
m['mapping']['trace']=[[0,1024,1750000,1752000],[3400,510000,1750000,2261000],
                        [6300,1000000,1750000,2751000],[9400,1540000,1750000,3291000],
                        [10000,1600000,1750000,3351000]]
alternate=emit(probe=m)['schedules'][0]['plans']['trim_only']['load']
assert alternate!=loader,(alternate,loader)
print('same source, different observed trace',loader,'->',alternate)
for trace in ([],m['mapping']['trace'][:-1],list(reversed(m['mapping']['trace']))):
    bad=copy.deepcopy(m);bad['mapping']['trace']=trace
    emit(probe=bad,accept=False)
for k,v in [('kv_heads',7),('width',1),('prompt',999999),('layers',0)]:
    bad=copy.deepcopy(facts);bad['observed'][0][k]=v
    emit(probe=bad,accept=False)
print('PASS',count,'native olangc invocations')
