"""Test both native olangc and its portable output. No model required."""
from pathlib import Path
import tempfile,json,sys,subprocess,hashlib
root=Path(__file__).resolve().parent
project=root.parents[1]
compiler=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else project/'target/debug/olangc'
source=(root/'Generate.O' if (root/'Generate.O').is_file() else root.parent/'inference-retention/Generate.O').read_text()
facts=json.loads((root/'facts.json').read_text())
def compile_with(f,program=source,emit=False,okay=True):
    (tmp/'input.O').write_text(program)
    (tmp/'facts.json').write_text(json.dumps(f))
    proc=subprocess.run([str(compiler),str(tmp/'input.O'),'--mapping-retention',str(tmp/'facts.json')]+(['--emit-mapping-pass'] if emit else []),cwd=root,capture_output=True,text=True)
    assert (proc.returncode==0)==okay,proc.stderr[-930:] or 'unexpected acceptance'
    if okay:return json.loads(proc.stdout)

with tempfile.TemporaryDirectory() as td:
    tmp=Path(td)
    module=compile_with(facts,emit=True)
    assert hashlib.sha256(bytes.fromhex(module['wasm_hex'])).hexdigest()==module['pass_sha256']
    (tmp/'mapping.json').write_text(json.dumps(module))
    for fn in ['compile.js','check.js']:(tmp/fn).write_text((root/fn).read_text())
    subprocess.run(['node','check.js'],cwd=tmp,check=True)
    cases=[
      ([[1,0,8192],[1,4096,4096]],[[0,0,4096],[1,4096,4096]]),
      ([[1,0,8192],[2,4096,4],[1,4096,4096]],[[0,0,4096]]),
      ([[2,0,8192]],[]),([[1,0,1024],[1,1024,3072]],[[1,0,4096]]),
      ([[1,1,8191]],[[0,4096,4096]]),([[1,0,8192],[1,0,8192]],[[1,0,8192]]),
      ([[1,0,8192],[1,4095,2]],[[1,0,8192]])]
    for events,want in cases:
        trace=dict(page_size=4096,events=events)
        outcome=compile_with(dict(facts,trace=trace))
        js=json.loads(subprocess.check_output(['node','compile.js'],input=json.dumps(dict(trace,file_bytes=facts['file_bytes'])),cwd=tmp,text=True))
        assert js['releases']==outcome['releases']==want
    for invalid in [dict(facts,strategies=['end']),dict(facts,trace=dict(page_size=4096,events=[[3,0,4096]])),
                  dict(facts,trace=dict(page_size=4096,events=[[1,0,0]])),dict(facts,trace=dict(page_size=4096,events=[[1,4294967295,2]])),
                  dict(facts,trace=dict(page_size=4200,events=[[1,0,8192]])),dict(facts,trace=trace,candidates=[])]:
        compile_with(invalid,okay=False)
    for expr in ['tokens, state','tokens, scores','other']:
        compile_with(dict(facts,trace=trace),source.replace('return tokens','return '+expr),okay=False)
    assert compile_with(dict(facts,trace=trace),source.replace('first','winner'))['releases']==want
    print('PASS 7 native/portable cases, 9 compiler refusals, renamed variable')
