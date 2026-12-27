"""From any directory, run python3 -B path/to/tests/native/fixture.py on Linux.

Only the model API is synthetic. The actual worker, transfer wrappers, file
mappings, timing and page hints execute. Set CXX to the desired compiler.
"""
from pathlib import Path
import json, os, shutil, subprocess, tempfile

if not __debug__:
    raise RuntimeError('Run the fixture without Python -O')
here = Path(__file__).resolve().parent
worker = here.parents[1] / 'worker.cpp'
cxx = os.getenv('CXX') or shutil.which('clang++') or 'g++'
p = os.sysconf('SC_PAGESIZE')
events = [(1,0,p//2), (1,p//2,p+p//2), (2,p+19,1), (1,2*p,p)]
releases = [(1,0,p), (3,p*2,p)]
base = b''.join(bytes([i])*p for i in (4,5,6))

def plan(actions=(), trace=events):
    rows = [('OSTADIX1',3*p,p,len(trace),len(actions)), *trace, *actions]
    return ''.join(' '.join(map(str,row))+'\n' for row in rows)

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    src = root/'model.bin'
    src.write_bytes(base)
    (root/'other.bin').write_bytes(base)
    subprocess.run([cxx,'-std=c++17','-O3','-DNDEBUG','-Wall','-Wextra','-Werror',
                    '-I'+str(here),str(worker),str(here/'stub.cpp'),
                    '-Wl,--wrap=ggml_backend_tensor_set','-Wl,--wrap=ggml_backend_tensor_alloc',
                    '-o','worker'],check=True,cwd=d)
    cmd = ['./worker','model.bin']
    meta = json.loads(subprocess.check_output(cmd,input=b'test',cwd=d))
    assert meta['prompt']==4 and meta['defaults']==[512,2048,512,0]
    def execute(mode, schedule='', expect_error=False, **env):
        (root/'schedule.txt').write_text(schedule)
        out = root/'scores.bin'
        out.unlink(missing_ok=True)
        r = subprocess.run(cmd+['1','512','2048','512','0','32','scores.bin',mode],
                           input=b'test',capture_output=True,cwd=d,env={**os.environ,**env})
        assert src.read_bytes()==base
        if expect_error:
            assert r.returncode==1 and b'FAIL' in r.stderr and not r.stdout and not out.exists(), (r,env)
            return
        assert r.returncode==0, r.stderr
        x = json.loads(r.stdout)
        assert x['loader']==mode and x['page_size']==p
        assert x['events']==([] if mode=='auto' else [list(e) for e in events])
        assert x['advice_errors']==0 and x['steps']==31 and x['tokens']==[2]*32
        assert out.stat().st_size==32*12*4
        return x,out.read_bytes()

    a,scores = execute('auto')
    assert a['advice_calls']==0
    for mode, actions in [('trace',[]),('apply',[]),('apply',releases)]:
        for flags in ({},{'SHARED':'1','EXPLICIT_MMAP':'1'}):
            x,raw = execute(mode,plan(actions),**flags)
            assert x['advice_calls']==len(actions) and x['advice_kib']==len(actions)*p//1024
            assert raw==scores
    bad = [
        plan([(2,p,p)]),                       # borrowed page
        plan([(0,0,p)]),                       # later copy
        plan([(1,0,p),(3,0,p)]),              # double release
        plan([(3,2*p,p),(1,0,p)]),            # reversed order
        plan([(3,2*p,p//2)]),                 # partial page
        plan([(3,0,p)],[(1,0,p-1)]*4),        # missing byte
        plan([(3,3*p,p)]),                     # outside file
        plan([(4,0,p)]),                       # nonexistent index
        plan(trace=[(1,0,p)]+events[1:]),     # first transfer changed
        plan(trace=events[:-1]),               # missing transfer
        plan(trace=events+[events[0]]),         # extra transfer
        plan()+'trailing',plan([(-1,0,p)]),plan().replace('OSTADIX1','X'),
    ]
    for text in bad:
        execute('apply',text,True)
    for key in ('WRITABLE','WRONG_SOURCE','SKIP_TRANSFER','UNSUPPORTED_LOAD','ASYNC_CHECK','NO_ALLOC'):
        execute('apply',plan(releases),True,**{key:'1'})
    print(f'PASS native linked fixture, page size {p}, private and shared mappings, {len(bad)+6} rejections')
