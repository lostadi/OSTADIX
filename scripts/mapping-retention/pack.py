from pathlib import Path
import base64, hashlib, json, zlib, sys, subprocess
src=Path(__file__).resolve().parent
project=src.parents[1]
out=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else project/'target/SmolDerive.O'
out.parent.mkdir(exist_ok=True,parents=True)
program=src/'Generate.O' if (src/'Generate.O').is_file() else src.parent/'inference-retention/Generate.O'
names=('pixel.py','worker.cpp','page_hint.h','verdict.py','identity.json','prompts.json','get_model.py','Generate.O','mapping.json','compile.js')
files={k:(src/k).read_text() for k in names if k not in ('Generate.O','mapping.json')}
files['Generate.O']=program.read_text()
if len(sys.argv)>2 and sys.argv[2]=='--use-emitted':
    files['mapping.json']=(src/'mapping.json').read_text()
else:
    compiler=project/'target/debug/olangc' if len(sys.argv)<=2 else Path(sys.argv[2]).resolve()
    files['mapping.json']=subprocess.check_output([str(compiler),str(program),'--mapping-retention',str(src/'facts.json'),'--emit-mapping-pass'],text=True)
plan=json.loads(files['mapping.json'])
for file,field in [('Generate.O','source_sha256'),('worker.cpp','worker_source_sha256'),('page_hint.h','header_sha256'),('prompts.json','prompts_sha256')]:
    if hashlib.sha256(files[file].encode()).hexdigest()!=plan[field]:raise ValueError(file+' changed since code generation')
if hashlib.sha256(bytes.fromhex(plan['wasm_hex'])).hexdigest()!=plan['pass_sha256']:raise ValueError('compiler artifact corrupt')
for name,s in files.items():
    if name.endswith('.py'):compile(s,name,'exec')
bundle=json.dumps(files,sort_keys=True,separators=(',',':')).encode()
body='''#!/usr/bin/env O
# SmolDerive.O  olangc mapping-retention pass for the Pixel SmolLab build
# ~/bin/o-bench SmolDerive.O                    Derive, verify and score, or resume
# SMOL_PROBE=1 ~/bin/o-bench SmolDerive.O       Derivation and correctness only
# SMOL_STATUS=1 O SmolDerive.O                  Report checkpoint count
# SMOL_BLOCKS=2 limits new four-worker groups per invocation. Default 12.
# Uses existing clang++, Node.js, llama.cpp static libraries and SmolLM2 GGUF.
# No downloads or system changes. The embedded pass was emitted by olangc.
# No policy list or timing samples are passed into the compiler.
O^(
python^(
from pathlib import Path
import base64, hashlib, json, os, shutil, subprocess, tempfile, zlib
raw=zlib.decompress(base64.b64decode("PAYLOAD"))
if hashlib.sha256(raw).hexdigest()!="HASHVALUE":
    raise RuntimeError("SmolDerive payload damaged")
base=Path.home()/".local/state/ostadix/inference-retention"
base.mkdir(mode=0o700,parents=True,exist_ok=True)
work=Path(tempfile.mkdtemp(prefix="smol-derive-run-",dir=base))
for name,content in json.loads(raw).items():
    if name not in NAMES: raise ValueError("unexpected component")
    (work/name).write_bytes(content.encode("utf-8"))
python=shutil.which("python3")
if not python: raise RuntimeError("python3 is required")
p=subprocess.run([python,"-B","pixel.py"],cwd=work,text=True,capture_output=True)
summary=p.stdout
if p.returncode:
    if "STOPPED without a score." not in summary:
        summary+="Stopped without a score. Exit "+str(p.returncode)+" "+p.stderr[-600:]+" Session "+str(work)
    (work/"error.txt").write_text(p.stderr+"\\n"+p.stdout)
(work/"summary.txt").write_text(summary)
__oval_result__=summary
)_python
)_O
'''
body=body.replace('NAMES',repr(names)).replace('HASHVALUE',hashlib.sha256(bundle).hexdigest()).replace('PAYLOAD',base64.b64encode(zlib.compress(bundle,9)).decode())
out.write_text(body)
print(len(body),hashlib.sha256(body.encode()).hexdigest())
