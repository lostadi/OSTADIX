"""Bundle an olangc plan for the pinned legacy SmolLab worker. No model or binary is embedded."""
import argparse
import base64
import json
from pathlib import Path
import zlib
from bench import validate, names

root = Path(__file__).resolve().parent
script = '''python^(
"""Pixel SmolLM2 benchmark. Uses your local verified SmolLab worker and checkpoint.
Run with ordinary Termux. SMOL_CHECK=1 validates only. No network or privilege changes.
The bundle carries a compiled schedule, prompts and Python measurement code.
Rebuild or inspect with scripts/inference-retention/make_runner.py.
"""
from pathlib import Path
import base64, json, os, shutil, subprocess, tempfile, zlib
bundle = json.loads(zlib.decompress(base64.b64decode("FILES")))
base = Path.home()/".local"/"state"/"ostadix"/"inference-retention"
base.mkdir(mode=0o700, parents=True, exist_ok=True)
work = Path(tempfile.mkdtemp(prefix="smol-",dir=base))
for name, content in bundle.items():
    if name not in ("Generate.O","prompts.json","bench.py","get_model.py","pixel.py","report.py","stats.py","plan.json"):
        raise ValueError("Unexpected component")
    (work/name).write_bytes(content.encode("utf-8"))
python = shutil.which("python3")
if not python:
    raise RuntimeError("Termux python3 is required")
def run_local(args):
    result=subprocess.run([python,"-B",*args],cwd=work,text=True,capture_output=True)
    if result.returncode:
        raise RuntimeError("See "+str(work)+"\\n"+result.stderr[-1400:])
    return result.stdout
if os.getenv("SMOL_CHECK")=="1":
    print(run_local(["pixel.py"]))
else:
    result = run_local(["pixel.py"])
    trials = list(work.glob("trial-*/result.json"))
    if len(trials)!=1:
        raise RuntimeError("Expected one result in "+str(work))
    print(run_local(["report.py",str(trials[0])]))
)_python
'''

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plan',type=Path)
    parser.add_argument('out',type=Path)
    args = parser.parse_args()
    plan = json.loads(args.plan.read_text())
    meta = {k:plan[k] for k in ('backend','model_sha256','worker_sha256',
                                  'prompts_sha256','generate','observed')}
    validate(plan,meta,names)
    files={name:(root/name).read_text() for name in
           ('Generate.O','prompts.json','bench.py','pixel.py','report.py','stats.py')}
    files['get_model.py']=(root/'get_model.py').read_text().split("if __name__==")[0]
    files['plan.json']=args.plan.read_text()
    payload=base64.b64encode(zlib.compress(json.dumps(files).encode(),9)).decode()
    args.out.write_text(script.replace('FILES',payload))

if __name__=='__main__':
    main()
