"""Sequential same-CPU benchmark. Run after olangc emits plan.json."""
import json,sys,subprocess,hashlib,os
from pathlib import Path
root=Path(__file__).resolve().parent
os.chdir(root)
if len(sys.argv)!=2:raise SystemExit('provide the SHA-256 of the native compiler output')
plan_hash=sys.argv[1]
if hashlib.sha256(Path('plan.json').read_bytes()).hexdigest()!=plan_hash:raise SystemExit('plan mismatch')
for base,choice in [('default','trim_only'),('window','specialized')]:
    subprocess.run([sys.executable,'-Bu','measure.py','--plan-sha256',plan_hash,
                    '--reference',base,'--candidate',choice,'--groups','6'],check=True)
    r=json.loads((root/'results'/(base+'-'+choice)/'result.json').read_text())
    if not r['complete']:raise SystemExit('incomplete')
    print(base,choice,'strict warm',r['analysis']['pass_warm'],'with setup',r['analysis']['pass_with_startup'],flush=True)
