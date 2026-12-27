"""Start one predeclared Metal pilot once an existing download completes."""
import os
from pathlib import Path
import sys,time
from download import pins,stem
folder=Path(sys.argv[1]).resolve(strict=True)
output=sys.argv[2]
dl=int(sys.argv[3])
start=time.monotonic()
files=[folder/f'{stem}-{i:05d}-of-00002.gguf' for i in (1,2)]
while not all(p.exists() and p.stat().st_size==pin[0] for p,pin in zip(files,pins)):
    if not folder.is_dir() or time.monotonic()-start>10800:raise SystemExit("model not available")
    if dl>0:
        try:os.kill(dl,0)
        except ProcessLookupError:
            if not all(p.exists() for p in files):raise SystemExit("model download stopped")
    time.sleep(15)
os.execv(sys.executable,[sys.executable,'-Bu','run/series.py',str(folder),output,'--pairs','1','--steps','2','--keep-gib','32'])
