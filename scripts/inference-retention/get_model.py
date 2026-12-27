"""Fetch only the pinned public model. Ignore files whose digest is different."""
from pathlib import Path
import hashlib, urllib.request, tempfile, shutil
url='https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/resolve/09816acd5d99df7be770d85ea30822623dab342c/SmolLM2-135M-Instruct-Q8_0.gguf'
digest='5a1395716f7913741cc51d98581b9b1228d80987a9f7d3664106742eb06bba83'
model_name='SmolLM2-135M-Instruct-Q8_0.gguf'

def verify(path):
    with path.open('rb') as f:
        h=hashlib.sha256()
        for data in iter(lambda:f.read(2**20),b''):h.update(data)
    if h.hexdigest()!=digest:raise ValueError('GGUF SHA-256 mismatch')
if __name__=='__main__':
    target=Path(__file__).resolve().parent/model_name
    if not target.exists():
        with tempfile.TemporaryDirectory(dir=target.parent) as td:
            tmp=Path(td)/model_name
            with urllib.request.urlopen(url,timeout=100) as r, tmp.open('xb') as out:
                shutil.copyfileobj(r,out)
            verify(tmp)
            tmp.rename(target)
    verify(target)
    print('Verified',model_name,digest)
