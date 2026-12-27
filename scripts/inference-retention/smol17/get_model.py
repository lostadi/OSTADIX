"""Optional fresh download on a different device. No action when verified."""
from pathlib import Path
import hashlib,shutil,tempfile,urllib.request
from probe import digest,sha,model_name,url
target=Path(__file__).resolve().parent/model_name
if not target.exists():
    with tempfile.TemporaryDirectory(dir=target.parent) as td:
        tmp=Path(td)/'model'
        with urllib.request.urlopen(url,timeout=150) as source,tmp.open('xb') as f:shutil.copyfileobj(source,f)
        if sha(tmp)!=digest:raise ValueError('GGUF checksum failed')
        tmp.rename(target)
if sha(target)!=digest:raise ValueError('unexpected GGUF')
print('Verified',model_name,digest)
