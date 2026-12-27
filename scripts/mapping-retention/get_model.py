"""Check the existing local model."""
from pathlib import Path
import hashlib
digest='5a1395716f7913741cc51d98581b9b1228d80987a9f7d3664106742eb06bba83'
model_name='SmolLM2-135M-Instruct-Q8_0.gguf'

def verify(path):
    with path.open('rb') as f:
        h=hashlib.sha256()
        for data in iter(lambda:f.read(2**20),b''):h.update(data)
    if h.hexdigest()!=digest:raise ValueError('GGUF SHA-256 mismatch')
