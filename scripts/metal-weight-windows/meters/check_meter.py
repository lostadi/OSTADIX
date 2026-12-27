"""Smoke-test the compiled meter on macOS without the large checkpoint."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

def main():
    meter = Path(__file__).resolve().with_name("mac_meter")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "small")
        page = os.sysconf("SC_PAGESIZE")
        size = 5001 * page + 1
        with path.open("wb") as f:
            f.truncate(size)
        def one():
            obj = json.loads(subprocess.check_output([meter, str(os.getpid()), "0", path]))
            assert obj["model_bytes"] == size and obj["page_size"] == page
            assert 0 <= obj["model_cached"] <= size + page - 1
            assert obj["ram"] > 0 and obj["free"] < obj["ram"]
            assert obj["rss"] > 0 and obj["phys_footprint"] > 0
            assert obj["pid"] == os.getpid()
            return obj
        pre = one()
        with path.open("r+b") as f:
            f.write(b"a" * (64 * page))
            f.flush()
            post = one()
        assert post["model_cached"] >= 64 * page, post
        assert post["start_id"] == pre["start_id"] and post["t_ns"] > pre["t_ns"]
        assert subprocess.run([meter,"0","0",path,path], stderr=subprocess.PIPE).returncode == 2
        print("PASS", json.dumps(dict(pre_cache=pre["model_cached"], post_cache=post["model_cached"], post=post)))

if __name__ == "__main__":
    main()
