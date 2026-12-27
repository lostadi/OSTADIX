"""Execute the precompiled plan on the pinned Android SmolLab worker.

The existing binary accepts no CPU argument. Run it as a fresh child of a
pinned controller and sample its actual inherited affinity. Keep this ABI
separate from the new worker that checks its own mask at token boundaries.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import types

import bench

root = Path(__file__).resolve().parent
lab = Path(os.environ.get('SMOL_LAB', Path.home() / 'OSTADIX-SmolLab')).expanduser()
plan_path = root/'plan.json'
pinned = json.loads(plan_path.read_text())
bench.worker = lab/'worker'
bench.model = lab/bench.model_name
check = bench.check


def pinned_measure(prompt, item, pl, generate, cpu):
    check(os.sched_getaffinity(0) == {cpu}, 'controller lost CPU pin')
    with tempfile.TemporaryDirectory() as td:
        scores = Path(td)/'scores'
        argv = [str(bench.worker), str(bench.model), '1', *map(str, pl['shape']),
                str(generate), str(scores), pl['load']]
        seen = 0
        start = time.monotonic()
        with subprocess.Popen(argv, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                data = prompt
                while True:
                    try:
                        stdout, stderr = proc.communicate(data, timeout=0.064)
                        break
                    except subprocess.TimeoutExpired:
                        data = None
                        if proc.poll() is not None:
                            stdout, stderr = proc.communicate()
                            break
                        check(time.monotonic()-start < 120, 'worker timeout')
                        try:
                            mask = os.sched_getaffinity(proc.pid)
                        except ProcessLookupError:
                            continue
                        check(mask == {cpu}, 'worker lost CPU pin')
                        seen += 1
            except BaseException:
                proc.kill()
                proc.wait()
                raise
        elapsed = (time.monotonic()-start)*1000
        check(proc.returncode == 0, 'worker exit '+str(proc.returncode)+' '+stderr[-400:])
        check(seen > 0 and os.sched_getaffinity(0) == {cpu}, 'no verified pin observations')
        r = json.loads(stdout)
        check(r['threads']==1 and r['prompt']==item['prompt'] and r['steps']==generate-1
              and len(r['tokens'])==generate and r['actual_shape'][0]==pl['shape'][0]
              and min(r['actual_shape'][1:])>=item['prompt'], 'bad native shape')
        check((r['advice_calls']>0)==(pl['load']=='trim'), 'loader mismatch')
        check(scores.stat().st_size==generate*item['vocab']*4, 'score length')
        r.update(cpu=cpu, sampled_masks=seen, logit_sha256=bench.sha(scores),
                 process_ms=elapsed, buffers=[x for x in stderr.splitlines() if 'buffer size =' in x])
        return r


def main():
    if not bench.worker.is_file() or not bench.model.is_file():
        raise RuntimeError('Expected the SmolLab worker and GGUF under '+str(lab)+
                           '. Point SMOL_LAB at your original installation.')
    check(bench.sha(bench.worker)==pinned['worker_sha256'], 'worker changed. Regenerate this plan.')
    cpu = int(os.environ.get('SMOL_CPU','5'))
    check(cpu in os.sched_getaffinity(0), 'CPU excluded. Keep Termux visible and retry.')
    # Probe the unmodified worker and compare every field before timing.
    meta, _ = bench.probe(pinned['generate'])
    bench.validate(pinned, meta, bench.names)
    print('Verified compiler plan, existing worker, GGUF, tokenizer and three requests.')
    if os.environ.get('SMOL_CHECK')=='1':
        return
    # The controller cannot be pinned during the metadata probe because
    # llama.cpp may use its initial affinity to report native defaults.
    def measure(*args):
        if os.sched_getaffinity(0)!={cpu}:
            check(cpu in os.sched_getaffinity(0), 'CPU excluded before trial')
            os.sched_setaffinity(0,{cpu})
        return pinned_measure(*args)
    bench.measure = measure
    bench.bench(types.SimpleNamespace(plan=plan_path, policies=','.join(bench.names),
                                      repeats=24, cpu=cpu))


if __name__=='__main__':
    main()
