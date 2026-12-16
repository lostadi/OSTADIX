"""Host-kernel baseline on Linux x86-64 (Python 3.11+, taskset, CPU temperature sensors).

Build once with GCC and static libc development files, then save the binary and digest.
    gcc -static -O2 -Wall -Wextra -Werror -std=c11 -march=x86-64 -mtune=generic -DHOST_PROBE -o host-probe guest.c
    sha256sum host-probe > host-probe.sha256
    python3 host.py --binary ./host-probe --sha256 "$(cut -d' ' -f1 host-probe.sha256)" --output before.json

Copy host-probe and the original digest with host.py, kernel.py and context226.py.
Repeat the Python command using after.json on the second OS. Keep the same CPU topology.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from statistics import median
import subprocess
import time

import context226
import kernel

CPUS = (0, 4)
STOP_C = 95


def sensors():
    paths = [p.parent / 'temp' for p in Path('/sys/class/thermal').glob('thermal_zone*/type')
             if context226.read(p) == 'x86_pkg_temp']
    paths += [t for chip in Path('/sys/class/hwmon').glob('hwmon*')
              if context226.read(chip / 'name') == 'coretemp' for t in chip.glob('temp*_input')]
    if not paths:
        raise RuntimeError('missing CPU temperature sensors')
    return paths


def launch(binary, paths, row):
    def sample():
        value = max(int(p.read_text()) for p in paths) / 1000
        row['temperatures_c'].append(value)
        if value >= STOP_C:
            raise RuntimeError('sample reached 95 C')

    sample()
    cpu, fd = str(row['cpu']), binary.fileno()
    # Hold the verified file open so replacing its pathname cannot change later launches.
    command = ['taskset', '-c', cpu, f'/proc/self/fd/{fd}', cpu]
    start = time.monotonic()
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, pass_fds=(fd,)) as child:
        try:
            while True:
                try:
                    console, _ = child.communicate(timeout=0.05)
                    break
                except subprocess.TimeoutExpired:
                    sample()
                    if time.monotonic() - start >= 10:
                        raise RuntimeError('probe timed out')
        finally:
            if child.poll() is None:
                child.kill()
            row['exit'] = child.wait()
            row['wall_s'] = time.monotonic() - start
    sample()
    if row['exit'] != 0:
        raise RuntimeError('taskset or host probe failed')
    batches = kernel.parse(console.decode(), os.uname().release)
    row['batches_ns'] = batches
    row['ns_per_op'] = {key: median(b[key] for b in batches[1:]) / count
                        for key, count in kernel.COUNTS.items()}


def summarize(trials):
    return {str(cpu): {key: median(t['ns_per_op'][key] for t in trials if t['cpu'] == cpu)
                       for key in kernel.COUNTS} for cpu in CPUS}


def run(args, report):
    report['before'] = context226.snapshot()
    report['pmu_cpus'] = {k: context226.read(Path('/sys/bus/event_source/devices') / k / 'cpus')
                          for k in ('cpu_core', 'cpu_atom')}
    if os.uname().machine != 'x86_64' or not set(CPUS) <= os.sched_getaffinity(0):
        raise RuntimeError('requires Linux x86-64 and CPUs 0 and 4')
    report['stage'] = 'verify binary'
    with args.binary.open('rb') as binary:
        digest = hashlib.file_digest(binary, 'sha256').hexdigest()
        report['sha256']['binary'] = digest
        if digest != args.sha256:
            raise RuntimeError('host binary SHA-256 mismatch')
        report['stage'] = 'sensors'
        paths = sensors()
        for i in range(3):
            for cpu in CPUS if i % 2 == 0 else reversed(CPUS):
                report['stage'] = {'round': i + 1, 'cpu': cpu}
                row = dict(report['stage'], temperatures_c=[])
                report['trials'].append(row)
                launch(binary, paths, row)
                print(i + 1, cpu, row['ns_per_op'], flush=True)
        binary.seek(0)
        if hashlib.file_digest(binary, 'sha256').hexdigest() != digest:
            raise RuntimeError('host binary changed during run')
    report.update(summary=summarize(report['trials']), status='complete', stage='done')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--binary', required=True, type=Path)
    parser.add_argument('--sha256', required=True, type=str.lower, help='original host-probe SHA-256')
    parser.add_argument('--output', required=True, type=Path, help='new JSON file')
    args = parser.parse_args()
    if not re.fullmatch('[0-9a-f]{64}', args.sha256):
        parser.error('expected a SHA-256 digest')
    report = dict(schema='ostadix.226v.host/v1', status='incomplete', stage='preflight',
                  counts=kernel.COUNTS, warmup_batches=1, trials=[], stop_c=STOP_C,
                  command=['taskset', '-c', 'CPU', 'host-probe', 'CPU'],
                  suggested_build=['gcc', *kernel.FLAGS, '-DHOST_PROBE', '-o', 'host-probe', 'guest.c'],
                  sha256={p.name: kernel.sha(p) for p in map(Path, (__file__, kernel.__file__, context226.__file__))})
    with args.output.open('x') as out:
        try:
            run(args, report)
        except BaseException as exc:
            report['error'] = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            raise
        finally:
            report['after'] = context226.snapshot()
            report['peak_c'] = max((v for row in report['trials'] for v in row['temperatures_c']), default=None)
            json.dump(report, out, indent=2)
            out.write('\n')
    print(json.dumps(report['summary'], indent=2))


if __name__ == '__main__':
    main()
