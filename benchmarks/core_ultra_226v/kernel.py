"""Paired, diskless KVM boots of the two archived kernel images on this laptop."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import select
import stat
from statistics import median
import subprocess as sp
import tempfile
import time

from context226 import read, snapshot

ROOT = Path(__file__).resolve().parent
IMAGES = {
    'generic': ('7.0.0-38-generic', '9f55ef7253055a9cf68f8a04323c93dead2fca617386d842fbde9ca7b178b27e'),
    'custom': ('7.0.14-38-ostadix-native', 'fdf63c3b1ab5185517da26230bdd67c435475d8c3812acc73bde24336031ed52'),
}
COUNTS = dict(gettid=200000, affinity=100000, pipe=30000, map16=512)
FLAGS = '-static -O2 -Wall -Wextra -Werror -std=c11 -march=x86-64 -mtune=generic'.split()
COMMAND = ('taskset -c 4,5 qemu-system-x86_64 -no-user-config -nodefaults -display none '
           '-monitor none -serial stdio -nic none -no-reboot -machine q35,accel=kvm '
           '-cpu host -smp 2 -m 512').split()
APPEND = 'console=ttyS0 quiet loglevel=3 rdinit=/init panic=-1'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_image(path, key):
    if sha(path) != IMAGES[key][1]:
        raise ValueError(f'{key} image SHA-256 mismatch')


def initramfs(binary):
    """Write a newc archive directly. The console device exists only inside it."""
    archive = bytearray()
    for ino, (name, mode, major, minor, data) in enumerate([
        ('dev', stat.S_IFDIR | 0o755, 0, 0, b''),
        ('dev/console', stat.S_IFCHR | 0o600, 5, 1, b''),
        ('init', stat.S_IFREG | 0o755, 0, 0, binary),
        ('TRAILER!!!', 0, 0, 0, b''),
    ], 1):
        header = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name)+1, 0]
        archive.extend(('070701' + ''.join(f'{n:08x}' for n in header) + name + '\0').encode())
        archive.extend(bytes(-len(archive) % 4))
        archive.extend(data)
        archive.extend(bytes(-len(archive) % 4))
    return gzip.compress(bytes(archive), mtime=0)


def parse(console, release):
    lines = [line.split() for line in console.splitlines() if line.startswith('226V_')]
    expected = [['226V_BEGIN', release], ['226V_COUNTS', *map(str, COUNTS.values())]]
    if len(lines) != 9 or lines[:2] != expected or lines[-1] != ['226V_DONE']:
        raise ValueError(f'unexpected guest response for {release}: {console[-1200:]}')
    rows = []
    for i, line in enumerate(lines[2:-1]):
        if line[:2] != ['226V_ROW', str(i)] or len(line) != 6:
            raise ValueError('missing or invalid batch')
        values = list(map(int, line[2:]))
        if min(values) <= 0:
            raise ValueError('invalid duration')
        rows.append(dict(zip(COUNTS, values)))
    return rows


def boot(kernel, ramdisk, release):
    zone = next(p.parent / 'temp' for p in Path('/sys/class/thermal').glob('thermal_zone*/type')
                if p.read_text().strip() == 'x86_pkg_temp')
    samples = []
    console = bytearray()
    start = time.monotonic()
    proc = sp.Popen(COMMAND + ['-kernel', str(kernel), '-initrd', str(ramdisk), '-append', APPEND],
                    stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT)
    try:
        while True:
            samples.append(int(zone.read_text()) / 1000)
            if samples[-1] >= 95:
                raise RuntimeError('package temperature reached 95 C, run aborted')
            if time.monotonic() - start > 45 or len(console) > 65536:
                raise TimeoutError(console[-1200:])
            if select.select([proc.stdout], [], [], 0.2)[0]:
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    raise RuntimeError(f'guest exited early: {console[-1200:]}')
                console.extend(chunk)
                if b'226V_DONE\n' in console.replace(b'\r', b'') or b'226V_FAILED' in console:
                    break
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()
    rows = parse(console.decode(errors='replace'), release)
    return {'release': release, 'batches_ns': rows, 'peak_sample_c': max(samples),
            'ns_per_op': {k: median(row[k] for row in rows[1:]) / v for k, v in COUNTS.items()}}


def summarize(pairs):
    out = {}
    for name in COUNTS:
        base, tuned = ([pair[key]['ns_per_op'][name] for pair in pairs] for key in IMAGES)
        changes = [(t / b - 1) * 100 for t, b in zip(tuned, base)]
        out[name] = dict(generic_ns=median(base), custom_ns=median(tuned),
                         paired_pct=changes, median_pct=median(changes),
                         faster_pairs=sum(x < 0 for x in changes))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in IMAGES:
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--smoke', action='store_true', help='one pair only')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('choose a new output path')
    if not {4, 5} <= os.sched_getaffinity(0):
        parser.error('requires host CPUs 4 and 5')
    for key in IMAGES:
        check_image(getattr(args, key), key)
    with tempfile.TemporaryDirectory() as temp:
        binary, ramdisk = Path(temp) / 'init', Path(temp) / 'rd.gz'
        sp.run(['gcc', *FLAGS, '-o', binary, ROOT / 'guest.c'], check=True)
        ramdisk.write_bytes(initramfs(binary.read_bytes()))
        pairs = []
        report = dict(host=os.uname().release, machine=os.uname().machine,
                      model=next(x.split(':', 1)[1].strip() for x in Path('/proc/cpuinfo').read_text()
                                 .splitlines() if x.startswith('model name')),
                      images=IMAGES, counts=COUNTS, warmup_batches=1, smoke=args.smoke,
                      gcc=sp.check_output(['gcc', '--version'], text=True).splitlines()[0],
                      qemu=sp.check_output(['qemu-system-x86_64', '--version'], text=True).splitlines()[0],
                      flags=FLAGS, command=COMMAND, append=APPEND,
                      sha256={p.name: sha(p) for p in (binary, ramdisk, ROOT / 'guest.c', ROOT / 'context226.py', Path(__file__))},
                      before=snapshot(), pairs=pairs)
        run_pairs(args, ramdisk, report)
        print(json.dumps(report['summary'], indent=2))


def run_pairs(args, ramdisk, report):
    pairs = report['pairs']
    report['pmu_cpus'] = {key: read(Path('/sys/bus/event_source/devices') / key / 'cpus')
                          for key in ('cpu_core', 'cpu_atom')}
    report['status'] = 'incomplete'
    with args.output.open('x') as out:
        try:
            for i in range(1 if args.smoke else 8):
                pair = {}
                pairs.append(pair)
                for key in list(IMAGES)[::1 if i % 2 == 0 else -1]:
                    report['stage'] = dict(pair=i+1, variant=key)
                    result = boot(getattr(args, key), ramdisk, IMAGES[key][0])
                    pair[key] = result
                    print(i+1, key, result['ns_per_op'], result['peak_sample_c'], flush=True)
            report.update(summary=summarize(pairs), status='complete', stage='done')
        except BaseException as exc:
            report['error'] = type(exc).__name__
            raise
        finally:
            report['after'] = snapshot()
            json.dump(report, out, indent=2)
            out.write('\n')


if __name__ == '__main__':
    main()
