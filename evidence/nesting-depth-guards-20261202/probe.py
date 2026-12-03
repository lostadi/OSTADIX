#!/usr/bin/env python3
"""Run one measurement probe of the ostadix-api test binary in a child process
with piped core dumps disabled, and report whether it returned or aborted."""
import os, resource, subprocess, sys

def run(binary, test, depth, stack, shape='O', timeout=600, cwd=None):
    env = dict(os.environ, PROBE_DEPTH=str(depth), PROBE_STACK=str(stack), PROBE_SHAPE=shape)
    def pre():
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))  # a limit of 1 suppresses a piped core dump
        resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))  # a runaway probe must fail, not swap the machine
    try:
        r = subprocess.run([binary, f'hosted_remote::node::tests::{test}', '--exact', '--ignored', '--nocapture'],
                           capture_output=True, env=env, preexec_fn=pre, timeout=timeout, cwd=cwd)
    except subprocess.TimeoutExpired:
        return 'timeout', ''
    text = (r.stdout + r.stderr).decode('utf-8', 'replace')
    line = next((l for l in text.splitlines() if l.startswith('PROBE-RESULT')), '')
    if r.returncode == 0 and line:
        return 'returned', line[len('PROBE-RESULT '):]
    if 'overflowed its stack' in text:
        return 'ABORT stack overflow', f'signal {-r.returncode}' if r.returncode < 0 else f'exit {r.returncode}'
    return f'exit {r.returncode}', text[-300:].replace('\n', ' | ')

def largest_returning(binary, test, stack, shape, lo=1, hi=1 << 22, cwd=None):
    """Largest depth in [lo, hi] at which the probe returns (binary search; assumes monotone)."""
    if run(binary, test, hi, stack, shape, cwd=cwd)[0] == 'returned':
        return hi
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if run(binary, test, mid, stack, shape, cwd=cwd)[0] == 'returned':
            lo = mid
        else:
            hi = mid
    return lo

if __name__ == '__main__':
    binary, test, depth, stack = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    shape = sys.argv[5] if len(sys.argv) > 5 else 'O'
    print(*run(binary, test, depth, stack, shape), sep=': ')
