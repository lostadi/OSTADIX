"""Non-identifying Linux host settings sampled at the boundaries of a run."""
from pathlib import Path
import os
import platform
import time


def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None


def snapshot():
    root = Path('/sys/devices/system/cpu')
    policies = ('scaling_driver', 'scaling_governor', 'energy_performance_preference')
    return dict(utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                kernel=platform.release(), machine=platform.machine(), python=platform.python_version(),
                model=next(x.split(':', 1)[1].strip() for x in Path('/proc/cpuinfo').read_text()
                           .splitlines() if x.startswith('model name')),
                loadavg=os.getloadavg(),
                ac_online=[read(p / 'online') for p in Path('/sys/class/power_supply').glob('*')
                           if read(p / 'type') == 'Mains'],
                policies={d.name: {k: read(d / 'cpufreq' / k) for k in policies}
                          for d in sorted(root.glob('cpu[0-9]*')) if d.name[3:].isdigit()},
                core_throttles={p.parents[1].name: int(p.read_text()) for p in
                                sorted(root.glob('cpu[0-9]*/thermal_throttle/core_throttle_count'))})
