#!/usr/bin/env python3
"""Actual pidfd/process tests; run as root with the compiled checker path."""
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        raise SystemExit("Requires root and one compiled process-checker path")
    checker = str(Path(sys.argv[1]).resolve(strict=True))
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    read_end, write_end = os.pipe()
    ready_read, ready_write = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(write_end)
        os.close(ready_read)
        # Parentheses/spaces in comm must not shift the parsed start-time field.
        libc = ctypes.CDLL(None)
        if libc.prctl(15, ctypes.c_char_p(b"odd\n) ( name)"), 0, 0, 0) != 0:
            os._exit(2)
        os.write(ready_write, b"1")
        os.close(ready_write)
        os.read(read_end, 1)
        os._exit(0)
    os.close(read_end)
    os.close(ready_write)
    reaped = False
    cases = []

    def call(name, args, code, state=None, reason=None):
        result = subprocess.run([checker, *map(str, args)], capture_output=True,
                                text=True, timeout=5)
        assert result.returncode == code, (name, result.returncode, result.stderr)
        record = json.loads(result.stdout) if state else None
        if state:
            assert record["state"] == state, (name, record)
            if reason:
                assert record["reason"] == reason, (name, record)
        cases.append({"name": name, "exit_code": code, "result": record})
        return record

    try:
        assert os.read(ready_read, 1) == b"1"
        os.close(ready_read)
        stat = Path(f"/proc/{child}/stat").read_text()
        ticks = int(stat.rsplit(")", 1)[1].split()[19])
        alive = call("alive_with_unusual_comm", [child, ticks, 0], 0, "alive")
        assert alive["pid"] == child and alive["start_ticks"] == ticks
        assert alive["uid"] == 0 and alive["boot_id"] == boot
        call("same_boot", [child, ticks, 0, boot], 0, "alive")
        call("wrong_uid_is_unknown", [child, ticks, 1], 1, "unknown", "uid_mismatch")
        call("old_start_identity_dead", [child, ticks + 1, 0], 0, "dead", "different_start_ticks")
        previous_boot = "00000000-0000-0000-0000-000000000000"
        assert previous_boot != boot
        call("previous_boot_dead", [child, ticks, 0, previous_boot], 0, "dead", "different_boot")
        for index, args in enumerate([
            [], [0, ticks, 0], [-1, ticks, 0], ["+1", ticks, 0],
            ["1;id", ticks, 0], [child, 0, 0], [child, "18446744073709551616", 0],
            [child, ticks, "4294967296"], [child, ticks, 0, "invalid"],
            [child, ticks, 0, boot, "extra"],
        ]):
            call(f"invalid_args_{index}", args, 64)
        os.close(write_end)
        write_end = -1
        deadline = time.monotonic() + 5
        while Path(f"/proc/{child}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z":
            if time.monotonic() >= deadline:
                raise AssertionError("child did not exit")
            time.sleep(0.01)
        call("matched_zombie_dead", [child, ticks, 0, boot], 0, "dead", "matched_process_exited")
        assert os.waitpid(child, 0)[0] == child
        reaped = True
        call("reaped_identity_dead", [child, ticks, 0, boot], 0, "dead", "pid_absent")
    finally:
        if write_end >= 0:
            os.close(write_end)
        if not reaped:
            os.waitpid(child, 0)
    print(json.dumps({"passed": True, "cases": cases}, indent=2))


if __name__ == "__main__":
    main()
