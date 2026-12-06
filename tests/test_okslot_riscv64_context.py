"""Exercise the RV64 slot switch and nonlocal jump with distinct saved registers."""
import platform
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SLOT = Path(__file__).resolve().parents[1] / "ocore/slots/lkl"
PROBE = r"""
.macro seed base
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11
    li s\n, (\base + \n)
    .endr
.endm
.macro check base
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11
    li t0, (\base + \n)
    bne s\n, t0, failed
    .endr
.endm
.bss
.balign 16
    .zero 4096
worker_top:
worker_sp: .zero 8
caller_sp: .zero 8
entry_sp: .zero 8
jump_buf: .zero 1024
.text
.globl _start
_start:
    lla t0, entry_sp
    sd sp, 0(t0)
    seed 100
    lla a1, worker_top
    addi a1, a1, -112
    li t0, 42
    sd t0, 0(a1)
    lla t0, okslot_thread_entry
    sd t0, 96(a1)
    lla a0, caller_sp
    call okslot_switch
    check 100
    lla t0, entry_sp
    ld t0, 0(t0)
    bne sp, t0, failed
    seed 300
    lla a0, caller_sp
    lla a1, worker_sp
    ld a1, 0(a1)
    call okslot_switch
    check 300
    li a0, 0
    j terminate

.globl okslot_thread_main
okslot_thread_main:
    li t0, 42
    bne a0, t0, failed
    lla t0, worker_top
    bne sp, t0, failed
    seed 200
    lla a0, worker_sp
    lla a1, caller_sp
    ld a1, 0(a1)
    call okslot_switch
    check 200
    .irp val,0,-7
    lla a0, jump_buf
    call okslot_setjmp
    bnez a0, 1f
    seed 400
    addi sp, sp, -64
    lla a0, jump_buf
    li a1, \val
    call okslot_longjmp
    j failed
1:
    .if \val == 0
    li t0, 1
    .else
    li t0, \val
    .endif
    bne a0, t0, failed
    check 200
    lla t0, worker_top
    bne sp, t0, failed
    .endr
    lla a0, worker_sp
    lla a1, caller_sp
    ld a1, 0(a1)
    call okslot_switch
failed:
    li a0, 1
terminate:
    li a7, 94
    ecall
    unimp
.section .note.GNU-stack,"",@progbits
"""


class Rv64SlotContext(unittest.TestCase):
    def test_switch_and_longjmp(self):
        native = platform.machine() == "riscv64"
        cc = shutil.which("gcc" if native else "riscv64-linux-gnu-gcc")
        runner = [] if native else [shutil.which("qemu-riscv64")]
        if not cc or (runner and not runner[0]):
            self.skipTest("RV64 GCC and a matching execution environment required")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "probe.S"
            executable = Path(tmp) / "probe"
            source.write_text(PROBE)
            subprocess.run([cc, "-march=rv64imac_zicsr_zifencei", "-mabi=lp64",
                            "-mno-relax", "-mcmodel=medany", "-nostdlib", "-static", "-no-pie",
                            str(source), str(SLOT / "okslot_switch_riscv64.S"), "-o", str(executable)],
                           check=True, timeout=60)
            subprocess.run([*runner, str(executable)], check=True, timeout=10)
