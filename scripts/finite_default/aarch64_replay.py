#!/usr/bin/env python3
"""Run the two pinned AArch64 compiler outputs on an emulated bare-metal CPU.

Usage: python3 aarch64_replay.py aarch64-before.s aarch64-after.s
Requires bench.py, mobile.py, clang, ld.lld and qemu-system-aarch64.
This is a functional check. The guest has no serial devices, disks or network.
Only the verifier's fixed success/failure message and exit use semihosting.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
import bench
import mobile

# Do not semihost unknown guest code. These are the exact artifacts delivered.
PINS = ("f3145b1db7dad1fcefac30f75f645a318a16659b76815eb26b7572ec4aa6dc75",
        "55440ed032ba74179087cbb13977f65e93d7cb8361257a65b3c2afc739226012")
ROWS = 1024
PASS = "PASS AArch64 O-core scalar and parser replay"
LINKER = """ENTRY(_start)
SECTIONS {
  . = 0x40080000;
  .text : { *(.text.start) *(.text .text.*) }
  . = ALIGN(0x10000);
  .rodata : { *(.rodata .rodata.*) }
  . = ALIGN(0x10000);
  .data : { *(.data .data.*) }
  .bss (NOLOAD) : { *(.bss .bss.*) }
  ASSERT(. < 0x43000000, "image too large")
}
"""


def prepare(directory, paths):
    report = dict(test="bare-metal functional replay", assembly_sha256=list(PINS),
                  scalar_calls_per_variant=512, cases={})
    start = [""".section .text.start,"ax",%progbits
.global _start
_start:
    mov x9, #0x44000000
    mov sp, x9
"""]
    constants = ['.section .rodata,"a",%progbits']
    def blob(name, data):
        (directory/(name+".bin")).write_bytes(data)
        constants.extend([".balign 16", name+":", f'.incbin "{name}.bin"'])
    # Scalar oracles directly from the allowed byte alphabet.
    for label, bad in (("digit",16),("nibble",255)):
        blob(label, bytes(int(chr(b),16) if chr(b) in "0123456789abcdef" else bad
                          for b in range(256)))
    # Test both original batch entry points using the Python oracle. No time
    # measurements, guest system calls or interaction with an actual serial port.
    payload = bytes(range(256))*(ROWS*160//256)
    for mode, is_serial in (("serial",True),("config",False)):
        x, y, ok = bench.commands(payload,is_serial,True,ROWS)
        blob(mode+"_src", x)
        blob(mode+"_ref", y)
        report["cases"][mode]=dict(records=ROWS,accepted=ok,rejected=ROWS-ok,
                                   bytes=len(y),output_sha256=bench.sha(y))
    for index, (tag,path) in enumerate(zip(("base","fast"),paths)):
        raw=path.read_bytes()
        bench.must(bench.sha(raw)==PINS[index],"unexpected assembly digest for "+path.name)
        src=raw.decode()
        bench.validate_tables(src,index==1)
        # Assembly files retain separate local namespaces. Export two branch
        # stubs in each file to reach the original private scalar functions.
        variant=mobile.prefix_globals(src,tag+"_")
        variant+=f"""
.text
.balign 4
.global {tag}_digit
{tag}_digit:
    b _O_runtime__serial_control__hex_value
.global {tag}_nibble
{tag}_nibble:
    b _O_kernel__native_cluster__unhex
"""
        (directory/(tag+".s")).write_text(variant)
        for name in ("digit","nibble"):
            start.append(f"""
    mov x19, #0
check_{tag}_{name}:
    mov w0, w19
    bl {tag}_{name}
    ldr x3, ={name}
    ldrb w4, [x3,x19]
    cmp x0, x4
    b.ne failed
    add x19, x19, #1
    cmp x19, #256
    b.ne check_{tag}_{name}
""")
        start.append(f"    bl {tag}_begin_batch\n    cmp x0, #1\n    b.ne failed")
        for mode,case in report["cases"].items():
            start.append(f"""
    ldr x0, ={mode}_src
    mov x1, #{ROWS}
    ldr x2, =output
    bl {tag}_{mode}_batch
    cmp x0, #{case["accepted"]}
    b.ne failed
    ldr x2, =output
    ldr x3, ={mode}_ref
    ldr x4, ={case["bytes"]}
compare_{tag}_{mode}:
    ldrb w5, [x2]
    ldrb w6, [x3], #1
    cmp w5, w6
    b.ne failed
    eor w5, w5, #255
    strb w5, [x2], #1
    subs x4, x4, #1
    b.ne compare_{tag}_{mode}
""")
    start.append(f"""
    ldr x1, =success
    ldr x19, =good_exit
    b finish
failed:
    ldr x1, =failure
    ldr x19, =bad_exit
finish:
    mov x0, #4
    hlt #0xf000
    mov x1, x19
    mov x0, #0x20
    hlt #0xf000
    b .
    .ltorg
.section .rodata,"a",%progbits
success: .asciz "{PASS}\\n"
failure: .asciz "FAIL AArch64 O-core replay\\n"
.balign 8
good_exit: .quad 0x20026, 0
bad_exit: .quad 0x20026, 1
.bss
.balign 16
output: .skip {ROWS*161}
""")
    (directory/"boot.s").write_text("\n".join(start+constants)+"\n")
    (directory/"link.ld").write_text(LINKER)
    return report


def replay(directory,paths):
    result=prepare(directory,paths)
    for part in ("boot","base","fast"):
        bench.run(["clang","--target=aarch64-none-elf","-mcpu=cortex-a57",
                   "-c",part+".s","-o",part+".o"],directory)
    bench.run(["ld.lld","-m","aarch64elf","-T","link.ld","boot.o","base.o","fast.o",
               "-o","replay.elf"],directory)
    result["image_sha256"]=bench.sha((directory/"replay.elf").read_bytes())
    cmd=["qemu-system-aarch64","-machine","virt","-cpu","cortex-a57","-accel","tcg",
         "-smp","1","-m","128M","-nodefaults","-nographic","-serial","none",
         "-monitor","none","-nic","none","-no-reboot",
         "-semihosting-config","enable=on,target=native","-kernel","replay.elf"]
    result["qemu"]=bench.run([cmd[0],"--version"]).decode().splitlines()[0]
    result["argv"]=cmd
    proc=subprocess.run(cmd,cwd=directory,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL,timeout=60)
    output=proc.stdout.decode(errors="replace").strip()
    bench.must(proc.returncode==0 and PASS in output.splitlines(),
               f"qemu exit {proc.returncode}: "+output[-1500:])
    result["guest"]=output
    return result


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("before",type=Path)
    cli.add_argument("after",type=Path)
    args=cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="ocore-replay-") as tmp:
        print(json.dumps(replay(Path(tmp),(args.before,args.after)),indent=2))
