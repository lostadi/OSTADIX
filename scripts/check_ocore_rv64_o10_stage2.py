#!/usr/bin/env python3
"""Gate O-core stage-2 admission and an actual QEMU HLV.D replacement.

This is an isolated single-hart HS fixture, not a production O10 monitor.
The H-disabled CPU must take the explicit refusal path in S mode.
"""
import argparse
import hashlib
import json
import platform
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'ocore/runtime/riscv64/o10_stage2.oc'
CARRIER = ROOT / 'ocore/boot/riscv64/o10_stage2.S'
FIXTURES = ROOT / 'tests/fixtures'

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def run(cmd, evidence, timeout=60):
    cmd = [str(x) for x in cmd]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    evidence['commands'].append({'argv':cmd, 'returncode':result.returncode,
                                'stdout':result.stdout,'stderr':result.stderr})
    if result.returncode:
        raise RuntimeError(str(cmd) + ': ' + result.stderr + result.stdout)
    return result.stdout

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ocorec', required=True)
    ap.add_argument('--qemu', default='qemu-system-riscv64')
    ap.add_argument('--output', type=Path)
    args = ap.parse_args()
    compiler = shutil.which(args.ocorec)
    qemu = shutil.which(args.qemu)
    clang = shutil.which('clang')
    lld = shutil.which('ld.lld')
    nm = shutil.which('llvm-nm')
    objdump = shutil.which('llvm-objdump')
    if not all((compiler,qemu,clang,lld,nm,objdump)):
        raise SystemExit('UNMET: built ocorec, QEMU RV64 system, clang, LLD and LLVM inspection tools required')
    host = platform.machine()
    if platform.system() != 'Linux' or host not in ('x86_64','aarch64','riscv64'):
        raise SystemExit('UNMET: hosted policy fixture requires Linux on x86_64, AArch64 or RV64')
    start = FIXTURES/'ocore_rv64_o10_hs_start.S'
    hs_c = FIXTURES/'ocore_rv64_o10_hs.c'
    hs_ld = FIXTURES/'ocore_rv64_o10_hs.ld'
    host_c = FIXTURES/'ocore_rv64_o10_stage2.c'
    paths = [SOURCE,CARRIER,start,hs_c,hs_ld,host_c,Path(__file__)]
    evidence = {'schema':'ostadix.rv64-o10-stage2/v1','complete':False,
                'scope':'hosted policy + single-hart QEMU HS G-stage and no-H S-mode refusal',
                'host':platform.platform(),'host_isa':host,'sources':{str(f.relative_to(ROOT)):sha(f) for f in paths},
                'commands':[]}
    with tempfile.TemporaryDirectory(prefix='rv64-o10-stage2-') as directory:
        d=Path(directory)
        try:
            evidence['tools'] = {'ocorec_sha256':sha(Path(compiler)), 'qemu':run([qemu,'--version'],evidence),
                                 'clang':run([clang,'--version'],evidence)}
            host_o=d/'host.o'
            rv_o=d/'rv.o'
            for isa,obj in [(host,host_o),('riscv64',rv_o)]:
                run([compiler,SOURCE,'--target',isa+'-unknown-none','--emit','obj','--keep-asm','-o',obj],evidence)
            host_flags=['-march=rv64gc','-mabi=lp64'] if host=='riscv64' else []
            run([clang,*host_flags,'-Wall','-Wextra','-Werror',host_c,host_o,'-o',d/'host-test'],evidence)
            if 'admission: PASS' not in run([d/'host-test'],evidence):
                raise RuntimeError('hosted policy witness absent')
            run([clang,'--target=riscv64-unknown-none','-march=rv64gch','-mabi=lp64',
                 '-c',CARRIER,'-o',d/'carrier.o'],evidence)
            run([lld,'-r',rv_o,d/'carrier.o','-o',d/'rv-stage2.o'],evidence)
            if run([nm,'-u',d/'rv-stage2.o'],evidence).strip():
                raise RuntimeError('unresolved native stage2 symbols')
            disassembly=run([objdump,'-d','--mattr=+h',d/'carrier.o'],evidence)
            if disassembly.count('hfence.gvma')!=3 or disassembly.count('csrw\thgatp')!=2:
                raise RuntimeError('missing native CSR/fence instruction witness')
            run([clang,'--target=riscv64-unknown-none','-march=rv64gch','-mabi=lp64','-mcmodel=medany',
                 '-mno-relax','-msmall-data-limit=0','-O2','-ffreestanding','-fno-builtin','-nostdlib','-static',
                 '--ld-path='+lld,'-Wl,--no-relax','-Wl,-T,'+str(hs_ld),start,hs_c,d/'rv-stage2.o','-o',d/'hs.elf'],evidence)
            for enabled,witness in [('true','RV64 O10 HS Sv39x4 replacement: real HLV.D translations PASS'),
                                    ('false','RV64 O10 HS absent: explicit refusal PASS')]:
                output=run([qemu,'-machine','virt','-cpu','rv64,h='+enabled,'-m','128M','-smp','1',
                            '-bios','none','-kernel',d/'hs.elf','-nographic','-no-reboot'],evidence,timeout=20)
                if output.strip()!=witness:
                    raise RuntimeError('missing H='+enabled+' exact witness: '+repr(output))
                print(witness)
            evidence['artifacts']={name:sha(d/name) for name in ['host.o','rv.o','carrier.o','rv-stage2.o','hs.elf']}
            evidence['complete']=True
        finally:
            if args.output:
                args.output.write_text(json.dumps(evidence,indent=2)+'\n')
    print('RV64 O10 stage2 gate PASS (emulation; no physical hardware or full O10 parity)')

if __name__=='__main__':
    main()
