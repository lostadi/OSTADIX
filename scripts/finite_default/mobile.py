#!/usr/bin/env python3
"""Pack two trusted AArch64 ocorec assembly outputs for the serial benchmark.

Usage: python3 mobile.py before.s after.s SerialTune.O
Run O SerialTune.O on AArch64 Linux/Termux with Python 3 and clang.
See bench.py for the pinned source extraction, opaque memory adapters and oracle.
For a same-compiler comparison, compile before.s with --no-finite and after.s
with default options. Generate both with --target aarch64-unknown-none --emit asm.
"""
import argparse
import base64
import hashlib
import inspect
import json
from pathlib import Path
import re
import sys
import textwrap
import zlib
sys.dont_write_bytecode = True
import bench


def prefix_globals(source, prefix):
    """The .s files are assembled separately. Only global names collide."""
    names = re.findall(r'(?m)^\s*\.(?:globl|global)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$',source)
    bench.must({'begin_batch','config_batch','serial_batch'} <= set(names), 'missing batch exports')
    bench.must(not any(name.startswith(prefix) for name in names),'prefix collision')
    expr = '(?:' + '|'.join(map(re.escape, sorted(set(names)))) + r')(?![.\w])'
    pattern = r'(?<![.\w])' + expr
    new = re.sub(pattern, lambda m:prefix+m[0],source)
    bench.must(re.sub(r'(?<![.\w])'+prefix+'(?='+expr+')','',new)==source,'symbol roundtrip')
    return new


def harness():
    # The same timed functions and verification as bench.py. Accept the
    # corpus from stdin and use affinity-mask checks even on Android versions
    # with no declaration for sched_getcpu().
    s=bench.HARNESS
    s=s.replace('int main(int argc,char **argv) {',r"""
static int pinned_to(int cpu){
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if(sched_getaffinity(0,sizeof allowed,&allowed))return 0;
    for(int i=0;i<(int)CPU_SETSIZE;i++)
        if(!!CPU_ISSET(i,&allowed)!=(i==cpu))return 0;
    return 1;
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"--cpus")){
        cpu_set_t allowed;
        CPU_ZERO(&allowed);
        check(!sched_getaffinity(0,sizeof allowed,&allowed),"CPU mask");
        for(int i=0;i<(int)CPU_SETSIZE;i++)if(CPU_ISSET(i,&allowed))printf("%d ",i);
        putchar('\n');
        return 0;
    }
""")
    s=s.replace('argc==3','argc==2').replace('cpu<CPU_SETSIZE','cpu<(int)CPU_SETSIZE')
    s=s.replace('sched_getcpu()==cpu','pinned_to(cpu)')
    s=s.replace('FILE *f=fopen(argv[2],"rb"); check(f!=NULL,"fixture missing");','FILE *f=stdin;')
    s=s.replace('CLOCK_MONOTONIC_RAW','CLOCK_MONOTONIC')
    bench.must('fopen(' not in s and 'sched_getcpu()' not in s,'harness mismatch')
    return s


PREAMBLE='''O^(
# O SerialTune.O   |   AArch64 Linux / Termux with Python 3 and clang
# Generated native O-core control parsers. In-memory serial frames only.
# Optional: SERIAL_CPUS=0,4,7 O SerialTune.O
# No command dispatch, device I/O, privileged access or network.
python^(
import base64,hashlib,json,os,platform,random,re,shutil,statistics,struct,subprocess,tempfile,zlib
from pathlib import Path

'''

DRIVER=r'''
def execute(args, tmp, data=b""):
    proc=subprocess.run(args,cwd=tmp,input=data,capture_output=True,timeout=120)
    if proc.returncode:
        raise RuntimeError(str(args[0])+" failed, exit "+str(proc.returncode)+"\n"+
                           proc.stderr.decode(errors="replace")[-2400:])
    return proc.stdout.decode()

def replay(tmp, assets):
    must(platform.machine().lower() in ("aarch64","arm64"),"AArch64 host required")
    cc=shutil.which("clang")
    must(cc,"clang is required in Termux")
    for name in ("before.s","after.s","harness.c"):
        (tmp/name).write_text(assets[name])
    flags=["-O2","-std=c11","-fPIE","-pie","-Wl,-z,noexecstack","harness.c","before.s","after.s","-o","measure"]
    execute([cc]+flags,tmp)
    cpus=sorted(map(int,execute(["./measure","--cpus"],tmp).split()))
    must(cpus,"empty CPU affinity mask")
    requested=os.environ.get("SERIAL_CPUS","").strip()
    selected=list(dict.fromkeys(map(int,requested.split(",")))) if requested else cpus
    must(all(x in cpus for x in selected),"Unavailable CPU. Allowed IDs are "+str(cpus))
    # Use the local benchmark ELF as public binary test data. The corpus and
    # its independent expected outputs travel in memory through an anonymous pipe.
    payload=(tmp/"measure").read_bytes()
    must(payload[:4]==bytes([127,69,76,70]),"expected executable ELF")
    train_n=1024
    n=2048
    train_trials=6
    trials=10
    train_cases,train_body=make_corpus(random.Random(424242).randbytes(160*train_n),train_n,train_trials)
    cases,body=make_corpus(payload,n,trials)
    must(all(p["input_sha256"]!=q["input_sha256"] for p,q in zip(train_cases,cases)),"corpus overlap")
    print("O-core AArch64 |",execute([cc,"--version"],tmp).splitlines()[0])
    print("source",assets["revision"],"LUT symbols",assets["tables"])
    print("original assembly SHA256",assets["source_hashes"])
    print("ELF SHA256",sha(payload),"training and holdout SHA256",sha(train_body),sha(body))
    print("allowed",cpus,"testing",selected,"train",train_n,"holdout",n,"trials",train_trials,trials)
    print("In-memory parsers. No serial device, boot or command execution.")
    def sample(cpu, data, size, reps):
        lines=execute(["./measure",str(cpu)],tmp,data).splitlines()
        must(len(lines)==len(cases)*(reps+1)*2,"incomplete timing output")
        result=[]
        for idx in range(len(cases)):
            samples=[row.split() for row in lines if row.split()[0]==str(idx)]
            sums={r[-1] for r in samples}
            must(len(sums)==1 and len(samples)==2*(reps+1),"verification failed")
            timings=[]
            for j in range(2):
                elapsed=[int(ns) for _,trial,v,ns,_ in samples if int(v)==j and int(trial)>0]
                must(len(elapsed)==reps and min(elapsed)>0,"incomplete timings")
                timings.append(statistics.median(elapsed)/size)
            result.append(timings)
        return result
    hits=0
    worst=1.
    names=["original","table"]
    print("cpu workload | training pick | holdout original -> table ns/frame | speedup | pick / best")
    for cpu in selected:
        training=sample(cpu,train_body,train_n,train_trials)
        picked=[int(pair[1]<pair[0]) for pair in training]
        observed=sample(cpu,body,n,trials)
        for case,pick,pair in zip(cases,picked,observed):
            a,b=pair
            hits+=int(pair[pick]==min(pair))
            ratio=pair[pick]/min(pair)
            worst=max(worst,ratio)
            print(cpu,case["name"],names[pick],"%.2f -> %.2f ns  %.3fx  %.3fx"%(a,b,a/b,ratio))
    print("holdout wins",hits,"of",len(cases)*len(selected),"worst selected/best %.3fx"%worst)
    print("PASS all bytes and return counts. Holdout frames per implementation per CPU",len(cases)*n,
          "including",sum(x["rejected"] for x in cases),"invalid frames.")
with tempfile.TemporaryDirectory(prefix="ostadix-serial-") as tmp:
    replay(Path(tmp),json.loads(payload_bytes))
)_python
)_O
'''


def bundle(before,after):
    data={"harness.c":harness(),"revision":bench.REV,"source_hashes":[],"tables":[]}
    for key,path,prefix in [('before.s',before,'base_'),('after.s',after,'fast_')]:
        asm=path.read_bytes()
        data['source_hashes'].append(hashlib.sha256(asm).hexdigest())
        source=asm.decode()
        data[key]=prefix_globals(source,prefix)
        data['tables'].append(len(bench.validate_tables(source, key == 'after.s')))
    bench.must(data['source_hashes'][0]!=data['source_hashes'][1],"identical assembly")
    content = PREAMBLE+"\n".join(inspect.getsource(f) for f in [bench.must,bench.sha,bench.commands,bench.make_corpus])
    raw=json.dumps(data,separators=(',',':')).encode()
    encoded=base64.b64encode(zlib.compress(raw,9)).decode()
    content+='\npayload_bytes=zlib.decompress(base64.b64decode(\n'
    content+=''.join('    '+repr(part)+'\n' for part in textwrap.wrap(encoded,120))
    content+='))\nmust(sha(payload_bytes)=='+repr(hashlib.sha256(raw).hexdigest())+',"damaged payload")\n'
    content+=DRIVER
    bench.must(chr(36) not in content,'O splice in embedded source')
    compile(content.split('python^(\n',1)[1].rsplit(')_python',1)[0],'<SerialTune.O>','exec')
    return content


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('before','after','output'):
        parser.add_argument(name,type=Path)
    options=parser.parse_args()
    result=bundle(options.before,options.after)
    with options.output.open('x') as f:
        f.write(result)
    print(options.output.name,len(result),'bytes',hashlib.sha256(result.encode()).hexdigest())
