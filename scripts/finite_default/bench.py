#!/usr/bin/env python3
"""Compare the original and finite-table O-core serial parsers on x86-64 Linux.

Pass the same absolute ocorec path twice for an isolated comparison of
--no-finite versus the current default. With two different compiler binaries
the first executable is treated as the unmodified predecessor and is invoked
without new flags. Use --no-finite to opt the first compiler out explicitly.

The source repository is read-only. Use a new or empty results directory.
Requires Python 3, clang, GNU nm and objcopy, and the pinned source files or
their commit in a local Git checkout. No deployment, hardware I/O or network.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import statistics
import struct
import subprocess
import sys

REV = "2db037af6ac4037b18c0e61a359ee20f582980d2"
SERIAL = "ocore/runtime/x86_64/serial_control.oc"
KERNEL = "ocore/kernel/native-cluster/main.oc"
PINS = {SERIAL:"7c0548bb4c617f7db5e533f4fb76018a05d45617d5afc9d600e27251fddb55ed",
        KERNEL:"52655cc4ed69798ba9d2e458fbaabd7a36d075ef416fe3760a3e09bf5f8af6e6"}
TARGET = "x86_64-unknown-none"

def sha(b):
    return hashlib.sha256(b).hexdigest()

def must(pred, message):
    if not pred:
        raise ValueError(message)

def validate_tables(asm, optimized):
    """Confirm the expected transformation before accepting a timing result.

    install.rs makes a private __finite_lut_<source> for each eligible body.
    typeck::item_symbol adds the module prefix. Function numbers are unstable.
    Check the two actual consumers and each of the 256 possible result bytes.
    """
    labels = re.findall(r"(?m)^([A-Za-z_]\w*__finite_lut_\w*):", asm)
    if not optimized:
        must(not labels, "baseline contains a finite table. Use --no-finite or a predecessor")
        return {}
    must(len(labels) == len(set(labels)) == 2,
         f"expected exactly two fresh finite tables, found {labels}")
    verified = {}
    for module, function_name, invalid in (
        ("runtime__serial_control", "hex_value", 16),
        ("kernel__native_cluster", "unhex", 255),
    ):
        stem = "_O_" + module + "__"
        matches = [label for label in labels if re.fullmatch(stem + r"__finite_lut_[0-9]+", label)]
        must(len(matches) == 1, f"expected one fresh table for {function_name}, found {matches}")
        name = matches[0]
        table = re.search(r"(?m)^" + name + r":\s*\.byte[ \t]+([^\n]+)", asm)
        must(table is not None, "missing initialized data for " + name)
        data = bytes(int(v.strip(), 0) for v in table[1].split(","))
        expected = bytes(int(chr(i), 16) if chr(i) in "0123456789abcdef" else invalid
                         for i in range(256))
        must(data == expected, "wrong table bytes for " + function_name)
        symbol = stem + function_name
        body = re.search(r"(?ms)^" + symbol + r":\n(.*?)^\.size " + symbol + ",", asm)
        must(body is not None and re.search(r"\b" + name + r"\b", body[1]),
             f"{function_name} does not use {name}")
        verified[name] = {"function":symbol,"bytes":len(data),"sha256":sha(data)}
    return verified

def run(args, cwd=None):
    job = subprocess.run(list(map(str,args)), cwd=cwd, capture_output=True, timeout=180)
    if job.returncode:
        raise RuntimeError(f'{list(map(str, args))} exit {job.returncode}\n'+
                           (job.stdout + job.stderr).decode(errors="replace")[-3500:])
    return job.stdout

def pinned(repo,name):
    f=repo/name
    v=f.read_bytes() if f.is_file() else b""
    if sha(v)!=PINS[name]:
        v=run(["git","-C",repo,"show",REV+":"+name])
    must(sha(v)==PINS[name],"pinned source mismatch: "+name)
    return v

def function(source, name):
    return re.search(r"(?ms)^(?:unsafe )?fn "+name+r"\(.*?^\}\n",source).group()

def wrapper(native):
    const=re.search(r"(?m)^const DEADLINE_CYCLES:.*?;$",native).group()
    state=re.search(r"(?m)^static mut CONFIG:.*?;$",native).group()
    return r"""module kernel::native_cluster;
use runtime::serial_control::init as parser_init;
use runtime::serial_control::parse as parser_run;
use runtime::serial_control::invariants_hold;
use runtime::serial_control::last_digest_word;
use runtime::serial_control::last_command_kind;
use runtime::serial_control::last_argument_zero;
use runtime::serial_control::last_argument_one;

""" + const+"\n"+state+"\n"+r"""
// Test hardware adapters. A frame is 320 hexadecimal bytes and LF.
// No privileged instructions, device ports, command execution or networking.
static mut FRAME_ADDRESS: usize = 0;
static mut FRAME_INDEX: usize = 0;

unsafe fn ocore_native_cycles() -> u64 {
    if FRAME_INDEX > 321 { return DEADLINE_CYCLES; }
    return FRAME_INDEX as u64;
}

unsafe fn try_read_byte(result: *mut u8) -> u64 {
    if FRAME_INDEX >= 321 {
        FRAME_INDEX += 1;
        return 0;
    }
    let data: *const u8 = FRAME_ADDRESS as *const u8;
    volatile_store(result, volatile_load(data + FRAME_INDEX));
    FRAME_INDEX += 1;
    return 1;
}

""" + function(native,"unhex")+"\n"+function(native,"read_config")+r"""
@export
@no_mangle
pub unsafe fn begin_batch() -> u64 {
    return parser_init();
}

@export
@no_mangle
pub unsafe fn config_batch(data: *const u8, count: usize, output_words: *mut u8) -> u64 {
    let mut i: usize = 0;
    let mut accepted: u64 = 0;
    while i < count {
        FRAME_ADDRESS = (data + i * 321) as usize;
        FRAME_INDEX = 0;
        let mut ok: u8 = 0;
        if read_config() {
            accepted += 1;
            ok = 1;
        }
        volatile_store(output_words + i * 161, ok);
        let mut k: usize = 0;
        while k < 160 {
            volatile_store(output_words + i * 161 + 1 + k, CONFIG[k]);
            k += 1;
        }
        i += 1;
    }
    return accepted;
}

@export
@no_mangle
pub unsafe fn serial_batch(data: *const u8, count: usize, output_words: *mut u64) -> u64 {
    let mut i: usize = 0;
    let mut accepted: u64 = 0;
    while i < count {
        let kind: u64 = parser_run(data + i * 73, 73);
        if kind != 0 { accepted += 1; }
        let entry: *mut u64 = output_words + i * 8;
        volatile_store(entry, kind);
        volatile_store(entry + 1, last_command_kind());
        volatile_store(entry + 2, last_argument_zero());
        volatile_store(entry + 3, last_argument_one());
        let mut word: usize = 0;
        while word < 4 {
            volatile_store(entry + 4 + word, last_digest_word(word));
            word += 1;
        }
        i += 1;
    }
    if !invariants_hold() { return 0xffff_ffff_ffff_ffff; }
    return accepted;
}
"""

HARNESS = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdlib.h>
#include <sched.h>
#include <string.h>
#include <time.h>
#define DECL(N) extern uint64_t N##begin_batch(void); \
 extern uint64_t N##serial_batch(const uint8_t*,size_t,uint64_t*); \
 extern uint64_t N##config_batch(const uint8_t*,size_t,uint8_t*)
DECL(base_);
DECL(fast_);
static void check(int ok,const char *msg){if(!ok){fprintf(stderr,"%s\n",msg);exit(1);}}
static uint64_t ns(void) {
    struct timespec t;
    check(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0,"clock failed");
    return (uint64_t)t.tv_sec*1000000000U+(uint64_t)t.tv_nsec;
}
static uint64_t checksum(const uint8_t *v,size_t n) {
    uint64_t h=14695981039346656037ULL;
    for(size_t i=0;i<n;i++)h=(h^v[i])*1099511628211ULL;
    return h;
}
static void load(FILE *f,void *dst,size_t n) {
    check(fread(dst,1,n,f)==n,"fixture truncated");
}
int main(int argc,char **argv) {
    check(argc==3,"arguments");
    int cpu=atoi(argv[1]);
    check(cpu>=0&&cpu<CPU_SETSIZE,"CPU out of range");
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu,&set);
    check(!sched_setaffinity(0,sizeof set,&set)&&sched_getcpu()==cpu,"pinning failed");
    FILE *f=fopen(argv[2],"rb"); check(f!=NULL,"fixture missing");
    check(base_begin_batch()==1 && fast_begin_batch()==1,"parser init");
    for(unsigned mode=0;mode<4;mode++){
        int serial=(mode%2)==0;
        uint64_t header[3];load(f,header,sizeof header);
        size_t n=header[0], accepted=header[1],trials=header[2];
        size_t inbytes=n*(serial?73:321),outbytes=n*(serial?64:161);
        check(n>0&&n<=65536&&trials<=100,"fixture count");
        uint8_t *in=malloc(inbytes),*want=malloc(outbytes),*out=malloc(outbytes);
        check(in&&want&&out,"memory");load(f,in,inbytes);load(f,want,outbytes);
        for(size_t i=0;i<=trials;i++){
            uint8_t first;load(f,&first,1);check(first<=1,"bad order");
            for(unsigned j=0;j<2;j++){
                unsigned variant=first^j;
                memset(out,0xa5,outbytes);
                check(sched_getcpu()==cpu,"CPU changed");
                uint64_t start=ns();
                uint64_t ok=serial?
                    (variant?fast_serial_batch:base_serial_batch)(in,n,(uint64_t*)out):
                    (variant?fast_config_batch:base_config_batch)(in,n,out);
                uint64_t elapsed=ns()-start;
                check(sched_getcpu()==cpu,"CPU changed");
                if(ok!=accepted || memcmp(out,want,outbytes)!=0){
                    size_t k=0;while(k<outbytes && out[k]==want[k])k++;
                    fprintf(stderr,"mismatch case=%u fast=%u accepted=%"PRIu64"/%zu offset=%zu\n",
                            mode,variant,ok,accepted,k);
                    return 2;
                }
                printf("%u %zu %u %"PRIu64" %016"PRIx64"\n",mode,i,variant,elapsed,checksum(out,outbytes));
            }
        }
        free(in); free(out); free(want);
    }
    check(fgetc(f)==EOF,"fixture trailing data");
    fclose(f);
    return 0;
}
"""

def commands(payload, serial, mixed, n):
    # Record 0 always fully overwrites the prior state. Include every possible
    # byte in both high and low positions, then corrupt each position in turn.
    data=bytearray()
    expected=bytearray()
    valid=0
    state=bytearray(160)
    for i in range(n):
        raw=payload[160*i:160*(i+1)]
        encoded=bytearray((hashlib.sha256(raw).hexdigest() if serial else raw.hex()).encode())
        width=len(encoded)
        if mixed:
            k=i-1
            if 0<=k<512: encoded[k//256]=k%256
            elif 512<=k<512+width: encoded[k-512]=ord("G")
            elif k==512+width and serial: encoded[:]=b"0"*64
            elif i>900 and i%4==1: encoded[(i*137)%width]=ord("!")
        if serial:
            record=b"activate "+encoded
            if mixed and i==852:record=b"X"+record[1:]
            data.extend(record)
            ok=bool(re.fullmatch(b'activate [0-9a-f]{64}',record)) and encoded!=b"0"*64
            words=struct.unpack(">4Q",bytes.fromhex(encoded.decode())) if ok else (0,0,0,0)
            kind=3 if ok else 0
            expected.extend(struct.pack("<8Q",kind,kind,0,0,*words))
        else:
            terminal=b"Z" if mixed and i==852 else b"\n"
            data.extend(encoded+terminal)
            prefix=re.match(b"[0-9a-f]*",encoded).group()
            prefix=prefix[:len(prefix)//2*2]
            state[:len(prefix)//2]=bytes.fromhex(prefix.decode())
            ok=len(prefix)==320 and terminal==b"\n"
            expected.append(ok)
            expected.extend(state)
        valid+=int(ok)
    return data,expected,valid

def make_corpus(elf,n,trials):
    rng=random.Random(20261222)
    data=(elf*((160*n+len(elf)-1)//len(elf)))[:160*n]
    body=bytearray()
    cases=[]
    for mixed in (False,True):
        for serial in (True,False):
            x,y,accepted=commands(data,serial,mixed,n)
            name=("serial_activate" if serial else "kernel_config")+("_mixed" if mixed else "_valid")
            must(0<accepted<n if mixed else accepted==n,"bad fixture")
            orders=[0,1]*(trials//2)+([rng.randrange(2)] if trials%2 else [])
            rng.shuffle(orders)
            body+=struct.pack("<QQQ",n,accepted,trials)+x+y+bytes([rng.randrange(2)]+orders)
            cases.append(dict(name=name,records=n,accepted=accepted,rejected=n-accepted,
                              input_bytes=len(x),output_bytes=len(y),input_sha256=sha(x),
                              output_sha256=sha(y),first_variant_by_trial=orders))
    return cases,body

def benchmark(args):
    must(sys.platform.startswith("linux") and platform.machine()=="x86_64","requires x86-64 Linux")
    must(args.baseline.is_absolute() and args.optimized.is_absolute(),"absolute ocorec paths required")
    must(1024<=args.records<=65536 and 4<=args.trials<=100,"use 1024..65536 records and 4..100 trials")
    allowed=sorted(os.sched_getaffinity(0))
    core=allowed[-1] if args.cpu is None else args.cpu
    must(core in allowed,"unavailable CPU")
    binaries = {"base":sha(args.baseline.read_bytes()), "fast":sha(args.optimized.read_bytes())}
    same_binary = binaries["base"] == binaries["fast"]
    disable_baseline = same_binary or args.no_finite
    out=args.work.resolve()
    out.mkdir(parents=True,exist_ok=True)
    must(not any(out.iterdir()),"supply a fresh output directory")
    serial=pinned(args.repo,SERIAL)
    native=pinned(args.repo,KERNEL).decode()
    caller=wrapper(native)
    (out/"serial_control.oc").write_bytes(serial)
    (out/"native_test.oc").write_text(caller)
    (out/"harness.c").write_text(HARNESS)
    elf=args.elf.read_bytes()
    must(elf.startswith(b"\x7fELF") and len(elf)>320,"ELF fixture required")
    cases,body=make_corpus(elf,args.records,args.trials)
    (out/"corpus.bin").write_bytes(body)
    model=next((v.split(":",1)[1].strip() for v in Path('/proc/cpuinfo').read_text().splitlines()
                if v.startswith("model name")),"")
    info=dict(source_commit=REV,source_sha256=PINS,wrapper_sha256=sha(caller.encode()),
              harness_sha256=sha(HARNESS.encode()),payload_name=args.elf.name,payload_sha256=sha(elf),
              corpus_sha256=sha(body),target=TARGET,os=platform.release(),cpu=core,model=model,
              clang=run(["clang","--version"]).decode().splitlines()[0],trials=args.trials,
              clock="CLOCK_MONOTONIC_RAW",warmup_pairs=1,compilers={},cases=cases,
              same_compiler=same_binary,baseline_no_finite=disable_baseline)
    print("Baseline", "--no-finite" if disable_baseline else "predecessor default",
          "| optimized default | CPU", core)
    for tag,compiler in [("base",args.baseline),("fast",args.optimized)]:
        cmd=["--target",TARGET,"--emit","obj","--keep-asm","-o",tag+".o","serial_control.oc","native_test.oc"]
        if tag == "base" and disable_baseline:
            cmd.insert(0, "--no-finite")
        run([compiler]+cmd,out)
        must(sha(compiler.read_bytes()) == binaries[tag], "compiler changed during build")
        asm=(out/(tag+".s")).read_text()
        verified=validate_tables(asm, tag=="fast")
        obj=(out/(tag+".o")).read_bytes()
        run(["objcopy","--prefix-symbols="+tag+"_",tag+".o",tag+".linked.o"],out)
        names=run(["nm","-S","--defined-only",tag+".o"],out).decode().splitlines()
        functions=[s for s in names if s.split()[-1].endswith(("__hex_value","__unhex","__parse_hex_word","__read_config"))]
        tables=[s for s in names if "__finite_lut_" in s]
        must(len(tables) == len(verified) and
             all(len(row.split()) == 4 and int(row.split()[1], 16) == 256 and
                 row.split()[2] == "r" and row.split()[3] in verified for row in tables),
             f"{tag}: object must contain exactly the validated local read-only tables")
        info["compilers"][tag]=dict(sha256=binaries[tag],argv=cmd,verified_tables=verified,
                object_sha256=sha(obj),object_bytes=len(obj),asm_sha256=sha(asm.encode()),
                symbols=functions,lookup_symbols=tables)
    link=["clang","-std=c11","-O2","-Wall","-Wextra","-Werror","-no-pie","-Wl,-z,noexecstack",
          "harness.c","base.linked.o","fast.linked.o","-o","measure"]
    run(link,out)
    info["link"]=link
    info["executable_sha256"]=sha((out/"measure").read_bytes())
    lines=run(["./measure",core,"corpus.bin"],out).decode().splitlines()
    (out/"timings.txt").write_text("\n".join(lines)+"\n")
    for idx,case in enumerate(cases):
        events=[row.split() for row in lines if row.split()[0]==str(idx)]
        sums=set(r[-1] for r in events)
        must(len(sums)==1 and len(events)==2*(1+args.trials),"incomplete results")
        case["checksum_fnv64"]=sums.pop()
        for j,tag in enumerate(["base","fast"]):
            runs=[int(ns) for _,trial,v,ns,_ in events if int(v)==j and int(trial)>0]
            must(len(runs)==args.trials and min(runs)>0,"missing timed samples")
            case[tag+"_ns_per_batch"]=runs
            case[tag+"_median_ns_per_record"]=statistics.median(runs)/args.records
        a,b=case["base_ns_per_batch"],case["fast_ns_per_batch"]
        case["median_ratio"]=statistics.median(a)/statistics.median(b)
        case["fast_wins"]=sum(x>y for x,y in zip(a,b))
        print(case["name"],"valid",case["accepted"],"invalid",case["rejected"],
              "base %.3f optimized %.3f ns/record %.3fx wins %d/%d"%(
                  case["base_median_ns_per_record"],case["fast_median_ns_per_record"],
                  case["median_ratio"],case["fast_wins"],args.trials),"checksum",case["checksum_fnv64"])
    print("LUT symbols",*[len(v["lookup_symbols"]) for v in info["compilers"].values()])
    (out/"report.json").write_text(json.dumps(info,indent=2)+"\n")

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("baseline","optimized","repo","work"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--cpu",type=int)
    parser.add_argument("--no-finite",action="store_true",
                        help="pass --no-finite only to the baseline (automatic for identical compiler binaries)")
    parser.add_argument("--elf",type=Path,default=Path("/bin/ls"))
    parser.add_argument("--records",type=int,default=2048)
    parser.add_argument("--trials",type=int,default=12)
    benchmark(parser.parse_args())
