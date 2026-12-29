"""Run process-bound name lookup against the real serialized x86-64 registries.

The host supplies page-table hooks and a forbidden image provider. Only a
test copy exposes registry fields for independent denial controls. No CPL3
trap, hardware page-table switch or simultaneous execution is claimed here.
"""

import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

if __package__:
    from . import test_process_current_identity as registry
else:
    import test_process_current_identity as registry


HARNESS = registry.REGISTRY_CARRIER + r'''
#define NS(n) _O_runtime__domain_namespace__##n
extern uint8_t NS(STATES)[4];
extern uint32_t NS(GENERATIONS)[4];
extern uint64_t NS(PROCESS_HANDLES)[16];
extern uint64_t P(current_process_id)(void);
extern uint64_t NS(init)(void),NS(create)(size_t,uint64_t);
extern uint64_t NS(bind_process)(uint64_t,uint64_t),NS(unbind_process)(uint64_t,uint64_t);
extern uint64_t NS(vfs_bind_path)(uint64_t,uint64_t,const char *,size_t,uint64_t);
extern uint64_t NS(vfs_resolve_for_process)(uint64_t,const char *,size_t);
extern uint64_t NS(begin_teardown)(uint64_t),NS(release_quiescent_processes)(uint64_t);
extern uint64_t NS(finish_teardown)(uint64_t);
extern uint32_t NS(process_refs)(uint64_t),D(child_refs)(uint64_t);
extern bool NS(invariants_hold)(void),NS(is_draining)(uint64_t),C(invariants_hold)(void);
extern uint64_t D(create_domain)(size_t,uint64_t,uint64_t,uint64_t),D(destroy_domain)(uint64_t);
extern uint64_t C(install_for_owner)(uint64_t,size_t,uint64_t,uint64_t,uint64_t);
extern uint64_t C(validate_for_owner)(uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t C(close_for_owner)(uint64_t,uint64_t);
extern size_t FR(free_frames)(void),C(live_slots_for_owner)(uint64_t);

enum { DEBUG = 1, DEBUG_WRITE = 1, TRANSFER = 4 };
static const char path[] = "/svc/local";
#define resolve(p) NS(vfs_resolve_for_process)(p,path,sizeof path-1)
#define bind(ns,p,cap) NS(vfs_bind_path)(ns,p,path,sizeof path-1,cap)

struct principal { uint64_t p, ns, cs, as, cap, domain; };
static struct principal install(size_t slot,uint64_t domain,uint64_t cs,uint64_t obj,
                                uint64_t shared_ns) {
    CHECK(cs && M(set_quota_for_owner)(cs,8));
    uint64_t as = A(create_native_for_owner)(cs);
    CHECK(as);
    uint64_t p = P(install_for_owner)(slot,101+slot,domain,as,cs,
                                      0x7000+slot*4096,0x01000000,0x01400000);
    CHECK(p);
    uint64_t ns = shared_ns ? shared_ns : NS(create)(slot,domain);
    uint64_t cap = C(install_for_owner)(cs,0,obj,DEBUG,DEBUG_WRITE);
    CHECK(ns && cap);
    return (struct principal){p,ns,cs,as,cap,domain};
}

static void expect(struct principal a,uint64_t object) {
    CHECK(P(current_process_matches)(a.p));
    CHECK(C(live_slots_for_owner)(a.cs) == 1);
    uint64_t cap = resolve(a.p);
    CHECK(cap && cap == a.cap);
    CHECK(C(validate_for_owner)(a.cs,cap,DEBUG,DEBUG_WRITE) == object);
    CHECK(!C(validate_for_owner)(a.cs,cap,DEBUG,TRANSFER));
    CHECK(C(live_slots_for_owner)(a.cs) == 1);
    CHECK(NS(invariants_hold)() && C(invariants_hold)());
    printf("pid=%u ns-generation=%llu /svc/local: object %llu, write only, 1 slot: PASS\n",
           (unsigned)P(current_process_id)(),(unsigned long long)(a.ns >> 32),
           (unsigned long long)object);
}

static void reap(struct principal a) {
    CHECK(C(close_for_owner)(a.cs,a.cap) && P(begin_reap)(a.p));
    CHECK(A(destroy)(a.as) && C(begin_cspace_drain)(a.cs) && C(destroy_cspace)(a.cs));
    CHECK(P(finalize_reap)(a.p));
}

static void drain(struct principal a) {
    CHECK(P(stop_process)(a.p,0));
    CHECK(NS(begin_teardown)(a.ns) && NS(is_draining)(a.ns));
    CHECK(!bind(a.ns,a.p,a.cap));
    CHECK(!resolve(a.p) && !NS(bind_process)(a.ns,a.p));
    CHECK(NS(release_quiescent_processes)(a.ns) && !NS(process_refs)(a.ns));
    CHECK(NS(finish_teardown)(a.ns) && NS(invariants_hold)());
    reap(a);
    CHECK(!D(child_refs)(a.domain));
}

int main(void) {
    void *frames = NULL;
    CHECK(!posix_memalign(&frames,4096,1048576));
    CHECK(FR(init)((uintptr_t)frames,(uintptr_t)frames+1048576));
    CHECK(C(init)() && M(init)() && MAP(init)());
    uint64_t da = D(init)(), db = D(create_domain)(1,55,1,1);
    CHECK(da && db && P(init)() && NS(init)() && A(install_bootstrap)((uintptr_t)root_table));
    size_t baseline = FR(free_frames)();
    struct principal a = install(0,da,C(cspace_handle_for_slot)(1),1010,0);
    struct principal b = install(1,db,C(cspace_handle_for_slot)(2),2020,0);
    CHECK(a.cs != b.cs && a.ns != b.ns && a.cap == b.cap);
    CHECK(!NS(bind_process)(a.ns,b.p) && !bind(a.ns,a.p,a.cap));
    CHECK(NS(bind_process)(a.ns,a.p) && bind(a.ns,a.p,a.cap));
    CHECK(!resolve(a.p) && !resolve(0));  // no running process
    CHECK(P(scheduler_switch_to)(b.p) == 102 && !resolve(b.p));  // unbound
    CHECK(NS(bind_process)(b.ns,b.p) && !resolve(b.p));       // no inherited path
    puts("B /svc/local: denied unbound, then absent before provisioning: PASS");
    CHECK(!bind(a.ns,b.p,b.cap) && bind(b.ns,b.p,b.cap));
    CHECK(!bind(b.ns,b.p,b.cap) && !resolve(a.p));
    expect(b,2020);

    // Normal teardown first stops the process. Isolate the namespace checks
    // here with B still current; restore each field before the next case.
    CHECK(NS(STATES)[1] == 1 && NS(GENERATIONS)[1] == (b.ns >> 32));
    NS(STATES)[1] = 2;
    CHECK(NS(is_draining)(b.ns) && P(current_process_matches)(b.p) && !resolve(b.p));
    NS(STATES)[1] = 1;
    CHECK(resolve(b.p) == b.cap);
    NS(GENERATIONS)[1]++;
    CHECK(!resolve(b.p));  // the stored namespace generation is now stale
    NS(GENERATIONS)[1]--;
    CHECK(resolve(b.p) == b.cap && !NS(PROCESS_HANDLES)[5]);
    NS(PROCESS_HANDLES)[5] = b.p;
    CHECK(!resolve(b.p));  // ambiguous membership
    NS(PROCESS_HANDLES)[5] = 0;
    expect(b,2020);
    puts("B running /svc/local: forced drain, stale generation, duplicate member denied: PASS");
    CHECK(P(scheduler_switch_to)(a.p) == 101 && !resolve(b.p));
    expect(a,1010);
    CHECK(!NS(vfs_resolve_for_process)(a.p,path,sizeof path-2));
    CHECK(!NS(vfs_resolve_for_process)(a.p,path,0));
    CHECK(!NS(vfs_resolve_for_process)(a.p,path,65));
    puts("same path + equal CSpace-relative handles, distinct objects; wrong caller denied: PASS");

    CHECK(NS(unbind_process)(a.ns,a.p) && !resolve(a.p));
    CHECK(NS(bind_process)(a.ns,a.p) && !resolve(a.p));
    CHECK(bind(a.ns,a.p,a.cap));
    CHECK(P(scheduler_switch_to)(b.p) == 102);
    uint64_t old = b.cap;
    CHECK(C(close_for_owner)(b.cs,old) && !resolve(b.p));
    b.cap = C(install_for_owner)(b.cs,0,3030,DEBUG,DEBUG_WRITE);
    CHECK(b.cap && b.cap != old && !resolve(b.p));
    CHECK(NS(unbind_process)(b.ns,b.p) && NS(bind_process)(b.ns,b.p));
    CHECK(!bind(b.ns,b.p,old) && bind(b.ns,b.p,b.cap));
    expect(b,3030);
    puts("unbind clears aliases; closed and recycled capability rejected: PASS");

    CHECK(P(scheduler_deschedule_current)() == b.p);
    CHECK(!NS(begin_teardown)(b.ns));  // cannot drain an eligible owner
    drain(b);
    CHECK(P(scheduler_switch_to)(a.p) == 101);
    expect(a,1010);
    CHECK(P(scheduler_deschedule_current)() == a.p);
    struct principal next = install(1,db,C(create_cspace)(2),4040,0);
    CHECK(next.p != b.p && next.ns != b.ns && next.cs != b.cs);
    CHECK(!NS(bind_process)(b.ns,next.p) && !NS(bind_process)(next.ns,b.p));
    CHECK(NS(bind_process)(next.ns,next.p) && P(scheduler_switch_to)(next.p) == 102);
    CHECK(!resolve(next.p) && !resolve(b.p) && !bind(b.ns,next.p,next.cap));
    CHECK(bind(next.ns,next.p,next.cap));
    expect(next,4040);
    CHECK(!resolve(b.p) && P(scheduler_deschedule_current)() == next.p);
    drain(next);

    // Same live namespace, separate authority: unbinding one member must
    // remove only that member's alias, even when the paths are identical.
    struct principal peer = install(1,da,C(create_cspace)(2),5050,a.ns);
    CHECK(NS(bind_process)(a.ns,peer.p) && NS(process_refs)(a.ns) == 2);
    CHECK(P(scheduler_switch_to)(peer.p) == 102 && !resolve(peer.p));
    CHECK(bind(a.ns,peer.p,peer.cap));
    expect(peer,5050);
    CHECK(P(scheduler_switch_to)(a.p) == 101);
    expect(a,1010);
    CHECK(NS(unbind_process)(a.ns,peer.p) && NS(process_refs)(a.ns) == 1);
    CHECK(P(stop_process)(peer.p,0));
    reap(peer);
    expect(a,1010);
    CHECK(P(scheduler_deschedule_current)() == a.p);
    puts("shared namespace: member-local lookup and unbind: PASS");
    drain(a);
    CHECK(D(destroy_domain)(db) && D(destroy_domain)(da));
    CHECK(!image_calls && NS(invariants_hold)() && C(invariants_hold)());
    CHECK(FR(free_frames)() == baseline);
    printf("free frames before=%zu after=%zu; remaining domain children=0\n",
           baseline,FR(free_frames)());
    free(frames);
    printf("namespace + process reuse, survivor, reclamation: PASS (%u checks)\n",checks);
}
'''


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64",
                     "native carrier requires Linux x86_64")
class ProcessNamespaceTests(unittest.TestCase):
    def test_process_bound_alias_lifecycle(self):
        compiler = Path(os.environ.get("OCOREC_BIN", registry.ROOT / "target/debug/ocorec")).resolve()
        clang = shutil.which("clang")
        objcopy = shutil.which("objcopy")
        if not compiler.is_file() or not clang or not objcopy:
            if os.environ.get("OCORE_PROCESS_IDENTITY_REQUIRED") == "1":
                self.fail("built ocorec, clang and objcopy are required")
            self.skipTest("built ocorec, clang and objcopy are required")
        runtime = registry.ROOT / "ocore/runtime/x86_64"
        sources = [runtime / (name + ".oc") for name in [*registry.MODULES, "domain_namespace"]]
        with tempfile.TemporaryDirectory(prefix="process-namespace-") as directory:
            out = Path(directory)
            (out / "provider.oc").write_text(registry.PROVIDER)
            (out / "harness.c").write_text(HARNESS)
            subprocess.run([compiler, "provider.oc", *sources, "--target", "x86_64-unknown-none",
                            "--emit", "obj", "-o", "kernel.o"], cwd=out, check=True, timeout=120)
            fields = ("STATES", "GENERATIONS", "PROCESS_HANDLES")
            expose = ["--globalize-symbol=_O_runtime__domain_namespace__" + f for f in fields]
            subprocess.run([objcopy, *expose, "kernel.o", "test-visible.o"],
                           cwd=out, check=True, timeout=30)
            self.assertEqual(registry.allocated_sections(out / "kernel.o"),
                             registry.allocated_sections(out / "test-visible.o"))
            subprocess.run([clang, "-O2", "-fno-pie", "-no-pie", "harness.c", "test-visible.o",
                            "-o", "probe"], cwd=out, check=True, timeout=60)
            subprocess.run([out / "probe"], cwd=out, check=True, timeout=30)


if __name__ == "__main__":
    unittest.main()
