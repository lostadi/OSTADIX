#include <stdint.h>
#include <assert.h>
#include <stdio.h>

extern uint64_t rv_o10_stage2_prepare(uint64_t, uint64_t, uint64_t,
                                    uint64_t, uint64_t, uint64_t *);
extern uint64_t rv_o10_stage2_replace(uint64_t, uint64_t, uint64_t,
                                    uint64_t, uint64_t, uint64_t);
static uint64_t call_count, current, response;
// Independent hosted carrier. Deliberately cannot execute privileged CSRs.
uint64_t rv_o10_hgatp_switch(uint64_t expected, uint64_t requested) {
    ++call_count;
    if (expected != current) return 3;
    if (response) return response;
    current = requested;
    return 0;
}
int main(void) {
    uint64_t out = UINT64_MAX;
    for (uint64_t caps = 0; caps < 15; ++caps) {
        assert(rv_o10_stage2_prepare(caps,56,14,0x4000,1,&out)==1);
        assert(out==UINT64_MAX);
        assert(rv_o10_stage2_replace(caps,56,14,0x4000,1,0)==1);
    }
    assert(call_count==0);
    assert(rv_o10_stage2_prepare(15,56,14,0x4000,1,0)==2);
    const uint64_t bad[][4] = {{13,14,0x4000,0},{57,14,0x4000,0},
      {56,15,0x4000,0},{56,14,0,0},{56,14,0x1000,0},
      {56,14,UINT64_C(1)<<56,0},{39,14,UINT64_C(1)<<39,0},
      {56,14,0x4000,16384},{56,0,0x4000,1},{56,6,0x4000,64}};
    for (unsigned i=0; i<sizeof bad/sizeof bad[0]; ++i) {
        assert(rv_o10_stage2_prepare(15,bad[i][0],bad[i][1],bad[i][2],bad[i][3],&out)==2);
        assert(out==UINT64_MAX);
        assert(rv_o10_stage2_replace(15,bad[i][0],bad[i][1],bad[i][2],bad[i][3],0)==2);
    }
    assert(call_count==0);
    for (unsigned bits=0; bits<=14; ++bits) {
       uint64_t max = (UINT64_C(1)<<bits)-1;
       uint64_t root = (UINT64_C(1)<<56)-0x4000;
       assert(rv_o10_stage2_prepare(15,56,bits,root,max,&out)==0);
       const uint64_t independent = UINT64_C(0x8000000000000000) +
                                   (max*UINT64_C(0x100000000000)) + root/4096;
       assert(out==independent);
    }
    assert(rv_o10_stage2_replace(15,56,14,0x4000,1,0)==0);
    assert(current==UINT64_C(0x8000100000000004));
    assert(rv_o10_stage2_replace(15,56,14,0x8000,2,0)==3);
    assert(current==UINT64_C(0x8000100000000004));
    response=4;
    assert(rv_o10_stage2_replace(15,56,14,0x8000,2,current)==4);
    assert(current==UINT64_C(0x8000100000000004));
    assert(call_count==3);
    puts("RV64 O10 stage2 admission: PASS (host policy, simulated CSR carrier)");
}
