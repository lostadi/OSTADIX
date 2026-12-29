#include <stdint.h>
extern uint64_t rv_o10_stage2_prepare(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t *);
extern uint64_t rv_o10_stage2_replace(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static uint64_t root_a[2048] __attribute__((aligned(16384)));
static uint64_t root_b[2048] __attribute__((aligned(16384)));
static uint64_t l1_a[512] __attribute__((aligned(4096)));
static uint64_t l1_b[512] __attribute__((aligned(4096)));
static uint64_t l0_a[512] __attribute__((aligned(4096)));
static uint64_t l0_b[512] __attribute__((aligned(4096)));
static uint64_t page_a[512] __attribute__((aligned(4096)));
static uint64_t page_b[512] __attribute__((aligned(4096)));
static void put(const char *s) {
    while (*s) *(volatile unsigned char*)0x10000000 = *s++;
}
static __attribute__((noreturn)) void finish(int result) {
    *(volatile uint32_t*)0x100000 = result ? ((uint32_t)result<<16)|0x3333 : 0x5555;
    for (;;) __asm__ volatile("wfi");
}
static void must(int ok, int code) {
    if (!ok) { put("RV64 O10 HS FAIL\n"); finish(code); }
}
void no_h(void) {
    uint64_t out=0;
    must(rv_o10_stage2_prepare(0,56,0,0x80004000,0,&out)==1 && out==0,1);
    must(rv_o10_stage2_replace(0,56,0,0x80004000,0,0)==1,2);
    put("RV64 O10 HS absent: explicit refusal PASS\n");
    finish(0);
}
static uint64_t pte(void *address, uint64_t flags) {
    return (((uint64_t)address)>>12)<<10 | flags;
}
static uint64_t load_guest(uint64_t addr) {
    uint64_t value;
    __asm__ volatile("hlv.d %0,(%1)" : "=r"(value) : "r"(addr) : "memory");
    return value;
}
static uint64_t hgatp(void) {
    uint64_t value;
    __asm__ volatile("csrr %0,hgatp":"=r"(value));
    return value;
}
void hs_test(void) {
    __asm__ volatile("csrw hstatus,zero; csrw vsatp,zero");
    root_a[0]=pte(l1_a,1); root_b[0]=pte(l1_b,1);
    l1_a[2]=pte(l0_a,1); l1_b[2]=pte(l0_b,1);
    l0_a[0]=pte(page_a,215); l0_b[0]=pte(page_b,215);
    page_a[0]=0x123456789abcdef0ULL; page_b[0]=0xfedcba9876543210ULL;
    uint64_t a, b, original=hgatp();
    // QEMU rv64 H+ permits Sv39x4, fixture intentionally uses VMID 0 only.
    must(rv_o10_stage2_prepare(15,56,0,(uint64_t)root_a,0,&a)==0,3);
    must(rv_o10_stage2_prepare(15,56,0,(uint64_t)root_b,0,&b)==0,4);
    must(rv_o10_stage2_replace(15,56,0,(uint64_t)root_a,0,original)==0,5);
    must(hgatp()==a && load_guest(0x400000)==page_a[0],6);
    must(rv_o10_stage2_replace(15,56,0,(uint64_t)root_b,0,original)==3,7);
    must(hgatp()==a && load_guest(0x400000)==page_a[0],8);
    must(rv_o10_stage2_replace(15,56,0,(uint64_t)root_b,0,a)==0,9);
    must(hgatp()==b && load_guest(0x400000)==page_b[0],10);
    must(rv_o10_stage2_replace(15,56,0,(uint64_t)root_a,0,b)==0,11);
    must(hgatp()==a && load_guest(0x400000)==page_a[0],12);
    put("RV64 O10 HS Sv39x4 replacement: real HLV.D translations PASS\n");
    finish(0);
}
