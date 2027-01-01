/* Freestanding Linux observer. The generated source includes the three
   target syscall and _start sequences from the scalar conformance test. */
typedef __WCHAR_TYPE__ W;
typedef __SIZE_TYPE__ N;
_Static_assert(sizeof(W) == 4 && _Alignof(W) == 4 && sizeof(N) == 8, "wrong ABI");
_Static_assert(((W)-1 < (W)0) == SIGNED_WCHAR, "wrong wchar_t profile");
extern W *wmemcpy(W *restrict, const W *restrict, N);
extern W *wmemmove(W *, const W *, N);
static const unsigned cases[][4] = {
#include "cases.inc"
};
static const unsigned bits[] = {
    0, 0xffffffffu, 0x80000000u, 0x7fffffffu, 1, 0xfffffffeu, 0x01020304u, 0xff00ff00u,
    0xd800u, 0x10ffffu, 0x7fc00001u, 0x80000001u, 0xffffu, 0x10000u, 0x41u, 0x5555aaaau
};
enum { guard = 1024, words = 2048 };
_Alignas(4096) static W memory[guard+words+guard];
#if defined(__x86_64__)
enum { protect_nr=10, write_nr=1 };
#else
enum { protect_nr=226, write_nr=64 };
#endif
static int send_bytes(const void *p, u64 n) {
    const char *data=p;
    while (n) {
        u64 written=syscall3(write_nr,1,(u64)data,n);
        if (!written || written>n) return 1;
        n-=written;
        data+=written;
    }
    return 0;
}
int conformance_main(void) {
    W *base = memory+guard;
    if (syscall3(protect_nr,(u64)memory,4096,0)
        || syscall3(protect_nr,(u64)(base+words),4096,0)) return 91;
    for (unsigned i=0; i<sizeof cases/sizeof cases[0]; ++i) {
        unsigned mode=cases[i][0], d=cases[i][1], s=cases[i][2], n=cases[i][3];
        if (mode>1 || d>=words || s>=words || n>words-d || n>words-s ||
            (!mode && (d>s ? d-s : s-d)<n)) return 92;
        unsigned seed=i%64;
        for (unsigned j=0;j<words;++j) {
            unsigned idx=(j+seed)%64;
            unsigned value = idx<16 ? bits[idx] ^ ((j/64)*0x45d9f3bu)
                                    : (j+1)*0x9e3779b1u + seed*0x62d5c935u;
            __builtin_memcpy(base+j,&value,4);
        }
        W *result=mode ? wmemmove(base+d,base+s,n) : wmemcpy(base+d,base+s,n);
        if (result!=base+d) return 93;
        unsigned header[6]={i,mode,d,s,n,(unsigned)((u64)result-(u64)base)};
        if (send_bytes(header,sizeof header) || send_bytes(base,4*words)) return 94;
    }
    return 0;
}
