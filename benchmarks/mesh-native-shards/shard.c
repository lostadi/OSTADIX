
#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdlib.h>
static uint64_t mix(uint64_t x) {
 x ^= x >> 30; x *= UINT64_C(0xbf58476d1ce4e5b9);
 x ^= x >> 27; x *= UINT64_C(0x94d049bb133111eb);
 return x ^ (x >> 31);
}
int main(int argc, char **argv) {
 if(argc != 2) return 2;
 unsigned shard = (unsigned)strtoul(argv[1],NULL,10);
 if(shard >= 4) return 3;
#if defined(__riscv) && __riscv_xlen == 64
 const char *isa = "riscv64";
#elif defined(__aarch64__)
 const char *isa = "aarch64";
#elif defined(__x86_64__)
 const char *isa = "x86_64";
#else
 const char *isa = "other";
#endif
 uint64_t acc=0;
 for(uint64_t i=shard*UINT64_C(250000);i<(shard+1)*UINT64_C(250000);i++) acc ^= mix(i);
 printf("shard=%u compiler_isa=%s checksum=%" PRIu64 "\n",shard,isa,acc);
 return 0;
}
