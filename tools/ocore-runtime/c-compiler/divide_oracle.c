/* Native Linux x86-64 DIV/IDIV observations. Each case is a separate process. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <ucontext.h>
#include <unistd.h>
#if !defined(__x86_64__) || !defined(__linux__) || defined(__ILP32__)
#error requires Linux x86-64 SysV LP64
#endif

extern const char site_u32_ecx[];
extern const char site_u64_rcx[];
extern const char site_i32_ecx[];
extern const char site_i64_rcx[];
extern const char site_u32_eax[];
extern const char site_u64_rax[];
extern const char site_i32_eax[];
extern const char site_i64_rax[];
extern const char site_u32_edx[];
extern const char site_u64_rdx[];
extern const char site_i32_edx[];
extern const char site_i64_rdx[];

static void record(uint64_t status, uint64_t code, uint64_t trap, uint64_t pc,
                   uint64_t addr, uint64_t flags, uint64_t low, uint64_t high, uint64_t rcx) {
    uint64_t words[] = {status, code, trap, pc, addr, flags, low, high, rcx};
    ssize_t n = write(STDOUT_FILENO, words, sizeof words);
    _exit(n == sizeof words ? (status ? 128 + SIGFPE : 0) : 111);
}

static void fault(int sig, siginfo_t *info, void *frame) {
    greg_t *g = ((ucontext_t *)frame)->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_RIP];
    uint64_t site = 0;
    if (pc == (uintptr_t)site_u32_ecx) site = 1;
    if (pc == (uintptr_t)site_u64_rcx) site = 2;
    if (pc == (uintptr_t)site_i32_ecx) site = 3;
    if (pc == (uintptr_t)site_i64_rcx) site = 4;
    if (pc == (uintptr_t)site_u32_eax) site = 5;
    if (pc == (uintptr_t)site_u64_rax) site = 6;
    if (pc == (uintptr_t)site_i32_eax) site = 7;
    if (pc == (uintptr_t)site_i64_rax) site = 8;
    if (pc == (uintptr_t)site_u32_edx) site = 9;
    if (pc == (uintptr_t)site_u64_rdx) site = 10;
    if (pc == (uintptr_t)site_i32_edx) site = 11;
    if (pc == (uintptr_t)site_i64_rdx) site = 12;
    record(sig, info->si_code, g[REG_TRAPNO], site, pc == (uintptr_t)info->si_addr, g[REG_EFL] & 0x8d5,
           g[REG_RAX], g[REG_RDX], g[REG_RCX]);
}

/* Only architectural DIV results are constrained on success. Arithmetic
 * flags are undefined. The compiler sees all 64 bits of each operand. */
/* 0x80 - 1 yields OF=1 AF=1 CF=PF=ZF=SF=0. */
#define RUN(site,op,reg) __asm__ volatile("mov $0x80, %%r8d\ncmpb $1, %%r8b\n.globl site_" #site "\nsite_" #site ":\n" op " %%" reg \
                          : "+a"(low), "+d"(high), "+c"(rcx) : : "cc", "r8")

int main(int argc, char **argv) {
    if (argc != 5) return 100;
    uint64_t low = strtoull(argv[2], NULL, 16);
    uint64_t high = strtoull(argv[3], NULL, 16);
    uint64_t rcx = strtoull(argv[4], NULL, 16);
    /* RCX carries the separate divisor in cases 1 to 4. Cases 5 to 12
     * alias the dividend registers and must leave RCX unchanged. */
    struct sigaction action = {.sa_sigaction = fault, .sa_flags = SA_SIGINFO};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGFPE, &action, NULL)) return 101;
    switch (atoi(argv[1])) {
        case 1: RUN(u32_ecx, "divl", "ecx"); break;
        case 2: RUN(u64_rcx, "divq", "rcx"); break;
        case 3: RUN(i32_ecx, "idivl", "ecx"); break;
        case 4: RUN(i64_rcx, "idivq", "rcx"); break;
        case 5: RUN(u32_eax, "divl", "eax"); break;
        case 6: RUN(u64_rax, "divq", "rax"); break;
        case 7: RUN(i32_eax, "idivl", "eax"); break;
        case 8: RUN(i64_rax, "idivq", "rax"); break;
        case 9: RUN(u32_edx, "divl", "edx"); break;
        case 10: RUN(u64_rdx, "divq", "rdx"); break;
        case 11: RUN(i32_edx, "idivl", "edx"); break;
        case 12: RUN(i64_rdx, "idivq", "rdx"); break;
        default: return 102;
    }
    record(0, 0, 0, 0, 0, 0, low, high, rcx);
}
