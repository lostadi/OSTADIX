/* Linux x86-64 only. Observe a fixed forward REP STOSB and, where requested,
 * resume exactly once after a controlled fault in a private data mapping. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
#if !defined(__x86_64__) || !defined(__linux__) || defined(__ILP32__)
#error requires Linux x86-64 SysV LP64
#endif

enum { SAMPLE = 320, PAD = 16, PAGE = 4096 };
static unsigned char *start, *boundary;
static volatile sig_atomic_t restarted;
extern const char site_stosb[];

static void snapshot(uint64_t sig, uint64_t code, uint64_t trap,
                     uint64_t site, uint64_t addr, uint64_t flags,
                     uint64_t rax, uint64_t rdi, uint64_t rcx) {
    uint64_t words[] = {sig, code, trap, site, addr, flags & 0xcd5,
                        rax, rdi - (uintptr_t)start, rcx};
    if (write(STDOUT_FILENO, words, sizeof words) != sizeof words ||
        write(STDOUT_FILENO, start - PAD, SAMPLE) != SAMPLE)
        _exit(111);
}

static void fault(int sig, siginfo_t *info, void *frame) {
    greg_t *g = ((ucontext_t *)frame)->uc_mcontext.gregs;
    if (restarted || sig != SIGSEGV || info->si_code != SEGV_ACCERR ||
        !(g[REG_ERR] & 2) || info->si_addr != boundary || (uintptr_t)g[REG_RIP] != (uintptr_t)site_stosb)
        _exit(112);
    restarted = 1;
    snapshot(sig, info->si_code, g[REG_TRAPNO], 1, 1, g[REG_EFL],
             g[REG_RAX], g[REG_RDI], g[REG_RCX]);
    /* Detect a repeat beginning at the original destination. Touch only
     * already writable bytes. Leave the saved signal context unchanged. */
    for (volatile unsigned char *p = start; p < boundary; ++p)
        *p = 0x7b;
    /* Linux syscall here avoids calling a libc wrapper from a signal handler. */
    long rc;
    __asm__ volatile ("syscall" : "=a"(rc) : "a"((long)SYS_mprotect),
                      "D"(boundary), "S"((long)PAGE), "d"((long)(PROT_READ | PROT_WRITE))
                      : "rcx", "r11", "cc", "memory");
    if (rc != 0) _exit(113);
}

int main(int argc, char **argv) {
    if (argc != 4 || sysconf(_SC_PAGESIZE) != PAGE) return 1;
    unsigned long count = strtoul(argv[1], NULL, 10);
    unsigned long prefix = strtoul(argv[2], NULL, 10);
    unsigned long value = strtoul(argv[3], NULL, 0);
    if (count < 1 || count > SAMPLE - 2 * PAD || prefix > count ||
        (value != 0xbadc0ffeedcafe00UL && value != 0xbadc0ffeedcafea5UL))
        return 2;
    unsigned char *mapping = mmap(NULL, PAGE * 2, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 3;
    memset(mapping, 0x5a, PAGE * 2);
    boundary = mapping + PAGE;
    start = boundary - prefix;
    struct sigaction action = {.sa_sigaction = fault, .sa_flags = SA_SIGINFO};
    if (sigemptyset(&action.sa_mask) || sigaction(SIGSEGV, &action, NULL) ||
        mprotect(boundary, PAGE, PROT_READ)) return 4;
    unsigned char *dest = start;
    unsigned long flags;
    __asm__ volatile (
        "cld\n\t"
        "mov $0x80, %%r8b\n\t"
        "sub $1, %%r8b\n\t"
        ".globl site_stosb\n"
        "site_stosb: rep stosb\n\t"
        "pushfq\n\tpop %3"
        : "+D"(dest), "+c"(count), "+a"(value), "=r"(flags)
        : : "r8", "cc", "memory");
    snapshot(0, 0, 0, 0, 0, flags, value, (uintptr_t)dest, count);
    return 0;
}
