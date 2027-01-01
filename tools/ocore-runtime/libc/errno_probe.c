/* Freestanding, isolated Linux test process. Support comes from the pinned
 * upstream __set_thread_area and clone objects. No libc startup or allocator. */
#define _GNU_SOURCE
#include "pthread_impl.h"
#include <stddef.h>

#if defined(__x86_64__)
#define START "mov (%rsp),%rdi\ncall run"
#define FIELD 52
#define TP_BIAS 0
#elif defined(__aarch64__)
#define START "ldr x0,[sp]\nbl run"
#define FIELD 36
#define TP_BIAS 200
#elif defined(__riscv) && __riscv_xlen == 64
#define START "ld a0,0(sp)\ncall run"
#define FIELD 36
#define TP_BIAS 200
#else
#error Unsupported probe architecture
#endif

__asm__(".text\n.globl _start\n_start:\n" START "\n");
_Static_assert(sizeof(int) == 4 && sizeof(void *) == 8, "LP64");
_Static_assert(offsetof(struct pthread, errno_val) == FIELD, "musl errno offset");
#ifdef TLS_ABOVE_TP
_Static_assert(sizeof(struct pthread) + TP_OFFSET == TP_BIAS, "musl thread pointer");
#else
_Static_assert(TP_BIAS == 0, "musl thread pointer");
#endif

extern int * ___errno_location(void);
/* Force genuine calls to both symbol names, even through a const declaration. */
static int *(*volatile direct)(void) = __errno_location;
static int *(*volatile alias_name)(void) = ___errno_location;
static struct {
    struct pthread tcb;
    unsigned char pad[64];
} __attribute__((aligned(64))) state[2];
static unsigned char stack[65536] __attribute__((aligned(16)));
static int report[2][6], complete;
static long child_tid;

static _Noreturn void quit(int status)
{
    __syscall(SYS_exit_group, status);
    __builtin_trap();
}

static int *observe(int n)
{
    int *slot = direct();
    int *alias = alias_name();
    struct pthread *t = &state[n].tcb;
    if (slot != &t->errno_val || slot != alias || slot != direct())
        quit(42);
    report[n][0] = (intptr_t)slot - (intptr_t)TP_ADJ(t);
    report[n][1] = (intptr_t)slot - (intptr_t)t;
    report[n][2] = *slot;
    *alias = n ? -55191 : 80807;
    report[n][3] = *direct();
    report[n][4] = state[1-n].tcb.errno_val;
    return slot;
}

static int child(void *arg)
{
    (void)arg;
    child_tid = __syscall(SYS_gettid);
    int *slot = observe(1);
    report[1][5] = *slot;
    __atomic_store_n(&complete, 1, __ATOMIC_RELEASE);
    return 0;
}

_Noreturn void run(long argc)
{
    if (argc < 1 || argc > 4) quit(40);
    struct pthread *left = &state[0].tcb, *right = &state[1].tcb;
    left->self = left;
    right->self = right;
    left->errno_val = -1703;
    right->errno_val = argc == 3 ? 4492 : 4491;

    if (__set_thread_area(TP_ADJ(left))) quit(41);
    int *main_slot = observe(0);
    void *child_tp = TP_ADJ(argc == 2 ? left : right);
    if (argc == 4) {
#if defined(__x86_64__)
        /* FS:0 load must observe the wrong self word in this negative case. */
        right->self = left;
#else
        child_tp = (char *)child_tp + 8;
#endif
    }
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
        CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS;
    int tid = __clone(child, stack + sizeof stack, flags, 0, NULL, child_tp, NULL);
    if (tid <= 0) quit(43);
    while (!__atomic_load_n(&complete, __ATOMIC_ACQUIRE))
        __syscall(SYS_sched_yield);
    if (tid != child_tid || child_tid == __syscall(SYS_gettid)) quit(44);
    if (main_slot != direct() || main_slot != alias_name()) quit(45);
    report[0][5] = *main_slot;
    if (__syscall(SYS_write, 1, report, sizeof report) != sizeof report) quit(46);
    quit(0);
}
