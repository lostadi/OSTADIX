/* Static Linux LP64 diagnostic. The provider never calls a signal API. */
#define _GNU_SOURCE
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(__linux__) || !defined(__LP64__)
#error Requires LP64 Linux
#endif
#if defined(TRACE_CROSS)
#if !defined(__aarch64__) && !(defined(__riscv) && __riscv_xlen == 64 && defined(__riscv_float_abi_double))
#error Requires AArch64 or RV64GC LP64D
#endif
#elif !defined(__x86_64__)
#error Requires x86-64 Linux
#endif
_Static_assert(sizeof(int) == 4 && sizeof(sigset_t) == 128, "expected native ABI");
extern int __GI___sigprocmask(int, const sigset_t *, sigset_t *);
extern int __sigprocmask(int, const sigset_t *, sigset_t *);
extern _Thread_local volatile int slot __asm__("errno");
_Thread_local volatile int __wrap___libc_errno;
static _Thread_local struct {
    int armed, calls, status, how;
    const sigset_t *in;
    sigset_t *out;
} rec;
int __GI___pthread_sigmask(int how, const sigset_t *in, sigset_t *out) {
    if (!rec.armed)
        _Exit(70);
    rec.calls++;
    rec.how = how;
    rec.in = in;
    rec.out = out;
    if (out)
        memset(out, 0x91, sizeof(*out));
    return rec.status;
}
enum { WORKERS = 3, CODES = 7, CALLS = 3 * 4 * CODES };
static const int codes[CODES] = {0, 22, -1, INT_MIN, INT_MAX, 1, 0};
static const int hows[4] = {0, 1, 2, -11223344};
static int (*const entries[])(int, const sigset_t *, sigset_t *) = {__GI___sigprocmask, __sigprocmask,
                                                                    sigprocmask};
static pthread_barrier_t all;
static volatile int *addresses[WORKERS], *traps[WORKERS];
static int observed[WORKERS][CALLS][11];
static void sync_threads(void) {
    int rc = pthread_barrier_wait(&all);
    if (rc != 0 && rc != PTHREAD_BARRIER_SERIAL_THREAD)
        _Exit(71);
}
static void *worker(void *arg) {
    uintptr_t t = (uintptr_t)arg;
    addresses[t] = &slot;
    traps[t] = &__wrap___libc_errno;
    sync_threads();
    for (unsigned j = 0; j < WORKERS; j++)
        if (addresses[j] == &__wrap___libc_errno ||
            (j != t && (addresses[j] == &slot || traps[j] == &__wrap___libc_errno)))
            _Exit(72);
    for (unsigned i = 0; i < CALLS; i++) {
        unsigned entry = i / (4 * CODES), p = (i / CODES) % 4;
        int n = codes[(i + t) % CODES];
        int seed = 700000 + 1000 * (int)t + (int)i;
        sigset_t in, out, a, b;
        memset(&in, 0x55, sizeof in);
        memset(&out, 0xaa, sizeof out);
        memset(&a, 0x55, sizeof a);
        memset(&b, p & 2 ? 0x91 : 0xaa, sizeof b);
        const sigset_t *src = p & 1 ? &in : NULL;
        sigset_t *dst = p & 2 ? &out : NULL;
        rec.in = NULL;
        rec.out = NULL;
        rec.calls = 0;
        rec.status = n;
        rec.armed = 1;
        sync_threads();
        slot = seed;
        __wrap___libc_errno = -seed;
        int r = entries[entry](hows[p], src, dst);
        int err = slot, redirected = __wrap___libc_errno;
        rec.armed = 0;
        sync_threads();
        int row[] = {r,
                     err,
                     rec.calls,
                     rec.how,
                     rec.in == src,
                     rec.out == dst,
                     memcmp(&a, &in, sizeof a) == 0,
                     memcmp(&b, &out, sizeof b) == 0,
                     slot,
                     redirected,
                     __wrap___libc_errno};
        memcpy(observed[t][i], row, sizeof row);
    }
    return NULL;
}
int main(void) {
    pthread_t th[WORKERS - 1];
    if (pthread_barrier_init(&all, NULL, WORKERS))
        return 73;
    for (uintptr_t j = 1; j < WORKERS; j++)
        if (pthread_create(th + j - 1, NULL, worker, (void *)j))
            return 74;
    worker(NULL);
    for (unsigned j = 1; j < WORKERS; j++)
        if (pthread_join(th[j - 1], NULL))
            return 75;
    return fwrite(observed, sizeof observed, 1, stdout) != 1;
}
