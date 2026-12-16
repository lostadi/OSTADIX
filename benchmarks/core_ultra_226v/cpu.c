/* Linux x86-64 GCC probe. cpu.py supplies a reproducible 64 KiB stdin. */
#define _GNU_SOURCE
#include <inttypes.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { BYTES = 65536 };

/* noipa prevents hoisting an invariant kernel out of the timed loop. */
__attribute__((noipa, optimize("no-tree-vectorize")))
static uint64_t masks(const unsigned char *data)
{
    uint64_t total = 0;
    for (unsigned i = 0; i < BYTES / 16; ++i) {
        uint64_t ready, busy;
        memcpy(&ready, data + i * 16, 8);
        memcpy(&busy, data + i * 16 + 8, 8);
        /* Force one fallback bit so ctz always receives a nonzero mask. */
        uint64_t pool = (ready & ~busy) | (UINT64_C(1) << (i % 64));
        total += 64 * __builtin_popcountll(pool) + __builtin_ctzll(pool);
    }
    return total;
}

__attribute__((noipa))
static uint64_t fnv1a(const unsigned char *data)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < BYTES; ++i)
        h = (h ^ data[i]) * UINT64_C(1099511628211);
    return h;
}

static int pinned(int cpu)
{
    cpu_set_t set;
    return sched_getaffinity(0, sizeof set, &set) == 0 &&
           CPU_COUNT(&set) == 1 && CPU_ISSET(cpu, &set) && sched_getcpu() == cpu;
}

static uint64_t ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0)
        exit(3);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    char *end;
    long cpu = strtol(argv[1], &end, 10);
    if (!*argv[1] || *end || cpu < 0 || cpu >= CPU_SETSIZE)
        return 2;
    long loops = strtol(argv[3], &end, 10);
    if (*end || loops <= 0 || loops > 1000000)
        return 2;
    uint64_t (*work)(const unsigned char *) =
        !strcmp(argv[2], "masks") ? masks : !strcmp(argv[2], "fnv1a") ? fnv1a : NULL;
    if (!work)
        return 2;

    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    unsigned char data[BYTES];
    if (sched_setaffinity(0, sizeof set, &set) || !pinned(cpu))
        return 4;
    if (fread(data, 1, BYTES, stdin) != BYTES || getchar() != EOF || ferror(stdin))
        return 5;

    uint64_t total = 0, value = 0;
    int first = sched_getcpu();
    uint64_t start = ns();
    for (long i = 0; i < loops; ++i) {
        value = work(data);
        total += value;
    }
    uint64_t elapsed = ns() - start;
    int last = sched_getcpu();
    if (!pinned(cpu) || first != cpu || last != cpu)
        return 4;
    printf("%d %d %" PRIu64 " %016" PRIx64 " %016" PRIx64 "\n",
           first, last, elapsed, total, value);
    return 0;
}
