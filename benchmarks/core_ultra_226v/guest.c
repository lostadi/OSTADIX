/* Static guest PID 1, or a pinned process when compiled with -DHOST_PROBE. */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#ifdef HOST_PROBE
#include <stdlib.h>
#endif

static void finish(const char *msg) __attribute__((noreturn));
static void finish(const char *msg)
{
    puts(msg);
    fflush(stdout);
#ifdef HOST_PROBE
    _exit(strcmp(msg, "226V_DONE") == 0 ? 0 : 1);
#else
    for (;;) pause(); /* The parent terminates its own QEMU child. */
#endif
/* Retain the guest error line IDs and original executable for earlier reports. */
#line 20
}

#define CHECK(condition) do { if (!(condition)) { \
    printf("226V_ERR line=%d errno=%d\n", __LINE__, errno); \
    finish("226V_FAILED"); } } while (0)

static uint64_t now(void)
{
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

#ifdef HOST_PROBE
int main(int argc, char **argv)
{
    const pid_t expected_tid = getpid();
    if (argc != 2 || expected_tid == 1) return 2;
    char *end;
    long cpu = strtol(argv[1], &end, 10);
    CHECK(*argv[1] && !*end && cpu >= 0 && cpu < CPU_SETSIZE);
#else
int main(void)
{
    const pid_t expected_tid = 1;
    if (getpid() != 1) return 2;
#endif
#line 36
    struct utsname u;
    cpu_set_t set, got;
    CHECK(uname(&u) == 0);
    CPU_ZERO(&set);
#ifdef HOST_PROBE
    CPU_SET(cpu, &set);
    CHECK(sched_getaffinity(0, sizeof(got), &got) == 0);
    CHECK(CPU_EQUAL(&set, &got) && sched_getcpu() == cpu);
#else
#line 40
    CPU_SET(0, &set);
    CPU_SET(1, &set);
    CHECK(sched_getaffinity(0, sizeof(got), &got) == 0);
    CHECK(CPU_EQUAL(&set, &got));
    CPU_CLR(1, &set);
    CHECK(sched_setaffinity(0, sizeof(set), &set) == 0);
#endif
#line 46
    CHECK(sysconf(_SC_PAGESIZE) == 4096);
    int fd[2];
    CHECK(pipe(fd) == 0);
    printf("226V_BEGIN %s\n", u.release);
    const int ids = 200000, affinities = 100000, pipes = 30000, maps = 512;
    printf("226V_COUNTS %d %d %d %d\n", ids, affinities, pipes, maps);
    for (int batch = 0; batch <= 5; batch++) {
        uint64_t a = now();
        for (int i = 0; i < ids; i++)
            CHECK(syscall(SYS_gettid) == expected_tid);
        uint64_t b = now();
        for (int i = 0; i < affinities; i++) {
            CHECK(sched_getaffinity(0, sizeof(got), &got) == 0);
            CHECK(CPU_EQUAL(&set, &got));
        }
        uint64_t c = now();
        for (int i = 0; i < pipes; i++) {
            int v = -1;
            CHECK(write(fd[1], &i, sizeof(i)) == sizeof(i));
            CHECK(read(fd[0], &v, sizeof(v)) == sizeof(v) && v == i);
        }
        uint64_t d = now();
        for (int i = 0; i < maps; i++) {
            const size_t len = 16 * 4096;
            volatile unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            CHECK(p != MAP_FAILED);
            for (int j = 0; j < 16; j++) p[4096 * j] = (unsigned char)(i + j);
            for (int j = 0; j < 16; j++) CHECK(p[4096 * j] == (unsigned char)(i + j));
            CHECK(munmap((void *)p, len) == 0);
        }
        uint64_t e = now();
        printf("226V_ROW %d %lu %lu %lu %lu\n", batch, b-a, c-b, d-c, e-d);
    }
    finish("226V_DONE");
}
