/* exeprobe N EXE: startup/runtime latency over N fork+execve+wait cycles
 * (CLOCK_MONOTONIC), then one ptrace run stopped at PTRACE_EVENT_EXIT to read
 * the program's own peak RSS (VmHWM), its RSS at exit and final memory map. A
 * small C parent keeps the measurement free of interpreter overhead and of the
 * inherited pre-exec RSS that ru_maxrss reports for children of a large parent.
 *
 * This is ../ocorec-native-exe-20261224/mini/exeprobe.c with the RSS at exit
 * added. Since Linux 6.2 resident pages are counted per CPU, and kernels such
 * as 6.6 report VmHWM in steps of 32 pages or more, which is 0 for a small
 * program. smaps_rollup counts the pages that are really mapped. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static long long now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000LL + t.tv_nsec; }
static int cmp(const void *a, const void *b) { long long x = *(const long long *)a, y = *(const long long *)b; return (x > y) - (x < y); }
static void child(const char *exe, int traced) {
    int fd = open("/dev/null", O_WRONLY); dup2(fd, 1); dup2(fd, 2);
    if (traced) ptrace(PTRACE_TRACEME, 0, 0, 0);
    char *argv[] = {(char *)exe, NULL}; char *envp[] = {NULL};
    execve(exe, argv, envp); _exit(127);
}
int main(int argc, char **argv) {
    int n = atoi(argv[1]); const char *exe = argv[2];
    long long *t = calloc(n, sizeof *t);
    for (int i = 0; i < n; i++) {
        long long a = now_ns(); pid_t p = fork(); if (!p) child(exe, 0);
        int st; waitpid(p, &st, 0); t[i] = now_ns() - a;
    }
    qsort(t, n, sizeof *t, cmp);
    printf("{\"runs\": %d, \"median_us\": %.1f, \"p10_us\": %.1f, \"p90_us\": %.1f", n, t[n / 2] / 1e3, t[n / 10] / 1e3, t[(9 * n) / 10] / 1e3);
    pid_t p = fork(); if (!p) child(exe, 1);
    int st; waitpid(p, &st, 0);
    ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACEEXIT);
    ptrace(PTRACE_CONT, p, 0, 0);
    char maps[4096] = ""; long hwm = -1, rss = -1, rollup = -1;
    for (;;) {
        if (waitpid(p, &st, 0) < 0 || WIFEXITED(st) || WIFSIGNALED(st)) break;
        if (WIFSTOPPED(st) && (st >> 8) == (SIGTRAP | (PTRACE_EVENT_EXIT << 8))) {
            char path[64], line[256]; FILE *f;
            snprintf(path, sizeof path, "/proc/%d/status", p);
            if ((f = fopen(path, "r"))) { while (fgets(line, sizeof line, f)) { sscanf(line, "VmHWM: %ld", &hwm); sscanf(line, "VmRSS: %ld", &rss); } fclose(f); }
            snprintf(path, sizeof path, "/proc/%d/smaps_rollup", p);
            if ((f = fopen(path, "r"))) { while (fgets(line, sizeof line, f)) sscanf(line, "Rss: %ld", &rollup); fclose(f); }
            snprintf(path, sizeof path, "/proc/%d/maps", p);
            if ((f = fopen(path, "r"))) { size_t k = fread(maps, 1, sizeof maps - 1, f); maps[k] = 0; fclose(f); }
            ptrace(PTRACE_CONT, p, 0, 0);
        } else if (WIFSTOPPED(st)) {
            ptrace(PTRACE_CONT, p, 0, WSTOPSIG(st));
        }
    }
    printf(", \"vmhwm_kib\": %ld, \"vmrss_kib\": %ld, \"exit_rss_kib\": %ld, \"maps\": [", hwm, rss, rollup);
    int first = 1; for (char *l = strtok(maps, "\n"); l; l = strtok(NULL, "\n")) {
        char a[64], perm[8], rest[160] = ""; if (sscanf(l, "%63s %7s %*s %*s %*s %159[^\n]", a, perm, rest) >= 2) {
            printf("%s\"%s %s %s\"", first ? "" : ", ", a, perm, rest); first = 0; }
    }
    printf("]}\n");
    return 0;
}
