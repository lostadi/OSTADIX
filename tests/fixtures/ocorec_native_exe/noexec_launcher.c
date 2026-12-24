/* noexec_launcher PROGRAM [ARGS...]
 *
 * Restricted tool environment for tests/ocorec_native_exe_acceptance.py.
 * Installs a seccomp filter (no privileges needed; PR_SET_NO_NEW_PRIVS) that
 * fails every execve/execveat with EACCES except this launcher's own execve
 * of PROGRAM (a raw syscall), identified by its filename pointer into a
 * static buffer of this image. The filter survives that execve and is inherited by every
 * child, so PROGRAM and anything it starts can never run another program.
 * The acceptance suite pairs it with a positive control (--emit obj, which
 * must start clang, has to fail under the same launcher).
 */
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64
#define ARCH AUDIT_ARCH_RISCV64
#else
#error "unsupported host architecture"
#endif

extern char **environ;
static char program[4096];

int main(int argc, char **argv) {
    if (argc < 2 || strlen(argv[1]) >= sizeof program) {
        fprintf(stderr, "usage: noexec_launcher PROGRAM [ARGS...]\n");
        return 2;
    }
    strcpy(program, argv[1]);
    uint64_t allowed = (uint64_t)(uintptr_t)program;
    struct sock_filter filter[] = {
        /* Foreign syscall ABIs are refused outright. */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        /* execve: allow only the launcher's own filename pointer. */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)allowed, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(allowed >> 32), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
    };
    struct sock_fprog prog = {(unsigned short)(sizeof filter / sizeof filter[0]), filter};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        perror("noexec_launcher: seccomp");
        return 3;
    }
    /* Raw syscall: an LD_PRELOAD execve wrapper (termux-exec, for example)
     * would pass its own path buffer and miss the allowed pointer. */
    syscall(SYS_execve, program, &argv[1], environ);
    perror("noexec_launcher: execve");
    return 127;
}
