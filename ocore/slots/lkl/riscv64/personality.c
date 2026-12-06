/* Single-process RV64 Linux personality. O-core owns the process address
 * space and fd names. Linux provides uname, file metadata, pipe I/O and IDs. */
#include "../okslot.h"
#include "user_image.h"

extern int rv_slot_start(unsigned long hart, const void *dtb);
extern void rv_slot_putchar(int ch);
extern void rv_slot_poweroff(int code) __attribute__((noreturn));
extern const unsigned char _rv_deb_elf_begin[], _rv_deb_elf_end[];

enum {
    LINUX_PIPE2 = 59, LINUX_READ = 63, LINUX_WRITE = 64, LINUX_CLOSE = 57,
    LINUX_READLINKAT = 78, LINUX_NEWFSTATAT = 79, LINUX_FSTAT = 80,
    LINUX_EXIT = 93, LINUX_EXIT_GROUP = 94, LINUX_UNAME = 160,
    LINUX_GETPID = 172, LINUX_GETUID = 174, LINUX_GETEUID = 175,
    LINUX_GETGID = 176, LINUX_GETEGID = 177, LINUX_SETUID = 146,
    LINUX_SETGID = 144, LINUX_BRK = 214, LINUX_MPROTECT = 226,
    LINUX_PRLIMIT64 = 261, LINUX_GETRANDOM = 278,
};
enum { EBADF = 9, EFAULT = 14, EINVAL = 22, EFBIG = 27, ENOSYS = 38 };
static int output_pipe[2];
static char transcript[256];
static unsigned long written;
static int entered, uname_completed;

static long linux_call(long nr, long a0, long a1, long a2, long a3)
{
    long args[6] = {a0, a1, a2, a3, 0, 0};
    return okslot_syscall(nr, args);
}

static void fail(const char *reason)
{
    okslot_printf("RV64 Linux personality FAIL: %s\n", reason);
    rv_slot_poweroff(1);
}

void rv_personality_fault(unsigned long cause, unsigned long pc, unsigned long addr)
{
    okslot_printf("RV64 supervisor trap cause=%lx sepc=%lx stval=%lx\n", cause, pc, addr);
    rv_slot_poweroff(1);
}

void rv_personality_start(unsigned long hart, const void *dtb)
{
    if (rv_slot_start(hart, dtb))
        fail("Linux slot startup");
    okslot_printf("RV64 Linux slot boot: PASS\n");
    if (linux_call(LINUX_PIPE2, (long)output_pipe, 0x800 /* O_NONBLOCK */, 0, 0))
        fail("Linux output pipe");
    if (rv_user_load(_rv_deb_elf_begin,
                     (unsigned long)_rv_deb_elf_end - (unsigned long)_rv_deb_elf_begin))
        fail("user ELF admission");
    rv_user_enter();
}

/* Bound and translate the complete user string before passing it to LKL. */
static const char *user_path(unsigned long addr)
{
    for (unsigned long len = 1; len <= 4096; len++) {
        const char *p = rv_user_span(addr, len, 0);
        if (!p) return 0;
        if (!p[len - 1]) return p;
    }
    return 0;
}

static long write_output(long fd, unsigned long addr, unsigned long count)
{
    char diagnostic[sizeof(transcript)];
    if (fd != 1 && fd != 2) return -EBADF;
    if (!count) return 0;
    if (count > (fd == 1 ? sizeof(transcript) - 1 - written : sizeof(diagnostic)))
        return -EFBIG;
    const char *source = rv_user_span(addr, count, 0);
    if (!source) return -EFAULT;
    long n = linux_call(LINUX_WRITE, output_pipe[1], (long)source, count, 0);
    if (n <= 0) return n;
    char *dest = fd == 1 ? transcript + written : diagnostic;
    if ((unsigned long)n > count || linux_call(LINUX_READ, output_pipe[0], (long)dest, n, 0) != n)
        fail("Linux pipe readback");
    if (fd == 1) written += (unsigned long)n;
    else for (long i = 0; i < n; i++) rv_slot_putchar(diagnostic[i]);
    return n;
}

static void finish(long code, long nr)
{
    static const char expected[] = "Linux 6.18.0+\n";
    if (code || nr != LINUX_EXIT_GROUP || !uname_completed || written != sizeof(expected) - 1)
        fail("unexpected exit status, syscall or output length");
    for (unsigned long i = 0; i < written; i++)
        if (transcript[i] != expected[i]) fail("uname output mismatch");
    okslot_printf("RV64 Linux personality stdout: %s", transcript);
    if (linux_call(LINUX_CLOSE, output_pipe[0], 0, 0, 0) ||
        linux_call(LINUX_CLOSE, output_pipe[1], 0, 0, 0) || okslot_halt())
        fail("slot shutdown");
    okslot_printf("RV64 Linux personality exit_group=0: PASS\nRV64 signed Debian execution: PASS\n");
    rv_slot_poweroff(0);
}

long rv_personality_syscall(long nr, unsigned long a, unsigned long b, unsigned long c,
                            unsigned long d, unsigned long e, unsigned long f)
{
    (void)e;
    (void)f;
    if (!entered) {
        entered = 1;
        okslot_printf("RV64 Linux personality entered U-mode: PASS\n");
    }
    switch (nr) {
    case LINUX_BRK:
        return rv_user_brk(a);
    case LINUX_MPROTECT:
        return rv_user_mprotect(a, b, c);
    case LINUX_UNAME: {
        void *result = rv_user_span(a, 6 * 65, 1);
        if (!result) return -EFAULT;
        long rc = linux_call(nr, (long)result, 0, 0, 0);
        if (!rc) uname_completed = 1;
        return rc;
    }
    case LINUX_WRITE:
        return write_output(a, b, c);
    case LINUX_FSTAT: {
        if (a != 1 && a != 2) return -EBADF;
        void *st = rv_user_span(b, 128, 1); /* RV64 asm-generic struct stat */
        return st ? linux_call(nr, output_pipe[1], (long)st, 0, 0) : -EFAULT;
    }
    case LINUX_NEWFSTATAT:
    case LINUX_READLINKAT: {
        if ((int)a != -100) return -EBADF; /* AT_FDCWD */
        const char *path = user_path(b);
        unsigned long len = nr == LINUX_NEWFSTATAT ? 128 : d;
        if (!len || len > 4096) return -EINVAL;
        void *result = rv_user_span(c, len, 1);
        if (!path || !result) return -EFAULT;
        return linux_call(nr, -100, (long)path, (long)result, d);
    }
    case LINUX_GETUID: case LINUX_GETEUID: case LINUX_GETGID: case LINUX_GETEGID:
    case LINUX_GETPID:
        return linux_call(nr, 0, 0, 0, 0);
    case LINUX_SETGID: case LINUX_SETUID:
        return linux_call(nr, a, 0, 0, 0);
    case LINUX_PRLIMIT64: {
        if (a || b != 3 /* RLIMIT_STACK */ || c || !d) return -ENOSYS;
        static const unsigned long limits[] = {RV_USER_STACK_SIZE, RV_USER_STACK_SIZE};
        unsigned char *dest = rv_user_span(d, sizeof(limits), 1);
        if (!dest) return -EFAULT;
        for (unsigned long i = 0; i < sizeof(limits); i++)
            dest[i] = ((const unsigned char *)limits)[i];
        return 0;
    }
    case LINUX_GETRANDOM: {
        if (c != 1 /* GRND_NONBLOCK */) return -ENOSYS;
        if (!b) return 0;
        void *buffer = rv_user_span(a, b, 1);
        return buffer ? linux_call(nr, (long)buffer, b, c, 0) : -EFAULT;
    }
    case LINUX_EXIT_GROUP: case LINUX_EXIT:
        finish(a, nr);
    }
    return -ENOSYS;
}
