/* Minimal Linux PID 1 for the two 64-bit QEMU virt guests only.
 * Every static diagnostic gets a new process, a fresh mask and separate
 * regular files. The result disk contains one fixed-size slot per child.
 * No signals are sent. No libc or networking is required by this observer. */
typedef unsigned long U;
_Static_assert(sizeof(U) == 8, "LP64 guest required");
#if defined(__aarch64__)
#define A0 "x0"
#define A1 "x1"
#define A2 "x2"
#define A3 "x3"
#define A4 "x4"
#define NR "x8"
#define ENTER "svc #0"
#elif defined(__riscv) && __riscv_xlen == 64
#define A0 "a0"
#define A1 "a1"
#define A2 "a2"
#define A3 "a3"
#define A4 "a4"
#define NR "a7"
#define ENTER "ecall"
#else
#error Unknown guest ABI
#endif

static long call(U number, U x, U y, U z, U t, U u) {
    register U a asm(A0) = x, b asm(A1) = y, c asm(A2) = z, d asm(A3) = t, e asm(A4) = u;
    register U n asm(NR) = number;
    asm volatile(ENTER : "+r"(a) : "r"(b), "r"(c), "r"(d), "r"(e), "r"(n) : "memory", "cc");
    return (long)a;
}
#define PRINT(message) call(64, 2, (U)(message), sizeof(message) - 1, 0, 0)
static _Noreturn void stop(void) {
    /* Reaching this routine requires guest PID 1 and a system-mode boot. */
    call(142, 0xfee1dead, 0x28121969, 0x4321fedc, 0, 0);
    for (;;) {}
}
static _Noreturn void bad(void) {
    PRINT("OSTADIX guest error\n");
    stop();
}
static int file(const char *name) {
    long fd = call(56, -100, (U)name, 2 | 64 | 512, 0600, 0);
    if (fd <= 2) bad();
    return fd;
}
struct Sample {
    U magic, index, mode, wait_status, length, errors;
    unsigned char bytes[393216 - 48];
};
static struct Sample sample;

static void collect(int disk, U index, U mode) {
    char path[] = "/p00";
    path[2] += index / 10;
    path[3] += index % 10;
    const char *argv[] = {"pthread_sigmask", mode ? "1" : "0", 0};
    const char *env[] = {"LC_ALL=C", "TZ=UTC", 0};
    int out = file("/stdout"), err = file("/stderr");
    long pid = call(220, 17, 0, 0, 0, 0);  /* clone with fork semantics */
    if (pid < 0) bad();
    if (pid == 0) {
        call(57, disk, 0, 0, 0, 0);
        if (call(24, out, 1, 0, 0, 0) == 1 && call(24, err, 2, 0, 0, 0) == 2) {
            call(57, out, 0, 0, 0, 0);
            call(57, err, 0, 0, 0, 0);
            call(221, (U)path, (U)argv, (U)env, 0, 0);
        }
        call(93, 127, 0, 0, 0, 0);
        for (;;) {}
    }
    int status;
    long rc;
    do {
        rc = call(260, pid, (U)&status, 0, 0, 0);
    } while (rc == -4);
    if (rc != pid) bad();
    sample.magic = 0x4f53544755455354UL;
    sample.index = index;
    sample.mode = mode;
    sample.wait_status = (unsigned)status;
    sample.length = call(62, out, 0, 2, 0, 0);
    sample.errors = call(62, err, 0, 2, 0, 0);
    if (sample.length > sizeof(sample.bytes) || sample.errors > sizeof(sample.bytes) - sample.length) bad();
    for (U i = 0; i < sizeof(sample.bytes); ++i) sample.bytes[i] = 0;
    if (call(62, out, 0, 0, 0, 0) || call(62, err, 0, 0, 0, 0) ||
        call(63, out, (U)sample.bytes, sample.length, 0, 0) != (long)sample.length ||
        call(63, err, (U)sample.bytes + sample.length, sample.errors, 0, 0) != (long)sample.errors ||
        call(64, disk, (U)&sample, sizeof(sample), 0, 0) != sizeof(sample)) bad();
    call(57, out, 0, 0, 0, 0);
    call(57, err, 0, 0, 0, 0);
}

_Noreturn void _start(void) {
    if (call(172, 0, 0, 0, 0, 0) != 1) {
        call(93, 126, 0, 0, 0, 0);
        for (;;) {}
    }
    PRINT("OSTADIX guest start\n");
    if (call(40, (U)"devtmpfs", (U)"/dev", (U)"devtmpfs", 0, 0)) bad();
    long disk = -1;
    const U delay[] = {0, 100000000};
    for (U i = 0; i < 50 && disk < 0; ++i) {
        disk = call(56, -100, (U)"/dev/vda", 1, 0, 0);
        if (disk < 0) call(101, (U)delay, 0, 0, 0, 0);
    }
    if (disk < 3) bad();
    for (U i = 0; i < IMAGES; ++i) {
        collect(disk, i, 1);
        collect(disk, i, 0);
    }
    if (call(82, disk, 0, 0, 0, 0) || call(57, disk, 0, 0, 0, 0)) bad();
    PRINT("OSTADIX guest complete\n");
    stop();
}
