/* Freestanding Linux ABI recorder. Only the two original glibc objects
 * implement the functions under test. No signal, unwind or jump occurs.
 * argv[1] is the three-digit entry, argument and mask scenario index. */
typedef unsigned int Word;
typedef struct __jmp_buf_tag Frame;
_Noreturn void finish(Frame *, int, Word);

#ifdef REPLACE
#if REPLACE & 1
_Noreturn void _longjmp(Frame *p, int n) { finish(p, n, 3); }
#endif
#if REPLACE & 2
_Noreturn void longjmp(Frame *p, int n) { finish(p, n, 4); }
#endif
#if REPLACE & 4
_Noreturn void siglongjmp(Frame *p, int n) { finish(p, n, 5); }
#endif
#else

#if defined(__x86_64__)
#define FLAG_OFFSET 64
#define START "movq 16(%rsp), %rdi\ncallq run\nud2"
#elif defined(__aarch64__)
#define FLAG_OFFSET 176
#define START "ldr x0, [sp,#16]\nbl run\nbrk #0"
#elif defined(__riscv) && __riscv_xlen == 64 && defined(__riscv_float_abi_double)
#define FLAG_OFFSET 208
#define START "ld a0,16(sp)\ncall run\nunimp"
#else
#error No glibc recorder ABI for this target
#endif

/* Selected glibc layouts. The saved registers are entirely opaque. */
struct __jmp_buf_tag {
    unsigned char registers[FLAG_OFFSET];
    int mask_saved;
    unsigned long mask[16];
};
_Static_assert(sizeof(Word) == 4 && sizeof(long) == 8, "LP64 required");
_Static_assert(__builtin_offsetof(Frame, mask) == FLAG_OFFSET + 8, "mask alignment");
static _Alignas(16) Frame frame;
static Word trace[10], mode;
static void event(Word tag) { trace[9] = 10 * trace[9] + tag; }

int __GI___sigprocmask(int how, const void *set, void *old) {
    if (!set) {
        event(1);
        trace[0] = how == 0 && old == frame.mask ? 1 : 99;
        return mode == 2 ? -1 : 0;
    }
    event(3);
    trace[5] = how == 2 && set == frame.mask && !old ? 1 : 99;
    return -1;
}

void _longjmp_unwind(Frame *p, int n) {
    event(2);
    trace[3] = p == &frame ? 1 : 99;
    trace[4] = n;
}

_Noreturn void finish(Frame *p, int n, Word destination) {
    event(4);
    trace[6] = destination;
    trace[7] = p == &frame;
    trace[8] = n;
    /* Write one complete record to stdout and exit. No hosted runtime. */
#if defined(__x86_64__)
    long written;
    __asm__ volatile("syscall" : "=a"(written) : "a"(1L), "D"(1L), "S"(trace),
                     "d"((long)sizeof trace) : "rcx", "r11", "memory");
    __asm__ volatile("syscall" :: "a"(60L), "D"(written == sizeof trace ? 0L : 2L)
                     : "rcx", "r11", "memory");
#else
#if defined(__aarch64__)
#define REG(N) "x" #N
#define CALL "svc #0"
#define NUMBER "x8"
#else
#define REG(N) "a" #N
#define CALL "ecall"
#define NUMBER "a7"
#endif
    register long first __asm__(REG(0)) = 1;
    register Word *buffer __asm__(REG(1)) = trace;
    register long size __asm__(REG(2)) = sizeof trace;
    register long number __asm__(NUMBER) = 64;
    __asm__ volatile(CALL : "+r"(first) : "r"(buffer), "r"(size), "r"(number) : "memory");
    number = 93;
    first = first == sizeof trace ? 0 : 2;
    __asm__ volatile(CALL :: "r"(first), "r"(number) : "memory");
#endif
    __builtin_trap();
}

_Noreturn void __longjmp(Frame *p, int n) { finish(p, n, 1); }
_Noreturn void __longjmp_cancel(Frame *p, int n) { finish(p, n, 2); }
/* GNU ld requires a definition even for the unreferenced hidden symbol. */
_Noreturn void __stack_chk_fail_local(void) { __builtin_trap(); }

extern int __sigjmp_save(Frame *, int);
extern _Noreturn void __libc_siglongjmp(Frame *, int);
extern _Noreturn void __libc_longjmp(Frame *, int);
extern _Noreturn void _longjmp(Frame *, int);
extern _Noreturn void longjmp(Frame *, int);
extern _Noreturn void siglongjmp(Frame *, int);

__attribute__((noinline, used, noreturn))
void run(const char *arg) {
    static const int values[] = {-2147483647 - 1, -13, -1, 0, 1, 2, 2147483647};
    int n = values[arg[1] - '0'];
    mode = arg[2] - '0';
    frame.mask_saved = -1;
    trace[1] = __sigjmp_save(&frame, mode);
    trace[2] = frame.mask_saved;
    switch (arg[0]) {
        case '0': __libc_siglongjmp(&frame, n);
        case '1': __libc_longjmp(&frame, n);
        case '2': _longjmp(&frame, n);
        case '3': longjmp(&frame, n);
        case '4': siglongjmp(&frame, n);
        default: __builtin_trap();
    }
}
__attribute__((naked, noreturn)) void _start(void) { __asm__(START); }
#endif
