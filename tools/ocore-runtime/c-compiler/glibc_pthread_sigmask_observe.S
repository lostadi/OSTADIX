/* Same freestanding startup, synthetic guard and ABI checks as sighold.
   Only this child calls rt_sigprocmask, affecting its own thread. */
.globl fixture_call
#define BEFORE_TEST fixture_call:
#define TEST_ENTRY __GI___pthread_sigmask
#define THREAD_MASK_OBSERVER 1
#include "glibc_sighold_observe.S"
.text
.globl raw_mask
.type raw_mask, %function
raw_mask:
#if defined(__x86_64__)
    mov $14, %eax
    mov $8, %r10d
    syscall
#elif defined(__aarch64__)
    mov x8, #135
    mov x3, #8
    svc #0
#elif defined(__riscv) && __riscv_xlen == 64
    li a7, 135
    li a3, 8
    ecall
#endif
    ret
.size raw_mask, .-raw_mask
provider __GI_memcpy, observe_copy
