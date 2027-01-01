/* Private QEMU-user diagnostic. No Linux signal operation or unwind. */
.include "vectors.inc"
.bss
.balign 16
stack_bottom:
.zero 4096
stack_top:

.text
.globl _start
.type _start,%function
_start:
    adr x15, vectors
begin_case:
    adr x16, cursor
    str x15, [x16]
    ldp x17, x1, [x15]
    ldp x16, x0, [x15, 16]
    mov sp, x16
    ldp x18, x16, [x15, 32]
    msr tpidr_el0, x16
    ldp x9, x10, [x15, 48]
    msr fpcr, x9
    msr fpsr, x10
    ldr x10, [x15, 64]
    adr x11, __pointer_chk_guard
    str x10, [x11]
    ldp x19, x20, [x15, 72]
    ldp x21, x22, [x15, 88]
    ldp x23, x24, [x15, 104]
    ldp x25, x26, [x15, 120]
    ldp x27, x28, [x15, 136]
    ldr x29, [x15, 152]
    ldp d8, d9, [x15, 160]
    ldp d10, d11, [x15, 176]
    ldp d12, d13, [x15, 192]
    ldp d14, d15, [x15, 208]
    blr x17
returned:
    adr x9, cursor
    ldr x15, [x9]
    ldr x1, [x15, 24]
    add x9, x1, 368
    mov x10, sp
    stp x0, x10, [x9]
    mrs x10, tpidr_el0
    stp x18, x10, [x9, 16]
    mrs x10, fpcr
    mrs x11, fpsr
    stp x10, x11, [x9, 32]
    adr x10, __pointer_chk_guard
    ldr x11, [x10]
    str x11, [x9, 48]
    stp x19, x20, [x9, 96]
    stp x21, x22, [x9, 112]
    stp x23, x24, [x9, 128]
    stp x25, x26, [x9, 144]
    stp x27, x28, [x9, 160]
    str x29, [x9, 176]
    stp d8, d9, [x9, 184]
    stp d10, d11, [x9, 200]
    stp d12, d13, [x9, 216]
    stp d14, d15, [x9, 232]
    sub x1, x1, 16
    mov x0, 1
    mov x2, 640
    mov x8, 64
    svc 0
    cmp x0, 640
    b.ne failed
    add x15, x15, 224
    adr x10, vectors_end
    cmp x15, x10
    b.lo begin_case
    mov x0, 0
finish:
    mov x8, 93
    svc 0
failed:
    mov x0, 3
    b finish
.size _start, .-_start

.globl changed_target
.type changed_target,%function
changed_target:
    mov w0, -2
    ret
.size changed_target, .-changed_target

/* Inert response, with call count and arguments beyond the saved mask. */
.globl __GI___sigprocmask
.hidden __GI___sigprocmask
.type __GI___sigprocmask,%function
__GI___sigprocmask:
    adr x10, cursor
    ldr x10, [x10]
    ldr x11, [x10, 24]
    add x12, x11, 184
    cmp x2, x12
    b.ne failed
    mov x12, sp
    tst x12, 15
    b.ne failed
    ldr x12, [x11, 424]
    add x12, x12, 1
    str x12, [x11, 424]
    stp x0, x1, [x11, 432]
    str x2, [x11, 448]
    mov w0, RESPONSE
    cbnz w0, 1f
    mov x10, 16
0:  str x10, [x2], 8
    subs x10, x10, 1
    b.ne 0b
1:  ret
.size __GI___sigprocmask, .-__GI___sigprocmask

.ifndef OMIT_HIDDEN
.globl __stack_chk_fail_local
.hidden __stack_chk_fail_local
.type __stack_chk_fail_local,%function
__stack_chk_fail_local:
    mov x0, 17
    b finish
.size __stack_chk_fail_local, .-__stack_chk_fail_local
.endif

.data
.balign 8
cursor:
    .quad 0
.globl __pointer_chk_guard
.type __pointer_chk_guard,%object
__pointer_chk_guard:
    .quad 0
.size __pointer_chk_guard, .-__pointer_chk_guard
.section .note.GNU-stack,"",%progbits
