/* Freestanding Linux child. A single-threaded observer retains the caller's
   state, seeds distinct callee-saved registers and checks normal returns.
   The provider entries also check the ABI stack alignment. */
#ifndef THREAD_MASK_OBSERVER
#define TEST_ENTRY sighold
#define BEFORE_TEST
#endif
.section .rodata
.balign 8
.globl cases
cases:
.incbin "grid.bin"

.bss
.balign 16
saved:
.skip 256

.text
.globl _start, observed_call, finish, invalid
#if defined(__x86_64__)
.section .note.gnu.property,"a",@note
.p2align 3
.long 4,16,5
.asciz "GNU"
.long 0xc0000002,4,3,0
.text
.macro provider name, target
.globl \name
.hidden \name
.type \name, @function
\name:
    endbr64
    pushfq
    pop %r11
    test $1024, %r11d
    jne invalid
    mov %rsp, %r11
    and $15, %r11d
    cmp $8, %r11d
    jne invalid
    jmp \target
.size \name, .-\name
.endm
.type _start, %function
_start:
    endbr64
    cmpq $2, (%rsp)
    jne invalid
    /* ARCH_SET_FS applies only to this isolated static observer. */
    mov $158, %eax
    mov $0x1002, %edi
    lea fixture_fs(%rip), %rsi
    mov %rsi, (%rsi)
    syscall
    test %rax, %rax
    jne invalid
    mov 16(%rsp), %rdi
    call run
.size _start, .-_start
.type invalid, %function
invalid:
    mov $98, %edi
    jmp terminate
.size invalid, .-invalid
.type finish, %function
finish:
    mov %edi, %r8d
    mov $1, %eax
    mov $1, %edi
    syscall
    cmp %rdx, %rax
    jne invalid
    mov %r8d, %edi
terminate:
    mov $60, %eax
    syscall
    ud2

.size finish, .-finish
.type observed_call, %function
observed_call:
    sub $8, %rsp
    mov %rsp, saved(%rip)
    stmxcsr saved+8(%rip)
    fnstcw saved+12(%rip)
    movl $0x3f80, saved+16(%rip)
    movw $0x077f, saved+20(%rip)
    ldmxcsr saved+16(%rip)
    fldcw saved+20(%rip)
.set pos, 32
.irp reg,rbp,rbx,r12,r13,r14,r15
    mov %\reg, saved+pos(%rip)
    mov $(0x400+pos), %\reg
.set pos, pos+8
.endr
    BEFORE_TEST
    call TEST_ENTRY
    lea fixture_fs(%rip), %rdx
    cmp %rdx, %fs:0
    jne invalid
    cmp %rsp, saved(%rip)
    jne invalid
    pushfq
    pop %rdx
    test $1024, %edx
    jne invalid
    stmxcsr saved+24(%rip)
    fnstcw saved+28(%rip)
    andl $0xffc0, saved+24(%rip)
    cmpl $0x3f80, saved+24(%rip)
    jne invalid
    cmpw $0x077f, saved+28(%rip)
    jne invalid
    ldmxcsr saved+8(%rip)
    fldcw saved+12(%rip)
.set pos, 32
.irp reg,rbp,rbx,r12,r13,r14,r15
    cmp $(0x400+pos), %\reg
    jne invalid
    mov saved+pos(%rip), %\reg
.set pos, pos+8
.endr
    add $8, %rsp
    ret

.size observed_call, .-observed_call
#elif defined(__aarch64__)
.macro provider name, target
.globl \name
.hidden \name
.type \name, %function
\name:
    mov x9, sp
    tst x9, #15
    b.ne invalid
    b \target
.size \name, .-\name
.endm
.type _start, %function
_start:
    ldr x9, [sp]
    cmp x9, #2
    b.ne invalid
    ldr x0, [sp, #16]
    bl run
.size _start, .-_start
.type invalid, %function
invalid:
    mov x0, #98
    b terminate
.size invalid, .-invalid
.type finish, %function
finish:
    mov x9, x0
    mov x0, #1
    mov x8, #64
    svc #0
    cmp x0, x2
    b.ne invalid
    mov x0, x9
terminate:
    mov x8, #93
    svc #0
    brk #0

.macro base
    adrp x10, saved
    add x10, x10, :lo12:saved
.endm
.size finish, .-finish
.type observed_call, %function
observed_call:
    base
    mov x11, sp
    stp x11, x30, [x10]
    mrs x11, fpcr
    str x11, [x10, #16]
    mov x11, #0x400000
    msr fpcr, x11
.irp n,19,20,21,22,23,24,25,26,27,28,29
    str x\n, [x10, #(24 + 8 * (\n - 19))]
    mov x\n, #(0x400 + \n)
.endr
.irp n,8,9,10,11,12,13,14,15
    str d\n, [x10, #(112 + 8 * (\n - 8))]
    mov x11, #(0x200 + \n)
    fmov d\n, x11
.endr
    BEFORE_TEST
    bl TEST_ENTRY
    base
    ldp x11, x30, [x10]
    cmp sp, x11
    b.ne invalid
    mrs x11, fpcr
    cmp x11, #0x400000
    b.ne invalid
    ldr x11, [x10, #16]
    msr fpcr, x11
.irp n,19,20,21,22,23,24,25,26,27,28,29
    cmp x\n, #(0x400 + \n)
    b.ne invalid
    ldr x\n, [x10, #(24 + 8 * (\n - 19))]
.endr
.irp n,8,9,10,11,12,13,14,15
    fmov x11, d\n
    cmp x11, #(0x200 + \n)
    b.ne invalid
    ldr d\n, [x10, #(112 + 8 * (\n - 8))]
.endr
    ret

.size observed_call, .-observed_call
#elif defined(__riscv) && __riscv_xlen == 64
.macro provider name, target
.globl \name
.hidden \name
.type \name, @function
\name:
    andi t0, sp, 15
    bnez t0, invalid
    tail \target
.size \name, .-\name
.endm
.type _start, %function
_start:
.option push
.option norelax
    la gp, __global_pointer$
.option pop
    ld t0, 0(sp)
    li t1, 2
    bne t0, t1, invalid
    ld a0, 16(sp)
    call run
.size _start, .-_start
.type invalid, %function
invalid:
    li a0, 98
    j terminate
.size invalid, .-invalid
.type finish, %function
finish:
    mv t0, a0
    li a0, 1
    li a7, 64
    ecall
    bne a0, a2, invalid
    mv a0, t0
terminate:
    li a7, 93
    ecall
    ebreak
.macro base
.option push
.option norelax
    lla t0, saved
.option pop
.endm
.size finish, .-finish
.type observed_call, %function
observed_call:
    base
    sd sp, 192(t0)
    sd ra, 200(t0)
    sd gp, 208(t0)
    sd tp, 216(t0)
    frrm t1
    sd t1, 224(t0)
    fsrmi 2
.irp n,0,1,2,3,4,5,6,7,8,9,10,11
    sd s\n, (\n*8)(t0)
    fsd fs\n, (96+\n*8)(t0)
    li s\n, (0x400+\n)
    li t1, (0x200+\n)
    fmv.d.x fs\n, t1
.endr
    BEFORE_TEST
    call TEST_ENTRY
    base
    ld t1, 192(t0)
    bne sp, t1, invalid
    ld ra, 200(t0)
    ld t1, 208(t0)
    bne gp, t1, invalid
    ld t1, 216(t0)
    bne tp, t1, invalid
    frrm t1
    li t2, 2
    bne t1, t2, invalid
    ld t1, 224(t0)
    fsrm t1
.irp n,0,1,2,3,4,5,6,7,8,9,10,11
    li t1, (0x400+\n)
    bne s\n, t1, invalid
    li t1, (0x200+\n)
    fmv.x.d t2, fs\n
    bne t1, t2, invalid
    ld s\n, (\n*8)(t0)
    fld fs\n, (96+\n*8)(t0)
.endr
    ret
.size observed_call, .-observed_call
#else
#error Unsupported observer target
#endif

#ifndef THREAD_MASK_OBSERVER
provider __GI_sigemptyset, observe_empty
provider __GI_sigaddset, observe_add
provider __GI___sigprocmask, observe_mask
#endif
provider __stack_chk_fail_local, observe_failure
.section .note.GNU-stack,"",%progbits
