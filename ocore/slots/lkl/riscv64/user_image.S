/* a0 = entry VA, a1 = initial stack VA, a2 = Sv39 satp. The caller has
 * already installed a supervisor trap vector and a private sscratch stack. */
.section .text,"ax",@progbits
.balign 4
.global rv_arch_enter_user
.type rv_arch_enter_user,@function
rv_arch_enter_user:
    csrw sie, zero
    li t0, (1 << 1) | (1 << 5) | (1 << 6) | (1 << 8) | (3 << 9) | (1 << 18) | (1 << 19)
    csrc sstatus, t0
    li t0, (3 << 13)
    csrs sstatus, t0
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
        fmv.d.x f\n, zero
    .endr
    fscsr zero
    csrw sepc, a0
    csrw satp, a2
    sfence.vma
    fence.i
    mv sp, a1
    .irp n,1,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
        mv x\n, zero
    .endr
    sret
.size rv_arch_enter_user,.-rv_arch_enter_user
.section .note.GNU-stack,"",@progbits
