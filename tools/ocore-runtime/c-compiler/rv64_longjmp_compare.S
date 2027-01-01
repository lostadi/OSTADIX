/* QEMU-user test guest. The linked longjmp.c and __longjmp.S supply
   the real transfer. Helpers only record or return controlled values. */
.option norelax
.option norvc
.data
.balign 16
rows:
.include "vectors.inc"
rows_end:
cursor: .quad rows

.bss
.balign 16
restore_bottom:
.zero 4096
restore_top:
.zero 4096
entry_top:

.text
.globl _start
.type _start,@function
_start:
    lla t0,cursor
    ld t0,0(t0)
    ld sp,392(t0)
    ld gp,368(t0)
    ld tp,376(t0)
    ld t1,384(t0)
    fscsr t1
    .irp reg,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    mv \reg,gp
    .endr
    .irp reg,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fmv.d.x \reg,tp
    .endr
    ld t1,0(t0)
    addi a0,t0,16
    ld a1,8(t0)
    jalr ra,0(t1)
unexpected_return:
    li a0,3
    j finish

other_landing:
    auipc t0,0
    j capture
landed:
    auipc t0,0
capture:
    lla t1,cursor
    ld t1,0(t1)
    sd ra,456(t1)
    .set n,464
    .irp reg,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    sd \reg,n(t1)
    .set n,n+8
    .endr
    sd sp,560(t1)
    .set n,568
    .irp reg,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fsd \reg,n(t1)
    .set n,n+8
    .endr
    sd a0,664(t1)
    sd a1,672(t1)
    sd gp,680(t1)
    sd tp,688(t1)
    frcsr t2
    sd t2,696(t1)
    sd t0,704(t1)
    li a0,1
    mv a1,t1
    li a2,720
    li a7,64
    ecall
    li t2,720
    bne a0,t2,unexpected_return
    lla t0,cursor
    ld t1,0(t0)
    addi t1,t1,720
    sd t1,0(t0)
    lla t2,rows_end
    bltu t1,t2,_start
    li a0,0
finish:
    li a7,93
    ecall
.size _start,.-_start

/* Record env and the original sign-extended int before any mask lookup.
   Only the FLIP control changes the private 32-bit mask-saved field. */
.globl _longjmp_unwind
.type _longjmp_unwind,@function
_longjmp_unwind:
    andi t1,sp,15
    bnez t1,unexpected_return
    lla t0,cursor
    ld t0,0(t0)
    ld t1,400(t0)
    bnez t1,unexpected_return
    li t1,1
    sd t1,400(t0)
    sd a0,408(t0)
    sd a1,416(t0)
.ifdef FLIP
    lw t1,224(t0)
    seqz t1,t1
    sw t1,224(t0)
.else
    nop
    nop
    nop
.endif
    li a0,0x101
    li a1,0x102
    li a2,0x103
    ret
.size _longjmp_unwind,.-_longjmp_unwind

.globl __GI___sigprocmask
.hidden __GI___sigprocmask
.type __GI___sigprocmask,@function
__GI___sigprocmask:
    andi t1,sp,15
    bnez t1,unexpected_return
    lla t0,cursor
    ld t0,0(t0)
    ld t1,400(t0)
    beqz t1,unexpected_return
    ld t1,424(t0)
    bnez t1,unexpected_return
    li t1,1
    sd t1,424(t0)
    sd a0,432(t0)
    sd a1,440(t0)
    sd a2,448(t0)
    li a0,RESPONSE
    li a1,0x104
    li a2,0x105
    ret
.size __GI___sigprocmask,.-__GI___sigprocmask

.globl __stack_chk_fail_local
.hidden __stack_chk_fail_local
.type __stack_chk_fail_local,@function
__stack_chk_fail_local:
    li a0,17
    j finish
.size __stack_chk_fail_local,.-__stack_chk_fail_local
.section .note.GNU-stack,"",@progbits
