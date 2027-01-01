/* Matched save and nonlocal return in a live assembly caller.
   Guest-only helpers record observations. No signal operation or libc. */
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
stack_bottom: .zero 8192
stack_top:

/* Record actual PC, argument/result, stack, platform registers, FCSR,
   nonvolatile registers and two words from this activation's stack. */
.macro snapshot offset
    addi t4,t6,\offset
    sd t5,0(t4)
    sd a0,8(t4)
    sd sp,16(t4)
    sd gp,24(t4)
    sd tp,32(t4)
    frcsr t0
    sd t0,40(t4)
    .set slot,48
    .irp reg,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    sd \reg,slot(t4)
    .set slot,slot+8
    .endr
    .irp reg,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fsd \reg,slot(t4)
    .set slot,slot+8
    .endr
    ld t0,0(sp)
    ld t1,56(sp)
    sd t0,240(t4)
    sd t1,248(t4)
.endm

.text
.globl _start
.type _start,@function
_start:
    lla t0,cursor
    ld t6,0(t0)
    ld sp,32(t6)
    addi sp,sp,-64
    ld t0,72(t6)
    sd t0,0(sp)
    not t0,t0
    sd t0,56(sp)
    ld gp,40(t6)
    ld tp,48(t6)
    ld t0,56(t6)
    fscsr t0
    .set slot,80
    .irp reg,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    ld \reg,slot(t6)
    .set slot,slot+8
    .endr
    .irp reg,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fld \reg,slot(t6)
    .set slot,slot+8
    .endr
    ld t0,0(t6)
    addi a0,t6,280
    ld a1,16(t6)
    jalr ra,0(t0)
continued:
    /* Use a phase independent of a0. One control resumes with a0 == 0. */
    auipc t5,0
    lla t0,cursor
    ld t6,0(t0)
    ld t1,632(t6)
    bnez t1,resumed
    snapshot 728
    /* Retain the complete first buffer before calling the nested frame. */
    addi t0,t6,280
    addi t1,t6,1496
    li t2,43
0:  ld t3,0(t0)
    sd t3,0(t1)
    addi t0,t0,8
    addi t1,t1,8
    addi t2,t2,-1
    bnez t2,0b
    li t0,1
    sd t0,632(t6)
    jal ra,invoke_restore
failed:
    li a0,3
    j finish

invoke_restore:
    /* Separate frame. A longjmp must discard this context but leave
       the current floating-point environment and gp/tp intact. */
    addi sp,sp,-256
    sd ra,248(sp)
    ld t0,72(t6)
    sd t0,56(sp)
    not t0,t0
    sd t0,0(sp)
    ld t0,64(t6)
    fscsr t0
    .irp reg,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    mv \reg,gp
    .endr
    .irp reg,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fmv.d.x \reg,tp
    .endr
    addi a0,t6,280
    ld a1,24(t6)
before_restore:
    auipc t5,0
    snapshot 984
    ld t0,8(t6)
    jalr ra,0(t0)
    j failed

resumed:
    li t0,1
    bne t0,t1,failed
    li t0,2
    sd t0,632(t6)
    sd ra,1840(t6)
    sd a1,1848(t6)
    snapshot 1240
    addi sp,sp,64

    li a0,1
    mv a1,t6
    li a2,1856
    li a7,64
    ecall
    li t0,1856
    bne a0,t0,failed
    lla t0,cursor
    ld t6,0(t0)
    addi t6,t6,1856
    sd t6,0(t0)
    lla t1,rows_end
    bltu t6,t1,_start
    li a0,0
finish:
    li a7,93
    ecall
.size _start,.-_start

.globl _longjmp_unwind
.type _longjmp_unwind,@function
_longjmp_unwind:
    andi t1,sp,15
    bnez t1,failed
    lla t0,cursor
    ld t0,0(t0)
    ld t1,632(t0)
    li t2,1
    bne t1,t2,failed
    ld t1,672(t0)
    bnez t1,failed
    sd t2,672(t0)
    sd a0,680(t0)
    sd a1,688(t0)
    li a0,17
    li a1,19
    ret
.size _longjmp_unwind,.-_longjmp_unwind

.globl __GI___sigprocmask
.hidden __GI___sigprocmask
.type __GI___sigprocmask,@function
__GI___sigprocmask:
    andi t1,sp,15
    bnez t1,failed
    lla t0,cursor
    ld t0,0(t0)
    ld t1,632(t0)
    li t2,1
    bnez t1,restore_mask
    ld t1,640(t0)
    bnez t1,failed
    sd t2,640(t0)
    sd a0,648(t0)
    sd a1,656(t0)
    sd a2,664(t0)
    addi t1,t0,496
    bne a2,t1,failed
    li a0,SAVE_REPLY
    bnez a0,1f
    li t1,16
0:  sd t1,0(a2)
    addi a2,a2,8
    addi t1,t1,-1
    bnez t1,0b
1:  ret
restore_mask:
    bne t1,t2,failed
    ld t1,672(t0)
    bne t1,t2,failed
    ld t1,696(t0)
    bnez t1,failed
    sd t2,696(t0)
    sd a0,704(t0)
    sd a1,712(t0)
    sd a2,720(t0)
    li a0,RESTORE_REPLY
    li a1,23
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
