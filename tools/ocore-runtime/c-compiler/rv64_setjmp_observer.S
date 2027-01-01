/* Test-only RV64GC caller and inert tail observer.  Capture the incoming
   state at __sigjmp_save.  No return, signal mask, TLS use or restoration. */
.option norelax
.option norvc
.include "vectors.inc"
.bss
.balign 16
stack_bottom:
.zero 4096
stack_top:

.text
.globl _start
.type _start,@function
_start:
    lla t6,vectors
begin_case:
    ld t2,0(t6)
    ld a1,8(t6)
    ld sp,16(t6)
    ld gp,24(t6)
    ld tp,32(t6)
    ld t0,40(t6)
    csrw fcsr,t0
    .set i,48
    .irp r,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    ld \r,i(t6)
    .set i,i+8
    .endr
    .irp r,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fld \r,i(t6)
    .set i,i+8
    .endr
    ld a0,240(t6)
    jalr ra,0(t2)
unexpected_return:
    li a0,1
    j finish
.size _start,.-_start

/* One derived input redirects the terminal jump here as a negative control. */
.globl changed_target
.type changed_target,@function
changed_target:
    auipc t0,0
    j record_tail
.size changed_target,.-changed_target

.globl __sigjmp_save
.type __sigjmp_save,@function
__sigjmp_save:
    auipc t0,0
record_tail:
    /* The 384-byte buffer begins 16 bytes before the original env. */
    addi t1,a0,368
    sd t0,0(t1)
    sd ra,8(t1)
    sd sp,16(t1)
    sd gp,24(t1)
    sd tp,32(t1)
    sd a0,40(t1)
    sd a1,48(t1)
    csrr t0,fcsr
    sd t0,56(t1)
    .set i,64
    .irp r,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    sd \r,i(t1)
    .set i,i+8
    .endr
    .irp r,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fsd \r,i(t1)
    .set i,i+8
    .endr
    addi a1,a0,-16
    li a0,1
    li a2,640
    li a7,64
    ecall
    li t0,640
    bne a0,t0,unexpected_return
    addi t6,t6,248
    lla t0,vectors_end
    bltu t6,t0,begin_case
    li a0,0
finish:
    li a7,93
    ecall
.size __sigjmp_save,.-__sigjmp_save
.section .note.GNU-stack,"",@progbits
