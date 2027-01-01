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
    lla t0,cursor
    sd t6,0(t0)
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
returned:
    lla t0,cursor
    ld t6,0(t0)
    ld t1,240(t6)
    addi t1,t1,368
    sd a0,0(t1)
    sd sp,8(t1)
    sd gp,16(t1)
    sd tp,24(t1)
    csrr t0,fcsr
    sd t0,32(t1)
    .set i,64
    .irp r,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    sd \r,i(t1)
    .set i,i+8
    .endr
    .irp r,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fsd \r,i(t1)
    .set i,i+8
    .endr
    addi a1,t1,-384
    li a0,1
    li a2,640
    li a7,64
    ecall
    li t0,640
    bne a0,t0,failed
    addi t6,t6,248
    lla t0,vectors_end
    bltu t6,t0,begin_case
    li a0,0
finish:
    li a7,93
    ecall
failed:
    li a0,3
    j finish
.size _start,.-_start

/* Deliberately distinct result for a redirected terminal JAL. */
.globl changed_target
.type changed_target,@function
changed_target:
    li a0,-2
    ret
.size changed_target,.-changed_target

/* Inert ABI probe.  Record how, set, oldset and a call count in sideband.
   Optionally fill a deterministic mask pattern.  No signal syscall. */
.globl __GI___sigprocmask
.hidden __GI___sigprocmask
.type __GI___sigprocmask,@function
__GI___sigprocmask:
    lla t0,cursor
    ld t0,0(t0)
    ld t1,240(t0)
    addi t2,t1,216
    bne t2,a2,failed
    sd a2,344(t1)
    ld t2,408(t1)
    addi t2,t2,1
    sd t2,408(t1)
    sd a0,416(t1)
    sd a1,424(t1)
    li a0,RESPONSE
    bnez a0,1f
    li t3,16
0:  sd t3,0(a2)
    addi a2,a2,8
    addi t3,t3,-1
    bnez t3,0b
1:  ret
.size __GI___sigprocmask,.-__GI___sigprocmask
/* BFD requires this hidden symbol even when no relocation invokes it. */
.ifndef OMIT_HIDDEN
.globl __stack_chk_fail_local
.hidden __stack_chk_fail_local
.type __stack_chk_fail_local,@function
__stack_chk_fail_local:
    li a0,17
    j finish
.size __stack_chk_fail_local,.-__stack_chk_fail_local
.endif
.data
.balign 8
cursor:
    .quad 0
.section .note.GNU-stack,"",@progbits
