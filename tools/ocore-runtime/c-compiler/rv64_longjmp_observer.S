/* Test-only RV64GC recorder. The unchanged object supplies __longjmp.
   No C entry point, signal operation, libc calls or host execution. */
.option norelax
.section .rodata
.balign 8
vectors:
.include "vectors.inc"
vectors_end:

.data
.balign 8
cursor: .quad vectors
.bss
.balign 16
record: .zero 256
.zero 4096
restore_top:
.zero 4096
entry_top:

.text
.globl _start
.type _start,@function
_start:
    lla sp,entry_top
    lla t0,cursor
    ld a0,0(t0)
    ld a1,208(a0)
    call __longjmp
fell_through:
    li a0,1
    j finish
landed:
    auipc t0,0
    lla t1,record
    sd ra,0(t1)
    .set n,8
    .irp reg,s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11
    sd \reg,n(t1)
    .set n,n+8
    .endr
    sd sp,104(t1)
    .set n,112
    .irp reg,fs0,fs1,fs2,fs3,fs4,fs5,fs6,fs7,fs8,fs9,fs10,fs11
    fsd \reg,n(t1)
    .set n,n+8
    .endr
    sd a0,208(t1)
    sd a1,216(t1)
    sd t0,224(t1)
    lla t2,cursor
    ld t3,0(t2)
    sd t3,232(t1)
    addi t3,t3,216
    sd t3,0(t2)

    li a0,1
    mv a1,t1
    li a2,240
    li a7,64
    ecall
    li t1,240
    /* Check the guest write count before dispatching another vector. */
    bne a0,t1,fell_through
    lla t2,cursor
    ld t3,0(t2)
    lla t4,vectors_end
    bltu t3,t4,_start
    li a0,0
finish:
    li a7,93
    ecall
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
