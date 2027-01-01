/* Linux riscv64 user-mode observation of _longjmp_unwind.
 * Each 400-byte input holds a stack decrement, the second argument,
 * then a 384-byte region containing the 344-byte environment at +16.
 * Each 1024-byte output starts with little-endian 64-bit words.
 *   0  serial, incoming SP, return PC, environment, argument, visit count
 *  48  recorder SP, link, FP, first argument, forwarded frame address
 *  88  returned SP, link, FP
 * 112  S0 through S11
 * 208  linked fixture stack top, seeded FP and four reserved words
 * 256  region at the recorder, copied from the known original address
 * 640  region after return
 * The recording stub never dereferences either forwarded argument.
 */
.section .note.GNU-stack,"",@progbits
.option norelax
.data
.p2align 4
grid: .incbin "grid.bin"
limit:
.bss
.p2align 4
row: .skip 1024
/* The observer's stack starts at the same linked address on every run. */
fixture_stack_bottom: .skip 4096
fixture_stack_top:
.text
.p2align 4
.globl _start
.type _start,@function
_start:
    lla t0,row
    lla sp,fixture_stack_top
    sd sp,208(t0)
    lla t1,grid
.Lnext:
    ld a1,8(t1)
    ld t2,0(t1)
    ld t3,208(t0)
    sub sp,t3,t2
    lla t4,return_here
    addi a0,t1,32
    sd sp,8(t0)
    sd t4,16(t0)
    sd a0,24(t0)
    sd a1,32(t0)
    sd zero,40(t0)
    li s0,0xa55a000000000e80
    .irp n,1,2,3,4,5,6,7,8,9,10,11
    addi s\n,s0,\n
    .endr
    sd s0,216(t0)
    call _longjmp_unwind
/* The sibling transfer must let the recorder return here directly. */
return_here:
    lla t0,row
    sd sp,88(t0)
    sd ra,96(t0)
    sd s0,104(t0)
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11
    sd s\n,112+8*\n(t0)
    .endr
    ld t1,24(t0)
    addi t1,t1,-16
    addi t2,t0,640
    li t3,48
.Lafter:
    ld t4,0(t1)
    sd t4,0(t2)
    addi t1,t1,8
    addi t2,t2,8
    addi t3,t3,-1
    bnez t3,.Lafter
    mv a1,t0
    li a2,1024
/* Finish short writes. Any syscall error fails this image. */
.Lwrite:
    li a0,1
    li a7,64
    ecall
    blez a0,.Lfail
    add a1,a1,a0
    sub a2,a2,a0
    bnez a2,.Lwrite
    lla t0,row
    ld t2,0(t0)
    addi t2,t2,1
    sd t2,0(t0)
    ld t1,24(t0)
    addi t1,t1,368
    lla t2,limit
    bltu t1,t2,.Lnext
    bne t1,t2,.Lfail
    li a0,0
    j .Lexit
.Lfail:
    li a0,61
.Lexit:
    li a7,93
    ecall
    unimp
.size _start,.-_start

/* Record exactly one visit and overwrite caller-saved integer registers. */
.hidden __GI___pthread_cleanup_upto
.globl __GI___pthread_cleanup_upto
.type __GI___pthread_cleanup_upto,@function
__GI___pthread_cleanup_upto:
    lla t0,row
    ld t1,40(t0)
    addi t1,t1,1
    sd t1,40(t0)
    sd sp,48(t0)
    sd ra,56(t0)
    sd s0,64(t0)
    sd a0,72(t0)
    sd a1,80(t0)
    ld t1,24(t0)
    addi t1,t1,-16
    addi t2,t0,256
    li t3,48
.Lduring:
    ld t4,0(t1)
    sd t4,0(t2)
    addi t1,t1,8
    addi t2,t2,8
    addi t3,t3,-1
    bnez t3,.Lduring
    .irp n,0,1,2,3,4,5,6,7
    li a\n,123
    .endr
    .irp n,0,1,2,3,4,5,6
    li t\n,123
    .endr
    ret
.size __GI___pthread_cleanup_upto,.-__GI___pthread_cleanup_upto

/* A stack check failure must stop the image. */
.hidden __stack_chk_fail_local
.globl __stack_chk_fail_local
.type __stack_chk_fail_local,@function
__stack_chk_fail_local: unimp
.size __stack_chk_fail_local,.-__stack_chk_fail_local
