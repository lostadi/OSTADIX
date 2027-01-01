/* Static LP64D user guest. Same inputs and observations as on AArch64.
 * The layout relative to tp differs and the saved SP has no guard. */
.section .note.GNU-stack,"",@progbits
.option norelax
.section .rodata
.p2align 3
grid: .incbin "grid.bin"
limit:
.data
.p2align 12
arena: .zero 6144
.set slot,arena+408
.set target,arena+4096
.set thread,arena+2048
.set args,arena+4640
.set successor,arena+4736
.bss
.p2align 4
fixture_stack_bottom: .skip 16384
fixture_stack_top:
cursor: .quad 0
result:
serial: .quad 0
count: .quad 0
events: .zero 256
snapshot: .zero 6144
.text
.macro copy
    li t2,768
1:  ld t3,0(t0)
    sd t3,0(t1)
    addi t0,t0,8
    addi t1,t1,8
    addi t2,t2,-1
    bnez t2,1b
.endm
.globl _start
.type _start,@function
_start:
    lla sp,fixture_stack_top
    lla tp,thread
    lla t0,grid
.Lnext:
    ld a1,0(t0)
    addi t0,t0,8
    lla t1,arena
    copy
    lla t1,cursor
    sd t0,0(t1)
    lla t0,count
    .rept 33
    sd zero,0(t0)
    addi t0,t0,8
    .endr
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11
    li s\n,0x400+\n
    .endr
    lla a0,target
    call __pthread_cleanup_upto
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11
    li t0,0x400+\n
    bne s\n,t0,.Lfailed
    .endr
    lla t0,fixture_stack_top
    bne sp,t0,.Lfailed
    lla t0,thread
    bne tp,t0,.Lfailed
    lla t0,arena
    lla t1,snapshot
    copy
    lla a1,result
    li a2,6416
.Lwrite:
    li a0,1
    li a7,64
    ecall
    blez a0,.Lfailed
    add a1,a1,a0
    sub a2,a2,a0
    bnez a2,.Lwrite
    lla t0,serial
    ld t1,0(t0)
    addi t1,t1,1
    sd t1,0(t0)
    lla t1,cursor
    ld t0,0(t1)
    lla t1,limit
    bltu t0,t1,.Lnext
    bne t0,t1,.Lfailed
    li a0,0
    li a7,93
    ecall
.Lfailed:
    unimp
.size _start,.-_start
.globl __stack_chk_fail_local
.hidden __stack_chk_fail_local
.type __stack_chk_fail_local,@function
__stack_chk_fail_local: unimp
.size __stack_chk_fail_local,.-__stack_chk_fail_local

.section .callbacks,"ax",@progbits
.p2align 5
.globl callback_a
.type callback_a,@function
callback_a:
    lla t0,callback_a
    j .Lrecord
.size callback_a,.-callback_a
.p2align 5
.globl callback_b
.type callback_b,@function
callback_b:
    lla t0,callback_b
.Lrecord:
    lla t1,args
    sub t2,a0,t1
    li t3,384
    bgtu t2,t3,.Lbad
    andi t2,t2,127
    bnez t2,.Lbad
    lla t1,count
    ld t2,0(t1)
    li t3,4
    bgeu t2,t3,.Lbad
    addi t3,t2,1
    sd t3,0(t1)
    addi t1,t1,8
    slli t2,t2,6
    add t1,t1,t2
    sd t0,0(t1)
    sd a0,8(t1)
    ld t2,-8(a0)
    sd t2,16(t1)
    sd zero,24(t1)
    lla t4,target
    lla t5,slot
    ld t2,104(t4)
    ld t3,0(t5)
    sd t2,32(t1)
    sd t3,40(t1)
    lla t2,fixture_stack_bottom
    bltu sp,t2,.Lbad
    lla t2,fixture_stack_top
    bgtu sp,t2,.Lbad
    andi t2,sp,15
    sd t2,48(t1)
    lla t2,callback_return
    sub t2,ra,t2
    seqz t2,t2
    sd t2,56(t1)
.if ACTIVE
    ld t0,0(a0)
    andi t1,t0,1
    beqz t1,1f
    ld t2,8(a0)
    sd t2,-8(a0)
1:  andi t1,t0,2
    beqz t1,2f
    lla t2,successor
    ld t3,16(a0)
    sd t3,8(t2)
2:  andi t1,t0,4
    beqz t1,3f
    ld t2,24(a0)
    sd t2,104(t4)
3:  andi t1,t0,8
    beqz t1,4f
    ld t2,32(a0)
    sd t2,0(t5)
4:  andi t1,t0,16
    beqz t1,5f
    lla t2,successor
    lla t3,callback_a
    sd t3,0(t2)
5:
.endif
    .irp reg,t0,t1,t2,t3,t4,t5,t6,a0,a1,a2,a3,a4,a5,a6,a7
    li \reg,123
    .endr
    ret
.Lbad:
    unimp
.size callback_b,.-callback_b
