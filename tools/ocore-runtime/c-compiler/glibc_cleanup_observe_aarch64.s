/* Static AArch64 user guest. One frame address and one 6144-byte arena
 * per case. Record at most four callbacks, followed by the final arena.
 * The stand-in guard is constant throughout this process. */
.section .note.GNU-stack,"",%progbits
.section .rodata
.p2align 3
grid: .incbin "grid.bin"
limit:
.section .data.rel.ro,"aw",%progbits
.p2align 3
.globl __pointer_chk_guard
.type __pointer_chk_guard,%object
__pointer_chk_guard: .quad 0x0abf6000704eb823
.size __pointer_chk_guard,8
.data
.p2align 12
arena: .zero 6144
.set slot,arena+440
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
.macro addr reg, symbol
    adrp \reg,\symbol
    add \reg,\reg,:lo12:\symbol
.endm
.macro copy
    mov x11,#384
1:  ldp x12,x13,[x9],16
    stp x12,x13,[x10],16
    subs x11,x11,1
    b.ne 1b
.endm
.globl _start
.type _start,%function
_start:
    addr x8,fixture_stack_top
    mov sp,x8
    addr x8,thread
    msr tpidr_el0,x8
    addr x9,grid
.Lnext:
    ldr x1,[x9],8
    addr x10,arena
    copy
    addr x8,cursor
    str x9,[x8]
    addr x8,count
    str xzr,[x8],8
    .rept 16
    stp xzr,xzr,[x8],16
    .endr
    .irp n,19,20,21,22,23,24,25,26,27,28,29
    mov x\n,#0x400+\n
    .endr
    addr x0,target
    bl __pthread_cleanup_upto
    .irp n,19,20,21,22,23,24,25,26,27,28,29
    cmp x\n,#0x400+\n
    b.ne .Lfailed
    .endr
    addr x8,fixture_stack_top
    cmp sp,x8
    b.ne .Lfailed
    mrs x9,tpidr_el0
    addr x8,thread
    cmp x9,x8
    b.ne .Lfailed
    addr x9,arena
    addr x10,snapshot
    copy
    addr x1,result
    mov x2,6416
.Lwrite:
    mov x0,1
    mov x8,64
    svc #0
    cmp x0,0
    b.le .Lfailed
    add x1,x1,x0
    subs x2,x2,x0
    b.ne .Lwrite
    addr x8,serial
    ldr x9,[x8]
    add x9,x9,1
    str x9,[x8]
    addr x8,cursor
    ldr x9,[x8]
    addr x8,limit
    cmp x9,x8
    b.lo .Lnext
    b.ne .Lfailed
    mov x0,0
    mov x8,93
    svc #0
.Lfailed:
    brk #0
.size _start,.-_start
.globl __stack_chk_fail_local
.hidden __stack_chk_fail_local
.type __stack_chk_fail_local,%function
__stack_chk_fail_local: brk #0
.size __stack_chk_fail_local,.-__stack_chk_fail_local

.section .callbacks,"ax",%progbits
.p2align 5
.globl callback_a
.type callback_a,%function
callback_a:
    adr x9,callback_a
    b .Lrecord
.size callback_a,.-callback_a
.p2align 5
.globl callback_b
.type callback_b,%function
callback_b:
    adr x9,callback_b
.Lrecord:
    addr x10,args
    sub x11,x0,x10
    cmp x11,384
    b.hi .Lbad
    tst x11,127
    b.ne .Lbad
    addr x10,count
    ldr x11,[x10]
    cmp x11,4
    b.hs .Lbad
    add x12,x11,1
    str x12,[x10],8
    add x10,x10,x11,lsl 6
    stp x9,x0,[x10]
    ldr x11,[x0,-8]
    addr x12,__pointer_chk_guard
    ldr x12,[x12]
    stp x11,x12,[x10,16]
    addr x13,target
    addr x14,slot
    ldr x11,[x13,104]
    ldr x12,[x14]
    stp x11,x12,[x10,32]
    addr x11,fixture_stack_bottom
    cmp sp,x11
    b.lo .Lbad
    addr x11,fixture_stack_top
    cmp sp,x11
    b.hi .Lbad
    mov x11,sp
    and x11,x11,15
    addr x12,callback_return
    cmp x30,x12
    cset x12,eq
    stp x11,x12,[x10,48]
.if ACTIVE
    ldr x9,[x0]
    tbz x9,0,1f
    ldr x10,[x0,8]
    str x10,[x0,-8]
1:  tbz x9,1,2f
    addr x10,successor
    ldr x11,[x0,16]
    str x11,[x10,8]
2:  tbz x9,2,3f
    ldr x10,[x0,24]
    str x10,[x13,104]
3:  tbz x9,3,4f
    ldr x10,[x0,32]
    str x10,[x14]
4:  tbz x9,4,5f
    addr x10,successor
    adr x11,callback_a
    str x11,[x10]
5:
.endif
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    mov x\n,123
    .endr
    ret
.Lbad:
    brk #0
.size callback_b,.-callback_b
