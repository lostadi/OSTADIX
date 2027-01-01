/* Linux aarch64 user-mode observation of _longjmp_unwind.
 * Each 400-byte input holds a stack decrement, the second argument,
 * then a 384-byte region containing the 312-byte environment at +16.
 * Each 1024-byte output starts with little-endian 64-bit words.
 *   0  serial, incoming SP, return PC, environment, argument, visit count
 *  48  recorder SP, link, FP, first argument, forwarded frame address
 *  88  returned SP, link, FP
 * 112  X19 through X29 and one zero word
 * 208  linked fixture stack top, seeded FP and four reserved words
 * 256  region at the recorder, copied from the known original address
 * 640  region after return
 * The recording stub never dereferences either forwarded argument.
 */
.section .note.GNU-stack,"",%progbits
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
.type _start,%function
_start:
    adr x8,row
    adr x10,fixture_stack_top
    mov sp,x10
    str x10,[x8,208]
    adr x9,grid
.Lnext:
    ldp x10,x1,[x9]
    ldr x11,[x8,208]
    sub sp,x11,x10
    mov x12,sp
    adr x13,return_here
    add x0,x9,32
    stp x12,x13,[x8,8]
    stp x0,x1,[x8,24]
    str xzr,[x8,40]
    mov x19,0xe80
    movk x19,0xa55a,lsl 48
    .irp n,20,21,22,23,24,25,26,27,28,29
    add x\n,x19,#\n
    .endr
    str x29,[x8,216]
    bl _longjmp_unwind
/* The sibling transfer must let the recorder return here directly. */
return_here:
    adr x8,row
    mov x9,sp
    stp x9,x30,[x8,88]
    str x29,[x8,104]
    .irp n,19,20,21,22,23,24,25,26,27,28,29
    str x\n,[x8,112+8*(\n-19)]
    .endr
    ldr x9,[x8,24]
    sub x9,x9,#16
    add x10,x8,640
    mov x11,#48
.Lafter:
    ldr x12,[x9],#8
    str x12,[x10],#8
    subs x11,x11,#1
    b.ne .Lafter
    mov x1,x8
    mov x2,1024
/* Finish short writes. Any syscall error fails this image. */
.Lwrite:
    mov x0,1
    mov x8,64
    svc #0
    cmp x0,0
    b.le .Lfail
    add x1,x1,x0
    subs x2,x2,x0
    b.ne .Lwrite
    adr x8,row
    ldr x10,[x8,0]
    add x10,x10,1
    str x10,[x8]
    ldr x9,[x8,24]
    add x9,x9,368
    adr x10,limit
    cmp x9,x10
    b.lo .Lnext
    b.ne .Lfail
    mov x0,0
    b .Lexit
.Lfail:
    mov x0,61
.Lexit:
    mov x8,93
    svc #0
    brk #0
.size _start,.-_start

/* Record exactly one visit and overwrite caller-saved integer registers. */
.hidden __GI___pthread_cleanup_upto
.globl __GI___pthread_cleanup_upto
.type __GI___pthread_cleanup_upto,%function
__GI___pthread_cleanup_upto:
    adr x8,row
    ldr x9,[x8,40]
    add x9,x9,1
    str x9,[x8,40]
    mov x9,sp
    stp x9,x30,[x8,48]
    stp x29,x0,[x8,64]
    str x1,[x8,80]
    ldr x9,[x8,24]
    sub x9,x9,16
    add x10,x8,256
    mov x11,48
.Lduring:
    ldr x12,[x9],#8
    str x12,[x10],#8
    subs x11,x11,1
    b.ne .Lduring
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17
    mov x\n,123
    .endr
    ret
.size __GI___pthread_cleanup_upto,.-__GI___pthread_cleanup_upto

/* A stack check failure must stop the image. */
.hidden __stack_chk_fail_local
.globl __stack_chk_fail_local
.type __stack_chk_fail_local,%function
__stack_chk_fail_local: brk #0
.size __stack_chk_fail_local,.-__stack_chk_fail_local
