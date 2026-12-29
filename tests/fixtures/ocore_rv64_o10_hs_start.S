    .section .text.boot,"ax"
    .globl _start
_start:
    la sp, stack_top
    la t0, .Lunexpected_trap
    csrw mtvec,t0
    csrr a0,misa
    andi a0,a0,128
    /* Test fixture only: allow all configured memory through PMP, enter S/HS. */
    li t0,-1
    csrw pmpaddr0,t0
    li t0,15
    csrw pmpcfg0,t0
    la t0,no_h
    beqz a0,.Lenter
    la t0,hs_test
.Lenter:
    csrw mepc,t0
    li t0,2048
    csrw mstatus,t0
    mret
    .balign 4
.Lunexpected_trap:
    li t0,0x100000
    li t1,0x63333
    sw t1,0(t0)
.Lhalt:
    wfi
    j .Lhalt
