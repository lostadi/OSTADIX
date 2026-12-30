// Gives board_main a stack, and reads the clock for it.
.section .text.start, "ax", %progbits
.global _start
_start:
    msr daifset, #0xf
    adrp x0, stack_top
    add sp, x0, :lo12:stack_top
    b board_main

.text
.global counter
counter:
    isb
    mrs x0, cntvct_el0
    ret

.global counter_rate
counter_rate:
    mrs x0, cntfrq_el0
    ret

.bss
.balign 16
    .skip 0x10000
stack_top:
