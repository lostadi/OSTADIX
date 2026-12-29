/* HS-mode-only carrier for the O-core admission policy. No guest entry here. */
    .text
    .balign 4
    .globl rv_o10_hgatp_switch
    .type rv_o10_hgatp_switch,@function
rv_o10_hgatp_switch:
    /* a0 = expected current hgatp, a1 = requested hgatp */
    csrrci t0, sstatus, 2
    csrr t1, hgatp
    bne t1, a0, .Lstale
    /* Complete page table writes; invalidate local G-stage translations.
     * Global local fence intentionally avoids VMID aliasing and rollover. */
    fence rw,rw
    hfence.gvma x0,x0
    csrw hgatp, a1
    hfence.gvma x0,x0
    csrr t2,hgatp
    beq t2,a1,.Lok
    /* WARL rejection: restore the old authority before returning. */
    csrw hgatp,t1
    hfence.gvma x0,x0
    csrr t2,hgatp
    bne t2,t1,.Lfatal
    li a0,4
    j .Lout
.Lstale:
    li a0,3
    j .Lout
.Lok:
    li a0,0
.Lout:
    andi t0,t0,2
    beqz t0,.Lreturn
    csrsi sstatus,2
.Lreturn:
    ret
.Lfatal:
    /* A failed restoration must not resume a guest; interrupts stay disabled.
     * Fail-stop until an external monitor reset. */
    wfi
    j .Lfatal
    .size rv_o10_hgatp_switch,.-rv_o10_hgatp_switch
