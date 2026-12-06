/* Cooperative RV64 integer LP64 context. gp is fixed across the slot;
 * LKL thread-local storage is supplied by its host-operation table. */
#if __riscv_xlen != 64 || !defined(__riscv_float_abi_soft)
#error "the RV64 slot requires the integer LP64 ABI"
#endif
	.text
	.macro slot_save base
	sd s0, 0(\base)
	sd s1, 8(\base)
	sd s2, 16(\base)
	sd s3, 24(\base)
	sd s4, 32(\base)
	sd s5, 40(\base)
	sd s6, 48(\base)
	sd s7, 56(\base)
	sd s8, 64(\base)
	sd s9, 72(\base)
	sd s10, 80(\base)
	sd s11, 88(\base)
	sd ra, 96(\base)
	.endm

	.macro slot_restore base
	ld s0, 0(\base)
	ld s1, 8(\base)
	ld s2, 16(\base)
	ld s3, 24(\base)
	ld s4, 32(\base)
	ld s5, 40(\base)
	ld s6, 48(\base)
	ld s7, 56(\base)
	ld s8, 64(\base)
	ld s9, 72(\base)
	ld s10, 80(\base)
	ld s11, 88(\base)
	ld ra, 96(\base)
	.endm

	.globl okslot_switch
	.type okslot_switch,@function
okslot_switch:
	addi sp, sp, -112
	slot_save sp
	sd sp, 0(a0)
	mv sp, a1
	slot_restore sp
	addi sp, sp, 112
	ret
	.size okslot_switch, .-okslot_switch

	.globl okslot_thread_entry
	.type okslot_thread_entry,@function
okslot_thread_entry:
	mv a0, s0
	call okslot_thread_main
	unimp
	.size okslot_thread_entry, .-okslot_thread_entry

	.globl okslot_setjmp
	.type okslot_setjmp,@function
okslot_setjmp:
	slot_save a0
	sd sp, 104(a0)
	li a0, 0
	ret
	.size okslot_setjmp, .-okslot_setjmp

	.globl okslot_longjmp
	.type okslot_longjmp,@function
okslot_longjmp:
	slot_restore a0
	ld sp, 104(a0)
	sext.w a0, a1
	bnez a0, 1f
	li a0, 1
1:	ret
	.size okslot_longjmp, .-okslot_longjmp

	.section .note.GNU-stack,"",@progbits
