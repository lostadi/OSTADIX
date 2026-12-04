/* Context switch and non-local jumps for the OKernel Linux slot (x86-64,
 * System V). Only callee-saved state is kept; the slot is compiled with
 * -mgeneral-regs-only, so no vector state exists to preserve. */
	.text

/* void okslot_switch(unsigned long *save_rsp, unsigned long next_rsp) */
	.globl okslot_switch
	.type okslot_switch, @function
okslot_switch:
	pushq %rbp
	pushq %rbx
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15
	movq %rsp, (%rdi)
	movq %rsi, %rsp
	popq %r15
	popq %r14
	popq %r13
	popq %r12
	popq %rbx
	popq %rbp
	ret
	.size okslot_switch, .-okslot_switch

/* First frame of every new thread: okslot_switch "returns" here with the
 * thread pointer in %rbx (set up by okslot_thread_create). */
	.globl okslot_thread_entry
	.type okslot_thread_entry, @function
okslot_thread_entry:
	movq %rbx, %rdi
	andq $-16, %rsp
	call okslot_thread_main
	ud2
	.size okslot_thread_entry, .-okslot_thread_entry

/* int okslot_setjmp(unsigned long *buf) */
	.globl okslot_setjmp
	.type okslot_setjmp, @function
okslot_setjmp:
	movq %rbx, 0(%rdi)
	movq %rbp, 8(%rdi)
	movq %r12, 16(%rdi)
	movq %r13, 24(%rdi)
	movq %r14, 32(%rdi)
	movq %r15, 40(%rdi)
	leaq 8(%rsp), %rdx
	movq %rdx, 48(%rdi)
	movq (%rsp), %rdx
	movq %rdx, 56(%rdi)
	xorl %eax, %eax
	ret
	.size okslot_setjmp, .-okslot_setjmp

/* void okslot_longjmp(unsigned long *buf, int val) */
	.globl okslot_longjmp
	.type okslot_longjmp, @function
okslot_longjmp:
	movl %esi, %eax
	testl %eax, %eax
	jnz 1f
	incl %eax
1:	movq 0(%rdi), %rbx
	movq 8(%rdi), %rbp
	movq 16(%rdi), %r12
	movq 24(%rdi), %r13
	movq 32(%rdi), %r14
	movq 40(%rdi), %r15
	movq 48(%rdi), %rsp
	jmpq *56(%rdi)
	.size okslot_longjmp, .-okslot_longjmp

	.section .note.GNU-stack,"",@progbits
