# Compartment version of ocore/slots/lkl/okslot_switch.S, in Intel syntax for
# sfi_rewrite.py. r14 and r15 belong to the compartment ABI and are never
# saved or restored here; their two slots in the thread frame stay as padding
# so okslot.c's initial frame layout is unchanged.
	.intel_syntax noprefix
	.text

# void okslot_switch(unsigned long *save_rsp, unsigned long next_rsp)
	.globl okslot_switch
	.type okslot_switch, @function
okslot_switch:
	push rbp
	push rbx
	push r12
	push r13
	sub rsp, 16
	mov QWORD PTR [rdi], rsp
	mov rsp, rsi
	add rsp, 16
	pop r13
	pop r12
	pop rbx
	pop rbp
	ret

# First frame of every new thread: okslot_switch returns here with the
# thread pointer in rbx.
	.globl okslot_thread_entry
	.type okslot_thread_entry, @function
okslot_thread_entry:
	mov rdi, rbx
	and rsp, -16
	call okslot_thread_main
	ud2

# int okslot_setjmp(unsigned long *buf)
	.globl okslot_setjmp
	.type okslot_setjmp, @function
okslot_setjmp:
	mov QWORD PTR [rdi], rbx
	mov QWORD PTR [rdi+8], rbp
	mov QWORD PTR [rdi+16], r12
	mov QWORD PTR [rdi+24], r13
	lea rdx, [rsp+8]
	mov QWORD PTR [rdi+48], rdx
	mov rdx, QWORD PTR [rsp]
	mov QWORD PTR [rdi+56], rdx
	xor eax, eax
	ret

# void okslot_longjmp(unsigned long *buf, int val)
	.globl okslot_longjmp
	.type okslot_longjmp, @function
okslot_longjmp:
	mov eax, esi
	test eax, eax
	jnz .Llongjmp_value
	inc eax
.Llongjmp_value:
	mov rbx, QWORD PTR [rdi]
	mov rbp, QWORD PTR [rdi+8]
	mov r12, QWORD PTR [rdi+16]
	mov r13, QWORD PTR [rdi+24]
	mov rsp, QWORD PTR [rdi+48]
	jmp QWORD PTR [rdi+56]

# Entry from the host: run on the compartment's own boot stack.
	.globl compart_start
	.type compart_start, @function
compart_start:
	lea rsp, [rip+boot_stack+262144]
	and rsp, -16
	call harness_main
	mov edi, eax
	call compart_gate_halt
	ud2
