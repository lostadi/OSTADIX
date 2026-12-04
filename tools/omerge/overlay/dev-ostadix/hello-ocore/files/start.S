	.globl _start
_start:
	andq $-16, %rsp
	call ocore_main
	movq %rax, %rdi
	movl $60, %eax
	syscall
	.section .note.GNU-stack,"",@progbits
