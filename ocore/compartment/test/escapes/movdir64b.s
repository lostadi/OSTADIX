# Review 2026-12-06 E2: the destination is a register outside the brackets.
.intel_syntax noprefix
.text
.p2align 5
f:
	movdir64b rax, [r15+r14]
.p2align 5
