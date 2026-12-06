# Review 2026-12-06 E2: like movdir64b.
.intel_syntax noprefix
.text
.p2align 5
f:
	enqcmd rax, [r15+r14]
.p2align 5
