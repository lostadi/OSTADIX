# Review 2026-12-06 E3: a gs override on a masked string instruction.
.intel_syntax noprefix
.text
.p2align 5
f:
	mov esi, esi
	lea rsi, [r15+rsi]
	mov edi, edi
	lea rdi, [r15+rdi]
	movsq QWORD PTR es:[rdi], QWORD PTR gs:[rsi]
.p2align 5
