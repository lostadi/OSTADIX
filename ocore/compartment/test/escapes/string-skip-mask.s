# Review 2026-12-06 B2: enter a movs group at `mov edi,edi`, skipping the rsi mask.
.intel_syntax noprefix
.text
.p2align 5
f:
	mov rsi, rdi
	jmp 1f
.p2align 5
	mov esi, esi
	lea rsi, [r15+rsi]
1:	mov edi, edi
	lea rdi, [r15+rdi]
	movsq
.p2align 5
