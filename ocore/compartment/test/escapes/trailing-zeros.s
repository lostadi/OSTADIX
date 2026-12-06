# Review 2026-12-06 E1: zero bytes at the end of the code, which objdump
# would otherwise elide; they decode as an unmasked `add [rax],al`.
.intel_syntax noprefix
.text
.p2align 5
f:
	nop
.p2align 5
.fill 64, 1, 0
