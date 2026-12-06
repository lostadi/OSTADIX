# Review 2 (2026-12-06) blocker 1: a disp32-only address prints as ds:0x...
# without brackets and was never checked; read and write any low address.
.intel_syntax noprefix
.text
.p2align 5
f:
	mov rax, QWORD PTR [0x4dd140]
	mov QWORD PTR [0x4dd100], 0xbad
.p2align 5
