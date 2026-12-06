# Review 2 blocker 1: the 64-bit moffs form reaches any address.
.intel_syntax noprefix
.text
.p2align 5
f:
	movabs rax, QWORD PTR ds:0x7fff00001000
.p2align 5
