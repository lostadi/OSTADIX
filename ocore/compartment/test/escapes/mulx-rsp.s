# Review 2 blocker 2: mulx writes its second operand; rsp = any address.
.intel_syntax noprefix
.text
.p2align 5
f:
	mulx rax, rsp, rcx
	mov QWORD PTR [rsp], 0xbad
.p2align 5
