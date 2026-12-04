/* The first bundle of every compartment image is the exit gate.  The image
 * holds int3 here; the trusted loader writes the gate code after verification
 * (movabs r11, <host exit>; jmp r11).  Masked returns can reach it: leaving
 * through it returns control to the host, which is always allowed. */
	.section .compart_gate,"ax",@progbits
	.p2align 5
	.globl compart_gate
compart_gate:
	.fill 32, 1, 0xcc
