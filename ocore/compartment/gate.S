/* The first bundles of every compartment image are the gates into the host.
 * The image holds int3 here; the trusted loader writes each gate's code after
 * verification (movabs r11, <host entry>; jmp r11). Compartment code reaches
 * a gate only as a bundle start (direct call, or a masked indirect branch).
 *   bundle 0  exit     leave the compartment (masked returns may reach it)
 *   bundle 1  write    console write (buffer checked by the host)
 *   bundle 2  now_ns   monotonic clock
 *   bundle 3  halt     stop with an exit code */
	.section .compart_gate,"ax",@progbits
	.p2align 5
	.globl compart_gate, compart_gate_write, compart_gate_now_ns, compart_gate_halt
	.type compart_gate, @function
	.type compart_gate_write, @function
	.type compart_gate_now_ns, @function
	.type compart_gate_halt, @function
compart_gate:
	.fill 32, 1, 0xcc
compart_gate_write:
	.fill 32, 1, 0xcc
compart_gate_now_ns:
	.fill 32, 1, 0xcc
compart_gate_halt:
	.fill 32, 1, 0xcc
	.globl __compart_gates_end
__compart_gates_end:
