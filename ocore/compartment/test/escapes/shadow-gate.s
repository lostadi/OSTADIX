# Review 3 (reasoned): a local compart_gate_write would make the loader
# write gate code into verified code of the attacker's choosing.
.intel_syntax noprefix
.text
.p2align 5
f:
	nop
.p2align 5
	.set compart_gate_write, f
