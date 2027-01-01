/* AArch64 QEMU diagnostic. The test sends five 64-bit little-endian values.
   Only the bounded, generated inputs from the local test are supported. */
.macro prctl command, argument, index
 mov x8,#167
 mov x0,#\command
 mov x1,\argument
 mov x2,xzr
 mov x3,xzr
 mov x4,xzr
 svc #0
 str x0,[x28,#\index]
.endm
.macro capture at
 .irp k,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30
 str x\k,[x28,#(\at+\k*8)]
 .endr
 mov x9,sp
 mrs x10,nzcv
 str x9,[x28,#(\at+248)]
 str x10,[x28,#(\at+256)]
 mrs x9,tpidr2_el0
 mrs x10,svcr
 str x9,[x28,#(\at+264)]
 str x10,[x28,#(\at+272)]
 mrs x9,fpcr
 mrs x10,fpsr
 str x9,[x28,#(\at+280)]
 str x10,[x28,#(\at+288)]
 ldp x9,x10,[x20]
 str x9,[x28,#(\at+296)]
 str x10,[x28,#(\at+304)]
 add x9,x28,#768
 .if \at == 352
 add x9,x9,#3,lsl #12
 .endif
 .irp k,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
 str z\k,[x9,#\k,mul vl]
 .endr
 add x9,x9,#2,lsl #12
 .irp k,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
 str p\k,[x9,#\k,mul vl]
 .endr
 ldp x9,x10,[x28,#(\at+72)]
.endm

.text
.global _start
_start:
 adr x28,trace
 adr x20,descriptor
 mov x0,#0
 adr x1,packet
 mov x2,#40
 mov x8,#63
 svc #0
 cmp x0,#40
 b.ne invalid
 adr x21,packet
 ldp x22,x23,[x21]
 prctl 50,x22,0
 prctl 63,x23,8
 prctl 51,xzr,16
 prctl 64,xzr,24
 ldp x9,x10,[x28,#16]
 cmp x9,x22
 b.ne invalid
 cmp x10,x23
 b.ne invalid

 ldp x24,x25,[x21,#16]
 ldr x26,[x21,#32]
 adr x9,_rtld_global_ro
 mov x10,#0x800000
 cmp x25,#6
 csel x10,xzr,x10,eq
 str x10,[x9,#552]
 adr x10,save_area
 cmp x25,#2
 csel x10,xzr,x10,eq
 str x10,[x20]
 cmp x25,#3
 csel x10,xzr,x26,eq
 strh w10,[x20,#8]
 mov w10,#0xb4
 cmp x25,#4
 b.ne 1f
 strb w10,[x20,#10]
1:
 cmp x25,#5
 b.ne 2f
 strb w10,[x20,#15]
2:
 cmp x25,#1
 csel x10,xzr,x20,eq
 msr tpidr2_el0,x10
 smstart za
 cbz x24,3f
 smstart sm
3:
 adr x10,seed
 mov w12,#0
4:
 ldr za[w12,0],[x10]
 add x10,x10,x23
 add w12,w12,#1
 cmp w12,w23
 b.lo 4b
 .irp k,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
 mov z\k\().b,#(37+\k)
 .endr
 .irp k,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
 ptrue p\k\().b
 .endr
 adr x9,fixture_stack_end
 mov sp,x9
 mov x9,#0xb0000000
 msr nzcv,x9
 msr fpsr,xzr
 msr fpcr,xzr
 .irp k,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,27,29,30
 mov x\k,#(0x400+\k)
 .endr
 mrs x9,tpidr_el0
 str x9,[x28,#672]
 mov x9,#0x409
 capture 32
 bl __libc_arm_za_disable
returned:
 b observed
/* Diagnostic sink records the failure edge. No real libc handler runs. */
.global __GI___libc_fatal
__GI___libc_fatal:
observed:
 capture 352
 mrs x9,tpidr_el0
 str x9,[x28,#680]
 ldr x10,[x28,#(352+272)]
 tbnz x10,#1,5f
 b 6f
5:
 adr x10,za_observed
 mov w12,#0
7:
 str za[w12,0],[x10]
 add x10,x10,x23
 add w12,w12,#1
 cmp w12,w23
 b.lo 7b
6:
 msr tpidr2_el0,xzr
 smstop
 mov x1,x28
 adr x2,trace_end
 sub x2,x2,x28
8:
 mov x0,#1
 mov x8,#64
 svc #0
 cmp x0,#0
 b.le invalid
 add x1,x1,x0
 subs x2,x2,x0
 b.ne 8b
 mov x0,#0
 b exit
invalid:
 mov x0,#1
exit:
 mov x8,#93
 svc #0

.section .rodata
.balign 16
seed:
 .incbin "seed.bin"
.bss
.balign 16
.global _rtld_global_ro
_rtld_global_ro:
 .zero 560
packet: .zero 40
.balign 16
descriptor: .zero 16
trace:
 .zero 768+24576
 .zero 64
save_area:
 .zero 65536
 .zero 64
za_observed:
 .zero 65536
fixture_stack:
 .zero 64
fixture_stack_end:
trace_end:
