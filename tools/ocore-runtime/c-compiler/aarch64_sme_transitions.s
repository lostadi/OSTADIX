/* Independent FPSR measurements across SME streaming and ZA transitions. */
.text
.global _start
_start:
 adr x14, trace
 .macro note x
 mov x1,#\x
 msr fpsr,x1
 mrs x2,fpsr
 mrs x3,svcr
 stp x2,x3,[x14],#16
 .endm
 .macro observe
 mrs x2,fpsr
 mrs x3,svcr
 stp x2,x3,[x14],#16
 .endm
 note 0
 smstart za
 observe
 smstart sm
 observe
 note 0
 smstop za
 observe
 smstop sm
 observe
 note 3
 smstart sm
 observe
 note 31
 smstart za
 observe
 smstop
 observe
 note 4
 smstart za
 observe
 smstop
 observe
 mov x0,1
 adr x1,trace
 sub x2,x14,x1
 mov x8,64
 svc #0
 mov x0,0
 mov x8,93
 svc #0
.data
.p2align 4
trace:.fill 256,1,0
