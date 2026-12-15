//! Names that the pinned assembler and the pinned linker do not treat as the
//! symbol of an external function, as test data. They were found by trying;
//! the lists hold for these tool versions and for the candidates tried, and
//! do not show that no other name fails. A test requires the audit to refuse
//! each name on the ISA it is listed for.
//!
//! The assembler: for each candidate N, the lines the MIR backends emit to
//! define an external function N (`.globl`, `.type`, the label, `.size`) and
//! two callers in sections of their own (`call N` in x86-64 Intel syntax,
//! `bl N` on AArch64, `call N` on RV64) were assembled. N passes when the
//! lines assemble, N is a defined global symbol, and each caller carries a
//! call relocation against N (`R_X86_64_PLT32` or `R_X86_64_PC32`,
//! `R_AARCH64_CALL26`, `R_RISCV_CALL_PLT` or `R_RISCV_CALL`) and no other
//! relocation. The candidates were every identifier-like string of 1 to 40
//! characters in the assembler's LLVM library and in the linker, as written
//! and in lower case; the register and operand keywords of each ISA with
//! their numbered families, in lower case, upper case and capitalised; and
//! names that linkers and ABIs reserve. Names that begin with `_O_` are
//! refused for another reason and were left out. No candidate fails on RV64.
//!
//! The linker: for each name N of [`LINKER_TRIED`], a module that defines an
//! external function N and calls it was assembled and linked into a static
//! program without libraries, and the program was run: natively on x86-64,
//! under user-mode emulation on AArch64 and RV64. N passes when the program
//! exits with the value the function returned plus one.

/// The assembler the names were measured with.
pub(super) const ASSEMBLER: &str = "Ubuntu clang version 21.1.8 (6ubuntu1)";
/// The linker the names were measured with.
pub(super) const LINKER: &str = "Ubuntu LLD 21.1.8";
/// How many candidate names were assembled on each ISA.
pub(super) const CANDIDATES: usize = 487_051;

/// x86-64: the lines do not assemble.
pub(super) const X86_64_DOES_NOT_ASSEMBLE: &str = "
    AH AL AND AX Ah Al Ax BH BL BP BPL BX BYTE Bh Bl Bp BpL Bpl Bx CH CL CR0 CR1 CR10 CR11
    CR12 CR13 CR14 CR15 CR2 CR3 CR4 CR5 CR6 CR7 CR8 CR9 CS CX Ch Cl Cr0 Cr1 Cr10 Cr11 Cr12
    Cr13 Cr14 Cr15 Cr2 Cr3 Cr4 Cr5 Cr6 Cr7 Cr8 Cr9 Cs Cx DH DI DIL DL DOUBLE DR0 DR1 DR10
    DR11 DR12 DR13 DR14 DR15 DR2 DR3 DR4 DR5 DR6 DR7 DR8 DR9 DS DWORD DX Dh Di Dil Dl Dr0
    Dr1 Dr10 Dr11 Dr12 Dr13 Dr14 Dr15 Dr2 Dr3 Dr4 Dr5 Dr6 Dr7 Dr8 Dr9 Ds Dx EAX EBP EBX ECX
    EDI EDX EDx EFLAGS EIP EIZ ES ESI ESP Eax EbP Ebp Ebx Ecx EdI Edi Edx Eflags Eip Eiz Es
    Esi Esp FLAGS FLOAT FP0 FP1 FP2 FP3 FP4 FP5 FP6 FP7 FPCR FPSR FS FWORD Flags Fp1 Fp2
    Fpcr Fpsr Fs GS Gs IP Ip K0 K1 K2 K3 K4 K5 K6 K7 LONG MM0 MM1 MM2 MM3 MM4 MM5 MM6 MM7
    MMWORD MOD MXCSR Mm0 Mm1 Mm2 Mm3 Mm4 Mm5 Mm6 Mm7 Mxcsr NOT OFFSET OR QWORD R10B R10D
    R10W R10b R10d R10w R11B R11D R11W R11b R11d R11w R12B R12D R12W R12b R12d R12w R13B
    R13D R13W R13b R13d R13w R14B R14D R14W R14b R14d R14w R15B R15D R15W R15b R15d R15w
    R16B R16D R16W R16b R16d R16w R17B R17D R17W R17b R17d R17w R18B R18D R18W R18b R18d
    R18w R19B R19D R19W R19b R19d R19w R20B R20D R20W R20b R20d R20w R21B R21D R21W R21b
    R21d R21w R22B R22D R22W R22b R22d R22w R23B R23D R23W R23b R23d R23w R24B R24D R24W
    R24b R24d R24w R25B R25D R25W R25b R25d R25w R26B R26D R26W R26b R26d R26w R27B R27D
    R27W R27b R27d R27w R28B R28D R28W R28b R28d R28w R29B R29D R29W R29b R29d R29w R30B
    R30D R30W R30b R30d R30w R31B R31D R31W R31b R31d R31w R8B R8D R8W R8b R8d R8w R9B R9D
    R9W R9b R9d R9w RFLAGS RIP RIZ Rflags Rip Riz SHL SHR SI SIL SP SPL SS SSP ST Si Sil Sp
    SpL Spl Ss Ssp St TBYTE TMM0 TMM1 TMM2 TMM3 TMM4 TMM5 TMM6 TMM7 TMMCFG Tmm0 Tmm1 Tmm2
    Tmm3 Tmm4 Tmm5 Tmm6 Tmm7 WORD XMM0 XMM1 XMM10 XMM11 XMM12 XMM13 XMM14 XMM15 XMM16 XMM17
    XMM18 XMM19 XMM2 XMM20 XMM21 XMM22 XMM23 XMM24 XMM25 XMM26 XMM27 XMM28 XMM29 XMM3 XMM30
    XMM31 XMM4 XMM5 XMM6 XMM7 XMM8 XMM9 XMMWORD XOR XWORD Xmm0 Xmm1 Xmm10 Xmm11 Xmm12 Xmm13
    Xmm14 Xmm15 Xmm16 Xmm17 Xmm18 Xmm19 Xmm2 Xmm20 Xmm21 Xmm22 Xmm23 Xmm24 Xmm25 Xmm26 Xmm27
    Xmm28 Xmm29 Xmm3 Xmm30 Xmm31 Xmm4 Xmm5 Xmm6 Xmm7 Xmm8 Xmm9 YMM0 YMM1 YMM10 YMM11 YMM12
    YMM13 YMM14 YMM15 YMM16 YMM17 YMM18 YMM19 YMM2 YMM20 YMM21 YMM22 YMM23 YMM24 YMM25 YMM26
    YMM27 YMM28 YMM29 YMM3 YMM30 YMM31 YMM4 YMM5 YMM6 YMM7 YMM8 YMM9 YMMWORD Ymm0 Ymm1 Ymm10
    Ymm11 Ymm12 Ymm13 Ymm14 Ymm15 Ymm16 Ymm17 Ymm18 Ymm19 Ymm2 Ymm20 Ymm21 Ymm22 Ymm23 Ymm24
    Ymm25 Ymm26 Ymm27 Ymm28 Ymm29 Ymm3 Ymm30 Ymm31 Ymm4 Ymm5 Ymm6 Ymm7 Ymm8 Ymm9 ZMM0 ZMM1
    ZMM10 ZMM11 ZMM12 ZMM13 ZMM14 ZMM15 ZMM16 ZMM17 ZMM18 ZMM19 ZMM2 ZMM20 ZMM21 ZMM22 ZMM23
    ZMM24 ZMM25 ZMM26 ZMM27 ZMM28 ZMM29 ZMM3 ZMM30 ZMM31 ZMM4 ZMM5 ZMM6 ZMM7 ZMM8 ZMM9
    ZMMWORD Zmm0 Zmm1 Zmm10 Zmm11 Zmm12 Zmm13 Zmm14 Zmm15 Zmm16 Zmm17 Zmm18 Zmm19 Zmm2 Zmm20
    Zmm21 Zmm22 Zmm23 Zmm24 Zmm25 Zmm26 Zmm27 Zmm28 Zmm29 Zmm3 Zmm30 Zmm31 Zmm4 Zmm5 Zmm6
    Zmm7 Zmm8 Zmm9 aH aL aX ah al and ax bH bL bP bPL bX bh bl bp bpL bpl bx byte cH cL cS
    cX ch cl cr0 cr1 cr10 cr11 cr12 cr13 cr14 cr15 cr2 cr3 cr4 cr5 cr6 cr7 cr8 cr9 cs cx dH
    dI dIl dL dR5 dS dX db0 db1 db10 db11 db12 db13 db14 db15 db2 db3 db4 db5 db6 db7 db8
    db9 dh di dil dirflag dl double dr0 dr1 dr10 dr11 dr12 dr13 dr14 dr15 dr2 dr3 dr4 dr5
    dr6 dr7 dr8 dr9 ds dword dx eDI eS eax ebP ebp ebx ecx edI edi edx eflags eip eiz es esi
    esp fP0 fP1 fS flags float fp0 fp1 fp2 fp3 fp4 fp5 fp6 fp7 fpcr fpsr fs fword gS gs iP
    ip k0 k1 k2 k3 k4 k5 k6 k7 long mM0 mM6 mm0 mm1 mm2 mm3 mm4 mm5 mm6 mm7 mmword mod mxcsr
    not offset or qword r10 r10b r10d r10w r11 r11b r11d r11w r12 r12b r12d r12w r13 r13b
    r13d r13w r14 r14b r14d r14w r15 r15b r15d r15w r16 r16b r16d r16w r17 r17b r17d r17w
    r18 r18b r18d r18w r19 r19b r19d r19w r20 r20b r20d r20w r21 r21b r21d r21w r22 r22b
    r22d r22w r23 r23b r23d r23w r24 r24b r24d r24w r25 r25b r25d r25w r26 r26b r26d r26w
    r27 r27b r27d r27w r28 r28b r28d r28w r29 r29b r29d r29w r30 r30b r30d r30w r31 r31b
    r31d r31w r8 r8D r8b r8d r8w r9 r9D r9b r9d r9w rax rbp rbx rcx rdi rdx rflags rip riz
    rsi rsp sI sIL sP sPL sS sT shl shr si siL sil sp spL spl ss ssP ssp st tbyte tmm0 tmm1
    tmm2 tmm3 tmm4 tmm5 tmm6 tmm7 tmmcfg word xmm0 xmm1 xmm10 xmm11 xmm12 xmm13 xmm14 xmm15
    xmm16 xmm17 xmm18 xmm19 xmm2 xmm20 xmm21 xmm22 xmm23 xmm24 xmm25 xmm26 xmm27 xmm28 xmm29
    xmm3 xmm30 xmm31 xmm4 xmm5 xmm6 xmm7 xmm8 xmm9 xmmword xor xword ymm0 ymm1 ymm10 ymm11
    ymm12 ymm13 ymm14 ymm15 ymm16 ymm17 ymm18 ymm19 ymm2 ymm20 ymm21 ymm22 ymm23 ymm24 ymm25
    ymm26 ymm27 ymm28 ymm29 ymm3 ymm30 ymm31 ymm4 ymm5 ymm6 ymm7 ymm8 ymm9 ymmword zmm0 zmm1
    zmm10 zmm11 zmm12 zmm13 zmm14 zmm15 zmm16 zmm17 zmm18 zmm19 zmm2 zmm20 zmm21 zmm22 zmm23
    zmm24 zmm25 zmm26 zmm27 zmm28 zmm29 zmm3 zmm30 zmm31 zmm4 zmm5 zmm6 zmm7 zmm8 zmm9
    zmmword
";

/// x86-64: the lines assemble, and the callers carry no relocation. These are
/// the 64-bit general registers: `call N` is an indirect call through one.
pub(super) const X86_64_NO_RELOCATION: &str = "
    R10 R11 R12 R13 R14 R15 R16 R17 R18 R19 R20 R21 R22 R23 R24 R25 R26 R27 R28 R29 R30 R31
    R8 R9 RAX RBP RBX RCX RCx RDI RDX RSI RSP RSi Rax Rbp Rbx Rcx Rdi Rdx Rsi Rsp rDI rSI
    rSP rdI rsI rsP
";

/// x86-64: the lines assemble, and the callers carry a relocation that is not
/// a call (`R_X86_64_GOTPC32`).
pub(super) const X86_64_NOT_A_CALL: &str = "_GLOBAL_OFFSET_TABLE_";

/// AArch64: the lines do not assemble.
pub(super) const AARCH64_DOES_NOT_ASSEMBLE: &str = "
    B0 B0_HI B1 B10 B10_HI B11 B11_HI B12 B12_HI B13 B13_HI B14 B14_HI B15 B15_HI B16 B16_HI
    B17 B17_HI B18 B18_HI B19 B19_HI B1_HI B2 B20 B20_HI B21 B21_HI B22 B22_HI B23 B23_HI
    B24 B24_HI B25 B25_HI B26 B26_HI B27 B27_HI B28 B28_HI B29 B29_HI B2_HI B3 B30 B30_HI
    B31 B31_HI B3_HI B4 B4_HI B5 B5_HI B6 B6_HI B7 B7_HI B8 B8_HI B9 B9_HI D0 D0_HI D1 D10
    D10_HI D11 D11_HI D12 D12_HI D13 D13_HI D14 D14_HI D15 D15_HI D16 D16_HI D17 D17_HI D18
    D18_HI D19 D19_HI D1_HI D2 D20 D20_HI D21 D21_HI D22 D22_HI D23 D23_HI D24 D24_HI D25
    D25_HI D26 D26_HI D27 D27_HI D28 D28_HI D29 D29_HI D2_HI D3 D30 D30_HI D31 D31_HI D3_HI
    D4 D4_HI D5 D5_HI D6 D6_HI D7 D7_HI D8 D8_HI D9 D9_HI FFR FP FPCR FPMR FPSR Ffr Fp Fpcr
    Fpsr H0 H0_HI H1 H10 H10_HI H11 H11_HI H12 H12_HI H13 H13_HI H14 H14_HI H15 H15_HI H16
    H16_HI H17 H17_HI H18 H18_HI H19 H19_HI H1_HI H2 H20 H20_HI H21 H21_HI H22 H22_HI H23
    H23_HI H24 H24_HI H25 H25_HI H26 H26_HI H27 H27_HI H28 H28_HI H29 H29_HI H2_HI H3 H30
    H30_HI H31 H31_HI H3_HI H4 H4_HI H5 H5_HI H6 H6_HI H7 H7_HI H8 H8_HI H9 H9_HI LR Lr NZCV
    Nzcv Q0 Q0_HI Q1 Q10 Q10_HI Q11 Q11_HI Q12 Q12_HI Q13 Q13_HI Q14 Q14_HI Q15 Q15_HI Q16
    Q16_HI Q17 Q17_HI Q18 Q18_HI Q19 Q19_HI Q1_HI Q2 Q20 Q20_HI Q21 Q21_HI Q22 Q22_HI Q23
    Q23_HI Q24 Q24_HI Q25 Q25_HI Q26 Q26_HI Q27 Q27_HI Q28 Q28_HI Q29 Q29_HI Q2_HI Q3 Q30
    Q30_HI Q31 Q31_HI Q3_HI Q4 Q4_HI Q5 Q5_HI Q6 Q6_HI Q7 Q7_HI Q8 Q8_HI Q9 Q9_HI S0 S0_HI
    S1 S10 S10_HI S11 S11_HI S12 S12_HI S13 S13_HI S14 S14_HI S15 S15_HI S16 S16_HI S17
    S17_HI S18 S18_HI S19 S19_HI S1_HI S2 S20 S20_HI S21 S21_HI S22 S22_HI S23 S23_HI S24
    S24_HI S25 S25_HI S26 S26_HI S27 S27_HI S28 S28_HI S29 S29_HI S2_HI S3 S30 S30_HI S31
    S31_HI S3_HI S4 S4_HI S5 S5_HI S6 S6_HI S7 S7_HI S8 S8_HI S9 S9_HI SP Sp V0 V1 V10 V11
    V12 V13 V14 V15 V16 V17 V18 V19 V2 V20 V21 V22 V23 V24 V25 V26 V27 V28 V29 V3 V30 V31 V4
    V5 V6 V7 V8 V9 VG Vg W0 W0_HI W1 W10 W10_HI W11 W11_HI W12 W12_HI W13 W13_HI W14 W14_HI
    W15 W15_HI W16 W16_HI W17 W17_HI W18 W18_HI W19 W19_HI W1_HI W2 W20 W20_HI W21 W21_HI
    W22 W22_HI W23 W23_HI W24 W24_HI W25 W25_HI W26 W26_HI W27 W27_HI W28 W28_HI W29 W29_HI
    W2_HI W3 W30 W30_HI W31 W3_HI W4 W4_HI W5 W5_HI W6 W6_HI W7 W7_HI W8 W8_HI W9 W9_HI WSP
    WSP_HI WSp WZR WZR_HI WsP Wsp Wzr X0 X1 X10 X11 X12 X13 X14 X15 X16 X17 X18 X19 X2 X20
    X21 X22 X23 X24 X25 X26 X27 X28 X29 X3 X30 X31 X4 X5 X6 X7 X8 X9 XZR Xzr ZT0 Zt0 b0
    b0_hi b1 b10 b10_hi b11 b11_hi b12 b12_hi b13 b13_hi b14 b14_hi b15 b15_hi b16 b16_hi
    b17 b17_hi b18 b18_hi b19 b19_hi b1_hi b2 b20 b20_hi b21 b21_hi b22 b22_hi b23 b23_hi
    b24 b24_hi b25 b25_hi b26 b26_hi b27 b27_hi b28 b28_hi b29 b29_hi b2_hi b3 b30 b30_hi
    b31 b31_hi b3_hi b4 b4_hi b5 b5_hi b6 b6_hi b7 b7_hi b8 b8_hi b9 b9_hi d0 d0_hi d1 d10
    d10_hi d11 d11_hi d12 d12_hi d13 d13_hi d14 d14_hi d15 d15_hi d16 d16_hi d17 d17_hi d18
    d18_hi d19 d19_hi d1_hi d2 d20 d20_hi d21 d21_hi d22 d22_hi d23 d23_hi d24 d24_hi d25
    d25_hi d26 d26_hi d27 d27_hi d28 d28_hi d29 d29_hi d2_hi d3 d30 d30_hi d31 d31_hi d3_hi
    d4 d4_hi d5 d5_hi d6 d6_hi d7 d7_hi d8 d8_hi d9 d9_hi fP ffr fp fpcr fpmr fpsr h0 h0_hi
    h1 h10 h10_hi h11 h11_hi h12 h12_hi h13 h13_hi h14 h14_hi h15 h15_hi h16 h16_hi h17
    h17_hi h18 h18_hi h19 h19_hi h1_hi h2 h20 h20_hi h21 h21_hi h22 h22_hi h23 h23_hi h24
    h24_hi h25 h25_hi h26 h26_hi h27 h27_hi h28 h28_hi h29 h29_hi h2_hi h3 h30 h30_hi h31
    h31_hi h3_hi h4 h4_hi h5 h5_hi h6 h6_hi h7 h7_hi h8 h8_hi h9 h9_hi lR lr nzcv q0 q0_hi
    q1 q10 q10_hi q11 q11_hi q12 q12_hi q13 q13_hi q14 q14_hi q15 q15_hi q16 q16_hi q17
    q17_hi q18 q18_hi q19 q19_hi q1_hi q2 q20 q20_hi q21 q21_hi q22 q22_hi q23 q23_hi q24
    q24_hi q25 q25_hi q26 q26_hi q27 q27_hi q28 q28_hi q29 q29_hi q2_hi q3 q30 q30_hi q31
    q31_hi q3_hi q4 q4_hi q5 q5_hi q6 q6_hi q7 q7_hi q8 q8_hi q9 q9_hi s0 s0_hi s1 s10
    s10_hi s11 s11_hi s12 s12_hi s13 s13_hi s14 s14_hi s15 s15_hi s16 s16_hi s17 s17_hi s18
    s18_hi s19 s19_hi s1_hi s2 s20 s20_hi s21 s21_hi s22 s22_hi s23 s23_hi s24 s24_hi s25
    s25_hi s26 s26_hi s27 s27_hi s28 s28_hi s29 s29_hi s2_hi s3 s30 s30_hi s31 s31_hi s3_hi
    s4 s4_hi s5 s5_hi s6 s6_hi s7 s7_hi s8 s8_hi s9 s9_hi sP sp v0 v1 v10 v11 v12 v13 v14
    v15 v16 v17 v18 v19 v2 v20 v21 v22 v23 v24 v25 v26 v27 v28 v29 v3 v30 v31 v4 v5 v6 v7 v8
    v9 vG vg vgx2 vgx4 w0 w0_hi w1 w10 w10_hi w11 w11_hi w12 w12_hi w13 w13_hi w14 w14_hi
    w15 w15_hi w16 w16_hi w17 w17_hi w18 w18_hi w19 w19_hi w1_hi w2 w20 w20_hi w21 w21_hi
    w22 w22_hi w23 w23_hi w24 w24_hi w25 w25_hi w26 w26_hi w27 w27_hi w28 w28_hi w29 w29_hi
    w2_hi w3 w30 w30_hi w31 w3_hi w4 w4_hi w5 w5_hi w6 w6_hi w7 w7_hi w8 w8_hi w9 w9_hi wsp
    wsp_hi wzr wzr_hi x0 x1 x10 x11 x12 x13 x14 x15 x16 x17 x18 x19 x2 x20 x21 x22 x23 x24
    x25 x26 x27 x28 x29 x3 x30 x31 x4 x5 x6 x7 x8 x9 xzr zt0
";

/// The names the linker was tried with.
pub(super) const LINKER_TRIED: &str = "
    GLOBAL_OFFSET_TABLE_ _DYNAMIC _DYNAMIC_ _GLOBAL_ _GLOBAL_OFFSET_TABLE
    _GLOBAL_OFFSET_TABLE_ _GLOBAL__sub_I_main _GOT_ _IO_stdin_used
    _ITM_deregisterTMCloneTable _ITM_registerTMCloneTable _LOCAL_ _PLT_
    _PROCEDURE_LINKAGE_TABLE_ _SDA2_BASE_ _SDA_BASE_ _TLS_MODULE_BASE_ _TOC_ _Unwind_Resume
    __DYNAMIC __FRAME_END__ __GLOBAL_OFFSET_TABLE_ __GNU_EH_FRAME_HDR __ImageBase
    ___tls_get_addr __bss_end__ __bss_start __bss_start__ __cxa_atexit __data_start
    __dso_handle __dynamic_start __edata __ehdr_start __end __environ __etext
    __executable_start __exidx_end __exidx_start __fini_array_end __fini_array_start
    __global_pointer __global_pointer__ __gmon_start__ __gnu_local_gp __got_end __got_start
    __gp __gxx_personality_v0 __heap_end __heap_start __image_base__ __init_array_end
    __init_array_start __libc_start_main __preinit_array_end __preinit_array_start
    __rel_iplt_end __rel_iplt_start __rela_iplt_end __rela_iplt_start __stack
    __stack_chk_fail __stack_chk_fail_local __stack_chk_guard __start __start_text
    __stop_text __tbss_end __tbss_start __tdata_start __tls_get_addr __tls_get_offset
    _bss_end__ _edata _edata_ _end _end_ _etext _fini _gp _gp_disp _init _stack _start
    data_start edata end environ etext main start
";

/// What the linker refuses to see defined, on each of the three ISAs
/// ("cannot redefine linker defined symbol"). Every other name of
/// [`LINKER_TRIED`] passes on each ISA.
pub(super) const LINKER_REFUSES: &str = "_GLOBAL_OFFSET_TABLE_";
