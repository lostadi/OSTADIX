//! Prospective compile-time machine-body contract, deliberately NOT NativeModule.
//!
//! There is no parser, emitter, interpreter, native exposure or provider admission
//! for this type. Source identities and the separately supplied inventory are
//! claims to be authenticated by a future original-source producer. Structural
//! coverage relative to that inventory is not original instruction completeness.
use serde::{Deserialize, Serialize};
use super::common::Target;
use super::native_ir::{BlockId, ValueId};

/// Version 2 introduces typed flag definedness and scalar extensions.
pub const FORMAT: &str = "ocore-machine-body-contract-v2";
/// Version 3 requires an explicit computed target for ordinary returns.
/// Version 2 is retained only for legacy, unqualified structural fixtures.
pub const COMPUTED_CONTROL_FORMAT: &str = "ocore-machine-body-contract-v3";
/// A tail terminal requires a separately held unit target selection.
pub const DIRECT_TAIL_CONTROL_FORMAT: &str = "ocore-machine-body-contract-v4";
/// V5 tracks a checked constant stack displacement and an explicit x86-64
/// near return. Other return mechanisms and tail selections remain separate.
pub const STACK_CONTROL_FORMAT: &str = "ocore-machine-body-contract-v5";
/// V6 adds unit-selected, unresolved RIP operands to the V5 stack contract.
/// Standalone verification and native emission cannot consume this format.
pub const RIP_CONTROL_FORMAT: &str = "ocore-machine-body-contract-v6";
/// V7 adds a checked fixed x86-64 frame, optionally with V6 RIP references.
/// Both versions require whole-unit source reconstruction.
pub const FRAME_CONTROL_FORMAT: &str = "ocore-machine-body-contract-v7";
/// V8 extends only reconstructed V7 frames, recording possible divide
/// faults explicitly. No provider for #DE is admitted.
pub const DIVIDE_CONTROL_FORMAT: &str = "ocore-machine-body-contract-v8";
/// V9 adds bounded forward REP STOSB in an explicitly selected SysV
/// DF-clear frame. Fault delivery and entry realization remain unresolved.
pub const REPEAT_CONTROL_FORMAT: &str = "ocore-machine-body-contract-v9";
/// V11 describes a configured, unresolved cross-function jump or fallthrough.
/// These carry no control-flow authority, even for a defined alias.
pub const RV64_TRANSFER_FORMAT: &str = "ocore-machine-body-contract-v11";
/// V12 is source-reconstructed only. GOT slots and cross-body B edges
/// still require the linker, entry contracts and platform providers.
pub const AARCH64_TRANSFER_FORMAT: &str = "ocore-machine-body-contract-v12";
/// AArch64 continuation with a conditional post-call state. Source replay only.
pub const AARCH64_RESTORE_FORMAT: &str = "ocore-machine-body-contract-v13";
/// V10 structural coverage requires a source-reconstructed RV64 context
/// restore. Native continuation and provider admission remain separate.
pub const RV64_RESTORE_FORMAT: &str = "ocore-machine-body-contract-v10";
/// V14 covers source-reconstructed frameless x86-64 string transfers only.
/// DF-clear entry, fault delivery and the memory bindings remain obligations.
pub const STRING_MOVE_FORMAT: &str = "ocore-machine-body-contract-v14";
pub const SOURCE_FORMAT: &str = "ocore-machine-original-source-claim-v1";
pub const INVENTORY_FORMAT: &str = "ocore-selected-machine-inventory-contract-v1";
pub type StateId = usize;
pub type SourceItemId = u64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactIdentity { pub bytes: u64, pub sha256: String }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceFile { pub id: u64, pub logical_path: String, pub identity: ArtifactIdentity }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MachineInputForm { ConfiguredAssemblyText }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[doc = "No source authenticity follows from this serialized claim."]
pub struct SourceWitness {
    pub format: String,
    pub input_form: MachineInputForm,
    pub unit_id: String,
    pub files: Vec<SourceFile>,
    pub decoded_assembly: ArtifactIdentity,
    pub build_configuration: ArtifactIdentity,
    pub frontend_event: ArtifactIdentity,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Architecture { X86_64, Aarch64, Rv64, I686, Armv7 }

impl Architecture {
    pub(super) fn for_target(target: Target) -> Self {
        match target {
            Target::X86_64UnknownNone => Self::X86_64,
            Target::Aarch64UnknownNone => Self::Aarch64,
            Target::Riscv64UnknownNone => Self::Rv64,
        }
    }
}
pub use super::native_abi::MachineAbi;
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ByteOrder { Little, Big }
/// Known states are named so unsupported requirements cannot disappear as hints.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum StateFeature {
    UserRegisterBits, ThreadPointer, TlsPointerMangling, CetShadowStack, CetIndirectBranchTracking,
    PointerAuthentication, GuardedControlStack, ScalableMatrixZa, FloatingEnvironment,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CfiPolicy { Required, NoCfiDeclared }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MachineProfile {
    pub architecture: Architecture,
    pub abi: MachineAbi,
    pub address_bits: u16,
    pub byte_order: ByteOrder,
    pub entry_stack_alignment: u64,
    pub entry_stack_remainder: u64,
    pub features: Vec<StateFeature>,
    pub cfi: CfiPolicy,
}

impl MachineProfile {
    /// A selected ZA-capable source can contain plain AAPCS64 save paths.
    /// Reconstructing their integer/vector operations gives no ZA realization.
    pub(super) fn structural_features(&self, pending_a64: bool) -> bool {
        self.features == [StateFeature::UserRegisterBits]
            || (pending_a64 && self.architecture == Architecture::Aarch64
                && self.features == [StateFeature::UserRegisterBits, StateFeature::ScalableMatrixZa])
    }

    /// Layout shared by the configured-assembly reader and machine lowering.
    pub(super) fn matches_layout(&self, architecture: Architecture) -> bool {
        self.architecture == architecture
            && Architecture::for_target(self.abi.target()) == architecture
            && self.address_bits == 64
            && self.byte_order == ByteOrder::Little
    }

    /// At function entry the x86-64 stack carries the pushed return address.
    pub(super) fn matches_entry_stack(&self) -> bool {
        let remainder = match self.abi {
            MachineAbi::SysvAmd64 => 8,
            MachineAbi::Aapcs64 | MachineAbi::RiscvLp64 | MachineAbi::RiscvLp64d => 0,
        };
        self.entry_stack_alignment == 16 && self.entry_stack_remainder == remainder
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum X86Gpr { Rax, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp, R8, R9, R10, R11, R12, R13, R14, R15 }
/// Canonical storage identities, never arbitrary register-name strings. Aliases
/// use views of ONE storage (x30 is also LR; x1 is also ra; x2 is also sp).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "bank", rename_all = "snake_case", deny_unknown_fields)]
pub enum PhysicalRegister {
    X86Gpr { name: X86Gpr }, X86Xmm { index: u8 }, X86Flags, X86Pc,
    Aarch64Gpr { index: u8 }, Aarch64Vector { index: u8 }, Aarch64Sp, Aarch64Pc, Aarch64Nzcv,
    RiscvGpr { index: u8 }, RiscvFpr { index: u8 }, RiscvPc,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct RegisterView { pub register: PhysicalRegister, pub low_bit: u16, pub bits: u16 }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode { WholeStorage, PreserveOtherBits, ZeroExtendStorage }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryPolicy {
    NoImplicitFrameOrScratch,
    /// As NoImplicitFrameOrScratch, with an explicit SysV AMD64 entry
    /// precondition DF=0 and private stack storage (no external changes
    /// to live locals or temporaries). On an explicit fault/retry path
    /// only the already written prefix may be edited. The saved execution
    /// context, stack spills and remaining destination bytes stay intact.
    /// Reconstructed V9 frames only.
    SysvDfClearPrivateFrame,
    /// Frameless SysV AMD64 entry with DF=0. No stack-private or
    /// disjoint-memory assumption. V14 whole-unit reconstruction only.
    SysvDfClearStringMoves,
    OrdinaryCompilerPrologue,
    UnverifiedEntrySnapshot,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MemoryInterface { None, OrderedProcessData }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EntryInterface {
    pub policy: EntryPolicy,
    /// Available entry bits, not noundef or a claim that ABI-unspecified bits
    /// have a portable numeric value. Overlapping declarations are rejected.
    pub initialized: Vec<RegisterView>,
    pub memory: MemoryInterface,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExitKind { OrdinaryReturn, RestoredContinuation, Rv64PendingJump, Rv64PendingFallthrough, Aarch64PendingBranch }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExitInterface {
    pub id: u32,
    pub kind: ExitKind,
    pub outputs: Vec<RegisterView>,
    /// Foundation-only readonly preservation: writing any of these bits is
    /// refused, even if a future semantic proof might show save/restore.
    pub preserved: Vec<RegisterView>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MachineInterface { pub entry: EntryInterface, pub exits: Vec<ExitInterface> }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceSpan { pub start: u64, pub end: u64 }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OriginalSpan { pub file: u64, pub span: SourceSpan }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceItemKind { Instruction, Label, CfiDirective, AlignmentDirective, SymbolDirective, DataDirective, RelocationDirective }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceItem {
    pub id: SourceItemId,
    pub kind: SourceItemKind,
    pub decoded_span: SourceSpan,
    pub origins: Vec<OriginalSpan>,
}
/// Separate API input, selected by a future independent complete producer/parser.
/// Its identity is NOT authenticated by the structural verifier. Never derive a
/// passing source-completeness gate from this self-describable Rust value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SelectedInstructionInventory {
    pub format: String,
    pub identity: ArtifactIdentity,
    pub source: SourceWitness,
    pub symbol: String,
    pub profile: MachineProfile,
    pub interface: MachineInterface,
    pub items: Vec<SourceItem>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scalar { pub id: ValueId, pub bits: u16 }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BinaryKind { WrappingAdd, WrappingSub, And, Or, Xor, RotateRightModuloWidth, WrappingMul }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompareKind { Equal, UnsignedLess }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionKind { Truncate, ZeroExtend, SignExtend }
/// Symbolic effective address of a zero-addend x86-64 RIP-relative
/// operand. Both forms still require a signed disp32 from the next PC.
/// This models the source operand, not an ELF relaxation decision.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum X86RipAddressKind {
    /// Address of the named symbol.
    DirectPcRel32,
    /// Address of its GOT slot. Reading that slot is a separate Load.
    GotSlotPcRel32,
}
/// Extent established by the immediate register setup in the same block.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct X86RepeatSetup {
    pub count: u32,
    pub rbp_offset: i32,
    pub byte: u8,
}
/// No raw-assembly, binary-blob, arbitrary opcode or host callback variant.
/// These are explicit bit/state primitives, NOT proven meanings of an original
/// ISA instruction. A future decoder must supply a separately checked lift.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum MachineOperation {
    Constant { little_endian: Vec<u8> },
    /// Unresolved instruction operand 0, atom 0 at the owning source item.
    /// V6 through V9 whole-unit structural verification binds the source occurrence
    /// and symbol. Layout, relocation and provider resolution remain open.
    X86RipAddress { kind: X86RipAddressKind, symbol: String },
    /// AArch64 architectural NOP occupies a source and state position.
    Aarch64Nop,
    /// Unresolved 4 KiB page of the symbol's GOT entry, or its unscaled
    /// byte offset on that page. Neither operation reads the slot.
    Aarch64GotPage { symbol: String },
    Aarch64GotOffset { symbol: String },
    /// Successful completion of the two ordered pair accesses precedes
    /// writeback. A nonlocal restore installs the saved address separately.
    Aarch64WriteStack { value: ValueId, kind: Aarch64StackWrite },
    ReadRegister { view: RegisterView },
    WriteRegister { view: RegisterView, value: ValueId, mode: WriteMode },
    /// V5 through V9 and V14. Add a signed byte delta to the architectural stack pointer
    /// modulo 2^64. Memory accesses, flags and the branch are separate effects.
    AdjustStack { bytes: i64 },
    /// V7 through V9 only. Set RSP from the checked full-width RBP read, with no
    /// implicit load, pop, flag change, CFI or return.
    RestoreX86Frame { value: ValueId },
    /// V10 only. Replace x2 on successful completion of this LD. Later
    /// loads see the restored x2 even if they fault. JALR stays separate.
    RestoreRv64Stack { value: ValueId },
    /// V8 and V9 only. Divide high:low by divisor (all three input words are
    /// 32 or 64 bits). Signed division truncates toward zero and remainder
    /// has the dividend's sign or is zero. If divisor is zero or quotient
    /// does not fit one word, raise #DE at this source item: no scalar,
    /// no register, memory or flags update and no normal successor.
    /// Otherwise return remainder:quotient as one double-width scalar.
    /// Subsequent writes and flag invalidations run only on success.
    X86Divide { signed: bool, high: ValueId, low: ValueId, divisor: ValueId },
    /// V9 only. With DF=0, store AL at RDI+i for i in 0..RCX in order.
    /// After k completed stores, an interruption or fault before the next
    /// store leaves that prefix written, RDI=address+k, RCX=count-k and
    /// RIP at this instruction for restart. All address arithmetic wraps at
    /// 64 bits. RAX and flags are unchanged. Only successful completion
    /// reaches the explicit final RDI and RCX writes. No atomicity assumed.
    X86RepeatStoreByte { count: ValueId, address: ValueId, byte: ValueId },
    /// V14. One split REP MOVSQ instruction, starting at prefix. In order,
    /// load a little-endian qword from RSI+8*i then store it to RDI+8*i,
    /// i in 0..RCX. No alignment, atomicity or non-overlap assumption.
    /// Zero count makes no accesses. At a restart boundary after k words,
    /// RIP identifies the prefix, RSI and RDI advance by 8*k modulo 2^64
    /// and RCX falls by k. Flags are unchanged. Only full success reaches
    /// the explicit final register writes. Fault delivery remains unresolved.
    X86RepeatMoveQword { prefix: SourceItemId, count: ValueId, source: ValueId, destination: ValueId },
    /// Arithmetic flag views only; privileged/control/reserved flags excluded.
    ReadFlags { view: RegisterView },
    WriteFlags { view: RegisterView, value: ValueId },
    /// Removes definedness without selecting a convenient concrete value.
    InvalidateRegister { view: RegisterView },
    /// Target width comes from the exact result scalar.
    Cast { kind: ExtensionKind, value: ValueId },
    Binary { kind: BinaryKind, lhs: ValueId, rhs: ValueId },
    Compare { kind: CompareKind, lhs: ValueId, rhs: ValueId },
    Load { address: ValueId, alignment: u64 },
    Store { address: ValueId, value: ValueId, alignment: u64 },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MachineInstruction {
    pub source_item: SourceItemId,
    pub state_in: StateId,
    pub state_out: StateId,
    pub result: Option<Scalar>,
    pub operation: MachineOperation,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Edge { pub target: BlockId, pub arguments: Vec<ValueId> }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Aarch64StackWrite { PreIndexed, PostIndexed, Restore }
/// Exact architectural return branch class, not a native realization or source proof.
/// X86NearRet describes the plain, 64-bit non-CET protocol only.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReturnMechanism { Rv64Jalr, Aarch64Ret, X86NearRet }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "route", rename_all = "snake_case", deny_unknown_fields)]
pub enum Aarch64Branch {
    External { symbol: u64, name: String },
    Numeric { symbol: u64, number: u64, body: u64, label: SourceItemId },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "route", rename_all = "snake_case", deny_unknown_fields)]
pub enum Rv64Transfer {
    NamedJump { symbol: u64, name: String },
    Fallthrough { symbol: u64, name: String, alignment: SourceItemId, entry: SourceItemId },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "control", rename_all = "snake_case", deny_unknown_fields)]
pub enum MachineControl {
    Jump { edge: Edge },
    /// Reconstructed V7 only. A separate, unreachable, unlabeled direct
    /// jump after another unconditional jump. Retain the exact original
    /// target selector even for co-located labels. Never executable.
    X86IsolatedJump { edge: Edge, target_label: SourceItemId },
    Branch { condition: ValueId, on_true: Edge, on_false: Edge },
    /// Legacy v2 structural marker: contains no computed continuation.
    Return { exit: u32 },
    /// v3 and later. The target is an actual defined address-width SSA value.
    /// This represents the target without authenticating its original-source meaning.
    ReturnTo { exit: u32, target: ValueId, mechanism: ReturnMechanism },
    /// V10 requires the exact installed x2 value and masked JALR target.
    /// No ordinary epilogue or generic indirect branch may realize it.
    RestoreContext { stack_pointer: ValueId, program_counter: ValueId },
    DirectTailTransfer { target: DirectTailTarget },
    /// The linker, padding semantics and provider interface remain outstanding.
    Rv64PendingTransfer { target: Rv64Transfer },
    Aarch64PendingBranch { target: Aarch64Branch },
    /// BL sets X30 to the continuation address. The successor is conditional
    /// on a normal return there with X0, X1, SP and the saved frame intact.
    /// Only the declared live-ins survive. The callee and ZA are unresolved.
    Aarch64PendingCall { symbol: u64, name: String, resume: Edge },
    /// A BR to the restored X30 with the already installed SP. No RET or
    /// fallthrough, and no authentication, alignment or unwinding proof.
    Aarch64Resume { stack_pointer: ValueId, program_counter: ValueId },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MachineTerminator { pub source_item: SourceItemId, pub state: StateId, pub control: MachineControl }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MachineBlock {
    pub id: BlockId,
    pub source_label: Option<SourceItemId>,
    pub state_parameter: StateId,
    pub parameters: Vec<Scalar>,
    pub instructions: Vec<MachineInstruction>,
    pub terminator: MachineTerminator,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "directive", rename_all = "snake_case", deny_unknown_fields)]
pub enum MachineDirective {
    CfiStart, CfiEnd,
    CfiDefCfa { register: RegisterView, offset: i64 },
    CfiSaved { register: RegisterView, offset: i64 },
    CfiRestore { register: RegisterView },
    CfiAdjustCfaOffset { delta: i64 },
    CfiRelativeOffset { register: RegisterView, offset: i64 },
    CfiSameValue { register: RegisterView },
    Alignment { bytes: u64 },
    Symbol { name: String },
    /// Additional zero-width label at the start of a reconstructed V7–V9
    /// block. The first label remains on the block. Each later spelling
    /// owns its own source record, with no extra instruction or CFG edge.
    X86LocalLabelAlias { block: BlockId, name: String },
    UnsupportedData, UnsupportedRelocation,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectiveRecord { pub source_item: SourceItemId, pub directive: MachineDirective }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MachineBodyContract {
    pub format: String,
    pub selected_inventory: ArtifactIdentity,
    pub source: SourceWitness,
    pub symbol: String,
    pub profile: MachineProfile,
    pub interface: MachineInterface,
    pub entry: BlockId,
    pub blocks: Vec<MachineBlock>,
    pub directives: Vec<DirectiveRecord>,
}

/// Prior-selected same-unit, same-interface tail relation, not callee authority.
/// Its raw inventory identity is checked against the complete externally held
/// unit floor. It never supplies native addresses, executable bytes, or an ABI
/// inferred from a name. V4 bodies and V3 unit floors carry this vocabulary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectTailTarget {
    pub source_item: SourceItemId,
    pub caller_body: u64,
    pub caller_symbol: String,
    pub target_body: u64,
    pub target_symbol: u64,
    pub target_name: String,
    pub target_inventory: ArtifactIdentity,
    pub profile: MachineProfile,
    pub interface: MachineInterface,
    pub caller_exit: u32,
    pub target_exit: u32,
    pub operand: u64,
    pub atom: u64,
}
