//! Static lowering and selection of straight-line register-only nonlocal transfers.
//!
//! These steps form a distinct state chain. They do not weaken ordinary
//! MachineBody SP, PC or restored-continuation restrictions. No deserialized
//! step stream, callback, supplied executable or command can produce a plan.
//! Source authenticity, compiler consumption, live-frame/buffer ownership,
//! alignment, stable nonaliasing memory, faults, signals, control protection,
//! unwind, executable semantics and qualification are separate gates.
use super::{
    native_ir::ValueId,
    native_machine_asm_reader::{
        self as reader, Aarch64Opcode, Address, ExprAtom, Expression, Opcode, Operand,
        ParsedAssembly, RiscvOpcode, Syntax, SyntaxKind, X86Opcode,
    },
    native_machine_ir::*,
    native_machine_lift::{BlockLifter, LiftFlow, LiftIds},
    native_machine_lift_dispatch::lift_instruction,
    Target,
};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

mod layout {
    include!("native_machine_transfer_layout.rs");
}
mod result {
    include!("native_machine_transfer_result.rs");
}
mod selection {
    include!("native_machine_transfer_selection.rs");
}

/// Selected explicitly by the caller, never inferred from a symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferRole {
    Save,
    Restore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mechanism {
    X86RetAfterPop,
    X86JmpMemory,
    A64Br,
    A64Ret,
    RvJalr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Effect {
    SetStackPointer {
        view: RegisterView,
        value: ValueId,
    },
    TransferPc {
        mechanism: Mechanism,
        value: ValueId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Step {
    Primitive(MachineInstruction),
    Control {
        source_item: SourceItemId,
        state_in: StateId,
        state_out: StateId,
        result: Option<Scalar>,
        operation: Effect,
    },
}

#[derive(Debug, Clone)]
struct Binding {
    target: Target,
    role: TransferRole,
    selection: reader::ReadSelection,
    aliases: Vec<String>,
}

/// Opaque typed evidence bound to one configured source and syntax inventory.
/// Only [lower] constructs bodies. Exposed steps are observations, never inputs.
#[derive(Debug)]
pub struct TransferBody {
    binding: Binding,
    steps: Vec<Step>,
}

impl TransferBody {
    pub fn target(&self) -> Target {
        self.binding.target
    }
    pub fn role(&self) -> TransferRole {
        self.binding.role
    }
    pub fn selection(&self) -> &reader::ReadSelection {
        &self.binding.selection
    }
    pub fn aliases(&self) -> &[String] {
        &self.binding.aliases
    }
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }
    /// Select from typed effects, then re-read and re-lift the complete candidate.
    pub fn plan(&self) -> Result<TransferPlan> {
        selection::plan(&self.binding, &self.steps)
    }
}

/// A re-lifted candidate, without authority to link or execute. Object checks
/// and independent reference comparisons must still precede any dispatch.
#[derive(Debug)]
pub struct TransferPlan {
    binding: Binding,
    instructions: usize,
    assembly: String,
    identity: ArtifactIdentity,
}

impl TransferPlan {
    pub fn target(&self) -> Target {
        self.binding.target
    }
    pub fn role(&self) -> TransferRole {
        self.binding.role
    }
    pub fn selection(&self) -> &reader::ReadSelection {
        &self.binding.selection
    }
    pub fn aliases(&self) -> &[String] {
        &self.binding.aliases
    }
    pub fn instructions(&self) -> usize {
        self.instructions
    }
    pub fn assembly(&self) -> &str {
        &self.assembly
    }
    pub fn identity(&self) -> &ArtifactIdentity {
        &self.identity
    }
    pub fn provider_qualified(&self) -> bool {
        false
    }
}

/// Lower all records, including alias declarations, from the selected exact
/// bytes. The caller must independently establish source/build/CPP provenance.
/// Bounded to a register-only layout per supported 64-bit ABI, with no CFI.
/// These layouts are specific to this profile; an ABI alone does not define
/// a jump-buffer layout. This is not a general setjmp/longjmp implementation.
pub fn lower(
    configured: &[u8],
    selection: &reader::ReadSelection,
    inventory_json: &[u8],
    target: Target,
    role: TransferRole,
) -> Result<TransferBody> {
    let parsed = reader::read_configured_assembly(configured, selection, inventory_json, target)?;
    let profile = &parsed.profile;
    ensure!(
        profile.matches_entry_stack()
            && profile.features == [StateFeature::UserRegisterBits]
            && profile.cfi == CfiPolicy::NoCfiDeclared,
        "requires the register-only entry stack and no CFI"
    );
    let layout = layout::Layout::selected(profile.abi)?;
    let steps = lift(&parsed, role)?;
    let first = parsed
        .records
        .iter()
        .position(|r| r.required.kind == SyntaxKind::Instruction)
        .context("empty instruction inventory")?;
    let aliases = selection::declarations(&parsed.records[..first])?;
    layout.check(role, &steps)?;
    result::check(profile.abi, role, &steps)?;
    Ok(TransferBody {
        binding: Binding {
            target,
            role,
            selection: selection.clone(),
            aliases,
        },
        steps,
    })
}

fn identity(data: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: data.len() as u64,
        sha256: hex::encode(Sha256::digest(data)),
    }
}

fn word(register: PhysicalRegister) -> RegisterView {
    RegisterView {
        register,
        low_bit: 0,
        bits: 64,
    }
}

fn load_slot(b: &mut BlockLifter<'_>, base: RegisterView, offset: &Expression) -> Result<Scalar> {
    let ExprAtom::Integer(slot) = offset.first else {
        bail!("nonliteral jump-buffer offset")
    };
    // The complete layout check below binds this displacement to its slot.
    ensure!(
        offset.rest.is_empty() && (0..=2047).contains(&slot),
        "unsupported jump-buffer offset"
    );
    let address = b.read_register(base)?;
    let displacement = b.constant(64, slot as u128)?;
    let ptr = b.binary(BinaryKind::WrappingAdd, address, displacement)?;
    Ok(b.load(ptr, 64, 1)?)
}

#[derive(Default)]
struct Transfer {
    stack: Option<(RegisterView, Scalar)>,
    terminal: Option<(Mechanism, Scalar)>,
}

// Special cases implement exactly the selected SP/PC instruction forms. Other
// instructions go through the production lifters, including RV JALR masking.
fn instruction(
    parsed: &ParsedAssembly,
    index: usize,
    restore: bool,
    b: &mut BlockLifter<'_>,
) -> Result<Transfer> {
    use PhysicalRegister::{Aarch64Gpr, Aarch64Sp, RiscvGpr};
    let Syntax::Instruction { opcode, operands } = &parsed.records[index].syntax else {
        bail!("instruction syntax unavailable")
    };
    let rdi = word(PhysicalRegister::X86Gpr { name: X86Gpr::Rdi });
    let rsp = word(PhysicalRegister::X86Gpr { name: X86Gpr::Rsp });
    let mut effect = Transfer::default();
    match (opcode, operands.as_slice()) {
        (Opcode::X86 { operation: X86Opcode::MoveStringByte | X86Opcode::RepeatPrefix
            | X86Opcode::MoveStringQword | X86Opcode::Decrement, .. }, _) =>
            bail!("string move or DEC outside register transfer profile"),
        (Opcode::X86 { operation: X86Opcode::RepeatStoreByte, .. }, _) =>
            bail!("restartable store outside register transfer profile"),
        (Opcode::X86 { operation: X86Opcode::SignExtendAccumulator | X86Opcode::Divide { .. }, .. }, _) =>
            bail!("division outside register transfer profile"),
        (Opcode::X86 { operation: X86Opcode::Negate, .. }, _) => {
            bail!("NEG outside register transfer profile")
        }
        (Opcode::X86 {
            operation: X86Opcode::ShiftLeft | X86Opcode::ShiftRight | X86Opcode::ShiftArithmeticRight,
            ..
        }, _) => bail!("shift outside register transfer profile"),
        (
            Opcode::X86 {
                operation: X86Opcode::Move,
                width: None,
            },
            [Operand::Address(Address::X86 {
                segment: None,
                base: Some(base),
                displacement,
                index: None,
                scale: 1,
            }), Operand::Register(dst)],
        ) if restore && *dst == rsp && *base == rdi => {
            effect.stack = Some((rsp, load_slot(b, rdi, displacement)?));
        }
        (
            Opcode::Riscv(RiscvOpcode::LoadDouble),
            [Operand::Register(dst), Operand::Address(Address::Riscv { base, displacement })],
        ) if restore
            && *dst == word(RiscvGpr { index: 2 })
            && *base == word(RiscvGpr { index: 10 }) =>
        {
            effect.stack = Some((*dst, load_slot(b, *base, displacement)?));
        }
        (
            Opcode::Aarch64(Aarch64Opcode::Move),
            [Operand::Register(dst), Operand::Register(src)],
        ) if restore && *dst == word(Aarch64Sp) && *src == word(Aarch64Gpr { index: 2 }) => {
            effect.stack = Some((*dst, b.read_register(*src)?));
        }
        (
            Opcode::X86 {
                operation: X86Opcode::Return,
                width: None,
            },
            [],
        ) if !restore => {
            let sp = b.read_register(rsp)?;
            let pc = b.load(sp, 64, 1)?;
            let eight = b.constant(64, 8)?;
            effect.stack = Some((rsp, b.binary(BinaryKind::WrappingAdd, sp, eight)?));
            effect.terminal = Some((Mechanism::X86RetAfterPop, pc));
        }
        (
            Opcode::X86 {
                operation: X86Opcode::Jump,
                width: None,
            },
            [Operand::Indirect(at)],
        ) if restore => {
            let Operand::Address(Address::X86 {
                segment: None,
                base: Some(base),
                displacement,
                index: None,
                scale: 1,
            }) = &**at
            else {
                bail!("wrong indirect jump address")
            };
            ensure!(*base == rdi, "wrong buffer register");
            effect.terminal = Some((Mechanism::X86JmpMemory, load_slot(b, rdi, displacement)?));
        }
        (Opcode::Aarch64(Aarch64Opcode::BranchRegister), [Operand::Register(dst)])
            if restore && *dst == word(Aarch64Gpr { index: 30 }) =>
        {
            effect.terminal = Some((Mechanism::A64Br, b.read_register(*dst)?));
        }
        _ => match lift_instruction(parsed, index, b)? {
            LiftFlow::Continue => {}
            LiftFlow::ReturnTo { target, mechanism } => {
                let kind = match mechanism {
                    ReturnMechanism::Rv64Jalr => Mechanism::RvJalr,
                    ReturnMechanism::Aarch64Ret if !restore => Mechanism::A64Ret,
                    _ => bail!("unexpected return mechanism"),
                };
                effect.terminal = Some((kind, target));
            }
            _ => bail!("unexpected control transfer"),
        },
    }
    Ok(effect)
}

fn lift(parsed: &ParsedAssembly, role: TransferRole) -> Result<Vec<Step>> {
    let restore = role == TransferRole::Restore;
    ensure!(
        parsed.syntax_supported && parsed.problems.is_empty(),
        "syntax errors: {:?}",
        parsed.problems
    );
    let mut ops = Vec::new();
    let mut values = 0;
    let (mut wrote_sp, mut ended) = (false, false);
    for (index, record) in parsed.records.iter().enumerate() {
        let id = record.required.id;
        ensure!(
            !ended && id == index as u64,
            "trailing or out of order record {id}"
        );
        match record.required.kind {
            SyntaxKind::Instruction => {}
            SyntaxKind::Label | SyntaxKind::Symbol if ops.is_empty() => continue,
            _ => bail!("unexpected assembly record {id}"),
        }
        // Allocate states in the unified stream. Later loads consume the
        // state *after* any SP write, even when they do not dereference SP.
        let mut primitives = Vec::new();
        let mut ids = LiftIds::new(values, ops.len() + 1);
        let mut builder =
            BlockLifter::new(&parsed.profile, id, ops.len(), &mut ids, &mut primitives);
        let transfer = instruction(parsed, index, restore, &mut builder)
            .with_context(|| format!("assembly item {id}"))?;
        let emitted = &primitives;
        ensure!(!emitted.is_empty(), "empty instruction {id}");
        for op in emitted {
            ensure!(
                !matches!(op.operation, MachineOperation::X86RipAddress { .. }),
                "symbolic address outside register transfer profile at {id}"
            );
            ensure!(
                !matches!(op.operation, MachineOperation::AdjustStack { .. } | MachineOperation::RestoreX86Frame { .. } | MachineOperation::RestoreRv64Stack { .. }),
                "ordinary stack adjustment inside nonlocal transfer at {id}"
            );
            ensure!(
                op.source_item == id && op.state_in == ops.len() && op.state_out == ops.len() + 1,
                "broken state chain at {id}"
            );
            if let Some(scalar) = op.result {
                ensure!(scalar.id == values, "broken value chain");
                values += 1;
            }
            ops.push(Step::Primitive(op.clone()));
        }
        let mut append = |operand: Scalar, operation| -> Result<()> {
            ensure!(
                operand.bits == 64 && emitted.iter().any(|op| op.result == Some(operand)),
                "control operand unavailable at {id}"
            );
            ops.push(Step::Control {
                source_item: id,
                state_in: ops.len(),
                state_out: ops.len() + 1,
                result: None,
                operation,
            });
            Ok(())
        };
        if let Some((view, sp)) = transfer.stack {
            ensure!(!wrote_sp, "duplicate SP write");
            append(sp, Effect::SetStackPointer { view, value: sp.id })?;
            wrote_sp = true;
        }
        if let Some((mechanism, pc)) = transfer.terminal {
            append(
                pc,
                Effect::TransferPc {
                    mechanism,
                    value: pc.id,
                },
            )?;
            ended = true;
        }
    }
    ensure!(
        ended && wrote_sp == (restore || parsed.profile.architecture == Architecture::X86_64),
        "wrong SP/PC terminal protocol"
    );
    Ok(ops)
}

#[cfg(test)]
#[path = "native_machine_transfer_tests.rs"]
mod tests;
