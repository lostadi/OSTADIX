//! Terminators, the switch chain and the deferred phis.

use std::collections::BTreeMap;

use super::super::ast::BinaryOp as MirOp;
use super::super::mir::{BlockId, Instruction as MirInstruction, Terminator};
use super::super::native_ir::{
    BlockId as NativeBlockId, Operand, Operation, PhiIncoming, Terminator as NativeTerm,
};
use super::builder::{integer_constant, FunctionBuilder};
use super::ledger;
use super::rules::return_extension;

pub(super) fn construct(
    terminator: &NativeTerm,
    b: &FunctionBuilder<'_>,
) -> (&'static str, Option<u16>) {
    match terminator {
        NativeTerm::Return { value } => (
            "terminator.return",
            value.as_ref().map(|value| b.operand_width(value)),
        ),
        NativeTerm::Jump { .. } => ("terminator.jump", None),
        NativeTerm::Branch { .. } => ("terminator.branch", Some(1)),
        NativeTerm::Switch { condition, .. } => {
            ("terminator.switch", Some(b.operand_width(condition)))
        }
        NativeTerm::Unreachable => ("terminator.unreachable", None),
        NativeTerm::IndirectBranch { .. }
        | NativeTerm::Invoke { .. }
        | NativeTerm::Resume { .. } => ("refused", None),
    }
}

/// Lower the terminator of NativeIR block `block`, recording, for every
/// NativeIR edge it realises, the MIR block that jumps to the successor head.
pub(super) fn lower_terminator(
    b: &mut FunctionBuilder<'_>,
    block: NativeBlockId,
    terminator: &NativeTerm,
) {
    match terminator {
        NativeTerm::Return { value: None } => b.terminate(Terminator::Return(None)),
        NativeTerm::Return { value: Some(value) } => {
            let width = b.operand_width(value);
            let lowered = b.operand(value);
            let signext = b
                .function
                .signature
                .result_attributes
                .iter()
                .any(|attribute| attribute == "signext");
            let returned = return_extension(b, lowered, width, signext);
            b.terminate(Terminator::Return(Some(returned)));
        }
        NativeTerm::Jump { target } => {
            b.record_edge(block, *target);
            let head = b.head[target];
            b.terminate(Terminator::Jump(head));
        }
        NativeTerm::Branch {
            condition,
            on_true,
            on_false,
        } => {
            let carrier = b.operand(condition);
            let condition = b.u2b(carrier);
            b.record_edge(block, *on_true);
            b.record_edge(block, *on_false);
            let (then_block, else_block) = (b.head[on_true], b.head[on_false]);
            b.terminate(Terminator::Branch {
                condition,
                then_block,
                else_block,
            });
        }
        NativeTerm::Switch {
            condition,
            default,
            cases,
        } => {
            // [control.switch_chain] One equality test per case, in order.
            b.rule(ledger::SWITCH_CHAIN);
            let value = b.operand(condition);
            for case in cases {
                let Operand::Int { bits, .. } = &case.value else {
                    unreachable!("verified switch cases are integer constants");
                };
                let constant = b.konst(integer_constant(bits));
                let equal = b.binary(MirOp::Eq, value, constant);
                let next = b.new_block();
                b.record_edge(block, case.target);
                let head = b.head[&case.target];
                b.terminate(Terminator::Branch {
                    condition: equal,
                    then_block: head,
                    else_block: next,
                });
                b.cur = next;
            }
            b.record_edge(block, *default);
            let head = b.head[default];
            b.terminate(Terminator::Jump(head));
        }
        NativeTerm::Unreachable => {
            b.rule(ledger::UNREACHABLE);
            b.terminate(Terminator::Unreachable);
        }
        NativeTerm::IndirectBranch { .. }
        | NativeTerm::Invoke { .. }
        | NativeTerm::Resume { .. } => {
            unreachable!("the audit refuses this terminator")
        }
    }
}

/// [control.phi_edges] Insert every NativeIR phi at the start of its head
/// block, in NativeIR order. For each distinct predecessor the first incoming
/// entry naming it gives the value, with one input per MIR block that
/// realises the edge. Returns the number of phis placed in each MIR block.
pub(super) fn fill_phis(b: &mut FunctionBuilder<'_>) -> BTreeMap<BlockId, usize> {
    let mut counts = BTreeMap::new();
    let function = b.function;
    for block in &function.blocks {
        let head = b.head[&block.id];
        let mut phis = Vec::new();
        for (index, instruction) in block.instructions.iter().enumerate() {
            let (Operation::Phi { incoming }, Some(result)) =
                (&instruction.operation, instruction.result)
            else {
                continue;
            };
            let mut seen: Vec<NativeBlockId> = Vec::new();
            let mut inputs = Vec::new();
            for PhiIncoming {
                block: predecessor,
                value,
            } in incoming
            {
                if seen.contains(predecessor) {
                    continue;
                }
                seen.push(*predecessor);
                let realising = b
                    .edges
                    .get(&(*predecessor, block.id))
                    .cloned()
                    .unwrap_or_default();
                for mir_block in realising {
                    let lowered = b.operand(value);
                    inputs.push((mir_block, lowered));
                }
            }
            let position = phis.len();
            b.phi_site(block.id, index, head, position);
            phis.push(MirInstruction::Phi {
                dst: b.phi_dst[&result.id],
                incoming: inputs,
            });
        }
        if !phis.is_empty() {
            counts.insert(head, phis.len());
            b.blocks[head].instructions.splice(0..0, phis);
        }
    }
    counts
}
