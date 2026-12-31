// Structural V5 stack checks after ordinary SSA, entry and edge verification.
// The relative depth is a mathematical displacement, never an assertion of
// mapped stack capacity, trusted return contents or unwind/fault equivalence.
use super::super::native_machine_ir::{
    Architecture, CfiPolicy, Edge, ExitInterface, MachineBlock, MachineBodyContract,
    MachineControl, MachineOperation, MemoryInterface, PhysicalRegister, RegisterView,
    ReturnMechanism, Scalar, X86Gpr as Gpr,
};
use super::{fail, require, Result};
use std::collections::{BTreeMap, BTreeSet};

fn check_return(block: &MachineBlock, target: usize, sp: RegisterView) -> Result<()> {
    let site = block.terminator.source_item;
    let [prefix @ .., read, load, advance] = block.instructions.as_slice() else {
        return Err(fail("incomplete x86 return sequence"));
    };
    require(
        !prefix.iter().any(|i| i.source_item == site)
            && [read, load, advance].iter().all(|i| i.source_item == site),
        "x86 return must own exactly its final stack sequence",
    )?;
    require(
        read.operation == MachineOperation::ReadRegister { view: sp }
            && read.result.is_some_and(|addr| {
                load.operation
                    == MachineOperation::Load {
                        address: addr.id,
                        alignment: 1,
                    }
            })
            && load.result
                == Some(Scalar {
                    id: target,
                    bits: 64,
                })
            && advance.operation == MachineOperation::AdjustStack { bytes: 8 },
        "x86 return requires the ordered word from entry RSP and an eight-byte pop",
    )
}

pub(super) fn verify(
    body: &MachineBodyContract,
    blocks: &BTreeMap<usize, &MachineBlock>,
    exits: &BTreeMap<u32, &ExitInterface>,
) -> Result<()> {
    require(
        body.profile.architecture == Architecture::X86_64
            && body.profile.cfi == CfiPolicy::NoCfiDeclared
            && body.interface.entry.memory == MemoryInterface::OrderedProcessData,
        "V5 requires x86-64 with ordered process data and no CFI",
    )?;
    let sp = RegisterView {
        register: PhysicalRegister::X86Gpr { name: Gpr::Rsp },
        low_bit: 0,
        bits: 64,
    };
    let mut offsets = BTreeMap::from([(body.entry, 0i64)]);
    let mut pending = vec![body.entry];
    let mut returns = BTreeSet::new();
    while let Some(id) = pending.pop() {
        let block = blocks[&id];
        let mut offset = offsets[&id];
        let frame = match &block.terminator.control {
            MachineControl::ReturnTo {
                exit,
                target,
                mechanism: ReturnMechanism::X86NearRet,
            } => {
                check_return(block, *target, sp)?;
                require(
                    exits[exit].outputs.contains(&sp),
                    "ordinary near return must expose final RSP",
                )?;
                require(
                    returns.insert(block.terminator.source_item),
                    "duplicate x86 return source",
                )?;
                // The checked terminal pop is the sole permitted adjustment above entry.
                &block.instructions[..block.instructions.len() - 1]
            }
            MachineControl::Branch { .. } | MachineControl::Jump { .. } => &block.instructions[..],
            _ => return Err(fail("unsupported V5 terminal")),
        };
        for instruction in frame {
            if let MachineOperation::AdjustStack { bytes } = instruction.operation {
                offset = offset
                    .checked_add(bytes)
                    .ok_or_else(|| fail("stack displacement overflow"))?;
                require(offset <= 0, "stack displacement above entry before return")?;
            }
        }
        let mut edge = |edge: &Edge| -> Result<()> {
            if let Some(prior) = offsets.get(&edge.target) {
                require(*prior == offset, "inconsistent stack depth at join or loop")?;
            } else {
                pending.push(edge.target);
                offsets.insert(edge.target, offset);
            }
            Ok(())
        };
        match &block.terminator.control {
            MachineControl::Branch {
                on_true, on_false, ..
            } => {
                edge(on_true)?;
                edge(on_false)?;
            }
            MachineControl::Jump { edge: next } => edge(next)?,
            _ => require(offset == 0, "unbalanced stack before x86 return")?,
        }
    }
    require(
        offsets.len() == blocks.len(),
        "unreachable V5 stack effects",
    )?;
    require(!returns.is_empty(), "missing reachable V5 return")?;
    for block in blocks.values() {
        let site = block.terminator.source_item;
        require(
            (matches!(block.terminator.control, MachineControl::ReturnTo { .. })
                || !returns.contains(&site))
                && block
                    .instructions
                    .iter()
                    .all(|i| i.source_item == site || !returns.contains(&i.source_item)),
            "x86 return source reused outside its terminal",
        )?;
    }
    Ok(())
}
