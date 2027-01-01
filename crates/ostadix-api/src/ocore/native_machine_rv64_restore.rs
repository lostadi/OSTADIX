// Structural checks for a straight-line LP64D saved-context transfer.
// The code establishes which slots were loaded. The caller must still
// establish buffer lifetime, correspondence to a live save, permissions,
// alignment, unwind and fault behavior, and authority to transfer control.
use super::super::native_machine_ir::{
    Architecture, BinaryKind, CfiPolicy, DirectiveRecord, ExitKind, MachineAbi,
    MachineBodyContract, MachineControl, MachineDirective, MachineInstruction, MachineOperation,
    MemoryInterface, PhysicalRegister, RegisterView, SelectedInstructionInventory, WriteMode,
};
use super::{fail, require, Result};
use std::collections::BTreeSet;

fn gpr(index: u8) -> RegisterView {
    RegisterView {
        register: PhysicalRegister::RiscvGpr { index },
        low_bit: 0,
        bits: 64,
    }
}

fn result_id(ins: &MachineInstruction) -> Result<usize> {
    ins.result
        .filter(|v| v.bits == 64)
        .map(|v| v.id)
        .ok_or_else(|| fail("continuation requires a full-width scalar"))
}

fn literal(ins: &MachineInstruction) -> Result<u64> {
    if let MachineOperation::Constant { little_endian } = &ins.operation {
        if let Ok(bytes) = little_endian.as_slice().try_into() {
            return Ok(u64::from_le_bytes(bytes));
        }
    }
    Err(fail("continuation needs a 64-bit immediate"))
}

// Check the separately lifted address and ordered load, including scalar
// provenance. All slots must be disjoint and relative to the entry buffer.
fn saved_load(group: &[MachineInstruction], slots: &mut BTreeSet<u64>) -> Result<RegisterView> {
    use MachineOperation::*;
    let [base, offset, add, load, write] = group else {
        return Err(fail("saved register needs one complete LD or FLD"));
    };
    let displacement = literal(offset)?;
    require(
        displacement <= 2047 && displacement.is_multiple_of(8) && slots.insert(displacement),
        "saved register slot overlaps or is not an aligned nonnegative displacement",
    )?;
    require(
        base.operation == ReadRegister { view: gpr(10) }
            && add.operation
                == Binary {
                    kind: BinaryKind::WrappingAdd,
                    lhs: result_id(base)?,
                    rhs: result_id(offset)?,
                }
            && load.operation
                == Load {
                    address: result_id(add)?,
                    alignment: 1,
                },
        "saved register address or load differs",
    )?;
    let loaded = result_id(load)?;
    match write.operation {
        RestoreRv64Stack { value } if value == loaded => Ok(gpr(2)),
        WriteRegister {
            view,
            value,
            mode: WriteMode::WholeStorage,
        } if value == loaded => Ok(view),
        _ => Err(fail("saved register write must consume its own load")),
    }
}

fn jalr(group: &[MachineInstruction], target: usize) -> Result<()> {
    use MachineOperation::*;
    let [base, offset, add, mask, branch] = group else {
        return Err(fail("missing restored JALR calculation"));
    };
    require(
        base.operation == ReadRegister { view: gpr(1) }
            && literal(offset)? == 0
            && add.operation
                == Binary {
                    kind: BinaryKind::WrappingAdd,
                    lhs: result_id(base)?,
                    rhs: result_id(offset)?,
                }
            && literal(mask)? == !1
            && branch.operation
                == Binary {
                    kind: BinaryKind::And,
                    lhs: result_id(add)?,
                    rhs: result_id(mask)?,
                }
            && result_id(branch)? == target,
        "restored JALR must use the reloaded RA with bit zero cleared",
    )
}

pub(super) fn verify(
    body: &MachineBodyContract,
    inventory: &SelectedInstructionInventory,
) -> Result<()> {
    use MachineOperation::*;
    let ([block], [exit]) = (body.blocks.as_slice(), body.interface.exits.as_slice()) else {
        return Err(fail("RV64 restore needs one block and one exit"));
    };
    let MachineControl::RestoreContext {
        stack_pointer,
        program_counter,
    } = block.terminator.control
    else {
        return Err(fail("RV64 restore requires an explicit context transfer"));
    };
    require(
        body.profile.architecture == Architecture::Rv64
            && body.profile.abi == MachineAbi::RiscvLp64d
            && body.profile.cfi == CfiPolicy::Required
            && body.interface.entry.memory == MemoryInterface::OrderedProcessData
            && exit.kind == ExitKind::RestoredContinuation
            && exit.preserved == [gpr(11)],
        "expected an ordered LP64D context restore with preserved a1",
    )?;
    let mut saved = BTreeSet::from([gpr(1), gpr(2)]);
    for index in [8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27] {
        saved.insert(gpr(index));
        saved.insert(RegisterView {
            register: PhysicalRegister::RiscvFpr { index },
            low_bit: 0,
            bits: 64,
        });
    }
    let mut outputs = saved.clone();
    outputs.insert(gpr(10));
    require(
        exit.outputs.len() == outputs.len()
            && exit.outputs.iter().copied().collect::<BTreeSet<_>>() == outputs,
        "restored interface must cover SP, RA, a0 and all LP64D callee saves",
    )?;
    let [DirectiveRecord {
        source_item: start,
        directive: MachineDirective::CfiStart,
    }, DirectiveRecord {
        source_item: end,
        directive: MachineDirective::CfiEnd,
    }] = body.directives.as_slice()
    else {
        return Err(fail(
            "RV64 restoration requires exactly the original CFI boundaries",
        ));
    };
    let mut ids = inventory.items.iter().map(|item| item.id);
    require(
        ids.next() == block.source_label
            && ids.next() == Some(*start)
            && ids.next_back() == Some(*end),
        "restoration must start at the selected label and cover the CFI region",
    )?;
    let mut slots = BTreeSet::new();
    let mut result_written = false;
    let mut transferred = false;
    for group in block
        .instructions
        .chunk_by(|a, b| a.source_item == b.source_item)
    {
        let site = group[0].source_item;
        require(
            !transferred && ids.next() == Some(site),
            "restored instruction order differs",
        )?;
        if site == block.terminator.source_item {
            require(
                saved.is_empty() && result_written,
                "incomplete context at JALR",
            )?;
            jalr(group, program_counter)?;
            transferred = true;
        } else if !saved.is_empty() {
            let dest = saved_load(group, &mut slots)?;
            require(
                saved.remove(&dest),
                "duplicate or unexpected saved register",
            )?;
            if dest == gpr(2) {
                require(
                    group.last().is_some_and(|i| {
                        i.operation
                            == RestoreRv64Stack {
                                value: stack_pointer,
                            }
                    }),
                    "context exit and actual SP load differ",
                )?;
            }
        } else {
            // After the final load only pure return-value computation remains.
            for i in group {
                match i.operation {
                    ReadRegister { view }
                        if view == gpr(11) || (view == gpr(10) && result_written) => {}
                    Constant { .. } | Binary { .. } | Compare { .. } | Cast { .. } => {}
                    WriteRegister {
                        view,
                        mode: WriteMode::WholeStorage,
                        ..
                    } if view == gpr(10) => result_written = true,
                    _ => return Err(fail("unexpected state effect after saved register loads")),
                }
            }
        }
    }
    require(
        transferred && ids.next().is_none(),
        "incomplete restored control sequence",
    )
}
