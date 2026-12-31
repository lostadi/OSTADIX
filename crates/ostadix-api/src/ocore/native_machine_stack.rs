// Structural V5–V9 stack checks after ordinary SSA, entry and edge verification.
// The relative depth is a mathematical displacement, never an assertion of
// mapped stack capacity, trusted return contents or unwind/fault equivalence.
use super::super::native_machine_ir::{
    BinaryKind, FRAME_CONTROL_FORMAT, DIVIDE_CONTROL_FORMAT, REPEAT_CONTROL_FORMAT, X86RepeatSetup, MachineInstruction, WriteMode,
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

// V7 through V9 are only checked on a fresh lift. A unique entry capture dominates
// every reachable access. A frame cannot be re-established on a backedge:
// the entry expects displacement zero, all interior edges are below -8.
struct FixedFrame {
    depth: i64,
    prologue: usize,
}

fn rbp() -> RegisterView {
    RegisterView {
        register: PhysicalRegister::X86Gpr { name: Gpr::Rbp },
        low_bit: 0,
        bits: 64,
    }
}

fn read(i: &MachineInstruction, view: RegisterView, id: usize) -> bool {
    i.result == Some(Scalar { id, bits: 64 })
        && i.operation == MachineOperation::ReadRegister { view }
}

// Only this straight-line sequence establishes an extent. Joining blocks,
// altering any alias or reading the setup through memory is not accepted.
// All operands are SSA and source reconstruction binds the entire sequence.
pub(in super::super) fn repeat_setup(
    prefix: &[MachineInstruction],
    effect: &MachineInstruction,
) -> Option<X86RepeatSetup> {
    use MachineOperation::*;
    let [.., length, write_count, disp, base, add, write_address, pattern, write_byte, rcx, rdi, al] =
        prefix
    else {
        return None;
    };
    let X86RepeatStoreByte {
        count,
        address,
        byte,
    } = effect.operation
    else {
        return None;
    };
    let operand = |name, bits| RegisterView {
        register: PhysicalRegister::X86Gpr { name },
        low_bit: 0,
        bits,
    };
    let rcx_view = operand(Gpr::Rcx, 64);
    let rdi_view = operand(Gpr::Rdi, 64);
    let al_view = operand(Gpr::Rax, 8);
    let write = |ins: &MachineInstruction,
                 source: &MachineInstruction,
                 expected: RegisterView,
                 mode| {
        matches!(ins.operation, WriteRegister {view, value, mode:m}
            if view == expected && m == mode && source.result == Some(Scalar{id:value,bits:view.bits}))
    };
    let number = |input: &MachineInstruction| {
        let Constant { little_endian } = &input.operation else {
            return None;
        };
        Some(i64::from_le_bytes(
            little_endian.as_slice().try_into().ok()?,
        ))
    };
    let Constant { little_endian } = &pattern.operation else {
        return None;
    };
    let &[value] = little_endian.as_slice() else {
        return None;
    };
    if !write(write_count, length, rcx_view, WriteMode::WholeStorage)
        || !write(write_address, add, rdi_view, WriteMode::WholeStorage)
        || !write(write_byte, pattern, al_view, WriteMode::PreserveOtherBits)
        || !matches!(add.operation, Binary {kind:BinaryKind::WrappingAdd,lhs,rhs}
            if disp.result == Some(Scalar {id:lhs,bits:64}) && read(base,rbp(),rhs))
        || !read(rcx, rcx_view, count)
        || !read(rdi, rdi_view, address)
        || al.result != Some(Scalar { id: byte, bits: 8 })
        || al.operation != (ReadRegister { view: al_view })
        || [rcx, rdi, al]
            .iter()
            .any(|read| read.source_item != effect.source_item)
    {
        return None;
    }
    Some(X86RepeatSetup {
        count: u32::try_from(number(length)?).ok().filter(|n| *n != 0)?,
        rbp_offset: i32::try_from(number(disp)?).ok()?,
        byte: value,
    })
}

// V9 explicitly requires an externally unmodified temporary stack. Keep
// only same-block full GPR aliases into fixed locals and at most one exact
// PUSH/POP word. Never infer a pointer from incoming registers, local loads
// or earlier blocks. Every intervening write to memory discards the word.
#[derive(Default)]
struct LocalAliases {
    registers: BTreeMap<PhysicalRegister, i64>,
    pushed: Option<(i64, i64)>, // (temporary stack slot, local displacement)
}

impl LocalAliases {
    fn address(
        &self,
        ins: &MachineInstruction,
        next: Option<&MachineInstruction>,
        offset: i64,
        values: &BTreeMap<usize, (u16, Option<Address>)>,
    ) -> Option<Address> {
        use Address::*;
        if ins.result?.bits != 64 {
            return None;
        }
        match ins.operation {
            MachineOperation::ReadRegister { view } if view.low_bit == 0 && view.bits == 64 => {
                self.registers.get(&view.register).copied().map(Stack)
            }
            MachineOperation::Binary {
                kind: BinaryKind::WrappingAdd,
                lhs,
                rhs,
            } => {
                let (Stack(base), Constant(n)) = (values.get(&lhs)?.1?, values.get(&rhs)?.1?)
                else {
                    return None;
                };
                base.checked_add(n).map(Stack)
            }
            MachineOperation::Load { address, .. } => {
                let (slot, local) = self.pushed?;
                let next = next?;
                (slot == offset
                    && matches!(values.get(&address)?.1?,Stack(n) if n==slot)
                    && next.source_item == ins.source_item
                    && next.operation == MachineOperation::AdjustStack { bytes: 8 })
                .then_some(Stack(local))
            }
            _ => None,
        }
    }
}

impl FixedFrame {
    fn entry(block: &MachineBlock, sp: RegisterView) -> Result<Self> {
        use MachineOperation::*;
        let mut groups = block
            .instructions
            .chunk_by(|a, b| a.source_item == b.source_item);
        let (Some([saved, old, eight, new, store, push]), Some([base, capture]), Some(allocation)) =
            (groups.next(), groups.next(), groups.next())
        else {
            return Err(fail(
                "fixed frame requires entry push, RBP capture and allocation",
            ));
        };
        // PUSH RBP, then the full-width register capture. Testing only the
        // depth would accept PUSH of a different register, or an RBP alias.
        let saved_ok = matches!(store.operation, Store {address, value, alignment: 1}
            if read(saved,rbp(),value)
                && new.result.is_some_and(|s| s.id == address)
                && matches!(new.operation, Binary {kind:BinaryKind::WrappingSub,lhs,rhs}
                    if read(old,sp,lhs) && eight.result.is_some_and(|s| s.id == rhs)
                        && matches!(&eight.operation, Constant {little_endian}
                            if little_endian.as_slice() == 8u64.to_le_bytes())));
        require(
            saved_ok
                && push.operation == AdjustStack { bytes: -8 }
                && matches!(capture.operation, WriteRegister {view,value,mode:WriteMode::WholeStorage}
                if view == rbp() && read(base,sp,value)),
            "fixed frame needs saved RBP and exact RSP capture",
        )?;
        let [size, current, sub, adjustment, ..] = allocation else {
            return Err(fail("missing static frame allocation"));
        };
        let AdjustStack { bytes } = adjustment.operation else {
            return Err(fail("missing static frame adjustment"));
        };
        let size_bytes = bytes
            .checked_neg()
            .filter(|n| (0..=i64::from(i32::MAX)).contains(n) && n % 16 == 0)
            .ok_or_else(|| fail("fixed frame needs an aligned nonnegative signed imm32 size"))?;
        let depth = bytes
            .checked_sub(8)
            .ok_or_else(|| fail("frame displacement overflow"))?;
        require(
            matches!(sub.operation,Binary {kind:BinaryKind::WrappingSub,lhs,rhs}
                if read(current,sp,lhs) && size.result.is_some_and(|s| s.id == rhs)
                    && matches!(&size.operation,Constant {little_endian}
                        if little_endian.as_slice() == size_bytes.to_le_bytes())),
            "fixed frame requires a nonnegative 16-byte aligned static subtraction",
        )?;
        Ok(Self {
            depth,
            prologue: 8 + allocation.len(),
        })
    }

    fn check_block(
        &self,
        block: &MachineBlock,
        entry: bool,
        mut offset: i64,
        sp: RegisterView,
        private_frame: bool,
    ) -> Result<i64> {
        use MachineOperation::*;
        let mut body = block.instructions.as_slice();
        if entry {
            body = &body[self.prologue..];
            offset = self.depth;
        }
        let returns = matches!(block.terminator.control, MachineControl::ReturnTo { .. });
        if returns {
            // check_return has already checked the final three operations.
            let [prefix @ .., base, restore, address, load, pop, write, _, _, _] = body else {
                return Err(fail("missing contiguous fixed frame epilogue"));
            };
            require(
                base.source_item == restore.source_item
                    && matches!(restore.operation, RestoreX86Frame { value } if read(base,rbp(),value))
                    && [load, pop, write]
                        .iter()
                        .all(|i| i.source_item == address.source_item)
                    && matches!(load.operation, Load {address: id, alignment:1} if read(address,sp,id))
                    && pop.operation == AdjustStack { bytes: 8 }
                    && matches!(write.operation, WriteRegister {view,value,mode:WriteMode::WholeStorage}
                    if view == rbp() && load.result == Some(Scalar{id:value,bits:64})),
                "fixed frame must restore RSP and pop RBP before each near return",
            )?;
            body = prefix;
        }
        let mut values = BTreeMap::<usize, (u16, Option<Address>)>::new();
        let mut aliases = LocalAliases::default();
        for (i, ins) in body.iter().enumerate() {
            match ins.operation {
                WriteRegister { view, .. } | InvalidateRegister { view }
                    if view.register == rbp().register =>
                {
                    return Err(fail("live frame RBP or alias clobber"))
                }
                WriteRegister { view, value, mode } if private_frame => {
                    aliases.registers.remove(&view.register);
                    if mode == WriteMode::WholeStorage && view.bits == 64
                        && matches!(view.register,PhysicalRegister::X86Gpr { .. })
                    {
                        if let Some((64,Some(Address::Stack(local)))) = values.get(&value).copied() {
                            if (self.depth..-8).contains(&local) {
                                aliases.registers.insert(view.register,local);
                            }
                        }
                    }
                }
                InvalidateRegister { view } => {
                    aliases.registers.remove(&view.register);
                }
                RestoreX86Frame { .. } => {
                    return Err(fail("frame restore outside return sequence"))
                }
                AdjustStack { bytes } => {
                    offset = offset
                        .checked_add(bytes)
                        .ok_or_else(|| fail("stack displacement overflow"))?;
                    if !matches!(aliases.pushed,Some((slot,_)) if bytes == -8 && slot == offset) {
                        aliases.pushed = None;
                    }
                    require(
                        offset <= self.depth && offset % 8 == 0,
                        "fixed frame extent or stack word alignment lost",
                    )?;
                }
                X86RepeatStoreByte { .. } => {
                    aliases.pushed = None;
                    let setup = repeat_setup(&body[..i],ins)
                        .ok_or_else(|| fail("REP STOSB needs same-block constant RCX, frame RDI and AL"))?;
                    // RBP = entry RSP - 8. Only fixed locals are writable,
                    // never the saved base, return address or temporary pushes.
                    let start = i64::from(setup.rbp_offset) - 8;
                    require(self.depth <= start && start + i64::from(setup.count) <= -8,
                        "REP STOSB would leave fixed locals")?;
                }
                Store { address, value, .. } => {
                    // Only a PUSH can write below the current RSP. Its next
                    // operation commits the same stack delta at the same site.
                    let push = body.get(i + 1).is_some_and(|next| {
                        next.source_item == ins.source_item
                            && next.operation == AdjustStack { bytes: -8 }
                    });
                    let lower = offset
                        .checked_sub(if push { 8 } else { 0 })
                        .ok_or_else(|| fail("frame store displacement overflow"))?;
                    let Some((_, Some(Address::Stack(start)))) = values.get(&address).copied()
                    else {
                        return Err(fail("unresolved fixed frame store address"));
                    };
                    let &(width, _) = values
                        .get(&value)
                        .ok_or_else(|| fail("missing frame store value"))?;
                    aliases.pushed = None;
                    if private_frame && push && start == lower {
                        if let Some((64,Some(Address::Stack(local)))) = values.get(&value).copied() {
                            if (self.depth..-8).contains(&local) {
                                aliases.pushed = Some((start,local));
                            }
                        }
                    }
                    require(
                        lower <= start
                            && start
                                .checked_add(i64::from(width) / 8)
                                .is_some_and(|end| end <= -8),
                        "store outside live frame or overlapping saved RBP or return address",
                    )?;
                }
                _ => {}
            }
            if let Some(result) = ins.result {
                let mut address = frame_address(&ins.operation, sp, offset, &values);
                if private_frame && address.is_none() {
                    address = aliases.address(ins, body.get(i + 1), offset, &values);
                }
                values.insert(result.id, (result.bits, address));
            }
        }
        if returns {
            require(
                offset == self.depth,
                "unbalanced temporaries before frame restoration",
            )?;
            // MOV RBP,RSP selects entry-8. POP RBP restores entry RSP.
            return Ok(0);
        }
        Ok(offset)
    }
}

// Direct addressing shared with V7/V8. Additional V9 aliases are handled
// separately above, under the private-frame precondition.
#[derive(Clone, Copy)]
enum Address {
    Stack(i64),
    Constant(i64),
}

fn frame_address(
    op: &MachineOperation,
    sp: RegisterView,
    offset: i64,
    values: &BTreeMap<usize, (u16, Option<Address>)>,
) -> Option<Address> {
    use Address::*;
    match op {
        MachineOperation::ReadRegister { view } if *view == sp => Some(Stack(offset)),
        MachineOperation::ReadRegister { view } if *view == rbp() => Some(Stack(-8)),
        MachineOperation::Constant { little_endian } => Some(Constant(i64::from_le_bytes(
            little_endian.as_slice().try_into().ok()?,
        ))),
        MachineOperation::Binary { kind, lhs, rhs } => {
            match (kind, values.get(lhs)?.1?, values.get(rhs)?.1?) {
                (BinaryKind::WrappingAdd, Constant(n), Stack(base)) => {
                    base.checked_add(n).map(Stack)
                }
                (BinaryKind::WrappingSub, Stack(base), Constant(8)) => {
                    base.checked_sub(8).map(Stack)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

// No state/depth is invented for unreachable code. The only permitted
// unreachable block is one source-bound local jump with no state effects.
// Each such edge ends at a reachable aliased entry. Consequently neither
// reachable nor other isolated blocks can enter any isolated block.
fn check_isolated_jumps(body: &MachineBodyContract, blocks: &BTreeMap<usize, &MachineBlock>, reached: &BTreeMap<usize, i64>) -> Result<()> {
    use super::super::native_machine_ir::MachineDirective;
    let mut groups = BTreeMap::<usize, BTreeSet<_>>::new();
    for directive in &body.directives {
        if let MachineDirective::X86LocalLabelAlias { block, .. } = &directive.directive {
            groups.entry(*block).or_default().insert(directive.source_item);
        }
    }
    for (position, block) in body.blocks.iter().enumerate() {
        if reached.contains_key(&block.id) {
            continue;
        }
        let MachineControl::X86IsolatedJump { edge, target_label } = &block.terminator.control else {
            return Err(fail("unreachable V5 stack effects"));
        };
        let prior = position.checked_sub(1).and_then(|i| body.blocks.get(i));
        let following = body.blocks.get(position + 1);
        require(
            body.format == FRAME_CONTROL_FORMAT && block.source_label.is_none()
                && block.parameters.is_empty() && block.instructions.is_empty()
                && block.state_parameter == block.terminator.state
                && edge.arguments.is_empty() && reached.contains_key(&edge.target)
                && prior.is_some_and(|b| reached.contains_key(&b.id)
                    && matches!(&b.terminator.control, MachineControl::Jump { .. }))
                && following.is_some_and(|b| reached.contains_key(&b.id) && b.source_label.is_some())
                && groups.get(&edge.target).is_some_and(|aliases| {
                    aliases.contains(target_label) || blocks[&edge.target].source_label == Some(*target_label)
                }),
            "invalid isolated x86 jump or aliased target",
        )?;
    }
    Ok(())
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
    let fixed = matches!(body.format.as_str(), FRAME_CONTROL_FORMAT | DIVIDE_CONTROL_FORMAT | REPEAT_CONTROL_FORMAT)
        .then(|| FixedFrame::entry(blocks[&body.entry], sp)).transpose()?;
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
            MachineControl::X86IsolatedJump { .. } => return Err(fail("reachable isolated x86 jump")),
            _ => return Err(fail("unsupported V5 terminal")),
        };
        if let Some(fixed) = &fixed {
            offset = fixed.check_block(block, id == body.entry, offset, sp,
                body.format == REPEAT_CONTROL_FORMAT)?;
        } else {
            for instruction in frame {
                if let MachineOperation::AdjustStack { bytes } = instruction.operation {
                    offset = offset.checked_add(bytes)
                        .ok_or_else(|| fail("stack displacement overflow"))?;
                    require(offset <= 0, "stack displacement above entry before return")?;
                }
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
    if offsets.len() != blocks.len() {
        check_isolated_jumps(body, blocks, &offsets)?;
    }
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
