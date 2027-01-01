//! Conditional post-save flow for a fixed linked record. The enclosing
//! checker has matched the original publication, allocation and call ABI.
//! This walk establishes which path consumes the result and precisely which
//! spilled values both paths need at the join. It cannot establish that an
//! external provider restores those values or selects this live frame.
use super::*;
use o_lang::ocore::native_nonlocal::FunctionFrameProof;

fn lifetime(i: &Instruction, allocation: ValueId, ending: bool) -> bool {
    matches!(i.operation,Operation::Lifetime{pointer:Operand::Value{id},end}
       if id==allocation && end==ending)
}

fn zero_return_edges(
    entry: &Block,
    call: &Instruction,
    test: &Instruction,
) -> Option<(usize, usize)> {
    let result = call.result?;
    let Operation::ICmp {
        predicate,
        lhs: Operand::Value { id },
        rhs: Operand::Int { ty, bits },
    } = &test.operation
    else {
        return None;
    };
    let Terminator::Branch {
        condition: Operand::Value { id: flag },
        on_true,
        on_false,
    } = entry.terminator
    else {
        return None;
    };
    if result.id != *id
        || *ty != result.ty
        || bits != "0"
        || flag != test.result?.id
        || on_true == on_false
    {
        return None;
    }
    match predicate {
        IntPredicate::Eq => Some((on_true, on_false)),
        IntPredicate::Ne => Some((on_false, on_true)),
        _ => None,
    }
}

fn callback(
    cx: &Context<'_>,
    f: &Function,
    block: &Block,
    state: usize,
    join: usize,
) -> Option<(usize, usize)> {
    let [invoke] = block.instructions.as_slice() else {
        return None;
    };
    let Operation::Call {
        callee: Operand::Value { id: callee },
        signature,
        args,
        control_effects,
    } = &invoke.operation
    else {
        return None;
    };
    let [Operand::Value { id: first }, Operand::Value { id: second }] = args.as_slice() else {
        return None;
    };
    let formal = |id| {
        f.params
            .iter()
            .position(|v| v.id == id && ptr(cx.module, v.ty))
    };
    let fun = formal(*callee)?;
    let context = formal(*second)?;
    if formal(*first)? != state
        || fun == state
        || context == state
        || fun == context
        || signature.abi != "c"
        || signature.variadic
        || signature.return_storage.is_some()
        || !signature.argument_storage.is_empty()
        || !matches!(cx.module.types[signature.result], Type::Void)
        || signature.param_attributes.iter().any(|a| !a.is_empty())
        || !signature.result_attributes.is_empty()
        || control_effects.returns_twice
        || control_effects.noreturn
        || !matches!(block.terminator,Terminator::Jump{target} if target==join)
    {
        return None;
    }
    Some((fun, context))
}

pub(super) fn inspect(
    cx: &Context<'_>,
    frame: &FunctionFrameProof,
    site: &NonlocalCallSiteProof,
    publication: &Publication<'_>,
) -> Option<Value> {
    let f = &cx.module.functions[frame.function_index];
    let entry = entry(f)?;
    let [root, field, saved, begin, status, init, slot, _, _, _, _, save, test] =
        entry.instructions.as_slice()
    else {
        return None;
    };
    if f.blocks.len() != 3
        || f.params.len() != 3
        || !matches!(root.operation, Operation::Alloca { .. })
        || site.instruction + 2 != entry.instructions.len()
        || !site.result_capture_after_resume
        || !site.stack_restore_after_resume
        || site.outgoing_stack_bytes != 0
        || site.continuation_sp_from_fp != frame.steady_sp_from_fp
    {
        return None;
    }
    let (normal_id, join_id) = zero_return_edges(entry, save, test)?;
    let normal = f.blocks.iter().find(|b| b.id == normal_id)?;
    let join = f.blocks.iter().find(|b| b.id == join_id)?;
    let [prior, restore, reset, reload, end] = join.instructions.as_slice() else {
        return None;
    };
    let allocation = root.result?.id;
    let slot_id = slot.result?.id;
    let (state, link_offset) = cx.field(f, slot, slot_id)?;
    let (fun, context) = callback(cx, f, normal, state, join_id)?;
    let field_id = field.result?.id;
    let (owner, save_offset) = cx.field(f, field, field_id)?;
    let saved_value = saved.result?;
    if !matches!(saved.operation,Operation::Load{pointer:Operand::Value{id},alignment:8,volatile:false} if id==field_id)
        || !matches!(cx.module.types[saved_value.ty], Type::Int { bits: 32 })
        || owner != state
        || link_offset != publication.slot
        || save_offset % 8 != 0
        || save_offset.abs_diff(link_offset) < 8
        || !stores(reset, field_id, saved_value.id)
    {
        return None;
    }
    let (link, previous) = read_pointer(cx.module, prior)?;
    let status_id = status.result?.id;
    let status_offset = publication.typed_status?;
    let value = reload.result?;
    if link != allocation
        || !status_offset.is_multiple_of(8)
        || !stores(restore, slot_id, previous)
        || cx.gep(status, status_id)? != (allocation, status_offset)
        || !lifetime(begin, allocation, false)
        || !lifetime(end, allocation, true)
        || !matches!(&init.operation,Operation::Store{pointer:Operand::Value{id},value:Operand::Int{ty,bits},
            alignment:8,volatile:true} if *id==status_id && *ty==value.ty && bits=="0")
        || !matches!(reload.operation,Operation::Load{pointer:Operand::Value{id},alignment:8,volatile:true} if id==status_id)
        || !matches!(cx.module.types[value.ty], Type::Int { bits: 8 })
        || !matches!(join.terminator,Terminator::Return{value:Some(Operand::Value{id})} if id==value.id)
    {
        return None;
    }
    let mut live = Vec::new();
    for (role, id) in [
        ("allocation_pointer", allocation),
        ("link_slot", slot_id),
        ("state_field", field_id),
        ("state_snapshot", saved_value.id),
        ("status_pointer", status_id),
    ] {
        let region = frame
            .regions
            .iter()
            .find(|r| r.role == "ssa_spill" && r.value == Some(id))?;
        live.push(json!({"role":role,"value":id,"offset_from_fp":region.offset_from_fp,"bytes":region.bytes}));
    }
    Some(json!({
        "schema":"ocore-nonlocal-resume-flow-v1","function_index":frame.function_index,
        "save_block":entry.id,"save_instruction":site.instruction,"result":save.result?.id,
        "resume_label":site.resume_label,"continuation_sp_from_fp":site.continuation_sp_from_fp,
        "zero_callback_block":normal_id,"nonzero_join_block":join_id,
        "state_parameter":state,"callback_parameter":fun,"context_parameter":context,
        "allocation":allocation,"link_offset":link_offset,"snapshot_offset":save_offset,
        "volatile_status_offset":status_offset,"status_result":value.id,"join_inputs":live,
        "live_handler_proved":false,"provider_qualified":false,"control_closure_complete":false
    }))
}
