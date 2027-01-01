//! A conditional walk to the oldest linked recovery record. A nonempty
//! finite chain of live records is a precondition for this interpretation.
//! Match the two null bypasses and the loop's current node at publication.
//! Neither the lifetime of a saved frame nor the external transfer is proved.
use super::*;
use o_lang::ocore::native_ir::{BlockId, Visibility};

// Return the loaded value, null successor and non-null successor.
fn guarded_load(
    cx: &Context<'_>,
    code: &[Instruction],
    end: &Terminator,
    pointer: ValueId,
) -> Option<(ValueId, BlockId, BlockId)> {
    let [load, test] = code else { return None };
    let (base, value) = read_pointer(cx.module, load)?;
    let Operation::ICmp {
        predicate,
        lhs: Operand::Value { id },
        rhs: Operand::Null { ty },
    } = test.operation
    else {
        return None;
    };
    let Terminator::Branch {
        condition: Operand::Value { id: flag },
        on_true,
        on_false,
    } = *end
    else {
        return None;
    };
    if base != pointer
        || id != value
        || !ptr(cx.module, ty)
        || flag != test.result?.id
        || on_true == on_false
    {
        return None;
    }
    match predicate {
        IntPredicate::Eq => Some((value, on_true, on_false)),
        IntPredicate::Ne => Some((value, on_false, on_true)),
        _ => None,
    }
}

// Both paths must forward the state's identity and the status unchanged.
// Require a non-interposable definition and compare the actual C transports.
fn forward(cx: &Context<'_>, f: &Function, block: &Block) -> Option<usize> {
    let [call] = block.instructions.as_slice() else {
        return None;
    };
    let Operation::Call {
        callee: Operand::Symbol { name, .. },
        signature,
        args,
        control_effects,
    } = &call.operation
    else {
        return None;
    };
    let index = *cx.names.get(name.as_str())?;
    let dest = &cx.module.functions[index];
    let local = matches!(dest.linkage.as_str(), "internal" | "private")
        || (dest.linkage == "external" && dest.visibility == Visibility::Hidden);
    if !local
        || dest.comdat.is_some()
        || !matches!(block.terminator, Terminator::Unreachable)
        || f.intrinsic.is_some()
        || f.managed_method.is_some()
        || f.exception_handling.is_some()
        || !f.call_target_constraints.is_empty()
        || !control_effects.noreturn
        || control_effects.returns_twice
        || *control_effects != dest.control_effects
        || *control_effects != f.control_effects
        || *signature != dest.signature
        || *signature != f.signature
        || f.source_abi != dest.source_abi
        || !matches!(cx.module.types[signature.result], Type::Void)
        || args.len() != f.params.len()
        || !args
            .iter()
            .zip(&f.params)
            .all(|(arg, p)| matches!(arg, Operand::Value{id} if *id == p.id))
    {
        return None;
    }
    let transport = native_abi::plan_call_from(
        cx.module,
        cx.target,
        f,
        signature,
        &signature.params,
        &signature.param_attributes,
    )
    .ok()?;
    (transport == native_abi::plan_function(cx.module, cx.target, dest).ok()?).then_some(index)
}

pub(super) fn inspect(
    cx: &Context<'_>,
    index: usize,
    f: &Function,
    // Only typed publications with checked post-save flow and a matching terminal.
    pairs: &BTreeMap<(usize, u64), Vec<usize>>,
) -> Option<Vec<Value>> {
    if f.blocks.len() != 5 || f.params.len() != 2 {
        return None;
    }
    let block = |id| f.blocks.iter().find(|b| b.id == id);
    let start = entry(f)?;
    let (address, rest) = start.instructions.split_first()?;
    let slot = address.result?.id;
    let (state, offset) = cx.field(f, address, slot)?;
    let (head, exit, first) = guarded_load(cx, rest, &start.terminator, slot)?;
    let terminal = forward(cx, f, block(exit)?)?;
    let owners = pairs.get(&(terminal, offset))?;
    let first = block(first)?;
    let (previous, bypass, walk) = guarded_load(cx, &first.instructions, &first.terminator, head)?;
    let walk = block(walk)?;
    let (phi, rest) = walk.instructions.split_first()?;
    let Operation::Phi { incoming } = &phi.operation else {
        return None;
    };
    let current = phi.result?.id;
    let (next, write, back) = guarded_load(cx, rest, &walk.terminator, current)?;
    let edge = |pred, value| {
        incoming
            .iter()
            .any(|i| i.block == pred && matches!(i.value, Operand::Value{id} if id == value))
    };
    let write = block(write)?;
    let [store] = write.instructions.as_slice() else {
        return None;
    };
    if bypass != exit
        || back != walk.id
        || incoming.len() != 2
        || !edge(first.id, previous)
        || !edge(walk.id, next)
        || !stores(store, slot, current)
        || !matches!(write.terminator, Terminator::Jump{target} if target == exit)
    {
        return None;
    }
    Some(owners.iter().map(|owner| json!({
        "schema":"ocore-nonlocal-rewind-v1","function_index":index,
        "publication_function_index":owner,"terminal_function_index":terminal,
        "state_parameter":state,"status_parameter":1-state,"link_offset":offset,"previous_offset":0,
        "entry_block":start.id,"slot":slot,"head":head,"first_block":first.id,"first_previous":previous,
        "loop_block":walk.id,"current":current,"next":next,"store_block":write.id,"forward_block":exit,
        "live_handler_proved":false,"provider_qualified":false,"control_closure_complete":false
    })).collect())
}
