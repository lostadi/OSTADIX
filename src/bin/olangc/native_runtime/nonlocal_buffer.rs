//! A narrow, same-module data-flow check for linked recovery records.
//!
//! Check two local paths independently. One publishes a fixed allocation in a
//! pointer field before a returns_twice call. The other tests a pointer read
//! from a field with the same offset and passes the corresponding interior
//! address to a noreturn call. Matching offsets and C transports are necessary
//! for this pattern, but cannot identify a live frame or a provider. In
//! particular, the two state parameters may refer to different objects.
//!
//! Inputs are the independently verified module and its re-emitted frames.
//! Missing facts, extra instructions in either sequence and unsupported
//! forms produce no candidate. No result feeds symbol or artifact admission.

use super::Candidates;
use o_lang::ocore::{
    native_abi::{self, AbiPlan},
    native_ir::{
        Block, Function, Instruction, IntPredicate, NativeModule, Operand, Operation, Signature,
        SourceAbiWitness, Terminator, Type, ValueId,
    },
    native_nonlocal::{ArgumentOrigin, NativeNonlocalReport, NonlocalCallSiteProof},
    Target,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[path = "nonlocal_resume.rs"]
mod resume;
#[path = "nonlocal_rewind.rs"]
mod rewind;

struct Context<'a> {
    module: &'a NativeModule,
    target: Target,
    layouts: Vec<Option<(u64, u64)>>,
    names: BTreeMap<&'a str, usize>,
}

struct Call<'a> {
    index: usize,
    signature: &'a Signature,
    args: &'a [Operand],
    source: &'a SourceAbiWitness,
    plan: AbiPlan,
}

fn ptr(module: &NativeModule, ty: usize) -> bool {
    matches!(module.types[ty], Type::Pointer { address_space: 0 })
}

impl<'a> Context<'a> {
    // Require both raw effects and independently plan both sides of the
    // declared interface. The external implementation remains unknown.
    fn call(&self, caller: &'a Function, ins: &'a Instruction, save: bool) -> Option<Call<'a>> {
        let Operation::Call {
            callee: Operand::Symbol { name, .. },
            signature,
            args,
            control_effects,
        } = &ins.operation
        else {
            return None;
        };
        let index = *self.names.get(name.as_str())?;
        let declaration = &self.module.functions[index];
        let source = super::control_inventory::transfer_source(caller)?;
        let ordinary = |f: &Function| {
            f.signature.abi == "c"
                && !f.signature.variadic
                && f.signature.return_storage.is_none()
                && f.signature.argument_storage.is_empty()
                && f.intrinsic.is_none()
                && f.managed_method.is_none()
                && f.exception_handling.is_none()
                && f.call_target_constraints.is_empty()
        };
        if declaration.source_abi.as_ref()? != source
            || !ordinary(caller)
            || !ordinary(declaration)
            || caller.control_effects.returns_twice
            || (save && caller.control_effects.noreturn)
            || declaration.entry.is_some()
            || declaration.linkage != "external"
            || &declaration.signature != signature
            || declaration.control_effects != *control_effects
            || control_effects.returns_twice != save
            || control_effects.noreturn == save
        {
            return None;
        }
        let plan = native_abi::plan_call_from(
            self.module,
            self.target,
            caller,
            signature,
            &signature.params,
            &signature.param_attributes,
        )
        .ok()?;
        (plan == native_abi::plan_function(self.module, self.target, declaration).ok()?).then_some(
            Call {
                index,
                signature,
                args,
                source,
                plan,
            },
        )
    }

    fn gep(&self, ins: &Instruction, id: ValueId) -> Option<(ValueId, u64)> {
        let Operation::Gep {
            base: Operand::Value { id: base },
            offset: Operand::Int { ty, bits },
            inbounds: true,
        } = &ins.operation
        else {
            return None;
        };
        let result = ins.result?;
        let offset = bits.parse::<u64>().ok()?;
        (result.id == id
            && ptr(self.module, result.ty)
            && matches!(self.module.types[*ty], Type::Int { bits: 64 })
            && offset <= i64::MAX as u64)
            .then_some((*base, offset))
    }

    fn field(&self, f: &Function, ins: &Instruction, id: ValueId) -> Option<(usize, u64)> {
        let (base, offset) = self.gep(ins, id)?;
        let param = f
            .params
            .iter()
            .position(|v| v.id == base && ptr(self.module, v.ty))?;
        Some((param, offset))
    }
}

fn entry(f: &Function) -> Option<&Block> {
    let start = f.entry?;
    if f.blocks.iter().any(|b| reaches(&b.terminator, start)) {
        return None;
    }
    f.blocks.iter().find(|b| b.id == start)
}

fn read_pointer(module: &NativeModule, ins: &Instruction) -> Option<(ValueId, ValueId)> {
    let Operation::Load {
        pointer: Operand::Value { id },
        alignment: 8,
        volatile: false,
    } = ins.operation
    else {
        return None;
    };
    let result = ins.result?;
    ptr(module, result.ty).then_some((id, result.id))
}

fn stores(ins: &Instruction, location: ValueId, contents: ValueId) -> bool {
    matches!(ins.operation, Operation::Store {
        pointer: Operand::Value { id }, value: Operand::Value { id: source },
        alignment: 8, volatile: false,
    } if id == location && source == contents)
}

// Reject earlier escapes, including a second GEP of the same state slot
// through which the allocation could become its own previous link. Allow
// initialization of a byte inside the allocation beyond the link field.
fn unpublished(cx: &Context<'_>, prefix: &[Instruction], allocation: ValueId, size: u64) -> bool {
    prefix
        .iter()
        .enumerate()
        .all(|(i, ins)| match &ins.operation {
            Operation::Alloca { .. }
            | Operation::Gep { .. }
            | Operation::Load { .. }
            | Operation::Lifetime { end: false, .. } => true,
            Operation::Store {
                pointer: Operand::Value { id },
                value: Operand::Int { ty, .. },
                ..
            } if i > 0 && matches!(cx.module.types[*ty], Type::Int { bits: 8 }) => cx
                .gep(&prefix[i - 1], *id)
                .is_some_and(|(base, offset)| base == allocation && (8..size).contains(&offset)),
            _ => false,
        })
}

struct Publication<'a> {
    call: Call<'a>,
    slot: u64,
    offset: u64,
    size: u64,
    typed_status: Option<u64>,
    site: Value,
}

/// Independently locate the second and third fields of a linked record.
/// A pointer into the interior of the array, or into tail padding before
/// the status byte, is not the start of the saved environment. Keep the
/// actual provider's field checks separate from this source layout check.
fn record_offsets(cx: &Context<'_>, element: usize, alignment: u64) -> Option<(u64, u64)> {
    let Type::Struct {
        fields,
        packed: false,
    } = cx.module.types.get(element)?
    else {
        return None;
    };
    let [link, array, status] = fields.as_slice() else {
        return None;
    };
    let Type::Array {
        element: buffer,
        len: 1,
    } = cx.module.types.get(*array)?
    else {
        return None;
    };
    if !ptr(cx.module, *link)
        || !matches!(cx.module.types[*buffer], Type::Struct { packed: false, .. })
        || !matches!(cx.module.types[*status], Type::Int { bits: 8 })
    {
        return None;
    }
    let (_, required) = cx.layouts[element]?;
    let (link_size, _) = cx.layouts[*link]?;
    let (bytes, align) = cx.layouts[*array]?;
    if bytes == 0 || alignment < required {
        return None;
    }
    let start = link_size.checked_next_multiple_of(align)?;
    Some((start, start.checked_add(bytes)?))
}

fn publication<'a>(
    cx: &Context<'a>,
    index: usize,
    site: &NonlocalCallSiteProof,
) -> Option<Publication<'a>> {
    let f = &cx.module.functions[index];
    let block = entry(f)?;
    let [ArgumentOrigin::FixedOriginalAlloca {
        value,
        allocation,
        allocation_offset,
        ..
    }] = site.argument_origins.as_slice()
    else {
        return None;
    };
    let [prefix @ .., address, load, link, publish, interior] =
        block.instructions.get(..site.instruction)?
    else {
        return None;
    };
    let call = cx.call(f, block.instructions.get(site.instruction)?, true)?;
    let [Operand::Value { id }] = call.args else {
        return None;
    };
    let [pointer] = call.signature.params.as_slice() else {
        return None;
    };
    let (slot_id, previous) = read_pointer(cx.module, load)?;
    let (state, slot) = cx.field(f, address, slot_id)?;
    let root = prefix
        .iter()
        .find(|ins| ins.result.is_some_and(|v| v.id == *allocation))?;
    let Operation::Alloca {
        size,
        alignment,
        source_layout,
    } = root.operation
    else {
        return None;
    };
    // Older modules have byte-only evidence. Never fall back to that test
    // when a source type is present and disagrees with either field.
    let typed_status = if let Some(layout) = source_layout {
        let (start, status) = record_offsets(cx, layout.element, alignment)?;
        if layout.count != 1 || *allocation_offset != start {
            return None;
        }
        Some(status)
    } else {
        None
    };
    if !unpublished(cx, prefix, *allocation, size)
        || slot % 8 != 0
        || allocation_offset % 8 != 0
        || block.id != site.block
        || *id != *value
        || *allocation_offset < 8
        || *allocation_offset >= size
        || alignment < 8
        || !stores(link, *allocation, previous)
        || !stores(publish, slot_id, *allocation)
        || cx.gep(interior, *id)? != (*allocation, *allocation_offset)
        || !ptr(cx.module, *pointer)
        || !matches!(
            cx.module.types[call.signature.result],
            Type::Int { bits: 32 }
        )
        || call.index != site.callee_function_index
        || *call.signature != site.signature
        || serde_json::to_value(&call.plan).ok()? != site.abi_plan
    {
        return None;
    }
    let saved = json!({
        "function_index":index, "block":block.id, "state_parameter":state, "slot":slot_id,
        "previous":previous, "publish_instruction":site.instruction-2, "call_instruction":site.instruction,
        "callee_function_index":call.index, "origin":site.argument_origins[0], "allocation_bytes":size,
    });
    Some(Publication {
        call,
        slot,
        offset: *allocation_offset,
        size,
        typed_status,
        site: saved,
    })
}

fn reaches(term: &Terminator, dest: usize) -> bool {
    match term {
        Terminator::Jump { target } => *target == dest,
        Terminator::Branch {
            on_true, on_false, ..
        } => *on_true == dest || *on_false == dest,
        Terminator::Switch { default, cases, .. } => {
            *default == dest || cases.iter().any(|c| c.target == dest)
        }
        Terminator::IndirectBranch { destinations, .. } => destinations.contains(&dest),
        Terminator::Invoke { normal, unwind, .. } => *normal == dest || *unwind == dest,
        Terminator::Resume { .. } | Terminator::Return { .. } | Terminator::Unreachable => false,
    }
}

struct Terminal<'a> {
    call: Call<'a>,
    slot: u64,
    offset: u64,
    status: u64,
    site: Value,
}

fn terminal<'a>(cx: &Context<'a>, index: usize, f: &'a Function) -> Option<Terminal<'a>> {
    let guard = entry(f)?;
    let [address, load, check] = guard.instructions.as_slice() else {
        return None;
    };
    let (slot_id, loaded) = read_pointer(cx.module, load)?;
    let (state, slot) = cx.field(f, address, slot_id)?;
    let Operation::ICmp {
        predicate,
        lhs: Operand::Value { id },
        rhs: Operand::Null { ty },
    } = check.operation
    else {
        return None;
    };
    let Terminator::Branch {
        condition: Operand::Value { id: test },
        on_true,
        on_false,
    } = guard.terminator
    else {
        return None;
    };
    if id != loaded || !ptr(cx.module, ty) || test != check.result?.id || on_true == on_false {
        return None;
    }
    let dest = match predicate {
        IntPredicate::Eq => on_false,
        IntPredicate::Ne => on_true,
        _ => return None,
    };
    if dest == guard.id
        || f.blocks
            .iter()
            .any(|b| b.id != guard.id && reaches(&b.terminator, dest))
    {
        return None;
    }
    let block = f.blocks.iter().find(|b| b.id == dest)?;
    let [field, store, interior, stop] = block.instructions.as_slice() else {
        return None;
    };
    let Operation::Store {
        pointer: Operand::Value { id: addr },
        value: Operand::Value { id: status_value },
        volatile: true,
        alignment: 8,
    } = store.operation
    else {
        return None;
    };
    let (base, status) = cx.gep(field, addr)?;
    let call = cx.call(f, stop, false)?;
    let [Operand::Value { id: arg }, Operand::Int { ty: int, bits }] = call.args else {
        return None;
    };
    let (record, offset) = cx.gep(interior, *arg)?;
    let status_parameter = f.params.iter().position(|p| {
        p.id == status_value && matches!(cx.module.types[p.ty], Type::Int { bits: 8 })
    })?;
    if base != loaded
        || record != loaded
        || status <= offset
        || status % 8 != 0
        || !matches!(block.terminator, Terminator::Unreachable)
        || !matches!(cx.module.types[call.signature.result], Type::Void)
        || !matches!(cx.module.types[*int], Type::Int { bits: 32 })
        || bits.parse::<u32>().ok()? == 0
    {
        return None;
    }
    let observed = json!({
        "function_index":index, "guard_block":guard.id, "state_parameter":state,
        "slot":slot_id, "load_instruction":1, "loaded":loaded, "block":dest,
        "status_parameter":status_parameter, "status_offset":status, "call_instruction":3,
        "argument":arg, "callee_function_index":call.index, "integer_bits":bits
    });
    Some(Terminal {
        call,
        slot,
        offset,
        status,
        site: observed,
    })
}

pub(super) fn candidates(
    module: &NativeModule,
    target: Target,
    report: &NativeNonlocalReport,
) -> Candidates {
    if report.functions.is_empty() {
        return Default::default();
    }
    let Ok(layouts) = o_lang::ocore::native_verify::type_layouts(module) else {
        return Default::default();
    };
    let cx = Context {
        module,
        layouts,
        target,
        names: module
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| (f.name.as_str(), i))
            .collect(),
    };
    let mut resumes = Vec::new();
    let mut stores = BTreeMap::<_, Vec<_>>::new();
    for frame in &report.functions {
        for site in &frame.call_sites {
            if let Some(p) = publication(&cx, frame.function_index, site) {
                let owner = resume::inspect(&cx, frame, site, &p).map(|flow| {
                    resumes.push(flow);
                    frame.function_index
                });
                stores
                    .entry((p.slot, p.offset))
                    .or_default()
                    .push((p, owner));
            }
        }
    }
    let mut out = Vec::new();
    let mut pairs = BTreeMap::<_, Vec<_>>::new();
    if !stores.is_empty() {
        for (index, f) in module.functions.iter().enumerate() {
            let Some(t) = terminal(&cx, index, f) else {
                continue;
            };
            for (p, owner) in stores.get(&(t.slot, t.offset)).into_iter().flatten() {
                if t.status < p.size
                    && p.typed_status.is_none_or(|status| t.status == status)
                    && p.call.source == t.call.source
                    && t.call.signature.params
                        == [p.call.signature.params[0], p.call.signature.result]
                    && t.call.signature.param_attributes.get(1)
                        == Some(&p.call.signature.result_attributes)
                    && p.call.plan.args.len() == 1
                    && t.call.plan.args.len() == 2
                    && p.call.plan.args[0] == t.call.plan.args[0]
                {
                    if let Some(owner) = owner {
                        pairs.entry((index, t.slot)).or_default().push(*owner);
                    }
                    out.push(json!({
                        "state_field_offset":p.slot, "publication":p.site, "terminal":t.site,
                        "buffer_transport":p.call.plan.args[0], "live_handler_proved":false,
                        "provider_qualified":false
                    }));
                }
            }
        }
    }
    let mut rewinds = Vec::new();
    if !pairs.is_empty() {
        for (index, f) in module.functions.iter().enumerate() {
            if let Some(rows) = rewind::inspect(&cx, index, f, &pairs) {
                rewinds.extend(rows);
            }
        }
    }
    Candidates {
        buffers: out,
        resumes,
        rewinds,
    }
}

#[cfg(test)]
#[path = "nonlocal_buffer_tests.rs"]
mod tests;
