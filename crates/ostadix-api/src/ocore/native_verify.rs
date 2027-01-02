//! Verification of the self-contained foreign-native import boundary.
//!
//! This verifier checks every declaration and definition, including dead
//! blocks. It deliberately does not interpret LLVM poison flags as `.oc`
//! arithmetic rules. Under `LlvmDefinedBehaviorV1` those flags may be refined
//! to bits, but must never become optimizer assumptions or eager traps.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use super::native_ir::*;
use super::Diagnostic;

type Result<T> = std::result::Result<T, Diagnostic>;

#[cfg(test)]
#[path = "native_atomic_verify_tests.rs"]
mod atomic_tests;

#[cfg(test)]
#[path = "native_minmax_verify_tests.rs"]
mod minmax_tests;

#[cfg(test)]
#[path = "native_integer_unary_verify_tests.rs"]
mod integer_unary_tests;

fn fail(context: &str, message: impl std::fmt::Display) -> Diagnostic {
    error_diagnostic(format!("{context}: {message}"))
}

/// Debug provenance cannot introduce execution or assert native debugger fidelity.
/// Its source ranges must still describe the complete current native module;
/// transformations must preserve or explicitly remap these owned anchors.
fn debug_metadata_source(module: &NativeModule) -> Result<()> {
    let Some(source) = &module.provenance.debug_metadata_source else {
        return Ok(());
    };
    let context = "debug metadata source";
    if source.schema != "ocore.llvm-debug-source/v1"
        || source.source_debug_fidelity
        || (source.assignment_tracking.is_none()
            && source.assignment_attachments.is_empty()
            && source.records.is_empty())
        || source.functions.len() != module.functions.len()
    {
        return Err(fail(
            context,
            "unsupported schema/fidelity or incomplete source inventory",
        ));
    }
    let mut sites = BTreeMap::new();
    let mut rank = 0usize;
    for (original, function) in source.functions.iter().zip(&module.functions) {
        if original.function != function.name || original.blocks.len() != function.blocks.len() {
            return Err(fail(
                context,
                "source function/block inventory differs from native module",
            ));
        }
        for (original_block, block) in original.blocks.iter().zip(&function.blocks) {
            if original_block.block != block.id || original_block.instructions.is_empty() {
                return Err(fail(context, "missing source block or terminator"));
            }
            let mut end = 0usize;
            let last = original_block.instructions.len() - 1;
            for (index, instruction) in original_block.instructions.iter().enumerate() {
                let next = instruction
                    .instruction
                    .checked_add(instruction.instruction_count)
                    .ok_or_else(|| fail(context, "source instruction range overflow"))?;
                if instruction.instruction != end || next > block.instructions.len() {
                    return Err(fail(
                        context,
                        "source ranges must partition native instructions",
                    ));
                }
                let terminal = match &block.terminator {
                    Terminator::Return { .. } => 1,
                    Terminator::Jump { .. } | Terminator::Branch { .. } => 2,
                    Terminator::Switch { .. } => 3,
                    Terminator::IndirectBranch { .. } => 4,
                    Terminator::Invoke { .. } => 5,
                    Terminator::Unreachable => 7,
                    Terminator::Resume { .. } => 58,
                };
                if index == last {
                    if instruction.opcode != terminal
                        || instruction.instruction_count != 0
                        || next != block.instructions.len()
                    {
                        return Err(fail(
                            context,
                            "source terminator does not match native terminator",
                        ));
                    }
                } else if instruction.instruction_count == 0
                    || !matches!(instruction.opcode,
                    8..=46 | 50 | 51 | 53..=57 | 59 | 66 | 68)
                {
                    return Err(fail(context, "unsupported executable source opcode"));
                }
                if let Some(intrinsic) = &instruction.intrinsic {
                    // This is a declared source witness, not a second proof of
                    // each intrinsic's lowered arithmetic graph. Any retained
                    // call must nevertheless retain that exact intrinsic.
                    let calls_match = block.instructions[instruction.instruction..next]
                        .iter()
                        .all(|row| {
                            !matches!(&row.operation, Operation::Call { callee, .. }
                            if !matches!(callee, Operand::Symbol { name, .. } if name == intrinsic))
                        });
                    if !calls_match
                        || instruction.opcode != 45
                        || !module.functions.iter().any(|candidate| {
                            candidate.name == *intrinsic
                                && candidate.intrinsic.as_ref() == Some(intrinsic)
                                && candidate.blocks.is_empty()
                        })
                    {
                        return Err(fail(
                            context,
                            "intrinsic source row has no matching owned declaration",
                        ));
                    }
                }
                let site = LlvmDebugSite {
                    function: function.name.clone(),
                    block: block.id,
                    source_instruction: index,
                };
                if sites.insert(site, (rank, instruction, block)).is_some() {
                    return Err(fail(context, "duplicate source instruction identity"));
                }
                rank += 1;
                end = next;
            }
        }
    }
    let mut ids = BTreeSet::new();
    let mut attachment_sites = BTreeSet::new();
    let mut previous_attachment_rank = None;
    for attachment in &source.assignment_attachments {
        let Some((rank, instruction, block)) = sites.get(&attachment.site) else {
            return Err(fail(
                context,
                "DIAssignID attachment has no owned source instruction",
            ));
        };
        if !attachment_sites.insert(&attachment.site)
            || previous_attachment_rank.is_some_and(|previous| previous >= *rank)
            || attachment.id >= source.assignment_id_count
            || (!ids.contains(&attachment.id) && attachment.id != ids.len())
        {
            return Err(fail(
                context,
                "duplicate, unordered or noncanonical DIAssignID identity",
            ));
        }
        let end = instruction.instruction + instruction.instruction_count;
        let range = &block.instructions[instruction.instruction..end];
        let owner = match instruction.opcode {
            26 => matches!(
                range,
                [Instruction {
                    operation: Operation::Alloca { .. },
                    ..
                }]
            ),
            28 => matches!(
                range,
                [Instruction {
                    operation: Operation::Store { .. } | Operation::AtomicStore { .. },
                    ..
                }]
            ),
            45 => instruction.intrinsic.is_some(),
            _ => false,
        };
        if !owner {
            return Err(fail(
                context,
                "DIAssignID requires a retained alloca/store or owned intrinsic source",
            ));
        }
        ids.insert(attachment.id);
        previous_attachment_rank = Some(*rank);
    }
    if ids.len() != source.assignment_id_count {
        return Err(fail(
            context,
            "DIAssignID attachment inventory contains unused identities",
        ));
    }
    let mut previous_record = None;
    for record in &source.records {
        let Some((rank, _, _)) = sites.get(&record.site) else {
            return Err(fail(context, "debug record has no owned source anchor"));
        };
        let expected = match previous_record {
            Some((previous, ordinal)) if previous == *rank => ordinal + 1,
            Some((previous, _)) if previous > *rank => {
                return Err(fail(context, "debug record source anchors are unordered"));
            }
            _ => 0,
        };
        if record.ordinal != expected {
            return Err(fail(
                context,
                "debug record ordinals are not contiguous at their source anchor",
            ));
        }
        previous_record = Some((*rank, record.ordinal));
    }
    Ok(())
}

fn alignment(value: u64, allow_zero: bool, context: &str) -> Result<()> {
    if (value == 0 && allow_zero) || (value.is_power_of_two() && value <= (1_u64 << 32)) {
        Ok(())
    } else {
        Err(fail(
            context,
            "alignment must be a power of two, at most 2^32 bytes",
        ))
    }
}

fn align_up(value: u64, align: u64, context: &str) -> Result<u64> {
    value
        .checked_add(align - 1)
        .map(|n| n & !(align - 1))
        .ok_or_else(|| fail(context, "type layout overflows u64"))
}

#[derive(Clone, Copy, Debug)]
struct Layout {
    size: u64,
    align: u64,
}

/// LLVM allocation size, including scalar/aggregate tail padding.
pub fn type_size(module: &NativeModule, ty: TypeId) -> Result<u64> {
    let layouts = layouts(module)?;
    layouts
        .get(ty)
        .and_then(|x| *x)
        .map(|x| x.size)
        .ok_or_else(|| fail("type_size", format!("type {ty} is missing or unsized")))
}

/// LLVM ABI alignment. Preferred alignment is not an allocation-size rule.
pub fn type_alignment(module: &NativeModule, ty: TypeId) -> Result<u64> {
    let layouts = layouts(module)?;
    layouts
        .get(ty)
        .and_then(|x| *x)
        .map(|x| x.align)
        .ok_or_else(|| fail("type_alignment", format!("type {ty} is missing or unsized")))
}

/// Original allocation size and ABI alignment, computed once for a module.
/// Missing entries are unsized void/metadata/opaque/function types; no layout is inferred.
pub fn type_layouts(module: &NativeModule) -> Result<Vec<Option<(u64, u64)>>> {
    Ok(layouts(module)?
        .into_iter()
        .map(|layout| layout.map(|value| (value.size, value.align)))
        .collect())
}

/// Fixed-vector source layout, distinct from private SSA spill storage.
/// LLVM22.1.6 DataLayout.cpp getAlignment and DataLayout.h getTypeStoreSize:
/// lanes pack significant bits; exact v-width ABI entries override natural
/// power-of-two store alignment. Allocation includes only ABI tail padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedVectorLayout {
    pub element: TypeId,
    pub len: u64,
    pub lane_bits: u16,
    pub bit_width: u64,
    pub store_size: u64,
    pub allocation_size: u64,
    pub abi_alignment: u64,
}

pub fn fixed_vector_layout(module: &NativeModule, ty: TypeId) -> Result<FixedVectorLayout> {
    fixed_vector_layout_with_data(module, ty, &DataLayout::parse(module)?)
}

// Layout support does not admit floating or pointer lanes to general vector
// operations, ABI positions, nested storage, globals or literal initializers.
fn transport_vector(module: &NativeModule, ty: TypeId) -> bool {
    matches!(module.types.get(ty), Some(Type::Vector { element, .. })
        if matches!(module.types.get(*element), Some(Type::Float { .. } | Type::Pointer { .. })))
}

fn fixed_vector_layout_with_data(
    module: &NativeModule,
    ty: TypeId,
    data: &DataLayout,
) -> Result<FixedVectorLayout> {
    let context = "fixed vector layout";
    let Some(Type::Vector { element, len }) = module.types.get(ty) else {
        return Err(fail(context, "fixed vector type required"));
    };
    if !module.target.little_endian {
        return Err(fail(
            context,
            "fixed vectors require a supported little-endian memory profile",
        ));
    }
    let lane_bits = match module.types.get(*element) {
        Some(Type::Int { bits: bits @ (1 | 8 | 16 | 32 | 64) }) => *bits,
        Some(Type::Float { bits: bits @ (32 | 64) }) => *bits,
        Some(Type::Pointer { address_space: 0 }) if integral_default_pointer_profile(module, data) => 64,
        _ => return Err(fail(context, "fixed vector elements require integer i1/i8/i16/i32/i64, f32/f64 or integral AS0 64-bit pointers")),
    };
    if *len == 0 {
        return Err(fail(context, "fixed vector lane count must be nonzero"));
    }
    let bit_width = len
        .checked_mul(u64::from(lane_bits))
        .ok_or_else(|| fail(context, "vector significant bit width overflows u64"))?;
    let store_size = bit_width.div_ceil(8);
    let abi_alignment = match data.vectors.get(&bit_width) {
        Some(value) => *value,
        None => store_size
            .checked_next_power_of_two()
            .ok_or_else(|| fail(context, "natural vector ABI alignment overflows u64"))?,
    };
    let allocation_size = align_up(store_size, abi_alignment, context)?;
    Ok(FixedVectorLayout {
        element: *element,
        len: *len,
        lane_bits,
        bit_width,
        store_size,
        allocation_size,
        abi_alignment,
    })
}

/// Select a source struct/array element without flattening or changing TypeIds.
/// Each index must select an existing child, and the path must be nonempty.
pub fn aggregate_element_type(
    module: &NativeModule,
    mut ty: TypeId,
    indices: &[u64],
) -> Result<TypeId> {
    if indices.is_empty() {
        return Err(fail("aggregate path", "aggregate indices must be nonempty"));
    }
    for index in indices {
        let value = module
            .types
            .get(ty)
            .ok_or_else(|| fail("aggregate path", format!("type {ty} is out of bounds")))?;
        ty = match value {
            Type::Struct { fields, .. } => {
                let index = usize::try_from(*index)
                    .ok()
                    .filter(|index| *index < fields.len())
                    .ok_or_else(|| fail("aggregate path", "struct index is out of bounds"))?;
                fields[index]
            }
            Type::Array { element, len } if index < len => *element,
            Type::Array { .. } => {
                return Err(fail("aggregate path", "array index is out of bounds"));
            }
            _ => return Err(fail("aggregate path", "index requires a struct or array")),
        };
    }
    if ty >= module.types.len() {
        return Err(fail(
            "aggregate path",
            format!("type {ty} is out of bounds"),
        ));
    }
    Ok(ty)
}

/// Source scalar or opaque fixed-vector leaves with DataLayout byte offsets.
/// A vector remains ONE typed leaf, including inside nested aggregates. Its
/// lanes have packed BIT offsets exposed by fixed_vector_layout, never forged
/// per-i1 byte offsets. Emitters must reserve the full vector spill span.
/// Allocation strides include tail padding; padding is never an SSA leaf.
/// Empty aggregates have no leaves. Generic floating-point leaves are retained
/// here even when a native execution profile cannot lower them yet.
pub fn value_leaf_layout(module: &NativeModule, ty: TypeId) -> Result<Vec<(TypeId, u64)>> {
    value_leaf_layout_with_layouts(module, ty, &layouts(module)?)
}

/// Batch form for a native emitter's per-module value-layout cache. The type
/// allocation map is computed once and repeated requested TypeIds are reused.
/// Sized child types are included; an empty array does not instantiate its
/// element value. Void/metadata/function requests do not denote SSA storage and are
/// omitted rather than forcing a fictitious scalar leaf.
pub fn value_leaf_layouts(
    module: &NativeModule,
    types: &[TypeId],
) -> Result<BTreeMap<TypeId, Vec<(TypeId, u64)>>> {
    let layouts = layouts(module)?;
    let mut values = BTreeMap::new();
    let mut pending = types.to_vec();
    let mut seen = HashSet::new();
    while let Some(ty) = pending.pop() {
        if !seen.insert(ty) {
            continue;
        }
        let value = module
            .types
            .get(ty)
            .ok_or_else(|| fail("value leaf layouts", format!("type {ty} is out of bounds")))?;
        match value {
            Type::Void | Type::Metadata {} | Type::OpaqueStruct { .. } | Type::Function { .. } => {
                continue
            }
            Type::Struct { fields, .. } => pending.extend(fields),
            Type::Array { element, len } if *len != 0 => pending.push(*element),
            _ => {}
        }
        values.insert(ty, value_leaf_layout_with_layouts(module, ty, &layouts)?);
    }
    Ok(values)
}

fn value_leaf_layout_with_layouts(
    module: &NativeModule,
    ty: TypeId,
    layouts: &[Option<Layout>],
) -> Result<Vec<(TypeId, u64)>> {
    enum Pending {
        Value(TypeId, u64),
        Array {
            element: TypeId,
            index: u64,
            len: u64,
            base: u64,
            stride: u64,
        },
        Struct {
            ty: TypeId,
            index: usize,
            base: u64,
            offset: u64,
        },
    }
    let context = "value leaf layout";
    let sized = |id: TypeId| {
        layouts
            .get(id)
            .and_then(|layout| *layout)
            .ok_or_else(|| fail(context, format!("type {id} is missing or unsized")))
    };
    sized(ty)?;
    let mut pending = vec![Pending::Value(ty, 0)];
    let mut leaves = Vec::new();
    while let Some(item) = pending.pop() {
        match item {
            Pending::Value(ty, base) => {
                if sized(ty)?.size == 0 {
                    continue;
                }
                match &module.types[ty] {
                    Type::Int { .. }
                    | Type::Float { .. }
                    | Type::Pointer { .. }
                    | Type::Vector { .. } => {
                        leaves.try_reserve(1).map_err(|error| {
                            fail(context, format!("scalar leaf allocation failed: {error}"))
                        })?;
                        leaves.push((ty, base));
                    }
                    Type::Array { element, len } => pending.push(Pending::Array {
                        element: *element,
                        index: 0,
                        len: *len,
                        base,
                        stride: sized(*element)?.size,
                    }),
                    Type::Struct { .. } => pending.push(Pending::Struct {
                        ty,
                        index: 0,
                        base,
                        offset: 0,
                    }),
                    Type::Void
                    | Type::Metadata {}
                    | Type::OpaqueStruct { .. }
                    | Type::Function { .. } => unreachable!(),
                }
            }
            Pending::Array {
                element,
                index,
                len,
                base,
                stride,
            } => {
                if index < len {
                    let offset = index
                        .checked_mul(stride)
                        .and_then(|offset| base.checked_add(offset))
                        .ok_or_else(|| fail(context, "array leaf offset overflows u64"))?;
                    pending.push(Pending::Array {
                        element,
                        index: index + 1,
                        len,
                        base,
                        stride,
                    });
                    pending.push(Pending::Value(element, offset));
                }
            }
            Pending::Struct {
                ty,
                index,
                base,
                offset,
            } => {
                let Type::Struct { fields, packed } = &module.types[ty] else {
                    unreachable!()
                };
                if let Some(field) = fields.get(index) {
                    let field_layout = sized(*field)?;
                    let offset = align_up(
                        offset,
                        if *packed { 1 } else { field_layout.align },
                        context,
                    )?;
                    let field_base = base
                        .checked_add(offset)
                        .ok_or_else(|| fail(context, "struct leaf offset overflows u64"))?;
                    let next = offset
                        .checked_add(field_layout.size)
                        .ok_or_else(|| fail(context, "struct field extent overflows u64"))?;
                    pending.push(Pending::Struct {
                        ty,
                        index: index + 1,
                        base,
                        offset: next,
                    });
                    pending.push(Pending::Value(*field, field_base));
                }
            }
        }
    }
    Ok(leaves)
}

struct DataLayout {
    ints: BTreeMap<u64, u64>,
    floats: BTreeMap<u64, u64>,
    vectors: BTreeMap<u64, u64>,
    pointers: BTreeMap<u32, Layout>,
    pointer_indices: BTreeMap<u32, u64>,
    non_integral: BTreeSet<u32>,
    default_spaces: [u32; 3],
    aggregate_align: u64,
}

impl DataLayout {
    fn parse(module: &NativeModule) -> Result<Self> {
        let context = "target.data_layout";
        if module.target.triple.trim().is_empty() || module.target.data_layout.is_empty() {
            return Err(fail(
                context,
                "target triple and DataLayout must be present",
            ));
        }
        let pointer_bits = u64::from(module.target.pointer_bits);
        if pointer_bits == 0 || pointer_bits % 8 != 0 {
            return Err(fail(context, "pointer_bits must be a nonzero byte width"));
        }
        let mut dl = Self {
            // LLVM 21's default ABI alignments; i64 defaults to four bytes.
            ints: [(1, 1), (8, 1), (16, 2), (32, 4), (64, 4)].into(),
            floats: [(16, 2), (32, 4), (64, 8), (128, 16)].into(),
            vectors: [(64, 8), (128, 16)].into(),
            pointers: [(0, Layout { size: 8, align: 8 })].into(),
            pointer_indices: [(0, 64)].into(),
            non_integral: BTreeSet::new(),
            default_spaces: [0; 3],
            aggregate_align: 1,
        };
        let mut endian = None;
        for token in module.target.data_layout.split('-') {
            if token.is_empty() {
                return Err(fail(context, "empty DataLayout component"));
            }
            if token == "e" || token == "E" {
                if endian.replace(token == "e").is_some() {
                    return Err(fail(context, "duplicate endianness component"));
                }
                continue;
            }
            let parts: Vec<&str> = token.split(':').collect();
            let number = |s: &str| -> Result<u64> {
                s.parse()
                    .map_err(|_| fail(context, format!("invalid numeric component {token:?}")))
            };
            let bits_align = |s: &str, zero: bool| -> Result<u64> {
                let bits = number(s)?;
                if bits == 0 && zero {
                    return Ok(1);
                }
                if bits == 0 || bits % 8 != 0 || !(bits / 8).is_power_of_two() || bits >= (1 << 16)
                {
                    return Err(fail(
                        context,
                        format!("invalid alignment component {token:?}"),
                    ));
                }
                Ok(bits / 8)
            };
            match token.as_bytes()[0] {
                b'i' | b'f' | b'v' => {
                    if !(2..=3).contains(&parts.len()) {
                        return Err(fail(context, format!("malformed component {token:?}")));
                    }
                    let bits = number(&parts[0][1..])?;
                    if bits == 0 || bits >= (1 << 24) {
                        return Err(fail(context, "primitive width is out of range"));
                    }
                    let abi = bits_align(parts[1], false)?;
                    if parts.len() == 3 && bits_align(parts[2], false)? < abi {
                        return Err(fail(
                            context,
                            "preferred alignment is smaller than ABI alignment",
                        ));
                    }
                    if token.starts_with('i') {
                        if bits == 8 && abi != 1 {
                            return Err(fail(context, "i8 must be byte aligned"));
                        }
                        dl.ints.insert(bits, abi);
                    } else if token.starts_with('f') {
                        dl.floats.insert(bits, abi);
                    } else {
                        dl.vectors.insert(bits, abi);
                    }
                }
                b'p' => {
                    if !(3..=5).contains(&parts.len()) {
                        return Err(fail(
                            context,
                            format!("malformed pointer component {token:?}"),
                        ));
                    }
                    let space = if parts[0].len() == 1 {
                        0
                    } else {
                        number(&parts[0][1..])?
                    };
                    if space >= (1 << 24) {
                        return Err(fail(context, "pointer address space is out of range"));
                    }
                    let bits = number(parts[1])?;
                    if bits == 0 || bits % 8 != 0 || bits >= (1 << 24) {
                        return Err(fail(context, "pointer width is invalid"));
                    }
                    let abi = bits_align(parts[2], false)?;
                    if parts.len() >= 4 && bits_align(parts[3], false)? < abi {
                        return Err(fail(
                            context,
                            "pointer preferred alignment is smaller than ABI alignment",
                        ));
                    }
                    let index = if parts.len() == 5 {
                        let index = number(parts[4])?;
                        if index == 0 || index > bits {
                            return Err(fail(context, "pointer index width is invalid"));
                        }
                        index
                    } else {
                        bits
                    };
                    dl.pointer_indices.insert(space as u32, index);
                    dl.pointers.insert(
                        space as u32,
                        Layout {
                            size: bits / 8,
                            align: abi,
                        },
                    );
                }
                b'a' => {
                    if !(2..=3).contains(&parts.len())
                        || (!parts[0][1..].is_empty() && number(&parts[0][1..])? != 0)
                    {
                        return Err(fail(
                            context,
                            format!("malformed aggregate component {token:?}"),
                        ));
                    }
                    dl.aggregate_align = bits_align(parts[1], true)?;
                    if parts.len() == 3 && bits_align(parts[2], false)? < dl.aggregate_align {
                        return Err(fail(
                            context,
                            "aggregate preferred alignment is smaller than ABI alignment",
                        ));
                    }
                }
                // These components do not change the sizes of schema types.
                b'm' if parts.len() == 2
                    && ["e", "o", "m", "w", "x", "a", "l"].contains(&parts[1]) => {}
                b'n' if parts[0] == "ni" && parts.len() > 1 => {
                    for s in &parts[1..] {
                        let space = number(s)?;
                        if space == 0 || space >= (1 << 24) {
                            return Err(fail(context, "invalid non-integral address space"));
                        }
                        dl.non_integral.insert(space as u32);
                    }
                }
                b'n' => {
                    for (i, s) in parts.iter().enumerate() {
                        if number(if i == 0 { &s[1..] } else { s })? == 0 {
                            return Err(fail(context, "invalid native integer width"));
                        }
                    }
                }
                b'S' => {
                    bits_align(&token[1..], false)?;
                }
                b'A' | b'P' | b'G' => {
                    let space = number(&token[1..])?;
                    if space >= (1 << 24) {
                        return Err(fail(context, "address space is out of range"));
                    }
                    let slot = match token.as_bytes()[0] {
                        b'A' => 0,
                        b'P' => 1,
                        _ => 2,
                    };
                    dl.default_spaces[slot] = space as u32;
                }
                b'F' if token.starts_with("Fi") || token.starts_with("Fn") => {
                    bits_align(&token[2..], false)?;
                }
                _ => {
                    return Err(fail(
                        context,
                        format!("unsupported DataLayout component {token:?}"),
                    ));
                }
            }
        }
        if endian != Some(module.target.little_endian) {
            return Err(fail(
                context,
                "endianness does not match target.little_endian",
            ));
        }
        if dl.pointers[&0].size * 8 != pointer_bits {
            return Err(fail(
                context,
                "default pointer width does not match target.pointer_bits",
            ));
        }
        Ok(dl)
    }

    fn primitive(&self, ty: &Type, context: &str) -> Result<Option<Layout>> {
        let (bytes, align) = match ty {
            Type::Void | Type::Metadata {} | Type::OpaqueStruct { .. } | Type::Function { .. } => {
                return Ok(None)
            }
            Type::Int { bits } => {
                if *bits == 0 {
                    return Err(fail(context, "zero-width integer"));
                }
                let width = u64::from(*bits);
                let align = self
                    .ints
                    .range(width..)
                    .next()
                    .or_else(|| self.ints.last_key_value())
                    .unwrap()
                    .1;
                (width.div_ceil(8), *align)
            }
            Type::Float { bits } => {
                if ![16, 32, 64, 80, 128].contains(bits) {
                    return Err(fail(context, "invalid floating-point width"));
                }
                let bytes = u64::from(*bits).div_ceil(8);
                (
                    bytes,
                    self.floats
                        .get(&u64::from(*bits))
                        .copied()
                        .unwrap_or(bytes.next_power_of_two()),
                )
            }
            Type::Pointer { address_space } => {
                if *address_space >= (1 << 24) {
                    return Err(fail(context, "pointer address space is out of range"));
                }
                let p = self
                    .pointers
                    .get(address_space)
                    .unwrap_or(&self.pointers[&0]);
                return Ok(Some(Layout {
                    size: align_up(p.size, p.align, context)?,
                    align: p.align,
                }));
            }
            Type::Array { .. } | Type::Struct { .. } | Type::Vector { .. } => return Ok(None),
        };
        Ok(Some(Layout {
            size: align_up(bytes, align, context)?,
            align,
        }))
    }
}

fn integral_default_pointer_profile(module: &NativeModule, dl: &DataLayout) -> bool {
    module.target.pointer_bits == 64
        && module.target.little_endian
        && dl.pointers[&0].size == 8
        && dl.pointer_indices[&0] == 64
        && dl.non_integral.is_empty()
        && dl.default_spaces == [0; 3]
}

// Layout-only entry for ABI proofs, intentionally not verify()/audit_module().
pub(super) fn integral_default_64_pointer_profile(module: &NativeModule) -> Result<bool> {
    Ok(integral_default_pointer_profile(
        module,
        &DataLayout::parse(module)?,
    ))
}

fn layouts(module: &NativeModule) -> Result<Vec<Option<Layout>>> {
    let dl = DataLayout::parse(module)?;
    let mut output: Vec<Option<Layout>> = vec![None; module.types.len()];
    let mut state = vec![0_u8; module.types.len()];
    for root in 0..module.types.len() {
        if state[root] == 2 {
            continue;
        }
        let mut pending = vec![(root, false)];
        while let Some((id, finish)) = pending.pop() {
            let context = format!("types[{id}]");
            let ty = module
                .types
                .get(id)
                .ok_or_else(|| fail(&context, "type reference is out of bounds"))?;
            if finish {
                let value = match ty {
                    Type::Array { element, len } => {
                        let e = output[*element]
                            .ok_or_else(|| fail(&context, "array element is unsized"))?;
                        Layout {
                            size: e
                                .size
                                .checked_mul(*len)
                                .ok_or_else(|| fail(&context, "array layout overflows u64"))?,
                            align: e.align,
                        }
                    }
                    Type::Struct { fields, packed } => {
                        let mut offset = 0_u64;
                        let mut align = if *packed { 1 } else { dl.aggregate_align };
                        for field in fields {
                            let f = output[*field]
                                .ok_or_else(|| fail(&context, "struct field is unsized"))?;
                            let field_align = if *packed { 1 } else { f.align };
                            align = align.max(field_align);
                            offset = align_up(offset, field_align, &context)?
                                .checked_add(f.size)
                                .ok_or_else(|| fail(&context, "struct layout overflows u64"))?;
                        }
                        Layout {
                            size: align_up(offset, align, &context)?,
                            align,
                        }
                    }
                    _ => unreachable!(),
                };
                output[id] = Some(value);
                state[id] = 2;
                continue;
            }
            if state[id] == 2 {
                continue;
            }
            if state[id] == 1 {
                return Err(fail(
                    &context,
                    "recursive by-value type has no finite layout",
                ));
            }
            state[id] = 1;
            if matches!(ty, Type::Vector { .. }) {
                let vector = fixed_vector_layout_with_data(module, id, &dl)?;
                output[id] = Some(Layout {
                    size: vector.allocation_size,
                    align: vector.abi_alignment,
                });
                state[id] = 2;
                continue;
            }
            let children: &[TypeId] = match ty {
                Type::Array { element, .. } => std::slice::from_ref(element),
                Type::Struct { fields, .. } => fields,
                _ => {
                    output[id] = dl.primitive(ty, &context)?;
                    state[id] = 2;
                    continue;
                }
            };
            pending.push((id, true));
            for child in children.iter().rev() {
                if *child >= module.types.len() {
                    return Err(fail(&context, format!("type {child} is out of bounds")));
                }
                if transport_vector(module, *child) {
                    return Err(fail(
                        &context,
                        "aggregate storage of floating or pointer vectors is unsupported",
                    ));
                }
                pending.push((*child, false));
            }
        }
    }
    Ok(output)
}

fn sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Validate the typed, module-local graph, never recovering node identity or
/// graph operands from LLVM's display labels. Arbitrary original string bytes
/// and distinct wrappers remain intact, including unused retained nodes.
fn noalias_metadata(module: &NativeModule) -> Result<HashMap<usize, &NoAliasScopeList>> {
    let context = "noalias metadata";
    let graph = &module.noalias_metadata;
    let mut nodes = HashMap::new();
    for (id, storage) in graph
        .domains
        .iter()
        .map(|node| (node.id, node.storage))
        .chain(graph.scopes.iter().map(|node| (node.id, node.storage)))
        .chain(graph.lists.iter().map(|node| (node.id, node.storage)))
    {
        if nodes.insert(id, storage).is_some() {
            return Err(fail(context, "duplicate node ID across metadata tables"));
        }
    }
    let domains: HashSet<_> = graph.domains.iter().map(|node| node.id).collect();
    let scopes: HashSet<_> = graph.scopes.iter().map(|node| node.id).collect();
    for scope in &graph.scopes {
        if !domains.contains(&scope.domain) {
            return Err(fail(context, "scope references an unknown domain"));
        }
    }
    let lists: HashMap<_, _> = graph.lists.iter().map(|node| (node.id, node)).collect();
    for list in &graph.lists {
        for scope in &list.scopes {
            if !scopes.contains(scope) {
                return Err(fail(context, "scope list references an unknown scope"));
            }
        }
    }
    if !module.provenance.noalias_metadata_source.is_empty() {
        if module.provenance.noalias_metadata_source.len() != nodes.len() {
            return Err(fail(
                context,
                "source node evidence inventory does not match graph",
            ));
        }
        let mut seen = HashSet::new();
        for source in &module.provenance.noalias_metadata_source {
            let storage = nodes.get(&source.id).ok_or_else(|| {
                fail(
                    context,
                    "source evidence references an unknown metadata node",
                )
            })?;
            if !seen.insert(source.id) {
                return Err(fail(context, "duplicate source metadata node evidence"));
            }
            // LLVM22 MDTupleMetadataKind is 4. Specialized node semantics may
            // not be replaced by a tuple with a coincidentally similar shape.
            if source.metadata_kind != 4 {
                return Err(fail(context, "source metadata node is not an MDTuple"));
            }
            if source.printer_sha256 != hex::encode(Sha256::digest(&source.printer_bytes)) {
                return Err(fail(
                    context,
                    "source metadata printer digest does not match bytes",
                ));
            }
            let separator = source
                .printer_bytes
                .windows(3)
                .position(|bytes| bytes == b" = ")
                .ok_or_else(|| fail(context, "invalid source metadata printer prefix"))?;
            let label = &source.printer_bytes[..separator];
            let slot = label
                .strip_prefix(b"!")
                .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit));
            let fallback = label
                .strip_prefix(b"<0x")
                .and_then(|label| label.strip_suffix(b">"))
                .is_some_and(|digits| {
                    !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit)
                });
            let body = &source.printer_bytes[separator + 3..];
            let valid_storage = match storage {
                NoAliasNodeStorage::Uniqued => body.starts_with(b"!{"),
                NoAliasNodeStorage::Distinct => body.starts_with(b"distinct !{"),
            };
            if !(slot || fallback) || !valid_storage {
                return Err(fail(
                    context,
                    "source metadata printer storage prefix does not match graph",
                ));
            }
        }
    }
    let functions: HashMap<_, _> = module
        .functions
        .iter()
        .map(|function| (function.name.as_str(), function))
        .collect();
    let blocks: HashMap<_, _> = module
        .functions
        .iter()
        .flat_map(|function| {
            function
                .blocks
                .iter()
                .map(|block| ((function.name.as_str(), block.id), block))
        })
        .collect();
    // A source instruction may produce many native instructions, or none.
    // Store one exact mapping per source site; marker mappings are implicit
    // one-instruction ranges and must agree with any retained attachment.
    type SourceRanges = BTreeMap<usize, (usize, usize)>;
    let mut sites: HashMap<(&str, BlockId), SourceRanges> = HashMap::new();
    let mut attached = HashSet::new();
    for attachment in &graph.attachments {
        if attachment.alias_scope.is_none() && attachment.noalias.is_none() {
            return Err(fail(
                context,
                "attachment has neither alias.scope nor noalias",
            ));
        }
        for list in [attachment.alias_scope, attachment.noalias]
            .into_iter()
            .flatten()
        {
            if !lists.contains_key(&list) {
                return Err(fail(context, "attachment references an unknown scope list"));
            }
        }
        let site = &attachment.site;
        functions
            .get(site.function.as_str())
            .filter(|function| function.entry.is_some())
            .ok_or_else(|| {
                fail(
                    context,
                    "attachment references an unknown function definition",
                )
            })?;
        let block = blocks
            .get(&(site.function.as_str(), site.block))
            .ok_or_else(|| fail(context, "attachment references an unknown block"))?;
        if site.instruction > block.instructions.len()
            || site
                .instruction
                .checked_add(site.instruction_count)
                .is_none_or(|end| end > block.instructions.len())
        {
            return Err(fail(
                context,
                "attachment native instruction range is out of bounds",
            ));
        }
        if !attached.insert((site.function.as_str(), site.block, site.source_instruction)) {
            return Err(fail(context, "duplicate source instruction attachment"));
        }
        sites
            .entry((site.function.as_str(), site.block))
            .or_default()
            .insert(
                site.source_instruction,
                (site.instruction, site.instruction_count),
            );
    }
    for function in &module.functions {
        for block in &function.blocks {
            let mappings = sites.entry((function.name.as_str(), block.id)).or_default();
            let mut markers = HashSet::new();
            for (position, instruction) in block.instructions.iter().enumerate() {
                if let Operation::NoAliasScopeDecl {
                    scope_list,
                    source_instruction,
                } = &instruction.operation
                {
                    let list = lists.get(scope_list).ok_or_else(|| {
                        fail(context, "declaration references an unknown scope list")
                    })?;
                    if list.scopes.len() != 1 {
                        return Err(fail(
                            context,
                            "declaration requires exactly one actual scope",
                        ));
                    }
                    if !markers.insert(*source_instruction) {
                        return Err(fail(context, "duplicate marker source instruction"));
                    }
                    if mappings
                        .insert(*source_instruction, (position, 1))
                        .is_some_and(|previous| previous != (position, 1))
                    {
                        return Err(fail(context, "marker and attachment source ranges differ"));
                    }
                }
            }
        }
    }
    for mappings in sites.values() {
        let mut end = 0;
        for (start, count) in mappings.values() {
            if *start < end {
                return Err(fail(
                    context,
                    "source instruction ranges overlap or are out of order",
                ));
            }
            end = start
                .checked_add(*count)
                .ok_or_else(|| fail(context, "source instruction range overflows"))?;
        }
    }
    noalias_graph_source(module)?;
    Ok(lists)
}

/// Reconstruct the independently captured source graph from typed metadata and
/// real source instruction ordinals. This is internal consistency, not source
/// authentication: strict fresh-source readmission still compares the complete
/// verified module, including every one of these fields.
fn noalias_graph_source(module: &NativeModule) -> Result<()> {
    let context = "noalias metadata graph source";
    let Some(source) = &module.provenance.noalias_metadata_graph_source else {
        if module
            .noalias_metadata
            .attachments
            .iter()
            .any(|a| a.source_order.is_some())
        {
            return Err(fail(
                context,
                "attachment source order requires canonical graph source",
            ));
        }
        return Ok(()); // exact legacy verification remains separately supported
    };
    if !module.provenance.noalias_metadata_source.is_empty() {
        return Err(fail(
            context,
            "mixed canonical graph and legacy raw printer source",
        ));
    }
    #[derive(Clone)]
    enum Operand {
        Alias(usize),
        Bytes(Vec<u8>),
    }
    #[derive(Clone)]
    struct Tuple {
        storage: NoAliasNodeStorage,
        operands: Vec<Operand>,
    }
    struct Builder {
        tuples: BTreeMap<usize, Tuple>,
        aliases: HashMap<usize, usize>,
        strings: HashMap<Vec<u8>, usize>,
        uniqued: HashSet<Vec<usize>>,
        nodes: Vec<Option<LlvmMetadataSourceNode>>,
    }
    impl Builder {
        fn string(&mut self, bytes: &[u8]) -> usize {
            if let Some(id) = self.strings.get(bytes) {
                return *id;
            }
            let id = self.nodes.len();
            self.strings.insert(bytes.to_vec(), id);
            self.nodes.push(Some(LlvmMetadataSourceNode::String {
                id,
                metadata_kind: 0,
                bytes: bytes.to_vec(),
            }));
            id
        }
        fn tuple(&mut self, alias: usize) -> Result<usize> {
            if let Some(id) = self.aliases.get(&alias) {
                return Ok(*id);
            }
            let tuple = self.tuples.get(&alias).cloned().ok_or_else(|| {
                fail(
                    "noalias metadata graph source",
                    "unknown alias node reference",
                )
            })?;
            let id = self.nodes.len();
            self.aliases.insert(alias, id);
            self.nodes.push(None); // register before following self cycles
            let mut operands = Vec::new();
            for operand in &tuple.operands {
                operands.push(match operand {
                    Operand::Alias(target) => self.tuple(*target)?,
                    Operand::Bytes(bytes) => self.string(bytes),
                });
            }
            if tuple.storage == NoAliasNodeStorage::Uniqued
                && !self.uniqued.insert(operands.clone())
            {
                return Err(fail(
                    "noalias metadata graph source",
                    "distinct alias IDs duplicate a uniqued tuple",
                ));
            }
            self.nodes[id] = Some(LlvmMetadataSourceNode::Tuple {
                id,
                metadata_kind: 4,
                storage: tuple.storage,
                operands,
            });
            Ok(id)
        }
    }
    fn identity(id: usize, value: &NoAliasIdentity) -> Operand {
        match value {
            NoAliasIdentity::SelfReference {} => Operand::Alias(id),
            NoAliasIdentity::Bytes { bytes } => Operand::Bytes(bytes.clone()),
        }
    }
    let mut builder = Builder {
        tuples: BTreeMap::new(),
        aliases: HashMap::new(),
        strings: HashMap::new(),
        uniqued: HashSet::new(),
        nodes: Vec::new(),
    };
    for node in &module.noalias_metadata.domains {
        let mut operands = vec![identity(node.id, &node.identity)];
        if let Some(bytes) = &node.description {
            operands.push(Operand::Bytes(bytes.clone()));
        }
        builder.tuples.insert(
            node.id,
            Tuple {
                storage: node.storage,
                operands,
            },
        );
    }
    for node in &module.noalias_metadata.scopes {
        let mut operands = vec![
            identity(node.id, &node.identity),
            Operand::Alias(node.domain),
        ];
        if let Some(bytes) = &node.description {
            operands.push(Operand::Bytes(bytes.clone()));
        }
        builder.tuples.insert(
            node.id,
            Tuple {
                storage: node.storage,
                operands,
            },
        );
    }
    for node in &module.noalias_metadata.lists {
        builder.tuples.insert(
            node.id,
            Tuple {
                storage: node.storage,
                operands: node.scopes.iter().copied().map(Operand::Alias).collect(),
            },
        );
    }
    if builder.tuples.is_empty() {
        return Err(fail(
            context,
            "canonical graph source requires actual alias metadata",
        ));
    }
    if builder.tuples.keys().copied().ne(0..builder.tuples.len()) {
        return Err(fail(
            context,
            "canonical alias traversal IDs must be contiguous",
        ));
    }
    #[derive(Default)]
    struct Event<'a> {
        declaration: Option<usize>,
        attachment: Option<(usize, &'a NoAliasAttachment)>,
    }
    let mut roots = Vec::new();
    let mut attachment_order = Vec::new();
    // Borrow the original keys and retain original inventory ordinals. Lookup
    // removes repeated whole-inventory scans; map iteration never orders roots.
    let mut attachments_by_block: HashMap<(&str, BlockId), Vec<(usize, &NoAliasAttachment)>> =
        HashMap::new();
    for (index, attachment) in module.noalias_metadata.attachments.iter().enumerate() {
        attachments_by_block
            .entry((attachment.site.function.as_str(), attachment.site.block))
            .or_default()
            .push((index, attachment));
    }
    // Merge by actual original instruction ordinal inside public function and
    // block order. Never group declarations separately from access attachments.
    for function in &module.functions {
        for block in &function.blocks {
            let mut events: BTreeMap<usize, Event<'_>> = BTreeMap::new();
            for instruction in &block.instructions {
                if let Operation::NoAliasScopeDecl {
                    scope_list,
                    source_instruction,
                } = &instruction.operation
                {
                    if events
                        .entry(*source_instruction)
                        .or_default()
                        .declaration
                        .replace(*scope_list)
                        .is_some()
                    {
                        return Err(fail(context, "duplicate source declaration root"));
                    }
                }
            }
            if let Some(attachments) = attachments_by_block.get(&(function.name.as_str(), block.id))
            {
                for &(index, attachment) in attachments {
                    if events
                        .entry(attachment.site.source_instruction)
                        .or_default()
                        .attachment
                        .replace((index, attachment))
                        .is_some()
                    {
                        return Err(fail(context, "duplicate source access root site"));
                    }
                }
            }
            for (source_instruction, event) in events {
                let site = LlvmMetadataSourceSite {
                    function: function.name.clone(),
                    block: block.id,
                    source_instruction,
                };
                // The declaration metadata is an instruction operand, preceding
                // that instruction's access attachments in original source order.
                if let Some(alias) = event.declaration {
                    roots.push(LlvmMetadataSourceRoot {
                        kind: LlvmMetadataSourceRootKind::ScopeDeclaration,
                        site: site.clone(),
                        node: builder.tuple(alias)?,
                    });
                }
                if let Some((index, attachment)) = event.attachment {
                    attachment_order.push(index);
                    let order = attachment.source_order.as_ref().ok_or_else(|| {
                        fail(
                            context,
                            "canonical access root lacks source attachment order",
                        )
                    })?;
                    let required = usize::from(attachment.alias_scope.is_some())
                        + usize::from(attachment.noalias.is_some());
                    if order.len() != required {
                        return Err(fail(context, "source attachment order inventory mismatch"));
                    }
                    let mut seen = Vec::new();
                    for kind in order {
                        if seen.contains(kind) {
                            return Err(fail(context, "duplicate source attachment order kind"));
                        }
                        seen.push(*kind);
                        let (root_kind, alias) = match kind {
                            NoAliasAttachmentKind::AliasScope => (
                                LlvmMetadataSourceRootKind::AliasScope,
                                attachment.alias_scope,
                            ),
                            NoAliasAttachmentKind::NoAlias => {
                                (LlvmMetadataSourceRootKind::NoAlias, attachment.noalias)
                            }
                        };
                        let alias = alias.ok_or_else(|| {
                            fail(
                                context,
                                "source attachment order names an absent attachment",
                            )
                        })?;
                        roots.push(LlvmMetadataSourceRoot {
                            kind: root_kind,
                            site: site.clone(),
                            node: builder.tuple(alias)?,
                        });
                    }
                }
            }
        }
    }
    if attachment_order
        .into_iter()
        .ne(0..module.noalias_metadata.attachments.len())
    {
        return Err(fail(
            context,
            "access attachment inventory is not in actual source order",
        ));
    }
    if builder.aliases.len() != builder.tuples.len() {
        return Err(fail(
            context,
            "canonical source graph contains unrooted alias nodes",
        ));
    }
    let alias_bindings = builder
        .tuples
        .keys()
        .map(|alias_id| LlvmMetadataAliasBinding {
            alias_id: *alias_id,
            node: builder.aliases[alias_id],
        })
        .collect();
    let nodes = builder
        .nodes
        .into_iter()
        .map(|node| node.ok_or_else(|| fail(context, "incomplete canonical source graph node")))
        .collect::<Result<Vec<_>>>()?;
    let expected = LlvmMetadataGraphSource {
        schema: LlvmMetadataGraphSchema::V1,
        nodes,
        alias_bindings,
        roots,
    };
    if source != &expected {
        return Err(fail(context, "typed graph, identities, ordered roots or opaque bytes differ from canonical source graph"));
    }
    Ok(())
}

fn symbol_name(name: &str, context: &str) -> Result<()> {
    let mut bytes = name.bytes();
    let first = bytes.next();
    if !first.is_some_and(|c| c.is_ascii_alphabetic() || b"_.$".contains(&c))
        || !bytes.all(|c| c.is_ascii_alphanumeric() || b"_.$".contains(&c))
    {
        Err(fail(
            context,
            "symbol requires assembler-safe spelling [A-Za-z_.$][A-Za-z0-9_.$]*",
        ))
    } else {
        Ok(())
    }
}

fn linkage(value: &str, definition: bool, context: &str) -> Result<()> {
    // LLVM WeakAny is a real definition with its original body/storage. An
    // unresolved weak reference is a distinct extern_weak contract, never a
    // definition synthesized from an absent initializer or function entry.
    if value == "weak" && !definition {
        return Err(fail(context, "weak linkage requires a definition"));
    }
    if value == "extern_weak" && definition {
        return Err(fail(context, "extern_weak linkage requires a declaration"));
    }
    let valid = match value {
        "external" | "extern_weak" => true,
        "private"
        | "internal"
        | "available_externally"
        | "linkonce"
        | "weak"
        | "linkonce_odr"
        | "weak_odr"
        | "common" => definition,
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(fail(
            context,
            format!("invalid linkage {value:?} for declaration/definition"),
        ))
    }
}

fn visibility(linkage: &str, value: Visibility, context: &str) -> Result<()> {
    if matches!(linkage, "internal" | "private") && value != Visibility::Default {
        Err(fail(
            context,
            "internal/private linkage requires default visibility",
        ))
    } else {
        Ok(())
    }
}

fn comdats(module: &NativeModule) -> Result<()> {
    // The inventory is the canonical LLVM bitcode's referenced group table,
    // not unused textual declarations (which LLVM serialization omits). Group
    // names have their own namespace; a signature may also name a definition.
    let mut members = HashMap::<&str, usize>::new();
    for group in &module.comdats {
        let context = format!("comdat {:?}", group.name);
        symbol_name(&group.name, &context)?;
        if members.insert(&group.name, 0).is_some() {
            return Err(fail(&context, "duplicate COMDAT group name"));
        }
        if !matches!(
            group.selection,
            ComdatSelection::Any | ComdatSelection::NoDeduplicate
        ) {
            return Err(fail(
                &context,
                "ELF COMDAT supports only any and no_deduplicate selection",
            ));
        }
    }
    for function in &module.functions {
        let Some(group) = function.comdat.as_deref() else {
            continue;
        };
        let context = format!("function {:?}", function.name);
        let count = members
            .get_mut(group)
            .ok_or_else(|| fail(&context, "unknown COMDAT group"))?;
        if function.intrinsic.is_some() || function.name.starts_with("llvm.") {
            return Err(fail(&context, "intrinsic cannot be a COMDAT member"));
        }
        if function.entry.is_none() || function.linkage == "available_externally" {
            return Err(fail(
                &context,
                "COMDAT member must be an emitted definition",
            ));
        }
        *count += 1;
    }
    for global in &module.globals {
        let Some(group) = global.comdat.as_deref() else {
            continue;
        };
        let context = format!("global {:?}", global.name);
        let count = members
            .get_mut(group)
            .ok_or_else(|| fail(&context, "unknown COMDAT group"))?;
        if global.initializer.is_none() || global.linkage == "available_externally" {
            return Err(fail(
                &context,
                "COMDAT member must be an emitted definition",
            ));
        }
        if global.linkage == "common" {
            return Err(fail(&context, "common global cannot be a COMDAT member"));
        }
        if global.thread_local
            && module.target.tls_profile != Some(TlsProfile::LinuxElfStaticNonpreemptiveV1)
        {
            return Err(fail(
                &context,
                "TLS COMDAT members require explicit storage/model lowering",
            ));
        }
        *count += 1;
    }
    for group in &module.comdats {
        if members[group.name.as_str()] == 0 {
            return Err(fail(
                &group.name,
                "referenced COMDAT has no defined members",
            ));
        }
    }
    // Aliases inherit the defined aliasee's group; adding a separate group
    // field or copying the aliasee would change original symbol identity.
    Ok(())
}

#[derive(Clone, Copy)]
enum IntrinsicArgument {
    Integer(u16),
    Pointer,
    Metadata,
}

/// Exact owned va_list operations. Their addresses are never native symbols;
/// only a verified direct ordinary Call can request target-specific lowering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariadicIntrinsic {
    Start,
    End,
    Copy,
}

pub fn variadic_intrinsic(name: &str) -> Option<VariadicIntrinsic> {
    match name {
        "llvm.va_start.p0" => Some(VariadicIntrinsic::Start),
        "llvm.va_end.p0" => Some(VariadicIntrinsic::End),
        "llvm.va_copy.p0" => Some(VariadicIntrinsic::Copy),
        _ => None,
    }
}

pub const POINTER_MASK_INTRINSIC: &str = "llvm.ptrmask.p0.i64";

/// Only the scalar i32 overloads have an owned comparison graph.
pub fn is_i32_three_way_intrinsic(name: &str) -> bool {
    matches!(name, "llvm.scmp.i32.i32" | "llvm.ucmp.i32.i32")
}

/// Only scalar i32 and i64 cttz have an owned integer operation graph.
pub fn trailing_zeros_intrinsic(name: &str) -> Option<u16> {
    match name {
        "llvm.cttz.i32" => Some(32),
        "llvm.cttz.i64" => Some(64),
        _ => None,
    }
}

fn builtin_signature(name: &str) -> Option<&'static [IntrinsicArgument]> {
    use IntrinsicArgument::{Integer, Metadata, Pointer};
    match name {
        NOALIAS_SCOPE_DECL => Some(&[Metadata]),
        "llvm.trap" => Some(&[]),
        "llvm.eh.typeid.for" | "llvm.eh.typeid.for.p0" => Some(&[Pointer]),
        "llvm.threadlocal.address.p0" => Some(&[Pointer]),
        "llvm.thread.pointer.p0" => Some(&[]),
        "llvm.read_register.i64" => Some(&[Metadata]),
        "llvm.frameaddress.p0" => Some(&[Integer(32)]),
        "llvm.va_start.p0" | "llvm.va_end.p0" => Some(&[Pointer]),
        "llvm.va_copy.p0" => Some(&[Pointer, Pointer]),
        "llvm.load.relative.i32" => Some(&[Pointer, Integer(32)]),
        "llvm.load.relative.i64" => Some(&[Pointer, Integer(64)]),
        POINTER_MASK_INTRINSIC => Some(&[Pointer, Integer(64)]),
        _ if is_i32_three_way_intrinsic(name) => Some(&[Integer(32), Integer(32)]),
        "llvm.assume" => Some(&[Integer(1)]),
        "llvm.lifetime.start.p0" | "llvm.lifetime.end.p0" => Some(&[Pointer]),
        "llvm.memset.p0.i32" => Some(&[Pointer, Integer(8), Integer(32), Integer(1)]),
        "llvm.memset.p0.i64" => Some(&[Pointer, Integer(8), Integer(64), Integer(1)]),
        "llvm.memcpy.p0.p0.i32" | "llvm.memmove.p0.p0.i32" => {
            Some(&[Pointer, Pointer, Integer(32), Integer(1)])
        }
        "llvm.memcpy.p0.p0.i64" | "llvm.memmove.p0.p0.i64" => {
            Some(&[Pointer, Pointer, Integer(64), Integer(1)])
        }
        _ => None,
    }
}

/// Exact compiler builtins implemented as owned operations, without native
/// symbol dependencies. Their complete declaration contracts are verified.
pub fn is_builtin_intrinsic(name: &str) -> bool {
    builtin_signature(name).is_some()
        || constrained_mul_intrinsic(name).is_some()
        || integer_overflow_intrinsic(name).is_some()
        || integer_minmax_intrinsic(name).is_some()
        || funnel_shift_intrinsic(name).is_some()
        || float_abs_intrinsic(name).is_some()
        || trailing_zeros_intrinsic(name).is_some()
        || integer_unary_intrinsic(name).is_some()
        || integer_population_count_intrinsic(name).is_some()
        || integer_byte_swap_intrinsic(name).is_some()
        || integer_funnel_intrinsic(name).is_some()
        || float_integral_intrinsic(name).is_some()
        || integer_saturating_sub_intrinsic(name).is_some()
        || vector_reduce_add_intrinsic(name).is_some()
}

/// Exact overloaded fixed-integer reduction spelling; shape is checked below.
pub fn vector_reduce_add_intrinsic(name: &str) -> Option<(u64, u16)> {
    let (lanes, bits) = name
        .strip_prefix("llvm.vector.reduce.add.v")?
        .split_once('i')?;
    let len: u64 = lanes.parse().ok()?;
    let bits: u16 = bits.parse().ok()?;
    (len != 0
        && matches!(bits, 1 | 8 | 16 | 32 | 64)
        && name == format!("llvm.vector.reduce.add.v{len}i{bits}"))
    .then_some((len, bits))
}

/// Scalar funnel shifts are expanded by the importer into verified ordinary
/// integer operations. Preserve the complete existing scalar-width contract;
/// the richer fixed-width classifier additionally covers its wider overloads.
pub fn funnel_shift_intrinsic(name: &str) -> Option<u16> {
    let (operation, width) = name.strip_prefix("llvm.")?.split_once(".i")?;
    if !matches!(operation, "fshl" | "fshr") {
        return None;
    }
    let bits = width.parse::<u16>().ok()?;
    ((1..=64).contains(&bits) && width == bits.to_string()).then_some(bits)
}

/// Compiler-only declarations have no ordinary native ABI or executable
/// parameter values. This classifier is used only after whole-module verify.
pub fn is_metadata_builtin_intrinsic(name: &str) -> bool {
    matches!(name, NOALIAS_SCOPE_DECL | "llvm.read_register.i64") || constrained_mul_intrinsic(name).is_some()
}

pub fn constrained_mul_intrinsic(name: &str) -> Option<u16> {
    match name {
        "llvm.experimental.constrained.fmul.f32" => Some(32),
        "llvm.experimental.constrained.fmul.f64" => Some(64),
        _ => None,
    }
}

/// Canonical LLVM scalar overflow names in the supported integer profile.
/// The declaration and each operation's original result shape are verified
/// separately; a matching name alone never supplies an ABI contract.
pub fn integer_overflow_intrinsic(name: &str) -> Option<(BinaryOp, bool, u16)> {
    let name = name.strip_prefix("llvm.")?;
    let (operation, width) = name.split_once(".with.overflow.i")?;
    let (kind, signed) = match operation {
        "sadd" => (BinaryOp::Add, true),
        "uadd" => (BinaryOp::Add, false),
        "ssub" => (BinaryOp::Sub, true),
        "usub" => (BinaryOp::Sub, false),
        "smul" => (BinaryOp::Mul, true),
        "umul" => (BinaryOp::Mul, false),
        _ => return None,
    };
    let bits = width.parse::<u16>().ok()?;
    ((1..=64).contains(&bits) && width == bits.to_string()).then_some((kind, signed, bits))
}

/// Canonical names for the owned LLVM scalar integer min/max profile. Provider
/// intrinsic-ID lookup alone cannot establish either this spelling or its type.
/// Wider and vector LLVM overloads require separate supported realizations.
pub fn float_abs_intrinsic(name: &str) -> Option<u16> {
    match name {
        "llvm.fabs.f32" => Some(32),
        "llvm.fabs.f64" => Some(64),
        "llvm.fabs.f80" => Some(80),
        "llvm.fabs.f128" => Some(128),
        _ => None,
    }
}

/// Exact scalar byte-swap overloads in the supported native integer profile.
/// Even-byte widths outside i1..i64 and i128 need a separately supported body.
pub fn integer_byte_swap_intrinsic(name: &str) -> Option<u16> {
    let width = name.strip_prefix("llvm.bswap.i")?;
    let bits = width.parse::<u16>().ok()?;
    (matches!(bits, 16 | 32 | 48 | 64 | 128) && width == bits.to_string()).then_some(bits)
}

/// Exact supported scalar population-count overloads; one same-width operand, with no poison flag.
pub fn integer_population_count_intrinsic(name: &str) -> Option<u16> {
    match name {
        "llvm.ctpop.i32" => Some(32),
        "llvm.ctpop.i64" => Some(64),
        _ => None,
    }
}

/// Exact supported scalar ctlz/abs overloads; names never authorize a body or
/// a mismatched declaration signature. The boolean distinguishes ctlz from abs.
pub fn integer_unary_intrinsic(name: &str) -> Option<(bool, u16)> {
    match name {
        "llvm.ctlz.i32" => Some((true, 32)),
        "llvm.ctlz.i64" => Some((true, 64)),
        "llvm.abs.i32" => Some((false, 32)),
        "llvm.abs.i64" => Some((false, 64)),
        _ => None,
    }
}

/// Canonical scalar unsigned-saturating subtraction, expanded into five typed
/// primitives. Existing scalar native/ABI widths are i1..i64 and exactly i128.
/// A retained declaration never authorizes an ordinary call or invoke.
pub fn integer_saturating_sub_intrinsic(name: &str) -> Option<u16> {
    let width = name.strip_prefix("llvm.usub.sat.i")?;
    let bits = width.parse::<u16>().ok()?;
    (((1..=64).contains(&bits) || bits == 128) && width == bits.to_string()).then_some(bits)
}

/// Exact scalar power-of-two funnel overloads expanded into existing integer
/// operations by the importer. A declaration never authorizes a native call.
pub fn integer_funnel_intrinsic(name: &str) -> Option<u16> {
    let (operation, width) = name.strip_prefix("llvm.")?.split_once(".i")?;
    if !matches!(operation, "fshl" | "fshr") {
        return None;
    }
    let bits = width.parse::<u16>().ok()?;
    (matches!(bits, 1 | 2 | 4 | 8 | 16 | 32 | 64 | 128) && width == bits.to_string())
        .then_some(bits)
}

/// Exact IEEE scalar overloads expanded by the importer into a verified
/// integer graph. They never authorize an unresolved intrinsic call.
pub fn float_integral_intrinsic(name: &str) -> Option<u16> {
    let (operation, width) = name.strip_prefix("llvm.")?.split_once(".f")?;
    if !matches!(operation, "floor" | "ceil" | "trunc") {
        return None;
    }
    let bits = width.parse::<u16>().ok()?;
    (matches!(bits, 32 | 64 | 128) && width == bits.to_string()).then_some(bits)
}

pub fn integer_minmax_intrinsic(name: &str) -> Option<(IntegerMinMaxKind, u16)> {
    let (operation, width) = name.strip_prefix("llvm.")?.split_once(".i")?;
    let kind = match operation {
        "smin" => IntegerMinMaxKind::Smin,
        "smax" => IntegerMinMaxKind::Smax,
        "umin" => IntegerMinMaxKind::Umin,
        "umax" => IntegerMinMaxKind::Umax,
        _ => return None,
    };
    let bits = width.parse::<u16>().ok()?;
    ((1..=64).contains(&bits) && width == bits.to_string()).then_some((kind, bits))
}

struct Verifier<'a> {
    module: &'a NativeModule,
    data_layout: DataLayout,
    layouts: Vec<Option<Layout>>,
    symbols: HashMap<&'a str, Symbol<'a>>,
    fast_thread_readers: HashSet<&'a str>,
    literal_pointer_profile: bool,
    native_tls_profile: bool,
    metadata_personalities: BTreeSet<String>,
    noalias_lists: HashMap<usize, &'a NoAliasScopeList>,
    atomic_scopes: HashMap<u32, &'a AtomicSyncScope>,
}

#[derive(Clone, Copy)]
enum Symbol<'a> {
    Function(&'a Function),
    Global(&'a Global),
}

impl<'a> Verifier<'a> {
    fn ty(&self, id: TypeId, context: &str) -> Result<&'a Type> {
        self.module
            .types
            .get(id)
            .ok_or_else(|| fail(context, format!("type {id} is out of bounds")))
    }

    fn sized(&self, id: TypeId, context: &str) -> Result<Layout> {
        self.ty(id, context)?;
        self.layouts[id].ok_or_else(|| fail(context, format!("type {id} is unsized")))
    }

    fn same_type(&self, lhs: TypeId, rhs: TypeId, context: &str) -> Result<()> {
        if lhs == rhs
            || (!matches!(self.ty(lhs, context)?, Type::OpaqueStruct { .. })
                && !matches!(self.ty(rhs, context)?, Type::OpaqueStruct { .. })
                && self.ty(lhs, context)? == self.ty(rhs, context)?)
        {
            Ok(())
        } else {
            Err(fail(context, format!("type mismatch: {lhs} versus {rhs}")))
        }
    }

    fn floating_width(&self, id: TypeId, context: &str) -> Result<u16> {
        match self.ty(id, context)? {
            Type::Float {
                bits: 32 | 64 | 128,
            } => {
                let Type::Float { bits } = self.ty(id, context)? else {
                    unreachable!()
                };
                Ok(*bits)
            }
            Type::Float { bits: 80 } if self.module.target.triple.starts_with("x86_64-") => Ok(80),
            _ => Err(fail(
                context,
                "floating value requires supported IEEE32/64/128 or x86 extended80 type",
            )),
        }
    }

    fn signature(&self, sig: &Signature, context: &str) -> Result<()> {
        if sig.abi.is_empty() || sig.abi.as_bytes().contains(&0) {
            return Err(fail(context, "calling convention is missing or invalid"));
        }
        if sig.variadic && sig.abi != "c" {
            return Err(fail(
                context,
                "variadic signatures require the C calling convention",
            ));
        }
        if std::iter::once(sig.result)
            .chain(sig.params.iter().copied())
            .chain(sig.return_storage.iter().map(|storage| storage.ty))
            .any(|ty| transport_vector(self.module, ty))
        {
            return Err(fail(
                context,
                "floating or pointer vector ABI is unsupported",
            ));
        }
        let result = self.ty(sig.result, context)?;
        if !matches!(result, Type::Void) {
            self.sized(sig.result, context)?;
        }
        for ty in &sig.params {
            self.sized(*ty, context)?;
        }
        if !sig.param_attributes.is_empty() && sig.param_attributes.len() != sig.params.len() {
            return Err(fail(
                context,
                "parameter attribute inventory must match fixed parameters",
            ));
        }
        for (index, attrs) in sig.param_attributes.iter().enumerate() {
            self.attributes(attrs, sig.params[index], context)?;
        }
        self.attributes(&sig.result_attributes, sig.result, context)?;
        if !sig.argument_storage.is_empty() {
            super::native_abi::audit_signature(self.module, super::Target::X86_64UnknownNone, sig)?;
            for copy in &sig.argument_storage {
                let layout = self.sized(copy.ty, context)?;
                if layout.size == 0 || layout.align > u64::from(copy.alignment) {
                    return Err(fail(
                        context,
                        "byval requires nonempty storage and alignment covering its type",
                    ));
                }
            }
        }
        if let Some(storage) = &sig.return_storage {
            if storage.param > 1 {
                return Err(fail(
                    context,
                    "return storage must annotate the first or second parameter",
                ));
            }
            let param = sig.params.get(storage.param).ok_or_else(|| {
                fail(
                    context,
                    "return storage parameter is missing from fixed signature",
                )
            })?;
            if !matches!(
                self.ty(*param, context)?,
                Type::Pointer { address_space: 0 }
            ) {
                return Err(fail(
                    context,
                    "return storage requires an address-space-zero pointer parameter",
                ));
            }
            if !matches!(result, Type::Void) {
                return Err(fail(context, "return storage requires a void result"));
            }
            self.sized(storage.ty, context)?;
        }
        Ok(())
    }

    fn metadata_signature(&self, sig: &Signature, context: &str) -> Result<()> {
        if !sig.argument_storage.is_empty() {
            return Err(fail(
                context,
                "metadata intrinsic cannot have byval parameters",
            ));
        }
        let constrained = sig.params.len() == 4
            && matches!(self.ty(sig.result, context)?, Type::Float { bits: 32 | 64 })
            && self.same_type(sig.params[0], sig.result, context).is_ok()
            && self.same_type(sig.params[1], sig.result, context).is_ok()
            && sig.params[2..]
                .iter()
                .all(|t| matches!(self.module.types.get(*t), Some(Type::Metadata {})));
        if constrained {
            if sig.abi != "c"
                || sig.variadic
                || sig.return_storage.is_some()
                || !sig.result_attributes.is_empty()
                || (!sig.param_attributes.is_empty() && sig.param_attributes.len() != 4)
                || sig.param_attributes.iter().any(|a| !a.is_empty())
            {
                return Err(fail(
                    context,
                    "invalid constrained metadata intrinsic signature",
                ));
            }
            return Ok(());
        }
        if sig.abi != "c"
            || sig.variadic
            || !matches!(self.ty(sig.result, context)?, Type::Void | Type::Int { bits: 64 })
            || sig.params.len() != 1
            || !matches!(self.ty(sig.params[0], context)?, Type::Metadata {})
            || (!sig.param_attributes.is_empty() && sig.param_attributes.len() != 1)
            || sig.param_attributes.iter().any(|attrs| !attrs.is_empty())
            || !sig.result_attributes.is_empty()
            || sig.return_storage.is_some()
        {
            return Err(fail(
                context,
                "invalid compiler-only metadata intrinsic signature",
            ));
        }
        Ok(())
    }

    // An LLVM function value type carries parameter/result types and varargs,
    // but not a declaration's calling convention or parameter ABI attributes.
    // Explicitly attributed native types still require the complete contract.
    fn function_value_signature_matches(&self, value: &Signature, declared: &Signature) -> bool {
        let bare = value.argument_storage.is_empty()
            && value.return_storage.is_none()
            && value.result_attributes.is_empty()
            && value.param_attributes.iter().all(Vec::is_empty);
        if !bare {
            return signatures_equal(value, declared);
        }
        value.variadic == declared.variadic
            && value.params.len() == declared.params.len()
            && self
                .same_type(value.result, declared.result, "function value type")
                .is_ok()
            && value
                .params
                .iter()
                .zip(&declared.params)
                .all(|(lhs, rhs)| self.same_type(*lhs, *rhs, "function value type").is_ok())
    }

    fn attributes(&self, attributes: &[String], ty: TypeId, context: &str) -> Result<()> {
        let mut seen = HashSet::new();
        for attribute in attributes {
            if attribute.is_empty() || attribute.as_bytes().contains(&0) || !seen.insert(attribute)
            {
                return Err(fail(
                    context,
                    "empty, duplicate, or malformed ABI attribute",
                ));
            }
            if !["signext", "zeroext"].contains(&attribute.as_str()) {
                return Err(fail(
                    context,
                    format!("unsupported imported ABI attribute {attribute:?}"),
                ));
            }
            if ["signext", "zeroext"].contains(&attribute.as_str())
                && !matches!(self.ty(ty, context)?, Type::Int { .. })
            {
                return Err(fail(
                    context,
                    "integer extension attribute requires an integer",
                ));
            }
            if ["nonnull", "noalias", "nocapture"].contains(&attribute.as_str())
                && !matches!(self.ty(ty, context)?, Type::Pointer { .. })
            {
                return Err(fail(context, "pointer attribute requires a pointer"));
            }
        }
        if seen.contains(&String::from("signext")) && seen.contains(&String::from("zeroext")) {
            return Err(fail(context, "conflicting signext and zeroext attributes"));
        }
        Ok(())
    }

    fn operand(
        &self,
        value: &Operand,
        definitions: &HashMap<ValueId, Definition>,
        context: &str,
    ) -> Result<TypeId> {
        let ty = match value {
            Operand::Value { id } => {
                definitions
                    .get(id)
                    .ok_or_else(|| fail(context, format!("undefined SSA value {id}")))?
                    .ty
            }
            Operand::Int { ty, bits } => {
                let Type::Int { bits: width } = self.ty(*ty, context)? else {
                    return Err(fail(context, "integer constant has non-integer type"));
                };
                if bits.is_empty() || !bits.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(fail(
                        context,
                        "integer constant must be unsigned decimal bits",
                    ));
                }
                let digits = bits.trim_start_matches('0');
                if !digits.is_empty() {
                    // Avoid allocating a bignum for a manifestly out-of-range literal.
                    if digits.len() as u64 > u64::from(*width) * 30103 / 100000 + 1 {
                        return Err(fail(context, "integer constant exceeds its bit width"));
                    }
                    let n = BigUint::parse_bytes(digits.as_bytes(), 10).unwrap();
                    if n.bits() > u64::from(*width) {
                        return Err(fail(context, "integer constant exceeds its bit width"));
                    }
                }
                *ty
            }
            Operand::Float { ty, bits } => {
                let width = self.floating_width(*ty, context)?;
                if bits.is_empty() || !bits.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(fail(
                        context,
                        "floating constant requires unsigned decimal significant bits",
                    ));
                }
                let digits = bits.trim_start_matches('0');
                let raw = if digits.is_empty() {
                    0
                } else {
                    digits.parse::<u128>().map_err(|_| {
                        fail(
                            context,
                            "floating constant exceeds its significant bit width",
                        )
                    })?
                };
                if width < 128 && raw >> width != 0 {
                    return Err(fail(
                        context,
                        "floating constant exceeds its significant bit width",
                    ));
                }
                *ty
            }
            Operand::PointerBits { ty, bits } => {
                if !matches!(self.ty(*ty, context)?, Type::Pointer { address_space: 0 }) {
                    return Err(fail(
                        context,
                        "pointer bits require an address-space-zero pointer type",
                    ));
                }
                if !self.literal_pointer_profile {
                    return Err(fail(context, "pointer bits require the integral AS0 little-endian 64-bit pointer/index profile with default address spaces"));
                }
                if bits.is_empty() || !bits.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(fail(
                        context,
                        "pointer bits must be unsigned decimal address bits",
                    ));
                }
                let digits = bits.trim_start_matches('0');
                if !digits.is_empty() && digits.parse::<u64>().is_err() {
                    return Err(fail(
                        context,
                        "pointer bits exceed the 64-bit address width",
                    ));
                }
                *ty
            }
            Operand::PointerToInteger { ty, pointer } => {
                if !self.literal_pointer_profile {
                    return Err(fail(context, "constant ptrtoint requires the integral AS0 little-endian 64-bit pointer/index profile"));
                }
                if !matches!(self.ty(*ty, context)?, Type::Int { bits: 1..=64 | 128 }) {
                    return Err(fail(
                        context,
                        "constant ptrtoint requires a supported scalar integer result",
                    ));
                }
                if !matches!(
                    pointer.as_ref(),
                    Operand::Symbol { .. }
                        | Operand::SymbolOffset { .. }
                        | Operand::BlockAddress { .. }
                        | Operand::PointerBits { .. }
                        | Operand::Null { .. }
                ) {
                    return Err(fail(context, "constant ptrtoint requires an exact constant pointer child, not SSA or symbolic integer reconstruction"));
                }
                let child = self.operand(pointer, definitions, context)?;
                if !matches!(self.ty(child, context)?, Type::Pointer { address_space: 0 }) {
                    return Err(fail(
                        context,
                        "constant ptrtoint child must retain its AS0 pointer type",
                    ));
                }
                *ty
            }
            Operand::Null { ty } => {
                if !matches!(self.ty(*ty, context)?, Type::Pointer { .. }) {
                    return Err(fail(context, "null requires pointer type"));
                }
                *ty
            }
            Operand::BlockAddress {
                ty,
                function,
                block,
                ..
            } => {
                if !matches!(self.ty(*ty, context)?, Type::Pointer { address_space: 0 }) {
                    return Err(fail(
                        context,
                        "block address requires its integral AS0 pointer type",
                    ));
                }
                self.block_address(function, *block, context)?;
                *ty
            }
            Operand::Symbol { ty, name } | Operand::SymbolOffset { ty, name, .. } => {
                if matches!(value, Operand::SymbolOffset { .. })
                    && (!self.literal_pointer_profile
                        || !matches!(self.ty(*ty, context)?, Type::Pointer { address_space: 0 }))
                {
                    return Err(fail(context, "symbol offset requires the integral AS0 little-endian 64-bit pointer/index profile"));
                }
                let symbol = self
                    .symbols
                    .get(name.as_str())
                    .ok_or_else(|| fail(context, format!("unknown symbol {name:?}")))?;
                if self.fast_thread_readers.contains(name.as_str()) {
                    return Err(fail(context, "fastcc thread reader requires a direct call"));
                }
                if matches!(symbol, Symbol::Function(f) if !f.signature.argument_storage.is_empty())
                {
                    return Err(fail(
                        context,
                        "byval function address requires a direct call",
                    ));
                }
                if matches!(symbol, Symbol::Function(f) if f.intrinsic.is_some()) {
                    return Err(fail(
                        context,
                        "intrinsic address cannot escape or be called as a native symbol",
                    ));
                }
                if matches!(symbol, Symbol::Global(global) if global.thread_local) {
                    return Err(fail(
                        context,
                        "TLS symbol address requires a current-thread address operation",
                    ));
                }
                match self.ty(*ty, context)? {
                    Type::Pointer { .. } => {}
                    Type::Function { signature } => match symbol {
                        Symbol::Function(f)
                            if self.function_value_signature_matches(signature, &f.signature) => {}
                        _ => {
                            return Err(fail(
                                context,
                                "function symbol type does not match its declaration",
                            ));
                        }
                    },
                    _ => {
                        return Err(fail(
                            context,
                            "symbol address requires pointer or function type",
                        ));
                    }
                }
                *ty
            }
            Operand::Aggregate { ty, .. } | Operand::AggregateZero { ty } => {
                self.aggregate_constant(value, definitions, context)?;
                *ty
            }
            Operand::Undef { ty } | Operand::Poison { ty } => {
                self.sized(*ty, context)?;
                *ty
            }
        };
        self.ty(ty, context)?;
        Ok(ty)
    }

    fn aggregate_constant(
        &self,
        value: &Operand,
        definitions: &HashMap<ValueId, Definition>,
        context: &str,
    ) -> Result<()> {
        // Constants form trees. Traverse explicitly so type depth is not a
        // verifier call-stack limit, and validate every nested symbol/bit pattern.
        let mut pending = vec![(value, None)];
        while let Some((constant, expected)) = pending.pop() {
            let actual = match constant {
                Operand::Value { .. } => {
                    return Err(fail(context, "aggregate constant contains an SSA value"));
                }
                Operand::Aggregate { ty, elements } => {
                    if transport_vector(self.module, *ty) {
                        return Err(fail(
                            context,
                            "floating or pointer vector literals require aggregate zero",
                        ));
                    }
                    self.sized(*ty, context)?;
                    match self.ty(*ty, context)? {
                        Type::Struct { fields, .. } => {
                            if fields.len() != elements.len() {
                                return Err(fail(
                                    context,
                                    "aggregate constant field count mismatch",
                                ));
                            }
                            pending.extend(
                                elements
                                    .iter()
                                    .zip(fields)
                                    .map(|(value, ty)| (value, Some(*ty))),
                            );
                        }
                        Type::Array { element, len } | Type::Vector { element, len } => {
                            if matches!(self.ty(*ty, context)?, Type::Vector { .. })
                                && elements
                                    .iter()
                                    .any(|value| matches!(value, Operand::PointerToInteger { .. }))
                            {
                                return Err(fail(context, "symbolic constant ptrtoint packed-vector lanes require a separate lowering"));
                            }
                            if u64::try_from(elements.len()).ok() != Some(*len) {
                                return Err(fail(
                                    context,
                                    "aggregate constant element count mismatch",
                                ));
                            }
                            pending.extend(elements.iter().map(|value| (value, Some(*element))));
                        }
                        _ => {
                            return Err(fail(
                                context,
                                "aggregate constant requires a struct, array or fixed vector",
                            ))
                        }
                    }
                    *ty
                }
                Operand::AggregateZero { ty } => {
                    if !matches!(
                        self.ty(*ty, context)?,
                        Type::Struct { .. } | Type::Array { .. } | Type::Vector { .. }
                    ) {
                        return Err(fail(
                            context,
                            "aggregate zero requires a struct, array or fixed vector",
                        ));
                    }
                    self.sized(*ty, context)?;
                    *ty
                }
                _ => self.operand(constant, definitions, context)?,
            };
            if let Some(expected) = expected {
                self.same_type(actual, expected, context)?;
            }
        }
        Ok(())
    }
}

fn signatures_equal(lhs: &Signature, rhs: &Signature) -> bool {
    let attrs = |sig: &Signature| -> Vec<Vec<String>> {
        if sig.param_attributes.is_empty() {
            vec![vec![]; sig.params.len()]
        } else {
            sig.param_attributes.clone()
        }
    };
    lhs.params == rhs.params
        && lhs.result == rhs.result
        && lhs.abi == rhs.abi
        && lhs.variadic == rhs.variadic
        && attrs(lhs) == attrs(rhs)
        && lhs.result_attributes == rhs.result_attributes
        && lhs.return_storage == rhs.return_storage
        && lhs.argument_storage == rhs.argument_storage
}

// A variadic declaration describes only its fixed prefix; the call separately
// retains every trailing argument attribute. No prefix/result ABI is relaxed.
fn call_signature_matches(declared: &Signature, call: &Signature) -> bool {
    if !call.variadic {
        return signatures_equal(declared, call);
    }
    let mut fixed = call.clone();
    fixed.param_attributes.truncate(fixed.params.len());
    signatures_equal(declared, &fixed)
}

/// Narrow target-specific return refinement, never general ABI equality.
/// LLVM22 LangRef says ABI attributes generally must agree at both ends.
/// For these ELF C ABIs, an i32 SignExt callee and a bare i32 caller use the
/// same return register. Native codegen plans each original signature and
/// masks the caller's spilled result to 32 bits; the callee's extra high-bit
/// guarantee is not observed. Parameters and every other contract stay exact.
/// Invoke and imported musttail calls do not enter this ordinary-call rule.
fn direct_i32_return_refinement(
    module: &NativeModule,
    callee: &Signature,
    call: &Signature,
) -> bool {
    if call.abi != "c"
        || callee.abi != "c"
        || call.variadic
        || callee.variadic
        || !call.result_attributes.is_empty()
        || callee.result_attributes.as_slice() != ["signext"]
        || !matches!(module.types.get(call.result), Some(Type::Int { bits: 32 }))
        || !module.target.little_endian
        || module.target.pointer_bits != 64
    {
        return false;
    }
    let parts: Vec<_> = module.target.triple.split('-').collect();
    let Some(arch @ ("x86_64" | "aarch64" | "riscv64")) = parts.first().copied() else {
        return false;
    };
    if module
        .target
        .abi
        .as_deref()
        .is_some_and(|abi| arch != "riscv64" || !matches!(abi, "lp64" | "lp64d"))
    {
        return false;
    }
    let elf = matches!(parts.as_slice(), [_, vendor, "linux", "gnu" | "musl"] if !vendor.is_empty())
        || matches!(parts.as_slice(), [_, vendor, "none"] if !vendor.is_empty())
        || matches!(parts.as_slice(), [_, vendor, "none", "elf" | "eabi"] if !vendor.is_empty())
        || (parts.as_slice() == ["riscv64"]
            && matches!(module.target.abi.as_deref(), Some("lp64" | "lp64d")));
    if !elf {
        return false;
    }
    // A comparison-only view reuses all strict signature checks. The original
    // call and declaration vectors remain unchanged in IR and native planning.
    let comparison = Signature {
        result_attributes: Vec::new(),
        ..callee.clone()
    };
    signatures_equal(&comparison, call)
}

#[derive(Clone, Copy)]
struct Definition {
    ty: TypeId,
    block: Option<usize>,
    position: usize,
    alloca: bool,
    // Derived from an exact typed producer; never serialized or caller supplied.
    nonnegative_i32: bool,
}

fn atomic_sync_scopes(module: &NativeModule) -> Result<HashMap<u32, &AtomicSyncScope>> {
    let mut scopes = HashMap::new();
    let mut names = HashSet::new();
    for scope in &module.atomic_sync_scopes {
        // LLVM22 stores these context-local identities in uint8_t. A wider
        // wire integer must not fabricate a source context identity.
        if scope.id > u32::from(u8::MAX) {
            return Err(fail(
                "atomic scopes",
                "synchronization scope ID exceeds LLVM22's uint8_t identity",
            ));
        }
        if scopes.insert(scope.id, scope).is_some() || !names.insert(scope.name.as_slice()) {
            return Err(fail(
                "atomic scopes",
                "duplicate synchronization scope ID or name",
            ));
        }
        let reserved = match scope.name.as_slice() {
            b"singlethread" => Some(0),
            b"" => Some(1),
            _ => None,
        };
        if (scope.id == 0 && scope.name != b"singlethread")
            || (scope.id == 1 && !scope.name.is_empty())
            || reserved.is_some_and(|id| id != scope.id)
        {
            return Err(fail(
                "atomic scopes",
                "synchronization scope built-in identity/name mismatch",
            ));
        }
    }
    if !scopes.is_empty() && (!scopes.contains_key(&0) || !scopes.contains_key(&1)) {
        return Err(fail(
            "atomic scopes",
            "nonempty synchronization scope inventory requires both LLVM built-ins",
        ));
    }
    Ok(scopes)
}

/// Opaque identified structures retain identity without acquiring a size. This
/// bounded representation admits their direct, non-TLS external declarations
/// only; even a zero-length aggregate or an unused signature cannot size them.
fn opaque_declarations(module: &NativeModule) -> Result<()> {
    let opaque: HashSet<_> = module
        .types
        .iter()
        .enumerate()
        .filter_map(|(id, ty)| matches!(ty, Type::OpaqueStruct { .. }).then_some(id))
        .collect();
    if opaque.is_empty() {
        return Ok(());
    }
    let context = "opaque declarations";
    let mut named = HashSet::new();
    for id in &opaque {
        if let Type::OpaqueStruct { name: Some(name) } = &module.types[*id] {
            if name.is_empty() || name.as_bytes().contains(&0) || !named.insert(name.as_str()) {
                return Err(fail(context, "opaque identified names must be nonempty and unique; anonymous TypeIds remain distinct"));
            }
        }
    }
    for ty in &module.types {
        let nested = match ty {
            Type::Array { element, .. } => opaque.contains(element),
            Type::Struct { fields, .. } => fields.iter().any(|id| opaque.contains(id)),
            Type::Function { signature } => {
                opaque.contains(&signature.result)
                    || signature.params.iter().any(|id| opaque.contains(id))
                    || signature
                        .return_storage
                        .as_ref()
                        .is_some_and(|storage| opaque.contains(&storage.ty))
            }
            _ => false,
        };
        if nested {
            return Err(fail(context, "opaque structure cannot be an aggregate member, function value or return-storage type"));
        }
    }
    let mut used = HashSet::new();
    let mut globals = HashSet::new();
    for global in &module.globals {
        if opaque.contains(&global.ty) {
            if global.linkage != "external"
                || global.initializer.is_some()
                || global.thread_local
                || global.tls_model.is_some()
                || global.comdat.is_some()
            {
                return Err(fail(context, "opaque structure requires a direct non-TLS external global declaration without COMDAT or initializer"));
            }
            used.insert(global.ty);
            globals.insert(global.name.as_str());
        }
    }
    if used != opaque {
        return Err(fail(
            context,
            "every opaque TypeId must belong to a direct external global declaration",
        ));
    }
    if module
        .aliases
        .iter()
        .any(|alias| opaque.contains(&alias.ty) || globals.contains(alias.aliasee.as_str()))
    {
        return Err(fail(
            context,
            "opaque external storage cannot be an alias or alias target",
        ));
    }
    Ok(())
}

/// The guarded Linux mask profile has three possible input pointers:
/// null, the caller's set, or a private copy. Only the copy may be
/// written. Bind these paths independently of the argument register
/// order and of the textual names chosen by the source frontend.
fn verify_signal_mask(module: &NativeModule, owner: &Function, slot: ValueId) -> Result<()> {
    let bad = || {
        fail(
            "sspstrong",
            "unsupported guarded Linux signal mask data flow",
        )
    };
    let abi = owner.source_abi.as_ref().ok_or_else(bad)?;
    if module.target.triple.starts_with("x86_64-") {
        if abi.target_cpu.as_deref() != Some("x86-64")
            || abi.target_features.as_deref() != Some("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
        {
            return Err(bad());
        }
    } else if super::native_branch_protection::linux_register_target(module, abi).is_none() {
        return Err(bad());
    }
    let [how, set, old] = owner.params.as_slice() else {
        return Err(bad());
    };
    let [start, check, copy, exit] = owner.blocks.as_slice() else {
        return Err(bad());
    };
    let ext: &[&str] = if module.target.triple.starts_with("riscv64-") {
        &["signext"]
    } else {
        &[]
    };
    let [mode_attrs, input_attrs, output_attrs] = owner.signature.param_attributes.as_slice()
    else {
        return Err(bad());
    };
    if mode_attrs.as_slice() != ext
        || owner.signature.result_attributes.as_slice() != ext
        || !input_attrs.is_empty()
        || !output_attrs.is_empty()
    {
        return Err(bad());
    }
    let scalar = |ty| matches!(module.types.get(ty), Some(Type::Int { bits: 32 }));
    let pointer = |ty| {
        matches!(
            module.types.get(ty),
            Some(Type::Pointer { address_space: 0 })
        )
    };
    if !scalar(how.ty)
        || !scalar(owner.signature.result)
        || !pointer(set.ty)
        || !pointer(old.ty)
        || owner.entry != Some(start.id)
        || !matches!(start.terminator, Terminator::Branch { on_true, on_false, .. }
            if on_true == exit.id && on_false == check.id)
        || !matches!(check.terminator, Terminator::Branch { on_true, on_false, .. }
            if on_true == exit.id && on_false == copy.id)
        || !matches!(copy.terminator, Terminator::Jump { target } if target == exit.id)
        || !matches!(exit.terminator, Terminator::Return { .. })
    {
        return Err(bad());
    }
    let uses = |operand: &Operand, value| matches!(operand, Operand::Value { id } if *id == value);
    let result = |inst: &Instruction| inst.result.map(|v| v.id).ok_or_else(bad);
    let literal = |operand: &Operand, expected: &str| matches!(operand, Operand::Int { bits, .. } if bits == expected);
    let branch = |block: &Block, id| matches!(&block.terminator, Terminator::Branch { condition, .. } if uses(condition, id));
    let word = |inst: &Instruction, src| {
        matches!(&inst.operation, Operation::Load { pointer, alignment: 8, volatile: false }
            if uses(pointer, src))
            && inst
                .result
                .is_some_and(|v| matches!(module.types.get(v.ty), Some(Type::Int { bits: 64 })))
    };
    let and = |inst: &Instruction, src, mask| {
        matches!(&inst.operation, Operation::Binary { kind: BinaryOp::And, lhs, rhs, flags }
            if flags.is_empty() && uses(lhs, src) && literal(rhs, mask))
    };
    let [_, _, test] = start.instructions.as_slice() else {
        return Err(bad());
    };
    let [load, mask, clear] = check.instructions.as_slice() else {
        return Err(bad());
    };
    let [transfer, read, filter, write] = copy.instructions.as_slice() else {
        return Err(bad());
    };
    // The glibc set uses bit (signum - 1). The test and its complement
    // must protect both internal signals 32 and 33.
    if !matches!(&test.operation, Operation::ICmp { predicate: IntPredicate::Eq, lhs, rhs: Operand::Null { .. } }
            if uses(lhs, set.id))
        || !branch(start, result(test)?)
        || !word(load, set.id)
        || !and(mask, result(load)?, "6442450944")
        || !matches!(&clear.operation, Operation::ICmp { predicate: IntPredicate::Eq, lhs, rhs }
            if uses(lhs, result(mask)?) && literal(rhs, "0"))
        || !branch(check, result(clear)?)
        || !matches!(&transfer.operation, Operation::MemoryCopy { destination, source,
            length: Operand::Int { ty, bits }, destination_alignment: 8, source_alignment: 8,
            volatile: false, allow_overlap: false } if bits == "128" && uses(destination, slot)
            && uses(source, set.id) && matches!(module.types.get(*ty), Some(Type::Int { bits: 64 })))
        || !word(read, slot)
        || !and(filter, result(read)?, "18446744067267100671")
        || !matches!(&write.operation, Operation::Store { pointer, value, alignment: 8, volatile: false }
            if uses(pointer, slot) && uses(value, result(filter)?))
    {
        return Err(bad());
    }
    let (phi, rest) = exit.instructions.split_first().ok_or_else(bad)?;
    let Operation::Phi { incoming } = &phi.operation else {
        return Err(bad());
    };
    let chosen = phi.result.ok_or_else(bad)?;
    if !pointer(chosen.ty)
        || incoming.len() != 3
        || !incoming
            .iter()
            .any(|e| e.block == start.id && matches!(e.value, Operand::Null { .. }))
        || !incoming
            .iter()
            .any(|e| e.block == check.id && uses(&e.value, set.id))
        || !incoming
            .iter()
            .any(|e| e.block == copy.id && uses(&e.value, slot))
    {
        return Err(bad());
    }
    let x86 = module.target.triple.starts_with("x86_64-");
    let n = if x86 { 2 } else { 3 };
    let Some((casts, tail)) = rest.split_at_checked(n) else {
        return Err(bad());
    };
    let [call, status, failed, error, selected, _] = tail else {
        return Err(bad());
    };
    let Operation::LinuxSyscall { arguments, .. } = &call.operation else {
        return Err(bad());
    };
    let cast = |dst: &Operand, expected, src| {
        casts.iter().any(|inst| {
            inst.result.is_some_and(|v| uses(dst, v.id))
                && matches!(&inst.operation, Operation::Cast { kind, value }
                    if *kind == expected && uses(value, src))
        })
    };
    let [mode, input, output, _] = arguments.as_slice() else {
        return Err(bad());
    };
    let valid_mode = if x86 {
        uses(mode, how.id)
    } else {
        cast(mode, CastOp::SExt, how.id)
    };
    if !super::native_platform::signal_mask(module, &call.operation)
        || !valid_mode
        || !cast(input, CastOp::PtrToInt, chosen.id)
        || !cast(output, CastOp::PtrToInt, old.id)
        || !matches!(&status.operation, Operation::Cast { kind: CastOp::Trunc, value }
            if uses(value, result(call)?))
        || !status.result.is_some_and(|v| scalar(v.ty))
        || !matches!(&failed.operation, Operation::ICmp { predicate: IntPredicate::Ugt, lhs, rhs }
            if uses(lhs, result(status)?) && literal(rhs, "4294963200"))
        || !matches!(&error.operation, Operation::Binary { kind: BinaryOp::Sub, lhs, rhs, flags }
            if literal(lhs, "0") && uses(rhs, result(status)?) && flags.as_slice() == ["nsw"])
        || !matches!(&selected.operation, Operation::Select { condition, on_true, on_false }
            if uses(condition, result(failed)?) && uses(on_true, result(error)?) && literal(on_false, "0"))
        || !matches!(&exit.terminator, Terminator::Return { value: Some(value) }
            if uses(value, result(selected)?))
    {
        return Err(bad());
    }
    Ok(())
}

/// LLVM 22's strong heuristic examines source alloca instructions. Recheck
/// the complete imported body, including cold blocks. The non-inlining
/// emitter's private spills do not create addressable source objects.
/// A source guard is distinct from the legacy, storage-free strong policy.
/// Verify the whole frame and its exits, including unreachable blocks. This
/// check never infers an ABI or helper signature from an arbitrary spelling.
fn verify_fixed_stack_guard(module: &NativeModule) -> Result<()> {
    if !module.has_linux_stack_guard() {
        return Ok(());
    }
    let invalid = || {
        fail(
            "sspstrong",
            "invalid fixed Linux stack guard or storage witness",
        )
    };
    let [policy] = module.stack_protection.as_slice() else {
        return Err(invalid());
    };
    let guard = policy.guard.ok_or_else(invalid)?;
    super::native_module_symbols::verify_linux_layout(module)?;
    let t = &module.target;
    let mask = t.linux_syscall_profile.is_some();
    let profiles = if mask {
        t.strict_fp_profile == Some(StrictFpProfile::IntegerLinuxSyscallV1)
            && guard.bytes == 128
            && module.aliases.len() == 2
    } else {
        matches!(
            t.strict_fp_profile,
            None | Some(StrictFpProfile::IntegerOnlyV1)
        ) && module.aliases.is_empty()
    };
    if module.provenance.linux_stack_guard_function.as_ref() != Some(&policy.function)
        || policy.buffer_size != 8
        || guard.alignment != 8
        || guard.bytes == 0
        || !guard.bytes.is_multiple_of(8)
        || t.tls_profile != Some(TlsProfile::LinuxElfStaticNonpreemptiveV1)
        || t.atomic_profile.is_some()
        || t.wide_volatile_profile.is_some()
        || !profiles
        || !module.globals.is_empty()
        || !module.comdats.is_empty()
        || !module.initial_exec_tls_aliases.is_empty()
        || !module.provenance.x86_record_callbacks.is_empty()
        || !module.provenance.linux_record_callbacks.is_empty()
        || module.has_thread_pointer_read()
        || module.has_x86_fs_access()
        || !module.provenance.x86_pointer_rotates.is_empty()
    {
        return Err(invalid());
    }
    const FAILURE: &str = "__stack_chk_fail_local";
    const GUARD: &str = "__stack_chk_guard";
    const SOURCE: &str = "__stack_chk_fail";
    let effects = super::native_module_symbols::verify(module)?;
    let program = module.elf_module_symbols.as_ref().ok_or_else(invalid)?;
    let mut binding = 0;
    let mut hidden = 0;
    for stmt in &program.statements {
        match &stmt.operation {
            ElfModuleSymbolOperation::Assign { alias, target }
                if alias == SOURCE && target == FAILURE && hidden == 1 =>
            {
                binding += 1
            }
            ElfModuleSymbolOperation::Hidden { symbol } if symbol == FAILURE => hidden += 1,
            ElfModuleSymbolOperation::Assign { alias, target }
                if [SOURCE, FAILURE, GUARD]
                    .iter()
                    .any(|name| alias == name || target == name) =>
            {
                return Err(invalid())
            }
            _ => {}
        }
    }
    if (binding, hidden) != (1, 1)
        || effects.versions.len() != if mask { 2 } else { 0 }
        || !effects
            .undefined
            .get(FAILURE)
            .is_some_and(|e| !e.typed_declaration && e.effective_visibility == Visibility::Hidden)
    {
        return Err(invalid());
    }
    let mut markers = BTreeSet::new();
    for f in &module.functions {
        if f.linkage != "external"
            || f.comdat.is_some()
            || f.entry.is_some() != (f.name == policy.function)
            || !f.control_effects.is_empty()
            || !f.call_target_constraints.is_empty()
            || f.managed_method.is_some()
            || f.exception_handling.is_some()
            || matches!(f.name.as_str(), FAILURE | GUARD | SOURCE)
        {
            return Err(invalid());
        }
        if let Some(name) = f.intrinsic.as_deref() {
            if name != f.name
                || f.entry.is_some()
                || !(matches!(name, "llvm.lifetime.start.p0" | "llvm.lifetime.end.p0")
                    || mask && name == "llvm.memcpy.p0.p0.i64")
                || !markers.insert(name)
            {
                return Err(invalid());
            }
        } else if !super::native_module_symbols::ordinary_identifier(&f.name) {
            return Err(invalid());
        }
    }
    let owner = module
        .functions
        .iter()
        .find(|f| f.name == policy.function)
        .ok_or_else(invalid)?;
    if mask {
        verify_signal_mask(module, owner, guard.allocation)?;
    }
    let mut counts = [0; 4];
    let mut passed = false;
    let mut calls = 0;
    let mut copies = 0;
    for block in &owner.blocks {
        let returns = match block.terminator {
            Terminator::Return { .. } => {
                counts[3] += 1;
                true
            }
            Terminator::Jump { .. } | Terminator::Branch { .. } => false,
            _ => return Err(invalid()),
        };
        for (i, inst) in block.instructions.iter().enumerate() {
            let entry = Some(block.id) == owner.entry;
            match &inst.operation {
                Operation::Alloca {
                    size, alignment, ..
                } if entry
                    && i == 0
                    && *size == guard.bytes
                    && *alignment == guard.alignment
                    && inst.result.is_some_and(|v| v.id == guard.allocation) =>
                {
                    counts[0] += 1
                }
                Operation::Lifetime {
                    pointer: Operand::Value { id },
                    end,
                } if *id == guard.allocation && inst.result.is_none() => {
                    if *end && returns && i + 1 == block.instructions.len() {
                        counts[2] += 1;
                    } else if !end && entry && i == 1 {
                        counts[1] += 1;
                    } else {
                        return Err(invalid());
                    }
                }
                Operation::Call {
                    callee: Operand::Symbol { name, .. },
                    args,
                    control_effects,
                    ..
                } if !mask && name != &owner.name && control_effects.is_empty() => {
                    passed |= args
                        .iter()
                        .any(|a| matches!(a, Operand::Value { id } if *id == guard.allocation));
                }
                Operation::ICmp { .. } | Operation::Phi { .. } => {}
                Operation::MemoryCopy { .. } if mask => copies += 1,
                Operation::LinuxSyscall { .. } if mask => calls += 1,
                Operation::Load {
                    volatile: false, ..
                }
                | Operation::Store {
                    volatile: false, ..
                }
                | Operation::Binary {
                    kind: BinaryOp::And | BinaryOp::Sub,
                    ..
                }
                | Operation::Cast {
                    kind: CastOp::PtrToInt | CastOp::SExt | CastOp::Trunc,
                    ..
                }
                | Operation::Select { .. }
                    if mask => {}
                _ => return Err(invalid()),
            }
        }
    }
    if mask {
        passed = markers.remove("llvm.memcpy.p0.p0.i64") && (copies, calls) == (1, 1);
    }
    if markers.len() != 2 || counts != [1; 4] || !passed {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn verify_stack_protection(module: &NativeModule) -> Result<()> {
    verify_fixed_stack_guard(module)?;
    if module.stack_protection.is_empty() {
        return Ok(());
    }
    if !matches!(
        module.target.triple.as_str(),
        "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu" | "riscv64-unknown-linux-gnu"
    ) || module.target.pointer_bits != 64
        || !module.target.little_endian
    {
        return Err(fail("sspstrong", "unsupported stack protection target"));
    }
    let functions: HashMap<_, _> = module
        .functions
        .iter()
        .enumerate()
        .map(|(index, function)| (function.name.as_str(), (index, function)))
        .collect();
    // An aggregate result may create a caller-owned frame object whose
    // address is passed to the callee even without an explicit LLVM sret.
    // Keep both ends of a direct call inside the scalar ABI on every target.
    let scalar = |ty: TypeId| {
        matches!(
            module.types.get(ty),
            Some(Type::Int { bits: 1..=64 } | Type::Pointer { address_space: 0 })
        )
    };
    let ordinary = |sig: &Signature| {
        sig.abi == "c"
            && !sig.variadic
            && sig.return_storage.is_none()
            && sig.argument_storage.is_empty()
            && (matches!(module.types.get(sig.result), Some(Type::Void)) || scalar(sig.result))
            && sig.params.iter().copied().all(scalar)
            && sig
                .param_attributes
                .iter()
                .flatten()
                .chain(&sig.result_attributes)
                .all(|attr| matches!(attr.as_str(), "signext" | "zeroext"))
    };
    if module.has_linux_stack_guard() && module.functions.iter().any(|f| !ordinary(&f.signature)) {
        return Err(fail(
            "sspstrong",
            "guarded owners require ordinary fixed C declarations",
        ));
    }
    let mut last = None;
    for policy in &module.stack_protection {
        let name = policy.function.as_str();
        let Some(&(index, function)) = functions.get(name) else {
            return Err(fail(name, "missing sspstrong function"));
        };
        if last.is_some_and(|previous| index <= previous)
            || policy.kind != StackProtectionKind::Strong
            || policy.buffer_size == 0
            || function.entry.is_none()
            || function.intrinsic.is_some()
            || function.managed_method.is_some()
            || function.exception_handling.is_some()
            || function.control_effects.returns_twice
            || !ordinary(&function.signature)
        {
            return Err(fail(name, "invalid or out-of-order sspstrong definition"));
        }
        last = Some(index);
        for block in &function.blocks {
            if matches!(
                block.terminator,
                Terminator::IndirectBranch { .. }
                    | Terminator::Invoke { .. }
                    | Terminator::Resume { .. }
            ) {
                return Err(fail(name, "unsupported sspstrong transfer"));
            }
            for (index, inst) in block.instructions.iter().enumerate() {
                match &inst.operation {
                    Operation::Alloca { .. } if policy.guard.is_some() => {}
                    Operation::Alloca { .. } => {
                        return Err(fail(
                            name,
                            "sspstrong storage requires stack guard lowering",
                        ))
                    }
                    op if super::native_platform::x86_futex(module, op)
                        || super::native_platform::signal_mask(module, op) => {}
                    Operation::LinuxSyscall { .. }
                    | Operation::FpRegisterBarrier { .. }
                    | Operation::LandingPad { .. }
                    | Operation::EhTypeId { .. } => {
                        return Err(fail(name, "unsupported operation in sspstrong definition"))
                    }
                    Operation::Call {
                        callee,
                        signature,
                        control_effects,
                        ..
                    } => {
                        // Branch verification has already checked the entire record
                        // loop, including the register call and the following load.
                        if super::native_branch_protection::record_call_site(
                            module, name, block.id, index,
                        ) {
                            continue;
                        }
                        let Operand::Symbol { name: target, .. } = callee else {
                            return Err(fail(name, "sspstrong requires direct calls"));
                        };
                        if !ordinary(signature)
                            || control_effects.returns_twice
                            || !functions.get(target.as_str()).is_some_and(|(_, f)| {
                                ordinary(&f.signature)
                                    && !f.control_effects.returns_twice
                                    && f.intrinsic.is_none()
                                    && f.managed_method.is_none()
                            })
                        {
                            return Err(fail(name, "sspstrong requires ordinary fixed C calls"));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// Recheck each source witness against its exact integer expansion. Source
/// presence and the srcloc value are checked by independent LLVM replay.
/// Return exactly the straight-line operations eligible for the CET policy.
/// Ordinary graph verification separately establishes SSA and operand types.
pub(super) fn verify_x86_pointer_rotates(
    module: &NativeModule,
) -> Result<BTreeSet<(&str, BlockId, usize)>> {
    let mut covered = BTreeSet::new();
    let sites = &module.provenance.x86_pointer_rotates;
    if sites.is_empty() {
        return Ok(covered);
    }
    let context = "x86 pointer rotate";
    if module.target.triple != "x86_64-unknown-linux-gnu"
        || module.target.strict_fp_profile != Some(StrictFpProfile::IntegerOnlyV1)
        || module.target.linux_syscall_profile.is_some()
        || !integral_default_64_pointer_profile(module)?
    {
        return Err(fail(
            context,
            "expected integral 64-bit Linux x86 pointer profile",
        ));
    }
    let mut blocks = HashMap::new();
    let mut inputs = HashMap::new();
    for (f, function) in module.functions.iter().enumerate() {
        // A source register width does not permit changing its LLVM type.
        let mut record = |value: &Value| {
            let profile = match module.types.get(value.ty) {
                Some(Type::Pointer { address_space: 0 }) => X86PointerRotateProfile::Rol17,
                Some(Type::Int { bits: 64 }) => X86PointerRotateProfile::Ror17I64,
                _ => return,
            };
            inputs.insert((f, value.id), profile);
        };
        for param in &function.params {
            record(param);
        }
        for (b, block) in function.blocks.iter().enumerate() {
            for result in block.instructions.iter().filter_map(|i| i.result.as_ref()) {
                record(result);
            }
            if let Terminator::Invoke {
                result: Some(value),
                ..
            } = &block.terminator
            {
                record(value);
            }
            blocks.insert((function.name.as_str(), block.id), (f, b, function, block));
        }
    }
    let mut previous = None;
    for witness in sites {
        // A pointer rotation surrounds the four integer operations with
        // two casts. A scalar rotation never passes through a pointer.
        let (offset, count, first_shift, second_shift) = match witness.profile {
            X86PointerRotateProfile::Rol17 => (1, 6, BinaryOp::Shl, BinaryOp::LShr),
            X86PointerRotateProfile::Ror17I64 => (0, 4, BinaryOp::LShr, BinaryOp::Shl),
        };
        let site = &witness.site;
        let Some(&(f, b, function, block)) = blocks.get(&(site.function.as_str(), site.block))
        else {
            return Err(fail(context, "missing source block"));
        };
        if let Some(abi) = &function.source_abi {
            if abi.target_cpu.as_deref() != Some("x86-64")
                || abi.target_features.as_deref() != Some("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
            {
                return Err(fail(context, "unsupported source ABI"));
            }
        }
        let first = witness.instruction;
        if previous.is_some_and(|(pf, pb, ps, end)| {
            (f, b) < (pf, pb)
                || ((f, b) == (pf, pb) && (site.source_instruction <= ps || first < end))
        }) {
            return Err(fail(
                context,
                "duplicate, overlapping or reordered source sites",
            ));
        }
        if let Some(debug) = &module.provenance.debug_metadata_source {
            let location = debug
                .functions
                .get(f)
                .and_then(|function| function.blocks.get(b))
                .and_then(|block| block.instructions.get(site.source_instruction));
            if !matches!(location, Some(row) if row.instruction == first && row.instruction_count == count
                    && row.opcode == 45 && row.intrinsic.is_none())
            {
                return Err(fail(context, "source instruction span changed"));
            }
        }
        let Some(graph) = block
            .instructions
            .get(first..)
            .and_then(|tail| tail.get(..count))
        else {
            return Err(fail(context, "truncated expansion"));
        };
        previous = Some((f, b, site.source_instruction, first + graph.len()));
        let mut results = Vec::with_capacity(count);
        for (index, row) in graph.iter().enumerate() {
            let Some(result) = &row.result else {
                return Err(fail(context, "missing expansion result"));
            };
            let valid = if index == 5 {
                matches!(
                    module.types.get(result.ty),
                    Some(Type::Pointer { address_space: 0 })
                )
            } else {
                matches!(module.types.get(result.ty), Some(Type::Int { bits: 64 }))
            };
            if !valid {
                return Err(fail(context, "incorrect expansion type"));
            }
            results.push(result);
        }
        let input = if offset == 0 {
            witness.input
        } else {
            if !matches!(&graph[0].operation, Operation::Cast {kind:CastOp::PtrToInt,value:Operand::Value{id}} if *id == witness.input)
                || !matches!(&graph[5].operation, Operation::Cast {kind:CastOp::IntToPtr,value:Operand::Value{id}} if *id == results[4].id)
            {
                return Err(fail(context, "changed register rotation graph"));
            }
            results[0].id
        };
        let core = &graph[offset..];
        let ids = &results[offset..];
        let shift = |index: usize, expected: BinaryOp, amount: &str| {
            matches!(&core[index].operation, Operation::Binary {
                kind, lhs: Operand::Value { id }, rhs: Operand::Int { ty, bits }, flags
            } if *kind == expected && *id == ids[0].id && *ty == results[0].ty && bits == amount && flags.is_empty())
        };
        if !matches!(&core[0].operation, Operation::Freeze {value:Operand::Value{id}} if *id == input)
            || !shift(1, first_shift, "17")
            || !shift(2, second_shift, "47")
            || !matches!(&core[3].operation, Operation::Binary {kind:BinaryOp::Or,
                lhs:Operand::Value{id:left},rhs:Operand::Value{id:right},flags}
                if *left == ids[1].id && *right == ids[2].id && flags.is_empty())
            || inputs.get(&(f, witness.input)) != Some(&witness.profile)
            || results[count - 1].id != witness.result
        {
            return Err(fail(context, "changed register rotation graph"));
        }
        covered.extend((first..first + graph.len()).map(|i| (function.name.as_str(), block.id, i)));
    }
    Ok(covered)
}

/// Validate a complete module before target-specific support checks/emission.
pub fn verify(module: &NativeModule) -> Result<()> {
    super::native_module_symbols::verify(module)?;
    super::native_platform::verify(module)?;
    if !module.initial_exec_tls_aliases.is_empty() && !module.is_initial_exec_tls_storage() {
        return Err(fail("aliases", "invalid initial-exec TLS storage unit"));
    }
    super::native_branch_protection::verify(module)?;
    verify_stack_protection(module)?;
    if module.format != FORMAT {
        return Err(fail("format", "unsupported native module format"));
    }
    if module.name.trim().is_empty() {
        return Err(fail("name", "module name must be present"));
    }
    match module.semantics {
        Semantics::LlvmDefinedBehaviorV1 => {}
    }
    if !sha256(&module.provenance.input_sha256) {
        return Err(fail("provenance", "input_sha256 must be a SHA-256 digest"));
    }
    for text in [
        &module.provenance.frontend,
        &module.provenance.frontend_version,
        &module.provenance.importer,
        &module.provenance.importer_version,
    ] {
        if text.trim().is_empty() {
            return Err(fail(
                "provenance",
                "frontend/importer names and versions must be present",
            ));
        }
    }
    if module.provenance.source_function_count != module.functions.len()
        || module.provenance.source_global_count != module.globals.len()
        || module.provenance.source_alias_count != module.aliases.len()
        || module.provenance.referenced_comdat_count != module.comdats.len()
    {
        return Err(fail(
            "provenance",
            "source declaration/definition inventory does not match module",
        ));
    }
    debug_metadata_source(module)?;
    comdats(module)?;
    super::native_eh::validate_resume_interface(module)?;
    let data_layout = DataLayout::parse(module)?;
    let literal_pointer_profile = integral_default_pointer_profile(module, &data_layout);
    let native_tls_profile = module.target.tls_profile.is_some();
    let atomic_pointer_profile = module.target.pointer_bits == 64
        && module.target.little_endian
        && data_layout.pointers[&0].size == 8
        && data_layout.pointer_indices[&0] == 64
        && !data_layout.non_integral.contains(&0)
        && data_layout.default_spaces == [0; 3];
    if module.target.atomic_profile.is_some() && !atomic_pointer_profile {
        return Err(fail("target", "coherent RAM atomic profile requires integral AS0 little-endian 64-bit pointers/indices and default address spaces"));
    }
    if module.target.wide_volatile_profile.is_some() {
        let parts: Vec<_> = module.target.triple.split('-').collect();
        let elf = (parts.len() == 3 || parts.len() == 4)
            && parts.get(1).is_some_and(|vendor| !vendor.is_empty())
            && ((parts.get(2) == Some(&"linux")
                && parts.len() == 4
                && matches!(parts.get(3), Some(&"gnu" | &"musl")))
                || (parts.get(2) == Some(&"none")
                    && (parts.len() == 3 || matches!(parts.get(3), Some(&"elf" | &"eabi")))));
        let bare_rv = module.target.triple == "riscv64"
            && matches!(module.target.abi.as_deref(), Some("lp64" | "lp64d"));
        if !literal_pointer_profile
            || !matches!(
                parts.first().copied(),
                Some("x86_64" | "aarch64" | "riscv64")
            )
            || !(elf || bare_rv)
            || (parts.first().copied() == Some("riscv64")
                && !matches!(module.target.abi.as_deref(), None | Some("lp64" | "lp64d")))
            || (parts.first().copied() != Some("riscv64") && module.target.abi.is_some())
        {
            return Err(fail("target", "ordinary-RAM wide volatile profile requires a supported LP64 little-endian ELF target with integral AS0 64-bit pointers/indices and default address spaces"));
        }
    }
    if native_tls_profile {
        // Source access models may be specialized to local-exec only within
        // this declared static Linux image. The declaration is not evidence
        // that the eventual platform has initialized each thread's TLS.
        let triple: Vec<_> = module.target.triple.split('-').collect();
        if !literal_pointer_profile
            || triple.get(2) != Some(&"linux")
            || !matches!(
                triple.first().copied(),
                Some("x86_64" | "aarch64" | "riscv64")
            )
            || (triple.first().copied() == Some("riscv64")
                && !matches!(module.target.abi.as_deref(), None | Some("lp64" | "lp64d")))
        {
            return Err(fail("target", "native TLS profile requires Linux x86-64, AArch64 or RV64 with integral AS0 little-endian 64-bit pointers/indices and default address spaces"));
        }
    }
    opaque_declarations(module)?;
    let mut v = Verifier {
        module,
        data_layout,
        layouts: layouts(module)?,
        symbols: HashMap::new(),
        fast_thread_readers: HashSet::new(),
        metadata_personalities: super::native_eh::metadata_personality_declarations(module),
        literal_pointer_profile,
        native_tls_profile,
        noalias_lists: noalias_metadata(module)?,
        atomic_scopes: atomic_sync_scopes(module)?,
    };
    for function in &module.functions {
        symbol_name(&function.name, "functions")?;
        if function.signature.abi == "fastcc"
            && function.blocks.iter().any(|block| {
                block
                    .instructions
                    .iter()
                    .any(|ins| matches!(ins.operation, Operation::LinuxThreadRead { .. }))
            })
        {
            v.fast_thread_readers.insert(&function.name);
        }
        if v.symbols
            .insert(&function.name, Symbol::Function(function))
            .is_some()
        {
            return Err(fail("functions", "duplicate symbol"));
        }
    }
    for global in &module.globals {
        symbol_name(&global.name, "globals")?;
        if v.symbols
            .insert(&global.name, Symbol::Global(global))
            .is_some()
        {
            return Err(fail("globals", "duplicate global/function symbol"));
        }
    }
    // Reserve every alias spelling before resolving any target, so collisions
    // and unsupported chains do not depend on source-list ordering. The map
    // keeps the alias key while borrowing the original body/storage contract.
    let mut alias_names = BTreeSet::new();
    for alias in &module.aliases {
        symbol_name(&alias.name, "aliases")?;
        symbol_name(&alias.aliasee, &alias.name)?;
        if v.symbols.contains_key(alias.name.as_str()) || !alias_names.insert(alias.name.as_str()) {
            return Err(fail(&alias.name, "duplicate alias/global/function symbol"));
        }
    }
    for (id, ty) in module.types.iter().enumerate() {
        if let Type::Function { signature } = ty {
            let context = format!("types[{id}]");
            if signature
                .params
                .iter()
                .any(|ty| matches!(module.types.get(*ty), Some(Type::Metadata {})))
            {
                v.metadata_signature(signature, &context)?;
                if !module.functions.iter().any(|function| {
                    is_metadata_builtin_intrinsic(&function.name)
                        && function.intrinsic.as_deref() == Some(function.name.as_str())
                        && v.function_value_signature_matches(signature, &function.signature)
                }) {
                    return Err(fail(
                        &context,
                        "metadata function type requires its included owned intrinsic declaration",
                    ));
                }
            } else {
                v.signature(signature, &context)?;
            }
        }
    }
    for alias in &module.aliases {
        if alias_names.contains(alias.aliasee.as_str()) {
            return Err(fail(
                &alias.name,
                "alias chains and cycles require explicit lowering",
            ));
        }
        let target = v.alias(alias)?;
        v.symbols.insert(&alias.name, target);
    }
    for global in &module.globals {
        v.global(global)?;
    }
    let mut managed = BTreeSet::new();
    for function in &module.functions {
        if let Some(method) = &function.managed_method {
            if !sha256(&method.class_sha256)
                || !sha256(&method.code_sha256)
                || [
                    &method.module,
                    &method.loader_namespace,
                    &method.class_name,
                    &method.method_name,
                    &method.descriptor,
                ]
                .iter()
                .any(|s| s.is_empty() || s.as_bytes().contains(&0))
            {
                return Err(fail(
                    &function.name,
                    "managed method identity is incomplete or malformed",
                ));
            }
            if !managed.insert(method) {
                return Err(fail(&function.name, "duplicate managed method identity"));
            }
        }
        v.function(function)?;
    }
    super::native_abi::audit_fast_float_interfaces(module)?;
    // The x86 CET verifier already checks every rotate before granting
    // its exact non-branching expansion an exception to the opcode list.
    if module.x86_branch_protection.is_none() {
        verify_x86_pointer_rotates(module)?;
    }
    verify_strict_fp_profile(module)
}

/// The strict profile is a complete leaf. The source reader checks the
/// original LLVM GEP type. Here offsets are normalized to bytes and
/// TypeIds remain module-local.
fn verify_x87_projection(m: &NativeModule) -> Result<()> {
    let bad = || {
        fail(
            "x87_byval_projection_v1",
            "expected one strict x86-64 SysV component load and return",
        )
    };
    let t = &m.target;
    let triple: Vec<_> = t.triple.split('-').collect();
    if !matches!(triple.as_slice(), ["x86_64", _, "linux", "gnu" | "musl"])
        || t.data_layout
            != "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
        || t.abi.is_some()
        || t.pointer_bits != 64
        || !t.little_endian
        // One explicit realization profile may be inert on this leaf.
        // Its sole nonvolatile load, optional GEP and return below cannot
        // access TLS or perform an atomic operation. No mixed profiles.
        || !matches!(
            (t.tls_profile, t.atomic_profile),
            (None, None)
                | (Some(TlsProfile::LinuxElfStaticNonpreemptiveV1), None)
                | (None, Some(AtomicProfile::CoherentRamV1))
        )
        || t.linux_syscall_profile.is_some()
        || t.wide_volatile_profile.is_some()
        || !m.atomic_sync_scopes.is_empty()
        || !m.initial_exec_tls_aliases.is_empty()
        || !m.globals.is_empty()
        || !m.aliases.is_empty()
        || !m.comdats.is_empty()
        || !m.stack_protection.is_empty()
        || m.elf_module_symbols.is_some()
        || m.x86_branch_protection.is_some()
        || m.aarch64_branch_protection.is_some()
    {
        return Err(bad());
    }
    let [f] = m.functions.as_slice() else {
        return Err(bad());
    };
    let [arg] = f.params.as_slice() else {
        return Err(bad());
    };
    let [block] = f.blocks.as_slice() else {
        return Err(bad());
    };
    let sig = &f.signature;
    let [storage] = sig.argument_storage.as_slice() else {
        return Err(bad());
    };
    let abi = f.source_abi.as_ref().ok_or_else(bad)?;
    if abi.target_cpu.as_deref() != Some("x86-64")
        || abi.target_features.as_deref() != Some("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
        || f.entry != Some(block.id)
        || f.intrinsic.is_some()
        || f.managed_method.is_some()
        || f.exception_handling.is_some()
        || !f.control_effects.is_empty()
        || !f.call_target_constraints.is_empty()
        || f.comdat.is_some()
        || sig.abi != "c"
        || sig.variadic
        || sig.params != [arg.ty]
        || sig.return_storage.is_some()
        || !sig.result_attributes.is_empty()
        || sig.param_attributes.iter().any(|attrs| !attrs.is_empty())
        || storage.param != 0
        || storage.alignment != 16
        || !matches!(
            m.types.get(arg.ty),
            Some(Type::Pointer { address_space: 0 })
        )
        || !matches!(m.types.get(sig.result), Some(Type::Float { bits: 80 }))
        || !matches!(m.types.get(storage.ty), Some(Type::Struct { fields, packed: false })
            if fields.as_slice() == [sig.result, sig.result])
    {
        return Err(bad());
    }
    let (address, load) = match block.instructions.as_slice() {
        [load] => (arg.id, load),
        [Instruction {
            result: Some(ptr),
            operation:
                Operation::Gep {
                    base: Operand::Value { id },
                    offset: Operand::Int { ty, bits },
                    inbounds: true,
                },
        }, load]
            if *id == arg.id
                && ptr.ty == arg.ty
                && bits == "16"
                && matches!(m.types.get(*ty), Some(Type::Int { bits: 64 })) =>
        {
            (ptr.id, load)
        }
        _ => return Err(bad()),
    };
    let Instruction {
        result: Some(component),
        operation:
            Operation::Load {
                pointer: Operand::Value { id },
                alignment: 16,
                volatile: false,
            },
    } = load
    else {
        return Err(bad());
    };
    if *id != address
        || component.ty != sig.result
        || !matches!(&block.terminator, Terminator::Return { value: Some(Operand::Value { id }) }
            if *id == component.id)
    {
        return Err(bad());
    }
    Ok(())
}

/// A required strictfp realization, independently enforced again by emission.
/// Keep every operation/type match exhaustive: new default-profile support
/// must not silently expand this ambient-environment preservation contract.
pub(crate) fn verify_strict_fp_profile(module: &NativeModule) -> Result<()> {
    match module.target.strict_fp_profile {
        None => return Ok(()),
        Some(StrictFpProfile::X87ByvalProjectionV1) => return verify_x87_projection(module),
        Some(
            StrictFpProfile::IntegerOnlyV1
            | StrictFpProfile::IntegerLinuxSyscallV1
            | StrictFpProfile::ScalarDynamicMulV1
            | StrictFpProfile::ScalarDynamicMulRegisterBarrierV1,
        ) => {}
    }
    fn value_type(module: &NativeModule, ty: TypeId) -> Result<()> {
        match module.types.get(ty) {
            Some(Type::Float { bits: 32 | 64 }) if matches!(module.target.strict_fp_profile, Some(StrictFpProfile::ScalarDynamicMulV1 | StrictFpProfile::ScalarDynamicMulRegisterBarrierV1)) => Ok(()),
            Some(Type::Void | Type::Metadata {} | Type::Int { .. } | Type::Pointer { .. }) => Ok(()),
            Some(Type::Struct { fields, .. }) => {
                for ty in fields { value_type(module, *ty)?; }
                Ok(())
            }
            Some(Type::Array { element, .. }) => value_type(module, *element),
            Some(Type::Float { .. } | Type::Vector { .. } | Type::OpaqueStruct { .. }
                | Type::Function { .. }) | None => Err(fail("strict_fp_profile",
                "integer_only_v1 excludes floating-point, vector and unsupported executable value/ABI types")),
        }
    }
    fn signature(module: &NativeModule, sig: &Signature) -> Result<()> {
        value_type(module, sig.result)?;
        for ty in &sig.params {
            value_type(module, *ty)?;
        }
        if let Some(storage) = &sig.return_storage {
            value_type(module, storage.ty)?;
        }
        for copy in &sig.argument_storage {
            value_type(module, copy.ty)?;
        }
        Ok(())
    }
    fn operand(module: &NativeModule, value: &Operand, vectors: &HashSet<ValueId>) -> Result<()> {
        match value {
            Operand::Value { id } if vectors.contains(id) => Err(fail(
                "strict_fp_profile",
                "vector load requires exactly one ordinary same-block store",
            )),
            Operand::Value { .. } => Ok(()),
            Operand::PointerToInteger { ty, pointer } => {
                value_type(module, *ty)?;
                operand(module, pointer, vectors)
            }
            Operand::Aggregate { ty, elements } => {
                value_type(module, *ty)?;
                for element in elements {
                    operand(module, element, vectors)?;
                }
                Ok(())
            }
            Operand::Int { ty, .. }
            | Operand::Float { ty, .. }
            | Operand::PointerBits { ty, .. }
            | Operand::Null { ty }
            | Operand::Symbol { ty, .. }
            | Operand::SymbolOffset { ty, .. }
            | Operand::BlockAddress { ty, .. }
            | Operand::AggregateZero { ty }
            | Operand::Undef { ty }
            | Operand::Poison { ty } => value_type(module, *ty),
        }
    }
    // These stores materialize fully defined bits directly. No vector
    // register argument, arithmetic, FP or pointer relocation is required.
    fn literal_store(module: &NativeModule, value: &Operand) -> Result<bool> {
        if module.target.strict_fp_profile != Some(StrictFpProfile::IntegerOnlyV1) {
            return Ok(false);
        }
        let ty = match value {
            Operand::Aggregate { ty, .. } | Operand::AggregateZero { ty }
                if matches!(module.types.get(*ty), Some(Type::Vector { .. })) => *ty,
            _ => return Ok(false),
        };
        let shape = fixed_vector_layout(module, ty)?;
        let zero = matches!(value, Operand::AggregateZero { .. });
        Ok(match module.types.get(shape.element) {
            Some(Type::Pointer { address_space: 0 }) => zero && shape.len == 2,
            Some(Type::Int { bits: 8 | 16 | 32 | 64 }) => {
                shape.len >= 2
                    && matches!(shape.bit_width, 32 | 64 | 128)
                    && (zero || matches!(value, Operand::Aggregate { elements, .. }
                        if u64::try_from(elements.len()).ok() == Some(shape.len)
                            && elements.iter().all(|lane| matches!(lane, Operand::Int { ty, .. }
                                if *ty == shape.element))))
            }
            _ => false,
        })
    }
    fn binary(kind: BinaryOp) {
        match kind {
            BinaryOp::Add
            | BinaryOp::Sub
            | BinaryOp::Mul
            | BinaryOp::UDiv
            | BinaryOp::SDiv
            | BinaryOp::URem
            | BinaryOp::SRem
            | BinaryOp::Shl
            | BinaryOp::LShr
            | BinaryOp::AShr
            | BinaryOp::And
            | BinaryOp::Or
            | BinaryOp::Xor => {}
        }
    }
    let mut barrier_sites = HashSet::new();
    let mut barrier_locations: BTreeMap<usize, &FpRegisterBarrierSourceLocation> = BTreeMap::new();
    for function in &module.functions {
        signature(module, &function.signature)?;
        for parameter in &function.params {
            value_type(module, parameter.ty)?;
        }
        // Vector SSA values may only carry byte-sized integer lanes from
        // one ordinary load to one later store. Index all results first so
        // even a cold, forward use cannot escape the scalar type check.
        let vectors: HashSet<_> = function
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter_map(|ins| ins.result)
            .filter(|v| matches!(module.types.get(v.ty), Some(Type::Vector { .. })))
            .map(|v| v.id)
            .collect();
        for block in &function.blocks {
            let mut pending = HashSet::new();
            for instruction in &block.instructions {
                if let Some(result) = instruction.result {
                    if vectors.contains(&result.id) {
                        let shape = fixed_vector_layout(module, result.ty)?;
                        if module.target.strict_fp_profile != Some(StrictFpProfile::IntegerOnlyV1)
                            || !matches!(instruction.operation, Operation::Load { volatile: false, .. })
                            || !matches!(module.types.get(shape.element), Some(Type::Int { bits: 8 | 16 | 32 | 64 }))
                            || !matches!(shape.bit_width, 64 | 128)
                        {
                            return Err(fail("strict_fp_profile", "expected ordinary 64/128-bit integer vector copy load"));
                        }
                        pending.insert(result.id);
                    } else {
                        value_type(module, result.ty)?;
                    }
                }
                if let Operation::Store {
                    pointer, value, volatile: false, ..
                } = &instruction.operation
                {
                    let paired = matches!(value, Operand::Value { id } if pending.remove(id));
                    if paired || (instruction.result.is_none() && literal_store(module, value)?) {
                        operand(module, pointer, &vectors)?;
                        continue;
                    }
                }
                for value in instruction_operands(&instruction.operation) {
                    operand(module, value, &vectors)?;
                }
                match &instruction.operation {
                    Operation::Binary { kind, .. } | Operation::IntegerOverflow { kind, .. } => {
                        binary(*kind)
                    }
                    Operation::Cast { kind, .. } => match kind {
                        CastOp::Trunc
                        | CastOp::ZExt
                        | CastOp::SExt
                        | CastOp::PtrToInt
                        | CastOp::IntToPtr
                        | CastOp::Bitcast => {}
                        CastOp::FpTrunc
                        | CastOp::FpExt
                        | CastOp::FpToUi
                        | CastOp::FpToSi
                        | CastOp::UiToFp
                        | CastOp::SiToFp => {
                            return Err(fail(
                                "strict_fp_profile",
                                "integer_only_v1 excludes floating-point conversion operations",
                            ))
                        }
                    },
                    Operation::FpRegisterBarrier { source, .. } => {
                        if module.target.strict_fp_profile
                            != Some(StrictFpProfile::ScalarDynamicMulRegisterBarrierV1)
                            || !barrier_sites.insert((
                                source.site.function.as_str(),
                                source.site.block,
                                source.site.source_instruction,
                            ))
                        {
                            return Err(fail("strict_fp_profile", "register barrier requires its distinct ordered profile and unique source site"));
                        }
                        if let Some(location) = &source.srcloc {
                            if let Some(old) = barrier_locations.get(&location.node) {
                                if *old != location {
                                    return Err(fail(
                                        "register barrier",
                                        "contextual srcloc node identity changed",
                                    ));
                                }
                            } else {
                                if location.node != barrier_locations.len()
                                    || location.storage == NoAliasNodeStorage::Uniqued
                                        && barrier_locations.values().any(|old| {
                                            old.storage == NoAliasNodeStorage::Uniqued
                                                && old.operands == location.operands
                                        })
                                {
                                    return Err(fail(
                                        "register barrier",
                                        "srcloc node order or uniqued tuple identity changed",
                                    ));
                                }
                                barrier_locations.insert(location.node, location);
                            }
                        }
                    }
                    Operation::ConstrainedFloatBinary {
                        kind,
                        rounding,
                        exceptions,
                        ..
                    } => {
                        if !matches!(
                            module.target.strict_fp_profile,
                            Some(
                                StrictFpProfile::ScalarDynamicMulV1
                                    | StrictFpProfile::ScalarDynamicMulRegisterBarrierV1
                            )
                        ) || *kind != FloatBinaryOp::Mul
                            || *rounding != ConstrainedFpRounding::Dynamic
                            || *exceptions != ConstrainedFpExceptions::Ignore
                        {
                            return Err(fail(
                                "strict_fp_profile",
                                "unsupported constrained scalar multiply environment",
                            ));
                        }
                    }
                    Operation::FloatNeg { flags, .. } | Operation::FloatAbs { flags, .. }
                        if matches!(
                            module.target.strict_fp_profile,
                            Some(
                                StrictFpProfile::ScalarDynamicMulV1
                                    | StrictFpProfile::ScalarDynamicMulRegisterBarrierV1
                            )
                        ) && *flags == FastMathFlags::default() => {}
                    Operation::FloatBinary { .. }
                    | Operation::FloatNeg { .. }
                    | Operation::FloatAbs { .. }
                    | Operation::FCmp { .. }
                    | Operation::ExtractElement { .. }
                    | Operation::InsertElement { .. }
                    | Operation::ShuffleVector { .. }
                    | Operation::VectorReduceAdd { .. } => {
                        return Err(fail(
                            "strict_fp_profile",
                            "integer_only_v1 excludes floating-point and vector operations",
                        ))
                    }
                    Operation::AtomicRmw { kind, .. } => match kind {
                        AtomicRmwOp::Fadd
                        | AtomicRmwOp::Fsub
                        | AtomicRmwOp::Fmax
                        | AtomicRmwOp::Fmin
                        | AtomicRmwOp::Fmaximum
                        | AtomicRmwOp::Fminimum => {
                            return Err(fail(
                                "strict_fp_profile",
                                "integer_only_v1 excludes floating-point atomic operations",
                            ))
                        }
                        AtomicRmwOp::Xchg
                        | AtomicRmwOp::Add
                        | AtomicRmwOp::Sub
                        | AtomicRmwOp::And
                        | AtomicRmwOp::Nand
                        | AtomicRmwOp::Or
                        | AtomicRmwOp::Xor
                        | AtomicRmwOp::Max
                        | AtomicRmwOp::Min
                        | AtomicRmwOp::Umax
                        | AtomicRmwOp::Umin
                        | AtomicRmwOp::UincWrap
                        | AtomicRmwOp::UdecWrap
                        | AtomicRmwOp::UsubCond
                        | AtomicRmwOp::UsubSat => {}
                    },
                    Operation::LinuxSyscall { source, .. } => {
                        if module.target.strict_fp_profile
                            != Some(StrictFpProfile::IntegerLinuxSyscallV1)
                        {
                            return Err(fail(
                                "strict_fp_profile",
                                "integer_only_v1 excludes Linux platform operations",
                            ));
                        }
                        signature(module, &source.signature)?;
                    }
                    Operation::Call {
                        signature: call, ..
                    } => signature(module, call)?,
                    Operation::Trap {}
                    | Operation::Assume { .. }
                    | Operation::NoAliasScopeDecl { .. }
                    | Operation::Lifetime { .. }
                    | Operation::MemorySet { .. }
                    | Operation::MemoryCopy { .. }
                    | Operation::IntegerMinMax { .. }
                    | Operation::IntegerPopulationCount { .. }
                    | Operation::IntegerCountLeadingZeros { .. }
                    | Operation::IntegerAbs { .. }
                    | Operation::ICmp { .. }
                    | Operation::Select { .. }
                    | Operation::Freeze { .. }
                    | Operation::ExtractValue { .. }
                    | Operation::InsertValue { .. }
                    | Operation::Alloca { .. }
                    | Operation::FrameAddress { .. }
                    | Operation::LinuxThreadRead { .. }
                    | Operation::ThreadPointer { .. }
                    | Operation::X86FrameStackPointer { .. }
                    | Operation::X86FsLoad64 { .. }
                    | Operation::X86FsLoadPtr { .. }
                    | Operation::X86FsStorePtr { .. }
                    | Operation::ThreadLocalAddress { .. }
                    | Operation::Gep { .. }
                    | Operation::PtrMask { .. }
                    | Operation::Load { .. }
                    | Operation::Store { .. }
                    | Operation::AtomicLoad { .. }
                    | Operation::AtomicStore { .. }
                    | Operation::AtomicFence { .. }
                    | Operation::AtomicCompareExchange { .. }
                    | Operation::LandingPad { .. }
                    | Operation::EhTypeId { .. }
                    | Operation::Phi { .. } => {}
                }
            }
            if !pending.is_empty() {
                return Err(fail("strict_fp_profile", "integer vector copy load lacks a same-block store"));
            }
            match &block.terminator {
                Terminator::Return { value: Some(value) }
                | Terminator::Branch {
                    condition: value, ..
                }
                | Terminator::Switch {
                    condition: value, ..
                }
                | Terminator::Resume { value }
                | Terminator::IndirectBranch { address: value, .. } => operand(module, value, &vectors)?,
                Terminator::Invoke {
                    callee,
                    signature: call,
                    args,
                    result,
                    ..
                } => {
                    signature(module, call)?;
                    if let Some(result) = result {
                        value_type(module, result.ty)?;
                    }
                    for value in std::iter::once(callee).chain(args) {
                        operand(module, value, &vectors)?;
                    }
                }
                Terminator::Return { value: None }
                | Terminator::Jump { .. }
                | Terminator::Unreachable => {}
            }
        }
    }
    Ok(())
}

impl<'a> Verifier<'a> {
    fn alias(&self, alias: &Alias) -> Result<Symbol<'a>> {
        let context = format!("alias {:?}", alias.name);
        // Aliases never create a declaration, a body, or a relocation. LLVM's
        // available_externally aliases need a separate non-emission contract;
        // extern_weak/common/appending are not definition-alias linkage kinds.
        if !matches!(
            alias.linkage.as_str(),
            "private" | "internal" | "external" | "weak" | "linkonce" | "linkonce_odr" | "weak_odr"
        ) {
            return Err(fail(&context, "unsupported definition-alias linkage"));
        }
        visibility(&alias.linkage, alias.visibility, &context)?;
        let alias_type = self.ty(alias.ty, &context)?;
        let target = self
            .symbols
            .get(alias.aliasee.as_str())
            .copied()
            .ok_or_else(|| fail(&context, "alias references unknown same-module symbol"))?;
        match target {
            Symbol::Function(function) => {
                if function.entry.is_none() || function.linkage == "available_externally" {
                    return Err(fail(&context, "alias target must be an emitted definition"));
                }
                if self.fast_thread_readers.contains(function.name.as_str()) {
                    return Err(fail(&context, "fastcc thread reader cannot be aliased"));
                }
                if !function.signature.argument_storage.is_empty() {
                    return Err(fail(
                        &context,
                        "byval function alias requires an explicit ABI path",
                    ));
                }
                if function.intrinsic.is_some() {
                    return Err(fail(
                        &context,
                        "alias cannot reference an intrinsic address",
                    ));
                }
                let Type::Function { signature } = alias_type else {
                    return Err(fail(
                        &context,
                        "function alias requires a function value type",
                    ));
                };
                // LLVM function value types contain parameter/result types and
                // varargs, not a declaration's ABI extension attributes. Calls
                // through this spelling still compare the actual target ABI.
                if signature.params.len() != function.signature.params.len()
                    || signature.variadic != function.signature.variadic
                {
                    return Err(fail(&context, "function alias value type mismatch"));
                }
                self.same_type(signature.result, function.signature.result, &context)?;
                for (lhs, rhs) in signature.params.iter().zip(&function.signature.params) {
                    self.same_type(*lhs, *rhs, &context)?;
                }
                if !self.function_value_signature_matches(signature, &function.signature) {
                    return Err(fail(&context, "function alias ABI contract mismatch"));
                }
            }
            Symbol::Global(global) => {
                if global.initializer.is_none() || global.linkage == "available_externally" {
                    return Err(fail(&context, "alias target must be an emitted definition"));
                }
                if global.thread_local && self.module.initial_exec_tls_aliases.is_empty() {
                    return Err(fail(
                        &context,
                        "TLS aliases require explicit storage/model lowering",
                    ));
                }
                self.same_type(alias.ty, global.ty, &context)?;
            }
        }
        Ok(target)
    }

    fn block_address(&self, name: &str, block: BlockId, context: &str) -> Result<()> {
        if self.fast_thread_readers.contains(name) {
            return Err(fail(context, "block address exposes a fastcc thread reader"));
        }
        if !self.literal_pointer_profile {
            return Err(fail(context, "block address requires the integral AS0 little-endian 64-bit pointer/index profile"));
        }
        let function = match self.symbols.get(name) {
            Some(Symbol::Function(function))
                if function.entry.is_some() && function.intrinsic.is_none() =>
            {
                function
            }
            _ => {
                return Err(fail(
                    context,
                    "block address requires an included defined ordinary function",
                ))
            }
        };
        if function.entry == Some(block) || !function.blocks.iter().any(|item| item.id == block) {
            return Err(fail(
                context,
                "block address requires an existing non-entry block of its exact function",
            ));
        }
        Ok(())
    }

    fn global(&self, global: &Global) -> Result<()> {
        let context = format!("global {:?}", global.name);
        if transport_vector(self.module, global.ty) {
            return Err(fail(
                &context,
                "floating or pointer vector globals are unsupported",
            ));
        }
        let layout = if matches!(self.ty(global.ty, &context)?, Type::OpaqueStruct { .. }) {
            None // opaque_declarations proved this is an unsized external declaration.
        } else {
            Some(self.sized(global.ty, &context)?)
        };
        linkage(&global.linkage, global.initializer.is_some(), &context)?;
        visibility(&global.linkage, global.visibility, &context)?;
        alignment(global.alignment, true, &context)?;
        if let Some(DeclarationSection::DataRelRo) = global.declaration_section {
            let triple: Vec<_> = self.module.target.triple.split('-').collect();
            if !matches!(triple.as_slice(),
                ["x86_64" | "aarch64" | "riscv64", vendor, "linux", "gnu" | "musl"] if !vendor.is_empty())
                || self.module.target.pointer_bits != 64
                || !self.module.target.little_endian
                || global.linkage != "external"
                || global.initializer.is_some()
                || global.thread_local
                || global.comdat.is_some()
                || layout.is_none()
            {
                return Err(fail(
                    &context,
                    "declaration section requires a sized external non-TLS Linux ELF declaration without COMDAT",
                ));
            }
        }
        if global.thread_local {
            if global.linkage == "extern_weak" {
                return Err(fail(
                    &context,
                    "extern_weak TLS requires a separately qualified weak TLS realization",
                ));
            }
            if !self.native_tls_profile || global.tls_model.is_none() {
                return Err(fail(
                    &context,
                    "TLS storage requires an explicit native TLS profile and original access model",
                ));
            }
        } else if global.tls_model.is_some() {
            return Err(fail(
                &context,
                "TLS access model requires thread-local storage",
            ));
        }
        let Some(initializer) = &global.initializer else {
            return Ok(());
        };
        let layout =
            layout.ok_or_else(|| fail(&context, "opaque declaration cannot initialize storage"))?;
        if initializer.bytes.len() as u64 != layout.size {
            return Err(fail(
                &context,
                "initializer byte extent does not equal type allocation size",
            ));
        }
        let mut regions = BTreeMap::<u64, u64>::new();
        for relocation in &initializer.relocations {
            if relocation.width == 0 || relocation.width % 8 != 0 {
                return Err(fail(
                    &context,
                    "relocation width must be a nonzero bit width in whole bytes",
                ));
            }
            if let Some(target) = &relocation.block {
                if !relocation.symbol.is_empty()
                    || relocation.width != 64
                    || relocation.relative_to.is_some()
                {
                    return Err(fail(
                        &context,
                        "block relocation requires an unambiguous absolute64 typed block target",
                    ));
                }
                self.block_address(&target.function, target.block, &context)?;
            } else {
                if !self.symbols.contains_key(relocation.symbol.as_str()) {
                    return Err(fail(
                        &context,
                        format!(
                            "relocation references unknown symbol {:?}",
                            relocation.symbol
                        ),
                    ));
                }
                if self
                    .fast_thread_readers
                    .contains(relocation.symbol.as_str())
                {
                    return Err(fail(&context, "relocation exposes fastcc thread reader"));
                }
                if matches!(self.symbols.get(relocation.symbol.as_str()), Some(Symbol::Function(f)) if !f.signature.argument_storage.is_empty())
                {
                    return Err(fail(
                        &context,
                        "byval function address cannot escape through a relocation",
                    ));
                }
                if matches!(self.symbols.get(relocation.symbol.as_str()), Some(Symbol::Function(f)) if f.intrinsic.is_some())
                {
                    return Err(fail(
                        &context,
                        "relocation cannot reference an intrinsic address",
                    ));
                }
                if matches!(self.symbols.get(relocation.symbol.as_str()), Some(Symbol::Global(target)) if target.thread_local)
                {
                    return Err(fail(
                        &context,
                        "initializer cannot contain a static address of TLS storage",
                    ));
                }
            }
            if let Some(base) = &relocation.relative_to {
                if relocation.width != 32 {
                    return Err(fail(
                        &context,
                        "relative relocation requires exactly 32 bits",
                    ));
                }
                if !self.literal_pointer_profile {
                    return Err(fail(&context, "relative relocation requires the integral AS0 little-endian 64-bit pointer/index profile with default address spaces"));
                }
                if base != &global.name {
                    return Err(fail(
                        &context,
                        "relative relocation base must be its containing global",
                    ));
                }
                if !matches!(global.linkage.as_str(), "private" | "internal") || global.thread_local
                {
                    return Err(fail(
                        &context,
                        "relative relocation base must be an initialized private/internal non-TLS global",
                    ));
                }
                if matches!(self.symbols.get(relocation.symbol.as_str()), Some(Symbol::Global(target)) if target.thread_local)
                {
                    return Err(fail(
                        &context,
                        "relative relocation cannot reference TLS storage",
                    ));
                }
            }
            let end = relocation
                .offset
                .checked_add(u64::from(relocation.width) / 8)
                .ok_or_else(|| fail(&context, "relocation range overflows"))?;
            if end > layout.size {
                return Err(fail(&context, "relocation extends beyond initializer"));
            }
            if regions
                .range(..=relocation.offset)
                .next_back()
                .is_some_and(|(_, previous_end)| *previous_end > relocation.offset)
                || regions
                    .range(relocation.offset..)
                    .next()
                    .is_some_and(|(next, _)| *next < end)
            {
                return Err(fail(&context, "overlapping relocations"));
            }
            regions.insert(relocation.offset, end);
        }
        if global.linkage == "common"
            && (global.constant
                || global.thread_local
                || !initializer.relocations.is_empty()
                || initializer.bytes.iter().any(|b| *b != 0))
        {
            return Err(fail(
                &context,
                "common global must be mutable, zero initialized, non-TLS, and relocation-free",
            ));
        }
        Ok(())
    }

    fn call_target_constraints(&self, function: &Function, context: &str) -> Result<()> {
        let mut source_sites = HashSet::new();
        let mut native_sites = HashSet::new();
        for constraint in &function.call_target_constraints {
            let site = &constraint.site;
            if site.function != function.name
                || !source_sites.insert((site.block, site.source_instruction))
            {
                return Err(fail(
                    context,
                    "callee constraint has wrong owner or repeated source site",
                ));
            }
            let block = function
                .blocks
                .iter()
                .find(|block| block.id == site.block)
                .ok_or_else(|| fail(context, "callee constraint block is missing"))?;
            let (callee, signature, position) = if site.instruction_count == 0 {
                if site.instruction != block.instructions.len() {
                    return Err(fail(context, "callee constraint terminator anchor changed"));
                }
                match &block.terminator {
                    Terminator::Invoke {
                        callee, signature, ..
                    } => (callee, signature, site.instruction),
                    _ => {
                        return Err(fail(
                            context,
                            "callee constraint requires an indirect call or invoke",
                        ))
                    }
                }
            } else {
                if site.instruction_count != 1 {
                    return Err(fail(
                        context,
                        "callee constraint requires its single unchanged call operation",
                    ));
                }
                let end = site
                    .instruction
                    .checked_add(site.instruction_count)
                    .filter(|end| *end <= block.instructions.len())
                    .ok_or_else(|| {
                        fail(context, "callee constraint expansion exceeds its block")
                    })?;
                match &block.instructions[end - 1].operation {
                    Operation::Call {
                        callee, signature, ..
                    } => (callee, signature, end - 1),
                    _ => {
                        return Err(fail(
                            context,
                            "callee constraint expansion must end at its original call",
                        ))
                    }
                }
            };
            if !native_sites.insert((site.block, position)) {
                return Err(fail(
                    context,
                    "multiple callee constraints name the same native call",
                ));
            }
            // The original operation retains either its SSA operand or its
            // named direct Function. Aliases/expressions and variadic promises
            // remain unsupported; ordinary call ABI/effect checks are unchanged.
            if signature.variadic {
                return Err(fail(
                    context,
                    "callee constraint requires a fixed signature",
                ));
            }
            match callee {
                Operand::Value { .. } => {}
                Operand::Symbol { name, .. } => {
                    let direct = self
                        .module
                        .functions
                        .iter()
                        .find(|item| item.name == *name)
                        .ok_or_else(|| {
                            fail(
                                context,
                                "callee constraint direct target must be an original Function",
                            )
                        })?;
                    if direct.intrinsic.is_some()
                        || name.starts_with("llvm.")
                        || !constraint.callees.iter().any(|target| target == name)
                        || !signatures_equal(&direct.signature, signature)
                    {
                        return Err(fail(context, "callee constraint direct target is outside its exact ordinary target/ABI contract"));
                    }
                }
                _ => {
                    return Err(fail(
                        context,
                        "callee constraint requires an SSA or named direct Function target",
                    ))
                }
            }
            for name in &constraint.callees {
                if matches!(callee, Operand::Value { .. })
                    && self.fast_thread_readers.contains(name.as_str())
                {
                    return Err(fail(
                        context,
                        "indirect call targets a fastcc thread reader",
                    ));
                }
                let target = self
                    .module
                    .functions
                    .iter()
                    .find(|target| target.name == *name)
                    .ok_or_else(|| fail(context, "callee constraint target function is missing"))?;
                if target.intrinsic.is_some()
                    || name.starts_with("llvm.")
                    || !signatures_equal(&target.signature, signature)
                {
                    return Err(fail(context, "callee constraint requires an ordinary function with its exact call signature"));
                }
            }
        }
        Ok(())
    }

    fn function(&self, function: &Function) -> Result<()> {
        let context = format!("function {:?}", function.name);
        // Optional ELF providers and owned LLVM operations are disjoint. Do
        // not let either a reserved name or forged intrinsic metadata acquire
        // builtin behavior while declaring an undefined weak symbol.
        if function.linkage == "extern_weak"
            && (function.intrinsic.is_some() || function.name.starts_with("llvm."))
        {
            return Err(fail(
                &context,
                "intrinsic cannot be an extern_weak declaration",
            ));
        }
        if function.control_effects.returns_twice
            && (function.signature.abi != "c"
                || function.signature.variadic
                || function.intrinsic.is_some()
                || function.exception_handling.is_some())
        {
            return Err(fail(&context, "returns_twice declaration requires an ordinary nonvariadic C function without intrinsic/EH contracts"));
        }
        let exposed = function
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| {
                matches!(&instruction.operation, Operation::Call { callee, control_effects, .. }
                if self.module.effective_returns_twice(callee, *control_effects))
            });
        for instruction in function.blocks.iter().flat_map(|b| &b.instructions) {
            if let Operation::Alloca {
                size,
                source_layout: Some(layout),
                ..
            } = instruction.operation
            {
                if !exposed {
                    return Err(fail(&context, "source allocation layout requires a returns_twice frame"));
                }
                let stride = self.sized(layout.element, &context)?.size;
                if stride.checked_mul(layout.count) != Some(size) {
                    return Err(fail(&context, "source allocation layout disagrees with byte extent"));
                }
            }
        }
        let uses_byval = !function.signature.argument_storage.is_empty()
            || function
                .blocks
                .iter()
                .flat_map(|b| &b.instructions)
                .any(|instruction| {
                    matches!(&instruction.operation, Operation::Call { signature, .. }
                    if !signature.argument_storage.is_empty())
                });
        if uses_byval
            && (exposed
                || function.control_effects.returns_twice
                || function.exception_handling.is_some()
                || function.intrinsic.is_some()
                || self
                    .module
                    .stack_protection
                    .iter()
                    .any(|s| s.function == function.name))
        {
            return Err(fail(
                &context,
                "byval requires an ordinary function without EH, returns_twice or stack protection",
            ));
        }
        if exposed
            && (function.signature.abi != "c"
                || function.exception_handling.is_some()
                || function.blocks.iter().any(|block| {
                    matches!(
                        block.terminator,
                        Terminator::Invoke { .. } | Terminator::Resume { .. }
                    ) || block.instructions.iter().any(|instruction| {
                        matches!(instruction.operation, Operation::Alloca { alignment, .. }
                            if Some(block.id) != function.entry || alignment > 16)
                    })
                }))
        {
            return Err(fail(&context, "returns_twice exposure requires ordinary C with fixed entry allocas and no EH/dynamic-stack combination"));
        }
        if !function.signature.variadic
            && function.blocks.iter().flat_map(|block| &block.instructions).any(|instruction| {
                matches!(&instruction.operation, Operation::Call { callee: Operand::Symbol { name, .. }, .. }
                    if variadic_intrinsic(name) == Some(VariadicIntrinsic::Start))
            })
        {
            return Err(fail(&context, "va_start requires an enclosing variadic function definition"));
        }
        self.call_target_constraints(function, &context)?;
        alignment(function.alignment, true, &context)?;
        if is_metadata_builtin_intrinsic(&function.name) {
            self.metadata_signature(&function.signature, &context)?;
        } else {
            self.signature(&function.signature, &context)?;
        }
        super::native_eh::validate_function_profile(
            self.module,
            function,
            &self.metadata_personalities,
        )?;
        if let Some(eh) = &function.exception_handling {
            self.operand(&eh.personality, &HashMap::new(), &context)?;
        }
        if function.name.starts_with("llvm.") || function.intrinsic.is_some() {
            if function.name == "llvm.threadlocal.address.p0" && !self.native_tls_profile {
                return Err(fail(
                    &context,
                    "thread-local intrinsic requires an explicit native TLS profile",
                ));
            }
            if function.name == POINTER_MASK_INTRINSIC && !self.literal_pointer_profile {
                return Err(fail(&context, "pointer mask requires integral AS0 64-bit pointers/indices and default address spaces"));
            }
            let sig = &function.signature;
            let shape = if let Some(bits) = constrained_mul_intrinsic(&function.name) {
                sig.params.len() == 4
                    && matches!(self.module.types.get(sig.result), Some(Type::Float { bits: actual }) if *actual == bits)
                    && sig.params[..2]
                        .iter()
                        .all(|t| self.same_type(*t, sig.result, &context).is_ok())
                    && sig.params[2..]
                        .iter()
                        .all(|t| matches!(self.module.types.get(*t), Some(Type::Metadata {})))
            } else if let Some((len, bits)) = vector_reduce_add_intrinsic(&function.name) {
                sig.params.len() == 1
                    && fixed_vector_layout(self.module, sig.params[0])
                        .is_ok_and(|vector| vector.len == len && vector.lane_bits == bits)
                    && matches!(self.module.types.get(sig.result), Some(Type::Int { bits: actual }) if *actual == bits)
            } else if let Some((_, _, bits)) = integer_overflow_intrinsic(&function.name) {
                sig.params.len() == 2
                    && sig.params.iter().all(|ty| {
                        matches!(self.module.types.get(*ty), Some(Type::Int { bits: actual }) if *actual == bits)
                    })
                    && matches!(self.module.types.get(sig.result), Some(Type::Struct { fields, packed: false })
                        if fields.len() == 2
                        && matches!(self.module.types.get(fields[0]), Some(Type::Int { bits: actual }) if *actual == bits)
                        && matches!(self.module.types.get(fields[1]), Some(Type::Int { bits: 1 })))
            } else if let Some(bits) = integer_byte_swap_intrinsic(&function.name) {
                sig.params.len() == 1
                    && matches!(self.module.types.get(sig.params[0]), Some(Type::Int { bits: actual }) if *actual == bits)
                    && matches!(self.module.types.get(sig.result), Some(Type::Int { bits: actual }) if *actual == bits)
            } else if let Some(bits) = integer_population_count_intrinsic(&function.name) {
                sig.params.len() == 1
                    && matches!(self.module.types.get(sig.params[0]), Some(Type::Int { bits: actual }) if *actual == bits)
                    && matches!(self.module.types.get(sig.result), Some(Type::Int { bits: actual }) if *actual == bits)
            } else if let Some(bits) = integer_saturating_sub_intrinsic(&function.name) {
                sig.params.len() == 2
                    && sig.params.iter().all(|ty| {
                        matches!(self.module.types.get(*ty), Some(Type::Int { bits: actual }) if *actual == bits)
                    })
                    && matches!(self.module.types.get(sig.result), Some(Type::Int { bits: actual }) if *actual == bits)
            } else if let Some(bits) = integer_funnel_intrinsic(&function.name)
                .or_else(|| funnel_shift_intrinsic(&function.name))
            {
                sig.params.len() == 3
                    && sig.params.iter().all(|ty| {
                        matches!(self.module.types.get(*ty), Some(Type::Int { bits: actual }) if *actual == bits)
                    })
                    && matches!(self.module.types.get(sig.result), Some(Type::Int { bits: actual }) if *actual == bits)
            } else if let Some(bits) = float_integral_intrinsic(&function.name) {
                sig.params.len() == 1
                    && matches!(self.module.types.get(sig.params[0]), Some(Type::Float { bits: actual }) if *actual == bits)
                    && matches!(self.module.types.get(sig.result), Some(Type::Float { bits: actual }) if *actual == bits)
            } else if let Some(bits) = trailing_zeros_intrinsic(&function.name)
                .or_else(|| integer_unary_intrinsic(&function.name).map(|(_, bits)| bits))
            {
                (trailing_zeros_intrinsic(&function.name).is_none() || function.control_effects.is_empty())
                    && sig.params.len() == 2
                    && matches!(self.module.types.get(sig.params[0]), Some(Type::Int { bits: actual }) if *actual == bits)
                    && matches!(
                        self.module.types.get(sig.params[1]),
                        Some(Type::Int { bits: 1 })
                    )
                    && matches!(self.module.types.get(sig.result), Some(Type::Int { bits: actual }) if *actual == bits)
            } else if let Some(bits) = float_abs_intrinsic(&function.name) {
                sig.params.len() == 1
                    && matches!(self.module.types.get(sig.params[0]), Some(Type::Float { bits: actual }) if *actual == bits)
                    && matches!(self.module.types.get(sig.result), Some(Type::Float { bits: actual }) if *actual == bits)
                    && (bits != 80 || self.module.target.triple.starts_with("x86_64-"))
            } else if let Some((_, bits)) = integer_minmax_intrinsic(&function.name) {
                sig.params.len() == 2
                    && sig.params.iter().all(|ty| {
                        matches!(self.module.types.get(*ty), Some(Type::Int { bits: actual }) if *actual == bits)
                    })
                    && matches!(self.module.types.get(sig.result), Some(Type::Int { bits: actual }) if *actual == bits)
            } else {
                let expected = builtin_signature(&function.name).ok_or_else(|| {
                    fail(&context, "invalid or unsupported intrinsic declaration")
                })?;
                sig.params.len() == expected.len()
                    && match function.name.as_str() {
                        name if is_i32_three_way_intrinsic(name) => {
                            function.control_effects.is_empty()
                                && matches!(self.ty(sig.result, &context)?, Type::Int { bits: 32 })
                        }
                        "llvm.eh.typeid.for" | "llvm.eh.typeid.for.p0" => {
                            matches!(self.ty(sig.result, &context)?, Type::Int { bits: 32 })
                        }
                        "llvm.read_register.i64" => matches!(self.ty(sig.result, &context)?, Type::Int { bits: 64 }),
                        "llvm.load.relative.i32"
                        | "llvm.load.relative.i64"
                        | "llvm.frameaddress.p0"
                        | "llvm.thread.pointer.p0"
                        | "llvm.threadlocal.address.p0"
                        | POINTER_MASK_INTRINSIC => matches!(
                            self.ty(sig.result, &context)?,
                            Type::Pointer { address_space: 0 }
                        ),
                        _ => matches!(self.ty(sig.result, &context)?, Type::Void),
                    }
                    && sig.params.iter().zip(expected).all(|(ty, expected)| {
                        match (self.module.types.get(*ty), expected) {
                            (Some(Type::Int { bits }), IntrinsicArgument::Integer(expected)) => {
                                bits == expected
                            }
                            (
                                Some(Type::Pointer { address_space: 0 }),
                                IntrinsicArgument::Pointer,
                            ) => true,
                            (Some(Type::Metadata {}), IntrinsicArgument::Metadata) => true,
                            _ => false,
                        }
                    })
            };
            if function.intrinsic.as_deref() != Some(function.name.as_str())
                || function.entry.is_some()
                || function.linkage != "external"
                || function.visibility != Visibility::Default
                || sig.abi != "c"
                || sig.variadic
                || !shape
                || sig.param_attributes.iter().any(|attrs| !attrs.is_empty())
                || !sig.result_attributes.is_empty()
                || sig.return_storage.is_some()
                || !sig.argument_storage.is_empty()
            {
                return Err(fail(
                    &context,
                    "invalid or unsupported intrinsic declaration",
                ));
            }
        }
        linkage(&function.linkage, function.entry.is_some(), &context)?;
        visibility(&function.linkage, function.visibility, &context)?;
        if function.linkage == "common" {
            return Err(fail(&context, "common linkage is only valid for globals"));
        }
        if function.params.len() != function.signature.params.len() {
            return Err(fail(
                &context,
                "fixed parameter inventory does not match signature",
            ));
        }
        let mut definitions = HashMap::new();
        for (param, expected) in function.params.iter().zip(&function.signature.params) {
            self.same_type(param.ty, *expected, &context)?;
            if definitions
                .insert(
                    param.id,
                    Definition {
                        ty: param.ty,
                        block: None,
                        position: 0,
                        alloca: false,
                        nonnegative_i32: false,
                    },
                )
                .is_some()
            {
                return Err(fail(&context, "duplicate SSA parameter definition"));
            }
        }
        let Some(entry_id) = function.entry else {
            if !function.blocks.is_empty() || function.managed_method.is_some() {
                return Err(fail(
                    &context,
                    "declaration has a body or managed implementation metadata",
                ));
            }
            return Ok(());
        };
        let mut indices = HashMap::new();
        // Each invoke normal edge has its own node. Its result is defined
        // there, not in either endpoint block, including self/loopback edges.
        let mut normal_nodes = vec![None; function.blocks.len()];
        let mut node_count = function.blocks.len();
        let mut landingpad_type = None;
        for (index, block) in function.blocks.iter().enumerate() {
            if indices.insert(block.id, index).is_some() {
                return Err(fail(&context, "duplicate block ID"));
            }
            let mut ordinary = false;
            for (position, instruction) in block.instructions.iter().enumerate() {
                if matches!(instruction.operation, Operation::Phi { .. }) {
                    if ordinary {
                        return Err(fail(&context, "phi must precede ordinary instructions"));
                    }
                } else {
                    if matches!(instruction.operation, Operation::LandingPad { .. }) {
                        if ordinary {
                            return Err(fail(
                                &context,
                                "landingpad must be the first non-phi instruction",
                            ));
                        }
                        if function.exception_handling.is_none() {
                            return Err(fail(
                                &context,
                                "landingpad requires an exception personality",
                            ));
                        }
                        if let Some(result) = instruction.result {
                            if let Some(previous) = landingpad_type {
                                self.same_type(result.ty, previous, &context)?;
                            } else {
                                landingpad_type = Some(result.ty);
                            }
                        }
                    }
                    ordinary = true;
                }
                if let Some(result) = instruction.result {
                    self.sized(result.ty, &context)?;
                    if definitions
                        .insert(
                            result.id,
                            Definition {
                                ty: result.ty,
                                block: Some(index),
                                position,
                                alloca: matches!(instruction.operation, Operation::Alloca { .. }),
                                nonnegative_i32: false,
                            },
                        )
                        .is_some()
                    {
                        return Err(fail(
                            &context,
                            format!("duplicate SSA definition {}", result.id),
                        ));
                    }
                }
            }
            if let Terminator::Invoke { result, .. } = &block.terminator {
                normal_nodes[index] = Some(node_count);
                if let Some(result) = result {
                    self.sized(result.ty, &context)?;
                    if definitions
                        .insert(
                            result.id,
                            Definition {
                                ty: result.ty,
                                block: Some(node_count),
                                position: 0,
                                alloca: false,
                                nonnegative_i32: false,
                            },
                        )
                        .is_some()
                    {
                        return Err(fail(
                            &context,
                            format!("duplicate SSA definition {}", result.id),
                        ));
                    }
                }
                node_count += 1;
            }
        }
        let entry = *indices
            .get(&entry_id)
            .ok_or_else(|| fail(&context, "entry block does not exist"))?;
        let mut successors = vec![Vec::new(); function.blocks.len()];
        let mut predecessors = vec![BTreeSet::new(); function.blocks.len()];
        for (index, block) in function.blocks.iter().enumerate() {
            let targets = match &block.terminator {
                Terminator::Jump { target } => vec![*target],
                Terminator::Branch {
                    on_true, on_false, ..
                } => vec![*on_true, *on_false],
                Terminator::IndirectBranch { destinations, .. } => destinations.clone(),
                Terminator::Switch { default, cases, .. } => std::iter::once(*default)
                    .chain(cases.iter().map(|case| case.target))
                    .collect(),
                Terminator::Invoke { normal, unwind, .. } => {
                    if normal == unwind {
                        return Err(fail(
                            &context,
                            "invoke normal and unwind destinations must differ",
                        ));
                    }
                    vec![*normal, *unwind]
                }
                Terminator::Return { .. } | Terminator::Resume { .. } | Terminator::Unreachable => {
                    vec![]
                }
            };
            let mut seen = HashSet::new();
            for target in targets {
                let next = *indices.get(&target).ok_or_else(|| {
                    fail(&context, format!("branch targets unknown block {target}"))
                })?;
                if seen.insert(next) {
                    successors[index].push(next);
                    predecessors[next].insert(index);
                }
            }
        }
        if !predecessors[entry].is_empty() {
            return Err(fail(&context, "entry block has predecessors"));
        }
        // Structural EH edges are checked even when their blocks are dead.
        for (index, block) in function.blocks.iter().enumerate() {
            let first = block
                .instructions
                .iter()
                .find(|instruction| !matches!(instruction.operation, Operation::Phi { .. }));
            if first.is_some_and(|instruction| {
                matches!(instruction.operation, Operation::LandingPad { .. })
            }) {
                if index == entry {
                    return Err(fail(&context, "landingpad cannot be in the entry block"));
                }
                for predecessor in &predecessors[index] {
                    if !matches!(&function.blocks[*predecessor].terminator,
                        Terminator::Invoke { normal, unwind, .. }
                        if *unwind == block.id && *normal != block.id)
                    {
                        return Err(fail(
                            &context,
                            "landingpad block must be entered only through invoke unwind edges",
                        ));
                    }
                }
            }
            if let Terminator::Invoke { unwind, .. } = &block.terminator {
                let target = &function.blocks[indices[unwind]];
                if !target
                    .instructions
                    .iter()
                    .find(|instruction| !matches!(instruction.operation, Operation::Phi { .. }))
                    .is_some_and(|instruction| {
                        matches!(instruction.operation, Operation::LandingPad { .. })
                    })
                {
                    return Err(fail(
                        &context,
                        "invoke unwind destination must start with a landingpad after phis",
                    ));
                }
            }
        }
        let mut dominance_successors = successors.clone();
        let mut dominance_predecessors = predecessors.clone();
        dominance_successors.resize_with(node_count, Vec::new);
        dominance_predecessors.resize_with(node_count, BTreeSet::new);
        for (index, block) in function.blocks.iter().enumerate() {
            if let Terminator::Invoke { normal, unwind, .. } = &block.terminator {
                let edge = normal_nodes[index].unwrap();
                let target = indices[normal];
                dominance_successors[index] = vec![edge, indices[unwind]];
                dominance_successors[edge].push(target);
                dominance_predecessors[edge].insert(index);
                dominance_predecessors[target].remove(&index);
                dominance_predecessors[target].insert(edge);
            }
        }
        let dominance = Dominance::compute(entry, &dominance_successors, &dominance_predecessors);
        // Range facts are conditional on defined execution, not input noundef.
        // Existing check_use/dominance still validates the producer operand and
        // each call use, including dead blocks; no phi/parameter inference.
        for block in &function.blocks {
            for instruction in &block.instructions {
                if let (
                    Some(result),
                    Operation::Cast {
                        kind: CastOp::ZExt,
                        value,
                    },
                ) = (instruction.result, &instruction.operation)
                {
                    let input = self.operand(value, &definitions, &context)?;
                    if matches!(
                        self.module.types.get(result.ty),
                        Some(Type::Int { bits: 32 })
                    ) && matches!(
                        self.module.types.get(input),
                        Some(Type::Int { bits: 1..=31 })
                    ) {
                        definitions.get_mut(&result.id).unwrap().nonnegative_i32 = true;
                    }
                }
            }
        }
        for (index, block) in function.blocks.iter().enumerate() {
            let here = format!("{context}, block {}", block.id);
            for (position, instruction) in block.instructions.iter().enumerate() {
                if let Operation::FpRegisterBarrier { source, .. } = &instruction.operation {
                    if source.site.function != function.name || source.site.block != block.id {
                        return Err(fail(&here, "register barrier source owner mismatch"));
                    }
                }
                self.instruction(instruction, &definitions, &here)?;
                if let Operation::Phi { incoming } = &instruction.operation {
                    let mut actual = BTreeSet::new();
                    for edge in incoming {
                        let predecessor = *indices
                            .get(&edge.block)
                            .ok_or_else(|| fail(&here, "phi names an unknown predecessor"))?;
                        if !actual.insert(predecessor) {
                            return Err(fail(&here, "phi has duplicate predecessor"));
                        }
                        let (use_node, use_position) =
                            match &function.blocks[predecessor].terminator {
                                Terminator::Invoke { normal, .. } if *normal == block.id => {
                                    (normal_nodes[predecessor].unwrap(), 1)
                                }
                                _ => (predecessor, function.blocks[predecessor].instructions.len()),
                            };
                        self.check_use(
                            &edge.value,
                            &definitions,
                            use_node,
                            use_position,
                            &dominance,
                            &here,
                        )?;
                    }
                    if actual != predecessors[index] {
                        return Err(fail(&here, "phi predecessor set differs from CFG"));
                    }
                } else {
                    let operands = match &instruction.operation {
                        // The direct symbol was checked by call(). All argument
                        // uses still require ordinary SSA dominance and typing.
                        Operation::Call {
                            callee, signature, args, ..
                        } if !signature.argument_storage.is_empty() || self.fast_thread_reader(callee) => {
                            args.iter().collect()
                        }
                        op => instruction_operands(op),
                    };
                    for operand in operands {
                        self.check_use(operand, &definitions, index, position, &dominance, &here)?;
                    }
                }
            }
            let position = block.instructions.len();
            match &block.terminator {
                Terminator::Return { value } => {
                    if matches!(self.ty(function.signature.result, &here)?, Type::Void) {
                        if value.is_some() {
                            return Err(fail(&here, "void function returns a value"));
                        }
                    } else {
                        let value = value
                            .as_ref()
                            .ok_or_else(|| fail(&here, "non-void function returns no value"))?;
                        self.same_type(
                            self.operand(value, &definitions, &here)?,
                            function.signature.result,
                            &here,
                        )?;
                    }
                    if let Some(value) = value {
                        self.check_use(value, &definitions, index, position, &dominance, &here)?;
                    }
                }
                Terminator::Branch { condition, .. } => {
                    self.boolean(self.operand(condition, &definitions, &here)?, &here)?;
                    self.check_use(condition, &definitions, index, position, &dominance, &here)?;
                }
                Terminator::IndirectBranch { address, .. } => {
                    if !self.literal_pointer_profile
                        || !matches!(
                            self.ty(self.operand(address, &definitions, &here)?, &here)?,
                            Type::Pointer { address_space: 0 }
                        )
                    {
                        return Err(fail(&here, "indirect branch requires the original integral AS0 64-bit pointer profile"));
                    }
                    self.check_use(address, &definitions, index, position, &dominance, &here)?;
                }
                Terminator::Switch {
                    condition, cases, ..
                } => {
                    let ty = self.operand(condition, &definitions, &here)?;
                    if !matches!(self.ty(ty, &here)?, Type::Int { .. }) {
                        return Err(fail(&here, "switch condition requires an integer"));
                    }
                    self.check_use(condition, &definitions, index, position, &dominance, &here)?;
                    let mut patterns = HashSet::new();
                    for case in cases {
                        let Operand::Int { bits, .. } = &case.value else {
                            return Err(fail(
                                &here,
                                "switch case requires a typed integer constant",
                            ));
                        };
                        self.same_type(self.operand(&case.value, &definitions, &here)?, ty, &here)?;
                        // Leading zeroes do not distinguish equal bit patterns.
                        // Range checking above bounds the significant digits.
                        let digits = bits.trim_start_matches('0');
                        let pattern = if digits.is_empty() {
                            BigUint::default()
                        } else {
                            BigUint::parse_bytes(digits.as_bytes(), 10).unwrap()
                        };
                        if !patterns.insert(pattern) {
                            return Err(fail(&here, "switch has duplicate case bit patterns"));
                        }
                    }
                }
                Terminator::Invoke {
                    callee,
                    signature,
                    args,
                    result,
                    control_effects,
                    ..
                } => {
                    self.call(
                        callee,
                        signature,
                        args,
                        *result,
                        &definitions,
                        &here,
                        false,
                        *control_effects,
                    )?;
                    for operand in std::iter::once(callee).chain(args) {
                        self.check_use(operand, &definitions, index, position, &dominance, &here)?;
                    }
                }
                Terminator::Resume { value } => {
                    if function.exception_handling.is_none() {
                        return Err(fail(&here, "resume requires an exception personality"));
                    }
                    let ty = self.operand(value, &definitions, &here)?;
                    if !super::native_eh::is_exception_aggregate(self.module, ty) {
                        return Err(fail(
                            &here,
                            "resume requires original unpacked {ptrAS0,i32}",
                        ));
                    }
                    if let Some(previous) = landingpad_type {
                        self.same_type(ty, previous, &here)?;
                    }
                    self.check_use(value, &definitions, index, position, &dominance, &here)?;
                }
                Terminator::Jump { .. } | Terminator::Unreachable => {}
            }
        }
        self.noalias_dominance(function, &dominance, &context)?;
        Ok(())
    }

    fn noalias_dominance(
        &self,
        function: &Function,
        dominance: &Dominance,
        context: &str,
    ) -> Result<()> {
        let mut groups: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
        for (block, body) in function.blocks.iter().enumerate() {
            for (position, instruction) in body.instructions.iter().enumerate() {
                if let Operation::NoAliasScopeDecl { scope_list, .. } = &instruction.operation {
                    let scope = self
                        .noalias_lists
                        .get(scope_list)
                        .and_then(|list| list.scopes.first())
                        .ok_or_else(|| fail(context, "noalias declaration scope is missing"))?;
                    // The scope itself is the key. Distinct list wrappers and
                    // equal display strings must not change this relation.
                    groups.entry(*scope).or_default().push((block, position));
                }
            }
        }
        if groups.values().all(|group| group.len() < 2) {
            return Ok(());
        }
        let (preorder, end) = dominance.intervals();
        for (scope, group) in &mut groups {
            if group.len() < 2 {
                continue;
            }
            // Pinned LLVM instruction dominance considers any unreachable
            // target dominated, even by an unreachable source. The comparison
            // excludes identical instruction sites, not dead blocks.
            if group.iter().any(|(block, _)| preorder[*block].is_none()) {
                return Err(fail(context, format!("noalias scope declaration dominates another declaration of the same actual scope {scope} (unreachable target)")));
            }
            group.sort_unstable_by_key(|(block, position)| (preorder[*block], *position));
            // In dominator-tree preorder, an ancestor's subtree is contiguous.
            // If any pair is related, the first subsequent site after that
            // ancestor is related too. Adjacent checks therefore suffice.
            for pair in group.windows(2) {
                let (from, _) = pair[0];
                let (to, _) = pair[1];
                if from == to || preorder[to].unwrap() < end[from] {
                    return Err(fail(context, format!("noalias scope declaration dominates another declaration of the same actual scope {scope}")));
                }
            }
        }
        Ok(())
    }

    fn boolean(&self, ty: TypeId, context: &str) -> Result<()> {
        if matches!(self.ty(ty, context)?, Type::Int { bits: 1 }) {
            Ok(())
        } else {
            Err(fail(context, "condition/result requires i1"))
        }
    }

    fn pointer(&self, ty: TypeId, context: &str) -> Result<()> {
        if matches!(self.ty(ty, context)?, Type::Pointer { .. }) {
            Ok(())
        } else {
            Err(fail(context, "memory address requires pointer type"))
        }
    }

    fn memory_pointer(&self, ty: TypeId, context: &str) -> Result<()> {
        if matches!(self.ty(ty, context)?, Type::Pointer { address_space: 0 }) {
            Ok(())
        } else {
            Err(fail(
                context,
                "memory intrinsic address requires an address-space-zero pointer",
            ))
        }
    }

    fn memory_length(&self, ty: TypeId, context: &str) -> Result<()> {
        if matches!(self.ty(ty, context)?, Type::Int { bits: 32 | 64 }) {
            Ok(())
        } else {
            Err(fail(context, "memory intrinsic length requires i32 or i64"))
        }
    }

    fn atomic_scope(&self, id: u32, context: &str) -> Result<()> {
        if self.atomic_scopes.contains_key(&id) {
            Ok(())
        } else {
            Err(fail(
                context,
                "atomic synchronization scope is missing from the module inventory",
            ))
        }
    }

    fn atomic_value(&self, ty: TypeId, context: &str) -> Result<()> {
        // Value size differs from allocation stride when DataLayout assigns a
        // larger ABI alignment. Atomic i8 remains eight bits even with i8:64.
        let bits =
            match self.ty(ty, context)? {
                Type::Int { bits } | Type::Float { bits } => u64::from(*bits),
                Type::Pointer { address_space } => {
                    self.data_layout
                        .pointers
                        .get(address_space)
                        .unwrap_or(&self.data_layout.pointers[&0])
                        .size
                        * 8
                }
                _ => return Err(fail(
                    context,
                    "atomic value type requires scalar integer, pointer or floating-point storage",
                )),
            };
        if bits < 8 || !bits.is_power_of_two() {
            return Err(fail(
                context,
                "atomic value width must be a power of two of at least eight bits",
            ));
        }
        self.sized(ty, context)?;
        Ok(())
    }

    fn atomic_no_result(&self, instruction: &Instruction, context: &str) -> Result<()> {
        if instruction.result.is_some() {
            Err(fail(
                context,
                "atomic store/fence cannot define an SSA result",
            ))
        } else {
            Ok(())
        }
    }

    fn instruction(
        &self,
        instruction: &Instruction,
        definitions: &HashMap<ValueId, Definition>,
        context: &str,
    ) -> Result<()> {
        let builds_vector = matches!(
            instruction.operation,
            Operation::InsertElement { .. } | Operation::ShuffleVector { .. }
        );
        if !builds_vector
            && instruction
                .result
                .is_some_and(|v| transport_vector(self.module, v.ty))
        {
            return Err(fail(
                context,
                "unsupported floating or pointer vector result",
            ));
        }
        let accepts_vector = builds_vector
            || matches!(
                instruction.operation,
                Operation::Store {
                    volatile: false,
                    ..
                } | Operation::Cast {
                    kind: CastOp::Bitcast,
                    ..
                }
            );
        let operand = |o| {
            let ty = self.operand(o, definitions, context)?;
            if !accepts_vector && transport_vector(self.module, ty) {
                return Err(fail(
                    context,
                    "unsupported floating or pointer vector operand",
                ));
            }
            Ok(ty)
        };
        let result = || {
            instruction
                .result
                .map(|v| v.ty)
                .ok_or_else(|| fail(context, "instruction requires an SSA result"))
        };
        match &instruction.operation {
            Operation::LinuxThreadRead { .. } => {
                if !matches!(self.ty(result()?, context)?, Type::Int { bits: 64 }) {
                    return Err(fail(context, "Linux inline thread read requires i64"));
                }
            }
            Operation::ThreadPointer { source } => {
                if !matches!((source, self.ty(result()?, context)?),
                    (ThreadPointerSource::Aarch64LlvmThreadPointer, Type::Pointer { address_space: 0 })
                    | (ThreadPointerSource::Riscv64LlvmReadRegisterTp, Type::Int { bits: 64 })) {
                    return Err(fail(context, "thread pointer result differs from the source intrinsic"));
                }
            }
            Operation::FrameAddress { .. } | Operation::X86FrameStackPointer { .. } => {
                if !matches!(
                    self.ty(result()?, context)?,
                    Type::Pointer { address_space: 0 }
                ) {
                    return Err(fail(context, "frame pointer read requires an AS0 pointer"));
                }
            }
            Operation::X86FsLoadPtr { .. } => {
                if !matches!(self.ty(result()?, context)?, Type::Pointer { address_space: 0 }) {
                    return Err(fail(context, "x86 FS pointer read requires an AS0 pointer result"));
                }
            }
            Operation::X86FsStorePtr { value, .. } => {
                if instruction.result.is_some() || !matches!(value, Operand::Value { .. })
                    || !matches!(self.ty(operand(value)?, context)?,Type::Pointer { address_space: 0 }) {
                    return Err(fail(context, "x86 FS pointer store requires an AS0 SSA pointer and no result"));
                }
            }
            Operation::X86FsLoad64 { .. } => {
                if !matches!(self.ty(result()?, context)?, Type::Int { bits: 64 }) {
                    return Err(fail(context, "x86 FS read requires an i64 result"));
                }
            }
            Operation::LinuxSyscall {
                number,
                arguments,
                source,
            } => {
                self.same_type(result()?, source.signature.result, context)?;
                for (value, ty) in std::iter::once(number)
                    .chain(arguments)
                    .zip(&source.signature.params)
                {
                    self.same_type(operand(value)?, *ty, context)?;
                }
            }
            Operation::NoAliasScopeDecl { scope_list, .. } => {
                if instruction.result.is_some() {
                    return Err(fail(
                        context,
                        "noalias scope declaration cannot define an SSA value",
                    ));
                }
                if !self
                    .noalias_lists
                    .get(scope_list)
                    .is_some_and(|list| list.scopes.len() == 1)
                {
                    return Err(fail(
                        context,
                        "noalias scope declaration requires one included actual scope",
                    ));
                }
            }
            Operation::ThreadLocalAddress { global } => {
                if !self.native_tls_profile {
                    return Err(fail(
                        context,
                        "current-thread address requires an explicit native TLS profile",
                    ));
                }
                match self.symbols.get(global.as_str()) {
                    Some(Symbol::Global(storage))
                        if storage.thread_local && storage.tls_model.is_some() => {}
                    _ => {
                        return Err(fail(
                            context,
                            "current-thread address requires an included TLS global",
                        ))
                    }
                }
                if !matches!(
                    self.ty(result()?, context)?,
                    Type::Pointer { address_space: 0 }
                ) {
                    return Err(fail(
                        context,
                        "current-thread address result requires an address-space-zero pointer",
                    ));
                }
            }
            Operation::Trap {} => {
                if instruction.result.is_some() {
                    return Err(fail(context, "trap cannot define an SSA value"));
                }
            }
            Operation::Assume { condition } => {
                if instruction.result.is_some() {
                    return Err(fail(context, "assume cannot define an SSA value"));
                }
                self.boolean(operand(condition)?, context)?;
            }
            Operation::Lifetime { pointer, .. } => {
                if instruction.result.is_some() {
                    return Err(fail(context, "lifetime cannot define an SSA value"));
                }
                self.memory_pointer(operand(pointer)?, context)?;
                match pointer {
                    Operand::Poison { .. } => {}
                    Operand::Value { id } if definitions.get(id).is_some_and(|d| d.alloca) => {}
                    _ => {
                        return Err(fail(
                            context,
                            "lifetime pointer must be an alloca SSA value or poison",
                        ));
                    }
                }
            }
            Operation::MemorySet {
                destination,
                value,
                length,
                alignment: align,
                ..
            } => {
                if instruction.result.is_some() {
                    return Err(fail(context, "memory operation cannot define an SSA value"));
                }
                self.memory_pointer(operand(destination)?, context)?;
                if !matches!(self.ty(operand(value)?, context)?, Type::Int { bits: 8 }) {
                    return Err(fail(context, "memory fill requires an i8 value"));
                }
                self.memory_length(operand(length)?, context)?;
                alignment(*align, false, context)?;
            }
            Operation::MemoryCopy {
                destination,
                source,
                length,
                destination_alignment,
                source_alignment,
                ..
            } => {
                if instruction.result.is_some() {
                    return Err(fail(context, "memory operation cannot define an SSA value"));
                }
                self.memory_pointer(operand(destination)?, context)?;
                self.memory_pointer(operand(source)?, context)?;
                self.memory_length(operand(length)?, context)?;
                alignment(*destination_alignment, false, context)?;
                alignment(*source_alignment, false, context)?;
            }
            Operation::Binary {
                kind,
                lhs,
                rhs,
                flags,
            } => {
                let ty = operand(lhs)?;
                self.same_type(ty, operand(rhs)?, context)?;
                self.same_type(ty, result()?, context)?;
                match self.ty(ty, context)? {
                    Type::Int { .. } => {}
                    Type::Vector { .. } => {
                        fixed_vector_layout(self.module, ty)?;
                        if matches!(
                            kind,
                            BinaryOp::UDiv | BinaryOp::SDiv | BinaryOp::URem | BinaryOp::SRem
                        ) {
                            return Err(fail(context, "vector div/rem need guarded poison-lane lowering without eager scalar hardware traps"));
                        }
                    }
                    _ => {
                        return Err(fail(
                            context,
                            "integer operation requires integer scalar or fixed-vector operands",
                        ))
                    }
                }
                let mut seen = HashSet::new();
                for flag in flags {
                    let allowed = match flag.as_str() {
                        "nsw" | "nuw" => matches!(
                            kind,
                            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Shl
                        ),
                        "exact" => matches!(
                            kind,
                            BinaryOp::UDiv | BinaryOp::SDiv | BinaryOp::LShr | BinaryOp::AShr
                        ),
                        "disjoint" => *kind == BinaryOp::Or,
                        _ => false,
                    };
                    if !allowed || !seen.insert(flag) {
                        return Err(fail(
                            context,
                            "unknown, duplicate, or inapplicable LLVM poison flag",
                        ));
                    }
                }
            }
            Operation::FpRegisterBarrier { value, source } => {
                let ty = operand(value)?;
                let bits = self.floating_width(ty, context)?;
                self.same_type(ty, result()?, context)?;
                if !matches!(bits, 32 | 64)
                    || self.module.target.strict_fp_profile
                        != Some(StrictFpProfile::ScalarDynamicMulRegisterBarrierV1)
                    || source.schema != "ocore.llvm-fp-register-barrier-source/v1"
                    || source.original_target != self.module.target.triple
                    || source.original_target.split('-').next() != Some("aarch64")
                    || !self.module.target.little_endian
                    || self.module.target.pointer_bits != 64
                    || self.module.target.abi.is_some()
                    || !source.assembly.is_empty()
                    || source.constraints != b"=w,0"
                    || !source.side_effects
                    || source.align_stack
                    || source.dialect != 0
                    || source.can_unwind
                    || source.calling_convention != 0
                    || !matches!(source.tail_kind, 0 | 1 | 3)
                    || source.fast_math != 0
                    || source.operand_bundles != 0
                    || source.call_opcode != 45
                    || source.signature.abi != "c"
                    || source.signature.variadic
                    || source.signature.return_storage.is_some()
                    || !source.signature.argument_storage.is_empty()
                    || !source.signature.result_attributes.is_empty()
                    || !source.signature.param_attributes.is_empty()
                        && source.signature.param_attributes.len() != 1
                    || source
                        .signature
                        .param_attributes
                        .iter()
                        .any(|attrs| !attrs.is_empty())
                    || source.signature.params.len() != 1
                {
                    return Err(fail(
                        context,
                        "unsupported exact ordered FP register barrier source/profile",
                    ));
                }
                self.same_type(ty, source.signature.result, context)?;
                self.same_type(ty, source.signature.params[0], context)?;
                let mut previous = None;
                for attribute in &source.attributes {
                    let key = (attribute.index, attribute.name.as_str());
                    if attribute.value != 0
                        || previous.is_some_and(|old| old >= key)
                        || match attribute.index {
                            u32::MAX => !matches!(attribute.name.as_str(), "nounwind" | "strictfp"),
                            0 | 1 => attribute.name != "noundef",
                            _ => true,
                        }
                    {
                        return Err(fail(
                            context,
                            "unsupported register barrier call attribute witness",
                        ));
                    }
                    previous = Some(key);
                }
                if let Some(location) = &source.srcloc {
                    if location.operands.is_empty()
                        || !matches!(
                            location.storage,
                            NoAliasNodeStorage::Uniqued | NoAliasNodeStorage::Distinct
                        )
                    {
                        return Err(fail(
                            context,
                            "invalid register barrier contextual srcloc tuple",
                        ));
                    }
                    for integer in &location.operands {
                        let width = integer.width;
                        if !(1..=64).contains(&width)
                            || integer.bits.parse::<u64>().ok().is_none_or(|bits| {
                                bits.to_string() != integer.bits
                                    || width < 64 && bits >= (1_u64 << width)
                            })
                        {
                            return Err(fail(
                                context,
                                "invalid register barrier typed srcloc integer",
                            ));
                        }
                    }
                }
            }
            Operation::ConstrainedFloatBinary {
                kind,
                lhs,
                rhs,
                rounding,
                exceptions,
            } => {
                let ty = operand(lhs)?;
                let bits = self.floating_width(ty, context)?;
                self.same_type(ty, operand(rhs)?, context)?;
                self.same_type(ty, result()?, context)?;
                if !matches!(bits, 32 | 64)
                    || *kind != FloatBinaryOp::Mul
                    || *rounding != ConstrainedFpRounding::Dynamic
                    || *exceptions != ConstrainedFpExceptions::Ignore
                    || !matches!(
                        self.module.target.strict_fp_profile,
                        Some(
                            StrictFpProfile::ScalarDynamicMulV1
                                | StrictFpProfile::ScalarDynamicMulRegisterBarrierV1
                        )
                    )
                {
                    return Err(fail(
                        context,
                        "constrained multiply requires scalar32/64 dynamic-ignore profile",
                    ));
                }
                let intrinsic = format!("llvm.experimental.constrained.fmul.f{bits}");
                if !self.module.functions.iter().any(|f| {
                    f.name == intrinsic
                        && f.intrinsic.as_deref() == Some(intrinsic.as_str())
                        && self.same_type(f.signature.result, ty, context).is_ok()
                }) {
                    return Err(fail(
                        context,
                        "constrained multiply lacks its included exact intrinsic declaration",
                    ));
                }
            }
            Operation::FloatBinary { lhs, rhs, .. } => {
                let ty = operand(lhs)?;
                self.floating_width(ty, context)?;
                self.same_type(ty, operand(rhs)?, context)?;
                self.same_type(ty, result()?, context)?;
            }
            Operation::FloatNeg { value, .. } | Operation::FloatAbs { value, .. } => {
                let ty = operand(value)?;
                self.floating_width(ty, context)?;
                self.same_type(ty, result()?, context)?;
            }
            Operation::FCmp { lhs, rhs, .. } => {
                let ty = operand(lhs)?;
                self.floating_width(ty, context)?;
                self.same_type(ty, operand(rhs)?, context)?;
                self.boolean(result()?, context)?;
            }
            Operation::IntegerOverflow { kind, lhs, rhs, .. } => {
                let ty = operand(lhs)?;
                self.same_type(ty, operand(rhs)?, context)?;
                if !matches!(kind, BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul)
                    || !matches!(self.ty(ty, context)?, Type::Int { bits: 1..=64 })
                {
                    return Err(fail(
                        context,
                        "integer overflow requires scalar i1..i64 add/sub/mul operands",
                    ));
                }
                match self.ty(result()?, context)? {
                    Type::Struct {
                        fields,
                        packed: false,
                    } if fields.len() == 2 => {
                        self.same_type(fields[0], ty, context)?;
                        self.boolean(fields[1], context)?;
                    }
                    _ => {
                        return Err(fail(
                            context,
                            "integer overflow result must be original unpacked {iN,i1}",
                        ))
                    }
                }
            }
            Operation::IntegerMinMax { lhs, rhs, .. } => {
                let ty = operand(lhs)?;
                self.same_type(ty, operand(rhs)?, context)?;
                self.same_type(ty, result()?, context)?;
                if !matches!(self.ty(ty, context)?, Type::Int { bits: 1..=64 }) {
                    return Err(fail(
                        context,
                        "integer min/max requires same-type scalar i1..i64 operands and result",
                    ));
                }
            }
            Operation::IntegerPopulationCount { value } => {
                let ty = operand(value)?;
                self.same_type(ty, result()?, context)?;
                if !matches!(self.ty(ty, context)?, Type::Int { bits: 32 | 64 }) {
                    return Err(fail(context, "integer population count requires same-type scalar i32 or i64 operand and result"));
                }
            }
            Operation::IntegerCountLeadingZeros { value, .. }
            | Operation::IntegerAbs { value, .. } => {
                let ty = operand(value)?;
                self.same_type(ty, result()?, context)?;
                if !matches!(self.ty(ty, context)?, Type::Int { bits: 32 | 64 }) {
                    return Err(fail(
                        context,
                        "integer ctlz/abs requires same-type scalar i32 or i64 operand and result",
                    ));
                }
            }
            Operation::ICmp { lhs, rhs, .. } => {
                let ty = operand(lhs)?;
                self.same_type(ty, operand(rhs)?, context)?;
                if matches!(self.ty(ty, context)?, Type::Vector { .. }) {
                    let source = fixed_vector_layout(self.module, ty)?;
                    let mask = fixed_vector_layout(self.module, result()?)?;
                    if mask.len != source.len || mask.lane_bits != 1 {
                        return Err(fail(
                            context,
                            "vector icmp requires corresponding same-lane-count i1 vector result",
                        ));
                    }
                } else {
                    if !matches!(
                        self.ty(ty, context)?,
                        Type::Int { .. } | Type::Pointer { .. }
                    ) {
                        return Err(fail(
                            context,
                            "icmp requires integer, pointer or fixed-integer-vector operands",
                        ));
                    }
                    self.boolean(result()?, context)?;
                }
            }
            Operation::Cast { kind, value } => {
                let from = self.ty(operand(value)?, context)?;
                let to = self.ty(result()?, context)?;
                let valid = match (kind, from, to) {
                    (
                        CastOp::Trunc | CastOp::ZExt | CastOp::SExt,
                        Type::Vector { .. },
                        Type::Vector { .. },
                    ) => {
                        let a = fixed_vector_layout(self.module, operand(value)?)?;
                        let b = fixed_vector_layout(self.module, result()?)?;
                        a.len == b.len
                            && match kind {
                                CastOp::Trunc => a.lane_bits > b.lane_bits,
                                CastOp::ZExt | CastOp::SExt => a.lane_bits < b.lane_bits,
                                _ => false,
                            }
                    }
                    (CastOp::Trunc, Type::Int { bits: a }, Type::Int { bits: b }) => a > b,
                    (CastOp::ZExt | CastOp::SExt, Type::Int { bits: a }, Type::Int { bits: b }) => {
                        a < b
                    }
                    (CastOp::FpTrunc, Type::Float { bits: a }, Type::Float { bits: b }) => a > b,
                    (CastOp::FpExt, Type::Float { bits: a }, Type::Float { bits: b }) => a < b,
                    (
                        CastOp::FpToUi | CastOp::FpToSi,
                        Type::Float { .. },
                        Type::Int { bits: 1..=64 },
                    ) => true,
                    (
                        CastOp::UiToFp | CastOp::SiToFp,
                        Type::Int { bits: 1..=64 },
                        Type::Float { .. },
                    ) => true,
                    (CastOp::PtrToInt, Type::Pointer { .. }, Type::Int { .. }) => true,
                    (CastOp::IntToPtr, Type::Int { .. }, Type::Pointer { .. }) => true,
                    (
                        CastOp::Bitcast,
                        Type::Vector {
                            element: src,
                            len: a,
                        },
                        Type::Vector {
                            element: dst,
                            len: b,
                        },
                    ) => {
                        a == b
                            && matches!(
                                (self.ty(*src, context)?, self.ty(*dst, context)?),
                                (Type::Float { bits: x @ (32 | 64) }, Type::Int { bits: y }) if x == y
                            )
                    }
                    (
                        CastOp::Bitcast,
                        Type::Float {
                            bits: bits @ (32 | 64),
                        },
                        Type::Vector { element, len },
                    ) => {
                        *len == u64::from(*bits) / 8
                            && matches!(self.ty(*element, context)?, Type::Int { bits: 8 })
                    }
                    (
                        CastOp::Bitcast,
                        Type::Pointer { address_space: a },
                        Type::Pointer { address_space: b },
                    ) => a == b,
                    (
                        CastOp::Bitcast,
                        Type::Int { bits: a } | Type::Float { bits: a },
                        Type::Int { bits: b } | Type::Float { bits: b },
                    ) => a == b,
                    _ => false,
                };
                if matches!(from, Type::Float { .. }) {
                    self.floating_width(operand(value)?, context)?;
                }
                if matches!(to, Type::Float { .. }) {
                    self.floating_width(result()?, context)?;
                }
                if !valid {
                    return Err(fail(context, "invalid cast kind/type/width combination"));
                }
            }
            Operation::Select {
                condition,
                on_true,
                on_false,
            } => {
                let condition_ty = operand(condition)?;
                let ty = operand(on_true)?;
                if matches!(self.ty(condition_ty, context)?, Type::Vector { .. }) {
                    let mask = fixed_vector_layout(self.module, condition_ty)?;
                    let value = fixed_vector_layout(self.module, ty)?;
                    if mask.lane_bits != 1 || mask.len != value.len {
                        return Err(fail(
                            context,
                            "vector select requires same-lane-count i1 condition",
                        ));
                    }
                } else {
                    self.boolean(condition_ty, context)?;
                }
                self.same_type(ty, operand(on_false)?, context)?;
                self.same_type(ty, result()?, context)?;
            }
            Operation::Freeze { value } => {
                self.same_type(operand(value)?, result()?, context)?;
            }
            Operation::ExtractElement { vector, index } => {
                let shape = fixed_vector_layout(self.module, operand(vector)?)?;
                if !matches!(
                    self.ty(operand(index)?, context)?,
                    Type::Int { bits: 1..=64 }
                ) {
                    return Err(fail(
                        context,
                        "vector index requires an unsigned scalar integer up to 64 bits",
                    ));
                }
                self.same_type(shape.element, result()?, context)?;
            }
            Operation::InsertElement {
                vector,
                value,
                index,
            } => {
                let ty = operand(vector)?;
                let shape = fixed_vector_layout(self.module, ty)?;
                if !matches!(
                    self.ty(operand(index)?, context)?,
                    Type::Int { bits: 1..=64 }
                ) {
                    return Err(fail(
                        context,
                        "vector index requires an unsigned scalar integer up to 64 bits",
                    ));
                }
                self.same_type(shape.element, operand(value)?, context)?;
                self.same_type(ty, result()?, context)?;
            }
            Operation::ShuffleVector { lhs, rhs, mask } => {
                let ty = operand(lhs)?;
                self.same_type(ty, operand(rhs)?, context)?;
                let source = fixed_vector_layout(self.module, ty)?;
                let dest = fixed_vector_layout(self.module, result()?)?;
                self.same_type(source.element, dest.element, context)?;
                if u64::try_from(mask.len()).ok() != Some(dest.len) {
                    return Err(fail(
                        context,
                        "shuffle mask length must match the result lane count",
                    ));
                }
                if mask
                    .iter()
                    .flatten()
                    .any(|&index| u64::from(index) >= source.len.saturating_mul(2))
                {
                    return Err(fail(
                        context,
                        "shuffle index exceeds concatenated source lanes",
                    ));
                }
            }
            Operation::VectorReduceAdd { value } => {
                let shape = fixed_vector_layout(self.module, operand(value)?)?;
                self.same_type(shape.element, result()?, context)?;
            }
            Operation::ExtractValue { aggregate, indices } => {
                let ty = operand(aggregate)?;
                self.sized(ty, context)?;
                let selected = aggregate_element_type(self.module, ty, indices)?;
                self.same_type(selected, result()?, context)?;
            }
            Operation::InsertValue {
                aggregate,
                value,
                indices,
            } => {
                let ty = operand(aggregate)?;
                self.sized(ty, context)?;
                self.same_type(ty, result()?, context)?;
                let selected = aggregate_element_type(self.module, ty, indices)?;
                self.same_type(selected, operand(value)?, context)?;
            }
            Operation::Alloca {
                alignment: align, ..
            } => {
                self.pointer(result()?, context)?;
                alignment(*align, true, context)?;
            }
            Operation::PtrMask {
                pointer,
                mask,
                return_alignment,
            } => {
                if !self.literal_pointer_profile {
                    return Err(fail(context, "pointer mask requires integral AS0 64-bit pointers/indices and default address spaces"));
                }
                let ty = operand(pointer)?;
                self.memory_pointer(ty, context)?;
                self.same_type(ty, result()?, context)?;
                if !matches!(self.ty(operand(mask)?, context)?, Type::Int { bits: 64 }) {
                    return Err(fail(context, "pointer mask requires an exact i64 mask"));
                }
                if let Some(align) = return_alignment {
                    if !align.is_power_of_two() || *align > (1u64 << 32) {
                        return Err(fail(context, "pointer-mask return alignment must be a positive power of two at most 2^32"));
                    }
                    if *align > 1 {
                        let Operand::Int { bits, .. } = mask else {
                            return Err(fail(
                                context,
                                "pointer-mask return alignment requires a proving literal i64 mask",
                            ));
                        };
                        let mask_bits = bits.parse::<u64>().map_err(|_| {
                            fail(
                                context,
                                "pointer-mask alignment proof requires an exact uint64 mask",
                            )
                        })?;
                        if mask_bits & (*align - 1) != 0 {
                            return Err(fail(
                                context,
                                "pointer-mask literal does not prove the original return alignment",
                            ));
                        }
                    }
                }
            }
            Operation::Gep { base, offset, .. } => {
                let ty = operand(base)?;
                self.pointer(ty, context)?;
                self.same_type(ty, result()?, context)?;
                if !matches!(self.ty(operand(offset)?, context)?, Type::Int { .. }) {
                    return Err(fail(context, "GEP byte offset requires integer type"));
                }
            }
            Operation::Load {
                pointer,
                alignment: align,
                ..
            } => {
                self.pointer(operand(pointer)?, context)?;
                self.sized(result()?, context)?;
                alignment(*align, true, context)?;
            }
            Operation::Store {
                pointer,
                value,
                alignment: align,
                ..
            } => {
                if instruction.result.is_some() {
                    return Err(fail(context, "store cannot define an SSA value"));
                }
                self.pointer(operand(pointer)?, context)?;
                self.sized(operand(value)?, context)?;
                alignment(*align, true, context)?;
            }
            Operation::AtomicLoad {
                pointer,
                alignment: align,
                ordering,
                sync_scope,
                ..
            } => {
                self.pointer(operand(pointer)?, context)?;
                self.atomic_value(result()?, context)?;
                alignment(*align, false, context)?;
                self.atomic_scope(*sync_scope, context)?;
                if !matches!(
                    ordering,
                    AtomicOrdering::Unordered
                        | AtomicOrdering::Monotonic
                        | AtomicOrdering::Acquire
                        | AtomicOrdering::SequentiallyConsistent
                ) {
                    return Err(fail(context, "atomic load ordering cannot release"));
                }
            }
            Operation::AtomicStore {
                pointer,
                value,
                alignment: align,
                ordering,
                sync_scope,
                ..
            } => {
                self.atomic_no_result(instruction, context)?;
                self.pointer(operand(pointer)?, context)?;
                self.atomic_value(operand(value)?, context)?;
                alignment(*align, false, context)?;
                self.atomic_scope(*sync_scope, context)?;
                if !matches!(
                    ordering,
                    AtomicOrdering::Unordered
                        | AtomicOrdering::Monotonic
                        | AtomicOrdering::Release
                        | AtomicOrdering::SequentiallyConsistent
                ) {
                    return Err(fail(context, "atomic store ordering cannot acquire"));
                }
            }
            Operation::AtomicFence {
                ordering,
                sync_scope,
            } => {
                self.atomic_no_result(instruction, context)?;
                self.atomic_scope(*sync_scope, context)?;
                if !matches!(
                    ordering,
                    AtomicOrdering::Acquire
                        | AtomicOrdering::Release
                        | AtomicOrdering::AcquireRelease
                        | AtomicOrdering::SequentiallyConsistent
                ) {
                    return Err(fail(
                        context,
                        "atomic fence ordering must be acquire, release, acq_rel or seq_cst",
                    ));
                }
            }
            Operation::AtomicRmw {
                kind,
                pointer,
                value,
                alignment: align,
                ordering,
                sync_scope,
                ..
            } => {
                self.pointer(operand(pointer)?, context)?;
                let ty = operand(value)?;
                self.same_type(ty, result()?, context)?;
                self.atomic_value(ty, context)?;
                alignment(*align, false, context)?;
                self.atomic_scope(*sync_scope, context)?;
                if *ordering == AtomicOrdering::Unordered {
                    return Err(fail(
                        context,
                        "atomic RMW ordering must be at least monotonic",
                    ));
                }
                let compatible = match kind {
                    AtomicRmwOp::Xchg => true,
                    AtomicRmwOp::Fadd
                    | AtomicRmwOp::Fsub
                    | AtomicRmwOp::Fmax
                    | AtomicRmwOp::Fmin
                    | AtomicRmwOp::Fmaximum
                    | AtomicRmwOp::Fminimum => matches!(self.ty(ty, context)?, Type::Float { .. }),
                    _ => matches!(self.ty(ty, context)?, Type::Int { .. }),
                };
                if !compatible {
                    return Err(fail(context, "atomic RMW operation/value type mismatch"));
                }
            }
            Operation::AtomicCompareExchange {
                pointer,
                expected,
                replacement,
                alignment: align,
                success_ordering,
                failure_ordering,
                sync_scope,
                ..
            } => {
                self.pointer(operand(pointer)?, context)?;
                let ty = operand(expected)?;
                self.same_type(ty, operand(replacement)?, context)?;
                if !matches!(
                    self.ty(ty, context)?,
                    Type::Int { .. } | Type::Pointer { .. }
                ) {
                    return Err(fail(
                        context,
                        "atomic compare-exchange value type requires integer or pointer",
                    ));
                }
                self.atomic_value(ty, context)?;
                alignment(*align, false, context)?;
                self.atomic_scope(*sync_scope, context)?;
                if *success_ordering == AtomicOrdering::Unordered
                    || !matches!(
                        failure_ordering,
                        AtomicOrdering::Monotonic
                            | AtomicOrdering::Acquire
                            | AtomicOrdering::SequentiallyConsistent
                    )
                {
                    return Err(fail(context, "atomic compare-exchange ordering is invalid"));
                }
                // LLVM22 permits failure to be stronger than success. Do not
                // impose the .oc/C++ API's older relative-strength restriction.
                match self.ty(result()?, context)? {
                    Type::Struct {
                        fields,
                        packed: false,
                    } if fields.len() == 2 => {
                        self.same_type(ty, fields[0], context)?;
                        self.boolean(fields[1], context)?;
                    }
                    _ => {
                        return Err(fail(
                            context,
                            "atomic compare-exchange result requires original unpacked {T,i1}",
                        ))
                    }
                }
            }
            Operation::Call {
                callee,
                signature,
                args,
                control_effects,
            } => {
                self.call(
                    callee,
                    signature,
                    args,
                    instruction.result,
                    definitions,
                    context,
                    true,
                    *control_effects,
                )?;
            }
            Operation::LandingPad { cleanup, clauses } => {
                if !super::native_eh::is_exception_aggregate(self.module, result()?) {
                    return Err(fail(
                        context,
                        "landingpad requires original unpacked {ptrAS0,i32}",
                    ));
                }
                if !cleanup && clauses.is_empty() {
                    return Err(fail(
                        context,
                        "landingpad requires cleanup or at least one clause",
                    ));
                }
                for clause in clauses {
                    match clause {
                        ExceptionClause::Catch { typeinfo } => {
                            operand(typeinfo)?;
                            super::native_eh::validate_typeinfo(self.module, typeinfo)?;
                        }
                        ExceptionClause::Filter { typeinfos } => {
                            for typeinfo in typeinfos {
                                if !matches!(
                                    typeinfo,
                                    Operand::Symbol { .. }
                                        | Operand::SymbolOffset { addend: 0, .. }
                                ) {
                                    return Err(fail(context, "nonempty filter entries require named zero-offset GlobalValues"));
                                }
                                operand(typeinfo)?;
                                super::native_eh::validate_typeinfo(self.module, typeinfo)?;
                            }
                        }
                    }
                }
            }
            Operation::EhTypeId { typeinfo } => {
                if !matches!(self.ty(result()?, context)?, Type::Int { bits: 32 }) {
                    return Err(fail(context, "exception typeid result requires i32"));
                }
                operand(typeinfo)?;
                super::native_eh::validate_typeinfo(self.module, typeinfo)?;
            }
            Operation::Phi { incoming } => {
                let ty = result()?;
                if incoming.is_empty() {
                    return Err(fail(context, "phi has no incoming values"));
                }
                for edge in incoming {
                    self.same_type(operand(&edge.value)?, ty, context)?;
                }
            }
        }
        Ok(())
    }

    fn nonnegative_i32(&self, value: &Operand, definitions: &HashMap<ValueId, Definition>) -> bool {
        match value {
            Operand::Int { ty, bits }
                if matches!(self.module.types.get(*ty), Some(Type::Int { bits: 32 }))
                    && !bits.is_empty()
                    && bits.bytes().all(|b| b.is_ascii_digit()) =>
            {
                BigUint::parse_bytes(bits.as_bytes(), 10)
                    .is_some_and(|n| n < (BigUint::from(1u8) << 31usize))
            }
            Operand::Value { id } => definitions.get(id).is_some_and(|d| {
                d.nonnegative_i32
                    && matches!(self.module.types.get(d.ty), Some(Type::Int { bits: 32 }))
            }),
            _ => false,
        }
    }

    fn direct_i32_argument_refinement(
        &self,
        declared: &Signature,
        call: &Signature,
        args: &[Operand],
        definitions: &HashMap<ValueId, Definition>,
    ) -> bool {
        if !self.literal_pointer_profile || args.len() != call.params.len() {
            return false;
        }
        let proof: Vec<_> = args
            .iter()
            .map(|value| self.nonnegative_i32(value, definitions))
            .collect();
        // No successful provenance/receipt flag is trusted. Serialized reloads
        // recompute the typed SSA facts and both unchanged original ABI plans.
        super::native_abi::direct_i32_argument_transport(self.module, declared, call, &proof)
            .unwrap_or(false)
    }

    // Ordinary calls and invokes share validation while retaining their distinct ABI rules.
    #[allow(clippy::too_many_arguments)]
    fn call(
        &self,
        callee: &Operand,
        signature: &Signature,
        args: &[Operand],
        result: Option<Value>,
        definitions: &HashMap<ValueId, Definition>,
        context: &str,
        ordinary: bool,
        control_effects: ControlEffects,
    ) -> Result<()> {
        if self.module.effective_returns_twice(callee, control_effects)
            && (!ordinary
                || signature.abi != "c"
                || signature.variadic
                || !matches!(callee, Operand::Symbol { ty, name }
                    if matches!(self.module.types.get(*ty), Some(Type::Pointer { address_space: 0 }))
                    && self.module.functions.iter().any(|function| function.name == *name
                        && function.intrinsic.is_none())))
        {
            return Err(fail(context, "returns_twice requires a direct ordinary AS0 nonvariadic C call; invoke/indirect/alias combinations are unsupported"));
        }
        if matches!(callee, Operand::BlockAddress { .. }) {
            return Err(fail(
                context,
                "a block address is not an ordinary function ABI call target",
            ));
        }
        if matches!(callee, Operand::Symbol { name, .. } if name == POINTER_MASK_INTRINSIC) {
            return Err(fail(context, "pointer-mask intrinsic requires the explicit typed PtrMask operation, never an ordinary call or invoke"));
        }

        if matches!(callee, Operand::Symbol { name, .. } if integer_byte_swap_intrinsic(name).is_some())
        {
            return Err(fail(context, "byte-swap intrinsic requires its lowered integer operation graph, never an ordinary call or invoke"));
        }
        if matches!(callee, Operand::Symbol { name, .. } if trailing_zeros_intrinsic(name).is_some())
        {
            return Err(fail(context, "trailing-zero intrinsic requires its lowered integer operation graph, never an ordinary call or invoke"));
        }
        if matches!(callee, Operand::Symbol { name, .. } if is_i32_three_way_intrinsic(name)) {
            return Err(fail(context, "three-way comparison intrinsic requires its lowered integer operation graph, never an ordinary call or invoke"));
        }
        if matches!(callee, Operand::Symbol { name, .. } if integer_saturating_sub_intrinsic(name).is_some())
        {
            return Err(fail(context, "unsigned-saturating intrinsic requires its lowered integer operation graph, never an ordinary call or invoke"));
        }
        if matches!(callee, Operand::Symbol { name, .. } if integer_funnel_intrinsic(name).is_some())
        {
            return Err(fail(context, "funnel-shift intrinsic requires its lowered integer operation graph, never an ordinary call or invoke"));
        }
        if matches!(callee, Operand::Symbol { name, .. } if float_integral_intrinsic(name).is_some())
        {
            return Err(fail(context, "floating integral-rounding intrinsic requires its lowered bit operation graph, never an ordinary call or invoke"));
        }
        let fixed_signature = if signature.variadic {
            if signature.param_attributes.len() != args.len() {
                return Err(fail(
                    context,
                    "variadic call attributes must cover every actual argument",
                ));
            }
            let mut fixed = signature.clone();
            fixed.param_attributes.truncate(fixed.params.len());
            Some(fixed)
        } else {
            None
        };
        let fixed = fixed_signature.as_ref().unwrap_or(signature);
        self.signature(fixed, context)?;
        let owned_va = match callee {
            Operand::Symbol { ty, name } if variadic_intrinsic(name).is_some() => {
                if !ordinary
                    || !matches!(self.ty(*ty, context)?, Type::Pointer { address_space: 0 })
                {
                    return Err(fail(
                        context,
                        "va_list intrinsic requires a direct ordinary AS0 call",
                    ));
                }
                match self.symbols.get(name.as_str()) {
                    Some(Symbol::Function(function))
                        if function.name == *name
                            && function.intrinsic.as_deref() == Some(name.as_str())
                            && signatures_equal(&function.signature, signature) => {}
                    _ => {
                        return Err(fail(
                            context,
                            "va_list call requires its exact included intrinsic declaration",
                        ))
                    }
                }
                Some(*ty)
            }
            _ => None,
        };
        // These symbols are valid here only. Operand validation elsewhere
        // rejects address-taking, including a call with erased ABI metadata.
        let fast_reader = self.fast_thread_reader(callee);
        let direct_target = if fast_reader || !signature.argument_storage.is_empty() {
            let Operand::Symbol { name, ty } = callee else {
                return Err(fail(context, "byval requires a direct named call"));
            };
            if !ordinary
                || !matches!(self.ty(*ty, context)?, Type::Pointer { address_space: 0 })
                || !matches!(self.symbols.get(name.as_str()), Some(Symbol::Function(f))
                    if f.name == *name && f.intrinsic.is_none() && signatures_equal(&f.signature, signature))
            {
                return Err(fail(
                    context,
                    if fast_reader {
                        "fastcc thread reader requires an ordinary call with the exact signature"
                    } else {
                        "byval requires an ordinary call with the exact original signature"
                    },
                ));
            }
            Some(*ty)
        } else {
            None
        };
        let callee_type = match owned_va.or(direct_target) {
            Some(ty) => ty,
            None => self.operand(callee, definitions, context)?,
        };
        let ty = self.ty(callee_type, context)?;
        match ty {
            Type::Pointer { .. } => {}
            Type::Function {
                signature: declared,
            } if self.function_value_signature_matches(declared, fixed) => {}
            _ => {
                return Err(fail(
                    context,
                    "callee is not a pointer with the declared call signature",
                ));
            }
        }
        if let Operand::Symbol { name, .. }
        | Operand::SymbolOffset {
            name, addend: 0, ..
        } = callee
        {
            match self.symbols.get(name.as_str()) {
                Some(Symbol::Function(function))
                    if call_signature_matches(&function.signature, signature)
                        || (ordinary
                            && matches!(callee, Operand::Symbol { name, .. } if name == &function.name)
                            && matches!(ty, Type::Pointer { address_space: 0 })
                            && (direct_i32_return_refinement(
                                self.module,
                                &function.signature,
                                signature,
                            ) || self.direct_i32_argument_refinement(
                                &function.signature,
                                signature,
                                args,
                                definitions,
                            ))) => {}
                _ => return Err(fail(context, "direct callee symbol/signature mismatch")),
            }
        }
        if args.len() < signature.params.len()
            || (!signature.variadic && args.len() != signature.params.len())
        {
            return Err(fail(
                context,
                "call argument count does not match signature",
            ));
        }
        for (index, arg) in args.iter().enumerate() {
            let actual = self.operand(arg, definitions, context)?;
            // Variadic actuals are not covered by the fixed signature.
            if transport_vector(self.module, actual) {
                return Err(fail(
                    context,
                    "floating or pointer vector ABI is unsupported",
                ));
            }
            self.sized(actual, context)?;
            if signature.variadic {
                self.attributes(&signature.param_attributes[index], actual, context)?;
            }
            if let Some(expected) = signature.params.get(index) {
                self.same_type(actual, *expected, context)?;
            }
        }
        if matches!(self.ty(signature.result, context)?, Type::Void) {
            if result.is_some() {
                return Err(fail(context, "void call defines a value"));
            }
        } else {
            self.same_type(
                result
                    .ok_or_else(|| fail(context, "call requires an SSA result"))?
                    .ty,
                signature.result,
                context,
            )?;
        }
        Ok(())
    }

    fn fast_thread_reader(&self, callee: &Operand) -> bool {
        matches!(callee, Operand::Symbol { name, .. } if self.fast_thread_readers.contains(name.as_str()))
    }

    fn check_use(
        &self,
        operand: &Operand,
        definitions: &HashMap<ValueId, Definition>,
        block: usize,
        position: usize,
        dominance: &Dominance,
        context: &str,
    ) -> Result<()> {
        let Operand::Value { id } = operand else {
            self.operand(operand, definitions, context)?;
            return Ok(());
        };
        let definition = definitions
            .get(id)
            .ok_or_else(|| fail(context, format!("undefined SSA value {id}")))?;
        let Some(from) = definition.block else {
            return Ok(());
        };
        // LLVM treats unreachable uses as vacuously dominated. They cannot be
        // reached through this module's CFG, but remain fully type checked.
        if dominance.idom[block].is_none() {
            return Ok(());
        }
        if (from == block && definition.position >= position) || !dominance.dominates(from, block) {
            return Err(fail(
                context,
                format!("SSA value {id} does not dominate its use"),
            ));
        }
        Ok(())
    }
}

pub(crate) fn instruction_operands(operation: &Operation) -> Vec<&Operand> {
    match operation {
        Operation::LinuxSyscall {
            number, arguments, ..
        } => std::iter::once(number).chain(arguments).collect(),
        Operation::Assume { condition } => vec![condition],
        Operation::Lifetime { pointer, .. } => vec![pointer],
        Operation::MemorySet {
            destination,
            value,
            length,
            ..
        } => vec![destination, value, length],
        Operation::MemoryCopy {
            destination,
            source,
            length,
            ..
        } => vec![destination, source, length],
        Operation::Binary { lhs, rhs, .. }
        | Operation::FloatBinary { lhs, rhs, .. }
        | Operation::ConstrainedFloatBinary { lhs, rhs, .. }
        | Operation::FCmp { lhs, rhs, .. }
        | Operation::IntegerOverflow { lhs, rhs, .. }
        | Operation::IntegerMinMax { lhs, rhs, .. }
        | Operation::ShuffleVector { lhs, rhs, .. }
        | Operation::ICmp { lhs, rhs, .. } => vec![lhs, rhs],
        Operation::Cast { value, .. }
        | Operation::FpRegisterBarrier { value, .. }
        | Operation::FloatNeg { value, .. }
        | Operation::FloatAbs { value, .. }
        | Operation::IntegerPopulationCount { value }
        | Operation::IntegerCountLeadingZeros { value, .. }
        | Operation::IntegerAbs { value, .. }
        | Operation::Freeze { value }
        | Operation::VectorReduceAdd { value } => vec![value],
        Operation::ExtractElement { vector, index } => vec![vector, index],
        Operation::InsertElement {
            vector,
            value,
            index,
        } => vec![vector, value, index],
        Operation::ExtractValue { aggregate, .. } => vec![aggregate],
        Operation::InsertValue {
            aggregate, value, ..
        } => vec![aggregate, value],
        Operation::Select {
            condition,
            on_true,
            on_false,
        } => vec![condition, on_true, on_false],
        Operation::Trap {}
        | Operation::NoAliasScopeDecl { .. }
        | Operation::AtomicFence { .. }
        | Operation::Alloca { .. }
        | Operation::LinuxThreadRead { .. }
        | Operation::ThreadPointer { .. }
        | Operation::FrameAddress { .. }
        | Operation::X86FrameStackPointer { .. }
        | Operation::X86FsLoad64 { .. }
        | Operation::X86FsLoadPtr { .. }
        | Operation::ThreadLocalAddress { .. } => {
            vec![]
        }
        Operation::X86FsStorePtr { value, .. } => vec![value],
        Operation::Gep { base, offset, .. } => vec![base, offset],
        Operation::PtrMask { pointer, mask, .. } => vec![pointer, mask],
        Operation::Load { pointer, .. } | Operation::AtomicLoad { pointer, .. } => vec![pointer],
        Operation::Store { pointer, value, .. }
        | Operation::AtomicStore { pointer, value, .. }
        | Operation::AtomicRmw { pointer, value, .. } => vec![pointer, value],
        Operation::AtomicCompareExchange {
            pointer,
            expected,
            replacement,
            ..
        } => vec![pointer, expected, replacement],
        Operation::Call {
            callee: Operand::Symbol { name, .. },
            args,
            ..
        } if variadic_intrinsic(name).is_some() => args.iter().collect(),
        Operation::Call { callee, args, .. } => std::iter::once(callee).chain(args).collect(),
        Operation::EhTypeId { typeinfo } => vec![typeinfo],
        Operation::LandingPad { clauses, .. } => clauses
            .iter()
            .flat_map(|clause| match clause {
                ExceptionClause::Catch { typeinfo } => vec![typeinfo],
                ExceptionClause::Filter { typeinfos } => typeinfos.iter().collect(),
            })
            .collect(),
        Operation::Phi { .. } => vec![],
    }
}

/// All terminator operands, including the original invoke call and resume
/// aggregate. Invoke SSA results are definitions, not operands.
pub(crate) fn terminator_operands(terminator: &Terminator) -> Vec<&Operand> {
    match terminator {
        Terminator::Return { value } => value.iter().collect(),
        Terminator::Branch { condition, .. } | Terminator::Switch { condition, .. } => {
            vec![condition]
        }
        Terminator::IndirectBranch { address, .. } => vec![address],
        Terminator::Invoke { callee, args, .. } => std::iter::once(callee).chain(args).collect(),
        Terminator::Resume { value } => vec![value],
        Terminator::Jump { .. } | Terminator::Unreachable => vec![],
    }
}

/// Immediate dominators in reverse-postorder. No quadratic dominance bitset
/// and no recursive DFS stack: large frontend CFGs remain ordinary inputs.
struct Dominance {
    idom: Vec<Option<usize>>,
}

impl Dominance {
    fn compute(entry: usize, successors: &[Vec<usize>], predecessors: &[BTreeSet<usize>]) -> Self {
        let mut seen = vec![false; successors.len()];
        let mut postorder = Vec::new();
        let mut stack = vec![(entry, 0_usize)];
        seen[entry] = true;
        while let Some((node, cursor)) = stack.last_mut() {
            if *cursor < successors[*node].len() {
                let next = successors[*node][*cursor];
                *cursor += 1;
                if !seen[next] {
                    seen[next] = true;
                    stack.push((next, 0));
                }
            } else {
                postorder.push(*node);
                stack.pop();
            }
        }
        postorder.reverse();
        let mut order = vec![usize::MAX; successors.len()];
        for (index, block) in postorder.iter().enumerate() {
            order[*block] = index;
        }
        let mut idom = vec![None; successors.len()];
        idom[entry] = Some(entry);
        let mut changed = true;
        while changed {
            changed = false;
            for block in postorder.iter().copied().skip(1) {
                let mut candidates = predecessors[block]
                    .iter()
                    .copied()
                    .filter(|p| idom[*p].is_some());
                let Some(mut parent) = candidates.next() else {
                    continue;
                };
                for mut candidate in candidates {
                    while parent != candidate {
                        while order[parent] > order[candidate] {
                            parent = idom[parent].unwrap();
                        }
                        while order[candidate] > order[parent] {
                            candidate = idom[candidate].unwrap();
                        }
                    }
                }
                if idom[block] != Some(parent) {
                    idom[block] = Some(parent);
                    changed = true;
                }
            }
        }
        Self { idom }
    }

    fn intervals(&self) -> (Vec<Option<usize>>, Vec<usize>) {
        let mut children = vec![Vec::new(); self.idom.len()];
        let mut entry = None;
        for (node, parent) in self.idom.iter().enumerate() {
            if let Some(parent) = parent {
                if *parent == node {
                    entry = Some(node);
                } else {
                    children[*parent].push(node);
                }
            }
        }
        let mut preorder = vec![None; self.idom.len()];
        let mut end = vec![0; self.idom.len()];
        let mut clock = 0;
        let mut stack = entry
            .into_iter()
            .map(|node| (node, false))
            .collect::<Vec<_>>();
        while let Some((node, leaving)) = stack.pop() {
            if leaving {
                end[node] = clock;
            } else {
                preorder[node] = Some(clock);
                clock += 1;
                stack.push((node, true));
                stack.extend(children[node].iter().rev().map(|node| (*node, false)));
            }
        }
        (preorder, end)
    }

    fn dominates(&self, definition: usize, mut block: usize) -> bool {
        loop {
            if definition == block {
                return self.idom[block].is_some();
            }
            let Some(parent) = self.idom[block] else {
                return false;
            };
            if parent == block {
                return false;
            }
            block = parent;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn value(id: usize) -> Operand {
        Operand::Value { id }
    }
    fn integer(ty: usize, bits: u64) -> Operand {
        Operand::Int {
            ty,
            bits: bits.to_string(),
        }
    }

    fn module() -> NativeModule {
        serde_json::from_value(json!({
            "format": FORMAT, "name": "test",
            "target": { "triple": "x86_64-unknown-linux-gnu", "data_layout": "e-p:64:64-i64:64-i128:128-f80:128", "pointer_bits": 64, "little_endian": true },
            "semantics": "llvm_defined_behavior_v1",
            "types": [ {"kind":"void"}, {"kind":"int","bits":1}, {"kind":"int","bits":64}, {"kind":"pointer","address_space":0}, {"kind":"int","bits":8} ],
            "globals": [],
            "functions": [{
                "name":"choose", "linkage":"external",
                "signature":{"params":[2],"result":2,"abi":"c","variadic":false},
                "params":[{"id":7,"ty":2}], "entry":10,
                "blocks":[
                    {"id":10,"instructions":[{"result":{"id":8,"ty":1},"operation":{"op":"i_cmp","predicate":"eq","lhs":{"kind":"value","id":7},"rhs":{"kind":"int","ty":2,"bits":"0"}}}],"terminator":{"op":"branch","condition":{"kind":"value","id":8},"on_true":20,"on_false":30}},
                    {"id":20,"instructions":[{"result":{"id":20,"ty":2},"operation":{"op":"binary","kind":"add","lhs":{"kind":"value","id":7},"rhs":{"kind":"int","ty":2,"bits":"1"},"flags":["nsw"]}}],"terminator":{"op":"jump","target":40}},
                    {"id":30,"instructions":[{"result":{"id":30,"ty":2},"operation":{"op":"binary","kind":"sub","lhs":{"kind":"value","id":7},"rhs":{"kind":"int","ty":2,"bits":"1"},"flags":[]}}],"terminator":{"op":"jump","target":40}},
                    {"id":40,"instructions":[{"result":{"id":40,"ty":2},"operation":{"op":"phi","incoming":[{"block":20,"value":{"kind":"value","id":20}},{"block":30,"value":{"kind":"value","id":30}}]}}],"terminator":{"op":"return","value":{"kind":"value","id":40}}}
                ]
            }],
            "provenance": {"input_sha256":"0000000000000000000000000000000000000000000000000000000000000000","frontend":"test","frontend_version":"1","importer":"test","importer_version":"1","source_function_count":1,"source_global_count":0,"refinements":[]}
        })).unwrap()
    }

    // BEGIN DEBUG ASSIGNMENT CONTROLS (also compiled by the bounded harness).
    fn debug_source_fixture() -> NativeModule {
        serde_json::from_value(serde_json::json!({
            "format": FORMAT, "name":"debug-source",
            "target":{"triple":"aarch64-unknown-linux-gnu","data_layout":"e-p:64:64-i64:64-S128","pointer_bits":64,"little_endian":true},
            "semantics":"llvm_defined_behavior_v1",
            "types":[{"kind":"void"},{"kind":"int","bits":32},{"kind":"pointer","address_space":0}],
            "globals":[], "functions":[{
                "name":"f","linkage":"external","signature":{"params":[2,1],"result":0,"abi":"c","variadic":false},
                "params":[{"id":0,"ty":2},{"id":1,"ty":1}],"entry":0,
                "blocks":[{"id":0,"instructions":[
                    {"result":{"id":2,"ty":2},"operation":{"op":"alloca","size":4,"alignment":4}},
                    {"operation":{"op":"store","pointer":{"kind":"value","id":0},"value":{"kind":"value","id":1},"alignment":4,"volatile":true}}
                ],"terminator":{"op":"return","value":null}}]
            }],
            "provenance":{"input_sha256":"0".repeat(64),"frontend":"fixture","frontend_version":"1","importer":"fixture","importer_version":"1","source_function_count":1,"source_global_count":0,"refinements":[],
                "debug_metadata_source":{"schema":"ocore.llvm-debug-source/v1","assignment_tracking":true,"source_debug_fidelity":false,
                    "functions":[{"function":"f","blocks":[{"block":0,"instructions":[
                        {"instruction":0,"instruction_count":1,"opcode":26,"intrinsic":null},
                        {"instruction":1,"instruction_count":1,"opcode":28,"intrinsic":null},
                        {"instruction":2,"instruction_count":0,"opcode":1,"intrinsic":null}
                    ]}]}],
                    "assignment_id_count":2,"assignment_attachments":[
                        {"id":0,"site":{"function":"f","block":0,"source_instruction":0}},
                        {"id":1,"site":{"function":"f","block":0,"source_instruction":1}}
                    ],"records":[
                        {"kind":"value","ordinal":0,"site":{"function":"f","block":0,"source_instruction":1}},
                        {"kind":"assign","ordinal":0,"site":{"function":"f","block":0,"source_instruction":2}},
                        {"kind":"label","ordinal":1,"site":{"function":"f","block":0,"source_instruction":2}}
                    ]}
            }
        })).unwrap()
    }

    #[test]
    fn debug_assignment_typed_roundtrip_preserves_operations_and_attachment_identity() {
        let module = debug_source_fixture();
        verify(&module).unwrap();
        let roundtrip = NativeModule::from_json(&module.to_json().unwrap()).unwrap();
        assert_eq!(module.to_json().unwrap(), roundtrip.to_json().unwrap());
        let mut shared = module.clone();
        let source = shared.provenance.debug_metadata_source.as_mut().unwrap();
        source.assignment_id_count = 1;
        source.assignment_attachments[1].id = 0;
        verify(&shared).unwrap();
        for value in [None, Some(false), Some(true)] {
            let mut flag = module.clone();
            flag.provenance
                .debug_metadata_source
                .as_mut()
                .unwrap()
                .assignment_tracking = value;
            verify(&flag).unwrap();
        }
    }

    #[test]
    fn debug_assignment_rejects_forged_fidelity_missing_ownership_and_ranges() {
        let valid = debug_source_fixture();
        for change in 0..10 {
            let mut bad = valid.clone();
            let source = bad.provenance.debug_metadata_source.as_mut().unwrap();
            match change {
                0 => source.source_debug_fidelity = true,
                1 => source.schema = "unknown".into(),
                2 => source.functions.clear(),
                3 => source.functions[0].function = "unknown".into(),
                4 => source.functions[0].blocks[0].block = 1,
                5 => source.functions[0].blocks[0].instructions[1].instruction = 0,
                6 => source.functions[0].blocks[0].instructions[0].instruction_count = usize::MAX,
                7 => source.functions[0].blocks[0].instructions[2].opcode = 2,
                8 => source.functions[0].blocks[0].instructions[0].opcode = 999,
                _ => source.functions[0].blocks[0].instructions[0].instruction_count = 0,
            }
            assert!(
                verify(&bad).is_err(),
                "accepted range/control mutation {change}"
            );
        }
    }

    #[test]
    fn debug_assignment_rejects_forged_ids_attachment_owners_and_record_anchors() {
        let valid = debug_source_fixture();
        for change in 0..11 {
            let mut bad = valid.clone();
            let source = bad.provenance.debug_metadata_source.as_mut().unwrap();
            match change {
                0 => source.assignment_id_count = 3,
                1 => source.assignment_attachments[0].id = 1,
                2 => source.assignment_attachments[0].id = 2,
                3 => source.assignment_attachments[1].site.source_instruction = 0,
                4 => source.assignment_attachments[1].site.source_instruction = 2,
                5 => source.assignment_attachments[1].site.function = "missing".into(),
                6 => source.records[0].site.source_instruction = 20,
                7 => source.records[0].ordinal = 1,
                8 => source.records.swap(0, 2),
                9 => source.records[2].ordinal = 0,
                _ => source.functions[0].blocks[0].instructions[0].opcode = 28,
            }
            assert!(
                verify(&bad).is_err(),
                "accepted attachment/record mutation {change}"
            );
        }
        let mut malformed = serde_json::to_value(&valid).unwrap();
        malformed["provenance"]["debug_metadata_source"]["records"][0]["kind"] =
            serde_json::json!("declare_value");
        assert!(serde_json::from_value::<NativeModule>(malformed).is_err());
    }

    #[test]
    fn debug_assignment_does_not_invent_intrinsic_or_multioperation_store_owner() {
        let mut bad = debug_source_fixture();
        let source = bad.provenance.debug_metadata_source.as_mut().unwrap();
        source.functions[0].blocks[0].instructions[0].opcode = 45;
        source.functions[0].blocks[0].instructions[0].intrinsic = Some("llvm.nonexistent".into());
        assert!(verify(&bad).is_err());
        let mut bad = debug_source_fixture();
        let source = bad.provenance.debug_metadata_source.as_mut().unwrap();
        source.assignment_id_count = 1;
        source.assignment_attachments.truncate(1);
        source.records.clear();
        let rows = &mut source.functions[0].blocks[0].instructions;
        rows.remove(1);
        rows[0].instruction_count = 2;
        assert!(verify(&bad).is_err());
    }
    // END DEBUG ASSIGNMENT CONTROLS.

    #[test]
    fn executable_constant_ptrtoint_requires_a_typed_integral_constant_child() {
        let mut m = module();
        m.functions[0].blocks.truncate(1);
        m.functions[0].blocks[0].instructions.clear();
        m.functions[0].blocks[0].terminator = Terminator::Return {
            value: Some(Operand::PointerToInteger {
                ty: 2,
                pointer: Box::new(Operand::PointerBits {
                    ty: 3,
                    bits: "9223372036854775809".into(),
                }),
            }),
        };
        verify(&m).unwrap();
        let roundtrip = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        assert_eq!(roundtrip.to_json().unwrap(), m.to_json().unwrap());
        for child in [
            Operand::Value { id: 7 },
            Operand::Int {
                ty: 2,
                bits: "1".into(),
            },
            Operand::Undef { ty: 3 },
            Operand::Poison { ty: 3 },
            Operand::PointerBits {
                ty: 2,
                bits: "1".into(),
            },
        ] {
            let mut bad = m.clone();
            bad.functions[0].blocks[0].terminator = Terminator::Return {
                value: Some(Operand::PointerToInteger {
                    ty: 2,
                    pointer: Box::new(child),
                }),
            };
            assert!(verify(&bad).is_err());
        }
        for layout in [
            "e-p:32:32",
            "e-p:64:64:64:32",
            "e-p:64:64-ni:0",
            "e-p:64:64-G1",
        ] {
            let mut bad = m.clone();
            bad.target.data_layout = layout.into();
            assert!(verify(&bad).is_err(), "{layout}");
        }
    }

    #[test]
    fn strict_x87_projection_checks_operand_chain_and_return_abi_before_emission() {
        let mut base = serde_json::to_value(module()).unwrap();
        base["target"]["strict_fp_profile"] = json!("x87_byval_projection_v1");
        base["target"]["data_layout"] = json!(
            "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
        );
        base["types"] = json!([
            {"kind":"pointer","address_space":0}, {"kind":"float","bits":80},
            {"kind":"struct","packed":false,"fields":[1,1]}, {"kind":"int","bits":64}
        ]);
        base["functions"][0] = json!({
            "name":"component", "linkage":"external",
            "source_abi":{"target_cpu":"x86-64","target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"},
            "signature":{"params":[0],"result":1,"abi":"c","variadic":false,
                "argument_storage":[{"param":0,"ty":2,"alignment":16}]},
            "params":[{"id":0,"ty":0}], "entry":0,
            "blocks":[{"id":0, "instructions":[
                {"result":{"id":1,"ty":0},"operation":{"op":"gep","base":{"kind":"value","id":0},
                  "offset":{"kind":"int","ty":3,"bits":"16"},"inbounds":true}},
                {"result":{"id":2,"ty":1},"operation":{"op":"load","pointer":{"kind":"value","id":1},
                  "alignment":16,"volatile":false}}
            ],"terminator":{"op":"return","value":{"kind":"value","id":2}}}]
        });
        let target = super::super::Target::X86_64UnknownNone;
        let emit = |m: &NativeModule| super::super::native_codegen::emit(m, target);
        let valid: NativeModule = serde_json::from_value(base.clone()).unwrap();
        verify(&valid).unwrap();
        let asm = emit(&valid).unwrap();
        assert_eq!(asm.matches("fld tbyte ptr [r11]\n  fwait\n").count(), 1);
        assert_eq!(asm.matches("fwait").count(), 1);
        for (key, value) in [
            ("tls_profile", "linux_elf_static_nonpreemptive_v1"),
            ("atomic_profile", "coherent_ram_v1"),
        ] {
            let mut selected = base.clone();
            selected["target"][key] = json!(value);
            let profiled: NativeModule = serde_json::from_value(selected.clone()).unwrap();
            verify(&profiled).unwrap();
            assert_eq!(serde_json::to_value(&profiled).unwrap()["target"][key], value);
            assert_eq!(emit(&profiled).unwrap(), asm);
            for (path, change) in [
                ("/functions/0/blocks/0/instructions/1/operation/volatile", json!(true)),
                ("/functions/0/blocks/0/instructions/0/operation/offset/bits", json!("8")),
                ("/functions/0/blocks/0/instructions/1/operation", json!({
                    "op":"atomic_load", "pointer":{"kind":"value","id":1}, "ordering":"seq_cst",
                    "sync_scope":1, "alignment":16, "volatile":false
                })),
            ] {
                let mut bad = selected.clone();
                *bad.pointer_mut(path).unwrap() = change;
                let invalid: NativeModule = serde_json::from_value(bad).unwrap();
                assert!(verify_strict_fp_profile(&invalid).is_err());
                assert!(emit(&invalid).is_err());
            }
            let mut mixed = profiled.clone();
            mixed.target.tls_profile = Some(TlsProfile::LinuxElfStaticNonpreemptiveV1);
            mixed.target.atomic_profile = Some(AtomicProfile::CoherentRamV1);
            assert!(verify_strict_fp_profile(&mixed).is_err());
            assert!(emit(&mixed).is_err());
            for (extra, value) in [
                ("wide_volatile_profile", "ordinary_ram_split_v1"),
                ("linux_syscall_profile", "linux_user_raw_v1"),
            ] {
                let mut changed = selected.clone();
                changed["target"][extra] = json!(value);
                let invalid: NativeModule = serde_json::from_value(changed).unwrap();
                assert!(verify_strict_fp_profile(&invalid).is_err());
                assert!(emit(&invalid).is_err());
            }
            let mut changed = profiled;
            changed.atomic_sync_scopes = vec![
                AtomicSyncScope { id: 0, name: b"singlethread".to_vec() },
                AtomicSyncScope { id: 1, name: Vec::new() },
            ];
            assert!(verify_strict_fp_profile(&changed).is_err());
            assert!(emit(&changed).is_err());
        }
        for layout in ["f80:64", "f80:32", "f80:128-p:64:64:64:32"] {
            let mut changed = valid.clone();
            changed.target.data_layout = valid.target.data_layout.replace("f80:128", layout);
            assert!(verify(&changed).is_err(), "{layout}");
            assert!(emit(&changed).is_err(), "{layout}");
        }
        for (path, change) in [
            ("/source_abi", json!(null)),
            ("/source_abi/target_cpu", json!("haswell")),
            ("/source_abi/target_features", json!("+sse2,-x87")),
            ("/source_abi/target_features", json!("+x87,+soft-float")),
            ("/signature/argument_storage/0/alignment", json!(8)),
            ("/blocks/0/instructions/0/operation/inbounds", json!(false)),
            ("/blocks/0/instructions/0/operation/offset/bits", json!("8")),
            ("/blocks/0/instructions/1/operation/pointer/id", json!(0)),
            ("/blocks/0/instructions/1/operation/volatile", json!(true)),
            ("/blocks/0/instructions/1/operation/alignment", json!(8)),
            ("/blocks/0/terminator/value/id", json!(1)),
        ] {
            let mut altered = base.clone();
            *altered["functions"][0].pointer_mut(path).unwrap() = change;
            let invalid: NativeModule = serde_json::from_value(altered).unwrap();
            assert!(verify_strict_fp_profile(&invalid).is_err(), "{path}");
            assert!(verify(&invalid).is_err(), "{path}");
            assert!(emit(&invalid).is_err(), "{path}");
        }
    }

    #[test]
    fn strict_fp_profile_survives_wire_and_rejects_unknown_realizations() {
        let mut m = module();
        assert!(serde_json::to_value(&m).unwrap()["target"]
            .get("strict_fp_profile")
            .is_none());
        verify(&m).unwrap();
        m.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        verify(&m).unwrap();
        let parsed = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        assert_eq!(
            parsed.target.strict_fp_profile,
            Some(StrictFpProfile::IntegerOnlyV1)
        );
        let mut unknown = serde_json::to_value(&m).unwrap();
        unknown["target"]["strict_fp_profile"] = json!("unchecked_fp_v1");
        assert!(NativeModule::from_json(&serde_json::to_vec(&unknown).unwrap()).is_err());
    }

    #[test]
    fn strict_fp_profile_limits_vector_literal_stores() {
        let mut m = module();
        m.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        m.types.push(Type::Vector { element: 4, len: 4 });
        m.types.push(Type::Vector { element: 3, len: 2 });
        let store = |value, volatile| Instruction {
            result: None,
            operation: Operation::Store {
                pointer: Operand::Null { ty: 3 },
                value,
                alignment: 1,
                volatile,
            },
        };
        let bytes = |first| Operand::Aggregate {
            ty: 5,
            elements: vec![first, integer(4, 1), integer(4, 2), integer(4, 3)],
        };
        for literal in [bytes(integer(4, 255)), Operand::AggregateZero { ty: 5 },
                        Operand::AggregateZero { ty: 6 }] {
            let block = &mut m.functions[0].blocks[0];
            block.instructions.push(store(literal.clone(), false));
            verify(&m).unwrap();
            let mut invalid = m.clone();
            invalid.target.strict_fp_profile = Some(StrictFpProfile::ScalarDynamicMulV1);
            assert!(verify_strict_fp_profile(&invalid).is_err());
            m.functions[0].blocks[0].instructions.pop();
            m.functions[0].blocks[0].instructions.push(store(literal, true));
            assert!(verify_strict_fp_profile(&m).is_err());
            m.functions[0].blocks[0].instructions.pop();
        }
        for literal in [
            bytes(Operand::Poison { ty: 4 }),
            bytes(Operand::Undef { ty: 4 }),
            Operand::Aggregate {
                ty: 6,
                elements: vec![Operand::Null { ty: 3 }; 2],
            },
        ] {
            m.functions[0].blocks[0].instructions.push(store(literal, false));
            assert!(verify_strict_fp_profile(&m).is_err());
            m.functions[0].blocks[0].instructions.pop();
        }
    }

    #[test]
    fn strict_fp_profile_rejects_new_fp_vector_and_storage_abi_paths() {
        let mut m = module();
        m.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        let float = m.types.len();
        m.types.push(Type::Float { bits: 128 });
        // An unused/raw storage type introduces no executable FP behavior.
        verify_strict_fp_profile(&m).unwrap();
        m.functions[0].signature.result = float;
        assert!(verify_strict_fp_profile(&m)
            .unwrap_err()
            .message
            .contains("value/ABI"));
        m.functions[0].signature.result = 2;
        m.functions[0].signature.return_storage = Some(ReturnStorage {
            param: 0,
            ty: float,
        });
        assert!(verify_strict_fp_profile(&m)
            .unwrap_err()
            .message
            .contains("value/ABI"));
        m.functions[0].signature.return_storage = None;
        let vector = m.types.len();
        m.types.push(Type::Vector { element: 2, len: 2 });
        m.functions[0].signature.result = vector;
        assert!(verify_strict_fp_profile(&m)
            .unwrap_err()
            .message
            .contains("vector"));
        m.functions[0].signature.result = 2;
        // Independently audit opcode semantics, even when a forged operation
        // uses integer types that ordinary verification would also reject.
        m.functions[0].blocks[0].instructions[0].operation = Operation::FCmp {
            predicate: FloatPredicate::Oeq,
            lhs: integer(2, 0),
            rhs: integer(2, 0),
            flags: Default::default(),
        };
        assert!(verify_strict_fp_profile(&m)
            .unwrap_err()
            .message
            .contains("floating-point"));
        m.functions[0].blocks[0].instructions[0].operation = Operation::VectorReduceAdd {
            value: integer(2, 0),
        };
        assert!(verify_strict_fp_profile(&m)
            .unwrap_err()
            .message
            .contains("vector operations"));
        m.functions[0].blocks[0].instructions[0].operation = Operation::Cast {
            kind: CastOp::FpExt,
            value: integer(2, 0),
        };
        assert!(verify_strict_fp_profile(&m)
            .unwrap_err()
            .message
            .contains("floating-point conversion"));
        m.functions[0].blocks[0].instructions[0].operation = Operation::AtomicRmw {
            kind: AtomicRmwOp::Fadd,
            pointer: Operand::Null { ty: 3 },
            value: integer(2, 0),
            alignment: 8,
            volatile: false,
            ordering: AtomicOrdering::Monotonic,
            sync_scope: 0,
        };
        assert!(verify_strict_fp_profile(&m)
            .unwrap_err()
            .message
            .contains("floating-point atomic"));
    }

    fn rejects(module: &NativeModule, text: &str) {
        let error = verify(module).expect_err("invalid native module was accepted");
        assert!(
            error.message.contains(text),
            "expected {text:?}, got {}",
            error.message
        );
    }

    #[test]
    fn scalar_ror17_keeps_integer_inputs_and_exact_graph_under_cet() {
        let mut m = module();
        m.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        m.x86_branch_protection = Some(X86BranchProtection {
            cf_protection_branch: 1,
            cf_protection_return: 1,
        });
        let f = &mut m.functions[0];
        f.signature.params[0] = 2;
        f.signature.result = 2;
        f.params[0].ty = 2;
        f.blocks = serde_json::from_value(json!([{"id":10,"instructions":[
            {"result":{"id":8,"ty":2},"operation":{"op":"freeze","value":{"kind":"value","id":7}}},
            {"result":{"id":9,"ty":2},"operation":{"op":"binary","kind":"l_shr","lhs":{"kind":"value","id":8},"rhs":{"kind":"int","ty":2,"bits":"17"},"flags":[]}},
            {"result":{"id":10,"ty":2},"operation":{"op":"binary","kind":"shl","lhs":{"kind":"value","id":8},"rhs":{"kind":"int","ty":2,"bits":"47"},"flags":[]}},
            {"result":{"id":11,"ty":2},"operation":{"op":"binary","kind":"or","lhs":{"kind":"value","id":9},"rhs":{"kind":"value","id":10},"flags":[]}}],
            "terminator":{"op":"return","value":{"kind":"value","id":11}}}])).unwrap();
        m.provenance.x86_pointer_rotates.push(X86PointerRotate {
            profile: X86PointerRotateProfile::Ror17I64,
            site: LlvmMetadataSourceSite {
                function: "choose".into(),
                block: 10,
                source_instruction: 0,
            },
            instruction: 0,
            input: 7,
            result: 11,
            srcloc: 39,
        });
        verify(&m).unwrap();
        let mut bad = m.clone();
        bad.provenance.x86_pointer_rotates[0].profile = X86PointerRotateProfile::Rol17;
        rejects(&bad, "truncated expansion");
        let mut bad = m.clone();
        bad.functions[0].signature.params[0] = 3;
        bad.functions[0].params[0].ty = 3;
        rejects(&bad, "changed register rotation graph");
        let mut bad = m.clone();
        if let Operation::Binary { kind, .. } =
            &mut bad.functions[0].blocks[0].instructions[1].operation
        {
            *kind = BinaryOp::AShr;
        }
        rejects(&bad, "changed register rotation graph");
        let mut bad = m.clone();
        bad.provenance.x86_pointer_rotates[0].instruction = usize::MAX;
        rejects(&bad, "truncated expansion");
        let mut bad = m.clone();
        bad.provenance.x86_pointer_rotates.clear();
        rejects(&bad, "x86-64 CET: expected direct integer operations");
    }

    #[test]
    fn pointer_rotate_rechecks_tied_operand_width_shifts_target_and_source_order() {
        let mut m = module();
        m.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        let f = &mut m.functions[0];
        f.signature.params[0] = 3;
        f.signature.result = 3;
        f.params[0].ty = 3;
        f.blocks = serde_json::from_value(json!([{"id":10, "instructions":[
            {"result":{"id":8,"ty":2},"operation":{"op":"cast","kind":"ptr_to_int","value":{"kind":"value","id":7}}},
            {"result":{"id":9,"ty":2},"operation":{"op":"freeze","value":{"kind":"value","id":8}}},
            {"result":{"id":10,"ty":2},"operation":{"op":"binary","kind":"shl","lhs":{"kind":"value","id":9},"rhs":{"kind":"int","ty":2,"bits":"17"},"flags":[]}},
            {"result":{"id":11,"ty":2},"operation":{"op":"binary","kind":"l_shr","lhs":{"kind":"value","id":9},"rhs":{"kind":"int","ty":2,"bits":"47"},"flags":[]}},
            {"result":{"id":12,"ty":2},"operation":{"op":"binary","kind":"or","lhs":{"kind":"value","id":10},"rhs":{"kind":"value","id":11},"flags":[]}},
            {"result":{"id":13,"ty":3},"operation":{"op":"cast","kind":"int_to_ptr","value":{"kind":"value","id":12}}}],
            "terminator":{"op":"return","value":{"kind":"value","id":13}}}])).unwrap();
        let witness = X86PointerRotate {
            profile: X86PointerRotateProfile::Rol17,
            site: LlvmMetadataSourceSite {
                function: "choose".into(),
                block: 10,
                source_instruction: 0,
            },
            instruction: 0,
            input: 7,
            result: 13,
            srcloc: 19,
        };
        m.provenance.x86_pointer_rotates.push(witness.clone());
        verify(&m).unwrap();
        let mut bad = m.clone();
        bad.types.push(Type::Pointer { address_space: 1 });
        bad.functions[0].signature.params[0] = 5;
        bad.functions[0].params[0].ty = 5;
        rejects(&bad, "changed register rotation graph");
        let mut bad = m.clone();
        bad.types.push(Type::Pointer { address_space: 1 });
        let f = &mut bad.functions[0];
        f.signature.params[0] = 2;
        f.params[0].ty = 2;
        let graph = &mut f.blocks[0].instructions;
        graph.insert(
            0,
            serde_json::from_value(json!({"result":{"id":6,"ty":5},
            "operation":{"op":"cast","kind":"int_to_ptr","value":{"kind":"value","id":7}}}))
            .unwrap(),
        );
        graph[1].operation = Operation::Cast {
            kind: CastOp::PtrToInt,
            value: value(6),
        };
        let rotate = &mut bad.provenance.x86_pointer_rotates[0];
        rotate.instruction = 1;
        rotate.site.source_instruction = 1;
        rotate.input = 6;
        rejects(&bad, "changed register rotation graph");
        let mut cet = m.clone();
        cet.x86_branch_protection = Some(X86BranchProtection {
            cf_protection_branch: 1,
            cf_protection_return: 1,
        });
        verify(&cet).unwrap();
        let mut bad = cet.clone();
        bad.provenance.x86_pointer_rotates.clear();
        rejects(&bad, "x86-64 CET: expected direct integer operations");
        let mut bad = cet.clone();
        bad.functions[0].blocks[0].instructions[0].operation = Operation::Freeze {
            value: integer(2, 0),
        };
        rejects(&bad, "changed register rotation graph");
        let mut bad = cet;
        bad.functions[0].blocks[0].instructions.push(
            serde_json::from_value(json!({"result":{"id":14,"ty":3},
            "operation":{"op":"freeze","value":{"kind":"value","id":13}}}))
            .unwrap(),
        );
        rejects(&bad, "x86-64 CET: expected direct integer operations");
        let mut bad = m.clone();
        bad.provenance.x86_pointer_rotates.push(witness);
        rejects(&bad, "duplicate, overlapping");
        for slot in [2, 3] {
            let mut bad = m.clone();
            let Operation::Binary {
                rhs: Operand::Int { bits, .. },
                ..
            } = &mut bad.functions[0].blocks[0].instructions[slot].operation
            else {
                unreachable!()
            };
            *bits = "1".into();
            rejects(&bad, "changed register rotation graph");
        }
        let mut bad = m.clone();
        bad.provenance.x86_pointer_rotates[0].input = 1;
        rejects(&bad, "changed register rotation graph");
        let mut bad = m.clone();
        bad.provenance.x86_pointer_rotates[0].instruction = usize::MAX;
        rejects(&bad, "truncated expansion");
        let mut bad = m;
        bad.target.strict_fp_profile = None;
        rejects(&bad, "expected integral 64-bit");
    }

    #[test]
    fn sspstrong_rechecks_all_blocks_and_rejects_crossed_policies() {
        let mut m = module();
        m.stack_protection.push(StackProtection {
            function: "choose".into(),
            kind: StackProtectionKind::Strong,
            buffer_size: 8,
            guard: None,
        });
        verify(&m).unwrap();
        let mut bad = m.clone();
        bad.stack_protection[0].function = "absent".into();
        rejects(&bad, "missing sspstrong function");
        let mut bad = m.clone();
        bad.stack_protection[0].buffer_size = 0;
        rejects(&bad, "invalid or out-of-order sspstrong definition");
        let mut bad = m.clone();
        bad.stack_protection.push(m.stack_protection[0].clone());
        rejects(&bad, "invalid or out-of-order sspstrong definition");
        let mut bad = m.clone();
        bad.target.triple = "x86_64-unknown-none".into();
        rejects(&bad, "unsupported stack protection target");
        let mut bad = m.clone();
        bad.functions[0].blocks[2].instructions[0].operation = Operation::Alloca {
            size: 1,
            alignment: 1,
            source_layout: None,
        };
        rejects(&bad, "sspstrong storage requires stack guard lowering");
        let mut doc = serde_json::to_value(&m).unwrap();
        doc["stack_protection"][0]["kind"] = json!("sspreq");
        assert!(NativeModule::from_json(&serde_json::to_vec(&doc).unwrap()).is_err());
    }

    #[test]
    fn sspstrong_excludes_implicit_result_objects_on_every_direct_edge() {
        let mut m = module();
        m.stack_protection.push(StackProtection {
            function: "choose".into(),
            kind: StackProtectionKind::Strong,
            buffer_size: 8,
            guard: None,
        });
        let array = m.types.len();
        m.types.push(Type::Array {
            element: 2,
            len: 12,
        });
        let mut callee = m.functions[0].clone();
        callee.name = "produce".into();
        callee.entry = None;
        callee.blocks.clear();
        callee.params.clear();
        let signature = callee.signature.clone();
        m.functions.push(callee);
        m.provenance.source_function_count += 1;
        m.functions[0].blocks.push(Block {
            id: 50,
            instructions: vec![Instruction {
                result: Some(Value { id: 51, ty: 2 }),
                operation: Operation::Call {
                    callee: Operand::Symbol {
                        name: "produce".into(),
                        ty: 3,
                    },
                    signature,
                    args: vec![integer(2, 1)],
                    control_effects: Default::default(),
                },
            }],
            terminator: Terminator::Unreachable,
        });
        // Isolate the policy check. This cold block has no predecessors.
        verify_stack_protection(&m).unwrap();
        for (site, declaration) in [(true, true), (false, true), (true, false)] {
            let mut bad = m.clone();
            if declaration {
                bad.functions[1].signature.result = array;
            }
            if site {
                let call = &mut bad.functions[0].blocks[4].instructions[0];
                call.result = Some(Value { id: 51, ty: array });
                let Operation::Call { signature, .. } = &mut call.operation else {
                    unreachable!()
                };
                signature.result = array;
            }
            rejects(&bad, "sspstrong requires ordinary fixed C calls");
        }
        for ty in [0, array, usize::MAX] {
            let mut bad = m.clone();
            bad.functions[0].signature.params[0] = ty;
            rejects(&bad, "invalid or out-of-order sspstrong definition");
        }
        let mut bad = m.clone();
        bad.functions[0].signature.param_attributes = vec![vec!["byval".into()]];
        rejects(&bad, "invalid or out-of-order sspstrong definition");
    }

    fn global(module: &mut NativeModule) {
        module.globals.push(Global {
            name: "slot".into(),
            ty: 2,
            linkage: "external".into(),
            visibility: Visibility::Default,
            comdat: None,
            alignment: 0,
            constant: false,
            thread_local: false,
            tls_model: None,
            declaration_section: None,
            initializer: Some(Initializer {
                bytes: vec![0; 8],
                relocations: vec![],
            }),
        });
        module.provenance.source_global_count += 1;
    }

    #[test]
    fn relro_declaration_preserves_provider_obligation_without_defining_storage() {
        let mut m = module();
        global(&mut m);
        m.globals[0].declaration_section = Some(DeclarationSection::DataRelRo);
        rejects(&m, "declaration section requires");
        m.globals[0].initializer = None;
        verify(&m).unwrap();
        let bytes = m.to_json().unwrap();
        let roundtrip = NativeModule::from_json(&bytes).unwrap();
        assert!(roundtrip.has_declaration_sections());
        let mut value = serde_json::to_value(&roundtrip).unwrap();
        assert_eq!(value["globals"][0]["declaration_section"], ".data.rel.ro");
        value["globals"][0]["declaration_section"] = json!(".data");
        assert!(NativeModule::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut bad = m.clone();
        bad.globals[0].linkage = "extern_weak".into();
        rejects(&bad, "declaration section requires");
        let mut bad = m.clone();
        bad.target.triple = "x86_64-unknown-none".into();
        rejects(&bad, "declaration section requires");
        let mut bad = m;
        bad.globals[0].thread_local = true;
        assert!(verify(&bad).is_err());
    }

    // Lane type 5, input <2 x lane> 6, output <4 x lane> 7. Use a scalar
    // parameter to keep the vector entirely internal to this function.
    fn shuffle_module(lane: Type) -> NativeModule {
        let mut m = module();
        m.types.extend([
            lane,
            Type::Vector { element: 5, len: 2 },
            Type::Vector { element: 5, len: 4 },
        ]);
        let f = &mut m.functions[0];
        f.signature.params.extend([5, 3]);
        f.params
            .extend([Value { id: 6, ty: 5 }, Value { id: 9, ty: 3 }]);
        f.blocks[0].instructions.extend([
            Instruction {
                result: Some(Value { id: 11, ty: 6 }),
                operation: Operation::InsertElement {
                    vector: Operand::Poison { ty: 6 },
                    value: value(6),
                    index: integer(2, 0),
                },
            },
            Instruction {
                result: Some(Value { id: 12, ty: 7 }),
                operation: Operation::ShuffleVector {
                    lhs: value(11),
                    rhs: Operand::AggregateZero { ty: 6 },
                    mask: vec![Some(0), Some(3), None, Some(0)],
                },
            },
            Instruction {
                result: None,
                operation: Operation::Store {
                    pointer: value(9),
                    value: value(12),
                    alignment: 1,
                    volatile: false,
                },
            },
        ]);
        m
    }

    #[test]
    fn fixed_vector_shuffle_checks_lane_type_mask_and_both_uses() {
        for lane in [
            Type::Int { bits: 1 },
            Type::Int { bits: 32 },
            Type::Float { bits: 32 },
            Type::Float { bits: 64 },
            Type::Pointer { address_space: 0 },
        ] {
            let m = shuffle_module(lane);
            verify(&m).unwrap();
            let parsed = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            verify(&parsed).unwrap();
            let op = &parsed.functions[0].blocks[0].instructions[2].operation;
            assert_eq!(instruction_operands(op).len(), 2);
            for (mask, reason) in [
                (vec![], "mask length"),
                (vec![Some(0); 3], "mask length"),
                (vec![Some(0); 5], "mask length"),
                (vec![Some(4); 4], "shuffle index"),
                (vec![Some(u32::MAX); 4], "shuffle index"),
            ] {
                let mut bad = m.clone();
                bad.functions[0].blocks[0].instructions[2].operation = Operation::ShuffleVector {
                    lhs: value(11),
                    rhs: Operand::Undef { ty: 6 },
                    mask,
                };
                rejects(&bad, reason);
            }
            let mut bad = m.clone();
            bad.types[7] = Type::Vector { element: 5, len: 0 };
            rejects(&bad, "nonzero");
            let mut bad = m.clone();
            bad.types[7] = Type::Vector { element: 2, len: 4 };
            rejects(&bad, "type mismatch");
            let mut bad = m.clone();
            bad.functions[0].blocks[0].instructions[2].operation = Operation::ShuffleVector {
                lhs: value(11),
                rhs: Operand::Poison { ty: 7 },
                mask: vec![None; 4],
            };
            rejects(&bad, "type mismatch");
        }
        let mut m = shuffle_module(Type::Int { bits: 32 });
        m.functions[0].blocks[0].instructions[2].operation = Operation::ShuffleVector {
            lhs: Operand::Undef { ty: 6 },
            rhs: value(11),
            mask: vec![Some(2); 4],
        };
        verify(&m).unwrap();
        m.functions[0].blocks[0].instructions.swap(1, 2);
        rejects(&m, "dominate");
    }

    #[test]
    fn fixed_vector_bitcast_accepts_only_matching_fp_lane_and_byte_shapes() {
        for bits in [32, 64] {
            let mut m = shuffle_module(Type::Float { bits });
            m.types.extend([
                Type::Int { bits },
                Type::Vector { element: 8, len: 4 },
                Type::Vector {
                    element: 4,
                    len: u64::from(bits) / 8,
                },
                Type::Int { bits: 96 - bits },
                Type::Vector {
                    element: 11,
                    len: 4,
                },
            ]);
            let cast = |id, ty, source| Instruction {
                result: Some(Value { id, ty }),
                operation: Operation::Cast {
                    kind: CastOp::Bitcast,
                    value: value(source),
                },
            };
            m.functions[0].blocks[0]
                .instructions
                .extend([cast(13, 9, 12), cast(14, 10, 6)]);
            verify(&m).unwrap();
            for (dest, src) in [(9, 11), (12, 12), (10, 12), (9, 6), (9, 13)] {
                let mut bad = m.clone();
                bad.functions[0].blocks[0]
                    .instructions
                    .push(cast(15, dest, src));
                rejects(&bad, "invalid cast");
            }
            m.types[10] = Type::Vector { element: 4, len: 1 };
            rejects(&m, "invalid cast");
        }
        let mut m = shuffle_module(Type::Pointer { address_space: 0 });
        m.types.push(Type::Vector { element: 2, len: 4 });
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 13, ty: 8 }),
            operation: Operation::Cast {
                kind: CastOp::Bitcast,
                value: value(12),
            },
        });
        rejects(&m, "invalid cast");
    }

    #[test]
    fn fixed_vector_transport_rejects_storage_abi_literal_and_operation_escape() {
        for lane in [
            Type::Float { bits: 32 },
            Type::Float { bits: 64 },
            Type::Pointer { address_space: 0 },
        ] {
            let literal = match &lane {
                Type::Pointer { .. } => Operand::PointerBits {
                    ty: 5,
                    bits: "1".into(),
                },
                _ => Operand::Float {
                    ty: 5,
                    bits: "1".into(),
                },
            };
            let m = shuffle_module(lane);
            let mut bad = m.clone();
            global(&mut bad);
            bad.globals[0].ty = 7;
            bad.globals[0].initializer = None;
            rejects(&bad, "vector globals");
            for nested in [
                Type::Array { element: 7, len: 2 },
                Type::Struct {
                    fields: vec![7],
                    packed: true,
                },
            ] {
                let mut bad = m.clone();
                bad.types.push(nested);
                rejects(&bad, "aggregate storage");
            }
            let mut bad = m.clone();
            bad.functions[0].signature.params[1] = 7;
            rejects(&bad, "vector ABI");
            let mut bad = m.clone();
            bad.functions[0].signature.result = 7;
            rejects(&bad, "vector ABI");
            let mut bad = m.clone();
            let mut sig = bad.functions[0].signature.clone();
            sig.variadic = true;
            sig.params.clear();
            sig.param_attributes = vec![vec![]];
            sig.result = 0;
            bad.functions[0].blocks[0].instructions.push(Instruction {
                result: None,
                operation: Operation::Call {
                    control_effects: Default::default(),
                    callee: value(9),
                    signature: sig,
                    args: vec![value(12)],
                },
            });
            rejects(&bad, "vector ABI");
            for (result, operation, reason) in [
                (
                    None,
                    Operation::Store {
                        pointer: value(9),
                        value: Operand::Aggregate {
                            ty: 7,
                            elements: vec![literal; 4],
                        },
                        alignment: 1,
                        volatile: false,
                    },
                    "vector literals",
                ),
                (
                    None,
                    Operation::Store {
                        pointer: value(9),
                        value: value(12),
                        alignment: 1,
                        volatile: true,
                    },
                    "vector operand",
                ),
                (
                    Some(7),
                    Operation::Load {
                        pointer: value(9),
                        alignment: 1,
                        volatile: false,
                    },
                    "vector result",
                ),
                (
                    Some(7),
                    Operation::Freeze { value: value(12) },
                    "vector result",
                ),
                (
                    Some(7),
                    Operation::Binary {
                        kind: BinaryOp::Add,
                        lhs: value(12),
                        rhs: value(12),
                        flags: Default::default(),
                    },
                    "vector result",
                ),
                (
                    Some(5),
                    Operation::ExtractElement {
                        vector: value(12),
                        index: integer(2, 0),
                    },
                    "vector operand",
                ),
                (
                    Some(5),
                    Operation::VectorReduceAdd { value: value(12) },
                    "vector operand",
                ),
            ] {
                let mut bad = m.clone();
                bad.functions[0].blocks[0].instructions.push(Instruction {
                    result: result.map(|ty| Value { id: 13, ty }),
                    operation,
                });
                rejects(&bad, reason);
            }
        }
        for lane in [
            Type::Pointer { address_space: 1 },
            Type::Float { bits: 128 },
        ] {
            let m = shuffle_module(lane);
            assert!(fixed_vector_layout(&m, 6).is_err());
        }
        let mut m = shuffle_module(Type::Pointer { address_space: 0 });
        m.target.data_layout = "e-p:64:64:64:32-i64:64".into();
        rejects(&m, "integral AS0");
    }

    fn opaque_module() -> NativeModule {
        let mut m = module();
        let id = m.types.len();
        m.types.push(Type::OpaqueStruct {
            name: Some("original.forward".into()),
        });
        m.globals.push(Global {
            name: "external_object".into(),
            ty: id,
            linkage: "external".into(),
            visibility: Visibility::Default,
            comdat: None,
            alignment: 1,
            constant: false,
            thread_local: false,
            tls_model: None,
            declaration_section: None,
            initializer: None,
        });
        m.provenance.source_global_count += 1;
        m
    }

    #[test]
    fn opaque_external_declaration_retains_identity_without_any_layout() {
        let m = opaque_module();
        verify(&m).unwrap();
        let id = m.globals[0].ty;
        assert!(type_layouts(&m).unwrap()[id].is_none());
        assert!(type_size(&m, id).is_err());
        assert!(type_alignment(&m, id).is_err());
        assert!(value_leaf_layout(&m, id).is_err());
        let reloaded: NativeModule =
            serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
        verify(&reloaded).unwrap();
        assert_eq!(
            serde_json::to_value(&m.types).unwrap(),
            serde_json::to_value(&reloaded.types).unwrap()
        );
        assert!(reloaded.globals[0].initializer.is_none());
        assert_eq!(reloaded.globals[0].alignment, 1);
    }

    #[test]
    fn opaque_definitions_tls_comdat_and_nonexternal_linkage_are_rejected() {
        for mutation in 0..5 {
            let mut m = opaque_module();
            match mutation {
                0 => {
                    m.globals[0].initializer = Some(Initializer {
                        bytes: vec![],
                        relocations: vec![],
                    })
                }
                1 => m.globals[0].thread_local = true,
                2 => m.globals[0].comdat = Some("unproved_group".into()),
                3 => m.globals[0].linkage = "extern_weak".into(),
                _ => m.globals[0].tls_model = Some(TlsModel::LocalExec),
            }
            assert!(
                verify(&m).is_err(),
                "accepted opaque storage mutation {mutation}"
            );
        }
    }

    #[test]
    fn opaque_nested_zero_arrays_structs_and_function_value_types_are_rejected() {
        for mutation in 0..3 {
            let mut m = opaque_module();
            let opaque = m.globals[0].ty;
            let ty = match mutation {
                0 => Type::Array {
                    element: opaque,
                    len: 0,
                },
                1 => Type::Struct {
                    fields: vec![opaque],
                    packed: false,
                },
                _ => {
                    let mut signature = m.functions[0].signature.clone();
                    signature.params[0] = opaque;
                    Type::Function { signature }
                }
            };
            m.types.push(ty);
            rejects(&m, "opaque structure cannot be an aggregate member");
        }
    }

    #[test]
    fn opaque_ssa_and_function_interfaces_never_acquire_storage_layout() {
        for mutation in 0..3 {
            let mut m = opaque_module();
            let opaque = m.globals[0].ty;
            match mutation {
                0 => m.functions[0].signature.result = opaque,
                1 => m.functions[0].signature.params[0] = opaque,
                _ => {
                    m.functions[0].blocks[0].instructions[0]
                        .result
                        .as_mut()
                        .unwrap()
                        .ty = opaque
                }
            }
            assert!(
                verify(&m).is_err(),
                "accepted opaque value mutation {mutation}"
            );
        }
    }

    #[test]
    fn opaque_aliases_duplicate_names_and_anonymous_identity_merges_are_rejected() {
        let mut m = opaque_module();
        let id = m.globals[0].ty;
        m.aliases.push(Alias {
            name: "opaque_alias".into(),
            ty: id,
            aliasee: "external_object".into(),
            linkage: "external".into(),
            visibility: Visibility::Default,
        });
        m.provenance.source_alias_count += 1;
        rejects(&m, "opaque external storage cannot be an alias");
        let mut m = opaque_module();
        m.types.push(m.types[id].clone());
        let mut second = m.globals[0].clone();
        second.name = "other_object".into();
        second.ty = m.types.len() - 1;
        m.globals.push(second);
        m.provenance.source_global_count += 1;
        rejects(&m, "opaque identified names must be nonempty and unique");
        m.types[id] = Type::OpaqueStruct { name: None };
        let other = m.globals[1].ty;
        m.types[other] = Type::OpaqueStruct { name: None };
        verify(&m).unwrap();
        m.globals[1].ty = id;
        rejects(&m, "every opaque TypeId must belong");
    }

    #[test]
    fn sized_empty_structure_is_not_an_opaque_type_or_inferred_opaque_storage() {
        let mut m = module();
        let id = m.types.len();
        m.types.push(Type::Struct {
            fields: vec![],
            packed: false,
        });
        m.globals.push(Global {
            name: "genuine_empty".into(),
            ty: id,
            linkage: "external".into(),
            visibility: Visibility::Default,
            comdat: None,
            alignment: 1,
            constant: false,
            thread_local: false,
            tls_model: None,
            declaration_section: None,
            initializer: Some(Initializer {
                bytes: vec![],
                relocations: vec![],
            }),
        });
        m.provenance.source_global_count += 1;
        verify(&m).unwrap();
        assert_eq!(type_size(&m, id).unwrap(), 0);
        assert!(type_layouts(&opaque_module())
            .unwrap()
            .last()
            .unwrap()
            .is_none());
    }

    fn indirect_callees_module() -> NativeModule {
        let mut m = module();
        let mut target = m.functions[0].clone();
        target.name = "permitted".into();
        let signature = target.signature.clone();
        m.functions.push(target);
        m.provenance.source_function_count += 1;
        let caller = &mut m.functions[0];
        caller.signature.params = vec![3, 2];
        caller.signature.param_attributes = vec![vec![], vec![]];
        caller.params = vec![Value { id: 7, ty: 3 }, Value { id: 9, ty: 2 }];
        caller.blocks = vec![Block {
            id: 10,
            instructions: vec![Instruction {
                result: Some(Value { id: 8, ty: 2 }),
                operation: Operation::Call {
                    control_effects: Default::default(),
                    callee: value(7),
                    signature,
                    args: vec![value(9)],
                },
            }],
            terminator: Terminator::Return {
                value: Some(value(8)),
            },
        }];
        caller.call_target_constraints = vec![CallTargetConstraint {
            site: NoAliasSite {
                function: caller.name.clone(),
                block: 10,
                instruction: 0,
                instruction_count: 1,
                source_instruction: 0,
            },
            callees: vec!["permitted".into(), "permitted".into()],
        }];
        m
    }

    #[test]
    fn direct_callees_keep_named_operand_and_repeated_wire_promise() {
        let mut m = indirect_callees_module();
        let Operation::Call { callee, .. } =
            &mut m.functions[0].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *callee = Operand::Symbol {
            ty: 3,
            name: "permitted".into(),
        };
        verify(&m).unwrap();
        let parsed = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        assert!(
            matches!(&parsed.functions[0].blocks[0].instructions[0].operation,
            Operation::Call { callee: Operand::Symbol { name, .. }, .. } if name == "permitted")
        );
        assert_eq!(
            parsed.functions[0].call_target_constraints[0].callees,
            vec!["permitted", "permitted"]
        );
        m.functions[0].call_target_constraints[0].callees.clear();
        rejects(&m, "callee constraint");
    }

    #[test]
    fn direct_callees_reject_empty_missing_and_changed_abi_contracts() {
        for fault in ["empty", "missing", "abi", "variadic", "outside-set"] {
            let mut m = indirect_callees_module();
            let mut outside = m.functions[1].clone();
            outside.name = "unlisted".into();
            m.functions.push(outside);
            m.provenance.source_function_count += 1;
            let Operation::Call {
                callee, signature, ..
            } = &mut m.functions[0].blocks[0].instructions[0].operation
            else {
                unreachable!()
            };
            *callee = Operand::Symbol {
                ty: 3,
                name: if fault == "missing" {
                    "absent"
                } else if fault == "outside-set" {
                    "unlisted"
                } else {
                    "permitted"
                }
                .into(),
            };
            if fault == "variadic" {
                signature.variadic = true;
            }
            if fault == "empty" {
                m.functions[0].call_target_constraints[0].callees.clear();
            }
            if fault == "abi" {
                m.functions[1].signature.abi = "fastcc".into();
            }
            rejects(&m, "callee constraint");
        }
    }

    #[test]
    fn indirect_callees_keep_repeated_empty_and_absent_promises_distinct() {
        let mut m = indirect_callees_module();
        verify(&m).unwrap();
        let parsed = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        assert_eq!(
            parsed.functions[0].call_target_constraints[0].callees,
            vec!["permitted", "permitted"]
        );
        assert!(serde_json::to_value(&m.functions[1])
            .unwrap()
            .get("call_target_constraints")
            .is_none());
        m.functions[0].call_target_constraints[0].callees.clear();
        verify(&m).unwrap();
        let json = serde_json::to_value(&m.functions[0]).unwrap();
        assert_eq!(json["call_target_constraints"][0]["callees"], json!([]));
        // A standalone MIR without a promise remains legal. Tying it back to
        // annotated LLVM requires the independent original-source inventory.
        m.functions[0].call_target_constraints.clear();
        verify(&m).unwrap();
        assert!(serde_json::to_value(&m.functions[0])
            .unwrap()
            .get("call_target_constraints")
            .is_none());
    }

    #[test]
    fn indirect_callees_reject_forged_sites_missing_functions_and_abi_changes() {
        let baseline = indirect_callees_module();
        verify(&baseline).unwrap();
        for fault in [
            "owner",
            "block",
            "expansion",
            "duplicate",
            "missing",
            "abi",
            "direct-outside-set",
        ] {
            let mut m = baseline.clone();
            match fault {
                "owner" => {
                    m.functions[0].call_target_constraints[0].site.function = "permitted".into()
                }
                "block" => m.functions[0].call_target_constraints[0].site.block = 999,
                "expansion" => {
                    m.functions[0].call_target_constraints[0]
                        .site
                        .instruction_count = 2
                }
                "duplicate" => {
                    let duplicate = m.functions[0].call_target_constraints[0].clone();
                    m.functions[0].call_target_constraints.push(duplicate);
                }
                "missing" => {
                    m.functions[0].call_target_constraints[0].callees = vec!["absent".into()]
                }
                "abi" => m.functions[1].signature.abi = "fastcc".into(),
                "direct-outside-set" => {
                    let outside = m.functions[0].name.clone();
                    let Operation::Call { callee, .. } =
                        &mut m.functions[0].blocks[0].instructions[0].operation
                    else {
                        unreachable!()
                    };
                    *callee = Operand::Symbol {
                        ty: 3,
                        name: outside,
                    };
                }
                _ => unreachable!(),
            }
            rejects(&m, "callee constraint");
        }
    }

    fn pointer_mask_module() -> NativeModule {
        let mut m = module();
        let f = &mut m.functions[0];
        f.signature.params = vec![3, 2];
        f.signature.result = 3;
        f.params = vec![Value { id: 7, ty: 3 }, Value { id: 9, ty: 2 }];
        f.blocks = vec![Block {
            id: 10,
            instructions: vec![Instruction {
                result: Some(Value { id: 8, ty: 3 }),
                operation: Operation::PtrMask {
                    pointer: value(7),
                    mask: value(9),
                    return_alignment: None,
                },
            }],
            terminator: Terminator::Return {
                value: Some(value(8)),
            },
        }];
        let mut declaration = builtin(POINTER_MASK_INTRINSIC, &[3, 2]);
        declaration.signature.result = 3;
        m.functions.push(declaration);
        m.provenance.source_function_count += 1;
        m
    }

    #[test]
    fn pointer_mask_retains_one_pointer_leaf_and_exact_intrinsic_inventory() {
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            let mut m = pointer_mask_module();
            m.target.triple = triple.into();
            verify(&m).unwrap();
            assert_eq!(value_leaf_layout(&m, 3).unwrap(), vec![(3, 0)]);
            let parsed = NativeModule::from_json(&serde_json::to_vec(&m).unwrap()).unwrap();
            assert_eq!(parsed.functions.len(), 2);
            assert_eq!(
                parsed.functions[1].intrinsic.as_deref(),
                Some(POINTER_MASK_INTRINSIC)
            );
            assert!(is_builtin_intrinsic(POINTER_MASK_INTRINSIC));
            let operands =
                instruction_operands(&parsed.functions[0].blocks[0].instructions[0].operation);
            assert_eq!(operands.len(), 2);
            assert!(matches!(operands[0], Operand::Value { id: 7 }));
            assert!(matches!(operands[1], Operand::Value { id: 9 }));
            let error = crate::ocore::native_interpret::evaluate(&m, &m.functions[0].name, &[])
                .unwrap_err();
            assert!(error.message.contains("pointer masks"));
        }
        for name in [
            "llvm.fabs.f32",
            "llvm.fabs.f64",
            "llvm.fabs.f80",
            "llvm.fabs.f128",
        ] {
            assert!(
                is_builtin_intrinsic(name),
                "owned resolution does not remove its source declaration"
            );
        }
    }

    #[test]
    fn pointer_mask_rejects_wrong_mask_pointer_profile_result_and_ordinary_call() {
        for (layout, diagnostic) in [
            ("e-p:64:64:64:32-i64:64", "pointer mask requires"),
            (
                "e-p:64:64-i64:64-ni:0",
                "invalid non-integral address space",
            ),
            ("e-p:64:64-i64:64-A1", "pointer mask requires"),
        ] {
            let mut m = pointer_mask_module();
            m.target.data_layout = layout.into();
            rejects(&m, diagnostic);
        }
        let mut m = pointer_mask_module();
        m.types[3] = Type::Pointer { address_space: 1 };
        assert!(verify(&m).is_err());
        let mut m = pointer_mask_module();
        let narrow_mask = m.types.len();
        m.types.push(Type::Int { bits: 32 });
        m.functions[0].signature.params[1] = narrow_mask;
        m.functions[0].params[1].ty = narrow_mask;
        rejects(&m, "pointer mask requires an exact i64 mask");
        let mut m = pointer_mask_module();
        m.functions[0].blocks[0].instructions[0]
            .result
            .as_mut()
            .unwrap()
            .ty = 2;
        assert!(verify(&m).is_err());
        let mut m = pointer_mask_module();
        m.functions[0].blocks[0].instructions[0].operation = Operation::Call {
            control_effects: Default::default(),
            callee: Operand::Symbol {
                ty: 3,
                name: POINTER_MASK_INTRINSIC.into(),
            },
            signature: m.functions[1].signature.clone(),
            args: vec![value(7), value(9)],
        };
        rejects(&m, "explicit typed PtrMask");
        let mut m = pointer_mask_module();
        m.functions[0].blocks[0].instructions[0].operation = Operation::PtrMask {
            pointer: value(7),
            mask: value(999),
            return_alignment: None,
        };
        assert!(
            verify(&m).is_err(),
            "the mask must participate in dominance and use checking"
        );
    }

    #[test]
    fn pointer_mask_return_alignment_is_explicit_and_requires_literal_low_bit_proof() {
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            for (align, bits) in [
                (1, None),
                (16, Some(u64::MAX - 15)),
                (1u64 << 32, Some(u64::MAX - ((1u64 << 32) - 1))),
            ] {
                let mut m = pointer_mask_module();
                m.target.triple = triple.into();
                m.functions[0].blocks[0].instructions[0].operation = Operation::PtrMask {
                    pointer: value(7),
                    mask: bits
                        .map(|bits| Operand::Int {
                            ty: 2,
                            bits: bits.to_string(),
                        })
                        .unwrap_or_else(|| value(9)),
                    return_alignment: Some(align),
                };
                verify(&m).unwrap();
                let encoded = serde_json::to_value(&m).unwrap();
                assert_eq!(
                    encoded["functions"][0]["blocks"][0]["instructions"][0]["operation"]
                        ["return_alignment"]
                        .as_u64(),
                    Some(align)
                );
                verify(&NativeModule::from_json(&serde_json::to_vec(&m).unwrap()).unwrap())
                    .unwrap();
            }
        }
        for (align, mask, diagnostic) in [
            (0, value(9), "positive power of two"),
            (3, value(9), "positive power of two"),
            (1u64 << 33, value(9), "positive power of two"),
            (16, value(9), "proving literal i64 mask"),
            (
                32,
                Operand::Int {
                    ty: 2,
                    bits: (u64::MAX - 15).to_string(),
                },
                "does not prove",
            ),
        ] {
            let mut m = pointer_mask_module();
            m.functions[0].blocks[0].instructions[0].operation = Operation::PtrMask {
                pointer: value(7),
                mask,
                return_alignment: Some(align),
            };
            rejects(&m, diagnostic);
        }
    }

    #[test]
    fn wide_volatile_profile_is_explicit_roundtrips_and_rejects_foreign_or_non_lp64_targets() {
        let original = module();
        let old_target = serde_json::to_value(&original.target).unwrap();
        assert!(old_target.get("wide_volatile_profile").is_none());
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            let mut m = original.clone();
            m.target.triple = triple.into();
            m.target.wide_volatile_profile = Some(WideVolatileProfile::OrdinaryRamSplitV1);
            let encoded = serde_json::to_vec(&m).unwrap();
            let parsed = NativeModule::from_json(&encoded).unwrap();
            assert_eq!(
                parsed.target.wide_volatile_profile,
                m.target.wide_volatile_profile
            );
            let mut invalid = m.clone();
            invalid.target.triple = "x86_64-pc-windows-msvc".into();
            rejects(&invalid, "ordinary-RAM wide volatile profile");
            let mut invalid = m.clone();
            invalid.target.pointer_bits = 32;
            invalid.target.data_layout = "e-p:32:32-i64:64-i128:128".into();
            rejects(&invalid, "ordinary-RAM wide volatile profile");
            let mut invalid = m.clone();
            invalid.target.data_layout = "e-p:64:64:64:32-i64:64-i128:128".into();
            rejects(&invalid, "ordinary-RAM wide volatile profile");
            let mut invalid = m.clone();
            invalid.target.abi = Some("ilp32".into());
            rejects(&invalid, "ordinary-RAM wide volatile profile");
            let mut value = serde_json::to_value(&m).unwrap();
            value["target"]["wide_volatile_profile"] = serde_json::json!("ordinary_mmio");
            assert!(NativeModule::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        }
    }

    #[test]
    fn fabs_intrinsics_require_exact_declarations_and_typed_unary_results() {
        for bits in [32u16, 64, 80, 128] {
            let mut m = module();
            let ty = m.types.len();
            m.types.push(Type::Float { bits });
            let name = format!("llvm.fabs.f{bits}");
            m.functions.push(
                serde_json::from_value(json!({"name":name,"linkage":"external",
                "intrinsic":name,"signature":{"params":[ty],"result":ty,"abi":"c","variadic":false},
                "params":[{"id":0,"ty":ty}],"entry":null,"blocks":[]}))
                .unwrap(),
            );
            m.provenance.source_function_count += 1;
            let f = &mut m.functions[0];
            f.signature.params = vec![ty];
            f.signature.result = ty;
            f.params = vec![Value { id: 7, ty }];
            f.blocks = vec![Block {
                id: 10,
                instructions: vec![Instruction {
                    result: Some(Value { id: 8, ty }),
                    operation: Operation::FloatAbs {
                        value: value(7),
                        flags: FastMathFlags::default(),
                    },
                }],
                terminator: Terminator::Return {
                    value: Some(value(8)),
                },
            }];
            verify(&m).unwrap();
            NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            let mut invalid = m.clone();
            invalid.functions[1].signature.result = 2;
            rejects(&invalid, "invalid or unsupported intrinsic declaration");
            let mut invalid = m.clone();
            invalid.functions[1].intrinsic = None;
            rejects(&invalid, "invalid or unsupported intrinsic declaration");
            let mut invalid = m.clone();
            invalid.functions[0].blocks[0].instructions[0]
                .result
                .as_mut()
                .unwrap()
                .ty = 2;
            rejects(&invalid, "type mismatch");
        }
        assert_eq!(float_abs_intrinsic("llvm.fabs.v2f32"), None);
        assert_eq!(float_abs_intrinsic("llvm.fabs.f16"), None);
    }

    #[test]
    fn floating_constants_retain_exact_significant_bits_and_fail_closed_on_invalid_payloads() {
        for width in [32u16, 64, 80, 128] {
            let mut m = module();
            let ty = m.types.len();
            m.types.push(Type::Float { bits: width });
            let f = &mut m.functions[0];
            f.signature.params.clear();
            f.params.clear();
            f.signature.result = ty;
            let raw = if width == 128 {
                u128::MAX
            } else {
                (1u128 << width) - 1
            };
            f.blocks = vec![Block {
                id: 10,
                instructions: vec![],
                terminator: Terminator::Return {
                    value: Some(Operand::Float {
                        ty,
                        bits: raw.to_string(),
                    }),
                },
            }];
            verify(&m).unwrap();
            let wire = m.to_json().unwrap();
            let decoded = NativeModule::from_json(&wire).unwrap();
            assert!(matches!(&decoded.functions[0].blocks[0].terminator,
                Terminator::Return { value: Some(Operand::Float { ty: actual, bits }) } if *actual == ty && bits == &raw.to_string()));
            for bad in [
                "".into(),
                "-1".into(),
                "+1".into(),
                "NaN".into(),
                "1.0".into(),
                if width == 128 {
                    "340282366920938463463374607431768211456".into()
                } else {
                    (1u128 << width).to_string()
                },
            ] {
                let mut invalid = m.clone();
                invalid.functions[0].blocks[0].terminator = Terminator::Return {
                    value: Some(Operand::Float { ty, bits: bad }),
                };
                rejects(&invalid, "floating constant");
            }
            if width == 80 {
                m.target.triple = "aarch64-unknown-linux-gnu".into();
                rejects(&m, "floating value requires");
            }
        }
        assert!(serde_json::from_value::<FastMathFlags>(json!({"invented":true})).is_err());
        let flags: FastMathFlags = serde_json::from_value(json!({"nnan":true})).unwrap();
        assert!(flags.nnan && !flags.ninf && !flags.reassoc && !flags.afn);
    }

    #[test]
    fn floating_instructions_require_exact_scalar_types_and_cast_directions() {
        let mut m = module();
        let f64 = m.types.len();
        m.types.push(Type::Float { bits: 64 });
        let f32 = m.types.len();
        m.types.push(Type::Float { bits: 32 });
        let function = &mut m.functions[0];
        function.signature.params = vec![f64];
        function.signature.result = f64;
        function.params = vec![Value { id: 7, ty: f64 }];
        function.blocks = vec![Block {
            id: 10,
            instructions: vec![Instruction {
                result: Some(Value { id: 8, ty: f64 }),
                operation: Operation::FloatBinary {
                    kind: FloatBinaryOp::Add,
                    lhs: value(7),
                    rhs: Operand::Float {
                        ty: f64,
                        bits: "0".into(),
                    },
                    flags: FastMathFlags::default(),
                },
            }],
            terminator: Terminator::Return {
                value: Some(value(8)),
            },
        }];
        verify(&m).unwrap();
        let mut invalid = m.clone();
        if let Operation::FloatBinary { rhs, .. } =
            &mut invalid.functions[0].blocks[0].instructions[0].operation
        {
            *rhs = Operand::Float {
                ty: f32,
                bits: "0".into(),
            };
        }
        rejects(&invalid, "type mismatch");
        for (kind, source, result, valid) in [
            (CastOp::FpTrunc, f64, f32, true),
            (CastOp::FpTrunc, f32, f64, false),
            (CastOp::FpExt, f32, f64, true),
            (CastOp::FpExt, f64, f32, false),
            (CastOp::FpToSi, f64, 2, true),
            (CastOp::FpToUi, f64, 2, true),
            (CastOp::SiToFp, 2, f64, true),
            (CastOp::UiToFp, 2, f64, true),
            (CastOp::FpToSi, 2, f64, false),
            (CastOp::UiToFp, f64, 2, false),
        ] {
            let mut cast = m.clone();
            let function = &mut cast.functions[0];
            function.signature.params = vec![source];
            function.params[0].ty = source;
            function.signature.result = result;
            function.blocks[0].instructions[0] = Instruction {
                result: Some(Value { id: 8, ty: result }),
                operation: Operation::Cast {
                    kind,
                    value: value(7),
                },
            };
            assert_eq!(verify(&cast).is_ok(), valid, "{kind:?}");
        }
        let instruction = Instruction {
            result: Some(Value { id: 8, ty: 1 }),
            operation: Operation::FCmp {
                predicate: FloatPredicate::Uno,
                lhs: value(7),
                rhs: value(7),
                flags: FastMathFlags::default(),
            },
        };
        m.functions[0].signature.result = 1;
        m.functions[0].blocks[0].instructions[0] = instruction;
        verify(&m).unwrap();
        m.functions[0].blocks[0].instructions[0]
            .result
            .as_mut()
            .unwrap()
            .ty = 2;
        rejects(&m, "i1");
    }

    #[test]
    fn symbolic_pointer_offsets_keep_the_named_dependency_and_exact_signed_bits() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            for addend in [0, 16, -16, i64::MIN, i64::MAX] {
                let mut m = module();
                m.target.triple = target.into();
                global(&mut m);
                let function = &mut m.functions[0];
                function.signature.params.clear();
                function.signature.result = 3;
                function.params.clear();
                function.blocks = vec![Block {
                    id: 10,
                    instructions: vec![],
                    terminator: Terminator::Return {
                        value: Some(Operand::SymbolOffset {
                            ty: 3,
                            name: "slot".into(),
                            addend,
                        }),
                    },
                }];
                verify(&m).unwrap();
                let encoded = m.to_json().unwrap();
                let restored = NativeModule::from_json(&encoded).unwrap();
                assert!(matches!(&restored.functions[0].blocks[0].terminator,
                    Terminator::Return { value: Some(Operand::SymbolOffset { ty: 3, name, addend: actual }) } if name == "slot" && *actual == addend));
                verify(&restored).unwrap();
                let mut invalid = restored.clone();
                let Terminator::Return {
                    value: Some(Operand::SymbolOffset { name, .. }),
                } = &mut invalid.functions[0].blocks[0].terminator
                else {
                    unreachable!()
                };
                *name = "missing".into();
                rejects(&invalid, "unknown symbol");
                let mut invalid = restored.clone();
                let Terminator::Return {
                    value: Some(Operand::SymbolOffset { ty, .. }),
                } = &mut invalid.functions[0].blocks[0].terminator
                else {
                    unreachable!()
                };
                *ty = 2;
                rejects(&invalid, "symbol offset requires");
                let mut invalid = restored;
                invalid.target.data_layout.push_str("-ni:1");
                rejects(&invalid, "symbol offset requires");
            }
        }
    }

    fn grouped_alias_module() -> NativeModule {
        let mut m = alias_module();
        let function_group = m.functions[0].name.clone();
        m.comdats = vec![
            Comdat {
                name: function_group.clone(),
                selection: ComdatSelection::Any,
            },
            Comdat {
                name: "cold.pointer.table".into(),
                selection: ComdatSelection::NoDeduplicate,
            },
        ];
        m.provenance.referenced_comdat_count = m.comdats.len();
        m.functions[0].comdat = Some(function_group.clone());
        m.globals[0].comdat = Some(function_group);
        m.globals[2].comdat = Some("cold.pointer.table".into());
        m
    }

    #[test]
    fn comdat_groups_preserve_mixed_members_alias_identity_and_all_three_roundtrips() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            for selection in [ComdatSelection::Any, ComdatSelection::NoDeduplicate] {
                let mut m = grouped_alias_module();
                m.target.triple = target.into();
                m.comdats[0].selection = selection;
                m.functions[0].linkage = "weak_odr".into();
                m.functions[0].visibility = Visibility::Hidden;
                m.functions[0].alignment = 64;
                m.globals[0].linkage = "internal".into();
                m.aliases[0].linkage = "linkonce_odr".into();
                verify(&m).unwrap();
                let roundtrip = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
                assert_eq!(roundtrip.comdats[0].selection, selection);
                assert_eq!(roundtrip.provenance.referenced_comdat_count, 2);
                assert_eq!(roundtrip.functions[0].comdat, roundtrip.globals[0].comdat);
                assert_eq!(roundtrip.functions[0].linkage, "weak_odr");
                assert_eq!(roundtrip.functions[0].visibility, Visibility::Hidden);
                assert_eq!(roundtrip.functions[0].alignment, 64);
                assert_eq!(roundtrip.aliases[0].aliasee, roundtrip.functions[0].name);
                assert_eq!(roundtrip.aliases[0].linkage, "linkonce_odr");
                assert_eq!(
                    roundtrip.globals[2]
                        .initializer
                        .as_ref()
                        .unwrap()
                        .relocations[0]
                        .symbol,
                    "function_alias"
                );
                assert_eq!(
                    roundtrip.globals[2]
                        .initializer
                        .as_ref()
                        .unwrap()
                        .relocations[1]
                        .symbol,
                    "pointer_alias"
                );
                assert_ne!(roundtrip.functions[0].comdat, roundtrip.globals[2].comdat);
            }
        }
    }

    #[test]
    fn comdat_inventory_names_and_members_must_be_complete_and_unambiguous() {
        let m = grouped_alias_module();
        let mut invalid = m.clone();
        invalid.provenance.referenced_comdat_count -= 1;
        rejects(&invalid, "source declaration/definition inventory");
        let mut invalid = m.clone();
        invalid.comdats.push(invalid.comdats[0].clone());
        invalid.provenance.referenced_comdat_count += 1;
        rejects(&invalid, "duplicate COMDAT group name");
        for name in [
            "",
            "bad,group",
            "bad\n.section.inject",
            "bad group",
            "bad\0group",
        ] {
            let mut invalid = m.clone();
            invalid.comdats[0].name = name.into();
            rejects(&invalid, "assembler-safe spelling");
        }
        for function in [false, true] {
            let mut invalid = m.clone();
            if function {
                invalid.functions[0].comdat = Some("missing".into());
            } else {
                invalid.globals[0].comdat = Some("missing".into());
            }
            rejects(&invalid, "unknown COMDAT group");
        }
        let mut invalid = m.clone();
        invalid.comdats.push(Comdat {
            name: "only.nonexecutable.declaration".into(),
            selection: ComdatSelection::Any,
        });
        invalid.provenance.referenced_comdat_count += 1;
        rejects(&invalid, "referenced COMDAT has no defined members");
        // A signature name shares the symbol namespace only by spelling, not
        // as an extra function/global/alias declaration.
        assert_eq!(m.comdats[0].name, m.functions[0].name);
        verify(&m).unwrap();
    }

    #[test]
    fn unsupported_comdat_selection_rejects_even_cold_members_before_emission() {
        for selection in [
            ComdatSelection::ExactMatch,
            ComdatSelection::Largest,
            ComdatSelection::SameSize,
        ] {
            let mut invalid = grouped_alias_module();
            // This group contains only static pointer storage. Selection still
            // changes whole-object behavior and cannot be silently erased.
            invalid.comdats[1].selection = selection;
            rejects(&invalid, "ELF COMDAT supports only any and no_deduplicate");
        }
        let mut invalid = serde_json::to_value(grouped_alias_module()).unwrap();
        invalid["comdats"][1]["selection"] = json!("future_unknown_selection");
        assert!(serde_json::from_value::<NativeModule>(invalid).is_err());
    }

    #[test]
    fn comdat_members_cannot_be_declarations_nonemitted_common_tls_or_intrinsics() {
        for function in [false, true] {
            for declaration in [false, true] {
                let mut invalid = grouped_alias_module();
                if function {
                    if declaration {
                        invalid.functions[0].entry = None;
                        invalid.functions[0].blocks.clear();
                    } else {
                        invalid.functions[0].linkage = "available_externally".into();
                    }
                } else if declaration {
                    invalid.globals[0].initializer = None;
                } else {
                    invalid.globals[0].linkage = "available_externally".into();
                }
                rejects(&invalid, "COMDAT member must be an emitted definition");
            }
        }
        let mut invalid = grouped_alias_module();
        invalid.globals[0].linkage = "common".into();
        rejects(&invalid, "common global cannot be a COMDAT member");
        let mut invalid = grouped_alias_module();
        invalid.globals[0].thread_local = true;
        rejects(
            &invalid,
            "TLS COMDAT members require explicit storage/model lowering",
        );
        let mut invalid = grouped_alias_module();
        let mut intrinsic = builtin("llvm.assume", &[1]);
        intrinsic.comdat = invalid.functions[0].comdat.clone();
        invalid.functions.push(intrinsic);
        invalid.provenance.source_function_count += 1;
        rejects(&invalid, "intrinsic cannot be a COMDAT member");
    }

    #[test]
    fn grouped_odr_linkages_retain_definition_bodies_and_never_synthesize_declarations() {
        for family in ["linkonce", "linkonce_odr", "weak_odr"] {
            let mut m = grouped_alias_module();
            m.functions[0].linkage = family.into();
            m.globals[0].linkage = family.into();
            m.aliases[0].linkage = family.into();
            verify(&m).unwrap();
            for function in [false, true] {
                let mut invalid = m.clone();
                invalid.aliases.clear();
                invalid.provenance.source_alias_count = 0;
                // Remove referencing table and caller to isolate the original
                // linkage/definition contract, rather than a dangling alias.
                invalid.globals.truncate(2);
                invalid.provenance.source_global_count = 2;
                invalid.functions.truncate(1);
                invalid.provenance.source_function_count = 1;
                invalid.comdats.truncate(1);
                invalid.provenance.referenced_comdat_count = 1;
                if function {
                    invalid.functions[0].entry = None;
                    invalid.functions[0].blocks.clear();
                    invalid.functions[0].comdat = None;
                } else {
                    invalid.globals[0].initializer = None;
                    invalid.globals[0].comdat = None;
                }
                rejects(&invalid, "invalid linkage");
            }
        }
        // Private members are legal on ELF; LLVM's private-signature
        // restriction applies to COFF, whose selection kinds stay unsupported.
        let mut m = grouped_alias_module();
        m.functions[0].linkage = "private".into();
        m.globals[0].linkage = "private".into();
        verify(&m).unwrap();
    }

    #[test]
    fn comdat_alias_membership_is_inherited_and_unencoded_contracts_fail_closed() {
        let m = grouped_alias_module();
        for field in ["comdat", "section", "partition", "tls_model"] {
            let mut invalid = serde_json::to_value(&m).unwrap();
            invalid["aliases"][0][field] = json!("independent.alias.group");
            assert!(
                serde_json::from_value::<NativeModule>(invalid).is_err(),
                "alias field {field}"
            );
        }
        let mut invalid = serde_json::to_value(&m).unwrap();
        invalid["functions"][0]["comdat"] = json!([m.comdats[0].name, m.comdats[1].name]);
        assert!(serde_json::from_value::<NativeModule>(invalid).is_err());
        let mut invalid = serde_json::to_value(&m).unwrap();
        invalid["comdats"][0]["members"] = json!([]);
        assert!(serde_json::from_value::<NativeModule>(invalid).is_err());
        let mut invalid = serde_json::to_value(&m).unwrap();
        invalid["provenance"]["source_comdat_count"] = json!(2);
        assert!(serde_json::from_value::<NativeModule>(invalid).is_err());
    }

    fn pointer_bits(bits: impl std::fmt::Display) -> Operand {
        Operand::PointerBits {
            ty: 3,
            bits: bits.to_string(),
        }
    }

    fn pointer_comparison(bits: impl std::fmt::Display) -> NativeModule {
        let mut m = module();
        m.functions[0].blocks[0].instructions[0].operation = Operation::ICmp {
            predicate: IntPredicate::Eq,
            lhs: Operand::Null { ty: 3 },
            rhs: pointer_bits(bits),
        };
        m
    }

    #[test]
    fn literal_pointer_bits_preserve_the_complete_unsigned_address_and_json_identity() {
        for triple in [
            "x86_64-unknown-none",
            "aarch64-unknown-none",
            "riscv64-unknown-none",
        ] {
            for layout in [
                "e-i64:64",
                "e-p:64:64-i64:64",
                "e-p0:64:64:64:64-i64:64-A0-P0-G0",
                "e-p0:00064:64:64:00064-p270:32:32-i64:64",
            ] {
                for bits in [
                    "0",
                    "1",
                    "255",
                    "9223372036854775807",
                    "9223372036854775808",
                    "18446744073709551615",
                    "000255",
                ] {
                    let mut m = pointer_comparison(bits);
                    m.target.triple = triple.into();
                    m.target.data_layout = layout.into();
                    let bytes = m.to_json().unwrap();
                    let encoded: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(
                        encoded["functions"][0]["blocks"][0]["instructions"][0]["operation"]["rhs"],
                        json!({"kind":"pointer_bits", "ty":3, "bits":bits})
                    );
                    let decoded = NativeModule::from_json(&bytes).unwrap();
                    assert!(
                        matches!(&decoded.functions[0].blocks[0].instructions[0].operation,
                        Operation::ICmp { rhs: Operand::PointerBits { ty: 3, bits: actual }, .. } if actual == bits)
                    );
                    assert!(decoded.globals.is_empty());
                    assert_eq!(decoded.functions[0].name, "choose");
                }
            }
        }
        // A long spelling of the same legal address is not a graph/resource cap.
        verify(&pointer_comparison(format!("{}1", "0".repeat(65536)))).unwrap();
    }

    #[test]
    fn literal_pointer_bits_reject_non_decimal_overflow_and_non_pointer_types() {
        for bits in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "0x1",
            "1.0",
            "1e2",
            "١",
            "1\n",
            "18446744073709551616",
            "999999999999999999999999",
        ] {
            let m = pointer_comparison(bits);
            rejects(
                &m,
                if bits.bytes().all(|b| b.is_ascii_digit()) && !bits.is_empty() {
                    "64-bit address width"
                } else {
                    "unsigned decimal"
                },
            );
        }
        for ty in [0, 1, 2, 4, usize::MAX] {
            let mut m = pointer_comparison(1);
            let Operation::ICmp { rhs, .. } =
                &mut m.functions[0].blocks[0].instructions[0].operation
            else {
                unreachable!()
            };
            *rhs = Operand::PointerBits {
                ty,
                bits: "1".into(),
            };
            rejects(
                &m,
                if ty == usize::MAX {
                    "out of bounds"
                } else {
                    "address-space-zero pointer type"
                },
            );
        }
        let mut m = pointer_comparison(1);
        m.types[3] = Type::Pointer { address_space: 1 };
        rejects(&m, "address-space-zero pointer type");
    }

    #[test]
    fn literal_pointer_bits_require_the_admitted_integral_64_bit_target_profile() {
        for layout in [
            "e-p:32:32",
            "e-p:64:64:64:32",
            "e-p:64:64-ni:1",
            "e-p:64:64-A1",
            "e-p:64:64-P1",
            "e-p:64:64-G1",
        ] {
            let mut m = pointer_comparison(1);
            m.target.data_layout = layout.into();
            if layout == "e-p:32:32" {
                m.target.pointer_bits = 32;
            }
            rejects(
                &m,
                "integral AS0 little-endian 64-bit pointer/index profile",
            );
        }
        let mut m = pointer_comparison(1);
        m.target.little_endian = false;
        m.target.data_layout = "E-p:64:64".into();
        rejects(
            &m,
            "integral AS0 little-endian 64-bit pointer/index profile",
        );
        for layout in ["e-pe:64:64", "e-pu0:64:64", "e-ni:0", "e-p:64:64:64:65"] {
            let mut m = pointer_comparison(1);
            m.target.data_layout = layout.into();
            assert!(
                verify(&m).is_err(),
                "invalid integral-pointer layout {layout} was accepted"
            );
        }
    }

    fn pointer_uses() -> NativeModule {
        let mut m = module();
        global(&mut m);
        let f = &mut m.functions[0];
        f.signature.params = vec![3];
        f.signature.result = 3;
        f.params[0].ty = 3;
        f.blocks[0].instructions = vec![
            Instruction {
                result: Some(Value { id: 8, ty: 1 }),
                operation: Operation::ICmp {
                    predicate: IntPredicate::Eq,
                    lhs: value(7),
                    rhs: pointer_bits(0),
                },
            },
            Instruction {
                result: Some(Value { id: 9, ty: 3 }),
                operation: Operation::Select {
                    condition: value(8),
                    on_true: pointer_bits(u64::MAX),
                    on_false: Operand::Symbol {
                        ty: 3,
                        name: "slot".into(),
                    },
                },
            },
            Instruction {
                result: Some(Value { id: 11, ty: 3 }),
                operation: Operation::Freeze {
                    value: pointer_bits(1),
                },
            },
            Instruction {
                result: Some(Value { id: 12, ty: 3 }),
                operation: Operation::Gep {
                    base: pointer_bits(2),
                    offset: integer(2, 0),
                    inbounds: false,
                },
            },
            Instruction {
                result: Some(Value { id: 13, ty: 2 }),
                operation: Operation::Cast {
                    kind: CastOp::PtrToInt,
                    value: pointer_bits(255),
                },
            },
            Instruction {
                result: Some(Value { id: 14, ty: 2 }),
                operation: Operation::Load {
                    pointer: pointer_bits(4096),
                    alignment: 1,
                    volatile: false,
                },
            },
            Instruction {
                result: None,
                operation: Operation::Store {
                    pointer: pointer_bits(4096),
                    value: pointer_bits(2000),
                    alignment: 1,
                    volatile: false,
                },
            },
            Instruction {
                result: Some(Value { id: 15, ty: 3 }),
                operation: Operation::Call {
                    control_effects: Default::default(),
                    callee: pointer_bits(4096),
                    signature: Signature {
                        params: vec![3],
                        result: 3,
                        abi: "c".into(),
                        variadic: false,
                        param_attributes: vec![],
                        result_attributes: vec![],
                        argument_storage: Vec::new(),
                        return_storage: None,
                    },
                    args: vec![pointer_bits(2000)],
                },
            },
            Instruction {
                result: Some(Value { id: 16, ty: 3 }),
                operation: Operation::Call {
                    control_effects: Default::default(),
                    callee: Operand::Symbol {
                        ty: 3,
                        name: "choose".into(),
                    },
                    signature: f.signature.clone(),
                    args: vec![pointer_bits(77)],
                },
            },
        ];
        f.blocks[1].instructions.clear();
        f.blocks[2].instructions.clear();
        f.blocks[3].instructions[0].result.as_mut().unwrap().ty = 3;
        f.blocks[3].instructions[0].operation = Operation::Phi {
            incoming: vec![
                PhiIncoming {
                    block: 20,
                    value: pointer_bits(1),
                },
                PhiIncoming {
                    block: 30,
                    value: pointer_bits(2),
                },
            ],
        };
        m
    }

    #[test]
    fn literal_pointer_bits_are_verified_in_every_operand_position_without_becoming_symbols() {
        let m = pointer_uses();
        let encoded: serde_json::Value = serde_json::from_slice(&m.to_json().unwrap()).unwrap();
        fn paths(value: &serde_json::Value, path: &str, output: &mut Vec<String>) {
            if value.get("kind").and_then(serde_json::Value::as_str) == Some("pointer_bits") {
                output.push(path.into());
                return;
            }
            match value {
                serde_json::Value::Object(fields) => {
                    for (key, value) in fields {
                        paths(value, &format!("{path}/{key}"), output);
                    }
                }
                serde_json::Value::Array(values) => {
                    for (index, value) in values.iter().enumerate() {
                        paths(value, &format!("{path}/{index}"), output);
                    }
                }
                _ => {}
            }
        }
        let mut locations = vec![];
        paths(&encoded, "", &mut locations);
        assert_eq!(locations.len(), 13);
        for location in locations {
            let mut corrupted = encoded.clone();
            corrupted.pointer_mut(&location).unwrap()["bits"] = json!("18446744073709551616");
            let error =
                NativeModule::from_json(&serde_json::to_vec(&corrupted).unwrap()).unwrap_err();
            assert!(
                error.message.contains("64-bit address width"),
                "{location}: {}",
                error.message
            );
        }
        assert!(m.globals[0]
            .initializer
            .as_ref()
            .unwrap()
            .relocations
            .is_empty());
        assert_eq!(
            encoded["functions"][0]["blocks"][0]["instructions"][1]["operation"]["on_false"],
            json!({"kind":"symbol", "ty":3, "name":"slot"})
        );
        assert_eq!(
            encoded["functions"][0]["blocks"][0]["instructions"][3]["operation"]["offset"]["kind"],
            "int"
        );
        assert_eq!(
            encoded["functions"][0]["blocks"][0]["instructions"][8]["operation"]["callee"]["kind"],
            "symbol"
        );
    }

    #[test]
    fn literal_pointer_bits_do_not_hide_ssa_dominance_or_phi_predecessor_errors() {
        let mut m = pointer_uses();
        m.functions[0].blocks[1].instructions.push(Instruction {
            result: Some(Value { id: 25, ty: 3 }),
            operation: Operation::Freeze {
                value: pointer_bits(1),
            },
        });
        m.functions[0].blocks[2].instructions.push(Instruction {
            result: Some(Value { id: 35, ty: 3 }),
            operation: Operation::Freeze { value: value(25) },
        });
        rejects(&m, "does not dominate");
        let mut m = pointer_uses();
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[3].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[0].block = 10;
        rejects(&m, "predecessor");
    }

    #[test]
    fn literal_pointer_bits_unknown_fields_and_non_string_bits_are_rejected() {
        let encoded = serde_json::to_value(pointer_comparison(1)).unwrap();
        for field in [
            "name",
            "symbol",
            "addend",
            "relocation",
            "alignment",
            "address_space",
        ] {
            let mut m = encoded.clone();
            m["functions"][0]["blocks"][0]["instructions"][0]["operation"]["rhs"][field] = json!(0);
            assert!(NativeModule::from_json(&serde_json::to_vec(&m).unwrap())
                .unwrap_err()
                .message
                .contains("unknown field"));
        }
        for bits in [json!(0), json!(null), json!({"address":1})] {
            let mut m = encoded.clone();
            m["functions"][0]["blocks"][0]["instructions"][0]["operation"]["rhs"]["bits"] = bits;
            assert!(NativeModule::from_json(&serde_json::to_vec(&m).unwrap()).is_err());
        }
    }

    #[test]
    fn accepts_sparse_ids_diamond_phi_and_roundtrip() {
        let m = module();
        verify(&m).unwrap();
        let bytes = m.to_json().unwrap();
        let decoded = NativeModule::from_json(&bytes).unwrap();
        assert_eq!(decoded.functions[0].blocks[3].id, 40);
    }

    fn weak_module() -> NativeModule {
        let mut m = module();
        let f = &mut m.functions[0];
        f.name = "ordinary_weak_function".into();
        f.linkage = "weak".into();
        f.signature.params = vec![4];
        f.signature.result = 4;
        f.signature.param_attributes = vec![vec!["zeroext".into()]];
        f.signature.result_attributes = vec!["signext".into()];
        f.params = vec![Value { id: 7, ty: 4 }];
        f.blocks = vec![Block {
            id: 10,
            instructions: vec![],
            terminator: Terminator::Return {
                value: Some(value(7)),
            },
        }];
        global(&mut m);
        m.globals[0].name = "ordinary_weak_pointer".into();
        m.globals[0].ty = 3;
        m.globals[0].linkage = "weak".into();
        m.globals[0].alignment = 8;
        m.globals[0].initializer.as_mut().unwrap().relocations = vec![Relocation {
            offset: 0,
            width: 64,
            symbol: "ordinary_dependency".into(),
            addend: 0,
            relative_to: None,
            block: None,
        }];
        global(&mut m);
        m.globals[1].name = "ordinary_dependency".into();
        m.globals[1].initializer = None;
        m
    }

    fn alias_module() -> NativeModule {
        let mut m = weak_module();
        m.functions[0].name = "original_function".into();
        m.functions[0].linkage = "external".into();
        m.globals[0].name = "original_pointer".into();
        m.globals[0].linkage = "external".into();
        // The bare LLVM function value type has no signext/zeroext attributes;
        // the original function and every direct call retain their own ABI.
        let mut bare = m.functions[0].signature.clone();
        bare.param_attributes.clear();
        bare.result_attributes.clear();
        let function_type = m.types.len();
        m.types.push(Type::Function { signature: bare });
        m.aliases = vec![
            Alias {
                name: "function_alias".into(),
                ty: function_type,
                aliasee: "original_function".into(),
                linkage: "external".into(),
                visibility: Visibility::Default,
            },
            Alias {
                name: "pointer_alias".into(),
                ty: 3,
                aliasee: "original_pointer".into(),
                linkage: "external".into(),
                visibility: Visibility::Default,
            },
        ];
        m.provenance.source_alias_count = m.aliases.len();
        let mut caller = m.functions[0].clone();
        caller.name = "call_alias".into();
        caller.blocks[0].instructions = vec![Instruction {
            result: Some(Value { id: 8, ty: 4 }),
            operation: Operation::Call {
                control_effects: Default::default(),
                callee: Operand::Symbol {
                    ty: 3,
                    name: "function_alias".into(),
                },
                signature: caller.signature.clone(),
                args: vec![value(7)],
            },
        }];
        caller.blocks[0].terminator = Terminator::Return {
            value: Some(value(8)),
        };
        m.functions.push(caller);
        m.provenance.source_function_count += 1;
        let table_type = m.types.len();
        m.types.push(Type::Array { element: 3, len: 2 });
        m.globals.push(Global {
            name: "alias_addresses".into(),
            ty: table_type,
            linkage: "external".into(),
            visibility: Visibility::Default,
            comdat: None,
            alignment: 8,
            constant: true,
            thread_local: false,
            tls_model: None,
            declaration_section: None,
            initializer: Some(Initializer {
                bytes: vec![0; 16],
                relocations: vec![
                    Relocation {
                        offset: 0,
                        width: 64,
                        symbol: "function_alias".into(),
                        addend: 0,
                        relative_to: None,
                        block: None,
                    },
                    Relocation {
                        offset: 8,
                        width: 64,
                        symbol: "pointer_alias".into(),
                        addend: 0,
                        relative_to: None,
                        block: None,
                    },
                ],
            }),
        });
        m.provenance.source_global_count += 1;
        m
    }

    #[test]
    fn direct_aliases_keep_source_identity_types_calls_relocations_and_inventory() {
        for target in [
            "x86_64-unknown-none",
            "aarch64-unknown-none",
            "riscv64-unknown-none-elf",
        ] {
            for linkage in [
                "external",
                "private",
                "internal",
                "weak",
                "linkonce",
                "linkonce_odr",
                "weak_odr",
            ] {
                for visible in [
                    Visibility::Default,
                    Visibility::Hidden,
                    Visibility::Protected,
                ] {
                    if matches!(linkage, "private" | "internal") && visible != Visibility::Default {
                        continue;
                    }
                    let mut m = alias_module();
                    m.target.triple = target.into();
                    for alias in &mut m.aliases {
                        alias.linkage = linkage.into();
                        alias.visibility = visible;
                    }
                    verify(&m).unwrap();
                    let bytes = m.to_json().unwrap();
                    let restored = NativeModule::from_json(&bytes).unwrap();
                    assert_eq!(
                        serde_json::to_value(&m).unwrap(),
                        serde_json::to_value(&restored).unwrap()
                    );
                    assert_eq!(restored.functions.len(), 2);
                    assert_eq!(restored.globals.len(), 3);
                    assert_eq!(restored.aliases.len(), 2);
                    assert_eq!(restored.provenance.source_alias_count, 2);
                    assert_eq!(restored.functions[0].name, "original_function");
                    assert_eq!(restored.aliases[0].aliasee, "original_function");
                    let Operation::Call {
                        callee, signature, ..
                    } = &restored.functions[1].blocks[0].instructions[0].operation
                    else {
                        unreachable!()
                    };
                    assert!(
                        matches!(callee, Operand::Symbol { name, .. } if name == "function_alias")
                    );
                    assert!(signatures_equal(
                        signature,
                        &restored.functions[0].signature
                    ));
                    let relocations = &restored.globals[2]
                        .initializer
                        .as_ref()
                        .unwrap()
                        .relocations;
                    assert_eq!(relocations[0].symbol, "function_alias");
                    assert_eq!(relocations[1].symbol, "pointer_alias");
                    assert_eq!(type_size(&restored, restored.aliases[1].ty).unwrap(), 8);
                }
            }
        }
    }

    #[test]
    fn aliases_require_complete_inventory_unique_safe_names_and_real_roots() {
        let mut invalid = alias_module();
        invalid.provenance.source_alias_count -= 1;
        rejects(&invalid, "inventory does not match");
        let mut encoded = serde_json::to_value(alias_module()).unwrap();
        encoded["provenance"]
            .as_object_mut()
            .unwrap()
            .remove("source_alias_count");
        assert!(
            NativeModule::from_json(&serde_json::to_vec(&encoded).unwrap())
                .unwrap_err()
                .message
                .contains("inventory does not match")
        );
        let mut legacy = serde_json::to_value(module()).unwrap();
        legacy.as_object_mut().unwrap().remove("aliases");
        legacy["provenance"]
            .as_object_mut()
            .unwrap()
            .remove("source_alias_count");
        let restored = NativeModule::from_json(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert!(restored.aliases.is_empty());
        assert_eq!(restored.provenance.source_alias_count, 0);

        for name in ["original_function", "original_pointer", "pointer_alias"] {
            let mut invalid = alias_module();
            invalid.aliases[0].name = name.into();
            rejects(&invalid, "duplicate alias/global/function symbol");
        }
        for (field, name) in [
            ("name", "bad\n.text"),
            ("aliasee", "original_function\nret"),
        ] {
            let mut invalid = serde_json::to_value(alias_module()).unwrap();
            invalid["aliases"][0][field] = json!(name);
            assert!(
                NativeModule::from_json(&serde_json::to_vec(&invalid).unwrap())
                    .unwrap_err()
                    .message
                    .contains("assembler-safe spelling")
            );
        }
        let mut invalid = alias_module();
        invalid.aliases[0].aliasee = "missing_symbol".into();
        rejects(&invalid, "unknown same-module symbol");
        let mut invalid = alias_module();
        invalid.functions[0].entry = None;
        invalid.functions[0].blocks.clear();
        rejects(&invalid, "alias target must be an emitted definition");
        let mut invalid = alias_module();
        invalid.aliases[1].aliasee = "ordinary_dependency".into();
        rejects(&invalid, "alias target must be an emitted definition");
        let mut invalid = alias_module();
        invalid.functions[0].intrinsic = Some("llvm.assume".into());
        rejects(&invalid, "alias cannot reference an intrinsic address");
        for function in [false, true] {
            let mut invalid = alias_module();
            if function {
                invalid.functions[0].linkage = "available_externally".into();
            } else {
                invalid.globals[0].linkage = "available_externally".into();
            }
            rejects(&invalid, "alias target must be an emitted definition");
        }
    }

    #[test]
    fn alias_value_types_require_the_exact_root_function_or_storage_type() {
        for ty in [usize::MAX, 0, 2, 3] {
            let mut invalid = alias_module();
            invalid.aliases[0].ty = ty;
            assert!(verify(&invalid).is_err());
        }
        for part in ["result", "parameter", "count", "variadic"] {
            let mut invalid = alias_module();
            let Type::Function { signature } = &mut invalid.types[5] else {
                unreachable!()
            };
            match part {
                "result" => signature.result = 2,
                "parameter" => signature.params[0] = 2,
                "count" => signature.params.push(4),
                "variadic" => signature.variadic = true,
                _ => unreachable!(),
            }
            assert!(verify(&invalid).is_err(), "mismatched {part} was accepted");
        }
        let mut invalid = alias_module();
        invalid.aliases[1].ty = 2; // i64 and ptr share size, not a value type.
        rejects(&invalid, "type mismatch");
        let mut invalid = alias_module();
        invalid.aliases[1].ty = invalid.types.len();
        invalid.types.push(Type::Array { element: 4, len: 8 });
        rejects(&invalid, "type mismatch");
        let mut invalid = alias_module();
        invalid.aliases[0].aliasee = "original_pointer".into();
        rejects(&invalid, "type mismatch");
        let mut invalid = alias_module();
        invalid.aliases[1].aliasee = "original_function".into();
        rejects(&invalid, "function alias requires a function value type");
    }

    #[test]
    fn alias_calls_still_require_the_original_functions_complete_abi_contract() {
        for mismatch in ["parameter", "result", "convention"] {
            let mut invalid = alias_module();
            let Operation::Call { signature, .. } =
                &mut invalid.functions[1].blocks[0].instructions[0].operation
            else {
                unreachable!()
            };
            match mismatch {
                "parameter" => signature.param_attributes.clear(),
                "result" => signature.result_attributes.clear(),
                "convention" => signature.abi = "ocore".into(),
                _ => unreachable!(),
            }
            rejects(&invalid, "direct callee symbol/signature mismatch");
        }
        let mut invalid = alias_module();
        let Operation::Call { callee, .. } =
            &mut invalid.functions[1].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *callee = Operand::Symbol {
            ty: 3,
            name: "pointer_alias".into(),
        };
        rejects(&invalid, "direct callee symbol/signature mismatch");
        let mut invalid = alias_module();
        invalid.globals[2].initializer.as_mut().unwrap().relocations[0].symbol =
            "missing_alias".into();
        rejects(&invalid, "relocation references unknown symbol");
    }

    #[test]
    fn alias_chains_cycles_tls_and_unencoded_contracts_fail_before_emission() {
        for aliasee in ["function_alias", "pointer_alias"] {
            let mut invalid = alias_module();
            invalid.aliases[0].aliasee = aliasee.into();
            rejects(
                &invalid,
                "alias chains and cycles require explicit lowering",
            );
            invalid.aliases.reverse();
            rejects(
                &invalid,
                "alias chains and cycles require explicit lowering",
            );
        }
        let mut invalid = alias_module();
        invalid.globals[0].thread_local = true;
        rejects(
            &invalid,
            "TLS aliases require explicit storage/model lowering",
        );
        for field in [
            "addend",
            "address_space",
            "thread_local",
            "dll_storage_class",
            "comdat",
            "partition",
            "resolver",
        ] {
            let mut invalid = serde_json::to_value(alias_module()).unwrap();
            invalid["aliases"][0][field] = json!(0);
            assert!(
                NativeModule::from_json(&serde_json::to_vec(&invalid).unwrap())
                    .unwrap_err()
                    .message
                    .contains("unknown field")
            );
        }
        for linkage in [
            "extern_weak",
            "common",
            "appending",
            "available_externally",
            "external_weak",
        ] {
            let mut invalid = alias_module();
            invalid.aliases[0].linkage = linkage.into();
            rejects(&invalid, "unsupported definition-alias linkage");
        }
        for linkage in ["private", "internal"] {
            for visible in [Visibility::Hidden, Visibility::Protected] {
                let mut invalid = alias_module();
                invalid.aliases[0].linkage = linkage.into();
                invalid.aliases[0].visibility = visible;
                rejects(
                    &invalid,
                    "internal/private linkage requires default visibility",
                );
            }
        }
    }

    #[test]
    fn function_alignment_is_retained_for_definitions_and_declarations_on_all_targets() {
        for target in [
            "x86_64-unknown-none",
            "aarch64-unknown-none",
            "riscv64-unknown-none-elf",
        ] {
            for align in [0, 1, 2, 4, 64, 4096, 1_u64 << 32] {
                for declaration in [false, true] {
                    let mut m = module();
                    m.target.triple = target.into();
                    m.functions[0].alignment = align;
                    if declaration {
                        m.functions[0].entry = None;
                        m.functions[0].blocks.clear();
                    }
                    verify(&m).unwrap();
                    let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
                    assert_eq!(restored.functions[0].alignment, align);
                    assert_eq!(restored.functions[0].entry.is_none(), declaration);
                    assert_eq!(
                        serde_json::to_value(&restored).unwrap(),
                        serde_json::to_value(&m).unwrap()
                    );
                }
            }
        }
        let mut encoded = serde_json::to_value(module()).unwrap();
        encoded["functions"][0]
            .as_object_mut()
            .unwrap()
            .remove("alignment");
        let restored = NativeModule::from_json(&serde_json::to_vec(&encoded).unwrap()).unwrap();
        assert_eq!(restored.functions[0].alignment, 0);
    }

    #[test]
    fn malformed_function_alignment_fails_verification_and_json_constructors() {
        for align in [3, 6, 4095, (1_u64 << 32) + 1, u64::MAX] {
            for declaration in [false, true] {
                let mut invalid = module();
                invalid.functions[0].alignment = align;
                if declaration {
                    invalid.functions[0].entry = None;
                    invalid.functions[0].blocks.clear();
                }
                rejects(&invalid, "alignment must be a power of two");
                assert!(invalid.to_json().unwrap_err().message.contains("alignment"));
                let bytes = serde_json::to_vec(&invalid).unwrap();
                assert!(NativeModule::from_json(&bytes)
                    .unwrap_err()
                    .message
                    .contains("alignment"));
            }
        }
    }

    #[test]
    fn weak_real_definitions_retain_body_storage_relocations_abi_and_visibility_in_constructors() {
        for target in [
            "x86_64-unknown-none",
            "aarch64-unknown-none",
            "riscv64-unknown-none",
        ] {
            for style in [
                Visibility::Default,
                Visibility::Hidden,
                Visibility::Protected,
            ] {
                let mut m = weak_module();
                m.target.triple = target.into();
                m.functions[0].visibility = style;
                m.globals[0].visibility = style;
                verify(&m).unwrap();
                let encoded = m.to_json().unwrap();
                let restored = NativeModule::from_json(&encoded).unwrap();
                assert_eq!(
                    serde_json::to_value(&m).unwrap(),
                    serde_json::to_value(&restored).unwrap()
                );
                assert_eq!(restored.functions[0].linkage, "weak");
                assert_eq!(restored.globals[0].linkage, "weak");
                assert_eq!(restored.functions[0].visibility, style);
                assert_eq!(restored.globals[0].visibility, style);
                assert_eq!(restored.functions[0].entry, Some(10));
                assert_eq!(restored.functions[0].blocks.len(), 1);
                assert!(restored.functions[0].intrinsic.is_none());
                assert_eq!(
                    restored.functions[0].signature.param_attributes,
                    vec![vec!["zeroext"]]
                );
                assert_eq!(
                    restored.functions[0].signature.result_attributes,
                    vec!["signext"]
                );
                let initializer = restored.globals[0].initializer.as_ref().unwrap();
                assert_eq!(initializer.bytes, vec![0; 8]);
                assert_eq!(initializer.relocations.len(), 1);
                assert_eq!(initializer.relocations[0].symbol, "ordinary_dependency");
                assert_eq!(initializer.relocations[0].width, 64);
                assert_eq!(type_size(&restored, restored.globals[0].ty).unwrap(), 8);
                assert_eq!(restored.provenance.source_function_count, 1);
                assert_eq!(restored.provenance.source_global_count, 2);
                assert!(restored.globals[1].initializer.is_none());
                assert_eq!(restored.globals[1].linkage, "external");
            }
        }
    }

    #[test]
    fn weak_declarations_are_rejected_by_verification_and_json_constructors() {
        let m = weak_module();
        for category in ["functions", "globals"] {
            let mut invalid = m.clone();
            if category == "functions" {
                invalid.functions[0].entry = None;
                invalid.functions[0].blocks.clear();
            } else {
                invalid.globals[0].initializer = None;
            }
            rejects(&invalid, "weak linkage requires a definition");
            assert!(invalid
                .to_json()
                .unwrap_err()
                .message
                .contains("weak linkage requires a definition"));
            let encoded = serde_json::to_vec(&invalid).unwrap();
            assert!(NativeModule::from_json(&encoded)
                .unwrap_err()
                .message
                .contains("weak linkage requires a definition"));
            if category == "functions" {
                invalid.functions[0].linkage = "external".into();
            } else {
                invalid.globals[0].linkage = "external".into();
            }
            verify(&invalid).unwrap();
        }
    }

    #[test]
    fn extern_weak_requires_declarations_and_retains_real_symbol_contracts() {
        for category in ["functions", "globals"] {
            let mut m = weak_module();
            if category == "functions" {
                m.functions[0].linkage = "extern_weak".into();
            } else {
                m.globals[0].linkage = "extern_weak".into();
            }
            rejects(&m, "extern_weak linkage requires a declaration");
            if category == "functions" {
                m.functions[0].entry = None;
                m.functions[0].blocks.clear();
            } else {
                m.globals[0].initializer = None;
            }
            verify(&m).unwrap();
            let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            assert_eq!(
                serde_json::to_value(restored).unwrap(),
                serde_json::to_value(m).unwrap()
            );
        }
        let mut tls = weak_module();
        tls.globals[0].initializer = None;
        tls.globals[0].linkage = "extern_weak".into();
        tls.globals[0].thread_local = true;
        rejects(&tls, "extern_weak TLS requires a separately qualified");
    }

    #[test]
    fn extern_weak_intrinsics_cannot_acquire_an_owned_builtin_realization() {
        let mut valid = memory_module();
        valid.functions.push(builtin("llvm.assume", &[1]));
        valid.provenance.source_function_count += 1;
        verify(&valid).unwrap();
        for (name, intrinsic) in [
            ("llvm.assume", Some("llvm.assume")),
            ("llvm.assume", None),
            ("llvm.unrecognized.optional", None),
            ("optional_user_function", Some("llvm.assume")),
        ] {
            let mut invalid = valid.clone();
            let declaration = invalid.functions.last_mut().unwrap();
            declaration.name = name.into();
            declaration.intrinsic = intrinsic.map(str::to_owned);
            declaration.linkage = "extern_weak".into();
            let expected = "intrinsic cannot be an extern_weak declaration";
            rejects(&invalid, expected);
            assert!(invalid.to_json().unwrap_err().message.contains(expected));
            let encoded = serde_json::to_vec(&invalid).unwrap();
            assert!(NativeModule::from_json(&encoded)
                .unwrap_err()
                .message
                .contains(expected));
            for &target in crate::ocore::Target::ALL {
                assert!(super::super::native_codegen::emit(&invalid, target)
                    .unwrap_err()
                    .message
                    .contains(expected));
            }
        }
        // Keep the richer core's generic non-external intrinsic rule as well;
        // no other declaration binding can opt into the owned operation path.
        for linkage in ["internal", "weak", "linkonce_odr", "available_externally"] {
            let mut invalid = valid.clone();
            invalid.functions.last_mut().unwrap().linkage = linkage.into();
            rejects(&invalid, "intrinsic declaration");
        }
    }

    #[test]
    fn weak_definition_marker_does_not_bypass_real_body_storage_or_type_checks() {
        let m = weak_module();
        let mut invalid = m.clone();
        invalid.functions[0].blocks.clear();
        assert!(verify(&invalid).is_err());
        invalid = m.clone();
        invalid.globals[0].initializer.as_mut().unwrap().bytes.pop();
        rejects(&invalid, "initializer byte extent");
        invalid = m.clone();
        invalid.globals[0].initializer.as_mut().unwrap().relocations[0].symbol =
            "missing_dependency".into();
        rejects(&invalid, "relocation references unknown symbol");
        invalid = m.clone();
        invalid.functions[0].params[0].ty = 2;
        rejects(&invalid, "type mismatch");
        invalid = m.clone();
        invalid.functions[0].signature.param_attributes[0] = vec!["byval".into()];
        assert!(verify(&invalid).is_err());
        invalid = m.clone();
        invalid.globals[0].alignment = 3;
        rejects(&invalid, "alignment must be a power of two");
        invalid = m.clone();
        invalid.provenance.source_global_count -= 1;
        assert!(verify(&invalid).is_err());
    }

    #[test]
    fn weak_definition_admission_does_not_create_intrinsics_or_unencoded_comdat_contracts() {
        let mut m = weak_module();
        m.functions[0].intrinsic = Some("llvm.assume".into());
        rejects(&m, "intrinsic declaration");
        let input = serde_json::to_value(weak_module()).unwrap();
        for category in ["functions", "globals"] {
            let mut invalid = input.clone();
            invalid[category][0]["comdat"] = json!("missing-retained-group");
            assert!(
                NativeModule::from_json(&serde_json::to_vec(&invalid).unwrap())
                    .unwrap_err()
                    .message
                    .contains("unknown COMDAT group")
            );
            invalid = input.clone();
            invalid[category][0]["linkage"] = json!("external_weak");
            assert!(NativeModule::from_json(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
    }

    #[test]
    fn visibility_defaults_for_legacy_inputs_and_retains_all_styles_on_roundtrip() {
        let mut m = module();
        global(&mut m);
        let mut legacy = serde_json::to_value(&m).unwrap();
        for category in ["functions", "globals"] {
            legacy[category][0]
                .as_object_mut()
                .unwrap()
                .remove("visibility");
        }
        let restored = NativeModule::from_json(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        assert_eq!(restored.functions[0].visibility, Visibility::Default);
        assert_eq!(restored.globals[0].visibility, Visibility::Default);
        let styles = [
            (Visibility::Default, "default"),
            (Visibility::Hidden, "hidden"),
            (Visibility::Protected, "protected"),
        ];
        for target in [
            "x86_64-unknown-none",
            "aarch64-unknown-none",
            "riscv64-unknown-none",
        ] {
            for (function_visibility, function_name) in styles {
                for (global_visibility, global_name) in styles {
                    let mut m = restored.clone();
                    m.target.triple = target.into();
                    m.functions[0].visibility = function_visibility;
                    m.globals[0].visibility = global_visibility;
                    let encoded = m.to_json().unwrap();
                    let json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
                    assert_eq!(json["functions"][0]["visibility"], function_name);
                    assert_eq!(json["globals"][0]["visibility"], global_name);
                    let roundtrip = NativeModule::from_json(&encoded).unwrap();
                    assert_eq!(roundtrip.functions[0].visibility, function_visibility);
                    assert_eq!(roundtrip.globals[0].visibility, global_visibility);
                    assert_eq!(roundtrip.functions[0].linkage, "external");
                    assert_eq!(roundtrip.globals[0].linkage, "external");
                    assert_eq!(type_size(&roundtrip, roundtrip.globals[0].ty).unwrap(), 8);
                    assert_eq!(roundtrip.provenance.source_function_count, 1);
                    assert_eq!(roundtrip.provenance.source_global_count, 1);
                    assert_eq!(json, serde_json::to_value(&roundtrip).unwrap());
                }
            }
        }
    }

    #[test]
    fn retains_visibility_on_declarations_without_creating_definitions() {
        let mut m = module();
        global(&mut m);
        m.functions[0].entry = None;
        m.functions[0].blocks.clear();
        m.globals[0].initializer = None;
        for style in [
            Visibility::Default,
            Visibility::Hidden,
            Visibility::Protected,
        ] {
            m.functions[0].visibility = style;
            m.globals[0].visibility = style;
            let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            assert_eq!(restored.functions[0].visibility, style);
            assert_eq!(restored.globals[0].visibility, style);
            assert!(restored.functions[0].entry.is_none());
            assert!(restored.functions[0].blocks.is_empty());
            assert!(restored.globals[0].initializer.is_none());
        }
    }

    #[test]
    fn local_linkage_requires_default_visibility_for_functions_and_globals() {
        let mut m = module();
        global(&mut m);
        for local_linkage in ["internal", "private"] {
            let mut local = m.clone();
            local.functions[0].linkage = local_linkage.into();
            local.globals[0].linkage = local_linkage.into();
            verify(&local).unwrap();
            for style in [Visibility::Hidden, Visibility::Protected] {
                let mut bad_function = local.clone();
                bad_function.functions[0].visibility = style;
                rejects(
                    &bad_function,
                    "internal/private linkage requires default visibility",
                );
                let mut bad_global = local.clone();
                bad_global.globals[0].visibility = style;
                rejects(
                    &bad_global,
                    "internal/private linkage requires default visibility",
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_visibility_and_unencoded_symbol_contracts_without_erasure() {
        let mut m = module();
        global(&mut m);
        let original = serde_json::to_value(&m).unwrap();
        for category in ["functions", "globals"] {
            for bad in [
                json!("internal"),
                json!("public"),
                json!("Hidden"),
                json!(""),
                json!(null),
                json!(2),
                json!({"hidden": true}),
            ] {
                let mut input = original.clone();
                input[category][0]["visibility"] = bad;
                assert!(NativeModule::from_json(&serde_json::to_vec(&input).unwrap()).is_err());
            }
            for field in ["section", "comdat", "dll_storage_class"] {
                let mut input = original.clone();
                input[category][0][field] = json!("unsupported-retained-contract");
                assert!(
                    NativeModule::from_json(&serde_json::to_vec(&input).unwrap())
                        .unwrap_err()
                        .message
                        .contains(if field == "comdat" {
                            "unknown COMDAT group"
                        } else {
                            "unknown field"
                        })
                );
            }
        }
    }

    #[test]
    fn verifies_assumption_contract_and_intrinsic_inventory_without_address_escapes() {
        let mut m = module();
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: None,
            operation: Operation::Assume {
                condition: value(8),
            },
        });
        let declaration: Function = serde_json::from_value(json!({
            "name":"llvm.assume","linkage":"external","intrinsic":"llvm.assume",
            "signature":{"params":[1],"result":0,"abi":"c","variadic":false},
            "params":[{"id":0,"ty":1}],"entry":null,"blocks":[]
        }))
        .unwrap();
        m.functions.push(declaration);
        m.provenance.source_function_count += 1;
        verify(&m).unwrap();
        for style in [Visibility::Hidden, Visibility::Protected] {
            let mut invalid = m.clone();
            invalid.functions[1].visibility = style;
            rejects(&invalid, "intrinsic declaration");
        }
        let mut invalid = m.clone();
        invalid.functions[0].blocks[0].instructions[1].result = Some(Value { id: 9, ty: 1 });
        rejects(&invalid, "assume cannot define");
        invalid = m.clone();
        invalid.functions[0].blocks[0].instructions[1].operation = Operation::Assume {
            condition: value(7),
        };
        rejects(&invalid, "i1");
        invalid = m.clone();
        invalid.functions[1].intrinsic = None;
        rejects(&invalid, "intrinsic declaration");
        invalid = m.clone();
        invalid.functions[1].name = "foreign".into();
        rejects(&invalid, "intrinsic declaration");
        invalid = m.clone();
        invalid.functions[0].blocks[0].instructions[1].operation = Operation::Call {
            control_effects: Default::default(),
            callee: Operand::Symbol {
                ty: 3,
                name: "llvm.assume".into(),
            },
            signature: m.functions[1].signature.clone(),
            args: vec![value(8)],
        };
        rejects(&invalid, "intrinsic address");
        invalid = m;
        global(&mut invalid);
        invalid.globals[0]
            .initializer
            .as_mut()
            .unwrap()
            .relocations
            .push(Relocation {
                offset: 0,
                width: 64,
                symbol: "llvm.assume".into(),
                addend: 0,
                relative_to: None,
                block: None,
            });
        rejects(&invalid, "intrinsic address");
    }

    fn builtin(name: &str, params: &[TypeId]) -> Function {
        serde_json::from_value(json!({
            "name":name,"linkage":"external","intrinsic":name,
            "signature":{"params":params,"result":0,"abi":"c","variadic":false},
            "params":params.iter().enumerate().map(|(id, ty)| json!({"id":id,"ty":ty})).collect::<Vec<_>>(),
            "entry":null,"blocks":[]
        }))
        .unwrap()
    }

    #[test]
    fn three_way_and_trailing_zeros_require_exact_declarations_without_calls_or_invokes() {
        // The EH fixture uses 1 = i1, 2 = i64 and 5 = i32.
        for (name, ty, second) in [
            ("llvm.scmp.i32.i32", 5, 5),
            ("llvm.ucmp.i32.i32", 5, 5),
            ("llvm.cttz.i32", 5, 1),
            ("llvm.cttz.i64", 2, 1),
        ] {
            assert!(is_builtin_intrinsic(name));
            let mut m = eh_module();
            let mut declaration = builtin(name, &[ty, second]);
            declaration.signature.result = ty;
            let expected = declaration.signature.clone();
            m.functions.push(declaration);
            m.provenance.source_function_count += 1;
            verify(&m).unwrap();
            for change in 0..9 {
                let mut invalid = m.clone();
                let function = invalid.functions.last_mut().unwrap();
                match change {
                    0 => function.intrinsic = None,
                    1 => function.signature.result = if ty == 2 { 5 } else { 2 },
                    2 => function.signature.params[1] = 2,
                    3 => function.signature.abi = "fastcc".into(),
                    4 => function.signature.variadic = true,
                    5 => function.visibility = Visibility::Hidden,
                    6 => function.signature.result_attributes = vec!["zeroext".into()],
                    7 => function.signature.param_attributes = vec![vec!["signext".into()], vec![]],
                    8 => function.control_effects.noreturn = true,
                    _ => unreachable!(),
                }
                assert!(
                    verify(&invalid).is_err(),
                    "invalid {name} contract {change}"
                );
            }
            let symbol = Operand::Symbol {
                ty: 3,
                name: name.into(),
            };
            let arguments = vec![integer(ty, 1), integer(second, 0)];
            let mut called = m.clone();
            called.functions[0].blocks[0]
                .instructions
                .push(Instruction {
                    result: Some(Value { id: 100, ty }),
                    operation: Operation::Call {
                        control_effects: Default::default(),
                        callee: symbol.clone(),
                        signature: expected.clone(),
                        args: arguments.clone(),
                    },
                });
            let reason = if second == 1 {
                "trailing-zero intrinsic requires its lowered integer operation graph"
            } else {
                "three-way comparison intrinsic requires its lowered integer operation graph"
            };
            rejects(&called, reason);
            m.functions[0].signature.result = ty;
            let Terminator::Invoke {
                callee,
                signature,
                args,
                result,
                ..
            } = &mut m.functions[0].blocks[0].terminator
            else {
                unreachable!()
            };
            *callee = symbol;
            *signature = expected;
            *args = arguments;
            *result = Some(Value { id: 8, ty });
            rejects(&m, reason);
        }
        for name in [
            "llvm.cttz.i16",
            "llvm.cttz.i128",
            "llvm.cttz.i032",
            "llvm.cttz.v2i64",
            "llvm.cttz.i64.extra",
            "llvm.scmp.i32",
            "llvm.ucmp.i32.i64",
            "llvm.scmp.i64.i32",
            "llvm.ucmp.v2i32.v2i32",
            "llvm.scmp.i032.i32",
            "llvm.ucmp.i32.i32.extra",
        ] {
            assert!(!is_builtin_intrinsic(name));
        }
    }

    #[test]
    fn unsigned_saturation_declarations_require_the_exact_owned_graph_contract() {
        for bits in (1u16..=64).chain(std::iter::once(128)) {
            let name = format!("llvm.usub.sat.i{bits}");
            assert_eq!(integer_saturating_sub_intrinsic(&name), Some(bits));
            assert!(is_builtin_intrinsic(&name));
            let mut m = module();
            let ty = m.types.len();
            m.types.push(Type::Int { bits });
            let mut declaration = builtin(&name, &[ty, ty]);
            declaration.signature.result = ty;
            m.functions.push(declaration);
            m.provenance.source_function_count += 1;
            verify(&m).unwrap();
            for change in 0..8 {
                let mut invalid = m.clone();
                let function = invalid.functions.last_mut().unwrap();
                match change {
                    0 => function.intrinsic = None,
                    1 => {
                        function.signature.params.pop();
                    }
                    2 => function.signature.result = 0,
                    3 => function.signature.abi = "fastcc".into(),
                    4 => function.visibility = Visibility::Hidden,
                    5 => function.signature.variadic = true,
                    6 => function.signature.result_attributes = vec!["zeroext".into()],
                    7 => {
                        function.entry = Some(10);
                        function.blocks = vec![Block {
                            id: 10,
                            instructions: vec![],
                            terminator: Terminator::Return {
                                value: Some(integer(ty, 0)),
                            },
                        }];
                    }
                    _ => unreachable!(),
                }
                assert!(
                    verify(&invalid).is_err(),
                    "forged saturation contract {change}"
                );
            }
            let mut invalid = m.clone();
            let signature = invalid.functions.last().unwrap().signature.clone();
            invalid.functions[0].blocks[0].instructions[0] = Instruction {
                result: Some(Value { id: 8, ty }),
                operation: Operation::Call {
                    control_effects: Default::default(),
                    callee: Operand::Symbol { ty: 3, name },
                    signature,
                    args: vec![integer(ty, 0); 2],
                },
            };
            rejects(
                &invalid,
                "unsigned-saturating intrinsic requires its lowered integer operation graph",
            );
        }
        // Invoke uses the same rejection path while its surrounding EH graph
        // remains the valid original test fixture.
        let mut invoked = eh_module();
        let ty = invoked.functions[1].signature.result;
        let Type::Int { bits } = invoked.types[ty] else {
            panic!("integer EH fixture")
        };
        let name = format!("llvm.usub.sat.i{bits}");
        let mut declaration = builtin(&name, &[ty, ty]);
        declaration.signature.result = ty;
        let exact = declaration.signature.clone();
        invoked.functions.push(declaration);
        invoked.provenance.source_function_count += 1;
        let Terminator::Invoke {
            callee,
            signature,
            args,
            ..
        } = &mut invoked.functions[0].blocks[0].terminator
        else {
            unreachable!()
        };
        *callee = Operand::Symbol { ty: 3, name };
        *signature = exact;
        *args = vec![integer(ty, 0); 2];
        rejects(
            &invoked,
            "unsigned-saturating intrinsic requires its lowered integer operation graph",
        );
        for name in [
            "llvm.usub.sat.i0",
            "llvm.usub.sat.i65",
            "llvm.usub.sat.i127",
            "llvm.usub.sat.i129",
            "llvm.usub.sat.i032",
            "llvm.usub.sat.v2i32",
            "llvm.usub.sat.i128.extra",
            "llvm.ssub.sat.i32",
        ] {
            assert_eq!(integer_saturating_sub_intrinsic(name), None);
            assert!(!is_builtin_intrinsic(name));
        }
    }

    #[test]
    fn byte_swap_declarations_require_exact_contract_and_cannot_be_calls() {
        for bits in [16, 32, 48, 64, 128] {
            let name = format!("llvm.bswap.i{bits}");
            assert_eq!(integer_byte_swap_intrinsic(&name), Some(bits));
            assert!(is_builtin_intrinsic(&name));
            let mut m = module();
            let ty = m.types.len();
            m.types.push(Type::Int { bits });
            let mut declaration = builtin(&name, &[ty]);
            declaration.signature.result = ty;
            m.functions.push(declaration);
            m.provenance.source_function_count += 1;
            verify(&m).unwrap();
            for change in 0..9 {
                let mut invalid = m.clone();
                let function = invalid.functions.last_mut().unwrap();
                match change {
                    0 => function.intrinsic = None,
                    1 => function.signature.params.clear(),
                    2 => function.signature.result = 0,
                    3 => function.signature.abi = "fastcc".into(),
                    4 => function.visibility = Visibility::Hidden,
                    5 => function.signature.variadic = true,
                    6 => function.signature.result_attributes = vec!["zeroext".into()],
                    7 => function.signature.params[0] = 3,
                    8 => {
                        function.entry = Some(10);
                        function.blocks = vec![Block {
                            id: 10,
                            instructions: vec![],
                            terminator: Terminator::Return {
                                value: Some(integer(ty, 0)),
                            },
                        }];
                    }
                    _ => unreachable!(),
                }
                assert!(
                    verify(&invalid).is_err(),
                    "forged byte-swap contract {change}"
                );
            }
            let mut invalid = m.clone();
            let declaration = invalid.functions.last().unwrap().clone();
            invalid.functions[0].blocks[0].instructions[0] = Instruction {
                result: Some(Value { id: 8, ty }),
                operation: Operation::Call {
                    control_effects: Default::default(),
                    callee: Operand::Symbol { ty: 3, name },
                    signature: declaration.signature,
                    args: vec![integer(ty, 0)],
                },
            };
            rejects(
                &invalid,
                "byte-swap intrinsic requires its lowered integer operation graph",
            );
        }
        for name in [
            "llvm.bswap.i0",
            "llvm.bswap.i8",
            "llvm.bswap.i24",
            "llvm.bswap.i96",
            "llvm.bswap.i256",
            "llvm.bswap.i016",
            "llvm.bswap.v2i16",
            "llvm.bswap.i32.extra",
        ] {
            assert_eq!(integer_byte_swap_intrinsic(name), None);
            assert!(!is_builtin_intrinsic(name));
        }
    }

    #[test]
    fn funnel_declarations_require_exact_owned_scalar_contract_and_cannot_be_calls() {
        for bits in (1u16..=64).chain(std::iter::once(128)) {
            for direction in ["fshl", "fshr"] {
                let name = format!("llvm.{direction}.i{bits}");
                assert_eq!(
                    integer_funnel_intrinsic(&name).or_else(|| funnel_shift_intrinsic(&name)),
                    Some(bits)
                );
                assert!(is_builtin_intrinsic(&name));
                let mut m = module();
                let ty = m.types.len();
                m.types.push(Type::Int { bits });
                let mut declaration = builtin(&name, &[ty, ty, ty]);
                declaration.signature.result = ty;
                m.functions.push(declaration);
                m.provenance.source_function_count += 1;
                verify(&m).unwrap();
                for change in 0..9 {
                    let mut invalid = m.clone();
                    let function = invalid.functions.last_mut().unwrap();
                    match change {
                        0 => function.intrinsic = None,
                        1 => function.signature.params.pop().map(|_| ()).unwrap(),
                        2 => function.signature.result = 0,
                        3 => function.signature.abi = "fastcc".into(),
                        4 => function.visibility = Visibility::Hidden,
                        5 => function.signature.variadic = true,
                        6 => function.signature.result_attributes = vec!["zeroext".into()],
                        7 => function.signature.params[1] = 3,
                        8 => {
                            function.entry = Some(10);
                            function.blocks = vec![Block {
                                id: 10,
                                instructions: vec![],
                                terminator: Terminator::Return {
                                    value: Some(integer(ty, 0)),
                                },
                            }];
                        }
                        _ => unreachable!(),
                    }
                    assert!(verify(&invalid).is_err(), "forged funnel contract {change}");
                }
                let mut invalid = m.clone();
                let declaration = invalid.functions.last().unwrap().clone();
                invalid.functions[0].blocks[0].instructions[0] = Instruction {
                    result: Some(Value { id: 8, ty }),
                    operation: Operation::Call {
                        control_effects: Default::default(),
                        callee: Operand::Symbol {
                            ty: 3,
                            name: name.clone(),
                        },
                        signature: declaration.signature,
                        args: vec![integer(ty, 0); 3],
                    },
                };
                rejects(
                    &invalid,
                    if integer_funnel_intrinsic(&name).is_some() {
                        "funnel-shift intrinsic requires its lowered integer operation graph"
                    } else {
                        "intrinsic address cannot escape or be called as a native symbol"
                    },
                );
            }
        }
        for name in [
            "llvm.fshl.i0",
            "llvm.fshl.i65",
            "llvm.fshl.i127",
            "llvm.fshl.i129",
            "llvm.fshl.i256",
            "llvm.fshr.i03",
            "llvm.fshr.i0128",
            "llvm.fshr.v2i64",
            "llvm.fshr.i128.extra",
        ] {
            assert_eq!(integer_funnel_intrinsic(name), None);
            assert!(!is_builtin_intrinsic(name));
        }
    }

    #[test]
    fn integral_rounding_declarations_require_exact_ieee_contract_and_no_calls() {
        for bits in [32, 64, 128] {
            for operation in ["floor", "ceil", "trunc"] {
                let name = format!("llvm.{operation}.f{bits}");
                assert_eq!(float_integral_intrinsic(&name), Some(bits));
                assert!(is_builtin_intrinsic(&name));
                let mut m = module();
                let ty = m.types.len();
                m.types.push(Type::Float { bits });
                let mut declaration = builtin(&name, &[ty]);
                declaration.signature.result = ty;
                m.functions.push(declaration);
                m.provenance.source_function_count += 1;
                verify(&m).unwrap();
                for change in 0..8 {
                    let mut invalid = m.clone();
                    let function = invalid.functions.last_mut().unwrap();
                    match change {
                        0 => function.intrinsic = None,
                        1 => function.signature.params.clear(),
                        2 => function.signature.result = 0,
                        3 => function.signature.abi = "fastcc".into(),
                        4 => function.visibility = Visibility::Hidden,
                        5 => function.signature.variadic = true,
                        6 => function.signature.result_attributes = vec!["zeroext".into()],
                        7 => function.signature.params[0] = 2,
                        _ => unreachable!(),
                    }
                    assert!(
                        verify(&invalid).is_err(),
                        "forged rounding contract {change}"
                    );
                }
                let mut invalid = m.clone();
                let declaration = invalid.functions.last().unwrap().clone();
                invalid.functions[0].blocks[0].instructions[0] = Instruction {
                    result: Some(Value { id: 8, ty }),
                    operation: Operation::Call {
                        control_effects: Default::default(),
                        callee: Operand::Symbol { ty: 3, name },
                        signature: declaration.signature,
                        args: vec![Operand::Float {
                            ty,
                            bits: "0".into(),
                        }],
                    },
                };
                rejects(
                    &invalid,
                    "floating integral-rounding intrinsic requires its lowered bit operation graph",
                );
            }
        }
        for name in [
            "llvm.floor.f16",
            "llvm.floor.f80",
            "llvm.floor.f0128",
            "llvm.ceil.v2f64",
            "llvm.trunc.f64.extra",
            "llvm.round.f64",
        ] {
            assert_eq!(float_integral_intrinsic(name), None);
            assert!(!is_builtin_intrinsic(name));
        }
    }

    fn overflow_module(bits: u16, kind: BinaryOp, signed: bool) -> NativeModule {
        let mut m = module();
        m.types[2] = Type::Int { bits };
        m.types.push(Type::Struct {
            fields: vec![2, 1],
            packed: false,
        });
        let function = &mut m.functions[0];
        function.signature.params = vec![2, 2];
        function.signature.result = 5;
        function.params = vec![Value { id: 7, ty: 2 }, Value { id: 9, ty: 2 }];
        function.blocks = vec![Block {
            id: 10,
            instructions: vec![Instruction {
                result: Some(Value { id: 8, ty: 5 }),
                operation: Operation::IntegerOverflow {
                    kind,
                    signed,
                    lhs: value(7),
                    rhs: value(9),
                },
            }],
            terminator: Terminator::Return {
                value: Some(value(8)),
            },
        }];
        let operation = match kind {
            BinaryOp::Add => "add",
            BinaryOp::Sub => "sub",
            BinaryOp::Mul => "mul",
            _ => unreachable!(),
        };
        let name = format!(
            "llvm.{}{operation}.with.overflow.i{bits}",
            if signed { "s" } else { "u" }
        );
        let mut declaration = builtin(&name, &[2, 2]);
        declaration.signature.result = 5;
        m.functions.push(declaration);
        m.provenance.source_function_count += 1;
        m
    }

    #[test]
    fn integer_overflow_preserves_all_six_intrinsic_contracts_at_every_supported_width() {
        for bits in 1..=64 {
            for kind in [BinaryOp::Add, BinaryOp::Sub, BinaryOp::Mul] {
                for signed in [false, true] {
                    let m = overflow_module(bits, kind, signed);
                    let name = &m.functions[1].name;
                    assert_eq!(integer_overflow_intrinsic(name), Some((kind, signed, bits)));
                    assert!(is_builtin_intrinsic(name));
                    verify(&m).unwrap();
                    let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
                    assert_eq!(restored.functions[1].intrinsic.as_ref(), Some(name));
                    assert_eq!(restored.provenance.source_function_count, 2);
                    assert!(
                        matches!(restored.functions[0].blocks[0].instructions[0].operation,
                        Operation::IntegerOverflow { kind: actual, signed: sign, .. }
                        if actual == kind && sign == signed)
                    );
                }
            }
        }
    }

    #[test]
    fn integer_overflow_rejects_bad_operands_result_shapes_and_unrelated_operations() {
        let m = overflow_module(9, BinaryOp::Mul, true);
        for kind in [BinaryOp::And, BinaryOp::UDiv, BinaryOp::Shl] {
            let mut invalid = m.clone();
            let Operation::IntegerOverflow { kind: actual, .. } =
                &mut invalid.functions[0].blocks[0].instructions[0].operation
            else {
                unreachable!()
            };
            *actual = kind;
            rejects(&invalid, "overflow requires scalar");
        }
        for ty in [
            Type::Struct {
                fields: vec![2, 1],
                packed: true,
            },
            Type::Array { element: 2, len: 2 },
            Type::Int { bits: 9 },
            Type::Struct {
                fields: vec![2],
                packed: false,
            },
        ] {
            let mut invalid = m.clone();
            invalid.types.push(ty);
            let bad = invalid.types.len() - 1;
            invalid.functions[0].signature.result = bad;
            invalid.functions[0].blocks[0].instructions[0]
                .result
                .as_mut()
                .unwrap()
                .ty = bad;
            rejects(&invalid, "overflow result must be original unpacked");
        }
        let mut invalid = m.clone();
        invalid.functions[0].blocks[0].instructions[0].result = None;
        rejects(&invalid, "requires an SSA result");
        let mut invalid = m.clone();
        let Operation::IntegerOverflow { lhs, .. } =
            &mut invalid.functions[0].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *lhs = value(8);
        assert!(verify(&invalid).is_err()); // A result cannot dominate its own operands.
        let mut invalid = m;
        let Operation::IntegerOverflow { rhs, .. } =
            &mut invalid.functions[0].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *rhs = integer(4, 1);
        rejects(&invalid, "type mismatch");
    }

    #[test]
    fn integer_overflow_intrinsics_require_exact_ownership_shape_and_canonical_widths() {
        let m = overflow_module(21, BinaryOp::Add, false);
        for name in [
            "llvm.uadd.with.overflow.i0",
            "llvm.uadd.with.overflow.i65",
            "llvm.uadd.with.overflow.i128",
            "llvm.uadd.with.overflow.i01",
            "llvm.uadd.with.overflow.i064",
            "llvm.uadd.with.overflow.i+21",
            "llvm.uadd.with.overflow.v4i21",
            "llvm.udiv.with.overflow.i21",
            "llvm.uadd.with.overflow.i21.suffix",
        ] {
            assert_eq!(integer_overflow_intrinsic(name), None);
            let mut invalid = m.clone();
            invalid.functions[1].name = name.into();
            invalid.functions[1].intrinsic = Some(name.into());
            rejects(
                &invalid,
                if name.contains('+') {
                    "assembler-safe spelling"
                } else {
                    "intrinsic declaration"
                },
            );
        }
        for change in 0..8 {
            let mut invalid = m.clone();
            let f = &mut invalid.functions[1];
            match change {
                0 => f.intrinsic = None,
                1 => f.signature.params[0] = 4,
                2 => f.signature.result = 2,
                3 => f.signature.param_attributes = vec![vec!["zeroext".into()], vec![]],
                4 => f.signature.result_attributes = vec!["zeroext".into()],
                5 => f.signature.abi = "fastcc".into(),
                6 => f.visibility = Visibility::Hidden,
                7 => f.signature.params.truncate(1),
                _ => unreachable!(),
            }
            rejects(
                &invalid,
                if change == 4 {
                    "integer extension attribute requires an integer"
                } else {
                    "intrinsic declaration"
                },
            );
        }
        let mut invalid = m.clone();
        invalid.functions[0].blocks[0].instructions[0].operation = Operation::Call {
            control_effects: Default::default(),
            callee: Operand::Symbol {
                ty: 3,
                name: m.functions[1].name.clone(),
            },
            signature: m.functions[1].signature.clone(),
            args: vec![value(7), value(9)],
        };
        rejects(&invalid, "intrinsic address");
        let mut invalid = m;
        invalid.types[2] = Type::Int { bits: 128 };
        rejects(&invalid, "overflow requires scalar");
    }

    #[test]
    fn trap_is_an_effect_without_a_result_and_keeps_all_source_blocks() {
        for (triple, target, opcode) in [
            (
                "x86_64-unknown-linux-gnu",
                super::super::Target::X86_64UnknownNone,
                "  ud2\n",
            ),
            (
                "aarch64-unknown-linux-gnu",
                super::super::Target::Aarch64UnknownNone,
                "  brk #1\n",
            ),
            (
                "riscv64-unknown-linux-gnu",
                super::super::Target::Riscv64UnknownNone,
                "  unimp\n",
            ),
        ] {
            let mut m = module();
            m.target.triple = triple.into();
            m.functions.push(builtin("llvm.trap", &[]));
            m.provenance.source_function_count += 1;
            m.functions[0].blocks[1].instructions.insert(
                0,
                Instruction {
                    result: None,
                    operation: Operation::Trap {},
                },
            );
            verify(&m).unwrap();
            let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            assert!(matches!(
                restored.functions[0].blocks[1].instructions[0].operation,
                Operation::Trap {}
            ));
            assert_eq!(restored.functions[0].blocks.len(), 4);
            assert_eq!(restored.functions[0].blocks[1].instructions.len(), 2);
            assert_eq!(
                restored.functions[1].intrinsic.as_deref(),
                Some("llvm.trap")
            );
            let assembly = super::super::native_codegen::emit(&restored, target).unwrap();
            assert_eq!(assembly.matches(opcode).count(), 1);
            assert!(!assembly.contains("call llvm.trap"));
            assert!(!assembly.contains("bl llvm.trap"));
            let mut invalid = m.clone();
            invalid.functions[0].blocks[1].instructions[0].result = Some(Value { id: 500, ty: 2 });
            rejects(&invalid, "trap cannot define an SSA value");
            let mut wire = serde_json::to_value(&m).unwrap();
            wire["functions"][0]["blocks"][1]["instructions"][0]["operation"]["callee"] =
                json!("foreign");
            assert!(
                serde_json::from_value::<NativeModule>(wire).is_err(),
                "trap must not accept hidden operands"
            );
        }
    }

    #[test]
    fn native_scalar_widths_keep_exact_layout_and_reject_unqualified_volatile_splits() {
        for (triple, target) in [
            (
                "x86_64-unknown-linux-gnu",
                super::super::Target::X86_64UnknownNone,
            ),
            (
                "aarch64-unknown-linux-gnu",
                super::super::Target::Aarch64UnknownNone,
            ),
            (
                "riscv64-unknown-linux-gnu",
                super::super::Target::Riscv64UnknownNone,
            ),
        ] {
            for width in 1_u16..=64 {
                let mut m = module();
                m.target.triple = triple.into();
                m.types[2] = Type::Int { bits: width };
                m.functions[0].blocks[0].instructions.splice(
                    0..0,
                    [
                        Instruction {
                            result: Some(Value { id: 500, ty: 3 }),
                            operation: Operation::Alloca {
                                size: 16,
                                alignment: 16,
                                source_layout: None,
                            },
                        },
                        Instruction {
                            result: None,
                            operation: Operation::Store {
                                pointer: value(500),
                                value: value(7),
                                alignment: 16,
                                volatile: false,
                            },
                        },
                        Instruction {
                            result: Some(Value { id: 501, ty: 2 }),
                            operation: Operation::Load {
                                pointer: value(500),
                                alignment: 16,
                                volatile: false,
                            },
                        },
                    ],
                );
                verify(&m).unwrap();
                let original_size = type_size(&m, 2).unwrap();
                super::super::native_codegen::emit(&m, target).unwrap();
                assert_eq!(type_size(&m, 2).unwrap(), original_size);
                assert!(original_size >= u64::from(width.div_ceil(8)));
                if !width.div_ceil(8).is_power_of_two() {
                    for index in [1, 2] {
                        let mut invalid = m.clone();
                        match &mut invalid.functions[0].blocks[0].instructions[index].operation {
                            Operation::Load { volatile, .. }
                            | Operation::Store { volatile, .. } => *volatile = true,
                            _ => unreachable!(),
                        }
                        verify(&invalid).unwrap();
                        let diagnostic =
                            super::super::native_codegen::emit(&invalid, target).unwrap_err();
                        assert!(
                            diagnostic.message.contains("odd-byte volatile access"),
                            "{}",
                            diagnostic.message
                        );
                    }
                }
            }
            let mut too_wide = module();
            too_wide.target.triple = triple.into();
            too_wide.types[2] = Type::Int { bits: 65 };
            verify(&too_wide).unwrap();
            assert!(super::super::native_codegen::emit(&too_wide, target)
                .unwrap_err()
                .message
                .contains("not implemented for type"));
        }
    }

    fn memory_module() -> NativeModule {
        let mut m = module();
        m.types.push(Type::Int { bits: 32 }); // 5.
        m.functions[0].blocks[0].instructions.insert(
            0,
            Instruction {
                result: Some(Value { id: 500, ty: 3 }),
                operation: Operation::Alloca {
                    size: 64,
                    alignment: 16,
                    source_layout: None,
                },
            },
        );
        m
    }

    #[test]
    fn preserves_exact_builtin_profiles_and_rejects_signature_and_identity_changes() {
        let profiles: [(&str, &[TypeId]); 10] = [
            ("llvm.trap", &[]),
            ("llvm.assume", &[1]),
            ("llvm.lifetime.start.p0", &[3]),
            ("llvm.lifetime.end.p0", &[3]),
            ("llvm.memset.p0.i32", &[3, 4, 5, 1]),
            ("llvm.memset.p0.i64", &[3, 4, 2, 1]),
            ("llvm.memcpy.p0.p0.i32", &[3, 3, 5, 1]),
            ("llvm.memcpy.p0.p0.i64", &[3, 3, 2, 1]),
            ("llvm.memmove.p0.p0.i32", &[3, 3, 5, 1]),
            ("llvm.memmove.p0.p0.i64", &[3, 3, 2, 1]),
        ];
        for (name, params) in profiles {
            assert!(is_builtin_intrinsic(name));
            let mut m = memory_module();
            m.functions.push(builtin(name, params));
            m.provenance.source_function_count += 1;
            verify(&m).unwrap();
            let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            assert_eq!(restored.functions[1].intrinsic.as_deref(), Some(name));
            assert_eq!(restored.provenance.source_function_count, 2);
            for (index, expected) in params.iter().enumerate() {
                let mut invalid = m.clone();
                // Change each parameter independently to a distinct integer
                // width; pointer parameters cannot silently become integers.
                invalid.functions[1].signature.params[index] = if *expected == 2 { 4 } else { 2 };
                rejects(&invalid, "intrinsic declaration");
            }
            let mut invalid = m.clone();
            invalid.functions[1].intrinsic = None;
            rejects(&invalid, "intrinsic declaration");
            invalid = m.clone();
            invalid.functions[1].intrinsic = Some("llvm.assume.wrong".into());
            rejects(&invalid, "intrinsic declaration");
            for visibility in [Visibility::Hidden, Visibility::Protected] {
                invalid = m.clone();
                invalid.functions[1].visibility = visibility;
                rejects(&invalid, "intrinsic declaration");
            }
            invalid = m.clone();
            invalid.functions[1].entry = Some(10);
            rejects(&invalid, "intrinsic declaration");
            invalid = m.clone();
            invalid.functions[1].signature.result = 1;
            rejects(&invalid, "intrinsic declaration");
            invalid = m.clone();
            invalid.functions[1].signature.abi = "sysv64".into();
            rejects(&invalid, "intrinsic declaration");
            invalid = m.clone();
            invalid.functions[1].signature.variadic = true;
            rejects(&invalid, "intrinsic declaration");
            invalid = m.clone();
            if params.is_empty() {
                invalid.functions[1].signature.params.push(2);
            } else {
                invalid.functions[1].signature.params.clear();
            }
            rejects(&invalid, "intrinsic declaration");
            invalid = m.clone();
            global(&mut invalid);
            invalid.globals[0].initializer.as_mut().unwrap().relocations = vec![Relocation {
                offset: 0,
                width: 64,
                symbol: name.into(),
                addend: 0,
                relative_to: None,
                block: None,
            }];
            rejects(&invalid, "intrinsic address");
        }
        for name in [
            "llvm.trap.extra",
            "llvm.assume.extra",
            "llvm.lifetime.start.p1",
            "llvm.lifetime.start",
            "llvm.memset.p0.i8",
            "llvm.memcpy.inline.p0.p0.i64",
            "llvm.memmove.p1.p0.i64",
            "llvm.memset.element.unordered.atomic.p0.i64",
        ] {
            assert!(!is_builtin_intrinsic(name));
            let mut m = memory_module();
            m.functions.push(builtin(name, &[3]));
            m.provenance.source_function_count += 1;
            rejects(&m, "intrinsic declaration");
        }
        let mut m = memory_module();
        m.functions
            .push(builtin("llvm.memset.p0.i64", &[3, 4, 2, 1]));
        m.provenance.source_function_count += 1;
        m.functions[1].signature.param_attributes =
            vec![vec![], vec![], vec!["zeroext".into()], vec![]];
        rejects(&m, "intrinsic declaration");
        m.functions[1].signature.param_attributes.clear();
        m.types.push(Type::Pointer { address_space: 1 });
        m.functions[1].signature.params[0] = 6;
        rejects(&m, "intrinsic declaration");
    }

    #[test]
    fn lifetime_requires_direct_alloca_or_poison_and_dominating_void_use() {
        for end in [false, true] {
            for pointer in [value(500), Operand::Poison { ty: 3 }] {
                let mut m = memory_module();
                m.functions[0].blocks[0].instructions.push(Instruction {
                    result: None,
                    operation: Operation::Lifetime { pointer, end },
                });
                verify(&m).unwrap();
                let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
                assert!(matches!(
                    restored.functions[0].blocks[0].instructions.last().unwrap().operation,
                    Operation::Lifetime { end: restored_end, .. } if restored_end == end
                ));
            }
        }
        for pointer in [Operand::Null { ty: 3 }, Operand::Undef { ty: 3 }] {
            let mut m = memory_module();
            m.functions[0].blocks[0].instructions.push(Instruction {
                result: None,
                operation: Operation::Lifetime {
                    pointer,
                    end: false,
                },
            });
            rejects(&m, "alloca SSA value or poison");
        }
        let mut m = memory_module();
        m.functions[0].signature.params.push(3);
        m.functions[0].params.push(Value { id: 600, ty: 3 });
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: None,
            operation: Operation::Lifetime {
                pointer: value(600),
                end: false,
            },
        });
        rejects(&m, "alloca SSA value or poison");
        for operation in [
            Operation::Gep {
                base: value(500),
                offset: integer(2, 0),
                inbounds: false,
            },
            Operation::Freeze { value: value(500) },
        ] {
            let mut m = memory_module();
            m.functions[0].blocks[0].instructions.extend([
                Instruction {
                    result: Some(Value { id: 501, ty: 3 }),
                    operation,
                },
                Instruction {
                    result: None,
                    operation: Operation::Lifetime {
                        pointer: value(501),
                        end: false,
                    },
                },
            ]);
            rejects(&m, "alloca SSA value or poison");
        }
        let mut m = memory_module();
        m.functions[0].blocks[0].instructions.insert(
            0,
            Instruction {
                result: None,
                operation: Operation::Lifetime {
                    pointer: value(500),
                    end: false,
                },
            },
        );
        rejects(&m, "does not dominate");
        let mut m = memory_module();
        let allocation = m.functions[0].blocks[0].instructions.remove(0);
        m.functions[0].blocks[1].instructions.insert(0, allocation);
        m.functions[0].blocks[2].instructions.push(Instruction {
            result: None,
            operation: Operation::Lifetime {
                pointer: value(500),
                end: true,
            },
        });
        rejects(&m, "does not dominate");
        let mut m = memory_module();
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 601, ty: 1 }),
            operation: Operation::Lifetime {
                pointer: value(500),
                end: false,
            },
        });
        rejects(&m, "lifetime cannot define");
        m.functions[0].blocks[0]
            .instructions
            .last_mut()
            .unwrap()
            .result = None;
        m.types.push(Type::Pointer { address_space: 1 });
        m.functions[0].blocks[0]
            .instructions
            .last_mut()
            .unwrap()
            .operation = Operation::Lifetime {
            pointer: Operand::Poison { ty: 6 },
            end: false,
        };
        rejects(&m, "address-space-zero pointer");
    }

    #[test]
    fn memory_intrinsics_preserve_widths_alignment_volatile_and_overlap_contracts() {
        for length_type in [2, 5] {
            for volatile in [false, true] {
                for allow_overlap in [false, true] {
                    let mut m = memory_module();
                    let max = if length_type == 2 {
                        u64::MAX
                    } else {
                        u64::from(u32::MAX)
                    };
                    m.functions[0].blocks[0].instructions.extend([
                        Instruction {
                            result: None,
                            operation: Operation::MemorySet {
                                destination: value(500),
                                value: integer(4, 255),
                                length: integer(length_type, max),
                                alignment: 1,
                                volatile,
                            },
                        },
                        Instruction {
                            result: None,
                            operation: Operation::MemoryCopy {
                                destination: value(500),
                                source: value(500),
                                length: integer(length_type, 0),
                                destination_alignment: 16,
                                source_alignment: 1_u64 << 32,
                                volatile,
                                allow_overlap,
                            },
                        },
                    ]);
                    verify(&m).unwrap();
                    let json = m.to_json().unwrap();
                    assert_eq!(
                        serde_json::to_value(&m).unwrap(),
                        serde_json::to_value(NativeModule::from_json(&json).unwrap()).unwrap()
                    );
                }
            }
        }
        let valid = Operation::MemorySet {
            destination: value(500),
            value: integer(4, 165),
            length: integer(2, 64),
            alignment: 1,
            volatile: false,
        };
        let mut m = memory_module();
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: None,
            operation: valid.clone(),
        });
        for align in [0, 3, (1_u64 << 32) + 1, u64::MAX] {
            let mut invalid = m.clone();
            if let Operation::MemorySet { alignment, .. } = &mut invalid.functions[0].blocks[0]
                .instructions
                .last_mut()
                .unwrap()
                .operation
            {
                *alignment = align;
            }
            rejects(&invalid, "alignment must be a power of two");
        }
        for length_type in [1, 4, 3] {
            let mut invalid = m.clone();
            if let Operation::MemorySet { length, .. } = &mut invalid.functions[0].blocks[0]
                .instructions
                .last_mut()
                .unwrap()
                .operation
            {
                *length = if length_type == 3 {
                    Operand::Null { ty: 3 }
                } else {
                    integer(length_type, 0)
                };
            }
            rejects(&invalid, "length requires i32 or i64");
        }
        let mut invalid = m.clone();
        if let Operation::MemorySet { value, .. } = &mut invalid.functions[0].blocks[0]
            .instructions
            .last_mut()
            .unwrap()
            .operation
        {
            *value = integer(2, 165);
        }
        rejects(&invalid, "fill requires an i8");
        let mut invalid = m.clone();
        invalid.functions[0].blocks[0]
            .instructions
            .last_mut()
            .unwrap()
            .result = Some(Value { id: 601, ty: 1 });
        rejects(&invalid, "memory operation cannot define");
        let mut invalid = m.clone();
        invalid.types.push(Type::Pointer { address_space: 1 });
        if let Operation::MemorySet { destination, .. } = &mut invalid.functions[0].blocks[0]
            .instructions
            .last_mut()
            .unwrap()
            .operation
        {
            *destination = Operand::Null { ty: 6 };
        }
        rejects(&invalid, "address-space-zero pointer");
        for (destination_alignment, source_alignment) in [(0, 1), (1, 0), (3, 1), (1, 3)] {
            let mut invalid = m.clone();
            invalid.functions[0].blocks[0]
                .instructions
                .last_mut()
                .unwrap()
                .operation = Operation::MemoryCopy {
                destination: value(500),
                source: value(500),
                length: integer(2, 8),
                destination_alignment,
                source_alignment,
                volatile: false,
                allow_overlap: true,
            };
            rejects(&invalid, "alignment must be a power of two");
        }
    }

    #[test]
    fn memory_operand_dominance_includes_dynamic_length_fill_and_both_pointers() {
        let mut m = memory_module();
        m.functions[0].blocks[2].instructions.push(Instruction {
            result: None,
            operation: Operation::MemorySet {
                destination: value(500),
                value: integer(4, 165),
                length: value(20),
                alignment: 1,
                volatile: false,
            },
        });
        rejects(&m, "does not dominate");
        let mut m = memory_module();
        m.functions[0].blocks[1].instructions.push(Instruction {
            result: Some(Value { id: 22, ty: 4 }),
            operation: Operation::Cast {
                kind: CastOp::Trunc,
                value: value(20),
            },
        });
        m.functions[0].blocks[2].instructions.push(Instruction {
            result: None,
            operation: Operation::MemorySet {
                destination: value(500),
                value: value(22),
                length: integer(2, 8),
                alignment: 1,
                volatile: false,
            },
        });
        rejects(&m, "does not dominate");
        for bad_destination in [false, true] {
            let mut m = memory_module();
            m.functions[0].blocks[1].instructions.push(Instruction {
                result: Some(Value { id: 501, ty: 3 }),
                operation: Operation::Alloca {
                    size: 8,
                    alignment: 1,
                    source_layout: None,
                },
            });
            m.functions[0].blocks[2].instructions.push(Instruction {
                result: None,
                operation: Operation::MemoryCopy {
                    destination: value(if bad_destination { 501 } else { 500 }),
                    source: value(if bad_destination { 500 } else { 501 }),
                    length: integer(2, 8),
                    destination_alignment: 1,
                    source_alignment: 1,
                    volatile: true,
                    allow_overlap: true,
                },
            });
            rejects(&m, "does not dominate");
        }
    }

    #[test]
    fn rejects_duplicate_definitions_blocks_and_symbols() {
        let mut m = module();
        m.functions[0].blocks[1].instructions[0]
            .result
            .as_mut()
            .unwrap()
            .id = 7;
        rejects(&m, "duplicate SSA");
        let mut m = module();
        m.functions[0].blocks[1].id = 10;
        rejects(&m, "duplicate block");
        let mut m = module();
        global(&mut m);
        m.globals[0].name = "choose".into();
        rejects(&m, "duplicate global/function symbol");
    }

    #[test]
    fn rejects_symbol_injection_and_missing_inventory() {
        for name in [
            "valid\n.globl injected",
            "name:ret",
            "a b",
            "1symbol",
            "é",
            "a\0b",
        ] {
            let mut m = module();
            m.functions[0].name = name.into();
            rejects(&m, "assembler-safe");
        }
        let mut m = module();
        m.provenance.source_function_count = 0;
        rejects(&m, "inventory");
        let mut m = module();
        m.provenance.input_sha256 = "unverified".into();
        rejects(&m, "SHA-256");
    }

    #[test]
    fn rejects_forward_use_and_branch_local_value_at_merge() {
        let mut m = module();
        m.functions[0].blocks[1].instructions[0].operation = Operation::Binary {
            kind: BinaryOp::Add,
            lhs: value(20),
            rhs: integer(2, 1),
            flags: vec![],
        };
        rejects(&m, "does not dominate");
        let mut m = module();
        m.functions[0].blocks[3].terminator = Terminator::Return {
            value: Some(value(20)),
        };
        rejects(&m, "does not dominate");
    }

    #[test]
    fn validates_phi_uses_on_edges_and_exact_predecessor_sets() {
        let mut m = module();
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[3].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[0].value = value(30);
        rejects(&m, "does not dominate");
        let mut m = module();
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[3].instructions[0].operation
        else {
            unreachable!()
        };
        incoming.pop();
        rejects(&m, "predecessor set");
        let mut m = module();
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[3].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[1].block = 20;
        rejects(&m, "duplicate predecessor");
    }

    #[test]
    fn accepts_loop_carried_phi_backedge_definition() {
        let mut m = module();
        let f = &mut m.functions[0];
        f.blocks = vec![
            Block {
                id: 10,
                instructions: vec![],
                terminator: Terminator::Jump { target: 20 },
            },
            Block {
                id: 20,
                instructions: vec![
                    Instruction {
                        result: Some(Value { id: 20, ty: 2 }),
                        operation: Operation::Phi {
                            incoming: vec![
                                PhiIncoming {
                                    block: 10,
                                    value: integer(2, 0),
                                },
                                PhiIncoming {
                                    block: 30,
                                    value: value(30),
                                },
                            ],
                        },
                    },
                    Instruction {
                        result: Some(Value { id: 21, ty: 1 }),
                        operation: Operation::ICmp {
                            predicate: IntPredicate::Ult,
                            lhs: value(20),
                            rhs: value(7),
                        },
                    },
                ],
                terminator: Terminator::Branch {
                    condition: value(21),
                    on_true: 30,
                    on_false: 40,
                },
            },
            Block {
                id: 30,
                instructions: vec![Instruction {
                    result: Some(Value { id: 30, ty: 2 }),
                    operation: Operation::Binary {
                        kind: BinaryOp::Add,
                        lhs: value(20),
                        rhs: integer(2, 1),
                        flags: vec![],
                    },
                }],
                terminator: Terminator::Jump { target: 20 },
            },
            Block {
                id: 40,
                instructions: vec![],
                terminator: Terminator::Return {
                    value: Some(value(20)),
                },
            },
        ];
        verify(&m).unwrap();
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[1].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[0].value = value(30);
        rejects(&m, "does not dominate");
    }

    #[test]
    fn rejects_unknown_blocks_values_and_out_of_range_types_without_panicking() {
        let mut m = module();
        m.functions[0].blocks[1].terminator = Terminator::Jump { target: usize::MAX };
        rejects(&m, "unknown block");
        let mut m = module();
        m.functions[0].blocks[3].terminator = Terminator::Return {
            value: Some(value(usize::MAX)),
        };
        rejects(&m, "undefined SSA");
        let mut m = module();
        m.functions[0].params[0].ty = usize::MAX;
        rejects(&m, "out of bounds");
        let mut m = module();
        m.functions[0].blocks[0].instructions[0]
            .result
            .as_mut()
            .unwrap()
            .ty = 0;
        rejects(&m, "unsized");
    }

    #[test]
    fn checks_all_dead_blocks_but_dominance_is_vacuous_there() {
        let mut m = module();
        m.functions[0].blocks.push(Block {
            id: 999,
            instructions: vec![],
            terminator: Terminator::Return {
                value: Some(value(20)),
            },
        });
        verify(&m).unwrap();
        m.functions[0].blocks.last_mut().unwrap().terminator = Terminator::Return {
            value: Some(value(111)),
        };
        rejects(&m, "undefined SSA");
    }

    #[test]
    fn computes_frontend_allocation_stride_and_packed_layout() {
        let mut m = module();
        m.types.extend([
            Type::Int { bits: 24 },
            Type::Array { element: 5, len: 3 },
            Type::Struct {
                fields: vec![4, 2],
                packed: false,
            },
            Type::Struct {
                fields: vec![4, 2],
                packed: true,
            },
            Type::Pointer { address_space: 1 },
        ]);
        m.target.data_layout.push_str("-p1:32:32");
        assert_eq!(type_size(&m, 5).unwrap(), 4);
        assert_eq!(type_size(&m, 6).unwrap(), 12);
        assert_eq!(type_size(&m, 7).unwrap(), 16);
        assert_eq!(type_size(&m, 8).unwrap(), 9);
        assert_eq!(type_alignment(&m, 8).unwrap(), 1);
        assert_eq!(type_size(&m, 9).unwrap(), 4);
        let mut m = module();
        m.target.data_layout = "e-p:64:64".into();
        assert_eq!(
            type_alignment(&m, 2).unwrap(),
            4,
            "LLVM default i64 ABI alignment"
        );
    }

    fn aggregate_module() -> NativeModule {
        let mut m = module();
        m.types.extend([
            Type::Array { element: 2, len: 2 }, // 5
            Type::Struct {
                fields: vec![4, 5, 3],
                packed: true,
            }, // 6
            Type::Struct {
                fields: vec![6, 2],
                packed: false,
            }, // 7
            Type::Array { element: 7, len: 2 }, // 8
            Type::Struct {
                fields: vec![],
                packed: false,
            }, // 9
            Type::Array {
                element: 9,
                len: u64::MAX,
            }, // 10
            Type::Float { bits: 32 },           // 11
            Type::Struct {
                fields: vec![11, 4],
                packed: false,
            }, // 12
        ]);
        m
    }

    fn aggregate_constant() -> Operand {
        Operand::Aggregate {
            ty: 6,
            elements: vec![
                integer(4, 7),
                Operand::Aggregate {
                    ty: 5,
                    elements: vec![integer(2, 8), integer(2, 9)],
                },
                Operand::Null { ty: 3 },
            ],
        }
    }

    fn aggregate_constant_instruction(m: &mut NativeModule, value: Operand) {
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 100, ty: 6 }),
            operation: Operation::Freeze { value },
        });
    }

    #[test]
    fn aggregate_leaves_keep_original_packed_offsets_allocation_stride_and_float_types() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            let mut m = aggregate_module();
            m.target.triple = target.into();
            let first = vec![(4, 0), (2, 1), (2, 9), (3, 17), (2, 32)];
            assert_eq!(type_size(&m, 6).unwrap(), 25);
            assert_eq!(type_size(&m, 7).unwrap(), 40);
            assert_eq!(value_leaf_layout(&m, 7).unwrap(), first);
            let expected = first
                .iter()
                .copied()
                .chain(first.iter().map(|(ty, offset)| (*ty, offset + 40)))
                .collect::<Vec<_>>();
            assert_eq!(value_leaf_layout(&m, 8).unwrap(), expected);
            assert_eq!(value_leaf_layout(&m, 12).unwrap(), [(11, 0), (4, 4)]);
            assert!(value_leaf_layout(&m, 9).unwrap().is_empty());
            assert!(value_leaf_layout(&m, 10).unwrap().is_empty());
            assert_eq!(aggregate_element_type(&m, 8, &[1, 0, 1, 1]).unwrap(), 2);
            let bulk = value_leaf_layouts(&m, &[8, 8, 0]).unwrap();
            assert_eq!(bulk[&8], expected);
            for ty in [2, 3, 4, 5, 6, 7, 8] {
                assert!(bulk.contains_key(&ty));
            }
            assert!(!bulk.contains_key(&0));
            assert!(
                !bulk.contains_key(&12),
                "unused value types are not flattened"
            );
            verify(&m).unwrap();
        }
        let mut m = aggregate_module();
        m.types.extend([
            Type::Int { bits: 24 }, // 13
            Type::Array {
                element: 13,
                len: 3,
            }, // 14
            Type::Struct {
                fields: vec![4, 13, 4],
                packed: true,
            }, // 15
        ]);
        assert_eq!(
            value_leaf_layout(&m, 14).unwrap(),
            [(13, 0), (13, 4), (13, 8)]
        );
        assert_eq!(
            value_leaf_layout(&m, 15).unwrap(),
            [(4, 0), (13, 1), (4, 5)]
        );
    }

    #[test]
    fn aggregate_paths_reject_empty_scalar_and_out_of_bounds_selections() {
        let m = aggregate_module();
        for (ty, indices, message) in [
            (6, vec![], "nonempty"),
            (6, vec![3], "struct index"),
            (6, vec![u64::MAX], "struct index"),
            (5, vec![2], "array index"),
            (6, vec![1, 2], "array index"),
            (6, vec![0, 0], "struct or array"),
            (2, vec![0], "struct or array"),
            (usize::MAX, vec![0], "out of bounds"),
        ] {
            assert!(aggregate_element_type(&m, ty, &indices)
                .unwrap_err()
                .message
                .contains(message));
        }
        assert!(value_leaf_layout(&m, 0)
            .unwrap_err()
            .message
            .contains("unsized"));
        assert!(value_leaf_layouts(&m, &[usize::MAX])
            .unwrap_err()
            .message
            .contains("out of bounds"));
    }

    #[test]
    fn aggregate_layout_walk_has_no_depth_cap_or_empty_array_element_expansion() {
        let mut m = aggregate_module();
        let huge = m.types.len();
        m.types.push(Type::Array {
            element: 4,
            len: u64::MAX,
        });
        let empty = m.types.len();
        m.types.push(Type::Array {
            element: huge,
            len: 0,
        });
        let values = value_leaf_layouts(&m, &[empty]).unwrap();
        assert_eq!(values.len(), 1);
        assert!(values[&empty].is_empty());
        let mut ty = 2;
        for _ in 0..5000 {
            let next = m.types.len();
            m.types.push(Type::Struct {
                fields: vec![ty],
                packed: false,
            });
            ty = next;
        }
        assert_eq!(value_leaf_layout(&m, ty).unwrap(), [(2, 0)]);
        let overflow = m.types.len();
        m.types.push(Type::Array {
            element: 2,
            len: u64::MAX,
        });
        assert!(value_leaf_layout(&m, overflow)
            .unwrap_err()
            .message
            .contains("overflows"));
    }

    #[test]
    fn aggregate_constants_are_typed_compact_and_validate_all_nested_symbols() {
        let mut m = aggregate_module();
        aggregate_constant_instruction(&mut m, aggregate_constant());
        verify(&m).unwrap();
        let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        verify(&restored).unwrap();
        assert!(matches!(
            restored.functions[0].blocks[0].instructions[1].operation,
            Operation::Freeze {
                value: Operand::Aggregate { ty: 6, .. }
            }
        ));
        for pointer in [
            Operand::Symbol {
                ty: 3,
                name: "choose".into(),
            },
            Operand::SymbolOffset {
                ty: 3,
                name: "choose".into(),
                addend: i64::MIN,
            },
            Operand::PointerBits {
                ty: 3,
                bits: u64::MAX.to_string(),
            },
            Operand::Undef { ty: 3 },
            Operand::Poison { ty: 3 },
        ] {
            let mut m = aggregate_module();
            let Operand::Aggregate { mut elements, .. } = aggregate_constant() else {
                unreachable!()
            };
            elements[2] = pointer;
            aggregate_constant_instruction(&mut m, Operand::Aggregate { ty: 6, elements });
            verify(&m).unwrap();
        }
        let mut m = aggregate_module();
        aggregate_constant_instruction(&mut m, Operand::AggregateZero { ty: 6 });
        verify(&m).unwrap();
        let mut m = aggregate_module();
        let mut constant = aggregate_constant();
        let Operand::Aggregate { elements, .. } = &mut constant else {
            unreachable!()
        };
        elements[1] = Operand::AggregateZero { ty: 5 };
        aggregate_constant_instruction(&mut m, constant);
        verify(&m).unwrap();
        for constant in [
            Operand::AggregateZero { ty: 9 },
            Operand::Aggregate {
                ty: 9,
                elements: vec![],
            },
            Operand::AggregateZero { ty: 10 },
        ] {
            let mut m = aggregate_module();
            let ty = match &constant {
                Operand::Aggregate { ty, .. } | Operand::AggregateZero { ty } => *ty,
                _ => unreachable!(),
            };
            m.functions[0].blocks[0].instructions.push(Instruction {
                result: Some(Value { id: 100, ty }),
                operation: Operation::Freeze { value: constant },
            });
            verify(&m).unwrap();
            let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            verify(&restored).unwrap();
        }
    }

    #[test]
    fn aggregate_constants_reject_hidden_ssa_arity_type_and_literal_errors() {
        for (value, message) in [
            (
                Operand::AggregateZero { ty: 2 },
                "struct, array or fixed vector",
            ),
            (
                Operand::Aggregate {
                    ty: 2,
                    elements: vec![],
                },
                "struct, array or fixed vector",
            ),
            (
                Operand::Aggregate {
                    ty: 6,
                    elements: vec![],
                },
                "field count",
            ),
            (
                Operand::Aggregate {
                    ty: 5,
                    elements: vec![integer(2, 0)],
                },
                "element count",
            ),
        ] {
            let mut m = aggregate_module();
            aggregate_constant_instruction(&mut m, value);
            rejects(&m, message);
        }
        for (nested, message) in [
            (Operand::Value { id: 7 }, "contains an SSA value"),
            (integer(4, 1), "type mismatch"),
            (
                Operand::Int {
                    ty: 2,
                    bits: "18446744073709551616".into(),
                },
                "bit width",
            ),
            (
                Operand::AggregateZero { ty: 3 },
                "struct, array or fixed vector",
            ),
        ] {
            let mut m = aggregate_module();
            let mut constant = aggregate_constant();
            let Operand::Aggregate { elements, .. } = &mut constant else {
                unreachable!()
            };
            let Operand::Aggregate { elements, .. } = &mut elements[1] else {
                unreachable!()
            };
            elements[0] = nested;
            aggregate_constant_instruction(&mut m, constant);
            rejects(&m, message);
        }
        let mut m = aggregate_module();
        let mut constant = aggregate_constant();
        let Operand::Aggregate { elements, .. } = &mut constant else {
            unreachable!()
        };
        elements[2] = Operand::Symbol {
            ty: 3,
            name: "missing".into(),
        };
        aggregate_constant_instruction(&mut m, constant);
        rejects(&m, "unknown symbol");
    }

    fn aggregate_phi_module() -> NativeModule {
        let mut m = module();
        m.types.push(Type::Struct {
            fields: vec![2, 2],
            packed: false,
        });
        for (block, scalar, aggregate) in [(1, 20, 25), (2, 30, 35)] {
            m.functions[0].blocks[block].instructions.push(Instruction {
                result: Some(Value {
                    id: aggregate,
                    ty: 5,
                }),
                operation: Operation::InsertValue {
                    aggregate: Operand::AggregateZero { ty: 5 },
                    value: value(scalar),
                    indices: vec![0],
                },
            });
        }
        m.functions[0].blocks[3].instructions = vec![
            Instruction {
                result: Some(Value { id: 45, ty: 5 }),
                operation: Operation::Phi {
                    incoming: vec![
                        PhiIncoming {
                            block: 20,
                            value: value(25),
                        },
                        PhiIncoming {
                            block: 30,
                            value: value(35),
                        },
                    ],
                },
            },
            Instruction {
                result: Some(Value { id: 46, ty: 5 }),
                operation: Operation::Freeze { value: value(45) },
            },
            Instruction {
                result: Some(Value { id: 47, ty: 5 }),
                operation: Operation::Select {
                    condition: value(8),
                    on_true: value(46),
                    on_false: Operand::AggregateZero { ty: 5 },
                },
            },
            Instruction {
                result: Some(Value { id: 40, ty: 2 }),
                operation: Operation::ExtractValue {
                    aggregate: value(47),
                    indices: vec![0],
                },
            },
        ];
        m
    }

    #[test]
    fn aggregate_ssa_phi_freeze_select_and_extraction_keep_dominance_checks() {
        let m = aggregate_phi_module();
        verify(&m).unwrap();
        let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        verify(&restored).unwrap();
        let mut invalid = m.clone();
        let Operation::Phi { incoming } =
            &mut invalid.functions[0].blocks[3].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[0].value = value(35);
        rejects(&invalid, "does not dominate");
        let mut invalid = m.clone();
        invalid.functions[0].blocks[3].instructions[1].operation =
            Operation::Freeze { value: value(47) };
        rejects(&invalid, "does not dominate");
        for indices in [vec![], vec![2], vec![0, 0]] {
            let mut invalid = m.clone();
            let Operation::ExtractValue { indices: path, .. } =
                &mut invalid.functions[0].blocks[3].instructions[3].operation
            else {
                unreachable!()
            };
            *path = indices;
            assert!(verify(&invalid).is_err());
        }
        let mut invalid = m;
        invalid.functions[0].blocks[3].instructions[3]
            .result
            .as_mut()
            .unwrap()
            .ty = 4;
        rejects(&invalid, "type mismatch");
    }

    #[test]
    fn aggregate_insertion_requires_exact_selected_value_and_result_types() {
        let m = aggregate_phi_module();
        for indices in [vec![], vec![2], vec![0, 0]] {
            let mut invalid = m.clone();
            let Operation::InsertValue { indices: path, .. } =
                &mut invalid.functions[0].blocks[1].instructions[1].operation
            else {
                unreachable!()
            };
            *path = indices;
            assert!(verify(&invalid).is_err());
        }
        let mut invalid = m.clone();
        let Operation::InsertValue { value, .. } =
            &mut invalid.functions[0].blocks[1].instructions[1].operation
        else {
            unreachable!()
        };
        *value = integer(4, 0);
        rejects(&invalid, "type mismatch");
        let mut invalid = m;
        invalid.functions[0].blocks[1].instructions[1]
            .result
            .as_mut()
            .unwrap()
            .ty = 2;
        rejects(&invalid, "type mismatch");
    }

    #[test]
    fn aggregate_memory_values_and_nested_subaggregate_paths_remain_typed() {
        let mut m = aggregate_module();
        m.functions[0].blocks[0].instructions.extend([
            Instruction {
                result: Some(Value { id: 500, ty: 3 }),
                operation: Operation::Alloca {
                    size: 25,
                    alignment: 1,
                    source_layout: None,
                },
            },
            Instruction {
                result: None,
                operation: Operation::Store {
                    pointer: value(500),
                    value: aggregate_constant(),
                    alignment: 1,
                    volatile: false,
                },
            },
            Instruction {
                result: Some(Value { id: 501, ty: 6 }),
                operation: Operation::Load {
                    pointer: value(500),
                    alignment: 1,
                    volatile: false,
                },
            },
            Instruction {
                result: Some(Value { id: 502, ty: 5 }),
                operation: Operation::ExtractValue {
                    aggregate: value(501),
                    indices: vec![1],
                },
            },
            Instruction {
                result: Some(Value { id: 503, ty: 6 }),
                operation: Operation::InsertValue {
                    aggregate: value(501),
                    value: value(502),
                    indices: vec![1],
                },
            },
            Instruction {
                result: Some(Value { id: 504, ty: 2 }),
                operation: Operation::ExtractValue {
                    aggregate: value(503),
                    indices: vec![1, 1],
                },
            },
        ]);
        verify(&m).unwrap();
        let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        verify(&restored).unwrap();
        let mut invalid = m;
        let Operation::InsertValue {
            value: inserted, ..
        } = &mut invalid.functions[0].blocks[0].instructions[5].operation
        else {
            unreachable!()
        };
        *inserted = Operand::AggregateZero { ty: 6 };
        rejects(&invalid, "type mismatch");
    }

    #[test]
    fn rejects_recursive_unsized_and_overflowing_type_layouts() {
        let mut m = module();
        m.types.push(Type::Array { element: 5, len: 1 });
        rejects(&m, "recursive by-value");
        let mut m = module();
        m.types.push(Type::Array { element: 0, len: 0 });
        rejects(&m, "array element is unsized");
        let mut m = module();
        m.types.push(Type::Array {
            element: 2,
            len: u64::MAX,
        });
        rejects(&m, "overflows");
        let mut m = module();
        m.types.push(Type::Array {
            element: usize::MAX,
            len: 1,
        });
        rejects(&m, "out of bounds");
        let mut m = module();
        m.target.pointer_bits = 32;
        rejects(&m, "pointer width");
    }

    #[test]
    fn validates_global_extent_and_relocation_ranges_symbols_and_overlap() {
        let mut m = module();
        global(&mut m);
        m.globals[0]
            .initializer
            .as_mut()
            .unwrap()
            .relocations
            .push(Relocation {
                offset: 0,
                width: 64,
                symbol: "choose".into(),
                addend: 0,
                relative_to: None,
                block: None,
            });
        verify(&m).unwrap();
        m.globals[0].initializer.as_mut().unwrap().relocations[0].offset = 1;
        rejects(&m, "beyond initializer");
        let mut m = module();
        global(&mut m);
        m.globals[0].initializer.as_mut().unwrap().relocations = vec![
            Relocation {
                offset: 0,
                width: 32,
                symbol: "choose".into(),
                addend: 0,
                relative_to: None,
                block: None,
            },
            Relocation {
                offset: 2,
                width: 32,
                symbol: "choose".into(),
                addend: 0,
                relative_to: None,
                block: None,
            },
        ];
        rejects(&m, "overlapping");
        let mut m = module();
        global(&mut m);
        m.globals[0].initializer.as_mut().unwrap().relocations = vec![Relocation {
            offset: 0,
            width: 64,
            symbol: "missing".into(),
            addend: 0,
            relative_to: None,
            block: None,
        }];
        rejects(&m, "unknown symbol");
        let mut m = module();
        global(&mut m);
        m.globals[0].initializer.as_mut().unwrap().bytes.pop();
        rejects(&m, "byte extent");
    }

    fn return_storage_module(param: usize) -> NativeModule {
        let mut m = module();
        let storage_ty = m.types.len();
        m.types.push(Type::Struct {
            fields: vec![2, 2, 2],
            packed: false,
        });
        let function = &mut m.functions[0];
        function.name = "make_result".into();
        function.signature = Signature {
            params: vec![3, 3],
            result: 0,
            abi: "c".into(),
            variadic: false,
            param_attributes: vec![],
            result_attributes: vec![],
            argument_storage: Vec::new(),
            return_storage: Some(ReturnStorage {
                param,
                ty: storage_ty,
            }),
        };
        function.params = vec![Value { id: 7, ty: 3 }, Value { id: 8, ty: 3 }];
        function.blocks = vec![Block {
            id: 10,
            instructions: vec![Instruction {
                result: None,
                operation: Operation::Store {
                    pointer: value(7 + param),
                    value: integer(2, 42),
                    alignment: 8,
                    volatile: false,
                },
            }],
            terminator: Terminator::Return { value: None },
        }];
        let mut caller = function.clone();
        caller.name = "forward_result".into();
        caller.blocks[0].instructions = vec![Instruction {
            result: None,
            operation: Operation::Call {
                control_effects: Default::default(),
                callee: Operand::Symbol {
                    ty: 3,
                    name: "make_result".into(),
                },
                signature: function.signature.clone(),
                args: vec![value(7), value(8)],
            },
        }];
        m.functions.push(caller);
        m.provenance.source_function_count = m.functions.len();
        m
    }

    #[test]
    fn byval_requires_exact_ordinary_call_and_sized_aligned_payload() {
        let mut m = return_storage_module(1);
        let sig = &mut m.functions[0].signature;
        let ty = sig.return_storage.take().unwrap().ty;
        sig.argument_storage.push(ArgumentStorage { param: 1, ty, alignment: 8 });
        m.functions[1].signature.return_storage = None;
        fn call(m: &mut NativeModule) -> &mut Signature {
            let Operation::Call { signature, .. } = &mut m.functions[1].blocks[0].instructions[0].operation else { unreachable!() };
            signature
        }
        *call(&mut m) = m.functions[0].signature.clone();
        verify(&m).unwrap();
        let encoded = serde_json::to_value(&m).unwrap();
        assert!(encoded["functions"][1]["signature"].get("argument_storage").is_none());
        verify(&serde_json::from_value(encoded).unwrap()).unwrap();
        let mut strict = m.clone();
        strict.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        verify(&strict).unwrap();
        let fp = strict.types.len();
        strict.types.push(Type::Float { bits: 64 });
        strict.types[ty] = Type::Array { element: fp, len: 3 };
        assert!(verify(&strict).is_err());
        strict.target.strict_fp_profile = None;
        verify(&strict).unwrap();
        for edit in 0..8 {
            let mut invalid = m.clone();
            let copies = &mut call(&mut invalid).argument_storage;
            match edit {
                0 => copies.clear(),
                1 => copies[0].alignment = 16,
                2 => copies[0].param = 0,
                3 => copies.push(copies[0].clone()),
                4 => copies[0].ty = 2,
                5 => invalid.types[ty] = Type::Array { element: 2, len: 0 },
                6 => invalid.target.triple = "aarch64-unknown-linux-gnu".into(),
                _ => invalid.functions[0].control_effects.returns_twice = true,
            }
            assert!(verify(&invalid).is_err(), "unexpected byval acceptance {edit}");
        }
    }

    #[test]
    fn typed_return_storage_preserves_positions_and_sized_memory_types_on_all_targets() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            for param in [0, 1] {
                let mut m = return_storage_module(param);
                m.target.triple = target.into();
                let array = m.types.len();
                m.types.push(Type::Array {
                    element: 4,
                    len: 25,
                });
                let packed = m.types.len();
                m.types.push(Type::Struct {
                    fields: vec![4, 2],
                    packed: true,
                });
                let empty = m.types.len();
                m.types.push(Type::Struct {
                    fields: vec![],
                    packed: false,
                });
                let float = m.types.len();
                m.types.push(Type::Float { bits: 64 });
                for ty in [2, 3, 5, array, packed, empty, float] {
                    m.functions[0].signature.return_storage.as_mut().unwrap().ty = ty;
                    let signature = m.functions[0].signature.clone();
                    m.functions[1].signature = signature.clone();
                    let Operation::Call {
                        signature: call, ..
                    } = &mut m.functions[1].blocks[0].instructions[0].operation
                    else {
                        unreachable!()
                    };
                    *call = signature;
                    verify(&m).unwrap();
                    let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
                    verify(&restored).unwrap();
                    assert_eq!(
                        restored.functions[0].signature.return_storage,
                        Some(ReturnStorage { param, ty })
                    );
                    assert_eq!(restored.functions[0].signature.params, vec![3, 3]);
                    assert_eq!(restored.functions[0].signature.result, 0);
                    let mut declaration = restored;
                    declaration.functions[0].entry = None;
                    declaration.functions[0].blocks.clear();
                    verify(&declaration).unwrap();
                }
            }
        }
        assert!(module().functions[0].signature.return_storage.is_none());
    }

    #[test]
    fn return_storage_rejects_invalid_positions_pointer_profiles_results_and_payloads() {
        let mut invalid = return_storage_module(0);
        invalid.functions[0]
            .signature
            .return_storage
            .as_mut()
            .unwrap()
            .param = 2;
        rejects(&invalid, "first or second parameter");
        let mut invalid = return_storage_module(1);
        invalid.functions[0].signature.params.pop();
        rejects(&invalid, "missing from fixed signature");
        let mut invalid = return_storage_module(0);
        invalid.functions[0].signature.params[0] = 2;
        rejects(&invalid, "address-space-zero pointer parameter");
        let mut invalid = return_storage_module(0);
        let nonzero_space = invalid.types.len();
        invalid.types.push(Type::Pointer { address_space: 1 });
        invalid.functions[0].signature.params[0] = nonzero_space;
        rejects(&invalid, "address-space-zero pointer parameter");
        let mut invalid = return_storage_module(0);
        invalid.functions[0].signature.result = 2;
        rejects(&invalid, "requires a void result");
        let mut invalid = return_storage_module(0);
        invalid.functions[0]
            .signature
            .return_storage
            .as_mut()
            .unwrap()
            .ty = invalid.types.len();
        rejects(&invalid, "out of bounds");
        let mut invalid = return_storage_module(0);
        invalid.functions[0]
            .signature
            .return_storage
            .as_mut()
            .unwrap()
            .ty = 0;
        rejects(&invalid, "unsized");
        let mut invalid = return_storage_module(0);
        let function_ty = invalid.types.len();
        invalid.types.push(Type::Function {
            signature: module().functions[0].signature.clone(),
        });
        invalid.functions[0]
            .signature
            .return_storage
            .as_mut()
            .unwrap()
            .ty = function_ty;
        rejects(&invalid, "unsized");
    }

    #[test]
    fn return_storage_has_one_typed_contract_and_cannot_be_encoded_as_an_erased_string() {
        for attribute in ["sret", "byval", "byref", "returned", "inreg", "nest"] {
            let mut invalid = return_storage_module(0);
            invalid.functions[0].signature.param_attributes = vec![vec![attribute.into()], vec![]];
            rejects(&invalid, "unsupported imported ABI attribute");
        }
        for attribute in ["signext", "zeroext"] {
            let mut invalid = return_storage_module(0);
            invalid.functions[0].signature.param_attributes = vec![vec![attribute.into()], vec![]];
            rejects(&invalid, "integer extension attribute requires an integer");
        }
        let original = serde_json::to_value(return_storage_module(0)).unwrap();
        let mut invalid = original.clone();
        invalid["functions"][0]["signature"]["return_storage"] =
            json!([{"param":0,"ty":5},{"param":1,"ty":5}]);
        assert!(serde_json::from_value::<NativeModule>(invalid).is_err());
        for field in ["alignment", "second_param", "copy", "zero_initialize"] {
            let mut invalid = original.clone();
            invalid["functions"][0]["signature"]["return_storage"][field] = json!(1);
            assert!(serde_json::from_value::<NativeModule>(invalid).is_err());
        }
    }

    #[test]
    fn direct_calls_reject_erased_moved_or_differently_typed_return_storage() {
        for mismatch in ["erase", "move", "storage_type"] {
            let mut invalid = return_storage_module(0);
            let array = invalid.types.len();
            invalid.types.push(Type::Array { element: 2, len: 3 });
            assert_eq!(
                type_size(&invalid, array).unwrap(),
                type_size(&invalid, 5).unwrap()
            );
            let Operation::Call { signature, .. } =
                &mut invalid.functions[1].blocks[0].instructions[0].operation
            else {
                unreachable!()
            };
            match mismatch {
                "erase" => signature.return_storage = None,
                "move" => signature.return_storage.as_mut().unwrap().param = 1,
                "storage_type" => signature.return_storage.as_mut().unwrap().ty = array,
                _ => unreachable!(),
            }
            rejects(&invalid, "direct callee symbol/signature mismatch");
        }
        let mut invalid = return_storage_module(0);
        invalid.functions[0].signature.return_storage = None;
        rejects(&invalid, "direct callee symbol/signature mismatch");
    }

    fn return_storage_alias_module() -> NativeModule {
        let mut m = return_storage_module(0);
        let mut bare = m.functions[0].signature.clone();
        bare.return_storage = None;
        let function_ty = m.types.len();
        m.types.push(Type::Function { signature: bare });
        m.aliases.push(Alias {
            name: "result_alias".into(),
            ty: function_ty,
            aliasee: "make_result".into(),
            linkage: "external".into(),
            visibility: Visibility::Default,
        });
        m.provenance.source_alias_count = 1;
        let Operation::Call { callee, .. } =
            &mut m.functions[1].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *callee = Operand::Symbol {
            ty: function_ty,
            name: "result_alias".into(),
        };
        m
    }

    #[test]
    fn alias_and_bare_function_types_preserve_the_real_return_storage_call_contract() {
        let m = return_storage_alias_module();
        verify(&m).unwrap();
        let mut direct = m.clone();
        let Operation::Call { callee, .. } =
            &mut direct.functions[1].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        let Operand::Symbol { name, .. } = callee else {
            unreachable!()
        };
        *name = "make_result".into();
        verify(&direct).unwrap();
        for mismatch in ["erase", "move", "storage_type"] {
            let mut invalid = m.clone();
            let Operation::Call { signature, .. } =
                &mut invalid.functions[1].blocks[0].instructions[0].operation
            else {
                unreachable!()
            };
            match mismatch {
                "erase" => signature.return_storage = None,
                "move" => signature.return_storage.as_mut().unwrap().param = 1,
                "storage_type" => signature.return_storage.as_mut().unwrap().ty = 2,
                _ => unreachable!(),
            }
            rejects(&invalid, "direct callee symbol/signature mismatch");
        }
        let mut invalid = m;
        let Type::Function { signature } = &mut invalid.types[6] else {
            unreachable!()
        };
        signature.return_storage = Some(ReturnStorage { param: 1, ty: 5 });
        rejects(&invalid, "function alias ABI contract mismatch");
    }

    #[test]
    fn attributed_function_values_check_storage_and_indirect_calls_keep_their_contract() {
        let mut m = return_storage_module(0);
        let function_ty = m.types.len();
        m.types.push(Type::Function {
            signature: m.functions[0].signature.clone(),
        });
        let Operation::Call { callee, .. } =
            &mut m.functions[1].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *callee = Operand::Symbol {
            ty: function_ty,
            name: "make_result".into(),
        };
        verify(&m).unwrap();
        let mut invalid = m.clone();
        let Type::Function { signature } = &mut invalid.types[function_ty] else {
            unreachable!()
        };
        signature.return_storage.as_mut().unwrap().param = 1;
        rejects(
            &invalid,
            "function symbol type does not match its declaration",
        );
        let Operation::Call { callee, .. } =
            &mut m.functions[1].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *callee = value(8);
        verify(&m).unwrap();
        let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        let Operation::Call { signature, .. } =
            &restored.functions[1].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        assert_eq!(
            signature.return_storage,
            Some(ReturnStorage { param: 0, ty: 5 })
        );
    }

    #[test]
    fn exact_builtin_signatures_reject_a_return_storage_contract() {
        let mut m = module();
        m.functions.push(builtin("llvm.lifetime.start.p0", &[3]));
        m.provenance.source_function_count += 1;
        m.functions[1].signature.return_storage = Some(ReturnStorage { param: 0, ty: 2 });
        rejects(&m, "invalid or unsupported intrinsic declaration");
    }

    #[test]
    fn checks_direct_call_signatures_and_extension_attributes() {
        let mut m = module();
        let signature = m.functions[0].signature.clone();
        m.functions.push(Function {
            control_effects: Default::default(),
            name: "external".into(),
            linkage: "external".into(),
            visibility: Visibility::Default,
            comdat: None,
            alignment: 0,
            signature: signature.clone(),
            params: vec![Value { id: 0, ty: 2 }],
            entry: None,
            blocks: vec![],
            managed_method: None,
            source_abi: None,
            call_target_constraints: Vec::new(),
            intrinsic: None,
            exception_handling: None,
        });
        m.provenance.source_function_count = 2;
        m.functions[0].blocks[3].instructions.push(Instruction {
            result: Some(Value { id: 41, ty: 2 }),
            operation: Operation::Call {
                control_effects: Default::default(),
                callee: Operand::Symbol {
                    ty: 3,
                    name: "external".into(),
                },
                signature,
                args: vec![value(40)],
            },
        });
        m.functions[0].blocks[3].terminator = Terminator::Return {
            value: Some(value(41)),
        };
        verify(&m).unwrap();
        let Operation::Call { signature, .. } =
            &mut m.functions[0].blocks[3].instructions[1].operation
        else {
            unreachable!()
        };
        signature.param_attributes = vec![vec!["signext".into()]];
        rejects(&m, "callee symbol/signature mismatch");
        m.functions[1].signature.param_attributes = vec![vec!["signext".into()]];
        verify(&m).unwrap();
        m.functions[1].signature.param_attributes = vec![vec!["byval".into()]];
        let Operation::Call { signature, .. } =
            &mut m.functions[0].blocks[3].instructions[1].operation
        else {
            unreachable!()
        };
        signature.param_attributes = vec![vec!["byval".into()]];
        rejects(&m, "unsupported imported ABI");
    }

    fn bare_i32_argument_module() -> NativeModule {
        let mut m = module();
        m.types.push(Type::Int { bits: 32 });
        m.functions = serde_json::from_value(json!([
            {"name":"caller","linkage":"external",
             "signature":{"params":[4,4,5],"result":2,"abi":"c","variadic":false},
             "params":[{"id":0,"ty":4},{"id":1,"ty":4},{"id":2,"ty":5}],"entry":0,
             "blocks":[{"id":0,"instructions":[
               {"result":{"id":3,"ty":5},"operation":{"op":"cast","kind":"z_ext","value":{"kind":"value","id":0}}},
               {"result":{"id":4,"ty":2},"operation":{"op":"call","callee":{"kind":"symbol","ty":3,"name":"consume"},
                 "signature":{"params":[5],"result":2,"abi":"c","variadic":false},"args":[{"kind":"value","id":3}]}}
             ],"terminator":{"op":"return","value":{"kind":"value","id":4}}}]},
            {"name":"consume","linkage":"external",
             "signature":{"params":[5],"result":2,"abi":"c","variadic":false,"param_attributes":[["signext"]]},
             "params":[{"id":0,"ty":5}],"entry":null,"blocks":[]}
        ])).unwrap();
        m.provenance.source_function_count = 2;
        m
    }

    #[test]
    fn ordinary_i32_extension_admission_reproves_ranges_profiles_and_dominance() {
        for (triple, abi) in [
            ("x86_64-unknown-linux-gnu", None),
            ("aarch64-unknown-linux-gnu", None),
            ("riscv64-unknown-linux-gnu", Some("lp64")),
            ("riscv64-unknown-linux-gnu", Some("lp64d")),
        ] {
            let mut m = bare_i32_argument_module();
            m.target.triple = triple.into();
            m.target.abi = abi.map(str::to_owned);
            verify(&m).unwrap();
            let encoded = m.to_json().unwrap();
            let reloaded = NativeModule::from_json(&encoded).unwrap();
            assert_eq!(
                serde_json::to_value(&m.functions).unwrap(),
                serde_json::to_value(&reloaded.functions).unwrap()
            );
            assert!(m.functions[0].blocks[0].instructions.iter().any(|i|
                matches!(&i.operation, Operation::Call { signature, .. } if signature.param_attributes.is_empty())));
            assert_eq!(
                m.functions[1].signature.param_attributes,
                vec![vec!["signext"]]
            );
            for bits in 1..=31 {
                let mut exact = m.clone();
                let ty = exact.types.len();
                exact.types.push(Type::Int { bits });
                exact.functions[0].signature.params[0] = ty;
                exact.functions[0].params[0].ty = ty;
                verify(&exact).unwrap();
            }
            for value in [0, 9, 10, 255, 2147483647] {
                let mut literal = m.clone();
                let Operation::Call { args, .. } =
                    &mut literal.functions[0].blocks[0].instructions[1].operation
                else {
                    unreachable!()
                };
                args[0] = integer(5, value);
                verify(&literal).unwrap();
            }
            for argument in [
                integer(5, 2147483648),
                integer(5, 4294967295),
                Operand::Value { id: 2 },
                Operand::Undef { ty: 5 },
                Operand::Poison { ty: 5 },
            ] {
                let mut invalid = m.clone();
                let Operation::Call { args, .. } =
                    &mut invalid.functions[0].blocks[0].instructions[1].operation
                else {
                    unreachable!()
                };
                args[0] = argument;
                rejects(&invalid, "direct callee symbol/signature mismatch");
            }
            let mut negative = m.clone();
            let Operation::Cast { kind, .. } =
                &mut negative.functions[0].blocks[0].instructions[0].operation
            else {
                unreachable!()
            };
            *kind = CastOp::SExt;
            rejects(&negative, "direct callee symbol/signature mismatch");
            let mut unknown = m.clone();
            unknown.functions[0].blocks[0].instructions[0].operation = Operation::Freeze {
                value: integer(5, 10),
            };
            rejects(&unknown, "direct callee symbol/signature mismatch");
            let mut late = m.clone();
            late.functions[0].blocks[0].instructions.swap(0, 1);
            assert!(
                verify(&late).is_err(),
                "a late z_ext must not dominate the call"
            );
            let mut offset = m.clone();
            let Operation::Call { callee, .. } =
                &mut offset.functions[0].blocks[0].instructions[1].operation
            else {
                unreachable!()
            };
            *callee = Operand::SymbolOffset {
                ty: 3,
                name: "consume".into(),
                addend: 0,
            };
            rejects(&offset, "direct callee symbol/signature mismatch");
            let mut conflicting = m.clone();
            let Operation::Call { signature, .. } =
                &mut conflicting.functions[0].blocks[0].instructions[1].operation
            else {
                unreachable!()
            };
            signature.param_attributes = vec![vec!["zeroext".into()]];
            rejects(&conflicting, "direct callee symbol/signature mismatch");
            let mut foreign = m.clone();
            foreign.target.data_layout.push_str("-ni:1");
            rejects(&foreign, "direct callee symbol/signature mismatch");
            if abi.is_some() {
                let mut unclassified = m.clone();
                unclassified.target.abi = None;
                rejects(&unclassified, "direct callee symbol/signature mismatch");
            }
        }
        // A valid EH graph must not enter the ordinary-call adaptation path.
        let mut invoked = eh_module();
        let ty = invoked.types.len();
        invoked.types.push(Type::Int { bits: 32 });
        invoked.functions[1].signature.params = vec![ty];
        invoked.functions[1].signature.param_attributes = vec![vec!["signext".into()]];
        invoked.functions[1].params = vec![Value { id: 0, ty }];
        let original = invoked.functions[1].signature.clone();
        let Terminator::Invoke {
            signature, args, ..
        } = &mut invoked.functions[0].blocks[0].terminator
        else {
            unreachable!()
        };
        *signature = original;
        signature.param_attributes.clear();
        *args = vec![integer(ty, 10)];
        rejects(&invoked, "direct callee symbol/signature mismatch");
    }

    fn bare_i32_call_to_signext_provider() -> NativeModule {
        let mut m = module();
        m.types.push(Type::Int { bits: 32 }); // 5
        let provider_signature = Signature {
            params: vec![2],
            result: 5,
            abi: "c".into(),
            variadic: false,
            param_attributes: vec![],
            result_attributes: vec!["signext".into()],
            argument_storage: Vec::new(),
            return_storage: None,
        };
        let mut call_signature = provider_signature.clone();
        call_signature.result_attributes.clear();
        m.functions[0].blocks = vec![Block {
            id: 10,
            instructions: vec![
                Instruction {
                    result: Some(Value { id: 8, ty: 5 }),
                    operation: Operation::Call {
                        control_effects: Default::default(),
                        callee: Operand::Symbol {
                            ty: 3,
                            name: "provider".into(),
                        },
                        signature: call_signature,
                        args: vec![value(7)],
                    },
                },
                Instruction {
                    result: Some(Value { id: 9, ty: 2 }),
                    operation: Operation::Cast {
                        kind: CastOp::SExt,
                        value: value(8),
                    },
                },
            ],
            terminator: Terminator::Return {
                value: Some(value(9)),
            },
        }];
        let mut provider = m.functions[0].clone();
        provider.name = "provider".into();
        provider.signature = provider_signature;
        provider.entry = None;
        provider.blocks.clear();
        m.functions.push(provider);
        m.provenance.source_function_count = 2;
        m
    }

    fn ordinary_i32_call_signature(m: &mut NativeModule) -> &mut Signature {
        let Operation::Call { signature, .. } =
            &mut m.functions[0].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        signature
    }

    #[test]
    fn direct_i32_return_refinement_preserves_both_source_contracts_on_each_isa() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            let mut m = bare_i32_call_to_signext_provider();
            m.target.triple = target.into();
            verify(&m).unwrap();
            let mut restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            verify(&restored).unwrap();
            let provider_signature = restored.functions[1].signature.clone();
            let call_signature = ordinary_i32_call_signature(&mut restored);
            assert!(call_signature.result_attributes.is_empty());
            assert_eq!(provider_signature.result_attributes, ["signext"]);
            assert!(!signatures_equal(&provider_signature, call_signature));
        }
    }

    #[test]
    fn direct_i32_return_refinement_excludes_other_contracts_and_symbol_forms() {
        for (provider, call) in [
            (Vec::<String>::new(), vec!["signext".into()]),
            (vec!["zeroext".into()], vec![]),
            (vec!["signext".into()], vec!["zeroext".into()]),
        ] {
            let mut m = bare_i32_call_to_signext_provider();
            m.functions[1].signature.result_attributes = provider;
            ordinary_i32_call_signature(&mut m).result_attributes = call;
            rejects(&m, "callee symbol/signature mismatch");
        }
        let mut m = bare_i32_call_to_signext_provider();
        m.functions[1].signature.param_attributes = vec![vec!["signext".into()]];
        rejects(&m, "callee symbol/signature mismatch");
        for bits in [8, 16] {
            let mut m = bare_i32_call_to_signext_provider();
            m.types[5] = Type::Int { bits };
            rejects(&m, "callee symbol/signature mismatch");
        }
        let mut m = bare_i32_call_to_signext_provider();
        m.target.triple = "x86_64-pc-windows-msvc".into();
        rejects(&m, "callee symbol/signature mismatch");
        let mut m = bare_i32_call_to_signext_provider();
        let Operation::Call { callee, .. } =
            &mut m.functions[0].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        *callee = Operand::SymbolOffset {
            ty: 3,
            name: "provider".into(),
            addend: 0,
        };
        rejects(&m, "callee symbol/signature mismatch");
    }

    #[test]
    fn invoke_i32_return_attributes_still_require_exact_agreement() {
        let mut m = eh_module();
        m.types[2] = Type::Int { bits: 32 };
        verify(&m).unwrap();
        m.functions[1].signature.result_attributes = vec!["signext".into()];
        rejects(&m, "callee symbol/signature mismatch");
    }

    #[test]
    fn checks_constant_bit_width_cast_width_and_memory_types() {
        let mut m = module();
        m.functions[0].blocks[0].terminator = Terminator::Branch {
            condition: integer(1, 2),
            on_true: 20,
            on_false: 30,
        };
        rejects(&m, "bit width");
        let mut m = module();
        m.functions[0].blocks[1].instructions[0].operation = Operation::Cast {
            kind: CastOp::ZExt,
            value: value(7),
        };
        rejects(&m, "cast kind/type/width");
        let mut m = module();
        m.functions[0].blocks[1].instructions[0].operation = Operation::Load {
            pointer: value(7),
            alignment: 8,
            volatile: false,
        };
        rejects(&m, "pointer type");
        let mut m = module();
        m.functions[0].blocks[1].instructions[0].operation = Operation::Store {
            pointer: Operand::Null { ty: 3 },
            value: value(7),
            alignment: 8,
            volatile: false,
        };
        rejects(&m, "store cannot define");
    }

    #[test]
    fn validates_poison_refinement_flags_without_eager_rejection() {
        let mut m = module();
        m.functions[0].blocks[1].instructions[0].operation = Operation::Binary {
            kind: BinaryOp::Add,
            lhs: integer(2, u64::MAX),
            rhs: integer(2, 1),
            flags: vec!["nuw".into(), "nsw".into()],
        };
        m.functions[0].blocks[1].instructions.push(Instruction {
            result: Some(Value { id: 22, ty: 2 }),
            operation: Operation::Select {
                condition: integer(1, 0),
                on_true: Operand::Poison { ty: 2 },
                on_false: integer(2, 5),
            },
        });
        verify(&m).unwrap();
        let Operation::Binary { flags, .. } =
            &mut m.functions[0].blocks[1].instructions[0].operation
        else {
            unreachable!()
        };
        flags.push("exact".into());
        rejects(&m, "inapplicable LLVM poison flag");
    }

    #[test]
    fn rejects_unknown_json_fields_before_verification() {
        let mut json = serde_json::to_value(module()).unwrap();
        json["unknown_semantics_override"] = true.into();
        assert!(NativeModule::from_json(&serde_json::to_vec(&json).unwrap())
            .unwrap_err()
            .message
            .contains("unknown field"));
    }

    #[test]
    fn handles_deep_type_chains_without_recursive_stack_growth() {
        let mut m = module();
        for _ in 0..20_000 {
            m.types.push(Type::Array {
                element: m.types.len() - 1,
                len: 1,
            });
        }
        assert_eq!(type_size(&m, m.types.len() - 1).unwrap(), 1);
    }

    fn switch_module() -> NativeModule {
        let mut m = module();
        m.functions[0].blocks[0].instructions.clear();
        m.functions[0].blocks[0].terminator = Terminator::Switch {
            condition: value(7),
            default: 30,
            cases: vec![
                SwitchCase {
                    value: integer(2, 0),
                    target: 20,
                },
                SwitchCase {
                    value: integer(2, 2),
                    target: 20,
                },
                SwitchCase {
                    value: integer(2, u64::MAX),
                    target: 30,
                },
            ],
        };
        m
    }

    #[test]
    fn switch_duplicate_destinations_have_one_phi_predecessor() {
        let mut m = switch_module();
        m.functions[0].blocks[1].instructions.insert(
            0,
            Instruction {
                result: Some(Value { id: 19, ty: 2 }),
                operation: Operation::Phi {
                    incoming: vec![PhiIncoming {
                        block: 10,
                        value: value(7),
                    }],
                },
            },
        );
        verify(&m).unwrap();
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[1].instructions[0].operation
        else {
            unreachable!()
        };
        incoming.push(PhiIncoming {
            block: 10,
            value: value(7),
        });
        rejects(&m, "phi has duplicate predecessor");
    }

    #[test]
    fn switch_requires_integer_condition_and_constant_matching_width_cases() {
        let mut m = switch_module();
        let Terminator::Switch { condition, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        *condition = Operand::Undef { ty: 3 };
        rejects(&m, "switch condition requires an integer");
        for nonconstant in [
            value(7),
            Operand::Undef { ty: 2 },
            Operand::Poison { ty: 2 },
        ] {
            let mut m = switch_module();
            let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
                unreachable!()
            };
            cases[0].value = nonconstant;
            rejects(&m, "switch case requires a typed integer constant");
        }
        let mut m = switch_module();
        let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        cases[0].value = integer(4, 0);
        rejects(&m, "type mismatch");
        let mut m = switch_module();
        let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        cases[0].value = Operand::Int {
            ty: 2,
            bits: "18446744073709551616".into(),
        };
        rejects(&m, "integer constant exceeds its bit width");
    }

    #[test]
    fn switch_case_uniqueness_uses_bit_patterns_not_decimal_spelling() {
        let mut m = switch_module();
        let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        cases[1].value = Operand::Int {
            ty: 2,
            bits: "0000".into(),
        };
        rejects(&m, "duplicate case bit patterns");
        let mut m = switch_module();
        let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        cases[0].value = integer(2, 1);
        cases[1].value = Operand::Int {
            ty: 2,
            bits: "001".into(),
        };
        rejects(&m, "duplicate case bit patterns");
    }

    #[test]
    fn switch_checks_all_targets_and_condition_dominance() {
        let mut m = switch_module();
        let Terminator::Switch { default, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        *default = usize::MAX;
        rejects(&m, "branch targets unknown block");
        let mut m = switch_module();
        let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        cases[2].target = usize::MAX;
        rejects(&m, "branch targets unknown block");
        let mut m = switch_module();
        let Terminator::Switch { condition, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        *condition = value(20);
        rejects(&m, "does not dominate");
    }

    #[test]
    fn switch_preserves_wide_cases_and_rejects_unknown_case_fields() {
        let mut m = switch_module();
        m.types[2] = Type::Int { bits: 257 };
        let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        cases[2].value = Operand::Int {
            ty: 2,
            bits: (BigUint::from(1_u8) << 256_usize).to_string(),
        };
        let bytes = m.to_json().unwrap();
        let restored = NativeModule::from_json(&bytes).unwrap();
        assert_eq!(
            serde_json::to_value(&m).unwrap(),
            serde_json::to_value(&restored).unwrap()
        );
        let mut json = serde_json::to_value(&m).unwrap();
        json["functions"][0]["blocks"][0]["terminator"]["cases"][0]["implicit_signedness"] =
            true.into();
        assert!(NativeModule::from_json(&serde_json::to_vec(&json).unwrap())
            .unwrap_err()
            .message
            .contains("unknown field"));
    }

    #[test]
    fn switch_accepts_every_case_in_large_real_world_sized_dispatch() {
        let mut m = switch_module();
        let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        *cases = (0..1922)
            .map(|bits| SwitchCase {
                value: integer(2, bits),
                target: 20,
            })
            .collect();
        verify(&m).unwrap();
        // Equal types may have different table IDs; the width is the contract.
        m.types.push(Type::Int { bits: 64 });
        let equivalent = m.types.len() - 1;
        let Terminator::Switch { cases, .. } = &mut m.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        cases[0].value = integer(equivalent, 0);
        verify(&m).unwrap();
    }

    fn reaches_without(successors: &[Vec<usize>], target: usize, removed: Option<usize>) -> bool {
        if removed == Some(0) {
            return false;
        }
        let mut seen = vec![false; successors.len()];
        let mut stack = vec![0];
        seen[0] = true;
        while let Some(node) = stack.pop() {
            if node == target {
                return true;
            }
            for next in &successors[node] {
                if removed != Some(*next) && !seen[*next] {
                    seen[*next] = true;
                    stack.push(*next);
                }
            }
        }
        false
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(80))]
        #[test]
        fn dominance_matches_independent_node_removal_oracle(masks in prop::collection::vec(any::<u16>(),2..13)) {
            let n=masks.len();let mut successors=vec![vec![];n];let mut predecessors=vec![BTreeSet::new();n];
            for (from, mask) in masks.iter().enumerate() {
                for (to, predecessors) in predecessors.iter_mut().enumerate().skip(1) {
                    if mask & (1 << to) != 0 {
                        successors[from].push(to);
                        predecessors.insert(from);
                    }
                }
            }
            let dom=Dominance::compute(0,&successors,&predecessors);
            for use_block in 0..n {
                if !reaches_without(&successors,use_block,None) {continue;}
                for definition in 0..n {
                    prop_assert_eq!(dom.dominates(definition,use_block), !reaches_without(&successors,use_block,Some(definition)), "def={}, use={}", definition, use_block);
                }
            }
        }
    }
    fn eh_module() -> NativeModule {
        let mut m = module();
        m.types.push(Type::Int { bits: 32 }); // 5
        m.types.push(Type::Struct {
            fields: vec![3, 5],
            packed: false,
        }); // 6
        m.functions[0].exception_handling = Some(ExceptionHandling {
            model: ExceptionModel::ItaniumDwarfV1,
            personality: Operand::Symbol {
                ty: 3,
                name: "personality".into(),
            },
        });
        m.functions[0].blocks = vec![
            Block {
                id: 10,
                instructions: vec![],
                terminator: eh_invoke(8, value(7), 20, 30),
            },
            Block {
                id: 20,
                instructions: vec![],
                terminator: Terminator::Return {
                    value: Some(value(8)),
                },
            },
            eh_landingpad(30, 9),
        ];
        m.functions.push(
            serde_json::from_value(json!({
                "name":"may_throw", "linkage":"external",
                "signature":{"params":[2],"result":2,"abi":"c","variadic":false},
                "params":[{"id":0,"ty":2}],"entry":null,"blocks":[]
            }))
            .unwrap(),
        );
        m.functions.push(
            serde_json::from_value(json!({
                "name":"personality", "linkage":"external",
                "signature":{"params":[],"result":5,"abi":"c","variadic":true},
                "params":[],"entry":null,"blocks":[]
            }))
            .unwrap(),
        );
        m.provenance.source_function_count = m.functions.len();
        m
    }

    fn eh_invoke(id: ValueId, arg: Operand, normal: BlockId, unwind: BlockId) -> Terminator {
        Terminator::Invoke {
            control_effects: ControlEffects::default(),
            callee: Operand::Symbol {
                ty: 3,
                name: "may_throw".into(),
            },
            signature: Signature {
                params: vec![2],
                result: 2,
                abi: "c".into(),
                variadic: false,
                param_attributes: vec![],
                result_attributes: vec![],
                argument_storage: Vec::new(),
                return_storage: None,
            },
            args: vec![arg],
            result: Some(Value { id, ty: 2 }),
            normal,
            unwind,
        }
    }

    fn eh_landingpad(id: BlockId, result: ValueId) -> Block {
        Block {
            id,
            instructions: vec![Instruction {
                result: Some(Value { id: result, ty: 6 }),
                operation: Operation::LandingPad {
                    cleanup: true,
                    clauses: vec![],
                },
            }],
            terminator: Terminator::Resume {
                value: value(result),
            },
        }
    }

    #[test]
    fn eh_roundtrips_all_three_targets_with_ordered_clauses_and_exact_typeid() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            let mut m = eh_module();
            m.target.triple = target.into();
            global(&mut m);
            let slot = Operand::Symbol {
                ty: 3,
                name: "slot".into(),
            };
            let clauses = vec![
                ExceptionClause::Catch {
                    typeinfo: slot.clone(),
                },
                ExceptionClause::Filter {
                    typeinfos: vec![slot.clone(), slot.clone()],
                },
                ExceptionClause::Catch {
                    typeinfo: Operand::Null { ty: 3 },
                },
                ExceptionClause::Filter { typeinfos: vec![] },
                ExceptionClause::Catch {
                    typeinfo: slot.clone(),
                },
            ];
            m.functions[0].blocks[2].instructions[0].operation = Operation::LandingPad {
                cleanup: true,
                clauses,
            };
            m.functions[0].blocks[0].instructions.push(Instruction {
                result: Some(Value { id: 11, ty: 5 }),
                operation: Operation::EhTypeId { typeinfo: slot },
            });
            let mut intrinsic = builtin("llvm.eh.typeid.for", &[3]);
            intrinsic.signature.result = 5;
            m.functions.push(intrinsic);
            m.provenance.source_function_count += 1;
            verify(&m).unwrap();
            let restored = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
            let Operation::LandingPad { cleanup, clauses } =
                &restored.functions[0].blocks[2].instructions[0].operation
            else {
                unreachable!()
            };
            assert!(*cleanup);
            assert_eq!(clauses.len(), 5);
            assert!(
                matches!(&clauses[1], ExceptionClause::Filter { typeinfos } if typeinfos.len() == 2)
            );
            assert!(
                matches!(&clauses[3], ExceptionClause::Filter { typeinfos } if typeinfos.is_empty())
            );
            assert!(
                super::super::native_eh::metadata_personality_declarations(&restored)
                    .contains("personality")
            );
        }
    }

    #[test]
    fn invoke_result_phi_uses_normal_edge_without_claiming_destination_dominance() {
        let mut m = eh_module();
        m.functions[0].blocks = vec![
            Block {
                id: 10,
                instructions: vec![],
                terminator: Terminator::Branch {
                    condition: integer(1, 1),
                    on_true: 11,
                    on_false: 12,
                },
            },
            Block {
                id: 11,
                instructions: vec![],
                terminator: eh_invoke(8, value(7), 20, 30),
            },
            Block {
                id: 12,
                instructions: vec![],
                terminator: Terminator::Jump { target: 20 },
            },
            Block {
                id: 20,
                instructions: vec![Instruction {
                    result: Some(Value { id: 40, ty: 2 }),
                    operation: Operation::Phi {
                        incoming: vec![
                            PhiIncoming {
                                block: 11,
                                value: value(8),
                            },
                            PhiIncoming {
                                block: 12,
                                value: integer(2, 7),
                            },
                        ],
                    },
                }],
                terminator: Terminator::Return {
                    value: Some(value(40)),
                },
            },
            eh_landingpad(30, 9),
        ];
        verify(&m).unwrap();
        let mut wrong = m.clone();
        wrong.functions[0].blocks[3].terminator = Terminator::Return {
            value: Some(value(8)),
        };
        rejects(&wrong, "does not dominate");
        let mut wrong = m.clone();
        let Operation::Phi { incoming } =
            &mut wrong.functions[0].blocks[3].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[1].value = value(8);
        rejects(&wrong, "does not dominate");
        let mut wrong = m;
        let Operation::Phi { incoming } =
            &mut wrong.functions[0].blocks[3].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[0].block = 10;
        incoming[0].value = integer(2, 0);
        rejects(&wrong, "phi predecessor set differs");
    }

    #[test]
    fn invoke_normal_edges_dominate_loopbacks_and_same_block_phi_incoming() {
        let mut m = eh_module();
        m.functions[0].blocks = vec![
            Block {
                id: 10,
                instructions: vec![],
                terminator: eh_invoke(8, value(7), 20, 30),
            },
            Block {
                id: 20,
                instructions: vec![],
                terminator: Terminator::Branch {
                    condition: integer(1, 1),
                    on_true: 20,
                    on_false: 40,
                },
            },
            eh_landingpad(30, 9),
            Block {
                id: 40,
                instructions: vec![],
                terminator: Terminator::Return {
                    value: Some(value(8)),
                },
            },
        ];
        verify(&m).unwrap(); // More than one normal-destination predecessor is legal.
        m.functions[0].blocks = vec![
            Block {
                id: 10,
                instructions: vec![],
                terminator: Terminator::Jump { target: 20 },
            },
            Block {
                id: 20,
                instructions: vec![Instruction {
                    result: Some(Value { id: 40, ty: 2 }),
                    operation: Operation::Phi {
                        incoming: vec![
                            PhiIncoming {
                                block: 10,
                                value: integer(2, 0),
                            },
                            PhiIncoming {
                                block: 20,
                                value: value(8),
                            },
                        ],
                    },
                }],
                terminator: eh_invoke(8, value(40), 20, 30),
            },
            eh_landingpad(30, 9),
        ];
        verify(&m).unwrap();
        let Terminator::Invoke { args, .. } = &mut m.functions[0].blocks[1].terminator else {
            unreachable!()
        };
        args[0] = value(8);
        rejects(&m, "does not dominate");
    }

    #[test]
    fn invoke_unwind_can_rejoin_normal_destination_only_through_correct_phi_edges() {
        let mut m = eh_module();
        m.functions[0].blocks[2].terminator = Terminator::Jump { target: 20 };
        m.functions[0].blocks[1].instructions.push(Instruction {
            result: Some(Value { id: 40, ty: 2 }),
            operation: Operation::Phi {
                incoming: vec![
                    PhiIncoming {
                        block: 10,
                        value: value(8),
                    },
                    PhiIncoming {
                        block: 30,
                        value: integer(2, 0),
                    },
                ],
            },
        });
        m.functions[0].blocks[1].terminator = Terminator::Return {
            value: Some(value(40)),
        };
        verify(&m).unwrap();
        let mut wrong = m.clone();
        wrong.functions[0].blocks[1].terminator = Terminator::Return {
            value: Some(value(8)),
        };
        rejects(&wrong, "does not dominate");
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[1].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[1].value = value(8);
        rejects(&m, "does not dominate");
    }

    #[test]
    fn shared_unwind_phi_can_use_previous_invoke_result_but_not_current_result() {
        let mut m = eh_module();
        m.functions[0].blocks[1].terminator = eh_invoke(12, value(8), 40, 30);
        m.functions[0].blocks.push(Block {
            id: 40,
            instructions: vec![],
            terminator: Terminator::Return {
                value: Some(value(12)),
            },
        });
        m.functions[0].blocks[2].instructions.insert(
            0,
            Instruction {
                result: Some(Value { id: 44, ty: 2 }),
                operation: Operation::Phi {
                    incoming: vec![
                        PhiIncoming {
                            block: 10,
                            value: value(7),
                        },
                        PhiIncoming {
                            block: 20,
                            value: value(8),
                        },
                    ],
                },
            },
        );
        verify(&m).unwrap();
        let mut wrong = m.clone();
        let Operation::Phi { incoming } =
            &mut wrong.functions[0].blocks[2].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[0].value = value(8);
        rejects(&wrong, "does not dominate");
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[2].instructions[0].operation
        else {
            unreachable!()
        };
        incoming[1].value = value(12);
        rejects(&m, "does not dominate");
    }

    #[test]
    fn unreachable_invoke_uses_remain_type_checked_and_vacuously_dominated() {
        let mut m = eh_module();
        m.functions[0].blocks.extend([
            Block {
                id: 40,
                instructions: vec![],
                terminator: eh_invoke(100, value(100), 50, 60),
            },
            Block {
                id: 50,
                instructions: vec![],
                terminator: Terminator::Return {
                    value: Some(value(100)),
                },
            },
            eh_landingpad(60, 101),
        ]);
        verify(&m).unwrap();
        let mut wrong = m.clone();
        wrong.functions[0].blocks[1].terminator = Terminator::Return {
            value: Some(value(100)),
        };
        rejects(&wrong, "does not dominate");
        let mut wrong = m.clone();
        let Terminator::Invoke { args, .. } = &mut wrong.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        args[0] = value(8);
        rejects(&wrong, "does not dominate");
        let Terminator::Invoke { args, .. } = &mut m.functions[0].blocks[3].terminator else {
            unreachable!()
        };
        args[0] = integer(1, 1);
        rejects(&m, "type mismatch");
    }

    #[test]
    fn landingpad_cfg_placement_and_resume_pair_are_mandatory_even_in_dead_blocks() {
        let m = eh_module();
        let mut wrong = m.clone();
        wrong.functions[0].exception_handling = None;
        rejects(&wrong, "landingpad requires an exception personality");
        let mut wrong = m.clone();
        wrong.functions[0].blocks[0].terminator = Terminator::Jump { target: 30 };
        rejects(&wrong, "only through invoke unwind edges");
        let mut wrong = m.clone();
        let Terminator::Invoke { normal, .. } = &mut wrong.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        *normal = 30;
        rejects(&wrong, "normal and unwind destinations must differ");
        let mut wrong = m.clone();
        wrong.functions[0].blocks[2].instructions.clear();
        wrong.functions[0].blocks[2].terminator = Terminator::Unreachable;
        rejects(&wrong, "unwind destination must start with a landingpad");
        let mut wrong = m.clone();
        wrong.functions[0].blocks[2].instructions.insert(
            0,
            Instruction {
                result: Some(Value { id: 99, ty: 2 }),
                operation: Operation::Freeze {
                    value: integer(2, 0),
                },
            },
        );
        rejects(&wrong, "first non-phi");
        let mut wrong = m.clone();
        wrong.functions[0].blocks[0].instructions =
            wrong.functions[0].blocks[2].instructions.clone();
        wrong.functions[0].blocks[0].instructions[0]
            .result
            .as_mut()
            .unwrap()
            .id = 99;
        rejects(&wrong, "cannot be in the entry block");
        let mut wrong = m.clone();
        wrong.functions[0].blocks[2].instructions[0].operation = Operation::LandingPad {
            cleanup: false,
            clauses: vec![],
        };
        rejects(&wrong, "cleanup or at least one clause");
        let mut wrong = m.clone();
        wrong.types[6] = Type::Struct {
            fields: vec![3, 5],
            packed: true,
        };
        rejects(&wrong, "original unpacked");
        let mut wrong = m.clone();
        wrong.functions[0].blocks[2].terminator = Terminator::Resume { value: value(7) };
        rejects(&wrong, "resume requires original unpacked");
        let mut wrong = m;
        wrong.functions[0].blocks.push(Block {
            id: 90,
            instructions: vec![],
            terminator: Terminator::Resume {
                value: Operand::Undef { ty: 2 },
            },
        });
        rejects(&wrong, "resume requires original unpacked");
    }

    #[test]
    fn invoke_call_signatures_and_ssa_result_inventory_are_not_relaxed() {
        let m = eh_module();
        let mut wrong = m.clone();
        let Terminator::Invoke { result, .. } = &mut wrong.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        *result = None;
        rejects(&wrong, "call requires an SSA result");
        let mut wrong = m.clone();
        let Terminator::Invoke { result, .. } = &mut wrong.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        result.as_mut().unwrap().id = 7;
        rejects(&wrong, "duplicate SSA definition");
        let mut wrong = m.clone();
        let Terminator::Invoke { args, .. } = &mut wrong.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        args.clear();
        rejects(&wrong, "call argument count");
        let mut wrong = m.clone();
        let Terminator::Invoke { signature, .. } = &mut wrong.functions[0].blocks[0].terminator
        else {
            unreachable!()
        };
        signature.abi = "fast".into();
        rejects(&wrong, "direct callee symbol/signature mismatch");
        let mut good = m;
        good.functions[1].signature.result = 0;
        let Terminator::Invoke {
            signature, result, ..
        } = &mut good.functions[0].blocks[0].terminator
        else {
            unreachable!()
        };
        signature.result = 0;
        *result = None;
        good.functions[0].blocks[1].terminator = Terminator::Return {
            value: Some(integer(2, 5)),
        };
        verify(&good).unwrap();
        let Terminator::Invoke { result, .. } = &mut good.functions[0].blocks[0].terminator else {
            unreachable!()
        };
        *result = Some(Value { id: 8, ty: 2 });
        rejects(&good, "void call defines a value");
    }

    #[test]
    fn exception_typeinfo_profile_preserves_null_named_identity_and_filter_order() {
        let m = eh_module();
        for typeinfo in [
            value(7),
            Operand::PointerBits {
                ty: 3,
                bits: "0".into(),
            },
            Operand::Poison { ty: 3 },
            Operand::SymbolOffset {
                ty: 3,
                name: "may_throw".into(),
                addend: 8,
            },
        ] {
            let mut wrong = m.clone();
            wrong.functions[0].blocks[2].instructions[0].operation = Operation::LandingPad {
                cleanup: false,
                clauses: vec![ExceptionClause::Catch { typeinfo }],
            };
            rejects(&wrong, "null or a named zero-offset");
        }
        let mut wrong = m.clone();
        wrong.functions[0].blocks[2].instructions[0].operation = Operation::LandingPad {
            cleanup: false,
            clauses: vec![ExceptionClause::Filter {
                typeinfos: vec![Operand::Null { ty: 3 }],
            }],
        };
        rejects(&wrong, "filter entries require named");
        let mut wrong = m.clone();
        wrong.types.push(Type::Pointer { address_space: 1 });
        wrong.functions[0].blocks[2].instructions[0].operation = Operation::LandingPad {
            cleanup: false,
            clauses: vec![ExceptionClause::Catch {
                typeinfo: Operand::Null { ty: 7 },
            }],
        };
        rejects(&wrong, "address-space-zero");
        let mut wrong = m.clone();
        global(&mut wrong);
        wrong.globals[0].name = "llvm.eh.catch.all.value".into();
        wrong.functions[0].blocks[2].instructions[0].operation = Operation::LandingPad {
            cleanup: false,
            clauses: vec![ExceptionClause::Catch {
                typeinfo: Operand::Symbol {
                    ty: 3,
                    name: "llvm.eh.catch.all.value".into(),
                },
            }],
        };
        rejects(&wrong, "verified initializer normalization");
        let mut no_eh = module();
        no_eh.types.push(Type::Int { bits: 32 });
        no_eh.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 99, ty: 5 }),
            operation: Operation::EhTypeId {
                typeinfo: Operand::Null { ty: 3 },
            },
        });
        verify(&no_eh).unwrap(); // The intrinsic itself does not require a personality.
        no_eh.functions[0].blocks[0]
            .instructions
            .last_mut()
            .unwrap()
            .result
            .as_mut()
            .unwrap()
            .ty = 2;
        rejects(&no_eh, "typeid result requires i32");
    }

    #[test]
    fn metadata_personality_cannot_escape_via_calls_cold_operands_relocations_or_aliases() {
        let m = eh_module();
        assert_eq!(
            super::super::native_eh::metadata_personality_declarations(&m),
            BTreeSet::from(["personality".to_owned()])
        );
        let signature = m.functions[2].signature.clone();
        let mut wrong = m.clone();
        wrong.functions[0].blocks.push(Block {
            id: 80,
            instructions: vec![Instruction {
                result: Some(Value { id: 80, ty: 5 }),
                operation: Operation::Call {
                    control_effects: Default::default(),
                    callee: Operand::Symbol {
                        ty: 3,
                        name: "personality".into(),
                    },
                    signature,
                    args: vec![],
                },
            }],
            terminator: Terminator::Return {
                value: Some(integer(2, 0)),
            },
        });
        rejects(&wrong, "metadata-only i32(...)");
        let mut wrong = m.clone();
        global(&mut wrong);
        wrong.globals[0]
            .initializer
            .as_mut()
            .unwrap()
            .relocations
            .push(Relocation {
                offset: 0,
                width: 64,
                symbol: "personality".into(),
                addend: 0,
                relative_to: None,
                block: None,
            });
        rejects(&wrong, "metadata-only i32(...)");
        let mut scanned = m.clone();
        scanned.functions[0].blocks[1].terminator = Terminator::Return {
            value: Some(Operand::Aggregate {
                ty: 6,
                elements: vec![
                    Operand::Symbol {
                        ty: 3,
                        name: "personality".into(),
                    },
                    integer(5, 0),
                ],
            }),
        };
        assert!(super::super::native_eh::metadata_personality_declarations(&scanned).is_empty());
        let mut scanned = m.clone();
        scanned.functions[0].blocks[1]
            .instructions
            .push(Instruction {
                result: Some(Value { id: 99, ty: 3 }),
                operation: Operation::Phi {
                    incoming: vec![PhiIncoming {
                        block: 10,
                        value: Operand::Symbol {
                            ty: 3,
                            name: "personality".into(),
                        },
                    }],
                },
            });
        assert!(super::super::native_eh::metadata_personality_declarations(&scanned).is_empty());
        let mut scanned = m;
        scanned.aliases.push(Alias {
            name: "personality_alias".into(),
            ty: 3,
            aliasee: "personality".into(),
            linkage: "external".into(),
            visibility: Visibility::Default,
        });
        assert!(super::super::native_eh::metadata_personality_declarations(&scanned).is_empty());
    }

    #[test]
    fn actual_fixed_personality_callbacks_keep_their_ordinary_five_argument_abi() {
        let mut m = eh_module();
        m.functions[2].signature.variadic = false;
        m.functions[2].signature.params = vec![5, 5, 2, 3, 3];
        m.functions[2].params = [5, 5, 2, 3, 3]
            .iter()
            .enumerate()
            .map(|(id, ty)| Value { id, ty: *ty })
            .collect();
        let callback_signature = m.functions[2].signature.clone();
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 90, ty: 5 }),
            operation: Operation::Call {
                control_effects: Default::default(),
                callee: Operand::Symbol {
                    ty: 3,
                    name: "personality".into(),
                },
                signature: callback_signature,
                args: vec![
                    integer(5, 1),
                    integer(5, 2),
                    integer(2, 0),
                    Operand::Null { ty: 3 },
                    Operand::Null { ty: 3 },
                ],
            },
        });
        verify(&m).unwrap();
        assert!(super::super::native_eh::metadata_personality_declarations(&m).is_empty());
        let mut defined = m.clone();
        defined.functions[2].entry = Some(10);
        defined.functions[2].blocks = vec![Block {
            id: 10,
            instructions: vec![],
            terminator: Terminator::Return {
                value: Some(integer(5, 8)),
            },
        }];
        verify(&defined).unwrap();
        let mut wrong = m.clone();
        wrong.functions[2].signature.params[1] = 2;
        wrong.functions[2].params[1].ty = 2;
        rejects(&wrong, "five-argument C unwinder callback ABI");
        let mut wrong = m;
        wrong.functions[0]
            .exception_handling
            .as_mut()
            .unwrap()
            .personality = Operand::SymbolOffset {
            ty: 3,
            name: "personality".into(),
            addend: 1,
        };
        rejects(&wrong, "named zero-offset source function");
    }

    #[test]
    fn resume_generated_interface_rejects_local_or_incompatible_source_shadows() {
        let m = eh_module();
        let mut declared = m.clone();
        declared.functions.push(
            serde_json::from_value(json!({
                "name":"_Unwind_Resume","linkage":"external",
                "signature":{"params":[3],"result":0,"abi":"c","variadic":false},
                "params":[{"id":0,"ty":3}],"entry":null,"blocks":[]
            }))
            .unwrap(),
        );
        declared.provenance.source_function_count += 1;
        verify(&declared).unwrap();
        for contract in [
            "linkage",
            "visibility",
            "variadic",
            "result",
            "params",
            "abi",
        ] {
            let mut wrong = declared.clone();
            match contract {
                "linkage" => {
                    wrong.functions[3].linkage = "internal".into();
                    wrong.functions[3].entry = Some(1);
                    wrong.functions[3].blocks = vec![Block {
                        id: 1,
                        instructions: vec![],
                        terminator: Terminator::Return { value: None },
                    }];
                }
                "visibility" => wrong.functions[3].visibility = Visibility::Hidden,
                "variadic" => wrong.functions[3].signature.variadic = true,
                "result" => wrong.functions[3].signature.result = 2,
                "params" => wrong.functions[3].signature.params[0] = 2,
                "abi" => wrong.functions[3].signature.abi = "fast".into(),
                _ => unreachable!(),
            }
            rejects(&wrong, "_Unwind_Resume requires");
        }
        let mut wrong = m;
        global(&mut wrong);
        wrong.globals[0].name = "_Unwind_Resume".into();
        rejects(&wrong, "must be a compatible external function");
    }

    fn owned_typeid_module(name: &str) -> NativeModule {
        let mut m = module();
        m.types.push(Type::Int { bits: 32 });
        let mut declaration = builtin(name, &[3]);
        declaration.signature.result = 5;
        m.functions.push(declaration);
        m.provenance.source_function_count += 1;
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 99, ty: 5 }),
            operation: Operation::EhTypeId {
                typeinfo: Operand::Null { ty: 3 },
            },
        });
        m
    }

    #[test]
    fn canonical_pointer_overloaded_typeid_keeps_its_name_and_owned_operation_on_all_isas() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            for name in ["llvm.eh.typeid.for.p0", "llvm.eh.typeid.for"] {
                let mut m = owned_typeid_module(name);
                m.target.triple = target.into();
                verify(&m).unwrap();
                assert!(is_builtin_intrinsic(name));
                let before = m.to_json().unwrap();
                let restored = NativeModule::from_json(&before).unwrap();
                assert_eq!(restored.functions[1].name, name);
                assert_eq!(restored.functions[1].intrinsic.as_deref(), Some(name));
                assert_eq!(restored.functions.len(), 2);
                assert_eq!(restored.provenance.source_function_count, 2);
                assert!(matches!(
                    restored.functions[0].blocks[0]
                        .instructions
                        .last()
                        .unwrap()
                        .operation,
                    Operation::EhTypeId { .. }
                ));
                assert_eq!(restored.to_json().unwrap(), before);
            }
        }
    }

    #[test]
    fn canonical_typeid_declaration_requires_exact_c_i32_as0_pointer_contract() {
        let m = owned_typeid_module("llvm.eh.typeid.for.p0");
        for mutation in [
            "abi",
            "variadic",
            "void_result",
            "wide_result",
            "integer_parameter",
            "as1_parameter",
            "missing_parameter",
            "result_attribute",
            "marker",
            "missing_marker",
            "hidden",
            "protected",
            "linkage",
        ] {
            let mut wrong = m.clone();
            match mutation {
                "abi" => wrong.functions[1].signature.abi = "fast".into(),
                "variadic" => wrong.functions[1].signature.variadic = true,
                "void_result" => wrong.functions[1].signature.result = 0,
                "wide_result" => wrong.functions[1].signature.result = 2,
                "integer_parameter" => {
                    wrong.functions[1].signature.params[0] = 2;
                    wrong.functions[1].params[0].ty = 2;
                }
                "as1_parameter" => {
                    wrong.types.push(Type::Pointer { address_space: 1 });
                    wrong.functions[1].signature.params[0] = 6;
                    wrong.functions[1].params[0].ty = 6;
                }
                "missing_parameter" => {
                    wrong.functions[1].signature.params.clear();
                    wrong.functions[1].params.clear();
                }
                "result_attribute" => {
                    wrong.functions[1].signature.result_attributes = vec!["zeroext".into()]
                }
                "marker" => wrong.functions[1].intrinsic = Some("llvm.eh.typeid.for".into()),
                "missing_marker" => wrong.functions[1].intrinsic = None,
                "hidden" => wrong.functions[1].visibility = Visibility::Hidden,
                "protected" => wrong.functions[1].visibility = Visibility::Protected,
                "linkage" => wrong.functions[1].linkage = "weak".into(),
                _ => unreachable!(),
            }
            rejects(&wrong, "invalid or unsupported intrinsic declaration");
        }
        let mut wrong = m;
        wrong.functions[1].signature.param_attributes = vec![vec!["signext".into()]];
        rejects(&wrong, "integer extension attribute requires an integer");
        for name in [
            "llvm.eh.typeid.for.p1",
            "llvm.eh.typeid.for.p00",
            "llvm.eh.typeid.for.p0.i32",
            "llvm.eh.typeid.for.extra",
        ] {
            assert!(!is_builtin_intrinsic(name));
            rejects(
                &owned_typeid_module(name),
                "invalid or unsupported intrinsic declaration",
            );
        }
    }

    #[test]
    fn canonical_typeid_address_cannot_escape_or_become_an_ordinary_native_call() {
        let m = owned_typeid_module("llvm.eh.typeid.for.p0");
        for callee in [
            Operand::Symbol {
                ty: 3,
                name: "llvm.eh.typeid.for.p0".into(),
            },
            Operand::SymbolOffset {
                ty: 3,
                name: "llvm.eh.typeid.for.p0".into(),
                addend: 0,
            },
        ] {
            let mut wrong = m.clone();
            wrong.functions[0].blocks[0].instructions.push(Instruction {
                result: Some(Value { id: 100, ty: 3 }),
                operation: Operation::Freeze {
                    value: callee.clone(),
                },
            });
            rejects(&wrong, "intrinsic address cannot escape");
            let mut wrong = m.clone();
            wrong.functions[0].blocks[0].instructions.push(Instruction {
                result: Some(Value { id: 100, ty: 5 }),
                operation: Operation::Call {
                    control_effects: Default::default(),
                    callee,
                    signature: m.functions[1].signature.clone(),
                    args: vec![Operand::Null { ty: 3 }],
                },
            });
            rejects(&wrong, "intrinsic address cannot escape");
        }
        let mut wrong = m;
        global(&mut wrong);
        wrong.globals[0]
            .initializer
            .as_mut()
            .unwrap()
            .relocations
            .push(Relocation {
                offset: 0,
                width: 64,
                symbol: "llvm.eh.typeid.for.p0".into(),
                addend: 0,
                relative_to: None,
                block: None,
            });
        rejects(&wrong, "intrinsic address");
    }

    fn relative_initializer_module() -> NativeModule {
        let mut m = module();
        m.types.push(Type::Int { bits: 32 });
        m.types.push(Type::Array { element: 5, len: 4 });
        m.types.push(Type::Function {
            signature: m.functions[0].signature.clone(),
        });
        m.globals = serde_json::from_value(json!([
            {"name":"relative_table","ty":6,"linkage":"private","alignment":4,"constant":true,"thread_local":false,
             "initializer":{"bytes":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"relocations":[
                 {"offset":0,"width":32,"symbol":"cold_external","addend":0,"relative_to":"relative_table"},
                 {"offset":4,"width":32,"symbol":"choose","addend":7,"relative_to":"relative_table"},
                 {"offset":8,"width":32,"symbol":"cold_function_alias","addend":-3,"relative_to":"relative_table"},
                 {"offset":12,"width":32,"symbol":"cold_local","addend":0,"relative_to":"relative_table"}]}},
            {"name":"cold_external","ty":4,"linkage":"external","alignment":1,"constant":true,"thread_local":false,"initializer":null},
            {"name":"cold_local","ty":4,"linkage":"private","alignment":1,"constant":true,"thread_local":false,
             "initializer":{"bytes":[91],"relocations":[]}}
        ])).unwrap();
        m.aliases = vec![Alias {
            name: "cold_function_alias".into(),
            ty: 7,
            aliasee: "choose".into(),
            linkage: "external".into(),
            visibility: Visibility::Default,
        }];
        m.provenance.source_global_count = m.globals.len();
        m.provenance.source_alias_count = m.aliases.len();
        m
    }

    #[test]
    fn relative_initializers_preserve_all_cold_symbols_and_signed_addends_on_all_isas() {
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            for linkage in ["private", "internal"] {
                let mut m = relative_initializer_module();
                m.target.triple = triple.into();
                m.globals[0].linkage = linkage.into();
                let source = serde_json::to_vec(&m).unwrap();
                verify(&m).unwrap();
                assert_eq!(serde_json::to_vec(&m).unwrap(), source);
                let restored = NativeModule::from_json(&source).unwrap();
                assert_eq!(restored.globals.len(), 3);
                assert_eq!(restored.aliases[0].aliasee, "choose");
                let slots = &restored.globals[0]
                    .initializer
                    .as_ref()
                    .unwrap()
                    .relocations;
                assert_eq!(slots.len(), 4);
                assert_eq!(slots[1].symbol, "choose");
                assert_eq!(slots[1].addend, 7);
                assert_eq!(slots[2].symbol, "cold_function_alias");
                assert_eq!(slots[2].addend, -3);
                assert!(slots
                    .iter()
                    .all(|r| r.relative_to.as_deref() == Some("relative_table")));
            }
        }
    }

    #[test]
    fn relative_initializers_reject_nonlocal_wrong_width_base_tls_and_intrinsic_targets() {
        for width in [8, 16, 24, 64] {
            let mut m = relative_initializer_module();
            m.globals[0].initializer.as_mut().unwrap().relocations[0].width = width;
            rejects(&m, "relative relocation requires exactly 32 bits");
        }
        for base in ["missing", "cold_local", "choose", "cold_function_alias", ""] {
            let mut m = relative_initializer_module();
            m.globals[0].initializer.as_mut().unwrap().relocations[0].relative_to =
                Some(base.into());
            rejects(&m, "base must be its containing global");
        }
        for linkage in ["external", "weak", "linkonce_odr"] {
            let mut m = relative_initializer_module();
            m.globals[0].linkage = linkage.into();
            rejects(&m, "initialized private/internal non-TLS global");
        }
        let mut m = relative_initializer_module();
        m.globals[0].thread_local = true;
        rejects(&m, "TLS storage requires an explicit native TLS profile");
        let mut m = relative_initializer_module();
        m.globals[2].thread_local = true;
        rejects(
            &m,
            "initializer cannot contain a static address of TLS storage",
        );
        let mut m = relative_initializer_module();
        m.globals[0].initializer.as_mut().unwrap().relocations[0].symbol = "missing".into();
        rejects(&m, "unknown symbol");
        let mut m = relative_initializer_module();
        m.functions.push(builtin("llvm.assume", &[1]));
        m.provenance.source_function_count += 1;
        m.globals[0].initializer.as_mut().unwrap().relocations[0].symbol = "llvm.assume".into();
        rejects(&m, "intrinsic address");
    }

    #[test]
    fn relative_initializers_require_integral_as0_little_endian_64_bit_indices() {
        for layout in [
            "e-p:32:32",
            "e-p:64:64:64:32",
            "e-p:64:64-ni:1",
            "e-p:64:64-A1",
            "e-p:64:64-P1",
            "e-p:64:64-G1",
        ] {
            let mut m = relative_initializer_module();
            m.target.data_layout = layout.into();
            if layout == "e-p:32:32" {
                m.target.pointer_bits = 32;
            }
            rejects(
                &m,
                "integral AS0 little-endian 64-bit pointer/index profile",
            );
        }
        let mut m = relative_initializer_module();
        m.target.little_endian = false;
        m.target.data_layout = "E-p:64:64".into();
        rejects(
            &m,
            "integral AS0 little-endian 64-bit pointer/index profile",
        );
    }

    #[test]
    fn relative_and_absolute_slots_keep_extent_overlap_and_serde_contracts() {
        let mut m = relative_initializer_module();
        let slots = &mut m.globals[0].initializer.as_mut().unwrap().relocations;
        slots.truncate(2);
        slots.push(Relocation {
            offset: 8,
            width: 64,
            symbol: "choose".into(),
            addend: 9,
            relative_to: None,
            block: None,
        });
        verify(&m).unwrap();
        let mut old = serde_json::to_value(&m).unwrap();
        old["globals"][0]["initializer"]["relocations"][2]
            .as_object_mut()
            .unwrap()
            .remove("relative_to");
        let restored = NativeModule::from_json(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(
            restored.globals[0]
                .initializer
                .as_ref()
                .unwrap()
                .relocations[2]
                .relative_to,
            None
        );
        // Absolute verifier widths remain independent of the emitter profile.
        let mut absolute = m.clone();
        absolute.globals[0]
            .initializer
            .as_mut()
            .unwrap()
            .relocations[2]
            .width = 32;
        verify(&absolute).unwrap();
        let mut invalid = m.clone();
        invalid.globals[0].initializer.as_mut().unwrap().relocations[1].offset = 2;
        rejects(&invalid, "overlapping relocations");
        let mut invalid = relative_initializer_module();
        invalid.globals[0].initializer.as_mut().unwrap().relocations[3].offset = 14;
        rejects(&invalid, "extends beyond initializer");
        for bad in [
            json!(1),
            json!(["relative_table"]),
            json!({"symbol":"relative_table"}),
        ] {
            let mut input = old.clone();
            input["globals"][0]["initializer"]["relocations"][0]["relative_to"] = bad;
            assert!(serde_json::from_value::<NativeModule>(input).is_err());
        }
        let mut input = old;
        input["globals"][0]["initializer"]["relocations"][0]["relative_addend"] = json!(0);
        assert!(serde_json::from_value::<NativeModule>(input).is_err());
    }

    fn relative_load_declaration_module(bits: u16) -> NativeModule {
        let mut m = module();
        m.types.push(Type::Int { bits });
        let mut f = builtin(&format!("llvm.load.relative.i{bits}"), &[3, 5]);
        f.signature.result = 3;
        m.functions.push(f);
        m.provenance.source_function_count += 1;
        m
    }

    #[test]
    fn exact_relative_load_declarations_are_owned_without_invented_native_calls() {
        for bits in [32, 64] {
            for triple in [
                "x86_64-unknown-linux-gnu",
                "aarch64-unknown-linux-gnu",
                "riscv64-unknown-linux-gnu",
            ] {
                let mut m = relative_load_declaration_module(bits);
                m.target.triple = triple.into();
                let source = serde_json::to_vec(&m).unwrap();
                verify(&m).unwrap();
                assert!(is_builtin_intrinsic(&m.functions[1].name));
                assert_eq!(
                    m.functions[1].intrinsic.as_deref(),
                    Some(m.functions[1].name.as_str())
                );
                assert_eq!(serde_json::to_vec(&m).unwrap(), source);
                assert_eq!(m.provenance.source_function_count, 2);
            }
        }
        for name in [
            "llvm.load.relative",
            "llvm.load.relative.i8",
            "llvm.load.relative.i032",
            "llvm.load.relative.i128",
            "llvm.load.relative.i64.p0",
            "llvm.load.relative.p1.i64",
        ] {
            assert!(!is_builtin_intrinsic(name));
            let mut m = relative_load_declaration_module(64);
            m.functions[1].name = name.into();
            m.functions[1].intrinsic = Some(name.into());
            rejects(&m, "invalid or unsupported intrinsic declaration");
        }
    }

    #[test]
    fn relative_load_declarations_reject_wrong_signatures_abi_and_escapes() {
        for bits in [32, 64] {
            for case in [
                "result",
                "offset",
                "base",
                "params",
                "abi",
                "variadic",
                "linkage",
                "visibility",
                "marker",
                "attributes",
            ] {
                let mut m = relative_load_declaration_module(bits);
                let f = &mut m.functions[1];
                match case {
                    "result" => f.signature.result = 2,
                    "offset" => {
                        f.signature.params[1] = 4;
                        f.params[1].ty = 4;
                    }
                    "base" => {
                        f.signature.params[0] = 2;
                        f.params[0].ty = 2;
                    }
                    "params" => {
                        f.signature.params.pop();
                        f.params.pop();
                    }
                    "abi" => f.signature.abi = "ocore".into(),
                    "variadic" => f.signature.variadic = true,
                    "linkage" => f.linkage = "internal".into(),
                    "visibility" => f.visibility = Visibility::Hidden,
                    "marker" => f.intrinsic = None,
                    "attributes" => f.signature.result_attributes = vec!["nonnull".into()],
                    _ => unreachable!(),
                }
                assert!(
                    verify(&m).is_err(),
                    "invalid relative intrinsic accepted: {bits}/{case}"
                );
            }
            let mut m = relative_load_declaration_module(bits);
            m.types[3] = Type::Pointer { address_space: 1 };
            rejects(&m, "invalid or unsupported intrinsic declaration");
            let m = relative_load_declaration_module(bits);
            for callee in [
                Operand::Symbol {
                    ty: 3,
                    name: m.functions[1].name.clone(),
                },
                Operand::SymbolOffset {
                    ty: 3,
                    name: m.functions[1].name.clone(),
                    addend: 0,
                },
            ] {
                let mut invalid = m.clone();
                invalid.functions[0].blocks[0]
                    .instructions
                    .push(Instruction {
                        result: Some(Value { id: 93, ty: 3 }),
                        operation: Operation::Freeze {
                            value: callee.clone(),
                        },
                    });
                rejects(&invalid, "intrinsic address");
                let mut invalid = m.clone();
                let signature = invalid.functions[1].signature.clone();
                invalid.functions[0].blocks[0]
                    .instructions
                    .push(Instruction {
                        result: Some(Value { id: 93, ty: 3 }),
                        operation: Operation::Call {
                            control_effects: Default::default(),
                            callee,
                            signature,
                            args: vec![Operand::Null { ty: 3 }, integer(5, 0)],
                        },
                    });
                rejects(&invalid, "intrinsic address");
            }
            let mut invalid = m.clone();
            global(&mut invalid);
            invalid.globals[0]
                .initializer
                .as_mut()
                .unwrap()
                .relocations
                .push(Relocation {
                    offset: 0,
                    width: 64,
                    symbol: m.functions[1].name.clone(),
                    addend: 0,
                    relative_to: None,
                    block: None,
                });
            rejects(&invalid, "intrinsic address");
        }
    }

    fn tls_signature(params: &[TypeId], result: TypeId) -> Signature {
        Signature {
            params: params.to_vec(),
            result,
            abi: "c".into(),
            variadic: false,
            param_attributes: vec![],
            result_attributes: vec![],
            argument_storage: Vec::new(),
            return_storage: None,
        }
    }

    fn tls_module(triple: &str) -> NativeModule {
        let mut m = module();
        m.target.triple = triple.into();
        m.target.tls_profile = Some(TlsProfile::LinuxElfStaticNonpreemptiveV1);
        global(&mut m);
        m.globals[0].name = "tls_counter".into();
        m.globals[0].thread_local = true;
        m.globals[0].tls_model = Some(TlsModel::GeneralDynamic);
        m.functions[0].signature = tls_signature(&[], 3);
        m.functions[0].params.clear();
        m.functions[0].entry = Some(10);
        m.functions[0].blocks = vec![Block {
            id: 10,
            instructions: vec![Instruction {
                result: Some(Value { id: 77, ty: 3 }),
                operation: Operation::ThreadLocalAddress {
                    global: "tls_counter".into(),
                },
            }],
            terminator: Terminator::Return {
                value: Some(value(77)),
            },
        }];
        m
    }

    #[test]
    fn initial_exec_tls_aliases_require_an_exact_storage_unit() {
        let mut module = tls_module("x86_64-unknown-linux-gnu");
        let code = module.functions.pop().unwrap();
        module.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
        module.provenance.source_function_count = 0;
        module.globals[0].tls_model = Some(TlsModel::InitialExec);
        for name in ["secondary", "another"] {
            module.aliases.push(Alias {
                name: name.into(),
                ty: 2,
                aliasee: "tls_counter".into(),
                linkage: "external".into(),
                visibility: Visibility::Hidden,
            });
            module.provenance.source_alias_count += 1;
            module.initial_exec_tls_aliases.push(name.into());
        }
        verify(&module).unwrap();
        for change in 0..14 {
            let mut bad = module.clone();
            match change {
                0 => bad.initial_exec_tls_aliases.clear(),
                1 => bad.initial_exec_tls_aliases.reverse(),
                2 => bad.initial_exec_tls_aliases[1] = "secondary".into(),
                3 => bad.aliases[0].aliasee = "another".into(),
                4 => bad.aliases[0].ty = 3,
                5 => bad.aliases[0].visibility = Visibility::Default,
                6 => bad.aliases[1].linkage = "weak".into(),
                7 => bad.globals[0].tls_model = Some(TlsModel::LocalExec),
                8 => bad.globals[0].initializer = None,
                9 => bad.globals[0].initializer.as_mut().unwrap().bytes[3] = 5,
                10 => bad.globals[0].constant = true,
                11 => bad.target.tls_profile = None,
                12 => bad.target.strict_fp_profile = None,
                _ => {
                    bad.functions.push(code.clone());
                    bad.provenance.source_function_count = 1;
                }
            }
            assert!(verify(&bad).is_err(), "accepted TLS mutation {change}");
        }
    }

    #[test]
    fn tls_profile_preserves_all_source_models_and_cold_declarations_on_each_linux_isa() {
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            for model in [
                TlsModel::GeneralDynamic,
                TlsModel::LocalDynamic,
                TlsModel::InitialExec,
                TlsModel::LocalExec,
            ] {
                for constant in [false, true] {
                    let mut m = tls_module(triple);
                    m.globals[0].tls_model = Some(model);
                    m.globals[0].constant = constant;
                    let mut declaration = m.globals[0].clone();
                    declaration.name = "cold_tls_provider".into();
                    declaration.initializer = None;
                    declaration.tls_model = Some(TlsModel::InitialExec);
                    m.globals.push(declaration);
                    m.provenance.source_global_count += 1;
                    m.functions[0].blocks.push(Block {
                        id: 999,
                        instructions: vec![Instruction {
                            result: Some(Value { id: 999, ty: 3 }),
                            operation: Operation::ThreadLocalAddress {
                                global: "cold_tls_provider".into(),
                            },
                        }],
                        terminator: Terminator::Return {
                            value: Some(value(999)),
                        },
                    });
                    let before = serde_json::to_value(&m).unwrap();
                    verify(&m).unwrap();
                    assert_eq!(serde_json::to_value(&m).unwrap(), before);
                    let restored =
                        NativeModule::from_json(&serde_json::to_vec(&m).unwrap()).unwrap();
                    assert_eq!(restored.globals[0].tls_model, Some(model));
                    assert_eq!(restored.provenance.source_global_count, 2);
                    assert!(instruction_operands(
                        &restored.functions[0].blocks[0].instructions[0].operation
                    )
                    .is_empty());
                }
            }
        }
        for triple in [
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "riscv64-unknown-linux-musl",
        ] {
            verify(&tls_module(triple)).unwrap();
        }
        for abi in [None, Some("lp64"), Some("lp64d")] {
            let mut m = tls_module("riscv64-unknown-linux-gnu");
            m.target.abi = abi.map(str::to_owned);
            verify(&m).unwrap();
        }
    }

    #[test]
    fn tls_requires_explicit_profile_model_and_exact_linux_pointer_layout_even_when_cold() {
        let good = tls_module("x86_64-unknown-linux-gnu");
        let mut invalid = good.clone();
        invalid.target.tls_profile = None;
        rejects(
            &invalid,
            "TLS storage requires an explicit native TLS profile",
        );
        invalid = good.clone();
        invalid.globals[0].tls_model = None;
        rejects(&invalid, "original access model");
        invalid = good.clone();
        invalid.globals[0].thread_local = false;
        rejects(&invalid, "TLS access model requires thread-local storage");
        for triple in [
            "x86_64-unknown-none",
            "aarch64-apple-darwin",
            "riscv64-unknown-none",
            "i686-unknown-linux-gnu",
            "aarch64_be-unknown-linux-gnu",
            "x86_64-unknown-none-linux-gnu",
        ] {
            invalid = good.clone();
            invalid.target.triple = triple.into();
            rejects(&invalid, "native TLS profile requires Linux");
        }
        for layout in [
            "e-p:32:32-i64:64",
            "e-p:64:64:64:32-i64:64",
            "e-p:64:64-i64:64-ni:1",
            "e-p:64:64-i64:64-A1",
            "e-p:64:64-i64:64-P1",
            "e-p:64:64-i64:64-G1",
        ] {
            invalid = good.clone();
            invalid.target.data_layout = layout.into();
            if layout.contains("p:32") {
                invalid.target.pointer_bits = 32;
            }
            rejects(&invalid, "native TLS profile requires Linux");
        }
        invalid = good.clone();
        invalid.target.data_layout = "E-p:64:64-i64:64".into();
        invalid.target.little_endian = false;
        rejects(&invalid, "native TLS profile requires Linux");
        invalid = tls_module("riscv64-unknown-linux-gnu");
        invalid.target.abi = Some("ilp32".into());
        rejects(&invalid, "native TLS profile requires Linux");
        for (owner, field, text) in [
            ("target", "tls_profile", "linux_dynamic_v1"),
            ("global", "tls_model", "emulated"),
        ] {
            let mut json = serde_json::to_value(&good).unwrap();
            if owner == "target" {
                json["target"][field] = json!(text);
            } else {
                json["globals"][0][field] = json!(text);
            }
            assert!(serde_json::from_value::<NativeModule>(json).is_err());
        }
        // An unused declared execution profile is still a checked contract.
        invalid = module();
        invalid.target.tls_profile = Some(TlsProfile::LinuxElfStaticNonpreemptiveV1);
        invalid.target.triple = "x86_64-unknown-none".into();
        rejects(&invalid, "native TLS profile requires Linux");
    }

    #[test]
    fn current_thread_address_requires_exact_tls_identity_and_pointer_ssa_result() {
        let good = tls_module("x86_64-unknown-linux-gnu");
        for name in ["missing", "choose"] {
            let mut invalid = good.clone();
            invalid.functions[0].blocks[0].instructions[0].operation =
                Operation::ThreadLocalAddress {
                    global: name.into(),
                };
            rejects(
                &invalid,
                "current-thread address requires an included TLS global",
            );
        }
        let mut invalid = good.clone();
        global(&mut invalid);
        invalid.functions[0].blocks[0].instructions[0].operation = Operation::ThreadLocalAddress {
            global: "slot".into(),
        };
        rejects(
            &invalid,
            "current-thread address requires an included TLS global",
        );
        for ty in [1, 2] {
            invalid = good.clone();
            invalid.functions[0].blocks[0].instructions[0].result = Some(Value { id: 77, ty });
            rejects(
                &invalid,
                "current-thread address result requires an address-space-zero pointer",
            );
        }
        invalid = good.clone();
        invalid.functions[0].blocks[0].instructions[0].result = Some(Value { id: 77, ty: 0 });
        rejects(&invalid, "type 0 is unsized");
        invalid = good.clone();
        let ty = invalid.types.len();
        invalid.types.push(Type::Pointer { address_space: 1 });
        invalid.functions[0].blocks[0].instructions[0].result = Some(Value { id: 77, ty });
        rejects(
            &invalid,
            "current-thread address result requires an address-space-zero pointer",
        );
        invalid = good.clone();
        invalid.functions[0].blocks[0].instructions[0].result = None;
        rejects(&invalid, "instruction requires an SSA result");
        // The explicit operation itself cannot be used outside its profile,
        // even when there is no TLS definition that would diagnose it first.
        invalid = module();
        invalid.functions[0].blocks[0]
            .instructions
            .push(Instruction {
                result: Some(Value { id: 999, ty: 3 }),
                operation: Operation::ThreadLocalAddress {
                    global: "missing".into(),
                },
            });
        rejects(
            &invalid,
            "current-thread address requires an explicit native TLS profile",
        );
        let mut json = serde_json::to_value(&good).unwrap();
        json["functions"][0]["blocks"][0]["instructions"][0]["operation"]["offset"] = json!(0);
        assert!(serde_json::from_value::<NativeModule>(json).is_err());
    }

    #[test]
    fn raw_tls_symbol_pointers_reject_in_dead_nested_phi_and_initializer_uses() {
        let good = tls_module("x86_64-unknown-linux-gnu");
        let symbols = [
            Operand::Symbol {
                ty: 3,
                name: "tls_counter".into(),
            },
            Operand::SymbolOffset {
                ty: 3,
                name: "tls_counter".into(),
                addend: 0,
            },
            Operand::SymbolOffset {
                ty: 3,
                name: "tls_counter".into(),
                addend: i64::MIN,
            },
        ];
        for symbol in symbols {
            let mut invalid = good.clone();
            invalid.functions[0].blocks.push(Block {
                id: 999,
                instructions: vec![],
                terminator: Terminator::Return {
                    value: Some(symbol.clone()),
                },
            });
            rejects(
                &invalid,
                "TLS symbol address requires a current-thread address operation",
            );
            invalid = good.clone();
            let ty = invalid.types.len();
            invalid.types.push(Type::Struct {
                fields: vec![3],
                packed: false,
            });
            invalid.functions[0].blocks.push(Block {
                id: 999,
                instructions: vec![Instruction {
                    result: Some(Value { id: 999, ty }),
                    operation: Operation::Freeze {
                        value: Operand::Aggregate {
                            ty,
                            elements: vec![symbol.clone()],
                        },
                    },
                }],
                terminator: Terminator::Unreachable,
            });
            rejects(
                &invalid,
                "TLS symbol address requires a current-thread address operation",
            );
            invalid = good.clone();
            invalid.functions[0].blocks.push(Block {
                id: 999,
                instructions: vec![Instruction {
                    result: Some(Value { id: 999, ty: 3 }),
                    operation: Operation::Phi {
                        incoming: vec![PhiIncoming {
                            block: 999,
                            value: symbol,
                        }],
                    },
                }],
                terminator: Terminator::Jump { target: 999 },
            });
            rejects(
                &invalid,
                "TLS symbol address requires a current-thread address operation",
            );
        }
        for tls_template in [false, true] {
            let mut invalid = good.clone();
            let mut storage = invalid.globals[0].clone();
            storage.name = "static_address_template".into();
            storage.ty = 3;
            if !tls_template {
                storage.thread_local = false;
                storage.tls_model = None;
            }
            storage.initializer.as_mut().unwrap().relocations = vec![Relocation {
                offset: 0,
                width: 64,
                symbol: "tls_counter".into(),
                addend: 0,
                relative_to: None,
                block: None,
            }];
            invalid.globals.push(storage);
            invalid.provenance.source_global_count += 1;
            rejects(
                &invalid,
                "initializer cannot contain a static address of TLS storage",
            );
        }
    }

    #[test]
    fn tls_templates_keep_static_pointer_initializers_but_not_tls_relative_addresses() {
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            let mut m = tls_module(triple);
            global(&mut m);
            for target in ["slot", "choose"] {
                let mut storage = m.globals[0].clone();
                storage.name = format!("tls_pointer_{target}");
                storage.ty = 3;
                storage.initializer.as_mut().unwrap().relocations = vec![Relocation {
                    offset: 0,
                    width: 64,
                    symbol: target.into(),
                    addend: 0,
                    relative_to: None,
                    block: None,
                }];
                m.globals.push(storage);
                m.provenance.source_global_count += 1;
            }
            verify(&m).unwrap();
            let mut invalid = m.clone();
            invalid.globals[0].linkage = "private".into();
            invalid.globals[0].initializer.as_mut().unwrap().relocations = vec![Relocation {
                offset: 0,
                width: 32,
                symbol: "slot".into(),
                addend: -1,
                relative_to: Some("tls_counter".into()),
                block: None,
            }];
            rejects(&invalid, "initialized private/internal non-TLS global");
            invalid = m.clone();
            invalid.globals[0].linkage = "common".into();
            rejects(
                &invalid,
                "common global must be mutable, zero initialized, non-TLS",
            );
        }
    }

    #[test]
    fn tls_comdat_storage_is_supported_only_with_the_explicit_profile_while_aliases_stay_rejected()
    {
        for selection in [ComdatSelection::Any, ComdatSelection::NoDeduplicate] {
            let mut m = tls_module("x86_64-unknown-linux-gnu");
            m.comdats.push(Comdat {
                name: "tls.group".into(),
                selection,
            });
            m.provenance.referenced_comdat_count = 1;
            m.globals[0].comdat = Some("tls.group".into());
            m.functions[0].comdat = Some("tls.group".into());
            global(&mut m);
            m.globals[1].comdat = Some("tls.group".into());
            verify(&m).unwrap();
            let mut invalid = m.clone();
            invalid.target.tls_profile = None;
            rejects(
                &invalid,
                "TLS COMDAT members require explicit storage/model lowering",
            );
            invalid = m.clone();
            invalid.globals[0].initializer = None;
            rejects(&invalid, "COMDAT member must be an emitted definition");
            invalid = m.clone();
            invalid.aliases.push(Alias {
                name: "tls_alias".into(),
                ty: 2,
                aliasee: "tls_counter".into(),
                linkage: "external".into(),
                visibility: Visibility::Default,
            });
            invalid.provenance.source_alias_count += 1;
            rejects(
                &invalid,
                "TLS aliases require explicit storage/model lowering",
            );
        }
    }

    #[test]
    fn current_thread_pointers_flow_through_ordinary_calls_returns_and_simultaneous_phi_edges() {
        let mut m = tls_module("x86_64-unknown-linux-gnu");
        let mut provider = m.functions[0].clone();
        provider.name = "consume_pointer".into();
        provider.signature = tls_signature(&[3], 0);
        provider.params = vec![Value { id: 0, ty: 3 }];
        provider.entry = None;
        provider.blocks.clear();
        m.functions.push(provider);
        m.provenance.source_function_count += 1;
        m.functions[0].blocks[0].instructions.push(Instruction {
            result: None,
            operation: Operation::Call {
                control_effects: Default::default(),
                callee: Operand::Symbol {
                    ty: 3,
                    name: "consume_pointer".into(),
                },
                signature: tls_signature(&[3], 0),
                args: vec![value(77)],
            },
        });
        verify(&m).unwrap();
        m.functions[0].signature = tls_signature(&[1], 3);
        m.functions[0].params = vec![Value { id: 0, ty: 1 }];
        m.functions[0].blocks = vec![
            Block {
                id: 10,
                instructions: vec![],
                terminator: Terminator::Branch {
                    condition: value(0),
                    on_true: 20,
                    on_false: 30,
                },
            },
            Block {
                id: 20,
                instructions: vec![Instruction {
                    result: Some(Value { id: 77, ty: 3 }),
                    operation: Operation::ThreadLocalAddress {
                        global: "tls_counter".into(),
                    },
                }],
                terminator: Terminator::Jump { target: 40 },
            },
            Block {
                id: 30,
                instructions: vec![Instruction {
                    result: Some(Value { id: 78, ty: 3 }),
                    operation: Operation::ThreadLocalAddress {
                        global: "tls_counter".into(),
                    },
                }],
                terminator: Terminator::Jump { target: 40 },
            },
            Block {
                id: 40,
                instructions: vec![Instruction {
                    result: Some(Value { id: 79, ty: 3 }),
                    operation: Operation::Phi {
                        incoming: vec![
                            PhiIncoming {
                                block: 20,
                                value: value(77),
                            },
                            PhiIncoming {
                                block: 30,
                                value: value(78),
                            },
                        ],
                    },
                }],
                terminator: Terminator::Return {
                    value: Some(value(79)),
                },
            },
        ];
        verify(&m).unwrap();
        let Operation::Phi { incoming } = &mut m.functions[0].blocks[3].instructions[0].operation
        else {
            panic!()
        };
        incoming[1].value = value(77);
        rejects(&m, "does not dominate");
    }

    #[test]
    fn exact_threadlocal_intrinsic_declaration_retains_inventory_and_rejects_native_escape() {
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            let mut m = tls_module(triple);
            let mut declaration = builtin("llvm.threadlocal.address.p0", &[3]);
            declaration.signature.result = 3;
            m.functions.push(declaration);
            m.provenance.source_function_count += 1;
            verify(&m).unwrap();
            assert!(is_builtin_intrinsic("llvm.threadlocal.address.p0"));
            for name in [
                "llvm.threadlocal.address",
                "llvm.threadlocal.address.p1",
                "llvm.threadlocal.address.p0.extra",
                "llvm.threadlocal.address.i64",
            ] {
                let mut invalid = m.clone();
                invalid.functions[1].name = name.into();
                invalid.functions[1].intrinsic = Some(name.into());
                rejects(&invalid, "unsupported intrinsic declaration");
                assert!(!is_builtin_intrinsic(name));
            }
            for mutation in 0..11 {
                let mut invalid = m.clone();
                let f = &mut invalid.functions[1];
                match mutation {
                    0 => f.signature.result = 2,
                    1 => {
                        f.signature.params = vec![2];
                        f.params[0].ty = 2;
                    }
                    2 => {
                        f.signature.params.clear();
                        f.params.clear();
                    }
                    3 => f.signature.abi = "fast".into(),
                    4 => f.signature.variadic = true,
                    5 => f.visibility = Visibility::Hidden,
                    6 => f.linkage = "internal".into(),
                    7 => f.intrinsic = None,
                    8 => f.signature.param_attributes = vec![vec!["nonnull".into()]],
                    9 => f.signature.result_attributes = vec!["nonnull".into()],
                    10 => f.intrinsic = Some("llvm.load.relative.i32".into()),
                    _ => unreachable!(),
                }
                rejects(
                    &invalid,
                    if matches!(mutation, 8 | 9) {
                        "unsupported imported ABI attribute"
                    } else {
                        "unsupported intrinsic declaration"
                    },
                );
            }
            let mut invalid = m.clone();
            let ty = invalid.types.len();
            invalid.types.push(Type::Pointer { address_space: 1 });
            invalid.functions[1].signature.params[0] = ty;
            invalid.functions[1].params[0].ty = ty;
            invalid.functions[1].signature.result = ty;
            rejects(&invalid, "unsupported intrinsic declaration");
            for callee in [
                Operand::Symbol {
                    ty: 3,
                    name: "llvm.threadlocal.address.p0".into(),
                },
                Operand::SymbolOffset {
                    ty: 3,
                    name: "llvm.threadlocal.address.p0".into(),
                    addend: 0,
                },
            ] {
                invalid = m.clone();
                invalid.functions[0].blocks[0]
                    .instructions
                    .push(Instruction {
                        result: Some(Value { id: 99, ty: 3 }),
                        operation: Operation::Freeze {
                            value: callee.clone(),
                        },
                    });
                rejects(&invalid, "intrinsic address");
                invalid = m.clone();
                invalid.functions[0].blocks[0]
                    .instructions
                    .push(Instruction {
                        result: Some(Value { id: 99, ty: 3 }),
                        operation: Operation::Call {
                            control_effects: Default::default(),
                            callee,
                            signature: tls_signature(&[3], 3),
                            args: vec![value(77)],
                        },
                    });
                rejects(&invalid, "intrinsic address");
            }
            invalid = m.clone();
            invalid.target.tls_profile = None;
            invalid.globals.clear();
            invalid.provenance.source_global_count = 0;
            invalid.functions[0].blocks.clear();
            invalid.functions[0].entry = None;
            rejects(
                &invalid,
                "thread-local intrinsic requires an explicit native TLS profile",
            );
        }
    }

    // Authored structural fixtures. Printed evidence below exercises the
    // verifier's anchored prefix/digest contract, not an upstream import claim.
    fn noalias_module() -> NativeModule {
        let mut m = module();
        m.types.push(Type::Metadata {});
        let signature = Signature {
            params: vec![5],
            result: 0,
            abi: "c".into(),
            variadic: false,
            param_attributes: vec![vec![]],
            result_attributes: vec![],
            argument_storage: Vec::new(),
            return_storage: None,
        };
        m.types.push(Type::Function {
            signature: signature.clone(),
        });
        let mut declaration = m.functions[0].clone();
        declaration.name = NOALIAS_SCOPE_DECL.into();
        declaration.signature = signature;
        declaration.params = vec![Value { id: 900, ty: 5 }];
        declaration.entry = None;
        declaration.blocks.clear();
        declaration.intrinsic = Some(NOALIAS_SCOPE_DECL.into());
        m.functions.push(declaration);
        m.provenance.source_function_count += 1;
        m.noalias_metadata = NoAliasMetadata {
            domains: vec![NoAliasDomain {
                id: 100,
                storage: NoAliasNodeStorage::Distinct,
                identity: NoAliasIdentity::SelfReference {},
                description: Some(vec![b'd', 0, 255]),
            }],
            scopes: vec![
                NoAliasScope {
                    id: 101,
                    storage: NoAliasNodeStorage::Distinct,
                    identity: NoAliasIdentity::SelfReference {},
                    domain: 100,
                    description: Some(b"same label".to_vec()),
                },
                NoAliasScope {
                    id: 102,
                    storage: NoAliasNodeStorage::Uniqued,
                    identity: NoAliasIdentity::Bytes {
                        bytes: vec![b's', 0, 254],
                    },
                    domain: 100,
                    description: None,
                },
            ],
            lists: vec![
                NoAliasScopeList {
                    id: 201,
                    storage: NoAliasNodeStorage::Distinct,
                    scopes: vec![101],
                },
                NoAliasScopeList {
                    id: 202,
                    storage: NoAliasNodeStorage::Distinct,
                    scopes: vec![101],
                },
                NoAliasScopeList {
                    id: 203,
                    storage: NoAliasNodeStorage::Uniqued,
                    scopes: vec![102],
                },
                NoAliasScopeList {
                    id: 204,
                    storage: NoAliasNodeStorage::Uniqued,
                    scopes: vec![],
                },
            ],
            attachments: vec![
                NoAliasAttachment {
                    source_order: None,
                    site: NoAliasSite {
                        function: "choose".into(),
                        block: 10,
                        instruction: 0,
                        instruction_count: 1,
                        source_instruction: 7,
                    },
                    alias_scope: Some(201),
                    noalias: Some(203),
                },
                NoAliasAttachment {
                    source_order: None,
                    site: NoAliasSite {
                        function: "choose".into(),
                        block: 20,
                        instruction: 0,
                        instruction_count: 1,
                        source_instruction: 1,
                    },
                    alias_scope: Some(202),
                    noalias: None,
                },
                NoAliasAttachment {
                    source_order: None,
                    site: NoAliasSite {
                        function: "choose".into(),
                        block: 40,
                        instruction: 1,
                        instruction_count: 0,
                        source_instruction: 3,
                    },
                    alias_scope: None,
                    noalias: Some(204),
                },
            ],
        };
        m.functions[0].blocks[1]
            .instructions
            .push(noalias_marker(201, 2));
        m.functions[0].blocks[2]
            .instructions
            .push(noalias_marker(202, 2));
        m
    }

    fn noalias_marker(list: usize, source: usize) -> Instruction {
        Instruction {
            result: None,
            operation: Operation::NoAliasScopeDecl {
                scope_list: list,
                source_instruction: source,
            },
        }
    }

    fn noalias_source(m: &mut NativeModule) {
        let mut nodes: Vec<_> = m
            .noalias_metadata
            .domains
            .iter()
            .map(|x| (x.id, x.storage))
            .chain(m.noalias_metadata.scopes.iter().map(|x| (x.id, x.storage)))
            .chain(m.noalias_metadata.lists.iter().map(|x| (x.id, x.storage)))
            .collect();
        nodes.sort_unstable_by_key(|x| x.0);
        m.provenance.noalias_metadata_source = nodes
            .into_iter()
            .map(|(id, storage)| {
                let prefix = if storage == NoAliasNodeStorage::Distinct {
                    "distinct "
                } else {
                    ""
                };
                let printer_bytes =
                    format!("!{id} = {prefix}!{{!\"distinct is just a description\"}}")
                        .into_bytes();
                NoAliasNodeSource {
                    id,
                    metadata_kind: 4,
                    printer_sha256: hex::encode(Sha256::digest(&printer_bytes)),
                    printer_bytes,
                }
            })
            .collect();
    }

    fn noalias_cfg(successors: &[Vec<usize>], sites: &[(usize, usize)]) -> NativeModule {
        let mut m = noalias_module();
        m.noalias_metadata.attachments.clear();
        let function = &mut m.functions[0];
        function.signature.params.clear();
        function.signature.result = 0;
        function.params.clear();
        function.entry = Some(0);
        function.blocks = successors
            .iter()
            .enumerate()
            .map(|(id, next)| Block {
                id,
                instructions: vec![],
                terminator: match next.as_slice() {
                    [] => Terminator::Return { value: None },
                    [target] => Terminator::Jump { target: *target },
                    [on_true, on_false] => Terminator::Branch {
                        condition: integer(1, 1),
                        on_true: *on_true,
                        on_false: *on_false,
                    },
                    [default, rest @ ..] => Terminator::Switch {
                        condition: integer(2, 0),
                        default: *default,
                        cases: rest
                            .iter()
                            .enumerate()
                            .map(|(value, target)| SwitchCase {
                                value: integer(2, value as u64),
                                target: *target,
                            })
                            .collect(),
                    },
                },
            })
            .collect();
        for (block, list) in sites {
            let body = &mut function.blocks[*block];
            body.instructions
                .push(noalias_marker(*list, body.instructions.len()));
        }
        m
    }

    #[test]
    fn noalias_metadata_retains_exact_unsized_declaration_graph_and_bytes() {
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-unknown-linux-gnu",
        ] {
            let mut m = noalias_module();
            m.target.triple = target.into();
            noalias_source(&mut m);
            verify(&m).unwrap();
            assert!(is_builtin_intrinsic(NOALIAS_SCOPE_DECL));
            assert!(is_metadata_builtin_intrinsic(NOALIAS_SCOPE_DECL));
            assert!(!is_metadata_builtin_intrinsic(
                "llvm.experimental.noalias.scope.decl.p0"
            ));
            assert!(type_size(&m, 5).is_err());
            assert!(type_alignment(&m, 5).is_err());
            assert!(value_leaf_layout(&m, 5).is_err());
            assert_eq!(type_layouts(&m).unwrap()[5], None);
            assert!(!value_leaf_layouts(&m, &[5]).unwrap().contains_key(&5));
            let source = m.to_json().unwrap();
            let restored = NativeModule::from_json(&source).unwrap();
            assert_eq!(source, restored.to_json().unwrap());
            assert_eq!(restored.functions[1].signature.params, vec![5]);
            assert_eq!(restored.functions[1].params, vec![Value { id: 900, ty: 5 }]);
            assert_eq!(
                restored.noalias_metadata.domains[0].description,
                Some(vec![b'd', 0, 255])
            );
            assert!(matches!(&restored.noalias_metadata.scopes[1].identity,
                NoAliasIdentity::Bytes {bytes} if bytes == &[b's',0,254]));
            assert_eq!(restored.noalias_metadata.scopes[1].description, None);
            verify(&restored).unwrap();
            // Native opcodes may stand alone, like Trap and memory operations;
            // retaining a compiler declaration does not create an ABI call.
            let mut standalone = restored;
            standalone.functions.pop();
            standalone.types.pop();
            standalone.provenance.source_function_count -= 1;
            verify(&standalone).unwrap();
        }
        let mut encoded = serde_json::to_value(module()).unwrap();
        encoded.as_object_mut().unwrap().remove("noalias_metadata");
        encoded["provenance"]
            .as_object_mut()
            .unwrap()
            .remove("noalias_metadata_source");
        verify(&serde_json::from_value(encoded).unwrap()).unwrap();
    }

    #[test]
    fn noalias_graph_references_and_shared_node_namespace_are_checked() {
        let m = noalias_module();
        let mut bad = m.clone();
        bad.noalias_metadata.domains[0].id = 101;
        rejects(&bad, "duplicate node ID");
        bad = m.clone();
        bad.noalias_metadata.scopes[0].domain = 999;
        rejects(&bad, "unknown domain");
        bad = m.clone();
        bad.noalias_metadata.scopes[0].domain = 101;
        rejects(&bad, "unknown domain");
        bad = m.clone();
        bad.noalias_metadata.lists[0].scopes = vec![999];
        rejects(&bad, "unknown scope");
        bad = m.clone();
        bad.noalias_metadata.lists[0].scopes.clear();
        rejects(&bad, "exactly one actual scope");
        bad = m.clone();
        bad.noalias_metadata.lists[0].scopes.push(101);
        rejects(&bad, "exactly one actual scope");
        // Lists on accesses retain repetitions/order and may be empty. Unused
        // typed graph nodes are retained rather than falsely declared dropped.
        let mut valid = m;
        valid.noalias_metadata.lists[3].scopes = vec![102, 101, 102];
        valid.noalias_metadata.domains.push(NoAliasDomain {
            id: 800,
            storage: NoAliasNodeStorage::Uniqued,
            identity: NoAliasIdentity::Bytes { bytes: vec![] },
            description: Some(vec![]),
        });
        verify(&valid).unwrap();
    }

    #[test]
    fn noalias_source_node_evidence_is_complete_hashed_and_storage_anchored() {
        let mut m = noalias_module();
        noalias_source(&mut m);
        verify(&m).unwrap();
        let mut bad = m.clone();
        bad.provenance.noalias_metadata_source.pop();
        rejects(&bad, "inventory does not match graph");
        bad = m.clone();
        bad.provenance.noalias_metadata_source[1].id = 100;
        rejects(&bad, "duplicate source");
        bad = m.clone();
        bad.provenance.noalias_metadata_source[0].id = 999;
        rejects(&bad, "unknown metadata node");
        bad = m.clone();
        bad.provenance.noalias_metadata_source[0].metadata_kind = 5;
        rejects(&bad, "not an MDTuple");
        bad = m.clone();
        bad.provenance.noalias_metadata_source[0].printer_sha256 = "0".repeat(64);
        rejects(&bad, "digest does not match");
        for body in [
            b"!100 = !{!\"distinct\"}".as_slice(),
            b"!100 = <temporary!> !{}",
            b"!<0xab> = distinct !{}",
            b"untrusted = distinct !{}",
        ] {
            bad = m.clone();
            let node = &mut bad.provenance.noalias_metadata_source[0];
            node.printer_bytes = body.to_vec();
            node.printer_sha256 = hex::encode(Sha256::digest(body));
            rejects(&bad, "storage prefix");
        }
        // A process-address fallback is evidence only, not a portable node ID.
        let node = &mut m.provenance.noalias_metadata_source[0];
        node.printer_bytes = b"<0x123ABC> = distinct !{}".to_vec();
        node.printer_sha256 = hex::encode(Sha256::digest(&node.printer_bytes));
        assert_eq!(node.id, 100);
        verify(&m).unwrap();
    }

    #[test]
    fn noalias_attachment_ranges_source_order_and_cold_sites_are_verified() {
        let m = noalias_module();
        for name in ["missing", NOALIAS_SCOPE_DECL] {
            let mut bad = m.clone();
            bad.noalias_metadata.attachments[0].site.function = name.into();
            rejects(&bad, "function definition");
        }
        let mut bad = m.clone();
        bad.noalias_metadata.attachments[0].site.block = 999;
        rejects(&bad, "unknown block");
        for (start, count) in [(2, 0), (1, 1), (0, usize::MAX), (usize::MAX, 1)] {
            bad = m.clone();
            bad.noalias_metadata.attachments[0].site.instruction = start;
            bad.noalias_metadata.attachments[0].site.instruction_count = count;
            rejects(&bad, "range is out of bounds");
        }
        bad = m.clone();
        bad.noalias_metadata.attachments[0].alias_scope = None;
        bad.noalias_metadata.attachments[0].noalias = None;
        rejects(&bad, "neither alias.scope nor noalias");
        bad = m.clone();
        bad.noalias_metadata.attachments[0].noalias = Some(999);
        rejects(&bad, "unknown scope list");
        bad = m.clone();
        bad.noalias_metadata
            .attachments
            .push(bad.noalias_metadata.attachments[0].clone());
        rejects(&bad, "duplicate source instruction attachment");
        bad = m.clone();
        bad.noalias_metadata.attachments[1].site.instruction_count = 2;
        rejects(&bad, "overlap or are out of order");
        bad = m.clone();
        bad.noalias_metadata.attachments[1].site.source_instruction = 2;
        rejects(&bad, "marker and attachment source ranges differ");
        bad = m.clone();
        bad.functions[0].blocks[1]
            .instructions
            .push(noalias_marker(203, 2));
        rejects(&bad, "duplicate marker source instruction");
        // Zero-length erased source instructions can share an anchor in
        // source order, while preserving the separately retained source IDs.
        let mut valid = m;
        valid.noalias_metadata.attachments.push(NoAliasAttachment {
            source_order: None,
            site: NoAliasSite {
                function: "choose".into(),
                block: 10,
                instruction: 0,
                instruction_count: 0,
                source_instruction: 5,
            },
            alias_scope: Some(204),
            noalias: None,
        });
        valid.noalias_metadata.attachments.push(NoAliasAttachment {
            source_order: None,
            site: NoAliasSite {
                function: "choose".into(),
                block: 10,
                instruction: 0,
                instruction_count: 0,
                source_instruction: 6,
            },
            alias_scope: None,
            noalias: Some(204),
        });
        verify(&valid).unwrap();
        valid.functions[0].blocks.push(Block {
            id: 999,
            instructions: vec![noalias_marker(203, 0)],
            terminator: Terminator::Return {
                value: Some(integer(2, 0)),
            },
        });
        valid.noalias_metadata.attachments.push(NoAliasAttachment {
            source_order: None,
            site: NoAliasSite {
                function: "choose".into(),
                block: 999,
                instruction: 0,
                instruction_count: 1,
                source_instruction: 0,
            },
            alias_scope: Some(201),
            noalias: None,
        });
        verify(&valid).unwrap();
        valid
            .noalias_metadata
            .attachments
            .last_mut()
            .unwrap()
            .site
            .instruction_count = 2;
        rejects(&valid, "range is out of bounds");
    }

    #[test]
    fn noalias_dominance_uses_actual_scope_not_wrapper_or_description() {
        let mut m = noalias_cfg(
            &[vec![1, 2], vec![3], vec![3], vec![]],
            &[(1, 201), (2, 202)],
        );
        verify(&m).unwrap();
        m.functions[0].blocks[0]
            .instructions
            .push(noalias_marker(203, 0));
        verify(&m).unwrap();
        // The different actual scope may have the same description and string
        // bytes; only graph identity controls declaration dominance.
        m.noalias_metadata.scopes[1].description = m.noalias_metadata.scopes[0].description.clone();
        verify(&m).unwrap();
        m.functions[0].blocks[0].instructions[0] = noalias_marker(202, 0);
        rejects(&m, "dominates another declaration of the same actual scope");
        let mut same_block = noalias_cfg(&[vec![]], &[(0, 201), (0, 202)]);
        rejects(
            &same_block,
            "dominates another declaration of the same actual scope",
        );
        same_block.functions[0].blocks[0].instructions[1] = noalias_marker(203, 1);
        verify(&same_block).unwrap();
    }

    #[test]
    fn noalias_dominance_scales_without_a_scope_count_ceiling() {
        for count in [32, 33, 65, 4096] {
            let mut successors = vec![(1..=count).collect()];
            successors.resize_with(count + 1, Vec::new);
            let sites: Vec<_> = (1..=count)
                .map(|block| (block, if block % 2 == 0 { 201 } else { 202 }))
                .collect();
            let m = noalias_cfg(&successors, &sites);
            verify(&m).unwrap();
            let mut bad = m.clone();
            bad.functions[0].blocks[0]
                .instructions
                .push(noalias_marker(202, 0));
            rejects(
                &bad,
                "dominates another declaration of the same actual scope",
            );
            bad = m;
            bad.functions[0].blocks[count]
                .instructions
                .push(noalias_marker(201, 1));
            rejects(
                &bad,
                "dominates another declaration of the same actual scope",
            );
        }
    }

    #[test]
    fn noalias_dominance_handles_dynamic_loops_unreachable_targets_and_functions() {
        let single_loop = noalias_cfg(&[vec![1], vec![1, 2], vec![]], &[(1, 201)]);
        verify(&single_loop).unwrap();
        let duplicated_loop = noalias_cfg(
            &[vec![1], vec![2, 3], vec![1], vec![]],
            &[(1, 201), (2, 202)],
        );
        rejects(
            &duplicated_loop,
            "dominates another declaration of the same actual scope",
        );
        let dead = noalias_cfg(&[vec![], vec![], vec![]], &[(1, 201)]);
        verify(&dead).unwrap();
        let mut bad = dead.clone();
        bad.functions[0].blocks[2]
            .instructions
            .push(noalias_marker(202, 0));
        rejects(&bad, "unreachable target");
        bad = dead.clone();
        bad.functions[0].blocks[0]
            .instructions
            .push(noalias_marker(202, 0));
        rejects(&bad, "unreachable target");
        let mut different = dead;
        different.functions[0].blocks[2]
            .instructions
            .push(noalias_marker(203, 0));
        verify(&different).unwrap();
        let mut other = different.functions[0].clone();
        other.name = "other_function".into();
        different.functions.push(other);
        different.provenance.source_function_count += 1;
        verify(&different).unwrap();
    }

    #[test]
    fn noalias_metadata_has_no_ordinary_storage_ssa_or_calling_abi() {
        let m = noalias_module();
        let mut bad = m.clone();
        bad.functions[0].signature.params[0] = 5;
        bad.functions[0].params[0].ty = 5;
        rejects(&bad, "unsized");
        bad = m.clone();
        bad.functions[0].signature.result = 5;
        rejects(&bad, "unsized");
        bad = m.clone();
        bad.types.push(Type::Array { element: 5, len: 0 });
        rejects(&bad, "array element is unsized");
        bad = m.clone();
        bad.types.push(Type::Struct {
            fields: vec![5],
            packed: true,
        });
        rejects(&bad, "struct field is unsized");
        bad = m.clone();
        global(&mut bad);
        bad.globals[0].ty = 5;
        bad.globals[0].initializer = None;
        rejects(&bad, "unsized");
        bad = m.clone();
        bad.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 950, ty: 5 }),
            operation: Operation::Freeze {
                value: Operand::Undef { ty: 5 },
            },
        });
        rejects(&bad, "unsized");
        bad = m.clone();
        bad.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 950, ty: 2 }),
            operation: Operation::Freeze {
                value: Operand::Poison { ty: 5 },
            },
        });
        rejects(&bad, "unsized");
        bad = m.clone();
        let call_signature = bad.functions[1].signature.clone();
        bad.functions[0].blocks[0].instructions.push(Instruction {
            result: None,
            operation: Operation::Call {
                control_effects: Default::default(),
                callee: Operand::Null { ty: 3 },
                signature: call_signature,
                args: vec![Operand::Undef { ty: 5 }],
            },
        });
        rejects(&bad, "unsized");
        let mut ordinary = m.functions[1].clone();
        ordinary.name = "ordinary_metadata".into();
        ordinary.intrinsic = None;
        bad = m.clone();
        bad.functions.push(ordinary);
        bad.provenance.source_function_count += 1;
        rejects(&bad, "unsized");
        for target in [
            crate::ocore::Target::X86_64UnknownNone,
            crate::ocore::Target::Aarch64UnknownNone,
            crate::ocore::Target::Riscv64UnknownNone,
        ] {
            let mut target_module = m.clone();
            target_module.target.triple = match target {
                crate::ocore::Target::X86_64UnknownNone => "x86_64-unknown-linux-gnu",
                crate::ocore::Target::Aarch64UnknownNone => "aarch64-unknown-linux-gnu",
                crate::ocore::Target::Riscv64UnknownNone => "riscv64-unknown-linux-gnu",
            }
            .into();
            let error =
                crate::ocore::native_abi::plan(&target_module, target, &m.functions[1].signature)
                    .unwrap_err();
            assert!(
                error.message.contains("unsupported original ABI type"),
                "{}",
                error.message
            );
        }
        let mut detached = m;
        detached.functions.pop();
        detached.provenance.source_function_count -= 1;
        rejects(
            &detached,
            "metadata function type requires its included owned intrinsic declaration",
        );
    }

    #[test]
    fn noalias_intrinsic_ownership_signature_and_addresses_remain_exact() {
        let m = noalias_module();
        for variant in 0..9 {
            let mut bad = m.clone();
            bad.types.pop();
            let f = &mut bad.functions[1];
            match variant {
                0 => f.signature.abi = "fastcc".into(),
                1 => f.signature.variadic = true,
                2 => f.signature.result = 2,
                3 => f.signature.params = vec![3],
                4 => f.signature.params.push(5),
                5 => f.signature.param_attributes = vec![vec!["signext".into()]],
                6 => f.signature.result_attributes = vec!["zeroext".into()],
                7 => f.signature.return_storage = Some(ReturnStorage { param: 0, ty: 2 }),
                8 => f.signature.param_attributes = vec![vec![], vec![]],
                _ => unreachable!(),
            }
            assert!(verify(&bad).is_err(), "variant {variant} was accepted");
        }
        for variant in 0..5 {
            let mut bad = m.clone();
            bad.types.pop();
            let f = &mut bad.functions[1];
            match variant {
                0 => f.visibility = Visibility::Hidden,
                1 => f.linkage = "private".into(),
                2 => f.intrinsic = None,
                3 => f.intrinsic = Some("llvm.experimental.noalias.scope.decl.p0".into()),
                4 => {
                    f.entry = Some(0);
                    f.blocks = vec![Block {
                        id: 0,
                        instructions: vec![],
                        terminator: Terminator::Return { value: None },
                    }];
                }
                _ => unreachable!(),
            }
            assert!(
                verify(&bad).is_err(),
                "header variant {variant} was accepted"
            );
        }
        let mut bad = m.clone();
        bad.functions[0].blocks[1].instructions[1].result = Some(Value { id: 950, ty: 2 });
        rejects(&bad, "cannot define an SSA value");
        bad = m.clone();
        bad.functions[0].blocks[0].instructions.push(Instruction {
            result: Some(Value { id: 950, ty: 3 }),
            operation: Operation::Freeze {
                value: Operand::Symbol {
                    ty: 3,
                    name: NOALIAS_SCOPE_DECL.into(),
                },
            },
        });
        rejects(&bad, "intrinsic address");
        bad = m.clone();
        global(&mut bad);
        bad.globals[0]
            .initializer
            .as_mut()
            .unwrap()
            .relocations
            .push(Relocation {
                offset: 0,
                symbol: NOALIAS_SCOPE_DECL.into(),
                addend: 0,
                width: 64,
                relative_to: None,
                block: None,
            });
        rejects(&bad, "intrinsic address");
        bad = m;
        bad.aliases.push(Alias {
            name: "escaped".into(),
            ty: 6,
            aliasee: NOALIAS_SCOPE_DECL.into(),
            linkage: "external".into(),
            visibility: Visibility::Default,
        });
        bad.provenance.source_alias_count += 1;
        rejects(&bad, "alias target must be an emitted definition");
    }

    #[test]
    fn noalias_wire_rejects_unencoded_nodes_and_executable_metadata_operands() {
        let m = noalias_module();
        for (field, value) in [
            ("storage", json!("temporary")),
            ("specialized_kind", json!("DIExpression")),
        ] {
            let mut encoded = serde_json::to_value(&m).unwrap();
            encoded["noalias_metadata"]["domains"][0][field] = value;
            assert!(serde_json::from_value::<NativeModule>(encoded).is_err());
        }
        let mut encoded = serde_json::to_value(&m).unwrap();
        encoded["noalias_metadata"]["domains"][0]["identity"]["node"] = json!(101);
        assert!(serde_json::from_value::<NativeModule>(encoded).is_err());
        encoded = serde_json::to_value(&m).unwrap();
        encoded["noalias_metadata"]["scopes"][1]["identity"]["bytes"] = json!([256]);
        assert!(serde_json::from_value::<NativeModule>(encoded).is_err());
        assert!(serde_json::from_value::<Operand>(
            json!({"kind":"metadata","ty":5,"scope_list":201})
        )
        .is_err());
    }

    proptest! {
        #[test]
        fn noalias_complete_dominance_matches_independent_remove_block_oracle(
            edges in prop::collection::vec((0_usize..16,1_usize..16),0..64),
            declarations in prop::collection::vec((0_usize..16,0_usize..3),0..40)
        ) {
            let mut successors = vec![Vec::new();16];
            for (from,to) in edges {
                if !successors[from].contains(&to) {successors[from].push(to);}
            }
            let sites:Vec<_> = declarations.iter().map(|(block,list)| (*block,[201,202,203][*list])).collect();
            let m = noalias_cfg(&successors,&sites);
            let reaches = |target:usize,excluded:Option<usize>| {
                if excluded == Some(0) {return false;}
                let mut seen = HashSet::from([0]);let mut stack = vec![0];
                while let Some(block) = stack.pop() {
                    if block == target {return true;}
                    for next in &successors[block] {
                        if excluded != Some(*next) && seen.insert(*next) {stack.push(*next);}
                    }
                }
                false
            };
            let mut flat = Vec::new();
            for (block,body) in m.functions[0].blocks.iter().enumerate() {
                for (position,instruction) in body.instructions.iter().enumerate() {
                    let Operation::NoAliasScopeDecl {scope_list,..} = &instruction.operation else {unreachable!()};
                    flat.push((block,position,if *scope_list == 203 {102} else {101}));
                }
            }
            let mut valid = true;
            for (i,(from,p,scope)) in flat.iter().enumerate() {
                for (j,(to,q,other_scope)) in flat.iter().enumerate() {
                    if i == j || scope != other_scope {continue;}
                    let dominates = if !reaches(*to,None) {true}
                        else if !reaches(*from,None) {false}
                        else if from == to {p < q}
                        else {!reaches(*to,Some(*from))};
                    if dominates {valid=false;}
                }
            }
            let actual = verify(&m);
            if let Err(error) = &actual {
                prop_assert!(error.message.contains("dominates another declaration of the same actual scope"),"{}",error.message);
            }
            prop_assert_eq!(actual.is_ok(),valid);
        }
    }
    fn variadic_contract_fixture() -> NativeModule {
        let mut raw = serde_json::to_value(module()).unwrap();
        raw["types"] = json!([
            {"kind":"void"}, {"kind":"int","bits":32},
            {"kind":"pointer","address_space":0}
        ]);
        raw["functions"] = json!([
            {"name":"variadic","linkage":"external",
             "signature":{"params":[1],"result":0,"abi":"c","variadic":true,"param_attributes":[["zeroext"]]},
             "params":[{"id":0,"ty":1}],"entry":null,"blocks":[]},
            {"name":"caller","linkage":"external",
             "signature":{"params":[1],"result":0,"abi":"c","variadic":false},
             "params":[{"id":0,"ty":1}],"entry":0,"blocks":[{"id":0,"instructions":[
                 {"result":null,"operation":{"op":"call","callee":{"kind":"symbol","ty":2,"name":"variadic"},
                  "signature":{"params":[1],"result":0,"abi":"c","variadic":true,
                               "param_attributes":[["zeroext"],["signext"],[]]},
                  "args":[{"kind":"value","id":0},{"kind":"int","ty":1,"bits":"4294967295"},{"kind":"null","ty":2}]}}
             ],"terminator":{"op":"return","value":null}}]}
        ]);
        raw["provenance"]["source_function_count"] = json!(2);
        serde_json::from_value(raw).unwrap()
    }

    #[test]
    fn variadic_calls_keep_tail_attributes_without_relaxing_the_fixed_prefix() {
        let m = variadic_contract_fixture();
        verify(&m).unwrap();
        let restored: NativeModule =
            serde_json::from_slice(&serde_json::to_vec(&m).unwrap()).unwrap();
        verify(&restored).unwrap();
        // An attributed function value type still describes only the fixed
        // prefix. Call-only trailing attributes must not be compared to it.
        let mut typed = m.clone();
        let function_type = typed.types.len();
        typed.types.push(Type::Function {
            signature: typed.functions[0].signature.clone(),
        });
        let Operation::Call { callee, .. } =
            &mut typed.functions[1].blocks[0].instructions[0].operation
        else {
            panic!()
        };
        *callee = Operand::Symbol {
            ty: function_type,
            name: "variadic".into(),
        };
        verify(&typed).unwrap();
        let Type::Function { signature } = &mut typed.types[function_type] else {
            panic!()
        };
        signature.param_attributes[0] = vec!["signext".into()];
        rejects(
            &typed,
            "function symbol type does not match its declaration",
        );

        let Operation::Call {
            signature, args, ..
        } = &restored.functions[1].blocks[0].instructions[0].operation
        else {
            panic!()
        };
        assert_eq!(signature.params.len(), 1);
        assert_eq!(signature.param_attributes.len(), args.len());
        assert_eq!(
            signature.param_attributes,
            vec![vec!["zeroext"], vec!["signext"], vec![]]
        );
        for (case, message) in [
            (
                0,
                "variadic call attributes must cover every actual argument",
            ),
            (1, "direct callee symbol/signature mismatch"),
            (2, "integer extension attribute requires an integer"),
            (3, "variadic signatures require the C calling convention"),
        ] {
            let mut invalid = m.clone();
            let Operation::Call { signature, .. } =
                &mut invalid.functions[1].blocks[0].instructions[0].operation
            else {
                panic!()
            };
            match case {
                0 => {
                    signature.param_attributes.pop();
                }
                1 => signature.param_attributes[0] = vec!["signext".into()],
                2 => signature.param_attributes[2] = vec!["signext".into()],
                3 => signature.abi = "fastcc".into(),
                _ => unreachable!(),
            }
            rejects(&invalid, message);
        }
    }

    fn variadic_list_fixture() -> NativeModule {
        let mut raw = serde_json::to_value(module()).unwrap();
        raw["types"] =
            json!([{"kind":"void"},{"kind":"int","bits":32},{"kind":"pointer","address_space":0}]);
        let mut functions = Vec::new();
        for (name, count) in [
            ("llvm.va_start.p0", 1),
            ("llvm.va_end.p0", 1),
            ("llvm.va_copy.p0", 2),
        ] {
            functions.push(json!({"name":name,"linkage":"external","intrinsic":name,
                "signature":{"params":vec![2;count],"result":0,"abi":"c","variadic":false},
                "params":(0..count).map(|id| json!({"id":id,"ty":2})).collect::<Vec<_>>(),
                "entry":null,"blocks":[]}));
        }
        let calls = [("llvm.va_start.p0",vec![0]),("llvm.va_copy.p0",vec![1,0]),
                     ("llvm.va_end.p0",vec![1]),("llvm.va_end.p0",vec![0])]
            .into_iter().map(|(name, args)| json!({"result":null,"operation":{
                "op":"call","callee":{"kind":"symbol","ty":2,"name":name},
                "signature":{"params":vec![2;args.len()],"result":0,"abi":"c","variadic":false},
                "args":args.into_iter().map(|id| json!({"kind":"value","id":id})).collect::<Vec<_>>()
            }})).collect::<Vec<_>>();
        functions.push(json!({"name":"forward","linkage":"external",
            "signature":{"params":[2,2],"result":0,"abi":"c","variadic":true},
            "params":[{"id":0,"ty":2},{"id":1,"ty":2}],"entry":0,
            "blocks":[{"id":0,"instructions":calls,"terminator":{"op":"return","value":null}}]}));
        raw["functions"] = json!(functions);
        raw["provenance"]["source_function_count"] = json!(4);
        serde_json::from_value(raw).unwrap()
    }

    #[test]
    fn owned_variadic_list_calls_require_exact_declarations_and_cannot_escape() {
        let m = variadic_list_fixture();
        verify(&m).unwrap();
        for (name, expected) in [
            ("llvm.va_start.p0", VariadicIntrinsic::Start),
            ("llvm.va_end.p0", VariadicIntrinsic::End),
            ("llvm.va_copy.p0", VariadicIntrinsic::Copy),
        ] {
            assert_eq!(variadic_intrinsic(name), Some(expected));
            assert!(is_builtin_intrinsic(name));
        }
        for name in [
            "llvm.va_start",
            "llvm.va_start.p1",
            "llvm.va_copy.p0.p0",
            "llvm.va_copy.p0.p1",
        ] {
            assert_eq!(variadic_intrinsic(name), None);
            assert!(!is_builtin_intrinsic(name));
        }
        let mut invalid = m.clone();
        invalid.functions[3].signature.variadic = false;
        rejects(
            &invalid,
            "va_start requires an enclosing variadic function definition",
        );
        let mut invalid = m.clone();
        invalid.functions[0].intrinsic = None;
        rejects(&invalid, "invalid or unsupported intrinsic declaration");
        let mut invalid = m.clone();
        let Operation::Call { callee, .. } =
            &mut invalid.functions[3].blocks[0].instructions[0].operation
        else {
            panic!()
        };
        *callee = Operand::SymbolOffset {
            ty: 2,
            name: "llvm.va_start.p0".into(),
            addend: 0,
        };
        rejects(&invalid, "intrinsic address");
        let mut invalid = m.clone();
        let Operation::Call { args, .. } =
            &mut invalid.functions[3].blocks[0].instructions[0].operation
        else {
            panic!()
        };
        args[0] = Operand::Symbol {
            ty: 2,
            name: "llvm.va_end.p0".into(),
        };
        rejects(&invalid, "intrinsic address");
    }

    #[test]
    fn block_addresses_retain_owned_nonentry_identity_and_complete_indirect_cfg() {
        let mut m = module();
        m.functions[0].blocks[0].terminator = Terminator::IndirectBranch {
            address: Operand::BlockAddress {
                ty: 3,
                function: "choose".into(),
                block: 20,
                addend: 0,
            },
            destinations: vec![20, 30, 20],
        };
        verify(&m).unwrap();
        let mut invalid = m.clone();
        let Terminator::IndirectBranch { address, .. } =
            &mut invalid.functions[0].blocks[0].terminator
        else {
            unreachable!()
        };
        *address = Operand::BlockAddress {
            ty: 3,
            function: "choose".into(),
            block: 10,
            addend: 0,
        };
        rejects(&invalid, "non-entry");
        let mut invalid = m.clone();
        let Terminator::IndirectBranch { destinations, .. } =
            &mut invalid.functions[0].blocks[0].terminator
        else {
            unreachable!()
        };
        destinations.push(999);
        rejects(&invalid, "unknown block");
        let mut invalid = m.clone();
        let Terminator::IndirectBranch { address, .. } =
            &mut invalid.functions[0].blocks[0].terminator
        else {
            unreachable!()
        };
        *address = integer(2, 20);
        assert!(verify(&invalid).is_err());
        let mut invalid = m.clone();
        let Terminator::IndirectBranch { address, .. } =
            &mut invalid.functions[0].blocks[0].terminator
        else {
            unreachable!()
        };
        *address = Operand::BlockAddress {
            ty: 3,
            function: "missing_provider".into(),
            block: 20,
            addend: 0,
        };
        rejects(&invalid, "included");
    }

    #[test]
    fn typed_block_relocations_cannot_masquerade_as_ordinary_provider_symbols() {
        let mut m = module();
        global(&mut m);
        m.globals[0].ty = 3;
        m.globals[0]
            .initializer
            .as_mut()
            .unwrap()
            .relocations
            .push(Relocation {
                offset: 0,
                width: 64,
                symbol: String::new(),
                addend: 7,
                relative_to: None,
                block: Some(BlockAddressRef {
                    function: "choose".into(),
                    block: 20,
                }),
            });
        verify(&m).unwrap();
        for mutation in 0..5 {
            let mut invalid = m.clone();
            let relocation = &mut invalid.globals[0].initializer.as_mut().unwrap().relocations[0];
            match mutation {
                0 => relocation.symbol = "choose".into(),
                1 => relocation.relative_to = Some("slot".into()),
                2 => relocation.width = 32,
                3 => relocation.block.as_mut().unwrap().block = 10,
                4 => relocation.block.as_mut().unwrap().function = "external_provider".into(),
                _ => unreachable!(),
            }
            assert!(
                verify(&invalid).is_err(),
                "typed block relocation mutation {mutation} escaped"
            );
        }
    }
    fn nonlocal_effect_fixture() -> NativeModule {
        let mut m = module();
        let mut declaration = m.functions[0].clone();
        declaration.name = "checkpoint".into();
        declaration.entry = None;
        declaration.blocks.clear();
        declaration.control_effects.returns_twice = true;
        let pointer = m
            .types
            .iter()
            .position(|ty| matches!(ty, Type::Pointer { address_space: 0 }))
            .unwrap_or_else(|| {
                m.types.push(Type::Pointer { address_space: 0 });
                m.types.len() - 1
            });
        let mut caller = m.functions[0].clone();
        caller.name = "caller".into();
        caller.control_effects = ControlEffects::default();
        let result = Value {
            id: caller.params.iter().map(|v| v.id).max().unwrap_or(0) + 1,
            ty: declaration.signature.result,
        };
        caller.blocks = vec![Block {
            id: 0,
            instructions: vec![Instruction {
                result: Some(result),
                operation: Operation::Call {
                    control_effects: ControlEffects {
                        returns_twice: true,
                        ..ControlEffects::default()
                    },
                    callee: Operand::Symbol {
                        ty: pointer,
                        name: declaration.name.clone(),
                    },
                    signature: declaration.signature.clone(),
                    args: caller
                        .params
                        .iter()
                        .map(|p| Operand::Value { id: p.id })
                        .collect(),
                },
            }],
            terminator: Terminator::Return {
                value: Some(Operand::Value { id: result.id }),
            },
        }];
        caller.entry = Some(0);
        m.functions = vec![caller, declaration];
        m.provenance.source_function_count = m.functions.len();
        m
    }

    #[test]
    fn nonlocal_effects_roundtrip_without_rewriting_ordinary_signatures() {
        let m = nonlocal_effect_fixture();
        verify(&m).unwrap();
        let before: Vec<_> = m.functions.iter().map(|f| f.signature.clone()).collect();
        let reloaded = NativeModule::from_json(&m.to_json().unwrap()).unwrap();
        assert_eq!(
            before,
            reloaded
                .functions
                .iter()
                .map(|f| f.signature.clone())
                .collect::<Vec<_>>()
        );
        assert!(reloaded.functions[1].control_effects.returns_twice);
        let Operation::Call {
            control_effects, ..
        } = &reloaded.functions[0].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        assert!(control_effects.returns_twice);
        let plain = serde_json::to_value(module()).unwrap();
        assert!(plain["functions"][0].get("control_effects").is_none());
    }

    #[test]
    fn nonlocal_effect_omissions_remain_structural_not_source_origin_proofs() {
        for (site, declared) in [(true, true), (false, true), (true, false), (false, false)] {
            let mut m = nonlocal_effect_fixture();
            m.functions[1].control_effects.returns_twice = declared;
            let Operation::Call {
                control_effects,
                callee,
                ..
            } = &mut m.functions[0].blocks[0].instructions[0].operation
            else {
                unreachable!()
            };
            control_effects.returns_twice = site;
            let callee = callee.clone();
            assert_eq!(
                m.effective_returns_twice(
                    &callee,
                    ControlEffects {
                        returns_twice: site,
                        ..ControlEffects::default()
                    }
                ),
                site || declared
            );
            // Exact source-effect omissions are rejected by the independent
            // original-LLVM inventory, not invented by structural verification.
            verify(&m).unwrap();
        }
    }

    #[test]
    fn nonlocal_effects_reject_unknown_targets_and_invoke() {
        let mut m = nonlocal_effect_fixture();
        let Operation::Call { callee, .. } =
            &mut m.functions[0].blocks[0].instructions[0].operation
        else {
            unreachable!()
        };
        let Operand::Symbol { ty, name } = callee.clone() else {
            unreachable!()
        };
        *callee = Operand::SymbolOffset {
            ty,
            name,
            addend: 0,
        };
        rejects(&m, "returns_twice requires a direct ordinary");
        let mut invoked = eh_module();
        invoked.functions[1].control_effects.returns_twice = true;
        rejects(&invoked, "returns_twice requires a direct ordinary");
    }

    #[test]
    fn nonlocal_effects_reject_unqualified_frame_and_declaration_contracts() {
        let mut m = nonlocal_effect_fixture();
        m.functions[0].signature.abi = "fastcc".into();
        rejects(&m, "returns_twice exposure requires ordinary C");
        let mut m = nonlocal_effect_fixture();
        m.functions[1].signature.variadic = true;
        // The original mismatched caller must still fail the ordinary ABI gate.
        rejects(&m, "direct callee symbol/signature mismatch");
        // Isolate the cold declaration contract from that earlier ABI fault.
        let mut declaration_only = nonlocal_effect_fixture();
        declaration_only.functions.remove(0);
        declaration_only.functions[0].signature.variadic = true;
        declaration_only.provenance.source_function_count = 1;
        rejects(&declaration_only, "returns_twice declaration requires");
    }

    #[test]
    fn nonlocal_effects_retain_cold_provider_obligations_and_block_reference_execution() {
        let mut m = module();
        let mut unused = m.functions[0].clone();
        unused.name = "unused_checkpoint".into();
        unused.entry = None;
        unused.blocks.clear();
        unused.control_effects.returns_twice = true;
        m.functions.push(unused);
        m.provenance.source_function_count = m.functions.len();
        verify(&m).unwrap();
        assert!(m.has_nonlocal_control_effects());
        // These are separately declared authored module profiles, not retargeted
        // upstream capture or evidence of original-provider execution.
        for (target, triple, abi) in [
            (
                crate::ocore::Target::X86_64UnknownNone,
                "x86_64-unknown-linux-gnu",
                None,
            ),
            (
                crate::ocore::Target::Aarch64UnknownNone,
                "aarch64-unknown-linux-gnu",
                None,
            ),
            (
                crate::ocore::Target::Riscv64UnknownNone,
                "riscv64-unknown-linux-gnu",
                Some("lp64"),
            ),
            (
                crate::ocore::Target::Riscv64UnknownNone,
                "riscv64-unknown-linux-gnu",
                Some("lp64d"),
            ),
        ] {
            let mut profile = m.clone();
            profile.target.triple = triple.into();
            profile.target.abi = abi.map(str::to_string);
            let (assembly, report) =
                crate::ocore::native_codegen::emit_with_nonlocal_report(&profile, target).unwrap();
            assert!(!report.provider_qualified);
            assert!(!report.library_exposure_admitted);
            assert!(
                !report.original_provider_obligations.is_empty(),
                "cold original declaration was omitted"
            );
            crate::ocore::native_nonlocal::verify_report_json(
                &serde_json::to_vec(&report).unwrap(),
                &profile,
                target,
                &assembly,
            )
            .unwrap();
        }
        let error =
            crate::ocore::native_interpret::evaluate(&m, &m.functions[0].name, &[]).unwrap_err();
        assert!(error.message.contains("returns_twice nonlocal execution"));
    }

    #[test]
    fn nonlocal_effects_reject_unknown_serialized_effects() {
        let mut value = serde_json::to_value(nonlocal_effect_fixture()).unwrap();
        value["functions"][1]["control_effects"]["invented_frame_proof"] = json!(true);
        assert!(NativeModule::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        value["functions"][1]["control_effects"] = json!({"returns_twice":"true"});
        assert!(NativeModule::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}

#[cfg(test)]
#[test]
fn ordered_fp_register_barrier_never_enters_pure_scalar_leaf() {
    use serde_json::json;

    let source = json!({
            "schema":"ocore.llvm-fp-register-barrier-source/v1",
            "site":{"function":"native_add","block":0,"source_instruction":1},
            "original_target":"aarch64-unknown-linux-gnu","assembly":[],"constraints":[61,119,44,48],
            "side_effects":true,"align_stack":false,"dialect":0,"can_unwind":false,"calling_convention":0,
            "tail_kind":0,"fast_math":0,"operand_bundles":0,"call_opcode":45,
            "signature":{"params":[3],"result":3,"abi":"c","variadic":false},"attributes":[],"srcloc":null});
    // An authored structural fixture with an integer public signature prevents
    // a signature-only refusal from standing in for the body/effect audit.
    let mut descriptor: serde_json::Value =
        serde_json::from_str(&crate::native_leaf::test_descriptor(1, false)).unwrap();
    let module = &mut descriptor["module"];
    module["target"]["triple"] = json!("aarch64-unknown-linux-gnu");
    module["target"]["strict_fp_profile"] = json!("scalar_dynamic_mul_register_barrier_v1");
    module["types"]
        .as_array_mut()
        .unwrap()
        .push(json!({"kind":"float","bits":64}));
    let block = &mut module["functions"][0]["blocks"][0];
    block["instructions"] = json!([
        {"result":{"id":1,"ty":3},"operation":{"op":"cast","kind":"bitcast","value":{"kind":"value","id":0}}},
        {"result":{"id":2,"ty":3},"operation":{"op":"fp_register_barrier","value":{"kind":"value","id":1},"source":source}},
        {"result":{"id":3,"ty":1},"operation":{"op":"cast","kind":"bitcast","value":{"kind":"value","id":2}}}
    ]);
    block["terminator"] = json!({"op":"return","value":{"kind":"value","id":3}});
    let parsed: NativeModule = serde_json::from_value(descriptor["module"].clone()).unwrap();
    verify(&parsed).unwrap();
    let mut changed = parsed.clone();
    let Operation::FpRegisterBarrier { source, .. } =
        &mut changed.functions[0].blocks[0].instructions[1].operation
    else { unreachable!() };
    source.signature.argument_storage.push(ArgumentStorage { param: 0, ty: 3, alignment: 8 });
    assert!(verify(&changed).is_err());
    let error = crate::native_leaf::validate_descriptor(&descriptor.to_string(), 1).unwrap_err();
    assert!(
        format!("{error:#}").contains("SSA values must be i1 or i64"),
        "{error:#}"
    );
}
