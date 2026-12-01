//! Serialized O-core MIR: a deterministic, self-contained, verified input form.
//!
//! The in-memory MIR is not self-contained: every backend also reads the type
//! table, struct/enum layouts, function declarations and static initializers
//! from the checked HIR. An `ocore-mir-v1` document carries exactly that
//! closure next to the function bodies, so MIR can be written by one compiler
//! process and consumed by another without the `.oc` sources.
//!
//! A document is accepted only when it is in canonical encoding (re-encoding
//! it reproduces the input bytes) and passes [`verify`]. The writer reads its
//! own bytes back before publishing them, so a published document is one the
//! reader accepts. The verifier checks:
//!
//! * the type table: canonical primitive prefix, no duplicate entries, every
//!   reference in range, struct/enum layouts equal to the layouts recomputed
//!   from their fields, and the nesting and expansion limits below;
//! * declarations: item names, link symbols and attributes under the rules
//!   source items obey, parameters and locals, and every static initializer
//!   against the type it initializes;
//! * bodies: every id in range, one definition per value, definitions
//!   dominating uses, complete and equally typed phi inputs, no phi in the
//!   entry block, resolved terminators, direct-call arity and types, and the
//!   shared place, checked-array, callback-cast and transparent-wrapper rules
//!   the backends also apply.
//!
//! It does not re-run source type checking. Each backend checks, when it
//! emits the instruction, the operand and result types of arithmetic, loads,
//! stores, casts, address-of, function addresses, intrinsics and indirect
//! calls, and the size of aggregate copies, as it does for MIR lowered from
//! source. Verification bounds its own work; like source, a verified document
//! can still describe data whose emission is very large.
//!
//! A document is the same for every target of its data model. Some of what
//! it can contain is realized by one ISA only: inline assembly, the AMD64
//! `sysv64` and interrupt conventions, and x86 port I/O. The other backends
//! refuse those. Only inline assembly is free-form text, so the functions
//! whose bodies contain it are listed in `inline_assembly_functions`.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::ast::Abi;
use super::hir::*;
use super::lexer::keyword;
use super::mir::*;
use super::typeck::{item_symbol, validate_function_attrs, FunctionAttrContext};
use super::Span;

pub const OCORE_MIR_FORMAT: &str = "ocore-mir-v1";
/// Pointers, `usize` and function values are 8 bytes and data is
/// little-endian. Every implemented target shares this model. A target with
/// another model cannot consume a document that states this one.
pub const OCORE_MIR_DATA_MODEL: &str = "lp64-little-endian";
/// Arrays, structs and enums nested by value inside one type.
pub const MAX_TYPE_NESTING: usize = 64;
/// Types visited when one type is expanded by value, counting every level.
pub const MAX_BY_VALUE_EXPANSION: u64 = 1 << 16;
/// Aggregate levels in one static initializer. Decoding has a fixed depth
/// limit, and this bound keeps every accepted initializer inside it.
pub const MAX_INITIALIZER_NESTING: usize = 32;
/// The largest alignment an item or struct may request, as in source.
const MAX_REQUESTED_ALIGN: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirDocument {
    pub format: String,
    pub data_model: String,
    pub types: Vec<Type>,
    pub structs: Vec<StructType>,
    pub enums: Vec<EnumType>,
    pub functions: Vec<MirFunctionDecl>,
    pub statics: Vec<MirStaticDecl>,
    pub bodies: Vec<MirFunction>,
    /// Qualified names of functions whose bodies contain inline assembly, in
    /// body order. These bodies are machine-specific.
    pub inline_assembly_functions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirFunctionDecl {
    pub qualified_name: String,
    pub symbol: String,
    pub attrs: ItemAttrs,
    pub public: bool,
    pub unsafe_fn: bool,
    pub abi: Abi,
    pub params: Vec<LocalId>,
    pub result: TypeId,
    pub locals: Vec<MirLocalDecl>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirLocalDecl {
    pub name: String,
    pub ty: TypeId,
    pub mutable: bool,
    pub parameter: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirStaticDecl {
    pub qualified_name: String,
    pub symbol: String,
    pub attrs: ItemAttrs,
    pub public: bool,
    pub mutable: bool,
    pub ty: TypeId,
    pub init: HirConstValue,
}

/// Whether text handed to the `.oc` front end is a serialized MIR document,
/// so the caller can name the right input kind instead of a parse error.
pub fn looks_like_document(source: &str) -> bool {
    source.trim_start().starts_with("{\"format\":\"ocore-mir-")
}

fn inline_assembly_functions(hir: &HirProgram, mir: &MirProgram) -> Vec<String> {
    mir.functions
        .iter()
        .filter(|function| {
            function.blocks.iter().any(|block| {
                block
                    .instructions
                    .iter()
                    .any(|instruction| matches!(instruction, Instruction::Asm { .. }))
            })
        })
        .filter_map(|function| hir.functions.get(function.source))
        .map(|source| source.qualified_name.clone())
        .collect()
}

impl MirDocument {
    pub fn from_programs(hir: &HirProgram, mir: &MirProgram) -> Self {
        Self {
            format: OCORE_MIR_FORMAT.into(),
            data_model: OCORE_MIR_DATA_MODEL.into(),
            types: hir.types.types.clone(),
            structs: hir.types.structs.clone(),
            enums: hir.types.enums.clone(),
            functions: hir
                .functions
                .iter()
                .map(|function| MirFunctionDecl {
                    qualified_name: function.qualified_name.clone(),
                    symbol: function.symbol.clone(),
                    attrs: function.attrs.clone(),
                    public: function.public,
                    unsafe_fn: function.unsafe_,
                    abi: function.abi,
                    params: function.params.clone(),
                    result: function.result,
                    locals: function
                        .locals
                        .iter()
                        .map(|local| MirLocalDecl {
                            name: local.name.clone(),
                            ty: local.ty,
                            mutable: local.mutable,
                            parameter: local.parameter,
                        })
                        .collect(),
                })
                .collect(),
            statics: hir
                .statics
                .iter()
                .map(|item| MirStaticDecl {
                    qualified_name: item.qualified_name.clone(),
                    symbol: item.symbol.clone(),
                    attrs: item.attrs.clone(),
                    public: item.public,
                    mutable: item.mutable,
                    ty: item.ty,
                    init: item.init.clone(),
                })
                .collect(),
            bodies: mir.functions.clone(),
            inline_assembly_functions: inline_assembly_functions(hir, mir),
        }
    }

    /// Canonical encoding: compact JSON in declaration order plus one newline.
    pub fn to_json(&self) -> Result<Vec<u8>, String> {
        let mut bytes = serde_json::to_vec(self)
            .map_err(|error| format!("failed to encode O-core MIR: {error}"))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Verify lowered programs, encode them and read the bytes back, so the
    /// result is a document the reader accepts.
    pub fn publish(hir: &HirProgram, mir: &MirProgram) -> Result<Vec<u8>, String> {
        verify(hir, mir).map_err(|error| format!("lowered MIR failed verification: {error}"))?;
        let bytes = Self::from_programs(hir, mir).to_json()?;
        Self::read(&bytes)
            .map_err(|error| format!("lowered MIR cannot be read back as a document: {error}"))?;
        Ok(bytes)
    }

    /// Decode, require canonical encoding, rebuild the programs and verify.
    pub fn read(bytes: &[u8]) -> Result<(HirProgram, MirProgram), String> {
        let document: MirDocument = serde_json::from_slice(bytes)
            .map_err(|error| format!("invalid O-core MIR document: {error}"))?;
        if document.format != OCORE_MIR_FORMAT {
            return Err(format!(
                "unsupported O-core MIR format `{}`; expected `{OCORE_MIR_FORMAT}`",
                document.format
            ));
        }
        if document.data_model != OCORE_MIR_DATA_MODEL {
            return Err(format!(
                "unsupported O-core MIR data model `{}`; expected `{OCORE_MIR_DATA_MODEL}`",
                document.data_model
            ));
        }
        if document.to_json()? != bytes {
            return Err("O-core MIR document is not in canonical encoding".into());
        }
        let declared_assembly = document.inline_assembly_functions.clone();
        let (hir, mir) = document.into_programs()?;
        verify(&hir, &mir)?;
        if inline_assembly_functions(&hir, &mir) != declared_assembly {
            return Err(
                "inline_assembly_functions does not match the bodies containing inline assembly"
                    .into(),
            );
        }
        Ok((hir, mir))
    }

    fn into_programs(self) -> Result<(HirProgram, MirProgram), String> {
        let types = TypeContext::from_parts(self.types, self.structs, self.enums)?;
        let mut symbols = HashMap::new();
        let mut functions = Vec::with_capacity(self.functions.len());
        for (id, function) in self.functions.into_iter().enumerate() {
            if symbols
                .insert(function.qualified_name.clone(), Symbol::Function(id))
                .is_some()
            {
                return Err(format!("duplicate item `{}`", function.qualified_name));
            }
            functions.push(HirFunction {
                qualified_name: function.qualified_name,
                symbol: function.symbol,
                attrs: function.attrs,
                public: function.public,
                unsafe_: function.unsafe_fn,
                abi: function.abi,
                params: function.params,
                result: function.result,
                locals: function
                    .locals
                    .into_iter()
                    .map(|local| HirLocal {
                        name: local.name,
                        ty: local.ty,
                        mutable: local.mutable,
                        parameter: local.parameter,
                        span: Span::default(),
                    })
                    .collect(),
                body: None,
                span: Span::default(),
            });
        }
        let mut statics = Vec::with_capacity(self.statics.len());
        for (id, item) in self.statics.into_iter().enumerate() {
            if symbols
                .insert(item.qualified_name.clone(), Symbol::Static(id))
                .is_some()
            {
                return Err(format!("duplicate item `{}`", item.qualified_name));
            }
            statics.push(HirStatic {
                qualified_name: item.qualified_name,
                symbol: item.symbol,
                attrs: item.attrs,
                public: item.public,
                mutable: item.mutable,
                ty: item.ty,
                init: item.init,
                span: Span::default(),
            });
        }
        let mir = MirProgram {
            functions: self.bodies,
            statics: (0..statics.len())
                .map(|source| MirStatic { source })
                .collect(),
        };
        let hir = HirProgram {
            types,
            functions,
            statics,
            consts: Vec::new(),
            symbols,
        };
        Ok((hir, mir))
    }
}

/// Structural verification of a complete program. Returns the first failure.
pub fn verify(hir: &HirProgram, mir: &MirProgram) -> Result<(), String> {
    verify_types(&hir.types)?;
    if mir.statics.len() != hir.statics.len()
        || mir
            .statics
            .iter()
            .enumerate()
            .any(|(index, item)| item.source != index)
    {
        return Err("MIR statics do not correspond one-to-one to declared statics".into());
    }
    // A function is defined exactly when it has a body.
    let mut defined = vec![false; hir.functions.len()];
    let mut previous = None;
    for function in &mir.functions {
        let Some(source) = hir.functions.get(function.source) else {
            return Err(format!(
                "body refers to undeclared function fn{}",
                function.source
            ));
        };
        if previous.is_some_and(|previous| previous >= function.source) {
            return Err(format!(
                "body of `{}` is duplicated or out of declaration order",
                source.qualified_name
            ));
        }
        previous = Some(function.source);
        defined[function.source] = true;
    }
    verify_declarations(hir, &defined)?;
    // Several modules may declare one external symbol, but each link symbol
    // has at most one definition among function bodies and statics.
    let mut symbols: HashSet<&str> = HashSet::new();
    let definitions = hir.statics.iter().map(|item| &item.symbol).chain(
        mir.functions
            .iter()
            .map(|function| &hir.functions[function.source].symbol),
    );
    for symbol in definitions {
        if !symbols.insert(symbol) {
            return Err(format!("duplicate definition of link symbol `{symbol}`"));
        }
    }
    // One pass for every cast, instead of one walk of the type graph per cast.
    let wrapper_reach = hir.types.transparent_integer_reach();
    for function in &mir.functions {
        let source = &hir.functions[function.source];
        verify_body(hir, &wrapper_reach, source, function)
            .map_err(|error| format!("fn {}: {error}", source.qualified_name))?;
    }
    Ok(())
}

fn verify_types(types: &TypeContext) -> Result<(), String> {
    let count = types.types.len();
    let known = |ty: TypeId, context: &str| {
        if ty < count {
            Ok(())
        } else {
            Err(format!("{context} refers to missing type t{ty}"))
        }
    };
    let mut named_structs = vec![false; types.structs.len()];
    let mut named_enums = vec![false; types.enums.len()];
    for (id, ty) in types.types.iter().enumerate() {
        let context = format!("type t{id}");
        match ty {
            Type::Pointer { pointee, .. } => known(*pointee, &context)?,
            Type::Array { element, .. } => {
                if *element >= id {
                    return Err(format!(
                        "{context} is an array whose element is not an earlier type"
                    ));
                }
            }
            Type::Struct(index) => match named_structs.get_mut(*index) {
                Some(named) => *named = true,
                None => return Err(format!("{context} refers to missing struct s{index}")),
            },
            Type::Enum(index) => match named_enums.get_mut(*index) {
                Some(named) => *named = true,
                None => return Err(format!("{context} refers to missing enum e{index}")),
            },
            Type::Function { params, result, .. } => {
                for param in params {
                    known(*param, &context)?;
                }
                known(*result, &context)?;
            }
            Type::Bool
            | Type::Int { .. }
            | Type::Usize
            | Type::Isize
            | Type::Float { .. }
            | Type::Void
            | Type::Never => {}
        }
    }
    for (definition, named) in types.structs.iter().zip(&named_structs) {
        let context = format!("struct `{}`", definition.name);
        if !named {
            return Err(format!("{context} is not named by any type"));
        }
        for field in &definition.fields {
            known(field.ty, &context)?;
        }
        if let Some(repr) = definition.transparent_integer {
            known(repr, &context)?;
            if definition.fields.len() != 1
                || definition.fields[0].ty != repr
                || !types.is_integer(repr)
                || definition.packed
                || definition.requested_align.is_some()
            {
                return Err(format!(
                    "{context} is not a single-integer transparent wrapper"
                ));
            }
        }
        if definition
            .requested_align
            .is_some_and(|align| !requested_align_is_valid(align))
        {
            return Err(format!(
                "{context} requests an alignment that is not a power of two <= {MAX_REQUESTED_ALIGN}"
            ));
        }
    }
    for (definition, named) in types.enums.iter().zip(&named_enums) {
        let context = format!("enum `{}`", definition.name);
        if !named {
            return Err(format!("{context} is not named by any type"));
        }
        for variant in &definition.variants {
            for payload in &variant.payload {
                known(*payload, &context)?;
            }
        }
    }
    let mut layouts = LayoutCheck {
        types,
        done: vec![None; count],
        structs: vec![LayoutState::Pending; types.structs.len()],
        enums: vec![LayoutState::Pending; types.enums.len()],
    };
    for id in 0..count {
        layouts.layout_type(id, 0)?;
    }
    Ok(())
}

fn requested_align_is_valid(align: u64) -> bool {
    align.is_power_of_two() && align <= MAX_REQUESTED_ALIGN
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LayoutState {
    Pending,
    Active,
    Done,
}

/// What one type costs the code that walks it by value.
#[derive(Clone, Copy)]
struct Shape {
    layout: Layout,
    /// Types visited by an unmemoized by-value walk, this one included.
    expansion: u64,
    /// Aggregate levels below this type.
    height: usize,
}

/// Recomputes every layout once with the checker's rules, requires the
/// carried offsets, sizes and alignments to equal them, and bounds how deep
/// and how wide a type is by value. The existing layout and wrapper walks
/// are not memoized, so these bounds are what keeps them cheap on a table
/// that came from a document.
struct LayoutCheck<'a> {
    types: &'a TypeContext,
    done: Vec<Option<Shape>>,
    structs: Vec<LayoutState>,
    enums: Vec<LayoutState>,
}

fn align_to(value: u64, align: u64) -> Option<u64> {
    value
        .checked_add(align - 1)
        .map(|value| value & !(align - 1))
}

/// Folds the shapes of an aggregate's members into the aggregate's own.
#[derive(Default)]
struct Members {
    expansion: u64,
    height: usize,
}

impl Members {
    fn add(&mut self, member: Shape) {
        self.expansion = self.expansion.saturating_add(member.expansion);
        self.height = self.height.max(member.height);
    }

    fn shape(self, layout: Layout) -> Shape {
        Shape {
            layout,
            expansion: self.expansion.saturating_add(1),
            height: self.height + 1,
        }
    }
}

impl LayoutCheck<'_> {
    fn layout_type(&mut self, ty: TypeId, depth: usize) -> Result<Shape, String> {
        let too_deep = || format!("type t{ty} nests more than {MAX_TYPE_NESTING} levels by value");
        if let Some(shape) = self.done[ty] {
            if depth + shape.height > MAX_TYPE_NESTING {
                return Err(too_deep());
            }
            return Ok(shape);
        }
        if depth > MAX_TYPE_NESTING {
            return Err(too_deep());
        }
        let shape = match self.types.types[ty] {
            Type::Struct(id) => self.layout_struct(id, depth)?,
            Type::Enum(id) => self.layout_enum(id, depth)?,
            // Array elements are earlier types, so this recursion terminates.
            Type::Array { element, len } => {
                let element = self.layout_type(element, depth + 1)?;
                let size = element
                    .layout
                    .size
                    .checked_mul(len)
                    .ok_or_else(|| format!("type t{ty}: array layout overflows u64"))?;
                let mut members = Members::default();
                members.add(element);
                members.shape(Layout {
                    size,
                    align: element.layout.align,
                })
            }
            // Scalars, pointers and function values: no by-value members.
            _ => Shape {
                layout: self
                    .types
                    .checked_layout(ty)
                    .map_err(|error| format!("type t{ty}: {error}"))?,
                expansion: 1,
                height: 0,
            },
        };
        if shape.expansion > MAX_BY_VALUE_EXPANSION {
            return Err(format!(
                "type t{ty} expands to more than {MAX_BY_VALUE_EXPANSION} types by value"
            ));
        }
        self.done[ty] = Some(shape);
        Ok(shape)
    }

    fn layout_struct(&mut self, id: StructId, depth: usize) -> Result<Shape, String> {
        let definition = &self.types.structs[id];
        let context = format!("struct `{}`", definition.name);
        match self.structs[id] {
            LayoutState::Active => {
                return Err(format!("{context} is recursive and has infinite size"));
            }
            // Each struct is named by one type, whose shape is memoized.
            LayoutState::Pending | LayoutState::Done => self.structs[id] = LayoutState::Active,
        }
        let overflow = || format!("{context} layout overflows u64");
        let mut members = Members::default();
        let mut offset = 0u64;
        let mut max_align = 1u64;
        for field in &definition.fields {
            let member = self.layout_type(field.ty, depth + 1)?;
            members.add(member);
            let layout = member.layout;
            let field_align = if definition.packed { 1 } else { layout.align };
            offset = align_to(offset, field_align).ok_or_else(overflow)?;
            if field.offset != offset {
                return Err(format!(
                    "{context} field `{}` carries offset {} but its layout is {offset}",
                    field.name, field.offset
                ));
            }
            offset = offset.checked_add(layout.size).ok_or_else(overflow)?;
            max_align = max_align.max(field_align);
        }
        if let Some(align) = definition.requested_align {
            max_align = max_align.max(align);
        }
        let computed = Layout {
            size: align_to(offset, max_align).ok_or_else(overflow)?,
            align: max_align,
        };
        if definition.layout != computed {
            return Err(format!(
                "{context} carries size {} align {} but its layout is size {} align {}",
                definition.layout.size, definition.layout.align, computed.size, computed.align
            ));
        }
        self.structs[id] = LayoutState::Done;
        Ok(members.shape(computed))
    }

    fn layout_enum(&mut self, id: EnumId, depth: usize) -> Result<Shape, String> {
        let definition = &self.types.enums[id];
        let context = format!("enum `{}`", definition.name);
        match self.enums[id] {
            LayoutState::Active => {
                return Err(format!("{context} is recursive and has infinite size"));
            }
            LayoutState::Pending | LayoutState::Done => self.enums[id] = LayoutState::Active,
        }
        let overflow = || format!("{context} layout overflows u64");
        let tag_size = match definition.variants.len() {
            0..=256 => 1,
            257..=65_536 => 2,
            _ => 4,
        };
        let mut members = Members::default();
        let mut max_payload_size = 0u64;
        let mut max_payload_align = 1u64;
        for variant in &definition.variants {
            let mut offset = 0u64;
            let mut align = 1u64;
            for payload in &variant.payload {
                let member = self.layout_type(*payload, depth + 1)?;
                members.add(member);
                let layout = member.layout;
                offset = align_to(offset, layout.align)
                    .and_then(|offset| offset.checked_add(layout.size))
                    .ok_or_else(overflow)?;
                align = align.max(layout.align);
            }
            let computed = Layout {
                size: align_to(offset, align).ok_or_else(overflow)?,
                align,
            };
            if variant.payload_layout != computed {
                return Err(format!(
                    "{context} variant `{}` carries a payload layout that differs from its fields",
                    variant.name
                ));
            }
            max_payload_size = max_payload_size.max(computed.size);
            max_payload_align = max_payload_align.max(computed.align);
        }
        let payload_offset = align_to(tag_size, max_payload_align).ok_or_else(overflow)?;
        let align = max_payload_align.max(tag_size);
        let computed = Layout {
            size: payload_offset
                .checked_add(max_payload_size)
                .and_then(|size| align_to(size, align))
                .ok_or_else(overflow)?,
            align,
        };
        if definition.tag_size != tag_size
            || definition.payload_offset != payload_offset
            || definition.layout != computed
        {
            return Err(format!(
                "{context} carries a tag or layout that differs from its variants"
            ));
        }
        self.enums[id] = LayoutState::Done;
        Ok(members.shape(computed))
    }
}

/// A static initializer must have the shape of the type it initializes, the
/// same pairs the backends accept when they emit data. A function constant
/// must also have exactly the function type it is stored as.
fn verify_constant(
    hir: &HirProgram,
    ty: TypeId,
    value: &HirConstValue,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_INITIALIZER_NESTING {
        return Err(format!(
            "initializer nests more than {MAX_INITIALIZER_NESTING} levels"
        ));
    }
    let types = &hir.types;
    let mismatch = || Err(format!("initializer does not have the shape of type t{ty}"));
    match (value, &types.types[ty]) {
        (HirConstValue::Unevaluated, _) => Err("initializer is unevaluated".into()),
        (HirConstValue::Zero, _) => Ok(()),
        (HirConstValue::Integer(_), Type::Int { .. } | Type::Usize | Type::Isize)
        | (HirConstValue::Bool(_), Type::Bool) => Ok(()),
        (
            HirConstValue::Function(id),
            Type::Function {
                params,
                result,
                abi,
            },
        ) => {
            let Some(function) = hir.functions.get(*id) else {
                return Err(format!("initializer refers to missing function fn{id}"));
            };
            let declared = function
                .params
                .iter()
                .map(|param| function.locals[*param].ty);
            if !declared.eq(params.iter().copied())
                || function.result != *result
                || function.abi != *abi
            {
                return Err(format!(
                    "initializer stores `{}` as a function type that is not its own",
                    function.qualified_name
                ));
            }
            Ok(())
        }
        (HirConstValue::Bytes(bytes), Type::Array { element, len })
            if bytes.len() as u64 == *len
                && matches!(
                    types.types[*element],
                    Type::Int {
                        signed: false,
                        bits: 8
                    }
                ) =>
        {
            Ok(())
        }
        (HirConstValue::Array(values), Type::Array { element, len })
            if values.len() as u64 == *len =>
        {
            values
                .iter()
                .try_for_each(|value| verify_constant(hir, *element, value, depth + 1))
        }
        (HirConstValue::Repeat(value, count), Type::Array { element, len }) if count == len => {
            verify_constant(hir, *element, value, depth + 1)
        }
        (HirConstValue::Struct(id, values), Type::Struct(expected))
            if id == expected && values.len() == types.structs[*id].fields.len() =>
        {
            types.structs[*id]
                .fields
                .iter()
                .zip(values)
                .try_for_each(|(field, value)| verify_constant(hir, field.ty, value, depth + 1))
        }
        (HirConstValue::Enum(id, variant, values), Type::Enum(expected)) if id == expected => {
            let Some(variant) = types.enums[*id].variants.get(*variant) else {
                return mismatch();
            };
            if variant.payload.len() != values.len() {
                return mismatch();
            }
            variant
                .payload
                .iter()
                .zip(values)
                .try_for_each(|(ty, value)| verify_constant(hir, *ty, value, depth + 1))
        }
        _ => mismatch(),
    }
}

/// A name source could give an item or module: an identifier, not a keyword.
fn is_identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|first| first == b'_' || first.is_ascii_alphabetic())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
        && keyword(text).is_none()
}

/// `module::path::item`, every segment an identifier, as source names are.
fn split_item_name(name: &str) -> Option<(&str, &str)> {
    let (module, item) = name.rsplit_once("::")?;
    (module.split("::").all(is_identifier) && is_identifier(item)).then_some((module, item))
}

/// Attributes every item may carry. Section names are the one piece of text
/// outside inline assembly that reaches the assembler, so they are held to
/// plain section-name characters.
fn verify_item_attrs(attrs: &ItemAttrs) -> Result<(), String> {
    if attrs.opaque || attrs.transparent {
        return Err("@opaque and @transparent apply only to structures".into());
    }
    if attrs
        .align
        .is_some_and(|align| !requested_align_is_valid(align))
    {
        return Err(format!(
            "@align requires a power of two <= {MAX_REQUESTED_ALIGN}"
        ));
    }
    if let Some(section) = &attrs.link_section {
        let plain = !section.is_empty()
            && section
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._$-".contains(&byte));
        if !plain {
            return Err(format!(
                "link section {section:?} is not a plain section name"
            ));
        }
    }
    Ok(())
}

fn verify_declarations(hir: &HirProgram, defined: &[bool]) -> Result<(), String> {
    let types = hir.types.types.len();
    for (function, defined) in hir.functions.iter().zip(defined) {
        let name = &function.qualified_name;
        let Some((module, item)) = split_item_name(name) else {
            return Err(format!(
                "function {name:?} is not named `module::item` with identifier segments"
            ));
        };
        if function.result >= types {
            return Err(format!("fn {name}: result refers to a missing type"));
        }
        if function.locals.iter().any(|local| local.ty >= types) {
            return Err(format!("fn {name}: a local refers to a missing type"));
        }
        let mut seen = HashSet::new();
        for param in &function.params {
            let Some(local) = function.locals.get(*param) else {
                return Err(format!("fn {name}: parameter refers to a missing local"));
            };
            if !local.parameter || !seen.insert(*param) {
                return Err(format!(
                    "fn {name}: parameter list is inconsistent with its locals"
                ));
            }
        }
        if function
            .locals
            .iter()
            .filter(|local| local.parameter)
            .count()
            != seen.len()
        {
            return Err(format!(
                "fn {name}: parameter list is inconsistent with its locals"
            ));
        }
        verify_item_attrs(&function.attrs).map_err(|error| format!("fn {name}: {error}"))?;
        // Source reaches the interrupt convention only through the attribute.
        if function.abi == Abi::Interrupt && !function.attrs.interrupt {
            return Err(format!(
                "fn {name}: the interrupt convention requires @interrupt"
            ));
        }
        let params: Vec<TypeId> = function
            .params
            .iter()
            .map(|param| function.locals[*param].ty)
            .collect();
        validate_function_attrs(
            "<ocore-mir>",
            Span::default(),
            &function.attrs,
            FunctionAttrContext {
                abi: &function.abi,
                params: &params,
                result: function.result,
                unsafe_: function.unsafe_,
            },
            &hir.types,
        )
        .map_err(|error| format!("fn {name}: {}", error.message))?;
        // A declaration without a body links under its bare name.
        let expected = item_symbol(module, item, &function.attrs, !defined);
        if function.symbol != expected {
            return Err(format!(
                "fn {name}: link symbol {:?} is not this item's symbol `{expected}`",
                function.symbol
            ));
        }
    }
    for item in &hir.statics {
        let name = &item.qualified_name;
        let Some((module, short)) = split_item_name(name) else {
            return Err(format!(
                "static {name:?} is not named `module::item` with identifier segments"
            ));
        };
        if item.ty >= types {
            return Err(format!("static {name}: refers to a missing type"));
        }
        verify_item_attrs(&item.attrs).map_err(|error| format!("static {name}: {error}"))?;
        if item.mutable
            && !item.attrs.unsafe_linkage
            && item
                .attrs
                .link_section
                .as_deref()
                .is_some_and(|section| section.starts_with(".text"))
        {
            return Err(format!(
                "static {name}: writable static in executable section requires @unsafe_linkage"
            ));
        }
        let expected = item_symbol(module, short, &item.attrs, false);
        if item.symbol != expected {
            return Err(format!(
                "static {name}: link symbol {:?} is not this item's symbol `{expected}`",
                item.symbol
            ));
        }
        verify_constant(hir, item.ty, &item.init, 0)
            .map_err(|error| format!("static {name}: {error}"))?;
    }
    Ok(())
}

fn instruction_definition(instruction: &Instruction) -> Option<ValueId> {
    match instruction {
        Instruction::Const { dst, .. }
        | Instruction::FunctionAddress { dst, .. }
        | Instruction::AddressOf { dst, .. }
        | Instruction::CheckedArrayElementAddress { dst, .. }
        | Instruction::Load { dst, .. }
        | Instruction::Unary { dst, .. }
        | Instruction::Binary { dst, .. }
        | Instruction::Cast { dst, .. }
        | Instruction::Wrap { dst, .. }
        | Instruction::Unwrap { dst, .. }
        | Instruction::Phi { dst, .. } => Some(*dst),
        Instruction::Call { dst, .. }
        | Instruction::CallIndirect { dst, .. }
        | Instruction::Intrinsic { dst, .. } => *dst,
        Instruction::Store { .. } | Instruction::Copy { .. } | Instruction::Asm { .. } => None,
    }
}

fn place_values(place: &Place, out: &mut Vec<ValueId>) {
    if let PlaceBase::Pointer(value) = place.base {
        out.push(value);
    }
    for projection in &place.projections {
        if let Projection::Index { index, .. } = projection {
            out.push(*index);
        }
    }
}

fn instruction_places(instruction: &Instruction) -> Vec<&Place> {
    match instruction {
        Instruction::AddressOf { place, .. }
        | Instruction::Load { place, .. }
        | Instruction::Store { place, .. } => vec![place],
        Instruction::Copy {
            destination,
            source,
            ..
        } => vec![destination, source],
        Instruction::Asm { operands, .. } => operands
            .iter()
            .filter_map(|operand| match operand {
                MirAsmOperand::In { .. } => None,
                MirAsmOperand::Out { target, .. } => Some(target),
                MirAsmOperand::InOut { output, .. } => Some(output),
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Values read by an instruction, excluding phi inputs (those are read at
/// the end of the corresponding predecessor).
fn instruction_uses(instruction: &Instruction) -> Vec<ValueId> {
    let mut out = Vec::new();
    for place in instruction_places(instruction) {
        place_values(place, &mut out);
    }
    match instruction {
        Instruction::CheckedArrayElementAddress { base, index, .. } => {
            out.extend([*base, *index]);
        }
        Instruction::Store { value, .. } => out.push(*value),
        Instruction::Unary { operand, .. } => out.push(*operand),
        Instruction::Binary { lhs, rhs, .. } => out.extend([*lhs, *rhs]),
        Instruction::Cast { value, .. }
        | Instruction::Wrap { value, .. }
        | Instruction::Unwrap { value, .. } => out.push(*value),
        Instruction::Call { args, .. } | Instruction::Intrinsic { args, .. } => {
            out.extend(args.iter().copied());
        }
        Instruction::CallIndirect { callee, args, .. } => {
            out.push(*callee);
            out.extend(args.iter().copied());
        }
        Instruction::Asm { operands, .. } => {
            for operand in operands {
                match operand {
                    MirAsmOperand::In { value, .. } => out.push(*value),
                    MirAsmOperand::InOut { input, .. } => out.push(*input),
                    MirAsmOperand::Out { .. } => {}
                }
            }
        }
        Instruction::Const { .. }
        | Instruction::FunctionAddress { .. }
        | Instruction::AddressOf { .. }
        | Instruction::Load { .. }
        | Instruction::Copy { .. }
        | Instruction::Phi { .. } => {}
    }
    out
}

fn successors(terminator: &Terminator) -> Vec<BlockId> {
    match terminator {
        Terminator::Jump(target) => vec![*target],
        Terminator::Branch {
            then_block,
            else_block,
            ..
        } => vec![*then_block, *else_block],
        Terminator::Pending | Terminator::Unreachable | Terminator::Return(_) => Vec::new(),
    }
}

/// Immediate dominators of the blocks reachable from `entry` (Cooper, Harvey
/// and Kennedy). Unreachable blocks have no entry.
fn immediate_dominators(
    entry: BlockId,
    successors: &[Vec<BlockId>],
    predecessors: &[Vec<BlockId>],
) -> Vec<Option<BlockId>> {
    let count = successors.len();
    let mut order = Vec::new();
    let mut visited = vec![false; count];
    let mut stack = vec![(entry, 0usize)];
    visited[entry] = true;
    while let Some((block, next)) = stack.last_mut() {
        if let Some(successor) = successors[*block].get(*next) {
            *next += 1;
            if !visited[*successor] {
                visited[*successor] = true;
                stack.push((*successor, 0));
            }
        } else {
            order.push(*block);
            stack.pop();
        }
    }
    let mut number = vec![usize::MAX; count];
    for (index, block) in order.iter().enumerate() {
        number[*block] = index;
    }
    let mut idom: Vec<Option<BlockId>> = vec![None; count];
    idom[entry] = Some(entry);
    let mut changed = true;
    while changed {
        changed = false;
        for block in order.iter().rev().copied() {
            if block == entry {
                continue;
            }
            let mut new_idom: Option<BlockId> = None;
            for predecessor in predecessors[block].iter().copied() {
                if idom[predecessor].is_none() {
                    continue;
                }
                new_idom = Some(match new_idom {
                    None => predecessor,
                    Some(mut other) => {
                        let mut candidate = predecessor;
                        while candidate != other {
                            while number[candidate] < number[other] {
                                candidate = idom[candidate].expect("processed dominator");
                            }
                            while number[other] < number[candidate] {
                                other = idom[other].expect("processed dominator");
                            }
                        }
                        candidate
                    }
                });
            }
            if new_idom.is_some() && idom[block] != new_idom {
                idom[block] = new_idom;
                changed = true;
            }
        }
    }
    idom
}

/// Entry and exit times of each reachable block in a walk of the dominator
/// tree. One block dominates another exactly when its interval contains the
/// other's, so a use is checked without climbing the tree.
fn dominator_intervals(entry: BlockId, idom: &[Option<BlockId>]) -> Vec<Option<(usize, usize)>> {
    let mut children = vec![Vec::new(); idom.len()];
    for (block, parent) in idom.iter().enumerate() {
        if let Some(parent) = parent {
            if block != entry {
                children[*parent].push(block);
            }
        }
    }
    let mut entered = vec![0usize; idom.len()];
    let mut intervals = vec![None; idom.len()];
    let mut clock = 1usize;
    let mut stack = vec![(entry, 0usize)];
    while let Some((block, next)) = stack.last_mut() {
        if let Some(child) = children[*block].get(*next).copied() {
            *next += 1;
            entered[child] = clock;
            clock += 1;
            stack.push((child, 0));
        } else {
            intervals[*block] = Some((entered[*block], clock));
            clock += 1;
            stack.pop();
        }
    }
    intervals
}

fn dominates(intervals: &[Option<(usize, usize)>], dominator: BlockId, block: BlockId) -> bool {
    match (intervals[dominator], intervals[block]) {
        (Some((outer_in, outer_out)), Some((inner_in, inner_out))) => {
            outer_in <= inner_in && inner_out <= outer_out
        }
        _ => false,
    }
}

fn verify_body(
    hir: &HirProgram,
    wrapper_reach: &[bool],
    source: &HirFunction,
    function: &MirFunction,
) -> Result<(), String> {
    let types = &hir.types;
    let type_count = types.types.len();
    // Declared locals come first; lowering appends its own temporaries.
    if function.local_types.len() < source.locals.len()
        || function
            .local_types
            .iter()
            .zip(&source.locals)
            .any(|(ty, local)| *ty != local.ty)
    {
        return Err("local types do not begin with the declared locals".into());
    }
    if function.local_types.iter().any(|ty| *ty >= type_count) {
        return Err("a local refers to a missing type".into());
    }
    if function.values.iter().any(|ty| *ty >= type_count) {
        return Err("a value refers to a missing type".into());
    }
    let blocks = function.blocks.len();
    if function.entry >= blocks {
        return Err("entry block is missing".into());
    }
    let value_count = function.values.len();

    // Definitions: one per value, with a recorded position.
    let mut definition: Vec<Option<(BlockId, usize)>> = vec![None; value_count];
    for (block_id, block) in function.blocks.iter().enumerate() {
        for (index, instruction) in block.instructions.iter().enumerate() {
            if let Some(dst) = instruction_definition(instruction) {
                if dst >= value_count {
                    return Err(format!("bb{block_id}: defines missing value %{dst}"));
                }
                if definition[dst].replace((block_id, index)).is_some() {
                    return Err(format!(
                        "bb{block_id}: value %{dst} is defined more than once"
                    ));
                }
            }
        }
    }

    let mut successor_lists = Vec::with_capacity(blocks);
    for (block_id, block) in function.blocks.iter().enumerate() {
        if matches!(block.terminator, Terminator::Pending) {
            return Err(format!("bb{block_id}: terminator is pending"));
        }
        let targets = successors(&block.terminator);
        if targets.iter().any(|target| *target >= blocks) {
            return Err(format!("bb{block_id}: terminator targets a missing block"));
        }
        successor_lists.push(targets);
    }
    let mut predecessor_lists = vec![Vec::new(); blocks];
    for (block_id, targets) in successor_lists.iter().enumerate() {
        for (position, target) in targets.iter().enumerate() {
            // A branch may name one block twice; it is still one predecessor.
            if !targets[..position].contains(target) {
                predecessor_lists[*target].push(block_id);
            }
        }
    }
    let idom = immediate_dominators(function.entry, &successor_lists, &predecessor_lists);
    let intervals = dominator_intervals(function.entry, &idom);
    let reachable = |block: BlockId| idom[block].is_some();

    // A use at `position` in `block` (`None` = after the last instruction).
    let check_use = |value: ValueId, block: BlockId, position: Option<usize>| {
        if value >= value_count {
            return Err(format!("bb{block}: uses missing value %{value}"));
        }
        let Some((def_block, def_index)) = definition[value] else {
            return Err(format!("bb{block}: uses undefined value %{value}"));
        };
        if !reachable(block) {
            return Ok(());
        }
        let ok = if def_block == block {
            position.is_none_or(|position| def_index < position)
        } else {
            dominates(&intervals, def_block, block)
        };
        if ok {
            Ok(())
        } else {
            Err(format!(
                "bb{block}: use of %{value} is not dominated by its definition"
            ))
        }
    };
    let known_type = |ty: TypeId, block: BlockId| {
        if ty < type_count {
            Ok(())
        } else {
            Err(format!(
                "bb{block}: instruction refers to missing type t{ty}"
            ))
        }
    };

    for (block_id, block) in function.blocks.iter().enumerate() {
        let mut phis_ended = false;
        let mut predecessor_set: Option<HashSet<BlockId>> = None;
        for (index, instruction) in block.instructions.iter().enumerate() {
            for place in instruction_places(instruction) {
                known_type(place.ty, block_id)?;
                match place.base {
                    PlaceBase::Local(local) if local >= function.local_types.len() => {
                        return Err(format!(
                            "bb{block_id}: place refers to missing local {local}"
                        ));
                    }
                    PlaceBase::Static(item) if item >= hir.statics.len() => {
                        return Err(format!(
                            "bb{block_id}: place refers to missing static {item}"
                        ));
                    }
                    PlaceBase::Pointer(value) if value >= value_count => {
                        return Err(format!("bb{block_id}: uses missing value %{value}"));
                    }
                    _ => {}
                }
                validate_value_place(hir, function, place)
                    .map_err(|error| format!("bb{block_id}: {error}"))?;
            }
            for value in instruction_uses(instruction) {
                check_use(value, block_id, Some(index))?;
            }
            if !matches!(instruction, Instruction::Phi { .. }) {
                phis_ended = true;
            }
            match instruction {
                Instruction::Phi { dst, incoming } => {
                    // Entry has an edge from the caller that carries no value.
                    if block_id == function.entry {
                        return Err(format!("bb{block_id}: phi %{dst} is in the entry block"));
                    }
                    if phis_ended {
                        return Err(format!(
                            "bb{block_id}: phi %{dst} follows a non-phi instruction"
                        ));
                    }
                    let predecessors = predecessor_set.get_or_insert_with(|| {
                        predecessor_lists[block_id].iter().copied().collect()
                    });
                    let mut seen = HashSet::new();
                    for (predecessor, value) in incoming {
                        if !predecessors.contains(predecessor) {
                            return Err(format!(
                                "bb{block_id}: phi %{dst} has an input from a non-predecessor"
                            ));
                        }
                        if !seen.insert(*predecessor) {
                            return Err(format!(
                                "bb{block_id}: phi %{dst} has duplicate predecessor inputs"
                            ));
                        }
                        check_use(*value, *predecessor, None)?;
                        if function.values[*value] != function.values[*dst] {
                            return Err(format!(
                                "bb{block_id}: phi %{dst} merges %{value} of another type"
                            ));
                        }
                    }
                    if predecessor_lists[block_id]
                        .iter()
                        .any(|predecessor| !seen.contains(predecessor))
                    {
                        return Err(format!(
                            "bb{block_id}: phi %{dst} is missing a predecessor input"
                        ));
                    }
                }
                Instruction::Intrinsic {
                    intrinsic: Intrinsic::Syscall(arguments),
                    ..
                } if *arguments > 6 => {
                    return Err(format!(
                        "bb{block_id}: syscall intrinsic takes {arguments} arguments; at most 6"
                    ));
                }
                Instruction::FunctionAddress { function, .. }
                    if *function >= hir.functions.len() =>
                {
                    return Err(format!(
                        "bb{block_id}: address of missing function fn{function}"
                    ));
                }
                Instruction::CheckedArrayElementAddress {
                    dst,
                    base,
                    index,
                    array,
                } => {
                    known_type(*array, block_id)?;
                    validate_checked_array_address(types, function, *dst, *base, *index, *array)
                        .map_err(|error| format!("bb{block_id}: {error}"))?;
                }
                Instruction::Cast { from, to, .. } => {
                    known_type(*from, block_id)?;
                    known_type(*to, block_id)?;
                    validate_callback_cast_with_reach(types, wrapper_reach, *from, *to)
                        .map_err(|error| format!("bb{block_id}: {error}"))?;
                }
                Instruction::Wrap {
                    dst,
                    value,
                    wrapper,
                    repr,
                }
                | Instruction::Unwrap {
                    dst,
                    value,
                    wrapper,
                    repr,
                } => {
                    known_type(*wrapper, block_id)?;
                    known_type(*repr, block_id)?;
                    validate_representation_copy(
                        types,
                        function,
                        *dst,
                        *value,
                        *wrapper,
                        *repr,
                        matches!(instruction, Instruction::Unwrap { .. }),
                    )
                    .map_err(|error| format!("bb{block_id}: {error}"))?;
                }
                Instruction::Call {
                    dst,
                    function: callee,
                    args,
                } => {
                    let Some(callee) = hir.functions.get(*callee) else {
                        return Err(format!("bb{block_id}: call to missing function fn{callee}"));
                    };
                    if callee.params.len() != args.len() {
                        return Err(format!(
                            "bb{block_id}: call to `{}` passes {} arguments for {} parameters",
                            callee.qualified_name,
                            args.len(),
                            callee.params.len()
                        ));
                    }
                    for (param, arg) in callee.params.iter().zip(args) {
                        if callee.locals[*param].ty != function.values[*arg] {
                            return Err(format!(
                                "bb{block_id}: call to `{}` passes %{arg} with the wrong type",
                                callee.qualified_name
                            ));
                        }
                    }
                    if let Some(dst) = dst {
                        if function.values[*dst] != callee.result {
                            return Err(format!(
                                "bb{block_id}: call to `{}` binds a result of the wrong type",
                                callee.qualified_name
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        match &block.terminator {
            Terminator::Return(Some(value)) => {
                check_use(*value, block_id, None)?;
                if function.values[*value] != source.result {
                    return Err(format!("bb{block_id}: returns a value of the wrong type"));
                }
            }
            Terminator::Return(None) => {
                if !matches!(types.types[source.result], Type::Void | Type::Never) {
                    return Err(format!(
                        "bb{block_id}: returns no value from a valued function"
                    ));
                }
            }
            Terminator::Branch { condition, .. } => {
                check_use(*condition, block_id, None)?;
                if !matches!(types.types[function.values[*condition]], Type::Bool) {
                    return Err(format!("bb{block_id}: branch condition is not a bool"));
                }
            }
            Terminator::Jump(_) | Terminator::Unreachable | Terminator::Pending => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocore::{codegen, codegen_aarch64, codegen_riscv64, mir, parser, typeck};

    const SOURCE: &str = r#"
module door;

@packed
struct Packet { tag: u8, value: u64, delta: i16 }
struct Pair { low: u32, high: u64 }
enum Shape { empty, line(u64), rect(u32, u64) }
@transparent
struct Handle { raw: u64 }

static TABLE: [u64; 3] = [1, 2, 3];
static mut COUNT: u64 = 0;
static CALLBACK: fn(u64) -> u64 = twice;
static ORIGIN: Pair = Pair { low: 1, high: 2 };

extern "C" fn provider(value: u64) -> u64;

fn twice(value: u64) -> u64 { return value * 2; }

fn either(a: u64, b: u64) -> bool { return a != 1 || b != 2; }

fn total(n: u64) -> u64 {
    let mut index: u64 = 0;
    let mut sum: u64 = 0;
    while index < n {
        sum = sum + TABLE[(index % 3) as usize];
        index = index + 1;
    }
    return sum;
}

@export @no_mangle
extern "C" unsafe fn door_entry(n: u64, packet: *const Packet, pair: *mut Pair) -> u64 {
    let mut acc: u64 = provider(twice(n));
    let shape: Shape = Shape::rect(3, n);
    if either(n, acc) { acc = acc + total(n); }
    (*pair).high = acc;
    COUNT = COUNT + 1;
    return acc + (*packet).value + CALLBACK(n) + ORIGIN.high;
}

unsafe fn spin() -> void { asm!("pause", options(nomem, nostack)); }
"#;

    /// One tampering step and the refusal it must produce.
    type Change<T> = Box<dyn FnOnce(&mut T)>;
    type Case<T> = (&'static str, Change<T>, &'static str);

    fn programs(sources: &[(&str, &str)]) -> (HirProgram, MirProgram) {
        let parsed: Vec<_> = sources
            .iter()
            .map(|(file, source)| ((*file).to_string(), parser::parse(file, source).unwrap()))
            .collect();
        let hir = typeck::check(&parsed).unwrap();
        let mir = mir::lower(&hir).unwrap();
        (hir, mir)
    }

    fn document() -> MirDocument {
        let (hir, mir) = programs(&[("door.oc", SOURCE)]);
        MirDocument::from_programs(&hir, &mir)
    }

    /// Apply one change to a valid document and return the reader's refusal.
    /// The changed document is re-encoded canonically, so the refusal comes
    /// from verification rather than from the encoding check.
    fn rejected(change: impl FnOnce(&mut MirDocument)) -> String {
        let mut document = document();
        change(&mut document);
        let bytes = document.to_json().unwrap();
        MirDocument::read(&bytes).expect_err("a tampered document must be rejected")
    }

    fn body<'a>(document: &'a mut MirDocument, name: &str) -> &'a mut MirFunction {
        let source = document
            .functions
            .iter()
            .position(|function| function.qualified_name == name)
            .unwrap();
        document
            .bodies
            .iter_mut()
            .find(|body| body.source == source)
            .unwrap()
    }

    fn type_id(document: &MirDocument, ty: &Type) -> TypeId {
        document.types.iter().position(|item| item == ty).unwrap()
    }

    fn all_assembly(hir: &HirProgram, mir: &MirProgram) -> Vec<String> {
        let mut out = Vec::new();
        for (function_sections, data_sections) in [(false, false), (true, true)] {
            out.push(
                codegen::emit_assembly_with_object_sections(
                    hir,
                    mir,
                    function_sections,
                    data_sections,
                )
                .unwrap(),
            );
            out.push(
                codegen_aarch64::emit_assembly_with_object_sections(
                    hir,
                    mir,
                    function_sections,
                    data_sections,
                )
                .unwrap(),
            );
            out.push(
                codegen_riscv64::emit_assembly_with_object_sections(
                    hir,
                    mir,
                    function_sections,
                    data_sections,
                )
                .unwrap(),
            );
        }
        out
    }

    #[test]
    fn document_round_trip_is_a_fixed_point_and_keeps_every_backend_byte_identical() {
        let (hir, mir) = programs(&[("door.oc", SOURCE)]);
        verify(&hir, &mir).unwrap();
        let bytes = MirDocument::from_programs(&hir, &mir).to_json().unwrap();
        let (read_hir, read_mir) = MirDocument::read(&bytes).unwrap();
        assert_eq!(
            MirDocument::from_programs(&read_hir, &read_mir)
                .to_json()
                .unwrap(),
            bytes
        );
        assert_eq!(read_mir.to_text(&read_hir), mir.to_text(&hir));
        let direct = all_assembly(&hir, &mir);
        assert_eq!(direct.len(), 6);
        assert_eq!(all_assembly(&read_hir, &read_mir), direct);
    }

    #[test]
    fn document_names_the_bodies_that_contain_inline_assembly() {
        let document = document();
        assert_eq!(document.format, OCORE_MIR_FORMAT);
        assert_eq!(document.data_model, OCORE_MIR_DATA_MODEL);
        assert_eq!(document.inline_assembly_functions, ["door::spin"]);
        // `provider` is declared, not defined.
        assert_eq!(document.functions.len(), document.bodies.len() + 1);
    }

    #[test]
    fn type_ids_and_documents_do_not_depend_on_map_iteration_order() {
        // Every struct interns field types nothing else names, so the order in
        // which definitions are resolved decides the TypeIds.
        let mut source = String::from("module order;\n");
        for index in 0..16 {
            source.push_str(&format!(
                "struct S{index} {{ bytes: [u8; {}], words: *mut [u16; {}] }}\n",
                index + 1,
                index + 40
            ));
            source.push_str(&format!(
                "enum E{index} {{ none, some([u32; {}]) }}\n",
                index + 80
            ));
        }
        source.push_str("fn first(value: *mut S0) -> u64 { return 0; }\n");
        let (hir, mir) = programs(&[("order.oc", &source)]);
        let types = hir.types.types.clone();
        let bytes = MirDocument::from_programs(&hir, &mir).to_json().unwrap();
        for _ in 0..64 {
            let (hir, mir) = programs(&[("order.oc", &source)]);
            assert_eq!(hir.types.types, types);
            assert_eq!(
                MirDocument::from_programs(&hir, &mir).to_json().unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn several_modules_may_declare_the_same_external_symbol() {
        let (hir, mir) = programs(&[
            (
                "a.oc",
                "module a; extern \"C\" fn shared(value: u64) -> u64; \
                 fn left(value: u64) -> u64 { return shared(value); }",
            ),
            (
                "b.oc",
                "module b; extern \"C\" fn shared(value: u64) -> u64; \
                 fn right(value: u64) -> u64 { return shared(value) + 1; }",
            ),
        ]);
        let bytes = MirDocument::from_programs(&hir, &mir).to_json().unwrap();
        let (read_hir, read_mir) = MirDocument::read(&bytes).unwrap();
        assert_eq!(read_mir.to_text(&read_hir), mir.to_text(&hir));
    }

    #[test]
    fn reader_requires_the_canonical_encoding_of_a_known_format() {
        let document = document();
        let bytes = document.to_json().unwrap();
        MirDocument::read(&bytes).unwrap();

        let pretty = serde_json::to_vec_pretty(&document).unwrap();
        assert_eq!(
            MirDocument::read(&pretty).unwrap_err(),
            "O-core MIR document is not in canonical encoding"
        );
        assert_eq!(
            MirDocument::read(&bytes[..bytes.len() - 1]).unwrap_err(),
            "O-core MIR document is not in canonical encoding"
        );

        let text = std::str::from_utf8(&bytes).unwrap();
        let extra = text.replacen("{\"format\"", "{\"extra\":1,\"format\"", 1);
        let error = MirDocument::read(extra.as_bytes()).unwrap_err();
        assert!(
            error.starts_with("invalid O-core MIR document: unknown field `extra`"),
            "{error}"
        );
        let error = MirDocument::read(b"module door;").unwrap_err();
        assert!(
            error.starts_with("invalid O-core MIR document: "),
            "{error}"
        );
        assert_eq!(
            rejected(|document| document.format = "ocore-mir-v0".into()),
            "unsupported O-core MIR format `ocore-mir-v0`; expected `ocore-mir-v1`"
        );
        assert_eq!(
            rejected(|document| document.data_model = "ilp32-little-endian".into()),
            "unsupported O-core MIR data model `ilp32-little-endian`; expected `lp64-little-endian`"
        );
    }

    #[test]
    fn verifier_rejects_tampered_type_tables() {
        let cases: Vec<Case<MirDocument>> = vec![
            (
                "duplicate entry",
                Box::new(|document| {
                    let copy = document.types.last().unwrap().clone();
                    document.types.push(copy);
                }),
                "duplicates an earlier type",
            ),
            (
                "primitive prefix",
                Box::new(|document| document.types.swap(0, 1)),
                "type table does not begin with the canonical primitive prefix",
            ),
            (
                "missing pointee",
                Box::new(|document| {
                    document.types.push(Type::Pointer {
                        mutable: false,
                        pointee: 9999,
                    })
                }),
                "refers to missing type t9999",
            ),
            (
                "array of itself",
                Box::new(|document| {
                    let element = document.types.len();
                    document.types.push(Type::Array { element, len: 2 });
                }),
                "is an array whose element is not an earlier type",
            ),
            (
                "missing struct",
                Box::new(|document| document.types.push(Type::Struct(99))),
                "refers to missing struct s99",
            ),
            (
                "missing enum",
                Box::new(|document| document.types.push(Type::Enum(99))),
                "refers to missing enum e99",
            ),
            (
                "field offset",
                Box::new(|document| document.structs[1].fields[1].offset = 4),
                "struct `door::Pair` field `high` carries offset 4 but its layout is 8",
            ),
            (
                "struct size",
                Box::new(|document| document.structs[1].layout.size = 12),
                "struct `door::Pair` carries size 12 align 8 but its layout is size 16 align 8",
            ),
            (
                "packed flag",
                Box::new(|document| document.structs[0].packed = false),
                "struct `door::Packet` field `value` carries offset 1 but its layout is 8",
            ),
            (
                "enum payload offset",
                Box::new(|document| document.enums[0].payload_offset = 1),
                "enum `door::Shape` carries a tag or layout that differs from its variants",
            ),
            (
                "enum variant payload",
                Box::new(|document| document.enums[0].variants[2].payload_layout.size = 12),
                "enum `door::Shape` variant `rect` carries a payload layout",
            ),
            (
                "recursive struct",
                Box::new(|document| {
                    let own = type_id(document, &Type::Struct(1));
                    document.structs[1].fields[0].ty = own;
                }),
                "struct `door::Pair` is recursive and has infinite size",
            ),
            (
                "transparent wrapper",
                Box::new(|document| document.structs[2].transparent_integer = Some(0)),
                "struct `door::Handle` is not a single-integer transparent wrapper",
            ),
            (
                "requested alignment",
                Box::new(|document| document.structs[1].requested_align = Some(3)),
                "struct `door::Pair` requests an alignment that is not a power of two <= 4096",
            ),
            (
                "requested alignment beyond the source limit",
                Box::new(|document| document.structs[1].requested_align = Some(1 << 63)),
                "struct `door::Pair` requests an alignment that is not a power of two <= 4096",
            ),
            (
                "definition no type names",
                Box::new(|document| {
                    let mut orphan = document.structs[1].clone();
                    orphan.name = "door::Orphan".into();
                    document.structs.push(orphan);
                }),
                "struct `door::Orphan` is not named by any type",
            ),
            (
                "by-value nesting",
                Box::new(|document| {
                    for _ in 0..=MAX_TYPE_NESTING {
                        let element = document.types.len() - 1;
                        document.types.push(Type::Array { element, len: 1 });
                    }
                }),
                "nests more than 64 levels by value",
            ),
            (
                "by-value expansion",
                Box::new(|document| {
                    // S16 { a: u8 } and S0..S15 { a: S(n+1), b: S(n+1) }: every
                    // layout is right, but walking S0 by value visits 2^17 types.
                    let byte = type_id(
                        document,
                        &Type::Int {
                            signed: false,
                            bits: 8,
                        },
                    );
                    let first_struct = document.structs.len();
                    let first_type = document.types.len();
                    for level in 0..17usize {
                        document.types.push(Type::Struct(first_struct + level));
                        let size = 1u64 << (16 - level);
                        let field = |name: &str, ty, offset| StructField {
                            name: name.into(),
                            ty,
                            offset,
                        };
                        let fields = if level == 16 {
                            vec![field("a", byte, 0)]
                        } else {
                            let inner = first_type + level + 1;
                            vec![field("a", inner, 0), field("b", inner, size / 2)]
                        };
                        document.structs.push(StructType {
                            name: format!("door::S{level}"),
                            defining_module: "door".into(),
                            opaque: false,
                            transparent_integer: None,
                            fields,
                            packed: false,
                            requested_align: None,
                            layout: Layout { size, align: 1 },
                        });
                    }
                }),
                "expands to more than 65536 types by value",
            ),
        ];
        for (name, change, expected) in cases {
            let error = rejected(change);
            assert!(error.contains(expected), "{name}: {error}");
        }
    }

    #[test]
    fn verifier_rejects_tampered_declarations() {
        let cases: Vec<Case<MirDocument>> = vec![
            (
                "duplicate item",
                Box::new(|document| {
                    document.functions[1].qualified_name =
                        document.functions[2].qualified_name.clone()
                }),
                "duplicate item `door::either`",
            ),
            (
                "duplicate function definition",
                Box::new(|document| {
                    // A second module may define the same unmangled name.
                    let function = &mut document.functions[1];
                    function.qualified_name = "other::door_entry".into();
                    function.attrs.no_mangle = true;
                    function.symbol = "door_entry".into();
                }),
                "duplicate definition of link symbol `door_entry`",
            ),
            (
                "function defined over a static",
                Box::new(|document| {
                    let function = &mut document.functions[1];
                    function.qualified_name = "other::_O_door__TABLE".into();
                    function.attrs.no_mangle = true;
                    function.symbol = "_O_door__TABLE".into();
                }),
                "duplicate definition of link symbol `_O_door__TABLE`",
            ),
            (
                "symbol chosen freely",
                Box::new(|document| document.functions[1].symbol = "evil".into()),
                "fn door::twice: link symbol \"evil\" is not this item's symbol `_O_door__twice`",
            ),
            (
                "symbol carrying an assembler directive",
                Box::new(|document| {
                    document.functions[1].symbol = "x\n.incbin \"/etc/hostname\"".into()
                }),
                "is not this item's symbol `_O_door__twice`",
            ),
            (
                "declaration given a mangled symbol",
                Box::new(|document| document.functions[0].symbol = "_O_door__provider".into()),
                "fn door::provider: link symbol \"_O_door__provider\" is not this item's symbol `provider`",
            ),
            (
                "static in the compiler's label namespace",
                Box::new(|document| document.statics[0].symbol = ".L_ocore_0_bb0".into()),
                "static door::TABLE: link symbol \".L_ocore_0_bb0\" is not this item's symbol `_O_door__TABLE`",
            ),
            (
                "item name that is not identifiers",
                Box::new(|document| document.functions[1].qualified_name = "door::two words".into()),
                "function \"door::two words\" is not named `module::item` with identifier segments",
            ),
            (
                "item named by a keyword",
                Box::new(|document| document.functions[1].qualified_name = "door::loop".into()),
                "function \"door::loop\" is not named `module::item` with identifier segments",
            ),
            (
                "module named by a keyword",
                Box::new(|document| document.statics[0].qualified_name = "in::TABLE".into()),
                "static \"in::TABLE\" is not named `module::item` with identifier segments",
            ),
            (
                "interrupt convention without the attribute",
                Box::new(|document| document.functions[1].abi = Abi::Interrupt),
                "fn door::twice: the interrupt convention requires @interrupt",
            ),
            (
                "item name without a module",
                Box::new(|document| document.statics[0].qualified_name = "TABLE".into()),
                "static \"TABLE\" is not named `module::item` with identifier segments",
            ),
            (
                "function alignment",
                Box::new(|document| document.functions[1].attrs.align = Some(3)),
                "fn door::twice: @align requires a power of two <= 4096",
            ),
            (
                "static alignment",
                Box::new(|document| document.statics[0].attrs.align = Some(1 << 63)),
                "static door::TABLE: @align requires a power of two <= 4096",
            ),
            (
                "section carrying an assembler directive",
                Box::new(|document| {
                    document.statics[0].attrs.link_section =
                        Some(".rodata\n.incbin \"/etc/hostname\"".into())
                }),
                "static door::TABLE: link section \".rodata\\n.incbin \\\"/etc/hostname\\\"\" is not a plain section name",
            ),
            (
                "section with flags",
                Box::new(|document| {
                    document.functions[1].attrs.link_section = Some(".text,\"ax\"".into())
                }),
                "is not a plain section name",
            ),
            (
                "structure attribute on a function",
                Box::new(|document| document.functions[1].attrs.transparent = true),
                "fn door::twice: @opaque and @transparent apply only to structures",
            ),
            (
                "static attribute on a function",
                Box::new(|document| document.functions[1].attrs.packed = true),
                "fn door::twice: struct/static-only attribute applied to function",
            ),
            (
                "naked function that is not unsafe",
                Box::new(|document| document.functions[1].attrs.naked = true),
                "fn door::twice: @naked function must be declared unsafe",
            ),
            (
                "interrupt attribute on an ordinary function",
                Box::new(|document| document.functions[1].attrs.interrupt = true),
                "fn door::twice: @interrupt function must be declared unsafe",
            ),
            (
                "aggregate across the call ABI",
                Box::new(|document| {
                    let pair = type_id(document, &Type::Struct(1));
                    document.functions[1].locals[0].ty = pair;
                }),
                "fn door::twice: aggregate values are forbidden across the current call ABI; pass pointers",
            ),
            (
                "writable static in an executable section",
                Box::new(|document| {
                    assert!(document.statics[1].mutable);
                    document.statics[1].attrs.link_section = Some(".text.data".into());
                }),
                "static door::COUNT: writable static in executable section requires @unsafe_linkage",
            ),
            (
                "missing parameter local",
                Box::new(|document| document.functions[0].params = vec![7]),
                "fn door::provider: parameter refers to a missing local",
            ),
            (
                "parameter flag",
                Box::new(|document| document.functions[1].locals[0].parameter = false),
                "fn door::twice: parameter list is inconsistent with its locals",
            ),
            (
                "result type",
                Box::new(|document| document.functions[1].result = 9999),
                "fn door::twice: result refers to a missing type",
            ),
            (
                "local type",
                Box::new(|document| document.functions[1].locals[0].ty = 9999),
                "fn door::twice: a local refers to a missing type",
            ),
            (
                "unevaluated initializer",
                Box::new(|document| document.statics[0].init = HirConstValue::Unevaluated),
                "static door::TABLE: initializer is unevaluated",
            ),
            (
                "initializer function",
                Box::new(|document| document.statics[2].init = HirConstValue::Function(99)),
                "static door::CALLBACK: initializer refers to missing function fn99",
            ),
            (
                "initializer struct fields",
                Box::new(|document| {
                    document.statics[3].init =
                        HirConstValue::Struct(1, vec![HirConstValue::Integer(1)])
                }),
                "static door::ORIGIN: initializer does not have the shape of type t",
            ),
            (
                "initializer of another kind",
                Box::new(|document| document.statics[0].init = HirConstValue::Bool(true)),
                "static door::TABLE: initializer does not have the shape of type t",
            ),
            (
                "initializer of another length",
                Box::new(|document| {
                    document.statics[0].init =
                        HirConstValue::Array(vec![HirConstValue::Integer(1)])
                }),
                "static door::TABLE: initializer does not have the shape of type t",
            ),
            (
                "initializer repeat count",
                Box::new(|document| {
                    document.statics[0].init =
                        HirConstValue::Repeat(Box::new(HirConstValue::Integer(0)), 1 << 40)
                }),
                "static door::TABLE: initializer does not have the shape of type t",
            ),
            (
                "function stored as another function type",
                Box::new(|document| {
                    // `either` is fn(u64, u64) -> bool; CALLBACK is fn(u64) -> u64.
                    document.statics[2].init = HirConstValue::Function(2)
                }),
                "static door::CALLBACK: initializer stores `door::either` as a function type that is not its own",
            ),
            (
                "initializer nesting",
                Box::new(|document| {
                    let mut ty = type_id(document, &Type::Int { signed: false, bits: 8 });
                    let mut init = HirConstValue::Integer(7);
                    for _ in 0..=MAX_INITIALIZER_NESTING {
                        document.types.push(Type::Array { element: ty, len: 1 });
                        ty = document.types.len() - 1;
                        init = HirConstValue::Array(vec![init]);
                    }
                    document.statics[0].ty = ty;
                    document.statics[0].init = init;
                }),
                "static door::TABLE: initializer nests more than 32 levels",
            ),
            (
                "static type",
                Box::new(|document| document.statics[0].ty = 9999),
                "static door::TABLE: refers to a missing type",
            ),
            (
                "undeclared body",
                Box::new(|document| document.bodies[0].source = 99),
                "body refers to undeclared function fn99",
            ),
            (
                "body order",
                Box::new(|document| document.bodies.swap(0, 1)),
                "body of `door::twice` is duplicated or out of declaration order",
            ),
            (
                "inline assembly list",
                Box::new(|document| document.inline_assembly_functions.clear()),
                "inline_assembly_functions does not match the bodies containing inline assembly",
            ),
        ];
        for (name, change, expected) in cases {
            let error = rejected(change);
            assert!(error.contains(expected), "{name}: {error}");
        }
    }

    /// `either` lowers to: bb0 {load, const, compare; branch bb2, bb1},
    /// bb1 {load, const, compare; jump bb3}, bb2 {const; jump bb3},
    /// bb3 {phi; return}. The shape is asserted so a lowering change fails
    /// here instead of silently weakening the cases below.
    fn either(document: &mut MirDocument) -> &mut MirFunction {
        let function = body(document, "door::either");
        assert_eq!(function.blocks.len(), 4);
        assert!(matches!(
            function.blocks[0].instructions[..],
            [
                Instruction::Load { dst: 0, .. },
                Instruction::Const { dst: 1, .. },
                Instruction::Binary { dst: 2, .. }
            ]
        ));
        assert!(matches!(
            function.blocks[0].terminator,
            Terminator::Branch {
                condition: 2,
                then_block: 2,
                else_block: 1
            }
        ));
        assert!(matches!(
            function.blocks[1].instructions[..],
            [
                Instruction::Load { dst: 3, .. },
                Instruction::Const { dst: 4, .. },
                Instruction::Binary { dst: 5, .. }
            ]
        ));
        assert!(matches!(
            function.blocks[2].instructions[..],
            [Instruction::Const { dst: 6, .. }]
        ));
        assert!(
            matches!(&function.blocks[3].instructions[..], [Instruction::Phi { dst: 7, incoming }] if incoming[..] == [(1, 5), (2, 6)])
        );
        assert!(matches!(
            function.blocks[3].terminator,
            Terminator::Return(Some(7))
        ));
        function
    }

    fn phi(function: &mut MirFunction) -> &mut Vec<(BlockId, ValueId)> {
        let Instruction::Phi { incoming, .. } = &mut function.blocks[3].instructions[0] else {
            unreachable!()
        };
        incoming
    }

    #[test]
    fn verifier_rejects_tampered_control_flow_and_ssa() {
        let cases: Vec<Case<MirFunction>> = vec![
            (
                "entry",
                Box::new(|function| function.entry = 99),
                "fn door::either: entry block is missing",
            ),
            (
                "declared locals",
                Box::new(|function| {
                    function.local_types.pop();
                }),
                "fn door::either: local types do not begin with the declared locals",
            ),
            (
                "temporary local type",
                Box::new(|function| function.local_types.push(9999)),
                "fn door::either: a local refers to a missing type",
            ),
            (
                "value type",
                Box::new(|function| function.values[0] = 9999),
                "fn door::either: a value refers to a missing type",
            ),
            (
                "second definition",
                Box::new(|function| {
                    function.blocks[1].instructions[1] = Instruction::Const { dst: 1, value: 2 }
                }),
                "fn door::either: bb1: value %1 is defined more than once",
            ),
            (
                "definition of a missing value",
                Box::new(|function| {
                    function.blocks[2].instructions[0] = Instruction::Const { dst: 99, value: 1 }
                }),
                "fn door::either: bb2: defines missing value %99",
            ),
            (
                "undefined value",
                Box::new(|function| {
                    function.values.push(0);
                    function.blocks[3].terminator = Terminator::Return(Some(8));
                }),
                "fn door::either: bb3: uses undefined value %8",
            ),
            (
                "missing value",
                Box::new(|function| function.blocks[3].terminator = Terminator::Return(Some(999))),
                "fn door::either: bb3: uses missing value %999",
            ),
            (
                "pending terminator",
                Box::new(|function| function.blocks[2].terminator = Terminator::Pending),
                "fn door::either: bb2: terminator is pending",
            ),
            (
                "missing block",
                Box::new(|function| function.blocks[2].terminator = Terminator::Jump(99)),
                "fn door::either: bb2: terminator targets a missing block",
            ),
            (
                "use before definition in a block",
                Box::new(|function| function.blocks[0].instructions.swap(1, 2)),
                "fn door::either: bb0: use of %1 is not dominated by its definition",
            ),
            (
                "use not dominated across blocks",
                Box::new(|function| {
                    let Instruction::Binary { lhs, .. } = &mut function.blocks[0].instructions[2]
                    else {
                        unreachable!()
                    };
                    *lhs = 5;
                }),
                "fn door::either: bb0: use of %5 is not dominated by its definition",
            ),
            (
                "phi missing a predecessor",
                Box::new(|function| {
                    phi(function).pop();
                }),
                "fn door::either: bb3: phi %7 is missing a predecessor input",
            ),
            (
                "phi from a non-predecessor",
                Box::new(|function| phi(function)[0].0 = 0),
                "fn door::either: bb3: phi %7 has an input from a non-predecessor",
            ),
            (
                "phi from a missing block",
                Box::new(|function| phi(function)[0].0 = 99),
                "fn door::either: bb3: phi %7 has an input from a non-predecessor",
            ),
            (
                "phi duplicate predecessor",
                Box::new(|function| phi(function)[1].0 = 1),
                "fn door::either: bb3: phi %7 has duplicate predecessor inputs",
            ),
            (
                "phi input unavailable on its edge",
                Box::new(|function| *phi(function) = vec![(1, 6), (2, 5)]),
                "fn door::either: bb1: use of %6 is not dominated by its definition",
            ),
            (
                "phi after an ordinary instruction",
                Box::new(|function| {
                    function.values.push(0);
                    function.blocks[3]
                        .instructions
                        .insert(0, Instruction::Const { dst: 8, value: 0 });
                }),
                "fn door::either: bb3: phi %7 follows a non-phi instruction",
            ),
            (
                "phi in the entry block",
                Box::new(|function| {
                    // bb2 now loops to the entry block, which gains a phi.
                    function.values.push(0);
                    function.blocks[2].terminator = Terminator::Jump(0);
                    function.blocks[0].instructions.insert(
                        0,
                        Instruction::Phi {
                            dst: 8,
                            incoming: vec![(2, 6)],
                        },
                    );
                }),
                "fn door::either: bb0: phi %8 is in the entry block",
            ),
            (
                "phi merging another type",
                Box::new(|function| function.values[6] = 7),
                "fn door::either: bb3: phi %7 merges %6 of another type",
            ),
            (
                "branch condition",
                Box::new(|function| {
                    let Terminator::Branch { condition, .. } = &mut function.blocks[0].terminator
                    else {
                        unreachable!()
                    };
                    *condition = 0;
                }),
                "fn door::either: bb0: branch condition is not a bool",
            ),
            (
                "returned type",
                Box::new(|function| function.blocks[3].terminator = Terminator::Return(Some(0))),
                "fn door::either: bb3: returns a value of the wrong type",
            ),
            (
                "missing return value",
                Box::new(|function| function.blocks[3].terminator = Terminator::Return(None)),
                "fn door::either: bb3: returns no value from a valued function",
            ),
        ];
        for (name, change, expected) in cases {
            let error = rejected(|document| change(either(document)));
            assert_eq!(error, expected, "{name}");
        }
    }

    fn first(
        function: &mut MirFunction,
        select: impl Fn(&Instruction) -> bool,
    ) -> &mut Instruction {
        function
            .blocks
            .iter_mut()
            .flat_map(|block| block.instructions.iter_mut())
            .find(|instruction| select(instruction))
            .expect("the test program contains the selected instruction")
    }

    #[test]
    fn verifier_rejects_tampered_calls_and_places() {
        let call = |instruction: &Instruction| matches!(instruction, Instruction::Call { .. });
        let cases: Vec<(&str, Case<MirFunction>)> = vec![
            (
                "door::door_entry",
                (
                    "call arity",
                    Box::new(move |function| {
                        let Instruction::Call { args, .. } = first(function, call) else {
                            unreachable!()
                        };
                        args.clear();
                    }),
                    "call to `door::twice` passes 0 arguments for 1 parameters",
                ),
            ),
            (
                "door::door_entry",
                (
                    "call target",
                    Box::new(move |function| {
                        let Instruction::Call {
                            function: callee, ..
                        } = first(function, call)
                        else {
                            unreachable!()
                        };
                        *callee = 99;
                    }),
                    "call to missing function fn99",
                ),
            ),
            (
                "door::door_entry",
                (
                    "call argument type",
                    Box::new(move |function| {
                        let Instruction::Call { args, .. } = first(function, call) else {
                            unreachable!()
                        };
                        let argument = args[0];
                        function.values[argument] = 0;
                    }),
                    "call to `door::twice` passes %0 with the wrong type",
                ),
            ),
            (
                "door::door_entry",
                (
                    "call result type",
                    Box::new(move |function| {
                        let Instruction::Call { dst, .. } = first(function, call) else {
                            unreachable!()
                        };
                        let result = dst.unwrap();
                        function.values[result] = 0;
                    }),
                    "call to `door::twice` binds a result of the wrong type",
                ),
            ),
            (
                "door::total",
                (
                    "syscall arity",
                    Box::new(|function| {
                        function.blocks[0]
                            .instructions
                            .push(Instruction::Intrinsic {
                                dst: None,
                                intrinsic: Intrinsic::Syscall(7),
                                args: Vec::new(),
                            });
                    }),
                    "syscall intrinsic takes 7 arguments; at most 6",
                ),
            ),
            (
                "door::door_entry",
                (
                    "function address",
                    Box::new(|function| {
                        function.values.push(0);
                        let dst = function.values.len() - 1;
                        function.blocks[0]
                            .instructions
                            .push(Instruction::FunctionAddress { dst, function: 99 });
                    }),
                    "address of missing function fn99",
                ),
            ),
            (
                "door::total",
                (
                    "place local",
                    Box::new(|function| {
                        let Instruction::Store { place, .. } = first(function, |instruction| {
                            matches!(instruction, Instruction::Store { .. })
                        }) else {
                            unreachable!()
                        };
                        place.base = PlaceBase::Local(99);
                    }),
                    "place refers to missing local 99",
                ),
            ),
            (
                "door::total",
                (
                    "place static",
                    Box::new(|function| {
                        let Instruction::AddressOf { place, .. } = first(function, |instruction| {
                            matches!(instruction, Instruction::AddressOf { .. })
                        }) else {
                            unreachable!()
                        };
                        place.base = PlaceBase::Static(99);
                    }),
                    "place refers to missing static 99",
                ),
            ),
            (
                "door::total",
                (
                    "place type",
                    Box::new(|function| {
                        let Instruction::Store { place, .. } = first(function, |instruction| {
                            matches!(instruction, Instruction::Store { .. })
                        }) else {
                            unreachable!()
                        };
                        place.ty = 0;
                    }),
                    "place base/result nominal type mismatch",
                ),
            ),
            (
                "door::total",
                (
                    "place pointer",
                    Box::new(|function| {
                        let Instruction::Load { place, .. } = first(function, |instruction| {
                            matches!(
                                instruction,
                                Instruction::Load {
                                    place: Place {
                                        base: PlaceBase::Pointer(_),
                                        ..
                                    },
                                    ..
                                }
                            )
                        }) else {
                            unreachable!()
                        };
                        place.base = PlaceBase::Pointer(9999);
                    }),
                    "uses missing value %9999",
                ),
            ),
            (
                "door::total",
                (
                    "checked array type",
                    Box::new(|function| {
                        let Instruction::CheckedArrayElementAddress { array, .. } =
                            first(function, |instruction| {
                                matches!(
                                    instruction,
                                    Instruction::CheckedArrayElementAddress { .. }
                                )
                            })
                        else {
                            unreachable!()
                        };
                        *array = 7;
                    }),
                    "checked array address requires an array type",
                ),
            ),
            (
                "door::total",
                (
                    "instruction type",
                    Box::new(|function| {
                        let Instruction::Cast { to, .. } = first(function, |instruction| {
                            matches!(instruction, Instruction::Cast { .. })
                        }) else {
                            unreachable!()
                        };
                        *to = 9999;
                    }),
                    "instruction refers to missing type t9999",
                ),
            ),
        ];
        for (target, (name, change, expected)) in cases {
            let error = rejected(|document| change(body(document, target)));
            assert!(error.contains(expected), "{name}: {error}");
        }
    }

    #[test]
    fn published_document_is_read_back_and_unreadable_programs_are_refused() {
        let (hir, mir) = programs(&[("door.oc", SOURCE)]);
        let bytes = MirDocument::publish(&hir, &mir).unwrap();
        assert_eq!(
            bytes,
            MirDocument::from_programs(&hir, &mir).to_json().unwrap()
        );
        MirDocument::read(&bytes).unwrap();

        // Source may nest an initializer deeper than a document can carry.
        let levels = MAX_INITIALIZER_NESTING + 1;
        let mut ty = String::from("u8");
        let mut init = String::from("7");
        for _ in 0..levels {
            ty = format!("[{ty}; 1]");
            init = format!("[{init}]");
        }
        let source = format!("module deep;\nstatic DEEP: {ty} = {init};\n");
        let (hir, mir) = programs(&[("deep.oc", &source)]);
        assert_eq!(
            MirDocument::publish(&hir, &mir).unwrap_err(),
            "lowered MIR failed verification: static deep::DEEP: initializer nests more than 32 levels"
        );
    }

    #[test]
    fn wrapper_walk_follows_long_type_chains_without_recursion() {
        // fn(fn(fn(... u64 ...))) far deeper than the call stack allows.
        let mut types = TypeContext::new().types;
        let void = types.iter().position(|ty| *ty == Type::Void).unwrap();
        let mut inner = types.iter().position(|ty| *ty == Type::Usize).unwrap();
        for _ in 0..200_000 {
            types.push(Type::Function {
                params: vec![inner],
                result: void,
                abi: Abi::OCore,
            });
            inner = types.len() - 1;
        }
        let plain = TypeContext::from_parts(types.clone(), Vec::new(), Vec::new()).unwrap();
        assert!(!plain.contains_transparent_integer(inner));

        // The same chain ending in a transparent wrapper is found.
        let document = document();
        let handle = type_id(&document, &Type::Struct(2));
        let mut types = document.types.clone();
        let mut inner = handle;
        for _ in 0..200_000 {
            types.push(Type::Function {
                params: vec![inner],
                result: void,
                abi: Abi::OCore,
            });
            inner = types.len() - 1;
        }
        let wrapped =
            TypeContext::from_parts(types, document.structs.clone(), document.enums.clone())
                .unwrap();
        assert!(wrapped.contains_transparent_integer(inner));
    }

    #[test]
    fn document_front_end_hint_recognizes_only_documents() {
        let bytes = document().to_json().unwrap();
        assert!(looks_like_document(std::str::from_utf8(&bytes).unwrap()));
        assert!(!looks_like_document(SOURCE));
        assert!(!looks_like_document("{\"format\":\"other\"}"));
    }

    const REACH_SOURCE: &str = r#"
module reach;

@transparent
struct Id { raw: u64 }
struct Holder { id: Id, plain: u64 }
struct Plain { a: u64, b: [u8; 4] }
enum Either { none, some(Holder), other(Plain) }
enum Bare { none, some(Plain) }
struct Callbacks {
    with: fn(Id) -> u64,
    without: fn(u64) -> u64,
    nested: fn(fn(Id) -> Id) -> u64,
    returns: fn(u64) -> Id,
    table: [fn(Id) -> u64; 2],
    plain_table: [fn(u64) -> u64; 2],
}
struct Node { next: *mut Node, visit: fn(*mut Node) -> u64, tagged: fn(*mut Holder) -> u64 }
struct Cycle { again: fn(*mut Cycle, fn(Id) -> u64) -> u64 }

fn touch(a: *mut Holder, b: *mut Either, c: *mut Callbacks, d: *mut Node, e: *mut [Id; 3],
         f: *mut Bare, g: *mut Cycle, h: *mut [Holder; 2]) -> u64 { return 0; }
"#;

    #[test]
    fn wrapper_reach_equals_the_direct_walk_for_every_type() {
        let (hir, _) = programs(&[("reach.oc", REACH_SOURCE)]);
        let types = &hir.types;
        let reach = types.transparent_integer_reach();
        let direct: Vec<bool> = (0..types.types.len())
            .map(|ty| types.contains_transparent_integer(ty))
            .collect();
        assert_eq!(reach, direct);
        // Both answers occur, and for every kind of type that is walked.
        for kind in ["array", "struct", "enum", "function"] {
            let matching = |ty: &Type| match kind {
                "array" => matches!(ty, Type::Array { .. }),
                "struct" => matches!(ty, Type::Struct(_)),
                "enum" => matches!(ty, Type::Enum(_)),
                _ => matches!(ty, Type::Function { .. }),
            };
            let found: HashSet<bool> = types
                .types
                .iter()
                .zip(&reach)
                .filter(|(ty, _)| matching(ty))
                .map(|(_, reaches)| *reaches)
                .collect();
            assert_eq!(found.len(), 2, "{kind}");
        }
        // The cast rule gives the same answer either way for every pair.
        for from in 0..types.types.len() {
            for to in 0..types.types.len() {
                assert_eq!(
                    types.callback_cast_preserves_identity_with(&reach, from, to),
                    types.callback_cast_preserves_identity(from, to),
                    "t{from} -> t{to}"
                );
            }
        }

        // Function types that name each other, with and without a wrapper.
        let document = MirDocument::from_programs(&hir, &programs(&[("reach.oc", REACH_SOURCE)]).1);
        let id = type_id(&document, &Type::Struct(0));
        let void = type_id(&document, &Type::Void);
        let mut table = document.types.clone();
        let first = table.len();
        let function = |params: Vec<TypeId>| Type::Function {
            params,
            result: void,
            abi: Abi::OCore,
        };
        table.push(function(vec![first + 1]));
        table.push(function(vec![first]));
        table.push(function(vec![first + 3, first]));
        table.push(function(vec![first + 2, id]));
        let cyclic =
            TypeContext::from_parts(table, document.structs.clone(), document.enums.clone())
                .unwrap();
        let reach = cyclic.transparent_integer_reach();
        assert_eq!(reach[first..], [false, false, true, true]);
        for (ty, reaches) in reach.iter().enumerate() {
            assert_eq!(*reaches, cyclic.contains_transparent_integer(ty), "t{ty}");
        }
    }

    #[test]
    fn interval_dominance_agrees_with_reachability_on_random_control_flow() {
        // `a` dominates `b` exactly when removing `a` cuts `b` off from entry.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        let mut dominated_pairs = 0usize;
        let mut unreachable_blocks = 0usize;
        for _ in 0..3000 {
            let count = 1 + random(10);
            let entry = random(count);
            let successor_lists: Vec<Vec<BlockId>> = (0..count)
                .map(|_| (0..random(3)).map(|_| random(count)).collect())
                .collect();
            let mut predecessor_lists = vec![Vec::new(); count];
            for (block, targets) in successor_lists.iter().enumerate() {
                for (position, target) in targets.iter().enumerate() {
                    if !targets[..position].contains(target) {
                        predecessor_lists[*target].push(block);
                    }
                }
            }
            let idom = immediate_dominators(entry, &successor_lists, &predecessor_lists);
            let intervals = dominator_intervals(entry, &idom);
            let reach_without = |removed: Option<BlockId>| {
                let mut seen = vec![false; count];
                let mut pending = vec![entry];
                while let Some(block) = pending.pop() {
                    if Some(block) == removed || std::mem::replace(&mut seen[block], true) {
                        continue;
                    }
                    pending.extend(&successor_lists[block]);
                }
                seen
            };
            let reachable = reach_without(None);
            for block in 0..count {
                assert_eq!(idom[block].is_some(), reachable[block]);
                unreachable_blocks += usize::from(!reachable[block]);
            }
            for dominator in 0..count {
                let cut = reach_without(Some(dominator));
                for block in 0..count {
                    let expected = reachable[dominator]
                        && reachable[block]
                        && (dominator == block || !cut[block]);
                    assert_eq!(
                        dominates(&intervals, dominator, block),
                        expected,
                        "bb{dominator} over bb{block}, entry bb{entry}: {successor_lists:?}"
                    );
                    dominated_pairs += usize::from(expected && dominator != block);
                }
            }
        }
        // The sample exercises real dominance and unreachable code.
        assert!(dominated_pairs > 5_000, "{dominated_pairs}");
        assert!(unreachable_blocks > 1_000, "{unreachable_blocks}");
    }
}
