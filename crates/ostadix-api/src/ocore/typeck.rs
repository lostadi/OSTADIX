use std::collections::{HashMap, HashSet};

use super::ast;
use super::hir::*;
use super::{Diagnostic, Span};

type TcResult<T> = Result<T, Diagnostic>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConstState {
    Unseen,
    Evaluating,
    Ready,
}

#[derive(Clone)]
struct ModuleScope {
    file: String,
    name: String,
    imports: HashMap<String, String>,
}

pub fn check(modules: &[(String, ast::SourceModule)]) -> TcResult<HirProgram> {
    Checker::new(modules).run()
}

struct Checker<'a> {
    modules: &'a [(String, ast::SourceModule)],
    scopes: Vec<ModuleScope>,
    program: HirProgram,
    struct_defs: HashMap<String, (StructId, usize, usize)>,
    enum_defs: HashMap<String, (EnumId, usize, usize)>,
    function_defs: Vec<(usize, usize)>,
    static_defs: Vec<(usize, usize)>,
    const_defs: Vec<(usize, usize)>,
    const_states: Vec<ConstState>,
}

impl<'a> Checker<'a> {
    fn new(modules: &'a [(String, ast::SourceModule)]) -> Self {
        Self {
            modules,
            scopes: Vec::new(),
            program: HirProgram {
                types: TypeContext::new(),
                functions: Vec::new(),
                statics: Vec::new(),
                consts: Vec::new(),
                symbols: HashMap::new(),
            },
            struct_defs: HashMap::new(),
            enum_defs: HashMap::new(),
            function_defs: Vec::new(),
            static_defs: Vec::new(),
            const_defs: Vec::new(),
            const_states: Vec::new(),
        }
    }

    fn run(mut self) -> TcResult<HirProgram> {
        self.build_module_scopes()?;
        self.check_item_attributes()?;
        self.collect_type_names()?;
        self.define_types()?;
        self.compute_layouts()?;
        self.collect_value_signatures()?;
        self.validate_array_layouts()?;
        self.check_constants_and_statics()?;
        self.check_function_bodies()?;
        self.validate_array_layouts()?;
        // MIR captures an array place before evaluating its index. These
        // internal pointer types do not add source conversions or capabilities.
        let arrays: Vec<_> = self
            .program
            .types
            .types
            .iter()
            .enumerate()
            .filter_map(|(ty, kind)| {
                if let Type::Array { element, .. } = kind {
                    Some((ty, *element))
                } else {
                    None
                }
            })
            .collect();
        for (array, element) in arrays {
            for pointee in [array, element] {
                self.program.types.intern(Type::Pointer {
                    mutable: false,
                    pointee,
                });
            }
        }
        Ok(self.program)
    }

    fn validate_array_layouts(&self) -> TcResult<()> {
        for (ty, kind) in self.program.types.types.iter().enumerate() {
            if matches!(kind, Type::Array { .. }) {
                self.program
                    .types
                    .checked_layout(ty)
                    .map_err(|message| self.layout_diag(ty, message))?;
            }
        }
        Ok(())
    }

    fn check_item_attributes(&self) -> TcResult<()> {
        for (file, module) in self.modules {
            for item in &module.items {
                // Every item is parsed, including otherwise ignored constants/enums.
                parse_attrs(file, item)?;
            }
        }
        Ok(())
    }

    fn build_module_scopes(&mut self) -> TcResult<()> {
        let mut seen = HashSet::new();
        for (file, module) in self.modules {
            let name = path_string(&module.name);
            if !seen.insert(name.clone()) {
                return Err(diag(
                    file,
                    module.span,
                    format!("duplicate module `{name}`"),
                ));
            }
            let mut imports = HashMap::new();
            for import in &module.uses {
                let qualified = path_string(&import.path);
                let alias = import
                    .alias
                    .clone()
                    .or_else(|| import.path.last().cloned())
                    .unwrap();
                if imports.insert(alias.clone(), qualified).is_some() {
                    return Err(diag(
                        file,
                        import.span,
                        format!("duplicate import name `{alias}`"),
                    ));
                }
            }
            self.scopes.push(ModuleScope {
                file: file.clone(),
                name,
                imports,
            });
        }
        Ok(())
    }

    fn collect_type_names(&mut self) -> TcResult<()> {
        for (module_index, (_, module)) in self.modules.iter().enumerate() {
            for (item_index, item) in module.items.iter().enumerate() {
                match &item.kind {
                    ast::ItemKind::Struct(def) => {
                        let qn = qualify(&self.scopes[module_index].name, &def.name);
                        self.ensure_name_free(&qn, module_index, item.span)?;
                        let (id, ty) = self.program.types.add_struct_placeholder(qn.clone());
                        self.program.symbols.insert(qn.clone(), Symbol::Type(ty));
                        self.struct_defs.insert(qn, (id, module_index, item_index));
                    }
                    ast::ItemKind::Enum(def) => {
                        let qn = qualify(&self.scopes[module_index].name, &def.name);
                        self.ensure_name_free(&qn, module_index, item.span)?;
                        let (id, ty) = self.program.types.add_enum_placeholder(qn.clone());
                        self.program.symbols.insert(qn.clone(), Symbol::Type(ty));
                        self.enum_defs.insert(qn, (id, module_index, item_index));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn define_types(&mut self) -> TcResult<()> {
        // Declaration-id order: map iteration order must never choose the order in
        // which field types are interned, or TypeIds differ between runs.
        let mut structs: Vec<_> = self.struct_defs.values().copied().collect();
        structs.sort_unstable_by_key(|(id, _, _)| *id);
        for (id, module_index, item_index) in structs {
            let item = &self.modules[module_index].1.items[item_index];
            let ast::ItemKind::Struct(def) = &item.kind else {
                unreachable!()
            };
            let attrs = parse_attrs(&self.scopes[module_index].file, item)?;
            let mut names = HashSet::new();
            let mut fields = Vec::new();
            for field in &def.fields {
                if !names.insert(field.name.clone()) {
                    return Err(diag(
                        &self.scopes[module_index].file,
                        field.span,
                        format!("duplicate field `{}`", field.name),
                    ));
                }
                let ty = self.resolve_type(module_index, &field.ty)?;
                fields.push(StructField {
                    name: field.name.clone(),
                    ty,
                    offset: 0,
                });
            }
            let entry = &mut self.program.types.structs[id];
            entry.fields = fields;
            entry.opaque = attrs.opaque;
            entry.packed = attrs.packed;
            entry.requested_align = attrs.align;
            entry.opaque = attrs.opaque;
            if attrs.transparent {
                if attrs.packed || attrs.align.is_some() {
                    return Err(diag(
                        &self.scopes[module_index].file,
                        item.span,
                        "@transparent cannot be combined with @packed or @align",
                    ));
                }
                if entry.fields.len() != 1 {
                    return Err(diag(
                        &self.scopes[module_index].file,
                        item.span,
                        "@transparent requires exactly one direct primitive integer field",
                    ));
                }
                let repr = entry.fields[0].ty;
                if !self.program.types.is_integer(repr) {
                    return Err(diag(
                        &self.scopes[module_index].file,
                        item.span,
                        "@transparent requires exactly one direct primitive integer field",
                    ));
                }
                self.program.types.structs[id].transparent_integer = Some(repr);
            }
        }

        let mut enums: Vec<_> = self.enum_defs.values().copied().collect();
        enums.sort_unstable_by_key(|(id, _, _)| *id);
        for (id, module_index, item_index) in enums {
            let item = &self.modules[module_index].1.items[item_index];
            let ast::ItemKind::Enum(def) = &item.kind else {
                unreachable!()
            };
            let mut names = HashSet::new();
            let mut variants = Vec::new();
            for variant in &def.variants {
                if !names.insert(variant.name.clone()) {
                    return Err(diag(
                        &self.scopes[module_index].file,
                        variant.span,
                        format!("duplicate enum variant `{}`", variant.name),
                    ));
                }
                let payload = variant
                    .payload
                    .iter()
                    .map(|ty| self.resolve_type(module_index, ty))
                    .collect::<TcResult<Vec<_>>>()?;
                variants.push(EnumVariant {
                    name: variant.name.clone(),
                    payload,
                    payload_layout: Layout { size: 0, align: 1 },
                });
            }
            self.program.types.enums[id].variants = variants;
        }
        Ok(())
    }

    fn compute_layouts(&mut self) -> TcResult<()> {
        let mut struct_state = vec![0u8; self.program.types.structs.len()];
        let mut enum_state = vec![0u8; self.program.types.enums.len()];
        for id in 0..struct_state.len() {
            self.layout_struct(id, &mut struct_state, &mut enum_state)?;
        }
        for id in 0..enum_state.len() {
            self.layout_enum(id, &mut struct_state, &mut enum_state)?;
        }
        Ok(())
    }

    fn layout_type(
        &mut self,
        ty: TypeId,
        struct_state: &mut [u8],
        enum_state: &mut [u8],
    ) -> TcResult<Layout> {
        match self.program.types.types[ty].clone() {
            Type::Struct(id) => {
                self.layout_struct(id, struct_state, enum_state)?;
                Ok(self.program.types.structs[id].layout)
            }
            Type::Enum(id) => {
                self.layout_enum(id, struct_state, enum_state)?;
                Ok(self.program.types.enums[id].layout)
            }
            Type::Array { element, len } => {
                let element = self.layout_type(element, struct_state, enum_state)?;
                let size = element
                    .size
                    .checked_mul(len)
                    .ok_or_else(|| self.layout_diag(ty, "array layout overflows u64"))?;
                Ok(Layout {
                    size,
                    align: element.align,
                })
            }
            _ => Ok(self.program.types.layout(ty)),
        }
    }

    fn layout_struct(
        &mut self,
        id: StructId,
        struct_state: &mut [u8],
        enum_state: &mut [u8],
    ) -> TcResult<()> {
        if struct_state[id] == 2 {
            return Ok(());
        }
        if struct_state[id] == 1 {
            return Err(self.layout_diag(
                self.program.types.interned_type_for_struct(id).unwrap_or(0),
                "recursive type has infinite size; use a pointer",
            ));
        }
        struct_state[id] = 1;
        let packed = self.program.types.structs[id].packed;
        let requested_align = self.program.types.structs[id].requested_align;
        let field_types: Vec<_> = self.program.types.structs[id]
            .fields
            .iter()
            .map(|f| f.ty)
            .collect();
        let mut offset = 0u64;
        let mut max_align = 1u64;
        let mut offsets = Vec::with_capacity(field_types.len());
        for ty in field_types {
            let layout = self.layout_type(ty, struct_state, enum_state)?;
            let field_align = if packed { 1 } else { layout.align };
            offset = checked_layout_align(offset, field_align)
                .ok_or_else(|| self.layout_diag(ty, "struct layout overflows u64"))?;
            offsets.push(offset);
            offset = offset
                .checked_add(layout.size)
                .ok_or_else(|| self.layout_diag(ty, "struct layout overflows u64"))?;
            max_align = max_align.max(field_align);
        }
        if let Some(align) = requested_align {
            max_align = max_align.max(align);
        }
        for (field, offset) in self.program.types.structs[id]
            .fields
            .iter_mut()
            .zip(offsets)
        {
            field.offset = offset;
        }
        let size = checked_layout_align(offset, max_align).ok_or_else(|| {
            self.layout_diag(
                self.program.types.interned_type_for_struct(id).unwrap_or(0),
                "struct layout overflows u64",
            )
        })?;
        self.program.types.structs[id].layout = Layout {
            size,
            align: max_align,
        };
        struct_state[id] = 2;
        Ok(())
    }

    fn layout_enum(
        &mut self,
        id: EnumId,
        struct_state: &mut [u8],
        enum_state: &mut [u8],
    ) -> TcResult<()> {
        if enum_state[id] == 2 {
            return Ok(());
        }
        if enum_state[id] == 1 {
            let name = self.program.types.enums[id].name.clone();
            return Err(diag(
                "<type>",
                Span::default(),
                format!("recursive enum `{name}` has infinite size"),
            ));
        }
        enum_state[id] = 1;
        let count = self.program.types.enums[id].variants.len();
        let tag_size = if count <= 256 {
            1
        } else if count <= 65_536 {
            2
        } else {
            4
        };
        let payloads: Vec<Vec<TypeId>> = self.program.types.enums[id]
            .variants
            .iter()
            .map(|v| v.payload.clone())
            .collect();
        let mut layouts = Vec::new();
        let mut max_payload_size = 0u64;
        let mut max_payload_align = 1u64;
        let enum_ty = self.type_for_enum(id);
        for payload in payloads {
            let mut offset = 0u64;
            let mut align = 1u64;
            for ty in payload {
                let layout = self.layout_type(ty, struct_state, enum_state)?;
                offset = checked_layout_align(offset, layout.align)
                    .and_then(|offset| offset.checked_add(layout.size))
                    .ok_or_else(|| self.layout_diag(enum_ty, "enum layout overflows u64"))?;
                align = align.max(layout.align);
            }
            let layout = Layout {
                size: checked_layout_align(offset, align)
                    .ok_or_else(|| self.layout_diag(enum_ty, "enum layout overflows u64"))?,
                align,
            };
            max_payload_size = max_payload_size.max(layout.size);
            max_payload_align = max_payload_align.max(layout.align);
            layouts.push(layout);
        }
        let payload_offset = checked_layout_align(tag_size, max_payload_align)
            .ok_or_else(|| self.layout_diag(enum_ty, "enum layout overflows u64"))?;
        let overall_align = max_payload_align.max(tag_size);
        let overall_size = payload_offset
            .checked_add(max_payload_size)
            .and_then(|size| checked_layout_align(size, overall_align))
            .ok_or_else(|| self.layout_diag(enum_ty, "enum layout overflows u64"))?;
        for (variant, layout) in self.program.types.enums[id]
            .variants
            .iter_mut()
            .zip(layouts)
        {
            variant.payload_layout = layout;
        }
        let entry = &mut self.program.types.enums[id];
        entry.tag_size = tag_size;
        entry.payload_offset = payload_offset;
        entry.layout = Layout {
            size: overall_size,
            align: overall_align,
        };
        enum_state[id] = 2;
        Ok(())
    }

    fn collect_value_signatures(&mut self) -> TcResult<()> {
        for (module_index, (_, module)) in self.modules.iter().enumerate() {
            for (item_index, item) in module.items.iter().enumerate() {
                match &item.kind {
                    ast::ItemKind::Function(def) => {
                        let qn = qualify(&self.scopes[module_index].name, &def.name);
                        self.ensure_name_free(&qn, module_index, item.span)?;
                        let attrs = parse_attrs(&self.scopes[module_index].file, item)?;
                        let mut abi = def.abi;
                        if attrs.interrupt {
                            abi = ast::Abi::Interrupt;
                        }
                        let mut locals = Vec::new();
                        let mut params = Vec::new();
                        for param in &def.params {
                            let ty = self.resolve_type(module_index, &param.ty)?;
                            let id = locals.len();
                            locals.push(HirLocal {
                                name: param.name.clone(),
                                ty,
                                mutable: false,
                                parameter: true,
                                span: param.span,
                            });
                            params.push(id);
                        }
                        let result = self.resolve_type(module_index, &def.return_type)?;
                        let param_types =
                            params.iter().map(|id| locals[*id].ty).collect::<Vec<_>>();
                        validate_function_attrs(
                            &self.scopes[module_index].file,
                            item.span,
                            &attrs,
                            FunctionAttrContext {
                                abi: &abi,
                                params: &param_types,
                                result,
                                unsafe_: def.unsafe_,
                            },
                            &self.program.types,
                        )?;
                        let symbol = item_symbol(
                            &self.scopes[module_index].name,
                            &def.name,
                            &attrs,
                            def.body.is_none(),
                        );
                        let id = self.program.functions.len();
                        self.program.functions.push(HirFunction {
                            qualified_name: qn.clone(),
                            symbol,
                            attrs,
                            public: item.public,
                            unsafe_: def.unsafe_,
                            abi,
                            params,
                            result,
                            locals,
                            body: None,
                            span: item.span,
                        });
                        self.program.symbols.insert(qn, Symbol::Function(id));
                        self.function_defs.push((module_index, item_index));
                    }
                    ast::ItemKind::Static(def) => {
                        let qn = qualify(&self.scopes[module_index].name, &def.name);
                        self.ensure_name_free(&qn, module_index, item.span)?;
                        let attrs = parse_attrs(&self.scopes[module_index].file, item)?;
                        if def.mutable
                            && attrs
                                .link_section
                                .as_deref()
                                .is_some_and(|s| s.starts_with(".text"))
                            && !attrs.unsafe_linkage
                        {
                            return Err(diag(
                                &self.scopes[module_index].file,
                                item.span,
                                "writable static in executable section requires @unsafe_linkage",
                            ));
                        }
                        let ty = self.resolve_type(module_index, &def.ty)?;
                        let symbol =
                            item_symbol(&self.scopes[module_index].name, &def.name, &attrs, false);
                        let id = self.program.statics.len();
                        self.program.statics.push(HirStatic {
                            qualified_name: qn.clone(),
                            symbol,
                            attrs,
                            public: item.public,
                            mutable: def.mutable,
                            ty,
                            init: HirConstValue::Unevaluated,
                            span: item.span,
                        });
                        self.program.symbols.insert(qn, Symbol::Static(id));
                        self.static_defs.push((module_index, item_index));
                    }
                    ast::ItemKind::Const(def) => {
                        let qn = qualify(&self.scopes[module_index].name, &def.name);
                        self.ensure_name_free(&qn, module_index, item.span)?;
                        let ty = self.resolve_type(module_index, &def.ty)?;
                        let id = self.program.consts.len();
                        self.program.consts.push(HirConst {
                            qualified_name: qn.clone(),
                            ty,
                            value: HirConstValue::Unevaluated,
                            span: item.span,
                        });
                        self.program.symbols.insert(qn, Symbol::Const(id));
                        self.const_defs.push((module_index, item_index));
                        self.const_states.push(ConstState::Unseen);
                    }
                    ast::ItemKind::Struct(_) | ast::ItemKind::Enum(_) => {}
                }
            }
        }
        Ok(())
    }

    fn check_constants_and_statics(&mut self) -> TcResult<()> {
        for id in 0..self.const_defs.len() {
            self.resolve_const(id)?;
        }
        let static_defs = self.static_defs.clone();
        for (id, (module_index, item_index)) in static_defs.into_iter().enumerate() {
            let item = &self.modules[module_index].1.items[item_index];
            let ast::ItemKind::Static(def) = &item.kind else {
                unreachable!()
            };
            let value = self.const_value(module_index, &def.init, self.program.statics[id].ty)?;
            self.program.statics[id].init = value;
        }
        Ok(())
    }

    fn resolve_const(&mut self, id: ConstId) -> TcResult<HirConstValue> {
        let (module_index, item_index) = self.const_defs[id];
        match self.const_states[id] {
            ConstState::Ready => return Ok(self.program.consts[id].value.clone()),
            ConstState::Evaluating => {
                return Err(diag(
                    &self.scopes[module_index].file,
                    self.program.consts[id].span,
                    format!(
                        "constant initialization cycle involving `{}`",
                        self.program.consts[id].qualified_name
                    ),
                ))
            }
            ConstState::Unseen => {}
        }
        self.const_states[id] = ConstState::Evaluating;
        let ast::ItemKind::Const(def) = &self.modules[module_index].1.items[item_index].kind else {
            unreachable!()
        };
        let expression = def.init.clone();
        let value = self.const_value(module_index, &expression, self.program.consts[id].ty)?;
        self.program.consts[id].value = value.clone();
        self.const_states[id] = ConstState::Ready;
        Ok(value)
    }

    fn check_function_bodies(&mut self) -> TcResult<()> {
        let defs = self.function_defs.clone();
        for (function_id, (module_index, item_index)) in defs.into_iter().enumerate() {
            let item = &self.modules[module_index].1.items[item_index];
            let ast::ItemKind::Function(def) = &item.kind else {
                unreachable!()
            };
            let Some(body) = &def.body else { continue };
            let mut function = self.program.functions[function_id].clone();
            let mut body_checker = BodyChecker::new(
                &mut self.program,
                &self.scopes[module_index],
                function_id,
                &mut function.locals,
                function.result,
                function.unsafe_,
            );
            let hir_body = body_checker.check_block(body)?;
            let result_ty = self.program.types.types[function.result].clone();
            let never_ty = self.program.types.primitive("never").unwrap();
            let terminates = block_terminates(&hir_body, never_ty);
            if !matches!(result_ty, Type::Void | Type::Never) && !terminates {
                return Err(diag(
                    &self.scopes[module_index].file,
                    body.span,
                    format!(
                        "function `{}` may fall through without returning `{}`",
                        function.qualified_name,
                        self.program.types.name(function.result)
                    ),
                ));
            }
            if matches!(result_ty, Type::Never) && !terminates {
                return Err(diag(
                    &self.scopes[module_index].file,
                    body.span,
                    "function returning `never` must not fall through",
                ));
            }
            function.body = Some(hir_body);
            self.program.functions[function_id] = function;
        }
        Ok(())
    }

    fn const_value(
        &mut self,
        module_index: usize,
        expr: &ast::Expr,
        expected: TypeId,
    ) -> TcResult<HirConstValue> {
        let file = self.scopes[module_index].file.clone();
        let positive_integer_limit = |ty: &Type| match ty {
            Type::Int { bits: 64, .. } | Type::Usize | Type::Isize => Some(u64::MAX),
            Type::Int {
                signed: false,
                bits,
            } => Some((1u64 << bits) - 1),
            Type::Int { signed: true, bits } => Some((1u64 << (bits - 1)) - 1),
            _ => None,
        };
        let expected_type = self.program.types.types[expected].clone();
        match (&expr.kind, &expected_type) {
            (ast::ExprKind::Integer(v), ty) if is_integer_type(ty) => {
                if *v > positive_integer_limit(ty).unwrap() {
                    return Err(diag(
                        &file,
                        expr.span,
                        format!(
                            "literal `{v}` does not fit `{}`",
                            self.program.types.name(expected)
                        ),
                    ));
                }
                Ok(HirConstValue::Integer(*v))
            }
            (
                ast::ExprKind::Unary {
                    op: ast::UnaryOp::Neg,
                    operand,
                },
                ty,
            ) if is_integer_type(ty) => {
                let ast::ExprKind::Integer(magnitude) = operand.kind else {
                    return Err(diag(
                        &file,
                        expr.span,
                        "constant unary `-` requires an integer literal",
                    ));
                };
                let limit = match ty {
                    Type::Int { signed: true, bits } => 1u64 << (bits - 1),
                    Type::Isize => 1u64 << 63,
                    _ => positive_integer_limit(ty).unwrap(),
                };
                if magnitude > limit {
                    return Err(diag(
                        &file,
                        expr.span,
                        format!(
                            "negative integer literal does not fit `{}`",
                            self.program.types.name(expected)
                        ),
                    ));
                }
                // HIR integer constants carry the full 64-bit two's-complement
                // pattern. Loads/casts normalize to their declared type; data
                // emission writes only the declared width's low bits.
                Ok(HirConstValue::Integer(magnitude.wrapping_neg()))
            }
            (
                ast::ExprKind::Byte(v),
                Type::Int {
                    signed: false,
                    bits: 8,
                },
            ) => Ok(HirConstValue::Integer(*v as u64)),
            (ast::ExprKind::Bool(v), Type::Bool) => Ok(HirConstValue::Bool(*v)),
            (ast::ExprKind::ByteString(v), Type::Array { element, len })
                if matches!(
                    self.program.types.types[*element],
                    Type::Int {
                        signed: false,
                        bits: 8
                    }
                ) && *len == v.len() as u64 =>
            {
                Ok(HirConstValue::Bytes(v.clone()))
            }
            (ast::ExprKind::Array(values), Type::Array { element, len })
                if *len == values.len() as u64 =>
            {
                Ok(HirConstValue::Array(
                    values
                        .iter()
                        .map(|v| self.const_value(module_index, v, *element))
                        .collect::<TcResult<Vec<_>>>()?,
                ))
            }
            (
                ast::ExprKind::ArrayRepeat { value, len },
                Type::Array {
                    element,
                    len: expected_len,
                },
            ) if len == expected_len => Ok(HirConstValue::Repeat(
                Box::new(self.const_value(module_index, value, *element)?),
                *len,
            )),
            (ast::ExprKind::Struct { path, fields }, Type::Struct(id)) => {
                check_struct_owner(
                    &self.program.types,
                    *id,
                    &self.scopes[module_index],
                    expr.span,
                )?;
                let qn = self.resolve_path(module_index, path);
                let expected_name = &self.program.types.structs[*id].name;
                if &qn != expected_name {
                    return Err(diag(
                        &file,
                        expr.span,
                        format!("expected `{expected_name}`, found `{qn}`"),
                    ));
                }
                let values =
                    self.order_const_struct_fields(module_index, *id, fields, expr.span)?;
                Ok(HirConstValue::Struct(*id, values))
            }
            (ast::ExprKind::Path(path), _) => {
                let qn = self.resolve_path(module_index, path);
                if let Some(Symbol::Function(id)) = self.program.symbols.get(&qn) {
                    let function = &self.program.functions[*id];
                    let Type::Function {
                        params,
                        result,
                        abi,
                    } = &self.program.types.types[expected]
                    else {
                        return Err(diag(
                            &file,
                            expr.span,
                            "function address requires a function-pointer constant type",
                        ));
                    };
                    if *abi != function.abi
                        || *result != function.result
                        || *params
                            != function
                                .params
                                .iter()
                                .map(|p| function.locals[*p].ty)
                                .collect::<Vec<_>>()
                    {
                        return Err(diag(
                            &file,
                            expr.span,
                            "function-pointer constant signature or ABI mismatch",
                        ));
                    }
                    Ok(HirConstValue::Function(*id))
                } else if let Some(Symbol::Const(id)) = self.program.symbols.get(&qn).copied() {
                    if self.program.consts[id].ty != expected {
                        return Err(diag(&file, expr.span, "constant type mismatch"));
                    }
                    self.resolve_const(id)
                } else if let Some((enum_id, variant)) = self.resolve_enum_variant(&qn) {
                    if expected != self.type_for_enum(enum_id)
                        || !self.program.types.enums[enum_id].variants[variant]
                            .payload
                            .is_empty()
                    {
                        return Err(diag(
                            &file,
                            expr.span,
                            "enum constant does not match expected type",
                        ));
                    }
                    Ok(HirConstValue::Enum(enum_id, variant, Vec::new()))
                } else {
                    Err(diag(
                        &file,
                        expr.span,
                        "initializer is not a compile-time constant",
                    ))
                }
            }
            _ => Err(diag(
                &file,
                expr.span,
                format!(
                    "initializer is not a `{}` compile-time constant",
                    self.program.types.name(expected)
                ),
            )),
        }
    }

    fn order_const_struct_fields(
        &mut self,
        module_index: usize,
        struct_id: StructId,
        fields: &[(String, ast::Expr)],
        span: Span,
    ) -> TcResult<Vec<HirConstValue>> {
        let def = self.program.types.structs[struct_id].clone();
        if fields.len() != def.fields.len() {
            return Err(diag(
                &self.scopes[module_index].file,
                span,
                format!("initializer for `{}` must specify every field", def.name),
            ));
        }
        let mut result = Vec::new();
        for field in &def.fields {
            let Some((_, value)) = fields.iter().find(|(name, _)| name == &field.name) else {
                return Err(diag(
                    &self.scopes[module_index].file,
                    span,
                    format!("missing field `{}`", field.name),
                ));
            };
            result.push(self.const_value(module_index, value, field.ty)?);
        }
        Ok(result)
    }

    fn resolve_type(&mut self, module_index: usize, ty: &ast::TypeExpr) -> TcResult<TypeId> {
        let resolved = match &ty.kind {
            ast::TypeExprKind::Named(path) => {
                if path.len() == 1 {
                    if let Some(id) = self.program.types.primitive(&path[0]) {
                        return Ok(id);
                    }
                }
                let qn = self.resolve_path(module_index, path);
                match self.program.symbols.get(&qn) {
                    Some(Symbol::Type(id)) => *id,
                    _ => {
                        return Err(diag(
                            &self.scopes[module_index].file,
                            ty.span,
                            format!("unknown type `{qn}`"),
                        ))
                    }
                }
            }
            ast::TypeExprKind::Pointer { mutable, pointee } => {
                let pointee = self.resolve_type(module_index, pointee)?;
                self.program.types.intern(Type::Pointer {
                    mutable: *mutable,
                    pointee,
                })
            }
            ast::TypeExprKind::Array { element, len } => {
                let element = self.resolve_type(module_index, element)?;
                self.program
                    .types
                    .intern(Type::Array { element, len: *len })
            }
            ast::TypeExprKind::FnPointer {
                abi,
                params,
                result,
            } => {
                let params = params
                    .iter()
                    .map(|p| self.resolve_type(module_index, p))
                    .collect::<TcResult<Vec<_>>>()?;
                let result = self.resolve_type(module_index, result)?;
                validate_wrapper_abi(
                    &self.program.types,
                    *abi,
                    &params,
                    result,
                    &self.scopes[module_index].file,
                    ty.span,
                )?;
                self.program.types.intern(Type::Function {
                    params,
                    result,
                    abi: *abi,
                })
            }
        };
        Ok(resolved)
    }

    fn resolve_path(&self, module_index: usize, path: &[String]) -> String {
        let scope = &self.scopes[module_index];
        if path.len() == 1 {
            if let Some(import) = scope.imports.get(&path[0]) {
                return import.clone();
            }
            qualify(&scope.name, &path[0])
        } else if let Some(import) = scope.imports.get(&path[0]) {
            format!("{}::{}", import, path[1..].join("::"))
        } else {
            let absolute = path_string(path);
            if path_is_known(&self.program, &absolute) {
                absolute
            } else {
                qualify(&scope.name, &absolute)
            }
        }
    }

    fn resolve_enum_variant(&self, qualified: &str) -> Option<(EnumId, usize)> {
        let (type_name, variant_name) = qualified.rsplit_once("::")?;
        let Symbol::Type(ty) = self.program.symbols.get(type_name)? else {
            return None;
        };
        let Type::Enum(id) = self.program.types.types[*ty] else {
            return None;
        };
        let variant = self.program.types.enums[id]
            .variants
            .iter()
            .position(|v| v.name == variant_name)?;
        Some((id, variant))
    }

    fn type_for_enum(&self, enum_id: EnumId) -> TypeId {
        self.program
            .types
            .types
            .iter()
            .position(|t| *t == Type::Enum(enum_id))
            .unwrap()
    }

    fn ensure_name_free(&self, qn: &str, module_index: usize, span: Span) -> TcResult<()> {
        if self.program.symbols.contains_key(qn) {
            Err(diag(
                &self.scopes[module_index].file,
                span,
                format!("duplicate item `{qn}`"),
            ))
        } else {
            Ok(())
        }
    }

    fn layout_diag(&self, ty: TypeId, message: &str) -> Diagnostic {
        diag(
            "<type>",
            Span::default(),
            format!("{}: {message}", self.program.types.name(ty)),
        )
    }
}

fn checked_layout_align(value: u64, align: u64) -> Option<u64> {
    value
        .checked_add(align - 1)
        .map(|value| value & !(align - 1))
}

// Private helper used only during recursive layout. Kept here rather than in
// the public TypeContext API because placeholder lookup is a checker concern.
trait TypeContextLookup {
    fn interned_type_for_struct(&self, id: StructId) -> Option<TypeId>;
}

impl TypeContextLookup for TypeContext {
    fn interned_type_for_struct(&self, id: StructId) -> Option<TypeId> {
        self.types.iter().position(|t| *t == Type::Struct(id))
    }
}

struct BodyChecker<'a> {
    program: &'a mut HirProgram,
    scope: &'a ModuleScope,
    locals: &'a mut Vec<HirLocal>,
    scopes: Vec<HashMap<String, LocalId>>,
    return_type: TypeId,
    unsafe_depth: usize,
    loop_depth: usize,
}

impl<'a> BodyChecker<'a> {
    fn new(
        program: &'a mut HirProgram,
        scope: &'a ModuleScope,
        _function_id: FunctionId,
        locals: &'a mut Vec<HirLocal>,
        return_type: TypeId,
        unsafe_function: bool,
    ) -> Self {
        let params = locals
            .iter()
            .enumerate()
            .map(|(id, local)| (local.name.clone(), id))
            .collect();
        Self {
            program,
            scope,
            locals,
            scopes: vec![params],
            return_type,
            unsafe_depth: usize::from(unsafe_function),
            loop_depth: 0,
        }
    }

    fn check_block(&mut self, block: &ast::Block) -> TcResult<HirBlock> {
        self.scopes.push(HashMap::new());
        let result = (|| {
            let mut stmts = Vec::new();
            for stmt in &block.stmts {
                stmts.push(self.check_stmt(stmt)?);
            }
            Ok(HirBlock {
                stmts,
                span: block.span,
            })
        })();
        self.scopes.pop();
        result
    }

    fn check_stmt(&mut self, stmt: &ast::Stmt) -> TcResult<HirStmt> {
        let kind = match &stmt.kind {
            ast::StmtKind::Let {
                mutable,
                name,
                ty,
                init,
            } => {
                if self.scopes.last().unwrap().contains_key(name) {
                    return Err(self.error(stmt.span, format!("duplicate local `{name}`")));
                }
                let declared = ty.as_ref().map(|ty| self.resolve_type(ty)).transpose()?;
                let init = self.check_expr(init, declared)?;
                let local_ty = declared.unwrap_or(init.ty);
                self.expect_assignable(init.ty, local_ty, init.span)?;
                let id = self.locals.len();
                self.locals.push(HirLocal {
                    name: name.clone(),
                    ty: local_ty,
                    mutable: *mutable,
                    parameter: false,
                    span: stmt.span,
                });
                self.scopes.last_mut().unwrap().insert(name.clone(), id);
                HirStmtKind::Let { local: id, init }
            }
            ast::StmtKind::Expr(expr) => HirStmtKind::Expr(self.check_expr(expr, None)?),
            ast::StmtKind::If {
                condition,
                then_block,
                else_block,
            } => {
                let bool_ty = self.program.types.primitive("bool").unwrap();
                let condition = self.check_expr(condition, Some(bool_ty))?;
                self.expect_assignable(condition.ty, bool_ty, condition.span)?;
                HirStmtKind::If {
                    condition,
                    then_block: self.check_block(then_block)?,
                    else_block: else_block
                        .as_ref()
                        .map(|b| self.check_block(b))
                        .transpose()?,
                }
            }
            ast::StmtKind::While { condition, body } => {
                let bool_ty = self.program.types.primitive("bool").unwrap();
                let condition = self.check_expr(condition, Some(bool_ty))?;
                self.expect_assignable(condition.ty, bool_ty, condition.span)?;
                self.loop_depth += 1;
                let body = self.check_block(body);
                self.loop_depth -= 1;
                HirStmtKind::While {
                    condition,
                    body: body?,
                }
            }
            ast::StmtKind::Loop(body) => {
                self.loop_depth += 1;
                let body = self.check_block(body);
                self.loop_depth -= 1;
                HirStmtKind::Loop(body?)
            }
            ast::StmtKind::Unsafe(body) => {
                self.unsafe_depth += 1;
                let body = self.check_block(body);
                self.unsafe_depth -= 1;
                HirStmtKind::Unsafe(body?)
            }
            ast::StmtKind::Return(value) => {
                let value = value
                    .as_ref()
                    .map(|v| self.check_expr(v, Some(self.return_type)))
                    .transpose()?;
                let void = self.program.types.primitive("void").unwrap();
                match &value {
                    Some(value) => {
                        self.expect_assignable(value.ty, self.return_type, value.span)?
                    }
                    None if self.return_type != void => {
                        return Err(self.error(
                            stmt.span,
                            format!(
                                "return value of type `{}` required",
                                self.program.types.name(self.return_type)
                            ),
                        ))
                    }
                    None => {}
                }
                HirStmtKind::Return(value)
            }
            ast::StmtKind::Break => {
                if self.loop_depth == 0 {
                    return Err(self.error(stmt.span, "`break` outside a loop"));
                }
                HirStmtKind::Break
            }
            ast::StmtKind::Continue => {
                if self.loop_depth == 0 {
                    return Err(self.error(stmt.span, "`continue` outside a loop"));
                }
                HirStmtKind::Continue
            }
        };
        Ok(HirStmt {
            kind,
            span: stmt.span,
        })
    }

    fn check_expr(&mut self, expr: &ast::Expr, expected: Option<TypeId>) -> TcResult<HirExpr> {
        let (kind, ty) = match &expr.kind {
            ast::ExprKind::Integer(value) => {
                let ty = expected
                    .filter(|ty| self.program.types.is_integer(*ty))
                    .unwrap_or_else(|| self.program.types.primitive("u64").unwrap());
                self.ensure_integer_fits(*value, ty, expr.span)?;
                (HirExprKind::Constant(HirConstValue::Integer(*value)), ty)
            }
            ast::ExprKind::Byte(value) => (
                HirExprKind::Constant(HirConstValue::Integer(*value as u64)),
                self.program.types.primitive("u8").unwrap(),
            ),
            ast::ExprKind::Bool(value) => (
                HirExprKind::Constant(HirConstValue::Bool(*value)),
                self.program.types.primitive("bool").unwrap(),
            ),
            ast::ExprKind::String(_) => {
                return Err(self.error(
                    expr.span,
                    "runtime strings are not implicit in freestanding O-core; use a byte string",
                ))
            }
            ast::ExprKind::ByteString(bytes) => {
                let u8_ty = self.program.types.primitive("u8").unwrap();
                let ty = self.program.types.intern(Type::Array {
                    element: u8_ty,
                    len: bytes.len() as u64,
                });
                (
                    HirExprKind::Constant(HirConstValue::Bytes(bytes.clone())),
                    ty,
                )
            }
            ast::ExprKind::Path(path) => return self.check_path(expr.span, path),
            ast::ExprKind::Array(values) => {
                let expected_element = expected.and_then(|ty| match self.program.types.types[ty] {
                    Type::Array { element, len } if len == values.len() as u64 => Some(element),
                    _ => None,
                });
                let mut checked = Vec::new();
                let mut element_ty = expected_element;
                for value in values {
                    let value = self.check_expr(value, element_ty)?;
                    if let Some(ty) = element_ty {
                        self.expect_assignable(value.ty, ty, value.span)?;
                    } else {
                        element_ty = Some(value.ty);
                    }
                    checked.push(value);
                }
                let element = element_ty
                    .ok_or_else(|| self.error(expr.span, "cannot infer type of empty array"))?;
                let ty = self.program.types.intern(Type::Array {
                    element,
                    len: checked.len() as u64,
                });
                (HirExprKind::Array(checked), ty)
            }
            ast::ExprKind::ArrayRepeat { value, len } => {
                let expected_element = expected.and_then(|ty| match self.program.types.types[ty] {
                    Type::Array {
                        element,
                        len: expected_len,
                    } if expected_len == *len => Some(element),
                    _ => None,
                });
                let value = self.check_expr(value, expected_element)?;
                if let Some(element) = expected_element {
                    self.expect_assignable(value.ty, element, value.span)?;
                }
                let ty = self.program.types.intern(Type::Array {
                    element: expected_element.unwrap_or(value.ty),
                    len: *len,
                });
                (
                    HirExprKind::ArrayRepeat {
                        value: Box::new(value),
                        len: *len,
                    },
                    ty,
                )
            }
            ast::ExprKind::Struct { path, fields } => {
                let qn = self.resolve_path(path);
                let Some(Symbol::Type(ty)) = self.program.symbols.get(&qn).copied() else {
                    return Err(self.error(expr.span, format!("unknown struct `{qn}`")));
                };
                let Type::Struct(struct_id) = self.program.types.types[ty] else {
                    return Err(self.error(expr.span, format!("`{qn}` is not a struct")));
                };
                check_struct_owner(&self.program.types, struct_id, self.scope, expr.span)?;
                let def = self.program.types.structs[struct_id].clone();
                if fields.len() != def.fields.len() {
                    return Err(
                        self.error(expr.span, "struct initializer must specify every field")
                    );
                }
                let mut ordered = Vec::new();
                let mut seen = HashSet::new();
                for (name, value) in fields {
                    let Some((index, field)) = def
                        .fields
                        .iter()
                        .enumerate()
                        .find(|(_, field)| field.name == *name)
                    else {
                        return Err(self.error(expr.span, format!("unknown field `{name}`")));
                    };
                    if !seen.insert(index) {
                        return Err(self.error(expr.span, format!("duplicate field `{name}`")));
                    }
                    let value = self.check_expr(value, Some(field.ty))?;
                    self.expect_assignable(value.ty, field.ty, value.span)?;
                    ordered.push((index, value));
                }
                (
                    HirExprKind::Struct {
                        struct_id,
                        fields: ordered,
                    },
                    ty,
                )
            }
            ast::ExprKind::Unary { op, operand } => {
                let operand_expected = if matches!(op, ast::UnaryOp::Neg | ast::UnaryOp::BitNot) {
                    expected.filter(|ty| self.program.types.is_integer(*ty))
                } else {
                    None
                };
                let signed_literal = if *op == ast::UnaryOp::Neg {
                    match (&operand.kind, operand_expected) {
                        (ast::ExprKind::Integer(value), Some(ty)) => {
                            let bits = match self.program.types.types[ty] {
                                Type::Int { signed: true, bits } => Some(bits),
                                Type::Isize => Some(64),
                                _ => None,
                            };
                            if let Some(bits) = bits {
                                if *value > (1u64 << (bits - 1)) {
                                    return Err(self.error(expr.span, "negative integer literal does not fit its expected signed type"));
                                }
                                Some(HirExpr {
                                    kind: HirExprKind::Constant(HirConstValue::Integer(*value)),
                                    ty,
                                    span: operand.span,
                                })
                            } else {
                                None
                            }
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let operand = if let Some(literal) = signed_literal {
                    literal
                } else {
                    self.check_expr(operand, operand_expected)?
                };
                let ty = match op {
                    ast::UnaryOp::Neg => {
                        if !self.program.types.is_integer(operand.ty) {
                            return Err(self.error(expr.span, "unary `-` requires an integer"));
                        }
                        operand.ty
                    }
                    ast::UnaryOp::Not => {
                        let bool_ty = self.program.types.primitive("bool").unwrap();
                        self.expect_assignable(operand.ty, bool_ty, operand.span)?;
                        bool_ty
                    }
                    ast::UnaryOp::BitNot => {
                        if !self.program.types.is_integer(operand.ty) {
                            return Err(self.error(expr.span, "unary `~` requires an integer"));
                        }
                        operand.ty
                    }
                    ast::UnaryOp::Deref => {
                        self.require_unsafe(expr.span, "raw pointer dereference")?;
                        match self.program.types.types[operand.ty] {
                            Type::Pointer { pointee, .. } => pointee,
                            _ => {
                                return Err(self.error(expr.span, "cannot dereference non-pointer"))
                            }
                        }
                    }
                    ast::UnaryOp::AddressOf { mutable } => {
                        self.ensure_place(&operand, *mutable)?;
                        self.program.types.intern(Type::Pointer {
                            mutable: *mutable,
                            pointee: operand.ty,
                        })
                    }
                };
                (
                    HirExprKind::Unary {
                        op: *op,
                        operand: Box::new(operand),
                    },
                    ty,
                )
            }
            ast::ExprKind::Binary { op, lhs, rhs } => {
                let comparison_or_logic = matches!(
                    op,
                    ast::BinaryOp::LogicalAnd
                        | ast::BinaryOp::LogicalOr
                        | ast::BinaryOp::Eq
                        | ast::BinaryOp::NotEq
                        | ast::BinaryOp::Less
                        | ast::BinaryOp::LessEq
                        | ast::BinaryOp::Greater
                        | ast::BinaryOp::GreaterEq
                );
                let lhs =
                    self.check_expr(lhs, (!comparison_or_logic).then_some(expected).flatten())?;
                let rhs_expected =
                    if matches!(self.program.types.types[lhs.ty], Type::Pointer { .. })
                        && matches!(op, ast::BinaryOp::Add | ast::BinaryOp::Sub)
                    {
                        Some(self.program.types.primitive("usize").unwrap())
                    } else if matches!(op, ast::BinaryOp::ShiftLeft | ast::BinaryOp::ShiftRight) {
                        // A shift count is an independent integer quantity. The x86-64
                        // backend consumes its low byte (`cl`), so it need not have the
                        // same width or signedness as the value being shifted.
                        Some(self.program.types.primitive("usize").unwrap())
                    } else {
                        Some(lhs.ty)
                    };
                let rhs = self.check_expr(rhs, rhs_expected)?;
                let bool_ty = self.program.types.primitive("bool").unwrap();
                let result_ty = match op {
                    ast::BinaryOp::LogicalAnd | ast::BinaryOp::LogicalOr => {
                        self.expect_assignable(lhs.ty, bool_ty, lhs.span)?;
                        self.expect_assignable(rhs.ty, bool_ty, rhs.span)?;
                        bool_ty
                    }
                    ast::BinaryOp::Eq
                    | ast::BinaryOp::NotEq
                    | ast::BinaryOp::Less
                    | ast::BinaryOp::LessEq
                    | ast::BinaryOp::Greater
                    | ast::BinaryOp::GreaterEq => {
                        self.expect_assignable(rhs.ty, lhs.ty, rhs.span)?;
                        if self.program.types.is_float(lhs.ty)
                            || self.program.types.is_float(rhs.ty)
                        {
                            return Err(self.error(
                                expr.span,
                                "floating-point comparison code generation is not implemented",
                            ));
                        }
                        if !self.program.types.is_scalar(lhs.ty) {
                            return Err(
                                self.error(expr.span, "comparison requires scalar operands")
                            );
                        }
                        bool_ty
                    }
                    ast::BinaryOp::ShiftLeft | ast::BinaryOp::ShiftRight => {
                        if !self.program.types.is_integer(lhs.ty) {
                            return Err(self.error(lhs.span, "shifted value must be an integer"));
                        }
                        if !self.program.types.is_integer(rhs.ty) {
                            return Err(self.error(rhs.span, "shift count must be an integer"));
                        }
                        lhs.ty
                    }
                    _ => {
                        if matches!(self.program.types.types[lhs.ty], Type::Pointer { .. })
                            && matches!(op, ast::BinaryOp::Add | ast::BinaryOp::Sub)
                            && self.program.types.is_integer(rhs.ty)
                        {
                            self.require_unsafe(expr.span, "raw pointer arithmetic")?;
                            lhs.ty
                        } else {
                            self.expect_assignable(rhs.ty, lhs.ty, rhs.span)?;
                            if !self.program.types.is_integer(lhs.ty) {
                                return Err(
                                    self.error(expr.span, "operator requires integer operands")
                                );
                            }
                            lhs.ty
                        }
                    }
                };
                (
                    HirExprKind::Binary {
                        op: *op,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    },
                    result_ty,
                )
            }
            ast::ExprKind::Assign { op, target, value } => {
                let target = self.check_expr(target, None)?;
                self.ensure_place(&target, true)?;
                let shift_assignment = matches!(
                    op,
                    Some(ast::BinaryOp::ShiftLeft | ast::BinaryOp::ShiftRight)
                );
                let value_expected = if shift_assignment {
                    Some(self.program.types.primitive("usize").unwrap())
                } else {
                    Some(target.ty)
                };
                let value = self.check_expr(value, value_expected)?;
                if shift_assignment {
                    if !self.program.types.is_integer(value.ty) {
                        return Err(self.error(value.span, "shift count must be an integer"));
                    }
                } else {
                    self.expect_assignable(value.ty, target.ty, value.span)?;
                }
                if let Some(op) = op {
                    if !self.program.types.is_integer(target.ty) {
                        return Err(self.error(
                            expr.span,
                            format!("compound operator `{op:?}` requires integer target"),
                        ));
                    }
                }
                let void = self.program.types.primitive("void").unwrap();
                (
                    HirExprKind::Assign {
                        op: *op,
                        target: Box::new(target),
                        value: Box::new(value),
                    },
                    void,
                )
            }
            ast::ExprKind::Call { callee, args } => {
                return self.check_call(expr.span, callee, args)
            }
            ast::ExprKind::Field { base, name } => {
                let base = self.check_expr(base, None)?;
                let Type::Struct(id) = self.program.types.types[base.ty] else {
                    return Err(self.error(expr.span, "field access requires a struct value"));
                };
                check_struct_owner(&self.program.types, id, self.scope, expr.span)?;
                let Some((field, def)) = self.program.types.structs[id]
                    .fields
                    .iter()
                    .enumerate()
                    .find(|(_, f)| f.name == *name)
                else {
                    return Err(self.error(expr.span, format!("unknown field `{name}`")));
                };
                let (field_ty, offset) = (def.ty, def.offset);
                (
                    HirExprKind::Field {
                        base: Box::new(base),
                        field,
                        offset,
                    },
                    field_ty,
                )
            }
            ast::ExprKind::Index { base, index } => {
                let base = self.check_expr(base, None)?;
                let usize_ty = self.program.types.primitive("usize").unwrap();
                let index = self.check_expr(index, Some(usize_ty))?;
                if !self.program.types.is_integer(index.ty)
                    && !matches!(self.program.types.types[index.ty], Type::Never)
                {
                    return Err(self.error(index.span, "array index must be an integer"));
                }
                let ty = match self.program.types.types[base.ty] {
                    Type::Array { element, .. } => element,
                    Type::Pointer { pointee, .. } => {
                        self.require_unsafe(expr.span, "raw pointer indexing")?;
                        pointee
                    }
                    _ => return Err(self.error(base.span, "indexing requires an array or pointer")),
                };
                (
                    HirExprKind::Index {
                        base: Box::new(base),
                        index: Box::new(index),
                    },
                    ty,
                )
            }
            ast::ExprKind::Cast { value, ty } => {
                let value = self.check_expr(value, None)?;
                let to = self.resolve_type(ty)?;
                if self.program.types.is_float(value.ty) || self.program.types.is_float(to) {
                    return Err(self.error(
                        expr.span,
                        "floating-point cast code generation is not implemented",
                    ));
                }
                if !self.program.types.is_scalar(value.ty) || !self.program.types.is_scalar(to) {
                    return Err(self.error(expr.span, "casts are limited to scalar types"));
                }
                // Exposing a function's numeric address remains safe. Creating
                // a callable address from an integer still requires unsafe.
                let from_function =
                    matches!(self.program.types.types[value.ty], Type::Function { .. });
                let to_function = matches!(self.program.types.types[to], Type::Function { .. });
                validate_callback_cast(&self.program.types, value.ty, to)
                    .map_err(|message| self.error(expr.span, message))?;
                let from_pointer =
                    matches!(self.program.types.types[value.ty], Type::Pointer { .. });
                let to_pointer = matches!(self.program.types.types[to], Type::Pointer { .. });
                let pointer_crossing = if from_function && self.program.types.is_integer(to) {
                    false
                } else {
                    (from_pointer || from_function) != (to_pointer || to_function)
                        || (from_function && to_pointer)
                        || (from_pointer && to_function)
                };
                if pointer_crossing {
                    self.require_unsafe(expr.span, "pointer/integer cast")?;
                }
                if value.ty != to
                    && matches!(self.program.types.types[value.ty], Type::Function { .. })
                    && matches!(self.program.types.types[to], Type::Function { .. })
                {
                    self.require_unsafe(expr.span, "function-pointer signature or ABI cast")?;
                }
                (
                    HirExprKind::Cast {
                        value: Box::new(value),
                        to,
                    },
                    to,
                )
            }
            ast::ExprKind::Asm(asm) => {
                self.require_unsafe(expr.span, "inline assembly")?;
                let mut operands = Vec::new();
                for operand in &asm.operands {
                    operands.push(match operand {
                        ast::AsmOperand::In { register, value } => {
                            let value = self.check_expr(value, None)?;
                            self.require_asm_operand_type(value.ty, value.span)?;
                            HirAsmOperand::In {
                                register: register.clone(),
                                value,
                            }
                        }
                        ast::AsmOperand::Out { register, target } => {
                            let target = self.check_expr(target, None)?;
                            self.ensure_place(&target, true)?;
                            self.require_asm_operand_type(target.ty, target.span)?;
                            HirAsmOperand::Out {
                                register: register.clone(),
                                target,
                            }
                        }
                        ast::AsmOperand::InOut {
                            register,
                            input,
                            output,
                        } => {
                            let input = self.check_expr(input, None)?;
                            let output = self.check_expr(output, Some(input.ty))?;
                            self.ensure_place(&output, true)?;
                            self.expect_assignable(output.ty, input.ty, output.span)?;
                            self.require_asm_operand_type(input.ty, input.span)?;
                            self.require_asm_operand_type(output.ty, output.span)?;
                            HirAsmOperand::InOut {
                                register: register.clone(),
                                input,
                                output,
                            }
                        }
                    });
                }
                validate_asm_options(&asm.options).map_err(|m| self.error(expr.span, m))?;
                (
                    HirExprKind::Asm(HirAsm {
                        template: asm.template.clone(),
                        operands,
                        options: asm.options.clone(),
                    }),
                    self.program.types.primitive("void").unwrap(),
                )
            }
        };
        if let Some(expected) = expected {
            self.expect_assignable(ty, expected, expr.span)?;
        }
        Ok(HirExpr {
            kind,
            ty,
            span: expr.span,
        })
    }

    fn require_asm_operand_type(&self, ty: TypeId, span: Span) -> TcResult<()> {
        if !self.program.types.is_scalar(ty) || self.program.types.is_float(ty) {
            return Err(self.error(
                span,
                "inline assembly operands require non-floating scalar types",
            ));
        }
        Ok(())
    }

    fn check_path(&mut self, span: Span, path: &[String]) -> TcResult<HirExpr> {
        if path.len() == 1 {
            if let Some(local) = self.lookup_local(&path[0]) {
                return Ok(HirExpr {
                    kind: HirExprKind::Local(local),
                    ty: self.locals[local].ty,
                    span,
                });
            }
            if let Some(order) = memory_order(&path[0]) {
                return Ok(HirExpr {
                    kind: HirExprKind::Constant(HirConstValue::Integer(order as u64)),
                    ty: self.program.types.primitive("u8").unwrap(),
                    span,
                });
            }
        }
        let qn = self.resolve_path(path);
        match self.program.symbols.get(&qn).copied() {
            Some(Symbol::Function(id)) => {
                let function = &self.program.functions[id];
                let ty = self.program.types.intern(Type::Function {
                    params: function
                        .params
                        .iter()
                        .map(|p| function.locals[*p].ty)
                        .collect(),
                    result: function.result,
                    abi: function.abi,
                });
                Ok(HirExpr {
                    kind: HirExprKind::Function(id),
                    ty,
                    span,
                })
            }
            Some(Symbol::Static(id)) => {
                if self.program.statics[id].mutable {
                    self.require_unsafe(span, "access to mutable static")?;
                }
                Ok(HirExpr {
                    kind: HirExprKind::Static(id),
                    ty: self.program.statics[id].ty,
                    span,
                })
            }
            Some(Symbol::Const(id)) => Ok(HirExpr {
                kind: HirExprKind::Constant(self.program.consts[id].value.clone()),
                ty: self.program.consts[id].ty,
                span,
            }),
            Some(Symbol::Type(_)) => Err(self.error(span, format!("type `{qn}` is not a value"))),
            None => {
                if let Some((enum_id, variant)) = resolve_enum_variant(self.program, &qn) {
                    let def = &self.program.types.enums[enum_id].variants[variant];
                    if !def.payload.is_empty() {
                        return Err(self.error(span, "payload enum variant must be called"));
                    }
                    let ty = type_for_enum(self.program, enum_id);
                    Ok(HirExpr {
                        kind: HirExprKind::EnumVariant {
                            enum_id,
                            variant,
                            args: Vec::new(),
                        },
                        ty,
                        span,
                    })
                } else {
                    Err(self.error(span, format!("unknown value `{qn}`")))
                }
            }
        }
    }

    fn check_call(
        &mut self,
        span: Span,
        callee: &ast::Expr,
        args: &[ast::Expr],
    ) -> TcResult<HirExpr> {
        let path = match &callee.kind {
            ast::ExprKind::Path(path) => Some(path.as_slice()),
            _ => None,
        };
        if let Some(path) = path {
            if path.len() == 1
                && self.lookup_local(&path[0]).is_none()
                && !self.program.symbols.contains_key(&self.resolve_path(path))
            {
                if let Some(intrinsic) = intrinsic(&path[0]) {
                    return self.check_intrinsic(span, intrinsic, args);
                }
            }
            let qn = self.resolve_path(path);
            if let Some((enum_id, variant)) = resolve_enum_variant(self.program, &qn) {
                let payload = self.program.types.enums[enum_id].variants[variant]
                    .payload
                    .clone();
                if payload.len() != args.len() {
                    return Err(self.error(span, "wrong number of enum payload arguments"));
                }
                let mut checked = Vec::new();
                for (arg, ty) in args.iter().zip(payload) {
                    let arg = self.check_expr(arg, Some(ty))?;
                    self.expect_assignable(arg.ty, ty, arg.span)?;
                    checked.push(arg);
                }
                return Ok(HirExpr {
                    kind: HirExprKind::EnumVariant {
                        enum_id,
                        variant,
                        args: checked,
                    },
                    ty: type_for_enum(self.program, enum_id),
                    span,
                });
            }
        }
        let callee = self.check_expr(callee, None)?;
        let HirExprKind::Function(function_id) = callee.kind else {
            let Type::Function {
                params,
                result,
                abi,
            } = self.program.types.types[callee.ty].clone()
            else {
                return Err(self.error(span, "call target must have a function-pointer type"));
            };
            if abi == ast::Abi::Interrupt {
                return Err(self.error(span, "interrupt handlers cannot be called indirectly"));
            }
            // Function-pointer types currently carry the ABI and signature,
            // but not the target's unsafe/effect contract. Calling through a
            // pointer must therefore be explicit, including inferred pointers.
            self.require_unsafe(span, "indirect function call")?;
            if params.iter().any(|ty| {
                !self.program.types.is_call_scalar(*ty, abi) || self.program.types.is_float(*ty)
            }) || (!matches!(self.program.types.types[result], Type::Void | Type::Never)
                && (!self.program.types.is_call_scalar(result, abi)
                    || self.program.types.is_float(result)))
            {
                return Err(self.error(span, "indirect calls require non-floating scalar arguments and results; pass aggregates through pointers"));
            }
            if params.len() != args.len() {
                return Err(self.error(
                    span,
                    format!(
                        "function pointer takes {} arguments, got {}",
                        params.len(),
                        args.len()
                    ),
                ));
            }
            let mut checked = Vec::new();
            for (arg, expected) in args.iter().zip(params) {
                let arg = self.check_expr(arg, Some(expected))?;
                self.expect_assignable(arg.ty, expected, arg.span)?;
                checked.push(arg);
            }
            return Ok(HirExpr {
                kind: HirExprKind::CallIndirect {
                    callee: Box::new(callee),
                    args: checked,
                },
                ty: result,
                span,
            });
        };
        let function = self.program.functions[function_id].clone();
        if function.abi == ast::Abi::Interrupt {
            return Err(self.error(span, "interrupt handlers cannot be called directly"));
        }
        if function.unsafe_ {
            self.require_unsafe(
                span,
                format!("call to unsafe function `{}`", function.qualified_name),
            )?;
        }
        if function.params.len() != args.len() {
            return Err(self.error(
                span,
                format!(
                    "function `{}` takes {} arguments, got {}",
                    function.qualified_name,
                    function.params.len(),
                    args.len()
                ),
            ));
        }
        let mut checked = Vec::new();
        for (arg, local) in args.iter().zip(&function.params) {
            let expected = function.locals[*local].ty;
            let arg = self.check_expr(arg, Some(expected))?;
            self.expect_assignable(arg.ty, expected, arg.span)?;
            checked.push(arg);
        }
        Ok(HirExpr {
            kind: HirExprKind::Call {
                function: function_id,
                args: checked,
            },
            ty: function.result,
            span,
        })
    }

    fn check_intrinsic(
        &mut self,
        span: Span,
        intrinsic: Intrinsic,
        args: &[ast::Expr],
    ) -> TcResult<HirExpr> {
        self.require_unsafe(span, "hardware/runtime intrinsic")?;
        let u8_ty = self.program.types.primitive("u8").unwrap();
        let u16_ty = self.program.types.primitive("u16").unwrap();
        let u32_ty = self.program.types.primitive("u32").unwrap();
        let u64_ty = self.program.types.primitive("u64").unwrap();
        let usize_ty = self.program.types.primitive("usize").unwrap();
        let void_ty = self.program.types.primitive("void").unwrap();
        let (arg_types, result) = match intrinsic {
            Intrinsic::In8 => (vec![u16_ty], u8_ty),
            Intrinsic::In16 => (vec![u16_ty], u16_ty),
            Intrinsic::In32 => (vec![u16_ty], u32_ty),
            Intrinsic::Out8 => (vec![u16_ty, u8_ty], void_ty),
            Intrinsic::Out16 => (vec![u16_ty, u16_ty], void_ty),
            Intrinsic::Out32 => (vec![u16_ty, u32_ty], void_ty),
            Intrinsic::EnableInterrupts | Intrinsic::DisableInterrupts | Intrinsic::Halt => {
                (vec![], void_ty)
            }
            Intrinsic::InvalidatePage => (vec![usize_ty], void_ty),
            Intrinsic::Syscall(n) => (vec![u64_ty; n as usize + 1], u64_ty),
            Intrinsic::VolatileLoad => {
                if args.len() != 1 {
                    return Err(self.error(span, "volatile_load takes one pointer"));
                }
                let arg = self.check_expr(&args[0], None)?;
                let Type::Pointer { pointee, .. } = self.program.types.types[arg.ty] else {
                    return Err(self.error(arg.span, "volatile_load requires a pointer"));
                };
                if !self.program.types.is_scalar(pointee) {
                    return Err(self.error(
                        arg.span,
                        "volatile_load currently requires a scalar pointee",
                    ));
                }
                return Ok(HirExpr {
                    kind: HirExprKind::Intrinsic {
                        intrinsic,
                        args: vec![arg],
                    },
                    ty: pointee,
                    span,
                });
            }
            Intrinsic::VolatileStore => {
                if args.len() != 2 {
                    return Err(self.error(span, "volatile_store takes a pointer and value"));
                }
                let ptr = self.check_expr(&args[0], None)?;
                let Type::Pointer {
                    mutable: true,
                    pointee,
                } = self.program.types.types[ptr.ty]
                else {
                    return Err(self.error(ptr.span, "volatile_store requires a mutable pointer"));
                };
                if !self.program.types.is_scalar(pointee) {
                    return Err(self.error(
                        ptr.span,
                        "volatile_store currently requires a scalar pointee",
                    ));
                }
                let value = self.check_expr(&args[1], Some(pointee))?;
                self.expect_assignable(value.ty, pointee, value.span)?;
                return Ok(HirExpr {
                    kind: HirExprKind::Intrinsic {
                        intrinsic,
                        args: vec![ptr, value],
                    },
                    ty: void_ty,
                    span,
                });
            }
            Intrinsic::AtomicLoad
            | Intrinsic::AtomicStore
            | Intrinsic::AtomicExchange
            | Intrinsic::AtomicCompareExchange
            | Intrinsic::AtomicFetchAdd => return self.check_atomic(span, intrinsic, args),
        };
        if arg_types.len() != args.len() {
            return Err(self.error(
                span,
                format!(
                    "intrinsic takes {} arguments, got {}",
                    arg_types.len(),
                    args.len()
                ),
            ));
        }
        let mut checked = Vec::new();
        for (arg, expected) in args.iter().zip(arg_types) {
            let arg = self.check_expr(arg, Some(expected))?;
            self.expect_assignable(arg.ty, expected, arg.span)?;
            checked.push(arg);
        }
        Ok(HirExpr {
            kind: HirExprKind::Intrinsic {
                intrinsic,
                args: checked,
            },
            ty: result,
            span,
        })
    }

    fn check_atomic(
        &mut self,
        span: Span,
        intrinsic: Intrinsic,
        args: &[ast::Expr],
    ) -> TcResult<HirExpr> {
        let (value_count, order_count) = match intrinsic {
            Intrinsic::AtomicLoad => (0, 1),
            Intrinsic::AtomicStore | Intrinsic::AtomicExchange | Intrinsic::AtomicFetchAdd => {
                (1, 1)
            }
            Intrinsic::AtomicCompareExchange => (2, 2),
            _ => unreachable!(),
        };
        let expected_count = 1 + value_count + order_count;
        if args.len() != expected_count {
            return Err(self.error(
                span,
                format!("atomic intrinsic takes {expected_count} arguments"),
            ));
        }
        let ptr = self.check_expr(&args[0], None)?;
        let Type::Pointer { mutable, pointee } = self.program.types.types[ptr.ty] else {
            return Err(self.error(ptr.span, "atomic operation requires a pointer"));
        };
        if !self.program.types.is_integer(pointee)
            || !matches!(self.program.types.layout(pointee).size, 1 | 2 | 4 | 8)
        {
            return Err(self.error(ptr.span, "atomic pointee must be a 1/2/4/8-byte integer"));
        }
        if !mutable && !matches!(intrinsic, Intrinsic::AtomicLoad) {
            return Err(self.error(ptr.span, "mutating atomic operation requires `*mut`"));
        }
        let mut checked = vec![ptr];
        for arg in &args[1..1 + value_count] {
            let value = self.check_expr(arg, Some(pointee))?;
            self.expect_assignable(value.ty, pointee, value.span)?;
            checked.push(value);
        }
        let mut order_values = Vec::new();
        for arg in &args[1 + value_count..] {
            let order_ty = self.program.types.primitive("u8").unwrap();
            let order = self.check_expr(arg, Some(order_ty))?;
            self.expect_assignable(order.ty, order_ty, order.span)?;
            let HirExprKind::Constant(HirConstValue::Integer(order_value)) = order.kind else {
                return Err(self.error(
                    order.span,
                    "memory ordering must be a named ordering constant",
                ));
            };
            let order_value = u8::try_from(order_value)
                .map_err(|_| self.error(order.span, "invalid memory ordering"))?;
            validate_memory_order(intrinsic, order_value).map_err(|m| self.error(order.span, m))?;
            order_values.push(order_value);
            checked.push(HirExpr {
                kind: HirExprKind::Constant(HirConstValue::Integer(u64::from(order_value))),
                ..order
            });
        }
        if intrinsic == Intrinsic::AtomicCompareExchange {
            validate_compare_exchange_orders(order_values[0], order_values[1])
                .map_err(|m| self.error(span, m))?;
        }
        let result = if matches!(intrinsic, Intrinsic::AtomicStore) {
            self.program.types.primitive("void").unwrap()
        } else {
            pointee
        };
        Ok(HirExpr {
            kind: HirExprKind::Intrinsic {
                intrinsic,
                args: checked,
            },
            ty: result,
            span,
        })
    }

    fn ensure_place(&self, expr: &HirExpr, mutable: bool) -> TcResult<()> {
        let is_mutable = match &expr.kind {
            HirExprKind::Local(id) => self.locals[*id].mutable,
            HirExprKind::Static(id) => self.program.statics[*id].mutable,
            HirExprKind::Unary {
                op: ast::UnaryOp::Deref,
                operand,
            } => matches!(
                self.program.types.types[operand.ty],
                Type::Pointer { mutable: true, .. }
            ),
            HirExprKind::Field { base, .. } | HirExprKind::Index { base, .. } => {
                self.ensure_place(base, mutable).is_ok()
            }
            _ => false,
        };
        if mutable && !is_mutable {
            Err(self.error(expr.span, "target is not a mutable place"))
        } else if !mutable
            && !matches!(
                expr.kind,
                HirExprKind::Local(_)
                    | HirExprKind::Static(_)
                    | HirExprKind::Unary {
                        op: ast::UnaryOp::Deref,
                        ..
                    }
                    | HirExprKind::Field { .. }
                    | HirExprKind::Index { .. }
            )
        {
            Err(self.error(expr.span, "expression is not addressable"))
        } else {
            Ok(())
        }
    }

    fn lookup_local(&self, name: &str) -> Option<LocalId> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name).copied())
    }

    fn resolve_type(&mut self, ty: &ast::TypeExpr) -> TcResult<TypeId> {
        match &ty.kind {
            ast::TypeExprKind::Named(path) => {
                if path.len() == 1 {
                    if let Some(ty) = self.program.types.primitive(&path[0]) {
                        return Ok(ty);
                    }
                }
                let qn = self.resolve_path(path);
                match self.program.symbols.get(&qn) {
                    Some(Symbol::Type(ty)) => Ok(*ty),
                    _ => Err(self.error(ty.span, format!("unknown type `{qn}`"))),
                }
            }
            ast::TypeExprKind::Pointer { mutable, pointee } => {
                let pointee = self.resolve_type(pointee)?;
                Ok(self.program.types.intern(Type::Pointer {
                    mutable: *mutable,
                    pointee,
                }))
            }
            ast::TypeExprKind::Array { element, len } => {
                let element = self.resolve_type(element)?;
                Ok(self
                    .program
                    .types
                    .intern(Type::Array { element, len: *len }))
            }
            ast::TypeExprKind::FnPointer {
                abi,
                params,
                result,
            } => {
                let params = params
                    .iter()
                    .map(|p| self.resolve_type(p))
                    .collect::<TcResult<Vec<_>>>()?;
                let result = self.resolve_type(result)?;
                validate_wrapper_abi(
                    &self.program.types,
                    *abi,
                    &params,
                    result,
                    &self.scope.file,
                    ty.span,
                )?;
                Ok(self.program.types.intern(Type::Function {
                    params,
                    result,
                    abi: *abi,
                }))
            }
        }
    }

    fn resolve_path(&self, path: &[String]) -> String {
        if path.len() == 1 {
            if let Some(import) = self.scope.imports.get(&path[0]) {
                import.clone()
            } else {
                qualify(&self.scope.name, &path[0])
            }
        } else if let Some(import) = self.scope.imports.get(&path[0]) {
            format!("{}::{}", import, path[1..].join("::"))
        } else {
            let absolute = path_string(path);
            if path_is_known(self.program, &absolute) {
                absolute
            } else {
                qualify(&self.scope.name, &absolute)
            }
        }
    }

    fn expect_assignable(&self, actual: TypeId, expected: TypeId, span: Span) -> TcResult<()> {
        if actual == expected || matches!(self.program.types.types[actual], Type::Never) {
            Ok(())
        } else {
            Err(self.error(
                span,
                format!(
                    "expected `{}`, found `{}`",
                    self.program.types.name(expected),
                    self.program.types.name(actual)
                ),
            ))
        }
    }

    fn ensure_integer_fits(&self, value: u64, ty: TypeId, span: Span) -> TcResult<()> {
        let max = match self.program.types.types[ty] {
            Type::Int {
                signed: false,
                bits: 64,
            }
            | Type::Usize
            | Type::Isize
            | Type::Int {
                signed: true,
                bits: 64,
            } => u64::MAX,
            Type::Int {
                signed: false,
                bits,
            } => (1u64 << bits) - 1,
            Type::Int { signed: true, bits } => (1u64 << (bits - 1)) - 1,
            _ => return Err(self.error(span, "integer literal used with non-integer type")),
        };
        if value > max {
            Err(self.error(
                span,
                format!(
                    "literal `{value}` does not fit `{}`",
                    self.program.types.name(ty)
                ),
            ))
        } else {
            Ok(())
        }
    }

    fn require_unsafe(&self, span: Span, operation: impl AsRef<str>) -> TcResult<()> {
        if self.unsafe_depth == 0 {
            Err(self.error(
                span,
                format!("{} requires an explicit unsafe block", operation.as_ref()),
            ))
        } else {
            Ok(())
        }
    }

    fn error(&self, span: Span, message: impl Into<String>) -> Diagnostic {
        diag(&self.scope.file, span, message)
    }
}

fn parse_attrs(file: &str, item: &ast::Item) -> TcResult<ItemAttrs> {
    let mut out = ItemAttrs::default();
    let mut seen = HashSet::new();
    for attr in &item.attrs {
        if !seen.insert(attr.name.clone()) {
            return Err(diag(
                file,
                attr.span,
                format!("duplicate attribute `@{}`", attr.name),
            ));
        }
        match attr.name.as_str() {
            "export" => no_args(file, attr, &mut out.export)?,
            "no_mangle" => no_args(file, attr, &mut out.no_mangle)?,
            "used" => no_args(file, attr, &mut out.used)?,
            "packed" => no_args(file, attr, &mut out.packed)?,
            "interrupt" => no_args(file, attr, &mut out.interrupt)?,
            "naked" => no_args(file, attr, &mut out.naked)?,
            "unsafe_linkage" => no_args(file, attr, &mut out.unsafe_linkage)?,
            "opaque" => no_args(file, attr, &mut out.opaque)?,
            "transparent" => no_args(file, attr, &mut out.transparent)?,
            "link_section" => match attr.args.as_slice() {
                [ast::AttrArg::String(section)] if !section.is_empty() => {
                    out.link_section = Some(section.clone())
                }
                _ => {
                    return Err(diag(
                        file,
                        attr.span,
                        "@link_section requires one nonempty string",
                    ))
                }
            },
            "align" => match attr.args.as_slice() {
                [ast::AttrArg::Integer(value)] if value.is_power_of_two() && *value <= 4096 => {
                    out.align = Some(*value)
                }
                _ => {
                    return Err(diag(
                        file,
                        attr.span,
                        "@align requires a power of two <= 4096",
                    ))
                }
            },
            other => {
                return Err(diag(
                    file,
                    attr.span,
                    format!("unknown attribute `@{other}`"),
                ))
            }
        }
    }
    if (out.opaque || out.transparent) && !matches!(item.kind, ast::ItemKind::Struct(_)) {
        return Err(diag(
            file,
            item.span,
            "@opaque and @transparent apply only to structures",
        ));
    }
    Ok(out)
}

fn check_struct_owner(
    types: &TypeContext,
    id: StructId,
    scope: &ModuleScope,
    span: Span,
) -> TcResult<()> {
    let definition = &types.structs[id];
    if definition.opaque && definition.defining_module != scope.name {
        Err(diag(
            &scope.file,
            span,
            format!(
                "opaque structure `{}` representation is accessible only in defining module `{}`",
                definition.name, definition.defining_module
            ),
        ))
    } else {
        Ok(())
    }
}

fn validate_callback_cast(
    types: &TypeContext,
    from: TypeId,
    to: TypeId,
) -> Result<(), &'static str> {
    if types.callback_cast_preserves_identity(from, to) {
        Ok(())
    } else {
        Err("cannot cast between distinct transparent-wrapper callback signatures")
    }
}

fn validate_wrapper_abi(
    types: &TypeContext,
    abi: ast::Abi,
    params: &[TypeId],
    result: TypeId,
    file: &str,
    span: Span,
) -> TcResult<()> {
    if abi != ast::Abi::OCore
        && params
            .iter()
            .chain(std::iter::once(&result))
            .any(|ty| types.transparent_integer_repr(*ty).is_some())
    {
        Err(diag(file, span, "transparent integer structures may cross only the O-core ABI; use primitive boundary adapters"))
    } else {
        Ok(())
    }
}

fn no_args(file: &str, attr: &ast::Attribute, target: &mut bool) -> TcResult<()> {
    if !attr.args.is_empty() {
        Err(diag(
            file,
            attr.span,
            format!("@{} takes no arguments", attr.name),
        ))
    } else {
        *target = true;
        Ok(())
    }
}

/// Shared with the serialized-MIR verifier, which applies the same rules to
/// declarations it reads.
pub(super) struct FunctionAttrContext<'a> {
    pub(super) abi: &'a ast::Abi,
    pub(super) params: &'a [TypeId],
    pub(super) result: TypeId,
    pub(super) unsafe_: bool,
}

pub(super) fn validate_function_attrs(
    file: &str,
    span: Span,
    attrs: &ItemAttrs,
    function: FunctionAttrContext<'_>,
    types: &TypeContext,
) -> TcResult<()> {
    if attrs.packed || attrs.used || attrs.unsafe_linkage {
        return Err(diag(
            file,
            span,
            "struct/static-only attribute applied to function",
        ));
    }
    if attrs.interrupt {
        if !function.unsafe_ {
            return Err(diag(
                file,
                span,
                "@interrupt function must be declared unsafe",
            ));
        }
        if !function.params.is_empty() || !matches!(types.types[function.result], Type::Void) {
            return Err(diag(
                file,
                span,
                "@interrupt function must be `fn() -> void`",
            ));
        }
        if *function.abi != ast::Abi::Interrupt {
            return Err(diag(file, span, "internal interrupt ABI mismatch"));
        }
    }
    if attrs.naked {
        if !function.unsafe_ {
            return Err(diag(file, span, "@naked function must be declared unsafe"));
        }
        if !attrs.no_mangle {
            return Err(diag(
                file,
                span,
                "@naked requires @no_mangle for explicit entry linkage",
            ));
        }
    }
    validate_wrapper_abi(
        types,
        *function.abi,
        function.params,
        function.result,
        file,
        span,
    )?;
    if *function.abi == ast::Abi::SysV64
        && (function.params.iter().any(|ty| types.is_float(*ty)) || types.is_float(function.result))
    {
        return Err(diag(
            file,
            span,
            "floating-point values are forbidden across the v0.1 sysv64 ABI",
        ));
    }
    if *function.abi == ast::Abi::C
        && (function.params.iter().any(|ty| types.is_float(*ty)) || types.is_float(function.result))
    {
        return Err(diag(
            file,
            span,
            "floating-point values are forbidden across the current scalar C ABI",
        ));
    }
    if *function.abi != ast::Abi::Interrupt
        && (function
            .params
            .iter()
            .any(|ty| !types.is_call_scalar(*ty, *function.abi))
            || (!matches!(types.types[function.result], Type::Void | Type::Never)
                && !types.is_call_scalar(function.result, *function.abi)))
    {
        return Err(diag(
            file,
            span,
            "aggregate values are forbidden across the current call ABI; pass pointers",
        ));
    }
    Ok(())
}

fn validate_asm_options(options: &[String]) -> Result<(), String> {
    let allowed = ["nomem", "readonly", "nostack", "preserves_flags"];
    let mut seen = HashSet::new();
    for option in options {
        if !allowed.contains(&option.as_str()) {
            return Err(format!("unknown assembly option `{option}`"));
        }
        if !seen.insert(option) {
            return Err(format!("duplicate assembly option `{option}`"));
        }
    }
    if seen.contains(&"nomem".to_string()) && seen.contains(&"readonly".to_string()) {
        return Err("asm options `nomem` and `readonly` are redundant".into());
    }
    Ok(())
}

pub(super) fn validate_memory_order(intrinsic: Intrinsic, order: u8) -> Result<(), &'static str> {
    if order > MemoryOrder::SeqCst as u8 {
        return Err("invalid memory ordering");
    }
    if intrinsic == Intrinsic::AtomicLoad
        && matches!(order, x if x == MemoryOrder::Release as u8 || x == MemoryOrder::AcqRel as u8)
    {
        return Err("atomic load cannot use release or acq_rel ordering");
    }
    if intrinsic == Intrinsic::AtomicStore
        && matches!(order, x if x == MemoryOrder::Acquire as u8 || x == MemoryOrder::AcqRel as u8)
    {
        return Err("atomic store cannot use acquire or acq_rel ordering");
    }
    Ok(())
}

pub(super) fn validate_compare_exchange_orders(
    success: u8,
    failure: u8,
) -> Result<(), &'static str> {
    // Failure performs only a load; its order cannot contain a release or
    // exceed the successful read-modify-write's acquire/SC guarantees.
    let allowed = match success {
        0 | 2 => failure == 0,
        1 | 3 => matches!(failure, 0 | 1),
        4 => matches!(failure, 0 | 1 | 4),
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err("compare-exchange failure ordering must be load-only and no stronger than success ordering")
    }
}

fn memory_order(name: &str) -> Option<MemoryOrder> {
    Some(match name {
        "relaxed" => MemoryOrder::Relaxed,
        "acquire" => MemoryOrder::Acquire,
        "release" => MemoryOrder::Release,
        "acq_rel" => MemoryOrder::AcqRel,
        "seq_cst" => MemoryOrder::SeqCst,
        _ => return None,
    })
}

fn intrinsic(name: &str) -> Option<Intrinsic> {
    Some(match name {
        "volatile_load" => Intrinsic::VolatileLoad,
        "volatile_store" => Intrinsic::VolatileStore,
        "atomic_load" => Intrinsic::AtomicLoad,
        "atomic_store" => Intrinsic::AtomicStore,
        "atomic_exchange" => Intrinsic::AtomicExchange,
        "atomic_compare_exchange" => Intrinsic::AtomicCompareExchange,
        "atomic_fetch_add" => Intrinsic::AtomicFetchAdd,
        "inb" => Intrinsic::In8,
        "inw" => Intrinsic::In16,
        "inl" => Intrinsic::In32,
        "outb" => Intrinsic::Out8,
        "outw" => Intrinsic::Out16,
        "outl" => Intrinsic::Out32,
        "enable_interrupts" => Intrinsic::EnableInterrupts,
        "disable_interrupts" => Intrinsic::DisableInterrupts,
        "halt" => Intrinsic::Halt,
        "invalidate_page" => Intrinsic::InvalidatePage,
        "syscall0" => Intrinsic::Syscall(0),
        "syscall1" => Intrinsic::Syscall(1),
        "syscall2" => Intrinsic::Syscall(2),
        "syscall3" => Intrinsic::Syscall(3),
        "syscall4" => Intrinsic::Syscall(4),
        "syscall5" => Intrinsic::Syscall(5),
        "syscall6" => Intrinsic::Syscall(6),
        _ => return None,
    })
}

fn resolve_enum_variant(program: &HirProgram, qn: &str) -> Option<(EnumId, usize)> {
    let (enum_name, variant_name) = qn.rsplit_once("::")?;
    let Symbol::Type(ty) = program.symbols.get(enum_name)? else {
        return None;
    };
    let Type::Enum(enum_id) = program.types.types[*ty] else {
        return None;
    };
    let variant = program.types.enums[enum_id]
        .variants
        .iter()
        .position(|v| v.name == variant_name)?;
    Some((enum_id, variant))
}

fn path_is_known(program: &HirProgram, path: &str) -> bool {
    if program.symbols.contains_key(path) {
        return true;
    }
    path.rsplit_once("::")
        .and_then(|(parent, _)| program.symbols.get(parent))
        .is_some_and(|symbol| matches!(symbol, Symbol::Type(_)))
}

fn type_for_enum(program: &HirProgram, enum_id: EnumId) -> TypeId {
    program
        .types
        .types
        .iter()
        .position(|t| *t == Type::Enum(enum_id))
        .unwrap()
}

fn is_integer_type(ty: &Type) -> bool {
    matches!(ty, Type::Int { .. } | Type::Usize | Type::Isize)
}

pub(super) fn item_symbol(module: &str, name: &str, attrs: &ItemAttrs, extern_: bool) -> String {
    if attrs.no_mangle || extern_ {
        name.to_string()
    } else {
        format!("_O_{}__{}", module.replace("::", "__"), name)
    }
}

fn block_terminates(block: &HirBlock, never_ty: TypeId) -> bool {
    block.stmts.iter().any(|stmt| match &stmt.kind {
        HirStmtKind::Return(_) => true,
        HirStmtKind::Let { init, .. } | HirStmtKind::Expr(init) => expr_terminates(init, never_ty),
        HirStmtKind::If {
            condition,
            then_block,
            else_block,
        } => {
            expr_terminates(condition, never_ty)
                || else_block.as_ref().is_some_and(|otherwise| {
                    block_terminates(then_block, never_ty) && block_terminates(otherwise, never_ty)
                })
        }
        HirStmtKind::While { condition, .. } => expr_terminates(condition, never_ty),
        HirStmtKind::Loop(body) => !loop_has_break(body),
        HirStmtKind::Unsafe(body) => block_terminates(body, never_ty),
        HirStmtKind::Break | HirStmtKind::Continue => false,
    })
}

fn loop_has_break(block: &HirBlock) -> bool {
    block.stmts.iter().any(|stmt| match &stmt.kind {
        HirStmtKind::Break => true,
        HirStmtKind::If {
            then_block,
            else_block,
            ..
        } => loop_has_break(then_block) || else_block.as_ref().is_some_and(loop_has_break),
        HirStmtKind::Unsafe(body) => loop_has_break(body),
        // A break inside a nested loop belongs to that loop.
        _ => false,
    })
}

fn expr_terminates(expr: &HirExpr, never_ty: TypeId) -> bool {
    if expr.ty == never_ty {
        return true;
    }
    match &expr.kind {
        HirExprKind::Call { args, .. }
        | HirExprKind::Intrinsic { args, .. }
        | HirExprKind::EnumVariant { args, .. }
        | HirExprKind::Array(args) => args.iter().any(|arg| expr_terminates(arg, never_ty)),
        HirExprKind::CallIndirect { callee, args } => {
            expr_terminates(callee, never_ty)
                || args.iter().any(|arg| expr_terminates(arg, never_ty))
        }
        HirExprKind::Struct { fields, .. } => fields
            .iter()
            .any(|(_, value)| expr_terminates(value, never_ty)),
        HirExprKind::ArrayRepeat { value, .. }
        | HirExprKind::Cast { value, .. }
        | HirExprKind::Unary { operand: value, .. }
        | HirExprKind::Field { base: value, .. } => expr_terminates(value, never_ty),
        HirExprKind::Binary { op, lhs, rhs } => {
            expr_terminates(lhs, never_ty)
                || (!matches!(op, ast::BinaryOp::LogicalAnd | ast::BinaryOp::LogicalOr)
                    && expr_terminates(rhs, never_ty))
        }
        HirExprKind::Assign { target, value, .. } => {
            expr_terminates(target, never_ty) || expr_terminates(value, never_ty)
        }
        HirExprKind::Index { base, index } => {
            expr_terminates(base, never_ty) || expr_terminates(index, never_ty)
        }
        HirExprKind::Asm(asm) => asm.operands.iter().any(|operand| match operand {
            HirAsmOperand::In { value, .. } => expr_terminates(value, never_ty),
            HirAsmOperand::Out { target, .. } => expr_terminates(target, never_ty),
            HirAsmOperand::InOut { input, output, .. } => {
                expr_terminates(input, never_ty) || expr_terminates(output, never_ty)
            }
        }),
        HirExprKind::Constant(_)
        | HirExprKind::Local(_)
        | HirExprKind::Static(_)
        | HirExprKind::Function(_) => false,
    }
}

fn path_string(path: &[String]) -> String {
    path.join("::")
}

fn qualify(module: &str, name: &str) -> String {
    format!("{module}::{name}")
}

fn diag(file: &str, span: Span, message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        file: file.to_string(),
        span,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocore::parser;

    fn checked(source: &str) -> HirProgram {
        let ast = parser::parse("test.oc", source).unwrap();
        check(&[("test.oc".into(), ast)]).unwrap()
    }

    fn rejected(source: &str) -> Diagnostic {
        let ast = parser::parse("test.oc", source).unwrap();
        check(&[("test.oc".into(), ast)]).unwrap_err()
    }

    fn modules_checked(sources: &[&str]) -> TcResult<HirProgram> {
        let modules = sources
            .iter()
            .enumerate()
            .map(|(index, source)| {
                let file = format!("module-{index}.oc");
                let module = crate::ocore::parser::parse(&file, source).unwrap();
                (file, module)
            })
            .collect::<Vec<_>>();
        check(&modules)
    }

    const WRAPPER_OWNER: &str = r#"
module owner;
@opaque @transparent pub struct Handle { raw:u64 }
@opaque @transparent pub struct Other { raw:u64 }
pub const FIRST:Handle=Handle{raw:7};
pub fn copy(value:Handle)->Handle { return value; }
pub fn other(value:Other)->Other { return value; }
pub fn bits(value:Handle)->u64 { return value.raw; }
"#;

    #[test]
    fn transparent_integer_layouts_keep_nominal_types_and_internal_only_transport() {
        for (primitive, bytes) in [
            ("u8", 1),
            ("u16", 2),
            ("u32", 4),
            ("u64", 8),
            ("i8", 1),
            ("i16", 2),
            ("i32", 4),
            ("i64", 8),
            ("usize", 8),
            ("isize", 8),
        ] {
            let source=format!("module layout; @transparent struct W {{raw:{primitive}}} fn id(x:W)->W {{return x;}}");
            let hir = checked(&source);
            let Symbol::Type(ty) = hir.symbols["layout::W"] else {
                panic!()
            };
            let raw = hir.types.primitive(primitive).unwrap();
            assert_eq!(hir.types.transparent_integer_repr(ty), Some(raw));
            assert_eq!(
                hir.types.layout(ty),
                Layout {
                    size: bytes,
                    align: bytes
                }
            );
            assert_eq!(hir.types.structs[0].fields[0].offset, 0);
            assert_eq!(hir.types.structs[0].defining_module, "layout");
            assert!(!hir.types.is_integer(ty));
            assert!(!hir.types.is_scalar(ty));
            assert!(hir.types.is_value_scalar(ty));
            assert!(hir.types.is_call_scalar(ty, ast::Abi::OCore));
            for abi in [ast::Abi::C, ast::Abi::SysV64, ast::Abi::Interrupt] {
                assert!(!hir.types.is_call_scalar(ty, abi));
            }
        }
    }

    #[test]
    fn opaque_owner_constants_copy_across_aliases_in_reversed_input_order() {
        let consumer = r#"module client; use owner::Handle as H; use owner::FIRST as SEED;
const COPY:H=SEED;
static VALUE:H=COPY;
static VALUES:[H;2]=[SEED;2];
unsafe fn via_pointer(value:H)->H {let f:fn(H)->H=owner::copy;return f(value);}
fn local()->u64 {let x:H=COPY;let values:[H;2]=[x;2];return owner::bits(values[1]);}
"#;
        for inputs in [[consumer, WRAPPER_OWNER], [WRAPPER_OWNER, consumer]] {
            let hir = modules_checked(&inputs).unwrap();
            assert!(hir.consts.iter().all(|value| !matches!(
                value.value,
                HirConstValue::Unevaluated | HirConstValue::Zero
            )));
            assert!(hir.statics.iter().all(|value| !matches!(
                value.init,
                HirConstValue::Unevaluated | HirConstValue::Zero
            )));
            let Symbol::Const(copy) = hir.symbols["client::COPY"] else {
                panic!()
            };
            assert!(
                matches!(&hir.consts[copy].value,HirConstValue::Struct(_, values) if matches!(values.as_slice(),[HirConstValue::Integer(7)]))
            );
            crate::ocore::mir::lower(&hir).unwrap();
        }
    }

    #[test]
    fn opacity_rejects_aliased_literals_and_all_field_access_even_inside_unsafe() {
        for body in [
            "fn bad()->H{return H{raw:1};}",
            "fn bad(x:H)->u64{return x.raw;}",
            "unsafe fn bad()->u64{let mut x:H=owner::FIRST;x.raw=9;return 0;}",
            "unsafe fn bad(x:H)->*const u64{return &x.raw;}",
            "unsafe fn bad(x:H)->u64{return x.raw;}",
            "const BAD:H=H{raw:1};",
            "static BAD:H=H{raw:1};",
            "static BAD:[H;1]=[H{raw:1};1];",
        ] {
            let consumer = format!("module client;use owner::Handle as H;{body}");
            let error = modules_checked(&[&consumer, WRAPPER_OWNER]).unwrap_err();
            assert!(
                error.message.contains("opaque structure"),
                "{body}: {error}"
            );
        }
        for body in [
            "const BAD:u64=owner::FIRST.raw;",
            "static BAD:u64=owner::FIRST.raw;",
        ] {
            let consumer = format!("module client;{body}");
            assert!(modules_checked(&[&consumer, WRAPPER_OWNER]).is_err());
        }
    }

    #[test]
    fn opaque_and_transparent_attributes_are_independent() {
        let owner="module owner; @opaque pub struct Secret{raw:u64} pub const FIRST:Secret=Secret{raw:9}; @transparent pub struct Public{raw:u16}";
        let client="module client; const COPY:owner::Secret=owner::FIRST;static VALUE:owner::Secret=COPY;fn make()->owner::Public{return owner::Public{raw:12};}fn bits(x:owner::Public)->u16{return x.raw;}";
        let hir = modules_checked(&[client, owner]).unwrap();
        crate::ocore::mir::lower(&hir).unwrap();
        let local="module client;unsafe fn copy()->void{let x:owner::Secret=owner::FIRST;let a:[owner::Secret;2]=[owner::FIRST;2];let y:[owner::Secret;2]=a;}";
        let hir = modules_checked(&[local, owner]).unwrap();
        let mir = crate::ocore::mir::lower(&hir).unwrap();
        crate::ocore::codegen::emit_assembly(&hir, &mir).unwrap();
        crate::ocore::codegen_aarch64::emit_assembly(&hir, &mir).unwrap();
        crate::ocore::codegen_riscv64::emit_assembly(&hir, &mir).unwrap();
        assert!(modules_checked(&[
            "module client;fn bad(x:owner::Secret)->owner::Secret{return x;}",
            owner
        ])
        .is_err());
    }

    #[test]
    fn transparent_wrappers_do_not_gain_conversions_or_operators() {
        for expression in [
            "let x:B=a;",
            "let x:u64=a;",
            "let x:A=1;",
            "let x:u64=a as u64;",
            "let x:A=1 as A;",
            "let x:B=a as B;",
            "let x:A=a as A;",
            "let x:A=a+a;",
            "let x:A=a-a;",
            "let x:A=a&a;",
            "let x:A=a|a;",
            "let x:A=a^a;",
            "let x:A=a<<1;",
            "let x:A=a>>1;",
            "let x:A=~a;",
            "let x:A=-a;",
            "let x:bool=a==a;",
            "let x:bool=a!=a;",
            "let x:bool=a<a;",
            "let x:bool=a<=a;",
            "let x:bool=a>a;",
            "let x:bool=a>=a;",
            "a+=a;",
            "a<<=1;",
            "let x:A=atomic_load(&a,relaxed);",
        ] {
            let source=format!("module reject;@transparent struct A{{raw:u64}}@transparent struct B{{raw:u64}}unsafe fn bad()->u64{{let mut a:A=A{{raw:1}};{expression}return 0;}}");
            assert!(
                crate::ocore::parser::parse("test.oc", &source).is_ok(),
                "{expression}"
            );
            assert!(modules_checked(&[&source]).is_err(), "{expression}");
        }
    }

    #[test]
    fn transparent_callback_signatures_remain_nominal_even_under_unsafe_casts() {
        for body in [
            "unsafe fn bad()->u64{let f:fn(H)->H=owner::other;return 0;}",
            "unsafe fn bad()->u64{let f=owner::copy;let g=f as fn(owner::Other)->owner::Other;return 0;}",
            "fn bad(x:H)->owner::Other{return x;}",
            "fn bad(x:owner::Other)->H{return owner::copy(x);}",
            "unsafe fn bad(x:owner::Other)->H{let f=owner::copy;return f(x);}",
        ] {
            let consumer=format!("module client;use owner::Handle as H;{body}");
            assert!(modules_checked(&[&consumer,WRAPPER_OWNER]).is_err(),"{body}");
        }
    }

    #[test]
    fn transparent_wrappers_reject_every_foreign_by_value_boundary() {
        for abi in ["C", "sysv64"] {
            for signature in [
                format!("extern \"{abi}\" fn bad(x:W)->u64;"),
                format!("extern \"{abi}\" fn bad()->W;"),
                format!("const F:extern \"{abi}\" fn(W)->W=bad;extern \"{abi}\" fn bad(x:W)->W;"),
            ] {
                let source = format!("module boundary;@transparent struct W{{raw:u64}}{signature}");
                assert!(modules_checked(&[&source]).is_err(), "{signature}");
            }
        }
    }

    #[test]
    fn transparent_attribute_shape_and_placement_are_checked_for_every_item_kind() {
        for structure in [
            "struct W{}",
            "struct W{a:u64,b:u64}",
            "struct W{raw:bool}",
            "struct W{raw:f32}",
            "struct W{raw:f64}",
            "struct W{raw:*const u64}",
            "struct W{raw:[u64;1]}",
            "@packed struct W{raw:u64}",
            "@align(8) struct W{raw:u64}",
            "@transparent struct W{raw:u64}",
            "struct Inner{raw:u64}@transparent struct W{raw:Inner}",
        ] {
            assert!(
                modules_checked(&[&format!("module shape;@transparent {structure}")]).is_err(),
                "{structure}"
            );
        }
        for attr in ["opaque", "transparent"] {
            for item in [
                "fn bad(){}",
                "const BAD:u64=1;",
                "static BAD:u64=1;",
                "enum Bad{Value}",
            ] {
                let source = format!("module misplaced;@{attr} {item}");
                assert!(
                    modules_checked(&[&source])
                        .unwrap_err()
                        .message
                        .contains("only to structures"),
                    "{source}"
                );
            }
            assert!(
                modules_checked(&[&format!("module args;@{attr}(1) struct W{{raw:u64}}")]).is_err()
            );
            assert!(
                modules_checked(&[&format!("module dup;@{attr} @{attr} struct W{{raw:u64}}")])
                    .unwrap_err()
                    .message
                    .contains("duplicate attribute")
            );
        }
    }

    #[test]
    fn constants_resolve_dependencies_before_statics_without_placeholder_zero() {
        let hir = checked(
            "module forward;const A:u64=B;const B:u64=C;const C:u64=73;static VALUE:u64=A;",
        );
        assert!(hir
            .consts
            .iter()
            .all(|value| matches!(value.value, HirConstValue::Integer(73))));
        assert!(matches!(hir.statics[0].init, HirConstValue::Integer(73)));
        for source in [
            "module cycle;const A:u64=A;",
            "module cycle;const A:u64=B;const B:u64=A;",
        ] {
            assert!(rejected(source)
                .message
                .contains("constant initialization cycle"));
        }
        let error = modules_checked(&[
            "module left;const A:u64=right::B;",
            "module right;const B:u64=left::A;",
        ])
        .unwrap_err();
        assert!(error.message.contains("constant initialization cycle"));
    }

    #[test]
    fn transparent_integer_layouts_and_internal_call_types_stay_nominal() {
        for primitive in [
            "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "usize", "isize",
        ] {
            let source=format!("module layout;@opaque @transparent struct Value{{raw:{primitive}}}fn id(value:Value)->Value{{return value;}}");
            let hir = checked(&source);
            let Symbol::Type(wrapper) = hir.symbols["layout::Value"] else {
                panic!()
            };
            let repr = hir.types.primitive(primitive).unwrap();
            assert_ne!(wrapper, repr);
            assert_eq!(hir.types.transparent_integer_repr(wrapper), Some(repr));
            assert_eq!(hir.types.layout(wrapper), hir.types.layout(repr));
            let Type::Struct(id) = hir.types.types[wrapper] else {
                panic!()
            };
            assert_eq!(hir.types.structs[id].fields[0].offset, 0);
            assert_eq!(hir.types.structs[id].defining_module, "layout");
            assert!(!hir.types.is_integer(wrapper));
            assert!(!hir.types.is_scalar(wrapper));
            assert!(hir.types.is_value_scalar(wrapper));
            assert!(hir.types.is_call_scalar(wrapper, ast::Abi::OCore));
            assert!(!hir.types.is_call_scalar(wrapper, ast::Abi::C));
            assert!(!hir.types.is_call_scalar(wrapper, ast::Abi::SysV64));
            assert_eq!(hir.functions[0].result, wrapper);
        }
    }

    #[test]
    fn transparent_attributes_reject_every_unsupported_shape_and_placement() {
        for fields in [
            "",
            "first:u64,second:u64",
            "raw:bool",
            "raw:f32",
            "raw:*const u64",
            "raw:[u8;8]",
            "raw:Other",
        ] {
            let source=format!("module shape;@transparent struct Other{{raw:u64}}@transparent struct Bad{{{fields}}}");
            assert!(
                rejected(&source)
                    .message
                    .contains("direct primitive integer field"),
                "{fields}"
            );
        }
        for prefix in ["@packed", "@align(8)"] {
            let source = format!("module shape;{prefix}@transparent struct Bad{{raw:u64}}");
            assert!(rejected(&source).message.contains("cannot be combined"));
        }
        for attribute in ["opaque", "transparent"] {
            for item in [
                "fn bad()->u64{return 0;}",
                "const BAD:u64=1;",
                "static BAD:u64=1;",
                "enum Bad{first}",
            ] {
                let source = format!("module placement;@{attribute} {item}");
                assert!(
                    rejected(&source).message.contains("only to structures"),
                    "{source}"
                );
            }
            let source = format!("module placement;@{attribute}@{attribute} struct Bad{{raw:u64}}");
            assert!(rejected(&source).message.contains("duplicate attribute"));
            let source = format!("module placement;@{attribute}(1)struct Bad{{raw:u64}}");
            assert!(rejected(&source).message.contains("takes no arguments"));
        }
    }

    #[test]
    fn callbacks_keep_wrapper_identity_and_cannot_cast_it_away() {
        for body in [
            "let f:fn(A)->A=other;",
            "let f:fn(A)->B=keep;",
            "let f:fn(A)->A=keep;let g:fn(B)->B=f;",
            "let f:fn(A)->A=keep;let g:fn(B)->B=f as fn(B)->B;",
            "let f:fn(A)->A=keep;let g:fn(u64)->u64=f as fn(u64)->u64;",
            "let f:fn(A)->A=keep;let x:B=B{raw:1};let y:A=f(x);",
            "let x:A=A{raw:1};let y:B=keep(x);",
        ] {
            let source=format!("module callbacks;@transparent struct A{{raw:u64}}@transparent struct B{{raw:u64}}fn keep(x:A)->A{{return x;}}fn other(x:B)->B{{return x;}}unsafe fn bad()->u64{{{body}return 0;}}");
            assert!(crate::ocore::parser::parse("callbacks.oc", &source).is_ok());
            rejected(&source);
        }
        for abi in ["C", "sysv64"] {
            for item in [
                format!("extern \"{abi}\" fn bad(x:A)->u64;"),
                format!("extern \"{abi}\" fn bad()->A;"),
                format!("static BAD:extern \"{abi}\" fn(A)->A=keep;"),
            ] {
                let source=format!("module foreign;@transparent struct A{{raw:u64}}fn keep(x:A)->A{{return x;}}{item}");
                assert!(crate::ocore::parser::parse("foreign.oc", &source).is_ok());
                rejected(&source);
            }
        }
        assert!(rejected(
            "module interrupts;@transparent struct A{raw:u64}@interrupt unsafe fn bad(x:A)->void{}"
        )
        .message
        .contains("fn() -> void"));
    }

    #[test]
    fn portable_c_definitions_and_relocatable_callbacks_keep_their_signature() {
        let program = checked(
            r#"
module callbacks;
@export @no_mangle
extern "C" fn add(value: u64) -> u64 { return value + 1; }
static TABLE: [extern "C" fn(u64) -> u64; 1] = [add];
const CALLBACK: extern "C" fn(u64) -> u64 = add;
unsafe fn apply() -> u64 { return TABLE[0](CALLBACK(41)); }
"#,
        );
        assert_eq!(program.functions[0].abi, ast::Abi::C);
        assert!(program.functions[0].body.is_some());
        assert!(matches!(
            program.consts[0].value,
            HirConstValue::Function(0)
        ));
        assert!(
            matches!(&program.statics[0].init, HirConstValue::Array(values) if matches!(values[0], HirConstValue::Function(0)))
        );
    }

    #[test]
    fn indirect_calls_require_explicit_unsafe_and_matching_arguments() {
        assert!(
            rejected("module callbacks; fn apply(f: fn(u64)->u64)->u64 { return f(1); }")
                .message
                .contains("indirect function call requires an explicit unsafe block")
        );
        assert!(rejected(
            "module callbacks; unsafe fn apply(f: fn(u64)->u64)->u64 { return f(); }"
        )
        .message
        .contains("takes 1 arguments"));
        assert!(rejected(
            "module callbacks; unsafe fn apply(f: fn(u64)->u64, x:u32)->u64 { return f(x); }"
        )
        .message
        .contains("expected `u64`"));
        assert!(rejected(
            "module callbacks; fn make(x:usize)->fn()->void { return x as fn()->void; }"
        )
        .message
        .contains("requires an explicit unsafe block"));
        assert!(rejected("module callbacks; extern \"C\" fn f(x:u32)->u32; static F:extern \"C\" fn(u64)->u64=f;").message.contains("signature or ABI mismatch"));
    }

    #[test]
    fn callback_locals_can_shadow_predeclared_intrinsics() {
        let program = checked("module callbacks; fn identity(x:u64)->u64{return x;} unsafe fn apply()->u64{let halt:fn(u64)->u64=identity;return halt(42);}");
        let body = program.functions[1].body.as_ref().unwrap();
        assert!(matches!(
            &body.stmts[1].kind,
            HirStmtKind::Return(Some(HirExpr {
                kind: HirExprKind::CallIndirect { .. },
                ..
            }))
        ));
    }

    #[test]
    fn signed_negative_literals_accept_the_minimum_and_reject_overflow() {
        checked("module numbers; fn a()->i8{return -128;} fn b()->i16{return -32768;} fn c()->i64{return -9223372036854775808;}");
        assert!(rejected("module numbers; fn bad()->i8{return -129;}")
            .message
            .contains("negative integer literal does not fit"));
    }

    #[test]
    fn compare_exchange_checks_all_success_failure_order_pairs() {
        let names = ["relaxed", "acquire", "release", "acq_rel", "seq_cst"];
        for (success, s) in names.iter().enumerate() {
            for (failure, f) in names.iter().enumerate() {
                let source = format!("module orders; unsafe fn test(p:*mut u64)->u64{{return atomic_compare_exchange(p,1,2,{s},{f});}}");
                let ast = parser::parse("orders.oc", &source).unwrap();
                let result = check(&[("orders.oc".into(), ast)]);
                let valid = match success {
                    0 | 2 => failure == 0,
                    1 | 3 => matches!(failure, 0 | 1),
                    4 => matches!(failure, 0 | 1 | 4),
                    _ => unreachable!(),
                };
                assert_eq!(result.is_ok(), valid, "{s}/{f}: {result:?}");
            }
        }
    }

    #[test]
    fn portable_c_float_crossings_stay_explicitly_unsupported() {
        assert!(rejected("module floats; extern \"C\" fn f(x:f64)->f64;")
            .message
            .contains("current scalar C ABI"));
    }

    #[test]
    fn function_addresses_remain_safe_but_callable_reinterpretations_do_not() {
        checked("module addresses; fn f()->void{} fn address()->usize{return f as usize;}");
        assert!(rejected(
            "module addresses; fn f()->void{} fn bad()->fn(u64)->void{return f as fn(u64)->void;}"
        )
        .message
        .contains("signature or ABI cast"));
        assert!(rejected(
            "module addresses; fn f()->void{} fn bad()->*const u8{return f as *const u8;}"
        )
        .message
        .contains("requires an explicit unsafe block"));
    }

    #[test]
    fn nested_never_expressions_terminate_and_conditional_rhs_does_not() {
        checked("module divergence; extern \"C\" fn stop()->never; fn pass(x:u64)->u64{return x;} fn a()->u64{let x:u64=stop();} fn b()->u64{pass(stop());} fn c()->u64{let x:[u64;0]=[stop();0];}");
        assert!(rejected("module divergence; extern \"C\" fn stop()->never; fn a(flag:bool)->bool{flag && stop();}").message.contains("return"));
        assert!(rejected("module divergence; fn a()->u64{loop{break;}}")
            .message
            .contains("return"));
    }

    #[test]
    fn computes_struct_and_enum_layouts() {
        let program = checked(
            r#"
module layout;
struct S { a: u8, b: u64, c: u16 }
enum E { none, one(u64), pair(u32, u32) }
"#,
        );
        let s = &program.types.structs[0];
        assert_eq!(
            s.fields.iter().map(|f| f.offset).collect::<Vec<_>>(),
            vec![0, 8, 16]
        );
        assert_eq!(s.layout, Layout { size: 24, align: 8 });
        let e = &program.types.enums[0];
        assert_eq!(e.payload_offset, 8);
        assert_eq!(e.layout, Layout { size: 16, align: 8 });
    }

    #[test]
    fn unsafe_is_enforced() {
        let ast = parser::parse(
            "test.oc",
            r#"
module safety;
fn bad(p: *mut u64) -> u64 { return *p; }
"#,
        )
        .unwrap();
        let err = check(&[("test.oc".into(), ast)]).unwrap_err();
        assert!(err.message.contains("unsafe"));
    }

    #[test]
    fn statically_checks_functions_and_control_flow() {
        let program = checked(
            r#"
module math;
fn add(a: u64, b: u64) -> u64 { return a + b; }
fn sum(n: u64) -> u64 {
    let mut i: u64 = 0;
    let mut total: u64 = 0;
    while i < n { total += i; i += 1; }
    return total;
}
"#,
        );
        assert_eq!(program.functions.len(), 2);
        assert_eq!(program.functions[1].locals.len(), 3);
    }

    #[test]
    fn accepts_functions_ending_in_never_calls() {
        let program = checked(
            r#"
module termination;
fn diverge() -> never { loop {} }
fn never_from_call() -> never { diverge(); }
fn value_from_call() -> u64 { diverge(); }
"#,
        );
        assert_eq!(program.functions.len(), 3);
    }

    #[test]
    fn still_rejects_never_functions_that_can_fall_through() {
        let error = rejected(
            r#"
module termination;
fn bad() -> never {}
"#,
        );
        assert!(error
            .message
            .contains("function returning `never` must not fall through"));
    }

    #[test]
    fn rejects_every_floating_point_comparison() {
        for op in ["==", "!=", "<", "<=", ">", ">="] {
            let source = format!(
                r#"
module floats;
fn compare(lhs: f64, rhs: f64) -> bool {{ return lhs {op} rhs; }}
"#
            );
            let error = rejected(&source);
            assert!(
                error.message.contains("floating-point comparison"),
                "operator {op} produced: {}",
                error.message
            );
        }
    }

    #[test]
    fn rejects_casts_to_and_from_floating_point_types() {
        for function in [
            "fn bad(value: u64) -> f64 { return value as f64; }",
            "fn bad(value: f64) -> u64 { return value as u64; }",
            "fn bad(value: f32) -> f64 { return value as f64; }",
        ] {
            let source = format!("module floats;\n{function}\n");
            let error = rejected(&source);
            assert!(
                error.message.contains("floating-point cast"),
                "{function} produced: {}",
                error.message
            );
        }
    }

    #[test]
    fn rejects_floats_at_the_sysv64_abi_boundary() {
        let error = rejected(
            r#"
module floats;
extern "sysv64" fn foreign(value: f64) -> f64;
"#,
        );
        assert!(error.message.contains("v0.1 sysv64 ABI"));
    }

    #[test]
    fn retains_supported_non_float_scalar_operations() {
        let program = checked(
            r#"
module scalar;
fn equal_bool(lhs: bool, rhs: bool) -> bool { return lhs == rhs; }
fn less_integer(lhs: i64, rhs: i64) -> bool { return lhs < rhs; }
fn widen(value: u8) -> u64 { return value as u64; }
fn equal_pointer(lhs: *const u8, rhs: *const u8) -> bool { return lhs == rhs; }
"#,
        );
        assert_eq!(program.functions.len(), 4);
    }

    #[test]
    fn accepts_integer_shift_counts_with_different_types() {
        let program = checked(
            r#"
module shifts;
fn right(value: u64, count: usize) -> u64 { return value >> count; }
fn left(value: u32, count: u8) -> u32 { return value << count; }
fn compound(value: u64, count: usize) -> u64 {
    let mut result: u64 = value;
    result >>= count;
    return result;
}
"#,
        );
        assert_eq!(program.functions.len(), 3);
    }

    #[test]
    fn static_and_const_integer_literals_obey_contextual_ranges() {
        let program = checked(
            "module constants; const SMALL:u8=255; static BYTE:i8=-128; \
             static HALF:i16=-32768; static WORD:i32=-2147483648; \
             static DOUBLE:i64=-9223372036854775808; static INDEX:isize=-9223372036854775808; \
             static WRAPPED:u8=-1; static TABLE:[i8;3]=[-128,-1,127];",
        );
        let integers: Vec<_> = program.statics[..6]
            .iter()
            .map(|item| match item.init {
                HirConstValue::Integer(value) => value,
                _ => panic!("expected integer constant"),
            })
            .collect();
        assert_eq!(
            integers,
            [
                128u64.wrapping_neg(),
                32768u64.wrapping_neg(),
                2147483648u64.wrapping_neg(),
                1u64 << 63,
                1u64 << 63,
                u64::MAX
            ]
        );
        assert!(matches!(
            program.consts[0].value,
            HirConstValue::Integer(255)
        ));
        for item in [
            "static VALUE:u8=256;",
            "const VALUE:u16=65536;",
            "static VALUE:i8=128;",
            "static VALUE:i16=32768;",
            "static VALUE:i32=2147483648;",
            "static VALUE:i8=-129;",
            "const VALUE:i16=-32769;",
            "static VALUE:i32=-2147483649;",
            "static VALUE:i64=-9223372036854775809;",
            "static VALUE:isize=-9223372036854775809;",
            "static VALUE:u8=-256;",
            "static VALUE:[u8;1]=[256];",
        ] {
            let error = rejected(&format!("module constants; {item}"));
            assert!(
                error.message.contains("does not fit"),
                "{item}: {}",
                error.message
            );
        }
    }

    #[test]
    fn rejects_types_that_the_machine_backend_cannot_encode() {
        let aggregate_abi_error = rejected(
            r#"
module guards;
struct Pair { left: u64, right: u64 }
fn bad_parameter(value: Pair) -> void {}
"#,
        );
        assert!(aggregate_abi_error.message.contains("current call ABI"));

        let asm_error = rejected(
            r#"
module guards;
unsafe fn bad_asm(value: f64) -> void {
    asm!("nop", in("rax") value);
}
"#,
        );
        assert!(asm_error.message.contains("non-floating scalar"));

        let volatile_error = rejected(
            r#"
module guards;
struct Pair { left: u64, right: u64 }
unsafe fn bad_volatile(pointer: *const Pair) -> void {
    let value: Pair = volatile_load(pointer);
}
"#,
        );
        assert!(volatile_error.message.contains("scalar pointee"));

        let interrupt_error = rejected(
            r#"
module guards;
@interrupt @no_mangle
unsafe fn irq() -> void {}
unsafe fn bad_call() -> void { irq(); }
"#,
        );
        assert!(interrupt_error
            .message
            .contains("cannot be called directly"));
    }
}
