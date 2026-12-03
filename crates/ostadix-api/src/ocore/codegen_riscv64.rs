//! RV64GC freestanding assembly generation from typed SSA MIR.
//!
//! Scalar arguments and results use the integer LP64 psABI. O-core keeps unsigned
//! narrow SSA values zero extended internally, and performs the psABI-required
//! 32-bit sign extension at call/return boundaries. Aggregate values stay in
//! memory and cross calls through pointers, as required by the current type checker.
//!
//! s0 records the incoming stack pointer and s1 addresses an aligned local frame.
//! All callee-saved integer registers are preserved, including those used by asm.
//! Atomic lowering deliberately provides stronger ordering than relaxed/acquire/
//! release requests. Subword RMW operations use a masked 32-bit LR/SC loop.
//! Supervisor intrinsics address sstatus/SFENCE.VMA; machine trap entry remains
//! explicit operand-free @naked assembly rather than an invented interrupt ABI.
//!
//! Block-level jumps use `j` (JAL, +-1 MiB) in a function whose emitted text is
//! bounded below `NEAR_CODE_LIMIT`; a function without that bound is emitted
//! again with `jump LABEL, t6` (AUIPC+JALR, +-2 GiB) at every block-level
//! transfer. See `near_code_bound`.
//!
//! References: RISC-V ELF psABI (integer calling convention), and the RISC-V
//! Unprivileged/Privileged ISA specifications published by RISC-V International.

use std::fmt::Write as _;

use super::ast::{Abi, BinaryOp, UnaryOp};
use super::hir::*;
use super::mir::*;
use super::{Diagnostic, Span};

pub fn emit_assembly(hir: &HirProgram, mir: &MirProgram) -> Result<String, Diagnostic> {
    emit_assembly_with_function_sections(hir, mir, false)
}

pub(crate) fn emit_assembly_with_function_sections(
    hir: &HirProgram,
    mir: &MirProgram,
    function_sections: bool,
) -> Result<String, Diagnostic> {
    emit_assembly_with_object_sections(hir, mir, function_sections, false)
}

pub(crate) fn emit_assembly_with_object_sections(
    hir: &HirProgram,
    mir: &MirProgram,
    function_sections: bool,
    data_sections: bool,
) -> Result<String, Diagnostic> {
    let mut out = String::new();
    out.push_str(".file \"ocore\"\n.option push\n.option norelax\n");
    emit_statics(hir, &mut out, data_sections)?;
    let templates_may_define_macros = templates_may_define_macros(mir);
    let mut array_helpers = std::collections::BTreeSet::new();
    let mut label_bias = 0;
    for function in &mir.functions {
        let mut codegen = FunctionCodegen::new(hir, function)?;
        codegen.label_bias = label_bias;
        array_helpers.extend(codegen.arrays.helper_shapes.iter().copied());
        label_bias += codegen.emit(&mut out, function_sections, templates_may_define_macros)?;
    }
    if !array_helpers.is_empty() {
        let start = out.len();
        emit_array_helpers(&array_helpers, JumpRange::Near, &mut out);
        if templates_may_define_macros || near_code_bound(&out[start..]).is_none() {
            out.truncate(start);
            emit_array_helpers(&array_helpers, JumpRange::Far, &mut out);
        }
    }
    out.push_str(".option pop\n.section .note.GNU-stack,\"\",@progbits\n");
    Ok(out)
}

fn emit_statics(hir: &HirProgram, out: &mut String, data_sections: bool) -> Result<(), Diagnostic> {
    for static_ in &hir.statics {
        let layout = hir
            .types
            .checked_layout(static_.ty)
            .map_err(codegen_error)?;
        if let Some(section) = static_.attrs.link_section.as_deref() {
            // An explicit section is part of the source's placement contract.
            writeln!(out, ".section {section}").unwrap();
        } else if data_sections {
            let (section, flags) = if static_.mutable {
                (".data", "aw")
            } else {
                (".rodata", "a")
            };
            writeln!(
                out,
                ".section {section}.ocore_static.{},\"{flags}\"",
                static_.symbol
            )
            .unwrap();
        } else {
            let section = if static_.mutable { ".data" } else { ".rodata" };
            writeln!(out, ".section {section}").unwrap();
        }
        let align = static_.attrs.align.unwrap_or(layout.align);
        writeln!(out, ".balign {align}").unwrap();
        if static_.attrs.export || static_.public {
            writeln!(out, ".globl {}", static_.symbol).unwrap();
        } else {
            writeln!(out, ".local {}", static_.symbol).unwrap();
        }
        writeln!(out, ".type {}, @object", static_.symbol).unwrap();
        writeln!(out, "{}:", static_.symbol).unwrap();
        emit_const(hir, static_.ty, &static_.init, out)?;
        writeln!(out, ".size {}, .-{}", static_.symbol, static_.symbol).unwrap();
    }
    Ok(())
}

fn emit_const(
    hir: &HirProgram,
    ty: TypeId,
    value: &HirConstValue,
    out: &mut String,
) -> Result<(), Diagnostic> {
    match (value, &hir.types.types[ty]) {
        (HirConstValue::Function(id), Type::Function { abi, .. }) => {
            if matches!(abi, Abi::SysV64 | Abi::Interrupt) {
                return Err(codegen_error(
                    "function-pointer constant uses an unsupported RISC-V ABI",
                ));
            }
            let target = hir
                .functions
                .get(*id)
                .ok_or_else(|| codegen_error("invalid function-pointer constant"))?;
            writeln!(out, ".quad {}", target.symbol).unwrap();
        }
        (HirConstValue::Integer(value), Type::Int { .. } | Type::Usize | Type::Isize) => {
            emit_integer(hir.types.layout(ty).size, *value, out)?;
        }
        (HirConstValue::Bool(value), Type::Bool) => {
            emit_integer(hir.types.layout(ty).size, u64::from(*value), out)?;
        }
        (HirConstValue::Bytes(bytes), Type::Array { element, len })
            if bytes.len() as u64 == *len
                && matches!(
                    hir.types.types[*element],
                    Type::Int {
                        signed: false,
                        bits: 8
                    }
                ) =>
        {
            if bytes.is_empty() {
                out.push_str(".zero 0\n");
            } else {
                out.push_str(".byte ");
                for (index, byte) in bytes.iter().enumerate() {
                    if index != 0 {
                        out.push_str(", ");
                    }
                    write!(out, "{byte}").unwrap();
                }
                out.push('\n');
            }
        }
        (HirConstValue::Array(values), Type::Array { element, len })
            if values.len() as u64 == *len =>
        {
            for value in values {
                emit_const(hir, *element, value, out)?;
            }
        }
        (HirConstValue::Repeat(value, count), Type::Array { element, len }) if count == len => {
            for _ in 0..*count {
                emit_const(hir, *element, value, out)?;
            }
        }
        (HirConstValue::Struct(id, values), Type::Struct(expected))
            if id == expected && values.len() == hir.types.structs[*id].fields.len() =>
        {
            let def = &hir.types.structs[*id];
            let mut cursor = 0u64;
            for (field, value) in def.fields.iter().zip(values) {
                if field.offset > cursor {
                    writeln!(out, ".zero {}", field.offset - cursor).unwrap();
                }
                emit_const(hir, field.ty, value, out)?;
                cursor = field.offset + hir.types.layout(field.ty).size;
            }
            if def.layout.size > cursor {
                writeln!(out, ".zero {}", def.layout.size - cursor).unwrap();
            }
        }
        (HirConstValue::Enum(id, variant, payload), Type::Enum(expected))
            if id == expected
                && hir.types.enums[*id]
                    .variants
                    .get(*variant)
                    .is_some_and(|definition| definition.payload.len() == payload.len()) =>
        {
            let def = &hir.types.enums[*id];
            emit_integer(def.tag_size, *variant as u64, out)?;
            if def.payload_offset > def.tag_size {
                writeln!(out, ".zero {}", def.payload_offset - def.tag_size).unwrap();
            }
            let variant_def = &def.variants[*variant];
            let mut cursor = 0u64;
            for (payload_ty, value) in variant_def.payload.iter().zip(payload) {
                let layout = hir.types.layout(*payload_ty);
                let next = align_up(cursor, layout.align);
                if next > cursor {
                    writeln!(out, ".zero {}", next - cursor).unwrap();
                }
                emit_const(hir, *payload_ty, value, out)?;
                cursor = next + layout.size;
            }
            let used = def.payload_offset + cursor;
            if def.layout.size > used {
                writeln!(out, ".zero {}", def.layout.size - used).unwrap();
            }
        }
        (HirConstValue::Zero, _) => {
            writeln!(out, ".zero {}", hir.types.layout(ty).size).unwrap();
        }
        _ => return Err(codegen_error("constant/type mismatch during data emission")),
    }
    Ok(())
}

fn emit_integer(size: u64, value: u64, out: &mut String) -> Result<(), Diagnostic> {
    match size {
        1 => writeln!(out, ".byte {}", value as u8).unwrap(),
        2 => writeln!(out, ".2byte {}", value as u16).unwrap(),
        4 => writeln!(out, ".4byte {}", value as u32).unwrap(),
        8 => writeln!(out, ".8byte {value}").unwrap(),
        _ => return Err(codegen_error(format!("cannot emit {size}-byte scalar"))),
    }
    Ok(())
}

fn emit_array_helpers(
    shapes: &std::collections::BTreeSet<ArrayHelperShape>,
    range: JumpRange,
    out: &mut String,
) {
    out.push_str(".section .text.ocore_fn.__array_bounds,\"ax\",@progbits\n.balign 16\n.type .L_ocore_array_bounds,@function\n.L_ocore_array_bounds:\n");
    for shape in shapes {
        writeln!(out, "{}:", shape.label()).unwrap();
        emit_u64("a2", shape.len, out);
        emit_u64("a3", shape.size, out);
        let target = format!(
            ".L_ocore_array_bounds_{}",
            if shape.signed { "signed" } else { "unsigned" }
        );
        // Only a0-a3 (and ra) are live here; the shared body writes t0 before
        // reading it on every path, so t0 is free for the far form.
        match range {
            JumpRange::Near => writeln!(out, "  j {target}").unwrap(),
            JumpRange::Far => writeln!(out, "  jump {target}, t0").unwrap(),
        }
    }
    out.push_str(".L_ocore_array_bounds_signed:\n  bltz a1, .L_ocore_array_bounds_trap\n.L_ocore_array_bounds_unsigned:\n  bgeu a1, a2, .L_ocore_array_bounds_trap\n  mulhu t0, a1, a3\n  bnez t0, .L_ocore_array_bounds_trap\n  mul t0, a1, a3\n  add t1, a0, t0\n  bltu t1, a0, .L_ocore_array_bounds_trap\n  mv a0, t1\n  ret\n.L_ocore_array_bounds_trap:\n  unimp\n.size .L_ocore_array_bounds, .-.L_ocore_array_bounds\n");
}

struct FrameLayout {
    locals: Vec<u64>,
    values: Vec<u64>,
    size: u64,
    align: u64,
}

impl FrameLayout {
    fn new(types: &TypeContext, function: &MirFunction) -> Result<Self, Diagnostic> {
        let mut cursor = 0u64;
        let mut align = 16u64;
        let mut locals = Vec::new();
        for ty in &function.local_types {
            let layout = types.checked_layout(*ty).map_err(codegen_error)?;
            align = align.max(layout.align);
            // Slots extend downward from an aligned frame base: align their
            // beginning (the negative offset), rather than the prior cursor.
            cursor = checked_align_up(
                cursor
                    .checked_add(layout.size.max(1))
                    .ok_or_else(|| codegen_error("local frame size overflow"))?,
                layout.align.max(1),
            )?;
            locals.push(cursor);
        }
        let mut values = Vec::new();
        for _ in &function.values {
            cursor = checked_align_up(
                cursor
                    .checked_add(8)
                    .ok_or_else(|| codegen_error("SSA frame size overflow"))?,
                8,
            )?;
            values.push(cursor);
        }
        Ok(Self {
            locals,
            values,
            size: checked_align_up(cursor, align)?,
            align,
        })
    }
}

struct FunctionCodegen<'a> {
    hir: &'a HirProgram,
    mir: &'a MirFunction,
    source: &'a HirFunction,
    frame: FrameLayout,
    label_prefix: String,
    arrays: ArrayLowering,
    /// Bytes the far re-emission of earlier functions added to the output.
    /// Array check labels are numbered by output length less this bias, so a
    /// near function's labels do not depend on whether an earlier one is far.
    label_bias: usize,
}

impl<'a> FunctionCodegen<'a> {
    fn new(hir: &'a HirProgram, mir: &'a MirFunction) -> Result<Self, Diagnostic> {
        let source = &hir.functions[mir.source];
        Ok(Self {
            hir,
            mir,
            source,
            frame: FrameLayout::new(&hir.types, mir)?,
            label_prefix: format!(".L_ocore_riscv64_{}", mir.source),
            arrays: ArrayLowering::new(&hir.types, mir),
            label_bias: 0,
        })
    }

    /// Emits the function with near jumps, and again with far jumps when its
    /// emitted text has no bound under `NEAR_CODE_LIMIT`. The near emission is
    /// written in place, so labels derived from the output length are those a
    /// single emission gives. Returns the bytes the far form added (zero for a
    /// near function).
    fn emit(
        &self,
        out: &mut String,
        function_sections: bool,
        templates_may_define_macros: bool,
    ) -> Result<usize, Diagnostic> {
        let start = out.len();
        self.emit_with_range(out, function_sections, JumpRange::Near)?;
        if !self.source.attrs.naked
            && (templates_may_define_macros || near_code_bound(&out[start..]).is_none())
        {
            let near = out.len() - start;
            out.truncate(start);
            self.emit_with_range(out, function_sections, JumpRange::Far)?;
            // Every far form is longer than its near form.
            return Ok(out.len() - start - near);
        }
        Ok(0)
    }

    fn emit_with_range(
        &self,
        out: &mut String,
        function_sections: bool,
        range: JumpRange,
    ) -> Result<(), Diagnostic> {
        if self.source.attrs.interrupt || self.source.abi == Abi::Interrupt {
            return Err(codegen_error("RISC-V interrupt ABI requires an explicit trap-frame convention; use operand-free @naked assembly"));
        }
        self.require_native_abi(&self.source.abi)?;
        let default_section =
            function_sections.then(|| format!(".text.ocore_fn.{}", self.source.symbol));
        let section = self
            .source
            .attrs
            .link_section
            .as_deref()
            .or(default_section.as_deref())
            .unwrap_or(".text");
        writeln!(out, ".section {section},\"ax\",@progbits").unwrap();
        writeln!(out, ".balign {}", self.source.attrs.align.unwrap_or(16)).unwrap();
        writeln!(
            out,
            ".{} {}",
            if self.source.attrs.export || self.source.public {
                "globl"
            } else {
                "local"
            },
            self.source.symbol
        )
        .unwrap();
        writeln!(
            out,
            ".type {}, @function\n{}:",
            self.source.symbol, self.source.symbol
        )
        .unwrap();
        if self.source.attrs.naked {
            self.emit_naked(out)?;
        } else {
            out.push_str("  addi sp, sp, -112\n  sd ra, 104(sp)\n  sd s0, 96(sp)\n");
            for index in 1..=11 {
                writeln!(out, "  sd s{index}, {}(sp)", 96 - index * 8).unwrap();
            }
            out.push_str("  addi s0, sp, 112\n");
            if self.frame.align > 16 {
                emit_u64("t6", self.frame.align.wrapping_neg(), out);
                out.push_str("  and sp, sp, t6\n");
            }
            out.push_str("  mv s1, sp\n");
            self.reserve_stack(out);
            self.store_parameters(out)?;
            emit_jump(
                range,
                &format!("{}_bb{}", self.label_prefix, self.mir.entry),
                out,
            );
            for (block_id, block) in self.mir.blocks.iter().enumerate() {
                writeln!(out, "{}_bb{}:", self.label_prefix, block_id).unwrap();
                for (instruction_index, instruction) in block.instructions.iter().enumerate() {
                    if !matches!(instruction, Instruction::Phi { .. }) {
                        self.emit_instruction(block_id, instruction_index, instruction, out)?;
                    }
                }
                self.emit_terminator(block_id, &block.terminator, range, out)?;
            }
        }
        writeln!(
            out,
            ".size {}, .-{}",
            self.source.symbol, self.source.symbol
        )
        .unwrap();
        Ok(())
    }

    fn require_native_abi(&self, abi: &Abi) -> Result<(), Diagnostic> {
        if *abi == Abi::SysV64 {
            return Err(codegen_error("extern \"sysv64\" is the AMD64 System V ABI and is unsupported on RISC-V; use extern \"C\" or extern \"ocore\""));
        }
        if *abi == Abi::Interrupt {
            return Err(codegen_error(
                "interrupt functions cannot be used as ordinary RISC-V calls",
            ));
        }
        Ok(())
    }

    fn emit_naked(&self, out: &mut String) -> Result<(), Diagnostic> {
        for block in &self.mir.blocks {
            for instruction in &block.instructions {
                match instruction {
                    Instruction::Asm {
                        template, operands, ..
                    } if operands.is_empty() => {
                        emit_asm_template(template, out)?;
                    }
                    Instruction::Const { .. } => {}
                    _ => {
                        return Err(codegen_error(
                            "@naked function bodies may contain only operand-free asm!",
                        ))
                    }
                }
            }
        }
        Ok(())
    }

    fn reserve_stack(&self, out: &mut String) {
        emit_stack_adjust(self.frame.size, false, out);
    }

    fn store_parameters(&self, out: &mut String) -> Result<(), Diagnostic> {
        for (index, local) in self.source.params.iter().enumerate() {
            let ty = self.source.locals[*local].ty;
            self.require_call_scalar_type(ty, self.source.abi, "function parameter")?;
            let register = if index < 8 {
                format!("a{index}")
            } else {
                emit_base_offset("t5", "s0", (index - 8) as u64 * 8, out);
                out.push_str("  ld t0, 0(t5)\n");
                "t0".into()
            };
            self.store_reg_to_frame(&register, self.frame.locals[*local], ty, out)?;
        }
        Ok(())
    }

    fn load_array_base(
        &self,
        base: ValueId,
        register: &str,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        if let Some(place) = &self.arrays.base_places[base] {
            self.place_address(place, register, out)
        } else {
            self.load_value(base, register, out);
            Ok(())
        }
    }

    fn store_array_result(
        &self,
        dst: ValueId,
        address: &str,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        if let Some((loaded, place)) = &self.arrays.adjacent_loads[dst] {
            validate_value_place(self.hir, self.mir, place).map_err(codegen_error)?;
            self.require_same_type(
                self.mir.values[*loaded],
                place.ty,
                "fused array load result",
            )?;
            self.require_value_scalar_type(place.ty, "fused array load")?;
            self.load_place_memory("t0", address, place, out)?;
            self.store_value(*loaded, "t0", out);
        } else {
            self.store_value(dst, address, out);
        }
        Ok(())
    }

    fn emit_instruction(
        &self,
        block_id: BlockId,
        instruction_index: usize,
        instruction: &Instruction,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        match instruction {
            Instruction::Const { dst, value } => {
                if self.hir.types.is_float(self.mir.values[*dst]) {
                    return Err(codegen_error(
                        "floating-point constant escaped O-core type checking",
                    ));
                }
                if !matches!(
                    self.hir.types.types[self.mir.values[*dst]],
                    Type::Void | Type::Never
                ) {
                    self.require_scalar_type(self.mir.values[*dst], "constant result")?;
                }
                if self.arrays.omit_constants[*dst] {
                    return Ok(());
                }
                emit_u64("t0", *value, out);
                self.normalize_scalar("t0", self.mir.values[*dst], out)?;
                self.store_value(*dst, "t0", out);
            }
            Instruction::FunctionAddress { dst, function } => {
                self.validate_function_address(*dst, *function)?;
                emit_symbol_address("t0", &self.hir.functions[*function].symbol, out);
                self.store_value(*dst, "t0", out);
            }
            Instruction::CheckedArrayElementAddress {
                dst,
                base,
                index,
                array,
            } => {
                let (len, size) = validate_checked_array_address(
                    &self.hir.types,
                    self.mir,
                    *dst,
                    *base,
                    *index,
                    *array,
                )
                .map_err(codegen_error)?;
                let label = format!(
                    "{}_array_{}",
                    self.label_prefix,
                    out.len() - self.label_bias
                );
                let plan = array_index_plan(
                    &self.hir.types.types[self.mir.values[*index]],
                    local_constant_before(
                        &self.arrays.constants,
                        *index,
                        block_id,
                        instruction_index,
                    ),
                    len,
                    size,
                );
                match plan {
                    ArrayIndexPlan::Trap => {
                        out.push_str("  unimp\n");
                        return Ok(());
                    }
                    ArrayIndexPlan::Offset(offset) => {
                        self.load_array_base(*base, "a0", out)?;
                        if offset != 0 {
                            emit_u64("t0", offset, out);
                            writeln!(out, "  add t1, a0, t0\n  bgeu t1, a0, {label}_done\n  unimp\n{label}_done:\n  mv a0, t1").unwrap();
                        }
                        self.store_array_result(*dst, "a0", out)?;
                        return Ok(());
                    }
                    ArrayIndexPlan::Dynamic => {}
                }
                self.load_array_base(*base, "a0", out)?;
                self.load_value(*index, "a1", out);
                let shape = ArrayHelperShape {
                    signed: is_signed(&self.hir.types.types[self.mir.values[*index]]),
                    len,
                    size,
                };
                if self.source.attrs.link_section.is_some() {
                    // Keep inserted checks in the source's executable domain.
                    emit_u64("a2", shape.len, out);
                    emit_u64("a3", shape.size, out);
                    if shape.signed {
                        writeln!(out, "  bltz a1, {label}_trap").unwrap();
                    }
                    writeln!(out, "  bgeu a1, a2, {label}_trap\n  mulhu t0, a1, a3\n  bnez t0, {label}_trap\n  mul t0, a1, a3\n  add t1, a0, t0\n  bltu t1, a0, {label}_trap\n  mv a0, t1\n  j {label}_done\n{label}_trap:\n  unimp\n{label}_done:").unwrap();
                } else {
                    writeln!(out, "  call {}", shape.label()).unwrap();
                }
                self.store_array_result(*dst, "a0", out)?;
            }
            Instruction::AddressOf { dst, place } => {
                let Type::Pointer { pointee, .. } = self.hir.types.types[self.mir.values[*dst]]
                else {
                    return Err(codegen_error("address result is not a pointer"));
                };
                if pointee != place.ty {
                    return Err(codegen_error("address result pointee type mismatch"));
                }
                if self.arrays.base_places[*dst].is_some() {
                    validate_value_place(self.hir, self.mir, place).map_err(codegen_error)?;
                    return Ok(());
                }
                self.place_address(place, "t1", out)?;
                self.store_value(*dst, "t1", out);
            }
            Instruction::Load {
                dst,
                place,
                volatile,
            } => {
                self.require_same_type(self.mir.values[*dst], place.ty, "load result")?;
                self.require_value_scalar_type(place.ty, "load")?;
                if self.arrays.skip_loads[block_id][instruction_index] {
                    validate_value_place(self.hir, self.mir, place).map_err(codegen_error)?;
                    return Ok(());
                }
                self.place_address(place, "t1", out)?;
                if *volatile {
                    self.guard_volatile_alignment("t1", place, out);
                    self.load_memory("t0", "t1", place.ty, out)?;
                } else {
                    self.load_place_memory("t0", "t1", place, out)?;
                }
                self.store_value(*dst, "t0", out);
            }
            Instruction::Store {
                place,
                value,
                volatile,
            } => {
                self.require_same_type(self.mir.values[*value], place.ty, "store value")?;
                self.require_value_scalar_type(place.ty, "store")?;
                self.load_value(*value, "t0", out);
                self.place_address(place, "t1", out)?;
                if *volatile {
                    self.guard_volatile_alignment("t1", place, out);
                    self.store_memory("t0", "t1", place.ty, out)?;
                } else {
                    self.store_place_memory("t0", "t1", place, out)?;
                }
            }
            Instruction::Copy {
                destination,
                source,
                size,
            } => {
                if destination.ty != source.ty
                    || *size != self.hir.types.layout(destination.ty).size
                {
                    return Err(codegen_error("aggregate copy type or size mismatch"));
                }
                if *size != 0 {
                    let label = format!(
                        "{}_bb{}_copy{}",
                        self.label_prefix, block_id, instruction_index
                    );
                    self.place_address(destination, "t1", out)?;
                    self.place_address(source, "t2", out)?;
                    emit_u64("t3", *size, out);
                    writeln!(out, "  bltu t1, t2, {label}_forward\n  add t4, t2, t3\n  bgeu t1, t4, {label}_forward\n  add t1, t1, t3\n  add t2, t2, t3\n{label}_backward:").unwrap();
                    out.push_str("  addi t1, t1, -1\n  addi t2, t2, -1\n  lbu t0, 0(t2)\n  sb t0, 0(t1)\n  addi t3, t3, -1\n");
                    writeln!(
                        out,
                        "  bnez t3, {label}_backward\n  j {label}_done\n{label}_forward:"
                    )
                    .unwrap();
                    out.push_str("  lbu t0, 0(t2)\n  sb t0, 0(t1)\n  addi t1, t1, 1\n  addi t2, t2, 1\n  addi t3, t3, -1\n");
                    writeln!(out, "  bnez t3, {label}_forward\n{label}_done:").unwrap();
                }
            }
            Instruction::Unary { dst, op, operand } => {
                self.validate_unary(*dst, *op, *operand)?;
                self.load_value(*operand, "t0", out);
                match op {
                    UnaryOp::Neg => out.push_str("  neg t0, t0\n"),
                    UnaryOp::Not => out.push_str("  xori t0, t0, 1\n"),
                    UnaryOp::BitNot => out.push_str("  not t0, t0\n"),
                    UnaryOp::Deref | UnaryOp::AddressOf { .. } => {
                        return Err(codegen_error("place unary operation escaped MIR lowering"));
                    }
                }
                self.normalize_scalar("t0", self.mir.values[*dst], out)?;
                self.store_value(*dst, "t0", out);
            }
            Instruction::Binary { dst, op, lhs, rhs } => {
                self.emit_binary(*dst, *op, *lhs, *rhs, out)?;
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
                let unwrap = matches!(instruction, Instruction::Unwrap { .. });
                validate_representation_copy(
                    &self.hir.types,
                    self.mir,
                    *dst,
                    *value,
                    *wrapper,
                    *repr,
                    unwrap,
                )
                .map_err(codegen_error)?;
                self.load_value(*value, "t0", out);
                self.normalize_scalar("t0", *repr, out)?;
                self.store_value(*dst, "t0", out);
            }
            Instruction::Cast {
                dst,
                value,
                from,
                to,
            } => {
                self.require_same_type(self.mir.values[*value], *from, "cast source")?;
                self.require_same_type(self.mir.values[*dst], *to, "cast result")?;
                self.require_scalar_type(*from, "cast source")?;
                self.require_scalar_type(*to, "cast result")?;
                validate_callback_cast(&self.hir.types, *from, *to).map_err(codegen_error)?;
                if self.hir.types.is_float(*from) || self.hir.types.is_float(*to) {
                    return Err(codegen_error(
                        "floating-point cast escaped O-core type checking",
                    ));
                }
                self.load_value(*value, "t0", out);
                self.normalize_scalar("t0", *from, out)?;
                self.normalize_scalar("t0", *to, out)?;
                self.store_value(*dst, "t0", out);
            }
            Instruction::Call {
                dst,
                function,
                args,
            } => self.emit_call(*dst, *function, args, out)?,
            Instruction::Intrinsic {
                dst,
                intrinsic,
                args,
            } => self.emit_intrinsic(*dst, *intrinsic, args, out)?,
            Instruction::Phi { .. } => unreachable!(),
            Instruction::CallIndirect { dst, callee, args } => {
                self.emit_indirect_call(*dst, *callee, args, out)?;
            }
            Instruction::Asm {
                template,
                operands,
                options,
            } => self.emit_asm(template, operands, options, out)?,
        }
        Ok(())
    }

    fn validate_function_address(
        &self,
        dst: ValueId,
        function: FunctionId,
    ) -> Result<(), Diagnostic> {
        let target = &self.hir.functions[function];
        if target.abi == Abi::SysV64 {
            return Err(codegen_error(
                "cannot take an AMD64 sysv64 function address on RISC-V RV64",
            ));
        }
        let expected_params = target
            .params
            .iter()
            .map(|local| target.locals[*local].ty)
            .collect::<Vec<_>>();
        for ty in &expected_params {
            self.require_call_scalar_type(*ty, target.abi, "function address parameter")?;
        }
        if !matches!(
            self.hir.types.types[target.result],
            Type::Void | Type::Never
        ) {
            self.require_call_scalar_type(target.result, target.abi, "function address result")?;
        }
        for ty in &expected_params {
            self.require_call_scalar_type(*ty, target.abi, "function address argument")?;
        }
        if !matches!(
            self.hir.types.types[target.result],
            Type::Void | Type::Never
        ) {
            self.require_call_scalar_type(target.result, target.abi, "function address result")?;
        }
        match &self.hir.types.types[self.mir.values[dst]] {
            Type::Function {
                params,
                result,
                abi,
            } if params == &expected_params && *result == target.result && *abi == target.abi => {
                Ok(())
            }
            _ => Err(codegen_error("function address type mismatch")),
        }
    }

    fn validate_unary(
        &self,
        dst: ValueId,
        op: UnaryOp,
        operand: ValueId,
    ) -> Result<(), Diagnostic> {
        let operand_ty = self.mir.values[operand];
        let dst_ty = self.mir.values[dst];
        match op {
            UnaryOp::Neg | UnaryOp::BitNot => {
                self.require_integer_type(operand_ty, "unary operand")?;
                self.require_same_type(dst_ty, operand_ty, "unary result")
            }
            UnaryOp::Not => {
                let bool_ty = self.hir.types.primitive("bool").unwrap();
                self.require_same_type(operand_ty, bool_ty, "logical-not operand")?;
                self.require_same_type(dst_ty, bool_ty, "logical-not result")
            }
            UnaryOp::Deref | UnaryOp::AddressOf { .. } => {
                Err(codegen_error("place unary operation escaped MIR lowering"))
            }
        }
    }

    fn validate_binary(
        &self,
        dst: ValueId,
        op: BinaryOp,
        lhs: ValueId,
        rhs: ValueId,
    ) -> Result<(), Diagnostic> {
        let lhs_ty = self.mir.values[lhs];
        let rhs_ty = self.mir.values[rhs];
        let dst_ty = self.mir.values[dst];
        if self.hir.types.is_float(lhs_ty) || self.hir.types.is_float(rhs_ty) {
            return Err(codegen_error(
                "floating-point binary operation escaped O-core type checking",
            ));
        }
        match op {
            BinaryOp::Add | BinaryOp::Sub
                if matches!(self.hir.types.types[lhs_ty], Type::Pointer { .. }) =>
            {
                self.require_integer_type(rhs_ty, "pointer offset")?;
                self.require_same_type(dst_ty, lhs_ty, "pointer arithmetic result")
            }
            BinaryOp::ShiftLeft | BinaryOp::ShiftRight => {
                self.require_integer_type(lhs_ty, "shifted value")?;
                self.require_integer_type(rhs_ty, "shift count")?;
                self.require_same_type(dst_ty, lhs_ty, "shift result")
            }
            BinaryOp::Add
            | BinaryOp::Sub
            | BinaryOp::Mul
            | BinaryOp::Div
            | BinaryOp::Rem
            | BinaryOp::BitAnd
            | BinaryOp::BitOr
            | BinaryOp::BitXor => {
                self.require_integer_type(lhs_ty, "binary left operand")?;
                self.require_same_type(rhs_ty, lhs_ty, "binary right operand")?;
                self.require_same_type(dst_ty, lhs_ty, "binary result")
            }
            BinaryOp::Eq
            | BinaryOp::NotEq
            | BinaryOp::Less
            | BinaryOp::LessEq
            | BinaryOp::Greater
            | BinaryOp::GreaterEq => {
                self.require_scalar_type(lhs_ty, "comparison operand")?;
                self.require_same_type(rhs_ty, lhs_ty, "comparison right operand")?;
                let bool_ty = self.hir.types.primitive("bool").unwrap();
                self.require_same_type(dst_ty, bool_ty, "comparison result")
            }
            BinaryOp::LogicalAnd | BinaryOp::LogicalOr => Err(codegen_error(
                "logical operator escaped short-circuit lowering",
            )),
        }
    }

    fn emit_binary(
        &self,
        dst: ValueId,
        op: BinaryOp,
        lhs: ValueId,
        rhs: ValueId,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        self.validate_binary(dst, op, lhs, rhs)?;
        self.load_value(lhs, "t0", out);
        self.load_value(rhs, "t1", out);
        let signed = is_signed(&self.hir.types.types[self.mir.values[lhs]]);
        match op {
            BinaryOp::Add | BinaryOp::Sub => {
                if let Type::Pointer { pointee, .. } = self.hir.types.types[self.mir.values[lhs]] {
                    let scale = self.hir.types.layout(pointee).size;
                    if scale != 1 {
                        emit_u64("t2", scale, out);
                        out.push_str("  mul t1, t1, t2\n");
                    }
                }
                writeln!(
                    out,
                    "  {} t0, t0, t1",
                    if op == BinaryOp::Add { "add" } else { "sub" }
                )
                .unwrap();
            }
            BinaryOp::Mul => out.push_str("  mul t0, t0, t1\n"),
            BinaryOp::Div | BinaryOp::Rem => {
                // RV64 DIV/REM have defined nontrapping error values; retain
                // O-core's existing arithmetic trap boundary explicitly.
                out.push_str("  bnez t1, 1f\n  unimp\n1:\n");
                if signed && self.hir.types.layout(self.mir.values[lhs]).size == 8 {
                    emit_u64("t2", 0x8000_0000_0000_0000, out);
                    out.push_str("  bne t0, t2, 2f\n  li t2, -1\n  bne t1, t2, 2f\n  unimp\n2:\n");
                }
                let instruction = match (op, signed) {
                    (BinaryOp::Div, true) => "div",
                    (BinaryOp::Div, false) => "divu",
                    (BinaryOp::Rem, true) => "rem",
                    (BinaryOp::Rem, false) => "remu",
                    _ => unreachable!(),
                };
                writeln!(out, "  {instruction} t0, t0, t1").unwrap();
            }
            BinaryOp::BitAnd => out.push_str("  and t0, t0, t1\n"),
            BinaryOp::BitOr => out.push_str("  or t0, t0, t1\n"),
            BinaryOp::BitXor => out.push_str("  xor t0, t0, t1\n"),
            BinaryOp::ShiftLeft => out.push_str("  sll t0, t0, t1\n"),
            BinaryOp::ShiftRight => out.push_str(if signed {
                "  sra t0, t0, t1\n"
            } else {
                "  srl t0, t0, t1\n"
            }),
            BinaryOp::Eq | BinaryOp::NotEq => {
                out.push_str("  xor t0, t0, t1\n");
                out.push_str(if op == BinaryOp::Eq {
                    "  seqz t0, t0\n"
                } else {
                    "  snez t0, t0\n"
                });
            }
            BinaryOp::Less | BinaryOp::Greater | BinaryOp::LessEq | BinaryOp::GreaterEq => {
                let (left, right) = if matches!(op, BinaryOp::Greater | BinaryOp::LessEq) {
                    ("t1", "t0")
                } else {
                    ("t0", "t1")
                };
                writeln!(
                    out,
                    "  {} t0, {left}, {right}",
                    if signed { "slt" } else { "sltu" }
                )
                .unwrap();
                if matches!(op, BinaryOp::LessEq | BinaryOp::GreaterEq) {
                    out.push_str("  xori t0, t0, 1\n");
                }
            }
            BinaryOp::LogicalAnd | BinaryOp::LogicalOr => {
                return Err(codegen_error(
                    "logical operator escaped short-circuit lowering",
                ))
            }
        }
        self.normalize_scalar("t0", self.mir.values[dst], out)?;
        self.store_value(dst, "t0", out);
        Ok(())
    }

    fn validate_call(
        &self,
        dst: Option<ValueId>,
        function: FunctionId,
        args: &[ValueId],
    ) -> Result<(), Diagnostic> {
        let target = &self.hir.functions[function];
        self.require_native_abi(&target.abi)?;
        if target.attrs.interrupt {
            return Err(codegen_error(
                "interrupt handler reached ordinary RISC-V call lowering",
            ));
        }
        let params = target
            .params
            .iter()
            .map(|local| target.locals[*local].ty)
            .collect::<Vec<_>>();
        self.validate_call_signature(dst, &params, target.result, args, target.abi)
    }

    fn validate_call_signature(
        &self,
        dst: Option<ValueId>,
        params: &[TypeId],
        result: TypeId,
        args: &[ValueId],
        abi: Abi,
    ) -> Result<(), Diagnostic> {
        if args.len() != params.len() {
            return Err(codegen_error("call argument count mismatch"));
        }
        for (value, expected) in args.iter().zip(params) {
            self.require_call_scalar_type(*expected, abi, "call argument")?;
            self.require_same_type(self.mir.values[*value], *expected, "call argument")?;
        }
        let expected =
            (!matches!(self.hir.types.types[result], Type::Void | Type::Never)).then_some(result);
        if expected.is_some() {
            self.require_call_scalar_type(result, abi, "call result")?;
        }
        self.require_optional_result(dst, expected, "call result")
    }

    fn setup_call_args(&self, args: &[ValueId], out: &mut String) -> Result<u64, Diagnostic> {
        let stack_size = align_up(args.len().saturating_sub(8) as u64 * 8, 16);
        emit_stack_adjust(stack_size, false, out);
        for (index, value) in args.iter().enumerate().skip(8) {
            self.load_value(*value, "t0", out);
            self.normalize_abi("t0", self.mir.values[*value], out)?;
            emit_base_offset("t5", "sp", (index - 8) as u64 * 8, out);
            out.push_str("  sd t0, 0(t5)\n");
        }
        for (index, value) in args.iter().take(8).enumerate() {
            let register = format!("a{index}");
            self.load_value(*value, &register, out);
            self.normalize_abi(&register, self.mir.values[*value], out)?;
        }
        Ok(stack_size)
    }

    fn finish_call(
        &self,
        dst: Option<ValueId>,
        stack_size: u64,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        emit_stack_adjust(stack_size, true, out);
        if let Some(dst) = dst {
            if matches!(self.hir.types.types[self.mir.values[dst]], Type::Bool) {
                // Consume the boolean's byte-width representation before
                // canonicalizing. This also tolerates unspecified upper return
                // bits from low-level foreign entry points across supported ISAs.
                out.push_str("  andi a0, a0, 255\n");
            }
            self.normalize_scalar("a0", self.mir.values[dst], out)?;
            self.store_value(dst, "a0", out);
        }
        Ok(())
    }

    fn emit_indirect_call(
        &self,
        dst: Option<ValueId>,
        callee: ValueId,
        args: &[ValueId],
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        let Type::Function {
            params,
            result,
            abi,
        } = &self.hir.types.types[self.mir.values[callee]]
        else {
            return Err(codegen_error("indirect callee is not a function pointer"));
        };
        self.require_native_abi(abi)?;
        self.validate_call_signature(dst, params, *result, args, *abi)?;
        let stack_size = self.setup_call_args(args, out)?;
        self.load_value(callee, "t0", out);
        out.push_str("  jalr ra, 0(t0)\n");
        self.finish_call(dst, stack_size, out)
    }

    fn emit_call(
        &self,
        dst: Option<ValueId>,
        function: FunctionId,
        args: &[ValueId],
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        self.validate_call(dst, function, args)?;
        let stack_size = self.setup_call_args(args, out)?;
        writeln!(out, "  call {}", self.hir.functions[function].symbol).unwrap();
        self.finish_call(dst, stack_size, out)
    }

    fn validate_intrinsic(
        &self,
        dst: Option<ValueId>,
        intrinsic: Intrinsic,
        args: &[ValueId],
    ) -> Result<(), Diagnostic> {
        let u64_ty = self.hir.types.primitive("u64").unwrap();
        let u8_ty = self.hir.types.primitive("u8").unwrap();
        match intrinsic {
            Intrinsic::In8
            | Intrinsic::In16
            | Intrinsic::In32
            | Intrinsic::Out8
            | Intrinsic::Out16
            | Intrinsic::Out32 => {
                return Err(codegen_error(
                    "x86 port-I/O intrinsics are unsupported on RISC-V",
                ))
            }
            Intrinsic::VolatileLoad | Intrinsic::VolatileStore => {
                return Err(codegen_error(
                    "volatile intrinsic escaped MIR memory lowering",
                ))
            }
            Intrinsic::AtomicLoad
            | Intrinsic::AtomicStore
            | Intrinsic::AtomicExchange
            | Intrinsic::AtomicCompareExchange
            | Intrinsic::AtomicFetchAdd => {
                let (values, orders) = match intrinsic {
                    Intrinsic::AtomicLoad => (0, 1),
                    Intrinsic::AtomicCompareExchange => (2, 2),
                    _ => (1, 1),
                };
                if args.len() != 1 + values + orders {
                    return Err(codegen_error("atomic intrinsic argument count mismatch"));
                }
                let Type::Pointer { mutable, pointee } =
                    self.hir.types.types[self.mir.values[args[0]]]
                else {
                    return Err(codegen_error("atomic intrinsic requires a pointer"));
                };
                self.require_integer_type(pointee, "atomic pointee")?;
                if !matches!(self.hir.types.layout(pointee).size, 1 | 2 | 4 | 8) {
                    return Err(codegen_error(
                        "atomic pointee must be a 1/2/4/8-byte integer",
                    ));
                }
                if !mutable && intrinsic != Intrinsic::AtomicLoad {
                    return Err(codegen_error("mutating atomic intrinsic requires *mut"));
                }
                for value in &args[1..1 + values] {
                    self.require_same_type(self.mir.values[*value], pointee, "atomic value")?;
                }
                for value in &args[1 + values..] {
                    self.require_same_type(self.mir.values[*value], u8_ty, "atomic ordering")?;
                    let order = self
                        .const_from_value(*value)
                        .and_then(|order| u8::try_from(order).ok())
                        .ok_or_else(|| codegen_error("atomic ordering must be constant in MIR"))?;
                    super::typeck::validate_memory_order(intrinsic, order)
                        .map_err(codegen_error)?;
                }
                if intrinsic == Intrinsic::AtomicCompareExchange {
                    // Every order was checked above; validate their relationship
                    // again for callers that construct MIR directly.
                    let success = self.const_from_value(args[3]).unwrap() as u8;
                    let failure = self.const_from_value(args[4]).unwrap() as u8;
                    super::typeck::validate_compare_exchange_orders(success, failure)
                        .map_err(codegen_error)?;
                }
                return self.require_optional_result(
                    dst,
                    (intrinsic != Intrinsic::AtomicStore).then_some(pointee),
                    "atomic result",
                );
            }
            _ => {}
        }
        let (params, result) = match intrinsic {
            Intrinsic::EnableInterrupts | Intrinsic::DisableInterrupts | Intrinsic::Halt => {
                (vec![], None)
            }
            Intrinsic::InvalidatePage => (vec![self.hir.types.primitive("usize").unwrap()], None),
            Intrinsic::Syscall(count) if count <= 6 => {
                (vec![u64_ty; count as usize + 1], Some(u64_ty))
            }
            Intrinsic::Syscall(_) => {
                return Err(codegen_error(
                    "RISC-V syscall lowering supports syscall0 through syscall6",
                ))
            }
            _ => unreachable!(),
        };
        if args.len() != params.len() {
            return Err(codegen_error("intrinsic argument count mismatch"));
        }
        for (value, expected) in args.iter().zip(params) {
            self.require_same_type(self.mir.values[*value], expected, "intrinsic argument")?;
        }
        self.require_optional_result(dst, result, "intrinsic result")
    }

    fn const_from_value(&self, value: ValueId) -> Option<u64> {
        self.mir
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find_map(|instruction| match instruction {
                Instruction::Const {
                    dst,
                    value: constant,
                } if *dst == value => Some(*constant),
                _ => None,
            })
    }

    fn emit_intrinsic(
        &self,
        dst: Option<ValueId>,
        intrinsic: Intrinsic,
        args: &[ValueId],
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        self.validate_intrinsic(dst, intrinsic, args)?;
        match intrinsic {
            Intrinsic::EnableInterrupts => out.push_str("  csrsi sstatus, 2\n"),
            Intrinsic::DisableInterrupts => out.push_str("  csrci sstatus, 2\n"),
            Intrinsic::Halt => out.push_str("  wfi\n"),
            Intrinsic::InvalidatePage => {
                self.load_value(args[0], "t0", out);
                out.push_str("  sfence.vma t0, zero\n");
            }
            Intrinsic::Syscall(count) => {
                self.load_value(args[0], "a7", out);
                for (index, value) in args[1..].iter().take(count as usize).enumerate() {
                    self.load_value(*value, &format!("a{index}"), out);
                }
                out.push_str("  ecall\n");
                if let Some(dst) = dst {
                    self.normalize_scalar("a0", self.mir.values[dst], out)?;
                    self.store_value(dst, "a0", out);
                }
            }
            Intrinsic::AtomicLoad
            | Intrinsic::AtomicStore
            | Intrinsic::AtomicExchange
            | Intrinsic::AtomicCompareExchange
            | Intrinsic::AtomicFetchAdd => self.emit_atomic(dst, intrinsic, args, out)?,
            _ => unreachable!(),
        }
        Ok(())
    }

    fn emit_atomic(
        &self,
        dst: Option<ValueId>,
        intrinsic: Intrinsic,
        args: &[ValueId],
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        let Type::Pointer { pointee, .. } = self.hir.types.types[self.mir.values[args[0]]] else {
            unreachable!()
        };
        let size = self.hir.types.layout(pointee).size;
        self.load_value(args[0], "t1", out);
        if size > 1 {
            writeln!(
                out,
                "  andi t0, t1, {}\n  beqz t0, 1f\n  unimp\n1:",
                size - 1
            )
            .unwrap();
        }
        out.push_str("  fence rw, rw\n");
        if intrinsic == Intrinsic::AtomicLoad {
            self.load_memory("t0", "t1", pointee, out)?;
        } else if intrinsic == Intrinsic::AtomicStore {
            self.load_value(args[1], "t0", out);
            self.store_memory("t0", "t1", pointee, out)?;
        } else {
            self.load_value(args[1], "t2", out);
            normalize_bits("t2", size, out);
            if intrinsic == Intrinsic::AtomicCompareExchange {
                self.load_value(args[2], "t3", out);
                normalize_bits("t3", size, out);
            }
            if size >= 4 && intrinsic != Intrinsic::AtomicCompareExchange {
                writeln!(
                    out,
                    "  {}.{}.aqrl t0, t2, (t1)",
                    if intrinsic == Intrinsic::AtomicExchange {
                        "amoswap"
                    } else {
                        "amoadd"
                    },
                    if size == 4 { "w" } else { "d" }
                )
                .unwrap();
            } else if size >= 4 {
                let width = if size == 4 { "w" } else { "d" };
                writeln!(out, "1:\n  lr.{width}.aq t0, (t1)").unwrap();
                normalize_bits("t0", size, out);
                writeln!(
                    out,
                    "  bne t0, t2, 2f\n  sc.{width}.rl t4, t3, (t1)\n  bnez t4, 1b\n2:"
                )
                .unwrap();
            } else {
                // A-extension only has word/doubleword RMWs. Update the selected
                // byte/halfword within a naturally aligned containing word;
                // failed reservations retry against a fresh neighbor snapshot.
                out.push_str("  andi t4, t1, 3\n  slli t4, t4, 3\n  andi t1, t1, -4\n");
                emit_u64("t5", (1u64 << (size * 8)) - 1, out);
                out.push_str("  sll t5, t5, t4\n1:\n  lr.w.aq t6, (t1)\n  srl t0, t6, t4\n");
                normalize_bits("t0", size, out);
                match intrinsic {
                    Intrinsic::AtomicCompareExchange => {
                        out.push_str("  bne t0, t2, 2f\n  mv a0, t3\n")
                    }
                    Intrinsic::AtomicFetchAdd => {
                        out.push_str("  add a0, t0, t2\n");
                        normalize_bits("a0", size, out);
                    }
                    Intrinsic::AtomicExchange => out.push_str("  mv a0, t2\n"),
                    _ => unreachable!(),
                }
                out.push_str("  sll a0, a0, t4\n  not a1, t5\n  and a1, t6, a1\n  or a1, a1, a0\n  sc.w.rl a2, a1, (t1)\n  bnez a2, 1b\n2:\n");
            }
        }
        out.push_str("  fence rw, rw\n");
        if let Some(dst) = dst {
            self.normalize_scalar("t0", pointee, out)?;
            self.store_value(dst, "t0", out);
        }
        Ok(())
    }

    fn emit_terminator(
        &self,
        block_id: BlockId,
        terminator: &Terminator,
        range: JumpRange,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        match terminator {
            Terminator::Pending => return Err(codegen_error("MIR block has no terminator")),
            Terminator::Unreachable => out.push_str("  unimp\n"),
            Terminator::Return(value) => {
                let no_result = matches!(
                    self.hir.types.types[self.source.result],
                    Type::Void | Type::Never
                );
                match (value, no_result) {
                    (Some(value), false) => {
                        self.require_call_scalar_type(
                            self.source.result,
                            self.source.abi,
                            "return value",
                        )?;
                        self.require_same_type(
                            self.mir.values[*value],
                            self.source.result,
                            "return value",
                        )?;
                        if self.hir.types.is_float(self.source.result) {
                            return Err(codegen_error(
                                "floating-point returns are not implemented by the RISC-V RV64 backend",
                            ));
                        }
                        self.load_value(*value, "a0", out);
                        self.normalize_abi("a0", self.source.result, out)?;
                    }
                    (None, true) => {}
                    _ => return Err(codegen_error("return value shape mismatch")),
                }
                self.emit_epilogue(out);
            }
            Terminator::Jump(target) => {
                self.emit_phi_moves(block_id, *target, out)?;
                emit_jump(range, &format!("{}_bb{target}", self.label_prefix), out);
            }
            Terminator::Branch {
                condition,
                then_block,
                else_block,
            } => {
                let bool_ty = self.hir.types.primitive("bool").unwrap();
                self.require_same_type(self.mir.values[*condition], bool_ty, "branch condition")?;
                let then_edge = format!("{}_bb{}_then_edge", self.label_prefix, block_id);
                self.load_value(*condition, "t0", out);
                match range {
                    JumpRange::Near => writeln!(out, "  bnez t0, {then_edge}").unwrap(),
                    JumpRange::Far => {
                        // The else edge's phi moves can be arbitrarily long, so
                        // the conditional branch only skips one far jump.
                        let else_edge = format!("{}_bb{}_else_edge", self.label_prefix, block_id);
                        writeln!(out, "  beqz t0, {else_edge}").unwrap();
                        emit_jump(range, &then_edge, out);
                        writeln!(out, "{else_edge}:").unwrap();
                    }
                }
                self.emit_phi_moves(block_id, *else_block, out)?;
                emit_jump(range, &format!("{}_bb{else_block}", self.label_prefix), out);
                writeln!(out, "{then_edge}:").unwrap();
                self.emit_phi_moves(block_id, *then_block, out)?;
                emit_jump(range, &format!("{}_bb{then_block}", self.label_prefix), out);
            }
        }
        Ok(())
    }

    fn emit_phi_moves(
        &self,
        from: BlockId,
        to: BlockId,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        let mut moves = Vec::new();
        for instruction in &self.mir.blocks[to].instructions {
            let Instruction::Phi { dst, incoming } = instruction else {
                continue;
            };
            let Some((_, value)) = incoming.iter().find(|(block, _)| *block == from) else {
                return Err(codegen_error("phi is missing the incoming edge value"));
            };
            self.require_same_type(
                self.mir.values[*value],
                self.mir.values[*dst],
                "phi incoming value",
            )?;
            self.require_value_scalar_type(self.mir.values[*dst], "phi result")?;
            moves.push((*dst, *value));
        }
        let size = align_up(moves.len() as u64 * 8, 16);
        emit_stack_adjust(size, false, out);
        for (index, (_, value)) in moves.iter().enumerate() {
            self.load_value(*value, "t0", out);
            emit_base_offset("t5", "sp", index as u64 * 8, out);
            out.push_str("  sd t0, 0(t5)\n");
        }
        for (index, (dst, _)) in moves.iter().enumerate() {
            emit_base_offset("t5", "sp", index as u64 * 8, out);
            out.push_str("  ld t0, 0(t5)\n");
            self.store_value(*dst, "t0", out);
        }
        emit_stack_adjust(size, true, out);
        Ok(())
    }

    fn emit_epilogue(&self, out: &mut String) {
        out.push_str("  mv sp, s0\n  ld ra, -8(sp)\n");
        for index in 1..=11 {
            writeln!(out, "  ld s{index}, -{}(sp)", 16 + index * 8).unwrap();
        }
        out.push_str("  ld s0, -16(sp)\n  ret\n");
    }

    fn place_address(
        &self,
        place: &Place,
        register: &str,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        validate_value_place(self.hir, self.mir, place).map_err(codegen_error)?;
        match place.base {
            PlaceBase::Local(local) => emit_frame_address(register, self.frame.locals[local], out),
            PlaceBase::Static(id) => {
                emit_symbol_address(register, &self.hir.statics[id].symbol, out)
            }
            PlaceBase::Pointer(value) => {
                if !matches!(
                    self.hir.types.types[self.mir.values[value]],
                    Type::Pointer { .. }
                ) {
                    return Err(codegen_error("place base is not a pointer"));
                }
                self.load_value(value, register, out);
            }
        }
        for projection in &place.projections {
            match projection {
                Projection::Field { offset } => {
                    if *offset != 0 {
                        emit_u64("t6", *offset, out);
                        writeln!(out, "  add {register}, {register}, t6").unwrap();
                    }
                }
                Projection::Index {
                    index,
                    element_size,
                } => {
                    self.require_integer_type(self.mir.values[*index], "place index")?;
                    self.load_value(*index, "t3", out);
                    if *element_size != 1 {
                        emit_u64("t4", *element_size, out);
                        out.push_str("  mul t3, t3, t4\n");
                    }
                    writeln!(out, "  add {register}, {register}, t3").unwrap();
                }
            }
        }
        Ok(())
    }

    fn load_value(&self, value: ValueId, register: &str, out: &mut String) {
        emit_frame_address("t5", self.frame.values[value], out);
        writeln!(out, "  ld {register}, 0(t5)").unwrap();
    }

    fn store_value(&self, value: ValueId, register: &str, out: &mut String) {
        emit_frame_address("t5", self.frame.values[value], out);
        writeln!(out, "  sd {register}, 0(t5)").unwrap();
    }

    fn store_reg_to_frame(
        &self,
        register: &str,
        offset: u64,
        ty: TypeId,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        emit_frame_address("t5", offset, out);
        self.store_memory(register, "t5", ty, out)
    }

    fn load_memory(
        &self,
        dst: &str,
        address: &str,
        ty: TypeId,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        let instruction = match (
            self.hir.types.layout(ty).size,
            is_signed(&self.hir.types.types[self.hir.types.value_representation(ty)]),
        ) {
            (1, false) => "lbu",
            (1, true) => "lb",
            (2, false) => "lhu",
            (2, true) => "lh",
            (4, false) => "lwu",
            (4, true) => "lw",
            (8, _) => "ld",
            (size, _) => return Err(codegen_error(format!("cannot scalar-load {size} bytes"))),
        };
        writeln!(out, "  {instruction} {dst}, 0({address})").unwrap();
        if matches!(self.hir.types.types[ty], Type::Bool) {
            // O-core boolean memory is a byte: every nonzero byte is true,
            // while SSA booleans must be exactly zero or one for logical ops.
            writeln!(out, "  snez {dst}, {dst}").unwrap();
        }
        Ok(())
    }

    fn place_alignment(&self, place: &Place) -> u64 {
        let mut align = match place.base {
            PlaceBase::Local(local) => self.hir.types.layout(self.mir.local_types[local]).align,
            PlaceBase::Static(id) => self.hir.statics[id]
                .attrs
                .align
                .unwrap_or_else(|| self.hir.types.layout(self.hir.statics[id].ty).align),
            // MIR pointers carry their pointee type but no alignment provenance.
            // A pointer to a packed field is valid ordinary byte-addressed
            // memory, so avoid relying on optional unaligned RV64 accesses.
            PlaceBase::Pointer(_) => 1,
        };
        for projection in &place.projections {
            let offset = match projection {
                Projection::Field { offset } => *offset,
                Projection::Index { element_size, .. } => *element_size,
            };
            if offset != 0 {
                align = align.min(1u64 << offset.trailing_zeros());
            }
        }
        align
    }

    fn guard_volatile_alignment(&self, address: &str, place: &Place, out: &mut String) {
        let size = self.hir.types.layout(place.ty).size;
        if size > 1 && self.place_alignment(place) < size {
            // Volatile device accesses must retain their native width rather
            // than become several accesses. Unsupported alignment traps before
            // touching the device, independent of the execution environment.
            writeln!(
                out,
                "  andi t4, {address}, {}\n  beqz t4, 1f\n  unimp\n1:",
                size - 1
            )
            .unwrap();
        }
    }

    fn load_place_memory(
        &self,
        dst: &str,
        address: &str,
        place: &Place,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        let size = self.hir.types.layout(place.ty).size;
        if self.place_alignment(place) >= size {
            return self.load_memory(dst, address, place.ty, out);
        }
        writeln!(out, "  li {dst}, 0").unwrap();
        for index in 0..size {
            writeln!(out, "  lbu t4, {index}({address})").unwrap();
            if index != 0 {
                writeln!(out, "  slli t4, t4, {}", index * 8).unwrap();
            }
            writeln!(out, "  or {dst}, {dst}, t4").unwrap();
        }
        self.normalize_scalar(dst, place.ty, out)
    }

    fn store_place_memory(
        &self,
        src: &str,
        address: &str,
        place: &Place,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        let size = self.hir.types.layout(place.ty).size;
        if self.place_alignment(place) >= size {
            return self.store_memory(src, address, place.ty, out);
        }
        for index in 0..size {
            if index == 0 {
                writeln!(out, "  sb {src}, 0({address})").unwrap();
            } else {
                writeln!(
                    out,
                    "  srli t4, {src}, {}\n  sb t4, {index}({address})",
                    index * 8
                )
                .unwrap();
            }
        }
        Ok(())
    }

    fn store_memory(
        &self,
        src: &str,
        address: &str,
        ty: TypeId,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        let instruction = match self.hir.types.layout(ty).size {
            1 => "sb",
            2 => "sh",
            4 => "sw",
            8 => "sd",
            size => return Err(codegen_error(format!("cannot scalar-store {size} bytes"))),
        };
        writeln!(out, "  {instruction} {src}, 0({address})").unwrap();
        Ok(())
    }

    fn normalize_scalar(
        &self,
        register: &str,
        ty: TypeId,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        // Effect-only and diverging MIR expressions have an unused Const0
        // placeholder, which occupies an SSA slot without a scalar language type.
        if matches!(self.hir.types.types[ty], Type::Void | Type::Never) {
            return Ok(());
        }
        let size = self.hir.types.layout(ty).size;
        if matches!(self.hir.types.types[ty], Type::Bool) {
            writeln!(out, "  snez {register}, {register}").unwrap();
        } else if matches!(size, 1 | 2 | 4) {
            let shift = 64 - size * 8;
            writeln!(out, "  slli {register}, {register}, {shift}").unwrap();
            writeln!(
                out,
                "  {} {register}, {register}, {shift}",
                if is_signed(&self.hir.types.types[self.hir.types.value_representation(ty)]) {
                    "srai"
                } else {
                    "srli"
                }
            )
            .unwrap();
        } else if size != 8 {
            return Err(codegen_error(format!(
                "cannot normalize {size}-byte scalar"
            )));
        }
        Ok(())
    }

    fn normalize_abi(
        &self,
        register: &str,
        ty: TypeId,
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        self.normalize_scalar(register, ty, out)?;
        if self.hir.types.layout(ty).size == 4 {
            writeln!(out, "  addiw {register}, {register}, 0").unwrap();
        }
        Ok(())
    }

    fn emit_asm(
        &self,
        template: &str,
        operands: &[MirAsmOperand],
        options: &[String],
        out: &mut String,
    ) -> Result<(), Diagnostic> {
        let mut seen_options = std::collections::HashSet::new();
        for option in options {
            if !matches!(
                option.as_str(),
                "nomem" | "readonly" | "nostack" | "preserves_flags"
            ) || !seen_options.insert(option.as_str())
            {
                return Err(codegen_error("invalid or repeated inline assembly option"));
            }
        }
        if seen_options.contains("nomem") && seen_options.contains("readonly") {
            return Err(codegen_error(
                "asm options nomem and readonly are redundant",
            ));
        }
        let mut registers = std::collections::HashSet::new();
        for operand in operands {
            let register = match operand {
                MirAsmOperand::In { register, .. }
                | MirAsmOperand::Out { register, .. }
                | MirAsmOperand::InOut { register, .. } => register,
            };
            let canonical = validate_register(register)?;
            if !registers.insert(canonical) {
                return Err(codegen_error(
                    "duplicate/aliased RISC-V inline assembly register",
                ));
            }
        }
        let size = align_up(operands.len() as u64 * 8, 16);
        emit_stack_adjust(size, false, out);
        for (index, operand) in operands.iter().enumerate() {
            let value = match operand {
                MirAsmOperand::In { value, .. } => Some(*value),
                MirAsmOperand::InOut { input, output, .. } => {
                    self.require_same_type(
                        self.mir.values[*input],
                        output.ty,
                        "assembly inout operand",
                    )?;
                    Some(*input)
                }
                MirAsmOperand::Out { .. } => None,
            };
            if let Some(value) = value {
                self.require_scalar_type(self.mir.values[value], "inline assembly operand")?;
                self.load_value(value, "t0", out);
                writeln!(out, "  sd t0, {}(sp)", index * 8).unwrap();
            }
        }
        for (index, operand) in operands.iter().enumerate() {
            if let MirAsmOperand::In { register, .. } | MirAsmOperand::InOut { register, .. } =
                operand
            {
                writeln!(out, "  ld {register}, {}(sp)", index * 8).unwrap();
            }
        }
        emit_asm_template(template, out)?;
        // Snapshot every output before any emitter address scratch can overwrite
        // another declared output, including t5/t6 aliases.
        for (index, operand) in operands.iter().enumerate() {
            if let MirAsmOperand::Out { register, .. } | MirAsmOperand::InOut { register, .. } =
                operand
            {
                writeln!(out, "  sd {register}, {}(sp)", index * 8).unwrap();
            }
        }
        for (index, operand) in operands.iter().enumerate() {
            let target = match operand {
                MirAsmOperand::Out { target, .. } => Some(target),
                MirAsmOperand::InOut { output, .. } => Some(output),
                _ => None,
            };
            if let Some(target) = target {
                self.require_scalar_type(target.ty, "inline assembly output")?;
                writeln!(out, "  ld t0, {}(sp)", index * 8).unwrap();
                self.normalize_scalar("t0", target.ty, out)?;
                self.place_address(target, "t1", out)?;
                self.store_place_memory("t0", "t1", target, out)?;
            }
        }
        emit_stack_adjust(size, true, out);
        Ok(())
    }

    fn require_optional_result(
        &self,
        actual: Option<ValueId>,
        expected: Option<TypeId>,
        context: &str,
    ) -> Result<(), Diagnostic> {
        match (actual, expected) {
            (None, None) => Ok(()),
            (Some(value), Some(ty)) => self.require_same_type(self.mir.values[value], ty, context),
            _ => Err(codegen_error(format!("{context} shape mismatch"))),
        }
    }

    fn require_same_type(
        &self,
        actual: TypeId,
        expected: TypeId,
        context: &str,
    ) -> Result<(), Diagnostic> {
        if actual == expected {
            Ok(())
        } else {
            Err(codegen_error(format!("{context} type mismatch")))
        }
    }

    fn require_scalar_type(&self, ty: TypeId, context: &str) -> Result<(), Diagnostic> {
        if self.hir.types.is_scalar(ty) && !self.hir.types.is_float(ty) {
            Ok(())
        } else {
            Err(codegen_error(format!("{context} requires a scalar type")))
        }
    }

    fn require_value_scalar_type(&self, ty: TypeId, context: &str) -> Result<(), Diagnostic> {
        if self.hir.types.is_value_scalar(ty) && !self.hir.types.is_float(ty) {
            Ok(())
        } else {
            Err(codegen_error(format!("{context} requires a scalar value")))
        }
    }

    fn require_call_scalar_type(
        &self,
        ty: TypeId,
        abi: Abi,
        context: &str,
    ) -> Result<(), Diagnostic> {
        if self.hir.types.is_call_scalar(ty, abi) && !self.hir.types.is_float(ty) {
            Ok(())
        } else {
            Err(codegen_error(format!(
                "{context} type is not admitted by this call ABI"
            )))
        }
    }

    fn require_integer_type(&self, ty: TypeId, context: &str) -> Result<(), Diagnostic> {
        if self.hir.types.is_integer(ty) {
            Ok(())
        } else {
            Err(codegen_error(format!("{context} requires an integer type")))
        }
    }
}

/// The form of a block-level jump and of the array helper's shared-body jump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JumpRange {
    /// `j` (JAL): +-1 MiB.
    Near,
    /// `jump LABEL, t6` (AUIPC+JALR): +-2 GiB.
    Far,
}

/// The scratch register of a far block-level jump. Every SSA value and local
/// lives in its frame slot: each instruction's expansion loads its operands
/// from the frame (through t5/t6 address scratch) and stores its result back,
/// phi moves complete through a stack buffer before the jump, parameters are
/// stored before the entry jump, and a branch consumes its condition (t0)
/// before any jump. No register other than sp, s0, s1 and the callee-saved
/// registers saved in the prologue carries a value across a block boundary,
/// and no block's code reads t6 before writing it.
const FAR_JUMP_SCRATCH: &str = "t6";

/// A function (or the array helper section) whose emitted text has an upper
/// size bound below this keeps near jumps: no two points in it are farther
/// apart than the bound, which is under the +-1 MiB reach of JAL and of a
/// conditional branch the assembler relaxes into an inverted branch over `j`.
const NEAR_CODE_LIMIT: u64 = 512 * 1024;

fn emit_jump(range: JumpRange, label: &str, out: &mut String) {
    match range {
        JumpRange::Near => writeln!(out, "  j {label}").unwrap(),
        JumpRange::Far => writeln!(out, "  jump {label}, {FAR_JUMP_SCRATCH}").unwrap(),
    }
}

/// Whether some inline assembly template of the program may define a macro
/// (or include a file that does). A macro may take the name of any mnemonic,
/// so no line of the program's text then has a known size.
fn templates_may_define_macros(mir: &MirProgram) -> bool {
    mir.functions
        .iter()
        .flat_map(|function| &function.blocks)
        .flat_map(|block| &block.instructions)
        .any(|instruction| match instruction {
            Instruction::Asm { template, .. } => {
                let lower = template.to_ascii_lowercase();
                lower.contains("macro") || lower.contains("include")
            }
            _ => false,
        })
}

/// An upper bound on the bytes the assembler emits for `text` (one function's
/// emitted assembly, inline assembly lines included), when it is below
/// `NEAR_CODE_LIMIT`; `None` otherwise or when a line has no known bound.
///
/// Every line is bounded by its form, assuming no macro redefines a mnemonic
/// (`templates_may_define_macros` covers that) and without crediting the
/// compressed extension: labels, comments, `.globl`, `.local`, `.type` and
/// `.size` emit nothing; `.section` first only; `.balign N` pads at most N-1
/// bytes; `li` takes one instruction for a signed 12-bit value, two for a
/// signed 32-bit one and at most eight (32 bytes) for any other; `lla`,
/// `call`, `jump` and a load or store of a symbol are taken for AUIPC pairs (8
/// bytes); a conditional branch is at most 8 bytes (relaxed to an inverted
/// branch over `j`); `j` and every other listed mnemonic is 4 bytes. Any other
/// line or directive, and a line with a statement separator, a comment or a
/// control character, has no bound. For lines of an assembly template the
/// bound is an estimate: `lla` with a number and a load whose offset is an
/// expression before `(reg)` are known to assemble to more than it says.
fn near_code_bound(text: &str) -> Option<u64> {
    let mut total = 0u64;
    for (index, line) in text.lines().enumerate() {
        total = total.checked_add(line_size_bound(line, index == 0)?)?;
        if total >= NEAR_CODE_LIMIT {
            return None;
        }
    }
    Some(total)
}

fn line_size_bound(line: &str, first: bool) -> Option<u64> {
    if line
        .chars()
        .any(|character| character.is_control() && character != '\t')
        || !line.is_ascii()
        || line.contains(';')
        || line.contains("/*")
        || line.contains("*/")
    {
        return None;
    }
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Some(0);
    }
    // A comment after an instruction can hide its operands from the rules
    // below (`ld t0, sym # (sp)` is eight bytes, not four). The assembler
    // takes `#` and `//` for the start of one. The backend emits no such
    // line; one from an assembly template has no bound.
    if line.contains('#') || line.contains("//") {
        return None;
    }
    if let Some(label) = line.strip_suffix(':') {
        let plain = !label.is_empty()
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "._$".contains(character));
        return plain.then_some(0);
    }
    let (mnemonic, operands) = line
        .split_once(|character: char| character.is_ascii_whitespace())
        .map_or((line, ""), |(mnemonic, operands)| {
            (mnemonic, operands.trim())
        });
    let bytes = match mnemonic {
        ".section" if first => 0,
        ".globl" | ".local" | ".type" | ".size" => 0,
        ".balign" => {
            operands
                .parse::<u64>()
                .ok()
                .filter(|align| align.is_power_of_two())?
                - 1
        }
        "li" => {
            let value = operands
                .split_once(',')
                .and_then(|(_, value)| value.trim().parse::<i64>().ok());
            match value {
                Some(value) if (-2048..2048).contains(&value) => 4,
                Some(value) if i32::try_from(value).is_ok() => 8,
                _ => 32,
            }
        }
        "lla" | "call" | "jump" => 8,
        "beqz" | "bnez" | "bltz" | "bgez" | "blez" | "bgtz" | "beq" | "bne" | "blt" | "bge"
        | "bltu" | "bgeu" | "bgt" | "ble" | "bgtu" | "bleu" => 8,
        "lb" | "lbu" | "lh" | "lhu" | "lw" | "lwu" | "ld" | "sb" | "sh" | "sw" | "sd" => {
            let base = operands
                .strip_suffix(')')
                .and_then(|operands| operands.rsplit_once('('))
                .map(|(_, base)| base.trim());
            if base.is_some_and(is_integer_register_name) {
                4
            } else {
                8
            }
        }
        "j" | "jalr" | "ret" | "mv" | "addi" | "addiw" | "add" | "sub" | "neg" | "not" | "and"
        | "andi" | "or" | "xor" | "xori" | "mul" | "mulhu" | "div" | "divu" | "rem" | "remu"
        | "sll" | "srl" | "sra" | "slli" | "srli" | "srai" | "slt" | "sltu" | "seqz" | "snez"
        | "unimp" | "csrsi" | "csrci" | "wfi" | "sfence.vma" | "ecall" | "fence"
        | "amoswap.w.aqrl" | "amoswap.d.aqrl" | "amoadd.w.aqrl" | "amoadd.d.aqrl" | "lr.w.aq"
        | "lr.d.aq" | "sc.w.rl" | "sc.d.rl" | "nop" | "pause" | "ebreak" => 4,
        _ => return None,
    };
    Some(bytes)
}

fn is_integer_register_name(name: &str) -> bool {
    matches!(
        name,
        "zero" | "ra" | "sp" | "gp" | "tp" | "fp" | "t0" | "t1" | "t2" | "t3" | "t4" | "t5" | "t6"
    ) || [("a", 7), ("s", 11), ("x", 31)]
        .iter()
        .any(|(prefix, high)| {
            name.strip_prefix(prefix)
                .filter(|digits| {
                    digits.bytes().all(|byte| byte.is_ascii_digit())
                        && (digits.len() == 1 || (digits.len() == 2 && !digits.starts_with('0')))
                })
                .and_then(|digits| digits.parse::<u32>().ok())
                .is_some_and(|number| number <= *high)
        })
}

fn emit_u64(register: &str, value: u64, out: &mut String) {
    // GNU/LLVM LI expands to a full-width sequence; signed formatting preserves
    // all 64 bits, including addresses and values above i64::MAX.
    writeln!(out, "  li {register}, {}", value as i64).unwrap();
}

fn emit_symbol_address(register: &str, symbol: &str, out: &mut String) {
    writeln!(out, "  lla {register}, {symbol}").unwrap();
}

fn emit_frame_address(register: &str, offset: u64, out: &mut String) {
    if offset <= 2048 {
        writeln!(out, "  addi {register}, s1, -{offset}").unwrap();
    } else {
        emit_u64("t6", offset, out);
        writeln!(out, "  sub {register}, s1, t6").unwrap();
    }
}

fn emit_base_offset(register: &str, base: &str, offset: u64, out: &mut String) {
    if offset <= 2047 {
        writeln!(out, "  addi {register}, {base}, {offset}").unwrap();
    } else {
        emit_u64("t6", offset, out);
        writeln!(out, "  add {register}, {base}, t6").unwrap();
    }
}

fn emit_stack_adjust(size: u64, release: bool, out: &mut String) {
    if size == 0 {
        return;
    }
    if size <= if release { 2047 } else { 2048 } {
        writeln!(
            out,
            "  addi sp, sp, {}{size}",
            if release { "" } else { "-" }
        )
        .unwrap();
    } else {
        emit_u64("t6", size, out);
        writeln!(out, "  {} sp, sp, t6", if release { "add" } else { "sub" }).unwrap();
    }
}

fn normalize_bits(register: &str, size: u64, out: &mut String) {
    if size < 8 {
        let shift = 64 - size * 8;
        writeln!(
            out,
            "  slli {register}, {register}, {shift}\n  srli {register}, {register}, {shift}"
        )
        .unwrap();
    }
}

fn validate_register(register: &str) -> Result<u8, Diagnostic> {
    let number = match register {
        "ra" => 1,
        "t0" => 5,
        "t1" => 6,
        "t2" => 7,
        "a0" => 10,
        "a1" => 11,
        "a2" => 12,
        "a3" => 13,
        "a4" => 14,
        "a5" => 15,
        "a6" => 16,
        "a7" => 17,
        "s2" => 18,
        "s3" => 19,
        "s4" => 20,
        "s5" => 21,
        "s6" => 22,
        "s7" => 23,
        "s8" => 24,
        "s9" => 25,
        "s10" => 26,
        "s11" => 27,
        "t3" => 28,
        "t4" => 29,
        "t5" => 30,
        "t6" => 31,
        _ => register
            .strip_prefix('x')
            .and_then(|number| number.parse::<u8>().ok())
            .filter(|number| register == format!("x{number}"))
            .ok_or_else(|| {
                codegen_error(format!("unsupported RISC-V integer register `{register}`"))
            })?,
    };
    if !matches!(number, 1 | 5..=7 | 10..=31) {
        return Err(codegen_error(format!(
            "RISC-V register `{register}` is fixed or reserved by the frame ABI"
        )));
    }
    Ok(number)
}

fn emit_asm_template(template: &str, out: &mut String) -> Result<(), Diagnostic> {
    // Templates remain native assembler source; the target assembler validates
    // opcodes. Catch conventional foreign-register spellings early so asm-only
    // emission cannot present AMD64/AArch64 register-bound code as RV64 code.
    let tokens =
        template.split(|character: char| !character.is_ascii_alphanumeric() && character != '_');
    for token in tokens {
        let foreign = matches!(
            token,
            "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rsp" | "rbp" | "xzr" | "wzr" | "wsp"
        ) || token
            .strip_prefix('w')
            .is_some_and(|number| number.parse::<u8>().is_ok_and(|number| number <= 31));
        if foreign {
            return Err(codegen_error(format!(
                "foreign architecture register `{token}` in RISC-V assembly"
            )));
        }
    }
    for line in template.lines() {
        writeln!(out, "  {line}").unwrap();
    }
    Ok(())
}

fn is_signed(ty: &Type) -> bool {
    matches!(ty, Type::Int { signed: true, .. } | Type::Isize)
}

fn checked_align_up(value: u64, alignment: u64) -> Result<u64, Diagnostic> {
    if !alignment.is_power_of_two() {
        return Err(codegen_error("frame alignment must be a power of two"));
    }
    value
        .checked_add(alignment - 1)
        .map(|rounded| rounded & !(alignment - 1))
        .ok_or_else(|| codegen_error("frame size overflow"))
}

fn codegen_error(message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        file: "<riscv64-codegen>".into(),
        span: Span::default(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocore::{mir, parser, typeck};

    fn assembly(source: &str) -> Result<String, Diagnostic> {
        let ast = parser::parse("riscv64-test.oc", source)?;
        let hir = typeck::check(&[("riscv64-test.oc".into(), ast)])?;
        let mir = mir::lower(&hir)?;
        emit_assembly(&hir, &mir)
    }

    /// Compile every runtime corpus case with the real RV64GC assembler when
    /// Clang is available. OCORE_TEST_QEMU_RISCV64 enables execution of a static
    /// Linux ELF through the caller-selected emulator, without a guest libc.
    fn check_object_and_optional_execution(asm: &str, entry: &str, expected: i32) {
        use std::{fs, process::Command};
        let clang = std::env::var_os("OCORE_CLANG").unwrap_or_else(|| "clang".into());
        if Command::new(&clang).arg("--version").output().is_err() {
            eprintln!("Clang unavailable; RV64 object/runtime qualification skipped");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("test.s");
        let object = dir.path().join("test.o");
        fs::write(&source, asm).unwrap();
        let result = Command::new(&clang)
            .args([
                "--target=riscv64-unknown-none-elf",
                "-march=rv64gc",
                "-mabi=lp64",
                "-c",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "assembly failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let bytes = fs::read(&object).unwrap();
        assert_eq!(&bytes[..5], b"\x7fELF\x02");
        assert_eq!(
            u16::from_le_bytes([bytes[18], bytes[19]]),
            243,
            "object must use EM_RISCV"
        );
        let Some(qemu) = std::env::var_os("OCORE_TEST_QEMU_RISCV64") else {
            return;
        };
        let start = format!("\n.text\n.globl _start\n_start:\n{entry}\nli a7, 93\necall\n");
        fs::write(&source, format!("{asm}{start}")).unwrap();
        let executable = dir.path().join("test.elf");
        let result = Command::new(&clang)
            .args([
                "--target=riscv64-linux-gnu",
                "-march=rv64gc",
                "-mabi=lp64",
                "-fuse-ld=lld",
                "-nostdlib",
                "-static",
                "-Wl,--build-id=none",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&executable)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "link failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let result = Command::new(qemu).arg(executable).output().unwrap();
        assert_eq!(
            result.status.code(),
            Some(expected),
            "execution stderr: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn executes_narrow_unsigned_operations_and_xlen_shift_counts() {
        let asm = assembly(
            r#"
module widths;
@export @no_mangle
fn exercise() -> u64 {
    let high: u32 = 0x80000000;
    if high <= 1 { return 1; }
    if (high >> 31) != 1 { return 2; }
    if (255 as u8) + (1 as u8) != 0 { return 3; }
    if ((1 as u8) << (64 as usize)) != 1 { return 4; }
    if ((128 as i8) / -(1 as i8)) != (128 as i8) { return 5; }
    if ((128 as i8) % -(1 as i8)) != 0 { return 6; }
    if ((128 as i8) >> (7 as usize)) != -(1 as i8) { return 7; }
    if (high as u64) != 0x80000000 { return 8; }
    return 42;
}
"#,
        )
        .unwrap();
        check_object_and_optional_execution(&asm, "call exercise", 42);
    }

    #[test]
    fn executes_stack_arguments_and_indirect_calls() {
        let asm = assembly(
            r#"
module many;
fn sum(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64, i: u64, j: u64) -> u64 {
    return a + b + c + d + e + f + g + h + i + j;
}
@export @no_mangle
unsafe fn exercise() -> u64 {
    let callback: fn(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) -> u64 = sum;
    let direct: u64 = sum(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    return callback(1, 2, 3, 4, 5, 6, 7, 8, 9, 10) - direct + 42;
}
"#,
        )
        .unwrap();
        check_object_and_optional_execution(&asm, "call exercise", 42);
    }

    #[test]
    fn executes_large_aligned_frames_and_unaligned_packed_places() {
        let asm = assembly(
            r#"
module places;
@packed struct Packed { tag: u8, value: i64 }
@align(64) struct Aligned { value: u64 }
@export @no_mangle
unsafe fn exercise() -> u64 {
    let mut bytes: [u8; 8193] = [0; 8193];
    let mut packed: Packed = Packed { tag: 1, value: -(9 as i64) };
    let aligned: Aligned = Aligned { value: 42 };
    bytes[8192] = 7;
    packed.value = packed.value + 1;
    let field: *mut i64 = &mut packed.value;
    *field = *field + 1;
    if packed.value != -(7 as i64) { return 1; }
    if bytes[8192] != 7 { return 2; }
    if (((&aligned) as usize) & 63) != 0 { return 3; }
    return aligned.value;
}
"#,
        )
        .unwrap();
        check_object_and_optional_execution(&asm, "call exercise", 42);
    }

    #[test]
    fn executes_all_width_atomics_and_signed_subword_results() {
        let asm = assembly(r#"
module atomics;
static mut BYTE: i8 = 0;
static mut HALF: u16 = 7;
static mut WORD: u32 = 9;
static mut DOUBLE: u64 = 11;
@export @no_mangle
unsafe fn exercise() -> u64 {
    atomic_store(&mut BYTE, -(3 as i8), relaxed);
    if atomic_fetch_add(&mut BYTE, 1, acq_rel) != -(3 as i8) { return 1; }
    if atomic_compare_exchange(&mut BYTE, -(2 as i8), 4, seq_cst, acquire) != -(2 as i8) { return 2; }
    if atomic_compare_exchange(&mut BYTE, -(2 as i8), 99, relaxed, relaxed) != 4 { return 3; }
    if atomic_exchange(&mut HALF, 8, release) != 7 { return 4; }
    if atomic_fetch_add(&mut WORD, 3, acquire) != 9 { return 5; }
    if atomic_compare_exchange(&mut WORD, 12, 0x80000000, acq_rel, acquire) != 12 { return 6; }
    if atomic_load(&WORD, acquire) != 0x80000000 { return 7; }
    atomic_store(&mut DOUBLE, 42, seq_cst);
    return atomic_load(&DOUBLE, acquire);
}
"#).unwrap();
        check_object_and_optional_execution(&asm, "call exercise", 42);
    }

    #[test]
    fn executes_inline_assembly_with_emitter_scratch_and_callee_saved_outputs() {
        let asm = assembly(
            r#"
module assembly;
@export @no_mangle
unsafe fn exercise() -> u64 {
    let mut left: u64 = 10;
    let mut right: u64 = 20;
    let mut extra: u64 = 0;
    asm!("add t5, t5, t6\nli t6, 7\nli s11, 5",
         inout("t5") left -> left, inout("t6") right -> right, out("s11") extra);
    return left + right + extra;
}
"#,
        )
        .unwrap();
        check_object_and_optional_execution(&asm, "call exercise", 42);
    }

    #[test]
    fn executes_boolean_memory_casts_and_foreign_return_boundaries() {
        let mut asm = assembly(
            r#"
module booleans;
extern "C" fn foreign_false() -> bool;
extern "C" fn foreign_true() -> bool;
@export @no_mangle
unsafe fn exercise() -> u64 {
    let mut byte: u8 = 2;
    let pointer: *mut bool = (&mut byte) as *mut bool;
    if !*pointer { return 1; }
    if !volatile_load(pointer) { return 2; }
    byte = 0;
    if *pointer { return 3; }
    if volatile_load(pointer) { return 4; }
    if 0 as bool { return 5; }
    if !(2 as bool) { return 6; }
    if !(256 as bool) { return 7; }
    if !(0x8000000000000000 as bool) { return 8; }
    let mut from_asm: bool = false;
    asm!("li t0, 256", out("t0") from_asm);
    if !from_asm { return 9; }
    if foreign_false() { return 10; }
    if !foreign_true() { return 11; }
    let false_callback: extern "C" fn() -> bool = foreign_false;
    let true_callback: extern "C" fn() -> bool = foreign_true;
    if false_callback() { return 12; }
    if !true_callback() { return 13; }
    return 42;
}
"#,
        )
        .unwrap();
        asm.push_str("\n.text\n.globl foreign_false\nforeign_false:\nli a0, 256\nret\n.globl foreign_true\nforeign_true:\nli a0, 257\nret\n");
        check_object_and_optional_execution(&asm, "call exercise", 42);
    }

    #[test]
    fn executes_phi_cycles_as_parallel_edge_copies() {
        let ast = parser::parse(
            "phi.oc",
            r#"
module phis;
@export @no_mangle
fn exchange(a: u64, b: u64, count: u64) -> u64 { return a + b + count; }
"#,
        )
        .unwrap();
        let hir = typeck::check(&[("phi.oc".into(), ast)]).unwrap();
        let mut mir = mir::lower(&hir).unwrap();
        let u64_ty = hir.types.primitive("u64").unwrap();
        let bool_ty = hir.types.primitive("bool").unwrap();
        let local = |id| Place {
            base: PlaceBase::Local(id),
            projections: Vec::new(),
            ty: u64_ty,
        };
        mir.functions[0].values = vec![u64_ty; 10];
        mir.functions[0].values[7] = bool_ty;
        mir.functions[0].blocks = vec![
            BasicBlock {
                instructions: vec![
                    Instruction::Load {
                        dst: 0,
                        place: local(0),
                        volatile: false,
                    },
                    Instruction::Load {
                        dst: 1,
                        place: local(1),
                        volatile: false,
                    },
                ],
                terminator: Terminator::Jump(1),
            },
            BasicBlock {
                instructions: vec![
                    Instruction::Phi {
                        dst: 3,
                        incoming: vec![(0, 0), (2, 4)],
                    },
                    Instruction::Phi {
                        dst: 4,
                        incoming: vec![(0, 1), (2, 3)],
                    },
                    Instruction::Load {
                        dst: 5,
                        place: local(2),
                        volatile: false,
                    },
                    Instruction::Const { dst: 6, value: 0 },
                    Instruction::Binary {
                        dst: 7,
                        op: BinaryOp::Eq,
                        lhs: 5,
                        rhs: 6,
                    },
                ],
                terminator: Terminator::Branch {
                    condition: 7,
                    then_block: 3,
                    else_block: 2,
                },
            },
            BasicBlock {
                instructions: vec![
                    Instruction::Const { dst: 8, value: 1 },
                    Instruction::Binary {
                        dst: 9,
                        op: BinaryOp::Sub,
                        lhs: 5,
                        rhs: 8,
                    },
                    Instruction::Store {
                        place: local(2),
                        value: 9,
                        volatile: false,
                    },
                ],
                terminator: Terminator::Jump(1),
            },
            BasicBlock {
                instructions: vec![],
                terminator: Terminator::Return(Some(3)),
            },
        ];
        let asm = emit_assembly(&hir, &mir).unwrap();
        check_object_and_optional_execution(
            &asm,
            "li a0, 17\nli a1, 25\nli a2, 1\ncall exchange",
            25,
        );
    }

    /// A function with no near bound whose one conditional branch carries
    /// phi moves on both edges. The else edge swaps two values on its way
    /// back to the loop header, across a block of 24,000 operations; the
    /// then edge selects the result. The far form keeps the moves of each
    /// edge, and the function computes what its near form would.
    #[test]
    fn far_branch_runs_the_phi_moves_of_both_edges() {
        const PADDING: usize = 24_000;
        const FIRST_PADDING: ValueId = 10;
        let ast = parser::parse(
            "phi.oc",
            r#"
module phis;
@export @no_mangle
fn exchange(a: u64, b: u64, count: u64) -> u64 { return a + b + count; }
"#,
        )
        .unwrap();
        let hir = typeck::check(&[("phi.oc".into(), ast)]).unwrap();
        let mut mir = mir::lower(&hir).unwrap();
        let u64_ty = hir.types.primitive("u64").unwrap();
        let bool_ty = hir.types.primitive("bool").unwrap();
        let local = |id| Place {
            base: PlaceBase::Local(id),
            projections: Vec::new(),
            ty: u64_ty,
        };
        mir.functions[0].values = vec![u64_ty; FIRST_PADDING + PADDING];
        mir.functions[0].values[8] = bool_ty;
        mir.functions[0].blocks = vec![
            BasicBlock {
                instructions: vec![
                    Instruction::Load {
                        dst: 0,
                        place: local(0),
                        volatile: false,
                    },
                    Instruction::Load {
                        dst: 1,
                        place: local(1),
                        volatile: false,
                    },
                ],
                terminator: Terminator::Jump(1),
            },
            // The loop header.
            BasicBlock {
                instructions: vec![
                    Instruction::Phi {
                        dst: 2,
                        incoming: vec![(0, 0), (3, 3)],
                    },
                    Instruction::Phi {
                        dst: 3,
                        incoming: vec![(0, 1), (3, 2)],
                    },
                ],
                terminator: Terminator::Jump(3),
            },
            // Never entered. It stands between the header and the branch.
            BasicBlock {
                instructions: (0..PADDING)
                    .map(|index| Instruction::Binary {
                        dst: FIRST_PADDING + index,
                        op: BinaryOp::Add,
                        lhs: 0,
                        rhs: 1,
                    })
                    .collect(),
                terminator: Terminator::Unreachable,
            },
            // Counts down, and leaves when the count reaches zero.
            BasicBlock {
                instructions: vec![
                    Instruction::Load {
                        dst: 4,
                        place: local(2),
                        volatile: false,
                    },
                    Instruction::Const { dst: 5, value: 1 },
                    Instruction::Binary {
                        dst: 6,
                        op: BinaryOp::Sub,
                        lhs: 4,
                        rhs: 5,
                    },
                    Instruction::Store {
                        place: local(2),
                        value: 6,
                        volatile: false,
                    },
                    Instruction::Const { dst: 7, value: 0 },
                    Instruction::Binary {
                        dst: 8,
                        op: BinaryOp::Eq,
                        lhs: 6,
                        rhs: 7,
                    },
                ],
                terminator: Terminator::Branch {
                    condition: 8,
                    then_block: 4,
                    else_block: 1,
                },
            },
            BasicBlock {
                instructions: vec![Instruction::Phi {
                    dst: 9,
                    incoming: vec![(3, 3)],
                }],
                terminator: Terminator::Return(Some(9)),
            },
        ];
        let asm = emit_assembly(&hir, &mir).unwrap();
        let text = function_text(&asm, "exchange");
        assert!(near_code_bound(text).is_none());
        // The lines of one edge: from its label to its far jump.
        let edge = |name: &str, target: &str| {
            let label = format!(".L_ocore_riscv64_0_bb3_{name}_edge:\n");
            let start = text.find(&label).unwrap() + label.len();
            let jump = format!("  jump .L_ocore_riscv64_0_bb{target}, t6\n");
            let end = start + text[start..].find("  jump ").unwrap();
            assert!(
                text[end..].starts_with(&jump),
                "{name} edge: {}",
                &text[end..end + 60]
            );
            &text[start..end]
        };
        // Each phi move is two stores: one to stage the value on the stack,
        // one into the phi's slot once every value of the edge is staged.
        assert_eq!(edge("else", "1").matches("  sd t0, 0(t5)\n").count(), 4);
        assert_eq!(edge("then", "4").matches("  sd t0, 0(t5)\n").count(), 2);
        assert!(text.contains(
            "  beqz t0, .L_ocore_riscv64_0_bb3_else_edge\n  jump .L_ocore_riscv64_0_bb3_then_edge, t6\n"
        ));
        // One pass through the else edge swaps the values; two swap them back.
        check_object_and_optional_execution(
            &asm,
            "li a0, 17\nli a1, 25\nli a2, 2\ncall exchange",
            17,
        );
        check_object_and_optional_execution(
            &asm,
            "li a0, 17\nli a1, 25\nli a2, 3\ncall exchange",
            25,
        );
    }

    #[test]
    fn executes_overlapping_aggregate_copies_in_both_directions() {
        let asm = assembly(
            r#"
module copies;
@export @no_mangle
unsafe fn exercise() -> u64 {
    let mut bytes: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let start: *mut u8 = &mut bytes[0];
    let source: *const [u8; 8] = start as *const [u8; 8];
    let destination: *mut [u8; 8] = (start + 1) as *mut [u8; 8];
    *destination = *source;
    if bytes[1] != 0 { return 1; }
    if bytes[8] != 7 { return 2; }
    let reverse_source: *const [u8; 8] = (start + 1) as *const [u8; 8];
    let reverse_destination: *mut [u8; 8] = start as *mut [u8; 8];
    *reverse_destination = *reverse_source;
    if bytes[0] != 0 { return 3; }
    if bytes[7] != 7 { return 4; }
    return 42;
}
"#,
        )
        .unwrap();
        check_object_and_optional_execution(&asm, "call exercise", 42);
    }

    #[test]
    fn rejects_target_bound_abi_registers_and_port_io() {
        let error = assembly(r#"module abi; extern "sysv64" fn foreign(value: u64) -> u64; fn invoke() -> u64 { return foreign(1); }"#).unwrap_err();
        assert!(error.message.contains("sysv64"));
        let error =
            assembly("module ports; unsafe fn load() -> u8 { return inb(0x3f8); }").unwrap_err();
        assert!(error.message.contains("port-I/O"));
        for register in [
            "zero", "sp", "gp", "tp", "s0", "s1", "x0", "x2", "x8", "x9", "x32",
        ] {
            assert!(
                validate_register(register).is_err(),
                "{register} must be reserved"
            );
        }
        assert_eq!(
            validate_register("t5").unwrap(),
            validate_register("x30").unwrap()
        );
        let error = assembly(r#"module asm_alias; unsafe fn invoke(value: u64) -> void { let mut output: u64 = 0; asm!("nop", in("t0") value, out("x5") output); }"#).unwrap_err();
        assert!(error.message.contains("aliased"));
        let error = assembly(
            r#"module wrong_isa; @naked @no_mangle unsafe fn entry() -> void { asm!("mov rax, 1"); }"#,
        )
        .unwrap_err();
        assert!(error.message.contains("foreign architecture"));
    }

    #[test]
    fn rejects_invalid_compare_exchange_order_relationship_in_raw_mir() {
        let ast = parser::parse("orders.oc", r#"module orders; unsafe fn replace(pointer: *mut u64) -> u64 { return atomic_compare_exchange(pointer, 0, 1, relaxed, relaxed); }"#).unwrap();
        let hir = typeck::check(&[("orders.oc".into(), ast)]).unwrap();
        let mut mir = mir::lower(&hir).unwrap();
        let failure = mir.functions[0]
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .find_map(|instruction| match instruction {
                Instruction::Intrinsic {
                    intrinsic: Intrinsic::AtomicCompareExchange,
                    args,
                    ..
                } => Some(args[4]),
                _ => None,
            })
            .unwrap();
        let constant = mir.functions[0]
            .blocks
            .iter_mut()
            .flat_map(|block| &mut block.instructions)
            .find_map(|instruction| match instruction {
                Instruction::Const { dst, value } if *dst == failure => Some(value),
                _ => None,
            })
            .unwrap();
        *constant = MemoryOrder::Acquire as u64;
        let error = emit_assembly(&hir, &mir).unwrap_err();
        assert!(error.message.contains("failure"));
    }

    #[test]
    fn frame_size_overflow_and_invalid_alignment_are_rejected() {
        assert!(checked_align_up(u64::MAX, 16).is_err());
        assert!(checked_align_up(9, 3).is_err());
        assert_eq!(checked_align_up(9, 8).unwrap(), 16);
    }

    const TINY_LOOP: &str = r#"
module tiny;
@export @no_mangle
fn exercise(limit: u64) -> u64 {
    let mut x: u64 = 1;
    let mut i: u64 = 0;
    while i < limit {
        x = x * 3 + 1;
        if x == 0 { return 1; }
        i += 1;
    }
    if x > 100 { return 42; }
    return 2;
}
"#;

    /// The emitted text of one function: its `.section` line through its `.size`.
    fn function_text<'a>(asm: &'a str, symbol: &str) -> &'a str {
        let label = asm.find(&format!("\n{symbol}:\n")).unwrap();
        let start = asm[..label].rfind(".section ").unwrap();
        let size = format!(".size {symbol}, .-{symbol}\n");
        let end = label + asm[label..].find(&size).unwrap() + size.len();
        &asm[start..end]
    }

    /// Lines of `asm` that transfer control between blocks or edges.
    fn transfer_lines(asm: &str) -> Vec<&str> {
        asm.lines()
            .filter(|line| {
                ["  j ", "  jump ", "  bnez t0, ", "  beqz t0, "]
                    .iter()
                    .any(|prefix| line.starts_with(prefix))
            })
            .collect()
    }

    /// A loop whose body is `statements` dependent updates, a guard that
    /// returns 1 when `x` is zero, and a check of the result after two
    /// iterations (42 when it matches).
    fn far_loop_source(statements: usize) -> (String, u64) {
        let mut body = String::new();
        let mut x: u64 = 1;
        for _ in 0..2 {
            for k in 0..statements {
                x = x.wrapping_mul(3).wrapping_add(k as u64 % 7 + 1);
            }
        }
        for k in 0..statements {
            writeln!(body, "        x = x * 3 + {};", k % 7 + 1).unwrap();
        }
        let source = format!(
            r#"
module far;
@export @no_mangle
fn exercise(limit: u64) -> u64 {{
    let mut x: u64 = 1;
    let mut i: u64 = 0;
    while i < limit {{
{body}        if x == 0 {{ return 1; }}
        i += 1;
    }}
    if x == {x} {{ return 42; }}
    return 2;
}}
"#
        );
        (source, x)
    }

    #[test]
    fn function_under_the_near_limit_keeps_the_jumps_it_had() {
        let asm = assembly(TINY_LOOP).unwrap();
        // The transfers the backend emitted for this function before far jumps
        // existed (prebuilt compiler of the parent commit, `--emit asm`).
        assert_eq!(
            transfer_lines(&asm),
            [
                "  j .L_ocore_riscv64_0_bb0",
                "  j .L_ocore_riscv64_0_bb1",
                "  bnez t0, .L_ocore_riscv64_0_bb1_then_edge",
                "  j .L_ocore_riscv64_0_bb3",
                "  j .L_ocore_riscv64_0_bb2",
                "  bnez t0, .L_ocore_riscv64_0_bb2_then_edge",
                "  j .L_ocore_riscv64_0_bb5",
                "  j .L_ocore_riscv64_0_bb4",
                "  bnez t0, .L_ocore_riscv64_0_bb3_then_edge",
                "  j .L_ocore_riscv64_0_bb8",
                "  j .L_ocore_riscv64_0_bb7",
                "  j .L_ocore_riscv64_0_bb6",
                "  j .L_ocore_riscv64_0_bb1",
                "  j .L_ocore_riscv64_0_bb9",
            ]
        );
        assert!(!asm.contains("jump ") && !asm.contains("_else_edge"));
        let bound = near_code_bound(function_text(&asm, "exercise")).unwrap();
        assert!(bound > 0 && bound < NEAR_CODE_LIMIT);
        check_object_and_optional_execution(&asm, "li a0, 5\ncall exercise", 42);
    }

    #[test]
    fn function_over_the_near_limit_uses_only_far_block_jumps() {
        let (source, _) = far_loop_source(24_000);
        let asm = assembly(&source).unwrap();
        let text = function_text(&asm, "exercise");
        assert!(near_code_bound(text).is_none());
        // Every line has a bound: the function is far by its size alone.
        let total = text
            .lines()
            .enumerate()
            .map(|(index, line)| line_size_bound(line, index == 0).unwrap())
            .sum::<u64>();
        assert!(total >= 2 * NEAR_CODE_LIMIT, "{total}");
        let transfers = transfer_lines(&asm);
        assert!(transfers
            .iter()
            .all(|line| !line.starts_with("  j ") && !line.starts_with("  bnez t0, ")));
        let far = transfers
            .iter()
            .filter(|line| {
                line.starts_with("  jump .L_ocore_riscv64_0_bb") && line.ends_with(", t6")
            })
            .count();
        let skips = transfers
            .iter()
            .filter(|line| {
                line.starts_with("  beqz t0, .L_ocore_riscv64_0_bb") && line.ends_with("_else_edge")
            })
            .count();
        assert_eq!(far + skips, transfers.len());
        // Three conditional blocks; each has its two edge jumps and one jump
        // to its else edge's phi moves.
        assert_eq!(skips, 3);
        // At least three far jumps per conditional block and the entry jump.
        assert!(far > 3 * 3);
        // Every far jump's target is a block or then-edge label of the function,
        // and every `beqz` skips exactly one far jump to its own else edge.
        let lines = asm.lines().collect::<Vec<_>>();
        for (index, line) in lines.iter().enumerate() {
            if let Some(edge) = line.strip_prefix("  beqz t0, ") {
                assert!(
                    lines[index + 1].starts_with("  jump ")
                        && lines[index + 1].ends_with("_then_edge, t6")
                );
                assert_eq!(lines[index + 2], format!("{edge}:"));
            }
        }
        check_object_and_optional_execution(&asm, "li a0, 2\ncall exercise", 42);
    }

    /// The near form of the same large function: the assembler refuses it,
    /// which is why the far form exists.
    #[test]
    fn near_form_of_a_function_over_one_mebibyte_does_not_assemble() {
        use std::{fs, process::Command};
        let clang = std::env::var_os("OCORE_CLANG").unwrap_or_else(|| "clang".into());
        if Command::new(&clang).arg("--version").output().is_err() {
            eprintln!("Clang unavailable; RV64 near-form negative control skipped");
            return;
        }
        let (source, _) = far_loop_source(24_000);
        let ast = parser::parse("riscv64-test.oc", &source).unwrap();
        let hir = typeck::check(&[("riscv64-test.oc".into(), ast)]).unwrap();
        let mir = mir::lower(&hir).unwrap();
        let mut asm = String::from(".option norelax\n");
        FunctionCodegen::new(&hir, &mir.functions[0])
            .unwrap()
            .emit_with_range(&mut asm, false, JumpRange::Near)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("near.s"), &asm).unwrap();
        let result = Command::new(&clang)
            .args([
                "--target=riscv64-unknown-none-elf",
                "-march=rv64gc",
                "-mabi=lp64",
                "-c",
            ])
            .arg(dir.path().join("near.s"))
            .arg("-o")
            .arg(dir.path().join("near.o"))
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("fixup value out of range"));
    }

    #[test]
    fn size_bound_rejects_lines_it_cannot_bound() {
        assert_eq!(
            line_size_bound(".section .text,\"ax\",@progbits", true),
            Some(0)
        );
        assert_eq!(
            line_size_bound(".section .text,\"ax\",@progbits", false),
            None
        );
        assert_eq!(line_size_bound(".balign 64", false), Some(63));
        assert_eq!(line_size_bound(".balign 3", false), None);
        assert_eq!(line_size_bound("  li t0, 2047", false), Some(4));
        assert_eq!(line_size_bound("  li t0, -2049", false), Some(8));
        assert_eq!(line_size_bound("  li t0, 2147483648", false), Some(32));
        assert_eq!(line_size_bound("  li t0, 0x10", false), Some(32));
        assert_eq!(line_size_bound("  ld t0, 0(t5)", false), Some(4));
        assert_eq!(line_size_bound("  ld t0, symbol", false), Some(8));
        assert_eq!(line_size_bound("  ld t0, symbol+(4)", false), Some(8));
        assert_eq!(line_size_bound("  bnez t0, .L_x", false), Some(8));
        assert_eq!(line_size_bound(".L_x:", false), Some(0));
        for line in [
            "  .space 2000000",
            "  .fill 10, 8, 0",
            "  .rept 100",
            "  .option relax",
            "  .text",
            "  nop; .space 99",
            "  nop\r.space 99",
            "  /* */ .space 99",
            "  foo: nop",
            "  my_macro",
            "  .set .L_x, far",
            // A comment after an instruction can hide its operands: this
            // load of a symbol is eight bytes, and its text ends like a
            // register-relative one.
            "  ld t0, symbol # (sp)",
            "  ld t0, symbol // (sp)",
            "  ld t0, symbol#(sp)",
            "  ld t0, symbol//(sp)",
            "  addi t0, t0, 1 # one",
            "  addi t0, t0, 1 // one",
            ".L_x: # a label",
            ".L_x: // a label",
            "// only a comment",
        ] {
            assert_eq!(line_size_bound(line, false), None, "{line:?}");
        }
        assert_eq!(line_size_bound("  # only a comment", false), Some(0));
    }

    #[test]
    fn inline_assembly_that_may_define_macros_makes_every_function_far() {
        let asm = assembly(&format!(
            "{TINY_LOOP}\n@naked @no_mangle unsafe fn entry() -> void {{ asm!(\".macro twice\\nnop\\nnop\\n.endm\"); }}"
        ))
        .unwrap();
        assert!(!asm.contains("  j .L_ocore"));
        assert!(asm.contains("  jump .L_ocore_riscv64_0_bb0, t6"));
        let asm = assembly(&format!(
            "{TINY_LOOP}\n@export @no_mangle unsafe fn other() -> u64 {{ let mut value: u64 = 0; asm!(\".space 2000000\", out(\"t0\") value); return value; }}"
        ))
        .unwrap();
        // Only the function holding the unbounded template goes far.
        assert!(asm.contains("  j .L_ocore_riscv64_0_bb0"));
        assert!(asm.contains("  jump .L_ocore_riscv64_1_bb0, t6"));
        // An included file may define macros too, and the assembler reads
        // both directives in upper case as well.
        for template in [
            ".include other.inc",
            ".INCLUDE other.inc",
            ".MACRO nothing\\n.ENDM",
        ] {
            let asm = assembly(&format!(
                "{TINY_LOOP}\n@naked @no_mangle unsafe fn entry() -> void {{ asm!(\"{template}\"); }}"
            ))
            .unwrap();
            assert!(!asm.contains("  j .L_ocore"), "{template}");
            assert!(
                asm.contains("  jump .L_ocore_riscv64_0_bb0, t6"),
                "{template}"
            );
        }
    }

    /// A far function lengthens the output; the array check labels of a later
    /// near function, numbered from the output length, must not move.
    #[test]
    fn near_function_after_a_far_one_keeps_its_bytes() {
        let program = |template: &str| {
            format!(
                r#"
module order;
@export @no_mangle unsafe fn first() -> u64 {{ let mut value: u64 = 0; asm!("{template}", out("t0") value); return value; }}
@export @no_mangle fn second() -> u64 {{
    let mut bytes: [u8; 8] = [0; 8];
    bytes[3] = 7;
    if bytes[3] == 7 {{ return 42; }}
    return 1;
}}
"#
            )
        };
        let near = assembly(&program("nop")).unwrap();
        let far = assembly(&program("ud2")).unwrap();
        assert!(near.contains("  j .L_ocore_riscv64_0_bb0"));
        assert!(far.contains("  jump .L_ocore_riscv64_0_bb0, t6"));
        let second = function_text(&near, "second");
        assert!(second.contains("_array_"), "{second}");
        assert_eq!(second, function_text(&far, "second"));
        assert!(near.len() < far.len());
    }

    /// The array helper section follows the rule of a function: when a
    /// template may define macros it has no bound, and its jumps are far.
    #[test]
    fn array_helpers_go_far_when_a_template_may_define_macros() {
        let program = |template: &str| {
            format!(
                r#"
module helpers;
@export @no_mangle
fn pick(index: u64) -> u64 {{
    let values: [u64; 4] = [10, 20, 30, 40];
    return values[index];
}}
@naked @no_mangle unsafe fn entry() -> void {{ asm!("{template}"); }}
"#
            )
        };
        let near = assembly(&program("ret")).unwrap();
        assert!(near.contains("  j .L_ocore_array_bounds_unsigned\n"));
        assert!(!near.contains("  jump "));
        let far = assembly(&program(".macro nothing\\n.endm")).unwrap();
        assert!(far.contains("  jump .L_ocore_array_bounds_unsigned, t0\n"));
        assert!(!far.contains("  j .L"));
        for asm in [&near, &far] {
            check_object_and_optional_execution(asm, "li a0, 2\ncall pick", 30);
        }
    }

    #[test]
    fn array_helper_section_goes_far_past_the_near_limit() {
        let shapes = (0..20_000u64)
            .map(|index| ArrayHelperShape {
                signed: index % 2 == 0,
                len: 0x1234_5678_9abc + index,
                size: 0x7_0000_0001 + index,
            })
            .collect::<std::collections::BTreeSet<_>>();
        let mut near = String::new();
        emit_array_helpers(&shapes, JumpRange::Near, &mut near);
        assert!(near_code_bound(&near).is_none());
        let mut far = String::new();
        emit_array_helpers(&shapes, JumpRange::Far, &mut far);
        assert_eq!(
            far.matches("  jump .L_ocore_array_bounds_signed, t0")
                .count(),
            10_000
        );
        assert_eq!(
            far.matches("  jump .L_ocore_array_bounds_unsigned, t0")
                .count(),
            10_000
        );
        assert!(!far.contains("  j .L"));
        check_object_and_optional_execution(&format!(".option norelax\n{far}"), "li a0, 0", 0);
        let few = shapes.iter().take(3).copied().collect();
        let mut small = String::new();
        emit_array_helpers(&few, JumpRange::Near, &mut small);
        assert!(near_code_bound(&small).is_some());
    }

    /// Reads one section's bytes from a little-endian ELF64 object.
    fn elf_section(bytes: &[u8], wanted: &str) -> Option<Vec<u8>> {
        let u16_at =
            |offset: usize| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize;
        let u32_at = |offset: usize| {
            u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
        };
        let u64_at = |offset: usize| {
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap()) as usize
        };
        let (table, entry, count, names) = (u64_at(0x28), u16_at(0x3a), u16_at(0x3c), u16_at(0x3e));
        let header = |index: usize| table + index * entry;
        let names_offset = u64_at(header(names) + 0x18);
        (0..count).find_map(|index| {
            let name_start = names_offset + u32_at(header(index));
            let name_end = name_start + bytes[name_start..].iter().position(|byte| *byte == 0)?;
            (&bytes[name_start..name_end] == wanted.as_bytes()).then(|| {
                let offset = u64_at(header(index) + 0x18);
                bytes[offset..offset + u64_at(header(index) + 0x20)].to_vec()
            })
        })
    }

    /// Assembles every line the bound counts between two labels and checks the
    /// assembled size of each line against its bound.
    #[test]
    fn size_bound_is_at_least_the_assembled_size_of_each_line() {
        use std::{fs, process::Command};
        let clang = std::env::var_os("OCORE_CLANG").unwrap_or_else(|| "clang".into());
        if Command::new(&clang).arg("--version").output().is_err() {
            eprintln!("Clang unavailable; RV64 line-size bound check skipped");
            return;
        }
        let mut asm = assembly(
            r#"
module forms;
static mut BYTE: i8 = 0;
static mut WORD: u32 = 9;
@packed struct Packed { tag: u8, value: i64 }
fn sum(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64, i: u64, j: u64) -> u64 {
    return a + b + c + d + e + f + g + h + i + j;
}
@export @no_mangle
unsafe fn exercise(divisor: i64, index: u64) -> u64 {
    let mut bytes: [u8; 8193] = [0; 8193];
    let mut packed: Packed = Packed { tag: 1, value: -(9 as i64) };
    let copy: Packed = packed;
    bytes[index] = 7;
    packed.value = copy.value / divisor + (copy.value % divisor);
    let callback: fn(u64, u64, u64, u64, u64, u64, u64, u64, u64, u64) -> u64 = sum;
    let total: u64 = callback(1, 2, 3, 4, 5, 6, 7, 8, 9, 0x123456789abcdef) + sum(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    if atomic_fetch_add(&mut BYTE, 1, acq_rel) != 0 { return 1; }
    if atomic_compare_exchange(&mut WORD, 9, 0x80000000, acq_rel, acquire) != 9 { return 2; }
    let pointer: *mut u32 = &mut WORD;
    if volatile_load(pointer) == 0 { return 3; }
    let mut extra: u64 = 0;
    asm!("li t0, 5\nld t1, 0(sp)", out("t0") extra);
    return total + extra + (bytes[8192] as u64) + (packed.value as u64);
}
"#,
        )
        .unwrap();
        asm.push_str(".option norelax\n");
        for value in [
            0i64,
            2047,
            -2048,
            2048,
            i32::MAX as i64,
            i32::MIN as i64,
            1 << 32,
            i64::MAX,
            i64::MIN,
            0x5555_5555_5555_5555,
            -0x1234_5678_9abc_def1,
        ] {
            writeln!(asm, ".section .text.li\n  li t6, {value}").unwrap();
        }
        asm.push_str("  nop\n  ebreak\n  ld t0, 8(sp)\n  sd t0, -8(x31)\n");
        // A conditional branch the assembler must relax to its 8-byte form.
        asm.push_str("  bnez t0, .Lprobe_far_target\n  .space 8000\n.Lprobe_far_target:\n");
        // The far jump itself, the call and the address of a symbol.
        asm.push_str("  jump .Lprobe_far_target, t6\n  call .Lprobe_far_target\n");
        asm.push_str("  lla t0, .Lprobe_far_target\n");
        let mut probed = String::new();
        let mut checks = Vec::new();
        for line in asm.lines() {
            match line_size_bound(line, true) {
                Some(bound)
                    if !line.trim_start().starts_with('.')
                        && !line.trim_end().ends_with(':')
                        && bound > 0 =>
                {
                    let index = checks.len();
                    writeln!(
                        probed,
                        ".Lprobe_start_{index}:\n{line}\n.Lprobe_end_{index}:"
                    )
                    .unwrap();
                    checks.push((line.to_owned(), bound));
                }
                _ => writeln!(probed, "{line}").unwrap(),
            }
        }
        probed.push_str(".section .probe_sizes,\"a\",@progbits\n");
        for index in 0..checks.len() {
            writeln!(
                probed,
                "  .quad .Lprobe_end_{index} - .Lprobe_start_{index}"
            )
            .unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("forms.s"), &probed).unwrap();
        let result = Command::new(&clang)
            .args([
                "--target=riscv64-unknown-none-elf",
                "-march=rv64gc",
                "-mabi=lp64",
                "-c",
            ])
            .arg(dir.path().join("forms.s"))
            .arg("-o")
            .arg(dir.path().join("forms.o"))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let object = fs::read(dir.path().join("forms.o")).unwrap();
        assert!(
            elf_section(&object, ".rela.probe_sizes").is_none(),
            "sizes must be resolved"
        );
        let sizes = elf_section(&object, ".probe_sizes").unwrap();
        assert_eq!(sizes.len(), checks.len() * 8);
        let mut mnemonics = std::collections::BTreeSet::new();
        for ((line, bound), size) in checks.iter().zip(sizes.chunks(8)) {
            let size = u64::from_le_bytes(size.try_into().unwrap());
            assert!(
                size > 0 && size <= *bound,
                "{line:?}: {size} bytes, bound {bound}"
            );
            if line.contains(".Lprobe_far_target") {
                assert_eq!(size, 8, "the relaxed branch form");
            }
            mnemonics.insert(line.split_whitespace().next().unwrap().to_owned());
        }
        for mnemonic in [
            "li", "lla", "call", "jump", "jalr", "j", "bnez", "beqz", "bltu", "bgeu", "ld", "sd",
            "lbu", "sb", "mulhu", "div", "rem", "lr.w.aq", "sc.w.rl", "fence", "unimp", "ret",
            "nop", "ebreak",
        ] {
            assert!(mnemonics.contains(mnemonic), "{mnemonic} not exercised");
        }
    }

    /// The assembler takes `#` and `//` for the start of a comment. A load
    /// of a symbol is eight bytes with either after it, whatever the comment
    /// says, which is why a line with one has no bound.
    #[test]
    fn a_comment_after_an_instruction_is_a_comment_to_the_assembler() {
        use std::{fs, process::Command};
        let clang = std::env::var_os("OCORE_CLANG").unwrap_or_else(|| "clang".into());
        if Command::new(&clang).arg("--version").output().is_err() {
            eprintln!("Clang unavailable; RV64 comment check skipped");
            return;
        }
        let lines = [
            "  ld t0, probe_symbol # (sp)",
            "  ld t0, probe_symbol // (sp)",
            "  ld t0, probe_symbol#(sp)",
            "  ld t0, probe_symbol//(sp)",
        ];
        let mut asm = String::from(".option norelax\n.text\n");
        for (index, line) in lines.iter().enumerate() {
            assert_eq!(line_size_bound(line, false), None, "{line:?}");
            // Without the comment the same text reads as a load through sp.
            let bare = line.replace("//", " ").replace('#', " ");
            assert_eq!(line_size_bound(&bare, false), Some(4), "{bare:?}");
            writeln!(asm, ".Lprobe_start_{index}:\n{line}\n.Lprobe_end_{index}:").unwrap();
        }
        asm.push_str(".data\nprobe_symbol: .quad 0\n.section .probe_sizes,\"a\",@progbits\n");
        for index in 0..lines.len() {
            writeln!(asm, "  .quad .Lprobe_end_{index} - .Lprobe_start_{index}").unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("comments.s"), &asm).unwrap();
        let result = Command::new(&clang)
            .args([
                "--target=riscv64-unknown-none-elf",
                "-march=rv64gc",
                "-mabi=lp64",
                "-c",
            ])
            .arg(dir.path().join("comments.s"))
            .arg("-o")
            .arg(dir.path().join("comments.o"))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let object = fs::read(dir.path().join("comments.o")).unwrap();
        let sizes = elf_section(&object, ".probe_sizes").unwrap();
        assert_eq!(sizes.len(), lines.len() * 8);
        for (line, size) in lines.iter().zip(sizes.chunks(8)) {
            assert_eq!(u64::from_le_bytes(size.try_into().unwrap()), 8, "{line:?}");
        }
    }
}
