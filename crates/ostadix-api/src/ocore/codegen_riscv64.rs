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
//! References: RISC-V ELF psABI (integer calling convention), and the RISC-V
//! Unprivileged/Privileged ISA specifications published by RISC-V International.

use super::assembly::{Assembly, Line};
use super::assembly_riscv64::{Mem, Operation::*, Ordering, Reg, Riscv64, Width};
use super::assembly_riscv64::{
    A0, A1, A2, A3, A7, RA, S0, S1, SP, T0, T1, T2, T3, T4, T5, T6, ZERO,
};
use super::ast::{Abi, BinaryOp, UnaryOp};
use super::codegen_common::{begin_function, code_section, emit_statics, end, stack_note};
use super::hir::*;
use super::mir::*;
use super::{Diagnostic, Span};

pub fn emit_assembly(hir: &HirProgram, mir: &MirProgram) -> Result<String, Diagnostic> {
    Ok(assembly(hir, mir, false, false)?.into_text())
}

pub(super) fn assembly(
    hir: &HirProgram,
    mir: &MirProgram,
    function_sections: bool,
    data_sections: bool,
) -> Result<Assembly<Riscv64>, Diagnostic> {
    let mut out = Assembly::new();
    out.note(".file \"ocore\"");
    out.note(".option push");
    out.note(".option norelax");
    emit_statics(hir, data_sections, &mut out)?;
    let mut array_helpers = std::collections::BTreeSet::new();
    for function in &mir.functions {
        let codegen = FunctionCodegen::new(hir, function)?;
        array_helpers.extend(codegen.arrays.helper_shapes.iter().copied());
        codegen.emit(&mut out, function_sections)?;
    }
    if !array_helpers.is_empty() {
        emit_array_helpers(&array_helpers, &mut out);
    }
    out.note(".option pop");
    out.push(stack_note());
    Ok(out)
}

fn emit_array_helpers(
    shapes: &std::collections::BTreeSet<ArrayHelperShape>,
    out: &mut Assembly<Riscv64>,
) {
    const HELPERS: &str = ".L_ocore_array_bounds";
    const SIGNED: &str = ".L_ocore_array_bounds_signed";
    const UNSIGNED: &str = ".L_ocore_array_bounds_unsigned";
    const TRAP: &str = ".L_ocore_array_bounds_trap";
    out.push(code_section(".text.ocore_fn.__array_bounds"));
    out.push(Line::Align(16));
    out.note(".type .L_ocore_array_bounds,@function");
    out.label(HELPERS);
    for shape in shapes {
        out.label(shape.label());
        emit_u64(A2, shape.len, out);
        emit_u64(A3, shape.size, out);
        out.op(Jump, (if shape.signed { SIGNED } else { UNSIGNED }, T0));
    }
    out.label(SIGNED);
    out.op(Bltz, (A1, TRAP));
    out.label(UNSIGNED);
    out.op(Bgeu, (A1, A2, TRAP));
    out.op(Mulhu, [T0, A1, A3]);
    out.op(Bnez, (T0, TRAP));
    out.op(Mul, [T0, A1, A3]);
    out.op(Add, [T1, A0, T0]);
    out.op(Bltu, (T1, A0, TRAP));
    out.op(Mv, [A0, T1]);
    out.op(Ret, ());
    out.label(TRAP);
    out.op(Unimp, ());
    end(HELPERS, out);
}

/// The bytes below the incoming stack pointer that hold `ra` and `s0` to
/// `s11`, padded to 16.
const SAVED: i32 = 112;

/// The callee-saved registers `s0` to `s11`, and where a function keeps them.
fn saved_registers() -> impl Iterator<Item = (usize, Mem)> {
    (0..=11).map(|index| (index, Mem::at(SP).plus(SAVED - 16 - 8 * index as i32)))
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
        })
    }

    fn emit(&self, out: &mut Assembly<Riscv64>, function_sections: bool) -> Result<(), Diagnostic> {
        if self.source.attrs.interrupt || self.source.abi == Abi::Interrupt {
            return Err(codegen_error("RISC-V interrupt ABI requires an explicit trap-frame convention; use operand-free @naked assembly"));
        }
        self.require_native_abi(&self.source.abi)?;
        begin_function(self.source, function_sections, out);
        if self.source.attrs.naked {
            self.emit_naked(out)?;
        } else {
            out.op(Addi, (SP, SP, -SAVED));
            out.op(Sd, (RA, Mem::at(SP).plus(SAVED - 8)));
            for (index, slot) in saved_registers() {
                out.op(Sd, (Reg::saved(index), slot));
            }
            out.op(Addi, (S0, SP, SAVED));
            if self.frame.align > 16 {
                emit_u64(T6, self.frame.align.wrapping_neg(), out);
                out.op(And, [SP, SP, T6]);
            }
            out.op(Mv, [S1, SP]);
            self.reserve_stack(out);
            self.store_parameters(out)?;
            if self.mir.entry != 0 {
                out.op(Jump, (self.block(self.mir.entry), T0));
            }
            for (block_id, block) in self.mir.blocks.iter().enumerate() {
                out.label(self.block(block_id));
                for (instruction_index, instruction) in block.instructions.iter().enumerate() {
                    if !matches!(instruction, Instruction::Phi { .. }) {
                        self.emit_instruction(block_id, instruction_index, instruction, out)?;
                    }
                }
                self.emit_terminator(block_id, &block.terminator, out)?;
            }
        }
        end(&self.source.symbol, out);
        Ok(())
    }

    fn block(&self, id: BlockId) -> String {
        format!("{}_bb{id}", self.label_prefix)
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

    fn emit_naked(&self, out: &mut Assembly<Riscv64>) -> Result<(), Diagnostic> {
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

    fn reserve_stack(&self, out: &mut Assembly<Riscv64>) {
        emit_stack_adjust(self.frame.size, false, out);
    }

    fn store_parameters(&self, out: &mut Assembly<Riscv64>) -> Result<(), Diagnostic> {
        for (index, local) in self.source.params.iter().enumerate() {
            let ty = self.source.locals[*local].ty;
            self.require_call_scalar_type(ty, self.source.abi, "function parameter")?;
            let register = if index < 8 {
                Reg::argument(index)
            } else {
                emit_base_offset(T5, S0, (index - 8) as u64 * 8, out);
                out.op(Ld, (T0, Mem::at(T5).plus(0)));
                T0
            };
            self.store_reg_to_frame(register, self.frame.locals[*local], ty, out)?;
        }
        Ok(())
    }

    fn load_array_base(
        &self,
        base: ValueId,
        register: Reg,
        out: &mut Assembly<Riscv64>,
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
        address: Reg,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        if let Some((loaded, place)) = &self.arrays.adjacent_loads[dst] {
            validate_value_place(self.hir, self.mir, place).map_err(codegen_error)?;
            self.require_same_type(
                self.mir.values[*loaded],
                place.ty,
                "fused array load result",
            )?;
            self.require_value_scalar_type(place.ty, "fused array load")?;
            self.load_place_memory(T0, address, place, out)?;
            self.store_value(*loaded, T0, out);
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
        out: &mut Assembly<Riscv64>,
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
                emit_u64(T0, *value, out);
                self.normalize_scalar(T0, self.mir.values[*dst], out)?;
                self.store_value(*dst, T0, out);
            }
            Instruction::FunctionAddress { dst, function } => {
                self.validate_function_address(*dst, *function)?;
                emit_symbol_address(T0, &self.hir.functions[*function].symbol, out);
                self.store_value(*dst, T0, out);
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
                let label = out.unique(format_args!("{}_array", self.label_prefix));
                let (trap, done) = (format!("{label}_trap"), format!("{label}_done"));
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
                        out.op(Unimp, ());
                        return Ok(());
                    }
                    ArrayIndexPlan::Offset(offset) => {
                        self.load_array_base(*base, A0, out)?;
                        if offset != 0 {
                            emit_u64(T0, offset, out);
                            out.op(Add, [T1, A0, T0]);
                            out.op(Bgeu, (T1, A0, &done));
                            out.op(Unimp, ());
                            out.label(done);
                            out.op(Mv, [A0, T1]);
                        }
                        self.store_array_result(*dst, A0, out)?;
                        return Ok(());
                    }
                    ArrayIndexPlan::Dynamic => {}
                }
                self.load_array_base(*base, A0, out)?;
                self.load_value(*index, A1, out);
                let shape = ArrayHelperShape {
                    signed: is_signed(&self.hir.types.types[self.mir.values[*index]]),
                    len,
                    size,
                };
                if self.source.attrs.link_section.is_some() {
                    // Keep inserted checks in the source's executable domain.
                    emit_u64(A2, shape.len, out);
                    emit_u64(A3, shape.size, out);
                    if shape.signed {
                        out.op(Bltz, (A1, &trap));
                    }
                    out.op(Bgeu, (A1, A2, &trap));
                    out.op(Mulhu, [T0, A1, A3]);
                    out.op(Bnez, (T0, &trap));
                    out.op(Mul, [T0, A1, A3]);
                    out.op(Add, [T1, A0, T0]);
                    out.op(Bltu, (T1, A0, &trap));
                    out.op(Mv, [A0, T1]);
                    out.op(J, [&done]);
                    out.label(trap);
                    out.op(Unimp, ());
                    out.label(done);
                } else {
                    out.op(Call, [shape.label()]);
                }
                self.store_array_result(*dst, A0, out)?;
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
                self.place_address(place, T1, out)?;
                self.store_value(*dst, T1, out);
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
                self.place_address(place, T1, out)?;
                if *volatile {
                    self.guard_volatile_alignment(T1, place, out);
                    self.load_memory(T0, T1, place.ty, out)?;
                } else {
                    self.load_place_memory(T0, T1, place, out)?;
                }
                self.store_value(*dst, T0, out);
            }
            Instruction::Store {
                place,
                value,
                volatile,
            } => {
                self.require_same_type(self.mir.values[*value], place.ty, "store value")?;
                self.require_value_scalar_type(place.ty, "store")?;
                self.load_value(*value, T0, out);
                self.place_address(place, T1, out)?;
                if *volatile {
                    self.guard_volatile_alignment(T1, place, out);
                    self.store_memory(T0, T1, place.ty, out)?;
                } else {
                    self.store_place_memory(T0, T1, place, out)?;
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
                    self.place_address(destination, T1, out)?;
                    self.place_address(source, T2, out)?;
                    emit_u64(T3, *size, out);
                    let forward = format!("{label}_forward");
                    let backward = format!("{label}_backward");
                    let done = format!("{label}_done");
                    let (to, from, left) = (T1, T2, T3);
                    out.op(Bltu, (to, from, &forward));
                    out.op(Add, [T4, from, left]);
                    out.op(Bgeu, (to, T4, &forward));
                    out.op(Add, [to, to, left]);
                    out.op(Add, [from, from, left]);
                    out.label(&backward);
                    out.op(Addi, (to, to, -1));
                    out.op(Addi, (from, from, -1));
                    out.op(Lbu, (T0, Mem::at(from).plus(0)));
                    out.op(Sb, (T0, Mem::at(to).plus(0)));
                    out.op(Addi, (left, left, -1));
                    out.op(Bnez, (left, backward));
                    out.op(J, [&done]);
                    out.label(&forward);
                    out.op(Lbu, (T0, Mem::at(from).plus(0)));
                    out.op(Sb, (T0, Mem::at(to).plus(0)));
                    out.op(Addi, (to, to, 1));
                    out.op(Addi, (from, from, 1));
                    out.op(Addi, (left, left, -1));
                    out.op(Bnez, (left, forward));
                    out.label(done);
                }
            }
            Instruction::Unary { dst, op, operand } => {
                self.validate_unary(*dst, *op, *operand)?;
                self.load_value(*operand, T0, out);
                match op {
                    UnaryOp::Neg => out.op(Neg, [T0, T0]),
                    UnaryOp::Not => out.op(Xori, (T0, T0, 1)),
                    UnaryOp::BitNot => out.op(Not, [T0, T0]),
                    UnaryOp::Deref | UnaryOp::AddressOf { .. } => {
                        return Err(codegen_error("place unary operation escaped MIR lowering"));
                    }
                }
                self.normalize_scalar(T0, self.mir.values[*dst], out)?;
                self.store_value(*dst, T0, out);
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
                self.load_value(*value, T0, out);
                self.normalize_scalar(T0, *repr, out)?;
                self.store_value(*dst, T0, out);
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
                self.load_value(*value, T0, out);
                self.normalize_scalar(T0, *from, out)?;
                self.normalize_scalar(T0, *to, out)?;
                self.store_value(*dst, T0, out);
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
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        self.validate_binary(dst, op, lhs, rhs)?;
        self.load_value(lhs, T0, out);
        self.load_value(rhs, T1, out);
        let signed = is_signed(&self.hir.types.types[self.mir.values[lhs]]);
        match op {
            BinaryOp::Add | BinaryOp::Sub => {
                if let Type::Pointer { pointee, .. } = self.hir.types.types[self.mir.values[lhs]] {
                    let scale = self.hir.types.layout(pointee).size;
                    if scale != 1 {
                        emit_u64(T2, scale, out);
                        out.op(Mul, [T1, T1, T2]);
                    }
                }
                out.op(if op == BinaryOp::Add { Add } else { Sub }, [T0, T0, T1]);
            }
            BinaryOp::Mul => out.op(Mul, [T0, T0, T1]),
            BinaryOp::Div | BinaryOp::Rem => {
                // RV64 DIV/REM have defined nontrapping error values; retain
                // O-core's existing arithmetic trap boundary explicitly.
                out.op(Bnez, (T1, "1f"));
                out.op(Unimp, ());
                out.label("1");
                if signed && self.hir.types.layout(self.mir.values[lhs]).size == 8 {
                    emit_u64(T2, 0x8000_0000_0000_0000, out);
                    out.op(Bne, (T0, T2, "2f"));
                    out.op(Li, (T2, -1));
                    out.op(Bne, (T1, T2, "2f"));
                    out.op(Unimp, ());
                    out.label("2");
                }
                let operation = match (op, signed) {
                    (BinaryOp::Div, true) => Div,
                    (BinaryOp::Div, false) => Divu,
                    (BinaryOp::Rem, true) => Rem,
                    (BinaryOp::Rem, false) => Remu,
                    _ => unreachable!(),
                };
                out.op(operation, [T0, T0, T1]);
            }
            BinaryOp::BitAnd => out.op(And, [T0, T0, T1]),
            BinaryOp::BitOr => out.op(Or, [T0, T0, T1]),
            BinaryOp::BitXor => out.op(Xor, [T0, T0, T1]),
            BinaryOp::ShiftLeft => out.op(Sll, [T0, T0, T1]),
            BinaryOp::ShiftRight => out.op(if signed { Sra } else { Srl }, [T0, T0, T1]),
            BinaryOp::Eq | BinaryOp::NotEq => {
                out.op(Xor, [T0, T0, T1]);
                out.op(if op == BinaryOp::Eq { Seqz } else { Snez }, [T0, T0]);
            }
            BinaryOp::Less | BinaryOp::Greater | BinaryOp::LessEq | BinaryOp::GreaterEq => {
                let (left, right) = if matches!(op, BinaryOp::Greater | BinaryOp::LessEq) {
                    (T1, T0)
                } else {
                    (T0, T1)
                };
                out.op(if signed { Slt } else { Sltu }, [T0, left, right]);
                if matches!(op, BinaryOp::LessEq | BinaryOp::GreaterEq) {
                    out.op(Xori, (T0, T0, 1));
                }
            }
            BinaryOp::LogicalAnd | BinaryOp::LogicalOr => {
                return Err(codegen_error(
                    "logical operator escaped short-circuit lowering",
                ))
            }
        }
        self.normalize_scalar(T0, self.mir.values[dst], out)?;
        self.store_value(dst, T0, out);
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

    fn setup_call_args(
        &self,
        args: &[ValueId],
        out: &mut Assembly<Riscv64>,
    ) -> Result<u64, Diagnostic> {
        let stack_size = align_up(args.len().saturating_sub(8) as u64 * 8, 16);
        emit_stack_adjust(stack_size, false, out);
        for (index, value) in args.iter().enumerate().skip(8) {
            self.load_value(*value, T0, out);
            self.normalize_abi(T0, self.mir.values[*value], out)?;
            emit_base_offset(T5, SP, (index - 8) as u64 * 8, out);
            out.op(Sd, (T0, Mem::at(T5).plus(0)));
        }
        for (index, value) in args.iter().take(8).enumerate() {
            let register = Reg::argument(index);
            self.load_value(*value, register, out);
            self.normalize_abi(register, self.mir.values[*value], out)?;
        }
        Ok(stack_size)
    }

    fn finish_call(
        &self,
        dst: Option<ValueId>,
        stack_size: u64,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        emit_stack_adjust(stack_size, true, out);
        if let Some(dst) = dst {
            if matches!(self.hir.types.types[self.mir.values[dst]], Type::Bool) {
                // Consume the boolean's byte-width representation before
                // canonicalizing. This also tolerates unspecified upper return
                // bits from low-level foreign entry points across supported ISAs.
                out.op(Andi, (A0, A0, 255));
            }
            self.normalize_scalar(A0, self.mir.values[dst], out)?;
            self.store_value(dst, A0, out);
        }
        Ok(())
    }

    fn emit_indirect_call(
        &self,
        dst: Option<ValueId>,
        callee: ValueId,
        args: &[ValueId],
        out: &mut Assembly<Riscv64>,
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
        self.load_value(callee, T0, out);
        out.op(Jalr, (RA, Mem::at(T0).plus(0)));
        self.finish_call(dst, stack_size, out)
    }

    fn emit_call(
        &self,
        dst: Option<ValueId>,
        function: FunctionId,
        args: &[ValueId],
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        self.validate_call(dst, function, args)?;
        let stack_size = self.setup_call_args(args, out)?;
        out.op(Call, [&self.hir.functions[function].symbol]);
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
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        self.validate_intrinsic(dst, intrinsic, args)?;
        match intrinsic {
            Intrinsic::EnableInterrupts => out.op(Csrsi, ("sstatus", 2)),
            Intrinsic::DisableInterrupts => out.op(Csrci, ("sstatus", 2)),
            Intrinsic::Halt => out.op(Wfi, ()),
            Intrinsic::InvalidatePage => {
                self.load_value(args[0], T0, out);
                out.op(SfenceVma, [T0, ZERO]);
            }
            Intrinsic::Syscall(count) => {
                self.load_value(args[0], A7, out);
                for (index, value) in args[1..].iter().take(count as usize).enumerate() {
                    self.load_value(*value, Reg::argument(index), out);
                }
                out.op(Ecall, ());
                if let Some(dst) = dst {
                    self.normalize_scalar(A0, self.mir.values[dst], out)?;
                    self.store_value(dst, A0, out);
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
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        let Type::Pointer { pointee, .. } = self.hir.types.types[self.mir.values[args[0]]] else {
            unreachable!()
        };
        let size = self.hir.types.layout(pointee).size;
        self.load_value(args[0], T1, out);
        if size > 1 {
            emit_alignment_check(T1, T0, size, out);
        }
        out.op(Fence, ["rw", "rw"]);
        if intrinsic == Intrinsic::AtomicLoad {
            self.load_memory(T0, T1, pointee, out)?;
        } else if intrinsic == Intrinsic::AtomicStore {
            self.load_value(args[1], T0, out);
            self.store_memory(T0, T1, pointee, out)?;
        } else {
            self.load_value(args[1], T2, out);
            normalize_bits(T2, size, out);
            if intrinsic == Intrinsic::AtomicCompareExchange {
                self.load_value(args[2], T3, out);
                normalize_bits(T3, size, out);
            }
            let width = if size == 8 { Width::D } else { Width::W };
            if size >= 4 && intrinsic != Intrinsic::AtomicCompareExchange {
                let operation = if intrinsic == Intrinsic::AtomicExchange {
                    Amoswap(width, Ordering::Both)
                } else {
                    Amoadd(width, Ordering::Both)
                };
                out.op(operation, (T0, T2, Mem::at(T1)));
            } else if size >= 4 {
                out.label("1");
                out.op(Lr(width, Ordering::Acquire), (T0, Mem::at(T1)));
                normalize_bits(T0, size, out);
                out.op(Bne, (T0, T2, "2f"));
                out.op(Sc(width, Ordering::Release), (T4, T3, Mem::at(T1)));
                out.op(Bnez, (T4, "1b"));
                out.label("2");
            } else {
                // A-extension only has word/doubleword RMWs. Update the selected
                // byte/halfword within a naturally aligned containing word;
                // failed reservations retry against a fresh neighbor snapshot.
                out.op(Andi, (T4, T1, 3));
                out.op(Slli, (T4, T4, 3));
                out.op(Andi, (T1, T1, -4));
                emit_u64(T5, (1u64 << (size * 8)) - 1, out);
                out.op(Sll, [T5, T5, T4]);
                out.label("1");
                out.op(Lr(width, Ordering::Acquire), (T6, Mem::at(T1)));
                out.op(Srl, [T0, T6, T4]);
                normalize_bits(T0, size, out);
                match intrinsic {
                    Intrinsic::AtomicCompareExchange => {
                        out.op(Bne, (T0, T2, "2f"));
                        out.op(Mv, [A0, T3]);
                    }
                    Intrinsic::AtomicFetchAdd => {
                        out.op(Add, [A0, T0, T2]);
                        normalize_bits(A0, size, out);
                    }
                    Intrinsic::AtomicExchange => out.op(Mv, [A0, T2]),
                    _ => unreachable!(),
                }
                out.op(Sll, [A0, A0, T4]);
                out.op(Not, [A1, T5]);
                out.op(And, [A1, T6, A1]);
                out.op(Or, [A1, A1, A0]);
                out.op(Sc(width, Ordering::Release), (A2, A1, Mem::at(T1)));
                out.op(Bnez, (A2, "1b"));
                out.label("2");
            }
        }
        out.op(Fence, ["rw", "rw"]);
        if let Some(dst) = dst {
            self.normalize_scalar(T0, pointee, out)?;
            self.store_value(dst, T0, out);
        }
        Ok(())
    }

    fn emit_terminator(
        &self,
        block_id: BlockId,
        terminator: &Terminator,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        match terminator {
            Terminator::Pending => return Err(codegen_error("MIR block has no terminator")),
            Terminator::Unreachable => out.op(Unimp, ()),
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
                        self.load_value(*value, A0, out);
                        self.normalize_abi(A0, self.source.result, out)?;
                    }
                    (None, true) => {}
                    _ => return Err(codegen_error("return value shape mismatch")),
                }
                self.emit_epilogue(out);
            }
            Terminator::Jump(target) => {
                self.emit_phi_moves(block_id, *target, out)?;
                if *target != block_id + 1 {
                    out.op(Jump, (self.block(*target), T0));
                }
            }
            Terminator::Branch {
                condition,
                then_block,
                else_block,
            } => {
                let bool_ty = self.hir.types.primitive("bool").unwrap();
                self.require_same_type(self.mir.values[*condition], bool_ty, "branch condition")?;
                let then_edge = format!("{}_then_edge", self.block(block_id));
                self.load_value(*condition, T0, out);
                // A block transfer can span more than JAL's 1 MiB. Keep the
                // conditional branch local even when the other edge has an
                // arbitrarily large set of phi moves.
                if self.mir.blocks[*else_block]
                    .instructions
                    .iter()
                    .any(|instruction| matches!(instruction, Instruction::Phi { .. }))
                {
                    out.op(Beqz, (T0, "1f"));
                    out.op(Jump, (&then_edge, T0));
                    out.label("1");
                    self.emit_phi_moves(block_id, *else_block, out)?;
                } else {
                    out.op(Bnez, (T0, &then_edge));
                }
                out.op(Jump, (self.block(*else_block), T0));
                out.label(then_edge);
                self.emit_phi_moves(block_id, *then_block, out)?;
                if *then_block != block_id + 1 {
                    out.op(Jump, (self.block(*then_block), T0));
                }
            }
        }
        Ok(())
    }

    fn emit_phi_moves(
        &self,
        from: BlockId,
        to: BlockId,
        out: &mut Assembly<Riscv64>,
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
            self.load_value(*value, T0, out);
            emit_base_offset(T5, SP, index as u64 * 8, out);
            out.op(Sd, (T0, Mem::at(T5).plus(0)));
        }
        for (index, (dst, _)) in moves.iter().enumerate() {
            emit_base_offset(T5, SP, index as u64 * 8, out);
            out.op(Ld, (T0, Mem::at(T5).plus(0)));
            self.store_value(*dst, T0, out);
        }
        emit_stack_adjust(size, true, out);
        Ok(())
    }

    fn emit_epilogue(&self, out: &mut Assembly<Riscv64>) {
        // Keep the saved registers above sp until they have all been restored.
        // An asynchronously delivered signal may use the memory below sp.
        out.op(Addi, (SP, S0, -SAVED));
        out.op(Ld, (RA, Mem::at(SP).plus(SAVED - 8)));
        for (index, slot) in saved_registers().skip(1).chain(saved_registers().take(1)) {
            out.op(Ld, (Reg::saved(index), slot));
        }
        out.op(Addi, (SP, SP, SAVED));
        out.op(Ret, ());
    }

    fn place_address(
        &self,
        place: &Place,
        register: Reg,
        out: &mut Assembly<Riscv64>,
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
                        emit_u64(T6, *offset, out);
                        out.op(Add, [register, register, T6]);
                    }
                }
                Projection::Index {
                    index,
                    element_size,
                } => {
                    self.require_integer_type(self.mir.values[*index], "place index")?;
                    self.load_value(*index, T3, out);
                    if *element_size != 1 {
                        emit_u64(T4, *element_size, out);
                        out.op(Mul, [T3, T3, T4]);
                    }
                    out.op(Add, [register, register, T3]);
                }
            }
        }
        Ok(())
    }

    fn load_value(&self, value: ValueId, register: Reg, out: &mut Assembly<Riscv64>) {
        emit_frame_address(T5, self.frame.values[value], out);
        out.op(Ld, (register, Mem::at(T5).plus(0)));
    }

    fn store_value(&self, value: ValueId, register: Reg, out: &mut Assembly<Riscv64>) {
        emit_frame_address(T5, self.frame.values[value], out);
        out.op(Sd, (register, Mem::at(T5).plus(0)));
    }

    fn store_reg_to_frame(
        &self,
        register: Reg,
        offset: u64,
        ty: TypeId,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        emit_frame_address(T5, offset, out);
        self.store_memory(register, T5, ty, out)
    }

    fn load_memory(
        &self,
        dst: Reg,
        address: Reg,
        ty: TypeId,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        let operation = match (
            self.hir.types.layout(ty).size,
            is_signed(&self.hir.types.types[self.hir.types.value_representation(ty)]),
        ) {
            (1, false) => Lbu,
            (1, true) => Lb,
            (2, false) => Lhu,
            (2, true) => Lh,
            (4, false) => Lwu,
            (4, true) => Lw,
            (8, _) => Ld,
            (size, _) => return Err(codegen_error(format!("cannot scalar-load {size} bytes"))),
        };
        out.op(operation, (dst, Mem::at(address).plus(0)));
        if matches!(self.hir.types.types[ty], Type::Bool) {
            // O-core boolean memory is a byte: every nonzero byte is true,
            // while SSA booleans must be exactly zero or one for logical ops.
            out.op(Snez, [dst, dst]);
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

    fn guard_volatile_alignment(&self, address: Reg, place: &Place, out: &mut Assembly<Riscv64>) {
        let size = self.hir.types.layout(place.ty).size;
        if size > 1 && self.place_alignment(place) < size {
            // Volatile device accesses must retain their native width rather
            // than become several accesses. Unsupported alignment traps before
            // touching the device, independent of the execution environment.
            emit_alignment_check(address, T4, size, out);
        }
    }

    fn load_place_memory(
        &self,
        dst: Reg,
        address: Reg,
        place: &Place,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        let size = self.hir.types.layout(place.ty).size;
        if self.place_alignment(place) >= size {
            return self.load_memory(dst, address, place.ty, out);
        }
        out.op(Li, (dst, 0));
        for index in 0..size {
            out.op(Lbu, (T4, Mem::at(address).plus(index)));
            if index != 0 {
                out.op(Slli, (T4, T4, index * 8));
            }
            out.op(Or, [dst, dst, T4]);
        }
        self.normalize_scalar(dst, place.ty, out)
    }

    fn store_place_memory(
        &self,
        src: Reg,
        address: Reg,
        place: &Place,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        let size = self.hir.types.layout(place.ty).size;
        if self.place_alignment(place) >= size {
            return self.store_memory(src, address, place.ty, out);
        }
        out.op(Sb, (src, Mem::at(address).plus(0)));
        for index in 1..size {
            out.op(Srli, (T4, src, index * 8));
            out.op(Sb, (T4, Mem::at(address).plus(index)));
        }
        Ok(())
    }

    fn store_memory(
        &self,
        src: Reg,
        address: Reg,
        ty: TypeId,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        let operation = match self.hir.types.layout(ty).size {
            1 => Sb,
            2 => Sh,
            4 => Sw,
            8 => Sd,
            size => return Err(codegen_error(format!("cannot scalar-store {size} bytes"))),
        };
        out.op(operation, (src, Mem::at(address).plus(0)));
        Ok(())
    }

    fn normalize_scalar(
        &self,
        register: Reg,
        ty: TypeId,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        // Effect-only and diverging MIR expressions have an unused Const0
        // placeholder, which occupies an SSA slot without a scalar language type.
        if matches!(self.hir.types.types[ty], Type::Void | Type::Never) {
            return Ok(());
        }
        let size = self.hir.types.layout(ty).size;
        if matches!(self.hir.types.types[ty], Type::Bool) {
            out.op(Snez, [register, register]);
        } else if matches!(size, 1 | 2 | 4) {
            let shift = 64 - size * 8;
            let representation = self.hir.types.value_representation(ty);
            let signed = is_signed(&self.hir.types.types[representation]);
            out.op(Slli, (register, register, shift));
            out.op(
                if signed { Srai } else { Srli },
                (register, register, shift),
            );
        } else if size != 8 {
            return Err(codegen_error(format!(
                "cannot normalize {size}-byte scalar"
            )));
        }
        Ok(())
    }

    fn normalize_abi(
        &self,
        register: Reg,
        ty: TypeId,
        out: &mut Assembly<Riscv64>,
    ) -> Result<(), Diagnostic> {
        self.normalize_scalar(register, ty, out)?;
        if self.hir.types.layout(ty).size == 4 {
            out.op(Addiw, (register, register, 0));
        }
        Ok(())
    }

    fn emit_asm(
        &self,
        template: &str,
        operands: &[MirAsmOperand],
        options: &[String],
        out: &mut Assembly<Riscv64>,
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
            if !registers.insert(asm_register(register)?.code) {
                return Err(codegen_error(
                    "duplicate/aliased RISC-V inline assembly register",
                ));
            }
        }
        let size = align_up(operands.len() as u64 * 8, 16);
        let slot = |index: usize| Mem::at(SP).plus(index as u64 * 8);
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
                self.load_value(value, T0, out);
                out.op(Sd, (T0, slot(index)));
            }
        }
        for (index, operand) in operands.iter().enumerate() {
            if let MirAsmOperand::In { register, .. } | MirAsmOperand::InOut { register, .. } =
                operand
            {
                out.op(Ld, (asm_register(register)?, slot(index)));
            }
        }
        emit_asm_template(template, out)?;
        // Snapshot every output before any emitter address scratch can overwrite
        // another declared output, including t5/t6 aliases.
        for (index, operand) in operands.iter().enumerate() {
            if let MirAsmOperand::Out { register, .. } | MirAsmOperand::InOut { register, .. } =
                operand
            {
                out.op(Sd, (asm_register(register)?, slot(index)));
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
                out.op(Ld, (T0, slot(index)));
                self.normalize_scalar(T0, target.ty, out)?;
                self.place_address(target, T1, out)?;
                self.store_place_memory(T0, T1, target, out)?;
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

fn emit_u64(register: Reg, value: u64, out: &mut Assembly<Riscv64>) {
    // GNU/LLVM LI expands to a full-width sequence; signed formatting preserves
    // all 64 bits, including addresses and values above i64::MAX.
    out.op(Li, (register, value as i64));
}

fn emit_symbol_address(register: Reg, symbol: &str, out: &mut Assembly<Riscv64>) {
    out.op(Lla, (register, symbol));
}

fn emit_frame_address(register: Reg, offset: u64, out: &mut Assembly<Riscv64>) {
    if offset <= 2048 {
        out.op(Addi, (register, S1, -(offset as i64)));
    } else {
        emit_u64(T6, offset, out);
        out.op(Sub, [register, S1, T6]);
    }
}

fn emit_base_offset(register: Reg, base: Reg, offset: u64, out: &mut Assembly<Riscv64>) {
    if offset <= 2047 {
        out.op(Addi, (register, base, offset));
    } else {
        emit_u64(T6, offset, out);
        out.op(Add, [register, base, T6]);
    }
}

fn emit_stack_adjust(size: u64, release: bool, out: &mut Assembly<Riscv64>) {
    if size == 0 {
        return;
    }
    if size <= if release { 2047 } else { 2048 } {
        let change = if release { size as i64 } else { -(size as i64) };
        out.op(Addi, (SP, SP, change));
    } else {
        emit_u64(T6, size, out);
        out.op(if release { Add } else { Sub }, [SP, SP, T6]);
    }
}

/// Trap unless `address` is a multiple of `size`, a power of two.
fn emit_alignment_check(address: Reg, scratch: Reg, size: u64, out: &mut Assembly<Riscv64>) {
    out.op(Andi, (scratch, address, size - 1));
    out.op(Beqz, (scratch, "1f"));
    out.op(Unimp, ());
    out.label("1");
}

fn normalize_bits(register: Reg, size: u64, out: &mut Assembly<Riscv64>) {
    if size < 8 {
        let shift = 64 - size * 8;
        out.op(Slli, (register, register, shift));
        out.op(Srli, (register, register, shift));
    }
}

/// The register that an `asm!` operand names.
fn asm_register(name: &str) -> Result<Reg, Diagnostic> {
    let register = Reg::parse(name)
        .ok_or_else(|| codegen_error(format!("unsupported RISC-V integer register `{name}`")))?;
    if !matches!(register.code, 1 | 5..=7 | 10..=31) {
        return Err(codegen_error(format!(
            "RISC-V register `{name}` is fixed or reserved by the frame ABI"
        )));
    }
    Ok(register)
}

fn emit_asm_template(template: &str, out: &mut Assembly<Riscv64>) -> Result<(), Diagnostic> {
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
    out.inline(template);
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
    fn executes_forward_and_backward_edges_beyond_jal_range() {
        let asm = assembly(
            r#"
module far_edges;
@export @no_mangle
unsafe fn exercise(n: u64) -> u64 {
    let mut i: u64 = n;
    while i < 3 {
        if i == 0 { asm!(".space 1048592"); }
        i = i + 1;
    }
    return i;
}
"#,
        )
        .unwrap();
        // An assembler may leave an out-of-range JAL relocation for the
        // linker to reject. Also check both crossings on hosts without QEMU.
        let (before, after) = asm.split_once(".space 1048592").unwrap();
        let has_long_jump_into = |source: &str, target: &str| {
            source
                .lines()
                .filter_map(|line| line.trim().strip_prefix("jump ")?.strip_suffix(", t0"))
                .any(|label| {
                    target
                        .lines()
                        .any(|line| line.strip_suffix(':') == Some(label))
                })
        };
        assert!(
            has_long_jump_into(before, after),
            "missing far forward edge"
        );
        assert!(
            has_long_jump_into(after, before),
            "missing far backward edge"
        );
        check_object_and_optional_execution(&asm, "li a0, 1\ncall exercise", 3);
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
        // RV64 has no red zone. Even in a realigned frame, register restores
        // must never load from an address below the current stack pointer.
        for line in asm.lines().map(str::trim) {
            if line.starts_with("ld ") && line.ends_with("(sp)") {
                assert!(!line.contains(", -"), "load below sp: {line}");
            }
        }
        check_object_and_optional_execution(
            &asm,
            "mv s0, sp\nli s1, 37\ncall exercise\nbne sp, s0, 1f\nli t0, 37\nbeq s1, t0, 2f\n1: li a0, 4\n2:",
            42,
        );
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
                asm_register(register).is_err(),
                "{register} must be reserved"
            );
        }
        assert_eq!(
            asm_register("t5").unwrap().code,
            asm_register("x30").unwrap().code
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
}
