//! x86_64 freestanding assembly generation from typed SSA MIR.

use super::assembly::{Assembly, Line, Wanted};
use super::assembly_x86_64::{Condition::*, Mem, Operation::*, Reg, X86_64};
use super::assembly_x86_64::{R10, R11, R12, R8, R9, RAX, RBP, RCX, RDI, RDX, RSI, RSP};
use super::ast::{Abi, BinaryOp, UnaryOp};
use super::codegen_common::{begin_function, code_section, emit_statics, end, stack_note};
use super::hir::*;
use super::mir::*;
use super::{Diagnostic, Span};

pub fn emit_assembly(hir: &HirProgram, mir: &MirProgram) -> Result<String, Diagnostic> {
    Ok(assembly(hir, mir, Wanted::TEXT)?.into_parts().1)
}

pub(super) fn assembly(
    hir: &HirProgram,
    mir: &MirProgram,
    wanted: Wanted,
) -> Result<Assembly<X86_64>, Diagnostic> {
    let mut out = Assembly::new(wanted);
    out.note(".intel_syntax noprefix");
    out.note(".file \"ocore\"");
    emit_statics(hir, &mut out)?;
    let mut array_helpers = std::collections::BTreeSet::new();
    for function in &mir.functions {
        let codegen = FunctionCodegen::new(hir, function)?;
        array_helpers.extend(codegen.arrays.helper_shapes.iter().copied());
        codegen.emit(&mut out)?;
    }
    if !array_helpers.is_empty() {
        emit_array_helpers(&array_helpers, &mut out);
    }
    out.push(stack_note());
    Ok(out)
}

fn emit_array_helpers(
    shapes: &std::collections::BTreeSet<ArrayHelperShape>,
    out: &mut Assembly<X86_64>,
) {
    const HELPERS: &str = ".L_ocore_array_bounds";
    const SIGNED: &str = ".L_ocore_array_bounds_signed";
    const UNSIGNED: &str = ".L_ocore_array_bounds_unsigned";
    const TRAP: &str = ".L_ocore_array_bounds_trap";
    // The low half of a register, where that sets all of it.
    let shortest = |register: Reg, value: u64| match u32::try_from(value) {
        Ok(_) => register.low(4),
        Err(_) => register,
    };
    out.push(code_section(".text.ocore_fn.__array_bounds"));
    out.push(Line::Align(16));
    out.note(".type .L_ocore_array_bounds,@function");
    out.label(HELPERS);
    for shape in shapes {
        out.label(shape.label());
        out.op(Mov, (shortest(RDX, shape.len), shape.len));
        out.op(Mov, (shortest(RCX, shape.size), shape.size));
        out.op(Jmp, [if shape.signed { SIGNED } else { UNSIGNED }]);
    }
    out.label(SIGNED);
    out.op(Test, [RSI, RSI]);
    out.op(J(S), [TRAP]);
    out.label(UNSIGNED);
    out.op(Cmp, [RSI, RDX]);
    out.op(J(Ae), [TRAP]);
    out.op(Mov, [RAX, RSI]);
    out.op(Mul, [RCX]);
    out.op(Test, [RDX, RDX]);
    out.op(J(Nz), [TRAP]);
    out.op(Add, [RAX, RDI]);
    out.op(J(C), [TRAP]);
    out.op(Ret, ());
    out.label(TRAP);
    out.op(Ud2, ());
    end(HELPERS, out);
}

/// The registers of the first integer arguments.
const ARGUMENTS: [Reg; 6] = [RDI, RSI, RDX, RCX, R8, R9];

/// What an interrupt handler saves, in this order.
const INTERRUPT_SAVES: [Reg; 10] = [RAX, RCX, RDX, RSI, RDI, R8, R9, R10, R11, RBP];

struct FrameLayout {
    locals: Vec<u64>,
    values: Vec<u64>,
    size: u64,
    alignment: u64,
}

impl FrameLayout {
    fn new(types: &TypeContext, function: &MirFunction) -> Result<Self, Diagnostic> {
        let mut cursor = 0u64;
        let mut alignment = 16;
        let mut locals = Vec::new();
        for ty in &function.local_types {
            let layout = types.checked_layout(*ty).map_err(codegen_error)?;
            alignment = alignment.max(layout.align);
            // Locals grow down from the frame base, so their final address
            // (base - offset), rather than the preceding slot, is aligned.
            cursor = checked_frame_align(
                cursor
                    .checked_add(layout.size.max(1))
                    .ok_or_else(|| codegen_error("x86_64 local frame size overflow"))?,
                layout.align.max(1),
            )?;
            locals.push(cursor);
        }
        let mut values = Vec::new();
        for _ in &function.values {
            cursor = checked_frame_align(cursor, 8)?
                .checked_add(8)
                .ok_or_else(|| codegen_error("x86_64 SSA frame size overflow"))?;
            values.push(cursor);
        }
        Ok(Self {
            locals,
            values,
            size: checked_frame_align(cursor, 16)?,
            alignment,
        })
    }
}

fn checked_frame_align(value: u64, alignment: u64) -> Result<u64, Diagnostic> {
    if !alignment.is_power_of_two() {
        return Err(codegen_error("invalid frame alignment"));
    }
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .ok_or_else(|| codegen_error("x86_64 frame size overflow"))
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
            label_prefix: format!(".L_ocore_{}", mir.source),
            arrays: ArrayLowering::new(&hir.types, mir),
        })
    }

    fn emit(&self, out: &mut Assembly<X86_64>) -> Result<(), Diagnostic> {
        begin_function(self.source, out);
        if self.source.attrs.naked {
            self.emit_naked(out)?;
            end(&self.source.symbol, out);
            return Ok(());
        }

        if self.source.abi == Abi::Interrupt {
            self.emit_interrupt_prologue(out);
        } else {
            out.op(Push, [RBP]);
            out.op(Mov, [RBP, RSP]);
        }
        if self.has_aligned_frame() {
            // Keep the entry frame pointer for incoming stack arguments and
            // restoration; r12 is callee-preserved and never an asm operand.
            out.op(Push, [R12]);
            if self.frame.alignment <= i32::MAX as u64 {
                out.op(And, (RSP, -(self.frame.alignment as i64)));
            } else {
                out.op(Mov, (RAX, self.frame.alignment.wrapping_neg()));
                out.op(And, [RSP, RAX]);
            }
            out.op(Mov, [R12, RSP]);
        }
        let stack_size = self.stack_size();
        if stack_size != 0 {
            out.op(Sub, (RSP, stack_size));
        }
        self.store_parameters(out)?;
        out.op(Jmp, [self.block(self.mir.entry)]);

        for (block_id, block) in self.mir.blocks.iter().enumerate() {
            out.label(self.block(block_id));
            for (instruction_index, instruction) in block.instructions.iter().enumerate() {
                if !matches!(instruction, Instruction::Phi { .. }) {
                    self.emit_instruction(block_id, instruction_index, instruction, out)?;
                }
            }
            self.emit_terminator(block_id, &block.terminator, out)?;
        }
        end(&self.source.symbol, out);
        Ok(())
    }

    fn block(&self, id: BlockId) -> String {
        format!("{}_bb{id}", self.label_prefix)
    }

    fn emit_naked(&self, out: &mut Assembly<X86_64>) -> Result<(), Diagnostic> {
        for block in &self.mir.blocks {
            for instruction in &block.instructions {
                match instruction {
                    Instruction::Asm {
                        template, operands, ..
                    } if operands.is_empty() => out.inline(template),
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

    fn emit_interrupt_prologue(&self, out: &mut Assembly<X86_64>) {
        for register in INTERRUPT_SAVES {
            out.op(Push, [register]);
        }
        out.op(Mov, [RBP, RSP]);
        out.op(Cld, ());
    }

    fn store_parameters(&self, out: &mut Assembly<X86_64>) -> Result<(), Diagnostic> {
        for (index, local) in self.source.params.iter().enumerate() {
            let ty = self.source.locals[*local].ty;
            self.require_call_scalar_type(ty, self.source.abi, "function parameter")?;
            if matches!(self.source.abi, Abi::SysV64 | Abi::C) && self.hir.types.is_float(ty) {
                return Err(codegen_error(
                    "floating-point parameter escaped sysv64 ABI checking",
                ));
            }
            let offset = self.frame.locals[*local];
            if index < ARGUMENTS.len() {
                self.store_reg_to_frame(ARGUMENTS[index], offset, ty, out)?;
            } else {
                let caller_offset = 16 + (index - ARGUMENTS.len()) as u64 * 8;
                out.op(Mov, (RAX, Mem::at(RBP, caller_offset).sized(8)));
                self.store_reg_to_frame(RAX, offset, ty, out)?;
            }
        }
        Ok(())
    }

    fn load_array_base(
        &self,
        base: ValueId,
        register: Reg,
        out: &mut Assembly<X86_64>,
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
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        if let Some((loaded, place)) = &self.arrays.adjacent_loads[dst] {
            validate_value_place(self.hir, self.mir, place).map_err(codegen_error)?;
            self.require_same_type(
                self.mir.values[*loaded],
                place.ty,
                "fused array load result",
            )?;
            self.require_value_scalar_type(place.ty, "fused array load")?;
            self.load_memory(RAX, address, place.ty, out)?;
            self.store_value(*loaded, RAX, out);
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
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        match instruction {
            Instruction::Const { dst, value } => {
                // MIR gives effect-only/never expressions an unused zero
                // placeholder so every ValueId still has a definition.
                if !matches!(
                    self.hir.types.types[self.mir.values[*dst]],
                    Type::Void | Type::Never
                ) {
                    self.require_scalar_type(self.mir.values[*dst], "constant result")?;
                }
                if self.hir.types.is_float(self.mir.values[*dst]) {
                    return Err(codegen_error(
                        "floating-point constant escaped O-core type checking",
                    ));
                }
                if self.arrays.omit_constants[*dst] {
                    return Ok(());
                }
                out.op(Mov, (RAX, *value));
                self.normalize_scalar(RAX, self.mir.values[*dst], out)?;
                self.store_value(*dst, RAX, out);
            }
            Instruction::FunctionAddress { dst, function } => {
                self.validate_function_address(*dst, *function)?;
                let symbol = &self.hir.functions[*function].symbol;
                out.op(Lea, (RAX, Mem::symbol(symbol)));
                self.store_value(*dst, RAX, out);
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
                        out.op(Ud2, ());
                        return Ok(());
                    }
                    ArrayIndexPlan::Offset(offset) => {
                        self.load_array_base(*base, RAX, out)?;
                        if offset != 0 {
                            self.add_constant(RAX, R10, offset, out);
                            out.op(J(Nc), [&done]);
                            out.op(Ud2, ());
                            out.label(done);
                        }
                        self.store_array_result(*dst, RAX, out)?;
                        return Ok(());
                    }
                    ArrayIndexPlan::Dynamic => {}
                }
                self.load_array_base(*base, RDI, out)?;
                self.load_value(*index, RSI, out);
                let shape = ArrayHelperShape {
                    signed: is_signed(&self.hir.types.types[self.mir.values[*index]]),
                    len,
                    size,
                };
                if self.source.attrs.link_section.is_some() {
                    // Source placement can separate privilege or mapping
                    // domains. Compiler checks must stay in that section.
                    out.op(Mov, (RDX, shape.len));
                    out.op(Mov, (RCX, shape.size));
                    if shape.signed {
                        out.op(Test, [RSI, RSI]);
                        out.op(J(S), [&trap]);
                    }
                    out.op(Cmp, [RSI, RDX]);
                    out.op(J(Ae), [&trap]);
                    out.op(Mov, [RAX, RSI]);
                    out.op(Mul, [RCX]);
                    out.op(Test, [RDX, RDX]);
                    out.op(J(Nz), [&trap]);
                    out.op(Add, [RAX, RDI]);
                    out.op(J(Nc), [&done]);
                    out.label(trap);
                    out.op(Ud2, ());
                    out.label(done);
                } else {
                    out.op(Call, [shape.label()]);
                }
                self.store_array_result(*dst, RAX, out)?;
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
                self.place_address(place, R11, out)?;
                self.store_value(*dst, R11, out);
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
                self.place_address(place, R11, out)?;
                if *volatile {
                    self.emit_alignment_check(R11, place.ty, out);
                }
                self.load_memory(RAX, R11, place.ty, out)?;
                self.store_value(*dst, RAX, out);
            }
            Instruction::Store {
                place,
                value,
                volatile,
            } => {
                self.require_same_type(self.mir.values[*value], place.ty, "store value")?;
                self.require_value_scalar_type(place.ty, "store")?;
                self.load_value(*value, RAX, out);
                self.place_address(place, R11, out)?;
                if *volatile {
                    self.emit_alignment_check(R11, place.ty, out);
                }
                self.store_memory(RAX, R11, place.ty, out)?;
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
                self.place_address(destination, RDI, out)?;
                self.place_address(source, RSI, out)?;
                if *size != 0 {
                    let label = out.unique(format_args!("{}_copy", self.label_prefix));
                    let (forward, done) = (format!("{label}_forward"), format!("{label}_done"));
                    out.op(Mov, (RCX, *size));
                    out.op(Cmp, [RDI, RSI]);
                    out.op(J(Be), [&forward]);
                    out.op(Lea, (RDI, Mem::at(RDI, -1).indexed(RCX)));
                    out.op(Lea, (RSI, Mem::at(RSI, -1).indexed(RCX)));
                    out.op(Std, ());
                    out.op(RepMovsb, ());
                    out.op(Cld, ());
                    out.op(Jmp, [&done]);
                    out.label(forward);
                    out.op(RepMovsb, ());
                    out.label(done);
                }
            }
            Instruction::Unary { dst, op, operand } => {
                self.validate_unary(*dst, *op, *operand)?;
                self.load_value(*operand, RAX, out);
                match op {
                    UnaryOp::Neg => out.op(Neg, [RAX]),
                    UnaryOp::Not => out.op(Xor, (RAX, 1)),
                    UnaryOp::BitNot => out.op(Not, [RAX]),
                    UnaryOp::Deref | UnaryOp::AddressOf { .. } => {
                        return Err(codegen_error("place unary operation escaped MIR lowering"))
                    }
                }
                self.normalize_scalar(RAX, self.mir.values[*dst], out)?;
                self.store_value(*dst, RAX, out);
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
                self.load_value(*value, RAX, out);
                self.normalize_scalar(RAX, *repr, out)?;
                self.store_value(*dst, RAX, out);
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
                self.load_value(*value, RAX, out);
                self.normalize_scalar(RAX, *from, out)?;
                self.normalize_scalar(RAX, *to, out)?;
                self.store_value(*dst, RAX, out);
            }
            Instruction::Call {
                dst,
                function,
                args,
            } => self.emit_call(*dst, *function, args, out)?,
            Instruction::CallIndirect { dst, callee, args } => {
                self.emit_indirect_call(*dst, *callee, args, out)?;
            }
            Instruction::Intrinsic {
                dst,
                intrinsic,
                args,
            } => self.emit_intrinsic(*dst, *intrinsic, args, out)?,
            Instruction::Phi { .. } => unreachable!(),
            Instruction::Asm {
                template, operands, ..
            } => self.emit_asm(template, operands, out)?,
        }
        Ok(())
    }

    fn validate_function_address(
        &self,
        dst: ValueId,
        function: FunctionId,
    ) -> Result<(), Diagnostic> {
        let target = &self.hir.functions[function];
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

    fn validate_call(
        &self,
        dst: Option<ValueId>,
        function: FunctionId,
        args: &[ValueId],
    ) -> Result<(), Diagnostic> {
        let target = &self.hir.functions[function];
        let parameter_types = target
            .params
            .iter()
            .map(|local| target.locals[*local].ty)
            .collect::<Vec<_>>();
        self.validate_scalar_call(
            dst,
            args,
            &parameter_types,
            target.result,
            &target.abi,
            "direct call",
        )
    }

    fn validate_indirect_call(
        &self,
        dst: Option<ValueId>,
        callee: ValueId,
        args: &[ValueId],
    ) -> Result<(), Diagnostic> {
        let Type::Function {
            params,
            result,
            abi,
        } = &self.hir.types.types[self.mir.values[callee]]
        else {
            return Err(codegen_error("indirect call requires a function pointer"));
        };
        self.validate_scalar_call(dst, args, params, *result, abi, "indirect call")
    }

    fn validate_scalar_call(
        &self,
        dst: Option<ValueId>,
        args: &[ValueId],
        parameter_types: &[TypeId],
        result: TypeId,
        abi: &Abi,
        context: &str,
    ) -> Result<(), Diagnostic> {
        if *abi == Abi::Interrupt {
            return Err(codegen_error(
                "interrupt handler reached ordinary-call lowering",
            ));
        }
        if args.len() != parameter_types.len() {
            return Err(codegen_error(format!("{context} argument count mismatch")));
        }
        for (arg, expected) in args.iter().zip(parameter_types.iter().copied()) {
            self.require_call_scalar_type(expected, *abi, &format!("{context} argument"))?;
            self.require_same_type(
                self.mir.values[*arg],
                expected,
                &format!("{context} argument"),
            )?;
            if matches!(abi, Abi::SysV64 | Abi::C) && self.hir.types.is_float(expected) {
                return Err(codegen_error(
                    "floating-point argument escaped sysv64 ABI checking",
                ));
            }
        }
        let no_result = matches!(self.hir.types.types[result], Type::Void | Type::Never);
        match (dst, no_result) {
            (None, true) => Ok(()),
            (Some(dst), false) => {
                self.require_call_scalar_type(result, *abi, &format!("{context} result"))?;
                self.require_same_type(self.mir.values[dst], result, &format!("{context} result"))?;
                if matches!(abi, Abi::SysV64 | Abi::C) && self.hir.types.is_float(result) {
                    return Err(codegen_error(
                        "floating-point result escaped sysv64 ABI checking",
                    ));
                }
                Ok(())
            }
            _ => Err(codegen_error(format!("{context} result shape mismatch"))),
        }
    }

    fn validate_intrinsic(
        &self,
        dst: Option<ValueId>,
        intrinsic: Intrinsic,
        args: &[ValueId],
    ) -> Result<(), Diagnostic> {
        let u8_ty = self.hir.types.primitive("u8").unwrap();
        let u16_ty = self.hir.types.primitive("u16").unwrap();
        let u32_ty = self.hir.types.primitive("u32").unwrap();
        let u64_ty = self.hir.types.primitive("u64").unwrap();
        let usize_ty = self.hir.types.primitive("usize").unwrap();
        let signature = match intrinsic {
            Intrinsic::In8 => Some((vec![u16_ty], Some(u8_ty))),
            Intrinsic::In16 => Some((vec![u16_ty], Some(u16_ty))),
            Intrinsic::In32 => Some((vec![u16_ty], Some(u32_ty))),
            Intrinsic::Out8 => Some((vec![u16_ty, u8_ty], None)),
            Intrinsic::Out16 => Some((vec![u16_ty, u16_ty], None)),
            Intrinsic::Out32 => Some((vec![u16_ty, u32_ty], None)),
            Intrinsic::EnableInterrupts | Intrinsic::DisableInterrupts | Intrinsic::Halt => {
                Some((vec![], None))
            }
            Intrinsic::InvalidatePage => Some((vec![usize_ty], None)),
            Intrinsic::Syscall(count) => Some((vec![u64_ty; count as usize + 1], Some(u64_ty))),
            Intrinsic::VolatileLoad | Intrinsic::VolatileStore => {
                return Err(codegen_error(
                    "volatile intrinsic escaped MIR memory lowering",
                ))
            }
            Intrinsic::AtomicLoad
            | Intrinsic::AtomicStore
            | Intrinsic::AtomicExchange
            | Intrinsic::AtomicCompareExchange
            | Intrinsic::AtomicFetchAdd => None,
        };
        if let Some((expected_args, expected_result)) = signature {
            if args.len() != expected_args.len() {
                return Err(codegen_error("intrinsic argument count mismatch"));
            }
            for (arg, expected) in args.iter().zip(expected_args) {
                self.require_same_type(self.mir.values[*arg], expected, "intrinsic argument")?;
            }
            return self.require_optional_result(dst, expected_result, "intrinsic result");
        }

        let (value_count, order_count) = match intrinsic {
            Intrinsic::AtomicLoad => (0, 1),
            Intrinsic::AtomicStore | Intrinsic::AtomicExchange | Intrinsic::AtomicFetchAdd => {
                (1, 1)
            }
            Intrinsic::AtomicCompareExchange => (2, 2),
            _ => unreachable!(),
        };
        if args.len() != 1 + value_count + order_count {
            return Err(codegen_error("atomic intrinsic argument count mismatch"));
        }
        let pointer_ty = self.mir.values[args[0]];
        let Type::Pointer { mutable, pointee } = self.hir.types.types[pointer_ty] else {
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
        for value in &args[1..1 + value_count] {
            self.require_same_type(self.mir.values[*value], pointee, "atomic value")?;
        }
        let mut orders = Vec::with_capacity(order_count);
        for order in &args[1 + value_count..] {
            self.require_same_type(self.mir.values[*order], u8_ty, "atomic ordering")?;
            let order = self
                .const_from_value(*order)
                .and_then(|value| u8::try_from(value).ok())
                .ok_or_else(|| codegen_error("atomic ordering must be constant in MIR"))?;
            super::typeck::validate_memory_order(intrinsic, order).map_err(codegen_error)?;
            orders.push(order);
        }
        if intrinsic == Intrinsic::AtomicCompareExchange {
            super::typeck::validate_compare_exchange_orders(orders[0], orders[1])
                .map_err(codegen_error)?;
        }
        let result = (intrinsic != Intrinsic::AtomicStore).then_some(pointee);
        self.require_optional_result(dst, result, "atomic result")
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
        if self.hir.types.is_scalar(ty) {
            Ok(())
        } else {
            Err(codegen_error(format!("{context} requires a scalar type")))
        }
    }

    fn require_value_scalar_type(&self, ty: TypeId, context: &str) -> Result<(), Diagnostic> {
        if self.hir.types.is_value_scalar(ty) {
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
        if self.hir.types.is_call_scalar(ty, abi) {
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

    fn emit_binary(
        &self,
        dst: ValueId,
        op: BinaryOp,
        lhs: ValueId,
        rhs: ValueId,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        self.validate_binary(dst, op, lhs, rhs)?;
        self.load_value(lhs, RAX, out);
        self.load_value(rhs, RCX, out);
        let signed = is_signed(&self.hir.types.types[self.mir.values[lhs]]);
        match op {
            BinaryOp::Add | BinaryOp::Sub => {
                if let Type::Pointer { pointee, .. } = self.hir.types.types[self.mir.values[lhs]] {
                    let scale = self.hir.types.layout(pointee).size;
                    if scale != 1 {
                        self.multiply_constant(RCX, R11, scale, out);
                    }
                }
                out.op(if op == BinaryOp::Add { Add } else { Sub }, [RAX, RCX]);
            }
            BinaryOp::Mul => out.op(Imul, [RAX, RCX]),
            BinaryOp::Div | BinaryOp::Rem => {
                if signed {
                    out.op(Cqo, ());
                    out.op(Idiv, [RCX]);
                } else {
                    out.op(Xor, [RDX, RDX]);
                    out.op(Div, [RCX]);
                }
                if op == BinaryOp::Rem {
                    out.op(Mov, [RAX, RDX]);
                }
            }
            BinaryOp::BitAnd => out.op(And, [RAX, RCX]),
            BinaryOp::BitOr => out.op(Or, [RAX, RCX]),
            BinaryOp::BitXor => out.op(Xor, [RAX, RCX]),
            BinaryOp::ShiftLeft => out.op(Shl, [RAX, RCX.low(1)]),
            BinaryOp::ShiftRight => out.op(if signed { Sar } else { Shr }, [RAX, RCX.low(1)]),
            BinaryOp::Eq
            | BinaryOp::NotEq
            | BinaryOp::Less
            | BinaryOp::LessEq
            | BinaryOp::Greater
            | BinaryOp::GreaterEq => {
                out.op(Cmp, [RAX, RCX]);
                let condition = match (op, signed) {
                    (BinaryOp::Eq, _) => E,
                    (BinaryOp::NotEq, _) => Ne,
                    (BinaryOp::Less, true) => L,
                    (BinaryOp::LessEq, true) => Le,
                    (BinaryOp::Greater, true) => G,
                    (BinaryOp::GreaterEq, true) => Ge,
                    (BinaryOp::Less, false) => B,
                    (BinaryOp::LessEq, false) => Be,
                    (BinaryOp::Greater, false) => A,
                    (BinaryOp::GreaterEq, false) => Ae,
                    _ => unreachable!(),
                };
                out.op(Set(condition), [RAX.low(1)]);
                out.op(Movzx, [RAX, RAX.low(1)]);
            }
            BinaryOp::LogicalAnd | BinaryOp::LogicalOr => {
                return Err(codegen_error(
                    "logical operator escaped short-circuit lowering",
                ))
            }
        }
        self.normalize_scalar(RAX, self.mir.values[dst], out)?;
        self.store_value(dst, RAX, out);
        Ok(())
    }

    fn emit_call(
        &self,
        dst: Option<ValueId>,
        function: FunctionId,
        args: &[ValueId],
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        self.validate_call(dst, function, args)?;
        let stack_bytes = self.emit_call_arguments(args, out);
        out.op(Call, [&self.hir.functions[function].symbol]);
        self.prepare_foreign_boolean_result(dst, self.hir.functions[function].abi, out);
        self.finish_call(dst, stack_bytes, out)
    }

    fn emit_indirect_call(
        &self,
        dst: Option<ValueId>,
        callee: ValueId,
        args: &[ValueId],
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        self.validate_indirect_call(dst, callee, args)?;
        let stack_bytes = self.emit_call_arguments(args, out);
        // Argument preparation can consume scratch registers. Load the callee
        // last, into a caller-saved register outside the integer argument set.
        self.load_value(callee, R11, out);
        out.op(Call, [R11]);
        let Type::Function { abi, .. } = self.hir.types.types[self.mir.values[callee]] else {
            unreachable!("validated function-pointer call")
        };
        self.prepare_foreign_boolean_result(dst, abi, out);
        self.finish_call(dst, stack_bytes, out)
    }

    fn prepare_foreign_boolean_result(
        &self,
        dst: Option<ValueId>,
        abi: Abi,
        out: &mut Assembly<X86_64>,
    ) {
        if matches!(abi, Abi::C | Abi::SysV64)
            && dst
                .is_some_and(|dst| matches!(self.hir.types.types[self.mir.values[dst]], Type::Bool))
        {
            // INTEGER return bits outside the declared scalar width are
            // unspecified in the AMD64 ABI. A false AL with junk upper bits
            // must stay false before full-value Boolean normalization.
            out.op(Movzx, [RAX, RAX.low(1)]);
        }
    }

    fn emit_call_arguments(&self, args: &[ValueId], out: &mut Assembly<X86_64>) -> usize {
        let stack_count = args.len().saturating_sub(ARGUMENTS.len());
        let pad = stack_count % 2;
        if pad != 0 {
            out.op(Sub, (RSP, 8));
        }
        for value in args.iter().skip(ARGUMENTS.len()).rev() {
            self.load_value(*value, RAX, out);
            out.op(Push, [RAX]);
        }
        for (value, register) in args.iter().zip(ARGUMENTS) {
            self.load_value(*value, register, out);
        }
        (stack_count + pad) * 8
    }

    fn finish_call(
        &self,
        dst: Option<ValueId>,
        stack_bytes: usize,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        if stack_bytes != 0 {
            out.op(Add, (RSP, stack_bytes as u64));
        }
        if let Some(dst) = dst {
            self.normalize_scalar(RAX, self.mir.values[dst], out)?;
            self.store_value(dst, RAX, out);
        }
        Ok(())
    }

    fn emit_intrinsic(
        &self,
        dst: Option<ValueId>,
        intrinsic: Intrinsic,
        args: &[ValueId],
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        self.validate_intrinsic(dst, intrinsic, args)?;
        if matches!(
            intrinsic,
            Intrinsic::AtomicLoad
                | Intrinsic::AtomicStore
                | Intrinsic::AtomicExchange
                | Intrinsic::AtomicCompareExchange
                | Intrinsic::AtomicFetchAdd
        ) {
            self.load_value(args[0], R11, out);
            let pointee = pointer_pointee(&self.hir.types, self.mir.values[args[0]])?;
            self.emit_alignment_check(R11, pointee, out);
        }
        match intrinsic {
            Intrinsic::In8 | Intrinsic::In16 | Intrinsic::In32 => {
                self.load_value(args[0], RDX, out);
                let size = match intrinsic {
                    Intrinsic::In8 => 1,
                    Intrinsic::In16 => 2,
                    _ => 4,
                };
                out.op(In, [RAX.low(size), RDX.low(2)]);
                if size < 4 {
                    out.op(Movzx, [RAX, RAX.low(size)]);
                }
            }
            Intrinsic::Out8 | Intrinsic::Out16 | Intrinsic::Out32 => {
                self.load_value(args[0], RDX, out);
                self.load_value(args[1], RAX, out);
                let size = match intrinsic {
                    Intrinsic::Out8 => 1,
                    Intrinsic::Out16 => 2,
                    _ => 4,
                };
                out.op(Out, [RDX.low(2), RAX.low(size)]);
            }
            Intrinsic::EnableInterrupts => out.op(Sti, ()),
            Intrinsic::DisableInterrupts => out.op(Cli, ()),
            Intrinsic::Halt => out.op(Hlt, ()),
            Intrinsic::InvalidatePage => {
                self.load_value(args[0], RAX, out);
                out.op(Invlpg, [Mem::at(RAX, 0)]);
            }
            Intrinsic::Syscall(count) => {
                let regs = [RDI, RSI, RDX, R10, R8, R9];
                self.load_value(args[0], RAX, out);
                for (value, reg) in args[1..].iter().zip(regs.into_iter().take(count as usize)) {
                    self.load_value(*value, reg, out);
                }
                out.op(Syscall, ());
            }
            Intrinsic::AtomicLoad => {
                let ty = self.mir.values[dst.unwrap()];
                self.load_memory(RAX, R11, ty, out)?;
            }
            Intrinsic::AtomicStore => {
                self.load_value(args[1], RAX, out);
                let pointee = pointer_pointee(&self.hir.types, self.mir.values[args[0]])?;
                let order = self.const_from_value(args[2]);
                if order == Some(MemoryOrder::SeqCst as u64) {
                    self.emit_xchg(RAX, R11, pointee, out)?;
                } else {
                    self.store_memory(RAX, R11, pointee, out)?;
                }
            }
            Intrinsic::AtomicExchange => {
                self.load_value(args[1], RAX, out);
                let ty = self.mir.values[dst.unwrap()];
                self.emit_xchg(RAX, R11, ty, out)?;
            }
            Intrinsic::AtomicFetchAdd => {
                self.load_value(args[1], RAX, out);
                let ty = self.mir.values[dst.unwrap()];
                let size = scalar_size(self.hir.types.layout(ty).size)?;
                out.op(LockXadd, (Mem::at(R11, 0).sized(size), RAX.low(size)));
            }
            Intrinsic::AtomicCompareExchange => {
                self.load_value(args[1], RAX, out);
                self.load_value(args[2], RCX, out);
                let ty = self.mir.values[dst.unwrap()];
                let size = scalar_size(self.hir.types.layout(ty).size)?;
                out.op(LockCmpxchg, (Mem::at(R11, 0).sized(size), RCX.low(size)));
            }
            Intrinsic::VolatileLoad | Intrinsic::VolatileStore => {
                return Err(codegen_error(
                    "volatile intrinsic escaped MIR memory lowering",
                ))
            }
        }
        if let Some(dst) = dst {
            self.store_value(dst, RAX, out);
        }
        Ok(())
    }

    fn emit_xchg(
        &self,
        reg: Reg,
        address: Reg,
        ty: TypeId,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        let size = scalar_size(self.hir.types.layout(ty).size)?;
        out.op(Xchg, (Mem::at(address, 0).sized(size), reg.low(size)));
        Ok(())
    }

    fn const_from_value(&self, value: ValueId) -> Option<u64> {
        self.mir
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .find_map(|i| {
                if let Instruction::Const { dst, value: v } = i {
                    (*dst == value).then_some(*v)
                } else {
                    None
                }
            })
    }

    fn emit_asm(
        &self,
        template: &str,
        operands: &[MirAsmOperand],
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        let mut outputs = Vec::new();
        for operand in operands {
            match operand {
                MirAsmOperand::In { register, value } => {
                    let register = asm_register(register)?;
                    self.require_asm_value(self.mir.values[*value])?;
                    self.load_value(*value, register, out);
                }
                MirAsmOperand::Out { register, target } => {
                    let register = asm_register(register)?;
                    self.require_asm_value(target.ty)?;
                    outputs.push((register, target));
                }
                MirAsmOperand::InOut {
                    register,
                    input,
                    output,
                } => {
                    let register = asm_register(register)?;
                    self.require_asm_value(self.mir.values[*input])?;
                    self.require_asm_value(output.ty)?;
                    self.require_same_type(
                        self.mir.values[*input],
                        output.ty,
                        "assembly inout operand",
                    )?;
                    self.load_value(*input, register, out);
                    outputs.push((register, output));
                }
            }
        }
        out.inline(template);
        // Output-place evaluation uses r10/r11 as scratch. Snapshot every
        // output before evaluating any destination so one address cannot
        // destroy another output register (including indexed destinations).
        for (register, _) in outputs.iter().rev() {
            out.op(Push, [*register]);
        }
        for (_, target) in outputs {
            out.op(Pop, [RAX]);
            self.normalize_scalar(RAX, target.ty, out)?;
            self.place_address(target, R11, out)?;
            self.store_memory(RAX, R11, target.ty, out)?;
        }
        Ok(())
    }

    fn require_asm_value(&self, ty: TypeId) -> Result<(), Diagnostic> {
        self.require_scalar_type(ty, "inline assembly operand")?;
        if self.hir.types.is_float(ty) {
            return Err(codegen_error(
                "floating-point inline assembly operand escaped type checking",
            ));
        }
        Ok(())
    }

    fn emit_terminator(
        &self,
        block_id: BlockId,
        terminator: &Terminator,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        match terminator {
            Terminator::Pending => return Err(codegen_error("MIR block has no terminator")),
            Terminator::Unreachable => out.op(Ud2, ()),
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
                        if matches!(self.source.abi, Abi::SysV64 | Abi::C)
                            && self.hir.types.is_float(self.source.result)
                        {
                            return Err(codegen_error(
                                "floating-point result escaped sysv64 ABI checking",
                            ));
                        }
                        self.load_value(*value, RAX, out);
                    }
                    (None, true) => {}
                    _ => return Err(codegen_error("return value shape mismatch")),
                }
                self.emit_epilogue(out);
            }
            Terminator::Jump(target) => {
                self.emit_phi_moves(block_id, *target, out)?;
                out.op(Jmp, [self.block(*target)]);
            }
            Terminator::Branch {
                condition,
                then_block,
                else_block,
            } => {
                let bool_ty = self.hir.types.primitive("bool").unwrap();
                self.require_same_type(self.mir.values[*condition], bool_ty, "branch condition")?;
                let then_edge = format!("{}_then_edge", self.block(block_id));
                self.load_value(*condition, RAX, out);
                out.op(Test, [RAX, RAX]);
                out.op(J(Ne), [&then_edge]);
                self.emit_phi_moves(block_id, *else_block, out)?;
                out.op(Jmp, [self.block(*else_block)]);
                out.label(then_edge);
                self.emit_phi_moves(block_id, *then_block, out)?;
                out.op(Jmp, [self.block(*then_block)]);
            }
        }
        Ok(())
    }

    fn emit_phi_moves(
        &self,
        from: BlockId,
        to: BlockId,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        let mut copies = Vec::new();
        for instruction in &self.mir.blocks[to].instructions {
            let Instruction::Phi { dst, incoming } = instruction else {
                continue;
            };
            let (_, value) = incoming
                .iter()
                .find(|(block, _)| *block == from)
                .ok_or_else(|| codegen_error("phi has no incoming value for control-flow edge"))?;
            self.require_same_type(
                self.mir.values[*value],
                self.mir.values[*dst],
                "phi incoming value",
            )?;
            self.require_value_scalar_type(self.mir.values[*dst], "phi result")?;
            if value != dst {
                copies.push((*dst, *value));
            }
        }
        // Phi assignments happen simultaneously. Snapshot sources before
        // replacing any destinations; this also handles loop-carried cycles.
        for (_, value) in &copies {
            self.load_value(*value, RAX, out);
            out.op(Push, [RAX]);
        }
        for (dst, _) in copies.into_iter().rev() {
            out.op(Pop, [RAX]);
            self.store_value(dst, RAX, out);
        }
        Ok(())
    }

    fn emit_epilogue(&self, out: &mut Assembly<X86_64>) {
        if self.has_aligned_frame() {
            out.op(Lea, (RSP, Mem::at(RBP, -8)));
            out.op(Pop, [R12]);
        } else {
            let stack_size = self.stack_size();
            if stack_size != 0 {
                out.op(Add, (RSP, stack_size));
            }
        }
        if self.source.abi == Abi::Interrupt {
            for register in INTERRUPT_SAVES.into_iter().rev() {
                out.op(Pop, [register]);
            }
            out.op(Iretq, ());
        } else {
            out.op(Pop, [RBP]);
            out.op(Ret, ());
        }
    }

    fn stack_size(&self) -> u64 {
        // In 64-bit mode the hardware frame is RIP, CS, RFLAGS, RSP, and SS
        // (40 bytes), including same-privilege delivery. After saving nine
        // volatile registers plus RBP, the stack is eight bytes off the SysV
        // call boundary. Reserve one padding slot so interrupt handlers can
        // safely call ordinary O-core functions.
        self.frame.size
            + u64::from(self.source.abi == Abi::Interrupt && !self.has_aligned_frame()) * 8
    }

    fn has_aligned_frame(&self) -> bool {
        self.frame.alignment > 16
    }

    /// The frame's bytes from `offset` below its base upwards.
    fn frame_slot(&self, offset: u64) -> Mem {
        let base = if self.has_aligned_frame() { R12 } else { RBP };
        Mem::at(base, -i128::from(offset))
    }

    fn place_address(
        &self,
        place: &Place,
        register: Reg,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        validate_value_place(self.hir, self.mir, place).map_err(codegen_error)?;
        match place.base {
            PlaceBase::Local(local) => {
                out.op(Lea, (register, self.frame_slot(self.frame.locals[local])));
            }
            PlaceBase::Static(static_id) => {
                let symbol = &self.hir.statics[static_id].symbol;
                out.op(Lea, (register, Mem::symbol(symbol)));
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
        let scratch = if register == R10 { R11 } else { R10 };
        for projection in &place.projections {
            match projection {
                Projection::Field { offset } => {
                    if *offset != 0 {
                        self.add_constant(register, scratch, *offset, out);
                    }
                }
                Projection::Index {
                    index,
                    element_size,
                } => {
                    self.require_integer_type(self.mir.values[*index], "place index")?;
                    self.load_value(*index, scratch, out);
                    if *element_size != 1 {
                        self.multiply_constant(scratch, RCX, *element_size, out);
                    }
                    out.op(Add, [register, scratch]);
                }
            }
        }
        Ok(())
    }

    fn add_constant(&self, register: Reg, scratch: Reg, value: u64, out: &mut Assembly<X86_64>) {
        if value <= i32::MAX as u64 {
            out.op(Add, (register, value));
        } else {
            out.op(Mov, (scratch, value));
            out.op(Add, [register, scratch]);
        }
    }

    fn multiply_constant(
        &self,
        register: Reg,
        scratch: Reg,
        value: u64,
        out: &mut Assembly<X86_64>,
    ) {
        if value <= i32::MAX as u64 {
            out.op(Imul, (register, value));
        } else {
            out.op(Mov, (scratch, value));
            out.op(Imul, [register, scratch]);
        }
    }

    fn emit_alignment_check(&self, address: Reg, ty: TypeId, out: &mut Assembly<X86_64>) {
        let alignment = self.hir.types.layout(ty).size;
        if alignment > 1 {
            let label = out.unique(format_args!("{}_aligned", self.label_prefix));
            out.op(Test, (address, alignment - 1));
            out.op(J(Z), [&label]);
            out.op(Ud2, ());
            out.label(label);
        }
    }

    fn load_value(&self, value: ValueId, register: Reg, out: &mut Assembly<X86_64>) {
        let slot = self.frame_slot(self.frame.values[value]).sized(8);
        out.op(Mov, (register, slot));
    }

    fn store_value(&self, value: ValueId, register: Reg, out: &mut Assembly<X86_64>) {
        let slot = self.frame_slot(self.frame.values[value]).sized(8);
        out.op(Mov, (slot, register));
    }

    fn store_reg_to_frame(
        &self,
        register: Reg,
        offset: u64,
        ty: TypeId,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        let size = scalar_size(self.hir.types.layout(ty).size)?;
        let slot = self.frame_slot(offset).sized(size);
        out.op(Mov, (slot, register.low(size)));
        Ok(())
    }

    fn load_memory(
        &self,
        dst: Reg,
        address: Reg,
        ty: TypeId,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        let size = self.hir.types.layout(ty).size;
        let signed = is_signed(&self.hir.types.types[self.hir.types.value_representation(ty)]);
        let from = |size: u8| Mem::at(address, 0).sized(size);
        match (size, signed) {
            (1, false) => out.op(Movzx, (dst, from(1))),
            (1, true) => out.op(Movsx, (dst, from(1))),
            (2, false) => out.op(Movzx, (dst, from(2))),
            (2, true) => out.op(Movsx, (dst, from(2))),
            (4, false) => out.op(Mov, (dst.low(4), from(4))),
            (4, true) => out.op(Movsxd, (dst, from(4))),
            (8, _) => out.op(Mov, (dst, from(8))),
            _ => return Err(codegen_error(format!("cannot scalar-load {size} bytes"))),
        }
        if matches!(self.hir.types.types[ty], Type::Bool) {
            self.normalize_scalar(dst, ty, out)?;
        }
        Ok(())
    }

    fn store_memory(
        &self,
        src: Reg,
        address: Reg,
        ty: TypeId,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        let size = scalar_size(self.hir.types.layout(ty).size)?;
        out.op(Mov, (Mem::at(address, 0).sized(size), src.low(size)));
        Ok(())
    }

    fn normalize_scalar(
        &self,
        register: Reg,
        ty: TypeId,
        out: &mut Assembly<X86_64>,
    ) -> Result<(), Diagnostic> {
        if matches!(self.hir.types.types[ty], Type::Bool) {
            out.op(Test, [register, register]);
            out.op(Set(Ne), [register.low(1)]);
            out.op(Movzx, [register, register.low(1)]);
            return Ok(());
        }
        let size = self.hir.types.layout(ty).size;
        let signed = is_signed(&self.hir.types.types[self.hir.types.value_representation(ty)]);
        match (size, signed) {
            (1, false) => out.op(Movzx, [register, register.low(1)]),
            (1, true) => out.op(Movsx, [register, register.low(1)]),
            (2, false) => out.op(Movzx, [register, register.low(2)]),
            (2, true) => out.op(Movsx, [register, register.low(2)]),
            // Writing the low half clears the rest.
            (4, false) => out.op(Mov, [register.low(4), register.low(4)]),
            (4, true) => out.op(Movsxd, [register, register.low(4)]),
            (8, _) | (0, _) => {}
            _ => {
                return Err(codegen_error(format!(
                    "cannot normalize {size}-byte scalar"
                )))
            }
        }
        Ok(())
    }
}

fn pointer_pointee(types: &TypeContext, ty: TypeId) -> Result<TypeId, Diagnostic> {
    match types.types[ty] {
        Type::Pointer { pointee, .. } => Ok(pointee),
        _ => Err(codegen_error("expected pointer type")),
    }
}

fn is_signed(ty: &Type) -> bool {
    matches!(ty, Type::Int { signed: true, .. } | Type::Isize)
}

fn scalar_size(size: u64) -> Result<u8, Diagnostic> {
    match size {
        1 | 2 | 4 | 8 => Ok(size as u8),
        _ => Err(codegen_error(format!("unsupported scalar size {size}"))),
    }
}

/// The register that an `asm!` operand names.
fn asm_register(name: &str) -> Result<Reg, Diagnostic> {
    const ALLOWED: [Reg; 9] = [RAX, RCX, RDX, RSI, RDI, R8, R9, R10, R11];
    Reg::parse(name)
        .filter(|register| ALLOWED.contains(register))
        .ok_or_else(|| codegen_error(format!("unsupported asm register `{name}`")))
}

fn codegen_error(message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        file: "<x86_64-codegen>".into(),
        span: Span::default(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::ocore::{mir, parser, typeck};

    fn compile_source(source: &str) -> (HirProgram, MirProgram) {
        let ast = parser::parse("native.oc", source).unwrap();
        let hir = typeck::check(&[("native.oc".into(), ast)]).unwrap();
        let mir = mir::lower(&hir).unwrap();
        (hir, mir)
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    fn execute_with_c(assembly: &str, harness: &str) {
        use std::process::Command;

        if Command::new("clang").arg("--version").output().is_err() {
            eprintln!("SKIP-OPTIONAL: native x86_64 execution requires clang");
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let assembly_path = directory.path().join("program.s");
        let harness_path = directory.path().join("harness.c");
        let executable = directory.path().join("program");
        std::fs::write(&assembly_path, assembly).unwrap();
        std::fs::write(&harness_path, harness).unwrap();
        let compile = Command::new("clang")
            .args(["-O2", "-fno-pie", "-no-pie"])
            .arg(&assembly_path)
            .arg(&harness_path)
            .arg("-o")
            .arg(&executable)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "{}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let run = Command::new(&executable).output().unwrap();
        assert!(
            run.status.success(),
            "native execution returned {:?}: {}{}",
            run.status.code(),
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    fn executes_scalar_widths_asm_outputs_and_overaligned_stack_arguments() {
        let (hir, mir) = compile_source(
            r#"
module native_regressions;
@align(64) struct Aligned { value: u64 }
struct FarField { before: [u8; 2147483648], value: u8 }
@export @no_mangle fn bitnot_u8(value: u8) -> bool { return ~value == 255; }
@export @no_mangle fn negate_u8(value: u8) -> bool { return -value == 255; }
@export @no_mangle fn bitnot_divide(value: u8) -> u8 { return ~value / 2; }
@export @no_mangle unsafe fn scratch_outputs() -> u64 {
    let mut first: u64 = 0;
    let mut second: u64 = 0;
    asm!("mov r10, 11\nmov r11, 22", out("r10") first, out("r11") second, options(nostack));
    return first * 100 + second;
}
@export @no_mangle unsafe fn indexed_outputs() -> u64 {
    let mut values: [u64; 2] = [0; 2];
    let index: usize = 1;
    let mut first: u64 = 0;
    asm!("mov r11, 22\nmov r10, 11", out("r11") values[index], out("r10") first, options(nostack));
    return first * 100 + values[index];
}
@export @no_mangle unsafe fn aligned_stack(
    a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64, i: u64
) -> u64 {
    let value: Aligned = Aligned { value: a + b + c + d + e + f + g + h + i };
    let address: usize = (&value) as usize;
    return value.value + (address & 63) as u64;
}
@export @no_mangle unsafe fn copy_eight(destination: *mut [u8; 8], source: *const [u8; 8]) {
    *destination = *source;
}
@export @no_mangle unsafe fn wide_pointer_offset(pointer: *const [u8; 2147483648]) -> usize {
    return (pointer + 1) as usize;
}
@export @no_mangle unsafe fn wide_field_offset(pointer: *const FarField) -> usize {
    return (&(*pointer).value) as usize;
}
@export @no_mangle unsafe fn wide_index_offset(pointer: *const [u8; 2147483648], index: usize) -> usize {
    return (&pointer[index]) as usize;
}
"#,
        );
        let assembly = emit_assembly(&hir, &mir).unwrap();
        assert!(assembly.contains("and rsp, -64"));
        assert!(assembly.contains("mov rax, qword ptr [rbp+32]"));
        execute_with_c(
            &assembly,
            r#"
#include <stdbool.h>
#include <stdint.h>
extern bool bitnot_u8(uint8_t);
extern bool negate_u8(uint8_t);
extern uint8_t bitnot_divide(uint8_t);
extern uint64_t scratch_outputs(void);
extern uint64_t indexed_outputs(void);
extern uint64_t aligned_stack(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
extern void copy_eight(void *, const void *);
extern uintptr_t wide_pointer_offset(const void *);
extern uintptr_t wide_field_offset(const void *);
extern uintptr_t wide_index_offset(const void *, uintptr_t);
int main(void) {
    if (!bitnot_u8(0) || !negate_u8(1) || bitnot_divide(0) != 127) return 1;
    if (scratch_outputs() != 1122 || indexed_outputs() != 1122) return 2;
    for (unsigned n = 0; n < 64; ++n) {
        if (aligned_stack(1,2,3,4,5,6,7,8,9) != 45) return 3;
    }
    uint8_t backward[9] = {0,1,2,3,4,5,6,7,8};
    uint8_t forward[9] = {0,1,2,3,4,5,6,7,8};
    copy_eight(backward + 1, backward);
    copy_eight(forward, forward + 1);
    for (unsigned n = 0; n < 8; ++n) {
        if (backward[n + 1] != n || forward[n] != n + 1) return 4;
    }
    copy_eight(backward, backward);
    unsigned long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    if (flags & (1UL << 10)) return 5;
    register uint64_t sentinel __asm__("r12") = UINT64_C(0x123456789abcdef0);
    __asm__ volatile("" : "+r"(sentinel));
    if (aligned_stack(1,2,3,4,5,6,7,8,9) != 45) return 6;
    __asm__ volatile("" : "+r"(sentinel));
    if (sentinel != UINT64_C(0x123456789abcdef0)) return 7;
    const void *address = (const void *)(uintptr_t)UINT64_C(0x100000000);
    if (wide_pointer_offset(address) != UINT64_C(0x180000000)) return 8;
    if (wide_field_offset(address) != UINT64_C(0x180000000)) return 9;
    if (wide_index_offset(address, 2) != UINT64_C(0x200000000)) return 10;
    return 0;
}
"#,
        );
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    fn executes_direct_and_indirect_c_calls_with_stack_arguments() {
        let (hir, mir) = compile_source(
            r#"
module c_calls;
extern "C" fn c7(a: u64,b: u64,c: u64,d: u64,e: u64,f: u64,g: u64) -> u64;
extern "C" fn c8(a: u64,b: u64,c: u64,d: u64,e: u64,f: u64,g: u64,h: u64) -> u64;
extern "C" fn c9(a: u64,b: u64,c: u64,d: u64,e: u64,f: u64,g: u64,h: u64,i: u64) -> u64;
extern "C" fn align7(a: u64,b: u64,c: u64,d: u64,e: u64,f: u64,g: u64) -> u64;
extern "C" fn align8(a: u64,b: u64,c: u64,d: u64,e: u64,f: u64,g: u64,h: u64) -> u64;
extern "C" fn align9(a: u64,b: u64,c: u64,d: u64,e: u64,f: u64,g: u64,h: u64,i: u64) -> u64;
@export @no_mangle fn direct_calls() -> u64 {
    return c7(1,2,3,4,5,6,7) + c8(1,2,3,4,5,6,7,8) + c9(1,2,3,4,5,6,7,8,9);
}
@export @no_mangle fn call_alignment() -> u64 {
    return align7(1,2,3,4,5,6,7) + align8(1,2,3,4,5,6,7,8) + align9(1,2,3,4,5,6,7,8,9);
}
@export @no_mangle unsafe fn indirect_call(
    callback: extern "C" fn(u64,u64,u64,u64,u64,u64,u64,u64,u64) -> u64
) -> u64 { return callback(1,2,3,4,5,6,7,8,9); }
@export @no_mangle unsafe fn indirect_u32(callback: extern "C" fn(u32) -> u32, value: u32) -> bool {
    return callback(value) == value;
}
"#,
        );
        let mut assembly = emit_assembly(&hir, &mir).unwrap();
        assert!(assembly.contains("call r11"));
        for symbol in ["align7", "align8", "align9"] {
            writeln!(
                assembly,
                ".text\n.globl {symbol}\n{symbol}:\n  mov rax, rsp\n  and rax, 15\n  ret"
            )
            .unwrap();
        }
        execute_with_c(
            &assembly,
            r#"
#include <stdbool.h>
#include <stdint.h>
uint64_t c7(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g) {
    return a + 2*b + 3*c + 4*d + 5*e + 6*f + 7*g;
}
uint64_t c8(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h) {
    return c7(a,b,c,d,e,f,g) + 8*h;
}
uint64_t c9(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h,uint64_t i) {
    return c8(a,b,c,d,e,f,g,h) + 9*i;
}
uint32_t identity32(uint32_t value) { return value; }
extern uint64_t direct_calls(void);
extern uint64_t call_alignment(void);
extern uint64_t indirect_call(uint64_t (*)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t));
extern bool indirect_u32(uint32_t (*)(uint32_t), uint32_t);
int main(void) {
    if (direct_calls() != 629 || indirect_call(c9) != 285) return 1;
    if (call_alignment() != 24) return 2;
    if (!indirect_u32(identity32, UINT32_C(0xf1234567))) return 3;
    return 0;
}
"#,
        );
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    fn executes_parallel_phi_cycle() {
        let (hir, mut mir) =
            compile_source("module phis; @export @no_mangle fn phi_swap() -> u64 { return 0; }");
        let u64_ty = hir.types.primitive("u64").unwrap();
        let bool_ty = hir.types.primitive("bool").unwrap();
        mir.functions[0] = MirFunction {
            source: 0,
            local_types: vec![],
            values: vec![
                u64_ty, u64_ty, u64_ty, u64_ty, u64_ty, u64_ty, u64_ty, u64_ty, u64_ty, bool_ty,
                u64_ty, u64_ty, u64_ty,
            ],
            entry: 0,
            blocks: vec![
                BasicBlock {
                    instructions: vec![
                        Instruction::Const { dst: 0, value: 1 },
                        Instruction::Const { dst: 1, value: 2 },
                        Instruction::Const { dst: 2, value: 0 },
                        Instruction::Const { dst: 6, value: 1 },
                        Instruction::Const { dst: 8, value: 3 },
                        Instruction::Const { dst: 10, value: 10 },
                    ],
                    terminator: Terminator::Jump(1),
                },
                BasicBlock {
                    instructions: vec![
                        Instruction::Phi {
                            dst: 3,
                            incoming: vec![(0, 0), (1, 4)],
                        },
                        Instruction::Phi {
                            dst: 4,
                            incoming: vec![(0, 1), (1, 3)],
                        },
                        Instruction::Phi {
                            dst: 5,
                            incoming: vec![(0, 2), (1, 7)],
                        },
                        Instruction::Binary {
                            dst: 7,
                            op: BinaryOp::Add,
                            lhs: 5,
                            rhs: 6,
                        },
                        Instruction::Binary {
                            dst: 9,
                            op: BinaryOp::Less,
                            lhs: 7,
                            rhs: 8,
                        },
                    ],
                    terminator: Terminator::Branch {
                        condition: 9,
                        then_block: 1,
                        else_block: 2,
                    },
                },
                BasicBlock {
                    instructions: vec![
                        Instruction::Binary {
                            dst: 11,
                            op: BinaryOp::Mul,
                            lhs: 3,
                            rhs: 10,
                        },
                        Instruction::Binary {
                            dst: 12,
                            op: BinaryOp::Add,
                            lhs: 11,
                            rhs: 4,
                        },
                    ],
                    terminator: Terminator::Return(Some(12)),
                },
            ],
        };
        execute_with_c(
            &emit_assembly(&hir, &mir).unwrap(),
            r#"
#include <stdint.h>
extern uint64_t phi_swap(void);
int main(void) { return phi_swap() == 12 ? 0 : 1; }
"#,
        );
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    fn traps_before_misaligned_volatile_and_atomic_memory_access() {
        let (hir, mir) = compile_source(
            r#"
module alignment;
@export @no_mangle unsafe fn vload(pointer: *const u64) -> u64 { return volatile_load(pointer); }
@export @no_mangle unsafe fn vstore(pointer: *mut u64) { volatile_store(pointer, 1); }
@export @no_mangle unsafe fn aload(pointer: *const u16) -> u16 { return atomic_load(pointer, acquire); }
@export @no_mangle unsafe fn astore(pointer: *mut u16) { atomic_store(pointer, 1, seq_cst); }
@export @no_mangle unsafe fn exchange(pointer: *mut u32) -> u32 { return atomic_exchange(pointer, 1, acq_rel); }
@export @no_mangle unsafe fn add(pointer: *mut u64) -> u64 { return atomic_fetch_add(pointer, 1, relaxed); }
@export @no_mangle unsafe fn cas(pointer: *mut u64) -> u64 { return atomic_compare_exchange(pointer, 1, 2, seq_cst, acquire); }
"#,
        );
        execute_with_c(
            &emit_assembly(&hir, &mir).unwrap(),
            r#"
#include <stdint.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
extern uint64_t vload(const void *);
extern void vstore(void *);
extern uint16_t aload(const void *);
extern void astore(void *);
extern uint32_t exchange(void *);
extern uint64_t add(void *);
extern uint64_t cas(void *);
int main(void) {
    struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core)) return 20;
    for (unsigned test = 0; test < 7; ++test) {
        pid_t child = fork();
        if (child < 0) return 21;
        if (!child) {
            void *pointer = (void *)(uintptr_t)1;
            switch (test) {
                case 0: vload(pointer); break;
                case 1: vstore(pointer); break;
                case 2: aload(pointer); break;
                case 3: astore(pointer); break;
                case 4: exchange(pointer); break;
                case 5: add(pointer); break;
                case 6: cas(pointer); break;
            }
            _exit(100);
        }
        int status;
        if (waitpid(child, &status, 0) != child) return 22;
        if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGILL) return test + 1;
    }
    return 0;
}
"#,
        );
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    fn canonicalizes_boolean_casts_memory_assembly_and_foreign_returns() {
        let (hir, mir) = compile_source(
            r#"
module booleans;
extern "C" fn foreign_bool(value: u64) -> bool;
@export @no_mangle fn bool_cast(value: u64) -> u64 { return (value as bool) as u64; }
@export @no_mangle fn bool_not(value: u64) -> u64 { return (!(value as bool)) as u64; }
@export @no_mangle unsafe fn bool_load(pointer: *const bool) -> u64 { return (*pointer) as u64; }
@export @no_mangle unsafe fn bool_asm() -> u64 {
    let mut value: bool = false;
    asm!("mov rax, 256", out("rax") value);
    return value as u64;
}
@export @no_mangle fn bool_direct(value: u64) -> u64 { return foreign_bool(value) as u64; }
@export @no_mangle unsafe fn bool_indirect(callback: extern "C" fn(u64) -> bool, value: u64) -> u64 {
    return callback(value) as u64;
}
"#,
        );
        execute_with_c(
            &emit_assembly(&hir, &mir).unwrap(),
            r#"
#include <stdbool.h>
#include <stdint.h>
__asm__(".text\n.globl foreign_bool\nforeign_bool:\nmovq %rdi, %rax\nret\n");
extern bool foreign_bool(uint64_t);
extern uint64_t bool_cast(uint64_t);
extern uint64_t bool_not(uint64_t);
extern uint64_t bool_load(const void *);
extern uint64_t bool_asm(void);
extern uint64_t bool_direct(uint64_t);
extern uint64_t bool_indirect(bool (*)(uint64_t), uint64_t);
int main(void) {
    const uint64_t values[] = {0,1,2,255,256,257,UINT64_MAX};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        if (bool_cast(values[i]) != (values[i] != 0)) return 1;
        if (bool_not(values[i]) != (values[i] == 0)) return 2;
    }
    uint8_t memory = 2;
    if (bool_load(&memory) != 1 || bool_asm() != 1) return 3;
    if (bool_direct(256) != 0 || bool_direct(257) != 1) return 4;
    if (bool_indirect(foreign_bool, 256) != 0 || bool_indirect(foreign_bool, 257) != 1) return 5;
    return 0;
}
"#,
        );
    }

    #[test]
    fn emits_freestanding_x86_64_assembly() {
        let ast = parser::parse(
            "test.oc",
            r#"
module codegen;
@export @no_mangle
unsafe fn add_and_out(a: u64, b: u64) -> u64 {
    let value: u64 = a + b;
    unsafe { outb(0x3f8, value as u8); }
    return value;
}
"#,
        )
        .unwrap();
        let hir = typeck::check(&[("test.oc".into(), ast)]).unwrap();
        let mir = mir::lower(&hir).unwrap();
        let asm = emit_assembly(&hir, &mir).unwrap();
        assert!(asm.contains("add_and_out:"));
        assert!(asm.contains("out dx, al"));
        assert!(asm.contains("ret"));
        let wanted = Wanted {
            function_sections: true,
            ..Wanted::TEXT
        };
        let sectioned = super::assembly(&hir, &mir, wanted).unwrap();
        assert!(sectioned
            .text()
            .contains(".section .text.ocore_fn.add_and_out"));
    }

    #[test]
    fn emits_struct_copy_and_enum_initialization() {
        let ast = parser::parse(
            "test.oc",
            r#"
module aggregates;
struct Pair { left: u64, right: u64 }
enum Maybe { none, some(u64) }
fn use_aggregates() -> u64 {
    let first: Pair = Pair { left: 10, right: 20 };
    let mut second: Pair = Pair { left: 0, right: 0 };
    second = first;
    let state: Maybe = Maybe::some(7);
    return second.right;
}
"#,
        )
        .unwrap();
        let hir = typeck::check(&[("test.oc".into(), ast)]).unwrap();
        let mir = mir::lower(&hir).unwrap();
        let text = mir.to_text(&hir);
        assert!(text.contains("copy 16 bytes"));
        let asm = emit_assembly(&hir, &mir).unwrap();
        assert!(asm.contains("rep movsb"));
    }

    #[test]
    fn emits_shifts_with_independent_integer_count_types() {
        let ast = parser::parse(
            "test.oc",
            r#"
module shifts;
fn shift(value: u64, count: usize) -> u64 {
    return value >> count;
}
"#,
        )
        .unwrap();
        let hir = typeck::check(&[("test.oc".into(), ast)]).unwrap();
        let mir = mir::lower(&hir).unwrap();
        let asm = emit_assembly(&hir, &mir).unwrap();
        assert!(asm.contains("shr rax, cl"));
    }

    #[test]
    fn rejects_float_mir_if_type_checking_is_bypassed() {
        let ast = parser::parse(
            "test.oc",
            r#"
module floats;
fn identity(value: f64) -> f64 { return value; }
"#,
        )
        .unwrap();
        let hir = typeck::check(&[("test.oc".into(), ast)]).unwrap();
        let mir = mir::lower(&hir).unwrap();
        let float_value = 0;
        assert!(hir.types.is_float(mir.functions[0].values[float_value]));

        let mut binary_mir = mir.clone();
        let bool_ty = hir.types.primitive("bool").unwrap();
        let binary_dst = binary_mir.functions[0].values.len();
        binary_mir.functions[0].values.push(bool_ty);
        binary_mir.functions[0].blocks[0]
            .instructions
            .push(Instruction::Binary {
                dst: binary_dst,
                op: BinaryOp::Less,
                lhs: float_value,
                rhs: float_value,
            });
        let binary_error = emit_assembly(&hir, &binary_mir).unwrap_err();
        assert!(binary_error.message.contains("floating-point binary"));

        let mut cast_mir = mir;
        let u64_ty = hir.types.primitive("u64").unwrap();
        let cast_dst = cast_mir.functions[0].values.len();
        cast_mir.functions[0].values.push(u64_ty);
        cast_mir.functions[0].blocks[0]
            .instructions
            .push(Instruction::Cast {
                dst: cast_dst,
                value: float_value,
                from: hir.types.primitive("f64").unwrap(),
                to: u64_ty,
            });
        let cast_error = emit_assembly(&hir, &cast_mir).unwrap_err();
        assert!(cast_error.message.contains("floating-point cast"));
    }

    #[test]
    fn rejects_other_mir_type_contract_violations() {
        let ast = parser::parse(
            "test.oc",
            r#"
module guards;
fn choose(flag: bool, count: u64) -> u64 {
    if flag { return count + 1; }
    return count;
}
"#,
        )
        .unwrap();
        let hir = typeck::check(&[("test.oc".into(), ast)]).unwrap();
        let mir = mir::lower(&hir).unwrap();
        let bool_ty = hir.types.primitive("bool").unwrap();
        let u8_ty = hir.types.primitive("u8").unwrap();
        let u64_ty = hir.types.primitive("u64").unwrap();
        let bool_value = mir.functions[0]
            .values
            .iter()
            .position(|ty| *ty == bool_ty)
            .unwrap();
        let integer_value = mir.functions[0]
            .values
            .iter()
            .position(|ty| *ty == u64_ty)
            .unwrap();

        let mut unary_mir = mir.clone();
        let unary_dst = unary_mir.functions[0].values.len();
        unary_mir.functions[0].values.push(bool_ty);
        unary_mir.functions[0].blocks[0]
            .instructions
            .push(Instruction::Unary {
                dst: unary_dst,
                op: UnaryOp::Neg,
                operand: bool_value,
            });
        let unary_error = emit_assembly(&hir, &unary_mir).unwrap_err();
        assert!(unary_error.message.contains("requires an integer type"));

        let mut branch_mir = mir.clone();
        let branch = branch_mir.functions[0]
            .blocks
            .iter_mut()
            .find_map(|block| match &mut block.terminator {
                Terminator::Branch { condition, .. } => Some(condition),
                _ => None,
            })
            .unwrap();
        *branch = integer_value;
        let branch_error = emit_assembly(&hir, &branch_mir).unwrap_err();
        assert!(branch_error
            .message
            .contains("branch condition type mismatch"));

        let mut atomic_mir = mir;
        let order = atomic_mir.functions[0].values.len();
        atomic_mir.functions[0].values.push(u8_ty);
        let result = atomic_mir.functions[0].values.len();
        atomic_mir.functions[0].values.push(u64_ty);
        atomic_mir.functions[0].blocks[0]
            .instructions
            .push(Instruction::Const {
                dst: order,
                value: MemoryOrder::Relaxed as u64,
            });
        atomic_mir.functions[0].blocks[0]
            .instructions
            .push(Instruction::Intrinsic {
                dst: Some(result),
                intrinsic: Intrinsic::AtomicLoad,
                args: vec![integer_value, order],
            });
        let atomic_error = emit_assembly(&hir, &atomic_mir).unwrap_err();
        assert!(atomic_error.message.contains("requires a pointer"));

        let atomic_ast = parser::parse(
            "atomic.oc",
            r#"
module guards;
unsafe fn load(pointer: *const u64) -> u64 {
    return atomic_load(pointer, relaxed);
}
"#,
        )
        .unwrap();
        let atomic_hir = typeck::check(&[("atomic.oc".into(), atomic_ast)]).unwrap();
        let mut invalid_order_mir = mir::lower(&atomic_hir).unwrap();
        let order = invalid_order_mir.functions[0]
            .blocks
            .iter_mut()
            .flat_map(|block| &mut block.instructions)
            .find_map(|instruction| match instruction {
                Instruction::Const { value, .. } if *value == MemoryOrder::Relaxed as u64 => {
                    Some(value)
                }
                _ => None,
            })
            .unwrap();
        *order = 255;
        let order_error = emit_assembly(&atomic_hir, &invalid_order_mir).unwrap_err();
        assert!(order_error.message.contains("invalid memory ordering"));
    }
}
