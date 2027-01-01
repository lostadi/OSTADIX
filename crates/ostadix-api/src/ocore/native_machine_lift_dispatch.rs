//! Selected syntax -> architecture semantics. This instruction-level seam is not
//! whole-unit admission: the caller must retain every selected record, resolve
//! all blocks/data/relocations/CFI, verify the complete unit and realize its ABI.
use super::native_machine_asm_reader::{ParsedAssembly,Opcode,Syntax,SyntaxKind};
use super::native_machine_ir::Architecture;
use super::native_machine_lift::{BlockLifter,LiftError,LiftFlow};

pub fn lift_instruction(parsed:&ParsedAssembly,index:usize,b:&mut BlockLifter<'_>) -> Result<LiftFlow,LiftError> {
    lift(parsed, index, b, false)
}

// An isolated instruction probe cannot authorize a write to the stack pointer.
pub(super) fn lift_body_instruction(
    parsed: &ParsedAssembly, index: usize, b: &mut BlockLifter<'_>,
) -> Result<LiftFlow, LiftError> {
    lift(parsed, index, b, true)
}

pub(super) fn frame_restore(text: &str) -> bool {
    text.split_once(char::is_whitespace).is_some_and(|(op, args)| {
        (op.eq_ignore_ascii_case("mov") || op.eq_ignore_ascii_case("movq"))
            && args.split_once(',').is_some_and(|(src, dst)| {
                src.trim().eq_ignore_ascii_case("%rbp") && dst.trim().eq_ignore_ascii_case("%rsp")
            })
    })
}

fn lift(
    parsed: &ParsedAssembly, index: usize, b: &mut BlockLifter<'_>, whole: bool,
) -> Result<LiftFlow, LiftError> {
    if parsed.profile!=*b.profile() {
        return Err(b.fail("semantic builder differs from selected assembly profile"));
    }
    let record=parsed.records.get(index).ok_or_else(||b.fail("selected syntax record is absent"))?;
    if record.required.id!=b.source_item() || record.required.kind!=SyntaxKind::Instruction {
        return Err(b.fail("semantic site differs from independently selected instruction record"));
    }
    let Syntax::Instruction {opcode,operands}=&record.syntax else {
        return Err(b.fail("selected instruction has no parsed instruction semantics"));
    };
    let start=usize::try_from(record.required.span.start).map_err(|_|b.fail("source span exceeds host index"))?;
    let end=usize::try_from(record.required.span.end).map_err(|_|b.fail("source span exceeds host index"))?;
    let raw=parsed.original.get(start..end).ok_or_else(||b.fail("instruction span exceeds consumed source"))?;
    let text=std::str::from_utf8(raw).map_err(|_|b.fail("instruction spelling is not UTF-8"))?;
    let spelling=text.split_whitespace().next().ok_or_else(||b.fail("instruction spelling is empty"))?;
    // Raw spelling is retained: e.g. ADD and ADDS must not collapse into the
    // same flags behavior merely because the syntax opcode shares a family.
    match (b.profile().architecture,*opcode) {
        (Architecture::X86_64,Opcode::X86 {operation,width}) => {
            use super::native_machine_asm_reader::{self as asm, X86Opcode};
            if (matches!(operation, X86Opcode::Cet(_)) || asm::x86_cet(spelling).is_some())
                && !asm::matches_x86_instruction(text, &record.syntax)
            {
                return Err(b.fail("CET operation differs from selected instruction"));
            }
            if (operation == X86Opcode::MoveIfBelow || asm::x86_cmov_spelling(spelling))
                && !asm::matches_x86_instruction(text, &record.syntax)
            {
                return Err(b.fail("conditional move differs from selected instruction"));
            }
            use X86Opcode::{MoveStringByte, MoveStringQword, RepeatPrefix};
            if matches!(operation, MoveStringByte | RepeatPrefix | MoveStringQword)
                || matches!(text, "movsb" | "rep" | "movsq") {
                if !whole || !asm::matches_x86_instruction(text, &record.syntax) {
                    return Err(b.fail("string move requires exact reconstructed syntax"));
                }
                match operation {
                    MoveStringByte => b.move_string(None)?,
                    RepeatPrefix => b.read_repeat_count()?,
                    MoveStringQword => {
                        let prev = index.checked_sub(1).and_then(|i| parsed.records.get(i))
                            .ok_or_else(|| b.fail("missing REP before MOVSQ"))?;
                        if !matches!(prev.syntax, Syntax::Instruction {
                            opcode: Opcode::X86 { operation: RepeatPrefix, .. }, ..
                        }) { return Err(b.fail("missing REP before MOVSQ")); }
                        b.move_string(Some(prev.required.id))?;
                    }
                    _ => return Err(b.fail("string move differs from source")),
                }
                return Ok(LiftFlow::Continue);
            }
            if (operation == X86Opcode::Decrement || spelling.starts_with("dec"))
                && !asm::matches_x86_instruction(text, &record.syntax) {
                return Err(b.fail("DEC differs from selected instruction"));
            }
            if operation == X86Opcode::RepeatStoreByte || spelling == "rep" {
                if !whole || !asm::matches_x86_instruction(text, &record.syntax) {
                    return Err(b.fail("REP STOSB requires exact reconstructed DF-clear frame syntax"));
                }
                b.repeat_store_byte()?;
                return Ok(LiftFlow::Continue);
            }
            if matches!(operation, X86Opcode::Divide { .. } | X86Opcode::SignExtendAccumulator)
                || asm::x86_division_opcode(spelling).is_some()
            {
                if !asm::matches_x86_instruction(text, &record.syntax) {
                    return Err(b.fail("division syntax differs from selected instruction"));
                }
                if let X86Opcode::Divide { signed } = operation {
                    if !whole {
                        return Err(b.fail("division requires a reconstructed frame and #DE site"));
                    }
                    return super::native_machine_lift_x86_64::divide(signed, width, operands, b);
                }
            }
            if whole && frame_restore(text) {
                if !super::native_machine_asm_reader::matches_x86_instruction(text, &record.syntax) {
                    return Err(b.fail("frame restore differs from selected syntax"));
                }
                b.restore_x86_frame()?;
                return Ok(LiftFlow::Continue);
            }
            if super::native_machine_lift_x86_64::lift_rip_symbol(text, &record.syntax, b)? {
                return Ok(LiftFlow::Continue);
            }
            super::native_machine_lift_x86_64::lower_x86(operation,width,spelling,operands,b)
        }
        (Architecture::Aarch64,Opcode::Aarch64(operation)) => {
            use super::native_machine_asm_reader::{self as asm, Aarch64Opcode::*};
            if (matches!(operation, Sme(_)) || spelling.eq_ignore_ascii_case(".inst"))
                && !asm::matches_aarch64_instruction(text, &record.syntax)
            {
                return Err(b.fail("A64 encoded SME operation differs from the selected instruction"));
            }
            if (matches!(operation, PageAddress(_)) || asm::aarch64_page_spelling(spelling, text))
                && !asm::matches_aarch64_instruction(text, &record.syntax)
            {
                return Err(b.fail("A64 page relocation differs from the selected instruction"));
            }
            if (operation == BranchLink || spelling.eq_ignore_ascii_case("bl"))
                && !asm::matches_aarch64_instruction(text, &record.syntax)
            {
                return Err(b.fail("A64 BL differs from the selected instruction"));
            }
            // The condition is part of the typed operation and is absent
            // from the three register operands. Bind it to the source too.
            if matches!(operation, ConditionalSelect(_) | ConditionalSelectIncrement(_))
                && !asm::matches_aarch64_instruction(text, &record.syntax)
            {
                return Err(b.fail("A64 conditional select differs from the selected instruction"));
            }
            super::native_machine_lift_aarch64::lower_aarch64(operation,spelling,operands,b)
        }
        (Architecture::Rv64,Opcode::Riscv(operation))=>
            super::native_machine_lift_rv64::lower_rv64(operation,spelling,operands,b),
        _=>Err(b.fail("instruction opcode bank differs from selected canonical architecture")),
    }
}
