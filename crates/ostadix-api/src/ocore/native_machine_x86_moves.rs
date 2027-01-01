// Whole-source conditions for a frameless, forward x86 string transfer.
// Called after exact source re-lifting and before any report is returned.
use super::{asm, require, string_move, unit, Check, PhysicalRegister, X86Gpr};
use asm::{Label, Opcode, Syntax, X86Opcode};
use unit::{SymbolBinding, SymbolDefinition, SymbolKind, SymbolSize, SymbolVisibility};

// Decoding declarations fixes the implicit section, name, visibility,
// definition record and offset. The second name is a unit-owned definition
// at the same location, never an assignment or a second function body.
pub(super) fn check(
    parsed: &asm::ParsedAssembly,
    floor: &unit::SelectedUnitInventory,
) -> Check<Vec<unit::X86StringMoveSite>> {
    let [body] = floor.bodies.as_slice() else {
        return Err("string moves require one selected body".into());
    };
    let symbols = &floor.required.symbols;
    let entry = symbols
        .iter()
        .find(|s| s.id == body.symbol)
        .ok_or("missing string move entry")?;
    let SymbolDefinition::Body {
        section,
        body: owner,
    } = entry.definition
    else {
        return Err("string move entry has no function definition".into());
    };
    require(
        owner == body.id
            && entry.binding == SymbolBinding::Global
            && entry.kind == SymbolKind::Function
            && entry.visibility == SymbolVisibility::Default
            && entry.size == SymbolSize::Unspecified
            && floor.required.sections.len() == 1,
        "expected a single global function in GNU ELF text",
    )?;

    let pos = parsed
        .records
        .iter()
        .position(|r| matches!(r.syntax, Syntax::Label(_)))
        .ok_or("missing string move entry label")?;
    let (header, records) = parsed.records.split_at(pos);
    require(
        header.iter().all(|r| {
            matches!(
                r.syntax,
                Syntax::Directive(
                    asm::Directive::Binding { .. } | asm::Directive::SymbolType { .. }
                )
            )
        }),
        "only symbol declarations may precede a string move entry",
    )?;
    let Some((first, mut code)) = records.split_first() else {
        return Err("missing string move body".into());
    };
    require(
        matches!(&first.syntax, Syntax::Label(Label::Named(name))
        if entry.name == unit::SymbolName::Named { value: name.clone() }),
        "string move body must begin at its function label",
    )?;
    if symbols.len() == 2 {
        let second = symbols
            .iter()
            .find(|s| s.id != entry.id)
            .ok_or("missing secondary entry")?;
        let Some((alias, rest)) = code.split_first() else {
            return Err("missing secondary label".into());
        };
        require(
            matches!(&alias.syntax, Syntax::Label(Label::Named(name))
                if second.name == unit::SymbolName::Named { value: name.clone() })
                && second.binding == SymbolBinding::Global
                && second.visibility == SymbolVisibility::Hidden
                && second.kind == SymbolKind::NoType
                && second.size == SymbolSize::Unspecified
                && second.definition == SymbolDefinition::InSection { section, offset: 0 },
            "secondary entry must be an adjacent hidden global text label",
        )?;
        code = rest;
    } else {
        require(symbols.len() == 1, "unexpected string move symbols")?;
    }
    require(
        std::iter::once(first)
            .chain(code)
            .map(|r| r.required.id)
            .eq(body.record_ids.iter().copied()),
        "string move record gap or changed order",
    )?;

    let mut moves = Vec::new();
    let mut prefix = None;
    for record in code {
        let operation = match &record.syntax {
            Syntax::Label(Label::Numeric(_)) if prefix.is_none() => continue,
            Syntax::Instruction {
                opcode: Opcode::X86 { operation, .. },
                operands,
            } if operands.iter().all(|operand| match operand {
                asm::Operand::Register(view) => {
                    view.register != PhysicalRegister::X86Gpr { name: X86Gpr::Rsp }
                }
                asm::Operand::Immediate(_) => true,
                asm::Operand::Expression(expr) => {
                    matches!(operation, X86Opcode::ConditionalJump(_) | X86Opcode::Jump)
                        && matches!(expr.first, asm::ExprAtom::NumericLabel { .. })
                        && expr.rest.is_empty()
                }
                _ => false,
            }) =>
            {
                operation
            }
            _ => return Err("unsupported string move record or operand".into()),
        };
        if prefix.is_some() != (*operation == X86Opcode::MoveStringQword) {
            return Err("REP and MOVSQ must be adjacent".into());
        }
        if *operation == X86Opcode::RepeatPrefix {
            prefix = Some(&record.required);
        } else if string_move(&record.syntax) {
            moves.push(unit::X86StringMoveSite {
                body: body.id,
                record: record.required.id,
                span: record.required.span,
                prefix: prefix.map(|r| r.id),
                prefix_span: prefix.map(|r| r.span),
                element_bytes: if prefix.is_some() { 8 } else { 1 },
                requires_df_clear: true,
                requires_memory_and_fault_delivery: true,
            });
            prefix = None;
        } else if matches!(operation, X86Opcode::Push | X86Opcode::Pop) {
            return Err("string move profile has no stack scratch".into());
        }
    }
    require(
        prefix.is_none() && !moves.is_empty(),
        "empty or truncated string move profile",
    )?;
    Ok(moves)
}
