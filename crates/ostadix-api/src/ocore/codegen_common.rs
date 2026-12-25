//! What the O-core code generators write alike for every instruction set:
//! static data, and the lines around a function.

use super::assembly::{Assembly, Isa, Line, Note};
use super::ast::Abi;
use super::hir::*;
use super::{Diagnostic, Span, Target};

fn codegen_error<I: Isa>(message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        file: format!("<{}-codegen>", I::TARGET.architecture()),
        span: Span::default(),
        message: message.into(),
    }
}

/// Begin the definition of `symbol`: where it goes and what it is.
fn begin<I: Isa>(
    section: Line<I>,
    align: u64,
    global: bool,
    symbol: &str,
    kind: &'static str,
    out: &mut Assembly<I>,
) {
    let named = || symbol.to_string();
    out.push(section);
    out.push(Line::Align(align));
    out.push(Line::Note(if global {
        Note::Global(named())
    } else {
        Note::Local(named())
    }));
    out.push(Line::Note(Note::Type(named(), kind)));
    out.label(symbol);
}

pub(super) fn end<I: Isa>(symbol: &str, out: &mut Assembly<I>) {
    out.push(Line::Note(Note::Size(symbol.to_string())));
}

pub(super) fn begin_function<I: Isa>(function: &HirFunction, out: &mut Assembly<I>) {
    let name = match &function.attrs.link_section {
        Some(section) => section.clone(),
        None if out.wanted.function_sections => format!(".text.ocore_fn.{}", function.symbol),
        None => ".text".to_string(),
    };
    begin(
        code_section(name),
        function.attrs.align.unwrap_or(16),
        function.attrs.export || function.public,
        &function.symbol,
        "@function",
        out,
    );
}

pub(super) fn code_section<I: Isa>(name: impl Into<String>) -> Line<I> {
    Line::Section {
        name: name.into(),
        flags: Some("ax"),
        kind: ",@progbits",
    }
}

/// Tells GNU ld that this code does not need an executable stack.
pub(super) fn stack_note<I: Isa>() -> Line<I> {
    Line::Section {
        name: ".note.GNU-stack".to_string(),
        flags: Some(""),
        kind: ",@progbits",
    }
}

pub(super) fn emit_statics<I: Isa>(
    hir: &HirProgram,
    out: &mut Assembly<I>,
) -> Result<(), Diagnostic> {
    for static_ in &hir.statics {
        let layout = hir
            .types
            .checked_layout(static_.ty)
            .map_err(codegen_error::<I>)?;
        let (section, flags) = if static_.mutable {
            (".data", "aw")
        } else {
            (".rodata", "a")
        };
        let (name, flags) = match &static_.attrs.link_section {
            // An explicit section is part of the source's placement contract.
            Some(section) => (section.clone(), None),
            None if out.wanted.data_sections => (
                format!("{section}.ocore_static.{}", static_.symbol),
                Some(flags),
            ),
            None => (section.to_string(), None),
        };
        begin(
            Line::Section {
                name,
                flags,
                kind: "",
            },
            static_.attrs.align.unwrap_or(1).max(layout.align),
            static_.attrs.export || static_.public,
            &static_.symbol,
            "@object",
            out,
        );
        emit_const(hir, static_.ty, &static_.init, out)?;
        end(&static_.symbol, out);
    }
    Ok(())
}

/// Zeros between two offsets, if there is anything between them.
fn emit_gap<I: Isa>(from: u64, to: u64, out: &mut Assembly<I>) {
    if to > from {
        out.push(Line::Zero(to - from));
    }
}

fn emit_const<I: Isa>(
    hir: &HirProgram,
    ty: TypeId,
    value: &HirConstValue,
    out: &mut Assembly<I>,
) -> Result<(), Diagnostic> {
    match (value, &hir.types.types[ty]) {
        (HirConstValue::Function(id), Type::Function { abi, .. }) => {
            let foreign = matches!(abi, Abi::SysV64 | Abi::Interrupt);
            let unsupported = match I::TARGET {
                Target::X86_64UnknownNone => None,
                Target::Aarch64UnknownNone => Some("AArch64"),
                Target::Riscv64UnknownNone => Some("RISC-V"),
            };
            if let Some(name) = unsupported.filter(|_| foreign) {
                return Err(codegen_error::<I>(format!(
                    "function-pointer constant uses an unsupported {name} ABI"
                )));
            }
            let target = hir
                .functions
                .get(*id)
                .ok_or_else(|| codegen_error::<I>("invalid function-pointer constant"))?;
            out.push(Line::Address(target.symbol.clone()));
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
            out.push(if bytes.is_empty() {
                Line::Zero(0)
            } else {
                Line::Bytes(bytes.clone())
            });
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
                emit_gap(cursor, field.offset, out);
                emit_const(hir, field.ty, value, out)?;
                cursor = field.offset + hir.types.layout(field.ty).size;
            }
            emit_gap(cursor, def.layout.size, out);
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
            emit_gap(def.tag_size, def.payload_offset, out);
            let mut cursor = 0u64;
            for (ty, value) in def.variants[*variant].payload.iter().zip(payload) {
                let layout = hir.types.layout(*ty);
                let next = align_up(cursor, layout.align);
                emit_gap(cursor, next, out);
                emit_const(hir, *ty, value, out)?;
                cursor = next + layout.size;
            }
            emit_gap(def.payload_offset + cursor, def.layout.size, out);
        }
        (HirConstValue::Zero, _) => out.push(Line::Zero(hir.types.layout(ty).size)),
        _ => {
            return Err(codegen_error::<I>(
                "constant/type mismatch during data emission",
            ))
        }
    }
    Ok(())
}

fn emit_integer<I: Isa>(size: u64, value: u64, out: &mut Assembly<I>) -> Result<(), Diagnostic> {
    if !matches!(size, 1 | 2 | 4 | 8) {
        return Err(codegen_error::<I>(format!(
            "cannot emit {size}-byte scalar"
        )));
    }
    out.integer(size as u8, value & u64::MAX >> (64 - 8 * size));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{codegen, codegen_aarch64, codegen_riscv64, mir, parser, typeck};
    use super::*;

    #[test]
    fn an_attribute_can_only_increase_the_alignment_of_a_static() {
        let source = "module m; @align(64) struct T { a: u8 }
            @no_mangle static A: T = T { a: 1 };
            @align(32) @no_mangle static B: T = T { a: 1 };
            @align(256) @no_mangle static C: T = T { a: 1 };
            @align(8) @no_mangle static D: u16 = 1;";
        let ast = parser::parse("m.oc", source).unwrap();
        let hir = typeck::check(&[("m.oc".into(), ast)]).unwrap();
        let text = codegen::emit_assembly(&hir, &mir::lower(&hir).unwrap()).unwrap();
        for (name, align) in [("A", 64), ("B", 64), ("C", 256), ("D", 8)] {
            let begin = format!(".balign {align}\n.local {name}\n");
            assert!(text.contains(&begin), "{name}: {text}");
        }
    }

    /// A payload in a static has no syntax in a source, but a MIR document can
    /// have one.
    #[test]
    fn a_definition_says_what_it_is_and_keeps_its_padding() {
        let source = "module m; enum E { none, some(u8, u32, u16) }
            @no_mangle static S: E = E::none;
            @no_mangle pub fn f() -> void {}";
        let ast = parser::parse("m.oc", source).unwrap();
        let mut hir = typeck::check(&[("m.oc".into(), ast)]).unwrap();
        let payload = [7, 8, 9].map(HirConstValue::Integer).to_vec();
        hir.statics[0].init = HirConstValue::Enum(0, 1, payload);
        let mir = mir::lower(&hir).unwrap();
        for (text, half, word) in [
            (codegen::emit_assembly(&hir, &mir), ".word", ".long"),
            (
                codegen_aarch64::emit_assembly(&hir, &mir),
                ".hword",
                ".word",
            ),
            (
                codegen_riscv64::emit_assembly(&hir, &mir),
                ".2byte",
                ".4byte",
            ),
        ] {
            let text = text.unwrap();
            let from = text.find(".section .rodata").unwrap();
            let (data, code) = text[from..].split_once(".section .text,").unwrap();
            assert_eq!(
                data,
                format!(
                    ".section .rodata\n.balign 4\n.local S\n.type S, @object\nS:\n.byte 1\n.zero 3\n\
                     .byte 7\n.zero 3\n{word} 8\n{half} 9\n.zero 2\n.size S, .-S\n"
                )
            );
            let begin = "\"ax\",@progbits\n.balign 16\n.globl f\n.type f, @function\nf:\n";
            assert!(code.starts_with(begin), "{text}");
            assert!(code.contains("\n.size f, .-f\n"), "{text}");
        }
    }
}
