//! Optional comparison of one complete, independently selected RV64 GNU
//! configured assembly unit with one relocatable object. This does not link
//! the object, run it, authenticate a producer or admit a continuation.
pub(crate) use super::exception_inventory::cie_raw_decoder::fde_function::SymbolKey;
use super::exception_inventory::{
    cie_raw_decoder::{
        checked_elf_sections,
        fde_function::{inspect_gnu_rv64_elf64_le_rel, FunctionExtent, GnuRv64CieDiagnostic},
    },
    section_names,
};
use anyhow::{bail, ensure, Context, Result};
use o_lang::ocore::{
    native_machine_asm_reader as asm,
    native_machine_asm_unit::{
        construct_configured_unit, ConstructInput, ConstructedUnit, ConsumedInputs,
    },
    native_machine_ir::{
        ArtifactIdentity, MachineBlock, OriginalSpan, StateFeature, RV64_RESTORE_FORMAT,
    },
    native_machine_unit as unit, Target,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[path = "rv64_restore_words.rs"]
mod words;

#[derive(Debug, Serialize)]
pub(crate) struct GnuRv64RestoreDiagnostic {
    schema: &'static str,
    inputs: ConsumedInputs,
    build_configuration: ArtifactIdentity,
    frontend_event: ArtifactIdentity,
    body_contract: ArtifactIdentity,
    code: ArtifactIdentity,
    frame: GnuRv64CieDiagnostic,
    alignment: Alignment,
    instructions: Vec<words::Row>,
    structural_report: unit::UnitReport,
}

#[derive(Debug, Serialize)]
struct Alignment {
    source_item: u64,
    relocation_section: usize,
    riscv_align_addend: i64,
    trailing_zero_bytes: usize,
}

fn pin(bytes: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        sha256: hex::encode(Sha256::digest(bytes)),
        bytes: bytes.len() as u64,
    }
}

fn payload<'a>(bytes: &'a [u8], section: &super::Section) -> Result<&'a [u8]> {
    let end = section
        .offset
        .checked_add(section.size)
        .context("section overflow")?;
    bytes
        .get(usize::try_from(section.offset)?..usize::try_from(end)?)
        .context("section outside ELF")
}

// The selected CIE diagnostic has already checked disjoint ELF file ranges,
// symbol table geometry, the exact STT_FUNC extent and the FDE relocation group.
// GNU emits one R_RISCV_ALIGN on the leading C.NOP, never on the body itself.
fn text(
    bytes: &[u8],
    symbol: SymbolKey,
    extent: FunctionExtent,
    source_item: u64,
) -> Result<(&[u8], Alignment)> {
    let (_, sections) = checked_elf_sections(bytes)?;
    let names = section_names(bytes, &sections)?;
    let code = &sections[extent.section_index];
    ensure!(
        code.alignment == 4
            && code.stride == 0
            && code.link == 0
            && code.info == 0
            && sections.iter().enumerate().all(
                |(i, s)| i == extent.section_index || (s.flags & 4 == 0 && names[i] != ".text")
            ),
        "expected one four-byte-aligned GNU text section"
    );
    let mut fixups = sections.iter().enumerate().filter(|(i, s)| {
        ((matches!(s.kind, 4 | 9 | 19) || s.flags & 0x40 != 0) && s.info == extent.section_index)
            || matches!(
                names[*i].as_str(),
                ".rel.text" | ".rela.text" | ".relr.text"
            )
    });
    let (index, rel) = fixups.next().context("missing R_RISCV_ALIGN")?;
    ensure!(
        fixups.next().is_none()
            && names[index] == ".rela.text"
            && (rel.kind, rel.flags, rel.alignment, rel.stride) == (4, 64, 8, 24)
            && rel.info == extent.section_index
            && rel.link == symbol.symbol_table,
        "expected a single GNU .rela.text section"
    );
    let data = payload(bytes, rel)?;
    ensure!(
        data.len() == 24
            && data[..8] == [0; 8]
            && data[8..16] == 43u64.to_le_bytes()
            && data[16..] == 2i64.to_le_bytes(),
        "expected only zero-offset R_RISCV_ALIGN on STN_UNDEF with addend 2"
    );
    let raw = payload(bytes, code)?;
    let end = usize::try_from(
        extent
            .start
            .checked_add(extent.size)
            .context("function extent overflow")?,
    )?;
    ensure!(
        extent.start == 2
            && raw.starts_with(&[1, 0])
            && raw.len().is_multiple_of(4)
            && matches!(raw.get(end..), Some([] | [0, 0])),
        "unmatched GNU text prefix or suffix"
    );
    Ok((
        &raw[2..end],
        Alignment {
            source_item,
            relocation_section: index,
            riscv_align_addend: 2,
            trailing_zero_bytes: raw.len() - end,
        },
    ))
}

fn single_body<'a>(
    built: &'a ConstructedUnit,
    name: &[u8],
) -> Result<(&'a MachineBlock, &'a [asm::ParsedRecord], u64)> {
    use asm::{Directive as D, Syntax as S};
    let decl = &built.unit.declarations;
    let ([body], [section], [symbol], [alignment], [pending]) = (
        built.unit.bodies.as_slice(),
        decl.sections.as_slice(),
        decl.symbols.as_slice(),
        decl.alignments.as_slice(),
        built.report.unresolved_rv64_continuations.as_slice(),
    ) else {
        bail!("expected one body, section, symbol, alignment and unresolved continuation")
    };
    let [block] = body.contract.blocks.as_slice() else {
        bail!("expected one restore block")
    };
    ensure!(
        built.unit.format == unit::GNU_ELF_UNIT_FORMAT
            && body.contract.format == RV64_RESTORE_FORMAT
            && built.unit.profile.features == [StateFeature::UserRegisterBits]
            && built.unit.profile.abi == o_lang::ocore::native_machine_ir::MachineAbi::RiscvLp64d
            && pending.body == body.id
            && body.symbol == symbol.id
            && body.contract.symbol.as_bytes() == name
            && symbol.binding == unit::SymbolBinding::Global
            && symbol.visibility == unit::SymbolVisibility::Default
            && symbol.kind == unit::SymbolKind::Function
            && matches!(symbol.definition,unit::SymbolDefinition::Body{section:id, body:b} if id==section.id && b==body.id)
            && section.name == ".text"
            && section.flags == b"ax"
            && section.kind == unit::SectionKind::ProgramBits
            && section.alignment == 4
            && section.byte_size.is_none()
            && alignment.section == section.id
            && alignment.boundary == 4
            && alignment.fill.is_none()
            && alignment.maximum_skip.is_none()
            && alignment.layout.is_none()
            && decl.relocations.is_empty()
            && decl.external_obligations.is_empty()
            && decl.initializers.is_empty(),
        "expected a sole GNU LP64D V10 definition with unresolved alignment"
    );
    let [file] = built.unit.source.files.as_slice() else {
        bail!("expected one configured identity origin")
    };
    let records = &built.parsed.records;
    ensure!(
        file.identity == built.inputs.configured
            && records.iter().all(|r| r.required.origins
                == [OriginalSpan {
                    file: file.id,
                    span: r.required.span
                }]),
        "expected complete configured identity spans"
    );
    let first = records
        .iter()
        .take_while(|r| matches!(r.syntax, S::PreprocessorMarker { .. }))
        .count();
    let [bind, align, ty, label, start, code @ .., end, size] = &records[first..] else {
        bail!("expected one delimited GNU definition")
    };
    ensure!(
        matches!(
            bind.syntax,
            S::Directive(D::Binding {
                kind: asm::Binding::Global,
                ..
            })
        ) && matches!(
            align.syntax,
            S::Directive(D::Alignment {
                kind: asm::AlignmentKind::Align,
                ..
            })
        ) && matches!(
            ty.syntax,
            S::Directive(D::SymbolType {
                kind: asm::SymbolType::Function,
                ..
            })
        ) && matches!(&label.syntax,S::Label(asm::Label::Named(n)) if n.as_bytes()==name)
            && block.source_label == Some(label.required.id)
            && matches!(
                start.syntax,
                S::Directive(D::Cfi(asm::Cfi::Start { simple: false }))
            )
            && matches!(end.syntax, S::Directive(D::Cfi(asm::Cfi::End)))
            && matches!(size.syntax, S::Directive(D::Size { .. }))
            && symbol.size
                == unit::SymbolSize::Difference {
                    start: unit::SizeAnchor::Symbol { symbol: symbol.id },
                    end: unit::SizeAnchor::CurrentLocation {
                        record: size.required.id,
                        section: section.id
                    },
                    addend: 0
                },
        "expected global definition with .align, exact CFI boundaries and relative .size"
    );
    Ok((block, code, align.required.id))
}

/// Reconstruct all operations from the caller's original held floors. No
/// caller-supplied parsed records, lowered MIR or disassembly can be substituted.
pub(crate) fn inspect_gnu_rv64_restore(
    input: ConstructInput<'_>,
    object: &[u8],
    expected: &ArtifactIdentity,
    symbol: SymbolKey,
) -> Result<GnuRv64RestoreDiagnostic> {
    ensure!(
        input.target == Target::Riscv64UnknownNone,
        "expected RV64 source"
    );
    let frame = inspect_gnu_rv64_elf64_le_rel(object, expected, symbol)?;
    let built = construct_configured_unit(input).map_err(|failure| {
        anyhow::anyhow!(
            "RV64 configured reconstruction failed: {:?}",
            failure.issues
        )
    })?;
    let (name, extent) = frame.function();
    let (block, records, align) = single_body(&built, name)?;
    let (bytes, alignment) = text(object, symbol, extent, align)?;
    let instructions = words::compare(bytes, extent.start, records, block)?;
    Ok(GnuRv64RestoreDiagnostic {
        schema: "ocore-gnu-rv64-restore-object-observation-v1",
        inputs: built.inputs,
        build_configuration: built.unit.source.build_configuration,
        frontend_event: built.unit.source.frontend_event,
        body_contract: pin(&serde_json::to_vec(&built.unit.bodies[0].contract)?),
        code: pin(bytes),
        frame,
        alignment,
        instructions,
        structural_report: built.report,
    })
}

#[cfg(test)]
#[path = "rv64_restore_object_tests.rs"]
mod tests;
