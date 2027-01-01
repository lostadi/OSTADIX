//! Compare a selected GNU RV64GC three-entry save unit with a held ET_REL.
//! References, alignment, CFI and control remain pending in the unit. Exact
//! object-relative observations grant no layout, provider or execution rights.
use super::exception_inventory::{
    cie_raw_decoder::{
        checked_elf_sections,
        fde_function::{gnu_rv64_save as frames, FunctionExtent, SymbolKey},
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
        ArtifactIdentity, MachineAbi, MachineBlock, MachineControl, OriginalSpan, Rv64Transfer,
        StateFeature, RV64_TRANSFER_FORMAT,
    },
    native_machine_unit as unit, Target,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[path = "rv64_save_words.rs"]
mod words;

#[derive(Debug, Serialize)]
pub(crate) struct GnuRv64SaveDiagnostic {
    schema: &'static str,
    inputs: ConsumedInputs,
    build_configuration: ArtifactIdentity,
    frontend_event: ArtifactIdentity,
    body_contracts: Vec<ArtifactIdentity>,
    code: ArtifactIdentity,
    frames: frames::Frames,
    symbols: Vec<SymbolBinding>,
    relocation_section: usize,
    relocations: Vec<Fixup>,
    instructions: Vec<words::Row>,
    structural_report: unit::UnitReport,
}

#[derive(Debug, Serialize)]
struct SymbolBinding {
    source: u64,
    object: SymbolKey,
    name: String,
    extent: Option<FunctionExtent>,
    definition: unit::SymbolDefinition,
}
#[derive(Debug, Serialize)]
struct Fixup {
    record: u64,
    section_offset: u64,
    kind: u32,
    symbol: SymbolKey,
    addend: i64,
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
        .context("section outside object")
}

struct Entry<'a> {
    label: u64,
    alignment: u64,
    code: Vec<&'a asm::ParsedRecord>,
    block: &'a MachineBlock,
}

fn symbol_name(symbol: &unit::UnitSymbol) -> Result<&str> {
    let unit::SymbolName::Named { value } = &symbol.name else {
        bail!("expected a named GNU symbol")
    };
    Ok(value)
}

fn entries(built: &ConstructedUnit) -> Result<Vec<Entry<'_>>> {
    use asm::{Directive as D, RiscvOpcode as R, Syntax as S};
    let d = &built.unit.declarations;
    let [section] = d.sections.as_slice() else {
        bail!("expected one GNU text section")
    };
    ensure!(
        built.unit.format == unit::GNU_TRANSFER_UNIT
            && built.unit.profile.abi == MachineAbi::RiscvLp64d
            && built.unit.profile.features == [StateFeature::UserRegisterBits]
            && section.name == ".text"
            && section.flags == b"ax"
            && section.kind == unit::SectionKind::ProgramBits
            && section.alignment == 4
            && section.byte_size.is_none()
            && d.initializers.is_empty()
            && d.relocations.is_empty()
            && d.alignments.len() == 3
            && d.alignments.iter().all(|a| a.section == section.id
                && a.boundary == 4
                && a.fill.is_none()
                && a.maximum_skip.is_none()
                && a.layout.is_none())
            && d.symbols.len() == 6
            && built.unit.bodies.len() == 3
            && built.report.unresolved_rv64_transfers.len() == 3,
        "expected a GNU LP64D three-entry transfer unit with unresolved layout"
    );
    let [file] = built.unit.source.files.as_slice() else {
        bail!("expected one configured source")
    };
    ensure!(
        file.identity == built.inputs.configured
            && built.parsed.records.iter().all(|r| r.required.origins
                == [OriginalSpan {
                    file: file.id,
                    span: r.required.span
                }]),
        "expected complete configured identity spans"
    );
    let mut records = built
        .parsed
        .records
        .iter()
        .filter(|r| !matches!(r.syntax, S::PreprocessorMarker { .. }))
        .peekable();
    let mut entries = Vec::new();
    for (i, body) in built.unit.bodies.iter().enumerate() {
        let [block] = body.contract.blocks.as_slice() else {
            bail!("expected one transfer block per body")
        };
        let prelude = records.by_ref().take(5).collect::<Vec<_>>();
        let [binding, align, kind, label, start] = prelude.as_slice() else {
            bail!("incomplete GNU entry")
        };
        let code =
            std::iter::from_fn(|| records.next_if(|r| matches!(r.syntax, S::Instruction { .. })))
                .collect::<Vec<_>>();
        let end = records.next().context("missing end directive")?;
        let size = records.next().context("missing size directive")?;
        let name = &body.contract.symbol;
        ensure!(
            body.contract.format == RV64_TRANSFER_FORMAT
                && matches!(&binding.syntax,S::Directive(D::Binding{kind:asm::Binding::Global,names}) if matches!(names.as_slice(),[n] if n==name))
                && matches!(&align.syntax,S::Directive(D::Alignment{kind:asm::AlignmentKind::Align,boundary,fill:None,maximum_skip:None}) if boundary.first==asm::ExprAtom::Integer(2)&&boundary.rest.is_empty())
                && matches!(&kind.syntax,S::Directive(D::SymbolType{name:n,kind:asm::SymbolType::Function}) if n==name)
                && matches!(&label.syntax,S::Label(asm::Label::Named(n)) if n==name)
                && block.source_label == Some(label.required.id)
                && matches!(
                    start.syntax,
                    S::Directive(D::Cfi(asm::Cfi::Start { simple: false }))
                )
                && matches!(end.syntax, S::Directive(D::Cfi(asm::Cfi::End)))
                && matches!(&size.syntax,S::Directive(D::Size{name:n,..}) if n==name)
                && code
                    .last()
                    .is_some_and(|r| r.required.id == block.terminator.source_item),
            "expected complete GNU entry with explicit CFI and size"
        );
        let sym = d
            .symbols
            .iter()
            .find(|s| s.id == body.symbol)
            .context("entry symbol absent")?;
        ensure!(
            symbol_name(sym)? == name
                && sym.definition
                    == unit::SymbolDefinition::Body {
                        body: body.id,
                        section: section.id
                    }
                && sym.binding == unit::SymbolBinding::Global
                && sym.kind == unit::SymbolKind::Function
                && sym.size
                    == unit::SymbolSize::Difference {
                        start: unit::SizeAnchor::Symbol { symbol: sym.id },
                        end: unit::SizeAnchor::CurrentLocation {
                            record: size.required.id,
                            section: section.id
                        },
                        addend: 0
                    },
            "changed source function or extent"
        );
        let opcodes = code
            .iter()
            .filter_map(|r| match r.syntax {
                S::Instruction {
                    opcode: asm::Opcode::Riscv(op),
                    ..
                } => Some(op),
                _ => None,
            })
            .collect::<Vec<_>>();
        ensure!(
            opcodes.len() == code.len()
                && match i {
                    0 => opcodes == [R::LoadImmediate, R::Jump],
                    1 => opcodes == [R::LoadImmediate],
                    _ => matches!(opcodes.as_slice(),[stores @ ..,R::Jump] if !stores.is_empty()
                &&stores.iter().all(|op|matches!(op,R::StoreDouble|R::StoreFloatDouble))),
                },
            "unexpected three-entry save shape"
        );
        entries.push(Entry {
            label: label.required.id,
            alignment: align.required.id,
            code,
            block,
        });
    }
    // A strong alias to the third function and a weak alias to the first.
    for (binding, body) in [(asm::Binding::Global, 2), (asm::Binding::Weak, 0)] {
        let bind = records.next().context("missing binding")?;
        let assignment = records.next().context("missing alias")?;
        let S::Directive(D::Assignment {
            name,
            value,
            equ: false,
        }) = &assignment.syntax
        else {
            bail!("expected direct alias")
        };
        ensure!(
            matches!(&bind.syntax,S::Directive(D::Binding{kind,names}) if *kind==binding&&matches!(names.as_slice(),[n] if n==name))
                && matches!(&value.first,asm::ExprAtom::Symbol(n) if n==&built.unit.bodies[body].contract.symbol)
                && value.rest.is_empty(),
            "expected GNU function alias and binding"
        );
    }
    ensure!(
        records.next().is_none(),
        "extra GNU declarations or instructions"
    );
    Ok(entries)
}

// Bind each symbol by name AND its independently selected role. Sharing
// an extent never authorizes treating an alias as its definition.
fn bind_symbols(
    built: &ConstructedUnit,
    frames: &frames::Frames,
    selected: SymbolKey,
) -> Result<Vec<SymbolBinding>> {
    let d = &built.unit.declarations;
    let table = &frames.strict.symbol_tables()[0];
    let mut external = BTreeMap::new();
    for row in table.symbols.iter().filter(|s| s.binding != 0) {
        let name = row.name_bytes.as_deref().context("missing name")?;
        ensure!(
            !name.is_empty() && external.insert(name, row).is_none(),
            "ambiguous ELF symbol"
        );
    }
    let mut bindings = vec![];
    for symbol in &d.symbols {
        let name = symbol_name(symbol)?;
        let row = external
            .remove(name.as_bytes())
            .context("no ELF symbol for GNU declaration")?;
        let binding = match symbol.binding {
            unit::SymbolBinding::Global => 1,
            unit::SymbolBinding::Weak => 2,
            _ => bail!("unexpected local binding"),
        };
        ensure!(
            symbol.visibility == unit::SymbolVisibility::Default
                && row.binding == binding
                && row.other == 0,
            "wrong visibility or binding for {name}"
        );
        let target = match symbol.definition {
            unit::SymbolDefinition::Undefined => {
                ensure!(
                    row.kind == 0
                        && row.section_index == 0
                        && row.value == 0
                        && row.size == 0
                        && binding == 1,
                    "expected external global NOTYPE tail target"
                );
                None
            }
            unit::SymbolDefinition::Body { .. } => Some(symbol.id),
            unit::SymbolDefinition::Alias { target, addend: 0 } => {
                ensure!(
                    target == built.unit.bodies[if binding == 1 { 2 } else { 0 }].symbol,
                    "wrong GNU alias target"
                );
                Some(target)
            }
            _ => bail!("unsupported GNU transfer definition"),
        };
        let extent = if let Some(id) = target {
            let pos = built
                .unit
                .bodies
                .iter()
                .position(|b| b.symbol == id)
                .context("missing function")?;
            let extent = frames.entries[pos].extent;
            ensure!(
                row.kind == 2
                    && usize::from(row.section_index) == extent.section_index
                    && (row.value, row.size) == (extent.start, extent.size),
                "GNU FDE and STT_FUNC extent differ for {name}"
            );
            Some(extent)
        } else {
            None
        };
        bindings.push(SymbolBinding {
            source: symbol.id,
            object: row.key,
            name: name.to_string(),
            extent,
            definition: symbol.definition,
        });
    }
    ensure!(
        external.is_empty()
            && bindings
                .iter()
                .any(|b| b.source == built.unit.bodies[0].symbol && b.object == selected),
        "missing selected first entry or unmatched external symbols"
    );
    Ok(bindings)
}

fn transfer_symbol<'a>(
    entry: &Entry<'_>,
    bindings: &'a [SymbolBinding],
) -> Result<&'a SymbolBinding> {
    let MachineControl::Rv64PendingTransfer {
        target: Rv64Transfer::NamedJump { symbol, name },
    } = &entry.block.terminator.control
    else {
        bail!("missing named jump")
    };
    bindings
        .iter()
        .find(|b| b.source == *symbol && b.name == *name)
        .context("jump symbol differs")
}

pub(crate) fn inspect_gnu_rv64_save(
    input: ConstructInput<'_>,
    object: &[u8],
    expected: &ArtifactIdentity,
    symbol: SymbolKey,
) -> Result<GnuRv64SaveDiagnostic> {
    ensure!(
        input.target == Target::Riscv64UnknownNone,
        "expected RV64 source"
    );
    let frames = frames::inspect(object, expected)?;
    let built = construct_configured_unit(input).map_err(|failure| {
        anyhow::anyhow!(
            "RV64 configured reconstruction failed: {:?}",
            failure.issues
        )
    })?;
    let entries = entries(&built)?;
    let symbols = bind_symbols(&built, &frames, symbol)?;
    let first = transfer_symbol(&entries[0], &symbols)?;
    let third = &built.unit.bodies[2];
    ensure!(
        first.definition
            == unit::SymbolDefinition::Alias {
                target: third.symbol,
                addend: 0
            },
        "first jump must reference the global alias"
    );
    let fallthrough = &entries[1].block.terminator;
    ensure!(
        matches!(&fallthrough.control,MachineControl::Rv64PendingTransfer{target:Rv64Transfer::Fallthrough{symbol,name,entry,alignment}}
        if *symbol==third.symbol&&*name==third.contract.symbol&&*entry==entries[2].label&&*alignment==entries[2].alignment),
        "fallthrough must retain the immediate next entry and its alignment"
    );
    let tail = transfer_symbol(&entries[2], &symbols)?;
    ensure!(
        tail.definition == unit::SymbolDefinition::Undefined
            && matches!(built.unit.declarations.external_obligations.as_slice(),[external] if external.symbol==tail.source&&external.uses==[
            unit::ExternalUse::Declaration,unit::ExternalUse::Instruction{record:entries[2].block.terminator.source_item,operand:0,atom:0}]),
        "missing unresolved external jump"
    );

    let (_, sections) = checked_elf_sections(object)?;
    let names = section_names(object, &sections)?;
    let index = frames.entries[0].extent.section_index;
    let code = &sections[index];
    ensure!(
        names[index] == ".text"
            && (
                code.kind,
                code.flags,
                code.alignment,
                code.stride,
                code.link,
                code.info
            ) == (1, 6, 4, 0, 0, 0)
            && sections.iter().enumerate().all(|(i, s)| i == index
                || (s.flags & 4 == 0
                    && names[i] != ".text"
                    && (s.size == 0 || s.flags & 2 == 0 || names[i] == ".eh_frame"))),
        "expected one four-byte aligned GNU text section without extra storage"
    );
    let mut fixups = sections.iter().enumerate().filter(|(i, s)| {
        (s.info == index && (matches!(s.kind, 4 | 9 | 19) || s.flags & 0x40 != 0))
            || matches!(
                names[*i].as_str(),
                ".rel.text" | ".rela.text" | ".relr.text"
            )
    });
    let (relocation_section, rel) = fixups.next().context("missing text relocations")?;
    ensure!(
        fixups.next().is_none()
            && names[relocation_section] == ".rela.text"
            && (rel.kind, rel.flags, rel.alignment, rel.stride) == (4, 64, 8, 24)
            && rel.info == index
            && rel.link == symbol.symbol_table,
        "expected one GNU .rela.text section"
    );
    let mut relocations = vec![];
    let mut instructions = vec![];
    let mut body_contracts = vec![];
    let raw = payload(object, code)?;
    let mut cursor = 0usize;
    for (i, entry) in entries.iter().enumerate() {
        let span = frames.entries[i].extent;
        // Each GNU .align 2 in the unlinked RVC object contributes a
        // C.NOP and an ALIGN(+2), outside both adjacent function extents.
        ensure!(
            span.section_index == index
                && raw.get(cursor..).is_some_and(|s| s.starts_with(&[1, 0]))
                && usize::try_from(span.start)? == cursor + 2,
            "missing or displaced GNU alignment"
        );
        relocations.push(Fixup {
            record: entry.alignment,
            section_offset: u64::try_from(cursor)?,
            kind: 43,
            symbol: SymbolKey {
                symbol_table: symbol.symbol_table,
                symbol_index: 0,
            },
            addend: 2,
        });
        let end = span
            .start
            .checked_add(span.size)
            .context("entry size overflow")?;
        let bytes = raw
            .get(cursor + 2..usize::try_from(end)?)
            .context("entry outside text")?;
        let jump = if i == 1 {
            None
        } else {
            let (binding, kind, width) = if i == 0 {
                (first, 45, 2u8)
            } else {
                (tail, 17, 4u8)
            };
            let offset = end
                .checked_sub(u64::from(width))
                .context("missing jump word")?;
            relocations.push(Fixup {
                record: entry.block.terminator.source_item,
                section_offset: offset,
                kind,
                symbol: binding.object,
                addend: 0,
            });
            Some((
                binding.name.as_str(),
                binding.extent.map_or(0, |e| e.start),
                width,
            ))
        };
        instructions.extend(words::compare(
            bytes,
            span.start,
            &entry.code,
            entry.block,
            jump,
        )?);
        body_contracts.push(pin(&serde_json::to_vec(&built.unit.bodies[i].contract)?));
        cursor = usize::try_from(end)?;
    }
    ensure!(
        raw.len().is_multiple_of(4) && matches!(raw.get(cursor..), Some([] | [0, 0])),
        "extra GNU text bytes"
    );
    let rela = payload(object, rel)?;
    ensure!(
        rela.len() == relocations.len() * 24,
        "wrong GNU text relocation count"
    );
    for (row, fixup) in rela.chunks_exact(24).zip(&relocations) {
        ensure!(
            row[..8] == fixup.section_offset.to_le_bytes()
                && row[8..12] == fixup.kind.to_le_bytes()
                && row[12..16] == fixup.symbol.symbol_index.to_le_bytes()
                && row[16..] == fixup.addend.to_le_bytes(),
            "GNU relocation mismatch at source record {}",
            fixup.record
        );
    }
    Ok(GnuRv64SaveDiagnostic {
        schema: "ocore-gnu-rv64-save-object-observation-v1",
        inputs: built.inputs,
        build_configuration: built.unit.source.build_configuration,
        frontend_event: built.unit.source.frontend_event,
        body_contracts,
        code: pin(raw),
        frames,
        symbols,
        relocation_section,
        relocations,
        instructions,
        structural_report: built.report,
    })
}

#[cfg(test)]
#[path = "rv64_save_object_tests.rs"]
mod tests;
