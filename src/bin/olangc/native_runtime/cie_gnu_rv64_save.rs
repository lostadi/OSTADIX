//! GNU's register-only CIE with three FDEs, two of which span aliases.
//! Keep the original ambiguity and strict errors. No FDE or rule authority.
use super::super::{encoded_pointer, section_names, Reader};
use super::*;
use anyhow::ensure;

#[derive(Debug, Serialize)]
pub(crate) struct Frame {
    pub(crate) extent: FunctionExtent,
    key: FdeKey,
    start_label: SymbolKey,
    end_label: SymbolKey,
    relocation_rows: Vec<usize>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Frames {
    pub(crate) entries: Vec<Frame>,
    pub(crate) strict: CheckedObjectFunctions,
    established_cfa_offset: Option<i64>,
    register_update: u64,
}

pub(crate) fn inspect(bytes: &[u8], expected: &ArtifactIdentity) -> Result<Frames> {
    let strict = inspect_elf64_le_rel(bytes)?;
    strict.check_object_pin_and_symbols(expected)?;
    let raw = strict.raw_object();
    ensure!(
        raw.machine == 243
            && raw.elf_flags == 5
            && bytes[7..16] == [0; 9]
            && bytes[24..40] == [0; 16]
            && bytes[54..58] == [0; 4],
        "expected System V RV64 RVC double-float object"
    );
    let [frame] = raw.sections.as_slice() else {
        bail!("expected one .eh_frame")
    };
    let [RawRecord::Cie(cie), fdes @ ..] = frame.records.as_slice() else {
        bail!("expected leading CIE")
    };
    ensure!(
        fdes.len() == 3
            && frame.relocations.len() == 9
            && (frame.flags, frame.alignment) == (2, 8)
            && frame.raw_bytes.len() == 80
            && frame.raw_bytes[..20] == gnu_rv64::FRAME[..20]
            && cie.fde_encoding == Some(0x1b)
            && cie.initial_rules.is_none()
            && cie.error.as_deref() == Some("CFA register update precedes an explicit CFA")
            && strict.require_initial_rules_decoded().is_err()
            && strict.require_all_defined_functions_matched().is_err(),
        "expected register-only CIE and three pending frame records"
    );
    let (_, sections) = checked_elf_sections(bytes)?;
    gnu_rv64::check_file_ranges(bytes, &sections)?;
    let names = section_names(bytes, &sections)?;
    let [table] = strict.symbol_tables() else {
        bail!("expected a single symbol table")
    };
    let sym = &sections[table.section_index];
    ensure!(
        (sym.kind, sym.flags, sym.alignment, sym.stride) == (2, 0, 8, 24)
            && names[table.section_index] == ".symtab"
            && sym.info > 0
            && sym.info.checked_add(6) == Some(table.symbols.len())
            && table.symbols[0].raw == [0; 24]
            && table.symbols[..sym.info]
                .iter()
                .all(|s| s.binding == 0 && s.other == 0 && matches!(s.kind, 0 | 3))
            && table.symbols[sym.info..]
                .iter()
                .all(|s| matches!(s.binding, 1 | 2) && s.other == 0)
            && strict.functions().len() == 5,
        "expected five visible functions and one unresolved symbol"
    );
    let section = &sections[frame.index];
    let section_index = frame.relocations[0].relocation_section;
    let rel = &sections[section_index];
    ensure!(
        (section.link, section.info, section.stride) == (0, 0, 0)
            && names[section_index] == ".rela.eh_frame"
            && (rel.kind, rel.flags, rel.alignment, rel.stride) == (4, 64, 8, 24)
            && rel.link == table.section_index
            && rel.info == frame.index
            && frame
                .relocations
                .iter()
                .all(|r| r.relocation_section == section_index
                    && r.symbol_table == table.section_index
                    && r.addend == Some(0))
            && sections.iter().enumerate().all(|(i, s)| i == section_index
                || !(s.info == frame.index
                    && (matches!(s.kind, 4 | 9 | 19) || s.flags & 0x40 != 0)
                    || matches!(
                        names[i].as_str(),
                        ".rel.eh_frame" | ".rela.eh_frame" | ".relr.eh_frame"
                    ))),
        "unexpected GNU RV64 frame relocation sections"
    );
    let syms: BTreeMap<_, _> = table.symbols.iter().map(|s| (s.key, s)).collect();
    let mut entries = Vec::new();
    for (i, row) in fdes.iter().enumerate() {
        let RawRecord::Fde(fde) = row else {
            bail!("expected FDE")
        };
        let at = 20 * (i + 1);
        let mut expected_fde = [0; 20];
        expected_fde[0] = 16;
        expected_fde[4] = u8::try_from(at + 4)?;
        ensure!(
            frame.raw_bytes[at..at + 20] == expected_fde
                && fde.range.section_offset == at
                && fde.cie_section_offset == Some(0)
                && fde.error.as_deref() == Some("FDE references an incomplete CIE"),
            "unexpected GNU FDE fields or instructions"
        );
        // Decode only the unresolved pcrel sdata4 and signed range fields.
        let mut reader = Reader::new(&frame.raw_bytes, at + 8, at + 16)?;
        let pc = encoded_pointer(&mut reader, &frame.raw_bytes, section, 0x1b)?;
        let range = encoded_pointer(&mut reader, &frame.raw_bytes, section, 0x0b)?;
        let (extent, rows) = encoded_extent(frame, &pc, Some(&range), &syms, &sections)?;
        let j = i * 3;
        let start = &frame.relocations[j];
        let end = &frame.relocations[j + 1];
        ensure!(
            rows == [j, j + 1, j + 2]
                && start.symbol_index == frame.relocations[j + 2].symbol_index,
            "expected ordered PCREL32/ADD32/SUB32 on the same start"
        );
        entries.push(Frame {
            extent,
            key: FdeKey {
                frame_section_index: frame.index,
                fde_section_offset: at,
            },
            start_label: gnu_rv64::label(start, &syms)?,
            end_label: gnu_rv64::label(end, &syms)?,
            relocation_rows: rows,
        });
    }
    Ok(Frames {
        entries,
        strict,
        established_cfa_offset: None,
        register_update: 2,
    })
}
