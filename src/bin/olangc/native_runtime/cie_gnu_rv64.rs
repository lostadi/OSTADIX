//! Opt-in ELF observation for one GNU RV64 RVC/double-float frame shape.
//! DW_CFA_def_cfa_register r2 is present without a preceding DW_CFA_def_cfa.
//! A tool may print sp+0 here. No offset has been established by these bytes.
use super::super::{encoded_pointer, section_names, Reader};
use super::*;
use anyhow::ensure;

/// No deserializer, FDE selection method, initial rule set or source authority.
/// Retain the strict raw record errors alongside the independently read fields.
#[derive(Debug, Serialize)]
pub(crate) struct GnuRv64CieDiagnostic {
    schema: &'static str,
    symbol: SymbolKey,
    function_name: Vec<u8>,
    extent: FunctionExtent,
    fde: FdeKey,
    register_update: u64,
    established_cfa_offset: Option<i64>,
    initial_location: EncodedPointer,
    address_range: EncodedPointer,
    start_label: SymbolKey,
    end_label: SymbolKey,
    strict: RawCieObject,
    final_linked_addresses_verified: bool,
    source_function_identity_verified: bool,
}

impl GnuRv64CieDiagnostic {
    /// Object-relative identity only. No CFI or source authority is returned.
    pub(crate) fn function(&self) -> (&[u8], FunctionExtent) {
        (&self.function_name, self.extent)
    }
}

// One CIE v3, zR, code +1, data -4, ra, pcrel|sdata4, register update, NOP.
// One FDE referring to it, zero address/range fields, empty augmentation,
// three NOPs. No terminator, trailing program or implicit padding.
pub(super) const FRAME: &[u8; 40] = b"\x10\0\0\0\0\0\0\0\x03zR\0\x01\x7c\x01\x01\x1b\x0d\x02\0\
    \x10\0\0\0\x18\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

pub(super) fn label(
    row: &RawRelocation,
    symbols: &BTreeMap<SymbolKey, &SymbolRow>,
) -> Result<SymbolKey> {
    let key = SymbolKey {
        symbol_table: row.symbol_table,
        symbol_index: row.symbol_index,
    };
    let label = symbols.get(&key).context("RV64 FDE label absent")?;
    ensure!(
        (label.binding, label.kind, label.other, label.size) == (0, 0, 0, 0),
        "RV64 FDE needs local NOTYPE boundaries"
    );
    Ok(key)
}

// Only accept disjoint section data before the section table. Offsets are
// relative to sections of this relocatable object, never to a load address.
pub(super) fn check_file_ranges(bytes: &[u8], sections: &[Section]) -> Result<()> {
    let headers = u64::from_le_bytes(field(bytes, 40)?);
    ensure!(
        field::<64>(bytes, usize::try_from(headers)?)? == [0; 64],
        "GNU RV64 section zero must be null"
    );
    let mut ranges = Vec::new();
    for (i, s) in sections.iter().enumerate() {
        // checked_elf_sections already bounded all of these header offsets.
        let address = usize::try_from(headers)? + i * 64 + 16;
        ensure!(
            field::<8>(bytes, address)? == [0; 8],
            "assigned section address"
        );
        if s.size == 0 || s.kind == 8 {
            continue;
        }
        let end = s
            .offset
            .checked_add(s.size)
            .context("section extent overflow")?;
        ensure!(
            s.offset >= 64 && s.offset.is_multiple_of(s.alignment.max(1)) && end <= headers,
            "invalid GNU RV64 section file range"
        );
        ranges.push((s.offset, end));
    }
    ranges.sort_unstable();
    ensure!(
        ranges.windows(2).all(|pair| pair[0].1 <= pair[1].0),
        "overlapping GNU RV64 sections"
    );
    Ok(())
}

/// The object pin and symbol key must be held before this call. They establish
/// consistency only. There is no fallback from the strict decoding path.
pub(crate) fn inspect_gnu_rv64_elf64_le_rel(
    bytes: &[u8],
    expected: &ArtifactIdentity,
    symbol: SymbolKey,
) -> Result<GnuRv64CieDiagnostic> {
    let checked = inspect_elf64_le_rel(bytes)?;
    checked.check_object_pin_and_symbols(expected)?;
    let raw = checked.raw_object();
    ensure!(
        raw.machine == 243
            && raw.elf_flags == 5
            && bytes[7..16] == [0; 9]
            && bytes[24..40] == [0; 16]
            && bytes[54..58] == [0; 4],
        "GNU observation needs a System V RV64 RVC/double-float object"
    );
    let [frame] = raw.sections.as_slice() else {
        bail!("GNU observation needs one .eh_frame");
    };
    let [RawRecord::Cie(cie), RawRecord::Fde(fde)] = frame.records.as_slice() else {
        bail!("GNU observation needs one CIE followed by one FDE");
    };
    ensure!(
        frame.raw_bytes == FRAME
            && (frame.flags, frame.alignment) == (2, 8)
            && cie.fde_encoding == Some(0x1b)
            && cie.initial_rules.is_none()
            && cie.error.as_deref() == Some("CFA register update precedes an explicit CFA")
            && fde.cie_section_offset == Some(0)
            && fde.error.as_deref() == Some("FDE references an incomplete CIE"),
        "expected the exact GNU RV64 register-only initial program and unresolved FDE"
    );
    let [table] = checked.symbol_tables() else {
        bail!("GNU observation needs a single symbol table");
    };
    let [function] = checked.functions() else {
        bail!("GNU observation needs one unambiguous STT_FUNC");
    };
    ensure!(function.symbol == symbol, "held function identity differs");
    let extent = function.extent.context("missing checked function extent")?;
    let symbols: BTreeMap<_, _> = table.symbols.iter().map(|s| (s.key, s)).collect();
    let selected = symbols.get(&symbol).context("missing held function")?;
    let name = selected
        .name_bytes
        .as_deref()
        .context("missing function name")?;
    ensure!(
        !name.is_empty()
            && selected.binding == 1
            && selected.other == 0
            && extent.start.is_multiple_of(2)
            && extent.size.is_multiple_of(2),
        "expected a named RV64 global function with a halfword-aligned extent"
    );
    let [pc, add, sub] = frame.relocations.as_slice() else {
        bail!("expected exactly three GNU RV64 frame relocations");
    };
    ensure!(
        pc.relocation_section == add.relocation_section
            && pc.symbol_index == sub.symbol_index
            && frame.relocations.iter().all(|r| r.addend == Some(0)),
        "GNU RV64 frame needs a single zero-addend group with identical start labels"
    );
    let (_, sections) = checked_elf_sections(bytes)?;
    check_file_ranges(bytes, &sections)?;
    let names = section_names(bytes, &sections)?;
    // The strict decoder inventories REL and RELA entries. Also reject an
    // empty, packed or unknown second fixup section targeting these bytes.
    ensure!(
        sections.iter().enumerate().all(|(i, s)| {
            let targeted =
                (matches!(s.kind, 4 | 9 | 19) || s.flags & 0x40 != 0) && s.info == frame.index;
            let named = matches!(
                names[i].as_str(),
                ".rel.eh_frame" | ".rela.eh_frame" | ".relr.eh_frame"
            );
            i == pc.relocation_section || !(targeted || named)
        }),
        "unexpected additional GNU RV64 frame fixup section"
    );
    let code = &sections[extent.section_index];
    let rel = &sections[pc.relocation_section];
    let sym = &sections[table.section_index];
    ensure!(
        names[extent.section_index] == ".text"
            && code.flags == 6
            && code.alignment >= 2
            && names[pc.relocation_section] == ".rela.eh_frame"
            && (rel.kind, rel.flags, rel.alignment) == (4, 64, 8)
            && (sym.kind, sym.flags, sym.alignment) == (2, 0, 8)
            && sym.info == usize::try_from(symbol.symbol_index)?
            && sym.info > 0
            && sym.info.checked_add(1) == Some(table.symbols.len())
            && table.symbols[0].raw == [0; 24]
            && table.symbols[..sym.info]
                .iter()
                .all(|s| s.binding == 0 && matches!(s.kind, 0 | 3)),
        "GNU RV64 section or symbol table profile differs"
    );
    // Decode ONLY the address fields, never retry a failed CIE as a valid one.
    // Offset 28 is the first byte after the checked CIE and FDE length/id.
    let data = &frame.raw_bytes;
    let section = &sections[frame.index];
    ensure!(
        (section.link, section.info, section.stride) == (0, 0, 0),
        "unexpected GNU RV64 .eh_frame link, info or entry size"
    );
    let mut reader = Reader::new(data, 28, 36)?;
    let initial_location = encoded_pointer(&mut reader, data, section, 0x1b)?;
    let address_range = encoded_pointer(&mut reader, data, section, 0x0b)?;
    let (span, rows) = encoded_extent(
        frame,
        &initial_location,
        Some(&address_range),
        &symbols,
        &sections,
    )?;
    ensure!(
        span == extent && rows == [0, 1, 2],
        "ordered PCREL/ADD32/SUB32 does not match the whole selected function"
    );
    Ok(GnuRv64CieDiagnostic {
        schema: "ocore-gnu-rv64-rel-cie-observation-v1",
        symbol,
        function_name: name.to_vec(),
        extent,
        fde: FdeKey {
            frame_section_index: frame.index,
            fde_section_offset: fde.range.section_offset,
        },
        register_update: 2,
        established_cfa_offset: None,
        initial_location,
        address_range,
        start_label: label(pc, &symbols)?,
        end_label: label(add, &symbols)?,
        strict: checked.raw_object,
        final_linked_addresses_verified: false,
        source_function_identity_verified: false,
    })
}
