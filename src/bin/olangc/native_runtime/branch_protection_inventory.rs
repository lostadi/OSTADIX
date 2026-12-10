//! Bind AArch64 feature notes and actual landing instructions to verified IR.
//! Exact object reproduction remains mandatory; these independent checks expose
//! the instruction/CFI contract without claiming external provider qualification.
use super::*;
use o_lang::ocore::{native_branch_protection, native_map::NativeAssemblySiteKind};

#[path = "aarch64_branch_cfi.rs"]
mod aarch64_branch_cfi;

fn data<'a>(bytes: &'a [u8], section: &Section) -> Result<&'a [u8]> {
    let start = usize::try_from(section.offset)?;
    let end = start
        .checked_add(usize::try_from(section.size)?)
        .context("branch section overflow")?;
    bytes.get(start..end).context("truncated branch section")
}

fn word(bytes: &[u8], sections: &[Section], section: usize, offset: u64) -> Result<u32> {
    let data = data(
        bytes,
        sections
            .get(section)
            .context("branch symbol section missing")?,
    )?;
    let start = usize::try_from(offset)?;
    let end = start
        .checked_add(4)
        .context("branch instruction overflow")?;
    Ok(u32::from_le_bytes(
        data.get(start..end)
            .context("truncated branch instruction")?
            .try_into()?,
    ))
}

pub(super) fn frame(
    cie: &[u8],
    fde: &[u8],
    code: &[u8],
    module: &NativeModule,
    function: &str,
) -> Result<Value> {
    let attributes = native_branch_protection::attributes(module, function);
    let evidence = aarch64_branch_cfi::validate(
        cie,
        fde,
        code,
        attributes.signs_return(),
        attributes.branch_target_enforcement,
    )
    .map_err(|error| anyhow::anyhow!("AArch64 branch frame {function}: {error}"))?;
    Ok(
        json!({"function":function,"aligned_function_addresses_checked":evidence.instruction_boundaries,
        "paciasp_offset":evidence.signing_offset,"autiasp_offsets":evidence.authentication_offsets,
        "ret_offsets":evidence.return_offsets,"ra_state_toggle_offsets":evidence.ra_state_toggles,
        "signed_before_sp_change":attributes.signs_return(),
        "authentication_uses_original_sp":attributes.signs_return(),
        "cfi_semantics":"owned_fp_x30_frame_and_ra_state_at_every_aligned_function_address",
        "unwind_provider_qualified":false,"hardware_execution_qualified":false}),
    )
}

fn property(
    bytes: &[u8],
    arch: &str,
    bits: u32,
    sections: &[Section],
    names: &[String],
) -> Result<()> {
    let expected = [4, 16, 5, 0x00554e47, 0xc0000000, 4, bits, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let mut properties = Vec::new();
    for (index, section) in sections.iter().enumerate() {
        if names[index] == ".note.gnu.property" {
            properties.push(index);
        }
        // A GNU feature note cannot evade ownership by being renamed.
        if section.kind == 7 {
            let bytes = data(bytes, section)?;
            let mut offset = 0usize;
            while offset < bytes.len() {
                let header = bytes
                    .get(offset..offset.checked_add(12).context("note overflow")?)
                    .context("truncated note")?;
                let size = |start: usize| {
                    u32::from_le_bytes(header[start..start + 4].try_into().unwrap()) as usize
                };
                let namesz = size(0);
                let descsz = size(4);
                let kind = size(8);
                let align = |value: usize| {
                    value
                        .checked_add(3)
                        .map(|v| v & !3)
                        .context("note size overflow")
                };
                let name_start = offset + 12;
                let name_end = name_start
                    .checked_add(namesz)
                    .context("note name overflow")?;
                let desc_start = name_start
                    .checked_add(align(namesz)?)
                    .context("note padding overflow")?;
                let end = desc_start
                    .checked_add(align(descsz)?)
                    .context("note extent overflow")?;
                if end > bytes.len() {
                    bail!("truncated property note");
                }
                if kind == 5
                    && bytes.get(name_start..name_end) == Some(b"GNU\0")
                    && names[index] != ".note.gnu.property"
                {
                    bail!("GNU property note has an unowned section name");
                }
                offset = end;
            }
        }
    }
    match (bits, properties.as_slice()) {
        (0, []) => {}
        (bits, [index]) if bits != 0 && arch == "aarch64" => {
            let section = &sections[*index];
            if section.kind != 7
                || section.flags != 2
                || section.alignment != 8
                || data(bytes, section)? != expected
            {
                bail!("GNU AArch64 feature-AND property differs from source contract");
            }
        }
        _ => bail!("GNU AArch64 property inventory differs from source contract"),
    }
    Ok(())
}

pub(super) fn inspect(
    bytes: &[u8],
    arch: &str,
    module: &NativeModule,
    sections: &[Section],
    definitions: &BTreeMap<String, Definition>,
    symbols: &BTreeMap<usize, Vec<ObjectSymbol>>,
) -> Result<Value> {
    if module.aarch64_branch_protection.is_none() {
        // Legacy objects need not retain a section-name table. They cannot add
        // an unowned AArch64 GNU feature note under any section name.
        if arch == "aarch64" {
            property(
                bytes,
                arch,
                0,
                sections,
                &vec![String::new(); sections.len()],
            )?;
        }
        return Ok(Value::Null);
    }
    let bits = native_branch_protection::property_bits(module);
    let names = super::exception_inventory::section_names(bytes, sections)?;
    property(bytes, arch, bits, sections, &names)?;
    if arch != "aarch64" {
        bail!("AArch64 branch contract on another ISA");
    }
    let (assembly, map) =
        o_lang::ocore::native_codegen::emit_with_map(module, object_target(arch)?)?;
    let mut observations = Vec::new();
    for function in module.functions.iter().filter(|f| f.entry.is_some()) {
        let attributes = native_branch_protection::attributes(module, &function.name);
        if !attributes.branch_target_enforcement {
            continue;
        }
        let definition = definitions
            .get(&function.name)
            .context("protected function missing")?;
        if word(bytes, sections, definition.section, definition.value)? != 0xd503245f {
            bail!("protected AArch64 function lacks BTI C at its ELF entry");
        }
        let mut labels = BTreeSet::new();
        // The fresh complete emission/map supplies source-owned function spans.
        // No supplied map or ordinary-provider symbol authorizes a code entry.
        let start = map
            .sites
            .iter()
            .filter(|s| s.function == function.name)
            .map(|s| s.assembly_start)
            .min()
            .context("protected function absent from map")?;
        let end = map
            .sites
            .iter()
            .filter(|s| s.function == function.name)
            .map(|s| s.assembly_end)
            .max()
            .context("protected function absent from map")?;
        let mut prior_label = None;
        for line in assembly
            .get(start..end)
            .context("invalid protected assembly span")?
            .lines()
        {
            let line = line.trim();
            if let Some(label) = line.strip_suffix(':') {
                prior_label = Some(label);
                continue;
            }
            if line == "hint #38 // bti jc" {
                let label = prior_label
                    .take()
                    .context("indirect BTI has no retained code label")?;
                if !labels.insert(label) {
                    bail!("duplicate branch landing label");
                }
            } else if !line.is_empty() && !line.starts_with('.') {
                prior_label = None;
            }
        }
        for site in map
            .sites
            .iter()
            .filter(|s| s.function == function.name && s.kind == NativeAssemblySiteKind::BlockLabel)
        {
            let label = assembly
                .get(site.assembly_start..site.assembly_end)
                .and_then(|s| s.strip_suffix(":\n"))
                .context("invalid source block label map")?;
            if !labels.contains(label) {
                bail!("source block lacks its BTI landing instruction");
            }
        }
        let mut entries = Vec::new();
        for label in labels {
            let matches: Vec<_> = symbols
                .values()
                .flatten()
                .filter(|s| s.name == label)
                .collect();
            if matches.len() != 1 {
                bail!("protected landing requires exactly one retained local label");
            }
            let symbol = matches[0];
            let end = definition
                .value
                .checked_add(definition.size)
                .context("protected function overflow")?;
            if symbol.kind != 0
                || symbol.binding != 0
                || symbol.visibility != 0
                || symbol.size != 0
                || symbol.section != definition.section
                || symbol.value < definition.value
                || symbol.value.checked_add(4).is_none_or(|v| v > end)
                || word(bytes, sections, symbol.section, symbol.value)? != 0xd50324df
            {
                bail!("map-owned AArch64 landing differs from retained local BTI JC entry");
            }
            entries.push(json!({"label":label,"function_offset":symbol.value-definition.value}));
        }
        observations
            .push(json!({"function":function.name,"entry":"bti_c","indirect_entries":entries}));
    }
    Ok(
        json!({"feature_and_bits":bits,"functions":observations,"module_sha256":map.module_sha256,
        "assembly_sha256":map.assembly_sha256,"object_reproduction_required":true,
        "scope":"source_bound_elf_property_and_encoded_landing_instructions",
        "provider_closure_complete":false,"guarded_control_stack_execution_qualified":false,
        "hardware_execution_qualified":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_objects_do_not_require_a_new_section_name_table() {
        let module: NativeModule = serde_json::from_value(json!({
            "format":"ocore-native-module-v1","name":"legacy-data-only",
            "target":{"triple":"aarch64-unknown-linux-gnu","data_layout":"e-p:64:64-i64:64",
                "pointer_bits":64,"little_endian":true},
            "semantics":"llvm_defined_behavior_v1","types":[],"globals":[],"functions":[],
            "provenance":{"input_sha256":"0".repeat(64),"frontend":"test","frontend_version":"1",
                "importer":"test","importer_version":"1","source_function_count":0,"source_global_count":0,"refinements":[]}
        })).unwrap();
        assert!(inspect(
            &[],
            "aarch64",
            &module,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new()
        )
        .unwrap()
        .is_null());
        assert!(inspect(
            NOTE,
            "aarch64",
            &module,
            &[section()],
            &BTreeMap::new(),
            &BTreeMap::new()
        )
        .is_err());
    }
    // Independent ABI fixture: namesz4,descsz16,NT_GNU_PROPERTY_TYPE_0,
    // GNU, FEATURE_1_AND, datasz4, BTI|PAC|GCS, required zero padding.
    const NOTE: &[u8] = &[
        4, 0, 0, 0, 16, 0, 0, 0, 5, 0, 0, 0, 71, 78, 85, 0, 0, 0, 0, 192, 4, 0, 0, 0, 7, 0, 0, 0,
        0, 0, 0, 0,
    ];
    fn section() -> Section {
        Section {
            kind: 7,
            flags: 2,
            offset: 0,
            size: 32,
            link: 0,
            info: 0,
            alignment: 8,
            stride: 0,
        }
    }
    #[test]
    fn aarch64_property_requires_exact_source_bits_and_note_geometry() {
        let names: Vec<String> = vec![".note.gnu.property".into()];
        property(NOTE, "aarch64", 7, &[section()], &names).unwrap();
        property(&[], "aarch64", 0, &[], &[]).unwrap();
        for bits in [0, 1, 2, 3, 4, 5, 6, 8] {
            assert!(property(NOTE, "aarch64", bits, &[section()], &names).is_err());
        }
        assert!(property(NOTE, "x86_64", 7, &[section()], &names).is_err());
        for index in [0, 4, 8, 12, 16, 20, 24, 28] {
            let mut changed = NOTE.to_vec();
            changed[index] ^= 1;
            assert!(
                property(&changed, "aarch64", 7, &[section()], &names).is_err(),
                "field {index}"
            );
        }
    }
    #[test]
    fn aarch64_property_rejects_missing_duplicate_renamed_and_writable_notes() {
        let names: Vec<String> = vec![".note.gnu.property".into()];
        assert!(property(&[], "aarch64", 7, &[], &[]).is_err());
        assert!(property(
            NOTE,
            "aarch64",
            7,
            &[section(), section()],
            &[names[0].clone(), names[0].clone()]
        )
        .is_err());
        assert!(property(NOTE, "aarch64", 7, &[section()], &[".other".into()]).is_err());
        for mutation in 0..4 {
            let mut section = section();
            match mutation {
                0 => section.flags = 3,
                1 => section.flags = 6,
                2 => section.kind = 1,
                _ => section.alignment = 4,
            };
            assert!(property(NOTE, "aarch64", 7, &[section], &names).is_err());
        }
    }
}
