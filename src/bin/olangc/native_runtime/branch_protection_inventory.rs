//! Bind AArch64 and x86-64 feature notes and actual landing instructions to verified IR.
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
    // GNU_PROPERTY_{AARCH64,X86}_FEATURE_1_AND use different property IDs.
    let property_type = match arch {
        "aarch64" => 0xc0000000,
        "x86_64" if matches!(bits, 0 | 3) => 0xc0000002,
        _ => bail!("unsupported GNU branch property profile"),
    };
    let expected = [4, 16, 5, 0x00554e47, property_type, 4, bits, 0]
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
        (bits, [index]) if bits != 0 => {
            let section = &sections[*index];
            if section.kind != 7
                || section.flags != 2
                || section.alignment != 8
                || (arch == "x86_64"
                    && (!section.offset.is_multiple_of(8)
                        || section.link != 0
                        || section.info != 0
                        || section.stride != 0
                        || sections
                            .iter()
                            .any(|rel| matches!(rel.kind, 4 | 9) && rel.info == *index)))
                || data(bytes, section)? != expected
            {
                bail!("GNU {arch} feature-AND property differs from source contract");
            }
        }
        _ => bail!("GNU {arch} property inventory differs from source contract"),
    }
    Ok(())
}

pub(super) fn x86_entries(
    bytes: &[u8],
    module: &NativeModule,
    sections: &[Section],
    symbols: &BTreeMap<usize, Vec<ObjectSymbol>>,
) -> Result<Vec<Value>> {
    let mut functions = BTreeMap::new();
    let mut required = BTreeMap::new();
    for f in module.functions.iter().filter(|f| f.entry.is_some()) {
        let name = f.name.as_str();
        let binding = match f.linkage.as_str() {
            "external" => 1,
            "internal" | "private" => 0,
            _ => bail!("unsupported x86 CET function linkage"),
        };
        if functions.insert(name, f).is_some() {
            bail!("duplicate x86 CET function");
        }
        required.insert(name, (name, binding, visibility_bits(f.visibility)));
    }
    if module.is_initial_exec_tls_storage() {
        if sections.iter().any(|s| s.flags & 4 != 0 && s.size != 0)
            || symbols.values().flatten().any(|s| matches!(s.kind, 2 | 10))
        {
            bail!("unexpected code in x86 CET TLS storage unit");
        }
        return Ok(Vec::new());
    }
    if required.is_empty() {
        bail!("paired x86 CET requires defined functions");
    }
    for alias in &module.aliases {
        let owner = functions
            .get(alias.aliasee.as_str())
            .context("missing x86 CET alias owner")?;
        let binding = match alias.linkage.as_str() {
            "external" => 1,
            "weak" if owner.linkage == "external" => 2,
            _ => bail!("unsupported x86 CET function alias binding"),
        };
        if !matches!(module.types.get(alias.ty), Some(Type::Function { signature }) if *signature == owner.signature)
            || required
                .insert(
                    alias.name.as_str(),
                    (
                        owner.name.as_str(),
                        binding,
                        visibility_bits(alias.visibility),
                    ),
                )
                .is_some()
        {
            bail!("invalid or duplicate x86 CET function alias");
        }
    }
    // A defined symbol version inherits the public alias's landing pad.
    // Check each ELF row even when it precedes its source in the table.
    let effects = o_lang::ocore::native_module_symbols::verify(module)
        .map_err(|e| anyhow::anyhow!(e.message))?;
    for (export, alias) in &effects.versions {
        let entry = *required
            .get(alias.as_str())
            .context("missing versioned x86 CET alias")?;
        if required.insert(export.as_str(), entry).is_some() {
            bail!("duplicate versioned x86 CET entry");
        }
    }
    let mut seen = BTreeMap::new();
    let mut entries = Vec::new();
    let mut ranges = Vec::new();
    // The ordinary definition pass checks binding, visibility and extent. Also
    // inspect raw symbols so anonymous or extra local entries cannot disappear.
    for s in symbols.values().flatten().filter(|s| s.section != 0) {
        if s.kind == 10 {
            bail!("x86 CET does not cover GNU indirect functions");
        }
        if s.kind != 2 {
            continue;
        }
        let section = sections
            .get(s.section)
            .context("missing x86 CET code section")?;
        let end = s
            .value
            .checked_add(s.size)
            .context("x86 CET function extent overflow")?;
        let &(owner, binding, visibility) = required
            .get(s.name.as_str())
            .context("unexpected x86 CET function")?;
        if seen
            .insert(s.name.as_str(), (s.section, s.value, end))
            .is_some()
            || (s.binding, s.visibility) != (binding, visibility)
            || section.kind != 1
            || section.flags != 6
            || s.size < 4
            || end > section.size
            || word(bytes, sections, s.section, s.value)?
                != u32::from_le_bytes([0xf3, 0x0f, 0x1e, 0xfa])
        {
            bail!(
                "x86 CET requires one ENDBR64 at every defined function entry: {}",
                s.name
            );
        }
        let mut row = json!({"function":s.name,"entry":"endbr64","section":s.section,"section_offset":s.value});
        if owner == s.name {
            ranges.push((s.section, s.value, end));
        } else {
            row["aliasee"] = json!(owner);
        }
        entries.push(row);
    }
    ranges.sort_unstable();
    if ranges
        .windows(2)
        .any(|w| w[0].0 == w[1].0 && w[0].2 > w[1].1)
    {
        bail!("overlapping x86 CET function definitions");
    }
    // Alias rows may precede the owner in the ELF table. Only matching
    // names, sections and full extents may share the same landing pad.
    for (name, (owner, _, _)) in required {
        let range = seen.get(name).context("missing x86 CET function entry")?;
        if seen.get(owner) != Some(range) {
            bail!("x86 CET alias extent differs from its owner");
        }
    }
    Ok(entries)
}

pub(super) fn inspect(
    bytes: &[u8],
    arch: &str,
    module: &NativeModule,
    sections: &[Section],
    definitions: &BTreeMap<String, Definition>,
    symbols: &BTreeMap<usize, Vec<ObjectSymbol>>,
) -> Result<Value> {
    if let Some(protection) = &module.x86_branch_protection {
        let bits = native_branch_protection::x86_property_bits(module);
        if module.aarch64_branch_protection.is_some()
            || arch != "x86_64"
            || module.target.triple != "x86_64-unknown-linux-gnu"
            || module.target.pointer_bits != 64
            || !module.target.little_endian
            || module.target.abi.is_some()
            || protection.cf_protection_return != 1
            || protection.cf_protection_branch != 1
            || bits != 3
        {
            bail!("unsupported x86 CET source or object profile");
        }
        let names = super::exception_inventory::section_names(bytes, sections)?;
        property(bytes, arch, bits, sections, &names)?;
        let entries = x86_entries(bytes, module, sections, symbols)?;
        // Re-enter the verified lowering profile. In particular, ENDBR64 at
        // function entries cannot qualify other indirect transfer destinations.
        let (_, map) = o_lang::ocore::native_codegen::emit_with_map(module, object_target(arch)?)?;
        return Ok(
            json!({"feature_and_bits":bits,"functions":entries,"module_sha256":map.module_sha256,
            "assembly_sha256":map.assembly_sha256,"object_reproduction_required":true,
            "scope":"source_bound_elf_property_and_function_entries",
            "provider_closure_complete":false,"shadow_stack_execution_qualified":false,
            "hardware_execution_qualified":false}),
        );
    }
    if module.aarch64_branch_protection.is_none() {
        // A legacy object may lack section names. Check all SHT_NOTE owners
        // even in that case, and reject a reserved x86 property name if present.
        if matches!(arch, "aarch64" | "x86_64") {
            let names = if arch == "x86_64" && bytes.get(62..64).is_some_and(|v| v != [0, 0]) {
                super::exception_inventory::section_names(bytes, sections)?
            } else {
                vec![String::new(); sections.len()]
            };
            property(bytes, arch, 0, sections, &names)?;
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

    // Independent ABI fixture. X86_FEATURE_1_AND has type 0xc0000002,
    // with IBT and SHSTK in the same 32-bit payload.
    const CET: &[u8] =
        b"\x04\0\0\0\x10\0\0\0\x05\0\0\0GNU\0\x02\0\0\xc0\x04\0\0\0\x03\0\0\0\0\0\0\0";

    #[test]
    fn x86_cet_property_is_exact_paired_and_owned() {
        let names: Vec<String> = vec![".note.gnu.property".into()];
        let check = |bytes: &[u8], s| property(bytes, "x86_64", 3, &[s], &names);
        check(CET, section()).unwrap();
        for i in 0..CET.len() {
            let mut changed = CET.to_vec();
            changed[i] ^= 1;
            assert!(check(&changed, section()).is_err(), "property byte {i}");
        }
        for bits in [0, 1, 2, 4, 7] {
            let mut changed = CET.to_vec();
            changed[24] = bits;
            assert!(property(&changed, "x86_64", u32::from(bits), &[section()], &names).is_err());
        }
        assert!(property(&[], "x86_64", 3, &[], &[]).is_err());
        assert!(property(CET, "aarch64", 3, &[section()], &names).is_err());
        assert!(property(
            CET,
            "x86_64",
            3,
            &[section(), section()],
            &[names[0].clone(), names[0].clone()]
        )
        .is_err());
        assert!(property(CET, "x86_64", 3, &[section()], &[".other".into()]).is_err());
        assert!(property(CET, "x86_64", 0, &[section()], &[".other".into()]).is_err());
        for s in [
            Section {
                flags: 3,
                ..section()
            },
            Section {
                kind: 1,
                ..section()
            },
            Section {
                alignment: 4,
                ..section()
            },
            Section {
                size: 64,
                ..section()
            },
            Section {
                stride: 8,
                ..section()
            },
            Section {
                link: 1,
                ..section()
            },
            Section {
                info: 1,
                ..section()
            },
        ] {
            assert!(check(CET, s).is_err());
        }
    }

    #[test]
    fn x86_cet_checks_exact_entry_of_each_defined_symbol_including_locals() {
        let mut module = object_inventory_tests::module();
        let mut local = module.functions[0].clone();
        local.name = "local".into();
        local.linkage = "internal".into();
        module.functions.push(local);
        let bytes = b"\xcc\xf3\x0f\x1e\xfa\xc3\xf3\x0f\x1e\xfa\xc3";
        let sections = [
            section(),
            Section {
                kind: 1,
                flags: 6,
                size: bytes.len() as u64,
                ..section()
            },
        ];
        let func = |name: &str, binding, value| ObjectSymbol {
            name: name.into(),
            kind: 2,
            binding,
            visibility: 0,
            section: 1,
            value,
            size: 5,
        };
        let check = |data: &[u8], symbols| {
            x86_entries(data, &module, &sections, &BTreeMap::from([(2, symbols)]))
        };
        let entries = || vec![func("f", 1, 1), func("local", 0, 6)];
        let rows = check(bytes, entries()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1]["section_offset"], 6);
        for offset in [1, 6] {
            let mut changed = *bytes;
            changed[offset + 3] = 0xfb; // ENDBR32, correct width but wrong ISA.
            assert!(check(&changed, entries()).is_err());
        }
        for mutation in 0..10 {
            let mut symbols = entries();
            match mutation {
                0 => {
                    symbols.pop();
                }
                1 => symbols[1].size = 3,
                2 => symbols[1].value = u64::MAX,
                3 => symbols[1].value = 1,
                4 => symbols[0].value = 0,
                5 => symbols[1].section = 0,
                6 => symbols.push(func("local", 0, 6)),
                7 => symbols.push(func("", 0, 1)),
                8 => symbols.push(func("other", 0, 6)),
                _ => symbols[0].kind = 10,
            }
            assert!(check(bytes, symbols).is_err(), "mutation {mutation}");
        }
    }
}
