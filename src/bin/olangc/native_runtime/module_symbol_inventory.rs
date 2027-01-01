//! Exact ELF effects of the bounded, non-executable module symbol program.
//! Fresh owned-object reproduction is additionally required by the caller.
use super::*;

/// A version directive creates an additional *definition*, never an import.
/// Check the complete exported spelling and identity against its direct alias.
fn version_exports(
    versions: &BTreeMap<String, String>,
    tables: &BTreeMap<usize, Vec<ObjectSymbol>>,
) -> Result<()> {
    if versions.is_empty() {
        return Ok(());
    }
    let mut seen = BTreeSet::new();
    for symbols in tables.values() {
        for symbol in symbols {
            if let Some(source) = versions.get(&symbol.name) {
                let mut aliases = symbols.iter().filter(|a| a.name == *source);
                let a = aliases
                    .next()
                    .context("missing versioned ELF source alias")?;
                if !seen.insert(&symbol.name)
                    || aliases.next().is_some()
                    || symbol.section == 0
                    || symbol.section != a.section
                    || symbol.size == 0
                    || symbol.size != a.size
                    || symbol.value != a.value
                    || [a, symbol]
                        .iter()
                        .any(|s| s.kind != 2 || s.binding != 1 || s.visibility != 0)
                {
                    bail!(
                        "versioned ELF export differs from its alias: {}",
                        symbol.name
                    );
                }
            } else if symbol.name.contains('@')
                || versions.keys().any(|name| {
                    name.split_once('@')
                        .is_some_and(|(base, _)| base == symbol.name)
                })
            {
                bail!("unexpected ELF export or version spelling: {}", symbol.name);
            }
        }
    }
    if seen.len() != versions.len() {
        bail!("ELF omitted a versioned alias");
    }
    Ok(())
}

pub(super) fn inspect(
    bytes: &[u8],
    module: &NativeModule,
    sections: &[Section],
    tables: &BTreeMap<usize, Vec<ObjectSymbol>>,
) -> Result<Option<Value>> {
    let Some(program) = &module.elf_module_symbols else {
        return Ok(None);
    };
    let effects = o_lang::ocore::native_module_symbols::verify(module)
        .map_err(|e| anyhow::anyhow!(e.message))?;
    version_exports(&effects.versions, tables)?;
    let guarded = module.has_linux_stack_guard();
    let mut guard_relocations = Vec::new();
    if guarded {
        o_lang::ocore::native_verify::verify(module)
            .context("fixed guard requires verified source storage")?;
        let mut guard_symbols = tables
            .values()
            .flatten()
            .filter(|s| s.name == "__stack_chk_guard");
        if module.target.triple != "x86_64-unknown-linux-gnu" {
            let g = guard_symbols.next().context("missing Linux stack guard")?;
            if (g.section, g.kind, g.binding, g.visibility, g.value, g.size) != (0, 1, 1, 0, 0, 0) {
                bail!("stack guard must be an undefined global object");
            }
        }
        if guard_symbols.next().is_some() {
            bail!("unexpected or duplicate stack guard");
        }
    }
    let mut seen = BTreeSet::new();
    for symbol in tables.values().flatten() {
        if effects.assignments.contains_key(&symbol.name) {
            bail!(
                "ELF exports or retains a module-only assignment LHS: {}",
                symbol.name
            );
        }
        if let Some(effect) = effects.undefined.get(&symbol.name) {
            let ordinary_kind = if module.functions.iter().any(|f| f.name == symbol.name) {
                matches!(symbol.kind, 0 | 2)
            } else if module.globals.iter().any(|g| g.name == symbol.name) {
                matches!(symbol.kind, 0 | 1)
            } else {
                symbol.kind == 0
            };
            if !seen.insert(symbol.name.clone())
                || symbol.section != 0
                || symbol.binding != 1
                || !ordinary_kind
                || symbol.visibility != visibility_bits(effect.effective_visibility)
                || symbol.value != 0
                || symbol.size != 0
            {
                bail!(
                    "ELF module symbol differs from the exact undefined-symbol obligation: {}",
                    symbol.name
                );
            }
        }
    }
    if seen.len() != effects.undefined.len() {
        bail!("ELF omitted a module-symbol undefined target, including unused targets");
    }
    for section in sections.iter().filter(|s| matches!(s.kind, 4 | 9)) {
        let stride = if section.kind == 4 { 24 } else { 16 };
        if section.stride != stride || section.size % stride != 0 {
            bail!("module-symbol relocation section has invalid geometry");
        }
        let table = tables
            .get(&section.link)
            .context("module-symbol relocation table is missing")?;
        let start = usize::try_from(section.offset)?;
        let end = start
            .checked_add(usize::try_from(section.size)?)
            .context("module-symbol relocation overflow")?;
        let data = bytes
            .get(start..end)
            .context("module-symbol relocation section exceeds object")?;
        for row in data.chunks_exact(stride as usize) {
            let info = u64::from_le_bytes(row[8..16].try_into()?);
            let symbol = table
                .get(usize::try_from(info >> 32)?)
                .context("module-symbol relocation index is invalid")?;
            if guarded
                && matches!(
                    symbol.name.as_str(),
                    "__stack_chk_fail_local" | "__stack_chk_guard"
                )
            {
                let text = sections
                    .get(section.info)
                    .context("missing guard relocation target")?;
                if section.kind != 4 || text.kind != 1 || text.flags != 6 {
                    bail!("stack guard requires an executable text RELA");
                }
                let offset = u64::from_le_bytes(row[..8].try_into()?);
                let addend = i64::from_le_bytes(row[16..].try_into()?);
                if offset >= text.size {
                    bail!("stack guard relocation exceeds text");
                }
                guard_relocations.push((offset, symbol.name.as_str(), info as u32, addend));
                continue;
            }
            if effects.assignments.contains_key(&symbol.name)
                || effects.versions.contains_key(&symbol.name)
                || effects
                    .undefined
                    .get(&symbol.name)
                    .is_some_and(|effect| !effect.typed_declaration)
            {
                bail!(
                    "ELF relocation uses a module-only symbol without a typed ABI witness: {}",
                    symbol.name
                );
            }
        }
    }
    // Reproduction already checked the complete object. Independently require
    // both guard reads in order and exactly one hidden noreturn helper call.
    if guarded {
        let failure = "__stack_chk_fail_local";
        let guard = "__stack_chk_guard";
        let expected: &[_] = match module.target.triple.as_str() {
            "x86_64-unknown-linux-gnu" => &[(failure, 4, -4)],
            "aarch64-unknown-linux-gnu" => &[
                (guard, 311, 0),
                (guard, 312, 0),
                (guard, 311, 0),
                (guard, 312, 0),
                (failure, 283, 0),
            ],
            "riscv64-unknown-linux-gnu" => &[(guard, 20, 0), (guard, 20, 0), (failure, 19, 0)],
            _ => bail!("unsupported Linux stack guard ABI"),
        };
        guard_relocations.sort_unstable();
        if guard_relocations.windows(2).any(|w| w[0].0 == w[1].0)
            || !guard_relocations
                .iter()
                .map(|&(_, name, kind, addend)| (name, kind, addend))
                .eq(expected.iter().copied())
        {
            bail!("stack guard ELF relocations do not match the verified Linux ABI");
        }
    }
    let mut record = json!({
        "profile":program.profile,"raw_assembly_sha256":program.raw_sha256,
        "statement_count":program.statements.len(),"cross_unit_alias_exports":[],
        "undefined_obligations":effects.undefined.values().map(|s| json!({
            "name":s.name,"typed_declaration":s.typed_declaration,
            "source_visibility":s.source_visibility,"effective_visibility":s.effective_visibility,
            "untyped_operational_use_admitted":false})).collect::<Vec<_>>(),
        "owned_object_reproduction_required":true,"provider_qualification":false
    });
    if guarded {
        record["stack_guard_relocations"] = json!(guard_relocations);
    }
    if !effects.versions.is_empty() {
        record["versioned_definitions"] = json!(effects.versions);
        record["versioned_provider_resolution"] = json!(false);
    }
    Ok(Some(record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use o_lang::ocore::native_ir::{ElfModuleSymbolProfile, ElfModuleSymbolProgram};

    fn module(typed: bool) -> NativeModule {
        let raw = "alias=target\n.hidden target\n";
        let mut module: NativeModule = serde_json::from_value(json!({
            "format":"ocore-native-module-v1","name":"symbol-inventory",
            "target":{"triple":"aarch64-unknown-linux-gnu","data_layout":"e-p:64:64-i64:64-S128","pointer_bits":64,"little_endian":true},
            "semantics":"llvm_defined_behavior_v1","types":[{"kind":"void"},{"kind":"int","bits":32}],
            "functions":[],"globals":[],
            "provenance":{"input_sha256":"0".repeat(64),"frontend":"fixture","frontend_version":"1","importer":"fixture","importer_version":"1","source_function_count":0,"source_global_count":0,"refinements":[]}
        })).unwrap();
        module.elf_module_symbols = Some(ElfModuleSymbolProgram {
            profile: ElfModuleSymbolProfile::UndefinedSymbolsV1,
            raw_assembly: raw.into(),
            raw_sha256: digest(raw.as_bytes()),
            statements: o_lang::ocore::native_module_symbols::parse(raw).unwrap(),
        });
        if typed {
            module.globals.push(
                serde_json::from_value(json!({"name":"target","ty":1,"linkage":"external",
                "constant":false,"thread_local":false,"alignment":4,"initializer":null}))
                .unwrap(),
            );
            module.provenance.source_global_count = 1;
        }
        module
    }

    fn symbols() -> BTreeMap<usize, Vec<ObjectSymbol>> {
        BTreeMap::from([(
            0,
            vec![ObjectSymbol {
                name: "target".into(),
                kind: 0,
                binding: 1,
                visibility: 2,
                section: 0,
                value: 0,
                size: 0,
            }],
        )])
    }

    fn relocations(kind: u32) -> (Vec<u8>, Vec<Section>) {
        let stride = if kind == 4 { 24 } else { 16 };
        let mut bytes = vec![0; stride];
        bytes[8..16].copy_from_slice(&257u64.to_le_bytes());
        let sections = vec![Section {
            kind,
            flags: 0,
            offset: 0,
            size: stride as u64,
            link: 0,
            info: 0,
            alignment: 8,
            stride: stride as u64,
        }];
        (bytes, sections)
    }

    #[test]
    fn unused_undefined_target_is_required_without_invented_provider() {
        let receipt = inspect(&[], &module(false), &[], &symbols())
            .unwrap()
            .unwrap();
        assert_eq!(
            receipt["undefined_obligations"][0]["typed_declaration"],
            false
        );
        assert_eq!(receipt["cross_unit_alias_exports"], json!([]));
        assert_eq!(receipt["provider_qualification"], false);
        assert!(inspect(&[], &module(false), &[], &BTreeMap::new()).is_err());
    }

    #[test]
    fn every_symbol_property_and_lhs_or_duplicate_entry_is_checked() {
        for mutation in 0..9 {
            let mut rows = symbols();
            let row = &mut rows.get_mut(&0).unwrap()[0];
            match mutation {
                0 => row.binding = 2,
                1 => row.kind = 2,
                2 => row.visibility = 0,
                3 => row.value = 1,
                4 => row.size = 4,
                5 => row.section = 1,
                6 => row.name = "alias".into(),
                7 => row.name = "omitted".into(),
                _ => {
                    rows.insert(1, symbols().remove(&0).unwrap());
                }
            }
            assert!(
                inspect(&[], &module(false), &[], &rows).is_err(),
                "mutation {mutation}"
            );
        }
    }

    #[test]
    fn rel_and_rela_operational_use_requires_real_typed_declaration() {
        for kind in [4, 9] {
            let (bytes, sections) = relocations(kind);
            assert!(inspect(&bytes, &module(false), &sections, &symbols()).is_err());
            let receipt = inspect(&bytes, &module(true), &sections, &symbols())
                .unwrap()
                .unwrap();
            assert_eq!(
                receipt["undefined_obligations"][0]["source_visibility"],
                "default"
            );
            assert_eq!(
                receipt["undefined_obligations"][0]["effective_visibility"],
                "hidden"
            );
            let mut forged = symbols();
            forged.get_mut(&0).unwrap()[0].kind = 10;
            assert!(inspect(&bytes, &module(true), &sections, &forged).is_err());
        }
    }

    #[test]
    fn effective_visibility_updates_abi_resolution_without_invented_declarations() {
        let source = module(true);
        let inventory = super::super::symbols("consumer", &source).unwrap();
        assert_eq!(inventory.len(), 1);
        let target = &inventory[0];
        assert_eq!(target.name, "target");
        assert_eq!(
            target.visibility,
            o_lang::ocore::native_ir::Visibility::Hidden
        );
        assert_eq!(
            source.globals[0].visibility,
            o_lang::ocore::native_ir::Visibility::Default
        );
        assert_eq!(
            target.abi_adaptation.as_ref().unwrap()["module_symbol_visibility"],
            json!({
                "source":"default", "effective":"hidden", "source_declaration_preserved":true
            })
        );
        assert!(super::super::symbols("untyped", &module(false))
            .unwrap()
            .is_empty());
        let mut provider = target.clone();
        provider.unit = "provider".into();
        provider.definition = true;
        provider.visibility = o_lang::ocore::native_ir::Visibility::Default;
        provider.abi_adaptation = None;
        let (_, issues) = resolve_symbols(&[target.clone(), provider.clone()]);
        assert!(issues.is_empty(), "{issues:?}");
        provider.contract["type"]["bits"] = json!(64);
        let (_, issues) = resolve_symbols(&[target.clone(), provider]);
        assert!(!issues.is_empty());
    }

    #[test]
    fn generated_helper_records_share_effective_visibility_and_exact_source_abi() {
        let mut source = module(false);
        source
            .types
            .push(o_lang::ocore::native_ir::Type::Float { bits: 128 });
        let raw = "alias=__addtf3\n.hidden __addtf3\n";
        source.elf_module_symbols = Some(ElfModuleSymbolProgram {
            profile: ElfModuleSymbolProfile::UndefinedSymbolsV1,
            raw_assembly: raw.into(),
            raw_sha256: digest(raw.as_bytes()),
            statements: o_lang::ocore::native_module_symbols::parse(raw).unwrap(),
        });
        source.functions = serde_json::from_value(json!([
            {"name":"body","linkage":"external",
                "signature":{"params":[],"result":0,"abi":"c","variadic":false},
                "params":[],"entry":0,"blocks":[{"id":0,"instructions":[{
                    "result":{"id":0,"ty":2},"operation":{"op":"float_binary","kind":"add",
                        "lhs":{"kind":"float","ty":2,"bits":"0"},"rhs":{"kind":"float","ty":2,"bits":"0"}}}],
                    "terminator":{"op":"return","value":null}}]},
            {"name":"__addtf3","linkage":"external",
                "signature":{"params":[2,2],"result":2,"abi":"c","variadic":false},
                "params":[{"id":0,"ty":2},{"id":1,"ty":2}],"entry":null,"blocks":[]}
        ])).unwrap();
        source.provenance.source_function_count = 2;
        let inventory = super::super::symbols("consumer", &source).unwrap();
        let helpers: Vec<_> = inventory
            .iter()
            .filter(|row| row.name == "__addtf3")
            .collect();
        assert_eq!(helpers.len(), 2);
        assert!(helpers
            .iter()
            .all(|row| row.visibility == o_lang::ocore::native_ir::Visibility::Hidden));
        assert_eq!(helpers[0].contract, helpers[1].contract);
        assert_eq!(
            source.functions[1].visibility,
            o_lang::ocore::native_ir::Visibility::Default
        );
        source.functions[1].signature.result = 1;
        assert!(super::super::symbols("consumer", &source).is_err());
    }

    #[test]
    fn malformed_relocation_table_index_and_extent_reject() {
        let (bytes, mut sections) = relocations(4);
        sections[0].stride = 8;
        assert!(inspect(&bytes, &module(true), &sections, &symbols()).is_err());
        let (mut bytes, sections) = relocations(4);
        bytes[8..16].copy_from_slice(&(1u64 << 32 | 257).to_le_bytes());
        assert!(inspect(&bytes, &module(true), &sections, &symbols()).is_err());
        assert!(inspect(&bytes[..16], &module(true), &sections, &symbols()).is_err());
    }

    #[test]
    fn versions_share_the_original_cet_extent_without_implying_provider_closure() {
        use o_lang::ocore::native_ir::Alias;
        let mut source = object_inventory_tests::module();
        source.target.triple = "x86_64-unknown-linux-gnu".into();
        source.target.data_layout =
            "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
                .into();
        source.functions[0].visibility = Visibility::Hidden;
        source.types.push(Type::Function {
            signature: source.functions[0].signature.clone(),
        });
        for name in ["current", "compat"] {
            source.aliases.push(Alias {
                name: name.into(),
                ty: 2,
                aliasee: "f".into(),
                linkage: "external".into(),
                visibility: Visibility::Default,
            });
        }
        source.provenance.source_alias_count = source.aliases.len();
        let raw = ".symver current,api@@GLIBC_2.32\n.symver compat,api@GLIBC_2.2.5\n";
        source.elf_module_symbols = Some(ElfModuleSymbolProgram {
            profile: ElfModuleSymbolProfile::VersionedAliasesV1,
            raw_assembly: raw.into(),
            raw_sha256: digest(raw.as_bytes()),
            statements: o_lang::ocore::native_module_symbols::parse(raw).unwrap(),
        });
        o_lang::ocore::native_verify::verify(&source).unwrap();
        let err = super::super::symbols("versioned", &source).err().unwrap();
        assert!(err.to_string().contains("versioned ELF provider"));
        let code = b"\xf3\x0f\x1e\xfa\xc3\xf3\x0f\x1e\xfa\xc3";
        let sections = [0, 1].map(|_| Section {
            kind: 1,
            flags: 6,
            offset: 0,
            size: 10,
            link: 0,
            info: 0,
            alignment: 1,
            stride: 0,
        });
        let entry = |name: &str| ObjectSymbol {
            name: name.into(),
            kind: 2,
            binding: 1,
            visibility: if name == "f" { 2 } else { 0 },
            section: 1,
            value: 0,
            size: 5,
        };
        let rows = || {
            [
                "api@@GLIBC_2.32",
                "api@GLIBC_2.2.5",
                "compat",
                "f",
                "current",
            ]
            .into_iter()
            .map(entry)
            .collect::<Vec<_>>()
        };
        let tables = BTreeMap::from([(2, rows())]);
        let result = inspect(code, &source, &sections, &tables).unwrap().unwrap();
        assert_eq!(
            result["versioned_definitions"]["api@@GLIBC_2.32"],
            "current"
        );
        assert_eq!(result["versioned_definitions"]["api@GLIBC_2.2.5"], "compat");
        assert_eq!(result["versioned_provider_resolution"], false);
        let cet = |tables: &BTreeMap<usize, Vec<ObjectSymbol>>| {
            branch_protection_inventory::x86_entries(code, &source, &sections, tables)
        };
        assert_eq!(cet(&tables).unwrap().len(), 5);
        for change in 0..11 {
            let mut changed = rows();
            match change {
                0 => {
                    changed.remove(0);
                }
                1 => changed[0].name = "api@GLIBC_2.32".into(),
                2 => changed[1].name = "api".into(),
                3 => changed[1].value = 5,
                4 => changed[0].size = 4,
                5 => changed[0].binding = 2,
                6 => changed[1].visibility = 2,
                7 => changed[1].section = 0,
                8 => changed.push(entry("api@@GLIBC_2.32")),
                9 => changed.push(entry("api@GLIBC_2.38")),
                _ => changed[0].kind = 1,
            }
            let tables = BTreeMap::from([(2, changed)]);
            assert!(
                inspect(code, &source, &sections, &tables).is_err(),
                "inventory change {change}"
            );
            assert!(cet(&tables).is_err(), "CET change {change}");
        }
    }
}
