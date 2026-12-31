//! Diagnostic join across verified source and supplied module inventories.
//! Candidates identify ordinary symbol and ABI matches only. A function
//! that calls a returns_twice declaration need not itself return twice.
use super::*;

// Retain only identities and raw effects while streaming modules. Full MIR,
// operands and ABI plans remain in the exact per-unit files and requirements.
struct Unit {
    id: String,
    sha256: String,
    affected: bool,
    functions: Vec<(String, ControlEffects)>,
    calls: Vec<Call>,
    unresolved: usize,
}

struct Call {
    site: SiteIdentity,
    callee: Callee,
    raw: Option<ControlEffects>,
    declaration: Option<ControlEffects>,
    effective: bool,
}

fn checked_file(path: &Path, pin: &Value) -> Result<Vec<u8>> {
    if !path.is_file() || path.canonicalize()? != path {
        bail!("expected an owned regular file {}", path.display());
    }
    let bytes = fs::read(path)?;
    if *pin != digest(&bytes) {
        bail!("changed {}", path.display());
    }
    Ok(bytes)
}

fn observe(
    id: String,
    directory: &Path,
    row: &Value,
    target: &Value,
    source: bool,
    symbols: &mut Vec<Symbol>,
) -> Result<Unit> {
    let path = directory.join("module.native-ir.json");
    let hash = &row["module"]["sha256"];
    if row["module"]["path"] != json!(path) {
        bail!("missing or misplaced verified module");
    }
    let bytes = checked_file(&path, hash)?;
    let module = NativeModule::from_json(&bytes).map_err(|e| anyhow::anyhow!(e.message))?;
    if serde_json::to_value(&module.target)? != *target {
        bail!("different target profile");
    }
    if source {
        let control = &row["nonlocal_control_requirements"];
        let verification = directory.join("verification.json");
        if row["verified"] != true
            || control["module_file_sha256"] != *hash
            || control["input_sha256"] != module.provenance.input_sha256
            || row["input"]["sha256"] != module.provenance.input_sha256
            || control["unit_id"] != row["id"]
            || row["verification_receipt"] != json!(verification)
            || row.get("source_action_byte_identity_failure").is_some()
        {
            bail!("missing or changed verified input");
        }
        checked_file(&verification, &row["verification_sha256"])?;
    } else if row["verification_mode"] != "in_process"
        || row["sha256"] != *hash
        || module.has_nonlocal_control_effects()
    {
        bail!("invalid embedded dependency");
    }
    let contracts = verified_symbol_contracts(&id, &module)?;
    let local = collect_verified(&id, &bytes, module)?;
    let mut functions = Vec::with_capacity(local.function_count);
    let mut calls = Vec::with_capacity(local.call_site_count);
    for function in local.functions {
        functions.push((function.symbol, function.raw_declaration_effects));
        calls.extend(function.call_sites.into_iter().map(|call| Call {
            site: call.site,
            callee: call.callee,
            raw: call.raw_site_effects,
            declaration: call.raw_direct_declaration_effects,
            effective: call.same_module_effective_returns_twice,
        }));
    }
    symbols.extend(contracts);
    Ok(Unit {
        id,
        sha256: local.module_file_sha256,
        affected: local.has_nonlocal_effects,
        functions,
        calls,
        unresolved: local.unresolved_call_site_count,
    })
}

fn bindings(units: &[Unit], symbols: &[Symbol]) -> Vec<Value> {
    // The same resolver handles local linkage, COMDAT, strong/weak selection
    // and ABI checks. Do not use its closed bit or feed this inventory back
    // into the admitting path. A reference alone is not declaration agreement.
    let (inventory, _) = resolve_symbols(symbols);
    let declarations: BTreeSet<_> = inventory["declarations"]
        .as_array()
        .expect("resolver emits declarations")
        .iter()
        .filter_map(|r| {
            Some((
                r["unit"].as_str()?,
                r["symbol"].as_str()?,
                r["resolved_unit"].as_str()?,
            ))
        })
        .collect();
    let references: BTreeMap<_, _> = inventory["definition_references"]
        .as_array()
        .expect("resolver emits definition references")
        .iter()
        .filter_map(|r| {
            Some((
                (
                    r["unit"].as_str()?,
                    r["definition"].as_str()?,
                    r["symbol"].as_str()?,
                ),
                r["resolved_unit"].as_str()?,
            ))
        })
        .collect();
    let functions: BTreeMap<_, _> = units
        .iter()
        .flat_map(|unit| {
            unit.functions
                .iter()
                .enumerate()
                .map(move |(i, (name, effects))| {
                    (
                        (unit.id.as_str(), name.as_str()),
                        (unit, i, effects.returns_twice),
                    )
                })
        })
        .collect();
    let mut calls = Vec::new();
    for unit in units {
        for call in &unit.calls {
            let caller = unit.functions[call.site.caller_function_index].0.as_str();
            let candidate = match &call.callee {
                Callee::DirectFunction {
                    symbol,
                    definition_present,
                    ..
                } => {
                    let name = symbol.as_str();
                    references
                        .get(&(unit.id.as_str(), caller, name))
                        .filter(|&&provider| {
                            *definition_present
                                || declarations.contains(&(unit.id.as_str(), name, provider))
                        })
                        .and_then(|&provider| functions.get(&(provider, name)))
                        .copied()
                }
                _ => None,
            };
            if unit.affected || candidate.is_some_and(|(provider, ..)| provider.affected) {
                calls.push(json!({
                    "unit":unit.id, "site":call.site, "symbol":call.callee.direct_symbol(),
                    "candidate_unit":candidate.map(|(provider,..)| &provider.id),
                    "candidate_function_index":candidate.map(|(_,i,_)| i),
                    "candidate_returns_twice":candidate.map(|(_,_,effect)| effect),
                    "raw_site_returns_twice":call.raw.map(|c|c.returns_twice),
                    "raw_declaration_returns_twice":call.declaration.map(|c|c.returns_twice),
                    "same_module_effective_returns_twice":call.effective
                }));
            }
        }
    }
    calls
}

pub(in super::super) fn record(
    component: &str,
    output: &Path,
    selected: &BTreeSet<String>,
    source: &[Value],
    dependencies: &[Value],
    stable: bool,
    providers: bool,
) -> Value {
    let (mut units, mut symbols, mut failures) = (Vec::new(), Vec::new(), Vec::new());
    let target = source
        .iter()
        .find(|r| {
            r["verified"] == true && r["nonlocal_control_requirements"]["source_target"].is_object()
        })
        .map(|r| &r["nonlocal_control_requirements"]["source_target"])
        .unwrap_or(&Value::Null);
    if !stable {
        failures.push("source capture or compiler changed".to_owned());
    }
    let mut missing = selected.clone();
    let mut seen = BTreeSet::new();
    for (i, row) in source.iter().enumerate() {
        let Some(name) = row["id"].as_str().filter(|name| selected.contains(*name)) else {
            continue;
        };
        let id = artifact::module_identity(component, name);
        if !missing.remove(name) || !seen.insert(id.clone()) {
            failures.push(format!("duplicate source module {id}"));
            continue;
        }
        let directory = output.join(format!("unit-{i:06}"));
        match observe(id.clone(), &directory, row, target, true, &mut symbols) {
            Ok(unit) => units.push(unit),
            Err(error) => failures.push(format!("{id}: {error}")),
        }
    }
    failures.extend(
        missing
            .into_iter()
            .map(|name| format!("missing source module {name}")),
    );
    let complete = failures.is_empty() && !selected.is_empty();
    for (i, row) in dependencies.iter().enumerate() {
        let id = row["id"].as_str().unwrap_or_default().to_owned();
        if id.is_empty() || !seen.insert(id.clone()) {
            failures.push(format!("missing or duplicate dependency identity {id}"));
            continue;
        }
        let directory = output.join(format!("dependency-{i:06}"));
        match observe(id.clone(), &directory, row, target, false, &mut symbols) {
            Ok(unit) => units.push(unit),
            Err(error) => failures.push(format!("{id}: {error}")),
        }
    }
    let calls = bindings(&units, &symbols);
    json!({
        "schema":"ocore-native-nonlocal-control-inventory-v1",
        "scope":"All verified modules in supplied order. Calls from or into affected modules only. Candidates describe ordinary symbol and ABI selection only. Unresolved site counts retain the per-module callee classification.",
        "source_inventory_complete":complete,"provider_admission_complete":providers,
        "module_count":units.len(),
        "call_site_count":units.iter().map(|u|u.calls.len()).sum::<usize>(),
        "unresolved_call_site_count":units.iter().map(|u|u.unresolved).sum::<usize>(),
        "modules":units.iter().map(|u|json!({"unit":u.id,"module_file_sha256":u.sha256,
            "has_nonlocal_effects":u.affected,"call_site_count":u.calls.len(),
            "unresolved_call_site_count":u.unresolved})).collect::<Vec<_>>(),
        "calls":calls, "failures":failures,
        "provider_qualified":false,"control_closure_complete":false,"admitted":false
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::fixture;
    use super::*;

    fn provider(effect: bool, linkage: &str, width: u32) -> Vec<u8> {
        let mut module: Value =
            serde_json::from_slice(&fixture(false, false, false, false)).unwrap();
        let mut f = module["functions"][1].take();
        f["linkage"] = json!(linkage);
        f["control_effects"]["returns_twice"] = json!(effect);
        f["entry"] = json!(0);
        f["blocks"] = json!([{"id":0,"instructions":[],
              "terminator":{"op":"return","value":{"kind":"int","ty":0,"bits":"17"}}}]);
        module["functions"] = json!([f]);
        module["types"][0]["bits"] = json!(width);
        module["provenance"]["source_function_count"] = json!(1);
        serde_json::to_vec(&module).unwrap()
    }

    fn row(root: &Path, i: usize, bytes: &[u8]) -> Value {
        let directory = root.join(format!("unit-{i:06}"));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("module.native-ir.json");
        fs::write(&path, bytes).unwrap();
        let verification = directory.join("verification.json");
        let sha = digest(bytes);
        let receipt = serde_json::to_vec(&json!({"module_sha256":sha,"verified":true})).unwrap();
        fs::write(&verification, &receipt).unwrap();
        let id = format!("src-{i}");
        json!({"id":id,"verified":true,"lowered":false,"module":{"path":path,"sha256":sha},
               "input":{"sha256":"a".repeat(64)},
               "verification_receipt":verification,"verification_sha256":digest(&receipt),
               "nonlocal_control_requirements":collect(&id,bytes).unwrap()})
    }

    fn run(root: &Path, rows: &[Value]) -> Value {
        let selected = rows
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect();
        record("engine", root, &selected, rows, &[], true, false)
    }

    #[test]
    fn direct_calls_keep_site_declaration_and_selected_body_distinct() {
        for (site, declaration, definition) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let rows = [
                row(&root, 0, &fixture(declaration, site, false, false)),
                row(&root, 1, &provider(definition, "external", 64)),
            ];
            let report = run(&root, &rows);
            assert_eq!(report, run(&root, &rows));
            assert_eq!(report["source_inventory_complete"], true);
            assert_eq!(report["call_site_count"], 1);
            let call = &report["calls"][0];
            assert_eq!(
                call["candidate_unit"],
                artifact::module_identity("engine", "src-1")
            );
            assert_eq!(call["candidate_function_index"], 0);
            assert_eq!(call["raw_site_returns_twice"], site);
            assert_eq!(call["raw_declaration_returns_twice"], declaration);
            assert_eq!(
                call["same_module_effective_returns_twice"],
                site || declaration
            );
            assert_eq!(call["candidate_returns_twice"], definition);
            for gate in [
                "control_closure_complete",
                "provider_qualified",
                "admitted",
                "provider_admission_complete",
            ] {
                assert_eq!(report[gate], false);
            }
        }
    }

    #[test]
    fn candidates_require_retained_compatible_definitions() {
        for (linkage, width, second, candidate) in [
            ("private", 64, false, None),
            ("external", 32, false, None),
            ("external", 64, true, None),
            ("weak", 64, true, Some("src-2")),
            ("weak", 64, false, Some("src-1")),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let mut rows = vec![
                row(&root, 0, &fixture(true, false, false, false)),
                row(&root, 1, &provider(false, linkage, width)),
            ];
            if second {
                rows.push(row(&root, 2, &provider(false, "external", 64)));
            }
            let report = run(&root, &rows);
            assert_eq!(report["failures"], json!([]));
            assert_eq!(report["calls"].as_array().unwrap().len(), 1);
            assert_eq!(
                report["calls"][0]["candidate_unit"],
                json!(candidate.map(|id| artifact::module_identity("engine", id)))
            );
        }
    }

    #[test]
    fn rejected_replay_never_trusts_paths_or_loses_other_sites() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut rows = [
            row(&root, 0, &fixture(false, false, true, true)),
            row(&root, 1, &provider(false, "external", 64)),
            row(&root, 2, &provider(false, "external", 64)),
        ];
        fs::write(root.join("unit-000001/verification.json"), b"altered").unwrap();
        rows[2]["module"]["path"] = rows[1]["module"]["path"].clone();
        let selected = (0..4).map(|i| format!("src-{i}")).collect();
        let report = record("engine", &root, &selected, &rows, &[], true, false);
        assert_eq!(report["failures"].as_array().unwrap().len(), 3);
        assert_eq!(report["source_inventory_complete"], false);
        assert_eq!(report["module_count"], 1);
        assert_eq!(report["unresolved_call_site_count"], 1);
        assert!(report["calls"][0]["symbol"].is_null());
        assert!(report["calls"][0]["candidate_unit"].is_null());
        assert_eq!(report["admitted"], false);
    }

    #[test]
    fn embedded_bindings_are_profile_checked_and_require_stable_mir() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let rows = [row(&root, 0, &fixture(true, false, false, false))];
        let selected = BTreeSet::from(["src-0".into()]);
        let provider_id = artifact::module_identity("provider", "src-0");
        let dir = root.join("dependency-000000");
        fs::create_dir(&dir).unwrap();
        let path = dir.join("module.native-ir.json");
        let bytes = provider(false, "external", 64);
        fs::write(&path, &bytes).unwrap();
        let hash = digest(&bytes);
        let deps = [
            json!({"id":provider_id,"verification_mode":"in_process","sha256":hash,
                           "module":{"path":path,"sha256":hash}}),
        ];
        let run = || record("engine", &root, &selected, &rows, &deps, true, true);
        let normal = run();
        assert_eq!(normal["modules"][1]["unit"], provider_id);
        assert_eq!(normal["calls"][0]["candidate_unit"], provider_id);
        assert_eq!(normal["admitted"], false);
        fs::write(&path, [bytes.as_slice(), b"\n"].concat()).unwrap();
        let changed = run();
        assert_eq!(changed["failures"].as_array().unwrap().len(), 1);
        assert_eq!(changed["module_count"], 1);
        assert!(changed["calls"][0]["candidate_unit"].is_null());
        assert_eq!(changed["control_closure_complete"], false);
    }
}
