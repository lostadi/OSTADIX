//! Diagnostic join across verified source and supplied module inventories.
//! Candidates identify ordinary symbol and ABI matches only. A function
//! that calls a returns_twice declaration need not itself return twice.
use super::*;

#[path = "control_set/callback.rs"]
mod callback;
#[path = "control_set/exposure.rs"]
mod exposure;
#[path = "control_set/group.rs"]
pub(in super::super) mod group;

struct FunctionInfo {
    name: String,
    effects: ControlEffects,
    defined: bool,
    local: bool,
}

// Retain only identities and raw effects while streaming modules. Full MIR,
// operands and ABI plans remain in the exact per-unit files and requirements.
struct Unit {
    id: String,
    sha256: String,
    affected: bool,
    functions: Vec<FunctionInfo>,
    calls: Vec<Call>,
    unresolved: usize,
    callback: callback::Facts,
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
    observe_verified(id, &bytes, module, symbols)
}

fn observe_verified(
    id: String,
    bytes: &[u8],
    module: NativeModule,
    symbols: &mut Vec<Symbol>,
) -> Result<Unit> {
    let contracts = verified_symbol_contracts(&id, &module)?;
    let callback = callback::Facts::collect(&module);
    let local = collect_verified(&id, bytes, module)?;
    let mut functions = Vec::with_capacity(local.function_count);
    let mut calls = Vec::with_capacity(local.call_site_count);
    for function in local.functions {
        functions.push(FunctionInfo {
            name: function.symbol,
            effects: function.raw_declaration_effects,
            defined: function.definition_present,
            local: matches!(function.linkage.as_str(), "internal" | "private"),
        });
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
        callback,
    })
}

fn bindings(units: &[Unit], symbols: &[Symbol], stable: bool) -> (Vec<Value>, Value, Value) {
    // The same resolver handles local linkage, COMDAT, strong/weak selection
    // and ABI checks. Do not use its closed bit or feed this inventory back
    // into the admitting path. A reference alone is not declaration agreement.
    let (inventory, _) = resolve_bindings(symbols, BindingPurpose::ControlDiagnostics);
    let declarations: BTreeMap<_, _> = inventory["declarations"]
        .as_array()
        .expect("resolver emits declarations")
        .iter()
        // A generated helper can share a name with a source declaration
        // whose own ABI was incompatible with that same definition.
        .filter(|r| {
            !matches!(
                r["abi_adaptation"]["kind"].as_str(),
                Some("compiler_generated_interface" | "compiler_generated_floating_helper")
            )
        })
        .filter_map(|r| {
            Some((
                (r["unit"].as_str()?, r["symbol"].as_str()?),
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
    let mut definitions = BTreeMap::new();
    for (u, unit) in units.iter().enumerate() {
        for (f, function) in unit.functions.iter().enumerate().filter(|(_, f)| f.defined) {
            definitions.insert((unit.id.as_str(), function.name.as_str()), (u, f));
        }
    }
    let mut incoming = callback::Incoming::default();
    let mut graph = exposure::Graph::new(units, &inventory);
    let mut calls = Vec::new();
    for (u, unit) in units.iter().enumerate() {
        for (f, function) in unit
            .functions
            .iter()
            .enumerate()
            .filter(|(_, f)| !f.defined)
        {
            let name = function.name.as_str();
            if let Some(&provider) = declarations
                .get(&(unit.id.as_str(), name))
                .and_then(|&id| definitions.get(&(id, name)))
            {
                graph.declaration((u, f), provider);
            }
        }
        for (index, call) in unit.calls.iter().enumerate() {
            let caller = unit.functions[call.site.caller_function_index]
                .name
                .as_str();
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
                                || declarations.get(&(unit.id.as_str(), name)) == Some(&provider)
                        })
                        .and_then(|&provider| definitions.get(&(provider, name)))
                        .copied()
                }
                _ => None,
            };
            graph.call(u, index, candidate);
            if let Some(name) = call.callee.direct_symbol() {
                incoming
                    .entry(name)
                    .or_default()
                    .push((u, index, candidate));
            }
            if unit.affected || candidate.is_some_and(|(provider, _)| units[provider].affected) {
                calls.push(json!({
                    "unit":unit.id, "site":call.site, "symbol":call.callee.direct_symbol(),
                    "candidate_unit":candidate.map(|(provider,_)| &units[provider].id),
                    "candidate_function_index":candidate.map(|(_,i)| i),
                    "candidate_returns_twice":candidate.map(|(provider,i)| units[provider].functions[i].effects.returns_twice),
                    "raw_site_returns_twice":call.raw.map(|c|c.returns_twice),
                    "raw_declaration_returns_twice":call.declaration.map(|c|c.returns_twice),
                    "same_module_effective_returns_twice":call.effective
                }));
            }
        }
    }
    let mut exposure = graph.finish();
    if let Some(checks) = inventory.get("control_bindings") {
        // Keep effect comparisons even for displaced definitions and aliases
        // that have no unambiguous direct-call vertex in the exposure graph.
        exposure["control_bindings"] = checks.clone();
    }
    (
        calls,
        exposure,
        callback::bindings(units, symbols, &incoming, stable),
    )
}

pub(in super::super) struct Providers {
    pub admitted: bool,
    pub supplied_intact: bool,
}

pub(in super::super) fn record(
    component: &str,
    output: &Path,
    selected: &BTreeSet<String>,
    source: &[Value],
    dependencies: &[Value],
    stable: bool,
    providers: Providers,
) -> (Value, Value) {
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
    let (calls, exposure, callbacks) = bindings(
        &units,
        &symbols,
        complete && failures.is_empty() && providers.supplied_intact,
    );
    (
        json!({
            "schema":"ocore-native-nonlocal-control-inventory-v1",
            "scope":"All verified modules in supplied order. Direct call details cover affected modules. Exposure records possible paths over unambiguous ABI candidates across all modules. Unresolved site counts retain the per-module callee classification.",
            "source_inventory_complete":complete,"provider_admission_complete":providers.admitted,
            "module_count":units.len(),
            "call_site_count":units.iter().map(|u|u.calls.len()).sum::<usize>(),
            "unresolved_call_site_count":units.iter().map(|u|u.unresolved).sum::<usize>(),
            "modules":units.iter().map(|u|json!({"unit":u.id,"module_file_sha256":u.sha256,
                "has_nonlocal_effects":u.affected,"call_site_count":u.calls.len(),
                "unresolved_call_site_count":u.unresolved})).collect::<Vec<_>>(),
            "calls":calls, "exposure":exposure, "failures":failures,
            "provider_qualified":false,"control_closure_complete":false,"admitted":false
        }),
        callbacks,
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::fixture;
    use super::*;

    const SOURCE_ONLY: Providers = Providers {
        admitted: false,
        supplied_intact: true,
    };

    pub(super) fn provider(effect: bool, linkage: &str, width: u32) -> Vec<u8> {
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
        record("engine", root, &selected, rows, &[], true, SOURCE_ONLY).0
    }

    #[test]
    fn candidate_conflict_cannot_disappear_or_become_an_admitted_binding() {
        for (declared, supplied) in [(true, false), (false, true)] {
            let caller = NativeModule::from_json(&fixture(declared, false, false, false)).unwrap();
            let definition = NativeModule::from_json(&provider(supplied, "external", 64)).unwrap();
            let mut symbols_for_graph = verified_symbol_contracts("caller", &caller).unwrap();
            symbols_for_graph.extend(verified_symbol_contracts("provider", &definition).unwrap());
            let (report, issues) = resolve_symbols(&symbols_for_graph);
            assert!(!issues.is_empty());
            assert_eq!(report["closed"], false);
            let row = report["control_bindings"]
                .as_array()
                .unwrap()
                .last()
                .unwrap();
            assert_eq!(row["required"]["returns_twice"], declared);
            assert_eq!(row["candidate"]["returns_twice"], supplied);
            assert_eq!(row["compatible"], false);
            assert_eq!(symbols("caller", &caller).is_err(), declared);
            assert_eq!(symbols("provider", &definition).is_err(), supplied);
        }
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
            let graph = &report["exposure"];
            if declaration != definition {
                let binding = graph["control_bindings"]
                    .as_array()
                    .unwrap()
                    .last()
                    .unwrap();
                assert_eq!(binding["required"]["returns_twice"], declaration);
                assert_eq!(binding["candidate"]["returns_twice"], definition);
                assert_eq!(binding["compatible"], false);
            }
            let conflicts = graph["conflicts"].as_array().unwrap();
            assert_eq!(conflicts.len(), usize::from(declaration != definition));
            if let Some(conflict) = conflicts.first() {
                assert_eq!(conflict["declaration_returns_twice"], declaration);
                assert_eq!(conflict["candidate_returns_twice"], definition);
                assert_eq!(conflict["function_index"], 1);
            }
            let witness = &graph["witnesses"][0];
            assert_eq!(witness["unit"], call["unit"]);
            assert_eq!(witness["distance"], usize::from(definition));
            assert_eq!(
                witness["reason"],
                if definition { "caller" } else { "site" }
            );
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
        let report = record("engine", &root, &selected, &rows, &[], true, SOURCE_ONLY).0;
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
        let run = || {
            record(
                "engine",
                &root,
                &selected,
                &rows,
                &deps,
                true,
                Providers {
                    admitted: true,
                    supplied_intact: true,
                },
            )
            .0
        };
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

    // All modules below use the actual verified fixture schema and resolver.
    // The names only identify edges. No source symbol carries special semantics.
    fn caller(name: &str, edges: &[(&str, bool)]) -> Vec<u8> {
        let mut m: Value = serde_json::from_slice(&fixture(false, false, false, false)).unwrap();
        let mut function = m["functions"][0].take();
        let prototype = m["functions"][1].take();
        let instructions = &mut function["blocks"][0]["instructions"];
        let template = instructions[0].take();
        *instructions = json!([]);
        let mut functions = vec![Value::Null];
        for (index, &(callee, effect)) in edges.iter().enumerate() {
            let mut declaration = prototype.clone();
            declaration["name"] = json!(callee);
            declaration["control_effects"]["returns_twice"] = json!(effect);
            functions.push(declaration);
            let mut call = template.clone();
            call["operation"]["callee"]["name"] = json!(callee);
            call["result"]["id"] = json!(index + 1);
            instructions.as_array_mut().unwrap().push(call);
        }
        function["name"] = json!(name);
        functions[0] = function;
        m["provenance"]["source_function_count"] = json!(functions.len());
        m["functions"] = json!(functions);
        serde_json::to_vec(&m).unwrap()
    }

    #[test]
    fn reverse_paths_terminate_on_cycles_and_break_shortest_ties_in_caller_order() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        // left is visited before right, but the caller names right first.
        // The first outgoing site via slow is a longer path to left.
        let bodies = [
            caller(
                "root",
                &[("slow", false), ("right", false), ("left", false)],
            ),
            caller("left", &[("checkpoint", true), ("root", false)]),
            caller("right", &[("checkpoint", true)]),
            caller("slow", &[("left", false)]),
            caller("outer", &[("root", false)]),
            caller("island_a", &[("island_b", false)]),
            caller("island_b", &[("island_a", false)]),
        ];
        let rows = bodies
            .iter()
            .enumerate()
            .map(|(i, b)| row(&root, i, b))
            .collect::<Vec<_>>();
        let report = run(&root, &rows);
        assert_eq!(report["failures"], json!([]));
        let graph = &report["exposure"];
        assert_eq!(graph["candidate_edge_count"], 8);
        assert_eq!(graph["unbound_sites"].as_array().unwrap().len(), 2);
        let paths = graph["witnesses"].as_array().unwrap();
        assert_eq!(
            paths
                .iter()
                .map(|w| w["symbol"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["root", "left", "right", "slow", "outer"]
        );
        assert_eq!(paths[0]["distance"], 1);
        assert_eq!(paths[0]["site"]["instruction"], 1);
        assert_eq!(
            paths[0]["next_unit"],
            artifact::module_identity("engine", "src-2")
        );
        assert_eq!(paths[1]["reason"], "site");
        assert_eq!(paths[1]["distance"], 0);
        assert_eq!(paths[4]["distance"], 2);
        assert_eq!(paths[4]["next_unit"], paths[0]["unit"]);
        assert_eq!(report["modules"][4]["has_nonlocal_effects"], false);
        assert_eq!(graph["complete"], false);
        assert_eq!(graph["admitted"], false);
    }

    #[test]
    fn ambiguous_exports_and_indirect_calls_never_invent_paths() {
        for linkage in ["weak", "external"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let mut indirect: Value =
                serde_json::from_slice(&fixture(false, false, true, true)).unwrap();
            indirect["functions"][0]["name"] = json!("indirect");
            let rows = [
                row(&root, 0, &fixture(false, false, false, false)),
                row(&root, 1, &provider(true, linkage, 64)),
                row(&root, 2, &provider(false, linkage, 64)),
                row(&root, 3, &serde_json::to_vec(&indirect).unwrap()),
            ];
            let report = run(&root, &rows);
            let graph = &report["exposure"];
            assert_eq!(graph["candidate_edge_count"], 0);
            assert_eq!(graph["unbound_sites"][0]["reason"], "ambiguous");
            assert_eq!(graph["unbound_sites"][1]["reason"], "indirect");
            assert_eq!(graph["conflicts"], json!([]));
            assert_eq!(graph["witnesses"].as_array().unwrap().len(), 1);
            assert_eq!(graph["witnesses"][0]["reason"], "definition");
            assert_eq!(
                graph["witnesses"][0]["unit"],
                artifact::module_identity("engine", "src-1")
            );
        }
    }

    #[test]
    fn unused_external_declaration_conflicts_do_not_imply_a_call() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut body: Value = serde_json::from_slice(&provider(false, "external", 64)).unwrap();
        body["functions"][0]["name"] = json!("cold_checkpoint");
        let rows = [
            row(&root, 0, &fixture(false, false, false, true)),
            row(&root, 1, &serde_json::to_vec(&body).unwrap()),
        ];
        let report = run(&root, &rows);
        let graph = &report["exposure"];
        assert_eq!(graph["conflicts"][0]["symbol"], "cold_checkpoint");
        assert_eq!(graph["conflicts"][0]["function_index"], 2);
        assert_eq!(graph["witnesses"], json!([]));
    }

    #[test]
    fn generated_requirement_cannot_supply_the_declared_abi() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let source = row(&root, 0, &fixture(true, false, false, false));
        let definition = row(&root, 1, &provider(false, "external", 32));
        let target = &source["nonlocal_control_requirements"]["source_target"];
        let mut symbols = Vec::new();
        let units = [&source, &definition]
            .into_iter()
            .enumerate()
            .map(|(i, r)| {
                observe(
                    format!("unit-{i}"),
                    &root.join(format!("unit-{i:06}")),
                    r,
                    target,
                    true,
                    &mut symbols,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        // Simulate a separately required compiler helper with the provider's
        // i32 contract. The source declaration itself still requires i64.
        let mut generated = symbols
            .iter()
            .find(|s| s.name == "original_checkpoint" && s.definition)
            .unwrap()
            .clone();
        generated.unit = units[0].id.clone();
        generated.definition = false;
        generated.blocks.clear();
        generated.abi_adaptation = Some(json!({"kind":"compiler_generated_floating_helper"}));
        symbols.push(generated);
        let (calls, graph, _) = bindings(&units, &symbols, true);
        assert!(calls[0]["candidate_unit"].is_null());
        assert_eq!(graph["candidate_edge_count"], 0);
        assert_eq!(graph["conflicts"], json!([]));
    }

    // The receiver invokes its parameter in a function with a returns_twice
    // call. One translation unit supplies a local literal directly and the
    // other forwards an argument via a hidden function in another module.
    fn callback_modules() -> Vec<Value> {
        let base: Value = serde_json::from_slice(&fixture(true, false, true, false)).unwrap();
        let mut receiver = base["functions"][0].clone();
        receiver["name"] = json!("receive");
        receiver["visibility"] = json!("hidden");
        let mut declaration = receiver.clone();
        declaration["entry"] = Value::Null;
        declaration["blocks"] = json!([]);
        let save = json!({"result":{"id":2,"ty":0},"operation":{
             "op":"call","callee":{"kind":"symbol","ty":1,"name":"original_checkpoint"},
             "signature":base["functions"][1]["signature"],"args":[]}});
        receiver["blocks"][0]["instructions"]
            .as_array_mut()
            .unwrap()
            .insert(0, save);
        let send = |name: &str, target: &str, argument: Value| {
            let mut function = base["functions"][0].clone();
            function["name"] = json!(name);
            function["blocks"][0]["instructions"][0]["operation"] = json!({
                "op":"call","callee":{"kind":"symbol","ty":1,"name":target},
                "signature":declaration["signature"],"args":[argument]});
            function
        };
        let module = |functions: Value| {
            let mut m = base.clone();
            m["provenance"]["source_function_count"] = json!(functions.as_array().unwrap().len());
            m["functions"] = functions;
            m
        };
        let mut bridge = send("bridge", "receive", json!({"kind":"value","id":0}));
        bridge["visibility"] = json!("hidden");
        let leaf: Value = serde_json::from_slice(&provider(false, "internal", 64)).unwrap();
        let mut callback = leaf["functions"][0].clone();
        callback["name"] = json!("task");
        let producer = |name: &str, target: &str| {
            let mut callee = declaration.clone();
            callee["name"] = json!(target);
            let caller = send(name, target, json!({"kind":"symbol","ty":1,"name":"task"}));
            module(json!([caller, callee, callback]))
        };
        vec![
            module(json!([receiver, base["functions"][1]])),
            module(json!([bridge, declaration])),
            producer("origin", "bridge"),
            producer("direct", "receive"),
        ]
    }

    fn callback_check(modules: &[Value], stable: bool) -> Value {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let rows = modules
            .iter()
            .enumerate()
            .map(|(i, m)| row(&root, i, &serde_json::to_vec(m).unwrap()))
            .collect::<Vec<_>>();
        let selected = rows
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect();
        let (control, callbacks) =
            record("engine", &root, &selected, &rows, &[], stable, SOURCE_ONLY);
        assert_eq!(control["admitted"], false);
        assert_eq!(control["control_closure_complete"], false);
        assert_eq!(
            control["exposure"]["unbound_sites"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["reason"] == "indirect")
                .count(),
            1
        );
        assert_eq!(callbacks["admitted"], false);
        assert_eq!(callbacks["provider_qualified"], false);
        assert_eq!(callbacks["control_closure_complete"], false);
        assert_eq!(callbacks["sites"].as_array().unwrap().len(), 1);
        callbacks
    }

    fn reject_callback(modules: &[Value], stable: bool) {
        let report = callback_check(modules, stable);
        assert!(report.get("pointer_transfers").is_none());
        let result = &report["sites"][0];
        assert!(result["binding"].is_null(), "{result}");
        assert!(result["failure"].is_string());
    }

    #[test]
    fn callback_values_bind_all_sites_and_keep_local_names_distinct() {
        let modules = callback_modules();
        let report = callback_check(&modules, true);
        // These older inputs carry no per-function subtarget evidence.
        assert_eq!(report["pointer_transfers"], json!([]));
        let site = &report["sites"][0];
        assert_eq!(site["failure"], Value::Null, "{site}");
        assert_eq!(site["site"]["instruction"], 1);
        assert_eq!(site["binding"]["parameter"], 0);
        assert_eq!(site["binding"]["argument_origins"], json!([]));
        let edges = site["binding"]["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3);
        assert_eq!(edges[0]["origin"]["forwarded_parameter"], 0);
        let targets = site["binding"]["targets"].as_array().unwrap();
        assert_eq!(targets.len(), 2);
        assert_ne!(targets[0]["unit"], targets[1]["unit"]);
        for (index, target) in targets.iter().enumerate() {
            assert_eq!(target["symbol"], "task");
            assert_eq!(target["function_index"], 2);
            assert_eq!(
                target["module_file_sha256"],
                digest(&serde_json::to_vec(&modules[index + 2]).unwrap())
            );
        }
        let mut changes = modules.clone();
        changes[2]["name"] = json!("another-module");
        let changed = callback_check(&changes, true);
        assert_ne!(
            report["ordered_module_identities_sha256"],
            changed["ordered_module_identities_sha256"]
        );
        assert_ne!(site["binding"], changed["sites"][0]["binding"]);
    }

    #[test]
    fn callback_receiver_named_only_in_another_calls_constraint_stops_binding() {
        let mut modules = callback_modules();
        let producer = &mut modules[3];
        let mut extra = producer["functions"][0].clone();
        extra["name"] = json!("extra");
        let call = &mut extra["blocks"][0]["instructions"][0]["operation"];
        call["callee"]["name"] = json!("direct");
        call["args"] = json!([{"kind":"value","id":0}]);
        extra["call_target_constraints"] = json!([{
            "site":{"function":"extra","block":0,"instruction":0,"instruction_count":1,"source_instruction":0},
            "callees":["direct"]
        }]);
        producer["functions"].as_array_mut().unwrap().push(extra);
        producer["provenance"]["source_function_count"] = json!(4);
        let control = callback_check(&modules, true);
        assert!(control["sites"][0]["binding"].is_object(), "{control}");
        modules[3]["functions"][3]["call_target_constraints"][0]["callees"] =
            json!(["direct", "receive"]);
        let changed = callback_check(&modules, true);
        assert!(changed["sites"][0]["binding"].is_null());
        assert_eq!(
            changed["sites"][0]["failure"],
            "receiver named by a call target constraint"
        );
    }

    #[test]
    fn callback_origins_follow_positions_not_value_ids_or_pointer_types() {
        let mut modules = callback_modules();
        // Receive a callback and two opaque pointers. Deliberately use SSA
        // IDs that differ from the positions in the receiver signature.
        for (unit, function) in [(0, 0), (1, 1), (3, 1), (2, 2), (3, 2)] {
            let f = &mut modules[unit]["functions"][function];
            f["signature"]["params"] = json!([1, 1, 1]);
            f["params"] = json!([{"id":0,"ty":1},{"id":7,"ty":1},{"id":3,"ty":1}]);
        }
        for unit in [1, 3] {
            let op =
                &mut modules[unit]["functions"][0]["blocks"][0]["instructions"][0]["operation"];
            op["signature"]["params"] = json!([1, 1, 1]);
            op["args"]
                .as_array_mut()
                .unwrap()
                .extend([json!({"kind":"null","ty":1}), json!({"kind":"null","ty":1})]);
        }
        for (first, last, left, right) in [(7, 3, 1, 2), (3, 7, 2, 1), (7, 7, 1, 1)] {
            let op = &mut modules[0]["functions"][0]["blocks"][0]["instructions"][1]["operation"];
            op["signature"]["params"] = json!([1, 1, 1]);
            op["args"] = json!([{"kind":"value","id":first},{"kind":"null","ty":1},
                                 {"kind":"value","id":last}]);
            let report = callback_check(&modules, true);
            let binding = &report["sites"][0]["binding"];
            assert_eq!(
                binding["argument_origins"],
                json!([{"forwarded_parameter":left},null,{"forwarded_parameter":right}]),
                "{report}"
            );
        }
        // A local function address used as data belongs to this receiver's
        // module, regardless of identical private names in other modules.
        let local = modules[2]["functions"][2].clone();
        modules[0]["functions"].as_array_mut().unwrap().push(local);
        modules[0]["provenance"]["source_function_count"] = json!(3);
        modules[0]["functions"][0]["blocks"][0]["instructions"][1]["operation"]["args"][1] =
            json!({"kind":"symbol","ty":1,"name":"task"});
        let report = callback_check(&modules, true);
        let binding = &report["sites"][0]["binding"];
        assert_eq!(
            binding["argument_origins"][1],
            json!({"local_function_index":2}),
            "{report}"
        );
        assert_eq!(binding["targets"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn pointer_transfers_require_exact_direct_operands_and_matching_abis() {
        let mut modules = callback_modules();
        // These additional functions have no path to the protected call.
        // Check both a local definition and a hidden cross-unit declaration.
        let abi = json!({"target_cpu":"x86-64",
                         "target_features":"+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"});
        let signature = json!({"params":[1,0,1],"result":0,"abi":"c","variadic":false,
                               "param_attributes":[[],[],[]]});
        let body = json!({"name":"z_hidden","linkage":"external","visibility":"hidden",
            "signature":signature, "source_abi":abi,
            "params":[{"id":7,"ty":1},{"id":0,"ty":0},{"id":5,"ty":1}],
            "entry":0,"blocks":[{"id":0,"instructions":[],
                "terminator":{"op":"return","value":{"kind":"int","ty":0,"bits":"17"}}}]});
        let mut declaration = body.clone();
        declaration["blocks"] = json!([]);
        declaration["entry"] = Value::Null;
        let mut local = body.clone();
        local["name"] = json!("a_local");
        local["linkage"] = json!("internal");
        local["visibility"] = json!("default");
        let mut caller = local.clone();
        caller["name"] = json!("send");
        caller["linkage"] = json!("private");
        // Reverse lexical order and pass pointers in different slots. The
        // intervening integer and a literal null are never pointer transfers.
        let call = |name: &str, id: usize, first: Value| {
            json!({"result":{"id":id,"ty":0},
            "operation":{"op":"call","callee":{"kind":"symbol","ty":1,"name":name},
                "signature":signature,"args":[first,{"kind":"value","id":0},{"kind":"value","id":7}]}})
        };
        caller["blocks"][0]["instructions"] = json!([
            call("z_hidden", 1, json!({"kind":"value","id":5})),
            call("a_local", 2, json!({"kind":"null","ty":1}))
        ]);
        let mut sender = modules[3].clone();
        sender["functions"] = json!([caller, declaration, local]);
        let mut remote = sender.clone();
        remote["functions"] = json!([body]);
        remote["provenance"]["source_function_count"] = json!(1);
        modules.extend([sender.clone(), remote, sender]);
        let report = callback_check(&modules, true);
        let rows = report["pointer_transfers"].as_array().unwrap();
        assert_eq!(rows.len(), 6);
        let identity = |unit: usize, index: usize| {
            json!({
            "unit":artifact::module_identity("engine", &format!("src-{unit}")),
            "module_file_sha256":digest(&serde_json::to_vec(&modules[unit]).unwrap()),
            "function_index":index,"symbol":modules[unit]["functions"][index]["name"]})
        };
        for (u, group) in [4, 6].into_iter().zip(rows.chunks_exact(3)) {
            // Independently computed System V (ptr, i64, ptr) -> i64 plan.
            let expected = |instruction, receiver: Value, from, to| {
                json!({
                "caller":identity(u,0),"receiver":receiver,
                "site":{"caller_function_index":0,"block":0,"instruction":instruction,"kind":"call"},
                "from_parameter":from,"to_parameter":to,
                "contract_sha256":"6c23ebed5a1cf32e721fe05d8f7329b7e370889e9647a24a42f3f387806cb5bc"})
            };
            assert_eq!(
                group,
                [
                    expected(0, identity(5, 0), 2, 0),
                    expected(0, identity(5, 0), 0, 2),
                    expected(1, identity(u, 2), 0, 2),
                ]
            );
        }
        reject_callback(&modules, false);
        for (u, f, key, replacement, remaining) in [
            (4, 0, "source_abi", Value::Null, 3),
            (4, 1, "source_abi", json!({"target_cpu":"x86-64"}), 4),
            (
                5,
                0,
                "source_abi",
                json!({"target_cpu":"x86-64","target_features":"+sse2"}),
                2,
            ),
            (5, 0, "visibility", json!("default"), 2),
            (5, 0, "control_effects", json!({"returns_twice":true}), 2),
            (
                4,
                0,
                "call_target_constraints",
                json!([{
                    "site":{"function":"send","block":0,"instruction":0,"instruction_count":1,"source_instruction":0},
                    "callees":["z_hidden"]
                }]),
                3,
            ),
        ] {
            let mut changed = modules.clone();
            changed[u]["functions"][f][key] = replacement;
            let result = callback_check(&changed, true);
            assert!(result["sites"][0]["binding"].is_object());
            assert_eq!(
                result["pointer_transfers"].as_array().unwrap().len(),
                remaining,
                "{u}/{f} {key}"
            );
        }
        let count = |changed: &[Value]| {
            let result = callback_check(changed, true);
            assert!(result["sites"][0]["binding"].is_object());
            result["pointer_transfers"].as_array().unwrap().len()
        };
        let mut mismatch = modules.clone();
        mismatch[5]["functions"][0]["signature"]["params"][1] = json!(1);
        mismatch[5]["functions"][0]["params"][1]["ty"] = json!(1);
        assert_eq!(count(&mismatch), 2);
        let mut alias = modules.clone();
        alias[5]["types"]
            .as_array_mut()
            .unwrap()
            .push(json!({"kind":"function","signature":signature}));
        alias[5]["aliases"] =
            json!([{"name":"alternate","ty":2,"aliasee":"z_hidden","linkage":"external"}]);
        alias[5]["provenance"]["source_alias_count"] = json!(1);
        assert_eq!(count(&alias), 2);
        // A pointer resulting from freeze is no longer the original SSA parameter.
        let mut transformed = modules;
        let ops = transformed[4]["functions"][0]["blocks"][0]["instructions"]
            .as_array_mut()
            .unwrap();
        ops[0]["operation"]["args"][0]["id"] = json!(9);
        ops.insert(0, json!({"result":{"id":9,"ty":1},"operation":{"op":"freeze","value":{"kind":"value","id":5}}}));
        assert_eq!(count(&transformed), 5);
    }

    #[test]
    fn callback_values_reject_unknown_sources_and_incomplete_forwarding() {
        let modules = callback_modules();
        reject_callback(&modules, false);
        reject_callback(&modules[..1], true);
        reject_callback(&modules[..2], true);
        let mut changed = modules.clone();
        changed[1]["functions"][0]["blocks"][0]["instructions"][0]["operation"]["args"][0] =
            json!({"kind":"null","ty":1});
        reject_callback(&changed, true);
        // A self-cycle cannot justify itself via the other, literal edge.
        let mut changed = modules;
        let mut recurse = changed[1]["functions"][0]["blocks"][0]["instructions"][0].clone();
        recurse["operation"]["callee"]["name"] = json!("bridge");
        recurse["result"]["id"] = json!(2);
        changed[1]["functions"][0]["blocks"][0]["instructions"]
            .as_array_mut()
            .unwrap()
            .push(recurse);
        reject_callback(&changed, true);
    }

    #[test]
    fn callback_values_reject_preemption_address_uses_and_duplicate_bodies() {
        let modules = callback_modules();
        for field in ["visibility", "linkage"] {
            let mut changed = modules.clone();
            changed[0]["functions"][0][field] = json!(if field == "visibility" {
                "default"
            } else {
                "weak"
            });
            reject_callback(&changed, true);
        }
        let mut duplicate = modules.clone();
        duplicate.push(modules[1].clone());
        reject_callback(&duplicate, true);
        let mut addressed = modules.clone();
        addressed[3]["functions"][0]["blocks"][0]["instructions"][0]["operation"]["args"][0]
            ["name"] = json!("receive");
        reject_callback(&addressed, true);
        let mut global = modules.clone();
        global[3]["globals"] = json!([{"name":"slot","ty":1,"linkage":"internal","alignment":8,
            "constant":false,"thread_local":false,"initializer":{"bytes":[0,0,0,0,0,0,0,0],
              "relocations":[{"offset":0,"width":64,"symbol":"receive","addend":0}]}}]);
        global[3]["provenance"]["source_global_count"] = json!(1);
        reject_callback(&global, true);
        let mut alias = modules;
        let sig = alias[0]["functions"][0]["signature"].clone();
        alias[0]["types"]
            .as_array_mut()
            .unwrap()
            .push(json!({"kind":"function","signature":sig}));
        alias[0]["aliases"] =
            json!([{"name":"also_receive","ty":2,"aliasee":"receive","linkage":"external"}]);
        alias[0]["provenance"]["source_alias_count"] = json!(1);
        reject_callback(&alias, true);
    }

    #[test]
    fn callback_values_do_not_discard_failed_or_conflicting_supplied_dependencies() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let rows = callback_modules()
            .iter()
            .enumerate()
            .map(|(i, m)| row(&root, i, &serde_json::to_vec(m).unwrap()))
            .collect::<Vec<_>>();
        let selected = rows
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect();
        // A failed load can leave no dependency rows. A transitive conflict
        // can survive package admission and leave a unique-looking first row.
        let name = artifact::module_identity("provider", "src-0");
        let path = root.join("dependency-000000").join("module.native-ir.json");
        let native = provider(false, "external", 64);
        let hash = digest(&native);
        fs::create_dir(path.parent().unwrap()).unwrap();
        fs::write(&path, &native).unwrap();
        let deps = [
            json!({"id":name,"verification_mode":"in_process","sha256":hash,
                         "module":{"path":path,"sha256":hash}}),
        ];
        for admitted in [false, true] {
            let rows_left = if admitted { deps.as_slice() } else { &[] };
            let run = |supplied_intact| {
                record(
                    "engine",
                    &root,
                    &selected,
                    &rows,
                    rows_left,
                    true,
                    Providers {
                        admitted,
                        supplied_intact,
                    },
                )
            };
            let (before, complete) = run(true);
            let (after, failed) = run(false);
            assert_eq!(before, after);
            assert_eq!(before["source_inventory_complete"], true);
            assert_eq!(complete["supplied_modules_intact"], true);
            assert!(complete["sites"][0]["binding"].is_object());
            assert_eq!(failed["supplied_modules_intact"], false);
            assert!(failed["sites"][0]["binding"].is_null());
            assert!(failed["sites"][0]["failure"].is_string());
        }
    }

    #[test]
    fn callback_values_require_compatible_abi_and_control_at_every_edge() {
        let modules = callback_modules();
        let mut wrong = modules.clone();
        wrong[2]["types"]
            .as_array_mut()
            .unwrap()
            .push(json!({"kind":"int","bits":32}));
        wrong[2]["functions"][2]["signature"]["result"] = json!(2);
        wrong[2]["functions"][2]["blocks"][0]["terminator"]["value"]["ty"] = json!(2);
        reject_callback(&wrong, true);
        for (unit, function) in [(2, 1), (2, 2), (1, 0)] {
            let mut changed = modules.clone();
            changed[unit]["functions"][function]["control_effects"]["returns_twice"] = json!(true);
            reject_callback(&changed, true);
        }
        let mut changed = modules;
        changed[2]["functions"][0]["blocks"][0]["instructions"][0]["operation"]
            ["control_effects"] = json!({"returns_twice":true});
        reject_callback(&changed, true);
    }
}
