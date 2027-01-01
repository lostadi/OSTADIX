//! Join original source units for diagnostics while nonlocal providers remain
//! unresolved. The input includes pending units, so it can never be an order,
//! artifact, native symbol closure or execution input.
use super::*;

#[derive(Default)]
struct Group {
    target: Option<Value>,
    units: Vec<Unit>,
    symbols: Vec<Symbol>,
    members: Vec<Value>,
}

impl Group {
    fn push(
        &mut self,
        component: &str,
        name: &str,
        bytes: &[u8],
        input_sha256: &str,
        pending: bool,
    ) -> Result<()> {
        let module = NativeModule::from_json(bytes).map_err(|e| anyhow::anyhow!(e.message))?;
        if module.provenance.input_sha256 != input_sha256
            || module.has_nonlocal_control_effects() != pending
        {
            bail!("different source identity or pending control status");
        }
        let target = serde_json::to_value(&module.target)?;
        if self.target.as_ref().is_some_and(|known| known != &target) {
            bail!("different group target profile");
        }
        let id = artifact::module_identity(component, name);
        let unit = observe_verified(id, bytes, module, &mut self.symbols)?;
        self.target.get_or_insert(target);
        self.members.push(json!({
            "component":component, "source_id":name, "unit":unit.id,
            "input_sha256":input_sha256, "module_file_sha256":unit.sha256,
            "pending_control":pending
        }));
        self.units.push(unit);
        Ok(())
    }

    fn append(&mut self, name: &str, stage: &StagedComponent) -> Result<()> {
        stage.check_inventory_inputs()?;
        // Restore capture order after staging separated the two sets. This
        // order only identifies candidates, including ambiguous weak ones.
        let modules: BTreeMap<_, _> = stage
            .modules
            .iter()
            .map(|(id, bytes)| (id.as_str(), (bytes, false)))
            .chain(
                stage
                    .pending_control
                    .iter()
                    .map(|(id, bytes)| (id.as_str(), (bytes, true))),
            )
            .collect();
        for source in array(&stage.capture, "units")? {
            let id = string(source, "id")?;
            if stage.selected.contains(id) {
                let (bytes, pending) = modules[id];
                let input = &stage.original_inputs[id].1;
                self.push(name, id, bytes, &digest(input), pending)
                    .with_context(|| format!("cannot join {name}/{id}"))?;
            }
        }
        Ok(())
    }

    fn report(self, failures: Vec<String>) -> Value {
        let complete = failures.is_empty() && !self.units.is_empty();
        let mut report = json!({
            "schema":"ocore-native-group-control-candidates-v1",
            "scope":"Plan and capture order. Ordinary ABI candidates only. The count covers all calls. The list covers calls affected by nonlocal control. Link membership, jump buffers, frame lifetimes and cleanup remain unverified.",
            "modules":self.members, "module_count":self.units.len(),
            "source_inventory_complete":complete, "failures":failures,
            "provider_qualified":false, "control_closure_complete":false, "admitted":false
        });
        if complete {
            let (calls, exposure, callbacks) = bindings(&self.units, &self.symbols, true);
            report["target"] = json!(self.target);
            report["call_site_count"] =
                json!(self.units.iter().map(|u| u.calls.len()).sum::<usize>());
            report["calls"] = Value::Array(calls);
            report["exposure"] = exposure;
            report["callbacks"] = callbacks;
        }
        report
    }
}

pub(in super::super::super) fn record<'a>(
    components: impl Iterator<Item = (&'a str, Option<&'a StagedComponent>)>,
    input_failures: &[String],
) -> Value {
    let mut group = Group::default();
    let mut failures = input_failures.to_vec();
    let mut seen = BTreeSet::new();
    for (name, stage) in components {
        if !seen.insert(name) {
            failures.push(format!("duplicate component {name}"));
        } else if let Some(stage) = stage {
            if let Err(error) = group.append(name, stage) {
                failures.push(format!("{name}: {error:#}"));
            }
        } else {
            failures.push(format!(
                "{name}: missing independently checked original units"
            ));
        }
    }
    group.report(failures)
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::fixture;
    use super::super::tests::provider;
    use super::*;

    fn stage(definition: bool, width: u32) -> Group {
        let mut group = Group::default();
        let source = "a".repeat(64);
        group
            .push(
                "engine",
                "unit",
                &fixture(true, false, false, false),
                &source,
                true,
            )
            .unwrap();
        group
            .push(
                "library",
                "unit",
                &provider(definition, "external", width),
                &source,
                definition,
            )
            .unwrap();
        group
    }

    #[test]
    fn original_effects_and_conflicts_are_diagnostic_only() {
        for definition in [true, false] {
            let result = stage(definition, 64).report(Vec::new());
            assert_eq!(result["source_inventory_complete"], true);
            assert_eq!(result["module_count"], 2);
            assert_eq!(result["modules"][0]["pending_control"], true);
            assert_eq!(result["modules"][1]["pending_control"], definition);
            let call = &result["calls"][0];
            assert_eq!(call["unit"], artifact::module_identity("engine", "unit"));
            assert_eq!(
                call["candidate_unit"],
                artifact::module_identity("library", "unit")
            );
            assert_eq!(call["candidate_returns_twice"], definition);
            assert_eq!(call["raw_declaration_returns_twice"], true);
            let conflicts = result["exposure"]["conflicts"].as_array().unwrap();
            assert_eq!(conflicts.len(), usize::from(!definition));
            for report in [&result, &result["callbacks"]] {
                for key in ["admitted", "control_closure_complete", "provider_qualified"] {
                    assert_eq!(report[key], false);
                }
            }
        }
        let incompatible = stage(true, 32).report(Vec::new());
        assert!(incompatible["calls"][0]["candidate_unit"].is_null());
    }

    #[test]
    fn partial_groups_keep_evidence_without_presenting_a_join() {
        let report = stage(true, 64).report(vec!["incomplete component".to_string()]);
        assert_eq!(report["module_count"], 2);
        assert_eq!(report["source_inventory_complete"], false);
        assert_eq!(report["failures"], json!(["incomplete component"]));
        for key in ["calls", "exposure", "callbacks"] {
            assert!(report.get(key).is_none());
        }
        let drift = record(std::iter::empty(), &["recipe changed".into()]);
        assert_eq!(drift["failures"], json!(["recipe changed"]));
        assert_eq!(drift["source_inventory_complete"], false);
        assert!(drift.get("calls").is_none());
        let missing = record([("engine", None), ("engine", None)].into_iter(), &[]);
        assert_eq!(missing["failures"].as_array().unwrap().len(), 2);
        assert_eq!(missing["admitted"], false);
    }

    #[test]
    fn pending_and_source_identity_must_match_the_verified_module() {
        let mut group = Group::default();
        let original = fixture(true, false, false, false);
        for (source, pending) in [("a", false), ("b", true)] {
            assert!(group
                .push("caller", "unit", &original, &source.repeat(64), pending)
                .is_err());
        }
        assert!(group.members.is_empty());
        assert!(group.symbols.is_empty());
        assert!(group.units.is_empty());
    }
}
