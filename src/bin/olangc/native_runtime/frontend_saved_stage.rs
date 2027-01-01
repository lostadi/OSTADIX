//! Paired Clang saved-stage comparison for frontend diagnostics only.
//! No admitted capture, source consumption authority or imported module.
use super::*;
use source_action::{
    MixedCaptureOutcome, MixedCapturePolicy, MixedInputPin, MixedUnitRepresentation,
};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const CPP: &str = "clang-owned-cpp-assembly-v1";

pub(super) struct Plan {
    pub(super) python: PathBuf,
    interpreter: Value,
    recipe: Value,
    members: BTreeMap<String, Value>,
}

fn pin(record: &Value) -> Result<MixedInputPin> {
    MixedInputPin::declared(
        string(record, "path")?.into(),
        record["bytes"].as_u64().context("missing pin length")?,
        string(record, "sha256")?.to_owned(),
    )
}

fn evidence(path: &Path) -> Result<Value> {
    if !path.is_file() || path.canonicalize()? != path {
        bail!(
            "paired capture evidence is not a physical file: {}",
            path.display()
        );
    }
    artifact_record(path)
}

fn write_policy(path: &Path, value: &Value) -> Result<(Value, Vec<u8>)> {
    let raw = serde_json::to_vec_pretty(value)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(&raw)?;
    Ok((
        json!({"path":path,"bytes":raw.len(),"sha256":digest(&raw)}),
        raw,
    ))
}

impl Plan {
    /// Freeze membership and the exact requested command sequence before the
    /// build allocates random event IDs. These commands describe compile order
    /// only and carry no native archive or link order meaning.
    pub(super) fn hold(
        bytes: &[u8],
        source: &Path,
        target: &str,
        selected: Option<&Path>,
    ) -> Result<Self> {
        let recipe = provider_order::checked_json(bytes)?;
        let policy = &recipe["toolchain"]["clang_owned_cpp_assembly"];
        let coverage = &recipe["coverage"];
        let required = array(coverage, "required_units")?;
        let pins = array(policy, "source_files")?;
        if policy["policy"] != CPP
            || policy["source_root"] != json!(source)
            || policy["target_triple"] != target
            || recipe["source"]["revision"].as_str().is_none()
            || coverage["require_full_unit_inventory"] != true
            || required.is_empty()
            || required.len() != pins.len()
        {
            bail!("paired diagnostics require the exact target, source checkout and complete declared assembly inventory");
        }
        let mut names = BTreeSet::new();
        let mut members = BTreeMap::new();
        let mut paths = BTreeSet::new();
        let commands = array(&recipe, "commands")?;
        for row in required {
            let step = string(row, "build_step")?;
            let relative = string(row, "source")?;
            let path = source.join(relative);
            let id = string(row, "id")?;
            if id.is_empty()
                || !names.insert(id)
                || step.is_empty()
                || members.contains_key(step)
                || row["kind"] != "clang"
                || row["role"] != "runtime"
                || row["representation"] != "configured-assembly"
                || row["target_triple"] != target
                || !relative.ends_with(".S")
                || Path::new(relative).is_absolute()
                || !path.is_file()
                || !path.starts_with(source)
                || path.canonicalize()? != path
                || !paths.insert(path.clone())
            {
                bail!("invalid or duplicate paired assembly declaration: {id}");
            }
            let mut original = pins
                .iter()
                .find(|pin| pin["path"] == relative)
                .context("missing declared .S source")?
                .clone();
            original["path"] = json!(path);
            checked_evidence(&original)?;
            let matches = commands
                .iter()
                .filter(|cmd| cmd["name"] == step)
                .collect::<Vec<_>>();
            let [command] = matches.as_slice() else {
                bail!("paired assembly step must be unique: {step}")
            };
            let argv = array(command, "argv")?;
            if argv.first() != Some(&json!("{cc}"))
                || argv.get(1) != Some(&json!("--no-default-config"))
                || argv.last() != Some(&original["path"])
                || argv.iter().filter(|arg| **arg == "-save-temps=obj").count() != 1
            {
                bail!("missing direct paired Clang command or saved stage: {step}");
            }
            members.insert(
                step.to_owned(),
                json!({"id":id,"source":original,"relative":relative,"argv":&argv[1..]}),
            );
        }
        let python =
            which::which(selected.unwrap_or_else(|| Path::new("python3")))?.canonicalize()?;
        Ok(Self {
            interpreter: artifact_record(&python)?,
            python,
            recipe,
            members,
        })
    }

    fn steps(
        &self,
        report: &Value,
        receipt: &Value,
    ) -> Result<BTreeMap<String, (usize, u64, u64)>> {
        let commands = array(&self.recipe, "commands")?;
        let steps = array(report, "build_steps")?;
        if steps.len() != commands.len() {
            bail!("paired build step count differs");
        }
        let journal = Path::new(string(receipt, "capture_directory")?);
        let directory = Path::new(string(&receipt["recipe"], "path")?)
            .parent()
            .context("missing recipe directory")?;
        let mut bounds = BTreeMap::new();
        let mut previous = 0;
        for (index, (step, command)) in steps.iter().zip(commands).enumerate() {
            let name = string(command, "name")?;
            let argv = array(command, "argv")?
                .iter()
                .map(|arg| match arg.as_str() {
                    Some("{cc}") => json!(journal.join("wrappers/cc")),
                    Some("{output}") => json!(journal),
                    Some(text) if text.starts_with("{recipe_dir}/") => {
                        json!(directory.join(&text["{recipe_dir}/".len()..]))
                    }
                    _ => arg.clone(),
                })
                .collect::<Vec<_>>();
            let log = journal.join(format!("build-{index}.log"));
            let start = step["started_ns"]
                .as_u64()
                .context("missing paired step start")?;
            let finish = step["finished_ns"]
                .as_u64()
                .context("missing paired step end")?;
            if step["name"] != name
                || step.get("index").is_some()
                || array(step, "argv")? != &argv
                || step["cwd"] != receipt["build"]
                || step["exit_code"] != 0
                || step["log"] != json!(log)
                || step["log_artifact"] != evidence(&log)?
                || start < previous
                || finish < start
                || bounds
                    .insert(name.to_owned(), (index, start, finish))
                    .is_some()
            {
                bail!("paired build command, order or log differs at step {index}");
            }
            previous = finish;
        }
        Ok(bounds)
    }

    /// Require a bijection to preselected declarations. Event filename order
    /// and generated IDs are local to this fresh build.
    fn bind(&self, report: &Value, receipt: &Value) -> Result<BTreeSet<String>> {
        let events = array(report, "invocations")?;
        let worker = &report["capture_worker"];
        let policy = &self.recipe["toolchain"]["clang_owned_cpp_assembly"];
        let target = &policy["target_triple"];
        if report["schema"] != "ocore-runtime-capture-v2"
            || &receipt["requested_target"] != target
            || report["source"]["clean_at_start"] != true
            || report["source"]["revision"] != self.recipe["source"]["revision"]
            || report["source"]["path"] != policy["source_root"]
            || report["build"] != receipt["build"]
            || report["capture_complete"] != true
            || report["unit_inventory_complete"] != true
            || report["ocore_lowering_complete"] != false
            || report["runtime_complete"] != false
            || report["manifest"] != receipt["recipe"]
            || worker["source"] != receipt["capture_worker"]
            || worker["producer_registry"]["source"] != receipt["producer_registry"]
            || ["path", "bytes", "sha256"]
                .iter()
                .any(|key| worker["python"][*key] != self.interpreter[*key])
            || events.len() != self.members.len()
            || array(report, "units")?.len() != events.len()
            || [
                "issues",
                "failed_required_units",
                "uncaptured_outputs",
                "non_lowering_units",
            ]
            .iter()
            .any(|key| report[*key] != json!([]))
        {
            bail!("paired diagnostic journal, source, driver or cohort differs from the selected recipe");
        }
        let bounds = self.steps(report, receipt)?;
        // The generated inventory is an independent floor. A broad source
        // selector or role override must not collapse declared actions.
        let mut rows = BTreeMap::new();
        let mut row_ids = BTreeSet::new();
        for row in array(&report["unit_inventory"]["definition"], "units")? {
            let id = string(row, "id")?;
            if id.is_empty()
                || !row_ids.insert(id)
                || rows.insert(string(row, "build_step")?, row).is_some()
            {
                bail!("duplicate or unnamed generated assembly inventory row");
            }
        }
        if rows.len() != events.len() {
            bail!("paired assembly inventory count differs");
        }
        let mut ids = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for event in events {
            let name = string(&event["build_step"], "name")?;
            let expected = self
                .members
                .get(name)
                .context("undeclared assembly action")?;
            let generated = rows
                .get(name)
                .context("missing generated assembly inventory row")?;
            if **generated
                != json!({"id":generated["id"],"source":expected["relative"],
                "kind":"clang","representation":"configured-assembly","role":"runtime",
                "target_triple":target,"build_step":name,"invocation_ids":[string(event, "id")?]})
            {
                bail!("paired assembly inventory row differs from the declared action: {name}");
            }
            let [unit] = array(event, "units")?.as_slice() else {
                bail!("expected one configured assembly input per command")
            };
            let configured = &unit["configured_assembly"];
            let comparison = &configured["saved_stage_comparison"];
            let &(index, start, finish) = bounds.get(name).context("missing paired command")?;
            let before = event["started_ns"]
                .as_u64()
                .context("missing paired invocation start")?;
            let after = event["finished_ns"]
                .as_u64()
                .context("missing paired invocation end")?;
            if !seen.insert(name)
                || event["build_step"] != json!({"name":name,"index":index})
                || before < start
                || after < before
                || after > finish
                || !ids.insert(string(unit, "id")?.to_owned())
                || event["argv"] != expected["argv"]
                || event["state"] != "finished"
                || event["exit_code"] != 0
                || event["capture_errors"] != json!([])
                || event["cwd"] != receipt["build"]
                || unit["source"] != expected["source"]
                || unit["kind"] != "clang"
                || unit["capture_policy"] != CPP
                || unit["representation"] != "configured-assembly"
                || unit.get("ir").is_some()
                || &configured["target_triple"] != target
                || configured["capture_complete"] != true
                || comparison["bytes_match"] != true
                || comparison["old_assembler_consumption"] != false
                || comparison["producer_attribution_proven"] != false
            {
                bail!("paired diagnostic command, input or saved stage mismatch: {name}");
            }
        }
        if lowering_partition(report)? != ids {
            bail!("paired diagnostic has undeclared or missing required inputs");
        }
        Ok(ids)
    }

    pub(super) fn verify(self, raw: &[u8], output: &Path, receipt: &mut Value) -> Result<()> {
        let report: Value = serde_json::from_slice(raw)?;
        let inventory = evidence(Path::new(string(receipt, "unit_inventory")?))?;
        if report["unit_inventory"]["file"] != inventory {
            bail!("paired build inventory differs from the captured file");
        }
        let ids = self.bind(&report, receipt)?;
        let journal = output.join("capture");
        let metadata = fs::metadata(&journal)?;
        let mut events = fs::read_dir(journal.join("events"))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        events.sort();
        let event_pins = events
            .iter()
            .map(|path| evidence(path))
            .collect::<Result<Vec<_>>>()?;
        let (members, members_raw) =
            write_policy(&output.join("paired-members.json"), &json!(self.members))?;
        let (commands, commands_raw) = write_policy(
            &output.join("paired-commands.json"),
            &self.recipe["commands"],
        )?;
        let context = json!({
            "schema":"ocore-held-mixed-capture-context-v1",
            "journal":{"path":journal,"device":metadata.dev(),"inode":metadata.ino(),"events":event_pins},
            "report":receipt["capture_report"],"session":evidence(&journal.join("session.json"))?,
            "recipe":receipt["recipe"],"capture_worker":evidence(&journal.join("capture-worker.py"))?,
            "producer_registry":evidence(&journal.join("ocore_producer_registry.json"))?,
            "inventory":inventory,
            "member_policy":members,"original_order_policy":commands,
        });
        let (context, context_raw) = write_policy(&output.join("paired-context.json"), &context)?;
        let policy = MixedCapturePolicy::hold(
            pin(&context)?,
            context_raw,
            pin(&members)?,
            members_raw,
            pin(&commands)?,
            commands_raw,
            pin(&self.interpreter)?,
            ids,
        )?;
        let outcome = observe_held_mixed_capture_with_python(
            &journal.join("report.json"),
            raw,
            &output.join("saved-stages"),
            &self.python,
            policy,
        )?;
        let MixedCaptureOutcome::Reconstructed(stage) = outcome else {
            bail!("incomplete paired diagnostic reconstruction");
        };
        if stage.units().len() != self.members.len()
            || stage.units().iter().any(|unit| {
                !matches!(
                    unit.representation(),
                    MixedUnitRepresentation::ConfiguredAssemblyInput { .. }
                )
            })
        {
            bail!("paired diagnostics require every configured input to be checked");
        }
        let replay = output.join("saved-stages/mixed-reverification.json");
        let expected = serde_json::to_vec_pretty(stage.receipt())?;
        if fs::read(&replay)? != expected {
            bail!("paired reconstruction receipt changed");
        }
        receipt["capture_verification"] =
            json!({"path":replay, "bytes":expected.len(), "sha256":digest(&expected)});
        stage.check_custody()?;
        receipt["frontend"] = json!({"representation":"configured-assembly","target_triple":receipt["requested_target"],
            "captured_units":stage.units().len(),"saved_stages_checked":stage.units().len(),"matches_requested_target":true,
            "native_module_verified":false,"source_consumption_authority":false,
            "old_assembler_consumption":false,"producer_attribution_proven":false});
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = "aarch64-unknown-linux-musl";

    fn recipe(root: &Path) -> Result<Value> {
        let file = root.join("entry.S");
        fs::write(&file, b".text\n.byte 42\n")?;
        let mut source = artifact_record(&file)?;
        source["path"] = json!("entry.S");
        Ok(json!({
            "source":{"revision":"0123456789abcdef0123456789abcdef01234567"},
            "coverage":{"require_full_unit_inventory":true,"required_units":[{
                "kind":"clang","id":"fixture","role":"runtime","source":"entry.S","build_step":"compile",
                "representation":"configured-assembly","target_triple":TARGET
            }]},
            "toolchain":{"clang_owned_cpp_assembly":{"policy":CPP,"target_triple":TARGET,
                "source_root":root,"source_files":[source]}},
            "commands":[{"name":"compile","argv":["{cc}","--no-default-config",
                format!("--target={TARGET}"),"-save-temps=obj","-c","-o","entry.o",file]}]
        }))
    }

    #[test]
    fn saved_stage_floor_precedes_event_ids_and_refuses_unpinned_sources() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let declared = recipe(&root)?;
        let hold = |recipe: &Value| Plan::hold(&serde_json::to_vec(recipe)?, &root, TARGET, None);
        hold(&declared)?;
        for (field, value) in [
            ("/coverage/required_units", json!([])),
            ("/coverage/required_units/0/target_triple", json!("aarch64")),
            ("/coverage/required_units/0/representation", json!("llvm")),
            ("/coverage/required_units/0/role", json!("configure_probe")),
            (
                "/toolchain/clang_owned_cpp_assembly/source_files",
                json!([]),
            ),
            ("/commands/0/argv/3", json!("-S")),
            (
                "/commands",
                json!([declared["commands"][0], declared["commands"][0]]),
            ),
        ] {
            let mut changed = declared.clone();
            *changed.pointer_mut(field).unwrap() = value;
            assert!(hold(&changed).is_err(), "{field}");
        }
        fs::write(root.join("entry.S"), b".text\n.byte 43\n")?;
        assert!(hold(&declared).is_err());
        Ok(())
    }

    // The following exercises only declaration binding. Full diagnostics must
    // still observe an actual exit-zero reconstruction of the original journal.
    #[test]
    fn saved_stage_binding_rejects_incomplete_or_relabelled_journals() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let recipe = recipe(&root)?;
        let plan = Plan::hold(&serde_json::to_vec(&recipe)?, &root, TARGET, None)?;
        let selected = &plan.members["compile"];
        let unit = json!({"id":"event:0","kind":"clang","source":selected["source"],"capture_policy":CPP,
            "representation":"configured-assembly","configured_assembly":{"target_triple":TARGET,
            "capture_complete":true,"saved_stage_comparison":{"bytes_match":true,
            "old_assembler_consumption":false,"producer_attribution_proven":false}}});
        let mut row = recipe["coverage"]["required_units"][0].clone();
        row["id"] = json!("generated");
        row["invocation_ids"] = json!(["event"]);
        let inventory =
            json!({"schema":"ocore-runtime-unit-inventory-v1","complete":true,"units":[row]});
        let (file, _) = write_policy(&root.join("inventory.json"), &inventory)?;
        let mut argv = recipe["commands"][0]["argv"].clone();
        argv[0] = json!(root.join("wrappers/cc"));
        let log = root.join("build-0.log");
        fs::write(&log, [])?;
        let receipt = json!({"capture_directory":root,"requested_target":TARGET,"build":root,"capture_worker":"worker",
            "recipe":{"path":root.join("recipe.json")},"producer_registry":"registry"});
        let report = json!({"schema":"ocore-runtime-capture-v2","build":root,"manifest":receipt["recipe"],
            "build_steps":[{"name":"compile","argv":argv,"cwd":root,"started_ns":2,"finished_ns":8,
                "log":log,"log_artifact":evidence(&log)?,"exit_code":0}],
            "source":{"clean_at_start":true,"path":root,"revision":recipe["source"]["revision"]},
            "capture_worker":{"source":"worker","python":plan.interpreter,"producer_registry":{"source":"registry"}},
            "issues":[],"uncaptured_outputs":[],"failed_required_units":[],"non_lowering_units":[],
            "unit_roles_complete":true,"unclassified_unit_ids":[],"lowering_unit_ids":["event:0"],
            "unit_inventory_complete":true,"unit_inventory":{"file":file,"definition":inventory},
            "capture_complete":true,"ocore_lowering_complete":false,"runtime_complete":false,
            "required_units":[{"captured_unit_ids":["event:0"]}],"units":[unit],
            "invocations":[{"id":"event","state":"finished","exit_code":0,"capture_errors":[],"cwd":root,
                "started_ns":3,"finished_ns":6,"build_step":{"name":"compile","index":0},"argv":selected["argv"],"units":[unit]}]});
        assert_eq!(plan.bind(&report, &receipt)?.len(), 1);
        assert!(capture_admission(&report).is_err());
        for (index, patch) in [
            json!({"source":"*.S"}),
            json!({"role":"configure_probe"}),
            json!({"build_step":"other"}),
            json!({"kind":"rustc"}),
            json!({"representation":"llvm"}),
            json!({"target_triple":"aarch64"}),
            json!({"invocation_ids":[]}),
            json!({"invocation_ids":["other"]}),
            json!({"id":""}),
        ]
        .into_iter()
        .enumerate()
        {
            let mut changed = report.clone();
            let definition = &mut changed["unit_inventory"]["definition"];
            definition["units"][0]
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            let (pin, _) = write_policy(&root.join(format!("changed-{index}.json")), definition)?;
            changed["unit_inventory"]["file"] = pin;
            assert!(plan.bind(&changed, &receipt).is_err(), "{patch}");
        }
        let mut forged = report.clone();
        forged["build_steps"][0]["index"] = json!(1);
        assert!(plan.bind(&forged, &receipt).is_err());
        for (field,value) in [
            ("/source/clean_at_start",json!(false)), ("/source/revision",json!("other")),
            ("/capture_worker/python/sha256",json!("changed")), ("/invocations",json!([])),
            ("/build_steps",json!([])), ("/build_steps/0/name",json!("other")),
            ("/build_steps/0/argv/0",json!("cc")), ("/build_steps/0/argv/1",json!("--other")),
            ("/build_steps/0/log",json!("build-1.log")), ("/invocations/0/build_step/index",json!(1)),
            ("/invocations/0/build_step/index",json!(false)), ("/invocations/0/started_ns",json!(1)),
            ("/invocations/0/finished_ns",json!(9)),
            ("/invocations/0/argv/1",json!("--target=other")),
            ("/invocations/0/units/0/source/bytes",json!(1)),
            ("/invocations/0/units/0/configured_assembly/target_triple",json!("aarch64")),
            ("/invocations/0/units/0/configured_assembly/saved_stage_comparison/bytes_match",json!(false)),
            ("/invocations/0/units/0/configured_assembly/saved_stage_comparison/producer_attribution_proven",json!(true)),
            ("/lowering_unit_ids",json!([])), ("/unit_inventory_complete",json!(false)),
            ("/runtime_complete",json!(true)), ("/ocore_lowering_complete",json!(true)),
        ] {
            let mut changed = report.clone();
            *changed.pointer_mut(field).unwrap() = value;
            assert!(plan.bind(&changed,&receipt).is_err(),"{field}");
        }
        Ok(())
    }
}
