//! Route direct original linker inputs to objects emitted in this lowering.
//! The retained order is the linker's dependency trace, not a command line.
//! External occurrences (including archives) confer no provider admission.
use super::*;
use anyhow::ensure;
use std::io::Read;

pub(super) fn record(
    view: source_action::AdmittedCaptureView<'_>,
    target: &str,
    output: &Path,
    records: &[Value],
) -> Result<Value> {
    view.check_report_bytes()?;
    let (report, capture) = view.report();
    let report = report.canonicalize()?;
    let directory = report.parent().context("capture has no parent")?;
    let programs = join(capture, directory, view.selected(), output, records)?;
    view.check_report_bytes()?;
    Ok(json!({
        "schema":"ocore-original-object-routing-v1",
        "capture_sha256":digest(view.raw()), "requested_target":target,
        "programs":programs, "dependency_closure_complete":false, "link_performed":false,
        "artifact_complete":false, "runtime_complete":false, "native_execution_qualified":false
    }))
}

fn pin_path(pin: &Value) -> Result<&Path> {
    let path = Path::new(string(pin, "path")?);
    ensure!(
        path.is_absolute() && pin.as_object().is_some_and(|p| p.len() == 3),
        "expected an absolute file identity"
    );
    Ok(path)
}

fn check_file(pin: &Value) -> Result<()> {
    let path = pin_path(pin)?;
    ensure!(
        path.canonicalize()? == path && fs::symlink_metadata(path)?.is_file(),
        "noncanonical linker input: {}",
        path.display()
    );
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        bytes += n as u64;
    }
    ensure!(
        pin["bytes"].as_u64() == Some(bytes)
            && string(pin, "sha256")? == hex::encode(hash.finalize()),
        "link input changed: {}",
        path.display()
    );
    Ok(())
}

fn has_output(action: &Value, pin: &Value) -> bool {
    action["outputs"].as_array().is_some_and(|outputs| {
        outputs.iter().any(|item| {
            ["path", "bytes", "sha256"]
                .iter()
                .all(|key| item[*key] == pin[*key])
        })
    })
}

fn check_action(action: &Value, contributors: &BTreeSet<&str>) -> Result<()> {
    ensure!(
        contributors.contains(string(action, "id")?)
            && action["state"] == "finished"
            && action["exit_code"] == 0
            && array(action, "capture_errors")?.is_empty(),
        "disconnected or unsuccessful original action: {}",
        action["id"]
    );
    Ok(())
}

// Only use the original capture order for unit storage. It need not agree
// with any link order, particularly for a parallel build.
fn join(
    capture: &Value,
    directory: &Path,
    selected: &BTreeSet<String>,
    output: &Path,
    records: &[Value],
) -> Result<Vec<Value>> {
    let members = &capture["runtime_output_membership"];
    let linkage = &capture["native_linkage"];
    let outputs = array(&capture["unit_inventory"]["definition"], "runtime_outputs")?;
    ensure!(
        !outputs.is_empty()
            && members["complete"] == true
            && linkage["provider_identity_complete"] == true,
        "original runtime output inventory or link instrumentation incomplete"
    );
    let contributors = array(members, "contributing_invocation_ids")?
        .iter()
        .map(|id| id.as_str().context("invalid contributor ID"))
        .collect::<Result<BTreeSet<_>>>()?;
    let mut events = BTreeMap::new();
    for action in array(capture, "invocations")? {
        ensure!(
            events.insert(string(action, "id")?, action).is_none(),
            "duplicate invocation"
        );
    }
    let units = array(capture, "units")?;
    ensure!(
        records.len() == units.len(),
        "lowering inventory differs from capture"
    );
    let mut owned = BTreeMap::new();
    for (index, (unit, row)) in units.iter().zip(records).enumerate() {
        let id = string(unit, "id")?;
        if !selected.contains(id) {
            continue;
        }
        let lineage = &row["source_action_contract"];
        let action = &lineage["original_action"];
        let producer = string(action, "id")?;
        let object = &row["object"];
        ensure!(
            row["id"] == id
                && row["verified"] == true
                && row["lowered"] == true
                && lineage["final_byte_identity_stable"] == true
                && lineage["original_unit"] == *unit
                && events.get(producer).copied() == Some(action)
                && lineage["emitted_object"] == *object
                && row["object_inventory"].is_object()
                && lineage["object_inventory"] == row["object_inventory"]
                && pin_path(object)? == output.join(format!("unit-{index:06}/module.o")),
            "missing or crossed object lineage for {id}"
        );
        check_action(action, &contributors)?;
        check_file(object)?;
        ensure!(
            owned.insert(id, (producer, object)).is_none(),
            "duplicate owned object: {id}"
        );
    }
    ensure!(
        !selected.is_empty() && owned.len() == selected.len(),
        "missing selected object"
    );

    let mut archives = BTreeMap::new();
    for member in array(linkage, "archive_member_ownership")? {
        ensure!(
            array(member, "candidate_outputs")?.is_empty()
                && array(member, "observed_input_edges")?.is_empty(),
            "original source archive extraction requires separate routing"
        );
        let archive = &member["archive"];
        let prior = archives.insert(pin_path(archive)?, archive);
        ensure!(
            prior.is_none_or(|pin| pin == archive),
            "ambiguous original archive identity"
        );
    }
    let mut links = BTreeMap::new();
    for trace in array(linkage, "actual_tool_traces")? {
        if trace["kind"] != "linker" {
            continue;
        }
        let linker = string(trace, "invocation_id")?;
        let child = *events.get(linker).context("missing linker invocation")?;
        let driver = string(child, "parent_invocation_id")?;
        let parent = *events.get(driver).context("missing original driver")?;
        check_action(child, &contributors)?;
        check_action(parent, &contributors)?;
        let native = &child["native_linkage"];
        ensure!(
            child["kind"] == "linker"
                && driver != linker
                && trace["complete"] == true
                && native["complete"] == true
                && trace["providers"] == native["providers"]
                && trace["tool"] == child["tool"]
                && trace["link_inputs"] == child["link_inputs"]
                && trace["ordered_argv"] == native["ordered_argv"]
                && trace["ordered_argv"] == child["expanded_argv"]
                && trace["parent_invocation_id"] == driver
                && array(parent, "native_tool_invocation_ids")?.contains(&child["id"]),
            "inconsistent original linker evidence: {linker}"
        );
        let [product] = array(child, "outputs")?.as_slice() else {
            bail!("expected one linker output")
        };
        ensure!(
            links
                .insert(string(product, "path")?, (trace, child, parent))
                .is_none(),
            "ambiguous original linker output"
        );
    }
    let mut programs = Vec::new();
    let mut routed = BTreeSet::new();
    for root in outputs {
        check_file(root)?;
        let (trace, child, parent) = links
            .remove(string(root, "path")?)
            .context("missing unique original link")?;
        ensure!(
            array(members, "roots")?.contains(root)
                && has_output(child, root)
                && has_output(parent, root),
            "original output differs from its linker or driver"
        );
        let linker = string(child, "id")?;
        // The capture worker records one proof per non-archive occurrence in
        // trace order. Do not key by digest: two original paths may be identical.
        let mut proofs = array(linkage, "provider_ownership")?
            .iter()
            .filter(|p| p["invocation_id"] == linker);
        let mut inputs = Vec::new();
        let mut used = BTreeSet::new();
        let mut order = Vec::new();
        let mut direct_paths = BTreeSet::new();
        for (index, provider) in array(trace, "providers")?.iter().enumerate() {
            let original = &provider["original"];
            let snapshot = &provider["snapshot"];
            let path = pin_path(original)?;
            ensure!(
                original["bytes"] == snapshot["bytes"]
                    && original["sha256"] == snapshot["sha256"]
                    && pin_path(snapshot)?
                        == directory
                            .join("native-inputs")
                            .join(string(original, "sha256")?),
                "link input differs from retained snapshot"
            );
            check_file(snapshot)?;
            let mut input = json!({"provider_index":index,"original":original,
                                   "snapshot":snapshot,"kind":"external"});
            if let Some(archive) = archives.get(path) {
                ensure!(
                    *archive == original,
                    "archive input differs from retained member evidence"
                );
            } else {
                let proof = proofs
                    .next()
                    .context("missing ordered provider occurrence")?;
                ensure!(
                    proof["original"] == *original
                        && proof["snapshot"] == *snapshot
                        && proof["spelling"] == provider["spelling"]
                        && array(proof, "propagated_linker_invocation_ids")?.is_empty(),
                    "crossed or nested provider occurrence: {linker}/{index}"
                );
                let candidates = array(proof, "candidate_outputs")?;
                if !candidates.is_empty() {
                    let mut matched = candidates
                        .iter()
                        .filter(|p| p["observed_input_match"] == true);
                    let owner = matched.next().context("missing observed source input")?;
                    let [id] = array(owner, "llvm_replay_unit_ids")?.as_slice() else {
                        bail!("ambiguous replay input")
                    };
                    let id = id.as_str().context("invalid replay ID")?;
                    let &(producer, object) =
                        owned.get(id).context("missing selected replay object")?;
                    ensure!(
                        matched.next().is_none()
                            && owner["invocation_id"] == producer
                            && owner["native_source_owned"] == true
                            && owner["llvm_replay_owned"] == true
                            && owner["output"] == *original
                            && has_output(events[producer], original)
                            && used.insert(id)
                            && direct_paths.insert(path),
                        "ambiguous or repeated source input: {id}"
                    );
                    input["kind"] = json!("owned");
                    input["producer"] = json!(producer);
                    input["unit"] = json!(id);
                    input["object"] = object.clone();
                    order.push(original);
                    routed.insert(id);
                }
            }
            // External files can be temporary. Owned inputs must still
            // match the original native build as well as its snapshot.
            match fs::symlink_metadata(path) {
                Ok(_) => check_file(original)?,
                Err(e)
                    if input["kind"] == "external" && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            inputs.push(input);
        }
        ensure!(
            proofs.next().is_none() && !order.is_empty(),
            "extra proof or empty direct source link"
        );
        let observed = array(&child["link_inputs"], "ordered")?
            .iter()
            .filter(|entry| {
                entry["kind"] == "file"
                    && entry["artifact"]["path"]
                        .as_str()
                        .is_some_and(|path| direct_paths.contains(Path::new(path)))
            })
            .map(|entry| &entry["artifact"]);
        ensure!(
            observed.eq(order.iter().copied()),
            "source object order differs from linker arguments"
        );
        programs.push(json!({"output":root,"linker":linker,"driver":parent["id"],"inputs":inputs}));
    }
    ensure!(
        links.is_empty() && routed.len() == selected.len(),
        "unrouted original link or unit"
    );
    Ok(programs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, bytes: &[u8]) -> Value {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        json!({"path":path, "sha256":digest(bytes), "bytes":bytes.len()})
    }

    fn provider(root: &Path, name: &str, bytes: &[u8]) -> Value {
        let original = write(&root.join(name), bytes);
        let snapshot = write(&root.join("native-inputs").join(digest(bytes)), bytes);
        json!({"spelling":name, "original":original, "snapshot":snapshot})
    }

    // Synthetic files exercise the join alone. They are not admitted captures
    // or ELF evidence and cannot construct the production capability.
    struct Fixture {
        dir: tempfile::TempDir,
        capture: Value,
        rows: Vec<Value>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let archive = provider(&root, "lib.a", b"archive");
            // Two different original paths with the same captured bytes.
            let start = provider(&root, "start.o", b"crt");
            let end = provider(&root, "end.o", b"crt");
            let mut providers = vec![start.clone(), archive.clone()];
            let mut proofs = Vec::new();
            let mut rows = Vec::new();
            let mut events = Vec::new();
            let mut ordered = Vec::new();
            let mut units = Vec::new();
            let action = |id: &str, output: &Value| {
                json!({
                    "id":id,"state":"finished","exit_code":0,"capture_errors":[],"outputs":[output]
                })
            };
            let proof = |p: &Value, candidates: Value| {
                let mut row = p.clone();
                row["invocation_id"] = json!("ld");
                row["propagated_linker_invocation_ids"] = json!([]);
                row["candidate_outputs"] = candidates;
                row
            };
            proofs.push(proof(&start, json!([])));
            // Capture order B,A; linker and provider order A,B.
            for (index, id) in ["b", "a"].iter().enumerate() {
                let original = provider(&root, &format!("{id}.o"), id.as_bytes());
                let object = write(
                    &root.join(format!("unit-{index:06}/module.o")),
                    format!("owned-{id}").as_bytes(),
                );
                let unit = json!({"id":id});
                let producer = action(id, &original["original"]);
                rows.push(json!({"id":id, "lowered":true,"verified":true,
                    "object":object,"object_inventory":{"definitions":[id]},
                    "source_action_contract":{"original_action":producer,"original_unit":unit,
                    "emitted_object":object,"final_byte_identity_stable":true,
                    "object_inventory":{"definitions":[id]}}}));
                proofs.insert(
                    1,
                    proof(
                        &original,
                        json!([{"observed_input_match":true,
                    "invocation_id":id,"output":original["original"],"llvm_replay_unit_ids":[id],
                    "native_source_owned":true, "llvm_replay_owned":true}]),
                    ),
                );
                ordered.insert(0, json!({"kind":"file","artifact":original["original"]}));
                providers.insert(2, original);
                events.push(producer);
                units.push(unit);
            }
            proofs.push(proof(&end, json!([])));
            providers.extend([archive.clone(), end]);
            let product = write(&root.join("reference"), b"reference");
            let mut parent = action("driver", &product);
            parent["native_tool_invocation_ids"] = json!(["ld"]);
            let trace = json!({"kind":"linker","invocation_id":"ld","parent_invocation_id":"driver",
                "providers":providers,"tool":{"path":"/bin/ld"},"complete":true,
                "ordered_argv":["a.o","b.o"],"link_inputs":{"ordered":ordered}});
            let mut child = action("ld", &product);
            for key in ["kind", "tool", "parent_invocation_id", "link_inputs"] {
                child[key] = trace[key].clone();
            }
            child["expanded_argv"] = trace["ordered_argv"].clone();
            child["native_linkage"] =
                json!({"complete":true,"providers":providers,"ordered_argv":trace["ordered_argv"]});
            events.extend([parent, child]);
            let capture = json!({"invocations":events,"units":units,
                "runtime_output_membership":{"complete":true,"roots":[product],
                    "contributing_invocation_ids":["a","b","driver","ld"]},
                "unit_inventory":{"definition":{"runtime_outputs":[product]}},
                "native_linkage":{"provider_identity_complete":true,"actual_tool_traces":[trace],
                    "provider_ownership":proofs,"archive_member_ownership":[{
                        "archive":archive["original"],"candidate_outputs":[],"observed_input_edges":[]
                    }] }});
            Self { dir, capture, rows }
        }

        fn run(&self) -> Result<Vec<Value>> {
            let root = self.dir.path().canonicalize()?;
            join(
                &self.capture,
                &root,
                &BTreeSet::from(["a".into(), "b".into()]),
                &root,
                &self.rows,
            )
        }
    }

    #[test]
    fn trace_order_preserves_repeated_and_identical_external_inputs() {
        let f = Fixture::new();
        let programs = f.run().unwrap();
        assert_eq!(programs.len(), 1);
        let inputs = programs[0]["inputs"].as_array().unwrap();
        assert_eq!(inputs.len(), 6);
        for (ordinal, entry) in inputs.iter().enumerate() {
            assert_eq!(entry["provider_index"], ordinal);
            if !(2..4).contains(&ordinal) {
                assert_eq!(entry["kind"], "external");
                assert!(entry.get("object").is_none());
            }
        }
        assert_eq!(inputs[0]["snapshot"], inputs[5]["snapshot"]);
        assert_ne!(inputs[0]["original"], inputs[5]["original"]);
        assert_eq!(inputs[1]["original"], inputs[4]["original"]);
        for i in 0..2 {
            assert_eq!(inputs[2 + i]["kind"], "owned");
            assert_eq!(inputs[2 + i]["unit"], f.rows[1 - i]["id"]);
            assert_eq!(inputs[2 + i]["object"], f.rows[1 - i]["object"]);
        }
    }

    #[test]
    fn rejects_crossed_objects_and_changed_bytes() {
        let mut f = Fixture::new();
        f.rows.swap(0, 1);
        assert!(f.run().is_err());
        f.rows.swap(0, 1);
        f.rows[0]["source_action_contract"]["emitted_object"] = f.rows[1]["object"].clone();
        assert!(f.run().is_err());
        let f = Fixture::new();
        fs::write(pin_path(&f.rows[1]["object"]).unwrap(), b"changed").unwrap();
        assert!(f.run().is_err());
    }

    #[test]
    fn transient_external_still_requires_its_exact_snapshot() {
        let f = Fixture::new();
        fs::remove_file(f.dir.path().join("start.o")).unwrap();
        f.run().unwrap();
        fs::remove_file(f.dir.path().join("a.o")).unwrap();
        assert!(f.run().is_err());

        let f = Fixture::new();
        fs::write(
            f.dir.path().join("native-inputs").join(digest(b"crt")),
            b"changed",
        )
        .unwrap();
        assert!(f.run().is_err());
    }

    #[test]
    fn rejects_disconnected_failed_or_ambiguous_links() {
        for (path, value) in [
            ("/invocations/2/native_tool_invocation_ids", json!([])),
            ("/invocations/3/exit_code", json!(1)),
            ("/invocations/3/expanded_argv", json!(["b.o", "a.o"])),
            (
                "/native_linkage/provider_ownership/1/propagated_linker_invocation_ids",
                json!(["nested"]),
            ),
            (
                "/native_linkage/archive_member_ownership/0/observed_input_edges",
                json!([{}]),
            ),
            (
                "/native_linkage/provider_ownership/2/candidate_outputs/0/llvm_replay_unit_ids",
                json!(["a", "b"]),
            ),
            (
                "/native_linkage/provider_ownership/2/candidate_outputs/0/observed_input_match",
                json!(false),
            ),
            (
                "/runtime_output_membership/contributing_invocation_ids",
                json!(["a", "b", "ld"]),
            ),
        ] {
            let mut f = Fixture::new();
            *f.capture.pointer_mut(path).unwrap() = value;
            assert!(f.run().is_err(), "accepted altered {path}");
        }
    }

    #[test]
    fn rejects_order_mismatch_even_with_consistent_trace_and_event() {
        let mut f = Fixture::new();
        for path in ["/native_linkage/actual_tool_traces/0", "/invocations/3"] {
            f.capture.pointer_mut(path).unwrap()["link_inputs"]["ordered"]
                .as_array_mut()
                .unwrap()
                .reverse();
        }
        assert!(f.run().unwrap_err().to_string().contains("order differs"));
    }

    #[test]
    fn rejects_extra_proof_or_omitted_object() {
        let mut f = Fixture::new();
        let proofs = f.capture["native_linkage"]["provider_ownership"]
            .as_array_mut()
            .unwrap();
        proofs.push(proofs[0].clone());
        assert!(f.run().is_err());
        let mut f = Fixture::new();
        f.capture["native_linkage"]["provider_ownership"][1]["candidate_outputs"] = json!([]);
        assert!(f.run().unwrap_err().to_string().contains("unrouted"));
    }
}
