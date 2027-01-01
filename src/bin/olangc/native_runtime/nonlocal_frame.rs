//! Exact nonlocal frame and object correspondence for verified source units.
//! The caller still rejects ordinary symbol closure and artifact admission.
#[path = "nonlocal_buffer.rs"]
mod buffer;

use super::{control_inventory, digest};
use anyhow::{ensure, Context, Result};
use o_lang::ocore::{
    driver::NativeObjectReproduction, native_codegen, native_ir::NativeModule, native_nonlocal,
    Target,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

pub(super) const SCHEMA: &str = "ocore-native-nonlocal-frame-evidence-v2";

#[derive(Debug, Default)]
pub(super) struct Candidates {
    pub buffers: Vec<Value>,
    pub resumes: Vec<Value>,
    pub rewinds: Vec<Value>,
}

fn read_owned(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        path.is_file() && path.canonicalize()? == path,
        "expected regular owned file {}",
        path.display()
    );
    Ok(fs::read(path)?)
}

/// Reopen both selected files, retain the original JSON file identity, and
/// bind the canonical emitter's frame report to a privately reproduced object.
/// Neither hashes nor a deserialized reproduction receipt are authority.
pub(super) fn collect(
    directory: &Path,
    row: &Value,
    target: Target,
    reproduction: &NativeObjectReproduction,
) -> Result<(Value, Candidates)> {
    let module_path = directory.join("module.native-ir.json");
    let object_path = directory.join("module.o");
    let bytes = read_owned(&module_path)?;
    let object = read_owned(&object_path)?;
    let module = NativeModule::from_json(&bytes)?;
    let unit = row["id"].as_str().context("missing nonlocal source unit")?;
    let module_hash = digest(&bytes);
    let object_hash = digest(&object);
    let control = &row["nonlocal_control_requirements"];
    ensure!(
        !unit.is_empty()
            && row["verified"] == true
            && module.has_nonlocal_control_effects()
            && row["module"]["path"] == json!(module_path)
            && row["module"]["sha256"] == module_hash
            && row["module"]["target"] == json!(module.target)
            && row["input"]["sha256"] == module.provenance.input_sha256
            && control["unit_id"] == unit
            && control["has_nonlocal_effects"] == true
            && control["module_file_sha256"] == module_hash
            && control["input_sha256"] == module.provenance.input_sha256
            && control["source_target"] == row["module"]["target"]
            && control["provider_qualified"] == false
            && control["library_exposure_admitted"] == false
            && control["rust_ovalue_boundary_qualified"] == false
            && control["frame_or_assembly_proof_included"] == false,
        "nonlocal frame differs from verified source unit"
    );
    // Reconstruct every raw declaration, call operand, site and ABI plan.
    // The enclosing hashes and booleans do not bind individual call facts.
    ensure!(
        *control == serde_json::to_value(control_inventory::collect(unit, &bytes)?)?,
        "nonlocal call requirements differ from verified module"
    );
    let receipt = reproduction.receipt();
    ensure!(
        &row["independent_object_reproduction"] == receipt
            && row["object"]
                == json!({"path":object_path,"bytes":object.len(),"sha256":object_hash}),
        "nonlocal frame differs from selected object"
    );
    reproduction.verify(&module, target, &object)?;
    let evidence = Path::new(
        receipt["evidence_directory"]
            .as_str()
            .context("missing reproduction directory")?,
    );
    ensure!(
        evidence.parent() == Some(directory.join("object-reproduction").as_path())
            && read_owned(&evidence.join("module.o"))? == object,
        "nonlocal reproduced object changed"
    );

    let (assembly, map, report) =
        native_codegen::emit_with_map_and_nonlocal_report(&module, target)?;
    let verified =
        native_nonlocal::verify_report_json(&report.to_json()?, &module, target, &assembly)?;
    ensure!(
        verified.has_nonlocal_effects
            && !verified.provider_qualified
            && !verified.library_exposure_admitted
            && receipt["assembly_map"] == serde_json::to_value(&map)?
            && receipt["assembly_sha256"] == verified.assembly_sha256
            && map.module_sha256 == verified.module_sha256
            && verified.input_sha256 == module.provenance.input_sha256,
        "nonlocal frame differs from reproduced assembly map"
    );
    let candidates = buffer::candidates(&module, target, &verified);
    let evidence = json!({
        "schema":SCHEMA,"unit_id":unit,"module_file_sha256":module_hash,
        "object_sha256":object_hash,"object_bytes":object.len(),"report":verified,
        "provider_qualified":false,"library_exposure_admitted":false,
        "rust_ovalue_boundary_qualified":false,"control_closure_complete":false,"runtime_accepted":false
    });
    Ok((evidence, candidates))
}

#[cfg(test)]
mod tests {
    use super::*;
    use o_lang::ocore::{driver, CompileOptions, EmitKind};

    // Independently held source fixture. Assemble real objects for each target
    // without running them. A missing target assembler must be a test failure.
    fn fixture(target: Target) -> Result<(tempfile::TempDir, Value, NativeObjectReproduction)> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let module_path = dir.join("module.native-ir.json");
        let object_path = dir.join("module.o");
        let signature = json!({"params":[],"result":0,"abi":"c","variadic":false});
        let raw = serde_json::to_vec(&json!({
            "format":"ocore-native-module-v1","name":"frame-proof",
            "target":{"triple":format!("{}-unknown-linux-gnu",target.architecture()),
                "abi":(target == Target::Riscv64UnknownNone).then_some("lp64d"),
                "data_layout":"e-p:64:64-i64:64-i128:128-n32:64-S128","pointer_bits":64,"little_endian":true},
            "semantics":"llvm_defined_behavior_v1",
            "types":[{"kind":"int","bits":64},{"kind":"pointer","address_space":0}],
            "globals":[],"functions":[
                {"name":"checkpoint","linkage":"external","signature":signature,
                 "control_effects":{"returns_twice":true},"params":[],"entry":null,"blocks":[]},
                {"name":"caller","linkage":"external","signature":signature,"params":[],"entry":0,
                 "blocks":[{"id":0,"instructions":[{"result":{"id":1,"ty":0},"operation":{
                    "op":"call","callee":{"kind":"symbol","ty":1,"name":"checkpoint"},
                    "signature":signature,"args":[]}}],
                    "terminator":{"op":"return","value":{"kind":"value","id":1}}}]}
            ],
            "provenance":{"input_sha256":"a".repeat(64),"frontend":"fixture","frontend_version":"1",
                "importer":"test","importer_version":"1","source_function_count":2,"source_global_count":0,
                "refinements":[]}
        }))?;
        let module = NativeModule::from_json(&raw)?;
        fs::write(&module_path, &raw)?;
        driver::compile_native_module(
            &module_path,
            &CompileOptions {
                target,
                emit: EmitKind::Object,
                output: object_path.clone(),
                keep_assembly: false,
            },
        )?;
        let object = fs::read(&object_path)?;
        let proof = driver::reproduce_native_object(
            &module,
            target,
            &object,
            &dir.join("object-reproduction"),
        )?;
        let row = json!({
            "id":"unit","verified":true,"input":{"sha256":module.provenance.input_sha256},
            "module":{"sha256":digest(&raw),"path":module_path,"target":module.target},
            "object":{"sha256":digest(&object),"path":object_path,"bytes":object.len()},
            "nonlocal_control_requirements":control_inventory::collect("unit", &raw)?,
            "independent_object_reproduction":proof.receipt()
        });
        Ok((temp, row, proof))
    }

    #[test]
    fn affected_objects_retain_exact_frame_but_no_admission() -> Result<()> {
        for &target in Target::ALL {
            let (temp, row, proof) = fixture(target)?;
            let (result, candidates) = collect(&temp.path().canonicalize()?, &row, target, &proof)?;
            assert!(candidates.buffers.is_empty());
            assert!(candidates.resumes.is_empty());
            assert!(candidates.rewinds.is_empty());
            assert_eq!(result["schema"], "ocore-native-nonlocal-frame-evidence-v2");
            assert_eq!(result["report"]["format"], "ocore-native-nonlocal-frame-v2");
            assert_eq!(result["module_file_sha256"], row["module"]["sha256"]);
            assert_eq!(result["object_sha256"], row["object"]["sha256"]);
            assert_eq!(result["object_bytes"], row["object"]["bytes"]);
            let control = &result["report"];
            assert_eq!(
                control["assembly_sha256"],
                proof.receipt()["assembly_sha256"]
            );
            assert_eq!(control["target"], target.name());
            assert_eq!(control["functions"][0]["function"], "caller");
            assert_eq!(
                control["functions"][0]["call_sites"][0]["result_capture_after_resume"],
                true
            );
            assert_eq!(
                control["original_provider_obligations"][0]["symbol"],
                "checkpoint"
            );
            for key in [
                "provider_qualified",
                "library_exposure_admitted",
                "rust_ovalue_boundary_qualified",
                "control_closure_complete",
                "runtime_accepted",
            ] {
                assert_eq!(result[key], false);
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_crossed_or_overclaimed_frame_inputs() -> Result<()> {
        let target = Target::X86_64UnknownNone;
        let (temp, row, proof) = fixture(target)?;
        let dir = temp.path().canonicalize()?;
        for field in [
            "/id",
            "/verified",
            "/module/path",
            "/module/sha256",
            "/input/sha256",
            "/object/path",
            "/object/bytes",
            "/object/sha256",
            "/nonlocal_control_requirements/functions/1/call_sites/0/original_arguments",
            "/nonlocal_control_requirements/functions/1/call_sites/0/nonlocal_call_abi_plan",
            "/nonlocal_control_requirements/functions/1/call_sites/0/site/block",
            "/nonlocal_control_requirements/functions/0/raw_declaration_effects/returns_twice",
            "/nonlocal_control_requirements/has_nonlocal_effects",
            "/nonlocal_control_requirements/provider_qualified",
            "/nonlocal_control_requirements/frame_or_assembly_proof_included",
            "/independent_object_reproduction/assembly_map",
        ] {
            let mut altered = row.clone();
            let value = altered.pointer_mut(field).unwrap();
            *value = value.as_bool().map_or(Value::Null, |b| json!(!b));
            assert!(collect(&dir, &altered, target, &proof).is_err(), "{field}");
        }
        assert!(collect(&dir, &row, Target::Aarch64UnknownNone, &proof).is_err());
        Ok(())
    }

    #[test]
    fn sealed_reproduction_rejects_repinning_or_late_writes() -> Result<()> {
        let target = Target::X86_64UnknownNone;
        let (temp, row, proof) = fixture(target)?;
        let dir = temp.path().canonicalize()?;
        let object = dir.join("module.o");
        let original = fs::read(&object)?;
        let mut altered = original.clone();
        altered[0] ^= 1;
        fs::write(&object, &altered)?;
        let mut repinned = row.clone();
        repinned["object"]["sha256"] = json!(digest(&altered));
        let err = collect(&dir, &repinned, target, &proof).unwrap_err();
        assert!(err.to_string().contains("object mismatch"));
        fs::write(&object, &original)?;
        let path = Path::new(proof.receipt()["evidence_directory"].as_str().unwrap());
        fs::write(path.join("module.o"), &altered)?;
        assert!(collect(&dir, &row, target, &proof).is_err());
        fs::write(path.join("module.o"), &original)?;
        fs::write(path.join("module.s"), b"nop\n")?;
        assert!(collect(&dir, &row, target, &proof).is_err());
        Ok(())
    }
}
