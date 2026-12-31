//! AArch64 source branch-protection contracts, independent of target tuning.
//! ELF feature-AND bits state compatibility; they do not prove runtime enablement
//! or admit external GCS/nonlocal/unwind providers.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use super::native_ir::*;
use super::Diagnostic;

pub fn attributes(module: &NativeModule, function: &str) -> Aarch64ProtectionAttributes {
    module
        .aarch64_branch_protection
        .as_ref()
        .and_then(|p| p.functions.iter().find(|p| p.function == function))
        .map(|p| p.attributes)
        .unwrap_or_default()
}

pub fn property_bits(module: &NativeModule) -> u32 {
    module.aarch64_branch_protection.as_ref().map_or(0, |p| {
        u32::from(p.branch_target_enforcement.is_some_and(|value| value != 0))
            | (u32::from(p.sign_return_address.is_some_and(|value| value != 0)) << 1)
            | (u32::from(p.guarded_control_stack.is_some_and(|value| value != 0)) << 2)
    })
}

pub fn emit_property(module: &NativeModule, out: &mut String) {
    let bits = property_bits(module);
    if bits != 0 {
        writeln!(out, ".section .note.gnu.property,\"a\",@note\n.p2align 3\n.long 4\n.long 16\n.long 5\n.asciz \"GNU\"\n.long 0xc0000000\n.long 4\n.long {bits}\n.long 0").unwrap();
    }
}

pub fn verify(module: &NativeModule) -> Result<(), Diagnostic> {
    let Some(protection) = &module.aarch64_branch_protection else {
        return Ok(());
    };
    let reject = |message: &str| error_diagnostic(format!("AArch64 branch protection: {message}"));
    if module.target.triple.split('-').next() != Some("aarch64")
        || module.target.pointer_bits != 64
        || !module.target.little_endian
    {
        return Err(reject("contract requires the little-endian AArch64 target"));
    }
    if [
        protection.branch_target_enforcement,
        protection.guarded_control_stack,
        protection.sign_return_address,
    ]
    .iter()
    .flatten()
    .any(|value| *value > 2)
    {
        return Err(reject(
            "unsupported parsed module feature value (expected0/1/2)",
        ));
    }
    let functions: BTreeMap<_, _> = module
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f))
        .collect();
    let mut retained = BTreeSet::new();
    for record in &protection.functions {
        let function = functions
            .get(record.function.as_str())
            .ok_or_else(|| reject("orphan function attribute binding"))?;
        if !retained.insert(record.function.as_str()) {
            return Err(reject("duplicate function attribute binding"));
        }
        if function.intrinsic.is_some() && !record.attributes.is_empty() {
            return Err(reject(
                "protected intrinsic declaration requires separate realization",
            ));
        }
        if function.entry.is_some() {
            if protection
                .branch_target_enforcement
                .is_some_and(|value| value != 0)
                && !record.attributes.branch_target_enforcement
            {
                return Err(reject(
                    "BTI feature-AND promise requires protected definitions",
                ));
            }
            if protection
                .sign_return_address
                .is_some_and(|value| value != 0)
                && !record.attributes.signs_return()
            {
                return Err(reject(
                    "PAC feature-AND promise requires signed definitions",
                ));
            }
            if protection
                .guarded_control_stack
                .is_some_and(|value| value != 0)
                && !record.attributes.guarded_control_stack
            {
                return Err(reject(
                    "GCS feature-AND promise requires compatible definitions",
                ));
            }
        }
    }
    if retained.len() != module.functions.len() {
        return Err(reject("incomplete function attribute inventory"));
    }
    // This inventory deliberately includes empty raw call attributes. A future
    // transformation must remap both source bindings and code, or verification
    // rejects the missing/orphan binding. No current native pass rewrites sites.
    let mut expected = BTreeMap::new();
    for function in &module.functions {
        for block in &function.blocks {
            for (index, instruction) in block.instructions.iter().enumerate() {
                if let Operation::Call { callee, .. } = &instruction.operation {
                    expected.insert((function.name.as_str(), block.id, index, 1), callee);
                }
            }
            if let Terminator::Invoke { callee, .. } = &block.terminator {
                expected.insert(
                    (
                        function.name.as_str(),
                        block.id,
                        block.instructions.len(),
                        0,
                    ),
                    callee,
                );
            }
        }
    }
    let mut sources = BTreeSet::new();
    for record in &protection.calls {
        let site = &record.site;
        if !sources.insert((site.function.as_str(), site.block, site.source_instruction)) {
            return Err(reject("duplicate source call attribute binding"));
        }
        let key = (
            site.function.as_str(),
            site.block,
            site.instruction,
            site.instruction_count,
        );
        let callee = expected
            .remove(&key)
            .ok_or_else(|| reject("duplicate, orphan or moved native call attribute binding"))?;
        if serde_json::to_value(callee).ok() != serde_json::to_value(&record.callee).ok() {
            return Err(reject(
                "retained call attribute callee differs from the original operation",
            ));
        }
        if !record.attributes.is_empty()
            && matches!(callee, Operand::Symbol { name, .. } | Operand::SymbolOffset { name, .. }
                if functions.get(name.as_str()).is_some_and(|function| function.intrinsic.is_some()))
        {
            return Err(reject(
                "protected intrinsic callsite requires separate realization",
            ));
        }
    }
    if !expected.is_empty() {
        return Err(reject("incomplete raw call attribute inventory"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocore::{native_codegen, native_verify, Target};
    use serde_json::json;

    fn fixture() -> NativeModule {
        let mut module: NativeModule = serde_json::from_value(json!({
            "format":FORMAT,"name":"aarch64-protected-source",
            "target":{"triple":"aarch64-unknown-linux-gnu","data_layout":"e-p:64:64-i64:64-S128",
                "pointer_bits":64,"little_endian":true},
            "semantics":"llvm_defined_behavior_v1",
            "types":[{"kind":"int","bits":64},{"kind":"pointer","address_space":0}],
            "globals":[],"functions":[
                {"name":"source_leaf","linkage":"external","signature":{"params":[],"result":0,"abi":"c","variadic":false},
                 "params":[],"entry":0,"blocks":[{"id":0,"instructions":[],"terminator":{"op":"return","value":{"kind":"int","ty":0,"bits":"42"}}}]},
                {"name":"provider","linkage":"external","signature":{"params":[],"result":0,"abi":"c","variadic":false},"params":[],"entry":null,"blocks":[]},
                {"name":"caller","linkage":"external","signature":{"params":[],"result":0,"abi":"c","variadic":false},"params":[],"entry":0,
                 "blocks":[{"id":0,"instructions":[{"result":{"id":0,"ty":0},"operation":{"op":"call","callee":{"kind":"symbol","ty":1,"name":"provider"},"signature":{"params":[],"result":0,"abi":"c","variadic":false},"args":[]}}],"terminator":{"op":"return","value":{"kind":"value","id":0}}}]}],
            "provenance":{"input_sha256":"0".repeat(64),"frontend":"unit-test","frontend_version":"1","importer":"unit-test","importer_version":"1","source_function_count":3,"source_global_count":0,"refinements":[]}
        })).unwrap();
        let attributes = Aarch64ProtectionAttributes {
            branch_target_enforcement: true,
            guarded_control_stack: true,
            sign_return_address: Some(Aarch64ReturnSigning::NonLeaf),
            sign_return_address_key: Some(Aarch64ReturnKey::AKey),
        };
        module.aarch64_branch_protection = Some(Aarch64BranchProtection {
            branch_target_enforcement: Some(2),
            guarded_control_stack: Some(2),
            sign_return_address: Some(2),
            functions: module
                .functions
                .iter()
                .map(|f| Aarch64FunctionProtection {
                    function: f.name.clone(),
                    attributes,
                })
                .collect(),
            calls: vec![Aarch64CallProtection {
                site: NoAliasSite {
                    function: "caller".into(),
                    block: 0,
                    instruction: 0,
                    instruction_count: 1,
                    source_instruction: 0,
                },
                callee: Operand::Symbol {
                    ty: 1,
                    name: "provider".into(),
                },
                // Raw site is intentionally empty although its callee is protected.
                attributes: Aarch64ProtectionAttributes::default(),
            }],
        });
        module
    }

    #[test]
    fn aarch64_protection_signs_spilled_leaf_and_preserves_unwind_order() {
        let m = fixture();
        native_verify::verify(&m).unwrap();
        let (assembly, map) =
            native_codegen::emit_with_map(&m, Target::Aarch64UnknownNone).unwrap();
        assert_eq!(assembly.matches("hint #25 // paciasp").count(), 2);
        assert_eq!(assembly.matches("hint #29 // autiasp").count(), 2);
        assert_eq!(assembly.matches(".cfi_negate_ra_state").count(), 4);
        let leaf = &assembly
            [assembly.find("source_leaf:").unwrap()..assembly.find(".size source_leaf").unwrap()];
        assert!(leaf.find("paciasp").unwrap() < leaf.find("stp x29, x30").unwrap());
        assert!(leaf.find("ldp x29, x30, [sp], #16").unwrap() < leaf.find("autiasp").unwrap());
        assert!(leaf.contains("autiasp\n  .cfi_negate_ra_state\n  ret\n  .cfi_restore_state"));
        assert!(leaf.contains("hint #34 // bti c"));
        assert!(leaf.contains("hint #38 // bti jc"));
        assert!(assembly.contains(".long 0xc0000000\n.long 4\n.long 7\n.long 0"));
        assert!(!map.sites.is_empty());
    }

    #[test]
    fn aarch64_protection_min_flags_do_not_override_function_attributes() {
        let mut m = fixture();
        let p = m.aarch64_branch_protection.as_mut().unwrap();
        p.branch_target_enforcement = Some(0);
        p.sign_return_address = Some(0);
        p.guarded_control_stack = Some(0);
        let assembly = native_codegen::emit(&m, Target::Aarch64UnknownNone).unwrap();
        assert!(assembly.contains("paciasp"));
        assert!(assembly.contains("bti c"));
        assert!(!assembly.contains(".note.gnu.property"));
        assert!(m.aarch64_branch_protection.as_ref().unwrap().calls[0]
            .attributes
            .is_empty());
    }

    #[test]
    fn aarch64_protection_data_only_module_retains_feature_and_note() {
        let mut m = fixture();
        m.functions.clear();
        m.provenance.source_function_count = 0;
        let p = m.aarch64_branch_protection.as_mut().unwrap();
        p.functions.clear();
        p.calls.clear();
        let assembly = native_codegen::emit(&m, Target::Aarch64UnknownNone).unwrap();
        assert!(assembly.contains(".note.gnu.property"));
        assert!(assembly.contains(".long 7\n.long 0"));
        assert!(!assembly.contains("paciasp"));
    }

    #[test]
    fn aarch64_protection_rejects_missing_duplicate_or_moved_bindings() {
        for change in 0..7 {
            let mut m = fixture();
            let p = m.aarch64_branch_protection.as_mut().unwrap();
            match change {
                0 => {
                    p.functions.pop();
                }
                1 => {
                    p.functions.push(p.functions[0].clone());
                }
                2 => {
                    p.calls.clear();
                }
                3 => {
                    p.calls.push(p.calls[0].clone());
                }
                4 => {
                    p.calls[0].site.instruction = 1;
                }
                5 => {
                    p.calls[0].callee = Operand::Symbol {
                        ty: 1,
                        name: "source_leaf".into(),
                    };
                }
                _ => {
                    p.functions[0].attributes.branch_target_enforcement = false;
                }
            }
            assert!(native_verify::verify(&m).is_err(), "control {change}");
        }
    }

    #[test]
    fn aarch64_protection_surviving_intrinsic_contract_is_rejected() {
        let mut m = fixture();
        // Independently supplied NativeIR cannot use parser canonicalization
        // as a reason to drop an explicit retained intrinsic contract.
        m.functions[1].intrinsic = Some("llvm.ctpop.i64".into());
        let error = verify(&m).unwrap_err();
        assert!(error.message.contains("protected intrinsic declaration"));
        m.aarch64_branch_protection.as_mut().unwrap().functions[1].attributes =
            Aarch64ProtectionAttributes::default();
        verify(&m).unwrap();
        // Variadic intrinsic calls can remain typed Calls after lowering, so
        // the independent branch verifier must also reject their site attrs.
        m.functions[1].intrinsic = Some("llvm.va_start.p0".into());
        m.aarch64_branch_protection.as_mut().unwrap().calls[0]
            .attributes.branch_target_enforcement = true;
        let error = verify(&m).unwrap_err();
        assert!(error.message.contains("protected intrinsic callsite"));
    }

    #[test]
    fn aarch64_protection_all_other_canonical_targets_reject_contract() {
        for target in Target::ALL {
            if *target == Target::Aarch64UnknownNone {
                continue;
            }
            let mut m = fixture();
            m.target.triple = target.name().into();
            assert!(native_codegen::emit(&m, *target).is_err());
        }
        let mut encoded = serde_json::to_value(fixture()).unwrap();
        encoded["aarch64_branch_protection"]["functions"][0]["attributes"]
            ["sign_return_address_key"] = json!("b_key");
        assert!(serde_json::from_value::<NativeModule>(encoded).is_err());
    }

    #[test]
    fn aarch64_protection_nonlocal_resume_is_landing_but_provider_unqualified() {
        let mut m = fixture();
        m.functions[1].control_effects.returns_twice = true;
        let (assembly, report) =
            native_codegen::emit_with_nonlocal_report(&m, Target::Aarch64UnknownNone).unwrap();
        let frame = report
            .functions
            .iter()
            .find(|f| f.function == "caller")
            .unwrap();
        let site = &frame.call_sites[0];
        assert!(
            assembly[site.resume_assembly_start..site.resume_assembly_end]
                .contains("hint #38 // bti jc")
        );
        assert!(frame.aarch64_branch_protection.signs_return());
        assert!(!report.provider_qualified);
        assert!(report.original_provider_obligations[0]
            .required_context
            .iter()
            .any(|s| s.contains("saved X30 is signed")));
    }
    #[test]
    fn aarch64_protection_indirect_edge_stubs_and_labels_are_guarded() {
        let mut m = fixture();
        m.functions[0].blocks=serde_json::from_value(json!([
            {"id":0,"instructions":[],"terminator":{"op":"indirect_branch",
                "address":{"kind":"block_address","ty":1,"function":"source_leaf","block":1},"destinations":[1,2]}},
            {"id":1,"instructions":[],"terminator":{"op":"return","value":{"kind":"int","ty":0,"bits":"17"}}},
            {"id":2,"instructions":[],"terminator":{"op":"return","value":{"kind":"int","ty":0,"bits":"42"}}}
        ])).unwrap();
        let (assembly, map) =
            native_codegen::emit_with_map(&m, Target::Aarch64UnknownNone).unwrap();
        map.verify(&m, Target::Aarch64UnknownNone, &assembly)
            .unwrap();
        for site in map
            .sites
            .iter()
            .filter(|s| s.kind == crate::ocore::native_map::NativeAssemblySiteKind::BlockLabel)
        {
            let label = &assembly[site.assembly_start..site.assembly_end];
            assert!(label.ends_with(":\n") && label.lines().count() == 1);
            assert!(assembly[site.assembly_end..].starts_with("  hint #38 // bti jc\n"));
        }
        // Each BR X17 literal target (both PHI stub and source block) must be
        // a landing instruction. Constants from block-address comparison are
        // checked by the separate BlockLabel assertions above.
        for (index, line) in assembly.lines().enumerate() {
            if line.trim() == "br x17" {
                let target = assembly
                    .lines()
                    .nth(index + 3)
                    .unwrap()
                    .trim()
                    .strip_prefix(".quad ")
                    .unwrap()
                    .split_once(" - ")
                    .unwrap()
                    .0;
                assert!(assembly.contains(&format!("{target}:\n  hint #38 // bti jc\n")));
            }
        }
        assert_eq!(assembly.matches("autiasp").count(), 3);
    }
    #[test]
    fn aarch64_protection_unsigned_nonlocal_report_does_not_invent_signed_state() {
        let mut m = fixture();
        m.functions[1].control_effects.returns_twice = true;
        let p = m.aarch64_branch_protection.as_mut().unwrap();
        p.branch_target_enforcement = Some(0);
        p.sign_return_address = Some(0);
        p.guarded_control_stack = Some(0);
        for f in &mut p.functions {
            f.attributes = Aarch64ProtectionAttributes::default();
        }
        let (_, report) =
            native_codegen::emit_with_nonlocal_report(&m, Target::Aarch64UnknownNone).unwrap();
        assert!(!report.original_provider_obligations[0]
            .required_context
            .iter()
            .any(|s| s.contains("saved X30 is signed")));
        assert!(!report.provider_qualified);
    }
}
