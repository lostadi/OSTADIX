//! Opt-in replay of a GNU object. No report commands, stored paths, linking,
//! native execution, or source-admission authority are used here.
use super::exception_inventory::cie_raw_decoder::{self, fde_function};
use fde_function::{inspect_gnu_rv64_elf64_le_rel, SymbolKey};
use o_lang::ocore::native_machine_ir::ArtifactIdentity;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn pin(bytes: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: u64::try_from(bytes.len()).unwrap(),
        sha256: hex::encode(Sha256::digest(bytes)),
    }
}

pub(super) fn original() -> (PathBuf, Value, Vec<u8>, ArtifactIdentity, SymbolKey) {
    let path = PathBuf::from(env::var_os("OCORE_RV64_LONGJMP_REPORT").unwrap());
    let bytes = fs::read(&path).unwrap();
    assert_eq!(
        pin(&bytes).sha256,
        env::var("OCORE_RV64_LONGJMP_SHA256").unwrap()
    );
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["schema"], "ostadix.rv64-longjmp-reference/v1");
    assert_eq!(report["target"], "riscv64-lp64d");
    assert_eq!(report["status"], "OBSERVED");
    assert_eq!(report["failures"], json!([]));
    for flag in [
        "machine_body_admitted",
        "native_execution_qualified",
        "runtime_qualified",
    ] {
        assert_eq!(report[flag], false);
    }
    let bytes = fs::read(path.with_file_name("original.o")).unwrap();
    let held = pin(&bytes);
    let lock: Value = serde_json::from_slice(
        &fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tools/ocore-runtime/c-compiler/glibc-jump-asm.lock.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        held.sha256,
        lock["targets"]["riscv64-lp64d"]["__longjmp"]["object_sha256"]
    );
    assert_eq!(report["files"]["original.o"], json!(held));
    // The independently held symbol in this particular frozen object.
    let key = SymbolKey {
        symbol_table: 18,
        symbol_index: 55,
    };
    (path, report, bytes, held, key)
}

#[test]
#[ignore = "requires a pinned rv64_longjmp_oracle.py report and original GNU object"]
fn gnu_rv64_original_cie_extent() {
    let (_, _, bytes, held, key) = original();
    let strict = fde_function::inspect_elf64_le_rel(&bytes).unwrap();
    assert!(strict.require_initial_rules_decoded().is_err());
    assert!(strict.require_all_defined_functions_matched().is_err());
    assert!(strict.selected_fde(&held, key).is_err());
    assert!(cie_raw_decoder::decode_elf64_le_rel(&bytes).is_err());

    let observed = json!(inspect_gnu_rv64_elf64_le_rel(&bytes, &held, key).unwrap());
    assert_eq!(observed["strict"], json!(strict.raw_object()));
    assert_eq!(observed["function_name"], json!(b"__longjmp"));
    assert_eq!(
        observed["extent"],
        json!({"section_index":1,"start":2,"size":104})
    );
    assert_eq!(
        observed["fde"],
        json!({"frame_section_index":15,"fde_section_offset":20})
    );
    assert_eq!(observed["start_label"]["symbol_index"], 5);
    assert_eq!(observed["end_label"]["symbol_index"], 35);
    assert_eq!(observed["register_update"], 2);
    assert_eq!(observed.get("established_cfa_offset"), Some(&Value::Null));
    println!("GNU_RV64_CIE={observed}");

    // Every changed frame or RELA bit must fail custody. Exercise the extent
    // logic separately with each changed object as a new candidate.
    let (_, sections) = cie_raw_decoder::checked_elf_sections(&bytes).unwrap();
    assert_eq!((sections[15].size, sections[16].size), (40, 72));
    let mut equivalent = Vec::new();
    for index in [15, 16] {
        let section = &sections[index];
        for offset in 0..section.size {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                changed[(section.offset + offset) as usize] ^= 1 << bit;
                assert!(inspect_gnu_rv64_elf64_le_rel(&changed, &held, key).is_err());
                if let Ok(rebound) = inspect_gnu_rv64_elf64_le_rel(&changed, &pin(&changed), key) {
                    let rebound = json!(rebound);
                    assert_eq!(rebound["extent"], observed["extent"]);
                    assert_eq!(rebound["end_label"]["symbol_index"], 39);
                    equivalent.push((index, offset, bit));
                }
            }
        }
    }
    // Local end labels #35 and #39 occupy the same section and offset.
    // Replacing one with the other preserves the interval, not the object.
    assert_eq!(equivalent, [(16, 36, 2)]);
    for len in 0..bytes.len() {
        let cut = &bytes[..len];
        assert!(inspect_gnu_rv64_elf64_le_rel(cut, &pin(cut), key).is_err());
    }
    let headers = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
    // A non-null first header or unexpected .eh_frame dependencies and
    // fixed entry size contradict this ordinary GNU RELA object profile.
    for at in [
        headers + 4,
        headers + 15 * 64 + 40,
        headers + 15 * 64 + 44,
        headers + 15 * 64 + 56,
    ] {
        let mut changed = bytes.clone();
        changed[at] = 1;
        assert!(inspect_gnu_rv64_elf64_le_rel(&changed, &pin(&changed), key).is_err());
    }
    // A second .eh_frame fixup carrier may not escape the REL/RELA reader.
    let header = headers + 7 * 64;
    for (kind, flags) in [(19u32, 0u64), (1, 0x40)] {
        let mut extra = bytes.clone();
        extra[header + 4..header + 8].copy_from_slice(&kind.to_le_bytes());
        extra[header + 8..header + 16].copy_from_slice(&flags.to_le_bytes());
        extra[header + 44..header + 48].copy_from_slice(&15u32.to_le_bytes());
        let error = inspect_gnu_rv64_elf64_le_rel(&extra, &pin(&extra), key).unwrap_err();
        assert!(error
            .to_string()
            .contains("additional GNU RV64 frame fixup"));
    }
    // #6 has the same name, value and code section as #5. It is still a
    // different symbol and may not silently replace only SUB32's input.
    let mut changed = bytes.clone();
    changed[sections[16].offset as usize + 2 * 24 + 12] = 6;
    assert!(inspect_gnu_rv64_elf64_le_rel(&changed, &pin(&changed), key).is_err());
}
