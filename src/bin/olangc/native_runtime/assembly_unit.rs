//! Reconstruct a whole configured assembly unit from a pinned syntax capture.
//! Byte offsets identify the configured text only. The recipe selects the ABI
//! and every body before any operations are lifted. No recipe may supply
//! machine operations, relocation results or native entry authority.
use super::rv64_restore_object::{inspect_gnu_rv64_restore, SymbolKey};
use super::rv64_save_object::inspect_gnu_rv64_save;
use super::{digest, source_recipe, NativeImportOptions, NativeSourceOptions};
use anyhow::{anyhow, ensure, Context, Result};
use o_lang::ocore::{
    driver::configured_assembly::{self as driver, FloorFile},
    native_machine_asm_reader::inventory::SelectedSyntaxFloor,
    native_machine_asm_unit::{self as build, BodyFloor, SourceBodySelection},
    native_machine_asm_unit_artifact::{self as artifact, RequiredFloors},
    native_machine_ir::{
        ArtifactIdentity, MachineInterface, SelectedInstructionInventory, INVENTORY_FORMAT,
    },
    native_machine_unit::{self as unit, UnitSelection},
    Target,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Component, Path, PathBuf},
};

pub(super) const FORMAT: &str = "ocore-native-assembly-unit-recipe-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    schema: String,
    selection: FloorFile,
    configured: PathBuf,
    syntax_inventory: ArtifactIdentity,
    sections: Sections,
    bodies: Vec<Body>,
    #[serde(default, deserialize_with = "selected_object")]
    gnu_rv64_object: Option<GnuObject>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GnuObject {
    path: PathBuf,
    identity: ArtifactIdentity,
    symbol_table: usize,
    symbol_index: u32,
}

// A missing field requests the original source-only path. An explicitly
// supplied field must select an object, even if the caller sent JSON null.
fn selected_object<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<GnuObject>, D::Error> {
    GnuObject::deserialize(d).map(Some)
}

#[derive(PartialEq)]
struct Inputs {
    syntax: SelectedSyntaxFloor,
    object: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Sections {
    Explicit,
    GnuElfText,
    GnuElfTransfers,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    id: u64,
    symbol: String,
    record_ids: Vec<u64>,
    interface: MachineInterface,
}

fn pin(raw: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: raw.len() as u64,
        sha256: digest(raw),
    }
}

fn save(dir: &Path, name: &str, data: &[u8]) -> Result<FloorFile> {
    let path = dir.join(name);
    let mut file = fs::File::create_new(&path)?;
    file.write_all(data)?;
    file.sync_all()?;
    ensure!(fs::read(&path)? == data, "written file differs: {name}");
    Ok(FloorFile {
        path: name.into(),
        identity: pin(data),
    })
}

impl Recipe {
    fn select(&self, owner: &Path, target: Target) -> Result<Inputs> {
        ensure!(
            self.schema == FORMAT && !self.bodies.is_empty(),
            "expected a versioned recipe with at least one selected body"
        );
        ensure!(
            self.selection.path.file_name() == Some(self.selection.path.as_os_str())
                && self.configured.file_name().is_some()
                && self
                    .configured
                    .components()
                    .all(|c| matches!(c, Component::Normal(_))),
            "selection must be a direct child and configured source must be owner-relative"
        );
        let companion = self.gnu_rv64_object.as_ref().map(|o| FloorFile {
            path: o.path.clone(),
            identity: o.identity.clone(),
        });
        if companion.is_some() {
            ensure!(
                target == Target::Riscv64UnknownNone
                    && matches!(
                        self.sections,
                        Sections::GnuElfText | Sections::GnuElfTransfers
                    ),
                "comparison requires GNU RV64 assembly"
            );
        }
        let (floor, object) = driver::select_configured_syntax_with_object(
            &owner.join(&self.configured),
            &owner.join(&self.selection.path),
            &self.selection.identity,
            target,
            companion.as_ref(),
        )
        .map_err(|e| anyhow!("{}", e.message))?;
        ensure!(
            pin(floor.inventory_json()) == self.syntax_inventory,
            "source-derived syntax inventory differs from the prior selection"
        );
        Ok(Inputs {
            syntax: floor,
            object,
        })
    }

    fn lower(
        &self,
        inputs: &Inputs,
        target: Target,
        out: &Path,
        report: &mut Value,
    ) -> Result<Vec<u8>> {
        let syntax = &inputs.syntax;
        let parsed = syntax.read(target).map_err(|e| anyhow!("{e}"))?;
        report["records"] = json!(parsed.records.len());
        report["syntax_problems"] = json!(parsed.problems);
        ensure!(
            parsed.syntax_supported
                && parsed.coverage_relative_to_selected_inventory
                && !parsed.records.is_empty(),
            "assembly has unsupported or incomplete syntax"
        );
        let bodies: Vec<_> = self
            .bodies
            .iter()
            .map(|b| SourceBodySelection {
                id: b.id,
                symbol: b.symbol.clone(),
                record_ids: b.record_ids.clone(),
            })
            .collect();
        let observed = match self.sections {
            Sections::Explicit => build::observe_source_declarations(&parsed, &bodies),
            Sections::GnuElfText | Sections::GnuElfTransfers => {
                build::observe_gnu_elf_source_declarations(&parsed, &bodies)
            }
        };
        report["declaration_issues"] = json!(observed.issues);
        ensure!(
            observed.issues.is_empty() && observed.bodies.len() == bodies.len(),
            "incomplete assembly declarations or body selections"
        );
        let required = observed
            .declarations
            .context("missing assembly declarations")?;
        let format = match self.sections {
            Sections::Explicit => unit::inventory_format_for_declarations(&required),
            Sections::GnuElfText => unit::GNU_ELF_INVENTORY_FORMAT,
            Sections::GnuElfTransfers if target == Target::Aarch64UnknownNone => {
                unit::AARCH64_TRANSFER_INVENTORY
            }
            Sections::GnuElfTransfers => unit::GNU_TRANSFER_INVENTORY,
        };
        let mut selected = unit::SelectedUnitInventory {
            format: format.into(),
            source: parsed.source.clone(),
            profile: parsed.profile.clone(),
            required,
            bodies: vec![],
        };
        let mut raw_bodies = vec![];
        for (body, prior) in observed.bodies.into_iter().zip(&self.bodies) {
            ensure!(
                body.id == prior.id
                    && body.source_symbol == prior.symbol
                    && body.record_ids == prior.record_ids
                    && body
                        .items
                        .iter()
                        .map(|i| i.id)
                        .eq(prior.record_ids.iter().copied()),
                "body selection is not in the configured record order"
            );
            let identity = pin(&serde_json::to_vec(&body.items)?);
            let raw = serde_json::to_vec(&SelectedInstructionInventory {
                format: INVENTORY_FORMAT.into(),
                identity: identity.clone(),
                source: parsed.source.clone(),
                symbol: body.source_symbol,
                profile: parsed.profile.clone(),
                interface: prior.interface.clone(),
                items: body.items,
            })?;
            selected.bodies.push(unit::RequiredBody {
                id: body.id,
                symbol: body.symbol.context("missing body symbol")?,
                inventory: pin(&raw),
                machine_inventory_claim: identity,
                record_ids: body.record_ids,
            });
            raw_bodies.push((body.id, raw));
        }
        let unit_inventory = serde_json::to_vec(&selected)?;
        let selection = UnitSelection {
            source: parsed.source,
            profile: parsed.profile,
            inventory: pin(&unit_inventory),
        };
        let floors: Vec<_> = raw_bodies
            .iter()
            .map(|(id, raw)| BodyFloor {
                body: *id,
                inventory_json: raw,
            })
            .collect();
        let input = || build::ConstructInput {
            configured_assembly: syntax.configured_assembly(),
            syntax_selection: syntax.selection(),
            syntax_inventory_json: syntax.inventory_json(),
            unit_selection: &selection,
            unit_inventory_json: &unit_inventory,
            body_floors: &floors,
            target,
        };
        let raw = artifact::encode_configured_unit(input()).inspect_err(|error| {
            if let artifact::ArtifactError::Construction(failure) = error {
                report["construction_issues"] = json!(failure.issues);
                report["record_dispositions"] = json!(failure.records);
                report["body_dispositions"] = json!(failure.bodies);
            }
        })?;
        // Never choose the replay inputs from the new envelope.
        let rebuilt = artifact::readmit_configured_unit(
            &raw,
            RequiredFloors {
                syntax_selection: syntax.selection(),
                syntax_inventory_json: syntax.inventory_json(),
                unit_selection: &selection,
                unit_inventory_json: &unit_inventory,
                body_floors: &floors,
            },
            target,
        )?;
        ensure!(
            rebuilt.report.checked_records == parsed.records.len()
                && rebuilt.report.checked_bodies == self.bodies.len(),
            "incomplete reconstructed unit"
        );
        report["verification"] = json!(rebuilt.report);
        if let Some(witness) = &self.gnu_rv64_object {
            let bytes = inputs
                .object
                .as_deref()
                .context("missing selected RV64 object")?;
            let key = SymbolKey {
                symbol_table: witness.symbol_table,
                symbol_index: witness.symbol_index,
            };
            // Select a single comparison from the declared section contract.
            // A rejected object can never select another decoder or a source-only path.
            report["gnu_rv64_object"] = match self.sections {
                Sections::GnuElfText => serde_json::to_value(
                    inspect_gnu_rv64_restore(input(), bytes, &witness.identity, key)
                        .context("GNU RV64 configured source and symbol comparison failed")?,
                )?,
                Sections::GnuElfTransfers => serde_json::to_value(
                    inspect_gnu_rv64_save(input(), bytes, &witness.identity, key)
                        .context("GNU RV64 save entry comparison failed")?,
                )?,
                Sections::Explicit => anyhow::bail!("comparison requires GNU RV64 assembly"),
            };
        }
        let mut body_inventories = vec![];
        for (body, raw) in raw_bodies {
            let f = save(out, &format!("body-{body}.json"), &raw)?;
            body_inventories.push(driver::BodyFloorFile {
                body,
                path: f.path,
                identity: f.identity,
            });
        }
        let replay = driver::AssemblySelection {
            format: driver::SELECTION_FORMAT.into(),
            owner: out.into(),
            source: selection.source,
            profile: selection.profile,
            syntax_inventory: save(out, "syntax.json", syntax.inventory_json())?,
            unit_inventory: save(out, "unit.json", &unit_inventory)?,
            body_inventories,
        };
        report["configured"] = json!(save(out, "configured.s", syntax.configured_assembly())?);
        report["replay_selection"] =
            json!(save(out, "selection.json", &serde_json::to_vec(&replay)?)?);
        Ok(raw)
    }
}

pub(super) fn compile(
    input: &Path,
    isa: &str,
    output: &Path,
    import: NativeImportOptions<'_>,
    options: NativeSourceOptions<'_>,
) -> Result<()> {
    ensure!(
        !NativeSourceOptions {
            source: None,
            ..options
        }
        .requested()
            && import.llvm_library.is_none()
            && import.llvm_sha256.is_none()
            && import.tls_profile.is_none()
            && import.atomic_profile.is_none()
            && import.wide_volatile_profile.is_none()
            && import.linux_syscall_profile.is_none()
            && import.dependencies.is_empty(),
        "machine-unit accepts only --native-runtime-source as its input directory"
    );
    let owner = options
        .source
        .context("machine-unit needs --native-runtime-source with the selection directory")?
        .canonicalize()?;
    ensure!(owner.is_dir(), "expected a selection directory");
    let target = Target::parse(isa)
        .or_else(|| Target::from_architecture(isa))
        .context("unsupported assembly ISA")?;
    let data = fs::read(input)?;
    let recipe: Recipe = serde_json::from_slice(&data).context("decode assembly unit recipe")?;
    let out = source_recipe::new_output(output, &owner, input)?;
    let mut dir = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    dir.create(&out)?;
    let mut report = json!({"schema":"ocore-native-assembly-unit-report-v1","target":target.name(),
        "status":"BLOCKED","recipe":save(&out,"recipe.json",&data)?,
        "source_origin":"configured intermediate byte offsets only",
        "original_source_authenticated":false,"frontend_invoked":false,
        "original_unit_completeness_qualified":false,"selected_floor_authority_authenticated":false,
        "ordinary_native_admission":false,"runtime_qualified":false,"provider_qualified":false,
        "dependency_closure_complete":false,"native_execution_qualified":false,
        "isa_equivalence_qualified":false,"failures":[]});
    let result = (|| -> Result<()> {
        let inputs = recipe.select(&owner, target)?;
        let raw = recipe.lower(&inputs, target, &out, &mut report)?;
        ensure!(
            fs::read(input)? == data && recipe.select(&owner, target)? == inputs,
            "assembly recipe or held inputs changed during reconstruction"
        );
        report["artifact"] = json!(save(&out, "machine-unit.json", &raw)?);
        report["status"] = json!("RECONSTRUCTED");
        Ok(())
    })();
    if let Err(error) = &result {
        report["failures"] = json!([format!("{error:#}")]);
    }
    save(&out, "report.json", &serde_json::to_vec_pretty(&report)?)?;
    result?;
    println!("{}: reconstructed {} configured records. Native execution and provider admission remain open.",
        out.join("report.json").display(),report["records"]);
    Ok(())
}
