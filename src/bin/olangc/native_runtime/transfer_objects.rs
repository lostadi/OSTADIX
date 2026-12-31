//! Build a pair of original, register-only assembly leaves through the
//! machine transfer lifter and selector. A byte comparison is a build
//! result. It confers no provider, caller, lifetime or execution authority.
use super::{
    digest,
    exception_inventory::{
        cie_raw_decoder::{checked_elf_sections, fde_function::symbol_tables},
        section_names,
    },
    source_recipe, NativeImportOptions, NativeSourceOptions,
};
use anyhow::{ensure, Context, Result};
use o_lang::ocore::{
    native_abi,
    native_machine_asm_reader::inventory::select_identity_mapped_source,
    native_machine_ir::*,
    native_machine_transfer::{self as transfer, TransferRole},
    Target,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::Path, process::Command};

pub(super) const FORMAT: &str = "ocore-native-transfer-recipe-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    schema: String,
    revision: String,
    targets: Vec<Pair>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    triple: String,
    save: Unit,
    restore: Unit,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    path: String,
    sha256: String,
    configured_sha256: String,
    aliases: Vec<String>,
}

fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Recipe {
    fn select(&self, target: Target) -> Result<&Pair> {
        ensure!(
            self.schema == FORMAT && hex(&self.revision, 40),
            "expected a pinned Git transfer recipe"
        );
        let mut seen = BTreeSet::new();
        for pair in &self.targets {
            ensure!(
                seen.insert(&pair.triple)
                    && Target::ALL
                        .iter()
                        .any(|t| pair.triple == format!("{}-unknown-linux-musl", t.architecture())),
                "duplicate or unsupported transfer triple"
            );
            let mut names = BTreeSet::new();
            ensure!(
                pair.save.path != pair.restore.path,
                "duplicate transfer source"
            );
            for unit in [&pair.save, &pair.restore] {
                ensure!(
                    unit.path
                        .split('/')
                        .all(|part| !matches!(part, "" | "." | "..")
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)))
                        && (unit.path.ends_with(".s") || unit.path.ends_with(".S")),
                    "expected a checkout-relative assembly source"
                );
                ensure!(
                    hex(&unit.sha256, 64) && hex(&unit.configured_sha256, 64),
                    "invalid transfer source digest"
                );
                ensure!(
                    !unit.aliases.is_empty()
                        && unit
                            .aliases
                            .iter()
                            .all(|s| !s.is_empty() && names.insert(s)),
                    "empty or repeated transfer alias"
                );
            }
        }
        let triple = format!("{}-unknown-linux-musl", target.architecture());
        self.targets
            .iter()
            .find(|p| p.triple == triple)
            .with_context(|| format!("missing required transfer pair for {triple}"))
    }
}

fn identity(data: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: data.len() as u64,
        sha256: digest(data),
    }
}

fn profile(target: Target) -> MachineProfile {
    let (architecture, abi) = match target {
        Target::X86_64UnknownNone => (Architecture::X86_64, MachineAbi::SysvAmd64),
        Target::Aarch64UnknownNone => (Architecture::Aarch64, MachineAbi::Aapcs64),
        Target::Riscv64UnknownNone => (Architecture::Rv64, MachineAbi::RiscvLp64d),
    };
    MachineProfile {
        architecture,
        abi,
        address_bits: 64,
        byte_order: ByteOrder::Little,
        entry_stack_alignment: 16,
        entry_stack_remainder: if architecture == Architecture::X86_64 {
            8
        } else {
            0
        },
        features: vec![StateFeature::UserRegisterBits],
        cfi: CfiPolicy::NoCfiDeclared,
    }
}

fn verify_object(data: &[u8], target: Target, aliases: &[String]) -> Result<()> {
    let (machine, sections) = checked_elf_sections(data)?;
    let flags = u32::from_le_bytes(data[48..52].try_into()?);
    let abi = native_abi::MachineAbi::from_frontend(
        target,
        (target == Target::Riscv64UnknownNone).then_some("lp64d"),
    )
    .context("transfer ABI")?;
    ensure!(
        machine == abi.elf_machine() && abi.accepts_elf_flags(flags),
        "unexpected transfer ELF ISA or ABI"
    );
    // This profile is one standalone leaf. Reject extra executable/data
    // sections, relocation tables, unwind information and undefined symbols.
    let names = section_names(data, &sections)?;
    let mut seen = BTreeSet::new();
    let mut text = None;
    for (i, (name, section)) in names.iter().zip(&sections).enumerate() {
        ensure!(seen.insert(name), "duplicate transfer section");
        match (name.as_str(), section.kind, section.flags) {
            ("", 0, 0) if i == 0 && section.size == 0 => (),
            (".strtab", 3, 0) | (".symtab", 2, 0) => (),
            (".text", 1, 6) if i > 0 && section.size > 0 && section.offset >= 64 => text = Some(i),
            (".riscv.attributes", 0x7000_0003, 0) if target == Target::Riscv64UnknownNone => (),
            _ => anyhow::bail!("unexpected transfer section or flags: {name}"),
        }
    }
    let text = text.context("missing executable transfer section")?;
    let tables = symbol_tables(data, &sections)?;
    let [table] = tables.as_slice() else {
        anyhow::bail!("expected a single transfer symbol table")
    };
    ensure!(
        table.error.is_none() && table.symbols.iter().all(|s| s.error.is_none()),
        "invalid transfer symbols"
    );
    let locals = sections[table.section_index].info;
    ensure!(
        locals > 0 && locals < table.symbols.len() && table.symbols[0].raw == [0; 24],
        "invalid ELF local symbol boundary"
    );
    for local in &table.symbols[1..locals] {
        let index = usize::from(local.section_index);
        ensure!(
            local.binding == 0
                && local.kind == 0
                && local.other == 0
                && local.size == 0
                && index > 0
                && sections
                    .get(index)
                    .is_some_and(|section| local.value < section.size),
            "invalid transfer local symbol"
        );
    }
    let mut exports = Vec::new();
    for s in &table.symbols[locals..] {
        ensure!(
            s.binding == 1
                && s.kind == 2
                && s.other == 0
                && s.value == 0
                && s.size == 0
                && usize::from(s.section_index) == text,
            "unexpected transfer symbol"
        );
        exports.push(
            s.name_bytes
                .as_deref()
                .context("missing transfer symbol name")?,
        );
    }
    ensure!(
        exports
            .iter()
            .copied()
            .eq(aliases.iter().map(String::as_bytes)),
        "object exports differ from transfer declarations"
    );
    Ok(())
}

// Command labels and filenames are compiler-owned. No command from a recipe,
// retained log, assembly declaration or machine operation is dispatched.
fn run(dir: &Path, events: &mut Vec<Value>, label: &str, command: &mut Command) -> Result<Vec<u8>> {
    let mut event = json!({"action":label, "program":command.get_program().to_str(),
        "args":command.get_args().map(|arg| arg.to_str()).collect::<Vec<_>>()});
    command.current_dir(dir).env_clear().env("LC_ALL", "C");
    for key in ["PATH", "LD_LIBRARY_PATH"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, &value);
            event[key] = json!(value.to_str());
        }
    }
    let result = command.output().with_context(|| format!("start {label}"))?;
    event["exit"] = json!(result.status.code());
    for (suffix, data) in [("stdout", &result.stdout), ("stderr", &result.stderr)] {
        fs::write(dir.join(format!("{label}.{suffix}")), data)?;
        event[suffix] = json!(identity(data));
    }
    events.push(event);
    ensure!(
        result.status.success(),
        "{label} failed ({}), see {label}.stderr",
        result.status
    );
    Ok(result.stdout)
}

struct Build<'a> {
    cc: &'a Path,
    git: &'a Path,
    target: Target,
    triple: &'a str,
    source: &'a Path,
    revision: &'a str,
    configuration: ArtifactIdentity,
}

impl Build<'_> {
    fn clang(&self) -> Command {
        let mut c = Command::new(self.cc);
        c.arg("--no-default-config")
            .arg(format!("--target={}", self.triple));
        if self.target == Target::Riscv64UnknownNone {
            c.args(["-march=rv64gc", "-mabi=lp64d"]);
        }
        c
    }

    fn build(
        &self,
        dir: &Path,
        unit: &Unit,
        role: TransferRole,
        events: &mut Vec<Value>,
    ) -> Result<Value> {
        fs::create_dir(dir)?;
        let path = self.source.join(&unit.path);
        ensure!(
            path.canonicalize()? == path && path.is_file(),
            "transfer source must be a regular checkout file"
        );
        let raw = fs::read(&path)?;
        ensure!(
            digest(&raw) == unit.sha256,
            "original source SHA-256 mismatch"
        );
        let blob = run(
            dir,
            events,
            "source",
            Command::new(self.git)
                .arg("--no-replace-objects")
                .arg("-C")
                .arg(self.source)
                .args([
                    "cat-file",
                    "blob",
                    &format!("{}:{}", self.revision, unit.path),
                ]),
        )?;
        ensure!(raw == blob, "source does not match pinned Git blob");
        let cpp = unit.path.ends_with(".S");
        if cpp {
            fs::write(dir.join("original.S"), &raw)?;
            run(
                dir,
                events,
                "preprocess",
                self.clang().args([
                    "-E",
                    "-P",
                    "-nostdinc",
                    "-MD",
                    "-MF",
                    "inputs",
                    "-MT",
                    "configured",
                    "original.S",
                    "-o",
                    "configured.s",
                ]),
            )?;
            ensure!(
                fs::read(dir.join("inputs"))? == b"configured: original.S\n",
                "undeclared assembly preprocessing input"
            );
        } else {
            fs::write(dir.join("configured.s"), &raw)?;
        }
        let configured = fs::read(dir.join("configured.s"))?;
        ensure!(
            digest(&configured) == unit.configured_sha256,
            "configured assembly SHA-256 mismatch"
        );
        // Identity spans refer only to the exact configured buffer. The Git
        // blob and CPP command inputs are retained separately for replay.
        let witness = SourceWitness {
            format: SOURCE_FORMAT.into(),
            input_form: MachineInputForm::ConfiguredAssemblyText,
            unit_id: unit.path.clone(),
            files: vec![SourceFile {
                id: 1,
                logical_path: if cpp {
                    "configured.s".into()
                } else {
                    unit.path.clone()
                },
                identity: identity(&configured),
            }],
            decoded_assembly: identity(&configured),
            build_configuration: self.configuration.clone(),
            frontend_event: identity(&serde_json::to_vec(&events)?),
        };
        let floor = select_identity_mapped_source(
            &configured,
            &configured,
            1,
            &witness,
            &profile(self.target),
            self.target,
        )?;
        fs::write(dir.join("inventory.json"), floor.inventory_json())?;
        let body = transfer::lower(
            &configured,
            floor.selection(),
            floor.inventory_json(),
            self.target,
            role,
        )?;
        let ops = serde_json::to_vec(body.steps())?;
        fs::write(dir.join("operations.json"), &ops)?;
        let plan = body.plan()?;
        ensure!(
            plan.aliases() == unit.aliases,
            "selected aliases differ from transfer recipe"
        );
        let selected = plan.assembly().as_bytes();
        ensure!(
            &identity(selected) == plan.identity(),
            "selection identity mismatch"
        );
        fs::write(dir.join("selected.s"), selected)?;
        for (tag, input, output) in [
            ("reference", "configured.s", "reference.o"),
            ("assemble", "selected.s", "selected.o"),
        ] {
            run(
                dir,
                events,
                tag,
                self.clang().args(["-c", input, "-o", output]),
            )?;
        }
        let object = fs::read(dir.join("selected.o"))?;
        ensure!(
            fs::read(dir.join("configured.s"))? == configured
                && fs::read(dir.join("selected.s"))? == selected
                && fs::read(&path)? == raw,
            "changed transfer source"
        );
        ensure!(
            object == fs::read(dir.join("reference.o"))?,
            "selected object differs from configured reference"
        );
        verify_object(&object, self.target, &unit.aliases)?;
        Ok(
            json!({"original":identity(&raw),"configured":identity(&configured),
            "inventory":identity(floor.inventory_json()),"operations":identity(&ops),
            "instructions":plan.instructions(),"operation_count":body.steps().len(),
            "aliases":plan.aliases(),"assembly":plan.identity(),"object":identity(&object)}),
        )
    }
}

// Replay against the in-memory record after *both* builds. No on-disk
// receipt supplies paths, product identities or command metadata here.
fn unchanged(path: &Path, expected: &Value) -> Result<()> {
    ensure!(
        path.canonicalize()? == path
            && path.is_file()
            && json!(identity(&fs::read(path)?)) == *expected,
        "changed retained transfer input or output: {}",
        path.display()
    );
    Ok(())
}

fn recheck(dir: &Path, source: &Path, unit: &Unit, record: &Value) -> Result<()> {
    let product = &record["product"];
    unchanged(&source.join(&unit.path), &product["original"])?;
    for (file, field) in [
        ("configured.s", "configured"),
        ("inventory.json", "inventory"),
        ("operations.json", "operations"),
        ("selected.s", "assembly"),
        ("reference.o", "object"),
        ("selected.o", "object"),
    ] {
        unchanged(&dir.join(file), &product[field])?;
    }
    if unit.path.ends_with(".S") {
        unchanged(&dir.join("original.S"), &product["original"])?;
        unchanged(
            &dir.join("inputs"),
            &json!(identity(b"configured: original.S\n")),
        )?;
    }
    for event in record["events"]
        .as_array()
        .context("missing transfer events")?
    {
        let tag = event["action"].as_str().context("missing action")?;
        for suffix in ["stdout", "stderr"] {
            unchanged(&dir.join(format!("{tag}.{suffix}")), &event[suffix])?;
        }
    }
    Ok(())
}

pub(super) fn compile(
    input: &Path,
    isa: &str,
    output: &Path,
    import: NativeImportOptions<'_>,
    options: NativeSourceOptions<'_>,
) -> Result<()> {
    let NativeSourceOptions { source, cc, .. } = options;
    ensure!(
        !NativeSourceOptions {
            source: None,
            cc: None,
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
        "transfer objects take only --native-runtime-source and --native-runtime-cc"
    );
    let source = source
        .context("missing --native-runtime-source checkout")?
        .canonicalize()?;
    let cc = cc
        .context("missing --native-runtime-cc Clang frontend")?
        .canonicalize()?;
    ensure!(cc.is_file(), "expected a Clang executable");
    let target = Target::parse(isa)
        .or_else(|| Target::from_architecture(isa))
        .with_context(|| format!("unsupported transfer ISA {isa:?}"))?;
    let data = fs::read(input)?;
    let recipe: Recipe = serde_json::from_slice(&data).context("decode paired transfer recipe")?;
    let pair = recipe.select(target)?;
    let out = source_recipe::new_output(output, &source, input)?;
    let pin = identity(&fs::read(&cc)?);
    let git = which::which("git")?.canonicalize()?;
    let compiler = std::env::current_exe()?.canonicalize()?;
    let git_pin = identity(&fs::read(&git)?);
    let compiler_pin = identity(&fs::read(&compiler)?);
    let configuration = json!({"recipe":identity(&data), "revision":recipe.revision,
        "target":target.id(),"triple":pair.triple,"cc":pin, "git":git_pin, "olangc":compiler_pin, "profile":profile(target)});
    fs::create_dir(&out)?;
    fs::write(out.join("recipe.json"), &data)?;
    let build = Build {
        cc: &cc,
        git: &git,
        target,
        triple: &pair.triple,
        source: &source,
        revision: &recipe.revision,
        configuration: identity(&serde_json::to_vec(&configuration)?),
    };
    let mut report = json!({"schema":"ocore-native-transfer-objects-v1", "configuration":configuration,
        "units":[], "failures":[], "objects_matched":false, "provider_qualified":false,
        "runtime_accepted":false,"runtime_complete":false,"native_execution_qualified":false,"executable":false,"all_isa_identity_qualified":false});
    for (name, role, unit) in [
        ("save", TransferRole::Save, &pair.save),
        ("restore", TransferRole::Restore, &pair.restore),
    ] {
        let mut events = Vec::new();
        let mut record = json!({"role":name, "path":unit.path});
        match build.build(&out.join(name), unit, role, &mut events) {
            Ok(product) => record["product"] = product,
            Err(error) => {
                let failure = format!("{name} ({}): {error:#}", unit.path);
                record["error"] = json!(failure);
                report["failures"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(failure));
            }
        }
        record["events"] = json!(events);
        report["units"].as_array_mut().unwrap().push(record);
    }
    for (index, (name, unit)) in [("save", &pair.save), ("restore", &pair.restore)]
        .into_iter()
        .enumerate()
    {
        let row = &report["units"][index];
        if row.get("product").is_some() {
            if let Err(error) = recheck(&out.join(name), &source, unit, row) {
                report["failures"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(format!("{name} recheck: {error:#}")));
            }
        }
    }
    if [&cc, &git, &compiler]
        .into_iter()
        .zip([&pin, &git_pin, &compiler_pin])
        .any(|(path, expected)| unchanged(path, &json!(expected)).is_err())
        || !fs::read(input).is_ok_and(|bytes| bytes == data)
        || unchanged(&out.join("recipe.json"), &json!(identity(&data))).is_err()
    {
        report["failures"]
            .as_array_mut()
            .unwrap()
            .push(json!("tool or recipe changed during transfer build"));
    }
    let matched = report["failures"] == json!([]);
    report["objects_matched"] = json!(matched);
    let receipt = out.join("transfers.json");
    fs::write(&receipt, serde_json::to_vec_pretty(&report)?)?;
    ensure!(
        matched,
        "transfer object build failed: {} (see {})",
        report["failures"],
        receipt.display()
    );
    println!("{}: both transfer objects match the original assembly. Provider qualification remains open. {}",target.id(),receipt.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MUSL: &str =
        include_str!("../../../../tools/ocore-runtime/libc/musl-transfers.recipe.json");

    #[test]
    fn pinned_transfer_pairs_match_every_current_profile() -> Result<()> {
        let recipe: Recipe = serde_json::from_str(MUSL)?;
        ensure!(
            Target::ALL.len() == recipe.targets.len(),
            "transfer profile missing"
        );
        for &target in Target::ALL {
            let pair = recipe.select(target)?;
            ensure!(
                pair.save.aliases.iter().any(|a| a == "setjmp")
                    && pair.restore.aliases.iter().any(|a| a == "longjmp")
            );
        }
        Ok(())
    }

    #[test]
    fn transfer_recipes_require_closed_distinct_inputs() -> Result<()> {
        let original: Value = serde_json::from_str(MUSL)?;
        let reject = |recipe: Value| {
            assert!(serde_json::from_value::<Recipe>(recipe)
                .map_or(true, |r| r.select(Target::X86_64UnknownNone).is_err()));
        };
        for (field, value) in [
            ("path", json!("../../escape.s")),
            ("path", json!("/input.s")),
            ("path", json!("bad.o")),
            ("sha256", json!("not-a-pin")),
            ("configured_sha256", json!("")),
            ("aliases", json!(["longjmp"])),
            ("aliases", json!([])),
            ("executable", json!(true)),
        ] {
            let mut bad = original.clone();
            bad["targets"][0]["save"][field] = value;
            reject(bad);
        }
        for bad in [
            json!([]),
            json!([original["targets"][1]]),
            json!([original["targets"][0], original["targets"][0]]),
        ] {
            let mut r = original.clone();
            r["targets"] = bad;
            reject(r);
        }
        let mut no_restore = original.clone();
        no_restore["targets"][0]
            .as_object_mut()
            .unwrap()
            .remove("restore");
        reject(no_restore);
        assert!(serde_json::from_str::<Recipe>(&MUSL.replacen(
            "\"schema\":",
            "\"schema\":\"a\",\"schema\":",
            1
        ))
        .is_err());
        Ok(())
    }

    #[test]
    fn transfer_object_rejects_empty_or_untyped_input() {
        for &target in Target::ALL {
            assert!(verify_object(&[], target, &[]).is_err());
            assert!(verify_object(&[0; 128], target, &["name".to_owned()]).is_err());
        }
    }
}
