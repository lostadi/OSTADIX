//! Diagnostic only. Lower the six configured musl jump streams retained by
//! compare_jumps.py. Run with --comparison /path/to/comparison.json.
//! Add --with-origins to consume held source maps. check_transfers.py with
//! the same option must independently replay the Clang evidence.
//! --with-origins --select-assembly adds a separate candidate assembly plan.
//! Only the comparison driver checks objects and runs guarded executables.
//!
//! The API's transfer steps are distinct from ordinary MachineBody operations.
//! The profile excludes signals, faults, CET, PAC/GCS, CFI and managed frames.
//! No lifetime, source authentication or provider admission follows.
use anyhow::{bail, ensure, Context, Result};
use ostadix_api::ocore::{
    native_machine_asm_reader as reader,
    native_machine_ir::*,
    native_machine_transfer::{lower, TransferRole},
    Target,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

// Exact scope of this ABI experiment. Never let a report assert its own
// altered assembly as the selected musl implementation.
const REVISION: &str = "0784374d561435f7c787a555aeab8ede699ed298";
fn selected_sha(arch: &str, name: &str) -> Result<&'static str> {
    Ok(match (arch, name) {
        ("x86_64", "setjmp.s") => {
            "7b74b13ad4bdacf019ff72dc55486119b6d8caa5ba1417f88d73d2b583223425"
        }
        ("x86_64", "longjmp.s") => {
            "c505c42f1a48b1150f9b8ef5f8f13b224c65ee1a7c0765354dbdf66d9eb177e6"
        }
        ("aarch64", "setjmp.s") => {
            "0c06b1b8653aa93217c00b6cd13f987b3eb8630fad1a72bd1554c2641c799389"
        }
        ("aarch64", "longjmp.s") => {
            "2333947c6aae6df011b6f1d6d92e29c0a38c5f4982cd67cfc929c160dcdda63f"
        }
        ("riscv64", "setjmp.S") => {
            "0d6afb1040742c02e01c5c122f0c20d083faf447ee0c75be939c93e6c96d5a66"
        }
        ("riscv64", "longjmp.S") => {
            "6a1caa8ac715acf78677ac7ffcb9869198f2f0ebe8317fc0b9b22b07ff58b195"
        }
        ("riscv64", "setjmp.s") => {
            "3773c9e6bef8f0bd9dd0a67a3bdf16969a5137a301bc1f4c6190e3eb60ab836b"
        }
        ("riscv64", "longjmp.s") => {
            "128ed30eaa85edc81087e7dba2a11f2a1e5d9bc5aa64c38eca693a9630299e53"
        }
        _ => bail!("missing selected stream for {arch}/{name}"),
    })
}

fn identity(data: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: data.len() as u64,
        sha256: hex::encode(Sha256::digest(data)),
    }
}

fn path(pin: &Value) -> Result<&Path> {
    Ok(Path::new(pin["path"].as_str().context("missing path")?))
}

fn pinned(pin: &Value, expected: &Path) -> Result<Vec<u8>> {
    ensure!(
        path(pin)? == expected && expected.canonicalize()? == expected && expected.is_file(),
        "unexpected file for {}",
        expected.display()
    );
    let bytes = fs::read(expected)?;
    ensure!(
        *pin == json!({"path": expected,"bytes": bytes.len(), "sha256": identity(&bytes).sha256}),
        "pin mismatch for {}",
        expected.display()
    );
    Ok(bytes)
}

fn command<'a>(
    report: &'a Value,
    cwd: &Path,
    tag: &str,
    argv: &[String],
    env: &Value,
) -> Result<&'a Value> {
    let stdout = cwd.join(format!("{tag}.stdout"));
    let mut matches = report["commands"]
        .as_array()
        .context("missing commands")?
        .iter()
        .filter(|c| c["stdout"]["path"] == json!(stdout));
    let row = matches.next().with_context(|| format!("missing {tag}"))?;
    ensure!(
        matches.next().is_none()
            && row["cwd"] == json!(cwd)
            && row["argv"] == json!(argv)
            && row["status"] == 0
            && row["expected"] == 0
            && row["environment"] == *env,
        "unexpected {tag} command"
    );
    pinned(&row["stderr"], &cwd.join(format!("{tag}.stderr")))?;
    Ok(row)
}

// The selected RV sources have one statement per line and one taken guard.
// Check every recorded span against that fixed input before using it in the
// syntax reader. Token dump, macro and conditional replay belong to the
// independent checker. A producer claim alone does not authenticate a map.
fn check_direct_records(
    original: &[u8],
    configured: &[u8],
    records: &[reader::RequiredRecord],
    map: &Value,
) -> Result<()> {
    fn lines(bytes: &[u8]) -> Result<Vec<(SourceSpan, &str)>> {
        let mut rows = Vec::new();
        let mut offset = 0;
        for line in std::str::from_utf8(bytes)?.split_inclusive('\n') {
            let text = line.trim();
            let start = (offset + line.len() - line.trim_start().len()) as u64;
            offset += line.len();
            if !matches!(text, "" | "#ifndef __riscv_float_abi_soft" | "#endif") {
                rows.push((
                    SourceSpan {
                        start,
                        end: start + text.len() as u64,
                    },
                    text,
                ));
            }
        }
        Ok(rows)
    }
    fn directive(original: &str, text: &str) -> Result<SourceSpan> {
        let start = original.find(text).context("missing RV guard")? as u64;
        Ok(SourceSpan {
            start,
            end: start + text.len() as u64,
        })
    }
    // The two selected files use bare identifiers, decimal offsets and
    // punctuation. Do not project this grammar onto arbitrary assembly.
    fn tokens(mut input: &[u8], mut pos: u64) -> Result<Vec<(&str, SourceSpan)>> {
        let mut out = Vec::new();
        while let Some(&first) = input.first() {
            let (kind, len) = match first {
                b' ' | b'\t' => ("", 1),
                b'.' => ("period", 1),
                b':' => ("colon", 1),
                b',' => ("comma", 1),
                b'%' => ("percent", 1),
                b'(' => ("l_paren", 1),
                b')' => ("r_paren", 1),
                b'0'..=b'9' => (
                    "numeric_constant",
                    input.iter().take_while(|b| b.is_ascii_digit()).count(),
                ),
                b'_' | b'a'..=b'z' | b'A'..=b'Z' => (
                    "identifier",
                    input
                        .iter()
                        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
                        .count(),
                ),
                _ => bail!("unsupported RV token"),
            };
            let end = pos + len as u64;
            if !kind.is_empty() {
                out.push((kind, SourceSpan { start: pos, end }));
            }
            input = &input[len..];
            pos = end;
        }
        Ok(out)
    }
    let source = std::str::from_utf8(original)?;
    ensure!(
        map["conditional"]
            == json!({"name":"__riscv_float_abi_soft",
        "defined":false,"taken":true,"opening":directive(source,"#ifndef __riscv_float_abi_soft")?,
        "closing":directive(source,"#endif")?}),
        "wrong RV guard"
    );
    let mut expected = Vec::new();
    let before = lines(original)?;
    let after = lines(configured)?;
    ensure!(
        records.len() == before.len() && before.len() == after.len(),
        "incomplete source mapping"
    );
    for (i, ((origin, input), (span, output))) in before.into_iter().zip(after).enumerate() {
        let record = &records[i];
        ensure!(
            record.id == i as u64
                && record.span == span
                && record.origins
                    == [OriginalSpan {
                        file: 1,
                        span: origin
                    }]
                && input
                    .split_ascii_whitespace()
                    .eq(output.split_ascii_whitespace()),
            "different source mapping at record {i}"
        );
        let src = tokens(input.as_bytes(), origin.start)?;
        let dst = tokens(output.as_bytes(), span.start)?;
        ensure!(
            src.len() == dst.len(),
            "different token count at record {i}"
        );
        for ((kind, orig), (configured_kind, span)) in src.into_iter().zip(dst) {
            ensure!(
                kind == configured_kind,
                "different token kind at record {i}"
            );
            expected.push(
                json!({"id":expected.len(),"record":i,"kind":kind,"span":span,
                "origin":OriginalSpan{file:1,span:orig}}),
            );
        }
    }
    ensure!(
        map["tokens"] == Value::Array(expected),
        "different RV token origins"
    );
    Ok(())
}

struct Capture<'a> {
    with_origins: bool,
    root: &'a Path,
    report: &'a Value,
    compiler: &'a str,
    compiler_pin: &'a Value,
    toolchain: ArtifactIdentity,
    git_env: Value,
    compiler_env: Value,
}

impl Capture<'_> {
    fn unit(&self, target: Target, stem: &str, select: bool) -> Result<(Value, Option<Value>)> {
        let arch = target.architecture();
        let (lane, architecture, abi) = match arch {
            "x86_64" => ("x86_64-sysv", Architecture::X86_64, MachineAbi::SysvAmd64),
            "aarch64" => (
                "aarch64-aapcs64",
                Architecture::Aarch64,
                MachineAbi::Aapcs64,
            ),
            "riscv64" => ("riscv64-lp64d", Architecture::Rv64, MachineAbi::RiscvLp64d),
            _ => bail!("missing jump-provider profile for {arch}"),
        };
        let row = &self.report["lanes"][lane];
        let dir = self.root.join(lane);
        let rv = architecture == Architecture::Rv64;
        let triple = format!("{arch}-unknown-linux-musl");
        let flags = if rv {
            vec!["-march=rv64gc", "-mabi=lp64d"]
        } else {
            vec![]
        };
        ensure!(
            row["profile"] == json!({"triple":triple, "flags":flags}),
            "wrong frontend profile"
        );
        let assembly = format!("{stem}.s");
        let source = if rv {
            format!("{stem}.S")
        } else {
            assembly.clone()
        };
        let obj = format!("{stem}.o");
        let selected = |name: &str| -> Result<Vec<u8>> {
            let bytes = pinned(&row["files"][name], &dir.join(name))?;
            ensure!(
                identity(&bytes).sha256 == selected_sha(arch, name)?,
                "different selected bytes {name}"
            );
            Ok(bytes)
        };
        let original = selected(&source)?;
        let upstream = path(&self.report["source"])?
            .join("src/setjmp")
            .join(arch)
            .join(&source);
        ensure!(
            original == pinned(&row["original_sources"][stem], &upstream)?,
            "different upstream bytes"
        );
        let tag = format!("source-{stem}");
        let blob = command(
            self.report,
            &dir,
            &tag,
            &[
                path(&self.report["git"])?.display().to_string(),
                "-C".into(),
                path(&self.report["source"])?.display().to_string(),
                "cat-file".into(),
                "blob".into(),
                format!("{REVISION}:src/setjmp/{arch}/{source}"),
            ],
            &self.git_env,
        )?;
        ensure!(
            original == pinned(&blob["stdout"], &dir.join(format!("{tag}.stdout")))?,
            "different Git blob"
        );
        let configured = selected(&assembly)?;
        let frontend = |phase: &str, args: &[&str]| -> Result<&Value> {
            let mut argv = vec![self.compiler.into(), format!("--target={triple}")];
            argv.extend(flags.iter().chain(args).map(|arg| arg.to_string()));
            let tag = format!("{phase}-{stem}");
            let event = command(self.report, &dir, &tag, &argv, &self.compiler_env)?;
            pinned(&event["stdout"], &dir.join(format!("{tag}.stdout")))?;
            Ok(event)
        };
        let preprocess = if rv {
            Some(frontend(
                "preprocess",
                &["-E", "-P", &source, "-o", &assembly],
            )?)
        } else {
            None
        };
        let event = frontend("assemble", &["-c", &assembly, "-o", &obj])?;
        pinned(&row["files"][&obj], &dir.join(&obj))?;
        let logical_path = if self.with_origins {
            format!("src/setjmp/{arch}/{source}")
        } else {
            format!("configured/{arch}/{assembly}")
        };
        let mut frontend_event = identity(&serde_json::to_vec(event)?);
        let mapped = if self.with_origins && rv {
            let name = format!("{stem}.origins.json");
            let bytes = pinned(&row["files"][&name], &dir.join(&name))?;
            let map: Value = serde_json::from_slice(&bytes)?;
            let mut canonical = serde_json::to_vec(&map)?;
            canonical.push(b'\n');
            ensure!(
                bytes == canonical && map.as_object().is_some_and(|o| o.len() == 9),
                "unexpected CPP map encoding or fields"
            );
            let macros = frontend("macros", &["-E", "-dM", &source])?;
            let tokens = frontend("tokens", &["-E", "-P", "-Xclang", "-dump-tokens", &source])?;
            let cc = self.compiler_pin;
            ensure!(
                map["schema"] == "ostadix.musl-rv64-cpp-origins/v1"
                    && map["unit"] == logical_path
                    && map["original"] == json!(identity(&original))
                    && map["configured"] == json!(identity(&configured))
                    && map["compiler"] == json!({"bytes":cc["bytes"], "sha256":cc["sha256"]})
                    && map["events"]
                        == json!({
                            "preprocess":identity(&serde_json::to_vec(&preprocess)?),
                            "macros":identity(&serde_json::to_vec(macros)?),
                            "tokens":identity(&serde_json::to_vec(tokens)?)
                        }),
                "different CPP inputs or event identities"
            );
            let records: Vec<reader::RequiredRecord> =
                serde_json::from_value(map["records"].clone())?;
            check_direct_records(&original, &configured, &records, &map)?;
            frontend_event = identity(&serde_json::to_vec(&(frontend_event, identity(&bytes)))?);
            Some(records)
        } else {
            None
        };
        let witness = SourceWitness {
            format: SOURCE_FORMAT.into(),
            input_form: MachineInputForm::ConfiguredAssemblyText,
            unit_id: logical_path.clone(),
            files: vec![SourceFile {
                id: 1,
                logical_path,
                identity: identity(if self.with_origins {
                    &original
                } else {
                    &configured
                }),
            }],
            decoded_assembly: identity(&configured),
            build_configuration: self.toolchain.clone(),
            frontend_event,
        };
        let profile = MachineProfile {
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
        };
        let role = match stem {
            "setjmp" => TransferRole::Save,
            "longjmp" => TransferRole::Restore,
            _ => bail!("unexpected transfer role"),
        };
        let (inventory, body) = if let Some(records) = mapped {
            let inventory = reader::SyntaxInventory {
                format: reader::SYNTAX_INVENTORY_FORMAT.into(),
                source: witness.clone(),
                profile: profile.clone(),
                records,
            };
            let bytes = serde_json::to_vec(&inventory)?;
            let selection = reader::ReadSelection {
                source: witness,
                profile,
                inventory: identity(&bytes),
            };
            let body = lower(&configured, &selection, &bytes, target, role)?;
            (serde_json::to_value(inventory)?, body)
        } else {
            let floor = reader::inventory::select_identity_mapped_source(
                &configured,
                if self.with_origins {
                    &original
                } else {
                    &configured
                },
                1,
                &witness,
                &profile,
                target,
            )?;
            (
                serde_json::from_slice::<Value>(floor.inventory_json())?,
                lower(
                    &configured,
                    floor.selection(),
                    floor.inventory_json(),
                    target,
                    role,
                )?,
            )
        };
        let ops = body.steps();
        let plan = if select {
            let selected = body.plan()?;
            Some(
                json!({"lane":lane,"stem":stem,"target":selected.target().id(),
                "aliases":selected.aliases(),"instructions":selected.instructions(),
                "assembly":selected.assembly(),"identity":selected.identity(),"relifted":true}),
            )
        } else {
            None
        };
        Ok((
            json!({"lane":lane,"stem":stem,"target":target.id(),"original":identity(&original),
            "configured":identity(&configured),"inventory":inventory,"ops":ops}),
            plan,
        ))
    }
}

fn options(args: &[std::ffi::OsString]) -> Result<(bool, bool)> {
    let with_origins = args.len() >= 3 && args[2] == "--with-origins";
    let select = args.len() == 4 && with_origins && args[3] == "--select-assembly";
    ensure!(
        (args.len() == 2 || (args.len() == 3 && with_origins) || select)
            && args[0] == "--comparison",
        "usage: ocore_jump_transfers --comparison FILE [--with-origins [--select-assembly]]"
    );
    Ok((with_origins, select))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let (with_origins, select) = options(&args)?;
    let file = Path::new(&args[1]).canonicalize()?;
    let root = file.parent().context("missing comparison directory")?;
    let raw = fs::read(&file)?;
    let report: Value = serde_json::from_slice(&raw)?;
    ensure!(
        report["schema"] == "ostadix.musl-jump-callers/v1"
            && report["status"] == "CALLER_MATCH"
            && report["failures"] == json!([])
            && report["source"]["revision"] == REVISION
            && [
                "provider_qualified",
                "provider_assembly_lowered",
                "runtime_accepted",
                "unwind_qualified",
                "native_execution_qualified",
                "all_isa_identity_qualified"
            ]
            .iter()
            .all(|key| report[*key] == false),
        "unexpected comparison or qualification claim"
    );
    let pin = &report["toolchain"];
    let bytes = pinned(pin, path(pin)?)?;
    let tools: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        tools["schema"] == "ocore-original-runtime-toolchain-v1",
        "wrong toolchain"
    );
    let tool = |role: &str| -> Result<&str> {
        let pin = &tools["tools"][role];
        pinned(pin, path(pin)?)?;
        pin["path"].as_str().context("missing tool")
    };
    pinned(&report["git"], path(&report["git"])?)?;
    let git_env = json!({"PATH":"/usr/bin:/bin","TZ":"UTC","LC_ALL":"C",
        "GIT_NO_REPLACE_OBJECTS":"1","GIT_OPTIONAL_LOCKS":"0"});
    let mut compiler_env = git_env.clone();
    for (k, v) in tools["environment"]
        .as_object()
        .context("missing toolchain environment")?
    {
        ensure!(
            matches!(k.as_str(), "PATH" | "LD_LIBRARY_PATH") && v.is_string(),
            "unexpected environment"
        );
        compiler_env[k] = v.clone();
    }
    let catalog = command(
        &report,
        root,
        "targets",
        &[tool("ocorec")?.into(), "--list-targets".into()],
        &compiler_env,
    )?;
    let actual: Value =
        serde_json::from_slice(&pinned(&catalog["stdout"], &root.join("targets.stdout"))?)?;
    let expected: Vec<_> = Target::ALL
        .iter()
        .map(|t| {
            json!({
                "id":t.id(), "architecture":t.architecture(), "target":t.name(),
                "assembler_triple":t.triple(), "aliases":t.aliases()
            })
        })
        .collect();
    ensure!(
        actual
            == json!({"schema":"ocore-target-catalog-v1","scope":"canonical-target-declarations-only",
        "targets":expected})
            && ["x86_64", "aarch64", "rv64gc"]
                .iter()
                .all(|id| Target::ALL.iter().any(|target| target.id() == *id))
            && report["lanes"]
                .as_object()
                .context("missing comparison lanes")?
                .len()
                == Target::ALL.len(),
        "target set differs or needs additional jump profiles"
    );
    let capture = Capture {
        with_origins,
        root,
        report: &report,
        compiler: tool("cc")?,
        compiler_pin: &tools["tools"]["cc"],
        toolchain: identity(&bytes),
        git_env,
        compiler_env,
    };
    let mut units = Vec::new();
    let mut plans = Vec::new();
    let mut failures = Vec::new();
    for &target in Target::ALL {
        for stem in ["setjmp", "longjmp"] {
            match capture.unit(target, stem, select) {
                Ok((unit, plan)) => {
                    units.push(unit);
                    plans.extend(plan);
                }
                Err(error) => failures.push(format!("{}/{stem}: {error:#}", target.id())),
            }
        }
    }
    ensure!(failures.is_empty(), "{}", failures.join("\n"));
    let transfers = json!({"schema":if with_origins {"ostadix.musl-jump-transfers/v2"} else {"ostadix.musl-jump-transfers/v1"},"comparison":identity(&raw),
        "units":units,"provider_qualified":false,"runtime_accepted":false,"executable":false,"cpp_origin_map":with_origins});
    if select {
        ensure!(plans.len() == Target::ALL.len() * 2, "missing selection");
        println!(
            "{}",
            json!({"schema":"ostadix.musl-jump-selected/v1","transfers":transfers,
            "plans":plans,"provider_qualified":false,"runtime_accepted":false,"executable":false})
        );
    } else {
        println!("{transfers}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembly_selection_requires_original_mapping() {
        let parse = |flags: &[&str]| {
            let args = ["--comparison", "input.json"]
                .into_iter()
                .chain(flags.iter().copied())
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>();
            options(&args)
        };
        assert_eq!(parse(&[]).unwrap(), (false, false));
        assert_eq!(parse(&["--with-origins"]).unwrap(), (true, false));
        assert_eq!(
            parse(&["--with-origins", "--select-assembly"]).unwrap(),
            (true, true)
        );
        assert!(parse(&["--select-assembly"]).is_err());
        assert!(parse(&["--select-assembly", "--with-origins"]).is_err());
        assert!(parse(&["--with-origins", "--select-assembly", "--execute"]).is_err());
    }

    #[test]
    fn every_target_needs_distinct_selected_streams() -> Result<()> {
        let mut pins = std::collections::BTreeSet::new();
        for target in Target::ALL {
            let arch = target.architecture();
            for stem in ["setjmp", "longjmp"] {
                assert!(pins.insert(selected_sha(arch, &format!("{stem}.s"))?));
                if arch == "riscv64" {
                    assert!(pins.insert(selected_sha(arch, &format!("{stem}.S"))?));
                }
            }
        }
        assert!(!pins.is_empty());
        assert!(selected_sha("added_backend", "setjmp.s").is_err());
        Ok(())
    }
}
