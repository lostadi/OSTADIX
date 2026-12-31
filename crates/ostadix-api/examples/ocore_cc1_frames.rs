//! Diagnostic probes on every original chibicc function range in a retained CC1 input.
//! The selected interface and byte range are hypotheses, never whole-file or ABI authority.
use anyhow::{ensure, Context, Result};
use ostadix_api::ocore::{
    native_machine_asm_reader as reader, native_machine_asm_unit as asm,
    native_machine_emit_x86_64, native_machine_ir::*, native_machine_unit as unit, Target,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    io::{self, BufRead},
    path::Path,
};

fn digest(raw: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: raw.len() as u64,
        sha256: hex::encode(Sha256::digest(raw)),
    }
}

// This envelope belongs to the pinned CC1 producer, not the general assembly
// reader. Refuse unexpected headers instead of skipping an unrecognized function.
fn ranges(data: &[u8]) -> Result<Vec<(usize, usize, String)>> {
    let mut headers = Vec::new();
    let mut names = BTreeSet::new();
    let mut text_sections = 0;
    let mut start = 0;
    for line in data.split_inclusive(|&b| b == b'\n') {
        // Count sections separately so a lost or reclassified first header
        // cannot turn a whole function into ignored file-level data.
        for (index, statement) in line.split(|&b| b == b';').enumerate() {
            let statement = statement.trim_ascii_start();
            if statement.starts_with(b".text") {
                ensure!(line == b"  .text\n", "unexpected CC1 text section");
                text_sections += 1;
            }
            ensure!(
                index == 0 || !statement.starts_with(b".type"),
                "unexpected second directive"
            );
        }
        if line.trim_ascii_start().starts_with(b".type") {
            if line.ends_with(b", @object\n") {
                start += line.len();
                continue;
            }
            let name = std::str::from_utf8(line)?
                .strip_prefix("  .type ")
                .and_then(|s| s.strip_suffix(", @function\n"))
                .context("unknown CC1 .type directive")?;
            ensure!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "unrecognized function identifier"
            );
            ensure!(names.insert(name), "duplicate function definition {name}");
            let before = &data[..start];
            let preamble = ["globl", "local"]
                .map(|binding| format!("  .{binding} {name}\n  .text\n"))
                .into_iter()
                .find(|p| before.ends_with(p.as_bytes()))
                .context("missing matching CC1 function preamble")?;
            let offset = start - preamble.len();
            ensure!(
                offset == 0 || data[offset - 1] == b'\n',
                "function preamble not at line start"
            );
            ensure!(
                data[start + line.len()..].starts_with(format!("{name}:\n").as_bytes()),
                "mismatched function label"
            );
            headers.push((offset, name.to_owned()));
        }
        start += line.len();
    }
    ensure!(text_sections == headers.len(), "unmatched CC1 text section");
    let mut result = Vec::with_capacity(headers.len());
    let mut headers = headers.into_iter().peekable();
    while let Some((start, name)) = headers.next() {
        let end = headers.peek().map_or(data.len(), |entry| entry.0);
        ensure!(
            data[start..end].ends_with(b"  ret\n"),
            "missing terminal CC1 ret for {name}"
        );
        result.push((start, end, name));
    }
    Ok(result)
}

// Both probes always use the same range. The integer profile has no authority
// to satisfy the broader state requirements.
fn profile(broad: bool) -> MachineProfile {
    let mut features = vec![StateFeature::UserRegisterBits];
    if broad {
        features.extend([
            StateFeature::ThreadPointer,
            StateFeature::FloatingEnvironment,
        ]);
    }
    MachineProfile {
        architecture: Architecture::X86_64,
        abi: MachineAbi::SysvAmd64,
        address_bits: 64,
        byte_order: ByteOrder::Little,
        entry_stack_alignment: 16,
        entry_stack_remainder: 8,
        features,
        cfi: CfiPolicy::NoCfiDeclared,
    }
}

fn interface() -> MachineInterface {
    let full = |register| RegisterView {
        register,
        low_bit: 0,
        bits: 64,
    };
    let gpr = |name| full(PhysicalRegister::X86Gpr { name });
    use X86Gpr::*;
    MachineInterface {
        entry: EntryInterface {
            policy: EntryPolicy::NoImplicitFrameOrScratch,
            memory: MemoryInterface::OrderedProcessData,
            initialized: [Rsp, Rbp, Rdi, Rsi, Rdx, Rcx, R8, R9]
                .into_iter()
                .map(gpr)
                .chain([full(PhysicalRegister::X86Pc)])
                .collect(),
        },
        exits: vec![ExitInterface {
            id: 0,
            kind: ExitKind::OrdinaryReturn,
            outputs: vec![gpr(Rsp), gpr(Rbp), gpr(Rax)],
            preserved: vec![],
        }],
    }
}

fn rejected(reason: &str, detail: Value) -> Value {
    json!({"stage":"rejected","reason":reason,"detail":detail})
}

fn probe(
    source: &SourceWitness,
    name: &str,
    raw: &[u8],
    broad: bool,
    select_leaves: bool,
) -> Result<Value> {
    let target = Target::X86_64UnknownNone;
    let profile = profile(broad);
    let selection =
        reader::inventory::select_identity_mapped_source(raw, raw, 0, source, &profile, target)
            .map_err(|e| anyhow::anyhow!("range inventory: {e}"))?;
    let parsed = selection
        .read(target)
        .map_err(|e| anyhow::anyhow!("range reader: {e}"))?;
    if !parsed.syntax_supported {
        let issues = parsed
            .problems
            .iter()
            .map(|p| json!({"record":p.record,"reason":p.reason,"kind":format!("{:?}",p.kind)}))
            .collect();
        return Ok(rejected("syntax", Value::Array(issues)));
    }
    // The binding, section and type preamble and all locations stay in the
    // unit. Every other record from the initial label onward is body-owned.
    let obs = asm::observe_source_declarations(
        &parsed,
        &[asm::SourceBodySelection {
            id: 0,
            symbol: name.to_owned(),
            record_ids: parsed
                .records
                .iter()
                .skip(3)
                .filter(|r| r.required.kind != reader::SyntaxKind::Debug)
                .map(|r| r.required.id)
                .collect(),
        }],
    );
    if !obs.issues.is_empty() {
        return Ok(rejected("declarations", json!(obs.issues)));
    }
    ensure!(obs.bodies.len() == 1, "missing or extra body");
    let body = obs.bodies.into_iter().next().context("missing body")?;
    let required = obs.declarations.context("missing declarations")?;
    // Only the narrower diagnostic may request this additional entry
    // precondition. Keep it visible in the output and inventory digest.
    let repeats: Vec<_> = parsed
        .records
        .iter()
        .filter(|r| {
            matches!(
                r.syntax,
                reader::Syntax::Instruction {
                    opcode: reader::Opcode::X86 {
                        operation: reader::X86Opcode::RepeatStoreByte,
                        ..
                    },
                    ..
                }
            )
        })
        .collect();
    let mut interface = interface();
    if !broad && !repeats.is_empty() {
        interface.entry.policy = EntryPolicy::SysvDfClearPrivateFrame;
    }
    let identity = digest(&serde_json::to_vec(&(
        source,
        name,
        &profile,
        &interface,
        &body.items,
    ))?);
    let inventory = SelectedInstructionInventory {
        format: INVENTORY_FORMAT.into(),
        source: source.clone(),
        profile: profile.clone(),
        symbol: body.source_symbol,
        items: body.items,
        interface,
        identity,
    };
    let body_json = serde_json::to_vec(&inventory)?;
    let floor = unit::SelectedUnitInventory {
        format: unit::inventory_format_for_declarations(&required).into(),
        source: source.clone(),
        profile: profile.clone(),
        required,
        bodies: vec![unit::RequiredBody {
            id: body.id,
            symbol: body.symbol.context("missing symbol")?,
            inventory: digest(&body_json),
            machine_inventory_claim: inventory.identity,
            record_ids: body.record_ids,
        }],
    };
    let unit_json = serde_json::to_vec(&floor)?;
    let selected = unit::UnitSelection {
        source: source.clone(),
        profile,
        inventory: digest(&unit_json),
    };
    let built = match asm::construct_configured_unit(asm::ConstructInput {
        configured_assembly: raw,
        syntax_selection: selection.selection(),
        syntax_inventory_json: selection.inventory_json(),
        unit_selection: &selected,
        unit_inventory_json: &unit_json,
        body_floors: &[asm::BodyFloor {
            body: body.id,
            inventory_json: &body_json,
        }],
        target,
    }) {
        Err(e) => return Ok(rejected("construction", json!(e.issues))),
        Ok(built) => built,
    };
    // These offsets are relative to the unmodified function range. Bind
    // every #DE obligation to the parsed instruction in this same range.
    let mut expected = Vec::new();
    for r in &parsed.records {
        let reader::Syntax::Instruction {
            opcode:
                reader::Opcode::X86 {
                    operation: reader::X86Opcode::Divide { signed },
                    width,
                },
            operands,
        } = &r.syntax
        else {
            continue;
        };
        let [reader::Operand::Register(divisor)] = operands.as_slice() else {
            anyhow::bail!("unexpected divide operand");
        };
        ensure!(
            matches!(divisor.register, PhysicalRegister::X86Gpr { .. })
                && matches!(divisor.bits, 32 | 64)
                && width.is_none_or(|w| w == divisor.bits),
            "unexpected divide register or width"
        );
        expected.push(unit::X86DivideFault {
            body: body.id,
            record: r.required.id,
            span: r.required.span,
            bits: divisor.bits,
            signed: *signed,
        });
    }
    let format = if !repeats.is_empty() {
        REPEAT_CONTROL_FORMAT
    } else if expected.is_empty() {
        FRAME_CONTROL_FORMAT
    } else {
        DIVIDE_CONTROL_FORMAT
    };
    let report = &built.report;
    ensure!(
        report
            .unresolved_x86_repeat_stores
            .iter()
            .map(|s| (s.body, s.record, s.span))
            .eq(repeats
                .iter()
                .map(|r| (body.id, r.required.id, r.required.span))),
        "changed or lost REP STOSB site"
    );
    ensure!(
        report.unresolved_x86_divide_faults == expected,
        "changed or lost divide site"
    );
    ensure!(
        !broad
            && built.unit.bodies.len() == 1
            && built.unit.bodies[0].contract.format == format
            && !report.ordinary_native_admission
            && !report.runtime_qualified
            && !report.native_realization_verified
            && built.records.len() == parsed.records.len()
            && built.records.iter().all(|r| r.represented),
        "unexpected frame format, coverage or admission"
    );
    let locations = parsed
        .records
        .iter()
        .filter(|r| {
            matches!(
                r.syntax,
                reader::Syntax::Directive(reader::Directive::Location { .. })
            )
        })
        .count();
    ensure!(
        built
            .unit
            .declarations
            .records
            .iter()
            .filter(|r| matches!(r.effects.as_slice(), [unit::RecordEffect::Location { .. }]))
            .count()
            == locations,
        "lost location record"
    );
    let mut result = json!({"stage":"constructed","format":format,"records":parsed.records.len(),"locations":locations,
              "unresolved":report.unresolved_x86_rip_references.len(),"digest":digest(&serde_json::to_vec(&built.unit)?)});
    // Preserve the actual target record, even when several labels denote
    // one PC. Reading the source spelling again here would hide a bad lift.
    let isolated: Vec<_> = built.unit.bodies[0]
        .contract
        .blocks
        .iter()
        .filter_map(|block| match &block.terminator.control {
            MachineControl::X86IsolatedJump { target_label, .. } => Some(json!({
                "record": block.terminator.source_item, "target_record": target_label
            })),
            _ => None,
        })
        .collect();
    if !isolated.is_empty() {
        ensure!(format == FRAME_CONTROL_FORMAT, "unexpected isolated jump");
        result["isolated_x86_jumps"] = json!(isolated);
    }
    if !repeats.is_empty() {
        result["entry_policy"] = json!(built.unit.bodies[0].contract.interface.entry.policy);
        result["unresolved_x86_repeat_stores"] = json!(report.unresolved_x86_repeat_stores);
    }
    if !expected.is_empty() {
        result["unresolved_x86_divide_faults"] = json!(report.unresolved_x86_divide_faults);
    }
    if select_leaves {
        ensure!(!broad, "leaf selection requires the integer profile");
        result["leaf"] = if !isolated.is_empty() {
            json!({"state":"refused","reason":"isolated jumps are reconstruction only"})
        } else if format != FRAME_CONTROL_FORMAT || !report.unresolved_x86_rip_references.is_empty()
        {
            json!({"state":"refused","reason":"unresolved frame obligations"})
        } else {
            match native_machine_emit_x86_64::plan_leaf(
                &built.unit,
                &selected,
                &unit_json,
                raw,
                target,
            ) {
                Ok(plan) => {
                    json!({"state":"selected","assembly":plan.assembly(),"records":plan.records()})
                }
                Err(error) => json!({"state":"refused","reason":format!("{error:#}")}),
            }
        };
    }
    Ok(result)
}

fn inspect(input: &Value, select_leaves: bool) -> Result<Value> {
    let item = &input["assembly"];
    let path = Path::new(item["path"].as_str().context("missing assembly path")?);
    ensure!(
        path.canonicalize()? == path && path.is_file(),
        "expected a canonical assembly file"
    );
    let data = fs::read(path)?;
    let whole = digest(&data);
    ensure!(
        item["bytes"] == whole.bytes && item["sha256"] == whole.sha256,
        "changed assembly input"
    );
    let id = input["unit"].as_str().context("missing unit")?;
    let event: ArtifactIdentity = serde_json::from_value(input["event"].clone())?;
    let configuration: ArtifactIdentity = serde_json::from_value(input["configuration"].clone())?;
    let mut functions = Vec::new();
    for (start, end, name) in ranges(&data)? {
        let raw = &data[start..end];
        let range = digest(raw);
        let source = SourceWitness {
            format: SOURCE_FORMAT.into(),
            input_form: MachineInputForm::ConfiguredAssemblyText,
            unit_id: format!("{id}/{start}-{end}"),
            files: vec![SourceFile {
                id: 0,
                logical_path: "range.s".into(),
                identity: range.clone(),
            }],
            decoded_assembly: range.clone(),
            build_configuration: configuration.clone(),
            frontend_event: digest(&serde_json::to_vec(&(
                "cc1-range/v1",
                &event,
                &whole,
                start,
                end,
            ))?),
        };
        let broad = probe(&source, &name, raw, true, false)?;
        let mut integer = probe(&source, &name, raw, false, select_leaves)?;
        // Preserve the two existing frame observations. The optional selector
        // reports a separate disposition for every range, including failures.
        let leaf = if select_leaves {
            Some(
                integer
                    .as_object_mut()
                    .context("integer probe result")?
                    .remove("leaf")
                    .unwrap_or_else(|| json!({"state":"unavailable"})),
            )
        } else {
            None
        };
        let mut row = json!({"name":name,"start":start,"end":end,"sha256":range.sha256,"broad":broad,"integer":integer});
        if let Some(value) = leaf {
            row["leaf"] = value;
        }
        functions.push(row);
    }
    Ok(
        json!({"functions":functions,"unit_admitted":false,"compiler_output_routed_through_ocore":false,"runtime_accepted":false}),
    )
}

fn main() {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let select_leaves = args == ["--stdin-jsonl", "--select-x86-leaves"];
    if !select_leaves && args != ["--stdin-jsonl"] {
        eprintln!("usage: ocore_cc1_frames --stdin-jsonl [--select-x86-leaves]");
        std::process::exit(2);
    }
    let (mut failed, mut count) = (false, 0);
    for line in io::stdin().lock().lines() {
        let input = line
            .ok()
            .and_then(|line| serde_json::from_str::<Value>(&line).ok())
            .unwrap_or(Value::Null);
        let result = inspect(&input, select_leaves).unwrap_or_else(|e| {
            failed = true;
            json!({"error":format!("{e:#}")})
        });
        count += result["functions"].as_array().map_or(0, Vec::len);
        println!("{}", json!({"input":input,"result":result}));
    }
    if failed || count == 0 {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FUNCTION:&str="  .globl foo\n  .text\n  .type foo, @function\nfoo:\n  push %rbp\n  mov %rsp, %rbp\n  sub $16, %rsp\n  .loc 1 2 3\n  mov $1, %rax\n  mov %rbp, %rsp\n  pop %rbp\n  ret\n";
    #[test]
    fn exact_spans_reject_header_gaps_and_partial_ranges() {
        let prefix = "  .type data, @object\n";
        let pair = format!(
            "{prefix}{FUNCTION}{}",
            FUNCTION.replace("foo", "bar").replace(".globl", ".local")
        );
        let split = prefix.len() + FUNCTION.len();
        assert_eq!(
            ranges(pair.as_bytes()).unwrap(),
            [
                (prefix.len(), split, "foo".into()),
                (split, pair.len(), "bar".into())
            ]
        );
        assert!(ranges(prefix.as_bytes()).unwrap().is_empty());
        for broken in [
            pair.replace("foo:", "foO:"),
            pair.replace(".local bar", ".local other"),
            pair.replace("bar", "foo"),
            pair.replacen("  .type foo, @function\n", "", 1),
            pair.replacen("@function", "@object", 1),
            pair.replacen("  .text\n  .type", "  .text; .type", 1),
            pair.replace("  ret\n", ""),
            pair.replace("  .text", "  .data"),
            pair.replace("@function", "%function"),
        ] {
            assert!(ranges(broken.as_bytes()).is_err());
        }
    }
    #[test]
    fn isolated_jumps_report_the_selected_label_without_producing_a_leaf() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("input.s");
        for (target, record) in [(".L.first", 12), (".L.second", 13)] {
            let bytes = FUNCTION.replace(
                "mov $1, %rax",
                &format!("mov $1, %rax\n  jmp .L.first\n  .loc 1 7\n  jmp {target}\n.L.first:\n.L.second:"),
            );
            fs::write(&path, &bytes).unwrap();
            let pin = digest(bytes.as_bytes());
            let input = json!({"unit":"input.s","assembly":{"path":path,"bytes":pin.bytes,"sha256":pin.sha256},"event":pin,"configuration":pin});
            let row = inspect(&input, true).unwrap();
            let function = &row["functions"][0];
            assert_eq!(
                function["integer"]["isolated_x86_jumps"],
                json!([{"record":11,"target_record":record}]),
                "{row}"
            );
            assert_eq!(function["leaf"]["state"], "refused");
        }
    }

    #[test]
    fn divide_sites_are_range_relative_ordered_and_unresolved() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("input.s");
        let range = FUNCTION.replace("foo", "bar").replace(
            "mov $1, %rax",
            "mov $1, %rax\n  cdq\n  idivl  %EDi\n  .loc 1 5 6\n  mov $0, %rdx\n  div %R8",
        );
        let bytes = format!(
            "{FUNCTION}{range}{}",
            range.replace("bar", "bad").replace("div %R8", "divq (%r8)")
        );
        fs::write(&path, &bytes).unwrap();
        let pin = digest(bytes.as_bytes());
        let input = json!({"unit":"input.s","assembly":{"path":path,"bytes":pin.bytes,"sha256":pin.sha256},"event":pin,"configuration":pin});
        let row = inspect(&input, false).unwrap();
        let functions = &row["functions"];
        let integer = &functions[1]["integer"];
        assert_eq!(integer["format"], DIVIDE_CONTROL_FORMAT, "{functions}");
        assert_eq!(integer["unresolved"], 0);
        let site = |record: u32, text: &str, bits: u16, signed: bool| {
            let start = range.find(text).unwrap();
            json!({"body":0, "record":record, "span":{"start":start, "end":start+text.len()}, "bits":bits, "signed":signed})
        };
        assert_eq!(
            integer["unresolved_x86_divide_faults"],
            json!([
                site(10, "idivl  %EDi", 32, true),
                site(13, "div %R8", 64, false)
            ])
        );
        assert_eq!(functions[1]["broad"]["stage"], "rejected");
        assert_eq!(functions[2]["integer"]["stage"], "rejected");
        assert_eq!(row["unit_admitted"], false);
    }
    #[test]
    fn forward_repeat_requires_private_frame_and_retains_both_fault_types() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("input.s");
        let range = FUNCTION.replace(
            "mov $1, %rax",
            "mov $1, %rax\n  mov $8, %rcx\n  lea -8(%rbp), %rdi\n  mov $0, %al\n  rep stosb\n  cqo\n  idiv %rdi"
        );
        let bytes = format!(
            "{range}{}",
            range.replace("foo", "bad").replace("$8, %rcx", "$9, %rcx")
        );
        fs::write(&path, &bytes).unwrap();
        let pin = digest(bytes.as_bytes());
        let input = json!({"unit":"input.s","assembly":{"path":path,"bytes":pin.bytes,"sha256":pin.sha256},"event":pin,"configuration":pin});
        let row = inspect(&input, false).unwrap();
        let functions = &row["functions"];
        let integer = &functions[0]["integer"];
        assert_eq!(integer["format"], REPEAT_CONTROL_FORMAT, "{functions}");
        assert_eq!(integer["entry_policy"], "sysv_df_clear_private_frame");
        let start = range.find("rep stosb").unwrap();
        assert_eq!(
            integer["unresolved_x86_repeat_stores"],
            json!([{"body":0,"record":12,"span":{"start":start,"end":start+9},"setup":{"count":8,"rbp_offset":-8,"byte":0}}])
        );
        assert_eq!(integer["unresolved_x86_divide_faults"][0]["record"], 14);
        assert_eq!(functions[0]["broad"]["stage"], "rejected");
        assert_eq!(functions[1]["integer"]["stage"], "rejected");
        let selected = inspect(&input, true).unwrap();
        assert_eq!(selected["functions"][0]["leaf"]["state"], "refused");
        assert_eq!(selected["functions"][1]["leaf"]["state"], "unavailable");
    }

    #[test]
    fn optional_selector_keeps_the_same_frame_observations_and_locations() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("input.s");
        let bytes = FUNCTION.replace(
            ".loc 1 2 3\n  mov $1, %rax",
            "mov %rsp, -8(%rbp)\n  .loc 1 2\n  .loc 1 2\n  mov $3, %rax\n  jmp .L.return.foo\n.L.return.foo:",
        );
        fs::write(&path, &bytes).unwrap();
        let pin = digest(bytes.as_bytes());
        let input = json!({"unit":"input.s","assembly":{"path":path,"bytes":pin.bytes,"sha256":pin.sha256},"event":pin,"configuration":pin});
        let mut output = inspect(&input, true).unwrap();
        let leaf = output["functions"][0]
            .as_object_mut()
            .unwrap()
            .remove("leaf")
            .unwrap();
        assert_eq!(output, inspect(&input, false).unwrap());
        assert_eq!(leaf["state"], "selected", "{leaf}");
        let locations = leaf["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["source"]["kind"] == "debug")
            .collect::<Vec<_>>();
        assert_eq!(locations.len(), 2);
        assert_eq!(locations[0]["start"], locations[1]["end"]);
        assert_ne!(locations[0]["source"]["id"], locations[1]["source"]["id"]);
        assert!(!leaf["assembly"].as_str().unwrap().contains(".loc"));
    }
    #[test]
    fn broad_failure_stays_separate_from_integer_probe() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("input.s");
        let bytes = format!(
            "{FUNCTION}{}",
            FUNCTION
                .replace("foo", "bad")
                .replace("mov $1, %rax", "unsupported %rax")
        );
        fs::write(&path, &bytes).unwrap();
        let pin = digest(bytes.as_bytes());
        let input = json!({"unit":"input.s","assembly":{"path":path,"bytes":pin.bytes,"sha256":pin.sha256},"event":pin,"configuration":pin});
        let row = inspect(&input, false).unwrap();
        let functions = &row["functions"];
        assert_eq!(functions[0]["broad"]["stage"], "rejected");
        assert_eq!(
            functions[0]["integer"]["stage"], "constructed",
            "{functions}"
        );
        assert_eq!(functions[0]["integer"]["locations"], 1);
        assert_eq!(functions[0]["integer"]["format"], FRAME_CONTROL_FORMAT);
        assert!(functions[0]["integer"]
            .get("unresolved_x86_divide_faults")
            .is_none());
        assert_eq!(functions[1]["integer"]["stage"], "rejected");
        assert_eq!(row["unit_admitted"], false);
        fs::write(&path, FUNCTION).unwrap();
        assert!(inspect(&input, false).is_err());
    }
}
