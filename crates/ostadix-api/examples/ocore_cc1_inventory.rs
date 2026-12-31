//! Diagnostic only. Read chibicc-generated x86-64 assembly with the configured
//! source reader. Probe each typed instruction in a fresh, isolated state.
//! No assembled program, body, ABI floor or producer is admitted here.
use ostadix_api::ocore::{
    native_machine_asm_reader::{self as reader, ParsedAssembly, Syntax, SyntaxKind},
    native_machine_ir::*,
    native_machine_lift::{BlockLifter, LiftIds},
    native_machine_lift_dispatch::lift_instruction,
    Target,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, BufRead},
    path::Path,
};

fn identity(bytes: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        bytes: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
    }
}

#[derive(Default)]
struct Issues {
    ids: BTreeMap<(String, String, String), usize>,
    descriptions: Vec<Value>,
    sites: Vec<(u64, u64, u64, usize)>,
}

impl Issues {
    fn record(&mut self, source: &ParsedAssembly, index: usize, stage: &str, reason: &str) {
        let item = &source.records[index].required;
        let span = &item.span;
        let bytes = &source.original[span.start as usize..span.end as usize];
        let token = String::from_utf8_lossy(bytes)
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let key = (stage.to_string(), reason.to_string(), token.clone());
        let count = self.ids.len();
        let id = *self.ids.entry(key).or_insert(count);
        if id == count {
            self.descriptions
                .push(json!({"kind":stage,"reason":reason,"token":token}));
        }
        self.sites.push((item.id, span.start, span.end, id));
    }
}

// A typed symbolic address is an unresolved relocation obligation, including
// for a locally spelled label. Keep it in the rejected-instruction count.
fn symbolic_reference(
    item: &reader::RequiredRecord,
    ops: &[MachineInstruction],
) -> Result<Option<Value>, String> {
    use MachineOperation::*;
    let Some(first) = ops
        .iter()
        .find(|op| matches!(op.operation, X86RipAddress { .. }))
    else {
        return Ok(None);
    };
    let X86RipAddress { kind, symbol } = &first.operation else {
        unreachable!()
    };
    let Some(MachineInstruction {
        operation:
            WriteRegister {
                view:
                    RegisterView {
                        register: PhysicalRegister::X86Gpr { name },
                        low_bit: 0,
                        bits: 64,
                    },
                mode: WriteMode::WholeStorage,
                value,
            },
        result: None,
        ..
    }) = ops.last()
    else {
        return Err("unbound symbolic destination".into());
    };
    let count = match kind {
        X86RipAddressKind::DirectPcRel32 => 2,
        X86RipAddressKind::GotSlotPcRel32 => 3,
    };
    if ops.len() != count
        || !matches!(ops[0].operation, X86RipAddress { .. })
        || ops[0].result != Some(Scalar { id: 0, bits: 64 })
        || (count == 3
            && (ops[1].operation
                != Load {
                    address: 0,
                    alignment: 1,
                }
                || ops[1].result != Some(Scalar { id: 1, bits: 64 })))
        || *value != count - 2
        || !ops
            .iter()
            .enumerate()
            .all(|(i, op)| op.source_item == item.id && op.state_in == i && op.state_out == i + 1)
    {
        return Err("unexpected symbolic instruction effects".into());
    }
    Ok(Some(
        json!({"record":item.id, "start":item.span.start, "end":item.span.end,
        "operand":0, "atom":0, "symbol":symbol, "kind":kind, "destination":name}),
    ))
}

fn inventory(event: &Value) -> Result<Value, String> {
    let target = Target::X86_64UnknownNone;
    let profile = MachineProfile {
        architecture: Architecture::X86_64,
        abi: MachineAbi::SysvAmd64,
        address_bits: 64,
        byte_order: ByteOrder::Little,
        entry_stack_alignment: 16,
        entry_stack_remainder: 8,
        features: vec![
            StateFeature::UserRegisterBits,
            StateFeature::ThreadPointer,
            StateFeature::FloatingEnvironment,
        ],
        cfi: CfiPolicy::NoCfiDeclared,
    };
    let item = &event["assembly"];
    let path = Path::new(item["path"].as_str().ok_or("missing assembly path")?);
    if path.canonicalize().map_err(|e| e.to_string())? != path || !path.is_file() {
        return Err("expected a canonical assembly file".into());
    }
    let data = fs::read(path).map_err(|e| e.to_string())?;
    let digest = identity(&data);
    if item["bytes"] != digest.bytes || item["sha256"] != digest.sha256 {
        return Err("changed assembly input".into());
    }
    let unit_id = event["unit"].as_str().ok_or("missing unit")?.to_owned();
    let source = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: unit_id.clone(),
        files: vec![SourceFile {
            id: 1,
            logical_path: unit_id,
            identity: digest.clone(),
        }],
        decoded_assembly: digest,
        build_configuration: serde_json::from_value(event["configuration"].clone())
            .map_err(|e| e.to_string())?,
        frontend_event: serde_json::from_value(event["event"].clone())
            .map_err(|e| e.to_string())?,
    };
    let floor = reader::inventory::select_identity_mapped_source(
        &data, &data, 1, &source, &profile, target,
    )
    .map_err(|e| format!("inventory: {e}"))?;
    let parsed = floor.read(target).map_err(|e| format!("reader: {e}"))?;
    let mut issues = Issues::default();
    let mut symbolic = Vec::new();
    for p in &parsed.problems {
        issues.record(&parsed, p.record, &format!("{:?}", p.kind), &p.reason);
    }
    let mut categories = BTreeMap::<String, usize>::new();
    let (mut instructions, mut unavailable, mut isolated, mut rejected) =
        (0usize, 0usize, 0usize, 0usize);
    for (i, record) in parsed.records.iter().enumerate() {
        *categories
            .entry(format!("{:?}", record.required.kind))
            .or_default() += 1;
        if record.required.kind != SyntaxKind::Instruction {
            continue;
        }
        instructions += 1;
        if !matches!(record.syntax, Syntax::Instruction { .. }) {
            unavailable += 1;
            continue;
        }
        // Never connect this instruction to an invented predecessor or
        // successor. A successful probe makes no whole-body claim.
        let mut ops = Vec::new();
        let mut ids = LiftIds::new(0, 1);
        let mut builder = BlockLifter::new(&profile, record.required.id, 0, &mut ids, &mut ops);
        match lift_instruction(&parsed, i, &mut builder) {
            Ok(_) => {
                if let Some(reference) = symbolic_reference(&record.required, &ops)? {
                    symbolic.push(reference);
                    issues.record(
                        &parsed,
                        i,
                        "InstructionLift",
                        "unresolved x86 RIP-relative symbol, layout and relocation",
                    );
                    rejected += 1;
                } else {
                    isolated += 1;
                }
            }
            Err(error) => {
                issues.record(&parsed, i, "InstructionLift", &error.reason);
                rejected += 1;
            }
        }
    }
    issues.sites.sort_unstable();
    let targets = Target::ALL
        .iter()
        .map(|t| (t.id(), t.architecture(), t.name()))
        .collect::<Vec<_>>();
    Ok(
        json!({"targets":targets,"profile":profile,"floor":identity(floor.inventory_json()),
        "coverage":parsed.coverage_relative_to_selected_inventory,"syntax_supported":parsed.syntax_supported,
        "records":parsed.records.len(),"categories":categories,"instructions":instructions,
        "instruction_syntax_unavailable":unavailable,"isolated_lift_rejected":rejected,
        "isolated_lift_supported":isolated,"syntax_problems":parsed.problems.len(),
        "symbolic_lift_unresolved":symbolic.len(), "symbolic_references":symbolic,
        "issues":issues.descriptions,"sites":issues.sites,"required_features":parsed.required_syntax_features,
        "unit_admitted":false,"compiler_output_routed_through_ocore":false,"runtime_accepted":false}),
    )
}

fn main() {
    if env::args().skip(1).collect::<Vec<_>>() != ["--stdin-jsonl"] {
        eprintln!("usage: ocore_cc1_inventory --stdin-jsonl");
        std::process::exit(2);
    }
    let (mut seen, mut failed) = (false, false);
    for line in io::stdin().lock().lines() {
        seen = true;
        let event: Value = match line.ok().and_then(|s| serde_json::from_str(&s).ok()) {
            Some(event) => event,
            None => {
                failed = true;
                println!("{}", json!({"error":"invalid request"}));
                continue;
            }
        };
        let result = match inventory(&event) {
            Ok(report) => report,
            Err(error) => {
                failed = true;
                json!({"error":error})
            }
        };
        println!("{}", json!({"input":event,"result":result}));
    }
    if failed || !seen {
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rip_references_remain_distinct_source_obligations() {
        let item = reader::RequiredRecord {
            id: 47,
            kind: SyntaxKind::Instruction,
            span: SourceSpan { start: 30, end: 60 },
            origins: vec![],
        };
        let address = MachineInstruction {
            source_item: 47,
            state_in: 0,
            state_out: 1,
            result: Some(Scalar { id: 0, bits: 64 }),
            operation: MachineOperation::X86RipAddress {
                kind: X86RipAddressKind::GotSlotPcRel32,
                symbol: "emit".into(),
            },
        };
        let load = MachineInstruction {
            source_item: 47,
            state_in: 1,
            state_out: 2,
            result: Some(Scalar { id: 1, bits: 64 }),
            operation: MachineOperation::Load {
                address: 0,
                alignment: 1,
            },
        };
        let write = MachineInstruction {
            source_item: 47,
            state_in: 2,
            state_out: 3,
            result: None,
            operation: MachineOperation::WriteRegister {
                view: RegisterView {
                    register: PhysicalRegister::X86Gpr { name: X86Gpr::Rax },
                    low_bit: 0,
                    bits: 64,
                },
                value: 1,
                mode: WriteMode::WholeStorage,
            },
        };
        let ops = [address, load, write];
        assert_eq!(
            symbolic_reference(&item, &ops).unwrap(),
            Some(json!({
                "record":47,"start":30,"end":60,"operand":0,"atom":0,
                "symbol":"emit","kind":"got_slot_pc_rel32","destination":"rax"
            }))
        );
        assert!(symbolic_reference(&item, &ops[..2]).is_err());
        let mut changed = ops.clone();
        changed[1].source_item = 99;
        assert!(symbolic_reference(&item, &changed).is_err());
        let mut changed = ops;
        if let MachineOperation::X86RipAddress { kind, .. } = &mut changed[0].operation {
            *kind = X86RipAddressKind::DirectPcRel32;
        }
        assert!(symbolic_reference(&item, &changed).is_err());
    }
}
