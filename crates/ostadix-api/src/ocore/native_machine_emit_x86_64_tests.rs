//! Authored selection controls only. No assembler, executable or external compiler.
use super::*;

const TARGET: Target = Target::X86_64UnknownNone;
fn profile() -> MachineProfile {
    MachineProfile {
        architecture: Architecture::X86_64,
        abi: MachineAbi::SysvAmd64,
        address_bits: 64,
        byte_order: ByteOrder::Little,
        entry_stack_alignment: 16,
        entry_stack_remainder: 8,
        features: vec![StateFeature::UserRegisterBits],
        cfi: CfiPolicy::NoCfiDeclared,
    }
}

fn source(body: &str) -> String {
    format!(
        ".globl example\n.text\n.type example, @function\nexample:\n\
        push %rbp\nmov %rsp, %rbp\nsub $32, %rsp\nmov %rsp, -8(%rbp)\n\
        .loc 1 4\n.loc 1 4 0\n{body}\njmp .L.done\n.L.done:\n\
        mov %rbp, %rsp\npop %rbp\nret\n"
    )
}

fn select(raw: &str) -> Result<LeafPlan> {
    let (built, selection, json) = relift(raw.as_bytes(), "example", &profile())?;
    plan_leaf(&built.unit, &selection, &json, raw.as_bytes(), TARGET)
}

#[test]
fn retains_locations_labels_and_integer_operations() {
    let mut ops = String::new();
    for (i, reg) in ["edi", "esi", "edx", "ecx", "r8d", "r9d"]
        .iter()
        .enumerate()
    {
        ops.push_str(&format!("mov %{reg}, -{}(%rbp)\n", 12 + 4 * i));
    }
    for offset in [32, 28, 24, 20, 16, 12] {
        ops.push_str(&format!(
            ".loc 2 9\nlea -{offset}(%rbp), %rax\nmovsxd (%rax), %rax\n"
        ));
        if offset != 12 {
            ops.push_str("push %rax\n");
        }
    }
    ops.push_str(&"pop %rdi\nadd %edi, %eax\n".repeat(4));
    ops.push_str("pop %rdi\nsub %edi, %eax");
    let raw = source(&ops);
    let plan = select(&raw).unwrap();
    let out = plan.assembly();
    assert_eq!(out.matches("movslq (%rax), %rax").count(), 6);
    assert_eq!(out.matches("addl %edi, %eax").count(), 4);
    assert!(
        out.ends_with("subl %edi, %eax\njmp .L.done\n.L.done:\nmovq %rbp, %rsp\npopq %rbp\nret\n")
    );
    assert!(!out.contains(".loc"));
    assert_eq!(plan.records().len(), raw.lines().count());
    let mut cursor = 0;
    let mut locations = vec![];
    for (i, row) in plan.records().iter().enumerate() {
        assert_eq!(row.source.id, i as u64);
        assert_eq!(row.start, cursor);
        let span = row.source.span;
        assert_eq!(
            &raw[span.start as usize..span.end as usize],
            raw.lines().nth(i).unwrap()
        );
        if let [RecordEffect::Location { column, .. }] = row.source.effects.as_slice() {
            assert_eq!(row.end, cursor);
            locations.push(*column);
        } else {
            assert_eq!(out[row.start..row.end].matches('\n').count(), 1);
        }
        cursor = row.end;
    }
    assert_eq!(cursor, out.len());
    assert_eq!(
        locations,
        [None, Some(0), None, None, None, None, None, None]
    );
    let constant = select(&source("mov $47, %rax")).unwrap();
    assert!(constant.assembly().contains("movq $47, %rax"));
}

#[test]
fn requires_original_inputs_and_checked_join() {
    let raw = source("mov $15, %rax");
    let raw = raw.as_bytes();
    let (built, selected, json) = relift(raw, "example", &profile()).unwrap();
    let unit = &built.unit;
    assert!(plan_leaf(unit, &selected, &json, raw, TARGET).is_ok());
    assert!(plan_leaf(unit, &selected, &[], raw, TARGET).is_err());
    assert!(plan_leaf(unit, &selected, &json, &[], TARGET).is_err());
    assert!(plan_leaf(unit, &selected, &json, raw, Target::Aarch64UnknownNone).is_err());
    for i in 0..6 {
        let mut changed = unit.clone();
        let block = &mut changed.bodies[0].contract.blocks;
        match i {
            0 => {
                block[0].terminator.control = MachineControl::Jump {
                    edge: Edge {
                        target: 0,
                        arguments: vec![],
                    },
                }
            }
            1 => block[1].source_label = block[0].source_label,
            2 => block[1].state_parameter = block[0].state_parameter,
            3 => block[0].terminator.state = block[0].state_parameter,
            4 => changed.bodies[0].selected_inventory_json.clear(),
            _ => changed.declarations.records.swap(8, 9),
        }
        assert!(
            plan_leaf(&changed, &selected, &json, raw, TARGET).is_err(),
            "mutation {i}"
        );
    }
}

#[test]
fn rejects_changes_to_proposed_records_and_state_chain() {
    let raw = source("mov $5, %rax\nadd %edi, %eax");
    let (mut built, _, _) = relift(raw.as_bytes(), "example", &profile()).unwrap();

    check_proposal(&built.unit, &built.parsed, raw.as_bytes()).unwrap();
    for (from, to) in [
        ("add %edi", "sub %edi"),
        ("add %edi", "add %r8d"),
        ("$5", "$6"),
        ("jmp ", "jmpw "),
        (".L.done", ".L.else"),
        (".loc 1 4 0\n", ""),
        (".loc 1 4 0", ".loc 1 4"),
    ] {
        assert!(
            check_proposal(&built.unit, &built.parsed, raw.replace(from, to).as_bytes()).is_err(),
            "{from} -> {to}"
        );
    }
    // The proposal pattern does not consume every flag write. Exact re-lifting must.
    let ops = &mut built.unit.bodies[0].contract.blocks[0].instructions;
    let flag = ops
        .iter_mut()
        .rev()
        .find(|i| matches!(i.operation, MachineOperation::WriteFlags { .. }))
        .unwrap();
    flag.state_in = flag.state_out;
    assert!(check_proposal(&built.unit, &built.parsed, raw.as_bytes()).is_err());
}

#[test]
fn preserves_local_and_global_bindings_on_replay() {
    let global = source("mov $3, %rax");
    let local = global.replace(".globl", ".local");
    for (raw, changed) in [(&local, &global), (&global, &local)] {
        let plan = select(raw).unwrap();
        assert_eq!(plan.assembly().lines().next(), raw.lines().next());
        let (built, _, _) = relift(raw.as_bytes(), "example", &profile()).unwrap();
        assert!(check_proposal(&built.unit, &built.parsed, changed.as_bytes()).is_err());
    }
    assert!(select(&global.replace(".globl", ".weak")).is_err());
}

#[test]
fn does_not_promote_other_constructed_frames() {
    assert!(select(&source("mov\u{a0}$1, %rax")).is_err());
    assert!(select(&source("mov $1, %rax\npush %rax")).is_err());
    for raw in [
        source("mov $1, %rax\njmp .L.alias").replace(".L.done:", ".L.done:\n.L.alias:"),
        source("mov $1, %rax").replace(".L.done:", ".L.done:\n.L.alias:"),
        source("mov $1, %rax").replace("jmp ", "jmpw "),
        source("mov $1, %rax\nneg %rax"),
        source("mov $1, %rax\npush %rbp\npop %rdi"),
        source("sub $16, %rsp\nadd $16, %rsp\nmov $1, %rax"),
        source("movsxd (%rdi), %rax"),
        source("lea -12(%rbp), %rax\nmovsxd (%rax), %rax"),
        source("lea -8(%rbp), %rax\nmovsxd (%rax), %rax"),
        source("mov %edi, -12(%rbp)\nmov %esi, -12(%rbp)\nmov $1, %rax"),
        source("mov %edi, -12(%rbp)\nlea -12(%rbp), %rax\nmov $1, %rax"),
    ] {
        let (built, selected, json) =
            relift(raw.as_bytes(), "example", &profile()).unwrap_or_else(|e| panic!("{e}: {raw}"));
        assert_eq!(built.unit.bodies[0].contract.format, FRAME_CONTROL_FORMAT);
        assert!(
            plan_leaf(&built.unit, &selected, &json, raw.as_bytes(), TARGET).is_err(),
            "{raw}"
        );
    }
}

#[test]
fn low_argument_views_use_exact_spill_and_reload_widths() {
    for (op, registers, load) in [
        (
            "movb",
            ["dil", "sil", "dl", "cl", "r8b", "r9b"],
            "movsbl (%rax), %eax",
        ),
        (
            "movw",
            ["di", "si", "dx", "cx", "r8w", "r9w"],
            "movswl (%rax), %eax",
        ),
        (
            "movl",
            ["edi", "esi", "edx", "ecx", "r8d", "r9d"],
            "movslq (%rax), %rax",
        ),
        (
            "movq",
            ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            "movq (%rax), %rax",
        ),
    ] {
        for register in registers {
            let body = format!("mov %{register}, -16(%rbp)\nlea -16(%rbp), %rax\n{load}");
            let plan = select(&source(&body)).unwrap_or_else(|e| panic!("{body}: {e}"));
            assert!(plan.assembly().contains(&format!(
                "{op} %{register}, -16(%rbp)\nleaq -16(%rbp), %rax\n{load}\n"
            )));
        }
    }
    let arithmetic =
        "mov %rdi, -16(%rbp)\nlea -16(%rbp), %rax\nmov (%rax), %rax\nadd %r9, %rax\nsub %rdx, %rax";
    let plan = select(&source(arithmetic)).unwrap();
    assert!(plan.assembly().contains("addq %r9, %rax\nsubq %rdx, %rax"));
    let signed = select(&source("mov $255, %rax\nmovsbl %al, %eax")).unwrap();
    assert!(signed.assembly().contains("movsbl %al, %eax"));
}

fn refuse_constructed(ops: &str) {
    let raw = source(ops);
    let (built, selection, json) =
        relift(raw.as_bytes(), "example", &profile()).unwrap_or_else(|e| panic!("{ops}: {e}"));
    assert_eq!(built.unit.bodies[0].contract.format, FRAME_CONTROL_FORMAT);
    assert!(
        plan_leaf(&built.unit, &selection, &json, raw.as_bytes(), TARGET).is_err(),
        "{ops}"
    );
}

#[test]
fn no_partial_overlapping_uninitialized_or_external_reads() {
    for ops in [
        "mov %dh, -9(%rbp)\nmov $1, %rax",
        "mov %di, -11(%rbp)\nmov $1, %rax",
        "mov %di, -12(%rbp)\nmov %dl, -11(%rbp)\nmov $1, %rax",
        "mov %rdi, -16(%rbp)\nmov %si, -12(%rbp)\nmov $1, %rax",
        "mov %dil, -12(%rbp)\nlea -12(%rbp), %rax\nmovswl (%rax), %eax",
        "mov %dil, -12(%rbp)\nlea -12(%rbp), %rax\nmovzbl (%rax), %eax",
        "mov %di, -12(%rbp)\nlea -12(%rbp), %rax\nmovsbl (%rax), %eax",
        "mov %rdi, -16(%rbp)\nlea -16(%rbp), %rax\nmovsxd (%rax), %rax",
        "mov %edi, -16(%rbp)\nlea -16(%rbp), %rax\nmov (%rax), %rax",
        "mov %rdi, -16(%rbp)\nlea -16(%rbp), %rax\nmov 8(%rax), %rax",
        "mov %rdi, -16(%rbp)\nlea -16(%rbp), %rax\nmov (%rax), %rax\nmovsxd (%rax), %rax",
        "lea -8(%rbp), %rax\nmov (%rax), %rax",
        "mov (%rdi), %rax",
    ] {
        refuse_constructed(ops)
    }
}

#[test]
fn nonzero_conversion_requires_adjacent_zero_test_and_exact_views() {
    let ops = "mov $7, %rax\ncmp $0, %eax\nsetne %al\nmovzx %al, %eax";
    let plan = select(&source(ops)).unwrap();
    assert!(plan
        .assembly()
        .contains("cmpl $0, %eax\nsetne %al\nmovzbl %al, %eax"));
    for (from, to) in [
        ("$0", "$1"),
        ("$0, %eax", "$0, %rax"),
        ("setne", "sete"),
        ("setne", "add %edi, %eax\nsetne"),
        ("%al", "%dl"),
        ("%al", "%ah"),
        ("movzx", "movsbl"),
        ("movzx %al, %eax", "movzx %al, %rax"),
        ("\nmovzx %al, %eax", ""),
        ("\nsetne %al\nmovzx %al, %eax", ""),
    ] {
        refuse_constructed(&ops.replace(from, to));
    }
}
