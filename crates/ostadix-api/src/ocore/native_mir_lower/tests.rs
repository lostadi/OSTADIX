//! Unit tests for the NativeIR -> MIR lowering.
//!
//! Modules are built as real `NativeModule` values and pass `native_verify`.
//! Semantic checks run the lowered, published and read-back MIR in a small
//! test-only evaluator of the MIR subset this lowering emits, and compare it
//! with `native_interpret`. That evaluator models MIR semantics as read from
//! the backends; it is not ISA execution, and these tests qualify nothing on
//! any machine.

use std::collections::{BTreeMap, BTreeSet};

use num_bigint::BigUint;
use num_traits::ToPrimitive;

use super::super::ast::{BinaryOp as MirOp, UnaryOp};
use super::super::hir::{HirProgram, Type as MirType};
use super::super::mir::{
    Instruction as MirInstruction, MirProgram, PlaceBase, Terminator as MirTerm,
};
use super::super::mir_file::MirDocument;
use super::super::native_ir::*;
use super::super::{codegen, codegen_aarch64, codegen_riscv64, native_codegen, native_interpret};
use super::super::{native_verify, Target};
use super::*;

// ----- NativeIR construction ----------------------------------------------

const VOID: TypeId = 0;
const PTR: TypeId = 65;
const I128: TypeId = 66;
const F64: TypeId = 67;

/// Integer type of width `w` (the table puts `Int { bits: w }` at index w).
fn ty(w: u16) -> TypeId {
    usize::from(w)
}

const TRIPLES: [(Target, &str); 3] = [
    (Target::X86_64UnknownNone, "x86_64-unknown-linux-gnu"),
    (Target::Aarch64UnknownNone, "aarch64-unknown-linux-gnu"),
    (Target::Riscv64UnknownNone, "riscv64-unknown-linux-gnu"),
];

fn base_for(triple: &str) -> NativeModule {
    let mut types = vec![Type::Void];
    types.extend((1..=64).map(|bits| Type::Int { bits }));
    types.push(Type::Pointer { address_space: 0 });
    types.push(Type::Int { bits: 128 });
    types.push(Type::Float { bits: 64 });
    NativeModule {
        format: FORMAT.into(),
        name: "native-mir-lowering-tests".into(),
        target: TargetLayout {
            triple: triple.into(),
            data_layout: "e-p:64:64-i64:64-i128:128".into(),
            pointer_bits: 64,
            little_endian: true,
            abi: None,
            tls_profile: None,
            atomic_profile: None,
            wide_volatile_profile: None,
            strict_fp_profile: None,
            linux_syscall_profile: None,
        },
        semantics: Semantics::LlvmDefinedBehaviorV1,
        types,
        globals: vec![],
        functions: vec![],
        aliases: vec![],
        initial_exec_tls_aliases: vec![],
        comdats: vec![],
        noalias_metadata: NoAliasMetadata::default(),
        atomic_sync_scopes: vec![],
        stack_protection: vec![],
        aarch64_branch_protection: None,
        x86_branch_protection: None,
        elf_module_symbols: None,
        provenance: Provenance {
            input_sha256: "0".repeat(64),
            frontend: "native-mir-lowering-tests".into(),
            frontend_version: "1".into(),
            importer: "native-mir-lowering-tests".into(),
            importer_version: "1".into(),
            source_function_count: 0,
            source_global_count: 0,
            source_alias_count: 0,
            referenced_comdat_count: 0,
            noalias_metadata_source: vec![],
            noalias_metadata_graph_source: None,
            debug_metadata_source: None,
            x86_pointer_rotates: vec![],
            x86_fs_reads: vec![],
            x86_fs_stores: vec![],
            x86_record_callbacks: vec![],
            linux_record_callbacks: vec![],
            linux_stack_guard_function: None,
            refinements: vec![],
        },
    }
}

fn base() -> NativeModule {
    base_for(TRIPLES[0].1)
}

fn sig(params: &[TypeId], result: TypeId) -> Signature {
    Signature {
        params: params.to_vec(),
        result,
        abi: "c".into(),
        variadic: false,
        param_attributes: vec![],
        result_attributes: vec![],
        argument_storage: Vec::new(),
        return_storage: None,
    }
}

fn v(id: ValueId) -> Operand {
    Operand::Value { id }
}

fn k(w: u16, bits: u64) -> Operand {
    Operand::Int {
        ty: ty(w),
        bits: bits.to_string(),
    }
}

fn op(id: ValueId, result: TypeId, operation: Operation) -> Instruction {
    Instruction {
        result: Some(Value { id, ty: result }),
        operation,
    }
}

fn effect(operation: Operation) -> Instruction {
    Instruction {
        result: None,
        operation,
    }
}

fn bin(kind: BinaryOp, lhs: Operand, rhs: Operand) -> Operation {
    Operation::Binary {
        kind,
        lhs,
        rhs,
        flags: vec![],
    }
}

fn icmp(predicate: IntPredicate, lhs: Operand, rhs: Operand) -> Operation {
    Operation::ICmp {
        predicate,
        lhs,
        rhs,
    }
}

fn cast(kind: CastOp, value: Operand) -> Operation {
    Operation::Cast { kind, value }
}

fn call(name: &str, params: &[TypeId], result: TypeId, args: Vec<Operand>) -> Operation {
    Operation::Call {
        control_effects: ControlEffects::default(),
        callee: Operand::Symbol {
            ty: PTR,
            name: name.into(),
        },
        signature: sig(params, result),
        args,
    }
}

fn phi(incoming: &[(BlockId, Operand)]) -> Operation {
    Operation::Phi {
        incoming: incoming
            .iter()
            .map(|(block, value)| PhiIncoming {
                block: *block,
                value: value.clone(),
            })
            .collect(),
    }
}

fn ret(value: Operand) -> Terminator {
    Terminator::Return { value: Some(value) }
}

fn jump(target: BlockId) -> Terminator {
    Terminator::Jump { target }
}

fn branch(condition: Operand, on_true: BlockId, on_false: BlockId) -> Terminator {
    Terminator::Branch {
        condition,
        on_true,
        on_false,
    }
}

fn block(id: BlockId, instructions: Vec<Instruction>, terminator: Terminator) -> Block {
    Block {
        id,
        instructions,
        terminator,
    }
}

/// A definition with parameters 1..=n of the given types; the first block is
/// the entry.
fn define(name: &str, params: &[TypeId], result: TypeId, blocks: Vec<Block>) -> Function {
    Function {
        source_abi: None,
        control_effects: ControlEffects::default(),
        name: name.into(),
        linkage: "external".into(),
        visibility: Visibility::Default,
        comdat: None,
        alignment: 0,
        signature: sig(params, result),
        params: params
            .iter()
            .enumerate()
            .map(|(index, ty)| Value {
                id: index + 1,
                ty: *ty,
            })
            .collect(),
        entry: Some(blocks[0].id),
        blocks,
        managed_method: None,
        intrinsic: None,
        exception_handling: None,
        call_target_constraints: vec![],
    }
}

fn internal(mut function: Function) -> Function {
    function.linkage = "internal".into();
    function
}

fn declare(name: &str, params: &[TypeId], result: TypeId, intrinsic: Option<&str>) -> Function {
    Function {
        entry: None,
        blocks: vec![],
        intrinsic: intrinsic.map(Into::into),
        ..define(
            name,
            params,
            result,
            vec![block(0, vec![], Terminator::Unreachable)],
        )
    }
}

fn add(module: &mut NativeModule, function: Function) {
    module.functions.push(function);
    module.provenance.source_function_count = module.functions.len();
}

fn module_with(functions: Vec<Function>) -> NativeModule {
    let mut module = base();
    for function in functions {
        add(&mut module, function);
    }
    module
}

fn verified(module: &NativeModule) {
    if let Err(error) = native_verify::verify(module) {
        panic!("test module does not verify: {}", error.message);
    }
}

fn lowered(module: &NativeModule, target: Target) -> LoweredModule {
    verified(module);
    match lower(module, target) {
        Ok(lowered) => lowered,
        Err(error) => panic!("lowering failed: {error}"),
    }
}

// ----- a test-only evaluator for the MIR this lowering emits --------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Value(Option<u64>),
    Trap,
}

struct MirEval<'a> {
    hir: &'a HirProgram,
    mir: &'a MirProgram,
    steps: u64,
}

impl MirEval<'_> {
    fn ty(&self, ty: usize) -> &MirType {
        &self.hir.types.types[ty]
    }

    fn signed(&self, ty: usize) -> bool {
        matches!(self.ty(ty), MirType::Int { signed: true, .. })
    }

    /// Faults (a reached MIR division by zero, MIN / -1, an oversized shift
    /// or an unexpected instruction) panic: the lowering must never reach
    /// MIR behaviour that is not part of the recipe.
    fn run(&mut self, function: usize, args: &[u64], depth: usize) -> Outcome {
        assert!(depth < 200, "MIR call depth exceeded");
        let body = self
            .mir
            .functions
            .iter()
            .find(|body| body.source == function)
            .expect("function has a body");
        let mut values: Vec<Option<u64>> = vec![None; body.values.len()];
        let get = |values: &Vec<Option<u64>>, id: usize| {
            values[id].expect("value used before definition")
        };
        let mut block = body.entry;
        let mut predecessor: Option<usize> = None;
        loop {
            self.steps += 1;
            assert!(self.steps < 50_000_000, "MIR step limit exceeded");
            let current = &body.blocks[block];
            let mut updates = Vec::new();
            for instruction in &current.instructions {
                if let MirInstruction::Phi { dst, incoming } = instruction {
                    let from = predecessor.expect("phi in the entry block");
                    let (_, value) = incoming
                        .iter()
                        .find(|(edge, _)| *edge == from)
                        .expect("phi has an input for the executed edge");
                    updates.push((*dst, get(&values, *value)));
                }
            }
            for (dst, value) in updates {
                values[dst] = Some(value);
            }
            for instruction in &current.instructions {
                match instruction {
                    MirInstruction::Phi { .. } => {}
                    MirInstruction::Const { dst, value } => values[*dst] = Some(*value),
                    MirInstruction::Load { dst, place, .. } => {
                        let PlaceBase::Local(local) = place.base else {
                            panic!("unexpected load place");
                        };
                        assert!(place.projections.is_empty());
                        values[*dst] = Some(args[local]);
                    }
                    MirInstruction::Unary { dst, op, operand } => {
                        assert!(matches!(op, UnaryOp::Neg));
                        values[*dst] = Some(get(&values, *operand).wrapping_neg());
                    }
                    MirInstruction::Cast {
                        dst,
                        value,
                        from,
                        to,
                    } => {
                        let bits = get(&values, *value);
                        let result = match (self.ty(*from), self.ty(*to)) {
                            (MirType::Bool, MirType::Int { bits: 64, .. }) => bits,
                            (MirType::Int { bits: 64, .. }, MirType::Bool) => u64::from(bits != 0),
                            (MirType::Int { bits: 64, .. }, MirType::Int { bits: 64, .. }) => bits,
                            other => panic!("unexpected cast {other:?}"),
                        };
                        values[*dst] = Some(result);
                    }
                    MirInstruction::Binary { dst, op, lhs, rhs } => {
                        let signed = self.signed(body.values[*lhs]);
                        let (a, b) = (get(&values, *lhs), get(&values, *rhs));
                        let result = match op {
                            MirOp::Add => a.wrapping_add(b),
                            MirOp::Sub => a.wrapping_sub(b),
                            MirOp::Mul => a.wrapping_mul(b),
                            MirOp::BitAnd => a & b,
                            MirOp::BitOr => a | b,
                            MirOp::BitXor => a ^ b,
                            MirOp::Div | MirOp::Rem => {
                                assert!(b != 0, "a MIR division by zero was reached");
                                if signed {
                                    let (a, b) = (a as i64, b as i64);
                                    assert!(
                                        !(a == i64::MIN && b == -1),
                                        "MIR i64 MIN / -1 was reached"
                                    );
                                    (if *op == MirOp::Div { a / b } else { a % b }) as u64
                                } else if *op == MirOp::Div {
                                    a / b
                                } else {
                                    a % b
                                }
                            }
                            MirOp::ShiftLeft => {
                                assert!(b < 64, "MIR shift count {b} was reached");
                                a << b
                            }
                            MirOp::ShiftRight => {
                                assert!(b < 64, "MIR shift count {b} was reached");
                                if signed {
                                    ((a as i64) >> b) as u64
                                } else {
                                    a >> b
                                }
                            }
                            MirOp::Eq => u64::from(a == b),
                            MirOp::NotEq => u64::from(a != b),
                            MirOp::Less | MirOp::LessEq | MirOp::Greater | MirOp::GreaterEq => {
                                let ordering = if signed {
                                    (a as i64).cmp(&(b as i64))
                                } else {
                                    a.cmp(&b)
                                };
                                u64::from(match op {
                                    MirOp::Less => ordering.is_lt(),
                                    MirOp::LessEq => ordering.is_le(),
                                    MirOp::Greater => ordering.is_gt(),
                                    _ => ordering.is_ge(),
                                })
                            }
                            other => panic!("unexpected binary {other:?}"),
                        };
                        values[*dst] = Some(result);
                    }
                    MirInstruction::Call {
                        dst,
                        function,
                        args: call_args,
                    } => {
                        let actual: Vec<u64> =
                            call_args.iter().map(|arg| get(&values, *arg)).collect();
                        match self.run(*function, &actual, depth + 1) {
                            Outcome::Trap => return Outcome::Trap,
                            Outcome::Value(result) => {
                                if let Some(dst) = dst {
                                    values[*dst] = Some(result.expect("valued call"));
                                }
                            }
                        }
                    }
                    other => panic!("unexpected instruction {other:?}"),
                }
            }
            match &current.terminator {
                MirTerm::Return(value) => {
                    return Outcome::Value(value.map(|value| get(&values, value)));
                }
                MirTerm::Jump(target) => {
                    predecessor = Some(block);
                    block = *target;
                }
                MirTerm::Branch {
                    condition,
                    then_block,
                    else_block,
                } => {
                    predecessor = Some(block);
                    block = if get(&values, *condition) != 0 {
                        *then_block
                    } else {
                        *else_block
                    };
                }
                MirTerm::Unreachable => return Outcome::Trap,
                MirTerm::Pending => panic!("pending terminator"),
            }
        }
    }
}

fn run_mir(lowered: &LoweredModule, name: &str, args: &[u64]) -> Outcome {
    let function = lowered
        .symbols
        .iter()
        .find(|symbol| symbol.native_name == name)
        .unwrap_or_else(|| panic!("no MIR function for {name}"))
        .mir_function;
    MirEval {
        hir: &lowered.hir,
        mir: &lowered.mir,
        steps: 0,
    }
    .run(function, args, 0)
}

fn mask(width: u16) -> u64 {
    if width == 64 {
        u64::MAX
    } else {
        (1 << width) - 1
    }
}

fn sign_extend(value: u64, width: u16) -> u64 {
    if width == 64 {
        value
    } else {
        let shift = 64 - u32::from(width);
        (((value << shift) as i64) >> shift) as u64
    }
}

const JUNK: u64 = 0xA5A5_A5A5_A5A5_A5A5;

fn with_junk(value: u64, width: u16) -> u64 {
    if width == 64 {
        value
    } else {
        (value & mask(width)) | (JUNK & !mask(width))
    }
}

/// Reference outcome from the retained interpreter.
fn reference(module: &NativeModule, name: &str, args: &[u64]) -> Outcome {
    let args: Vec<BigUint> = args.iter().map(|arg| BigUint::from(*arg)).collect();
    match native_interpret::evaluate_with_step_limit(module, name, &args, 10_000_000) {
        Ok(value) => Outcome::Value(value.map(|value| value.to_u64().expect("at most 64 bits"))),
        Err(error)
            if error.message.contains("by zero trapped")
                || error.message.contains("executed explicit trap")
                || error.message.contains("executed unreachable") =>
        {
            Outcome::Trap
        }
        Err(error) => panic!("reference interpreter failed: {}", error.message),
    }
}

fn int_width(module: &NativeModule, ty: TypeId) -> Option<u16> {
    match module.types[ty] {
        Type::Int { bits } => Some(bits),
        _ => None,
    }
}

/// Compare the lowered function with the interpreter on every vector, once
/// with clean arguments and once with junk above each argument's width. A
/// returned value must equal the full 64-bit extension rule: sign-extended
/// with `signext`, zero-extended otherwise. Returns (executions, traps).
fn differential(
    module: &NativeModule,
    lowered: &LoweredModule,
    name: &str,
    vectors: &[Vec<u64>],
) -> (usize, usize) {
    let function = module
        .functions
        .iter()
        .find(|function| function.name == name)
        .unwrap();
    let widths: Vec<u16> = function
        .params
        .iter()
        .map(|param| int_width(module, param.ty).unwrap())
        .collect();
    let result_width = int_width(module, function.signature.result);
    let signext = function
        .signature
        .result_attributes
        .iter()
        .any(|attribute| attribute == "signext");
    let (mut compared, mut traps) = (0, 0);
    for vector in vectors {
        let clean: Vec<u64> = vector
            .iter()
            .zip(&widths)
            .map(|(value, width)| value & mask(*width))
            .collect();
        let expected = match (reference(module, name, &clean), result_width) {
            (Outcome::Value(Some(value)), Some(width)) => Outcome::Value(Some(if signext {
                sign_extend(value, width)
            } else {
                value
            })),
            (other, _) => other,
        };
        if expected == Outcome::Trap {
            traps += 1;
        }
        for junk in [false, true] {
            let args: Vec<u64> = clean
                .iter()
                .zip(&widths)
                .map(|(value, width)| {
                    if junk {
                        with_junk(*value, *width)
                    } else {
                        *value
                    }
                })
                .collect();
            let got = run_mir(lowered, name, &args);
            assert_eq!(got, expected, "{name}{args:x?} (clean {clean:x?})");
            compared += 1;
        }
    }
    (compared, traps)
}

const WIDTHS: [u16; 16] = [1, 2, 3, 7, 8, 9, 13, 15, 16, 17, 24, 31, 32, 33, 63, 64];

/// The value set V(w), masked to w bits and deduplicated.
fn values(w: u16) -> Vec<u64> {
    let m = mask(w);
    let half = 1u64 << (w - 1);
    let w64 = u64::from(w);
    let set: BTreeSet<u64> = [
        0,
        1,
        2,
        3,
        w64 - 1,
        w64,
        w64 + 1,
        2 * w64,
        63,
        64,
        65,
        half.wrapping_sub(1),
        half,
        half.wrapping_add(1),
        m.wrapping_sub(1),
        m,
        0x5555_5555_5555_5555,
        0xAAAA_AAAA_AAAA_AAAA,
    ]
    .into_iter()
    .map(|value| value & m)
    .collect();
    set.into_iter().collect()
}

fn pairs(w: u16) -> Vec<Vec<u64>> {
    let set = values(w);
    let mut out = Vec::new();
    for a in &set {
        for b in &set {
            out.push(vec![*a, *b]);
        }
    }
    out
}

fn singles(w: u16) -> Vec<Vec<u64>> {
    let mut set: BTreeSet<u64> = values(w).into_iter().collect();
    for bit in 0..w {
        set.insert(1 << bit);
    }
    set.into_iter().map(|value| vec![value]).collect()
}

fn binary_function(name: &str, kind: BinaryOp, w: u16) -> Function {
    internal(define(
        name,
        &[ty(w), ty(w)],
        ty(w),
        vec![block(
            0,
            vec![op(10, ty(w), bin(kind, v(1), v(2)))],
            ret(v(10)),
        )],
    ))
}

const BINARY_KINDS: [(BinaryOp, &str); 13] = [
    (BinaryOp::Add, "add"),
    (BinaryOp::Sub, "sub"),
    (BinaryOp::Mul, "mul"),
    (BinaryOp::And, "and"),
    (BinaryOp::Or, "or"),
    (BinaryOp::Xor, "xor"),
    (BinaryOp::UDiv, "udiv"),
    (BinaryOp::URem, "urem"),
    (BinaryOp::SDiv, "sdiv"),
    (BinaryOp::SRem, "srem"),
    (BinaryOp::Shl, "shl"),
    (BinaryOp::LShr, "lshr"),
    (BinaryOp::AShr, "ashr"),
];

const PREDICATES: [IntPredicate; 10] = [
    IntPredicate::Eq,
    IntPredicate::Ne,
    IntPredicate::Ugt,
    IntPredicate::Uge,
    IntPredicate::Ult,
    IntPredicate::Ule,
    IntPredicate::Sgt,
    IntPredicate::Sge,
    IntPredicate::Slt,
    IntPredicate::Sle,
];

// ----- semantic agreement with the interpreter ------------------------------

#[test]
fn every_binary_operation_matches_the_interpreter_at_every_width_with_junk() {
    let (mut compared, mut traps) = (0, 0);
    for w in WIDTHS {
        let module = module_with(
            BINARY_KINDS
                .iter()
                .map(|(kind, name)| binary_function(name, *kind, w))
                .collect(),
        );
        let lowered = lowered(&module, Target::X86_64UnknownNone);
        for (_, name) in BINARY_KINDS {
            let (c, t) = differential(&module, &lowered, name, &pairs(w));
            compared += c;
            traps += t;
        }
        // Every division and remainder at every width is guarded.
        assert_eq!(lowered.guarded_divisions, 4);
    }
    // Each width contributes zero divisors to the four division kinds.
    assert!(traps >= 4 * WIDTHS.len(), "{traps} trap vectors");
    assert!(compared > 50_000, "{compared} comparisons");
}

#[test]
fn signed_division_edge_cases_follow_the_interpreter_rule() {
    for w in WIDTHS {
        let module = module_with(vec![
            binary_function("sdiv", BinaryOp::SDiv, w),
            binary_function("srem", BinaryOp::SRem, w),
        ]);
        let lowered = lowered(&module, Target::X86_64UnknownNone);
        let minimum = 1u64 << (w - 1);
        let minus_one = mask(w);
        // MIN / -1 = MIN and MIN % -1 = 0, without a trap.
        assert_eq!(
            run_mir(&lowered, "sdiv", &[minimum, minus_one]),
            Outcome::Value(Some(minimum))
        );
        assert_eq!(
            run_mir(&lowered, "srem", &[minimum, minus_one]),
            Outcome::Value(Some(0))
        );
        // A divisor whose only set bits are above the width is zero.
        assert_eq!(
            run_mir(&lowered, "sdiv", &[minimum, with_junk(0, w)]),
            Outcome::Trap,
            "w={w}"
        );
        assert_eq!(run_mir(&lowered, "srem", &[1, 0]), Outcome::Trap);
    }
}

#[test]
fn every_integer_compare_matches_the_interpreter_at_every_width() {
    for w in WIDTHS {
        let module = module_with(
            PREDICATES
                .iter()
                .enumerate()
                .map(|(index, predicate)| {
                    internal(define(
                        &format!("cmp{index}"),
                        &[ty(w), ty(w)],
                        ty(1),
                        vec![block(
                            0,
                            vec![op(10, ty(1), icmp(*predicate, v(1), v(2)))],
                            ret(v(10)),
                        )],
                    ))
                })
                .collect(),
        );
        let lowered = lowered(&module, Target::X86_64UnknownNone);
        for index in 0..PREDICATES.len() {
            differential(&module, &lowered, &format!("cmp{index}"), &pairs(w));
        }
    }
}

const CAST_WIDTHS: [u16; 11] = [1, 2, 7, 8, 13, 16, 31, 32, 33, 63, 64];

#[test]
fn every_integer_cast_matches_the_interpreter_for_every_width_pair() {
    let mut functions = Vec::new();
    let mut names = Vec::new();
    for from in CAST_WIDTHS {
        for to in CAST_WIDTHS {
            let kinds: &[(CastOp, &str)] = if to < from {
                &[(CastOp::Trunc, "trunc")]
            } else if to > from {
                &[(CastOp::ZExt, "zext"), (CastOp::SExt, "sext")]
            } else {
                &[(CastOp::Bitcast, "bitcast")]
            };
            for (kind, label) in kinds {
                let name = format!("{label}_{from}_{to}");
                functions.push(internal(define(
                    &name,
                    &[ty(from)],
                    ty(to),
                    vec![block(
                        0,
                        vec![op(10, ty(to), cast(*kind, v(1)))],
                        ret(v(10)),
                    )],
                )));
                names.push((name, from));
            }
        }
    }
    let module = module_with(functions);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    for (name, from) in &names {
        differential(&module, &lowered, name, &singles(*from));
    }
    // Truncation to i1 keeps bit 0: 2 becomes 0, not 1.
    assert_eq!(
        run_mir(&lowered, "trunc_8_1", &[2]),
        Outcome::Value(Some(0))
    );
    assert_eq!(
        run_mir(&lowered, "trunc_8_1", &[3]),
        Outcome::Value(Some(1))
    );
}

#[test]
fn integer_min_max_and_abs_ctlz_ctpop_match_the_interpreter() {
    let kinds = [
        (IntegerMinMaxKind::Smin, "smin"),
        (IntegerMinMaxKind::Smax, "smax"),
        (IntegerMinMaxKind::Umin, "umin"),
        (IntegerMinMaxKind::Umax, "umax"),
    ];
    for w in WIDTHS {
        let module = module_with(
            kinds
                .iter()
                .map(|(kind, name)| {
                    internal(define(
                        name,
                        &[ty(w), ty(w)],
                        ty(w),
                        vec![block(
                            0,
                            vec![op(
                                10,
                                ty(w),
                                Operation::IntegerMinMax {
                                    kind: *kind,
                                    lhs: v(1),
                                    rhs: v(2),
                                },
                            )],
                            ret(v(10)),
                        )],
                    ))
                })
                .collect(),
        );
        let lowered = lowered(&module, Target::X86_64UnknownNone);
        for (_, name) in kinds {
            differential(&module, &lowered, name, &pairs(w));
        }
    }
    let mut functions = Vec::new();
    for w in [32u16, 64] {
        for flag in [false, true] {
            functions.push(define(
                &format!("abs{w}_{flag}"),
                &[ty(w)],
                ty(w),
                vec![block(
                    0,
                    vec![op(
                        10,
                        ty(w),
                        Operation::IntegerAbs {
                            value: v(1),
                            int_min_is_poison: flag,
                        },
                    )],
                    ret(v(10)),
                )],
            ));
            functions.push(define(
                &format!("ctlz{w}_{flag}"),
                &[ty(w)],
                ty(w),
                vec![block(
                    0,
                    vec![op(
                        10,
                        ty(w),
                        Operation::IntegerCountLeadingZeros {
                            value: v(1),
                            zero_is_poison: flag,
                        },
                    )],
                    ret(v(10)),
                )],
            ));
        }
        functions.push(define(
            &format!("ctpop{w}"),
            &[ty(w)],
            ty(w),
            vec![block(
                0,
                vec![op(
                    10,
                    ty(w),
                    Operation::IntegerPopulationCount { value: v(1) },
                )],
                ret(v(10)),
            )],
        ));
    }
    let names: Vec<String> = functions
        .iter()
        .map(|function| function.name.clone())
        .collect();
    let module = module_with(functions);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    for name in &names {
        let w = if name.contains("32") { 32 } else { 64 };
        differential(&module, &lowered, name, &singles(w));
    }
    assert_eq!(
        run_mir(&lowered, "ctlz32_true", &[0]),
        Outcome::Value(Some(32))
    );
    assert_eq!(
        run_mir(&lowered, "abs64_false", &[1 << 63]),
        Outcome::Value(Some(1 << 63))
    );
    // The helpers are local functions, created once each.
    let helpers: Vec<&str> = lowered
        .symbols
        .iter()
        .filter(|symbol| symbol.linkage == "helper")
        .map(|symbol| symbol.link_symbol.as_str())
        .collect();
    assert_eq!(
        helpers,
        [
            "_O_native_ir_rt__ctlz32",
            "_O_native_ir_rt__ctpop",
            "_O_native_ir_rt__ctlz64"
        ]
    );
}

fn select_module() -> NativeModule {
    let undef = |w: u16| Operand::Undef { ty: ty(w) };
    let poison = |w: u16| Operand::Poison { ty: ty(w) };
    module_with(vec![
        define(
            "select_param",
            &[ty(1), ty(32), ty(32)],
            ty(32),
            vec![block(
                0,
                vec![op(
                    10,
                    ty(32),
                    Operation::Select {
                        condition: v(1),
                        on_true: v(2),
                        on_false: v(3),
                    },
                )],
                ret(v(10)),
            )],
        ),
        define(
            "select_trunc",
            &[ty(8), ty(16), ty(16)],
            ty(16),
            vec![block(
                0,
                vec![
                    op(10, ty(1), cast(CastOp::Trunc, v(1))),
                    op(
                        11,
                        ty(16),
                        Operation::Select {
                            condition: v(10),
                            on_true: v(2),
                            on_false: v(3),
                        },
                    ),
                ],
                ret(v(11)),
            )],
        ),
        define(
            "select_undef",
            &[ty(64), ty(64)],
            ty(64),
            vec![block(
                0,
                vec![op(
                    10,
                    ty(64),
                    Operation::Select {
                        condition: undef(1),
                        on_true: v(1),
                        on_false: v(2),
                    },
                )],
                ret(v(10)),
            )],
        ),
        define(
            "freeze_poison",
            &[ty(32)],
            ty(32),
            vec![block(
                0,
                vec![
                    op(10, ty(32), Operation::Freeze { value: poison(32) }),
                    op(11, ty(32), bin(BinaryOp::Add, v(1), v(10))),
                    op(12, ty(32), Operation::Freeze { value: v(11) }),
                    effect(Operation::Assume { condition: k(1, 1) }),
                ],
                ret(v(12)),
            )],
        ),
        define(
            "leading_zero_literal",
            &[ty(32)],
            ty(32),
            vec![block(
                0,
                vec![op(
                    10,
                    ty(32),
                    bin(
                        BinaryOp::Add,
                        v(1),
                        Operand::Int {
                            ty: ty(32),
                            bits: "0007".into(),
                        },
                    ),
                )],
                ret(v(10)),
            )],
        ),
        define(
            "branch_poison",
            &[ty(32)],
            ty(32),
            vec![
                block(0, vec![], branch(poison(1), 1, 2)),
                block(1, vec![], ret(k(32, 111))),
                block(2, vec![], ret(v(1))),
            ],
        ),
        define(
            "divide_undef",
            &[ty(64)],
            ty(64),
            vec![block(
                0,
                vec![op(10, ty(64), bin(BinaryOp::SDiv, v(1), undef(64)))],
                ret(v(10)),
            )],
        ),
    ])
}

#[test]
fn select_freeze_undef_poison_and_literals_match_the_interpreter() {
    let module = select_module();
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    let mut vectors = Vec::new();
    for c in 0..2 {
        for a in values(32) {
            vectors.push(vec![c, a, a ^ 0x1234]);
        }
    }
    differential(&module, &lowered, "select_param", &vectors);
    let vectors: Vec<Vec<u64>> = [0u64, 1, 2, 3, 0xFE, 0xFF]
        .iter()
        .map(|c| vec![*c, 0x1111, 0x2222])
        .collect();
    differential(&module, &lowered, "select_trunc", &vectors);
    differential(&module, &lowered, "select_undef", &pairs(64));
    differential(&module, &lowered, "freeze_poison", &singles(32));
    differential(&module, &lowered, "leading_zero_literal", &singles(32));
    differential(&module, &lowered, "branch_poison", &singles(32));
    let (_, traps) = differential(&module, &lowered, "divide_undef", &singles(64));
    assert_eq!(traps, singles(64).len());
    assert_eq!(
        run_mir(&lowered, "branch_poison", &[5]),
        Outcome::Value(Some(5))
    );
    for rule in [
        ledger::POISON_UNDEF_ZERO,
        ledger::ERASE_NO_CODE,
        ledger::SELECT_DIAMOND,
        ledger::I1_MASK,
    ] {
        assert!(lowered.rule_counts.contains_key(rule), "{rule}");
    }
}

/// Two- and three-phi loops through a back edge.
fn loop_module() -> NativeModule {
    module_with(vec![
        define(
            "swap",
            &[ty(32), ty(32), ty(32)],
            ty(32),
            vec![
                block(0, vec![], jump(1)),
                block(
                    1,
                    vec![
                        op(10, ty(32), phi(&[(0, v(2)), (2, v(11))])),
                        op(11, ty(32), phi(&[(0, v(3)), (2, v(10))])),
                        op(12, ty(32), phi(&[(0, k(32, 0)), (2, v(14))])),
                        op(13, ty(1), icmp(IntPredicate::Ult, v(12), v(1))),
                    ],
                    branch(v(13), 2, 3),
                ),
                block(
                    2,
                    vec![op(14, ty(32), bin(BinaryOp::Add, v(12), k(32, 1)))],
                    jump(1),
                ),
                block(
                    3,
                    vec![
                        op(15, ty(32), bin(BinaryOp::Mul, v(10), k(32, 3))),
                        op(16, ty(32), bin(BinaryOp::Add, v(15), v(11))),
                    ],
                    ret(v(16)),
                ),
            ],
        ),
        define(
            "rotate",
            &[ty(8), ty(8), ty(8), ty(8)],
            ty(8),
            vec![
                block(
                    0,
                    vec![
                        op(5, ty(7), cast(CastOp::Trunc, v(2))),
                        op(6, ty(7), cast(CastOp::Trunc, v(3))),
                        op(7, ty(7), cast(CastOp::Trunc, v(4))),
                    ],
                    jump(1),
                ),
                block(
                    1,
                    vec![
                        op(10, ty(7), phi(&[(0, v(5)), (2, v(11))])),
                        op(11, ty(7), phi(&[(0, v(6)), (2, v(12))])),
                        op(12, ty(7), phi(&[(0, v(7)), (2, v(10))])),
                        op(13, ty(8), phi(&[(0, k(8, 0)), (2, v(15))])),
                        op(14, ty(1), icmp(IntPredicate::Ult, v(13), v(1))),
                    ],
                    branch(v(14), 2, 3),
                ),
                block(
                    2,
                    vec![
                        // A guarded division inside the loop feeding the
                        // header phi through the guard-split block.
                        op(20, ty(8), bin(BinaryOp::UDiv, v(13), k(8, 1))),
                        op(15, ty(8), bin(BinaryOp::Add, v(20), k(8, 1))),
                    ],
                    jump(1),
                ),
                block(
                    3,
                    vec![
                        op(16, ty(7), bin(BinaryOp::Mul, v(10), k(7, 5))),
                        op(17, ty(7), bin(BinaryOp::Add, v(16), v(11))),
                        op(18, ty(7), bin(BinaryOp::Sub, v(17), v(12))),
                        op(19, ty(8), cast(CastOp::ZExt, v(18))),
                    ],
                    ret(v(19)),
                ),
            ],
        ),
    ])
}

#[test]
fn back_edge_phis_copy_in_parallel_like_the_interpreter() {
    let module = loop_module();
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    let mut vectors = Vec::new();
    for n in [0, 1, 2, 7] {
        for (a, b) in [(1, 2), (0xFFFF_FFFF, 5), (0x8000_0000, 0x7FFF_FFFF)] {
            vectors.push(vec![n, a, b]);
        }
    }
    differential(&module, &lowered, "swap", &vectors);
    let mut vectors = Vec::new();
    for n in [0, 1, 2, 3, 7, 127] {
        for (a, b, c) in [(1, 2, 3), (0x7F, 0x40, 0x3F), (0xFF, 0x80, 0x01)] {
            vectors.push(vec![n, a, b, c]);
        }
    }
    differential(&module, &lowered, "rotate", &vectors);
}

fn switch_function(name: &str, w: u16, extra: &[u64]) -> Function {
    let minimum = 1u64 << (w - 1);
    let mut cases: Vec<(u64, BlockId)> = Vec::new();
    for (value, target) in [(0, 5), (3, 5), (minimum, 6), (mask(w), 7), (5, 6)]
        .into_iter()
        .chain(extra.iter().map(|value| (*value, 7)))
    {
        let value = value & mask(w);
        if !cases.iter().any(|(known, _)| *known == value) {
            cases.push((value, target));
        }
    }
    internal(define(
        name,
        &[ty(w)],
        ty(32),
        vec![
            block(
                0,
                vec![],
                Terminator::Switch {
                    condition: v(1),
                    default: 5,
                    cases: cases
                        .iter()
                        .map(|(value, target)| SwitchCase {
                            value: k(w, *value),
                            target: *target,
                        })
                        .collect(),
                },
            ),
            block(6, vec![], jump(5)),
            block(7, vec![], ret(k(32, 7))),
            block(
                5,
                vec![op(10, ty(32), phi(&[(0, k(32, 1)), (6, k(32, 2))]))],
                ret(v(10)),
            ),
        ],
    ))
}

#[test]
fn switch_chains_follow_case_order_shared_targets_and_defaults() {
    let many: Vec<u64> = (0..300).map(|index| index * 7 + 11).collect();
    let module = module_with(vec![
        switch_function("switch1", 1, &[]),
        switch_function("switch7", 7, &[]),
        switch_function("switch33", 33, &[]),
        switch_function("switch64", 64, &many),
        internal(define(
            "default_only",
            &[ty(16)],
            ty(16),
            vec![
                block(
                    0,
                    vec![],
                    Terminator::Switch {
                        condition: v(1),
                        default: 1,
                        cases: vec![],
                    },
                ),
                block(1, vec![], ret(v(1))),
            ],
        )),
    ]);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    for (name, w) in [("switch1", 1), ("switch7", 7), ("switch33", 33)] {
        differential(&module, &lowered, name, &singles(w));
    }
    let mut vectors = singles(64);
    vectors.extend(many.iter().map(|value| vec![*value]));
    vectors.extend(many.iter().map(|value| vec![value + 1]));
    differential(&module, &lowered, "switch64", &vectors);
    differential(&module, &lowered, "default_only", &singles(16));
}

fn trap_module() -> NativeModule {
    module_with(vec![
        internal(define(
            "parked",
            &[ty(32)],
            ty(32),
            vec![
                block(
                    0,
                    vec![op(10, ty(1), icmp(IntPredicate::Eq, v(1), k(32, 5)))],
                    branch(v(10), 1, 2),
                ),
                block(
                    1,
                    vec![
                        op(11, ty(32), bin(BinaryOp::Add, v(1), k(32, 1))),
                        effect(Operation::Trap {}),
                        op(12, ty(32), bin(BinaryOp::Add, v(11), k(32, 2))),
                    ],
                    jump(4),
                ),
                // A later block uses a value of the parked tail.
                block(
                    4,
                    vec![op(13, ty(32), bin(BinaryOp::Add, v(12), k(32, 3)))],
                    jump(3),
                ),
                block(2, vec![], jump(3)),
                block(
                    3,
                    vec![op(14, ty(32), phi(&[(4, v(13)), (2, v(1))]))],
                    ret(v(14)),
                ),
            ],
        )),
        internal(define(
            "unreachable_end",
            &[ty(8)],
            ty(8),
            vec![
                block(
                    0,
                    vec![op(10, ty(1), icmp(IntPredicate::Eq, v(1), k(8, 1)))],
                    branch(v(10), 1, 2),
                ),
                block(1, vec![], Terminator::Unreachable),
                block(2, vec![], ret(v(1))),
            ],
        )),
        internal(define(
            "same_target",
            &[ty(1), ty(32)],
            ty(32),
            vec![
                block(0, vec![], branch(v(1), 1, 1)),
                block(1, vec![op(10, ty(32), phi(&[(0, v(2))]))], ret(v(10))),
            ],
        )),
    ])
}

#[test]
fn traps_parked_tails_unreachable_and_repeated_targets_match_the_interpreter() {
    let module = trap_module();
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    let mut vectors = singles(32);
    vectors.extend([vec![4], vec![5], vec![6]]);
    let (_, traps) = differential(&module, &lowered, "parked", &vectors);
    assert_eq!(traps, 1);
    let (_, traps) = differential(&module, &lowered, "unreachable_end", &singles(8));
    assert_eq!(traps, 1);
    differential(
        &module,
        &lowered,
        "same_target",
        &[vec![0, 9], vec![1, 9], vec![1, 0xFFFF_FFFF]],
    );
    // Branch(c, X, X) gives X one predecessor and its phi one input.
    let body = &lowered.mir.functions[2];
    let phi_inputs: Vec<usize> = body
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter_map(|instruction| match instruction {
            MirInstruction::Phi { incoming, .. } => Some(incoming.len()),
            _ => None,
        })
        .collect();
    assert_eq!(phi_inputs, [1]);
}

fn call_module() -> NativeModule {
    let mut s8 = internal(define(
        "s8",
        &[ty(8)],
        ty(8),
        vec![block(
            0,
            vec![op(10, ty(8), bin(BinaryOp::Sub, k(8, 0), v(1)))],
            ret(v(10)),
        )],
    ));
    s8.signature.result_attributes = vec!["signext".into()];
    let mut s8_signature = sig(&[ty(8)], ty(8));
    s8_signature.result_attributes = vec!["signext".into()];
    module_with(vec![
        internal(define(
            "g7",
            &[ty(7), ty(7)],
            ty(7),
            vec![block(
                0,
                vec![op(10, ty(7), bin(BinaryOp::Add, v(1), v(2)))],
                ret(v(10)),
            )],
        )),
        internal(define(
            "g33",
            &[ty(33)],
            ty(33),
            vec![block(
                0,
                vec![op(10, ty(33), bin(BinaryOp::Mul, v(1), k(33, 3)))],
                ret(v(10)),
            )],
        )),
        s8,
        // Recursive, and named like an x86-64 register: renamed by index.
        internal(define(
            "rax",
            &[ty(13)],
            ty(13),
            vec![
                block(
                    0,
                    vec![op(10, ty(1), icmp(IntPredicate::Eq, v(1), k(13, 0)))],
                    branch(v(10), 1, 2),
                ),
                block(1, vec![], ret(k(13, 0))),
                block(
                    2,
                    vec![
                        op(11, ty(13), bin(BinaryOp::Sub, v(1), k(13, 1))),
                        op(12, ty(13), call("rax", &[ty(13)], ty(13), vec![v(11)])),
                        op(13, ty(13), bin(BinaryOp::Add, v(12), v(1))),
                    ],
                    ret(v(13)),
                ),
            ],
        )),
        // A void function named like an O-core keyword.
        internal(define(
            "loop",
            &[ty(32)],
            VOID,
            vec![block(0, vec![], Terminator::Return { value: None })],
        )),
        define(
            "caller",
            &[ty(64), ty(64)],
            ty(64),
            vec![block(
                0,
                vec![
                    op(20, ty(7), cast(CastOp::Trunc, v(1))),
                    op(21, ty(7), cast(CastOp::Trunc, v(2))),
                    op(
                        22,
                        ty(7),
                        call("g7", &[ty(7), ty(7)], ty(7), vec![v(20), v(21)]),
                    ),
                    op(23, ty(64), cast(CastOp::ZExt, v(22))),
                    op(24, ty(33), cast(CastOp::Trunc, v(1))),
                    op(25, ty(33), call("g33", &[ty(33)], ty(33), vec![v(24)])),
                    op(26, ty(64), cast(CastOp::ZExt, v(25))),
                    op(27, ty(8), cast(CastOp::Trunc, v(2))),
                    op(
                        28,
                        ty(8),
                        Operation::Call {
                            control_effects: ControlEffects::default(),
                            callee: Operand::Symbol {
                                ty: PTR,
                                name: "s8".into(),
                            },
                            signature: s8_signature,
                            args: vec![v(27)],
                        },
                    ),
                    op(29, ty(64), cast(CastOp::SExt, v(28))),
                    effect(call("loop", &[ty(32)], VOID, vec![k(32, 4)])),
                    op(30, ty(64), bin(BinaryOp::Add, v(23), v(26))),
                    op(31, ty(64), bin(BinaryOp::Add, v(30), v(29))),
                ],
                ret(v(31)),
            )],
        ),
        define(
            "recursive",
            &[ty(16)],
            ty(16),
            vec![block(
                0,
                vec![
                    op(10, ty(13), cast(CastOp::Trunc, v(1))),
                    op(11, ty(13), call("rax", &[ty(13)], ty(13), vec![v(10)])),
                    op(12, ty(16), cast(CastOp::ZExt, v(11))),
                ],
                ret(v(12)),
            )],
        ),
    ])
}

#[test]
fn direct_calls_across_odd_widths_recursion_and_void_match_the_interpreter() {
    let module = call_module();
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    let vectors: Vec<Vec<u64>> = pairs(64)
        .into_iter()
        .chain([vec![0x7F, 0x80], vec![0xFFFF_FFFF_FFFF_FF81, 0x1_0000_007F]])
        .collect();
    differential(&module, &lowered, "caller", &vectors);
    let depths: Vec<Vec<u64>> = (0..=20).map(|n| vec![n]).collect();
    differential(&module, &lowered, "recursive", &depths);
    // A signext i8 internal result is sign-extended to 64 bits at return.
    assert_eq!(
        run_mir(&lowered, "s8", &[1]),
        Outcome::Value(Some(u64::MAX))
    );
    let names: BTreeMap<&str, (&str, &str)> = lowered
        .symbols
        .iter()
        .map(|symbol| {
            (
                symbol.native_name.as_str(),
                (symbol.link_symbol.as_str(), symbol.binding),
            )
        })
        .collect();
    assert_eq!(names["rax"], ("_O_native_ir_local__f3", "local"));
    assert_eq!(names["loop"], ("_O_native_ir_local__f4", "local"));
    assert_eq!(names["caller"], ("caller", "global"));
}

#[test]
fn an_external_name_like_an_internal_index_name_does_not_collide() {
    let module = module_with(vec![
        define(
            "e0",
            &[ty(32)],
            ty(32),
            vec![block(
                0,
                vec![op(
                    10,
                    ty(32),
                    call("helper", &[ty(32)], ty(32), vec![v(1)]),
                )],
                ret(v(10)),
            )],
        ),
        internal(define(
            "helper",
            &[ty(32)],
            ty(32),
            vec![block(
                0,
                vec![op(10, ty(32), bin(BinaryOp::Add, v(1), k(32, 1)))],
                ret(v(10)),
            )],
        )),
        define(
            "f1",
            &[ty(32)],
            ty(32),
            vec![block(
                0,
                vec![op(10, ty(32), bin(BinaryOp::Add, v(1), k(32, 2)))],
                ret(v(10)),
            )],
        ),
    ]);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    let qualified: Vec<&str> = lowered
        .hir
        .functions
        .iter()
        .map(|function| function.qualified_name.as_str())
        .collect();
    assert_eq!(
        qualified,
        ["native_ir::e0", "native_ir_local::f1", "native_ir::f1"]
    );
    differential(&module, &lowered, "e0", &singles(32));
    differential(&module, &lowered, "f1", &singles(32));
}

#[test]
fn unreachable_code_may_use_values_before_their_definition() {
    let module = module_with(vec![define(
        "dead_uses",
        &[ty(32)],
        ty(32),
        vec![
            block(0, vec![], ret(v(1))),
            block(
                9,
                vec![
                    op(10, ty(32), bin(BinaryOp::Add, v(11), k(32, 1))),
                    op(11, ty(32), bin(BinaryOp::Add, v(10), v(1))),
                    op(12, ty(32), Operation::Freeze { value: v(13) }),
                    op(13, ty(32), Operation::Freeze { value: v(12) }),
                    op(14, ty(32), bin(BinaryOp::Add, v(14), v(12))),
                ],
                jump(9),
            ),
        ],
    )]);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    differential(&module, &lowered, "dead_uses", &singles(32));
}

// ----- structure, publication and determinism -------------------------------

fn retained_module() -> NativeModule {
    let mut caller = define(
        "uses_helper",
        &[ty(32)],
        ty(32),
        vec![block(
            0,
            vec![
                op(10, ty(32), call("target", &[ty(32)], ty(32), vec![v(1)])),
                effect(Operation::Assume { condition: k(1, 1) }),
            ],
            ret(v(10)),
        )],
    );
    caller.call_target_constraints = vec![CallTargetConstraint {
        site: NoAliasSite {
            function: "uses_helper".into(),
            block: 0,
            instruction: 0,
            instruction_count: 1,
            source_instruction: 0,
        },
        callees: vec!["target".into()],
    }];
    module_with(vec![
        caller,
        internal(define(
            "target",
            &[ty(32)],
            ty(32),
            vec![block(0, vec![], ret(v(1)))],
        )),
        declare("llvm.assume", &[ty(1)], VOID, Some("llvm.assume")),
        declare("llvm.trap", &[], VOID, Some("llvm.trap")),
        declare("llvm.ctpop.i32", &[ty(32)], ty(32), Some("llvm.ctpop.i32")),
        declare("llvm.smin.i7", &[ty(7), ty(7)], ty(7), Some("llvm.smin.i7")),
        declare(
            "llvm.scmp.i32.i32",
            &[ty(32), ty(32)],
            ty(32),
            Some("llvm.scmp.i32.i32"),
        ),
        declare(
            "llvm.ucmp.i32.i32",
            &[ty(32), ty(32)],
            ty(32),
            Some("llvm.ucmp.i32.i32"),
        ),
        declare(
            "llvm.usub.sat.i32",
            &[ty(32), ty(32)],
            ty(32),
            Some("llvm.usub.sat.i32"),
        ),
    ])
}

/// Every admitted module the tests build, by name.
fn corpus() -> Vec<(&'static str, NativeModule)> {
    let mut out: Vec<(&'static str, NativeModule)> = vec![
        ("select", select_module()),
        ("loops", loop_module()),
        ("traps", trap_module()),
        ("calls", call_module()),
        ("retained", retained_module()),
        (
            "switches",
            module_with(vec![
                switch_function("switch1", 1, &[]),
                switch_function("switch33", 33, &[]),
            ]),
        ),
    ];
    for w in [1u16, 7, 13, 32, 33, 64] {
        out.push((
            "binary",
            module_with(
                BINARY_KINDS
                    .iter()
                    .map(|(kind, name)| binary_function(name, *kind, w))
                    .collect(),
            ),
        ));
    }
    let mut owned = Vec::new();
    for w in [32u16, 64] {
        owned.push(define(
            &format!("abs{w}"),
            &[ty(w)],
            ty(w),
            vec![block(
                0,
                vec![
                    op(
                        10,
                        ty(w),
                        Operation::IntegerAbs {
                            value: v(1),
                            int_min_is_poison: true,
                        },
                    ),
                    op(
                        11,
                        ty(w),
                        Operation::IntegerCountLeadingZeros {
                            value: v(10),
                            zero_is_poison: true,
                        },
                    ),
                    op(
                        12,
                        ty(w),
                        Operation::IntegerPopulationCount { value: v(11) },
                    ),
                    op(
                        13,
                        ty(w),
                        Operation::IntegerMinMax {
                            kind: IntegerMinMaxKind::Smax,
                            lhs: v(12),
                            rhs: v(1),
                        },
                    ),
                    op(14, ty(w * 2 / 2), cast(CastOp::Bitcast, v(13))),
                ],
                ret(v(14)),
            )],
        ));
    }
    out.push(("owned", module_with(owned)));
    let mut signext = define(
        "narrow_return",
        &[ty(8)],
        ty(8),
        vec![block(
            0,
            vec![op(10, ty(8), bin(BinaryOp::Add, v(1), k(8, 1)))],
            ret(v(10)),
        )],
    );
    signext.signature.result_attributes = vec!["signext".into()];
    out.push(("signext", module_with(vec![signext])));
    // Requested code alignment: 32 is kept, 8 stays at the backend floor.
    let mut aligned = binary_function("aligned32", BinaryOp::Add, 32);
    aligned.alignment = 32;
    let mut small = binary_function("aligned8", BinaryOp::Add, 32);
    small.alignment = 8;
    // A width mask after a phi: its guard position shifts past the phi.
    let after_phi = internal(define(
        "after_phi",
        &[ty(13)],
        ty(13),
        vec![
            block(0, vec![], jump(1)),
            block(
                1,
                vec![
                    op(10, ty(13), phi(&[(0, v(1))])),
                    op(11, ty(13), bin(BinaryOp::Add, v(10), k(13, 1))),
                ],
                ret(v(11)),
            ),
        ],
    ));
    out.push(("layout", module_with(vec![aligned, small, after_phi])));
    out.push(("noalias", noalias_module()));
    out
}

#[test]
fn every_rule_lowers_reads_back_and_emits_on_three_backends() {
    let mut used: BTreeSet<&'static str> = BTreeSet::new();
    for (name, module) in corpus() {
        let lowered = lowered(&module, Target::X86_64UnknownNone);
        used.extend(lowered.rule_counts.keys().copied());
        // The returned programs are the published bytes read back.
        let (hir, mir) = MirDocument::read(&lowered.document).unwrap();
        assert_eq!(
            MirDocument::from_programs(&hir, &mir).to_json().unwrap(),
            lowered.document,
            "{name}"
        );
        assert_eq!(
            MirDocument::from_programs(&lowered.hir, &lowered.mir)
                .to_json()
                .unwrap(),
            lowered.document,
            "{name}"
        );
        // One document, every backend: catches per-backend type-check drift.
        codegen::emit_assembly(&hir, &mir).unwrap_or_else(|error| panic!("{name} x86-64: {error}"));
        codegen_aarch64::emit_assembly(&hir, &mir)
            .unwrap_or_else(|error| panic!("{name} AArch64: {error}"));
        codegen_riscv64::emit_assembly(&hir, &mir)
            .unwrap_or_else(|error| panic!("{name} RV64: {error}"));
    }
    let all: BTreeSet<&'static str> = ledger::RULES.iter().map(|rule| rule.id).collect();
    assert_eq!(used, all, "every ledger rule is exercised by the corpus");
}

#[test]
fn lowering_is_byte_deterministic() {
    for (name, module) in corpus() {
        let first = lowered(&module, Target::X86_64UnknownNone);
        let again = lowered(&module.clone(), Target::X86_64UnknownNone);
        assert_eq!(first.document, again.document, "{name}");
        assert_eq!(first.sites, again.sites, "{name}");
        assert_eq!(first.rule_counts, again.rule_counts, "{name}");
        // A JSON round trip of the input does not change the output either.
        let bytes = module.to_json().unwrap();
        let reparsed = NativeModule::from_json(&bytes).unwrap();
        assert_eq!(
            lowered(&reparsed, Target::X86_64UnknownNone).document,
            first.document,
            "{name}"
        );
    }
}

#[test]
fn retained_declarations_and_call_constraints_are_recorded_without_code() {
    let lowered = lowered(&retained_module(), Target::X86_64UnknownNone);
    assert_eq!(
        lowered.retained_without_code,
        [
            "llvm.assume",
            "llvm.trap",
            "llvm.ctpop.i32",
            "llvm.smin.i7",
            "llvm.scmp.i32.i32",
            "llvm.ucmp.i32.i32",
            "llvm.usub.sat.i32"
        ]
    );
    assert_eq!(lowered.dropped_call_target_constraints, 1);
    // Only the two definitions become MIR functions.
    assert_eq!(lowered.hir.functions.len(), 2);
    assert_eq!(lowered.mir.functions.len(), 2);
}

#[test]
fn source_abi_witnesses_are_copied_into_the_symbol_records() {
    let witness = SourceAbiWitness {
        target_cpu: Some("x86-64".into()),
        target_features: Some("+cx8,+sse2".into()),
    };
    let mut witnessed = binary_function("witnessed", BinaryOp::Add, 32);
    witnessed.source_abi = Some(witness.clone());
    let module = module_with(vec![witnessed, binary_function("plain", BinaryOp::Add, 32)]);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    let recorded: Vec<(&str, Option<&SourceAbiWitness>)> = lowered
        .symbols
        .iter()
        .map(|record| (record.native_name.as_str(), record.source_abi.as_ref()))
        .collect();
    assert_eq!(recorded, [("witnessed", Some(&witness)), ("plain", None)]);
}

#[test]
fn route_admission_implies_interpreter_and_default_emitter_admission() {
    for (name, module) in corpus() {
        for (target, triple) in TRIPLES {
            let mut module = module.clone();
            module.target.triple = triple.into();
            assert!(audit(&module, target).is_empty(), "{name} {triple}");
            // The interpreter reaches the entry lookup only after its
            // whole-module preflight admits the module.
            let error = native_interpret::evaluate(&module, "<no-such-entry>", &[]).unwrap_err();
            assert!(
                error.message.contains("unknown entry function"),
                "{name}: {}",
                error.message
            );
            native_codegen::emit(&module, target)
                .unwrap_or_else(|error| panic!("{name} {triple}: {}", error.message));
        }
        // An RV64 module with the explicit lp64d frontend ABI.
        let mut module = module.clone();
        module.target.triple = TRIPLES[2].1.into();
        module.target.abi = Some("lp64d".into());
        assert!(
            audit(&module, Target::Riscv64UnknownNone).is_empty(),
            "{name} lp64d"
        );
        native_codegen::emit(&module, Target::Riscv64UnknownNone)
            .unwrap_or_else(|error| panic!("{name} lp64d: {}", error.message));
        lower(&module, Target::Riscv64UnknownNone).unwrap();
    }
}

#[test]
fn target_mismatch_matches_the_default_emitter_on_every_pair() {
    let module = module_with(vec![binary_function("f", BinaryOp::Add, 32)]);
    for (module_target, triple) in TRIPLES {
        let mut module = module.clone();
        module.target.triple = triple.into();
        for (target, _) in TRIPLES {
            let refusals = audit(&module, target);
            let mismatch = refusals
                .iter()
                .find(|refusal| refusal.code == "target-mismatch");
            if module_target == target {
                assert!(refusals.is_empty(), "{triple} on {target:?}: {refusals:?}");
                assert!(native_codegen::emit(&module, target).is_ok());
            } else {
                let expected = native_codegen::emit(&module, target).unwrap_err().message;
                assert_eq!(
                    mismatch.map(|refusal| refusal.detail.as_str()),
                    Some(expected.as_str())
                );
                assert!(matches!(
                    lower(&module, target),
                    Err(LowerError::Refused(_))
                ));
            }
        }
    }
}

fn guard_branch_positions(mir: &MirProgram) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (function, body) in mir.functions.iter().enumerate() {
        for (index, block) in body.blocks.iter().enumerate() {
            if let MirTerm::Branch { then_block, .. } = block.terminator {
                let trap = &body.blocks[then_block];
                if trap.instructions.is_empty() && matches!(trap.terminator, MirTerm::Unreachable) {
                    out.push((function, index));
                }
            }
        }
    }
    out
}

#[test]
fn division_guard_check_accepts_lowered_modules_and_rejects_mutants() {
    let mut module = module_with(
        BINARY_KINDS
            .iter()
            .map(|(kind, name)| binary_function(name, *kind, 13))
            .collect(),
    );
    for (kind, name) in [(BinaryOp::SDiv, "sdiv64"), (BinaryOp::SRem, "srem64")] {
        add(&mut module, binary_function(name, kind, 64));
    }
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    assert_eq!(check_division_guards(&lowered.hir, &lowered.mir), Ok(6));
    let mut narrow_dividends = 0;
    let guards = guard_branch_positions(&lowered.mir);
    assert_eq!(guards.len(), 6);
    // MZ: one guard branch replaced by a jump to its continuation.
    for (function, index) in &guards {
        let mut mir = lowered.mir.clone();
        let block = &mut mir.functions[*function].blocks[*index];
        let MirTerm::Branch { else_block, .. } = block.terminator else {
            unreachable!()
        };
        block.terminator = MirTerm::Jump(else_block);
        let error = check_division_guards(&lowered.hir, &mir).unwrap_err();
        assert!(error.contains("does not end with a branch"), "{error}");
    }
    // The 64-bit MIN / -1 correction removed: the divisor is cast directly.
    let mut mir = lowered.mir.clone();
    let mut mutated = 0;
    for body in &mut mir.functions {
        let corrections: BTreeMap<usize, usize> = body
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter_map(|instruction| match instruction {
                MirInstruction::Binary {
                    dst,
                    op: MirOp::Add,
                    lhs,
                    rhs,
                } if body.values[*rhs] == body.values[*lhs] => Some((*dst, *lhs)),
                _ => None,
            })
            .collect();
        for block in &mut body.blocks {
            for instruction in &mut block.instructions {
                if let MirInstruction::Cast { value, .. } = instruction {
                    if let Some(original) = corrections.get(value) {
                        *value = *original;
                        mutated += 1;
                    }
                }
            }
        }
    }
    assert!(mutated > 0);
    assert!(check_division_guards(&lowered.hir, &mir).is_err());
    // An identity sign view: the narrow signed divisor cast from g itself.
    let mut mir = lowered.mir.clone();
    let mut mutated = 0;
    for body in &mut mir.functions {
        let views: BTreeMap<usize, usize> = body
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter_map(|instruction| match instruction {
                MirInstruction::Binary {
                    dst,
                    op: MirOp::BitXor,
                    lhs,
                    ..
                } => Some((*dst, *lhs)),
                _ => None,
            })
            .collect();
        let subs: BTreeMap<usize, usize> = body
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter_map(|instruction| match instruction {
                MirInstruction::Binary {
                    dst,
                    op: MirOp::Sub,
                    lhs,
                    ..
                } => views.get(lhs).map(|source| (*dst, *source)),
                _ => None,
            })
            .collect();
        for block in &mut body.blocks {
            for instruction in &mut block.instructions {
                if let MirInstruction::Cast { value, .. } = instruction {
                    if let Some(source) = subs.get(value) {
                        *value = *source;
                        mutated += 1;
                    }
                }
            }
        }
    }
    assert!(mutated > 0);
    assert!(check_division_guards(&lowered.hir, &mir).is_err());
    // The narrow signed dividend cast from a itself, its sign view skipped.
    for (function, body) in lowered.mir.functions.iter().enumerate() {
        let dividends: BTreeSet<usize> = body
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter_map(|instruction| match instruction {
                MirInstruction::Binary {
                    op: MirOp::Div | MirOp::Rem,
                    lhs,
                    ..
                } => Some(*lhs),
                _ => None,
            })
            .collect();
        let views: BTreeMap<usize, usize> = body
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter_map(|instruction| match instruction {
                MirInstruction::Binary {
                    dst,
                    op: MirOp::BitXor,
                    lhs,
                    ..
                } => Some((*dst, *lhs)),
                _ => None,
            })
            .collect();
        let subs: BTreeMap<usize, usize> = body
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter_map(|instruction| match instruction {
                MirInstruction::Binary {
                    dst,
                    op: MirOp::Sub,
                    lhs,
                    ..
                } => views.get(lhs).map(|source| (*dst, *source)),
                _ => None,
            })
            .collect();
        let mut mir = lowered.mir.clone();
        let mut mutated = 0;
        for block in &mut mir.functions[function].blocks {
            for instruction in &mut block.instructions {
                if let MirInstruction::Cast { dst, value, .. } = instruction {
                    if dividends.contains(dst) {
                        if let Some(source) = subs.get(value) {
                            *value = *source;
                            mutated += 1;
                        }
                    }
                }
            }
        }
        if mutated > 0 {
            narrow_dividends += 1;
            let error = check_division_guards(&lowered.hir, &mir).unwrap_err();
            assert!(error.contains("does not derive"), "{error}");
        }
    }
    // sdiv13 and srem13; the 64-bit dividend has no sign view.
    assert_eq!(narrow_dividends, 2);
}

#[test]
fn every_native_instruction_and_terminator_has_exactly_one_site_and_guards_point_at_their_instruction(
) {
    for (name, module) in corpus() {
        let lowered = lowered(&module, Target::X86_64UnknownNone);
        let mut expected: BTreeSet<(String, usize, SiteAnchor)> = BTreeSet::new();
        for function in module
            .functions
            .iter()
            .filter(|function| function.entry.is_some())
        {
            for (index, _) in function.params.iter().enumerate() {
                expected.insert((
                    function.name.clone(),
                    function.entry.unwrap(),
                    SiteAnchor::Parameter(index),
                ));
            }
            for block in &function.blocks {
                for index in 0..block.instructions.len() {
                    expected.insert((
                        function.name.clone(),
                        block.id,
                        SiteAnchor::Instruction(index),
                    ));
                }
                expected.insert((function.name.clone(), block.id, SiteAnchor::Terminator));
            }
        }
        let mut seen = BTreeSet::new();
        for site in &lowered.sites {
            assert!(
                seen.insert((site.native_function.clone(), site.native_block, site.anchor)),
                "{name}: duplicate site {site:?}"
            );
            let body = &lowered.mir.functions[site.function];
            if let Some(index) = site.mir_instruction {
                assert!(
                    index < body.blocks[site.mir_block].instructions.len(),
                    "{name}: {site:?}"
                );
            }
            for guard in &site.guards {
                let instruction =
                    &body.blocks[guard.mir_block].instructions[guard.mir_instruction.unwrap()];
                let guarded = guard.guarded_value.unwrap();
                let lhs = match instruction {
                    MirInstruction::Binary { lhs, .. } => *lhs,
                    other => panic!("{name}: guard {guard:?} names {other:?}"),
                };
                assert_eq!(lhs, guarded, "{name}: {guard:?} {instruction:?}");
                let op = match instruction {
                    MirInstruction::Binary { op, .. } => *op,
                    _ => unreachable!(),
                };
                let expected_ops: &[MirOp] = match guard.kind {
                    "zero_divisor" => &[MirOp::Eq],
                    "signed_overflow" => &[MirOp::Add],
                    "count_mask" => &[MirOp::BitAnd, MirOp::Less],
                    "width_mask" | "entry_mask" | "i1_mask" => &[MirOp::BitAnd],
                    "sign_view" | "return_extension" => &[MirOp::BitXor],
                    other => panic!("unknown guard kind {other}"),
                };
                assert!(expected_ops.contains(&op), "{name}: {guard:?} {op:?}");
                if guard.kind == "zero_divisor" {
                    let MirTerm::Branch { then_block, .. } =
                        body.blocks[guard.mir_block].terminator
                    else {
                        panic!("{name}: zero guard block does not branch");
                    };
                    assert_eq!(
                        Some(then_block),
                        body.blocks.iter().position(|block| {
                            block.instructions.is_empty()
                                && matches!(block.terminator, MirTerm::Unreachable)
                        })
                    );
                }
            }
        }
        assert_eq!(seen, expected, "{name}");
        let zero_guards = lowered
            .sites
            .iter()
            .flat_map(|site| &site.guards)
            .filter(|guard| guard.kind == "zero_divisor")
            .count();
        assert_eq!(zero_guards, lowered.guarded_divisions, "{name}");
    }
}

#[test]
fn recipes_emit_the_declared_instruction_sequences() {
    let module = module_with(vec![
        binary_function("add13", BinaryOp::Add, 13),
        binary_function("sdiv64", BinaryOp::SDiv, 64),
        internal(define(
            "trunc1",
            &[ty(8)],
            ty(1),
            vec![block(
                0,
                vec![op(10, ty(1), cast(CastOp::Trunc, v(1)))],
                ret(v(10)),
            )],
        )),
        internal(define(
            "zext64",
            &[ty(32)],
            ty(64),
            vec![block(
                0,
                vec![op(10, ty(64), cast(CastOp::ZExt, v(1)))],
                ret(v(10)),
            )],
        )),
    ]);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    let shape = |function: usize| -> Vec<Vec<String>> {
        lowered.mir.functions[function]
            .blocks
            .iter()
            .map(|block| {
                block
                    .instructions
                    .iter()
                    .map(|instruction| match instruction {
                        MirInstruction::Const { value, .. } => format!("K{value:#x}"),
                        MirInstruction::Load { .. } => "Load".into(),
                        MirInstruction::Binary { op, .. } => format!("{op:?}"),
                        MirInstruction::Cast { from, to, .. } => format!(
                            "Cast {:?}->{:?}",
                            lowered.hir.types.types[*from], lowered.hir.types.types[*to]
                        ),
                        other => format!("{other:?}"),
                    })
                    .collect()
            })
            .collect()
    };
    // add at width 13: two entry masks, the add, one width mask.
    assert_eq!(
        shape(0),
        [vec![
            "K0x1fff", "Load", "BitAnd", "Load", "BitAnd", "Add", "BitAnd"
        ]]
    );
    // sdiv at width 64: guard, MIN / -1 correction, i64 division.
    let u = "Int { signed: false, bits: 64 }";
    let i = "Int { signed: true, bits: 64 }";
    assert_eq!(
        shape(1),
        [
            vec![
                "K0x0".to_string(),
                "K0x8000000000000000".into(),
                "K0xffffffffffffffff".into(),
                "Load".into(),
                "Load".into(),
                "Eq".into(),
            ],
            vec![],
            vec![
                "Eq".to_string(),
                format!("Cast Bool->{u}"),
                "Eq".into(),
                format!("Cast Bool->{u}"),
                "BitAnd".into(),
                "Add".into(),
                "Add".into(),
                format!("Cast {u}->{i}"),
                format!("Cast {u}->{i}"),
                "Div".into(),
                format!("Cast {i}->{u}"),
            ],
        ]
    );
    // Truncation to i1 is an AND with 1, not a bool cast.
    assert_eq!(
        shape(2),
        [vec!["K0xff", "K0x1", "Load", "BitAnd", "BitAnd"]]
    );
    // zext emits nothing beyond the parameter's entry mask.
    assert_eq!(shape(3), [vec!["K0xffffffff", "Load", "BitAnd"]]);
}

#[test]
fn a_select_on_a_phi_carried_i1_casts_at_the_use() {
    let module = module_with(vec![internal(define(
        "phi_select",
        &[ty(32), ty(32)],
        ty(32),
        vec![
            block(
                0,
                vec![op(10, ty(1), icmp(IntPredicate::Ult, v(1), v(2)))],
                jump(1),
            ),
            block(
                1,
                vec![
                    op(11, ty(1), phi(&[(0, v(10))])),
                    op(
                        12,
                        ty(32),
                        Operation::Select {
                            condition: v(11),
                            on_true: v(1),
                            on_false: v(2),
                        },
                    ),
                ],
                branch(v(11), 2, 3),
            ),
            block(2, vec![], ret(v(12))),
            block(3, vec![], ret(k(32, 9))),
        ],
    ))]);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    differential(&module, &lowered, "phi_select", &pairs(32));
    let body = &lowered.mir.functions[0];
    let head = &body.blocks[1];
    let MirInstruction::Phi { dst: carried, .. } = head.instructions[0] else {
        panic!("the head starts with the phi");
    };
    // The select condition and the branch condition are each a fresh cast of
    // the phi result, not the bool defined in block 0.
    let casts: Vec<usize> = head
        .instructions
        .iter()
        .filter_map(|instruction| match instruction {
            MirInstruction::Cast { value, to, .. }
                if *value == carried && lowered.hir.types.types[*to] == MirType::Bool =>
            {
                Some(*value)
            }
            _ => None,
        })
        .collect();
    assert_eq!(casts.len(), 1, "{:?}", head.instructions);
    let branch_cast_blocks = body
        .blocks
        .iter()
        .filter(|block| {
            block.instructions.iter().any(|instruction| {
                matches!(instruction, MirInstruction::Cast { value, to, .. }
                    if *value == carried && lowered.hir.types.types[*to] == MirType::Bool)
            })
        })
        .count();
    assert_eq!(branch_cast_blocks, 2, "one cast per use, never cached");
}

#[test]
fn register_and_keyword_names_are_refused_externally_and_renamed_internally() {
    let named = |name: &str| binary_function(name, BinaryOp::Add, 32);
    for (target, triple) in TRIPLES {
        for name in [
            "rax", "RAX", "r8d", "xmm7", "x0", "W30", "sp", "loop", "_O_x", "fn",
        ] {
            let mut module = module_with(vec![{
                let mut function = named(name);
                function.linkage = "external".into();
                function
            }]);
            module.target.triple = triple.into();
            let codes: Vec<&str> = audit(&module, target)
                .iter()
                .map(|refusal| refusal.code)
                .collect();
            let keyword = matches!(name, "loop" | "fn") || name.starts_with("_O_");
            let register = symbols::is_reserved_register_name(name, target);
            let expected: Vec<&str> = if keyword {
                vec!["symbol-name"]
            } else if register {
                vec!["symbol-register-name"]
            } else {
                vec![]
            };
            assert_eq!(codes, expected, "{name} on {triple}");
            // Internal definitions of any spelling are admitted and renamed.
            let mut module = module_with(vec![named(name)]);
            module.target.triple = triple.into();
            let lowered = lowered(&module, target);
            assert_eq!(lowered.symbols[0].link_symbol, "_O_native_ir_local__f0");
        }
    }
    assert!(symbols::is_reserved_register_name(
        "rax",
        Target::X86_64UnknownNone
    ));
    assert!(symbols::is_reserved_register_name(
        "R31",
        Target::X86_64UnknownNone
    ));
    assert!(!symbols::is_reserved_register_name(
        "r32",
        Target::X86_64UnknownNone
    ));
    assert!(!symbols::is_reserved_register_name(
        "r08",
        Target::X86_64UnknownNone
    ));
    assert!(symbols::is_reserved_register_name(
        "x31",
        Target::Aarch64UnknownNone
    ));
    assert!(!symbols::is_reserved_register_name(
        "rax",
        Target::Aarch64UnknownNone
    ));
    assert!(!symbols::is_reserved_register_name(
        "x0",
        Target::Riscv64UnknownNone
    ));
    // A dotted internal name never reaches the assembler.
    let mut dotted = named("a.b");
    dotted.linkage = "private".into();
    let lowered = lowered(&module_with(vec![dotted]), Target::X86_64UnknownNone);
    assert_eq!(
        lowered.hir.functions[0].qualified_name,
        "native_ir_local::f0"
    );
}

/// Names Clang 21.1.8 misreads on one ISA (the probe described above
/// `is_reserved_register_name`): each is refused with symbol-register-name on
/// that ISA and admitted on the others, where it assembles as a symbol.
#[test]
fn measured_assembler_names_are_refused_on_their_isa_only() {
    let x86_64 = [
        "riz", "eiz", "mmword", "xword", "ssp", "tmmcfg", "dirflag", "float", "double", "long",
        "db0", "db15", "fp0", "fp7", "RIZ", "XWord", "DB7",
    ];
    let aarch64 = [
        "vg", "vgx2", "vgx4", "fpmr", "wsp_hi", "wzr_hi", "b0_hi", "h31_hi", "s7_hi", "d12_hi",
        "q30_hi", "w0_hi", "w30_hi", "VG", "B3_HI",
    ];
    // Probed neighbours that assemble as symbols on every ISA, and ordinary names.
    let admitted = [
        "db16", "fp8", "w31_hi", "x0_hi", "b32_hi", "vgx8", "callee", "my_func",
    ];
    let codes = |name: &str, target: Target, triple: &str| -> Vec<&'static str> {
        let mut function = binary_function(name, BinaryOp::Add, 32);
        function.linkage = "external".into();
        let mut module = module_with(vec![function]);
        module.target.triple = triple.into();
        audit(&module, target)
            .iter()
            .map(|refusal| refusal.code)
            .collect()
    };
    // Every member of the added numbered families.
    let mut x86_64 = x86_64.map(String::from).to_vec();
    x86_64.extend((0..=15).map(|n| format!("db{n}")));
    x86_64.extend((0..=7).map(|n| format!("fp{n}")));
    let mut aarch64 = aarch64.map(String::from).to_vec();
    for prefix in ["b", "h", "s", "d", "q"] {
        aarch64.extend((0..=31).map(|n| format!("{prefix}{n}_hi")));
    }
    aarch64.extend((0..=30).map(|n| format!("w{n}_hi")));
    for (target, triple) in TRIPLES {
        for name in &x86_64 {
            let expected = if target == Target::X86_64UnknownNone {
                vec!["symbol-register-name"]
            } else {
                vec![]
            };
            assert_eq!(codes(name, target, triple), expected, "{name} on {triple}");
        }
        for name in &aarch64 {
            let expected = if target == Target::Aarch64UnknownNone {
                vec!["symbol-register-name"]
            } else {
                vec![]
            };
            assert_eq!(codes(name, target, triple), expected, "{name} on {triple}");
        }
        for name in admitted {
            assert!(codes(name, target, triple).is_empty(), "{name} on {triple}");
            assert!(!symbols::is_reserved_register_name(name, target));
        }
    }
    // The detail names the ISA.
    let mut function = binary_function("riz", BinaryOp::Add, 32);
    function.linkage = "external".into();
    let mut module = module_with(vec![function]);
    module.target.triple = TRIPLES[0].1.into();
    let refusals = audit(&module, Target::X86_64UnknownNone);
    assert_eq!(refusals.len(), 1);
    assert!(
        refusals[0].detail.contains("`riz`"),
        "{}",
        refusals[0].detail
    );
}

/// The retained measurement (`measured_names` says how it was made): every
/// name that failed on an ISA is refused there, with symbol-register-name, or
/// with symbol-name for the one name the linker defines.
#[test]
fn every_measured_failing_name_is_refused_on_its_isa() {
    use super::super::assembly::Isa as _;
    use super::super::{assembly_aarch64::Aarch64, assembly_x86_64::X86_64};
    use super::measured_names as measured;
    let code = |name: &str, target: Target, triple: &str| -> Vec<&'static str> {
        let mut function = binary_function(name, BinaryOp::Add, 32);
        function.linkage = "external".into();
        let mut module = module_with(vec![function]);
        module.target.triple = triple.into();
        audit(&module, target)
            .iter()
            .map(|refusal| refusal.code)
            .collect()
    };
    let [x86_64, aarch64, riscv64] = TRIPLES;
    let lists = [
        (
            x86_64,
            measured::X86_64_DOES_NOT_ASSEMBLE,
            "symbol-register-name",
            965,
        ),
        (
            x86_64,
            measured::X86_64_NO_RELOCATION,
            "symbol-register-name",
            48,
        ),
        (x86_64, measured::X86_64_NOT_A_CALL, "symbol-name", 1),
        (
            aarch64,
            measured::AARCH64_DOES_NOT_ASSEMBLE,
            "symbol-register-name",
            944,
        ),
        // What the linker refuses, it refuses on every ISA.
        (x86_64, measured::LINKER_REFUSES, "symbol-name", 1),
        (aarch64, measured::LINKER_REFUSES, "symbol-name", 1),
        (riscv64, measured::LINKER_REFUSES, "symbol-name", 1),
    ];
    for ((target, triple), names, expected, count) in lists {
        let names: Vec<&str> = names.split_whitespace().collect();
        assert_eq!(names.len(), count, "{expected} on {triple}");
        let distinct: BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(distinct.len(), count, "a name is listed twice for {triple}");
        for name in names {
            assert_eq!(code(name, target, triple), [expected], "{name} on {triple}");
        }
    }
    // The MIR backends put them in quotes, which makes them symbols.
    for name in [
        measured::X86_64_DOES_NOT_ASSEMBLE,
        measured::X86_64_NO_RELOCATION,
    ]
    .iter()
    .flat_map(|names| names.split_whitespace())
    {
        assert!(X86_64::is_reserved(name), "{name}");
    }
    for name in measured::AARCH64_DOES_NOT_ASSEMBLE.split_whitespace() {
        assert!(Aarch64::is_reserved(name), "{name}");
    }
    // The linker was tried with the name it refuses and with 92 others.
    let tried: BTreeSet<&str> = measured::LINKER_TRIED.split_whitespace().collect();
    assert_eq!(tried.len(), 93);
    assert!(measured::LINKER_REFUSES
        .split_whitespace()
        .all(|name| tried.contains(name)));
    assert_eq!(measured::CANDIDATES, 487_051);
    assert!(measured::ASSEMBLER.contains("clang version 21.1.8"));
    assert!(measured::LINKER.contains("LLD 21.1.8"));
}

/// `_GLOBAL_OFFSET_TABLE_` is refused as an external name on every ISA, in
/// that spelling only. On x86-64 a call to it assembles with a relocation
/// that is not a call; on every ISA the pinned linker defines the name
/// itself and refuses a second definition.
#[test]
fn the_name_the_linker_defines_is_refused_on_every_isa() {
    for (target, triple) in TRIPLES {
        let refusals = |name: &str| {
            let mut function = binary_function(name, BinaryOp::Add, 32);
            function.linkage = "external".into();
            let mut module = module_with(vec![function]);
            module.target.triple = triple.into();
            audit(&module, target)
        };
        let refused = refusals("_GLOBAL_OFFSET_TABLE_");
        assert_eq!(refused.len(), 1, "{triple}");
        assert_eq!(refused[0].code, "symbol-name");
        assert_eq!(
            refused[0].detail,
            "external name `_GLOBAL_OFFSET_TABLE_` is a symbol the linker defines"
        );
        // Measured neighbours: each assembles with a call relocation.
        for name in [
            "_global_offset_table_",
            "_GLOBAL_OFFSET_TABLE",
            "GLOBAL_OFFSET_TABLE_",
            "__GLOBAL_OFFSET_TABLE_",
        ] {
            assert!(refusals(name).is_empty(), "{name} on {triple}");
        }
    }
}

#[test]
fn the_ledger_hash_is_pinned() {
    assert_eq!(ledger::RULES.len(), 20);
    assert_eq!(ledger::DIFFERENCES.len(), 6);
    let ids: BTreeSet<&str> = ledger::RULES.iter().map(|rule| rule.id).collect();
    assert_eq!(ids.len(), ledger::RULES.len());
    assert_eq!(ledger::ledger_json(), ledger::ledger_json());
    assert_eq!(ledger::ledger_sha256(), PINNED_LEDGER_SHA256);
}

const PINNED_LEDGER_SHA256: &str =
    "a76eabc76b4eb30ec016702e2cf0fb0cdb34b0d601d682b0a291a345819252f0";

#[test]
fn the_lowering_is_outside_the_generated_runtime_sources() {
    for text in [
        include_str!("../native_core.rs"),
        include_str!("../../api/aot_source.rs"),
    ] {
        assert!(!text.contains("native_mir_lower"));
        assert!(!text.contains("native_mir_route"));
    }
    for (path, text) in crate::api::aot_source::RUNTIME_OCORE_NATIVE_SOURCES {
        for name in ["native_mir_lower", "native_mir_route"] {
            assert!(!text.contains(name), "{path}");
            assert!(!path.contains(name), "{path}");
        }
    }
}

// ----- admission audit --------------------------------------------------------

fn admitted_function() -> Function {
    binary_function("ok", BinaryOp::Add, 32)
}

fn with_function(function: Function) -> NativeModule {
    module_with(vec![admitted_function(), function])
}

/// `ok` with one more instruction in a block of its own.
fn with_instruction(instruction: Instruction) -> NativeModule {
    let mut function = admitted_function();
    function.blocks = vec![block(0, vec![instruction], ret(v(1)))];
    module_with(vec![function])
}

fn with_types(mut module: NativeModule, types: &[Type]) -> NativeModule {
    module.types.extend_from_slice(types);
    module
}

/// One module per refusal code that a verified module can carry, with the
/// exact codes it must yield.
fn refusal_cases() -> Vec<(&'static str, NativeModule, Vec<&'static str>)> {
    let vector = 68;
    let pair = 69;
    let overflow = 70;
    let extra = [
        Type::Vector {
            element: ty(32),
            len: 2,
        },
        Type::Struct {
            fields: vec![ty(64), ty(64)],
            packed: false,
        },
        Type::Struct {
            fields: vec![ty(32), ty(1)],
            packed: false,
        },
    ];
    let mut cases: Vec<(&'static str, NativeModule, Vec<&'static str>)> = Vec::new();
    let mut module = base();
    add(&mut module, admitted_function());
    module.provenance.source_function_count = 7;
    cases.push(("module-verification", module, vec!["module-verification"]));
    let mut module = module_with(vec![admitted_function()]);
    module.target.triple = TRIPLES[1].1.into();
    cases.push(("target-mismatch", module, vec!["target-mismatch"]));
    let mut module = module_with(vec![admitted_function()]);
    module.target.abi = Some("lp64".into());
    cases.push((
        "unsupported-frontend-abi",
        module,
        vec!["unsupported-frontend-abi"],
    ));
    let mut module = module_with(vec![admitted_function()]);
    module.target.triple = "x86_64-apple-darwin".into();
    cases.push(("non-elf-profile", module, vec!["non-elf-profile"]));
    let mut module = module_with(vec![admitted_function()]);
    module.target.strict_fp_profile = Some(StrictFpProfile::IntegerOnlyV1);
    cases.push(("realization-profile", module, vec!["realization-profile"]));
    let mut module = module_with(vec![admitted_function()]);
    module.globals.push(Global {
        name: "counter".into(),
        ty: ty(32),
        linkage: "external".into(),
        visibility: Visibility::Default,
        comdat: None,
        alignment: 4,
        constant: false,
        thread_local: false,
        tls_model: None,
        declaration_section: None,
        initializer: None,
    });
    module.provenance.source_global_count = 1;
    cases.push(("global", module, vec!["global"]));
    let mut module = with_types(module_with(vec![admitted_function()]), &extra);
    module.types.push(Type::Function {
        signature: sig(&[ty(32), ty(32)], ty(32)),
    });
    module.aliases.push(Alias {
        name: "ok_alias".into(),
        ty: 71,
        aliasee: "ok".into(),
        linkage: "external".into(),
        visibility: Visibility::Default,
    });
    module.provenance.source_alias_count = 1;
    cases.push(("alias", module, vec!["alias"]));
    let mut function = admitted_function();
    function.comdat = Some("ok".into());
    let mut module = module_with(vec![function]);
    module.comdats.push(Comdat {
        name: "ok".into(),
        selection: ComdatSelection::Any,
    });
    module.provenance.referenced_comdat_count = 1;
    cases.push(("comdat", module, vec!["comdat", "comdat"]));
    cases.push((
        "external-declaration",
        module_with(vec![
            admitted_function(),
            declare("puts", &[ty(32)], ty(32), None),
        ]),
        vec!["external-declaration"],
    ));
    cases.push((
        "intrinsic-declaration",
        module_with(vec![
            admitted_function(),
            declare(
                "llvm.usub.sat.i128",
                &[I128, I128],
                I128,
                Some("llvm.usub.sat.i128"),
            ),
        ]),
        vec!["intrinsic-declaration"],
    ));
    let mut function = admitted_function();
    function.linkage = "weak".into();
    cases.push(("linkage", module_with(vec![function]), vec!["linkage"]));
    let mut function = admitted_function();
    function.linkage = "external".into();
    function.visibility = Visibility::Hidden;
    cases.push((
        "visibility",
        module_with(vec![function]),
        vec!["visibility"],
    ));
    let mut function = admitted_function();
    function.alignment = 8192;
    cases.push((
        "function-alignment",
        module_with(vec![function]),
        vec!["function-alignment"],
    ));
    let mut function = admitted_function();
    function.linkage = "external".into();
    function.name = "while".into();
    cases.push((
        "symbol-name",
        module_with(vec![function]),
        vec!["symbol-name"],
    ));
    let mut function = admitted_function();
    function.linkage = "external".into();
    function.name = "rsp".into();
    cases.push((
        "symbol-register-name",
        module_with(vec![function]),
        vec!["symbol-register-name"],
    ));
    let mut function = admitted_function();
    function.signature.abi = "fastcc".into();
    cases.push((
        "calling-convention",
        module_with(vec![function]),
        vec!["calling-convention"],
    ));
    cases.push((
        "integer-width",
        with_instruction(op(
            10,
            I128,
            bin(
                BinaryOp::Add,
                k(64, 1).with_ty(I128),
                k(64, 2).with_ty(I128),
            ),
        )),
        vec!["integer-width", "integer-width"],
    ));
    let mut function = define("odd", &[ty(7)], ty(7), vec![block(0, vec![], ret(v(1)))]);
    function.linkage = "external".into();
    cases.push((
        "odd-width-external-boundary",
        module_with(vec![function]),
        vec!["odd-width-external-boundary"],
    ));
    cases.push((
        "pointer-value",
        module_with(vec![internal(define(
            "pointer",
            &[PTR],
            ty(32),
            vec![block(0, vec![], ret(k(32, 0)))],
        ))]),
        vec!["pointer-value", "pointer-value"],
    ));
    cases.push((
        "float-value",
        module_with(vec![internal(define(
            "float",
            &[F64],
            ty(32),
            vec![block(0, vec![], ret(k(32, 0)))],
        ))]),
        vec!["float-value", "float-value"],
    ));
    cases.push((
        "vector-value",
        with_types(
            module_with(vec![internal(define(
                "vector",
                &[vector],
                ty(32),
                vec![block(0, vec![], ret(k(32, 0)))],
            ))]),
            &extra,
        ),
        vec!["vector-value", "vector-value"],
    ));
    cases.push((
        "memory",
        with_instruction(op(
            10,
            PTR,
            Operation::Alloca {
                size: 8,
                alignment: 8,
                source_layout: None,
            },
        )),
        vec!["memory", "pointer-value"],
    ));
    cases.push((
        "float",
        module_with(vec![internal(define(
            "float_add",
            &[F64, F64],
            F64,
            vec![block(
                0,
                vec![op(
                    10,
                    F64,
                    Operation::FloatBinary {
                        kind: FloatBinaryOp::Add,
                        lhs: v(1),
                        rhs: v(2),
                        flags: FastMathFlags::default(),
                    },
                )],
                ret(v(10)),
            )],
        ))]),
        vec![
            "float-value",
            "float-value",
            "float-value",
            "float",
            "float-value",
        ],
    ));
    cases.push((
        "pointer-cast",
        module_with(vec![internal(define(
            "to_int",
            &[PTR],
            ty(64),
            vec![block(
                0,
                vec![op(10, ty(64), cast(CastOp::PtrToInt, v(1)))],
                ret(v(10)),
            )],
        ))]),
        vec!["pointer-value", "pointer-value", "pointer-cast"],
    ));
    cases.push((
        "vector",
        with_types(
            with_instruction(op(
                10,
                ty(32),
                Operation::ExtractElement {
                    vector: Operand::Aggregate {
                        ty: vector,
                        elements: vec![k(32, 7), k(32, 11)],
                    },
                    index: k(32, 0),
                },
            )),
            &extra,
        ),
        vec!["vector"],
    ));
    cases.push((
        "aggregate",
        with_types(
            with_instruction(op(
                10,
                ty(64),
                Operation::ExtractValue {
                    aggregate: Operand::AggregateZero { ty: pair },
                    indices: vec![1],
                },
            )),
            &extra,
        ),
        vec!["aggregate"],
    ));
    cases.push((
        "integer-overflow",
        with_types(
            with_instruction(op(
                10,
                overflow,
                Operation::IntegerOverflow {
                    kind: BinaryOp::Add,
                    signed: false,
                    lhs: v(1),
                    rhs: v(2),
                },
            )),
            &extra,
        ),
        vec!["aggregate-value", "integer-overflow"],
    ));
    cases.push((
        "indirect-call",
        module_with(vec![internal(define(
            "indirect",
            &[PTR],
            ty(32),
            vec![block(
                0,
                vec![op(
                    10,
                    ty(32),
                    Operation::Call {
                        control_effects: ControlEffects::default(),
                        callee: v(1),
                        signature: sig(&[], ty(32)),
                        args: vec![],
                    },
                )],
                ret(v(10)),
            )],
        ))]),
        vec!["pointer-value", "pointer-value", "indirect-call"],
    ));
    cases.push((
        "call-to-declaration",
        module_with(vec![
            declare("puts", &[ty(32)], ty(32), None),
            internal(define(
                "calls_puts",
                &[ty(32)],
                ty(32),
                vec![block(
                    0,
                    vec![op(10, ty(32), call("puts", &[ty(32)], ty(32), vec![v(1)]))],
                    ret(v(10)),
                )],
            )),
        ]),
        vec!["external-declaration", "call-to-declaration"],
    ));
    cases.push((
        "pointer-constant",
        with_instruction(op(
            10,
            ty(1),
            icmp(
                IntPredicate::Eq,
                Operand::Null { ty: PTR },
                Operand::Null { ty: PTR },
            ),
        )),
        vec!["pointer-constant"],
    ));
    cases.push((
        "float-constant",
        with_instruction(op(
            10,
            F64,
            Operation::Select {
                condition: k(1, 1),
                on_true: Operand::Float {
                    ty: F64,
                    bits: "0".into(),
                },
                on_false: Operand::Float {
                    ty: F64,
                    bits: "0".into(),
                },
            },
        )),
        vec!["float-constant", "float-value"],
    ));
    cases.push((
        "aggregate-constant",
        with_types(
            with_instruction(op(
                10,
                pair,
                Operation::Freeze {
                    value: Operand::AggregateZero { ty: pair },
                },
            )),
            &extra,
        ),
        vec!["aggregate-constant", "aggregate-value"],
    ));
    cases.push((
        "aggregate-value",
        with_types(
            module_with(vec![internal(define(
                "pair",
                &[pair],
                ty(32),
                vec![block(0, vec![], ret(k(32, 0)))],
            ))]),
            &extra,
        ),
        vec!["aggregate-value", "aggregate-value"],
    ));
    let mut module = module_with(vec![admitted_function()]);
    module.target.pointer_bits = 32;
    module.target.data_layout = "e-p:32:32-i64:64".into();
    cases.push(("data-model", module, vec!["data-model"]));
    let mut module = module_with(vec![admitted_function()]);
    module.atomic_sync_scopes = builtin_scopes();
    cases.push(("atomic-sync-scopes", module, vec!["atomic-sync-scopes"]));
    let mut setjmp = declare("setjmp", &[], ty(32), None);
    setjmp.control_effects = ControlEffects {
        returns_twice: true,
        ..ControlEffects::default()
    };
    cases.push((
        "returns-twice",
        module_with(vec![
            setjmp,
            internal(define(
                "jumper",
                &[],
                ty(32),
                vec![block(
                    0,
                    vec![op(
                        10,
                        ty(32),
                        Operation::Call {
                            control_effects: ControlEffects {
                                returns_twice: true,
                                ..ControlEffects::default()
                            },
                            callee: Operand::Symbol {
                                ty: PTR,
                                name: "setjmp".into(),
                            },
                            signature: sig(&[], ty(32)),
                            args: vec![],
                        },
                    )],
                    ret(v(10)),
                )],
            )),
        ]),
        vec![
            "external-declaration",
            "returns-twice",
            "call-to-declaration",
            "returns-twice",
        ],
    ));
    let mut function = admitted_function();
    function.signature.variadic = true;
    function.signature.param_attributes = vec![vec![], vec![]];
    cases.push(("variadic", module_with(vec![function]), vec!["variadic"]));
    let mut function = internal(define(
        "sret",
        &[PTR],
        VOID,
        vec![block(0, vec![], Terminator::Return { value: None })],
    ));
    function.signature.return_storage = Some(ReturnStorage {
        param: 0,
        ty: ty(32),
    });
    cases.push((
        "return-storage",
        module_with(vec![function]),
        vec!["pointer-value", "pointer-value", "return-storage"],
    ));
    let mut function = admitted_function();
    function.managed_method = Some(ManagedMethod {
        module: "m".into(),
        loader_namespace: "app".into(),
        class_name: "C".into(),
        method_name: "ok".into(),
        descriptor: "(II)I".into(),
        class_sha256: "0".repeat(64),
        code_sha256: "0".repeat(64),
    });
    cases.push((
        "managed-method",
        module_with(vec![function]),
        vec!["managed-method"],
    ));
    let mut function = admitted_function();
    function.exception_handling = Some(ExceptionHandling {
        model: ExceptionModel::ItaniumDwarfV1,
        personality: Operand::Symbol {
            ty: PTR,
            name: "__gxx_personality_v0".into(),
        },
    });
    cases.push((
        "exception-handling",
        module_with(vec![
            function,
            declare(
                "__gxx_personality_v0",
                &[ty(32), ty(32), ty(64), PTR, PTR],
                ty(32),
                None,
            ),
        ]),
        vec![
            "exception-handling",
            "external-declaration",
            "pointer-value",
        ],
    ));
    let mut module = module_with(vec![internal(define(
        "tls",
        &[],
        PTR,
        vec![block(
            0,
            vec![op(
                10,
                PTR,
                Operation::ThreadLocalAddress {
                    global: "slot".into(),
                },
            )],
            ret(v(10)),
        )],
    ))]);
    module.globals.push(Global {
        name: "slot".into(),
        ty: ty(32),
        linkage: "external".into(),
        visibility: Visibility::Default,
        comdat: None,
        alignment: 4,
        constant: false,
        thread_local: true,
        tls_model: Some(TlsModel::LocalExec),
        declaration_section: None,
        initializer: None,
    });
    module.provenance.source_global_count = 1;
    module.target.tls_profile = Some(TlsProfile::LinuxElfStaticNonpreemptiveV1);
    cases.push((
        "thread-local",
        module,
        vec![
            "global",
            "realization-profile",
            "pointer-value",
            "pointer-value",
            "thread-local",
        ],
    ));
    let mut module = with_instruction(effect(Operation::AtomicFence {
        ordering: AtomicOrdering::SequentiallyConsistent,
        sync_scope: 1,
    }));
    module.atomic_sync_scopes = builtin_scopes();
    cases.push(("atomic", module, vec!["atomic-sync-scopes", "atomic"]));
    let mut function = admitted_function();
    function.blocks = vec![
        block(
            0,
            vec![],
            Terminator::IndirectBranch {
                address: Operand::BlockAddress {
                    ty: PTR,
                    function: "ok".into(),
                    block: 1,
                    addend: 0,
                },
                destinations: vec![1],
            },
        ),
        block(1, vec![], ret(v(1))),
    ];
    cases.push((
        "indirect-branch",
        module_with(vec![function]),
        vec!["indirect-branch"],
    ));
    // The system call needs both platform profiles, which are themselves
    // realization profiles this route refuses.
    cases.push((
        "linux-syscall",
        syscall_module(false),
        vec![
            "realization-profile",
            "realization-profile",
            "linux-syscall",
        ],
    ));
    cases.push((
        "exception",
        exception_module(false),
        EXCEPTION_CODES.to_vec(),
    ));
    cases
}

/// What the exception module yields, in order: the thrower's declaration,
/// the exception ABI, the invoke, the landing pad's aggregate result and
/// operation, the resume, and the variadic personality declaration.
const EXCEPTION_CODES: [&str; 8] = [
    "external-declaration",
    "exception-handling",
    "exception",
    "aggregate-value",
    "exception",
    "exception",
    "external-declaration",
    "variadic",
];

/// A raw Linux system call returning i64, built like the platform verifier's
/// own tests. With `dead`, the call sits in a block no edge reaches.
fn syscall_module(dead: bool) -> NativeModule {
    use super::super::native_platform::LinuxArchitecture;
    let site_block = usize::from(dead);
    let source = serde_json::json!({
        "schema": "ocore.llvm-linux-syscall-source/v1",
        "site": {"function": "raw0", "block": site_block, "source_instruction": 0},
        "assembly": LinuxArchitecture::X86_64.assembly(),
        "constraints": LinuxArchitecture::X86_64.constraints(0).as_bytes(),
        "side_effects": true, "align_stack": false, "dialect": 0, "can_unwind": false,
        "calling_convention": 0, "tail_kind": 0,
        "signature": {"params": [ty(64)], "result": ty(64), "abi": "c", "variadic": false,
            "param_attributes": [[]], "result_attributes": []},
        "attributes": [], "srcloc": null
    });
    let operation: Operation = serde_json::from_value(serde_json::json!({
        "op": "linux_syscall",
        "number": {"kind": "int", "ty": ty(64), "bits": "102"},
        "arguments": [],
        "source": source
    }))
    .unwrap();
    let call = op(10, ty(64), operation);
    let blocks = if dead {
        vec![
            block(0, vec![], ret(k(64, 0))),
            block(1, vec![call], ret(v(10))),
        ]
    } else {
        vec![block(0, vec![call], ret(v(10)))]
    };
    let mut module = base_for("x86_64-unknown-linux-musl");
    module.target.linux_syscall_profile = Some(LinuxSyscallProfile::LinuxUserRawV1);
    module.target.strict_fp_profile = Some(StrictFpProfile::IntegerLinuxSyscallV1);
    add(&mut module, define("raw0", &[], ty(64), blocks));
    module
}

/// An invoke whose unwind edge reaches a cleanup landing pad that resumes,
/// with the declarations it names. With `dead`, the entry returns at once
/// and no edge reaches the invoke.
fn exception_module(dead: bool) -> NativeModule {
    let pad = 68;
    let mut module = with_types(
        base(),
        &[Type::Struct {
            fields: vec![PTR, ty(32)],
            packed: false,
        }],
    );
    let symbol = |name: &str| Operand::Symbol {
        ty: PTR,
        name: name.into(),
    };
    let invoke = block(
        7,
        vec![],
        Terminator::Invoke {
            control_effects: ControlEffects::default(),
            callee: symbol("may_throw"),
            signature: sig(&[ty(64)], ty(64)),
            args: vec![v(1)],
            result: Some(Value { id: 10, ty: ty(64) }),
            normal: 11,
            unwind: 23,
        },
    );
    let normal = block(11, vec![], ret(v(10)));
    let landing = block(
        23,
        vec![op(
            12,
            pad,
            Operation::LandingPad {
                cleanup: true,
                clauses: vec![],
            },
        )],
        Terminator::Resume { value: v(12) },
    );
    let blocks = if dead {
        vec![block(0, vec![], ret(v(1))), invoke, normal, landing]
    } else {
        vec![invoke, normal, landing]
    };
    let mut catcher = define("catch_and_resume", &[ty(64)], ty(64), blocks);
    catcher.exception_handling = Some(ExceptionHandling {
        model: ExceptionModel::ItaniumDwarfV1,
        personality: symbol("personality"),
    });
    add(&mut module, declare("may_throw", &[ty(64)], ty(64), None));
    add(&mut module, catcher);
    let mut personality = declare("personality", &[], ty(32), None);
    personality.signature.variadic = true;
    add(&mut module, personality);
    module
}

trait WithType {
    fn with_ty(self, ty: TypeId) -> Self;
}

impl WithType for Operand {
    fn with_ty(self, new: TypeId) -> Self {
        match self {
            Operand::Int { bits, .. } => Operand::Int { ty: new, bits },
            other => other,
        }
    }
}

fn builtin_scopes() -> Vec<AtomicSyncScope> {
    vec![
        AtomicSyncScope {
            id: 0,
            name: b"singlethread".to_vec(),
        },
        AtomicSyncScope {
            id: 1,
            name: vec![],
        },
    ]
}

/// Codes these tests do not construct, each with the reason. Every other
/// code has a case in `refusal_cases`. None of these can occur in a verified
/// module.
const UNCONSTRUCTED: &[(&str, &str)] = &[
    (
        "signature-attribute",
        "native_verify admits only signext and zeroext signature attributes",
    ),
    (
        "metadata-value",
        "metadata is unsized; only the noalias scope declaration has a metadata parameter, and the audit exempts it",
    ),
    (
        "opaque-value",
        "opaque structures type only external global declarations, which are refused as globals",
    ),
    (
        "internal-lowering-error",
        "no input produces it; it reports a defect after a passing audit",
    ),
];

#[test]
fn every_refusal_code_fires_with_exactly_its_codes() {
    let cases = refusal_cases();
    let mut covered: BTreeSet<&str> = UNCONSTRUCTED.iter().map(|(code, _)| *code).collect();
    for (code, module, expected) in &cases {
        if *code != "module-verification" {
            verified(module);
        }
        let target = Target::X86_64UnknownNone;
        let codes: Vec<&str> = audit(module, target)
            .iter()
            .map(|refusal| refusal.code)
            .collect();
        assert_eq!(&codes, expected, "{code}");
        assert!(codes.contains(code), "{code}");
        match lower(module, target) {
            Err(LowerError::Refused(refusals)) => {
                assert_eq!(refusals, audit(module, target), "{code}");
            }
            other => panic!("{code}: {other:?}"),
        }
        assert!(covered.insert(code), "{code} listed twice");
    }
    let all: BTreeSet<&str> = REFUSAL_CODES.iter().copied().collect();
    assert_eq!(covered, all);
    // The verifier itself keeps the unconstructed signature attribute out.
    let mut function = admitted_function();
    function.signature.param_attributes = vec![vec!["noundef".into()], vec![]];
    assert!(native_verify::verify(&module_with(vec![function])).is_err());
}

/// An AArch64 branch-protection contract needs BTI landing pads, signed
/// returns or a guarded control stack, which the MIR backend never emits: the
/// same module is admitted without the contract and refused with it.
#[test]
fn branch_protection_contract_is_a_refused_realization_profile() {
    let (target, triple) = TRIPLES[1];
    assert_eq!(target, Target::Aarch64UnknownNone);
    let mut module = base_for(triple);
    add(&mut module, admitted_function());
    verified(&module);
    assert_eq!(audit(&module, target), vec![]);
    module.aarch64_branch_protection = Some(Aarch64BranchProtection {
        branch_target_enforcement: Some(2),
        functions: vec![Aarch64FunctionProtection {
            function: "ok".into(),
            attributes: Aarch64ProtectionAttributes {
                branch_target_enforcement: true,
                ..Default::default()
            },
        }],
        ..Default::default()
    });
    verified(&module);
    let refusals = audit(&module, target);
    let codes: Vec<&str> = refusals.iter().map(|refusal| refusal.code).collect();
    assert_eq!(codes, vec!["realization-profile"]);
    assert!(refusals[0].detail.contains("aarch64_branch_protection"));
    match lower(&module, target) {
        Err(LowerError::Refused(lowered)) => assert_eq!(lowered, refusals),
        other => panic!("{other:?}"),
    }
}

#[test]
fn x86_cet_requires_a_native_realization() {
    let mut module = base();
    module.types.truncate(PTR + 1);
    add(
        &mut module,
        define("ok", &[], ty(32), vec![block(0, vec![], ret(k(32, 0)))]),
    );
    verified(&module);
    assert!(audit(&module, TRIPLES[0].0).is_empty());
    module.x86_branch_protection = Some(X86BranchProtection {
        cf_protection_branch: 1,
        cf_protection_return: 1,
    });
    verified(&module);
    let refusals = audit(&module, TRIPLES[0].0);
    assert_eq!(refusals.len(), 1);
    assert!(refusals[0].detail.contains("x86_branch_protection"));
    assert!(matches!(
        lower(&module, TRIPLES[0].0),
        Err(LowerError::Refused(_))
    ));
    assert!(native_interpret::evaluate(&module, "ok", &[]).is_err());
}

/// A module symbol program gives the object an alias and hides its target;
/// the MIR document can name neither, so each statement is refused under the
/// code of the construct it creates.
#[test]
fn module_symbol_program_is_refused_as_alias_and_visibility() {
    use sha2::Digest;
    let raw = "provider_alias = provider\n.hidden provider\n";
    for (target, triple) in TRIPLES {
        let mut module = base_for(triple);
        add(&mut module, admitted_function());
        verified(&module);
        assert_eq!(audit(&module, target), vec![], "{triple}");
        module.elf_module_symbols = Some(ElfModuleSymbolProgram {
            profile: ElfModuleSymbolProfile::UndefinedSymbolsV1,
            raw_assembly: raw.into(),
            raw_sha256: hex::encode(sha2::Sha256::digest(raw.as_bytes())),
            statements: super::super::native_module_symbols::parse(raw).unwrap(),
        });
        verified(&module);
        let refusals = audit(&module, target);
        let found: Vec<(&str, &str)> = refusals
            .iter()
            .map(|refusal| (refusal.code, refusal.detail.as_str()))
            .collect();
        assert_eq!(
            found,
            vec![
                (
                    "alias",
                    "module symbol `provider_alias` assigned to `provider`"
                ),
                ("visibility", "module symbol `provider` is hidden"),
            ],
            "{triple}"
        );
        match lower(&module, target) {
            Err(LowerError::Refused(lowered)) => assert_eq!(lowered, refusals, "{triple}"),
            other => panic!("{triple}: {other:?}"),
        }
    }
}

/// Refused constructs only in a dead block, and only in an unused function.
#[test]
fn refusals_ignore_reachability_and_use() {
    let constructs: Vec<(&str, Instruction)> = vec![
        (
            "memory",
            op(
                90,
                PTR,
                Operation::Alloca {
                    size: 8,
                    alignment: 8,
                    source_layout: None,
                },
            ),
        ),
        (
            "float",
            op(
                90,
                ty(1),
                Operation::FCmp {
                    predicate: FloatPredicate::Oeq,
                    lhs: Operand::Float {
                        ty: F64,
                        bits: "0".into(),
                    },
                    rhs: Operand::Float {
                        ty: F64,
                        bits: "0".into(),
                    },
                    flags: FastMathFlags::default(),
                },
            ),
        ),
        (
            "indirect-call",
            op(
                90,
                ty(32),
                Operation::Call {
                    control_effects: ControlEffects::default(),
                    callee: Operand::Null { ty: PTR },
                    signature: sig(&[], ty(32)),
                    args: vec![],
                },
            ),
        ),
        (
            "integer-width",
            op(
                90,
                I128,
                bin(
                    BinaryOp::Add,
                    k(64, 1).with_ty(I128),
                    k(64, 1).with_ty(I128),
                ),
            ),
        ),
        (
            "pointer-value",
            op(
                90,
                PTR,
                Operation::Freeze {
                    value: Operand::Null { ty: PTR },
                },
            ),
        ),
    ];
    for (code, instruction) in constructs {
        let mut dead = admitted_function();
        dead.blocks.push(block(
            99,
            vec![instruction.clone()],
            Terminator::Unreachable,
        ));
        let unused = internal(define(
            "unused",
            &[],
            VOID,
            vec![block(
                0,
                vec![instruction],
                Terminator::Return { value: None },
            )],
        ));
        for module in [module_with(vec![dead]), with_function(unused)] {
            verified(&module);
            let refusals = audit(&module, Target::X86_64UnknownNone);
            let found = refusals.iter().find(|refusal| refusal.code == code);
            let Some(found) = found else {
                panic!("{code} not refused: {refusals:?}");
            };
            assert!(
                found.function.is_some() && found.block.is_some(),
                "{found:?}"
            );
        }
    }
    // An unused intrinsic declaration outside the admitted set.
    let module = with_function(declare(
        "llvm.fshl.i32",
        &[ty(32), ty(32), ty(32)],
        ty(32),
        Some("llvm.fshl.i32"),
    ));
    verified(&module);
    let codes: Vec<&str> = audit(&module, Target::X86_64UnknownNone)
        .iter()
        .map(|refusal| refusal.code)
        .collect();
    assert_eq!(codes, ["intrinsic-declaration"]);
}

/// A system call and the exception constructs are refused where they stand,
/// also when no edge reaches them.
#[test]
fn platform_and_exception_refusals_hold_in_dead_blocks() {
    let target = Target::X86_64UnknownNone;
    let placed = |module: &NativeModule, code: &str| -> Vec<(Option<usize>, Option<usize>)> {
        verified(module);
        match lower(module, target) {
            Err(LowerError::Refused(refusals)) => assert_eq!(refusals, audit(module, target)),
            other => panic!("{code}: {other:?}"),
        }
        audit(module, target)
            .into_iter()
            .filter(|refusal| refusal.code == code)
            .map(|refusal| (refusal.block, refusal.instruction))
            .collect()
    };
    for dead in [false, true] {
        let module = syscall_module(dead);
        let block = usize::from(dead);
        assert_eq!(placed(&module, "linux-syscall"), [(Some(block), Some(0))]);
        let module = exception_module(dead);
        let codes: Vec<&str> = audit(&module, target)
            .iter()
            .map(|refusal| refusal.code)
            .collect();
        assert_eq!(codes, EXCEPTION_CODES);
        // The invoke is block 7's terminator, after its zero instructions;
        // the landing pad is block 23's instruction 0 and the resume follows.
        assert_eq!(
            placed(&module, "exception"),
            [(Some(7), Some(0)), (Some(23), Some(0)), (Some(23), Some(1))]
        );
    }
}

/// `eh_type_id` shares the audit arm of the landing pad. Its typeinfo is a
/// null pointer here, which verifies without a personality. The whole
/// variant is refused, so its operand is not inspected separately: the
/// module yields exactly one `exception` refusal, at the instruction.
#[test]
fn an_eh_type_id_is_refused_as_exception() {
    let target = Target::X86_64UnknownNone;
    let module = with_instruction(op(
        3,
        ty(32),
        Operation::EhTypeId {
            typeinfo: Operand::Null { ty: PTR },
        },
    ));
    verified(&module);
    let refusals = audit(&module, target);
    let found: Vec<(&str, Option<usize>, Option<usize>)> = refusals
        .iter()
        .map(|refusal| (refusal.code, refusal.block, refusal.instruction))
        .collect();
    assert_eq!(found, [("exception", Some(0), Some(0))], "{refusals:?}");
    match lower(&module, target) {
        Err(LowerError::Refused(lowered)) => assert_eq!(lowered, refusals),
        other => panic!("{other:?}"),
    }
}

/// (function, block, instruction, code) of one refusal.
type RefusalKey = (Option<String>, Option<usize>, Option<usize>, &'static str);

#[test]
fn refusals_are_complete_and_sorted_by_function_block_instruction_and_code() {
    let mut first = internal(define(
        "first",
        &[ty(32)],
        ty(32),
        vec![
            block(7, vec![], jump(3)),
            block(
                3,
                vec![
                    op(10, ty(32), bin(BinaryOp::Add, v(1), k(32, 1))),
                    op(
                        11,
                        PTR,
                        Operation::Alloca {
                            size: 4,
                            alignment: 4,
                            source_layout: None,
                        },
                    ),
                ],
                ret(v(10)),
            ),
        ],
    ));
    first.signature.abi = "fastcc".into();
    let module = {
        let mut module = module_with(vec![first, declare("puts", &[ty(32)], ty(32), None)]);
        module.globals.push(Global {
            name: "g".into(),
            ty: ty(32),
            linkage: "external".into(),
            visibility: Visibility::Default,
            comdat: None,
            alignment: 4,
            constant: false,
            thread_local: false,
            tls_model: None,
            declaration_section: None,
            initializer: None,
        });
        module.provenance.source_global_count = 1;
        module
    };
    verified(&module);
    let found: Vec<RefusalKey> = audit(&module, Target::X86_64UnknownNone)
        .into_iter()
        .map(|refusal| {
            (
                refusal.function,
                refusal.block,
                refusal.instruction,
                refusal.code,
            )
        })
        .collect();
    let first = Some("first".to_string());
    assert_eq!(
        found,
        [
            (None, None, None, "global"),
            (first.clone(), None, None, "calling-convention"),
            (first.clone(), Some(3), Some(1), "memory"),
            (first, Some(3), Some(1), "pointer-value"),
            (Some("puts".to_string()), None, None, "external-declaration"),
        ]
    );
}

#[test]
fn a_phi_gets_one_input_per_mir_block_realising_each_native_edge() {
    // NativeIR itself refuses a second incoming entry for one predecessor,
    // so the first-entry rule is defensive; the edge map is what matters.
    let mut duplicate = trap_module();
    duplicate.functions[2].blocks[1].instructions[0] =
        op(10, ty(32), phi(&[(0, v(2)), (0, k(32, 1))]));
    assert!(native_verify::verify(&duplicate).is_err());
    let module = module_with(vec![switch_function("switch7", 7, &[])]);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    let body = &lowered.mir.functions[0];
    let incoming: Vec<usize> = body
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter_map(|instruction| match instruction {
            MirInstruction::Phi { incoming, .. } => Some(incoming.len()),
            _ => None,
        })
        .collect();
    // Block 5 is reached from native block 0 through the cases 0 and 3 and
    // through the default jump (three MIR blocks), and from native block 6.
    assert_eq!(incoming, [4]);
}

/// The noalias scope declaration (metadata parameter) and one marker.
fn noalias_module() -> NativeModule {
    let mut module = base();
    let metadata = module.types.len();
    module.types.push(Type::Metadata {});
    add(
        &mut module,
        define(
            "scoped",
            &[ty(32)],
            ty(32),
            vec![block(
                0,
                vec![
                    effect(Operation::NoAliasScopeDecl {
                        scope_list: 201,
                        source_instruction: 0,
                    }),
                    op(10, ty(32), bin(BinaryOp::Add, v(1), k(32, 1))),
                ],
                ret(v(10)),
            )],
        ),
    );
    let mut declaration = declare(
        NOALIAS_SCOPE_DECL,
        &[metadata],
        VOID,
        Some(NOALIAS_SCOPE_DECL),
    );
    declaration.signature.param_attributes = vec![vec![]];
    add(&mut module, declaration);
    module.noalias_metadata = NoAliasMetadata {
        domains: vec![NoAliasDomain {
            id: 100,
            storage: NoAliasNodeStorage::Distinct,
            identity: NoAliasIdentity::SelfReference {},
            description: None,
        }],
        scopes: vec![NoAliasScope {
            id: 101,
            storage: NoAliasNodeStorage::Distinct,
            identity: NoAliasIdentity::SelfReference {},
            domain: 100,
            description: None,
        }],
        lists: vec![NoAliasScopeList {
            id: 201,
            storage: NoAliasNodeStorage::Distinct,
            scopes: vec![101],
        }],
        attachments: vec![],
    };
    module
}

#[test]
fn the_noalias_scope_declaration_and_marker_emit_no_code() {
    let module = noalias_module();
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    assert_eq!(lowered.retained_without_code, [NOALIAS_SCOPE_DECL]);
    assert_eq!(lowered.rule_counts.get(ledger::ERASE_NO_CODE), Some(&1));
    let marker = lowered
        .sites
        .iter()
        .find(|site| site.construct == "no_alias_scope_decl")
        .unwrap();
    assert_eq!(marker.mir_instruction, None);
    assert_eq!(marker.rules, [ledger::ERASE_NO_CODE]);
    differential(&module, &lowered, "scoped", &singles(32));
    assert_eq!(lowered.hir.functions.len(), 1);
}

#[test]
fn requested_code_alignment_reaches_the_document() {
    let module = module_with(vec![
        {
            let mut function = binary_function("aligned32", BinaryOp::Add, 32);
            function.alignment = 32;
            function
        },
        {
            let mut function = binary_function("aligned8", BinaryOp::Add, 32);
            function.alignment = 8;
            function
        },
    ]);
    let lowered = lowered(&module, Target::X86_64UnknownNone);
    assert_eq!(lowered.hir.functions[0].attrs.align, Some(32));
    assert_eq!(lowered.hir.functions[1].attrs.align, None);
    let assembly = codegen::emit_assembly(&lowered.hir, &lowered.mir).unwrap();
    assert!(assembly.contains(".balign 32"), "{assembly}");
}

/// No generated-runtime source contains the name of a public item of the
/// route file, or a name in the driver's braced re-export of it; those
/// re-exports do not spell the module's name. This list covers the names it
/// reads and no others. The next test checks by module instead.
#[test]
fn no_generated_runtime_source_names_a_listed_route_item() {
    let route = include_str!("../driver/native_mir_route.rs");
    let route = &route[..route.find("#[cfg(test)]").unwrap()];
    let mut names: Vec<&str> = route
        .lines()
        .filter_map(|line| {
            [
                "pub fn ",
                "pub struct ",
                "pub enum ",
                "pub const ",
                "pub static ",
                "pub type ",
            ]
            .iter()
            .find_map(|prefix| line.strip_prefix(prefix))
        })
        .map(|rest| {
            let end = rest
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            &rest[..end]
        })
        .collect();
    let driver = include_str!("../driver.rs");
    let start = driver.find("pub use native_mir_route::{").unwrap();
    let reexported: Vec<&str> = driver[start..][..driver[start..].find("};").unwrap()]
        .trim_start_matches("pub use native_mir_route::{")
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    assert!(
        reexported.contains(&"compile_native_module_via_mir"),
        "{reexported:?}"
    );
    for name in &reexported {
        assert!(names.contains(name), "re-export {name} is not a route item");
    }
    names.extend(["native_mir_route", "native_mir_lower"]);
    for (path, text) in crate::api::aot_source::RUNTIME_OCORE_NATIVE_SOURCES {
        for name in &names {
            assert!(
                !text.contains(name),
                "generated-runtime source {path} must not reach the route; it names {name}"
            );
        }
    }
}

/// Where a source text names the `driver` module: how often as the
/// configured-assembly source's own path, and every other line. A line that
/// is wholly a `//` comment is not read. Every other line is read whole, a
/// comment at its end included, so that nothing a line holds (a string, a
/// character, a comment marker) can hide the name behind it.
fn driver_mentions(text: &str) -> (usize, Vec<(usize, &str)>) {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let own = "::configured_assembly";
    let (mut own_paths, mut others) = (0, Vec::new());
    for (index, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for (at, _) in line.match_indices("driver") {
            let after = &line[at + "driver".len()..];
            if line[..at].chars().next_back().is_some_and(word)
                || after.chars().next().is_some_and(word)
            {
                // Part of a longer identifier.
                continue;
            }
            if after.starts_with(own) && !after[own.len()..].chars().next().is_some_and(word) {
                own_paths += 1;
            } else {
                others.push((index + 1, line));
            }
        }
    }
    (own_paths, others)
}

/// The route is exported by the driver, so a name list cannot be complete: a
/// second re-export under another name would not be on it. This check is by
/// module instead. No line of a generated-runtime source that is not wholly a
/// comment names the `driver` module at all, with one exception: the
/// configured-assembly source, which is itself a driver file, names its own
/// module. A re-export of the route from some third module is not seen here.
#[test]
fn no_generated_runtime_source_names_the_driver_module() {
    let mut own_paths = 0;
    for (path, text) in crate::api::aot_source::RUNTIME_OCORE_NATIVE_SOURCES {
        let (own, others) = driver_mentions(text);
        assert!(
            others.is_empty(),
            "generated-runtime source {path} names the driver module, through which the route \
             is exported: {others:?}"
        );
        own_paths += own;
    }
    assert!(
        own_paths > 0,
        "the scan must see the configured-assembly source's own paths"
    );
}

/// The scan itself: it sees the driver module behind an alias, a plain path,
/// and after anything that could be taken for the start of a comment, and it
/// does not read a line that is wholly a comment.
#[test]
fn the_driver_scan_reads_every_line_that_is_not_a_comment() {
    for line in [
        "pub(crate) use super::driver as runtime_driver;",
        "let _ = super::driver::compile_routed;",
        "use crate::ocore::driver::{self};",
        "use super::driver;",
        // A `//` inside a string, after a quote character, and inside a raw
        // string: none of them starts a comment.
        r#"#[doc = "https://example.invalid/x"] pub(crate) use super::driver as d;"#,
        r#"const Q: char = '"'; #[doc = "//"] pub(crate) use super::driver as a;"#,
        r##"const S: &str = r#"x"//"#; pub(crate) use super::driver as b;"##,
        // A comment at the end of a line of code is read too.
        "let count = 1; // the driver counts these",
        "let count = 1; /* driver */",
    ] {
        assert_eq!(driver_mentions(line), (0, vec![(1, line)]), "{line}");
    }
    for line in [
        "// the driver::route is elsewhere",
        "    /// the surrounding driver",
        "//! what the driver module does",
        "let source_driver = 1;",
        "let driver_count = drivers + 1;",
    ] {
        assert_eq!(driver_mentions(line), (0, vec![]), "{line}");
    }
    assert_eq!(
        driver_mentions("use crate::ocore::driver::configured_assembly::*;"),
        (1, vec![])
    );
    assert_eq!(
        driver_mentions("use crate::ocore::driver::configured_assembly_other::*;").0,
        0
    );
}
