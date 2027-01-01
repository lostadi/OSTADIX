//! Authored DATA tests of the actual semantic expander and its emitted v2 graph.
//! The tiny primitive evaluator below is an oracle, NOT a shipped runtime for
//! unchanged machine/LLVM IR. No authentic GNU-source or executable-ABI claim.
use super::super::native_machine_ir::{
    X86RipAddressKind, ByteOrder, CfiPolicy, MachineAbi, MachineInstruction, MachineOperation, MachineProfile, StateFeature,
};
use super::super::native_machine_lift::LiftIds;
use super::*;
use std::collections::BTreeMap;

const FLAGS: u128 = (1 << CF) | (1 << PF) | (1 << AF) | (1 << ZF) | (1 << SF) | (1 << OF);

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
fn reg(name: X86Gpr, bits: u16, low_bit: u16) -> Operand {
    Operand::Register(RegisterView {
        register: PhysicalRegister::X86Gpr { name },
        low_bit,
        bits,
    })
}
fn expr(n: i128) -> Expression {
    Expression {
        first: ExprAtom::Integer(n),
        rest: vec![],
    }
}
fn imm(n: i128) -> Operand {
    Operand::Immediate(expr(n))
}
fn mem(d: i128, base: Option<X86Gpr>, index: Option<X86Gpr>, scale: u8) -> Operand {
    let view = |name| RegisterView {
        register: PhysicalRegister::X86Gpr { name },
        low_bit: 0,
        bits: 64,
    };
    Operand::Address(Address::X86 {
        segment: None,
        displacement: expr(d),
        base: base.map(view),
        index: index.map(view),
        scale,
    })
}
fn lift(
    op: X86Opcode,
    bits: Option<u16>,
    spelling: &str,
    operands: &[Operand],
) -> Result<(LiftFlow, Vec<MachineInstruction>), LiftError> {
    let p = profile();
    let mut ids = LiftIds::new(1, 1);
    let mut instructions = vec![];
    let flow = {
        let mut b = BlockLifter::new(&p, 1, 0, &mut ids, &mut instructions);
        lower_x86(op, bits, spelling, operands, &mut b)?
    };
    Ok((flow, instructions))
}

#[derive(Clone, Default)]
struct Model {
    registers: BTreeMap<PhysicalRegister, u128>,
    flags_valid: u128,
    values: BTreeMap<usize, (u16, u128)>,
    memory: BTreeMap<u64, u8>,
    repeat_stop: Option<u64>,
    symbol: Option<(X86RipAddressKind, &'static str, u64)>,
}
impl Model {
    fn initialized() -> Self {
        let mut s = Self {
            flags_valid: FLAGS,
            ..Self::default()
        };
        s.registers.insert(PhysicalRegister::X86Flags, 0);
        s
    }
    fn gpr(&mut self, name: X86Gpr, value: u128) {
        self.registers
            .insert(PhysicalRegister::X86Gpr { name }, value);
    }
    fn value(&self, id: usize) -> Result<(u16, u128), String> {
        self.values
            .get(&id)
            .copied()
            .ok_or_else(|| format!("undefined scalar {id}"))
    }
    fn register(&self, v: RegisterView) -> Result<u128, String> {
        let field = mask(v.bits) << v.low_bit;
        if v.register == PhysicalRegister::X86Flags && self.flags_valid & field != field {
            return Err("read of undefined x86 flag".into());
        }
        self.registers
            .get(&v.register)
            .map(|n| (n >> v.low_bit) & mask(v.bits))
            .ok_or_else(|| "uninitialized register".into())
    }
    fn write(&mut self, v: RegisterView, value: u128, mode: WriteMode) -> Result<(), String> {
        let field = mask(v.bits) << v.low_bit;
        let old = *self.registers.get(&v.register).unwrap_or(&0);
        let n = match mode {
            WriteMode::WholeStorage | WriteMode::ZeroExtendStorage => value & mask(v.bits),
            WriteMode::PreserveOtherBits => (old & !field) | ((value << v.low_bit) & field),
        };
        self.registers.insert(v.register, n);
        if v.register == PhysicalRegister::X86Flags {
            self.flags_valid |= field;
        }
        Ok(())
    }
    fn execute(&mut self, code: &[MachineInstruction]) -> Result<(), String> {
        for instruction in code {
            let result = match &instruction.operation {
                MachineOperation::Constant { little_endian } => {
                    let mut bytes = [0u8; 16];
                    if little_endian.len() > bytes.len() {
                        return Err("oversized DATA scalar".into());
                    }
                    bytes[..little_endian.len()].copy_from_slice(little_endian);
                    Some(u128::from_le_bytes(bytes))
                }
                MachineOperation::ReadRegister { view } | MachineOperation::ReadFlags { view } => {
                    Some(self.register(*view)?)
                }
                MachineOperation::Aarch64WriteStack { .. } | MachineOperation::Aarch64Nop | MachineOperation::Aarch64GotPage { .. }
                | MachineOperation::Aarch64GotOffset { .. } => panic!("unexpected AArch64 operation"),
                MachineOperation::X86RipAddress { kind, symbol } => {
                    let Some((expected, name, address)) = self.symbol else {
                        return Err("unresolved x86 symbolic address".into());
                    };
                    if expected != *kind || name != symbol {
                        return Err("wrong symbolic binding".into());
                    }
                    Some(address.into())
                }
                MachineOperation::X86RepeatMoveQword { count, source, destination, .. } => {
                    let (64, n) = self.value(*count)? else { return Err("bad count".into()) };
                    let (64, src) = self.value(*source)? else { return Err("bad source".into()) };
                    let (64, dst) = self.value(*destination)? else { return Err("bad destination".into()) };
                    for k in 0..n as u64 {
                        let delta = k.wrapping_mul(8);
                        let read = (src as u64).wrapping_add(delta);
                        let write = (dst as u64).wrapping_add(delta);
                        let mut word = [0; 8];
                        if self.repeat_stop == Some(write) || self.repeat_stop == Some(read) {
                            self.gpr(X86Gpr::Rcx, n - u128::from(k));
                            self.gpr(X86Gpr::Rdi, write.into());
                            self.gpr(X86Gpr::Rsi, read.into());
                            return Err("restart".into());
                        }
                        for (i, byte) in word.iter_mut().enumerate() {
                            *byte = *self.memory.get(&read.wrapping_add(i as u64)).ok_or("unmapped")?;
                        }
                        for (i, byte) in word.into_iter().enumerate() {
                            self.memory.insert(write.wrapping_add(i as u64), byte);
                        }
                    }
                    None
                }
                MachineOperation::X86RepeatStoreByte { count, address, byte } => {
                    let (64,n) = self.value(*count)? else { return Err("bad count".into()) };
                    let (64,d) = self.value(*address)? else { return Err("bad address".into()) };
                    let (8,b) = self.value(*byte)? else { return Err("bad byte".into()) };
                    for k in 0..n as u64 {
                        let next = (d as u64).wrapping_add(k);
                        if self.repeat_stop == Some(next) {
                            self.gpr(X86Gpr::Rcx, n-u128::from(k));
                            self.gpr(X86Gpr::Rdi, u128::from(next));
                            return Err("restart".into());
                        }
                        self.memory.insert(next,b as u8);
                    }
                    None
                }
                MachineOperation::X86Divide { signed, high, low, divisor } => {
                    let (width, upper) = self.value(*high)?;
                    let (lo_bits, lower) = self.value(*low)?;
                    let (d_bits, d) = self.value(*divisor)?;
                    assert_eq!((lo_bits,d_bits), (width,width));
                    let dividend = (upper << width) | lower;
                    let (q,r) = if *signed {
                        let extend = |x:u128, n:u16| ((x << (128-n)) as i128) >> (128-n);
                        let x = extend(dividend,2*width);
                        let y = extend(d,width);
                        let q = x.checked_div(y).ok_or("#DE")?;
                        if extend(q as u128,width) != q { return Err("#DE".into()); }
                        (q as u128,(x%y) as u128)
                    } else {
                        let q = dividend.checked_div(d).ok_or("#DE")?;
                        if q > mask(width) {return Err("#DE".into());}
                        (q,dividend%d)
                    };
                    Some(((r & mask(width)) << width) | (q & mask(width)))
                }
                MachineOperation::RestoreRv64Stack { .. } => return Err("RV64 continuation in x86 test".into()),
                MachineOperation::RestoreX86Frame { value } => {
                    let (bits, address) = self.value(*value)?;
                    assert_eq!(bits, 64);
                    self.gpr(X86Gpr::Rsp, address);
                    None
                }
                MachineOperation::AdjustStack { bytes } => {
                    let address = (self.register(rsp())? as u64).wrapping_add_signed(*bytes);
                    self.gpr(X86Gpr::Rsp, u128::from(address));
                    None
                }
                MachineOperation::WriteRegister { view, value, mode } => {
                    let (_, n) = self.value(*value)?;
                    self.write(*view, n, *mode)?;
                    None
                }
                MachineOperation::WriteFlags { view, value } => {
                    let (_, n) = self.value(*value)?;
                    self.write(*view, n, WriteMode::PreserveOtherBits)?;
                    None
                }
                MachineOperation::InvalidateRegister { view } => {
                    if view.register != PhysicalRegister::X86Flags {
                        return Err("oracle only implements x86 flag invalidation".into());
                    }
                    self.flags_valid &= !(mask(view.bits) << view.low_bit);
                    None
                }
                MachineOperation::Cast { kind, value } => {
                    let (from, n) = self.value(*value)?;
                    let to = instruction
                        .result
                        .as_ref()
                        .ok_or("cast result absent")?
                        .bits;
                    Some(match kind {
                        ExtensionKind::Truncate | ExtensionKind::ZeroExtend => n & mask(to),
                        ExtensionKind::SignExtend => {
                            if n & (1u128 << (from - 1)) == 0 {
                                n
                            } else {
                                n | (mask(to) & !mask(from))
                            }
                        }
                    })
                }
                MachineOperation::Binary { kind, lhs, rhs } => {
                    let (bits, a) = self.value(*lhs)?;
                    let (other, c) = self.value(*rhs)?;
                    if bits != other {
                        return Err("binary width mismatch".into());
                    }
                    Some(match kind {
                        BinaryKind::WrappingAdd => a.wrapping_add(c) & mask(bits),
                        BinaryKind::WrappingSub => a.wrapping_sub(c) & mask(bits),
                        BinaryKind::WrappingMul => a.wrapping_mul(c) & mask(bits),
                        BinaryKind::And => a & c,
                        BinaryKind::Or => a | c,
                        BinaryKind::Xor => a ^ c,
                        BinaryKind::RotateRightModuloWidth => {
                            let n = c % bits as u128;
                            if n == 0 {
                                a
                            } else {
                                ((a >> n) | (a << (bits as u128 - n))) & mask(bits)
                            }
                        }
                    })
                }
                MachineOperation::Compare { kind, lhs, rhs } => {
                    let (_, a) = self.value(*lhs)?;
                    let (_, c) = self.value(*rhs)?;
                    Some(match kind {
                        CompareKind::Equal => (a == c) as u128,
                        CompareKind::UnsignedLess => (a < c) as u128,
                    })
                }
                MachineOperation::Load { address, .. } => {
                    let (_, a) = self.value(*address)?;
                    let bits = instruction
                        .result
                        .as_ref()
                        .ok_or("load result absent")?
                        .bits;
                    let mut n = 0;
                    for i in 0..bits / 8 {
                        n |= (*self
                            .memory
                            .get(&(a as u64 + i as u64))
                            .ok_or("uninitialized DATA memory")?
                            as u128)
                            << (8 * i);
                    }
                    Some(n)
                }
                MachineOperation::Store { address, value, .. } => {
                    let (_, a) = self.value(*address)?;
                    let (bits, n) = self.value(*value)?;
                    for i in 0..bits / 8 {
                        self.memory
                            .insert(a as u64 + i as u64, (n >> (8 * i)) as u8);
                    }
                    None
                }
            };
            match (instruction.result, result) {
                (Some(v), Some(n)) => {
                    self.values.insert(v.id, (v.bits, n & mask(v.bits)));
                }
                (None, None) => (),
                _ => return Err("result shape mismatch".into()),
            }
        }
        Ok(())
    }
    fn flags(&self) -> u128 {
        self.registers[&PhysicalRegister::X86Flags] & FLAGS
    }
}

// Independent arithmetic oracle uses mathematical signed ranges and nibble
// carries/borrows, not the expander's XOR/sign-bit equations.
fn expected_arithmetic(a: u128, c: u128, bits: u16, sub: bool) -> (u128, u128) {
    expected_with_carry(a, c, bits, sub, 0)
}
fn expected_with_carry(a: u128, c: u128, bits: u16, sub: bool, cf: u128) -> (u128, u128) {
    let m = mask(bits);
    let a = a & m;
    let c = c & m;
    let r = if sub {
        a.wrapping_sub(c) & m
    } else {
        (a + c + cf) & m
    };
    let signed = |n: u128| {
        if n & (1 << (bits - 1)) == 0 {
            n as i128
        } else {
            n as i128 - (1i128 << bits)
        }
    };
    let math = if sub {
        signed(a) - signed(c)
    } else {
        signed(a) + signed(c) + cf as i128
    };
    let carry = if sub { a < c } else { a + c + cf > m };
    let auxiliary = if sub {
        (a & 15) < (c & 15)
    } else {
        (a & 15) + (c & 15) + cf > 15
    };
    let overflow = math < -(1i128 << (bits - 1)) || math > (1i128 << (bits - 1)) - 1;
    let flags = ((carry as u128) << CF)
        | ((auxiliary as u128) << AF)
        | ((overflow as u128) << OF)
        | (((r == 0) as u128) << ZF)
        | (((r >> (bits - 1)) & 1) << SF)
        | ((((r as u8).count_ones().is_multiple_of(2)) as u128) << PF);
    (r, flags)
}

#[test]
fn arithmetic_all_widths_matches_independent_signed_range_and_nibble_oracle() {
    for bits in [8, 16, 32, 64] {
        let m = mask(bits);
        let sign = 1u128 << (bits - 1);
        for (a, c) in [
            (0, 0),
            (m, 1),
            (sign - 1, 1),
            (sign, 1),
            (0, 1),
            (15, 1),
            (sign, sign),
            (m, m),
        ] {
            for sub in [false, true] {
                let (r, flags) = expected_arithmetic(a, c, bits, sub);
                let (_, code) = lift(
                    if sub {
                        X86Opcode::Subtract
                    } else {
                        X86Opcode::Add
                    },
                    Some(bits),
                    if sub { "sub" } else { "add" },
                    &[reg(X86Gpr::Rbx, bits, 0), reg(X86Gpr::Rax, bits, 0)],
                )
                .unwrap();
                let mut s = Model::initialized();
                s.gpr(X86Gpr::Rax, a);
                s.gpr(X86Gpr::Rbx, c);
                s.execute(&code).unwrap();
                assert_eq!(
                    s.register(match reg(X86Gpr::Rax, bits, 0) {
                        Operand::Register(v) => v,
                        _ => unreachable!(),
                    })
                    .unwrap(),
                    r
                );
                assert_eq!(
                    s.flags(),
                    flags,
                    "bits={bits} a={a:x} b={c:x} subtract={sub}"
                );
                assert_eq!(s.flags_valid & FLAGS, FLAGS);
            }
        }
    }
}

#[test]
fn partial_register_writes_preserve_upper_bits_and_eax_zero_extends() {
    let old = 0x8877_6655_4433_2211;
    for (bits, low, expected) in [
        (8, 0, 0x8877_6655_4433_22aa),
        (8, 8, 0x8877_6655_4433_aa11),
        (16, 0, 0x8877_6655_4433_00aa),
        (32, 0, 0xaa),
        (64, 0, 0xaa),
    ] {
        let (_, code) = lift(
            X86Opcode::Move,
            Some(bits),
            "mov",
            &[imm(0xaa), reg(X86Gpr::Rax, bits, low)],
        )
        .unwrap();
        let mut s = Model::initialized();
        s.gpr(X86Gpr::Rax, old);
        s.execute(&code).unwrap();
        assert_eq!(
            s.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
            expected
        );
    }
}

#[test]
fn mutated_eax_preserve_mode_is_detected_by_upper_half_oracle() {
    let (_, code) = lift(
        X86Opcode::Move,
        Some(32),
        "movl",
        &[imm(7), reg(X86Gpr::Rax, 32, 0)],
    )
    .unwrap();
    let mut mutant = code.clone();
    let mut reached = false;
    for i in &mut mutant {
        if let MachineOperation::WriteRegister { view, mode, .. } = &mut i.operation {
            if view.register == (PhysicalRegister::X86Gpr { name: X86Gpr::Rax }) {
                assert_eq!(*mode, WriteMode::ZeroExtendStorage);
                *mode = WriteMode::PreserveOtherBits;
                reached = true;
            }
        }
    }
    assert!(reached);
    let mut good = Model::initialized();
    good.gpr(X86Gpr::Rax, u64::MAX as u128);
    let mut bad = good.clone();
    good.execute(&code).unwrap();
    bad.execute(&mutant).unwrap();
    assert_eq!(
        good.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
        7
    );
    assert_eq!(
        bad.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
        0xffff_ffff_0000_0007
    );
}

#[test]
fn logical_af_is_invalidated_and_missing_invalidation_mutation_is_visible() {
    let (_, code) = lift(
        X86Opcode::Xor,
        Some(64),
        "xorq",
        &[reg(X86Gpr::Rax, 64, 0), reg(X86Gpr::Rax, 64, 0)],
    )
    .unwrap();
    let mut mutant = code.clone();
    let before = mutant.len();
    mutant.retain(|i| !matches!(&i.operation, MachineOperation::InvalidateRegister { view } if *view == flag(AF)));
    assert_eq!(before - mutant.len(), 1);
    let mut good = Model::initialized();
    good.gpr(X86Gpr::Rax, 123);
    good.registers.insert(PhysicalRegister::X86Flags, 1 << AF);
    let mut bad = good.clone();
    good.execute(&code).unwrap();
    bad.execute(&mutant).unwrap();
    assert_eq!(good.flags_valid & (1 << AF), 0);
    assert!(good.register(flag(AF)).unwrap_err().contains("undefined"));
    assert_ne!(bad.flags_valid & (1 << AF), 0);
    assert_eq!(bad.register(flag(AF)).unwrap(), 1);
    assert_eq!(good.flags() & !(1 << AF), (1 << ZF) | (1 << PF));
}

#[test]
fn compare_changes_flags_without_writing_destination() {
    let (_, code) = lift(
        X86Opcode::Compare,
        Some(64),
        "cmpq",
        &[reg(X86Gpr::Rbx, 64, 0), reg(X86Gpr::Rax, 64, 0)],
    )
    .unwrap();
    assert!(!code
        .iter()
        .any(|i| matches!(i.operation, MachineOperation::WriteRegister { .. })));
    let mut s = Model::initialized();
    s.gpr(X86Gpr::Rax, 0);
    s.gpr(X86Gpr::Rbx, 1);
    s.execute(&code).unwrap();
    assert_eq!(
        s.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
        0
    );
    assert_eq!(s.flags(), expected_arithmetic(0, 1, 64, true).1);
}

#[test]
fn carry_output_removal_mutation_fails_intended_arithmetic_oracle() {
    let (_, code) = lift(
        X86Opcode::Add,
        Some(64),
        "addq",
        &[reg(X86Gpr::Rbx, 64, 0), reg(X86Gpr::Rax, 64, 0)],
    )
    .unwrap();
    let mut mutant = code.clone();
    let before = mutant.len();
    mutant.retain(
        |i| !matches!(&i.operation, MachineOperation::WriteFlags { view, .. } if *view == flag(CF)),
    );
    assert_eq!(before - mutant.len(), 1);
    let mut good = Model::initialized();
    good.gpr(X86Gpr::Rax, u64::MAX as u128);
    good.gpr(X86Gpr::Rbx, 1);
    let mut bad = good.clone();
    good.execute(&code).unwrap();
    bad.execute(&mutant).unwrap();
    assert_eq!(good.register(flag(CF)).unwrap(), 1);
    assert_eq!(bad.register(flag(CF)).unwrap(), 0);
}

#[test]
fn lea_scaled_address_uses_modular_arithmetic_without_memory_read() {
    let (_, code) = lift(
        X86Opcode::Lea,
        Some(32),
        "leal",
        &[
            mem(-8, Some(X86Gpr::Rbx), Some(X86Gpr::Rcx), 8),
            reg(X86Gpr::Rax, 32, 0),
        ],
    )
    .unwrap();
    assert!(!code.iter().any(|i| matches!(
        i.operation,
        MachineOperation::Load { .. } | MachineOperation::Store { .. }
    )));
    let mut s = Model::initialized();
    s.gpr(X86Gpr::Rax, u64::MAX as u128);
    s.gpr(X86Gpr::Rbx, 0x1_0000_0000);
    s.gpr(X86Gpr::Rcx, 3);
    s.execute(&code).unwrap();
    assert_eq!(
        s.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
        16
    );
}

#[test]
fn memory_add_reuses_original_effective_address_when_destination_register_aliases_base() {
    let (_, code) = lift(
        X86Opcode::Add,
        Some(64),
        "addq",
        &[mem(0, Some(X86Gpr::Rax), None, 1), reg(X86Gpr::Rax, 64, 0)],
    )
    .unwrap();
    let mut s = Model::initialized();
    s.gpr(X86Gpr::Rax, 0x100);
    for i in 0..8 {
        s.memory.insert(0x100 + i, if i == 0 { 5 } else { 0 });
    }
    s.execute(&code).unwrap();
    assert_eq!(
        s.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
        0x105
    );
}

#[test]
fn signed_and_unsigned_branch_conditions_read_actual_flag_bits() {
    for (c, flags, expected) in [
        (Condition::Less, 1 << SF, 1),
        (Condition::GreaterEqual, 1 << SF, 0),
        (Condition::Above, 1 << ZF, 0),
        (Condition::BelowEqual, 1 << CF, 1),
        (Condition::Greater, (1 << SF) | (1 << OF), 1),
        (Condition::NoParity, 1 << PF, 0),
    ] {
        let target = Expression {
            first: ExprAtom::Symbol("label".into()),
            rest: vec![],
        };
        let (flow, code) = lift(
            X86Opcode::ConditionalJump(c),
            None,
            "jcc",
            &[Operand::Expression(target.clone())],
        )
        .unwrap();
        let LiftFlow::Branch {
            condition,
            target: actual,
        } = flow
        else {
            panic!("wrong control kind")
        };
        assert_eq!(actual, target);
        let mut s = Model::initialized();
        s.registers.insert(PhysicalRegister::X86Flags, flags);
        s.execute(&code).unwrap();
        assert_eq!(s.values[&condition.id].1, expected);
    }
}

#[test]
fn high_byte_and_required_rex_is_rejected_before_emission() {
    let error = lift(
        X86Opcode::Move,
        Some(8),
        "movb",
        &[reg(X86Gpr::Rax, 8, 8), reg(X86Gpr::R8, 8, 0)],
    )
    .unwrap_err();
    assert!(error.to_string().contains("REX"));
}

#[test]
fn tls_rip_and_got_require_real_selected_bindings() {
    let mut tls = mem(0, None, None, 1);
    if let Operand::Address(Address::X86 { segment, .. }) = &mut tls {
        *segment = Some(syntax::Segment::Fs);
    }
    let rip = Operand::Address(Address::X86 {
        segment: None,
        displacement: expr(0),
        base: Some(RegisterView {
            register: PhysicalRegister::X86Pc,
            low_bit: 0,
            bits: 64,
        }),
        index: None,
        scale: 1,
    });
    let got = Operand::Expression(Expression {
        first: ExprAtom::Relocation {
            kind: syntax::Relocation::GotPcRel,
            symbol: "object".into(),
        },
        rest: vec![],
    });
    for (operand, reason) in [(tls, "TLS"), (rip, "RIP"), (got, "binding")] {
        let error = lift(
            X86Opcode::Move,
            Some(64),
            "movq",
            &[operand, reg(X86Gpr::Rax, 64, 0)],
        )
        .unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
    }
}

#[test]
fn memory_to_memory_and_unencodable_imm64_are_rejected() {
    let error = lift(
        X86Opcode::Move,
        Some(64),
        "movq",
        &[
            mem(0, Some(X86Gpr::Rax), None, 1),
            mem(0, Some(X86Gpr::Rbx), None, 1),
        ],
    )
    .unwrap_err();
    assert!(error.to_string().contains("two memory"));
    let error = lift(
        X86Opcode::Add,
        Some(64),
        "addq",
        &[imm(0x1_0000_0000), reg(X86Gpr::Rax, 64, 0)],
    )
    .unwrap_err();
    assert!(error.to_string().contains("imm32"));
}

#[test]
fn call_and_indirect_control_do_not_fabricate_signatures_or_replay_pc() {
    let target = Operand::Expression(Expression {
        first: ExprAtom::Symbol("callee".into()),
        rest: vec![],
    });
    assert!(lift(X86Opcode::Call, None, "call", &[target])
        .unwrap_err()
        .to_string()
        .contains("ABI/prototype"));
    assert!(lift(
        X86Opcode::Jump,
        None,
        "jmp",
        &[Operand::Indirect(Box::new(reg(X86Gpr::Rax, 64, 0)))]
    )
    .unwrap_err()
    .to_string()
    .contains("target-set"));
    let mut p = profile();
    p.features.push(StateFeature::CetShadowStack);
    let mut ids = LiftIds::new(1, 1);
    let mut code = vec![];
    let error = {
        let mut b = BlockLifter::new(&p, 77, 0, &mut ids, &mut code);
        let state_before = b.state();
        let error = lower_x86(X86Opcode::Return, None, "ret", &[], &mut b).unwrap_err();
        assert_eq!(b.state(), state_before);
        error
    };
    assert_eq!(error.source_item, 77);
    assert_eq!(
        error.reason,
        "x86 RET shadow stack protocol is not represented"
    );
    assert!(code.is_empty());
    assert!(!code.iter().any(|i|matches!(&i.operation,MachineOperation::WriteRegister{view,..}
        if matches!(view.register,PhysicalRegister::X86Gpr{name:X86Gpr::Rsp}|PhysicalRegister::X86Pc))));
    assert!(lift(X86Opcode::Return, None, "ret", &[imm(8)])
        .unwrap_err()
        .to_string()
        .contains("RET immediate"));
}

// Cover every byte (including AH) and the signed and unsigned boundaries of
// each wider operand. Seed the other bits to expose alias corruption.
fn negate_inputs(n: u16, offset: u16) -> impl Iterator<Item = u64> {
    let sign = 1u64 << (n - 1);
    let field = mask(n) as u64;
    let outside = 0x9135_feed_1927_e4cd & !(field << offset);
    (0..=255)
        .chain([sign - 1, sign, sign + 1, field - 1, field])
        .map(move |value| outside | (value << offset))
}

fn lifted_negation(code: &[MachineInstruction], input: u64) -> (u64, u128) {
    let mut state = Model::initialized();
    state.gpr(X86Gpr::Rax, u128::from(input));
    state.flags_valid = 0;
    state.execute(code).unwrap();
    assert_eq!(state.flags_valid, FLAGS);
    let result = state.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }];
    (result as u64, state.flags())
}

#[test]
fn negate_has_zero_minus_operand_flags_and_alias_writes() {
    for (register, bits, offset, suffix) in [
        ("al", 8, 0, "b"),
        ("ah", 8, 8, "b"),
        ("ax", 16, 0, "w"),
        ("eax", 32, 0, "l"),
        ("rax", 64, 0, "q"),
    ] {
        let (_, code) = instruction_stream(&format!("neg %{register}")).unwrap();
        assert_eq!(
            instruction_stream(&format!("neg{suffix} %{register}"))
                .unwrap()
                .1,
            code
        );
        for input in negate_inputs(bits, offset) {
            let x = u128::from(input);
            let operand = (x >> offset) & mask(bits);
            let (result, flags) = expected_arithmetic(0, operand, bits, true);
            let expected = if bits == 32 {
                result
            } else {
                (x & !(mask(bits) << offset)) | (result << offset)
            };
            assert_eq!(
                lifted_negation(&code, input),
                (expected as u64, flags),
                "neg %{register} with {input:#x}"
            );
        }
    }
}

#[test]
fn negate_rejects_unsupported_operands_and_changed_opcodes() {
    for text in [
        "neg",
        "neg %rax, %rdx",
        "negl %ax",
        "negq %al",
        "negb %eax",
        "negw %ah",
        "neg %rsp",
        "neg %esp",
        "neg %sp",
        "neg %spl",
        "neg %xmm0",
        "negq (%rax)",
        "neg $1",
        "lock neg %rax",
        "negw *(%rdi)",
    ] {
        assert!(instruction_flow(text).is_err(), "{text}");
    }
    for (op, width, text) in [
        (X86Opcode::Negate, None, "negq"),
        (X86Opcode::Negate, Some(64), "shrq"),
        (X86Opcode::Negate, None, "not"),
        (X86Opcode::Push, None, "neg"),
    ] {
        assert!(lift(op, width, text, &[reg(X86Gpr::Rax, 64, 0)]).is_err());
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", not(miri)))]
#[test]
fn native_negation_matches_whole_register_and_six_flags() {
    macro_rules! check {
        ($text:literal,$bits:literal,$offset:literal) => {{
            let (_, code) = instruction_stream($text).unwrap();
            for input in negate_inputs($bits,$offset) {
                let (actual,flags):(u64,u64);
                // SAFETY: fixed register NEG. PUSHFQ is immediately balanced
                // by POP into the second declared register output.
                unsafe {
                    std::arch::asm!(
                        $text, "pushfq", "popq %rcx",
                        inout("rax") input => actual,
                        out("rcx") flags,
                        options(att_syntax),
                    );
                }
                assert_eq!(lifted_negation(&code,input),(actual,u128::from(flags)&FLAGS),
                    "{} with {input:#x}",$text);
            }
        }};
    }
    check!("negb %al", 8, 0);
    check!("negb %ah", 8, 8);
    check!("negw %ax", 16, 0);
    check!("negl %eax", 32, 0);
    check!("neg %rax", 64, 0);
}

const SHIFT_INPUTS: [u64; 10] = [
    0,
    1,
    u64::MAX,
    0xaaaa_aaaa_aaaa_aaaa,
    0x5555_5555_5555_5555,
    0x8000_0000_0000_0000,
    0x4000_0000_0000_0000,
    0x0123_4567_89ab_cdef,
    0x7fff_ffff_7fff_7f7f,
    0xfeed_f00d_8000_8080,
];

fn shift_observation(
    code: &[MachineInstruction],
    input: u64,
    flags: u128,
    valid: u128,
) -> (u64, u128, u128) {
    let mut state = Model::initialized();
    state.gpr(X86Gpr::Rax, input.into());
    state.registers.insert(PhysicalRegister::X86Flags, flags);
    state.flags_valid = valid;
    state.execute(code).unwrap();
    let result = state.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }];
    (
        result as u64,
        state.flags() & state.flags_valid,
        state.flags_valid,
    )
}

#[test]
fn every_immediate_shift_matches_repeated_single_bit_steps() {
    for op in ["shl", "sal", "shr", "sar"] {
        for (reg, n, offset) in [
            ("al", 8, 0),
            ("ah", 8, 8),
            ("ax", 16, 0),
            ("eax", 32, 0),
            ("rax", 64, 0),
        ] {
            let sign = 1u128 << (n - 1);
            for imm in 0..=255 {
                let text = format!("{op} ${imm}, %{reg}");
                let (_, code) = instruction_stream(&text).unwrap();
                let count = imm % if n == 64 { 64 } else { 32 };
                if imm == 1 {
                    assert_eq!(instruction_stream(&format!("{op} %{reg}")).unwrap().1, code);
                }
                for (i, input) in SHIFT_INPUTS.into_iter().enumerate() {
                    let raw = u128::from(input);
                    let before = (raw >> offset) & mask(n);
                    let mut value = before;
                    let mut carry = 0;
                    for _ in 0..count {
                        if matches!(op, "shl" | "sal") {
                            carry = u128::from(value & sign != 0);
                            value = (value * 2) & mask(n);
                        } else {
                            carry = value & 1;
                            value = (value / 2) | if op == "sar" { value & sign } else { 0 };
                        }
                    }
                    let answer = if n == 32 {
                        value
                    } else {
                        (raw & !(mask(n) << offset)) | (value << offset)
                    };
                    let incoming = if i % 2 == 0 { FLAGS } else { 0 };
                    let flags_in = if i % 3 == 0 { FLAGS } else { 0 };
                    let mut valid = flags_in;
                    let mut flags = incoming;
                    if count != 0 {
                        valid = (1 << SF) | (1 << ZF) | (1 << PF);
                        if count < n || op == "sar" {
                            valid |= 1 << CF;
                        }
                        if count == 1 {
                            valid |= 1 << OF;
                        }
                        // A one-step SAR preserves the sign. SHR's new sign
                        // is zero. For all three operations OF is sign change.
                        flags = (carry << CF)
                            | (u128::from(value & sign != 0) << SF)
                            | (u128::from((before & sign) != (value & sign)) << OF)
                            | (u128::from(value == 0) << ZF)
                            | (u128::from((value as u8).count_ones().is_multiple_of(2)) << PF);
                    }
                    assert_eq!(
                        shift_observation(&code, input, incoming, flags_in),
                        (answer as u64, flags & valid, valid),
                        "{text} input={input:#x}"
                    );
                }
            }
        }
    }
}

#[test]
fn shift_counts_and_destinations_must_be_supported_and_unambiguous() {
    for text in [
        "shr %cl, %rax",
        "sal %cl, %eax",
        "sar %cl, %al",
        "shl %dl, %al",
        "shl $-1, %rax",
        "shr $256, %ax",
        "sar $label, %rbx",
        "shl $1, %rsp",
        "shl $0, %esp",
        "shr %sp",
        "sar %spl",
        "shr $1, (%rdi)",
        "shlq (%rdi)",
        "shr $3, %xmm1",
        "sarq $1, %eax",
        "shlb $2, %rax",
        "sarl %ax",
        "sal $1",
        "shl $1, $2",
        "shl 1, %rax",
        "shl $1, %rax, %rdx",
        "rol $1, %rax",
        "ror %rdi",
    ] {
        assert!(instruction_flow(text).is_err(), "{text}");
    }
    for (operation, width, spelling) in [
        (X86Opcode::ShiftLeft, Some(64), "sarq"),
        (X86Opcode::ShiftRight, None, "shrq"),
        (X86Opcode::ShiftArithmeticRight, Some(64), "addq"),
        (X86Opcode::Add, Some(64), "shlq"),
    ] {
        assert!(lift(
            operation,
            width,
            spelling,
            &[imm(1), reg(X86Gpr::Rax, 64, 0)]
        )
        .is_err());
    }
    let mut state = Model::initialized();
    state.gpr(X86Gpr::R8, mask(64));
    state
        .execute(&instruction_stream("sall $32, %r8d").unwrap().1)
        .unwrap();
    assert_eq!(
        state.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::R8 }],
        mask(32)
    );
}

#[test]
fn shifts_invalidate_the_flags_later_conditions_must_not_consume() {
    for (shift, condition, defined) in [
        ("shlb $8, %ah", "setc", false),
        ("shrw $17, %ax", "setc", false),
        ("sarb $31, %al", "setc", true),
        ("shl $2, %rax", "seto", false),
        ("sarl $33, %eax", "seto", true),
        ("shrq $63, %rax", "setz", true),
    ] {
        let mut state = Model::initialized();
        state.gpr(X86Gpr::Rax, 0x1234_5678_9876_5432);
        state
            .execute(&instruction_stream(shift).unwrap().1)
            .unwrap();
        assert!(state.register(flag(AF)).is_err());
        state.values.clear();
        let result = state.execute(&instruction_stream(&format!("{condition} %al")).unwrap().1);
        if defined {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().contains("undefined x86 flag"));
        }
    }
}

// Compare only architecturally defined flags. The portable test checks their
// exact validity mask independently. The operand and count here are literals.
#[test]
#[cfg(all(target_arch = "x86_64", target_os = "linux", not(miri)))]
fn native_immediate_shifts_match_results_and_defined_flags() {
    macro_rules! check {
        ($text:literal) => {{
            let (_,code)=instruction_stream($text).unwrap();
            for input in SHIFT_INPUTS {
                let (before,after,actual):(u64,u64,u64);
                // SAFETY: only declared register operands, a fixed integer shift,
                // and two PUSHFQ snapshots each immediately popped into an output.
                unsafe {
                    std::arch::asm!(
                        "cmpq $1, %rax", "pushfq", "popq %rcx",
                        $text,
                        "pushfq", "popq %rdx",
                        inout("rax") input => actual,
                        out("rcx") before,
                        out("rdx") after,
                        options(att_syntax),
                    );
                }
                let (value,flags,valid)=shift_observation(&code,input,u128::from(before)&FLAGS,FLAGS);
                assert_eq!((actual,u128::from(after)&valid),(value,flags),"{} {input:#x}",$text);
            }
        }};
    }
    check!("shr %rax");
    check!("shl $0, %rax");
    check!("shl $8, %rax");
    check!("shl $32, %rax");
    check!("shl $63, %rax");
    check!("sar $54, %rax");
    check!("sar $62, %rax");
    check!("shr $8, %rax");
    check!("salq $65, %rax");
    check!("shll $0, %eax");
    check!("sarl $32, %eax");
    check!("shrl $33, %eax");
    check!("shlw $16, %ax");
    check!("shrw $31, %ax");
    check!("sarw $31, %ax");
    check!("salb $1, %ah");
    check!("shrb $8, %ah");
    check!("sarb $255, %al");
}

#[test]
fn rotates_remain_explicitly_unmet() {
    for op in [X86Opcode::RotateLeft, X86Opcode::RotateRight] {
        assert!(
            lift(op, Some(64), "shift", &[imm(1), reg(X86Gpr::Rax, 64, 0)])
                .unwrap_err()
                .to_string()
                .contains("not implemented")
        );
    }
}

#[test]
fn adc_consumes_defined_cf_and_sets_all_six_flags() {
    for bits in [8, 16, 32, 64] {
        let m = mask(bits);
        let sign = 1u128 << (bits - 1);
        let args = [reg(X86Gpr::Rsi, bits, 0), reg(X86Gpr::Rax, bits, 0)];
        let (_, code) = lift(X86Opcode::AddWithCarry, None, "adc", &args).unwrap();
        for (a, c) in [(0, 0), (0, m), (m, 0), (sign, sign), (sign - 1, 0), (7, 8), (1, m)] {
            for cf in [0, 1] {
                let (result, flags) = expected_with_carry(a, c, bits, false, cf);
                let mut s = Model::initialized();
                s.gpr(X86Gpr::Rax, a);
                s.gpr(X86Gpr::Rsi, c);
                s.registers.insert(PhysicalRegister::X86Flags, cf);
                s.execute(&code).unwrap();
                let Operand::Register(dst) = args[1] else { unreachable!() };
                assert_eq!((s.register(dst).unwrap(), s.flags()), (result, flags));
            }
        }
        let mut s = Model::initialized();
        s.gpr(X86Gpr::Rax, 0);
        s.gpr(X86Gpr::Rsi, 1);
        s.flags_valid &= !(1 << CF);
        assert!(s.execute(&code).unwrap_err().contains("undefined x86 flag"));
        assert!(lift(X86Opcode::AddWithCarry, None, "add", &args).is_err());
    }
}

// Exercise the real configured-byte reader and dispatcher. Separate the
// independent width expectations below from the decoder's mnemonic table.
fn instruction_stream(text: &str) -> Result<(syntax::Opcode, Vec<MachineInstruction>), String> {
    let (opcode, flow, code) = instruction_flow(text)?;
    assert_eq!(flow, LiftFlow::Continue);
    Ok((opcode, code))
}

fn single_instruction(text: &str) -> Result<syntax::ParsedAssembly, String> {
    use super::super::native_machine_ir::{
        ArtifactIdentity, MachineInputForm, SourceFile, SourceWitness, SOURCE_FORMAT,
    };
    use super::super::Target;
    use sha2::{Digest, Sha256};

    let target = Target::X86_64UnknownNone;
    let p = profile();
    let identity = |b: &[u8]| ArtifactIdentity {
        bytes: b.len() as u64,
        sha256: hex::encode(Sha256::digest(b)),
    };
    let data = text.as_bytes();
    let witness = SourceWitness {
        format: SOURCE_FORMAT.into(),
        input_form: MachineInputForm::ConfiguredAssemblyText,
        unit_id: "test/instruction.s".into(),
        files: vec![SourceFile {
            id: 1,
            logical_path: "instruction.s".into(),
            identity: identity(data),
        }],
        decoded_assembly: identity(data),
        build_configuration: identity(b"test"),
        frontend_event: identity(b"test"),
    };
    let parsed =
        syntax::inventory::select_identity_mapped_source(data, data, 1, &witness, &p, target)
            .and_then(|floor| floor.read(target))
            .map_err(|e| e.to_string())?;
    if !parsed.syntax_supported || parsed.records.len() != 1 {
        return Err(format!("syntax: {:?}", parsed.problems));
    }
    Ok(parsed)
}

fn instruction_flow(text: &str) -> Result<(syntax::Opcode, LiftFlow, Vec<MachineInstruction>), String> {
    use super::super::native_machine_lift_dispatch::lift_instruction;
    let parsed = single_instruction(text)?;
    let p = profile();
    let syntax::Syntax::Instruction { opcode, .. } = parsed.records[0].syntax else {
        return Err("expected one instruction".into());
    };
    let mut code = Vec::new();
    let mut ids = LiftIds::new(0, 1);
    let mut b = BlockLifter::new(&p, 0, 0, &mut ids, &mut code);
    let flow = lift_instruction(&parsed, 0, &mut b).map_err(|e| e.to_string())?;
    for (i, op) in code.iter().enumerate() {
        assert_eq!((op.source_item, op.state_in, op.state_out), (0, i, i + 1));
    }
    Ok((opcode, flow, code))
}

fn exercise_rip_addresses(direct: u64, slot: u64, contents: u64) {
    use X86RipAddressKind::*;
    for (text, kind, expected, register) in [
        (
            "lea address_test_symbol(%rip), %r8",
            DirectPcRel32,
            direct,
            X86Gpr::R8,
        ),
        (
            "mov address_test_symbol@GOTPCREL(%rip), %rax",
            GotSlotPcRel32,
            contents,
            X86Gpr::Rax,
        ),
    ] {
        let (_, code) = instruction_stream(text).unwrap();
        let mut state = Model::initialized();
        state.registers.insert(PhysicalRegister::X86Flags, FLAGS);
        assert!(state.execute(&code).unwrap_err().contains("unresolved"));
        let name = "address_test_symbol";
        let address = if kind == DirectPcRel32 { direct } else { slot };
        state.symbol = Some((kind, "different", address));
        assert!(state.execute(&code).is_err());
        state.symbol = Some((
            if kind == DirectPcRel32 {
                GotSlotPcRel32
            } else {
                DirectPcRel32
            },
            name,
            address,
        ));
        assert!(state.execute(&code).is_err());
        state.symbol = Some((kind, name, address));
        if kind == GotSlotPcRel32 {
            // A slot address without readable contents is insufficient.
            assert!(state.execute(&code).is_err());
            state.values.clear();
            for (i, byte) in contents.to_le_bytes().into_iter().enumerate() {
                state.memory.insert(slot + i as u64, byte);
            }
        }
        let memory = state.memory.clone();
        state.execute(&code).unwrap();
        assert_eq!(
            state.registers[&PhysicalRegister::X86Gpr { name: register }],
            u128::from(expected)
        );
        assert_eq!(state.memory, memory);
        assert_eq!((state.flags(), state.flags_valid), (FLAGS, FLAGS));
        assert_eq!(code.len(), if kind == DirectPcRel32 { 2 } else { 3 });
        assert_eq!(
            code.iter()
                .filter(|i| matches!(i.operation, MachineOperation::Load { .. }))
                .count(),
            usize::from(kind == GotSlotPcRel32)
        );
        let encoded = serde_json::to_vec(&code).unwrap();
        assert_eq!(
            serde_json::from_slice::<Vec<MachineInstruction>>(&encoded).unwrap(),
            code
        );
    }
}

#[test]
fn rip_addresses_are_symbolic_until_bound_and_got_reads_are_ordered() {
    // A direct address, a GOT slot and its contents need not be equal.
    for contents in [0, 1, u64::MAX, 0x9876_5432_1020_3050] {
        exercise_rip_addresses(0x3000, 0x6000, contents);
    }
    for text in [
        "leaq .L..668(%rip), %rax",
        "movq assert@GOTPCREL(%rip), %r13",
    ] {
        instruction_stream(text).unwrap();
    }
}

#[test]
fn rip_addresses_reject_unmodeled_relocations_and_typed_substitutions() {
    for text in [
        "leaq\u{a0}foo(%rip), %rax",
        "movq foo@GOTPCREL(\x0b%rip), %rax",
        "lea label+8(%rip), %rax",
        "leaq label-.L1(%rip), %rax",
        "lea .(%rip), %rax",
        "lea 1f(%rip), %rax",
        "lea 0(%rip), %rax",
        "lea label@GOTPCREL(%rip), %rax",
        "mov label(%rip), %rax",
        "mov sym@GOTPCRELX(%rip), %rax",
        "mov sym@REX_GOTPCRELX(%rip), %rax",
        "mov sym@GOTPCREL+1(%rip), %rax",
        "mov sym@TPOFF(%rip), %rax",
        "mov sym@PLT(%rip), %rax",
        "mov .@GOTPCREL(%rip), %rax",
        "lea _GLOBAL_OFFSET_TABLE_(%rip), %rax",
        "mov %fs:sym@GOTPCREL(%rip), %rax",
        "mov %rax, sym@GOTPCREL(%rip)",
        "lea sym(%rip,%rcx,2), %rax",
        "lea sym(%rax), %rdx",
        "lea sym(%rip), %eax",
        "leal sym(%rip), %rax",
        "lea sym(%rip), %rsp",
        "mov sym@GOTPCREL(%rip), %rsp",
        "mov sym@GOTPCREL(%rip), %xmm0",
        "mov sym@GOTPCREL(%rip), %eax",
        "movl sym@GOTPCREL(%rip), %rax",
    ] {
        assert!(instruction_flow(text).is_err(), "{text}");
    }
    let original = "lea local(%rip), %rax";
    for change in [
        "lea different(%rip), %rax",
        "lea local(%rip), %rcx",
        "lea 8(%rax), %rax",
        "mov local@GOTPCREL(%rip), %rax",
    ] {
        for (a, b) in [(original, change), (change, original)] {
            let mut parsed = single_instruction(a).unwrap();
            parsed.records[0].syntax = single_instruction(b).unwrap().records[0].syntax.clone();
            let mut ids = LiftIds::new(0, 1);
            let mut ops = Vec::new();
            let mut builder = BlockLifter::new(&parsed.profile, 0, 0, &mut ids, &mut ops);
            let err = super::super::native_machine_lift_dispatch::lift_instruction(
                &parsed,
                0,
                &mut builder,
            )
            .unwrap_err();
            assert!(err.reason.contains("RIP-relative syntax"), "{a} -> {b}");
            assert!(ops.is_empty());
        }
    }
}

// Exercise an actual static and its linker-produced GOT slot. MOV may be
// relaxed by the linker, so observe the GOT word independently as well.
#[cfg(all(target_arch = "x86_64", target_os = "linux", not(miri)))]
#[test]
fn native_rip_symbol_and_got_slot_match_typed_effects() {
    #[unsafe(no_mangle)]
    static address_test_symbol: u64 = 0x1357_2468_90ab_cdef;
    let (address, slot, contents, loaded): (u64, u64, u64, u64);
    // SAFETY: these fixed operands reference this binary's own static.
    // The only indirect read uses its linker-owned GOT slot, never a supplied address.
    unsafe {
        std::arch::asm!(
            "lea address_test_symbol(%rip), %r8",
            "mov address_test_symbol@GOTPCREL(%rip), %rax",
            "lea address_test_symbol@GOTPCREL(%rip), %r11",
            "mov (%r11), %rcx",
            out("r8") address, out("rax") loaded, out("r11") slot, out("rcx") contents,
            options(att_syntax, readonly, nostack, preserves_flags),
        );
    }
    assert_eq!(address, std::ptr::addr_of!(address_test_symbol) as u64);
    assert_ne!(slot, address);
    assert_eq!((contents, loaded), (address, address));
    exercise_rip_addresses(address, slot, contents);
}

fn arithmetic_flag_inputs() -> impl Iterator<Item = u128> {
    (0..=FLAGS).filter(|flags| flags & !FLAGS == 0)
}

#[test]
fn setcc_aliases_require_exact_flag_dependencies() {
    use Condition::*;
    for (suffixes, condition, required) in [
        ("e z", Equal, 1 << ZF),
        ("ne nz", NotEqual, 1 << ZF),
        ("a nbe", Above, (1 << CF) | (1 << ZF)),
        ("ae nb nc", AboveEqual, 1 << CF),
        ("b c nae", Below, 1 << CF),
        ("be na", BelowEqual, (1 << CF) | (1 << ZF)),
        ("g nle", Greater, (1 << SF) | (1 << OF) | (1 << ZF)),
        ("ge nl", GreaterEqual, (1 << SF) | (1 << OF)),
        ("l nge", Less, (1 << SF) | (1 << OF)),
        ("le ng", LessEqual, (1 << SF) | (1 << OF) | (1 << ZF)),
        ("o", Overflow, 1 << OF),
        ("no", NoOverflow, 1 << OF),
        ("s", Sign, 1 << SF),
        ("ns", NoSign, 1 << SF),
        ("p pe", Parity, 1 << PF),
        ("np po", NoParity, 1 << PF),
    ] {
        for suffix in suffixes.split_whitespace() {
            let text = format!("set{suffix} %al");
            let (opcode, code) = instruction_stream(&text).unwrap();
            assert_eq!(
                opcode,
                syntax::Opcode::X86 {
                    operation: X86Opcode::SetCondition(condition),
                    width: Some(8),
                }
            );
            for bit in [CF, PF, AF, ZF, SF, OF] {
                let mut model = Model::initialized();
                model.flags_valid &= !(1 << bit);
                let result = model.execute(&code);
                if required & (1u128 << bit) != 0 {
                    assert!(result.unwrap_err().contains("undefined x86 flag"), "{text}");
                } else {
                    result.unwrap();
                }
            }
            for flags in arithmetic_flag_inputs() {
                let set = |i| flags & (1u128 << i) != 0;
                let (c, z, s, o, p) = (set(CF), set(ZF), set(SF), set(OF), set(PF));
                let expected = match condition {
                    Equal => z,
                    NotEqual => !z,
                    Above => !c && !z,
                    AboveEqual => !c,
                    Below => c,
                    BelowEqual => c || z,
                    Greater => !z && s == o,
                    GreaterEqual => s == o,
                    Less => s != o,
                    LessEqual => z || s != o,
                    Overflow => o,
                    NoOverflow => !o,
                    Sign => s,
                    NoSign => !s,
                    Parity => p,
                    NoParity => !p,
                };
                let mut model = Model::initialized();
                model.registers.insert(PhysicalRegister::X86Flags, flags);
                model.gpr(X86Gpr::Rax, 0xface_feed_dead_beef);
                model.execute(&code).unwrap();
                assert_eq!(
                    model.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
                    0xface_feed_dead_be00 | u128::from(expected),
                    "{text} flags {flags:#x}"
                );
                assert_eq!((model.flags(), model.flags_valid), (flags, FLAGS));
            }
        }
    }
}

#[test]
fn setcc_writes_only_the_selected_register_or_memory_byte() {
    for (text, register, expected) in [
        ("setp %dl", X86Gpr::Rdx, 0x1234_5601),
        ("setnp %cl", X86Gpr::Rcx, 0x1234_5600),
        ("setp %ah", X86Gpr::Rax, 0x1234_0178),
        ("setnp %r12b", X86Gpr::R12, 0x1234_5600),
        ("setp %sil", X86Gpr::Rsi, 0x1234_5601),
    ] {
        let (_, code) = instruction_stream(text).unwrap();
        let mut model = Model::initialized();
        model.registers.insert(PhysicalRegister::X86Flags, 1 << PF);
        model.gpr(register, 0x1234_5678);
        model.execute(&code).unwrap();
        assert_eq!(
            model.registers[&PhysicalRegister::X86Gpr { name: register }],
            expected
        );
    }
    let (_, code) = instruction_stream("setne -1(%rsp,%rax,2)").unwrap();
    let mut model = Model::initialized();
    model.gpr(X86Gpr::Rsp, 0x100);
    model.gpr(X86Gpr::Rax, 2);
    model.memory.extend([(0x102, 0xaa), (0x104, 0xbb)]);
    model.execute(&code).unwrap();
    assert_eq!(
        model.memory,
        BTreeMap::from([(0x102, 0xaa), (0x103, 1), (0x104, 0xbb)])
    );
}

#[test]
fn setcc_rejects_wrong_spelling_width_and_unbound_destinations() {
    for text in [
        "sete",
        "sete %al, %bl",
        "setbad %al",
        "setw %al",
        "set %al",
        "setne $1",
        "setbe %ax",
        "setb %ecx",
        "setl %rax",
        "seto %xmm0",
        "sets %spl",
        "setc *%al",
        "setae (%eax)",
        "setne (%rip)",
        "setle x@GOTPCREL(%rip)",
        "sete %fs:0(%rax)",
        "setp (%r8,%rsp,2)",
    ] {
        assert!(instruction_stream(text).is_err(), "{text}");
    }
    let set = X86Opcode::SetCondition(Condition::Below);
    for (op, width, name) in [
        (set, None, "setb"),
        (set, Some(16), "setb"),
        (set, Some(8), "setbe"),
        (set, Some(8), "jb"),
        (X86Opcode::Push, Some(8), "setb"),
    ] {
        assert!(lift(op, width, name, &[reg(X86Gpr::Rax, 8, 0)]).is_err());
    }
}

// Compare known instruction literals on native Linux x86-64. The portable
// truth-table test above also covers combinations a CMP cannot produce.
#[cfg(all(target_arch = "x86_64", target_os = "linux", not(miri)))]
#[test]
fn native_setcc_after_cmp_matches_lifted_bytes_and_flags() {
    const SEED: u64 = 0xfeed_face_cafe_baff;
    macro_rules! check {
        ($name:literal) => {{
            let (_,code) = instruction_stream(concat!($name," %dl")).unwrap();
            let mut outputs = [0u64; FLAGS as usize + 1];
            for flags in arithmetic_flag_inputs() {
                let mut state = Model::initialized();
                state.gpr(X86Gpr::Rdx,u128::from(SEED));
                state.registers.insert(PhysicalRegister::X86Flags,flags);
                state.execute(&code).unwrap();
                outputs[flags as usize] = state.registers[&PhysicalRegister::X86Gpr{name:X86Gpr::Rdx}] as u64;
            }
            for a in 0..=255u64 {
                for b in 0..=255u64 {
                    let (before,after,actual): (u64,u64,u64);
                    // SAFETY: fixed CMP and SETcc use only declared registers.
                    // Both PUSHFQ snapshots are immediately popped into outputs.
                    unsafe {
                        std::arch::asm!(
                            "cmp al, cl",
                            "pushfq", "pop rax",
                            concat!($name, " dl"),
                            "pushfq", "pop rcx",
                            inout("rax") a => before,
                            inout("rcx") b => after,
                            inout("rdx") SEED => actual,
                        );
                    }
                    let index = (before & FLAGS as u64) as usize;
                    assert_eq!((actual, after & FLAGS as u64), (outputs[index], index as u64),
                        "{} cmp {a:#x}, {b:#x}", $name);
                }
            }
        }};
    }
    check!("sete");
    check!("setne");
    check!("setb");
    check!("setbe");
    check!("seta");
    check!("setae");
    check!("setg");
    check!("setge");
    check!("setl");
    check!("setle");
    check!("seto");
    check!("setno");
    check!("sets");
    check!("setns");
    check!("setp");
    check!("setnp");
}

#[test]
fn extending_moves_resolve_both_widths_and_preserve_flags() {
    use ExtensionKind::{SignExtend as S, ZeroExtend as Z};
    for (kind, source_bits, bits, names) in [
        (S, 8, 16, "movsbw movsb movsx"),
        (S, 8, 32, "movsbl movsb movsx"),
        (S, 8, 64, "movsbq movsb movsx"),
        (S, 16, 32, "movswl movsw movsx"),
        (S, 16, 64, "movswq movsw movsx"),
        (S, 32, 64, "movslq movsl movsx movsxd"),
        (Z, 8, 16, "movzbw movzb movzx"),
        (Z, 8, 32, "movzbl movzb movzx"),
        (Z, 8, 64, "movzbq movzb movzx"),
        (Z, 16, 32, "movzwl movzw movzx"),
        (Z, 16, 64, "movzwq movzw movzx"),
    ] {
        let src = match source_bits {
            8 => "%al",
            16 => "%ax",
            _ => "%eax",
        };
        let dst = match bits {
            16 => "%ax",
            32 => "%eax",
            _ => "%rax",
        };
        for name in names.split_whitespace() {
            // Bare MOVSX/MOVZX have no source-width suffix for a memory operand.
            let sources: &[&str] = if matches!(name, "movsx" | "movzx") {
                &[src]
            } else {
                &[src, "(%rax)"]
            };
            for &source in sources {
                let text = format!("{name} {source}, {dst}");
                let (opcode, code) =
                    instruction_stream(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
                assert_eq!(
                    opcode,
                    syntax::Opcode::X86 {
                        operation: X86Opcode::MoveExtend { kind, source_bits },
                        width: Some(bits),
                    }
                );
                let sign = 1 << (source_bits - 1);
                for n in [0, 1, sign - 1, sign, sign + 1, mask(source_bits)] {
                    let mut state = Model::initialized();
                    let old = 0xfedc_ba98_7654_3210 & !mask(source_bits) | n;
                    state.gpr(X86Gpr::Rax, old);
                    state.registers.insert(PhysicalRegister::X86Flags, FLAGS);
                    // A larger-than-requested load would touch uninitialized bytes.
                    if source != src {
                        for i in 0..source_bits / 8 {
                            state
                                .memory
                                .insert(old as u64 + u64::from(i), (n >> (8 * i)) as u8);
                        }
                    }
                    let before = state.memory.clone();
                    state.execute(&code).unwrap();
                    let extended = match (kind, source_bits) {
                        (S, 8) => n as i8 as i64 as u128,
                        (S, 16) => n as i16 as i64 as u128,
                        (S, 32) => n as i32 as i64 as u128,
                        _ => n,
                    };
                    let preserved = if bits == 16 { old & !0xffff } else { 0 };
                    let expected = preserved | (extended & mask(bits));
                    assert_eq!(
                        state.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
                        expected,
                        "{text}"
                    );
                    assert_eq!(state.memory, before);
                    assert_eq!((state.flags(), state.flags_valid), (FLAGS, FLAGS));
                }
            }
        }
    }
}

#[test]
fn extending_moves_observe_high_bytes_and_stack_relative_sources() {
    for (text, expected) in [
        ("movsbl %ah, %eax", 0xffff_ff80),
        ("movzx %ah, %ax", 0x1234_5678_abcd_0080),
        ("movzbl %cl, %eax", 0x81),
        ("movsbq %r9b, %rax", 0xffff_ffff_ffff_ff82),
        ("movzwl -10(%rsp), %eax", 0xf123),
        ("movsxd -2(%rsp,%rcx,2), %rax", 0xffff_ffff_8000_0102),
    ] {
        let (_, code) = instruction_stream(text).unwrap();
        let mut state = Model::initialized();
        state.gpr(X86Gpr::Rax, 0x1234_5678_abcd_80ff);
        state.gpr(X86Gpr::R9, 0x82);
        state.gpr(X86Gpr::Rcx, 0x81);
        state.gpr(X86Gpr::Rsp, 0x200);
        state.memory.extend([
            (0x1f6, 0x23),
            (0x1f7, 0xf1),
            (0x300, 2),
            (0x301, 1),
            (0x302, 0),
            (0x303, 0x80),
        ]);
        state.execute(&code).unwrap();
        assert_eq!(
            state.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
            expected,
            "{text}"
        );
        assert_eq!(
            state.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rsp }],
            0x200
        );
    }
}

#[test]
fn extending_moves_reject_ambiguous_illegal_or_misbound_operands() {
    for text in [
        "movzx (%rax), %eax",
        "movsx (%rax), %rax",
        "movsxd %ax, %rax",
        "movsxd %eax, %eax",
        "movzx %eax, %rax",
        "movzlq %eax, %rax",
        "movsb",
        "movsw (%rsi), (%rdi)",
        "movsd %xmm0, %xmm1",
        "movzbl %ax, %eax",
        "movzbl %al, %rax",
        "movswl %ax, %ax",
        "movzbl %al, (%rax)",
        "movzwq %xmm1, %rax",
        "movzx %rip, %rax",
        "movsbl $1, %eax",
        "movsbl *(%rax), %eax",
        "movzx %al",
        "movzx %ah, %rax",
        "movsbq %bh, %rcx",
        "movzbw %ah, %r8w",
        "movsbl %al, %esp",
        "movsxd %eax, %rsp",
        "movzbw %bl, %sp",
        "movzbl %fs:0(%rax), %eax",
        "movslq 8(%rip), %rax",
        "movsxd ref@GOTPCREL(%rip), %rax",
        "movzwq 2147483648(%rax), %rax",
        "movzbl (%rax,%rsp), %eax",
    ] {
        assert!(instruction_stream(text).is_err(), "{text}");
    }
    let op = X86Opcode::MoveExtend {
        kind: ExtensionKind::ZeroExtend,
        source_bits: 8,
    };
    let operands = [reg(X86Gpr::Rax, 8, 0), reg(X86Gpr::Rax, 32, 0)];
    for (operation, bits, spelling) in [
        (op, Some(32), "movsbl"),
        (op, None, "movzx"),
        (op, Some(64), "movzbl"),
        (op, Some(32), "mov"),
        (X86Opcode::Move, Some(32), "movzbl"),
        (
            X86Opcode::MoveExtend {
                kind: ExtensionKind::Truncate,
                source_bits: 8,
            },
            Some(32),
            "movzbl",
        ),
        (
            X86Opcode::MoveExtend {
                kind: ExtensionKind::ZeroExtend,
                source_bits: 16,
            },
            Some(32),
            "movzbl",
        ),
    ] {
        assert!(lift(operation, bits, spelling, &operands).is_err());
    }
}

const IMUL_WORDS: [u64; 17] = [
    0,
    1,
    2,
    u64::MAX,
    u64::MAX - 1,
    0x7fff,
    0x8000,
    0xffff,
    0x1_0000,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    0x8000_0000_0000_0001,
    0xfeed_5eed_dead_beef,
];

fn imul_result(code: &[MachineInstruction], a: u64, b: u64) -> (u64, u8, u8) {
    let mut state = Model::initialized();
    state.gpr(X86Gpr::Rax, a.into());
    state.gpr(X86Gpr::Rdi, b.into());
    state.registers.insert(PhysicalRegister::X86Flags, FLAGS);
    state.flags_valid = 0;
    state.execute(code).unwrap();
    assert_eq!(state.flags_valid, (1 << CF) | (1 << OF));
    for i in [PF, AF, ZF, SF] {
        assert!(state.register(flag(i)).is_err());
    }
    let gpr = |name| state.registers[&PhysicalRegister::X86Gpr { name }] as u64;
    assert_eq!(gpr(X86Gpr::Rdi), b);
    (
        gpr(X86Gpr::Rax),
        state.register(flag(CF)).unwrap() as u8,
        state.register(flag(OF)).unwrap() as u8,
    )
}

#[test]
fn imul_truncates_signed_products_and_preserves_only_required_upper_bits() {
    for (text, bits) in [
        ("imul %rdi, %rax", 64),
        ("imul %edi, %eax", 32),
        ("imulw %di, %ax", 16),
    ] {
        let (op, code) = instruction_stream(text).unwrap();
        assert_eq!(
            op,
            syntax::Opcode::X86 {
                operation: X86Opcode::SignedMultiply,
                width: Some(bits),
            }
        );
        for a in IMUL_WORDS {
            for b in IMUL_WORDS {
                // Independent mathematical signed product and range check.
                let signed = |n: u64| match bits {
                    16 => i128::from(n as i16),
                    32 => i128::from(n as i32),
                    _ => i128::from(n as i64),
                };
                let p = signed(a) * signed(b);
                let bound = 1i128 << (bits - 1);
                let overflow = u8::from(!(-bound..bound).contains(&p));
                let out = match bits {
                    16 => (a & !0xffff) | u64::from(p as u16),
                    32 => u64::from(p as u32),
                    _ => p as u64,
                };
                assert_eq!(
                    imul_result(&code, a, b),
                    (out, overflow, overflow),
                    "{text} {a:#x} {b:#x}"
                );
            }
        }
    }
}

#[test]
fn imul_reads_inputs_before_aliasing_writes_and_honors_signed_immediates() {
    for (text, a, b, expected, overflow) in [
        ("imul %rax, %rax", 17, 0, 289, 0),
        ("imul $-7, %rax", 3, 0, (-21i64) as u64, 0),
        (
            "imulq $-2147483648, %rdi, %rax",
            7,
            2,
            (-4294967296i64) as u64,
            0,
        ),
        (
            "imull $-1, %edi, %eax",
            u64::MAX,
            0x8000_0000,
            0x8000_0000,
            1,
        ),
        ("imulw $65535, %di, %ax", 0xface_0000, 3, 0xface_fffd, 0),
    ] {
        let (_, code) = instruction_stream(text).unwrap();
        assert_eq!(
            imul_result(&code, a, b),
            (expected, overflow, overflow),
            "{text}"
        );
    }
    for (text, expected) in [
        ("imul 1(%rax), %rax", (-512i64) as u64),
        ("imulq $-3, 1(%rax), %rax", 6),
    ] {
        let (_, code) = instruction_stream(text).unwrap();
        let mut state = Model::initialized();
        state.gpr(X86Gpr::Rax, 256);
        state.memory.extend((257..).zip((-2i64).to_le_bytes()));
        let memory = state.memory.clone();
        state.execute(&code).unwrap();
        assert_eq!(state.memory, memory);
        assert_eq!(
            state.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rax }],
            u128::from(expected)
        );
        assert_eq!(state.flags_valid, (1 << CF) | (1 << OF));
    }
}

#[test]
fn imul_refuses_wide_pair_forms_bad_widths_and_unbound_sources() {
    for text in [
        "imul",
        "imul %rax",
        "imulq (%rdi)",
        "imulb %al",
        "imul %al, %bl",
        "imul %ah, %r9b",
        "imulb %al, %bl",
        "imulq %edi, %eax",
        "imul %di, %eax",
        "imul %xmm1, %rax",
        "imul %rdi, %rsp",
        "imul %di, %sp",
        "imul %edi, %esp",
        "imul %rax, (%rdi)",
        "imul (%rax), (%rdi)",
        "imul %rdi, %rax, %rax",
        "imul $1, $2, %rax",
        "imul $1, %rax, %rdi, %rsi",
        "imul $2147483648, %rax",
        "imulq $-2147483649, %rdi, %rax",
        "imulw $65536, %ax",
        "imull $4294967296, %eax",
        "imul *(%rax), %rdi",
        "imul 8(%rip), %rdi",
        "imul %gs:0(%rax), %rax",
        "imul $unbound, %rdi",
        "imul (%r8,), %rax",
        "imul (%r10,,1), %rax",
        "imul $0B, %rax",
        "imul -0b, %rax",
        "imul ref@GOTPCREL(%rip), %rax",
        "imul 1(%rdi,%rsp,2), %rax",
    ] {
        assert!(instruction_stream(text).is_err(), "{text}");
    }
    let multiply = X86Opcode::SignedMultiply;
    let args = [reg(X86Gpr::Rdi, 64, 0), reg(X86Gpr::Rax, 64, 0)];
    for (op, width, name) in [
        (multiply, None, "imul"),
        (multiply, Some(32), "imul"),
        (multiply, Some(64), "imull"),
        (multiply, Some(64), "mul"),
        (X86Opcode::Move, Some(64), "imulq"),
    ] {
        assert!(lift(op, width, name, &args).is_err());
    }
}

// A local hardware differential control using static instructions only.
// The four architecturally undefined flags are intentionally unobserved.
#[cfg(all(target_arch = "x86_64", target_os = "linux", not(miri)))]
#[test]
fn native_imul_matches_lifted_destination_carry_and_overflow() {
    macro_rules! check {
        ($text:literal) => {{
            let (_, code) = instruction_stream($text).unwrap();
            for a in IMUL_WORDS {
                for b in IMUL_WORDS {
                    let mut out = a;
                    let (cf, of): (u8, u8);
                    // SAFETY: fixed register-only instructions, with all
                    // inputs, outputs and flag clobbers declared to rustc.
                    unsafe {
                        std::arch::asm!(
                            $text, "setc {cf}", "seto {of}",
                            cf = lateout(reg_byte) cf, of = lateout(reg_byte) of,
                            inout("rax") out, in("rdi") b,
                            options(att_syntax, nostack, nomem),
                        );
                    }
                    assert_eq!(imul_result(&code, a, b), (out, cf, of), "{} {a:#x} {b:#x}", $text);
                }
            }
        }};
    }
    check!("imul %rdi, %rax");
    check!("imul %edi, %eax");
    check!("imulw %di, %ax");
    check!("imul $-7, %rax");
    check!("imulq $-2147483648, %rdi, %rax");
    check!("imull $-1, %edi, %eax");
    check!("imulw $-7, %di, %ax");
}

#[test]
fn constant_stack_adjustments_preserve_order_and_flags() {
    for text in ["push %rsp", "pushw %sp", "push %sp", "pushq (%rsp)", "pushw (%rsp)", "pushq $-128"] {
        let (_, code) = instruction_stream(text).unwrap();
        let mut model = Model::initialized();
        let old = 0x100f;
        model.gpr(X86Gpr::Rsp, old);
        model.registers.insert(PhysicalRegister::X86Flags, FLAGS);
        for i in 0..8 {
            model.memory.insert(old as u64 + i, 0x85);
        }
        let bits = if text.starts_with("pushw") || text.ends_with(" %sp") { 16 } else { 64 };
        let value = if text.contains('(') { 0x8585_8585_8585_8585u128 }
            else if text.contains('$') { (-128i128) as u128 } else { old };
        model.execute(&code).unwrap();
        assert_eq!(model.flags(), FLAGS);
        assert_eq!(model.register(rsp()).unwrap(), old - u128::from(bits / 8));
        model.gpr(X86Gpr::Rcx, mask(64));
        let (_, pop) = instruction_stream(if bits == 16 { "pop %cx" } else { "popq %rcx" }).unwrap();
        model.execute(&pop).unwrap();
        assert_eq!(model.register(rsp()).unwrap(), old);
        assert_eq!(model.flags(), FLAGS);
        assert_eq!(model.registers[&PhysicalRegister::X86Gpr { name: X86Gpr::Rcx }],
            (mask(64) & !mask(bits)) | (value & mask(bits)));
    }
    for op in ["addq", "subq"] {
        for n in [i32::MIN, -129, -1, 0, 127, 128, i32::MAX] {
            let (_, code) = instruction_stream(&format!("{op} ${n},%rsp")).unwrap();
            for old in [0, 8, 0xfff8, 1 << 63, mask(64)] {
                let mut model = Model::initialized();
                model.gpr(X86Gpr::Rsp, old);
                model.execute(&code).unwrap();
                let expected = expected_arithmetic(old, n as u128 & mask(64), 64, op == "subq");
                assert_eq!((model.register(rsp()).unwrap(), model.flags()), expected);
            }
        }
    }
    for invalid in ["pushl %eax", "push %eax", "pop (%rsp)", "pop %rsp", "popw %sp",
                    "addq %rax,%rsp", "sub $1,%esp", "pushq $2147483648", "retw", "ret $8"] {
        assert!(instruction_flow(invalid).is_err(), "{invalid}");
    }
}

// Kept distinct from authored inputs. The separately invoked hardware probe
// records its own environment and pins. Replay reads its data, never its ELF.
#[test]
#[ignore = "requires OCORE_X86_STACK_REPORT and its SHA256 from stack_oracle.py"]
fn replay_pinned_x86_stack_observations() {
    use super::super::native_machine_ir::ReturnMechanism;
    use sha2::{Digest, Sha256};
    use std::{env, fs, path::PathBuf};
    let path = PathBuf::from(env::var_os("OCORE_X86_STACK_REPORT").expect("missing stack report"));
    let report = fs::read(&path).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&report)), env::var("OCORE_X86_STACK_REPORT_SHA256").unwrap());
    let report: serde_json::Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(report["status"], "STACK_ORACLE_MATCH");
    assert_eq!(report["host"]["isa"], "x86_64");
    assert_eq!(report["row_format"], "<16Q");
    assert_eq!(report["flag_mask"], FLAGS as u64);
    assert_eq!(report["cases"], 1650);
    assert_eq!(report["negative_controls"].as_array().unwrap().len(), 12);
    assert!(report["failures"].as_array().unwrap().is_empty());
    let read = |name: &str| {
        let input = path.with_file_name(name).canonicalize().unwrap();
        let data = fs::read(&input).unwrap();
        let pins = report["files"].as_array().unwrap().iter().filter(|pin| pin["path"] == input.to_str().unwrap()).collect::<Vec<_>>();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0]["bytes"], data.len());
        assert_eq!(pins[0]["sha256"], hex::encode(Sha256::digest(&data)));
        data
    };
    let workload = read("inputs.json");
    assert_eq!(hex::encode(Sha256::digest(&workload)), "120563314b977577a684e0fbdbfa02e026b34fa7d3ee527a2bdb6124adbbea5d");
    let inputs: Vec<serde_json::Value> = serde_json::from_slice(&workload).unwrap();
    let bytes = read("hardware.stdout");
    assert_eq!(inputs.len(), 1650);
    assert_eq!(bytes.len(), inputs.len() * 128);
    let mut counts = BTreeMap::new();
    for (case, row) in inputs.iter().zip(bytes.chunks_exact(128)) {
        let text = case[0].as_str().unwrap();
        *counts.entry(text).or_insert(0) += 1;
        let (_, flow, code) = instruction_flow(text).unwrap();
        let word = |n: usize| u64::from_le_bytes(row[8*n..8*n+8].try_into().unwrap());
        let mut state = Model::initialized();
        state.gpr(X86Gpr::Rsp, word(0).into());
        state.registers.insert(PhysicalRegister::X86Flags, word(2).into());
        state.gpr(X86Gpr::Rax, word(4).into());
        state.gpr(X86Gpr::Rcx, word(6).into());
        let memory = |start: usize| (0..24usize).map(|i| (word(0) - 8 + i as u64, row[start * 8 + i])).collect::<BTreeMap<u64,u8>>();
        state.memory = memory(8);
        state.execute(&code).unwrap();
        assert_eq!(state.register(rsp()).unwrap(), u128::from(word(1)), "{text}");
        assert_eq!(state.flags_valid & FLAGS, FLAGS);
        assert_eq!(state.flags(), u128::from(word(3)) & FLAGS, "{text}");
        for (name,n) in [(X86Gpr::Rax,5),(X86Gpr::Rcx,7)] {
            assert_eq!(state.registers[&PhysicalRegister::X86Gpr { name }], u128::from(word(n)), "{text}");
        }
        assert_eq!(state.memory, memory(11), "{text}");
        if text == "ret" {
            let LiftFlow::ReturnTo { target, mechanism: ReturnMechanism::X86NearRet } = flow else {
                panic!("missing computed near return")
            };
            assert_eq!(state.value(target.id).unwrap(), (64, word(15).into()));
            assert_eq!(word(14), word(15));
        } else {
            assert_eq!(flow, LiftFlow::Continue);
        }
    }
    assert_eq!(counts.remove("ret"), Some(18));
    assert_eq!(counts.len(), 34);
    assert!(counts.values().all(|&n| n == 48));
}
#[test]
fn fixed_frame_lift_restores_original_rbp_sp_and_return_word() {
    use super::super::native_machine_asm_unit::tests::frame_fixture;
    use super::super::native_machine_ir::MachineControl;
    use X86Gpr::*;
    for restore in ["mov %rbp,%rsp", "movq %RbP, %RSP"] {
        assert!(instruction_flow(restore).is_err());
        let f = frame_fixture(&[
            "push %rbp",
            "mov %rsp,%rbp",
            "sub $16,%rsp",
            "mov %rdi,-8(%rbp)",
            "push %rdi",
            "pop %rax",
            "mov 8(%rsp),%rax",
            restore,
            "pop %rbp",
            "ret",
        ]);
        let built = f.construct().unwrap();
        let block = &built.unit.bodies[0].contract.blocks[0];
        let MachineControl::ReturnTo { target, .. } = block.terminator.control else {
            panic!("expected return")
        };
        for (entry, bp, argument, word) in [
            (0x108u64, 0x1000, 1, 0x2000u64),
            (0x808, u64::MAX, 0x87654321abcdef01, 0x4d50),
        ] {
            let mut model = Model::initialized();
            for (reg, value) in [(Rsp, entry), (Rbp, bp), (Rdi, argument)] {
                model.gpr(reg, u128::from(value));
            }
            for (i, byte) in word.to_le_bytes().into_iter().enumerate() {
                model.memory.insert(entry + i as u64, byte);
            }
            model.execute(&block.instructions).unwrap();
            for (reg, value) in [(Rsp, entry + 8), (Rbp, bp), (Rax, argument)] {
                assert_eq!(
                    model.registers[&PhysicalRegister::X86Gpr { name: reg }],
                    u128::from(value)
                );
            }
            assert_eq!(model.value(target).unwrap(), (64, u128::from(word)));
            assert_eq!(
                model.flags(),
                expected_arithmetic(u128::from(entry - 8), 16, 64, true).1
            );
        }
    }
}

fn divide_stream(text: &str) -> Result<Vec<MachineInstruction>, String> {
    use super::super::native_machine_lift_dispatch::lift_body_instruction;
    let parsed = single_instruction(text)?;
    let mut ids = LiftIds::new(0, 1);
    let mut code = Vec::new();
    let mut b = BlockLifter::new(&parsed.profile, 0, 0, &mut ids, &mut code);
    let flow = lift_body_instruction(&parsed, 0, &mut b).map_err(|err| err.to_string())?;
    assert_eq!(flow, LiftFlow::Continue);
    Ok(code)
}

// A failed instruction leaves all architecturally visible inputs unchanged.
// No host divide instruction is needed to exercise the error paths here.
fn divided(text: &str, inputs: [u64; 3]) -> Option<(u64, u64)> {
    use X86Gpr::*;
    let code = divide_stream(text).unwrap();
    let mut state = Model::initialized();
    for (reg, value) in [Rax, Rdx, Rcx].into_iter().zip(inputs) {
        state.gpr(reg, value.into());
    }
    state.registers.insert(PhysicalRegister::X86Flags, 0x810);
    let before = state.registers.clone();
    let result = state.execute(&code);
    assert!(state.memory.is_empty());
    if let Err(reason) = result {
        assert_eq!(reason, "#DE");
        assert_eq!(state.registers, before);
        assert_eq!(state.flags_valid, FLAGS);
        return None;
    }
    assert_eq!(state.flags_valid, 0);
    let read = |name| state.registers[&PhysicalRegister::X86Gpr { name }] as u64;
    assert_eq!(read(Rcx), inputs[2]);
    Some((read(Rax), read(Rdx)))
}

#[test]
fn x86_signed_double_word_extension_preserves_flags_and_zeroes_only_edx_high_half() {
    for (text, n) in [("cdq", 32), ("cltd", 32), ("cqo", 64), ("cqto", 64)] {
        let (_, code) = instruction_stream(text).unwrap();
        for low in [
            0,
            1,
            0x8000_0000,
            0xffff_ffff,
            1u128 << 63,
            u128::from(u64::MAX),
        ] {
            let mut state = Model::initialized();
            state.gpr(X86Gpr::Rax, low);
            state.gpr(X86Gpr::Rdx, 123);
            state.registers.insert(PhysicalRegister::X86Flags, FLAGS);
            state.execute(&code).unwrap();
            assert_eq!(state.register(dividend_word(X86Gpr::Rax, 64)).unwrap(), low);
            assert_eq!(
                state.register(dividend_word(X86Gpr::Rdx, 64)).unwrap(),
                if low & (1 << (n - 1)) == 0 {
                    0
                } else {
                    mask(n)
                }
            );
            assert_eq!((state.flags(), state.flags_valid), (FLAGS, FLAGS));
            #[cfg(all(target_arch = "x86_64", not(miri)))]
            {
                let high: u64;
                // SAFETY: These sign extensions touch only the declared registers,
                // never access memory and cannot raise a divide fault.
                unsafe {
                    if n == 32 {
                        std::arch::asm!("cdq", in("rax") low as u64, lateout("rdx") high,
                            options(nostack, nomem, preserves_flags));
                    } else {
                        std::arch::asm!("cqo", in("rax") low as u64, lateout("rdx") high,
                            options(nostack, nomem, preserves_flags));
                    }
                }
                assert_eq!(
                    state.register(dividend_word(X86Gpr::Rdx, 64)).unwrap(),
                    u128::from(high)
                );
            }
        }
    }
}

#[test]
fn divide_success_traps_widths_and_aliases_are_distinct() {
    for (s, u, bits) in [
        ("idiv %ecx", "divl %ecx", 32),
        ("idivq %rcx", "div %rcx", 64),
    ] {
        let max = mask(bits) as u64;
        let min = 1u64 << (bits - 1);
        for form in [s, u] {
            assert!(instruction_stream(form).is_err());
            assert_eq!(divided(form, [7, 0, 0]), None);
            assert_eq!(divided(form, [7, 0, 3]), Some((2, 1)));
        }
        assert_eq!(divided(s, [max - 6, max, 3]), Some((max - 1, max)));
        assert_eq!(divided(s, [7, 0, max - 2]), Some((max - 1, 1)));
        assert_eq!(divided(s, [min, max, 1]), Some((min, 0)));
        assert_eq!(divided(s, [min, max, max]), None);
        assert_eq!(divided(s, [min, 0, 1]), None);
        assert_eq!(divided(s, [0, min, max]), None);
        assert_eq!(divided(u, [max, 0, 1]), Some((max, 0)));
        assert_eq!(divided(u, [0, 1, 1]), None);
        assert_eq!(divided(u, [max, max - 1, max]), Some((max, max - 1)));
    }
    assert_eq!(divided("div %rax", [9, 0, 5]), Some((1, 0)));
    assert_eq!(
        divided("idiv %edx", [0xffff_fffa, u64::MAX, 2]),
        Some((6, 0))
    );
    assert_eq!(divided("div %rdx", [9, 1, 5]), None);
    for bad in [
        "divb %al",
        "div %cl",
        "idiv %cx",
        "div %rax,%rcx",
        "cqo %rcx",
        "divl %rax",
        "idivq (%rsp)",
        "idivq\u{a0}%rcx",
    ] {
        assert!(divide_stream(bad).is_err(), "{bad}");
    }
}

// Offline replay of a pinned, independent Linux/x86-64 hardware report.
// Read only the saved data. Never dispatch commands or binaries from it.
#[test]
#[ignore = "requires OCORE_X86_DIVIDE_REPORT and its SHA256 from the independent native probe"]
fn replay_pinned_x86_divide_observations() {
    use sha2::{Digest, Sha256};
    use std::{env, fs};
    let raw = fs::read(env::var_os("OCORE_X86_DIVIDE_REPORT").unwrap()).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        env::var("OCORE_X86_DIVIDE_REPORT_SHA256").unwrap()
    );
    let report: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(report["schema"], "x86-divide-alias-hardware-probe/v1");
    assert_eq!(report["status"], "OBSERVED");
    assert_eq!(report["host_probe_only"], true);
    assert_eq!(report["generated_code_tested"], false);
    assert_eq!(report["compiler_semantics_qualified"], false);
    assert_eq!(report["binary_negative_controls"], 2);
    assert_eq!(report["observation_negative_controls"], 2652);
    assert_eq!(report["failures"], serde_json::json!([]));
    assert_eq!(
        report["register_order"],
        serde_json::json!([
            "signal",
            "si_code",
            "trapno",
            "site",
            "si_addr_matches_rip",
            "arithmetic_flags_on_signal",
            "rax",
            "rdx",
            "rcx"
        ])
    );
    // Freeze the actual stimuli independently of paths, labels and outcomes.
    let mut workload = Sha256::new();
    let mut counts = [[0; 3]; 4];
    let mut seen = std::collections::BTreeSet::new();
    for row in report["cases"].as_array().unwrap() {
        assert_eq!(row["matched"], true);
        assert_eq!(row["expected"], row["observed"]);
        assert_eq!(row["expected_status"], row["status"]);
        assert_eq!(row["stderr"], "");
        let (op, prefix, index) = match row["form"].as_str().unwrap() {
            "u32" => ("div", "e", 0),
            "u64" => ("div", "r", 1),
            "i32" => ("idiv", "e", 2),
            "i64" => ("idiv", "r", 3),
            other => panic!("unexpected form {other}"),
        };
        let (suffix, alias, input) = match row["register"].as_str().unwrap() {
            "rcx" => ("cx", 0, 2),
            "rax" => ("ax", 1, 0),
            "rdx" => ("dx", 2, 1),
            _ => panic!("unexpected divisor register"),
        };
        let form = format!("{op} %{prefix}{suffix}");
        let site = (index + 1 + 4 * alias) as u64;
        assert!(seen.insert((site, row["name"].as_str().unwrap())));
        let arg = |i: usize| row["argv"][i].as_str().unwrap();
        assert_eq!(arg(1), site.to_string());
        let inputs =
            [2, 3, 4].map(|i| u64::from_str_radix(arg(i).strip_prefix("0x").unwrap(), 16).unwrap());
        workload.update(site.to_le_bytes());
        for input in inputs {
            workload.update(input.to_le_bytes());
        }
        let bytes = hex::decode(row["stdout"].as_str().unwrap()).unwrap();
        assert_eq!(bytes.len(), 72);
        let actual: Vec<_> = bytes
            .chunks_exact(8)
            .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
            .collect();
        assert_eq!(row["observed"], serde_json::json!(actual));
        let kind = match row["kind"].as_str().unwrap() {
            "retired" => 0,
            "zero" => 1,
            "overflow" => 2,
            _ => panic!("unexpected outcome"),
        };
        counts[index][kind] += 1;
        match divided(&form, inputs) {
            Some((q, r)) => {
                assert_eq!(kind, 0);
                assert_eq!(row["status"], 0);
                assert_eq!(actual, [0, 0, 0, 0, 0, 0, q, r, inputs[2]]);
            }
            None => {
                assert_eq!(
                    kind,
                    if inputs[input] & (if site % 2 == 1 { 0xffff_ffff } else { u64::MAX }) == 0 {
                        1
                    } else {
                        2
                    }
                );
                assert_eq!(row["status"], 136);
                assert_eq!(
                    actual,
                    [8, 1, 0, site, 1, 0x810, inputs[0], inputs[1], inputs[2]]
                );
            }
        }
    }
    assert_eq!(
        hex::encode(workload.finalize()),
        "d84ccbff71b373f246b4a73b67cdf77ad7bfdfe75b841d21b42e41bc4b70d378"
    );
    assert_eq!(
        counts,
        [[12, 10, 14], [12, 10, 14], [29, 14, 23], [29, 14, 23]]
    );
}

// Test only the primitive, with no assumption of a real stack or ABI entry.
fn repeat_observation(n: u64, k: u64, rax: u64) -> Vec<u8> {
    use X86Gpr::*;
    const START: u64 = 0x1000;
    assert!((1..=288).contains(&n) && k <= n);
    let code = divide_stream("rep stosb").unwrap();
    let mut model = Model::initialized();
    model.registers.insert(PhysicalRegister::X86Flags, 0x810);
    model.gpr(Rcx, n.into());
    model.gpr(Rax, rax.into());
    model.gpr(Rdi, START.into());
    for x in START - 16..START + 304 {
        model.memory.insert(x, 0x5a);
    }
    let mut bytes = Vec::new();
    let mut snapshot = |m: &Model, fault: bool| {
        let read = |name| m.registers[&PhysicalRegister::X86Gpr { name }] as u64;
        let header = if fault { [11u64, 2, 14, 1, 1] } else { [0; 5] };
        assert_eq!(m.flags_valid, FLAGS);
        for word in
            header
                .into_iter()
                .chain([m.flags() as u64, read(Rax), read(Rdi) - START, read(Rcx)])
        {
            bytes.extend(word.to_le_bytes());
        }
        assert_eq!(m.memory.len(), 320);
        bytes.extend(m.memory.values());
    };
    if k < n {
        model.repeat_stop = Some(START + k);
        assert_eq!(model.execute(&code).unwrap_err(), "restart");
        snapshot(&model, true);
        // Mark the completed prefix. Re-executing the same site must resume
        // with the residual RCX and RDI, without touching the prefix again.
        for x in START..START + k {
            model.memory.insert(x, 0x7b);
        }
        model.repeat_stop = None;
        model.values.clear();
    }
    model.execute(&code).unwrap();
    snapshot(&model, false);
    bytes
}

#[test]
fn repeat_stosb_preserves_flags_and_every_completed_prefix() {
    assert!(instruction_stream("rep stosb").is_err());
    for n in [1, 3, 8, 12, 16, 20, 64, 128, 288] {
        for k in 0..=n {
            let rax = 0xbadc_0ffe_edca_fea5;
            let bytes = repeat_observation(n, k, rax);
            assert_eq!(bytes.len(), if k == n { 392 } else { 784 });
            for (index, chunk) in bytes.chunks_exact(392).enumerate() {
                let fault = index == 0 && k < n;
                let done = if fault { k } else { n };
                let words = chunk[40..72]
                    .chunks_exact(8)
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                    .collect::<Vec<_>>();
                assert_eq!(words, [0x810, rax, done, n - done]);
                let mut expected = [0x5a; 320];
                expected[16..16 + done as usize].fill(0xa5);
                if !fault && k < n {
                    expected[16..16 + k as usize].fill(0x7b);
                }
                assert_eq!(&chunk[72..], expected);
            }
        }
    }
}

// Replay only the pinned data. No executable, path or command in this report
// is dispatched. The host fault headers are an independent Linux observation,
// not a claim that O-core already provides a page fault or signal handler.
#[test]
#[ignore = "requires OCORE_X86_STOSB_REPORT and its SHA256 from the independent native probe"]
fn replay_pinned_stosb_observations() {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{env, fs};
    let bytes = fs::read(env::var_os("OCORE_X86_STOSB_REPORT").unwrap()).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        env::var("OCORE_X86_STOSB_REPORT_SHA256").unwrap()
    );
    let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["schema"], "x86-stosb-restart-probe/v1");
    assert_eq!(report["status"], "OBSERVED");
    assert_eq!(report["failures"], json!([]));
    assert_eq!(report["host_probe_only"], true);
    assert_eq!(report["generated_code_tested"], false);
    assert_eq!(report["compiler_semantics_qualified"], false);
    assert_eq!(report["binary_negative_controls"], 2);
    assert_eq!(report["observation_negative_controls"], 9408);
    assert_eq!(
        report["register_order"],
        json!([
            "signal",
            "si_code",
            "trapno",
            "site",
            "si_addr_at_boundary",
            "arithmetic_flags_and_df",
            "rax",
            "rdi_delta",
            "rcx"
        ])
    );
    let mut workload = Sha256::new();
    let (mut normal, mut restarted) = (0, 0);
    for row in report["cases"].as_array().unwrap() {
        let [n, k, rax] = ["count", "prefix", "rax"].map(|f| row[f].as_u64().unwrap());
        for x in [n, k, rax] {
            workload.update(x.to_le_bytes());
        }
        assert_eq!(
            row["argv"],
            json!([
                report["probe"]["path"],
                n.to_string(),
                k.to_string(),
                format!("0x{rax:x}")
            ])
        );
        assert_eq!(row["status"], 0);
        assert_eq!(row["stderr"], "");
        assert_eq!(row["matched"], true);
        let actual = hex::decode(row["stdout"].as_str().unwrap()).unwrap();
        let words = actual
            .chunks_exact(8)
            .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(row["observed"], json!(words));
        assert_eq!(actual, repeat_observation(n, k, rax));
        if n == k {
            normal += 1;
        } else {
            restarted += 1;
        }
    }
    assert_eq!((normal, restarted), (20, 86));
    assert_eq!(
        report["summary"],
        json!({"normal":normal,"restarted":restarted})
    );
    let digest = hex::encode(workload.finalize());
    assert_eq!(
        digest,
        "1688c4231564a0687f67c063059ca73df319a0a35b73763973ca9e7dbd5bd4e3"
    );
    assert_eq!(report["workload_sha256"], digest);
}

#[test]
fn cmovb_reads_only_carry_and_preserves_every_flag_and_other_register() {
    use X86Gpr::*;
    for (text, src, dst) in [
        ("cmovb %rax, %rbx", Rax, Rbx),
        ("cmovbq %r9,%r15", R9, R15),
        ("cmovb %r10,%r10", R10, R10),
        ("cmovb %rsp,%r11", Rsp, R11),
    ] {
        let (op, code) = instruction_stream(text).unwrap();
        assert_eq!(
            op,
            syntax::Opcode::X86 {
                operation: X86Opcode::MoveIfBelow,
                width: Some(64)
            }
        );
        for flags in arithmetic_flag_inputs() {
            let mut state = Model::initialized();
            state.gpr(dst, 0x1234_5678_9abc_def0);
            state.gpr(src, 0xffff_ffff_0000_0010);
            state.registers.insert(PhysicalRegister::X86Flags, flags);
            let mut expected = state.registers.clone();
            if flags & (1 << CF) != 0 {
                expected.insert(
                    PhysicalRegister::X86Gpr { name: dst },
                    0xffff_ffff_0000_0010,
                );
            }
            let mut missing = state.clone();
            missing.flags_valid &= !(1 << CF);
            assert!(missing
                .execute(&code)
                .unwrap_err()
                .contains("undefined x86 flag"));
            state.flags_valid = 1 << CF;
            state.execute(&code).unwrap();
            assert_eq!(state.registers, expected, "{text} {flags:#x}");
            assert_eq!(state.flags_valid, 1 << CF);
            assert!(state.memory.is_empty());
        }
    }
}

#[test]
fn cmovb_rejects_wrong_condition_width_access_or_selected_operands() {
    use super::super::native_machine_lift_dispatch::lift_instruction;
    use X86Gpr::*;
    for text in [
        "cmovb",
        "cmovb %rax",
        "cmovb %rax,%rbx,%rcx",
        "cmovb %eax,%ebx",
        "cmovbq %eax,%rbx",
        "cmovb %ax,%bx",
        "cmovb %al,%bl",
        "cmovbl %rax,%rbx",
        "cmovb %rip,%rax",
        "cmovb %xmm0,%rax",
        "cmovb %rax,%rsp",
        "cmovb $4,%rax",
        "cmovb (%rdi),%rax",
        "cmovb %rax,(%rbx)",
        "cmovb %fs:48,%rax",
        "cmovb foo(%rip),%rax",
        "cmovbe %rax,%rbx",
        "cmovae %rax,%rbx",
        "cmov %rax,%rbx",
        "lock cmovb %rax,%rbx",
    ] {
        assert!(single_instruction(text).is_err(), "{text}");
    }
    let op = X86Opcode::MoveIfBelow;
    let pair = [reg(Rax, 64, 0), reg(Rbx, 64, 0)];
    for (edited, width, text) in [
        (op, None, "cmovb"),
        (op, Some(32), "cmovbq"),
        (op, Some(64), "cmovbe"),
        (op, Some(64), "movq"),
        (X86Opcode::Move, Some(64), "cmovb"),
        (X86Opcode::Move, Some(64), "CMOVB"),
        (op, Some(64), "cmovb %rbx,%rax"),
    ] {
        assert!(lift(edited, width, text, &pair).is_err());
    }
    for bad in [
        reg(Rax, 64, 1),
        reg(Rax, 32, 0),
        imm(0),
        mem(0, Some(Rdi), None, 1),
    ] {
        assert!(lift(op, Some(64), "cmovb", &[bad, reg(Rbx, 64, 0)]).is_err());
    }
    let p = profile();
    let mut parsed = single_instruction("cmovb %rax,%rbx").unwrap();
    let syntax::Syntax::Instruction { operands, .. } = &mut parsed.records[0].syntax else {
        panic!()
    };
    operands.swap(0, 1);
    let mut ids = LiftIds::new(0, 1);
    let mut code = Vec::new();
    let mut b = BlockLifter::new(&p, 0, 0, &mut ids, &mut code);
    assert!(lift_instruction(&parsed, 0, &mut b).is_err());
    assert!(code.is_empty());
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", not(miri)))]
#[test]
fn native_cmovb_after_unsigned_compare_matches_lifted_value_and_flags() {
    let (_, code) = instruction_stream("cmovb %rax,%rcx").unwrap();
    let values = [0, 1, 255, 256, 1u64 << 32, 1 << 63, u64::MAX];
    for src in values {
        for dst in values {
            let (before, after, result): (u64, u64, u64);
            // SAFETY: fixed register-only operations with balanced flag snapshots.
            unsafe {
                std::arch::asm!(
                    "cmp rax, rcx",
                    "pushfq", "pop {before}",
                    "cmovb rcx, rax",
                    "pushfq", "pop {after}",
                    before = out(reg) before, after = out(reg) after,
                    in("rax") src, inout("rcx") dst => result,
                );
            }
            let mut state = Model::initialized();
            state.gpr(X86Gpr::Rax, src.into());
            state.gpr(X86Gpr::Rcx, dst.into());
            state
                .registers
                .insert(PhysicalRegister::X86Flags, u128::from(before) & FLAGS);
            state.execute(&code).unwrap();
            assert_eq!(result, src.min(dst));
            assert_eq!(
                state.register(dividend_word(X86Gpr::Rcx, 64)).unwrap(),
                u128::from(result)
            );
            assert_eq!(
                (state.flags(), state.flags_valid),
                (u128::from(after) & FLAGS, FLAGS)
            );
        }
    }
}

#[path = "native_machine_x86_moves_tests.rs"]
mod string_moves;
