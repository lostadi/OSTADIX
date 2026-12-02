//! The rules this lowering applies and the differences it declares against the
//! default native emitter, each with its observability class.
//!
//! The tables are fixed before any execution result. Changing a recipe changes
//! the ledger hash, and `LOWERING_ID` must then change too.

use serde::Serialize;
use sha2::{Digest, Sha256};

/// How a rule's effect can be observed when two routes are compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Observability {
    /// The value at its width equals the reference value.
    Exact,
    /// Only the trap class is compared, not the trapping instruction.
    TrapClass,
    /// The rule emits no code.
    NotObservable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LedgerRule {
    pub id: &'static str,
    pub class: Observability,
    pub meaning: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Difference {
    pub id: &'static str,
    pub name: &'static str,
    pub meaning: &'static str,
}

pub const WIDTH_MASK: &str = "width.mask";
pub const SIGN_VIEW: &str = "sign.view";
pub const SIGNED_ORDER: &str = "signed.order";
pub const ENTRY_MASK: &str = "entry.mask";
pub const SHIFT_COUNT_MASK: &str = "shift.count_mask";
pub const DIV_ZERO_TRAP: &str = "div.zero_trap";
pub const DIV_SIGNED_MIN_NEG1: &str = "div.signed_min_neg1";
pub const I1_MASK: &str = "i1.mask";
pub const SELECT_DIAMOND: &str = "control.select_diamond";
pub const PHI_EDGES: &str = "control.phi_edges";
pub const SWITCH_CHAIN: &str = "control.switch_chain";
pub const UNREACHABLE: &str = "control.unreachable";
pub const EXPLICIT_TRAP: &str = "trap.explicit_unreachable";
pub const RETURN_EXTENSION: &str = "abi.return_extension";
pub const ERASE_NO_CODE: &str = "erase.no_code";
pub const POISON_UNDEF_ZERO: &str = "poison.undef.zero";
pub const INTRINSIC_CTPOP: &str = "intrinsic.ctpop";
pub const INTRINSIC_CTLZ: &str = "intrinsic.ctlz";
pub const INTRINSIC_ABS: &str = "intrinsic.abs";
pub const INTRINSIC_MINMAX: &str = "intrinsic.minmax";

pub const RULES: &[LedgerRule] = &[
    LedgerRule {
        id: WIDTH_MASK,
        class: Observability::Exact,
        meaning: "AND with 2^w-1 after add, sub, mul, shl, sign extension and narrow results; omitted at w=64",
    },
    LedgerRule {
        id: SIGN_VIEW,
        class: Observability::Exact,
        meaning: "two's-complement reading at width w: (v ^ 2^(w-1)) - 2^(w-1); identity at w=64",
    },
    LedgerRule {
        id: SIGNED_ORDER,
        class: Observability::Exact,
        meaning: "signed order at width w is the unsigned order of v ^ 2^(w-1)",
    },
    LedgerRule {
        id: ENTRY_MASK,
        class: Observability::Exact,
        meaning: "every parameter is masked to its width on entry",
    },
    LedgerRule {
        id: SHIFT_COUNT_MASK,
        class: Observability::Exact,
        meaning: "a shift count below w is kept; a count of w or more is ANDed with w-1",
    },
    LedgerRule {
        id: DIV_ZERO_TRAP,
        class: Observability::TrapClass,
        meaning: "every division and remainder first branches to an empty trap block when the divisor is 0",
    },
    LedgerRule {
        id: DIV_SIGNED_MIN_NEG1,
        class: Observability::Exact,
        meaning: "at w=64 MIN / -1 divides by +1: quotient MIN, remainder 0; narrower signed division widens to i64",
    },
    LedgerRule {
        id: I1_MASK,
        class: Observability::Exact,
        meaning: "truncation to i1 is AND with 1, never a cast to bool",
    },
    LedgerRule {
        id: SELECT_DIAMOND,
        class: Observability::Exact,
        meaning: "a select is a branch to a join block whose phi has two inputs",
    },
    LedgerRule {
        id: PHI_EDGES,
        class: Observability::Exact,
        meaning: "one phi input per MIR block realising a NativeIR edge, from the first incoming entry naming the predecessor",
    },
    LedgerRule {
        id: SWITCH_CHAIN,
        class: Observability::Exact,
        meaning: "a switch is a chain of equality tests in case order, then a jump to the default",
    },
    LedgerRule {
        id: UNREACHABLE,
        class: Observability::TrapClass,
        meaning: "the unreachable terminator becomes MIR Unreachable",
    },
    LedgerRule {
        id: EXPLICIT_TRAP,
        class: Observability::TrapClass,
        meaning: "trap ends the MIR block with Unreachable; the rest of the block lowers into a block with no predecessor",
    },
    LedgerRule {
        id: RETURN_EXTENSION,
        class: Observability::Exact,
        meaning: "a returned value is extended to 64 bits: sign-extended with signext, zero-extended otherwise",
    },
    LedgerRule {
        id: ERASE_NO_CODE,
        class: Observability::NotObservable,
        meaning: "assume and the noalias scope declaration emit nothing",
    },
    LedgerRule {
        id: POISON_UNDEF_ZERO,
        class: Observability::Exact,
        meaning: "undef and poison operands are the constant 0",
    },
    LedgerRule {
        id: INTRINSIC_CTPOP,
        class: Observability::Exact,
        meaning: "population count calls a local helper",
    },
    LedgerRule {
        id: INTRINSIC_CTLZ,
        class: Observability::Exact,
        meaning: "leading-zero count calls a local helper; zero gives w whatever the poison flag says",
    },
    LedgerRule {
        id: INTRINSIC_ABS,
        class: Observability::Exact,
        meaning: "wrapping magnitude; abs(MIN) is MIN whatever the poison flag says",
    },
    LedgerRule {
        id: INTRINSIC_MINMAX,
        class: Observability::Exact,
        meaning: "signed and unsigned min/max select one operand by the compare",
    },
];

pub const DIFFERENCES: &[Difference] = &[
    Difference {
        id: "D1",
        name: "trap-instruction",
        meaning: "only the trap class is compared; AArch64 explicit traps and division use brk #1 on the default emitter and brk #0 here",
    },
    Difference {
        id: "D2",
        name: "return-register-upper-bits",
        meaning: "external returns are extended to 64 bits here and to the psABI location width by the default emitter; routes are compared at value width",
    },
    Difference {
        id: "D3",
        name: "frames-and-stack",
        meaning: "larger frames, no stack probes and no CFI; deep recursion, stack exhaustion and unwinding are excluded",
    },
    Difference {
        id: "D4",
        name: "symbols-and-layout",
        meaning: "internal and private symbols are renamed by index, helpers are local, the code alignment floor is 16 and code bytes differ",
    },
    Difference {
        id: "D5",
        name: "admission-domain",
        meaning: "this route refuses modules the default emitter accepts; every refusal is reported",
    },
    Difference {
        id: "D6",
        name: "no-native-step-budget",
        meaning: "vectors that do not terminate are excluded",
    },
];

pub fn rule(id: &str) -> Option<&'static LedgerRule> {
    RULES.iter().find(|rule| rule.id == id)
}

#[derive(Serialize)]
struct LedgerDocument {
    format: &'static str,
    lowering: &'static str,
    profile: &'static str,
    rules: &'static [LedgerRule],
    differences: &'static [Difference],
}

/// Canonical compact JSON of the complete ledger, followed by one newline.
pub fn ledger_json() -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&LedgerDocument {
        format: "ocore-native-mir-ledger-v1",
        lowering: super::LOWERING_ID,
        profile: super::PROFILE,
        rules: RULES,
        differences: DIFFERENCES,
    })
    .expect("the ledger is plain data");
    bytes.push(b'\n');
    bytes
}

pub fn ledger_sha256() -> String {
    hex::encode(Sha256::digest(ledger_json()))
}
