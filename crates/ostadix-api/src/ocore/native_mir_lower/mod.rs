//! Opt-in lowering of verified pure-integer NativeIR into O-core MIR.
//!
//! A verified `ocore-native-module-v1` module whose executable content is
//! integer computation of width 1..64 (arithmetic, compares, casts, select,
//! phi, the owned integer intrinsics, trap, branches, switches and direct calls
//! between its own definitions) is lowered to an `ocore-mir-v1` document. The
//! document is published through [`MirDocument::publish`], read back with
//! [`MirDocument::read`], and the read-back programs are what this module
//! returns, so a backend consumes exactly the published bytes.
//!
//! Scope, stated plainly: this is an opt-in route for small integer modules.
//! Only `ocorec --native-route mir` selects it (through
//! `driver::native_mir_route`); no emitter default, `olangc` path or generated
//! runtime calls it. It is not runtime lowering or compiler lowering, and
//! passing its tests qualifies nothing by itself. Everything outside the
//! admitted subset is refused by [`audit()`] with a named code before any
//! code is built.
//!
//! The rules it applies and the differences it declares against the default
//! native emitter are listed in [`ledger`] and in docs/OCORE.md.

use std::collections::BTreeMap;

use serde::Serialize;

use super::hir::HirProgram;
use super::mir::MirProgram;
use super::mir_file::MirDocument;
use super::native_ir::{NativeModule, SourceAbiWitness};
use super::{Diagnostic, Span, Target};

mod audit;
mod builder;
mod control;
pub mod ledger;
#[cfg(test)]
mod measured_names;
mod rules;
mod sites;
mod symbols;
#[cfg(test)]
mod tests;

pub use audit::REFUSAL_CODES;
pub use sites::check_division_guards;

/// Bump on any recipe change.
pub const LOWERING_ID: &str = "ocore-native-mir-lowering-v1";
pub const PROFILE: &str = "pure-integer-v1";

/// One reason a module is outside the admitted subset. `block` is a NativeIR
/// block id; `instruction` indexes the block's instruction list, and a
/// terminator is reported at the list's length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refusal {
    pub code: &'static str,
    pub detail: String,
    pub function: Option<String>,
    pub block: Option<usize>,
    pub instruction: Option<usize>,
}

/// What a site belongs to in its NativeIR function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteAnchor {
    /// The entry mask of parameter `n`.
    Parameter(usize),
    /// Instruction `n` of the block.
    Instruction(usize),
    Terminator,
}

/// One lowered NativeIR parameter, instruction or terminator. `mir_block` is
/// where its lowering starts; `mir_instruction` is its first MIR instruction
/// there, or `None` when it emits no instruction in that block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Site {
    /// MIR function (body) id.
    pub function: usize,
    pub native_function: String,
    /// NativeIR block id.
    pub native_block: usize,
    pub anchor: SiteAnchor,
    /// The NativeIR construct, such as `binary.s_div` or `terminator.switch`.
    pub construct: &'static str,
    /// Ledger rules applied, in first-use order.
    pub rules: Vec<&'static str>,
    /// Result or operand width, when the construct has one.
    pub width: Option<u16>,
    pub mir_block: usize,
    pub mir_instruction: Option<usize>,
    pub guards: Vec<GuardSite>,
}

/// One protective instruction. `mir_instruction` names the instruction that
/// applies it and `guarded_value` the MIR value it protects or narrows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardSite {
    /// `zero_divisor`, `signed_overflow`, `count_mask`, `width_mask`,
    /// `i1_mask`, `sign_view`, `entry_mask` or `return_extension`.
    pub kind: &'static str,
    pub mir_block: usize,
    pub mir_instruction: Option<usize>,
    pub guarded_value: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SymbolRecord {
    pub native_name: String,
    pub linkage: String,
    pub mir_function: usize,
    pub qualified_name: String,
    pub link_symbol: String,
    /// `global` or `local`.
    pub binding: &'static str,
    /// The definition's source ABI witness, copied unchanged and never read
    /// by the lowering; helpers have none.
    pub source_abi: Option<SourceAbiWitness>,
}

#[derive(Debug, Clone)]
pub struct LoweredModule {
    /// The canonical `ocore-mir-v1` bytes.
    pub document: Vec<u8>,
    /// Programs read back from `document`.
    pub hir: HirProgram,
    pub mir: MirProgram,
    pub sites: Vec<Site>,
    pub rule_counts: BTreeMap<&'static str, usize>,
    pub symbols: Vec<SymbolRecord>,
    /// Retained intrinsic declarations that produce no MIR item.
    pub retained_without_code: Vec<String>,
    /// Call-target constraints on admitted direct calls, dropped.
    pub dropped_call_target_constraints: usize,
    /// Divisions whose zero guard the static check matched.
    pub guarded_divisions: usize,
}

#[derive(Debug, Clone)]
pub enum LowerError {
    Refused(Vec<Refusal>),
    /// The audit admitted the module but publishing, reading back or the
    /// division-guard check failed. This is a defect, not a refusal.
    Internal(Diagnostic),
}

impl std::fmt::Display for LowerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusals) => {
                let Some(first) = refusals.first() else {
                    return write!(f, "native MIR route refused");
                };
                write!(
                    f,
                    "native MIR route refused: {}: {}",
                    first.code, first.detail
                )?;
                if refusals.len() > 1 {
                    write!(f, " (and {} more)", refusals.len() - 1)?;
                }
                Ok(())
            }
            Self::Internal(diagnostic) => {
                write!(f, "internal-lowering-error: {}", diagnostic.message)
            }
        }
    }
}

impl std::error::Error for LowerError {}

/// Every refusal for `module` on `target`, sorted by (function, block,
/// instruction, code). Empty means admitted.
pub fn audit(module: &NativeModule, target: Target) -> Vec<Refusal> {
    audit::audit(module, target)
}

pub fn lower(module: &NativeModule, target: Target) -> Result<LoweredModule, LowerError> {
    let refusals = audit::audit(module, target);
    if !refusals.is_empty() {
        return Err(LowerError::Refused(refusals));
    }
    let built = builder::build_module(module);
    let document = MirDocument::publish(&built.hir, &built.mir).map_err(internal)?;
    let (hir, mir) = MirDocument::read(&document).map_err(internal)?;
    let guarded_divisions = check_division_guards(&hir, &mir).map_err(internal)?;
    let zero_guards = built
        .sites
        .iter()
        .flat_map(|site| &site.guards)
        .filter(|guard| guard.kind == "zero_divisor")
        .count();
    if guarded_divisions != zero_guards {
        return Err(internal(format!(
            "division-guard check matched {guarded_divisions} divisions; the site table records {zero_guards}"
        )));
    }
    Ok(LoweredModule {
        document,
        hir,
        mir,
        sites: built.sites,
        rule_counts: built.rule_counts,
        symbols: built.symbols,
        retained_without_code: built.retained_without_code,
        dropped_call_target_constraints: built.dropped_call_target_constraints,
        guarded_divisions,
    })
}

fn internal(message: impl std::fmt::Display) -> LowerError {
    LowerError::Internal(Diagnostic {
        file: "<native-mir-lowering>".into(),
        span: Span::default(),
        message: format!("internal-lowering-error: {message}"),
    })
}
