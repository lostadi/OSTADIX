//! Default finite-domain optimization at the verified O-core MIR boundary.
//! The CLI supplies the HGraph planner from the composition layer. Lower-level
//! callers use the same exhaustive semantics directly without a dependency
//! from O-core back up into the orchestration engine.
use super::{
    hir::HirProgram,
    mir::{MirProgram, Terminator},
    mir_file,
};
mod evaluate;
mod install;

pub type BytePlanner = fn(&[u8; 256]) -> Option<[u8; 256]>;

pub(super) fn direct(t: &[u8; 256]) -> Option<[u8; 256]> {
    (t.iter().any(|x| *x != t[0])).then_some(*t)
}

/// Avoid simple arithmetic and single comparisons. This is a static
/// profitability guard, not a claim about timing on the destination CPU.
/// Private immutable tables require normal readable .rodata. Code with
/// constraints on data-dependent loads must use the reference code path.
pub(super) fn lower(
    hir: &HirProgram,
    mir: &MirProgram,
    plan: BytePlanner,
) -> Option<(HirProgram, MirProgram)> {
    let byte = hir.types.primitive("u8")?;
    let mut candidates = mir
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            let Some(decl) = hir.functions.get(f.source) else {
                return false;
            };
            let [arg] = decl.params.as_slice() else {
                return false;
            };
            f.local_types.get(*arg) == Some(&byte)
                && f.blocks.len() <= 256
                && f.blocks
                    .iter()
                    .filter(|b| matches!(b.terminator, Terminator::Branch { .. }))
                    .take(2)
                    .count()
                    >= 2
        })
        .take(32)
        .peekable();
    candidates.peek()?;
    mir_file::verify(hir, mir).ok()?;
    let mut tables = Vec::new();
    for (index, f) in candidates {
        let Some(truth) = evaluate::table(hir, f) else {
            continue;
        };
        let Some(data) = plan(&truth) else { continue };
        // The planner never has authority to change even one result.
        if data == truth && data.iter().any(|x| *x != data[0]) {
            tables.push((index, data));
        }
    }
    if tables.is_empty() {
        return None;
    }
    let (mut h, mut m) = (hir.clone(), mir.clone());
    let mut changed = false;
    for (index, table) in tables {
        changed |= install::install(&mut h, &mut m, index, &table);
    }
    if !changed {
        return None;
    }
    mir_file::verify(&h, &m).ok()?;
    Some((h, m))
}
