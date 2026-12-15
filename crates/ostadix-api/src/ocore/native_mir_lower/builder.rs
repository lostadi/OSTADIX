//! The function builder and module assembly.
//!
//! Per function the builder keeps the NativeIR -> MIR value map, a constant
//! pool placed in the entry block, bool views of compare results, the MIR
//! head block of every NativeIR block, the MIR blocks that realise each
//! NativeIR edge, and the preallocated phi results. Only ordered maps are
//! iterated, so equal input gives equal output bytes.

use std::collections::{BTreeMap, BTreeSet};

use super::super::ast::{Abi, BinaryOp, UnaryOp};
use super::super::hir::{
    HirFunction, HirLocal, HirProgram, Symbol, TypeContext, TypeId as MirTypeId,
};
use super::super::mir::{
    BasicBlock, BlockId, Instruction, MirFunction, MirProgram, Place, PlaceBase, Terminator,
    ValueId,
};
use super::super::native_ir::{
    BlockId as NativeBlockId, Function, NativeModule, Operand, Operation, Terminator as NativeTerm,
    Type as NativeType, TypeId as NativeTypeId, ValueId as NativeValueId,
};
use super::super::Span;
use super::audit::retained_intrinsic;
use super::ledger;
use super::symbols::{Helper, SymbolPlan, HELPER_MODULE};
use super::{GuardSite, Site, SiteAnchor, SymbolRecord};

/// The MIR primitive types this lowering uses, looked up by name.
#[derive(Debug, Clone, Copy)]
pub(super) struct Prims {
    pub bool_: MirTypeId,
    pub u64_: MirTypeId,
    pub i64_: MirTypeId,
    pub void: MirTypeId,
}

impl Prims {
    pub(super) fn new(types: &TypeContext) -> Self {
        let get = |name: &str| {
            types
                .primitive(name)
                .expect("the primitive prefix names every scalar type")
        };
        Self {
            bool_: get("bool"),
            u64_: get("u64"),
            i64_: get("i64"),
            void: get("void"),
        }
    }
}

pub(super) struct BuiltModule {
    pub hir: HirProgram,
    pub mir: MirProgram,
    pub sites: Vec<Site>,
    pub rule_counts: BTreeMap<&'static str, usize>,
    pub symbols: Vec<SymbolRecord>,
    pub retained_without_code: Vec<String>,
    pub dropped_call_target_constraints: usize,
}

/// Build the HIR closure and the MIR bodies of an admitted module.
pub(super) fn build_module(module: &NativeModule) -> BuiltModule {
    let types = TypeContext::new();
    let prims = Prims::new(&types);
    let mut plan = SymbolPlan::new(module);
    let mut bodies = Vec::new();
    let mut sites = Vec::new();
    let mut rule_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for id in 0..plan.definitions.len() {
        let native_index = plan.definitions[id].native_index;
        let function = &module.functions[native_index];
        let built = FunctionBuilder::new(module, function, id, &mut plan, prims).lower();
        bodies.push(built.body);
        sites.extend(built.sites);
        for (rule, count) in built.rule_counts {
            *rule_counts.entry(rule).or_default() += count;
        }
    }
    for (position, helper) in plan.helpers.clone().into_iter().enumerate() {
        bodies.push(helper_body(
            helper,
            plan.definitions.len() + position,
            prims,
        ));
    }

    let mut functions = Vec::new();
    let mut symbols = std::collections::HashMap::new();
    for (id, definition) in plan.definitions.iter().enumerate() {
        let function = &module.functions[definition.native_index];
        let result = if matches!(
            module.types.get(function.signature.result),
            Some(NativeType::Void)
        ) {
            prims.void
        } else {
            prims.u64_
        };
        symbols.insert(definition.qualified_name.clone(), Symbol::Function(id));
        functions.push(hir_function(
            definition.qualified_name.clone(),
            definition.symbol.clone(),
            definition.attrs.clone(),
            definition.external,
            function.params.len(),
            result,
            prims,
        ));
    }
    for helper in &plan.helpers {
        let qualified = format!("{HELPER_MODULE}::{}", helper.name());
        symbols.insert(qualified.clone(), Symbol::Function(functions.len()));
        functions.push(hir_function(
            qualified,
            SymbolPlan::helper_symbol(*helper),
            SymbolPlan::helper_attrs(),
            false,
            1,
            prims.u64_,
            prims,
        ));
    }
    let retained_without_code = module
        .functions
        .iter()
        .filter(|function| {
            function.entry.is_none()
                && function
                    .intrinsic
                    .as_deref()
                    .is_some_and(retained_intrinsic)
        })
        .map(|function| function.name.clone())
        .collect();
    let dropped_call_target_constraints = module
        .functions
        .iter()
        .filter(|function| function.entry.is_some())
        .map(|function| function.call_target_constraints.len())
        .sum();
    BuiltModule {
        symbols: plan.records(module),
        hir: HirProgram {
            types,
            functions,
            statics: Vec::new(),
            consts: Vec::new(),
            symbols,
        },
        mir: MirProgram {
            functions: bodies,
            statics: Vec::new(),
        },
        sites,
        rule_counts,
        retained_without_code,
        dropped_call_target_constraints,
    }
}

fn hir_function(
    qualified_name: String,
    symbol: String,
    attrs: super::super::hir::ItemAttrs,
    public: bool,
    params: usize,
    result: MirTypeId,
    prims: Prims,
) -> HirFunction {
    HirFunction {
        qualified_name,
        symbol,
        attrs,
        public,
        unsafe_: false,
        abi: Abi::C,
        params: (0..params).collect(),
        result,
        locals: (0..params)
            .map(|index| HirLocal {
                name: format!("p{index}"),
                ty: prims.u64_,
                mutable: false,
                parameter: true,
                span: Span::default(),
            })
            .collect(),
        body: None,
        span: Span::default(),
    }
}

/// A site under construction; positions are before pool and phi insertion.
struct SiteDraft {
    native_block: NativeBlockId,
    anchor: SiteAnchor,
    construct: &'static str,
    width: Option<u16>,
    start: (BlockId, usize),
    rules: Vec<&'static str>,
    guards: Vec<GuardSite>,
}

pub(super) struct FunctionBuilder<'a> {
    pub(super) module: &'a NativeModule,
    pub(super) function: &'a Function,
    pub(super) plan: &'a mut SymbolPlan,
    pub(super) prims: Prims,
    mir_id: usize,
    pub(super) values: Vec<MirTypeId>,
    pub(super) blocks: Vec<BasicBlock>,
    pub(super) cur: BlockId,
    pool: BTreeMap<u64, ValueId>,
    pool_order: Vec<(ValueId, u64)>,
    bool_view: BTreeMap<ValueId, ValueId>,
    pub(super) vmap: BTreeMap<NativeValueId, ValueId>,
    /// Uses, in unreachable NativeIR code, of values not lowered yet.
    forward: BTreeMap<NativeValueId, ValueId>,
    pub(super) widths: BTreeMap<NativeValueId, u16>,
    pub(super) head: BTreeMap<NativeBlockId, BlockId>,
    pub(super) edges: BTreeMap<(NativeBlockId, NativeBlockId), Vec<BlockId>>,
    pub(super) trap_block: Option<BlockId>,
    pub(super) phi_dst: BTreeMap<NativeValueId, ValueId>,
    draft: Option<SiteDraft>,
    sites: Vec<Site>,
    /// Sites whose positions are already final (phis).
    final_sites: Vec<Site>,
    rule_counts: BTreeMap<&'static str, usize>,
    /// Position of the most recently emitted instruction.
    last: (BlockId, usize),
}

pub(super) struct BuiltFunction {
    pub body: MirFunction,
    pub sites: Vec<Site>,
    pub rule_counts: BTreeMap<&'static str, usize>,
}

impl<'a> FunctionBuilder<'a> {
    fn new(
        module: &'a NativeModule,
        function: &'a Function,
        mir_id: usize,
        plan: &'a mut SymbolPlan,
        prims: Prims,
    ) -> Self {
        Self {
            module,
            function,
            plan,
            prims,
            mir_id,
            values: Vec::new(),
            blocks: Vec::new(),
            cur: 0,
            pool: BTreeMap::new(),
            pool_order: Vec::new(),
            bool_view: BTreeMap::new(),
            vmap: BTreeMap::new(),
            forward: BTreeMap::new(),
            widths: BTreeMap::new(),
            head: BTreeMap::new(),
            edges: BTreeMap::new(),
            trap_block: None,
            phi_dst: BTreeMap::new(),
            draft: None,
            sites: Vec::new(),
            final_sites: Vec::new(),
            rule_counts: BTreeMap::new(),
            last: (0, 0),
        }
    }

    // ----- emission primitives ------------------------------------------

    pub(super) fn new_value(&mut self, ty: MirTypeId) -> ValueId {
        self.values.push(ty);
        self.values.len() - 1
    }

    pub(super) fn new_block(&mut self) -> BlockId {
        self.blocks.push(BasicBlock {
            instructions: Vec::new(),
            terminator: Terminator::Pending,
        });
        self.blocks.len() - 1
    }

    pub(super) fn push(&mut self, instruction: Instruction) {
        let block = &mut self.blocks[self.cur];
        block.instructions.push(instruction);
        self.last = (self.cur, block.instructions.len() - 1);
    }

    pub(super) fn last_position(&self) -> (BlockId, usize) {
        self.last
    }

    pub(super) fn terminate(&mut self, terminator: Terminator) {
        let slot = &mut self.blocks[self.cur].terminator;
        assert!(
            matches!(slot, Terminator::Pending),
            "MIR block terminated twice"
        );
        *slot = terminator;
    }

    pub(super) fn binary(&mut self, op: BinaryOp, lhs: ValueId, rhs: ValueId) -> ValueId {
        let ty = match op {
            BinaryOp::Eq
            | BinaryOp::NotEq
            | BinaryOp::Less
            | BinaryOp::LessEq
            | BinaryOp::Greater
            | BinaryOp::GreaterEq => self.prims.bool_,
            _ => self.values[lhs],
        };
        let dst = self.new_value(ty);
        self.push(Instruction::Binary { dst, op, lhs, rhs });
        dst
    }

    pub(super) fn cast(&mut self, value: ValueId, to: MirTypeId) -> ValueId {
        let from = self.values[value];
        let dst = self.new_value(to);
        self.push(Instruction::Cast {
            dst,
            value,
            from,
            to,
        });
        dst
    }

    pub(super) fn negate(&mut self, operand: ValueId) -> ValueId {
        let dst = self.new_value(self.values[operand]);
        self.push(Instruction::Unary {
            dst,
            op: UnaryOp::Neg,
            operand,
        });
        dst
    }

    pub(super) fn call(
        &mut self,
        function: usize,
        args: Vec<ValueId>,
        valued: bool,
    ) -> Option<ValueId> {
        let dst = valued.then(|| self.new_value(self.prims.u64_));
        self.push(Instruction::Call {
            dst,
            function,
            args,
        });
        dst
    }

    /// The pooled `u64` constant `value`, defined once in the entry block.
    pub(super) fn konst(&mut self, value: u64) -> ValueId {
        if let Some(id) = self.pool.get(&value) {
            return *id;
        }
        let id = self.new_value(self.prims.u64_);
        self.pool.insert(value, id);
        self.pool_order.push((id, value));
        id
    }

    /// `Cast bool -> u64`, remembering the bool as this value's view.
    pub(super) fn b2u(&mut self, condition: ValueId) -> ValueId {
        let value = self.cast(condition, self.prims.u64_);
        self.bool_view.insert(value, condition);
        value
    }

    /// The bool for a 0/1 carrier: its view when it was made by `b2u`,
    /// otherwise a fresh `Cast u64 -> bool` at this use (never cached).
    pub(super) fn u2b(&mut self, value: ValueId) -> ValueId {
        match self.bool_view.get(&value) {
            Some(condition) => *condition,
            None => self.cast(value, self.prims.bool_),
        }
    }

    // ----- rules and sites ------------------------------------------------

    pub(super) fn rule(&mut self, id: &'static str) {
        debug_assert!(ledger::rule(id).is_some(), "rule {id} is not in the ledger");
        *self.rule_counts.entry(id).or_default() += 1;
        if let Some(draft) = &mut self.draft {
            if !draft.rules.contains(&id) {
                draft.rules.push(id);
            }
        }
    }

    pub(super) fn guard(
        &mut self,
        kind: &'static str,
        at: (BlockId, usize),
        guarded_value: Option<ValueId>,
    ) {
        if let Some(draft) = &mut self.draft {
            draft.guards.push(GuardSite {
                kind,
                mir_block: at.0,
                mir_instruction: Some(at.1),
                guarded_value,
            });
        }
    }

    fn begin_site(
        &mut self,
        native_block: NativeBlockId,
        anchor: SiteAnchor,
        construct: &'static str,
        width: Option<u16>,
    ) {
        debug_assert!(self.draft.is_none());
        self.draft = Some(SiteDraft {
            native_block,
            anchor,
            construct,
            width,
            start: (self.cur, self.blocks[self.cur].instructions.len()),
            rules: Vec::new(),
            guards: Vec::new(),
        });
    }

    fn end_site(&mut self) {
        let draft = self.draft.take().expect("a site is open");
        let (block, index) = draft.start;
        let emitted = self.blocks[block].instructions.len() > index;
        self.sites.push(Site {
            function: self.mir_id,
            native_function: self.function.name.clone(),
            native_block: draft.native_block,
            anchor: draft.anchor,
            construct: draft.construct,
            rules: draft.rules,
            width: draft.width,
            mir_block: block,
            mir_instruction: emitted.then_some(index),
            guards: draft.guards,
        });
    }

    // ----- operands -------------------------------------------------------

    pub(super) fn int_width(&self, ty: NativeTypeId) -> u16 {
        match self.module.types[ty] {
            NativeType::Int { bits } => bits,
            _ => unreachable!("admitted executable values are integers"),
        }
    }

    pub(super) fn operand_width(&self, operand: &Operand) -> u16 {
        match operand {
            Operand::Value { id } => self.widths[id],
            Operand::Int { ty, .. } | Operand::Undef { ty } | Operand::Poison { ty } => {
                self.int_width(*ty)
            }
            _ => unreachable!("admitted operands are integers"),
        }
    }

    pub(super) fn operand(&mut self, operand: &Operand) -> ValueId {
        match operand {
            Operand::Value { id } => match self.vmap.get(id) {
                Some(value) => *value,
                None => {
                    // Only unreachable NativeIR code can use a value before
                    // the builder reaches its definition; it is patched later.
                    if let Some(value) = self.forward.get(id) {
                        return *value;
                    }
                    let value = self.new_value(self.prims.u64_);
                    self.forward.insert(*id, value);
                    value
                }
            },
            Operand::Int { bits, .. } => self.konst(integer_constant(bits)),
            Operand::Undef { .. } | Operand::Poison { .. } => {
                self.rule(ledger::POISON_UNDEF_ZERO);
                self.konst(0)
            }
            _ => unreachable!("admitted operands are integers"),
        }
    }

    pub(super) fn record_edge(&mut self, from: NativeBlockId, to: NativeBlockId) {
        let realising = self.edges.entry((from, to)).or_default();
        if !realising.contains(&self.cur) {
            realising.push(self.cur);
        }
    }

    // ----- the function -----------------------------------------------------

    fn lower(mut self) -> BuiltFunction {
        let function = self.function;
        let entry = function.entry.expect("definitions have an entry block");
        for param in &function.params {
            let width = self.int_width(param.ty);
            self.widths.insert(param.id, width);
        }
        for block in &function.blocks {
            for instruction in &block.instructions {
                if let Some(result) = instruction.result {
                    let width = self.int_width(result.ty);
                    self.widths.insert(result.id, width);
                }
            }
        }
        // Heads: entry is MIR block 0, the others follow in NativeIR order.
        let entry_head = self.new_block();
        self.head.insert(entry, entry_head);
        for block in &function.blocks {
            if block.id != entry {
                let head = self.new_block();
                self.head.insert(block.id, head);
            }
        }
        for block in &function.blocks {
            for instruction in &block.instructions {
                if let (Operation::Phi { .. }, Some(result)) =
                    (&instruction.operation, instruction.result)
                {
                    let dst = self.new_value(self.prims.u64_);
                    self.phi_dst.insert(result.id, dst);
                    self.vmap.insert(result.id, dst);
                }
            }
        }
        // Prologue: load and mask every parameter.
        self.cur = entry_head;
        for (index, param) in function.params.iter().enumerate() {
            let width = self.widths[&param.id];
            self.begin_site(
                entry,
                SiteAnchor::Parameter(index),
                "parameter",
                Some(width),
            );
            let dst = self.new_value(self.prims.u64_);
            self.push(Instruction::Load {
                dst,
                place: Place {
                    base: PlaceBase::Local(index),
                    projections: Vec::new(),
                    ty: self.prims.u64_,
                },
                volatile: false,
            });
            let home = super::rules::entry_mask(&mut self, dst, width);
            self.vmap.insert(param.id, home);
            self.end_site();
        }
        // Lower reachable blocks in reverse postorder, so every definition
        // is lowered before its dominated uses, then unreachable blocks in
        // NativeIR order.
        for position in lowering_order(function, entry) {
            let block = &function.blocks[position];
            if block.id != entry {
                self.cur = self.head[&block.id];
            }
            for (index, instruction) in block.instructions.iter().enumerate() {
                if matches!(instruction.operation, Operation::Phi { .. }) {
                    continue;
                }
                let (construct, width) =
                    super::rules::construct(self.module, instruction, &self.widths);
                self.begin_site(block.id, SiteAnchor::Instruction(index), construct, width);
                super::rules::lower_instruction(&mut self, instruction);
                self.end_site();
            }
            let (construct, width) = super::control::construct(&block.terminator, &self);
            self.begin_site(block.id, SiteAnchor::Terminator, construct, width);
            super::control::lower_terminator(&mut self, block.id, &block.terminator);
            self.end_site();
        }
        // Phis, then forward uses, then the constant pool.
        let phi_counts = super::control::fill_phis(&mut self);
        self.patch_forward_uses();
        let pool: Vec<Instruction> = self
            .pool_order
            .iter()
            .map(|(dst, value)| Instruction::Const {
                dst: *dst,
                value: *value,
            })
            .collect();
        let pool_len = pool.len();
        self.blocks[0].instructions.splice(0..0, pool);
        let shift = |block: BlockId| -> usize {
            phi_counts.get(&block).copied().unwrap_or(0) + if block == 0 { pool_len } else { 0 }
        };
        let mut sites = std::mem::take(&mut self.sites);
        for site in &mut sites {
            if let Some(index) = &mut site.mir_instruction {
                *index += shift(site.mir_block);
            }
            for guard in &mut site.guards {
                if let Some(index) = &mut guard.mir_instruction {
                    *index += shift(guard.mir_block);
                }
            }
        }
        sites.append(&mut self.final_sites);
        sites.sort_by_key(|site| {
            let position = self
                .function
                .blocks
                .iter()
                .position(|block| block.id == site.native_block)
                .unwrap_or(0);
            let anchor = match site.anchor {
                SiteAnchor::Parameter(index) => (0, index),
                SiteAnchor::Instruction(index) => (1, index),
                SiteAnchor::Terminator => (2, 0),
            };
            (anchor.0 != 0, position, anchor)
        });
        BuiltFunction {
            body: MirFunction {
                source: self.mir_id,
                local_types: vec![self.prims.u64_; function.params.len()],
                values: self.values,
                blocks: self.blocks,
                entry: 0,
            },
            sites,
            rule_counts: self.rule_counts,
        }
    }

    /// Record a phi site whose MIR position is final.
    pub(super) fn phi_site(
        &mut self,
        native_block: NativeBlockId,
        index: usize,
        mir_block: BlockId,
        position: usize,
    ) {
        let rules = vec![ledger::PHI_EDGES];
        self.rule(ledger::PHI_EDGES);
        self.final_sites.push(Site {
            function: self.mir_id,
            native_function: self.function.name.clone(),
            native_block,
            anchor: SiteAnchor::Instruction(index),
            construct: "phi",
            rules,
            width: None,
            mir_block,
            mir_instruction: Some(position),
            guards: Vec::new(),
        });
    }

    /// Replace each forward value by the value its NativeIR definition got.
    /// A chain of pure aliases with no definition (possible only in
    /// unreachable code) resolves to the constant 0.
    fn patch_forward_uses(&mut self) {
        if self.forward.is_empty() {
            return;
        }
        let by_value: BTreeMap<ValueId, NativeValueId> = self
            .forward
            .iter()
            .map(|(native, value)| (*value, *native))
            .collect();
        let mut substitution: BTreeMap<ValueId, ValueId> = BTreeMap::new();
        for (native, forward) in self.forward.clone() {
            let mut seen = BTreeSet::from([forward]);
            let mut current = self.vmap.get(&native).copied();
            let resolved = loop {
                match current {
                    Some(value) if !by_value.contains_key(&value) => break value,
                    Some(value) if seen.insert(value) => {
                        current = self.vmap.get(&by_value[&value]).copied();
                    }
                    _ => break self.konst(0),
                }
            };
            substitution.insert(forward, resolved);
        }
        let map = |value: &mut ValueId| {
            if let Some(replacement) = substitution.get(value) {
                *value = *replacement;
            }
        };
        for block in &mut self.blocks {
            for instruction in &mut block.instructions {
                substitute(instruction, map);
            }
            match &mut block.terminator {
                Terminator::Return(Some(value)) => map(value),
                Terminator::Branch { condition, .. } => map(condition),
                _ => {}
            }
        }
    }
}

fn substitute(instruction: &mut Instruction, map: impl Fn(&mut ValueId)) {
    match instruction {
        Instruction::Binary { lhs, rhs, .. } => {
            map(lhs);
            map(rhs);
        }
        Instruction::Cast { value, .. } => map(value),
        Instruction::Unary { operand, .. } => map(operand),
        Instruction::Call { args, .. } => args.iter_mut().for_each(map),
        Instruction::Phi { incoming, .. } => incoming.iter_mut().for_each(|(_, value)| map(value)),
        Instruction::Const { .. } | Instruction::Load { .. } => {}
        _ => unreachable!("the lowering emits no other instruction"),
    }
}

/// Unsigned decimal with leading zeros allowed, as the interpreter reads it.
/// Admitted constants are at most 64 bits wide.
pub(super) fn integer_constant(bits: &str) -> u64 {
    let digits = bits.trim_start_matches('0');
    if digits.is_empty() {
        0
    } else {
        digits
            .parse()
            .expect("verified integer constant of at most 64 bits")
    }
}

pub(super) fn successors(terminator: &NativeTerm) -> Vec<NativeBlockId> {
    match terminator {
        NativeTerm::Jump { target } => vec![*target],
        NativeTerm::Branch {
            on_true, on_false, ..
        } => vec![*on_true, *on_false],
        NativeTerm::Switch { default, cases, .. } => cases
            .iter()
            .map(|case| case.target)
            .chain(std::iter::once(*default))
            .collect(),
        _ => Vec::new(),
    }
}

/// Block positions: reachable blocks in reverse postorder from `entry`, then
/// the unreachable ones in NativeIR order.
fn lowering_order(function: &Function, entry: NativeBlockId) -> Vec<usize> {
    let position: BTreeMap<NativeBlockId, usize> = function
        .blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.id, index))
        .collect();
    let mut visited = vec![false; function.blocks.len()];
    let mut postorder = Vec::new();
    let mut stack = vec![(position[&entry], 0usize)];
    visited[position[&entry]] = true;
    while let Some((block, next)) = stack.pop() {
        let targets = successors(&function.blocks[block].terminator);
        if let Some(target) = targets.get(next) {
            stack.push((block, next + 1));
            let target = position[target];
            if !visited[target] {
                visited[target] = true;
                stack.push((target, 0));
            }
        } else {
            postorder.push(block);
        }
    }
    let mut order: Vec<usize> = postorder.into_iter().rev().collect();
    order.extend((0..function.blocks.len()).filter(|index| !visited[*index]));
    order
}

/// The body of a local helper: one `u64` parameter, one block.
fn helper_body(helper: Helper, id: usize, prims: Prims) -> MirFunction {
    let mut values = Vec::new();
    let mut instructions = Vec::new();
    let mut constants: Vec<(ValueId, u64)> = Vec::new();
    let value = |ty: MirTypeId, values: &mut Vec<MirTypeId>| {
        values.push(ty);
        values.len() - 1
    };
    let konst = |n: u64, values: &mut Vec<MirTypeId>, constants: &mut Vec<(ValueId, u64)>| {
        if let Some((id, _)) = constants.iter().find(|(_, known)| *known == n) {
            return *id;
        }
        values.push(prims.u64_);
        let id = values.len() - 1;
        constants.push((id, n));
        id
    };
    let x = value(prims.u64_, &mut values);
    instructions.push(Instruction::Load {
        dst: x,
        place: Place {
            base: PlaceBase::Local(0),
            projections: Vec::new(),
            ty: prims.u64_,
        },
        volatile: false,
    });
    let binary = |op: BinaryOp,
                  lhs: ValueId,
                  rhs: ValueId,
                  values: &mut Vec<MirTypeId>,
                  instructions: &mut Vec<Instruction>| {
        values.push(prims.u64_);
        let dst = values.len() - 1;
        instructions.push(Instruction::Binary { dst, op, lhs, rhs });
        dst
    };
    let mut input = x;
    if let Helper::Ctlz32 | Helper::Ctlz64 = helper {
        // Smear the highest set bit into every lower position.
        for shift in [1, 2, 4, 8, 16, 32] {
            let k = konst(shift, &mut values, &mut constants);
            let shifted = binary(
                BinaryOp::ShiftRight,
                input,
                k,
                &mut values,
                &mut instructions,
            );
            input = binary(
                BinaryOp::BitOr,
                input,
                shifted,
                &mut values,
                &mut instructions,
            );
        }
    }
    // SWAR population count of a u64.
    let k1 = konst(1, &mut values, &mut constants);
    let k2 = konst(2, &mut values, &mut constants);
    let k4 = konst(4, &mut values, &mut constants);
    let k56 = konst(56, &mut values, &mut constants);
    let m55 = konst(0x5555_5555_5555_5555, &mut values, &mut constants);
    let m33 = konst(0x3333_3333_3333_3333, &mut values, &mut constants);
    let m0f = konst(0x0f0f_0f0f_0f0f_0f0f, &mut values, &mut constants);
    let h01 = konst(0x0101_0101_0101_0101, &mut values, &mut constants);
    let s1 = binary(
        BinaryOp::ShiftRight,
        input,
        k1,
        &mut values,
        &mut instructions,
    );
    let a1 = binary(BinaryOp::BitAnd, s1, m55, &mut values, &mut instructions);
    let t1 = binary(BinaryOp::Sub, input, a1, &mut values, &mut instructions);
    let a2 = binary(BinaryOp::BitAnd, t1, m33, &mut values, &mut instructions);
    let s2 = binary(BinaryOp::ShiftRight, t1, k2, &mut values, &mut instructions);
    let a3 = binary(BinaryOp::BitAnd, s2, m33, &mut values, &mut instructions);
    let t2 = binary(BinaryOp::Add, a2, a3, &mut values, &mut instructions);
    let s4 = binary(BinaryOp::ShiftRight, t2, k4, &mut values, &mut instructions);
    let t3 = binary(BinaryOp::Add, t2, s4, &mut values, &mut instructions);
    let t4 = binary(BinaryOp::BitAnd, t3, m0f, &mut values, &mut instructions);
    let t5 = binary(BinaryOp::Mul, t4, h01, &mut values, &mut instructions);
    let count = binary(
        BinaryOp::ShiftRight,
        t5,
        k56,
        &mut values,
        &mut instructions,
    );
    let result = match helper {
        Helper::Ctpop => count,
        Helper::Ctlz32 | Helper::Ctlz64 => {
            let width = konst(
                if helper == Helper::Ctlz32 { 32 } else { 64 },
                &mut values,
                &mut constants,
            );
            binary(BinaryOp::Sub, width, count, &mut values, &mut instructions)
        }
    };
    let mut body: Vec<Instruction> = constants
        .iter()
        .map(|(dst, value)| Instruction::Const {
            dst: *dst,
            value: *value,
        })
        .collect();
    body.extend(instructions);
    MirFunction {
        source: id,
        local_types: vec![prims.u64_],
        values,
        blocks: vec![BasicBlock {
            instructions: body,
            terminator: Terminator::Return(Some(result)),
        }],
        entry: 0,
    }
}
