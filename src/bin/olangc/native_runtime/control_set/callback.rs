//! Resolve callback values in verified MIR, scoped to the exact supplied set.
//! A hidden receiver must be used exclusively as a plain direct callee. At
//! each incoming site we accept only a local function literal or an unchanged
//! formal of another such receiver. No inference from LLVM target hints,
//! symbol names, external callers or the execution of any path.
use super::*;
use anyhow::ensure;
use o_lang::ocore::native_ir::ElfModuleSymbolOperation;

type Node = (usize, usize);
pub(super) type Incoming<'a> = BTreeMap<&'a str, Vec<(usize, usize, Option<Node>)>>;

enum Argument {
    Parameter(usize),
    Local(usize),
    Other,
}

struct Site {
    contract: String,
    callee_parameter: Option<usize>,
    arguments: Vec<Argument>,
}

impl Site {
    // Index by the actual argument position, not by SSA value ID. Unknown
    // operands stay in place so they cannot shift a later argument into a
    // different ABI slot. This records provenance, never a runtime value.
    fn argument_origins(&self) -> Vec<Value> {
        self.arguments
            .iter()
            .map(|arg| match arg {
                Argument::Parameter(position) => json!({"forwarded_parameter":position}),
                Argument::Local(index) => json!({"local_function_index":index}),
                Argument::Other => Value::Null,
            })
            .collect()
    }
}

#[derive(Default)]
pub(super) struct Facts {
    addressed: BTreeSet<String>,
    constrained: BTreeSet<String>,
    entries: BTreeMap<usize, String>,
    transfers: BTreeMap<usize, TransferAbi>,
    calls: BTreeMap<(usize, usize, usize), Site>,
}

#[derive(PartialEq, Eq)]
struct TransferAbi {
    contract: String,
    source: String,
}

// Require identical explicit subtarget evidence across the entire direct
// edge. The planner checks the module's target C ABI separately. Do not
// normalize the ordered feature list or infer a CPU from a target triple.
fn transfer_source(f: &Function) -> Option<String> {
    let witness = f.source_abi.as_ref()?;
    let token = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    };
    if !token(witness.target_cpu.as_deref()?)
        || !witness
            .target_features
            .as_deref()?
            .split(',')
            .all(|feature| feature.strip_prefix(['+', '-']).is_some_and(token))
    {
        return None;
    }
    Some(digest(&serde_json::to_vec(witness).ok()?))
}

// Bind both source types and the actual target's physical transport. Local
// TypeIds are meaningless across translation units. Unsupported ABI planning
// is an unavailable contract, never a match between two missing values.
fn contract(module: &NativeModule, caller: &Function, call: Option<&Signature>) -> Option<String> {
    let signature = call.unwrap_or(&caller.signature);
    if signature.abi != "c"
        || signature.variadic
        || caller.managed_method.is_some()
        || caller.exception_handling.is_some()
        || caller.intrinsic.is_some()
    {
        return None;
    }
    let AbiObservation::Planned {
        canonical_transport,
    } = abi_observation(module, caller, call)
    else {
        return None;
    };
    let source = signature_contract(module, signature, &mut BTreeSet::new()).ok()?;
    Some(digest(
        &serde_json::to_vec(&(source, canonical_transport)).ok()?,
    ))
}

impl Facts {
    pub(super) fn collect(module: &NativeModule) -> Self {
        let mut facts = Self::default();
        let mut locals = BTreeMap::new();
        for (i, f) in module.functions.iter().enumerate() {
            for constraint in &f.call_target_constraints {
                facts.constrained.extend(constraint.callees.iter().cloned());
            }
            let (addresses, blocks) = function_uses(f, false);
            facts.addressed.extend(addresses);
            facts
                .addressed
                .extend(blocks.into_iter().map(|(symbol, _)| symbol));
            if matches!(f.linkage.as_str(), "internal" | "private") && f.entry.is_some() {
                locals.insert(f.name.as_str(), i);
            }
        }
        // Global relocation addends and subtraction bases also expose symbols.
        for init in module.globals.iter().filter_map(|g| g.initializer.as_ref()) {
            for r in &init.relocations {
                facts.addressed.insert(r.symbol.clone());
                facts.addressed.extend(r.relative_to.iter().cloned());
                if let Some(b) = &r.block {
                    facts.addressed.insert(b.function.clone());
                }
            }
        }
        let mut aliased = module
            .aliases
            .iter()
            .map(|a| a.aliasee.as_str())
            .collect::<BTreeSet<_>>();
        if let Some(program) = &module.elf_module_symbols {
            for stmt in &program.statements {
                if let ElfModuleSymbolOperation::Assign { target, .. } = &stmt.operation {
                    aliased.insert(target.as_str());
                }
            }
        }
        facts
            .addressed
            .extend(aliased.iter().map(|name| (*name).to_owned()));
        for (i, f) in module.functions.iter().enumerate() {
            facts.collect_entry(module, i, aliased.contains(f.name.as_str()));
            // Only exact, unmodified SSA parameters may forward a value. A
            // load, cast, phi, offset, alias or unknown literal stops the proof.
            let parameter = |op: &Operand| match op {
                Operand::Value { id } => f.params.iter().position(|p| {
                    p.id == *id && matches!(module.types[p.ty], Type::Pointer { address_space: 0 })
                }),
                _ => None,
            };
            if !f.call_target_constraints.is_empty() {
                continue;
            }
            for block in &f.blocks {
                for (index, ins) in block.instructions.iter().enumerate() {
                    let Operation::Call {
                        callee,
                        args,
                        signature,
                        control_effects,
                    } = &ins.operation
                    else {
                        continue;
                    };
                    let callee_parameter = parameter(callee);
                    if control_effects.returns_twice
                        || (callee_parameter.is_none() && !matches!(callee, Operand::Symbol { .. }))
                    {
                        continue;
                    }
                    let arguments = args
                        .iter()
                        .map(|op| {
                            if let Operand::Symbol { name, .. } = op {
                                if let Some(&idx) = locals.get(name.as_str()) {
                                    return Argument::Local(idx);
                                }
                            }
                            parameter(op)
                                .map(Argument::Parameter)
                                .unwrap_or(Argument::Other)
                        })
                        .collect::<Vec<_>>();
                    if callee_parameter.is_none()
                        && arguments.iter().all(|x| matches!(x, Argument::Other))
                    {
                        continue;
                    }
                    if let Some(key) = contract(module, f, Some(signature)) {
                        facts.calls.insert(
                            (i, block.id, index),
                            Site {
                                contract: key,
                                callee_parameter,
                                arguments,
                            },
                        );
                    }
                }
            }
        }
        facts
    }

    fn collect_entry(&mut self, module: &NativeModule, i: usize, aliased: bool) {
        let f = &module.functions[i];
        let local = matches!(f.linkage.as_str(), "internal" | "private") && f.entry.is_some();
        let hidden = f.linkage == "external" && f.visibility == Visibility::Hidden;
        if !(hidden || local) || f.comdat.is_some() || f.control_effects.returns_twice {
            return;
        }
        // Transfer-only entries include ordinary private direct callees.
        // Keep the existing callback eligibility test independent of them.
        let bindable = hidden || self.addressed.contains(&f.name);
        let source = if !aliased
            && f.call_target_constraints.is_empty()
            && f.params
                .iter()
                .any(|p| matches!(module.types[p.ty], Type::Pointer { address_space: 0 }))
        {
            transfer_source(f)
        } else {
            None
        };
        if !bindable && source.is_none() {
            return;
        }
        let Some(key) = contract(module, f, None) else {
            return;
        };
        if let Some(source) = source {
            self.transfers.insert(
                i,
                TransferAbi {
                    contract: key.clone(),
                    source,
                },
            );
        }
        if bindable {
            self.entries.insert(i, key);
        }
    }

    fn at(&self, site: &SiteIdentity) -> Result<&Site> {
        let instruction = site
            .instruction
            .context("invoke cannot bind a plain callback")?;
        self.calls
            .get(&(site.caller_function_index, site.block, instruction))
            .context("unsupported call operand, control effect, target constraint or ABI")
    }
}

struct Scope<'a> {
    units: &'a [Unit],
    symbols: &'a [Symbol],
    incoming: &'a Incoming<'a>,
}

impl Scope<'_> {
    fn identity(&self, (u, f): Node) -> Value {
        let unit = &self.units[u];
        json!({"unit":unit.id,"module_file_sha256":unit.sha256,"function_index":f,"symbol":unit.functions[f].name})
    }

    fn pointer_transfers(&self) -> Vec<Value> {
        // Incoming groups by symbol. Restore the supplied module and MIR
        // call order, including calls outside the affected functions.
        let mut direct = self
            .incoming
            .values()
            .flatten()
            .filter_map(|&(u, i, dest)| Some((u, i, dest?)))
            .collect::<Vec<_>>();
        direct.sort_unstable();
        let mut rows = Vec::new();
        for (u, i, dest) in direct {
            let unit = &self.units[u];
            let call = &unit.calls[i];
            let Callee::DirectFunction { function_index, .. } = &call.callee else {
                continue;
            };
            let caller = call.site.caller_function_index;
            let (Some(sender), Some(declaration), Some(receiver), Ok(site)) = (
                unit.callback.transfers.get(&caller),
                unit.callback.transfers.get(function_index),
                self.units[dest.0].callback.transfers.get(&dest.1),
                unit.callback.at(&call.site),
            ) else {
                continue;
            };
            if call.effective
                || sender.source != declaration.source
                || declaration != receiver
                || site.contract != receiver.contract
            {
                continue;
            }
            // Verified call operands have the signature's parameter types.
            // Only an exact AS0 pointer formal is an Argument::Parameter.
            for (to, arg) in site.arguments.iter().enumerate() {
                if let Argument::Parameter(from) = arg {
                    rows.push(json!({"caller":self.identity((u,caller)), "site":call.site,
                        "receiver":self.identity(dest), "from_parameter":from,
                        "to_parameter":to, "contract_sha256":site.contract}));
                }
            }
        }
        rows
    }

    fn receiver(&self, (u, f): Node) -> Result<&str> {
        let receiver = &self.units[u];
        let function = &receiver.functions[f];
        let name = function.name.as_str();
        let entry = receiver
            .callback
            .entries
            .get(&f)
            .context("missing fixed receiver ABI or conflicting control effect")?;
        let mut definitions = 0;
        for symbol in self.symbols.iter().filter(|s| s.name == name) {
            ensure!(
                symbol.linkage == "external"
                    && symbol.visibility == Visibility::Hidden
                    && symbol.comdat.is_none()
                    && symbol.alias_of.is_none()
                    && symbol.intrinsic.is_none()
                    && symbol.abi_adaptation.is_none()
                    && symbol.contract["kind"] == "function",
                "receiver must be a hidden strong function"
            );
            definitions += usize::from(symbol.definition);
        }
        ensure!(
            definitions == 1 && function.defined && !function.local,
            "missing or competing receiver definition"
        );
        for unit in self.units {
            // A callee-set promise is neither an address nor a proved
            // incoming call. Do not use it to complete a direct-only set.
            ensure!(
                !unit.callback.constrained.contains(name),
                "receiver named by a call target constraint"
            );
            ensure!(
                !unit.callback.addressed.contains(name),
                "receiver address exposed"
            );
            for (i, other) in unit
                .functions
                .iter()
                .enumerate()
                .filter(|(_, x)| x.name == name)
            {
                ensure!(
                    !other.effects.returns_twice && unit.callback.entries.get(&i) == Some(entry),
                    "receiver declaration, control effect or ABI mismatch"
                );
            }
        }
        Ok(entry)
    }

    fn trace(&self, u: usize, call: &Call) -> Result<Value> {
        let source = self.units[u].callback.at(&call.site)?;
        let parameter = source
            .callee_parameter
            .context("indirect callee is not an unchanged parameter")?;
        let root = ((u, call.site.caller_function_index), parameter);
        // Explicit DFS marks (definition, formal) pairs, not function names.
        // A cycle is outside this proof, even with some known literal inputs.
        let mut pending = vec![(root, false)];
        let mut active = BTreeSet::new();
        let mut done = BTreeSet::new();
        let mut edges = Vec::new();
        let mut targets = BTreeSet::new();
        while let Some((state, exit)) = pending.pop() {
            if exit {
                active.remove(&state);
                done.insert(state);
                continue;
            }
            if done.contains(&state) {
                continue;
            }
            ensure!(active.insert(state), "cycle in callback forwarding");
            pending.push((state, true));
            let (node, position) = state;
            let entry = self.receiver(node)?;
            let name = &self.units[node.0].functions[node.1].name;
            let incoming = self
                .incoming
                .get(name.as_str())
                .filter(|rows| !rows.is_empty())
                .context("receiver has no incoming calls")?;
            for &(provider, index, candidate) in incoming {
                let unit = &self.units[provider];
                let edge = &unit.calls[index];
                ensure!(
                    candidate == Some(node) && !edge.effective,
                    "unresolved receiver or conflicting call effect"
                );
                let fact = unit.callback.at(&edge.site)?;
                ensure!(
                    fact.contract == entry,
                    "incoming call does not match receiver ABI"
                );
                let caller = (provider, edge.site.caller_function_index);
                let origin = match fact.arguments.get(position) {
                    Some(Argument::Parameter(p)) => {
                        pending.push(((caller, *p), false));
                        json!({"forwarded_parameter":p})
                    }
                    Some(Argument::Local(idx)) => {
                        ensure!(
                            unit.callback.entries.get(idx) == Some(&source.contract),
                            "local callback ABI or control mismatch"
                        );
                        targets.insert((provider, *idx));
                        json!({"local_function_index":idx})
                    }
                    _ => bail!("callback argument is not a local literal or forwarded parameter"),
                };
                edges.push(json!({"caller":self.identity(caller),"site":edge.site,"receiver":self.identity(node),
                              "receiver_contract_sha256":entry,"parameter":position,"origin":origin}));
            }
        }
        ensure!(!targets.is_empty(), "empty callback binding");
        let functions = targets
            .into_iter()
            .map(|node| self.identity(node))
            .collect::<Vec<_>>();
        Ok(
            json!({"parameter":parameter,"contract_sha256":source.contract,
                  "argument_origins":source.argument_origins(),"edges":edges,"targets":functions}),
        )
    }
}

pub(super) fn bindings(
    units: &[Unit],
    symbols: &[Symbol],
    incoming: &Incoming<'_>,
    stable: bool,
) -> Value {
    let scope = Scope {
        units,
        symbols,
        incoming,
    };
    let mut sites = Vec::new();
    for (u, unit) in units.iter().enumerate().filter(|(_, unit)| unit.affected) {
        let callers = unit
            .calls
            .iter()
            .filter(|c| c.effective)
            .map(|c| c.site.caller_function_index)
            .collect::<BTreeSet<_>>();
        for call in &unit.calls {
            if !callers.contains(&call.site.caller_function_index)
                || !matches!(call.callee, Callee::NonDirectUnresolved)
            {
                continue;
            }
            let result = if stable {
                scope.trace(u, call)
            } else {
                Err(anyhow::anyhow!(
                    "missing or unstable supplied module inventory"
                ))
            };
            let (binding, failure) = match result {
                Ok(binding) => (Some(binding), None),
                Err(error) => (None, Some(error.to_string())),
            };
            sites.push(json!({"caller":scope.identity((u,call.site.caller_function_index)),"site":call.site,
                              "binding":binding,"failure":failure}));
        }
    }
    let inventory = units.iter().map(|u| (&u.id, &u.sha256)).collect::<Vec<_>>();
    let transfers = sites.iter().any(|site| site["binding"].is_object());
    let mut result = json!({"schema":"ocore-native-nonlocal-callback-bindings-v1",
       "scope":"Indirect calls in functions with an effective returns_twice call, over the supplied verified MIR only. Pointer transfers, when present, describe direct unchanged operands across this set. Omitted transfers remain unknown. Syntactic evidence does not prove dynamic reachability, external callers, provider behavior or live frame safety.",
       "supplied_modules_intact":stable,"ordered_module_identities_sha256":digest(&serde_json::to_vec(&inventory).expect("string pairs")),
       "sites":sites,"admitted":false,"provider_qualified":false,"control_closure_complete":false});
    if transfers {
        result["pointer_transfers"] = Value::Array(scope.pointer_transfers());
    }
    result
}
