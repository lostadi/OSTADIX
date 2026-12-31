//! Reverse reachability over ordinary, ABI-compatible direct call candidates.
//! A witness is one possible path to a local observation. It does not mark
//! wrappers returns_twice, prove that any path executes, or exclude other paths.
use super::*;
use std::collections::VecDeque;

// Ordinals into the held module order and each module's original function list.
type Node = (usize, usize);

#[derive(Clone, Copy)]
struct Witness {
    distance: usize,
    site: Option<usize>,
    next: Option<Node>,
}

pub(super) struct Graph<'a> {
    units: &'a [Unit],
    ambiguous: BTreeSet<&'a str>,
    incoming: BTreeMap<Node, Vec<(Node, usize)>>,
    reached: BTreeMap<Node, Witness>,
    conflicts: Vec<Value>,
    unbound: Vec<Value>,
    edges: usize,
}

impl<'a> Graph<'a> {
    pub(super) fn new(units: &'a [Unit], inventory: &'a Value) -> Self {
        // An ordinary first-weak choice depends on supplied module order.
        // Avoid projecting through a tie without actual link membership.
        let mut ambiguous = BTreeSet::new();
        for resolution in inventory["export_resolutions"]
            .as_array()
            .expect("export resolutions")
        {
            let mut active = 0;
            let mut strong = 0;
            for entry in resolution["candidates"]
                .as_array()
                .expect("export candidates")
            {
                if entry["retained_group"] == true {
                    active += 1;
                    strong += usize::from(entry["linkage"] == "external");
                }
            }
            if active > 1 && strong != 1 {
                ambiguous.insert(resolution["symbol"].as_str().expect("export symbol"));
            }
        }
        let mut reached = BTreeMap::new();
        for (u, unit) in units.iter().enumerate() {
            for (f, function) in unit.functions.iter().enumerate() {
                if function.defined && function.effects.returns_twice {
                    reached.insert(
                        (u, f),
                        Witness {
                            distance: 0,
                            site: None,
                            next: None,
                        },
                    );
                }
            }
        }
        Self {
            units,
            ambiguous,
            incoming: BTreeMap::new(),
            reached,
            conflicts: Vec::new(),
            unbound: Vec::new(),
            edges: 0,
        }
    }

    // Include compatible declarations even when no current caller references them.
    pub(super) fn declaration(&mut self, (u, f): Node, (p, i): Node) {
        let source = &self.units[u].functions[f];
        let destination = &self.units[p].functions[i];
        if source.effects.returns_twice != destination.effects.returns_twice
            && !self.ambiguous.contains(source.name.as_str())
        {
            self.conflicts.push(json!({
                "unit": self.units[u].id, "function_index":f, "symbol":source.name,
                "declaration_returns_twice":source.effects.returns_twice,
                "candidate_unit":self.units[p].id, "candidate_function_index":i,
                "candidate_returns_twice":destination.effects.returns_twice
            }));
        }
    }

    pub(super) fn call(&mut self, u: usize, index: usize, candidate: Option<Node>) {
        let unit = &self.units[u];
        let call = &unit.calls[index];
        let caller = (u, call.site.caller_function_index);
        if call.effective {
            // Prefer the function's own declaration, then its earliest observed
            // site. Keep this seed even when its callee has no included body.
            self.reached.entry(caller).or_insert(Witness {
                distance: 0,
                site: Some(index),
                next: None,
            });
        }
        let reason = match &call.callee {
            Callee::NonDirectUnresolved => "indirect",
            Callee::DirectAliasUnresolved { .. } => "alias",
            Callee::DirectFunction {
                symbol,
                function_index,
                ..
            } if !unit.functions[*function_index].local
                && self.ambiguous.contains(symbol.as_str()) =>
            {
                "ambiguous"
            }
            _ => {
                if let Some(target) = candidate {
                    self.incoming
                        .entry(target)
                        .or_default()
                        .push((caller, index));
                    self.edges += 1;
                    return;
                }
                "unresolved"
            }
        };
        self.unbound.push(json!({"unit":unit.id,"site":call.site,
            "symbol":call.callee.direct_symbol(),"reason":reason}));
    }

    pub(super) fn finish(mut self) -> Value {
        // All seeds enter the queue before any caller. First discovery fixes
        // distance, including in cycles. Equal paths retain the earliest
        // outgoing source site, independent of the order of discovered callees.
        let mut queue: VecDeque<_> = self.reached.keys().copied().collect();
        while let Some(next) = queue.pop_front() {
            let distance = self.reached[&next].distance + 1;
            for &(caller, index) in self.incoming.get(&next).into_iter().flatten() {
                let step = Witness {
                    distance,
                    site: Some(index),
                    next: Some(next),
                };
                match self.reached.get_mut(&caller) {
                    Some(old) if old.distance == distance && old.site > step.site => *old = step,
                    Some(_) => {}
                    None => {
                        self.reached.insert(caller, step);
                        queue.push_back(caller);
                    }
                }
            }
        }
        let witnesses = self
            .reached
            .into_iter()
            .map(|((u, f), w)| {
                let unit = &self.units[u];
                let reason = match (w.next, w.site) {
                    (Some(_), _) => "caller",
                    (None, Some(_)) => "site",
                    (None, None) => "definition",
                };
                json!({"unit":unit.id,"function_index":f,"symbol":unit.functions[f].name,
                   "distance":w.distance,"reason":reason,"site":w.site.map(|i|&unit.calls[i].site),
                   "next_unit":w.next.map(|(p,_)|&self.units[p].id),
                   "next_function_index":w.next.map(|(_,i)|i)})
            })
            .collect::<Vec<_>>();
        json!({"schema":"ocore-native-nonlocal-exposure-v1",
              "candidate_edge_count":self.edges,"unbound_sites":self.unbound,
              "conflicts":self.conflicts,"witnesses":witnesses,"admitted":false,"complete":false})
    }
}
