//! An opt-in source-to-source pass for a closed, pure tensor region. Nothing
//! about the producer identifies its saved representation. We inspect uses
//! of a fresh result after its first numeric consumer. A later numeric read,
//! returning the value or an unsupported predicate forces exact retention.
//! The compiler never imports the input program. Output is a fresh ordinary
//! .O document and must go through normal analysis and admission to execute.
use anyhow::{bail, ensure, Context, Result};
use o_lang::hgraph::semantics::retention::infer_finite_retention;
use o_lang::ir::OIr;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

const FRONTEND: &str = include_str!("tensor_frontend.py");

#[derive(Deserialize)]
struct Kernel {
    name: String,
    args: Vec<String>,
    bindings: Vec<Binding>,
    results: Vec<String>,
    many: bool,
}

#[derive(Deserialize)]
struct Binding {
    out: String,
    op: String,
    left: Operand,
    right: Operand,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Operand {
    Tensor {
        name: String,
    },
    Transpose {
        name: String,
    },
    Scalar {
        text: String,
    },
    Predicate {
        name: String,
        cmp: String,
        scalar: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Predicate {
    cmp: String,
    scalar: String,
}

impl Predicate {
    fn source(&self, name: &str) -> String {
        format!("({name} {} {})", self.cmp, self.scalar)
    }

    fn evaluate(&self, x: f32, t: f32) -> bool {
        match self.cmp.as_str() {
            ">" => x > t,
            ">=" => x >= t,
            "<" => x < t,
            "<=" => x <= t,
            "==" => x == t,
            "!=" => x != t,
            _ => unreachable!("front end restricts comparisons"),
        }
    }
}

#[derive(Default)]
struct Uses {
    exact: BTreeSet<usize>,
    predicates: Vec<(usize, Predicate)>,
    escapes: bool,
}

struct Pack {
    after: usize,
    tests: Vec<Predicate>,
    classes: usize,
}

impl Uses {
    fn plan(&self, defined: usize) -> Option<Pack> {
        // The first full use consumes the forward value. Never extend a
        // second numeric use or assume a later branch does not observe it.
        if self.escapes || self.exact.len() > 1 {
            return None;
        }
        let after = self.exact.first().copied().unwrap_or(defined);
        let tests: Vec<_> = self
            .predicates
            .iter()
            .filter(|(at, _)| *at > after)
            .map(|(_, p)| p.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if tests.is_empty() || tests.len() >= 32 {
            return None;
        }

        // A finite quotient of *all* f32 values, not samples of the input:
        // comparisons are constant between consecutive thresholds. Include
        // exact boundaries, both open sides, infinities and unordered NaN.
        let mut points = vec![f32::NEG_INFINITY, f32::INFINITY, f32::NAN];
        let mut thresholds = Vec::new();
        for p in &tests {
            let t = p.scalar.parse::<f64>().ok()?;
            if !t.is_finite() || f64::from(t as f32) != t {
                return None;
            }
            let t = t as f32;
            thresholds.push(t);
            points.extend([t.next_down(), t, t.next_up()]);
        }
        let observations = points
            .iter()
            .map(|&x| {
                tests
                    .iter()
                    .zip(&thresholds)
                    .enumerate()
                    .fold(0u64, |acc, (i, (p, &t))| {
                        acc | (u64::from(p.evaluate(x, t)) << i)
                    })
            })
            .collect();
        // This graph cut has terminal readers, so there are no further
        // transitions after computing their joint observation.
        let quotient = infer_finite_retention(observations, BTreeMap::new()).ok()?;
        // Emit independent planes only if they attain the lower bound.
        // A smaller encoding needing a nontrivial decoder is left for later.
        if quotient.bits() as usize != tests.len() {
            return None;
        }
        Some(Pack {
            after,
            tests,
            classes: quotient.classes(),
        })
    }
}

impl Operand {
    fn collect(&self, at: usize, reads: &mut BTreeMap<String, Uses>) {
        match self {
            Self::Tensor { name } | Self::Transpose { name } => {
                reads.entry(name.clone()).or_default().exact.insert(at);
            }
            Self::Predicate { name, cmp, scalar } => {
                reads.entry(name.clone()).or_default().predicates.push((
                    at,
                    Predicate {
                        cmp: cmp.clone(),
                        scalar: scalar.clone(),
                    },
                ));
            }
            Self::Scalar { .. } => (),
        }
    }

    fn render(&self, at: usize, packed: &BTreeMap<String, Pack>) -> String {
        match self {
            Self::Tensor { name } => name.clone(),
            Self::Transpose { name } => format!("{name}.T"),
            Self::Scalar { text } => text.clone(),
            Self::Predicate { name, cmp, scalar } => {
                let pred = Predicate {
                    cmp: cmp.clone(),
                    scalar: scalar.clone(),
                };
                if let Some(plan) = packed.get(name).filter(|plan| at > plan.after) {
                    let k = plan.tests.binary_search(&pred).expect("planned predicate");
                    let shape = format!("_ot_s_{name}");
                    format!("np.unpackbits(_ot_b{k}_{name}, count={shape}[0]*{shape}[1]).view(np.bool_).reshape({shape})")
                } else {
                    pred.source(name)
                }
            }
        }
    }
}

impl Kernel {
    fn emit(&self) -> Result<(String, Value)> {
        let mut reads = BTreeMap::<String, Uses>::new();
        for (i, b) in self.bindings.iter().enumerate().rev() {
            b.left.collect(i, &mut reads);
            b.right.collect(i, &mut reads);
        }
        for name in &self.results {
            reads.entry(name.clone()).or_default().escapes = true;
        }

        let mut packed = BTreeMap::<String, Pack>::new();
        let mut events = vec![Vec::<String>::new(); self.bindings.len()];
        let mut report = vec![];
        let mut full = vec![];
        for (i, b) in self.bindings.iter().enumerate() {
            let n = &b.out;
            let uses = reads.entry(n.clone()).or_default();
            let last = uses
                .exact
                .iter()
                .copied()
                .chain(uses.predicates.iter().map(|(at, _)| *at))
                .max()
                .unwrap_or(i);
            if let Some(plan) = uses.plan(i) {
                let after = &mut events[plan.after];
                after.push(format!("if {n}.dtype != np.float32:"));
                after
                    .push("    raise TypeError('retention requires float32 intermediates')".into());
                after.push(format!("_ot_s_{n} = {n}.shape"));
                let mut cleanup = vec![format!("_ot_s_{n}")];
                for (k, test) in plan.tests.iter().enumerate() {
                    let var = format!("_ot_b{k}_{n}");
                    after.push(format!(
                        "{var} = np.packbits({}, axis=None)",
                        test.source(n)
                    ));
                    cleanup.push(var);
                }
                after.push(format!("del {n}"));
                events[last].push(format!("del {}", cleanup.join(", ")));
                report.push(json!({"value":n,"after":self.bindings[plan.after].out,
                    "classes":plan.classes,"bits_per_element":plan.tests.len(),
                    "predicates":plan.tests.iter().map(|p|p.source(n)).collect::<Vec<_>>() }));
                packed.insert(n.clone(), plan);
            } else {
                if !uses.predicates.is_empty() {
                    full.push(json!({"value":n,"returned":uses.escapes,
                        "numeric_readers":uses.exact.iter().map(|&j|&self.bindings[j].out).collect::<Vec<_>>() }));
                }
                if !uses.escapes {
                    events[last].push(format!("del {n}"));
                }
            }
        }

        let mut body = format!(
            "\nimport numpy as np\ndef {}({}):\n",
            self.name,
            self.args.join(", ")
        );
        for arg in &self.args {
            writeln!(body, "    if type({arg}) is not np.ndarray or {arg}.dtype != np.float32 or {arg}.ndim != 2 or not {arg}.flags.c_contiguous:")?;
            writeln!(
                body,
                "        raise TypeError('expected a plain contiguous rank-2 float32 array')"
            )?;
        }
        for (i, b) in self.bindings.iter().enumerate() {
            let l = b.left.render(i, &packed);
            let r = b.right.render(i, &packed);
            let rhs = match b.op.as_str() {
                "matmul" => format!("{l} @ {r}"),
                "add" => format!("{l} + {r}"),
                "sub" => format!("{l} - {r}"),
                "mul" => format!("{l} * {r}"),
                "maximum" | "minimum" => format!("np.{}({l}, {r})", b.op),
                _ => bail!("unsupported expression"),
            };
            writeln!(body, "    {} = {rhs}", b.out)?;
            for line in &events[i] {
                writeln!(body, "    {line}")?;
            }
        }
        let mut ret = self.results.join(", ");
        if self.many {
            if self.results.len() == 1 {
                ret.push(',');
            }
            ret = format!("({ret})");
        }
        writeln!(body, "    return {ret}")?;
        Ok((
            body,
            json!({"schema":"ostadix.tensor-retention/v1","function":self.name,
            "packed":report,"retained_predicate_sources":full}),
        ))
    }
}

fn python_region(source: &str) -> Result<String> {
    let (ir, _, _) = super::inspect_ir(source)?;
    let roots: Vec<_> = ir
        .nodes
        .iter()
        .filter(|n| !matches!(n,OIr::Text(t) if t.trim().is_empty()))
        .collect();
    let [OIr::Exec {
        lang,
        env_id,
        attr: None,
        body,
        ..
    }] = roots.as_slice()
    else {
        bail!("expected one ordinary ephemeral Python block");
    };
    ensure!(
        lang == "python" && *env_id == o_lang::environment::EPHEMERAL_ENV_ID,
        "expected an ephemeral Python block"
    );
    let mut python = String::new();
    for node in body {
        let OIr::Text(t) = node else {
            bail!("tensor region must have no splices or nested operations");
        };
        python.push_str(t);
    }
    Ok(python)
}

pub(super) fn compile(source: &str) -> Result<(String, Value)> {
    let input = python_region(source)?;
    let mut child = Command::new("python3")
        .args(["-I", "-S", "-c", FRONTEND])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting isolated Python syntax importer")?;
    let write = child
        .stdin
        .take()
        .context("missing importer stdin")?
        .write_all(input.as_bytes());
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success(),
        "unsupported tensor region: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    write.context("sending input to syntax importer")?;
    let kernel: Kernel = serde_json::from_slice(&output.stdout).context("decoding tensor IR")?;
    let (body, report) = kernel.emit()?;
    let generated = format!("python^({body})_python\n");
    ensure!(
        python_region(&generated)? == body,
        "generated program changed when lowered"
    );
    Ok((generated, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joint_predicates_keep_their_distinctions() {
        let mut demand = Uses::default();
        demand.exact.insert(2);
        let cmp = |op: &str, n: &str| Predicate {
            cmp: op.into(),
            scalar: n.into(),
        };
        demand.predicates.push((5, cmp(">", "0")));
        demand.predicates.push((6, cmp(">", "0")));
        let single = demand.plan(1).unwrap();
        assert_eq!(
            (single.classes, single.tests.len(), single.after),
            (2, 1, 2)
        );
        demand.predicates.push((7, cmp("<=", "0")));
        // A NaN gives false for both predicates. They are not complements.
        let two = demand.plan(1).unwrap();
        assert_eq!((two.classes, two.tests.len()), (3, 2));
        demand.exact.insert(8);
        assert!(demand.plan(1).is_none());
    }

    #[test]
    fn unsupported_thresholds_do_not_enable_packing() {
        let mut reads = Uses::default();
        reads.predicates.push((
            1,
            Predicate {
                cmp: ">".into(),
                scalar: "0.1".into(),
            },
        ));
        assert!(reads.plan(0).is_none());
    }

    #[test]
    fn no_dynamic_splices_or_persistent_arena() {
        for s in [
            "python[0]^(1)_python[0]",
            "python^(x = $x)_python",
            "python^(1)_python\npython^(2)_python",
        ] {
            assert!(python_region(s).is_err());
        }
    }
}
