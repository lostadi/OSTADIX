//! Closed, single-sequence greedy generation. Derive values that must
//! survive from the actual consumer chain in one ephemeral Python region.
//! The tokenizer supplies facts, never a hand-authored list of readers.
//! No foreign code from the input is run, and no plan changes defaults.
use anyhow::{bail, ensure, Context, Result};
use o_lang::ir::OIr;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::{Command, Stdio};

#[path = "mapping_retention.rs"]
mod mapping_retention;
pub(super) use mapping_retention::compile_mapping;

const FRONTEND: &str = include_str!("inference_frontend.py");
const PROFILE: &str = "llama.cpp-f16-last-v1";
const ALIGN: u32 = 256;

#[derive(Deserialize)]
struct Function {
    params: [String; 2],
    ops: Vec<Call>,
    exports: Vec<String>,
}
#[derive(Deserialize)]
struct Call {
    dst: String,
    obj: String,
    op: String,
    args: Vec<Value>,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    backend: String,
    model_sha256: String,
    worker_sha256: String,
    prompts_sha256: String,
    generate: u32,
    observed: Vec<Meta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mapping: Option<o_lang::hgraph::residency::Mapping>,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    prompt: u32,
    window: u32,
    vocab: u32,
    layers: u32,
    width: u32,
    heads: u32,
    kv_heads: u32,
    native_threads: i32,
    native_batch_threads: i32,
    defaults: [u32; 4],
}

struct Demand {
    tokens: u32,
    export_state: bool,
    export_scores: bool,
}

fn import(source: &str) -> Result<Function> {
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
        bail!("expected one ephemeral Python region");
    };
    ensure!(
        lang == "python" && *env_id == o_lang::environment::EPHEMERAL_ENV_ID,
        "nonlocal state is not supported"
    );
    let mut code = String::new();
    for n in body {
        let OIr::Text(text) = n else {
            bail!("unresolved splice or nested operation")
        };
        code.push_str(text);
    }
    parse_region(&code)
}
fn parse_region<T: serde::de::DeserializeOwned>(code: &str) -> Result<T> {
    let mut child = Command::new("python3")
        .args(["-I", "-S", "-c", FRONTEND])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting inference syntax importer")?;
    let write = child
        .stdin
        .take()
        .context("importer stdin")?
        .write_all(code.as_bytes());
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success(),
        "invalid inference region: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    write?;
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn analyze(f: &Function) -> Result<Demand> {
    // Reject a non-closed or effectful region before any capacity is reduced.
    // Walk backwards from the token result. No match on local variable names.
    let [prefill, scores, first, decode] = f.ops.as_slice() else {
        bail!("expected four operations in the greedy profile")
    };
    ensure!(
        f.exports.first() == Some(&decode.dst),
        "first result must be generated tokens"
    );
    ensure!(
        decode.op == "greedy"
            && decode.obj == prefill.dst
            && decode.args.len() == 2
            && decode.args[0].as_str() == Some(first.dst.as_str()),
        "unsupported decoder or state alias"
    );
    let steps = decode.args[1]
        .as_u64()
        .context("need a constant decode count")?;
    ensure!((1..=255).contains(&steps), "unsupported decode count");
    ensure!(
        first.op == "argmax" && first.obj == scores.dst && first.args.is_empty(),
        "unsupported token selection"
    );
    ensure!(
        scores.op == "last_logits" && scores.obj == prefill.dst && scores.args.is_empty(),
        "unsupported score access"
    );
    ensure!(
        prefill.op == "prefill"
            && prefill.obj == f.params[0]
            && prefill.args == [Value::String(f.params[1].clone())],
        "unsupported prefill"
    );
    let mut need = Demand {
        tokens: steps as u32 + 1,
        export_state: false,
        export_scores: false,
    };
    for result in &f.exports[1..] {
        if result == &prefill.dst && !need.export_state {
            need.export_state = true;
        } else if result == &scores.dst && !need.export_scores {
            need.export_scores = true;
        } else {
            bail!("opaque or duplicated export");
        }
    }
    Ok(need)
}

impl Demand {
    fn terminal(&self) -> bool {
        !self.export_state && !self.export_scores
    }

    fn lower(
        &self,
        m: &Meta,
        graph: Option<&o_lang::hgraph::residency::Decision>,
    ) -> Result<Value> {
        self.lower_profile(m, true, graph)
    }

    fn lower_profile(
        &self,
        m: &Meta,
        emit_sizing_plans: bool,
        graph: Option<&o_lang::hgraph::residency::Decision>,
    ) -> Result<Value> {
        let [ctx, b, u, o] = m.defaults;
        let p = m.prompt;
        let w = m.window;
        ensure!(
            w > 0
                && w <= i32::MAX as u32
                && w.is_multiple_of(ALIGN)
                && ctx > 0
                && ctx.is_multiple_of(ALIGN)
                && ctx <= w
                && b <= i32::MAX as u32
                && p > 0
                && p <= u
                && u <= b
                && o <= 1,
            "unsupported backend bounds or chunked prompt"
        );
        ensure!(
            m.vocab > 0
                && m.layers > 0
                && m.kv_heads > 0
                && m.heads > 0
                && m.width > 0
                && m.width.is_multiple_of(m.heads)
                && m.heads.is_multiple_of(m.kv_heads),
            "invalid grouped attention dimensions"
        );
        // This profile assumes two equal-width F16 K/V tensors for every layer.
        let bytes = [4, m.layers, m.kv_heads, m.width / m.heads]
            .into_iter()
            .try_fold(1u64, |n, v| n.checked_mul(u64::from(v)))
            .context("KV stride overflow")?;
        bytes
            .checked_mul(u64::from(w))
            .context("KV capacity overflow")?;
        // One output comes from prefill. Reserve one extra position because
        // the worker requires prompt + all outputs, even for its final token.
        let live = p.checked_add(self.tokens).context("capacity overflow")?;
        ensure!(live <= w, "would truncate generation");
        let need = if self.export_state { w } else { live };
        let bounded = need.div_ceil(ALIGN) * ALIGN;
        let make = |shape: [u32; 4], loader: &str| json!({"shape":shape,"load":loader,"kv_bytes":bytes*u64::from(shape[0])});
        let mut plans = json!({});
        if emit_sizing_plans && self.terminal() {
            plans["window"] = make([w, b, u, o], "auto");
            if ctx >= live {
                plans["default"] = make(m.defaults, "auto");
            }
            // Every decode after prefill consumes a single token and only
            // the last score row. Same precision, ordering and thread policy.
            let shape = [bounded, p, p, 1];
            plans["sizes_only"] = make(shape, "auto");
            if let Some(d) = graph {
                if let Some(loader) = &d.loader {
                    if ctx >= live {
                        plans["trim_only"] = make(m.defaults, loader);
                    }
                    plans["specialized"] = make(shape, loader);
                    plans["fixed_window"] = make([w, b, u, o], loader);
                } else {
                    plans["specialized"] = make(shape, "auto");
                }
            } else {
                plans["specialized"] = make(shape, "trim");
            }
        }
        Ok(
            json!({"accepted":self.terminal(),"prompt":p,"max_cache_writes":live-1,
             "required_positions":need,"aligned":bounded,"kv_bytes_per_position":bytes,
             "live_score_rows":1,"score_escapes":self.export_scores,"state_escapes":self.export_state,
             "plans":plans}),
        )
    }
}

fn hash(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, byte| {
            write!(s, "{byte:02x}").expect("string writer");
            s
        })
}

#[path = "feedback.rs"]
mod feedback;

pub(super) fn compile(source: &str, probe: &[u8]) -> Result<Value> {
    if serde_json::from_slice::<Value>(probe)?
        .get("feedback")
        .is_some()
    {
        return feedback::plan(source, probe);
    }
    let info: Probe = serde_json::from_slice(probe).context("invalid tokenizer probe")?;
    ensure!(info.backend == PROFILE, "unsupported backend profile");
    let decision = if let Some(m) = &info.mapping {
        let (program, plan, graph) = super::inspect_ir(source)?;
        Some(graph.optimize_inference_residency(&program, &plan, parse_region, m)?)
    } else {
        None
    };
    let need = if let Some(d) = &decision {
        Demand {
            tokens: d.generated,
            export_state: d.state_escapes,
            export_scores: d.scores_escape,
        }
    } else {
        analyze(&import(source)?)?
    };
    ensure!(
        info.generate == need.tokens,
        "source and probe disagree on output budget"
    );
    ensure!(
        (1..=12).contains(&info.observed.len()),
        "invalid request count"
    );
    for id in [
        &info.model_sha256,
        &info.worker_sha256,
        &info.prompts_sha256,
    ] {
        ensure!(
            id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid artifact identity"
        );
    }
    let schedules = info
        .observed
        .iter()
        .map(|m| need.lower(m, decision.as_ref()))
        .collect::<Result<Vec<_>>>()?;
    let mut v = serde_json::to_value(info)?;
    v["schema"] = json!("ostadix.inference-retention/v1");
    if let Some(d) = decision {
        v["schema"] = json!("ostadix.hgraph-retention/v2");
        v["hgraph"] = d.evidence;
    }
    v["source_sha256"] = json!(hash(source.as_bytes()));
    v["probe_sha256"] = json!(hash(probe));
    v["executable"] = json!(need.terminal());
    v["schedules"] = json!(schedules);
    if !need.terminal() {
        v["reason"] = json!("worker cannot export a continuation or a borrowed score view");
    }
    Ok(v)
}
