//! Opt-in HGraph feedback. Measure choices on a pilot and freeze one for
//! separate confirmation. No timing result grants default runtime admission.
use super::{hash, parse_region};
use anyhow::{bail, ensure, Context, Result};
use o_lang::hgraph::residency::Mapping;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    feedback: String,
    device: String,
    model_sha256: String,
    worker_sha256: String,
    prompts_sha256: String,
    prompts: [u32; 3],
    vocab: u32,
    window: u32,
    mapping: Mapping,
    #[serde(default)]
    pilot: Vec<Value>,
}
fn number(r: &Value, k: &str) -> Result<f64> {
    let v = r[k].as_f64().context("missing measurement")?;
    ensure!(v.is_finite() && v > 0., "invalid measurement");
    Ok(v)
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub(super) fn plan(source: &str, bytes: &[u8]) -> Result<Value> {
    let p: Probe = serde_json::from_slice(bytes)?;
    ensure!(
        p.feedback == "ostadix.hgraph-feedback/v1" && p.window >= 8192 && p.vocab >= 1000,
        "unsupported profile"
    );
    for s in [&p.worker_sha256, &p.model_sha256, &p.prompts_sha256] {
        ensure!(digest(s), "bad artifact identity");
    }
    let gpu = match p.device.as_str() {
        "cuda-gemma3" => true,
        "pixel-smol" => false,
        _ => bail!("unknown device"),
    };
    let (program, plan, graph) = super::super::inspect_ir(source)?;
    let d = graph.optimize_inference_residency(&program, &plan, parse_region, &p.mapping)?;
    ensure!(
        !d.scores_escape && !d.state_escapes && d.generated == 32,
        "need closed 32-token greedy region"
    );
    ensure!(
        p.prompts.iter().all(|n| (1..=512).contains(n)),
        "unsupported token count"
    );
    ensure!(
        if gpu {
            !p.mapping.repacked && d.loader.is_none()
        } else {
            d.loader.is_some()
        },
        "backend mapping contract"
    );
    let mut choices = BTreeMap::new();
    // Toggle one derived decision at a time. The vector implementation is
    // permitted only for the terminal finite-score argmax profile.
    for flags in 0..8 {
        let (ctx, tight, vec) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
        if !gpu && (vec || tight && !ctx) {
            continue;
        }
        let name = match flags {
            0 => "window",
            1 => "ctx",
            2 => "batch",
            3 => "specialized",
            4 => "vec",
            5 => "ctx_vec",
            6 => "batch_vec",
            _ => "specialized_vec",
        };
        let shapes = p.prompts.map(|n| {
            let c = if ctx {
                (n + d.generated).div_ceil(256) * 256
            } else {
                8192
            };
            if tight {
                [c, n, n, 1]
            } else {
                [c, 2048, 512, 0]
            }
        });
        let loader = if ctx && !gpu {
            d.loader.as_deref().context("unsafe mapping")?
        } else {
            "auto"
        };
        choices.insert(name, json!({"shapes":shapes,"simd":vec,"loader":loader}));
    }
    let mut out = json!({"feedback":p.feedback,"device":p.device,"hgraph":d.evidence,
 "probe_sha256":hash(bytes),"source_sha256":hash(source.as_bytes()),"model_sha256":p.model_sha256,
 "worker_sha256":p.worker_sha256,"prompts_sha256":p.prompts_sha256,"choices":choices,"admitted_as_default":false});
    if p.pilot.is_empty() {
        return Ok(out);
    }
    let mut refs = BTreeMap::new();
    let mut samples: BTreeMap<(String, usize), Vec<[f64; 5]>> = BTreeMap::new();
    for r in p.pilot.iter() {
        let i = r["prompt_id"].as_u64().context("prompt id")? as usize;
        let n = r["request"].as_str().context("candidate")?;
        let shape = choices.get(n).context("unplanned candidate")?;
        ensure!(
            i < 3
                && r["prompt"] == p.prompts[i]
                && r["requested_shape"] == shape["shapes"][i]
                && r["loader"] == shape["loader"]
                && r["simd"] == shape["simd"],
            "worker violated plan"
        );
        let tokens = r["tokens"].as_array().context("tokens")?;
        ensure!(
            tokens.len() == 32
                && tokens
                    .iter()
                    .all(|t| t.as_u64().is_some_and(|x| x < u64::from(p.vocab)))
                && r["logit_bytes"] == u64::from(p.vocab) * 128
                && digest(r["logit_sha256"].as_str().unwrap_or("")),
            "invalid outputs"
        );
        let sig = (&r["tokens"], &r["logit_sha256"]);
        let ok = *refs.entry(i).or_insert(sig) == sig;
        let pre = number(r, "prefill_ms")?;
        let dec = number(r, "decode_ms")?;
        let mem = if gpu {
            number(r, "kv_mib")? + number(r, "compute_mib")?
        } else {
            number(r, "peak_kib")? / 1024.
        };
        samples.entry((n.into(), i)).or_default().push([
            pre,
            dec,
            pre + dec,
            mem,
            if ok { 1. } else { 0. },
        ]);
    }
    let mut ranked = vec![];
    let mut rejected = vec![];
    let prompts: &[usize] = if gpu { &[0, 1, 2] } else { &[0, 2] };
    let repeats = if gpu { 2 } else { 1 };
    for &name in choices.keys() {
        let mut log = [0.; 3];
        let mut savings = 0.;
        let mut valid = true;
        for &i in prompts {
            let a = samples.get(&("window".into(), i)).context("no control")?;
            let b = samples.get(&(name.into(), i)).context("missing plan")?;
            ensure!(
                a.len() == repeats && b.len() == repeats,
                "incomplete calibration"
            );
            for (x, y) in a.iter().zip(b) {
                ensure!(x[4] == 1., "inconsistent reference");
                valid &= y[4] == 1.;
                for j in 0..3 {
                    log[j] += (y[j] / x[j]).ln();
                }
                savings += x[3] - y[3];
            }
        }
        if !valid || savings <= 0. {
            rejected.push(name);
            continue;
        }
        let count = (prompts.len() * repeats) as f64;
        let ratios = log.map(|x| (x / count).exp());
        let worst = ratios[0].max(ratios[1]).max(ratios[2]);
        ranked.push((name, worst, savings / count, ratios));
    }
    ensure!(
        samples.len() == choices.len() * prompts.len() && !ranked.is_empty(),
        "unexpected observations or no exact savings"
    );
    // Prefer largest savings among measured non-slowing candidates. If none,
    // evaluate the lowest worst phase ratio, keeping it strictly experimental.
    ranked.sort_by(|a, b| match (a.1 <= 1., b.1 <= 1.) {
        (true, true) => b.2.total_cmp(&a.2).then(a.1.total_cmp(&b.1)),
        _ => a.1.total_cmp(&b.1).then(b.2.total_cmp(&a.2)),
    });
    let selected = ranked[0].0;
    out["selected"] = json!(selected);
    out["chosen"] = choices[selected].clone();
    out["pilot_metrics"] = json!(ranked
        .iter()
        .map(|t| json!({"plan":t.0,"worst":t.1,"mib_saved":t.2,"ratios_pre_dec_warm":t.3}))
        .collect::<Vec<_>>());
    out["excluded_or_reference"] = json!(rejected);
    out["needs_independent_confirmation"] = json!(true);
    Ok(out)
}
