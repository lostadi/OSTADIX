//! Run once per live graph, emitting the same five-column fence protocol.
use anyhow::{ensure, Result};
use ostadix_api::hgraph::{
    weight_windows::{retention::ReuseProfile, WeightTrace},
    HGraph,
};
use std::{
    env,
    fs::OpenOptions,
    io::{self, Read, Write},
    path::PathBuf,
};
fn main() -> Result<()> {
    let mut data = Vec::new();
    let limit = 32 << 20;
    io::stdin().take(limit + 1).read_to_end(&mut data)?;
    ensure!((data.len() as u64) <= limit, "trace too large");
    let mut obj: serde_json::Value = serde_json::from_slice(&data)?;
    ensure!(
        obj.get("keep_bytes").is_none(),
        "automatic mode has no budget argument"
    );
    obj.as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("missing graph"))?
        .insert("keep_bytes".into(), 0.into());
    let trace: WeightTrace = serde_json::from_value(obj)?;
    let mut args = env::args().skip(1);
    let id = args.next().ok_or_else(|| anyhow::anyhow!("graph index"))?;
    if id == "layout" {
        HGraph::optimize_weight_residency(&trace)?;
        println!("{}", HGraph::staging_layout_digest(&trace)?);
        return Ok(());
    }
    let step = id.parse::<u32>()?;
    let steps = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("horizon"))?
        .parse::<u32>()?;
    ensure!(
        step > 0 && step <= steps && steps <= 128 && args.next().is_none(),
        "bad horizon"
    );
    let file = PathBuf::from(env::var_os("OW_PROFILE").ok_or_else(|| anyhow::anyhow!("profile"))?);
    let profile: ReuseProfile = serde_json::from_slice(&std::fs::read(file)?)?;
    let (decision, plan) = HGraph::infer_weight_retention(&trace, &profile, step < steps)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(format!("{step}.decision.json"))?;
    serde_json::to_writer(&mut f, &decision)?;
    writeln!(f)?;
    for (r, n) in plan {
        println!("{} {} {} {} {}", r.after, r.shard, r.offset, r.bytes, n);
    }
    Ok(())
}
