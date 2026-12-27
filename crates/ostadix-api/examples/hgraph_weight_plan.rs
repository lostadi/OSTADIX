//! One graph per invocation. Machine output is "after shard offset bytes release_bytes".
use ostadix_api::hgraph::{weight_windows::WeightTrace, HGraph};
use std::io::{self, Read};
fn main() -> anyhow::Result<()> {
    let mut data = Vec::new();
    let limit = 32 << 20;
    io::stdin().take(limit + 1).read_to_end(&mut data)?;
    anyhow::ensure!(data.len() as u64 <= limit, "trace too large");
    let trace: WeightTrace = serde_json::from_slice(&data)?;
    for (r, n) in HGraph::weight_staging_windows(trace)? {
        println!("{} {} {} {} {}", r.after, r.shard, r.offset, r.bytes, n);
    }
    Ok(())
}
