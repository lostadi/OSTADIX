//! cargo run -p ostadix-api --example finite_hgraph -- graph.json OUT
use ostadix_api::hgraph::finite::FiniteRegion;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{Read, Write},
    path::PathBuf,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let input = PathBuf::from(args.next().ok_or("missing graph path")?);
    let out = PathBuf::from(args.next().ok_or("missing output directory")?);
    if args.next().is_some() {
        return Err("invalid arguments or input size".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(input)?
        .take(32 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    let region = FiniteRegion::from_json(&bytes)?;
    let mut port = region.discover()?;
    fs::create_dir_all(&out)?;
    if out.join("recipe.json").exists() || out.join("manifest.json").exists() {
        return Err("output already exists".into());
    }
    let mut manifest = std::io::BufWriter::new(fs::File::create_new(out.join("manifest.json"))?);
    serde_json::to_writer(&mut manifest, &port)?;
    manifest.flush()?;
    // Keep one unmerged basis in a small portable recipe. The replay program
    // rebuilds other tables and checks their exact emitted little-endian bytes.
    let mut hashes = vec![];
    for (k, p) in port.plans.iter_mut().enumerate() {
        let mut h = Sha256::new();
        let mut raw = Vec::with_capacity(p.table.len() * (p.bits as usize / 8));
        for &v in &p.table {
            raw.extend_from_slice(&v.to_le_bytes()[..p.bits as usize / 8]);
        }
        h.update(&raw);
        hashes.push(hex::encode(h.finalize()));
        println!("{}  {} bytes  bounds {:?}", p.name, raw.len(), p.bounds);
        if k > 0 {
            p.table.clear();
        }
    }
    println!(
        "components {:?}  assignments {}  max {}",
        port.components, port.assignments, port.max_shifted_sum
    );
    let recipe = serde_json::json!({"graph":port,"table_sha256":hashes});
    fs::File::create_new(out.join("recipe.json"))?.write_all(&serde_json::to_vec(&recipe)?)?;
    Ok(())
}
