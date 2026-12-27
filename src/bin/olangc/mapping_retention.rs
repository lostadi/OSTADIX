//! Specialize the mapping lifetime analysis for a verified OIR consumer.
//! Unlike the legacy sizing report this interface accepts no loader choices.
use super::{analyze, hash, import, Meta};
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};
#[path = "mapping_core.rs"]
mod core_pass;
const CORE: &str = include_str!("mapping_core.rs");
const WASM: &str = include_str!("mapping_wasm.rs");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    page_size: u32,
    events: Vec<[u32; 3]>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingInput {
    backend: String,
    file_bytes: u32,
    model_sha256: String,
    worker_source_sha256: String,
    header_sha256: String,
    prompts_sha256: String,
    observed: Vec<Meta>,
    trace: Option<Trace>,
}

fn portable(bytes: u32, tokens: u32) -> Result<Vec<u8>> {
    let program=format!("#![no_std]\n{CORE}\nconst FILE_BYTES:u32={bytes};\nconst GENERATION:u32={tokens};\n{WASM}\n");
    let mut child = Command::new("rustc")
        .args([
            "-",
            "--crate-name",
            "ostadix_mapping_pass",
            "--edition",
            "2021",
            "--crate-type",
            "cdylib",
            "--target",
            "wasm32-wasip1",
            "-C",
            "opt-level=s",
            "-C",
            "panic=abort",
            "-C",
            "strip=symbols",
            "-C",
            "link-arg=--no-entry",
            "-o",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("mapping code generation requires rustc with wasm32-wasip1")?;
    let sent = child
        .stdin
        .take()
        .context("rustc stdin")?
        .write_all(program.as_bytes());
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success() && out.stdout.starts_with(b"\0asm"),
        "portable lowering failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    sent?;
    Ok(out.stdout)
}

pub(crate) fn compile_mapping(source: &str, bytes: &[u8], emit: bool) -> Result<Value> {
    let need = analyze(&import(source)?)?;
    ensure!(
        need.terminal(),
        "mapping profile requires a closed terminal consumer"
    );
    let m: MappingInput = serde_json::from_slice(bytes).context("invalid mapping facts")?;
    ensure!(
        m.backend == "llama.cpp-gguf-sync-v1",
        "unsupported mapping transfer contract"
    );
    ensure!(
        m.file_bytes > 0 && (1..=12).contains(&m.observed.len()),
        "invalid model or batch size"
    );
    for id in [
        &m.model_sha256,
        &m.worker_source_sha256,
        &m.header_sha256,
        &m.prompts_sha256,
    ] {
        ensure!(
            id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid model, prompt or backend digest"
        );
    }
    for x in &m.observed {
        let _ = need.lower_profile(x, false, None)?;
        ensure!(
            x.prompt + need.tokens <= x.defaults[0],
            "default context too small"
        );
    }
    let mut plan = json!({"schema":"ostadix.mapping-retention/v1","backend":m.backend,
        "file_bytes":m.file_bytes,"model_sha256":m.model_sha256,"prompts_sha256":m.prompts_sha256,
        "worker_source_sha256":m.worker_source_sha256,"header_sha256":m.header_sha256,
        "source_sha256":hash(source.as_bytes()),"facts_sha256":hash(bytes),
        "generate":need.tokens,"observed":m.observed,"pass_source_sha256":hash(CORE.as_bytes()),
        "assumptions":["immutable regular file","CPU synchronous transfers","persistent borrows remain live","advice only"]});
    if emit {
        ensure!(
            m.trace.is_none(),
            "portable pass expects facts without recorded transfers"
        );
        let module = portable(m.file_bytes, need.tokens)?;
        plan["pass_sha256"] = json!(hash(&module));
        plan["wasm_hex"] = json!(module
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>());
    } else {
        let t = m
            .trace
            .context("native mapping compilation requires a backend trace")?;
        let page = t.page_size;
        ensure!(
            (4096..=65536).contains(&page) && page.is_power_of_two(),
            "invalid page size"
        );
        let n = (m.file_bytes / page) as usize;
        ensure!(
            n <= core_pass::MAX_PAGES && t.events.len() <= core_pass::MAX_EVENTS,
            "trace too large"
        );
        let mut out = vec![[0; 3]; n];
        let count = core_pass::derive(
            m.file_bytes,
            page,
            &t.events,
            &mut vec![0; n],
            &mut vec![0; t.events.len()],
            &mut out,
        )
        .map_err(|reason| anyhow::anyhow!(reason))?;
        out.truncate(count);
        plan["releases"] = json!(out);
        plan["page_size"] = json!(page);
        plan["event_count"] = json!(t.events.len());
    }
    Ok(plan)
}
