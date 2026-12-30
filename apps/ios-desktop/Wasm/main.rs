//! Phone WASI entry point for the olangc-generated runtime.
use anyhow::{anyhow, bail, ensure, Context as _, Result};
use ostadix_generated_wasm_hello::{
    environment::EPHEMERAL_ENV_ID,
    eval::Evaluator,
    ir::{BackendRegistry, OIrProgram},
    parser::{ONode as N, Parser},
};
use rquickjs_core::{context::intrinsic, Context, Runtime, Value};
use std::{
    collections::HashMap,
    io::{self, Read},
};

type Bindings = HashMap<String, String>;
const VALUE: usize = 32768;
const TOTAL: usize = 131072;
#[derive(Default)]
struct Limits {
    count: usize,
    js: usize,
    expanded: usize,
}

fn check(n: &N, depth: usize, lim: &mut Limits) -> Result<()> {
    lim.count += 1;
    ensure!(depth <= 12 && lim.count <= 256, "O syntax budget exceeded");
    match n {
        N::LetBinding { expr, .. } if depth == 0 => check(expr, depth + 1, lim)?,
        N::VarRef(_) => (),
        N::RawText(t) if depth > 0 || t.trim().is_empty() => (),
        N::TypedExpr {
            lang,
            env_id: EPHEMERAL_ENV_ID,
            attr: None,
            body,
        } => {
            match lang.as_str() {
                "javascript" | "js" => {
                    lim.js += 1;
                    ensure!(lim.js <= 12, "At most 12 JavaScript stages");
                    ensure!(
                        body.iter()
                            .all(|v| matches!(v, N::RawText(_) | N::VarRef(_))),
                        "JavaScript accepts source and data references only"
                    );
                }
                "text" | "html" | "markdown" | "latex" => (),
                _ => bail!("{lang} unavailable in the WASM profile"),
            }
            for x in body {
                check(x, depth + 1, lim)?;
            }
        }
        _ => bail!("Expected local O bindings, presentation blocks or JavaScript"),
    }
    Ok(())
}

fn javascript(body: &[N], vars: &Bindings) -> Result<String> {
    let rt = Runtime::new()?;
    rt.set_memory_limit(8 * 1024 * 1024);
    rt.set_max_stack_size(128 * 1024);
    let mut left = 150;
    rt.set_interrupt_handler(Some(Box::new(move || {
        if left == 0 {
            return true;
        }
        left -= 1;
        false
    })));
    type Features = (
        intrinsic::Eval,
        intrinsic::RegExpCompiler,
        intrinsic::RegExp,
        intrinsic::Json,
        intrinsic::MapSet,
        intrinsic::Promise,
    );
    let ctx = Context::custom::<Features>(&rt)?;
    let json = ctx.with(|ctx| -> Result<String> {
        let mut src = String::new();
        for part in body {
            match part {
                N::RawText(t) => src.push_str(t),
                N::VarRef(k) => {
                    let bytes = vars
                        .get(k)
                        .with_context(|| format!("Unknown binding: {k}"))?;
                    ensure!(
                        k.bytes().all(|c| c == b'_' || c.is_ascii_alphanumeric()),
                        "Invalid binding"
                    );
                    // Bind JSON as data. A previous result is never parsed as source.
                    let name = String::from("$") + k;
                    let val = ctx.json_parse(bytes.as_bytes())?;
                    ctx.globals().set(name.as_str(), val)?;
                    src.push('(');
                    src.push_str(&name);
                    src.push(')');
                }
                _ => bail!("Invalid guest part"),
            }
        }
        let val = ctx.eval::<Value<'_>, _>(src).map_err(|_| {
            let err = ctx.catch();
            anyhow!(
                "JavaScript: {}",
                err.as_exception()
                    .and_then(|e| e.message())
                    .unwrap_or_else(|| "failed or exceeded the instruction budget".into())
            )
        })?;
        ensure!(
            !val.is_promise()
                && !val.is_undefined()
                && !val.is_symbol()
                && !val.is_function()
                && !val.is_big_int()
                && !val.as_number().is_some_and(|n| !n.is_finite()),
            "Return a finite JSON value"
        );
        let s = ctx.json_stringify(val)?.context("No result")?;
        ensure!(
            s.clone().to_cstring()?.len() <= VALUE,
            "JavaScript output exceeds 32 KiB"
        );
        Ok(s.to_string()?)
    })?;
    ensure!(!rt.is_job_pending(), "Asynchronous tasks are unavailable");
    Ok(json)
}

fn expand(n: &mut N, vars: &Bindings, lim: &mut Limits) -> Result<Option<String>> {
    let mut data = None;
    match n {
        N::TypedExpr { lang, body, .. } if matches!(lang.as_str(), "js" | "javascript") => {
            let json = javascript(body, vars)?;
            let raw = if json.starts_with('"') {
                serde_json::from_str::<String>(&json)?
            } else {
                json.clone()
            };
            ensure!(!raw.contains('\0'), "NUL result");
            lim.expanded += raw.len();
            *lang = "text".into();
            *body = vec![N::RawText(raw)];
            data = Some(json);
        }
        N::TypedExpr { body, .. } => {
            for child in body {
                expand(child, vars, lim)?;
            }
        }
        N::VarRef(k) => {
            let value = vars
                .get(k)
                .with_context(|| format!("Unknown binding: {k}"))?;
            lim.expanded += value.len();
            data = Some(value.clone());
        }
        N::RawText(t) => lim.expanded += t.len(),
        _ => bail!("Unexpected expression"),
    }
    ensure!(lim.expanded <= TOTAL, "Expansion limit exceeded");
    Ok(data)
}

fn run() -> Result<()> {
    let mut source = String::new();
    io::stdin().take(16385).read_to_string(&mut source)?;
    ensure!(
        source.len() <= 16384 && !source.contains('\0'),
        "Expected at most 16 KiB of UTF-8"
    );
    ensure!(source.matches('(').count() <= 128, "Too many parentheses");
    let mut tags = BackendRegistry::global().registered_backend_tags();
    tags.insert("js".into());
    let mut nodes = Parser::new(&source, &tags).parse()?;
    fn useful(n: &N) -> bool {
        !matches!(n,N::RawText(t) if t.trim().is_empty())
    }
    nodes.retain(useful);
    if matches!(&nodes[..],[N::TypedExpr{lang,env_id:EPHEMERAL_ENV_ID,attr:None,..}] if lang=="O") {
        if let N::TypedExpr { body, .. } = nodes.remove(0) {
            nodes = body;
        }
        nodes.retain(useful);
    }
    ensure!(
        !nodes.is_empty() && nodes.len() <= 32,
        "Expected 1 to 32 O statements"
    );
    let mut lim = Limits::default();
    for n in &nodes {
        check(n, 0, &mut lim)?;
    }
    let mut ev = Evaluator::new(std::path::PathBuf::from(".")).with_registered_backends(tags);
    let mut scope = HashMap::new();
    let mut vars = Bindings::new();
    let mut result = String::new();
    let steps = nodes.len();
    for (i, mut node) in nodes.into_iter().enumerate() {
        let binding = match &mut node {
            N::LetBinding { name, expr } => {
                ensure!(!vars.contains_key(name), "Repeated binding: {name}");
                let v = expand(expr, &vars, &mut lim)
                    .with_context(|| format!("Stage {} ({name})", i + 1))?;
                Some((name.clone(), v))
            }
            _ => {
                expand(&mut node, &vars, &mut lim).with_context(|| format!("Stage {}", i + 1))?;
                None
            }
        };
        let ir = OIrProgram::lower(&[node]);
        let val = ev
            .eval_ir_program_serial_with_scope(&ir, &mut scope)
            .with_context(|| format!("OIR stage {}", i + 1))?;
        result = val.splice_repr();
        if let Some((name, v)) = binding {
            let actual = scope
                .get(&name)
                .context("Binding missing from O scope")?
                .splice_repr();
            ensure!(actual.len() <= VALUE, "O binding exceeds 32 KiB");
            let json = v.unwrap_or(serde_json::to_string(&actual)?);
            vars.insert(name, json);
        }
        ensure!(result.len() <= TOTAL, "Output too large");
    }
    println!("{}", result.trim_end());
    println!(
        "\nWASM32 · {steps} O statements · {} JS stages · {} bindings",
        lim.js,
        vars.len()
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e:#}");
        std::process::exit(1)
    }
}
