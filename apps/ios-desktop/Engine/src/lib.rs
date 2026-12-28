//! Synchronous C bridge. Call from a background queue, copy the UTF-8
//! response and return its pointer with ostadix_free. All output is text.
use std::collections::HashMap;
use std::ffi::{c_char, c_int, CStr, CString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ostadix_api::{
    api::Evaluator,
    environment::EPHEMERAL_ENV_ID,
    executor::CancellationToken,
    ir::{BackendRegistry, ExecutionMode},
    ocore as oc,
    parser::{ONode, Parser},
};

mod guest;
mod machine;
mod wasm;
mod worker;
#[cfg(test)]
mod tests;
type Result<T, E = String> = std::result::Result<T, E>;
const MAX_INPUT: usize = 16 * 1024;
const MAX_OUTPUT: usize = 256 * 1024;
static RUNNING: AtomicBool = AtomicBool::new(false);
struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

fn bridge(bytes: &[u8], mode: c_int) -> Result<String> {
    if bytes.len() > MAX_INPUT {
        return Err("Maximum source size is 16 KiB.".into());
    }
    if mode == 5 {
        return match bytes {
            b"Routes.O" => Ok(include_str!("../../Wasm/Routes.O").to_owned()),
            b"Geometry.O" => Ok(include_str!("../../Wasm/Geometry.O").to_owned()),
            b"expected.json" => Ok(include_str!("../../Wasm/expected.json").to_owned()),
            _ => Err("Unknown bundled example.".into()),
        };
    }
    if !(0..=4).contains(&mode) {
        return Err("Unknown execution mode.".into());
    }
    let src = std::str::from_utf8(bytes).map_err(|_| "Source must be UTF-8.")?;
    if src.trim().is_empty() {
        return Err("Enter a program first.".into());
    }
    if RUNNING.swap(true, Ordering::Acquire) {
        return Err("The engine is busy.".into());
    }
    let _permit = Permit;
    // Keep parsing off the small default stack of an iOS dispatch worker.
    let src = src.to_owned();
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || run(&src, mode))
        .map_err(|e| format!("Worker unavailable: {e}"))?
        .join()
        .map_err(|_| "Engine failed while processing this document.".to_string())?
}

/// # Safety
/// 'source' must be null or point to a valid terminated C string for this
/// call's duration. The returned string is owned by the caller.
#[no_mangle]
pub unsafe extern "C" fn ostadix_run(source: *const c_char, mode: c_int) -> *mut c_char {
    let result = std::panic::catch_unwind(|| {
        if source.is_null() {
            return Err("Missing source.".to_string());
        }
        bridge(unsafe { CStr::from_ptr(source) }.to_bytes(), mode)
    })
    .unwrap_or_else(|_| Err("Engine failure.".to_string()));
    let reply = match result {
        Ok(s) if s.len() <= MAX_OUTPUT => format!("OK\n{s}"),
        Ok(_) => "ERR\nOutput exceeds 256 KiB.".into(),
        Err(msg) => format!("ERR\n{msg}"),
    };
    CString::new(reply)
        .unwrap_or_else(|_| c"ERR\nOutput contains NUL.".to_owned())
        .into_raw()
}

/// # Safety
/// Only pass null or a pointer returned by ostadix_run, exactly once.
#[no_mangle]
pub unsafe extern "C" fn ostadix_free(result: *mut c_char) {
    if !result.is_null() {
        drop(unsafe { CString::from_raw(result) });
    }
}

fn run(src: &str, mode: c_int) -> Result<String, String> {
    match mode {
        0 => render(src),
        3 => guest::javascript(src),
        4 => wasm::execute(src),
        1 | 2 => {
            let (hir, mir) = compile(src)?;
            if mode == 1 {
                oc::codegen_aarch64::emit_assembly(&hir, &mir).map_err(|e| e.to_string())
            } else {
                machine::execute(&hir, &mir)
            }
        }
        _ => Err("Unknown execution mode.".into()),
    }
}

// Use the registered O grammar, then recursively check the exact nodes sent
// to the evaluator. Filtering the parser's tag set would let it silently
// reinterpret a forbidden nested backend as literal text.
fn render(src: &str) -> Result<String> {
    if src.matches('(').count() > 96 {
        return Err("Too many opening parentheses.".into());
    }
    let mut tags = BackendRegistry::global().registered_backend_tags();
    // The local guest module also accepts a short tag, expanded before lowering.
    tags.insert("js".to_owned());
    let mut nodes = Parser::new(src, &tags)
        .parse()
        .map_err(|e| format!("{e:#}"))?;
    // An outer O sequence contains ordinary document statements. Keep every
    // nested node subject to the same checks as an unwrapped document.
    nodes.retain(|n| !matches!(n, ONode::RawText(t) if t.trim().is_empty()));
    if matches!(nodes.as_slice(), [ONode::TypedExpr { lang, env_id: EPHEMERAL_ENV_ID, attr: None, .. }] if lang == "O")
    {
        if let Some(ONode::TypedExpr { body, .. }) = nodes.pop() {
            nodes = body;
        }
    }
    if nodes.is_empty() {
        return Err("Empty O document.".into());
    }
    // Reject forbidden nodes anywhere in the original tree before evaluating
    // a JS leaf. Re-check the concrete output sizes after substitution.
    let mut preflight = RenderBudget {
        allow_js: true,
        ..Default::default()
    };
    for n in &nodes {
        preflight.measure(n, 0)?;
    }
    guest::expand(&mut nodes)?;
    let mut budget = RenderBudget::default();
    for n in &nodes {
        budget.measure(n, 0)?;
    }
    let mut ev = Evaluator::new(PathBuf::new())
        .with_registered_backends(tags)
        .with_local_worker_parallelism(1);
    let value = ev
        .eval_document_controlled(
            nodes,
            CancellationToken::new(),
            Some(Instant::now() + Duration::from_secs(3)),
        )
        .map_err(|e| format!("{e:#}"))?;
    Ok(value.splice_repr())
}

#[derive(Default)]
struct RenderBudget {
    allow_js: bool,
    names: HashMap<String, usize>,
    nodes: usize,
    bytes: usize,
}
impl RenderBudget {
    fn measure(&mut self, n: &ONode, depth: usize) -> Result<usize> {
        self.nodes += 1;
        if depth > 12 || self.nodes > 192 {
            return Err("O document too complex.".into());
        }
        let size = match n {
            ONode::RawText(t) if depth > 0 || t.trim().is_empty() => t.len(),
            ONode::RawText(_) => return Err("Use text^(...)_text for literal text.".into()),
            ONode::VarRef(name) => *self
                .names
                .get(name)
                .ok_or_else(|| format!("Undefined variable: {name}"))?,
            ONode::LetBinding { name, expr } if depth == 0 => {
                if self.names.len() >= 24 || self.names.contains_key(name) {
                    return Err("Use at most 24 distinct bindings without reassignment.".into());
                }
                let size = self.measure(expr, depth + 1)?;
                self.names.insert(name.clone(), size);
                size
            }
            ONode::TypedExpr {
                lang,
                env_id: EPHEMERAL_ENV_ID,
                attr: None,
                body,
            } if self.allow_js && matches!(lang.as_str(), "js" | "javascript") => {
                if !body.iter().all(|n| matches!(n, ONode::RawText(_))) {
                    return Err(
                        "JavaScript needs raw source without splices or nested blocks.".into(),
                    );
                }
                // The guest module enforces its own size and time limits.
                0
            }
            ONode::TypedExpr {
                lang,
                env_id: EPHEMERAL_ENV_ID,
                attr: None,
                body,
            } => {
                let spec = BackendRegistry::global().interface_for(lang);
                if !matches!(
                    spec.canonical.as_str(),
                    "text" | "html" | "markdown" | "latex"
                ) || !spec.pure
                    || spec.execution != ExecutionMode::InlineValue
                    || !spec.required_authorities.is_empty()
                {
                    return Err(format!(
                        "Backend '{lang}' is unavailable here. Use text, html, markdown, latex or a JavaScript leaf."
                    ));
                }
                let mut total = 0usize;
                for child in body {
                    // HTML escaping takes at most six bytes per input byte.
                    let factor = if spec.canonical == "html" && !matches!(child, ONode::RawText(_))
                    {
                        6
                    } else {
                        1
                    };
                    total = total
                        .saturating_add(self.measure(child, depth + 1)?.saturating_mul(factor));
                }
                total
            }
            _ => {
                return Err("Calls, code splices, environments and attributes are disabled.".into())
            }
        };
        self.bytes = self.bytes.saturating_add(size);
        if self.bytes > MAX_OUTPUT {
            return Err("O expansion budget exceeded.".into());
        }
        Ok(size)
    }
}

fn compile(src: &str) -> Result<(oc::hir::HirProgram, oc::mir::MirProgram)> {
    use oc::lexer::TokenKind as K;
    const FILE: &str = "main.oc";
    let tokens = oc::lexer::lex(FILE, src).map_err(|e| e.to_string())?;
    if tokens.len() > 1500 {
        return Err("O-core source exceeds 1500 tokens.".into());
    }
    // A statement can be deep even without delimiters (e.g. unary chains).
    let (mut depth, mut run) = (0usize, 0usize);
    for token in &tokens {
        run += 1;
        match token.kind {
            K::LParen | K::LBrace => depth += 1,
            K::RParen | K::RBrace => depth = depth.saturating_sub(1),
            K::Semi => run = 0,
            K::Unsafe
            | K::Extern
            | K::Asm
            | K::Static
            | K::Struct
            | K::Enum
            | K::LBracket
            | K::RBracket
            | K::Use
            | K::At
            | K::String(_)
            | K::ByteString(_) => {
                return Err(format!(
                    "Line {}: only self-contained scalar O-core functions are supported.",
                    token.span.line
                ))
            }
            _ => {}
        }
        if depth > 24 || run > 96 {
            return Err("O-core expression or nesting budget exceeded.".into());
        }
    }
    let ast = oc::parser::parse(FILE, src).map_err(|e| e.to_string())?;
    let hir = oc::typeck::check(&[(FILE.into(), ast)]).map_err(|e| e.to_string())?;
    let mir = oc::mir::lower(&hir).map_err(|e| e.to_string())?;
    if mir.functions.is_empty() {
        return Err("Define at least one function.".into());
    }
    Ok((hir, mir))
}
