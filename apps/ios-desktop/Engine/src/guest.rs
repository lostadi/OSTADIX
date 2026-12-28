//! Local, synchronous OSTADIX JavaScript profile. Each raw js/javascript leaf
//! runs in a fresh QuickJS interpreter without loaders, host calls or job pumps.
//! The last expression supplies a literal string or compact JSON. Expansion is
//! eager, so callers must validate the enclosing O program before calling it.
//! Timeouts are cooperative VM interrupts, not a separate OS sandbox.

use ostadix_api::parser::ONode;
use rquickjs_core::{context::intrinsic, Context, Runtime, Value};
use std::time::{Duration, Instant};

const SOURCE_BYTES: usize = 16 * 1024;
const OUTPUT_BYTES: usize = 64 * 1024;
const MAX_SCRIPTS: usize = 8;
const SCRIPT_TIME: Duration = Duration::from_millis(100);
const DOCUMENT_TIME: Duration = Duration::from_millis(500);
const TIMEOUT: &str = "JavaScript time limit reached";

/// Evaluate one script and return its final value, with no persistent globals.
pub fn javascript(source: &str) -> Result<String, String> {
    run(source, Instant::now() + SCRIPT_TIME, OUTPUT_BYTES)
}

fn run(source: &str, deadline: Instant, available: usize) -> Result<String, String> {
    if source.len() > SOURCE_BYTES {
        return Err("JavaScript source exceeds 16 KiB".into());
    }
    if Instant::now() >= deadline {
        return Err(TIMEOUT.into());
    }
    let rt = Runtime::new().map_err(|e| format!("QuickJS initialization failed: {e}"))?;
    // Use rquickjs-core's default allocator. A custom allocator can disable this limit.
    rt.set_memory_limit(8 * 1024 * 1024);
    rt.set_max_stack_size(128 * 1024);
    rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    // No shared memory or blocking Atomics.wait. Promises are never awaited.
    type Features = (
        intrinsic::Eval,
        intrinsic::RegExpCompiler,
        intrinsic::RegExp,
        intrinsic::Json,
        intrinsic::MapSet,
        intrinsic::Promise,
    );
    let context =
        Context::custom::<Features>(&rt).map_err(|e| format!("QuickJS context failed: {e}"))?;
    let result = context.with(|ctx| -> Result<String, String> {
        let value = ctx.eval::<Value<'_>, _>(source).map_err(|e| {
            if Instant::now() >= deadline {
                return TIMEOUT.to_owned();
            }
            let thrown = ctx.catch();
            let detail = thrown
                .as_exception()
                .and_then(|e| e.message())
                .or_else(|| thrown.as_string().and_then(|s| s.to_string().ok()))
                .unwrap_or_else(|| e.to_string());
            format!(
                "JavaScript error: {}",
                detail.chars().take(240).collect::<String>()
            )
        })?;
        if value.is_promise()
            || value.is_function()
            || value.is_undefined()
            || value.is_symbol()
            || value.is_big_int()
            || value.as_number().is_some_and(|n| !n.is_finite())
        {
            return Err("End the script with a string or a JSON-compatible value".into());
        }
        let text = if let Some(s) = value.as_string() {
            s.clone()
        } else {
            ctx.json_stringify(value)
                .map_err(|_| "JavaScript result could not be serialized")?
                .ok_or("JavaScript result has no JSON representation")?
        };
        // Check the byte budget before copying into Rust. The final checked
        // conversion also handles JS strings with lone UTF-16 surrogates.
        let size = text
            .clone()
            .to_cstring()
            .map_err(|_| "JavaScript result conversion failed")?
            .len();
        if size > available {
            return Err("Combined JavaScript output exceeds 64 KiB".into());
        }
        text.to_string()
            .map_err(|_| "JavaScript result is not valid UTF-8".to_owned())
    });
    if Instant::now() >= deadline {
        return Err(TIMEOUT.into());
    }
    if rt.is_job_pending() {
        return Err("Asynchronous JavaScript is unavailable in the local profile".into());
    }
    result
}

struct Leaf<'a> {
    lang: &'a mut String,
    body: &'a mut Vec<ONode>,
    source: String,
}

fn collect<'a>(
    node: &'a mut ONode,
    depth: usize,
    leaves: &mut Vec<Leaf<'a>>,
) -> Result<(), String> {
    if depth > 64 {
        return Err("OSTADIX expression exceeds the local nesting limit".into());
    }
    match node {
        ONode::TypedExpr {
            lang,
            env_id,
            attr,
            body,
        } => {
            if !matches!(lang.as_str(), "javascript" | "js") {
                if lang != "quote" && attr.is_none() {
                    for child in body {
                        collect(child, depth + 1, leaves)?;
                    }
                }
                return Ok(());
            }
            if *env_id != u32::MAX || attr.is_some() {
                return Err("Local JavaScript accepts no environment IDs or attributes".into());
            }
            if leaves.len() >= MAX_SCRIPTS {
                return Err("At most 8 JavaScript blocks per document".into());
            }
            let mut source = String::new();
            for child in body.iter() {
                let ONode::RawText(raw) = child else {
                    return Err(
                        "JavaScript needs raw source without splices or nested blocks".into(),
                    );
                };
                if raw.len() > SOURCE_BYTES - source.len() {
                    return Err("JavaScript source exceeds 16 KiB".into());
                }
                source.push_str(raw);
            }
            leaves.push(Leaf { lang, body, source });
        }
        ONode::Call { args: body, .. } => {
            for child in body {
                collect(child, depth + 1, leaves)?;
            }
        }
        ONode::LetBinding { expr, .. } => collect(expr, depth + 1, leaves)?,
        ONode::RawText(_) | ONode::VarRef(_) => {}
    }
    Ok(())
}

/// Commit all replacements together. A failed script leaves the input unchanged.
/// The result is a RawText node, even if its bytes look like executable O syntax.
pub fn expand(nodes: &mut [ONode]) -> Result<(), String> {
    let deadline = Instant::now() + DOCUMENT_TIME;
    let mut leaves = Vec::new();
    for node in nodes {
        collect(node, 0, &mut leaves)?;
    }
    let mut available = OUTPUT_BYTES;
    for leaf in &mut leaves {
        let end = deadline.min(Instant::now() + SCRIPT_TIME);
        leaf.source = run(&leaf.source, end, available)?;
        available -= leaf.source.len();
    }
    for leaf in leaves {
        *leaf.lang = "text".into();
        *leaf.body = vec![ONode::RawText(leaf.source)];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guest(lang: &str, source: &str) -> ONode {
        ONode::TypedExpr {
            lang: lang.into(),
            attr: None,
            env_id: u32::MAX,
            body: vec![ONode::RawText(source.into())],
        }
    }

    #[test]
    fn real_js_and_fresh_globals() {
        assert_eq!(javascript("const x = 6; x * 7").unwrap(), "42");
        assert_eq!(javascript("[1, 2, 3].map(x => x ** 2)").unwrap(), "[1,4,9]");
        assert_eq!(javascript("'  λ  '").unwrap(), "  λ  ");
        assert_eq!(javascript("globalThis.x = 3; x").unwrap(), "3");
        assert_eq!(javascript("typeof x").unwrap(), "undefined");
        assert_eq!(
            javascript("typeof fetch + typeof require + typeof process").unwrap(),
            "undefinedundefinedundefined"
        );
        assert!(javascript("Promise.resolve(4)").is_err());
        assert!(javascript("const = ;").is_err());
    }

    #[test]
    fn nested_result_is_literal() {
        let wrap = |arg| ONode::LetBinding {
            name: "x".into(),
            expr: Box::new(ONode::Call {
                fn_name: "f".into(),
                args: vec![arg],
            }),
        };
        let mut nodes = vec![wrap(guest("javascript", "'js^(1 + 1)_js'"))];
        expand(&mut nodes).unwrap();
        assert_eq!(nodes, vec![wrap(guest("text", "js^(1 + 1)_js"))]);
    }

    #[test]
    fn invalid_guests_never_partially_replace_the_tree() {
        for bad in 0..4 {
            let mut nodes = vec![guest("js", "2"), guest("javascript", "throw 3")];
            if let ONode::TypedExpr {
                attr, env_id, body, ..
            } = &mut nodes[1]
            {
                match bad {
                    0 => *attr = Some("lazy".into()),
                    1 => *env_id = 1,
                    2 => body.push(ONode::VarRef("x".into())),
                    _ => {}
                }
            }
            let before = nodes.clone();
            assert!(expand(&mut nodes).is_err());
            assert_eq!(nodes, before);
        }
    }

    #[test]
    fn enforced_limits_and_recovery() {
        assert!(javascript(&" ".repeat(SOURCE_BYTES + 1)).is_err());
        assert!(javascript("'x'.repeat(65537)").is_err());
        assert!(javascript("'x'.repeat(16 * 1024 * 1024)").is_err());
        assert!(javascript("function f(){ return 1 + f() } f()").is_err());
        assert!(expand(&mut vec![guest("js", "1"); MAX_SCRIPTS + 1]).is_err());
        assert!(expand(&mut vec![guest("js", "'x'.repeat(33000)"); 2]).is_err());
        assert_eq!(javascript("for (;;) {}").unwrap_err(), TIMEOUT);
        assert_eq!(javascript("40 + 2").unwrap(), "42");
    }
}
