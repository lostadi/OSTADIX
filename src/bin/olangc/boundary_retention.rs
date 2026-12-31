//! Explicit HGraph byte-retention profile. Never run an input document during
//! analysis. Construct a bounded scalar expression from a closed grammar,
//! then ask the actual guest engine about all 256 inputs to that expression.
//! The native graph planner knows neither the operators nor their spelling.
use anyhow::{bail, ensure, Context, Result};
use o_lang::hgraph::semantics::boundary::ByteBoundary;
use o_lang::ir::{OIr, PlanNodeId};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Command;

fn decimal(s: &str) -> Result<u32> {
    ensure!(
        !s.is_empty()
            && s.len() <= 6
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0')),
        "expected a canonical unsigned decimal"
    );
    Ok(s.parse()?)
}

// Operands alternate with binary operators. No calls, attributes, comments,
// assignment, exponentiation, shifts, increment or non-ASCII tokens. Never
// join tokens separated in the input. Keep the engine's own precedence.
fn scalar(s: &str, js: bool) -> Result<String> {
    ensure!(
        s.is_ascii() && s.len() <= 512,
        "expected a short scalar expression"
    );
    let mut rest = s;
    let (mut atom, mut depth) = (true, 0usize);
    let mut out = Vec::new();
    while !rest.is_empty() {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            break;
        }
        ensure!(out.len() < 96, "expression too long");
        let n = if atom {
            match rest.as_bytes()[0] {
                b'(' => {
                    depth += 1;
                    1
                }
                b'x' => {
                    atom = false;
                    1
                }
                b'0'..=b'9' => {
                    let n = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                    decimal(&rest[..n])?;
                    atom = false;
                    n
                }
                _ => bail!("expected x, an unsigned decimal or parentheses"),
            }
        } else if rest.starts_with(')') {
            ensure!(depth > 0, "unbalanced expression");
            depth -= 1;
            1
        } else {
            let op = [
                "===", "!==", "==", "!=", "<=", ">=", "<", ">", "+", "-", "*", "%", "&", "|", "^",
            ]
            .into_iter()
            .find(|op| rest.starts_with(op))
            .context("unsupported scalar operator")?;
            ensure!(js || op.len() < 3, "JavaScript comparison in Python");
            atom = true;
            op.len()
        };
        out.push(&rest[..n]);
        rest = &rest[n..];
    }
    ensure!(!atom && depth == 0, "incomplete scalar expression");
    Ok(out.join(" "))
}

fn observe(expr: &str, js: bool) -> Result<Vec<u64>> {
    // Distinct labels for Booleans and integers. Reject partial, non-byte,
    // signed-zero and non-finite results even off the producer's sample.
    let mut cmd = if js {
        let mut c = Command::new("node");
        c.env_remove("NODE_OPTIONS")
            .env_remove("NODE_PATH")
            .arg("-e")
            .arg(format!(
                r#"
const f = x => ({expr});
console.log(JSON.stringify(Array.from({{length:256}},(_,x)=>{{
    const v=f(x);
    if(typeof v === "boolean") return 256+Number(v);
    if(!Number.isInteger(v)||Object.is(v,-0)||v<0||v>255) throw Error("outside byte profile");
    return v;
}})));
"#
            ));
        c
    } else {
        let mut c = Command::new("python3");
        c.args(["-I", "-S", "-c"]).arg(format!(
            r#"
import json
out=[]
for x in range(256):
    v=({expr})
    if type(v) is bool: v=256+int(v)
    elif type(v) is not int or not 0<=v<=255: raise ValueError("outside byte profile")
    out.append(v)
print(json.dumps(out))
"#
        ));
        c
    };
    let out = cmd.output().context("starting scalar semantics engine")?;
    ensure!(
        out.status.success(),
        "reader must be total and return a byte or boolean on all 256 inputs"
    );
    let values: Vec<u64> = serde_json::from_slice(&out.stdout)?;
    ensure!(
        values.len() == 256 && values.iter().all(|&v| v <= 257),
        "invalid observation table"
    );
    Ok(values)
}

const DYNAMIC: &str = "list(bytes.fromhex(os.environ[\"OSTADIX_INPUT_HEX\"]))";
fn producer(s: &str) -> Result<String> {
    if s.trim_matches('\n') == format!("import os\n{DYNAMIC}") {
        return Ok(DYNAMIC.to_owned());
    }
    let s = s.trim();
    ensure!(
        s.is_ascii() && !s.contains(['\n', '\r', '\x0b', '\x0c']),
        "expected a single-line byte source"
    );
    if let Some(t) = s.strip_prefix("list(range(256))") {
        if !t.is_empty() {
            let n = t
                .trim()
                .strip_prefix('*')
                .context("expected a repetition count")?;
            ensure!(decimal(n.trim())? <= 4096, "too many repetitions");
        }
    } else {
        let items = s
            .strip_prefix('[')
            .and_then(|t| t.strip_suffix(']'))
            .context("expected a Python byte list")?;
        if !items.trim().is_empty() {
            for t in items.split(',') {
                ensure!(decimal(t.trim())? <= 255, "expected a byte");
            }
        }
    }
    Ok(s.to_owned())
}

fn reader(a: &str, b: &str, js: bool) -> Result<String> {
    // Newlines within the JavaScript body switch the hosted evaluator to
    // script mode. Normalizing one away would change the observable result.
    let a = a.trim_start();
    let b = b.trim_end();
    for part in [a, b] {
        ensure!(
            part.is_ascii() && !part.contains(['\n', '\r', '\x0b', '\x0c']),
            "expected a single-line map"
        );
    }
    let a = a.trim_end();
    let b = b.trim_start();
    let s = if js {
        ensure!(a == "(", "expected one input to JavaScript map");
        b.strip_prefix(").map(")
            .and_then(|s| s.trim_start().strip_prefix('x'))
            .and_then(|s| s.trim_start().strip_prefix("=>"))
            .and_then(|s| s.strip_suffix(')'))
            .context("expected .map(x => expression)")?
    } else {
        ensure!(b == ")]", "expected one input to Python comprehension");
        a.strip_prefix('[')
            .and_then(|s| s.strip_suffix(" for x in ("))
            .context("expected [expression for x in (input)]")?
    };
    scalar(s.trim(), js)
}

// Little-endian bit stream in a tagged ASCII envelope. The tag prevents
// automatic JSON coercion. Preserve vector length even at zero bits.
fn py_decode(input: &str, c: &ByteBoundary) -> String {
    if c.bits == 8 {
        return format!("a = {input}\n");
    }
    format!(
        r#"import base64
tag, n, payload = ({input}).split(":")
b = base64.b64decode(payload, validate=True) + bytes(1)
w = {w}
r = {r:?}
a = [r[((b[j//8] + 256*b[j//8+1]) >> (j%8)) & ((1<<w)-1)] for j in (i*w for i in range(int(n)))] if w else [r[0]]*int(n)
"#,
        w = c.bits,
        r = c.representatives
    )
}

fn py_encode(c: &ByteBoundary) -> String {
    if c.bits == 8 {
        return "a".to_owned();
    }
    let table = if c.bits == 0 { &[][..] } else { &c.encoder[..] };
    format!(
        r#"import base64
w = {w}
codes = {table:?}
b = bytearray((len(a)*w+7)//8)
if w:
    for i, x in enumerate(a):
        j, shift = divmod(i*w, 8)
        v = codes[x] << shift
        b[j] |= v & 255
        if shift+w>8:
            b[j+1] |= v >> 8
"q:" + str(len(a)) + ":" + base64.b64encode(b).decode("ascii")"#,
        w = c.bits
    )
}

// The hosted JS expression backend expects a single expression, without
// statement delimiters. Buffer is supplied by the standard Node backend.
fn js_decode(input: &str, c: &ByteBoundary) -> String {
    if c.bits == 8 {
        return format!("({input})");
    }
    format!(
        r#"((p,w,r)=>((b)=>Array.from({{length:Number(p[1])}},(_,i)=>((j)=>r[((b[j>>3]|(b[(j>>3)+1]<<8))>>(j&7))&((1<<w)-1)])(i*w)))(Buffer.from(p[2],"base64")))(({input}).split(":"),{w},{r:?})"#,
        w = c.bits,
        r = c.representatives
    )
}

fn js_encode(a: &str, c: &ByteBoundary) -> String {
    if c.bits == 8 {
        return a.to_owned();
    }
    if c.bits == 0 {
        return format!(r#"("q:"+({a}).length+":")"#);
    }
    format!(
        r#"((a,w,t)=>((b)=>(a.forEach((v,i)=>((j,d)=>(b[j>>3]|=d,((j&7)+w>8)&&(b[(j>>3)+1]|=d>>8)))(i*w,t[v]<<((i*w)&7))),"q:"+a.length+":"+b.toString("base64")))(Buffer.alloc(Math.ceil(a.length*w*0.125))))({a},{w},{t:?})"#,
        w = c.bits,
        t = c.encoder
    )
}

fn emit_source(source: &str, out: &ByteBoundary) -> String {
    let import = if source == DYNAMIC { "import os\n" } else { "" };
    format!(
        "python^(\n{import}a = {source}\n{}\n)_python",
        py_encode(out)
    )
}

fn emit_reader(input: &str, expr: &str, cut: &ByteBoundary, next: Option<&ByteBoundary>) -> String {
    if cut.to == "javascript" {
        let a = format!("({}).map(x => ({expr}))", js_decode(input, cut));
        let out = next.map_or_else(|| a.clone(), |c| js_encode(&a, c));
        format!("javascript^( {out} )_javascript")
    } else {
        let mut b = py_decode(input, cut);
        b += &format!("a = [({expr}) for x in a]\n");
        b += &next.map_or_else(|| "a".to_owned(), py_encode);
        format!("python^(\n{b}\n)_python")
    }
}

fn emit(
    source: &str,
    exprs: &BTreeMap<PlanNodeId, String>,
    cuts: &[ByteBoundary],
    scoped: bool,
) -> Result<String> {
    let first = cuts.first().context("missing byte boundary")?;
    let mut program = emit_source(source, first);
    if !scoped {
        for (i, cut) in cuts.iter().enumerate() {
            ensure!(
                i == 0 || cuts[i - 1].reader == cut.producer,
                "expected a single byte path"
            );
            program = emit_reader(&program, &exprs[&cut.reader], cut, cuts.get(i + 1));
        }
        return Ok(program + "\n");
    }

    // A private binding is encoded once. Name only generated bindings in the
    // decoders to avoid capturing user names such as 'int' or 'Buffer'.
    let name = |id: PlanNodeId| format!("hg_bytes_{}", id.0);
    let mut result = format!("O^(\nlet {} = {program}\n", name(first.producer));
    let mut members = Vec::new();
    let mut stages: Vec<_> = cuts.iter().collect();
    // Plan IDs are in OIR preorder. In this profile Stores occur in source
    // order, followed by exactly the all() members, also in source order.
    stages.sort_by_key(|c| c.reader);
    for cut in stages {
        let next = cuts.iter().find(|c| c.producer == cut.reader);
        let block = emit_reader(&name(cut.producer), &exprs[&cut.reader], cut, next);
        if next.is_some() {
            result += &format!("let {} = {block}\n", name(cut.reader));
        } else {
            members.push(block);
        }
    }
    Ok(format!("{result}all({})\n)_O\n", members.join(", ")))
}

// Exactly one direct, bare binding. Never splice, evaluate or normalize an
// arbitrary guest body. Use the same scalar grammar as the nested frontend.
fn bound_reader(text: &str, name: &str, js: bool) -> Result<String> {
    let text = text.trim();
    ensure!(
        !text.contains(['\n', '\r']) && text.is_ascii(),
        "expected a single-line binding reader"
    );
    // These bindings must be safe in the original program too. Lowercase
    // initials exclude JS builtins like Number, and exclude the Python and
    // JS result slots (both start with underscores). Do not shadow CommonJS
    // bindings, keywords, or the scalar formal parameter.
    const RESERVED: &str = "x and as assert async await break case catch class const continue \
        debugger def default del delete do elif else enum eval except export extends false finally \
        for from function global if implements import in instanceof interface is lambda let new \
        nonlocal not null of or package pass private protected public raise return static super \
        switch this throw true try typeof var void while with yield arguments exports module \
        require undefined";
    ensure!(
        name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && !RESERVED.split_ascii_whitespace().any(|word| word == name),
        "expected a portable private byte binding"
    );
    if js {
        let tail = text
            .strip_prefix(&format!("({name})"))
            .or_else(|| text.strip_prefix(name))
            .context("expected bound JS vector")?;
        reader("(", &format!("){tail}"), true)
    } else {
        let head = text
            .strip_suffix(&format!("({name})]"))
            .or_else(|| text.strip_suffix(&format!("{name}]")))
            .context("expected bound Python vector")?;
        reader(&format!("{head}("), ")]", false)
    }
}

pub(super) fn compile(source: &str) -> Result<(String, Value)> {
    ensure!(source.len() <= 262144, "byte retention input too large");
    let (ir, plan, graph) = super::inspect_ir(source)?;
    graph
        .validate_execution_source(&ir, &plan)
        .map_err(anyhow::Error::msg)?;
    let roots: Vec<_> = ir
        .nodes
        .iter()
        .filter(|n| !matches!(n, OIr::Text(t) if t.trim().is_empty()))
        .collect();
    let [OIr::Exec {
        lang, attr: None, ..
    }] = roots.as_slice()
    else {
        bail!("expected one observable backend result")
    };
    let scoped = lang == "O";
    ensure!(
        (2..=32).contains(&graph.execution_operation_count()),
        "expected 2..32 operations"
    );
    let flat = ir.flatten_for_plan();
    let mut exprs = BTreeMap::new();
    let mut input = None;
    for op in graph.exec_ops_ordered() {
        let node = flat[op.plan_node.0];
        if scoped
            && (matches!(node, OIr::Store { .. } | OIr::Invoke { .. })
                || matches!(node, OIr::Exec { lang, .. } if lang == "O"))
        {
            // The graph planner validates the exact wrapper, every Store,
            // and the ordered group before any emission.
            continue;
        }
        let OIr::Exec {
            lang,
            env_id,
            attr: None,
            body,
            ..
        } = node
        else {
            bail!("expected a plain guest operation")
        };
        ensure!(
            *env_id == o_lang::environment::EPHEMERAL_ENV_ID
                && matches!(lang.as_str(), "python" | "javascript"),
            "unsupported or stateful backend"
        );
        let js = lang == "javascript";
        match body.as_slice() {
            [OIr::Text(t)] if !js && input.is_none() => input = Some(producer(t)?),
            [OIr::Text(t)] if scoped => {
                let mut names = op
                    .inputs
                    .iter()
                    .filter_map(|&id| graph.ir_map.get(&id))
                    .filter_map(|n| {
                        if let OIr::Store { name, .. } = n {
                            Some(name)
                        } else {
                            None
                        }
                    });
                let name = names.next().context("expected a private byte binding")?;
                ensure!(names.next().is_none(), "ambiguous byte input");
                exprs.insert(op.plan_node, bound_reader(t, name, js)?);
            }
            [OIr::Text(a), OIr::Exec { lang: child, .. }, OIr::Text(b)]
                if !scoped && child != lang =>
            {
                exprs.insert(op.plan_node, reader(a, b, js)?);
            }
            _ => bail!("expected a closed byte path or private mapped bindings"),
        }
    }
    let input = input.context("missing byte source")?;
    let mut tables = BTreeMap::new();
    for (&id, expr) in &exprs {
        let js = matches!(flat[id.0],OIr::Exec{lang,..} if lang=="javascript");
        tables.insert(id, observe(expr, js)?);
    }
    let cuts = graph
        .plan_byte_boundaries(&tables)
        .map_err(anyhow::Error::msg)?;
    let generated = if cuts.iter().all(|c| c.bits == 8) {
        source.to_owned()
    } else {
        emit(&input, &exprs, &cuts, scoped)?
    };
    let (out, plan2, graph2) = super::inspect_ir(&generated)?;
    graph2
        .validate_execution_source(&out, &plan2)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        graph2.execution_operation_count() == graph.execution_operation_count(),
        "lowering changed the backend operation count"
    );
    let report=cuts.iter().map(|c|json!({
        "value":c.value.0,"crossing":c.crossing.0,"producer":c.producer.0,"reader":c.reader.0,
        "from":c.from,"to":c.to,"immediate_classes":c.immediate_classes,
        "classes":c.representatives.len(),"bits_per_element":c.bits,"rewritten":c.bits<8,
        "reachable":c.reachable,"representatives":c.representatives,"encoder":c.encoder
    })).collect::<Vec<_>>();
    Ok((
        generated,
        json!({"schema":"ostadix.boundary-retention/v2",
        "domain":"all source bytes, forward image per value, joint classes across readers",
        "codec":"fixed-width lsb-first, q:length:base64 when rewritten",
        "cuts":report}),
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grammar_is_closed() {
        for s in [
            "",
            "x()",
            "x /* 2 */",
            "x/**/2",
            "x;0",
            "x++",
            "x**2",
            "x%01",
            "x(3)",
            "x=3",
            "x--1",
            "x + -1",
            "x|x||x",
            "x\n+1",
            "x.x",
            "x[0]",
            "y",
            "x ? x : 1",
            "x #",
            "x + (2",
        ] {
            assert!(scalar(s, true).is_err(), "{s}");
        }
        assert!(scalar("(x*17+3)%11", true).is_ok());
        assert!(scalar("x===2", false).is_err());
        assert!(producer("[1, x]").is_err());
        assert!(producer("list(range(256))\n * 2").is_err());
        assert!(reader("(", " ).map(x =>\n x % 2)", true).is_err());
        assert!(reader("(\n", ").map(x => x % 2)", true).is_err());
        assert!(reader("(", "\n).map(x => x % 2)", true).is_err());
        assert!(producer("list(range(256)) * 1000000").is_err());
    }
    #[test]
    fn rejects_unmodeled_splices() {
        for p in [
            "javascript^( (python^( [1] )_python).map(x => f(x)) )_javascript",
            "javascript^( (python^( [1] )_python).map(x => x + $z) )_javascript",
            "python^( [1] )_python\npython^( [2] )_python",
        ] {
            assert!(compile(p).is_err());
        }
    }
}
