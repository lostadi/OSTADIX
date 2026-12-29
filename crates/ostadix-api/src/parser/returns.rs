//! Opt-in value captures. Only authored Python tokens are rewritten, before
//! value insertion. Guest control flow still owns evaluation of the operand.
use super::{is_ident_continue, is_ident_start, ONode, Parser, MAX_SOURCE_NESTING_DEPTH};
use crate::environment::EPHEMERAL_ENV_ID;
use anyhow::{bail, Result};
use std::collections::BTreeSet;

const PREFIX: &str = "!ostadix-internal-capture-v1\n";
const HELPER: &str = "_ostadix_capture_v1";

// A '(' or '{' introduced by a marker must close with its entire delimiter.
// Ordinary Python brackets share the stack, so a call can't close its wrapper.
struct Frame {
    close: u8,
    label: Option<String>,
    nonempty: bool,
}

#[derive(Default)]
struct Scanner {
    stack: Vec<Frame>,
    names: BTreeSet<String>,
    captures: usize,
    reserved: bool,
    dynamic: bool,
}

fn identifier(s: &str) -> Result<(&str, usize)> {
    let bytes = s.as_bytes();
    if !bytes.first().copied().is_some_and(is_ident_start) {
        bail!("returns-v1: expected a name after $[");
    }
    let size = bytes.iter().take_while(|&&b| is_ident_continue(b)).count();
    if bytes.get(size) != Some(&b']') {
        bail!("returns-v1: expected ] after capture name");
    }
    Ok((&s[..size], size + 1))
}

fn looks_like_marker(s: &str) -> bool {
    s.contains("$[") || s.contains("$^{")
}

fn skip_quote(s: &[u8], start: usize) -> Result<usize> {
    let quote = s[start];
    let width = if s[start..].starts_with(&[quote; 3]) {
        3
    } else {
        1
    };
    let mut i = start + width;
    while i < s.len() {
        if s[i..].starts_with(&s[start..start + width]) {
            return Ok(i + width);
        }
        if s[i] == b'\\' {
            i += 1;
        } else if width == 1 && s[i] == b'\n' {
            break;
        }
        i += 1;
    }
    bail!("returns-v1: unsupported or unclosed string at byte {start}")
}

impl Scanner {
    fn note_value(&mut self) {
        if let Some(f) = self.stack.last_mut() {
            f.nonempty = true;
        }
    }

    fn rewrite(&mut self, text: &str) -> Result<String> {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut from = 0;
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            if c == b'#' {
                i += bytes[i..]
                    .iter()
                    .position(|b| matches!(*b, b'\n' | b'\r'))
                    .unwrap_or(bytes.len() - i);
                continue;
            }
            if c == b'\'' || c == b'"' {
                let prefix = bytes[..i]
                    .iter()
                    .rev()
                    .take_while(|b| b.is_ascii_alphabetic());
                if prefix
                    .into_iter()
                    .any(|b| matches!(*b, b'f' | b'F' | b't' | b'T'))
                {
                    bail!("returns-v1: formatted and template strings are not supported in capture blocks")
                }
                i = skip_quote(bytes, i)?;
                self.note_value();
                continue;
            }
            if is_ident_start(c) {
                let start = i;
                while i < bytes.len() && is_ident_continue(bytes[i]) {
                    i += 1;
                }
                self.reserved |= &text[start..i] == HELPER;
                self.note_value();
                continue;
            }
            if c == b'$' && (bytes[i..].starts_with(b"$[") || bytes[i..].starts_with(b"$^{")) {
                let mut j = i + 1;
                let name = if bytes[j] == b'[' {
                    let (name, used) = identifier(&text[j + 1..])?;
                    j += 1 + used;
                    self.names.insert(name.to_owned());
                    name
                } else {
                    ""
                };
                let close = match bytes.get(j..j + 2) {
                    Some(b"^(") if !name.is_empty() => b')',
                    Some(b"^{") => b'}',
                    _ => bail!("returns-v1: invalid capture opener at byte {i}"),
                };
                if self.stack.len() >= MAX_SOURCE_NESTING_DEPTH {
                    bail!("returns-v1: nesting limit exceeded")
                }
                self.note_value();
                self.stack.push(Frame {
                    close,
                    label: Some(name.to_owned()),
                    nonempty: false,
                });
                self.captures += 1;
                out.push_str(&text[from..i]);
                out.push_str(HELPER);
                out.push('(');
                if name.is_empty() {
                    out.push_str("None");
                } else {
                    out.push('\'');
                    out.push_str(name);
                    out.push('\'');
                }
                out.push_str(", (");
                i = j + 2;
                from = i;
                continue;
            }
            if matches!(c, b'(' | b'[' | b'{') {
                if self.stack.len() >= MAX_SOURCE_NESTING_DEPTH {
                    bail!("returns-v1: nesting limit exceeded")
                }
                self.note_value();
                let close = match c {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                self.stack.push(Frame {
                    close,
                    label: None,
                    nonempty: false,
                });
            } else if matches!(c, b')' | b']' | b'}') {
                let Some(frame) = self.stack.pop() else {
                    bail!("returns-v1: unexpected closing bracket at byte {i}")
                };
                if frame.close != c {
                    bail!("returns-v1: mismatched bracket at byte {i}")
                }
                if let Some(label) = frame.label {
                    if !frame.nonempty {
                        bail!("returns-v1: empty capture at byte {i}")
                    }
                    let end = if c == b')' {
                        if !bytes[i..].starts_with(b")^$[") {
                            bail!("returns-v1: missing closing label for {label} at byte {i}")
                        }
                        let (end_name, used) = identifier(&text[i + 4..])?;
                        if end_name != label {
                            bail!("returns-v1: expected {label}, found {end_name} at byte {i}")
                        }
                        i + 4 + used
                    } else {
                        if !bytes[i..].starts_with(b"}_$") {
                            bail!("returns-v1: missing brace capture terminator at byte {i}")
                        }
                        i + 3
                    };
                    out.push_str(&text[from..i]);
                    out.push_str("))");
                    i = end;
                    from = i;
                    continue;
                }
            } else if !c.is_ascii_whitespace() {
                self.note_value();
            }
            i += 1;
        }
        out.push_str(&text[from..]);
        Ok(out)
    }
}

fn raw_marker(node: &ONode) -> bool {
    matches!(node, ONode::RawText(t) if looks_like_marker(t))
}

fn instrument(body: &mut [ONode]) -> Result<Option<BTreeSet<String>>> {
    if !body.iter().any(raw_marker) {
        return Ok(None);
    }
    let mut scanner = Scanner::default();
    for node in body.iter_mut() {
        match node {
            ONode::RawText(text) => *text = scanner.rewrite(text)?,
            ONode::VarRef(_) => scanner.note_value(),
            ONode::TypedExpr { .. } => {
                if scanner.stack.iter().any(|f| f.label.is_some()) {
                    bail!(
                        "returns-v1: compute the nested language block before capturing its value"
                    );
                }
                scanner.note_value();
            }
            _ => scanner.dynamic = true,
        }
    }
    if scanner.captures == 0 {
        return Ok(None);
    }
    if !scanner.stack.is_empty() {
        bail!("returns-v1: unclosed capture or expression")
    }
    if scanner.dynamic || scanner.reserved || scanner.names.contains(HELPER) {
        bail!("returns-v1: dynamic code and reserved capture helper names are not allowed")
    }
    if scanner.names.len() > 64 {
        bail!("returns-v1: at most 64 named outputs per block")
    }
    let Some(ONode::RawText(text)) = body.first_mut() else {
        bail!("returns-v1: start the Python block with a newline or guest source before an O hole")
    };
    text.insert_str(0, PREFIX);
    Ok(Some(scanner.names))
}

fn check_call_arguments(node: &ONode) -> Result<()> {
    match node {
        ONode::Call { args, .. } => {
            for arg in args {
                check_call_arguments(arg)?;
            }
        }
        ONode::TypedExpr { lang, body, .. } if lang == "python" || lang == "py" => {
            let mut scan = Scanner::default();
            if body.iter().any(raw_marker) {
                for part in body {
                    if let ONode::RawText(text) = part {
                        scan.rewrite(text)?;
                    } else {
                        scan.note_value();
                    }
                }
                if scan.captures > 0 {
                    bail!("returns-v1: place the capture in a sequenced fresh Python block")
                }
            }
        }
        ONode::TypedExpr { lang, body, .. }
            if lang != "O" && lang != "quote" && body.iter().any(raw_marker) =>
        {
            bail!("returns-v1: place the capture in a sequenced fresh Python block")
        }
        _ => {}
    }
    Ok(())
}

// Check each lexical sequence once, including forward and reverse collisions.
// Ordinary let shadowing of another ordinary let keeps its current semantics.
pub(super) fn check_scope(nodes: &[ONode]) -> Result<()> {
    let mut bound = std::collections::HashMap::<&str, bool>::new();
    for node in nodes {
        let ONode::LetBinding { name, expr } = node else {
            continue;
        };
        let export = matches!(expr.as_ref(),ONode::Call{fn_name,..} if fn_name.starts_with("@returns.field."));
        if let Some(previous) = bound.insert(name, export) {
            if export || previous {
                bail!("returns-v1: duplicate destination {name}")
            }
        }
    }
    Ok(())
}

impl Parser<'_> {
    // Keep all implicit store/load edges in the ordinary execution plan. The
    // private packet has a name that cannot be expressed as a source identifier.
    pub(super) fn emit_return_node(
        &mut self,
        nodes: &mut Vec<ONode>,
        mut node: ONode,
        start: usize,
        origin: usize,
        sequenced: bool,
    ) -> Result<()> {
        if !self.returns_v1 || self.origin_suppression_depth != 0 {
            nodes.push(node);
            return Ok(());
        }
        let (binding, expression) = match &mut node {
            ONode::LetBinding { name, expr } => (Some(name.clone()), expr.as_mut()),
            other => (None, other),
        };
        if let ONode::Call { .. } = expression {
            check_call_arguments(expression)?;
        }
        let ONode::TypedExpr {
            lang,
            env_id,
            attr,
            body,
        } = expression
        else {
            nodes.push(node);
            return Ok(());
        };
        if matches!(
            lang.as_str(),
            "quote" | "O" | "html" | "text" | "markdown" | "latex"
        ) || !body.iter().any(raw_marker)
        {
            nodes.push(node);
            return Ok(());
        }
        if !matches!(lang.as_str(), "python" | "py") {
            bail!("returns-v1: captures require a fresh Python block in an O sequence at byte {start}")
        }
        let Some(names) = instrument(body)? else {
            nodes.push(node);
            return Ok(());
        };
        if !sequenced || *env_id != EPHEMERAL_ENV_ID || attr.is_some() {
            bail!("returns-v1: captures require a fresh Python block in an O sequence at byte {start}")
        }
        let temp = format!("@returns.packet.{start}");
        let expr = match node {
            ONode::LetBinding { expr, .. } => expr,
            other => {
                if self.plan_origins.is_some() {
                    let span = self.source_span(start, self.pos);
                    if let Some(origins) = self.plan_origins.as_mut() {
                        origins.insert(origin, span);
                    }
                }
                Box::new(other)
            }
        };
        nodes.push(ONode::LetBinding {
            name: temp.clone(),
            expr,
        });
        let project = |fn_name: String| ONode::Call {
            fn_name,
            args: vec![ONode::VarRef(temp.clone())],
        };
        for name in names {
            for _ in 0..3 {
                self.record_origin(start, self.pos);
            }
            nodes.push(ONode::LetBinding {
                expr: Box::new(project(format!("@returns.field.{name}"))),
                name,
            });
        }
        let primary = project("@returns.primary".into());
        self.record_origin(start, self.pos);
        self.record_origin(start, self.pos);
        if let Some(name) = binding {
            self.record_origin(start, self.pos);
            nodes.push(ONode::LetBinding {
                name,
                expr: Box::new(primary),
            })
        } else {
            nodes.push(primary)
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    fn parse(doc: &str) -> Result<Vec<ONode>> {
        let tags: HashSet<String> = ["O", "python", "quote", "javascript", "sql"]
            .into_iter()
            .map(String::from)
            .collect();
        let src = format!("# ostadix: returns-v1\nO^(\n{doc}\n)_O");
        let parsed = Parser::new(&src, &tags).parse_with_origins()?;
        let nodes = Parser::new(&src, &tags).parse()?;
        assert_eq!(parsed.nodes(), nodes);
        assert_eq!(
            parsed.plan_origins().len(),
            crate::ir::OIrProgram::lower(&nodes)
                .flatten_for_plan()
                .len()
        );
        Ok(nodes)
    }

    #[test]
    fn all_spellings_keep_source_origins() {
        parse("let a = python^($^{2 * $[y]^{$[x]^(sum([3,4]))^$[x]}_$}_$)_python\npython^([$a, $x, $y])_python").unwrap();
        parse("python^($[x]^({'a': (1,2)})^$[x])_python").unwrap();
        parse("python^(\nx = sql^(SELECT 4;)_sql\n$[a]^(x + 3)^$[a]\n)_python").unwrap();
    }

    #[test]
    fn skipped_source_and_old_dialect_are_untouched() {
        let raw = r#"javascript^(const $ = [5], x = 0; console.log($[x]^(3.5)^$[x]);)_javascript"#;
        let tags: HashSet<String> = ["javascript"].into_iter().map(String::from).collect();
        let old = Parser::new(raw, &tags).parse().unwrap();
        assert_eq!(super::super::reconstruct_source(&old), raw);
        assert!(parse(raw).is_err());
        parse("python[1]^('$[x]^(7)^$[x]')_python[1]").unwrap();
        let inert=parse("python^(\n'$[x]^(1)^$[x]' # $^{3}_$\n)_python\nquote^(python^($[x]^{1}_$)_python)_quote").unwrap();
        assert!(!format!("{inert:?}").contains(HELPER));
    }

    #[test]
    fn reject_bad_labels_contexts_and_blanks_before_execution() {
        for doc in [
            "python^($[a]^(1)^$[b])_python",
            "python^($[a]^(1)^$[a])_python
let a = python^(42)_python",
            "let a = python^(42)_python
python^($[a]^(1)^$[a])_python",
            "python^($[a]^()^$[a])_python",
            "python^($^{  }_$)_python",
            "python^($[a]^{1})_python",
            "python^($[a]^(3)_python",
            "python^($[a]^(sql^(SELECT 1;)_sql)^$[a])_python",
            "python[0]^($[a]^(1)^$[a])_python[0]",
            "let a = python^($[a]^(1)^$[a])_python",
            "python^($^{3}_$\n$!raw)_python",
            "python^(_ostadix_capture_v1 = 3\n$^{4}_$)_python",
            "python^(python^($^{1}_$)_python)_python",
        ] {
            assert!(parse(doc).is_err(), "accepted {doc}");
        }
    }

    #[test]
    fn depth_is_bounded() {
        let wrap = |n| format!("python^({}7{})_python", "$^{".repeat(n), "}_$".repeat(n));
        parse(&wrap(MAX_SOURCE_NESTING_DEPTH)).unwrap();
        assert!(parse(&wrap(MAX_SOURCE_NESTING_DEPTH + 1)).is_err());
    }
}
