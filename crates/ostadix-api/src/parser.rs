mod returns;

use std::collections::HashSet;

use crate::environment::{EnvironmentRefV2, EPHEMERAL_ENV_ID};
use crate::syntax_dialect::SyntaxDialect;
use anyhow::{bail, Result};
use sha2::{Digest, Sha256};

/// Languages whose bodies are SEQUENCED (children are O-level statements)
/// rather than SPLICED (children are raw source text for a target backend).
///
/// Inside a sequencing lang's body, the parser produces ONode::Call for
/// `name(...)` syntax and resolves LetBindings and nested TypedExprs as
/// structured ONodes rather than raw text destined for a foreign backend.
/// VarRefs remain meaningful in every backend because they are the splice
/// syntax used to pass OValues across evaluator boundaries.
///
/// `quote` is here because its body is the captured AST to wrap as an
/// OValue::Expr — evaluating its children as O-level statements is correct
/// (VarRefs and nested blocks need to round-trip through reconstruct_source).
/// `O` is here for the host-sequencing language (evaluates children
/// left-to-right as O-level statements).
const SEQUENCING_LANGS: &[&str] = &["quote", "O"];

#[derive(Debug, Clone, PartialEq)]
pub enum ONode {
    RawText(String),
    VarRef(String),
    LetBinding {
        name: String,
        expr: Box<ONode>,
    },
    TypedExpr {
        lang: String,
        env_id: u32,
        /// Optional comma-separated attributes parsed from `{...}` on the tag.
        /// `None` for plain `lang^(...)_lang`; `Some("lazy")` for
        /// `lang{lazy}^(...)_lang{lazy}`; `Some("defer")` for `{defer}`.
        /// The evaluator dispatches on this when present.
        attr: Option<String>,
        body: Vec<ONode>,
    },

    /// A function call: `name(arg1, arg2, ...)`.
    ///
    /// Introduced in STEP 2 as the surface syntax for the rung-climb operators
    /// `instantiate(expr)`, `realise(drv)`, and the explicit performer `now(req)`.
    /// Each arg is itself an ONode — args can be VarRef, nested Call, or a
    /// TypedExpr.
    ///
    /// Parsed at two positions for step 2:
    ///   1. The RHS of a let-binding:                  `let drv = instantiate($expr)`
    ///   2. As a top-level statement:                  `realise($drv)`
    ///
    /// Calls are NOT parsed inside typed expression bodies (the body is raw
    /// source text for the receiving backend; embedding O-level calls there
    /// would be ambiguous). STEP3 may lift this.
    Call {
        fn_name: String,
        args: Vec<ONode>,
    },
}

/// Half-open location of one executable syntax node in the exact UTF-8 source
/// handed to [`Parser`]. Byte offsets are zero-based; lines and columns are
/// one-based. Columns count Unicode scalar values, and the end position is the
/// first position after the node.
///
/// This is descriptive source provenance only. It deliberately does not live
/// in [`ONode`], OIR, or `ExecutionPlan`, so source layout cannot change their
/// structural equality or evidence/admission digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceSpanV1 {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

impl SourceSpanV1 {
    /// The exact half-open byte range in the source passed to [`Parser::new`].
    pub fn byte_range(self) -> std::ops::Range<usize> {
        self.start_byte..self.end_byte
    }
}

/// Additive parse result carrying the unchanged syntax tree plus a source-span
/// sidecar in canonical executable-plan preorder.
///
/// `plan_origins()[index]` corresponds to the OIR node returned at the same
/// index by `OIrProgram::flatten_for_plan`. Bodies owned by `quote` are
/// intentionally absent because they are captured syntax, not executable plan
/// nodes. The parser captures the exact source digest and length, but a caller
/// associates this parser-relative map with any external source path.
///
/// Parsed nodes are read-only after construction:
///
/// ```compile_fail
/// fn mutate(document: &mut ostadix_api::parser::ParsedDocumentV1) {
///     document.nodes.clear();
/// }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedDocumentV1 {
    nodes: Vec<ONode>,
    plan_origins: Vec<SourceSpanV1>,
    source_sha256: [u8; 32],
    source_len: usize,
}

/// Escape literal body text so reparsing it inside one exact typed-expression
/// wrapper preserves every byte as `RawText` rather than recognizing nested O
/// syntax.
///
/// The caller supplies the wrapper closer (for example `)_html`) and the exact
/// registered parser tags. The parser consumes each inserted backslash. This
/// is the shared lossless boundary used by both source linking and Fabric V1's
/// source-closed renderer projection.
pub fn escape_typed_body_literal(
    body: &str,
    closer: &str,
    registered_backends: &HashSet<String>,
) -> String {
    let bytes = body.as_bytes();
    let mut output = String::with_capacity(body.len());
    let mut position = 0;
    let mut openers = OpenerScan::new(body, registered_backends);

    while position < bytes.len() {
        if exact_escaped_closer_len_at(body, position, closer).is_some() {
            output.push('\\');
            output.push_str(closer);
            position += closer.len();
            continue;
        }
        if let Some(length) = openers.registered_opener_len(position) {
            output.push('\\');
            output.push_str(&body[position..position + length]);
            position += length;
            continue;
        }
        if bytes[position] == b'$'
            && position + 1 < bytes.len()
            && (bytes[position + 1].is_ascii_alphabetic() || bytes[position + 1] == b'_')
        {
            output.push('\\');
            output.push('$');
            position += 1;
            continue;
        }
        let character = body[position..]
            .chars()
            .next()
            .expect("position is inside the UTF-8 body");
        output.push(character);
        position += character.len_utf8();
    }

    output
}

fn exact_escaped_closer_len_at(source: &str, position: usize, closer: &str) -> Option<usize> {
    let raw_tag = closer.strip_prefix(")_")?;
    let remaining = source.get(position..)?;
    if !remaining.starts_with(closer) {
        return None;
    }

    let next = remaining.as_bytes().get(closer.len()).copied();
    let has_attributes = raw_tag.as_bytes().contains(&b'{');
    let tag_before_attributes = raw_tag.split('{').next().unwrap_or(raw_tag);
    let has_environment = tag_before_attributes.as_bytes().contains(&b'[');
    let extends_tag = if has_attributes {
        false
    } else if has_environment {
        next == Some(b'{')
    } else {
        next.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || matches!(next, Some(b'[' | b'{'))
    };
    (!extends_tag).then_some(closer.len())
}

#[cfg(test)]
thread_local! {
    /// Work done on this thread by the scans below, and by the lookups and
    /// copies that read a whole word, for the tests of how the work grows
    /// with the source.
    static SCAN_WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Count `amount` units of work. The tests read the total to check that it
/// grows in step with the source; outside them this is nothing.
#[cfg(test)]
fn count_work(amount: usize) {
    SCAN_WORK.with(|work| work.set(work.get() + amount as u64));
}

#[cfg(not(test))]
#[inline(always)]
fn count_work(_amount: usize) {}

/// The first position at or after `from` whose byte `keep` refuses, or the
/// length of `bytes`. Every scan that the parser or the escaper could be made
/// to repeat from a later position reads through here, so its bytes are
/// counted where they are read and a scan cannot lose its count.
fn scan_while(bytes: &[u8], from: usize, keep: impl Fn(u8) -> bool) -> usize {
    let mut end = from;
    while end < bytes.len() && keep(bytes[end]) {
        end += 1;
    }
    count_work(end - from + 1);
    end
}

/// A copy of `text`. A copy reads all of its text, so it is counted as a scan
/// is: made at every byte of a long word, it costs the square of the word.
fn copied(text: &str) -> String {
    count_work(text.len());
    text.to_string()
}

/// Recognises openers for [`escape_typed_body_literal`], which asks at every
/// byte of a body. A long word, and a long run after a `{`, are the same for
/// every position inside them, so the last scan of each is remembered and a
/// body is read a fixed number of times however it is laid out. Without that,
/// each position rereads to the end of its word or to the next `}`, and the
/// work grows with the square of the body.
struct OpenerScan<'a> {
    source: &'a str,
    registered_backends: &'a HashSet<String>,
    /// Bytes in the longest registered tag. A longer word is not a tag.
    longest_tag: usize,
    /// Every identifier that starts at `.0` or later, and before `.1`, ends
    /// at `.1`.
    identifier_run: Option<(usize, usize)>,
    /// The first `}` at or after `.0` is at `.1`, the source length when
    /// there is none.
    close_brace: Option<(usize, usize)>,
}

impl<'a> OpenerScan<'a> {
    fn new(source: &'a str, registered_backends: &'a HashSet<String>) -> Self {
        Self {
            source,
            registered_backends,
            longest_tag: registered_backends
                .iter()
                .map(String::len)
                .max()
                .unwrap_or(0),
            identifier_run: None,
            close_brace: None,
        }
    }

    /// Whether `word` is a registered tag. The lookup reads all of `word`,
    /// so it is counted as a scan is.
    fn is_registered(&self, word: &str) -> bool {
        count_work(word.len());
        self.registered_backends.contains(word)
    }

    /// The byte length of the opener that starts at `start`, through its
    /// `^(`, when one does.
    fn registered_opener_len(&mut self, start: usize) -> Option<usize> {
        let bytes = self.source.as_bytes();
        if start >= bytes.len() || !is_ident_start(bytes[start]) {
            return None;
        }
        let mut position = match self.identifier_run {
            Some((from, end)) if from <= start && start < end => end,
            _ => {
                let end = scan_while(bytes, start + 1, is_ident_continue);
                self.identifier_run = Some((start, end));
                end
            }
        };
        // A word longer than every registered tag is not one. Saying so
        // before the lookup keeps the lookup from reading a long word again
        // at each of its bytes.
        if position - start > self.longest_tag || !self.is_registered(&self.source[start..position])
        {
            return None;
        }

        if position < bytes.len() && bytes[position] == b'[' {
            let mut end = position + 1;
            if end < bytes.len() && bytes[end] == b'*' {
                end += 1;
            } else {
                let digits_start = end;
                end = scan_while(bytes, end, |byte| byte.is_ascii_digit());
                if end == digits_start {
                    return None;
                }
            }
            if end < bytes.len() && bytes[end] == b']' {
                position = end + 1;
            }
        }

        if position < bytes.len() && bytes[position] == b'{' {
            let end = self.close_brace_from(position + 1);
            if end > position + 1 && end < bytes.len() {
                position = end + 1;
            }
        }

        self.source[position..]
            .starts_with("^(")
            .then_some(position + 2 - start)
    }

    /// The first `}` at or after `from`, or the source length.
    fn close_brace_from(&mut self, from: usize) -> usize {
        if let Some((scanned_from, found)) = self.close_brace {
            if scanned_from <= from && from <= found {
                return found;
            }
        }
        let found = scan_while(self.source.as_bytes(), from, |byte| byte != b'}');
        self.close_brace = Some((from, found));
        found
    }
}

impl ParsedDocumentV1 {
    /// The unchanged syntax nodes parsed from the source document.
    pub fn nodes(&self) -> &[ONode] {
        &self.nodes
    }

    pub fn plan_origins(&self) -> &[SourceSpanV1] {
        &self.plan_origins
    }

    /// Parser-computed identity of the exact UTF-8 bytes from which this
    /// document and its origin sidecar were produced.
    pub fn source_sha256(&self) -> &[u8; 32] {
        &self.source_sha256
    }

    pub fn source_len(&self) -> usize {
        self.source_len
    }

    pub fn origin_for_plan_index(&self, plan_index: usize) -> Option<&SourceSpanV1> {
        self.plan_origins.get(plan_index)
    }

    /// Historical 0.2 convenience accepting either a plain index or an IR
    /// `PlanNodeId`. The parser itself owns only syntax-relative indices; the
    /// `From<PlanNodeId> for usize` bridge lives in the lowering layer.
    pub fn origin_for_plan_node(&self, plan_node: impl Into<usize>) -> Option<&SourceSpanV1> {
        self.origin_for_plan_index(plan_node.into())
    }

    pub fn into_nodes(self) -> Vec<ONode> {
        self.nodes
    }
}

#[derive(Debug, Clone)]
struct Tag {
    start: usize,
    lang: String,
    env_id: u32,
    /// Optional attribute list on the language tag. The normalized string is
    /// carried through OIR while `raw` preserves the exact closer spelling.
    attr: Option<String>,
    /// The raw text of the tag — used to match the corresponding closer.
    /// Includes the lang, the optional `[N]` env, and the optional `{attr}`,
    /// in source order.
    raw: String,
}

/// The deepest that typed expressions and calls may nest inside one another
/// in one source text. A typed expression inside a typed expression is two
/// levels; so is a call inside a call, or one inside the other. A `let` adds
/// no level of its own, and neither does a `$!name` code splice, which cannot
/// contain anything.
///
/// The parser descends once per level, and so do the passes that walk its
/// tree, so the bound has to hold on the smallest stack a parse runs on: a
/// hosted node parses peer-supplied source on a thread with a 2 MiB stack.
/// Unbounded, a source well inside the hosted size limit overflowed that
/// stack and aborted the process. In an unoptimised build on such a thread
/// the costliest shape measured (a `let` at every level) overflowed past 286
/// levels, so 128 leaves a factor of two. The deepest tracked `.O` source
/// that parses nests five levels.
pub const MAX_SOURCE_NESTING_DEPTH: usize = 128;

pub struct Parser<'a> {
    returns_v1: bool,
    source: &'a str,
    pos: usize,
    line: usize,
    line_starts: Option<Vec<usize>>,
    plan_origins: Option<Vec<SourceSpanV1>>,
    origin_suppression_depth: usize,
    /// Typed expressions and calls currently open around the cursor.
    nesting_depth: usize,
    /// The identifier scan last made: every identifier that starts at `.0` or
    /// later, and before `.1`, ends at `.1`. The main loop asks at each byte
    /// whether a call starts there, and every byte of a long word gives the
    /// same end, so the word is read once.
    identifier_run: Option<(usize, usize)>,
    /// The attribute-list scan last made: the first `}` or line end at or
    /// after `.0` is at `.1`, the source length when there is none.
    attribute_stop: Option<(usize, usize)>,
    /// While origins are recorded: UTF-8 continuation bytes before each
    /// [`COLUMN_SAMPLE_BYTES`]-th byte of the source, from which a column is
    /// found without counting along its line.
    continuation_samples: Option<Vec<usize>>,
    syntax_dialect: &'a dyn SyntaxDialect,
}

/// Distance between the samples a column is computed from. A column costs at
/// most this many bytes of counting, and the samples take one word for each
/// such stretch of source.
const COLUMN_SAMPLE_BYTES: usize = 64;

fn is_utf8_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

impl<'a> Parser<'a> {
    pub fn new(source: &'a str, syntax_dialect: &'a dyn SyntaxDialect) -> Self {
        Self {
            source,
            returns_v1: source.starts_with("# ostadix: returns-v1\n")
                || source.starts_with("# ostadix: returns-v1\r\n"),
            pos: 0,
            line: 1,
            line_starts: None,
            plan_origins: None,
            origin_suppression_depth: 0,
            nesting_depth: 0,
            identifier_run: None,
            attribute_stop: None,
            continuation_samples: None,
            syntax_dialect,
        }
    }

    pub fn parse(&mut self) -> Result<Vec<ONode>> {
        self.line_starts = None;
        self.plan_origins = None;
        self.continuation_samples = None;
        self.nesting_depth = 0;
        self.parse_until(None)
    }

    /// Open one more typed expression or call around the cursor, or refuse
    /// when that would pass [`MAX_SOURCE_NESTING_DEPTH`]. Every recursive
    /// descent of this parser goes through here, so the refusal replaces a
    /// stack overflow. The caller closes the level again on every path.
    fn enter_nesting(&mut self) -> Result<()> {
        if self.nesting_depth >= MAX_SOURCE_NESTING_DEPTH {
            bail!(
                "Line {}: typed expressions and calls are nested more than {} deep",
                self.line,
                MAX_SOURCE_NESTING_DEPTH
            );
        }
        self.nesting_depth += 1;
        Ok(())
    }

    /// Current parser cursor as descriptive provenance for a failed parse.
    /// This does not change the syntax tree, error text, or execution digests.
    /// The position is valid after either parse entry point, including EOF.
    pub fn diagnostic_position(&self) -> SourceSpanV1 {
        let mut byte = self.pos.min(self.source.len());
        while !self.source.is_char_boundary(byte) {
            byte -= 1;
        }
        let prefix = &self.source[..byte];
        let line = prefix.bytes().filter(|value| *value == b'\n').count() + 1;
        let line_start = prefix.rfind('\n').map_or(0, |index| index + 1);
        let column = self.source[line_start..byte].chars().count() + 1;
        SourceSpanV1 {
            start_byte: byte,
            end_byte: byte,
            start_line: line,
            start_column: column,
            end_line: line,
            end_column: column,
        }
    }

    /// Parse the unchanged [`ONode`] forest and record one source span for each
    /// node that canonical OIR lowering will allocate into `ExecutionPlan`.
    pub fn parse_with_origins(&mut self) -> Result<ParsedDocumentV1> {
        let mut line_starts = vec![0];
        line_starts.extend(
            self.source
                .bytes()
                .enumerate()
                .filter_map(|(index, byte)| (byte == b'\n').then_some(index + 1)),
        );
        self.line_starts = Some(line_starts);
        let bytes = self.source.as_bytes();
        let mut continuation_samples = Vec::with_capacity(bytes.len() / COLUMN_SAMPLE_BYTES + 1);
        let mut continuation_bytes = 0;
        for block in 0..=bytes.len() / COLUMN_SAMPLE_BYTES {
            continuation_samples.push(continuation_bytes);
            let start = block * COLUMN_SAMPLE_BYTES;
            let end = (start + COLUMN_SAMPLE_BYTES).min(bytes.len());
            continuation_bytes += bytes[start..end]
                .iter()
                .filter(|byte| is_utf8_continuation(**byte))
                .count();
        }
        self.continuation_samples = Some(continuation_samples);
        self.plan_origins = Some(Vec::new());
        self.origin_suppression_depth = 0;
        self.nesting_depth = 0;
        let nodes = self.parse_until(None)?;
        let plan_origins = self
            .plan_origins
            .take()
            .expect("source-origin recording was enabled for this parse");
        Ok(ParsedDocumentV1 {
            nodes,
            plan_origins,
            source_sha256: Sha256::digest(self.source.as_bytes()).into(),
            source_len: self.source.len(),
        })
    }

    fn parse_until(&mut self, expected_closer: Option<&Tag>) -> Result<Vec<ONode>> {
        let mut nodes = Vec::new();
        let mut text_start = self.pos;
        let inside_sequencing = expected_closer
            .map(|tag| SEQUENCING_LANGS.contains(&tag.lang.as_str()))
            .unwrap_or(true);

        while self.pos < self.source.len() {
            count_work(1);
            if let Some(tag) = expected_closer {
                if let Some(closer_len) = self.exact_closer_len_at(self.pos, tag) {
                    self.flush_text(&mut nodes, text_start, self.pos);
                    self.advance_bytes(closer_len);
                    if self.returns_v1 && inside_sequencing && self.origin_suppression_depth == 0 {
                        returns::check_scope(&nodes)?;
                    }
                    return Ok(nodes);
                }
            }

            // Skip `#` line comments at the top level and inside sequencing
            // langs (quote^, O^).  Inside other typed-expression bodies the
            // `#` character is valid syntax (e.g. markdown headings, Python
            // comments) and must NOT be swallowed by the Ostadix-lang parser.
            if inside_sequencing && self.current_byte() == Some(b'#') {
                self.flush_text(&mut nodes, text_start, self.pos);
                self.skip_to_end_of_line();
                text_start = self.pos;
                continue;
            }

            // A foreign backend owns ordinary `let name = ...` syntax in its
            // body. Only the O document and sequencing backends may turn it
            // into an ONode::LetBinding.
            if inside_sequencing && self.starts_with_let_keyword() {
                let let_start = self.pos;
                let origin_checkpoint = self.origin_count();
                if let Some(binding) = self.try_parse_let_binding()? {
                    self.flush_text_before_recorded(
                        &mut nodes,
                        text_start,
                        let_start,
                        origin_checkpoint,
                    );
                    let index = origin_checkpoint + usize::from(let_start > text_start);
                    self.emit_return_node(&mut nodes, binding, let_start, index, true)?;
                    text_start = self.pos;
                    continue;
                }
            }

            // Backslash escape: `\IDENT^(` or `\)_IDENT` are emitted as the
            // literal text of the opener/closer without triggering expression
            // parsing. This lets O source code contain opener/closer syntax as
            // raw text — e.g. `python^(src = "\python^(1)_python")_python`
            // where `\python^(` is a literal Python string, not a nested expr.
            if self.current_byte() == Some(b'\\') {
                // Check if a registered opener follows the backslash.
                let after_bs = self.pos + 1;
                if after_bs < self.source.len() {
                    let temp_pos = self.pos;
                    self.pos = after_bs;
                    let had_opener = if let Some(tag) = self.try_parse_opener()? {
                        // Emit the literal opener text (including `^(`) as raw text.
                        // `tag.raw` is `lang[N]?{attr}?`; we need `lang[N]?{attr}?^(`
                        let literal = format!("{}^(", tag.raw);
                        // flush everything up to (not including) the backslash
                        self.flush_text(&mut nodes, text_start, temp_pos);
                        // push the literal opener text
                        if let Some(ONode::RawText(s)) = nodes.last_mut() {
                            s.push_str(&literal);
                            self.extend_last_origin(self.pos);
                        } else {
                            self.record_origin(temp_pos, self.pos);
                            nodes.push(ONode::RawText(literal));
                        }
                        text_start = self.pos;
                        true
                    } else {
                        self.pos = temp_pos;
                        false
                    };
                    if had_opener {
                        continue;
                    }

                    // Check if the matching closer follows the backslash.
                    if let Some(tag) = expected_closer {
                        if let Some(closer_len) = self.exact_closer_len_at(after_bs, tag) {
                            let closer = self.source[after_bs..after_bs + closer_len].to_string();
                            self.flush_text(&mut nodes, text_start, self.pos);
                            self.pos = after_bs + closer_len;
                            if let Some(ONode::RawText(s)) = nodes.last_mut() {
                                s.push_str(&closer);
                                self.extend_last_origin(self.pos);
                            } else {
                                self.record_origin(temp_pos, self.pos);
                                nodes.push(ONode::RawText(closer));
                            }
                            text_start = self.pos;
                            continue;
                        }
                    }

                    // Check for \$ — emit a literal `$` and continue parsing the
                    // following source as raw text. This covers shell variables
                    // like \$PATH and shell arithmetic like \$((x + y)) inside
                    // bash^(...)_bash / shell^(...)_shell blocks.
                    if self.source.as_bytes()[after_bs] == b'$' {
                        self.flush_text(&mut nodes, text_start, temp_pos);
                        if let Some(ONode::RawText(s)) = nodes.last_mut() {
                            s.push('$');
                            self.extend_last_origin(after_bs + 1);
                        } else {
                            self.record_origin(temp_pos, after_bs + 1);
                            nodes.push(ONode::RawText("$".to_string()));
                        }
                        self.pos = after_bs + 1;
                        text_start = self.pos;
                        continue;
                    }
                }
            }

            if self.current_byte() == Some(b'$') {
                if self.source[self.pos..].starts_with("$!")
                    && self
                        .source
                        .as_bytes()
                        .get(self.pos + 2)
                        .copied()
                        .is_some_and(is_ident_start)
                {
                    let start = self.pos;
                    self.flush_text(&mut nodes, text_start, start);
                    let origin = self.begin_origin(start);
                    self.advance_bytes(2);
                    let name_start = self.pos;
                    let name = self.parse_identifier().ok_or_else(|| {
                        anyhow::anyhow!(
                            "Line {}: `$!` code splice requires a variable name",
                            self.line
                        )
                    })?;
                    self.record_origin(name_start, self.pos);
                    self.finish_origin(origin, self.pos);
                    nodes.push(ONode::Call {
                        fn_name: crate::foreign_splice::CODE_SPLICE_BUILTIN.into(),
                        args: vec![ONode::VarRef(name)],
                    });
                    text_start = self.pos;
                    continue;
                }
                if let Some(name) = self.try_parse_var_ref()? {
                    let var_start = self.pos_before_var(&name);
                    self.flush_text(&mut nodes, text_start, var_start);
                    self.record_origin(var_start, self.pos);
                    nodes.push(ONode::VarRef(name));
                    text_start = self.pos;
                    continue;
                }
            }

            if let Some(tag) = self.try_parse_opener()? {
                let opener_start = tag.start;
                self.flush_text(&mut nodes, text_start, opener_start);
                let checkpoint = self.origin_count();
                let expr = self.parse_typed_expr(tag)?;
                self.emit_return_node(
                    &mut nodes,
                    expr,
                    opener_start,
                    checkpoint,
                    inside_sequencing,
                )?;

                text_start = self.pos;
                continue;
            }

            // STEP-2/3: try to parse a call like `instantiate($x)` or
            // `realise(instantiate($x))`. Allowed at the document top level
            // AND inside the bodies of SEQUENCING_LANGS (lazy^, eventually O^
            // and quote^). Disallowed inside ordinary typed-expr bodies so
            // that source text destined for a backend isn't reinterpreted.
            if inside_sequencing {
                let stmt_start = self.pos;
                let origin_checkpoint = self.origin_count();
                if let Some(call) = self.try_parse_call()? {
                    self.flush_text_before_recorded(
                        &mut nodes,
                        text_start,
                        stmt_start,
                        origin_checkpoint,
                    );
                    self.emit_return_node(&mut nodes, call, stmt_start, origin_checkpoint, true)?;
                    text_start = self.pos;
                    continue;
                }
            }

            self.advance_one_byte();
        }

        if let Some(tag) = expected_closer {
            bail!(
                "Line {}: Unclosed expression, expected )_{}",
                self.line,
                tag.raw
            );
        }

        self.flush_text(&mut nodes, text_start, self.pos);
        if self.returns_v1 {
            returns::check_scope(&nodes)?;
        }
        Ok(nodes)
    }

    /// Finish a typed expression after its opener has been consumed. Recording
    /// the parent before descending reproduces `ExecutionPlan`'s preorder.
    fn parse_typed_expr(&mut self, tag: Tag) -> Result<ONode> {
        self.enter_nesting()?;
        let node = self.parse_typed_expr_body(tag);
        self.nesting_depth -= 1;
        node
    }

    fn parse_typed_expr_body(&mut self, tag: Tag) -> Result<ONode> {
        let origin = self.begin_origin(tag.start);
        let owns_quoted_syntax = self.syntax_dialect.owns_quoted_syntax(&tag.lang);
        if owns_quoted_syntax {
            self.origin_suppression_depth += 1;
        }
        let body = self.parse_until(Some(&tag));
        if owns_quoted_syntax {
            self.origin_suppression_depth -= 1;
        }
        let body = body?;
        if self.origin_suppression_depth == 0 && !owns_quoted_syntax {
            use crate::foreign_splice::Segment;
            crate::foreign_splice::validate_body(
                &tag.lang,
                body.iter().map(|node| match node {
                    ONode::RawText(text) => Segment::Text(text),
                    ONode::LetBinding { .. } => Segment::Text(""),
                    ONode::Call { fn_name, .. }
                        if fn_name == crate::foreign_splice::CODE_SPLICE_BUILTIN =>
                    {
                        Segment::Code
                    }
                    _ => Segment::Value,
                }),
            )
            .map_err(anyhow::Error::msg)?;
        }
        self.finish_origin(origin, self.pos);
        Ok(ONode::TypedExpr {
            lang: tag.lang,
            env_id: tag.env_id,
            attr: tag.attr,
            body,
        })
    }

    fn try_parse_let_binding(&mut self) -> Result<Option<ONode>> {
        let original_pos = self.pos;

        if !self.starts_with_let_keyword() {
            return Ok(None);
        }

        self.advance_bytes(3);
        self.skip_horizontal_whitespace();

        let name = match self.parse_identifier() {
            Some(name) => name,
            None => {
                self.pos = original_pos;
                return Ok(None);
            }
        };

        self.skip_horizontal_whitespace();

        if self.current_byte() != Some(b'=') {
            self.pos = original_pos;
            return Ok(None);
        }

        self.advance_one_byte();
        let origin = self.begin_origin(original_pos);
        self.skip_whitespace();

        // STEP-2: a let RHS may now be a Call (instantiate(...), realise(...))
        // in addition to a typed expression. Try Call first; on miss, fall
        // through to the typed-expression path.
        if let Some(call) = self.try_parse_call()? {
            self.finish_origin(origin, self.pos);
            return Ok(Some(ONode::LetBinding {
                name,
                expr: Box::new(call),
            }));
        }

        let tag = match self.try_parse_opener()? {
            Some(tag) => tag,
            None => {
                bail!(
                    "Line {}: let binding `{}` must be assigned a typed expression \
                     or a call",
                    self.line,
                    name
                );
            }
        };

        let expr = self.parse_typed_expr(tag)?;
        self.finish_origin(origin, self.pos);

        Ok(Some(ONode::LetBinding {
            name,
            expr: Box::new(expr),
        }))
    }

    /// Try to parse a function call: `name(arg1, arg2, ...)`.
    ///
    /// Returns `Ok(Some(call))` on a successful parse, `Ok(None)` if the input
    /// at the current position isn't a call (so the caller can try other
    /// productions), and `Err(_)` if it starts to look like a call but is
    /// malformed mid-parse (we commit to the call path once we've seen
    /// `name(`).
    ///
    /// Arguments are themselves ONodes: VarRef (`$name`), nested Call, or a
    /// typed backend expression. The typed-expression case is what lets an
    /// explicit coordination group own the operations it coordinates instead
    /// of forcing users to evaluate them first in separate `let` bindings.
    fn try_parse_call(&mut self) -> Result<Option<ONode>> {
        let original_pos = self.pos;

        let Some(name_end) = self.identifier_end(original_pos) else {
            return Ok(None);
        };

        // A call is a name with `(` directly after it. The main loop asks at
        // every byte, so a miss must not cost the length of the name: the
        // byte after the name decides first, and the name is only looked up,
        // and copied, when a `(` follows it.
        if self.source.as_bytes().get(name_end) != Some(&b'(') {
            return Ok(None);
        }

        // The opener of a TypedExpr is `name(` BUT with `name` being a
        // registered backend (or `name[N](`). For a call we want plain
        // `name(` with `name` NOT being a registered backend (otherwise it
        // would be ambiguous with a typed expression with no body).
        let name = &self.source[original_pos..name_end];
        if self.syntax_dialect.is_registered_syntax_tag(name) {
            return Ok(None);
        }
        let name = copied(name);
        self.pos = name_end;

        // Commit: from here on, errors are real errors.
        self.enter_nesting()?;
        let call = self.parse_call_arguments(name, original_pos);
        self.nesting_depth -= 1;
        call.map(Some)
    }

    /// The rest of a call once `name(` is recognised, with the cursor on `(`.
    fn parse_call_arguments(&mut self, name: String, start: usize) -> Result<ONode> {
        let origin = self.begin_origin(start);
        self.advance_one_byte(); // consume '('
        self.skip_call_trivia();

        let mut args = Vec::new();
        loop {
            if self.current_byte() == Some(b')') {
                self.advance_one_byte();
                break;
            }

            // Each arg is a VarRef, nested Call, or typed backend expression.
            let arg = if self.current_byte() == Some(b'$') {
                let start = self.pos;
                let var = self.try_parse_var_ref()?.ok_or_else(|| {
                    anyhow::anyhow!("Line {}: expected variable reference after $", self.line)
                })?;
                self.record_origin(start, self.pos);
                ONode::VarRef(var)
            } else if let Some(nested) = self.try_parse_call()? {
                nested
            } else if let Some(tag) = self.try_parse_opener()? {
                self.parse_typed_expr(tag)?
            } else {
                bail!(
                    "Line {}: in call `{}(...)`, expected $var, nested call, or typed expression",
                    self.line,
                    name
                );
            };
            args.push(arg);

            self.skip_call_trivia();
            match self.current_byte() {
                Some(b',') => {
                    self.advance_one_byte();
                    self.skip_call_trivia();
                }
                Some(b')') => {
                    self.advance_one_byte();
                    break;
                }
                _ => bail!(
                    "Line {}: in call `{}(...)`, expected ',' or ')'",
                    self.line,
                    name
                ),
            }
        }

        if name == crate::syntax_dialect::NATIVE_LEAF_BUILTIN {
            let valid_descriptor = matches!(
                args.first(),
                Some(ONode::TypedExpr {
                    lang,
                    attr: None,
                    body,
                    ..
                }) if lang == "text"
                    && body.iter().all(|child| matches!(child, ONode::RawText(_)))
            );
            if !valid_descriptor {
                bail!(
                    "Line {}: ocore_i64 requires a static literal text descriptor",
                    self.line
                );
            }
        }

        self.finish_origin(origin, self.pos);
        Ok(ONode::Call {
            fn_name: name,
            args,
        })
    }

    fn try_parse_var_ref(&mut self) -> Result<Option<String>> {
        let start = self.pos;

        if self.current_byte() != Some(b'$') {
            return Ok(None);
        }

        let name_start = start + 1;
        if name_start >= self.source.len() {
            return Ok(None);
        }

        let b = self.source.as_bytes()[name_start];
        if !is_ident_start(b) {
            return Ok(None);
        }

        let mut end = name_start + 1;
        while end < self.source.len() && is_ident_continue(self.source.as_bytes()[end]) {
            end += 1;
        }

        let name = self.source[name_start..end].to_string();
        self.pos = end;
        Ok(Some(name))
    }

    fn try_parse_opener(&mut self) -> Result<Option<Tag>> {
        let start = self.pos;
        let source = self.source;
        let bytes = source.as_bytes();

        if start >= bytes.len() || !is_ident_start(bytes[start]) {
            return Ok(None);
        }

        let Some(lang) = self
            .syntax_dialect
            .match_registered_syntax_tag(&source[start..])
        else {
            return Ok(None);
        };
        let mut i = start + lang.len();

        let mut env_id = EPHEMERAL_ENV_ID;

        if i < bytes.len() && bytes[i] == b'[' {
            i += 1;

            if i < bytes.len() && bytes[i] == b'*' {
                i += 1;
                if i >= bytes.len() || bytes[i] != b']' {
                    return Ok(None);
                }
                env_id = EnvironmentRefV2::LinkerIsolated.encoded();
                i += 1;
            } else {
                let digits_start = i;
                i = scan_while(bytes, i, |byte| byte.is_ascii_digit());

                if digits_start == i {
                    return Ok(None);
                }

                if i >= bytes.len() || bytes[i] != b']' {
                    return Ok(None);
                }

                let digits = &source[digits_start..i];
                let numeric = digits.parse::<u32>()?;
                env_id = EnvironmentRefV2::persistent(numeric)
                    .map_err(anyhow::Error::from)?
                    .encoded();
                i += 1;
            }
        }

        // Optional comma-separated `{attr}` list after the env slot. Entries
        // are identifiers or `name=value`; whitespace around entries is
        // ignored. Attribute values use a single-line visible-ASCII
        // vocabulary that covers capability names and semantic resource
        // declarations such as `project:src+host:/etc/hosts` without making
        // braces, commas, or newlines ambiguous. The exact source spelling
        // remains part of `raw` so closer matching stays literal.
        let mut attr_entries: Option<Vec<&str>> = None;
        if i < bytes.len() && bytes[i] == b'{' {
            i += 1;

            let content_start = i;
            while i < bytes.len() && bytes[i] != b'}' {
                let byte = bytes[i];
                if !(is_attribute_value_continue(byte)
                    || matches!(byte, b',' | b'=' | b' ' | b'\t'))
                {
                    count_work(i - content_start);
                    if self.attribute_suffix_closes_as_opener(i) {
                        bail!(
                            "Invalid character in block attribute list at line {}",
                            self.line
                        );
                    }
                    return Ok(None);
                }
                i += 1;
            }
            count_work(i - content_start);
            if i >= bytes.len() || bytes[i] != b'}' {
                return Ok(None);
            }
            let entries = source[content_start..i]
                .split(',')
                .map(str::trim)
                .collect::<Vec<_>>();
            if entries.is_empty() || entries.iter().any(|entry| entry.is_empty()) {
                if self.attribute_suffix_closes_as_opener(i) {
                    bail!("Empty block attribute at line {}", self.line);
                }
                return Ok(None);
            }
            for entry in &entries {
                let mut parts = entry.split('=');
                let name = parts.next().unwrap();
                let value = parts.next();
                if parts.next().is_some()
                    || !name
                        .as_bytes()
                        .first()
                        .is_some_and(|byte| is_ident_start(*byte))
                    || !name.as_bytes().iter().copied().all(is_ident_continue)
                    || value.is_some_and(|value| {
                        value.is_empty()
                            || !value
                                .as_bytes()
                                .iter()
                                .copied()
                                .all(is_attribute_value_continue)
                    })
                {
                    if self.attribute_suffix_closes_as_opener(i) {
                        bail!("Malformed block attribute at line {}", self.line);
                    }
                    return Ok(None);
                }
            }

            attr_entries = Some(entries);
            i += 1; // past '}'
        }

        if bytes.get(i..i + 2) == Some(b"^(") {
            self.pos = i + 2;
            // Canonicalize alias tags (`py` → `python`, `md` → `markdown`,
            // …) so the AST, evaluator env keys, and shim resolution all see
            // the canonical name. `raw` keeps the source spelling so the
            // closer `)_py` still matches its opener.
            let canonical_lang = self.syntax_dialect.canonical_syntax_name(lang);
            Ok(Some(Tag {
                start,
                lang: canonical_lang,
                env_id,
                attr: attr_entries.map(|entries| entries.join(",")),
                raw: source[start..i].to_string(),
            }))
        } else {
            Ok(None)
        }
    }

    fn parse_identifier(&mut self) -> Option<String> {
        let start = self.pos;
        let end = self.identifier_end(start)?;
        self.pos = end;
        Some(copied(&self.source[start..end]))
    }

    /// Where the identifier that starts at `start` ends, or `None` when no
    /// identifier starts there. Reading a word once tells this for every
    /// position inside it, so the answer for the word last read is kept.
    fn identifier_end(&mut self, start: usize) -> Option<usize> {
        let bytes = self.source.as_bytes();
        if start >= bytes.len() || !is_ident_start(bytes[start]) {
            return None;
        }
        if let Some((from, end)) = self.identifier_run {
            if from <= start && start < end {
                return Some(end);
            }
        }

        let end = scan_while(bytes, start + 1, is_ident_continue);
        self.identifier_run = Some((start, end));
        Some(end)
    }

    /// Whether an attribute list that turned out malformed at `start` is
    /// still closed on its own line by a `}` with `^(` directly after it. That
    /// makes the malformed list an error in an opener, where otherwise the
    /// text is not an opener at all.
    ///
    /// The answer is the same for every `start` up to that `}` or line end,
    /// so the scan last made is kept. A run of `tag{` on one line would
    /// otherwise be read to its end once for each tag.
    fn attribute_suffix_closes_as_opener(&mut self, start: usize) -> bool {
        let bytes = self.source.as_bytes();
        let stop = match self.attribute_stop {
            Some((from, stop)) if from <= start && start <= stop => stop,
            _ => {
                let stop = scan_while(bytes, start, |byte| !matches!(byte, b'\n' | b'\r' | b'}'));
                self.attribute_stop = Some((start, stop));
                stop
            }
        };
        bytes.get(stop) == Some(&b'}') && bytes.get(stop + 1..stop + 3) == Some(b"^(")
    }

    fn starts_with_let_keyword(&self) -> bool {
        if !self.source[self.pos..].starts_with("let") {
            return false;
        }

        let before_ok = if self.pos == 0 {
            true
        } else {
            self.source[..self.pos]
                .chars()
                .next_back()
                .map(|c| c.is_whitespace())
                .unwrap_or(true)
        };

        let after = self.pos + 3;
        let after_ok = if after >= self.source.len() {
            true
        } else {
            self.source[after..]
                .chars()
                .next()
                .map(|c| c.is_whitespace())
                .unwrap_or(true)
        };

        before_ok && after_ok
    }

    fn skip_horizontal_whitespace(&mut self) {
        while matches!(self.current_byte(), Some(b' ' | b'\t')) {
            self.advance_one_byte();
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.current_byte(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.advance_one_byte();
        }
    }

    /// O-level calls are sequencing syntax, so line comments are trivia
    /// between arguments just as they are between top-level statements.
    fn skip_call_trivia(&mut self) {
        loop {
            self.skip_whitespace();
            if self.current_byte() != Some(b'#') {
                break;
            }
            self.skip_to_end_of_line();
        }
    }

    /// Advance past everything up to and including the next newline (or EOF).
    /// Used to skip `#` line comments.
    fn skip_to_end_of_line(&mut self) {
        while self.pos < self.source.len() {
            let b = self.source.as_bytes()[self.pos];
            self.advance_one_byte();
            if b == b'\n' {
                break;
            }
        }
    }

    fn flush_text(&mut self, nodes: &mut Vec<ONode>, start: usize, end: usize) {
        if end > start {
            self.record_origin(start, end);
            nodes.push(ONode::RawText(self.source[start..end].to_string()));
        }
    }

    /// Let-bindings and calls are parsed speculatively before the preceding raw
    /// text can be flushed. Insert that text's span before the origins recorded
    /// by the successful parse so sidecar order still matches syntax preorder.
    fn flush_text_before_recorded(
        &mut self,
        nodes: &mut Vec<ONode>,
        start: usize,
        end: usize,
        origin_checkpoint: usize,
    ) {
        if end <= start {
            return;
        }
        if self.origin_suppression_depth == 0 && self.plan_origins.is_some() {
            let span = self.source_span(start, end);
            if let Some(origins) = self.plan_origins.as_mut() {
                origins.insert(origin_checkpoint, span);
            }
        }
        nodes.push(ONode::RawText(self.source[start..end].to_string()));
    }

    fn origin_count(&self) -> usize {
        self.plan_origins.as_ref().map_or(0, Vec::len)
    }

    fn begin_origin(&mut self, start: usize) -> Option<usize> {
        if self.origin_suppression_depth != 0 || self.plan_origins.is_none() {
            return None;
        }
        let span = self.source_span(start, start);
        let origins = self
            .plan_origins
            .as_mut()
            .expect("origin inventory was checked above");
        let index = origins.len();
        origins.push(span);
        Some(index)
    }

    fn finish_origin(&mut self, index: Option<usize>, end: usize) {
        let Some(index) = index else {
            return;
        };
        let (_, end_line, end_column) = self.source_position(end);
        let origin = &mut self
            .plan_origins
            .as_mut()
            .expect("an active origin must have an inventory")[index];
        origin.end_byte = end;
        origin.end_line = end_line;
        origin.end_column = end_column;
    }

    fn record_origin(&mut self, start: usize, end: usize) {
        if self.origin_suppression_depth != 0 || self.plan_origins.is_none() {
            return;
        }
        let span = self.source_span(start, end);
        self.plan_origins
            .as_mut()
            .expect("origin inventory was checked above")
            .push(span);
    }

    /// Escaped syntax is appended to the parser's preceding RawText node. Its
    /// sidecar therefore expands to the same bounding source extent.
    fn extend_last_origin(&mut self, end: usize) {
        if self.origin_suppression_depth != 0 || self.plan_origins.is_none() {
            return;
        }
        let (_, end_line, end_column) = self.source_position(end);
        let Some(origin) = self
            .plan_origins
            .as_mut()
            .expect("origin inventory was checked above")
            .last_mut()
        else {
            return;
        };
        origin.end_byte = end;
        origin.end_line = end_line;
        origin.end_column = end_column;
    }

    fn source_span(&self, start: usize, end: usize) -> SourceSpanV1 {
        let (start_byte, start_line, start_column) = self.source_position(start);
        let (end_byte, end_line, end_column) = self.source_position(end);
        SourceSpanV1 {
            start_byte,
            end_byte,
            start_line,
            start_column,
            end_line,
            end_column,
        }
    }

    fn source_position(&self, byte: usize) -> (usize, usize, usize) {
        debug_assert!(byte <= self.source.len());
        debug_assert!(self.source.is_char_boundary(byte));
        let line_starts = self
            .line_starts
            .as_ref()
            .expect("source positions are only requested while recording origins");
        let line_index = line_starts
            .partition_point(|line_start| *line_start <= byte)
            .saturating_sub(1);
        let line_start = line_starts[line_index];
        let column = self.characters_before(byte) - self.characters_before(line_start) + 1;
        (byte, line_index + 1, column)
    }

    /// Characters in the source before `byte`, which is a character boundary.
    /// Every byte that is not a UTF-8 continuation byte starts a character, so
    /// the sampled counts make this the same small amount of work wherever
    /// `byte` lies. Counting along the line instead made recording the
    /// origins of one long line cost the square of its length.
    fn characters_before(&self, byte: usize) -> usize {
        let samples = self
            .continuation_samples
            .as_ref()
            .expect("source positions are only requested while recording origins");
        let block = byte / COLUMN_SAMPLE_BYTES;
        let counted_from = block * COLUMN_SAMPLE_BYTES;
        count_work(byte - counted_from);
        let continuation_bytes = samples[block]
            + self.source.as_bytes()[counted_from..byte]
                .iter()
                .filter(|counted| is_utf8_continuation(**counted))
                .count();
        byte - continuation_bytes
    }

    /// Return the byte length of the matching closer only when the expected
    /// raw tag is the complete lexical tag at `position`. A prefix comparison
    /// would let a bare `)_python` consume `)_python[*]`, or let
    /// `)_python[1]` consume the prefix of `)_python[1]{lazy}`.
    fn exact_closer_len_at(&self, position: usize, tag: &Tag) -> Option<usize> {
        let remaining = self.source.get(position..)?;
        let after_marker = remaining.strip_prefix(")_")?;
        if !after_marker.starts_with(&tag.raw) {
            return None;
        }

        let closer_len = 2 + tag.raw.len();
        let next = remaining.as_bytes().get(closer_len).copied();
        let has_environment = tag.raw.as_bytes().contains(&b'[');
        let has_attributes = tag.attr.is_some();
        let extends_tag = if has_attributes {
            false
        } else if has_environment {
            next == Some(b'{')
        } else {
            next.is_some_and(is_ident_continue) || matches!(next, Some(b'[' | b'{'))
        };
        (!extends_tag).then_some(closer_len)
    }

    fn current_byte(&self) -> Option<u8> {
        self.source.as_bytes().get(self.pos).copied()
    }

    fn advance_one_byte(&mut self) {
        if self.pos >= self.source.len() {
            return;
        }

        let ch = self.source[self.pos..]
            .chars()
            .next()
            .expect("parser position should be inside source");

        if ch == '\n' {
            self.line += 1;
        }

        self.pos += ch.len_utf8();
    }

    fn advance_bytes(&mut self, n: usize) {
        for _ in 0..n {
            self.advance_one_byte();
        }
    }

    fn pos_before_var(&self, name: &str) -> usize {
        self.pos - name.len() - 1
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Bytes accepted inside the value half of a block attribute. This deliberately
/// excludes the parser's structural separators: comma separates
/// entries, `=` separates name from value, and braces delimit the attribute
/// list. Whitespace and newlines are not value bytes. Other visible ASCII
/// punctuation is safe here and permits resource schemes, paths, endpoints,
/// and `+`/`;` resource lists without assigning them semantic meaning.
fn is_attribute_value_continue(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'{' | b'}' | b',' | b'=')
}

// ─────────────────────────────────────────────────────────────────────────────
// Source reconstruction
//
// Converts a slice of ONodes back into O source text. Used by the `quote^`
// evaluator to capture the body as a re-evaluable `OValue::Expr { src }`.
//
// Reconstruction is lossless for all structural information (nesting, envs,
// attrs, var refs, let bindings) but does NOT preserve formatting whitespace
// that was between tokens (e.g., blank lines inside a Python body are
// preserved as RawText, but leading/trailing whitespace that the parser
// merged into adjacent RawText nodes may differ from the original source).
// This is sufficient for re-evaluation via `O.eval`.
// ─────────────────────────────────────────────────────────────────────────────

/// Reconstruct O source text from a slice of ONodes.
///
/// Used by `quote^(...)_quote` to capture the body as `OValue::Expr { src }`.
/// The resulting string, when parsed again with the same registered-backends
/// set, produces an equivalent ONode tree.
pub fn reconstruct_source(nodes: &[ONode]) -> String {
    let mut buf = String::new();
    for node in nodes {
        reconstruct_node(node, &mut buf);
    }
    buf
}

fn reconstruct_node(node: &ONode, buf: &mut String) {
    match node {
        ONode::RawText(s) => buf.push_str(s),

        ONode::VarRef(name) => {
            buf.push('$');
            buf.push_str(name);
        }

        ONode::LetBinding { name, expr } => {
            buf.push_str("let ");
            buf.push_str(name);
            buf.push_str(" = ");
            reconstruct_node(expr, buf);
        }

        ONode::TypedExpr {
            lang,
            env_id,
            attr,
            body,
        } => {
            // opener: lang[N]? / lang[*]? followed by attributes and ^(
            buf.push_str(lang);
            if let Some(marker) = EnvironmentRefV2::from_encoded(*env_id).source_marker() {
                buf.push_str(&marker);
            }
            if let Some(a) = attr {
                buf.push('{');
                buf.push_str(a);
                buf.push('}');
            }
            buf.push_str("^(");
            // body
            for child in body {
                reconstruct_node(child, buf);
            }
            // closer: )_lang[N]?{attr}?
            buf.push(')');
            buf.push('_');
            buf.push_str(lang);
            if let Some(marker) = EnvironmentRefV2::from_encoded(*env_id).source_marker() {
                buf.push_str(&marker);
            }
            if let Some(a) = attr {
                buf.push('{');
                buf.push_str(a);
                buf.push('}');
            }
        }

        ONode::Call { fn_name, args } => {
            if fn_name == crate::foreign_splice::CODE_SPLICE_BUILTIN {
                if let [ONode::VarRef(name)] = args.as_slice() {
                    buf.push_str("$!");
                    buf.push_str(name);
                    return;
                }
            }
            buf.push_str(fn_name);
            buf.push('(');
            for (i, arg) in args.iter().enumerate() {
                if i > 0 {
                    buf.push_str(", ");
                }
                reconstruct_node(arg, buf);
            }
            buf.push(')');
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::ir::PlanNodeId;

    fn make_backends(tags: &[&str]) -> HashSet<String> {
        tags.iter().map(|s| s.to_string()).collect()
    }

    /// `depth` typed expressions of one language inside one another.
    fn nested_typed(lang: &str, depth: usize) -> String {
        format!("{lang}^(\n").repeat(depth) + "1\n" + &format!(")_{lang}\n").repeat(depth)
    }

    /// `depth` typed expressions inside one another, each but the outermost
    /// bound by a `let`. This is the shape that costs the parser most stack
    /// for each level.
    fn nested_lets(depth: usize) -> String {
        "O^(\nlet x = ".repeat(depth - 1) + "O^(\n1\n)_O\n" + &")_O\n".repeat(depth - 1)
    }

    /// `depth` calls inside one another.
    fn nested_calls(depth: usize) -> String {
        "a(".repeat(depth) + "$x" + &")".repeat(depth) + "\n"
    }

    /// `depth` levels that alternate a call and a typed expression.
    fn nested_calls_and_typed(depth: usize) -> String {
        assert_eq!(depth % 2, 0);
        "a(O^(\n".repeat(depth / 2) + "1\n" + &")_O)".repeat(depth / 2) + "\n"
    }

    /// Nesting as [`MAX_SOURCE_NESTING_DEPTH`] counts it.
    fn nesting_of(nodes: &[ONode]) -> usize {
        nodes
            .iter()
            .map(|node| match node {
                ONode::TypedExpr { body, .. } => 1 + nesting_of(body),
                ONode::Call { args, .. } => 1 + nesting_of(args),
                ONode::LetBinding { expr, .. } => nesting_of(std::slice::from_ref(expr)),
                ONode::RawText(_) | ONode::VarRef(_) => 0,
            })
            .max()
            .unwrap_or(0)
    }

    /// A name and a builder of that shape at a given depth.
    type NestingShape = (&'static str, fn(usize) -> String);

    const NESTING_SHAPES: [NestingShape; 5] = [
        ("typed O", |depth| nested_typed("O", depth)),
        ("typed python", |depth| nested_typed("python", depth)),
        ("let", nested_lets),
        ("call", nested_calls),
        ("call and typed", nested_calls_and_typed),
    ];

    #[test]
    fn nesting_is_accepted_at_the_bound_and_refused_one_level_deeper() {
        // The documentation states this number.
        assert_eq!(MAX_SOURCE_NESTING_DEPTH, 128);
        let backends = make_backends(&["O", "python"]);
        let refusal = format!("nested more than {MAX_SOURCE_NESTING_DEPTH} deep");
        for (shape, build) in NESTING_SHAPES {
            let at_bound = build(MAX_SOURCE_NESTING_DEPTH);
            let nodes = Parser::new(&at_bound, &backends).parse().unwrap();
            assert_eq!(nesting_of(&nodes), MAX_SOURCE_NESTING_DEPTH, "{shape}");
            let sourced = Parser::new(&at_bound, &backends)
                .parse_with_origins()
                .unwrap();
            assert_eq!(sourced.nodes(), nodes, "{shape}");

            // The alternating shape only builds even depths.
            let step = if shape == "call and typed" { 2 } else { 1 };
            let past_bound = build(MAX_SOURCE_NESTING_DEPTH + step);
            let error = Parser::new(&past_bound, &backends).parse().unwrap_err();
            assert!(error.to_string().contains(&refusal), "{shape}: {error}");
            let error = Parser::new(&past_bound, &backends)
                .parse_with_origins()
                .unwrap_err();
            assert!(error.to_string().contains(&refusal), "{shape}: {error}");
        }
    }

    #[test]
    fn hostile_nesting_is_refused_without_exhausting_the_stack() {
        // Each source stays inside the hosted limit of one mebibyte. Before
        // the bound existed each of them overflowed the stack of the thread
        // that parsed it and aborted the process.
        let backends = make_backends(&["O", "python"]);
        for (shape, source) in [
            ("typed O", nested_typed("O", 100_000)),
            ("typed python", nested_typed("python", 50_000)),
            ("let", nested_lets(60_000)),
            ("call", nested_calls(300_000)),
            ("call and typed", nested_calls_and_typed(100_000)),
        ] {
            assert!(source.len() <= 1024 * 1024, "{shape}: {}", source.len());
            let error = Parser::new(&source, &backends).parse().unwrap_err();
            assert!(
                error.to_string().contains("nested more than"),
                "{shape}: {error}"
            );
        }
    }

    #[test]
    fn nesting_is_counted_per_expression_not_across_siblings() {
        let backends = make_backends(&["O", "python"]);
        let mut source = String::new();
        for (_, build) in NESTING_SHAPES {
            for _ in 0..3 {
                source.push_str(&build(MAX_SOURCE_NESTING_DEPTH));
            }
        }
        let nodes = Parser::new(&source, &backends).parse().unwrap();
        assert_eq!(nesting_of(&nodes), MAX_SOURCE_NESTING_DEPTH);
    }

    #[test]
    fn reconstruct_roundtrips_raw_text() {
        let src = "hello world";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(reconstruct_source(&nodes), src);
    }

    #[test]
    fn source_origin_sidecar_preserves_existing_syntax_and_oir() {
        let source = "prefix\nlet answer = python^(40 + 2)_python\nautonomous(batch(python^($answer)_python, quote^(python^(hidden)_python)_quote))";
        let backends = make_backends(&["python", "quote"]);
        let ordinary = Parser::new(source, &backends).parse().unwrap();
        let sourced = Parser::new(source, &backends).parse_with_origins().unwrap();

        assert_eq!(sourced.nodes(), ordinary);
        let ordinary_oir = crate::ir::OIrProgram::lower(&ordinary);
        let sourced_oir = crate::ir::OIrProgram::lower(sourced.nodes());
        assert_eq!(sourced_oir, ordinary_oir);
        assert_eq!(sourced_oir.to_text(), ordinary_oir.to_text());
        assert_eq!(
            sourced.plan_origins().len(),
            sourced_oir.flatten_for_plan().len()
        );
    }

    #[test]
    fn source_origins_follow_canonical_plan_preorder_and_exclude_quote_bodies() {
        let source = "quote^(python^($hidden)_python)_quote\npython^($visible)_python";
        let backends = make_backends(&["python", "quote"]);
        let sourced = Parser::new(source, &backends).parse_with_origins().unwrap();
        let program = crate::ir::OIrProgram::lower(sourced.nodes());
        let plan = program.plan();

        let slices = sourced
            .plan_origins()
            .iter()
            .map(|origin| &source[origin.byte_range()])
            .collect::<Vec<_>>();
        assert_eq!(
            slices,
            [
                "quote^(python^($hidden)_python)_quote",
                "\n",
                "python^($visible)_python",
                "$visible",
            ]
        );
        assert_eq!(sourced.plan_origins().len(), plan.nodes.len());
        assert_eq!(program.flatten_for_plan().len(), plan.nodes.len());
        assert_eq!(
            sourced.origin_for_plan_node(PlanNodeId(2)),
            sourced.origin_for_plan_index(2)
        );
        assert!(sourced.origin_for_plan_node(PlanNodeId(4)).is_none());
    }

    #[test]
    fn source_origins_report_half_open_utf8_byte_line_and_scalar_columns() {
        let source = "é\npython^(\n$x\n)_python";
        let backends = make_backends(&["python"]);
        let sourced = Parser::new(source, &backends).parse_with_origins().unwrap();
        let origins = sourced.plan_origins();

        assert_eq!(
            origins,
            [
                SourceSpanV1 {
                    start_byte: 0,
                    end_byte: 3,
                    start_line: 1,
                    start_column: 1,
                    end_line: 2,
                    end_column: 1,
                },
                SourceSpanV1 {
                    start_byte: 3,
                    end_byte: 23,
                    start_line: 2,
                    start_column: 1,
                    end_line: 4,
                    end_column: 9,
                },
                SourceSpanV1 {
                    start_byte: 11,
                    end_byte: 12,
                    start_line: 2,
                    start_column: 9,
                    end_line: 3,
                    end_column: 1,
                },
                SourceSpanV1 {
                    start_byte: 12,
                    end_byte: 14,
                    start_line: 3,
                    start_column: 1,
                    end_line: 3,
                    end_column: 3,
                },
                SourceSpanV1 {
                    start_byte: 14,
                    end_byte: 15,
                    start_line: 3,
                    start_column: 3,
                    end_line: 4,
                    end_column: 1,
                },
            ]
        );
    }

    #[test]
    fn source_origins_keep_raw_text_before_speculatively_parsed_nodes_in_order() {
        let source = "raw let x = python^(1)_python tail autonomous($x)";
        let backends = make_backends(&["python"]);
        let sourced = Parser::new(source, &backends).parse_with_origins().unwrap();
        let slices = sourced
            .plan_origins()
            .iter()
            .map(|origin| &source[origin.byte_range()])
            .collect::<Vec<_>>();

        assert_eq!(
            slices,
            [
                "raw ",
                "let x = python^(1)_python",
                "python^(1)_python",
                "1",
                " tail ",
                "autonomous($x)",
                "$x",
            ]
        );
    }

    #[test]
    fn reconstruct_roundtrips_typed_expr() {
        let src = "python^(6 * 7)_python";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(reconstruct_source(&nodes), src);
    }

    #[test]
    fn bare_closer_cannot_consume_linker_isolated_closer_prefix() {
        let src = "python^(6 * 7)_python[*]";
        let backends = make_backends(&["python"]);
        let error = Parser::new(src, &backends).parse().unwrap_err();
        let message = error.to_string();
        assert!(message.contains("Unclosed expression"), "{message}");
        assert!(message.contains(")_python"), "{message}");
    }

    #[test]
    fn environment_closer_cannot_consume_attributed_closer_prefix() {
        let src = "python[7]^(6 * 7)_python[7]{defer}";
        let backends = make_backends(&["python"]);
        let error = Parser::new(src, &backends).parse().unwrap_err();
        let message = error.to_string();
        assert!(message.contains("Unclosed expression"), "{message}");
        assert!(message.contains(")_python[7]"), "{message}");
    }

    #[test]
    fn linker_isolated_environment_roundtrips_without_becoming_persistent() {
        let src = "python[*]^(6 * 7)_python[*]";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        let ONode::TypedExpr { env_id, .. } = &nodes[0] else {
            panic!("expected typed expression")
        };
        assert_eq!(
            EnvironmentRefV2::from_encoded(*env_id),
            EnvironmentRefV2::LinkerIsolated
        );
        assert_eq!(reconstruct_source(&nodes), src);
    }

    #[test]
    fn numeric_environment_cannot_alias_reserved_fresh_sentinels() {
        let backends = make_backends(&["python"]);
        for reserved in [
            crate::environment::LINKER_ISOLATED_ENV_ID,
            crate::environment::EPHEMERAL_ENV_ID,
        ] {
            let src = format!("python[{reserved}]^(1)_python[{reserved}]");
            let error = Parser::new(&src, &backends).parse().unwrap_err();
            assert!(
                error.to_string().contains("is reserved"),
                "unexpected error: {error:#}"
            );
        }
    }

    #[test]
    fn call_arguments_accept_and_roundtrip_typed_expressions() {
        let src = "autonomous(batch(python^(6 * 7)_python, python^(7 * 8)_python))";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        let ONode::Call { args, .. } = &nodes[0] else {
            panic!("expected outer autonomous call")
        };
        let ONode::Call {
            fn_name,
            args: members,
        } = &args[0]
        else {
            panic!("expected nested batch call")
        };
        assert_eq!(fn_name, "batch");
        assert!(members
            .iter()
            .all(|member| matches!(member, ONode::TypedExpr { lang, .. } if lang == "python")));
        assert_eq!(reconstruct_source(&nodes), src);
    }

    #[test]
    fn coordination_calls_accept_generated_section_comments() {
        let src = "autonomous(batch(\n# section one\npython[*]^(1)_python[*],\n# section two\npython[*]^(2)_python[*]\n))";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        let ONode::Call { args, .. } = &nodes[0] else {
            panic!("expected autonomous call")
        };
        let ONode::Call { args: members, .. } = &args[0] else {
            panic!("expected batch call")
        };
        assert_eq!(members.len(), 2);
    }

    #[test]
    fn parses_and_normalizes_backend_authority_attributes() {
        let src = "python{ defer, cap=runner, process, fs_read }^(1)_python{ defer, cap=runner, process, fs_read }";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        let ONode::TypedExpr { attr, .. } = &nodes[0] else {
            panic!("expected typed expression")
        };
        assert_eq!(attr.as_deref(), Some("defer,cap=runner,process,fs_read"));
        assert_eq!(
            reconstruct_source(&nodes),
            "python{defer,cap=runner,process,fs_read}^(1)_python{defer,cap=runner,process,fs_read}"
        );
    }

    #[test]
    fn effect_attributes_accept_resource_values_and_roundtrip_canonically() {
        let backends = make_backends(&["python"]);

        for purity in ["pure", "unknown"] {
            let source_attr = format!(
                " effects={purity}, reads=project:src_2/../data-file.1+host:/etc/hosts;network:https://api.example.com/v1, writes=env:PATH+service:db-main, serial=host "
            );
            let canonical_attr = format!(
                "effects={purity},reads=project:src_2/../data-file.1+host:/etc/hosts;network:https://api.example.com/v1,writes=env:PATH+service:db-main,serial=host"
            );
            let source = format!("python{{{source_attr}}}^(1)_python{{{source_attr}}}");

            let nodes = Parser::new(&source, &backends).parse().unwrap();
            let ONode::TypedExpr { attr, .. } = &nodes[0] else {
                panic!("expected typed expression")
            };
            assert_eq!(attr.as_deref(), Some(canonical_attr.as_str()));

            let canonical_source =
                format!("python{{{canonical_attr}}}^(1)_python{{{canonical_attr}}}");
            assert_eq!(reconstruct_source(&nodes), canonical_source);

            let reparsed = Parser::new(&canonical_source, &backends).parse().unwrap();
            assert_eq!(reparsed, nodes);
        }
    }

    #[test]
    fn malformed_attribute_assignments_on_actual_openers_are_rejected() {
        let backends = make_backends(&["python"]);
        for attr in [
            "",
            " ",
            "effects=",
            "=pure",
            "effects==pure",
            "effects=pure=unknown",
            ",effects=pure",
            "effects=pure,",
            "effects=pure,,serial=host",
        ] {
            let source = format!("python{{{attr}}}^(1)_python{{{attr}}}");
            let error = Parser::new(&source, &backends)
                .parse()
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("Empty block attribute")
                    || error.contains("Malformed block attribute"),
                "unexpected error for attribute {attr:?}: {error}"
            );
        }
    }

    #[test]
    fn attribute_like_text_without_an_opener_remains_raw() {
        let source = "python{reads=host:/tmp/state-file.1+env:PATH}";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(source, &backends).parse().unwrap();
        assert_eq!(nodes, vec![ONode::RawText(source.into())]);
    }

    #[test]
    fn alias_tags_are_canonicalized() {
        // `py^(...)_py` parses and the AST carries the canonical name.
        let backends = make_backends(&["py", "md", "plain", "o"]);
        for (src, canonical) in [
            ("py^(6 * 7)_py", "python"),
            ("md^(# hi)_md", "markdown"),
            ("plain^(hi)_plain", "text"),
            ("o^(x)_o", "O"),
        ] {
            let nodes = Parser::new(src, &backends).parse().unwrap();
            match &nodes[0] {
                ONode::TypedExpr { lang, .. } => assert_eq!(lang, canonical),
                other => panic!("expected TypedExpr for {src}, got {other:?}"),
            }
        }
    }

    #[test]
    fn alias_environment_and_spaced_attributes_roundtrip_canonically() {
        let source = "py[7]{ defer, cap=runner }^(6 * 7)_py[7]{ defer, cap=runner }";
        let backends = make_backends(&["py"]);
        let nodes = Parser::new(source, &backends).parse().unwrap();
        let [ONode::TypedExpr {
            lang,
            env_id,
            attr,
            body,
        }] = nodes.as_slice()
        else {
            panic!("expected one typed expression");
        };

        assert_eq!(lang, "python");
        assert_eq!(*env_id, 7);
        assert_eq!(attr.as_deref(), Some("defer,cap=runner"));
        assert_eq!(body, &[ONode::RawText("6 * 7".into())]);
        assert_eq!(
            reconstruct_source(&nodes),
            "python[7]{defer,cap=runner}^(6 * 7)_python[7]{defer,cap=runner}"
        );
    }

    #[test]
    fn registered_tag_prefixes_do_not_capture_longer_identifiers() {
        let source = "pythonista^(raw)_pythonista python^(canonical)_python py^(alias)_py";
        let backends = make_backends(&["py", "python"]);
        let nodes = Parser::new(source, &backends).parse().unwrap();

        assert!(matches!(
            &nodes[0],
            ONode::RawText(text) if text == "pythonista^(raw)_pythonista "
        ));
        assert!(matches!(
            &nodes[1],
            ONode::TypedExpr { lang, body, .. }
                if lang == "python" && body == &[ONode::RawText("canonical".into())]
        ));
        assert!(matches!(&nodes[2], ONode::RawText(text) if text == " "));
        assert!(matches!(
            &nodes[3],
            ONode::TypedExpr { lang, body, .. }
                if lang == "python" && body == &[ONode::RawText("alias".into())]
        ));
    }

    #[test]
    fn long_identifier_with_registered_prefix_remains_raw_backend_text() {
        let identifier = format!("python{}", "x".repeat(64 * 1024));
        let source = format!("text^({identifier})_text");
        let backends = make_backends(&["python", "text"]);
        let nodes = Parser::new(&source, &backends).parse().unwrap();

        let [ONode::TypedExpr {
            lang, body, attr, ..
        }] = nodes.as_slice()
        else {
            panic!("expected one text expression");
        };
        assert_eq!(lang, "text");
        assert_eq!(attr, &None);
        assert_eq!(body, &[ONode::RawText(identifier)]);
    }

    #[test]
    fn reconstruct_roundtrips_var_ref() {
        // VarRef is only parsed at sequencing-lang or top level
        let src = "$answer";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(reconstruct_source(&nodes), src);
    }

    #[test]
    fn registered_name_followed_by_ordinary_braces_remains_raw_text() {
        let src = "O{'not an opener'}";
        let backends = make_backends(&["O"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(nodes, vec![ONode::RawText(src.into())]);
    }

    #[test]
    fn malformed_attribute_on_an_actual_opener_is_an_error() {
        let src = "python{cap=,network}^(1)_python{cap=,network}";
        let backends = make_backends(&["python"]);
        let error = Parser::new(src, &backends).parse().unwrap_err().to_string();
        assert!(error.contains("Malformed block attribute"));
    }

    #[test]
    fn incomplete_raw_attribute_does_not_scan_into_the_next_line() {
        let src = concat!(
            "python[0]^(\n",
            ")_python{\n",
            ")_python[0]\n",
            "cpp[0]{cap=backend}^(\n",
            ")_cpp[0]{cap=backend}\n",
        );
        let backends = make_backends(&["python", "cpp"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(
            nodes
                .iter()
                .filter(|node| matches!(node, ONode::TypedExpr { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn backslash_escapes_opener_as_literal_text() {
        // \python^( inside a python[0] body should be treated as literal text,
        // NOT as a nested expression. The outer closer is )_python[0], so
        // )_python (no env) inside the escaped string doesn't close the block.
        let src = r#"python[0]^(src = "\python^(1)_python")_python[0]"#;
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        // The outer python[0] block should be a single TypedExpr.
        assert_eq!(nodes.len(), 1);
        if let ONode::TypedExpr { body, .. } = &nodes[0] {
            // Body should be raw text — the backslash was consumed and
            // `python^(` emitted as literal text. The inner `1)_python`
            // is also raw text because `)_python` ≠ outer closer `)_python[0]`.
            let combined: String = body
                .iter()
                .map(|n| match n {
                    ONode::RawText(s) => s.clone(),
                    _ => "<node>".to_string(),
                })
                .collect();
            assert!(
                combined.contains("python^(1)_python"),
                "body should contain literal python^(: {:?}",
                combined
            );
        } else {
            panic!("expected TypedExpr");
        }
    }

    #[test]
    fn backslash_escapes_dollar_as_literal_text() {
        // \$PATH inside a bash block should emit the literal text "$PATH",
        // NOT parse as a VarRef (which would fail with "Undefined variable: $PATH").
        // This is essential for writing real shell code in bash^(...)_bash blocks.
        let src = r#"bash^(echo \$PATH)_bash"#;
        let backends = make_backends(&["bash"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(nodes.len(), 1);
        if let ONode::TypedExpr { body, .. } = &nodes[0] {
            let combined: String = body
                .iter()
                .map(|n| match n {
                    ONode::RawText(s) => s.clone(),
                    ONode::VarRef(n) => format!("<VarRef:{n}>"),
                    _ => "<node>".to_string(),
                })
                .collect();
            assert!(
                combined.contains("$PATH") && !combined.contains("<VarRef:PATH>"),
                "bash body should contain literal $PATH, not a VarRef: {:?}",
                combined
            );
        } else {
            panic!("expected TypedExpr");
        }
    }

    #[test]
    fn backslash_escapes_dollar_paren_as_literal_text() {
        // \$((...)) inside a bash block should emit literal shell arithmetic
        // syntax, not leave the backslash in place or try to parse an O splice.
        let src = r#"bash^(echo \$((1 + 2)))_bash"#;
        let backends = make_backends(&["bash"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(nodes.len(), 1);
        if let ONode::TypedExpr { body, .. } = &nodes[0] {
            let combined: String = body
                .iter()
                .map(|n| match n {
                    ONode::RawText(s) => s.clone(),
                    _ => "<node>".to_string(),
                })
                .collect();
            assert!(
                combined.contains("$((1 + 2))"),
                "bash body should contain literal $((...)) arithmetic syntax: {:?}",
                combined
            );
        } else {
            panic!("expected TypedExpr");
        }
    }

    #[test]
    fn dollar_without_backslash_is_still_a_varref() {
        // $answer at the top level (unescaped) must still parse as a VarRef.
        let src = "$answer";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert!(
            nodes
                .iter()
                .any(|n| matches!(n, ONode::VarRef(name) if name == "answer")),
            "unescaped $answer should still be a VarRef: {:?}",
            nodes
        );
    }

    #[test]
    fn comments_are_skipped_at_top_level() {
        // A `#` line at the top level must not be parsed as code.
        let src = "# activate() is just a comment\nlet x = instantiate($e)";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        // Only the let binding should be present, not a Call for activate().
        assert_eq!(nodes.len(), 1);
        assert!(matches!(&nodes[0], ONode::LetBinding { name, .. } if name == "x"));
    }

    #[test]
    fn inline_comment_after_let_binding() {
        // Text after `#` on the same line as a let binding should be ignored.
        let src = "let x = instantiate($e)  # this is a comment with realise($x)";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        // The let binding is present; the comment is stripped (whitespace
        // between `)` and `#` may produce a RawText node — that's fine).
        assert!(nodes
            .iter()
            .any(|n| matches!(n, ONode::LetBinding { name, .. } if name == "x")));
        // No Call node for realise should exist.
        assert!(!nodes
            .iter()
            .any(|n| matches!(n, ONode::Call { fn_name, .. } if fn_name == "realise")));
    }

    #[test]
    fn hash_inside_non_sequencing_body_is_not_a_comment() {
        // Inside a markdown body, `#` is a heading, not a comment.
        let src = "markdown^(# Heading\nsome text)_markdown";
        let backends = make_backends(&["markdown"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(nodes.len(), 1);
        if let ONode::TypedExpr { body, .. } = &nodes[0] {
            let combined: String = body
                .iter()
                .map(|n| match n {
                    ONode::RawText(s) => s.clone(),
                    _ => "<node>".to_string(),
                })
                .collect();
            assert!(
                combined.contains("# Heading"),
                "markdown body should keep #: {:?}",
                combined
            );
        } else {
            panic!("expected TypedExpr");
        }
    }

    #[test]
    fn let_syntax_inside_non_sequencing_body_remains_backend_source() {
        let src = concat!(
            "markdown^(Swift package example:\n",
            "let package = Package(\n",
            "    name: \"MyLlamaPackage\"\n",
            "))_markdown"
        );
        let backends = make_backends(&["markdown"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        assert_eq!(nodes.len(), 1);
        let ONode::TypedExpr { body, .. } = &nodes[0] else {
            panic!("expected TypedExpr")
        };
        assert_eq!(
            body,
            &[ONode::RawText(
                "Swift package example:\nlet package = Package(\n    name: \"MyLlamaPackage\"\n)"
                    .into()
            )]
        );
    }

    #[test]
    fn comment_with_call_syntax_is_ignored() {
        // Reproduces the bug: `activate()` in a comment must not produce a Call.
        let src = "# with activate() chains.\nlet here = current_system()";
        let backends = make_backends(&["python"]);
        let nodes = Parser::new(src, &backends).parse().unwrap();
        // Only the let binding; the comment line is stripped.
        assert_eq!(nodes.len(), 1);
        assert!(matches!(&nodes[0], ONode::LetBinding { name, .. } if name == "here"));
    }

    #[test]
    fn ocore_i64_requires_static_literal_text_descriptor_at_parse_time() {
        let backends = make_backends(&["text", "python"]);
        for invalid in [
            "let y = ocore_i64()",
            "let y = ocore_i64($descriptor, $x)",
            "let y = ocore_i64(python^(1)_python, $x)",
            "let y = ocore_i64(text{lazy}^(desc)_text{lazy}, $x)",
            "let y = ocore_i64(text^($descriptor)_text, $x)",
        ] {
            let error = Parser::new(invalid, &backends).parse().unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("ocore_i64 requires a static literal text descriptor"),
                "unexpected error for `{invalid}`: {error:#}"
            );
        }
    }

    // ── The scans the parser remembers ───────────────────────────────────

    /// One unit repeated to about `bytes` bytes, inside a context.
    fn repeated(before: &str, unit: &str, after: &str, bytes: usize) -> String {
        format!(
            "{before}{}{after}",
            unit.repeat((bytes / unit.len()).max(1))
        )
    }

    /// Text before and after the repeated unit: the top level, bodies the
    /// parser sequences, bodies it only splices, and an unclosed body.
    const SCAN_CONTEXTS: [(&str, &str); 7] = [
        ("", ""),
        ("O^(", ")_O"),
        ("quote^(", ")_quote"),
        ("python^(", ")_python"),
        ("let x = O^(", ")_O"),
        ("O^(", ""),
        ("caf\u{e9} ", ""),
    ];

    /// Units that made a scan restart at every byte before the scans were
    /// remembered, their neighbours, and units that put many nodes on one
    /// line.
    const SCAN_UNITS: [&str; 30] = [
        "a",
        "_",
        "1a",
        "py",
        "python",
        "xpython",
        "O",
        "O{",
        "O{a",
        "O{a,",
        "O{a=b,",
        "O{ ",
        "py{",
        "python{x",
        "O[1",
        "O[1]{",
        "O[*]{",
        "python[2]{a",
        "$a",
        "$a$b",
        "$!a ",
        "\\O^(",
        "\\$",
        "f($a) ",
        "O^(1)_O ",
        "text^(\u{e9})_text ",
        "let a = text^(v)_text\n",
        "a\n",
        "\u{e9}",
        "\u{1F600} $a",
    ];

    /// The work counted on this thread while `run` runs.
    fn work_of<T>(run: impl FnOnce() -> T) -> u64 {
        let before = SCAN_WORK.with(|work| work.get());
        let _ = run();
        SCAN_WORK.with(|work| work.get()) - before
    }

    /// A test's tags, counting every name the parser hands them: a lookup,
    /// a canonical name or a question about quoted syntax reads the whole
    /// name, so asked at every byte of a long word it costs the square of
    /// the word. Matching a tag at the cursor is not counted: a set of
    /// names, which is what these tests and every caller use, compares a
    /// prefix no longer than its longest tag. The dialect interface's own
    /// default for that match reads the whole word, and no test here covers
    /// a dialect that keeps it. Every answer is the one the tags themselves
    /// give.
    struct CountedTags<'a>(&'a HashSet<String>);

    impl SyntaxDialect for CountedTags<'_> {
        fn is_registered_syntax_tag(&self, name: &str) -> bool {
            count_work(name.len());
            self.0.is_registered_syntax_tag(name)
        }

        fn match_registered_syntax_tag<'source>(
            &self,
            source: &'source str,
        ) -> Option<&'source str> {
            self.0.match_registered_syntax_tag(source)
        }

        fn canonical_syntax_name(&self, name: &str) -> String {
            count_work(name.len());
            self.0.canonical_syntax_name(name)
        }

        fn owns_quoted_syntax(&self, canonical_name: &str) -> bool {
            count_work(canonical_name.len());
            self.0.owns_quoted_syntax(canonical_name)
        }
    }

    /// The work counted for one parse of `source`.
    fn parse_work(source: &str, backends: &HashSet<String>, origins: bool) -> u64 {
        let tags = CountedTags(backends);
        work_of(|| {
            let mut parser = Parser::new(source, &tags);
            if origins {
                parser.parse_with_origins().map(|_| ()).ok()
            } else {
                parser.parse().map(|_| ()).ok()
            }
        })
    }

    #[test]
    fn parsing_work_grows_in_step_with_the_source() {
        // Counted work, not time: a time bound fails on a loaded machine and
        // passes on a fast one. The count is the turns of the main loop, the
        // bytes read by every scan that can return to a byte (the word at the
        // cursor, an attribute list and the rest of its line, a run of
        // digits, the count behind a column), the bytes of every name the
        // tags are asked about, and the bytes of every name copied through
        // `copied`. Loops that only move the cursor forward are not counted,
        // and neither is a copy made some other way. Before the scans were
        // remembered, a 64 KiB word cost about two thousand million units
        // here.
        const WORK_PER_BYTE: u64 = 160;
        let backends = make_backends(&["O", "quote", "python", "py", "text"]);
        for (before, after) in SCAN_CONTEXTS {
            for unit in SCAN_UNITS {
                for origins in [false, true] {
                    let small = repeated(before, unit, after, 4 * 1024);
                    let large = repeated(before, unit, after, 64 * 1024);
                    let small_work = parse_work(&small, &backends, origins);
                    let large_work = parse_work(&large, &backends, origins);
                    let described =
                        format!("{before:?} {unit:?} {after:?}, recording origins: {origins}");
                    assert!(
                        large_work <= WORK_PER_BYTE * large.len() as u64,
                        "{described}: {large_work} units for {} bytes",
                        large.len()
                    );
                    // Sixteen times the source may cost at most a quarter
                    // more for each byte than the small source did.
                    assert!(
                        large_work * small.len() as u64
                            <= small_work * large.len() as u64 * 5 / 4 + large.len() as u64,
                        "{described}: {small_work} units for {} bytes but {large_work} for {}",
                        small.len(),
                        large.len()
                    );
                }
            }
        }
    }

    #[test]
    fn escaping_work_grows_in_step_with_the_body() {
        // Through the escaper itself, so that its loop, the scans it keeps
        // and the shortcut for words longer than any tag are all in the
        // count. A unit with no word, digit or brace in it, such as `\\$`,
        // reaches none of the counted scans, and its growth cannot fail
        // here; the units that have them are what this test rests on.
        const WORK_PER_BYTE: u64 = 16;
        let backends = make_backends(&["O", "quote", "python", "py", "text"]);
        for (before, after) in SCAN_CONTEXTS {
            for unit in SCAN_UNITS {
                for closer in [")_html", ")_O{lazy}"] {
                    let small = repeated(before, unit, after, 4 * 1024);
                    let large = repeated(before, unit, after, 64 * 1024);
                    let small_work =
                        work_of(|| escape_typed_body_literal(&small, closer, &backends));
                    let large_work =
                        work_of(|| escape_typed_body_literal(&large, closer, &backends));
                    let described = format!("{before:?} {unit:?} {after:?} inside {closer}");
                    assert!(
                        large_work <= WORK_PER_BYTE * large.len() as u64,
                        "{described}: {large_work} units for {} bytes",
                        large.len()
                    );
                    assert!(
                        large_work * small.len() as u64
                            <= small_work * large.len() as u64 * 5 / 4 + large.len() as u64,
                        "{described}: {small_work} units for {} bytes but {large_work} for {}",
                        small.len(),
                        large.len()
                    );
                }
            }
        }
    }

    /// The processor time this thread has used, in nanoseconds.
    #[cfg(target_os = "linux")]
    fn thread_time_ns() -> u64 {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `now` is a timespec the call may fill.
        let status = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now) };
        assert_eq!(status, 0, "the thread's processor clock can be read");
        now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
    }

    /// Nanoseconds of this thread's processor time for one `run`, from as
    /// many runs as fill a millisecond.
    #[cfg(target_os = "linux")]
    fn time_of_one(run: &dyn Fn()) -> f64 {
        const FILL_NS: u64 = 1_000_000;
        let started = thread_time_ns();
        let mut runs = 0u32;
        loop {
            run();
            runs += 1;
            let spent = thread_time_ns() - started;
            if spent >= FILL_NS || runs == 1 << 16 {
                return spent as f64 / f64::from(runs);
            }
        }
    }

    /// How many times as long one `run` on `large` takes as one on `small`.
    /// Each time is the fastest of the readings taken so far, and the two
    /// are read in turn. One pair of readings is enough when it is well
    /// inside `bound`; a pair that is not is taken to be disturbed and is
    /// read again, up to twelve times.
    #[cfg(target_os = "linux")]
    fn times_as_long(run: &dyn Fn(&str), small: &str, large: &str, bound: f64) -> f64 {
        let mut small_time = f64::INFINITY;
        let mut large_time = f64::INFINITY;
        for _ in 0..12 {
            small_time = small_time.min(time_of_one(&|| run(small)));
            large_time = large_time.min(time_of_one(&|| run(large)));
            if large_time <= bound / 2.0 * small_time {
                break;
            }
        }
        assert!(small_time > 0.0, "the thread's processor clock advances");
        large_time / small_time
    }

    /// Shapes that the units in their contexts do not make: a call with many
    /// arguments, and an opener with a long attribute list.
    #[cfg(target_os = "linux")]
    const LONG_LISTS: [(&str, &str, &str); 6] = [
        ("f(", "$a, ", "$a)"),
        ("f(", "g($a), ", "$a)"),
        ("f(", "text^(v)_text, ", "$a)"),
        ("O^(f(", "$a, ", "$a))_O"),
        ("O{", "a,", "a}^(1"),
        ("O{", "a=b,", "a=b}^(1"),
    ];

    #[cfg(target_os = "linux")]
    #[test]
    fn time_to_parse_and_escape_grows_in_step_with_the_source() {
        // The counted tests above see only work that goes through the
        // counted helpers. This one sees all of it, coarsely. It is not a
        // time limit: it compares this thread's processor time on a shape of
        // 256 bytes with its time on the same shape at 8 KiB, read in turn,
        // so that a slow or busy machine moves both readings. For 32 times
        // the source, work in step with it costs about 32 times as much and
        // work that grows with its square about 1,024 times; the bound is
        // 192 times. A cost whose squared part is less than about five times
        // the rest at 8 KiB does not show: one more copy of a word at each
        // of its bytes, or a fast search of the rest of the source from each
        // byte. Nor does a cost that only a shape outside these would meet.
        // The test is built on Linux only, where its room was measured.
        const SMALL: usize = 256;
        const LARGE: usize = 8 * 1024;
        const BOUND: f64 = 6.0 * (LARGE / SMALL) as f64;
        let backends = make_backends(&["O", "quote", "python", "py", "text"]);
        let parse = |source: &str| {
            let mut parser = Parser::new(source, &backends);
            std::hint::black_box(parser.parse().is_ok());
        };
        let parse_with_origins = |source: &str| {
            let mut parser = Parser::new(source, &backends);
            std::hint::black_box(parser.parse_with_origins().is_ok());
        };
        // A closer with no attribute list and one with: the escaper treats
        // a `}` in the body differently for the two.
        let escape_plain = |source: &str| {
            std::hint::black_box(escape_typed_body_literal(source, ")_html", &backends));
        };
        let escape_with_attributes = |source: &str| {
            std::hint::black_box(escape_typed_body_literal(source, ")_O{lazy}", &backends));
        };
        let mut shapes = Vec::new();
        for (before, after) in SCAN_CONTEXTS {
            for unit in SCAN_UNITS {
                shapes.push((before, unit, after));
            }
        }
        shapes.extend(LONG_LISTS);
        let mut largest = (0.0f64, String::new());
        for (before, unit, after) in shapes {
            let small = repeated(before, unit, after, SMALL);
            let large = repeated(before, unit, after, LARGE);
            for (entry_point, times) in [
                ("parse", times_as_long(&parse, &small, &large, BOUND)),
                (
                    "parse_with_origins",
                    times_as_long(&parse_with_origins, &small, &large, BOUND),
                ),
                (
                    "escape_typed_body_literal before )_html",
                    times_as_long(&escape_plain, &small, &large, BOUND),
                ),
                (
                    "escape_typed_body_literal before )_O{lazy}",
                    times_as_long(&escape_with_attributes, &small, &large, BOUND),
                ),
            ] {
                let described = format!("{entry_point} of {before:?} {unit:?} {after:?}");
                assert!(
                    times <= BOUND,
                    "{described}: {} bytes take {times:.0} times as long as {}",
                    large.len(),
                    small.len()
                );
                if times > largest.0 {
                    largest = (times, described);
                }
            }
        }
        // Shown with `--nocapture`, for whoever wants to see the room left.
        println!("largest ratio of times: {:.1} ({})", largest.0, largest.1);
    }

    #[test]
    fn every_scan_lookup_and_copy_of_a_word_is_counted() {
        // The two tests above see nothing that is not counted. Each scan,
        // read afresh over a thousand bytes, adds at least a thousand; so
        // does looking a name up among the tags, and so does copying it.
        let backends = make_backends(&["O", "python"]);
        let word = "w".repeat(1000);

        let mut parser = Parser::new(&word, &backends);
        assert!(work_of(|| parser.identifier_end(0)) >= 1000);
        assert_eq!(work_of(|| parser.identifier_end(500)), 0, "remembered");
        assert!(work_of(|| copied(&word)) >= 1000);
        assert!(work_of(|| scan_while(word.as_bytes(), 0, |_| true)) >= 1000);

        let list = format!("O{{{word}");
        let mut parser = Parser::new(&list, &backends);
        assert!(work_of(|| parser.attribute_suffix_closes_as_opener(2)) >= 1000);
        assert_eq!(
            work_of(|| parser.attribute_suffix_closes_as_opener(600)),
            0,
            "remembered"
        );
        // The attribute list itself, read from its opener.
        parser.pos = 0;
        assert!(work_of(|| parser.try_parse_opener().map(|_| ()).ok()) >= 1000);
        // The digits of an environment, read from their opener. This scan
        // cannot be repeated from a later byte, since a digit starts no tag;
        // it is counted like the others so that the count has no exceptions.
        let digits = format!("O[{}", "7".repeat(1000));
        let mut parser = Parser::new(&digits, &backends);
        assert!(work_of(|| parser.try_parse_opener().map(|_| ()).ok()) >= 1000);

        // A call with a long name: read once, looked up once, copied once,
        // and no fourth time.
        let call = format!("{word}()");
        let work = parse_work(&call, &backends, false);
        assert!((3000..3100).contains(&work), "{work}");
        // The same word with no call after it: read once, and neither looked
        // up nor copied, at any of its thousand bytes.
        let work = parse_work(&word, &backends, false);
        assert!((1000..2100).contains(&work), "{work}");

        // A column far along a line counts no more than one sample's bytes.
        let line = format!("{}$v", "\u{e9}".repeat(600));
        let work_with_origins = parse_work(&line, &backends, true);
        let work_without = parse_work(&line, &backends, false);
        assert!(work_with_origins > work_without);
        assert!(work_with_origins - work_without <= 8 * COLUMN_SAMPLE_BYTES as u64);

        // The escaper's scans and its lookup.
        let mut scan = OpenerScan::new(&word, &backends);
        assert!(work_of(|| scan.registered_opener_len(0)) >= 1000);
        assert_eq!(work_of(|| scan.registered_opener_len(500)), 0, "remembered");
        assert!(work_of(|| scan.is_registered(&word)) >= 1000);
        let braces = format!("O{{{word}");
        let mut scan = OpenerScan::new(&braces, &backends);
        assert!(work_of(|| scan.registered_opener_len(0)) >= 1000);
        let digits = format!("O[{}", "7".repeat(1000));
        let mut scan = OpenerScan::new(&digits, &backends);
        assert!(work_of(|| scan.registered_opener_len(0)) >= 1000);
    }

    /// Sources in which the remembered scans are consulted many times, with
    /// every kind of stop the scans look for.
    fn scan_cases() -> Vec<String> {
        let mut cases = [
            "",
            "a",
            "abc def",
            "xpython^(1)_python",
            "python($a) pythonx py{a}^(1)_py{a}",
            "O{O{O{O{",
            "O{a{ O{b{ x",
            "O{a{ O{b{ }^(x",
            "O{a{b}^(x)_O",
            "O{a{\n}^(x)_O",
            "O{a{\r}^(x)_O O{b{ c}^(",
            "O{a b}^( O{}^( O{a=}^( O{,}^(",
            "O[1]{a} O[*]{b}^(1)_O[*]{b} O[]{c}^( O[1{d}^( O[12",
            "py{a}} py{{a}^( py{a}^ py{a}^(",
            "caf\u{e9} O{\u{e9}}^( \u{1F600}python{a}^(1)_python{a}",
            "a1_b2 _c 9d e9 f_",
            "O{a}^(O{b}^(O{c}^(1)_O{c})_O{b})_O{a}",
            "} } O{ } O{a } ^( O{a}\n^(",
            // A scan that found nothing, then a question from before it.
            "O{a}^( O{",
            "x}^(y",
            "O{a}^(x)_O{a} O{b O[1]{c}^(",
        ]
        .map(str::to_string)
        .to_vec();
        for unit in SCAN_UNITS {
            cases.push(repeated("", unit, "", 300));
            cases.push(repeated("O{x{ ", unit, " }^(", 300));
        }
        cases
    }

    /// Every position of `source` once, in an order that jumps about, so a
    /// remembered scan is consulted from before, inside and after its range.
    /// Each `shuffle` gives another such order.
    fn scattered_positions(source: &str, shuffle: u64) -> Vec<usize> {
        let count = source.len() + 1;
        let mut positions = (0..count).collect::<Vec<_>>();
        let mut state = (0x9E37_79B9_7F4A_7C15_u64 ^ count as u64)
            .wrapping_add(shuffle.wrapping_mul(0xD1B5_4A32_D192_ED03));
        for index in (1..count).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            positions.swap(index, (state >> 33) as usize % (index + 1));
        }
        positions
    }

    /// The scan as it was before it was remembered.
    fn identifier_end_by_reading(source: &str, start: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        if start >= bytes.len() || !is_ident_start(bytes[start]) {
            return None;
        }
        let mut end = start + 1;
        while end < bytes.len() && is_ident_continue(bytes[end]) {
            end += 1;
        }
        Some(end)
    }

    /// The scan as it was before it was remembered.
    fn attribute_suffix_closes_as_opener_by_reading(bytes: &[u8], start: usize) -> bool {
        for (offset, byte) in bytes[start..].iter().enumerate() {
            match byte {
                b'\n' | b'\r' => return false,
                b'}' => {
                    let close = start + offset;
                    return bytes.get(close + 1..close + 3) == Some(b"^(");
                }
                _ => {}
            }
        }
        false
    }

    /// The escaper's opener recogniser as it was before its scans were
    /// remembered.
    fn registered_opener_len_by_reading(
        source: &str,
        registered_backends: &HashSet<String>,
    ) -> Option<usize> {
        let bytes = source.as_bytes();
        if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
            return None;
        }
        let mut position = 1;
        while position < bytes.len()
            && (bytes[position].is_ascii_alphanumeric() || bytes[position] == b'_')
        {
            position += 1;
        }
        if !registered_backends.contains(&source[..position]) {
            return None;
        }

        if position < bytes.len() && bytes[position] == b'[' {
            let mut end = position + 1;
            if end < bytes.len() && bytes[end] == b'*' {
                end += 1;
            } else {
                let digits_start = end;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end == digits_start {
                    return None;
                }
            }
            if end < bytes.len() && bytes[end] == b']' {
                position = end + 1;
            }
        }

        if position < bytes.len() && bytes[position] == b'{' {
            let mut end = position + 1;
            while end < bytes.len() && bytes[end] != b'}' {
                end += 1;
            }
            if end > position + 1 && end < bytes.len() && bytes[end] == b'}' {
                position = end + 1;
            }
        }

        source[position..].starts_with("^(").then_some(position + 2)
    }

    /// Ask the three remembered scans at `position` and compare each answer
    /// with a fresh reading.
    fn assert_scans_answer_as_fresh(
        source: &str,
        backends: &HashSet<String>,
        parser: &mut Parser<'_>,
        scan: &mut OpenerScan<'_>,
        position: usize,
        asked_after: &str,
    ) {
        assert_eq!(
            parser.identifier_end(position),
            identifier_end_by_reading(source, position),
            "identifier at {position} of {source:?}, asked {asked_after}"
        );
        if position < source.len() {
            assert_eq!(
                parser.attribute_suffix_closes_as_opener(position),
                attribute_suffix_closes_as_opener_by_reading(source.as_bytes(), position),
                "attribute suffix at {position} of {source:?}, asked {asked_after}"
            );
        }
        if source.is_char_boundary(position) {
            assert_eq!(
                scan.registered_opener_len(position),
                registered_opener_len_by_reading(&source[position..], backends),
                "opener at {position} of {source:?}, asked {asked_after}"
            );
        }
    }

    #[test]
    fn remembered_scans_answer_as_a_fresh_reading_does() {
        let backends = make_backends(&["O", "quote", "python", "py", "text"]);
        for source in scan_cases() {
            // Every position in rising, falling and scattered order. Falling
            // order asks each position straight after the one above it, which
            // is where a remembered range used one byte too early shows. A
            // range wrongly widened by a later question shows only after
            // three questions in the right order, so several scattered
            // orders are asked, not one.
            let rising = (0..=source.len()).collect::<Vec<_>>();
            let falling = (0..=source.len()).rev().collect::<Vec<_>>();
            let mut orders = vec![
                ("in rising order".to_string(), rising),
                ("in falling order".to_string(), falling),
            ];
            for shuffle in 0..8 {
                orders.push((
                    format!("in scattered order {shuffle}"),
                    scattered_positions(&source, shuffle),
                ));
            }
            for (order, positions) in orders {
                let mut parser = Parser::new(&source, &backends);
                let mut scan = OpenerScan::new(&source, &backends);
                for position in positions {
                    assert_scans_answer_as_fresh(
                        &source,
                        &backends,
                        &mut parser,
                        &mut scan,
                        position,
                        &order,
                    );
                }
            }
            // On short sources, every position straight after every other,
            // each pair from nothing remembered: whatever one question
            // leaves behind, the next is answered as if read afresh.
            if source.len() <= 64 {
                for first in 0..=source.len() {
                    for second in 0..=source.len() {
                        let mut parser = Parser::new(&source, &backends);
                        let mut scan = OpenerScan::new(&source, &backends);
                        assert_scans_answer_as_fresh(
                            &source,
                            &backends,
                            &mut parser,
                            &mut scan,
                            first,
                            "first",
                        );
                        assert_scans_answer_as_fresh(
                            &source,
                            &backends,
                            &mut parser,
                            &mut scan,
                            second,
                            &format!("after {first}"),
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn escaped_text_is_the_same_with_remembered_scans() {
        let backends = make_backends(&["O", "quote", "python", "py", "text"]);
        for body in scan_cases() {
            for closer in [")_html", ")_python[1]", ")_O{lazy}"] {
                // The escaper as it was: every position read afresh.
                let bytes = body.as_bytes();
                let mut expected = String::new();
                let mut position = 0;
                while position < bytes.len() {
                    if exact_escaped_closer_len_at(&body, position, closer).is_some() {
                        expected.push('\\');
                        expected.push_str(closer);
                        position += closer.len();
                    } else if let Some(length) =
                        registered_opener_len_by_reading(&body[position..], &backends)
                    {
                        expected.push('\\');
                        expected.push_str(&body[position..position + length]);
                        position += length;
                    } else if bytes[position] == b'$'
                        && position + 1 < bytes.len()
                        && is_ident_start(bytes[position + 1])
                    {
                        expected.push_str("\\$");
                        position += 1;
                    } else {
                        let character = body[position..].chars().next().unwrap();
                        expected.push(character);
                        position += character.len_utf8();
                    }
                }
                assert_eq!(
                    escape_typed_body_literal(&body, closer, &backends),
                    expected,
                    "{body:?} inside {closer}"
                );
            }
        }
    }

    #[test]
    fn syntax_that_starts_inside_a_word_is_still_found() {
        // An opener or a call may start at any byte of a word, so a word
        // cannot be stepped over once its first byte has started nothing.
        // Each case is parsed as written and again after a word long enough
        // for its scan to be remembered and reused at every later byte.
        let backends = make_backends(&["O", "python", "py", "text"]);
        let text = |text: String| ONode::RawText(text);
        let python = || ONode::TypedExpr {
            lang: "python".into(),
            env_id: EPHEMERAL_ENV_ID,
            attr: None,
            body: vec![ONode::RawText("1".into())],
        };
        let call = |name: String| ONode::Call {
            fn_name: name,
            args: vec![ONode::VarRef("a".into())],
        };
        for word in [String::new(), "w".repeat(5000)] {
            let cases = [
                // The tag starts inside the word and the opener is found there.
                (
                    "xpython^(1)_python",
                    vec![text(format!("{word}x")), python()],
                ),
                (
                    "x_1python^(1)_python",
                    vec![text(format!("{word}x_1")), python()],
                ),
                // The word does not end where the tag does: no opener.
                (
                    "pythonx^(1)_pythonx",
                    vec![text(format!("{word}pythonx^(1)_pythonx"))],
                ),
                // A whole word before `(` is a call.
                ("xfoo($a)", vec![call(format!("{word}xfoo"))]),
                // A registered tag before `(` is not a call, but what is left
                // of it one byte later is. After another word the tag is no
                // longer a word of its own, and the whole word is the call.
                (
                    "python($a)",
                    if word.is_empty() {
                        vec![text("p".into()), call("ython".into())]
                    } else {
                        vec![call(format!("{word}python"))]
                    },
                ),
            ];
            for (source, expected) in cases {
                let parsed = Parser::new(&format!("{word}{source}"), &backends)
                    .parse()
                    .unwrap();
                assert!(
                    parsed == expected,
                    "{source:?} after a word of {} bytes parsed to {} nodes",
                    word.len(),
                    parsed.len()
                );
            }
        }
    }

    #[test]
    fn malformed_attribute_lists_keep_their_outcomes_when_they_repeat() {
        let backends = make_backends(&["O", "python"]);
        // Raw text: no `}` with `^(` after it closes the malformed lists on
        // their line. The second list reuses the scan the first one made.
        for source in [
            "O{O{O{O{",
            "O{a{ O{b{ x",
            "O{a{ O{b{ } x",
            "O{a{ O{b{ }^ (",
            "O{a{ O{b{\n}^(x)_O",
            "O{a{ O{b{\r}^(x)_O",
        ] {
            assert_eq!(
                Parser::new(source, &backends).parse().unwrap(),
                vec![ONode::RawText(source.into())],
                "{source:?}"
            );
        }
        // An error: the `}` that closes them on the same line has `^(` after it.
        for source in ["O{a{b}^(x)_O", "O{a{ O{b{ }^(x)_O", "x O{a b{}^("] {
            let error = Parser::new(source, &backends).parse().unwrap_err();
            assert_eq!(
                error.to_string(),
                "Invalid character in block attribute list at line 1",
                "{source:?}"
            );
        }
    }

    #[test]
    fn columns_count_characters_wherever_the_line_and_the_samples_fall() {
        let backends = make_backends(&["O", "python", "text"]);
        // Characters of one to four bytes, lines longer than the distance
        // between samples, and nodes that start and end on every residue of
        // that distance.
        let mut source = String::new();
        for line in 0..12 {
            for item in 0..40 {
                source.push_str(["a", "\u{e9}", "\u{4e2d}", "\u{1F600}"][(line + item) % 4]);
                source.push_str(&"-".repeat((line * 7 + item) % 5));
                source.push_str("$v");
                if item % 9 == 0 {
                    source.push_str(" text^(\u{e9}\u{1F600})_text ");
                }
            }
            source.push('\n');
        }
        for padding in 0..COLUMN_SAMPLE_BYTES {
            // Shift everything by one byte at a time, and end the source on
            // and off a sample.
            let shifted = format!("{}{source}", "p".repeat(padding));
            let document = Parser::new(&shifted, &backends)
                .parse_with_origins()
                .unwrap();
            assert!(document.plan_origins().len() > 500);
            let position = |byte: usize| {
                let line_start = shifted[..byte].rfind('\n').map_or(0, |index| index + 1);
                (
                    shifted[..byte].matches('\n').count() + 1,
                    shifted[line_start..byte].chars().count() + 1,
                )
            };
            for span in document.plan_origins() {
                assert_eq!(
                    (span.start_line, span.start_column),
                    position(span.start_byte),
                    "start of {span:?} with {padding} bytes of padding"
                );
                assert_eq!(
                    (span.end_line, span.end_column),
                    position(span.end_byte),
                    "end of {span:?} with {padding} bytes of padding"
                );
            }
        }
        // A source that ends exactly on a sample, with a node that ends there.
        let exact = format!("{}$v", "\u{e9}".repeat(COLUMN_SAMPLE_BYTES - 1));
        assert_eq!(exact.len() % COLUMN_SAMPLE_BYTES, 0);
        let document = Parser::new(&exact, &backends).parse_with_origins().unwrap();
        let last = document.plan_origins().last().unwrap();
        assert_eq!(last.end_byte, exact.len());
        assert_eq!(last.end_column, exact.chars().count() + 1);
    }
}
