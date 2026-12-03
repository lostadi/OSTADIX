"""Plant one named defect in the parser, to see which tests notice it.

usage: mutate.py crates/ostadix-api/src/parser.rs NAME   (or LIST to print the names)

Each defect is one small edit to the code outside the tests. EXPECTED says
what the parser's tests should make of it: "noticed", "equivalent" (it cannot
change what the parser does or what it costs), or "not noticed" (a known
limit of the tests, described in the README).
"""
import sys

REMEMBERED_WORD = ("        if let Some((from, end)) = self.identifier_run {\n"
                   "            if from <= start && start < end {\n"
                   "                return Some(end);")
START_CHECK = ("        let bytes = self.source.as_bytes();\n"
               "        if start >= bytes.len() || !is_ident_start(bytes[start]) {\n"
               "            return None;\n"
               "        }\n")
ATTRIBUTE_ARM = "            Some((from, stop)) if from <= start && start <= stop => stop,"
ESCAPER_WORD_ARM = "            Some((from, end)) if from <= start && start < end => end,"
ESCAPER_BRACE = ("            if scanned_from <= from && from <= found {\n"
                 "                return found;")
PAREN_CHECK = ("        if self.source.as_bytes().get(name_end) != Some(&b'(') {\n"
               "            return Ok(None);\n"
               "        }\n")
ATTRIBUTE_SCAN = ("                let stop = scan_while(bytes, start, |byte| "
                  "!matches!(byte, b'\\n' | b'\\r' | b'}'));\n")
BB = "std::hint::black_box"
MAIN_LOOP = "        while self.pos < self.source.len() {\n            count_work(1);\n"
LET_START = "        self.advance_bytes(3);\n        self.skip_horizontal_whitespace();\n"
LINE_START = "        let line_start = line_starts[line_index];\n"
ESCAPER_LOOP = ("    while position < bytes.len() {\n"
                "        if exact_escaped_closer_len_at(body, position, closer).is_some() {\n")
ESCAPER_LOOKUP = ("        if position - start > self.longest_tag "
                  "|| !self.is_registered(&self.source[start..position])\n")
PARSER_WORD_STORE = ("        let end = scan_while(bytes, start + 1, is_ident_continue);\n"
                     "        self.identifier_run = Some((start, end));\n"
                     "        Some(end)\n")
ESCAPER_WORD_STORE = ("                let end = scan_while(bytes, start + 1, is_ident_continue);\n"
                      "                self.identifier_run = Some((start, end));\n"
                      "                end\n")

MUTANTS = {
    # --- the word the parser last read -------------------------------------
    "identifier-scan-forgotten": (
        REMEMBERED_WORD, REMEMBERED_WORD.replace("if from <= start", "if false && from <= start")),
    "identifier-scan-reused-past-its-end": (
        REMEMBERED_WORD, REMEMBERED_WORD.replace("start < end", "start <= end")),
    "identifier-scan-reused-before-its-start": (
        REMEMBERED_WORD,
        REMEMBERED_WORD.replace("Some((from, end))", "Some((_, end))")
                       .replace("if from <= start && start < end", "if start < end")),
    # --- the attribute scan the parser last made ---------------------------
    "attribute-scan-forgotten": (
        ATTRIBUTE_ARM, ATTRIBUTE_ARM.replace("if from <= start", "if false && from <= start")),
    "attribute-scan-reused-before-its-start": (
        ATTRIBUTE_ARM, "            Some((_, stop)) if start <= stop => stop,"),
    "attribute-scan-reused-one-byte-before-its-start": (
        ATTRIBUTE_ARM, ATTRIBUTE_ARM.replace("from <= start &&", "from <= start + 1 &&")),
    "attribute-scan-reused-after-its-stop": (
        ATTRIBUTE_ARM, "            Some((from, stop)) if from <= start => stop,"),
    # --- columns ------------------------------------------------------------
    "column-samples-ignored": (
        "        let block = byte / COLUMN_SAMPLE_BYTES;\n        let counted_from = block * COLUMN_SAMPLE_BYTES;",
        "        let block = 0;\n        let counted_from = block * COLUMN_SAMPLE_BYTES;"),
    "column-sample-off-by-one": (
        "            let start = block * COLUMN_SAMPLE_BYTES;\n            let end = (start + COLUMN_SAMPLE_BYTES).min(bytes.len());",
        "            let start = (block * COLUMN_SAMPLE_BYTES + 1).min(bytes.len());\n            let end = (start + COLUMN_SAMPLE_BYTES).min(bytes.len());"),
    "column-continuation-mask-wrong": (
        "    byte & 0xC0 == 0x80", "    byte & 0xC0 == 0xC0"),
    # --- the escaper ----------------------------------------------------------
    "escaper-identifier-scan-forgotten": (
        ESCAPER_WORD_ARM, ESCAPER_WORD_ARM.replace("if from <= start", "if false && from <= start")),
    "escaper-identifier-scan-reused-before-its-start": (
        ESCAPER_WORD_ARM, "            Some((_, end)) if start < end => end,"),
    "escaper-brace-scan-forgotten": (
        ESCAPER_BRACE, ESCAPER_BRACE.replace("if scanned_from", "if false && scanned_from")),
    "escaper-brace-scan-reused-before-its-start": (
        ESCAPER_BRACE, ESCAPER_BRACE.replace("if scanned_from <= from && from <= found", "if from <= found")),
    "escaper-brace-scan-reused-after-its-stop": (
        ESCAPER_BRACE, ESCAPER_BRACE.replace("if scanned_from <= from && from <= found", "if scanned_from <= from")),
    "escaper-brace-scan-reused-anywhere-when-none-was-found": (
        ESCAPER_BRACE,
        ESCAPER_BRACE.replace("if scanned_from <= from && from <= found",
                              "if (scanned_from <= from && from <= found) || found == self.source.len()")),
    "escaper-longest-tag-off-by-one": (
        "        if position - start > self.longest_tag", "        if position - start >= self.longest_tag"),
    "escaper-longest-tag-shortcut-dropped": (
        "        if position - start > self.longest_tag || !self.is_registered(",
        "        if !self.is_registered("),
    "escaper-fresh-scan-at-every-position": (
        "    let mut openers = OpenerScan::new(body, registered_backends);\n\n    while position < bytes.len() {\n",
        "\n    while position < bytes.len() {\n        let mut openers = OpenerScan::new(body, registered_backends);\n"),
    # --- calls ----------------------------------------------------------------
    "call-name-not-checked-against-tags": (
        "        if self.syntax_dialect.is_registered_syntax_tag(name) {\n            return Ok(None);\n        }\n        let name = copied(name);",
        "        let name = copied(name);"),
    "call-without-the-parenthesis-check": (PAREN_CHECK, ""),
    "call-name-looked-up-before-the-parenthesis-check": (
        PAREN_CHECK,
        "        let looked_up = self\n            .syntax_dialect\n            .is_registered_syntax_tag(&self.source[original_pos..name_end]);\n"
        + PAREN_CHECK + "        std::hint::black_box(looked_up);\n"),
    "call-name-copied-before-the-parenthesis-check": (
        PAREN_CHECK,
        "        let early = copied(&self.source[original_pos..name_end]);\n        std::hint::black_box(&early);\n"
        + PAREN_CHECK),
    "call-name-copied-some-other-way-before-the-parenthesis-check": (
        PAREN_CHECK,
        "        let early = self.source[original_pos..name_end].to_string();\n        std::hint::black_box(&early);\n"
        + PAREN_CHECK),
    # --- the counting itself ------------------------------------------------------
    "scan-helper-does-not-count": (
        "    count_work(end - from + 1);\n    end\n", "    end\n"),
    "copy-helper-does-not-count": (
        "    count_work(text.len());\n    text.to_string()\n", "    text.to_string()\n"),
    "escaper-lookup-does-not-count": (
        "        count_work(word.len());\n        self.registered_backends.contains(word)\n",
        "        self.registered_backends.contains(word)\n"),
    "attribute-scan-forgotten-and-read-outside-the-helper": (
        ATTRIBUTE_ARM + "\n            _ => {\n" + ATTRIBUTE_SCAN,
        ATTRIBUTE_ARM.replace("if from <= start", "if false && from <= start") + "\n            _ => {\n"
        + "                let stop = bytes[start..]\n                    .iter()\n"
          "                    .position(|byte| matches!(byte, b'\\n' | b'\\r' | b'}'))\n"
          "                    .map_or(bytes.len(), |offset| start + offset);\n"),
    # --- a reviewer's defects that the first tests already noticed -----------------
    "escaper-longest-tag-is-the-shortest": (
        "                .map(String::len)\n                .max()",
        "                .map(String::len)\n                .min()"),
    "attribute-scan-ignores-a-carriage-return": (
        ATTRIBUTE_SCAN, ATTRIBUTE_SCAN.replace("b'\\n' | b'\\r' | b'}'", "b'\\n' | b'}'")),
    "attribute-suffix-checks-only-the-caret": (
        "        bytes.get(stop) == Some(&b'}') && bytes.get(stop + 1..stop + 3) == Some(b\"^(\")",
        "        bytes.get(stop) == Some(&b'}') && bytes.get(stop + 1..stop + 2) == Some(b\"^\")"),
    "call-cursor-moved-before-the-tag-check": (
        "        let name = &self.source[original_pos..name_end];\n        if self.syntax_dialect.is_registered_syntax_tag(name) {\n            return Ok(None);\n        }\n        let name = copied(name);\n        self.pos = name_end;\n",
        "        self.pos = name_end;\n        let name = &self.source[original_pos..name_end];\n        if self.syntax_dialect.is_registered_syntax_tag(name) {\n            return Ok(None);\n        }\n        let name = copied(name);\n"),
    "column-sample-pushed-after-its-block": (
        "            continuation_samples.push(continuation_bytes);\n            let start = block * COLUMN_SAMPLE_BYTES;\n            let end = (start + COLUMN_SAMPLE_BYTES).min(bytes.len());\n            continuation_bytes += bytes[start..end]\n                .iter()\n                .filter(|byte| is_utf8_continuation(**byte))\n                .count();\n",
        "            let start = block * COLUMN_SAMPLE_BYTES;\n            let end = (start + COLUMN_SAMPLE_BYTES).min(bytes.len());\n            continuation_bytes += bytes[start..end]\n                .iter()\n                .filter(|byte| is_utf8_continuation(**byte))\n                .count();\n            continuation_samples.push(continuation_bytes);\n"),
    "column-line-start-taken-in-bytes": (
        "        let column = self.characters_before(byte) - self.characters_before(line_start) + 1;",
        "        let column = self.characters_before(byte) - line_start + 1;"),
    "escaper-word-remembered-only-if-short": (
        "                let end = scan_while(bytes, start + 1, is_ident_continue);\n                self.identifier_run = Some((start, end));\n                end\n",
        "                let end = scan_while(bytes, start + 1, is_ident_continue);\n                if end - start <= self.longest_tag {\n                    self.identifier_run = Some((start, end));\n                }\n                end\n"),
    "attribute-scan-remembered-only-at-a-brace": (
        ATTRIBUTE_SCAN + "                self.attribute_stop = Some((start, stop));\n",
        ATTRIBUTE_SCAN + "                if bytes.get(stop) == Some(&b'}') {\n                    self.attribute_stop = Some((start, stop));\n                }\n"),
    "column-sample-block-one-byte-short": (
        "            let end = (start + COLUMN_SAMPLE_BYTES).min(bytes.len());\n            continuation_bytes",
        "            let end = (start + COLUMN_SAMPLE_BYTES - 1).min(bytes.len());\n            continuation_bytes"),
    "identifier-scan-consulted-before-the-start-check": (
        START_CHECK + REMEMBERED_WORD + "\n            }\n        }\n",
        "        let bytes = self.source.as_bytes();\n" + REMEMBERED_WORD + "\n            }\n        }\n"
        + START_CHECK.replace("        let bytes = self.source.as_bytes();\n", "")),
    "escaper-brace-scan-reused-only-before-the-brace": (
        ESCAPER_BRACE, ESCAPER_BRACE.replace("from <= found", "from < found")),
    # --- a reviewer's two scans left uncounted, as they can be written now ---------
    "attribute-scan-read-outside-the-helper": (
        ATTRIBUTE_SCAN,
        "                let stop = bytes[start..]\n                    .iter()\n"
        "                    .position(|byte| matches!(byte, b'\\n' | b'\\r' | b'}'))\n"
        "                    .map_or(bytes.len(), |offset| start + offset);\n"),
    "escaper-digit-scan-read-outside-the-helper": (
        "                end = scan_while(bytes, end, |byte| byte.is_ascii_digit());\n",
        "                while end < bytes.len() && bytes[end].is_ascii_digit() {\n"
        "                    end += 1;\n                }\n"),
    # --- a second reviewer's defects, planted in the code as it stands -------------
    "escaper-longest-tag-shortcut-dropped-with-a-direct-lookup": (
        ESCAPER_LOOKUP, "        if !self.registered_backends.contains(&self.source[start..position])\n"),
    "column-read-from-the-source-start-with-its-count-unchanged": (
        "        let continuation_bytes = samples[block]\n"
        "            + self.source.as_bytes()[counted_from..byte]\n",
        "        let continuation_bytes = samples[0]\n            + self.source.as_bytes()[0..byte]\n"),
    "call-name-canonicalised-before-the-parenthesis-check": (
        PAREN_CHECK,
        "        std::hint::black_box(\n            self.syntax_dialect\n"
        "                .canonical_syntax_name(&self.source[original_pos..name_end]),\n        );\n"
        + PAREN_CHECK),
    "attribute-scan-widened-to-an-earlier-start": (
        ATTRIBUTE_SCAN + "                self.attribute_stop = Some((start, stop));\n",
        ATTRIBUTE_SCAN + "                self.attribute_stop = Some((\n"
        "                    self.attribute_stop.map_or(start, |(from, _)| from.min(start)),\n"
        "                    stop,\n                ));\n"),
    "escaper-brace-scan-widened-to-an-earlier-start": (
        "        self.close_brace = Some((from, found));\n",
        "        self.close_brace = Some((\n"
        "            self.close_brace.map_or(from, |(scanned_from, _)| scanned_from.min(from)),\n"
        "            found,\n        ));\n"),
    "identifier-scan-widened-to-an-earlier-start": (
        PARSER_WORD_STORE,
        PARSER_WORD_STORE.replace(
            "self.identifier_run = Some((start, end));",
            "self.identifier_run = Some((\n"
            "            self.identifier_run.map_or(start, |(from, _)| from.min(start)),\n"
            "            end,\n        ));")),
    "escaper-identifier-scan-widened-to-an-earlier-start": (
        ESCAPER_WORD_STORE,
        ESCAPER_WORD_STORE.replace(
            "self.identifier_run = Some((start, end));",
            "self.identifier_run = Some((\n"
            "                    self.identifier_run.map_or(start, |(from, _)| from.min(start)),\n"
            "                    end,\n                ));")),
    "parser-digit-scan-read-outside-the-helper": (
        "                i = scan_while(bytes, i, |byte| byte.is_ascii_digit());\n",
        "                while i < bytes.len() && bytes[i].is_ascii_digit() {\n"
        "                    i += 1;\n                }\n"),
    "identifier-scan-remembered-only-if-short": (
        PARSER_WORD_STORE,
        "        let end = scan_while(bytes, start + 1, is_ident_continue);\n"
        "        if end - start <= 64 {\n            self.identifier_run = Some((start, end));\n        }\n"
        "        Some(end)\n"),
    "escaper-identifier-scan-reused-anywhere-once-it-reached-the-end": (
        ESCAPER_WORD_ARM + "\n",
        "            Some((from, end)) if start < end && (from <= start || end == bytes.len()) => end,\n"),
    "escaper-lookup-on-an-uncounted-copy-before-the-shortcut": (
        ESCAPER_LOOKUP,
        "        let looked_up = self\n            .registered_backends\n"
        "            .contains(&self.source[start..position].to_string());\n"
        "        if position - start > self.longest_tag || !looked_up\n"),
    "scan-helper-does-not-count-the-byte-that-stops-it": (
        "    count_work(end - from + 1);\n", "    count_work(end - from);\n"),
    "call-name-copied-twice": (
        "        let name = copied(name);\n        self.pos = name_end;\n",
        "        let name = copied(name);\n        std::hint::black_box(copied(&name));\n"
        "        self.pos = name_end;\n"),
    # --- a third reviewer's defects: work that goes through no counted helper ------
    "main-loop-counts-the-lines-left-at-every-turn": (
        MAIN_LOOP, MAIN_LOOP + "            " + BB + "(\n"
        "                self.source.as_bytes()[self.pos..]\n                    .iter()\n"
        "                    .filter(|b| **b == b'\\n')\n                    .count(),\n            );\n"),
    "main-loop-searches-the-source-left-at-every-turn": (
        MAIN_LOOP, MAIN_LOOP + "            " + BB + "(self.source[self.pos..].find('\\u{0}'));\n"),
    "main-loop-counts-the-lines-left-when-origins-are-off": (
        MAIN_LOOP, MAIN_LOOP + "            if self.plan_origins.is_none() {\n                " + BB + "(\n"
        "                    self.source.as_bytes()[self.pos..]\n                        .iter()\n"
        "                        .filter(|b| **b == b'\\n')\n                        .count(),\n"
        "                );\n            }\n"),
    "call-name-hashed-before-the-parenthesis-check": (
        PAREN_CHECK,
        "        {\n            use std::hash::{Hash, Hasher};\n"
        "            let mut hasher = std::collections::hash_map::DefaultHasher::new();\n"
        "            self.source[original_pos..name_end].hash(&mut hasher);\n"
        "            " + BB + "(hasher.finish());\n        }\n" + PAREN_CHECK),
    "opener-searches-for-its-caret-at-every-tag": (
        "        let mut i = start + lang.len();\n",
        "        let mut i = start + lang.len();\n        " + BB + "(source[i..].find(\"^(\"));\n"),
    "let-copies-everything-before-it": (
        LET_START, "        " + BB + "(self.source[..original_pos].to_string());\n" + LET_START),
    "let-counts-the-lines-before-it": (
        LET_START, "        " + BB + "(\n            self.source.as_bytes()[..original_pos]\n"
        "                .iter()\n                .filter(|b| **b == b'\\n')\n                .count(),\n"
        "        );\n" + LET_START),
    "column-also-counts-the-characters-of-its-line": (
        LINE_START, LINE_START + "        " + BB + "(self.source[line_start..byte].chars().count());\n"),
    "column-also-counts-the-bytes-of-its-line": (
        LINE_START, LINE_START + "        " + BB + "(\n            self.source.as_bytes()[line_start..byte]\n"
        "                .iter()\n                .filter(|b| is_utf8_continuation(**b))\n"
        "                .count(),\n        );\n"),
    "column-also-counts-the-characters-from-the-source-start": (
        "        let block = byte / COLUMN_SAMPLE_BYTES;\n",
        "        " + BB + "(self.source[..byte].chars().count());\n"
        "        let block = byte / COLUMN_SAMPLE_BYTES;\n"),
    "escaper-searches-for-a-brace-at-every-position": (
        ESCAPER_LOOP, ESCAPER_LOOP.replace(
            "    while position < bytes.len() {\n",
            "    while position < bytes.len() {\n        " + BB + "(body[position..].find('}'));\n")),
    "escaper-counts-the-braces-left-before-a-plain-closer": (
        ESCAPER_LOOP, ESCAPER_LOOP.replace(
            "    while position < bytes.len() {\n",
            "    while position < bytes.len() {\n        if !closer.contains('{') {\n            " + BB + "(\n"
            "                bytes[position..]\n                    .iter()\n"
            "                    .filter(|b| **b == b'}')\n                    .count(),\n            );\n"
            "        }\n")),
    "escaper-copies-the-word-at-every-byte": (
        "        // A word longer than every registered tag is not one. Saying so\n",
        "        " + BB + "(self.source[start..position].to_string());\n"
        "        // A word longer than every registered tag is not one. Saying so\n"),
    "call-counts-its-commas-after-every-argument": (
        "            args.push(arg);\n",
        "            args.push(arg);\n            " + BB + "(\n"
        "                self.source.as_bytes()[start..self.pos]\n                    .iter()\n"
        "                    .filter(|b| **b == b',')\n                    .count(),\n            );\n"),
    "quote-body-searches-for-its-closer-at-every-turn": (
        MAIN_LOOP, MAIN_LOOP + "            if expected_closer.is_some_and(|tag| tag.lang == \"quote\") {\n"
        "                " + BB + "(self.source[self.pos..].find(\")_quote\"));\n            }\n"),
}

# Where each defect comes from. A reviewer planted twenty defects, numbered
# R01 to R21 with no R16, in the first version of the change; each is here
# as it can be written against the code as it stands, and R01 and R03 in two
# forms each. A second reviewer planted twelve more, N01 to N11 and W1, in
# the code as it stands, and a third sixteen, D1 to D16, of which D4 is R01
# as written. Three were prompted by the first review's finding that copies
# and lookups were not counted. The rest are the author's first set.
REVIEWER = {
    "call-name-copied-some-other-way-before-the-parenthesis-check": "R01",
    "call-name-copied-before-the-parenthesis-check": "R01",
    "call-name-looked-up-before-the-parenthesis-check": "R02",
    "escaper-longest-tag-shortcut-dropped": "R03",
    "escaper-longest-tag-shortcut-dropped-with-a-direct-lookup": "R03",
    "escaper-longest-tag-is-the-shortest": "R04",
    "attribute-scan-ignores-a-carriage-return": "R05",
    "attribute-suffix-checks-only-the-caret": "R06",
    "call-cursor-moved-before-the-tag-check": "R07",
    "escaper-brace-scan-reused-only-before-the-brace": "R08",
    "column-sample-pushed-after-its-block": "R09",
    "attribute-scan-read-outside-the-helper": "R10",
    "attribute-scan-forgotten-and-read-outside-the-helper": "R11",
    "column-line-start-taken-in-bytes": "R12",
    "escaper-word-remembered-only-if-short": "R13",
    "attribute-scan-remembered-only-at-a-brace": "R14",
    "escaper-digit-scan-read-outside-the-helper": "R15",
    "column-sample-block-one-byte-short": "R17",
    "escaper-brace-scan-reused-anywhere-when-none-was-found": "R18",
    "identifier-scan-consulted-before-the-start-check": "R19",
    "attribute-scan-reused-one-byte-before-its-start": "R20",
    "escaper-fresh-scan-at-every-position": "R21",
}
SECOND_REVIEWER = {
    "column-read-from-the-source-start-with-its-count-unchanged": "N01",
    "call-name-canonicalised-before-the-parenthesis-check": "N02",
    "attribute-scan-widened-to-an-earlier-start": "N03",
    "escaper-brace-scan-widened-to-an-earlier-start": "N04",
    "identifier-scan-widened-to-an-earlier-start": "N05",
    "escaper-identifier-scan-widened-to-an-earlier-start": "N06",
    "parser-digit-scan-read-outside-the-helper": "N07",
    "identifier-scan-remembered-only-if-short": "N08",
    "escaper-identifier-scan-reused-anywhere-once-it-reached-the-end": "N09",
    "escaper-lookup-on-an-uncounted-copy-before-the-shortcut": "N10",
    "scan-helper-does-not-count-the-byte-that-stops-it": "N11",
    "call-name-copied-twice": "W1",
}
THIRD_REVIEWER = {
    "main-loop-counts-the-lines-left-at-every-turn": "D1",
    "main-loop-searches-the-source-left-at-every-turn": "D2",
    "main-loop-counts-the-lines-left-when-origins-are-off": "D3",
    "call-name-copied-some-other-way-before-the-parenthesis-check": "D4",
    "call-name-hashed-before-the-parenthesis-check": "D5",
    "opener-searches-for-its-caret-at-every-tag": "D6",
    "let-copies-everything-before-it": "D7",
    "let-counts-the-lines-before-it": "D8",
    "column-also-counts-the-characters-of-its-line": "D9",
    "column-also-counts-the-characters-from-the-source-start": "D10",
    "escaper-searches-for-a-brace-at-every-position": "D11",
    "escaper-counts-the-braces-left-before-a-plain-closer": "D12",
    "escaper-copies-the-word-at-every-byte": "D13",
    "call-counts-its-commas-after-every-argument": "D14",
    "quote-body-searches-for-its-closer-at-every-turn": "D15",
    "column-also-counts-the-bytes-of-its-line": "D16",
}
# Defects that change only what is counted, not what the parser does or costs.
COUNT_ONLY = {"scan-helper-does-not-count", "copy-helper-does-not-count", "escaper-lookup-does-not-count",
              "scan-helper-does-not-count-the-byte-that-stops-it", "attribute-scan-read-outside-the-helper",
              "escaper-digit-scan-read-outside-the-helper", "parser-digit-scan-read-outside-the-helper"}
PROMPTED_BY_THE_REVIEW = {"scan-helper-does-not-count", "copy-helper-does-not-count",
                          "escaper-lookup-does-not-count"}
ORIGIN = {name: (f"reviewer {REVIEWER[name]}" if name in REVIEWER
                 else f"second reviewer {SECOND_REVIEWER[name]}" if name in SECOND_REVIEWER
                 else f"third reviewer {THIRD_REVIEWER[name]}" if name in THIRD_REVIEWER
                 else "prompted by the review" if name in PROMPTED_BY_THE_REVIEW else "author")
          for name in MUTANTS}
assert set(THIRD_REVIEWER) <= set(MUTANTS) and COUNT_ONLY <= set(MUTANTS)
assert sorted(THIRD_REVIEWER.values(), key=lambda d: int(d[1:])) == [f"D{n}" for n in range(1, 17)]
# The third reviewer's D4 is the first reviewer's R01 as written: one row.
assert len(set(THIRD_REVIEWER) & set(REVIEWER)) == 1
assert set(REVIEWER) <= set(MUTANTS) and PROMPTED_BY_THE_REVIEW <= set(MUTANTS)
assert set(SECOND_REVIEWER) <= set(MUTANTS) and len(set(SECOND_REVIEWER.values())) == 12
assert not set(REVIEWER) & set(SECOND_REVIEWER)
assert sorted(set(REVIEWER.values())) == [f"R{n:02}" for n in range(1, 22) if n != 16]
assert sum(1 for origin in ORIGIN.values() if origin == "author") == 17

EXPECTED = {name: "noticed" for name in MUTANTS}
EXPECTED["escaper-brace-scan-reused-only-before-the-brace"] = "equivalent"
EXPECTED["identifier-scan-reused-past-its-end"] = "equivalent"
for unnoticed in ("call-name-copied-some-other-way-before-the-parenthesis-check",
                  "main-loop-searches-the-source-left-at-every-turn", "let-copies-everything-before-it",
                  "let-counts-the-lines-before-it", "column-also-counts-the-characters-of-its-line",
                  "column-also-counts-the-characters-from-the-source-start",
                  "escaper-searches-for-a-brace-at-every-position", "escaper-copies-the-word-at-every-byte"):
    EXPECTED[unnoticed] = "not noticed"


def main():
    if sys.argv[1] == "LIST":
        for name in MUTANTS:
            print(name, EXPECTED[name].replace(" ", "-"), ORIGIN[name].replace(" ", "-"))
        return
    path, name = sys.argv[1], sys.argv[2]
    source = open(path).read()
    old, new = MUTANTS[name]
    assert source.count(old) == 1, (name, source.count(old))
    open(path, "w").write(source.replace(old, new))


if __name__ == "__main__":
    main()
