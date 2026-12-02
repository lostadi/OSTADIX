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
ATTRIBUTE_ARM = "            Some((from, stop)) if from <= start && start <= stop => stop,"
ESCAPER_WORD_ARM = "            Some((from, end)) if from <= start && start < end => end,"
ESCAPER_BRACE = ("            if scanned_from <= from && from <= found {\n"
                 "                return found;")
PAREN_CHECK = ("        if self.source.as_bytes().get(name_end) != Some(&b'(') {\n"
               "            return Ok(None);\n"
               "        }\n")
ATTRIBUTE_SCAN = ("                let stop = scan_while(bytes, start, |byte| "
                  "!matches!(byte, b'\\n' | b'\\r' | b'}'));\n")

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
}

EXPECTED = {name: "noticed" for name in MUTANTS}
EXPECTED["identifier-scan-reused-past-its-end"] = "equivalent"
EXPECTED["call-name-copied-some-other-way-before-the-parenthesis-check"] = "not noticed"


def main():
    if sys.argv[1] == "LIST":
        for name in MUTANTS:
            print(name, EXPECTED[name].replace(" ", "-"))
        return
    path, name = sys.argv[1], sys.argv[2]
    source = open(path).read()
    old, new = MUTANTS[name]
    assert source.count(old) == 1, (name, source.count(old))
    open(path, "w").write(source.replace(old, new))


if __name__ == "__main__":
    main()
