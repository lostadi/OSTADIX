"""Apply one named defect to the parser, to see which tests notice it."""
import sys
path, name = sys.argv[1], sys.argv[2]
s = open(path).read()
MUTANTS = {
    # the parser forgets the word it last read
    "identifier-scan-forgotten": (
        "        if let Some((from, end)) = self.identifier_run {\n            if from <= start && start < end {\n                return Some(end);",
        "        if let Some((from, end)) = self.identifier_run {\n            if false && from <= start && start < end {\n                return Some(end);"),
    # the remembered word is used one byte too far
    "identifier-scan-reused-past-its-end": (
        "        if let Some((from, end)) = self.identifier_run {\n            if from <= start && start < end {\n                return Some(end);",
        "        if let Some((from, end)) = self.identifier_run {\n            if from <= start && start <= end {\n                return Some(end);"),
    # the parser forgets the attribute scan it last made
    "attribute-scan-forgotten": (
        "            Some((from, stop)) if from <= start && start <= stop => stop,",
        "            Some((from, stop)) if false && from <= start && start <= stop => stop,"),
    # the remembered attribute scan is used before the place it started
    "attribute-scan-reused-before-its-start": (
        "            Some((from, stop)) if from <= start && start <= stop => stop,",
        "            Some((_, stop)) if start <= stop => stop,"),
    # columns are counted from the start of the source, not from a sample
    "column-samples-ignored": (
        "        let block = byte / COLUMN_SAMPLE_BYTES;\n        let counted_from = block * COLUMN_SAMPLE_BYTES;",
        "        let block = 0;\n        let counted_from = block * COLUMN_SAMPLE_BYTES;"),
    # a sample is taken one byte late
    "column-sample-off-by-one": (
        "            let start = block * COLUMN_SAMPLE_BYTES;\n            let end = (start + COLUMN_SAMPLE_BYTES).min(bytes.len());",
        "            let start = (block * COLUMN_SAMPLE_BYTES + 1).min(bytes.len());\n            let end = (start + COLUMN_SAMPLE_BYTES).min(bytes.len());"),
    # the escaper forgets the word it last read
    "escaper-identifier-scan-forgotten": (
        "            Some((from, end)) if from <= start && start < end => end,",
        "            Some((from, end)) if false && from <= start && start < end => end,"),
    # the escaper forgets where the next closing brace is
    "escaper-brace-scan-forgotten": (
        "            if scanned_from <= from && from <= found {\n                return found;",
        "            if false && scanned_from <= from && from <= found {\n                return found;"),
    # the escaper reuses a brace position from before the place it scanned
    "escaper-brace-scan-reused-before-its-start": (
        "            if scanned_from <= from && from <= found {\n                return found;",
        "            if from <= found {\n                return found;"),
    # the escaper stops looking a tag up when the word is as long as the longest tag
    "escaper-longest-tag-off-by-one": (
        "        if position - start > self.longest_tag",
        "        if position - start >= self.longest_tag"),
    # the remembered word is used before the place it was read from
    "identifier-scan-reused-before-its-start": (
        "        if let Some((from, end)) = self.identifier_run {\n            if from <= start && start < end {\n                return Some(end);",
        "        if let Some((_, end)) = self.identifier_run {\n            if start < end {\n                return Some(end);"),
    # the remembered attribute scan is used past the place it stopped
    "attribute-scan-reused-after-its-stop": (
        "            Some((from, stop)) if from <= start && start <= stop => stop,",
        "            Some((from, stop)) if from <= start => stop,"),
    # the escaper reuses a brace position past the brace
    "escaper-brace-scan-reused-after-its-stop": (
        "            if scanned_from <= from && from <= found {\n                return found;",
        "            if scanned_from <= from {\n                return found;"),
    # the escaper reuses a word from before the place it was read from
    "escaper-identifier-scan-reused-before-its-start": (
        "            Some((from, end)) if from <= start && start < end => end,",
        "            Some((_, end)) if start < end => end,"),
    # a call is looked for without the byte after its name being checked first
    "call-without-the-parenthesis-check": (
        "        if self.source.as_bytes().get(name_end) != Some(&b'(') {\n            return Ok(None);\n        }\n",
        ""),
    # a continuation byte is taken for a character
    "column-continuation-mask-wrong": (
        "    byte & 0xC0 == 0x80",
        "    byte & 0xC0 == 0xC0"),
    # a call is recognised without checking that its name is not a tag
    "call-name-not-checked-against-tags": (
        "        if self.syntax_dialect.is_registered_syntax_tag(name) {\n            return Ok(None);\n        }\n        let name = name.to_string();",
        "        let name = name.to_string();"),
}
old, new = MUTANTS[name]
assert s.count(old) == 1, (name, s.count(old))
open(path, "w").write(s.replace(old, new))
