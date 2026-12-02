# Parsing time that grows in step with the source

2 December 2026. Closes items 3 and 4 of the open list in
[`evidence/nesting-depth-guards-20261202`](../nesting-depth-guards-20261202/README.md).

## What was reported

A reviewer of the nesting bounds found that the O parser took time
proportional to the square of the length of one long word, or of a run of
`O{` along a line: a 1 MiB source of either kind did not finish parsing in
300 seconds in an unoptimised build. A hosted node parses a peer's source of
up to 1 MiB with no deadline, so one such request held a thread for as long
as the parse took. The same reviewer measured that recording source positions
was quadratic in the length of a line.

## What was found

Every input shape in [`shapes.py`](shapes.py) (125 units, each repeated to a
target size inside 14 contexts, 1,750 shapes) was timed on the unchanged
parser at 2, 4 and 8 KiB. Work that is linear costs the same for each byte at
every size. Four scans did not:

| Scan | Where | Why it repeated |
| --- | --- | --- |
| The word at the cursor | `try_parse_call`, asked at every byte of a sequenced body | It read to the end of the word and copied it before looking at the byte after it. |
| The rest of the line after a malformed attribute list | `attribute_suffix_closes_as_opener`, asked for each `tag{` | It read to the next `}` or line end each time. |
| The line up to a recorded position | `source_position`, asked twice for every node while origins are recorded | It counted characters from the start of the line. |
| The word, and the text up to the next `}` | `registered_opener_len`, asked at every byte by `escape_typed_body_literal` | The same two repetitions, in the escaper the linker and the fabric coordinator use. |

A word at the top level cost 17.8, 33.0 and 63.8 microseconds for each byte at
the three sizes in an unoptimised build: twice as much whenever the source
doubled. The costliest shape took 0.89 s to parse 8 KiB.

Nothing else in the parser repeated. In a body that is only spliced, such as
a Python block, a long word was already read in linear time by the parser,
though not by the escaper.

## What changed

`crates/ostadix-api/src/parser.rs` only.

- The parser keeps the extent of the word it last read
  (`Parser::identifier_end`). Every position inside a word has the same end,
  so the word is read once. A call attempt now looks at the byte after the
  name first, and looks the name up and copies it only when that byte is `(`.
- The parser keeps the extent of its last attribute scan
  (`Parser::attribute_suffix_closes_as_opener`).
- While origins are recorded, the parser holds a count of UTF-8 continuation
  bytes before every 64th byte of the source. A column is the bytes since the
  line start less the continuation bytes among them, which costs at most 63
  bytes of counting wherever the position lies (`Parser::characters_before`).
- The escaper keeps the same two extents in `OpenerScan`, and skips the tag
  lookup for a word longer than the longest registered tag.

A word cannot simply be stepped over once its first byte has started
nothing. An opener or a call may start at any byte of a word, and that is
live syntax: `xpython^(1)_python` is the text `x` followed by a Python
expression. The change keeps every question the parser asked and only stops
it rereading to answer.

## That what the parser returns did not change

The probe in [`parse-probe.patch`](parse-probe.patch) prints, for one source,
everything the parser returns: the tree from `parse`, the tree and origin spans from
`parse_with_origins`, the error text and the cursor a failed parse reports,
and the escaper's output for three closers. It was built against the parser
before the change (commit `945bd290`) and after, unoptimised and optimised,
and run over the sources [`corpus.py`](corpus.py) writes:

| Bundle | Sources | Parse | Refused | Distinct results |
| --- | ---: | ---: | ---: | ---: |
| Every tracked `.O` file and fuzz corpus entry | 96 | 94 | 2 | 92 |
| Every scaling shape at 48, 600 and 2,500 bytes | 5,250 | 3,528 | 1,722 | 5,166 |
| Generated programs and single edits of them | 120,000 | 60,382 | 59,618 | 113,832 |
| Random sequences of the parser's tokens | 300,000 | 41,280 | 258,720 | 291,911 |
| Random tokens inside expressions that are always closed | 150,000 | 127,997 | 22,003 | 109,285 |
| Total | 575,346 | 233,281 | 342,065 | |

Sources whose result differed between the old and the new parser: 0, in each
of three comparisons (unoptimised with unoptimised, optimised with optimised,
unoptimised old with optimised new).

The generated sources above are short, at most 2,522 bytes, and the longest
of them is a tracked file of 128,950 bytes. The remembered scans are
consulted most on long sources, so every scaling shape was also compared at
32 KiB, between the optimised probes: 1,750 sources of 57 MB together, 1,176
that parse and 574 that are refused, each with a result of its own.
Differing: 0.

## How the work grows now

Processor time of the thread, the fastest of several runs. The machine was
running other work throughout, which lengthens processor time by up to about
a factor of three and more for long runs than short ones.

| Build | Sizes | Shapes that completed | Highest cost for one byte | Slowest shape at the largest size |
| --- | --- | ---: | --- | --- |
| Before, unoptimised | 2, 4, 8 KiB | 1,750 | 108 µs, rising with size | 0.89 s to parse 8 KiB |
| After, unoptimised | 8, 32, 128 KiB | 1,750 | 4.3 µs | 0.46 s to parse 128 KiB; 0.53 s with origins |
| After, optimised | 64, 256, 1,024 KiB | 1,750 | 0.89 µs | 0.94 s to parse 1 MiB; 0.91 s with origins; 0.07 s to escape |

In the optimised run, 130 shapes cost more for each byte at every step and
at least half as much again at 1 MiB as at 64 KiB. Measured again with more
runs, 13 still did. Those 13 were then measured at 1, 2, 4 and 8 MiB, where
none rose: `$a` repeated in a quoted body cost 48.9, 49.0, 50.0 and 49.8
nanoseconds for each byte. The rise below 1 MiB is the measurement and the
machine's memory, not the parser.

The same shapes before and after, optimised, at 128 KiB (milliseconds):

| Shape | Parse before | after | With origins before | after | Escape before | after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| One word at the top level | 9,465 | 22.6 | 9,140 | 23.7 | 8,227 | 1.2 |
| `xpython` repeated in an `O` body | 9,355 | 24.0 | 9,404 | 24.5 | 8,222 | 1.2 |
| `O` repeated in a `quote` body | 14,013 | 23.2 | 12,326 | 26.2 | 14,235 | 1.2 |
| `O{` repeated | 3,377 | 7.2 | 3,716 | 7.6 | 1,828 | 2.7 |
| `O[1]{` repeated | 1,281 | 4.5 | 1,267 | 5.2 | 790 | 1.7 |
| `py{` repeated | 1,962 | 15.8 | 1,973 | 16.6 | 1,185 | 2.9 |
| One word in a Python body | 20.9 | 20.6 | 21.1 | 21.0 | 8,627 | 1.1 |
| `$a ` repeated on one line | 8.7 | 4.6 | 619 | 13.5 | 1.8 | 2.0 |
| `O^(1)_O ` repeated in a `text` body | 42.0 | 41.4 | 439 | 46.8 | 1.8 | 1.9 |

At 1 MiB the optimised parser reads one word in 0.35 s, and 0.36 s with
origins. The parser before the change did not finish it in 300 seconds;
sixty-four times its 128 KiB time is about ten minutes. It did not finish
1 MiB of `O{` in 300 seconds either, which now takes 0.11 s. For 1 MiB of
`$a ` on one line it took 39.9 s to parse with origins, which now takes
0.13 s.

## Tests

Seven tests in `parser.rs`:

- `parsing_work_grows_in_step_with_the_source` and
  `escaping_work_grows_in_step_with_the_body` count work, not time. A counter
  that exists only in test builds adds up the turns of the main loop and the
  bytes read by the scans that can return to a byte: the word at the cursor,
  an attribute list and the rest of its line, and the count behind a column.
  Thirty units in seven contexts are parsed at 4 KiB and at 64 KiB, by both
  entry points. The larger source may cost at most a quarter more for each
  byte than the smaller, and at most 160 units for each byte.
- `remembered_scans_answer_as_a_fresh_reading_does` asks the three remembered
  scans at every position of 78 sources, in order and in a scattered order,
  and compares each answer with the scan as it was before it was remembered.
- `escaped_text_is_the_same_with_remembered_scans` compares the escaper with
  the escaper as it was.
- `syntax_that_starts_inside_a_word_is_still_found` and
  `malformed_attribute_lists_keep_their_outcomes_when_they_repeat` pin trees
  and errors.
- `columns_count_characters_wherever_the_line_and_the_samples_fall` checks
  every recorded line and column against a count from scratch, with the
  source shifted by each of 64 offsets.

Seventeen defects were planted in the changed code one at a time
([`mutate.py`](mutate.py)), and the parser's tests run against each:

| Planted defect | Tests that fail |
| --- | --- |
| The parser forgets the word it last read | `parsing_work_grows_in_step_with_the_source` |
| The remembered word is used one byte past its end | none: the position one past a word never starts a word, so the change alters nothing |
| The remembered word is used before the place it was read from | `remembered_scans_answer_as_a_fresh_reading_does` |
| The parser forgets its last attribute scan | `parsing_work_grows_in_step_with_the_source` |
| The attribute scan is used before the place it started | `remembered_scans_answer_as_a_fresh_reading_does` |
| The attribute scan is used past the place it stopped | `remembered_scans_answer_as_a_fresh_reading_does` |
| Columns are counted from the start of the source, not from a sample | `parsing_work_grows_in_step_with_the_source` |
| A sample is taken one byte late | `columns_count_characters_wherever_the_line_and_the_samples_fall` |
| A continuation byte is taken for a character | `columns_count_characters_wherever_the_line_and_the_samples_fall` |
| The escaper forgets the word it last read | `escaping_work_grows_in_step_with_the_body` |
| The escaper uses a word from before the place it was read from | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper forgets where the next `}` is | `escaping_work_grows_in_step_with_the_body` |
| The escaper uses a `}` position from before the place it scanned | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper uses a `}` position past the `}` | `escaped_text_is_the_same_with_remembered_scans`, `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper skips the lookup for a word as long as the longest tag | `escaped_text_is_the_same_with_remembered_scans`, `remembered_scans_answer_as_a_fresh_reading_does` |
| A call is recognised without checking its name against the tags | `syntax_that_starts_inside_a_word_is_still_found` |
| A call is looked for without the byte after its name being checked first | ten of the parser's tests |

Sixteen of the seventeen make a test fail. The remaining one cannot change
what the parser does.

## Checks run on the changed tree

Formatting; the workspace lints with warnings as errors; a build check with
Rust 1.93.1; the library's tests; the linker's 46 unit tests, its project
tests and its round-trip property tests; the parser's property tests; the
command-line diagnostics tests; the two-node fabric test; and the
architecture, contract-surface, language-source and HTML-export checks. All
passed, except that the library's full run on the loaded machine failed two
time bounds that pass on their own, as noted below.

## What this does not establish

- The shapes are a constructed family. A shape outside it could still cost
  more than its length; reading the code found none.
- The counted work covers the scans named above as they are written. Loops
  that only move the cursor forward are not counted, and a scan added later
  that does not add to the counter would not be noticed by those tests.
- The library's tests were run once in full on the loaded machine: 1,971
  passed and 2 failed, both of them time bounds in the evaluator's Bash
  session tests, which this change does not touch. Both passed when run
  again on their own.
- The timings are from one busy machine. The cost for one byte varied by a
  factor of two to three between runs of the same shape.
- Only the trees, spans, errors and escaped text that the probe prints were
  compared, on sources up to 128,950 bytes. The 32 KiB shapes were compared
  in the optimised build only; the unoptimised old parser needs about a
  minute for each of the slow ones.
- The parser's cost for each byte is not small: up to 0.9 microseconds in an
  optimised build, and 0.2 to 0.3 for a long word, most of it a comparison
  with every registered tag at each byte that could start one. That was not
  changed.
- A source of many small nodes costs memory. `O --check` on 512 KiB of `$a `
  used 262 MB at its peak with the installed optimised build. That was not
  changed.
- A parser object parses once. `parse` does not return to the start of the
  source, before or after this change.
- The parsers of the Python and C17 editions, and the O-core compiler's
  parser, were not examined.

## Noticed and left as it is

`python($a)` at the top level parses as the text `p` followed by the call
`ython($a)`: a registered tag before `(` is not a call, and the parser then
asks again one byte later. The change preserves this, and a test pins it so
that the remembered scans cannot alter it unnoticed. Whether it is wanted is
a separate question.

## A mistake in the measurements, and its correction

The optimised probe of the old parser was first built in the same build
directory as the new one, from a second checkout. Cargo treated the two
checkouts as one package, found nothing newer, and returned the binary it had
just built from the new parser. The two probes had the same SHA-256 and the
"before" timings matched the "after". The old probe was rebuilt in a build
directory of its own; the two then differed in hash and in behaviour, and
every optimised figure and comparison above was taken again. The unoptimised
probes were built in one checkout by putting the old parser file back, and
were not affected.

## Review

No independent review had been made when this was written. Its findings and
their resolution are recorded here when it has.

## Running the measurements again

1. In a checkout of the commit to measure, `git apply parse-probe.patch`
   adds the probe as an example of the `ostadix-api` crate. Build it with and
   without `--release`:
   `cargo build --locked -p ostadix-api --example parse_probe`. Use a separate
   `CARGO_TARGET_DIR` for each commit.
2. `python3 corpus.py REPOSITORY OUT` writes the bundles;
   `parse_probe digest BUNDLE` prints one digest for each source. Compare the
   output of two builds line by line.
3. `python3 scaling.py PROBE WORK OUT.json --sizes ...` times every shape, and
   with `--again EARLIER.json` only the shapes an earlier run reported.
4. `python3 largest.py OLD_PROBE NEW_PROBE WORK OUT.json --bytes N SHAPE...`
   times chosen shapes with two builds.
5. `python3 mutate.py crates/ostadix-api/src/parser.rs NAME` plants one
   defect; run `cargo test -p ostadix-api --lib -- parser::tests` and restore
   the file.

`measurements.json` holds the figures above. `shape-costs.jsonl` holds the
cost for one byte of every shape in the optimised run.
