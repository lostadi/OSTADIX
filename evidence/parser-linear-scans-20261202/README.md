# Parsing time that grows in step with the source

2 December 2026. Closes item 3 of the open list in
[`evidence/nesting-depth-guards-20261202`](../nesting-depth-guards-20261202/README.md),
and removes the quadratic count behind its item 4.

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
| The word at the cursor | `try_parse_call`, asked at every byte of a sequenced body | It read to the end of the word, copied it and looked it up among the tags before looking at the byte after it. |
| The rest of the line after a malformed attribute list | `attribute_suffix_closes_as_opener`, asked for each `tag{` | It read to the next `}` or line end each time. |
| The line up to a recorded position | `source_position`, asked twice for every node while origins are recorded | It counted characters from the start of the line. |
| The word, and the text up to the next `}` | `registered_opener_len`, asked at every byte by `escape_typed_body_literal` | The same two repetitions, in the escaper the linker and the fabric coordinator use. |

A word at the top level cost 17.8, 33.0 and 63.8 microseconds for each byte at
the three sizes in an unoptimised build: twice as much whenever the source
doubled. The costliest shape took 0.89 s to parse 8 KiB.

In a body that is only spliced, such as a Python block, a long word was
already read in linear time by the parser, though not by the escaper.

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
- Every scan that could be repeated from a later position reads through one
  helper, `scan_while`. In test builds it counts the bytes it reads; outside
  them the count is nothing.

A word cannot simply be stepped over once its first byte has started
nothing. An opener or a call may start at any byte of a word, and that is
live syntax: `xpython^(1)_python` is the text `x` followed by a Python
expression. The change keeps every question the parser asked and only stops
it rereading to answer.

## That what the parser returns did not change

The probe in `parse-probe.patch`, in this directory, prints, for one source,
everything the parser returns: the tree from `parse`, the tree and origin
spans from `parse_with_origins`, the error text and the cursor a failed parse
reports, and the escaper's output for three closers. It was built against the
parser before the change (commit `945bd290`) and after, unoptimised and
optimised, and run over the sources [`corpus.py`](corpus.py) writes:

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

The generated sources above are short, at most 2,522 bytes, and the longest of
them all is a tracked file of 128,950 bytes. The remembered scans are
consulted most on long sources, so every scaling shape was also compared at 32
KiB, between the optimised probes: 1,750 sources of 57 MB together, 1,176 that
parse and 574 that are refused, each with a result of its own. Differing: 0.

That is 577,096 sources by the author, compared again with the parser as it
stands after the review. A reviewer compared about 63 million more, of a
different kind, with the first version of the change; see Review.

## How the work grows now

Processor time of the measuring thread, the fastest of several runs, with up
to three probes running side by side. Other work on the machine lengthens
processor time, by a factor of two or more when it is busy and long runs more
than short ones, so a reading is an upper bound. The runs after the change
were taken with the load average between 2 and 7 on twelve threads, the
measurement's own probes included (`measurements.json` has it for each run);
the reviewers' runs were taken with it between 6 and 15.

| Build | Sizes | Shapes that completed | Highest cost for one byte | Slowest reading at the largest size |
| --- | --- | ---: | --- | --- |
| Before, unoptimised | 2, 4, 8 KiB | 1,750 | 108 µs, rising with size | 0.89 s to parse 8 KiB |
| After, unoptimised | 8, 32, 128 KiB | 1,750 | 2.3 µs | 0.30 s to parse 128 KiB; 0.30 s with origins |
| After, optimised | 64, 256, 1,024 KiB | 1,750 | 0.41 µs | 0.39 s to parse 1 MiB; 0.42 s with origins; 0.04 s to escape |

A shape is counted as growing when its cost for one byte rose at every step
and ended at least half as much again as it began. In the optimised run, with
3 runs of each, 77 of the 1,750 shapes did. Those 77 were measured again with
7 runs of each, and 48 still did. Those 48 were then measured at 1, 2, 4 and 8
MiB, where one grew by that rule: `O{` repeated in an unclosed `O` body, at
44.4, 52.6, 54.9 and 98.3 ns for one byte to parse. Measured alone, with 7
runs at each of 1, 2, 4, 8 and 16 MiB, it cost 87.2, 69.0, 46.1, 60.8 and
48.1: its readings differ by a factor of two from run to run and do not rise
with its size. Among the others the largest rise from 1 to 8 MiB was 13% (`$_`
in the `python-env` context, to parse: 53.5, 52.6, 59.2, 60.6 ns for one
byte). So no shape was found whose cost keeps rising with its size. Why some
rise between 64 KiB and 1 MiB was not measured; data that outgrows the
processor's caches is the likely reason, since the rise stops above 1 MiB.

The same shapes before and after, optimised, at 128 KiB (milliseconds):

| Shape | Parse before | after | With origins before | after | Escape before | after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| One word at the top level | 9,350 | 21.9 | 9,255 | 23.0 | 8,410 | 1.2 |
| `xpython` repeated in an `O` body | 9,377 | 23.3 | 9,280 | 24.4 | 8,406 | 1.2 |
| `O` repeated in a `quote` body | 9,231 | 22.0 | 9,322 | 23.4 | 8,372 | 1.1 |
| `O{` repeated | 2,867 | 8.4 | 2,839 | 9.0 | 1,766 | 2.5 |
| `O[1]{` repeated | 1,138 | 6.4 | 1,130 | 7.2 | 707 | 1.7 |
| `py{` repeated | 2,037 | 10.3 | 2,048 | 10.9 | 1,144 | 3.0 |
| One word in a Python body | 22.1 | 21.2 | 22.5 | 22.4 | 8,507 | 1.2 |
| `$a ` repeated on one line | 8.7 | 4.8 | 614 | 13.5 | 1.7 | 1.8 |
| `O^(1)_O ` repeated in a `text` body | 39.2 | 36.4 | 426 | 41.4 | 1.8 | 1.7 |

A word of 40,000 bytes parses in 7 ms where it took 0.89 s (unoptimised: 87 ms
where it took 11.6 s). At 1 MiB the optimised parser reads one word in 0.17 s,
and 0.18 s with origins. The parser before the change did not finish it in 300
seconds; sixty-four times its 128 KiB time of 9.4 s is about 10 minutes. It
did not finish 1 MiB of `O{` in 300 seconds either, which now takes 0.08 s.
For 1 MiB of `$a ` on one line it took 36.5 s to parse with origins, which now
takes 0.12 s.

## Two costs the reviewers found, both older than this change

Neither grows faster than the source, and neither is changed here.

- **Each typed expression looks its backend up in the catalog**, which builds
  a whole description of the backend and hashes it, to learn whether the
  backend owns quoted syntax. A source of seven-byte expressions is the
  costliest thing to parse, for each byte, that the reviewers found.
- **Recording origins shifts the list once for each enclosing level** when
  text stands before a `let` or a call at every level: `Vec::insert` moves
  everything the `let` recorded. The nesting bound of 128 caps it.

Nanoseconds for one byte at 1, 2, 4 and 8 MiB, optimised, after the change:

| Shape | Parse at 1 MiB | 2 | 4 | 8 | With origins at 1 MiB | 2 | 4 | 8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `$a` inside 127 nested `let`s, text before each | 44.9 | 44.7 | 45.2 | 47.7 | 478.2 | 476.3 | 493.4 | 472.5 |
| `$a` and a line end, the same nesting | 62.9 | 62.7 | 61.2 | 62.4 | 682.4 | 695.1 | 678.9 | 708.0 |
| `$!a `, the same nesting | 67.1 | 68.4 | 69.2 | 67.7 | 748.5 | 719.5 | 737.5 | 741.2 |
| `f($a) `, the same nesting | 97.8 | 96.4 | 92.6 | 92.9 | 518.9 | 547.9 | 529.6 | 524.3 |
| `c^()_c ` repeated in an `O` body | 419.6 | 401.3 | 395.5 | 403.7 | 454.3 | 435.4 | 429.0 | 436.4 |
| `c^()_c ` repeated at the top level | 395.0 | 399.9 | 408.9 | 394.3 | 430.2 | 436.7 | 446.3 | 429.7 |
| `O^()_O ` repeated in an `O` body | 315.0 | 308.5 | 300.8 | 322.9 | 343.5 | 340.5 | 342.4 | 348.3 |

On the second shape, whose lines are short, the parser before the change costs
620 ns for one byte with origins at 1 MiB and the parser after it 665.

## Tests

Eight tests in `parser.rs`:

- `parsing_work_grows_in_step_with_the_source` and
  `escaping_work_grows_in_step_with_the_body` count work, not time, through
  `Parser::parse`, `Parser::parse_with_origins` and
  `escape_typed_body_literal` themselves. A counter that exists only in test
  builds adds up the turns of the main loop, the bytes read by every scan
  that can return to a byte, the bytes of every name the tags are asked
  about, and the bytes of every name copied through the counted helper.
  Thirty units in seven contexts are read at 4 KiB and at 64 KiB. The larger
  source may cost at most a quarter more for each byte than the smaller, and
  no more than a fixed amount for each byte.
- `every_scan_lookup_and_copy_of_a_word_is_counted` checks the counter
  itself: each scan read afresh over a thousand bytes adds at least a
  thousand, a remembered one adds nothing, and a word with no call after it
  is neither looked up nor copied.
- `remembered_scans_answer_as_a_fresh_reading_does` asks the three remembered
  scans at every position of 81 sources, in rising, falling and scattered
  order, and on the short ones at every position straight after every other,
  and compares each answer with the scan as it was before it was remembered.
- `escaped_text_is_the_same_with_remembered_scans` compares the escaper with
  the escaper as it was.
- `syntax_that_starts_inside_a_word_is_still_found` and
  `malformed_attribute_lists_keep_their_outcomes_when_they_repeat` pin trees
  and errors.
- `columns_count_characters_wherever_the_line_and_the_samples_fall` checks
  every recorded line and column against a count from scratch, with the
  source shifted by each of 64 offsets.

The changed code had 28 defects planted in it one at a time
([`mutate.py`](mutate.py)), eleven of them taken from a reviewer or prompted
by one, and the 49 tests that the filter `parser::tests` matches were run
against each (the tests of `parser.rs` and four of the O-core parser):

| Planted defect | Tests that fail |
| --- | --- |
| The parser forgets the word it last read | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source` |
| The remembered word is used one byte past its end | none: the position one past a word never starts a word, so the change alters nothing |
| The remembered word is used before the place it was read from | `remembered_scans_answer_as_a_fresh_reading_does` |
| The parser forgets its last attribute scan | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source` |
| The attribute scan is used before the place it started | `remembered_scans_answer_as_a_fresh_reading_does` |
| The attribute scan is used one byte before the place it started | `remembered_scans_answer_as_a_fresh_reading_does` |
| The attribute scan is used past the place it stopped | `remembered_scans_answer_as_a_fresh_reading_does` |
| Columns are counted from the start of the source, not from a sample | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source` |
| A sample is taken one byte late | `columns_count_characters_wherever_the_line_and_the_samples_fall` |
| A continuation byte is taken for a character | `columns_count_characters_wherever_the_line_and_the_samples_fall` |
| The escaper forgets the word it last read | `escaping_work_grows_in_step_with_the_body`, `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The escaper uses a word from before the place it was read from | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper forgets where the next `}` is | `escaping_work_grows_in_step_with_the_body` |
| The escaper uses a `}` position from before the place it scanned | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper uses a `}` position past the `}` | `escaped_text_is_the_same_with_remembered_scans`, `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper uses "no `}`" for any position once it has found none | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper skips the lookup for a word as long as the longest tag | `escaped_text_is_the_same_with_remembered_scans`, `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper looks every word up, however long | `escaping_work_grows_in_step_with_the_body`, `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The escaper starts a new scan at every position, so nothing is remembered | `escaping_work_grows_in_step_with_the_body` |
| A call is recognised without checking its name against the tags | `every_scan_lookup_and_copy_of_a_word_is_counted`, `syntax_that_starts_inside_a_word_is_still_found` |
| A call is looked for without the byte after its name being checked first | 11 of the parser's tests |
| A call's name is looked up before the byte after it is checked | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source` |
| A call's name is copied, through the counted helper, before the byte after it is checked | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source` |
| A call's name is copied some other way before the byte after it is checked | none; see below |
| The scan helper stops counting | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The copy helper stops counting | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The escaper's lookup stops counting | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The attribute scan is forgotten and also rewritten outside the counting helper | `every_scan_lookup_and_copy_of_a_word_is_counted` |

Of the 28, 26 make a test fail. Of the other two, one cannot change what the
parser does, and one shows what the counted work does not cover: a copy of the
word made some other way than through the counted helper costs the square of
the word again, and nothing counts it. A scan that is forgotten and also
rewritten outside the counting helper is noticed only because one test asks
that scan directly how much it counted.

Some of the planted defects change only what a remembered scan answers when
it is asked out of order. The parser and the escaper may never ask in such an
order; the tests ask in every order so that the scans are right on their own
account.

## Checks run on the changed tree

Formatting; the workspace lints with warnings as errors; a build check with
Rust 1.93.1; the library's tests (1974 passed, none failed, 3 ignored); the
linker's 46 unit tests, its 20 project tests and its 5 round-trip property
tests; the parser's 2 property tests; the 8 command-line diagnostics tests;
the two-node fabric test; and the architecture, contract-surface,
language-source and HTML-export checks. All passed. An earlier full run of the
library's tests, on the first version of the change and with the machine
loaded, failed two time bounds in the evaluator's Bash session tests, which
this change does not touch; both passed when run again on their own.

## What this does not establish

- The shapes are a constructed family, and so are the reviewers'. A shape
  outside them could still cost more than its length; reading the code found
  none.
- The counted work covers the scans named above as they are written. Loops
  that only move the cursor forward are not counted. A new scan, lookup or
  copy that does not go through the counted helpers would not be noticed by
  those tests, as one of the planted defects shows.
- The timings are from one machine. The cost for one byte differed by a factor
  of two between runs of the same shape even with the machine lightly loaded,
  and by more with it busy.
- Only the trees, spans, errors and escaped text that the probe prints were
  compared. The 32 KiB shapes were compared in the optimised build only; the
  unoptimised old parser needs about a minute for each of the slow ones. On a
  source where the old parser is quadratic, nothing longer than 128 KiB was
  compared.
- The measurements use the one implementation of the parser's dialect
  interface that exists, the tag set. The interface's default tag matcher,
  which that implementation overrides, reads a whole word at each call; an
  implementation that kept the default would be quadratic on long words.
- The parser's cost for each byte is not small: in an optimised build up to
  0.41 µs among the 1,750 shapes, and up to 0.75 µs among the reviewers'
  shapes when origins are recorded. For a long word most of it is a comparison
  with every registered tag at each byte that could start one; for dense typed
  expressions it is the catalog lookup described above. Neither was changed.
- A source of many small nodes costs memory. `O --check` on 512 KiB of `$a `
  used 262 MB at its peak with the installed optimised build. That was not
  changed.
- A parser object parses once. `parse` does not return to the start of the
  source, before or after this change, and what a parser remembers is not
  cleared between calls.
- The fabric realizer, provider and coordinator, the linker and a hosted node
  were not driven end to end with a slow source.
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
every optimised figure and comparison was taken again. The unoptimised probes
were built in one checkout by putting the old parser file back, and were not
affected. Each reviewer was asked to confirm first that the two probes differ
in behaviour, and each did.

## Review

Round 1 used three independent reviewer sessions with opposite aims. Each was
given the probes, the change and the author's generators, and none was told
whether the change was correct. Their reports and the resolution of every
finding are in `independent-review.json`.

- **A source on which the parser before and after differ.** None found. The
  reviewer compared about 63 million sources on the optimised probes and
  about 6.4 million on the unoptimised ones: every sequence up to a fixed
  length over several small alphabets of the bytes the parser treats
  specially, columns across every sample boundary, nesting at the bound, and
  long mixtures of up to 1 MiB.
- **A source the changed parser still reads in more than linear time.** None
  found, among 182 further shapes measured at 64 KiB, 256 KiB and 1 MiB. The
  reviewer found the two older costs described above.
- **The tests and the written claims.** Of twenty defects the reviewer
  planted, ten passed every test, and five of those brought the square back:
  the counted work left out copying a word and looking it up, and one test
  measured the escaper's scan directly, not the escaper. The reviewer also
  found a headline figure that a second measurement had superseded, counts
  that the retained data could not reproduce, and sentences that claimed more
  than was measured.

In response the counting was moved into the one helper that every scan reads
through, the tests were rewritten to measure the real entry points and to ask
the remembered scans in every order, the reviewer's defects were added to the
planted set above, every reading of every run was retained, and the documents
were reworded. The probes of the changed parser were rebuilt from the
reworked source, and every comparison and timing of it above is from them.

A second round, on the rework, had not been made when this was written. Its
findings and their resolution are recorded here when it has.

## Running the measurements again

1. In a checkout of the commit to measure, `git apply parse-probe.patch`
   adds the probe as an example of the `ostadix-api` crate. Build it with and
   without `--release`:
   `cargo build --locked -p ostadix-api --example parse_probe`. Use a separate
   `CARGO_TARGET_DIR` for each commit.
2. `python3 corpus.py REPOSITORY OUT` writes the bundles;
   `parse_probe digest BUNDLE` prints one digest for each source. Compare the
   output of two builds line by line.
3. `python3 scaling.py PROBE WORK OUT.json --sizes ...` times every shape;
   with `--again EARLIER.json` only the shapes an earlier run counted as
   growing; with `--family review` the reviewers' shapes.
4. `python3 largest.py OLD_PROBE NEW_PROBE WORK OUT.json --bytes N SHAPE...`
   times chosen shapes with two builds.
5. `python3 mutate.py crates/ostadix-api/src/parser.rs NAME` plants one
   defect (`LIST` prints the names); run
   `cargo test -p ostadix-api --lib -- parser::tests` and restore the file.

`measurements.json` holds the figures above. The `timings-*.jsonl` files hold
the nanoseconds of every reading of every run, one line for each shape, from
which the counts of growing shapes can be recomputed.
