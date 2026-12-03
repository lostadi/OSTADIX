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
parser at 2, 4 and 8 KiB. Some shapes build the same source: at 1 MiB the
1,750 are 1,722 different sources. Work that is linear costs the same for each
byte at every size. Four scans did not:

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
to three probes running side by side; only the fastest run of each is kept.
Other work on the machine lengthens processor time, by a factor of two or more
when it is busy and long runs more than short ones, so a reading is an upper
bound. `measurements.json` has the load average just before and just after
each run. For the runs after the change those lay between 1.5 and 6.5 on
twelve threads, the measurement's own probes included.

| Build | Sizes | Shapes that completed | Highest cost for one byte | Slowest reading at the largest size |
| --- | --- | ---: | --- | --- |
| Before, unoptimised | 2, 4, 8 KiB | 1,750 | 108 µs, rising with size | 0.89 s to parse 8 KiB |
| After, unoptimised | 8, 32, 128 KiB | 1,750 | 2.3 µs | 0.30 s to parse 128 KiB; 0.30 s with origins |
| After, optimised | 64, 256, 1,024 KiB | 1,750 | 0.41 µs | 0.39 s to parse 1 MiB; 0.42 s with origins; 0.04 s to escape |

A shape is counted as growing when its cost for one byte, the nanoseconds
divided by the source's own length, rose at every step and ended at least half
as much again as it began. In the optimised run, with 3 runs of each, 77 of
the 1,750 shapes did. Those 77 were measured again with 7 runs of each, and 48
still did. Those 48 were then measured at 1, 2, 4 and 8 MiB, where one grew by
that rule: `O{` repeated in an unclosed `O` body, at 44.4, 52.6, 54.9 and 98.3
ns for one byte to parse. Measured again with one probe running at a time,
together with 10 other shapes of that context, with 7 runs at each of 1, 2, 4,
8 and 16 MiB, it cost 87.2, 69.0, 46.1, 60.8 and 48.1: its readings differ by
a factor of two from run to run and do not rise with its size. Among the
others the largest rise from 1 to 8 MiB was 13% (`$_` in the `python-env`
context, to parse: 53.5, 52.6, 59.2, 60.6 ns for one byte).

A reviewer's 189 shapes ([`reviewer_shapes.py`](reviewer_shapes.py), 184
different sources at 1 MiB, 32 of them also among the 1,750) were timed the
same way with the parser as it stands, at 64 KiB, 256 KiB and 1 MiB. The
slowest reading at 1 MiB was 0.44 s to parse, 0.78 s with origins and 0.03 s
to escape, and the highest cost for one byte 0.74 µs. 23 counted as growing;
measured again with 7 runs of each, 21 still did; measured at 1, 2, 4 and 8
MiB, none of those did, and the largest rise among them from 1 to 8 MiB was
22% (`lines-crlf-dollar`, with origins: 170.7, 198.3, 206.4, 208.2 ns for one
byte).

So no shape was found that goes on growing by that rule. What was measured
above 1 MiB is 87 shapes: the 48 and the 21 that counted as growing below 1
MiB on both measurements, the seven of the two older costs below, and the 11
of the run with one probe at a time. One of them counted as growing from 1 to
8 MiB and did not when measured again. 28 of them cost more for each byte at
every step through some entry point, the one measured again aside by at most
22 per cent over the whole range. The shapes that did not count as growing
below 1 MiB were not measured above it, and a shape that grows more slowly
than the rule asks was not followed.

Below 1 MiB, 48 of the author's shapes and 21 of the reviewer's do cost more
for each byte at 1 MiB than at 256 KiB, up to about twice as much. They were
measured once more with glibc's allocator told to keep freed memory in the
process (`MALLOC_MMAP_THRESHOLD_=33554432 MALLOC_TRIM_THRESHOLD_=4294967295
MALLOC_TOP_PAD_=268435456`), so that a later run reuses memory an earlier run
has touched. 1 of the 48 and 8 of the 21 then still counted as growing, and
none of them in the cost of parsing. `$a` repeated costs 23.9, 24.4, 47.2,
48.1 ns to parse one byte at 64 KiB, 256 KiB, 1 MiB and 4 MiB with the
allocator's own settings, and 23.9, 24.7, 25.6, 44.5 with memory kept
(`memory-step.txt`). With memory kept the step is gone at 1 MiB and back at 4
MiB. glibc keeps allocations of 32 MiB or more out of the setting's reach,
which may be why it is back; the sizes of the allocations were not recorded.
So the step at 1 MiB is taken to be the cost of fresh memory from the
operating system, which the fastest of several runs leaves out only while the
allocator reuses what it has. That rests on three shapes measured this way one
at a time and on the counts above. A process that parses a source of that size
once pays that cost.

What is left is one shape of the author's, in escaping (`$a$b` in an unclosed
`O` body, 17.3, 17.8 and 28.3 ns for one byte), and the reviewer's shapes that
record origins inside 32 to 127 nested `let`s or calls: `$a` inside 127 `let`s
costs 221.8, 226.5, 444.8, 460.6 ns for one byte with origins at the four
sizes, and 216.7, 223.4, 435.0, 459.4 with memory kept. Why those step up
between 256 KiB and 1 MiB was not measured; the list of origins that is
shifted at each level outgrowing the processor's caches is the likely reason.
None of them rises from 1 to 8 MiB.

The same shapes before and after, optimised, at 128 KiB (milliseconds). The
figures before the change are one run each; those after it are the fastest of
five:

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
and 0.18 s with origins, where the parser before the change took 616 s, about
10 minutes, to parse it. It reads 1 MiB of `O{` in 0.08 s where the parser
before took 219 s. For 1 MiB of `$a ` on one line the parser before took 36.5
s to parse with origins, which now takes 0.12 s. Each figure before the change
is one run.

In every run made with the parser as it stands, of the author's 1,750 shapes
and the reviewer's 189, the slowest reading at 1 MiB is 0.44 s to parse, 0.79
s with origins and 0.04 s to escape.

## Two costs the reviewers found, both older than this change

Neither grows faster than the source, and neither is changed here.

- **Each typed expression looks its backend up in the catalog**, which builds
  a whole description of the backend and hashes it, to learn whether the
  backend owns quoted syntax. A source of seven-byte expressions is the
  costliest thing to parse, for each byte, that the reviewers found.
- **Recording origins shifts the list once for each enclosing level** when
  text stands before a `let` or a call at every level: `Vec::insert` moves
  everything the `let` recorded. The nesting bound of 128 caps it.

Seven shapes of these two kinds, five of them among the reviewer's 189 and two
more like them, were measured by the author with the parser as it stands.
Nanoseconds for one byte at 1, 2, 4 and 8 MiB, optimised:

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
620 ns for one byte with origins at 1 MiB (one run) and the parser after it
665 (the fastest of three): the shifting is as old as the origins themselves.
The reviewer's own readings of 182 of its shapes, taken on the first version
of the change, reached 0.65 s to parse 1 MiB and 0.92 s with origins; the
readings above are of the parser as it stands.

## Tests

Nine tests in `parser.rs`:

- `parsing_work_grows_in_step_with_the_source` and
  `escaping_work_grows_in_step_with_the_body` count work, not time, through
  `Parser::parse`, `Parser::parse_with_origins` and
  `escape_typed_body_literal` themselves. A counter that exists only in test
  builds adds up the turns of the main loop, the bytes read by every scan
  that can return to a byte, the bytes of every name the tags are asked
  about or handed, and the bytes of every name copied through the counted
  helper. Thirty units in seven contexts are read at 4 KiB and at 64 KiB. The
  larger source may cost at most a quarter more for each byte than the
  smaller, and no more than a fixed amount for each byte.
- `every_scan_lookup_and_copy_of_a_word_is_counted` checks the counter
  itself: each scan read afresh over a thousand bytes adds at least a
  thousand, the digits of an environment among them; a remembered one adds
  nothing; a call with a long name is read, looked up and copied once each
  and no fourth time; and a word with no call after it is neither looked up
  nor copied.
- `time_to_parse_and_escape_grows_in_step_with_the_source` sees all the
  work, coarsely, where those three see only what the counted helpers count.
  It compares the processor time of its own thread on a shape at 256 bytes
  and at 8 KiB, and fails when the larger takes more than 192 times as long.
  Work in step with the source takes about 32 times as long, and work that
  grows with its square about 1,024. It does so for the 210 shapes of the
  work tests and for six more that they do not make (calls with many
  arguments, openers with long attribute lists), through four entry points:
  `parse`, `parse_with_origins`, and the escaper before a closer with an
  attribute list and before one without. Each time is the fastest of the
  readings taken, the two sizes are read in turn, and a pair that is not
  well inside the bound is read again, up to twelve times. It is a ratio of
  two readings, not a time limit. The test is built on Linux only, where its
  room was measured.
- `remembered_scans_answer_as_a_fresh_reading_does` asks the three remembered
  scans at every position of 81 sources, in rising, falling and eight
  scattered orders, and on the short ones at every position straight after
  every other, and compares each answer with the scan as it was before it
  was remembered.
- `escaped_text_is_the_same_with_remembered_scans` compares the escaper with
  the escaper as it was.
- `syntax_that_starts_inside_a_word_is_still_found` and
  `malformed_attribute_lists_keep_their_outcomes_when_they_repeat` pin trees
  and errors.
- `columns_count_characters_wherever_the_line_and_the_samples_fall` checks
  every recorded line and column against a count from scratch, with the
  source shifted by each of 64 offsets.

The changed code had 69 defects planted in it one at a time
([`mutate.py`](mutate.py), which names where each comes from): the author's
first 17; the 20 that a reviewer planted in the first version of the change,
each written against the code as it stands and two of them in two forms; 12
that a second reviewer planted in the code as it stands; 15 of the sixteen
that a third planted there, the sixteenth being one of the first reviewer's;
and 3 prompted by the first review's finding that copies and lookups went
uncounted. The 50 tests that the filter `parser::tests` matches were run
against each (the tests of `parser.rs` and four of the O-core parser).
`planted-defects.txt` is the output:

| Planted defect | Tests that fail |
| --- | --- |
| The parser forgets the word it last read | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| The remembered word is used one byte past its end | none: the position one past a word never starts a word, so the change alters nothing |
| The remembered word is used before the place it was read from | `remembered_scans_answer_as_a_fresh_reading_does` |
| The parser forgets its last attribute scan | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| The attribute scan is used before the place it started | `remembered_scans_answer_as_a_fresh_reading_does` |
| The attribute scan is used one byte before the place it started | `remembered_scans_answer_as_a_fresh_reading_does` |
| The attribute scan is used past the place it stopped | `remembered_scans_answer_as_a_fresh_reading_does` |
| Columns are counted from the start of the source, not from a sample | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| A sample is taken one byte late | `columns_count_characters_wherever_the_line_and_the_samples_fall` |
| A continuation byte is taken for a character | `columns_count_characters_wherever_the_line_and_the_samples_fall` |
| The escaper forgets the word it last read | `escaping_work_grows_in_step_with_the_body`, `every_scan_lookup_and_copy_of_a_word_is_counted`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| The escaper uses a word from before the place it was read from | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper forgets where the next `}` is | `escaping_work_grows_in_step_with_the_body`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| The escaper uses a `}` position from before the place it scanned | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper uses a `}` position past the `}` | `escaped_text_is_the_same_with_remembered_scans`, `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper uses "no `}`" for any position once it has found none | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper skips the lookup for a word as long as the longest tag | `escaped_text_is_the_same_with_remembered_scans`, `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper looks every word up, however long | `escaping_work_grows_in_step_with_the_body`, `every_scan_lookup_and_copy_of_a_word_is_counted`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| The escaper starts a new scan at every position, so nothing is remembered | `escaping_work_grows_in_step_with_the_body`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| A call is recognised without checking its name against the tags | `every_scan_lookup_and_copy_of_a_word_is_counted`, `syntax_that_starts_inside_a_word_is_still_found` |
| A call is looked for without the byte after its name being checked first | 11 of the parser's tests |
| A call's name is looked up before the byte after it is checked | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| A call's name is copied, through the counted helper, before the byte after it is checked | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source` |
| A call's name is copied some other way before the byte after it is checked | none; see below |
| The scan helper stops counting | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The copy helper stops counting | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The escaper's lookup stops counting | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The attribute scan is forgotten and also rewritten outside the counting helper | `every_scan_lookup_and_copy_of_a_word_is_counted`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| The escaper takes the shortest tag for the longest | `escaped_text_is_the_same_with_remembered_scans`, `remembered_scans_answer_as_a_fresh_reading_does` |
| The attribute scan does not stop at a carriage return | `malformed_attribute_lists_keep_their_outcomes_when_they_repeat`, `remembered_scans_answer_as_a_fresh_reading_does` |
| The attribute suffix is checked for `^` only, not `^(` | `malformed_attribute_lists_keep_their_outcomes_when_they_repeat`, `remembered_scans_answer_as_a_fresh_reading_does` |
| A call moves the cursor before its name is checked against the tags | `syntax_that_starts_inside_a_word_is_still_found` |
| A sample is recorded after its own block is counted | 5 of the parser's tests |
| The line start is subtracted in bytes, not characters | 4 of the parser's tests |
| The escaper remembers a word only when it is short | `escaping_work_grows_in_step_with_the_body`, `every_scan_lookup_and_copy_of_a_word_is_counted`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| The attribute scan is remembered only when it stops at a `}` | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| A sample block is counted one byte short | `columns_count_characters_wherever_the_line_and_the_samples_fall` |
| The remembered word is consulted before the check that a word starts here | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper does not reuse a `}` position for the `}` itself | none: asked at the `}` itself, a fresh scan finds the same `}`, so the change alters nothing |
| The attribute scan is rewritten outside the counting helper, and still remembered | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The escaper's digit scan is rewritten outside the counting helper | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The escaper looks every word up, however long, and asks the tag set directly | `time_to_parse_and_escape_grows_in_step_with_the_source` † |
| Columns are read from the start of the source while the count beside the read stays as it was | `time_to_parse_and_escape_grows_in_step_with_the_source` † |
| A call's name is given a canonical form before the byte after it is checked | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source` |
| A new attribute scan is recorded as starting where an earlier one did | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper records a new `}` scan as starting where an earlier one did | `remembered_scans_answer_as_a_fresh_reading_does` |
| A newly read word is recorded as starting where an earlier one did | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper records a newly read word as starting where an earlier one did | `remembered_scans_answer_as_a_fresh_reading_does` |
| The parser's environment digits are read outside the counting helper | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The parser remembers a word only when it is at most 64 bytes | `every_scan_lookup_and_copy_of_a_word_is_counted`, `parsing_work_grows_in_step_with_the_source`, `time_to_parse_and_escape_grows_in_step_with_the_source` |
| The escaper uses a word that reached the end of the source for any earlier position | `remembered_scans_answer_as_a_fresh_reading_does` |
| The escaper looks a copy of every word up before the shortcut for long words | `time_to_parse_and_escape_grows_in_step_with_the_source` † |
| The scan helper leaves the byte that stops it out of its count | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| A call's name is copied a second time when the call is taken | `every_scan_lookup_and_copy_of_a_word_is_counted` |
| The main loop counts the line ends in the rest of the source at every turn | `time_to_parse_and_escape_grows_in_step_with_the_source` † |
| The main loop searches the rest of the source for one byte at every turn | none; see below |
| The main loop counts the line ends in the rest of the source, only when origins are not recorded | `time_to_parse_and_escape_grows_in_step_with_the_source` † |
| A call's name is hashed before the byte after it is checked | `time_to_parse_and_escape_grows_in_step_with_the_source` † |
| An opener searches the rest of the source for `^(` at every tag | `time_to_parse_and_escape_grows_in_step_with_the_source` |
| A `let` copies everything before it | none; see below |
| A `let` counts the line ends before it | none; see below |
| A column also counts the characters of its line | none; see below |
| A column also counts the continuation bytes of its line | `time_to_parse_and_escape_grows_in_step_with_the_source` † |
| A column also counts the characters from the start of the source | none; see below |
| The escaper searches for the next `}` at every position | none; see below |
| The escaper counts the `}` in the rest of the body at every position, only before a closer with no attribute list | `time_to_parse_and_escape_grows_in_step_with_the_source` † |
| The escaper copies the word at each of its bytes | none; see below |
| A call counts the commas since its start after every argument | `time_to_parse_and_escape_grows_in_step_with_the_source` |
| A `quote` body searches the rest of the source for its closer at every turn | `time_to_parse_and_escape_grows_in_step_with_the_source` |

† With each of these 8 defects planted, one of the two counted work tests,
which read 64 KiB sources, was stopped after ten minutes without having
finished; the time test had already failed. Those two tests count nothing that
these defects do. The planted-defect runs are the author's and were not
repeated by a reviewer.

Of the 69, 59 make a test fail. Seven of those change only what is counted,
not what the parser does or costs (a helper that stops counting; a scan that
cannot repeat, or that is still remembered, read outside the helper): that the
tests notice them shows that the counting is checked, not that work is
bounded. Two of the 69 cannot change what the parser does at all.

Eight pass every test, and each of them makes the parser or the escaper do
work that grows with the square of the source:

- a call's name is copied some other way before the byte after it is checked;
- the main loop searches the rest of the source for one byte at every turn;
- a `let` copies everything before it;
- a `let` counts the line ends before it;
- a column also counts the characters of its line;
- a column also counts the characters from the start of the source;
- the escaper searches for the next `}` at every position;
- the escaper copies the word at each of its bytes.

None of them goes through a counted helper, so the work tests cannot see
them, and at 8 KiB the squared part of each is less than about five times
the rest, so the time test does not either. A reviewer measured the largest
ratio that the form of the time test in commit `9dde44ea` sees with each
planted: between 44 and 110, where the unchanged parser gave it 34 to 56 and
the bound is 192. For the copy of a call's name, another reviewer measured
88 ms more to parse a 64 KiB word and 1.5 s more at 256 KiB in an unoptimised
build.

Eleven of the defects are noticed by the time test alone, and are steeply
quadratic:

- the escaper asking the tag set directly about every word, however long;
- columns read from the start of the source with the count beside the read
  left as it was;
- the escaper looking a copy of every word up;
- the main loop counting the line ends left at every turn;
- the same only when origins are not recorded;
- a call's name hashed before the byte after it is checked;
- an opener searching the rest of the source for `^(` at every tag;
- a column that also counts the continuation bytes of its line;
- the escaper counting the `}` left at every position before a closer with no
  attribute list;
- a call counting the commas since its start after every argument;
- a `quote` body searching the rest of the source for its closer at every
  turn.

The first three of these passed every test in the second round of review,
before that test existed. The main loop's count when origins are not
recorded, the escaper's count before a closer with no attribute list and the
call's count of its commas passed every test in the third, before the test
timed `parse`, the second closer and a call with many arguments.

The time test was run on its own to see how much room it has
(`time-test-ratios.txt`). The largest ratio it saw in a run was between 35 and
51 in 60 runs with one other process busy on one of the machine's twelve
threads; between 36 and 56 in 20 runs of the whole parser test set, whose
tests run side by side; and, with 24 busy loops and four memory loops running
on the machine's twelve threads, and a build and one other process beside them
for much of the time, between 35 and 48 in 20 runs. The bound is 192, and none
of those runs failed. A reviewer ran the form of the test that commit
`9dde44ea` has, which times two of the four entry points on the 210 shapes, 99
times under six conditions of its own, among them a memory loop on the sibling
of the test's processor and a thread clock rounded down to as much as 10 ms:
none failed, and the largest ratio was 58. (Its report says 129 runs; its
result files have 99.) In the project's continuous integration the test had
run twice when this was written, once in each form, and passed both times;
`raw-outputs.txt` has the runs and their lines.

A thread's processor clock leaves out the time the thread waits for a
processor. A virtual machine that charges stolen time to the thread does not,
so the test was also run with the wall clock in its place, in turn with those
runs. None of 60 runs failed, and the largest ratio in a run was between 95
and 171. An earlier form of the test, which read each pair at most five times
and stopped at the bound itself, failed 4 of 60 runs with the wall clock and
none of 60 with the thread clock, under the same loops with two builds beside
them for about ten minutes; that is why it reads up to twelve.

Some of the planted defects change only what a remembered scan answers when
it is asked out of order. The parser and the escaper may never ask in such an
order; the tests ask in every order so that the scans are right on their own
account.

## Checks run on the changed tree

Formatting; the workspace lints with warnings as errors; a build check with
Rust 1.93.1; the library's tests (1,975 passed, none failed, 3 ignored); the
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
- The counted tests see only work that goes through the counted helpers, and a
  count that stands beside a read does not move when the read does. Loops that
  only move the cursor forward are not counted. A new scan, lookup or copy
  made some other way is seen only by the time test, and only when its squared
  part is more than about five times the rest at 8 KiB, on a shape and through
  an entry point the test has: the planted defects above that pass every test
  are of that kind, and a defect that only some other shape would meet would
  pass as well. Moving each count inside its read, so that the read cannot be
  made without it (a column helper that itself iterates, a counted wrapper
  around the escaper's tag set in place of a counted method beside the set),
  was suggested by a reviewer and is open: it changes the code outside the
  tests.
- No planted defect exercises the two shapes of the time test that have a long
  attribute list; that they add anything to the other shapes was not shown.
- The time test was never run in an optimised build. A reviewer could not
  build the crate's optimised tests within 8 GB, and the project's continuous
  integration runs these tests unoptimised. How sensitive it is there is not
  known.
- The time test's room was measured on one machine, in unoptimised builds
  only, and the test is not built outside Linux. On a machine whose readings
  are disturbed more than that load disturbed them, it could fail without a
  defect: every one of twelve readings of the larger size would have to be
  several times too long beside the best reading of the smaller.
- The timings are from one machine. The cost for one byte differed by a factor
  of two between runs of the same shape even with the machine lightly loaded,
  and by more with it busy.
- That the planted defects which pass every test cost the square of the source
  was shown by a reviewer between 16 and 256 KiB, in an unoptimised build and
  single runs, for three of them; for the others by their largest ratio in the
  time test and by reading.
- Everything measured after the second round has been measured by the author
  only: the reviewer's shapes with the parser as it stands, the runs with
  memory kept, the parser before the change at 1 MiB, the planted-defect runs
  and the room of the time test as it stands. A reviewer recomputed the
  figures from the retained files and found them as written; no one took the
  measurements again.
- A source that is not valid UTF-8 was not compared as such (the probe reads
  it with replacement characters), and for a parse that fails only the error
  and the place it reports were compared, not the origins recorded before it.
- Only the trees, spans, errors and escaped text that the probe prints were
  compared. The 32 KiB shapes were compared in the optimised build only; the
  unoptimised old parser needs about a minute for each of the slow ones. On a
  source where the old parser is quadratic, the author compared nothing longer
  than 128 KiB except 1 MiB of one word and 1 MiB of `O{` repeated, in the
  optimised build, on each of which the two parsers return the same.
- The measurements use the one implementation of the parser's dialect
  interface that exists, the tag set. The interface's default tag matcher,
  which that implementation overrides, reads a whole word at each call; an
  implementation that kept the default would be quadratic on long words.
- The parser's cost for each byte is not small: in an optimised build up to
  0.41 µs among the author's 1,750 shapes, and up to 0.74 µs among the
  reviewer's 189, when origins are recorded. For a long word most of it is a
  comparison with every registered tag at each byte that could start one; for
  dense typed expressions it is the catalog lookup described above. Neither
  was changed.
- The work tests leave room. By a reviewer's measurement of the tests as they
  were in the second round, the largest count they saw against the parser's
  bound of 160 units for one byte was 57.5 when origins are recorded and 3.75
  when they are not, and 4.5 against 16 in the escaper. They use five tags
  where the registry has about 38, so the escaper's shortcut for words longer
  than the longest tag is exercised with a longest tag of six bytes. The
  dialect the tests parse through counts the names it is asked about or
  handed, not the prefix comparisons of the tag matcher. Removing the count of
  a name handed for its canonical form or for the question about quoted syntax
  would fail no test on the unchanged parser; only a planted defect exercises
  it.
- The escaper was compared and timed with three closers. A long closer
  supplied by a caller was not tried.
- A source of many small nodes costs memory, and fresh memory costs time, as
  measured above. `O --check` on 512 KiB of `$a ` used 262 MB at its peak with
  the installed optimised build, before the change; that command was not
  measured after it. The probe, which only parses, used 56.4 MiB at its peak
  on that source with the parser before the change and 56.7 MiB with the
  parser after it (`memory-peak.txt`).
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

## Statements in earlier commit messages that no longer stand

The commits of this change carry what was believed when each was made. These
statements in their messages were corrected later and should not be read on
their own:

- `5c4d1d27` and `93760ad9` say each word and attribute list is read "once". A
  word is still compared with every registered tag at each byte that could
  start one; what stopped is rereading it to its end.
- `5c4d1d27` says what the parser returns "is unchanged". What is shown is
  that no difference was found on the sources compared.
- `5c4d1d27` says 1 MiB of either kind "did not finish parsing in five
  minutes". For one word that holds: the optimised parser before the change
  took 616 s to parse it. For `O{` it does not: the parse took 219 s. The
  300-second limit of the run behind the statement covered parsing, parsing
  with origins and escaping together.
- `93760ad9` gives 0.94 s as the slowest shape's time. That was one reading
  with the machine busy, and it did not repeat.
- `b3045ce0` speaks of 577,096 sources on which the two parsers agree and of
  seventeen planted defects. Both were of the first version of the change. The
  sources were compared again with the parser as it stands, and the planted
  set is now 69.
- `9b860624` says that every reading of every run is retained, and that the
  planted defects, "now 28 with the reviewer's", are listed with the tests
  that notice 26 of them. What is retained is the fastest reading at each
  size; of the reviewer's twenty defects only those that had passed the first
  tests were in the set then; and the set is now 69, of which 59 are noticed.
  It speaks of 182 further shapes read in linear time without saying that they
  were measured with the first version of the change. The record of the first
  review in that commit also said that a second round had already reviewed the
  rework, which it had not.
- `9dde44ea` says the time test exists on Unix only. Since `4cea660d` it is
  built on Linux only.
- `08ffed2f` says that no shape's cost for each byte keeps rising from 1 to 8
  MiB. Only 87 shapes were measured above 1 MiB, and what none of them did is
  grow by the stated rule; see above. It says that the step in the cost of
  parsing goes away with memory kept: it does at 1 MiB and not at 4 MiB. It
  speaks of the three reviewers: seven reviewer sessions have looked at this
  change, three of which planted defects. It calls a machine quiet on which
  one other process was running. It says the optimised probes were built again
  from their commits: those of the parser after the change were, the probe of
  the parser before it was not. And it says that what it wrote had been read
  by the author only; a reviewer has read it since.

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

Two rounds of review by independent reviewer sessions with opposite aims,
and a third look at what the second round led to. Each reviewer was given
the probes, the change and the author's generators, and none was told whether
the change was correct. Their reports, their suggested fixes and the
resolution of every finding are in `independent-review.json`.

**Round 1**, on the first version of the change (commits `5c4d1d27` to
`b3045ce0`).

- **A source on which the parser before and after differ.** None found. The
  reviewer compared about 63 million sources on the optimised probes and
  about 6.4 million on the unoptimised ones: every sequence up to a fixed
  length over several small alphabets of the bytes the parser treats
  specially, columns across every sample boundary, nesting at the bound, and
  long mixtures of up to 1 MiB.
- **A source the changed parser still reads in more than linear time.** None
  found, among 182 shapes measured at 64 KiB, 256 KiB and 1 MiB. The reviewer
  found the two older costs described above.
- **The tests and the written claims.** Of twenty defects the reviewer
  planted, ten passed every test, and five of those brought the square back:
  the counted work left out copying a word and looking it up, and one test
  measured the escaper's scan directly, not the escaper. The reviewer also
  found a headline figure that a second measurement had superseded, counts
  that the retained data could not reproduce, and sentences that claimed more
  than was measured.

In response the counting was moved into the one helper that every scan reads
through, the tests were rewritten to measure the real entry points and to ask
the remembered scans in every order, the fastest reading of every shape in
every run was retained, and the documents were reworded. The probes of the
changed parser were rebuilt from the reworked source, and every comparison
and timing of it above is from them.

**Round 2**, on that rework (commit `9b860624`).

- **The code and its tests.** No differing source found. The reviewer
  compared 66,344,762 sources on the optimised probes and 7,199,002 on the
  unoptimised ones with the parser as it stands, and read every edit outside
  the tests as equivalent to the code it replaced. Of the defects it planted,
  five that do their work outside the counted helpers passed every test, and
  three of those are steeply quadratic. One of the three is the first
  reviewer's dropped shortcut with the lookup made on the tag set directly,
  as the first version of the code made it, where the README had listed that
  defect as noticed. The reviewer also found a bound loose enough to admit a
  second copy of a call's name, two assertions that could not fail, one of
  which tested only the test's own wrapper, and a scan with no check of its
  own.
- **The claims and the record.** The record of round 1 said that a second
  round had already reviewed the rework, and several of its resolutions
  described text the tree did not contain. The statement that the parser
  before the change did not finish 1 MiB of `O{` in five minutes was wrong
  for an optimised build. The reviewer's shapes were cited by figures taken
  on the first version, and ten of the first reviewer's defects had not been
  run against the rewritten tests.

In response, by tests, measurements and wording alone: the time test and the
further counts described under Tests were added; every defect of both
reviewers is in the planted set; the reviewer's 189 shapes were timed with
the parser as it stands; the parser before the change was run to the end on
the two 1 MiB sources; and the documents and the record were corrected. The
record is now assembled by a script that checks each sentence it quotes from
a document against the file. The code outside the tests is the code round 2
reviewed: `parser.rs` is equal up to its test module, and the probes built
again from each later commit have the same SHA-256 (`rebuilt-probes.txt`).

**A third look**, at what round 2 led to.

- **The tests** (commit `9dde44ea`). The code outside the test module is byte
  for byte what round 2 reviewed. The reviewer could not make the time test
  fail without a defect, in 99 runs under six conditions of its own. It
  planted sixteen defects that go through no counted helper. Five failed the
  time test. Three steep ones passed for want of an entry point, a closer and
  a shape that the test did not have. Eight passed because their squared
  part is small at 8 KiB, which is a wider gap than the README had stated;
  one of the eight is the first reviewer's copy of a call's name.
- **What is written** (commit `08ffed2f`). A reviewer recomputed the figures
  of this README and of the documents from the retained files and found them
  as written, but for a count of another reviewer's runs that the README had
  copied. It found statements broader than what was measured, among them
  that no shape goes on rising above 1 MiB and that the step in the cost of
  parsing is the cost of fresh memory; three resolutions in the record that
  did not describe the tree or the data; raw outputs kept only outside the
  tree; and limits missing from the list above.

In response to the first, the time test was widened (commit `4cea660d`): it
also times `parse`, the escaper before a second closer and six shapes with
long lists, it is built on Linux only, and its comment states its limit as
measured. The three steep defects fail it now, the eight are listed under
Tests as passing every test, and the room of the widened test was measured
again by the author. In response to the second, the statements were reworded,
the resolutions corrected, the raw outputs retained (`raw-outputs.txt`) and
the limits added; nothing in the code or its tests was changed.

The widened test has been run and read by the author only, and so has the
commit that answers the second reviewer, which is the one that adds this
paragraph.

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
   growing; with `--family reviewer` the reviewer's shapes, and with
   `--family review` the seven taken to 8 MiB.
4. `python3 largest.py OLD_PROBE NEW_PROBE WORK OUT.json --bytes N SHAPE...`
   times chosen shapes with two builds.
5. `python3 mutate.py crates/ostadix-api/src/parser.rs NAME` plants one
   defect (`LIST` prints the names); run
   `cargo test -p ostadix-api --lib -- parser::tests` and restore the file.

`measurements.json` holds the figures above. The `timings-*.jsonl` files
hold, one line for each shape of each run, the source's length and the
nanoseconds of the fastest run at each size, from which the counts of growing
shapes can be recomputed. The slower runs are not kept.
