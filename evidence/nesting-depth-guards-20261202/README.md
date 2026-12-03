# Nesting bounds for O source and hosted frames

Recorded 2026-12-02, against master at `652367f4`.

## What was reported

A review of commit `0196e2e9` reported three ways to abort a process with an
input inside its size limits:

1. `O --check` on a source of nested typed expressions overflows the stack
   (1,000 levels pass, 10,000 levels abort).
2. A hosted node parses a peer's source, up to 1 MiB, with the same parser.
3. A hosted frame, up to 2 MiB, is decoded with no depth limit.

## What was confirmed here

All three were reproduced before anything was changed. `measurements.json`
has the figures.

- The installed `O --check` aborted at 10,000 levels (80 KB) and passed at
  3,000.
- On a 2 MiB stack, which is what a hosted connection thread has, an
  unoptimised build of the node path aborted on a 24 KB source nested 3,000
  deep.
- A 100 KB frame of nested one-element arrays aborted the frame reader.

One more path of the same kind was found while fixing these: calls inside
calls, `a(a(a(...)))`, recurse in the parser without passing through typed
expressions. A 900 KB source of 300,000 nested calls aborted it.

## What changed

- **O source.** Typed expressions and calls may nest at most 128 levels
  (`MAX_SOURCE_NESTING_DEPTH`). One counter covers both recursive paths of the
  parser. A deeper source is refused with a parse error naming the line.
- **Hosted frames.** At most 64 levels (`MAX_HOSTED_FRAME_DEPTH`). The reader
  checks while decoding a peer's frame, before the decoded tree is lifted
  into a message. The writer applies the same bound.
- **Returned values.** At most 56 levels (`MAX_HOSTED_VALUE_DEPTH`), checked
  where the node sizes its result, before the value is lowered for encoding.
  A deeper result that reaches the check settles as a failed operation,
  `result-encoding-failed`. See the open items for values that do not reach
  it.
- **Unframeable responses.** The V1, V2 and mesh servers answer a response
  that cannot be framed with the error `response-unframeable`, and log it.
  They used to close the connection.
- **Durable store.** Records a node reads back from its own store keep the
  reader without a depth bound, so records written earlier still read.

## How the bounds were chosen

The parser, the decoder, the lift into a message and the lowering for
encoding each descend once per level. A bound is safe only if the stack at
that depth fits the smallest stack the path runs on, in the build that uses
most stack: a 2 MiB thread in an unoptimised build.

**Source.** Before the change, on that stack, the parser returned up to these
depths and overflowed beyond them:

| Shape | Deepest that returned |
|---|---|
| typed expressions | 432 levels |
| a `let` at every level | 286 levels |
| calls | 757 levels |
| node: admit, parse, evaluate, `let` shape | 284 levels |

128 levels use under half of that stack in the costliest shape measured. A
reviewer measured the changed code at the bound on the whole hosted path:
every shape completes on a 1 MiB stack, and the costliest fails at 768 KiB.

**Frames.** What a level costs depends on what it lifts into. A value is the
costliest thing a frame carries, at about 20 KiB of stack for each value
nested in another, in an unoptimised build. A list or a map spends two
levels for each value. A request value holds its source directly and spends
one, which makes it the costliest shape for each level.

The first two versions of this change bounded frames at 128 levels, a figure
taken from lists: a valid response decoded with 104 nested lists and
overflowed beyond. The third review showed that 128 was not safe for request
values, and it was confirmed here: 124 request values inside one another, the
deepest the writer then accepted in a response, needed 2.5 MiB to read. The
bound is now 64, where each shape was measured:

| Value in a V1 response | Deepest the writer accepts | Smallest stack that reads it | Smallest stack that sizes, hashes and writes it |
|---|---|---|---|
| request values | 60 | 1,152 KiB | 1,152 KiB |
| lists | 30 | 640 KiB | 640 KiB |
| string-keyed maps | 30 | 640 KiB | 640 KiB |
| maps with other keys | 20 | 512 KiB | 512 KiB |

So the costliest shape uses 56 percent of a 2 MiB stack, a factor of about
1.8. That is on a thread that does nothing else; what a real connection
thread has already used below this point was not measured. The fourth
reviewer measured the same figure for request values, also inside a V2
commit response, and tried every other variant, mixtures of request values
with other containers, maps whose keys are deep, and chains of complex
numbers: none needed more than 826 KiB.

A test builds, for each of the sixteen variants of the value type that can
hold a value, the deepest chain the writer accepts, and writes, reads and
validates it on a 2 MiB thread. The match that sorts the variants has no
wildcard arm, so a new variant must be placed; whether it is placed
correctly is checked by reading, and the fourth review found one that was
not. The test shows that each chain fits, not by how much. It tries one
variant in each chain, around a null, and in an optimised test build it
would pass at any bound.

Of the 93 tracked `.O` sources, 92 parse, and the deepest of those nests five
levels. The other is kept because it must not parse.

## The same inputs before and after

Unoptimised build, 2 MiB stack. `measurements.json` has every row.

| Input | Before | After |
|---|---|---|
| source, 100,000 typed expressions | process aborted | parse error |
| source, 60,000 levels with `let` | process aborted | parse error |
| source, 300,000 calls | process aborted | parse error |
| source at the bound, each shape | parsed | parsed |
| node, source nested 3,000 deep | process aborted | failed operation, `parse-failed` |
| node, source at the bound | succeeded | succeeded |
| frame, 100,000 nested arrays | process aborted | invalid frame |
| frame, nested to the 2 MiB limit | process aborted | invalid frame |
| response with a value of 30 lists | decoded | decoded |
| response with a value of 31 or 104 lists | decoded | refused where it is written |
| response with a value of 300 lists | process aborted | refused where it is written |

## What the bounds cost

A hosted operation can return a value nested at most 27 lists or string-keyed
maps deep, or 18 maps with other keys. Before the change there was no bound
short of the stack: in an optimised build a valid response decoded with 808
nested lists, 635 maps or 432 maps with other keys on a 2 MiB stack. Locally,
without a frame, a reviewer returned a Python list nested 200 deep from an
unoptimised build on the default 8 MiB main stack.

The bound is one constant. Raising it needs the lift to use less stack for
each level, or every thread that handles a value to have a sized stack.
Neither is done here.

A session outcome stored by a node before the bound existed, and nested past
it, can still be read from the store but not sent. By the code, a status
request that would carry it is answered with `response-unframeable`; no test
drives a server through that path.

A backend checkpoint carried in a migration request or response is subject
to the frame bound as well. By a reviewer's reading, the backends in this
repository produce flat checkpoints.

## What is still open

Found by the reviewers on the changed code. All of these were there before
the change. The first three abort or stall a hosted node through a program
or a source a peer supplies.

1. **A returned value a few hundred containers deep aborts the node.** The
   thread that reads backend frames decodes a value and lifts it into a
   message with no depth bound, on a 2 MiB stack. Measured through the hosted
   node path after the change, unoptimised: Python lists up to 27 deep are
   returned, 28 to 233 settle as failed operations, and 234 to 300 abort in
   that thread. Dicts settle up to 191 and abort from 192. From 350 lists
   Python refuses under its default recursion limit; a reviewer who raised
   the limit saw the same thread abort at 400 to 4,000 levels. Other value
   shapes were not measured on this path. Before the change, and in its
   first version, the result check itself overflowed at about 105 lists; a
   reviewer traced that with a debugger, and the check now measures depth
   before it lowers the value. Measured later with a real node, client,
   proxy and shim on x86-64 Linux; see `evidence/hosted-node-depth-20261202/`.
   None of the returned values tried (Python lists, dicts and six other
   shapes) aborted an optimised node. An unoptimised one aborts at exactly
   one depth for lists, 234, and one for string-keyed dicts, 191 (not from
   192), and one level deeper only the backend proxy dies.
2. **Recursive evaluation callbacks abort the node.** A Python block that
   calls `O.eval` on a source that calls it again overflowed a 2 MiB stack
   within 30 levels. Each re-entry parses afresh, so the source bound does
   not limit it. Reproduced by a reviewer only. Measured later with real
   processes, in the same directory: an unoptimised node aborts at 25
   levels, and an optimised one refuses at 32 by its default limit on open
   sessions for a backend, with no abort found within that limit.
3. **Parsing is quadratic on some inputs.** One long identifier, or a
   repeated `O{`, takes time proportional to the square of its length. A
   1 MiB source did not finish in 300 s for a reviewer, and no deadline
   applies while a node parses. The author reproduced the identifier case
   with the local command: 0.8 s for 10,000 bytes and 12 s for 40,000.
   Closed later; see `evidence/parser-linear-scans-20261202/`.
4. **Recording source positions is quadratic in line length.** A reviewer
   measured it on the local error path. The same function runs on closure
   sources in the fabric realizer, provider and coordinator, which a peer can
   reach; that was not measured. The quadratic count behind this was removed
   later, in the same change as item 3; the fabric paths were still not
   measured.
5. **A wide frame is costly.** A 2 MiB frame of two million small items took
   about a second and several hundred megabytes to decode. A reviewer
   measured this on a standalone copy of the decoder, not through the frame
   reader. The item limit passed to the decoder equals the byte limit and
   never binds.
6. **The O-core compiler's parser has the same defect.** `ocorec FILE --check`
   aborts on 100,000 nested parentheses or unary operators. No path from a
   peer reaches that parser; it reads local `.oc` files.
7. **Decoders left without a depth bound:** the backend wire (`wire.rs`,
   read in `process.rs` and `backend.rs`), the live-system runtime protocol
   and supervisor, stored mesh records, the durable evaluator checkpoint, and
   registry files. The backend wire carries what a peer's program produces,
   so on a hosted node it is not a local input; see item 1.
8. **The execution-fabric server** still closes the connection when its
   response cannot be written. Its codecs were already bounded at 64 levels.
9. **The Python and C17 editions' parsers were not examined.**

Smaller points the reviewers raised that were left as they are:

- A V2 client reports a deep result from a node on the older code, and a
  request it refused to encode itself, as an ambiguous failure.
- A client prints `response-unframeable` as a rejection. The error text says
  the request was handled and that its outcome is not reported.
- No test drives the four call sites that answer an unframeable response, or
  a durable-store read of a deep record. The test of the result check calls
  it directly, not through an operation, and the V2 runtime's use of the
  same check has no test of its own.
- The depth check before lowering assumes a message's `Serialize` opens an
  array or object at each step of its recursion. A type that recursed
  without opening one, or that serde buffers first, would use stack in
  proportion to its depth. No hosted message has that shape.
- One record in the placement protocol clones its entries before
  serializing them. Whether it can be deep, or reaches a hosted frame, was
  not established.

## Review

Four rounds, each by reviewers who were given the diff and test binaries and
not a conclusion. The first found that the change did not do all its
documentation said. The second traced one remaining abort to the change's own
result check. The third showed that the frame bound of 128 was not safe for
the costliest value shape. The fourth confirmed the bound of 64 and found a
variant misfiled in the new test. Its findings were minor and were applied
without a fifth round. `independent-review.json` has every finding and what
was done.

## Running the probes again

Apply `probes.patch` to `crates/ostadix-api/src/hosted_remote/node.rs` of the
changed code, build the library's test binary, and run `probe.py BINARY TEST
DEPTH STACK_BYTES [SHAPE]` from the directory `crates/ostadix-api`.
`measurements.json` describes the tests and shapes. The runs that start a
backend were made with `MALLOC_ARENA_MAX=1`, because the driver limits the
child's address space. The figures from before the change came from the same
probes applied to that code, without the write probe, the request shape and
the two Python shapes.

## What this does not establish

- That a hosted node cannot be aborted by a peer. It establishes that
  nesting in the source text, and nesting in a frame, no longer do it, for
  the shapes measured.
- Anything about optimised builds of the changed code beyond what follows
  from the unoptimised measurements. The changed code was measured in an
  unoptimised build only.
- That lifting a frame into a V2, mesh or fabric message is safe at 64
  levels. V1 responses were measured; the V2 commit response's position of a
  value is pinned by a test, and its lift was not measured.
- Behaviour on stacks smaller than 1 MiB, or on targets other than x86-64
  Linux.
- Anything about installed binaries. A binary built before this change keeps
  the defects until it is rebuilt.
