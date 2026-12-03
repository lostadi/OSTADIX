# A deep returned value and recursive `O.eval`, against a real hosted node

2 December 2026. Measures items 1 and 2 of the open list in
[`evidence/nesting-depth-guards-20261202`](../nesting-depth-guards-20261202/README.md)
with real processes, and corrects what the documents said about them. Nothing
in the code is changed.

## Why

The nesting bounds stop a peer's source or frame from overflowing a stack. The
record of that change said that a program a node runs could still abort the
node, by returning a value a few hundred containers deep or by calling
`O.eval` recursively. Those statements were measured inside a test process,
in an unoptimised build, with Python lists and dicts only. This measures the
same two things with the processes a hosted node really consists of, in both
builds.

## What was measured

Built from commit `945bd290`, the commit that added the bounds, on x86-64
Linux: `o-node` serving TLS, `octl` as the client, the backend proxy
(`O --o-backend python`) as a child of the node, and the Python shim as the
proxy's child. The evaluator runs inside the node process. Two builds: the
unoptimised `dev` profile and the optimised `release` profile. After every
probe a new client ran a small operation, to see whether the same node
process still served.

Two sessions did the work. One took the measurements. A second ran each of
its claims again with the same binaries, checked by hash, and then tried to
refute them with other value shapes, other paths through the node and other
settings. Their reports are in [`measurements.json`](measurements.json), as
they wrote them apart from machine paths; `probe-summary.txt` is the first
session's summary of its probes. The raw record of each probe is not
retained.

The programs raised Python's own recursion limit, which otherwise refuses a
value a few hundred levels deep before any of this happens. The shim ran
under Python 3.14.4. Every node ran with a 4 GiB limit on its address space
and with core dumps off; in the first session it also ran inside a control
group limited to 4 GiB of memory and 2,000 tasks, with `MALLOC_ARENA_MAX=2`.
`octl` was given an I/O timeout of 600 or 900 seconds in place of its default
of 60: with the default, the client gave up at 20 and at 25 levels of
recursion in the unoptimised build while the node went on evaluating.

## A returned value nested N deep

Python lists, and dicts with one string key, returned from one Python block
through `octl node run`:

| Build | Value | Returned | Fails cleanly | The node dies | Only the backend proxy dies |
| --- | --- | --- | --- | --- | --- |
| unoptimised | lists | 1 to 27 | 28 to 233 | 234 | 235 to 4,000 |
| unoptimised | dicts | 1 to 27 | 28 to 190 | 191 | 192 to 4,000 |
| optimised | lists | 1 to 27 | 28 to 785 | at no depth | 786 to 4,000 |
| optimised | dicts | 1 to 27 | 28 to 682 | at no depth | 683 to 4,000 |

- A range gives the outcome at every depth probed in it. Every depth was
  probed from 28 to just past the depth at which the node dies (unoptimised)
  or at which the proxy first dies (optimised); above that, chosen depths up
  to 4,000.
- "Fails cleanly" is the result bound doing its work: the operation fails
  with `result-encoding-failed` and the node serves the next request.
- Where only the proxy dies, the proxy's own reader thread
  (`ostadix-proxy-reader`) overflows its stack. The operation fails with
  `evaluation-failed`, and the same node process serves the next request. 140
  such deaths in a row on one optimised node left it serving, and a recursion
  that needs all 32 of a backend's sessions then succeeded, so none had
  leaked. 40 in a row on one unoptimised node left it serving; the recursion
  tried after them needs 25 sessions, so up to seven leaked ones would not
  have shown.
- Where the node dies, the thread inside the node that reads that backend's
  frames (`ostadix-backend-reader-<proxy pid>`) overflows first. The node
  exits on `SIGABRT`, and the client sees the connection close with no
  receipt. In the unoptimised build this happens at exactly one depth for
  lists and one for string-keyed dicts, with every depth from 28 probed: one
  level shallower the result bound refuses the value, and one level deeper
  the proxy's reader overflows first.
- In the optimised build no depth was found at which the node dies.

The second session tried six other shapes, at depths found by bisection and
then sampled around them, not at every depth. Unoptimised, five of them had
one depth at which the node dies, with a clean failure just below and a
proxy death just above: 231 for tuples and for frozensets, 210 for lists and
dicts alternating, 233 in total for a deep list inside three wrapping
levels, and 234 for sixteen deep chains side by side. Dicts with integer keys
had none: 122 fails cleanly and 123 kills only the proxy. Optimised, none of
these shapes killed the node; the proxy first dies at 776 (tuples,
frozensets), 533 (integer-keyed dicts), 731 (alternating) and 786 (wrapped,
side by side).

Through the session path (V2) the depths sampled gave the same outcomes.
After a proxy death the operation is left `ambiguous`, the session needs
recovery and refuses further work, and the same node serves a V1 run and a
newly opened second session.

A node that dies takes with it the operations in flight on its other
connections: a client running a small unrelated operation at the same moment
got the same closed connection and no receipt. A proxy death does not affect
other operations.

## A deep value passed into a second block

Found by the second session. In the unoptimised build, a list 100 deep that
one Python block returns and a second Python block then refers to kills the
node: six times of six at 100 across that session's runs, and none of four
at 99. The thread that overflows
is the first unnamed thread the node creates after the connection, which is
taken to be the connection's own thread; that was not shown. Which step
recurses was not identified. A second block that does not refer to the value,
or a Bash block that does (it receives text), is harmless at 100 and at 233.

In the optimised build the same program was tried from 400 to 785 levels. It
succeeds up to 494, and from 495 fails with `evaluation-failed`, a Python
error in the shim's decoder; the node survives. A second block that wraps a
400-deep value it was passed until the result is 786 deep kills the proxy,
as a value returned at that depth does.

Only lists passed into a Python block were tried on this path.

## Recursive `O.eval`

A Python block that calls `O.eval` on a source that calls it again, K levels
deep, which holds K + 1 Python sessions open at once:

| Build | Setting | Returns | Then |
| --- | --- | --- | --- |
| unoptimised | default | up to 24 | from 25 the node dies |
| optimised | default | up to 31 | from 32, up to 2,000 tried, fails cleanly: `session.capacity-exhausted` |
| optimised | 128 open sessions allowed for a backend | up to 88 | from 89 the node dies |

In the optimised build with its default settings it is the limit of 32 open
sessions for one backend that stops the recursion, not the stack. With that
limit raised on the node (`O_BACKEND_MAX_OPEN_SESSIONS_PER_BACKEND=128`), the
node dies at 89 levels in the same way the unoptimised node does at 25: an
unnamed thread of the node overflows and the node exits on `SIGABRT`. The
second session found no backend other than Python that offers `O.eval`, so
it could not get round the limit by alternating backends.

Under the default settings the optimised node also returned correctly at 1,
8, 16 and 31 levels with each level's source wrapped in 120 nested `O` blocks,
and with a list 780 deep passed up through every level; one run of each.

Through the session path, `octl` refuses a fragment that contains `O.eval`
before sending it, and the node refuses at run time one that hides the call.

## What this corrects

- `docs/HOSTED_PLACEMENT_V6.md`, `docs/CLAIMS.md`, the changelog and the
  earlier evidence said that a returned value a few hundred containers deep
  aborts the node. For an optimised build no such value was found: the proxy
  dies and the node keeps serving. For an unoptimised build the node dies at
  one depth for each shape, not at every depth past a threshold.
- The earlier evidence said dicts settle up to 191 and abort from 192. With
  real processes, 190 settles, 191 kills the node and 192 kills only the
  proxy.
- They said recursive `O.eval` aborts the node. An unoptimised node dies at 25
  levels. An optimised node with its default settings refuses at 32 and keeps
  serving, and dies only with the session limit raised.
- They did not mention the second-block path, nor that a node's death ends
  the other operations it was running.

## Noticed and left as it is

In the unoptimised build, a JavaScript block that prints a JSON array nested
127 deep fails cleanly with `result-encoding-failed`. At 129, 240 and 1,000
deep the value comes back as text, with status `succeeded`; the second
session's reading is that the JSON parser in that backend turns anything 128
or more deep into text. 128 itself was not tried, nor the optimised build.
The node survives. The value's type changes without an error.

The first session's report gives seven node deaths of seven probes at 234
lists and six of six at 191 dicts. Its raw records have eight of each on the
V1 path and one more of each on the session path. Every record is a death.

## What this does not establish

- One machine and one architecture, x86-64 Linux. Stack use differs by
  target; none of these depths carries over.
- The binaries measured were built for this purpose from `945bd290`. Installed
  binaries and later commits were not measured. Nothing merged since changes
  the backend wire or the reader threads. The parser, which every `O.eval`
  re-entry runs, was rewritten since; the recursion depths were not measured
  again.
- Default stack sizes only, under the limits named above. Without the
  address-space limit, with core dumps on, with another allocator setting or
  with another Python, the depths may differ; the optimised second-block
  limit is an error raised inside Python.
- Shapes other than lists and string-keyed dicts were sampled around their
  thresholds, not probed at every depth.
- In the optimised build each depth from 28 to the proxy's limit was probed
  once for lists and once for dicts. Whether the node's reader would overflow
  on a value deeper than the proxy can pass was not tested: the proxy dies
  first.
- The second-block path was tried with lists into a Python block only, and
  not through the session path.
- The session path was sampled at the thresholds and a few depths between,
  not swept. The execution-fabric listener was not driven.
- Recursion under the default settings was tried in two heavier forms, one
  run each. Whether some other program overflows an optimised node's stack
  within 31 levels is not known.
- That the unnamed thread which overflows is the connection's thread is an
  inference from the order in which the node creates its threads.
- Why the unoptimised node dies when a deep value is passed to a second block
  is not known.

## The raw records

The record of each probe (about 7 MB for the two sessions, with client
output and process ids) is kept on the machine that made it and is not
published here. A reviewer of this text counted its figures again from those
records, 2,115 of the first session and 617 of the second, and found none
that they contradict; its findings were about wording and are in
`review.json`. Publishing the records to the project's artifact store is
left to the maintainer.

## What remains open

The backend wire still decodes a frame of up to 128 MiB with no bound on its
depth, in the proxy and in the node. Closing that needs a depth bound on the
backend wire, which would also limit what a local program may return, with
larger stacks for the threads that read it. That is a decision about the
language's limits and is not made here.
