# Inferring what crosses a guest boundary

The experimental `olangc --boundary-retention` pass emits a rewritten .O program
on stdout and a JSON plan on stderr. `HGraph::plan_byte_boundaries` computes
what the readers of each byte vector can distinguish. It only handles closed
regions of pure, pointwise operations under the contract below. Ordinary
execution and default compilation are unchanged.

## Run

Use the workspace Rust toolchain, Python 3 and Node.js, with the same guest
semantics at compilation and execution. No NumPy dependency is needed.

```sh
cargo build --locked --bin olangc --bin O
export OSTADIX_INPUT_HEX=010203ff050e
p=examples/boundary_retention/Parity.O
target/debug/olangc "$p" --boundary-retention > parity.compiled.O 2> parity.json
target/debug/O "$p"
target/debug/O parity.compiled.O
python3 -c 'import json; print([(c["producer"], c["reader"], len(c["reachable"]), c["classes"], c["bits_per_element"]) for c in json.load(open("parity.json"))["cuts"]])'
```

Change the input after compilation. The compiler always starts with all 256
possible source bytes. It never specializes to the particular contents or
length of an input list.

| Intermediate operation | Final reader | Bits into the operation | Bits out |
| --- | --- | ---: | ---: |
| JavaScript `x % 16` | Python `x % 2` | 1 | 1 |
| JavaScript `x % 16` | Python `x` | 4 | 4 |
| JavaScript `x % 16` | Python `x > 15` | 0 | 0 |
| JavaScript `17 + 9 * (x % 5)` | Python `x` | 3 | 3 |

The last case reaches only 17, 26, 35, 44 and 53. The decoder uses actual
reachable representatives, so this works even when the set has gaps.

## Multiple readers

The source frontend also recognizes private bindings in a single ephemeral
O block with a final ordered `all(...)` result. For example, save the following
as `shared.O` and run the same commands with `p=shared.O`.

```text
O^(
let xs = python^(list(range(256)))_python
let ys = javascript^( (xs).map(x => x % 16) )_javascript
all(python^( [x % 2 for x in (ys)] )_python, javascript^( (ys).map(x => x % 3) )_javascript)
)_O
```

The pair of residues distinguishes six cases. Both bindings take three bits
per element. The sender encodes each binding once and every reader of that
binding decodes with the same representatives. The runtime may still send
the value separately to each reader. Changing the second residue to `x % 4`
requires only two bits because modulo four determines parity. Adding an
identity reader of `ys` forces four bits. Reading `xs` unchanged would require
all eight source bits.

Intermediate bindings may themselves branch. Use one bare binding per map,
in declaration order, and at least two final maps. Each binding must have a
reader. Use portable lowercase identifiers beginning with a letter, with
optional digits and underscores. Guest keywords, special runtime names and
the loop variable `x` are excluded. The generated bindings are private and
renamed. Top-level stores would remain visible to the caller and are refused.

## Analysis and guarantee

1. Check executable provenance, every crossing and the declared observations.
   The scoped form must match its canonical OIR graph, including the Store
   aliases, the group membership and the enclosing O block.
2. Work forward from the source. For a reachable set R and unary map f,
   the next set is exactly the image f(R). Keep the actual bytes in sorted
   order. Terminal labels distinguish Booleans from integers.
3. Work backward from every result. For each reachable byte x, form the tuple
   of the classes of f(x) at all child maps, using the output label directly
   for a terminal map. Assign equal codes exactly to equal tuples. Use the
   first reachable member of each class as its representative.

Induction from the leaves proves that replacing x by its representative
preserves every declared output, including when replacements happen at
multiple cuts. A representative is reachable, so all subsequent lookups
remain in the proved domain. Two different tuples disagree on a downstream
result and cannot share a code. For K classes the minimum is therefore
ceil(log2 K) bits per element for a single independent fixed-width encoding
shared by all readers. This excludes side information, cross-element coding,
recomputation, alternate placement and different encodings per consumer.

## Interface and limits

The `ostadix.boundary-retention/v2` report has one entry per physical
reader crossing in `cuts`. Group by `value` to count logical encodings.
`producer` is the originating guest operation, even when `value` is the
output of a private Store. `immediate_classes` counts the local reader's
distinct outputs on its support. `classes`, `bits_per_element`, `encoder`,
`representatives` and `reachable` describe the shared plan. Unlike v1,
only the listed reachable indices of the 256-entry encoder are meaningful.
Other slots contain zero padding.

The sender packs little-endian fields into a tagged ASCII string
`q:length:base64`. Zero bits still carries a length. Eight bits keeps the
original representation. For 4,096 elements, a one-bit code takes 512
packed bytes and 691 tagged ASCII bytes. This omits framing and temporary
storage. No end-to-end speedup follows from the width alone.

The frontend accepts 2 to 32 execution operations, including administrative
operations. Nested paths alternate between Python and JavaScript. Private
maps can use either language. The Python source is a literal byte list,
`list(range(256))` with an optional bounded repetition count, or the runtime
hex input shown in the examples. Scalar readers permit canonical unsigned
literals, x, parentheses and bounded binary arithmetic, bitwise and comparison
expressions. The guest engines evaluate reconstructed scalar expressions on
all 256 inputs, including unreachable ones. Partial results, non-bytes,
negative zero and nonterminal Boolean outputs are refused. Arbitrary input
documents are never executed during compilation. Model tables supplied
directly to HGraph remain the caller's responsibility.

The contract covers successful evaluations on valid inputs with standard
engines. It preserves ordered final values and types. It excludes observation
of private intermediates, debugging, timing, resource limits and diagnostics.
No joins of multiple computed inputs, shared evaluator state, external
effects, arbitrary calls, splices or competing groups are modeled.
Unsupported inputs fail the explicit compilation request and retain their
original execution path.

## Test

```sh
python3 scripts/test_boundary_retention.py
cargo test --locked -p ostadix-api --lib hgraph::
cargo test --locked --bin olangc boundary_retention::tests
cargo test --locked --bin olangc generated_runtime_includes_hgraph_modules
```

The hosted test independently enumerates reachable values and joint
observations, compares original and emitted programs on both engines, checks
ordered typed group outcomes, and isolates generated senders to verify
packed payloads on fresh data. The graph tests include invalid crossing
evidence and two independently branching subtrees.
