# Inferring what crosses a guest boundary

The opt-in `olangc --boundary-retention` pass takes an ordinary nested .O
program. It emits a new .O document on stdout and one JSON report on stderr.
The native planner lives in `HGraph::plan_byte_boundaries`. The emitter works
before execution. The output goes through ordinary parsing and admission.
This feature is experimental and does not change the default runtime.

## Run

Use a checkout with this change, the workspace Rust toolchain, Python 3
and Node.js. Use the same standard Python and Node semantics at compilation
and execution. No NumPy dependency is needed for these byte examples.

```sh
cargo build --locked --bin olangc --bin O
export OSTADIX_INPUT_HEX=010203ff050e
p=examples/boundary_retention/Parity.O
target/debug/olangc "$p" --boundary-retention > parity.compiled.O 2> parity.json
target/debug/O "$p"
target/debug/O parity.compiled.O
python3 -c 'import json; print([(x["from"], x["to"], x["immediate_classes"], x["classes"], x["bits_per_element"]) for x in json.load(open("parity.json"))["cuts"]])'
```

Change the input after compilation. Both documents still yield the same
sequence of numbers. Compare the following examples with identical input.

| Program | What the final reader observes | Bits per byte at successive boundaries |
| --- | --- | --- |
| Identity.O | Original byte | 8, original transport |
| Nibble.O | Remainder modulo 16 | 4 |
| Parity.O | Parity of that remainder | 1, 1 |
| ThreeHops.O | Threshold after a permutation and a quadratic expression | 1, 1, 1 |

In Parity.O JavaScript alone distinguishes 16 outcomes. With the Python
consumer present, the difference between 5 and 13 has no remaining effect.
Both bytes may be represented by 1. The original intermediate numbers need
not be recoverable. A debugger observing those numbers would expand the
contract, so use the original source for intermediate-value inspection.

## What proves the bound

The source adapter accepts a closed chain of 2 to 32 ephemeral Python and
JavaScript evaluations. It constructs scalar expressions from a small syntax
with canonical decimal literals, x, parentheses and binary arithmetic,
bitwise and comparison operators. There are no operation-specific retention
rules. Python and Node evaluate the reconstructed, bounded expressions over
all 256 byte inputs. Arbitrary guest documents are never run at compile time.
Booleans and byte integers have disjoint observation labels. Partial results,
non-bytes, negative zero and nonterminal Boolean outputs are refused.

The native planner validates the graph and starts from the only observable
operation. Each reader must have exactly one computed value input with no
other observer, one matching BackendCrossing constraint and a table for
every byte. Producer identity comes from the executable edge. The planner
follows value ports, ignoring scheduling tokens as data. It never treats a
backend name as evidence of purity. A table supplied to the API is a model.
The frontend is responsible for establishing the model's validity.

Write f_i for the pointwise function at reader i. Starting with distinct
terminal labels, assign the same class at cut i to x and y exactly when
the next class of f_i(x) and f_i(y) is equal. Induction from the sink proves
that replacing an input with the representative of its class preserves the
terminal output. It also justifies substituting representatives at multiple
cuts in the same run. Distinct classes have different final results. A
decoder that receives the same code for both cannot be correct on both.

Thus for K classes, ceil(log2 K) bits suffice and are necessary for a
fixed-width independent code per element over the entire byte domain at
that cut. Each local domain includes all 256 bytes, even if an earlier map
cannot reach some of them. No encoder side information, recomputation,
correlation, cross-element coding or global size optimization is assumed.

## Cost and limits

The sender packs little-endian fields and sends a tagged ASCII string
`q:length:base64`. Zero bits still needs a length. Width eight keeps
the original value. The report includes the encoder and representatives.
The one-bit case for 4096 bytes requires 512 packed bytes, with 691 ASCII
bytes after the tag and Base64. Neither quantity measures full IPC traffic.
The implementation materializes arrays at endpoints. Codebooks, scratch
arrays, interpreter and protocol overhead can dominate small payloads.
No claim about process memory, end-to-end speed or mesh throughput follows.

Accepted sources are literal Python byte lists, `list(range(256))` with
an optional bounded repetition count, or the runtime hex input in the
examples. Readers alternate between the single-line map and comprehension
forms shown there. No other inputs, user calls, shared state, mutation,
splices, branching, fan-out or additional results are supported. The
contract covers successful evaluation with valid data and standard engines.
It excludes introspection, warnings, resource limits, timing and external
observation of intermediate values. Unsupported programs fail the explicit
compilation request. Their original execution path remains available.

## Test

```sh
python3 scripts/test_boundary_retention.py
cargo test --locked -p ostadix-api --lib hgraph::
cargo test --locked --bin olangc boundary_retention::tests
cargo test --locked --bin olangc generated_runtime_includes_hgraph_modules
```

The hosted test compares printed final O values using the real engines. It
checks all 256 codebook entries against independent functions, exercises
refusals, and isolates generated senders to verify the packed contents on
data supplied after compilation. This is separate from the earlier
single-language tensor test, which compares arrays byte for byte.
