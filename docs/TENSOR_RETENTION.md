# Inferring saved tensor state in olangc

The opt-in `--tensor-retention` pass compiles one pure NumPy function in an
ordinary OSTADIX Python block. It derives storage from the actual reads in
the function. Callers supply the forward and backward arithmetic. They never
label a layer as frozen, mark a tape boundary, or prescribe a mask.

## Reproduce the experiment

Use the workspace Rust toolchain, Python 3.10 or newer and NumPy 2.x.
Run these commands from a checkout containing the pass.

```sh
cargo build --locked --bin olangc
python3 scripts/test_tensor_retention.py --emit-example input.O
target/debug/olangc input.O --tensor-retention > compiled.O 2> plan.json
target/debug/olangc compiled.O --target ir
python3 scripts/test_tensor_retention.py --compiler target/debug/olangc --exhaustive --exhaustive-full
cargo test --locked -p ostadix-api --lib hgraph::semantics::retention
cargo test --locked --bin olangc tensor_retention::tests
```

The input and emitted documents each define a function. Running either by
itself only defines the function. The test harness invokes both a full-storage
reference and the emitted function. It also runs a paired comparison via
`olangc --target script`. Compilation returns a new document on stdout and
one JSON plan on stderr. The ordinary runtime still validates and admits
the new document before dispatch. No installed interpreter is changed.

## Why a bit is enough

Consider this input to the compiler.

```python
python^(
import numpy as np
def example(x, w, grad):
    z = x @ w
    a = np.maximum(z, 0)
    y = a @ w
    d = grad * (a > 0)
    return y, d
)_python
```

Assume compatible square matrices. Once the code calculates `y`, only the
Boolean `a > 0` can affect later results through `a`. The compiler moves
that comparison just after the matrix product, packs its Boolean results
and releases the full array. At the multiplication it restores the exact
Boolean shape and dtype, stripping padding. Returning `a`, or adding
`dw = a.T @ grad` as another numeric read, prevents the rewrite.

The syntax importer runs the Python parser via `python3 -I -S` without
executing the input. Rust inspects each private value's numeric uses, scalar
comparisons and output escapes. The pass considers the point after the first
numeric reader, or the definition if there is no numeric reader. A second
numeric reader conservatively keeps the full value. Intermediates without
further readers are released. The planner does not inspect producer names,
recognize training modes or contain a special derivative rule for ReLU.

For each eligible source, simultaneous scalar comparisons induce a tuple of
Boolean observations. An exact threshold, its two neighboring binary32 values,
infinities and an unordered NaN suffice to enumerate its behavior. Each
comparison is constant within the intervening open intervals. The pass
requires thresholds exactly representable in binary32. The finite-state
analyzer groups equal joint observations. With K distinct outcomes the
minimum fixed width for these observations over the scalar domain is
ceil(log2 K) bits. This implementation emits one plane per syntactically
distinct comparison only when that reaches the bound and uses fewer than
32 planes. Other cases retain the full value. The bound excludes shapes,
padding, code and scratch buffers. It assumes no recomputation, side
information or dependence between elements. Restricted reachable values
or the final outputs alone may require fewer bits.

The generic analyzer also supports repeated deterministic transitions over
1 to 256 states and up to 256 operations. It splits classes by labelled
successors until stable and can supply a shortest distinguishing sequence.
The tensor profile uses terminal observations with no further transitions.
The analysis is descriptive and does not confer execution authority.

## Scope and checks

- One ephemeral Python block containing `import numpy as np` and one
  undecorated function. Each local is assigned once. Inputs are ordinary
  native C-contiguous rank-two float32 arrays. Transposes are borrowed only
  by matrix products. Supported statements use a single matrix product,
  addition, subtraction, multiplication, maximum or minimum. Products may
  consume scalar comparisons. A final return names values or a flat tuple.
- The defined profile assumes standard NumPy operators, stable inputs,
  compatible shapes and successful computations. Observations cover numeric
  outputs, dtypes and shapes. Timing, resource exhaustion, tracing, warnings,
  mutable global state, hooks and alternate array implementations are outside
  this contract. The emitter checks the input domain and packed source dtype.
  Unsupported syntax, alias creation, opaque calls and mutation are refused.
- The test fixture uses a batch of 4,096 with widths 32, six times 128, and 16.
  The smaller fixture uses 131 examples, alternating 37 and 39 hidden units
  and a seven-wide head. Both enumerate every subset of seven requested
  weight gradients when both exhaustive flags are given. The input gradient
  always remains observable.
- The test compares logits, loss, input gradient, requested weight gradients
  and all weights after one SGD update byte for byte. It measures live
  private array payload at the end of the forward pass with test-only
  instrumentation. It excludes weights, inputs, targets, logits and Python
  metadata. This is distinct from peak process memory or execution time.
- The same tests include a shifted comparison on an addition with an optional
  returned tensor, all six comparison operators, signed zero, empty arrays,
  duplicate observations, argument guards and source refusals.
