# Changelog

This file records user-facing changes from the point at which changelog
governance was introduced. It does not reconstruct every historical commit.
Package SemVer is only one of the independent coordinates documented in
[docs/VERSIONING.md](docs/VERSIONING.md).

## [Unreleased]

### Fixed

- Going idle in an x86-64 O-core kernel with the idle policy no longer restarts
  the timer. QEMU kept a tick that was already waiting, so two were in flight,
  and once a timer pass outlasted the interval no thread ran again.

- The native O-core kernel probes under `ocore/kernel/native_*` build again.
  Their source lists had no file for the framebuffer module that `serial.oc`
  imports. A new test fails when one of those lists lacks an imported module.

- A thread in the x86-64 O-core kernel could stop making progress when another
  thread's system call or contained fault put it on the CPU late in a timer
  interval. The pending tick ended its turn before its first instruction, and
  could do so every time. It now also gets the whole next interval. The
  Linux/Plan 9 QEMU test sometimes hung in CI because of this.

- The REPL stripped the indentation of every line it read, so a Python loop or
  function typed inside a block failed with an indentation error. It now keeps
  the lines after the first one as typed.

- Lines typed at the REPL while an earlier one still ran were lost after the
  first. They now run in turn. This adds the `buffer-redux` crate through a
  feature of `rustyline`.

- `input()` in a Python block waited forever, because it read the stdin that
  carries the runtime's commands. It now finds no input and raises `EOFError`.

- The funnel-shift tests now use the compiler-rt captures shipped in the
  source archive. Required mode fails if the compiler, linker or a target
  runner is missing. The original multf3 objects have not been executed.

- Rust schedulers now reject real activation and activation requests
  carrying authority before checking cached results or invoking an Eval
  callback. This also applies when another request depends on the
  activation. Unguarded dry runs still work on Nix workers.

- The Rust evaluator could reuse the first lazy result when a shim returned
  two requests with the same fingerprint but different contents. It now
  checks each request before reading the cache. Deferred requests always
  bypass it. The batch scheduler rejects conflicting Eval requests that
  would share a result slot and keeps callback results separate from Nix.
- C17 rejects evaluation requests returned by a shim for `nix_expr`, `quote`,
  `O` and `o`. Forcing one with `now()` or splicing a lazy request could
  previously start another shim. Inline text and HTML blocks now report an
  allocation failure without trying to run a shim.
- C17 `{lazy}` and `{defer}` blocks now run. A captured block kept only its own
  text: nested blocks and `$values` were dropped, `now()` handed the unrun
  request back and saved it in the disk cache as its own result, and the
  program still exited 0. With `x = 41`, forcing
  `python{defer}^($x + 1)_python{defer}` printed the request instead of 42. The
  nested values are now evaluated at capture and count toward the fingerprint,
  `now()` runs the block every time, and splicing runs a `{lazy}` block but
  refuses a `{defer}` one. As in the Rust runtime, `{lazy}` is now an error on
  a language that can have effects, where C17 used to accept it.
- C17 content identities now cover a value's type. They hashed the text the
  value renders to, so `1` and `"1"`, `true` and `"true"`, or HTML and plain
  text with the same characters shared one identity. They now hash the
  canonical bytes for the types covered by the C17 tests. Old cache entries
  whose identities changed are no longer reused.
- C17 now uses Rust's request tags for evaluation and activation, including
  requests nested in lists. For example, both editions give
  `html{lazy}^(hello)_html{lazy}` an identity starting with `213fa017`.
  This comparison covers requests without a live authority or explicit
  permissions. C17 does not represent those fields. C17 also rejects malformed
  or repeated block attributes and attributes on `quote` and `O` before capture.
- `ocorec --emit asm` and `--emit obj` put quotes around a symbol that an
  assembler would take for a register or a keyword, in small letters or in
  capitals. On x86-64, a program with a function called `rcx` or `byte` did not
  assemble, and one called `RCX` was called through the register. On AArch64,
  LLVM refused to call a function called `x0` or `lsl`.
- `@align(N)` on an O-core static no longer lowers the alignment that its type
  asks for. A static of an `@align(64)` structure with `@align(32)` was placed
  on a 32-byte boundary.
- A JSON object that a hosted block prints is now always data. The lifting of
  guest stdout read any object with a string member `"t"` as a tagged OValue,
  so the output chose its own type. A JavaScript block that printed
  `{"t":"html","v":"<b>x</b>"}`, for example by passing fetched JSON through,
  returned trusted HTML, and `html^(<p>$x</p>)_html` embedded the markup
  unescaped where a plain string is escaped. `{"t":"int","v":5,"extra":1}`
  returned the integer 5 and dropped `extra`. A SQL result with columns named
  `t` and `v` collapsed each row to one value, or failed with
  `unknown variant` when `t` held any other text. The same rule read
  `nix eval --json` results and the output of every stdout shim. Such an
  object is now a map at every depth, as the JavaScript result rules already
  said. The `"t"` discriminant is read only from the framed adapter protocol.
  A native capsule that a block received and hands back unaltered keeps its
  variant: it must match the capsule the runtime wrote member for member, and
  its owner still checks the handle before use. Both copies of
  `o_shim_common.py` follow the same rule. A program that printed tagged JSON
  on purpose to return a typed value now gets a map.
- A value hole that writes an integer its receiver cannot hold exactly is no
  longer silent. `javascript^( const x = $big; ... )_javascript` with
  `big = 9007199254740993` ran with exit status 0 and an empty stderr while
  the block computed on 9007199254740992; the runtime already knew the
  receiver's exact integer interval from the backend catalog. `O` and `o run`
  now write a notice on stderr that names the value, its position and, for a
  binary64 receiver, the number it holds instead. `o run` also keeps the
  notice in the recorded run. The value, the exit status and the JSON
  envelope are unchanged, and the recorded fidelity witnesses still
  complete. One value written into several holes of a block is reported
  once. The notice covers the two renderers whose literal positions are
  established: JavaScript, at every depth of a list, map, object, sequence
  or set, and SQL for a top-level number. An integer beyond ±2^53 that
  binary64 represents exactly, such as 2^60, is not reported. Silence from
  any other renderer is not a finding of exactness.
  `O_CROSSING_WARNINGS=off` silences the notice.
- `O --repl` prints each text or HTML result on its own line as soon as it is
  evaluated. Those results render without a final newline so that script
  output stays byte-exact, and the REPL left them in stdout's buffer until a
  later result printed a newline. A JavaScript or HTML result therefore
  appeared one or more entries late, joined to the front of a later result,
  and looked as if no value had come back. An empty result now prints a dim
  `""` on a terminal and an empty line elsewhere, instead of nothing. A closed
  stdout ends the session and saves its history instead of panicking. A
  script run also flushes its result before printing the elapsed time, with
  unchanged bytes.
- A JavaScript block that mentions `O.native_` only inside a string, for
  example in a spliced value, no longer goes to the native-handle bridge
  unless one of its bindings holds a native handle.
- The MCP updater no longer leaves a candidate checkout behind for every
  update that is stopped from outside. Its cleanup only ran when the build
  itself failed, so a systemd stop, a timeout or a reboot during a build left
  the worktree in `state/staging`; one host had collected twelve. Each update
  now removes them first, under the update lock, and rebuilds a release that
  was left unverified instead of refusing it.
- `O` no longer reads every byte of a launcher on every run to fingerprint it.
  Admission hashes each selected launcher with SHA-256 for the executable
  manifest, and every new process hashed it again. A static single-file
  Node.js build is 112 MiB; on an Orange Pi RV2 (Ky X1, RISC-V) hashing it
  took about 3 s, so a JavaScript block that only printed `1` took 4.0 s
  against 1.0 s for a Python block. A digest is now kept in a private per-user
  cache, `$XDG_CACHE_HOME/o-lang/executable-digests` or by default
  `~/.cache/o-lang/executable-digests`, and reused only for the same canonical
  path with an identical file identity: device, inode, size, mode, mtime and
  ctime. A launcher whose newest timestamp is less than 2 s older than the
  start of its hash is never cached, and a cache directory or entry that is
  not owned by the user with mode 0700 or 0600 is ignored. The cache creates
  its directory only inside a tree the user owns, so `sudo` with `HOME`
  preserved cannot leave root-owned directories in a user's home. Manifests,
  their digests and the `direct-launcher-path-and-open-file-identity`
  guarantee are unchanged; its documented blind spot, a byte rewrite that
  keeps the identity, now also spans runs. `O_EXECUTABLE_DIGEST_CACHE=off`
  hashes every time, and `O_EXECUTABLE_DIGEST_CACHE_DIR` moves the cache.
- The O wire writers now refuse a frame larger than the 128 MiB cap the
  readers already enforce. Rust `write_frame` and the Python shim's
  `write_wire_message` used to send it anyway, so the peer rejected the length
  and the backend died; now the sender reports the error and writes nothing.
  C17 already checked on write. A parity test fails if the Rust, C17 and both
  Python copies of the cap disagree, or if the two `o_shim_common.py` copies
  diverge.
- Parsing an O source no longer takes time that grows with the square of its
  length. One long word, or a line that repeats a tag followed by `{`, used to
  be read again from each of its bytes. An optimised build needed 0.89 s to
  parse a 40,000-byte word and now needs 7 ms; it needed about 10 minutes for
  1 MiB of one word and now needs 0.17 s. No time limit applies while a hosted
  node parses a peer's source, so such a source held one of its threads for as
  long as the parse took. Recording source positions along one long line grew
  the same way, and so did the escaping of literal text that the linker and
  the fabric coordinator use. None of them reads a word or an attribute list
  again from each of its bytes any more. No difference was found in the trees,
  source positions and errors the parser returns on the sources compared:
  577,096 by the author and 66,344,762 by a reviewer with the code as it
  stands, and about 63 million by another reviewer with its first version
  ([evidence](evidence/parser-linear-scans-20261202/README.md)).
- A source that nests typed expressions or calls several hundred to about
  ten thousand levels deep, depending on the build, the thread and the shape,
  no longer aborts the process with a stack overflow. This affected
  `O --check`, every other command that parses O source, and a hosted node
  parsing a peer's source inside its 1 MiB limit. Such a source is now
  refused with a parse error; see the nesting bound under Changed.
- A hosted frame from a peer that nests arrays or maps very deeply no longer
  aborts the reading process with a stack overflow. Frames nested more than
  64 levels are refused as invalid frames.
- A hosted node no longer overflows the stack while sizing a returned value.
  In an unoptimised build this aborted the node from about 105 lists inside
  one another.
- The V1, V2 and mesh servers answer a response that cannot be framed with
  the error `response-unframeable`. They used to close the connection
  without an answer.
- Not fixed: a program that a hosted node runs can still abort the node.
  Measured afterwards with real processes on x86-64 Linux, with programs
  that raise Python's recursion limit
  ([measurements](evidence/hosted-node-depth-20261202/README.md)): an
  unoptimised node aborts on a returned list exactly 234 deep or a
  string-keyed dict exactly 191 deep, where the thread that reads backend
  frames overflows (a deeper value kills only the backend proxy); on a list
  100 deep that one Python block returns and a second Python block refers
  to; and on 25 levels of recursive re-entry into the evaluator. None of the
  returned values tried aborted an optimised node: the proxy dies and the
  operation fails. An optimised node refuses recursive re-entry at its
  default limit of 32 open sessions for a backend; no abort was found within
  that limit, and with it raised to 128 the node aborted at 89 levels.
  `ocorec` still aborts on an O-core source of about a hundred thousand
  nested parentheses or unary operators.
- Binaries built before this change keep these defects until they are
  rebuilt.
- Setup on Debian-family systems no longer requests the distribution `npm`
  package when Node.js comes from NodeSource, whose package bundles npm and
  conflicts with it. Setup checks `node` and `npm` after installing.
- `.oc` type checking resolves struct and enum definitions in declaration
  order. Previously the order followed hash-map iteration, so the `TypeId`s
  printed in MIR text, and which definition error was reported first, could
  differ between runs on the same inputs.
- Raw ELF CIE decoding rejects unresolved relocations over an FDE's length or
  CIE backreference before adapting its initial rules. Raw bytes and relocation
  diagnostics are retained; initial-PC relocations remain a separate concern.

### Changed

- When a guide name is misspelled, `o guide` now suggests nearby topics
  and command IDs. For example, `o guide muls` suggests `o guide musl`.
  MCP clients get the same suggestions with read-only `o_guide` calls in
  `follow_up`. A miss still returns an error. Neither interface runs the suggested command.

- On Unix, a JavaScript block that is a one-line expression evaluates to that
  expression's value when it prints nothing, as a final bare Python
  expression does. `javascript^( 6 * 7 )_javascript` used to return the empty
  string and now returns `42`. A one-line expression is trimmed text on a
  single line with no semicolon outside its strings except one at the end,
  no leading comment or statement keyword, and not a block for the
  native-handle bridge, which is one that calls `O.native_` or has a native
  handle as a binding. A promise or other thenable is awaited, strings stay
  text, BigInt keeps every digit, and an Error gives its `name: message` line.
  Arrays and plain objects such as `{ a: 1 }` become lists and maps when JSON
  holds every element and property exactly, with no getter, symbol key or
  `toJSON`; any other value, a function included, comes back as text, with
  the run's temporary directory taken out of any stack it shows. Anything
  printed on stdout is still the result, and other blocks still return only
  what they print. The program sends a started signal on an inherited
  descriptor before any of the block runs. When Node cannot compile the line
  as one expression, no signal was sent, and the block runs once the
  ordinary way in a second Node launch. A value too large for one wire frame
  is now an error rather than an empty result.
- O source may nest typed expressions and calls at most 128 levels deep. A
  deeper source is refused with a parse error. Sources nested more deeply
  than that used to parse when the stack happened to be large enough.
- A hosted operation may return a value nested at most 56 encoded levels: 27
  lists or string-keyed maps inside one another, or 18 maps with other keys.
  A result past that bound settles as a failed operation with
  `result-encoding-failed`, unless it is deep enough to kill the backend
  proxy or, in an unoptimised build, the node first; see Not fixed above. Values between that bound and several hundred
  containers deep used to be decoded from a frame in optimised builds.
- A hosted frame may nest at most 64 levels in either direction. A reader
  refuses a deeper frame from a node on the older code. A node no longer
  sends a session outcome it stored before the bound existed if that outcome
  nests past it; a status request that would carry one is answered with
  `response-unframeable`. A backend checkpoint carried in a migration is
  subject to the same bound.
- The O-core bootstrap kernel size check no longer keeps a 512 KiB growth
  reserve (or the tighter 448 KiB Mode 26/31 exception). The linker still
  refuses any kernel image that would grow past the real 4 MiB bootstrap
  mapping ceiling at `0x00400000`, where the legacy PVH page allocator starts.
- Foreign value splices now use the receiving backend's declared data renderer.
  Ordinary holes inside guest strings, comments, unsupported nested syntax or
  adjacent identifiers are rejected before evaluation. SQL templates use
  `SELECT $name`, rather than `SELECT '$name'`. Deliberate source generation
  uses the explicit `$!name` code splice; this records reinterpretation and
  grants no additional authority. The current contract and edition limits are
  in [docs/CURRENT_CONTRACT.md](docs/CURRENT_CONTRACT.md).
- Rust backend steps have no default limit.
  `O_BACKEND_STEP_TIMEOUT_MS` accepts 1 through 604800000 milliseconds; the exact value `disabled` explicitly
  selects an unbounded step, which is also the default. Operation and heartbeat deadlines remain separate.
- SQLite requests use independent input files and completion framing. Malformed
  literals fail promptly, and the Python shim splits complete SQL statements
  without splitting semicolons inside strings or trigger bodies.
- Execution traces can retain prepared source-rendering observations, including
  explicit code reinterpretation. These observations describe preparation;
  they do not establish guest execution, completion or a universal confinement
  theorem.
- The short README links to the complete preserved reference and a focused
  research note. Historical root inputs and patches are
  retained under `audits/` with byte identities.

### Added

- `O --repl` runs `bash` and `python` blocks line by line when you type their
  opener alone at a terminal. What each line did stays under it as numbered,
  timed comments, so the closed block is still O source that runs from a file.
  `O^(` holds a whole expression until it closes. See
  [Use the REPL](docs/REFERENCE.md#use-the-repl).

- `lua^(...)_lua` runs a Lua script and returns what it prints. O values are
  Lua globals inside the block: integers and floats keep their types, and
  lists and maps are tables. Reading a value that Lua cannot hold, such as
  an integer beyond 64 bits, is an error at that line instead of `nil`. A
  `{defer}` block gets no O values. The block uses the first of `lua`,
  `lua5.5`, `lua5.4` and `lua5.3` on `PATH`, which must be Lua 5.3 or newer.
  Before Lua 5.5, `print` rounds a float to 14 digits. To return every
  digit, print `string.format("%.16e", x)`.

- O-core accepts stores of constant integer vectors in LLVM `strictfp`
  functions. A store can have 32, 64 or 128 bits or write two null
  pointers. Another 33 original musl objects now verify. Use
  `o musl-literal` or the paired MCP call in `o guide musl` to compare
  descriptor paths and list links with the original library. Full musl
  lowering remains incomplete.

- Pipe `o capabilities --json` into `ostadix-mcp-client --compare-catalog`
  to see which guides, commands and recipes each side advertises.
  Supply a saved MCP response to compare offline. No recipe runs.

- O-core lowers 32-bit and 64-bit LLVM trailing-zero counts. Six more
  original musl objects now verify. Use `o musl-cttz` or the paired MCP
  call in `o guide musl` to compare allocator, sort and bit-scan behavior
  with the original library. Full musl lowering remains incomplete.

- The RV64 `lua-handlers` check with `--rv64-jumps` now reports which
  active handler each jump targets. It checks the owner,
  buffer and status before the restore. Each image must also reject a
  deliberately wrong destination. Real pthread cleanup remains unverified.

- `o lua-provider-stage` and the matching MCP call now report the calls
  affected by nonlocal control, including unbound sites. See `o guide
  compiler` for both commands. If the plan changes or disappears during
  staging, `olangc` keeps the failure report and withdraws the provisional
  artifact. Lua jump providers remain unverified.

- O-core can import ordinary 64- and 128-bit integer vector copies from
  LLVM `strictfp` functions. The copy must stay within a single block.
  Run `o musl-wmem` to compare the original and O-core `wmemcpy` and
  `wmemmove` on x86-64 Linux and under QEMU user for AArch64 and RV64.
  Use `o guide musl` for the matching MCP call. Musl comparisons now
  explain how to select the recorded checkout when the caller runs
  them elsewhere. The full runtime remains unqualified.

- Run `o musl-catgets` to compare original and O-core musl message
  lookups and binary searches. The check compares text, result pointers
  and errno across four combinations of the two functions. It uses
  original musl startup and catalog services on x86-64 Linux and under
  QEMU user for AArch64 and RV64. Find the matching MCP call in
  `o guide musl`. Full runtime qualification remains open.

- O-core now lowers the checked signed and unsigned i32 three-way
  comparisons used in musl's `wcscmp` and `catgets`. Run `o musl-wcscmp`
  or use the MCP command in `o guide musl` to compare the original and
  selected wide-string objects on x86-64 Linux and under AArch64 and
  RV64 QEMU user.

- Compare O-core selections for RV64 `setjmp` and `__longjmp` separately
  or together in hosted Lua handler tests. `o guide compiler` and
  `o_guide` show how to run the comparison and read the results.
  The object checks now reject changed ELF identification, ABI and
  entry fields before linking.

- O-core has a serial link that repairs damaged messages, says so, and keeps
  going. Its receiver works out what a damaged message most likely said, marks
  that as a guess with a risk, a *pox*, and works with it at once. The sender is
  told how the message was read, and confirms it or sends it again. Whatever is
  worked out from a guess carries the same mark, at the other end of the line
  too, so a wrong one names every result that has to be redone. The four modules
  in `ocore/runtime/common/` need no operating system and are the same on
  x86-64, AArch64 and RV64; see [the pox link](docs/OCORE_POX_LINK.md).
- `ocorec --emit exe` writes a standalone Linux executable from `.oc` sources
  or a serialized MIR document, for x86-64, AArch64 or RV64, on any host. The
  compiler encodes the instructions and writes the ELF file itself. It starts
  no assembler or linker, and the result needs no libc. The signature of
  `_start` decides what the process receives and how it exits, and only the
  functions and statics that `_start` reaches are emitted. What cannot be
  encoded is refused by name; see
  [standalone Linux executables](docs/OCORE.md#standalone-linux-executables).
- `scripts/ostadix_rebuild.O` pulls the latest commit on the machine that
  hosts the MCP and rebuilds only what changed. It runs
  `scripts/ostadix_rebuild.py` as the user unit `ostadix-rebuild.service`, so
  the MCP restart cannot end it. One fetch fixes the commit, whose pinned Rust
  channel is installed if missing. A fast build goes live first, then the
  sealed build of the same commit replaces it while that fast release is
  still selected. After each switch the mesh node gets a disposable loopback
  smoke, a probe of every peer that answered before, a restart and a liveness
  check. Any failure records the commit in `state/rejected-commits` and rolls
  the MCP and the node back; a rollback that fails, or that cannot keep the
  daily update from selecting the commit, stops later runs until someone
  looks. Runtime commands in `~/.local/bin` become links into
  `state/current`, so they follow every switch and rollback. The MCP is
  restarted and health-checked with the options the scheduled update's unit
  passes, so a host serving on another port needs no extra arguments.
- The MCP updater's `update --incremental` builds in one long-lived checkout
  per profile, `state/incremental/PROFILE/checkout`, moved between commits
  with `git checkout`. Git rewrites only the files that differ, so Cargo
  recompiles only the crates whose inputs changed. Each checkout feeds its own
  cache, and the verified binaries are copied into a fresh release that still
  runs the relocated HTTP and OAuth smokes. `--profile fast` drops link-time
  optimization and enables incremental rustc in a release named
  `COMMIT-fast`. Its receipt keeps `commit` equal to the release name and
  records the built commit as `source_commit`, so older updaters and service
  launchers still start it. `--expect-current` and `--keep-releases` support
  the follow-up sealed build and release retention. No update builds or
  selects a commit listed in `state/rejected-commits` unless
  `--allow-rejected` names it, and `--wait-for-lock` waits for a running
  update instead of failing.
- `./install` (and `make install`) is the short installer entry point. It
  accepts the `minimal`, `runtime` and `full` profiles, `help`, and every
  existing `setup.sh` flag, and it follows symlinks and refuses to run without
  `bash`. `--prefix DIR` installs the native commands, the MCP server and the
  managed environment's `PATH` entry under `DIR/bin`; `--user` names the
  existing `~/.local/bin` default. A relative prefix is resolved from the
  invoking directory, and a leading `~` or `~/` means the home directory even
  after `--prefix=`, where the shell leaves it unexpanded; `~name` is refused.
  `--env-file` likewise expands a leading `~` or `~/` and refuses `~name`;
  its other values, including relative paths, resolve as before. An
  empty prefix, an existing file, or a combination with
  `--no-local-bins` or `--user` fails before any planning, as does a prefix
  that cannot be created or written, even under `--dry-run`. A word that
  starts with a dash is refused after a separate `--prefix` or `--env-file`,
  so a following flag is never taken as the value; `--prefix=-name` and
  `--env-file=-name` still name such a path. The plan states
  that `--prefix` leaves the `~/.cargo/bin` refresh in place. `make` reads
  `PROFILE`, `PREFIX` and `ARGS` only from its command line and passes their
  text as single-quoted words; `ARGS` splits on whitespace. It refuses a value
  that contains a line break, passes an empty `PREFIX=` on for the installer
  to refuse, and puts `--dry-run` or `--check` first so that an option left
  without its value cannot take the flag instead. `./install` leaves a
  `PREFIX` variable exported in the caller's environment untouched, and
  `make` passes it on unless `PREFIX` is also given on its command line.
  A mistyped profile now names the valid profiles. Every existing
  `./setup.sh` form behaves as before, and tests compare the two entry points.
- `.oc` MIR has a serialized, verified input form. `ocorec --emit mir-file`
  writes an `ocore-mir-v1` document and `--input-kind ocore-mir` reads one,
  with `--check` for verification alone. The reader requires the canonical
  encoding, recomputes layouts instead of trusting them, and holds
  declarations to the rules source items obey. The format has stated limits,
  and a unit beyond them is refused instead of written. Imported native
  modules are unchanged; see
  [serialized O-core MIR](docs/OCORE.md#serialized-o-core-mir).
- `ocorec --native-route mir` compiles a verified pure-integer NativeIR module
  by lowering it to an `ocore-mir-v1` document, which the O-core MIR backend
  then emits for the module's own ISA. `--native-route-receipt` binds the
  input, module, document, assembly and object by SHA-256. The earlier emitter
  stays the default and its output is unchanged. A module outside the admitted
  subset is refused, with no fallback. The route is not qualified; see
  [the NativeIR to MIR route](docs/OCORE.md#nativeir-to-mir-route-m1-opt-in).
- An experimental configured-assembly machine-unit route preserves selected
  source/configuration and rejects unsupported RV64 bodies or profiles. It is
  not a linked runtime artifact; see
  [configured assembly source units](docs/CONFIGURED_ASSEMBLY_SOURCE_UNITS.md).
- Native-runtime source joins preserve original action/provider-order
  distinctions and validate Rust Cargo-parent metadata. Browser WASI descriptor
  regressions cover namespace, global and table mismatches. Complete original
  runtime/provider and cross-ISA qualification remain separate.

- A required public boundary-contract CI lane and a standalone reproduction
  runner preserve all seven reported splice witnesses and corrected data
  cases. The concurrent CI-shard benchmark compares identical work against a
  Python thread-pool baseline with independent artifact checks; a harness alone
  is not a measured performance result.
- A runtime-only setup profile builds the evaluator, command front door,
  orchestration compiler, native O-core compiler, and separately locked MCP
  server. Native runtime bundle tooling retains exact source and build
  manifests, verifies archived bytes, and prepares native ARM64 release jobs.
  Release jobs must pass on the target platform before their assets are published.
- Runtime provenance reports distinguish the running executable from its
  compiled source and the currently resolved checkout. Doctor and MCP environment
  reports include binary hashes, architecture, backend paths, configuration
  metadata, and explicit bounded-execution status without exposing configuration
  contents.
- Four opt-in watcher MCP resources expose measurements, findings, proposed
  actions, and qualification as separate versioned records. Missing data remains
  unavailable; imported claims do not become verified observations. Qualification
  accounts for reviewed false alarms and missed incidents without executing
  proposed actions.
- Architecture inventory now records the existing private variadic ABI codegen
  fragment in its actual O-core module, preserving the compiler's dependency
  boundaries without changing emitted code.

- Default setup builds every root native command, including the notebook and
  kernel World utility, plus the supported workspace tools. It selects free
  hosted-runtime and O-core prerequisites for validated host platforms and
  builds independent applications when their exact SDK, tool, and source
  prerequisites are available. Missing platform or licensed prerequisites are
  reported per component; explicit minimal and opt-out profiles remain available.

- Source archives now include the workspace command, offline editor dependency
  and license closures, Nano Android tool sources, and O-core runtime/compiler
  build recipes. Extraction checks cover offline workspace resolution and setup;
  only the pinned tokenizer WASM input bypasses generated-binary exclusions.

- Setup now installs syntax support for detected Code variants, Nano, Vim,
  Neovim, Emacs, Sublime Text, and bat, preserving user configuration. Shared
  routing covers every hosted evaluator and alias. Code uses maintained foreign
  grammars with O-aware body tokenization; native editor integrations preserve
  language boundaries where their engines permit it. Nano retains its documented
  nonrecursive regex limitation. Read-only inspection, dry-run, and
  `--no-editor-support`/`--no-syntax` controls are available.

- All 52 standalone programs in `examples/` now use explicit `O^(...)_O`
  boundaries, with their original foreign-language bodies preserved. The Python and C17
  editions support the bindings inside those sequencing blocks. VS Code
  workspace associations and quickstart installation instructions expose the
  existing Ostadix syntax grammar.

- Integrated the unique branch changes from `ostadix-BM` and `OSTADIX`,
  retaining BM's native compiler work. The complete source-branch inventory,
  duplicate and superseded changes, and validation evidence are recorded in
  `ci/integration-2026-10-11.json`.
- Restored the iPhone 16 Pro reconnaissance program and preserved the distinct
  UX journal entries. The REPL also accepts `clear`, and the Python CLI reports
  unreadable Unicode input without a traceback.
- Combined the dependency upgrades with MCP 3.5 and JNI 0.22 API migrations.
  Generated AOT manifests use the upgraded dependency ranges, and lockfile
  projection selects the compatible version when dependency aliases introduce
  multiple versions of the same package. Pairing key derivation retains its
  existing wire bytes across the HKDF upgrade.

- `o plan INPUT --grounding` now shares the compiler's typed, deterministic,
  nonexecuting grounding reports. For ordinary O, it renders the same
  `GroundingReport` as `olangc FILE.O --target ir --grounding`, including an
  optional exact caller-supplied World identity. For projects,
  `o plan PROJECT --grounding` and
  `olangc PROJECT --target ir --grounding` render the same
  `ProjectGroundingReport`: both derive the selected canonical
  `LogicalHGraphV1` and hosted-unbound `DeploymentPlanV1` through the same
  canonical derivation and report schema, producing matching logical and
  deployment identities for the same input, route, and policy. They report each
  operation's logical effects, descriptive authority requirements, hosted
  binding, and residual `HostWorld`. Neither report performs live-state lookup,
  discovery, snapshot-bound placement, authority grant, or execution. Project
  grounding rejects World binding until a placement snapshot and task map are
  available. Grounding is a standalone text view and rejects JSON, live-plan,
  and execution-intent combinations. The remaining PR9 authority, locality,
  failure, and focused `why` views remain open.

- The primary MCP `o_run` operation now accepts a complete source document or
  compatible path, offers a non-executing unified `mode=check`, and can require
  existing authenticated project-mesh placement without local fallback. Mesh
  responses attach the engine-produced placement trace; selected-node execution
  remains whole-document submission. Neither lane claims general distributed
  execution of ordinary OIR graphs. MCP cancellation now kills the complete
  child process group so descendants cannot commit late side effects.

- Experimental `OperationContractV1`, `OperationInterfaceV1`,
  `RealizationDescriptorV1`, and `RealizationSetV1` records add four bounded,
  canonical, independently domain-separated descriptions of one logical
  operation and its declared realizations. `o operation inspect` validates one
  explicitly typed JSON or canonical-CBOR record; `o operation verify` checks
  one exact supplied referential closure. This surface is descriptive and
  authority-free: it does not plan, select, prove behavioral equivalence,
  authenticate evidence, determine placement, execute, recover, or authorize
  work. `docs/OPERATION_REALIZATION_V1.md` defines the complete boundary and is
  a required source-release member.

- `apps/browser-chat-pdf` adds a dependency-free browser extension that
  captures a rendered AI conversation from the tab's local DOM and creates a
  print-focused preview with selectable, searchable text and retained document
  structure. PDF creation remains an explicit handoff to the browser's native
  print dialog, where the user selects **Save as PDF** and the destination; the
  extension does not silently write files.

- Chatprint Mobile adds a deterministic, self-contained Android Chrome
  bookmarklet build and offline installer. It provides live-DOM capture on
  browsers that cannot load the desktop extension, while keeping bookmark
  creation and the final Save as PDF confirmation under browser control.

- `o routes TARGET [--json] [--route-decl DECL]...` provides a read-only
  route-discovery UI for project directories and lifted project bundles. It
  reports ordered route IDs, kinds, result codecs, explicitly declared route
  sets, reference routes,
  structural optimization readiness, and later-winner declared-effect
  readiness as either human text or one
  `ostadix.route-catalog/v1` object. It never executes a route, creates a run
  record, infers equivalence from shared `provides`, or exposes commands,
  environment values, guards, labels, or source bytes.

- `o optimize TARGET --route ROUTE_SET [--receipt PATH] [--progress auto|always|never] [--json]`
  provides the initial evidence-gated optimization UI. It requires an explicit
  route set and durable run record, runs and validates every candidate against
  the first declared reference, reports the fastest eligible route as a human
  summary or `ostadix.optimize-summary/v1` JSON, and can export the canonical
  receipt outside the project. `--progress auto|always|never` adds a
  credential-minimized candidate-settlement view on terminal stderr without
  contaminating captured outputs or JSON stdout. The evidence-gathering
  invocation itself is not accelerated and does not claim universal semantic
  equivalence.

- `o run TARGET --selection-run RUN_ID` and the corresponding typed Rust API
  execute the explicit winner from one exact verified local optimization run.
  Admission binds the unchanged bundle, benchmark plans, route declarations,
  ordered alternatives, reference, winner, and expected declared output;
  requires transitive `pure = true` declarations; seals the in-process token;
  pins the preflighted compatibility executor; dispatches no other top-level
  candidate branch; and produces a fresh typed postcondition. The CLI front
  door durably records it; the library API returns it to the embedder, which
  must persist it itself when durable audit evidence is required. Failure or
  output drift is terminal with no replay or fallback. This is an opt-in,
  non-transactional declared-effect boundary, not proof against undeclared side
  effects.

- Project route policy `benchmark_validate_and_select` runs the first declared
  alternative as a reference and measures every candidate in an isolated
  workspace. It rejects unsuccessful or declared-output-divergent candidates,
  selects the fastest eligible complete branch, and binds canonical result,
  artifact-manifest, timing, and decision evidence into a content-addressed
  `ostadix.project-validated-selection/v1` receipt and durable run record. The
  accompanying FFmpeg, ImageMagick, and CPython benchmark suite checks outputs
  independently and reports paired whole-process measurements without claiming
  universal speedup, fixed-rate ceiling capture, or acceleration of the
  evidence-gathering invocation itself.

- Backend Catalog V6 admits `wasm-tools+wasmtime` and
  `wasm-tools+wasmer` as complete WebAssembly alternatives while preserving
  every published V3, V4, and V5 whole-catalog, source, and per-backend
  identity. Current version, MCP, generated-runtime, evidence, and placement
  surfaces bind V6; archival V5 records remain inspectable but cannot authorize
  current execution.

- `o kernel hosted-live-release` turns the exact staged Git index into a
  tree-addressed x86_64 hosted-live ISO from a run-owned native path inside
  `moral-gaur`, then requires strict inspection and bounded OVMF/QEMU readiness
  markers before publication. It prints the exact artifact and receipt paths;
  the staged-tree suffix prevents a later default release from colliding with a
  different tree. The exact seven-entry image boots the hosted Alpine O
  workstation by default, provides direct O-core and direct Alpine entries, and
  provides explicitly labeled nested QEMU/TCG entries for Guix, OpenBSD,
  9front, and Redox. Its 14 typed artifacts cover the four Hosted components,
  direct O-core, the capacity-host kernel/initramfs, direct Alpine initramfs,
  Guix kernel/initramfs/ISO, OpenBSD ISO, 9front qcow2, and Redox ISO.
  Rootfs and modloop are hosted kernel arguments and never GRUB initrds. Stage
  one verifies the SquashFS identity before a tmpfs-overlay `switch_root`,
  avoiding multi-gigabyte initramfs expansion while retaining the 4 GiB QEMU
  regression bound. Its Ventoy 1.1.17 Alpine hook contract supplies the exact
  `ebegin`/`eend` insertion marker, a minimal `dm-mod.ko` SquashFS, a bounded
  media retry, and full-token BusyBox `blkid "$device"` label parsing without
  unsupported `-s`/`-o` options. Release receipt v6 and boot-gates v6 require
  hosted serial v4, graphical v7, and direct O-core evidence to bind the exact
  inspected ISO before publication or later same-tree adoption. Pinned foreign
  guest bytes are fetched, verified, embedded, and receipt-bound, but those
  three publication gates do not execute direct Alpine or the four nested guest
  routes and do not prove guest GUI/package-manager execution, Ventoy routing,
  or physical boot.
- The workstation treats `examples/wasm_hello.O` as a source-bound rootfs
  object.
  Release construction uses the admitted `olangc` to materialize its exact
  generated Cargo project, builds it once with the pinned native Rust
  toolchain, and records the source tree, input, compiler, generated-project
  closure, build profile, and module identity in a read-only descriptor. Every
  hosted boot regenerates that project through MCP without invoking Cargo,
  verifies the packaged descriptor and module, and separately compiles a small
  `wasm32-wasip1` Rust probe. Exact Alpine `wasm-tools=1.236.0-r0` and
  `wasmtime=44.0.1-r0` packages now convert and execute
  `examples/webassembly_hello.O` through the installed `webassembly^` route,
  and Wasmtime executes the packaged Olangc module before readiness. This replaces the
  nested-TCG cold compile while preserving distinct evidence for Olangc, the
  packaged module, MCP, the WebAssembly backend, the runtime, and the installed
  Rust/WASI target. Aggregate re-smoke evidence is now v2.
- `o kernel prepare-ventoy`, `install-ventoy`, and `verify-ventoy` provide a
  separate confirmation-bound ISO copy path for an explicitly identified
  Ventoy volume. They re-identify the removable USB target and verify the copied
  digest; they do not weaken or reuse the raw GPT media-writer contract. When
  ExFAT lacks atomic no-replace rename, installation falls back to a second
  verified `O_EXCL` copy that still cannot overwrite an existing destination.
- M3 Authenticated Pure Remote Execution Fabric V1 can authenticate and
  execute the admitted frozen M2 pure renderer profile on an explicitly
  selected `o-node`, returning only a bounded provisional candidate. The
  coordinator remains the sole graph-commit authority and sole linearization
  locus for graph transitions; candidate validation, publication, and
  settlement remain coordinator-owned.
- A same-host integration proof launches two real `o-node` processes with
  separate transport/node identities, ports, generations, state roots, ledgers,
  and Fabric authority enrollment. It checks local-result equivalence,
  cross-node authority and result rejection, infrastructure failure without
  local fallback, and preservation of Hosted and Mesh ALPN routes. It makes no
  physical-multinode, distinct-kernel, or heterogeneous-architecture claim.

### Changed

- Backend steps have no default time limit: a step may run for days. A
  silent step is killed only when the user opts in with
  `O_BACKEND_STEP_TIMEOUT_MS` (milliseconds, 1 to 604800000); it then fails
  with ``backend `<lang>` step exceeded <N> s (opt-in per-step limit
  O_BACKEND_STEP_TIMEOUT_MS)``. An unparsable, zero or oversized value is an
  error on the first step, not a silent fallback. Shims answer once per step,
  so the limit bounds one step; an `O.eval` callback round trip restarts it.
- The 60 s cap that the base applied to every `bash` block was already
  removed by the numbered bash environments change above; bash blocks, like
  every other step, run without a limit unless the knob is set. The other
  language shims (C, C++, Java, JavaScript, Ruby, Rust, OCaml, Haskell, C#,
  Racket, Lisp, sh, WebAssembly) no longer apply their own 60 s limit either;
  they read the same knob, with no default, and a malformed value is an
  error.
- The 60 s default operation limit is gone too. Ephemeral backend runs, state
  checkpoint and restore, native operations and local-worker `O.eval`
  callbacks are bounded only when `O_BACKEND_OPERATION_TIMEOUT_MS` is set
  (validated the same way as the step knob).
- `O_BACKEND_HEARTBEAT_INTERVAL_MS` and `O_BACKEND_HEARTBEAT_WARN_MS` are
  validated the same way: a malformed, zero or oversized value fails the
  backend spawn instead of silently falling back to 5 s and 30 s.
- No shim applies a fixed limit to compiling or running a step. Every
  execution, including the Mathematica, MATLAB/Octave and Ubuntu VM shims
  (formerly 300 s, 120/300 s and 600 s), and every compile step, in the C,
  C++, C#, Haskell, Java, OCaml and Rust shims (formerly 120 s) and the
  WebAssembly text conversion (formerly 30 s), reads the opt-in
  `O_BACKEND_STEP_TIMEOUT_MS` and has no default. The `nixos_test` shim's
  `nix build` wait (formerly 600 s) has no default either; its own
  `O_NIXOS_TEST_TIMEOUT_SECONDS` stays as the opt-in limit.
- `O_BACKEND_SHUTDOWN_TIMEOUT_MS`, `O_BACKEND_MAX_OPEN_SESSIONS` and
  `O_BACKEND_MAX_OPEN_SESSIONS_PER_BACKEND` fail the backend spawn when
  malformed, zero or (for the shutdown budget) over 60 s, instead of silently
  using their defaults.
- A bash block whose stdout or stderr capture file disappears or cannot be
  read fails with that reason instead of returning empty output.
- Native leaf tool errors and `O --json` evidence carry the clang and ld
  file names only: ld's argv0 prefix and the tools' working directory are
  replaced in stderr, and `assembler.invocation` / `linker.invocation` are
  reduced to the file name. The admission digest still binds the full paths.
- `now(batch(...))` follows the batch rules in SPEC: an ordinary member
  error stays an error value in its own slot, the run still fails with
  `BatchMemberFailures` (`O` prints `error: batch member N failed` and exits
  1), and cancellation, deadline, infrastructure errors and the Strict cache
  miss stay fatal. It used to turn every member error, including those, into
  a value and report success.
- Native leaf children (clang, ld and the sealed leaf) run in their own
  process group under the same watch: one stderr warning after the hang
  threshold, the group killed when the opt-in step limit passes or the
  request is cancelled, and the group killed after the leader exits so no
  orphan outlives it. Their pipes are read on capture threads while the wait
  polls. Tool stderr names the private build directory as
  `<native build directory>`, and `O --json` evidence no longer publishes the
  tools' working directory.
- A backend killed mid-step by the opt-in limit, by a request deadline or by
  cancellation is killed and removed at that point, for pooled and direct
  callers alike, so a late answer can never be read as the reply to a later
  request. A numbered session that ends this way (`python[N]`, `bash[N]`, ...)
  or whose backend dies mid-step is recorded as lost: every later block on
  that session id fails with `session <lang>[<N>] was terminated after
  <cause>; its state is gone` instead of silently starting an empty session.
- A request deadline that expires inside a `batch(...)` member now fails the
  request rather than being absorbed as that member's own error value: the
  deadline belongs to the whole request (typed `RequestDeadlineExpired`).
- Hang visibility without killing. Shims started by this runtime send a
  `hello_v1` frame listing the `heartbeat_v1` capability and then a
  `heartbeat_v1` frame every 5 s while a step runs (python and every other
  shim on the shared shim loop from a side thread; bash and sql from the Rust
  backend, reporting the session shell's or sqlite3's pid, kernel state and
  utime+stime from `/proc`). If no heartbeat arrives for 30 s, one stderr line
  is printed: `no heartbeat from <lang>[<N>] for 30 s; it may be hanging
  (still running)`, and a single `resumed` line if heartbeats return. For bash
  and sql a child stuck in state D for 30 s, or gone while the backend is
  alive, is also reported once. Nothing is ever killed by these warnings.
  Known gap: JavaScript bridge steps and native operations send no heartbeat,
  so a long one can print the 30 s warning while it is still working.
  Shims that predate the hello frame never get a warning, and a shim only
  sends these frames when the host sets `O_BACKEND_HEARTBEAT_INTERVAL_MS`.
  Known limits: the python heartbeat thread needs the GIL, so a C extension
  that holds the GIL for over 30 s (a long numpy or regex call) produces a
  warning for healthy work; `time.sleep` releases the GIL and keeps
  heartbeats going. A bash child that is merely sleeping cannot be told apart
  from one that is stuck waiting. Test hooks: `O_BACKEND_HEARTBEAT_INTERVAL_MS`
  and `O_BACKEND_HEARTBEAT_WARN_MS`.
- A progress spinner showing the running block (`python[1] running 12s`) is
  drawn on stderr, redrawn every 200 ms, only when stderr is a terminal; it is
  off with `O --quiet`, under the MCP server (`O_QUIET`), and when `CI` or
  `NO_COLOR` is set. One writer serializes the spinner, heartbeat warnings,
  forwarded backend stderr and a lifecycle trace aimed at stderr; it clears
  the spinner line before any other output and never draws while a backend
  line is half written. stdout is never touched.

- Shim blocks now receive only the visible `let` bindings they reference, by
  `$name` splice or whole identifier token anywhere in the block's OIR
  subtree, and for each parallel branch separately. Shell blocks (`bash`,
  `sh`, `shell`) instead use the shell reference rules: `$name` splices,
  `${name}` references, and bare names in arithmetic contexts and array
  subscripts, not whole-token matching. `O.scope` is O syntax and references every visible
  binding. Reflective or runtime-built access to an unreferenced name, such as
  Python `globals()` or a shell `${!name}`, gets nothing. Plans for long `let`
  chains are now linear in chain length instead of quadratic, and effect
  ordering is unchanged.

- Numbered bash environments such as `bash[0]^(...)_bash[0]` now keep shell
  variables, functions, options, and the working directory across blocks with
  the same number. Plain `bash^(...)_bash` blocks remain ephemeral. Shell
  blocks no longer receive `let` bindings as environment variables; they read
  `let` values through `$name` splices, and bash blocks also through braced
  expansions such as `${name}`, `${name:-x}`, `${#name}`, and `${name%2}`,
  which receive the value as a non-exported variable of that block.

- Breaking: `\$name` in a shell block no longer reads a `let` binding.
  `\$` remains the opt-out from O's splice, so bash still sees `$name`, but
  bash no longer receives the binding as an environment variable and
  `\$name` now expands to empty. `examples/bash_binding.O` now uses
  `$greeting`. To print the literal text `$name`, write `\\$name` inside
  double quotes.

- Breaking: a `let` named `PATH` (or `HOME`, `IFS`, `LC_*`, and other
  writable bash specials) now takes effect in a bash session only from the
  first block that names it; on the base it replaced `PATH` for every block
  from the start, and since the previous entry it was unset after the first
  block that named it. The naming block assigns the `let` text with the
  export flag unchanged and nothing restores or unsets it, so later blocks of
  that `bash[N]` session see the `let` value (a `$PATH` splice names it
  too); a plain block starts fresh, so
  a later plain block that does not name it sees the host value. A `let`
  named like a readonly bash variable (`UID`, `EUID`, `PPID`, `BASHPID`, ...)
  that a bash block references is now a compile error, and a writable special
  must hold text.

- Bash `let` injection uses `declare +x`, so a name the session or the O
  process already exported no longer leaks the `let` value to child
  processes. A list, map, or null reaches `${x}` as the same text `$x`
  splices, instead of nothing. A NUL byte in a value is an error instead of a
  silent truncation. Each injected assignment runs inside the block's
  capture and is checked; one that fails (for example on a name an earlier
  `bash[N]` block made readonly) is a reported error and the block does not
  run. Bash error messages say `bash: line N:` with the block's
  own line numbers instead of a session temp path.

- A plain bash block that leaves background jobs, including `setsid`,
  `nohup`, `disown`, and double-forked ones, no longer fails with "process
  group still contains an active descendant": plain blocks share one
  long-lived backend helper that is the subreaper of their jobs (the O
  process is not). Each block runs in a fresh, pre-spawned bash that sees no
  earlier block's state; when the block ends the helper stops the shell and
  every job it left, within a bounded deadline, and prints
  `bash block left N background process(es); they were stopped`. No backend is
  forked per block. `bash[N]` jobs are stopped when their session ends.
  N is the number of distinct processes left, taken once before any kill, so
  it is the same on every run. A cancel says `bash block cancelled; stopped N
  process(es)`, counting the foreground command too. Jobs
  still alive after the window are named and fail the block. The next
  block's shell is spawned only when the plan has another plain block, so a
  one-block program spawns exactly one shell.

- A bash block that ends its `bash[N]` session with a failure, for example
  under a persisted `set -e`, now says that the session ended and its state
  was dropped.

- The Python bash shim passes float `let` values (formatted as the native
  backend does) and keeps rendering booleans as `True`/`False`.

- Bash blocks see `let` values that bash reads as bare names in
  arithmetic context: `$(( ))`, `(( ))`, `for (( ))`, `$[ ]`, `let`
  arguments, `declare -i x=EXPR`, `${s:off:len}`, `[[ -eq ]]`-style
  operators (also after `if`, `elif`, `while`, `until`, and `time`), and
  array subscripts. With the environment pass-through removed in the entry
  above, these had evaluated to 0. Runtime-built names (`v=name; $((v))`) still see nothing.

- A failing member of `batch(...)` now settles as `<error>` at its own index
  while the other members still return their values. The batch is marked
  failed: `O` prints the partial value, reports each member error, and exits
  with status 1. If every member failed, the batch produces no value.

- Breaking for embedders: a document with a failed `batch(...)` member now
  returns an error (`BatchMemberFailures`, carrying the value and each failed
  member's index and message) from every `eval_document*` and
  `eval_ir_program*` entry point, so intent, coordinator, MCP, and server
  callers fail instead of reporting success. Only member execution errors are
  absorbed; a Strict cache miss after an autonomous flush, cancellation, and
  infrastructure failures stay fatal. The all-failed check uses failure flags,
  so `batch($e)` where `$e` is an error value no longer fails. Nested batch
  errors are reported once, as `error: batch member N failed`, and the JSON
  envelope lists `{member, node, error}` records.

- Failure output changed for documents with failing batch members:
  `benchmarks/hgraph_hosted/heterogeneous.O` now prints partial results with
  `[error]` members, and `benchmarks/real_world/video_previews.O` reports
  each failing member separately. Both still exit with status 1.

- Fresh automatic `o node start` PKI can explicitly use ECDSA P-256 while
  retaining RSA-3072 as the default. The hosted-live cross-architecture gate
  uses P-256 so it still proves fresh CA, node, client, and pairing identity
  creation without conflating TCG prime-generation cost with node readiness.
  Its one-time provisioning, complete Hosted boot, and post-provisioning
  listener-readiness deadlines are separate bounded stages. The public Hosted
  re-smoke now composes serial, graphical/input, and direct O-core results over
  one private ISO snapshot, and graphical monitor operations share one absolute
  deadline. Aggregate re-smoke v2 does not select or execute the remaining five
  menu entries.
- Project author metadata and new commits are checked against the
  allowed-author list.
- Information Provenance V2 adds an authority-free, content-addressed sidecar
  over frozen Information Atom V1 identities plus a higher-layer execution
  analyzer that admits only its recomputed image. Acquisition origin is
  projected from typed witnesses, enforcement is an orthogonal assurance, and
  contradiction/invalidation remain separate claim-standing records. Recovery
  is contextual and reports intrinsic loss, typed discharges, and unresolved
  obligations; the first execution adapter deliberately reports
  `Unestablished` until producer authentication, procedure resolution, signer
  authorization, receipt currentness, exact plan-node attribution,
  execution/effect fidelity, and morphism fidelity are established.
- The architecture now names predicate, full-image, and projected-image
  admission and states the Codomain Slack Theorem. Current Evidence V5/V6 is
  precisely hard-projection image admission: analyzer-derived legality fields
  are pinned, while historical cost estimates remain explicitly soft.
- `ostadix-api` is now the independent runtime engine rather than a wrapper
  around `o-lang`. It owns the parser, IR, evaluator, HGraph,
  evidence/admission, scheduler, hosted/project/World implementations, runtime
  dependencies, bundled shims, package-local test assets, and AOT source
  bundle. The root `o-lang` crate is a compatibility and CLI shell with a
  one-way exact-version dependency on the engine.
- Historical `o_lang::<module>` imports are explicit reexports of the engine's
  exact nominal types, so callers do not get duplicate evaluator or value
  implementations. Reflected defining paths such as `type_name` may now name
  `ostadix_api`, and direct engine users may use the full advanced module
  surface as well as the concise owned `Runtime` entry point.
- Generated-runtime dependency and source closure now originate from the
  packaged engine rather than workspace-relative root sources. Registry
  publication order is reversed: publish and verify `ostadix-api` first, then
  publish its exact-version `o-lang` shell dependent.
- `FidelityAssessmentV2` now exposes interval validation and allocation-free
  concrete-membership checks. Generated laws bind its exact `Fidelity` point
  embedding, sequential composition, conservative upper projection, and the
  lossless/structural path hull. Invalid directly assembled bounds can no
  longer be serialized; graph and solver boundaries also reject invalid bounds
  or a mismatched conservative V1 projection. Render fidelity remains a
  separate descriptive domain;
  no conversion, common carrier, or Galois connection to `Fidelity` or
  `FidelityAssessmentV2` is introduced. The render classifier's complete
  six-renderer matrix now asserts classifications for one
  representative of all 30 `OValue` variants. Targeted cases cover
  payload-sensitive Python Decimal/F64 and Nix integer/text rendering,
  collection subtype collapse, recursive child propagation, map-key rendering,
  and media-less bytes, rather than only checking that each renderer emits
  output.

### Fixed

- A cacheable `Eval` request for an impure backend is rejected when it is
  forced, not only when it is created. A request that reaches evaluation
  through scope, such as an import, a host binding or a wire value, can no
  longer skip the creation-time purity check, so an impure result is never
  memoized in the eval cache.
- A `setsid` job of a plain bash block no longer survives SIGINT or SIGTERM
  to O, or a SIGKILL of O. The helper gets SIGTERM, on a cancel and through
  its parent death signal, and stops its shell and every job before it
  exits. Only a helper that does not finish within the cleanup window is
  killed with its group.
- A forced `now(batch(...))` whose members all failed raises the batch's
  summary error instead of yielding a list of error slots.
- `O_BACKEND_SHUTDOWN_TIMEOUT_MS` and the session caps are parsed once, with
  surrounding whitespace trimmed, and a malformed value is an error at every
  read, not only at spawn.
- Isolated project workspaces are created private (0700, random name).
- A NUL in a `$x` bash splice names `$x` under the graph executor too.
- `ocorec` without `--keep-asm` writes its transient assembly in a fresh 0700
  directory with a random name, as a 0600 file that must not already exist
  and is never opened through a symlink. The directory is removed even if
  `ocorec` panics. The old `ocorec-<pid>-<nanos>.s` temp file was predictable,
  0644 and followed symlinks.
- `ocorec` now rejects `.O` orchestration files and `lang^(...)_lang` blocks
  up front with a message pointing to `olangc` and `O`, instead of failing in
  the `.oc` lexer or with a bare `expected module declaration` error.
- `ocore_i64` calls now lower to a dedicated `OIr::NativeLeaf` node with
  explicit kind, interface, and provenance metadata instead of being matched by
  callee name on a generic `OIr::Invoke`. The parser rejects a missing or
  non-literal first descriptor argument at parse time (`ocore_i64 requires a
  static literal text descriptor`).

- When the native leaf `clang` or `ld` is missing, the error now lists the
  `PATH` directories that were searched and the empty or relative entries
  that were skipped, and names `O_NATIVE_CLANG` or `O_NATIVE_LD` as the fix.
  It used to say only "cannot find binary path".

- The caller's `LD_LIBRARY_PATH` is no longer passed to the native leaf
  `clang` and `ld`. A toolchain that needs a library path sets
  `O_NATIVE_TOOL_LIBRARY_PATH`, which accepts absolute entries only.

- `O_NATIVE_CLANG_SHA256` and `O_NATIVE_LD_SHA256` pin the native leaf
  tools' bytes. A tool whose SHA-256 differs is refused before it runs.
  Previously the hash was recorded in the manifest but never compared.

- Native leaf `clang` and `ld` are taken from `O_NATIVE_CLANG` and
  `O_NATIVE_LD`, which must be absolute paths, or else from absolute `PATH`
  entries only. An empty or relative `PATH` entry no longer lets the
  caller's working directory supply the assembler or linker.

- Native leaf integer division no longer returns `0` for a zero divisor:
  `udiv`, `sdiv`, `urem` and `srem` trap at every width, in owned native
  code and in the reference interpreter. Signed minimum divided by `-1`
  yields the minimum for `sdiv` and `0` for `srem`, also at `i1`, where
  minimum and `-1` coincide. Explicit guards run before each divide
  instruction and are left out only for literal operands that cannot trip
  them. We match WebAssembly on division by zero and on `rem_s` of minimum
  by `-1`, and differ only in `div_s` of minimum by `-1`, which yields the
  minimum instead of trapping.

- Backend temp dirs for block files, extracted shims and olangc script mode
  are created with mode 0700 and a random name, also under a custom
  `TMPDIR`, and an existing path or symlink at that name is refused. A NUL
  byte in a bare `$s` splice into a bash block is an error naming the
  variable instead of being silently dropped by bash.

- The MCP bridge removes its socket while holding the startup lock before
  waiting for child shutdown, preserving a replacement daemon's socket.
  Setup and release guards exercise declared host capabilities and executable
  installation plans. CI retains every Rust target while bounding concurrent
  links and debug artifact size.
- A backend that dies mid-step fails the step at once: reader EOF is an
  immediate error, and every step wait also polls the backend leader every
  100 ms with a non-reaping `waitid`, so a background grandchild that keeps
  the response pipe open can no longer hide the exit. Previously a dead
  backend could leave the evaluator waiting forever.
- Every backend response wait is watched the same way (exit poll, heartbeat
  warning, spinner, and the opt-in limit when set): the plain step read, the
  cancellation-polled read, ephemeral runs, state operations and native
  operations. Cancellation ends the cancellation-polled read and kills the
  backend. Commands larger than 64 KiB are written with a polled write when
  the opt-in limit or a cancellation token can end it
  (``backend `<lang>` read no input for <N> s``, or the cancellation error);
  smaller commands keep the blocking write, which an empty pipe always
  accepts. The sqlite3 session read is bounded by the opt-in limit and
  otherwise covered by the backend's heartbeat, which reports sqlite3's state.
- Killing backends during evaluator teardown sends SIGKILL to every remaining
  backend before reaping any of them, against one shared 2 s budget, so N
  stuck backends cost one budget instead of N. The post-SIGKILL reap budget
  is 2 s (raised from 250 ms) so slow kernel teardown of a large process under
  memory pressure is no longer reported as "forced termination also failed".
- Still unbounded, with no exit detection or heartbeat of their own: the
  local worker pool's event receive and worker joins (`executor/pool.rs`;
  each worker's backend waits are watched, so a hung backend is still
  reported), the JavaScript native bridge's output join in the Rust backend,
  the toolchain `Command::output` probes and compiles in the Rust backend
  adapters, the blocking write of commands up to 64 KiB, a command write over
  64 KiB when neither the opt-in limit nor a cancellation token is present,
  and the project route-settlement receives in the project executor. Explicit
  `shutdown_all` still shuts backends down one at a time.

- Generated AOT binaries now extract their backend adapters to a private
  `0700` directory under `$TMPDIR` (falling back to `/tmp`) instead of a
  `.o_shims_<pid>` directory in the current working directory. Programs run
  from `/` or a read-only directory no longer fail with `Permission denied`,
  and no adapter files appear where the user works. The directory is removed
  on normal exit, evaluation failure, and handled termination signals.

- Gemini's local Ostadix integration now requires an explicit `Use Ostadix`
  typed request, preserving normal assistant responses and device actions.
  Voice, attachments, selected suggestions and device context retain Google's
  original handling. Smart Reply and autofill experiments require separate
  opt-ins. Reviewed Google 17.58.16 and AICore RC13 builds are supported without
  weakening package, signature or firmware checks.
- Assistant execution now preserves timeout results, cancels disconnected
  callers without replay, validates generated Python source and result capture
  before dispatch, and retains private Python failure diagnostics. A permission
  doctor checks the installed integration, host ownership and authenticated
  transport. See [the assistant guide](apps/aicore-ostadix-extension/ASSISTANT-USE.md)
  for setup, validation and platform limitations.

- Splice renderers and diagnostics now abbreviate public or deserialized
  fingerprints without panicking on short or non-ASCII input. The renderer
  classifier now limits Nix typed integers to the signed 64-bit range and typed
  text to explicit UTF-8 metadata without NUL, and limits Python typed
  Decimal/F64 values to renderer-admitted exact shapes. It classifies values
  whose portable payload survives the default renderer as structural, while
  retaining opaque classifications for Nix `Graph`/`Native`, media-less
  `Bytes` under Nix and the default renderer, and explicit marker-only values.
  Nix NUL-bearing strings now use a tagged code-point structure, and keyed
  containers with such keys use entries form, avoiding source collisions.
  Python checkpoint integers and rational parts now share the chunked decimal
  codec used at the execution boundary, including values above CPython's
  configurable decimal-digit ceiling.
  Scheduler cache keys preserve canonical lowercase SHA-256 filenames while
  mapping every noncanonical input to a bounded domain-separated hash inside
  the cache directory.

### Known issues

- The 30 s heartbeat warning can fire on a step that is still working when
  the step sends no heartbeat: JavaScript bridge steps and native operations.
  The warning says the step is still running and never stops it.

### Release boundary

This post-v0.3 extraction is a next-release source-contract change. Both Rust
packages now use the synchronized `0.4.0` development coordinate; the immutable
`v0.3.0` tag and its historical narrow-facade contract must not be moved or
relabeled.

## [0.3.0] - 2026-08-17

Release notes: [docs/releases/v0.3.0.md](docs/releases/v0.3.0.md).

### Added

- A two-member Cargo workspace retains the root `o-lang` package and adds the
  publishable `ostadix-api` crate: an owned explicit-shim `Runtime`, facade-owned
  parse/evaluate errors, and the complete public `OValue` payload vocabulary.
- Source-release, Dependabot, Docker, CI, and lock-projection contracts now
  distinguish the workspace facade from the independently locked fuzz and MCP
  roots.
- Explicit, source-additive Graph V2, Evidence/Admission V6, placement-admission
  V2 digest, and Why V2 APIs preserve complete typed fidelity assessments.
  Package 0.3 atomically makes those coordinates current for unversioned APIs,
  coordinator/evaluator/CLI/MCP execution, and new placement fragments.
  Execution Intent V1 remains bound to Graph V1 plus Catalog V5, while explicit
  Admission V5, Graph V1, Why V1, and prepared-fragment V1 surfaces are
  archival inspection APIs only: there is no silent V5-to-V6 uplift or hosted
  placement-fragment conversion.
- Durable Hosted V2 state roots carry an exact package-0.3 execution-authority
  marker. Pre-0.3 roots, V1 prepared fragments, and V1 placement-admission
  digests are rejected by current execution rather than migrated or relabeled.
- Experimental Information Bridge V1 adds eight explicit, bounded,
  authority-free native metadata projections plus a lock-free existing-root
  reader, `o-info head`, and fixed local MCP head inspection. HGraph/Evidence
  metadata digests intentionally omit source/value/runtime identity; raw
  registry and Hosted locators/tokens are domain-projected equality oracles,
  not confidentiality primitives.
- A manifest-governed production-library root DAG now closes source geometry,
  compiled fragments, physical overrides, facade projections, allowed edges,
  layer descent, and multi-root cycles under fail-closed CI validation.
- O-core personality smoke failures now capture bounded QMP scheduler, thread,
  frame, and RPC state only after the failure verdict is frozen; successful
  runs remain byte- and behavior-compatible with the prior guest artifacts.

### Changed

- Root and MCP package coordinates advance to `0.3.0`; generated-runtime stays
  frozen at `0.1.0`. Publication, when separately authorized, must publish
  `o-lang` before its exact-version `ostadix-api` dependent.
- Backend catalog V5 now binds the explicit optional BackendMorphism V1 profile
  assignment for all 30 canonical backends. Archival V4 hashes remain frozen;
  the three profiled crossings remain shadow-only and do not change
  `BackendInterface`, HGraph solving, graph hashing, evidence/admission schemas,
  or execution behavior.
- `ParsedDocumentV1.nodes` is private before the 0.3 tag. Use `nodes()` or
  `into_nodes()`; parsed-document equality now also binds parser-captured exact
  source SHA-256 and length. The stable `ostadix-api` facade remains unchanged.
- Canonical placement, backend catalog/state, execution-contract, and graph
  evaluation seams remove wrong-way module dependencies without changing the
  corresponding execution semantics or archived identity formulas.

### Fixed

- O-core x86-64 asynchronous user-frame returns preserve arithmetic status
  flags while clearing hazardous control flags, and the mode-0 proof binds the
  syscall FMASK entry behavior without charging capacity-tight probe modes.
- The hosted durable-state lock explicitly unlocks its final file descriptor
  before drop; a duplicated-descriptor regression proves immediate reopen after
  the final store clone is released.
- Mode-25 crash monitoring preserves the armed lifecycle state across the
  crash transition, and ArtifactId ownership no longer depends on the World
  facade.

### Release boundary

The v0.3.0 tag identifies an advanced systems-research release, not OSTADIX
Alpha qualification or a production-readiness claim. The exact included
claims, explicit nonclaims, independent version coordinates, and source-asset
verification procedure are recorded in
[docs/releases/v0.3.0.md](docs/releases/v0.3.0.md).

## [0.2.0] - 2026-08-16

Release notes: [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md).

### Added

- Contribution, private security-reporting, conduct, and review-ownership
  policies.
- Structured public bug and feature requests plus a pull-request checklist.
- Deterministic governance validation for required repository surfaces and
  version-coordinate documentation.
- Experimental, authority-free Information Kernel V1 records, immutable local
  roots, projection/lift receipts, signed offline delta packs, and the local
  `o info` workflow.
- Experimental BackendMorphism V1 shadow profiles for bounded Python,
  JavaScript, and Rust crossings. These profiles do not change backend catalog
  V4, admission, placement, or dispatch.
- Versioned JSON schedule explanations for machine consumers while retaining
  the existing human-readable explanation by default.
- A non-cloneable Hosted V2 lifetime owner and cloneable request-only handle,
  plus graceful first-signal draining and second-signal forced termination for
  `o-node`.
- Local CI-posture and architectural dependency-boundary validators.

### Changed

- The hosted benchmark consumes typed schedule JSON instead of parsing the
  human explanation line.
- Parser syntax classification, dispatch classification, shared resource
  identities, and placement/catalog compatibility now have lower-level module
  boundaries that remove the first wrong-way dependency edges.
- Generated AOT projects include the canonical CBOR, syntax-dialect,
  dispatch-model, and backend-morphism source closure required by their embedded
  runtime.
- GitHub Actions remain SHA-pinned and now use Node-24-compatible action
  releases; Dependabot covers the fuzz Cargo root and Dockerfile.

### Fixed

- Hosted restart tests now use the deterministic shutdown barrier before
  immediately reopening a durable state root.
- The hosted semantic smoke accepts and verifies the current five-digest V5
  admission binding, including the placement-admission digest.

### Release boundary

The `0.2.0` value recorded for this historical release is a package coordinate.
Its presence here or in archived source does not itself assert a tag,
publication, production readiness, hardware results, remote placement results,
or a live World.
Release entries must be dated and linked to the exact released commit or tag
when a release is cut.

After the 2026-09-03 attribution-only history rewrite, the immutable `v0.3.0`
tag remains on its archival lineage. The Unreleased comparison therefore starts
from its tree-identical rewritten commit recorded in the sealed provenance map.

[Unreleased]: https://github.com/lostadi/OSTADIX/compare/2083d83f9eaaf4a88a277d348779b00967d50bc8...HEAD
[0.3.0]: https://github.com/lostadi/Ostadix-lang/tree/v0.3.0
[0.2.0]: https://github.com/lostadi/Ostadix-lang/tree/v0.2.0
