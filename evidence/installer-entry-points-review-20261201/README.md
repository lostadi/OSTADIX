# Installer entry points: review of the merged branch and its fixes

Merge commit `29ca347d` brings in the branch `ergonomic-install-commands`:
seven commits, `1440913f` to `9ba2655c`, that add prefix, user and `make`
entry points to the short installer. The work had not been reviewed before it
was merged here. This packet records its review, the defects found, the three
commits that fix them, and what was run. `independent-review.json` holds every
finding with its verification and resolution.

No real install was run at any point. Reviewers and tests used `--dry-run`,
`--check`, `make -n`, stand-in tools, and a home directory inside a temporary
directory.

## What the first review found

One reviewer session read the whole merged diff and tried to break it. A
further session tried to refute each serious finding.

| Finding | Reported | After verification | Outcome |
|---|---|---|---|
| `make dry-run` and `make check` could become a real install: the flag came after the caller's words, and `--env-file` took it as its path | major | major | Fixed |
| `setup.sh` assigned `PREFIX` for its own use, so a `PREFIX` exported by the caller reached every child process empty | major | minor | Fixed |
| A line break in a `make` variable ran the rest of the value as a command under `make -i` | minor | not sent | Fixed |
| `make install PREFIX=` with an empty value installed in the default place | minor | not sent | Fixed |
| Older copies in `~/.local/bin` can be found before the prefix | minor | not sent | Documented |
| Four inaccurate sentences in the developer guide, changelog and Makefile comment | minor | not sent | Corrected |
| Gaps in the tests | note | not sent | Partly addressed |

The reviewer also confirmed, with no objection: without `--prefix` the dry-run
and check output is byte-identical to the installer before this work for eight
common forms; the `install` launcher follows relative and absolute links and
chains and passes every argument through unchanged; nothing is written outside
the chosen prefix or the home directory; there is no `rm -rf` on a variable
that could be empty; the commit messages and added lines name no AI system and
contain no credentials, host names or home-directory paths.

## The fixes

`328c5212`:

- `make dry-run` and `make check` put their flag before the caller's words.
- `--env-file` refuses a following word that starts with a dash, as `--prefix`
  already did.
- The script's own variable is `INSTALL_PREFIX`. It no longer touches `PREFIX`.
- The Makefile stops with an error when a value contains a line break, and
  passes an empty `PREFIX=` on so the installer refuses it.

`9cbc076d`, after the review of the first fix:

- `--env-file=-name` works: a relative path that starts with a dash becomes
  `./-name` once, after parsing. The first fix recommended that form before it
  worked.
- `make` withholds `PROFILE`, `PREFIX` and `ARGS` from the installer's
  environment only when they were given on its command line. A value from the
  caller's environment is passed on unchanged and unexpanded.
- The names the Makefile defines for itself are marked `override`, so the
  command line cannot replace them.
- A prefix made only of whitespace is refused.

`5c38c48f`, after the review of the second fix:

- The wrapper hands none of its command-line variables down to a `make` that a
  build step runs.
- Two test gaps are closed.

Each commit also corrects the developer guide, the changelog and the Makefile
comment to say what the code does.

## What the later reviews found

Two reviewer sessions examined `328c5212`. One could not make `make dry-run`
or `make check` lose their mode in 1,896 fuzzed invocations, and the quoting
held in 636 cases. It objected on three points. `9cbc076d` fixed two: the
wrapper's own variables could be replaced from the command line, and an
exported `PREFIX` still did not reach the installer through `make`. The third,
that several new startup variables replace a caller's exported variable of the
same name, is left as found and listed below. The other reviewer found no
regression in 52 compared invocations and showed that each part of the fix is
covered by a test that fails when that part is reverted. It found that
`--env-file=-name` did not work, which `9cbc076d` also fixed.

One reviewer session examined `9cbc076d` and had no objection: all five of its
claims hold, 23 compared invocations are unchanged, and the suite passes. Its
six minor findings and notes led to `5c38c48f`.

`5c38c48f` applies that reviewer's suggestions. It was checked by the
installer suite and by hand, not by a further reviewer.

## Tests

`tests/test_setup.py` has 67 tests; five were added and three changed.

- `make dry-run` and `make check` keep their mode when the arguments end in
  an option that takes a value, through `ARGS` and through `PROFILE`, and the
  same directly through `./install`. The test environment sets the installer's
  test-only platform override, which stops any run that is not a dry run with
  its own message, so a lost flag is told apart from the intended refusal and
  cannot start an install.
- A line break in `PROFILE`, `PREFIX` or `ARGS` is refused for every target,
  also with `-i` and `-k`.
- An empty `PREFIX=` and a prefix made only of whitespace are refused.
- The wrapper's own variables cannot be replaced, alone or together with a
  real input. A stand-in installer shows that `PROFILE`, `PREFIX` and `ARGS`
  from the environment arrive unchanged and unexpanded, that a name given on
  the command line is withheld, and that `MAKEFLAGS` carries none of them.
- The stubbed real-install test exports a `PREFIX` and checks what the stub
  toolchain sees, with and without `--prefix`.
- A path that starts with a dash is reachable in the three spellings the
  refusal names.

Run against the merged installer without any fix, the tests of the first fix
fail with 78 failing checks; the injection test fails there only on the order
of words it now expects. Run against the first fix alone, the tests of the
second fail with 11.

## What was run

On the final tree, Linux x86-64, GNU Make 4.4.1, bash 5.3.9, Python 3.14.4:

| Check | Result |
|---|---|
| `tests.test_setup` | 67 pass |
| `tests.test_source_release` | 136 pass |
| Contract-surface unit tests | 255 pass |
| Generated HTML against the Markdown | no drift |
| `bash -n setup.sh`, `sh -n install` | pass |
| Release-claim guard | pass |

## Left as found

- `setup.sh` keeps its option state in plain shell variables, as it did before
  this work for about forty names. A caller's exported variable of the same
  name is replaced for child processes. This work added `INSTALL_PREFIX`,
  `INVOCATION_DIR`, `LOCAL_BIN_DIR`, `LOCAL_BIN_LABEL`, `USER_INSTALL` and
  `ENV_FILE_GIVEN` to them. `PREFIX`, the one name callers are known to
  export, is no longer among them.
- When `PREFIX` is exported and also given on the `make` command line, the
  exported value is not passed on. `./install --prefix` keeps it.
- A relative `--env-file` is relative to the repository root, also in the
  shell hook that `--persist-env` writes. This is older than this work.
- Steering `make` itself, for example with `-f`, `--eval`, `SHELL=`,
  `.SHELLFLAGS=` or `MAKEFILES`, is outside what the wrapper protects.

## Not established

- No real install was run, only stubbed ones.
- GNU Make 3.81, which macOS ships, was not run. A reviewer reasoned from the
  manual that the constructs used are valid there. BSD make is not supported
  by the wrapper.
- `shellcheck` was not available.
- The stubbed real-install test still passes `--no-mcp` and `--no-env`, so the
  server copy and the environment file under `--prefix` are covered only by
  the dry-run plans.
- Two tests expect both `O` and `o` in a directory, which a case-insensitive
  filesystem would merge.

## Independent review

All commits in this repository carry one author name, so the history cannot
show who reviewed what. For the record: the installer work was written in
another working session. Its review, and the review of each of the first two
fix commits, were made by separate reviewer sessions that were given the
commits and told to test the author's statements, and each serious finding of
the first two rounds went to a further session whose task was to refute it.
The three rounds are in `independent-review.json`.
