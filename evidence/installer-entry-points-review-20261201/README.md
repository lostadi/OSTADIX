# Installer entry points: review of the merged branch and its fix

Merge commit `29ca347d` brings in the branch `ergonomic-install-commands`:
seven commits, `1440913f` to `9ba2655c`, that add prefix, user and `make`
entry points to the short installer. The work had not been reviewed before it
was merged here. This packet records its review, the defects found, the fix in
`328c5212`, and what was run. `independent-review.json` holds every finding
with its verification and resolution.

No real install was run at any point. Reviewers and tests used `--dry-run`,
`--check`, `make -n`, stub tools, and a home directory inside a temporary
directory.

## What the review found

One reviewer session read the whole merged diff and tried to break it. A
further session tried to refute each serious finding.

| Finding | Reported | After verification | Outcome |
|---|---|---|---|
| `make dry-run` and `make check` could become a real install: the flag came after the caller's words, and `--env-file` took it as its path | major | major | Fixed |
| `setup.sh` assigned `PREFIX` for its own use, so a `PREFIX` exported by the caller reached every child process empty | major | minor | Fixed |
| A line break in a `make` variable ran the rest of the value as a command under `make -i` | minor | not sent | Fixed |
| `make install PREFIX=` with an empty value installed in the default place | minor | not sent | Fixed |
| Older copies in `~/.local/bin` are found before a prefix that is already on `PATH` | minor | not sent | Documented |
| Four inaccurate sentences in the developer guide, changelog and Makefile comment | minor | not sent | Corrected |
| Gaps in the tests | note | not sent | Partly addressed |

The reviewer also confirmed, with no objection: without `--prefix` the dry-run
and check output is byte-identical to the installer before this work for eight
common forms; the `install` launcher follows relative and absolute links and
chains and passes every argument through unchanged; nothing is written outside
the chosen prefix or the home directory; there is no `rm -rf` on a variable
that could be empty; the commit messages and added lines name no AI system and
contain no credentials, host names or home-directory paths.

## The fix

`328c5212` does five things.

- `make dry-run` and `make check` put their flag before the caller's words.
- `--env-file` refuses a following word that starts with a dash, as `--prefix`
  already did. `--env-file=-name` still names such a path.
- The script's own variable is `INSTALL_PREFIX`. It no longer touches `PREFIX`.
- The Makefile stops with an error when a value contains a line break, and
  passes an empty `PREFIX=` on so the installer refuses it.
- The developer guide, the changelog and the Makefile comment say what the
  code does.

## Tests

Three tests were added to `tests/test_setup.py` and two were changed.

- `make dry-run` and `make check` keep their mode when the arguments end in
  an option that takes a value, through `ARGS` and through `PROFILE`, and the
  same directly through `./install`. The test environment sets the installer's
  test-only platform override, which stops any run that is not a dry run with
  its own message, so a lost flag is told apart from the intended refusal and
  cannot start an install.
- A line break in `PROFILE`, `PREFIX` or `ARGS` is refused for every target,
  also with `-i` and `-k`.
- An empty `PREFIX=` is refused by the installer for every target.
- The stubbed real-install test now exports a `PREFIX` and checks what the
  stub toolchain sees, with and without `--prefix`.
- The injection test expects the flag first and no longer runs the install
  target for `ARGS` payloads.

Run against the merged installer without the fix, these five tests fail with
78 failing checks. The injection test fails there only on the order of words
it now expects; the other four fail on behavior.

## What was run

On the final tree, Linux x86-64, GNU Make and bash from the host, Python
3.14.4:

| Check | Result |
|---|---|
| `tests.test_setup` | 65 pass |
| `tests.test_source_release` | 136 pass |
| Contract-surface unit tests | 255 pass |
| Generated HTML against the Markdown | no drift |
| `bash -n setup.sh`, `sh -n install` | pass |
| Release-claim guard | pass |

## Not established

- No real install was run, only stubbed ones.
- GNU Make 3.81, which macOS ships, was not run. BSD make is not supported by
  the wrapper.
- `shellcheck` was not available.
- The stubbed real-install test still passes `--no-mcp` and `--no-env`, so the
  server copy and the environment file under `--prefix` are covered only by
  the dry-run plans.
- Two tests expect both `O` and `o` in a directory, which a case-insensitive
  filesystem would merge.

## Independent review

The installer work was written in another working session. One reviewer
session examined it and a further session checked each serious finding; that
is round 1 in `independent-review.json`. The fix was written afterwards.
Its review is round 2 in the same file.
